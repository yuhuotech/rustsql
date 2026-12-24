//! MySQL 8.0 scalar UDFs registered on every RustSQL SQLite connection.
//!
//! Covers high-frequency MySQL date/time, string, control-flow, regex, crypto,
//! network, and math functions without shadowing any built-in SQLite functions.
//! Clock and RNG functions (`NOW`, `CURDATE`, `CURTIME`, `UNIX_TIMESTAMP`,
//! `RAND`, `UUID`) honor `det_vfs` deterministic replay context so Raft cluster
//! writes stay bit-identical across nodes.

use crate::det_vfs;
use crate::sqlite_util::map_sqlite_err;
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Utc};
use regex::{Regex, RegexBuilder};
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rustsql_common::Result;
use rustsql_common::auth::hex_encode;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::Ipv4Addr;

const MAX_REGEX_CACHE_ENTRIES: usize = 128;
const MAX_REGEX_SIZE_BYTES: usize = 1 << 20;
const MAX_PAD_CHARS: usize = 65_536;
const MAX_REPEAT_BYTES: usize = 1024 * 1024;
const MAX_REGEXP_REPLACE_BYTES: usize = 16 * 1024 * 1024;

thread_local! {
    static REGEX_CACHE: RefCell<HashMap<(String, String), Regex>> = RefCell::new(HashMap::new());
}

/// Register MySQL-compatible scalar functions on a SQLite connection.
pub fn register_mysql_compat_functions(conn: &Connection) -> Result<()> {
    let det = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    let nondet = FunctionFlags::SQLITE_UTF8;

    register_datetime_functions(conn, det, nondet)?;
    register_string_and_control_functions(conn, det)?;
    register_regex_functions(conn, det)?;
    register_crypto_net_math_functions(conn, det, nondet)?;
    // Deterministic RLS WITH CHECK enforcement UDF: aborts atomic INSERT/UPDATE with a
    // tagged error mapped to `RustSqlError::Permission` whenever a row violates WITH CHECK.
    conn.create_scalar_function("_rustsql_rls_check", 2, det, |ctx| {
        let passed = match ctx.get_raw(0) {
            ValueRef::Integer(v) => v != 0,
            ValueRef::Real(v) => v != 0.0 && !v.is_nan(),
            ValueRef::Text(s) => std::str::from_utf8(s)
                .ok()
                .and_then(|t| t.trim().parse::<f64>().ok())
                .is_some_and(|n| n != 0.0 && !n.is_nan()),
            _ => false,
        };
        if passed {
            Ok(1i64)
        } else {
            let msg = match ctx.get_raw(1) {
                ValueRef::Text(s) => String::from_utf8_lossy(s).into_owned(),
                _ => "row violates ROW POLICY WITH CHECK constraint".to_string(),
            };
            Err(rusqlite::Error::UserFunctionError(
                format!("__RUSTSQL_RLS_DENIED__:{msg}").into(),
            ))
        }
    })
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn effective_utc() -> DateTime<Utc> {
    let ms = det_vfs::effective_wall_time_ms();
    DateTime::from_timestamp_millis(ms).unwrap_or_else(Utc::now)
}

fn format_now_with_fsp(fsp: i64) -> String {
    let dt = effective_utc();
    let fsp = fsp.clamp(0, 6) as usize;
    if fsp == 0 {
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        let micros = format!("{:06}", dt.timestamp_subsec_micros());
        format!("{}.{}", dt.format("%Y-%m-%d %H:%M:%S"), &micros[..fsp])
    }
}

fn value_as_opt_string(v: ValueRef<'_>) -> Option<String> {
    match v {
        ValueRef::Null => None,
        ValueRef::Text(b) => Some(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        ValueRef::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
    }
}

fn value_as_opt_bytes(v: ValueRef<'_>) -> Option<Vec<u8>> {
    match v {
        ValueRef::Null => None,
        ValueRef::Text(b) | ValueRef::Blob(b) => Some(b.to_vec()),
        ValueRef::Integer(i) => Some(i.to_string().into_bytes()),
        ValueRef::Real(f) => Some(f.to_string().into_bytes()),
    }
}

fn value_as_opt_f64(v: ValueRef<'_>) -> Option<f64> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(i) => Some(i as f64),
        ValueRef::Real(f) => f.is_finite().then_some(f),
        ValueRef::Text(b) => {
            let f = std::str::from_utf8(b).ok()?.trim().parse::<f64>().ok()?;
            f.is_finite().then_some(f)
        }
        ValueRef::Blob(_) => None,
    }
}

fn value_as_opt_i64(v: ValueRef<'_>) -> Option<i64> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(i) => Some(i),
        ValueRef::Real(f) => f.is_finite().then_some(f as i64),
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?.trim();
            s.parse::<i64>().ok().or_else(|| {
                let f = s.parse::<f64>().ok()?;
                f.is_finite().then_some(f as i64)
            })
        }
        ValueRef::Blob(_) => None,
    }
}

/// Parse leading numeric prefix (MySQL/SQLite coercion semantics) and test whether it is non-zero.
/// Examples: `'1abc'` -> true, `'0.0'` -> false, `'abc'` -> false, `'NaN'`/`'inf'` -> false.
fn numeric_prefix_is_truthy(raw: &str) -> bool {
    let s = raw.trim_start();
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    if i < n && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let mut has_digit = false;
    while i < n && bytes[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < n && bytes[i] == b'.' {
        i += 1;
        while i < n && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if !has_digit {
        return false;
    }
    if i < n && (bytes[i] == b'e' || bytes[i] == b'E') {
        let exp_start = i;
        i += 1;
        if i < n && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let digit_start = i;
        while i < n && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == digit_start {
            i = exp_start;
        }
    }
    s[..i]
        .parse::<f64>()
        .ok()
        .is_some_and(|v| v.is_finite() && v != 0.0)
}

#[derive(Clone, Copy)]
enum NumericVal {
    Int(i64),
    Float(f64),
}

fn value_as_opt_numeric(v: ValueRef<'_>) -> Option<NumericVal> {
    match v {
        ValueRef::Null | ValueRef::Blob(_) => None,
        ValueRef::Integer(i) => Some(NumericVal::Int(i)),
        ValueRef::Real(f) => f.is_finite().then_some(NumericVal::Float(f)),
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?.trim();
            if let Ok(i) = s.parse::<i64>() {
                Some(NumericVal::Int(i))
            } else {
                let f = s.parse::<f64>().ok()?;
                f.is_finite().then_some(NumericVal::Float(f))
            }
        }
    }
}

fn cmp_i64_f64(i: i64, f: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if f.is_nan() {
        return Ordering::Less;
    }
    if f < (i64::MIN as f64) {
        return Ordering::Greater;
    }
    // 2^63 is exact in IEEE-754 f64 and strictly greater than i64::MAX (2^63 - 1).
    if f >= 9223372036854775808.0_f64 {
        return Ordering::Less;
    }
    let trunc = f.trunc() as i64;
    match i.cmp(&trunc) {
        Ordering::Equal => {
            let frac = f.fract();
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        other => other,
    }
}

fn cmp_numeric(a: NumericVal, b: NumericVal) -> std::cmp::Ordering {
    match (a, b) {
        (NumericVal::Int(x), NumericVal::Int(y)) => x.cmp(&y),
        (NumericVal::Float(x), NumericVal::Float(y)) => {
            if x == y {
                std::cmp::Ordering::Equal
            } else {
                x.total_cmp(&y)
            }
        }
        (NumericVal::Int(x), NumericVal::Float(y)) => cmp_i64_f64(x, y),
        (NumericVal::Float(x), NumericVal::Int(y)) => cmp_i64_f64(y, x).reverse(),
    }
}

fn own_value_ref(v: ValueRef<'_>) -> SqliteValue {
    match v {
        ValueRef::Null => SqliteValue::Null,
        ValueRef::Integer(i) => SqliteValue::Integer(i),
        ValueRef::Real(f) => SqliteValue::Real(f),
        ValueRef::Text(b) => SqliteValue::Text(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Blob(b) => SqliteValue::Blob(b.to_vec()),
    }
}

fn parse_mysql_datetime(raw: &str) -> Option<NaiveDateTime> {
    let s = raw.trim().trim_end_matches(['Z', 'z']);
    if s.is_empty() {
        return None;
    }
    const DT_FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y%m%d%H%M%S",
    ];
    for fmt in DT_FORMATS {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(dt);
        }
    }
    const DATE_FORMATS: &[&str] = &["%Y-%m-%d", "%Y/%m/%d", "%Y%m%d"];
    for fmt in DATE_FORMATS {
        if let Ok(d) = NaiveDate::parse_from_str(s, fmt) {
            return d.and_hms_opt(0, 0, 0);
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw.trim()) {
        return Some(dt.naive_utc());
    }
    None
}

fn parse_mysql_time(raw: &str) -> Option<NaiveTime> {
    if let Some(dt) = parse_mysql_datetime(raw) {
        return Some(dt.time());
    }
    let s = raw.trim();
    for fmt in ["%H:%M:%S%.f", "%H:%M:%S", "%H:%M"] {
        if let Ok(t) = NaiveTime::parse_from_str(s, fmt) {
            return Some(t);
        }
    }
    None
}

/// MySQL `WEEK(date, 1)` / `DATE_FORMAT(date, '%u')`: Monday-first, range `00..=53`,
/// where Week 1 is the first Monday-to-Sunday week containing >= 4 days in this year.
fn mysql_week_mode_1(date: NaiveDate) -> u32 {
    let jan1_wd = NaiveDate::from_ymd_opt(date.year(), 1, 1)
        .unwrap()
        .weekday()
        .num_days_from_monday(); // Mon=0 .. Sun=6
    let offset = (date.ordinal() - 1) + jan1_wd;
    if jan1_wd <= 3 {
        offset / 7 + 1
    } else {
        offset / 7
    }
}

fn format_mysql_datetime(dt: NaiveDateTime, fmt: &str) -> String {
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            'Y' => out.push_str(&format!("{:04}", dt.year())),
            'y' => out.push_str(&format!("{:02}", dt.year().rem_euclid(100))),
            'm' => out.push_str(&format!("{:02}", dt.month())),
            'c' => out.push_str(&dt.month().to_string()),
            'd' => out.push_str(&format!("{:02}", dt.day())),
            'e' => out.push_str(&dt.day().to_string()),
            'H' => out.push_str(&format!("{:02}", dt.hour())),
            'k' => out.push_str(&dt.hour().to_string()),
            'h' | 'I' => {
                let h = match dt.hour() % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&format!("{h:02}"));
            }
            'l' => {
                let h = match dt.hour() % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&h.to_string());
            }
            'i' => out.push_str(&format!("{:02}", dt.minute())),
            's' | 'S' => out.push_str(&format!("{:02}", dt.second())),
            'f' => out.push_str(&format!("{:06}", dt.nanosecond() / 1_000)),
            'p' => out.push_str(if dt.hour() < 12 { "AM" } else { "PM" }),
            'W' => out.push_str(&dt.format("%A").to_string()),
            'a' => out.push_str(&dt.format("%a").to_string()),
            'M' => out.push_str(&dt.format("%B").to_string()),
            'b' => out.push_str(&dt.format("%b").to_string()),
            'w' => out.push_str(&dt.weekday().num_days_from_sunday().to_string()),
            'j' => out.push_str(&format!("{:03}", dt.ordinal())),
            'T' => out.push_str(&dt.format("%H:%M:%S").to_string()),
            'r' => out.push_str(&dt.format("%I:%M:%S %p").to_string()),
            'u' => out.push_str(&format!("{:02}", mysql_week_mode_1(dt.date()))),
            'v' => out.push_str(&format!("{:02}", dt.iso_week().week())),
            'U' => out.push_str(&dt.format("%U").to_string()),
            'x' | 'X' => out.push_str(&format!("{:04}", dt.iso_week().year())),
            '%' => out.push('%'),
            other => out.push(other),
        }
    }
    out
}

fn mysql_fmt_to_chrono(fmt: &str) -> String {
    let mut out = String::with_capacity(fmt.len() + 8);
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            'Y' => out.push_str("%Y"),
            'y' => out.push_str("%y"),
            'm' | 'c' => out.push_str("%m"),
            'd' | 'e' => out.push_str("%d"),
            'H' | 'k' => out.push_str("%H"),
            'h' | 'I' | 'l' => out.push_str("%I"),
            'i' => out.push_str("%M"),
            's' | 'S' => out.push_str("%S"),
            'f' => out.push_str("%f"),
            'p' => out.push_str("%p"),
            'b' => out.push_str("%b"),
            'M' => out.push_str("%B"),
            'T' => out.push_str("%H:%M:%S"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out
}

fn register_datetime_functions(
    conn: &Connection,
    det: FunctionFlags,
    nondet: FunctionFlags,
) -> Result<()> {
    for name in ["NOW", "SYSDATE", "UTC_TIMESTAMP"] {
        conn.create_scalar_function(name, 0, nondet, |_| Ok(format_now_with_fsp(0)))
            .map_err(map_sqlite_err)?;
        conn.create_scalar_function(name, 1, nondet, |ctx| {
            let fsp = value_as_opt_i64(ctx.get_raw(0)).unwrap_or(0);
            Ok(format_now_with_fsp(fsp))
        })
        .map_err(map_sqlite_err)?;
    }
    for name in ["CURDATE", "UTC_DATE"] {
        conn.create_scalar_function(name, 0, nondet, |_| {
            Ok(effective_utc().format("%Y-%m-%d").to_string())
        })
        .map_err(map_sqlite_err)?;
    }
    for name in ["CURTIME", "UTC_TIME"] {
        conn.create_scalar_function(name, 0, nondet, |_| {
            Ok(effective_utc().format("%H:%M:%S").to_string())
        })
        .map_err(map_sqlite_err)?;
    }

    conn.create_scalar_function("UNIX_TIMESTAMP", 0, nondet, |_| {
        Ok(effective_utc().timestamp())
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("UNIX_TIMESTAMP", 1, det, |ctx| {
        let Some(s) = value_as_opt_string(ctx.get_raw(0)) else {
            return Ok(None);
        };
        Ok(parse_mysql_datetime(&s).map(|dt| dt.and_utc().timestamp()))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("FROM_UNIXTIME", 1, det, |ctx| {
        let Some(ts) = value_as_opt_f64(ctx.get_raw(0)) else {
            return Ok(None);
        };
        let secs = ts.trunc() as i64;
        let Some(dt) = DateTime::from_timestamp(secs, 0) else {
            return Ok(None);
        };
        Ok(Some(dt.format("%Y-%m-%d %H:%M:%S").to_string()))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("FROM_UNIXTIME", 2, det, |ctx| {
        let (Some(ts), Some(fmt)) = (
            value_as_opt_f64(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let secs = ts.trunc() as i64;
        let Some(dt) = DateTime::from_timestamp(secs, 0) else {
            return Ok(None);
        };
        Ok(Some(format_mysql_datetime(dt.naive_utc(), &fmt)))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("DATE_FORMAT", 2, det, |ctx| {
        let (Some(raw), Some(fmt)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        Ok(parse_mysql_datetime(&raw).map(|dt| format_mysql_datetime(dt, &fmt)))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("STR_TO_DATE", 2, det, |ctx| {
        let (Some(raw), Some(fmt)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let cfmt = mysql_fmt_to_chrono(&fmt);
        let trimmed = raw.trim();
        if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, &cfmt) {
            if dt.nanosecond() != 0 {
                return Ok(Some(dt.format("%Y-%m-%d %H:%M:%S%.6f").to_string()));
            }
            return Ok(Some(dt.format("%Y-%m-%d %H:%M:%S").to_string()));
        }
        if let Ok(d) = NaiveDate::parse_from_str(trimmed, &cfmt) {
            return Ok(Some(d.format("%Y-%m-%d").to_string()));
        }
        if let Ok(t) = NaiveTime::parse_from_str(trimmed, &cfmt) {
            if t.nanosecond() != 0 {
                return Ok(Some(t.format("%H:%M:%S%.6f").to_string()));
            }
            return Ok(Some(t.format("%H:%M:%S").to_string()));
        }
        Ok(None)
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("DATEDIFF", 2, det, |ctx| {
        let (Some(s1), Some(s2)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let (Some(d1), Some(d2)) = (parse_mysql_datetime(&s1), parse_mysql_datetime(&s2)) else {
            return Ok(None);
        };
        Ok(Some((d1.date() - d2.date()).num_days()))
    })
    .map_err(map_sqlite_err)?;

    // Helper for MySQL `DATE_ADD`/`DATE_SUB(base, INTERVAL <expr> <unit>)` so dynamic expressions
    // and `?` placeholders are evaluated exactly once rather than duplicated in SQL.
    conn.create_scalar_function("MYSQL_DATE_ADD_MOD", 2, det, |ctx| {
        let (Some(delta), Some(unit)) = (
            value_as_opt_i64(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let unit_trimmed = unit.trim();
        let sign_prefix = if delta >= 0 { "+" } else { "" };
        Ok(Some(format!("{sign_prefix}{delta} {unit_trimmed}")))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("TIMESTAMPDIFF", 3, det, |ctx| {
        let (Some(unit), Some(s1), Some(s2)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
            value_as_opt_string(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        let (Some(d1), Some(d2)) = (parse_mysql_datetime(&s1), parse_mysql_datetime(&s2)) else {
            return Ok(None);
        };
        let diff = d2 - d1;
        let val = match unit.trim().to_ascii_uppercase().as_str() {
            "MICROSECOND" => diff.num_microseconds().unwrap_or(0),
            "SECOND" => diff.num_seconds(),
            "MINUTE" => diff.num_minutes(),
            "HOUR" => diff.num_hours(),
            "DAY" => diff.num_days(),
            "WEEK" => diff.num_days() / 7,
            "MONTH" => calendar_month_diff(d1, d2),
            "QUARTER" => calendar_month_diff(d1, d2) / 3,
            "YEAR" => calendar_month_diff(d1, d2) / 12,
            _ => return Ok(None),
        };
        Ok(Some(val))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("YEAR", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| dt.year() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("MONTH", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| dt.month() as i64))
    })
    .map_err(map_sqlite_err)?;
    for name in ["DAY", "DAYOFMONTH"] {
        conn.create_scalar_function(name, 1, det, |ctx| {
            Ok(value_as_opt_string(ctx.get_raw(0))
                .and_then(|s| parse_mysql_datetime(&s))
                .map(|dt| dt.day() as i64))
        })
        .map_err(map_sqlite_err)?;
    }
    conn.create_scalar_function("HOUR", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_time(&s))
            .map(|t| t.hour() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("MINUTE", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_time(&s))
            .map(|t| t.minute() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("SECOND", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_time(&s))
            .map(|t| t.second() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("DAYOFWEEK", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| dt.weekday().num_days_from_sunday() as i64 + 1))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("WEEKDAY", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| dt.weekday().num_days_from_monday() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("DAYOFYEAR", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| dt.ordinal() as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("QUARTER", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .map(|dt| ((dt.month() - 1) / 3 + 1) as i64))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("LAST_DAY", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0))
            .and_then(|s| parse_mysql_datetime(&s))
            .and_then(|dt| {
                let (ny, nm) = if dt.month() == 12 {
                    (dt.year() + 1, 1)
                } else {
                    (dt.year(), dt.month() + 1)
                };
                NaiveDate::from_ymd_opt(ny, nm, 1)
                    .and_then(|first_next| first_next.pred_opt())
                    .map(|last| last.format("%Y-%m-%d").to_string())
            }))
    })
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn calendar_month_diff(d1: NaiveDateTime, d2: NaiveDateTime) -> i64 {
    let mut months = (d2.year() - d1.year()) as i64 * 12 + (d2.month() as i64 - d1.month() as i64);
    let key1 = (d1.day(), d1.time());
    let key2 = (d2.day(), d2.time());
    if months > 0 && key2 < key1 {
        months -= 1;
    } else if months < 0 && key2 > key1 {
        months += 1;
    }
    months
}

fn register_string_and_control_functions(conn: &Connection, det: FunctionFlags) -> Result<()> {
    conn.create_scalar_function("IF", 3, det, |ctx| {
        let truthy = match ctx.get_raw(0) {
            ValueRef::Null => false,
            ValueRef::Integer(i) => i != 0,
            ValueRef::Real(f) => f.is_finite() && f != 0.0,
            ValueRef::Text(b) => std::str::from_utf8(b)
                .ok()
                .is_some_and(numeric_prefix_is_truthy),
            ValueRef::Blob(b) => std::str::from_utf8(b)
                .ok()
                .is_some_and(numeric_prefix_is_truthy),
        };
        Ok(own_value_ref(ctx.get_raw(if truthy { 1 } else { 2 })))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("GREATEST", -1, det, |ctx| {
        if ctx.len() < 2 {
            return Err(rusqlite::Error::UserFunctionError(
                "GREATEST requires at least 2 arguments".into(),
            ));
        }
        compare_variadic(ctx, true)
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("LEAST", -1, det, |ctx| {
        if ctx.len() < 2 {
            return Err(rusqlite::Error::UserFunctionError(
                "LEAST requires at least 2 arguments".into(),
            ));
        }
        compare_variadic(ctx, false)
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("FIELD", -1, det, |ctx| {
        if ctx.len() < 2 {
            return Err(rusqlite::Error::UserFunctionError(
                "FIELD requires at least 2 arguments".into(),
            ));
        }
        let target = ctx.get_raw(0);
        if matches!(target, ValueRef::Null) {
            return Ok(0i64);
        }
        let target_num = value_as_opt_numeric(target);
        let target_str = value_as_opt_string(target).unwrap_or_default();
        for i in 1..ctx.len() {
            let cand = ctx.get_raw(i);
            if matches!(cand, ValueRef::Null) {
                continue;
            }
            if let (Some(a), Some(b)) = (target_num, value_as_opt_numeric(cand)) {
                if cmp_numeric(a, b) == std::cmp::Ordering::Equal {
                    return Ok(i as i64);
                }
            } else if value_as_opt_string(cand)
                .is_some_and(|s| s.eq_ignore_ascii_case(&target_str))
            {
                return Ok(i as i64);
            }
        }
        Ok(0i64)
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("ELT", -1, det, |ctx| {
        if ctx.len() < 2 {
            return Err(rusqlite::Error::UserFunctionError(
                "ELT requires at least 2 arguments".into(),
            ));
        }
        let Some(idx) = value_as_opt_i64(ctx.get_raw(0)) else {
            return Ok(SqliteValue::Null);
        };
        if idx < 1 || (idx as usize) >= ctx.len() {
            return Ok(SqliteValue::Null);
        }
        Ok(own_value_ref(ctx.get_raw(idx as usize)))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("LCASE", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0)).map(|s| s.to_lowercase()))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("UCASE", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0)).map(|s| s.to_uppercase()))
    })
    .map_err(map_sqlite_err)?;
    for name in ["CHAR_LENGTH", "CHARACTER_LENGTH"] {
        conn.create_scalar_function(name, 1, det, |ctx| {
            Ok(value_as_opt_string(ctx.get_raw(0)).map(|s| s.chars().count() as i64))
        })
        .map_err(map_sqlite_err)?;
    }
    conn.create_scalar_function("ASCII", 1, det, |ctx| {
        Ok(value_as_opt_bytes(ctx.get_raw(0)).map(|b| b.first().copied().unwrap_or(0) as i64))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("LEFT", 2, det, |ctx| {
        let (Some(s), Some(n)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let n = n.max(0) as usize;
        Ok(Some(s.chars().take(n).collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("RIGHT", 2, det, |ctx| {
        let (Some(s), Some(n)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let n = n.max(0) as usize;
        let chars: Vec<char> = s.chars().collect();
        let start = chars.len().saturating_sub(n);
        Ok(Some(chars[start..].iter().collect::<String>()))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("MID", 2, det, |ctx| {
        let (Some(s), Some(pos)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        Ok(Some(slice_mid(&s, pos, None)))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("MID", 3, det, |ctx| {
        let (Some(s), Some(pos), Some(len)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
            value_as_opt_i64(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        Ok(Some(slice_mid(&s, pos, Some(len))))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("LOCATE", 2, det, |ctx| {
        let (Some(sub), Some(s)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        Ok(Some(locate_ci(&sub, &s, 1)))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("LOCATE", 3, det, |ctx| {
        let (Some(sub), Some(s), Some(pos)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
            value_as_opt_i64(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        Ok(Some(locate_ci(&sub, &s, pos)))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("FIND_IN_SET", 2, det, |ctx| {
        let (Some(needle), Some(haystack)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        if haystack.is_empty() || needle.contains(',') {
            return Ok(Some(0i64));
        }
        for (idx, item) in haystack.split(',').enumerate() {
            if item.eq_ignore_ascii_case(&needle) {
                return Ok(Some((idx + 1) as i64));
            }
        }
        Ok(Some(0i64))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("LPAD", 3, det, |ctx| {
        let (Some(s), Some(len), Some(pad)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
            value_as_opt_string(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        Ok(pad_string(&s, len, &pad, true))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("RPAD", 3, det, |ctx| {
        let (Some(s), Some(len), Some(pad)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
            value_as_opt_string(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        Ok(pad_string(&s, len, &pad, false))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("REPEAT", 2, det, |ctx| {
        let (Some(s), Some(n)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        if n <= 0 || s.is_empty() {
            return Ok(Some(String::new()));
        }
        let max_n = (MAX_REPEAT_BYTES / s.len().max(1)).max(1);
        let count = (n as usize).min(max_n);
        Ok(Some(s.repeat(count)))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("REVERSE", 1, det, |ctx| {
        Ok(value_as_opt_string(ctx.get_raw(0)).map(|s| s.chars().rev().collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("SPACE", 1, det, |ctx| {
        let Some(n) = value_as_opt_i64(ctx.get_raw(0)) else {
            return Ok(None);
        };
        Ok(Some(" ".repeat(n.clamp(0, MAX_PAD_CHARS as i64) as usize)))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("SUBSTRING_INDEX", 3, det, |ctx| {
        let (Some(s), Some(delim), Some(count)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
            value_as_opt_i64(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        Ok(Some(substring_index(&s, &delim, count)))
    })
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn compare_variadic(ctx: &rusqlite::functions::Context<'_>, pick_max: bool) -> rusqlite::Result<SqliteValue> {
    let mut vals = Vec::with_capacity(ctx.len());
    let mut all_numeric = true;
    for i in 0..ctx.len() {
        let raw = ctx.get_raw(i);
        if matches!(raw, ValueRef::Null) {
            return Ok(SqliteValue::Null);
        }
        if !matches!(raw, ValueRef::Integer(_) | ValueRef::Real(_)) {
            all_numeric = false;
        }
        vals.push(own_value_ref(raw));
    }
    let mut best_idx = 0usize;
    for i in 1..vals.len() {
        let ord = if all_numeric {
            let a = match vals[best_idx] {
                SqliteValue::Integer(v) => NumericVal::Int(v),
                SqliteValue::Real(v) => NumericVal::Float(v),
                _ => NumericVal::Int(0),
            };
            let b = match vals[i] {
                SqliteValue::Integer(v) => NumericVal::Int(v),
                SqliteValue::Real(v) => NumericVal::Float(v),
                _ => NumericVal::Int(0),
            };
            cmp_numeric(b, a)
        } else {
            let a = sqlite_value_as_text(&vals[best_idx]);
            let b = sqlite_value_as_text(&vals[i]);
            b.cmp(&a)
        };
        let is_better = if pick_max {
            ord.is_gt()
        } else {
            ord.is_lt()
        };
        if is_better {
            best_idx = i;
        }
    }
    Ok(vals.swap_remove(best_idx))
}

fn sqlite_value_as_text(v: &SqliteValue) -> String {
    match v {
        SqliteValue::Null => String::new(),
        SqliteValue::Integer(i) => i.to_string(),
        SqliteValue::Real(f) => f.to_string(),
        SqliteValue::Text(s) => s.clone(),
        SqliteValue::Blob(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

fn slice_mid(s: &str, pos: i64, len: Option<i64>) -> String {
    if pos == 0 {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    let start = if pos > 0 {
        (pos - 1) as usize
    } else {
        let back = pos.unsigned_abs() as usize;
        if back > chars.len() {
            return String::new();
        }
        chars.len() - back
    };
    if start >= chars.len() {
        return String::new();
    }
    match len {
        Some(l) if l <= 0 => String::new(),
        Some(l) => chars[start..].iter().take(l as usize).collect(),
        None => chars[start..].iter().collect(),
    }
}

fn locate_ci(sub: &str, s: &str, pos: i64) -> i64 {
    if pos < 1 {
        return 0;
    }
    let start_char = (pos - 1) as usize;
    let s_chars: Vec<char> = s.to_lowercase().chars().collect();
    if start_char > s_chars.len() {
        return 0;
    }
    if sub.is_empty() {
        return pos;
    }
    let tail: String = s_chars[start_char..].iter().collect();
    let sub_low = sub.to_lowercase();
    tail.find(&sub_low)
        .map(|byte_idx| (start_char + tail[..byte_idx].chars().count()) as i64 + 1)
        .unwrap_or(0)
}

fn pad_string(s: &str, len: i64, pad: &str, left: bool) -> Option<String> {
    if len < 0 {
        return None;
    }
    let target = (len as usize).min(MAX_PAD_CHARS);
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= target {
        return Some(chars[..target].iter().collect());
    }
    let pad_chars: Vec<char> = pad.chars().collect();
    if pad_chars.is_empty() {
        return None;
    }
    let need = target - chars.len();
    let mut padding = String::with_capacity(need);
    for i in 0..need {
        padding.push(pad_chars[i % pad_chars.len()]);
    }
    if left {
        padding.push_str(s);
        Some(padding)
    } else {
        let mut out = String::from(s);
        out.push_str(&padding);
        Some(out)
    }
}

fn substring_index(s: &str, delim: &str, count: i64) -> String {
    if count == 0 || delim.is_empty() {
        return String::new();
    }
    if count > 0 {
        let target = count as usize;
        let mut seen = 0usize;
        for (idx, _) in s.match_indices(delim) {
            seen += 1;
            if seen == target {
                return s[..idx].to_string();
            }
        }
        s.to_string()
    } else {
        let target = count.unsigned_abs() as usize;
        let mut seen = 0usize;
        for (idx, _) in s.rmatch_indices(delim) {
            seen += 1;
            if seen == target {
                return s[idx + delim.len()..].to_string();
            }
        }
        s.to_string()
    }
}

fn compile_cached_regex(pattern: &str, mode: &str) -> rusqlite::Result<Regex> {
    REGEX_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let key = (pattern.to_string(), mode.to_string());
        if let Some(re) = cache.get(&key) {
            return Ok(re.clone());
        }
        let mut builder = RegexBuilder::new(pattern);
        builder.size_limit(MAX_REGEX_SIZE_BYTES);
        let mut case_insensitive = true;
        for ch in mode.chars() {
            match ch {
                'c' => case_insensitive = false,
                'i' => case_insensitive = true,
                'm' => {
                    builder.multi_line(true);
                }
                'n' => {
                    builder.dot_matches_new_line(true);
                }
                _ => {
                    return Err(rusqlite::Error::UserFunctionError(
                        format!("invalid REGEXP match_type flag: '{ch}'").into(),
                    ));
                }
            }
        }
        builder.case_insensitive(case_insensitive);
        let re = builder
            .build()
            .map_err(|e| rusqlite::Error::UserFunctionError(format!("invalid regex: {e}").into()))?;
        if cache.len() >= MAX_REGEX_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(key, re.clone());
        Ok(re)
    })
}

/// Incrementally expand `regex::Captures` replacement syntax (`$$`, `$0`, `$1`, `$name`,
/// `${1}`, `${name}`) directly into `out`, enforcing `max_bytes` before every appended slice
/// so a single match can never trigger unbounded allocation.
fn expand_capture_bounded(
    caps: &regex::Captures<'_>,
    repl: &str,
    out: &mut String,
    max_bytes: usize,
) -> rusqlite::Result<()> {
    let push_bounded = |out: &mut String, s: &str| -> rusqlite::Result<()> {
        if out.len().saturating_add(s.len()) > max_bytes {
            return Err(rusqlite::Error::UserFunctionError(
                format!("REGEXP_REPLACE output exceeds maximum allowed size ({max_bytes} bytes)")
                    .into(),
            ));
        }
        out.push_str(s);
        Ok(())
    };

    let bytes = repl.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut lit_start = 0usize;

    while i < n {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        if i > lit_start {
            push_bounded(out, &repl[lit_start..i])?;
        }
        if i + 1 >= n {
            push_bounded(out, "$")?;
            return Ok(());
        }
        let next = bytes[i + 1];
        if next == b'$' {
            push_bounded(out, "$")?;
            i += 2;
            lit_start = i;
            continue;
        }
        if next == b'{' {
            if let Some(rel_close) = repl[i + 2..].find('}') {
                let name = &repl[i + 2..i + 2 + rel_close];
                let expanded = if let Ok(idx) = name.parse::<usize>() {
                    caps.get(idx).map(|m| m.as_str()).unwrap_or("")
                } else {
                    caps.name(name).map(|m| m.as_str()).unwrap_or("")
                };
                push_bounded(out, expanded)?;
                i = i + 2 + rel_close + 1;
                lit_start = i;
                continue;
            }
            push_bounded(out, "$")?;
            i += 1;
            lit_start = i;
            continue;
        }
        if next.is_ascii_alphanumeric() || next == b'_' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let name = &repl[name_start..j];
            let expanded = if name.bytes().all(|b| b.is_ascii_digit()) {
                name.parse::<usize>()
                    .ok()
                    .and_then(|idx| caps.get(idx))
                    .map(|m| m.as_str())
                    .unwrap_or("")
            } else {
                caps.name(name).map(|m| m.as_str()).unwrap_or("")
            };
            push_bounded(out, expanded)?;
            i = j;
            lit_start = i;
            continue;
        }
        push_bounded(out, "$")?;
        i += 1;
        lit_start = i;
    }
    if lit_start < n {
        push_bounded(out, &repl[lit_start..])?;
    }
    Ok(())
}

fn register_regex_functions(conn: &Connection, det: FunctionFlags) -> Result<()> {
    // SQLite's `expr REGEXP pattern` calls `REGEXP(pattern, expr)` (pattern FIRST).
    conn.create_scalar_function("REGEXP", 2, det, |ctx| {
        let (Some(pat), Some(text)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let re = compile_cached_regex(&pat, "i")?;
        Ok(Some(if re.is_match(&text) { 1i64 } else { 0i64 }))
    })
    .map_err(map_sqlite_err)?;

    // MySQL 8.0 `REGEXP_LIKE(expr, pattern[, match_type])` (expr FIRST).
    conn.create_scalar_function("REGEXP_LIKE", 2, det, |ctx| {
        let (Some(text), Some(pat)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let re = compile_cached_regex(&pat, "i")?;
        Ok(Some(if re.is_match(&text) { 1i64 } else { 0i64 }))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("REGEXP_LIKE", 3, det, |ctx| {
        let (Some(text), Some(pat), Some(mode)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
            value_as_opt_string(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        let re = compile_cached_regex(&pat, &mode)?;
        Ok(Some(if re.is_match(&text) { 1i64 } else { 0i64 }))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("REGEXP_REPLACE", 3, det, |ctx| {
        let (Some(text), Some(pat), Some(repl)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
            value_as_opt_string(ctx.get_raw(2)),
        ) else {
            return Ok(None);
        };
        let re = compile_cached_regex(&pat, "i")?;
        let mut out = String::with_capacity(text.len().min(MAX_REGEXP_REPLACE_BYTES));
        let mut last_end = 0usize;
        for caps in re.captures_iter(&text) {
            let m = caps.get(0).unwrap();
            let prefix_len = m.start() - last_end;
            if out.len().saturating_add(prefix_len) > MAX_REGEXP_REPLACE_BYTES {
                return Err(rusqlite::Error::UserFunctionError(format!(
                    "REGEXP_REPLACE output exceeds maximum allowed size ({MAX_REGEXP_REPLACE_BYTES} bytes)"
                ).into()));
            }
            out.push_str(&text[last_end..m.start()]);
            expand_capture_bounded(&caps, &repl, &mut out, MAX_REGEXP_REPLACE_BYTES)?;
            last_end = m.end();
        }
        let tail_len = text.len() - last_end;
        if out.len().saturating_add(tail_len) > MAX_REGEXP_REPLACE_BYTES {
            return Err(rusqlite::Error::UserFunctionError(format!(
                "REGEXP_REPLACE output exceeds maximum allowed size ({MAX_REGEXP_REPLACE_BYTES} bytes)"
            ).into()));
        }
        out.push_str(&text[last_end..]);
        Ok(Some(out))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("REGEXP_SUBSTR", 2, det, |ctx| {
        let (Some(text), Some(pat)) = (
            value_as_opt_string(ctx.get_raw(0)),
            value_as_opt_string(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let re = compile_cached_regex(&pat, "i")?;
        Ok(re.find(&text).map(|m| m.as_str().to_string()))
    })
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn register_crypto_net_math_functions(
    conn: &Connection,
    det: FunctionFlags,
    nondet: FunctionFlags,
) -> Result<()> {
    for name in ["SHA1", "SHA"] {
        conn.create_scalar_function(name, 1, det, |ctx| {
            Ok(value_as_opt_bytes(ctx.get_raw(0))
                .map(|b| hex_encode(&Sha1::digest(&b))))
        })
        .map_err(map_sqlite_err)?;
    }

    conn.create_scalar_function("SHA2", 2, det, |ctx| {
        let (Some(data), Some(bits)) = (
            value_as_opt_bytes(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let digest = match bits {
            0 | 256 => hex_encode(&Sha256::digest(&data)),
            224 => hex_encode(&Sha224::digest(&data)),
            384 => hex_encode(&Sha384::digest(&data)),
            512 => hex_encode(&Sha512::digest(&data)),
            _ => return Ok(None),
        };
        Ok(Some(digest))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("MD5", 1, det, |ctx| {
        Ok(value_as_opt_bytes(ctx.get_raw(0)).map(|b| hex_encode(&md5_digest(&b))))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("INET_ATON", 1, det, |ctx| {
        let Some(s) = value_as_opt_string(ctx.get_raw(0)) else {
            return Ok(None);
        };
        Ok(s.trim()
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| u32::from(ip) as i64))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("INET_NTOA", 1, det, |ctx| {
        let Some(n) = value_as_opt_i64(ctx.get_raw(0)) else {
            return Ok(None);
        };
        if n < 0 || n > u32::MAX as i64 {
            return Ok(None);
        }
        Ok(Some(Ipv4Addr::from(n as u32).to_string()))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("TRUNCATE", 2, det, |ctx| {
        let (Some(x), Some(d)) = (
            value_as_opt_f64(ctx.get_raw(0)),
            value_as_opt_i64(ctx.get_raw(1)),
        ) else {
            return Ok(None);
        };
        let res = if d >= 0 {
            let factor = 10f64.powi(d.min(308) as i32);
            let scaled = x * factor;
            if scaled.is_finite() {
                scaled.trunc() / factor
            } else {
                x
            }
        } else {
            let shift = d.unsigned_abs();
            if shift > 308 {
                0.0
            } else {
                let factor = 10f64.powi(shift as i32);
                (x / factor).trunc() * factor
            }
        };
        Ok(Some(if res == 0.0 { 0.0 } else { res }))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("RAND", 0, nondet, |_| {
        let u = det_vfs::next_random_u64() >> 11;
        Ok((u as f64) * (1.0 / ((1u64 << 53) as f64)))
    })
    .map_err(map_sqlite_err)?;
    conn.create_scalar_function("RAND", 1, det, |ctx| {
        let seed = value_as_opt_i64(ctx.get_raw(0)).unwrap_or(0) as u64;
        // SplitMix64 single step for reproducible seeded RAND(N)
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Ok(((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64)))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("UUID", 0, nondet, |_| {
        let hi = det_vfs::next_random_u64().to_be_bytes();
        let lo = det_vfs::next_random_u64().to_be_bytes();
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&hi);
        b[8..].copy_from_slice(&lo);
        // Set RFC 4122 version 4 and variant bits
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Ok(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        ))
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("UUID_SHORT", 0, nondet, |_| {
        Ok((det_vfs::next_random_u64() & i64::MAX as u64) as i64)
    })
    .map_err(map_sqlite_err)?;

    let ver = concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION")).to_string();
    conn.create_scalar_function("VERSION", 0, det, move |_| Ok(ver.clone()))
        .map_err(map_sqlite_err)?;
    Ok(())
}

/// Pure-Rust RFC 1321 MD5 implementation (avoids adding an extra crate dependency).
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        register_mysql_compat_functions(&conn).unwrap();
        conn
    }

    #[test]
    fn datetime_functions_and_deterministic_clock() {
        let conn = test_conn();
        // Fixed wall clock: 2026-04-15 14:05:09.123 UTC
        let fixed_ms = NaiveDate::from_ymd_opt(2026, 4, 15)
            .unwrap()
            .and_hms_milli_opt(14, 5, 9, 123)
            .unwrap()
            .and_utc()
            .timestamp_millis();

        det_vfs::with_deterministic_context(fixed_ms, 42, || {
            let now: String = conn.query_row("SELECT NOW()", [], |r| r.get(0)).unwrap();
            assert_eq!(now, "2026-04-15 14:05:09");
            let now3: String = conn.query_row("SELECT NOW(3)", [], |r| r.get(0)).unwrap();
            assert_eq!(now3, "2026-04-15 14:05:09.123");
            let cd: String = conn.query_row("SELECT CURDATE()", [], |r| r.get(0)).unwrap();
            assert_eq!(cd, "2026-04-15");
            let ct: String = conn.query_row("SELECT CURTIME()", [], |r| r.get(0)).unwrap();
            assert_eq!(ct, "14:05:09");
            let uts: i64 = conn
                .query_row("SELECT UNIX_TIMESTAMP()", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uts, fixed_ms / 1000);
        });

        let ts: i64 = conn
            .query_row("SELECT UNIX_TIMESTAMP('2026-04-15 14:05:09')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ts, fixed_ms / 1000);
        let from_ts: String = conn
            .query_row("SELECT FROM_UNIXTIME(?)", [ts], |r| r.get(0))
            .unwrap();
        assert_eq!(from_ts, "2026-04-15 14:05:09");
        let from_ts_fmt: String = conn
            .query_row("SELECT FROM_UNIXTIME(?, '%Y/%m/%d %H:%i')", [ts], |r| r.get(0))
            .unwrap();
        assert_eq!(from_ts_fmt, "2026/04/15 14:05");

        let df: String = conn
            .query_row(
                "SELECT DATE_FORMAT('2026-04-15 14:05:09', '%Y-%y-%m-%c-%d-%e %H:%k:%h:%l:%i:%s %p %W %a %M %b %w %j %T %r %%')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(df.starts_with("2026-26-04-4-15-15 14:14:02:2:05:09 PM Wednesday Wed April Apr 3 105 14:05:09 02:05:09 PM %"));

        let parsed: String = conn
            .query_row(
                "SELECT STR_TO_DATE('15/04/2026 14:05:09', '%d/%m/%Y %H:%i:%s')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(parsed, "2026-04-15 14:05:09");
        let parsed_date: String = conn
            .query_row("SELECT STR_TO_DATE('2026-04-15', '%Y-%m-%d')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(parsed_date, "2026-04-15");

        let diff: i64 = conn
            .query_row("SELECT DATEDIFF('2026-04-20 23:00:00', '2026-04-15 01:00:00')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(diff, 5);

        let td_day: i64 = conn
            .query_row("SELECT TIMESTAMPDIFF('DAY', '2026-01-01', '2026-01-11')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(td_day, 10);
        let td_month: i64 = conn
            .query_row("SELECT TIMESTAMPDIFF('MONTH', '2025-01-31', '2026-04-15')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(td_month, 14);
        let td_year: i64 = conn
            .query_row("SELECT TIMESTAMPDIFF('YEAR', '2020-05-01', '2026-04-15')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(td_year, 5);

        let parts: (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, String) = conn
            .query_row(
                "SELECT YEAR('2026-04-15 14:05:09'), MONTH('2026-04-15'), DAY('2026-04-15'), \
                 HOUR('14:05:09'), MINUTE('14:05:09'), SECOND('14:05:09'), \
                 DAYOFWEEK('2026-04-15'), WEEKDAY('2026-04-15'), DAYOFYEAR('2026-04-15'), \
                 QUARTER('2026-04-15'), LAST_DAY('2024-02-10')",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                },
            )
            .unwrap();
        // 2026-04-15 is Wednesday -> DAYOFWEEK=4 (Sun=1), WEEKDAY=2 (Mon=0)
        assert_eq!(parts, (2026, 4, 15, 14, 5, 9, 4, 2, 105, 2, "2024-02-29".to_string()));

        // NULL propagation
        let null_df: Option<String> = conn
            .query_row("SELECT DATE_FORMAT(NULL, '%Y')", [], |r| r.get(0))
            .unwrap();
        assert!(null_df.is_none());
    }

    #[test]
    fn string_and_control_functions() {
        let conn = test_conn();
        let if_int: i64 = conn.query_row("SELECT IF(1, 10, 20)", [], |r| r.get(0)).unwrap();
        assert_eq!(if_int, 10);
        let if_str: String = conn.query_row("SELECT IF(0, 'yes', 'no')", [], |r| r.get(0)).unwrap();
        assert_eq!(if_str, "no");
        let if_null: String = conn.query_row("SELECT IF(NULL, 'a', 'b')", [], |r| r.get(0)).unwrap();
        assert_eq!(if_null, "b");

        let g: i64 = conn.query_row("SELECT GREATEST(3, 9, 5)", [], |r| r.get(0)).unwrap();
        assert_eq!(g, 9);
        let l: i64 = conn.query_row("SELECT LEAST(3, 9, 5)", [], |r| r.get(0)).unwrap();
        assert_eq!(l, 3);
        let g_null: Option<i64> = conn.query_row("SELECT GREATEST(3, NULL, 5)", [], |r| r.get(0)).unwrap();
        assert!(g_null.is_none());
        let g_str: String = conn.query_row("SELECT GREATEST('apple', 'pear', 'banana')", [], |r| r.get(0)).unwrap();
        assert_eq!(g_str, "pear");

        let fld: i64 = conn.query_row("SELECT FIELD('B', 'a', 'b', 'c')", [], |r| r.get(0)).unwrap();
        assert_eq!(fld, 2);
        let fld_num: i64 = conn.query_row("SELECT FIELD(20, 10, 20, 30)", [], |r| r.get(0)).unwrap();
        assert_eq!(fld_num, 2);
        let elt: String = conn.query_row("SELECT ELT(2, 'x', 'y', 'z')", [], |r| r.get(0)).unwrap();
        assert_eq!(elt, "y");
        let elt_oob: Option<String> = conn.query_row("SELECT ELT(9, 'x', 'y')", [], |r| r.get(0)).unwrap();
        assert!(elt_oob.is_none());

        let (left, right, mid1, mid2, mid_neg): (String, String, String, String, String) = conn
            .query_row(
                "SELECT LEFT('你好世界', 2), RIGHT('你好世界', 2), MID('abcdef', 2, 3), MID('abcdef', 3), MID('abcdef', -2, 2)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!((left.as_str(), right.as_str(), mid1.as_str(), mid2.as_str(), mid_neg.as_str()), ("你好", "世界", "bcd", "cdef", "ef"));

        let (loc1, loc2, fis): (i64, i64, i64) = conn
            .query_row(
                "SELECT LOCATE('bar', 'foobarbar'), LOCATE('bar', 'foobarbar', 5), FIND_IN_SET('b', 'a,b,c')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((loc1, loc2, fis), (4, 7, 2));

        let (lp, rp, rep, rev, sp, clen, asc): (String, String, String, String, String, i64, i64) = conn
            .query_row(
                "SELECT LPAD('7', 4, '0'), RPAD('hi', 5, '!'), REPEAT('ab', 3), REVERSE('你好'), SPACE(3), CHAR_LENGTH('你好a'), ASCII('A')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        assert_eq!((lp.as_str(), rp.as_str(), rep.as_str(), rev.as_str(), sp.as_str(), clen, asc), ("0007", "hi!!!", "ababab", "好你", "   ", 3, 65));

        let (si_pos, si_neg): (String, String) = conn
            .query_row(
                "SELECT SUBSTRING_INDEX('a.b.c.d', '.', 2), SUBSTRING_INDEX('a.b.c.d', '.', -2)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((si_pos.as_str(), si_neg.as_str()), ("a.b", "c.d"));
    }

    #[test]
    fn regex_crypto_net_math_and_deterministic_rng() {
        let conn = test_conn();
        let rx_op: i64 = conn.query_row("SELECT 'Hello123' REGEXP '^[a-z]+[0-9]+$'", [], |r| r.get(0)).unwrap();
        assert_eq!(rx_op, 1);
        let rx_cs: i64 = conn.query_row("SELECT REGEXP_LIKE('Hello', '^hello$', 'c')", [], |r| r.get(0)).unwrap();
        assert_eq!(rx_cs, 0);
        let rx_ci: i64 = conn.query_row("SELECT REGEXP_LIKE('Hello', '^hello$', 'i')", [], |r| r.get(0)).unwrap();
        assert_eq!(rx_ci, 1);
        let rx_rep: String = conn.query_row("SELECT REGEXP_REPLACE('a1b2c3', '[0-9]+', 'X')", [], |r| r.get(0)).unwrap();
        assert_eq!(rx_rep, "aXbXcX");
        let rx_sub: String = conn.query_row("SELECT REGEXP_SUBSTR('order-42-ok', '[0-9]+')", [], |r| r.get(0)).unwrap();
        assert_eq!(rx_sub, "42");
        // Invalid match_type surfaces explicit error
        assert!(conn.query_row::<i64, _, _>("SELECT REGEXP_LIKE('a', 'a', 'z')", [], |r| r.get(0)).is_err());

        // RFC 1321 MD5 & NIST SHA1/SHA2 test vectors
        let (md5_empty, md5_abc, sha1_abc, sha256_abc, sha512_len, sha_bad): (String, String, String, String, i64, Option<String>) = conn
            .query_row(
                "SELECT MD5(''), MD5('abc'), SHA1('abc'), SHA2('abc', 256), LENGTH(SHA2('abc', 512)), SHA2('abc', 999)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!(md5_empty, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_abc, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(sha1_abc, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha256_abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha512_len, 128);
        assert!(sha_bad.is_none());

        let (aton, ntoa, bad_ip): (i64, String, Option<i64>) = conn
            .query_row(
                "SELECT INET_ATON('10.0.5.9'), INET_NTOA(167773449), INET_ATON('not-an-ip')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(aton, 167773449);
        assert_eq!(ntoa, "10.0.5.9");
        assert!(bad_ip.is_none());

        let (t1, t2): (f64, f64) = conn
            .query_row("SELECT TRUNCATE(1.999, 1), TRUNCATE(122, -2)", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert!((t1 - 1.9).abs() < 1e-9);
        assert!((t2 - 100.0).abs() < 1e-9);

        // Deterministic RAND() & UUID() replay identically under identical Raft seed
        let (u1, r1) = det_vfs::with_deterministic_context(0, 777, || {
            let u: String = conn.query_row("SELECT UUID()", [], |r| r.get(0)).unwrap();
            let r: f64 = conn.query_row("SELECT RAND()", [], |r| r.get(0)).unwrap();
            (u, r)
        });
        let (u2, r2) = det_vfs::with_deterministic_context(0, 777, || {
            let u: String = conn.query_row("SELECT UUID()", [], |r| r.get(0)).unwrap();
            let r: f64 = conn.query_row("SELECT RAND()", [], |r| r.get(0)).unwrap();
            (u, r)
        });
        assert_eq!(u1, u2);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "4");
        assert!((r1 - r2).abs() < f64::EPSILON);
        assert!((0.0..1.0).contains(&r1));
        let seeded1: f64 = conn.query_row("SELECT RAND(42)", [], |r| r.get(0)).unwrap();
        let seeded2: f64 = conn.query_row("SELECT RAND(42)", [], |r| r.get(0)).unwrap();
        assert!((seeded1 - seeded2).abs() < f64::EPSILON);

        // Additional boundary, NULL, and error branches across UDFs
        let us: i64 = conn.query_row("SELECT UUID_SHORT()", [], |r| r.get(0)).unwrap();
        assert!(us >= 0);
        let (s224, s384, s0): (i64, i64, i64) = conn
            .query_row(
                "SELECT LENGTH(SHA2('abc', 224)), LENGTH(SHA2('abc', 384)), LENGTH(SHA2('abc', 0))",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((s224, s384, s0), (56, 96, 64));
        let bad_ntoa: Option<String> = conn.query_row("SELECT INET_NTOA(-1)", [], |r| r.get(0)).unwrap();
        assert!(bad_ntoa.is_none());
        let rl2: i64 = conn.query_row("SELECT REGEXP_LIKE('Hello', '^hel')", [], |r| r.get(0)).unwrap();
        assert_eq!(rl2, 1);
        let rl_mn: i64 = conn
            .query_row("SELECT REGEXP_LIKE('a\nb', '^a.b$', 'mn')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rl_mn, 1);

        let (lc, uc, lpad_trunc, lpad_neg, lpad_empty, si0): (String, String, String, Option<String>, Option<String>, String) = conn
            .query_row(
                "SELECT LCASE('AbC'), UCASE('AbC'), LPAD('abcdef', 3, '0'), LPAD('a', -1, '0'), LPAD('a', 4, ''), SUBSTRING_INDEX('a.b', '.', 0)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!((lc.as_str(), uc.as_str(), lpad_trunc.as_str(), si0.as_str()), ("abc", "ABC", "abc", ""));
        assert!(lpad_neg.is_none() && lpad_empty.is_none());

        let (td_sec, td_min, td_hr, td_wk, td_q, td_bad, dec_last, bad_str_dt): (i64, i64, i64, i64, i64, Option<i64>, String, Option<String>) = conn
            .query_row(
                "SELECT TIMESTAMPDIFF('SECOND', '2026-01-01 00:00:00', '2026-01-01 00:01:30'), \
                        TIMESTAMPDIFF('MINUTE', '2026-01-01 00:00:00', '2026-01-01 02:00:00'), \
                        TIMESTAMPDIFF('HOUR', '2026-01-01 00:00:00', '2026-01-02 00:00:00'), \
                        TIMESTAMPDIFF('WEEK', '2026-01-01', '2026-01-22'), \
                        TIMESTAMPDIFF('QUARTER', '2025-01-01', '2026-01-01'), \
                        TIMESTAMPDIFF('BOGUS', '2026-01-01', '2026-01-02'), \
                        LAST_DAY('2026-12-05'), \
                        STR_TO_DATE('not-a-date', '%Y-%m-%d')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
            )
            .unwrap();
        assert_eq!((td_sec, td_min, td_hr, td_wk, td_q), (90, 120, 24, 3, 4));
        assert!(td_bad.is_none() && bad_str_dt.is_none());
        assert_eq!(dec_last, "2026-12-31");

        // Variadic arity errors and NULL/not-found branches
        assert!(conn.query_row::<i64, _, _>("SELECT GREATEST(1)", [], |r| r.get(0)).is_err());
        assert!(conn.query_row::<i64, _, _>("SELECT LEAST(1)", [], |r| r.get(0)).is_err());
        assert!(conn.query_row::<i64, _, _>("SELECT FIELD(1)", [], |r| r.get(0)).is_err());
        assert!(conn.query_row::<String, _, _>("SELECT ELT(1)", [], |r| r.get(0)).is_err());
        let f_null: i64 = conn.query_row("SELECT FIELD(NULL, 'a', 'b')", [], |r| r.get(0)).unwrap();
        let f_miss: i64 = conn.query_row("SELECT FIELD('z', NULL, 'a', 'b')", [], |r| r.get(0)).unwrap();
        assert_eq!((f_null, f_miss), (0, 0));
    }

    #[test]
    fn mysql_udfs_overflow_oom_and_semantic_edge_cases() {
        let conn = Connection::open_in_memory().unwrap();
        register_mysql_compat_functions(&conn).unwrap();

        // 1. REGEXP_REPLACE must reject unbounded amplification (> 16 MiB)
        let rr_err = conn.query_row::<String, _, _>(
            "SELECT REGEXP_REPLACE(REPEAT('a', 5000), 'a', REPEAT('b', 10000))",
            [],
            |r| r.get(0),
        );
        assert!(
            rr_err.is_err(),
            "REGEXP_REPLACE must fail fast when output exceeds size limit"
        );

        // 2. TRUNCATE with i64::MIN and large positive scale must not panic or return Inf
        let t_min: f64 = conn
            .query_row("SELECT TRUNCATE(123.45, -9223372036854775808)", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(t_min, 0.0);
        let t_big: f64 = conn
            .query_row("SELECT TRUNCATE(1e10, 300)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(t_big, 1e10);

        // 3. STR_TO_DATE with %f microseconds and time-only format
        let dt_us: Option<String> = conn
            .query_row(
                "SELECT STR_TO_DATE('2026-04-15 14:05:09.123456', '%Y-%m-%d %H:%i:%s.%f')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(dt_us.is_some(), "STR_TO_DATE with %f must parse successfully");
        let tm_only: Option<String> = conn
            .query_row("SELECT STR_TO_DATE('14:05:09', '%H:%i:%s')", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(tm_only.as_deref(), Some("14:05:09"));

        // 4. IF() text truthiness aligns with MySQL/SQLite numeric prefix coercion
        let (if_zero_f, if_abc, if_1abc): (String, String, String) = conn
            .query_row(
                "SELECT IF('0.0', 'y', 'n'), IF('abc', 'y', 'n'), IF('1abc', 'y', 'n')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((if_zero_f.as_str(), if_abc.as_str(), if_1abc.as_str()), ("n", "n", "y"));

        // 5. GREATEST / LEAST / FIELD preserve exact 64-bit integer precision & exact float equality
        let g_i64: i64 = conn
            .query_row(
                "SELECT GREATEST(9007199254740992, 9007199254740993)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(g_i64, 9007199254740993);
        let (f_i64, f_eps): (i64, i64) = conn
            .query_row(
                "SELECT FIELD(9007199254740992, 9007199254740993), FIELD(1e-16, 0.0)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((f_i64, f_eps), (0, 0));

        // 6. FROM_UNIXTIME('NaN') / SPACE('inf') return NULL; DATE_FORMAT %u uses 00..53
        let nan_ts: Option<String> = conn
            .query_row("SELECT FROM_UNIXTIME('NaN')", [], |r| r.get(0))
            .unwrap();
        assert!(nan_ts.is_none());
        let inf_sp: Option<String> = conn
            .query_row("SELECT SPACE('inf')", [], |r| r.get(0))
            .unwrap();
        assert!(inf_sp.is_none());
        let wk_u: String = conn
            .query_row("SELECT DATE_FORMAT('2023-01-01', '%u')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(wk_u, "00");

        // 7. DATE_FORMAT %u follows MySQL WEEK(date, 1) (Monday-first, >= 4 days in year -> Week 1)
        let (wk_2026_jan1, wk_2026_jun15, wk_2027_jan1, wk_2027_jan4): (String, String, String, String) = conn
            .query_row(
                "SELECT DATE_FORMAT('2026-01-01', '%u'), DATE_FORMAT('2026-06-15', '%u'), \
                        DATE_FORMAT('2027-01-01', '%u'), DATE_FORMAT('2027-01-04', '%u')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (wk_2026_jan1.as_str(), wk_2026_jun15.as_str(), wk_2027_jan1.as_str(), wk_2027_jan4.as_str()),
            ("01", "25", "00", "01")
        );

        // 8. FIELD(-0.0, 0.0) must treat -0.0 and +0.0 as equal (1-based index = 1)
        let f_neg_zero: i64 = conn
            .query_row("SELECT FIELD(-0.0, 0.0)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(f_neg_zero, 1);

        // 9. REGEXP_REPLACE single-match capture expansion must check budget incrementally (no OOM)
        let single_expand_err = conn.query_row::<String, _, _>(
            "SELECT REGEXP_REPLACE(REPEAT('a', 100000), '.*', REPEAT('$0', 5000))",
            [],
            |r| r.get(0),
        );
        assert!(
            single_expand_err.is_err(),
            "REGEXP_REPLACE must reject oversized single-match $0 expansion without allocating 500 MB"
        );
        // Normal capture group syntax ($0, $1, ${1}, $name, ${name}, $$) must keep working
        let expanded_ok: String = conn
            .query_row(
                "SELECT REGEXP_REPLACE('foo-123', '(?P<w>[a-z]+)-([0-9]+)', '$$:${w}:${2}:$1:$0')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(expanded_ok, "$:foo:123:foo:foo-123");
    }
}
