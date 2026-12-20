use super::{to_arrays, value_as_string};
use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};
use datafusion::arrow::array::{ArrayRef, Int64Array, StringBuilder};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, TypeSignature, Volatility,
};
use std::sync::Arc;

fn add_sqlite_months(dt: NaiveDateTime, delta_months: i64) -> Option<NaiveDateTime> {
    let total_months = (dt.year() as i64)
        .checked_mul(12)?
        .checked_add(dt.month0() as i64)?
        .checked_add(delta_months)?;
    let new_year = i32::try_from(total_months.div_euclid(12)).ok()?;
    let new_month = (total_months.rem_euclid(12) + 1) as u32;
    let first = NaiveDate::from_ymd_opt(new_year, new_month, 1)?;
    let normalized = first.checked_add_signed(chrono::Duration::days(dt.day() as i64 - 1))?;
    Some(normalized.and_time(dt.time()))
}

fn apply_datetime_modifier(dt: NaiveDateTime, modifier: &str) -> DfResult<Option<NaiveDateTime>> {
    let lower = modifier.trim().to_ascii_lowercase();
    match lower.as_str() {
        "unixepoch" | "auto" => Ok(Some(dt)),
        "start of day" => Ok(dt.date().and_hms_opt(0, 0, 0)),
        "start of month" => Ok(NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))),
        "start of year" => Ok(NaiveDate::from_ymd_opt(dt.year(), 1, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))),
        _ => {
            let parts: Vec<&str> = lower.split_whitespace().collect();
            if parts.len() == 2
                && let Ok(val) = parts[0].parse::<i64>()
            {
                let next = match parts[1] {
                    "day" | "days" => chrono::TimeDelta::try_days(val)
                        .and_then(|d| dt.checked_add_signed(d)),
                    "hour" | "hours" => chrono::TimeDelta::try_hours(val)
                        .and_then(|d| dt.checked_add_signed(d)),
                    "minute" | "minutes" => chrono::TimeDelta::try_minutes(val)
                        .and_then(|d| dt.checked_add_signed(d)),
                    "second" | "seconds" => chrono::TimeDelta::try_seconds(val)
                        .and_then(|d| dt.checked_add_signed(d)),
                    "month" | "months" => add_sqlite_months(dt, val),
                    "year" | "years" => val.checked_mul(12).and_then(|m| add_sqlite_months(dt, m)),
                    _ => {
                        return Err(DataFusionError::Execution(format!(
                            "unsupported SQLite datetime modifier '{modifier}'"
                        )));
                    }
                };
                return Ok(next);
            }
            Err(DataFusionError::Execution(format!(
                "unsupported SQLite datetime modifier '{modifier}'"
            )))
        }
    }
}

fn parse_sqlite_datetime(input: &str, modifiers: &[&str]) -> DfResult<Option<NaiveDateTime>> {
    let trimmed = input.trim();
    let has_unixepoch = modifiers.iter().any(|m| m.eq_ignore_ascii_case("unixepoch"));

    let mut dt = if trimmed.eq_ignore_ascii_case("now") {
        if has_unixepoch {
            return Ok(None);
        }
        chrono::Utc::now().naive_utc()
    } else if has_unixepoch {
        let Ok(secs) = trimmed.parse::<f64>() else {
            return Ok(None);
        };
        if !secs.is_finite() {
            return Ok(None);
        }
        let floor_s = secs.floor();
        if floor_s < (i64::MIN as f64) || floor_s >= (i64::MAX as f64) {
            return Ok(None);
        }
        let mut whole = floor_s as i64;
        let mut nanos = ((secs - floor_s) * 1e9).round() as u32;
        if nanos >= 1_000_000_000 {
            whole = whole.saturating_add(1);
            nanos -= 1_000_000_000;
        }
        let Some(d) = chrono::DateTime::from_timestamp(whole, nanos) else {
            return Ok(None);
        };
        d.naive_utc()
    } else if let Ok(d) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f") {
        d
    } else if let Ok(d) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        d
    } else if let Ok(d) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M") {
        d
    } else if let Ok(d) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M") {
        d
    } else if let Ok(d) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let Some(dt) = d.and_hms_opt(0, 0, 0) else {
            return Ok(None);
        };
        dt
    } else if let Ok(r) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        r.naive_utc()
    } else if let Ok(r) = chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f%#z") {
        r.naive_utc()
    } else if let Ok(r) = chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f%#z") {
        r.naive_utc()
    } else if let Ok(r) = chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M%#z") {
        r.naive_utc()
    } else if let Ok(r) = chrono::DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M%#z") {
        r.naive_utc()
    } else if trimmed.parse::<f64>().is_ok() {
        return Err(DataFusionError::Execution(
            "numeric datetime without 'unixepoch' routed to SQLite".to_string(),
        ));
    } else if trimmed.contains(':') && trimmed.len() <= 16 {
        return Err(DataFusionError::Execution(
            "time-only SQLite datetime string routed to SQLite".to_string(),
        ));
    } else {
        return Ok(None);
    };

    for m in modifiers {
        let Some(next) = apply_datetime_modifier(dt, m)? else {
            return Ok(None);
        };
        dt = next;
    }
    Ok(Some(dt))
}

fn collect_row_modifiers(mod_arrays: &[ArrayRef], row: usize) -> Option<Vec<String>> {
    let mut mod_strings = Vec::with_capacity(mod_arrays.len());
    for a in mod_arrays {
        mod_strings.push(value_as_string(a, row)?);
    }
    Some(mod_strings)
}

fn format_sqlite_strftime(fmt: &str, dt: NaiveDateTime) -> DfResult<String> {
    let mut out = String::with_capacity(fmt.len() + 8);
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{:04}", dt.year())),
            Some('m') => out.push_str(&format!("{:02}", dt.month())),
            Some('d') => out.push_str(&format!("{:02}", dt.day())),
            Some('H') => out.push_str(&format!("{:02}", dt.hour())),
            Some('M') => out.push_str(&format!("{:02}", dt.minute())),
            Some('S') => out.push_str(&format!("{:02}", dt.second())),
            Some('f') => out.push_str(&format!(
                "{:02}.{:03}",
                dt.second(),
                dt.nanosecond() / 1_000_000
            )),
            Some('w') => out.push_str(&format!("{}", dt.weekday().num_days_from_sunday())),
            Some('j') => out.push_str(&format!("{:03}", dt.ordinal())),
            Some('W') => {
                // SQLite %W: Monday-based week of year 00..=53 (days before first Monday are 00)
                let week_mon = (dt.ordinal0() + 7 - dt.weekday().num_days_from_monday()) / 7;
                out.push_str(&format!("{week_mon:02}"));
            }
            Some('s') => out.push_str(&format!("{}", dt.and_utc().timestamp())),
            Some('F') => out.push_str(&format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day())),
            Some('T') => out.push_str(&format!("{:02}:{:02}:{:02}", dt.hour(), dt.minute(), dt.second())),
            Some('%') => out.push('%'),
            Some(other) => {
                return Err(DataFusionError::Execution(format!(
                    "unsupported SQLite strftime specifier '%{other}'"
                )));
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct StrftimeUdf {
    sig: Signature,
}

impl StrftimeUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Stable),
        }
    }
}

impl ScalarUDFImpl for StrftimeUdf {
    fn name(&self) -> &str {
        "strftime"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.len() < 2 {
            return Err(DataFusionError::Execution(
                "strftime requires at least 2 arguments".to_string(),
            ));
        }
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(fmt), Some(ts), Some(mod_strings)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
                collect_row_modifiers(&arrays[2..], row),
            ) else {
                b.append_null();
                continue;
            };
            let mods: Vec<&str> = mod_strings.iter().map(String::as_str).collect();
            if let Some(dt) = parse_sqlite_datetime(&ts, &mods)? {
                b.append_value(format_sqlite_strftime(&fmt, dt)?);
            } else {
                b.append_null();
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DateFuncUdf {
    func_name: &'static str,
    sig: Signature,
}

impl DateFuncUdf {
    pub(super) fn new(func_name: &'static str) -> Self {
        Self {
            func_name,
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Stable),
        }
    }
}

impl ScalarUDFImpl for DateFuncUdf {
    fn name(&self) -> &str {
        self.func_name
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let fmt = match self.func_name {
            "date" => "%Y-%m-%d",
            "time" => "%H:%M:%S",
            _ => "%Y-%m-%d %H:%M:%S",
        };
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() {
            let now = chrono::Utc::now().naive_utc();
            return Ok(ColumnarValue::Scalar(ScalarValue::Utf8(Some(
                format_sqlite_strftime(fmt, now)?,
            ))));
        }
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let (Some(ts), Some(mod_strings)) = (
                value_as_string(&arrays[0], row),
                collect_row_modifiers(&arrays[1..], row),
            ) else {
                b.append_null();
                continue;
            };
            let mods: Vec<&str> = mod_strings.iter().map(String::as_str).collect();
            if let Some(dt) = parse_sqlite_datetime(&ts, &mods)? {
                b.append_value(format_sqlite_strftime(fmt, dt)?);
            } else {
                b.append_null();
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct UnixEpochUdf {
    sig: Signature,
}

impl UnixEpochUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Stable),
        }
    }
}

impl ScalarUDFImpl for UnixEpochUdf {
    fn name(&self) -> &str {
        "unixepoch"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() {
            let now = chrono::Utc::now().timestamp();
            return Ok(ColumnarValue::Scalar(ScalarValue::Int64(Some(now))));
        }
        let n = arrays[0].len();
        let mut vals = Vec::with_capacity(n);
        for row in 0..n {
            let (Some(ts), Some(mod_strings)) = (
                value_as_string(&arrays[0], row),
                collect_row_modifiers(&arrays[1..], row),
            ) else {
                vals.push(None);
                continue;
            };
            let mods: Vec<&str> = mod_strings.iter().map(String::as_str).collect();
            vals.push(parse_sqlite_datetime(&ts, &mods)?.map(|dt| dt.and_utc().timestamp()));
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(vals))))
    }
}
