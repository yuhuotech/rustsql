use super::{to_arrays, value_as_f64, value_as_i64, value_as_string};
use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use datafusion::arrow::array::{BooleanBuilder, Float64Builder, Int64Builder, StringBuilder};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, TypeSignature, Volatility,
};
use regex::Regex;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Date / DateTime parsing & arithmetic helpers (Doris / MySQL exact semantics)
// ---------------------------------------------------------------------------

/// Parsed date/datetime preserving whether the input was date-only (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy)]
struct ParsedDorisDateTime {
    dt: NaiveDateTime,
    is_date_only: bool,
}

fn parse_doris_datetime(raw: &str) -> Option<ParsedDorisDateTime> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() == 10 && let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(ParsedDorisDateTime {
            dt: d.and_hms_opt(0, 0, 0)?,
            is_date_only: true,
        });
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return Some(ParsedDorisDateTime {
            dt,
            is_date_only: false,
        });
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(ParsedDorisDateTime {
            dt,
            is_date_only: false,
        });
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M") {
        return Some(ParsedDorisDateTime {
            dt,
            is_date_only: false,
        });
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M") {
        return Some(ParsedDorisDateTime {
            dt,
            is_date_only: false,
        });
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(ParsedDorisDateTime {
            dt: d.and_hms_opt(0, 0, 0)?,
            is_date_only: true,
        });
    }
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit())
        && let Ok(d) = NaiveDate::parse_from_str(s, "%Y%m%d")
    {
        return Some(ParsedDorisDateTime {
            dt: d.and_hms_opt(0, 0, 0)?,
            is_date_only: true,
        });
    }
    if let Ok(r) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(ParsedDorisDateTime {
            dt: r.naive_utc(),
            is_date_only: false,
        });
    }
    None
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let next_m = if month == 12 { 1 } else { month + 1 };
    let next_y = if month == 12 { year + 1 } else { year };
    NaiveDate::from_ymd_opt(next_y, next_m, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

/// MySQL / Doris month addition clamps end-of-month (e.g. `2026-01-31 + 1 MONTH = 2026-02-28`).
fn add_mysql_months(dt: NaiveDateTime, delta_months: i64) -> Option<NaiveDateTime> {
    let total = (dt.year() as i64)
        .checked_mul(12)?
        .checked_add(dt.month0() as i64)?
        .checked_add(delta_months)?;
    let new_year = i32::try_from(total.div_euclid(12)).ok()?;
    let new_month = (total.rem_euclid(12) + 1) as u32;
    let max_day = days_in_month(new_year, new_month);
    let new_day = dt.day().min(max_day);
    let d = NaiveDate::from_ymd_opt(new_year, new_month, new_day)?;
    Some(d.and_time(dt.time()))
}

fn format_mysql_date(d: NaiveDate) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day())
}

fn format_mysql_datetime(dt: NaiveDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn format_mysql_pattern(fmt: &str, dt: NaiveDateTime) -> String {
    const WEEKDAYS_LONG: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const WEEKDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS_LONG: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    const MONTHS_SHORT: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let mut out = String::with_capacity(fmt.len() + 12);
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{:04}", dt.year())),
            Some('y') => out.push_str(&format!("{:02}", dt.year().rem_euclid(100))),
            Some('m') => out.push_str(&format!("{:02}", dt.month())),
            Some('c') => out.push_str(&format!("{}", dt.month())),
            Some('d') => out.push_str(&format!("{:02}", dt.day())),
            Some('e') => out.push_str(&format!("{}", dt.day())),
            Some('H') => out.push_str(&format!("{:02}", dt.hour())),
            Some('k') => out.push_str(&format!("{}", dt.hour())),
            Some('h') | Some('I') => {
                let h12 = match dt.hour() % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&format!("{h12:02}"));
            }
            Some('l') => {
                let h12 = match dt.hour() % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&format!("{h12}"));
            }
            Some('i') => out.push_str(&format!("{:02}", dt.minute())),
            Some('s') | Some('S') => out.push_str(&format!("{:02}", dt.second())),
            Some('f') => out.push_str(&format!("{:06}", dt.nanosecond() / 1_000)),
            Some('T') => out.push_str(&format!(
                "{:02}:{:02}:{:02}",
                dt.hour(),
                dt.minute(),
                dt.second()
            )),
            Some('r') => {
                let h12 = match dt.hour() % 12 {
                    0 => 12,
                    v => v,
                };
                let ampm = if dt.hour() < 12 { "AM" } else { "PM" };
                out.push_str(&format!(
                    "{h12:02}:{:02}:{:02} {ampm}",
                    dt.minute(),
                    dt.second()
                ));
            }
            Some('p') => out.push_str(if dt.hour() < 12 { "AM" } else { "PM" }),
            Some('w') => out.push_str(&format!("{}", dt.weekday().num_days_from_sunday())),
            Some('W') => out.push_str(WEEKDAYS_LONG[dt.weekday().num_days_from_sunday() as usize]),
            Some('a') => out.push_str(WEEKDAYS_SHORT[dt.weekday().num_days_from_sunday() as usize]),
            Some('M') => out.push_str(MONTHS_LONG[dt.month0() as usize]),
            Some('b') => out.push_str(MONTHS_SHORT[dt.month0() as usize]),
            Some('j') => out.push_str(&format!("{:03}", dt.ordinal())),
            Some('%') => out.push('%'),
            Some(other) => out.push(other),
            None => out.push('%'),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// MYSQL_CONCAT(...) — MySQL / Doris NULL-propagating CONCAT
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct MysqlConcatUdf {
    sig: Signature,
}

impl MysqlConcatUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for MysqlConcatUdf {
    fn name(&self) -> &str {
        "mysql_concat"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        let mut buf = String::new();
        for row in 0..n {
            buf.clear();
            let mut is_null = false;
            for arr in &arrays {
                match value_as_string(arr, row) {
                    Some(s) => buf.push_str(&s),
                    None => {
                        is_null = true;
                        break;
                    }
                }
            }
            if is_null {
                b.append_null();
            } else {
                b.append_value(&buf);
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_DIV(a, b) — MySQL / Doris float `/` with NULL on divide-by-zero
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDivUdf {
    sig: Signature,
}

impl DorisDivUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisDivUdf {
    fn name(&self) -> &str {
        "doris_div"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Float64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Float64Builder::with_capacity(n);
        for row in 0..n {
            match (value_as_f64(&arrays[0], row), value_as_f64(&arrays[1], row)) {
                (Some(a), Some(d)) if d != 0.0 => {
                    let q = a / d;
                    if q.is_finite() {
                        b.append_value(q);
                    } else {
                        b.append_null();
                    }
                }
                _ => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_INT_DIV(a, b) — MySQL / Doris `a DIV b` truncating toward zero, NULL on /0
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisIntDivUdf {
    sig: Signature,
}

impl DorisIntDivUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisIntDivUdf {
    fn name(&self) -> &str {
        "doris_int_div"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            if let (Some(a), Some(d)) = (value_as_i64(&arrays[0], row), value_as_i64(&arrays[1], row))
            {
                if d == 0 {
                    b.append_null();
                } else {
                    match a.checked_div(d) {
                        Some(q) => b.append_value(q),
                        None => b.append_null(),
                    }
                }
            } else if let (Some(a), Some(d)) =
                (value_as_f64(&arrays[0], row), value_as_f64(&arrays[1], row))
            {
                if d == 0.0 {
                    b.append_null();
                } else {
                    let q = (a / d).trunc();
                    if q.is_finite() && q >= i64::MIN as f64 && q <= i64::MAX as f64 {
                        b.append_value(q as i64);
                    } else {
                        b.append_null();
                    }
                }
            } else {
                b.append_null();
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// LOCATE(substr, str [, pos]) — 1-based Unicode character position
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct LocateUdf {
    sig: Signature,
}

impl LocateUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for LocateUdf {
    fn name(&self) -> &str {
        "locate"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.len() < 2 || arrays.len() > 3 {
            return Err(DataFusionError::Execution(
                "locate requires 2 or 3 arguments".to_string(),
            ));
        }
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            let (Some(sub), Some(hay)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            let start_pos = if arrays.len() == 3 {
                match value_as_i64(&arrays[2], row) {
                    Some(p) => p,
                    None => {
                        b.append_null();
                        continue;
                    }
                }
            } else {
                1
            };
            if start_pos <= 0 {
                b.append_value(0);
                continue;
            }
            let start_char_idx = (start_pos - 1) as usize;
            let char_len = hay.chars().count();
            if sub.is_empty() {
                if start_char_idx <= char_len {
                    b.append_value(start_pos);
                } else {
                    b.append_value(0);
                }
                continue;
            }
            if start_char_idx >= char_len {
                b.append_value(0);
                continue;
            }
            let byte_off = hay
                .char_indices()
                .nth(start_char_idx)
                .map(|(idx, _)| idx)
                .unwrap_or(hay.len());
            if let Some(rel_byte) = hay[byte_off..].find(&sub) {
                let rel_chars = hay[byte_off..byte_off + rel_byte].chars().count();
                b.append_value((start_char_idx + rel_chars + 1) as i64);
            } else {
                b.append_value(0);
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// SUBSTRING_INDEX(str, delim, count) — positive and negative counts
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SubstringIndexUdf {
    sig: Signature,
}

impl SubstringIndexUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SubstringIndexUdf {
    fn name(&self) -> &str {
        "substring_index"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(s), Some(delim), Some(cnt)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
                value_as_i64(&arrays[2], row),
            ) else {
                b.append_null();
                continue;
            };
            if cnt == 0 || delim.is_empty() {
                b.append_value("");
                continue;
            }
            if cnt > 0 {
                let target = cnt as usize;
                let mut found = 0usize;
                let mut end = s.len();
                let mut pos = 0usize;
                while let Some(rel) = s[pos..].find(&delim) {
                    found += 1;
                    if found == target {
                        end = pos + rel;
                        break;
                    }
                    pos += rel + delim.len();
                }
                b.append_value(&s[..end]);
            } else {
                let target = cnt.unsigned_abs() as usize;
                let matches: Vec<usize> = s.match_indices(&delim).map(|(idx, _)| idx).collect();
                if matches.len() < target {
                    b.append_value(&s);
                } else {
                    let split_at = matches[matches.len() - target] + delim.len();
                    b.append_value(&s[split_at..]);
                }
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// FIND_IN_SET(str, strlist) — 1-based position in comma-delimited list
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct FindInSetUdf {
    sig: Signature,
}

impl FindInSetUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for FindInSetUdf {
    fn name(&self) -> &str {
        "find_in_set"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            let (Some(needle), Some(haystack)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            if needle.contains(',') || haystack.is_empty() {
                b.append_value(0);
                continue;
            }
            let pos = haystack
                .split(',')
                .position(|item| item == needle)
                .map(|i| (i + 1) as i64)
                .unwrap_or(0);
            b.append_value(pos);
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_REGEXP(str, pat) — Doris / MySQL `REGEXP` / `RLIKE` operator
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisRegexpUdf {
    sig: Signature,
}

impl DorisRegexpUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisRegexpUdf {
    fn name(&self) -> &str {
        "doris_regexp"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Boolean)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = BooleanBuilder::with_capacity(n);
        let mut cached: Option<(String, Regex)> = None;
        for row in 0..n {
            let (Some(s), Some(pat)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            let re = if cached.as_ref().is_some_and(|(p, _)| p == &pat) {
                &cached.as_ref().unwrap().1
            } else {
                let compiled = Regex::new(&pat).map_err(|e| {
                    DataFusionError::Execution(format!("invalid REGEXP pattern '{pat}': {e}"))
                })?;
                cached = Some((pat, compiled));
                &cached.as_ref().unwrap().1
            };
            b.append_value(re.is_match(&s));
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// REGEXP_EXTRACT(str, pat, idx) — Doris capture group extraction
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct RegexpExtractUdf {
    sig: Signature,
}

impl RegexpExtractUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for RegexpExtractUdf {
    fn name(&self) -> &str {
        "regexp_extract"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        let mut cached: Option<(String, Regex)> = None;
        for row in 0..n {
            let (Some(s), Some(pat), Some(grp_i64)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
                value_as_i64(&arrays[2], row),
            ) else {
                b.append_null();
                continue;
            };
            if grp_i64 < 0 {
                b.append_value("");
                continue;
            }
            let re = if cached.as_ref().is_some_and(|(p, _)| p == &pat) {
                &cached.as_ref().unwrap().1
            } else {
                let compiled = Regex::new(&pat).map_err(|e| {
                    DataFusionError::Execution(format!("invalid REGEXP_EXTRACT pattern '{pat}': {e}"))
                })?;
                cached = Some((pat, compiled));
                &cached.as_ref().unwrap().1
            };
            let val = re
                .captures(&s)
                .and_then(|caps| caps.get(grp_i64 as usize))
                .map(|m| m.as_str())
                .unwrap_or("");
            b.append_value(val);
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_REGEXP_REPLACE(str, pat, repl) — replaces ALL matches like Doris/MySQL
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisRegexpReplaceUdf {
    sig: Signature,
}

impl DorisRegexpReplaceUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisRegexpReplaceUdf {
    fn name(&self) -> &str {
        "doris_regexp_replace"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        let mut cached: Option<(String, Regex)> = None;
        for row in 0..n {
            let (Some(s), Some(pat), Some(rep)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
                value_as_string(&arrays[2], row),
            ) else {
                b.append_null();
                continue;
            };
            let re = if cached.as_ref().is_some_and(|(p, _)| p == &pat) {
                &cached.as_ref().unwrap().1
            } else {
                let compiled = Regex::new(&pat).map_err(|e| {
                    DataFusionError::Execution(format!("invalid REGEXP_REPLACE pattern '{pat}': {e}"))
                })?;
                cached = Some((pat, compiled));
                &cached.as_ref().unwrap().1
            };
            b.append_value(re.replace_all(&s, rep.as_str()).as_ref());
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DATE_FORMAT(expr, fmt) — Doris / MySQL DATE_FORMAT
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDateFormatUdf {
    sig: Signature,
}

impl DorisDateFormatUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisDateFormatUdf {
    fn name(&self) -> &str {
        "date_format"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(ts), Some(fmt)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            match parse_doris_datetime(&ts) {
                Some(p) => b.append_value(format_mysql_pattern(&fmt, p.dt)),
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_DATE_ADD(expr, amount, unit) — preserves DATE vs DATETIME format!
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDateAddUdf {
    sig: Signature,
}

impl DorisDateAddUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisDateAddUdf {
    fn name(&self) -> &str {
        "doris_date_add"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let (Some(ts), Some(delta), Some(unit_raw)) = (
                value_as_string(&arrays[0], row),
                value_as_i64(&arrays[1], row),
                value_as_string(&arrays[2], row),
            ) else {
                b.append_null();
                continue;
            };
            let Some(parsed) = parse_doris_datetime(&ts) else {
                b.append_null();
                continue;
            };
            let unit = unit_raw.trim().to_ascii_uppercase();
            let (next, date_unit) = match unit.as_str() {
                "SECOND" | "SECONDS" => (
                    chrono::TimeDelta::try_seconds(delta)
                        .and_then(|d| parsed.dt.checked_add_signed(d)),
                    false,
                ),
                "MINUTE" | "MINUTES" => (
                    chrono::TimeDelta::try_minutes(delta)
                        .and_then(|d| parsed.dt.checked_add_signed(d)),
                    false,
                ),
                "HOUR" | "HOURS" => (
                    chrono::TimeDelta::try_hours(delta)
                        .and_then(|d| parsed.dt.checked_add_signed(d)),
                    false,
                ),
                "DAY" | "DAYS" => (
                    chrono::TimeDelta::try_days(delta)
                        .and_then(|d| parsed.dt.checked_add_signed(d)),
                    true,
                ),
                "WEEK" | "WEEKS" => (
                    delta
                        .checked_mul(7)
                        .and_then(chrono::TimeDelta::try_days)
                        .and_then(|d| parsed.dt.checked_add_signed(d)),
                    true,
                ),
                "MONTH" | "MONTHS" => (add_mysql_months(parsed.dt, delta), true),
                "QUARTER" | "QUARTERS" => (
                    delta
                        .checked_mul(3)
                        .and_then(|m| add_mysql_months(parsed.dt, m)),
                    true,
                ),
                "YEAR" | "YEARS" => (
                    delta
                        .checked_mul(12)
                        .and_then(|m| add_mysql_months(parsed.dt, m)),
                    true,
                ),
                other => {
                    return Err(DataFusionError::Execution(format!(
                        "unsupported DATE_ADD/DATE_SUB unit '{other}'"
                    )));
                }
            };
            match next {
                Some(dt) if parsed.is_date_only && date_unit => {
                    b.append_value(format_mysql_date(dt.date()));
                }
                Some(dt) => {
                    b.append_value(format_mysql_datetime(dt));
                }
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DATEDIFF(d1, d2) — Doris / MySQL `(date(d1) - date(d2))` in days
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDateDiffUdf {
    sig: Signature,
}

impl DorisDateDiffUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisDateDiffUdf {
    fn name(&self) -> &str {
        "datediff"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            let (Some(s1), Some(s2)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            match (parse_doris_datetime(&s1), parse_doris_datetime(&s2)) {
                (Some(p1), Some(p2)) => {
                    b.append_value(p1.dt.date().signed_duration_since(p2.dt.date()).num_days());
                }
                _ => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// TIMESTAMPDIFF(unit, start_dt, end_dt) — Doris / MySQL exact truncation
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisTimestampDiffUdf {
    sig: Signature,
}

impl DorisTimestampDiffUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

fn mysql_month_diff(start: NaiveDateTime, end: NaiveDateTime) -> i64 {
    let mut months =
        (end.year() as i64 - start.year() as i64) * 12 + (end.month() as i64 - start.month() as i64);
    let cmp_day_time = (end.day(), end.time()).cmp(&(start.day(), start.time()));
    if months > 0 && cmp_day_time == std::cmp::Ordering::Less {
        months -= 1;
    } else if months < 0 && cmp_day_time == std::cmp::Ordering::Greater {
        months += 1;
    }
    months
}

impl ScalarUDFImpl for DorisTimestampDiffUdf {
    fn name(&self) -> &str {
        "timestampdiff"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            let (Some(unit_raw), Some(s1), Some(s2)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
                value_as_string(&arrays[2], row),
            ) else {
                b.append_null();
                continue;
            };
            let (Some(p1), Some(p2)) = (parse_doris_datetime(&s1), parse_doris_datetime(&s2))
            else {
                b.append_null();
                continue;
            };
            let diff = p2.dt.signed_duration_since(p1.dt);
            let unit = unit_raw.trim().to_ascii_uppercase();
            let val = match unit.as_str() {
                "MICROSECOND" => diff.num_microseconds(),
                "SECOND" => Some(diff.num_seconds()),
                "MINUTE" => Some(diff.num_seconds() / 60),
                "HOUR" => Some(diff.num_seconds() / 3600),
                "DAY" => Some(diff.num_seconds() / 86_400),
                "WEEK" => Some(diff.num_seconds() / (86_400 * 7)),
                "MONTH" => Some(mysql_month_diff(p1.dt, p2.dt)),
                "QUARTER" => Some(mysql_month_diff(p1.dt, p2.dt) / 3),
                "YEAR" => Some(mysql_month_diff(p1.dt, p2.dt) / 12),
                other => {
                    return Err(DataFusionError::Execution(format!(
                        "unsupported TIMESTAMPDIFF unit '{other}'"
                    )));
                }
            };
            match val {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// YEAR / MONTH / DAY / DAYOFMONTH / HOUR / MINUTE / SECOND / DAYOFWEEK / WEEKDAY
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum DorisDatePart {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    DayOfWeek,
    Weekday,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDatePartUdf {
    name: &'static str,
    part: DorisDatePart,
    sig: Signature,
}

impl DorisDatePartUdf {
    pub(super) fn new(name: &'static str, part: DorisDatePart) -> Self {
        Self {
            name,
            part,
            sig: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisDatePartUdf {
    fn name(&self) -> &str {
        self.name
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = Int64Builder::with_capacity(n);
        for row in 0..n {
            let Some(s) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let Some(p) = parse_doris_datetime(&s) else {
                b.append_null();
                continue;
            };
            let v = match self.part {
                DorisDatePart::Year => p.dt.year() as i64,
                DorisDatePart::Month => p.dt.month() as i64,
                DorisDatePart::Day => p.dt.day() as i64,
                DorisDatePart::Hour => p.dt.hour() as i64,
                DorisDatePart::Minute => p.dt.minute() as i64,
                DorisDatePart::Second => p.dt.second() as i64,
                // MySQL/Doris DAYOFWEEK: 1 = Sunday .. 7 = Saturday
                DorisDatePart::DayOfWeek => p.dt.weekday().num_days_from_sunday() as i64 + 1,
                // MySQL/Doris WEEKDAY: 0 = Monday .. 6 = Sunday
                DorisDatePart::Weekday => p.dt.weekday().num_days_from_monday() as i64,
            };
            b.append_value(v);
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// STR_TO_DATE(str, fmt)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisStrToDateUdf {
    sig: Signature,
}

impl DorisStrToDateUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

fn mysql_fmt_to_chrono(fmt: &str) -> (String, bool) {
    let mut out = String::with_capacity(fmt.len() + 4);
    let mut has_time = false;
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str("%Y"),
            Some('y') => out.push_str("%y"),
            Some('m') | Some('c') => out.push_str("%m"),
            Some('d') | Some('e') => out.push_str("%d"),
            Some('H') | Some('k') => {
                has_time = true;
                out.push_str("%H");
            }
            Some('i') => {
                has_time = true;
                out.push_str("%M");
            }
            Some('s') | Some('S') => {
                has_time = true;
                out.push_str("%S");
            }
            Some('f') => {
                has_time = true;
                out.push_str("%f");
            }
            Some('T') => {
                has_time = true;
                out.push_str("%H:%M:%S");
            }
            Some('%') => out.push_str("%%"),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    (out, has_time)
}

impl ScalarUDFImpl for DorisStrToDateUdf {
    fn name(&self) -> &str {
        "str_to_date"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let (Some(s), Some(fmt)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            let trimmed = s.trim();
            let (chrono_fmt, has_time) = mysql_fmt_to_chrono(&fmt);
            if has_time {
                if let Ok(dt) = NaiveDateTime::parse_from_str(trimmed, &chrono_fmt) {
                    b.append_value(format_mysql_datetime(dt));
                } else {
                    b.append_null();
                }
            } else if let Ok(d) = NaiveDate::parse_from_str(trimmed, &chrono_fmt) {
                b.append_value(format_mysql_date(d));
            } else {
                b.append_null();
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// LAST_DAY(d) & MAKEDATE(year, doy)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisLastDayUdf {
    sig: Signature,
}

impl DorisLastDayUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisLastDayUdf {
    fn name(&self) -> &str {
        "last_day"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 10);
        for row in 0..n {
            let Some(s) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let Some(p) = parse_doris_datetime(&s) else {
                b.append_null();
                continue;
            };
            let y = p.dt.year();
            let m = p.dt.month();
            let last = days_in_month(y, m);
            match NaiveDate::from_ymd_opt(y, m, last) {
                Some(d) => b.append_value(format_mysql_date(d)),
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisMakeDateUdf {
    sig: Signature,
}

impl DorisMakeDateUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for DorisMakeDateUdf {
    fn name(&self) -> &str {
        "makedate"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 10);
        for row in 0..n {
            let (Some(y), Some(doy)) = (
                value_as_i64(&arrays[0], row),
                value_as_i64(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            if doy <= 0 || !(0..=9999).contains(&y) {
                b.append_null();
                continue;
            }
            let date = NaiveDate::from_ymd_opt(y as i32, 1, 1)
                .and_then(|d| chrono::TimeDelta::try_days(doy - 1).and_then(|delta| d.checked_add_signed(delta)));
            match date {
                Some(d) => b.append_value(format_mysql_date(d)),
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// DORIS_DATE_TRUNC(a, b) — handles BOTH Doris `(expr, 'month')` & PG `('month', expr)`
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct DorisDateTruncUdf {
    sig: Signature,
}

impl DorisDateTruncUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

fn is_date_trunc_unit(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "year" | "quarter" | "month" | "week" | "day" | "hour" | "minute" | "second"
    )
}

impl ScalarUDFImpl for DorisDateTruncUdf {
    fn name(&self) -> &str {
        "doris_date_trunc"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let (Some(a), Some(b_str)) = (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            // Doris order: DATE_TRUNC(expr, 'month'); PG/DataFusion order: DATE_TRUNC('month', expr)
            let (raw_dt, unit_str) = if is_date_trunc_unit(&b_str) {
                (a, b_str)
            } else if is_date_trunc_unit(&a) {
                (b_str, a)
            } else {
                b.append_null();
                continue;
            };
            let Some(p) = parse_doris_datetime(&raw_dt) else {
                b.append_null();
                continue;
            };
            let d = p.dt.date();
            let unit = unit_str.trim().to_ascii_lowercase();
            let trunc = match unit.as_str() {
                "year" => NaiveDate::from_ymd_opt(d.year(), 1, 1)
                    .and_then(|nd| nd.and_hms_opt(0, 0, 0)),
                "quarter" => {
                    let qm = ((d.month() - 1) / 3) * 3 + 1;
                    NaiveDate::from_ymd_opt(d.year(), qm, 1).and_then(|nd| nd.and_hms_opt(0, 0, 0))
                }
                "month" => NaiveDate::from_ymd_opt(d.year(), d.month(), 1)
                    .and_then(|nd| nd.and_hms_opt(0, 0, 0)),
                "week" => {
                    // Doris DATE_TRUNC(..., 'week') starts on Monday
                    let back = d.weekday().num_days_from_monday() as i64;
                    d.checked_sub_signed(chrono::TimeDelta::days(back))
                        .and_then(|nd| nd.and_hms_opt(0, 0, 0))
                }
                "day" => d.and_hms_opt(0, 0, 0),
                "hour" => NaiveTime::from_hms_opt(p.dt.hour(), 0, 0).map(|t| d.and_time(t)),
                "minute" => {
                    NaiveTime::from_hms_opt(p.dt.hour(), p.dt.minute(), 0).map(|t| d.and_time(t))
                }
                "second" => NaiveTime::from_hms_opt(p.dt.hour(), p.dt.minute(), p.dt.second())
                    .map(|t| d.and_time(t)),
                _ => None,
            };
            match trunc {
                Some(dt) if p.is_date_only && matches!(unit.as_str(), "year" | "quarter" | "month" | "week" | "day") => {
                    b.append_value(format_mysql_date(dt.date()));
                }
                Some(dt) => b.append_value(format_mysql_datetime(dt)),
                None => b.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[cfg(test)]
mod tests {
    use super::super::register_sqlite_udfs;
    use crate::olap::context::arrow_value_to_sql;
    use datafusion::prelude::SessionContext;
    use rustsql_common::SqlValue;

    async fn eval_one(sql: &str) -> SqlValue {
        let ctx = SessionContext::new();
        register_sqlite_udfs(&ctx);
        let df = ctx.sql(sql).await.unwrap();
        let batches = df.collect().await.unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].num_rows(), 1);
        arrow_value_to_sql(batches[0].column(0), 0)
    }

    #[tokio::test]
    async fn doris_scalar_math_string_regex_and_date_udfs_match_doris_semantics() {
        // 1. MYSQL_CONCAT NULL propagation
        assert_eq!(
            eval_one("SELECT mysql_concat('a', CAST(NULL AS VARCHAR), 'b')").await,
            SqlValue::Null
        );
        assert_eq!(
            eval_one("SELECT mysql_concat('a', '-', 42)").await,
            SqlValue::Text("a-42".into())
        );

        // 2. DORIS_DIV & DORIS_INT_DIV
        assert_eq!(eval_one("SELECT doris_div(1, 2)").await, SqlValue::Real(0.5));
        assert_eq!(eval_one("SELECT doris_div(1, 0)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_int_div(25, 12)").await, SqlValue::Integer(2));
        assert_eq!(eval_one("SELECT doris_int_div(-25, 12)").await, SqlValue::Integer(-2));
        assert_eq!(eval_one("SELECT doris_int_div(25, 0)").await, SqlValue::Null);

        // 3. LOCATE (UTF-8 1-based char pos + 3-arg start pos + empty/missing)
        assert_eq!(eval_one("SELECT locate('中心', '方案服务中心')").await, SqlValue::Integer(5));
        assert_eq!(eval_one("SELECT locate('ab', 'ababab', 2)").await, SqlValue::Integer(3));
        assert_eq!(eval_one("SELECT locate('zz', 'abc')").await, SqlValue::Integer(0));
        assert_eq!(eval_one("SELECT locate('', 'abc', 2)").await, SqlValue::Integer(2));
        assert_eq!(eval_one("SELECT locate('a', 'abc', 0)").await, SqlValue::Integer(0));

        // 4. SUBSTRING_INDEX (positive, negative, zero, not-enough-delims)
        assert_eq!(
            eval_one("SELECT substring_index('a/b/c/d', '/', 2)").await,
            SqlValue::Text("a/b".into())
        );
        assert_eq!(
            eval_one("SELECT substring_index('a/b/c/d', '/', -1)").await,
            SqlValue::Text("d".into())
        );
        assert_eq!(
            eval_one("SELECT substring_index('a/b', '/', -5)").await,
            SqlValue::Text("a/b".into())
        );
        assert_eq!(
            eval_one("SELECT substring_index('a/b', '/', 0)").await,
            SqlValue::Text("".into())
        );

        // 5. FIND_IN_SET
        assert_eq!(eval_one("SELECT find_in_set('10', '1,10,20')").await, SqlValue::Integer(2));
        assert_eq!(eval_one("SELECT find_in_set('99', '1,10,20')").await, SqlValue::Integer(0));
        assert_eq!(eval_one("SELECT find_in_set('1,2', '1,2,3')").await, SqlValue::Integer(0));

        // 6. REGEXP / REGEXP_EXTRACT / REGEXP_REPLACE (UTF-8 Chinese + global replace)
        assert_eq!(
            eval_one("SELECT doris_regexp('方案服务中心', '中心|服务')").await,
            SqlValue::Integer(1)
        );
        assert_eq!(
            eval_one("SELECT doris_regexp('财务部', '中心|服务')").await,
            SqlValue::Integer(0)
        );
        assert_eq!(
            eval_one("SELECT regexp_extract('12月26号', '^([0-9]+)月', 1)").await,
            SqlValue::Text("12".into())
        );
        assert_eq!(
            eval_one("SELECT regexp_extract('abc', '^([0-9]+)月', 1)").await,
            SqlValue::Text("".into())
        );
        assert_eq!(
            eval_one("SELECT doris_regexp_replace('专题1部2组', '[0-9]+', '#')").await,
            SqlValue::Text("专题#部#组".into())
        );

        // 7. DATE_FORMAT & STR_TO_DATE & LAST_DAY & MAKEDATE
        assert_eq!(
            eval_one("SELECT date_format('2026-12-26 09:05:03', '%Y-%m-%d %H:%i:%s %W %a %b %p')").await,
            SqlValue::Text("2026-12-26 09:05:03 Saturday Sat Dec AM".into())
        );
        assert_eq!(
            eval_one("SELECT str_to_date('20261226', '%Y%m%d')").await,
            SqlValue::Text("2026-12-26".into())
        );
        assert_eq!(
            eval_one("SELECT str_to_date('2026-12-26 14:30:05', '%Y-%m-%d %H:%i:%s')").await,
            SqlValue::Text("2026-12-26 14:30:05".into())
        );
        assert_eq!(
            eval_one("SELECT last_day('2024-02-10')").await,
            SqlValue::Text("2024-02-29".into())
        );
        assert_eq!(
            eval_one("SELECT makedate(2026, 32)").await,
            SqlValue::Text("2026-02-01".into())
        );
        assert_eq!(eval_one("SELECT makedate(2026, 0)").await, SqlValue::Null);

        // 8. DORIS_DATE_ADD preserves DATE vs DATETIME and clamps end-of-month
        assert_eq!(
            eval_one("SELECT doris_date_add('2021-12-14', 7, 'DAY')").await,
            SqlValue::Text("2021-12-21".into())
        );
        assert_eq!(
            eval_one("SELECT doris_date_add('2026-01-31', 1, 'MONTH')").await,
            SqlValue::Text("2026-02-28".into())
        );
        assert_eq!(
            eval_one("SELECT doris_date_add('2026-12-26 10:00:00', 2, 'HOUR')").await,
            SqlValue::Text("2026-12-26 12:00:00".into())
        );
        assert_eq!(
            eval_one("SELECT doris_date_add('2026-12-26', 2, 'HOUR')").await,
            SqlValue::Text("2026-12-26 02:00:00".into())
        );

        // 9. DATEDIFF & TIMESTAMPDIFF & date parts
        assert_eq!(
            eval_one("SELECT datediff('2026-12-26', '2026-12-20')").await,
            SqlValue::Integer(6)
        );
        assert_eq!(
            eval_one("SELECT timestampdiff('HOUR', '2026-12-25 10:00:00', '2026-12-26 12:30:00')").await,
            SqlValue::Integer(26)
        );
        assert_eq!(
            eval_one("SELECT timestampdiff('MONTH', '2025-01-31', '2025-03-15')").await,
            SqlValue::Integer(1)
        );
        assert_eq!(eval_one("SELECT year('2026-12-26')").await, SqlValue::Integer(2026));
        assert_eq!(eval_one("SELECT month('2026-12-26')").await, SqlValue::Integer(12));
        assert_eq!(eval_one("SELECT day('2026-12-26')").await, SqlValue::Integer(26));
        assert_eq!(eval_one("SELECT dayofweek('2026-12-27')").await, SqlValue::Integer(1)); // Sunday=1
        assert_eq!(eval_one("SELECT weekday('2026-12-28')").await, SqlValue::Integer(0)); // Monday=0
        assert_eq!(
            eval_one("SELECT hour('2026-12-26 14:25:36')").await,
            SqlValue::Integer(14)
        );
        assert_eq!(
            eval_one("SELECT minute('2026-12-26 14:25:36')").await,
            SqlValue::Integer(25)
        );
        assert_eq!(
            eval_one("SELECT second('2026-12-26 14:25:36')").await,
            SqlValue::Integer(36)
        );

        // 10. DORIS_DATE_TRUNC both arg orders & DATE vs DATETIME preservation
        assert_eq!(
            eval_one("SELECT doris_date_trunc('2026-12-26', 'month')").await,
            SqlValue::Text("2026-12-01".into())
        );
        assert_eq!(
            eval_one("SELECT doris_date_trunc('quarter', '2026-11-15 14:20:00')").await,
            SqlValue::Text("2026-10-01 00:00:00".into())
        );

        // 11. Error paths (invalid unit / invalid regex / invalid arity) fail cleanly without panicking
        let ctx = SessionContext::new();
        register_sqlite_udfs(&ctx);
        assert!(ctx.sql("SELECT doris_date_add('2026-12-26', 1, 'BOGUS')").await.unwrap().collect().await.is_err());
        assert!(ctx.sql("SELECT timestampdiff('BOGUS', '2026-12-01', '2026-12-02')").await.unwrap().collect().await.is_err());
        assert!(ctx.sql("SELECT doris_regexp('abc', '[unclosed')").await.unwrap().collect().await.is_err());
        assert!(ctx.sql("SELECT regexp_extract('abc', '[unclosed', 1)").await.unwrap().collect().await.is_err());
        assert!(ctx.sql("SELECT doris_regexp_replace('abc', '[unclosed', 'x')").await.unwrap().collect().await.is_err());
        assert!(ctx.sql("SELECT locate('a')").await.unwrap().collect().await.is_err());

        // 12. NULL propagation, alternate date inputs, format specifiers, and extra units
        assert_eq!(eval_one("SELECT doris_div(NULL, 2)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_int_div(12.9, 5.0)").await, SqlValue::Integer(2));
        assert_eq!(eval_one("SELECT doris_int_div(NULL, 5)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT locate(NULL, 'abc')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT locate('a', 'abc', 10)").await, SqlValue::Integer(0));
        assert_eq!(eval_one("SELECT substring_index(NULL, '/', 1)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT find_in_set(NULL, 'a,b')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_regexp(NULL, 'a')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT regexp_extract('abc', 'a', -1)").await, SqlValue::Text("".into()));
        assert_eq!(eval_one("SELECT regexp_extract(NULL, 'a', 0)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_regexp_replace(NULL, 'a', 'b')").await, SqlValue::Null);
        assert_eq!(
            eval_one("SELECT date_format('2026-07-04T15:08:09', '%y-%c-%e %k:%h:%l:%i:%S.%f %T %r %w %M %j %%')").await,
            SqlValue::Text("26-7-4 15:03:3:08:09.000000 15:08:09 03:08:09 PM 6 July 185 %".into())
        );
        assert_eq!(eval_one("SELECT date_format('not-a-date', '%Y')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_date_add('2026-01-01 00:00:00', 30, 'SECOND')").await, SqlValue::Text("2026-01-01 00:00:30".into()));
        assert_eq!(eval_one("SELECT doris_date_add('2026-01-01 00:00:00', 15, 'MINUTE')").await, SqlValue::Text("2026-01-01 00:15:00".into()));
        assert_eq!(eval_one("SELECT doris_date_add('2026-01-01', 2, 'WEEK')").await, SqlValue::Text("2026-01-15".into()));
        assert_eq!(eval_one("SELECT doris_date_add('2026-01-31', 1, 'QUARTER')").await, SqlValue::Text("2026-04-30".into()));
        assert_eq!(eval_one("SELECT doris_date_add('2024-02-29', 1, 'YEAR')").await, SqlValue::Text("2025-02-28".into()));
        assert_eq!(eval_one("SELECT doris_date_add('20260115', 1, 'DAY')").await, SqlValue::Text("2026-01-16".into()));
        assert_eq!(eval_one("SELECT doris_date_add('bad', 1, 'DAY')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT datediff('bad', '2026-01-01')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT timestampdiff('MICROSECOND', '2026-01-01 00:00:00', '2026-01-01 00:00:01')").await, SqlValue::Integer(1_000_000));
        assert_eq!(eval_one("SELECT timestampdiff('SECOND', '2026-01-01 00:00:00', '2026-01-01 00:01:30')").await, SqlValue::Integer(90));
        assert_eq!(eval_one("SELECT timestampdiff('MINUTE', '2026-01-01 00:00:00', '2026-01-01 01:30:00')").await, SqlValue::Integer(90));
        assert_eq!(eval_one("SELECT timestampdiff('DAY', '2026-01-01', '2026-01-10')").await, SqlValue::Integer(9));
        assert_eq!(eval_one("SELECT timestampdiff('WEEK', '2026-01-01', '2026-01-15')").await, SqlValue::Integer(2));
        assert_eq!(eval_one("SELECT timestampdiff('QUARTER', '2026-01-01', '2026-10-01')").await, SqlValue::Integer(3));
        assert_eq!(eval_one("SELECT timestampdiff('YEAR', '2026-06-15', '2024-01-01')").await, SqlValue::Integer(-2));
        assert_eq!(eval_one("SELECT timestampdiff('DAY', 'bad', '2026-01-01')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT str_to_date('invalid', '%Y-%m-%d')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT last_day('invalid')").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT makedate(NULL, 10)").await, SqlValue::Null);
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26', 'year')").await, SqlValue::Text("2026-01-01".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26', 'week')").await, SqlValue::Text("2026-12-21".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26 14:25:36', 'day')").await, SqlValue::Text("2026-12-26 00:00:00".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26 14:25:36', 'hour')").await, SqlValue::Text("2026-12-26 14:00:00".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26 14:25:36', 'minute')").await, SqlValue::Text("2026-12-26 14:25:00".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26 14:25:36', 'second')").await, SqlValue::Text("2026-12-26 14:25:36".into()));
        assert_eq!(eval_one("SELECT doris_date_trunc('2026-12-26', 'invalid_unit')").await, SqlValue::Null);
    }
}
