use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};
use datafusion::arrow::array::{
    Array, ArrayRef, BooleanArray, Float64Array, Int64Array, StringArray, StringBuilder,
    cast::AsArray, new_empty_array,
};
use datafusion::arrow::datatypes::{DataType, Field, FieldRef};
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    Accumulator, AggregateUDF, AggregateUDFImpl, ColumnarValue, ScalarFunctionArgs, ScalarUDF,
    ScalarUDFImpl, Signature, TypeSignature, Volatility, function::AccumulatorArgs,
    function::StateFieldsArgs,
};
use datafusion::prelude::SessionContext;
use serde_json::Value as JsonValue;
use std::sync::Arc;

/// Pre-built reusable SQLite UDF / UDAF instances cached on `OlapEngine`.
pub fn build_sqlite_udfs() -> (Vec<ScalarUDF>, Vec<AggregateUDF>) {
    let scalars = vec![
        ScalarUDF::from(IfNullUdf::new()),
        ScalarUDF::from(IifUdf::new()),
        ScalarUDF::from(TypeofUdf::new()),
        ScalarUDF::from(StrftimeUdf::new()),
        ScalarUDF::from(DateFuncUdf::new("date")),
        ScalarUDF::from(DateFuncUdf::new("time")),
        ScalarUDF::from(DateFuncUdf::new("datetime")),
        ScalarUDF::from(UnixEpochUdf::new()),
        ScalarUDF::from(InstrUdf::new()),
        ScalarUDF::from(SqliteSubstrUdf::new()),
        ScalarUDF::from(SqliteRoundUdf::new()),
        ScalarUDF::from(SqliteScalarExtremumUdf::new("sqlite_scalar_max", true)),
        ScalarUDF::from(SqliteScalarExtremumUdf::new("sqlite_scalar_min", false)),
        ScalarUDF::from(JsonExtractUdf::new()),
        ScalarUDF::from(JsonTypeUdf::new()),
        ScalarUDF::from(JsonArrayLengthUdf::new()),
        ScalarUDF::from(JsonValidUdf::new()),
    ];
    let aggs = vec![
        AggregateUDF::from(TotalUdaf::new()),
        AggregateUDF::from(GroupConcatUdaf::new()),
    ];
    (scalars, aggs)
}

/// Register high-frequency SQLite analytical functions into a DataFusion SessionContext.
pub fn register_sqlite_udfs(ctx: &SessionContext) {
    let (scalars, aggs) = build_sqlite_udfs();
    for u in scalars {
        ctx.register_udf(u);
    }
    for a in aggs {
        ctx.register_udaf(a);
    }
}

/// Set of SQLite-compatible function names supported in DataFusion OLAP mode (lowercase).
pub fn is_supported_olap_function(name: &str) -> bool {
    matches!(
        name,
        // Standard SQL / DataFusion aggregates
        "count"
            | "sum"
            | "avg"
            | "min"
            | "max"
            | "total"
            | "group_concat"
            | "string_agg"
            | "approx_distinct"
            | "median"
            | "stddev"
            | "variance"
            // Window functions
            | "row_number"
            | "rank"
            | "dense_rank"
            | "ntile"
            | "lag"
            | "lead"
            | "first_value"
            | "last_value"
            | "nth_value"
            // SQLite scalar UDFs & standard DataFusion scalars
            | "ifnull"
            | "coalesce"
            | "nullif"
            | "iif"
            | "typeof"
            | "strftime"
            | "date"
            | "time"
            | "datetime"
            | "unixepoch"
            | "instr"
            | "json_extract"
            | "json_type"
            | "json_array_length"
            | "json_valid"
            | "abs"
            | "round"
            | "sqlite_round"
            | "sqlite_scalar_max"
            | "sqlite_scalar_min"
            | "sqlite_substr"
            | "greatest"
            | "least"
            | "ceil"
            | "ceiling"
            | "floor"
            | "pow"
            | "power"
            | "mod"
            | "sign"
            | "exp"
            | "length"
            | "char_length"
            | "octet_length"
            | "lower"
            | "upper"
            | "trim"
            | "ltrim"
            | "rtrim"
            | "substr"
            | "substring"
            | "replace"
            | "concat"
            | "concat_ws"
            | "left"
            | "right"
            | "reverse"
            | "md5"
    )
}

// ---------------------------------------------------------------------------
// Helpers to convert ColumnarValue args into uniform ArrayRefs
// ---------------------------------------------------------------------------
fn to_arrays(args: &ScalarFunctionArgs) -> DfResult<Vec<ArrayRef>> {
    let n = args.number_rows;
    args.args
        .iter()
        .map(|arg| arg.clone().into_array(n))
        .collect()
}

fn value_as_string(arr: &ArrayRef, row: usize) -> Option<String> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Utf8 => Some(arr.as_string::<i32>().value(row).to_string()),
        DataType::LargeUtf8 => Some(arr.as_string::<i64>().value(row).to_string()),
        DataType::Utf8View => Some(arr.as_string_view().value(row).to_string()),
        DataType::Int64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(row).to_string()),
        DataType::Int32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int32Type>().value(row).to_string()),
        DataType::UInt64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row).to_string()),
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row).to_string()),
        DataType::Float32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row).to_string()),
        DataType::Boolean => Some(if arr.as_boolean().value(row) { "1" } else { "0" }.to_string()),
        _ => ScalarValue::try_from_array(arr, row).ok().map(|s| s.to_string()),
    }
}

fn value_as_i64(arr: &ArrayRef, row: usize) -> Option<i64> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Int64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(row)),
        DataType::Int32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int32Type>().value(row) as i64),
        DataType::Int16 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int16Type>().value(row) as i64),
        DataType::Int8 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int8Type>().value(row) as i64),
        DataType::UInt64 => i64::try_from(arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row)).ok(),
        DataType::UInt32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt32Type>().value(row) as i64),
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row) as i64),
        DataType::Float32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row) as i64),
        DataType::Boolean => Some(if arr.as_boolean().value(row) { 1 } else { 0 }),
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<i64>().ok(),
        DataType::LargeUtf8 => arr.as_string::<i64>().value(row).trim().parse::<i64>().ok(),
        DataType::Utf8View => arr.as_string_view().value(row).trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn value_as_f64(arr: &ArrayRef, row: usize) -> Option<f64> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row)),
        DataType::Float32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row) as f64),
        DataType::Int64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(row) as f64),
        DataType::Int32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int32Type>().value(row) as f64),
        DataType::Int16 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int16Type>().value(row) as f64),
        DataType::Int8 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int8Type>().value(row) as f64),
        DataType::UInt64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row) as f64),
        DataType::UInt32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt32Type>().value(row) as f64),
        DataType::Boolean => Some(if arr.as_boolean().value(row) { 1.0 } else { 0.0 }),
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<f64>().ok(),
        DataType::LargeUtf8 => arr.as_string::<i64>().value(row).trim().parse::<f64>().ok(),
        DataType::Utf8View => arr.as_string_view().value(row).trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn value_is_truthy(arr: &ArrayRef, row: usize) -> bool {
    if arr.is_null(row) {
        return false;
    }
    match arr.data_type() {
        DataType::Boolean => arr.as_boolean().value(row),
        DataType::Int64 => arr.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(row) != 0,
        DataType::Int32 => arr.as_primitive::<datafusion::arrow::datatypes::Int32Type>().value(row) != 0,
        DataType::Int16 => arr.as_primitive::<datafusion::arrow::datatypes::Int16Type>().value(row) != 0,
        DataType::Int8 => arr.as_primitive::<datafusion::arrow::datatypes::Int8Type>().value(row) != 0,
        DataType::UInt64 => arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row) != 0,
        DataType::UInt32 => arr.as_primitive::<datafusion::arrow::datatypes::UInt32Type>().value(row) != 0,
        DataType::UInt16 => arr.as_primitive::<datafusion::arrow::datatypes::UInt16Type>().value(row) != 0,
        DataType::UInt8 => arr.as_primitive::<datafusion::arrow::datatypes::UInt8Type>().value(row) != 0,
        DataType::Float64 => arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row) != 0.0,
        DataType::Float32 => arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row) != 0.0,
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<f64>().map(|v| v != 0.0).unwrap_or(false),
        DataType::LargeUtf8 => arr.as_string::<i64>().value(row).trim().parse::<f64>().map(|v| v != 0.0).unwrap_or(false),
        DataType::Utf8View => arr.as_string_view().value(row).trim().parse::<f64>().map(|v| v != 0.0).unwrap_or(false),
        _ => false,
    }
}

fn is_binary_dt(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Binary | DataType::LargeBinary | DataType::BinaryView
    )
}

fn is_string_dt(dt: &DataType) -> bool {
    matches!(dt, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View)
}

/// Coerce two SQLite branch types (for `IFNULL` / `IIF`) strictly; incompatible pairs such as
/// `Int64` vs `Utf8` return `Err` so Auto mode falls back to SQLite instead of silently casting to NULL.
fn strict_branch_return_type(a: &DataType, b: &DataType) -> DfResult<DataType> {
    if *a == DataType::Null {
        Ok(b.clone())
    } else if *b == DataType::Null || a == b {
        Ok(a.clone())
    } else if is_int_dt(a) && is_int_dt(b) {
        Ok(DataType::Int64)
    } else if (is_int_dt(a) || is_float_dt(a)) && (is_int_dt(b) || is_float_dt(b)) {
        Ok(DataType::Float64)
    } else if is_string_dt(a) && is_string_dt(b) {
        Ok(DataType::Utf8)
    } else if is_binary_dt(a) && is_binary_dt(b) {
        Ok(DataType::Binary)
    } else {
        Err(DataFusionError::Plan(format!(
            "mixed SQLite branch types ({a:?} vs {b:?}) routed to SQLite"
        )))
    }
}

fn strict_cast(arr: &ArrayRef, target_dt: &DataType) -> DfResult<ArrayRef> {
    if arr.data_type() == target_dt {
        return Ok(Arc::clone(arr));
    }
    let opts = datafusion::arrow::compute::CastOptions {
        safe: false,
        ..Default::default()
    };
    datafusion::arrow::compute::cast_with_options(arr, target_dt, &opts)
        .map_err(|e| DataFusionError::Execution(format!("strict cast error: {e}")))
}

// ---------------------------------------------------------------------------
// 1. IFNULL(a, b)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct IfNullUdf {
    sig: Signature,
}

impl IfNullUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for IfNullUdf {
    fn name(&self) -> &str {
        "ifnull"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        let a = arg_types.first().cloned().unwrap_or(DataType::Null);
        let b = arg_types.get(1).cloned().unwrap_or(DataType::Null);
        strict_branch_return_type(&a, &b)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        if args.number_rows == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        let arrays = to_arrays(&args)?;
        let a = strict_cast(&arrays[0], target_dt)?;
        let b = strict_cast(&arrays[1], target_dt)?;
        let n = a.len();
        let mut mask = Vec::with_capacity(n);
        for i in 0..n {
            mask.push(!a.is_null(i));
        }
        let bool_arr = BooleanArray::from(mask);
        let out = datafusion::arrow::compute::kernels::zip::zip(&bool_arr, &a, &b)?;
        Ok(ColumnarValue::Array(out))
    }
}

// ---------------------------------------------------------------------------
// 2. IIF(cond, true_val, false_val)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct IifUdf {
    sig: Signature,
}

impl IifUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(3, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for IifUdf {
    fn name(&self) -> &str {
        "iif"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        let t = arg_types.get(1).cloned().unwrap_or(DataType::Null);
        let f = arg_types.get(2).cloned().unwrap_or(DataType::Null);
        strict_branch_return_type(&t, &f)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        if args.number_rows == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        let arrays = to_arrays(&args)?;
        let cond_arr = &arrays[0];
        let t = strict_cast(&arrays[1], target_dt)?;
        let f = strict_cast(&arrays[2], target_dt)?;
        let n = cond_arr.len();
        let mask = BooleanArray::from_iter((0..n).map(|i| Some(value_is_truthy(cond_arr, i))));
        let out = datafusion::arrow::compute::kernels::zip::zip(&mask, &t, &f)?;
        Ok(ColumnarValue::Array(out))
    }
}

// ---------------------------------------------------------------------------
// 3. TYPEOF(x)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct TypeofUdf {
    sig: Signature,
}

impl TypeofUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for TypeofUdf {
    fn name(&self) -> &str {
        "typeof"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let arr = &arrays[0];
        let label = match arr.data_type() {
            DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Boolean => "integer",
            DataType::Float32 | DataType::Float64 => "real",
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => "text",
            DataType::Binary | DataType::LargeBinary | DataType::BinaryView => "blob",
            _ => "text",
        };
        let mut b = StringBuilder::with_capacity(arr.len(), arr.len() * 8);
        for i in 0..arr.len() {
            if arr.is_null(i) {
                b.append_value("null");
            } else {
                b.append_value(label);
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// 4. SQLite Date/Time Parsing + STRFTIME / DATE / TIME / DATETIME / UNIXEPOCH
// ---------------------------------------------------------------------------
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

fn parse_sqlite_datetime(input: &str, modifiers: &[&str]) -> DfResult<Option<NaiveDateTime>> {
    let trimmed = input.trim();
    let has_unixepoch = modifiers.iter().any(|m| m.eq_ignore_ascii_case("unixepoch"));
    let has_auto = modifiers.iter().any(|m| m.eq_ignore_ascii_case("auto"));

    let mut dt = if trimmed.eq_ignore_ascii_case("now") {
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
    } else if trimmed.parse::<f64>().is_ok() {
        let _ = has_auto;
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
        let lower = m.trim().to_ascii_lowercase();
        match lower.as_str() {
            "unixepoch" | "auto" => {}
            "start of day" => {
                let Some(next) = dt.date().and_hms_opt(0, 0, 0) else {
                    return Ok(None);
                };
                dt = next;
            }
            "start of month" => {
                let Some(next) = NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)
                    .and_then(|d| d.and_hms_opt(0, 0, 0))
                else {
                    return Ok(None);
                };
                dt = next;
            }
            "start of year" => {
                let Some(next) = NaiveDate::from_ymd_opt(dt.year(), 1, 1)
                    .and_then(|d| d.and_hms_opt(0, 0, 0))
                else {
                    return Ok(None);
                };
                dt = next;
            }
            _ => {
                let parts: Vec<&str> = lower.split_whitespace().collect();
                if parts.len() == 2
                    && let Ok(val) = parts[0].parse::<i64>()
                {
                    match parts[1] {
                        "day" | "days" => {
                            let Some(delta) = chrono::TimeDelta::try_days(val) else {
                                return Ok(None);
                            };
                            let Some(next) = dt.checked_add_signed(delta) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        "hour" | "hours" => {
                            let Some(delta) = chrono::TimeDelta::try_hours(val) else {
                                return Ok(None);
                            };
                            let Some(next) = dt.checked_add_signed(delta) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        "minute" | "minutes" => {
                            let Some(delta) = chrono::TimeDelta::try_minutes(val) else {
                                return Ok(None);
                            };
                            let Some(next) = dt.checked_add_signed(delta) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        "second" | "seconds" => {
                            let Some(delta) = chrono::TimeDelta::try_seconds(val) else {
                                return Ok(None);
                            };
                            let Some(next) = dt.checked_add_signed(delta) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        "month" | "months" => {
                            let Some(next) = add_sqlite_months(dt, val) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        "year" | "years" => {
                            let Some(m_delta) = val.checked_mul(12) else {
                                return Ok(None);
                            };
                            let Some(next) = add_sqlite_months(dt, m_delta) else {
                                return Ok(None);
                            };
                            dt = next;
                        }
                        _ => {
                            return Err(DataFusionError::Execution(format!(
                                "unsupported SQLite datetime modifier '{m}'"
                            )));
                        }
                    }
                } else {
                    return Err(DataFusionError::Execution(format!(
                        "unsupported SQLite datetime modifier '{m}'"
                    )));
                }
            }
        }
    }
    Ok(Some(dt))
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
struct StrftimeUdf {
    sig: Signature,
}

impl StrftimeUdf {
    fn new() -> Self {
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
            let Some(fmt) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let Some(ts) = value_as_string(&arrays[1], row) else {
                b.append_null();
                continue;
            };
            let mut mod_strings = Vec::with_capacity(arrays.len() - 2);
            let mut any_null_mod = false;
            for a in &arrays[2..] {
                match value_as_string(a, row) {
                    Some(s) => mod_strings.push(s),
                    None => {
                        any_null_mod = true;
                        break;
                    }
                }
            }
            if any_null_mod {
                b.append_null();
                continue;
            }
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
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
struct DateFuncUdf {
    func_name: &'static str,
    sig: Signature,
}

impl DateFuncUdf {
    fn new(func_name: &'static str) -> Self {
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
            // SQLite supports zero-argument date()/time()/datetime() == ('now')
            let now = chrono::Utc::now().naive_utc();
            return Ok(ColumnarValue::Scalar(ScalarValue::Utf8(Some(
                format_sqlite_strftime(fmt, now)?,
            ))));
        }
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let Some(ts) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let mut mod_strings = Vec::with_capacity(arrays.len() - 1);
            let mut any_null_mod = false;
            for a in &arrays[1..] {
                match value_as_string(a, row) {
                    Some(s) => mod_strings.push(s),
                    None => {
                        any_null_mod = true;
                        break;
                    }
                }
            }
            if any_null_mod {
                b.append_null();
                continue;
            }
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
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
struct UnixEpochUdf {
    sig: Signature,
}

impl UnixEpochUdf {
    fn new() -> Self {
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
            let Some(ts) = value_as_string(&arrays[0], row) else {
                vals.push(None);
                continue;
            };
            let mut mod_strings = Vec::with_capacity(arrays.len() - 1);
            let mut any_null_mod = false;
            for a in &arrays[1..] {
                match value_as_string(a, row) {
                    Some(s) => mod_strings.push(s),
                    None => {
                        any_null_mod = true;
                        break;
                    }
                }
            }
            if any_null_mod {
                vals.push(None);
                continue;
            }
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
            vals.push(parse_sqlite_datetime(&ts, &mods)?.map(|dt| dt.and_utc().timestamp()));
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(vals))))
    }
}

// ---------------------------------------------------------------------------
// 5. INSTR(haystack, needle) - 1-based char position in SQLite
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct InstrUdf {
    sig: Signature,
}

impl InstrUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for InstrUdf {
    fn name(&self) -> &str {
        "instr"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if is_binary_dt(arrays[0].data_type()) || is_binary_dt(arrays[1].data_type()) {
            return Err(DataFusionError::Execution(
                "instr on BLOB routed to SQLite".to_string(),
            ));
        }
        let n = arrays[0].len();
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            match (value_as_string(&arrays[0], row), value_as_string(&arrays[1], row)) {
                (Some(hay), Some(needle)) => {
                    if needle.is_empty() {
                        out.push(Some(1i64));
                    } else if let Some(byte_idx) = hay.find(&needle) {
                        let char_pos = hay[..byte_idx].chars().count() as i64 + 1;
                        out.push(Some(char_pos));
                    } else {
                        out.push(Some(0i64));
                    }
                }
                _ => out.push(None),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
    }
}

// ---------------------------------------------------------------------------
// 5b. SQLite-exact scalar SUBSTR(X, Y [, Z])
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct SqliteSubstrUdf {
    sig: Signature,
}

impl SqliteSubstrUdf {
    fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SqliteSubstrUdf {
    fn name(&self) -> &str {
        "sqlite_substr"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.len() < 2 || arrays.len() > 3 {
            return Err(DataFusionError::Execution(
                "substr requires 2 or 3 arguments".to_string(),
            ));
        }
        if is_binary_dt(arrays[0].data_type()) {
            return Err(DataFusionError::Execution(
                "substr on BLOB routed to SQLite".to_string(),
            ));
        }
        let n = args.number_rows;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(s), Some(start_y)) =
                (value_as_string(&arrays[0], row), value_as_i64(&arrays[1], row))
            else {
                b.append_null();
                continue;
            };
            let len_z = if arrays.len() == 3 {
                let Some(z) = value_as_i64(&arrays[2], row) else {
                    b.append_null();
                    continue;
                };
                Some(z)
            } else {
                None
            };
            let chars: Vec<char> = s.chars().collect();
            let total = chars.len() as i64;
            let p0 = if start_y > 0 {
                start_y - 1
            } else if start_y == 0 {
                -1
            } else {
                total.saturating_add(start_y)
            };
            let (raw_start, raw_end) = match len_z {
                None => (p0, total),
                Some(z) if z >= 0 => (p0, p0.saturating_add(z)),
                Some(z) => (p0.saturating_add(z), p0),
            };
            let lo = raw_start.clamp(0, total) as usize;
            let hi = raw_end.clamp(0, total) as usize;
            if lo < hi {
                let slice: String = chars[lo..hi].iter().collect();
                b.append_value(slice);
            } else {
                b.append_value("");
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// 5b-2. SQLite-exact ROUND(X [, Y]) (returns Float64; negative Y clamps to 0)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct SqliteRoundUdf {
    sig: Signature,
}

impl SqliteRoundUdf {
    fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SqliteRoundUdf {
    fn name(&self) -> &str {
        "sqlite_round"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Float64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() || arrays.len() > 2 {
            return Err(DataFusionError::Execution(
                "round requires 1 or 2 arguments".to_string(),
            ));
        }
        let n = args.number_rows;
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            let Some(val) = value_as_f64(&arrays[0], row) else {
                out.push(None);
                continue;
            };
            if !val.is_finite() {
                out.push(None);
                continue;
            }
            let digits = if arrays.len() == 2 {
                let Some(d) = value_as_i64(&arrays[1], row) else {
                    out.push(None);
                    continue;
                };
                // SQLite clamps negative precision to 0 and caps huge precision at 30
                d.clamp(0, 30) as i32
            } else {
                0
            };
            let rounded = if digits == 0 {
                val.round()
            } else {
                let factor = 10f64.powi(digits);
                let scaled = val * factor;
                if scaled.is_finite() {
                    scaled.round() / factor
                } else {
                    val
                }
            };
            out.push(if rounded.is_finite() {
                Some(if rounded == 0.0 { 0.0 } else { rounded })
            } else {
                None
            });
        }
        Ok(ColumnarValue::Array(Arc::new(Float64Array::from(out))))
    }
}

// ---------------------------------------------------------------------------
// 5c. SQLite-exact multi-arg scalar MAX(a, b, ...) / MIN(a, b, ...)
//     (returns NULL if ANY argument is NULL, matching SQLite rather than SQL GREATEST/LEAST)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct SqliteScalarExtremumUdf {
    func_name: &'static str,
    is_max: bool,
    sig: Signature,
}

impl SqliteScalarExtremumUdf {
    fn new(func_name: &'static str, is_max: bool) -> Self {
        Self {
            func_name,
            is_max,
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

fn is_int_dt(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Boolean
    )
}

fn is_float_dt(dt: &DataType) -> bool {
    matches!(dt, DataType::Float32 | DataType::Float64)
}

impl ScalarUDFImpl for SqliteScalarExtremumUdf {
    fn name(&self) -> &str {
        self.func_name
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        let non_null: Vec<&DataType> = arg_types
            .iter()
            .filter(|dt| !matches!(dt, DataType::Null))
            .collect();
        if non_null.is_empty() {
            return Ok(DataType::Null);
        }
        if non_null.iter().all(|dt| is_int_dt(dt)) {
            Ok(DataType::Int64)
        } else if non_null.iter().all(|dt| is_int_dt(dt) || is_float_dt(dt)) {
            Ok(DataType::Float64)
        } else {
            Ok(DataType::Utf8)
        }
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() {
            return Err(DataFusionError::Execution(format!(
                "{} requires at least 2 arguments",
                self.func_name
            )));
        }
        match target_dt {
            DataType::Null => Ok(ColumnarValue::Array(
                datafusion::arrow::array::new_null_array(&DataType::Null, n),
            )),
            DataType::Int64 => {
                let mut out = Vec::with_capacity(n);
                for row in 0..n {
                    let mut acc: Option<i64> = None;
                    let mut saw_null = false;
                    for a in &arrays {
                        match value_as_i64(a, row) {
                            None => {
                                saw_null = true;
                                break;
                            }
                            Some(v) => {
                                acc = Some(match acc {
                                    None => v,
                                    Some(cur) => {
                                        if self.is_max { cur.max(v) } else { cur.min(v) }
                                    }
                                });
                            }
                        }
                    }
                    out.push(if saw_null { None } else { acc });
                }
                Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
            }
            DataType::Float64 => {
                let mut out = Vec::with_capacity(n);
                for row in 0..n {
                    let mut acc: Option<f64> = None;
                    let mut saw_null = false;
                    for a in &arrays {
                        match value_as_f64(a, row) {
                            None => {
                                saw_null = true;
                                break;
                            }
                            Some(v) => {
                                acc = Some(match acc {
                                    None => v,
                                    Some(cur) => {
                                        if self.is_max {
                                            if v > cur { v } else { cur }
                                        } else if v < cur {
                                            v
                                        } else {
                                            cur
                                        }
                                    }
                                });
                            }
                        }
                    }
                    out.push(if saw_null { None } else { acc });
                }
                Ok(ColumnarValue::Array(Arc::new(Float64Array::from(out))))
            }
            _ => {
                let mut b = StringBuilder::with_capacity(n, n * 16);
                for row in 0..n {
                    let mut acc: Option<String> = None;
                    let mut saw_null = false;
                    for a in &arrays {
                        match value_as_string(a, row) {
                            None => {
                                saw_null = true;
                                break;
                            }
                            Some(v) => {
                                acc = Some(match acc {
                                    None => v,
                                    Some(cur) => {
                                        if (self.is_max && v > cur) || (!self.is_max && v < cur) {
                                            v
                                        } else {
                                            cur
                                        }
                                    }
                                });
                            }
                        }
                    }
                    if saw_null {
                        b.append_null();
                    } else if let Some(s) = acc {
                        b.append_value(s);
                    } else {
                        b.append_null();
                    }
                }
                Ok(ColumnarValue::Array(Arc::new(b.finish())))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. SQLite JSON1 functions: json_extract / json_type / json_array_length / json_valid
// ---------------------------------------------------------------------------
fn navigate_json_path<'a>(root: &'a JsonValue, path: &str) -> DfResult<Option<&'a JsonValue>> {
    let mut cur = root;
    let p = path.trim();
    if p == "$" {
        return Ok(Some(cur));
    }
    let Some(rest) = p.strip_prefix('$') else {
        return Err(DataFusionError::Execution(format!(
            "bad JSON path: '{path}'"
        )));
    };
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'"' {
                    return Err(DataFusionError::Execution(
                        "quoted JSON path key routed to SQLite".to_string(),
                    ));
                }
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                if i == start {
                    return Err(DataFusionError::Execution(format!(
                        "bad JSON path: '{path}'"
                    )));
                }
                let key = &rest[start..i];
                let Some(next) = cur.as_object().and_then(|o| o.get(key)) else {
                    return Ok(None);
                };
                cur = next;
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(DataFusionError::Execution(format!(
                        "bad JSON path: '{path}'"
                    )));
                }
                let idx_str = &rest[start..i];
                i += 1; // skip ']'
                if idx_str.starts_with('#') {
                    return Err(DataFusionError::Execution(
                        "relative JSON array path ($[#...]) routed to SQLite".to_string(),
                    ));
                }
                let Ok(idx) = idx_str.parse::<usize>() else {
                    return Err(DataFusionError::Execution(format!(
                        "bad JSON path index: '{idx_str}'"
                    )));
                };
                let Some(next) = cur.as_array().and_then(|a| a.get(idx)) else {
                    return Ok(None);
                };
                cur = next;
            }
            _ => {
                return Err(DataFusionError::Execution(format!(
                    "bad JSON path: '{path}'"
                )));
            }
        }
    }
    Ok(Some(cur))
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct JsonExtractUdf {
    sig: Signature,
}

impl JsonExtractUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for JsonExtractUdf {
    fn name(&self) -> &str {
        "json_extract"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(raw), Some(path)) =
                (value_as_string(&arrays[0], row), value_as_string(&arrays[1], row))
            else {
                b.append_null();
                continue;
            };
            let parsed = serde_json::from_str::<JsonValue>(&raw)
                .map_err(|_| DataFusionError::Execution("malformed JSON".to_string()))?;
            match navigate_json_path(&parsed, &path)? {
                Some(JsonValue::Null) | None => b.append_null(),
                Some(JsonValue::String(s)) => b.append_value(s),
                Some(JsonValue::Bool(v)) => b.append_value(if *v { "1" } else { "0" }),
                Some(other) => b.append_value(other.to_string()),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct JsonTypeUdf {
    sig: Signature,
}

impl JsonTypeUdf {
    fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for JsonTypeUdf {
    fn name(&self) -> &str {
        "json_type"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() || arrays.len() > 2 {
            return Err(DataFusionError::Execution(
                "json_type requires 1 or 2 arguments".to_string(),
            ));
        }
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 8);
        for row in 0..n {
            let Some(raw) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let parsed = serde_json::from_str::<JsonValue>(&raw)
                .map_err(|_| DataFusionError::Execution("malformed JSON".to_string()))?;
            let target = if arrays.len() >= 2 {
                let Some(path) = value_as_string(&arrays[1], row) else {
                    b.append_null();
                    continue;
                };
                navigate_json_path(&parsed, &path)?
            } else {
                Some(&parsed)
            };
            match target {
                None => b.append_null(),
                Some(JsonValue::Null) => b.append_value("null"),
                Some(JsonValue::Bool(true)) => b.append_value("true"),
                Some(JsonValue::Bool(false)) => b.append_value("false"),
                Some(JsonValue::Number(num)) => {
                    if num.is_i64() || num.is_u64() {
                        b.append_value("integer");
                    } else {
                        b.append_value("real");
                    }
                }
                Some(JsonValue::String(_)) => b.append_value("text"),
                Some(JsonValue::Array(_)) => b.append_value("array"),
                Some(JsonValue::Object(_)) => b.append_value("object"),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct JsonArrayLengthUdf {
    sig: Signature,
}

impl JsonArrayLengthUdf {
    fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for JsonArrayLengthUdf {
    fn name(&self) -> &str {
        "json_array_length"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() || arrays.len() > 2 {
            return Err(DataFusionError::Execution(
                "json_array_length requires 1 or 2 arguments".to_string(),
            ));
        }
        let n = arrays[0].len();
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            let Some(raw) = value_as_string(&arrays[0], row) else {
                out.push(None);
                continue;
            };
            let parsed = serde_json::from_str::<JsonValue>(&raw)
                .map_err(|_| DataFusionError::Execution("malformed JSON".to_string()))?;
            let target = if arrays.len() >= 2 {
                match value_as_string(&arrays[1], row) {
                    Some(p) => navigate_json_path(&parsed, &p)?,
                    None => None,
                }
            } else {
                Some(&parsed)
            };
            out.push(target.and_then(|v| v.as_array()).map(|a| a.len() as i64));
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct JsonValidUdf {
    sig: Signature,
}

impl JsonValidUdf {
    fn new() -> Self {
        Self {
            sig: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for JsonValidUdf {
    fn name(&self) -> &str {
        "json_valid"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let n = arrays[0].len();
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            match value_as_string(&arrays[0], row) {
                None => out.push(None),
                Some(raw) => {
                    let valid = serde_json::from_str::<JsonValue>(&raw).is_ok();
                    out.push(Some(if valid { 1i64 } else { 0i64 }));
                }
            }
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
    }
}

// ---------------------------------------------------------------------------
// 7. TOTAL(x) Aggregate UDF (SQLite exact semantics: returns 0.0 for empty/all-NULL)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct TotalUdaf {
    sig: Signature,
}

impl TotalUdaf {
    fn new() -> Self {
        Self {
            sig: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl AggregateUDFImpl for TotalUdaf {
    fn name(&self) -> &str {
        "total"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Float64)
    }
    fn state_fields(&self, _args: StateFieldsArgs) -> DfResult<Vec<FieldRef>> {
        Ok(vec![Arc::new(Field::new("total_sum", DataType::Float64, false))])
    }
    fn accumulator(&self, _acc_args: AccumulatorArgs) -> DfResult<Box<dyn Accumulator>> {
        Ok(Box::new(TotalAccumulator { sum: 0.0 }))
    }
}

#[derive(Debug)]
struct TotalAccumulator {
    sum: f64,
}

impl Accumulator for TotalAccumulator {
    fn update_batch(&mut self, values: &[ArrayRef]) -> DfResult<()> {
        let arr = &values[0];
        for i in 0..arr.len() {
            if let Some(v) = value_as_f64(arr, i) {
                self.sum += v;
            }
        }
        Ok(())
    }

    fn evaluate(&mut self) -> DfResult<ScalarValue> {
        Ok(ScalarValue::Float64(Some(self.sum)))
    }

    fn size(&self) -> usize {
        std::mem::size_of_val(self)
    }

    fn state(&mut self) -> DfResult<Vec<ScalarValue>> {
        Ok(vec![ScalarValue::Float64(Some(self.sum))])
    }

    fn merge_batch(&mut self, states: &[ArrayRef]) -> DfResult<()> {
        if let Some(arr) = states[0].as_any().downcast_ref::<Float64Array>() {
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    self.sum += arr.value(i);
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 8. GROUP_CONCAT(x [, sep]) Aggregate UDF (exact SQLite default sep ",")
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
struct GroupConcatUdaf {
    sig: Signature,
}

impl GroupConcatUdaf {
    fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl AggregateUDFImpl for GroupConcatUdaf {
    fn name(&self) -> &str {
        "group_concat"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn state_fields(&self, _args: StateFieldsArgs) -> DfResult<Vec<FieldRef>> {
        Ok(vec![
            Arc::new(Field::new("gc_buf", DataType::Utf8, true)),
            Arc::new(Field::new("gc_sep", DataType::Utf8, false)),
        ])
    }
    fn accumulator(&self, _acc_args: AccumulatorArgs) -> DfResult<Box<dyn Accumulator>> {
        Ok(Box::new(GroupConcatAccumulator {
            buf: None,
            sep: ",".to_string(),
        }))
    }
}

#[derive(Debug)]
struct GroupConcatAccumulator {
    buf: Option<String>,
    sep: String,
}

impl Accumulator for GroupConcatAccumulator {
    fn update_batch(&mut self, values: &[ArrayRef]) -> DfResult<()> {
        if values.is_empty() || values.len() > 2 {
            return Err(DataFusionError::Execution(
                "group_concat requires 1 or 2 arguments".to_string(),
            ));
        }
        let vals = &values[0];
        let sep_arr = values.get(1);
        for i in 0..vals.len() {
            if let Some(v) = value_as_string(vals, i) {
                // SQLite group_concat(x): default sep is ","; group_concat(x, NULL): empty sep ""
                let cur_sep = match sep_arr {
                    None => ",".to_string(),
                    Some(s) => value_as_string(s, i).unwrap_or_default(),
                };
                self.sep = cur_sep.clone();
                match &mut self.buf {
                    None => self.buf = Some(v),
                    Some(existing) => {
                        existing.push_str(&cur_sep);
                        existing.push_str(&v);
                    }
                }
            }
        }
        Ok(())
    }

    fn evaluate(&mut self) -> DfResult<ScalarValue> {
        Ok(ScalarValue::Utf8(self.buf.clone()))
    }

    fn size(&self) -> usize {
        std::mem::size_of_val(self)
            + self.buf.as_ref().map(|s| s.capacity()).unwrap_or(0)
            + self.sep.capacity()
    }

    fn state(&mut self) -> DfResult<Vec<ScalarValue>> {
        Ok(vec![
            ScalarValue::Utf8(self.buf.clone()),
            ScalarValue::Utf8(Some(self.sep.clone())),
        ])
    }

    fn merge_batch(&mut self, states: &[ArrayRef]) -> DfResult<()> {
        let bufs = states[0].as_any().downcast_ref::<StringArray>();
        let seps = states[1].as_any().downcast_ref::<StringArray>();
        if let (Some(bufs), Some(seps)) = (bufs, seps) {
            for i in 0..bufs.len() {
                if !bufs.is_null(i) {
                    let s = bufs.value(i);
                    let sep = if !seps.is_null(i) {
                        seps.value(i)
                    } else {
                        ","
                    };
                    self.sep = sep.to_string();
                    match &mut self.buf {
                        None => self.buf = Some(s.to_string()),
                        Some(existing) => {
                            existing.push_str(sep);
                            existing.push_str(s);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
