use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};
use datafusion::arrow::array::{
    Array, ArrayRef, BooleanArray, Float64Array, Int64Array, StringArray, StringBuilder,
    cast::AsArray,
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

/// Register high-frequency SQLite analytical functions into a DataFusion SessionContext.
pub fn register_sqlite_udfs(ctx: &SessionContext) {
    ctx.register_udf(ScalarUDF::from(IfNullUdf::new()));
    ctx.register_udf(ScalarUDF::from(IifUdf::new()));
    ctx.register_udf(ScalarUDF::from(TypeofUdf::new()));
    ctx.register_udf(ScalarUDF::from(StrftimeUdf::new()));
    ctx.register_udf(ScalarUDF::from(DateFuncUdf::new("date")));
    ctx.register_udf(ScalarUDF::from(DateFuncUdf::new("time")));
    ctx.register_udf(ScalarUDF::from(DateFuncUdf::new("datetime")));
    ctx.register_udf(ScalarUDF::from(UnixEpochUdf::new()));
    ctx.register_udf(ScalarUDF::from(InstrUdf::new()));
    ctx.register_udf(ScalarUDF::from(JsonExtractUdf::new()));
    ctx.register_udf(ScalarUDF::from(JsonTypeUdf::new()));
    ctx.register_udf(ScalarUDF::from(JsonArrayLengthUdf::new()));
    ctx.register_udf(ScalarUDF::from(JsonValidUdf::new()));

    ctx.register_udaf(AggregateUDF::from(TotalUdaf::new()));
    ctx.register_udaf(AggregateUDF::from(GroupConcatUdaf::new()));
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
            | "greatest"
            | "least"
            | "ceil"
            | "ceiling"
            | "floor"
            | "sqrt"
            | "pow"
            | "power"
            | "mod"
            | "sign"
            | "ln"
            | "log"
            | "log10"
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
            | "hex"
            | "md5"
    )
}

// ---------------------------------------------------------------------------
// Helpers to convert ColumnarValue args into uniform ArrayRefs
// ---------------------------------------------------------------------------
fn to_arrays(args: &ScalarFunctionArgs) -> DfResult<Vec<ArrayRef>> {
    let n = args.number_rows.max(1);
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
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row).to_string()),
        DataType::Boolean => Some(if arr.as_boolean().value(row) { "1" } else { "0" }.to_string()),
        _ => ScalarValue::try_from_array(arr, row).ok().map(|s| s.to_string()),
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
        DataType::UInt64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row) as f64),
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<f64>().ok(),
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
        DataType::Float64 => arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row) != 0.0,
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<f64>().map(|v| v != 0.0).unwrap_or(false),
        _ => false,
    }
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
        if a == DataType::Null {
            Ok(b)
        } else if b == DataType::Null || a == b {
            Ok(a)
        } else if matches!(
            (&a, &b),
            (DataType::Int64, DataType::Float64) | (DataType::Float64, DataType::Int64)
        ) {
            Ok(DataType::Float64)
        } else {
            Ok(a)
        }
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let target_dt = args.return_field.data_type();
        let a = datafusion::arrow::compute::cast(&arrays[0], target_dt)?;
        let b = datafusion::arrow::compute::cast(&arrays[1], target_dt)?;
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
        if t == DataType::Null {
            Ok(f)
        } else if f == DataType::Null || t == f {
            Ok(t)
        } else if matches!(
            (&t, &f),
            (DataType::Int64, DataType::Float64) | (DataType::Float64, DataType::Int64)
        ) {
            Ok(DataType::Float64)
        } else {
            Ok(t)
        }
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let arrays = to_arrays(&args)?;
        let target_dt = args.return_field.data_type();
        let cond_arr = &arrays[0];
        let t = datafusion::arrow::compute::cast(&arrays[1], target_dt)?;
        let f = datafusion::arrow::compute::cast(&arrays[2], target_dt)?;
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
fn parse_sqlite_datetime(input: &str, modifiers: &[&str]) -> Option<NaiveDateTime> {
    let mut dt = if input.eq_ignore_ascii_case("now") {
        chrono::Utc::now().naive_utc()
    } else if modifiers.iter().any(|m| m.eq_ignore_ascii_case("unixepoch")) {
        let secs: f64 = input.trim().parse().ok()?;
        let whole = secs.trunc() as i64;
        let nanos = ((secs - secs.trunc()) * 1e9) as u32;
        chrono::DateTime::from_timestamp(whole, nanos)?.naive_utc()
    } else if let Ok(d) = NaiveDateTime::parse_from_str(input.trim(), "%Y-%m-%d %H:%M:%S%.f") {
        d
    } else if let Ok(d) = NaiveDateTime::parse_from_str(input.trim(), "%Y-%m-%dT%H:%M:%S%.f") {
        d
    } else if let Ok(d) = NaiveDateTime::parse_from_str(input.trim(), "%Y-%m-%d %H:%M") {
        d
    } else if let Ok(d) = NaiveDate::parse_from_str(input.trim(), "%Y-%m-%d") {
        d.and_hms_opt(0, 0, 0)?
    } else if let Ok(r) = chrono::DateTime::parse_from_rfc3339(input.trim()) {
        r.naive_utc()
    } else if let Ok(ts) = input.trim().parse::<i64>() {
        // Support plain unix timestamp integers when passed to date functions
        chrono::DateTime::from_timestamp(ts, 0)?.naive_utc()
    } else {
        return None;
    };

    // Apply common SQLite modifiers (start of day/month/year, +/-N days/hours/minutes/seconds)
    for m in modifiers {
        let lower = m.trim().to_ascii_lowercase();
        match lower.as_str() {
            "unixepoch" | "auto" => {}
            "start of day" => {
                dt = dt.date().and_hms_opt(0, 0, 0)?;
            }
            "start of month" => {
                dt = NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)?.and_hms_opt(0, 0, 0)?;
            }
            "start of year" => {
                dt = NaiveDate::from_ymd_opt(dt.year(), 1, 1)?.and_hms_opt(0, 0, 0)?;
            }
            _ => {
                let parts: Vec<&str> = lower.split_whitespace().collect();
                if parts.len() == 2
                    && let Ok(val) = parts[0].parse::<i64>()
                {
                    match parts[1] {
                        "day" | "days" => dt += chrono::Duration::days(val),
                        "hour" | "hours" => dt += chrono::Duration::hours(val),
                        "minute" | "minutes" => dt += chrono::Duration::minutes(val),
                        "second" | "seconds" => dt += chrono::Duration::seconds(val),
                        _ => {}
                    }
                }
            }
        }
    }
    Some(dt)
}

fn format_sqlite_strftime(fmt: &str, dt: NaiveDateTime) -> String {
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
            Some('w') => out.push_str(&format!("{}", dt.weekday().num_days_from_sunday())),
            Some('j') => out.push_str(&format!("{:03}", dt.ordinal())),
            Some('W') => out.push_str(&format!("{:02}", dt.iso_week().week())),
            Some('s') => out.push_str(&format!("{}", dt.and_utc().timestamp())),
            Some('F') => out.push_str(&format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day())),
            Some('T') => out.push_str(&format!("{:02}:{:02}:{:02}", dt.hour(), dt.minute(), dt.second())),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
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
            let mod_strings: Vec<String> = arrays[2..]
                .iter()
                .filter_map(|a| value_as_string(a, row))
                .collect();
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
            if let Some(dt) = parse_sqlite_datetime(&ts, &mods) {
                b.append_value(format_sqlite_strftime(&fmt, dt));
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
        let arrays = to_arrays(&args)?;
        if arrays.is_empty() {
            return Err(DataFusionError::Execution(format!(
                "{} requires at least 1 argument",
                self.func_name
            )));
        }
        let fmt = match self.func_name {
            "date" => "%Y-%m-%d",
            "time" => "%H:%M:%S",
            _ => "%Y-%m-%d %H:%M:%S",
        };
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 19);
        for row in 0..n {
            let Some(ts) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let mod_strings: Vec<String> = arrays[1..]
                .iter()
                .filter_map(|a| value_as_string(a, row))
                .collect();
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
            if let Some(dt) = parse_sqlite_datetime(&ts, &mods) {
                b.append_value(format_sqlite_strftime(fmt, dt));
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
            let mod_strings: Vec<String> = arrays[1..]
                .iter()
                .filter_map(|a| value_as_string(a, row))
                .collect();
            let mods: Vec<&str> = mod_strings.iter().map(|s| s.as_str()).collect();
            vals.push(parse_sqlite_datetime(&ts, &mods).map(|dt| dt.and_utc().timestamp()));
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
// 6. SQLite JSON1 functions: json_extract / json_type / json_array_length / json_valid
// ---------------------------------------------------------------------------
fn navigate_json_path<'a>(root: &'a JsonValue, path: &str) -> Option<&'a JsonValue> {
    let mut cur = root;
    let p = path.trim();
    if p == "$" {
        return Some(cur);
    }
    let rest = p.strip_prefix('$')?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                let key = &rest[start..i];
                cur = cur.as_object()?.get(key)?;
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                let idx_str = &rest[start..i];
                i += 1; // skip ']'
                let idx: usize = idx_str.parse().ok()?;
                cur = cur.as_array()?.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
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
            let Ok(parsed) = serde_json::from_str::<JsonValue>(&raw) else {
                b.append_null();
                continue;
            };
            match navigate_json_path(&parsed, &path) {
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
        let n = arrays[0].len();
        let mut b = StringBuilder::with_capacity(n, n * 8);
        for row in 0..n {
            let Some(raw) = value_as_string(&arrays[0], row) else {
                b.append_null();
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<JsonValue>(&raw) else {
                b.append_null();
                continue;
            };
            let target = if arrays.len() >= 2 {
                let Some(path) = value_as_string(&arrays[1], row) else {
                    b.append_null();
                    continue;
                };
                navigate_json_path(&parsed, &path)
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
        let n = arrays[0].len();
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            let Some(raw) = value_as_string(&arrays[0], row) else {
                out.push(None);
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<JsonValue>(&raw) else {
                out.push(None);
                continue;
            };
            let target = if arrays.len() >= 2 {
                match value_as_string(&arrays[1], row) {
                    Some(p) => navigate_json_path(&parsed, &p),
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
        let vals = &values[0];
        let sep_arr = values.get(1);
        for i in 0..vals.len() {
            if let Some(v) = value_as_string(vals, i) {
                let cur_sep = sep_arr
                    .and_then(|s| value_as_string(s, i))
                    .unwrap_or_else(|| ",".to_string());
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
