mod aggregate;
mod datetime;
mod doris;
mod json;
mod scalar;
mod vector;

use datafusion::arrow::array::{Array, ArrayRef, cast::AsArray};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{AggregateUDF, ScalarFunctionArgs, ScalarUDF};
use datafusion::prelude::SessionContext;
use std::sync::Arc;

/// Pre-built reusable SQLite UDF / UDAF instances cached on `OlapEngine`.
pub fn build_sqlite_udfs() -> (Vec<ScalarUDF>, Vec<AggregateUDF>) {
    let scalars = vec![
        ScalarUDF::from(scalar::IfNullUdf::new()),
        ScalarUDF::from(scalar::IifUdf::new()),
        ScalarUDF::from(scalar::TypeofUdf::new()),
        ScalarUDF::from(datetime::StrftimeUdf::new()),
        ScalarUDF::from(datetime::DateFuncUdf::new("date")),
        ScalarUDF::from(datetime::DateFuncUdf::new("time")),
        ScalarUDF::from(datetime::DateFuncUdf::new("datetime")),
        ScalarUDF::from(datetime::UnixEpochUdf::new()),
        ScalarUDF::from(scalar::InstrUdf::new()),
        ScalarUDF::from(scalar::SqliteSubstrUdf::new()),
        ScalarUDF::from(scalar::SqliteRoundUdf::new()),
        ScalarUDF::from(scalar::SqliteScalarExtremumUdf::new("sqlite_scalar_max", true)),
        ScalarUDF::from(scalar::SqliteScalarExtremumUdf::new("sqlite_scalar_min", false)),
        ScalarUDF::from(scalar::MysqlLeftRightUdf::new("mysql_left", true)),
        ScalarUDF::from(scalar::MysqlLeftRightUdf::new("mysql_right", false)),
        ScalarUDF::from(scalar::SqliteCoalesceUdf::new()),
        ScalarUDF::from(scalar::SqliteNullIfUdf::new()),
        ScalarUDF::from(scalar::SqliteModUdf::new()),
        ScalarUDF::from(scalar::SqliteLikeAsciiUdf::new()),
        ScalarUDF::from(json::JsonExtractUdf::new()),
        ScalarUDF::from(json::JsonExtractTextUdf::new()),
        ScalarUDF::from(json::JsonTypeUdf::new()),
        ScalarUDF::from(json::JsonArrayLengthUdf::new()),
        ScalarUDF::from(json::JsonValidUdf::new()),
        ScalarUDF::from(vector::VecBinaryMetricUdf::new(
            "vec_cosine_distance",
            vector::VecBinaryMetricOp::CosineDistance,
        )),
        ScalarUDF::from(vector::VecBinaryMetricUdf::new(
            "vec_cosine_similarity",
            vector::VecBinaryMetricOp::CosineSimilarity,
        )),
        ScalarUDF::from(vector::VecBinaryMetricUdf::new(
            "vec_l2_distance",
            vector::VecBinaryMetricOp::L2Distance,
        )),
        ScalarUDF::from(vector::VecBinaryMetricUdf::new(
            "vec_dot",
            vector::VecBinaryMetricOp::Dot,
        )),
        ScalarUDF::from(vector::VecNormUdf::new()),
        ScalarUDF::from(vector::VecDimsUdf::new()),
        ScalarUDF::from(vector::VecFromJsonUdf::new()),
        ScalarUDF::from(vector::VecToJsonUdf::new()),
        // Doris / MySQL compatible UDFs for DORIS_CACHE L2 & Hybrid DataFusion execution
        ScalarUDF::from(doris::MysqlConcatUdf::new()),
        ScalarUDF::from(doris::DorisDivUdf::new()),
        ScalarUDF::from(doris::DorisIntDivUdf::new()),
        ScalarUDF::from(doris::LocateUdf::new()),
        ScalarUDF::from(doris::SubstringIndexUdf::new()),
        ScalarUDF::from(doris::FindInSetUdf::new()),
        ScalarUDF::from(doris::DorisRegexpUdf::new()),
        ScalarUDF::from(doris::RegexpExtractUdf::new()),
        ScalarUDF::from(doris::DorisRegexpReplaceUdf::new()),
        ScalarUDF::from(doris::DorisDateFormatUdf::new()),
        ScalarUDF::from(doris::DorisDateAddUdf::new()),
        ScalarUDF::from(doris::DorisDateDiffUdf::new()),
        ScalarUDF::from(doris::DorisTimestampDiffUdf::new()),
        ScalarUDF::from(doris::DorisDatePartUdf::new("year", doris::DorisDatePart::Year)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("month", doris::DorisDatePart::Month)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("day", doris::DorisDatePart::Day)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("dayofmonth", doris::DorisDatePart::Day)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("hour", doris::DorisDatePart::Hour)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("minute", doris::DorisDatePart::Minute)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("second", doris::DorisDatePart::Second)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("dayofweek", doris::DorisDatePart::DayOfWeek)),
        ScalarUDF::from(doris::DorisDatePartUdf::new("weekday", doris::DorisDatePart::Weekday)),
        ScalarUDF::from(doris::DorisStrToDateUdf::new()),
        ScalarUDF::from(doris::DorisLastDayUdf::new()),
        ScalarUDF::from(doris::DorisMakeDateUdf::new()),
        ScalarUDF::from(doris::DorisDateTruncUdf::new()),
    ];
    let aggs = vec![
        AggregateUDF::from(aggregate::TotalUdaf::new()),
        AggregateUDF::from(aggregate::GroupConcatUdaf::new()),
        AggregateUDF::from(aggregate::ExtremumByUdaf::new("max_by", true)),
        AggregateUDF::from(aggregate::ExtremumByUdaf::new("min_by", false)),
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
            | "max_by"
            | "min_by"
            // Window functions
            | "row_number"
            | "rank"
            | "dense_rank"
            | "percent_rank"
            | "cume_dist"
            | "ntile"
            | "lag"
            | "lead"
            | "first_value"
            | "last_value"
            | "nth_value"
            // SQLite & Doris/MySQL scalar UDFs & standard DataFusion scalars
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
            | "locate"
            | "lpad"
            | "rpad"
            | "split_part"
            | "substring_index"
            | "find_in_set"
            | "doris_regexp"
            | "regexp_extract"
            | "doris_regexp_replace"
            | "regexp_replace"
            | "date_format"
            | "doris_date_add"
            | "datediff"
            | "timestampdiff"
            | "year"
            | "month"
            | "day"
            | "dayofmonth"
            | "hour"
            | "minute"
            | "second"
            | "dayofweek"
            | "weekday"
            | "str_to_date"
            | "last_day"
            | "makedate"
            | "doris_date_trunc"
            | "mysql_concat"
            | "doris_div"
            | "doris_int_div"
            | "json_extract"
            | "json_extract_text"
            | "json_type"
            | "json_array_length"
            | "json_valid"
            | "abs"
            | "round"
            | "sqlite_round"
            | "sqlite_scalar_max"
            | "sqlite_scalar_min"
            | "sqlite_substr"
            | "sqlite_coalesce"
            | "sqlite_nullif"
            | "sqlite_mod"
            | "sqlite_like_ascii"
            | "mysql_left"
            | "mysql_right"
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
            | "ln"
            | "log"
            | "log10"
            | "sqrt"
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
            | "vec_cosine_distance"
            | "vec_cosine_similarity"
            | "vec_l2_distance"
            | "vec_dot"
            | "vec_norm"
            | "vec_dims"
            | "vec_from_json"
            | "vec_to_json"
    )
}

pub(super) fn to_arrays(args: &ScalarFunctionArgs) -> DfResult<Vec<ArrayRef>> {
    let n = args.number_rows;
    args.args
        .iter()
        .map(|arg| arg.clone().into_array(n))
        .collect()
}

pub(super) fn value_as_string(arr: &ArrayRef, row: usize) -> Option<String> {
    if matches!(arr.data_type(), DataType::Null) || arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Utf8 => Some(arr.as_string::<i32>().value(row).to_string()),
        DataType::LargeUtf8 => Some(arr.as_string::<i64>().value(row).to_string()),
        DataType::Utf8View => Some(arr.as_string_view().value(row).to_string()),
        DataType::Int64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(row).to_string()),
        DataType::Int32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int32Type>().value(row).to_string()),
        DataType::Int16 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int16Type>().value(row).to_string()),
        DataType::Int8 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Int8Type>().value(row).to_string()),
        DataType::UInt64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt64Type>().value(row).to_string()),
        DataType::UInt32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt32Type>().value(row).to_string()),
        DataType::UInt16 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt16Type>().value(row).to_string()),
        DataType::UInt8 => Some(arr.as_primitive::<datafusion::arrow::datatypes::UInt8Type>().value(row).to_string()),
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row).to_string()),
        DataType::Float32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row).to_string()),
        DataType::Decimal128(_, scale) => {
            let raw = arr
                .as_primitive::<datafusion::arrow::datatypes::Decimal128Type>()
                .value(row);
            Some(crate::olap::context::format_decimal128(raw, *scale))
        }
        DataType::Boolean => Some(if arr.as_boolean().value(row) { "1" } else { "0" }.to_string()),
        _ => ScalarValue::try_from_array(arr, row).ok().map(|s| s.to_string()),
    }
}

pub(super) fn value_as_i64(arr: &ArrayRef, row: usize) -> Option<i64> {
    if matches!(arr.data_type(), DataType::Null) || arr.is_null(row) {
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
        DataType::Decimal128(_, scale) => {
            let raw = arr
                .as_primitive::<datafusion::arrow::datatypes::Decimal128Type>()
                .value(row);
            if *scale <= 0 {
                let mult = 10i128.checked_pow(scale.unsigned_abs() as u32)?;
                i64::try_from(raw.checked_mul(mult)?).ok()
            } else {
                let div = 10i128.checked_pow(*scale as u32)?;
                i64::try_from(raw / div).ok()
            }
        }
        DataType::Boolean => Some(if arr.as_boolean().value(row) { 1 } else { 0 }),
        DataType::Utf8 => arr.as_string::<i32>().value(row).trim().parse::<i64>().ok(),
        DataType::LargeUtf8 => arr.as_string::<i64>().value(row).trim().parse::<i64>().ok(),
        DataType::Utf8View => arr.as_string_view().value(row).trim().parse::<i64>().ok(),
        _ => None,
    }
}

pub(super) fn value_as_f64(arr: &ArrayRef, row: usize) -> Option<f64> {
    if matches!(arr.data_type(), DataType::Null) || arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Float64 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(row)),
        DataType::Float32 => Some(arr.as_primitive::<datafusion::arrow::datatypes::Float32Type>().value(row) as f64),
        DataType::Decimal128(_, scale) => {
            let raw = arr
                .as_primitive::<datafusion::arrow::datatypes::Decimal128Type>()
                .value(row);
            Some(raw as f64 / 10f64.powi(*scale as i32))
        }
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

pub(super) fn value_is_truthy(arr: &ArrayRef, row: usize) -> bool {
    if matches!(arr.data_type(), DataType::Null) || arr.is_null(row) {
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
        DataType::Float64 => {
            let v = arr
                .as_primitive::<datafusion::arrow::datatypes::Float64Type>()
                .value(row);
            v.is_finite() && v != 0.0
        }
        DataType::Float32 => {
            let v = arr
                .as_primitive::<datafusion::arrow::datatypes::Float32Type>()
                .value(row);
            v.is_finite() && v != 0.0
        }
        DataType::Decimal128(_, _) => {
            arr.as_primitive::<datafusion::arrow::datatypes::Decimal128Type>()
                .value(row)
                != 0
        }
        DataType::Utf8 => sqlite_str_is_truthy(arr.as_string::<i32>().value(row)),
        DataType::LargeUtf8 => sqlite_str_is_truthy(arr.as_string::<i64>().value(row)),
        DataType::Utf8View => sqlite_str_is_truthy(arr.as_string_view().value(row)),
        _ => false,
    }
}

/// SQLite truthiness for TEXT values: parse leading decimal/float prefix (ignoring trailing
/// non-numeric text, rejecting NaN/Inf) and compare non-zero.
fn sqlite_str_is_truthy(s: &str) -> bool {
    let b = s.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    if i < n && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let mut has_digit = false;
    while i < n && b[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < n && b[i] == b'.' {
        i += 1;
        while i < n && b[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if !has_digit {
        return false;
    }
    let exp_start = i;
    if i < n && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < n && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = false;
        while i < n && b[i].is_ascii_digit() {
            exp_digits = true;
            i += 1;
        }
        if !exp_digits {
            i = exp_start;
        }
    }
    s[start..i]
        .parse::<f64>()
        .map(|v| v.is_finite() && v != 0.0)
        .unwrap_or(false)
}

pub(super) fn is_int_dt(dt: &DataType) -> bool {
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

pub(super) fn is_float_dt(dt: &DataType) -> bool {
    matches!(dt, DataType::Float32 | DataType::Float64)
}

pub(super) fn is_binary_dt(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Binary | DataType::LargeBinary | DataType::BinaryView
    )
}

pub(super) fn is_string_dt(dt: &DataType) -> bool {
    matches!(dt, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View)
}

/// Coerce two SQLite branch types (for `IFNULL` / `IIF`) strictly; incompatible pairs such as
/// `Int64` vs `Utf8` return `Err` so Auto mode falls back to SQLite instead of silently casting to NULL.
pub(super) fn strict_branch_return_type(a: &DataType, b: &DataType) -> DfResult<DataType> {
    if *a == DataType::Null {
        Ok(b.clone())
    } else if *b == DataType::Null || a == b {
        Ok(a.clone())
    } else if is_int_dt(a) && is_int_dt(b) {
        Ok(DataType::Int64)
    } else if (is_int_dt(a) || is_float_dt(a)) && (is_int_dt(b) || is_float_dt(b)) {
        Ok(DataType::Float64)
    } else if is_string_dt(a) && is_string_dt(b) {
        Ok(DataType::Utf8View)
    } else if is_binary_dt(a) && is_binary_dt(b) {
        Ok(DataType::Binary)
    } else {
        Err(DataFusionError::Plan(format!(
            "mixed SQLite branch types ({a:?} vs {b:?}) routed to SQLite"
        )))
    }
}

pub(super) fn strict_cast(arr: &ArrayRef, target_dt: &DataType) -> DfResult<ArrayRef> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use datafusion::arrow::array::{
        BinaryArray, BooleanArray, Decimal128Array, Float32Array, Float64Array, Int8Array,
        Int16Array, Int32Array, Int64Array, LargeStringArray, NullArray, StringArray,
        StringViewArray, UInt8Array, UInt16Array, UInt32Array, UInt64Array,
    };

    #[test]
    fn supported_olap_function_whitelist_and_value_coercions_cover_all_arrow_types() {
        for f in [
            "count", "sum", "avg", "min", "max", "total", "group_concat", "string_agg",
            "approx_distinct", "median", "stddev", "variance", "max_by", "min_by",
            "row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile",
            "lag", "lead", "first_value", "last_value", "nth_value", "ifnull", "coalesce",
            "nullif", "iif", "typeof", "strftime", "date", "time", "datetime", "unixepoch",
            "instr", "locate", "lpad", "rpad", "split_part", "substring_index", "find_in_set",
            "doris_regexp", "regexp_extract", "doris_regexp_replace", "regexp_replace",
            "date_format", "doris_date_add", "datediff", "timestampdiff", "year", "month",
            "day", "dayofmonth", "hour", "minute", "second", "dayofweek", "weekday",
            "str_to_date", "last_day", "makedate", "doris_date_trunc", "mysql_concat",
            "doris_div", "doris_int_div", "json_extract", "json_extract_text", "json_type",
            "json_array_length", "json_valid", "abs", "round", "sqlite_round",
            "sqlite_scalar_max", "sqlite_scalar_min", "sqlite_substr", "sqlite_coalesce",
            "sqlite_nullif", "sqlite_mod", "sqlite_like_ascii", "mysql_left", "mysql_right",
            "greatest", "least", "ceil", "ceiling", "floor", "pow", "power", "mod", "sign",
            "exp", "ln", "log", "log10", "sqrt", "length", "char_length", "octet_length",
            "lower", "upper", "trim", "ltrim", "rtrim", "substr", "substring", "replace",
            "concat", "concat_ws", "left", "right", "reverse", "md5", "vec_cosine_distance",
            "vec_cosine_similarity", "vec_l2_distance", "vec_dot", "vec_norm", "vec_dims",
            "vec_from_json", "vec_to_json",
        ] {
            assert!(is_supported_olap_function(f), "expected whitelisted: {f}");
        }
        assert!(!is_supported_olap_function("curdate"));
        assert!(!is_supported_olap_function("bogus_fn"));

        // Exercise value_as_string / value_as_i64 / value_as_f64 / value_is_truthy across all Arrow types
        let null_arr: ArrayRef = Arc::new(NullArray::new(1));
        assert_eq!(value_as_string(&null_arr, 0), None);
        assert_eq!(value_as_i64(&null_arr, 0), None);
        assert_eq!(value_as_f64(&null_arr, 0), None);
        assert!(!value_is_truthy(&null_arr, 0));

        let typed_arrays: Vec<ArrayRef> = vec![
            Arc::new(Int8Array::from(vec![Some(-5i8), Some(0)])),
            Arc::new(Int16Array::from(vec![Some(16i16), Some(0)])),
            Arc::new(Int32Array::from(vec![Some(32i32), Some(0)])),
            Arc::new(Int64Array::from(vec![Some(64i64), Some(0)])),
            Arc::new(UInt8Array::from(vec![Some(8u8), Some(0)])),
            Arc::new(UInt16Array::from(vec![Some(16u16), Some(0)])),
            Arc::new(UInt32Array::from(vec![Some(32u32), Some(0)])),
            Arc::new(UInt64Array::from(vec![Some(64u64), Some(0)])),
            Arc::new(Float32Array::from(vec![Some(2.5f32), Some(0.0)])),
            Arc::new(Float64Array::from(vec![Some(3.5f64), Some(0.0)])),
            Arc::new(BooleanArray::from(vec![Some(true), Some(false)])),
            Arc::new(StringArray::from(vec![Some("12.5"), Some("0")])),
            Arc::new(LargeStringArray::from(vec![Some("  +1.5e2abc"), Some("0.0e+5")])),
            Arc::new(StringViewArray::from(vec![Some("-3.25"), Some("no_num")])),
            Arc::new(
                Decimal128Array::from(vec![Some(1250i128), Some(0)])
                    .with_precision_and_scale(10, 2)
                    .unwrap(),
            ),
            Arc::new(
                Decimal128Array::from(vec![Some(7i128), Some(0)])
                    .with_precision_and_scale(10, -2)
                    .unwrap(),
            ),
            Arc::new(BinaryArray::from(vec![Some(b"hi".as_slice()), None])),
        ];
        for arr in &typed_arrays {
            assert!(value_as_string(arr, 0).is_some(), "dt={:?}", arr.data_type());
            let _ = value_as_i64(arr, 0);
            let _ = value_as_f64(arr, 0);
            let _ = value_is_truthy(arr, 0);
            let _ = value_is_truthy(arr, 1);
        }
        let dec_pos: ArrayRef = Arc::new(
            Decimal128Array::from(vec![Some(1250i128), Some(0)])
                .with_precision_and_scale(10, 2)
                .unwrap(),
        );
        assert_eq!(value_as_string(&dec_pos, 0).as_deref(), Some("12.50"));
        assert_eq!(value_as_i64(&dec_pos, 0), Some(12));
        assert!((value_as_f64(&dec_pos, 0).unwrap() - 12.5).abs() < 1e-9);
        assert!(value_is_truthy(&dec_pos, 0));
        assert!(!value_is_truthy(&dec_pos, 1));

        assert!(sqlite_str_is_truthy("  -1.2e+2trailing"));
        assert!(sqlite_str_is_truthy("3e"));
        assert!(!sqlite_str_is_truthy("abc"));
        assert!(!sqlite_str_is_truthy("  0.00e-3"));

        // strict_branch_return_type & strict_cast branches
        assert_eq!(
            strict_branch_return_type(&DataType::Null, &DataType::Int32).unwrap(),
            DataType::Int32
        );
        assert_eq!(
            strict_branch_return_type(&DataType::Int16, &DataType::Int64).unwrap(),
            DataType::Int64
        );
        assert_eq!(
            strict_branch_return_type(&DataType::Int32, &DataType::Float32).unwrap(),
            DataType::Float64
        );
        assert_eq!(
            strict_branch_return_type(&DataType::Utf8, &DataType::Utf8View).unwrap(),
            DataType::Utf8View
        );
        assert_eq!(
            strict_branch_return_type(&DataType::Binary, &DataType::LargeBinary).unwrap(),
            DataType::Binary
        );
        assert!(strict_branch_return_type(&DataType::Int64, &DataType::Utf8).is_err());
        let s_arr: ArrayRef = Arc::new(StringArray::from(vec!["not_int"]));
        assert!(strict_cast(&s_arr, &DataType::Int64).is_err());
    }
}
