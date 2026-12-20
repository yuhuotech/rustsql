use super::{is_binary_dt, to_arrays, value_as_string};
use datafusion::arrow::array::{Int64Array, StringBuilder};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, TypeSignature, Volatility,
};
use serde_json::Value as JsonValue;
use std::sync::Arc;

fn navigate_json_path<'a>(root: &'a JsonValue, path: &str) -> DfResult<Option<&'a JsonValue>> {
    let mut cur = root;
    let p = path;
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
                i += 1;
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
pub(super) struct JsonExtractUdf {
    sig: Signature,
}

impl JsonExtractUdf {
    pub(super) fn new() -> Self {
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
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "json_extract on BLOB routed to SQLite".to_string(),
            ));
        }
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
                Some(JsonValue::Number(_)) | Some(JsonValue::Bool(_)) => {
                    return Err(DataFusionError::Execution(
                        "json_extract numeric/boolean scalar routed to SQLite for dynamic typing"
                            .to_string(),
                    ));
                }
                Some(other) => b.append_value(other.to_string()),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

/// Internal sibling used only when `json_extract(...)` is immediately wrapped in `CAST(... AS ...)`,
/// where the outer cast restores the exact SQLite target type.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct JsonExtractTextUdf {
    sig: Signature,
}

impl JsonExtractTextUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for JsonExtractTextUdf {
    fn name(&self) -> &str {
        "json_extract_text"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "json_extract on BLOB routed to SQLite".to_string(),
            ));
        }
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
pub(super) struct JsonTypeUdf {
    sig: Signature,
}

impl JsonTypeUdf {
    pub(super) fn new() -> Self {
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
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "json_extract on BLOB routed to SQLite".to_string(),
            ));
        }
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
pub(super) struct JsonArrayLengthUdf {
    sig: Signature,
}

impl JsonArrayLengthUdf {
    pub(super) fn new() -> Self {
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
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "json function on BLOB routed to SQLite".to_string(),
            ));
        }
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
            out.push(target.map(|v| v.as_array().map_or(0i64, |a| a.len() as i64)));
        }
        Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct JsonValidUdf {
    sig: Signature,
}

impl JsonValidUdf {
    pub(super) fn new() -> Self {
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
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "json function on BLOB routed to SQLite".to_string(),
            ));
        }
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
