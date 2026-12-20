use super::{
    is_binary_dt, is_float_dt, is_int_dt, strict_branch_return_type, strict_cast, to_arrays,
    value_as_f64, value_as_i64, value_as_string, value_is_truthy,
};
use datafusion::arrow::array::{
    Array, BooleanArray, Float64Array, Int64Array, LargeStringArray, StringArray, StringBuilder,
    StringViewArray, new_empty_array, new_null_array,
};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, TypeSignature, Volatility,
};
use std::sync::Arc;

/// Extract a constant integer argument directly from a `ColumnarValue::Scalar` without
/// materializing a full batch-sized array. Returns `None` when the argument is an array.
#[inline]
fn scalar_arg_as_i64(arg: &ColumnarValue) -> Option<Option<i64>> {
    match arg {
        ColumnarValue::Scalar(sv) => match sv {
            ScalarValue::Null => Some(None),
            ScalarValue::Int64(v) => Some(*v),
            ScalarValue::Int32(v) => Some(v.map(|x| x as i64)),
            ScalarValue::Int16(v) => Some(v.map(|x| x as i64)),
            ScalarValue::Int8(v) => Some(v.map(|x| x as i64)),
            ScalarValue::UInt64(v) => Some(v.and_then(|x| i64::try_from(x).ok())),
            ScalarValue::UInt32(v) => Some(v.map(|x| x as i64)),
            ScalarValue::UInt16(v) => Some(v.map(|x| x as i64)),
            ScalarValue::UInt8(v) => Some(v.map(|x| x as i64)),
            ScalarValue::Float64(v) => Some(v.map(|x| x as i64)),
            ScalarValue::Float32(v) => Some(v.map(|x| x as i64)),
            ScalarValue::Boolean(v) => Some(v.map(|b| if b { 1 } else { 0 })),
            ScalarValue::Utf8(v) | ScalarValue::LargeUtf8(v) | ScalarValue::Utf8View(v) => {
                Some(v.as_deref().and_then(|s| s.trim().parse::<i64>().ok()))
            }
            _ => None,
        },
        ColumnarValue::Array(_) => None,
    }
}

/// Zero-allocation SQLite-exact substring slice (`SUBSTR(X, Y [, Z])`).
#[inline]
fn sqlite_substr_slice(s: &str, start_y: i64, len_z: Option<i64>) -> &str {
    if s.is_ascii() {
        let total = s.len() as i64;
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
        return if lo < hi { &s[lo..hi] } else { "" };
    }

    // Non-ASCII UTF-8 path: zero heap allocations via char_indices byte offsets.
    if start_y >= 0 && len_z.is_none_or(|z| z >= 0) {
        let p0 = if start_y > 0 { start_y - 1 } else { -1 };
        let lo = p0.max(0) as usize;
        let hi_opt = len_z.map(|z| p0.saturating_add(z).max(0) as usize);
        if let Some(hi) = hi_opt
            && lo >= hi
        {
            return "";
        }
        let mut byte_lo = None;
        let mut byte_hi = s.len();
        for (char_idx, (byte_idx, _)) in s.char_indices().enumerate() {
            if char_idx == lo {
                byte_lo = Some(byte_idx);
                if hi_opt.is_none() {
                    return &s[byte_idx..];
                }
            }
            if let Some(hi) = hi_opt
                && char_idx == hi
            {
                byte_hi = byte_idx;
                break;
            }
        }
        return match byte_lo {
            Some(bl) if bl < byte_hi => &s[bl..byte_hi],
            _ => "",
        };
    }

    let total = s.chars().count() as i64;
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
    if lo >= hi {
        return "";
    }
    let mut byte_lo = s.len();
    let mut byte_hi = s.len();
    for (char_idx, (byte_idx, _)) in s.char_indices().enumerate() {
        if char_idx == lo {
            byte_lo = byte_idx;
        }
        if char_idx == hi {
            byte_hi = byte_idx;
            break;
        }
    }
    if byte_lo < byte_hi {
        &s[byte_lo..byte_hi]
    } else {
        ""
    }
}

/// Zero-allocation slice helper for MySQL `LEFT(s, count)` / `RIGHT(s, count)`.
#[inline]
fn left_right_slice(s: &str, count: i64, is_left: bool) -> &str {
    if count <= 0 {
        return "";
    }
    let cnt = count as usize;
    if s.is_ascii() {
        if cnt >= s.len() {
            return s;
        }
        return if is_left {
            &s[..cnt]
        } else {
            &s[s.len() - cnt..]
        };
    }
    if is_left {
        match s.char_indices().nth(cnt) {
            Some((byte_idx, _)) => &s[..byte_idx],
            None => s,
        }
    } else {
        let total = s.chars().count();
        let skip = total.saturating_sub(cnt);
        match s.char_indices().nth(skip) {
            Some((byte_idx, _)) => &s[byte_idx..],
            None => "",
        }
    }
}

// ---------------------------------------------------------------------------
// 1. IFNULL(a, b)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct IfNullUdf {
    sig: Signature,
}

impl IfNullUdf {
    pub(super) fn new() -> Self {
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
        // Fast path: when LHS has zero NULLs, return it zero-copy without allocating a mask.
        if a.null_count() == 0 {
            return Ok(ColumnarValue::Array(a));
        }
        let b = strict_cast(&arrays[1], target_dt)?;
        if a.null_count() == a.len() {
            return Ok(ColumnarValue::Array(b));
        }
        let bool_arr = match a.nulls() {
            Some(nulls) => BooleanArray::new(nulls.inner().clone(), None),
            None => return Ok(ColumnarValue::Array(a)),
        };
        let out = datafusion::arrow::compute::kernels::zip::zip(&bool_arr, &a, &b)?;
        Ok(ColumnarValue::Array(out))
    }
}

// ---------------------------------------------------------------------------
// 2. IIF(cond, true_val, false_val)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct IifUdf {
    sig: Signature,
}

impl IifUdf {
    pub(super) fn new() -> Self {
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
pub(super) struct TypeofUdf {
    sig: Signature,
}

impl TypeofUdf {
    pub(super) fn new() -> Self {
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
// 4. INSTR(haystack, needle) - 1-based char position in SQLite
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct InstrUdf {
    sig: Signature,
}

impl InstrUdf {
    pub(super) fn new() -> Self {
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
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Int64)));
        }
        // Fast path: string array haystack + constant string scalar needle (zero per-row String alloc).
        if let (ColumnarValue::Array(hay_arr), ColumnarValue::Scalar(needle_sv)) =
            (&args.args[0], &args.args[1])
            && !is_binary_dt(hay_arr.data_type())
        {
            let needle_opt: Option<&str> = match needle_sv {
                ScalarValue::Null => {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Int64, n)));
                }
                ScalarValue::Utf8(s) | ScalarValue::LargeUtf8(s) | ScalarValue::Utf8View(s) => {
                    match s.as_deref() {
                        Some(v) => Some(v),
                        None => {
                            return Ok(ColumnarValue::Array(new_null_array(&DataType::Int64, n)));
                        }
                    }
                }
                _ => None,
            };
            if let Some(needle) = needle_opt {
                let compute_pos = |hay: &str| -> i64 {
                    if needle.is_empty() {
                        1
                    } else if let Some(byte_idx) = hay.find(needle) {
                        if hay.is_ascii() {
                            byte_idx as i64 + 1
                        } else {
                            hay[..byte_idx].chars().count() as i64 + 1
                        }
                    } else {
                        0
                    }
                };
                if let Some(sa) = hay_arr.as_any().downcast_ref::<StringArray>() {
                    let out: Int64Array = sa.iter().map(|opt| opt.map(compute_pos)).collect();
                    return Ok(ColumnarValue::Array(Arc::new(out)));
                }
                if let Some(sa) = hay_arr.as_any().downcast_ref::<StringViewArray>() {
                    let out: Int64Array = sa.iter().map(|opt| opt.map(compute_pos)).collect();
                    return Ok(ColumnarValue::Array(Arc::new(out)));
                }
                if let Some(sa) = hay_arr.as_any().downcast_ref::<LargeStringArray>() {
                    let out: Int64Array = sa.iter().map(|opt| opt.map(compute_pos)).collect();
                    return Ok(ColumnarValue::Array(Arc::new(out)));
                }
            }
        }

        let arrays = to_arrays(&args)?;
        if is_binary_dt(arrays[0].data_type()) || is_binary_dt(arrays[1].data_type()) {
            return Err(DataFusionError::Execution(
                "instr on BLOB routed to SQLite".to_string(),
            ));
        }
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            match (value_as_string(&arrays[0], row), value_as_string(&arrays[1], row)) {
                (Some(hay), Some(needle)) => {
                    if needle.is_empty() {
                        out.push(Some(1i64));
                    } else if let Some(byte_idx) = hay.find(&needle) {
                        let char_pos = if hay.is_ascii() {
                            byte_idx as i64 + 1
                        } else {
                            hay[..byte_idx].chars().count() as i64 + 1
                        };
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
// 5. SQLite-exact scalar SUBSTR(X, Y [, Z])
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteSubstrUdf {
    sig: Signature,
}

impl SqliteSubstrUdf {
    pub(super) fn new() -> Self {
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
        if args.args.len() < 2 || args.args.len() > 3 {
            return Err(DataFusionError::Execution(
                "substr requires 2 or 3 arguments".to_string(),
            ));
        }
        if is_binary_dt(&args.args[0].data_type()) {
            return Err(DataFusionError::Execution(
                "substr on BLOB routed to SQLite".to_string(),
            ));
        }
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Utf8)));
        }

        // Fast path: constant start_y (and optional constant len_z) over a string array.
        // Zero per-row heap allocations (eliminates Vec<char> + String allocations on 10M+ rows).
        if let Some(const_start_opt) = scalar_arg_as_i64(&args.args[1]) {
            let const_len_res: Option<Option<i64>> = if args.args.len() == 3 {
                scalar_arg_as_i64(&args.args[2])
            } else {
                Some(None)
            };
            if let Some(const_len_opt) = const_len_res {
                let Some(start_y) = const_start_opt else {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8, n)));
                };
                if args.args.len() == 3 && const_len_opt.is_none() {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8, n)));
                }
                let est_per_row = const_len_opt
                    .map(|z| z.unsigned_abs().min(64) as usize)
                    .unwrap_or(16);

                if let ColumnarValue::Array(src_arr) = &args.args[0] {
                    if let Some(sa) = src_arr.as_any().downcast_ref::<StringArray>() {
                        let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                        for opt_s in sa.iter() {
                            match opt_s {
                                Some(s) => {
                                    b.append_value(sqlite_substr_slice(s, start_y, const_len_opt))
                                }
                                None => b.append_null(),
                            }
                        }
                        return Ok(ColumnarValue::Array(Arc::new(b.finish())));
                    }
                    if let Some(sa) = src_arr.as_any().downcast_ref::<StringViewArray>() {
                        let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                        for opt_s in sa.iter() {
                            match opt_s {
                                Some(s) => {
                                    b.append_value(sqlite_substr_slice(s, start_y, const_len_opt))
                                }
                                None => b.append_null(),
                            }
                        }
                        return Ok(ColumnarValue::Array(Arc::new(b.finish())));
                    }
                    if let Some(sa) = src_arr.as_any().downcast_ref::<LargeStringArray>() {
                        let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                        for opt_s in sa.iter() {
                            match opt_s {
                                Some(s) => {
                                    b.append_value(sqlite_substr_slice(s, start_y, const_len_opt))
                                }
                                None => b.append_null(),
                            }
                        }
                        return Ok(ColumnarValue::Array(Arc::new(b.finish())));
                    }
                }
            }
        }

        // General fallback (dynamic start/len arrays or numeric-as-string input).
        let arrays = to_arrays(&args)?;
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
            b.append_value(sqlite_substr_slice(&s, start_y, len_z));
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// 6. SQLite-exact ROUND(X [, Y]) (returns Float64; negative Y clamps to 0)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteRoundUdf {
    sig: Signature,
}

impl SqliteRoundUdf {
    pub(super) fn new() -> Self {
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
                d.clamp(0, 30) as i32
            } else {
                0
            };
            let rounded = if digits == 0 {
                val.round()
            } else if val.abs() >= 4_503_599_627_370_496.0 {
                // IEEE-754 f64 values >= 2^52 already have zero fractional bits; scaling by 10^d
                // would only lose precision or overflow to Infinity.
                val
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
// 7. SQLite-exact multi-arg scalar MAX(a, b, ...) / MIN(a, b, ...)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteScalarExtremumUdf {
    func_name: &'static str,
    is_max: bool,
    sig: Signature,
}

impl SqliteScalarExtremumUdf {
    pub(super) fn new(func_name: &'static str, is_max: bool) -> Self {
        Self {
            func_name,
            is_max,
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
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
        } else if non_null
            .iter()
            .all(|dt| matches!(dt, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View))
        {
            Ok(DataType::Utf8)
        } else {
            Err(DataFusionError::Plan(format!(
                "mixed or binary types in {} routed to SQLite",
                self.func_name
            )))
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
                                    Some(cur) => if self.is_max { cur.max(v) } else { cur.min(v) },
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
// 8. MySQL-exact LEFT(s, n) / RIGHT(s, n) (negative/zero n returns "")
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct MysqlLeftRightUdf {
    func_name: &'static str,
    is_left: bool,
    sig: Signature,
}

impl MysqlLeftRightUdf {
    pub(super) fn new(func_name: &'static str, is_left: bool) -> Self {
        Self {
            func_name,
            is_left,
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for MysqlLeftRightUdf {
    fn name(&self) -> &str {
        self.func_name
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.first().is_some_and(is_binary_dt) {
            return Err(DataFusionError::Plan(format!(
                "{} on BLOB routed to SQLite",
                self.func_name
            )));
        }
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Utf8)));
        }
        if let (ColumnarValue::Array(src_arr), Some(const_cnt_opt)) =
            (&args.args[0], scalar_arg_as_i64(&args.args[1]))
        {
            let Some(cnt) = const_cnt_opt else {
                return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8, n)));
            };
            let est_per_row = cnt.clamp(0, 64) as usize;
            if let Some(sa) = src_arr.as_any().downcast_ref::<StringArray>() {
                let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                for opt_s in sa.iter() {
                    match opt_s {
                        Some(s) => b.append_value(left_right_slice(s, cnt, self.is_left)),
                        None => b.append_null(),
                    }
                }
                return Ok(ColumnarValue::Array(Arc::new(b.finish())));
            }
            if let Some(sa) = src_arr.as_any().downcast_ref::<StringViewArray>() {
                let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                for opt_s in sa.iter() {
                    match opt_s {
                        Some(s) => b.append_value(left_right_slice(s, cnt, self.is_left)),
                        None => b.append_null(),
                    }
                }
                return Ok(ColumnarValue::Array(Arc::new(b.finish())));
            }
            if let Some(sa) = src_arr.as_any().downcast_ref::<LargeStringArray>() {
                let mut b = StringBuilder::with_capacity(n, n.saturating_mul(est_per_row));
                for opt_s in sa.iter() {
                    match opt_s {
                        Some(s) => b.append_value(left_right_slice(s, cnt, self.is_left)),
                        None => b.append_null(),
                    }
                }
                return Ok(ColumnarValue::Array(Arc::new(b.finish())));
            }
        }

        let arrays = to_arrays(&args)?;
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for row in 0..n {
            let (Some(s), Some(count)) = (
                value_as_string(&arrays[0], row),
                value_as_i64(&arrays[1], row),
            ) else {
                b.append_null();
                continue;
            };
            b.append_value(left_right_slice(&s, count, self.is_left));
        }
        Ok(ColumnarValue::Array(Arc::new(b.finish())))
    }
}

// ---------------------------------------------------------------------------
// 9. SQLite-strict COALESCE(a, b, ...) (rejects mixed type families to SQLite)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteCoalesceUdf {
    sig: Signature,
}

impl SqliteCoalesceUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::new(TypeSignature::VariadicAny, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SqliteCoalesceUdf {
    fn name(&self) -> &str {
        "sqlite_coalesce"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.is_empty() {
            return Err(DataFusionError::Plan(
                "coalesce requires at least 1 argument".to_string(),
            ));
        }
        let mut acc = DataType::Null;
        for dt in arg_types {
            acc = strict_branch_return_type(&acc, dt)?;
        }
        Ok(acc)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        if *target_dt == DataType::Null {
            return Ok(ColumnarValue::Array(
                datafusion::arrow::array::new_null_array(&DataType::Null, n),
            ));
        }
        let raw_arrays = to_arrays(&args)?;
        let mut casted = Vec::with_capacity(raw_arrays.len());
        for arr in &raw_arrays {
            casted.push(strict_cast(arr, target_dt)?);
        }
        let mut cur = casted.pop().unwrap();
        while let Some(prev) = casted.pop() {
            let mask = BooleanArray::from_iter((0..n).map(|i| Some(!prev.is_null(i))));
            cur = datafusion::arrow::compute::kernels::zip::zip(&mask, &prev, &cur)?;
        }
        Ok(ColumnarValue::Array(cur))
    }
}

// ---------------------------------------------------------------------------
// 10. SQLite-strict NULLIF(a, b) (cross-family comparisons routed to SQLite)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteNullIfUdf {
    sig: Signature,
}

impl SqliteNullIfUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SqliteNullIfUdf {
    fn name(&self) -> &str {
        "sqlite_nullif"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        let a = arg_types.first().cloned().unwrap_or(DataType::Null);
        let b = arg_types.get(1).cloned().unwrap_or(DataType::Null);
        if a == DataType::Null {
            return Ok(DataType::Null);
        }
        if b == DataType::Null {
            return Ok(a);
        }
        // Validate both arguments share a compatible SQLite comparison family; mixed types
        // like `NULLIF(1, '1')` must fall back to SQLite instead of silently coercing.
        let _ = strict_branch_return_type(&a, &b)?;
        Ok(a)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        if *target_dt == DataType::Null {
            return Ok(ColumnarValue::Array(
                datafusion::arrow::array::new_null_array(&DataType::Null, n),
            ));
        }
        let raw_arrays = to_arrays(&args)?;
        let a = &raw_arrays[0];
        let b = &raw_arrays[1];
        if *b.data_type() == DataType::Null {
            return Ok(ColumnarValue::Array(Arc::clone(a)));
        }
        let cmp_dt = strict_branch_return_type(a.data_type(), b.data_type())?;
        let a_cmp = strict_cast(a, &cmp_dt)?;
        let b_cmp = strict_cast(b, &cmp_dt)?;
        let eq = datafusion::arrow::compute::kernels::cmp::eq(&a_cmp, &b_cmp)?;
        let null_arr = datafusion::arrow::array::new_null_array(target_dt, n);
        let mask = BooleanArray::from_iter((0..n).map(|i| {
            Some(!a.is_null(i) && !b.is_null(i) && !eq.is_null(i) && eq.value(i))
        }));
        let out = datafusion::arrow::compute::kernels::zip::zip(&mask, &null_arr, a)?;
        Ok(ColumnarValue::Array(out))
    }
}

// ---------------------------------------------------------------------------
// 11. SQLite-exact modulo operator `a % b` (truncates operands to i64; % 0 => NULL)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteModUdf {
    sig: Signature,
}

impl SqliteModUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for SqliteModUdf {
    fn name(&self) -> &str {
        "sqlite_mod"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        let a = arg_types.first().cloned().unwrap_or(DataType::Null);
        let b = arg_types.get(1).cloned().unwrap_or(DataType::Null);
        if a == DataType::Null || b == DataType::Null {
            return Ok(DataType::Null);
        }
        if is_int_dt(&a) && is_int_dt(&b) {
            Ok(DataType::Int64)
        } else if (is_int_dt(&a) || is_float_dt(&a)) && (is_int_dt(&b) || is_float_dt(&b)) {
            Ok(DataType::Float64)
        } else {
            Err(DataFusionError::Plan(
                "non-numeric modulo routed to SQLite".to_string(),
            ))
        }
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let target_dt = args.return_field.data_type();
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(target_dt)));
        }
        if *target_dt == DataType::Null {
            return Ok(ColumnarValue::Array(
                datafusion::arrow::array::new_null_array(&DataType::Null, n),
            ));
        }
        let arrays = to_arrays(&args)?;
        match target_dt {
            DataType::Int64 => {
                let mut out = Vec::with_capacity(n);
                for row in 0..n {
                    match (value_as_i64(&arrays[0], row), value_as_i64(&arrays[1], row)) {
                        (Some(a), Some(b)) if b != 0 => out.push(Some(a.wrapping_rem(b))),
                        _ => out.push(None),
                    }
                }
                Ok(ColumnarValue::Array(Arc::new(Int64Array::from(out))))
            }
            DataType::Float64 => {
                let mut out = Vec::with_capacity(n);
                for row in 0..n {
                    match (value_as_f64(&arrays[0], row), value_as_f64(&arrays[1], row)) {
                        (Some(a), Some(b)) if a.is_finite() && b.is_finite() => {
                            if a.abs() >= (i64::MAX as f64) || b.abs() >= (i64::MAX as f64) {
                                return Err(DataFusionError::Execution(
                                    "out-of-range float modulo routed to SQLite".to_string(),
                                ));
                            }
                            let ai = a as i64;
                            let bi = b as i64;
                            if bi == 0 {
                                out.push(None);
                            } else {
                                out.push(Some(ai.wrapping_rem(bi) as f64));
                            }
                        }
                        _ => out.push(None),
                    }
                }
                Ok(ColumnarValue::Array(Arc::new(Float64Array::from(out))))
            }
            _ => Err(DataFusionError::Execution(
                "unsupported modulo return type".to_string(),
            )),
        }
    }
}
