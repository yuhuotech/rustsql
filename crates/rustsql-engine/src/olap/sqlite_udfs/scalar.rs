use super::{
    is_binary_dt, is_float_dt, is_int_dt, strict_branch_return_type, strict_cast, to_arrays,
    value_as_f64, value_as_i64, value_as_string, value_is_truthy,
};
use datafusion::arrow::array::{
    Array, BooleanArray, BooleanBufferBuilder, Float64Array, Int64Array, LargeStringArray,
    StringArray, StringBuilder, StringViewArray, StringViewBuilder, new_empty_array,
    new_null_array,
};
use datafusion::arrow::buffer::ScalarBuffer;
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

/// Mask for checking whether all 12 inline bytes of a little-endian Arrow `ByteView`
/// (`view >> 32`) are pure ASCII (every high bit 0x80 is zero).
const INLINE_ASCII_MSB_MASK: u128 = 0x8080_8080_8080_8080_8080_8080u128;

/// Precomputed bitmasks retaining the lowest `k` bytes (`0..=12`) of `view >> 32` while zeroing
/// all trailing padding bytes (required by Arrow `StringViewArray` inline specification).
const INLINE_LEN_MASKS: [u128; 13] = [
    0x0000_0000_0000_0000_0000_0000,
    0x0000_0000_0000_0000_0000_00FF,
    0x0000_0000_0000_0000_0000_FFFF,
    0x0000_0000_0000_0000_00FF_FFFF,
    0x0000_0000_0000_0000_FFFF_FFFF,
    0x0000_0000_0000_00FF_FFFF_FFFF,
    0x0000_0000_0000_FFFF_FFFF_FFFF,
    0x0000_0000_00FF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF_FFFF_FFFF,
    0x0000_00FF_FFFF_FFFF_FFFF_FFFF,
    0x0000_FFFF_FFFF_FFFF_FFFF_FFFF,
    0x00FF_FFFF_FFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
];

/// Ultra-fast branchless inline ASCII substring directly on Arrow `StringViewArray` `u128` views.
/// Returns `Some(StringViewArray)` when every non-null entry in `sa` is inline (`len <= 12`)
/// and pure ASCII (e.g. ISO dates `'2026-09-15'`), eliminating `StringViewBuilder` completely.
/// Returns `None` on the first non-inline or non-ASCII entry so the caller falls back cleanly.
#[cfg(target_endian = "little")]
fn try_inline_ascii_substr_views(
    sa: &StringViewArray,
    start_y: i64,
    len_z: Option<i64>,
) -> Option<StringViewArray> {
    if start_y < 1 {
        return None;
    }
    let start0 = u32::try_from(start_y - 1).ok()?;
    let max_z: u32 = match len_z {
        None => 12,
        Some(z) if (0..=12).contains(&z) => z as u32,
        Some(_) => return None,
    };
    let shift_bits = 32u32.checked_add(start0.checked_mul(8)?)?;
    if shift_bits >= 128 && start0 < 12 {
        return None;
    }

    let views = sa.views();
    let mut out = Vec::with_capacity(views.len());
    let nulls = sa.nulls();
    for (idx, &v) in views.iter().enumerate() {
        if let Some(nb) = nulls
            && !nb.is_valid(idx)
        {
            out.push(0u128);
            continue;
        }
        let len = v as u32;
        if len > 12 {
            return None;
        }
        let payload = v >> 32;
        if (payload & INLINE_ASCII_MSB_MASK) != 0 {
            return None;
        }
        if start0 >= len || max_z == 0 {
            out.push(0u128);
        } else {
            let new_len = (len - start0).min(max_z);
            let shifted = (payload >> (start0 * 8)) & INLINE_LEN_MASKS[new_len as usize];
            out.push((new_len as u128) | (shifted << 32));
        }
    }
    // SAFETY: Every non-null entry has `new_len <= 12`, every payload byte is pure ASCII (< 0x80,
    // thus valid UTF-8), all padding bytes above `4 + new_len` are strictly zeroed by `INLINE_LEN_MASKS`,
    // and no external data buffers are referenced.
    let arr = unsafe {
        StringViewArray::new_unchecked(ScalarBuffer::from(out), vec![].into(), nulls.cloned())
    };
    Some(arr)
}

#[cfg(not(target_endian = "little"))]
fn try_inline_ascii_substr_views(
    _sa: &StringViewArray,
    _start_y: i64,
    _len_z: Option<i64>,
) -> Option<StringViewArray> {
    None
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
        Ok(DataType::Utf8View)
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
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Utf8View)));
        }

        // Fast path: constant start_y (and optional constant len_z) over a string array.
        // Zero per-row heap allocations; strings <= 12 bytes (e.g. '2026-09') stay 100% inline
        // inside StringViewArray's 16-byte view slots with zero extra data buffer writes.
        if let Some(const_start_opt) = scalar_arg_as_i64(&args.args[1]) {
            let const_len_res: Option<Option<i64>> = if args.args.len() == 3 {
                scalar_arg_as_i64(&args.args[2])
            } else {
                Some(None)
            };
            if let Some(const_len_opt) = const_len_res {
                let Some(start_y) = const_start_opt else {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8View, n)));
                };
                if args.args.len() == 3 && const_len_opt.is_none() {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8View, n)));
                }

                if let ColumnarValue::Array(src_arr) = &args.args[0] {
                    if let Some(sa) = src_arr.as_any().downcast_ref::<StringViewArray>() {
                        if let Some(fast) = try_inline_ascii_substr_views(sa, start_y, const_len_opt)
                        {
                            return Ok(ColumnarValue::Array(Arc::new(fast)));
                        }
                        let mut b = StringViewBuilder::with_capacity(n);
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
                    if let Some(sa) = src_arr.as_any().downcast_ref::<StringArray>() {
                        let mut b = StringViewBuilder::with_capacity(n);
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
                        let mut b = StringViewBuilder::with_capacity(n);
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
        let mut b = StringViewBuilder::with_capacity(n);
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
        Ok(DataType::Utf8View)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Utf8View)));
        }
        if let (ColumnarValue::Array(src_arr), Some(const_cnt_opt)) =
            (&args.args[0], scalar_arg_as_i64(&args.args[1]))
        {
            let Some(cnt) = const_cnt_opt else {
                return Ok(ColumnarValue::Array(new_null_array(&DataType::Utf8View, n)));
            };
            if let Some(sa) = src_arr.as_any().downcast_ref::<StringViewArray>() {
                if self.is_left
                    && (0..=12).contains(&cnt)
                    && let Some(fast) = try_inline_ascii_substr_views(sa, 1, Some(cnt))
                {
                    return Ok(ColumnarValue::Array(Arc::new(fast)));
                }
                let mut b = StringViewBuilder::with_capacity(n);
                for opt_s in sa.iter() {
                    match opt_s {
                        Some(s) => b.append_value(left_right_slice(s, cnt, self.is_left)),
                        None => b.append_null(),
                    }
                }
                return Ok(ColumnarValue::Array(Arc::new(b.finish())));
            }
            if let Some(sa) = src_arr.as_any().downcast_ref::<StringArray>() {
                let mut b = StringViewBuilder::with_capacity(n);
                for opt_s in sa.iter() {
                    match opt_s {
                        Some(s) => b.append_value(left_right_slice(s, cnt, self.is_left)),
                        None => b.append_null(),
                    }
                }
                return Ok(ColumnarValue::Array(Arc::new(b.finish())));
            }
            if let Some(sa) = src_arr.as_any().downcast_ref::<LargeStringArray>() {
                let mut b = StringViewBuilder::with_capacity(n);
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
        let mut b = StringViewBuilder::with_capacity(n);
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

// ---------------------------------------------------------------------------
// 12. SQLite-exact SIMD ASCII case-insensitive LIKE (`sqlite_like_ascii`)
//     - No escape character (`\` is always literal, matching SQLite LIKE without ESCAPE)
//     - ASCII-only case folding (`A-Z` <-> `a-z`; never folds non-ASCII Unicode)
//     - `%` matches 0+ chars, `_` matches exactly 1 UTF-8 char (1..=4 bytes)
//     - Uses `memchr` / `memchr2` / `memmem::Finder` for AVX2/NEON scanning
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct SqliteLikeAsciiUdf {
    sig: Signature,
}

impl SqliteLikeAsciiUdf {
    pub(super) fn new() -> Self {
        Self {
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

#[derive(Debug)]
enum LikeToken {
    AnyChar,
    Literal(Vec<u8>),
}

#[derive(Debug)]
struct LikeSegment {
    tokens: Vec<LikeToken>,
    min_bytes: usize,
    char_count: usize,
    /// Anchor byte from the first literal token when `tokens[0]` is `LikeToken::Literal`,
    /// enabling SIMD `memchr`/`memchr2` pre-filtering before full segment verification.
    first_anchor: Option<(u8, u8)>,
    /// Optional second byte of `tokens[0]` for 1-instruction pre-rejection of false hits
    /// (e.g. skipping `'p'` in `"camp_"` or `"app"` before entering full token verification).
    second_anchor: Option<(u8, u8)>,
}

impl LikeSegment {
    fn from_raw(raw: &str) -> Self {
        let mut tokens: Vec<LikeToken> = Vec::new();
        let mut lit_buf: Vec<u8> = Vec::new();
        let mut min_bytes = 0usize;
        let mut char_count = 0usize;

        for ch in raw.chars() {
            char_count += 1;
            if ch == '_' {
                if !lit_buf.is_empty() {
                    tokens.push(LikeToken::Literal(std::mem::take(&mut lit_buf)));
                }
                tokens.push(LikeToken::AnyChar);
                min_bytes += 1;
            } else {
                let mut enc = [0u8; 4];
                let bytes = ch.encode_utf8(&mut enc).as_bytes();
                lit_buf.extend_from_slice(bytes);
                min_bytes += bytes.len();
            }
        }
        if !lit_buf.is_empty() {
            tokens.push(LikeToken::Literal(lit_buf));
        }

        let (first_anchor, second_anchor) = match tokens.first() {
            Some(LikeToken::Literal(v)) if !v.is_empty() => {
                let b0 = v[0];
                let a0 = if b0.is_ascii_alphabetic() {
                    (b0.to_ascii_lowercase(), b0.to_ascii_uppercase())
                } else {
                    (b0, b0)
                };
                let a1 = v.get(1).map(|&b1| {
                    if b1.is_ascii_alphabetic() {
                        (b1.to_ascii_lowercase(), b1.to_ascii_uppercase())
                    } else {
                        (b1, b1)
                    }
                });
                (Some(a0), a1)
            }
            _ => (None, None),
        };

        Self {
            tokens,
            min_bytes,
            char_count,
            first_anchor,
            second_anchor,
        }
    }

    #[inline]
    fn match_at(&self, bytes: &[u8], mut pos: usize) -> Option<usize> {
        if bytes.len().saturating_sub(pos) < self.min_bytes {
            return None;
        }
        for tok in &self.tokens {
            match tok {
                LikeToken::Literal(lit) => {
                    let end = pos + lit.len();
                    if end > bytes.len() || !bytes[pos..end].eq_ignore_ascii_case(lit) {
                        return None;
                    }
                    pos = end;
                }
                LikeToken::AnyChar => {
                    if pos >= bytes.len() {
                        return None;
                    }
                    pos += utf8_char_byte_len(bytes[pos]);
                    if pos > bytes.len() {
                        return None;
                    }
                }
            }
        }
        Some(pos)
    }

    /// Find the earliest match of this segment inside `bytes[start..]` and return its end offset.
    /// Because every segment consumes a constant number of UTF-8 characters (`char_count`),
    /// earliest start strictly yields earliest end, making greedy matching across `%` exact.
    #[inline]
    fn find_earliest(&self, bytes: &[u8], start: usize) -> Option<usize> {
        if bytes.len().saturating_sub(start) < self.min_bytes {
            return None;
        }
        let max_start = bytes.len() - self.min_bytes;
        if let Some((b_lo, b_hi)) = self.first_anchor {
            let mut cur = start;
            while cur <= max_start {
                let search = &bytes[cur..=max_start];
                let rel = if b_lo == b_hi {
                    memchr::memchr(b_lo, search)?
                } else {
                    memchr::memchr2(b_lo, b_hi, search)?
                };
                let cand = cur + rel;
                if let Some((s_lo, s_hi)) = self.second_anchor {
                    let b1 = bytes[cand + 1];
                    if b1 != s_lo && b1 != s_hi {
                        cur = cand + 1;
                        continue;
                    }
                }
                if let Some(end) = self.match_at(bytes, cand) {
                    return Some(end);
                }
                cur = cand + 1;
            }
            None
        } else {
            let mut cur = start;
            while cur <= max_start {
                if let Some(end) = self.match_at(bytes, cur) {
                    return Some(end);
                }
                cur += utf8_char_byte_len(bytes[cur]);
            }
            None
        }
    }
}

#[inline]
fn utf8_char_byte_len(lead: u8) -> usize {
    if lead < 0x80 {
        1
    } else if lead < 0xE0 {
        2
    } else if lead < 0xF0 {
        3
    } else {
        4
    }
}

/// Byte index of the start of the last `k` UTF-8 characters in `hay`, or `None` if `hay` has < `k` chars.
#[inline]
fn utf8_tail_start(hay: &str, k: usize) -> Option<usize> {
    if k == 0 {
        return Some(hay.len());
    }
    if hay.is_ascii() {
        return hay.len().checked_sub(k);
    }
    let bytes = hay.as_bytes();
    let mut i = bytes.len();
    let mut rem = k;
    while i > 0 {
        i -= 1;
        if (bytes[i] & 0xC0) != 0x80 {
            rem -= 1;
            if rem == 0 {
                return Some(i);
            }
        }
    }
    None
}

enum CompiledAsciiLike {
    Any,
    Empty,
    ExactLit(Vec<u8>),
    PrefixLit(Vec<u8>),
    SuffixLit(Vec<u8>),
    ContainsExact(Box<memchr::memmem::Finder<'static>>),
    ContainsSingleSeg(LikeSegment),
    Segmented {
        leading_wild: bool,
        trailing_wild: bool,
        segments: Vec<LikeSegment>,
    },
}

impl CompiledAsciiLike {
    fn compile(pattern: &str) -> Self {
        if pattern.is_empty() {
            return Self::Empty;
        }
        let leading_wild = pattern.starts_with('%');
        let trailing_wild = pattern.ends_with('%');
        let raw_parts: Vec<&str> = pattern.split('%').filter(|p| !p.is_empty()).collect();

        if raw_parts.is_empty() {
            // Pattern consists purely of one or more `%` wildcards.
            return Self::Any;
        }

        if raw_parts.len() == 1 {
            let p = raw_parts[0];
            let has_underscore = p.as_bytes().contains(&b'_');
            if !has_underscore {
                let bytes = p.as_bytes().to_vec();
                return match (leading_wild, trailing_wild) {
                    (false, false) => Self::ExactLit(bytes),
                    (false, true) => Self::PrefixLit(bytes),
                    (true, false) => Self::SuffixLit(bytes),
                    (true, true) => {
                        if !bytes.iter().any(|b| b.is_ascii_alphabetic()) {
                            Self::ContainsExact(Box::new(
                                memchr::memmem::Finder::new(&bytes).into_owned(),
                            ))
                        } else {
                            Self::ContainsSingleSeg(LikeSegment::from_raw(p))
                        }
                    }
                };
            }
            if leading_wild && trailing_wild {
                return Self::ContainsSingleSeg(LikeSegment::from_raw(p));
            }
        }

        let segments = raw_parts.into_iter().map(LikeSegment::from_raw).collect();
        Self::Segmented {
            leading_wild,
            trailing_wild,
            segments,
        }
    }

    #[inline]
    fn is_match(&self, hay: &str) -> bool {
        let bytes = hay.as_bytes();
        match self {
            Self::Any => true,
            Self::Empty => bytes.is_empty(),
            Self::ExactLit(lit) => bytes.len() == lit.len() && bytes.eq_ignore_ascii_case(lit),
            Self::PrefixLit(lit) => {
                bytes.len() >= lit.len() && bytes[..lit.len()].eq_ignore_ascii_case(lit)
            }
            Self::SuffixLit(lit) => {
                bytes.len() >= lit.len()
                    && bytes[bytes.len() - lit.len()..].eq_ignore_ascii_case(lit)
            }
            Self::ContainsExact(finder) => finder.find(bytes).is_some(),
            Self::ContainsSingleSeg(seg) => seg.find_earliest(bytes, 0).is_some(),
            Self::Segmented {
                leading_wild,
                trailing_wild,
                segments,
            } => {
                if segments.len() == 1 && !*leading_wild && !*trailing_wild {
                    return segments[0].match_at(bytes, 0) == Some(bytes.len());
                }
                let mut seg_start = 0usize;
                let mut seg_end = segments.len();
                let mut byte_start = 0usize;
                let mut byte_end = bytes.len();

                if !*leading_wild {
                    let Some(next) = segments[0].match_at(bytes, 0) else {
                        return false;
                    };
                    byte_start = next;
                    seg_start = 1;
                }
                if !*trailing_wild && seg_start < seg_end {
                    let last = &segments[seg_end - 1];
                    let Some(tail_pos) = utf8_tail_start(hay, last.char_count) else {
                        return false;
                    };
                    if tail_pos < byte_start || last.match_at(bytes, tail_pos) != Some(bytes.len())
                    {
                        return false;
                    }
                    byte_end = tail_pos;
                    seg_end -= 1;
                }
                let window = &bytes[..byte_end];
                for seg in &segments[seg_start..seg_end] {
                    let Some(next) = seg.find_earliest(window, byte_start) else {
                        return false;
                    };
                    byte_start = next;
                }
                true
            }
        }
    }
}

impl ScalarUDFImpl for SqliteLikeAsciiUdf {
    fn name(&self) -> &str {
        "sqlite_like_ascii"
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        if arg_types.iter().any(is_binary_dt) {
            return Err(DataFusionError::Plan(
                "like on BLOB routed to SQLite".to_string(),
            ));
        }
        Ok(DataType::Boolean)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let n = args.number_rows;
        if n == 0 {
            return Ok(ColumnarValue::Array(new_empty_array(&DataType::Boolean)));
        }
        if is_binary_dt(&args.args[0].data_type()) || is_binary_dt(&args.args[1].data_type()) {
            return Err(DataFusionError::Execution(
                "like on BLOB routed to SQLite".to_string(),
            ));
        }

        // Fast path: constant string scalar pattern compiled once per batch.
        if let ColumnarValue::Scalar(pat_sv) = &args.args[1] {
            let pat_opt: Option<Option<&str>> = match pat_sv {
                ScalarValue::Null => Some(None),
                ScalarValue::Utf8(s) | ScalarValue::LargeUtf8(s) | ScalarValue::Utf8View(s) => {
                    Some(s.as_deref())
                }
                _ => None,
            };
            if let Some(opt_pat) = pat_opt {
                let Some(pat) = opt_pat else {
                    return Ok(ColumnarValue::Array(new_null_array(&DataType::Boolean, n)));
                };
                let compiled = CompiledAsciiLike::compile(pat);
                if let ColumnarValue::Array(hay_arr) = &args.args[0] {
                    if let Some(sa) = hay_arr.as_any().downcast_ref::<StringViewArray>() {
                        if sa.null_count() == 0 {
                            let mut bb = BooleanBufferBuilder::new(n);
                            for i in 0..n {
                                bb.append(compiled.is_match(sa.value(i)));
                            }
                            return Ok(ColumnarValue::Array(Arc::new(BooleanArray::new(
                                bb.finish(),
                                None,
                            ))));
                        }
                        let out: BooleanArray =
                            sa.iter().map(|opt| opt.map(|s| compiled.is_match(s))).collect();
                        return Ok(ColumnarValue::Array(Arc::new(out)));
                    }
                    if let Some(sa) = hay_arr.as_any().downcast_ref::<StringArray>() {
                        if sa.null_count() == 0 {
                            let mut bb = BooleanBufferBuilder::new(n);
                            for i in 0..n {
                                bb.append(compiled.is_match(sa.value(i)));
                            }
                            return Ok(ColumnarValue::Array(Arc::new(BooleanArray::new(
                                bb.finish(),
                                None,
                            ))));
                        }
                        let out: BooleanArray =
                            sa.iter().map(|opt| opt.map(|s| compiled.is_match(s))).collect();
                        return Ok(ColumnarValue::Array(Arc::new(out)));
                    }
                    if let Some(sa) = hay_arr.as_any().downcast_ref::<LargeStringArray>() {
                        let out: BooleanArray =
                            sa.iter().map(|opt| opt.map(|s| compiled.is_match(s))).collect();
                        return Ok(ColumnarValue::Array(Arc::new(out)));
                    }
                }
                // Constant pattern with non-string or scalar haystack (e.g. `123 LIKE '1%'`).
                let hay_arr = args.args[0].clone().into_array(n)?;
                let out: BooleanArray = (0..n)
                    .map(|row| value_as_string(&hay_arr, row).map(|s| compiled.is_match(&s)))
                    .collect();
                return Ok(ColumnarValue::Array(Arc::new(out)));
            }
        }

        // Dynamic pattern fallback (column-to-column LIKE).
        let arrays = to_arrays(&args)?;
        let mut out = Vec::with_capacity(n);
        for row in 0..n {
            match (
                value_as_string(&arrays[0], row),
                value_as_string(&arrays[1], row),
            ) {
                (Some(hay), Some(pat)) => {
                    let compiled = CompiledAsciiLike::compile(&pat);
                    out.push(Some(compiled.is_match(&hay)));
                }
                _ => out.push(None),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(BooleanArray::from(out))))
    }
}

#[cfg(test)]
mod like_tests {
    use super::CompiledAsciiLike;

    #[test]
    fn compiled_ascii_like_matches_sqlite_semantics() {
        // Exact, empty, wildcard-only
        assert!(CompiledAsciiLike::compile("").is_match(""));
        assert!(!CompiledAsciiLike::compile("").is_match("a"));
        assert!(CompiledAsciiLike::compile("%").is_match(""));
        assert!(CompiledAsciiLike::compile("%%%").is_match("anything"));
        assert!(CompiledAsciiLike::compile("HeLLo").is_match("hEllO"));
        assert!(!CompiledAsciiLike::compile("HeLLo").is_match("hello!"));

        // Prefix / suffix / contains (no alpha memmem & alpha+wildcard memchr)
        assert!(CompiledAsciiLike::compile("pre%").is_match("PREFIX"));
        assert!(!CompiledAsciiLike::compile("pre%").is_match("xpre"));
        assert!(CompiledAsciiLike::compile("%end").is_match("theEND"));
        assert!(!CompiledAsciiLike::compile("%end").is_match("endx"));
        assert!(CompiledAsciiLike::compile("%2026-09%").is_match("dt=2026-09-15"));
        assert!(!CompiledAsciiLike::compile("%2026-09%").is_match("dt=2026-08-15"));
        assert!(CompiledAsciiLike::compile("%promo_7%").is_match("vip PROMO-7 ok"));
        assert!(CompiledAsciiLike::compile("%promo_7%").is_match("promo中7"));
        assert!(!CompiledAsciiLike::compile("%promo_7%").is_match("promo7"));
        assert!(!CompiledAsciiLike::compile("%promo_7%").is_match("promo__7"));

        // Multi-segment & overlap edge cases
        assert!(!CompiledAsciiLike::compile("a%a").is_match("a"));
        assert!(CompiledAsciiLike::compile("a%a").is_match("aa"));
        assert!(CompiledAsciiLike::compile("a%b%c").is_match("AxxByyC"));
        assert!(!CompiledAsciiLike::compile("a%b%c").is_match("AxxCyyB"));
        assert!(CompiledAsciiLike::compile("%_promo%").is_match("xPROMOy"));
        assert!(!CompiledAsciiLike::compile("%_promo%").is_match("promo"));

        // Literal backslash & UTF-8 single-char `_` & non-ASCII non-folding
        assert!(CompiledAsciiLike::compile("a\\%").is_match("a\\xyz"));
        assert!(!CompiledAsciiLike::compile("a\\%").is_match("a%xyz"));
        assert!(CompiledAsciiLike::compile("__").is_match("你好"));
        assert!(!CompiledAsciiLike::compile("___").is_match("你好"));
        assert!(CompiledAsciiLike::compile("_好").is_match("你好"));
        assert!(CompiledAsciiLike::compile("%_").is_match("中"));
        assert!(!CompiledAsciiLike::compile("%_").is_match(""));
        assert!(!CompiledAsciiLike::compile("Ä").is_match("ä"));
        assert!(CompiledAsciiLike::compile("ä").is_match("ä"));
    }

    #[test]
    fn inline_ascii_substr_views_validates_arrow_spec_and_fallbacks() {
        use super::try_inline_ascii_substr_views;
        use datafusion::arrow::array::{Array, StringViewArray};

        let input = StringViewArray::from(vec![
            Some("2026-09-15"),
            None,
            Some("2025-12-01"),
            Some("abc"),
            Some(""),
        ]);

        // SUBSTR(s, 1, 7) -> inline fast path
        let ym = try_inline_ascii_substr_views(&input, 1, Some(7)).expect("inline fast path");
        ym.to_data().validate_full().unwrap();
        assert_eq!(ym.value(0), "2026-09");
        assert!(ym.is_null(1));
        assert_eq!(ym.value(2), "2025-12");
        assert_eq!(ym.value(3), "abc");
        assert_eq!(ym.value(4), "");

        // SUBSTR(s, 6, 2) -> middle slice
        let mm = try_inline_ascii_substr_views(&input, 6, Some(2)).expect("mid inline fast path");
        mm.to_data().validate_full().unwrap();
        assert_eq!(mm.value(0), "09");
        assert!(mm.is_null(1));
        assert_eq!(mm.value(2), "12");
        assert_eq!(mm.value(3), "");

        // Out-of-bounds start and zero length
        let oob = try_inline_ascii_substr_views(&input, 20, Some(5)).expect("oob inline fast path");
        oob.to_data().validate_full().unwrap();
        assert_eq!(oob.value(0), "");
        let zero = try_inline_ascii_substr_views(&input, 1, Some(0)).expect("zero len fast path");
        zero.to_data().validate_full().unwrap();
        assert_eq!(zero.value(0), "");

        // Non-inline (> 12 bytes) and non-ASCII inputs must return None so caller falls back cleanly
        let long_in = StringViewArray::from(vec![Some("short"), Some("this_string_is_longer_than_12")]);
        assert!(try_inline_ascii_substr_views(&long_in, 1, Some(5)).is_none());

        let utf8_in = StringViewArray::from(vec![Some("2026-09"), Some("你好世界")]);
        assert!(try_inline_ascii_substr_views(&utf8_in, 1, Some(2)).is_none());
    }
}
