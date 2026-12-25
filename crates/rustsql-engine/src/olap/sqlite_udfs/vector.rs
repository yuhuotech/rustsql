//! DataFusion OLAP scalar UDFs mirroring `crate::vector_udfs` with identical math semantics.

use crate::vector_udfs::{
    vec_cosine_distance_bytes, vec_cosine_distance_with_norm_b, vec_cosine_similarity_bytes,
    vec_cosine_similarity_with_norm_b, vec_dot_bytes, vec_from_json_str, vec_l2_distance_bytes,
    vec_norm_bytes, vec_to_json_str, vector_dims,
};
use datafusion::arrow::array::{
    Array, ArrayRef, BinaryBuilder, Float64Builder, Int64Builder, StringBuilder, cast::AsArray,
};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, Volatility,
};
use std::sync::Arc;

fn binary_at(arr: &ArrayRef, row: usize) -> Option<&[u8]> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Binary => Some(arr.as_binary::<i32>().value(row)),
        DataType::LargeBinary => Some(arr.as_binary::<i64>().value(row)),
        DataType::BinaryView => Some(arr.as_binary_view().value(row)),
        DataType::FixedSizeBinary(_) => Some(arr.as_fixed_size_binary().value(row)),
        _ => None,
    }
}

fn scalar_binary(sv: &ScalarValue) -> Option<&[u8]> {
    match sv {
        ScalarValue::Binary(Some(b))
        | ScalarValue::LargeBinary(Some(b))
        | ScalarValue::BinaryView(Some(b))
        | ScalarValue::FixedSizeBinary(_, Some(b)) => Some(b.as_slice()),
        _ => None,
    }
}

fn scalar_str(sv: &ScalarValue) -> Option<&str> {
    match sv {
        ScalarValue::Utf8(Some(s))
        | ScalarValue::LargeUtf8(Some(s))
        | ScalarValue::Utf8View(Some(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn string_at(arr: &ArrayRef, row: usize) -> Option<&str> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Utf8 => Some(arr.as_string::<i32>().value(row)),
        DataType::LargeUtf8 => Some(arr.as_string::<i64>().value(row)),
        DataType::Utf8View => Some(arr.as_string_view().value(row)),
        _ => None,
    }
}

/// Iterate an Arrow binary column with `DataType::Binary` downcast hoisted outside the row loop.
fn eval_binary_col_f64(col: &ArrayRef, n: usize, f: impl Fn(&[u8]) -> Option<f64>) -> ArrayRef {
    let mut builder = Float64Builder::with_capacity(n);
    if matches!(col.data_type(), DataType::Binary) {
        let arr = col.as_binary::<i32>();
        for row in 0..n {
            if arr.is_null(row) {
                builder.append_null();
            } else {
                match f(arr.value(row)) {
                    Some(v) => builder.append_value(v),
                    None => builder.append_null(),
                }
            }
        }
    } else {
        for row in 0..n {
            match binary_at(col, row).and_then(&f) {
                Some(v) => builder.append_value(v),
                None => builder.append_null(),
            }
        }
    }
    Arc::new(builder.finish())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VecBinaryMetricOp {
    CosineDistance,
    CosineSimilarity,
    L2Distance,
    Dot,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct VecBinaryMetricUdf {
    name: &'static str,
    op: VecBinaryMetricOp,
    signature: Signature,
}

impl VecBinaryMetricUdf {
    pub fn new(name: &'static str, op: VecBinaryMetricOp) -> Self {
        Self {
            name,
            op,
            signature: Signature::any(2, Volatility::Immutable),
        }
    }

    #[inline]
    fn compute(&self, a: &[u8], b: &[u8]) -> Option<f64> {
        match self.op {
            VecBinaryMetricOp::CosineDistance => vec_cosine_distance_bytes(a, b),
            VecBinaryMetricOp::CosineSimilarity => vec_cosine_similarity_bytes(a, b),
            VecBinaryMetricOp::L2Distance => vec_l2_distance_bytes(a, b),
            VecBinaryMetricOp::Dot => vec_dot_bytes(a, b),
        }
    }

    /// Evaluate a binary metric between a column and a constant scalar query vector.
    /// All four metrics are symmetric (`f(a, q) == f(q, a)`), so both `(col, q)` and `(q, col)`
    /// share this hot path with query validation, norm precomputation, and array downcast hoisted.
    fn eval_col_vs_scalar(&self, col: &ArrayRef, sv: &ScalarValue, n: usize) -> ArrayRef {
        let Some(q) = scalar_binary(sv) else {
            let mut b = Float64Builder::with_capacity(n);
            b.append_nulls(n);
            return Arc::new(b.finish());
        };
        if vector_dims(q).is_none() {
            let mut b = Float64Builder::with_capacity(n);
            b.append_nulls(n);
            return Arc::new(b.finish());
        }
        match self.op {
            VecBinaryMetricOp::CosineSimilarity => {
                let Some(norm_q) = vec_norm_bytes(q).filter(|&v| v > 0.0) else {
                    let mut b = Float64Builder::with_capacity(n);
                    b.append_nulls(n);
                    return Arc::new(b.finish());
                };
                eval_binary_col_f64(col, n, |v| vec_cosine_similarity_with_norm_b(v, q, norm_q))
            }
            VecBinaryMetricOp::CosineDistance => {
                let Some(norm_q) = vec_norm_bytes(q).filter(|&v| v > 0.0) else {
                    let mut b = Float64Builder::with_capacity(n);
                    b.append_nulls(n);
                    return Arc::new(b.finish());
                };
                eval_binary_col_f64(col, n, |v| vec_cosine_distance_with_norm_b(v, q, norm_q))
            }
            VecBinaryMetricOp::L2Distance => {
                eval_binary_col_f64(col, n, |v| vec_l2_distance_bytes(v, q))
            }
            VecBinaryMetricOp::Dot => eval_binary_col_f64(col, n, |v| vec_dot_bytes(v, q)),
        }
    }
}

impl ScalarUDFImpl for VecBinaryMetricUdf {
    fn name(&self) -> &str {
        self.name
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Float64)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 2 {
            return Err(DataFusionError::Execution(format!(
                "{} expects 2 arguments",
                self.name
            )));
        }
        let n = args.number_rows;

        match (&args.args[0], &args.args[1]) {
            (ColumnarValue::Scalar(sa), ColumnarValue::Scalar(sb)) => {
                let val = scalar_binary(sa)
                    .zip(scalar_binary(sb))
                    .and_then(|(a, b)| self.compute(a, b));
                Ok(ColumnarValue::Scalar(ScalarValue::Float64(val)))
            }
            (ColumnarValue::Array(col), ColumnarValue::Scalar(sv))
            | (ColumnarValue::Scalar(sv), ColumnarValue::Array(col)) => {
                Ok(ColumnarValue::Array(self.eval_col_vs_scalar(col, sv, n)))
            }
            (ColumnarValue::Array(arr_a), ColumnarValue::Array(arr_b)) => {
                let mut builder = Float64Builder::with_capacity(n);
                if matches!(arr_a.data_type(), DataType::Binary)
                    && matches!(arr_b.data_type(), DataType::Binary)
                {
                    let ba = arr_a.as_binary::<i32>();
                    let bb = arr_b.as_binary::<i32>();
                    for row in 0..n {
                        if ba.is_null(row) || bb.is_null(row) {
                            builder.append_null();
                        } else {
                            match self.compute(ba.value(row), bb.value(row)) {
                                Some(v) => builder.append_value(v),
                                None => builder.append_null(),
                            }
                        }
                    }
                } else {
                    for row in 0..n {
                        match (binary_at(arr_a, row), binary_at(arr_b, row)) {
                            (Some(a), Some(b)) => match self.compute(a, b) {
                                Some(v) => builder.append_value(v),
                                None => builder.append_null(),
                            },
                            _ => builder.append_null(),
                        }
                    }
                }
                Ok(ColumnarValue::Array(Arc::new(builder.finish())))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct VecNormUdf {
    signature: Signature,
}

impl VecNormUdf {
    pub fn new() -> Self {
        Self {
            signature: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for VecNormUdf {
    fn name(&self) -> &str {
        "vec_norm"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Float64)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 1 {
            return Err(DataFusionError::Execution(
                "vec_norm expects 1 argument".to_string(),
            ));
        }
        if let ColumnarValue::Scalar(sv) = &args.args[0] {
            let out = scalar_binary(sv).and_then(vec_norm_bytes);
            return Ok(ColumnarValue::Scalar(ScalarValue::Float64(out)));
        }
        let n = args.number_rows;
        let arr = args.args[0].clone().into_array(n)?;
        Ok(ColumnarValue::Array(eval_binary_col_f64(
            &arr,
            n,
            vec_norm_bytes,
        )))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct VecDimsUdf {
    signature: Signature,
}

impl VecDimsUdf {
    pub fn new() -> Self {
        Self {
            signature: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for VecDimsUdf {
    fn name(&self) -> &str {
        "vec_dims"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Int64)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 1 {
            return Err(DataFusionError::Execution(
                "vec_dims expects 1 argument".to_string(),
            ));
        }
        if let ColumnarValue::Scalar(sv) = &args.args[0] {
            let out = scalar_binary(sv).and_then(vector_dims).map(|d| d as i64);
            return Ok(ColumnarValue::Scalar(ScalarValue::Int64(out)));
        }
        let n = args.number_rows;
        let arr = args.args[0].clone().into_array(n)?;
        let mut builder = Int64Builder::with_capacity(n);
        if matches!(arr.data_type(), DataType::Binary) {
            let ba = arr.as_binary::<i32>();
            for row in 0..n {
                if ba.is_null(row) {
                    builder.append_null();
                } else {
                    match vector_dims(ba.value(row)) {
                        Some(d) => builder.append_value(d as i64),
                        None => builder.append_null(),
                    }
                }
            }
        } else {
            for row in 0..n {
                match binary_at(&arr, row).and_then(vector_dims) {
                    Some(d) => builder.append_value(d as i64),
                    None => builder.append_null(),
                }
            }
        }
        Ok(ColumnarValue::Array(Arc::new(builder.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct VecFromJsonUdf {
    signature: Signature,
}

impl VecFromJsonUdf {
    pub fn new() -> Self {
        Self {
            signature: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for VecFromJsonUdf {
    fn name(&self) -> &str {
        "vec_from_json"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Binary)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 1 {
            return Err(DataFusionError::Execution(
                "vec_from_json expects 1 argument".to_string(),
            ));
        }
        if let ColumnarValue::Scalar(sv) = &args.args[0] {
            let out = scalar_str(sv).and_then(vec_from_json_str);
            return Ok(ColumnarValue::Scalar(ScalarValue::Binary(out)));
        }
        let n = args.number_rows;
        let arr = args.args[0].clone().into_array(n)?;
        let mut builder = BinaryBuilder::with_capacity(n, n * 64);
        for row in 0..n {
            match string_at(&arr, row).and_then(vec_from_json_str) {
                Some(b) => builder.append_value(&b),
                None => builder.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(builder.finish())))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct VecToJsonUdf {
    signature: Signature,
}

impl VecToJsonUdf {
    pub fn new() -> Self {
        Self {
            signature: Signature::any(1, Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for VecToJsonUdf {
    fn name(&self) -> &str {
        "vec_to_json"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 1 {
            return Err(DataFusionError::Execution(
                "vec_to_json expects 1 argument".to_string(),
            ));
        }
        if let ColumnarValue::Scalar(sv) = &args.args[0] {
            let out = scalar_binary(sv).and_then(vec_to_json_str);
            return Ok(ColumnarValue::Scalar(ScalarValue::Utf8(out)));
        }
        let n = args.number_rows;
        let arr = args.args[0].clone().into_array(n)?;
        let mut builder = StringBuilder::with_capacity(n, n * 32);
        for row in 0..n {
            match binary_at(&arr, row).and_then(vec_to_json_str) {
                Some(s) => builder.append_value(&s),
                None => builder.append_null(),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(builder.finish())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use datafusion::arrow::array::{
        BinaryViewArray, FixedSizeBinaryArray, Int64Array, LargeBinaryArray, LargeStringArray,
        StringViewArray,
    };
    use datafusion::arrow::datatypes::Field;
    use datafusion::config::ConfigOptions;

    fn call_udf(
        udf: &dyn ScalarUDFImpl,
        args: Vec<ColumnarValue>,
        number_rows: usize,
        ret_type: DataType,
    ) -> DfResult<ColumnarValue> {
        let arg_fields = args
            .iter()
            .enumerate()
            .map(|(i, v)| Arc::new(Field::new(format!("a{i}"), v.data_type(), true)))
            .collect();
        udf.invoke_with_args(ScalarFunctionArgs {
            args,
            arg_fields,
            number_rows,
            return_field: Arc::new(Field::new("out", ret_type, true)),
            config_options: Arc::new(ConfigOptions::default()),
        })
    }

    fn blob(vals: &[f32]) -> Vec<u8> {
        vals.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn olap_vector_udfs_cover_binary_string_variants_invalid_scalars_and_arity() {
        let v1 = blob(&[1.0, 0.0]);
        let v2 = blob(&[0.0, 1.0]);
        let v_zero = blob(&[0.0, 0.0]);

        // Exercise LargeBinary, BinaryView, FixedSizeBinary, and non-binary arrays
        let large_bin: ArrayRef = Arc::new(LargeBinaryArray::from_iter(vec![
            Some(v1.as_slice()),
            None,
            Some(b"bad".as_slice()),
        ]));
        let bin_view: ArrayRef = Arc::new(BinaryViewArray::from(vec![
            Some(v2.as_slice()),
            Some(v1.as_slice()),
            Some(v1.as_slice()),
        ]));
        let fixed_bin: ArrayRef = Arc::new(
            FixedSizeBinaryArray::try_from_sparse_iter_with_size(
                vec![Some(v1.as_slice()), None].into_iter(),
                8,
            )
            .unwrap(),
        );
        let non_bin: ArrayRef = Arc::new(Int64Array::from(vec![1, 2]));

        let sim_udf = VecBinaryMetricUdf::new("vec_cosine_similarity", VecBinaryMetricOp::CosineSimilarity);
        let dist_udf = VecBinaryMetricUdf::new("vec_cosine_distance", VecBinaryMetricOp::CosineDistance);
        let l2_udf = VecBinaryMetricUdf::new("vec_l2_distance", VecBinaryMetricOp::L2Distance);
        let dot_udf = VecBinaryMetricUdf::new("vec_dot", VecBinaryMetricOp::Dot);
        let norm_udf = VecNormUdf::new();
        let dims_udf = VecDimsUdf::new();
        let from_json_udf = VecFromJsonUdf::new();
        let to_json_udf = VecToJsonUdf::new();

        // Column vs non-binary / invalid-dim / zero-norm scalars -> all NULLs
        for udf in [&sim_udf, &dist_udf, &l2_udf, &dot_udf] {
            for bad_sv in [
                ScalarValue::Utf8(Some("not_blob".into())),
                ScalarValue::Binary(Some(vec![1, 2, 3])),
                ScalarValue::Binary(Some(v_zero.clone())),
            ] {
                let res = call_udf(
                    udf,
                    vec![
                        ColumnarValue::Array(Arc::clone(&large_bin)),
                        ColumnarValue::Scalar(bad_sv),
                    ],
                    3,
                    DataType::Float64,
                )
                .unwrap();
                let arr = res.into_array(3).unwrap();
                if matches!(udf.op, VecBinaryMetricOp::CosineSimilarity | VecBinaryMetricOp::CosineDistance) {
                    assert_eq!(arr.null_count(), 3);
                }
            }
        }

        // Mixed BinaryView vs LargeBinary (Array vs Array non-Binary fast path)
        let mixed = call_udf(
            &dot_udf,
            vec![
                ColumnarValue::Array(Arc::clone(&large_bin)),
                ColumnarValue::Array(Arc::clone(&bin_view)),
            ],
            3,
            DataType::Float64,
        )
        .unwrap()
        .into_array(3)
        .unwrap();
        assert_eq!(mixed.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(0), 0.0);
        assert!(mixed.is_null(1));
        assert!(mixed.is_null(2));

        // FixedSizeBinary & non-binary arrays with VecNormUdf / VecDimsUdf / VecToJsonUdf
        let norm_fixed = call_udf(&norm_udf, vec![ColumnarValue::Array(Arc::clone(&fixed_bin))], 2, DataType::Float64)
            .unwrap()
            .into_array(2)
            .unwrap();
        assert!((norm_fixed.as_primitive::<datafusion::arrow::datatypes::Float64Type>().value(0) - 1.0).abs() < 1e-6);
        assert!(norm_fixed.is_null(1));

        let dims_large = call_udf(&dims_udf, vec![ColumnarValue::Array(Arc::clone(&large_bin))], 3, DataType::Int64)
            .unwrap()
            .into_array(3)
            .unwrap();
        assert_eq!(dims_large.as_primitive::<datafusion::arrow::datatypes::Int64Type>().value(0), 2);
        assert!(dims_large.is_null(1));
        assert!(dims_large.is_null(2));

        let non_bin_norm = call_udf(&norm_udf, vec![ColumnarValue::Array(Arc::clone(&non_bin))], 2, DataType::Float64)
            .unwrap()
            .into_array(2)
            .unwrap();
        assert_eq!(non_bin_norm.null_count(), 2);

        let to_json_fixed = call_udf(&to_json_udf, vec![ColumnarValue::Array(Arc::clone(&fixed_bin))], 2, DataType::Utf8)
            .unwrap()
            .into_array(2)
            .unwrap();
        assert_eq!(to_json_fixed.as_string::<i32>().value(0), "[1.0,0.0]");
        assert!(to_json_fixed.is_null(1));

        // LargeUtf8, Utf8View, and non-string arrays with VecFromJsonUdf
        let large_str: ArrayRef = Arc::new(LargeStringArray::from(vec![Some("[1,2]"), None]));
        let view_str: ArrayRef = Arc::new(StringViewArray::from(vec![Some("[3,4]"), Some("bad")]));
        for arr in [large_str, view_str, Arc::clone(&non_bin)] {
            let out = call_udf(&from_json_udf, vec![ColumnarValue::Array(arr)], 2, DataType::Binary)
                .unwrap()
                .into_array(2)
                .unwrap();
            assert_eq!(out.len(), 2);
        }

        // Scalar non-string returns Null binary
        let scalar_bad_json = call_udf(
            &from_json_udf,
            vec![ColumnarValue::Scalar(ScalarValue::Int64(Some(42)))],
            1,
            DataType::Binary,
        )
        .unwrap();
        assert!(matches!(scalar_bad_json, ColumnarValue::Scalar(ScalarValue::Binary(None))));

        // Wrong-arity checks return explicit execution errors
        assert!(call_udf(&sim_udf, vec![], 1, DataType::Float64).is_err());
        assert!(call_udf(&norm_udf, vec![], 1, DataType::Float64).is_err());
        assert!(call_udf(&dims_udf, vec![], 1, DataType::Int64).is_err());
        assert!(call_udf(&from_json_udf, vec![], 1, DataType::Binary).is_err());
        assert!(call_udf(&to_json_udf, vec![], 1, DataType::Utf8).is_err());
    }
}
