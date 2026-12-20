use super::{value_as_f64, value_as_string};
use crate::sqlite_util::MAX_SQLITE_VALUE_BYTES;
use datafusion::arrow::array::{Array, ArrayRef, Float64Array, StringArray};
use datafusion::arrow::datatypes::{DataType, Field, FieldRef};
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    Accumulator, AggregateUDFImpl, Signature, TypeSignature, Volatility,
    function::AccumulatorArgs, function::StateFieldsArgs,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// TOTAL(x) Aggregate UDF (SQLite exact semantics: returns 0.0 for empty/all-NULL)
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct TotalUdaf {
    sig: Signature,
}

impl TotalUdaf {
    pub(super) fn new() -> Self {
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
// GROUP_CONCAT(x [, sep]) Aggregate UDF (exact SQLite default sep ",")
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct GroupConcatUdaf {
    sig: Signature,
}

impl GroupConcatUdaf {
    pub(super) fn new() -> Self {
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
                let cur_sep = match sep_arr {
                    None => ",".to_string(),
                    Some(s) => value_as_string(s, i).unwrap_or_default(),
                };
                self.sep = cur_sep.clone();
                match &mut self.buf {
                    None => {
                        if v.len() > MAX_SQLITE_VALUE_BYTES {
                            return Err(DataFusionError::Execution(
                                "string or blob too big".to_string(),
                            ));
                        }
                        self.buf = Some(v);
                    }
                    Some(existing) => {
                        if existing
                            .len()
                            .saturating_add(cur_sep.len())
                            .saturating_add(v.len())
                            > MAX_SQLITE_VALUE_BYTES
                        {
                            return Err(DataFusionError::Execution(
                                "string or blob too big".to_string(),
                            ));
                        }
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
                        None => {
                            if s.len() > MAX_SQLITE_VALUE_BYTES {
                                return Err(DataFusionError::Execution(
                                    "string or blob too big".to_string(),
                                ));
                            }
                            self.buf = Some(s.to_string());
                        }
                        Some(existing) => {
                            if existing
                                .len()
                                .saturating_add(sep.len())
                                .saturating_add(s.len())
                                > MAX_SQLITE_VALUE_BYTES
                            {
                                return Err(DataFusionError::Execution(
                                    "string or blob too big".to_string(),
                                ));
                            }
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
