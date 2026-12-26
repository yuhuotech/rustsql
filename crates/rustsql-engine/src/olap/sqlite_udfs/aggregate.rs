use super::{value_as_f64, value_as_string};
use crate::sqlite_util::MAX_SQLITE_VALUE_BYTES;
use datafusion::arrow::array::{Array, ArrayRef, Float64Array, ListArray, StringArray};
use datafusion::arrow::datatypes::{DataType, Field, FieldRef};
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    Accumulator, AggregateUDFImpl, Signature, TypeSignature, Volatility,
    function::AccumulatorArgs, function::StateFieldsArgs, utils::AggregateOrderSensitivity,
};
use std::collections::HashSet;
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
    fn order_sensitivity(&self) -> AggregateOrderSensitivity {
        AggregateOrderSensitivity::HardRequirement
    }
    fn state_fields(&self, args: StateFieldsArgs) -> DfResult<Vec<FieldRef>> {
        if args.is_distinct {
            let item_field = Arc::new(Field::new("item", DataType::Utf8, true));
            Ok(vec![
                Arc::new(Field::new("gc_items", DataType::List(item_field), true)),
                Arc::new(Field::new("gc_sep", DataType::Utf8, false)),
            ])
        } else {
            Ok(vec![
                Arc::new(Field::new("gc_buf", DataType::Utf8, true)),
                Arc::new(Field::new("gc_sep", DataType::Utf8, false)),
            ])
        }
    }
    fn accumulator(&self, acc_args: AccumulatorArgs) -> DfResult<Box<dyn Accumulator>> {
        if !acc_args.order_bys.is_empty() {
            return Err(DataFusionError::NotImplemented(
                "group_concat with ORDER BY must be lowered to string_agg or executed on SQLite/Doris"
                    .to_string(),
            ));
        }
        let arg_count = acc_args.exprs.len();
        if arg_count == 0 || arg_count > 2 {
            return Err(DataFusionError::Execution(
                "group_concat requires 1 or 2 arguments".to_string(),
            ));
        }
        let has_sep = arg_count >= 2;
        if acc_args.is_distinct {
            Ok(Box::new(DistinctGroupConcatAccumulator {
                items: Vec::new(),
                seen: HashSet::new(),
                sep: ",".to_string(),
                has_sep,
                total_bytes: 0,
            }))
        } else {
            Ok(Box::new(GroupConcatAccumulator {
                buf: None,
                sep: ",".to_string(),
                has_sep,
            }))
        }
    }
}

#[derive(Debug)]
struct DistinctGroupConcatAccumulator {
    items: Vec<String>,
    seen: HashSet<String>,
    sep: String,
    has_sep: bool,
    total_bytes: usize,
}

impl Accumulator for DistinctGroupConcatAccumulator {
    fn update_batch(&mut self, values: &[ArrayRef]) -> DfResult<()> {
        if values.is_empty() {
            return Err(DataFusionError::Execution(
                "group_concat requires 1 or 2 arguments".to_string(),
            ));
        }
        let vals = &values[0];
        let sep_arr = if self.has_sep { values.get(1) } else { None };
        for i in 0..vals.len() {
            if let Some(v) = value_as_string(vals, i) {
                let cur_sep = match sep_arr {
                    None => ",".to_string(),
                    Some(s) => value_as_string(s, i).unwrap_or_default(),
                };
                self.sep = cur_sep;
                if self.seen.insert(v.clone()) {
                    let add = v.len() + if self.items.is_empty() { 0 } else { self.sep.len() };
                    if self.total_bytes.saturating_add(add) > MAX_SQLITE_VALUE_BYTES {
                        return Err(DataFusionError::Execution(
                            "string or blob too big".to_string(),
                        ));
                    }
                    self.total_bytes += add;
                    self.items.push(v);
                }
            }
        }
        Ok(())
    }

    fn evaluate(&mut self) -> DfResult<ScalarValue> {
        if self.items.is_empty() {
            return Ok(ScalarValue::Utf8(None));
        }
        let joined = self.items.join(&self.sep);
        if joined.len() > MAX_SQLITE_VALUE_BYTES {
            return Err(DataFusionError::Execution(
                "string or blob too big".to_string(),
            ));
        }
        Ok(ScalarValue::Utf8(Some(joined)))
    }

    fn size(&self) -> usize {
        std::mem::size_of_val(self) + self.total_bytes * 2 + self.sep.capacity()
    }

    fn state(&mut self) -> DfResult<Vec<ScalarValue>> {
        let item_field = Arc::new(Field::new("item", DataType::Utf8, true));
        let arr: ArrayRef = Arc::new(StringArray::from(
            self.items
                .iter()
                .map(|s| Some(s.as_str()))
                .collect::<Vec<_>>(),
        ));
        let offsets = datafusion::arrow::buffer::OffsetBuffer::from_lengths([self.items.len()]);
        let list = ListArray::new(item_field, offsets, arr, None);
        Ok(vec![
            ScalarValue::List(Arc::new(list)),
            ScalarValue::Utf8(Some(self.sep.clone())),
        ])
    }

    fn merge_batch(&mut self, states: &[ArrayRef]) -> DfResult<()> {
        let lists = states[0].as_any().downcast_ref::<ListArray>();
        let seps = states[1].as_any().downcast_ref::<StringArray>();
        if let (Some(lists), Some(seps)) = (lists, seps) {
            for i in 0..lists.len() {
                if !seps.is_null(i) {
                    self.sep = seps.value(i).to_string();
                }
                if !lists.is_null(i) {
                    let sub = lists.value(i);
                    if let Some(str_arr) = sub.as_any().downcast_ref::<StringArray>() {
                        for j in 0..str_arr.len() {
                            if !str_arr.is_null(j) {
                                let v = str_arr.value(j).to_string();
                                if self.seen.insert(v.clone()) {
                                    let add = v.len()
                                        + if self.items.is_empty() {
                                            0
                                        } else {
                                            self.sep.len()
                                        };
                                    if self.total_bytes.saturating_add(add) > MAX_SQLITE_VALUE_BYTES
                                    {
                                        return Err(DataFusionError::Execution(
                                            "string or blob too big".to_string(),
                                        ));
                                    }
                                    self.total_bytes += add;
                                    self.items.push(v);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// MAX_BY(val, ord) / MIN_BY(val, ord) — Doris OLAP aggregate functions
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct ExtremumByUdaf {
    name: &'static str,
    is_max: bool,
    sig: Signature,
}

impl ExtremumByUdaf {
    pub(super) fn new(name: &'static str, is_max: bool) -> Self {
        Self {
            name,
            is_max,
            sig: Signature::any(2, Volatility::Immutable),
        }
    }
}

impl AggregateUDFImpl for ExtremumByUdaf {
    fn name(&self) -> &str {
        self.name
    }
    fn signature(&self) -> &Signature {
        &self.sig
    }
    fn return_type(&self, arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(arg_types.first().cloned().unwrap_or(DataType::Utf8))
    }
    fn state_fields(&self, args: StateFieldsArgs) -> DfResult<Vec<FieldRef>> {
        let val_ty = args.return_type().clone();
        let ord_ty = args
            .input_fields
            .get(1)
            .map(|f| f.data_type().clone())
            .unwrap_or(DataType::Utf8);
        Ok(vec![
            Arc::new(Field::new("eb_val", val_ty, true)),
            Arc::new(Field::new("eb_ord", ord_ty, true)),
        ])
    }
    fn accumulator(&self, acc_args: AccumulatorArgs) -> DfResult<Box<dyn Accumulator>> {
        let val_ty = acc_args.return_field.data_type().clone();
        let ord_ty = acc_args
            .expr_fields
            .get(1)
            .map(|f| f.data_type().clone())
            .unwrap_or(DataType::Utf8);
        Ok(Box::new(ExtremumByAccumulator {
            is_max: self.is_max,
            best_val: ScalarValue::try_from(&val_ty).unwrap_or(ScalarValue::Utf8(None)),
            best_ord: ScalarValue::try_from(&ord_ty).unwrap_or(ScalarValue::Utf8(None)),
        }))
    }
}

#[derive(Debug)]
struct ExtremumByAccumulator {
    is_max: bool,
    best_val: ScalarValue,
    best_ord: ScalarValue,
}

impl ExtremumByAccumulator {
    fn consider(&mut self, val: ScalarValue, ord: ScalarValue) {
        if ord.is_null() {
            return;
        }
        if self.best_ord.is_null() {
            self.best_ord = ord;
            self.best_val = val;
            return;
        }
        let cmp = ord.partial_cmp(&self.best_ord);
        let better = if self.is_max {
            cmp == Some(std::cmp::Ordering::Greater)
        } else {
            cmp == Some(std::cmp::Ordering::Less)
        };
        if better {
            self.best_ord = ord;
            self.best_val = val;
        }
    }
}

impl Accumulator for ExtremumByAccumulator {
    fn update_batch(&mut self, values: &[ArrayRef]) -> DfResult<()> {
        if values.len() != 2 {
            return Err(DataFusionError::Execution(
                "max_by/min_by requires 2 arguments".to_string(),
            ));
        }
        let val_arr = &values[0];
        let ord_arr = &values[1];
        for i in 0..val_arr.len() {
            if ord_arr.is_null(i) {
                continue;
            }
            let ord = ScalarValue::try_from_array(ord_arr, i)?;
            let val = ScalarValue::try_from_array(val_arr, i)?;
            self.consider(val, ord);
        }
        Ok(())
    }

    fn evaluate(&mut self) -> DfResult<ScalarValue> {
        Ok(self.best_val.clone())
    }

    fn size(&self) -> usize {
        std::mem::size_of_val(self) + self.best_val.size() + self.best_ord.size()
    }

    fn state(&mut self) -> DfResult<Vec<ScalarValue>> {
        Ok(vec![self.best_val.clone(), self.best_ord.clone()])
    }

    fn merge_batch(&mut self, states: &[ArrayRef]) -> DfResult<()> {
        if states.len() != 2 {
            return Ok(());
        }
        let val_arr = &states[0];
        let ord_arr = &states[1];
        for i in 0..val_arr.len() {
            if ord_arr.is_null(i) {
                continue;
            }
            let ord = ScalarValue::try_from_array(ord_arr, i)?;
            let val = ScalarValue::try_from_array(val_arr, i)?;
            self.consider(val, ord);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct GroupConcatAccumulator {
    buf: Option<String>,
    sep: String,
    has_sep: bool,
}

impl Accumulator for GroupConcatAccumulator {
    fn update_batch(&mut self, values: &[ArrayRef]) -> DfResult<()> {
        if values.is_empty() {
            return Err(DataFusionError::Execution(
                "group_concat requires 1 or 2 arguments".to_string(),
            ));
        }
        let vals = &values[0];
        let sep_arr = if self.has_sep { values.get(1) } else { None };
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

#[cfg(test)]
mod tests {
    use super::super::register_sqlite_udfs;
    use super::*;
    use crate::olap::context::arrow_value_to_sql;
    use datafusion::prelude::{SessionConfig, SessionContext};
    use rustsql_common::SqlValue;

    #[tokio::test]
    async fn group_concat_distinct_and_extremum_by_work_across_partitions() {
        let cfg = SessionConfig::new().with_target_partitions(4);
        let ctx = SessionContext::new_with_config(cfg);
        register_sqlite_udfs(&ctx);

        // Multi-row DISTINCT group_concat + NULL skipping + custom separator
        let df = ctx
            .sql(
                "SELECT grp, \
                        group_concat(DISTINCT val, ';') AS gc_d, \
                        max_by(label, score) AS top_lbl, \
                        min_by(label, score) AS bot_lbl \
                 FROM (VALUES \
                     ('A', 'x', 'low', 10), \
                     ('A', 'x', 'mid', 20), \
                     ('A', 'y', 'high', 30), \
                     ('A', NULL, 'ignored', NULL), \
                     ('B', NULL, 'only_null', NULL) \
                 ) AS t(grp, val, label, score) \
                 GROUP BY grp ORDER BY grp",
            )
            .await
            .unwrap();
        let batches = df.collect().await.unwrap();
        let mut out: Vec<(SqlValue, SqlValue, SqlValue, SqlValue)> = Vec::new();
        for b in &batches {
            for r in 0..b.num_rows() {
                out.push((
                    arrow_value_to_sql(b.column(0), r),
                    arrow_value_to_sql(b.column(1), r),
                    arrow_value_to_sql(b.column(2), r),
                    arrow_value_to_sql(b.column(3), r),
                ));
            }
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, SqlValue::Text("A".into()));
        let mut parts: Vec<&str> = out[0].1.as_str().unwrap().split(';').collect();
        parts.sort();
        assert_eq!(parts, vec!["x", "y"]);
        assert_eq!(out[0].2, SqlValue::Text("high".into()));
        assert_eq!(out[0].3, SqlValue::Text("low".into()));

        assert_eq!(out[1].0, SqlValue::Text("B".into()));
        assert_eq!(out[1].1, SqlValue::Null);
        assert_eq!(out[1].2, SqlValue::Null);
        assert_eq!(out[1].3, SqlValue::Null);

        // Direct GROUP_CONCAT with ORDER BY (bypassing rewrite -> string_agg) fails fast
        let ord_res = ctx
            .sql("SELECT group_concat(v ORDER BY v DESC) FROM (VALUES ('a'), ('b')) AS t(v)")
            .await;
        let failed = match ord_res {
            Err(_) => true,
            Ok(df) => df.collect().await.is_err(),
        };
        assert!(failed, "direct group_concat ORDER BY must fail fast");

        // Non-distinct GROUP_CONCAT across 4 partitions (exercises update_batch, state, merge_batch, size)
        let df_nd = ctx
            .sql(
                "SELECT grp, group_concat(val, '|') AS joined, group_concat(val) AS def_joined \
                 FROM (VALUES \
                     ('A', 'p1'), ('A', 'p2'), ('A', NULL), ('A', 'p3'), \
                     ('B', NULL), ('C', 'only') \
                 ) AS t(grp, val) \
                 GROUP BY grp ORDER BY grp",
            )
            .await
            .unwrap();
        let nd_batches = df_nd.collect().await.unwrap();
        let mut nd_rows = Vec::new();
        for b in &nd_batches {
            for r in 0..b.num_rows() {
                nd_rows.push((
                    arrow_value_to_sql(b.column(0), r),
                    arrow_value_to_sql(b.column(1), r),
                    arrow_value_to_sql(b.column(2), r),
                ));
            }
        }
        assert_eq!(nd_rows.len(), 3);
        let mut a_parts: Vec<&str> = nd_rows[0].1.as_str().unwrap().split('|').collect();
        a_parts.sort();
        assert_eq!(a_parts, vec!["p1", "p2", "p3"]);
        assert_eq!(nd_rows[1].1, SqlValue::Null);
        assert_eq!(nd_rows[2].2, SqlValue::Text("only".into()));

        // Direct accumulator merge_batch + size + invalid arity error paths
        let mut acc1 = GroupConcatAccumulator {
            buf: None,
            sep: ",".to_string(),
            has_sep: true,
        };
        let mut acc2 = GroupConcatAccumulator {
            buf: None,
            sep: ",".to_string(),
            has_sep: true,
        };
        let vals1: ArrayRef = Arc::new(StringArray::from(vec![Some("a"), None, Some("b")]));
        let seps1: ArrayRef = Arc::new(StringArray::from(vec![Some("-"), Some("-"), Some("-")]));
        acc1.update_batch(&[vals1, seps1]).unwrap();
        assert!(acc1.size() > 0);
        let st1 = acc1.state().unwrap();
        let st_arrs: Vec<ArrayRef> = st1.iter().map(|s| s.to_array_of_size(1).unwrap()).collect();
        acc2.merge_batch(&st_arrs).unwrap();
        acc2.merge_batch(&st_arrs).unwrap();
        assert_eq!(acc2.evaluate().unwrap(), ScalarValue::Utf8(Some("a-b-a-b".into())));

        // Invalid arity on group_concat (0 args / 3 args) fails cleanly
        assert!(ctx.sql("SELECT group_concat() FROM (VALUES (1)) t(a)").await.is_err()
            || ctx.sql("SELECT group_concat() FROM (VALUES (1)) t(a)").await.unwrap().collect().await.is_err());
        let three_res = ctx.sql("SELECT group_concat('a', ',', 'extra') FROM (VALUES (1)) t(a)").await;
        assert!(three_res.is_err() || three_res.unwrap().collect().await.is_err());
    }
}
