use crate::columnar::segment::{
    DEFAULT_STREAM_BATCH_ROWS, ProjectedSegmentIter, SegmentEntry, align_and_filter_batch,
};
use crate::columnar::table::{DeltaEntry, TableSnapshot};
use std::collections::VecDeque;
use async_trait::async_trait;
use datafusion::arrow::array::RecordBatch;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::tree_node::TreeNodeRecursion;
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::datasource::TableType;
use datafusion::execution::{SendableRecordBatchStream, TaskContext};
use datafusion::logical_expr::{BinaryExpr, Expr, Operator, TableProviderFilterPushDown};
use datafusion::physical_expr::{EquivalenceProperties, PhysicalExpr};
use datafusion::physical_plan::execution_plan::{Boundedness, EmissionType};
use datafusion::physical_plan::stream::RecordBatchStreamAdapter;
use datafusion::physical_plan::{
    DisplayAs, DisplayFormatType, ExecutionPlan, Partitioning, PlanProperties,
    ReplaceChildrenOptions,
};
use futures::stream;
use std::fmt;
use std::sync::Arc;

/// DataFusion TableProvider backed by an immutable lock-free `TableSnapshot`
/// (Parquet segments + hot RAM cache + in-memory Arrow DeltaBuffer + RoaringTreemap deletes).
#[derive(Debug)]
pub struct RustSqlTableProvider {
    snapshot: Arc<TableSnapshot>,
    target_partitions: usize,
    scan_permits: Arc<tokio::sync::Semaphore>,
}

impl RustSqlTableProvider {
    pub fn new(
        snapshot: Arc<TableSnapshot>,
        target_partitions: usize,
        scan_permits: Arc<tokio::sync::Semaphore>,
    ) -> Self {
        Self {
            snapshot,
            target_partitions: target_partitions.max(1),
            scan_permits,
        }
    }
}

#[async_trait]
impl TableProvider for RustSqlTableProvider {
    fn schema(&self) -> SchemaRef {
        Arc::clone(&self.snapshot.olap_schema)
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    fn supports_filters_pushdown(
        &self,
        filters: &[&Expr],
    ) -> DfResult<Vec<TableProviderFilterPushDown>> {
        // Inexact: we use filters to prune entire Parquet segments via Min/Max ZoneMap stats,
        // while DataFusion still evaluates exact row-level predicates vectorially.
        Ok(vec![TableProviderFilterPushDown::Inexact; filters.len()])
    }

    async fn scan(
        &self,
        _state: &dyn Session,
        projection: Option<&[usize]>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        let proj_indices: Vec<usize> = match projection {
            Some(p) => p.to_vec(),
            None => (0..self.snapshot.olap_schema.fields().len()).collect(),
        };

        let projected_schema = Arc::new(self.snapshot.olap_schema.project(&proj_indices)?);

        // Segment-level Min/Max ZoneMap pruning using pushed-down filters!
        let eligible_segments: Vec<Arc<SegmentEntry>> = self
            .snapshot
            .segments
            .iter()
            .filter(|seg| seg.live_rows() > 0 && segment_might_match(seg, filters))
            .cloned()
            .collect();

        let eligible_deltas: Vec<Arc<DeltaEntry>> = self
            .snapshot
            .deltas
            .iter()
            .filter(|d| d.live_rows() > 0)
            .cloned()
            .collect();

        // Distribute segments + deltas across parallel partitions for full multi-core utilization.
        let total_items = eligible_segments.len() + eligible_deltas.len();
        let num_partitions = total_items.clamp(1, self.target_partitions);

        let mut part_segments: Vec<Vec<Arc<SegmentEntry>>> = vec![Vec::new(); num_partitions];
        let mut part_deltas: Vec<Vec<Arc<DeltaEntry>>> = vec![Vec::new(); num_partitions];

        for (i, seg) in eligible_segments.into_iter().enumerate() {
            part_segments[i % num_partitions].push(seg);
        }
        for (i, delta) in eligible_deltas.into_iter().enumerate() {
            part_deltas[i % num_partitions].push(delta);
        }

        let props = Arc::new(PlanProperties::new(
            EquivalenceProperties::new(Arc::clone(&projected_schema)),
            Partitioning::UnknownPartitioning(num_partitions),
            EmissionType::Incremental,
            Boundedness::Bounded,
        ));

        // Only push limit into scan when there are no Inexact filters; otherwise an early scan
        // cutoff could discard matching rows before DataFusion's FilterExec runs.
        let effective_limit = if filters.is_empty() { limit } else { None };

        Ok(Arc::new(RustSqlColumnarExec {
            table_name: self.snapshot.table_name.clone(),
            target_schema: Arc::clone(&self.snapshot.olap_schema),
            projected_schema,
            projection: proj_indices,
            part_segments,
            part_deltas,
            limit: effective_limit,
            scan_permits: Arc::clone(&self.scan_permits),
            properties: props,
        }))
    }
}

#[derive(Debug)]
struct RustSqlColumnarExec {
    table_name: String,
    target_schema: SchemaRef,
    projected_schema: SchemaRef,
    projection: Vec<usize>,
    part_segments: Vec<Vec<Arc<SegmentEntry>>>,
    part_deltas: Vec<Vec<Arc<DeltaEntry>>>,
    limit: Option<usize>,
    scan_permits: Arc<tokio::sync::Semaphore>,
    properties: Arc<PlanProperties>,
}

impl DisplayAs for RustSqlColumnarExec {
    fn fmt_as(&self, _t: DisplayFormatType, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RustSqlColumnarExec: table={}, partitions={}, projection={:?}",
            self.table_name,
            self.part_segments.len(),
            self.projection
        )
    }
}

impl ExecutionPlan for RustSqlColumnarExec {
    fn name(&self) -> &str {
        "RustSqlColumnarExec"
    }

    fn properties(&self) -> &Arc<PlanProperties> {
        &self.properties
    }

    fn children(&self) -> Vec<&Arc<dyn ExecutionPlan>> {
        vec![]
    }

    fn apply_expressions(
        &self,
        _f: &mut dyn FnMut(&Arc<dyn PhysicalExpr>) -> DfResult<TreeNodeRecursion>,
    ) -> DfResult<TreeNodeRecursion> {
        Ok(TreeNodeRecursion::Continue)
    }

    fn replace_children(
        self: Arc<Self>,
        _children: Vec<Arc<dyn ExecutionPlan>>,
        _options: ReplaceChildrenOptions,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        Ok(self)
    }

    #[allow(deprecated)]
    fn with_new_children(
        self: Arc<Self>,
        _children: Vec<Arc<dyn ExecutionPlan>>,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        Ok(self)
    }

    fn execute(
        &self,
        partition: usize,
        _context: Arc<TaskContext>,
    ) -> DfResult<SendableRecordBatchStream> {
        let segs = self
            .part_segments
            .get(partition)
            .cloned()
            .unwrap_or_default();
        let deltas = self
            .part_deltas
            .get(partition)
            .cloned()
            .unwrap_or_default();
        let state = PartitionScanState {
            segs: VecDeque::from(segs),
            deltas: VecDeque::from(deltas),
            active_iter: None,
            target_schema: Arc::clone(&self.target_schema),
            projection: self.projection.clone(),
            limit: self.limit,
            produced: 0,
            scan_permits: Arc::clone(&self.scan_permits),
        };
        let projected_schema = Arc::clone(&self.projected_schema);

        // Pull-based lazy stream: acquires a scan permit only for the duration of decoding a
        // single bounded batch on the blocking pool, then immediately releases the permit before
        // yielding to DataFusion. This guarantees deadlock freedom under concurrent multi-table
        // JOINs, zero memory allocation for unpolled probe partitions, and strict O(1) scan RAM.
        let batch_stream = stream::unfold(Some(state), |state_opt| async move {
            let mut st = state_opt?;
            if st.limit.is_some_and(|lim| st.produced >= lim) {
                return None;
            }

            let permit = match Arc::clone(&st.scan_permits).acquire_owned().await {
                Ok(p) => p,
                Err(_) => return None,
            };

            let step = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let res = st.pull_next_batch();
                (st, res)
            })
            .await;

            match step {
                Ok((next_st, Ok(Some(batch)))) => Some((Ok(batch), Some(next_st))),
                Ok((_, Ok(None))) => None,
                Ok((_, Err(e))) => Some((Err(e), None)),
                Err(join_err) => Some((
                    Err(DataFusionError::Execution(format!(
                        "columnar scan task failed: {join_err}"
                    ))),
                    None,
                )),
            }
        });

        Ok(Box::pin(RecordBatchStreamAdapter::new(
            projected_schema,
            batch_stream,
        )))
    }
}

struct PartitionScanState {
    segs: VecDeque<Arc<SegmentEntry>>,
    deltas: VecDeque<Arc<DeltaEntry>>,
    active_iter: Option<ProjectedSegmentIter>,
    target_schema: SchemaRef,
    projection: Vec<usize>,
    limit: Option<usize>,
    produced: usize,
    scan_permits: Arc<tokio::sync::Semaphore>,
}

impl PartitionScanState {
    fn pull_next_batch(&mut self) -> DfResult<Option<RecordBatch>> {
        loop {
            if let Some(lim) = self.limit
                && self.produced >= lim
            {
                self.active_iter = None;
                return Ok(None);
            }

            if let Some(iter) = self.active_iter.as_mut() {
                match iter.next_batch() {
                    Ok(Some(batch)) => return Ok(Some(self.apply_limit(batch))),
                    Ok(None) => {
                        self.active_iter = None;
                    }
                    Err(e) => {
                        self.active_iter = None;
                        return Err(DataFusionError::Execution(e.to_string()));
                    }
                }
            }

            if let Some(seg) = self.segs.pop_front() {
                let iter = seg
                    .open_projected_iter(
                        Arc::clone(&self.target_schema),
                        self.projection.clone(),
                        DEFAULT_STREAM_BATCH_ROWS,
                    )
                    .map_err(|e| DataFusionError::Execution(e.to_string()))?;
                self.active_iter = Some(iter);
                continue;
            }

            if let Some(delta) = self.deltas.pop_front() {
                let batch = align_and_filter_batch(
                    &delta.batch,
                    &self.target_schema,
                    &self.projection,
                    &delta.deleted,
                )
                .map_err(|e| DataFusionError::Execution(e.to_string()))?;
                if batch.num_rows() == 0 {
                    continue;
                }
                return Ok(Some(self.apply_limit(batch)));
            }

            return Ok(None);
        }
    }

    fn apply_limit(&mut self, batch: RecordBatch) -> RecordBatch {
        let n = batch.num_rows();
        if let Some(lim) = self.limit
            && self.produced + n > lim
        {
            let keep = lim - self.produced;
            self.produced += keep;
            batch.slice(0, keep)
        } else {
            self.produced += n;
            batch
        }
    }
}

/// Fast ZoneMap pruning: return `false` ONLY when Min/Max stats prove NO row in `seg` can match.
fn segment_might_match(seg: &SegmentEntry, filters: &[Expr]) -> bool {
    for expr in filters {
        if !eval_filter_against_stats(seg, expr) {
            return false;
        }
    }
    true
}

fn eval_filter_against_stats(seg: &SegmentEntry, expr: &Expr) -> bool {
    match expr {
        Expr::BinaryExpr(BinaryExpr { left, op, right }) => match op {
            Operator::And => {
                eval_filter_against_stats(seg, left) && eval_filter_against_stats(seg, right)
            }
            Operator::Or => {
                eval_filter_against_stats(seg, left) || eval_filter_against_stats(seg, right)
            }
            Operator::Eq | Operator::Gt | Operator::GtEq | Operator::Lt | Operator::LtEq => {
                if let (Expr::Column(col), Expr::Literal(lit, _)) = (left.as_ref(), right.as_ref())
                {
                    check_col_cmp(seg, col.name(), *op, lit)
                } else if let (Expr::Literal(lit, _), Expr::Column(col)) =
                    (left.as_ref(), right.as_ref())
                {
                    let flipped = match op {
                        Operator::Gt => Operator::Lt,
                        Operator::GtEq => Operator::LtEq,
                        Operator::Lt => Operator::Gt,
                        Operator::LtEq => Operator::GtEq,
                        other => *other,
                    };
                    check_col_cmp(seg, col.name(), flipped, lit)
                } else {
                    true
                }
            }
            _ => true,
        },
        _ => true,
    }
}

fn check_col_cmp(seg: &SegmentEntry, col_name: &str, op: Operator, lit: &ScalarValue) -> bool {
    let Some(stat) = seg
        .meta
        .col_stats
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(col_name))
        .map(|(_, v)| v)
    else {
        return true;
    };

    if let (Some(mn), Some(mx)) = (stat.min_i64, stat.max_i64)
        && let Some(val) = scalar_as_i64(lit)
    {
        return match op {
            Operator::Eq => val >= mn && val <= mx,
            Operator::Gt => mx > val,
            Operator::GtEq => mx >= val,
            Operator::Lt => mn < val,
            Operator::LtEq => mn <= val,
            _ => true,
        };
    }

    if let (Some(mn), Some(mx)) = (stat.min_f64, stat.max_f64)
        && let Some(val) = scalar_as_f64(lit)
    {
        return match op {
            Operator::Eq => val >= mn && val <= mx,
            Operator::Gt => mx > val,
            Operator::GtEq => mx >= val,
            Operator::Lt => mn < val,
            Operator::LtEq => mn <= val,
            _ => true,
        };
    }

    if let (Some(mn), Some(mx)) = (stat.min_str.as_deref(), stat.max_str.as_deref())
        && let Some(val) = scalar_as_str(lit)
    {
        return match op {
            Operator::Eq => val >= mn && val <= mx,
            Operator::Gt => mx > val,
            Operator::GtEq => mx >= val,
            Operator::Lt => mn < val,
            Operator::LtEq => mn <= val,
            _ => true,
        };
    }

    true
}

fn scalar_as_str(lit: &ScalarValue) -> Option<&str> {
    match lit {
        ScalarValue::Utf8(Some(s))
        | ScalarValue::LargeUtf8(Some(s))
        | ScalarValue::Utf8View(Some(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn scalar_as_i64(lit: &ScalarValue) -> Option<i64> {
    match lit {
        ScalarValue::Int64(v) => *v,
        ScalarValue::Int32(v) => v.map(|x| x as i64),
        ScalarValue::UInt64(v) => v.and_then(|x| i64::try_from(x).ok()),
        _ => None,
    }
}

fn scalar_as_f64(lit: &ScalarValue) -> Option<f64> {
    match lit {
        ScalarValue::Float64(v) => *v,
        ScalarValue::Float32(v) => v.map(|x| x as f64),
        ScalarValue::Int64(v) => v.map(|x| x as f64),
        ScalarValue::Int32(v) => v.map(|x| x as f64),
        _ => None,
    }
}
