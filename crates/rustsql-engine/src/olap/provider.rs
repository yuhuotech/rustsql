use crate::columnar::segment::{SegmentEntry, align_and_filter_batch};
use crate::columnar::table::{DeltaEntry, TableSnapshot};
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
}

impl RustSqlTableProvider {
    pub fn new(snapshot: Arc<TableSnapshot>, target_partitions: usize) -> Self {
        Self {
            snapshot,
            target_partitions: target_partitions.max(1),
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
        let target_schema = Arc::clone(&self.target_schema);
        let projected_schema = Arc::clone(&self.projected_schema);
        let projection = self.projection.clone();
        let limit = self.limit;

        // Stream batches incrementally through a bounded channel so memory usage stays bounded
        // and early termination (e.g. LIMIT) immediately halts Parquet reading.
        let (tx, rx) = tokio::sync::mpsc::channel::<DfResult<RecordBatch>>(4);
        tokio::task::spawn_blocking(move || {
            let mut produced = 0usize;

            for seg in segs {
                if let Some(lim) = limit
                    && produced >= lim
                {
                    return;
                }
                let batches = match seg.read_projected(&target_schema, &projection) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(DataFusionError::Execution(e.to_string())));
                        return;
                    }
                };
                for b in batches {
                    let n = b.num_rows();
                    if n == 0 {
                        continue;
                    }
                    let to_send = if let Some(lim) = limit
                        && produced + n > lim
                    {
                        let keep = lim - produced;
                        produced += keep;
                        b.slice(0, keep)
                    } else {
                        produced += n;
                        b
                    };
                    if tx.blocking_send(Ok(to_send)).is_err() {
                        return;
                    }
                    if let Some(lim) = limit
                        && produced >= lim
                    {
                        return;
                    }
                }
            }

            for delta in deltas {
                if let Some(lim) = limit
                    && produced >= lim
                {
                    return;
                }
                let batch = match align_and_filter_batch(
                    &delta.batch,
                    &target_schema,
                    &projection,
                    &delta.deleted,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(DataFusionError::Execution(e.to_string())));
                        return;
                    }
                };
                let n = batch.num_rows();
                if n == 0 {
                    continue;
                }
                let to_send = if let Some(lim) = limit
                    && produced + n > lim
                {
                    let keep = lim - produced;
                    produced += keep;
                    batch.slice(0, keep)
                } else {
                    produced += n;
                    batch
                };
                if tx.blocking_send(Ok(to_send)).is_err() {
                    return;
                }
                if let Some(lim) = limit
                    && produced >= lim
                {
                    return;
                }
            }
        });

        let batch_stream = stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        Ok(Box::pin(RecordBatchStreamAdapter::new(
            projected_schema,
            batch_stream,
        )))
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

    true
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
