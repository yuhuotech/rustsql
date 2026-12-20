use crate::columnar::segment::{
    ColumnMinMax, DEFAULT_STREAM_BATCH_ROWS, PageFilterBound, ProjectedSegmentIter, SegmentEntry,
    align_and_filter_batch,
};
use crate::columnar::table::{DeltaEntry, TableSnapshot};
use async_trait::async_trait;
use datafusion::arrow::array::{BooleanArray, RecordBatch};
use datafusion::arrow::compute::filter_record_batch;
use datafusion::arrow::datatypes::{DataType, SchemaRef};
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::config::ConfigOptions;
use datafusion::common::stats::Precision;
use datafusion::common::tree_node::{TreeNode, TreeNodeRecursion};
use datafusion::common::{ColumnStatistics, DataFusionError, Result as DfResult, ScalarValue, Statistics};
use datafusion::datasource::TableType;
use datafusion::execution::{SendableRecordBatchStream, TaskContext};
use datafusion::logical_expr::{
    Between, BinaryExpr, ColumnarValue, Expr, Like, Operator, TableProviderFilterPushDown,
    expr::InList,
};
use datafusion::physical_expr::expressions::DynamicFilterPhysicalExpr;
use datafusion::physical_expr::{EquivalenceProperties, PhysicalExpr};
use datafusion::physical_plan::execution_plan::{Boundedness, EmissionType};
use datafusion::physical_plan::filter_pushdown::{
    ChildPushdownResult, FilterPushdownPhase, FilterPushdownPropagation, PushedDown,
};
use datafusion::physical_plan::stream::RecordBatchStreamAdapter;
use datafusion::physical_plan::{
    DisplayAs, DisplayFormatType, ExecutionPlan, Partitioning, PlanProperties,
    ReplaceChildrenOptions, StatisticsArgs,
};
use futures::stream;
use std::collections::VecDeque;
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

        // Only push limit into scan when there are no Inexact filters; otherwise an early scan
        // cutoff could discard matching rows before DataFusion's FilterExec runs.
        let effective_limit = if filters.is_empty() { limit } else { None };

        // Compute overall exact statistics over the full set of eligible segments + deltas.
        let seg_refs: Vec<&Arc<SegmentEntry>> = eligible_segments.iter().collect();
        let delta_refs: Vec<&Arc<DeltaEntry>> = eligible_deltas.iter().collect();
        let overall_stats =
            compute_stats_slice(&seg_refs, &delta_refs, &projected_schema, effective_limit);

        // Distribute segments + deltas across parallel partitions for full multi-core utilization.
        // When all eligible segments are already cached in RAM, split row ranges evenly across
        // ALL `target_partitions` so range-pruned queries (e.g. 30d/90d leaving 4–10 segments)
        // achieve 100% balanced multi-core execution with zero tail skew.
        let total_seg_rows: usize = eligible_segments
            .iter()
            .map(|s| s.meta.row_count as usize)
            .sum();
        let all_segs_cached = !eligible_segments.is_empty()
            && total_seg_rows >= DEFAULT_STREAM_BATCH_ROWS * 2
            && eligible_segments
                .iter()
                .all(|s| s.is_projection_cached(&self.snapshot.olap_schema, &proj_indices));

        let (num_partitions, part_segments, part_deltas) = if all_segs_cached {
            let n_parts = self.target_partitions.max(1);
            let mut p_segs: Vec<Vec<SegmentSlice>> = vec![Vec::new(); n_parts];
            let mut p_deltas: Vec<Vec<Arc<DeltaEntry>>> = vec![Vec::new(); n_parts];

            // Partition `total_seg_rows` into `n_parts` balanced row-range morsels.
            let target_per_part = total_seg_rows.div_ceil(n_parts);
            let mut cur_part = 0usize;
            let mut cur_part_rows = 0usize;
            for seg in eligible_segments {
                let seg_rows = seg.meta.row_count as usize;
                let mut pos = 0usize;
                while pos < seg_rows {
                    let room = target_per_part.saturating_sub(cur_part_rows);
                    let take = if cur_part + 1 >= n_parts || room == 0 {
                        seg_rows - pos
                    } else {
                        room.min(seg_rows - pos)
                    };
                    p_segs[cur_part].push(SegmentSlice {
                        seg: Arc::clone(&seg),
                        range: Some((pos, pos + take)),
                    });
                    pos += take;
                    cur_part_rows += take;
                    if cur_part_rows >= target_per_part && cur_part + 1 < n_parts {
                        cur_part += 1;
                        cur_part_rows = 0;
                    }
                }
            }
            for (i, delta) in eligible_deltas.into_iter().enumerate() {
                p_deltas[i % n_parts].push(delta);
            }
            (n_parts, p_segs, p_deltas)
        } else {
            let total_items = eligible_segments.len() + eligible_deltas.len();
            let n_parts = total_items.clamp(1, self.target_partitions);
            let mut p_segs: Vec<Vec<SegmentSlice>> = vec![Vec::new(); n_parts];
            let mut p_deltas: Vec<Vec<Arc<DeltaEntry>>> = vec![Vec::new(); n_parts];
            for (i, seg) in eligible_segments.into_iter().enumerate() {
                p_segs[i % n_parts].push(SegmentSlice { seg, range: None });
            }
            for (i, delta) in eligible_deltas.into_iter().enumerate() {
                p_deltas[i % n_parts].push(delta);
            }
            (n_parts, p_segs, p_deltas)
        };

        let page_filters = Arc::new(extract_page_filter_bounds(filters));

        // Intentionally do NOT advertise `output_ordering` on multi-partition scans: DataFusion
        // converts parallel partial/final HashAggregate into a single-threaded SortPreservingMerge
        // + OrderedGroupBy when input ordering matches GROUP BY keys (causing 5x slowdown on Q3).
        let props = Arc::new(PlanProperties::new(
            EquivalenceProperties::new(Arc::clone(&projected_schema)),
            Partitioning::UnknownPartitioning(num_partitions),
            EmissionType::Incremental,
            Boundedness::Bounded,
        ));

        let partition_stats: Vec<Arc<Statistics>> = (0..num_partitions)
            .map(|p| {
                compute_slice_partition_statistics(
                    &part_segments[p],
                    &part_deltas[p],
                    &projected_schema,
                    effective_limit,
                )
            })
            .collect();

        Ok(Arc::new(RustSqlColumnarExec {
            table_name: self.snapshot.table_name.clone(),
            target_schema: Arc::clone(&self.snapshot.olap_schema),
            projected_schema,
            projection: proj_indices,
            part_segments,
            part_deltas,
            limit: effective_limit,
            page_filters,
            dynamic_filters: Arc::new(Vec::new()),
            scan_permits: Arc::clone(&self.scan_permits),
            properties: props,
            overall_stats,
            partition_stats,
        }))
    }
}

#[derive(Debug, Clone)]
struct SegmentSlice {
    seg: Arc<SegmentEntry>,
    range: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct RustSqlColumnarExec {
    table_name: String,
    target_schema: SchemaRef,
    projected_schema: SchemaRef,
    projection: Vec<usize>,
    part_segments: Vec<Vec<SegmentSlice>>,
    part_deltas: Vec<Vec<Arc<DeltaEntry>>>,
    limit: Option<usize>,
    page_filters: Arc<Vec<PageFilterBound>>,
    dynamic_filters: Arc<Vec<Arc<dyn PhysicalExpr>>>,
    scan_permits: Arc<tokio::sync::Semaphore>,
    properties: Arc<PlanProperties>,
    overall_stats: Arc<Statistics>,
    partition_stats: Vec<Arc<Statistics>>,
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

    fn statistics_from_inputs(
        &self,
        _input_stats: &[Arc<Statistics>],
        args: &StatisticsArgs,
    ) -> DfResult<Arc<Statistics>> {
        match args.partition() {
            None => Ok(Arc::clone(&self.overall_stats)),
            Some(idx) => self
                .partition_stats
                .get(idx)
                .cloned()
                .ok_or_else(|| {
                    DataFusionError::Internal(format!(
                        "invalid partition index {idx} for RustSqlColumnarExec (count={})",
                        self.partition_stats.len()
                    ))
                }),
        }
    }

    fn handle_child_pushdown_result(
        &self,
        phase: FilterPushdownPhase,
        child_pushdown_result: ChildPushdownResult,
        _config: &ConfigOptions,
    ) -> DfResult<FilterPushdownPropagation<Arc<dyn ExecutionPlan>>> {
        let count = child_pushdown_result.parent_filters.len();
        if phase == FilterPushdownPhase::Post && count > 0 {
            // Capture ONLY true runtime `DynamicFilterPhysicalExpr` predicates (e.g. Top-K
            // threshold from SortExec or build-side Join bounds) as early batch pruning hints.
            // Static `FilterExec` predicates are deliberately skipped so they are never evaluated
            // twice (once here and once in the parent `FilterExec`).
            let mut next_filters = (*self.dynamic_filters).clone();
            let mut added = false;
            for pf in child_pushdown_result.parent_filters {
                if expr_contains_dynamic_filter(&pf.filter) {
                    next_filters.push(pf.filter);
                    added = true;
                }
            }
            if added {
                let mut updated = self.clone();
                updated.dynamic_filters = Arc::new(next_filters);
                return Ok(
                    FilterPushdownPropagation::with_parent_pushdown_result(vec![
                        PushedDown::No;
                        count
                    ])
                    .with_updated_node(Arc::new(updated)),
                );
            }
        }
        Ok(FilterPushdownPropagation::with_parent_pushdown_result(vec![
            PushedDown::No;
            count
        ]))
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
            page_filters: Arc::clone(&self.page_filters),
            dynamic_filters: Arc::clone(&self.dynamic_filters),
            scan_permits: Arc::clone(&self.scan_permits),
        };
        let projected_schema = Arc::clone(&self.projected_schema);

        // Pull-based lazy stream:
        // - Hot RAM cache hits & in-memory deltas yield zero-copy Arrow slices directly inline
        //   with zero `spawn_blocking` hops and zero semaphore contention.
        // - Cold Parquet opens / streaming decodes acquire a bounded scan permit and run on the
        //   blocking thread pool, preserving deadlock freedom and strict O(1) scan RAM.
        let batch_stream = stream::unfold(Some(state), |state_opt| async move {
            let mut st = state_opt?;
            match st.try_pull_next_batch_inline() {
                InlinePull::Ready(Ok(Some(batch))) => return Some((Ok(batch), Some(st))),
                InlinePull::Ready(Ok(None)) => return None,
                InlinePull::Ready(Err(e)) => return Some((Err(e), None)),
                InlinePull::NeedsBlocking => {}
            }

            let permit = match Arc::clone(&st.scan_permits).acquire_owned().await {
                Ok(p) => p,
                Err(_) => return None,
            };

            let step = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let res = st.pull_next_batch_blocking();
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

enum InlinePull {
    Ready(DfResult<Option<RecordBatch>>),
    NeedsBlocking,
}

struct PartitionScanState {
    segs: VecDeque<SegmentSlice>,
    deltas: VecDeque<Arc<DeltaEntry>>,
    active_iter: Option<ProjectedSegmentIter>,
    target_schema: SchemaRef,
    projection: Vec<usize>,
    limit: Option<usize>,
    produced: usize,
    page_filters: Arc<Vec<PageFilterBound>>,
    dynamic_filters: Arc<Vec<Arc<dyn PhysicalExpr>>>,
    scan_permits: Arc<tokio::sync::Semaphore>,
}

impl PartitionScanState {
    /// Apply any Post-phase dynamic runtime filters (Top-K / Join bounds) to prune non-matching
    /// rows before sending batches upstream. Conservative: any evaluation mismatch leaves rows intact.
    fn apply_dynamic_filters(&self, mut batch: RecordBatch) -> Option<RecordBatch> {
        if self.dynamic_filters.is_empty() || batch.num_rows() == 0 {
            return Some(batch);
        }
        for pred in self.dynamic_filters.iter() {
            match pred.evaluate(&batch) {
                Ok(ColumnarValue::Scalar(ScalarValue::Boolean(Some(true)))) => {}
                Ok(ColumnarValue::Scalar(ScalarValue::Boolean(Some(false))))
                | Ok(ColumnarValue::Scalar(ScalarValue::Boolean(None))) => return None,
                Ok(ColumnarValue::Array(arr)) => {
                    if let Some(bool_arr) = arr.as_any().downcast_ref::<BooleanArray>() {
                        let tc = bool_arr.true_count();
                        if tc == 0 {
                            return None;
                        }
                        if tc < batch.num_rows()
                            && let Ok(filtered) = filter_record_batch(&batch, bool_arr)
                        {
                            batch = filtered;
                            if batch.num_rows() == 0 {
                                return None;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Some(batch)
    }

    /// Attempt to produce the next batch synchronously without any blocking disk I/O.
    fn try_pull_next_batch_inline(&mut self) -> InlinePull {
        loop {
            if let Some(lim) = self.limit
                && self.produced >= lim
            {
                self.active_iter = None;
                return InlinePull::Ready(Ok(None));
            }

            if let Some(iter) = self.active_iter.as_mut() {
                if !iter.is_in_memory() {
                    return InlinePull::NeedsBlocking;
                }
                match iter.next_batch() {
                    Ok(Some(batch)) => {
                        let Some(batch) = self.apply_dynamic_filters(batch) else {
                            continue;
                        };
                        return InlinePull::Ready(Ok(Some(self.apply_limit(batch))));
                    }
                    Ok(None) => {
                        self.active_iter = None;
                        continue;
                    }
                    Err(e) => {
                        self.active_iter = None;
                        return InlinePull::Ready(Err(DataFusionError::Execution(e.to_string())));
                    }
                }
            }

            if let Some(slice) = self.segs.front() {
                match slice.seg.try_open_cached_iter_range(
                    &self.target_schema,
                    &self.projection,
                    DEFAULT_STREAM_BATCH_ROWS,
                    slice.range,
                ) {
                    Some(Ok(iter)) => {
                        self.segs.pop_front();
                        self.active_iter = Some(iter);
                        continue;
                    }
                    Some(Err(e)) => {
                        self.segs.pop_front();
                        return InlinePull::Ready(Err(DataFusionError::Execution(e.to_string())));
                    }
                    None => {
                        // Cold Parquet miss -> hand off to blocking pool.
                        return InlinePull::NeedsBlocking;
                    }
                }
            }

            if let Some(delta) = self.deltas.pop_front() {
                match align_and_filter_batch(
                    &delta.batch,
                    &self.target_schema,
                    &self.projection,
                    &delta.deleted,
                ) {
                    Ok(batch) => {
                        if batch.num_rows() == 0 {
                            continue;
                        }
                        let Some(batch) = self.apply_dynamic_filters(batch) else {
                            continue;
                        };
                        return InlinePull::Ready(Ok(Some(self.apply_limit(batch))));
                    }
                    Err(e) => {
                        return InlinePull::Ready(Err(DataFusionError::Execution(e.to_string())));
                    }
                }
            }

            return InlinePull::Ready(Ok(None));
        }
    }

    fn pull_next_batch_blocking(&mut self) -> DfResult<Option<RecordBatch>> {
        loop {
            if let Some(lim) = self.limit
                && self.produced >= lim
            {
                self.active_iter = None;
                return Ok(None);
            }

            if let Some(iter) = self.active_iter.as_mut() {
                match iter.next_batch() {
                    Ok(Some(batch)) => {
                        let Some(batch) = self.apply_dynamic_filters(batch) else {
                            continue;
                        };
                        return Ok(Some(self.apply_limit(batch)));
                    }
                    Ok(None) => {
                        self.active_iter = None;
                    }
                    Err(e) => {
                        self.active_iter = None;
                        return Err(DataFusionError::Execution(e.to_string()));
                    }
                }
            }

            if let Some(slice) = self.segs.pop_front() {
                let iter = slice
                    .seg
                    .open_projected_iter_range_with_page_filters(
                        Arc::clone(&self.target_schema),
                        self.projection.clone(),
                        DEFAULT_STREAM_BATCH_ROWS,
                        slice.range,
                        &self.page_filters,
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
                let Some(batch) = self.apply_dynamic_filters(batch) else {
                    continue;
                };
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

fn estimate_row_width_bytes(schema: &SchemaRef) -> usize {
    schema
        .fields()
        .iter()
        .map(|f| match f.data_type() {
            DataType::Boolean | DataType::Int8 | DataType::UInt8 => 1,
            DataType::Int16 | DataType::UInt16 => 2,
            DataType::Int32 | DataType::UInt32 | DataType::Float32 => 4,
            DataType::Int64 | DataType::UInt64 | DataType::Float64 => 8,
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => 24,
            DataType::Binary | DataType::LargeBinary | DataType::BinaryView => 32,
            _ => 16,
        })
        .sum::<usize>()
        .max(8)
}

fn find_col_stat<'a>(seg: &'a SegmentEntry, col_name: &str) -> Option<&'a ColumnMinMax> {
    seg.meta
        .col_stats
        .get(col_name)
        .or_else(|| {
            seg.meta
                .col_stats
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(col_name))
                .map(|(_, v)| v)
        })
}

fn compute_slice_partition_statistics(
    slices: &[SegmentSlice],
    deltas: &[Arc<DeltaEntry>],
    projected_schema: &SchemaRef,
    limit: Option<usize>,
) -> Arc<Statistics> {
    if slices.iter().all(|s| s.range.is_none()) {
        let segs: Vec<&Arc<SegmentEntry>> = slices.iter().map(|s| &s.seg).collect();
        let drefs: Vec<&Arc<DeltaEntry>> = deltas.iter().collect();
        return compute_stats_slice(&segs, &drefs, projected_schema, limit);
    }

    let mut raw_rows: u64 = deltas.iter().map(|d| d.live_rows()).sum();
    let mut exact = true;
    for sl in slices {
        if let Some((s, e)) = sl.range {
            raw_rows = raw_rows.saturating_add(e.saturating_sub(s) as u64);
            if !sl.seg.deleted.is_empty() {
                exact = false;
            }
        } else {
            raw_rows = raw_rows.saturating_add(sl.seg.live_rows());
        }
    }
    let effective_rows = match limit {
        Some(lim) => raw_rows.min(lim as u64),
        None => raw_rows,
    };
    let num_rows = match usize::try_from(effective_rows) {
        Ok(n) if exact => Precision::Exact(n),
        Ok(n) => Precision::Inexact(n),
        Err(_) => Precision::Absent,
    };
    let total_byte_size = if effective_rows == 0 && exact {
        Precision::Exact(0)
    } else {
        Precision::Inexact(
            (effective_rows as usize).saturating_mul(estimate_row_width_bytes(projected_schema)),
        )
    };
    Arc::new(Statistics {
        num_rows,
        total_byte_size,
        column_statistics: vec![ColumnStatistics::new_unknown(); projected_schema.fields().len()],
    })
}

/// Build accurate DataFusion `Statistics` so cost-based `JoinSelection` chooses optimal
/// broadcast build sides (`CollectLeft`) and `AggregateStatistics` can short-circuit pure
/// metadata aggregates (`COUNT/SUM/MIN/MAX`) on clean segments without scanning rows.
fn compute_stats_slice(
    segments: &[&Arc<SegmentEntry>],
    deltas: &[&Arc<DeltaEntry>],
    projected_schema: &SchemaRef,
    limit: Option<usize>,
) -> Arc<Statistics> {
    let raw_rows: u64 = segments.iter().map(|s| s.live_rows()).sum::<u64>()
        + deltas.iter().map(|d| d.live_rows()).sum::<u64>();
    let effective_rows = match limit {
        Some(lim) => raw_rows.min(lim as u64),
        None => raw_rows,
    };

    let num_rows = match usize::try_from(effective_rows) {
        Ok(n) => Precision::Exact(n),
        Err(_) => Precision::Absent,
    };
    let total_byte_size = if effective_rows == 0 {
        Precision::Exact(0)
    } else {
        let est = (effective_rows as usize).saturating_mul(estimate_row_width_bytes(projected_schema));
        Precision::Inexact(est)
    };

    // Only emit `Precision::Exact` column stats (which DataFusion's `AggregateStatistics`
    // trusts for zero-scan metadata answers) when there is no limit, no deltas, no deleted
    // rows in any segment, and every segment recorded exact null_count/min/max/sum.
    let clean_exact = effective_rows > 0
        && limit.is_none()
        && deltas.is_empty()
        && segments.iter().all(|s| s.deleted.is_empty());

    let mut col_stats = Vec::with_capacity(projected_schema.fields().len());
    for field in projected_schema.fields() {
        if !clean_exact {
            col_stats.push(ColumnStatistics::new_unknown());
            continue;
        }
        let col_name = field.name();
        let mut all_have_null_count = true;
        let mut total_nulls: u64 = 0;

        let mut min_i64: Option<i64> = None;
        let mut max_i64: Option<i64> = None;
        let mut sum_i64: Option<i128> = Some(0);
        let mut i64_exact = true;

        let mut min_f64: Option<f64> = None;
        let mut max_f64: Option<f64> = None;
        let mut f64_exact = true;

        let mut min_str: Option<&str> = None;
        let mut max_str: Option<&str> = None;
        let mut str_exact = true;

        for seg in segments {
            let Some(st) = find_col_stat(seg, col_name) else {
                // Could be an older segment prior to ALTER TABLE ADD COLUMN (all NULLs) or a
                // legacy manifest; keep column stats unknown rather than risking wrong Exact stats.
                all_have_null_count = false;
                i64_exact = false;
                f64_exact = false;
                str_exact = false;
                break;
            };
            let Some(nc) = st.null_count else {
                all_have_null_count = false;
                i64_exact = false;
                f64_exact = false;
                str_exact = false;
                break;
            };
            total_nulls = total_nulls.saturating_add(nc);
            let non_null_rows = seg.meta.row_count.saturating_sub(nc);
            if non_null_rows == 0 {
                continue;
            }
            match field.data_type() {
                DataType::Int64 => {
                    if let (Some(mn), Some(mx), Some(sm)) = (st.min_i64, st.max_i64, st.sum_i64) {
                        min_i64 = Some(min_i64.map_or(mn, |c| c.min(mn)));
                        max_i64 = Some(max_i64.map_or(mx, |c| c.max(mx)));
                        sum_i64 = sum_i64.and_then(|acc| acc.checked_add(sm));
                    } else {
                        i64_exact = false;
                    }
                }
                DataType::Float64 => {
                    if let (Some(mn), Some(mx)) = (st.min_f64, st.max_f64) {
                        min_f64 = Some(min_f64.map_or(mn, |c| c.min(mn)));
                        max_f64 = Some(max_f64.map_or(mx, |c| c.max(mx)));
                    } else {
                        f64_exact = false;
                    }
                }
                DataType::Utf8 | DataType::Utf8View => {
                    if let (Some(mn), Some(mx)) = (st.min_str.as_deref(), st.max_str.as_deref()) {
                        min_str = Some(min_str.map_or(mn, |c| if mn < c { mn } else { c }));
                        max_str = Some(max_str.map_or(mx, |c| if mx > c { mx } else { c }));
                    } else {
                        str_exact = false;
                    }
                }
                _ => {}
            }
        }

        let mut cs = ColumnStatistics::new_unknown();
        if all_have_null_count
            && let Ok(nc_usize) = usize::try_from(total_nulls)
        {
            cs.null_count = Precision::Exact(nc_usize);
        }
        let has_non_null = total_nulls < effective_rows;
        if all_have_null_count && has_non_null {
            match field.data_type() {
                DataType::Int64 if i64_exact => {
                    if let (Some(mn), Some(mx)) = (min_i64, max_i64) {
                        cs.min_value = Precision::Exact(ScalarValue::Int64(Some(mn)));
                        cs.max_value = Precision::Exact(ScalarValue::Int64(Some(mx)));
                    }
                    if let Some(sm) = sum_i64
                        && let Ok(sm64) = i64::try_from(sm)
                    {
                        cs = cs.with_sum_value(Precision::Exact(ScalarValue::Int64(Some(sm64))));
                    }
                }
                DataType::Float64 if f64_exact => {
                    if let (Some(mn), Some(mx)) = (min_f64, max_f64) {
                        cs.min_value = Precision::Exact(ScalarValue::Float64(Some(mn)));
                        cs.max_value = Precision::Exact(ScalarValue::Float64(Some(mx)));
                    }
                }
                DataType::Utf8 if str_exact => {
                    if let (Some(mn), Some(mx)) = (min_str, max_str) {
                        cs.min_value = Precision::Exact(ScalarValue::Utf8(Some(mn.to_string())));
                        cs.max_value = Precision::Exact(ScalarValue::Utf8(Some(mx.to_string())));
                    }
                }
                DataType::Utf8View if str_exact => {
                    if let (Some(mn), Some(mx)) = (min_str, max_str) {
                        cs.min_value =
                            Precision::Exact(ScalarValue::Utf8View(Some(mn.to_string())));
                        cs.max_value =
                            Precision::Exact(ScalarValue::Utf8View(Some(mx.to_string())));
                    }
                }
                _ => {}
            }
        }
        col_stats.push(cs);
    }

    Arc::new(Statistics {
        num_rows,
        total_byte_size,
        column_statistics: col_stats,
    })
}

/// Fast ZoneMap pruning: return `false` ONLY when Min/Max/Null stats prove NO row in `seg` can match.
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
        Expr::InList(InList {
            expr: inner,
            list,
            negated: false,
        }) => {
            let Expr::Column(col) = inner.as_ref() else {
                return true;
            };
            if list.is_empty() {
                return false;
            }
            for item in list {
                let Expr::Literal(lit, _) = item else {
                    return true;
                };
                if check_col_cmp(seg, col.name(), Operator::Eq, lit) {
                    return true;
                }
            }
            false
        }
        Expr::Between(Between {
            expr: inner,
            negated: false,
            low,
            high,
        }) => {
            let Expr::Column(col) = inner.as_ref() else {
                return true;
            };
            let ok_low = match low.as_ref() {
                Expr::Literal(lit, _) => check_col_cmp(seg, col.name(), Operator::GtEq, lit),
                _ => true,
            };
            let ok_high = match high.as_ref() {
                Expr::Literal(lit, _) => check_col_cmp(seg, col.name(), Operator::LtEq, lit),
                _ => true,
            };
            ok_low && ok_high
        }
        Expr::IsNotNull(inner) => {
            let Expr::Column(col) = inner.as_ref() else {
                return true;
            };
            if let Some(stat) = find_col_stat(seg, col.name())
                && let Some(nc) = stat.null_count
                && nc >= seg.meta.row_count
            {
                return false;
            }
            true
        }
        Expr::IsNull(inner) => {
            let Expr::Column(col) = inner.as_ref() else {
                return true;
            };
            if let Some(stat) = find_col_stat(seg, col.name())
                && stat.null_count == Some(0)
            {
                return false;
            }
            true
        }
        Expr::Like(Like {
            negated: false,
            expr: inner,
            pattern,
            escape_char: None,
            case_insensitive: false,
        }) => {
            let (Expr::Column(col), Expr::Literal(lit, _)) = (inner.as_ref(), pattern.as_ref())
            else {
                return true;
            };
            let Some(pat) = scalar_as_str(lit) else {
                return true;
            };
            let prefix_len = pat.find(['%', '_']).unwrap_or(pat.len());
            if prefix_len == 0 {
                return true;
            }
            let prefix = &pat[..prefix_len];
            let Some(stat) = find_col_stat(seg, col.name()) else {
                return true;
            };
            let (Some(mn), Some(mx)) = (stat.min_str.as_deref(), stat.max_str.as_deref()) else {
                return true;
            };
            if mx < prefix {
                return false;
            }
            if let Some(upper) = next_utf8_prefix(prefix)
                && mn >= upper.as_str()
            {
                return false;
            }
            true
        }
        Expr::ScalarFunction(sf) if sf.func.name() == "sqlite_like_ascii" && sf.args.len() == 2 => {
            let (Expr::Column(col), Expr::Literal(lit, _)) = (&sf.args[0], &sf.args[1]) else {
                return true;
            };
            let Some(pat) = scalar_as_str(lit) else {
                return true;
            };
            let prefix_len = pat.find(['%', '_']).unwrap_or(pat.len());
            if prefix_len == 0 {
                return true;
            }
            let prefix = &pat[..prefix_len];
            // Only prune case-insensitively when the prefix has no ASCII letters (e.g. '2026-09%'),
            // where lexicographical UTF-8 order is 100% invariant under ASCII case folding.
            if prefix.bytes().any(|b| b.is_ascii_alphabetic()) {
                return true;
            }
            let Some(stat) = find_col_stat(seg, col.name()) else {
                return true;
            };
            let (Some(mn), Some(mx)) = (stat.min_str.as_deref(), stat.max_str.as_deref()) else {
                return true;
            };
            if mx < prefix {
                return false;
            }
            if let Some(upper) = next_utf8_prefix(prefix)
                && mn >= upper.as_str()
            {
                return false;
            }
            true
        }
        _ => true,
    }
}

/// Smallest string strictly greater than every string starting with `prefix`.
fn next_utf8_prefix(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let mut next_cp = (c as u32).checked_add(1)?;
        if (0xD800..=0xDFFF).contains(&next_cp) {
            next_cp = 0xE000;
        }
        if let Some(nc) = char::from_u32(next_cp) {
            chars.push(nc);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn check_col_cmp(seg: &SegmentEntry, col_name: &str, op: Operator, lit: &ScalarValue) -> bool {
    let Some(stat) = find_col_stat(seg, col_name) else {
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

/// Extract conservative single-column inclusive bounds from pushed-down filters for Parquet
/// Page Index (8,192-row page) skipping on cold streaming scans.
fn extract_page_filter_bounds(filters: &[Expr]) -> Vec<PageFilterBound> {
    let mut out = Vec::new();
    for f in filters {
        collect_page_bounds_expr(f, &mut out);
    }
    out
}

fn collect_page_bounds_expr(expr: &Expr, out: &mut Vec<PageFilterBound>) {
    match expr {
        Expr::BinaryExpr(BinaryExpr {
            left,
            op: Operator::And,
            right,
        }) => {
            collect_page_bounds_expr(left, out);
            collect_page_bounds_expr(right, out);
        }
        Expr::BinaryExpr(BinaryExpr { left, op, right }) => {
            if let (Expr::Column(col), Expr::Literal(lit, _)) = (left.as_ref(), right.as_ref()) {
                push_cmp_page_bound(col.name(), *op, lit, out);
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
                push_cmp_page_bound(col.name(), flipped, lit, out);
            }
        }
        Expr::Between(Between {
            expr: inner,
            negated: false,
            low,
            high,
        }) => {
            if let Expr::Column(col) = inner.as_ref() {
                if let Expr::Literal(lit, _) = low.as_ref() {
                    push_cmp_page_bound(col.name(), Operator::GtEq, lit, out);
                }
                if let Expr::Literal(lit, _) = high.as_ref() {
                    push_cmp_page_bound(col.name(), Operator::LtEq, lit, out);
                }
            }
        }
        _ => {}
    }
}

fn push_cmp_page_bound(
    col_name: &str,
    op: Operator,
    lit: &ScalarValue,
    out: &mut Vec<PageFilterBound>,
) {
    let col_lower = col_name.to_ascii_lowercase();
    if let Some(v) = scalar_as_i64(lit) {
        let (min_inc, max_inc) = match op {
            Operator::Eq => (Some(v), Some(v)),
            Operator::GtEq => (Some(v), None),
            Operator::Gt => (v.checked_add(1), None),
            Operator::LtEq => (None, Some(v)),
            Operator::Lt => (None, v.checked_sub(1)),
            _ => return,
        };
        if min_inc.is_some() || max_inc.is_some() {
            out.push(PageFilterBound::Int64 {
                col_lower,
                min_inc,
                max_inc,
            });
        }
        return;
    }
    if let Some(v) = scalar_as_f64(lit) {
        if !v.is_finite() {
            return;
        }
        let (min_inc, max_inc) = match op {
            Operator::Eq => (Some(v), Some(v)),
            Operator::GtEq | Operator::Gt => (Some(v), None),
            Operator::LtEq | Operator::Lt => (None, Some(v)),
            _ => return,
        };
        out.push(PageFilterBound::Float64 {
            col_lower,
            min_inc,
            max_inc,
        });
        return;
    }
    if let Some(s) = scalar_as_str(lit) {
        let (min_inc, max_inc) = match op {
            Operator::Eq => (Some(s.to_string()), Some(s.to_string())),
            Operator::GtEq | Operator::Gt => (Some(s.to_string()), None),
            Operator::LtEq | Operator::Lt => (None, Some(s.to_string())),
            _ => return,
        };
        out.push(PageFilterBound::Utf8 {
            col_lower,
            min_inc,
            max_inc,
        });
    }
}

/// Returns `true` when `expr` or any descendant is a DataFusion `DynamicFilterPhysicalExpr`.
fn expr_contains_dynamic_filter(expr: &Arc<dyn PhysicalExpr>) -> bool {
    let mut found = false;
    let _ = expr.apply(|node| {
        if node.downcast_ref::<DynamicFilterPhysicalExpr>().is_some() {
            found = true;
            Ok(TreeNodeRecursion::Stop)
        } else {
            Ok(TreeNodeRecursion::Continue)
        }
    });
    found
}
