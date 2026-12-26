use crate::columnar::segment::SegmentEntry;
use crate::columnar::table::TableSnapshot;
use crate::federated::catalog::{DorisColumnMeta, FederatedTableEntry};
use crate::federated::doris_client::{
    DorisUpstream, build_arrow_batch_from_sql_rows, escape_doris_ident,
};
use crate::federated::doris_sql::datafusion_filter_to_doris_sql;
use crate::federated::l2_cache::LATEST_SNAPSHOT_PARTITION_NAME;
use crate::olap::provider::RustSqlTableProvider;
use async_trait::async_trait;
use datafusion::arrow::array::{ArrayRef, RecordBatch};
use datafusion::arrow::compute::cast;
use datafusion::arrow::datatypes::{DataType, SchemaRef};
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::stats::Precision;
use datafusion::common::tree_node::TreeNodeRecursion;
use datafusion::common::{DataFusionError, Result as DfResult, Statistics};
use datafusion::datasource::TableType;
use datafusion::execution::{SendableRecordBatchStream, TaskContext};
use datafusion::logical_expr::{Expr, TableProviderFilterPushDown};
use datafusion::physical_expr::{EquivalenceProperties, PhysicalExpr};
use datafusion::physical_plan::empty::EmptyExec;
use datafusion::physical_plan::execution_plan::{Boundedness, EmissionType};
use datafusion::physical_plan::stream::RecordBatchStreamAdapter;
use datafusion::physical_plan::union::UnionExec;
use datafusion::physical_plan::{
    DisplayAs, DisplayFormatType, ExecutionPlan, Partitioning, PlanProperties,
    ReplaceChildrenOptions, StatisticsArgs,
};
use futures::stream;
use rustsql_common::ColumnAffinity;
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// DataFusion `TableProvider` for a federated Doris table that seamlessly executes:
/// - **100% Local L2 Parquet** when `remote_partitions` is empty (`RustSqlTableProvider`),
/// - **100% Remote Partition Pull** when `local_segments` is empty (`DorisRemotePartitionExec`),
/// - **Hybrid Partial-Hit Execution** combining local cached Parquet partitions with on-demand
///   remote Doris partitions via DataFusion `UnionExec` (with column projection & filter pushdown).
#[derive(Clone)]
pub struct FederatedTableProvider {
    table: Arc<FederatedTableEntry>,
    olap_schema: SchemaRef,
    local_segments: Vec<Arc<SegmentEntry>>,
    remote_partitions: Vec<String>,
    remote_extra_where: Option<String>,
    remote_estimated_rows: u64,
    upstream: Arc<dyn DorisUpstream>,
    upstream_sem: Arc<tokio::sync::Semaphore>,
    upstream_timeout: Duration,
    target_partitions: usize,
    scan_permits: Arc<tokio::sync::Semaphore>,
}

impl fmt::Debug for FederatedTableProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederatedTableProvider")
            .field("table", &self.table.local_name)
            .field("local_segments", &self.local_segments.len())
            .field("remote_partitions", &self.remote_partitions)
            .finish()
    }
}

impl FederatedTableProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        table: Arc<FederatedTableEntry>,
        local_segments: Vec<Arc<SegmentEntry>>,
        remote_partitions: Vec<String>,
        remote_extra_where: Option<String>,
        remote_estimated_rows: u64,
        upstream: Arc<dyn DorisUpstream>,
        upstream_sem: Arc<tokio::sync::Semaphore>,
        upstream_timeout: Duration,
        target_partitions: usize,
        scan_permits: Arc<tokio::sync::Semaphore>,
    ) -> Self {
        let olap_schema = table.olap_schema();
        Self {
            table,
            olap_schema,
            local_segments,
            remote_partitions,
            remote_extra_where,
            remote_estimated_rows,
            upstream,
            upstream_sem,
            upstream_timeout,
            target_partitions: target_partitions.max(1),
            scan_permits,
        }
    }

    fn build_local_provider(&self) -> RustSqlTableProvider {
        let affinities: Vec<ColumnAffinity> = self
            .table
            .columns
            .iter()
            .map(|c| ColumnAffinity::from_decl_type(c.sqlite_decl_type()))
            .collect();
        let snap = Arc::new(TableSnapshot {
            table_name: self.table.local_name.clone(),
            has_rowid: true,
            pk_col_indices: Vec::new(),
            schema_fingerprint: format!("fed_epoch_{}", self.table.schema_epoch),
            schema_version: self.table.schema_epoch as i64,
            user_schema: self.table.user_schema(),
            olap_schema: Arc::clone(&self.olap_schema),
            storage_schema: self.table.storage_schema(),
            column_affinities: affinities,
            dirty_columns: HashSet::new(),
            indexed_columns: HashSet::new(),
            sort_key: Vec::new(),
            explicit_sort_key: false,
            segments: self.local_segments.clone(),
            deltas: Vec::new(),
            next_seg_id: (self.local_segments.len() as u64) + 1,
            committed_seq: self.table.schema_epoch,
            flushed_seq: self.table.schema_epoch,
            columnar_ready: true,
            last_flush: Instant::now(),
        });
        RustSqlTableProvider::new(snap, self.target_partitions, Arc::clone(&self.scan_permits))
    }
}

#[async_trait]
impl TableProvider for FederatedTableProvider {
    fn schema(&self) -> SchemaRef {
        Arc::clone(&self.olap_schema)
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    fn supports_filters_pushdown(
        &self,
        filters: &[&Expr],
    ) -> DfResult<Vec<TableProviderFilterPushDown>> {
        // Inexact: local Parquet uses filters for ZoneMap/PageIndex pruning and remote Doris
        // pushes translated SQL WHERE clauses, while DataFusion still evaluates exact predicates.
        Ok(vec![TableProviderFilterPushDown::Inexact; filters.len()])
    }

    async fn scan(
        &self,
        state: &dyn Session,
        projection: Option<&[usize]>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        let proj_indices: Vec<usize> = match projection {
            Some(p) => p.to_vec(),
            None => (0..self.olap_schema.fields().len()).collect(),
        };
        let projected_schema = Arc::new(self.olap_schema.project(&proj_indices)?);

        let has_local = !self.local_segments.is_empty();
        let has_remote = !self.remote_partitions.is_empty() || self.remote_extra_where.is_some();

        if !has_local && !has_remote {
            return Ok(Arc::new(EmptyExec::new(projected_schema)));
        }

        let local_plan = if has_local {
            let local_provider = self.build_local_provider();
            Some(
                local_provider
                    .scan(state, projection, filters, limit)
                    .await?,
            )
        } else {
            None
        };

        let remote_plan = if has_remote {
            let mut pushed_filters = Vec::new();
            if let Some(ref extra) = self.remote_extra_where {
                pushed_filters.push(format!("({extra})"));
            }
            for f in filters {
                if let Some(sql_pred) = datafusion_filter_to_doris_sql(f) {
                    pushed_filters.push(format!("({sql_pred})"));
                }
            }

            let projected_doris_cols: Vec<DorisColumnMeta> = proj_indices
                .iter()
                .map(|&idx| self.table.columns[idx].clone())
                .collect();

            let effective_limit = if filters.is_empty() { limit } else { None };
            Some(Arc::new(DorisRemotePartitionExec::new(
                self.table.src_db.clone(),
                self.table.src_table.clone(),
                projected_doris_cols,
                Arc::clone(&projected_schema),
                self.remote_partitions.clone(),
                pushed_filters,
                effective_limit,
                self.remote_estimated_rows,
                Arc::clone(&self.upstream),
                Arc::clone(&self.upstream_sem),
                self.upstream_timeout,
            )) as Arc<dyn ExecutionPlan>)
        } else {
            None
        };

        match (local_plan, remote_plan) {
            (Some(l), None) => Ok(l),
            (None, Some(r)) => Ok(r),
            (Some(l), Some(r)) => UnionExec::try_new(vec![l, r]),
            (None, None) => Ok(Arc::new(EmptyExec::new(projected_schema))),
        }
    }
}

/// Custom DataFusion `ExecutionPlan` fetching only the missing/stale Doris partitions
/// with projected columns and pushed-down WHERE predicates.
struct DorisRemotePartitionExec {
    src_db: String,
    src_table: String,
    projected_doris_cols: Vec<DorisColumnMeta>,
    projected_schema: SchemaRef,
    partitions: Vec<String>,
    pushed_filters: Vec<String>,
    limit: Option<usize>,
    upstream: Arc<dyn DorisUpstream>,
    upstream_sem: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    properties: Arc<PlanProperties>,
    stats: Arc<Statistics>,
}

impl fmt::Debug for DorisRemotePartitionExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DorisRemotePartitionExec")
            .field("src", &format!("{}.{}", self.src_db, self.src_table))
            .field("partitions", &self.partitions)
            .field("pushed_filters", &self.pushed_filters)
            .finish()
    }
}

impl DorisRemotePartitionExec {
    #[allow(clippy::too_many_arguments)]
    fn new(
        src_db: String,
        src_table: String,
        projected_doris_cols: Vec<DorisColumnMeta>,
        projected_schema: SchemaRef,
        partitions: Vec<String>,
        pushed_filters: Vec<String>,
        limit: Option<usize>,
        estimated_rows: u64,
        upstream: Arc<dyn DorisUpstream>,
        upstream_sem: Arc<tokio::sync::Semaphore>,
        timeout: Duration,
    ) -> Self {
        let properties = Arc::new(PlanProperties::new(
            EquivalenceProperties::new(Arc::clone(&projected_schema)),
            Partitioning::UnknownPartitioning(1),
            EmissionType::Final,
            Boundedness::Bounded,
        ));
        let mut stats = Statistics::new_unknown(&projected_schema);
        stats.num_rows = Precision::Inexact(estimated_rows as usize);
        Self {
            src_db,
            src_table,
            projected_doris_cols,
            projected_schema,
            partitions,
            pushed_filters,
            limit,
            upstream,
            upstream_sem,
            timeout,
            properties,
            stats: Arc::new(stats),
        }
    }

    fn build_remote_sql(&self) -> DfResult<String> {
        let select_list = if self.projected_doris_cols.is_empty() {
            "1".to_string()
        } else {
            self.projected_doris_cols
                .iter()
                .map(|c| escape_doris_ident(&c.name))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut sql = format!(
            "SELECT {select_list} FROM {}.{}",
            escape_doris_ident(&self.src_db),
            escape_doris_ident(&self.src_table)
        );

        let real_parts: Vec<String> = self
            .partitions
            .iter()
            .filter(|p| p.as_str() != LATEST_SNAPSHOT_PARTITION_NAME)
            .map(|p| escape_doris_ident(p))
            .collect();
        if !real_parts.is_empty() {
            sql.push_str(&format!(" PARTITION({})", real_parts.join(", ")));
        } else if !self.partitions.is_empty() && self.pushed_filters.is_empty() {
            return Err(DataFusionError::Internal(
                "DorisRemotePartitionExec refused full-table scan without valid PARTITION(...) or WHERE clause"
                    .to_string(),
            ));
        }
        if !self.pushed_filters.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&self.pushed_filters.join(" AND "));
        }
        if let Some(lim) = self.limit {
            sql.push_str(&format!(" LIMIT {lim}"));
        }
        Ok(sql)
    }
}

impl DisplayAs for DorisRemotePartitionExec {
    fn fmt_as(&self, _t: DisplayFormatType, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DorisRemotePartitionExec: table={}.{}, partitions={:?}, filters={}",
            self.src_db,
            self.src_table,
            self.partitions,
            self.pushed_filters.len()
        )
    }
}

impl ExecutionPlan for DorisRemotePartitionExec {
    fn name(&self) -> &str {
        "DorisRemotePartitionExec"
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
        children: Vec<Arc<dyn ExecutionPlan>>,
        _options: ReplaceChildrenOptions,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        if !children.is_empty() {
            return Err(DataFusionError::Internal(format!(
                "DorisRemotePartitionExec expects 0 children, got {}",
                children.len()
            )));
        }
        Ok(self)
    }

    #[allow(deprecated)]
    fn with_new_children(
        self: Arc<Self>,
        children: Vec<Arc<dyn ExecutionPlan>>,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        if !children.is_empty() {
            return Err(DataFusionError::Internal(format!(
                "DorisRemotePartitionExec expects 0 children, got {}",
                children.len()
            )));
        }
        Ok(self)
    }

    fn statistics_from_inputs(
        &self,
        _input_stats: &[Arc<Statistics>],
        args: &StatisticsArgs,
    ) -> DfResult<Arc<Statistics>> {
        if let Some(p) = args.partition()
            && p >= 1
        {
            return Err(DataFusionError::Internal(format!(
                "DorisRemotePartitionExec only has 1 partition, requested statistics for {p}"
            )));
        }
        Ok(Arc::clone(&self.stats))
    }

    fn execute(
        &self,
        partition: usize,
        _context: Arc<TaskContext>,
    ) -> DfResult<SendableRecordBatchStream> {
        if partition != 0 {
            return Err(DataFusionError::Internal(format!(
                "DorisRemotePartitionExec only has 1 partition, got {partition}"
            )));
        }

        let sql = self.build_remote_sql()?;
        let cols = self.projected_doris_cols.clone();
        let projected_schema = Arc::clone(&self.projected_schema);
        let upstream = Arc::clone(&self.upstream);
        let sem = Arc::clone(&self.upstream_sem);
        let timeout = self.timeout;
        let stream_schema = Arc::clone(&projected_schema);

        let fut = async move {
            let _permit = sem.acquire_owned().await.map_err(|_| {
                DataFusionError::Execution("upstream concurrency semaphore closed".to_string())
            })?;
            let out = upstream
                .query_rows(&sql, timeout)
                .await
                .map_err(|e| DataFusionError::Execution(format!("upstream Doris fetch failed: {e}")))?;

            if cols.is_empty() {
                // Empty projection (e.g. `SELECT COUNT(*)`) -> preserve row count with 0 columns.
                let batch = RecordBatch::try_new_with_options(
                    Arc::clone(&projected_schema),
                    Vec::new(),
                    &datafusion::arrow::array::RecordBatchOptions::new()
                        .with_row_count(Some(out.rows.len())),
                )?;
                return Ok(batch);
            }

            if out.rows.is_empty() {
                return Ok(RecordBatch::new_empty(Arc::clone(&projected_schema)));
            }

            let raw_fields: Vec<datafusion::arrow::datatypes::Field> = cols
                .iter()
                .map(|c| {
                    datafusion::arrow::datatypes::Field::new(
                        c.name.to_ascii_lowercase(),
                        c.arrow_data_type(),
                        true,
                    )
                })
                .collect();
            let raw_schema = Arc::new(datafusion::arrow::datatypes::Schema::new(raw_fields));
            let raw_batch = build_arrow_batch_from_sql_rows(&raw_schema, &out.rows, None).map_err(
                |e| DataFusionError::Execution(format!("Arrow conversion error: {e}")),
            )?;

            align_batch_to_olap_schema(raw_batch, &projected_schema)
        };

        let s = stream::once(fut);
        Ok(Box::pin(RecordBatchStreamAdapter::new(stream_schema, s)))
    }
}

/// Align a `Utf8`-based Arrow `RecordBatch` to the exact `olap_schema` (`Utf8View` + lowercased fields).
fn align_batch_to_olap_schema(
    batch: RecordBatch,
    target_schema: &SchemaRef,
) -> DfResult<RecordBatch> {
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(target_schema.fields().len());
    for (idx, field) in target_schema.fields().iter().enumerate() {
        let col = batch.column(idx);
        if col.data_type() == field.data_type() {
            arrays.push(Arc::clone(col));
        } else if matches!(field.data_type(), DataType::Utf8View)
            && matches!(col.data_type(), DataType::Utf8)
        {
            arrays.push(cast(col, &DataType::Utf8View)?);
        } else {
            arrays.push(cast(col, field.data_type())?);
        }
    }
    Ok(RecordBatch::try_new(Arc::clone(target_schema), arrays)?)
}
