use crate::columnar::ColumnarStore;
use crate::olap::provider::RustSqlTableProvider;
use crate::olap::sqlite_udfs::build_sqlite_udfs;
use datafusion::arrow::array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, BooleanArray, Decimal128Array, Float32Array,
    Float64Array, Int8Array, Int16Array, Int32Array, Int64Array, LargeBinaryArray,
    LargeStringArray, RecordBatch, StringArray, StringViewArray, UInt8Array, UInt16Array,
    UInt32Array, UInt64Array,
};
use datafusion::arrow::datatypes::{DataType, SchemaRef};
use datafusion::catalog::{
    CatalogProvider, CatalogProviderList, MemoryCatalogProvider, MemoryCatalogProviderList,
    MemorySchemaProvider, TableProvider,
};
use datafusion::common::tree_node::Transformed;
use datafusion::common::{ParamValues, ScalarValue};
use datafusion::dataframe::DataFrame;
use datafusion::datasource::provider_as_source;
use datafusion::execution::SessionStateBuilder;
use datafusion::execution::memory_pool::{GreedyMemoryPool, MemoryPool, TrackConsumersPool};
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::logical_expr::{AggregateUDF, LogicalPlan, ScalarUDF, TableSource};
use datafusion::prelude::{SessionConfig, SessionContext};
use parking_lot::Mutex;
use rustsql_common::{
    ColumnMeta, EngineKind, OlapConfig, QueryResult, Result, RustSqlError, SqlValue,
};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

const MAX_LOGICAL_PLAN_CACHE_ENTRIES: usize = 256;

/// Schema-only placeholder placed in cached `LogicalPlan` templates so `plan_cache`
/// never retains `RustSqlTableProvider` / `Arc<TableSnapshot>` (which would otherwise
/// pin compacted Parquet segments, hot Arrow columns, and Delta batches in memory).
struct CachedPlanTableSource {
    schema: SchemaRef,
}

impl TableSource for CachedPlanTableSource {
    fn schema(&self) -> SchemaRef {
        Arc::clone(&self.schema)
    }
}

/// Strip every `TableScan` (including nested subqueries in `IN`/`EXISTS`/scalar expressions)
/// down to a schema-only `CachedPlanTableSource`. Returns `Ok(None)` if any scan targets a
/// table outside `providers_by_lower` so we never cache a partially stripped plan.
fn strip_plan_table_sources(
    plan: LogicalPlan,
    providers_by_lower: &HashMap<String, Arc<RustSqlTableProvider>>,
) -> Result<Option<LogicalPlan>> {
    let mut all_known = true;
    let stripped = plan
        .transform_down_with_subqueries(|node| match node {
            LogicalPlan::TableScan(mut scan) => {
                let key = scan.table_name.table().to_ascii_lowercase();
                if providers_by_lower.contains_key(&key) {
                    scan.source = Arc::new(CachedPlanTableSource {
                        schema: scan.source.schema(),
                    });
                    Ok(Transformed::yes(LogicalPlan::TableScan(scan)))
                } else {
                    all_known = false;
                    Ok(Transformed::no(LogicalPlan::TableScan(scan)))
                }
            }
            other => Ok(Transformed::no(other)),
        })
        .map_err(|e| RustSqlError::Olap(format!("LogicalPlan strip error: {e}")))?
        .data;
    if all_known {
        Ok(Some(stripped))
    } else {
        Ok(None)
    }
}

/// Rebind every `TableScan` (including nested subqueries) in a cached template to the
/// current point-in-time `RustSqlTableProvider` snapshots. Returns `Ok(None)` if any
/// table is absent so callers rebuild cleanly instead of executing a placeholder source.
fn rebind_plan_table_sources(
    template: LogicalPlan,
    providers_by_lower: &HashMap<String, Arc<RustSqlTableProvider>>,
) -> Result<Option<LogicalPlan>> {
    let mut missing_provider = false;
    let bound = template
        .transform_down_with_subqueries(|node| match node {
            LogicalPlan::TableScan(mut scan) => {
                let key = scan.table_name.table().to_ascii_lowercase();
                if let Some(prov) = providers_by_lower.get(&key) {
                    let dyn_prov: Arc<dyn TableProvider> =
                        Arc::<RustSqlTableProvider>::clone(prov);
                    scan.source = provider_as_source(dyn_prov);
                    Ok(Transformed::yes(LogicalPlan::TableScan(scan)))
                } else {
                    missing_provider = true;
                    Ok(Transformed::no(LogicalPlan::TableScan(scan)))
                }
            }
            other => Ok(Transformed::no(other)),
        })
        .map_err(|e| RustSqlError::Olap(format!("LogicalPlan rebind error: {e}")))?
        .data;
    if missing_provider {
        Ok(None)
    } else {
        Ok(Some(bound))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PlanCacheKey {
    sql: String,
    /// `(lower_table_name, schema_version, dirty_col_count)` guarantees instant cache
    /// invalidation on any DDL or dynamic dirty-column type promotion.
    table_versions: Vec<(String, u64, usize)>,
}

/// High-throughput multi-core DataFusion OLAP engine bound to a database's `ColumnarStore`.
pub struct OlapEngine {
    cfg: OlapConfig,
    base_ctx: SessionContext,
    custom_scalar_udfs: Vec<ScalarUDF>,
    custom_agg_udfs: Vec<AggregateUDF>,
    target_partitions: usize,
    scan_permits: Arc<tokio::sync::Semaphore>,
    plan_cache: Mutex<HashMap<PlanCacheKey, LogicalPlan>>,
}

impl OlapEngine {
    /// Build a DataFusion `MemoryPool` matching `olap.memory_limit_mb` so a single pool
    /// can be shared process-wide across all databases managed by `DatabaseManager`.
    pub fn build_memory_pool(memory_limit_mb: u64) -> Arc<dyn MemoryPool> {
        let mem_bytes = (memory_limit_mb as usize)
            .saturating_mul(1024 * 1024)
            .max(256 * 1024 * 1024);
        let pool_size = (mem_bytes as f64 * 0.85) as usize;
        Arc::new(TrackConsumersPool::new(
            GreedyMemoryPool::new(pool_size),
            NonZeroUsize::new(5).expect("non-zero top consumers"),
        ))
    }

    pub fn new(cfg: OlapConfig) -> Result<Self> {
        let memory_pool = Self::build_memory_pool(cfg.memory_limit_mb);
        Self::new_with_memory_pool(cfg, memory_pool)
    }

    pub fn new_with_memory_pool(
        cfg: OlapConfig,
        memory_pool: Arc<dyn MemoryPool>,
    ) -> Result<Self> {
        let target_partitions = if cfg.worker_threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            cfg.worker_threads
        };

        std::fs::create_dir_all(&cfg.spill_dir)?;

        let runtime_env = RuntimeEnvBuilder::new()
            .with_memory_pool(memory_pool)
            .with_temp_file_path(&cfg.spill_dir)
            .build_arc()
            .map_err(|e| RustSqlError::Olap(format!("failed to build DataFusion runtime: {e}")))?;

        let mut session_cfg = SessionConfig::new()
            .with_target_partitions(target_partitions)
            .with_batch_size(16384)
            .with_collect_statistics(true)
            .with_repartition_aggregations(true)
            .with_repartition_joins(true)
            .with_repartition_windows(true);
        {
            let opt = &mut session_cfg.options_mut().optimizer;
            // Allow medium dimension tables (up to 512K rows / 16 MiB) to use CollectLeft
            // broadcast HashJoin instead of repartitioning multi-million-row fact tables.
            opt.hash_join_single_partition_threshold = 16 * 1024 * 1024;
            opt.hash_join_single_partition_threshold_rows = 512 * 1024;
            opt.enable_dynamic_filter_pushdown = true;
            opt.enable_topk_dynamic_filter_pushdown = true;
            opt.enable_join_dynamic_filter_pushdown = true;
        }
        let base_ctx = SessionContext::new_with_config_rt(session_cfg, runtime_env);
        let (custom_scalar_udfs, custom_agg_udfs) = build_sqlite_udfs();
        for u in &custom_scalar_udfs {
            base_ctx.register_udf(u.clone());
        }
        for a in &custom_agg_udfs {
            base_ctx.register_udaf(a.clone());
        }

        let scan_permits = Arc::new(tokio::sync::Semaphore::new(
            target_partitions.saturating_mul(2).clamp(4, 32),
        ));

        Ok(Self {
            cfg,
            base_ctx,
            custom_scalar_udfs,
            custom_agg_udfs,
            target_partitions,
            scan_permits,
            plan_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Build or retrieve a schema-version-pinned `LogicalPlan` template, swapping every
    /// `TableScan` source to the current point-in-time `RustSqlTableProvider` snapshot.
    /// Eliminates repeated SQL parsing & `SqlToRel` binding while preserving 100% live snapshots,
    /// fresh exact `Statistics`, and ZoneMap pruning on every execution.
    async fn build_bound_dataframe(
        &self,
        ctx: &SessionContext,
        sql: &str,
        cache_key: Option<PlanCacheKey>,
        providers_by_lower: &HashMap<String, Arc<RustSqlTableProvider>>,
        df_params: &[ScalarValue],
    ) -> Result<DataFrame> {
        let state = ctx.state();
        let cached_plan = cache_key
            .as_ref()
            .and_then(|k| self.plan_cache.lock().get(k).cloned());

        let rebound_plan = match cached_plan {
            Some(template) => rebind_plan_table_sources(template, providers_by_lower)?,
            None => None,
        };

        let base_plan = if let Some(bound) = rebound_plan {
            bound
        } else {
            let plan = state
                .create_logical_plan(sql)
                .await
                .map_err(|e| RustSqlError::Olap(format!("DataFusion plan error: {e}")))?;
            if let Some(key) = cache_key
                && let Some(stripped) = strip_plan_table_sources(plan.clone(), providers_by_lower)?
            {
                let mut guard = self.plan_cache.lock();
                if guard.len() >= MAX_LOGICAL_PLAN_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.insert(key, stripped);
            }
            plan
        };

        let mut df = DataFrame::new(state, base_plan);
        if !df_params.is_empty() {
            let param_values =
                ParamValues::List(df_params.iter().cloned().map(Into::into).collect());
            df = df
                .with_param_values(param_values)
                .map_err(|e| RustSqlError::Olap(format!("DataFusion param bind error: {e}")))?;
        }
        Ok(df)
    }

    /// Spawn a lightweight per-query `SessionContext` sharing the pre-built optimizer,
    /// built-in functions, and SQLite UDF registries while isolating table registrations.
    fn new_query_ctx(&self) -> SessionContext {
        let catalogs = Arc::new(MemoryCatalogProviderList::new());
        let default_cat = Arc::new(MemoryCatalogProvider::new());
        let _ = default_cat.register_schema("public", Arc::new(MemorySchemaProvider::new()));
        catalogs.register_catalog("datafusion".to_string(), default_cat);
        let state = SessionStateBuilder::new_from_existing(self.base_ctx.state())
            .with_catalog_list(catalogs)
            .build();
        let ctx = SessionContext::new_with_state(state);
        // Re-assert custom SQLite/Doris UDFs after `new_from_existing`: DataFusion extracts
        // `scalar_functions` from a HashMap in random order and replays built-in aliases
        // (`to_char` -> `date_format`, `substr_index` -> `substring_index`, `strpos` -> `instr`,
        // `nvl` -> `ifnull`), which would otherwise nondeterministically shadow our UDFs.
        for u in &self.custom_scalar_udfs {
            ctx.register_udf(u.clone());
        }
        for a in &self.custom_agg_udfs {
            ctx.register_udaf(a.clone());
        }
        ctx
    }

    pub fn min_rows_for_olap(&self) -> u64 {
        self.cfg.min_rows_for_olap
    }

    pub fn target_partitions(&self) -> usize {
        self.target_partitions
    }

    pub fn scan_permits(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.scan_permits)
    }

    /// Execute a DataFusion SQL query against caller-supplied `TableProvider`s (used by
    /// `DorisFederatedDatabase` for 100% L2 Parquet and Hybrid `UnionExec` execution while
    /// sharing this engine's `MemoryPool`, SQLite UDFs, and `scan_permits`).
    pub async fn execute_sql_with_providers(
        &self,
        sql: &str,
        providers: HashMap<String, Arc<dyn TableProvider>>,
        orig_case_map: &HashMap<String, String>,
        expected_col_names: &[Option<String>],
        df_params: &[ScalarValue],
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let ctx = self.new_query_ctx();
        for (tbl_lower, provider) in providers {
            ctx.register_table(tbl_lower, provider)
                .map_err(|e| RustSqlError::Olap(format!("register federated table error: {e}")))?;
        }
        let state = ctx.state();
        let plan = state
            .create_logical_plan(sql)
            .await
            .map_err(|e| RustSqlError::Olap(format!("DataFusion plan error: {e}")))?;
        let mut df = DataFrame::new(state, plan);
        if !df_params.is_empty() {
            let param_values =
                ParamValues::List(df_params.iter().cloned().map(Into::into).collect());
            df = df
                .with_param_values(param_values)
                .map_err(|e| RustSqlError::Olap(format!("DataFusion param bind error: {e}")))?;
        }
        let schema = df.schema().as_arrow().clone();
        let batches = df
            .collect()
            .await
            .map_err(|e| RustSqlError::Olap(format!("DataFusion exec error: {e}")))?;

        let columns: Vec<ColumnMeta> = schema
            .fields()
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                let decl: std::borrow::Cow<'static, str> = match f.data_type() {
                    DataType::Int8
                    | DataType::Int16
                    | DataType::Int32
                    | DataType::Int64
                    | DataType::UInt8
                    | DataType::UInt16
                    | DataType::UInt32
                    | DataType::UInt64
                    | DataType::Boolean => std::borrow::Cow::Borrowed("INTEGER"),
                    DataType::Float32 | DataType::Float64 => std::borrow::Cow::Borrowed("REAL"),
                    DataType::Decimal128(p, s) => {
                        std::borrow::Cow::Owned(format!("DECIMAL({p},{})", (*s).max(0)))
                    }
                    DataType::Binary | DataType::LargeBinary | DataType::BinaryView => {
                        std::borrow::Cow::Borrowed("BLOB")
                    }
                    _ => std::borrow::Cow::Borrowed("TEXT"),
                };
                let restored_name = expected_col_names
                    .get(idx)
                    .and_then(|opt| opt.clone())
                    .or_else(|| {
                        if expected_col_names.is_empty() {
                            orig_case_map.get(&f.name().to_ascii_lowercase()).cloned()
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| f.name().clone());
                ColumnMeta::new(restored_name, decl)
            })
            .collect();

        let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
        let mut rows = Vec::with_capacity(total_rows);
        for batch in &batches {
            append_batch_rows(batch, &mut rows)?;
        }

        Ok(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Olap,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    #[cfg(test)]
    pub(crate) fn plan_cache_len(&self) -> usize {
        self.plan_cache.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn memory_pool(&self) -> Arc<dyn MemoryPool> {
        Arc::clone(&self.base_ctx.runtime_env().memory_pool)
    }

    /// Execute an analytical SQL query against point-in-time columnar snapshots.
    pub async fn execute_sql(
        &self,
        store: &ColumnarStore,
        sql: &str,
        referenced_tables: &[String],
    ) -> Result<QueryResult> {
        self.execute_sql_with_col_names(store, sql, referenced_tables, &[], &[])
            .await
    }

    /// Execute an analytical SQL query while restoring original column casing from SQLite schemas.
    pub async fn execute_sql_with_col_names(
        &self,
        store: &ColumnarStore,
        sql: &str,
        referenced_tables: &[String],
        expected_col_names: &[Option<String>],
        df_params: &[ScalarValue],
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let ctx = self.new_query_ctx();

        // Acquire all table snapshots atomically under the store snapshot barrier to prevent
        // cross-table torn reads during concurrent multi-table commits.
        let mut orig_case_map: HashMap<String, String> = HashMap::new();
        let mut providers_by_lower: HashMap<String, Arc<RustSqlTableProvider>> = HashMap::new();
        let mut table_versions: Vec<(String, u64, usize)> = Vec::new();
        {
            let _snap_guard = store.snapshot_read_guard();
            if referenced_tables.is_empty() {
                for (name, snap) in store.all_snapshots() {
                    if snap.columnar_ready {
                        for f in snap.user_schema.fields() {
                            orig_case_map
                                .entry(f.name().to_ascii_lowercase())
                                .or_insert_with(|| f.name().clone());
                        }
                        let lower = name.to_ascii_lowercase();
                        let provider = Arc::new(RustSqlTableProvider::new(
                            snap,
                            self.target_partitions,
                            Arc::clone(&self.scan_permits),
                        ));
                        providers_by_lower.insert(lower, Arc::clone(&provider));
                        let _ = ctx.register_table(name, provider);
                    }
                }
            } else {
                for tbl_name in referenced_tables {
                    let tbl = store.get_table(tbl_name).ok_or_else(|| {
                        RustSqlError::Olap(format!(
                            "table '{tbl_name}' not available in columnar store"
                        ))
                    })?;
                    let snap = tbl.snapshot();
                    if !snap.columnar_ready {
                        return Err(RustSqlError::Olap(format!(
                            "table '{tbl_name}' columnar index is rebuilding"
                        )));
                    }
                    for f in snap.user_schema.fields() {
                        orig_case_map
                            .entry(f.name().to_ascii_lowercase())
                            .or_insert_with(|| f.name().clone());
                    }
                    let lower = tbl_name.to_ascii_lowercase();
                    table_versions.push((
                        lower.clone(),
                        snap.schema_version as u64,
                        snap.dirty_columns.len(),
                    ));
                    let provider = Arc::new(RustSqlTableProvider::new(
                        snap,
                        self.target_partitions,
                        Arc::clone(&self.scan_permits),
                    ));
                    providers_by_lower.insert(lower.clone(), Arc::clone(&provider));
                    // Register under lowercase key (DataFusion normalizes SQL identifiers to lowercase)
                    ctx.register_table(lower, provider)
                        .map_err(|e| RustSqlError::Olap(format!("register table error: {e}")))?;
                }
            }
        }

        let cache_key = if !table_versions.is_empty() {
            Some(PlanCacheKey {
                sql: sql.to_string(),
                table_versions,
            })
        } else {
            None
        };
        let df = self
            .build_bound_dataframe(&ctx, sql, cache_key, &providers_by_lower, df_params)
            .await?;

        let schema = df.schema().as_arrow().clone();
        let batches = df
            .collect()
            .await
            .map_err(|e| RustSqlError::Olap(format!("DataFusion exec error: {e}")))?;

        let columns: Vec<ColumnMeta> = schema
            .fields()
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                let decl: std::borrow::Cow<'static, str> = match f.data_type() {
                    DataType::Int8
                    | DataType::Int16
                    | DataType::Int32
                    | DataType::Int64
                    | DataType::UInt8
                    | DataType::UInt16
                    | DataType::UInt32
                    | DataType::UInt64
                    | DataType::Boolean => std::borrow::Cow::Borrowed("INTEGER"),
                    DataType::Float32 | DataType::Float64 => std::borrow::Cow::Borrowed("REAL"),
                    DataType::Decimal128(p, s) => {
                        std::borrow::Cow::Owned(format!("DECIMAL({p},{})", (*s).max(0)))
                    }
                    DataType::Binary | DataType::LargeBinary | DataType::BinaryView => {
                        std::borrow::Cow::Borrowed("BLOB")
                    }
                    _ => std::borrow::Cow::Borrowed("TEXT"),
                };
                let restored_name = expected_col_names
                    .get(idx)
                    .and_then(|opt| opt.clone())
                    .or_else(|| {
                        if expected_col_names.is_empty() {
                            orig_case_map.get(&f.name().to_ascii_lowercase()).cloned()
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| f.name().clone());
                ColumnMeta::new(restored_name, decl)
            })
            .collect();

        let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
        let mut rows = Vec::with_capacity(total_rows);
        for batch in &batches {
            append_batch_rows(batch, &mut rows)?;
        }

        Ok(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Olap,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Execute and return raw Arrow RecordBatches (for zero-copy Arrow IPC streaming over `rustsql://`).
    pub async fn execute_sql_arrow(
        &self,
        store: &ColumnarStore,
        sql: &str,
        referenced_tables: &[String],
        df_params: &[ScalarValue],
    ) -> Result<(datafusion::arrow::datatypes::SchemaRef, Vec<RecordBatch>, u64)> {
        let start = Instant::now();
        let ctx = self.new_query_ctx();

        let mut providers_by_lower: HashMap<String, Arc<RustSqlTableProvider>> = HashMap::new();
        let mut table_versions: Vec<(String, u64, usize)> = Vec::new();
        {
            let _snap_guard = store.snapshot_read_guard();
            for tbl_name in referenced_tables {
                let tbl = store.get_table(tbl_name).ok_or_else(|| {
                    RustSqlError::Olap(format!(
                        "table '{tbl_name}' not available in columnar store"
                    ))
                })?;
                let snap = tbl.snapshot();
                if !snap.columnar_ready {
                    return Err(RustSqlError::Olap(format!(
                        "table '{tbl_name}' columnar index is rebuilding"
                    )));
                }
                let lower = tbl_name.to_ascii_lowercase();
                table_versions.push((
                    lower.clone(),
                    snap.schema_version as u64,
                    snap.dirty_columns.len(),
                ));
                let provider = Arc::new(RustSqlTableProvider::new(
                    snap,
                    self.target_partitions,
                    Arc::clone(&self.scan_permits),
                ));
                providers_by_lower.insert(lower.clone(), Arc::clone(&provider));
                ctx.register_table(lower, provider)
                    .map_err(|e| RustSqlError::Olap(format!("register table error: {e}")))?;
            }
        }

        let cache_key = if !table_versions.is_empty() {
            Some(PlanCacheKey {
                sql: sql.to_string(),
                table_versions,
            })
        } else {
            None
        };
        let df = self
            .build_bound_dataframe(&ctx, sql, cache_key, &providers_by_lower, df_params)
            .await?;
        let schema = Arc::new(df.schema().as_arrow().clone());
        let batches = df
            .collect()
            .await
            .map_err(|e| RustSqlError::Olap(format!("DataFusion exec error: {e}")))?;
        Ok((schema, batches, start.elapsed().as_micros() as u64))
    }
}

fn append_batch_rows(batch: &RecordBatch, out: &mut Vec<Vec<SqlValue>>) -> Result<()> {
    let num_rows = batch.num_rows();
    let num_cols = batch.num_columns();
    for r in 0..num_rows {
        let mut row = Vec::with_capacity(num_cols);
        for c in 0..num_cols {
            row.push(arrow_value_to_sql(batch.column(c), r));
        }
        out.push(row);
    }
    Ok(())
}

pub fn arrow_value_to_sql(col: &ArrayRef, row: usize) -> SqlValue {
    // Arrow `NullArray` has no validity bitmap so `col.is_null(row)` is false; check `DataType::Null` first.
    if matches!(col.data_type(), DataType::Null) || col.is_null(row) {
        return SqlValue::Null;
    }
    match col.data_type() {
        // SQLite represents booleans as integers 0 / 1
        DataType::Boolean => {
            let v = col.as_any().downcast_ref::<BooleanArray>().unwrap().value(row);
            SqlValue::Integer(if v { 1 } else { 0 })
        }
        DataType::Int8 => {
            SqlValue::Integer(col.as_any().downcast_ref::<Int8Array>().unwrap().value(row) as i64)
        }
        DataType::Int16 => {
            SqlValue::Integer(col.as_any().downcast_ref::<Int16Array>().unwrap().value(row) as i64)
        }
        DataType::Int32 => {
            SqlValue::Integer(col.as_any().downcast_ref::<Int32Array>().unwrap().value(row) as i64)
        }
        DataType::Int64 => {
            SqlValue::Integer(col.as_any().downcast_ref::<Int64Array>().unwrap().value(row))
        }
        DataType::UInt8 => {
            SqlValue::Integer(col.as_any().downcast_ref::<UInt8Array>().unwrap().value(row) as i64)
        }
        DataType::UInt16 => {
            SqlValue::Integer(col.as_any().downcast_ref::<UInt16Array>().unwrap().value(row) as i64)
        }
        DataType::UInt32 => {
            SqlValue::Integer(col.as_any().downcast_ref::<UInt32Array>().unwrap().value(row) as i64)
        }
        DataType::UInt64 => {
            let v = col.as_any().downcast_ref::<UInt64Array>().unwrap().value(row);
            SqlValue::Integer(v as i64)
        }
        DataType::Float32 => {
            let v = col.as_any().downcast_ref::<Float32Array>().unwrap().value(row) as f64;
            if v.is_finite() {
                SqlValue::Real(v)
            } else {
                // SQLite represents IEEE NaN / ±Inf results (e.g. 5.0/0.0) as NULL
                SqlValue::Null
            }
        }
        DataType::Float64 => {
            let v = col.as_any().downcast_ref::<Float64Array>().unwrap().value(row);
            if v.is_finite() {
                SqlValue::Real(v)
            } else {
                SqlValue::Null
            }
        }
        DataType::Decimal128(_, scale) => {
            let raw = col
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .unwrap()
                .value(row);
            SqlValue::Text(format_decimal128(raw, *scale))
        }
        DataType::Utf8 => SqlValue::Text(
            col.as_any()
                .downcast_ref::<StringArray>()
                .unwrap()
                .value(row)
                .to_string(),
        ),
        DataType::LargeUtf8 => SqlValue::Text(
            col.as_any()
                .downcast_ref::<LargeStringArray>()
                .unwrap()
                .value(row)
                .to_string(),
        ),
        DataType::Utf8View => SqlValue::Text(
            col.as_any()
                .downcast_ref::<StringViewArray>()
                .unwrap()
                .value(row)
                .to_string(),
        ),
        DataType::Binary => SqlValue::Blob(
            col.as_any()
                .downcast_ref::<BinaryArray>()
                .unwrap()
                .value(row)
                .to_vec(),
        ),
        DataType::LargeBinary => SqlValue::Blob(
            col.as_any()
                .downcast_ref::<LargeBinaryArray>()
                .unwrap()
                .value(row)
                .to_vec(),
        ),
        DataType::BinaryView => SqlValue::Blob(
            col.as_any()
                .downcast_ref::<BinaryViewArray>()
                .unwrap()
                .value(row)
                .to_vec(),
        ),
        _ => datafusion::common::ScalarValue::try_from_array(col, row)
            .map(|sv| {
                if sv.is_null() {
                    SqlValue::Null
                } else {
                    SqlValue::Text(sv.to_string())
                }
            })
            .unwrap_or(SqlValue::Null),
    }
}

/// Format an Arrow `Decimal128` value into an exact fixed-scale ASCII decimal string
/// without any IEEE-754 `f64` rounding or precision loss (supports up to 38 digits).
pub fn format_decimal128(raw: i128, scale: i8) -> String {
    let neg = raw < 0;
    let abs = raw.unsigned_abs();
    let digits = abs.to_string();
    let sign = if neg { "-" } else { "" };
    if scale == 0 {
        return format!("{sign}{digits}");
    }
    if scale < 0 {
        let zeros = "0".repeat(scale.unsigned_abs() as usize);
        return if abs == 0 {
            "0".to_string()
        } else {
            format!("{sign}{digits}{zeros}")
        };
    }
    let s = scale as usize;
    if digits.len() <= s {
        let pad = "0".repeat(s - digits.len());
        format!("{sign}0.{pad}{digits}")
    } else {
        let split = digits.len() - s;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DatabaseManager;
    use rustsql_common::{Config, EngineHint, QueryParams};

    fn extract_single_i64(res: QueryResult) -> i64 {
        match res {
            QueryResult::Rows { rows, engine, .. } => {
                assert_eq!(engine, EngineKind::Olap, "expected OLAP engine execution");
                assert_eq!(rows.len(), 1);
                match &rows[0][0] {
                    SqlValue::Integer(v) => *v,
                    other => panic!("expected integer, got {other:?}"),
                }
            }
            other => panic!("expected Rows, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn plan_cache_does_not_pin_snapshots_and_rebinds_subqueries() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.olap.min_rows_for_olap = 1;
        cfg.columnar.flush_max_rows = 64;

        let mgr = DatabaseManager::open(cfg).unwrap();
        mgr.execute(
            "default",
            1,
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, cust_id INTEGER, amount INTEGER)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "CREATE TABLE vip_customers (id INTEGER PRIMARY KEY, tier TEXT)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO vip_customers VALUES (1, 'gold'), (2, 'silver')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO orders VALUES (10, 1, 100), (11, 2, 200), (12, 3, 300)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE vip_customers",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let db = mgr.get_db("default").unwrap();
        let weak_orders = Arc::downgrade(&db.columnar.get_table("orders").unwrap().snapshot());
        let weak_vips = Arc::downgrade(&db.columnar.get_table("vip_customers").unwrap().snapshot());

        let sql_agg = "SELECT SUM(amount) FROM orders";
        let sql_in_sub =
            "SELECT SUM(amount) FROM orders WHERE cust_id IN (SELECT id FROM vip_customers WHERE tier = 'gold')";
        let sql_exists_scalar =
            "SELECT COUNT(*) FROM orders o WHERE EXISTS (SELECT 1 FROM vip_customers v WHERE v.id = o.cust_id AND v.tier = 'gold') AND o.amount >= (SELECT MIN(id) FROM vip_customers)";

        assert_eq!(
            extract_single_i64(
                mgr.execute("default", 2, sql_agg, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap()
            ),
            600
        );
        assert_eq!(
            extract_single_i64(
                mgr.execute("default", 2, sql_in_sub, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap()
            ),
            100
        );
        assert_eq!(
            extract_single_i64(
                mgr.execute(
                    "default",
                    2,
                    sql_exists_scalar,
                    QueryParams::None,
                    EngineHint::Olap
                )
                .await
                .unwrap()
            ),
            1
        );
        assert_eq!(db.olap.plan_cache_len(), 3);

        // Also test Arrow IPC execution path hitting the same stripped plan_cache.
        let (_, arrow_batches, _) = db
            .olap
            .execute_sql_arrow(&db.columnar, sql_agg, &["orders".to_string()], &[])
            .await
            .unwrap();
        assert!(!arrow_batches.is_empty());

        // Mutate BOTH tables & optimize so the live ColumnarTables swap to brand-new snapshots.
        mgr.execute(
            "default",
            1,
            "INSERT INTO vip_customers VALUES (3, 'gold')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO orders VALUES (13, 3, 450)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE vip_customers",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        // Proof 1: cached LogicalPlan templates MUST NOT pin the old TableSnapshots.
        assert!(
            db.olap.plan_cache_len() >= 3,
            "plan cache should still retain stripped templates"
        );
        assert!(
            weak_orders.upgrade().is_none(),
            "old `orders` TableSnapshot must be freed even while plan_cache holds templates"
        );
        assert!(
            weak_vips.upgrade().is_none(),
            "old `vip_customers` TableSnapshot must be freed even while plan_cache holds templates"
        );

        // Proof 2: cache hits MUST rebind both outer and subquery TableScans to fresh snapshots.
        let cache_len_before = db.olap.plan_cache_len();
        assert_eq!(
            extract_single_i64(
                mgr.execute("default", 3, sql_agg, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap()
            ),
            1050
        );
        assert_eq!(
            extract_single_i64(
                mgr.execute("default", 3, sql_in_sub, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap()
            ),
            850
        );
        assert_eq!(
            extract_single_i64(
                mgr.execute(
                    "default",
                    3,
                    sql_exists_scalar,
                    QueryParams::None,
                    EngineHint::Olap
                )
                .await
                .unwrap()
            ),
            3
        );
        assert_eq!(
            db.olap.plan_cache_len(),
            cache_len_before,
            "re-running unchanged SQL must reuse cached templates"
        );

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn strip_and_rebind_return_none_when_provider_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.olap.min_rows_for_olap = 1;

        let mgr = DatabaseManager::open(cfg).unwrap();
        mgr.execute(
            "default",
            1,
            "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val INTEGER)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO t1 VALUES (1, 10)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let db = mgr.get_db("default").unwrap();
        let ctx = db.olap.new_query_ctx();
        let snap = db.columnar.get_table("t1").unwrap().snapshot();
        let prov = Arc::new(RustSqlTableProvider::new(
            snap,
            1,
            Arc::clone(&db.olap.scan_permits),
        ));
        let dyn_prov: Arc<dyn TableProvider> = Arc::<RustSqlTableProvider>::clone(&prov);
        ctx.register_table("t1", dyn_prov).unwrap();

        let plan = ctx
            .state()
            .create_logical_plan("SELECT id, val FROM t1")
            .await
            .unwrap();

        // Missing provider during strip -> returns None (refuses partial strip/cache).
        let empty_map: HashMap<String, Arc<RustSqlTableProvider>> = HashMap::new();
        assert!(
            strip_plan_table_sources(plan.clone(), &empty_map)
                .unwrap()
                .is_none()
        );

        // Known provider -> strips cleanly and preserves schema on CachedPlanTableSource.
        let mut known_map = HashMap::new();
        known_map.insert("t1".to_string(), prov);
        let stripped = strip_plan_table_sources(plan, &known_map)
            .unwrap()
            .expect("strip should succeed when all tables are known");
        if let LogicalPlan::Projection(p) = &stripped
            && let LogicalPlan::TableScan(scan) = p.input.as_ref()
        {
            assert!(scan.source.is::<CachedPlanTableSource>());
            let schema = scan.source.schema();
            assert_eq!(schema.fields().len(), 2);
            assert_eq!(schema.field(0).name(), "id");
            assert_eq!(schema.field(1).name(), "val");
        } else {
            panic!("expected Projection(TableScan) plan, got {stripped:?}");
        }

        // Missing provider during rebind -> returns None so caller rebuilds cleanly.
        assert!(
            rebind_plan_table_sources(stripped.clone(), &empty_map)
                .unwrap()
                .is_none()
        );
        // Known provider during rebind -> rebinds cleanly.
        assert!(
            rebind_plan_table_sources(stripped, &known_map)
                .unwrap()
                .is_some()
        );

        // Exercise OlapEngine::new() default constructor, execute_sql() wrapper, and
        // MAX_LOGICAL_PLAN_CACHE_ENTRIES bound clearing.
        let standalone_cfg = OlapConfig {
            spill_dir: dir.path().join(".standalone_spill"),
            min_rows_for_olap: 1,
            ..OlapConfig::default()
        };
        let standalone_olap = OlapEngine::new(standalone_cfg).unwrap();
        let res = standalone_olap
            .execute_sql(&db.columnar, "SELECT SUM(val) FROM t1", &["t1".to_string()])
            .await
            .unwrap();
        assert_eq!(extract_single_i64(res), 10);
        assert_eq!(standalone_olap.plan_cache_len(), 1);

        // Fill plan_cache up to MAX_LOGICAL_PLAN_CACHE_ENTRIES and verify overflow clears cleanly.
        for i in 0..MAX_LOGICAL_PLAN_CACHE_ENTRIES {
            let sql = format!("SELECT SUM(val) + {i} FROM t1");
            let _ = standalone_olap
                .execute_sql(&db.columnar, &sql, &["t1".to_string()])
                .await
                .unwrap();
        }
        assert!(
            standalone_olap.plan_cache_len() <= MAX_LOGICAL_PLAN_CACHE_ENTRIES,
            "plan_cache must stay bounded at MAX_LOGICAL_PLAN_CACHE_ENTRIES"
        );

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn new_query_ctx_custom_udfs_deterministically_override_builtin_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let olap = OlapEngine::new(OlapConfig {
            spill_dir: dir.path().join("spill"),
            min_rows_for_olap: 1,
            ..OlapConfig::default()
        })
        .unwrap();

        // Repeatedly rebuild per-query contexts to guarantee DataFusion built-in aliases
        // (`to_char` -> `date_format`, `substr_index` -> `substring_index`,
        // `strpos` -> `instr`, `nvl` -> `ifnull`) never shadow our custom UDFs.
        for _ in 0..12 {
            let res = olap
                .execute_sql_with_providers(
                    "SELECT date_format('2026-12-26 09:05:03', '%Y-%m-%d %H:%i:%s'), \
                            substring_index('a/b/c', '/', -1), \
                            instr('方案服务中心', '中心'), \
                            ifnull(NULL, 'fallback')",
                    HashMap::new(),
                    &HashMap::new(),
                    &[],
                    &[],
                )
                .await
                .unwrap();
            let QueryResult::Rows { rows, .. } = res else {
                panic!("expected Rows");
            };
            assert_eq!(rows[0][0], SqlValue::Text("2026-12-26 09:05:03".into()));
            assert_eq!(rows[0][1], SqlValue::Text("c".into()));
            assert_eq!(rows[0][2], SqlValue::Integer(5));
            assert_eq!(rows[0][3], SqlValue::Text("fallback".into()));
        }
    }

    #[test]
    fn format_decimal128_handles_scales_signs_and_extremes() {
        assert_eq!(format_decimal128(1250, 2), "12.50");
        assert_eq!(format_decimal128(-1250, 2), "-12.50");
        assert_eq!(format_decimal128(0, 2), "0.00");
        assert_eq!(format_decimal128(5, 4), "0.0005");
        assert_eq!(format_decimal128(-5, 4), "-0.0005");
        assert_eq!(format_decimal128(42, 0), "42");
        assert_eq!(format_decimal128(-42, 0), "-42");
        assert_eq!(format_decimal128(12, -2), "1200");
        assert_eq!(format_decimal128(-12, -2), "-1200");
        assert_eq!(format_decimal128(0, -3), "0");
        // Verify i128::MIN (-170141183460469231731687303715884105728) does not overflow on unsigned_abs
        let min_s = format_decimal128(i128::MIN, 2);
        assert_eq!(min_s, "-1701411834604692317316873037158841057.28");

        // Exercise arrow_value_to_sql across every supported Arrow primitive, string, binary & decimal array
        let cols: Vec<(ArrayRef, SqlValue)> = vec![
            (Arc::new(Int8Array::from(vec![Some(-8i8)])), SqlValue::Integer(-8)),
            (Arc::new(Int16Array::from(vec![Some(-16i16)])), SqlValue::Integer(-16)),
            (Arc::new(Int32Array::from(vec![Some(32i32)])), SqlValue::Integer(32)),
            (Arc::new(UInt8Array::from(vec![Some(8u8)])), SqlValue::Integer(8)),
            (Arc::new(UInt16Array::from(vec![Some(16u16)])), SqlValue::Integer(16)),
            (Arc::new(UInt32Array::from(vec![Some(32u32)])), SqlValue::Integer(32)),
            (Arc::new(UInt64Array::from(vec![Some(64u64)])), SqlValue::Integer(64)),
            (Arc::new(Float32Array::from(vec![Some(1.5f32)])), SqlValue::Real(1.5)),
            (Arc::new(Float32Array::from(vec![Some(f32::NAN)])), SqlValue::Null),
            (Arc::new(BooleanArray::from(vec![Some(true)])), SqlValue::Integer(1)),
            (Arc::new(LargeStringArray::from(vec![Some("lg")])), SqlValue::Text("lg".into())),
            (Arc::new(StringViewArray::from(vec![Some("vw")])), SqlValue::Text("vw".into())),
            (Arc::new(BinaryArray::from(vec![Some(b"ab".as_slice())])), SqlValue::Blob(b"ab".to_vec())),
            (Arc::new(LargeBinaryArray::from(vec![Some(b"cd".as_slice())])), SqlValue::Blob(b"cd".to_vec())),
            (Arc::new(BinaryViewArray::from(vec![Some(b"ef".as_slice())])), SqlValue::Blob(b"ef".to_vec())),
            (
                Arc::new(
                    Decimal128Array::from(vec![Some(-456i128)])
                        .with_precision_and_scale(10, 2)
                        .unwrap(),
                ),
                SqlValue::Text("-4.56".into()),
            ),
        ];
        for (arr, expected) in cols {
            assert_eq!(arrow_value_to_sql(&arr, 0), expected, "dt={:?}", arr.data_type());
        }
    }
}
