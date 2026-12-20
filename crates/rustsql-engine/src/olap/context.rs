use crate::columnar::ColumnarStore;
use crate::olap::provider::RustSqlTableProvider;
use crate::olap::sqlite_udfs::build_sqlite_udfs;
use datafusion::arrow::array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, BooleanArray, Decimal128Array, Float32Array,
    Float64Array, Int8Array, Int16Array, Int32Array, Int64Array, LargeBinaryArray,
    LargeStringArray, RecordBatch, StringArray, StringViewArray, UInt8Array, UInt16Array,
    UInt32Array, UInt64Array,
};
use datafusion::arrow::datatypes::DataType;
use datafusion::catalog::{
    CatalogProvider, CatalogProviderList, MemoryCatalogProvider, MemoryCatalogProviderList,
    MemorySchemaProvider, TableProvider,
};
use datafusion::common::tree_node::{Transformed, TreeNode};
use datafusion::common::{ParamValues, ScalarValue};
use datafusion::dataframe::DataFrame;
use datafusion::datasource::provider_as_source;
use datafusion::execution::SessionStateBuilder;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::logical_expr::LogicalPlan;
use datafusion::prelude::{SessionConfig, SessionContext};
use parking_lot::Mutex;
use rustsql_common::{
    ColumnMeta, EngineKind, OlapConfig, QueryResult, Result, RustSqlError, SqlValue,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

const MAX_LOGICAL_PLAN_CACHE_ENTRIES: usize = 256;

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
    target_partitions: usize,
    scan_permits: Arc<tokio::sync::Semaphore>,
    plan_cache: Mutex<HashMap<PlanCacheKey, LogicalPlan>>,
}

impl OlapEngine {
    pub fn new(cfg: OlapConfig) -> Result<Self> {
        let target_partitions = if cfg.worker_threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            cfg.worker_threads
        };

        std::fs::create_dir_all(&cfg.spill_dir)?;
        let mem_bytes = (cfg.memory_limit_mb as usize)
            .saturating_mul(1024 * 1024)
            .max(256 * 1024 * 1024);

        let runtime_env = RuntimeEnvBuilder::new()
            .with_memory_limit(mem_bytes, 0.85)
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
        let (scalar_udfs, agg_udfs) = build_sqlite_udfs();
        for u in scalar_udfs {
            base_ctx.register_udf(u);
        }
        for a in agg_udfs {
            base_ctx.register_udaf(a);
        }

        let scan_permits = Arc::new(tokio::sync::Semaphore::new(
            target_partitions.saturating_mul(2).clamp(4, 32),
        ));

        Ok(Self {
            cfg,
            base_ctx,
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

        let base_plan = if let Some(template) = cached_plan {
            template
                .transform_down(|node| match node {
                    LogicalPlan::TableScan(mut scan) => {
                        let key = scan.table_name.table().to_ascii_lowercase();
                        if let Some(prov) = providers_by_lower.get(&key) {
                            let dyn_prov: Arc<dyn TableProvider> =
                                Arc::<RustSqlTableProvider>::clone(prov);
                            scan.source = provider_as_source(dyn_prov);
                            Ok(Transformed::yes(LogicalPlan::TableScan(scan)))
                        } else {
                            Ok(Transformed::no(LogicalPlan::TableScan(scan)))
                        }
                    }
                    other => Ok(Transformed::no(other)),
                })
                .map_err(|e| RustSqlError::Olap(format!("LogicalPlan rebind error: {e}")))?
                .data
        } else {
            let plan = state
                .create_logical_plan(sql)
                .await
                .map_err(|e| RustSqlError::Olap(format!("DataFusion plan error: {e}")))?;
            if let Some(key) = cache_key {
                let mut guard = self.plan_cache.lock();
                if guard.len() >= MAX_LOGICAL_PLAN_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.insert(key, plan.clone());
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
        SessionContext::new_with_state(state)
    }

    pub fn min_rows_for_olap(&self) -> u64 {
        self.cfg.min_rows_for_olap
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
                let decl = match f.data_type() {
                    DataType::Int8
                    | DataType::Int16
                    | DataType::Int32
                    | DataType::Int64
                    | DataType::UInt8
                    | DataType::UInt16
                    | DataType::UInt32
                    | DataType::UInt64
                    | DataType::Boolean => "INTEGER",
                    DataType::Float32 | DataType::Float64 | DataType::Decimal128(_, _) => "REAL",
                    DataType::Binary | DataType::LargeBinary | DataType::BinaryView => "BLOB",
                    _ => "TEXT",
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
    if col.is_null(row) {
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
            let scale_factor = 10f64.powi(*scale as i32);
            SqlValue::Real(raw as f64 / scale_factor)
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
            .map(|sv| SqlValue::Text(sv.to_string()))
            .unwrap_or(SqlValue::Null),
    }
}
