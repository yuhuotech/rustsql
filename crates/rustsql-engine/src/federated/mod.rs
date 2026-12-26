pub mod catalog;
pub mod ddl;
pub mod doris_client;
pub mod doris_sql;
pub mod hybrid_provider;
pub mod l1_cache;
pub mod l2_cache;

pub use catalog::{
    DorisColumnMeta, DorisPartitionMeta, DorisTableSchema, FederatedCatalogSnapshot,
    FederatedTableEntry, FederatedTableStatus, SchemaDiffKind, compute_schema_diff,
    init_federated_meta_schema, is_federated_db,
};
pub use ddl::{
    FederatedAdminCommand, FederatedCacheMode, FederatedDbOptions, FederatedRefreshPolicy,
    FederatedTableOptions, is_federated_sql, parse_federated_admin_sql,
};
pub use doris_client::{DorisQueryOutput, DorisUpstream, MysqlDorisUpstream, ParquetLoadResult};
pub use l1_cache::{L1CacheStats, L1ResultCache, compute_l1_cache_key};
pub use l2_cache::{
    LATEST_SNAPSHOT_PARTITION_NAME, L2CacheStats, L2PartitionCache, L2PartitionInfo,
    L2PartitionState, compute_latest_snapshot_version, expected_l2_version_for_partition,
};

use crate::columnar::ColumnarStore;
use crate::columnar::segment::SegmentEntry;
use crate::federated::doris_client::{escape_doris_ident, quote_doris_string};
use crate::federated::doris_sql::{
    extract_column_filter_summary, extract_referenced_tables, prune_partitions_for_query,
    translate_rustsql_to_doris,
};
use crate::federated::hybrid_provider::FederatedTableProvider;
use crate::olap::OlapEngine;
use crate::router::{parse_consistency_hint, rewrite_sql_for_federated_olap};
use crate::sqlite_util::open_sqlite_conn;
use arc_swap::ArcSwap;
use datafusion::catalog::TableProvider;
use parking_lot::{Mutex, RwLock};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, ReadConsistency, Result, RustSqlError,
    SqlValue, SqliteConfig, UpstreamConfig,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, watch};
use tracing::{debug, info, warn};

const LOAD_QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
struct LoadJob {
    table_lower: String,
    partition_name: String,
    bypass_cooldown: bool,
}

#[derive(Debug, Clone)]
enum TableExecutionPlan {
    LocalOnly {
        table: Arc<FederatedTableEntry>,
        segments: Vec<Arc<SegmentEntry>>,
    },
    Hybrid {
        table: Arc<FederatedTableEntry>,
        segments: Vec<Arc<SegmentEntry>>,
        missing_partitions: Vec<String>,
        missing_rows: u64,
    },
    RemoteOnly {
        table: Arc<FederatedTableEntry>,
        missing_partitions: Vec<(String, u64)>,
    },
}

/// Snapshot of runtime metrics for `SHOW RUSTSQL FEDERATED STATUS`.
#[derive(Debug, Clone)]
pub struct FederatedRuntimeMetrics {
    pub l1_hits: u64,
    pub l2_local_hits: u64,
    pub hybrid_queries: u64,
    pub upstream_passthroughs: u64,
    pub upstream_errors: u64,
    pub bg_loads_succeeded: u64,
    pub bg_loads_failed: u64,
    pub last_version_poll_ms: i64,
    pub last_schema_sync_ms: i64,
}

/// Database-level Doris Federated Read-Only Cache Gateway (`TYPE DORIS_CACHE`).
///
/// Isolates a dedicated read-only federated database from local SQLite OLTP databases:
/// - Zero-row SQLite schema stubs + `_rustsql_fed_*` metadata live in `<db_dir>/main.db`
///   for native RBAC/RLS/CLS, views, `SHOW TABLES`/`DESCRIBE`/`information_schema`, and
///   sub-MB OpenRaft snapshots.
/// - Zero data rows ever enter SQLite: L1 result cache lives under `<db_dir>/cache/l1` and
///   L2 partition Parquet segments live under `<db_dir>/cache/l2`, queried via DataFusion
///   `OlapEngine` + `FederatedTableProvider` (`ParquetExec` + `DorisRemotePartitionExec`
///   via `UnionExec`).
pub struct DorisFederatedDatabase {
    db_name: String,
    db_path: PathBuf,
    sqlite_cfg: SqliteConfig,
    is_voter: bool,
    options: RwLock<FederatedDbOptions>,
    catalog: ArcSwap<FederatedCatalogSnapshot>,
    upstream: Option<Arc<dyn DorisUpstream>>,
    upstream_sem: RwLock<Arc<Semaphore>>,
    load_sem: RwLock<Arc<Semaphore>>,
    l1: Arc<L1ResultCache>,
    l2: Arc<L2PartitionCache>,
    olap: Arc<OlapEngine>,
    columnar: Arc<ColumnarStore>,
    schema_lock: Mutex<()>,
    l1_hits: AtomicU64,
    l2_local_hits: AtomicU64,
    hybrid_queries: AtomicU64,
    upstream_passthroughs: AtomicU64,
    upstream_errors: AtomicU64,
    bg_loads_succeeded: AtomicU64,
    bg_loads_failed: AtomicU64,
    last_version_poll_ms: AtomicI64,
    last_schema_sync_ms: AtomicI64,
    load_tx: Mutex<Option<mpsc::Sender<LoadJob>>>,
    shutdown_tx: watch::Sender<bool>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl DorisFederatedDatabase {
    /// Open a federated database from server configuration (`[[upstreams]]`).
    /// When `is_voter == true`, skips upstream connections, caches, and background watchers
    /// so Raft witness nodes stay lightweight while replicating metadata faithfully.
    #[allow(clippy::too_many_arguments)]
    pub fn open_from_config(
        db_name: String,
        db_dir: PathBuf,
        db_path: PathBuf,
        sqlite_cfg: SqliteConfig,
        options: FederatedDbOptions,
        upstream_cfg: Option<&UpstreamConfig>,
        olap: Arc<OlapEngine>,
        columnar: Arc<ColumnarStore>,
        is_voter: bool,
    ) -> Result<Arc<Self>> {
        let upstream: Option<Arc<dyn DorisUpstream>> = if is_voter {
            None
        } else {
            let ucfg = upstream_cfg.ok_or_else(|| {
                RustSqlError::Config(format!(
                    "federated database '{db_name}' references unknown upstream '{}' (configure [[upstreams]] in rustsql.toml)",
                    options.upstream
                ))
            })?;
            Some(Arc::new(MysqlDorisUpstream::from_config(ucfg)?))
        };
        Self::open_internal(
            db_name,
            db_dir,
            db_path,
            sqlite_cfg,
            options,
            upstream,
            olap,
            columnar,
            is_voter,
            !is_voter,
        )
    }

    /// Open a federated database with an explicit `DorisUpstream` implementation (primarily
    /// for deterministic unit/integration tests with mock or local TCP MySQL upstreams).
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_upstream(
        db_name: String,
        db_dir: PathBuf,
        db_path: PathBuf,
        sqlite_cfg: SqliteConfig,
        options: FederatedDbOptions,
        upstream: Arc<dyn DorisUpstream>,
        olap: Arc<OlapEngine>,
        columnar: Arc<ColumnarStore>,
        spawn_background: bool,
    ) -> Result<Arc<Self>> {
        Self::open_internal(
            db_name,
            db_dir,
            db_path,
            sqlite_cfg,
            options,
            Some(upstream),
            olap,
            columnar,
            false,
            spawn_background,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_internal(
        db_name: String,
        db_dir: PathBuf,
        db_path: PathBuf,
        sqlite_cfg: SqliteConfig,
        options: FederatedDbOptions,
        upstream: Option<Arc<dyn DorisUpstream>>,
        olap: Arc<OlapEngine>,
        columnar: Arc<ColumnarStore>,
        is_voter: bool,
        spawn_background: bool,
    ) -> Result<Arc<Self>> {
        let conn = open_sqlite_conn(&db_path, &sqlite_cfg, false)?;
        init_federated_meta_schema(&conn)?;
        catalog::save_db_options(&conn, &options)?;
        let snapshot = catalog::load_catalog_snapshot(&conn)?.unwrap_or(FederatedCatalogSnapshot {
            db_options: options.clone(),
            tables: HashMap::new(),
        });
        columnar.refresh_catalog_metadata(&conn);

        let cache_root = db_dir.join("cache");
        let l1 = Arc::new(L1ResultCache::open(
            cache_root.join("l1"),
            if is_voter { 0 } else { options.l1_max_memory_mb },
            if is_voter { 0 } else { options.l1_max_disk_gb },
            options.l1_max_result_mb,
        )?);
        let l2 = Arc::new(L2PartitionCache::open(
            cache_root.join("l2"),
            columnar.budget(),
        )?);
        if !is_voter {
            let _ = l2.reconcile_with_catalog(&snapshot);
        }

        let upstream_sem = Arc::new(Semaphore::new(options.max_upstream_concurrency.max(1)));
        let load_sem = Arc::new(Semaphore::new(options.max_concurrent_loads.max(1)));
        let (shutdown_tx, _) = watch::channel(false);

        let fed = Arc::new(Self {
            db_name,
            db_path,
            sqlite_cfg,
            is_voter,
            options: RwLock::new(options),
            catalog: ArcSwap::from_pointee(snapshot),
            upstream,
            upstream_sem: RwLock::new(upstream_sem),
            load_sem: RwLock::new(load_sem),
            l1,
            l2,
            olap,
            columnar,
            schema_lock: Mutex::new(()),
            l1_hits: AtomicU64::new(0),
            l2_local_hits: AtomicU64::new(0),
            hybrid_queries: AtomicU64::new(0),
            upstream_passthroughs: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            bg_loads_succeeded: AtomicU64::new(0),
            bg_loads_failed: AtomicU64::new(0),
            last_version_poll_ms: AtomicI64::new(0),
            last_schema_sync_ms: AtomicI64::new(0),
            load_tx: Mutex::new(None),
            shutdown_tx,
            bg_tasks: Mutex::new(Vec::new()),
        });

        if spawn_background && !is_voter && tokio::runtime::Handle::try_current().is_ok() {
            fed.start_background_tasks();
        }
        Ok(fed)
    }

    pub fn db_name(&self) -> &str {
        &self.db_name
    }

    pub fn is_voter(&self) -> bool {
        self.is_voter
    }

    pub fn options(&self) -> FederatedDbOptions {
        self.options.read().clone()
    }

    pub fn catalog_snapshot(&self) -> Arc<FederatedCatalogSnapshot> {
        self.catalog.load_full()
    }

    pub fn l1_cache(&self) -> &Arc<L1ResultCache> {
        &self.l1
    }

    pub fn l2_cache(&self) -> &Arc<L2PartitionCache> {
        &self.l2
    }

    pub fn metrics(&self) -> FederatedRuntimeMetrics {
        FederatedRuntimeMetrics {
            l1_hits: self.l1_hits.load(Ordering::Relaxed),
            l2_local_hits: self.l2_local_hits.load(Ordering::Relaxed),
            hybrid_queries: self.hybrid_queries.load(Ordering::Relaxed),
            upstream_passthroughs: self.upstream_passthroughs.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            bg_loads_succeeded: self.bg_loads_succeeded.load(Ordering::Relaxed),
            bg_loads_failed: self.bg_loads_failed.load(Ordering::Relaxed),
            last_version_poll_ms: self.last_version_poll_ms.load(Ordering::Relaxed),
            last_schema_sync_ms: self.last_schema_sync_ms.load(Ordering::Relaxed),
        }
    }

    /// Look up upstream row/byte stats for `information_schema.TABLES` & `SHOW TABLE STATUS`.
    pub fn table_stats_for_mysql(&self, table_name: &str) -> Option<(u64, u64)> {
        let snap = self.catalog.load();
        let entry = snap.get(table_name)?;
        Some((entry.total_rows(), entry.total_bytes()))
    }

    /// Reload `_rustsql_fed_*` metadata from `main.db` (e.g. after OpenRaft snapshot install).
    pub fn reload_catalog_from_disk(&self) -> Result<()> {
        let _guard = self.schema_lock.lock();
        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
        if let Some(snap) = catalog::load_catalog_snapshot(&conn)? {
            self.apply_runtime_options_only(snap.db_options.clone());
            self.columnar.refresh_catalog_metadata(&conn);
            self.catalog.store(Arc::new(snap));
            let _ = self.l2.reconcile_with_catalog(&self.catalog.load());
        }
        Ok(())
    }

    /// Stop background watchers and loaders cleanly before DB drop or server shutdown.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        *self.load_tx.lock() = None;
        let mut tasks = self.bg_tasks.lock();
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }

    fn require_upstream(&self) -> Result<Arc<dyn DorisUpstream>> {
        if self.is_voter {
            return Err(RustSqlError::Cluster(
                "voter node does not connect to upstream Doris; route federated operations to a data node".to_string(),
            ));
        }
        self.upstream.clone().ok_or_else(|| {
            RustSqlError::Config(format!(
                "federated database '{}' has no configured upstream Doris connection",
                self.db_name
            ))
        })
    }

    fn apply_runtime_options_only(&self, new_opts: FederatedDbOptions) {
        let old = self.options.read().clone();
        if old.max_upstream_concurrency != new_opts.max_upstream_concurrency {
            *self.upstream_sem.write() =
                Arc::new(Semaphore::new(new_opts.max_upstream_concurrency.max(1)));
        }
        if old.max_concurrent_loads != new_opts.max_concurrent_loads {
            *self.load_sem.write() =
                Arc::new(Semaphore::new(new_opts.max_concurrent_loads.max(1)));
        }
        if !self.is_voter {
            self.l1.update_limits(
                new_opts.l1_max_memory_mb,
                new_opts.l1_max_disk_gb,
                new_opts.l1_max_result_mb,
            );
        }
        *self.options.write() = new_opts;
    }

    // ────────────────────────────────────────────────────────────────────────
    // Background Workers: VersionWatcher, SchemaWatcher, CacheGC, CacheLoader
    // ────────────────────────────────────────────────────────────────────────

    fn start_background_tasks(self: &Arc<Self>) {
        let (tx, mut rx) = mpsc::channel::<LoadJob>(LOAD_QUEUE_CAPACITY);
        *self.load_tx.lock() = Some(tx);

        let mut tasks = self.bg_tasks.lock();

        // 1. Background L2 CacheLoader dispatcher
        let this_loader = Arc::clone(self);
        let mut shut_loader = self.shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_loader.changed() => break,
                    maybe_job = rx.recv() => {
                        let Some(job) = maybe_job else { break; };
                        let fed = Arc::clone(&this_loader);
                        tokio::spawn(async move {
                            if let Err(e) = fed.execute_l2_load_job(&job.table_lower, &job.partition_name, job.bypass_cooldown).await {
                                warn!("federated L2 background load failed for {}.{}: {e}", job.table_lower, job.partition_name);
                            }
                        });
                    }
                }
            }
        }));

        // 2. VersionWatcher (SHOW PARTITIONS VisibleVersion polling)
        let this_ver = Arc::clone(self);
        let mut shut_ver = self.shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                let secs = this_ver.options().version_poll_secs.max(5);
                tokio::select! {
                    _ = shut_ver.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {
                        if let Err(e) = this_ver.refresh_versions_internal(None).await {
                            warn!("federated VersionWatcher poll failed for '{}': {e}", this_ver.db_name);
                        }
                    }
                }
            }
        }));

        // 3. SchemaWatcher (batched information_schema.columns sync)
        let this_schema = Arc::clone(self);
        let mut shut_schema = self.shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                let secs = this_schema.options().schema_sync_secs.max(30);
                tokio::select! {
                    _ = shut_schema.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {
                        if let Err(e) = this_schema.refresh_schema_internal(None).await {
                            warn!("federated SchemaWatcher sync failed for '{}': {e}", this_schema.db_name);
                        }
                    }
                }
            }
        }));

        // 4. CacheGC (TTL, Stale > 24h, disk watermark 85% -> 70%)
        let this_gc = Arc::clone(self);
        let mut shut_gc = self.shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_gc.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {
                        let opts = this_gc.options();
                        let snap = this_gc.catalog.load_full();
                        if let Err(e) = this_gc.l2.run_gc(&snap, opts.l2_max_disk_gb, 7) {
                            warn!("federated CacheGC failed for '{}': {e}", this_gc.db_name);
                        }
                    }
                }
            }
        }));
    }

    fn enqueue_background_load(&self, table_lower: String, partition_name: String, bypass_cooldown: bool) {
        if let Some(tx) = self.load_tx.lock().as_ref() {
            let _ = tx.try_send(LoadJob {
                table_lower,
                partition_name,
                bypass_cooldown,
            });
        }
    }

    /// Load one partition (or logical `_latest_snapshot`) from upstream Doris into L2 Parquet
    /// with Single-Flight dedup, cooldown debounce, and post-load version verification.
    pub async fn execute_l2_load_job(
        &self,
        table_lower: &str,
        partition_name: &str,
        bypass_cooldown: bool,
    ) -> Result<Option<(u64, u64, bool)>> {
        let upstream = self.require_upstream()?;
        let opts = self.options();
        let tbl = {
            let snap = self.catalog.load();
            snap.get(table_lower).cloned()
        };
        let Some(tbl) = tbl else {
            return Ok(None);
        };
        if tbl.status != FederatedTableStatus::Active {
            return Ok(None);
        }

        let Some(target_version) = expected_l2_version_for_partition(&tbl, partition_name) else {
            return Ok(None);
        };
        let target_epoch = tbl.schema_epoch;

        if self
            .l2
            .is_fresh(table_lower, partition_name, target_epoch, target_version)
        {
            return Ok(None);
        }

        if !self.l2.try_claim_load_slot(
            table_lower,
            partition_name,
            opts.refresh_cooldown_secs,
            bypass_cooldown,
        ) {
            return Ok(None);
        }

        struct LoadSlotGuard<'a> {
            l2: &'a L2PartitionCache,
            table: String,
            part: String,
            mark_cooldown: bool,
        }
        impl Drop for LoadSlotGuard<'_> {
            fn drop(&mut self) {
                self.l2
                    .finish_load_slot(&self.table, &self.part, self.mark_cooldown);
            }
        }
        let mut slot_guard = LoadSlotGuard {
            l2: &self.l2,
            table: table_lower.to_string(),
            part: partition_name.to_string(),
            mark_cooldown: false,
        };

        let sem = Arc::clone(&self.load_sem.read());
        let _permit = sem.acquire_owned().await.map_err(|_| {
            RustSqlError::Internal("federated load semaphore closed".to_string())
        })?;

        let (rel_dir, out_dir) = self.l2.build_version_dir(
            table_lower,
            partition_name,
            target_epoch,
            target_version,
        );
        // Clean any leftover directory from an interrupted previous attempt at the same version.
        if out_dir.exists() {
            let _ = std::fs::remove_dir_all(&out_dir);
        }

        let (part_clause, where_clause) = if partition_name == LATEST_SNAPSHOT_PARTITION_NAME {
            let col = tbl.options.snapshot_column.as_deref().ok_or_else(|| {
                RustSqlError::Config(format!(
                    "table '{}' uses l2_latest_snapshot without snapshot_column",
                    tbl.local_name
                ))
            })?;
            let val = tbl.latest_snapshot_val.as_deref().ok_or_else(|| {
                RustSqlError::Olap(format!(
                    "table '{}' has no resolved latest snapshot value",
                    tbl.local_name
                ))
            })?;
            (
                None,
                Some(format!(
                    "{} = {}",
                    escape_doris_ident(col),
                    quote_doris_string(val)
                )),
            )
        } else if tbl
            .partitions
            .get(partition_name)
            .is_some_and(|p| p.is_unpartitioned_single())
            && tbl.partition_key.is_none()
        {
            (None, None)
        } else {
            (Some(partition_name), None)
        };

        let est_bytes = tbl
            .partitions
            .get(partition_name)
            .map(|p| p.data_size_bytes)
            .unwrap_or(0);
        let prefer_cos = est_bytes >= 50 * 1024 * 1024;

        let load_res = upstream
            .load_to_parquet_segments(
                &tbl.src_db,
                &tbl.src_table,
                &tbl.columns,
                part_clause,
                where_clause.as_deref(),
                &out_dir,
                "zstd",
                prefer_cos,
            )
            .await;

        let loaded = match load_res {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&out_dir);
                self.bg_loads_failed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        // Post-load version & schema-epoch verification: never promote stale data if Doris
        // refreshed this partition while the streaming/COS load was in flight!
        let still_current = {
            let latest_snap = self.catalog.load();
            latest_snap.get(table_lower).is_some_and(|cur_tbl| {
                cur_tbl.schema_epoch == target_epoch
                    && expected_l2_version_for_partition(cur_tbl, partition_name)
                        == Some(target_version)
            })
        };

        if !still_current {
            let _ = std::fs::remove_dir_all(&out_dir);
            debug!(
                "discarded superseded L2 load for {}.{} (e{}_v{})",
                table_lower, partition_name, target_epoch, target_version
            );
            return Ok(None);
        }

        let row_count = loaded.row_count;
        let disk_bytes = loaded.disk_bytes;
        let used_cos = loaded.used_cos_export;

        self.l2.promote_loaded_partition(
            table_lower,
            partition_name,
            target_epoch,
            target_version,
            rel_dir,
            loaded,
        )?;
        slot_guard.mark_cooldown = true;
        self.bg_loads_succeeded.fetch_add(1, Ordering::Relaxed);

        let snap = self.catalog.load_full();
        let _ = self.l2.run_gc(&snap, opts.l2_max_disk_gb, 7);
        Ok(Some((row_count, disk_bytes, used_cos)))
    }

    // ────────────────────────────────────────────────────────────────────────
    // Query Execution Path: Strong Consistency -> L1 -> L2 Local -> Hybrid -> Passthrough
    // ────────────────────────────────────────────────────────────────────────

    /// Execute a governed read-only SQL query against this federated database.
    pub async fn execute_query(&self, sql: &str, params: &QueryParams) -> Result<QueryResult> {
        let start = Instant::now();
        let upstream = self.require_upstream()?;

        let referenced_tables = extract_referenced_tables(sql)?;
        if referenced_tables.is_empty() {
            // Pure constant expression (e.g. `SELECT 1 + 1`, `SELECT current_date`)
            let empty_cols = HashMap::new();
            if let Some(plan) = rewrite_sql_for_federated_olap(sql, params, &empty_cols) {
                return self
                    .olap
                    .execute_sql_with_providers(
                        &plan.rewritten_sql,
                        HashMap::new(),
                        &HashMap::new(),
                        &plan.expected_col_names,
                        &plan.df_params,
                    )
                    .await;
            }
            let translated = translate_rustsql_to_doris(sql, params, &HashMap::new(), None)?;
            let out = self
                .run_upstream_query(
                    &upstream,
                    &translated.doris_sql,
                    Duration::from_secs(self.options().upstream_query_timeout_secs),
                )
                .await?;
            return Ok(QueryResult::Rows {
                columns: out.columns,
                rows: out.rows,
                engine: EngineKind::Olap,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }

        // `/*+ CONSISTENCY(STRONG) */` performs live VisibleVersion check before routing.
        if matches!(
            parse_consistency_hint(sql),
            Some(ReadConsistency::Linearizable)
        ) {
            self.refresh_versions_for_tables(&referenced_tables).await?;
        }

        let opts = self.options();
        let catalog = self.catalog.load_full();
        let mut resolved_tables: Vec<Arc<FederatedTableEntry>> =
            Vec::with_capacity(referenced_tables.len());
        let mut col_case_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut flat_col_case: HashMap<String, String> = HashMap::new();

        for tbl_name in &referenced_tables {
            let lower = tbl_name.to_ascii_lowercase();
            let entry = catalog.get(&lower).ok_or_else(|| RustSqlError::Sqlite {
                code: 1,
                message: format!(
                    "no such table: {tbl_name} (register it via ALTER DATABASE {} ADD TABLE ...)",
                    self.db_name
                ),
            })?;
            match entry.status {
                FederatedTableStatus::Active => {}
                FederatedTableStatus::UpstreamMissing => {
                    return Err(RustSqlError::Olap(format!(
                        "federated table '{}' is UPSTREAM_MISSING (upstream {}.{} no longer exists; local schema & policies retained)",
                        entry.local_name, entry.src_db, entry.src_table
                    )));
                }
                FederatedTableStatus::Unreachable => {
                    return Err(RustSqlError::Olap(format!(
                        "federated table '{}' is UNREACHABLE (upstream {}.{} temporarily unavailable)",
                        entry.local_name, entry.src_db, entry.src_table
                    )));
                }
            }
            let col_names: Vec<String> = entry.columns.iter().map(|c| c.name.clone()).collect();
            for c in &col_names {
                flat_col_case
                    .entry(c.to_ascii_lowercase())
                    .or_insert_with(|| c.clone());
            }
            col_case_map.insert(lower, col_names);
            resolved_tables.push(Arc::clone(entry));
        }

        // Prune partitions per table and build exact version-bound L1 cache key + L2 hit analysis.
        let mut l1_version_tuples: Vec<(String, u64, Vec<(String, i64)>)> =
            Vec::with_capacity(resolved_tables.len());
        let mut plans: Vec<TableExecutionPlan> = Vec::with_capacity(resolved_tables.len());
        let mut total_fresh_parts = 0usize;
        let mut total_missing_parts = 0usize;
        let mut total_missing_rows = 0u64;
        let mut any_remote_only = false;

        for tbl in &resolved_tables {
            let lower = tbl.local_name.to_ascii_lowercase();
            let pruned_part_names = prune_partitions_for_query(sql, params, tbl);
            let pruned_parts: Vec<&DorisPartitionMeta> = pruned_part_names
                .iter()
                .filter_map(|name| tbl.partitions.get(name))
                .collect();

            // Exact partition versions bound into L1 key (including latest_snapshot_val hash if applicable)
            let mut part_versions: Vec<(String, i64)> = pruned_parts
                .iter()
                .map(|p| (p.partition_name.clone(), p.visible_version))
                .collect();
            if tbl.options.cache_mode == FederatedCacheMode::L2LatestSnapshot
                && let Some(ref snap_val) = tbl.latest_snapshot_val
            {
                part_versions.push((
                    LATEST_SNAPSHOT_PARTITION_NAME.to_string(),
                    compute_latest_snapshot_version(tbl, snap_val),
                ));
            }
            l1_version_tuples.push((lower.clone(), tbl.schema_epoch, part_versions));

            match tbl.options.cache_mode {
                FederatedCacheMode::L1Only => {
                    any_remote_only = true;
                    plans.push(TableExecutionPlan::RemoteOnly {
                        table: Arc::clone(tbl),
                        missing_partitions: Vec::new(),
                    });
                }
                FederatedCacheMode::L2LatestSnapshot => {
                    let targets_latest = match (
                        tbl.options.snapshot_column.as_deref(),
                        tbl.latest_snapshot_val.as_deref(),
                    ) {
                        (Some(scol), Some(sval)) => {
                            extract_column_filter_summary(sql, params, &tbl.local_name, scol)
                                .statically_equals_only(sval)
                        }
                        _ => false,
                    };
                    if targets_latest {
                        let snap_ver = expected_l2_version_for_partition(
                            tbl,
                            LATEST_SNAPSHOT_PARTITION_NAME,
                        )
                        .unwrap_or(0);
                        if let Some(segs) = self.l2.get_fresh_segments(
                            &lower,
                            LATEST_SNAPSHOT_PARTITION_NAME,
                            tbl.schema_epoch,
                            snap_ver,
                        ) {
                            total_fresh_parts += 1;
                            plans.push(TableExecutionPlan::LocalOnly {
                                table: Arc::clone(tbl),
                                segments: segs,
                            });
                        } else {
                            any_remote_only = true;
                            total_missing_parts += 1;
                            plans.push(TableExecutionPlan::RemoteOnly {
                                table: Arc::clone(tbl),
                                missing_partitions: vec![(
                                    LATEST_SNAPSHOT_PARTITION_NAME.to_string(),
                                    tbl.total_bytes(),
                                )],
                            });
                        }
                    } else {
                        // Historical snapshot query: cannot serve from `_latest_snapshot` L2 cache.
                        any_remote_only = true;
                        plans.push(TableExecutionPlan::RemoteOnly {
                            table: Arc::clone(tbl),
                            missing_partitions: Vec::new(),
                        });
                    }
                }
                FederatedCacheMode::L2Full | FederatedCacheMode::L2Partition => {
                    let mut fresh_segs: Vec<Arc<SegmentEntry>> = Vec::new();
                    let mut missing_names: Vec<String> = Vec::new();
                    let mut missing_with_bytes: Vec<(String, u64)> = Vec::new();
                    let mut tbl_missing_rows = 0u64;
                    let mut tbl_fresh_cnt = 0usize;

                    for p in &pruned_parts {
                        if let Some(segs) = self.l2.get_fresh_segments(
                            &lower,
                            &p.partition_name,
                            tbl.schema_epoch,
                            p.visible_version,
                        ) {
                            tbl_fresh_cnt += 1;
                            fresh_segs.extend(segs);
                        } else {
                            missing_names.push(p.partition_name.clone());
                            missing_with_bytes
                                .push((p.partition_name.clone(), p.data_size_bytes));
                            tbl_missing_rows = tbl_missing_rows.saturating_add(p.row_count);
                        }
                    }

                    total_fresh_parts += tbl_fresh_cnt;
                    total_missing_parts += missing_names.len();
                    total_missing_rows = total_missing_rows.saturating_add(tbl_missing_rows);

                    if missing_names.is_empty() {
                        plans.push(TableExecutionPlan::LocalOnly {
                            table: Arc::clone(tbl),
                            segments: fresh_segs,
                        });
                    } else if tbl_fresh_cnt > 0 {
                        plans.push(TableExecutionPlan::Hybrid {
                            table: Arc::clone(tbl),
                            segments: fresh_segs,
                            missing_partitions: missing_names,
                            missing_rows: tbl_missing_rows,
                        });
                    } else {
                        any_remote_only = true;
                        plans.push(TableExecutionPlan::RemoteOnly {
                            table: Arc::clone(tbl),
                            missing_partitions: missing_with_bytes,
                        });
                    }
                }
            }
        }

        let l1_key = compute_l1_cache_key(sql, params, &l1_version_tuples);

        // 1. L1 Result Cache Fast Path
        if let Some(cached) = self.l1.get(&l1_key) {
            self.l1_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(QueryResult::Rows {
                columns: cached.columns,
                rows: cached.rows,
                engine: EngineKind::Olap,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }

        // 2. 100% L2 Local Execution Path (zero upstream Doris calls!)
        let is_all_local = plans
            .iter()
            .all(|p| matches!(p, TableExecutionPlan::LocalOnly { .. }));
        if is_all_local
            && let Some(df_plan) = rewrite_sql_for_federated_olap(sql, params, &col_case_map)
        {
            let mut providers: HashMap<String, Arc<dyn TableProvider>> = HashMap::new();
            let sem = Arc::clone(&self.upstream_sem.read());
            let timeout = Duration::from_secs(opts.upstream_query_timeout_secs);
            for p in &plans {
                if let TableExecutionPlan::LocalOnly { table, segments } = p {
                    let prov = FederatedTableProvider::new(
                        Arc::clone(table),
                        segments.clone(),
                        Vec::new(),
                        None,
                        0,
                        Arc::clone(&upstream),
                        Arc::clone(&sem),
                        timeout,
                        self.olap.target_partitions(),
                        self.olap.scan_permits(),
                    );
                    providers.insert(table.local_name.to_ascii_lowercase(), Arc::new(prov));
                }
            }
            match self
                .olap
                .execute_sql_with_providers(
                    &df_plan.rewritten_sql,
                    providers,
                    &flat_col_case,
                    &df_plan.expected_col_names,
                    &df_plan.df_params,
                )
                .await
            {
                Ok(res) => {
                    if let QueryResult::Rows {
                        ref columns,
                        ref rows,
                        ..
                    } = res
                    {
                        self.l1.put(
                            &l1_key,
                            &referenced_tables,
                            &l1_cache::L1CachedPayload {
                                columns: columns.clone(),
                                rows: rows.clone(),
                            },
                        );
                    }
                    self.l2_local_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(res);
                }
                Err(e) => {
                    warn!(
                        "L2 local DataFusion execution fell back to upstream Doris for '{}': {e}",
                        self.db_name
                    );
                }
            }
        }

        // 3. Partial-Hit Hybrid Execution Path (`ParquetExec` UNION `DorisRemotePartitionExec`)
        // Guarded by Cost Gate: missing partitions & rows must stay within configured limits.
        let can_run_hybrid = !any_remote_only
            && total_fresh_parts > 0
            && total_missing_parts > 0
            && total_missing_parts <= opts.partial_hit_max_partitions as usize
            && total_missing_rows <= opts.partial_hit_max_rows;

        if can_run_hybrid
            && let Some(df_plan) = rewrite_sql_for_federated_olap(sql, params, &col_case_map)
        {
            let mut providers: HashMap<String, Arc<dyn TableProvider>> = HashMap::new();
            let sem = Arc::clone(&self.upstream_sem.read());
            let timeout = Duration::from_secs(opts.upstream_query_timeout_secs);
            for p in &plans {
                match p {
                    TableExecutionPlan::LocalOnly { table, segments } => {
                        let prov = FederatedTableProvider::new(
                            Arc::clone(table),
                            segments.clone(),
                            Vec::new(),
                            None,
                            0,
                            Arc::clone(&upstream),
                            Arc::clone(&sem),
                            timeout,
                            self.olap.target_partitions(),
                            self.olap.scan_permits(),
                        );
                        providers.insert(table.local_name.to_ascii_lowercase(), Arc::new(prov));
                    }
                    TableExecutionPlan::Hybrid {
                        table,
                        segments,
                        missing_partitions,
                        missing_rows,
                    } => {
                        let prov = FederatedTableProvider::new(
                            Arc::clone(table),
                            segments.clone(),
                            missing_partitions.clone(),
                            None,
                            *missing_rows,
                            Arc::clone(&upstream),
                            Arc::clone(&sem),
                            timeout,
                            self.olap.target_partitions(),
                            self.olap.scan_permits(),
                        );
                        providers.insert(table.local_name.to_ascii_lowercase(), Arc::new(prov));
                    }
                    TableExecutionPlan::RemoteOnly { .. } => {}
                }
            }

            let res = self
                .olap
                .execute_sql_with_providers(
                    &df_plan.rewritten_sql,
                    providers,
                    &flat_col_case,
                    &df_plan.expected_col_names,
                    &df_plan.df_params,
                )
                .await?;

            if let QueryResult::Rows {
                ref columns,
                ref rows,
                ..
            } = res
            {
                self.l1.put(
                    &l1_key,
                    &referenced_tables,
                    &l1_cache::L1CachedPayload {
                        columns: columns.clone(),
                        rows: rows.clone(),
                    },
                );
            }
            self.hybrid_queries.fetch_add(1, Ordering::Relaxed);
            self.trigger_l2_admissions(sql, &plans);
            return Ok(res);
        }

        // 4. Whole-SQL Doris Passthrough (with L1 Single-Flight Stampede Protection)
        let translated = translate_rustsql_to_doris(sql, params, &catalog.tables, None)?;
        let doris_sql = translated.doris_sql;
        let timeout = Duration::from_secs(opts.upstream_query_timeout_secs);
        let upstream_clone = Arc::clone(&upstream);

        let (columns, rows, was_hit) = self
            .l1
            .get_or_load(&l1_key, &referenced_tables, || async move {
                let out = self
                    .run_upstream_query(&upstream_clone, &doris_sql, timeout)
                    .await?;
                Ok((out.columns, out.rows))
            })
            .await?;

        if was_hit {
            self.l1_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.upstream_passthroughs.fetch_add(1, Ordering::Relaxed);
            self.trigger_l2_admissions(sql, &plans);
        }

        Ok(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Olap,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    async fn run_upstream_query(
        &self,
        upstream: &Arc<dyn DorisUpstream>,
        doris_sql: &str,
        timeout: Duration,
    ) -> Result<DorisQueryOutput> {
        let sem = Arc::clone(&self.upstream_sem.read());
        let _permit = sem.acquire_owned().await.map_err(|_| {
            RustSqlError::Internal("federated upstream semaphore closed".to_string())
        })?;
        match upstream.query_rows(doris_sql, timeout).await {
            Ok(out) => Ok(out),
            Err(e) => {
                self.upstream_errors.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    fn trigger_l2_admissions(&self, sql: &str, plans: &[TableExecutionPlan]) {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        sql.hash(&mut h);
        let query_fp = h.finish();

        for plan in plans {
            match plan {
                TableExecutionPlan::LocalOnly { .. } => {}
                TableExecutionPlan::Hybrid {
                    table,
                    missing_partitions,
                    ..
                } => {
                    let lower = table.local_name.to_ascii_lowercase();
                    for pname in missing_partitions {
                        let size_bytes = table
                            .partitions
                            .get(pname)
                            .map(|p| p.data_size_bytes)
                            .unwrap_or(0);
                        let hits = self.l2.record_query_hit(&lower, pname, query_fp);
                        if self.l2.should_admit_partition(table, pname, size_bytes, hits) {
                            self.enqueue_background_load(lower.clone(), pname.clone(), false);
                        }
                    }
                }
                TableExecutionPlan::RemoteOnly {
                    table,
                    missing_partitions,
                    ..
                } => {
                    if table.options.cache_mode == FederatedCacheMode::L1Only {
                        continue;
                    }
                    let lower = table.local_name.to_ascii_lowercase();
                    for (pname, size_bytes) in missing_partitions {
                        let hits = self.l2.record_query_hit(&lower, pname, query_fp);
                        if self
                            .l2
                            .should_admit_partition(table, pname, *size_bytes, hits)
                        {
                            self.enqueue_background_load(lower.clone(), pname.clone(), false);
                        }
                    }
                }
            }
        }
    }

    // ────────────────────────────────────────────────────────────────────────
    // DDL & Metadata Operations (Split Prepare/Apply for OpenRaft Determinism)
    // ────────────────────────────────────────────────────────────────────────

    /// Fetch live upstream Doris schema & partitions for `ADD TABLE`, returning a deterministic
    /// `FederatedTableEntry` ready for standalone commit OR OpenRaft replication.
    pub async fn prepare_add_table_entry(
        &self,
        local_name: String,
        src_db: String,
        src_table: String,
        mut options: FederatedTableOptions,
    ) -> Result<FederatedTableEntry> {
        let upstream = self.require_upstream()?;
        let mut schemas = upstream
            .fetch_table_schemas(&[(src_db.clone(), src_table.clone())])
            .await?;
        let key = (src_db.to_ascii_lowercase(), src_table.to_ascii_lowercase());
        let schema = schemas.remove(&key).ok_or_else(|| {
            RustSqlError::Olap(format!(
                "upstream Doris table '{src_db}.{src_table}' does not exist or has no readable columns"
            ))
        })?;
        let parts = upstream.list_partitions(&src_db, &src_table).await?;

        // Infer snapshot_column validation for l2_latest_snapshot
        let mut latest_snapshot_val = None;
        if options.cache_mode == FederatedCacheMode::L2LatestSnapshot {
            let scol = options
                .snapshot_column
                .clone()
                .or_else(|| schema.partition_key.clone())
                .ok_or_else(|| {
                    RustSqlError::Config(format!(
                        "table '{local_name}' with cache_mode='l2_latest_snapshot' requires snapshot_column"
                    ))
                })?;
            if !schema
                .columns
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&scol))
            {
                return Err(RustSqlError::Config(format!(
                    "snapshot_column '{scol}' does not exist in upstream Doris table '{src_db}.{src_table}'"
                )));
            }
            options.snapshot_column = Some(scol.clone());
            latest_snapshot_val = upstream.max_column_value(&src_db, &src_table, &scol).await?;
        }

        let mut part_map = BTreeMap::new();
        for p in parts {
            part_map.insert(p.partition_name.clone(), p);
        }

        Ok(FederatedTableEntry {
            local_name,
            src_db: schema.src_db,
            src_table: schema.src_table,
            options,
            columns: schema.columns,
            partition_key: schema.partition_key,
            table_model: schema.table_model,
            status: FederatedTableStatus::Active,
            schema_epoch: 1,
            latest_snapshot_val,
            partitions: part_map,
            updated_at_ms: l2_cache::now_ms(),
        })
    }

    /// Deterministically persist a `FederatedTableEntry` and its zero-row SQLite stub.
    pub fn apply_add_table_entry(
        &self,
        entry: FederatedTableEntry,
        if_not_exists: bool,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let _guard = self.schema_lock.lock();
        let lower = entry.local_name.to_ascii_lowercase();
        if self.catalog.load().get(&lower).is_some() {
            if if_not_exists {
                return Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                });
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("federated table '{}' already exists", entry.local_name),
            });
        }

        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
        catalog::upsert_table_and_stub(&conn, &entry)?;
        self.columnar.refresh_catalog_metadata(&conn);
        if let Some(snap) = catalog::load_catalog_snapshot(&conn)? {
            self.catalog.store(Arc::new(snap));
        }

        Ok(QueryResult::Exec {
            rows_affected: 1,
            last_insert_rowid: 0,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Add a table in standalone mode (fetches upstream schema + partitions and applies).
    pub async fn add_table(
        &self,
        local_name: String,
        src_db: String,
        src_table: String,
        options: FederatedTableOptions,
        if_not_exists: bool,
    ) -> Result<QueryResult> {
        if if_not_exists && self.catalog.load().get(&local_name).is_some() {
            return Ok(QueryResult::Exec {
                rows_affected: 0,
                last_insert_rowid: 0,
                engine: EngineKind::Sqlite,
                elapsed_us: 0,
            });
        }
        let entry = self
            .prepare_add_table_entry(local_name, src_db, src_table, options)
            .await?;
        self.apply_add_table_entry(entry, if_not_exists)
    }

    /// Deterministically update DB-level federated options (`ALTER DATABASE <db> SET (...)`).
    pub fn apply_alter_db_options(
        &self,
        updates: &BTreeMap<String, String>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let _guard = self.schema_lock.lock();
        let mut opts = self.options.read().clone();
        opts.apply_kv(updates)?;
        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
        catalog::save_db_options(&conn, &opts)?;
        self.apply_runtime_options_only(opts);
        Ok(QueryResult::Exec {
            rows_affected: 1,
            last_insert_rowid: 0,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Deterministically update per-table federated options (`ALTER DATABASE <db> ALTER TABLE ...`).
    pub fn apply_alter_table_options(
        &self,
        local_name: &str,
        updates: &BTreeMap<String, String>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let _guard = self.schema_lock.lock();
        let mut entry = self
            .catalog
            .load()
            .get(local_name)
            .map(|a| (**a).clone())
            .ok_or_else(|| RustSqlError::Sqlite {
                code: 1,
                message: format!("no such federated table: '{local_name}'"),
            })?;
        let old_mode = entry.options.cache_mode;
        entry.options.apply_kv(updates)?;
        if entry.options.cache_mode == FederatedCacheMode::L2LatestSnapshot {
            let scol = entry
                .options
                .snapshot_column
                .clone()
                .or_else(|| entry.partition_key.clone())
                .ok_or_else(|| {
                    RustSqlError::Config(format!(
                        "table '{}' with cache_mode='l2_latest_snapshot' requires snapshot_column",
                        entry.local_name
                    ))
                })?;
            if !entry
                .columns
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&scol))
            {
                return Err(RustSqlError::Config(format!(
                    "snapshot_column '{scol}' does not exist in table '{}'",
                    entry.local_name
                )));
            }
            entry.options.snapshot_column = Some(scol);
        }
        entry.updated_at_ms = l2_cache::now_ms();

        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
        catalog::upsert_table_and_stub(&conn, &entry)?;
        if let Some(snap) = catalog::load_catalog_snapshot(&conn)? {
            self.catalog.store(Arc::new(snap));
        }

        // If downgraded to l1_only, immediately free L2 Parquet segments for this table.
        if entry.options.cache_mode == FederatedCacheMode::L1Only
            || (old_mode != entry.options.cache_mode
                && entry.options.cache_mode == FederatedCacheMode::L2LatestSnapshot)
        {
            let _ = self.l2.evict_table(&entry.local_name, None);
        }

        Ok(QueryResult::Exec {
            rows_affected: 1,
            last_insert_rowid: 0,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Deterministically unregister a federated table (`ALTER DATABASE <db> DROP TABLE ...`).
    pub fn apply_drop_table(&self, local_name: &str, if_exists: bool) -> Result<QueryResult> {
        let start = Instant::now();
        let _guard = self.schema_lock.lock();
        if self.catalog.load().get(local_name).is_none() {
            if if_exists {
                return Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                });
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("no such federated table: '{local_name}'"),
            });
        }

        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
        catalog::delete_table_and_stub(&conn, local_name)?;
        self.columnar.refresh_catalog_metadata(&conn);
        if let Some(snap) = catalog::load_catalog_snapshot(&conn)? {
            self.catalog.store(Arc::new(snap));
        }

        self.l1.invalidate_table(local_name);
        let _ = self.l2.evict_table(local_name, None);

        Ok(QueryResult::Exec {
            rows_affected: 1,
            last_insert_rowid: 0,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    // ────────────────────────────────────────────────────────────────────────
    // Version Sync, Schema Auto-Sync, Warmup, Evict, Status Views
    // ────────────────────────────────────────────────────────────────────────

    /// Poll upstream Doris `SHOW PARTITIONS` for specified tables (or all active tables).
    pub async fn refresh_versions_for_tables(&self, tables: &[String]) -> Result<usize> {
        let filter: HashSet<String> = tables.iter().map(|t| t.to_ascii_lowercase()).collect();
        self.refresh_versions_internal(Some(&filter)).await
    }

    async fn refresh_versions_internal(&self, filter: Option<&HashSet<String>>) -> Result<usize> {
        let upstream = self.require_upstream()?;
        let snap = self.catalog.load_full();
        let targets: Vec<FederatedTableEntry> = snap
            .tables
            .values()
            .filter(|t| {
                t.status == FederatedTableStatus::Active
                    && filter
                        .as_ref()
                        .is_none_or(|f| f.contains(&t.local_name.to_ascii_lowercase()))
            })
            .map(|a| (**a).clone())
            .collect();

        let mut updated_tables = 0usize;

        for tbl in targets {
            let parts = match upstream.list_partitions(&tbl.src_db, &tbl.src_table).await {
                Ok(p) => p,
                Err(e) => {
                    warn!(
                        "SHOW PARTITIONS failed for {}.{} (local '{}'): {e}",
                        tbl.src_db, tbl.src_table, tbl.local_name
                    );
                    continue;
                }
            };

            let mut new_parts = BTreeMap::new();
            for p in parts {
                new_parts.insert(p.partition_name.clone(), p);
            }

            let new_latest_snap = if tbl.options.cache_mode == FederatedCacheMode::L2LatestSnapshot
                && let Some(ref scol) = tbl.options.snapshot_column
            {
                upstream
                    .max_column_value(&tbl.src_db, &tbl.src_table, scol)
                    .await
                    .unwrap_or_else(|_| tbl.latest_snapshot_val.clone())
            } else {
                tbl.latest_snapshot_val.clone()
            };

            let parts_changed = new_parts != tbl.partitions
                || new_latest_snap != tbl.latest_snapshot_val;
            if parts_changed {
                let _guard = self.schema_lock.lock();
                let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
                catalog::update_table_partitions(
                    &conn,
                    &tbl.local_name,
                    tbl.status,
                    new_latest_snap.as_deref(),
                    &new_parts,
                )?;
                if let Some(fresh_snap) = catalog::load_catalog_snapshot(&conn)? {
                    self.catalog.store(Arc::new(fresh_snap));
                }
                self.l1.invalidate_table(&tbl.local_name);
                updated_tables += 1;
            }
        }

        self.last_version_poll_ms
            .store(l2_cache::now_ms(), Ordering::Relaxed);

        let latest_snap = self.catalog.load_full();
        let refresh_candidates = self.l2.reconcile_with_catalog(&latest_snap)?;
        for (tbl_lower, pname) in refresh_candidates {
            if let Some(tbl) = latest_snap.get(&tbl_lower)
                && tbl.options.refresh_policy == FederatedRefreshPolicy::HotAsync
            {
                self.enqueue_background_load(tbl_lower, pname, false);
            }
        }

        Ok(updated_tables)
    }

    /// Synchronize upstream Doris schema changes automatically (additive/compatible vs breaking).
    ///
    /// - Unchanged: no-op.
    /// - Additive / compatible widening: rebuilds SQLite stub + refreshes `ColumnarStore`
    ///   metadata, preserves `schema_epoch` and existing L2 Parquet segments.
    /// - Breaking (dropped column, renamed column, incompatible type change): increments
    ///   `schema_epoch`, rebuilds SQLite stub, evicts table's L1 & L2 caches immediately, and
    ///   logs warning so `SHOW RUSTSQL ORPHAN POLICIES` flags any orphaned RLS/CLS rules.
    /// - Upstream table vanished: marks `UPSTREAM_MISSING`, NEVER deletes local stub or RLS/CLS.
    pub async fn refresh_schema_internal(
        &self,
        target_table: Option<&str>,
    ) -> Result<Vec<(String, String, u64)>> {
        let upstream = self.require_upstream()?;
        let snap = self.catalog.load_full();
        let target_lower = target_table.map(|s| s.to_ascii_lowercase());

        let targets: Vec<FederatedTableEntry> = snap
            .tables
            .values()
            .filter(|t| {
                target_lower
                    .as_deref()
                    .is_none_or(|f| t.local_name.to_ascii_lowercase() == f)
            })
            .map(|a| (**a).clone())
            .collect();

        if targets.is_empty() {
            if let Some(name) = target_table {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!("no such federated table: '{name}'"),
                });
            }
            return Ok(Vec::new());
        }

        let pairs: Vec<(String, String)> = targets
            .iter()
            .map(|t| (t.src_db.clone(), t.src_table.clone()))
            .collect();
        let fetched = upstream.fetch_table_schemas(&pairs).await?;

        let mut summary: Vec<(String, String, u64)> = Vec::new();

        for mut tbl in targets {
            let key = (
                tbl.src_db.to_ascii_lowercase(),
                tbl.src_table.to_ascii_lowercase(),
            );
            match fetched.get(&key) {
                None => {
                    // Upstream table disappeared -> mark UPSTREAM_MISSING, preserve local stub & policies!
                    if tbl.status != FederatedTableStatus::UpstreamMissing {
                        warn!(
                            "upstream Doris table {}.{} disappeared; marking federated table '{}' as UPSTREAM_MISSING (local schema & policies preserved)",
                            tbl.src_db, tbl.src_table, tbl.local_name
                        );
                        tbl.status = FederatedTableStatus::UpstreamMissing;
                        tbl.updated_at_ms = l2_cache::now_ms();
                        let _guard = self.schema_lock.lock();
                        let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
                        catalog::upsert_table_and_stub(&conn, &tbl)?;
                        if let Some(fresh_snap) = catalog::load_catalog_snapshot(&conn)? {
                            self.catalog.store(Arc::new(fresh_snap));
                        }
                        self.l1.invalidate_table(&tbl.local_name);
                    }
                    summary.push((
                        tbl.local_name.clone(),
                        "UPSTREAM_MISSING".to_string(),
                        tbl.schema_epoch,
                    ));
                }
                Some(new_schema) => {
                    let diff = compute_schema_diff(&tbl.columns, &new_schema.columns);
                    let recovered = tbl.status != FederatedTableStatus::Active;
                    let part_key_changed = tbl.partition_key != new_schema.partition_key
                        || tbl.table_model != new_schema.table_model;

                    match diff {
                        SchemaDiffKind::Unchanged if !recovered && !part_key_changed => {
                            summary.push((
                                tbl.local_name.clone(),
                                "UNCHANGED".to_string(),
                                tbl.schema_epoch,
                            ));
                        }
                        SchemaDiffKind::Unchanged | SchemaDiffKind::AdditiveOrCompatible => {
                            tbl.status = FederatedTableStatus::Active;
                            tbl.columns = new_schema.columns.clone();
                            tbl.partition_key = new_schema.partition_key.clone();
                            tbl.table_model = new_schema.table_model.clone();
                            tbl.updated_at_ms = l2_cache::now_ms();

                            let _guard = self.schema_lock.lock();
                            let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
                            catalog::upsert_table_and_stub(&conn, &tbl)?;
                            self.columnar.refresh_catalog_metadata(&conn);
                            if let Some(fresh_snap) = catalog::load_catalog_snapshot(&conn)? {
                                self.catalog.store(Arc::new(fresh_snap));
                            }
                            self.l1.invalidate_table(&tbl.local_name);

                            let tag = if matches!(diff, SchemaDiffKind::AdditiveOrCompatible) {
                                "ADDITIVE_SYNCED"
                            } else {
                                "RECOVERED"
                            };
                            summary.push((tbl.local_name.clone(), tag.to_string(), tbl.schema_epoch));
                        }
                        SchemaDiffKind::Breaking => {
                            warn!(
                                "breaking upstream schema change detected on '{}'; bumping schema_epoch {} -> {} and evicting caches",
                                tbl.local_name,
                                tbl.schema_epoch,
                                tbl.schema_epoch + 1
                            );
                            tbl.status = FederatedTableStatus::Active;
                            tbl.columns = new_schema.columns.clone();
                            tbl.partition_key = new_schema.partition_key.clone();
                            tbl.table_model = new_schema.table_model.clone();
                            tbl.schema_epoch = tbl.schema_epoch.saturating_add(1);
                            tbl.updated_at_ms = l2_cache::now_ms();

                            let _guard = self.schema_lock.lock();
                            let conn = open_sqlite_conn(&self.db_path, &self.sqlite_cfg, false)?;
                            catalog::upsert_table_and_stub(&conn, &tbl)?;
                            self.columnar.refresh_catalog_metadata(&conn);
                            if let Some(fresh_snap) = catalog::load_catalog_snapshot(&conn)? {
                                self.catalog.store(Arc::new(fresh_snap));
                            }

                            self.l1.invalidate_table(&tbl.local_name);
                            let _ = self.l2.evict_table(&tbl.local_name, None);

                            summary.push((
                                tbl.local_name.clone(),
                                "BREAKING_EVICTED".to_string(),
                                tbl.schema_epoch,
                            ));
                        }
                    }
                }
            }
        }

        self.last_schema_sync_ms
            .store(l2_cache::now_ms(), Ordering::Relaxed);
        Ok(summary)
    }

    /// Execute `REFRESH DORIS SCHEMA [TABLE t]`.
    pub async fn cmd_refresh_schema(&self, target_table: Option<&str>) -> Result<QueryResult> {
        let start = Instant::now();
        let rows_data = self.refresh_schema_internal(target_table).await?;
        let columns = vec![
            ColumnMeta::new("table_name", "TEXT"),
            ColumnMeta::new("result", "TEXT"),
            ColumnMeta::new("schema_epoch", "INTEGER"),
        ];
        let rows = rows_data
            .into_iter()
            .map(|(t, r, e)| {
                vec![
                    SqlValue::Text(t),
                    SqlValue::Text(r),
                    SqlValue::Integer(e as i64),
                ]
            })
            .collect();
        Ok(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Execute `REFRESH DORIS VERSION [TABLE t]`.
    pub async fn cmd_refresh_version(&self, target_table: Option<&str>) -> Result<QueryResult> {
        let start = Instant::now();
        let updated = if let Some(t) = target_table {
            if self.catalog.load().get(t).is_none() {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!("no such federated table: '{t}'"),
                });
            }
            self.refresh_versions_for_tables(&[t.to_string()]).await?
        } else {
            self.refresh_versions_internal(None).await?
        };
        Ok(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("database", "TEXT"),
                ColumnMeta::new("updated_tables", "INTEGER"),
            ],
            rows: vec![vec![
                SqlValue::Text(self.db_name.clone()),
                SqlValue::Integer(updated as i64),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Execute `WARMUP TABLE <t> [PARTITIONS (...)] [LATEST N DAYS]`.
    pub async fn cmd_warmup_table(
        &self,
        table: &str,
        partitions: Option<&[String]>,
        latest_days: Option<u32>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        // Refresh version metadata first so warmup always loads the newest VisibleVersion.
        let _ = self.refresh_versions_for_tables(&[table.to_string()]).await;

        let snap = self.catalog.load_full();
        let tbl = snap.get(table).ok_or_else(|| RustSqlError::Sqlite {
            code: 1,
            message: format!("no such federated table: '{table}'"),
        })?;
        if tbl.options.cache_mode == FederatedCacheMode::L1Only {
            return Err(RustSqlError::Config(format!(
                "table '{}' has cache_mode='l1_only'; change cache_mode before WARMUP",
                tbl.local_name
            )));
        }

        let target_parts: Vec<String> = if tbl.options.cache_mode
            == FederatedCacheMode::L2LatestSnapshot
        {
            vec![LATEST_SNAPSHOT_PARTITION_NAME.to_string()]
        } else if let Some(explicit) = partitions {
            for p in explicit {
                if !tbl.partitions.contains_key(p) {
                    return Err(RustSqlError::Sqlite {
                        code: 1,
                        message: format!(
                            "partition '{p}' does not exist in federated table '{}'",
                            tbl.local_name
                        ),
                    });
                }
            }
            explicit.to_vec()
        } else if let Some(days) = latest_days {
            let cutoff = (chrono::Utc::now().date_naive()
                - chrono::Duration::days(days as i64))
            .format("%Y-%m-%d")
            .to_string();
            let mut matched: Vec<String> = tbl
                .partitions
                .values()
                .filter(|p| match &p.range_hi {
                    Some(hi) => hi.as_str() > cutoff.as_str(),
                    None => true,
                })
                .map(|p| p.partition_name.clone())
                .collect();
            if matched.is_empty() {
                // Fall back to latest partition if dates are outside current wall-clock window
                if let Some(last) = tbl.partitions.keys().next_back() {
                    matched.push(last.clone());
                }
            }
            matched
        } else {
            tbl.partitions.keys().cloned().collect()
        };

        let lower = tbl.local_name.to_ascii_lowercase();
        let mut out_rows = Vec::with_capacity(target_parts.len());
        for pname in target_parts {
            // If an async background admission load is already in flight for this partition,
            // wait for it to finish so WARMUP guarantees the partition is Fresh upon return.
            self.l2.wait_until_not_loading(&lower, &pname).await;
            let outcome = match self.execute_l2_load_job(&lower, &pname, true).await? {
                Some(loaded) => Some(loaded),
                None => {
                    if self.l2.is_loading(&lower, &pname) {
                        self.l2.wait_until_not_loading(&lower, &pname).await;
                        self.execute_l2_load_job(&lower, &pname, true).await?
                    } else {
                        None
                    }
                }
            };
            match outcome {
                Some((rows, bytes, used_cos)) => {
                    out_rows.push(vec![
                        SqlValue::Text(tbl.local_name.clone()),
                        SqlValue::Text(pname),
                        SqlValue::Text("LOADED".to_string()),
                        SqlValue::Integer(rows as i64),
                        SqlValue::Integer(bytes as i64),
                        SqlValue::Text(if used_cos { "COS" } else { "STREAM" }.to_string()),
                    ]);
                }
                None => {
                    out_rows.push(vec![
                        SqlValue::Text(tbl.local_name.clone()),
                        SqlValue::Text(pname),
                        SqlValue::Text("ALREADY_FRESH".to_string()),
                        SqlValue::Integer(0),
                        SqlValue::Integer(0),
                        SqlValue::Text("NONE".to_string()),
                    ]);
                }
            }
        }

        info!(
            "federated WARMUP completed for {}.{} ({} partition(s))",
            self.db_name,
            tbl.local_name,
            out_rows.len()
        );

        Ok(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("table_name", "TEXT"),
                ColumnMeta::new("partition_name", "TEXT"),
                ColumnMeta::new("status", "TEXT"),
                ColumnMeta::new("rows_loaded", "INTEGER"),
                ColumnMeta::new("disk_bytes", "INTEGER"),
                ColumnMeta::new("load_path", "TEXT"),
            ],
            rows: out_rows,
            engine: EngineKind::Olap,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Execute `EVICT CACHE [TABLE t [PARTITIONS (...)]]`.
    pub fn cmd_evict_cache(
        &self,
        table: Option<&str>,
        partitions: Option<&[String]>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        let (l1_evicted, l2_evicted) = match table {
            Some(t) => {
                let l1_n = self.l1.invalidate_table(t);
                let l2_n = self.l2.evict_table(t, partitions)?;
                (l1_n, l2_n)
            }
            None => {
                let l1_n = self.l1.evict_all();
                let l2_n = self.l2.evict_all()?;
                (l1_n, l2_n)
            }
        };
        Ok(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("scope", "TEXT"),
                ColumnMeta::new("l1_evicted", "INTEGER"),
                ColumnMeta::new("l2_evicted", "INTEGER"),
            ],
            rows: vec![vec![
                SqlValue::Text(table.unwrap_or("ALL").to_string()),
                SqlValue::Integer(l1_evicted as i64),
                SqlValue::Integer(l2_evicted as i64),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Execute `SHOW RUSTSQL FEDERATED STATUS`.
    pub fn cmd_show_status(&self) -> QueryResult {
        let opts = self.options();
        let snap = self.catalog.load();
        let l1 = self.l1.stats();
        let l2 = self.l2.stats(opts.l2_max_disk_gb);
        let m = self.metrics();

        let kv: Vec<(&str, String)> = vec![
            ("database", self.db_name.clone()),
            ("type", "DORIS_CACHE".to_string()),
            ("upstream", opts.upstream.clone()),
            ("is_voter", self.is_voter.to_string()),
            ("registered_tables", snap.tables.len().to_string()),
            ("version_poll_secs", opts.version_poll_secs.to_string()),
            ("schema_sync_secs", opts.schema_sync_secs.to_string()),
            ("l1_entries_memory", l1.entries_memory.to_string()),
            ("l1_entries_disk", l1.entries_disk.to_string()),
            ("l1_memory_bytes", l1.memory_bytes.to_string()),
            ("l1_disk_bytes", l1.disk_bytes.to_string()),
            ("l1_hits", m.l1_hits.to_string()),
            ("l1_misses", l1.misses.to_string()),
            (
                "l1_singleflight_coalesced",
                l1.singleflight_coalesced.to_string(),
            ),
            ("l2_fresh_partitions", l2.fresh_partitions.to_string()),
            ("l2_stale_partitions", l2.stale_partitions.to_string()),
            ("l2_loading_partitions", l2.loading_partitions.to_string()),
            ("l2_total_segments", l2.total_segments.to_string()),
            ("l2_total_rows", l2.total_rows.to_string()),
            ("l2_disk_bytes", l2.total_disk_bytes.to_string()),
            ("l2_max_disk_bytes", l2.max_disk_bytes.to_string()),
            ("l2_local_hits", m.l2_local_hits.to_string()),
            ("hybrid_queries", m.hybrid_queries.to_string()),
            ("upstream_passthroughs", m.upstream_passthroughs.to_string()),
            ("upstream_errors", m.upstream_errors.to_string()),
            ("bg_loads_succeeded", m.bg_loads_succeeded.to_string()),
            ("bg_loads_failed", m.bg_loads_failed.to_string()),
            ("last_version_poll_ms", m.last_version_poll_ms.to_string()),
            ("last_schema_sync_ms", m.last_schema_sync_ms.to_string()),
        ];

        QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("metric", "TEXT"),
                ColumnMeta::new("value", "TEXT"),
            ],
            rows: kv
                .into_iter()
                .map(|(k, v)| vec![SqlValue::Text(k.to_string()), SqlValue::Text(v)])
                .collect(),
            engine: EngineKind::Sqlite,
            elapsed_us: 0,
        }
    }

    /// Execute `SHOW RUSTSQL FEDERATED TABLES` (filtered by caller's RBAC visibility).
    pub fn cmd_show_tables(&self, is_visible: impl Fn(&str) -> bool) -> QueryResult {
        let snap = self.catalog.load();
        let l2_parts = self.l2.list_partitions(None);
        let mut l2_by_tbl: HashMap<String, (usize, u64)> = HashMap::new();
        for p in l2_parts {
            if p.state == L2PartitionState::Fresh {
                let ent = l2_by_tbl.entry(p.table_lower).or_insert((0, 0));
                ent.0 += 1;
                ent.1 = ent.1.saturating_add(p.disk_bytes);
            }
        }

        let mut list: Vec<&Arc<FederatedTableEntry>> = snap
            .tables
            .values()
            .filter(|t| is_visible(&t.local_name))
            .collect();
        list.sort_by(|a, b| a.local_name.cmp(&b.local_name));

        let rows = list
            .into_iter()
            .map(|t| {
                let lower = t.local_name.to_ascii_lowercase();
                let (cached_parts, cached_bytes) = l2_by_tbl.get(&lower).copied().unwrap_or((0, 0));
                vec![
                    SqlValue::Text(t.local_name.clone()),
                    SqlValue::Text(format!("{}.{}", t.src_db, t.src_table)),
                    SqlValue::Text(t.options.cache_mode.as_str().to_string()),
                    SqlValue::Text(t.status.as_str().to_string()),
                    SqlValue::Integer(t.schema_epoch as i64),
                    SqlValue::Integer(t.columns.len() as i64),
                    SqlValue::Integer(t.partitions.len() as i64),
                    SqlValue::Integer(cached_parts as i64),
                    SqlValue::Integer(t.total_rows() as i64),
                    SqlValue::Integer(cached_bytes as i64),
                    SqlValue::Integer(if t.options.pinned { 1 } else { 0 }),
                    SqlValue::Text(
                        t.latest_snapshot_val
                            .clone()
                            .unwrap_or_default(),
                    ),
                ]
            })
            .collect();

        QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("table_name", "TEXT"),
                ColumnMeta::new("upstream_source", "TEXT"),
                ColumnMeta::new("cache_mode", "TEXT"),
                ColumnMeta::new("status", "TEXT"),
                ColumnMeta::new("schema_epoch", "INTEGER"),
                ColumnMeta::new("columns", "INTEGER"),
                ColumnMeta::new("upstream_partitions", "INTEGER"),
                ColumnMeta::new("cached_partitions", "INTEGER"),
                ColumnMeta::new("upstream_rows", "INTEGER"),
                ColumnMeta::new("l2_disk_bytes", "INTEGER"),
                ColumnMeta::new("pinned", "INTEGER"),
                ColumnMeta::new("latest_snapshot", "TEXT"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: 0,
        }
    }

    /// Execute `SHOW RUSTSQL FEDERATED PARTITIONS <table>`.
    pub fn cmd_show_partitions(&self, table: &str) -> Result<QueryResult> {
        let snap = self.catalog.load();
        let tbl = snap.get(table).ok_or_else(|| RustSqlError::Sqlite {
            code: 1,
            message: format!("no such federated table: '{table}'"),
        })?;
        let lower = tbl.local_name.to_ascii_lowercase();
        let l2_list = self.l2.list_partitions(Some(&lower));
        let l2_map: HashMap<String, L2PartitionInfo> = l2_list
            .into_iter()
            .map(|p| (p.partition_name.clone(), p))
            .collect();

        let mut rows = Vec::new();
        for p in tbl.partitions.values() {
            let l2_info = l2_map.get(&p.partition_name);
            let cache_state = if self.l2.is_loading(&lower, &p.partition_name) {
                "LOADING"
            } else if let Some(info) = l2_info {
                info.state.as_str()
            } else {
                "REMOTE"
            };
            rows.push(vec![
                SqlValue::Text(p.partition_name.clone()),
                SqlValue::Text(p.range_lo.clone().unwrap_or_else(|| "MINVALUE".into())),
                SqlValue::Text(p.range_hi.clone().unwrap_or_else(|| "MAXVALUE".into())),
                SqlValue::Integer(p.visible_version),
                SqlValue::Text(p.visible_version_time.clone()),
                SqlValue::Integer(p.row_count as i64),
                SqlValue::Integer(p.data_size_bytes as i64),
                SqlValue::Text(cache_state.to_string()),
                SqlValue::Integer(l2_info.map(|i| i.disk_bytes as i64).unwrap_or(0)),
                SqlValue::Integer(l2_info.map(|i| i.access_count as i64).unwrap_or(0)),
            ]);
        }

        // Also include logical `_latest_snapshot` entry if present
        if let Some(info) = l2_map.get(LATEST_SNAPSHOT_PARTITION_NAME) {
            rows.push(vec![
                SqlValue::Text(LATEST_SNAPSHOT_PARTITION_NAME.to_string()),
                SqlValue::Text(tbl.latest_snapshot_val.clone().unwrap_or_default()),
                SqlValue::Text(tbl.latest_snapshot_val.clone().unwrap_or_default()),
                SqlValue::Integer(info.visible_version),
                SqlValue::Text(String::new()),
                SqlValue::Integer(info.row_count as i64),
                SqlValue::Integer(info.disk_bytes as i64),
                SqlValue::Text(info.state.as_str().to_string()),
                SqlValue::Integer(info.disk_bytes as i64),
                SqlValue::Integer(info.access_count as i64),
            ]);
        }

        Ok(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("partition_name", "TEXT"),
                ColumnMeta::new("range_lo", "TEXT"),
                ColumnMeta::new("range_hi", "TEXT"),
                ColumnMeta::new("visible_version", "INTEGER"),
                ColumnMeta::new("visible_version_time", "TEXT"),
                ColumnMeta::new("upstream_rows", "INTEGER"),
                ColumnMeta::new("upstream_bytes", "INTEGER"),
                ColumnMeta::new("cache_state", "TEXT"),
                ColumnMeta::new("l2_disk_bytes", "INTEGER"),
                ColumnMeta::new("l2_access_count", "INTEGER"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: 0,
        })
    }
}
