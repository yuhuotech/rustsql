use crate::cdc::{CdcBinlog, CdcBinlogMetrics};
use crate::columnar::ColumnarStore;
use crate::columnar::segment::SegmentCacheBudget;
use crate::federated::{
    DorisFederatedDatabase, DorisUpstream, FederatedAdminCommand, FederatedDbOptions,
    FederatedTableEntry, is_federated_sql, parse_federated_admin_sql,
};
use crate::olap::OlapEngine;
use crate::reader_pool::{DEFAULT_READER_IDLE_TTL, ReaderPool, TempDumpFile};
use datafusion::execution::memory_pool::MemoryPool;
use crate::router::{
    AdminCommand, DbAdminCommand, RouteDecision, parse_cluster_admin_sql, parse_db_admin_sql,
    route_sql,
};
use crate::security::rewrite::govern_and_rewrite_sql;
use crate::security::{SecurityManager, SessionAuthContext};
use crate::sqlite_util::{
    BG_WAL_CHECKPOINT_THRESHOLD_BYTES, BG_WAL_IDLE_CHECKPOINT_BYTES,
    DEFAULT_JOURNAL_SIZE_LIMIT_BYTES, WalCheckpointStats, open_sqlite_conn, wal_checkpoint,
    with_internal_meta_access,
};
use crate::writer::{WriterHandle, read_max_committed_seq};
use parking_lot::{Mutex, RwLock};
use rustsql_common::{
    CdcBatch, CdcStatus, ClusterRole, ColumnMeta, Config, DatabaseStats, EffectiveCdcConfig,
    EngineHint, EngineKind, QueryParams, QueryResult, Result, RustSqlError, ServerStats, SqlValue,
    SqliteConfig,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

pub struct Database {
    pub name: String,
    db_path: PathBuf,
    sqlite_cfg: SqliteConfig,
    pub writer: WriterHandle,
    pub readers: Arc<ReaderPool>,
    pub columnar: Arc<ColumnarStore>,
    pub olap: Arc<OlapEngine>,
    pub federated: Option<Arc<DorisFederatedDatabase>>,
    cdc_cfg: EffectiveCdcConfig,
    cdc_binlog: Option<Arc<CdcBinlog>>,
    cdc_notify: Arc<Notify>,
    sqlite_queries: AtomicU64,
    olap_queries: AtomicU64,
    stop_signal: Arc<(std::sync::Mutex<bool>, Condvar)>,
    bg_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Asynchronous lazy WAL checkpointer executed on `rustsql-bg-<db>` so synchronous `COMMIT`
/// on the single writer thread never stalls on `fsync()`/`ftruncate()` during bursty writes.
/// Holds zero file descriptors while idle.
pub(crate) struct BgWalCheckpointer {
    db_path: PathBuf,
    wal_path: PathBuf,
    ckpt_cfg: SqliteConfig,
    threshold_bytes: u64,
    idle_bytes: u64,
    idle_delay: Duration,
    shrink_limit_bytes: u64,
    last_checked_batches: u64,
    last_checked_len: u64,
    last_ckpt_at: Instant,
    last_shrink_attempt_at: Option<Instant>,
    pending_idle_ckpt: bool,
    pending_shrink: bool,
}

impl BgWalCheckpointer {
    pub(crate) fn new(db_path: PathBuf, sqlite_cfg: &SqliteConfig) -> Self {
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        let mut ckpt_cfg = sqlite_cfg.clone();
        ckpt_cfg.mmap_size_mb = 0;
        ckpt_cfg.cache_size_kb = 2048;
        Self {
            db_path,
            wal_path,
            ckpt_cfg,
            threshold_bytes: BG_WAL_CHECKPOINT_THRESHOLD_BYTES,
            idle_bytes: BG_WAL_IDLE_CHECKPOINT_BYTES,
            idle_delay: Duration::from_secs(30),
            shrink_limit_bytes: DEFAULT_JOURNAL_SIZE_LIMIT_BYTES as u64,
            last_checked_batches: 0,
            last_checked_len: 0,
            last_ckpt_at: Instant::now(),
            last_shrink_attempt_at: None,
            pending_idle_ckpt: false,
            pending_shrink: false,
        }
    }

    pub(crate) fn maybe_checkpoint(
        &mut self,
        current_batches: u64,
    ) -> Result<Option<WalCheckpointStats>> {
        let len = std::fs::metadata(&self.wal_path).map(|m| m.len()).unwrap_or(0);
        if len == 0 {
            self.pending_idle_ckpt = false;
            self.pending_shrink = false;
            self.last_checked_batches = current_batches;
            self.last_checked_len = 0;
            return Ok(None);
        }

        let wal_changed =
            current_batches != self.last_checked_batches || len != self.last_checked_len;
        let shrink_cooldown_ok = self
            .last_shrink_attempt_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
        let run_shrink = !wal_changed
            && self.pending_shrink
            && shrink_cooldown_ok
            && len > self.shrink_limit_bytes;
        let run_now = if run_shrink
            || (len >= self.threshold_bytes && (wal_changed || self.pending_idle_ckpt))
        {
            true
        } else if wal_changed && len >= self.idle_bytes {
            self.pending_idle_ckpt = true;
            self.last_checked_batches = current_batches;
            self.last_checked_len = len;
            false
        } else {
            !wal_changed
                && self.pending_idle_ckpt
                && self.last_ckpt_at.elapsed() >= self.idle_delay
        };

        if !run_now {
            return Ok(None);
        }

        let conn = open_sqlite_conn(&self.db_path, &self.ckpt_cfg, false)?;
        let stats = wal_checkpoint(&conn, "PASSIVE")?;
        self.last_ckpt_at = Instant::now();
        self.pending_idle_ckpt = stats.busy || stats.checkpointed_frames < stats.log_frames;

        // If an earlier burst left `-wal` larger than `journal_size_limit` and PASSIVE finished
        // checkpointing all frames, shrink via brief TRUNCATE once writes pause.
        if !self.pending_idle_ckpt && len > self.shrink_limit_bytes {
            if !wal_changed && shrink_cooldown_ok {
                self.last_shrink_attempt_at = Some(Instant::now());
                let _ = conn.busy_timeout(Duration::from_millis(50));
                let shrink_res = wal_checkpoint(&conn, "TRUNCATE");
                self.pending_shrink = shrink_res.map(|s| s.busy).unwrap_or(true);
            } else {
                self.pending_shrink = true;
            }
        } else if len <= self.shrink_limit_bytes {
            self.pending_shrink = false;
            self.last_shrink_attempt_at = None;
        }
        drop(conn);

        self.last_checked_batches = current_batches;
        self.last_checked_len = std::fs::metadata(&self.wal_path).map(|m| m.len()).unwrap_or(0);
        Ok(Some(stats))
    }
}

fn checkpoint_wal_on_shutdown(db_path: &std::path::Path, sqlite_cfg: &SqliteConfig) {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_len = std::fs::metadata(PathBuf::from(wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    if wal_len == 0 {
        return;
    }
    let mut ckpt_cfg = sqlite_cfg.clone();
    ckpt_cfg.mmap_size_mb = 0;
    ckpt_cfg.cache_size_kb = 2048;
    if let Ok(conn) = open_sqlite_conn(db_path, &ckpt_cfg, false) {
        let _ = conn.busy_timeout(Duration::from_millis(200));
        let _ = wal_checkpoint(&conn, "TRUNCATE");
    }
}

impl Database {
    pub fn open(name: String, db_dir: PathBuf, cfg: &Config) -> Result<Arc<Self>> {
        let columnar_budget = SegmentCacheBudget::new(cfg.columnar.cache_memory_mb);
        let olap_memory_pool = OlapEngine::build_memory_pool(cfg.olap.memory_limit_mb);
        Self::open_with_shared_resources(name, db_dir, cfg, columnar_budget, olap_memory_pool)
    }

    pub(crate) fn open_with_shared_resources(
        name: String,
        db_dir: PathBuf,
        cfg: &Config,
        columnar_budget: Arc<SegmentCacheBudget>,
        olap_memory_pool: Arc<dyn MemoryPool>,
    ) -> Result<Arc<Self>> {
        Self::open_with_shared_resources_and_upstream(
            name,
            db_dir,
            cfg,
            columnar_budget,
            olap_memory_pool,
            None,
            true,
        )
    }

    pub(crate) fn open_with_shared_resources_and_upstream(
        name: String,
        db_dir: PathBuf,
        cfg: &Config,
        columnar_budget: Arc<SegmentCacheBudget>,
        olap_memory_pool: Arc<dyn MemoryPool>,
        custom_upstream: Option<Arc<dyn DorisUpstream>>,
        spawn_federated_background: bool,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&db_dir)?;
        let db_path = db_dir.join("main.db");
        let columnar_dir = db_dir.join("columnar");

        // Ensure main.db & _rustsql_meta exist, detect federated DB metadata, and read committed_seq
        let (db_max_committed_seq, fed_options_opt) = {
            let init_conn = open_sqlite_conn(&db_path, &cfg.sqlite, false)?;
            with_internal_meta_access(|| {
                init_conn
                    .execute_batch(
                        "CREATE TABLE IF NOT EXISTS _rustsql_meta (
                            table_name TEXT PRIMARY KEY,
                            committed_seq INTEGER NOT NULL
                        ) WITHOUT ROWID;",
                    )
                    .map_err(crate::sqlite_util::map_sqlite_err)
            })?;
            let fed_opts = if crate::federated::is_federated_db(&init_conn)? {
                crate::federated::catalog::load_catalog_snapshot(&init_conn)?
                    .map(|s| s.db_options)
            } else {
                None
            };
            (read_max_committed_seq(&init_conn), fed_opts)
        };

        let is_federated = fed_options_opt.is_some();
        let mut cdc_cfg = cfg.cdc.for_database(&name);
        if is_federated {
            cdc_cfg.enabled = false;
        }
        let cdc_binlog = if cdc_cfg.enabled {
            Some(Arc::new(CdcBinlog::open_for_db(
                name.clone(),
                db_dir.join("cdc"),
                db_max_committed_seq,
                cdc_cfg.table_filter(),
                cdc_cfg.max_bytes,
                cdc_cfg.max_events,
            )?))
        } else {
            None
        };

        let mut col_cfg = cfg.columnar.clone();
        if is_federated {
            // Federated databases store zero rows in SQLite `main.db`; disable SQLite row
            // mirroring while keeping `ColumnarStore::refresh_catalog_metadata` active for RBAC/CLS/views.
            col_cfg.enabled = false;
        }
        let columnar = {
            let sync_conn = open_sqlite_conn(&db_path, &cfg.sqlite, false)?;
            ColumnarStore::open_with_budget(
                name.clone(),
                columnar_dir,
                col_cfg.clone(),
                columnar_budget,
                &sync_conn,
            )?
        };

        let cdc_notify = Arc::new(Notify::new());
        let writer = WriterHandle::spawn_with_cdc(
            db_path.clone(),
            cfg.sqlite.clone(),
            Arc::clone(&columnar) as Arc<dyn crate::writer::ChangeSink>,
            cdc_binlog.clone(),
            Arc::clone(&cdc_notify),
        )?;
        let readers = ReaderPool::open(&db_path, &cfg.sqlite)?;

        let mut olap_cfg = cfg.olap.clone();
        if olap_cfg.spill_dir.as_os_str().is_empty() {
            olap_cfg.spill_dir = db_dir.join(".spill");
        } else {
            olap_cfg.spill_dir = olap_cfg.spill_dir.join(&name);
        }
        let olap = Arc::new(OlapEngine::new_with_memory_pool(olap_cfg, olap_memory_pool)?);

        let is_voter = cfg.cluster.enabled && cfg.cluster.role == ClusterRole::Voter;
        let federated = if let Some(fed_opts) = fed_options_opt {
            let fed = if let Some(custom) = custom_upstream {
                DorisFederatedDatabase::open_with_upstream(
                    name.clone(),
                    db_dir.clone(),
                    db_path.clone(),
                    cfg.sqlite.clone(),
                    fed_opts,
                    custom,
                    Arc::clone(&olap),
                    Arc::clone(&columnar),
                    spawn_federated_background && !is_voter,
                )?
            } else {
                let upstream_cfg = cfg.find_upstream(&fed_opts.upstream);
                DorisFederatedDatabase::open_from_config(
                    name.clone(),
                    db_dir.clone(),
                    db_path.clone(),
                    cfg.sqlite.clone(),
                    fed_opts,
                    upstream_cfg,
                    Arc::clone(&olap),
                    Arc::clone(&columnar),
                    is_voter,
                )?
            };
            Some(fed)
        } else {
            None
        };

        let stop_signal = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        let bg_handle = {
            let col_bg = Arc::clone(&columnar);
            let readers_bg = Arc::clone(&readers);
            let col_enabled = col_cfg.enabled;
            let cdc_cfg_bg = cdc_cfg.clone();
            let cdc_bg = cdc_binlog.clone();
            let bg_db_name = name.clone();
            let stop_bg = Arc::clone(&stop_signal);
            let writer_stats = writer.stats_arc();
            let mut wal_ckpt = BgWalCheckpointer::new(db_path.clone(), &cfg.sqlite);
            let interval = if col_enabled {
                Duration::from_millis(cfg.columnar.flush_interval_ms.clamp(200, 10_000))
            } else if cdc_cfg_bg.enabled && cdc_cfg_bg.compress_sealed {
                Duration::from_secs(cdc_cfg_bg.prune_interval_secs.clamp(1, 5))
            } else {
                Duration::from_secs(2)
            };
            let handle = std::thread::Builder::new()
                .name(format!("rustsql-bg-{name}"))
                .spawn(move || {
                    let (lock, cv) = &*stop_bg;
                    let mut last_prune = Instant::now();
                    let prune_every = Duration::from_secs(cdc_cfg_bg.prune_interval_secs.max(1));
                    let prune_threshold = prune_every.saturating_sub(Duration::from_millis(5));
                    loop {
                        let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                        if *guard {
                            break;
                        }
                        let (guard, _) = cv
                            .wait_timeout(guard, interval)
                            .unwrap_or_else(|p| p.into_inner());
                        if *guard {
                            break;
                        }
                        drop(guard);
                        if col_enabled {
                            col_bg.run_maintenance_tick();
                        }
                        if readers_bg.reap_idle_connections(DEFAULT_READER_IDLE_TTL) {
                            crate::columnar::trim_allocator_memory();
                        }
                        if let Some(ref binlog) = cdc_bg {
                            // Compress newly sealed segments FIRST so max_bytes evaluates
                            // actual compressed footprint rather than transient raw size.
                            if cdc_cfg_bg.compress_sealed {
                                let stop_ref = Arc::clone(&stop_bg);
                                if let Err(e) = binlog.compress_sealed_segments(
                                    cdc_cfg_bg.compression_level,
                                    || *stop_ref.0.lock().unwrap_or_else(|p| p.into_inner()),
                                ) {
                                    warn!(
                                        db = %bg_db_name,
                                        "background CDC binlog compression failed: {e}"
                                    );
                                }
                            }
                            if last_prune.elapsed() >= prune_threshold {
                                last_prune = Instant::now();
                                let now_ms = crate::det_vfs::effective_wall_time_ms();
                                if let Err(e) = binlog.prune(
                                    cdc_cfg_bg.retention_secs,
                                    cdc_cfg_bg.max_events,
                                    cdc_cfg_bg.max_bytes,
                                    now_ms,
                                ) {
                                    warn!(
                                        db = %bg_db_name,
                                        "background CDC binlog prune failed: {e}"
                                    );
                                }
                            }
                        }
                        let cur_batches = writer_stats.write_batches.load(Ordering::Relaxed);
                        if let Err(e) = wal_ckpt.maybe_checkpoint(cur_batches) {
                            warn!(
                                db = %bg_db_name,
                                "background WAL passive checkpoint failed: {e}"
                            );
                        }
                    }
                })
                .map_err(|e| {
                    RustSqlError::Internal(format!(
                        "failed to spawn maintenance thread: {e}"
                    ))
                })?;
            Some(handle)
        };

        info!("opened database '{name}' at {}", db_dir.display());
        Ok(Arc::new(Self {
            name,
            db_path,
            sqlite_cfg: cfg.sqlite.clone(),
            writer,
            readers,
            columnar,
            olap,
            federated,
            cdc_cfg,
            cdc_binlog,
            cdc_notify,
            sqlite_queries: AtomicU64::new(0),
            olap_queries: AtomicU64::new(0),
            stop_signal,
            bg_handle: Mutex::new(bg_handle),
        }))
    }

    pub fn cdc_enabled(&self) -> bool {
        self.cdc_cfg.enabled
    }

    pub fn cdc_notify(&self) -> &Arc<Notify> {
        &self.cdc_notify
    }

    pub async fn cdc_status(&self) -> Result<CdcStatus> {
        let enabled = self.cdc_cfg.enabled;
        let retention_secs = self.cdc_cfg.retention_secs;
        let committed_seq = self
            .readers
            .with_conn(|conn| Ok(read_max_committed_seq(conn)))
            .await?;
        if let Some(ref binlog) = self.cdc_binlog {
            Ok(binlog.status(enabled, retention_secs, committed_seq))
        } else {
            Ok(CdcStatus {
                enabled,
                db_uuid: String::new(),
                min_event_id: 0,
                latest_event_id: 0,
                pruned_through_id: 0,
                committed_seq,
                retention_secs,
            })
        }
    }

    pub fn cdc_metrics(&self) -> CdcBinlogMetrics {
        let now_ms = crate::det_vfs::effective_wall_time_ms();
        self.cdc_binlog
            .as_ref()
            .map(|b| b.metrics(now_ms))
            .unwrap_or_default()
    }

    pub async fn cdc_fetch(
        &self,
        after_event_id: u64,
        tables: &[String],
        limit: u32,
    ) -> Result<CdcBatch> {
        let Some(ref binlog) = self.cdc_binlog else {
            return Err(RustSqlError::Protocol(
                "CDC is disabled for this database (enable [cdc] or [cdc.databases.<db>] in rustsql.toml)"
                    .to_string(),
            ));
        };
        let enabled = self.cdc_cfg.enabled;
        if let Some(batch) = binlog.try_fast_fetch(enabled, after_event_id, tables)? {
            return Ok(batch);
        }
        let binlog = Arc::clone(binlog);
        let owned_tables = tables.to_vec();
        tokio::task::spawn_blocking(move || {
            binlog.fetch(enabled, after_event_id, &owned_tables, limit)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("CDC fetch task join error: {e}")))?
    }

    pub async fn execute(
        &self,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
        active_connections: Option<u64>,
    ) -> Result<QueryResult> {
        if let Some(ref fed) = self.federated {
            return self
                .execute_federated(fed, session_id, sql, params, active_connections)
                .await;
        }

        let in_tx = self.writer.is_session_in_tx(session_id);
        let decision = route_sql(
            sql,
            &params,
            hint,
            in_tx,
            &self.columnar,
            self.olap.min_rows_for_olap(),
        );

        match decision {
            RouteDecision::Admin(cmd) => self.handle_admin(cmd, active_connections).await,
            RouteDecision::Writer => {
                self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
                self.writer.execute(session_id, sql.to_string(), params).await
            }
            RouteDecision::SqliteReader => {
                self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
                self.readers.query(sql.to_string(), params).await
            }
            RouteDecision::Olap {
                rewritten_sql,
                tables,
                expected_col_names,
                df_params,
                forced,
            } => {
                match self
                    .olap
                    .execute_sql_with_col_names(
                        &self.columnar,
                        &rewritten_sql,
                        &tables,
                        &expected_col_names,
                        &df_params,
                    )
                    .await
                {
                    Ok(res) => {
                        self.olap_queries.fetch_add(1, Ordering::Relaxed);
                        Ok(res)
                    }
                    Err(e) => {
                        if forced {
                            Err(e)
                        } else {
                            // Auto mode safety net: guarantee 100% SQLite compatibility by falling back.
                            debug!("OLAP fallback to SQLite for `{sql}`: {e}");
                            self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
                            self.readers.query(sql.to_string(), params).await
                        }
                    }
                }
            }
        }
    }

    async fn execute_federated(
        &self,
        fed: &Arc<DorisFederatedDatabase>,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        active_connections: Option<u64>,
    ) -> Result<QueryResult> {
        let clean = crate::sqlite_util::strip_leading_comments(sql).trim();
        if let Some(admin_cmd) = crate::router::parse_admin_command(clean) {
            if matches!(admin_cmd, AdminCommand::OptimizeTable { .. }) {
                return Err(RustSqlError::Protocol(format!(
                    "OPTIMIZE TABLE is not supported on DORIS_CACHE federated database '{}'; use WARMUP TABLE / EVICT CACHE instead",
                    self.name
                )));
            }
            return self.handle_admin(admin_cmd, active_connections).await;
        }

        if crate::sqlite_util::has_multiple_statements(clean) {
            return Err(RustSqlError::Permission(format!(
                "database '{}' is a read-only DORIS_CACHE federated database; multi-statement scripts are prohibited",
                self.name
            )));
        }

        // Allow local user VIEW DDL (`CREATE VIEW` / `DROP VIEW`) on the stub metadata DB so
        // `SecurityManager` can expand views seamlessly over federated Doris tables.
        if is_federated_view_ddl(sql) {
            self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
            return self.writer.execute(session_id, sql.to_string(), params).await;
        }

        // Allow read-only introspection PRAGMAs (`PRAGMA table_info(...)`, etc.) and read-only
        // `EXPLAIN <SELECT>` directly against the zero-row SQLite schema stub.
        let lead = clean
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if lead == "PRAGMA" {
            if crate::router::is_read_only_pragma(clean) {
                self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
                return self.readers.query(sql.to_string(), params).await;
            }
            return Err(RustSqlError::Permission(format!(
                "database '{}' is a read-only DORIS_CACHE federated database; mutating PRAGMAs are prohibited",
                self.name
            )));
        }
        if is_federated_read_only_explain(sql) {
            self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
            return self.readers.query(sql.to_string(), params).await;
        }

        // Reject all writes, transactions, local table DDL, and bulk loads.
        if crate::router::classify_sql_access(sql) != crate::router::SqlAccess::ReadOnly {
            return Err(RustSqlError::Permission(format!(
                "database '{}' is a read-only DORIS_CACHE federated database; writes and local table DDL are prohibited (use ALTER DATABASE {} ADD/ALTER/DROP TABLE)",
                self.name, self.name
            )));
        }

        // Queries exclusively reading SQLite system catalogs (`sqlite_master`, `sqlite_schema`,
        // `pragma_*`) execute on the zero-row SQLite stub for full tool compatibility.
        if let Ok(tables) = crate::federated::doris_sql::extract_referenced_tables(sql)
            && !tables.is_empty()
            && tables.iter().all(|t| {
                let l = t.to_ascii_lowercase();
                l.starts_with("sqlite_") || l.starts_with("pragma_")
            })
        {
            self.sqlite_queries.fetch_add(1, Ordering::Relaxed);
            return self.readers.query(sql.to_string(), params).await;
        }

        let res = fed.execute_query(sql, &params).await?;
        self.olap_queries.fetch_add(1, Ordering::Relaxed);
        Ok(res)
    }

    async fn handle_admin(
        &self,
        cmd: AdminCommand,
        active_connections: Option<u64>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        match cmd {
            AdminCommand::ShowRustSqlStatus => {
                let (batches, ops) = self.writer.stats_snapshot();
                let mut rows = vec![
                    vec![
                        SqlValue::Text("database".into()),
                        SqlValue::Text(self.name.clone()),
                    ],
                    vec![
                        SqlValue::Text("sqlite_queries".into()),
                        SqlValue::Integer(self.sqlite_queries.load(Ordering::Relaxed) as i64),
                    ],
                    vec![
                        SqlValue::Text("olap_queries".into()),
                        SqlValue::Integer(self.olap_queries.load(Ordering::Relaxed) as i64),
                    ],
                    vec![
                        SqlValue::Text("write_batches".into()),
                        SqlValue::Integer(batches as i64),
                    ],
                    vec![
                        SqlValue::Text("write_ops".into()),
                        SqlValue::Integer(ops as i64),
                    ],
                    vec![
                        SqlValue::Text("columnar_cache_bytes".into()),
                        SqlValue::Integer(self.columnar.cache_used_bytes() as i64),
                    ],
                ];
                if let Some(conns) = active_connections {
                    rows.insert(
                        0,
                        vec![
                            SqlValue::Text("active_connections".into()),
                            SqlValue::Integer(conns as i64),
                        ],
                    );
                }
                Ok(QueryResult::Rows {
                    columns: vec![
                        ColumnMeta::new("metric", "TEXT"),
                        ColumnMeta::new("value", "TEXT"),
                    ],
                    rows,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
            AdminCommand::ShowRustSqlTables => {
                let stats = self.columnar.table_stats();
                let rows = stats
                    .into_iter()
                    .map(|t| {
                        vec![
                            SqlValue::Text(t.table_name),
                            SqlValue::Integer(t.total_rows as i64),
                            SqlValue::Integer(t.segments as i64),
                            SqlValue::Integer(t.delta_rows as i64),
                            SqlValue::Integer(t.deleted_rows as i64),
                            SqlValue::Text(t.dirty_columns.join(",")),
                            SqlValue::Integer(if t.columnar_ready { 1 } else { 0 }),
                            SqlValue::Integer(t.committed_seq as i64),
                            SqlValue::Integer(t.flushed_seq as i64),
                        ]
                    })
                    .collect();
                Ok(QueryResult::Rows {
                    columns: vec![
                        ColumnMeta::new("table_name", "TEXT"),
                        ColumnMeta::new("total_rows", "INTEGER"),
                        ColumnMeta::new("segments", "INTEGER"),
                        ColumnMeta::new("delta_rows", "INTEGER"),
                        ColumnMeta::new("deleted_rows", "INTEGER"),
                        ColumnMeta::new("dirty_columns", "TEXT"),
                        ColumnMeta::new("columnar_ready", "INTEGER"),
                        ColumnMeta::new("committed_seq", "INTEGER"),
                        ColumnMeta::new("flushed_seq", "INTEGER"),
                    ],
                    rows,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
            AdminCommand::ShowRustSqlCluster => Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("metric", "TEXT"),
                    ColumnMeta::new("value", "TEXT"),
                ],
                rows: vec![
                    vec![
                        SqlValue::Text("mode".into()),
                        SqlValue::Text("standalone".into()),
                    ],
                    vec![
                        SqlValue::Text("state".into()),
                        SqlValue::Text("Standalone".into()),
                    ],
                ],
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            }),
            AdminCommand::ShowRustSqlDatabases => Ok(QueryResult::Rows {
                columns: vec![ColumnMeta::new("database", "TEXT")],
                rows: vec![vec![SqlValue::Text(self.name.clone())]],
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            }),
            AdminCommand::ShowRustSqlUpstreams => Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("name", "TEXT"),
                    ColumnMeta::new("kind", "TEXT"),
                    ColumnMeta::new("host", "TEXT"),
                    ColumnMeta::new("port", "INTEGER"),
                    ColumnMeta::new("username", "TEXT"),
                    ColumnMeta::new("tls", "INTEGER"),
                    ColumnMeta::new("max_pool_size", "INTEGER"),
                    ColumnMeta::new("connect_timeout_ms", "INTEGER"),
                    ColumnMeta::new("query_timeout_ms", "INTEGER"),
                    ColumnMeta::new("cos_enabled", "INTEGER"),
                ],
                rows: Vec::new(),
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            }),
            AdminCommand::ShowRustSqlCdc => {
                let st = self.cdc_status().await?;
                let metrics = self.cdc_metrics();
                Ok(QueryResult::Rows {
                    columns: vec![
                        ColumnMeta::new("metric", "TEXT"),
                        ColumnMeta::new("value", "TEXT"),
                    ],
                    rows: vec![
                        vec![
                            SqlValue::Text("enabled".into()),
                            SqlValue::Text(if st.enabled { "true" } else { "false" }.into()),
                        ],
                        vec![
                            SqlValue::Text("db_uuid".into()),
                            SqlValue::Text(st.db_uuid),
                        ],
                        vec![
                            SqlValue::Text("min_event_id".into()),
                            SqlValue::Integer(st.min_event_id as i64),
                        ],
                        vec![
                            SqlValue::Text("latest_event_id".into()),
                            SqlValue::Integer(st.latest_event_id as i64),
                        ],
                        vec![
                            SqlValue::Text("pruned_through_id".into()),
                            SqlValue::Integer(st.pruned_through_id as i64),
                        ],
                        vec![
                            SqlValue::Text("committed_seq".into()),
                            SqlValue::Integer(st.committed_seq as i64),
                        ],
                        vec![
                            SqlValue::Text("retention_secs".into()),
                            SqlValue::Integer(st.retention_secs as i64),
                        ],
                        vec![
                            SqlValue::Text("max_events".into()),
                            SqlValue::Integer(self.cdc_cfg.max_events as i64),
                        ],
                        vec![
                            SqlValue::Text("max_bytes".into()),
                            SqlValue::Integer(self.cdc_cfg.max_bytes as i64),
                        ],
                        vec![
                            SqlValue::Text("compress_sealed".into()),
                            SqlValue::Text(
                                if self.cdc_cfg.compress_sealed {
                                    "true"
                                } else {
                                    "false"
                                }
                                .into(),
                            ),
                        ],
                        vec![
                            SqlValue::Text("retained_events".into()),
                            SqlValue::Integer(metrics.retained_events as i64),
                        ],
                        vec![
                            SqlValue::Text("disk_bytes".into()),
                            SqlValue::Integer(metrics.disk_bytes as i64),
                        ],
                        vec![
                            SqlValue::Text("raw_bytes".into()),
                            SqlValue::Integer(metrics.raw_bytes as i64),
                        ],
                        vec![
                            SqlValue::Text("segment_count".into()),
                            SqlValue::Integer(metrics.segment_count as i64),
                        ],
                        vec![
                            SqlValue::Text("compressed_segments".into()),
                            SqlValue::Integer(metrics.compressed_segments as i64),
                        ],
                        vec![
                            SqlValue::Text("oldest_event_age_secs".into()),
                            SqlValue::Integer(metrics.oldest_event_age_secs as i64),
                        ],
                    ],
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
            AdminCommand::OptimizeTable { table, order_by } => {
                // Fence preceding writes so their deltas are visible, then run heavy Parquet
                // compaction off the single SQLite writer thread so OLTP writes never stall.
                self.writer.flush_fence().await?;
                let columnar = Arc::clone(&self.columnar);
                tokio::task::spawn_blocking(move || {
                    columnar.optimize_with_order_by(table.as_deref(), order_by)
                })
                .await
                .map_err(|e| {
                    RustSqlError::Internal(format!("optimize task join error: {e}"))
                })??;
                Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: EngineKind::Olap,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
        }
    }

    pub fn stats(&self) -> DatabaseStats {
        let (write_batches, write_ops) = self.writer.stats_snapshot();
        DatabaseStats {
            name: self.name.clone(),
            sqlite_queries: self.sqlite_queries.load(Ordering::Relaxed),
            olap_queries: self.olap_queries.load(Ordering::Relaxed),
            write_batches,
            write_ops,
            tables: self.columnar.table_stats(),
        }
    }

    pub async fn shutdown(&self) {
        if let Some(ref fed) = self.federated {
            fed.shutdown().await;
        }
        {
            let (lock, cv) = &*self.stop_signal;
            let mut stopped = lock.lock().unwrap_or_else(|p| p.into_inner());
            *stopped = true;
            cv.notify_all();
        }
        let handle = self.bg_handle.lock().take();
        if let Some(handle) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
        self.writer.shutdown().await;
        let db_path = self.db_path.clone();
        let sqlite_cfg = self.sqlite_cfg.clone();
        let _ = tokio::task::spawn_blocking(move || {
            checkpoint_wal_on_shutdown(&db_path, &sqlite_cfg);
        })
        .await;
    }
}

/// Manages all databases stored under `config.server.data_dir`.
pub struct DatabaseManager {
    cfg: Config,
    /// Dynamic RBAC / RLS / CLS security catalog persisted in `<data_dir>/.security/security.db`.
    security: Arc<SecurityManager>,
    /// Single process-wide columnar hot-cache budget shared across every managed database
    /// so `columnar.cache_memory_mb` bounds total server RAM regardless of database count.
    columnar_budget: Arc<SegmentCacheBudget>,
    /// Single process-wide DataFusion operator memory pool shared across every managed database
    /// so concurrent multi-DB OLAP queries honor `olap.memory_limit_mb` globally.
    olap_memory_pool: Arc<dyn MemoryPool>,
    dbs: RwLock<HashMap<String, Arc<Database>>>,
    /// Serializes async CREATE/DROP DATABASE lifecycle operations without holding `dbs.write()`
    /// across blocking disk I/O or leaving a TOCTOU window between shutdown and directory removal.
    lifecycle_lock: tokio::sync::Mutex<()>,
    active_connections: AtomicU64,
}

impl DatabaseManager {
    pub fn open(cfg: Config) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.server.data_dir)?;
        let security = SecurityManager::open(&cfg.server.data_dir, &cfg.users)?;
        let columnar_budget = SegmentCacheBudget::new(cfg.columnar.cache_memory_mb);
        let olap_memory_pool = OlapEngine::build_memory_pool(cfg.olap.memory_limit_mb);
        let mgr = Arc::new(Self {
            cfg,
            security,
            columnar_budget,
            olap_memory_pool,
            dbs: RwLock::new(HashMap::new()),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            active_connections: AtomicU64::new(0),
        });

        // Discover existing databases in data_dir
        if let Ok(entries) = std::fs::read_dir(&mgr.cfg.server.data_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    if path.join("main.db").exists()
                        && let Err(e) = mgr.get_or_create_db(name)
                    {
                        warn!("failed to open database '{name}': {e}");
                    }
                }
            }
        }

        // Always ensure default database exists
        let default_db = mgr.cfg.server.default_database.clone();
        mgr.get_or_create_db(&default_db)?;

        Ok(mgr)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn security(&self) -> &Arc<SecurityManager> {
        &self.security
    }

    pub fn inc_connections(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_connections(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn list_databases(&self) -> Vec<String> {
        let mut names: Vec<String> = self.dbs.read().keys().cloned().collect();
        names.sort();
        names
    }

    pub fn get_db(&self, name: &str) -> Result<Arc<Database>> {
        let key = sanitize_db_name(name)?;
        self.dbs
            .read()
            .get(&key)
            .cloned()
            .ok_or(RustSqlError::DatabaseNotFound(key))
    }

    pub fn get_or_create_db(&self, name: &str) -> Result<Arc<Database>> {
        let key = sanitize_db_name(name)?;
        if let Some(db) = self.dbs.read().get(&key) {
            return Ok(Arc::clone(db));
        }
        let mut guard = self.dbs.write();
        if let Some(db) = guard.get(&key) {
            return Ok(Arc::clone(db));
        }
        let db_dir = self.cfg.server.data_dir.join(&key);
        let db = Database::open_with_shared_resources(
            key.clone(),
            db_dir,
            &self.cfg,
            Arc::clone(&self.columnar_budget),
            Arc::clone(&self.olap_memory_pool),
        )?;
        guard.insert(key, Arc::clone(&db));
        Ok(db)
    }

    /// Create or open a database asynchronously off Tokio worker threads without holding
    /// the global `dbs` lock across blocking SQLite/Parquet initialization I/O.
    pub async fn create_database(&self, name: &str, if_not_exists: bool) -> Result<Arc<Database>> {
        let key = sanitize_db_name(name)?;
        let _lifecycle = self.lifecycle_lock.lock().await;
        if let Some(existing) = self.dbs.read().get(&key).cloned() {
            if if_not_exists {
                return Ok(existing);
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("database '{key}' already exists"),
            });
        }
        let db_dir = self.cfg.server.data_dir.join(&key);
        let cfg = self.cfg.clone();
        let key_open = key.clone();
        let columnar_budget = Arc::clone(&self.columnar_budget);
        let olap_memory_pool = Arc::clone(&self.olap_memory_pool);
        let db = tokio::task::spawn_blocking(move || {
            Database::open_with_shared_resources(
                key_open,
                db_dir,
                &cfg,
                columnar_budget,
                olap_memory_pool,
            )
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("create_database join error: {e}")))??;
        self.dbs.write().insert(key, Arc::clone(&db));
        Ok(db)
    }

    /// Create a dedicated Doris Federated Read-Only Cache database (`TYPE DORIS_CACHE`).
    pub async fn create_federated_database(
        &self,
        name: &str,
        if_not_exists: bool,
        options: FederatedDbOptions,
    ) -> Result<Arc<Database>> {
        self.create_federated_database_internal(name, if_not_exists, options, None)
            .await
    }

    /// Create a federated database with an explicit `DorisUpstream` implementation (for tests).
    pub async fn create_federated_database_with_upstream(
        &self,
        name: &str,
        if_not_exists: bool,
        options: FederatedDbOptions,
        upstream: Arc<dyn DorisUpstream>,
    ) -> Result<Arc<Database>> {
        self.create_federated_database_internal(name, if_not_exists, options, Some(upstream))
            .await
    }

    async fn create_federated_database_internal(
        &self,
        name: &str,
        if_not_exists: bool,
        options: FederatedDbOptions,
        custom_upstream: Option<Arc<dyn DorisUpstream>>,
    ) -> Result<Arc<Database>> {
        let key = sanitize_db_name(name)?;
        options.validate()?;
        let is_voter = self.cfg.cluster.enabled && self.cfg.cluster.role == ClusterRole::Voter;
        let spawn_background = custom_upstream.is_none() && !is_voter;
        // Pre-validate & build the upstream client BEFORE touching disk so invalid env refs,
        // TLS config, or COS settings fail atomically without leaving an orphan DB directory.
        let resolved_upstream: Option<Arc<dyn DorisUpstream>> = if let Some(custom) = custom_upstream
        {
            Some(custom)
        } else if is_voter {
            None
        } else {
            let up_cfg = self.cfg.find_upstream(&options.upstream).ok_or_else(|| {
                RustSqlError::Config(format!(
                    "unknown upstream '{}' (configure [[upstreams]] with name = '{}' in rustsql.toml)",
                    options.upstream, options.upstream
                ))
            })?;
            Some(Arc::new(
                crate::federated::doris_client::MysqlDorisUpstream::from_config(up_cfg)?,
            ))
        };

        let _lifecycle = self.lifecycle_lock.lock().await;
        if let Some(existing) = self.dbs.read().get(&key).cloned() {
            if existing.federated.is_none() {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!("database '{key}' already exists as a local SQLite database"),
                });
            }
            if if_not_exists {
                return Ok(existing);
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("federated database '{key}' already exists"),
            });
        }

        let db_dir = self.cfg.server.data_dir.join(&key);
        let cfg = self.cfg.clone();
        let key_open = key.clone();
        let columnar_budget = Arc::clone(&self.columnar_budget);
        let olap_memory_pool = Arc::clone(&self.olap_memory_pool);
        let db = tokio::task::spawn_blocking(move || -> Result<Arc<Database>> {
            let existed_before = db_dir.exists();
            std::fs::create_dir_all(&db_dir)?;
            let res = (|| -> Result<Arc<Database>> {
                let db_path = db_dir.join("main.db");
                {
                    let conn = open_sqlite_conn(&db_path, &cfg.sqlite, false)?;
                    crate::federated::init_federated_meta_schema(&conn)?;
                    crate::federated::catalog::save_db_options(&conn, &options)?;
                }
                Database::open_with_shared_resources_and_upstream(
                    key_open,
                    db_dir.clone(),
                    &cfg,
                    columnar_budget,
                    olap_memory_pool,
                    resolved_upstream,
                    spawn_background,
                )
            })();
            if res.is_err() && !existed_before {
                let _ = std::fs::remove_dir_all(&db_dir);
            }
            res
        })
        .await
        .map_err(|e| {
            RustSqlError::Internal(format!("create_federated_database join error: {e}"))
        })??;
        self.dbs.write().insert(key, Arc::clone(&db));
        Ok(db)
    }

    /// Require that `db_name` exists and is a `TYPE DORIS_CACHE` federated database.
    pub fn get_federated_db(&self, db_name: &str) -> Result<Arc<DorisFederatedDatabase>> {
        let db = self.get_db(db_name)?;
        db.federated.clone().ok_or_else(|| {
            RustSqlError::Protocol(format!(
                "database '{}' is a local SQLite database, not a DORIS_CACHE federated database",
                db.name
            ))
        })
    }

    /// Deterministically apply a replicated `ADD TABLE` entry (used by OpenRaft state machine).
    pub fn apply_replicated_federated_add_table(
        &self,
        db_name: &str,
        entry: FederatedTableEntry,
        if_not_exists: bool,
    ) -> Result<QueryResult> {
        let fed = self.get_federated_db(db_name)?;
        fed.apply_add_table_entry(entry, if_not_exists)
    }

    async fn execute_federated_admin_command(
        &self,
        current_db: &str,
        cmd: FederatedAdminCommand,
        visible_filter: Option<(&crate::security::SecuritySnapshot, &str)>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        match cmd {
            FederatedAdminCommand::CreateFederatedDatabase {
                db_name,
                if_not_exists,
                options,
            } => {
                self.create_federated_database(&db_name, if_not_exists, options)
                    .await?;
                Ok(QueryResult::Exec {
                    rows_affected: 1,
                    last_insert_rowid: 0,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                })
            }
            FederatedAdminCommand::AlterFederatedDatabase { db_name, kv } => {
                let fed = self.get_federated_db(&db_name)?;
                fed.apply_alter_db_options(&kv)
            }
            FederatedAdminCommand::AddFederatedTable {
                db_name,
                local_table,
                src_db,
                src_table,
                options,
                if_not_exists,
            } => {
                let fed = self.get_federated_db(&db_name)?;
                fed.add_table(local_table, src_db, src_table, options, if_not_exists)
                    .await
            }
            FederatedAdminCommand::AlterFederatedTable {
                db_name,
                local_table,
                kv,
            } => {
                let fed = self.get_federated_db(&db_name)?;
                fed.apply_alter_table_options(&local_table, &kv)
            }
            FederatedAdminCommand::DropFederatedTable {
                db_name,
                local_table,
                if_exists,
            } => {
                let fed = self.get_federated_db(&db_name)?;
                fed.apply_drop_table(&local_table, if_exists)
            }
            FederatedAdminCommand::RefreshSchema {
                db_name,
                local_table,
            } => {
                let (target, tbl) =
                    self.resolve_federated_db_or_table(current_db, db_name, local_table);
                let fed = self.get_federated_db(&target)?;
                fed.cmd_refresh_schema(tbl.as_deref()).await
            }
            FederatedAdminCommand::RefreshVersion {
                db_name,
                local_table,
            } => {
                let (target, tbl) =
                    self.resolve_federated_db_or_table(current_db, db_name, local_table);
                let fed = self.get_federated_db(&target)?;
                fed.cmd_refresh_version(tbl.as_deref()).await
            }
            FederatedAdminCommand::WarmupTable {
                db_name,
                local_table,
                partitions,
                latest_days,
            } => {
                let target = db_name.as_deref().unwrap_or(current_db);
                let fed = self.get_federated_db(target)?;
                let parts_opt = if partitions.is_empty() {
                    None
                } else {
                    Some(partitions.as_slice())
                };
                fed.cmd_warmup_table(&local_table, parts_opt, latest_days)
                    .await
            }
            FederatedAdminCommand::EvictCache {
                db_name,
                local_table,
                partitions,
            } => {
                let (target, tbl) =
                    self.resolve_federated_db_or_table(current_db, db_name, local_table);
                let fed = self.get_federated_db(&target)?;
                let parts_opt = if partitions.is_empty() {
                    None
                } else {
                    Some(partitions.as_slice())
                };
                fed.cmd_evict_cache(tbl.as_deref(), parts_opt)
            }
            FederatedAdminCommand::ShowStatus => {
                let fed = self.get_federated_db(current_db)?;
                Ok(fed.cmd_show_status())
            }
            FederatedAdminCommand::ShowTables => {
                let fed = self.get_federated_db(current_db)?;
                Ok(match visible_filter {
                    Some((snap, user)) => {
                        fed.cmd_show_tables(|t| snap.is_table_visible(user, current_db, t))
                    }
                    None => fed.cmd_show_tables(|_| true),
                })
            }
            FederatedAdminCommand::ShowPartitions {
                db_name,
                local_table,
            } => {
                let target = db_name.as_deref().unwrap_or(current_db);
                let fed = self.get_federated_db(target)?;
                if let Some((snap, user)) = visible_filter
                    && !snap.is_table_visible(user, target, &local_table)
                {
                    return Err(RustSqlError::Permission(format!(
                        "permission denied: user '{user}' lacks SELECT privilege on '{target}.{local_table}'"
                    )));
                }
                fed.cmd_show_partitions(&local_table)
            }
        }
    }

    pub async fn drop_database(&self, name: &str) -> Result<()> {
        let key = sanitize_db_name(name)?;
        let _lifecycle = self.lifecycle_lock.lock().await;
        let removed = self.dbs.write().remove(&key);
        if let Some(db) = removed {
            db.shutdown().await;
            let db_dir = self.cfg.server.data_dir.join(&key);
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                if db_dir.exists() {
                    std::fs::remove_dir_all(db_dir)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| RustSqlError::Internal(format!("drop_database join error: {e}")))??;
            Ok(())
        } else {
            Err(RustSqlError::DatabaseNotFound(key))
        }
    }

    pub fn is_session_in_tx(&self, db_name: &str, session_id: u64) -> bool {
        self.get_db(db_name)
            .map(|db| db.writer.is_session_in_tx(session_id))
            .unwrap_or(false)
    }

    pub async fn execute(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        if parse_cluster_admin_sql(sql).is_some() {
            return Err(RustSqlError::Cluster(
                "cluster mode is not enabled (set [cluster] enabled = true in config)".to_string(),
            ));
        }

        if is_federated_sql(sql)
            && let Some(fed_cmd) = parse_federated_admin_sql(sql)?
        {
            return self
                .execute_federated_admin_command(db_name, fed_cmd, None)
                .await;
        }

        // Handle CREATE DATABASE / DROP DATABASE at manager level
        if let Some(cmd) = parse_db_admin_sql(sql) {
            let start = Instant::now();
            match cmd {
                DbAdminCommand::CreateDatabase {
                    target,
                    if_not_exists,
                } => {
                    self.create_database(&target, if_not_exists).await?;
                }
                DbAdminCommand::DropDatabase { target, if_exists } => {
                    match self.drop_database(&target).await {
                        Ok(()) => {}
                        Err(RustSqlError::DatabaseNotFound(_)) if if_exists => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            return Ok(QueryResult::Exec {
                rows_affected: 1,
                last_insert_rowid: 0,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }

        let db = self.get_db(db_name)?;
        if matches!(
            route_sql(sql, &params, hint, false, &db.columnar, 0),
            RouteDecision::Admin(AdminCommand::ShowRustSqlUpstreams)
        ) {
            return Ok(self.build_upstreams_result());
        }
        if matches!(
            route_sql(sql, &params, hint, false, &db.columnar, 0),
            RouteDecision::Admin(AdminCommand::ShowRustSqlDatabases)
        ) {
            let start = Instant::now();
            let rows = self
                .list_databases()
                .into_iter()
                .map(|d| vec![SqlValue::Text(d)])
                .collect();
            return Ok(QueryResult::Rows {
                columns: vec![ColumnMeta::new("database", "TEXT")],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }
        let active = self.active_connections.load(Ordering::Relaxed);
        db.execute(session_id, sql, params, hint, Some(active))
            .await
    }

    /// Inspect live database schemas/views/columns and list any orphan governance grants or policies.
    pub fn find_orphan_security_policies(&self) -> Vec<crate::security::OrphanPolicyEntry> {
        use crate::security::rewrite::DbSchemaProvider;
        self.security.find_orphan_policies(|db_name, obj_name| {
            let Ok(db) = self.get_db(db_name) else {
                return (false, None);
            };
            if obj_name.is_empty() {
                return (true, None);
            }
            let obj_l = obj_name.to_ascii_lowercase();
            let cols = db
                .columnar
                .table_columns(&obj_l)
                .or_else(|| db.columnar.view_columns(&obj_l))
                .or_else(|| {
                    if db.columnar.view_definition(&obj_l).is_some() {
                        Some(Vec::new())
                    } else {
                        None
                    }
                });
            (true, cols)
        })
    }

    /// Purge all orphan governance grants and row/column policies whose target objects no longer exist.
    pub fn purge_orphan_security_policies(&self, log_index: Option<u64>) -> Result<u64> {
        let orphans = self.find_orphan_security_policies();
        self.security.purge_orphan_policies(log_index, &orphans)
    }

    /// Execute SQL under the authenticated/effective session identity, enforcing dynamic
    /// security management DDL, table/view RBAC, view OLAP expansion, row-level security (RLS),
    /// column-level deny/masking (CLS), and `CURRENT_USER()`/`CURRENT_ATTR()` folding.
    pub async fn execute_for_user(
        &self,
        db_name: &str,
        session_id: u64,
        auth: &SessionAuthContext,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        if let Some(canonical_sql) = crate::security::admin::prepare_self_password_change_sql(
            &self.security,
            auth,
            sql,
        )? {
            if self.is_session_in_tx(db_name, session_id) {
                return Err(RustSqlError::Protocol(
                    "cannot execute ALTER CURRENT USER inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            let res = self
                .security
                .apply_local_canonical_mutation(db_name, &canonical_sql)?;
            self.security.record_audit(
                "PASSWORD_CHANGE",
                "local",
                &auth.auth_user,
                &auth.effective_user,
                db_name,
                &auth.auth_user,
                "OK",
                "ALTER CURRENT USER IDENTIFIED BY '***'",
            );
            return Ok(res);
        }

        if let Some(is_purge) = crate::security::admin::parse_orphan_policies_command(sql) {
            if !self.security.snapshot().is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for security management statements",
                    auth.effective_user
                )));
            }
            let start = Instant::now();
            if is_purge {
                if self.is_session_in_tx(db_name, session_id) {
                    return Err(RustSqlError::Protocol(
                        "cannot execute PURGE RUSTSQL ORPHAN POLICIES inside an active transaction; COMMIT or ROLLBACK first"
                            .to_string(),
                    ));
                }
                let removed = self.purge_orphan_security_policies(None)?;
                self.security.record_audit(
                    "ADMIN_SQL",
                    "local",
                    &auth.auth_user,
                    &auth.effective_user,
                    db_name,
                    "orphan_policies",
                    "OK",
                    &format!("PURGE RUSTSQL ORPHAN POLICIES (removed={removed})"),
                );
                return Ok(QueryResult::Exec {
                    rows_affected: removed,
                    last_insert_rowid: 0,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                });
            }
            let orphans = self.find_orphan_security_policies();
            return Ok(crate::security::admin::format_orphan_policies_result(
                orphans, start,
            ));
        }

        if crate::security::admin::is_security_admin_sql(sql) {
            if self.is_session_in_tx(db_name, session_id) {
                return Err(RustSqlError::Protocol(
                    "cannot execute security management statements inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            if let Some(res) =
                self.security
                    .try_execute_admin_sql(&auth.effective_user, db_name, sql)?
            {
                return Ok(res);
            }
        }

        if parse_cluster_admin_sql(sql).is_some() || parse_db_admin_sql(sql).is_some() {
            return self.execute(db_name, session_id, sql, params, hint).await;
        }

        let snap = self.security.snapshot();
        if is_federated_sql(sql) {
            let lead_show = crate::sqlite_util::strip_leading_comments(sql)
                .trim_start()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("SHOW"));
            if !lead_show && !snap.is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for federated database management",
                    auth.effective_user
                )));
            }
            let fed_cmd = parse_federated_admin_sql(sql)?;
            if let Some(cmd) = fed_cmd {
                if cmd.is_read_only() {
                    let target_db = cmd.explicit_db_name().unwrap_or(db_name);
                    if !snap.can_access_db(&auth.effective_user, target_db) {
                        return Err(RustSqlError::Permission(format!(
                            "user '{}' cannot access database '{target_db}'",
                            auth.effective_user
                        )));
                    }
                    return self
                        .execute_federated_admin_command(
                            db_name,
                            cmd,
                            Some((&snap, &auth.effective_user)),
                        )
                        .await;
                }
                if !snap.is_admin(&auth.effective_user) {
                    return Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for federated database management",
                        auth.effective_user
                    )));
                }
                if self.is_session_in_tx(db_name, session_id) {
                    return Err(RustSqlError::Protocol(
                        "cannot execute federated DDL or cache commands inside an active transaction; COMMIT or ROLLBACK first"
                            .to_string(),
                    ));
                }
                let effective_target = match &cmd {
                    FederatedAdminCommand::RefreshSchema {
                        db_name: d,
                        local_table: t,
                    }
                    | FederatedAdminCommand::RefreshVersion {
                        db_name: d,
                        local_table: t,
                    }
                    | FederatedAdminCommand::EvictCache {
                        db_name: d,
                        local_table: t,
                        ..
                    } => Some(
                        self.resolve_federated_db_or_table(db_name, d.clone(), t.clone())
                            .0,
                    ),
                    _ => cmd.explicit_db_name().map(str::to_string),
                };
                if let Some(ref target_db) = effective_target
                    && !snap.can_access_db(&auth.effective_user, target_db)
                {
                    return Err(RustSqlError::Permission(format!(
                        "user '{}' cannot access database '{target_db}'",
                        auth.effective_user
                    )));
                }
                let res = self
                    .execute_federated_admin_command(db_name, cmd, None)
                    .await?;
                self.security.record_audit(
                    "FEDERATED_ADMIN",
                    "local",
                    &auth.auth_user,
                    &auth.effective_user,
                    db_name,
                    "federated",
                    "OK",
                    &rustsql_common::truncate_sql_for_log(sql, 256),
                );
                return Ok(res);
            }
        }

        if !snap.can_access_db(&auth.effective_user, db_name) {
            return Err(RustSqlError::Permission(format!(
                "user '{}' cannot access database '{db_name}'",
                auth.effective_user
            )));
        }

        let db = self.get_db(db_name)?;

        if matches!(
            route_sql(sql, &params, hint, false, &db.columnar, 0),
            RouteDecision::Admin(AdminCommand::ShowRustSqlUpstreams)
        ) {
            if !snap.is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for SHOW RUSTSQL UPSTREAMS",
                    auth.effective_user
                )));
            }
            return Ok(self.build_upstreams_result());
        }

        if matches!(
            route_sql(sql, &params, hint, false, &db.columnar, 0),
            RouteDecision::Admin(AdminCommand::ShowRustSqlDatabases)
        ) {
            let start = Instant::now();
            let rows = self
                .list_databases()
                .into_iter()
                .filter(|d| snap.can_access_db(&auth.effective_user, d))
                .map(|d| vec![SqlValue::Text(d)])
                .collect();
            return Ok(QueryResult::Rows {
                columns: vec![ColumnMeta::new("database", "TEXT")],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }

        let governed_sql = govern_and_rewrite_sql(&snap, auth, db_name, sql, db.columnar.as_ref())?;
        let active = self.active_connections.load(Ordering::Relaxed);
        let mut res = db
            .execute(session_id, &governed_sql, params, hint, Some(active))
            .await?;

        if matches!(
            route_sql(sql, &QueryParams::None, hint, false, &db.columnar, 0),
            RouteDecision::Admin(AdminCommand::ShowRustSqlTables)
        ) && let QueryResult::Rows { ref mut rows, .. } = res
        {
            rows.retain(|r| {
                r.first()
                    .and_then(|v| v.as_str())
                    .is_some_and(|tbl| snap.is_table_visible(&auth.effective_user, db_name, tbl))
            });
        }

        Ok(res)
    }

    pub async fn prepare_param_count(&self, db_name: &str, sql: &str) -> Result<u32> {
        let db = self.get_db(db_name)?;
        db.readers.prepare_param_count(sql.to_string()).await
    }

    pub async fn prepare_stmt_info(&self, db_name: &str, sql: &str) -> Result<(u32, Vec<ColumnMeta>)> {
        let db = self.get_db(db_name)?;
        db.readers.prepare_stmt_info(sql.to_string()).await
    }

    /// Governance-enforced `PREPARE`: validates table RBAC / `DENY` columns and rewrites
    /// RLS/CLS/views BEFORE invoking SQLite `prepare` so unauthorized tables or hidden column
    /// metadata can never be probed through prepared statements.
    pub async fn prepare_for_user(
        &self,
        db_name: &str,
        auth: &SessionAuthContext,
        sql: &str,
    ) -> Result<(u32, Vec<ColumnMeta>)> {
        if crate::security::admin::is_security_admin_sql(sql)
            || crate::security::admin::is_self_password_change_sql(sql)
            || crate::security::admin::parse_session_auth_command(sql).is_some()
            || is_federated_sql(sql)
        {
            return Err(RustSqlError::Protocol(
                "security, federated, or session authorization statements cannot be prepared"
                    .to_string(),
            ));
        }
        let snap = self.security.snapshot();
        if !snap.user(&auth.effective_user).is_some_and(|u| u.enabled) {
            return Err(RustSqlError::Permission(format!(
                "user '{}' is disabled or no longer exists",
                auth.effective_user
            )));
        }
        if !snap.can_access_db(&auth.effective_user, db_name) {
            return Err(RustSqlError::Permission(format!(
                "user '{}' cannot access database '{db_name}'",
                auth.effective_user
            )));
        }
        let db = self.get_db(db_name)?;
        let governed_sql = govern_and_rewrite_sql(&snap, auth, db_name, sql, db.columnar.as_ref())?;
        match db.readers.prepare_stmt_info(governed_sql.as_ref().to_string()).await {
            Ok(info) => Ok(info),
            Err(sqlite_err) if db.federated.is_some() => {
                // Federated Doris queries may invoke Doris-native functions not registered in
                // SQLite (e.g. `DATE_TRUNC`, `BITMAP_COUNT`). Fall back to AST-based placeholder
                // and projection inference after RBAC/RLS/CLS governance has already succeeded.
                prepare_federated_fallback(governed_sql.as_ref()).ok_or(sqlite_err)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn dump_database_tempfile(&self, db_name: &str) -> Result<TempDumpFile> {
        let db = self.get_db(db_name)?;
        db.readers.dump_sqlite_to_tempfile().await
    }

    pub async fn dump_database_bytes(&self, db_name: &str) -> Result<Vec<u8>> {
        let db = self.get_db(db_name)?;
        db.readers.dump_sqlite_bytes().await
    }

    /// Export consistent SQLite binary snapshots of every managed database for Raft snapshotting.
    pub async fn export_all_databases_for_snapshot(&self) -> Result<Vec<(String, TempDumpFile)>> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let names = self.list_databases();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let db = self.get_db(&name)?;
            let dump = db.readers.dump_sqlite_to_tempfile().await?;
            out.push((name, dump));
        }
        Ok(out)
    }

    /// Atomically replace all local databases from an incoming Raft snapshot.
    /// Shuts down existing DB handles, clears stale WAL/SHM/columnar artifacts, copies each
    /// snapshot `main.db` into place, and reopens all databases (rebuilding columnar on data nodes).
    pub async fn replace_all_databases_from_snapshot(
        &self,
        snapshot_dbs: Vec<(String, PathBuf)>,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let old_dbs: Vec<(String, Arc<Database>)> = {
            let mut guard = self.dbs.write();
            guard.drain().collect()
        };
        for (_, db) in old_dbs {
            db.shutdown().await;
        }

        let data_dir = self.cfg.server.data_dir.clone();
        let keep_names: std::collections::HashSet<String> = snapshot_dbs
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .collect();

        // Remove stale database directories no longer present in the snapshot (preserving `.cluster`, `.spill`, etc.)
        let data_dir_clean = data_dir.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            if let Ok(entries) = std::fs::read_dir(&data_dir_clean) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    if !keep_names.contains(&name.to_ascii_lowercase()) {
                        let _ = std::fs::remove_dir_all(&path);
                    }
                }
            }
            for (name, src_path) in snapshot_dbs {
                let db_dir = data_dir_clean.join(&name);
                std::fs::create_dir_all(&db_dir)?;
                let main_path = db_dir.join("main.db");
                let tmp_path = db_dir.join("main.db.snap.tmp");
                let _ = std::fs::remove_file(&tmp_path);
                let _ = std::fs::remove_file(db_dir.join("main.db-wal"));
                let _ = std::fs::remove_file(db_dir.join("main.db-shm"));
                let columnar_dir = db_dir.join("columnar");
                if columnar_dir.exists() {
                    let _ = std::fs::remove_dir_all(&columnar_dir);
                }
                let cdc_dir = db_dir.join("cdc");
                if cdc_dir.exists() {
                    let _ = std::fs::remove_dir_all(&cdc_dir);
                }
                let cache_dir = db_dir.join("cache");
                if cache_dir.exists() {
                    let _ = std::fs::remove_dir_all(&cache_dir);
                }
                if let Err(e) = std::fs::copy(&src_path, &tmp_path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                let f = std::fs::File::open(&tmp_path)?;
                f.sync_all()?;
                drop(f);
                if let Err(e) = std::fs::rename(&tmp_path, &main_path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("snapshot replace join error: {e}")))??;

        // Reopen all restored databases (and ensure default_database exists if snapshot was empty)
        let cfg = self.cfg.clone();
        let columnar_budget = Arc::clone(&self.columnar_budget);
        let olap_memory_pool = Arc::clone(&self.olap_memory_pool);
        let restored = tokio::task::spawn_blocking(move || -> Result<Vec<(String, Arc<Database>)>> {
            let mut opened = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&data_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') || !path.join("main.db").exists() {
                        continue;
                    }
                    let key = sanitize_db_name(name)?;
                    let db = Database::open_with_shared_resources(
                        key.clone(),
                        path,
                        &cfg,
                        Arc::clone(&columnar_budget),
                        Arc::clone(&olap_memory_pool),
                    )?;
                    opened.push((key, db));
                }
            }
            if opened.is_empty() {
                let def = sanitize_db_name(&cfg.server.default_database)?;
                let db = Database::open_with_shared_resources(
                    def.clone(),
                    data_dir.join(&def),
                    &cfg,
                    Arc::clone(&columnar_budget),
                    Arc::clone(&olap_memory_pool),
                )?;
                opened.push((def, db));
            }
            Ok(opened)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("snapshot reopen join error: {e}")))??;

        let mut guard = self.dbs.write();
        for (k, db) in restored {
            guard.insert(k, db);
        }
        Ok(())
    }

    /// Build redacted summary of configured `[[upstreams]]` profiles (never exposes secrets).
    pub fn build_upstreams_result(&self) -> QueryResult {
        let mut list: Vec<&rustsql_common::UpstreamConfig> = self.cfg.upstreams.iter().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let rows = list
            .into_iter()
            .map(|u| {
                vec![
                    SqlValue::Text(u.name.clone()),
                    SqlValue::Text(u.kind.clone()),
                    SqlValue::Text(u.host.clone()),
                    SqlValue::Integer(u.port as i64),
                    SqlValue::Text(u.username.clone()),
                    SqlValue::Integer(if u.tls { 1 } else { 0 }),
                    SqlValue::Integer(u.max_pool_size as i64),
                    SqlValue::Integer(u.connect_timeout_ms as i64),
                    SqlValue::Integer(u.query_timeout_ms as i64),
                    SqlValue::Integer(if u.cos_export.enabled { 1 } else { 0 }),
                ]
            })
            .collect();
        QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("name", "TEXT"),
                ColumnMeta::new("kind", "TEXT"),
                ColumnMeta::new("host", "TEXT"),
                ColumnMeta::new("port", "INTEGER"),
                ColumnMeta::new("username", "TEXT"),
                ColumnMeta::new("tls", "INTEGER"),
                ColumnMeta::new("max_pool_size", "INTEGER"),
                ColumnMeta::new("connect_timeout_ms", "INTEGER"),
                ColumnMeta::new("query_timeout_ms", "INTEGER"),
                ColumnMeta::new("cos_enabled", "INTEGER"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: 0,
        }
    }

    pub fn active_connections_count(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub fn session_closed(&self, session_id: u64) {
        for db in self.dbs.read().values() {
            db.writer.session_closed(session_id);
        }
    }

    pub fn stats(&self) -> ServerStats {
        let mut dbs: Vec<DatabaseStats> = self.dbs.read().values().map(|d| d.stats()).collect();
        dbs.sort_by(|a, b| a.name.cmp(&b.name));
        ServerStats {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            databases: dbs,
        }
    }

    /// Disambiguate single-identifier `EVICT CACHE <ident>` / `REFRESH DORIS SCHEMA|VERSION <ident>`:
    /// if `<ident>` does not match an existing database name but matches a federated table in
    /// `current_db`, resolve it to `(current_db, Some(ident))`.
    fn resolve_federated_db_or_table(
        &self,
        current_db: &str,
        db_name: Option<String>,
        local_table: Option<String>,
    ) -> (String, Option<String>) {
        match (db_name, local_table) {
            (Some(ident), None) => {
                let ident_l = ident.to_ascii_lowercase();
                if self.dbs.read().contains_key(&ident_l) {
                    (ident, None)
                } else if let Ok(fed) = self.get_federated_db(current_db)
                    && fed.catalog_snapshot().get(&ident).is_some()
                {
                    (current_db.to_string(), Some(ident))
                } else {
                    (ident, None)
                }
            }
            (Some(d), Some(t)) => (d, Some(t)),
            (None, t) => (current_db.to_string(), t),
        }
    }

    pub async fn shutdown(&self) {
        let dbs: Vec<Arc<Database>> = self.dbs.read().values().cloned().collect();
        for db in dbs {
            db.shutdown().await;
        }
    }
}

/// Strict AST check for user VIEW DDL permitted on a read-only `DORIS_CACHE` federated database.
/// Allows ONLY single-statement non-temporary `CREATE VIEW` / `DROP VIEW` on non-reserved names,
/// preventing comment-obfuscated `CREATE /* VIEW */ TABLE`, `CREATE TEMP TABLE`, or multi-statement bypasses.
pub fn is_federated_view_ddl(sql: &str) -> bool {
    use datafusion::sql::sqlparser::ast::{ObjectName, ObjectType, Statement};
    use datafusion::sql::sqlparser::dialect::SQLiteDialect;
    use datafusion::sql::sqlparser::parser::Parser;

    let is_reserved = |name: &ObjectName| -> bool {
        let ident = name
            .0
            .last()
            .and_then(|p| p.as_ident())
            .map(|i| i.value.to_ascii_lowercase())
            .unwrap_or_default();
        ident.is_empty()
            || ident.starts_with("_rustsql_")
            || ident.starts_with("sqlite_")
            || ident == "_latest_snapshot"
    };

    let Ok(stmts) = Parser::parse_sql(&SQLiteDialect {}, sql) else {
        return false;
    };
    if stmts.len() != 1 {
        return false;
    }
    match &stmts[0] {
        Statement::CreateView(cv) if !cv.temporary && !cv.materialized => !is_reserved(&cv.name),
        Statement::Drop {
            object_type: ObjectType::View,
            names,
            ..
        } => !names.is_empty() && names.iter().all(|n| !is_reserved(n)),
        _ => false,
    }
}

/// Strict AST check for read-only `EXPLAIN <SELECT>` (excluding `EXPLAIN ANALYZE` and DML).
fn is_federated_read_only_explain(sql: &str) -> bool {
    use datafusion::sql::sqlparser::ast::Statement;
    use datafusion::sql::sqlparser::dialect::SQLiteDialect;
    use datafusion::sql::sqlparser::parser::Parser;

    let Ok(stmts) = Parser::parse_sql(&SQLiteDialect {}, sql) else {
        return false;
    };
    matches!(
        stmts.as_slice(),
        [Statement::Explain {
            analyze: false,
            statement,
            ..
        }] if matches!(statement.as_ref(), Statement::Query(_))
    )
}

/// Best-effort AST fallback for `PREPARE` on a federated DB when SQLite rejects a Doris-native
/// function (e.g., `DATE_TRUNC`, `BITMAP_COUNT`).
fn prepare_federated_fallback(sql: &str) -> Option<(u32, Vec<ColumnMeta>)> {
    use datafusion::sql::sqlparser::ast::{Expr, SelectItem, SetExpr, Statement, Value, visit_expressions};
    use datafusion::sql::sqlparser::dialect::{MySqlDialect, SQLiteDialect};
    use datafusion::sql::sqlparser::parser::Parser;
    use std::ops::ControlFlow;

    let stmts = Parser::parse_sql(&SQLiteDialect {}, sql)
        .or_else(|_| Parser::parse_sql(&MySqlDialect {}, sql))
        .ok()?;
    if stmts.len() != 1 {
        return None;
    }
    let Statement::Query(q) = &stmts[0] else {
        return None;
    };

    let mut qmark_count = 0u32;
    let mut max_pos = 0u32;
    let _ = visit_expressions(&stmts[0], |e| {
        if let Expr::Value(v) = e
            && let Value::Placeholder(ph) = &v.value
        {
            if ph == "?" {
                qmark_count = qmark_count.saturating_add(1);
            } else if let Some(num) = ph
                .strip_prefix('?')
                .or_else(|| ph.strip_prefix('$'))
                .and_then(|s| s.parse::<u32>().ok())
            {
                max_pos = max_pos.max(num);
            } else {
                qmark_count = qmark_count.saturating_add(1);
            }
        }
        ControlFlow::<()>::Continue(())
    });
    let param_count = max_pos.max(qmark_count);

    let mut cols = Vec::new();
    if let SetExpr::Select(sel) = q.body.as_ref() {
        for (idx, item) in sel.projection.iter().enumerate() {
            let name = match item {
                SelectItem::ExprWithAlias { alias, .. } => alias.value.clone(),
                SelectItem::ExprWithAliases { aliases, .. } => aliases
                    .first()
                    .map(|a| a.value.clone())
                    .unwrap_or_else(|| format!("col_{idx}")),
                SelectItem::UnnamedExpr(Expr::Identifier(id)) => id.value.clone(),
                SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts
                    .last()
                    .map(|i| i.value.clone())
                    .unwrap_or_else(|| format!("col_{idx}")),
                SelectItem::UnnamedExpr(expr) => expr.to_string(),
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => {
                    // Cannot infer wildcard column list without SQLite; bail out to preserve error.
                    return None;
                }
            };
            cols.push(ColumnMeta::new(name, "TEXT"));
        }
    }
    Some((param_count, cols))
}

pub fn sanitize_db_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(RustSqlError::Config(format!(
            "invalid database name '{name}': only [a-zA-Z0-9_-] allowed"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod wal_checkpoint_tests {
    use super::*;
    use crate::sqlite_util::{
        BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES, DEFAULT_JOURNAL_SIZE_LIMIT_BYTES,
        DEFAULT_WAL_AUTOCHECKPOINT_PAGES, set_wal_autocheckpoint,
    };

    #[test]
    fn bg_wal_checkpointer_passive_idle_shrink_and_shutdown_truncate() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("main.db");
        let cfg = SqliteConfig::default();

        // Verify PRAGMA defaults and error handling on invalid mode
        let writer = open_sqlite_conn(&db_path, &cfg, false).unwrap();
        let auto_ckpt: i32 = writer
            .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
            .unwrap();
        let jlimit: i64 = writer
            .query_row("PRAGMA journal_size_limit;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auto_ckpt, DEFAULT_WAL_AUTOCHECKPOINT_PAGES);
        assert_eq!(jlimit, DEFAULT_JOURNAL_SIZE_LIMIT_BYTES);
        set_wal_autocheckpoint(&writer, BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES).unwrap();
        let raised: i32 = writer
            .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raised, BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES);
        assert!(wal_checkpoint(&writer, "INVALID").is_err());

        writer
            .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);")
            .unwrap();
        // Write ~200 KiB of rows so `-wal` grows clearly above small test thresholds.
        let payload = "x".repeat(2048);
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        for i in 0..120i64 {
            writer
                .execute("INSERT INTO t (id, body) VALUES (?1, ?2)", (i, &payload))
                .unwrap();
        }
        writer.execute_batch("COMMIT;").unwrap();

        let wal_path = dir.path().join("main.db-wal");
        let wal_before = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_before > 64 * 1024, "expected >64 KiB WAL, got {wal_before}");

        let mut ckpt = BgWalCheckpointer::new(db_path.clone(), &cfg);
        ckpt.threshold_bytes = 64 * 1024;
        ckpt.idle_bytes = 4 * 1024;
        ckpt.idle_delay = Duration::from_millis(1);
        ckpt.shrink_limit_bytes = 32 * 1024;

        // 1. Burst tick (wal_changed=true, len >= threshold): runs PASSIVE and arms pending_shrink
        let st1 = ckpt.maybe_checkpoint(1).unwrap().expect("expected PASSIVE checkpoint");
        assert!(!st1.busy);
        assert!(st1.log_frames > 0);
        assert_eq!(st1.checkpointed_frames, st1.log_frames);
        assert!(ckpt.pending_shrink);

        // 2. Next idle tick (wal_changed=false): runs TRUNCATE shrink and resets WAL to 0 bytes
        let st2 = ckpt.maybe_checkpoint(1).unwrap().expect("expected shrink tick");
        assert!(!st2.busy);
        assert!(!ckpt.pending_shrink);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);

        // 3. Subsequent idle tick with 0-byte WAL is an O(1) no-op
        assert!(ckpt.maybe_checkpoint(1).unwrap().is_none());

        // 4. Moderate write (between idle_bytes and threshold_bytes): waits for idle_delay then checkpoints
        writer
            .execute("INSERT INTO t (id, body) VALUES (999, ?1)", (&payload,))
            .unwrap();
        assert!(ckpt.maybe_checkpoint(2).unwrap().is_none());
        std::thread::sleep(Duration::from_millis(5));
        let st3 = ckpt.maybe_checkpoint(2).unwrap().expect("expected idle PASSIVE checkpoint");
        assert!(!st3.busy);
        assert!(st3.checkpointed_frames >= 1);
        // Idle again -> no-op
        assert!(ckpt.maybe_checkpoint(2).unwrap().is_none());

        // 5. Shutdown helper truncates remaining WAL cleanly
        writer
            .execute("INSERT INTO t (id, body) VALUES (1000, ?1)", (&payload,))
            .unwrap();
        assert!(std::fs::metadata(&wal_path).unwrap().len() > 0);
        drop(writer);
        checkpoint_wal_on_shutdown(&db_path, &cfg);
        assert_eq!(
            std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0),
            0
        );
    }

    #[tokio::test]
    async fn database_manager_shares_global_columnar_budget_and_olap_memory_pool() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.cache_memory_mb = 1;
        cfg.columnar.flush_max_rows = 4096;
        cfg.olap.memory_limit_mb = 256;
        cfg.olap.min_rows_for_olap = 1;

        let mgr = DatabaseManager::open(cfg).unwrap();
        let db1 = mgr.get_db("default").unwrap();
        let db2 = mgr.create_database("analytics_b", false).await.unwrap();
        let db3 = mgr.get_or_create_db("analytics_c").unwrap();

        // All managed databases must share the exact same global SegmentCacheBudget
        // and DataFusion MemoryPool instances.
        assert!(Arc::ptr_eq(
            db1.columnar.cache_budget(),
            db2.columnar.cache_budget()
        ));
        assert!(Arc::ptr_eq(
            db1.columnar.cache_budget(),
            db3.columnar.cache_budget()
        ));
        assert!(Arc::ptr_eq(
            &db1.olap.memory_pool(),
            &db2.olap.memory_pool()
        ));
        assert!(Arc::ptr_eq(
            &db1.olap.memory_pool(),
            &db3.olap.memory_pool()
        ));

        // Populate > 1 MiB of columnar data across two separate databases and query both via OLAP.
        for db_name in ["default", "analytics_b"] {
            mgr.execute(
                db_name,
                1,
                "CREATE TABLE metrics (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER, payload TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();

            let mut values = Vec::with_capacity(2000);
            for i in 0..2000i64 {
                values.push(format!("({i}, {}, {}, 'payload_data_{i:06}_padding_0123456789')", i * 3, i * 7));
            }
            let insert_sql = format!("INSERT INTO metrics VALUES {}", values.join(","));
            mgr.execute(db_name, 1, &insert_sql, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap();
            mgr.execute(
                db_name,
                1,
                "OPTIMIZE TABLE metrics",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
            let res = mgr
                .execute(
                    db_name,
                    2,
                    "SELECT SUM(a), SUM(b), COUNT(payload) FROM metrics",
                    QueryParams::None,
                    EngineHint::Olap,
                )
                .await
                .unwrap();
            match res {
                QueryResult::Rows { engine, rows, .. } => {
                    assert_eq!(engine, EngineKind::Olap);
                    assert_eq!(rows[0][2], SqlValue::Integer(2000));
                }
                other => panic!("expected OLAP rows, got {other:?}"),
            }
        }

        // Global budget must stay <= 1 MiB across ALL databases combined and report identically
        // via `SHOW RUSTSQL STATUS` without per-DB multiplication.
        let used_db1 = db1.columnar.cache_used_bytes();
        let used_db2 = db2.columnar.cache_used_bytes();
        assert_eq!(used_db1, used_db2);
        assert!(used_db1 > 0, "OLAP scans should populate the shared columnar cache");
        assert!(
            used_db1 <= 1024 * 1024,
            "global columnar cache exceeded 1 MiB cap across multiple DBs: {used_db1}"
        );

        let status = mgr
            .execute(
                "analytics_b",
                3,
                "SHOW RUSTSQL STATUS",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        let reported_bytes = match status {
            QueryResult::Rows { rows, .. } => rows
                .into_iter()
                .find_map(|r| match (r.first(), r.get(1)) {
                    (Some(SqlValue::Text(k)), Some(SqlValue::Integer(v)))
                        if k == "columnar_cache_bytes" =>
                    {
                        Some(*v as usize)
                    }
                    _ => None,
                })
                .expect("columnar_cache_bytes metric present"),
            other => panic!("expected status rows, got {other:?}"),
        };
        assert_eq!(reported_bytes, used_db1);

        // Export & restore via Raft snapshot replacement path and verify restored databases
        // still share the exact same process-wide columnar_budget and olap_memory_pool.
        let snap_dumps = mgr.export_all_databases_for_snapshot().await.unwrap();
        let snap_inputs: Vec<(String, PathBuf)> = snap_dumps
            .iter()
            .map(|(n, f)| (n.clone(), f.path().to_path_buf()))
            .collect();
        mgr.replace_all_databases_from_snapshot(snap_inputs)
            .await
            .unwrap();
        drop(snap_dumps);

        let restored_default = mgr.get_db("default").unwrap();
        let restored_b = mgr.get_db("analytics_b").unwrap();
        assert!(Arc::ptr_eq(
            restored_default.columnar.cache_budget(),
            restored_b.columnar.cache_budget()
        ));
        assert!(Arc::ptr_eq(
            &restored_default.olap.memory_pool(),
            &restored_b.olap.memory_pool()
        ));
        // Standalone Database::open backward-compatible constructor also works.
        let standalone_dir = tempfile::tempdir().unwrap();
        let mut standalone_cfg = Config::default();
        standalone_cfg.server.data_dir = standalone_dir.path().to_path_buf();
        let standalone_db =
            Database::open("solo".into(), standalone_dir.path().join("solo"), &standalone_cfg)
                .unwrap();
        standalone_db.shutdown().await;

        mgr.shutdown().await;
    }
}
