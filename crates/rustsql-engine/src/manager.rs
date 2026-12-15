use crate::cdc::{CdcBinlog, CdcBinlogMetrics};
use crate::columnar::ColumnarStore;
use crate::olap::OlapEngine;
use crate::reader_pool::{ReaderPool, TempDumpFile};
use crate::router::{
    AdminCommand, DbAdminCommand, RouteDecision, parse_cluster_admin_sql, parse_db_admin_sql,
    route_sql,
};
use crate::sqlite_util::{open_sqlite_conn, with_internal_meta_access};
use crate::writer::{WriterHandle, read_max_committed_seq};
use parking_lot::{Mutex, RwLock};
use rustsql_common::{
    CdcBatch, CdcStatus, ColumnMeta, Config, DatabaseStats, EffectiveCdcConfig, EngineHint,
    EngineKind, QueryParams, QueryResult, Result, RustSqlError, ServerStats, SqlValue,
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
    pub writer: WriterHandle,
    pub readers: Arc<ReaderPool>,
    pub columnar: Arc<ColumnarStore>,
    pub olap: Arc<OlapEngine>,
    cdc_cfg: EffectiveCdcConfig,
    cdc_binlog: Option<Arc<CdcBinlog>>,
    cdc_notify: Arc<Notify>,
    sqlite_queries: AtomicU64,
    olap_queries: AtomicU64,
    stop_signal: Arc<(std::sync::Mutex<bool>, Condvar)>,
    bg_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Database {
    pub fn open(name: String, db_dir: PathBuf, cfg: &Config) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&db_dir)?;
        let db_path = db_dir.join("main.db");
        let columnar_dir = db_dir.join("columnar");

        // Ensure main.db & _rustsql_meta exist and read committed_seq for 2PC binlog recovery
        let db_max_committed_seq = {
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
            read_max_committed_seq(&init_conn)
        };

        let cdc_cfg = cfg.cdc.for_database(&name);
        let cdc_binlog = if cdc_cfg.enabled {
            Some(Arc::new(CdcBinlog::open_for_db(
                name.clone(),
                db_dir.join("cdc"),
                db_max_committed_seq,
                cdc_cfg.table_filter(),
            )?))
        } else {
            None
        };

        let columnar = {
            let sync_conn = open_sqlite_conn(&db_path, &cfg.sqlite, false)?;
            ColumnarStore::open(
                name.clone(),
                columnar_dir,
                cfg.columnar.clone(),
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
        let olap = Arc::new(OlapEngine::new(olap_cfg)?);

        let stop_signal = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        let bg_handle = if cfg.columnar.enabled || cdc_cfg.enabled {
            let col_bg = Arc::clone(&columnar);
            let col_enabled = cfg.columnar.enabled;
            let cdc_cfg_bg = cdc_cfg.clone();
            let cdc_bg = cdc_binlog.clone();
            let bg_db_name = name.clone();
            let stop_bg = Arc::clone(&stop_signal);
            let interval = if col_enabled {
                Duration::from_millis(cfg.columnar.flush_interval_ms.clamp(200, 10_000))
            } else if cdc_cfg_bg.compress_sealed {
                Duration::from_secs(cdc_cfg_bg.prune_interval_secs.clamp(1, 5))
            } else {
                Duration::from_secs(cdc_cfg_bg.prune_interval_secs.clamp(1, 60))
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
                    }
                })
                .map_err(|e| {
                    RustSqlError::Internal(format!(
                        "failed to spawn maintenance thread: {e}"
                    ))
                })?;
            Some(handle)
        } else {
            None
        };

        info!("opened database '{name}' at {}", db_dir.display());
        Ok(Arc::new(Self {
            name,
            writer,
            readers,
            columnar,
            olap,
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
        tables: Vec<String>,
        limit: u32,
    ) -> Result<CdcBatch> {
        let Some(ref binlog) = self.cdc_binlog else {
            return Err(RustSqlError::Protocol(
                "CDC is disabled for this database (enable [cdc] or [cdc.databases.<db>] in rustsql.toml)"
                    .to_string(),
            ));
        };
        let binlog = Arc::clone(binlog);
        let enabled = self.cdc_cfg.enabled;
        tokio::task::spawn_blocking(move || binlog.fetch(enabled, after_event_id, &tables, limit))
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
                forced,
            } => {
                match self
                    .olap
                    .execute_sql_with_col_names(
                        &self.columnar,
                        &rewritten_sql,
                        &tables,
                        &expected_col_names,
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
            AdminCommand::OptimizeTable(tbl) => {
                // Fence preceding writes so their deltas are visible, then run heavy Parquet
                // compaction off the single SQLite writer thread so OLTP writes never stall.
                self.writer.flush_fence().await?;
                let columnar = Arc::clone(&self.columnar);
                tokio::task::spawn_blocking(move || columnar.optimize(tbl.as_deref()))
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
    }
}

/// Manages all databases stored under `config.server.data_dir`.
pub struct DatabaseManager {
    cfg: Config,
    dbs: RwLock<HashMap<String, Arc<Database>>>,
    /// Serializes async CREATE/DROP DATABASE lifecycle operations without holding `dbs.write()`
    /// across blocking disk I/O or leaving a TOCTOU window between shutdown and directory removal.
    lifecycle_lock: tokio::sync::Mutex<()>,
    active_connections: AtomicU64,
}

impl DatabaseManager {
    pub fn open(cfg: Config) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.server.data_dir)?;
        let mgr = Arc::new(Self {
            cfg,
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
        let db = Database::open(key.clone(), db_dir, &self.cfg)?;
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
        let db = tokio::task::spawn_blocking(move || Database::open(key_open, db_dir, &cfg))
            .await
            .map_err(|e| RustSqlError::Internal(format!("create_database join error: {e}")))??;
        self.dbs.write().insert(key, Arc::clone(&db));
        Ok(db)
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

    pub async fn prepare_param_count(&self, db_name: &str, sql: &str) -> Result<u32> {
        let db = self.get_db(db_name)?;
        db.readers.prepare_param_count(sql.to_string()).await
    }

    pub async fn prepare_stmt_info(&self, db_name: &str, sql: &str) -> Result<(u32, Vec<ColumnMeta>)> {
        let db = self.get_db(db_name)?;
        db.readers.prepare_stmt_info(sql.to_string()).await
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
                    let db = Database::open(key.clone(), path, &cfg)?;
                    opened.push((key, db));
                }
            }
            if opened.is_empty() {
                let def = sanitize_db_name(&cfg.server.default_database)?;
                let db = Database::open(def.clone(), data_dir.join(&def), &cfg)?;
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

    pub async fn shutdown(&self) {
        let dbs: Vec<Arc<Database>> = self.dbs.read().values().cloned().collect();
        for db in dbs {
            db.shutdown().await;
        }
    }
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
