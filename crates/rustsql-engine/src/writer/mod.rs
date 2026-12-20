pub mod bulk_load;
mod cluster_exec;
mod exec;
mod loop_runner;

use crate::cdc::CdcBinlog;
use crate::sqlite_util::{
    BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES, introspect_user_tables, map_sqlite_err, open_sqlite_conn,
    set_wal_autocheckpoint, with_internal_meta_access,
};
use flume::Sender;
use parking_lot::Mutex;
use rusqlite::Connection;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Notify, oneshot};

/// A SQL write command carrying deterministic wall-clock time and PRNG seed
/// captured on the cluster Leader so every Raft node executes identically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeterministicSqlItem {
    pub sql: String,
    pub params: QueryParams,
    pub wall_time_ms: i64,
    pub rng_seed: u64,
}

/// Row-level change captured in-process via SQLite `preupdate_hook`.
#[derive(Debug, Clone)]
pub enum RowChange {
    Insert {
        table: Arc<str>,
        rowid: i64,
        values: Vec<SqlValue>,
    },
    Update {
        table: Arc<str>,
        old_rowid: i64,
        new_rowid: i64,
        old_values: Option<Vec<SqlValue>>,
        values: Vec<SqlValue>,
    },
    Delete {
        table: Arc<str>,
        old_rowid: i64,
        old_values: Option<Vec<SqlValue>>,
    },
}

impl RowChange {
    pub fn table_name(&self) -> &str {
        match self {
            Self::Insert { table, .. }
            | Self::Update { table, .. }
            | Self::Delete { table, .. } => table.as_ref(),
        }
    }
}

/// Callback invoked synchronously by the Writer thread immediately after a SQLite
/// transaction commits (before sending Ok to clients), guaranteeing read-your-writes.
pub trait ChangeSink: Send + Sync + 'static {
    fn on_commit(&self, conn: &Connection, changes: Vec<RowChange>, committed_seq: u64);
    fn on_schema_change(&self, conn: &Connection, new_schema_version: i64);
    fn on_optimize_table(&self, conn: &Connection, table: Option<&str>) -> Result<()>;
    fn on_force_rebuild_tables(&self, _conn: &Connection, _tables: Option<&[String]>) {}
    fn prepare_direct_bulk_load(&self, _table: &str) -> Option<bulk_load::DirectColumnarBulkPlan> {
        None
    }
    fn commit_direct_bulk_load(
        &self,
        _output: bulk_load::DirectColumnarBulkOutput,
        _committed_seq: u64,
    ) -> Result<bool> {
        Ok(false)
    }
}

pub struct NoopChangeSink;
impl ChangeSink for NoopChangeSink {
    fn on_commit(&self, _conn: &Connection, _changes: Vec<RowChange>, _committed_seq: u64) {}
    fn on_schema_change(&self, _conn: &Connection, _new_schema_version: i64) {}
    fn on_optimize_table(&self, _conn: &Connection, _table: Option<&str>) -> Result<()> {
        Ok(())
    }
}

pub(super) enum WriterCmd {
    Exec {
        session_id: u64,
        sql: String,
        params: QueryParams,
        reply: oneshot::Sender<Result<QueryResult>>,
    },
    ExecDeterministic {
        session_id: u64,
        item: DeterministicSqlItem,
        reply: oneshot::Sender<Result<QueryResult>>,
    },
    ExecDeterministicTracked {
        session_id: u64,
        item: DeterministicSqlItem,
        reply: oneshot::Sender<(Result<QueryResult>, bool)>,
    },
    FlushFence {
        reply: oneshot::Sender<()>,
    },
}

impl WriterCmd {
    pub(super) fn is_closed(&self) -> bool {
        match self {
            WriterCmd::Exec { reply, .. } | WriterCmd::ExecDeterministic { reply, .. } => {
                reply.is_closed()
            }
            WriterCmd::ExecDeterministicTracked { reply, .. } => reply.is_closed(),
            WriterCmd::FlushFence { reply } => reply.is_closed(),
        }
    }
}

pub(super) enum CtrlCmd {
    SessionClosed {
        session_id: u64,
    },
    ForceRollbackTx {
        session_id: u64,
        reply: oneshot::Sender<()>,
    },
    ApplyDeterministicBatch {
        items: Vec<(u64, DeterministicSqlItem)>,
        reply: oneshot::Sender<Vec<Result<QueryResult>>>,
    },
    ApplyDeterministicTx {
        log_index: u64,
        steps: Vec<DeterministicSqlItem>,
        reply: oneshot::Sender<Result<QueryResult>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

pub struct WriterStats {
    pub write_batches: AtomicU64,
    pub write_ops: AtomicU64,
}

/// Single-threaded dedicated SQLite Writer with Group Commit, Savepoint isolation,
/// explicit transaction session binding, and synchronous CDC hook publishing.
pub struct WriterHandle {
    tx: Sender<WriterCmd>,
    /// Unbounded high-priority control channel so `session_closed` & `shutdown` NEVER block Tokio workers.
    ctrl_tx: Sender<CtrlCmd>,
    stats: Arc<WriterStats>,
    /// Tracks active transaction owner sessions so the router can route reads inside a tx to Writer.
    tx_owners: Arc<Mutex<HashSet<u64>>>,
    cdc_binlog: Option<Arc<CdcBinlog>>,
}

impl WriterHandle {
    pub fn spawn(
        db_path: PathBuf,
        cfg: SqliteConfig,
        sink: Arc<dyn ChangeSink>,
    ) -> Result<Self> {
        Self::spawn_internal(db_path, cfg, sink, None, Arc::new(Notify::new()), false)
    }

    pub fn spawn_with_cdc(
        db_path: PathBuf,
        cfg: SqliteConfig,
        sink: Arc<dyn ChangeSink>,
        cdc_binlog: Option<Arc<CdcBinlog>>,
        cdc_notify: Arc<Notify>,
    ) -> Result<Self> {
        Self::spawn_internal(db_path, cfg, sink, cdc_binlog, cdc_notify, true)
    }

    fn spawn_internal(
        db_path: PathBuf,
        cfg: SqliteConfig,
        sink: Arc<dyn ChangeSink>,
        cdc_binlog: Option<Arc<CdcBinlog>>,
        cdc_notify: Arc<Notify>,
        bg_wal_checkpoint: bool,
    ) -> Result<Self> {
        let mut conn = open_sqlite_conn(&db_path, &cfg, false)?;
        if bg_wal_checkpoint {
            set_wal_autocheckpoint(&conn, BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES)?;
        }
        init_internal_meta(&conn)?;

        let (tx, rx) = flume::bounded::<WriterCmd>(4096);
        let (ctrl_tx, ctrl_rx) = flume::unbounded::<CtrlCmd>();
        let stats = Arc::new(WriterStats {
            write_batches: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
        });
        let tx_owners = Arc::new(Mutex::new(HashSet::new()));

        let stats_clone = Arc::clone(&stats);
        let owners_clone = Arc::clone(&tx_owners);
        let binlog_clone = cdc_binlog.clone();

        std::thread::Builder::new()
            .name(format!(
                "rustsql-writer-{}",
                db_path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("db")
            ))
            .spawn(move || {
                loop_runner::run_writer_loop(
                    &mut conn,
                    cfg,
                    rx,
                    ctrl_rx,
                    sink,
                    stats_clone,
                    owners_clone,
                    binlog_clone,
                    cdc_notify,
                );
            })
            .map_err(|e| RustSqlError::Internal(format!("failed to spawn writer thread: {e}")))?;

        Ok(Self {
            tx,
            ctrl_tx,
            stats,
            tx_owners,
            cdc_binlog,
        })
    }

    pub fn is_session_in_tx(&self, session_id: u64) -> bool {
        self.tx_owners.lock().contains(&session_id)
    }

    pub async fn execute(
        &self,
        session_id: u64,
        sql: String,
        params: QueryParams,
    ) -> Result<QueryResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send_async(WriterCmd::Exec {
                session_id,
                sql,
                params,
                reply: reply_tx,
            })
            .await
            .map_err(|_| RustSqlError::Internal("writer channel closed".to_string()))?;

        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped reply".to_string()))?
    }

    /// Microsecond write-queue barrier ensuring all previously queued writes have committed and
    /// been applied to the columnar delta buffer without stalling the writer thread on heavy I/O.
    pub async fn flush_fence(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send_async(WriterCmd::FlushFence { reply: reply_tx })
            .await
            .map_err(|_| RustSqlError::Internal("writer channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped fence reply".to_string()))
    }

    /// Execute a single statement (e.g., inside a cluster Leader preview transaction)
    /// bound to deterministic time and RNG seed.
    pub async fn exec_deterministic(
        &self,
        session_id: u64,
        item: DeterministicSqlItem,
    ) -> Result<QueryResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send_async(WriterCmd::ExecDeterministic {
                session_id,
                item,
                reply: reply_tx,
            })
            .await
            .map_err(|_| RustSqlError::Internal("writer channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped reply".to_string()))?
    }

    /// Execute a single statement inside a cluster Leader preview transaction and also report
    /// whether SQLite mutated rows (`total_changes` increased, e.g. `INSERT OR FAIL` partial commit).
    pub async fn exec_deterministic_tracked(
        &self,
        session_id: u64,
        item: DeterministicSqlItem,
    ) -> (Result<QueryResult>, bool) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send_async(WriterCmd::ExecDeterministicTracked {
                session_id,
                item,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return (
                Err(RustSqlError::Internal("writer channel closed".to_string())),
                false,
            );
        }
        reply_rx.await.unwrap_or_else(|_| {
            (
                Err(RustSqlError::Internal("writer dropped reply".to_string())),
                false,
            )
        })
    }

    /// Cleanly roll back an open preview transaction for `session_id` without marking
    /// the session as timed out (used right before submitting an `ExecTx` to Raft).
    pub async fn force_rollback_tx(&self, session_id: u64) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlCmd::ForceRollbackTx {
                session_id,
                reply: reply_tx,
            })
            .map_err(|_| RustSqlError::Internal("writer control channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped rollback reply".to_string()))
    }

    /// Apply a batch of Raft-committed deterministic SQL writes atomically (using Group Commit
    /// for contiguous DML items), preempting any stale local preview transaction.
    /// Each item is paired with its Raft `log_index` for crash-safe idempotent replay.
    pub async fn apply_deterministic_batch(
        &self,
        items: Vec<(u64, DeterministicSqlItem)>,
    ) -> Result<Vec<Result<QueryResult>>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlCmd::ApplyDeterministicBatch {
                items,
                reply: reply_tx,
            })
            .map_err(|_| RustSqlError::Internal("writer control channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped batch reply".to_string()))
    }

    /// Apply a Raft-committed multi-step explicit transaction atomically on this node,
    /// preempting any stale local preview transaction.
    pub async fn apply_deterministic_tx(
        &self,
        log_index: u64,
        steps: Vec<DeterministicSqlItem>,
    ) -> Result<QueryResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlCmd::ApplyDeterministicTx {
                log_index,
                steps,
                reply: reply_tx,
            })
            .map_err(|_| RustSqlError::Internal("writer control channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped tx reply".to_string()))?
    }

    pub fn session_closed(&self, session_id: u64) {
        let _ = self.ctrl_tx.send(CtrlCmd::SessionClosed { session_id });
    }

    pub async fn prune_cdc_now(&self, retention_secs: u64, max_events: u64) -> Result<u64> {
        self.prune_cdc_with_bytes(retention_secs, max_events, 0)
            .await
    }

    pub async fn prune_cdc_with_bytes(
        &self,
        retention_secs: u64,
        max_events: u64,
        max_bytes: u64,
    ) -> Result<u64> {
        let Some(ref binlog) = self.cdc_binlog else {
            return Ok(0);
        };
        let binlog = Arc::clone(binlog);
        let now_ms = crate::det_vfs::effective_wall_time_ms();
        tokio::task::spawn_blocking(move || {
            binlog.prune(retention_secs, max_events, max_bytes, now_ms)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("CDC prune task join error: {e}")))?
    }

    pub async fn compress_cdc_now(&self, level: i32) -> Result<usize> {
        let Some(ref binlog) = self.cdc_binlog else {
            return Ok(0);
        };
        let binlog = Arc::clone(binlog);
        tokio::task::spawn_blocking(move || binlog.compress_sealed_segments(level, || false))
            .await
            .map_err(|e| RustSqlError::Internal(format!("CDC compress task join error: {e}")))?
    }

    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .ctrl_tx
            .send(CtrlCmd::Shutdown { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.await;
        }
        if let Some(ref binlog) = self.cdc_binlog {
            binlog.flush_and_sync();
        }
    }

    pub fn stats_snapshot(&self) -> (u64, u64) {
        (
            self.stats.write_batches.load(Ordering::Relaxed),
            self.stats.write_ops.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn stats_arc(&self) -> Arc<WriterStats> {
        Arc::clone(&self.stats)
    }
}

fn init_internal_meta(conn: &Connection) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _rustsql_meta (
                table_name TEXT PRIMARY KEY,
                committed_seq INTEGER NOT NULL
            ) WITHOUT ROWID;",
        )
        .map_err(map_sqlite_err)
    })?;
    Ok(())
}

pub fn read_meta_seqs(conn: &Connection) -> Result<HashMap<String, u64>> {
    let mut stmt = conn
        .prepare("SELECT table_name, committed_seq FROM _rustsql_meta")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })
        .map_err(map_sqlite_err)?;
    let mut map = HashMap::new();
    for r in rows {
        let (k, v) = r.map_err(map_sqlite_err)?;
        let key = k.to_ascii_lowercase();
        map.entry(key)
            .and_modify(|cur: &mut u64| *cur = (*cur).max(v))
            .or_insert(v);
    }
    Ok(map)
}

pub(crate) fn read_max_committed_seq(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT COALESCE(MAX(committed_seq), 0) FROM _rustsql_meta",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0) as u64
}

pub(super) fn persist_committed_seq_tables(
    conn: &Connection,
    tables: &[String],
    seq: u64,
) -> Result<()> {
    if tables.is_empty() {
        return Ok(());
    }
    with_internal_meta_access(|| {
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO _rustsql_meta (table_name, committed_seq) VALUES (?1, ?2)
                 ON CONFLICT(table_name) DO UPDATE SET committed_seq = excluded.committed_seq",
            )
            .map_err(map_sqlite_err)?;
        for tbl in tables {
            stmt.execute(rusqlite::params![tbl.to_ascii_lowercase(), seq as i64])
                .map_err(map_sqlite_err)?;
        }
        Ok(())
    })
}

pub(super) fn bump_all_tables_committed_seq(conn: &Connection, current_seq: &mut u64) {
    if let Ok(tables) = introspect_user_tables(conn)
        && !tables.is_empty()
    {
        *current_seq += 1;
        let names: Vec<String> = tables.into_iter().map(|t| t.name).collect();
        let _ = persist_committed_seq_tables(conn, &names, *current_seq);
    }
}

pub(super) fn read_last_raft_index(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT v FROM _rustsql_raft_state WHERE k = 'last_applied_index'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .ok()
    .map(|v| v.max(0) as u64)
    .unwrap_or(0)
}

pub(super) fn ensure_raft_state_table(conn: &Connection) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _rustsql_raft_state (
                k TEXT PRIMARY KEY,
                v INTEGER NOT NULL
            ) WITHOUT ROWID;",
        )
        .map_err(map_sqlite_err)
    })
}

pub(super) fn persist_last_raft_index(conn: &Connection, log_index: u64) -> Result<()> {
    if log_index == 0 {
        return Ok(());
    }
    with_internal_meta_access(|| {
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO _rustsql_raft_state (k, v) VALUES ('last_applied_index', ?1)
                 ON CONFLICT(k) DO UPDATE SET v = MAX(v, excluded.v)",
            )
            .map_err(map_sqlite_err)?;
        stmt.execute(rusqlite::params![log_index as i64])
            .map_err(map_sqlite_err)?;
        Ok(())
    })
}
