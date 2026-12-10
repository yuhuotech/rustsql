use crate::sqlite_util::{
    execute_on_conn, get_schema_version, has_multiple_statements, introspect_user_tables,
    map_sqlite_err, open_sqlite_conn, rusqlite_ref_to_sql_value, split_sql_statements,
    strip_leading_comments, with_internal_meta_access,
};
use flume::{Receiver, Sender};
use parking_lot::Mutex;
use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rustsql_common::{
    QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig,
};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{debug, error, warn};

/// Row-level change captured in-process via SQLite `preupdate_hook`.
#[derive(Debug, Clone)]
pub enum RowChange {
    Insert {
        table: String,
        rowid: i64,
        values: Vec<SqlValue>,
    },
    Update {
        table: String,
        old_rowid: i64,
        new_rowid: i64,
        old_values: Option<Vec<SqlValue>>,
        values: Vec<SqlValue>,
    },
    Delete {
        table: String,
        old_rowid: i64,
        old_values: Option<Vec<SqlValue>>,
    },
}

/// Callback invoked synchronously by the Writer thread immediately after a SQLite
/// transaction commits (before sending Ok to clients), guaranteeing read-your-writes.
pub trait ChangeSink: Send + Sync + 'static {
    fn on_commit(&self, conn: &Connection, changes: Vec<RowChange>, committed_seq: u64);
    fn on_schema_change(&self, conn: &Connection, new_schema_version: i64);
    fn on_optimize_table(&self, conn: &Connection, table: Option<&str>) -> Result<()>;
    fn on_force_rebuild_tables(&self, _conn: &Connection, _tables: Option<&[String]>) {}
}

pub struct NoopChangeSink;
impl ChangeSink for NoopChangeSink {
    fn on_commit(&self, _conn: &Connection, _changes: Vec<RowChange>, _committed_seq: u64) {}
    fn on_schema_change(&self, _conn: &Connection, _new_schema_version: i64) {}
    fn on_optimize_table(&self, _conn: &Connection, _table: Option<&str>) -> Result<()> {
        Ok(())
    }
}

enum WriterCmd {
    Exec {
        session_id: u64,
        sql: String,
        params: QueryParams,
        reply: oneshot::Sender<Result<QueryResult>>,
    },
    Optimize {
        table: Option<String>,
        reply: oneshot::Sender<Result<()>>,
    },
}

enum CtrlCmd {
    SessionClosed {
        session_id: u64,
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
}

impl WriterHandle {
    pub fn spawn(
        db_path: PathBuf,
        cfg: SqliteConfig,
        sink: Arc<dyn ChangeSink>,
    ) -> Result<Self> {
        // Initialize main.db and internal metadata table synchronously before opening readers.
        let mut conn = open_sqlite_conn(&db_path, &cfg, false)?;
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
                run_writer_loop(
                    &mut conn,
                    &db_path,
                    cfg,
                    rx,
                    ctrl_rx,
                    sink,
                    stats_clone,
                    owners_clone,
                );
            })
            .map_err(|e| RustSqlError::Internal(format!("failed to spawn writer thread: {e}")))?;

        Ok(Self {
            tx,
            ctrl_tx,
            stats,
            tx_owners,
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

    pub async fn optimize(&self, table: Option<String>) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send_async(WriterCmd::Optimize {
                table,
                reply: reply_tx,
            })
            .await
            .map_err(|_| RustSqlError::Internal("writer channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| RustSqlError::Internal("writer dropped reply".to_string()))?
    }

    pub fn session_closed(&self, session_id: u64) {
        // Always notify via the unbounded control channel if the session might hold a tx
        // or timed-out state (never blocks Tokio workers).
        let _ = self.ctrl_tx.send(CtrlCmd::SessionClosed { session_id });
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
    }

    pub fn stats_snapshot(&self) -> (u64, u64) {
        (
            self.stats.write_batches.load(Ordering::Relaxed),
            self.stats.write_ops.load(Ordering::Relaxed),
        )
    }
}

fn init_internal_meta(conn: &Connection) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _rustsql_meta (
                table_name TEXT PRIMARY KEY,
                committed_seq INTEGER NOT NULL
            );",
        )
        .map_err(map_sqlite_err)
    })?;
    Ok(())
}

pub fn read_meta_seqs(conn: &Connection) -> Result<std::collections::HashMap<String, u64>> {
    let mut stmt = conn
        .prepare("SELECT table_name, committed_seq FROM _rustsql_meta")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })
        .map_err(map_sqlite_err)?;
    let mut map = std::collections::HashMap::new();
    for r in rows {
        let (k, v) = r.map_err(map_sqlite_err)?;
        let key = k.to_ascii_lowercase();
        map.entry(key)
            .and_modify(|cur: &mut u64| *cur = (*cur).max(v))
            .or_insert(v);
    }
    Ok(map)
}

fn read_max_committed_seq(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT COALESCE(MAX(committed_seq), 0) FROM _rustsql_meta",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0) as u64
}

fn persist_committed_seq_tables(conn: &Connection, tables: &[String], seq: u64) -> Result<()> {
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

fn persist_committed_seq(conn: &Connection, changes: &[RowChange], seq: u64) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let mut touched = HashSet::new();
    for ch in changes {
        let tbl = match ch {
            RowChange::Insert { table, .. }
            | RowChange::Update { table, .. }
            | RowChange::Delete { table, .. } => table,
        };
        touched.insert(tbl.to_ascii_lowercase());
    }
    let list: Vec<String> = touched.into_iter().collect();
    persist_committed_seq_tables(conn, &list, seq)
}

fn bump_all_tables_committed_seq(conn: &Connection, current_seq: &mut u64) {
    if let Ok(tables) = introspect_user_tables(conn)
        && !tables.is_empty()
    {
        *current_seq += 1;
        let names: Vec<String> = tables.into_iter().map(|t| t.name).collect();
        let _ = persist_committed_seq_tables(conn, &names, *current_seq);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_writer_loop(
    conn: &mut Connection,
    _db_path: &Path,
    cfg: SqliteConfig,
    rx: Receiver<WriterCmd>,
    ctrl_rx: Receiver<CtrlCmd>,
    sink: Arc<dyn ChangeSink>,
    stats: Arc<WriterStats>,
    tx_owners: Arc<Mutex<HashSet<u64>>>,
) {
    let staged: Arc<Mutex<Vec<RowChange>>> = Arc::new(Mutex::new(Vec::new()));

    // Register preupdate_hook to capture exact row changes inside SQLite.
    let staged_pre = Arc::clone(&staged);
    if let Err(e) = conn.preupdate_hook(Some(
        move |_action, db_name: &str, tbl_name: &str, case: &PreUpdateCase| {
            if db_name != "main"
                || tbl_name.starts_with("_rustsql_")
                || tbl_name.starts_with("sqlite_")
            {
                return;
            }
            match case {
                PreUpdateCase::Insert(acc) => {
                    let count = acc.get_column_count();
                    let mut values = Vec::with_capacity(count as usize);
                    for i in 0..count {
                        let v = acc
                            .get_new_column_value(i)
                            .map(rusqlite_ref_to_sql_value)
                            .unwrap_or(SqlValue::Null);
                        values.push(v);
                    }
                    staged_pre.lock().push(RowChange::Insert {
                        table: tbl_name.to_string(),
                        rowid: acc.get_new_row_id(),
                        values,
                    });
                }
                PreUpdateCase::Update {
                    old_value_accessor,
                    new_value_accessor,
                } => {
                    let count = new_value_accessor.get_column_count();
                    let mut values = Vec::with_capacity(count as usize);
                    for i in 0..count {
                        let v = new_value_accessor
                            .get_new_column_value(i)
                            .map(rusqlite_ref_to_sql_value)
                            .unwrap_or(SqlValue::Null);
                        values.push(v);
                    }
                    let old_rowid = old_value_accessor.get_old_row_id();
                    let old_values = if old_rowid == 0 {
                        let old_cnt = old_value_accessor.get_column_count();
                        let mut ov = Vec::with_capacity(old_cnt as usize);
                        for i in 0..old_cnt {
                            ov.push(
                                old_value_accessor
                                    .get_old_column_value(i)
                                    .map(rusqlite_ref_to_sql_value)
                                    .unwrap_or(SqlValue::Null),
                            );
                        }
                        Some(ov)
                    } else {
                        None
                    };
                    staged_pre.lock().push(RowChange::Update {
                        table: tbl_name.to_string(),
                        old_rowid,
                        new_rowid: new_value_accessor.get_new_row_id(),
                        old_values,
                        values,
                    });
                }
                PreUpdateCase::Delete(acc) => {
                    let old_rowid = acc.get_old_row_id();
                    let old_values = if old_rowid == 0 {
                        let old_cnt = acc.get_column_count();
                        let mut ov = Vec::with_capacity(old_cnt as usize);
                        for i in 0..old_cnt {
                            ov.push(
                                acc.get_old_column_value(i)
                                    .map(rusqlite_ref_to_sql_value)
                                    .unwrap_or(SqlValue::Null),
                            );
                        }
                        Some(ov)
                    } else {
                        None
                    };
                    staged_pre.lock().push(RowChange::Delete {
                        table: tbl_name.to_string(),
                        old_rowid,
                        old_values,
                    });
                }
                _ => {}
            }
        },
    )) {
        error!("failed to register preupdate_hook: {e}");
    }

    // Clear staged buffer on any SQLite top-level ROLLBACK.
    let staged_rb = Arc::clone(&staged);
    if let Err(e) = conn.rollback_hook(Some(move || {
        staged_rb.lock().clear();
    })) {
        error!("failed to register rollback_hook: {e}");
    }

    let mut current_seq = read_max_committed_seq(conn);
    let mut last_schema_ver = get_schema_version(conn).unwrap_or(0);
    let mut active_tx: Option<(u64, Instant)> = None;
    let mut savepoint_marks: Vec<(String, usize)> = Vec::new();
    // Tables dropped/recreated inside an active explicit transaction so COMMIT always forces
    // a columnar rebuild even when SQLite reuses the exact same `rootpage`.
    let mut tx_ddl_tables: HashSet<String> = HashSet::new();
    // Sessions whose explicit transaction was auto-rolled back on timeout; subsequent non-ROLLBACK/BEGIN
    // statements fail explicitly instead of silently executing as autocommit writes.
    let mut timed_out_sessions: HashSet<u64> = HashSet::new();
    let mut parked: VecDeque<WriterCmd> = VecDeque::new();

    let tx_timeout = Duration::from_millis(cfg.tx_timeout_ms.max(1000));
    let max_wait = Duration::from_micros(cfg.group_commit_max_wait_us);
    let max_batch = cfg.group_commit_max_batch.max(1);

    enum NextEvent {
        Ctrl(CtrlCmd),
        Work(WriterCmd),
        Disconnected,
    }

    let mut pending_shutdown: Option<oneshot::Sender<()>> = None;

    loop {
        if let Some(reply) = pending_shutdown.take() {
            if active_tx.is_some() {
                let _ = conn.execute_batch("ROLLBACK");
                staged.lock().clear();
                savepoint_marks.clear();
                tx_ddl_tables.clear();
                tx_owners.lock().clear();
            } else {
                let _ = sink.on_optimize_table(conn, None);
            }
            let _ = reply.send(());
            break;
        }

        // 1. Handle active explicit transaction mode
        if let Some((owner_sid, started_at)) = active_tx {
            // Drain high-priority control events first (never starved by bounded write queue)
            while let Ok(ctrl) = ctrl_rx.try_recv() {
                match ctrl {
                    CtrlCmd::SessionClosed { session_id } => {
                        timed_out_sessions.remove(&session_id);
                        if session_id == owner_sid {
                            debug!("session {owner_sid} closed mid-transaction; rolling back");
                            let _ = conn.execute_batch("ROLLBACK");
                            staged.lock().clear();
                            savepoint_marks.clear();
                            tx_ddl_tables.clear();
                            active_tx = None;
                            tx_owners.lock().remove(&owner_sid);
                        }
                    }
                    CtrlCmd::Shutdown { reply } => {
                        pending_shutdown = Some(reply);
                        break;
                    }
                }
            }
            if pending_shutdown.is_some() || active_tx.is_none() {
                continue;
            }

            let remaining = tx_timeout.saturating_sub(started_at.elapsed());
            if remaining.is_zero() {
                warn!("explicit transaction for session {owner_sid} timed out; auto-rolling back");
                let _ = conn.execute_batch("ROLLBACK");
                staged.lock().clear();
                savepoint_marks.clear();
                tx_ddl_tables.clear();
                active_tx = None;
                tx_owners.lock().remove(&owner_sid);
                timed_out_sessions.insert(owner_sid);
                continue;
            }

            let wait = remaining.min(Duration::from_millis(200));
            let event = match flume::Selector::new()
                .recv(&ctrl_rx, |res| match res {
                    Ok(c) => NextEvent::Ctrl(c),
                    Err(_) => NextEvent::Disconnected,
                })
                .recv(&rx, |res| match res {
                    Ok(w) => NextEvent::Work(w),
                    Err(_) => NextEvent::Disconnected,
                })
                .wait_timeout(wait)
            {
                Ok(ev) => ev,
                Err(flume::select::SelectError::Timeout) => continue,
            };

            match event {
                NextEvent::Disconnected => break,
                NextEvent::Ctrl(CtrlCmd::SessionClosed { session_id }) => {
                    timed_out_sessions.remove(&session_id);
                    if session_id == owner_sid {
                        debug!("session {owner_sid} closed mid-transaction; rolling back");
                        let _ = conn.execute_batch("ROLLBACK");
                        staged.lock().clear();
                        savepoint_marks.clear();
                        tx_ddl_tables.clear();
                        active_tx = None;
                        tx_owners.lock().remove(&owner_sid);
                    }
                }
                NextEvent::Ctrl(CtrlCmd::Shutdown { reply }) => {
                    pending_shutdown = Some(reply);
                }
                NextEvent::Work(WriterCmd::Exec {
                    session_id,
                    sql,
                    params,
                    reply,
                }) if session_id == owner_sid => {
                    if reply.is_closed() {
                        continue;
                    }
                    let res = execute_in_explicit_tx(
                        conn,
                        session_id,
                        &sql,
                        &params,
                        &staged,
                        &mut savepoint_marks,
                        &mut tx_ddl_tables,
                        &mut current_seq,
                        &mut last_schema_ver,
                        &*sink,
                        &mut active_tx,
                        &tx_owners,
                    );
                    stats.write_ops.fetch_add(1, Ordering::Relaxed);

                    if conn.is_autocommit() {
                        active_tx = None;
                        savepoint_marks.clear();
                        tx_ddl_tables.clear();
                        tx_owners.lock().remove(&owner_sid);
                    }
                    let _ = reply.send(res);
                }
                NextEvent::Work(other) => {
                    parked.push_back(other);
                }
            }
            continue;
        }

        // 2. Normal auto-commit & Group Commit mode
        while let Ok(ctrl) = ctrl_rx.try_recv() {
            match ctrl {
                CtrlCmd::Shutdown { reply } => {
                    pending_shutdown = Some(reply);
                    break;
                }
                CtrlCmd::SessionClosed { session_id } => {
                    timed_out_sessions.remove(&session_id);
                }
            }
        }
        if pending_shutdown.is_some() {
            continue;
        }

        let first_cmd = if let Some(c) = parked.pop_front() {
            c
        } else {
            let ev = flume::Selector::new()
                .recv(&ctrl_rx, |res| match res {
                    Ok(c) => NextEvent::Ctrl(c),
                    Err(_) => NextEvent::Disconnected,
                })
                .recv(&rx, |res| match res {
                    Ok(w) => NextEvent::Work(w),
                    Err(_) => NextEvent::Disconnected,
                })
                .wait();
            match ev {
                NextEvent::Disconnected => break,
                NextEvent::Ctrl(CtrlCmd::Shutdown { reply }) => {
                    pending_shutdown = Some(reply);
                    continue;
                }
                NextEvent::Ctrl(CtrlCmd::SessionClosed { session_id }) => {
                    timed_out_sessions.remove(&session_id);
                    continue;
                }
                NextEvent::Work(c) => c,
            }
        };

        match first_cmd {
            WriterCmd::Optimize { table, reply } => {
                if !reply.is_closed() {
                    let res = sink.on_optimize_table(conn, table.as_deref());
                    let _ = reply.send(res);
                }
                continue;
            }
            WriterCmd::Exec {
                session_id,
                sql,
                params,
                reply,
            } => {
                if reply.is_closed() {
                    // Caller disconnected/cancelled while queued: never start an orphaned transaction!
                    continue;
                }

                // Prevent silent autocommit after an explicit transaction timed out and auto-rolled back.
                if timed_out_sessions.contains(&session_id) {
                    let kw = first_keyword(&sql);
                    if kw == "ROLLBACK" {
                        timed_out_sessions.remove(&session_id);
                        let _ = reply.send(Ok(QueryResult::Exec {
                            rows_affected: 0,
                            last_insert_rowid: 0,
                            engine: rustsql_common::EngineKind::Sqlite,
                            elapsed_us: 0,
                        }));
                        continue;
                    }
                    if kw == "BEGIN" {
                        timed_out_sessions.remove(&session_id);
                    } else {
                        let _ = reply.send(Err(RustSqlError::Timeout(
                            "explicit transaction timed out and was rolled back; issue ROLLBACK or BEGIN to continue"
                                .to_string(),
                        )));
                        continue;
                    }
                }

                // Statements that manage transactions or DDL / PRAGMA / VACUUM run standalone
                if !is_group_committable(&sql) {
                    let res = execute_standalone(
                        conn,
                        session_id,
                        &sql,
                        &params,
                        &staged,
                        &mut savepoint_marks,
                        &mut tx_ddl_tables,
                        &mut current_seq,
                        &mut last_schema_ver,
                        &*sink,
                        &mut active_tx,
                        &tx_owners,
                    );
                    stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    stats.write_ops.fetch_add(1, Ordering::Relaxed);
                    if reply.send(res).is_err()
                        && active_tx.is_some_and(|(sid, _)| sid == session_id)
                    {
                        // Session disappeared while `BEGIN` was executing; immediately release write lock
                        debug!(
                            "session {session_id} receiver dropped right after opening tx; rolling back"
                        );
                        let _ = conn.execute_batch("ROLLBACK");
                        staged.lock().clear();
                        savepoint_marks.clear();
                        tx_ddl_tables.clear();
                        active_tx = None;
                        tx_owners.lock().remove(&session_id);
                    }
                    continue;
                }

                // Collect a Group Commit batch of pure DML auto-commit writes
                let mut batch = vec![(sql, params, reply)];
                let deadline = Instant::now() + max_wait;

                while batch.len() < max_batch {
                    let next = if let Some(p) = parked.pop_front() {
                        Some(p)
                    } else {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match rx.recv_timeout(rem) {
                            Ok(c) => Some(c),
                            Err(_) => break,
                        }
                    };

                    let Some(cmd) = next else { break };
                    match cmd {
                        WriterCmd::Exec {
                            session_id: sid,
                            sql: s,
                            params: p,
                            reply: r,
                        } if !r.is_closed()
                            && !timed_out_sessions.contains(&sid)
                            && is_group_committable(&s) =>
                        {
                            batch.push((s, p, r));
                        }
                        WriterCmd::Exec { reply: r, .. } if r.is_closed() => {
                            // Drop cancelled requests without breaking the batch
                        }
                        other => {
                            parked.push_front(other);
                            break;
                        }
                    }
                }

                let batch_len = batch.len() as u64;
                execute_group_commit(
                    conn,
                    batch,
                    &staged,
                    &mut current_seq,
                    &mut last_schema_ver,
                    &*sink,
                );
                stats.write_batches.fetch_add(1, Ordering::Relaxed);
                stats.write_ops.fetch_add(batch_len, Ordering::Relaxed);
            }
        }
    }
}

/// Execute SQL inside an already-active explicit transaction (supporting multi-statement scripts,
/// nested SAVEPOINT/RELEASE/ROLLBACK TO, post-COMMIT continuation, and atomic `_rustsql_meta` persistence).
#[allow(clippy::too_many_arguments)]
fn execute_in_explicit_tx(
    conn: &Connection,
    session_id: u64,
    sql: &str,
    params: &QueryParams,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    savepoint_marks: &mut Vec<(String, usize)>,
    tx_ddl_tables: &mut HashSet<String>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
    active_tx: &mut Option<(u64, Instant)>,
    tx_owners: &Arc<Mutex<HashSet<u64>>>,
) -> Result<QueryResult> {
    if params.is_empty() && has_multiple_statements(sql) {
        let stmts = split_sql_statements(sql);
        let start = Instant::now();
        let before_changes = conn.total_changes();
        for stmt_sql in stmts {
            let res = if !conn.is_autocommit() {
                execute_single_in_tx(
                    conn,
                    stmt_sql,
                    &QueryParams::None,
                    staged,
                    savepoint_marks,
                    tx_ddl_tables,
                    current_seq,
                    last_schema_ver,
                    sink,
                )
            } else {
                execute_single_standalone(
                    conn,
                    session_id,
                    stmt_sql,
                    &QueryParams::None,
                    staged,
                    savepoint_marks,
                    tx_ddl_tables,
                    current_seq,
                    last_schema_ver,
                    sink,
                    active_tx,
                    tx_owners,
                )
            };
            if conn.is_autocommit() {
                savepoint_marks.clear();
                tx_ddl_tables.clear();
            }
            res?;
        }
        return Ok(QueryResult::Exec {
            rows_affected: conn.total_changes().saturating_sub(before_changes),
            last_insert_rowid: conn.last_insert_rowid(),
            engine: rustsql_common::EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        });
    }

    execute_single_in_tx(
        conn,
        sql,
        params,
        staged,
        savepoint_marks,
        tx_ddl_tables,
        current_seq,
        last_schema_ver,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_single_in_tx(
    conn: &Connection,
    sql: &str,
    params: &QueryParams,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    savepoint_marks: &mut Vec<(String, usize)>,
    tx_ddl_tables: &mut HashSet<String>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
) -> Result<QueryResult> {
    let was_in_tx = !conn.is_autocommit();
    let may_commit =
        was_in_tx && (is_commit_sql(sql) || is_top_level_release_sql(sql, savepoint_marks));

    let mut candidate_seq: Option<u64> = None;
    let mut meta_sp_created = false;
    if may_commit {
        let changes_copy = staged.lock().clone();
        let has_ddl_rebuilds = !tx_ddl_tables.is_empty();
        if !changes_copy.is_empty() || has_ddl_rebuilds {
            let next_seq = *current_seq + 1;
            if is_commit_sql(sql) && conn.execute_batch("SAVEPOINT _rs_meta_seq").is_ok() {
                meta_sp_created = true;
            }
            let mut ok = true;
            if !changes_copy.is_empty() && persist_committed_seq(conn, &changes_copy, next_seq).is_err() {
                ok = false;
            }
            if ok && has_ddl_rebuilds {
                let ddl_list: Vec<String> = tx_ddl_tables.iter().cloned().collect();
                if persist_committed_seq_tables(conn, &ddl_list, next_seq).is_err() {
                    ok = false;
                }
            }
            if ok {
                candidate_seq = Some(next_seq);
            } else if meta_sp_created {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT _rs_meta_seq; RELEASE SAVEPOINT _rs_meta_seq",
                );
                meta_sp_created = false;
            }
        }
    }

    let pre_exec_mark = staged.lock().len();
    let before_changes = conn.total_changes();
    let res = execute_on_conn(conn, sql, params);

    if res.is_ok() {
        if !conn.is_autocommit() {
            record_ddl_table_targets(sql, tx_ddl_tables);
            update_savepoint_marks(sql, pre_exec_mark, staged, savepoint_marks);
        } else {
            // Transaction ended cleanly (COMMIT, top-level RELEASE, or explicit ROLLBACK).
            // Note: on ROLLBACK, SQLite's rollback_hook already cleared `staged`.
            let rolled_back = first_keyword(sql) == "ROLLBACK";
            let ddl_targets: Vec<String> = if rolled_back {
                tx_ddl_tables.clear();
                Vec::new()
            } else {
                tx_ddl_tables.drain().collect()
            };
            savepoint_marks.clear();

            if !rolled_back && let Some(next_seq) = candidate_seq {
                *current_seq = next_seq;
            }
            let changes = std::mem::take(&mut *staged.lock());
            if !rolled_back {
                if !changes.is_empty() && candidate_seq.is_none() {
                    *current_seq += 1;
                    let _ = persist_committed_seq(conn, &changes, *current_seq);
                }
                let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
                if !ddl_targets.is_empty() {
                    // Always rebuild tables touched by DROP/CREATE/ALTER inside the tx even if
                    // SQLite reused the exact same `rootpage` via its LIFO freelist.
                    sink.on_force_rebuild_tables(conn, Some(&ddl_targets));
                }
                if !changes.is_empty() {
                    // Rebuilt tables safely ignore older/equal seq via flushed_seq guard;
                    // other tables touched in the same tx receive exact incremental CDC.
                    sink.on_commit(conn, changes, *current_seq);
                }
            } else {
                let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
            }
        }
    } else if !conn.is_autocommit() {
        // Statement failed inside tx without aborting tx.
        if meta_sp_created {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT _rs_meta_seq; RELEASE SAVEPOINT _rs_meta_seq",
            );
        }
        // Only truncate `staged` if SQLite did NOT keep partial row modifications
        // (e.g. `ON CONFLICT FAIL` / `RAISE(FAIL)` preserves rows written prior to the error).
        if conn.total_changes() == before_changes {
            staged.lock().truncate(pre_exec_mark);
        }
    } else {
        // Aborted transaction (e.g., ON CONFLICT ROLLBACK)
        staged.lock().clear();
        savepoint_marks.clear();
        tx_ddl_tables.clear();
    }

    res
}

#[allow(clippy::too_many_arguments)]
fn execute_standalone(
    conn: &Connection,
    session_id: u64,
    sql: &str,
    params: &QueryParams,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    savepoint_marks: &mut Vec<(String, usize)>,
    tx_ddl_tables: &mut HashSet<String>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
    active_tx: &mut Option<(u64, Instant)>,
    tx_owners: &Arc<Mutex<HashSet<u64>>>,
) -> Result<QueryResult> {
    if params.is_empty() && has_multiple_statements(sql) {
        let stmts = split_sql_statements(sql);
        let start = Instant::now();
        let before_changes = conn.total_changes();
        for stmt_sql in stmts {
            let res = if !conn.is_autocommit() {
                execute_single_in_tx(
                    conn,
                    stmt_sql,
                    &QueryParams::None,
                    staged,
                    savepoint_marks,
                    tx_ddl_tables,
                    current_seq,
                    last_schema_ver,
                    sink,
                )
            } else {
                execute_single_standalone(
                    conn,
                    session_id,
                    stmt_sql,
                    &QueryParams::None,
                    staged,
                    savepoint_marks,
                    tx_ddl_tables,
                    current_seq,
                    last_schema_ver,
                    sink,
                    active_tx,
                    tx_owners,
                )
            };
            if conn.is_autocommit() && active_tx.is_some() {
                *active_tx = None;
                savepoint_marks.clear();
                tx_ddl_tables.clear();
                tx_owners.lock().remove(&session_id);
            }
            res?;
        }
        return Ok(QueryResult::Exec {
            rows_affected: conn.total_changes().saturating_sub(before_changes),
            last_insert_rowid: conn.last_insert_rowid(),
            engine: rustsql_common::EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        });
    }

    execute_single_standalone(
        conn,
        session_id,
        sql,
        params,
        staged,
        savepoint_marks,
        tx_ddl_tables,
        current_seq,
        last_schema_ver,
        sink,
        active_tx,
        tx_owners,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_single_standalone(
    conn: &Connection,
    session_id: u64,
    sql: &str,
    params: &QueryParams,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    savepoint_marks: &mut Vec<(String, usize)>,
    tx_ddl_tables: &mut HashSet<String>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
    active_tx: &mut Option<(u64, Instant)>,
    tx_owners: &Arc<Mutex<HashSet<u64>>>,
) -> Result<QueryResult> {
    staged.lock().clear();

    // Wrap standalone DML (e.g. `WITH ... INSERT/UPDATE/DELETE` or single DML in script)
    // in an explicit transaction so row changes and `_rustsql_meta` commit atomically.
    if is_atomic_dml_candidate(sql) && conn.is_autocommit() && conn.execute_batch("BEGIN IMMEDIATE").is_ok() {
        let before_changes = conn.total_changes();
        let res = execute_on_conn(conn, sql, params);
        if conn.is_autocommit() {
            // Aborted via ON CONFLICT ROLLBACK
            staged.lock().clear();
            return res;
        }
        let partial_commit = res.is_err() && conn.total_changes() > before_changes;
        if res.is_ok() || partial_commit {
            let changes_copy = staged.lock().clone();
            let candidate_seq = if !changes_copy.is_empty() {
                let next = *current_seq + 1;
                if persist_committed_seq(conn, &changes_copy, next).is_ok() {
                    Some(next)
                } else {
                    None
                }
            } else {
                None
            };
            match conn.execute_batch("COMMIT") {
                Ok(()) => {
                    if let Some(next) = candidate_seq {
                        *current_seq = next;
                    }
                    let changes = std::mem::take(&mut *staged.lock());
                    let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
                    if !changes.is_empty() {
                        sink.on_commit(conn, changes, *current_seq);
                    }
                    return res;
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    staged.lock().clear();
                    return Err(map_sqlite_err(e));
                }
            }
        } else {
            let _ = conn.execute_batch("ROLLBACK");
            staged.lock().clear();
            return res;
        }
    }

    let before_changes = conn.total_changes();
    let res = execute_on_conn(conn, sql, params);

    if !conn.is_autocommit() {
        // Explicit transaction started (BEGIN or top-level SAVEPOINT)!
        *active_tx = Some((session_id, Instant::now()));
        tx_owners.lock().insert(session_id);
        tx_ddl_tables.clear();
        if res.is_ok() {
            update_savepoint_marks(sql, 0, staged, savepoint_marks);
        }
        return res;
    }

    if res.is_ok() {
        let changes = std::mem::take(&mut *staged.lock());
        if !changes.is_empty() {
            *current_seq += 1;
            let _ = persist_committed_seq(conn, &changes, *current_seq);
        }
        let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
        if is_vacuum_sql(sql) {
            // VACUUM compacts and reassigns SQLite _rowid_ values; bump meta seqs and rebuild all tables
            bump_all_tables_committed_seq(conn, current_seq);
            sink.on_force_rebuild_tables(conn, None);
        } else if !changes.is_empty() {
            sink.on_commit(conn, changes, *current_seq);
        }
    } else if conn.total_changes() > before_changes {
        // ON CONFLICT FAIL / RAISE(FAIL) committed partial row writes before erroring
        let changes = std::mem::take(&mut *staged.lock());
        if !changes.is_empty() {
            *current_seq += 1;
            let _ = persist_committed_seq(conn, &changes, *current_seq);
            let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
            sink.on_commit(conn, changes, *current_seq);
        }
    } else {
        staged.lock().clear();
        let _ = sync_schema_if_changed(conn, last_schema_ver, sink);
    }
    res
}

fn execute_group_commit(
    conn: &Connection,
    batch: Vec<(String, QueryParams, oneshot::Sender<Result<QueryResult>>)>,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
) {
    staged.lock().clear();

    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
        let err_msg = e.to_string();
        for (_, _, reply) in batch {
            let _ = reply.send(Err(RustSqlError::Sqlite {
                code: 1,
                message: err_msg.clone(),
            }));
        }
        return;
    }

    let use_savepoints = batch.len() > 1;
    struct CompletedBatchItem {
        sql: String,
        params: QueryParams,
        reply: oneshot::Sender<Result<QueryResult>>,
        res: Result<QueryResult>,
    }
    let mut completed: Vec<CompletedBatchItem> = Vec::with_capacity(batch.len());

    let mut iter = batch.into_iter();
    while let Some((sql, params, reply)) = iter.next() {
        let mark = staged.lock().len();
        let before_changes = conn.total_changes();
        if use_savepoints && let Err(e) = conn.execute_batch("SAVEPOINT _rs_gc") {
            completed.push(CompletedBatchItem {
                sql,
                params,
                reply,
                res: Err(map_sqlite_err(e)),
            });
            continue;
        }

        let res = execute_on_conn(conn, &sql, &params);

        // Detect `ON CONFLICT ROLLBACK` which aborts the entire enclosing transaction in SQLite!
        if conn.is_autocommit() {
            staged.lock().clear();
            let _ = reply.send(res);
            // Replay all previously executed (now rolled-back) items & remaining items individually
            for item in completed {
                replay_single_autocommit(
                    conn,
                    &item.sql,
                    &item.params,
                    item.reply,
                    staged,
                    current_seq,
                    last_schema_ver,
                    sink,
                );
            }
            for (rem_sql, rem_params, rem_reply) in iter {
                replay_single_autocommit(
                    conn,
                    &rem_sql,
                    &rem_params,
                    rem_reply,
                    staged,
                    current_seq,
                    last_schema_ver,
                    sink,
                );
            }
            return;
        }

        let partial_commit = res.is_err() && conn.total_changes() > before_changes;
        if use_savepoints {
            if res.is_ok() || partial_commit {
                // Keep rows committed by ON CONFLICT FAIL / RAISE(FAIL) per SQLite semantics
                let _ = conn.execute_batch("RELEASE SAVEPOINT _rs_gc");
            } else {
                let _ = conn.execute_batch("ROLLBACK TO SAVEPOINT _rs_gc; RELEASE SAVEPOINT _rs_gc");
                staged.lock().truncate(mark);
            }
        } else if res.is_err() && !partial_commit {
            staged.lock().clear();
        }
        completed.push(CompletedBatchItem {
            sql,
            params,
            reply,
            res,
        });
    }

    let has_changes = !staged.lock().is_empty();
    let candidate_seq = if has_changes {
        let next = *current_seq + 1;
        let snapshot = staged.lock().clone();
        if let Err(e) = persist_committed_seq(conn, &snapshot, next) {
            let _ = conn.execute_batch("ROLLBACK");
            staged.lock().clear();
            let err_msg = format!("failed to persist commit sequence: {e}");
            for item in completed {
                let _ = item.reply.send(Err(RustSqlError::Sqlite {
                    code: 1,
                    message: err_msg.clone(),
                }));
            }
            return;
        }
        Some(next)
    } else {
        None
    };

    match conn.execute_batch("COMMIT") {
        Ok(()) => {
            if let Some(next) = candidate_seq {
                *current_seq = next;
            }
            let changes = std::mem::take(&mut *staged.lock());
            if !changes.is_empty() {
                sink.on_commit(conn, changes, *current_seq);
            }
            sync_schema_if_changed(conn, last_schema_ver, sink);
            for item in completed {
                let _ = item.reply.send(item.res);
            }
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            staged.lock().clear();
            let err_msg = format!("group commit failed: {e}");
            for item in completed {
                let _ = item.reply.send(Err(RustSqlError::Sqlite {
                    code: 1,
                    message: err_msg.clone(),
                }));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_single_autocommit(
    conn: &Connection,
    sql: &str,
    params: &QueryParams,
    reply: oneshot::Sender<Result<QueryResult>>,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
) {
    if reply.is_closed() {
        return;
    }
    staged.lock().clear();
    let wrapped = conn.is_autocommit() && conn.execute_batch("BEGIN IMMEDIATE").is_ok();
    let before_changes = conn.total_changes();
    let res = execute_on_conn(conn, sql, params);
    let partial_commit = res.is_err() && conn.total_changes() > before_changes;

    if wrapped {
        if conn.is_autocommit() {
            // Aborted via ON CONFLICT ROLLBACK
            staged.lock().clear();
            let _ = reply.send(res);
            return;
        }
        if res.is_ok() || partial_commit {
            let changes_copy = staged.lock().clone();
            let candidate_seq = if !changes_copy.is_empty() {
                let next = *current_seq + 1;
                if persist_committed_seq(conn, &changes_copy, next).is_ok() {
                    Some(next)
                } else {
                    None
                }
            } else {
                None
            };
            match conn.execute_batch("COMMIT") {
                Ok(()) => {
                    if let Some(next) = candidate_seq {
                        *current_seq = next;
                    }
                    let changes = std::mem::take(&mut *staged.lock());
                    if !changes.is_empty() {
                        sink.on_commit(conn, changes, *current_seq);
                    }
                    sync_schema_if_changed(conn, last_schema_ver, sink);
                    let _ = reply.send(res);
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    staged.lock().clear();
                    let _ = reply.send(Err(map_sqlite_err(e)));
                }
            }
        } else {
            let _ = conn.execute_batch("ROLLBACK");
            staged.lock().clear();
            let _ = reply.send(res);
        }
        return;
    }

    if res.is_ok() || partial_commit {
        let changes = std::mem::take(&mut *staged.lock());
        if !changes.is_empty() {
            *current_seq += 1;
            let _ = persist_committed_seq(conn, &changes, *current_seq);
            sink.on_commit(conn, changes, *current_seq);
        }
        sync_schema_if_changed(conn, last_schema_ver, sink);
    } else {
        staged.lock().clear();
    }
    let _ = reply.send(res);
}

fn sync_schema_if_changed(conn: &Connection, last_schema_ver: &mut i64, sink: &dyn ChangeSink) -> bool {
    if let Ok(ver) = get_schema_version(conn)
        && ver != *last_schema_ver
    {
        *last_schema_ver = ver;
        sink.on_schema_change(conn, ver);
        return true;
    }
    false
}

/// Extract lexical SQL identifier/keyword tokens outside comments, preserving quoted strings
/// (including `'...'`, `"..."`, `[...]`, and `` `...` `` with spaces) as single unquoted tokens.
fn lex_sql_tokens(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b';' {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        val.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                if let Some(ch) = sql[i..].chars().next() {
                    val.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(val.to_ascii_lowercase());
            continue;
        }
        if b == b'[' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            tokens.push(sql[start..i].to_ascii_lowercase());
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(sql[start..i].to_ascii_lowercase());
            continue;
        }
        // Single punctuation token (e.g. `(`, `.`)
        tokens.push((b as char).to_string());
        i += 1;
    }
    tokens
}

/// Record target table names for `DROP TABLE`, `CREATE TABLE`, or `ALTER TABLE` executed inside an
/// explicit transaction so COMMIT forces a columnar rebuild even if `rootpage` is reused.
fn record_ddl_table_targets(sql: &str, targets: &mut HashSet<String>) {
    for part in split_sql_statements(sql) {
        let toks = lex_sql_tokens(part);
        if toks.len() < 3 {
            continue;
        }
        match (toks[0].as_str(), toks[1].as_str()) {
            ("drop", "table") => {
                let mut idx = 2;
                if toks.get(idx).map(|s| s.as_str()) == Some("if")
                    && toks.get(idx + 1).map(|s| s.as_str()) == Some("exists")
                {
                    idx += 2;
                }
                if toks.get(idx + 1).map(|s| s.as_str()) == Some(".") {
                    idx += 2;
                }
                if let Some(name) = toks.get(idx) {
                    targets.insert(name.clone());
                }
            }
            ("create", "table") => {
                let mut idx = 2;
                if toks.get(idx).map(|s| s.as_str()) == Some("if")
                    && toks.get(idx + 1).map(|s| s.as_str()) == Some("not")
                    && toks.get(idx + 2).map(|s| s.as_str()) == Some("exists")
                {
                    idx += 3;
                }
                if toks.get(idx + 1).map(|s| s.as_str()) == Some(".") {
                    idx += 2;
                }
                if let Some(name) = toks.get(idx) {
                    targets.insert(name.clone());
                }
            }
            ("alter", "table") => {
                let mut idx = 2;
                if toks.get(idx + 1).map(|s| s.as_str()) == Some(".") {
                    idx += 2;
                }
                if let Some(name) = toks.get(idx) {
                    targets.insert(name.clone());
                }
            }
            _ => {}
        }
    }
}

fn first_keyword(sql: &str) -> String {
    let s = strip_leading_comments(sql);
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

fn is_commit_sql(sql: &str) -> bool {
    matches!(first_keyword(sql).as_str(), "COMMIT" | "END")
}

fn is_vacuum_sql(sql: &str) -> bool {
    split_sql_statements(sql)
        .iter()
        .any(|part| first_keyword(part) == "VACUUM")
}

fn is_atomic_dml_candidate(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    matches!(
        first_keyword(sql).as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "WITH"
    )
}

/// Detect whether `sql` is a `RELEASE [SAVEPOINT] <name>` that releases the outermost savepoint
/// (ending a transaction started by a top-level `SAVEPOINT`).
fn is_top_level_release_sql(sql: &str, marks: &[(String, usize)]) -> bool {
    let tokens = lex_sql_tokens(sql);
    if tokens.first().map(|s| s.as_str()) != Some("release") {
        return false;
    }
    let name = if tokens.len() >= 3 && tokens[1] == "savepoint" {
        &tokens[2]
    } else if tokens.len() >= 2 {
        &tokens[1]
    } else {
        return false;
    };
    marks.first().is_some_and(|(n, _)| n == name)
}

/// Synchronize `staged` CDC buffer with explicit user `SAVEPOINT` / `ROLLBACK TO` / `RELEASE`
/// commands inside an active transaction, supporting `'...'`, `"..."`, `[...]`, `` `...` `` names
/// and inline SQL comments.
fn update_savepoint_marks(
    sql: &str,
    pre_exec_mark: usize,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    marks: &mut Vec<(String, usize)>,
) {
    for part in split_sql_statements(sql) {
        let tokens = lex_sql_tokens(part);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "savepoint" if tokens.len() >= 2 => {
                marks.push((tokens[1].clone(), pre_exec_mark));
            }
            "release" => {
                let name = if tokens.len() >= 3 && tokens[1] == "savepoint" {
                    &tokens[2]
                } else if tokens.len() >= 2 {
                    &tokens[1]
                } else {
                    continue;
                };
                if let Some(pos) = marks.iter().rposition(|(n, _)| n == name) {
                    marks.truncate(pos);
                }
            }
            "rollback" => {
                // ROLLBACK [TRANSACTION] TO [SAVEPOINT] <name>
                let mut idx = 1usize;
                if tokens.get(idx).map(|s| s.as_str()) == Some("transaction") {
                    idx += 1;
                }
                if tokens.get(idx).map(|s| s.as_str()) == Some("to") {
                    idx += 1;
                    if tokens.get(idx).map(|s| s.as_str()) == Some("savepoint") {
                        idx += 1;
                    }
                    if let Some(name) = tokens.get(idx)
                        && let Some(pos) = marks.iter().rposition(|(n, _)| n == name)
                    {
                        let mark = marks[pos].1;
                        staged.lock().truncate(mark);
                        // Keep savepoint `pos` active until RELEASE per SQLite spec; drop deeper ones.
                        marks.truncate(pos + 1);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_group_committable(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    matches!(
        first_keyword(sql).as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE"
    )
}
