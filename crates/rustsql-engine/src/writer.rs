use crate::sqlite_util::{
    execute_on_conn, get_schema_version, map_sqlite_err, open_sqlite_conn,
    rusqlite_ref_to_sql_value,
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
                run_writer_loop(&mut conn, &db_path, cfg, rx, sink, stats_clone, owners_clone);
            })
            .map_err(|e| RustSqlError::Internal(format!("failed to spawn writer thread: {e}")))?;

        Ok(Self {
            tx,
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
        if self.tx_owners.lock().contains(&session_id) {
            let _ = self.tx.send(WriterCmd::SessionClosed { session_id });
        }
    }

    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send_async(WriterCmd::Shutdown { reply: reply_tx })
            .await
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
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _rustsql_meta (
            table_name TEXT PRIMARY KEY,
            committed_seq INTEGER NOT NULL
        );",
    )
    .map_err(map_sqlite_err)?;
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
        map.insert(k, v);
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
        touched.insert(tbl.as_str());
    }
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO _rustsql_meta (table_name, committed_seq) VALUES (?1, ?2)
             ON CONFLICT(table_name) DO UPDATE SET committed_seq = excluded.committed_seq",
        )
        .map_err(map_sqlite_err)?;
    for tbl in touched {
        stmt.execute(rusqlite::params![tbl, seq as i64])
            .map_err(map_sqlite_err)?;
    }
    Ok(())
}

fn run_writer_loop(
    conn: &mut Connection,
    _db_path: &Path,
    cfg: SqliteConfig,
    rx: Receiver<WriterCmd>,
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
    let mut parked: VecDeque<WriterCmd> = VecDeque::new();

    let tx_timeout = Duration::from_millis(cfg.tx_timeout_ms.max(1000));
    let max_wait = Duration::from_micros(cfg.group_commit_max_wait_us);
    let max_batch = cfg.group_commit_max_batch.max(1);

    loop {
        // 1. Handle active explicit transaction mode
        if let Some((owner_sid, started_at)) = active_tx {
            let remaining = tx_timeout.saturating_sub(started_at.elapsed());
            if remaining.is_zero() {
                warn!("explicit transaction for session {owner_sid} timed out; auto-rolling back");
                let _ = conn.execute_batch("ROLLBACK");
                staged.lock().clear();
                savepoint_marks.clear();
                active_tx = None;
                tx_owners.lock().remove(&owner_sid);
                continue;
            }

            let cmd = match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
                Ok(c) => c,
                Err(flume::RecvTimeoutError::Timeout) => continue,
                Err(flume::RecvTimeoutError::Disconnected) => break,
            };

            match cmd {
                WriterCmd::SessionClosed { session_id } if session_id == owner_sid => {
                    debug!("session {owner_sid} closed mid-transaction; rolling back");
                    let _ = conn.execute_batch("ROLLBACK");
                    staged.lock().clear();
                    savepoint_marks.clear();
                    active_tx = None;
                    tx_owners.lock().remove(&owner_sid);
                }
                WriterCmd::Shutdown { reply } => {
                    let _ = conn.execute_batch("ROLLBACK");
                    staged.lock().clear();
                    savepoint_marks.clear();
                    tx_owners.lock().clear();
                    let _ = reply.send(());
                    break;
                }
                WriterCmd::Exec {
                    session_id,
                    sql,
                    params,
                    reply,
                } if session_id == owner_sid => {
                    // Check if user is ending transaction via COMMIT/END
                    let is_commit = is_commit_sql(&sql);
                    if is_commit {
                        let changes_snapshot_empty = staged.lock().is_empty();
                        if !changes_snapshot_empty {
                            current_seq += 1;
                            let changes_copy = staged.lock().clone();
                            let _ = persist_committed_seq(conn, &changes_copy, current_seq);
                        }
                    }

                    let pre_exec_mark = staged.lock().len();
                    let res = execute_on_conn(conn, &sql, &params);
                    stats.write_ops.fetch_add(1, Ordering::Relaxed);

                    if res.is_ok() {
                        // Track nested SAVEPOINT / ROLLBACK TO SAVEPOINT / RELEASE inside explicit tx
                        update_savepoint_marks(&sql, pre_exec_mark, &staged, &mut savepoint_marks);
                    } else if !conn.is_autocommit() {
                        // Statement failed inside tx without aborting tx -> discard partial row changes
                        staged.lock().truncate(pre_exec_mark);
                    }

                    if conn.is_autocommit() {
                        // Transaction ended (COMMIT, ROLLBACK, or ON CONFLICT ROLLBACK)
                        active_tx = None;
                        savepoint_marks.clear();
                        tx_owners.lock().remove(&owner_sid);

                        if res.is_ok() {
                            let changes = std::mem::take(&mut *staged.lock());
                            if !changes.is_empty() {
                                sink.on_commit(conn, changes, current_seq);
                            }
                            sync_schema_if_changed(conn, &mut last_schema_ver, &*sink);
                        } else {
                            staged.lock().clear();
                        }
                    }
                    let _ = reply.send(res);
                }
                other => {
                    parked.push_back(other);
                }
            }
            continue;
        }

        // 2. Normal auto-commit & Group Commit mode
        let first_cmd = if let Some(c) = parked.pop_front() {
            c
        } else {
            match rx.recv() {
                Ok(c) => c,
                Err(_) => break,
            }
        };

        match first_cmd {
            WriterCmd::Shutdown { reply } => {
                let _ = sink.on_optimize_table(conn, None);
                let _ = reply.send(());
                break;
            }
            WriterCmd::SessionClosed { .. } => continue,
            WriterCmd::Optimize { table, reply } => {
                let res = sink.on_optimize_table(conn, table.as_deref());
                let _ = reply.send(res);
                continue;
            }
            WriterCmd::Exec {
                session_id,
                sql,
                params,
                reply,
            } => {
                // Statements that manage transactions or DDL / PRAGMA / VACUUM run standalone
                if !is_group_committable(&sql) {
                    let res = execute_standalone(
                        conn,
                        session_id,
                        &sql,
                        &params,
                        &staged,
                        &mut current_seq,
                        &mut last_schema_ver,
                        &*sink,
                        &mut active_tx,
                        &tx_owners,
                    );
                    stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    stats.write_ops.fetch_add(1, Ordering::Relaxed);
                    let _ = reply.send(res);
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
                        } if is_group_committable(&s) => {
                            let _ = sid;
                            batch.push((s, p, r));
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

#[allow(clippy::too_many_arguments)]
fn execute_standalone(
    conn: &Connection,
    session_id: u64,
    sql: &str,
    params: &QueryParams,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    current_seq: &mut u64,
    last_schema_ver: &mut i64,
    sink: &dyn ChangeSink,
    active_tx: &mut Option<(u64, Instant)>,
    tx_owners: &Arc<Mutex<HashSet<u64>>>,
) -> Result<QueryResult> {
    staged.lock().clear();
    let res = execute_on_conn(conn, sql, params);

    if !conn.is_autocommit() {
        // Explicit transaction started!
        *active_tx = Some((session_id, Instant::now()));
        tx_owners.lock().insert(session_id);
        return res;
    }

    if res.is_ok() {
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

    let mut replies: Vec<(oneshot::Sender<Result<QueryResult>>, Result<QueryResult>)> =
        Vec::with_capacity(batch.len());
    let use_savepoints = batch.len() > 1;

    for (sql, params, reply) in batch {
        let mark = staged.lock().len();
        if use_savepoints && let Err(e) = conn.execute_batch("SAVEPOINT _rs_gc") {
            replies.push((reply, Err(map_sqlite_err(e))));
            continue;
        }

        let res = execute_on_conn(conn, &sql, &params);
        if use_savepoints {
            if res.is_ok() {
                let _ = conn.execute_batch("RELEASE SAVEPOINT _rs_gc");
            } else {
                let _ = conn.execute_batch("ROLLBACK TO SAVEPOINT _rs_gc; RELEASE SAVEPOINT _rs_gc");
                staged.lock().truncate(mark);
            }
        } else if res.is_err() {
            staged.lock().clear();
        }
        replies.push((reply, res));
    }

    let has_changes = !staged.lock().is_empty();
    if has_changes {
        *current_seq += 1;
        let snapshot = staged.lock().clone();
        let _ = persist_committed_seq(conn, &snapshot, *current_seq);
    }

    match conn.execute_batch("COMMIT") {
        Ok(()) => {
            let changes = std::mem::take(&mut *staged.lock());
            if !changes.is_empty() {
                sink.on_commit(conn, changes, *current_seq);
            }
            sync_schema_if_changed(conn, last_schema_ver, sink);
            for (reply, res) in replies {
                let _ = reply.send(res);
            }
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            staged.lock().clear();
            let err_msg = format!("group commit failed: {e}");
            for (reply, _) in replies {
                let _ = reply.send(Err(RustSqlError::Sqlite {
                    code: 1,
                    message: err_msg.clone(),
                }));
            }
        }
    }
}

fn sync_schema_if_changed(conn: &Connection, last_schema_ver: &mut i64, sink: &dyn ChangeSink) {
    if let Ok(ver) = get_schema_version(conn)
        && ver != *last_schema_ver
    {
        *last_schema_ver = ver;
        sink.on_schema_change(conn, ver);
    }
}

fn first_keyword(sql: &str) -> String {
    // Strip leading whitespace and simple comments
    let mut s = sql.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("").trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("").trim_start();
        } else {
            break;
        }
    }
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

fn is_commit_sql(sql: &str) -> bool {
    matches!(first_keyword(sql).as_str(), "COMMIT" | "END")
}

/// Synchronize `staged` CDC buffer with explicit user `SAVEPOINT` / `ROLLBACK TO` / `RELEASE`
/// commands inside an active transaction, since SQLite only invokes `rollback_hook` on top-level ROLLBACK.
fn update_savepoint_marks(
    sql: &str,
    pre_exec_mark: usize,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    marks: &mut Vec<(String, usize)>,
) {
    for part in sql.split(';') {
        let tokens: Vec<String> = part
            .split_whitespace()
            .map(|t| t.trim_matches(['"', '`', '[', ']']).to_ascii_lowercase())
            .collect();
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
                if let Some(to_idx) = tokens.iter().position(|t| t == "to") {
                    let name = if tokens.get(to_idx + 1).map(|s| s.as_str()) == Some("savepoint") {
                        tokens.get(to_idx + 2)
                    } else {
                        tokens.get(to_idx + 1)
                    };
                    if let Some(name) = name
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
    if crate::sqlite_util::has_multiple_statements(sql) {
        return false;
    }
    matches!(
        first_keyword(sql).as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE"
    )
}
