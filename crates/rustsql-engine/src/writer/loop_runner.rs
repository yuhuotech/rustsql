use super::exec::{first_keyword, is_group_committable};
use super::{
    ChangeSink, CtrlCmd, RowChange, WriterCmd, WriterStats, read_last_raft_index,
    read_max_committed_seq,
};
use crate::sqlite_util::{get_schema_version, rusqlite_ref_to_sql_value};
use flume::Receiver;
use parking_lot::Mutex;
use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};
use tracing::{debug, error, warn};

enum NextEvent {
    Ctrl(CtrlCmd),
    Work(WriterCmd),
    Disconnected,
}

/// Encapsulates all single-threaded writer runtime state so execution helpers stay cohesive.
pub(super) struct WriterRuntime<'a> {
    pub(super) conn: &'a Connection,
    pub(super) staged: Arc<Mutex<Vec<RowChange>>>,
    /// `(savepoint_name, staged_len, tx_cdc_events_len)`
    pub(super) savepoint_marks: Vec<(String, usize, usize)>,
    pub(super) tx_ddl_tables: HashSet<String>,
    pub(super) tx_cdc_events: Vec<crate::cdc::StagedCdcEvent>,
    pub(super) timed_out_sessions: HashSet<u64>,
    pub(super) parked: VecDeque<WriterCmd>,
    pub(super) current_seq: u64,
    pub(super) last_raft_index: u64,
    pub(super) raft_state_ready: bool,
    pub(super) last_schema_ver: i64,
    pub(super) active_tx: Option<(u64, Instant)>,
    pub(super) tx_started_by_begin: bool,
    pub(super) meta_changes: u64,
    pub(super) cdc_enabled: bool,
    pub(super) next_cdc_event_id: u64,
    pub(super) cdc_col_cache: HashMap<String, Vec<String>>,
    pub(super) cdc_notify: Arc<Notify>,
    pub(super) sink: Arc<dyn ChangeSink>,
    pub(super) stats: Arc<WriterStats>,
    pub(super) tx_owners: Arc<Mutex<HashSet<u64>>>,
    tx_timeout: Duration,
    max_wait: Duration,
    max_batch: usize,
    pending_shutdown: Option<oneshot::Sender<()>>,
}

impl<'a> WriterRuntime<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        conn: &'a Connection,
        staged: Arc<Mutex<Vec<RowChange>>>,
        cfg: &SqliteConfig,
        sink: Arc<dyn ChangeSink>,
        stats: Arc<WriterStats>,
        tx_owners: Arc<Mutex<HashSet<u64>>>,
        cdc_enabled: bool,
        cdc_notify: Arc<Notify>,
    ) -> Self {
        let last_raft_index = read_last_raft_index(conn);
        let next_cdc_event_id = if cdc_enabled {
            crate::cdc::read_next_event_id(conn)
        } else {
            1
        };
        Self {
            current_seq: read_max_committed_seq(conn),
            last_raft_index,
            raft_state_ready: last_raft_index > 0,
            last_schema_ver: get_schema_version(conn).unwrap_or(0),
            conn,
            staged,
            savepoint_marks: Vec::new(),
            tx_ddl_tables: HashSet::new(),
            tx_cdc_events: Vec::new(),
            timed_out_sessions: HashSet::new(),
            parked: VecDeque::new(),
            active_tx: None,
            tx_started_by_begin: false,
            meta_changes: 0,
            cdc_enabled,
            next_cdc_event_id,
            cdc_col_cache: HashMap::new(),
            cdc_notify,
            sink,
            stats,
            tx_owners,
            tx_timeout: Duration::from_millis(cfg.tx_timeout_ms.max(1000)),
            max_wait: Duration::from_micros(cfg.group_commit_max_wait_us),
            max_batch: cfg.group_commit_max_batch.max(1),
            pending_shutdown: None,
        }
    }

    fn rollback_active_tx(&mut self, owner_sid: u64, mark_timed_out: bool) {
        let _ = self.conn.execute_batch("ROLLBACK");
        self.staged.lock().clear();
        self.savepoint_marks.clear();
        self.tx_ddl_tables.clear();
        self.tx_cdc_events.clear();
        self.cdc_col_cache.clear();
        self.resync_cdc_event_id();
        self.active_tx = None;
        self.tx_started_by_begin = false;
        self.tx_owners.lock().remove(&owner_sid);
        if mark_timed_out {
            self.timed_out_sessions.insert(owner_sid);
        }
    }

    fn finish_shutdown(&mut self, reply: oneshot::Sender<()>) {
        if self.active_tx.is_some() {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.staged.lock().clear();
            self.savepoint_marks.clear();
            self.tx_ddl_tables.clear();
            self.tx_cdc_events.clear();
            self.tx_started_by_begin = false;
            self.tx_owners.lock().clear();
        } else {
            let _ = self.sink.on_optimize_table(self.conn, None);
        }
        let _ = reply.send(());
    }

    fn handle_ctrl_cmd(&mut self, ctrl: CtrlCmd) {
        match ctrl {
            CtrlCmd::SessionClosed { session_id } => {
                self.timed_out_sessions.remove(&session_id);
                if self.active_tx.is_some_and(|(owner, _)| owner == session_id) {
                    debug!("session {session_id} closed mid-transaction; rolling back");
                    self.rollback_active_tx(session_id, false);
                }
            }
            CtrlCmd::ForceRollbackTx { session_id, reply } => {
                self.timed_out_sessions.remove(&session_id);
                if self.active_tx.is_some_and(|(owner, _)| owner == session_id) {
                    self.rollback_active_tx(session_id, false);
                }
                let _ = reply.send(());
            }
            CtrlCmd::ApplyDeterministicBatch { items, reply } => {
                if let Some((owner_sid, _)) = self.active_tx {
                    warn!(
                        "preempting active preview transaction for session {owner_sid} to apply Raft batch"
                    );
                    self.rollback_active_tx(owner_sid, true);
                }
                let results = self.execute_deterministic_batch(items);
                let _ = reply.send(results);
            }
            CtrlCmd::ApplyDeterministicTx {
                log_index,
                steps,
                reply,
            } => {
                if let Some((owner_sid, _)) = self.active_tx {
                    warn!(
                        "preempting active preview transaction for session {owner_sid} to apply Raft tx"
                    );
                    self.rollback_active_tx(owner_sid, true);
                }
                let res = self.execute_deterministic_tx(log_index, steps);
                let _ = reply.send(res);
            }
            CtrlCmd::PruneCdc {
                retention_secs,
                max_events,
                reply,
            } => {
                // Defer pruning while an explicit user transaction is open on this connection.
                let res = if !self.cdc_enabled || self.active_tx.is_some() || !self.conn.is_autocommit()
                {
                    Ok(0)
                } else {
                    let now_ms = crate::det_vfs::effective_wall_time_ms();
                    let r = crate::cdc::prune_cdc_log(
                        self.conn,
                        retention_secs,
                        max_events,
                        now_ms,
                        crate::cdc::DEFAULT_PRUNE_BATCH_SIZE,
                    );
                    self.resync_cdc_event_id();
                    r
                };
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                } else if let Err(e) = res {
                    warn!("background CDC log prune failed: {e}");
                }
            }
            CtrlCmd::Shutdown { reply } => {
                self.pending_shutdown = Some(reply);
            }
        }
    }

    /// Process one iteration while an explicit transaction owns the writer. Returns `false` to exit.
    fn step_active_tx(
        &mut self,
        owner_sid: u64,
        started_at: Instant,
        rx: &Receiver<WriterCmd>,
        ctrl_rx: &Receiver<CtrlCmd>,
    ) -> bool {
        while let Ok(ctrl) = ctrl_rx.try_recv() {
            self.handle_ctrl_cmd(ctrl);
            if self.pending_shutdown.is_some() || self.active_tx.is_none() {
                return true;
            }
        }

        let remaining = self.tx_timeout.saturating_sub(started_at.elapsed());
        if remaining.is_zero() {
            warn!("explicit transaction for session {owner_sid} timed out; auto-rolling back");
            self.rollback_active_tx(owner_sid, true);
            return true;
        }

        let wait = remaining.min(Duration::from_millis(200));
        let event = match flume::Selector::new()
            .recv(ctrl_rx, |res| match res {
                Ok(c) => NextEvent::Ctrl(c),
                Err(_) => NextEvent::Disconnected,
            })
            .recv(rx, |res| match res {
                Ok(w) => NextEvent::Work(w),
                Err(_) => NextEvent::Disconnected,
            })
            .wait_timeout(wait)
        {
            Ok(ev) => ev,
            Err(flume::select::SelectError::Timeout) => return true,
        };

        match event {
            NextEvent::Disconnected => return false,
            NextEvent::Ctrl(ctrl) => {
                self.handle_ctrl_cmd(ctrl);
            }
            NextEvent::Work(WriterCmd::Exec {
                session_id,
                sql,
                params,
                reply,
            }) if session_id == owner_sid => {
                if reply.is_closed() {
                    return true;
                }
                let res = self.execute_in_explicit_tx(session_id, &sql, &params);
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                if self.conn.is_autocommit() {
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_cdc_events.clear();
                    self.tx_owners.lock().remove(&owner_sid);
                }
                let _ = reply.send(res);
            }
            NextEvent::Work(WriterCmd::ExecDeterministic {
                session_id,
                item,
                reply,
            }) if session_id == owner_sid => {
                if reply.is_closed() {
                    return true;
                }
                let res = crate::det_vfs::with_deterministic_context(
                    item.wall_time_ms,
                    item.rng_seed,
                    || self.execute_in_explicit_tx(session_id, &item.sql, &item.params),
                );
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                if self.conn.is_autocommit() {
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_cdc_events.clear();
                    self.tx_owners.lock().remove(&owner_sid);
                }
                let _ = reply.send(res);
            }
            NextEvent::Work(other) => {
                self.parked.push_back(other);
            }
        }
        true
    }

    /// Check and handle a session whose previous explicit transaction auto-rolled back on timeout.
    /// Returns `true` if the command was completely handled and should not proceed to execution.
    fn handle_timed_out_session(
        &mut self,
        session_id: u64,
        sql: &str,
        reply: &mut Option<oneshot::Sender<Result<QueryResult>>>,
    ) -> bool {
        if !self.timed_out_sessions.contains(&session_id) {
            return false;
        }
        let kw = first_keyword(sql);
        if kw == "ROLLBACK" {
            self.timed_out_sessions.remove(&session_id);
            if let Some(tx) = reply.take() {
                let _ = tx.send(Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: 0,
                }));
            }
            return true;
        }
        if kw == "BEGIN" {
            self.timed_out_sessions.remove(&session_id);
            return false;
        }
        if let Some(tx) = reply.take() {
            let _ = tx.send(Err(RustSqlError::Timeout(
                "explicit transaction timed out and was rolled back; issue ROLLBACK or BEGIN to continue"
                    .to_string(),
            )));
        }
        true
    }

    /// Process one iteration in autocommit / Group Commit mode. Returns `false` to exit.
    fn step_autocommit(&mut self, rx: &Receiver<WriterCmd>, ctrl_rx: &Receiver<CtrlCmd>) -> bool {
        while let Ok(ctrl) = ctrl_rx.try_recv() {
            self.handle_ctrl_cmd(ctrl);
            if self.pending_shutdown.is_some() {
                return true;
            }
        }

        let first_cmd = if let Some(c) = self.parked.pop_front() {
            c
        } else {
            let ev = flume::Selector::new()
                .recv(ctrl_rx, |res| match res {
                    Ok(c) => NextEvent::Ctrl(c),
                    Err(_) => NextEvent::Disconnected,
                })
                .recv(rx, |res| match res {
                    Ok(w) => NextEvent::Work(w),
                    Err(_) => NextEvent::Disconnected,
                })
                .wait();
            match ev {
                NextEvent::Disconnected => return false,
                NextEvent::Ctrl(ctrl) => {
                    self.handle_ctrl_cmd(ctrl);
                    return true;
                }
                NextEvent::Work(c) => c,
            }
        };

        match first_cmd {
            WriterCmd::FlushFence { reply } => {
                let _ = reply.send(());
            }
            WriterCmd::ExecDeterministic {
                session_id,
                item,
                reply,
            } => {
                if reply.is_closed() {
                    return true;
                }
                let mut reply_opt = Some(reply);
                if self.handle_timed_out_session(session_id, &item.sql, &mut reply_opt) {
                    return true;
                }
                let reply = reply_opt.expect("reply present when not handled");
                let res = crate::det_vfs::with_deterministic_context(
                    item.wall_time_ms,
                    item.rng_seed,
                    || self.execute_standalone(session_id, &item.sql, &item.params),
                );
                self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                if reply.send(res).is_err()
                    && self.active_tx.is_some_and(|(sid, _)| sid == session_id)
                {
                    self.rollback_active_tx(session_id, false);
                }
            }
            WriterCmd::Exec {
                session_id,
                sql,
                params,
                reply,
            } => {
                if reply.is_closed() {
                    return true;
                }
                let mut reply_opt = Some(reply);
                if self.handle_timed_out_session(session_id, &sql, &mut reply_opt) {
                    return true;
                }
                let reply = reply_opt.expect("reply present when not handled");
                if !is_group_committable(&sql) {
                    let res = self.execute_standalone(session_id, &sql, &params);
                    self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                    if reply.send(res).is_err()
                        && self.active_tx.is_some_and(|(sid, _)| sid == session_id)
                    {
                        debug!(
                            "session {session_id} receiver dropped right after opening tx; rolling back"
                        );
                        self.rollback_active_tx(session_id, false);
                    }
                    return true;
                }
                self.collect_and_run_group_commit(sql, params, reply, rx);
            }
        }
        true
    }

    fn collect_and_run_group_commit(
        &mut self,
        first_sql: String,
        first_params: QueryParams,
        first_reply: oneshot::Sender<Result<QueryResult>>,
        rx: &Receiver<WriterCmd>,
    ) {
        let mut batch = vec![(first_sql, first_params, first_reply)];
        let deadline = Instant::now() + self.max_wait;

        while batch.len() < self.max_batch {
            let next = if let Some(p) = self.parked.pop_front() {
                Some(p)
            } else {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                rx.recv_timeout(rem).ok()
            };
            let Some(cmd) = next else { break };
            match cmd {
                WriterCmd::Exec {
                    session_id: sid,
                    sql: s,
                    params: p,
                    reply: r,
                } if !r.is_closed()
                    && !self.timed_out_sessions.contains(&sid)
                    && is_group_committable(&s) =>
                {
                    batch.push((s, p, r));
                }
                WriterCmd::Exec { reply: r, .. } if r.is_closed() => {}
                other => {
                    self.parked.push_front(other);
                    break;
                }
            }
        }

        let batch_len = batch.len() as u64;
        self.execute_group_commit(batch);
        self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
        self.stats.write_ops.fetch_add(batch_len, Ordering::Relaxed);
    }
}

fn install_cdc_hooks(
    conn: &mut Connection,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    capture_full_old: bool,
) {
    let staged_pre = Arc::clone(staged);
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
                    let old_values = if capture_full_old || old_rowid == 0 {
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
                    let old_values = if capture_full_old || old_rowid == 0 {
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

    let staged_rb = Arc::clone(staged);
    if let Err(e) = conn.rollback_hook(Some(move || {
        staged_rb.lock().clear();
    })) {
        error!("failed to register rollback_hook: {e}");
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_writer_loop(
    conn: &mut Connection,
    cfg: SqliteConfig,
    rx: Receiver<WriterCmd>,
    ctrl_rx: Receiver<CtrlCmd>,
    sink: Arc<dyn ChangeSink>,
    stats: Arc<WriterStats>,
    tx_owners: Arc<Mutex<HashSet<u64>>>,
    cdc_enabled: bool,
    cdc_notify: Arc<Notify>,
) {
    let staged: Arc<Mutex<Vec<RowChange>>> = Arc::new(Mutex::new(Vec::new()));
    install_cdc_hooks(conn, &staged, cdc_enabled);

    let mut rt = WriterRuntime::new(
        conn,
        staged,
        &cfg,
        sink,
        stats,
        tx_owners,
        cdc_enabled,
        cdc_notify,
    );
    loop {
        if let Some(reply) = rt.pending_shutdown.take() {
            rt.finish_shutdown(reply);
            break;
        }
        let keep_running = if let Some((owner_sid, started_at)) = rt.active_tx {
            rt.step_active_tx(owner_sid, started_at, &rx, &ctrl_rx)
        } else {
            rt.step_autocommit(&rx, &ctrl_rx)
        };
        if !keep_running {
            break;
        }
    }
}
