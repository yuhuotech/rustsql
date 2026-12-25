use super::exec::{first_keyword, is_group_committable};
use super::{
    ChangeSink, CtrlCmd, RowChange, WriterCmd, WriterStats, read_last_raft_index,
    read_max_committed_seq,
};
use crate::cdc::{
    CdcBinlog, CdcColumnCache, StageMark, TxCdcStage, encode_preupdate_case, encode_staged_payload,
    lookup_cached_columns_json, refresh_schema_column_cache,
};
use crate::sqlite_util::{
    get_schema_version, introspect_shadow_tables, rusqlite_ref_to_sql_value,
};
use flume::Receiver;
use parking_lot::Mutex;
use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rustsql_common::{
    CdcTableFilter, QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};
use tracing::{debug, error, warn};

const STAGED_SHRINK_THRESHOLD: usize = 4096;

enum NextEvent {
    Ctrl(CtrlCmd),
    Work(WriterCmd),
    Disconnected,
}

/// Single-writer hook state shared with SQLite's `preupdate_hook` and `rollback_hook`.
/// Consolidates columnar `RowChange` staging and bounded-memory streaming `TxCdcStage` under
/// one uncontended lock with reusable encoding scratch buffers (zero per-row CDC heap allocs).
pub(super) struct HookCapture {
    pub(super) staged: Vec<RowChange>,
    pub(super) cdc_stage: Option<TxCdcStage>,
    pub(super) cdc_filter: CdcTableFilter,
    pub(super) schema_cols: CdcColumnCache,
    pub(super) shadow_tables: HashSet<String>,
    pub(super) suppress_vtab_ddl: bool,
    last_tbl_raw: String,
    last_tbl_arc: Arc<str>,
    last_tbl_lower: String,
    last_tbl_cdc_included: bool,
    last_tbl_is_shadow: bool,
    before_buf: Vec<u8>,
    after_buf: Vec<u8>,
    payload_buf: Vec<u8>,
}

impl HookCapture {
    pub(super) fn new(cdc_binlog: Option<&Arc<CdcBinlog>>) -> Self {
        Self {
            staged: Vec::new(),
            cdc_stage: cdc_binlog.map(|b| TxCdcStage::new(b.dir().to_path_buf())),
            cdc_filter: cdc_binlog
                .map(|b| b.table_filter().clone())
                .unwrap_or_else(CdcTableFilter::all),
            schema_cols: HashMap::new(),
            shadow_tables: HashSet::new(),
            suppress_vtab_ddl: false,
            last_tbl_raw: String::new(),
            last_tbl_arc: Arc::from(""),
            last_tbl_lower: String::new(),
            last_tbl_cdc_included: true,
            last_tbl_is_shadow: false,
            before_buf: Vec::new(),
            after_buf: Vec::new(),
            payload_buf: Vec::new(),
        }
    }

    pub(super) fn refresh_shadow_tables(&mut self, conn: &Connection) {
        self.shadow_tables = introspect_shadow_tables(conn);
        self.last_tbl_raw.clear();
        self.last_tbl_is_shadow = false;
    }

    pub(super) fn clear_staged(&mut self) {
        self.staged.clear();
        if self.staged.capacity() > STAGED_SHRINK_THRESHOLD {
            self.staged.shrink_to(0);
        }
    }

    pub(super) fn reset_all(&mut self) {
        self.clear_staged();
        if let Some(ref mut cdc) = self.cdc_stage {
            cdc.reset();
        }
        if self.before_buf.capacity() > 64 * 1024 {
            self.before_buf.clear();
            self.before_buf.shrink_to(0);
        }
        if self.after_buf.capacity() > 64 * 1024 {
            self.after_buf.clear();
            self.after_buf.shrink_to(0);
        }
        if self.payload_buf.capacity() > 64 * 1024 {
            self.payload_buf.clear();
            self.payload_buf.shrink_to(0);
        }
    }

    pub(super) fn truncate(&mut self, staged_mark: usize, cdc_mark: StageMark) {
        self.staged.truncate(staged_mark);
        if let Some(ref mut cdc) = self.cdc_stage {
            cdc.truncate(cdc_mark);
        }
    }

    pub(super) fn marks(&self) -> (usize, StageMark) {
        (
            self.staged.len(),
            self.cdc_stage
                .as_ref()
                .map_or(StageMark::default(), TxCdcStage::mark),
        )
    }

    pub(super) fn collect_touched_tables(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        for ch in &self.staged {
            let tbl = match ch {
                RowChange::Insert { table, .. }
                | RowChange::Update { table, .. }
                | RowChange::Delete { table, .. } => table,
            };
            let lower = tbl.to_ascii_lowercase();
            seen.insert(lower);
        }
        seen.into_iter().collect()
    }
}

/// Encapsulates all single-threaded writer runtime state so execution helpers stay cohesive.
pub(super) struct WriterRuntime<'a> {
    pub(super) conn: &'a Connection,
    pub(super) capture: Arc<Mutex<HookCapture>>,
    pub(super) bulk_suspend: Arc<AtomicBool>,
    /// `(savepoint_name, staged_len, cdc_stage_mark)`
    pub(super) savepoint_marks: Vec<(String, usize, StageMark)>,
    pub(super) tx_ddl_tables: HashSet<String>,
    pub(super) timed_out_sessions: HashSet<u64>,
    pub(super) parked: VecDeque<WriterCmd>,
    pub(super) current_seq: u64,
    pub(super) last_raft_index: u64,
    pub(super) raft_state_ready: bool,
    pub(super) last_schema_ver: i64,
    pub(super) active_tx: Option<(u64, Instant)>,
    pub(super) tx_started_by_begin: bool,
    pub(super) meta_changes: u64,
    pub(super) cdc_binlog: Option<Arc<CdcBinlog>>,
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
    pub(super) fn new(
        conn: &'a Connection,
        capture: Arc<Mutex<HookCapture>>,
        bulk_suspend: Arc<AtomicBool>,
        cfg: &SqliteConfig,
        sink: Arc<dyn ChangeSink>,
        stats: Arc<WriterStats>,
        tx_owners: Arc<Mutex<HashSet<u64>>>,
        cdc_binlog: Option<Arc<CdcBinlog>>,
        cdc_notify: Arc<Notify>,
    ) -> Self {
        {
            let mut cap = capture.lock();
            cap.refresh_shadow_tables(conn);
            if cdc_binlog.is_some() {
                refresh_schema_column_cache(conn, &mut cap.schema_cols);
            }
        }
        let last_raft_index = read_last_raft_index(conn);
        Self {
            current_seq: read_max_committed_seq(conn),
            last_raft_index,
            raft_state_ready: last_raft_index > 0,
            last_schema_ver: get_schema_version(conn).unwrap_or(0),
            conn,
            capture,
            bulk_suspend,
            savepoint_marks: Vec::new(),
            tx_ddl_tables: HashSet::new(),
            timed_out_sessions: HashSet::new(),
            parked: VecDeque::new(),
            active_tx: None,
            tx_started_by_begin: false,
            meta_changes: 0,
            cdc_binlog,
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
        {
            let mut cap = self.capture.lock();
            cap.reset_all();
            cap.refresh_shadow_tables(self.conn);
            if self.cdc_binlog.is_some() {
                refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
            }
        }
        self.savepoint_marks.clear();
        self.tx_ddl_tables.clear();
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
            self.capture.lock().reset_all();
            self.savepoint_marks.clear();
            self.tx_ddl_tables.clear();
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
                    self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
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
                    self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_owners.lock().remove(&owner_sid);
                }
                let _ = reply.send(res);
            }
            NextEvent::Work(WriterCmd::ExecDeterministicTracked {
                session_id,
                item,
                reply,
            }) if session_id == owner_sid => {
                if reply.is_closed() {
                    return true;
                }
                let before_changes = self.conn.total_changes();
                let res = crate::det_vfs::with_deterministic_context(
                    item.wall_time_ms,
                    item.rng_seed,
                    || self.execute_in_explicit_tx(session_id, &item.sql, &item.params),
                );
                let mutated = self.conn.total_changes() > before_changes;
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                if self.conn.is_autocommit() {
                    self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_owners.lock().remove(&owner_sid);
                }
                let _ = reply.send((res, mutated));
            }
            NextEvent::Work(other) => {
                if !other.is_closed() {
                    const MAX_PARKED_CMDS: usize = 4096;
                    if self.parked.len() >= MAX_PARKED_CMDS {
                        self.parked.retain(|cmd| !cmd.is_closed());
                    }
                    if self.parked.len() >= MAX_PARKED_CMDS {
                        match other {
                            WriterCmd::Exec { reply, .. }
                            | WriterCmd::ExecDeterministic { reply, .. } => {
                                let _ = reply.send(Err(RustSqlError::Timeout(
                                    "writer queue saturated while waiting for active explicit transaction"
                                        .to_string(),
                                )));
                            }
                            WriterCmd::ExecDeterministicTracked { reply, .. } => {
                                let _ = reply.send((
                                    Err(RustSqlError::Timeout(
                                        "writer queue saturated while waiting for active explicit transaction"
                                            .to_string(),
                                    )),
                                    false,
                                ));
                            }
                            WriterCmd::FlushFence { reply } => {
                                let _ = reply.send(());
                            }
                        }
                    } else {
                        self.parked.push_back(other);
                    }
                }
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
            WriterCmd::ExecDeterministicTracked {
                session_id,
                item,
                reply,
            } => {
                if reply.is_closed() {
                    return true;
                }
                if self.timed_out_sessions.contains(&session_id) {
                    let kw = first_keyword(&item.sql);
                    if kw == "ROLLBACK" {
                        self.timed_out_sessions.remove(&session_id);
                        let _ = reply.send((
                            Ok(QueryResult::Exec {
                                rows_affected: 0,
                                last_insert_rowid: 0,
                                engine: rustsql_common::EngineKind::Sqlite,
                                elapsed_us: 0,
                            }),
                            false,
                        ));
                        return true;
                    } else if kw == "BEGIN" {
                        self.timed_out_sessions.remove(&session_id);
                    } else {
                        let _ = reply.send((
                            Err(RustSqlError::Timeout(
                                "explicit transaction timed out and was rolled back; issue ROLLBACK or BEGIN to continue"
                                    .to_string(),
                            )),
                            false,
                        ));
                        return true;
                    }
                }
                let before_changes = self.conn.total_changes();
                let res = crate::det_vfs::with_deterministic_context(
                    item.wall_time_ms,
                    item.rng_seed,
                    || self.execute_standalone(session_id, &item.sql, &item.params),
                );
                let mutated = self.conn.total_changes() > before_changes;
                self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                if reply.send((res, mutated)).is_err()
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
    capture: &Arc<Mutex<HookCapture>>,
    bulk_suspend: &Arc<AtomicBool>,
) {
    let cap_pre = Arc::clone(capture);
    let suspend_pre = Arc::clone(bulk_suspend);
    if let Err(e) = conn.preupdate_hook(Some(
        move |_action, db_name: &str, tbl_name: &str, case: &PreUpdateCase| {
            if suspend_pre.load(Ordering::Relaxed)
                || db_name != "main"
                || tbl_name.starts_with("_rustsql_")
                || tbl_name.starts_with("sqlite_")
            {
                return;
            }
            let mut cap = cap_pre.lock();
            let cap = &mut *cap;
            if cap.suppress_vtab_ddl {
                return;
            }
            if cap.last_tbl_raw != tbl_name {
                cap.last_tbl_raw.clear();
                cap.last_tbl_raw.push_str(tbl_name);
                cap.last_tbl_arc = Arc::from(tbl_name);
                cap.last_tbl_lower.clear();
                cap.last_tbl_lower.push_str(&tbl_name.to_ascii_lowercase());
                cap.last_tbl_is_shadow = cap.shadow_tables.contains(&cap.last_tbl_lower);
                cap.last_tbl_cdc_included = !cap.last_tbl_is_shadow && cap.cdc_filter.matches(tbl_name);
            }
            if cap.last_tbl_is_shadow {
                return;
            }

            // 1. Stream directly into bounded-memory TxCdcStage (4 MiB RAM -> automatic disk spill)
            //    with zero intermediate Vec<SqlValue> allocations for before/after images.
            if cap.cdc_stage.is_some() && cap.last_tbl_cdc_included {
                let (op, rowid, old_rowid, col_cnt, has_before, has_after) =
                    encode_preupdate_case(case, &mut cap.before_buf, &mut cap.after_buf);
                let (cols_json, unresolved) =
                    match lookup_cached_columns_json(&cap.schema_cols, &cap.last_tbl_lower, col_cnt)
                    {
                        Some(j) => (j, false),
                        None => ("", true),
                    };
                encode_staged_payload(
                    &mut cap.payload_buf,
                    op,
                    rowid,
                    old_rowid,
                    &cap.last_tbl_raw,
                    cols_json,
                    has_before.then_some(cap.before_buf.as_slice()),
                    has_after.then_some(cap.after_buf.as_slice()),
                    None,
                );
                if let Some(ref mut cdc) = cap.cdc_stage
                    && let Err(e) = cdc.push_payload(&cap.payload_buf, unresolved)
                {
                    error!("failed to stage CDC event: {e}");
                }
            }

            // 2. Capture minimal RowChange for columnar sink (old_values ONLY on WITHOUT ROWID).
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
                    let table = Arc::clone(&cap.last_tbl_arc);
                    cap.staged.push(RowChange::Insert {
                        table,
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
                    let table = Arc::clone(&cap.last_tbl_arc);
                    cap.staged.push(RowChange::Update {
                        table,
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
                    let table = Arc::clone(&cap.last_tbl_arc);
                    cap.staged.push(RowChange::Delete {
                        table,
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

    let cap_rb = Arc::clone(capture);
    if let Err(e) = conn.rollback_hook(Some(move || {
        cap_rb.lock().reset_all();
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
    cdc_binlog: Option<Arc<CdcBinlog>>,
    cdc_notify: Arc<Notify>,
) {
    let capture = Arc::new(Mutex::new(HookCapture::new(cdc_binlog.as_ref())));
    let bulk_suspend = Arc::new(AtomicBool::new(false));
    install_cdc_hooks(conn, &capture, &bulk_suspend);

    let mut rt = WriterRuntime::new(
        conn,
        capture,
        bulk_suspend,
        &cfg,
        sink,
        stats,
        tx_owners,
        cdc_binlog,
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
