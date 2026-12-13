use super::loop_runner::WriterRuntime;
use super::{
    RowChange, bump_all_tables_committed_seq, persist_committed_seq, persist_committed_seq_tables,
};
use crate::sqlite_util::{
    execute_on_conn, get_schema_version, has_multiple_statements, map_sqlite_err,
    split_sql_statements, strip_leading_comments,
};
use parking_lot::Mutex;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::oneshot;

impl WriterRuntime<'_> {
    pub(super) fn resync_cdc_event_id(&mut self) {
        if self.cdc_enabled {
            self.next_cdc_event_id = crate::cdc::read_next_event_id(self.conn);
        }
    }

    pub(super) fn notify_cdc(&self) {
        if self.cdc_enabled {
            self.cdc_notify.notify_waiters();
        }
    }

    /// Persist `_rustsql_meta` committed_seq only (used when CDC events are persisted separately via `tx_cdc_events`).
    pub(super) fn persist_committed_seq_only(
        &mut self,
        changes: &[RowChange],
        seq: u64,
    ) -> Result<()> {
        let before = self.conn.total_changes();
        let res = persist_committed_seq(self.conn, changes, seq);
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    pub(super) fn persist_staged_cdc_list(
        &mut self,
        events: &[crate::cdc::StagedCdcEvent],
        seq: u64,
    ) -> Result<()> {
        if !self.cdc_enabled || events.is_empty() {
            return Ok(());
        }
        let before = self.conn.total_changes();
        let ts_ms = crate::det_vfs::effective_wall_time_ms();
        let mut next_id = self.next_cdc_event_id;
        let res = crate::cdc::persist_staged_cdc_events(self.conn, &mut next_id, events, seq, ts_ms);
        if res.is_ok() {
            self.next_cdc_event_id = next_id;
        }
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    /// Capture ordered CDC events produced by a single statement inside an explicit transaction.
    /// Captures DDL before DML when a single statement does both (e.g. `CREATE TABLE t AS SELECT ...`).
    pub(super) fn stage_tx_cdc_for_stmt(
        &mut self,
        sql: &str,
        pre_staged_mark: usize,
        pre_schema_ver: i64,
    ) {
        if !self.cdc_enabled {
            return;
        }
        let post_schema_ver = get_schema_version(self.conn).unwrap_or(pre_schema_ver);
        let schema_changed = post_schema_ver != pre_schema_ver;
        if schema_changed {
            self.cdc_col_cache.clear();
            let mut stmt_targets = HashSet::new();
            record_ddl_table_targets(sql, &mut stmt_targets);
            let mut sorted_targets: Vec<String> = stmt_targets.into_iter().collect();
            sorted_targets.sort();
            for tbl in sorted_targets {
                self.tx_cdc_events.push(crate::cdc::StagedCdcEvent::Ddl {
                    table: tbl,
                    ddl_sql: sql.trim().to_string(),
                });
            }
        }
        let new_changes: Vec<RowChange> = {
            let guard = self.staged.lock();
            if guard.len() > pre_staged_mark {
                guard[pre_staged_mark..].to_vec()
            } else {
                Vec::new()
            }
        };
        if !new_changes.is_empty() {
            let snap = crate::cdc::snapshot_row_changes(
                self.conn,
                &new_changes,
                &mut self.cdc_col_cache,
            );
            self.tx_cdc_events.extend(snap);
        }
    }

    pub(super) fn persist_meta_for_changes(&mut self, changes: &[RowChange], seq: u64) -> Result<()> {
        let before = self.conn.total_changes();
        let mut res = persist_committed_seq(self.conn, changes, seq);
        if res.is_ok() && self.cdc_enabled && !changes.is_empty() {
            let ts_ms = crate::det_vfs::effective_wall_time_ms();
            let mut next_id = self.next_cdc_event_id;
            res = crate::cdc::persist_cdc_changes(
                self.conn,
                &mut next_id,
                changes,
                seq,
                ts_ms,
                &mut self.cdc_col_cache,
            );
            if res.is_ok() {
                self.next_cdc_event_id = next_id;
            }
        }
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    pub(super) fn persist_cdc_ddl_list(&mut self, ddls: &[(String, String)], seq: u64) -> Result<()> {
        if !self.cdc_enabled || ddls.is_empty() {
            return Ok(());
        }
        let before = self.conn.total_changes();
        let ts_ms = crate::det_vfs::effective_wall_time_ms();
        let mut next_id = self.next_cdc_event_id;
        let mut res = Ok(());
        for (tbl, sql) in ddls {
            res = crate::cdc::persist_cdc_ddl(self.conn, &mut next_id, tbl, sql, seq, ts_ms);
            if res.is_err() {
                break;
            }
        }
        if res.is_ok() {
            self.next_cdc_event_id = next_id;
        }
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    pub(super) fn persist_meta_for_tables(&mut self, tables: &[String], seq: u64) -> Result<()> {
        let before = self.conn.total_changes();
        let res = persist_committed_seq_tables(self.conn, tables, seq);
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    fn bump_all_meta_seqs(&mut self) {
        let before = self.conn.total_changes();
        bump_all_tables_committed_seq(self.conn, &mut self.current_seq);
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
    }

    /// Execute SQL inside an already-active explicit transaction (supporting multi-statement scripts,
    /// nested SAVEPOINT/RELEASE/ROLLBACK TO, post-COMMIT continuation, and atomic `_rustsql_meta` persistence).
    pub(super) fn execute_in_explicit_tx(
        &mut self,
        session_id: u64,
        sql: &str,
        params: &QueryParams,
    ) -> Result<QueryResult> {
        if params.is_empty() && has_multiple_statements(sql) {
            let stmts = split_sql_statements(sql);
            let start = Instant::now();
            let before_changes = self.conn.total_changes();
            let before_meta = self.meta_changes;
            for stmt_sql in stmts {
                let res = if !self.conn.is_autocommit() {
                    self.execute_single_in_tx(stmt_sql, &QueryParams::None)
                } else {
                    self.execute_single_standalone(session_id, stmt_sql, &QueryParams::None)
                };
                if self.conn.is_autocommit() {
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_cdc_events.clear();
                }
                res?;
            }
            let user_changes = self
                .conn
                .total_changes()
                .saturating_sub(before_changes)
                .saturating_sub(self.meta_changes.saturating_sub(before_meta));
            return Ok(QueryResult::Exec {
                rows_affected: user_changes,
                last_insert_rowid: self.conn.last_insert_rowid(),
                engine: rustsql_common::EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }
        self.execute_single_in_tx(sql, params)
    }

    fn execute_single_in_tx(&mut self, sql: &str, params: &QueryParams) -> Result<QueryResult> {
        let was_in_tx = !self.conn.is_autocommit();
        let may_commit = was_in_tx
            && (is_commit_sql(sql)
                || (!self.tx_started_by_begin
                    && is_top_level_release_sql(sql, &self.savepoint_marks)));

        let mut candidate_seq: Option<u64> = None;
        let mut meta_sp_created = false;
        let mut had_cdc_events = false;
        if may_commit {
            let changes_copy = self.staged.lock().clone();
            let has_ddl_rebuilds = !self.tx_ddl_tables.is_empty();
            let has_cdc = self.cdc_enabled && !self.tx_cdc_events.is_empty();
            if !changes_copy.is_empty() || has_ddl_rebuilds || has_cdc {
                let next_seq = self.current_seq + 1;
                if self.conn.execute_batch("SAVEPOINT _rs_meta_seq").is_ok() {
                    meta_sp_created = true;
                }
                let mut ok = true;
                let mut cdc_err: Option<RustSqlError> = None;
                if !changes_copy.is_empty()
                    && self
                        .persist_committed_seq_only(&changes_copy, next_seq)
                        .is_err()
                {
                    ok = false;
                }
                if ok && has_ddl_rebuilds {
                    let ddl_list: Vec<String> = self.tx_ddl_tables.iter().cloned().collect();
                    if self.persist_meta_for_tables(&ddl_list, next_seq).is_err() {
                        ok = false;
                    }
                }
                if ok && has_cdc {
                    let evs_copy = self.tx_cdc_events.clone();
                    match self.persist_staged_cdc_list(&evs_copy, next_seq) {
                        Ok(()) => {
                            had_cdc_events = true;
                        }
                        Err(e) => {
                            ok = false;
                            cdc_err = Some(e);
                        }
                    }
                }
                if ok {
                    candidate_seq = Some(next_seq);
                } else {
                    if meta_sp_created {
                        let _ = self.conn.execute_batch(
                            "ROLLBACK TO SAVEPOINT _rs_meta_seq; RELEASE SAVEPOINT _rs_meta_seq",
                        );
                        meta_sp_created = false;
                    }
                    self.resync_cdc_event_id();
                    if let Some(e) = cdc_err {
                        return Err(RustSqlError::Sqlite {
                            code: 1,
                            message: format!("failed to persist CDC changelog on commit: {e}"),
                        });
                    }
                }
            }
        }

        let pre_exec_mark = self.staged.lock().len();
        let pre_cdc_mark = self.tx_cdc_events.len();
        let pre_schema_ver = get_schema_version(self.conn).unwrap_or(self.last_schema_ver);
        let before_changes = self.conn.total_changes();
        let res = execute_on_conn(self.conn, sql, params);

        if res.is_ok() {
            if !self.conn.is_autocommit() {
                record_ddl_table_targets(sql, &mut self.tx_ddl_tables);
                self.stage_tx_cdc_for_stmt(sql, pre_exec_mark, pre_schema_ver);
                if update_savepoint_marks(
                    sql,
                    pre_exec_mark,
                    pre_cdc_mark,
                    &self.staged,
                    &mut self.tx_cdc_events,
                    &mut self.savepoint_marks,
                ) {
                    // ROLLBACK TO SAVEPOINT may have undone DDL; clear column cache safely.
                    self.cdc_col_cache.clear();
                }
            } else {
                let rolled_back = first_keyword(sql) == "ROLLBACK";
                let ddl_targets: Vec<String> = if rolled_back {
                    self.tx_ddl_tables.clear();
                    self.tx_cdc_events.clear();
                    self.cdc_col_cache.clear();
                    self.resync_cdc_event_id();
                    Vec::new()
                } else {
                    self.tx_cdc_events.clear();
                    self.tx_ddl_tables.drain().collect()
                };
                self.tx_started_by_begin = false;
                self.savepoint_marks.clear();

                if !rolled_back && let Some(next_seq) = candidate_seq {
                    self.current_seq = next_seq;
                }
                let changes = std::mem::take(&mut *self.staged.lock());
                if !rolled_back {
                    if !changes.is_empty() && candidate_seq.is_none() {
                        self.current_seq += 1;
                        let _ = self.persist_meta_for_changes(&changes, self.current_seq);
                        had_cdc_events = true;
                    }
                    let _ = self.sync_schema_if_changed();
                    if !ddl_targets.is_empty() {
                        self.sink
                            .on_force_rebuild_tables(self.conn, Some(&ddl_targets));
                    }
                    if !changes.is_empty() {
                        self.sink.on_commit(self.conn, changes, self.current_seq);
                    }
                    if had_cdc_events || candidate_seq.is_some() || !ddl_targets.is_empty() {
                        self.notify_cdc();
                    }
                } else {
                    let _ = self.sync_schema_if_changed();
                }
            }
        } else if !self.conn.is_autocommit() {
            if meta_sp_created {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT _rs_meta_seq; RELEASE SAVEPOINT _rs_meta_seq",
                );
                self.resync_cdc_event_id();
            }
            if self.conn.total_changes() == before_changes {
                self.staged.lock().truncate(pre_exec_mark);
                self.tx_cdc_events.truncate(pre_cdc_mark);
            } else {
                self.stage_tx_cdc_for_stmt(sql, pre_exec_mark, pre_schema_ver);
            }
        } else {
            self.staged.lock().clear();
            self.tx_started_by_begin = false;
            self.savepoint_marks.clear();
            self.tx_ddl_tables.clear();
            self.tx_cdc_events.clear();
            self.cdc_col_cache.clear();
            self.resync_cdc_event_id();
        }

        res
    }

    pub(super) fn execute_standalone(
        &mut self,
        session_id: u64,
        sql: &str,
        params: &QueryParams,
    ) -> Result<QueryResult> {
        if params.is_empty() && has_multiple_statements(sql) {
            let stmts = split_sql_statements(sql);
            let start = Instant::now();
            let before_changes = self.conn.total_changes();
            let before_meta = self.meta_changes;
            for stmt_sql in stmts {
                let res = if !self.conn.is_autocommit() {
                    self.execute_single_in_tx(stmt_sql, &QueryParams::None)
                } else {
                    self.execute_single_standalone(session_id, stmt_sql, &QueryParams::None)
                };
                if self.conn.is_autocommit() && self.active_tx.is_some() {
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_cdc_events.clear();
                    self.tx_owners.lock().remove(&session_id);
                }
                res?;
            }
            let user_changes = self
                .conn
                .total_changes()
                .saturating_sub(before_changes)
                .saturating_sub(self.meta_changes.saturating_sub(before_meta));
            return Ok(QueryResult::Exec {
                rows_affected: user_changes,
                last_insert_rowid: self.conn.last_insert_rowid(),
                engine: rustsql_common::EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }
        self.execute_single_standalone(session_id, sql, params)
    }

    fn execute_single_standalone(
        &mut self,
        session_id: u64,
        sql: &str,
        params: &QueryParams,
    ) -> Result<QueryResult> {
        self.staged.lock().clear();

        if is_atomic_dml_candidate(sql)
            && self.conn.is_autocommit()
            && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok()
        {
            return self.execute_wrapped_atomic_dml(sql, params);
        }

        let before_changes = self.conn.total_changes();
        let res = execute_on_conn(self.conn, sql, params);

        if !self.conn.is_autocommit() {
            self.active_tx = Some((session_id, Instant::now()));
            self.tx_started_by_begin = first_keyword(sql) != "SAVEPOINT";
            self.tx_owners.lock().insert(session_id);
            self.tx_ddl_tables.clear();
            self.tx_cdc_events.clear();
            if res.is_ok() {
                update_savepoint_marks(
                    sql,
                    0,
                    0,
                    &self.staged,
                    &mut self.tx_cdc_events,
                    &mut self.savepoint_marks,
                );
            }
            return res;
        }

        if res.is_ok() {
            let changes = std::mem::take(&mut *self.staged.lock());
            let schema_changed = self.sync_schema_if_changed();
            let mut emitted_cdc = false;
            let mut ddl_targets = HashSet::new();
            if schema_changed && self.cdc_enabled {
                record_ddl_table_targets(sql, &mut ddl_targets);
            }
            if !changes.is_empty() || !ddl_targets.is_empty() {
                self.current_seq += 1;
            }
            // Emit DDL BEFORE row changes so `CREATE TABLE t AS SELECT ...` appears as DDL -> Insert(s).
            if !ddl_targets.is_empty() {
                let mut sorted: Vec<String> = ddl_targets.into_iter().collect();
                sorted.sort();
                let ddls: Vec<(String, String)> = sorted
                    .into_iter()
                    .map(|t| (t, sql.trim().to_string()))
                    .collect();
                if self.persist_cdc_ddl_list(&ddls, self.current_seq).is_err() {
                    self.resync_cdc_event_id();
                } else {
                    emitted_cdc = true;
                }
            }
            if !changes.is_empty() {
                if self.persist_meta_for_changes(&changes, self.current_seq).is_err() {
                    self.resync_cdc_event_id();
                } else {
                    emitted_cdc = true;
                }
            }
            if is_vacuum_sql(sql) {
                self.bump_all_meta_seqs();
                self.sink.on_force_rebuild_tables(self.conn, None);
            } else if !changes.is_empty() {
                self.sink.on_commit(self.conn, changes, self.current_seq);
            }
            if emitted_cdc {
                self.notify_cdc();
            }
        } else if self.conn.total_changes() > before_changes {
            let changes = std::mem::take(&mut *self.staged.lock());
            if !changes.is_empty() {
                self.current_seq += 1;
                let _ = self.persist_meta_for_changes(&changes, self.current_seq);
                let _ = self.sync_schema_if_changed();
                self.sink.on_commit(self.conn, changes, self.current_seq);
                self.notify_cdc();
            }
        } else {
            self.staged.lock().clear();
            let _ = self.sync_schema_if_changed();
        }
        res
    }

    /// Execute a single DML inside an already-opened `BEGIN IMMEDIATE` transaction so row writes
    /// and `_rustsql_meta` commit atomically.
    pub(super) fn execute_wrapped_atomic_dml(
        &mut self,
        sql: &str,
        params: &QueryParams,
    ) -> Result<QueryResult> {
        let before_changes = self.conn.total_changes();
        let res = execute_on_conn(self.conn, sql, params);
        if self.conn.is_autocommit() {
            self.staged.lock().clear();
            return res;
        }
        let partial_commit = res.is_err() && self.conn.total_changes() > before_changes;
        if res.is_ok() || partial_commit {
            let changes_copy = self.staged.lock().clone();
            let candidate_seq = if !changes_copy.is_empty() {
                let next = self.current_seq + 1;
                match self.persist_meta_for_changes(&changes_copy, next) {
                    Ok(()) => Some(next),
                    Err(e) => {
                        if self.cdc_enabled {
                            let _ = self.conn.execute_batch("ROLLBACK");
                            self.staged.lock().clear();
                            self.resync_cdc_event_id();
                            return Err(RustSqlError::Sqlite {
                                code: 1,
                                message: format!("failed to persist CDC changelog: {e}"),
                            });
                        }
                        None
                    }
                }
            } else {
                None
            };
            match self.conn.execute_batch("COMMIT") {
                Ok(()) => {
                    if let Some(next) = candidate_seq {
                        self.current_seq = next;
                    }
                    let changes = std::mem::take(&mut *self.staged.lock());
                    let _ = self.sync_schema_if_changed();
                    if !changes.is_empty() {
                        self.sink.on_commit(self.conn, changes, self.current_seq);
                        self.notify_cdc();
                    }
                    res
                }
                Err(e) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    self.staged.lock().clear();
                    self.resync_cdc_event_id();
                    Err(map_sqlite_err(e))
                }
            }
        } else {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.staged.lock().clear();
            self.resync_cdc_event_id();
            res
        }
    }

    pub(super) fn execute_group_commit(
        &mut self,
        batch: Vec<(String, QueryParams, oneshot::Sender<Result<QueryResult>>)>,
    ) {
        self.staged.lock().clear();

        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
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
            let mark = self.staged.lock().len();
            let before_changes = self.conn.total_changes();
            if use_savepoints && let Err(e) = self.conn.execute_batch("SAVEPOINT _rs_gc") {
                completed.push(CompletedBatchItem {
                    sql,
                    params,
                    reply,
                    res: Err(map_sqlite_err(e)),
                });
                continue;
            }

            let res = execute_on_conn(self.conn, &sql, &params);

            if self.conn.is_autocommit() {
                self.staged.lock().clear();
                let _ = reply.send(res);
                for item in completed {
                    self.replay_single_autocommit(&item.sql, &item.params, item.reply);
                }
                for (rem_sql, rem_params, rem_reply) in iter {
                    self.replay_single_autocommit(&rem_sql, &rem_params, rem_reply);
                }
                return;
            }

            let partial_commit = res.is_err() && self.conn.total_changes() > before_changes;
            if use_savepoints {
                if res.is_ok() || partial_commit {
                    let _ = self.conn.execute_batch("RELEASE SAVEPOINT _rs_gc");
                } else {
                    let _ = self
                        .conn
                        .execute_batch("ROLLBACK TO SAVEPOINT _rs_gc; RELEASE SAVEPOINT _rs_gc");
                    self.staged.lock().truncate(mark);
                }
            } else if res.is_err() && !partial_commit {
                self.staged.lock().clear();
            }
            completed.push(CompletedBatchItem {
                sql,
                params,
                reply,
                res,
            });
        }

        let has_changes = !self.staged.lock().is_empty();
        let candidate_seq = if has_changes {
            let next = self.current_seq + 1;
            let snapshot = self.staged.lock().clone();
            if let Err(e) = self.persist_meta_for_changes(&snapshot, next) {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                self.resync_cdc_event_id();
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

        match self.conn.execute_batch("COMMIT") {
            Ok(()) => {
                if let Some(next) = candidate_seq {
                    self.current_seq = next;
                }
                let changes = std::mem::take(&mut *self.staged.lock());
                if !changes.is_empty() {
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                    self.notify_cdc();
                }
                self.sync_schema_if_changed();
                for item in completed {
                    let _ = item.reply.send(item.res);
                }
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                self.resync_cdc_event_id();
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

    fn replay_single_autocommit(
        &mut self,
        sql: &str,
        params: &QueryParams,
        reply: oneshot::Sender<Result<QueryResult>>,
    ) {
        if reply.is_closed() {
            return;
        }
        self.staged.lock().clear();
        if self.conn.is_autocommit() && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok() {
            let res = self.execute_wrapped_atomic_dml(sql, params);
            let _ = reply.send(res);
            return;
        }

        let before_changes = self.conn.total_changes();
        let res = execute_on_conn(self.conn, sql, params);
        let partial_commit = res.is_err() && self.conn.total_changes() > before_changes;
        if res.is_ok() || partial_commit {
            let changes = std::mem::take(&mut *self.staged.lock());
            if !changes.is_empty() {
                self.current_seq += 1;
                let _ = self.persist_meta_for_changes(&changes, self.current_seq);
                self.sink.on_commit(self.conn, changes, self.current_seq);
                self.notify_cdc();
            }
            self.sync_schema_if_changed();
        } else {
            self.staged.lock().clear();
        }
        let _ = reply.send(res);
    }

    pub(super) fn sync_schema_if_changed(&mut self) -> bool {
        if let Ok(ver) = get_schema_version(self.conn)
            && ver != self.last_schema_ver
        {
            self.last_schema_ver = ver;
            self.cdc_col_cache.clear();
            self.sink.on_schema_change(self.conn, ver);
            return true;
        }
        false
    }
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
        tokens.push((b as char).to_string());
        i += 1;
    }
    tokens
}

pub(super) fn record_ddl_table_targets(sql: &str, targets: &mut HashSet<String>) {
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

pub(super) fn first_keyword(sql: &str) -> String {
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

fn is_top_level_release_sql(sql: &str, marks: &[(String, usize, usize)]) -> bool {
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
    marks.iter().rposition(|(n, _, _)| n == name) == Some(0)
}

/// Updates savepoint marks for `staged` and `tx_cdc_events`.
/// Returns `true` if a `ROLLBACK TO SAVEPOINT` occurred.
pub(super) fn update_savepoint_marks(
    sql: &str,
    pre_exec_mark: usize,
    pre_cdc_mark: usize,
    staged: &Arc<Mutex<Vec<RowChange>>>,
    tx_cdc_events: &mut Vec<crate::cdc::StagedCdcEvent>,
    marks: &mut Vec<(String, usize, usize)>,
) -> bool {
    let mut rolled_back_to_sp = false;
    for part in split_sql_statements(sql) {
        let tokens = lex_sql_tokens(part);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "savepoint" if tokens.len() >= 2 => {
                marks.push((tokens[1].clone(), pre_exec_mark, pre_cdc_mark));
            }
            "release" => {
                let name = if tokens.len() >= 3 && tokens[1] == "savepoint" {
                    &tokens[2]
                } else if tokens.len() >= 2 {
                    &tokens[1]
                } else {
                    continue;
                };
                if let Some(pos) = marks.iter().rposition(|(n, _, _)| n == name) {
                    marks.truncate(pos);
                }
            }
            "rollback" => {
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
                        && let Some(pos) = marks.iter().rposition(|(n, _, _)| n == name)
                    {
                        let staged_mark = marks[pos].1;
                        let cdc_mark = marks[pos].2;
                        staged.lock().truncate(staged_mark);
                        tx_cdc_events.truncate(cdc_mark);
                        marks.truncate(pos + 1);
                        rolled_back_to_sp = true;
                    }
                }
            }
            _ => {}
        }
    }
    rolled_back_to_sp
}

pub(super) fn is_group_committable(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    matches!(
        first_keyword(sql).as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE"
    )
}
