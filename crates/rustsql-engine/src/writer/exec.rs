use super::cluster_exec::is_fatal_sqlite_storage_err;
use super::loop_runner::{HookCapture, WriterRuntime};
use super::{RowChange, bump_all_tables_committed_seq, persist_committed_seq_tables};
use crate::cdc::{PreparedTxAppend, StageMark, refresh_schema_column_cache};
use crate::sqlite_util::{
    execute_on_conn, get_schema_version, has_multiple_statements, is_virtual_table_ddl,
    map_sqlite_err, split_sql_statements, strip_leading_comments,
};
use parking_lot::Mutex;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::oneshot;

impl WriterRuntime<'_> {
    /// Execute SQL on the writer connection while suppressing internal `preupdate_hook`
    /// shadow-table initialization writes during `CREATE VIRTUAL TABLE` (e.g. FTS5 `*_config`/`*_data`)
    /// and immediately refreshing the cached shadow-table set so subsequent DML in the same
    /// batch/transaction skips shadow tables cleanly.
    pub(super) fn exec_on_conn_vtab_aware(
        &self,
        sql: &str,
        params: &QueryParams,
    ) -> Result<QueryResult> {
        let trimmed = sql.trim();
        if params.is_empty()
            && has_multiple_statements(trimmed)
            && trimmed
                .as_bytes()
                .windows(7)
                .any(|w| w.eq_ignore_ascii_case(b"virtual"))
        {
            let start = Instant::now();
            let before = self.conn.total_changes();
            for piece in split_sql_statements(trimmed) {
                self.exec_single_vtab_aware(piece, &QueryParams::None)?;
            }
            return Ok(QueryResult::Exec {
                rows_affected: self.conn.total_changes().saturating_sub(before),
                last_insert_rowid: self.conn.last_insert_rowid(),
                engine: rustsql_common::EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            });
        }
        self.exec_single_vtab_aware(sql, params)
    }

    fn exec_single_vtab_aware(&self, sql: &str, params: &QueryParams) -> Result<QueryResult> {
        if !is_virtual_table_ddl(sql) {
            return execute_on_conn(self.conn, sql, params);
        }
        struct ResetSuppress<'a>(&'a Mutex<HookCapture>);
        impl Drop for ResetSuppress<'_> {
            fn drop(&mut self) {
                self.0.lock().suppress_vtab_ddl = false;
            }
        }
        self.capture.lock().suppress_vtab_ddl = true;
        let _guard = ResetSuppress(&self.capture);
        let res = execute_on_conn(self.conn, sql, params);
        drop(_guard);
        self.capture.lock().refresh_shadow_tables(self.conn);
        res
    }

    pub(super) fn refresh_cdc_schema_cols(&self) {
        let mut cap = self.capture.lock();
        cap.refresh_shadow_tables(self.conn);
        if self.cdc_binlog.is_some() {
            refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
        }
    }

    pub(super) fn reset_capture_and_refresh_cols(&self) {
        let mut cap = self.capture.lock();
        cap.reset_all();
        cap.refresh_shadow_tables(self.conn);
        if self.cdc_binlog.is_some() {
            refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
        }
    }

    pub(super) fn take_staged_and_reset_cdc(&self) -> Vec<RowChange> {
        let mut cap = self.capture.lock();
        let changes = std::mem::take(&mut cap.staged);
        if let Some(ref mut cdc) = cap.cdc_stage {
            cdc.reset();
        }
        changes
    }

    pub(super) fn capture_has_cdc(&self) -> bool {
        self.capture
            .lock()
            .cdc_stage
            .as_ref()
            .is_some_and(|s| !s.is_empty() || s.is_poisoned())
    }

    /// Phase 1 of 2PC CDC commit: stream `TxCdcStage` sequentially into the active binlog segment
    /// right before SQLite `COMMIT` (zero clones, bounded 64 KiB streaming RAM).
    pub(super) fn prepare_cdc_for_commit(&self, seq: u64) -> Result<Option<PreparedTxAppend>> {
        let Some(ref binlog) = self.cdc_binlog else {
            return Ok(None);
        };
        let ts_ms = crate::det_vfs::effective_wall_time_ms();
        let mut cap = self.capture.lock();
        let Some(ref mut stage) = cap.cdc_stage else {
            return Ok(None);
        };
        stage.check_healthy()?;
        if stage.is_empty() {
            return Ok(None);
        }
        binlog.prepare_append_tx(stage, seq, ts_ms)
    }

    /// Phase 2 (SQLite `COMMIT` succeeded): publish prepared events to CDC readers & wake waiters.
    pub(super) fn finish_cdc_commit(&self, prepared: Option<PreparedTxAppend>) {
        if let (Some(binlog), Some(prep)) = (&self.cdc_binlog, prepared) {
            binlog.publish_tx(prep);
            self.cdc_notify.notify_waiters();
        }
    }

    /// Phase 2 (SQLite `COMMIT` failed): truncate uncommitted tail bytes from the active segment.
    pub(super) fn abort_cdc_commit(&self, prepared: Option<PreparedTxAppend>) {
        if let (Some(binlog), Some(prep)) = (&self.cdc_binlog, prepared) {
            binlog.abort_append_tx(prep);
        }
    }

    /// Finalize CDC staging after one statement runs inside an explicit transaction:
    /// refreshes column cache on schema change, appends DDL (splicing DDL before DML for CTAS),
    /// and patches any unresolved column placeholders.
    pub(super) fn finalize_tx_stmt_cdc(
        &mut self,
        sql: &str,
        pre_cdc_mark: StageMark,
        pre_schema_ver: i64,
    ) {
        let post_schema_ver = get_schema_version(self.conn).unwrap_or(pre_schema_ver);
        let schema_changed = post_schema_ver != pre_schema_ver;
        if schema_changed {
            self.capture.lock().refresh_shadow_tables(self.conn);
        }
        let Some(ref binlog) = self.cdc_binlog else {
            return;
        };
        let mut cap = self.capture.lock();
        let cap = &mut *cap;
        if schema_changed {
            refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
            let mut stmt_targets = HashSet::new();
            record_ddl_table_targets(sql, &mut stmt_targets);
            let mut sorted_targets: Vec<String> = stmt_targets
                .into_iter()
                .filter(|t| binlog.matches_table(t))
                .collect();
            sorted_targets.sort();
            if let Some(ref mut cdc) = cap.cdc_stage {
                if !sorted_targets.is_empty() {
                    let _ = cdc.finalize_ddl_stmt(
                        pre_cdc_mark,
                        &sorted_targets,
                        sql.trim(),
                        &cap.schema_cols,
                    );
                } else if cdc.has_unresolved_cols() {
                    let _ = cdc.patch_unresolved_tail(pre_cdc_mark, &cap.schema_cols);
                }
            }
        } else if let Some(ref mut cdc) = cap.cdc_stage
            && cdc.has_unresolved_cols()
        {
            refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
            let _ = cdc.patch_unresolved_tail(pre_cdc_mark, &cap.schema_cols);
        }
    }

    pub(super) fn patch_unresolved_cdc_if_needed(&self, pre_cdc_mark: StageMark) {
        if self.cdc_binlog.is_none() {
            return;
        }
        let mut cap = self.capture.lock();
        let cap = &mut *cap;
        if let Some(ref mut cdc) = cap.cdc_stage
            && cdc.has_unresolved_cols()
        {
            refresh_schema_column_cache(self.conn, &mut cap.schema_cols);
            let _ = cdc.patch_unresolved_tail(pre_cdc_mark, &cap.schema_cols);
        }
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
        if super::bulk_load::is_bulk_load_statement(sql) {
            return Err(RustSqlError::Protocol(
                "COPY FROM / LOAD DATA INFILE cannot run inside an active explicit transaction"
                    .to_string(),
            ));
        }
        let was_in_tx = !self.conn.is_autocommit();
        let may_commit = was_in_tx
            && (is_commit_sql(sql)
                || (!self.tx_started_by_begin
                    && is_top_level_release_sql(sql, &self.savepoint_marks)));

        let mut candidate_seq: Option<u64> = None;
        let mut meta_sp_created = false;
        let mut prepared_cdc: Option<PreparedTxAppend> = None;
        if may_commit {
            let touched_tables = self.capture.lock().collect_touched_tables();
            let has_ddl_rebuilds = !self.tx_ddl_tables.is_empty();
            let has_cdc = self.capture_has_cdc();
            if !touched_tables.is_empty() || has_ddl_rebuilds || has_cdc {
                let next_seq = self.current_seq + 1;
                if self.conn.execute_batch("SAVEPOINT _rs_meta_seq").is_ok() {
                    meta_sp_created = true;
                }
                let mut ok = true;
                let mut fail_err: Option<RustSqlError> = None;
                if !touched_tables.is_empty()
                    && let Err(e) = self.persist_meta_for_tables(&touched_tables, next_seq)
                {
                    ok = false;
                    fail_err = Some(e);
                }
                if ok && has_ddl_rebuilds {
                    let ddl_list: Vec<String> = self.tx_ddl_tables.iter().cloned().collect();
                    if let Err(e) = self.persist_meta_for_tables(&ddl_list, next_seq) {
                        ok = false;
                        fail_err = Some(e);
                    }
                }
                if ok && has_cdc {
                    match self.prepare_cdc_for_commit(next_seq) {
                        Ok(prep) => {
                            prepared_cdc = prep;
                        }
                        Err(e) => {
                            ok = false;
                            fail_err = Some(e);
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
                    }
                    let msg = fail_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "internal metadata persistence error".to_string());
                    return Err(RustSqlError::Sqlite {
                        code: 1,
                        message: format!("failed to persist metadata/CDC on commit: {msg}"),
                    });
                }
            }
        }

        let (pre_exec_mark, pre_cdc_mark) = self.capture.lock().marks();
        let pre_schema_ver = get_schema_version(self.conn).unwrap_or(self.last_schema_ver);
        let before_changes = self.conn.total_changes();
        let res = self.exec_on_conn_vtab_aware(sql, params);

        if res.is_ok() {
            if !self.conn.is_autocommit() {
                if prepared_cdc.is_some() {
                    self.abort_cdc_commit(prepared_cdc.take());
                }
                record_ddl_table_targets(sql, &mut self.tx_ddl_tables);
                self.finalize_tx_stmt_cdc(sql, pre_cdc_mark, pre_schema_ver);
                if update_savepoint_marks(
                    sql,
                    pre_exec_mark,
                    pre_cdc_mark,
                    &self.capture,
                    &mut self.savepoint_marks,
                ) {
                    // ROLLBACK TO SAVEPOINT may have undone DDL; refresh column cache safely.
                    self.refresh_cdc_schema_cols();
                }
            } else {
                let rolled_back = first_keyword(sql) == "ROLLBACK";
                let ddl_targets: Vec<String> = if rolled_back {
                    self.abort_cdc_commit(prepared_cdc.take());
                    self.tx_ddl_tables.clear();
                    self.reset_capture_and_refresh_cols();
                    Vec::new()
                } else {
                    self.tx_ddl_tables.drain().collect()
                };
                self.tx_started_by_begin = false;
                self.savepoint_marks.clear();

                if !rolled_back {
                    if let Some(next_seq) = candidate_seq {
                        self.current_seq = next_seq;
                    }
                    if prepared_cdc.is_some() {
                        self.finish_cdc_commit(prepared_cdc.take());
                    } else if self.capture_has_cdc() {
                        let touched = self.capture.lock().collect_touched_tables();
                        self.current_seq += 1;
                        let _ = self.persist_meta_for_tables(&touched, self.current_seq);
                        if let Ok(prep) = self.prepare_cdc_for_commit(self.current_seq) {
                            self.finish_cdc_commit(prep);
                        }
                    }
                    let changes = self.take_staged_and_reset_cdc();
                    let _ = self.sync_schema_if_changed();
                    if !ddl_targets.is_empty() {
                        self.sink
                            .on_force_rebuild_tables(self.conn, Some(&ddl_targets));
                    }
                    if !changes.is_empty() {
                        self.sink.on_commit(self.conn, changes, self.current_seq);
                    }
                } else {
                    let _ = self.sync_schema_if_changed();
                }
            }
        } else if !self.conn.is_autocommit() {
            if prepared_cdc.is_some() {
                self.abort_cdc_commit(prepared_cdc.take());
            }
            if meta_sp_created {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT _rs_meta_seq; RELEASE SAVEPOINT _rs_meta_seq",
                );
            }
            if self.conn.total_changes() == before_changes {
                self.capture.lock().truncate(pre_exec_mark, pre_cdc_mark);
            } else {
                self.finalize_tx_stmt_cdc(sql, pre_cdc_mark, pre_schema_ver);
            }
        } else {
            if prepared_cdc.is_some() {
                self.abort_cdc_commit(prepared_cdc.take());
            }
            self.tx_started_by_begin = false;
            self.savepoint_marks.clear();
            self.tx_ddl_tables.clear();
            self.reset_capture_and_refresh_cols();
        }

        res
    }

    fn execute_bulk_load_tx(
        &mut self,
        spec: &super::bulk_load::BulkLoadSpec,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        if !self.conn.is_autocommit() {
            return Err(RustSqlError::Protocol(
                "COPY FROM / LOAD DATA INFILE cannot run inside an active transaction".to_string(),
            ));
        }
        // Only offer direct columnar Parquet bypass when CDC is disabled (so CDC events are
        // never skipped). `stream_csv_into_sqlite` additionally checks triggers & full columns.
        let direct_plan = if self.cdc_binlog.is_none() {
            self.sink.prepare_direct_bulk_load(&spec.table)
        } else {
            None
        };

        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(map_sqlite_err)?;

        let load_res = super::bulk_load::stream_csv_into_sqlite(
            self.conn,
            spec,
            direct_plan,
            &self.bulk_suspend,
        );

        let (rows_loaded, last_rowid, direct_out) = match load_res {
            Ok(v) => v,
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.capture.lock().reset_all();
                return Err(e);
            }
        };

        if rows_loaded == 0 {
            let _ = self.conn.execute_batch("COMMIT");
            self.capture.lock().reset_all();
            if let Some(out) = direct_out {
                out.cleanup_files();
            }
            return Ok(super::bulk_load::build_bulk_load_result(0, last_rowid, start));
        }

        let next_seq = self.current_seq + 1;
        let tbl_lower = spec.table.to_ascii_lowercase();
        let mut meta_tables = self.capture.lock().collect_touched_tables();
        if !meta_tables.iter().any(|t| t.eq_ignore_ascii_case(&tbl_lower)) {
            meta_tables.push(tbl_lower.clone());
        }

        if let Err(e) = self.persist_meta_for_tables(&meta_tables, next_seq) {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.capture.lock().reset_all();
            if let Some(out) = direct_out {
                out.cleanup_files();
            }
            return Err(e);
        }

        let mut prepared_cdc = None;
        if self.cdc_binlog.is_some() && self.capture_has_cdc() {
            self.patch_unresolved_cdc_if_needed(StageMark::default());
            match self.prepare_cdc_for_commit(next_seq) {
                Ok(p) => prepared_cdc = p,
                Err(e) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    self.capture.lock().reset_all();
                    if let Some(out) = direct_out {
                        out.cleanup_files();
                    }
                    return Err(e);
                }
            }
        }

        if let Err(e) = self.conn.execute_batch("COMMIT").map_err(map_sqlite_err) {
            self.abort_cdc_commit(prepared_cdc.take());
            let _ = self.conn.execute_batch("ROLLBACK");
            self.capture.lock().reset_all();
            if let Some(out) = direct_out {
                out.cleanup_files();
            }
            return Err(e);
        }

        self.current_seq = next_seq;
        self.finish_cdc_commit(prepared_cdc.take());
        let changes = self.take_staged_and_reset_cdc();
        let _ = self.sync_schema_if_changed();

        if let Some(out) = direct_out {
            let need_rebuild = out.saw_dirty_type;
            let key = out.table_key.clone();
            if need_rebuild {
                out.cleanup_files();
                self.sink.on_force_rebuild_tables(self.conn, Some(&[key]));
            } else {
                match self.sink.commit_direct_bulk_load(out, self.current_seq) {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        self.sink.on_force_rebuild_tables(self.conn, Some(&[key]));
                    }
                }
            }
        } else if !changes.is_empty() {
            self.sink.on_commit(self.conn, changes, self.current_seq);
        }

        Ok(super::bulk_load::build_bulk_load_result(
            rows_loaded,
            last_rowid,
            start,
        ))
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
        self.capture.lock().reset_all();

        if let Some(spec) = super::bulk_load::parse_bulk_load_sql(sql)? {
            return self.execute_bulk_load_tx(&spec);
        }

        if is_atomic_dml_candidate(sql)
            && self.conn.is_autocommit()
            && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok()
        {
            return self.execute_wrapped_atomic_dml(sql, params, None);
        }

        let before_changes = self.conn.total_changes();
        let res = self.exec_on_conn_vtab_aware(sql, params);

        if !self.conn.is_autocommit() {
            self.active_tx = Some((session_id, Instant::now()));
            self.tx_started_by_begin = first_keyword(sql) != "SAVEPOINT";
            self.tx_owners.lock().insert(session_id);
            self.tx_ddl_tables.clear();
            if res.is_ok() {
                update_savepoint_marks(
                    sql,
                    0,
                    StageMark::default(),
                    &self.capture,
                    &mut self.savepoint_marks,
                );
            }
            return res;
        }

        if res.is_ok() {
            let schema_changed = self.sync_schema_if_changed();
            let touched_tables = self.capture.lock().collect_touched_tables();
            let mut ddl_targets = HashSet::new();
            if schema_changed && self.cdc_binlog.is_some() {
                record_ddl_table_targets(sql, &mut ddl_targets);
            }
            let mut cdc_ddl_targets: Vec<String> = self
                .cdc_binlog
                .as_ref()
                .map(|b| {
                    ddl_targets
                        .iter()
                        .filter(|t| b.matches_table(t))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            cdc_ddl_targets.sort();
            let has_cdc = self.capture_has_cdc() || !cdc_ddl_targets.is_empty();
            if !touched_tables.is_empty() || !ddl_targets.is_empty() || has_cdc {
                self.current_seq += 1;
                let mut meta_tables = touched_tables;
                for t in &ddl_targets {
                    if !meta_tables.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                        meta_tables.push(t.clone());
                    }
                }
                let _ = self.persist_meta_for_tables(&meta_tables, self.current_seq);

                if self.cdc_binlog.is_some() {
                    if !cdc_ddl_targets.is_empty() {
                        let mut cap = self.capture.lock();
                        let cap = &mut *cap;
                        if let Some(ref mut cdc) = cap.cdc_stage {
                            let _ = cdc.finalize_ddl_stmt(
                                StageMark::default(),
                                &cdc_ddl_targets,
                                sql.trim(),
                                &cap.schema_cols,
                            );
                        }
                    } else {
                        self.patch_unresolved_cdc_if_needed(StageMark::default());
                    }
                    if let Ok(prep) = self.prepare_cdc_for_commit(self.current_seq) {
                        self.finish_cdc_commit(prep);
                    }
                }
            }
            let changes = self.take_staged_and_reset_cdc();
            if is_vacuum_sql(sql) {
                self.bump_all_meta_seqs();
                self.sink.on_force_rebuild_tables(self.conn, None);
            } else if !changes.is_empty() {
                self.sink.on_commit(self.conn, changes, self.current_seq);
            }
        } else if self.conn.total_changes() > before_changes {
            let touched_tables = self.capture.lock().collect_touched_tables();
            if !touched_tables.is_empty() || self.capture_has_cdc() {
                self.current_seq += 1;
                let _ = self.persist_meta_for_tables(&touched_tables, self.current_seq);
                let _ = self.sync_schema_if_changed();
                self.patch_unresolved_cdc_if_needed(StageMark::default());
                if let Ok(prep) = self.prepare_cdc_for_commit(self.current_seq) {
                    self.finish_cdc_commit(prep);
                }
                let changes = self.take_staged_and_reset_cdc();
                if !changes.is_empty() {
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                }
            } else {
                self.capture.lock().reset_all();
            }
        } else {
            self.capture.lock().reset_all();
            let _ = self.sync_schema_if_changed();
        }
        res
    }

    /// Execute a single DML/DDL inside an already-opened `BEGIN IMMEDIATE` transaction so row writes,
    /// `_rustsql_meta`, optional `_rustsql_raft_state`, and CDC binlog commit atomically.
    pub(super) fn execute_wrapped_atomic_dml(
        &mut self,
        sql: &str,
        params: &QueryParams,
        raft_log_index: Option<u64>,
    ) -> Result<QueryResult> {
        let before_changes = self.conn.total_changes();
        let before_meta = self.meta_changes;
        let mut ddl_targets = HashSet::new();
        let res = if params.is_empty() && has_multiple_statements(sql) {
            let start = Instant::now();
            let mut batch_res: Result<()> = Ok(());
            for piece in split_sql_statements(sql) {
                let pre_schema_ver =
                    get_schema_version(self.conn).unwrap_or(self.last_schema_ver);
                let (_, pre_cdc_mark) = self.capture.lock().marks();
                let piece_res = self.exec_on_conn_vtab_aware(piece, &QueryParams::None);
                if self.conn.is_autocommit() {
                    self.capture.lock().reset_all();
                    return piece_res;
                }
                match piece_res {
                    Ok(_) => {
                        let post_schema_ver =
                            get_schema_version(self.conn).unwrap_or(pre_schema_ver);
                        if post_schema_ver != pre_schema_ver {
                            record_ddl_table_targets(piece, &mut ddl_targets);
                            self.finalize_tx_stmt_cdc(piece, pre_cdc_mark, pre_schema_ver);
                        } else {
                            self.patch_unresolved_cdc_if_needed(pre_cdc_mark);
                        }
                    }
                    Err(e) => {
                        batch_res = Err(e);
                        break;
                    }
                }
            }
            batch_res.map(|()| {
                let user_changes = self
                    .conn
                    .total_changes()
                    .saturating_sub(before_changes)
                    .saturating_sub(self.meta_changes.saturating_sub(before_meta));
                QueryResult::Exec {
                    rows_affected: user_changes,
                    last_insert_rowid: self.conn.last_insert_rowid(),
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                }
            })
        } else {
            let pre_schema_ver = get_schema_version(self.conn).unwrap_or(self.last_schema_ver);
            let res = self.exec_on_conn_vtab_aware(sql, params);
            if self.conn.is_autocommit() {
                self.capture.lock().reset_all();
                return res;
            }
            let partial_commit = res.is_err()
                && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
                && self.conn.total_changes() > before_changes;
            if res.is_ok() || partial_commit {
                let post_schema_ver = get_schema_version(self.conn).unwrap_or(pre_schema_ver);
                if post_schema_ver != pre_schema_ver {
                    record_ddl_table_targets(sql, &mut ddl_targets);
                    self.finalize_tx_stmt_cdc(sql, StageMark::default(), pre_schema_ver);
                } else {
                    self.patch_unresolved_cdc_if_needed(StageMark::default());
                }
            }
            res
        };
        let partial_commit = res.is_err()
            && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
            && self.conn.total_changes() > before_changes;
        if res.is_ok() || partial_commit {
            let touched_tables = self.capture.lock().collect_touched_tables();
            let has_cdc = self.capture_has_cdc();
            let mut prepared_cdc: Option<PreparedTxAppend> = None;
            let candidate_seq = if !touched_tables.is_empty() || !ddl_targets.is_empty() || has_cdc {
                let next = self.current_seq + 1;
                if !touched_tables.is_empty()
                    && let Err(e) = self.persist_meta_for_tables(&touched_tables, next)
                {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    self.capture.lock().reset_all();
                    return Err(RustSqlError::Io(format!(
                        "failed to persist commit sequence: {e}"
                    )));
                }
                if !ddl_targets.is_empty() {
                    let ddl_list: Vec<String> = ddl_targets.iter().cloned().collect();
                    if let Err(e) = self.persist_meta_for_tables(&ddl_list, next) {
                        let _ = self.conn.execute_batch("ROLLBACK");
                        self.capture.lock().reset_all();
                        return Err(RustSqlError::Io(format!(
                            "failed to persist DDL commit sequence: {e}"
                        )));
                    }
                }
                if has_cdc {
                    match self.prepare_cdc_for_commit(next) {
                        Ok(prep) => prepared_cdc = prep,
                        Err(e) => {
                            let _ = self.conn.execute_batch("ROLLBACK");
                            self.capture.lock().reset_all();
                            return Err(RustSqlError::Io(format!(
                                "failed to persist CDC changelog: {e}"
                            )));
                        }
                    }
                }
                Some(next)
            } else {
                None
            };
            if let Some(log_index) = raft_log_index
                && log_index > self.last_raft_index
                && let Err(e) = self.persist_raft_index_meta(log_index)
            {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.abort_cdc_commit(prepared_cdc);
                self.capture.lock().reset_all();
                return Err(RustSqlError::Io(format!(
                    "failed to persist raft log index {log_index}: {e}"
                )));
            }
            match self.conn.execute_batch("COMMIT") {
                Ok(()) => {
                    if let Some(next) = candidate_seq {
                        self.current_seq = next;
                    }
                    if let Some(log_index) = raft_log_index
                        && log_index > self.last_raft_index
                    {
                        self.last_raft_index = log_index;
                    }
                    self.finish_cdc_commit(prepared_cdc);
                    let changes = self.take_staged_and_reset_cdc();
                    let _ = self.sync_schema_if_changed();
                    if !ddl_targets.is_empty() {
                        let list: Vec<String> = ddl_targets.iter().cloned().collect();
                        self.sink.on_force_rebuild_tables(self.conn, Some(&list));
                    }
                    if !changes.is_empty() {
                        let non_ddl_changes: Vec<_> = if ddl_targets.is_empty() {
                            changes
                        } else {
                            changes
                                .into_iter()
                                .filter(|c| !ddl_targets.contains(&c.table_name().to_ascii_lowercase()))
                                .collect()
                        };
                        if !non_ddl_changes.is_empty() {
                            self.sink
                                .on_commit(self.conn, non_ddl_changes, self.current_seq);
                        }
                    }
                    res
                }
                Err(e) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    self.abort_cdc_commit(prepared_cdc);
                    self.capture.lock().reset_all();
                    Err(map_sqlite_err(e))
                }
            }
        } else {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.capture.lock().reset_all();
            if let Some(log_index) = raft_log_index
                && log_index > self.last_raft_index
                && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
            {
                match self.persist_raft_index_meta(log_index) {
                    Ok(()) => self.last_raft_index = log_index,
                    Err(e) => {
                        return Err(RustSqlError::Io(format!(
                            "failed to persist raft log index {log_index}: {e}"
                        )));
                    }
                }
            }
            res
        }
    }

    pub(super) fn execute_group_commit(
        &mut self,
        batch: Vec<(String, QueryParams, oneshot::Sender<Result<QueryResult>>)>,
    ) {
        self.capture.lock().reset_all();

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
            let (mark, cdc_mark) = self.capture.lock().marks();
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

            let res = self.exec_on_conn_vtab_aware(&sql, &params);

            if self.conn.is_autocommit() {
                self.capture.lock().reset_all();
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
                    self.capture.lock().truncate(mark, cdc_mark);
                }
            } else if res.is_err() && !partial_commit {
                self.capture.lock().reset_all();
            }
            completed.push(CompletedBatchItem {
                sql,
                params,
                reply,
                res,
            });
        }

        self.patch_unresolved_cdc_if_needed(StageMark::default());
        let touched_tables = self.capture.lock().collect_touched_tables();
        let has_cdc = self.capture_has_cdc();
        let mut prepared_cdc: Option<PreparedTxAppend> = None;
        let candidate_seq = if !touched_tables.is_empty() || has_cdc {
            let next = self.current_seq + 1;
            if let Err(e) = self.persist_meta_for_tables(&touched_tables, next) {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.capture.lock().reset_all();
                let err_msg = format!("failed to persist commit sequence: {e}");
                for item in completed {
                    let _ = item.reply.send(Err(RustSqlError::Sqlite {
                        code: 1,
                        message: err_msg.clone(),
                    }));
                }
                return;
            }
            if has_cdc {
                match self.prepare_cdc_for_commit(next) {
                    Ok(prep) => prepared_cdc = prep,
                    Err(e) => {
                        let _ = self.conn.execute_batch("ROLLBACK");
                        self.capture.lock().reset_all();
                        let err_msg = format!("failed to persist CDC changelog: {e}");
                        for item in completed {
                            let _ = item.reply.send(Err(RustSqlError::Sqlite {
                                code: 1,
                                message: err_msg.clone(),
                            }));
                        }
                        return;
                    }
                }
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
                self.finish_cdc_commit(prepared_cdc);
                let changes = self.take_staged_and_reset_cdc();
                if !changes.is_empty() {
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                }
                self.sync_schema_if_changed();
                for item in completed {
                    let _ = item.reply.send(item.res);
                }
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.abort_cdc_commit(prepared_cdc);
                self.capture.lock().reset_all();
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
        self.capture.lock().reset_all();
        if self.conn.is_autocommit() && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok() {
            let res = self.execute_wrapped_atomic_dml(sql, params, None);
            let _ = reply.send(res);
            return;
        }

        let before_changes = self.conn.total_changes();
        let res = self.exec_on_conn_vtab_aware(sql, params);
        let partial_commit = res.is_err() && self.conn.total_changes() > before_changes;
        if res.is_ok() || partial_commit {
            let touched_tables = self.capture.lock().collect_touched_tables();
            if !touched_tables.is_empty() || self.capture_has_cdc() {
                self.current_seq += 1;
                let _ = self.persist_meta_for_tables(&touched_tables, self.current_seq);
                self.patch_unresolved_cdc_if_needed(StageMark::default());
                if let Ok(prep) = self.prepare_cdc_for_commit(self.current_seq) {
                    self.finish_cdc_commit(prep);
                }
                let changes = self.take_staged_and_reset_cdc();
                if !changes.is_empty() {
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                }
            } else {
                self.capture.lock().reset_all();
            }
            self.sync_schema_if_changed();
        } else {
            self.capture.lock().reset_all();
        }
        let _ = reply.send(res);
    }

    pub(super) fn sync_schema_if_changed(&mut self) -> bool {
        if let Ok(ver) = get_schema_version(self.conn)
            && ver != self.last_schema_ver
        {
            self.last_schema_ver = ver;
            self.refresh_cdc_schema_cols();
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
                // Capture `ALTER TABLE <old> RENAME TO <new>` destination table too so CDC
                // table filters and columnar rebuilds track the new table name.
                if toks.get(idx + 1).map(|s| s.as_str()) == Some("rename")
                    && toks.get(idx + 2).map(|s| s.as_str()) == Some("to")
                    && let Some(new_name) = toks.get(idx + 3)
                {
                    targets.insert(new_name.clone());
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

fn is_top_level_release_sql(sql: &str, marks: &[(String, usize, StageMark)]) -> bool {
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

/// Updates savepoint marks for `capture.staged` and `capture.cdc_stage`.
/// Returns `true` if a `ROLLBACK TO SAVEPOINT` occurred.
pub(super) fn update_savepoint_marks(
    sql: &str,
    pre_exec_mark: usize,
    pre_cdc_mark: StageMark,
    capture: &Arc<Mutex<HookCapture>>,
    marks: &mut Vec<(String, usize, StageMark)>,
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
                        capture.lock().truncate(staged_mark, cdc_mark);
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
