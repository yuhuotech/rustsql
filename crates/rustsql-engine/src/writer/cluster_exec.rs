use super::exec::{
    first_keyword, is_group_committable, record_ddl_table_targets, update_savepoint_marks,
};
use super::loop_runner::WriterRuntime;
use super::{DeterministicSqlItem, ensure_raft_state_table, persist_last_raft_index};
use crate::cdc::{PreparedTxAppend, StageMark};
use crate::det_vfs::with_deterministic_context;
use crate::sqlite_util::{
    execute_on_conn, get_schema_version, has_multiple_statements, map_sqlite_err,
    split_sql_statements,
};
use rustsql_common::{EngineKind, QueryResult, Result, RustSqlError};
use std::sync::atomic::Ordering;
use std::time::Instant;

pub(super) fn is_fatal_sqlite_storage_err(err: &RustSqlError) -> bool {
    match err {
        RustSqlError::Io(_) | RustSqlError::Internal(_) => true,
        RustSqlError::Sqlite { code, .. } => {
            matches!(code & 0xFF, 5 | 6 | 7 | 8 | 10 | 11 | 13 | 14 | 15 | 26)
        }
        _ => false,
    }
}

fn idempotent_skip_result() -> Result<QueryResult> {
    Ok(QueryResult::Exec {
        rows_affected: 0,
        last_insert_rowid: 0,
        engine: EngineKind::Sqlite,
        elapsed_us: 0,
    })
}

impl WriterRuntime<'_> {
    fn ensure_raft_state_ready(&mut self) -> Result<()> {
        if self.raft_state_ready {
            return Ok(());
        }
        ensure_raft_state_table(self.conn)?;
        self.raft_state_ready = true;
        if let Ok(ver) = get_schema_version(self.conn) {
            self.last_schema_ver = ver;
        }
        Ok(())
    }

    pub(super) fn persist_raft_index_meta(&mut self, log_index: u64) -> Result<()> {
        if log_index == 0 {
            return Ok(());
        }
        let before = self.conn.total_changes();
        let res = persist_last_raft_index(self.conn, log_index);
        self.meta_changes = self
            .meta_changes
            .saturating_add(self.conn.total_changes().saturating_sub(before));
        res
    }

    /// Apply a sequence of Raft-committed deterministic writes, grouping contiguous
    /// group-committable DML items into a single SQLite WAL transaction.
    /// Entries with `log_index <= last_raft_index` are skipped idempotently (crash recovery).
    pub(super) fn execute_deterministic_batch(
        &mut self,
        items: Vec<(u64, DeterministicSqlItem)>,
    ) -> Vec<Result<QueryResult>> {
        if items.is_empty() {
            return Vec::new();
        }
        if items.iter().any(|(idx, _)| *idx > self.last_raft_index)
            && let Err(e) = self.ensure_raft_state_ready()
        {
            return (0..items.len()).map(|_| Err(e.clone())).collect();
        }
        let mut results = Vec::with_capacity(items.len());
        let mut idx = 0;
        while idx < items.len() {
            let (log_index, ref item) = items[idx];
            if log_index > 0 && log_index <= self.last_raft_index {
                results.push(idempotent_skip_result());
                idx += 1;
                continue;
            }
            if !is_group_committable(&item.sql) {
                let can_wrap_atomic = !has_multiple_statements(&item.sql)
                    && !matches!(
                        first_keyword(&item.sql).as_str(),
                        "VACUUM" | "PRAGMA" | "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
                    )
                    || (has_multiple_statements(&item.sql)
                        && !split_sql_statements(&item.sql).iter().any(|p| {
                            matches!(
                                first_keyword(p).as_str(),
                                "VACUUM"
                                    | "PRAGMA"
                                    | "BEGIN"
                                    | "COMMIT"
                                    | "END"
                                    | "ROLLBACK"
                                    | "SAVEPOINT"
                                    | "RELEASE"
                            )
                        }));
                let mut res = if can_wrap_atomic
                    && self.conn.is_autocommit()
                    && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok()
                {
                    self.capture.lock().reset_all();
                    with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
                        self.execute_wrapped_atomic_dml(
                            &item.sql,
                            &item.params,
                            (log_index > 0).then_some(log_index),
                        )
                    })
                } else {
                    let r = with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
                        self.execute_standalone(0, &item.sql, &item.params)
                    });
                    // Guard: state-machine apply must never stay wedged inside an unclosed tx,
                    // and must NOT silently return Ok when rolling back an unterminated batch!
                    if !self.conn.is_autocommit() {
                        let _ = self.conn.execute_batch("ROLLBACK");
                        self.reset_capture_and_refresh_cols();
                        self.active_tx = None;
                        self.tx_started_by_begin = false;
                        self.savepoint_marks.clear();
                        self.tx_ddl_tables.clear();
                        self.tx_owners.lock().remove(&0);
                        Err(RustSqlError::Protocol(
                            "unterminated transaction in multi-statement batch; issue BEGIN and COMMIT as separate statements or close the transaction within the batch"
                                .to_string(),
                        ))
                    } else {
                        r
                    }
                };
                if log_index > self.last_raft_index
                    && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
                {
                    match self.persist_raft_index_meta(log_index) {
                        Ok(()) => self.last_raft_index = log_index,
                        Err(e) => {
                            res = Err(RustSqlError::Io(format!(
                                "failed to persist raft log index {log_index}: {e}"
                            )));
                        }
                    }
                }
                let fatal = res.as_ref().err().filter(|e| is_fatal_sqlite_storage_err(e)).cloned();
                self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                results.push(res);
                idx += 1;
                if let Some(fatal_err) = fatal {
                    // Never allow subsequent entries in this apply batch to skip past a failed
                    // fatal storage error and advance last_raft_index.
                    while results.len() < items.len() {
                        results.push(Err(fatal_err.clone()));
                    }
                    break;
                }
                continue;
            }
            let start = idx;
            while idx < items.len()
                && (items[idx].0 == 0 || items[idx].0 > self.last_raft_index)
                && is_group_committable(&items[idx].1.sql)
            {
                idx += 1;
            }
            let group_res = self.execute_deterministic_group_commit(&items[start..idx]);
            let group_fatal = group_res
                .iter()
                .find_map(|r| r.as_ref().err().filter(|e| is_fatal_sqlite_storage_err(e)))
                .cloned();
            self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
            self.stats
                .write_ops
                .fetch_add((idx - start) as u64, Ordering::Relaxed);
            results.extend(group_res);
            if let Some(fatal_err) = group_fatal {
                while results.len() < items.len() {
                    results.push(Err(fatal_err.clone()));
                }
                break;
            }
        }
        results
    }

    fn execute_deterministic_group_commit(
        &mut self,
        batch: &[(u64, DeterministicSqlItem)],
    ) -> Vec<Result<QueryResult>> {
        self.capture.lock().reset_all();
        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
            let err_msg = format!("deterministic group commit BEGIN failed: {e}");
            return batch
                .iter()
                .map(|_| Err(RustSqlError::Io(err_msg.clone())))
                .collect();
        }

        let use_savepoints = batch.len() > 1;
        let mut completed: Vec<Result<QueryResult>> = Vec::with_capacity(batch.len());

        for (i, (log_index, item)) in batch.iter().enumerate() {
            let (mark, cdc_mark) = self.capture.lock().marks();
            let before_changes = self.conn.total_changes();
            if use_savepoints && let Err(e) = self.conn.execute_batch("SAVEPOINT _rs_gc") {
                let mapped = map_sqlite_err(e);
                let _ = self.conn.execute_batch("ROLLBACK");
                self.capture.lock().reset_all();
                let err = if is_fatal_sqlite_storage_err(&mapped) {
                    mapped
                } else {
                    RustSqlError::Io(format!("deterministic group commit SAVEPOINT failed: {mapped}"))
                };
                return (0..batch.len()).map(|_| Err(err.clone())).collect();
            }

            let res = with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
                execute_on_conn(self.conn, &item.sql, &item.params)
            });

            if let Err(ref err) = res
                && is_fatal_sqlite_storage_err(err)
            {
                // Fatal storage error (SQLITE_FULL/IOERR/BUSY/CORRUPT/etc.): abort the entire
                // group commit transaction WITHOUT advancing last_raft_index so OpenRaft halts
                // and deterministically replays from this exact log index after recovery.
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
                self.capture.lock().reset_all();
                let fatal = err.clone();
                return (0..batch.len()).map(|_| Err(fatal.clone())).collect();
            }

            if self.conn.is_autocommit() {
                self.capture.lock().reset_all();
                let mut out = Vec::with_capacity(batch.len());
                for (prev_idx, prev) in &batch[..i] {
                    let prev_res = self.replay_single_deterministic(*prev_idx, prev);
                    let fatal = prev_res
                        .as_ref()
                        .err()
                        .filter(|e| is_fatal_sqlite_storage_err(e))
                        .cloned();
                    out.push(prev_res);
                    if let Some(fatal_err) = fatal {
                        while out.len() < batch.len() {
                            out.push(Err(fatal_err.clone()));
                        }
                        return out;
                    }
                }
                let cur_res = if *log_index > self.last_raft_index
                    && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
                {
                    match self.persist_raft_index_meta(*log_index) {
                        Ok(()) => {
                            self.last_raft_index = *log_index;
                            res
                        }
                        Err(e) => Err(RustSqlError::Io(format!(
                            "failed to persist raft log index {log_index}: {e}"
                        ))),
                    }
                } else {
                    res
                };
                let cur_fatal = cur_res
                    .as_ref()
                    .err()
                    .filter(|e| is_fatal_sqlite_storage_err(e))
                    .cloned();
                out.push(cur_res);
                if let Some(fatal_err) = cur_fatal {
                    while out.len() < batch.len() {
                        out.push(Err(fatal_err.clone()));
                    }
                    return out;
                }
                for (rem_idx, rem) in &batch[i + 1..] {
                    let rem_res = self.replay_single_deterministic(*rem_idx, rem);
                    let fatal = rem_res
                        .as_ref()
                        .err()
                        .filter(|e| is_fatal_sqlite_storage_err(e))
                        .cloned();
                    out.push(rem_res);
                    if let Some(fatal_err) = fatal {
                        while out.len() < batch.len() {
                            out.push(Err(fatal_err.clone()));
                        }
                        return out;
                    }
                }
                return out;
            }

            let partial_commit = res.is_err()
                && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
                && self.conn.total_changes() > before_changes;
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
            completed.push(res);
        }

        let max_log_index = batch.iter().map(|(idx, _)| *idx).max().unwrap_or(0);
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
                return (0..completed.len())
                    .map(|_| Err(RustSqlError::Io(err_msg.clone())))
                    .collect();
            }
            if has_cdc {
                match self.prepare_cdc_for_commit(next) {
                    Ok(prep) => prepared_cdc = prep,
                    Err(e) => {
                        let _ = self.conn.execute_batch("ROLLBACK");
                        self.capture.lock().reset_all();
                        let err_msg = format!("failed to persist CDC changelog: {e}");
                        return (0..completed.len())
                            .map(|_| Err(RustSqlError::Io(err_msg.clone())))
                            .collect();
                    }
                }
            }
            Some(next)
        } else {
            None
        };

        if max_log_index > self.last_raft_index
            && let Err(e) = self.persist_raft_index_meta(max_log_index)
        {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.abort_cdc_commit(prepared_cdc);
            self.capture.lock().reset_all();
            let err_msg = format!("failed to persist raft applied index: {e}");
            return (0..completed.len())
                .map(|_| Err(RustSqlError::Io(err_msg.clone())))
                .collect();
        }

        match self.conn.execute_batch("COMMIT") {
            Ok(()) => {
                if let Some(next) = candidate_seq {
                    self.current_seq = next;
                }
                if max_log_index > self.last_raft_index {
                    self.last_raft_index = max_log_index;
                }
                self.finish_cdc_commit(prepared_cdc);
                let changes = self.take_staged_and_reset_cdc();
                if !changes.is_empty() {
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                }
                self.sync_schema_if_changed();
                completed
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.abort_cdc_commit(prepared_cdc);
                self.capture.lock().reset_all();
                let mapped = map_sqlite_err(e);
                let err = if is_fatal_sqlite_storage_err(&mapped) {
                    RustSqlError::Io(format!("deterministic group commit failed: {mapped}"))
                } else {
                    mapped
                };
                (0..completed.len()).map(|_| Err(err.clone())).collect()
            }
        }
    }

    fn replay_single_deterministic(
        &mut self,
        log_index: u64,
        item: &DeterministicSqlItem,
    ) -> Result<QueryResult> {
        if log_index > 0 && log_index <= self.last_raft_index {
            return idempotent_skip_result();
        }
        self.capture.lock().reset_all();
        let res = with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
            if self.conn.is_autocommit() && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok() {
                return self.execute_wrapped_atomic_dml(
                    &item.sql,
                    &item.params,
                    (log_index > 0).then_some(log_index),
                );
            }
            let before_changes = self.conn.total_changes();
            let res = execute_on_conn(self.conn, &item.sql, &item.params);
            let partial_commit = res.is_err()
                && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
                && self.conn.total_changes() > before_changes;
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
            res
        });
        if log_index > self.last_raft_index && !res.as_ref().is_err_and(is_fatal_sqlite_storage_err)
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

    /// Atomically replay a Raft-committed multi-statement explicit transaction.
    pub(super) fn execute_deterministic_tx(
        &mut self,
        log_index: u64,
        steps: Vec<DeterministicSqlItem>,
    ) -> Result<QueryResult> {
        if log_index > 0 && log_index <= self.last_raft_index {
            return idempotent_skip_result();
        }
        if log_index > self.last_raft_index {
            self.ensure_raft_state_ready()?;
        }

        let start = Instant::now();
        self.capture.lock().reset_all();
        self.savepoint_marks.clear();
        self.tx_ddl_tables.clear();

        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
            return Err(map_sqlite_err(e));
        }

        let before_changes = self.conn.total_changes();
        let before_meta = self.meta_changes;

        for step in &steps {
            let (pre_mark, pre_cdc_mark) = self.capture.lock().marks();
            let pre_schema_ver = get_schema_version(self.conn).unwrap_or(self.last_schema_ver);
            let step_before = self.conn.total_changes();
            let res = with_deterministic_context(step.wall_time_ms, step.rng_seed, || {
                execute_on_conn(self.conn, &step.sql, &step.params)
            });
            if let Err(err) = res
                && (self.conn.total_changes() == step_before || is_fatal_sqlite_storage_err(&err))
            {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.reset_capture_and_refresh_cols();
                self.savepoint_marks.clear();
                self.tx_ddl_tables.clear();
                return Err(err);
            }
            if !self.conn.is_autocommit() {
                record_ddl_table_targets(&step.sql, &mut self.tx_ddl_tables);
                self.finalize_tx_stmt_cdc(&step.sql, pre_cdc_mark, pre_schema_ver);
                if update_savepoint_marks(
                    &step.sql,
                    pre_mark,
                    pre_cdc_mark,
                    &self.capture,
                    &mut self.savepoint_marks,
                ) {
                    self.refresh_cdc_schema_cols();
                }
            }
        }

        let ddl_targets: Vec<String> = self.tx_ddl_tables.drain().collect();
        self.savepoint_marks.clear();

        let touched_tables = self.capture.lock().collect_touched_tables();
        let has_cdc = self.capture_has_cdc();
        let mut prepared_cdc: Option<PreparedTxAppend> = None;
        let candidate_seq = if !touched_tables.is_empty() || !ddl_targets.is_empty() || has_cdc {
            let next = self.current_seq + 1;
            let mut ok = true;
            if !touched_tables.is_empty()
                && self.persist_meta_for_tables(&touched_tables, next).is_err()
            {
                ok = false;
            }
            if ok
                && !ddl_targets.is_empty()
                && self.persist_meta_for_tables(&ddl_targets, next).is_err()
            {
                ok = false;
            }
            if ok && has_cdc {
                match self.prepare_cdc_for_commit(next) {
                    Ok(prep) => prepared_cdc = prep,
                    Err(_) => ok = false,
                }
            }
            if !ok {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.abort_cdc_commit(prepared_cdc);
                self.reset_capture_and_refresh_cols();
                return Err(RustSqlError::Io(
                    "failed to persist cluster transaction commit sequence or CDC changelog"
                        .to_string(),
                ));
            }
            Some(next)
        } else {
            None
        };

        if log_index > self.last_raft_index
            && let Err(e) = self.persist_raft_index_meta(log_index)
        {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.abort_cdc_commit(prepared_cdc);
            self.reset_capture_and_refresh_cols();
            return Err(RustSqlError::Io(format!(
                "failed to persist cluster transaction raft index {log_index}: {e}"
            )));
        }

        if !self.conn.is_autocommit()
            && let Err(e) = self.conn.execute_batch("COMMIT")
        {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.abort_cdc_commit(prepared_cdc);
            self.reset_capture_and_refresh_cols();
            return Err(map_sqlite_err(e));
        }

        if let Some(next) = candidate_seq {
            self.current_seq = next;
        }
        if log_index > self.last_raft_index {
            self.last_raft_index = log_index;
        }
        self.finish_cdc_commit(prepared_cdc);
        let changes = self.take_staged_and_reset_cdc();
        let _ = self.sync_schema_if_changed();
        if !ddl_targets.is_empty() {
            self.sink
                .on_force_rebuild_tables(self.conn, Some(&ddl_targets));
        }
        if !changes.is_empty() {
            self.sink.on_commit(self.conn, changes, self.current_seq);
        }

        self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
        self.stats
            .write_ops
            .fetch_add(steps.len().max(1) as u64, Ordering::Relaxed);

        let user_changes = self
            .conn
            .total_changes()
            .saturating_sub(before_changes)
            .saturating_sub(self.meta_changes.saturating_sub(before_meta));
        Ok(QueryResult::Exec {
            rows_affected: user_changes,
            last_insert_rowid: self.conn.last_insert_rowid(),
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::loop_runner::HookCapture;
    use crate::writer::{NoopChangeSink, WriterStats, read_last_raft_index};
    use parking_lot::Mutex;
    use rusqlite::Connection;
    use rustsql_common::{QueryParams, SqliteConfig};
    use std::collections::HashSet;
    use std::sync::Arc;
    use tokio::sync::Notify;

    fn make_item(sql: &str, seed: u64) -> DeterministicSqlItem {
        DeterministicSqlItem {
            sql: sql.to_string(),
            params: QueryParams::None,
            wall_time_ms: 1_700_000_000_000 + seed as i64,
            rng_seed: seed,
        }
    }

    #[test]
    fn fatal_sqlite_full_never_advances_raft_index_in_group_commit_or_wrapped_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("raft_full.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             CREATE TABLE kv (id INTEGER PRIMARY KEY, payload BLOB);",
        )
        .unwrap();

        let capture = Arc::new(Mutex::new(HookCapture::new(None)));
        let mut rt = WriterRuntime::new(
            &conn,
            capture,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            &SqliteConfig::default(),
            Arc::new(NoopChangeSink),
            Arc::new(WriterStats {
                write_batches: std::sync::atomic::AtomicU64::new(0),
                write_ops: std::sync::atomic::AtomicU64::new(0),
            }),
            Arc::new(Mutex::new(HashSet::new())),
            None,
            Arc::new(Notify::new()),
        );

        // Apply index 1 cleanly to initialize _rustsql_raft_state.
        let r1 = rt.execute_deterministic_batch(vec![(
            1,
            make_item("INSERT INTO kv VALUES (1, zeroblob(16))", 1),
        )]);
        assert!(r1[0].is_ok());
        assert_eq!(rt.last_raft_index, 1);
        assert_eq!(read_last_raft_index(&conn), 1);

        // Constrain database page count to trigger genuine SQLITE_FULL (code 13) on large writes.
        let cur_pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        conn.execute_batch(&format!("PRAGMA max_page_count = {};", cur_pages + 1))
            .unwrap();

        // 1. Group-commit path: entry 2 succeeds in-tx, entry 3 hits SQLITE_FULL, entry 4 follows.
        // The entire batch must roll back without advancing last_raft_index past 1!
        let r_gc = rt.execute_deterministic_batch(vec![
            (2, make_item("INSERT INTO kv VALUES (2, zeroblob(16))", 2)),
            (
                3,
                make_item("INSERT INTO kv VALUES (3, zeroblob(65536))", 3),
            ),
            (4, make_item("INSERT INTO kv VALUES (4, zeroblob(16))", 4)),
        ]);
        assert!(
            r_gc.iter()
                .all(|r| r.as_ref().is_err_and(is_fatal_sqlite_storage_err)),
            "group commit SQLITE_FULL must report fatal error, got {r_gc:?}"
        );
        assert_eq!(rt.last_raft_index, 1);
        assert_eq!(read_last_raft_index(&conn), 1);
        let cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 1, "group commit must roll back all entries on SQLITE_FULL");

        // 2. Wrapped atomic multi-statement path: stmt 1 inserts row 20, stmt 2 hits SQLITE_FULL.
        // Must NOT partial-commit row 20 and must NOT advance last_raft_index!
        let r_wrap = rt.execute_deterministic_batch(vec![(
            2,
            make_item(
                "INSERT INTO kv VALUES (20, zeroblob(16)); INSERT INTO kv VALUES (21, zeroblob(65536));",
                20,
            ),
        )]);
        assert!(
            r_wrap[0].as_ref().is_err_and(is_fatal_sqlite_storage_err),
            "wrapped atomic SQLITE_FULL must report fatal error, got {r_wrap:?}"
        );
        assert_eq!(rt.last_raft_index, 1);
        assert_eq!(read_last_raft_index(&conn), 1);
        let cnt2: i64 = conn
            .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            cnt2, 1,
            "wrapped atomic path must not partial-commit when stmt 2 hits SQLITE_FULL"
        );

        // Lift disk limit and replay indices 2..=4: must apply cleanly (NOT skipped idempotently!).
        conn.execute_batch("PRAGMA max_page_count = 1073741823;")
            .unwrap();
        let r_replay = rt.execute_deterministic_batch(vec![
            (2, make_item("INSERT INTO kv VALUES (2, zeroblob(16))", 2)),
            (
                3,
                make_item("INSERT INTO kv VALUES (3, zeroblob(65536))", 3),
            ),
            (4, make_item("INSERT INTO kv VALUES (4, zeroblob(16))", 4)),
        ]);
        assert!(r_replay.iter().all(|r| r.is_ok()), "replay failed: {r_replay:?}");
        assert_eq!(rt.last_raft_index, 4);
        assert_eq!(read_last_raft_index(&conn), 4);
        let cnt3: i64 = conn
            .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt3, 4);
    }
}
