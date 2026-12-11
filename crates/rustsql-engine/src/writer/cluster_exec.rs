use super::exec::{is_group_committable, record_ddl_table_targets, update_savepoint_marks};
use super::loop_runner::WriterRuntime;
use super::DeterministicSqlItem;
use crate::det_vfs::with_deterministic_context;
use crate::sqlite_util::{execute_on_conn, map_sqlite_err};
use rustsql_common::{QueryResult, Result, RustSqlError};
use std::sync::atomic::Ordering;
use std::time::Instant;

impl WriterRuntime<'_> {
    /// Apply a sequence of Raft-committed deterministic writes, grouping contiguous
    /// group-committable DML items into a single SQLite WAL transaction.
    pub(super) fn execute_deterministic_batch(
        &mut self,
        items: Vec<DeterministicSqlItem>,
    ) -> Vec<Result<QueryResult>> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut results = Vec::with_capacity(items.len());
        let mut idx = 0;
        while idx < items.len() {
            if !is_group_committable(&items[idx].sql) {
                let item = &items[idx];
                let res = with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
                    self.execute_standalone(0, &item.sql, &item.params)
                });
                // Guard: state-machine apply must never stay wedged inside an unclosed tx.
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    self.staged.lock().clear();
                    self.active_tx = None;
                    self.tx_started_by_begin = false;
                    self.savepoint_marks.clear();
                    self.tx_ddl_tables.clear();
                    self.tx_owners.lock().remove(&0);
                }
                self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
                self.stats.write_ops.fetch_add(1, Ordering::Relaxed);
                results.push(res);
                idx += 1;
                continue;
            }
            let start = idx;
            while idx < items.len() && is_group_committable(&items[idx].sql) {
                idx += 1;
            }
            let group_res = self.execute_deterministic_group_commit(&items[start..idx]);
            self.stats.write_batches.fetch_add(1, Ordering::Relaxed);
            self.stats
                .write_ops
                .fetch_add((idx - start) as u64, Ordering::Relaxed);
            results.extend(group_res);
        }
        results
    }

    fn execute_deterministic_group_commit(
        &mut self,
        batch: &[DeterministicSqlItem],
    ) -> Vec<Result<QueryResult>> {
        self.staged.lock().clear();
        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
            let err_msg = e.to_string();
            return batch
                .iter()
                .map(|_| {
                    Err(RustSqlError::Sqlite {
                        code: 1,
                        message: err_msg.clone(),
                    })
                })
                .collect();
        }

        let use_savepoints = batch.len() > 1;
        let mut completed: Vec<Result<QueryResult>> = Vec::with_capacity(batch.len());

        for (i, item) in batch.iter().enumerate() {
            let mark = self.staged.lock().len();
            let before_changes = self.conn.total_changes();
            if use_savepoints && let Err(e) = self.conn.execute_batch("SAVEPOINT _rs_gc") {
                completed.push(Err(map_sqlite_err(e)));
                continue;
            }

            let res = with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
                execute_on_conn(self.conn, &item.sql, &item.params)
            });

            if self.conn.is_autocommit() {
                self.staged.lock().clear();
                let mut out = Vec::with_capacity(batch.len());
                for prev in &batch[..i] {
                    out.push(self.replay_single_deterministic(prev));
                }
                out.push(res);
                for rem in &batch[i + 1..] {
                    out.push(self.replay_single_deterministic(rem));
                }
                return out;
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
            completed.push(res);
        }

        let has_changes = !self.staged.lock().is_empty();
        let candidate_seq = if has_changes {
            let next = self.current_seq + 1;
            let snapshot = self.staged.lock().clone();
            if let Err(e) = self.persist_meta_for_changes(&snapshot, next) {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                let err_msg = format!("failed to persist commit sequence: {e}");
                return (0..completed.len())
                    .map(|_| {
                        Err(RustSqlError::Sqlite {
                            code: 1,
                            message: err_msg.clone(),
                        })
                    })
                    .collect();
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
                }
                self.sync_schema_if_changed();
                completed
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                let err_msg = format!("deterministic group commit failed: {e}");
                (0..completed.len())
                    .map(|_| {
                        Err(RustSqlError::Sqlite {
                            code: 1,
                            message: err_msg.clone(),
                        })
                    })
                    .collect()
            }
        }
    }

    fn replay_single_deterministic(&mut self, item: &DeterministicSqlItem) -> Result<QueryResult> {
        self.staged.lock().clear();
        with_deterministic_context(item.wall_time_ms, item.rng_seed, || {
            if self.conn.is_autocommit() && self.conn.execute_batch("BEGIN IMMEDIATE").is_ok() {
                return self.execute_wrapped_atomic_dml(&item.sql, &item.params);
            }
            let before_changes = self.conn.total_changes();
            let res = execute_on_conn(self.conn, &item.sql, &item.params);
            let partial_commit = res.is_err() && self.conn.total_changes() > before_changes;
            if res.is_ok() || partial_commit {
                let changes = std::mem::take(&mut *self.staged.lock());
                if !changes.is_empty() {
                    self.current_seq += 1;
                    let _ = self.persist_meta_for_changes(&changes, self.current_seq);
                    self.sink.on_commit(self.conn, changes, self.current_seq);
                }
                self.sync_schema_if_changed();
            } else {
                self.staged.lock().clear();
            }
            res
        })
    }

    /// Atomically replay a Raft-committed multi-statement explicit transaction.
    pub(super) fn execute_deterministic_tx(
        &mut self,
        steps: Vec<DeterministicSqlItem>,
    ) -> Result<QueryResult> {
        let start = Instant::now();
        self.staged.lock().clear();
        self.savepoint_marks.clear();
        self.tx_ddl_tables.clear();

        if let Err(e) = self.conn.execute_batch("BEGIN IMMEDIATE") {
            return Err(map_sqlite_err(e));
        }

        let before_changes = self.conn.total_changes();
        let before_meta = self.meta_changes;

        for step in &steps {
            let pre_mark = self.staged.lock().len();
            let step_before = self.conn.total_changes();
            let res = with_deterministic_context(step.wall_time_ms, step.rng_seed, || {
                execute_on_conn(self.conn, &step.sql, &step.params)
            });
            if let Err(err) = res
                && self.conn.total_changes() == step_before
            {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                self.savepoint_marks.clear();
                self.tx_ddl_tables.clear();
                return Err(err);
            }
            if !self.conn.is_autocommit() {
                record_ddl_table_targets(&step.sql, &mut self.tx_ddl_tables);
                update_savepoint_marks(
                    &step.sql,
                    pre_mark,
                    &self.staged,
                    &mut self.savepoint_marks,
                );
            }
        }

        let ddl_targets: Vec<String> = self.tx_ddl_tables.drain().collect();
        self.savepoint_marks.clear();

        let changes_copy = self.staged.lock().clone();
        let candidate_seq = if !changes_copy.is_empty() || !ddl_targets.is_empty() {
            let next = self.current_seq + 1;
            let mut ok = true;
            if !changes_copy.is_empty() && self.persist_meta_for_changes(&changes_copy, next).is_err()
            {
                ok = false;
            }
            if ok
                && !ddl_targets.is_empty()
                && self.persist_meta_for_tables(&ddl_targets, next).is_err()
            {
                ok = false;
            }
            if !ok {
                let _ = self.conn.execute_batch("ROLLBACK");
                self.staged.lock().clear();
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: "failed to persist cluster transaction commit sequence".to_string(),
                });
            }
            Some(next)
        } else {
            None
        };

        if !self.conn.is_autocommit()
            && let Err(e) = self.conn.execute_batch("COMMIT")
        {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.staged.lock().clear();
            return Err(map_sqlite_err(e));
        }

        if let Some(next) = candidate_seq {
            self.current_seq = next;
        }
        let changes = std::mem::take(&mut *self.staged.lock());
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
            engine: rustsql_common::EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }
}
