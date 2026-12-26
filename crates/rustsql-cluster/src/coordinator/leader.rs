use super::{ActiveLeaderTx, ClusterCoordinator};
use crate::rpc::{ForwardExecReply, GlobalSessionKey, resolve_node_addr};
use crate::types::{ClusterCommand, ClusterNodeMeta};
use openraft::async_runtime::WatchReceiver;
use openraft::errors::{ClientWriteError, RaftError};
use openraft::{ChangeMembers, ReadPolicy};
use rustsql_common::{EngineHint, EngineKind, QueryParams, QueryResult, Result, RustSqlError};
use rustsql_engine::DeterministicSqlItem;
use rustsql_engine::det_vfs::{current_wall_time_ms, generate_rng_seed};
use rustsql_engine::router::{
    ClusterAdminCommand, DbAdminCommand, SqlAccess, classify_sql_access, parse_cluster_admin_sql,
    parse_db_admin_sql,
};
use rustsql_engine::security::admin::{
    canonicalize_security_mutation_sql, is_security_mutation_sql, parse_orphan_policies_command,
};
use rustsql_engine::sqlite_util::{has_multiple_statements, split_sql_statements};
use std::collections::BTreeSet;
use std::time::Instant;

enum PreviewStepOutcome {
    StayedInTx(ActiveLeaderTx, Result<QueryResult>),
    ExitedTx(ForwardExecReply),
}

fn aborted_tx_err() -> RustSqlError {
    RustSqlError::Cluster(
        "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
            .to_string(),
    )
}

fn admin_in_tx_err() -> RustSqlError {
    RustSqlError::Protocol(
        "cannot execute CREATE/DROP DATABASE or ALTER CLUSTER inside an active transaction; COMMIT or ROLLBACK first"
            .to_string(),
    )
}

fn is_kw(tok: &(String, bool), kw: &str) -> bool {
    !tok.1 && tok.0.eq_ignore_ascii_case(kw)
}

fn strip_trailing_semicolon_tokens(mut toks: Vec<(String, bool)>) -> Vec<(String, bool)> {
    while toks.last().is_some_and(|(t, quoted)| !*quoted && t == ";") {
        toks.pop();
    }
    toks
}

pub(super) fn is_plain_rollback_single(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    let toks = strip_trailing_semicolon_tokens(lex_sql_head_tokens(sql, 4));
    (toks.len() == 1 && is_kw(&toks[0], "ROLLBACK"))
        || (toks.len() == 2 && is_kw(&toks[0], "ROLLBACK") && is_kw(&toks[1], "TRANSACTION"))
}

pub(super) fn is_plain_commit_single(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    let toks = strip_trailing_semicolon_tokens(lex_sql_head_tokens(sql, 4));
    (toks.len() == 1 && (is_kw(&toks[0], "COMMIT") || is_kw(&toks[0], "END")))
        || (toks.len() == 2
            && (is_kw(&toks[0], "COMMIT") || is_kw(&toks[0], "END"))
            && is_kw(&toks[1], "TRANSACTION"))
}

impl ClusterCoordinator {
    /// Handle a local session whose preview TX was previously aborted (leadership loss or timeout).
    /// Returns `Some(res)` if handled immediately, or `None` if the session issued `BEGIN` to start fresh.
    pub(super) fn handle_aborted_local_tx(
        &self,
        session: GlobalSessionKey,
        sql: &str,
    ) -> Option<Result<QueryResult>> {
        if is_plain_rollback_single(sql) {
            self.aborted_tx_sessions.lock().remove(&session);
            return Some(Ok(QueryResult::Exec {
                rows_affected: 0,
                last_insert_rowid: 0,
                engine: EngineKind::Sqlite,
                elapsed_us: 0,
            }));
        }
        if is_plain_commit_single(sql) {
            self.aborted_tx_sessions.lock().remove(&session);
            return Some(Err(aborted_tx_err()));
        }
        if !has_multiple_statements(sql) && leading_kw(sql) == "BEGIN" {
            self.aborted_tx_sessions.lock().remove(&session);
            return None;
        }
        Some(Err(aborted_tx_err()))
    }

    pub(super) async fn propose_command(
        &self,
        cmd: ClusterCommand,
    ) -> std::result::Result<(Result<QueryResult>, u64), (Option<(u64, String)>, bool, String)> {
        // Reject oversized commands before writing them into Raft log so they can never
        // poison AppendEntries replication frames.
        let encoded_len = serde_json::to_vec(&cmd)
            .map(|v| v.len())
            .map_err(|e| (None, false, format!("failed to encode raft command: {e}")))?;
        if encoded_len > crate::rpc::MAX_CLUSTER_CMD_BYTES {
            return Err((
                None,
                false,
                format!(
                    "cluster write command exceeds maximum replicated payload size ({encoded_len} > {} bytes)",
                    crate::rpc::MAX_CLUSTER_CMD_BYTES
                ),
            ));
        }
        match self.raft.client_write(cmd).await {
            Ok(resp) => Ok((resp.data.result, resp.data.log_index)),
            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(fwd))) => {
                let target = fwd
                    .leader_id
                    .and_then(|id| {
                        fwd.leader_node
                            .as_ref()
                            .map(|n| (id, n.addr.clone()))
                            .or_else(|| {
                                let m = self.raft.metrics().borrow_watched().clone();
                                resolve_node_addr(&m, id, &self.static_peers).map(|a| (id, a))
                            })
                    })
                    .or_else(|| self.current_leader_info());
                Err((target, true, "not leader; forward to leader".to_string()))
            }
            Err(e) => Err((
                self.current_leader_info(),
                false,
                format!("raft write error: {e}"),
            )),
        }
    }

    /// Core Leader-side execution path for writes, DDL, interactive preview TXs,
    /// DB lifecycle DDL, and cluster membership admin commands.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_write_on_leader(
        &self,
        db_name: &str,
        session: GlobalSessionKey,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
        expect_in_tx: bool,
        auth_user: &str,
        effective_user: &str,
    ) -> ForwardExecReply {
        let in_leader_tx = self.leader_txs.lock().contains_key(&session);
        if in_leader_tx {
            if !expect_in_tx {
                // Caller explicitly states it is NOT in a transaction (e.g. a follower rebooted
                // and reused session_id=1 before the old preview TX expired). Cleanly abort the
                // orphaned preview TX instead of hijacking the new session's autocommit write!
                let stale = self.leader_txs.lock().remove(&session);
                if let Some(old_tx) = stale {
                    if let Ok(old_db) = self.mgr.get_db(&old_tx.db) {
                        let _ = old_db.writer.force_rollback_tx(old_tx.writer_sid).await;
                    }
                    drop(old_tx._gate_guard);
                }
            } else {
                if parse_cluster_admin_sql(sql).is_some()
                    || parse_db_admin_sql(sql).is_some()
                    || is_security_mutation_sql(sql)
                    || rustsql_engine::federated::is_federated_sql(sql)
                {
                    return ForwardExecReply {
                        result: Err(admin_in_tx_err()),
                        committed_log_index: 0,
                        in_tx: true,
                        forward_to_leader: None,
                        retryable_not_leader: false,
                    };
                }
                return self.step_leader_preview_tx(session, sql, params).await;
            }
        }

        // Prevent a statement meant for a dead/aborted explicit transaction from silently autocommitting!
        let was_aborted = self.aborted_tx_sessions.lock().contains(&session);
        if expect_in_tx || was_aborted {
            if is_plain_rollback_single(sql) {
                self.aborted_tx_sessions.lock().remove(&session);
                return ForwardExecReply {
                    result: Ok(QueryResult::Exec {
                        rows_affected: 0,
                        last_insert_rowid: 0,
                        engine: EngineKind::Sqlite,
                        elapsed_us: 0,
                    }),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
            if is_plain_commit_single(sql) {
                self.aborted_tx_sessions.lock().remove(&session);
                return ForwardExecReply {
                    result: Err(aborted_tx_err()),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
            if !expect_in_tx && !has_multiple_statements(sql) && leading_kw(sql) == "BEGIN" {
                self.aborted_tx_sessions.lock().remove(&session);
            } else {
                return ForwardExecReply {
                    result: Err(aborted_tx_err()),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        }

        if let Some(cluster_cmd) = parse_cluster_admin_sql(sql) {
            return self.exec_cluster_admin_on_leader(cluster_cmd).await;
        }

        if rustsql_engine::federated::is_federated_sql(sql) {
            return self
                .exec_federated_ddl_on_leader(sql, auth_user, effective_user)
                .await;
        }

        if let Some(db_cmd) = parse_db_admin_sql(sql) {
            let cmd = match db_cmd {
                DbAdminCommand::CreateDatabase {
                    target,
                    if_not_exists,
                } => ClusterCommand::CreateDatabase {
                    name: target,
                    if_not_exists,
                },
                DbAdminCommand::DropDatabase { target, if_exists } => {
                    ClusterCommand::DropDatabase {
                        name: target,
                        if_exists,
                    }
                }
            };
            return match self.propose_command(cmd).await {
                Ok((res, idx)) => ForwardExecReply {
                    result: res,
                    committed_log_index: idx,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                },
                Err((fwd, retryable, msg)) => ForwardExecReply {
                    result: Err(RustSqlError::Cluster(msg)),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: fwd,
                    retryable_not_leader: retryable,
                },
            };
        }

        if parse_orphan_policies_command(sql) == Some(true) {
            return match self
                .propose_command(ClusterCommand::PurgeOrphanSecurityPolicies {
                    auth_user: auth_user.to_string(),
                    effective_user: effective_user.to_string(),
                })
                .await
            {
                Ok((res, idx)) => ForwardExecReply {
                    result: res,
                    committed_log_index: idx,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                },
                Err((fwd, retryable, msg)) => ForwardExecReply {
                    result: Err(RustSqlError::Cluster(msg)),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: fwd,
                    retryable_not_leader: retryable,
                },
            };
        }

        if is_security_mutation_sql(sql) {
            let canonical_sql = match canonicalize_security_mutation_sql(sql) {
                Ok(s) => s,
                Err(e) => {
                    return ForwardExecReply {
                        result: Err(e),
                        committed_log_index: 0,
                        in_tx: false,
                        forward_to_leader: None,
                        retryable_not_leader: false,
                    };
                }
            };
            let cmd = ClusterCommand::ExecSecurityAdmin {
                default_db: db_name.to_string(),
                sql: canonical_sql,
                auth_user: auth_user.to_string(),
                effective_user: effective_user.to_string(),
            };
            return match self.propose_command(cmd).await {
                Ok((res, idx)) => ForwardExecReply {
                    result: res,
                    committed_log_index: idx,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                },
                Err((fwd, retryable, msg)) => ForwardExecReply {
                    result: Err(RustSqlError::Cluster(msg)),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: fwd,
                    retryable_not_leader: retryable,
                },
            };
        }

        if is_tx_start_sql(sql) {
            return self
                .start_leader_preview_tx(db_name, session, sql, params)
                .await;
        }

        let _ = hint;

        self.propose_autocommit_sql(db_name, sql, params).await
    }

    async fn exec_federated_ddl_on_leader(
        &self,
        sql: &str,
        auth_user: &str,
        effective_user: &str,
    ) -> ForwardExecReply {
        use rustsql_engine::federated::{FederatedAdminCommand, parse_federated_admin_sql};
        if !self.is_local_leader() {
            return ForwardExecReply {
                result: Err(RustSqlError::Cluster("not leader".to_string())),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: self.current_leader_info(),
                retryable_not_leader: true,
            };
        }
        let parsed = match parse_federated_admin_sql(sql) {
            Ok(Some(cmd)) => cmd,
            Ok(None) => {
                return ForwardExecReply {
                    result: Err(RustSqlError::Protocol(
                        "unrecognized federated DDL statement".to_string(),
                    )),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
            Err(e) => {
                return ForwardExecReply {
                    result: Err(e),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        };

        let cmd = match parsed {
            FederatedAdminCommand::CreateFederatedDatabase {
                db_name,
                if_not_exists,
                options,
            } => {
                if let Err(e) = options.validate() {
                    return ForwardExecReply {
                        result: Err(e),
                        committed_log_index: 0,
                        in_tx: false,
                        forward_to_leader: None,
                        retryable_not_leader: false,
                    };
                }
                let options_json = match serde_json::to_string(&options) {
                    Ok(s) => s,
                    Err(e) => {
                        return ForwardExecReply {
                            result: Err(RustSqlError::Internal(format!(
                                "failed to serialize federated options: {e}"
                            ))),
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        };
                    }
                };
                ClusterCommand::CreateFederatedDatabase {
                    name: db_name,
                    if_not_exists,
                    options_json,
                    auth_user: auth_user.to_string(),
                    effective_user: effective_user.to_string(),
                }
            }
            FederatedAdminCommand::AlterFederatedDatabase { db_name, kv } => {
                ClusterCommand::AlterFederatedDatabase {
                    db: db_name,
                    kv,
                    auth_user: auth_user.to_string(),
                    effective_user: effective_user.to_string(),
                }
            }
            FederatedAdminCommand::AddFederatedTable {
                db_name,
                if_not_exists,
                local_table,
                src_db,
                src_table,
                options,
            } => {
                let fed = match self.mgr.get_federated_db(&db_name) {
                    Ok(f) => f,
                    Err(e) => {
                        return ForwardExecReply {
                            result: Err(e),
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        };
                    }
                };
                if if_not_exists
                    && self
                        .raft
                        .ensure_linearizable(ReadPolicy::ReadIndex)
                        .await
                        .is_ok()
                    && fed.catalog_snapshot().get(&local_table).is_some()
                {
                    return ForwardExecReply {
                        result: Ok(QueryResult::Exec {
                            rows_affected: 0,
                            last_insert_rowid: 0,
                            engine: EngineKind::Sqlite,
                            elapsed_us: 0,
                        }),
                        committed_log_index: self
                            .raft
                            .metrics()
                            .borrow_watched()
                            .last_applied
                            .map(|id| id.index)
                            .unwrap_or(0),
                        in_tx: false,
                        forward_to_leader: None,
                        retryable_not_leader: false,
                    };
                }
                // Fetch upstream Doris schema & partitions ONCE on Leader so Raft replay is
                // 100% deterministic across Data Followers and Voter witness nodes!
                let entry = match fed
                    .prepare_add_table_entry(local_table, src_db, src_table, options)
                    .await
                {
                    Ok(e) => e,
                    Err(e) => {
                        return ForwardExecReply {
                            result: Err(e),
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        };
                    }
                };
                let entry_json = match serde_json::to_string(&entry) {
                    Ok(s) => s,
                    Err(e) => {
                        return ForwardExecReply {
                            result: Err(RustSqlError::Internal(format!(
                                "failed to serialize federated table entry: {e}"
                            ))),
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        };
                    }
                };
                ClusterCommand::UpsertFederatedTable {
                    db: db_name,
                    if_not_exists,
                    entry_json,
                    auth_user: auth_user.to_string(),
                    effective_user: effective_user.to_string(),
                }
            }
            FederatedAdminCommand::AlterFederatedTable {
                db_name,
                local_table,
                kv,
            } => ClusterCommand::AlterFederatedTable {
                db: db_name,
                local_table,
                kv,
                auth_user: auth_user.to_string(),
                effective_user: effective_user.to_string(),
            },
            FederatedAdminCommand::DropFederatedTable {
                db_name,
                if_exists,
                local_table,
            } => ClusterCommand::DropFederatedTable {
                db: db_name,
                local_table,
                if_exists,
                auth_user: auth_user.to_string(),
                effective_user: effective_user.to_string(),
            },
            other => {
                return ForwardExecReply {
                    result: Err(RustSqlError::Protocol(format!(
                        "federated command {other:?} is node-local and not replicated via Raft"
                    ))),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        };

        match self.propose_command(cmd).await {
            Ok((res, idx)) => ForwardExecReply {
                result: res,
                committed_log_index: idx,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            },
            Err((fwd, retryable, msg)) => ForwardExecReply {
                result: Err(RustSqlError::Cluster(msg)),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: fwd,
                retryable_not_leader: retryable,
            },
        }
    }

    async fn propose_autocommit_sql(
        &self,
        db_name: &str,
        sql: &str,
        params: QueryParams,
    ) -> ForwardExecReply {
        // Reject non-VIEW writes against read-only DORIS_CACHE federated databases BEFORE
        // appending anything to the Raft log.
        if let Ok(db) = self.mgr.get_db(db_name)
            && db.federated.is_some()
            && !rustsql_engine::is_federated_view_ddl(sql)
        {
            return ForwardExecReply {
                result: Err(RustSqlError::Permission(format!(
                    "database '{db_name}' is a read-only DORIS_CACHE federated database; writes and local table DDL are prohibited"
                ))),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            };
        }
        let gate = self.db_gate(db_name);
        let _shared = gate.read().await;
        let cmd = ClusterCommand::exec_sql(
            db_name.to_string(),
            sql.to_string(),
            params,
            current_wall_time_ms(),
            generate_rng_seed(),
        );
        match self.propose_command(cmd).await {
            Ok((res, idx)) => ForwardExecReply {
                result: res,
                committed_log_index: idx,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            },
            Err((fwd, retryable, msg)) => ForwardExecReply {
                result: Err(RustSqlError::Cluster(msg)),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: fwd,
                retryable_not_leader: retryable,
            },
        }
    }

    async fn start_leader_preview_tx(
        &self,
        db_name: &str,
        session: GlobalSessionKey,
        sql: &str,
        params: QueryParams,
    ) -> ForwardExecReply {
        if !self.is_local_leader() {
            return ForwardExecReply {
                result: Err(RustSqlError::Cluster("not leader".to_string())),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: self.current_leader_info(),
                retryable_not_leader: true,
            };
        }
        let db = match self.mgr.get_db(db_name) {
            Ok(d) => d,
            Err(e) => {
                return ForwardExecReply {
                    result: Err(e),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        };
        if db.federated.is_some() {
            return ForwardExecReply {
                result: Err(RustSqlError::Permission(format!(
                    "database '{db_name}' is a read-only DORIS_CACHE federated database; explicit transactions are prohibited"
                ))),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            };
        }

        let gate = self.db_gate(db_name);
        let gate_guard = gate.write_owned().await;

        if let Err(e) = self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await {
            return ForwardExecReply {
                result: Err(RustSqlError::Cluster(format!(
                    "leader read-index barrier before BEGIN failed: {e}"
                ))),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: self.current_leader_info(),
                retryable_not_leader: true,
            };
        }

        let writer_sid = self.alloc_writer_sid();
        let item = DeterministicSqlItem {
            sql: sql.to_string(),
            params,
            wall_time_ms: current_wall_time_ms(),
            rng_seed: generate_rng_seed(),
        };
        let res = db.writer.exec_deterministic(writer_sid, item.clone()).await;
        let in_tx = db.writer.is_session_in_tx(writer_sid);

        if in_tx {
            if !self.is_local_leader() {
                let _ = db.writer.force_rollback_tx(writer_sid).await;
                drop(gate_guard);
                return ForwardExecReply {
                    result: Err(RustSqlError::Cluster(
                        "lost leadership while starting explicit transaction".to_string(),
                    )),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: self.current_leader_info(),
                    retryable_not_leader: true,
                };
            }
            let started_by_begin = leading_kw(sql) != "SAVEPOINT";
            let mut savepoint_names = Vec::new();
            let mut steps = Vec::new();
            if !started_by_begin {
                if let Some(sp) = parse_savepoint_name(sql) {
                    savepoint_names.push(sp);
                }
                steps.push(item);
            }
            self.leader_txs.lock().insert(
                session,
                ActiveLeaderTx {
                    db: db_name.to_string(),
                    writer_sid,
                    started_at: Instant::now(),
                    steps,
                    has_mutations: false,
                    started_by_begin,
                    savepoint_names,
                    _gate_guard: gate_guard,
                },
            );
        }

        ForwardExecReply {
            result: res,
            committed_log_index: 0,
            in_tx,
            forward_to_leader: None,
            retryable_not_leader: false,
        }
    }

    /// Re-park an active preview transaction if this node is still the Leader; otherwise roll it
    /// back immediately before dropping `_gate_guard` so a stepped-down node never retains a TX.
    async fn reinsert_or_abort_preview_tx(
        &self,
        session: GlobalSessionKey,
        db: &rustsql_engine::Database,
        tx: ActiveLeaderTx,
    ) -> bool {
        if !self.is_local_leader() {
            if session.origin_node_id == self.cfg.node_id {
                self.aborted_tx_sessions.lock().insert(session);
            }
            let _ = db.writer.force_rollback_tx(tx.writer_sid).await;
            drop(tx);
            return false;
        }
        self.leader_txs.lock().insert(session, tx);
        true
    }

    async fn step_leader_preview_tx(
        &self,
        session: GlobalSessionKey,
        sql: &str,
        params: QueryParams,
    ) -> ForwardExecReply {
        let tx = match self.leader_txs.lock().remove(&session) {
            Some(t) => t,
            None => {
                return ForwardExecReply {
                    result: Err(aborted_tx_err()),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        };

        let db_name = tx.db.clone();
        let db = match self.mgr.get_db(&db_name) {
            Ok(d) => d,
            Err(e) => {
                return ForwardExecReply {
                    result: Err(e),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
        };

        // Multi-statement scripts inside an active preview TX must be stepped statement-by-statement
        // so embedded COMMIT/RELEASE/ROLLBACK always flow through Raft and SAVEPOINT+DML marks mutations.
        if params.is_empty() && has_multiple_statements(sql) {
            let start = Instant::now();
            let mut tx_opt = Some(tx);
            let mut last_committed_index = 0u64;
            let mut total_rows_affected = 0u64;
            let mut last_insert_rowid = 0i64;

            for part in split_sql_statements(sql) {
                if let Some(cur_tx) = tx_opt.take() {
                    if parse_cluster_admin_sql(part).is_some()
                        || parse_db_admin_sql(part).is_some()
                        || is_security_mutation_sql(part)
                        || rustsql_engine::federated::is_federated_sql(part)
                    {
                        let still = self.reinsert_or_abort_preview_tx(session, &db, cur_tx).await;
                        return ForwardExecReply {
                            result: Err(if still { admin_in_tx_err() } else { aborted_tx_err() }),
                            committed_log_index: last_committed_index,
                            in_tx: still,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        };
                    }
                    match self
                        .step_single_preview_stmt(&db, cur_tx, part, QueryParams::None)
                        .await
                    {
                        PreviewStepOutcome::StayedInTx(next_tx, Ok(qr)) => {
                            if let QueryResult::Exec {
                                rows_affected,
                                last_insert_rowid: lid,
                                ..
                            } = qr
                            {
                                total_rows_affected =
                                    total_rows_affected.saturating_add(rows_affected);
                                last_insert_rowid = lid;
                            }
                            tx_opt = Some(next_tx);
                        }
                        PreviewStepOutcome::StayedInTx(next_tx, Err(e)) => {
                            let still = self
                                .reinsert_or_abort_preview_tx(session, &db, next_tx)
                                .await;
                            return ForwardExecReply {
                                result: Err(e),
                                committed_log_index: last_committed_index,
                                in_tx: still,
                                forward_to_leader: None,
                                retryable_not_leader: false,
                            };
                        }
                        PreviewStepOutcome::ExitedTx(reply) => {
                            last_committed_index =
                                last_committed_index.max(reply.committed_log_index);
                            match reply.result {
                                Ok(qr) => {
                                    if let QueryResult::Exec {
                                        rows_affected,
                                        last_insert_rowid: lid,
                                        ..
                                    } = qr
                                    {
                                        total_rows_affected =
                                            total_rows_affected.saturating_add(rows_affected);
                                        last_insert_rowid = lid;
                                    }
                                }
                                Err(e) => {
                                    return ForwardExecReply {
                                        result: Err(e),
                                        committed_log_index: last_committed_index,
                                        in_tx: false,
                                        forward_to_leader: reply.forward_to_leader,
                                        retryable_not_leader: reply.retryable_not_leader,
                                    };
                                }
                            }
                        }
                    }
                } else {
                    // Transaction ended mid-script (e.g., `INSERT ...; COMMIT; INSERT ...;`).
                    let reply = if is_tx_start_sql(part) {
                        self.start_leader_preview_tx(&db_name, session, part, QueryParams::None)
                            .await
                    } else if classify_sql_access(part) == SqlAccess::ReadOnly {
                        let res = self
                            .mgr
                            .execute(&db_name, 0, part, QueryParams::None, EngineHint::Sqlite)
                            .await;
                        ForwardExecReply {
                            result: res,
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: None,
                            retryable_not_leader: false,
                        }
                    } else {
                        self.propose_autocommit_sql(&db_name, part, QueryParams::None)
                            .await
                    };
                    last_committed_index = last_committed_index.max(reply.committed_log_index);
                    if reply.in_tx {
                        tx_opt = self.leader_txs.lock().remove(&session);
                    }
                    match reply.result {
                        Ok(qr) => {
                            if let QueryResult::Exec {
                                rows_affected,
                                last_insert_rowid: lid,
                                ..
                            } = qr
                            {
                                total_rows_affected =
                                    total_rows_affected.saturating_add(rows_affected);
                                last_insert_rowid = lid;
                            }
                        }
                        Err(e) => {
                            let still = if let Some(cur_tx) = tx_opt.take() {
                                self.reinsert_or_abort_preview_tx(session, &db, cur_tx).await
                            } else {
                                false
                            };
                            return ForwardExecReply {
                                result: Err(e),
                                committed_log_index: last_committed_index,
                                in_tx: still,
                                forward_to_leader: reply.forward_to_leader,
                                retryable_not_leader: reply.retryable_not_leader,
                            };
                        }
                    }
                }
            }

            let in_tx = if let Some(cur_tx) = tx_opt {
                if !self.reinsert_or_abort_preview_tx(session, &db, cur_tx).await {
                    return ForwardExecReply {
                        result: Err(aborted_tx_err()),
                        committed_log_index: last_committed_index,
                        in_tx: false,
                        forward_to_leader: None,
                        retryable_not_leader: false,
                    };
                }
                true
            } else {
                false
            };
            return ForwardExecReply {
                result: Ok(QueryResult::Exec {
                    rows_affected: total_rows_affected,
                    last_insert_rowid,
                    engine: EngineKind::Sqlite,
                    elapsed_us: start.elapsed().as_micros() as u64,
                }),
                committed_log_index: last_committed_index,
                in_tx,
                forward_to_leader: None,
                retryable_not_leader: false,
            };
        }

        match self.step_single_preview_stmt(&db, tx, sql, params).await {
            PreviewStepOutcome::StayedInTx(cur_tx, res) => {
                let still = self.reinsert_or_abort_preview_tx(session, &db, cur_tx).await;
                ForwardExecReply {
                    result: if still { res } else { Err(aborted_tx_err()) },
                    committed_log_index: 0,
                    in_tx: still,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                }
            }
            PreviewStepOutcome::ExitedTx(reply) => reply,
        }
    }

    async fn step_single_preview_stmt(
        &self,
        db: &rustsql_engine::Database,
        mut tx: ActiveLeaderTx,
        sql: &str,
        params: QueryParams,
    ) -> PreviewStepOutcome {
        let writer_sid = tx.writer_sid;
        let kw = leading_kw(sql);
        let is_plain_rollback = is_plain_rollback_single(sql);
        let is_commit_end = is_plain_commit_single(sql)
            || (!tx.started_by_begin
                && !has_multiple_statements(sql)
                && is_top_level_release(sql, &tx.savepoint_names));

        if is_plain_rollback {
            let item = DeterministicSqlItem {
                sql: sql.to_string(),
                params,
                wall_time_ms: current_wall_time_ms(),
                rng_seed: generate_rng_seed(),
            };
            let res = db.writer.exec_deterministic(writer_sid, item).await;
            if db.writer.is_session_in_tx(writer_sid) {
                return PreviewStepOutcome::StayedInTx(tx, res);
            }
            return PreviewStepOutcome::ExitedTx(ForwardExecReply {
                result: res,
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            });
        }

        if is_commit_end {
            if !tx.has_mutations {
                let item = DeterministicSqlItem {
                    sql: sql.to_string(),
                    params,
                    wall_time_ms: current_wall_time_ms(),
                    rng_seed: generate_rng_seed(),
                };
                let res = db.writer.exec_deterministic(writer_sid, item).await;
                if db.writer.is_session_in_tx(writer_sid) {
                    return PreviewStepOutcome::StayedInTx(tx, res);
                }
                return PreviewStepOutcome::ExitedTx(ForwardExecReply {
                    result: res,
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                });
            }
            let _ = db.writer.force_rollback_tx(writer_sid).await;
            let cmd = ClusterCommand::ExecTx {
                db: tx.db.clone(),
                steps: tx.steps,
            };
            let outcome = self.propose_command(cmd).await;
            drop(tx._gate_guard);
            return PreviewStepOutcome::ExitedTx(match outcome {
                Ok((res, idx)) => ForwardExecReply {
                    result: res,
                    committed_log_index: idx,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                },
                Err((fwd, retryable, msg)) => ForwardExecReply {
                    result: Err(RustSqlError::Cluster(msg)),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: fwd,
                    retryable_not_leader: retryable,
                },
            });
        }

        let item = DeterministicSqlItem {
            sql: sql.to_string(),
            params,
            wall_time_ms: current_wall_time_ms(),
            rng_seed: generate_rng_seed(),
        };
        let (res, mutated) = db
            .writer
            .exec_deterministic_tracked(writer_sid, item.clone())
            .await;
        let still_in_tx = db.writer.is_session_in_tx(writer_sid);

        if (res.is_ok() || mutated) && classify_sql_access(sql) != SqlAccess::ReadOnly {
            if res.is_ok() {
                update_tx_savepoints(sql, &mut tx.savepoint_names);
            }
            if mutated || !matches!(kw.as_str(), "SAVEPOINT" | "RELEASE" | "ROLLBACK") {
                tx.has_mutations = true;
            }
            tx.steps.push(item);
        }

        if still_in_tx {
            PreviewStepOutcome::StayedInTx(tx, res)
        } else {
            PreviewStepOutcome::ExitedTx(ForwardExecReply {
                result: res,
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            })
        }
    }

    async fn exec_cluster_admin_on_leader(&self, cmd: ClusterAdminCommand) -> ForwardExecReply {
        let start = Instant::now();
        let mut committed_log_index = 0u64;
        let res: Result<QueryResult> = match cmd {
            ClusterAdminCommand::AddNode { id, addr, role } => {
                if id == 0 || addr.trim().is_empty() {
                    Err(RustSqlError::Cluster(
                        "ALTER CLUSTER ADD NODE requires node_id >= 1 and non-empty addr"
                            .to_string(),
                    ))
                } else {
                    let meta = ClusterNodeMeta::new(addr, role);
                    match self.raft.add_learner(id, meta, true).await {
                        Ok(_) => {
                            let mut add = BTreeSet::new();
                            add.insert(id);
                            match self
                                .raft
                                .change_membership(ChangeMembers::AddVoterIds(add), false)
                                .await
                            {
                                Ok(resp) => {
                                    committed_log_index = resp.log_id.index;
                                    Ok(QueryResult::Exec {
                                        rows_affected: 1,
                                        last_insert_rowid: id as i64,
                                        engine: EngineKind::Sqlite,
                                        elapsed_us: start.elapsed().as_micros() as u64,
                                    })
                                }
                                Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {
                                    return ForwardExecReply {
                                        result: Err(RustSqlError::Cluster(
                                            "not leader".to_string(),
                                        )),
                                        committed_log_index: 0,
                                        in_tx: false,
                                        forward_to_leader: self.current_leader_info(),
                                        retryable_not_leader: true,
                                    };
                                }
                                Err(e) => Err(RustSqlError::Cluster(format!(
                                    "promote learner {id} to voter failed: {e}"
                                ))),
                            }
                        }
                        Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {
                            return ForwardExecReply {
                                result: Err(RustSqlError::Cluster("not leader".to_string())),
                                committed_log_index: 0,
                                in_tx: false,
                                forward_to_leader: self.current_leader_info(),
                                retryable_not_leader: true,
                            };
                        }
                        Err(e) => {
                            Err(RustSqlError::Cluster(format!("add_learner {id} failed: {e}")))
                        }
                    }
                }
            }
            ClusterAdminCommand::RemoveNode { id } => {
                if !self.is_local_leader() {
                    return ForwardExecReply {
                        result: Err(RustSqlError::Cluster("not leader".to_string())),
                        committed_log_index: 0,
                        in_tx: false,
                        forward_to_leader: self.current_leader_info(),
                        retryable_not_leader: true,
                    };
                }
                let metrics = self.raft.metrics().borrow_watched().clone();
                let membership = metrics.membership_config.membership();
                let is_voter = membership.voter_ids().any(|v| v == id);
                let is_member = is_voter || membership.get_node(&id).is_some();
                if !is_member {
                    Err(RustSqlError::Cluster(format!(
                        "cannot remove node {id}: node is not a member of the cluster"
                    )))
                } else if is_voter && membership.voter_ids().count() <= 1 {
                    Err(RustSqlError::Cluster(
                        "cannot remove the last remaining voter from the cluster".to_string(),
                    ))
                } else {
                    let mut rem = BTreeSet::new();
                    rem.insert(id);
                    let change = if is_voter {
                        ChangeMembers::RemoveVoters(rem)
                    } else {
                        ChangeMembers::RemoveNodes(rem)
                    };
                    match self.raft.change_membership(change, false).await {
                        Ok(resp) => {
                            committed_log_index = resp.log_id.index;
                            Ok(QueryResult::Exec {
                                rows_affected: 1,
                                last_insert_rowid: id as i64,
                                engine: EngineKind::Sqlite,
                                elapsed_us: start.elapsed().as_micros() as u64,
                            })
                        }
                        Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {
                            return ForwardExecReply {
                                result: Err(RustSqlError::Cluster("not leader".to_string())),
                                committed_log_index: 0,
                                in_tx: false,
                                forward_to_leader: self.current_leader_info(),
                                retryable_not_leader: true,
                            };
                        }
                        Err(e) => {
                            Err(RustSqlError::Cluster(format!("remove node {id} failed: {e}")))
                        }
                    }
                }
            }
            ClusterAdminCommand::TransferLeader { target_id } => {
                if !self.is_local_leader() {
                    return ForwardExecReply {
                        result: Err(RustSqlError::Cluster("not leader".to_string())),
                        committed_log_index: 0,
                        in_tx: false,
                        forward_to_leader: self.current_leader_info(),
                        retryable_not_leader: true,
                    };
                }
                let metrics = self.raft.metrics().borrow_watched().clone();
                let is_voter = metrics
                    .membership_config
                    .membership()
                    .voter_ids()
                    .any(|v| v == target_id);
                if !is_voter {
                    Err(RustSqlError::Cluster(format!(
                        "cannot transfer leadership to node {target_id}: not an active voter"
                    )))
                } else if target_id == self.cfg.node_id {
                    Ok(QueryResult::Exec {
                        rows_affected: 0,
                        last_insert_rowid: target_id as i64,
                        engine: EngineKind::Sqlite,
                        elapsed_us: start.elapsed().as_micros() as u64,
                    })
                } else {
                    match self.raft.trigger().transfer_leader(target_id).await {
                        Ok(()) => Ok(QueryResult::Exec {
                            rows_affected: 1,
                            last_insert_rowid: target_id as i64,
                            engine: EngineKind::Sqlite,
                            elapsed_us: start.elapsed().as_micros() as u64,
                        }),
                        Err(e) => Err(RustSqlError::Cluster(format!(
                            "transfer_leader to {target_id} failed: {e}"
                        ))),
                    }
                }
            }
        };
        ForwardExecReply {
            result: res,
            committed_log_index,
            in_tx: false,
            forward_to_leader: None,
            retryable_not_leader: false,
        }
    }
}

/// Lex up to `max_tokens` SQL head tokens while skipping whitespace, `--` line
/// comments, and `/* ... */` block comments. Returns `(token_text, is_quoted)` so
/// SQL keywords never match quoted literals/identifiers, while savepoint names
/// (including SQLite single-quoted names) still unquote cleanly.
fn lex_sql_head_tokens(sql: &str, max_tokens: usize) -> Vec<(String, bool)> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();
    while i < len && out.len() < max_tokens {
        // Skip whitespace and trailing semicolons
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
            i += 1;
        }
        if i >= len {
            break;
        }
        // Skip `--` line comments
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip `/* ... */` block comments
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // Quoted identifier / SQLite single-quoted savepoint name: "name", `name`, 'name', [name]
        let b = bytes[i];
        if b == b'"' || b == b'`' || b == b'\'' || b == b'[' {
            let close = if b == b'[' { b']' } else { b };
            i += 1;
            let start = i;
            let mut val = String::new();
            while i < len {
                if bytes[i] == close {
                    if close != b']' && i + 1 < len && bytes[i + 1] == close {
                        val.push(close as char);
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            if val.is_empty() {
                val.push_str(&sql[start..i]);
            } else {
                // Re-scan cleanly when escaped quotes existed
                val.clear();
                let mut k = start;
                while k < i {
                    if bytes[k] == close && close != b']' && k + 1 < i && bytes[k + 1] == close {
                        val.push(close as char);
                        k += 2;
                    } else {
                        let ch = sql[k..].chars().next().unwrap();
                        val.push(ch);
                        k += ch.len_utf8();
                    }
                }
            }
            if i < len && bytes[i] == close {
                i += 1;
            }
            out.push((val, true));
            continue;
        }
        // Bare word / identifier
        if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] >= 0x80)
            {
                i += 1;
            }
            out.push((sql[start..i].to_string(), false));
            continue;
        }
        // Any other single punctuation character
        out.push(((b as char).to_string(), false));
        i += 1;
    }
    out
}

fn leading_kw(sql: &str) -> String {
    match lex_sql_head_tokens(sql, 1).into_iter().next() {
        Some((tok, false)) => tok.to_ascii_uppercase(),
        _ => String::new(),
    }
}

fn is_tx_start_sql(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    matches!(leading_kw(sql).as_str(), "BEGIN" | "SAVEPOINT")
}

fn parse_savepoint_name(sql: &str) -> Option<String> {
    let toks = lex_sql_head_tokens(sql, 2);
    if toks.len() >= 2 && is_kw(&toks[0], "SAVEPOINT") {
        return Some(toks[1].0.to_ascii_lowercase());
    }
    None
}

fn is_rollback_to_savepoint(sql: &str) -> bool {
    let toks = lex_sql_head_tokens(sql, 5);
    (toks.len() >= 3 && is_kw(&toks[0], "ROLLBACK") && is_kw(&toks[1], "TO"))
        || (toks.len() >= 4
            && is_kw(&toks[0], "ROLLBACK")
            && is_kw(&toks[1], "TRANSACTION")
            && is_kw(&toks[2], "TO"))
}

fn is_top_level_release(sql: &str, savepoints: &[String]) -> bool {
    let toks = strip_trailing_semicolon_tokens(lex_sql_head_tokens(sql, 5));
    if !toks.first().is_some_and(|t| is_kw(t, "RELEASE")) {
        return false;
    }
    let name = if toks.len() == 3 && is_kw(&toks[1], "SAVEPOINT") {
        &toks[2].0
    } else if toks.len() == 2 {
        &toks[1].0
    } else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    savepoints.iter().rposition(|n| n == &lower) == Some(0)
}

fn update_tx_savepoints(sql: &str, savepoints: &mut Vec<String>) {
    for part in split_sql_statements(sql) {
        let toks = lex_sql_head_tokens(part, 5);
        if toks.is_empty() {
            continue;
        }
        if is_kw(&toks[0], "SAVEPOINT") && toks.len() >= 2 {
            savepoints.push(toks[1].0.to_ascii_lowercase());
        } else if is_kw(&toks[0], "RELEASE") && toks.len() >= 2 {
            let name = if toks.len() >= 3 && is_kw(&toks[1], "SAVEPOINT") {
                &toks[2].0
            } else {
                &toks[1].0
            };
            let lower = name.to_ascii_lowercase();
            if let Some(pos) = savepoints.iter().rposition(|n| n == &lower) {
                savepoints.truncate(pos);
            }
        } else if is_rollback_to_savepoint(part) {
            let mut idx = 1;
            if toks.get(idx).is_some_and(|t| is_kw(t, "TRANSACTION")) {
                idx += 1;
            }
            if toks.get(idx).is_some_and(|t| is_kw(t, "TO")) {
                idx += 1;
            }
            if toks.get(idx).is_some_and(|t| is_kw(t, "SAVEPOINT")) {
                idx += 1;
            }
            if let Some((name, _)) = toks.get(idx) {
                let lower = name.to_ascii_lowercase();
                if let Some(pos) = savepoints.iter().rposition(|n| n == &lower) {
                    savepoints.truncate(pos + 1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_control_lexer_handles_inline_comments_and_quotes() {
        assert!(is_rollback_to_savepoint("ROLLBACK /* keep */ TO sp1"));
        assert!(is_rollback_to_savepoint(
            "ROLLBACK -- c\n TRANSACTION /* x */ TO SAVEPOINT \"sp1\""
        ));
        assert!(!is_rollback_to_savepoint("ROLLBACK /* just rollback */"));
        assert_eq!(
            parse_savepoint_name("SAVEPOINT /* c */ \"SP_1\""),
            Some("sp_1".to_string())
        );
        let mut sps = vec!["sp1".to_string(), "sp2".to_string()];
        assert!(!is_top_level_release("RELEASE /* c */ sp2", &sps));
        update_tx_savepoints("ROLLBACK /* keep */ TO sp1", &mut sps);
        assert_eq!(sps, vec!["sp1".to_string()]);
        assert!(is_top_level_release("RELEASE /* done */ SAVEPOINT sp1", &sps));

        // Duplicate nested savepoint name: releasing `sp1` must release only the inner one,
        // NOT treat it as a top-level commit!
        let dup_sps = vec!["sp1".to_string(), "sp1".to_string()];
        assert!(
            !is_top_level_release("RELEASE sp1", &dup_sps),
            "releasing inner duplicate savepoint must not commit outer savepoint tx"
        );

        // Single-quoted SQLite savepoint names must be parsed distinctly (never collapsed to "'").
        assert_eq!(
            parse_savepoint_name("SAVEPOINT 'sp1'"),
            Some("sp1".to_string())
        );
        let mut sq_sps = Vec::new();
        update_tx_savepoints("SAVEPOINT 'sp1'", &mut sq_sps);
        update_tx_savepoints("SAVEPOINT 'sp2'", &mut sq_sps);
        assert_eq!(sq_sps, vec!["sp1".to_string(), "sp2".to_string()]);
        assert!(
            is_top_level_release("RELEASE 'sp1'", &sq_sps),
            "top-level RELEASE 'sp1' must commit via Raft rather than bypassing locally"
        );
        assert!(!is_top_level_release("RELEASE 'sp2'", &sq_sps));

        // Trailing garbage tokens must NOT be treated as valid COMMIT / ROLLBACK / RELEASE.
        assert!(!is_plain_commit_single("COMMIT GARBAGE"));
        assert!(!is_plain_rollback_single("ROLLBACK GARBAGE"));
        assert!(!is_top_level_release("RELEASE 'sp1' GARBAGE", &sq_sps));
        assert!(is_plain_commit_single("COMMIT TRANSACTION;"));
        assert!(is_plain_rollback_single("ROLLBACK TRANSACTION ; "));

        // Quoted keywords must NOT be treated as SQL transaction control statements.
        assert!(!is_plain_commit_single("'COMMIT'"));
        assert!(!is_plain_commit_single("\"COMMIT\""));
        assert!(!is_plain_commit_single("COMMIT 'TRANSACTION'"));
        assert!(!is_plain_rollback_single("'ROLLBACK'"));
        assert!(!is_plain_rollback_single("ROLLBACK 'TRANSACTION'"));
        assert!(!is_top_level_release("'RELEASE' sp1", &sq_sps));
        assert!(!is_top_level_release("RELEASE 'SAVEPOINT' sp1", &sq_sps));
        assert!(!is_tx_start_sql("'BEGIN'"));
        assert!(!is_rollback_to_savepoint("ROLLBACK 'TO' sp1"));
    }
}
