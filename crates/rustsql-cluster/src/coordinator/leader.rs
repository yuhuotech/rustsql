use super::{ActiveLeaderTx, ClusterCoordinator};
use crate::rpc::{ForwardExecReply, resolve_node_addr};
use crate::types::{ClusterCommand, ClusterNodeMeta};
use openraft::async_runtime::WatchReceiver;
use openraft::errors::{ClientWriteError, RaftError};
use openraft::{ChangeMembers, ReadPolicy};
use rustsql_common::{EngineHint, EngineKind, QueryParams, QueryResult, Result, RustSqlError};
use rustsql_engine::DeterministicSqlItem;
use rustsql_engine::det_vfs::{current_wall_time_ms, generate_rng_seed};
use rustsql_engine::router::{
    AdminCommand, ClusterAdminCommand, DbAdminCommand, RouteDecision, SqlAccess,
    classify_sql_access, parse_cluster_admin_sql, parse_db_admin_sql, route_sql,
};
use rustsql_engine::sqlite_util::{has_multiple_statements, split_sql_statements};
use std::collections::BTreeSet;
use std::time::Instant;

impl ClusterCoordinator {
    pub(super) async fn propose_command(
        &self,
        cmd: ClusterCommand,
    ) -> std::result::Result<(Result<QueryResult>, u64), (Option<(u64, String)>, bool, String)> {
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
    pub(super) async fn execute_write_on_leader(
        &self,
        db_name: &str,
        global_sid: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> ForwardExecReply {
        if let Some(cluster_cmd) = parse_cluster_admin_sql(sql) {
            return self.exec_cluster_admin_on_leader(cluster_cmd).await;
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

        if self.leader_txs.lock().contains_key(&global_sid) {
            return self.step_leader_preview_tx(global_sid, sql, params).await;
        }

        if is_tx_start_sql(sql) {
            return self
                .start_leader_preview_tx(db_name, global_sid, sql, params)
                .await;
        }

        if let Ok(db) = self.mgr.get_db(db_name)
            && matches!(
                route_sql(sql, &params, hint, false, &db.columnar, 0),
                RouteDecision::Admin(AdminCommand::OptimizeTable(_))
            )
        {
            let res = self.mgr.execute(db_name, global_sid, sql, params, hint).await;
            return ForwardExecReply {
                result: res,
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
        global_sid: u64,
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

        let item = DeterministicSqlItem {
            sql: sql.to_string(),
            params,
            wall_time_ms: current_wall_time_ms(),
            rng_seed: generate_rng_seed(),
        };
        let res = db.writer.exec_deterministic(global_sid, item.clone()).await;
        let in_tx = db.writer.is_session_in_tx(global_sid);

        if in_tx {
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
                global_sid,
                ActiveLeaderTx {
                    db: db_name.to_string(),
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

    async fn step_leader_preview_tx(
        &self,
        global_sid: u64,
        sql: &str,
        params: QueryParams,
    ) -> ForwardExecReply {
        let mut tx = match self.leader_txs.lock().remove(&global_sid) {
            Some(t) => t,
            None => {
                return ForwardExecReply {
                    result: Err(RustSqlError::Cluster(
                        "explicit transaction lost due to leadership change; retry".to_string(),
                    )),
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: self.current_leader_info(),
                    retryable_not_leader: false,
                };
            }
        };

        let db = match self.mgr.get_db(&tx.db) {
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

        let kw = leading_kw(sql);
        let is_plain_rollback =
            !has_multiple_statements(sql) && kw == "ROLLBACK" && !is_rollback_to_savepoint(sql);
        let is_commit_end = !has_multiple_statements(sql)
            && (kw == "COMMIT"
                || kw == "END"
                || (!tx.started_by_begin && is_top_level_release(sql, &tx.savepoint_names)));

        if is_plain_rollback {
            let item = DeterministicSqlItem {
                sql: sql.to_string(),
                params,
                wall_time_ms: current_wall_time_ms(),
                rng_seed: generate_rng_seed(),
            };
            let res = db.writer.exec_deterministic(global_sid, item).await;
            return ForwardExecReply {
                result: res,
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: false,
            };
        }

        if is_commit_end {
            if !tx.has_mutations {
                let item = DeterministicSqlItem {
                    sql: sql.to_string(),
                    params,
                    wall_time_ms: current_wall_time_ms(),
                    rng_seed: generate_rng_seed(),
                };
                let res = db.writer.exec_deterministic(global_sid, item).await;
                return ForwardExecReply {
                    result: res,
                    committed_log_index: 0,
                    in_tx: false,
                    forward_to_leader: None,
                    retryable_not_leader: false,
                };
            }
            let _ = db.writer.force_rollback_tx(global_sid).await;
            let cmd = ClusterCommand::ExecTx {
                db: tx.db.clone(),
                steps: tx.steps,
            };
            let outcome = self.propose_command(cmd).await;
            drop(tx._gate_guard);
            return match outcome {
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

        let item = DeterministicSqlItem {
            sql: sql.to_string(),
            params,
            wall_time_ms: current_wall_time_ms(),
            rng_seed: generate_rng_seed(),
        };
        let res = db.writer.exec_deterministic(global_sid, item.clone()).await;
        let still_in_tx = db.writer.is_session_in_tx(global_sid);

        if res.is_ok() && classify_sql_access(sql) != SqlAccess::ReadOnly {
            update_tx_savepoints(sql, &mut tx.savepoint_names);
            if !matches!(kw.as_str(), "SAVEPOINT" | "RELEASE" | "ROLLBACK") {
                tx.has_mutations = true;
            }
            tx.steps.push(item);
        }

        if still_in_tx {
            self.leader_txs.lock().insert(global_sid, tx);
        }

        ForwardExecReply {
            result: res,
            committed_log_index: 0,
            in_tx: still_in_tx,
            forward_to_leader: None,
            retryable_not_leader: false,
        }
    }

    async fn exec_cluster_admin_on_leader(&self, cmd: ClusterAdminCommand) -> ForwardExecReply {
        let start = Instant::now();
        let res: Result<QueryResult> = match cmd {
            ClusterAdminCommand::AddNode { id, addr, role } => {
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
                            Ok(_) => Ok(QueryResult::Exec {
                                rows_affected: 1,
                                last_insert_rowid: id as i64,
                                engine: EngineKind::Sqlite,
                                elapsed_us: start.elapsed().as_micros() as u64,
                            }),
                            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {
                                return ForwardExecReply {
                                    result: Err(RustSqlError::Cluster("not leader".to_string())),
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
                    Err(e) => Err(RustSqlError::Cluster(format!("add_learner {id} failed: {e}"))),
                }
            }
            ClusterAdminCommand::RemoveNode { id } => {
                let mut rem = BTreeSet::new();
                rem.insert(id);
                match self
                    .raft
                    .change_membership(ChangeMembers::RemoveVoters(rem), false)
                    .await
                {
                    Ok(_) => Ok(QueryResult::Exec {
                        rows_affected: 1,
                        last_insert_rowid: id as i64,
                        engine: EngineKind::Sqlite,
                        elapsed_us: start.elapsed().as_micros() as u64,
                    }),
                    Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {
                        return ForwardExecReply {
                            result: Err(RustSqlError::Cluster("not leader".to_string())),
                            committed_log_index: 0,
                            in_tx: false,
                            forward_to_leader: self.current_leader_info(),
                            retryable_not_leader: true,
                        };
                    }
                    Err(e) => Err(RustSqlError::Cluster(format!("remove node {id} failed: {e}"))),
                }
            }
            ClusterAdminCommand::TransferLeader { target_id } => {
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
        };
        ForwardExecReply {
            result: res,
            committed_log_index: 0,
            in_tx: false,
            forward_to_leader: None,
            retryable_not_leader: false,
        }
    }
}

/// Lex up to `max_tokens` SQL head tokens while skipping whitespace, `--` line
/// comments, and `/* ... */` block comments. Quoted identifiers (`"x"`, `` `x` ``,
/// `[x]`) have their outer delimiters stripped.
fn lex_sql_head_tokens(sql: &str, max_tokens: usize) -> Vec<String> {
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
        // Quoted identifier: "name", `name`, [name]
        let b = bytes[i];
        if b == b'"' || b == b'`' || b == b'[' {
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
            out.push(val);
            continue;
        }
        // Bare word / identifier
        if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] >= 0x80)
            {
                i += 1;
            }
            out.push(sql[start..i].to_string());
            continue;
        }
        // Any other single punctuation character
        out.push((b as char).to_string());
        i += 1;
    }
    out
}

fn leading_kw(sql: &str) -> String {
    lex_sql_head_tokens(sql, 1)
        .into_iter()
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase()
}

fn is_tx_start_sql(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    matches!(leading_kw(sql).as_str(), "BEGIN" | "SAVEPOINT")
}

fn parse_savepoint_name(sql: &str) -> Option<String> {
    let toks = lex_sql_head_tokens(sql, 2);
    if toks.len() >= 2 && toks[0].eq_ignore_ascii_case("SAVEPOINT") {
        return Some(toks[1].to_ascii_lowercase());
    }
    None
}

fn is_rollback_to_savepoint(sql: &str) -> bool {
    let toks = lex_sql_head_tokens(sql, 5);
    (toks.len() >= 3
        && toks[0].eq_ignore_ascii_case("ROLLBACK")
        && toks[1].eq_ignore_ascii_case("TO"))
        || (toks.len() >= 4
            && toks[0].eq_ignore_ascii_case("ROLLBACK")
            && toks[1].eq_ignore_ascii_case("TRANSACTION")
            && toks[2].eq_ignore_ascii_case("TO"))
}

fn is_top_level_release(sql: &str, savepoints: &[String]) -> bool {
    let toks = lex_sql_head_tokens(sql, 3);
    if toks.len() < 2 || !toks[0].eq_ignore_ascii_case("RELEASE") {
        return false;
    }
    let name = if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("SAVEPOINT") {
        &toks[2]
    } else {
        &toks[1]
    };
    let lower = name.to_ascii_lowercase();
    savepoints.first().is_some_and(|first| first == &lower)
}

fn update_tx_savepoints(sql: &str, savepoints: &mut Vec<String>) {
    for part in split_sql_statements(sql) {
        let toks = lex_sql_head_tokens(part, 5);
        if toks.is_empty() {
            continue;
        }
        if toks[0].eq_ignore_ascii_case("SAVEPOINT") && toks.len() >= 2 {
            savepoints.push(toks[1].to_ascii_lowercase());
        } else if toks[0].eq_ignore_ascii_case("RELEASE") && toks.len() >= 2 {
            let name = if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("SAVEPOINT") {
                &toks[2]
            } else {
                &toks[1]
            };
            let lower = name.to_ascii_lowercase();
            if let Some(pos) = savepoints.iter().rposition(|n| n == &lower) {
                savepoints.truncate(pos);
            }
        } else if is_rollback_to_savepoint(part) {
            let mut idx = 1;
            if toks
                .get(idx)
                .is_some_and(|t| t.eq_ignore_ascii_case("TRANSACTION"))
            {
                idx += 1;
            }
            if toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case("TO")) {
                idx += 1;
            }
            if toks
                .get(idx)
                .is_some_and(|t| t.eq_ignore_ascii_case("SAVEPOINT"))
            {
                idx += 1;
            }
            if let Some(name) = toks.get(idx) {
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
    }
}
