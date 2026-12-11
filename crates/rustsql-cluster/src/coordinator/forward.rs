use super::leader::{is_plain_commit_single, is_plain_rollback_single};
use super::{ClusterCoordinator, ForwardedTxInfo};
use crate::rpc::{ClusterRpcRequest, ClusterRpcResponse};
use openraft::ReadPolicy;
use openraft::async_runtime::WatchReceiver;
use rustsql_common::{
    EngineHint, EngineKind, QueryParams, QueryResult, ReadConsistency, Result, RustSqlError,
};
use rustsql_engine::router::{parse_consistency_hint, parse_db_admin_sql};
use std::time::Duration;

const MAX_FORWARD_RETRIES: usize = 12;

impl ClusterCoordinator {
    pub(super) async fn dispatch_write(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.forward_write_to_leader(db_name, session_id, sql, params, hint)
            .await
    }

    pub(super) async fn wait_for_applied_index(&self, target_index: u64, timeout: Duration) -> bool {
        if target_index == 0 {
            return true;
        }
        let mut rx = self.raft.metrics();
        if rx
            .borrow_watched()
            .last_applied
            .map(|id| id.index)
            .unwrap_or(0)
            >= target_index
        {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return rx
                    .borrow_watched()
                    .last_applied
                    .map(|id| id.index)
                    .unwrap_or(0)
                    >= target_index;
            }
            match tokio::time::timeout(rem, rx.changed()).await {
                Ok(Ok(())) => {
                    if rx
                        .borrow_watched()
                        .last_applied
                        .map(|id| id.index)
                        .unwrap_or(0)
                        >= target_index
                    {
                        return true;
                    }
                }
                _ => {
                    return rx
                        .borrow_watched()
                        .last_applied
                        .map(|id| id.index)
                        .unwrap_or(0)
                        >= target_index;
                }
            }
        }
    }

    pub(super) async fn wait_for_leader_info(&self, timeout: Duration) -> Option<(u64, String)> {
        if let Some(info) = self.current_leader_info() {
            return Some(info);
        }
        let mut rx = self.raft.metrics();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return self.current_leader_info();
            }
            match tokio::time::timeout(rem, rx.changed()).await {
                Ok(Ok(())) => {
                    if let Some(info) = self.current_leader_info() {
                        return Some(info);
                    }
                }
                _ => return self.current_leader_info(),
            }
        }
    }

    pub(super) async fn forward_write_to_leader(
        &self,
        db_name: &str,
        local_sid: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        let session_key = self.local_session_key(local_sid);
        let timeout = Duration::from_millis(self.cfg.forward_timeout_ms.max(1000));

        let pinned_leader = self
            .forwarded_txs
            .lock()
            .get(&local_sid)
            .map(|info| info.leader_addr.clone());
        let expect_in_tx = pinned_leader.is_some();

        let mut hinted_target: Option<(u64, String)> = None;

        for attempt in 0..MAX_FORWARD_RETRIES {
            let (target_id, target_addr, is_local) = if let Some(ref addr) = pinned_leader {
                (0u64, addr.clone(), false)
            } else if let Some((id, addr)) = hinted_target.take() {
                (id, addr, id == self.cfg.node_id)
            } else {
                match self
                    .wait_for_leader_info(Duration::from_millis(3000))
                    .await
                {
                    Some((id, addr)) => (id, addr, id == self.cfg.node_id),
                    None => {
                        if attempt + 1 >= MAX_FORWARD_RETRIES {
                            return Err(RustSqlError::Cluster(
                                "no cluster leader elected; cluster may have lost quorum"
                                    .to_string(),
                            ));
                        }
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        continue;
                    }
                }
            };

            let reply = if is_local {
                self.execute_write_on_leader(
                    db_name,
                    session_key,
                    sql,
                    params.clone(),
                    hint,
                    expect_in_tx,
                )
                .await
            } else {
                let req = ClusterRpcRequest::ForwardExec {
                    db: db_name.to_string(),
                    session: session_key,
                    sql: sql.to_string(),
                    params: params.clone(),
                    hint,
                    expect_in_tx,
                };
                match self.rpc_client.call(&target_addr, &req, timeout).await {
                    Ok(ClusterRpcResponse::ForwardExec(r)) => r,
                    Ok(ClusterRpcResponse::Error(msg)) => {
                        if pinned_leader.is_some() {
                            self.forwarded_txs.lock().remove(&local_sid);
                            if is_plain_rollback_single(sql) {
                                return Ok(QueryResult::Exec {
                                    rows_affected: 0,
                                    last_insert_rowid: 0,
                                    engine: EngineKind::Sqlite,
                                    elapsed_us: 0,
                                });
                            }
                            if !is_plain_commit_single(sql) {
                                self.aborted_tx_sessions.lock().insert(session_key);
                            }
                        }
                        return Err(RustSqlError::Cluster(msg));
                    }
                    Ok(other) => {
                        return Err(RustSqlError::Cluster(format!(
                            "unexpected response to ForwardExec: {other:?}"
                        )));
                    }
                    Err(e) => {
                        if pinned_leader.is_some() {
                            self.forwarded_txs.lock().remove(&local_sid);
                            if is_plain_rollback_single(sql) {
                                return Ok(QueryResult::Exec {
                                    rows_affected: 0,
                                    last_insert_rowid: 0,
                                    engine: EngineKind::Sqlite,
                                    elapsed_us: 0,
                                });
                            }
                            if !is_plain_commit_single(sql) {
                                self.aborted_tx_sessions.lock().insert(session_key);
                            }
                            return Err(RustSqlError::Cluster(format!(
                                "leader connection failed mid-transaction: {e}"
                            )));
                        }
                        if attempt + 1 >= MAX_FORWARD_RETRIES {
                            return Err(RustSqlError::Cluster(format!(
                                "failed to forward write to leader {target_addr}: {e}"
                            )));
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        continue;
                    }
                }
            };

            if reply.retryable_not_leader || reply.forward_to_leader.is_some() {
                if pinned_leader.is_some() {
                    self.forwarded_txs.lock().remove(&local_sid);
                    if is_plain_rollback_single(sql) {
                        return Ok(QueryResult::Exec {
                            rows_affected: 0,
                            last_insert_rowid: 0,
                            engine: EngineKind::Sqlite,
                            elapsed_us: 0,
                        });
                    }
                    if !is_plain_commit_single(sql) {
                        self.aborted_tx_sessions.lock().insert(session_key);
                    }
                    return Err(RustSqlError::Cluster(
                        "leader changed during explicit transaction; transaction rolled back"
                            .to_string(),
                    ));
                }
                if attempt + 1 >= MAX_FORWARD_RETRIES {
                    return reply.result;
                }
                // Only fast-follow the hint if it points to a DIFFERENT node than the one that just rejected us.
                match reply.forward_to_leader {
                    Some((new_id, new_addr)) if new_id != target_id => {
                        hinted_target = Some((new_id, new_addr));
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                }
                continue;
            }

            if !is_local {
                if reply.in_tx {
                    self.forwarded_txs.lock().insert(
                        local_sid,
                        ForwardedTxInfo {
                            leader_addr: target_addr,
                        },
                    );
                } else {
                    self.forwarded_txs.lock().remove(&local_sid);
                    if expect_in_tx && reply.result.is_err() && !is_plain_commit_single(sql) {
                        self.aborted_tx_sessions.lock().insert(session_key);
                    }
                }
            }

            if reply.committed_log_index > 0 {
                self.record_session_lsn(local_sid, reply.committed_log_index);
                if !is_local && parse_db_admin_sql(sql).is_some() {
                    let wait_t = Duration::from_millis(self.cfg.sync_read_timeout_ms.max(500));
                    let _ = self
                        .wait_for_applied_index(reply.committed_log_index, wait_t)
                        .await;
                }
            }
            return reply.result;
        }

        Err(RustSqlError::Cluster(
            "exceeded max leader forwarding retries".to_string(),
        ))
    }

    pub(super) async fn ensure_read_consistency(&self, local_sid: u64, sql: &str) -> Result<()> {
        let consistency = parse_consistency_hint(sql).unwrap_or(self.cfg.read_consistency);
        let wait_timeout = Duration::from_millis(self.cfg.sync_read_timeout_ms.max(500));

        match consistency {
            ReadConsistency::Local => Ok(()),
            ReadConsistency::Session => {
                let min_idx = self
                    .session_write_lsn
                    .lock()
                    .get(&local_sid)
                    .copied()
                    .unwrap_or(0);
                if min_idx > 0 && !self.wait_for_applied_index(min_idx, wait_timeout).await {
                    return Err(RustSqlError::Timeout(format!(
                        "timed out waiting for local node to apply log_index {min_idx} for session consistency"
                    )));
                }
                Ok(())
            }
            ReadConsistency::Linearizable => {
                if self.is_local_leader() {
                    self.raft
                        .ensure_linearizable(ReadPolicy::ReadIndex)
                        .await
                        .map_err(|e| {
                            RustSqlError::Cluster(format!("linearizable read barrier failed: {e}"))
                        })?;
                    return Ok(());
                }
                let Some((id, addr)) = self.wait_for_leader_info(Duration::from_millis(2000)).await
                else {
                    return Err(RustSqlError::Cluster(
                        "no leader available for linearizable read".to_string(),
                    ));
                };
                if id == self.cfg.node_id {
                    self.raft
                        .ensure_linearizable(ReadPolicy::ReadIndex)
                        .await
                        .map_err(|e| {
                            RustSqlError::Cluster(format!("linearizable read barrier failed: {e}"))
                        })?;
                    return Ok(());
                }
                let resp = self
                    .rpc_client
                    .call(&addr, &ClusterRpcRequest::ReadIndex, wait_timeout)
                    .await
                    .map_err(|e| RustSqlError::Cluster(format!("ReadIndex RPC failed: {e}")))?;
                match resp {
                    ClusterRpcResponse::ReadIndex(r) => {
                        if let Some(err) = r.error {
                            return Err(RustSqlError::Cluster(err));
                        }
                        if !self.wait_for_applied_index(r.read_index, wait_timeout).await {
                            return Err(RustSqlError::Timeout(format!(
                                "follower timed out waiting for ReadIndex {}",
                                r.read_index
                            )));
                        }
                        Ok(())
                    }
                    other => Err(RustSqlError::Cluster(format!(
                        "unexpected ReadIndex response: {other:?}"
                    ))),
                }
            }
        }
    }
}
