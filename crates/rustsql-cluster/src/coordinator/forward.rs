use super::leader::{is_plain_commit_single, is_plain_rollback_single};
use super::{ClusterCoordinator, ForwardedTxInfo};
use crate::rpc::{ClusterRpcRequest, ClusterRpcResponse};
use openraft::ReadPolicy;
use openraft::async_runtime::WatchReceiver;
use rustsql_common::{
    EngineHint, EngineKind, QueryParams, QueryResult, ReadConsistency, Result, RustSqlError,
};
use rustsql_engine::router::{parse_consistency_hint, parse_db_admin_sql};
use rustsql_engine::security::admin::is_security_mutation_sql;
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
        self.dispatch_write_with_actor(db_name, session_id, sql, params, hint, "", "")
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_write_with_actor(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
        auth_user: &str,
        effective_user: &str,
    ) -> Result<QueryResult> {
        self.forward_write_to_leader_with_hint_and_actor(
            db_name,
            session_id,
            sql,
            params,
            hint,
            None,
            auth_user,
            effective_user,
        )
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
        self.forward_write_to_leader_with_hint(db_name, local_sid, sql, params, hint, None)
            .await
    }

    async fn forward_write_to_leader_with_hint(
        &self,
        db_name: &str,
        local_sid: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
        initial_hint: Option<(u64, String)>,
    ) -> Result<QueryResult> {
        self.forward_write_to_leader_with_hint_and_actor(
            db_name,
            local_sid,
            sql,
            params,
            hint,
            initial_hint,
            "",
            "",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_write_to_leader_with_hint_and_actor(
        &self,
        db_name: &str,
        local_sid: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
        initial_hint: Option<(u64, String)>,
        auth_user: &str,
        effective_user: &str,
    ) -> Result<QueryResult> {
        let session_key = self.local_session_key(local_sid);
        let timeout = Duration::from_millis(self.cfg.forward_timeout_ms.max(1000));

        let pinned_leader = self
            .forwarded_txs
            .lock()
            .get(&local_sid)
            .map(|info| info.leader_addr.clone());
        let expect_in_tx = pinned_leader.is_some();

        let mut hinted_target: Option<(u64, String)> = initial_hint;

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
                    auth_user,
                    effective_user,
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
                    auth_user: auth_user.to_string(),
                    effective_user: effective_user.to_string(),
                };
                match self.rpc_client.call_checked(&target_addr, &req, timeout).await {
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
                        // Never retry non-idempotent ForwardExec once request bytes may have been
                        // transmitted to the leader (prevents duplicate inserts / double charges).
                        if !e.pre_send {
                            return Err(RustSqlError::Cluster(format!(
                                "ambiguous network error after forwarding write to leader {target_addr} (not retried): {e}"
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
                if !is_local
                    && (parse_db_admin_sql(sql).is_some()
                        || is_security_mutation_sql(sql)
                        || rustsql_engine::federated::is_federated_sql(sql))
                {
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
        self.ensure_read_consistency_with_hint(local_sid, sql, None)
            .await
    }

    async fn ensure_read_consistency_with_hint(
        &self,
        local_sid: u64,
        sql: &str,
        initial_hint: Option<(u64, String)>,
    ) -> Result<()> {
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
                let deadline = tokio::time::Instant::now() + wait_timeout;
                let mut hinted_target = initial_hint;
                let mut last_err =
                    "no leader available for linearizable read".to_string();

                for attempt in 0..MAX_FORWARD_RETRIES {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(RustSqlError::Timeout(format!(
                            "linearizable read timed out: {last_err}"
                        )));
                    }

                    let (target_id, target_addr, is_local) =
                        if let Some((id, addr)) = hinted_target.take() {
                            (id, addr, id == self.cfg.node_id)
                        } else if self.is_local_leader() {
                            (self.cfg.node_id, self.cfg.advertise_addr.clone(), true)
                        } else {
                            let wait_slice = remaining.min(Duration::from_millis(1500));
                            match self.wait_for_leader_info(wait_slice).await {
                                Some((id, addr)) => (id, addr, id == self.cfg.node_id),
                                None => {
                                    last_err =
                                        "no leader available for linearizable read".to_string();
                                    if attempt + 1 >= MAX_FORWARD_RETRIES {
                                        break;
                                    }
                                    let sleep_d = remaining.min(Duration::from_millis(100));
                                    if !sleep_d.is_zero() {
                                        tokio::time::sleep(sleep_d).await;
                                    }
                                    continue;
                                }
                            }
                        };

                    if is_local {
                        match tokio::time::timeout(
                            remaining,
                            self.raft.ensure_linearizable(ReadPolicy::ReadIndex),
                        )
                        .await
                        {
                            Ok(Ok(_)) => return Ok(()),
                            Ok(Err(e)) => {
                                last_err = format!("linearizable read barrier failed: {e}");
                                if attempt + 1 >= MAX_FORWARD_RETRIES {
                                    break;
                                }
                                let sleep_d = deadline
                                    .saturating_duration_since(tokio::time::Instant::now())
                                    .min(Duration::from_millis(100));
                                if sleep_d.is_zero() {
                                    return Err(RustSqlError::Timeout(format!(
                                        "linearizable read timed out: {last_err}"
                                    )));
                                }
                                tokio::time::sleep(sleep_d).await;
                                continue;
                            }
                            Err(_) => {
                                return Err(RustSqlError::Timeout(
                                    "linearizable read barrier timed out on leader".to_string(),
                                ));
                            }
                        }
                    }

                    match self
                        .rpc_client
                        .call(&target_addr, &ClusterRpcRequest::ReadIndex, remaining)
                        .await
                    {
                        Ok(ClusterRpcResponse::ReadIndex(r)) => {
                            if let Some(err) = r.error {
                                last_err = err;
                                if attempt + 1 >= MAX_FORWARD_RETRIES {
                                    break;
                                }
                                match r.forward_to_leader {
                                    Some((new_id, new_addr)) if new_id != target_id => {
                                        hinted_target = Some((new_id, new_addr));
                                    }
                                    _ => {
                                        let sleep_d = deadline
                                            .saturating_duration_since(tokio::time::Instant::now())
                                            .min(Duration::from_millis(100));
                                        if sleep_d.is_zero() {
                                            return Err(RustSqlError::Timeout(format!(
                                                "linearizable read timed out: {last_err}"
                                            )));
                                        }
                                        tokio::time::sleep(sleep_d).await;
                                    }
                                }
                                continue;
                            }
                            let apply_rem =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            if !self.wait_for_applied_index(r.read_index, apply_rem).await {
                                return Err(RustSqlError::Timeout(format!(
                                    "follower timed out waiting for ReadIndex {}",
                                    r.read_index
                                )));
                            }
                            return Ok(());
                        }
                        Ok(other) => {
                            return Err(RustSqlError::Cluster(format!(
                                "unexpected ReadIndex response: {other:?}"
                            )));
                        }
                        Err(e) => {
                            last_err = format!("ReadIndex RPC failed to {target_addr}: {e}");
                            if attempt + 1 >= MAX_FORWARD_RETRIES {
                                break;
                            }
                            let sleep_d = deadline
                                .saturating_duration_since(tokio::time::Instant::now())
                                .min(Duration::from_millis(120));
                            if sleep_d.is_zero() {
                                return Err(RustSqlError::Timeout(format!(
                                    "linearizable read timed out: {last_err}"
                                )));
                            }
                            tokio::time::sleep(sleep_d).await;
                            continue;
                        }
                    }
                }

                Err(RustSqlError::Cluster(last_err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{ReadIndexReply, read_rpc_frame, server_handshake, write_rpc_frame};
    use rustsql_common::config::{ClusterPeerConfig, ClusterRole, Config};
    use rustsql_engine::{DatabaseManager, QueryBackend};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn read_index_follows_forward_to_leader_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = "read-index-redirect-secret";
        let mut cfg = Config::default();
        cfg.server.data_dir = tmp.path().to_path_buf();
        cfg.cluster.enabled = true;
        cfg.cluster.node_id = 1;
        cfg.cluster.role = ClusterRole::Data;
        cfg.cluster.listen = "127.0.0.1:0".to_string();
        cfg.cluster.advertise_addr = "127.0.0.1:1".to_string();
        cfg.cluster.bootstrap = true;
        cfg.cluster.auth_secret = secret.to_string();
        cfg.cluster.sync_read_timeout_ms = 3000;
        cfg.cluster.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:1".to_string(),
            role: ClusterRole::Data,
        }];

        let mgr = DatabaseManager::open(cfg.clone()).unwrap();
        let coord = ClusterCoordinator::start(Arc::clone(&mgr), &cfg)
            .await
            .unwrap();
        // Wait for single-node cluster to elect itself as leader.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !coord.is_local_leader() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "single-node cluster did not elect leader"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let real_leader_addr = coord.cluster_addr().to_string();

        // Spawn a mock stale peer (node 999) that responds to ReadIndex with a redirect hint to node 1.
        let stale_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stale_addr = stale_listener.local_addr().unwrap().to_string();
        let secret_s = secret.to_string();
        let redirect_target = real_leader_addr.clone();
        let stale_task = tokio::spawn(async move {
            let (mut s, _) = stale_listener.accept().await.unwrap();
            server_handshake(&mut s, &secret_s).await.unwrap();
            let req: ClusterRpcRequest = read_rpc_frame(&mut s).await.unwrap();
            assert!(matches!(req, ClusterRpcRequest::ReadIndex));
            let resp = ClusterRpcResponse::ReadIndex(ReadIndexReply {
                read_index: 0,
                forward_to_leader: Some((1, redirect_target)),
                error: Some("not leader on stale peer 999".to_string()),
            });
            write_rpc_frame(&mut s, &resp).await.unwrap();
        });

        let res = coord
            .ensure_read_consistency_with_hint(
                0,
                "/*+ CONSISTENCY(STRONG) */ SELECT 1",
                Some((999, stale_addr)),
            )
            .await;
        stale_task.await.unwrap();
        coord.shutdown().await;
        res.expect("ReadIndex must follow forward_to_leader hint and succeed");
    }

    #[tokio::test]
    async fn forward_exec_does_not_retry_after_ambiguous_post_send_disconnect() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = "forward-no-dup-secret";
        let mut cfg = Config::default();
        cfg.server.data_dir = tmp.path().to_path_buf();
        cfg.cluster.enabled = true;
        cfg.cluster.node_id = 1;
        cfg.cluster.role = ClusterRole::Data;
        cfg.cluster.listen = "127.0.0.1:0".to_string();
        cfg.cluster.advertise_addr = "127.0.0.1:1".to_string();
        cfg.cluster.bootstrap = true;
        cfg.cluster.auth_secret = secret.to_string();
        cfg.cluster.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:1".to_string(),
            role: ClusterRole::Data,
        }];

        let mgr = DatabaseManager::open(cfg.clone()).unwrap();
        let coord = ClusterCoordinator::start(Arc::clone(&mgr), &cfg)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !coord.is_local_leader() {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        coord
            .execute(
                "default",
                1,
                "CREATE TABLE accounts (id INTEGER PRIMARY KEY, bal INTEGER)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        coord
            .execute(
                "default",
                1,
                "INSERT INTO accounts VALUES (1, 1000)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();

        // Mock remote leader that accepts ForwardExec, reads the full frame, then drops the TCP socket
        // without replying (simulating leader crash after commit / ambiguous post-send error).
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap().to_string();
        let secret_s = secret.to_string();
        let mock_task = tokio::spawn(async move {
            let (mut s, _) = mock_listener.accept().await.unwrap();
            server_handshake(&mut s, &secret_s).await.unwrap();
            let req: ClusterRpcRequest = read_rpc_frame(&mut s).await.unwrap();
            assert!(matches!(req, ClusterRpcRequest::ForwardExec { .. }));
            drop(s);
        });

        let fwd_res = coord
            .forward_write_to_leader_with_hint(
                "default",
                2,
                "UPDATE accounts SET bal = bal - 100 WHERE id = 1",
                QueryParams::None,
                EngineHint::Auto,
                Some((999, mock_addr)),
            )
            .await;
        mock_task.await.unwrap();
        assert!(
            fwd_res.is_err(),
            "ambiguous post-send disconnect must fail instead of retrying non-idempotent ForwardExec"
        );

        // Verify local node 1 did NOT execute a duplicate retry write.
        let bal_res = coord
            .execute(
                "default",
                3,
                "SELECT bal FROM accounts WHERE id = 1",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap();
        let bal = match bal_res {
            QueryResult::Rows { rows, .. } => rows[0][0].as_i64().unwrap(),
            other => panic!("expected rows, got {other:?}"),
        };
        assert_eq!(bal, 1000, "non-idempotent write must not be retried after post-send disconnect");

        // SHOW RUSTSQL CLUSTER must succeed even when current_db does not exist.
        let cluster_res = coord
            .execute(
                "dropped_missing_db",
                4,
                "SHOW RUSTSQL CLUSTER",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await;
        assert!(
            cluster_res.is_ok(),
            "SHOW RUSTSQL CLUSTER must not require current_db to exist: {cluster_res:?}"
        );

        coord.shutdown().await;
    }
}
