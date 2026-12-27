mod forward;
mod leader;

use crate::log_store::SqliteLogStore;
use crate::network::ClusterNetworkFactory;
use crate::rpc::{
    ClusterForwardHandler, ClusterRpcClient, ClusterRpcRequest, ForwardExecReply, GlobalSessionKey,
    ReadIndexReply, resolve_node_addr, spawn_cluster_rpc_server,
};
use crate::state_machine::RustSqlStateMachine;
use crate::types::{ClusterNodeMeta, RustSqlRaft};
use async_trait::async_trait;
use openraft::async_runtime::WatchReceiver;
use openraft::errors::RaftError;
use openraft::{ReadPolicy, SnapshotPolicy};
use parking_lot::Mutex;
use rustsql_common::{
    ClusterConfig, ClusterRole, ColumnMeta, Config, EngineHint, EngineKind, QueryParams,
    QueryResult, ReadConsistency, Result, RustSqlError, SqlValue,
};
use rustsql_engine::router::{
    AdminCommand, SqlAccess, classify_sql_access, parse_admin_command, parse_cluster_admin_sql,
    parse_db_admin_sql,
};
use rustsql_engine::{DatabaseManager, QueryBackend};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock as AsyncRwLock, watch};
use tracing::{info, warn};

pub(super) struct ActiveLeaderTx {
    pub(super) db: String,
    pub(super) writer_sid: u64,
    pub(super) started_at: Instant,
    pub(super) steps: Vec<rustsql_engine::DeterministicSqlItem>,
    pub(super) has_mutations: bool,
    pub(super) started_by_begin: bool,
    pub(super) savepoint_names: Vec<String>,
    pub(super) _gate_guard: tokio::sync::OwnedRwLockWriteGuard<()>,
}

pub(super) struct ForwardedTxInfo {
    pub(super) leader_addr: String,
}

/// OpenRaft-backed cluster coordinator implementing `QueryBackend`.
/// Manages Raft lifecycle, transparent follower-to-leader write forwarding,
/// interactive explicit transactions, read consistency (`session`/`local`/`linearizable`),
/// and 2+1 voting-only node leadership handoff.
pub struct ClusterCoordinator {
    pub(super) mgr: Arc<DatabaseManager>,
    pub(super) cfg: ClusterConfig,
    pub(super) tx_timeout: Duration,
    pub(super) raft: RustSqlRaft,
    pub(super) rpc_client: ClusterRpcClient,
    cluster_addr: SocketAddr,
    pub(super) static_peers: Vec<(u64, ClusterNodeMeta)>,
    pub(super) next_writer_sid: AtomicU64,
    pub(super) db_tx_gates: Mutex<HashMap<String, Arc<AsyncRwLock<()>>>>,
    pub(super) leader_txs: Mutex<HashMap<GlobalSessionKey, ActiveLeaderTx>>,
    pub(super) aborted_tx_sessions: Mutex<HashSet<GlobalSessionKey>>,
    pub(super) forwarded_txs: Mutex<HashMap<u64, ForwardedTxInfo>>,
    pub(super) session_write_lsn: Mutex<HashMap<u64, u64>>,
    voter_yield_cursor: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl ClusterCoordinator {
    /// Start an OpenRaft cluster node wrapping `mgr` according to `full_cfg.cluster`.
    pub async fn start(mgr: Arc<DatabaseManager>, full_cfg: &Config) -> Result<Arc<Self>> {
        let cfg = full_cfg.cluster.clone();
        cfg.validate()?;
        if cfg.auth_secret.is_empty() {
            warn!(
                node_id = cfg.node_id,
                listen = %cfg.listen,
                "cluster.auth_secret is empty; internal cluster RPC port is running WITHOUT authentication"
            );
        }

        let cluster_dir = full_cfg.server.data_dir.join(".cluster");
        std::fs::create_dir_all(&cluster_dir)?;

        let log_store = SqliteLogStore::open(cluster_dir.join("raft_log.db"))?;
        let state_machine = RustSqlStateMachine::open(Arc::clone(&mgr), cluster_dir.clone())?;
        let snapshots_dir = state_machine.snapshots_dir().to_path_buf();

        let (min_e, max_e) = cfg.effective_election_timeouts_ms();
        let raft_cfg = openraft::Config {
            cluster_name: "rustsql-cluster".to_string(),
            heartbeat_interval: cfg.heartbeat_interval_ms,
            election_timeout_min: min_e,
            election_timeout_max: max_e,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(cfg.snapshot_logs_since_last.max(10)),
            max_in_snapshot_log_to_keep: cfg.max_in_snapshot_log_to_keep,
            max_payload_entries: 64,
            enable_elect: true,
            enable_heartbeat: true,
            ..Default::default()
        };
        let raft_cfg = Arc::new(
            raft_cfg
                .validate()
                .map_err(|e| RustSqlError::Config(format!("invalid OpenRaft config: {e}")))?,
        );

        let network = ClusterNetworkFactory::new(cfg.node_id, cfg.auth_secret.clone());
        let raft = openraft::Raft::build(cfg.node_id, raft_cfg, network, log_store, state_machine)
            .await
            .map_err(|e| RustSqlError::Cluster(format!("failed to build OpenRaft node: {e}")))?;

        let static_peers: Vec<(u64, ClusterNodeMeta)> = cfg
            .peers
            .iter()
            .map(|p| (p.id, ClusterNodeMeta::new(p.addr.clone(), p.role)))
            .collect();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind(&cfg.listen)
            .await
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "failed to bind cluster RPC listener {}: {e}",
                    cfg.listen
                ))
            })?;
        let bound_addr = listener.local_addr()?;

        let tx_timeout = Duration::from_millis(full_cfg.sqlite.tx_timeout_ms.max(1000));
        let coord = Arc::new(Self {
            mgr,
            cfg: cfg.clone(),
            tx_timeout,
            raft: raft.clone(),
            rpc_client: ClusterRpcClient::new(cfg.auth_secret.clone()),
            cluster_addr: bound_addr,
            static_peers,
            next_writer_sid: AtomicU64::new(1),
            db_tx_gates: Mutex::new(HashMap::new()),
            leader_txs: Mutex::new(HashMap::new()),
            aborted_tx_sessions: Mutex::new(HashSet::new()),
            forwarded_txs: Mutex::new(HashMap::new()),
            session_write_lsn: Mutex::new(HashMap::new()),
            voter_yield_cursor: AtomicU64::new(0),
            shutdown_tx,
            bg_tasks: Mutex::new(Vec::new()),
        });

        let rpc_handle = spawn_cluster_rpc_server(
            listener,
            cfg.auth_secret.clone(),
            raft.clone(),
            snapshots_dir,
            Arc::clone(&coord) as Arc<dyn ClusterForwardHandler>,
            shutdown_rx.clone(),
        );
        coord.bg_tasks.lock().push(rpc_handle);

        raft.run();

        // Leadership-loss watchdog: abort any local preview TX immediately upon step-down.
        {
            let c_watch = Arc::clone(&coord);
            let mut stop_rx = shutdown_rx.clone();
            let h = tokio::spawn(async move {
                let mut metrics_rx = c_watch.raft.metrics();
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() { break; }
                        }
                        res = metrics_rx.changed() => {
                            if res.is_err() { break; }
                            let is_leader = metrics_rx.borrow_watched().current_leader
                                == Some(c_watch.cfg.node_id);
                            if !is_leader {
                                c_watch.abort_all_leader_txs().await;
                            }
                        }
                    }
                }
            });
            coord.bg_tasks.lock().push(h);
        }

        // Preview TX timeout reaper: release db_tx_gates & roll back idle/orphaned leader preview
        // transactions so an idle client or dropped ForwardSessionClosed RPC can never deadlock writes.
        {
            let c_reaper = Arc::clone(&coord);
            let mut stop_rx = shutdown_rx.clone();
            let tick_ms = (tx_timeout.as_millis() as u64 / 4).clamp(100, 500);
            let h = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(tick_ms));
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            c_reaper.reap_expired_leader_txs().await;
                        }
                    }
                }
            });
            coord.bg_tasks.lock().push(h);
        }

        // 2+1 voting-only node watchdog: yield leadership back to any caught-up healthy Data node.
        if cfg.role == ClusterRole::Voter {
            let c_voter = Arc::clone(&coord);
            let mut stop_rx = shutdown_rx.clone();
            let h = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(800));
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            c_voter.maybe_yield_voter_leadership().await;
                        }
                    }
                }
            });
            coord.bg_tasks.lock().push(h);
        }

        if let Err(e) = coord.maybe_bootstrap().await {
            let _ = coord.shutdown_tx.send(true);
            let _ = coord.raft.shutdown().await;
            let tasks: Vec<tokio::task::JoinHandle<()>> = coord.bg_tasks.lock().drain(..).collect();
            for mut h in tasks {
                if tokio::time::timeout(Duration::from_secs(2), &mut h).await.is_err() {
                    h.abort();
                }
            }
            return Err(e);
        }

        info!(
            node_id = cfg.node_id,
            role = cfg.role.as_str(),
            cluster_listen = %bound_addr,
            advertise = %cfg.advertise_addr,
            "RustSQL OpenRaft cluster node started"
        );
        Ok(coord)
    }

    pub fn cluster_addr(&self) -> SocketAddr {
        self.cluster_addr
    }

    pub fn raft(&self) -> &RustSqlRaft {
        &self.raft
    }

    pub fn node_id(&self) -> u64 {
        self.cfg.node_id
    }

    pub fn role(&self) -> ClusterRole {
        self.cfg.role
    }

    pub(super) fn local_session_key(&self, local_sid: u64) -> GlobalSessionKey {
        GlobalSessionKey {
            origin_node_id: self.cfg.node_id,
            session_id: local_sid,
        }
    }

    pub(super) fn alloc_writer_sid(&self) -> u64 {
        loop {
            let sid = self.next_writer_sid.fetch_add(1, Ordering::Relaxed);
            if sid != 0 {
                return sid;
            }
        }
    }

    pub(super) fn db_gate(&self, db: &str) -> Arc<AsyncRwLock<()>> {
        let key = db.to_ascii_lowercase();
        let mut guard = self.db_tx_gates.lock();
        Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(AsyncRwLock::new(()))),
        )
    }

    pub(super) fn is_local_leader(&self) -> bool {
        self.raft.metrics().borrow_watched().current_leader == Some(self.cfg.node_id)
    }

    pub(super) fn current_leader_info(&self) -> Option<(u64, String)> {
        let m = self.raft.metrics().borrow_watched().clone();
        let leader_id = m.current_leader?;
        let addr = resolve_node_addr(&m, leader_id, &self.static_peers)?;
        Some((leader_id, addr))
    }

    pub(super) fn record_session_lsn(&self, local_sid: u64, log_index: u64) {
        let mut guard = self.session_write_lsn.lock();
        guard
            .entry(local_sid)
            .and_modify(|v| *v = (*v).max(log_index))
            .or_insert(log_index);
    }

    async fn maybe_bootstrap(&self) -> Result<()> {
        let initialized = self
            .raft
            .is_initialized()
            .await
            .map_err(|e| RustSqlError::Cluster(format!("is_initialized failed: {e}")))?;
        if initialized {
            return Ok(());
        }

        let mut members: BTreeMap<u64, ClusterNodeMeta> = BTreeMap::new();
        for (id, meta) in &self.static_peers {
            members.insert(*id, meta.clone());
        }
        members
            .entry(self.cfg.node_id)
            .or_insert_with(|| ClusterNodeMeta::new(self.cfg.advertise_addr.clone(), self.cfg.role));

        if self.cfg.bootstrap {
            match self.raft.initialize(members).await {
                Ok(()) => {
                    info!(
                        node_id = self.cfg.node_id,
                        "bootstrapped fresh OpenRaft cluster membership"
                    );
                }
                Err(RaftError::APIError(openraft::errors::InitializeError::NotAllowed(_))) => {}
                Err(e) => {
                    return Err(RustSqlError::Cluster(format!(
                        "cluster bootstrap initialize failed: {e}"
                    )));
                }
            }
        }
        Ok(())
    }

    async fn maybe_yield_voter_leadership(&self) {
        let m = self.raft.metrics().borrow_watched().clone();
        if m.current_leader != Some(self.cfg.node_id) {
            return;
        }
        let my_last = m.last_log_index.unwrap_or(0);
        let Some(repl) = &m.replication else {
            return;
        };
        let mut candidates: Vec<u64> = Vec::new();
        for (peer_id, node_meta) in m.membership_config.membership().nodes() {
            if *peer_id == self.cfg.node_id || node_meta.role != ClusterRole::Data {
                continue;
            }
            if !m
                .membership_config
                .membership()
                .voter_ids()
                .any(|v| v == *peer_id)
            {
                continue;
            }
            let Some(peer_matched) = repl
                .get(peer_id)
                .and_then(|opt| *opt)
                .map(|id| id.index)
            else {
                continue;
            };
            if peer_matched.saturating_add(16) >= my_last {
                candidates.push(*peer_id);
            }
        }
        let last_tried = self.voter_yield_cursor.load(Ordering::Relaxed);
        if let Some(target_id) = select_next_yield_target(&candidates, last_tried) {
            self.voter_yield_cursor.store(target_id, Ordering::Relaxed);
            info!(
                voter_id = self.cfg.node_id,
                target_data_node = target_id,
                "voter node transferring leadership back to healthy data node"
            );
            let _ = self.raft.trigger().transfer_leader(target_id).await;
        }
    }

    async fn abort_all_leader_txs(&self) {
        let drained: Vec<(GlobalSessionKey, ActiveLeaderTx)> = {
            let mut guard = self.leader_txs.lock();
            guard.drain().collect()
        };
        if !drained.is_empty() {
            let mut aborted = self.aborted_tx_sessions.lock();
            for (skey, _) in &drained {
                if skey.origin_node_id == self.cfg.node_id {
                    aborted.insert(*skey);
                }
            }
        }
        for (_, tx) in drained {
            if let Ok(db) = self.mgr.get_db(&tx.db) {
                let _ = db.writer.force_rollback_tx(tx.writer_sid).await;
            }
        }
    }

    async fn reap_expired_leader_txs(&self) {
        let expired: Vec<(GlobalSessionKey, ActiveLeaderTx)> = {
            let mut guard = self.leader_txs.lock();
            let expired_keys: Vec<GlobalSessionKey> = guard
                .iter()
                .filter(|(_, tx)| tx.started_at.elapsed() >= self.tx_timeout)
                .map(|(k, _)| *k)
                .collect();
            let mut out = Vec::with_capacity(expired_keys.len());
            for k in expired_keys {
                if let Some(tx) = guard.remove(&k) {
                    out.push((k, tx));
                }
            }
            out
        };
        if expired.is_empty() {
            return;
        }
        {
            let mut aborted = self.aborted_tx_sessions.lock();
            for (skey, _) in &expired {
                if skey.origin_node_id == self.cfg.node_id {
                    aborted.insert(*skey);
                }
            }
        }
        for (skey, tx) in expired {
            warn!(
                origin_node = skey.origin_node_id,
                session_id = skey.session_id,
                db = %tx.db,
                "cluster preview transaction timed out; rolling back and releasing db write gate"
            );
            if let Ok(db) = self.mgr.get_db(&tx.db) {
                let _ = db.writer.force_rollback_tx(tx.writer_sid).await;
            }
            // Dropping `tx` here releases `tx._gate_guard` cleanly after writer rollback completes.
        }
    }

    fn build_cluster_status_result(&self, start: Instant) -> QueryResult {
        let m = self.raft.metrics().borrow_watched().clone();
        let leader_addr = m
            .current_leader
            .and_then(|id| resolve_node_addr(&m, id, &self.static_peers))
            .unwrap_or_default();
        let voters: Vec<String> = m
            .membership_config
            .membership()
            .voter_ids()
            .map(|id| match m.membership_config.membership().get_node(&id) {
                Some(n) => format!("{id}:{}({})", n.addr, n.role.as_str()),
                None => id.to_string(),
            })
            .collect();
        let last_log = m.last_log_index.unwrap_or(0);
        let last_applied = m.last_applied.map(|id| id.index).unwrap_or(0);
        let rows = vec![
            vec![
                SqlValue::Text("mode".into()),
                SqlValue::Text("cluster".into()),
            ],
            vec![
                SqlValue::Text("node_id".into()),
                SqlValue::Integer(self.cfg.node_id as i64),
            ],
            vec![
                SqlValue::Text("role".into()),
                SqlValue::Text(self.cfg.role.as_str().into()),
            ],
            vec![
                SqlValue::Text("state".into()),
                SqlValue::Text(format!("{:?}", m.state)),
            ],
            vec![
                SqlValue::Text("current_term".into()),
                SqlValue::Integer(m.current_term as i64),
            ],
            vec![
                SqlValue::Text("current_leader".into()),
                match m.current_leader {
                    Some(id) => SqlValue::Integer(id as i64),
                    None => SqlValue::Null,
                },
            ],
            vec![
                SqlValue::Text("leader_addr".into()),
                SqlValue::Text(leader_addr),
            ],
            vec![
                SqlValue::Text("advertise_addr".into()),
                SqlValue::Text(self.cfg.advertise_addr.clone()),
            ],
            vec![
                SqlValue::Text("read_consistency".into()),
                SqlValue::Text(self.cfg.read_consistency.as_str().into()),
            ],
            vec![
                SqlValue::Text("last_log_index".into()),
                SqlValue::Integer(last_log as i64),
            ],
            vec![
                SqlValue::Text("last_applied_index".into()),
                SqlValue::Integer(last_applied as i64),
            ],
            vec![
                SqlValue::Text("apply_lag".into()),
                SqlValue::Integer(last_log.saturating_sub(last_applied) as i64),
            ],
            vec![
                SqlValue::Text("voters".into()),
                SqlValue::Text(voters.join(", ")),
            ],
        ];
        QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("metric", "TEXT"),
                ColumnMeta::new("value", "TEXT"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }
    }
}

#[async_trait]
impl ClusterForwardHandler for ClusterCoordinator {
    async fn handle_forward_exec(
        &self,
        db: String,
        session: GlobalSessionKey,
        sql: String,
        params: QueryParams,
        hint: EngineHint,
        expect_in_tx: bool,
        auth_user: String,
        effective_user: String,
    ) -> ForwardExecReply {
        if *self.shutdown_tx.borrow() {
            return ForwardExecReply {
                result: Err(RustSqlError::Cluster(format!(
                    "cluster node {} is shutting down",
                    self.cfg.node_id
                ))),
                committed_log_index: 0,
                in_tx: false,
                forward_to_leader: None,
                retryable_not_leader: !expect_in_tx,
            };
        }
        self.execute_write_on_leader(
            &db,
            session,
            &sql,
            params,
            hint,
            expect_in_tx,
            &auth_user,
            &effective_user,
        )
        .await
    }

    async fn handle_forward_session_closed(&self, session: GlobalSessionKey) {
        self.aborted_tx_sessions.lock().remove(&session);
        let removed = self.leader_txs.lock().remove(&session);
        if let Some(tx) = removed
            && let Ok(db) = self.mgr.get_db(&tx.db)
        {
            let _ = db.writer.force_rollback_tx(tx.writer_sid).await;
        }
    }

    async fn handle_read_index(&self) -> ReadIndexReply {
        match self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await {
            Ok(read_log_id) => ReadIndexReply {
                read_index: read_log_id.log_id().index,
                forward_to_leader: None,
                error: None,
            },
            Err(e) => ReadIndexReply {
                read_index: 0,
                forward_to_leader: self.current_leader_info(),
                error: Some(format!("ReadIndex failed on node {}: {e}", self.cfg.node_id)),
            },
        }
    }
}

#[async_trait]
impl QueryBackend for ClusterCoordinator {
    fn local_manager(&self) -> &Arc<DatabaseManager> {
        &self.mgr
    }

    async fn execute_for_user(
        &self,
        db_name: &str,
        session_id: u64,
        auth: &rustsql_engine::SessionAuthContext,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        if rustsql_engine::security::admin::is_self_password_change_sql(sql) {
            if self.cfg.read_consistency == ReadConsistency::Linearizable {
                self.ensure_read_consistency(session_id, "SELECT 1").await?;
            }
            let Some(canonical_sql) =
                rustsql_engine::security::admin::prepare_self_password_change_sql(
                    self.mgr.security(),
                    auth,
                    sql,
                )?
            else {
                return Err(RustSqlError::Protocol(
                    "invalid ALTER CURRENT USER statement".to_string(),
                ));
            };
            if self.is_session_in_tx(db_name, session_id) {
                return Err(RustSqlError::Protocol(
                    "cannot execute ALTER CURRENT USER inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            let session_key = self.local_session_key(session_id);
            if self.aborted_tx_sessions.lock().contains(&session_key) {
                return Err(RustSqlError::Cluster(
                    "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                        .to_string(),
                ));
            }
            let res = self
                .dispatch_write_with_actor(
                    db_name,
                    session_id,
                    &canonical_sql,
                    QueryParams::None,
                    EngineHint::Auto,
                    &auth.auth_user,
                    &auth.effective_user,
                )
                .await?;
            self.mgr.security().record_audit(
                "PASSWORD_CHANGE",
                "cluster",
                &auth.auth_user,
                &auth.effective_user,
                db_name,
                &auth.auth_user,
                "OK",
                "ALTER CURRENT USER IDENTIFIED BY '***'",
            );
            return Ok(res);
        }

        if let Some(is_purge) =
            rustsql_engine::security::admin::parse_orphan_policies_command(sql)
        {
            if self.cfg.read_consistency == ReadConsistency::Linearizable
                || !self.mgr.security().snapshot().is_admin(&auth.effective_user)
            {
                self.ensure_read_consistency(session_id, "SELECT 1").await?;
            }
            if !self.mgr.security().snapshot().is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for security management statements",
                    auth.effective_user
                )));
            }
            if !is_purge {
                let start = Instant::now();
                self.ensure_read_consistency(session_id, sql).await?;
                let orphans = self.mgr.find_orphan_security_policies();
                return Ok(rustsql_engine::security::admin::format_orphan_policies_result(
                    orphans, start,
                ));
            }
            let session_key = self.local_session_key(session_id);
            if self.is_session_in_tx(db_name, session_id) {
                return Err(RustSqlError::Protocol(
                    "cannot execute PURGE RUSTSQL ORPHAN POLICIES inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            if self.aborted_tx_sessions.lock().contains(&session_key) {
                return Err(RustSqlError::Cluster(
                    "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                        .to_string(),
                ));
            }
            return self
                .dispatch_write_with_actor(
                    db_name,
                    session_id,
                    sql,
                    QueryParams::None,
                    EngineHint::Auto,
                    &auth.auth_user,
                    &auth.effective_user,
                )
                .await;
        }

        if rustsql_engine::security::admin::is_security_admin_sql(sql) {
            // Read-only security catalog queries (`SHOW RUSTSQL USERS/ROLES/GRANTS/POLICIES`)
            // sync local Raft state first under configured consistency, then read lock-free snapshot.
            if rustsql_engine::security::admin::is_security_read_sql(sql) {
                self.ensure_read_consistency(session_id, sql).await?;
                if let Some(res) = self
                    .mgr
                    .security()
                    .try_execute_admin_sql(&auth.effective_user, db_name, sql)?
                {
                    return Ok(res);
                }
            }
            // Mutating security DDL/DCL: verify admin privilege (syncing first if needed),
            // reject multi-statement payloads and active transactions, then replicate via Raft!
            if self.cfg.read_consistency == ReadConsistency::Linearizable
                || !self.mgr.security().snapshot().is_admin(&auth.effective_user)
            {
                self.ensure_read_consistency(session_id, "SELECT 1").await?;
            }
            if !self.mgr.security().snapshot().is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for security management statements",
                    auth.effective_user
                )));
            }
            if rustsql_engine::sqlite_util::has_multiple_statements(sql) {
                return Err(RustSqlError::Protocol(
                    "security management statements cannot contain multiple statements".to_string(),
                ));
            }
            let session_key = self.local_session_key(session_id);
            if self.is_session_in_tx(db_name, session_id) {
                return Err(RustSqlError::Protocol(
                    "cannot execute security management statements inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            if self.aborted_tx_sessions.lock().contains(&session_key) {
                return Err(RustSqlError::Cluster(
                    "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                        .to_string(),
                ));
            }
            let canonical_sql =
                rustsql_engine::security::admin::canonicalize_security_mutation_sql(sql)?;
            return self
                .dispatch_write_with_actor(
                    db_name,
                    session_id,
                    &canonical_sql,
                    QueryParams::None,
                    EngineHint::Auto,
                    &auth.auth_user,
                    &auth.effective_user,
                )
                .await;
        }
        if rustsql_engine::federated::is_federated_sql(sql) {
            let fed_cmd = rustsql_engine::federated::parse_federated_admin_sql(sql)?;
            if let Some(cmd) = fed_cmd {
                if cmd.is_read_only() || cmd.is_local_admin_op() {
                    self.ensure_read_consistency(session_id, sql).await?;
                    return self
                        .mgr
                        .execute_for_user(db_name, session_id, auth, sql, params, hint)
                        .await;
                }
                // Replicated federated DDL (`CREATE DATABASE ... TYPE DORIS_CACHE`,
                // `ALTER DATABASE ... SET/ADD/ALTER/DROP TABLE`): require admin & replicate via Raft.
                if self.cfg.read_consistency == ReadConsistency::Linearizable
                    || !self.mgr.security().snapshot().is_admin(&auth.effective_user)
                {
                    self.ensure_read_consistency(session_id, "SELECT 1").await?;
                }
                let snap = self.mgr.security().snapshot();
                if !snap.is_admin(&auth.effective_user) {
                    return Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for federated database management",
                        auth.effective_user
                    )));
                }
                if let Some(target_db) = cmd.explicit_db_name()
                    && !snap.can_access_db(&auth.effective_user, target_db)
                {
                    return Err(RustSqlError::Permission(format!(
                        "user '{}' cannot access database '{target_db}'",
                        auth.effective_user
                    )));
                }
                let session_key = self.local_session_key(session_id);
                if self.is_session_in_tx(db_name, session_id) {
                    return Err(RustSqlError::Protocol(
                        "cannot execute federated DDL inside an active transaction; COMMIT or ROLLBACK first"
                            .to_string(),
                    ));
                }
                if self.aborted_tx_sessions.lock().contains(&session_key) {
                    return Err(RustSqlError::Cluster(
                        "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                            .to_string(),
                    ));
                }
                return self
                    .dispatch_write_with_actor(
                        db_name,
                        session_id,
                        sql,
                        QueryParams::None,
                        EngineHint::Auto,
                        &auth.auth_user,
                        &auth.effective_user,
                    )
                    .await;
            }
        }
        if parse_cluster_admin_sql(sql).is_some() || parse_db_admin_sql(sql).is_some() {
            return self.execute(db_name, session_id, sql, params, hint).await;
        }

        // Synchronize read consistency BEFORE reading `SecuritySnapshot` and `ColumnarStore`
        // view/column metadata so newly replicated policies, attributes, and grants take effect
        // immediately on Followers under Session / Linearizable consistency.
        let in_tx = self.is_session_in_tx(db_name, session_id);
        let admin_cmd = parse_admin_command(sql);
        if matches!(admin_cmd, Some(AdminCommand::ShowRustSqlUpstreams)) {
            if self.cfg.read_consistency == ReadConsistency::Linearizable
                || !self.mgr.security().snapshot().is_admin(&auth.effective_user)
            {
                self.ensure_read_consistency(session_id, "SELECT 1").await?;
            }
            if !self.mgr.security().snapshot().is_admin(&auth.effective_user) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for SHOW RUSTSQL UPSTREAMS",
                    auth.effective_user
                )));
            }
            return Ok(self.mgr.build_upstreams_result());
        }
        let is_read_like = !in_tx
            && (matches!(classify_sql_access(sql), SqlAccess::ReadOnly)
                || matches!(
                    admin_cmd,
                    Some(
                        AdminCommand::ShowRustSqlStatus
                            | AdminCommand::ShowRustSqlTables
                            | AdminCommand::ShowRustSqlDatabases
                            | AdminCommand::ShowRustSqlCdc
                    )
                ));
        if !in_tx && (is_read_like || self.cfg.read_consistency == ReadConsistency::Linearizable) {
            self.ensure_read_consistency(session_id, sql).await?;
        }
        // If a lagging Follower does not yet have `db_name` locally, force a linearizable sync
        // so we can apply governance against the real database schema rather than ever forwarding
        // ungoverned raw SQL to the Leader.
        if !in_tx
            && !matches!(admin_cmd, Some(AdminCommand::ShowRustSqlCluster))
            && self.mgr.get_db(db_name).is_err()
        {
            self.ensure_read_consistency(
                session_id,
                "/*+ CONSISTENCY(LINEARIZABLE) */ SELECT 1",
            )
            .await?;
        }

        let snap = self.mgr.security().snapshot();
        if !snap.can_access_db(&auth.effective_user, db_name) {
            return Err(RustSqlError::Permission(format!(
                "user '{}' cannot access database '{db_name}'",
                auth.effective_user
            )));
        }
        let governed_sql = if matches!(admin_cmd, Some(AdminCommand::ShowRustSqlCluster)) {
            sql.to_string()
        } else {
            // Fail closed if `db_name` still does not exist: NEVER fall back to forwarding
            // ungoverned raw SQL to the Leader!
            let db = self.mgr.get_db(db_name)?;
            rustsql_engine::security::rewrite::govern_and_rewrite_sql(
                &snap,
                auth,
                db_name,
                sql,
                db.columnar.as_ref(),
            )?
            .into_owned()
        };
        let mut res = self
            .execute(db_name, session_id, &governed_sql, params, hint)
            .await?;
        if let Some(AdminCommand::ShowRustSqlTables) = parse_admin_command(sql)
            && let QueryResult::Rows { ref mut rows, .. } = res
        {
            rows.retain(|r| {
                r.first()
                    .and_then(|v| v.as_str())
                    .is_some_and(|tbl| snap.is_table_visible(&auth.effective_user, db_name, tbl))
            });
        } else if let Some(AdminCommand::ShowRustSqlDatabases) = parse_admin_command(sql)
            && let QueryResult::Rows { ref mut rows, .. } = res
        {
            rows.retain(|r| {
                r.first()
                    .and_then(|v| v.as_str())
                    .is_some_and(|db| snap.can_access_db(&auth.effective_user, db))
            });
        }
        Ok(res)
    }

    async fn execute(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        let start = Instant::now();

        if let Some(admin_cmd) = parse_admin_command(sql) {
            match admin_cmd {
                AdminCommand::ShowRustSqlCluster => {
                    return Ok(self.build_cluster_status_result(start));
                }
                AdminCommand::ShowRustSqlUpstreams => {
                    return Ok(self.mgr.build_upstreams_result());
                }
                AdminCommand::ShowRustSqlStatus
                | AdminCommand::ShowRustSqlTables
                | AdminCommand::ShowRustSqlDatabases
                | AdminCommand::ShowRustSqlCdc => {
                    self.ensure_read_consistency(session_id, sql).await?;
                    return self.mgr.execute(db_name, session_id, sql, params, hint).await;
                }
                AdminCommand::OptimizeTable { .. } => {
                    let session_key = self.local_session_key(session_id);
                    if !self.leader_txs.lock().contains_key(&session_key)
                        && !self.forwarded_txs.lock().contains_key(&session_id)
                    {
                        return self.mgr.execute(db_name, session_id, sql, params, hint).await;
                    }
                }
            }
        }

        let session_key = self.local_session_key(session_id);
        let is_in_local_tx = self.leader_txs.lock().contains_key(&session_key);
        let is_in_fwd_tx = self.forwarded_txs.lock().contains_key(&session_id);
        let is_aborted_tx = self.aborted_tx_sessions.lock().contains(&session_key);

        if rustsql_engine::federated::is_federated_sql(sql) {
            let fed_cmd = rustsql_engine::federated::parse_federated_admin_sql(sql)?;
            if let Some(cmd) = fed_cmd {
                if cmd.is_read_only() || cmd.is_local_admin_op() {
                    self.ensure_read_consistency(session_id, sql).await?;
                    return self.mgr.execute(db_name, session_id, sql, params, hint).await;
                }
                if is_in_local_tx || is_in_fwd_tx {
                    return Err(RustSqlError::Protocol(
                        "cannot execute federated DDL inside an active transaction; COMMIT or ROLLBACK first"
                            .to_string(),
                    ));
                }
                if is_aborted_tx {
                    return Err(RustSqlError::Cluster(
                        "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                            .to_string(),
                    ));
                }
                return self
                    .dispatch_write(db_name, session_id, sql, params, hint)
                    .await;
            }
        }
        if parse_cluster_admin_sql(sql).is_some() || parse_db_admin_sql(sql).is_some() {
            if is_in_local_tx || is_in_fwd_tx {
                return Err(RustSqlError::Protocol(
                    "cannot execute CREATE/DROP DATABASE or ALTER CLUSTER inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            if is_aborted_tx {
                return Err(RustSqlError::Cluster(
                    "explicit transaction was aborted (leader change or timeout); issue ROLLBACK or BEGIN to continue"
                        .to_string(),
                ));
            }
            return self
                .dispatch_write(db_name, session_id, sql, params, hint)
                .await;
        }

        if is_in_local_tx {
            let reply = self
                .execute_write_on_leader(db_name, session_key, sql, params, hint, true, "", "")
                .await;
            if reply.committed_log_index > 0 {
                self.record_session_lsn(session_id, reply.committed_log_index);
            }
            return reply.result;
        }
        if is_aborted_tx {
            let reply = self.handle_aborted_local_tx(session_key, sql);
            if let Some(res) = reply {
                return res;
            }
            // Session issued `BEGIN` to start a clean transaction after abort; fall through to normal dispatch.
        }
        if is_in_fwd_tx {
            return self
                .forward_write_to_leader(db_name, session_id, sql, params, hint)
                .await;
        }

        match classify_sql_access(sql) {
            SqlAccess::ReadOnly => {
                // Ensure read consistency BEFORE looking up `db_name` so newly created databases
                // under Session/Linearizable read policies are visible locally.
                self.ensure_read_consistency(session_id, sql).await?;
                self.mgr.execute(db_name, session_id, sql, params, hint).await
            }
            SqlAccess::Forbidden(reason) => Err(RustSqlError::Permission(reason)),
            SqlAccess::AdminBulkLoad => Err(RustSqlError::Protocol(
                "server-side COPY FROM / LOAD DATA INFILE is only supported in standalone mode; use parameterized batch INSERT in cluster mode".to_string(),
            )),
            SqlAccess::AdminSecurity | SqlAccess::SessionAuth => Err(RustSqlError::Protocol(
                "security management and session authorization statements must be executed via authenticated session context".to_string(),
            )),
            SqlAccess::AdminFederated { .. } => {
                if let Ok(Some(cmd)) = rustsql_engine::federated::parse_federated_admin_sql(sql)
                    && cmd.is_local_admin_op()
                {
                    self.ensure_read_consistency(session_id, sql).await?;
                    return self.mgr.execute(db_name, session_id, sql, params, hint).await;
                }
                self.dispatch_write(db_name, session_id, sql, params, hint)
                    .await
            }
            SqlAccess::Write | SqlAccess::AdminDb { .. } | SqlAccess::AdminCluster => {
                self.dispatch_write(db_name, session_id, sql, params, hint)
                    .await
            }
        }
    }

    fn is_session_in_tx(&self, _db_name: &str, session_id: u64) -> bool {
        let session_key = self.local_session_key(session_id);
        self.leader_txs.lock().contains_key(&session_key)
            || self.forwarded_txs.lock().contains_key(&session_id)
    }

    async fn sync_read(&self, session_id: u64, sql: &str) -> Result<()> {
        self.ensure_read_consistency(session_id, sql).await
    }

    fn session_closed(&self, session_id: u64) {
        self.session_write_lsn.lock().remove(&session_id);
        let session_key = self.local_session_key(session_id);
        self.aborted_tx_sessions.lock().remove(&session_key);

        if let Some(tx) = self.leader_txs.lock().remove(&session_key)
            && let Ok(db) = self.mgr.get_db(&tx.db)
        {
            // Keep `_gate_guard` alive until the writer thread finishes rolling back `writer_sid`.
            tokio::spawn(async move {
                let _ = db.writer.force_rollback_tx(tx.writer_sid).await;
                drop(tx);
            });
        }

        if let Some(fwd) = self.forwarded_txs.lock().remove(&session_id) {
            let client = self.rpc_client.clone();
            tokio::spawn(async move {
                let _ = client
                    .call(
                        &fwd.leader_addr,
                        &ClusterRpcRequest::ForwardSessionClosed {
                            session: session_key,
                        },
                        Duration::from_secs(3),
                    )
                    .await;
            });
        }
    }

    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let tasks: Vec<tokio::task::JoinHandle<()>> = self.bg_tasks.lock().drain(..).collect();
        for mut h in tasks {
            if tokio::time::timeout(Duration::from_secs(2), &mut h)
                .await
                .is_err()
            {
                h.abort();
            }
        }
        self.abort_all_leader_txs().await;
        let _ = self.raft.shutdown().await;
        self.mgr.shutdown().await;
    }
}

/// Round-robin selector across sorted eligible Data-voter node IDs so an unreachable
/// lower-ID Data peer cannot starve healthy higher-ID peers during voter leadership yield.
fn select_next_yield_target(candidates: &[u64], last_tried: u64) -> Option<u64> {
    if candidates.is_empty() {
        return None;
    }
    candidates
        .iter()
        .copied()
        .find(|&id| id > last_tried)
        .or_else(|| candidates.first().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voter_yield_target_rotates_round_robin_past_dead_lower_id_peer() {
        let candidates = [1u64, 2, 4];
        let first = select_next_yield_target(&candidates, 0).unwrap();
        assert_eq!(first, 1);
        let second = select_next_yield_target(&candidates, first).unwrap();
        assert_eq!(second, 2);
        let third = select_next_yield_target(&candidates, second).unwrap();
        assert_eq!(third, 4);
        let wrapped = select_next_yield_target(&candidates, third).unwrap();
        assert_eq!(wrapped, 1);
        assert_eq!(select_next_yield_target(&[], 0), None);
    }
}
