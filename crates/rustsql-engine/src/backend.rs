use crate::DatabaseManager;
use crate::security::SessionAuthContext;
use async_trait::async_trait;
use rustsql_common::{EngineHint, QueryParams, QueryResult, Result};
use std::sync::Arc;

/// Unified execution backend implemented by both Standalone (`DatabaseManager`)
/// and OpenRaft Cluster (`ClusterCoordinator`).
///
/// Protocol layers (`rustsql-server`, `rustsql-mysql`) interact exclusively through
/// this trait so single-node and cluster modes share 100% of protocol/session code.
#[async_trait]
pub trait QueryBackend: Send + Sync + 'static {
    /// Local `DatabaseManager` used for config, RBAC user lookup, metadata introspection,
    /// `PREPARE` schema validation, and `DumpDb` backup streaming.
    fn local_manager(&self) -> &Arc<DatabaseManager>;

    /// Execute SQL in the context of `(db_name, session_id)` without fine-grained user governance.
    async fn execute(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult>;

    /// Execute SQL in the context of `(db_name, session_id, auth)` enforcing table/row/column
    /// governance, view OLAP expansion, dynamic security admin DDL, and session functions.
    async fn execute_for_user(
        &self,
        db_name: &str,
        session_id: u64,
        _auth: &SessionAuthContext,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.execute(db_name, session_id, sql, params, hint).await
    }

    /// Enforce configured read consistency (and any `/*+ CONSISTENCY(...) */` SQL hint)
    /// before reading directly from `local_manager()` (e.g. `PREPARE`, `DumpDb`, `USE`,
    /// or MySQL metadata introspection). No-op in standalone mode.
    async fn sync_read(&self, _session_id: u64, _sql: &str) -> Result<()> {
        Ok(())
    }

    /// Whether `session_id` currently owns an open explicit transaction on `db_name`
    /// (locally on this node or proxied to the cluster Leader).
    fn is_session_in_tx(&self, db_name: &str, session_id: u64) -> bool;

    /// Clean up transaction ownership and session state when a client disconnects.
    fn session_closed(&self, session_id: u64);

    /// Gracefully flush and stop the backend.
    async fn shutdown(&self);
}

/// Zero-overhead standalone wrapper around `Arc<DatabaseManager>`.
pub struct StandaloneBackend {
    mgr: Arc<DatabaseManager>,
}

impl StandaloneBackend {
    pub fn new(mgr: Arc<DatabaseManager>) -> Arc<Self> {
        Arc::new(Self { mgr })
    }
}

#[async_trait]
impl QueryBackend for StandaloneBackend {
    fn local_manager(&self) -> &Arc<DatabaseManager> {
        &self.mgr
    }

    async fn execute(
        &self,
        db_name: &str,
        session_id: u64,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.mgr
            .execute(db_name, session_id, sql, params, hint)
            .await
    }

    async fn execute_for_user(
        &self,
        db_name: &str,
        session_id: u64,
        auth: &SessionAuthContext,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.mgr
            .execute_for_user(db_name, session_id, auth, sql, params, hint)
            .await
    }

    fn is_session_in_tx(&self, db_name: &str, session_id: u64) -> bool {
        self.mgr.is_session_in_tx(db_name, session_id)
    }

    fn session_closed(&self, session_id: u64) {
        self.mgr.session_closed(session_id);
    }

    async fn shutdown(&self) {
        self.mgr.shutdown().await;
    }
}
