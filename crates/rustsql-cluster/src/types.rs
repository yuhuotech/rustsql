use rustsql_common::{ClusterRole, QueryParams, QueryResult, Result};
use rustsql_engine::DeterministicSqlItem;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Metadata stored inside OpenRaft membership for each node in the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterNodeMeta {
    pub addr: String,
    #[serde(default)]
    pub role: ClusterRole,
}

impl ClusterNodeMeta {
    pub fn new(addr: impl Into<String>, role: ClusterRole) -> Self {
        Self {
            addr: addr.into(),
            role,
        }
    }
}

impl fmt::Display for ClusterNodeMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.addr, self.role.as_str())
    }
}

/// Replicated command persisted in the Raft log and applied deterministically across all nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterCommand {
    /// Auto-commit SQL write, DDL, VACUUM, PRAGMA, or multi-statement script.
    ExecSql {
        db: String,
        item: DeterministicSqlItem,
    },
    /// Committed interactive explicit transaction replayed atomically.
    ExecTx {
        db: String,
        steps: Vec<DeterministicSqlItem>,
    },
    /// Cluster-wide `CREATE DATABASE`.
    CreateDatabase {
        name: String,
        if_not_exists: bool,
    },
    /// Cluster-wide `DROP DATABASE`.
    DropDatabase {
        name: String,
        if_exists: bool,
    },
    /// Cluster-wide security governance mutation (`CREATE/ALTER/DROP USER/ROLE/POLICY`,
    /// `GRANT/REVOKE`, `SET/DROP USER ATTRIBUTE`) applied atomically to `.security/security.db`.
    ExecSecurityAdmin {
        default_db: String,
        sql: String,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide deterministic cleanup of orphan governance grants/policies whose target
    /// databases, tables/views, or columns no longer exist at this Raft log index.
    PurgeOrphanSecurityPolicies {
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide `CREATE DATABASE ... TYPE DORIS_CACHE WITH (...)`.
    CreateFederatedDatabase {
        name: String,
        if_not_exists: bool,
        options_json: String,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide `ALTER DATABASE <db> SET (...)` for a federated database.
    AlterFederatedDatabase {
        db: String,
        kv: BTreeMap<String, String>,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide deterministic `ADD TABLE` applying Leader-fetched Doris schema & partitions.
    UpsertFederatedTable {
        db: String,
        if_not_exists: bool,
        entry_json: String,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide `ALTER DATABASE <db> ALTER TABLE <local> SET (...)`.
    AlterFederatedTable {
        db: String,
        local_table: String,
        kv: BTreeMap<String, String>,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Cluster-wide `ALTER DATABASE <db> DROP TABLE [IF EXISTS] <local>`.
    DropFederatedTable {
        db: String,
        local_table: String,
        if_exists: bool,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    /// Barrier / no-op entry.
    Noop,
}

impl ClusterCommand {
    pub fn exec_sql(
        db: String,
        sql: String,
        params: QueryParams,
        wall_time_ms: i64,
        rng_seed: u64,
    ) -> Self {
        Self::ExecSql {
            db,
            item: DeterministicSqlItem {
                sql,
                params,
                wall_time_ms,
                rng_seed,
            },
        }
    }
}

impl fmt::Display for ClusterCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExecSql { db, .. } => write!(f, "ExecSql(db={db})"),
            Self::ExecTx { db, steps } => write!(f, "ExecTx(db={db}, steps={})", steps.len()),
            Self::CreateDatabase { name, .. } => write!(f, "CreateDatabase({name})"),
            Self::DropDatabase { name, .. } => write!(f, "DropDatabase({name})"),
            Self::ExecSecurityAdmin { default_db, .. } => {
                write!(f, "ExecSecurityAdmin(db={default_db})")
            }
            Self::PurgeOrphanSecurityPolicies { .. } => write!(f, "PurgeOrphanSecurityPolicies"),
            Self::CreateFederatedDatabase { name, .. } => {
                write!(f, "CreateFederatedDatabase({name})")
            }
            Self::AlterFederatedDatabase { db, .. } => write!(f, "AlterFederatedDatabase({db})"),
            Self::UpsertFederatedTable { db, .. } => write!(f, "UpsertFederatedTable({db})"),
            Self::AlterFederatedTable {
                db, local_table, ..
            } => write!(f, "AlterFederatedTable({db}.{local_table})"),
            Self::DropFederatedTable {
                db, local_table, ..
            } => write!(f, "DropFederatedTable({db}.{local_table})"),
            Self::Noop => write!(f, "Noop"),
        }
    }
}

/// Application response returned from `RaftStateMachine::apply` to `Raft::client_write`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterResponse {
    pub result: Result<QueryResult>,
    pub log_index: u64,
}

openraft::declare_raft_types!(
    pub TypeConfig:
        D = ClusterCommand,
        R = ClusterResponse,
        NodeId = u64,
        Node = ClusterNodeMeta,
);

pub type RustSqlRaft = openraft::Raft<TypeConfig, crate::state_machine::RustSqlStateMachine>;
