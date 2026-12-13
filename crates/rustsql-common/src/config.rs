use crate::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub tls: TlsConfig,
    pub sqlite: SqliteConfig,
    pub columnar: ColumnarConfig,
    pub olap: OlapConfig,
    pub cdc: CdcConfig,
    pub cluster: ClusterConfig,
    pub users: Vec<UserConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            logging: LoggingConfig::default(),
            tls: TlsConfig::default(),
            sqlite: SqliteConfig::default(),
            columnar: ColumnarConfig::default(),
            olap: OlapConfig::default(),
            cdc: CdcConfig::default(),
            cluster: ClusterConfig::default(),
            users: vec![UserConfig {
                username: "root".to_string(),
                password_hash: "plain:root".to_string(),
                role: UserRole::Admin,
                databases: vec!["*".to_string()],
            }],
        }
    }
}

impl Config {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .map_err(|e| RustSqlError::Config(format!("failed to read config: {e}")))?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| RustSqlError::Config(format!("invalid TOML config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let voter_only = self.cluster.enabled && self.cluster.role == ClusterRole::Voter;
        if !voter_only
            && self.server.native_listen.is_empty()
            && self.server.mysql_listen.is_empty()
        {
            return Err(RustSqlError::Config(
                "at least one of server.native_listen or server.mysql_listen must be set"
                    .to_string(),
            ));
        }
        if self.server.max_connections == 0 || self.server.max_connections > u32::MAX as usize {
            return Err(RustSqlError::Config(
                "server.max_connections must be in 1..=4294967295".to_string(),
            ));
        }
        let default_db = self.server.default_database.as_str();
        if default_db.is_empty()
            || default_db.len() > 64
            || default_db != default_db.trim()
            || !default_db
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(RustSqlError::Config(format!(
                "invalid server.default_database '{}'",
                self.server.default_database
            )));
        }
        if self.sqlite.read_pool_size == 0 {
            return Err(RustSqlError::Config(
                "sqlite.read_pool_size must be >= 1".to_string(),
            ));
        }
        if self.sqlite.group_commit_max_batch == 0 {
            return Err(RustSqlError::Config(
                "sqlite.group_commit_max_batch must be >= 1".to_string(),
            ));
        }
        if !matches!(
            self.sqlite.synchronous.to_ascii_uppercase().as_str(),
            "OFF" | "NORMAL" | "FULL" | "EXTRA"
        ) {
            return Err(RustSqlError::Config(format!(
                "invalid sqlite.synchronous '{}': expected OFF, NORMAL, FULL, or EXTRA",
                self.sqlite.synchronous
            )));
        }
        if self.columnar.flush_max_rows == 0 {
            return Err(RustSqlError::Config(
                "columnar.flush_max_rows must be >= 1".to_string(),
            ));
        }
        if self.columnar.flush_interval_ms == 0 {
            return Err(RustSqlError::Config(
                "columnar.flush_interval_ms must be >= 1".to_string(),
            ));
        }
        if self.columnar.compact_min_segments == 0 {
            return Err(RustSqlError::Config(
                "columnar.compact_min_segments must be >= 1".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.columnar.compact_delete_ratio)
            || self.columnar.compact_delete_ratio <= 0.0
        {
            return Err(RustSqlError::Config(
                "columnar.compact_delete_ratio must be in (0.0, 1.0]".to_string(),
            ));
        }
        if !matches!(
            self.columnar.compression.to_ascii_lowercase().as_str(),
            "zstd" | "lz4" | "snappy" | "none" | "uncompressed"
        ) {
            return Err(RustSqlError::Config(format!(
                "invalid columnar.compression '{}': expected zstd, lz4, snappy, or none",
                self.columnar.compression
            )));
        }
        if self.tls.enabled && (self.tls.cert_path.is_empty() || self.tls.key_path.is_empty()) {
            return Err(RustSqlError::Config(
                "tls.cert_path and tls.key_path are required when tls.enabled = true".to_string(),
            ));
        }
        if self.users.is_empty() {
            return Err(RustSqlError::Config(
                "at least one [[users]] entry is required".to_string(),
            ));
        }
        let mut seen_users = std::collections::HashSet::with_capacity(self.users.len());
        for u in &self.users {
            if u.username.trim().is_empty() || u.username != u.username.trim() {
                return Err(RustSqlError::Config(format!(
                    "invalid username '{}': must be non-empty without surrounding whitespace",
                    u.username
                )));
            }
            if !seen_users.insert(u.username.as_str()) {
                return Err(RustSqlError::Config(format!(
                    "duplicate user '{}' in configuration",
                    u.username
                )));
            }
            crate::auth::validate_password_hash(&u.password_hash)?;
        }
        self.logging.validate()?;
        self.cdc.validate()?;
        self.cluster.validate()?;
        Ok(())
    }

    /// Return an effective runtime config where voting-only cluster nodes automatically
    /// disable columnar storage and trim memory caches to keep low-spec witness machines lean.
    pub fn effective_runtime_config(&self) -> Self {
        let mut cfg = self.clone();
        if cfg.cluster.enabled && cfg.cluster.role == ClusterRole::Voter {
            cfg.columnar.enabled = false;
            cfg.cdc.enabled = false;
            cfg.sqlite.read_pool_size = 1;
            cfg.sqlite.mmap_size_mb = cfg.sqlite.mmap_size_mb.min(64);
            cfg.sqlite.cache_size_kb = cfg.sqlite.cache_size_kb.min(8192);
            cfg.olap.memory_limit_mb = cfg.olap.memory_limit_mb.min(256);
        }
        cfg
    }

    pub fn find_user(&self, username: &str) -> Option<&UserConfig> {
        self.users.iter().find(|u| u.username == username)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub native_listen: String,
    pub mysql_listen: String,
    pub max_connections: usize,
    pub slow_query_ms: u64,
    pub default_database: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            // Safe loopback defaults when starting without an explicit config file
            native_listen: "127.0.0.1:6330".to_string(),
            mysql_listen: "127.0.0.1:3307".to_string(),
            max_connections: 2000,
            slow_query_ms: 200,
            default_database: "default".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// Directory where split daily log files (`rustsql.log`, `slow.log`, `error.log`) are written.
    /// When empty (default), logs are written only to stdout.
    pub dir: PathBuf,
    /// Log level or `EnvFilter` directive (`trace`, `debug`, `info`, `warn`, `error`).
    /// Overridden by the `RUST_LOG` environment variable when set.
    pub level: String,
    /// Mirror server logs to stdout even when `dir` is configured.
    pub stdout: bool,
    /// Number of days to retain rotated daily log files (`0` = keep indefinitely).
    pub retention_days: u32,
    /// Maximum SQL length recorded in `slow.log` and `error.log` before truncation.
    pub max_sql_len: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            level: "info".to_string(),
            stdout: true,
            retention_days: 14,
            max_sql_len: 4096,
        }
    }
}

impl LoggingConfig {
    pub fn validate(&self) -> Result<()> {
        let lvl = self.level.trim();
        if lvl.is_empty() || lvl.contains(['\n', '\r', '\0']) {
            return Err(RustSqlError::Config(format!(
                "invalid logging.level '{}': must be a non-empty level or filter directive",
                self.level
            )));
        }
        if self.max_sql_len < 64 {
            return Err(RustSqlError::Config(
                "logging.max_sql_len must be >= 64".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SqliteConfig {
    pub read_pool_size: usize,
    pub synchronous: String,
    pub mmap_size_mb: u64,
    pub cache_size_kb: i64,
    pub group_commit_max_batch: usize,
    pub group_commit_max_wait_us: u64,
    pub tx_timeout_ms: u64,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            read_pool_size: 8,
            synchronous: "NORMAL".to_string(),
            mmap_size_mb: 1024,
            cache_size_kb: 65536,
            group_commit_max_batch: 128,
            group_commit_max_wait_us: 2000,
            tx_timeout_ms: 30000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ColumnarConfig {
    pub enabled: bool,
    pub flush_max_rows: usize,
    pub flush_interval_ms: u64,
    pub compression: String,
    pub compact_min_segments: usize,
    pub compact_delete_ratio: f64,
    pub cache_memory_mb: u64,
}

impl Default for ColumnarConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            flush_max_rows: 65536,
            flush_interval_ms: 2000,
            compression: "zstd".to_string(),
            compact_min_segments: 8,
            compact_delete_ratio: 0.20,
            cache_memory_mb: 2048,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OlapConfig {
    pub worker_threads: usize,
    pub memory_limit_mb: u64,
    pub spill_dir: PathBuf,
    pub min_rows_for_olap: u64,
}

impl Default for OlapConfig {
    fn default() -> Self {
        Self {
            worker_threads: 0,
            memory_limit_mb: 4096,
            spill_dir: PathBuf::new(),
            min_rows_for_olap: 5000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CdcConfig {
    /// Enable transactional row-level CDC changelog capture (default: false for zero overhead).
    pub enabled: bool,
    /// Retention window in seconds for committed CDC events (default: 72 hours).
    pub retention_secs: u64,
    /// Maximum number of CDC events retained per database before oldest rows are pruned.
    pub max_events: u64,
    /// Interval in seconds between background retention prune sweeps.
    pub prune_interval_secs: u64,
}

impl Default for CdcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_secs: 72 * 3600,
            max_events: 1_000_000,
            prune_interval_secs: 60,
        }
    }
}

impl CdcConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.retention_secs < 60 {
            return Err(RustSqlError::Config(
                "cdc.retention_secs must be >= 60 when cdc.enabled = true".to_string(),
            ));
        }
        if self.max_events < 100 {
            return Err(RustSqlError::Config(
                "cdc.max_events must be >= 100 when cdc.enabled = true".to_string(),
            ));
        }
        if self.prune_interval_secs == 0 {
            return Err(RustSqlError::Config(
                "cdc.prune_interval_secs must be >= 1 when cdc.enabled = true".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    Admin,
    ReadWrite,
    ReadOnly,
}

impl UserRole {
    pub fn can_write(self) -> bool {
        matches!(self, Self::Admin | Self::ReadWrite)
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConfig {
    pub username: String,
    pub password_hash: String,
    pub role: UserRole,
    pub databases: Vec<String>,
}

impl UserConfig {
    pub fn can_access_db(&self, db: &str) -> bool {
        let target = db.trim();
        self.databases.iter().any(|d| {
            let dt = d.trim();
            dt == "*" || dt.eq_ignore_ascii_case(target)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRole {
    /// Full HTAP data node (SQLite + Parquet columnar + DataFusion OLAP + client traffic).
    #[default]
    Data,
    /// Lightweight voting witness node (columnar disabled, Raft voting & row-store WAL only).
    Voter,
}

impl ClusterRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Voter => "voter",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadConsistency {
    /// Read-your-writes within a session (waits briefly for follower apply if needed, else 0ms local read).
    #[default]
    Session,
    /// Always read locally without waiting (lowest latency, eventual consistency on followers).
    Local,
    /// Quorum-confirmed linearizable read (ReadIndex on leader).
    Linearizable,
}

impl ReadConsistency {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Local => "local",
            Self::Linearizable => "linearizable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPeerConfig {
    pub id: u64,
    pub addr: String,
    #[serde(default)]
    pub role: ClusterRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub node_id: u64,
    pub role: ClusterRole,
    pub listen: String,
    pub advertise_addr: String,
    pub bootstrap: bool,
    pub auth_secret: String,
    pub read_consistency: ReadConsistency,
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub snapshot_logs_since_last: u64,
    pub max_in_snapshot_log_to_keep: u64,
    pub forward_timeout_ms: u64,
    pub sync_read_timeout_ms: u64,
    pub peers: Vec<ClusterPeerConfig>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: 1,
            role: ClusterRole::Data,
            listen: "0.0.0.0:6331".to_string(),
            advertise_addr: "127.0.0.1:6331".to_string(),
            bootstrap: false,
            auth_secret: String::new(),
            read_consistency: ReadConsistency::Session,
            heartbeat_interval_ms: 120,
            election_timeout_min_ms: 0,
            election_timeout_max_ms: 0,
            snapshot_logs_since_last: 2000,
            max_in_snapshot_log_to_keep: 500,
            forward_timeout_ms: 15_000,
            sync_read_timeout_ms: 5_000,
            peers: Vec::new(),
        }
    }
}

impl ClusterConfig {
    pub fn effective_election_timeouts_ms(&self) -> (u64, u64) {
        if self.election_timeout_min_ms > 0 && self.election_timeout_max_ms > 0 {
            return (self.election_timeout_min_ms, self.election_timeout_max_ms);
        }
        match self.role {
            ClusterRole::Data => (350, 700),
            ClusterRole::Voter => (1200, 2000),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.node_id == 0 {
            return Err(RustSqlError::Config(
                "cluster.node_id must be >= 1".to_string(),
            ));
        }
        if self.listen.trim().is_empty() {
            return Err(RustSqlError::Config(
                "cluster.listen must be set when cluster.enabled = true".to_string(),
            ));
        }
        if self.advertise_addr.trim().is_empty() {
            return Err(RustSqlError::Config(
                "cluster.advertise_addr must be set when cluster.enabled = true".to_string(),
            ));
        }
        if self.heartbeat_interval_ms < 20 {
            return Err(RustSqlError::Config(
                "cluster.heartbeat_interval_ms must be >= 20".to_string(),
            ));
        }
        if (self.election_timeout_min_ms > 0) != (self.election_timeout_max_ms > 0) {
            return Err(RustSqlError::Config(
                "cluster.election_timeout_min_ms and cluster.election_timeout_max_ms must both be set or both be 0 (auto)"
                    .to_string(),
            ));
        }
        let (min_e, max_e) = self.effective_election_timeouts_ms();
        if min_e <= self.heartbeat_interval_ms || max_e <= min_e {
            return Err(RustSqlError::Config(format!(
                "invalid cluster election timeouts: heartbeat={}ms, min={}ms, max={}ms",
                self.heartbeat_interval_ms, min_e, max_e
            )));
        }
        let mut seen_ids = std::collections::HashSet::new();
        for p in &self.peers {
            if p.id == 0 {
                return Err(RustSqlError::Config(
                    "cluster.peers[].id must be >= 1".to_string(),
                ));
            }
            if p.addr.trim().is_empty() {
                return Err(RustSqlError::Config(format!(
                    "cluster.peers[id={}].addr must not be empty",
                    p.id
                )));
            }
            if !seen_ids.insert(p.id) {
                return Err(RustSqlError::Config(format!(
                    "duplicate peer id {} in cluster.peers",
                    p.id
                )));
            }
            if p.id == self.node_id {
                if p.role != self.role {
                    return Err(RustSqlError::Config(format!(
                        "cluster.peers entry for local node_id {} has role '{}', conflicting with cluster.role '{}'",
                        self.node_id,
                        p.role.as_str(),
                        self.role.as_str()
                    )));
                }
                if p.addr.trim() != self.advertise_addr.trim() {
                    return Err(RustSqlError::Config(format!(
                        "cluster.peers entry for local node_id {} has addr '{}', conflicting with cluster.advertise_addr '{}'",
                        self.node_id,
                        p.addr.trim(),
                        self.advertise_addr.trim()
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_config_rejects_half_configured_election_timeout_and_mismatched_self_peer() {
        let mut cfg = ClusterConfig {
            enabled: true,
            node_id: 1,
            role: ClusterRole::Data,
            listen: "127.0.0.1:6331".to_string(),
            advertise_addr: "127.0.0.1:6331".to_string(),
            ..Default::default()
        };

        // Half-configured election timeout (min set, max = 0) must be rejected instead of silently falling back.
        cfg.election_timeout_min_ms = 500;
        cfg.election_timeout_max_ms = 0;
        assert!(
            cfg.validate().is_err(),
            "half-configured election_timeout_min_ms without max must fail validation"
        );

        cfg.election_timeout_min_ms = 0;
        cfg.election_timeout_max_ms = 900;
        assert!(
            cfg.validate().is_err(),
            "half-configured election_timeout_max_ms without min must fail validation"
        );

        cfg.election_timeout_min_ms = 0;
        cfg.election_timeout_max_ms = 0;

        // Self entry in peers with mismatched role must fail validation.
        cfg.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:6331".to_string(),
            role: ClusterRole::Voter,
        }];
        assert!(
            cfg.validate().is_err(),
            "peers entry for self node_id with mismatched role must fail validation"
        );

        // Self entry in peers with mismatched advertise_addr must fail validation.
        cfg.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:9999".to_string(),
            role: ClusterRole::Data,
        }];
        assert!(
            cfg.validate().is_err(),
            "peers entry for self node_id with mismatched advertise_addr must fail validation"
        );

        // Matching self entry succeeds.
        cfg.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:6331".to_string(),
            role: ClusterRole::Data,
        }];
        cfg.validate().unwrap();
    }

    #[test]
    fn logging_config_defaults_toml_parsing_and_validation() {
        let mut cfg = Config::default();
        assert!(cfg.logging.dir.as_os_str().is_empty());
        assert_eq!(cfg.logging.level, "info");
        assert!(cfg.logging.stdout);
        assert_eq!(cfg.logging.retention_days, 14);
        assert_eq!(cfg.logging.max_sql_len, 4096);
        cfg.validate().unwrap();

        cfg.logging.level = "   ".to_string();
        assert!(cfg.validate().is_err());

        cfg.logging.level = "debug".to_string();
        cfg.logging.max_sql_len = 32;
        assert!(cfg.validate().is_err());

        let parsed: Config = toml::from_str(
            r#"
            [logging]
            dir = "/var/log/rustsql"
            level = "warn"
            stdout = false
            retention_days = 30
            max_sql_len = 2048
            "#,
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.logging.dir, PathBuf::from("/var/log/rustsql"));
        assert_eq!(parsed.logging.level, "warn");
        assert!(!parsed.logging.stdout);
        assert_eq!(parsed.logging.retention_days, 30);
        assert_eq!(parsed.logging.max_sql_len, 2048);
    }
}
