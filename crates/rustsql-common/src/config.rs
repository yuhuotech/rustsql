use crate::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: TlsConfig,
    pub sqlite: SqliteConfig,
    pub columnar: ColumnarConfig,
    pub olap: OlapConfig,
    pub users: Vec<UserConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            tls: TlsConfig::default(),
            sqlite: SqliteConfig::default(),
            columnar: ColumnarConfig::default(),
            olap: OlapConfig::default(),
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
        if self.server.native_listen.is_empty() && self.server.mysql_listen.is_empty() {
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
        Ok(())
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
            spill_dir: PathBuf::from("./data/.spill"),
            min_rows_for_olap: 5000,
        }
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
