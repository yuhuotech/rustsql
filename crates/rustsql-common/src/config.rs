use crate::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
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
    pub upstreams: Vec<UpstreamConfig>,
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
            upstreams: Vec::new(),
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
        let mut seen_upstreams = HashSet::with_capacity(self.upstreams.len());
        for up in &self.upstreams {
            up.validate()?;
            let key = up.name.to_ascii_lowercase();
            if !seen_upstreams.insert(key) {
                return Err(RustSqlError::Config(format!(
                    "duplicate upstream '{}' in configuration",
                    up.name
                )));
            }
        }
        Ok(())
    }

    /// Return an effective runtime config where voting-only cluster nodes automatically
    /// disable columnar storage and trim memory caches to keep low-spec witness machines lean.
    pub fn effective_runtime_config(&self) -> Self {
        let mut cfg = self.clone();
        if cfg.cluster.enabled && cfg.cluster.role == ClusterRole::Voter {
            cfg.columnar.enabled = false;
            cfg.cdc.enabled = false;
            cfg.cdc.databases.clear();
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

    pub fn find_upstream(&self, name: &str) -> Option<&UpstreamConfig> {
        self.upstreams
            .iter()
            .find(|u| u.name.eq_ignore_ascii_case(name.trim()))
    }
}

/// Validate that an `env:` secret reference names a non-empty environment variable.
fn validate_secret_ref(raw: &str, field: &str) -> Result<()> {
    if let Some(var_name) = raw.strip_prefix("env:")
        && var_name.trim().is_empty()
    {
        return Err(RustSqlError::Config(format!(
            "{field} has invalid 'env:' secret reference with empty variable name"
        )));
    }
    Ok(())
}

/// Resolve a secret string from config; values prefixed with `env:` read the named environment variable.
pub fn resolve_secret_value(raw: &str) -> Result<String> {
    if let Some(var_name) = raw.strip_prefix("env:") {
        let key = var_name.trim();
        if key.is_empty() {
            return Err(RustSqlError::Config(
                "invalid env: secret reference with empty variable name".to_string(),
            ));
        }
        std::env::var(key).map_err(|_| {
            RustSqlError::Config(format!(
                "environment variable '{key}' referenced by config is not set"
            ))
        })
    } else {
        Ok(raw.to_string())
    }
}

/// Optional COS/S3 export settings for fast BE-parallel Doris `EXPORT TABLE ... FORMAT AS PARQUET`.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CosExportConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
}

impl std::fmt::Debug for CosExportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosExportConfig")
            .field("enabled", &self.enabled)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field(
                "access_key",
                if self.access_key.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field(
                "secret_key",
                if self.secret_key.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

impl CosExportConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let ep = self.endpoint.trim();
        if ep.is_empty() {
            return Err(RustSqlError::Config(
                "upstreams[].cos_export.endpoint is required when enabled = true".to_string(),
            ));
        }
        let lower_ep = ep.to_ascii_lowercase();
        let after_scheme = lower_ep
            .strip_prefix("https://")
            .or_else(|| lower_ep.strip_prefix("http://"));
        if after_scheme
            .map(|rest| rest.split('/').next().unwrap_or("").trim().is_empty())
            .unwrap_or(true)
        {
            return Err(RustSqlError::Config(format!(
                "upstreams[].cos_export.endpoint '{ep}' must be a valid http:// or https:// URL"
            )));
        }
        if self.region.trim().is_empty() {
            return Err(RustSqlError::Config(
                "upstreams[].cos_export.region is required when enabled = true".to_string(),
            ));
        }
        if self.bucket.trim().is_empty() {
            return Err(RustSqlError::Config(
                "upstreams[].cos_export.bucket is required when enabled = true".to_string(),
            ));
        }
        if self.access_key.trim().is_empty() || self.secret_key.trim().is_empty() {
            return Err(RustSqlError::Config(
                "upstreams[].cos_export.access_key and secret_key are required when enabled = true"
                    .to_string(),
            ));
        }
        validate_secret_ref(&self.access_key, "upstreams[].cos_export.access_key")?;
        validate_secret_ref(&self.secret_key, "upstreams[].cos_export.secret_key")?;
        Ok(())
    }
}

/// Named read-only upstream data source referenced by `CREATE DATABASE <db> TYPE DORIS_CACHE`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpstreamConfig {
    pub name: String,
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub tls: bool,
    pub connect_timeout_ms: u64,
    pub query_timeout_ms: u64,
    pub max_pool_size: usize,
    pub cos_export: CosExportConfig,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: "doris".to_string(),
            host: String::new(),
            port: 9030,
            username: String::new(),
            password: String::new(),
            tls: false,
            connect_timeout_ms: 5000,
            query_timeout_ms: 30_000,
            max_pool_size: 16,
            cos_export: CosExportConfig::default(),
        }
    }
}

impl std::fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password",
                if self.password.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field("tls", &self.tls)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("query_timeout_ms", &self.query_timeout_ms)
            .field("max_pool_size", &self.max_pool_size)
            .field("cos_export", &self.cos_export)
            .finish()
    }
}

impl UpstreamConfig {
    pub fn validate(&self) -> Result<()> {
        let name = self.name.as_str();
        if name.is_empty()
            || name.len() > 64
            || name != name.trim()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(RustSqlError::Config(format!(
                "invalid upstream name '{}': must be 1..=64 ASCII alphanumeric, '_', or '-'",
                self.name
            )));
        }
        if !self.kind.eq_ignore_ascii_case("doris") {
            return Err(RustSqlError::Config(format!(
                "unsupported upstream kind '{}' for '{}': only 'doris' is supported",
                self.kind, self.name
            )));
        }
        if self.host.trim().is_empty() {
            return Err(RustSqlError::Config(format!(
                "upstream '{}' requires non-empty host",
                self.name
            )));
        }
        if self.port == 0 {
            return Err(RustSqlError::Config(format!(
                "upstream '{}' requires port > 0",
                self.name
            )));
        }
        if self.max_pool_size == 0 {
            return Err(RustSqlError::Config(format!(
                "upstream '{}' requires max_pool_size >= 1",
                self.name
            )));
        }
        if self.connect_timeout_ms < 100 || self.query_timeout_ms < 100 {
            return Err(RustSqlError::Config(format!(
                "upstream '{}' timeouts must be >= 100ms",
                self.name
            )));
        }
        validate_secret_ref(&self.password, &format!("upstream '{}'.password", self.name))?;
        self.cos_export.validate()?;
        Ok(())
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

pub const MAX_LOGGING_RETENTION_DAYS: u32 = 36_500;

impl LoggingConfig {
    pub fn validate(&self) -> Result<()> {
        let lvl = self.level.trim();
        if lvl.is_empty() || lvl.contains(['\n', '\r', '\0']) {
            return Err(RustSqlError::Config(format!(
                "invalid logging.level '{}': must be a non-empty level or filter directive",
                self.level
            )));
        }
        if self.retention_days > MAX_LOGGING_RETENTION_DAYS {
            return Err(RustSqlError::Config(format!(
                "logging.retention_days must be <= {MAX_LOGGING_RETENTION_DAYS} (0 = keep indefinitely)"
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

pub const DEFAULT_CDC_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
pub const MIN_CDC_MAX_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_CDC_COMPRESSION_LEVEL: i32 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CdcDatabaseConfig {
    /// Override CDC enablement for this specific database.
    pub enabled: Option<bool>,
    /// Override retention window in seconds for this database.
    pub retention_secs: Option<u64>,
    /// Override event count cap for this database (`0` disables count-based pruning).
    pub max_events: Option<u64>,
    /// Override on-disk byte cap for this database (`0` disables byte-based pruning).
    pub max_bytes: Option<u64>,
    /// Override background zstd compression of sealed binlog segments.
    pub compress_sealed: Option<bool>,
    /// Override zstd compression level (`1..=19`).
    pub compression_level: Option<i32>,
    /// Override background prune sweep interval in seconds.
    pub prune_interval_secs: Option<u64>,
    /// Override table allow-list (empty = all tables). Supports `*` wildcards (case-insensitive).
    pub include_tables: Option<Vec<String>>,
    /// Override table deny-list (takes precedence over `include_tables`). Supports `*` wildcards.
    pub exclude_tables: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CdcConfig {
    /// Enable transactional row-level CDC changelog capture (default: false for zero overhead).
    pub enabled: bool,
    /// Retention window in seconds for committed CDC events (default: 72 hours).
    pub retention_secs: u64,
    /// Optional maximum number of CDC events retained per database (`0` disables count-based
    /// pruning so retention is governed by `retention_secs` + `max_bytes`).
    pub max_events: u64,
    /// Maximum on-disk bytes for CDC binlog segments per database (default: 10 GiB; `0` = unlimited).
    /// When exceeded, oldest sealed segments are pruned first regardless of `retention_secs`.
    pub max_bytes: u64,
    /// Asynchronously compress sealed binlog segments into seekable zstd frames (default: true).
    pub compress_sealed: bool,
    /// Zstd compression level for sealed segments (`1..=19`, default: 3).
    pub compression_level: i32,
    /// Interval in seconds between background retention prune sweeps.
    pub prune_interval_secs: u64,
    /// Optional global table allow-list (empty = all tables). Supports `*` wildcards (case-insensitive).
    pub include_tables: Vec<String>,
    /// Optional global table deny-list (takes precedence over `include_tables`). Supports `*` wildcards.
    pub exclude_tables: Vec<String>,
    /// Per-database overrides keyed by database name (`[cdc.databases.<db>]`).
    pub databases: BTreeMap<String, CdcDatabaseConfig>,
}

impl Default for CdcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_secs: 72 * 3600,
            max_events: 0,
            max_bytes: DEFAULT_CDC_MAX_BYTES,
            compress_sealed: true,
            compression_level: DEFAULT_CDC_COMPRESSION_LEVEL,
            prune_interval_secs: 60,
            include_tables: Vec::new(),
            exclude_tables: Vec::new(),
            databases: BTreeMap::new(),
        }
    }
}

/// Resolved concrete CDC configuration for a single database after applying `[cdc.databases.<db>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveCdcConfig {
    pub enabled: bool,
    pub retention_secs: u64,
    pub max_events: u64,
    pub max_bytes: u64,
    pub compress_sealed: bool,
    pub compression_level: i32,
    pub prune_interval_secs: u64,
    pub include_tables: Vec<String>,
    pub exclude_tables: Vec<String>,
}

impl EffectiveCdcConfig {
    pub fn table_filter(&self) -> CdcTableFilter {
        CdcTableFilter::new(&self.include_tables, &self.exclude_tables)
    }

    fn validate_for(&self, scope: &str) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.retention_secs < 60 {
            return Err(RustSqlError::Config(format!(
                "{scope}.retention_secs must be >= 60 when enabled = true"
            )));
        }
        if self.max_events != 0 && self.max_events < 100 {
            return Err(RustSqlError::Config(format!(
                "{scope}.max_events must be 0 (unlimited) or >= 100 when enabled = true"
            )));
        }
        if self.max_bytes != 0 && self.max_bytes < MIN_CDC_MAX_BYTES {
            return Err(RustSqlError::Config(format!(
                "{scope}.max_bytes must be 0 (unlimited) or >= {MIN_CDC_MAX_BYTES} (1 MiB) when enabled = true"
            )));
        }
        if !(1..=19).contains(&self.compression_level) {
            return Err(RustSqlError::Config(format!(
                "{scope}.compression_level must be in 1..=19 when enabled = true"
            )));
        }
        if self.prune_interval_secs == 0 {
            return Err(RustSqlError::Config(format!(
                "{scope}.prune_interval_secs must be >= 1 when enabled = true"
            )));
        }
        for pat in &self.include_tables {
            if pat.trim().is_empty() {
                return Err(RustSqlError::Config(format!(
                    "{scope}.include_tables entries must not be empty"
                )));
            }
        }
        for pat in &self.exclude_tables {
            if pat.trim().is_empty() {
                return Err(RustSqlError::Config(format!(
                    "{scope}.exclude_tables entries must not be empty"
                )));
            }
        }
        Ok(())
    }
}

/// Fast ASCII case-insensitive table filter supporting exact names and `*` wildcards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdcTableFilter {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl CdcTableFilter {
    pub fn all() -> Self {
        Self::default()
    }

    pub fn new(include_tables: &[String], exclude_tables: &[String]) -> Self {
        let norm = |list: &[String]| -> Vec<String> {
            list.iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        Self {
            include: norm(include_tables),
            exclude: norm(exclude_tables),
        }
    }

    pub fn is_unfiltered(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// Returns `true` if `table` should be captured into the CDC binlog.
    /// `exclude_tables` takes precedence over `include_tables`.
    pub fn matches(&self, table: &str) -> bool {
        if self.is_unfiltered() {
            return true;
        }
        let tbl = table.as_bytes();
        if self
            .exclude
            .iter()
            .any(|pat| wildcard_match_ascii_icase(pat.as_bytes(), tbl))
        {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include
            .iter()
            .any(|pat| wildcard_match_ascii_icase(pat.as_bytes(), tbl))
    }
}

/// Iterative O(N+M) wildcard matcher supporting `*` (0+ chars) with ASCII case folding.
fn wildcard_match_ascii_icase(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat.len() && pat[pi].eq_ignore_ascii_case(&text[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

impl CdcConfig {
    /// Resolve effective CDC settings for `db_name` (case-insensitive database key lookup).
    pub fn for_database(&self, db_name: &str) -> EffectiveCdcConfig {
        let ov = self.databases.get(db_name).or_else(|| {
            self.databases
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(db_name))
                .map(|(_, v)| v)
        });
        EffectiveCdcConfig {
            enabled: ov.and_then(|o| o.enabled).unwrap_or(self.enabled),
            retention_secs: ov
                .and_then(|o| o.retention_secs)
                .unwrap_or(self.retention_secs),
            max_events: ov.and_then(|o| o.max_events).unwrap_or(self.max_events),
            max_bytes: ov.and_then(|o| o.max_bytes).unwrap_or(self.max_bytes),
            compress_sealed: ov
                .and_then(|o| o.compress_sealed)
                .unwrap_or(self.compress_sealed),
            compression_level: ov
                .and_then(|o| o.compression_level)
                .unwrap_or(self.compression_level),
            prune_interval_secs: ov
                .and_then(|o| o.prune_interval_secs)
                .unwrap_or(self.prune_interval_secs),
            include_tables: ov
                .and_then(|o| o.include_tables.clone())
                .unwrap_or_else(|| self.include_tables.clone()),
            exclude_tables: ov
                .and_then(|o| o.exclude_tables.clone())
                .unwrap_or_else(|| self.exclude_tables.clone()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let base = EffectiveCdcConfig {
            enabled: self.enabled,
            retention_secs: self.retention_secs,
            max_events: self.max_events,
            max_bytes: self.max_bytes,
            compress_sealed: self.compress_sealed,
            compression_level: self.compression_level,
            prune_interval_secs: self.prune_interval_secs,
            include_tables: self.include_tables.clone(),
            exclude_tables: self.exclude_tables.clone(),
        };
        base.validate_for("cdc")?;

        let mut seen_lower = HashSet::new();
        for db_name in self.databases.keys() {
            if db_name.is_empty()
                || db_name.len() > 64
                || db_name != db_name.trim()
                || !db_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(RustSqlError::Config(format!(
                    "invalid database name '{db_name}' in cdc.databases"
                )));
            }
            let lower = db_name.to_ascii_lowercase();
            if !seen_lower.insert(lower) {
                return Err(RustSqlError::Config(format!(
                    "duplicate database entry '{db_name}' in cdc.databases (names are case-insensitive)"
                )));
            }
            let eff = self.for_database(db_name);
            eff.validate_for(&format!("cdc.databases.{db_name}"))?;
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

#[derive(Clone, Serialize, Deserialize)]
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

impl std::fmt::Debug for ClusterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret_display = if self.auth_secret.is_empty() {
            ""
        } else {
            "<redacted>"
        };
        f.debug_struct("ClusterConfig")
            .field("enabled", &self.enabled)
            .field("node_id", &self.node_id)
            .field("role", &self.role)
            .field("listen", &self.listen)
            .field("advertise_addr", &self.advertise_addr)
            .field("bootstrap", &self.bootstrap)
            .field("auth_secret", &secret_display)
            .field("read_consistency", &self.read_consistency)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("election_timeout_min_ms", &self.election_timeout_min_ms)
            .field("election_timeout_max_ms", &self.election_timeout_max_ms)
            .field("snapshot_logs_since_last", &self.snapshot_logs_since_last)
            .field(
                "max_in_snapshot_log_to_keep",
                &self.max_in_snapshot_log_to_keep,
            )
            .field("forward_timeout_ms", &self.forward_timeout_ms)
            .field("sync_read_timeout_ms", &self.sync_read_timeout_ms)
            .field("peers", &self.peers)
            .finish()
    }
}

fn is_loopback_listen_addr(listen: &str) -> bool {
    let trimmed = listen.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.rsplit_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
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
        if !is_loopback_listen_addr(&self.listen) && self.auth_secret.trim().is_empty() {
            return Err(RustSqlError::Config(format!(
                "cluster.auth_secret must be non-empty when cluster.listen ('{}') binds a non-loopback address",
                self.listen
            )));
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
    fn cluster_config_requires_auth_secret_on_non_loopback_and_redacts_debug() {
        let mut cfg = ClusterConfig {
            enabled: true,
            node_id: 1,
            role: ClusterRole::Data,
            listen: "0.0.0.0:6331".to_string(),
            advertise_addr: "10.0.0.1:6331".to_string(),
            auth_secret: String::new(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "non-loopback cluster.listen without auth_secret must be rejected"
        );
        cfg.listen = "[::]:6331".to_string();
        assert!(
            cfg.validate().is_err(),
            "wildcard IPv6 cluster.listen without auth_secret must be rejected"
        );
        cfg.auth_secret = "super-secret-cluster-token-999".to_string();
        cfg.validate().unwrap();

        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-cluster-token-999"),
            "ClusterConfig Debug output must redact auth_secret, got: {dbg}"
        );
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

        cfg.logging.max_sql_len = 1024;
        cfg.logging.retention_days = u32::MAX;
        assert!(
            cfg.validate().is_err(),
            "excessive logging.retention_days must be rejected by config validation"
        );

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

    #[test]
    fn cdc_config_defaults_per_db_overrides_validation_and_table_filter() {
        let def = CdcConfig::default();
        assert!(!def.enabled);
        assert_eq!(def.retention_secs, 72 * 3600);
        assert_eq!(def.max_events, 0);
        assert_eq!(def.max_bytes, DEFAULT_CDC_MAX_BYTES);
        assert!(def.compress_sealed);
        assert_eq!(def.compression_level, DEFAULT_CDC_COMPRESSION_LEVEL);
        def.validate().unwrap();

        let parsed: Config = toml::from_str(
            r#"
            [cdc]
            enabled = true
            retention_secs = 259200
            max_events = 0
            max_bytes = 10737418240
            compress_sealed = true
            compression_level = 3
            prune_interval_secs = 60

            [cdc.databases.shared_call]
            max_bytes = 32212254720
            compression_level = 1

            [cdc.databases.scratch]
            enabled = false

            [cdc.databases.filtered]
            include_tables = ["orders*", "users"]
            exclude_tables = ["orders_tmp_*"]
            "#,
        )
        .unwrap();
        parsed.validate().unwrap();

        let sc = parsed.cdc.for_database("SHARED_CALL");
        assert!(sc.enabled);
        assert_eq!(sc.retention_secs, 259200);
        assert_eq!(sc.max_events, 0);
        assert_eq!(sc.max_bytes, 32_212_254_720);
        assert_eq!(sc.compression_level, 1);

        assert!(!parsed.cdc.for_database("scratch").enabled);

        // Voter node must disable CDC globally AND clear per-database overrides.
        let mut voter_cfg = parsed.clone();
        voter_cfg.cluster.enabled = true;
        voter_cfg.cluster.role = ClusterRole::Voter;
        let eff_voter = voter_cfg.effective_runtime_config();
        assert!(!eff_voter.cdc.for_database("shared_call").enabled);

        let flt = parsed.cdc.for_database("filtered").table_filter();
        assert!(!flt.is_unfiltered());
        assert!(flt.matches("orders"));
        assert!(flt.matches("ORDERS_2026"));
        assert!(flt.matches("Users"));
        assert!(!flt.matches("orders_tmp_1"));
        assert!(!flt.matches("audit_log"));

        let all = CdcTableFilter::all();
        assert!(all.is_unfiltered());
        assert!(all.matches("anything"));

        // Exclude-only wildcard filter
        let deny_only = CdcTableFilter::new(&[], &["call_mirror_*".into(), "*_bak".into()]);
        assert!(!deny_only.matches("call_mirror_tags"));
        assert!(!deny_only.matches("CALL_MIRROR_CALLS"));
        assert!(!deny_only.matches("daily_bak"));
        assert!(deny_only.matches("customer_tags"));

        // Validation error cases
        let mut bad = parsed.cdc.clone();
        bad.max_events = 50; // 1..99 rejected; 0 and >=100 allowed
        assert!(bad.validate().is_err());

        bad.max_events = 0;
        bad.max_bytes = 1024; // 1..1MiB rejected; 0 and >=1MiB allowed
        assert!(bad.validate().is_err());

        bad.max_bytes = 0;
        bad.compression_level = 0;
        assert!(bad.validate().is_err());

        bad.compression_level = 20;
        assert!(bad.validate().is_err());

        bad.compression_level = 3;
        bad.retention_secs = 30;
        assert!(bad.validate().is_err());

        bad.retention_secs = 3600;
        bad.prune_interval_secs = 0;
        assert!(bad.validate().is_err());

        bad.prune_interval_secs = 60;
        bad.exclude_tables = vec!["  ".into()];
        assert!(bad.validate().is_err());

        bad.exclude_tables.clear();
        bad.include_tables = vec!["".into()];
        assert!(bad.validate().is_err());

        bad.include_tables.clear();
        bad.databases
            .insert("bad name!".into(), CdcDatabaseConfig::default());
        assert!(bad.validate().is_err());

        bad.databases.remove("bad name!");
        bad.databases
            .insert("Shared_Call".into(), CdcDatabaseConfig::default());
        assert!(bad.validate().is_err());

        // Round-trip TOML serialization + wildcard edge cases (multi-star, trailing star)
        let serialized = toml::to_string(&parsed).unwrap();
        let reparsed: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(
            reparsed.cdc.for_database("shared_call"),
            parsed.cdc.for_database("shared_call")
        );
        let multi_star = CdcTableFilter::new(&["a*b*c*".into()], &[]);
        assert!(multi_star.matches("axxbxxcxx"));
        assert!(multi_star.matches("abc"));
        assert!(!multi_star.matches("abx"));
    }

    #[test]
    fn config_validation_from_file_and_user_rbac_paths() {
        let base = Config::default();
        assert!(base.find_user("root").is_some());
        assert!(base.find_user("missing").is_none());
        let root = base.find_user("root").unwrap();
        assert!(root.can_access_db("any_db"));
        assert!(root.role.is_admin());
        assert!(root.role.can_write());
        assert!(!UserRole::ReadOnly.can_write());
        assert!(!UserRole::ReadWrite.is_admin());
        assert_eq!(ReadConsistency::Session.as_str(), "session");
        assert_eq!(ReadConsistency::Local.as_str(), "local");
        assert_eq!(ReadConsistency::Linearizable.as_str(), "linearizable");

        // from_file roundtrip and missing file error
        assert!(Config::from_file("/nonexistent/path/rustsql_missing.toml").is_err());
        let tmp = std::env::temp_dir().join(format!(
            "rustsql_cfg_test_{}.toml",
            std::process::id()
        ));
        std::fs::write(&tmp, toml::to_string(&base).unwrap()).unwrap();
        let loaded = Config::from_file(&tmp).unwrap();
        assert_eq!(loaded.server.default_database, "default");
        std::fs::write(&tmp, "not valid toml = = =").unwrap();
        assert!(Config::from_file(&tmp).is_err());
        let _ = std::fs::remove_file(&tmp);

        // Server/SQLite/Columnar/TLS/Users validation errors
        let mut c = Config::default();
        c.server.native_listen.clear();
        c.server.mysql_listen.clear();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.server.max_connections = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.server.default_database = "bad db!".into();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.sqlite.read_pool_size = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.sqlite.group_commit_max_batch = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.sqlite.synchronous = "INVALID".into();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.columnar.flush_max_rows = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.columnar.flush_interval_ms = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.columnar.compact_min_segments = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.columnar.compact_delete_ratio = 0.0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.columnar.compression = "brotli".into();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.tls.enabled = true;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.users.clear();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.users[0].username = " bad ".into();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.users.push(c.users[0].clone());
        assert!(c.validate().is_err());
    }

    #[test]
    fn upstream_config_validation_redaction_and_secret_resolution() {
        let parsed: Config = toml::from_str(
            r#"
            [[upstreams]]
            name = "doris_prod_ro"
            kind = "doris"
            host = "10.0.0.10"
            port = 9030
            username = "ro_user"
            password = "super-secret-doris-pass"
            tls = false
            connect_timeout_ms = 5000
            query_timeout_ms = 30000
            max_pool_size = 12

            [upstreams.cos_export]
            enabled = true
            endpoint = "https://cos.ap-shanghai.myqcloud.com"
            region = "ap-shanghai"
            bucket = "xjdw-cache"
            prefix = "dw/"
            access_key = "ak-secret-123"
            secret_key = "sk-secret-456"
            "#,
        )
        .unwrap();
        parsed.validate().unwrap();
        let up = parsed.find_upstream("DORIS_PROD_RO").unwrap();
        assert_eq!(up.host, "10.0.0.10");
        assert_eq!(up.max_pool_size, 12);
        let dbg = format!("{up:?}");
        assert!(!dbg.contains("super-secret-doris-pass"));
        assert!(!dbg.contains("ak-secret-123"));
        assert!(!dbg.contains("sk-secret-456"));
        assert!(dbg.contains("[REDACTED]"));

        assert_eq!(resolve_secret_value("plain_val").unwrap(), "plain_val");
        assert!(resolve_secret_value("env:").is_err());
        assert!(resolve_secret_value("env:RUSTSQL_NONEXISTENT_SECRET_XYZ").is_err());

        // Validation error branches
        let mut dup = parsed.clone();
        dup.upstreams.push(parsed.upstreams[0].clone());
        assert!(dup.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.name = "bad name!".into();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.kind = "clickhouse".into();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.host.clear();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.port = 0;
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.max_pool_size = 0;
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.connect_timeout_ms = 10;
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.cos_export.endpoint.clear();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.cos_export.region.clear();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.cos_export.bucket.clear();
        assert!(bad.validate().is_err());

        let mut bad = parsed.upstreams[0].clone();
        bad.cos_export.secret_key.clear();
        assert!(bad.validate().is_err());
    }
}
