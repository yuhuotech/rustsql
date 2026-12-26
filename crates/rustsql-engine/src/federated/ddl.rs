use crate::sqlite_util::{has_multiple_statements, strip_leading_comments};
use rustsql_common::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Caching strategy for a federated Doris table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederatedCacheMode {
    /// Never pull base rows into L2 Parquet; only L1 query result caching is active.
    L1Only,
    /// Cache the entire table as local Parquet (best for dimensions and small/medium tables).
    L2Full,
    /// Cache individual Doris partitions on demand (best for monthly/daily partitioned fact tables).
    #[default]
    L2Partition,
    /// Cache only the latest snapshot slice (`WHERE snapshot_col = MAX(snapshot_col)`).
    L2LatestSnapshot,
}

impl FederatedCacheMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::L1Only => "l1_only",
            Self::L2Full => "l2_full",
            Self::L2Partition => "l2_partition",
            Self::L2LatestSnapshot => "l2_latest_snapshot",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "l1_only" | "l1" => Ok(Self::L1Only),
            "l2_full" | "full" => Ok(Self::L2Full),
            "l2_partition" | "partition" => Ok(Self::L2Partition),
            "l2_latest_snapshot" | "latest_snapshot" => Ok(Self::L2LatestSnapshot),
            other => Err(RustSqlError::Protocol(format!(
                "invalid cache_mode '{other}': expected l1_only, l2_full, l2_partition, or l2_latest_snapshot"
            ))),
        }
    }
}

/// How stale L2 partitions are refreshed when Doris `VisibleVersion` advances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederatedRefreshPolicy {
    /// Proactively enqueue hot partitions/tables in bounded background loader after version bump.
    #[default]
    HotAsync,
    /// Only mark stale on version bump; reload lazily only if queried again and hot.
    Lazy,
}

impl FederatedRefreshPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HotAsync => "hot_async",
            Self::Lazy => "lazy",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hot_async" | "async" | "eager" => Ok(Self::HotAsync),
            "lazy" => Ok(Self::Lazy),
            other => Err(RustSqlError::Protocol(format!(
                "invalid refresh_policy '{other}': expected hot_async or lazy"
            ))),
        }
    }
}

/// Database-level configuration persisted inside `_rustsql_fed_config`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FederatedDbOptions {
    pub upstream: String,
    pub version_poll_secs: u64,
    pub schema_sync_secs: u64,
    pub max_upstream_concurrency: usize,
    pub upstream_query_timeout_secs: u64,
    pub l1_max_memory_mb: u64,
    pub l1_max_disk_gb: u64,
    pub l1_max_result_mb: u64,
    pub l2_max_disk_gb: u64,
    pub partial_hit_max_rows: u64,
    pub partial_hit_max_partitions: usize,
    pub refresh_cooldown_secs: u64,
    pub max_concurrent_loads: usize,
}

impl Default for FederatedDbOptions {
    fn default() -> Self {
        Self {
            upstream: String::new(),
            version_poll_secs: 15,
            schema_sync_secs: 300,
            max_upstream_concurrency: 16,
            upstream_query_timeout_secs: 30,
            l1_max_memory_mb: 512,
            l1_max_disk_gb: 20,
            l1_max_result_mb: 10,
            l2_max_disk_gb: 200,
            partial_hit_max_rows: 500_000,
            partial_hit_max_partitions: 3,
            refresh_cooldown_secs: 60,
            max_concurrent_loads: 2,
        }
    }
}

impl FederatedDbOptions {
    pub fn apply_kv(&mut self, kv: &BTreeMap<String, String>) -> Result<()> {
        for (k, v) in kv {
            match k.to_ascii_lowercase().as_str() {
                "upstream" => {
                    let val = v.trim();
                    if val.is_empty() {
                        return Err(RustSqlError::Protocol(
                            "upstream name cannot be empty".to_string(),
                        ));
                    }
                    self.upstream = val.to_string();
                }
                "version_poll_secs" => {
                    self.version_poll_secs = parse_u64_opt(k, v, 1, 86_400)?;
                }
                "schema_sync_secs" => {
                    self.schema_sync_secs = parse_u64_opt(k, v, 5, 86_400)?;
                }
                "max_upstream_concurrency" => {
                    self.max_upstream_concurrency = parse_u64_opt(k, v, 1, 256)? as usize;
                }
                "upstream_query_timeout_secs" => {
                    self.upstream_query_timeout_secs = parse_u64_opt(k, v, 1, 3600)?;
                }
                "l1_max_memory_mb" => {
                    self.l1_max_memory_mb = parse_u64_opt(k, v, 0, 1_048_576)?;
                }
                "l1_max_disk_gb" => {
                    self.l1_max_disk_gb = parse_u64_opt(k, v, 0, 100_000)?;
                }
                "l1_max_result_mb" => {
                    self.l1_max_result_mb = parse_u64_opt(k, v, 1, 1024)?;
                }
                "l2_max_disk_gb" => {
                    self.l2_max_disk_gb = parse_u64_opt(k, v, 0, 100_000)?;
                }
                "partial_hit_max_rows" => {
                    self.partial_hit_max_rows = parse_u64_opt(k, v, 0, 100_000_000)?;
                }
                "partial_hit_max_partitions" => {
                    self.partial_hit_max_partitions = parse_u64_opt(k, v, 0, 256)? as usize;
                }
                "refresh_cooldown_secs" => {
                    self.refresh_cooldown_secs = parse_u64_opt(k, v, 0, 86_400)?;
                }
                "max_concurrent_loads" => {
                    self.max_concurrent_loads = parse_u64_opt(k, v, 1, 32)? as usize;
                }
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported DORIS_CACHE database option '{other}'"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.upstream.trim().is_empty() {
            return Err(RustSqlError::Protocol(
                "CREATE DATABASE ... TYPE DORIS_CACHE requires WITH (upstream = '<name>')"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Per-table caching & refresh options persisted inside `_rustsql_fed_tables`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FederatedTableOptions {
    pub cache_mode: FederatedCacheMode,
    pub snapshot_column: Option<String>,
    pub admit_hits: u32,
    pub max_partition_gb: f64,
    pub refresh_policy: FederatedRefreshPolicy,
    pub hot_partitions: usize,
    pub ttl_days: u32,
    pub pinned: bool,
}

impl Default for FederatedTableOptions {
    fn default() -> Self {
        Self {
            cache_mode: FederatedCacheMode::L2Partition,
            snapshot_column: None,
            admit_hits: 2,
            max_partition_gb: 2.0,
            refresh_policy: FederatedRefreshPolicy::HotAsync,
            hot_partitions: 3,
            ttl_days: 7,
            pinned: false,
        }
    }
}

impl FederatedTableOptions {
    pub fn apply_kv(&mut self, kv: &BTreeMap<String, String>) -> Result<()> {
        for (k, v) in kv {
            match k.to_ascii_lowercase().as_str() {
                "cache_mode" => {
                    self.cache_mode = FederatedCacheMode::parse(v)?;
                }
                "snapshot_column" | "snapshot_col" => {
                    let s = v.trim();
                    self.snapshot_column = if s.is_empty() {
                        None
                    } else {
                        validate_ident(s, "snapshot_column")?;
                        Some(s.to_string())
                    };
                }
                "admit_hits" => {
                    self.admit_hits = parse_u64_opt(k, v, 1, 1000)? as u32;
                }
                "max_partition_gb" => {
                    let f: f64 = v.trim().parse().map_err(|_| {
                        RustSqlError::Protocol(format!(
                            "invalid numeric value '{v}' for option '{k}'"
                        ))
                    })?;
                    if !f.is_finite() || f <= 0.0 || f > 10_000.0 {
                        return Err(RustSqlError::Protocol(format!(
                            "option '{k}' must be in (0, 10000], got {f}"
                        )));
                    }
                    self.max_partition_gb = f;
                }
                "refresh_policy" => {
                    self.refresh_policy = FederatedRefreshPolicy::parse(v)?;
                }
                "hot_partitions" => {
                    self.hot_partitions = parse_u64_opt(k, v, 0, 1000)? as usize;
                }
                "ttl_days" | "pin_ttl_days" => {
                    self.ttl_days = parse_u64_opt(k, v, 0, 3650)? as u32;
                }
                "pinned" => {
                    self.pinned = parse_bool_opt(k, v)?;
                }
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported federated table option '{other}'"
                    )));
                }
            }
        }
        if self.cache_mode == FederatedCacheMode::L2LatestSnapshot
            && self
                .snapshot_column
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(RustSqlError::Protocol(
                "cache_mode = 'l2_latest_snapshot' requires snapshot_column = '<col>'".to_string(),
            ));
        }
        Ok(())
    }

    pub fn max_partition_bytes(&self) -> u64 {
        (self.max_partition_gb * 1024.0 * 1024.0 * 1024.0) as u64
    }
}

/// Parsed federated DDL or operational admin command.
#[derive(Debug, Clone, PartialEq)]
pub enum FederatedAdminCommand {
    /// `CREATE DATABASE [IF NOT EXISTS] <db> TYPE DORIS_CACHE WITH (...)`
    CreateFederatedDatabase {
        db_name: String,
        if_not_exists: bool,
        options: FederatedDbOptions,
    },
    /// `ALTER DATABASE <db> SET (...)`
    AlterFederatedDatabase {
        db_name: String,
        kv: BTreeMap<String, String>,
    },
    /// `ALTER DATABASE <db> ADD TABLE [IF NOT EXISTS] <local> FROM <src_db>.<src_table> [WITH (...)]`
    AddFederatedTable {
        db_name: String,
        if_not_exists: bool,
        local_table: String,
        src_db: String,
        src_table: String,
        options: FederatedTableOptions,
    },
    /// `ALTER DATABASE <db> ALTER TABLE <local> SET (...)`
    AlterFederatedTable {
        db_name: String,
        local_table: String,
        kv: BTreeMap<String, String>,
    },
    /// `ALTER DATABASE <db> DROP TABLE [IF EXISTS] <local>`
    DropFederatedTable {
        db_name: String,
        if_exists: bool,
        local_table: String,
    },
    /// `SHOW RUSTSQL FEDERATED STATUS`
    ShowStatus,
    /// `SHOW RUSTSQL FEDERATED TABLES`
    ShowTables,
    /// `SHOW RUSTSQL FEDERATED PARTITIONS [<db>.]<local_table>`
    ShowPartitions {
        db_name: Option<String>,
        local_table: String,
    },
    /// `REFRESH DORIS SCHEMA [<db>] [<local_table>]`
    RefreshSchema {
        db_name: Option<String>,
        local_table: Option<String>,
    },
    /// `REFRESH DORIS VERSION [<db>] [<local_table>]`
    RefreshVersion {
        db_name: Option<String>,
        local_table: Option<String>,
    },
    /// `WARMUP TABLE [<db>.]<local_table> [PARTITION (p1, p2) | LATEST <N> DAYS]`
    WarmupTable {
        db_name: Option<String>,
        local_table: String,
        partitions: Vec<String>,
        latest_days: Option<u32>,
    },
    /// `EVICT CACHE [<db>] [<local_table> [PARTITION (p1, p2)]]`
    EvictCache {
        db_name: Option<String>,
        local_table: Option<String>,
        partitions: Vec<String>,
    },
}

impl FederatedAdminCommand {
    /// True for read-only introspection commands (`SHOW RUSTSQL FEDERATED ...`).
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ShowStatus | Self::ShowTables | Self::ShowPartitions { .. }
        )
    }

    /// True for cluster-replicated DDL mutations (must go through OpenRaft in cluster mode).
    pub fn is_replicated_ddl(&self) -> bool {
        matches!(
            self,
            Self::CreateFederatedDatabase { .. }
                | Self::AlterFederatedDatabase { .. }
                | Self::AddFederatedTable { .. }
                | Self::AlterFederatedTable { .. }
                | Self::DropFederatedTable { .. }
        )
    }

    /// True for node-local operational commands (`REFRESH`, `WARMUP`, `EVICT`).
    pub fn is_local_admin_op(&self) -> bool {
        matches!(
            self,
            Self::RefreshSchema { .. }
                | Self::RefreshVersion { .. }
                | Self::WarmupTable { .. }
                | Self::EvictCache { .. }
        )
    }

    /// Target database explicitly referenced in the command, if any.
    pub fn explicit_db_name(&self) -> Option<&str> {
        match self {
            Self::CreateFederatedDatabase { db_name, .. }
            | Self::AlterFederatedDatabase { db_name, .. }
            | Self::AddFederatedTable { db_name, .. }
            | Self::AlterFederatedTable { db_name, .. }
            | Self::DropFederatedTable { db_name, .. } => Some(db_name.as_str()),
            Self::RefreshSchema { db_name, .. }
            | Self::RefreshVersion { db_name, .. }
            | Self::WarmupTable { db_name, .. }
            | Self::EvictCache { db_name, .. }
            | Self::ShowPartitions { db_name, .. } => db_name.as_deref(),
            Self::ShowStatus | Self::ShowTables => None,
        }
    }
}

/// Fast lexical check whether a SQL string is a federated admin/show command.
pub fn is_federated_sql(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim();
    if clean.is_empty() || has_multiple_statements(clean) {
        return false;
    }
    let mut words = clean
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty());
    let Some(w0) = words.next() else {
        return false;
    };
    let w1 = words.next().unwrap_or("");
    let w2 = words.next().unwrap_or("");
    if w0.eq_ignore_ascii_case("CREATE")
        && (w1.eq_ignore_ascii_case("DATABASE") || w1.eq_ignore_ascii_case("SCHEMA"))
    {
        // Intercept `CREATE DATABASE [IF NOT EXISTS] <db> TYPE <kind> ...`
        // while leaving standard `CREATE DATABASE <db> [DEFAULT CHARACTER SET ...]` untouched.
        let mut cursor = Cursor::new(clean);
        let _ = cursor.read_word();
        let _ = cursor.read_word();
        if cursor.try_keyword("IF") {
            let _ = cursor.try_keyword("NOT");
            let _ = cursor.try_keyword("EXISTS");
        }
        if cursor.read_ident().is_ok() {
            return cursor.try_keyword("TYPE");
        }
        return false;
    }
    if w0.eq_ignore_ascii_case("ALTER")
        && (w1.eq_ignore_ascii_case("DATABASE") || w1.eq_ignore_ascii_case("SCHEMA"))
    {
        // Intercept federated actions (`SET`, `ADD`, `ALTER`, `DROP`), leaving standard MySQL
        // `ALTER DATABASE <db> CHARACTER SET ... COLLATE ...` no-ops untouched.
        let mut cursor = Cursor::new(clean);
        let _ = cursor.read_word();
        let _ = cursor.read_word();
        if cursor.read_ident().is_ok()
            && let Ok(action) = cursor.read_word()
        {
            return matches!(
                action.to_ascii_uppercase().as_str(),
                "SET" | "ADD" | "ALTER" | "DROP"
            );
        }
        return false;
    }
    if w0.eq_ignore_ascii_case("SHOW")
        && w1.eq_ignore_ascii_case("RUSTSQL")
        && w2.eq_ignore_ascii_case("FEDERATED")
    {
        return true;
    }
    if w0.eq_ignore_ascii_case("REFRESH") && w1.eq_ignore_ascii_case("DORIS") {
        return true;
    }
    if w0.eq_ignore_ascii_case("WARMUP") && w1.eq_ignore_ascii_case("TABLE") {
        return true;
    }
    if w0.eq_ignore_ascii_case("EVICT") && w1.eq_ignore_ascii_case("CACHE") {
        return true;
    }
    false
}

/// Parse a federated DDL or operational admin statement.
/// Returns `Ok(None)` if the statement is not a federated command; `Err(...)` if it starts like
/// a federated command but has invalid syntax or option values.
pub fn parse_federated_admin_sql(sql: &str) -> Result<Option<FederatedAdminCommand>> {
    if !is_federated_sql(sql) {
        return Ok(None);
    }
    let clean = strip_leading_comments(sql).trim();
    let mut p = Cursor::new(clean);
    let kw0 = p.read_word()?.to_ascii_uppercase();
    match kw0.as_str() {
        "CREATE" => parse_create_fed_db(&mut p).map(Some),
        "ALTER" => parse_alter_fed_db(&mut p).map(Some),
        "SHOW" => parse_show_fed(&mut p).map(Some),
        "REFRESH" => parse_refresh_doris(&mut p).map(Some),
        "WARMUP" => parse_warmup(&mut p).map(Some),
        "EVICT" => parse_evict(&mut p).map(Some),
        _ => Ok(None),
    }
}

fn parse_create_fed_db(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    let kw1 = p.read_word()?.to_ascii_uppercase();
    if kw1 != "DATABASE" && kw1 != "SCHEMA" {
        return Err(RustSqlError::Protocol(
            "expected DATABASE or SCHEMA after CREATE".to_string(),
        ));
    }
    let if_not_exists = if p.try_keyword("IF") {
        p.expect_keyword("NOT")?;
        p.expect_keyword("EXISTS")?;
        true
    } else {
        false
    };
    let db_name = p.read_ident()?;
    validate_ident(&db_name, "database name")?;
    p.expect_keyword("TYPE")?;
    let ty = p.read_word()?.to_ascii_uppercase();
    if ty != "DORIS_CACHE" {
        return Err(RustSqlError::Protocol(format!(
            "unsupported database TYPE '{ty}': expected DORIS_CACHE"
        )));
    }
    let mut options = FederatedDbOptions::default();
    if p.try_keyword("WITH") {
        let kv = p.read_kv_paren_list()?;
        options.apply_kv(&kv)?;
    }
    p.expect_eof()?;
    options.validate()?;
    Ok(FederatedAdminCommand::CreateFederatedDatabase {
        db_name: db_name.to_ascii_lowercase(),
        if_not_exists,
        options,
    })
}

fn parse_alter_fed_db(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    let kw1 = p.read_word()?.to_ascii_uppercase();
    if kw1 != "DATABASE" && kw1 != "SCHEMA" {
        return Err(RustSqlError::Protocol(
            "expected DATABASE or SCHEMA after ALTER".to_string(),
        ));
    }
    let db_name = p.read_ident()?;
    validate_ident(&db_name, "database name")?;
    let db_lower = db_name.to_ascii_lowercase();

    let action = p.read_word()?.to_ascii_uppercase();
    match action.as_str() {
        "SET" => {
            let kv = p.read_kv_paren_list()?;
            if kv.is_empty() {
                return Err(RustSqlError::Protocol(
                    "ALTER DATABASE ... SET (...) requires at least one option".to_string(),
                ));
            }
            p.expect_eof()?;
            if kv.keys().any(|k| k.eq_ignore_ascii_case("upstream")) {
                return Err(RustSqlError::Protocol(
                    "ALTER DATABASE ... SET cannot change 'upstream' on an existing DORIS_CACHE database; update [[upstreams]] in rustsql.toml or recreate the database"
                        .to_string(),
                ));
            }
            // Validate keys/values eagerly
            let mut probe = FederatedDbOptions {
                upstream: "_probe".to_string(),
                ..Default::default()
            };
            probe.apply_kv(&kv)?;
            Ok(FederatedAdminCommand::AlterFederatedDatabase {
                db_name: db_lower,
                kv,
            })
        }
        "ADD" => {
            p.expect_keyword("TABLE")?;
            let if_not_exists = if p.try_keyword("IF") {
                p.expect_keyword("NOT")?;
                p.expect_keyword("EXISTS")?;
                true
            } else {
                false
            };
            let local_table = p.read_ident()?;
            validate_local_table_ident(&local_table, "local table name")?;
            p.expect_keyword("FROM")?;
            let (src_db, src_table) = p.read_qualified_pair()?;
            validate_ident(&src_db, "source database name")?;
            validate_ident(&src_table, "source table name")?;
            let mut options = FederatedTableOptions::default();
            if p.try_keyword("WITH") {
                let kv = p.read_kv_paren_list()?;
                options.apply_kv(&kv)?;
            }
            p.expect_eof()?;
            Ok(FederatedAdminCommand::AddFederatedTable {
                db_name: db_lower,
                if_not_exists,
                local_table: local_table.to_ascii_lowercase(),
                src_db,
                src_table,
                options,
            })
        }
        "ALTER" => {
            p.expect_keyword("TABLE")?;
            let local_table = p.read_ident()?;
            validate_local_table_ident(&local_table, "local table name")?;
            p.expect_keyword("SET")?;
            let kv = p.read_kv_paren_list()?;
            if kv.is_empty() {
                return Err(RustSqlError::Protocol(
                    "ALTER DATABASE ... ALTER TABLE ... SET (...) requires at least one option"
                        .to_string(),
                ));
            }
            p.expect_eof()?;
            // Eagerly validate option keys/types (allow partial updates; snapshot_column check runs when merged)
            for (k, v) in &kv {
                validate_single_table_opt(k, v)?;
            }
            Ok(FederatedAdminCommand::AlterFederatedTable {
                db_name: db_lower,
                local_table: local_table.to_ascii_lowercase(),
                kv,
            })
        }
        "DROP" => {
            p.expect_keyword("TABLE")?;
            let if_exists = if p.try_keyword("IF") {
                p.expect_keyword("EXISTS")?;
                true
            } else {
                false
            };
            let local_table = p.read_ident()?;
            validate_local_table_ident(&local_table, "local table name")?;
            p.expect_eof()?;
            Ok(FederatedAdminCommand::DropFederatedTable {
                db_name: db_lower,
                if_exists,
                local_table: local_table.to_ascii_lowercase(),
            })
        }
        other => Err(RustSqlError::Protocol(format!(
            "unsupported ALTER DATABASE action '{other}': expected SET, ADD TABLE, ALTER TABLE, or DROP TABLE"
        ))),
    }
}

fn parse_show_fed(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    p.expect_keyword("RUSTSQL")?;
    p.expect_keyword("FEDERATED")?;
    let sub = p.read_word()?.to_ascii_uppercase();
    match sub.as_str() {
        "STATUS" => {
            p.expect_eof()?;
            Ok(FederatedAdminCommand::ShowStatus)
        }
        "TABLES" => {
            p.expect_eof()?;
            Ok(FederatedAdminCommand::ShowTables)
        }
        "PARTITIONS" => {
            let (db_name, local_table) = p.read_opt_qualified_table()?;
            if let Some(ref d) = db_name {
                validate_ident(d, "database name")?;
            }
            validate_ident(&local_table, "table name")?;
            p.expect_eof()?;
            Ok(FederatedAdminCommand::ShowPartitions {
                db_name: db_name.map(|s| s.to_ascii_lowercase()),
                local_table: local_table.to_ascii_lowercase(),
            })
        }
        other => Err(RustSqlError::Protocol(format!(
            "unsupported SHOW RUSTSQL FEDERATED '{other}': expected STATUS, TABLES, or PARTITIONS <table>"
        ))),
    }
}

fn parse_refresh_doris(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    p.expect_keyword("DORIS")?;
    let sub = p.read_word()?.to_ascii_uppercase();
    let is_schema = match sub.as_str() {
        "SCHEMA" => true,
        "VERSION" => false,
        other => {
            return Err(RustSqlError::Protocol(format!(
                "unsupported REFRESH DORIS '{other}': expected SCHEMA or VERSION"
            )));
        }
    };
    let (db_name, local_table) = parse_opt_db_and_table(p)?;
    p.expect_eof()?;
    if is_schema {
        Ok(FederatedAdminCommand::RefreshSchema {
            db_name,
            local_table,
        })
    } else {
        Ok(FederatedAdminCommand::RefreshVersion {
            db_name,
            local_table,
        })
    }
}

fn parse_warmup(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    p.expect_keyword("TABLE")?;
    let (db_name, local_table) = p.read_opt_qualified_table()?;
    validate_ident(&local_table, "table name")?;
    if let Some(ref d) = db_name {
        validate_ident(d, "database name")?;
    }
    let mut partitions = Vec::new();
    let mut latest_days = None;
    if p.try_keyword("PARTITION") || p.try_keyword("PARTITIONS") {
        partitions = p.read_ident_paren_list()?;
    } else if p.try_keyword("LATEST") {
        let raw_n = p.read_value()?;
        let days = parse_u64_opt("LATEST DAYS", &raw_n, 1, 3650)? as u32;
        if !(p.try_keyword("DAYS") || p.try_keyword("DAY")) {
            return Err(RustSqlError::Protocol(
                "expected keyword 'DAYS' after WARMUP TABLE ... LATEST <N>".to_string(),
            ));
        }
        latest_days = Some(days);
    }
    p.expect_eof()?;
    Ok(FederatedAdminCommand::WarmupTable {
        db_name: db_name.map(|s| s.to_ascii_lowercase()),
        local_table: local_table.to_ascii_lowercase(),
        partitions,
        latest_days,
    })
}

fn parse_evict(p: &mut Cursor<'_>) -> Result<FederatedAdminCommand> {
    p.expect_keyword("CACHE")?;
    p.skip_ws();
    if p.is_eof() {
        return Ok(FederatedAdminCommand::EvictCache {
            db_name: None,
            local_table: None,
            partitions: Vec::new(),
        });
    }
    let (db_name, local_table) = if p.try_keyword("TABLE") {
        let (db_opt, tbl) = p.read_opt_qualified_table()?;
        if let Some(ref d) = db_opt {
            validate_ident(d, "database name")?;
        }
        validate_ident(&tbl, "table name")?;
        (
            db_opt.map(|s| s.to_ascii_lowercase()),
            Some(tbl.to_ascii_lowercase()),
        )
    } else {
        let first = p.read_ident()?;
        p.skip_ws();
        if p.peek_char() == Some('.') {
            p.consume_char('.')?;
            let tbl = p.read_ident()?;
            validate_ident(&first, "database name")?;
            validate_ident(&tbl, "table name")?;
            (
                Some(first.to_ascii_lowercase()),
                Some(tbl.to_ascii_lowercase()),
            )
        } else if !p.is_eof()
            && !p.peek_keyword("PARTITION")
            && !p.peek_keyword("PARTITIONS")
            && p.peek_char() != Some(';')
        {
            let second = p.read_ident()?;
            validate_ident(&first, "database name")?;
            validate_ident(&second, "table name")?;
            (
                Some(first.to_ascii_lowercase()),
                Some(second.to_ascii_lowercase()),
            )
        } else {
            validate_ident(&first, "database or table name")?;
            if p.peek_keyword("PARTITION") || p.peek_keyword("PARTITIONS") {
                (None, Some(first.to_ascii_lowercase()))
            } else {
                (Some(first.to_ascii_lowercase()), None)
            }
        }
    };
    let partitions = if p.try_keyword("PARTITION") || p.try_keyword("PARTITIONS") {
        p.read_ident_paren_list()?
    } else {
        Vec::new()
    };
    p.expect_eof()?;
    Ok(FederatedAdminCommand::EvictCache {
        db_name,
        local_table,
        partitions,
    })
}

fn parse_opt_db_and_table(p: &mut Cursor<'_>) -> Result<(Option<String>, Option<String>)> {
    p.skip_ws();
    if p.is_eof() || p.peek_char() == Some(';') {
        return Ok((None, None));
    }
    if p.try_keyword("TABLE") {
        let (db_opt, tbl) = p.read_opt_qualified_table()?;
        if let Some(ref d) = db_opt {
            validate_ident(d, "database name")?;
        }
        validate_ident(&tbl, "table name")?;
        return Ok((
            db_opt.map(|s| s.to_ascii_lowercase()),
            Some(tbl.to_ascii_lowercase()),
        ));
    }
    let first = p.read_ident()?;
    validate_ident(&first, "database name")?;
    p.skip_ws();
    if p.peek_char() == Some('.') {
        p.consume_char('.')?;
        let tbl = p.read_ident()?;
        validate_ident(&tbl, "table name")?;
        return Ok((
            Some(first.to_ascii_lowercase()),
            Some(tbl.to_ascii_lowercase()),
        ));
    }
    if !p.is_eof() && p.peek_char() != Some(';') {
        let tbl = p.read_ident()?;
        validate_ident(&tbl, "table name")?;
        return Ok((
            Some(first.to_ascii_lowercase()),
            Some(tbl.to_ascii_lowercase()),
        ));
    }
    Ok((Some(first.to_ascii_lowercase()), None))
}

fn validate_single_table_opt(k: &str, v: &str) -> Result<()> {
    let mut probe = FederatedTableOptions::default();
    let mut m = BTreeMap::new();
    m.insert(k.to_string(), v.to_string());
    if k.eq_ignore_ascii_case("cache_mode")
        && matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "l2_latest_snapshot" | "latest_snapshot"
        )
    {
        probe.snapshot_column = Some("dt".to_string());
    }
    probe.apply_kv(&m)
}

fn parse_u64_opt(k: &str, v: &str, min: u64, max: u64) -> Result<u64> {
    let n: u64 = v.trim().parse().map_err(|_| {
        RustSqlError::Protocol(format!("invalid integer '{v}' for option '{k}'"))
    })?;
    if n < min || n > max {
        return Err(RustSqlError::Protocol(format!(
            "option '{k}' must be in {min}..={max}, got {n}"
        )));
    }
    Ok(n)
}

fn parse_bool_opt(k: &str, v: &str) -> Result<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        _ => Err(RustSqlError::Protocol(format!(
            "invalid boolean '{v}' for option '{k}'"
        ))),
    }
}

pub(crate) fn validate_local_table_ident(s: &str, label: &str) -> Result<()> {
    validate_ident(s, label)?;
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("_rustsql_")
        || lower.starts_with("sqlite_")
        || lower == "_latest_snapshot"
    {
        return Err(RustSqlError::Protocol(format!(
            "reserved {label} '{s}' is not allowed for federated tables"
        )));
    }
    Ok(())
}

pub(crate) fn validate_ident(s: &str, label: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 128
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(RustSqlError::Protocol(format!(
            "invalid {label} '{s}': expected 1..=128 ASCII alphanumeric, '_', or '-'"
        )));
    }
    Ok(())
}

struct Cursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(s: &'a str) -> Self {
        Self { s, pos: 0 }
    }

    fn rem(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn skip_ws(&mut self) {
        loop {
            let rem = self.rem();
            if let Some(ch) = rem.chars().next()
                && ch.is_whitespace()
            {
                self.pos += ch.len_utf8();
                continue;
            }
            if rem.starts_with("--") {
                if let Some(nl) = rem.find('\n') {
                    self.pos += nl + 1;
                } else {
                    self.pos = self.s.len();
                }
                continue;
            }
            if let Some(after) = rem.strip_prefix("/*") {
                if let Some(end) = after.find("*/") {
                    self.pos += 2 + end + 2;
                    continue;
                }
                // Unterminated block comment: stop so caller reports syntax error
                break;
            }
            break;
        }
    }

    fn is_eof(&mut self) -> bool {
        self.skip_ws();
        self.pos >= self.s.len()
    }

    fn expect_eof(&mut self) -> Result<()> {
        self.skip_ws();
        while self.rem().starts_with(';') {
            self.pos += 1;
            self.skip_ws();
        }
        if !self.is_eof() {
            return Err(RustSqlError::Protocol(format!(
                "unexpected trailing tokens: '{}'",
                self.rem()
            )));
        }
        Ok(())
    }

    fn peek_char(&mut self) -> Option<char> {
        self.skip_ws();
        self.rem().chars().next()
    }

    fn consume_char(&mut self, expected: char) -> Result<()> {
        self.skip_ws();
        match self.rem().chars().next() {
            Some(c) if c == expected => {
                self.pos += c.len_utf8();
                Ok(())
            }
            other => Err(RustSqlError::Protocol(format!(
                "expected '{expected}', found {:?}",
                other
            ))),
        }
    }

    fn read_word(&mut self) -> Result<String> {
        self.skip_ws();
        let start = self.pos;
        for ch in self.rem().chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(RustSqlError::Protocol(format!(
                "expected keyword/identifier near '{}'",
                self.rem()
            )));
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn peek_keyword(&mut self, kw: &str) -> bool {
        let saved = self.pos;
        let ok = self
            .read_word()
            .is_ok_and(|w| w.eq_ignore_ascii_case(kw));
        self.pos = saved;
        ok
    }

    fn try_keyword(&mut self, kw: &str) -> bool {
        let saved = self.pos;
        if self
            .read_word()
            .is_ok_and(|w| w.eq_ignore_ascii_case(kw))
        {
            true
        } else {
            self.pos = saved;
            false
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<()> {
        let w = self.read_word()?;
        if !w.eq_ignore_ascii_case(kw) {
            return Err(RustSqlError::Protocol(format!(
                "expected keyword '{kw}', found '{w}'"
            )));
        }
        Ok(())
    }

    fn read_ident(&mut self) -> Result<String> {
        self.skip_ws();
        let Some(first) = self.rem().chars().next() else {
            return Err(RustSqlError::Protocol("unexpected end of SQL".to_string()));
        };
        if matches!(first, '`' | '"') {
            let quote = first;
            self.pos += 1;
            let mut out = String::new();
            while let Some(ch) = self.rem().chars().next() {
                self.pos += ch.len_utf8();
                if ch == quote {
                    if self.rem().starts_with(quote) {
                        self.pos += 1;
                        out.push(quote);
                    } else {
                        return Ok(out);
                    }
                } else {
                    out.push(ch);
                }
            }
            return Err(RustSqlError::Protocol(format!(
                "unterminated quoted identifier starting with {quote}"
            )));
        }
        let start = self.pos;
        for ch in self.rem().chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(RustSqlError::Protocol(format!(
                "expected identifier near '{}'",
                self.rem()
            )));
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn read_qualified_pair(&mut self) -> Result<(String, String)> {
        let a = self.read_ident()?;
        self.consume_char('.')?;
        let b = self.read_ident()?;
        Ok((a, b))
    }

    fn read_opt_qualified_table(&mut self) -> Result<(Option<String>, String)> {
        let a = self.read_ident()?;
        self.skip_ws();
        if self.rem().starts_with('.') {
            self.pos += 1;
            let b = self.read_ident()?;
            Ok((Some(a), b))
        } else {
            Ok((None, a))
        }
    }

    fn read_value(&mut self) -> Result<String> {
        self.skip_ws();
        let Some(first) = self.rem().chars().next() else {
            return Err(RustSqlError::Protocol(
                "expected option value, found end of SQL".to_string(),
            ));
        };
        if first == '\'' {
            self.pos += 1;
            let mut out = String::new();
            while let Some(ch) = self.rem().chars().next() {
                self.pos += ch.len_utf8();
                if ch == '\'' {
                    if self.rem().starts_with('\'') {
                        self.pos += 1;
                        out.push('\'');
                    } else {
                        return Ok(out);
                    }
                } else if ch == '\\' {
                    if let Some(esc) = self.rem().chars().next() {
                        self.pos += esc.len_utf8();
                        out.push(esc);
                    }
                } else {
                    out.push(ch);
                }
            }
            return Err(RustSqlError::Protocol(
                "unterminated single-quoted string in option value".to_string(),
            ));
        }
        let start = self.pos;
        for ch in self.rem().chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(RustSqlError::Protocol(format!(
                "expected option value near '{}'",
                self.rem()
            )));
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn read_kv_paren_list(&mut self) -> Result<BTreeMap<String, String>> {
        self.consume_char('(')?;
        let mut out = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek_char() == Some(')') {
                self.consume_char(')')?;
                break;
            }
            let key = self.read_ident()?.to_ascii_lowercase();
            self.consume_char('=')?;
            let val = self.read_value()?;
            out.insert(key, val);
            self.skip_ws();
            if self.peek_char() == Some(',') {
                self.consume_char(',')?;
            } else if self.peek_char() == Some(')') {
                self.consume_char(')')?;
                break;
            } else {
                return Err(RustSqlError::Protocol(format!(
                    "expected ',' or ')' in option list near '{}'",
                    self.rem()
                )));
            }
        }
        Ok(out)
    }

    fn read_ident_paren_list(&mut self) -> Result<Vec<String>> {
        self.consume_char('(')?;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.peek_char() == Some(')') {
                self.consume_char(')')?;
                break;
            }
            let item = if self.peek_char() == Some('\'') {
                self.read_value()?
            } else {
                self.read_ident()?
            };
            validate_ident(&item, "partition name")?;
            out.push(item);
            self.skip_ws();
            if self.peek_char() == Some(',') {
                self.consume_char(',')?;
            } else if self.peek_char() == Some(')') {
                self.consume_char(')')?;
                break;
            } else {
                return Err(RustSqlError::Protocol(format!(
                    "expected ',' or ')' in partition list near '{}'",
                    self.rem()
                )));
            }
        }
        if out.is_empty() {
            return Err(RustSqlError::Protocol(
                "PARTITION (...) list cannot be empty".to_string(),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_create_and_alter_federated_database() {
        let cmd = parse_federated_admin_sql(
            "CREATE DATABASE IF NOT EXISTS dw TYPE DORIS_CACHE WITH (
                upstream = 'doris_prod_ro',
                version_poll_secs = 10,
                schema_sync_secs = 120,
                max_upstream_concurrency = 24,
                l1_max_memory_mb = 256,
                l2_max_disk_gb = 100,
                partial_hit_max_rows = 200000,
                partial_hit_max_partitions = 4
            );",
        )
        .unwrap()
        .unwrap();
        assert!(cmd.is_replicated_ddl());
        assert!(!cmd.is_read_only());
        match cmd {
            FederatedAdminCommand::CreateFederatedDatabase {
                db_name,
                if_not_exists,
                options,
            } => {
                assert_eq!(db_name, "dw");
                assert!(if_not_exists);
                assert_eq!(options.upstream, "doris_prod_ro");
                assert_eq!(options.version_poll_secs, 10);
                assert_eq!(options.schema_sync_secs, 120);
                assert_eq!(options.max_upstream_concurrency, 24);
                assert_eq!(options.l1_max_memory_mb, 256);
                assert_eq!(options.l2_max_disk_gb, 100);
                assert_eq!(options.partial_hit_max_rows, 200_000);
                assert_eq!(options.partial_hit_max_partitions, 4);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Missing upstream fails validation
        assert!(
            parse_federated_admin_sql("CREATE DATABASE dw TYPE DORIS_CACHE WITH (l2_max_disk_gb = 50)")
                .is_err()
        );
        // Normal CREATE DATABASE is NOT intercepted
        assert!(parse_federated_admin_sql("CREATE DATABASE analytics").unwrap().is_none());

        let alter = parse_federated_admin_sql(
            "ALTER DATABASE dw SET (version_poll_secs = 20, l1_max_result_mb = 16)",
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            alter,
            FederatedAdminCommand::AlterFederatedDatabase { db_name, .. } if db_name == "dw"
        ));
    }

    #[test]
    fn parses_add_alter_drop_federated_table() {
        let add = parse_federated_admin_sql(
            "ALTER DATABASE dw ADD TABLE IF NOT EXISTS dwd_employee_df
             FROM dw_dwd.dwd_employee_df
             WITH (cache_mode = 'l2_latest_snapshot', snapshot_column = 'dt', pinned = true, admit_hits = 1, max_partition_gb = 1.5, refresh_policy = 'lazy', ttl_days = 14)",
        )
        .unwrap()
        .unwrap();
        match add {
            FederatedAdminCommand::AddFederatedTable {
                db_name,
                if_not_exists,
                local_table,
                src_db,
                src_table,
                options,
            } => {
                assert_eq!(db_name, "dw");
                assert!(if_not_exists);
                assert_eq!(local_table, "dwd_employee_df");
                assert_eq!(src_db, "dw_dwd");
                assert_eq!(src_table, "dwd_employee_df");
                assert_eq!(options.cache_mode, FederatedCacheMode::L2LatestSnapshot);
                assert_eq!(options.snapshot_column.as_deref(), Some("dt"));
                assert!(options.pinned);
                assert_eq!(options.admit_hits, 1);
                assert_eq!(options.refresh_policy, FederatedRefreshPolicy::Lazy);
                assert_eq!(options.ttl_days, 14);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // l2_latest_snapshot without snapshot_column fails
        assert!(
            parse_federated_admin_sql(
                "ALTER DATABASE dw ADD TABLE t1 FROM dw_dwd.t1 WITH (cache_mode = 'l2_latest_snapshot')"
            )
            .is_err()
        );

        let alt = parse_federated_admin_sql(
            "ALTER DATABASE dw ALTER TABLE dwd_customer_df SET (cache_mode = 'l1_only', pinned = false)",
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            alt,
            FederatedAdminCommand::AlterFederatedTable { local_table, .. } if local_table == "dwd_customer_df"
        ));

        let drp = parse_federated_admin_sql("ALTER DATABASE dw DROP TABLE IF EXISTS dwd_old")
            .unwrap()
            .unwrap();
        assert!(matches!(
            drp,
            FederatedAdminCommand::DropFederatedTable {
                db_name,
                if_exists: true,
                local_table
            } if db_name == "dw" && local_table == "dwd_old"
        ));
    }

    #[test]
    fn parses_show_refresh_warmup_and_evict_commands() {
        assert_eq!(
            parse_federated_admin_sql("SHOW RUSTSQL FEDERATED STATUS")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::ShowStatus
        );
        assert_eq!(
            parse_federated_admin_sql("SHOW RUSTSQL FEDERATED TABLES")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::ShowTables
        );
        assert_eq!(
            parse_federated_admin_sql("SHOW RUSTSQL FEDERATED PARTITIONS dwd_orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::ShowPartitions {
                db_name: None,
                local_table: "dwd_orders".to_string()
            }
        );
        assert_eq!(
            parse_federated_admin_sql("REFRESH DORIS SCHEMA dw dwd_orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::RefreshSchema {
                db_name: Some("dw".to_string()),
                local_table: Some("dwd_orders".to_string())
            }
        );
        assert_eq!(
            parse_federated_admin_sql("REFRESH DORIS VERSION dw.dwd_orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::RefreshVersion {
                db_name: Some("dw".to_string()),
                local_table: Some("dwd_orders".to_string())
            }
        );
        assert_eq!(
            parse_federated_admin_sql("WARMUP TABLE dw.dwd_orders PARTITION (p202612, 'p202611')")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::WarmupTable {
                db_name: Some("dw".to_string()),
                local_table: "dwd_orders".to_string(),
                partitions: vec!["p202612".to_string(), "p202611".to_string()],
                latest_days: None,
            }
        );
        assert_eq!(
            parse_federated_admin_sql("EVICT CACHE dw dwd_orders PARTITION (p202601)")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::EvictCache {
                db_name: Some("dw".to_string()),
                local_table: Some("dwd_orders".to_string()),
                partitions: vec!["p202601".to_string()],
            }
        );
        assert_eq!(
            parse_federated_admin_sql("EVICT CACHE")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::EvictCache {
                db_name: None,
                local_table: None,
                partitions: vec![],
            }
        );
    }

    #[test]
    fn rejects_invalid_options_and_syntax() {
        assert!(parse_federated_admin_sql("CREATE DATABASE dw TYPE UNKNOWN").is_err());
        assert!(parse_federated_admin_sql("ALTER DATABASE dw SET ()").is_err());
        assert!(parse_federated_admin_sql("ALTER DATABASE dw SET (bogus = 1)").is_err());
        assert!(parse_federated_admin_sql("ALTER DATABASE dw SET (version_poll_secs = 0)").is_err());
        assert!(parse_federated_admin_sql("SHOW RUSTSQL FEDERATED BOGUS").is_err());
        assert!(parse_federated_admin_sql("REFRESH DORIS BOGUS").is_err());
        assert!(parse_federated_admin_sql("WARMUP TABLE dw.t PARTITION ()").is_err());
        assert!(FederatedCacheMode::parse("invalid").is_err());
        assert!(FederatedRefreshPolicy::parse("invalid").is_err());
        // Reserved internal table names & immutable upstream option must be rejected
        assert!(
            parse_federated_admin_sql(
                "ALTER DATABASE dw ADD TABLE _rustsql_fed_config FROM x.y"
            )
            .is_err()
        );
        assert!(
            parse_federated_admin_sql(
                "ALTER DATABASE dw ADD TABLE sqlite_master FROM x.y"
            )
            .is_err()
        );
        assert!(
            parse_federated_admin_sql(
                "ALTER DATABASE dw ADD TABLE _latest_snapshot FROM x.y"
            )
            .is_err()
        );
        assert!(
            parse_federated_admin_sql(
                "ALTER DATABASE dw SET (upstream = 'other_doris')"
            )
            .is_err()
        );
    }

    #[test]
    fn parses_comments_in_ddl_latest_days_warmup_and_optional_table_keyword() {
        // Design doc §3.2 verbatim style with `--` line comments and `/* */` block comments
        let ddl = "CREATE DATABASE dw_doris TYPE DORIS_CACHE WITH (
            upstream = 'doris_prod_ro', -- read-only upstream
            /* cache budgets */
            l1_max_memory_mb = 512,
            l2_max_disk_gb = 20
        ); -- trailing comment";
        let cmd = parse_federated_admin_sql(ddl).unwrap().unwrap();
        match cmd {
            FederatedAdminCommand::CreateFederatedDatabase {
                db_name, options, ..
            } => {
                assert_eq!(db_name, "dw_doris");
                assert_eq!(options.upstream, "doris_prod_ro");
                assert_eq!(options.l1_max_memory_mb, 512);
                assert_eq!(options.l2_max_disk_gb, 20);
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert_eq!(
            parse_federated_admin_sql("WARMUP TABLE dw.orders LATEST 7 DAYS")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::WarmupTable {
                db_name: Some("dw".into()),
                local_table: "orders".into(),
                partitions: vec![],
                latest_days: Some(7),
            }
        );
        assert_eq!(
            parse_federated_admin_sql("SHOW RUSTSQL FEDERATED PARTITIONS dw.orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::ShowPartitions {
                db_name: Some("dw".into()),
                local_table: "orders".into(),
            }
        );
        assert_eq!(
            parse_federated_admin_sql("EVICT CACHE TABLE orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::EvictCache {
                db_name: None,
                local_table: Some("orders".into()),
                partitions: vec![],
            }
        );
        assert_eq!(
            parse_federated_admin_sql("REFRESH DORIS SCHEMA TABLE dw.orders")
                .unwrap()
                .unwrap(),
            FederatedAdminCommand::RefreshSchema {
                db_name: Some("dw".into()),
                local_table: Some("orders".into()),
            }
        );
    }
}
