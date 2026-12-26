use crate::federated::ddl::{
    FederatedDbOptions, FederatedTableOptions, validate_local_table_ident,
};
use crate::sqlite_util::{map_sqlite_err, with_internal_meta_access};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use rusqlite::{Connection, OptionalExtension, params};
use rustsql_common::{ColumnAffinity, ColumnMeta, Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Column metadata synchronized from upstream Doris `information_schema.columns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DorisColumnMeta {
    pub name: String,
    pub doris_data_type: String,
    pub doris_column_type: String,
    pub nullable: bool,
    pub is_key: bool,
    pub comment: String,
    #[serde(default)]
    pub column_default: Option<String>,
}

impl DorisColumnMeta {
    /// Map Doris data type to SQLite declared column type used for the zero-row schema stub
    /// and DataFusion Arrow schema alignment.
    pub fn sqlite_decl_type(&self) -> &'static str {
        let base = base_doris_type(&self.doris_data_type).to_ascii_lowercase();
        match base.as_str() {
            "tinyint" | "smallint" | "int" | "integer" | "bigint" | "boolean" | "bool" => "INTEGER",
            "float" | "double" | "decimal" | "decimalv2" | "decimalv3" => "REAL",
            "bitmap" | "hll" | "quantile_state" | "binary" | "varbinary" => "BLOB",
            _ => "TEXT",
        }
    }

    pub fn arrow_data_type(&self) -> DataType {
        let base = base_doris_type(&self.doris_data_type).to_ascii_lowercase();
        if matches!(base.as_str(), "decimal" | "decimalv2" | "decimalv3") {
            let (p, s) = parse_doris_decimal_precision_scale(&self.doris_column_type);
            return DataType::Decimal128(p, s);
        }
        match ColumnAffinity::from_decl_type(self.sqlite_decl_type()) {
            ColumnAffinity::Integer => DataType::Int64,
            ColumnAffinity::Real => DataType::Float64,
            ColumnAffinity::Blob => DataType::Binary,
            ColumnAffinity::Text | ColumnAffinity::Numeric => DataType::Utf8,
        }
    }

    pub fn to_column_meta(&self) -> ColumnMeta {
        let base = base_doris_type(&self.doris_data_type).to_ascii_lowercase();
        if matches!(base.as_str(), "decimal" | "decimalv2" | "decimalv3") {
            let (p, s) = parse_doris_decimal_precision_scale(&self.doris_column_type);
            return ColumnMeta::new(self.name.clone(), format!("DECIMAL({p},{s})"));
        }
        ColumnMeta::new(self.name.clone(), self.sqlite_decl_type())
    }
}

pub(crate) fn parse_doris_decimal_precision_scale(raw: &str) -> (u8, i8) {
    if let Some(open) = raw.find('(')
        && let Some(close) = raw[open + 1..].find(')')
    {
        let inside = &raw[open + 1..open + 1 + close];
        let mut parts = inside.split(',');
        if let Some(p_str) = parts.next()
            && let Ok(p_raw) = p_str.trim().parse::<u8>()
        {
            let p = p_raw.clamp(1, 38);
            let s = parts
                .next()
                .and_then(|s_str| s_str.trim().parse::<i8>().ok())
                .unwrap_or(0)
                .clamp(0, p as i8);
            return (p, s);
        }
    }
    (38, 9)
}

pub(crate) fn base_doris_type(raw: &str) -> &str {
    raw.trim()
        .split(|c: char| c == '(' || c.is_ascii_whitespace())
        .next()
        .unwrap_or("")
        .trim()
}

/// Complete schema returned from upstream Doris introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DorisTableSchema {
    pub src_db: String,
    pub src_table: String,
    pub columns: Vec<DorisColumnMeta>,
    pub partition_key: Option<String>,
    pub table_model: Option<String>,
}

/// Partition metadata obtained from `SHOW PARTITIONS FROM <db>.<table>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DorisPartitionMeta {
    pub partition_name: String,
    /// Inclusive lower bound (e.g., `"2026-12-01"`), `None` for unpartitioned / MINVALUE.
    pub range_lo: Option<String>,
    /// Exclusive upper bound (e.g., `"2027-01-01"`), `None` for unpartitioned / MAXVALUE.
    pub range_hi: Option<String>,
    pub visible_version: i64,
    pub visible_version_time: String,
    pub row_count: u64,
    pub data_size_bytes: u64,
}

impl DorisPartitionMeta {
    pub fn is_unpartitioned_single(&self) -> bool {
        self.range_lo.is_none() && self.range_hi.is_none()
    }
}

/// Lifecycle status of a registered federated table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FederatedTableStatus {
    Active,
    UpstreamMissing,
    Unreachable,
}

impl FederatedTableStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::UpstreamMissing => "UPSTREAM_MISSING",
            Self::Unreachable => "UNREACHABLE",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "UPSTREAM_MISSING" => Self::UpstreamMissing,
            "UNREACHABLE" => Self::Unreachable,
            _ => Self::Active,
        }
    }
}

/// Registered federated table entry with its latest synced columns & partitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedTableEntry {
    pub local_name: String,
    pub src_db: String,
    pub src_table: String,
    pub options: FederatedTableOptions,
    pub columns: Vec<DorisColumnMeta>,
    pub partition_key: Option<String>,
    pub table_model: Option<String>,
    pub status: FederatedTableStatus,
    pub schema_epoch: u64,
    pub latest_snapshot_val: Option<String>,
    pub partitions: BTreeMap<String, DorisPartitionMeta>,
    pub updated_at_ms: i64,
}

impl FederatedTableEntry {
    pub fn user_schema(&self) -> SchemaRef {
        let fields: Vec<Field> = self
            .columns
            .iter()
            .map(|c| Field::new(&c.name, c.arrow_data_type(), true))
            .collect();
        Arc::new(Schema::new(fields))
    }

    /// Lowercased column-name schema matching `build_arrow_schemas` (`Utf8` -> `Utf8View`)
    /// so `RustSqlTableProvider` and `DorisRemotePartitionExec` share identical Arrow schemas.
    pub fn olap_schema(&self) -> SchemaRef {
        let fields: Vec<Field> = self
            .columns
            .iter()
            .map(|c| {
                let dt = match c.arrow_data_type() {
                    DataType::Utf8 => DataType::Utf8View,
                    other => other,
                };
                Field::new(c.name.to_ascii_lowercase(), dt, true)
            })
            .collect();
        Arc::new(Schema::new(fields))
    }

    pub fn storage_schema(&self) -> SchemaRef {
        let mut fields = Vec::with_capacity(self.columns.len() + 1);
        fields.push(Field::new(
            crate::columnar::segment::ROWID_COL_NAME,
            DataType::Int64,
            false,
        ));
        for c in &self.columns {
            fields.push(Field::new(&c.name, c.arrow_data_type(), true));
        }
        Arc::new(Schema::new(fields))
    }

    pub fn total_rows(&self) -> u64 {
        self.partitions.values().map(|p| p.row_count).sum()
    }

    pub fn total_bytes(&self) -> u64 {
        self.partitions.values().map(|p| p.data_size_bytes).sum()
    }

    pub fn is_partitioned(&self) -> bool {
        self.partition_key.is_some()
            && self
                .partitions
                .values()
                .any(|p| p.range_lo.is_some() || p.range_hi.is_some())
    }

    /// Names of the top `hot_partitions` non-empty partitions (newest by partition_name desc).
    pub fn hot_partition_names(&self) -> Vec<String> {
        let limit = self.options.hot_partitions;
        if limit == 0 {
            return Vec::new();
        }
        let mut non_empty: Vec<&DorisPartitionMeta> = self
            .partitions
            .values()
            .filter(|p| p.row_count > 0 || p.visible_version > 1)
            .collect();
        non_empty.sort_by(|a, b| {
            b.range_lo
                .cmp(&a.range_lo)
                .then_with(|| b.partition_name.cmp(&a.partition_name))
        });
        non_empty
            .into_iter()
            .take(limit)
            .map(|p| p.partition_name.clone())
            .collect()
    }
}

/// Immutable in-memory snapshot of the federated database catalog for lock-free reads.
#[derive(Debug, Clone)]
pub struct FederatedCatalogSnapshot {
    pub db_options: FederatedDbOptions,
    /// Keyed by lowercase `local_name`.
    pub tables: HashMap<String, Arc<FederatedTableEntry>>,
}

impl FederatedCatalogSnapshot {
    pub fn get(&self, local_name: &str) -> Option<&Arc<FederatedTableEntry>> {
        self.tables.get(&local_name.to_ascii_lowercase())
    }
}

/// Classification of an upstream Doris schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaDiffKind {
    Unchanged,
    AdditiveOrCompatible,
    Breaking,
}

/// Classify the difference between old and new Doris column lists.
pub fn compute_schema_diff(old_cols: &[DorisColumnMeta], new_cols: &[DorisColumnMeta]) -> SchemaDiffKind {
    if old_cols == new_cols {
        return SchemaDiffKind::Unchanged;
    }
    if old_cols.is_empty() {
        return SchemaDiffKind::AdditiveOrCompatible;
    }
    let old_names: std::collections::HashSet<String> = old_cols
        .iter()
        .map(|c| c.name.to_ascii_lowercase())
        .collect();
    let new_map: HashMap<String, &DorisColumnMeta> = new_cols
        .iter()
        .map(|c| (c.name.to_ascii_lowercase(), c))
        .collect();

    for old in old_cols {
        let Some(new_c) = new_map.get(&old.name.to_ascii_lowercase()) else {
            // Dropped or renamed column => breaking
            return SchemaDiffKind::Breaking;
        };
        if !is_compatible_type_change(old, new_c) {
            return SchemaDiffKind::Breaking;
        }
    }
    // Adding a column with a non-NULL default cannot be served by NULL-padding old L2 Parquet
    // segments without diverging from Doris's metadata-only default fill -> classify as Breaking.
    for new_c in new_cols {
        if !old_names.contains(&new_c.name.to_ascii_lowercase())
            && new_c.column_default.is_some()
        {
            return SchemaDiffKind::Breaking;
        }
    }
    SchemaDiffKind::AdditiveOrCompatible
}

fn is_compatible_type_change(old: &DorisColumnMeta, new_c: &DorisColumnMeta) -> bool {
    if old.doris_data_type.eq_ignore_ascii_case(&new_c.doris_data_type)
        && old.doris_column_type.eq_ignore_ascii_case(&new_c.doris_column_type)
    {
        return true;
    }
    let ob = base_doris_type(&old.doris_data_type).to_ascii_lowercase();
    let nb = base_doris_type(&new_c.doris_data_type).to_ascii_lowercase();
    // Same SQLite/Arrow representation family widening
    let int_rank = |t: &str| match t {
        "tinyint" => Some(1),
        "smallint" => Some(2),
        "int" | "integer" => Some(3),
        "bigint" => Some(4),
        _ => None,
    };
    if let (Some(r1), Some(r2)) = (int_rank(&ob), int_rank(&nb)) {
        return r2 >= r1;
    }
    let real_rank = |t: &str| match t {
        "float" => Some(1),
        "double" => Some(2),
        "decimal" | "decimalv3" => Some(2),
        _ => None,
    };
    if let (Some(r1), Some(r2)) = (real_rank(&ob), real_rank(&nb)) {
        return r2 >= r1;
    }
    let is_str = |t: &str| matches!(t, "char" | "varchar" | "string" | "text" | "json" | "jsonb");
    if is_str(&ob) && is_str(&nb) {
        return true;
    }
    let is_dt = |t: &str| matches!(t, "date" | "datev2" | "datetime" | "datetimev2");
    is_dt(&ob) && is_dt(&nb)
}

/// Initialize internal `_rustsql_fed_*` metadata tables in `main.db`.
pub fn init_federated_meta_schema(conn: &Connection) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _rustsql_fed_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                config_json TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS _rustsql_fed_tables (
                local_name TEXT PRIMARY KEY,
                src_db TEXT NOT NULL,
                src_table TEXT NOT NULL,
                options_json TEXT NOT NULL,
                columns_json TEXT NOT NULL,
                partition_key TEXT,
                table_model TEXT,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                schema_epoch INTEGER NOT NULL DEFAULT 1,
                latest_snapshot_val TEXT,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS _rustsql_fed_partitions (
                local_name TEXT NOT NULL,
                partition_name TEXT NOT NULL,
                range_lo TEXT,
                range_hi TEXT,
                visible_version INTEGER NOT NULL,
                visible_version_time TEXT NOT NULL,
                row_count INTEGER NOT NULL,
                data_size_bytes INTEGER NOT NULL,
                PRIMARY KEY (local_name, partition_name)
            );",
        )
        .map_err(map_sqlite_err)
    })
}

/// Check if an existing `main.db` belongs to a `TYPE DORIS_CACHE` federated database.
pub fn is_federated_db(conn: &Connection) -> Result<bool> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_rustsql_fed_config'",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    if exists == 0 {
        return Ok(false);
    }
    let has_row: i64 = with_internal_meta_access(|| {
        conn.query_row("SELECT COUNT(*) FROM _rustsql_fed_config WHERE id = 1", [], |r| r.get(0))
            .map_err(map_sqlite_err)
    })?;
    Ok(has_row > 0)
}

pub fn save_db_options(conn: &Connection, opts: &FederatedDbOptions) -> Result<()> {
    init_federated_meta_schema(conn)?;
    let json = serde_json::to_string(opts)
        .map_err(|e| RustSqlError::Internal(format!("serialize federated db options: {e}")))?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    with_internal_meta_access(|| {
        conn.execute(
            "INSERT INTO _rustsql_fed_config (id, config_json, updated_at_ms) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json, updated_at_ms = excluded.updated_at_ms",
            params![json, now_ms],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    })
}

pub fn load_catalog_snapshot(conn: &Connection) -> Result<Option<FederatedCatalogSnapshot>> {
    if !is_federated_db(conn)? {
        return Ok(None);
    }
    with_internal_meta_access(|| {
        let cfg_json: Option<String> = conn
            .query_row(
                "SELECT config_json FROM _rustsql_fed_config WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cfg_json) = cfg_json else {
            return Ok(None);
        };
        let db_options: FederatedDbOptions = serde_json::from_str(&cfg_json).map_err(|e| {
            RustSqlError::Internal(format!("deserialize federated db options: {e}"))
        })?;

        let mut parts_by_table: HashMap<String, BTreeMap<String, DorisPartitionMeta>> =
            HashMap::new();
        {
            let mut ps = conn
                .prepare(
                    "SELECT local_name, partition_name, range_lo, range_hi,
                            visible_version, visible_version_time, row_count, data_size_bytes
                     FROM _rustsql_fed_partitions",
                )
                .map_err(map_sqlite_err)?;
            let rows = ps
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        DorisPartitionMeta {
                            partition_name: r.get(1)?,
                            range_lo: r.get(2)?,
                            range_hi: r.get(3)?,
                            visible_version: r.get(4)?,
                            visible_version_time: r.get(5)?,
                            row_count: r.get::<_, i64>(6)?.max(0) as u64,
                            data_size_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                        },
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let (tbl, pm) = item.map_err(map_sqlite_err)?;
                parts_by_table
                    .entry(tbl.to_ascii_lowercase())
                    .or_default()
                    .insert(pm.partition_name.clone(), pm);
            }
        }

        let mut tables = HashMap::new();
        {
            let mut ts = conn
                .prepare(
                    "SELECT local_name, src_db, src_table, options_json, columns_json,
                            partition_key, table_model, status, schema_epoch,
                            latest_snapshot_val, updated_at_ms
                     FROM _rustsql_fed_tables",
                )
                .map_err(map_sqlite_err)?;
            let rows = ts
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, i64>(10)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let (
                    local_name,
                    src_db,
                    src_table,
                    opts_json,
                    cols_json,
                    partition_key,
                    table_model,
                    status_s,
                    schema_epoch,
                    latest_snapshot_val,
                    updated_at_ms,
                ) = item.map_err(map_sqlite_err)?;
                let options: FederatedTableOptions =
                    serde_json::from_str(&opts_json).map_err(|e| {
                        RustSqlError::Internal(format!(
                            "corrupt federated table options_json for '{local_name}': {e}"
                        ))
                    })?;
                let columns: Vec<DorisColumnMeta> =
                    serde_json::from_str(&cols_json).map_err(|e| {
                        RustSqlError::Internal(format!(
                            "corrupt federated table columns_json for '{local_name}': {e}"
                        ))
                    })?;
                let key = local_name.to_ascii_lowercase();
                let partitions = parts_by_table.remove(&key).unwrap_or_default();
                tables.insert(
                    key,
                    Arc::new(FederatedTableEntry {
                        local_name,
                        src_db,
                        src_table,
                        options,
                        columns,
                        partition_key,
                        table_model,
                        status: FederatedTableStatus::parse(&status_s),
                        schema_epoch: schema_epoch.max(1) as u64,
                        latest_snapshot_val,
                        partitions,
                        updated_at_ms,
                    }),
                );
            }
        }

        Ok(Some(FederatedCatalogSnapshot { db_options, tables }))
    })
}

/// Upsert a federated table entry and synchronize its zero-row SQLite schema stub inside `main.db`.
pub fn upsert_table_and_stub(conn: &Connection, entry: &FederatedTableEntry) -> Result<()> {
    validate_local_table_ident(&entry.local_name, "local table name")?;
    let opts_json = serde_json::to_string(&entry.options)
        .map_err(|e| RustSqlError::Internal(format!("serialize table options: {e}")))?;
    let cols_json = serde_json::to_string(&entry.columns)
        .map_err(|e| RustSqlError::Internal(format!("serialize table columns: {e}")))?;
    let stub_ddl = build_zero_row_stub_ddl(&entry.local_name, &entry.columns);
    let key = entry.local_name.to_ascii_lowercase();

    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    with_internal_meta_access(|| -> Result<()> {
        tx.execute(
            "INSERT INTO _rustsql_fed_tables (
                local_name, src_db, src_table, options_json, columns_json,
                partition_key, table_model, status, schema_epoch,
                latest_snapshot_val, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(local_name) DO UPDATE SET
                src_db = excluded.src_db,
                src_table = excluded.src_table,
                options_json = excluded.options_json,
                columns_json = excluded.columns_json,
                partition_key = excluded.partition_key,
                table_model = excluded.table_model,
                status = excluded.status,
                schema_epoch = excluded.schema_epoch,
                latest_snapshot_val = excluded.latest_snapshot_val,
                updated_at_ms = excluded.updated_at_ms",
            params![
                key,
                entry.src_db,
                entry.src_table,
                opts_json,
                cols_json,
                entry.partition_key,
                entry.table_model,
                entry.status.as_str(),
                entry.schema_epoch as i64,
                entry.latest_snapshot_val,
                entry.updated_at_ms,
            ],
        )
        .map_err(map_sqlite_err)?;

        // Replace partitions metadata atomically
        tx.execute(
            "DELETE FROM _rustsql_fed_partitions WHERE local_name = ?1",
            params![key],
        )
        .map_err(map_sqlite_err)?;
        for pm in entry.partitions.values() {
            tx.execute(
                "INSERT INTO _rustsql_fed_partitions (
                    local_name, partition_name, range_lo, range_hi,
                    visible_version, visible_version_time, row_count, data_size_bytes
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    key,
                    pm.partition_name,
                    pm.range_lo,
                    pm.range_hi,
                    pm.visible_version,
                    pm.visible_version_time,
                    pm.row_count as i64,
                    pm.data_size_bytes as i64,
                ],
            )
            .map_err(map_sqlite_err)?;
        }
        Ok(())
    })?;

    // Sync zero-row SQLite stub table OUTSIDE `with_internal_meta_access` so SQLite's
    // internal-table authorizer remains active as defense-in-depth.
    if let Some(ddl) = stub_ddl {
        let escaped = key.replace('"', "\"\"");
        tx.execute(&format!("DROP TABLE IF EXISTS \"{escaped}\""), [])
            .map_err(map_sqlite_err)?;
        tx.execute(&ddl, []).map_err(map_sqlite_err)?;
    }

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

/// Update ONLY a table's options (and optionally clear `latest_snapshot_val`) without
/// rebuilding the SQLite stub or touching `_rustsql_fed_partitions`.
pub fn update_table_options(
    conn: &Connection,
    local_name: &str,
    options: &FederatedTableOptions,
    clear_latest_snapshot: bool,
    updated_at_ms: i64,
) -> Result<bool> {
    let key = local_name.to_ascii_lowercase();
    let opts_json = serde_json::to_string(options)
        .map_err(|e| RustSqlError::Internal(format!("serialize table options: {e}")))?;
    with_internal_meta_access(|| {
        let affected = if clear_latest_snapshot {
            conn.execute(
                "UPDATE _rustsql_fed_tables
                 SET options_json = ?1, latest_snapshot_val = NULL, updated_at_ms = ?2
                 WHERE local_name = ?3",
                params![opts_json, updated_at_ms, key],
            )
            .map_err(map_sqlite_err)?
        } else {
            conn.execute(
                "UPDATE _rustsql_fed_tables
                 SET options_json = ?1, updated_at_ms = ?2
                 WHERE local_name = ?3",
                params![opts_json, updated_at_ms, key],
            )
            .map_err(map_sqlite_err)?
        };
        Ok(affected > 0)
    })
}

/// Update ONLY schema columns, partition key, table model, status, schema_epoch, and optionally
/// rebuild the zero-row SQLite stub. Returns `Ok(false)` if the table was concurrently dropped
/// (never resurrects dropped tables and never overwrites `options_json` or `_rustsql_fed_partitions`).
#[allow(clippy::too_many_arguments)]
pub fn update_table_schema_and_stub(
    conn: &Connection,
    local_name: &str,
    columns: &[DorisColumnMeta],
    partition_key: Option<&str>,
    table_model: Option<&str>,
    status: FederatedTableStatus,
    schema_epoch: u64,
    rebuild_stub: bool,
    updated_at_ms: i64,
) -> Result<bool> {
    validate_local_table_ident(local_name, "local table name")?;
    let key = local_name.to_ascii_lowercase();
    let cols_json = serde_json::to_string(columns)
        .map_err(|e| RustSqlError::Internal(format!("serialize table columns: {e}")))?;
    let stub_ddl = if rebuild_stub {
        build_zero_row_stub_ddl(&key, columns)
    } else {
        None
    };

    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    let affected = with_internal_meta_access(|| {
        tx.execute(
            "UPDATE _rustsql_fed_tables
             SET columns_json = ?1, partition_key = ?2, table_model = ?3,
                 status = ?4, schema_epoch = ?5, updated_at_ms = ?6
             WHERE local_name = ?7",
            params![
                cols_json,
                partition_key,
                table_model,
                status.as_str(),
                schema_epoch as i64,
                updated_at_ms,
                key,
            ],
        )
        .map_err(map_sqlite_err)
    })?;
    if affected == 0 {
        return Ok(false);
    }
    if let Some(ddl) = stub_ddl {
        let escaped = key.replace('"', "\"\"");
        tx.execute(&format!("DROP TABLE IF EXISTS \"{escaped}\""), [])
            .map_err(map_sqlite_err)?;
        tx.execute(&ddl, []).map_err(map_sqlite_err)?;
    }
    tx.commit().map_err(map_sqlite_err)?;
    Ok(true)
}

/// Update ONLY table `status` (e.g. `UPSTREAM_MISSING` / `UNREACHABLE` / `ACTIVE`) without
/// touching columns, stub, options, or partitions. Returns `Ok(false)` if table was dropped.
pub fn update_table_status(
    conn: &Connection,
    local_name: &str,
    status: FederatedTableStatus,
    updated_at_ms: i64,
) -> Result<bool> {
    let key = local_name.to_ascii_lowercase();
    with_internal_meta_access(|| {
        let affected = conn
            .execute(
                "UPDATE _rustsql_fed_tables SET status = ?1, updated_at_ms = ?2 WHERE local_name = ?3",
                params![status.as_str(), updated_at_ms, key],
            )
            .map_err(map_sqlite_err)?;
        Ok(affected > 0)
    })
}

/// Remove a federated table entry, its partition metadata, and its zero-row SQLite stub table.
pub fn delete_table_and_stub(conn: &Connection, local_name: &str) -> Result<bool> {
    validate_local_table_ident(local_name, "local table name")?;
    let key = local_name.to_ascii_lowercase();
    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    let affected = with_internal_meta_access(|| -> Result<usize> {
        let aff = tx
            .execute(
                "DELETE FROM _rustsql_fed_tables WHERE local_name = ?1",
                params![key],
            )
            .map_err(map_sqlite_err)?;
        tx.execute(
            "DELETE FROM _rustsql_fed_partitions WHERE local_name = ?1",
            params![key],
        )
        .map_err(map_sqlite_err)?;
        Ok(aff)
    })?;
    let escaped = key.replace('"', "\"\"");
    tx.execute(&format!("DROP TABLE IF EXISTS \"{escaped}\""), [])
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(affected > 0)
}

/// Update only partition metadata & latest_snapshot_val for a table (called by VersionWatcher).
/// No-op returning `Ok(false)` if the table was concurrently dropped.
pub fn update_table_partitions(
    conn: &Connection,
    local_name: &str,
    status: FederatedTableStatus,
    latest_snapshot_val: Option<&str>,
    partitions: &BTreeMap<String, DorisPartitionMeta>,
) -> Result<bool> {
    let key = local_name.to_ascii_lowercase();
    let now_ms = chrono::Utc::now().timestamp_millis();
    with_internal_meta_access(|| {
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        let affected = tx
            .execute(
                "UPDATE _rustsql_fed_tables
                 SET status = ?1, latest_snapshot_val = ?2, updated_at_ms = ?3
                 WHERE local_name = ?4 AND status != 'UPSTREAM_MISSING'",
                params![status.as_str(), latest_snapshot_val, now_ms, key],
            )
            .map_err(map_sqlite_err)?;
        if affected == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM _rustsql_fed_partitions WHERE local_name = ?1",
            params![key],
        )
        .map_err(map_sqlite_err)?;
        for pm in partitions.values() {
            tx.execute(
                "INSERT INTO _rustsql_fed_partitions (
                    local_name, partition_name, range_lo, range_hi,
                    visible_version, visible_version_time, row_count, data_size_bytes
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    key,
                    pm.partition_name,
                    pm.range_lo,
                    pm.range_hi,
                    pm.visible_version,
                    pm.visible_version_time,
                    pm.row_count as i64,
                    pm.data_size_bytes as i64,
                ],
            )
            .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    })
}

fn build_zero_row_stub_ddl(local_name: &str, columns: &[DorisColumnMeta]) -> Option<String> {
    if columns.is_empty() {
        return None;
    }
    let tbl_q = local_name.to_ascii_lowercase().replace('"', "\"\"");
    let cols_sql: Vec<String> = columns
        .iter()
        .map(|c| {
            let cq = c.name.replace('"', "\"\"");
            format!("\"{cq}\" {}", c.sqlite_decl_type())
        })
        .collect();
    Some(format!(
        "CREATE TABLE \"{tbl_q}\" ({})",
        cols_sql.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_col(name: &str, dt: &str, ct: &str) -> DorisColumnMeta {
        DorisColumnMeta {
            name: name.to_string(),
            doris_data_type: dt.to_string(),
            doris_column_type: ct.to_string(),
            nullable: true,
            is_key: false,
            comment: String::new(),
            column_default: None,
        }
    }

    #[test]
    fn schema_diff_classifies_unchanged_compatible_and_breaking() {
        let base = vec![
            sample_col("id", "int", "int(11)"),
            sample_col("amt", "float", "float"),
            sample_col("name", "varchar", "varchar(64)"),
            sample_col("dt", "date", "date"),
        ];
        assert_eq!(compute_schema_diff(&base, &base), SchemaDiffKind::Unchanged);
        assert_eq!(
            compute_schema_diff(&[], &base),
            SchemaDiffKind::AdditiveOrCompatible
        );

        // Compatible widening + added column
        let widened = vec![
            sample_col("id", "bigint", "bigint(20)"),
            sample_col("amt", "double", "double"),
            sample_col("name", "string", "string"),
            sample_col("dt", "datev2", "datev2"),
            sample_col("extra", "varchar", "varchar(32)"),
        ];
        assert_eq!(
            compute_schema_diff(&base, &widened),
            SchemaDiffKind::AdditiveOrCompatible
        );

        // Dropped column -> Breaking
        let dropped = vec![base[0].clone(), base[1].clone()];
        assert_eq!(compute_schema_diff(&base, &dropped), SchemaDiffKind::Breaking);

        // Incompatible type change (varchar -> bigint) -> Breaking
        let bad_type = vec![
            sample_col("id", "int", "int(11)"),
            sample_col("amt", "float", "float"),
            sample_col("name", "bigint", "bigint"),
            sample_col("dt", "date", "date"),
        ];
        assert_eq!(
            compute_schema_diff(&base, &bad_type),
            SchemaDiffKind::Breaking
        );

        // Narrowing int -> tinyint -> Breaking
        let narrowed = vec![
            sample_col("id", "tinyint", "tinyint"),
            base[1].clone(),
            base[2].clone(),
            base[3].clone(),
        ];
        assert_eq!(
            compute_schema_diff(&base, &narrowed),
            SchemaDiffKind::Breaking
        );
    }

    #[test]
    fn catalog_persistence_roundtrip_and_zero_row_stub_sync() {
        let conn = Connection::open_in_memory().unwrap();
        assert!(!is_federated_db(&conn).unwrap());
        assert!(load_catalog_snapshot(&conn).unwrap().is_none());

        let db_opts = FederatedDbOptions {
            upstream: "doris_prod_ro".to_string(),
            version_poll_secs: 10,
            ..Default::default()
        };
        save_db_options(&conn, &db_opts).unwrap();
        assert!(is_federated_db(&conn).unwrap());

        let mut parts = BTreeMap::new();
        parts.insert(
            "p202612".to_string(),
            DorisPartitionMeta {
                partition_name: "p202612".to_string(),
                range_lo: Some("2026-12-01".to_string()),
                range_hi: Some("2027-01-01".to_string()),
                visible_version: 5,
                visible_version_time: "2026-12-26 10:00:00".to_string(),
                row_count: 1000,
                data_size_bytes: 1_048_576,
            },
        );
        let entry = FederatedTableEntry {
            local_name: "dwd_orders".to_string(),
            src_db: "dw_dwd".to_string(),
            src_table: "dwd_ord_orders_hf".to_string(),
            options: FederatedTableOptions::default(),
            columns: vec![
                sample_col("order_id", "bigint", "bigint"),
                sample_col("amount", "decimal", "decimal(18,2)"),
                sample_col("dt", "date", "date"),
            ],
            partition_key: Some("dt".to_string()),
            table_model: Some("UNIQUE".to_string()),
            status: FederatedTableStatus::Active,
            schema_epoch: 1,
            latest_snapshot_val: None,
            partitions: parts,
            updated_at_ms: 1_700_000_000_000,
        };
        upsert_table_and_stub(&conn, &entry).unwrap();

        // Verify SQLite stub exists with exact 3 columns and 0 rows
        let stub_cols: Vec<(String, String)> = conn
            .prepare("PRAGMA table_info(\"dwd_orders\")")
            .unwrap()
            .query_map([], |r| Ok((r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            stub_cols,
            vec![
                ("order_id".to_string(), "INTEGER".to_string()),
                ("amount".to_string(), "REAL".to_string()),
                ("dt".to_string(), "TEXT".to_string()),
            ]
        );
        let row_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM dwd_orders", [], |r| r.get(0))
            .unwrap();
        assert_eq!(row_cnt, 0);

        let snap = load_catalog_snapshot(&conn).unwrap().unwrap();
        assert_eq!(snap.db_options.upstream, "doris_prod_ro");
        let t = snap.tables.get("dwd_orders").unwrap();
        assert_eq!(t.total_rows(), 1000);
        assert_eq!(t.total_bytes(), 1_048_576);
        assert!(t.is_partitioned());
        assert_eq!(t.hot_partition_names(), vec!["p202612".to_string()]);
        assert_eq!(t.olap_schema().fields().len(), 3);
        assert_eq!(t.storage_schema().fields().len(), 4);

        // Update partitions
        let mut parts2 = t.partitions.clone();
        parts2.get_mut("p202612").unwrap().visible_version = 6;
        update_table_partitions(
            &conn,
            "dwd_orders",
            FederatedTableStatus::Active,
            Some("2026-12-26"),
            &parts2,
        )
        .unwrap();
        let snap2 = load_catalog_snapshot(&conn).unwrap().unwrap();
        assert_eq!(
            snap2.tables["dwd_orders"].partitions["p202612"].visible_version,
            6
        );
        assert_eq!(
            snap2.tables["dwd_orders"].latest_snapshot_val.as_deref(),
            Some("2026-12-26")
        );

        // Delete removes stub too
        assert!(delete_table_and_stub(&conn, "dwd_orders").unwrap());
        assert!(!delete_table_and_stub(&conn, "dwd_orders").unwrap());
        let stub_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='dwd_orders'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stub_exists, 0);

        // Verify DECIMAL precision/scale parsing and ColumnMeta/Arrow DataType mapping
        assert_eq!(parse_doris_decimal_precision_scale("decimalv3(18, 4)"), (18, 4));
        assert_eq!(parse_doris_decimal_precision_scale("decimal(10)"), (10, 0));
        assert_eq!(parse_doris_decimal_precision_scale("decimal"), (38, 9));
        let dec_col = DorisColumnMeta {
            name: "price".into(),
            doris_data_type: "decimalv3".into(),
            doris_column_type: "decimalv3(12,2)".into(),
            nullable: true,
            is_key: false,
            comment: String::new(),
            column_default: None,
        };
        assert_eq!(dec_col.arrow_data_type(), DataType::Decimal128(12, 2));
        assert_eq!(dec_col.to_column_meta().decl_type.as_str(), "DECIMAL(12,2)");
    }
}
