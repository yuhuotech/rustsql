pub mod segment;
pub mod table;

use crate::columnar::segment::SegmentCacheBudget;
use crate::columnar::table::{ColumnarTable, TableSnapshot};
use crate::security::rewrite::DbSchemaProvider;
use crate::sqlite_util::{
    TableSchemaInfo, get_schema_version, introspect_shadow_tables, introspect_user_tables,
    introspect_virtual_tables,
};
use crate::writer::{ChangeSink, RowChange, read_meta_seqs};
use parking_lot::RwLock;
use rusqlite::Connection;
use rustsql_common::{ColumnarConfig, Result, TableStats};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Manages the in-process columnar mirror for all eligible tables in a single database.
pub struct ColumnarStore {
    db_name: String,
    base_dir: PathBuf,
    cfg: ColumnarConfig,
    budget: Arc<SegmentCacheBudget>,
    /// Keyed by lowercase table name (SQLite table identifiers are case-insensitive).
    tables: RwLock<HashMap<String, Arc<ColumnarTable>>>,
    /// Tracks known table schemas to distinguish pure ADD COLUMN from breaking DDL.
    known_schemas: RwLock<HashMap<String, TableSchemaInfo>>,
    /// Ordered column names per physical table (maintained even when `columnar.enabled == false`
    /// so CLS/masking always has an authoritative column list without per-query SQLite probes).
    table_columns: RwLock<HashMap<String, Vec<String>>>,
    /// Cached `CREATE VIEW ...` definitions keyed by lowercase view name (refreshed on DDL).
    views: RwLock<HashMap<String, String>>,
    /// Ordered output column names per user `VIEW` keyed by lowercase view name (refreshed on DDL).
    view_columns: RwLock<HashMap<String, Vec<String>>>,
    /// Lowercase names of virtual-table shadow tables (`type = 'shadow'`, e.g. FTS5 internals).
    shadow_tables: RwLock<HashSet<String>>,
    /// Lowercase names of virtual tables (`type = 'virtual'`, e.g. FTS5).
    virtual_tables: RwLock<HashSet<String>>,
    /// Lightweight cross-table snapshot barrier preventing torn reads across multi-table commits
    /// during concurrent OLAP JOIN snapshot acquisition.
    snapshot_barrier: RwLock<()>,
}

impl ColumnarStore {
    pub fn open(
        db_name: String,
        base_dir: PathBuf,
        cfg: ColumnarConfig,
        conn: &Connection,
    ) -> Result<Arc<Self>> {
        let budget = SegmentCacheBudget::new(cfg.cache_memory_mb);
        Self::open_with_budget(db_name, base_dir, cfg, budget, conn)
    }

    pub fn open_with_budget(
        db_name: String,
        base_dir: PathBuf,
        cfg: ColumnarConfig,
        budget: Arc<SegmentCacheBudget>,
        conn: &Connection,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&base_dir)?;
        let store = Arc::new(Self {
            db_name,
            base_dir,
            cfg,
            budget,
            tables: RwLock::new(HashMap::new()),
            known_schemas: RwLock::new(HashMap::new()),
            table_columns: RwLock::new(HashMap::new()),
            views: RwLock::new(HashMap::new()),
            view_columns: RwLock::new(HashMap::new()),
            shadow_tables: RwLock::new(HashSet::new()),
            virtual_tables: RwLock::new(HashSet::new()),
            snapshot_barrier: RwLock::new(()),
        });

        store.refresh_catalog_metadata(conn);
        if store.cfg.enabled {
            store.initial_sync(conn)?;
        }
        Ok(store)
    }

    /// Refresh cached physical-table column lists and user `VIEW` definitions from `sqlite_master`.
    /// Runs at open and on every DDL `schema_version` change (O(1) memory read on query hot path).
    pub fn refresh_catalog_metadata(&self, conn: &Connection) {
        *self.shadow_tables.write() = introspect_shadow_tables(conn);
        *self.virtual_tables.write() = introspect_virtual_tables(conn);
        if let Ok(user_tables) = introspect_user_tables(conn) {
            let mut cols_map = HashMap::with_capacity(user_tables.len());
            for info in user_tables {
                let key = info.name.to_ascii_lowercase();
                let cols = info.columns.into_iter().map(|c| c.name).collect();
                cols_map.insert(key, cols);
            }
            *self.table_columns.write() = cols_map;
        }
        if let Ok(mut stmt) = conn.prepare(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master \
             WHERE type = 'view' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%'",
        ) && let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            let mut vmap = HashMap::new();
            let mut vcols_map = HashMap::new();
            for (vname, vsql) in rows.flatten() {
                if !vsql.is_empty() {
                    let key = vname.to_ascii_lowercase();
                    let escaped = vname.replace('"', "\"\"");
                    if let Ok(mut p) = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
                        && let Ok(crows) = p.query_map([], |r| r.get::<_, String>(1))
                    {
                        let cols: Vec<String> = crows.flatten().collect();
                        if !cols.is_empty() {
                            vcols_map.insert(key.clone(), cols);
                        }
                    }
                    vmap.insert(key, vsql);
                }
            }
            *self.views.write() = vmap;
            *self.view_columns.write() = vcols_map;
        }
    }

    /// Acquire a shared barrier guard while taking point-in-time snapshots across multiple tables.
    pub fn snapshot_read_guard(&self) -> parking_lot::RwLockReadGuard<'_, ()> {
        self.snapshot_barrier.read()
    }

    /// Shared per-column hot Arrow RAM cache budget (reused by federated L2 Parquet segments).
    pub fn budget(&self) -> Arc<SegmentCacheBudget> {
        Arc::clone(&self.budget)
    }

    fn initial_sync(&self, conn: &Connection) -> Result<()> {
        let schema_ver = get_schema_version(conn)?;
        let user_tables = introspect_user_tables(conn)?;
        let meta_seqs = read_meta_seqs(conn)?;

        let mut tables_map = self.tables.write();
        let mut schemas_map = self.known_schemas.write();

        for info in user_tables {
            let key = info.name.to_ascii_lowercase();
            let seq = meta_seqs.get(&key).copied().unwrap_or(0);
            let tbl_dir = self.base_dir.join(&key);

            let (tbl, needs_rebuild) = ColumnarTable::load_or_init(
                &info,
                schema_ver,
                seq,
                tbl_dir,
                Arc::clone(&self.budget),
                self.cfg.clone(),
            );
            let tbl = Arc::new(tbl);
            if needs_rebuild {
                tbl.rebuild_from_sqlite(conn, &info, schema_ver, seq)?;
            }
            tables_map.insert(key.clone(), tbl);
            schemas_map.insert(key, info);
        }
        Ok(())
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn is_shadow_table(&self, table_name_lower: &str) -> bool {
        self.shadow_tables.read().contains(table_name_lower)
    }

    pub fn is_virtual_table(&self, table_name_lower: &str) -> bool {
        self.virtual_tables.read().contains(table_name_lower)
    }

    pub fn get_table(&self, name: &str) -> Option<Arc<ColumnarTable>> {
        self.tables.read().get(&name.to_ascii_lowercase()).cloned()
    }

    pub fn all_tables(&self) -> Vec<(String, Arc<ColumnarTable>)> {
        self.tables
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect()
    }

    pub fn all_snapshots(&self) -> Vec<(String, Arc<TableSnapshot>)> {
        self.tables
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect()
    }

    pub fn table_stats(&self) -> Vec<TableStats> {
        let mut stats: Vec<TableStats> = self
            .tables
            .read()
            .values()
            .map(|t| t.snapshot().stats(&self.db_name))
            .collect();
        stats.sort_by(|a, b| a.table_name.cmp(&b.table_name));
        stats
    }

    pub fn cache_used_bytes(&self) -> usize {
        self.budget.used_bytes()
    }

    pub fn cache_budget(&self) -> &Arc<SegmentCacheBudget> {
        &self.budget
    }

    /// Periodic background task: flush eligible delta buffers & compact fragmented segments.
    pub fn run_maintenance_tick(&self) {
        if !self.cfg.enabled {
            return;
        }
        let tables: Vec<Arc<ColumnarTable>> = self.tables.read().values().cloned().collect();
        let mut did_work = false;
        for tbl in tables {
            match tbl.flush_deltas(false) {
                Ok(true) => did_work = true,
                Ok(false) => {}
                Err(e) => warn!("columnar flush error for '{}': {e}", tbl.table_name),
            }
            match tbl.compact(false) {
                Ok(true) => did_work = true,
                Ok(false) => {}
                Err(e) => warn!("columnar compact error for '{}': {e}", tbl.table_name),
            }
        }
        if did_work {
            trim_allocator_memory();
        }
    }

    /// Force flush + compact for one table or all tables (`OPTIMIZE TABLE` & graceful shutdown).
    pub fn optimize(&self, table: Option<&str>) -> Result<()> {
        self.optimize_with_order_by(table, None)
    }

    /// Force flush + compact, optionally persisting an explicit columnar clustering `ORDER BY`
    /// sort key (`OPTIMIZE TABLE tbl ORDER BY (col1, col2)`).
    pub fn optimize_with_order_by(
        &self,
        table: Option<&str>,
        order_by: Option<Vec<String>>,
    ) -> Result<()> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let targets: Vec<Arc<ColumnarTable>> = if let Some(name) = table {
            match self.get_table(name) {
                Some(t) => vec![t],
                None => return Ok(()),
            }
        } else {
            self.tables.read().values().cloned().collect()
        };

        for tbl in targets {
            if let Some(ref cols) = order_by {
                tbl.set_explicit_sort_key(cols.clone())?;
            }
            tbl.flush_deltas(true)?;
            tbl.compact(true)?;
        }
        trim_allocator_memory();
        Ok(())
    }
}

/// Release unused arena heap pages back to the OS on Linux glibc after heavy columnar I/O.
#[inline]
pub(crate) fn trim_allocator_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        // SAFETY: `malloc_trim(0)` is thread-safe in glibc and only releases free pages
        // back to the kernel without touching live allocations.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

impl ChangeSink for ColumnarStore {
    fn on_commit(&self, _conn: &Connection, changes: Vec<RowChange>, committed_seq: u64) {
        if !self.cfg.enabled || changes.is_empty() {
            return;
        }

        // Fast path: 99%+ of transactions touch a single table — transfer the owned Vec directly
        // with zero HashMap grouping and zero per-row `Vec<SqlValue>` cloning.
        let first_tbl = changes[0].table_name();
        let single_table = changes
            .iter()
            .all(|ch| ch.table_name().eq_ignore_ascii_case(first_tbl));

        let _barrier = self.snapshot_barrier.write();
        let tables_guard = self.tables.read();
        if single_table {
            let tbl_key = first_tbl.to_ascii_lowercase();
            if let Some(col_tbl) = tables_guard.get(&tbl_key)
                && let Err(e) = col_tbl.apply_changes(changes, committed_seq)
            {
                error!("failed to apply CDC changes to columnar table '{tbl_key}': {e}; falling back to SQLite");
                col_tbl.mark_not_ready();
            }
            return;
        }

        // Multi-table transaction: partition owned RowChanges by lowercase table name in order.
        let mut grouped: HashMap<String, Vec<RowChange>> = HashMap::new();
        for ch in changes {
            let key = ch.table_name().to_ascii_lowercase();
            grouped.entry(key).or_default().push(ch);
        }
        for (tbl_key, tbl_changes) in grouped {
            if let Some(col_tbl) = tables_guard.get(&tbl_key)
                && let Err(e) = col_tbl.apply_changes(tbl_changes, committed_seq)
            {
                error!("failed to apply CDC changes to columnar table '{tbl_key}': {e}; falling back to SQLite");
                col_tbl.mark_not_ready();
            }
        }
    }

    fn on_schema_change(&self, conn: &Connection, new_schema_version: i64) {
        self.refresh_catalog_metadata(conn);
        if !self.cfg.enabled {
            return;
        }
        let Ok(current_tables) = introspect_user_tables(conn) else {
            return;
        };
        let meta_seqs = read_meta_seqs(conn).unwrap_or_default();

        let mut seen_keys = HashSet::new();
        let mut tables_guard = self.tables.write();
        let mut schemas_guard = self.known_schemas.write();

        for info in current_tables {
            let key = info.name.to_ascii_lowercase();
            seen_keys.insert(key.clone());

            match schemas_guard.get(&key) {
                None => {
                    // Newly created table
                    let seq = meta_seqs.get(&key).copied().unwrap_or(0);
                    let tbl_dir = self.base_dir.join(&key);
                    // Handle `CREATE TABLE t AS SELECT ...` which populates rows atomically
                    let row_count: i64 = conn
                        .query_row(
                            &format!(
                                "SELECT COUNT(*) FROM \"{}\"",
                                info.name.replace('"', "\"\"")
                            ),
                            [],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);
                    let tbl = Arc::new(ColumnarTable::new_empty(
                        &info,
                        new_schema_version,
                        tbl_dir,
                        Arc::clone(&self.budget),
                        self.cfg.clone(),
                        row_count == 0,
                    ));
                    if row_count > 0
                        && let Err(e) = tbl.rebuild_from_sqlite(conn, &info, new_schema_version, seq)
                    {
                        error!(
                            "failed to rebuild newly populated columnar table '{}': {e}; leaving columnar_ready=false",
                            info.name
                        );
                    }
                    info!("registered new columnar table '{}'", info.name);
                    tables_guard.insert(key.clone(), tbl);
                    schemas_guard.insert(key, info);
                }
                Some(prev) => {
                    if is_same_table_schema(prev, &info) {
                        if prev.indexed_columns != info.indexed_columns
                            || prev.secondary_indexes != info.secondary_indexes
                        {
                            if let Some(tbl) = tables_guard.get(&key) {
                                tbl.update_index_metadata(
                                    &info.indexed_columns,
                                    &info.infer_default_sort_key(),
                                );
                            }
                            schemas_guard.insert(key, info);
                        }
                        continue;
                    }
                    if is_pure_append_null_columns(prev, &info) {
                        // Zero-rewrite hot ALTER TABLE ADD COLUMN (only safe when new columns default to NULL)!
                        if let Some(tbl) = tables_guard.get(&key) {
                            tbl.apply_add_columns(&info, new_schema_version);
                            info!("hot-synced ADD COLUMN for columnar table '{}'", info.name);
                        }
                        schemas_guard.insert(key, info);
                    } else {
                        // Breaking schema change, rootpage replacement (DROP+CREATE), or ADD COLUMN DEFAULT <non-null>
                        let seq = meta_seqs.get(&key).copied().unwrap_or(0);
                        let mut rebuilt_ok = true;
                        if let Some(tbl) = tables_guard.get(&key)
                            && let Err(e) =
                                tbl.rebuild_from_sqlite(conn, &info, new_schema_version, seq)
                        {
                            error!(
                                "failed to rebuild columnar table '{}' after DDL: {e}; falling back to SQLite",
                                info.name
                            );
                            tbl.mark_not_ready();
                            rebuilt_ok = false;
                        }
                        if rebuilt_ok {
                            schemas_guard.insert(key, info);
                        }
                    }
                }
            }
        }

        // Remove dropped tables and defer unlinking in-flight segments cleanly
        let dropped: Vec<String> = tables_guard
            .keys()
            .filter(|k| !seen_keys.contains(*k))
            .cloned()
            .collect();
        for key in dropped {
            if let Some(tbl) = tables_guard.remove(&key) {
                tbl.mark_dropped_and_drain();
            }
            schemas_guard.remove(&key);
            let dir = self.base_dir.join(&key);
            if dir.exists() {
                let _ = std::fs::remove_file(dir.join("manifest.json"));
                let _ = std::fs::remove_dir(&dir);
            }
            info!("dropped columnar table '{key}'");
        }
    }

    fn on_optimize_table(&self, _conn: &Connection, table: Option<&str>) -> Result<()> {
        self.optimize(table)
    }

    fn prepare_direct_bulk_load(
        &self,
        table: &str,
    ) -> Option<crate::writer::bulk_load::DirectColumnarBulkPlan> {
        if !self.cfg.enabled {
            return None;
        }
        let tbl = self.get_table(table)?;
        tbl.prepare_direct_bulk_load()
    }

    fn commit_direct_bulk_load(
        &self,
        output: crate::writer::bulk_load::DirectColumnarBulkOutput,
        committed_seq: u64,
    ) -> Result<bool> {
        if !self.cfg.enabled {
            output.cleanup_files();
            return Ok(false);
        }
        let _barrier = self.snapshot_barrier.write();
        let Some(tbl) = self.get_table(&output.table_key) else {
            output.cleanup_files();
            return Ok(false);
        };
        tbl.commit_direct_bulk_load(output, committed_seq)
    }

    fn on_force_rebuild_tables(&self, conn: &Connection, tables: Option<&[String]>) {
        if !self.cfg.enabled {
            return;
        }
        let Ok(schema_ver) = get_schema_version(conn) else {
            return;
        };
        let Ok(current_tables) = introspect_user_tables(conn) else {
            return;
        };
        let meta_seqs = read_meta_seqs(conn).unwrap_or_default();
        let filter: Option<HashSet<String>> = tables.map(|list| {
            list.iter().map(|t| t.to_ascii_lowercase()).collect()
        });

        let mut tables_guard = self.tables.write();
        let mut schemas_guard = self.known_schemas.write();
        for info in current_tables {
            let key = info.name.to_ascii_lowercase();
            if let Some(ref f) = filter
                && !f.contains(&key)
            {
                continue;
            }
            let seq = meta_seqs.get(&key).copied().unwrap_or(0);
            let tbl = tables_guard
                .entry(key.clone())
                .or_insert_with(|| {
                    Arc::new(ColumnarTable::new_empty(
                        &info,
                        schema_ver,
                        self.base_dir.join(&key),
                        Arc::clone(&self.budget),
                        self.cfg.clone(),
                        false,
                    ))
                })
                .clone();
            if let Err(e) = tbl.rebuild_from_sqlite(conn, &info, schema_ver, seq) {
                error!(
                    "failed forced columnar rebuild for '{}': {e}; falling back to SQLite",
                    info.name
                );
                tbl.mark_not_ready();
            } else {
                schemas_guard.insert(key, info);
            }
        }
    }
}

impl DbSchemaProvider for ColumnarStore {
    fn table_columns(&self, table_name_lower: &str) -> Option<Vec<String>> {
        self.table_columns.read().get(table_name_lower).cloned()
    }

    fn view_definition(&self, view_name_lower: &str) -> Option<String> {
        self.views.read().get(view_name_lower).cloned()
    }

    fn view_columns(&self, view_name_lower: &str) -> Option<Vec<String>> {
        self.view_columns.read().get(view_name_lower).cloned()
    }

    fn has_any_views(&self) -> bool {
        !self.views.read().is_empty()
    }

    fn is_shadow_table(&self, table_name_lower: &str) -> bool {
        self.shadow_tables.read().contains(table_name_lower)
    }

    fn is_virtual_table(&self, table_name_lower: &str) -> bool {
        self.virtual_tables.read().contains(table_name_lower)
    }
}

fn is_same_columns(
    a: &[crate::sqlite_util::TableColumnInfo],
    b: &[crate::sqlite_util::TableColumnInfo],
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(x, y)| {
        x.name.eq_ignore_ascii_case(&y.name)
            && x.decl_type.eq_ignore_ascii_case(&y.decl_type)
            && x.pk == y.pk
    })
}

fn is_same_table_schema(prev: &TableSchemaInfo, cur: &TableSchemaInfo) -> bool {
    prev.has_rowid == cur.has_rowid
        && prev.rootpage == cur.rootpage
        && prev.collated_columns == cur.collated_columns
        && is_same_columns(&prev.columns, &cur.columns)
}

fn is_null_default(def: &Option<String>) -> bool {
    match def {
        None => true,
        Some(v) => {
            let t = v.trim();
            t.is_empty() || t.eq_ignore_ascii_case("NULL")
        }
    }
}

fn is_pure_append_null_columns(prev: &TableSchemaInfo, cur: &TableSchemaInfo) -> bool {
    prev.has_rowid == cur.has_rowid
        && prev.rootpage == cur.rootpage
        && cur.columns.len() > prev.columns.len()
        && is_same_columns(&prev.columns, &cur.columns[..prev.columns.len()])
        && cur.columns[prev.columns.len()..]
            .iter()
            .all(|c| is_null_default(&c.default_value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_util::open_sqlite_conn;
    use rustsql_common::{ColumnarConfig, SqlValue, SqliteConfig};

    #[test]
    fn failed_ctas_rebuild_and_on_commit_error_mark_table_not_ready() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("main.db");
        let col_dir = dir.path().join("columnar");
        let conn = open_sqlite_conn(&db_path, &SqliteConfig::default(), false).unwrap();
        crate::sqlite_util::with_internal_meta_access(|| {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS _rustsql_meta (table_name TEXT PRIMARY KEY, committed_seq INTEGER NOT NULL) WITHOUT ROWID;",
            )
        })
        .unwrap();

        let store = ColumnarStore::open(
            "default".to_string(),
            col_dir.clone(),
            ColumnarConfig::default(),
            &conn,
        )
        .unwrap();

        // 1. Place a regular file at `columnar/ctas_fail` so rebuilding CTAS fails with ENOTDIR.
        std::fs::create_dir_all(&col_dir).unwrap();
        std::fs::write(col_dir.join("ctas_fail"), b"block-dir").unwrap();
        conn.execute_batch("CREATE TABLE ctas_fail AS SELECT 1 AS id, 'x' AS v;")
            .unwrap();
        let ver = get_schema_version(&conn).unwrap();
        store.on_schema_change(&conn, ver);
        let ctas_tbl = store.get_table("ctas_fail").expect("ctas table registered");
        assert!(
            !ctas_tbl.snapshot().columnar_ready,
            "failed CTAS rebuild must mark columnar_ready=false so OLAP falls back to SQLite"
        );

        // 2. Normal table whose on_commit fails (column count mismatch) must also degrade to not ready.
        conn.execute_batch("CREATE TABLE ok_tbl (id INTEGER PRIMARY KEY, v TEXT);")
            .unwrap();
        let ver2 = get_schema_version(&conn).unwrap();
        store.on_schema_change(&conn, ver2);
        let ok_tbl = store.get_table("ok_tbl").unwrap();
        assert!(ok_tbl.snapshot().columnar_ready);

        // Feed a malformed RowChange with wrong column count to trigger apply_changes error.
        store.on_commit(
            &conn,
            vec![RowChange::Insert {
                table: "ok_tbl".into(),
                rowid: 1,
                values: vec![SqlValue::Integer(1)], // missing column `v`
            }],
            1,
        );
        assert!(
            !ok_tbl.snapshot().columnar_ready,
            "failed on_commit must degrade columnar_ready=false instead of serving stale data"
        );
    }
}
