use crate::columnar::segment::{
    ROWID_COL_NAME, SegmentCacheBudget, SegmentEntry, SegmentManifestEntry, encode_rowid,
    extract_rowids_from_batch, write_parquet_segment,
};
use crate::sqlite_util::{TableSchemaInfo, map_sqlite_err, rusqlite_ref_to_sql_value};
use crate::writer::RowChange;
use arc_swap::ArcSwap;
use datafusion::arrow::array::{
    ArrayRef, BinaryBuilder, Float64Builder, Int64Builder, RecordBatch, StringBuilder,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use parking_lot::Mutex;
use roaring::RoaringTreemap;
use rusqlite::Connection;
use rustsql_common::{
    ColumnAffinity, ColumnarConfig, Result, RustSqlError, SqlValue, TableStats,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tracing::{debug, info, warn};

/// Persisted per-table manifest saved atomically in `columnar/<table>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableManifest {
    pub table_name: String,
    #[serde(default)]
    pub schema_fingerprint: String,
    pub schema_version: i64,
    pub next_seg_id: u64,
    pub flushed_seq: u64,
    pub dirty_columns: Vec<String>,
    pub segments: Vec<SegmentManifestEntry>,
    /// Serialized RoaringTreemap bytes per segment id (hex encoded for clean JSON).
    pub segment_deletes_hex: HashMap<u64, String>,
}

#[derive(Debug)]
pub struct DeltaEntry {
    pub batch: Arc<RecordBatch>,
    pub rowids: RoaringTreemap,
    pub deleted: Arc<RoaringTreemap>,
}

impl DeltaEntry {
    pub fn live_rows(&self) -> u64 {
        (self.batch.num_rows() as u64).saturating_sub(self.deleted.len())
    }

    pub fn with_deleted(&self, new_deleted: Arc<RoaringTreemap>) -> Self {
        Self {
            batch: Arc::clone(&self.batch),
            rowids: self.rowids.clone(),
            deleted: new_deleted,
        }
    }
}

/// Deterministic 64-bit FNV-1a synthetic rowid for `WITHOUT ROWID` tables based on PK column values.
pub fn compute_pk_rowid(values: &[SqlValue], pk_indices: &[usize]) -> i64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x100000001b3);
        }
    };
    for &idx in pk_indices {
        let v = values.get(idx).unwrap_or(&SqlValue::Null);
        feed(&mut h, &[v.type_tag()]);
        match v {
            SqlValue::Null => {}
            SqlValue::Integer(x) => feed(&mut h, &x.to_le_bytes()),
            SqlValue::Real(x) => {
                // Normalize -0.0 to +0.0 to match SQLite primary key equality semantics
                let norm = if *x == 0.0 { 0.0f64 } else { *x };
                feed(&mut h, &norm.to_bits().to_le_bytes());
            }
            SqlValue::Text(s) => {
                feed(&mut h, &(s.len() as u32).to_le_bytes());
                feed(&mut h, s.as_bytes());
            }
            SqlValue::Blob(b) => {
                feed(&mut h, &(b.len() as u32).to_le_bytes());
                feed(&mut h, b);
            }
        }
    }
    h as i64
}

fn extract_pk_indices(info: &TableSchemaInfo) -> Vec<usize> {
    let mut pks: Vec<(i32, usize)> = info
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.pk > 0)
        .map(|(idx, c)| (c.pk, idx))
        .collect();
    pks.sort_by_key(|(ord, _)| *ord);
    if pks.is_empty() {
        (0..info.columns.len()).collect()
    } else {
        pks.into_iter().map(|(_, idx)| idx).collect()
    }
}

/// Lock-free immutable snapshot read by DataFusion OLAP queries.
#[derive(Debug)]
pub struct TableSnapshot {
    pub table_name: String,
    pub has_rowid: bool,
    pub pk_col_indices: Vec<usize>,
    pub schema_fingerprint: String,
    pub schema_version: i64,
    pub user_schema: SchemaRef,
    /// Lowercased column-name schema exposed to DataFusion for SQLite case-insensitive matching.
    pub olap_schema: SchemaRef,
    pub storage_schema: SchemaRef,
    pub column_affinities: Vec<ColumnAffinity>,
    pub dirty_columns: HashSet<String>,
    pub segments: Vec<Arc<SegmentEntry>>,
    pub deltas: Vec<Arc<DeltaEntry>>,
    pub next_seg_id: u64,
    pub committed_seq: u64,
    pub flushed_seq: u64,
    pub columnar_ready: bool,
    pub last_flush: Instant,
}

impl TableSnapshot {
    pub fn total_live_rows(&self) -> u64 {
        let seg_rows: u64 = self.segments.iter().map(|s| s.live_rows()).sum();
        let delta_rows: u64 = self.deltas.iter().map(|d| d.live_rows()).sum();
        seg_rows + delta_rows
    }

    pub fn delta_raw_rows(&self) -> u64 {
        self.deltas.iter().map(|d| d.batch.num_rows() as u64).sum()
    }

    pub fn total_deleted_rows(&self) -> u64 {
        let seg_del: u64 = self.segments.iter().map(|s| s.deleted.len()).sum();
        let delta_del: u64 = self.deltas.iter().map(|d| d.deleted.len()).sum();
        seg_del + delta_del
    }

    pub fn delete_ratio(&self) -> f64 {
        let raw: u64 = self.segments.iter().map(|s| s.meta.row_count).sum();
        if raw == 0 {
            return 0.0;
        }
        let del: u64 = self.segments.iter().map(|s| s.deleted.len()).sum();
        del as f64 / raw as f64
    }

    pub fn stats(&self, db_name: &str) -> TableStats {
        let mut dirty: Vec<String> = self.dirty_columns.iter().cloned().collect();
        dirty.sort();
        TableStats {
            database: db_name.to_string(),
            table_name: self.table_name.clone(),
            total_rows: self.total_live_rows(),
            segments: self.segments.len(),
            delta_rows: self.deltas.iter().map(|d| d.live_rows()).sum(),
            deleted_rows: self.total_deleted_rows(),
            dirty_columns: dirty,
            columnar_ready: self.columnar_ready,
            committed_seq: self.committed_seq,
            flushed_seq: self.flushed_seq,
        }
    }
}

pub fn build_arrow_schemas(
    info: &TableSchemaInfo,
) -> (SchemaRef, SchemaRef, SchemaRef, Vec<ColumnAffinity>) {
    let mut user_fields = Vec::with_capacity(info.columns.len());
    let mut olap_fields = Vec::with_capacity(info.columns.len());
    let mut storage_fields = Vec::with_capacity(info.columns.len() + 1);
    let mut affinities = Vec::with_capacity(info.columns.len());

    storage_fields.push(Field::new(ROWID_COL_NAME, DataType::Int64, false));

    for col in &info.columns {
        let aff = ColumnAffinity::from_decl_type(&col.decl_type);
        let dt = affinity_to_arrow_type(aff);
        let f = Field::new(&col.name, dt.clone(), true);
        let olap_f = Field::new(col.name.to_ascii_lowercase(), dt, true);
        user_fields.push(f.clone());
        olap_fields.push(olap_f);
        storage_fields.push(f);
        affinities.push(aff);
    }

    (
        Arc::new(Schema::new(user_fields)),
        Arc::new(Schema::new(olap_fields)),
        Arc::new(Schema::new(storage_fields)),
        affinities,
    )
}

pub fn affinity_to_arrow_type(aff: ColumnAffinity) -> DataType {
    match aff {
        ColumnAffinity::Integer => DataType::Int64,
        ColumnAffinity::Real | ColumnAffinity::Numeric => DataType::Float64,
        ColumnAffinity::Text => DataType::Utf8,
        ColumnAffinity::Blob => DataType::Binary,
    }
}

/// Manages a single table's columnar snapshot, atomic mutations, Parquet flush & compaction.
pub struct ColumnarTable {
    pub table_name: String,
    pub dir: PathBuf,
    snapshot: ArcSwap<TableSnapshot>,
    /// Serializes short in-memory snapshot commits & flushes while readers stay lock-free.
    mutate_lock: Mutex<()>,
    /// Serializes background compaction disk I/O without blocking writer commits.
    compact_lock: Mutex<()>,
    /// Monotonic segment ID generator shared across flush, rebuild, and off-lock compaction.
    next_seg_id: AtomicU64,
    budget: Arc<SegmentCacheBudget>,
    cfg: ColumnarConfig,
}

impl ColumnarTable {
    pub fn new_empty(
        info: &TableSchemaInfo,
        schema_version: i64,
        dir: PathBuf,
        budget: Arc<SegmentCacheBudget>,
        cfg: ColumnarConfig,
        columnar_ready: bool,
    ) -> Self {
        let (user_schema, olap_schema, storage_schema, column_affinities) =
            build_arrow_schemas(info);
        let mut dirty_columns = HashSet::new();
        for c in &info.collated_columns {
            dirty_columns.insert(c.clone());
        }
        let snap = TableSnapshot {
            table_name: info.name.clone(),
            has_rowid: info.has_rowid,
            pk_col_indices: extract_pk_indices(info),
            schema_fingerprint: info.schema_fingerprint(),
            schema_version,
            user_schema,
            olap_schema,
            storage_schema,
            column_affinities,
            dirty_columns,
            segments: Vec::new(),
            deltas: Vec::new(),
            next_seg_id: 1,
            committed_seq: 0,
            flushed_seq: 0,
            columnar_ready,
            last_flush: Instant::now(),
        };
        Self {
            table_name: info.name.clone(),
            dir,
            snapshot: ArcSwap::from_pointee(snap),
            mutate_lock: Mutex::new(()),
            compact_lock: Mutex::new(()),
            next_seg_id: AtomicU64::new(1),
            budget,
            cfg,
        }
    }

    fn alloc_seg_id(&self) -> u64 {
        self.next_seg_id.fetch_add(1, Ordering::AcqRel)
    }

    /// Try restoring existing Parquet segments from `manifest.json` if it matches this table's
    /// per-table `schema_fingerprint` and SQLite's `committed_seq`.
    pub fn load_or_init(
        info: &TableSchemaInfo,
        schema_version: i64,
        sqlite_committed_seq: u64,
        dir: PathBuf,
        budget: Arc<SegmentCacheBudget>,
        cfg: ColumnarConfig,
    ) -> (Self, bool) {
        let manifest_path = dir.join("manifest.json");
        let expected_fp = info.schema_fingerprint();
        if manifest_path.exists()
            && let Ok(raw) = std::fs::read_to_string(&manifest_path)
            && let Ok(manifest) = serde_json::from_str::<TableManifest>(&raw)
            && !manifest.schema_fingerprint.is_empty()
            && manifest.schema_fingerprint == expected_fp
            && manifest.flushed_seq == sqlite_committed_seq
        {
            let mut segments = Vec::with_capacity(manifest.segments.len());
            let mut all_ok = true;
            let mut max_id = manifest.next_seg_id.max(1);
            for entry in manifest.segments {
                max_id = max_id.max(entry.seg_id.saturating_add(1));
                let seg_path = dir.join(&entry.file_name);
                // Verify segment file exists, is non-empty, and has a valid Parquet footer
                // so a power-loss zero-byte file triggers a clean rebuild instead of runtime failures.
                let valid_parquet = std::fs::File::open(&seg_path)
                    .ok()
                    .and_then(|f| {
                        let len = f.metadata().ok()?.len();
                        if len == 0 {
                            return None;
                        }
                        datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(f).ok()
                    })
                    .is_some();
                if !valid_parquet {
                    all_ok = false;
                    break;
                }
                let deleted = match manifest.segment_deletes_hex.get(&entry.seg_id) {
                    Some(hex) => {
                        let Ok(bytes) = rustsql_common::auth::hex_decode(hex) else {
                            all_ok = false;
                            break;
                        };
                        let Ok(map) = RoaringTreemap::deserialize_from(bytes.as_slice()) else {
                            all_ok = false;
                            break;
                        };
                        map
                    }
                    None => RoaringTreemap::new(),
                };

                segments.push(Arc::new(SegmentEntry::new(
                    entry,
                    seg_path,
                    Arc::new(deleted),
                    None,
                    None,
                    Arc::clone(&budget),
                )));
            }
            if all_ok {
                let (user_schema, olap_schema, storage_schema, column_affinities) =
                    build_arrow_schemas(info);
                let mut dirty_columns: HashSet<String> = manifest.dirty_columns.into_iter().collect();
                for c in &info.collated_columns {
                    dirty_columns.insert(c.clone());
                }
                let snap = TableSnapshot {
                    table_name: info.name.clone(),
                    has_rowid: info.has_rowid,
                    pk_col_indices: extract_pk_indices(info),
                    schema_fingerprint: expected_fp,
                    schema_version,
                    user_schema,
                    olap_schema,
                    storage_schema,
                    column_affinities,
                    dirty_columns,
                    segments,
                    deltas: Vec::new(),
                    next_seg_id: max_id,
                    committed_seq: sqlite_committed_seq,
                    flushed_seq: manifest.flushed_seq,
                    columnar_ready: true,
                    last_flush: Instant::now(),
                };
                debug!(
                    "restored columnar table '{}' ({} segments, seq={})",
                    info.name,
                    snap.segments.len(),
                    sqlite_committed_seq
                );
                return (
                    Self {
                        table_name: info.name.clone(),
                        dir,
                        snapshot: ArcSwap::from_pointee(snap),
                        mutate_lock: Mutex::new(()),
                        compact_lock: Mutex::new(()),
                        next_seg_id: AtomicU64::new(max_id),
                        budget,
                        cfg,
                    },
                    false, // does not need rebuild
                );
            }
        }

        // Needs initial export / crash-recovery rebuild
        let tbl = Self::new_empty(info, schema_version, dir, budget, cfg, false);
        (tbl, true)
    }

    pub fn snapshot(&self) -> Arc<TableSnapshot> {
        self.snapshot.load_full()
    }

    /// Synchronously apply committed row changes from the Writer thread into memory DeltaBuffer.
    /// Guarantees read-your-writes strong consistency for OLAP queries immediately on commit.
    pub fn apply_changes(&self, changes: &[&RowChange], committed_seq: u64) -> Result<()> {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        if committed_seq > 0 && committed_seq <= old.flushed_seq {
            // Already captured by a full rebuild_from_sqlite at this or newer sequence.
            return Ok(());
        }
        if !old.columnar_ready {
            // Table is currently rebuilding; update committed_seq so readers/rebuilds observe progress.
            let next = TableSnapshot {
                table_name: old.table_name.clone(),
                has_rowid: old.has_rowid,
                pk_col_indices: old.pk_col_indices.clone(),
                schema_fingerprint: old.schema_fingerprint.clone(),
                schema_version: old.schema_version,
                user_schema: Arc::clone(&old.user_schema),
                olap_schema: Arc::clone(&old.olap_schema),
                storage_schema: Arc::clone(&old.storage_schema),
                column_affinities: old.column_affinities.clone(),
                dirty_columns: old.dirty_columns.clone(),
                segments: old.segments.clone(),
                deltas: old.deltas.clone(),
                next_seg_id: self.next_seg_id.load(Ordering::Acquire),
                committed_seq,
                flushed_seq: old.flushed_seq,
                columnar_ready: false,
                last_flush: old.last_flush,
            };
            self.snapshot.store(Arc::new(next));
            return Ok(());
        }

        // Deduplicate changes within the same commit batch by rowid so multi-update/delete-in-same-tx
        // produces a mathematically exact delta.
        let mut deleted_old_rowids: RoaringTreemap = RoaringTreemap::new();
        let mut final_inserts: HashMap<i64, Vec<SqlValue>> = HashMap::new();
        let mut insert_order: Vec<i64> = Vec::new();

        for ch in changes {
            match ch {
                RowChange::Insert { rowid, values, .. } => {
                    let eff_id = if old.has_rowid {
                        *rowid
                    } else {
                        compute_pk_rowid(values, &old.pk_col_indices)
                    };
                    if !final_inserts.contains_key(&eff_id) {
                        // Defensively mark any pre-existing row with the same rowid as deleted
                        // (guards INSERT OR REPLACE paths that overwrite without emitting Delete).
                        deleted_old_rowids.insert(encode_rowid(eff_id));
                        insert_order.push(eff_id);
                    }
                    final_inserts.insert(eff_id, values.clone());
                }
                RowChange::Update {
                    old_rowid,
                    new_rowid,
                    old_values,
                    values,
                    ..
                } => {
                    let eff_old = if old.has_rowid {
                        *old_rowid
                    } else if let Some(ov) = old_values {
                        compute_pk_rowid(ov, &old.pk_col_indices)
                    } else {
                        compute_pk_rowid(values, &old.pk_col_indices)
                    };
                    let eff_new = if old.has_rowid {
                        *new_rowid
                    } else {
                        compute_pk_rowid(values, &old.pk_col_indices)
                    };
                    if final_inserts.remove(&eff_old).is_none() {
                        deleted_old_rowids.insert(encode_rowid(eff_old));
                    }
                    if !final_inserts.contains_key(&eff_new) {
                        insert_order.push(eff_new);
                    }
                    final_inserts.insert(eff_new, values.clone());
                }
                RowChange::Delete {
                    old_rowid,
                    old_values,
                    ..
                } => {
                    let eff_old = if old.has_rowid {
                        *old_rowid
                    } else if let Some(ov) = old_values {
                        compute_pk_rowid(ov, &old.pk_col_indices)
                    } else {
                        *old_rowid
                    };
                    if final_inserts.remove(&eff_old).is_none() {
                        deleted_old_rowids.insert(encode_rowid(eff_old));
                    }
                }
            }
        }

        // Mark deleted_old_rowids on pre-existing segments and deltas (never on the newly appended delta)
        let mut new_segments = old.segments.clone();
        let mut new_deltas = old.deltas.clone();

        if !deleted_old_rowids.is_empty() {
            for seg in &mut new_segments {
                let seg_min = encode_rowid(seg.meta.min_rowid);
                let seg_max = encode_rowid(seg.meta.max_rowid);
                // Fast O(1) range pre-check before intersecting with the segment's exact rowid set.
                let range_overlaps = deleted_old_rowids
                    .iter()
                    .any(|enc| enc >= seg_min && enc <= seg_max && !seg.deleted.contains(enc));
                if range_overlaps {
                    // Exact intersection prevents phantom deletes from corrupting `seg.live_rows()`,
                    // which is critical for WITHOUT ROWID tables (64-bit hash rowids) and sparse segments.
                    let seg_rowids = seg.rowids()?;
                    let exact_hits = seg_rowids.as_ref() & &deleted_old_rowids;
                    if !exact_hits.is_empty() && !exact_hits.is_subset(&seg.deleted) {
                        let mut next_del = (*seg.deleted).clone();
                        next_del |= exact_hits;
                        *seg = Arc::new(seg.with_deleted(Arc::new(next_del)));
                    }
                }
            }

            for delta in &mut new_deltas {
                let intersection = &delta.rowids & &deleted_old_rowids;
                if !intersection.is_empty() {
                    let mut next_del = (*delta.deleted).clone();
                    next_del |= intersection;
                    *delta = Arc::new(delta.with_deleted(Arc::new(next_del)));
                }
            }
        }

        // Build new Arrow RecordBatch for inserted/updated rows
        let mut new_dirty = old.dirty_columns.clone();
        if !final_inserts.is_empty() {
            let mut rows_vec: Vec<(i64, Vec<SqlValue>)> = Vec::with_capacity(final_inserts.len());
            for rid in insert_order {
                if let Some(vals) = final_inserts.remove(&rid) {
                    rows_vec.push((rid, vals));
                }
            }
            let (batch, rowids) = build_storage_batch(
                &old.storage_schema,
                &old.column_affinities,
                &rows_vec,
                &mut new_dirty,
            )?;
            new_deltas.push(Arc::new(DeltaEntry {
                batch: Arc::new(batch),
                rowids,
                deleted: Arc::new(RoaringTreemap::new()),
            }));
        }

        let next = TableSnapshot {
            table_name: old.table_name.clone(),
            has_rowid: old.has_rowid,
            pk_col_indices: old.pk_col_indices.clone(),
            schema_fingerprint: old.schema_fingerprint.clone(),
            schema_version: old.schema_version,
            user_schema: Arc::clone(&old.user_schema),
            olap_schema: Arc::clone(&old.olap_schema),
            storage_schema: Arc::clone(&old.storage_schema),
            column_affinities: old.column_affinities.clone(),
            dirty_columns: new_dirty,
            segments: new_segments,
            deltas: new_deltas,
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: old.columnar_ready,
            last_flush: old.last_flush,
        };
        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    /// Update schema after `ALTER TABLE ADD COLUMN` (with NULL default) without rewriting historical Parquet files.
    pub fn apply_add_columns(&self, new_info: &TableSchemaInfo, new_schema_version: i64) {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        let (user_schema, olap_schema, storage_schema, column_affinities) =
            build_arrow_schemas(new_info);

        let mut dirty_columns = old.dirty_columns.clone();
        for c in &new_info.collated_columns {
            dirty_columns.insert(c.clone());
        }
        let next = TableSnapshot {
            table_name: old.table_name.clone(),
            has_rowid: new_info.has_rowid,
            pk_col_indices: extract_pk_indices(new_info),
            schema_fingerprint: new_info.schema_fingerprint(),
            schema_version: new_schema_version,
            user_schema,
            olap_schema,
            storage_schema,
            column_affinities,
            dirty_columns,
            segments: old.segments.clone(),
            deltas: old.deltas.clone(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: old.columnar_ready,
            last_flush: old.last_flush,
        };
        if let Err(e) = persist_manifest(&self.dir, &next) {
            warn!("failed to persist manifest after ADD COLUMN for '{}': {e}", next.table_name);
        }
        self.snapshot.store(Arc::new(next));
    }

    /// Export the entire SQLite table cleanly into Parquet segments (used on initial load,
    /// crash recovery when manifest lags SQLite, VACUUM, or breaking DDL rebuild).
    /// Writes new segment IDs and atomically swaps snapshot + manifest BEFORE deleting old files
    /// so concurrent cold readers never encounter ENOENT.
    pub fn rebuild_from_sqlite(
        &self,
        conn: &Connection,
        info: &TableSchemaInfo,
        schema_version: i64,
        committed_seq: u64,
    ) -> Result<()> {
        let _compact_guard = self.compact_lock.lock();
        let _guard = self.mutate_lock.lock();
        let prev_snap = self.snapshot.load_full();
        let prev_paths: HashSet<PathBuf> = prev_snap
            .segments
            .iter()
            .map(|s| s.path.clone())
            .collect();
        let (user_schema, olap_schema, storage_schema, column_affinities) =
            build_arrow_schemas(info);

        std::fs::create_dir_all(&self.dir)?;

        // Collect orphan parquet files (not referenced by any live snapshot) to delete after swap
        let mut orphan_files: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("parquet")
                    && !prev_paths.contains(&p)
                {
                    orphan_files.push(p);
                }
            }
        }

        let pk_indices = extract_pk_indices(info);
        let escaped = info.name.replace('"', "\"\"");
        let col_list: String = info
            .columns
            .iter()
            .map(|c| format!("\"{}\"", c.name.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = if info.has_rowid {
            if col_list.is_empty() {
                format!("SELECT _rowid_ FROM \"{escaped}\" ORDER BY _rowid_")
            } else {
                format!("SELECT _rowid_, {col_list} FROM \"{escaped}\" ORDER BY _rowid_")
            }
        } else {
            format!("SELECT {col_list} FROM \"{escaped}\"")
        };

        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let mut rows_iter = stmt.query([]).map_err(map_sqlite_err)?;
        let num_user_cols = info.columns.len();

        let mut dirty_columns: HashSet<String> = info.collated_columns.iter().cloned().collect();
        let mut segments = Vec::new();
        let chunk_size = (self.cfg.flush_max_rows * 8).max(524_288);
        let mut buf: Vec<(i64, Vec<SqlValue>)> = Vec::with_capacity(chunk_size.min(524_288));

        while let Some(row) = rows_iter.next().map_err(map_sqlite_err)? {
            let mut vals = Vec::with_capacity(num_user_cols);
            let rid: i64 = if info.has_rowid {
                let r = row.get(0).map_err(map_sqlite_err)?;
                for i in 0..num_user_cols {
                    let v = row.get_ref(i + 1).map_err(map_sqlite_err)?;
                    vals.push(rusqlite_ref_to_sql_value(v));
                }
                r
            } else {
                for i in 0..num_user_cols {
                    let v = row.get_ref(i).map_err(map_sqlite_err)?;
                    vals.push(rusqlite_ref_to_sql_value(v));
                }
                compute_pk_rowid(&vals, &pk_indices)
            };
            buf.push((rid, vals));
            if buf.len() >= chunk_size {
                let (batch, rowids) = build_storage_batch(
                    &storage_schema,
                    &column_affinities,
                    &buf,
                    &mut dirty_columns,
                )?;
                let seg_id = self.alloc_seg_id();
                let meta =
                    write_parquet_segment(&self.dir, seg_id, &batch, &self.cfg.compression)?;
                let seg_path = self.dir.join(&meta.file_name);
                segments.push(Arc::new(SegmentEntry::new(
                    meta,
                    seg_path,
                    Arc::new(RoaringTreemap::new()),
                    Some(Arc::new(rowids)),
                    Some(Arc::new(batch)),
                    Arc::clone(&self.budget),
                )));
                buf.clear();
            }
        }

        if !buf.is_empty() {
            let (batch, rowids) = build_storage_batch(
                &storage_schema,
                &column_affinities,
                &buf,
                &mut dirty_columns,
            )?;
            let seg_id = self.alloc_seg_id();
            let meta = write_parquet_segment(&self.dir, seg_id, &batch, &self.cfg.compression)?;
            let seg_path = self.dir.join(&meta.file_name);
            segments.push(Arc::new(SegmentEntry::new(
                meta,
                seg_path,
                Arc::new(RoaringTreemap::new()),
                Some(Arc::new(rowids)),
                Some(Arc::new(batch)),
                Arc::clone(&self.budget),
            )));
        }

        let new_paths: HashSet<PathBuf> = segments.iter().map(|s| s.path.clone()).collect();
        let snap = TableSnapshot {
            table_name: info.name.clone(),
            has_rowid: info.has_rowid,
            pk_col_indices: pk_indices,
            schema_fingerprint: info.schema_fingerprint(),
            schema_version,
            user_schema,
            olap_schema,
            storage_schema,
            column_affinities,
            dirty_columns,
            segments,
            deltas: Vec::new(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq,
            flushed_seq: committed_seq,
            columnar_ready: true,
            last_flush: Instant::now(),
        };
        persist_manifest(&self.dir, &snap)?;
        info!(
            "rebuilt columnar table '{}': {} rows across {} segments",
            info.name,
            snap.total_live_rows(),
            snap.segments.len()
        );
        self.snapshot.store(Arc::new(snap));

        // Defer unlinking previously live segments until all in-flight cold readers drop prev_snap
        for seg in &prev_snap.segments {
            if !new_paths.contains(&seg.path) {
                seg.mark_for_deletion();
            }
        }
        for p in orphan_files {
            if !new_paths.contains(&p) {
                let _ = std::fs::remove_file(&p);
            }
        }
        Ok(())
    }

    /// Flush in-memory DeltaBuffer to a new Parquet segment and persist manifest.
    pub fn flush_deltas(&self, force: bool) -> Result<bool> {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        if !old.columnar_ready {
            return Ok(false);
        }

        let delta_rows = old.delta_raw_rows() as usize;
        let has_unflushed_seq = old.flushed_seq < old.committed_seq;
        let elapsed_ok = old.last_flush.elapsed().as_millis() as u64 >= self.cfg.flush_interval_ms;

        if !force
            && delta_rows < self.cfg.flush_max_rows
            && !(has_unflushed_seq && elapsed_ok)
        {
            return Ok(false);
        }

        if !has_unflushed_seq && old.deltas.is_empty() {
            return Ok(false);
        }

        // Collect all live rows from delta_batches
        let all_cols: Vec<usize> = (0..old.storage_schema.fields().len()).collect();
        let mut live_batches = Vec::new();
        for d in &old.deltas {
            if d.live_rows() == 0 {
                continue;
            }
            let aligned = crate::columnar::segment::align_and_filter_batch(
                &d.batch,
                &old.storage_schema,
                &all_cols,
                &d.deleted,
            )?;
            if aligned.num_rows() > 0 {
                live_batches.push(aligned);
            }
        }

        let mut new_segments = old.segments.clone();
        let mut newly_written_path: Option<PathBuf> = None;

        if !live_batches.is_empty() {
            let combined = if live_batches.len() == 1 {
                live_batches.pop().unwrap()
            } else {
                datafusion::arrow::compute::concat_batches(&old.storage_schema, &live_batches)
                    .map_err(|e| RustSqlError::Olap(format!("delta concat error: {e}")))?
            };

            if combined.num_rows() > 0 {
                let rowids = extract_rowids_from_batch(&combined)?;
                let seg_id = self.alloc_seg_id();
                let meta = write_parquet_segment(
                    &self.dir,
                    seg_id,
                    &combined,
                    &self.cfg.compression,
                )?;
                let seg_path = self.dir.join(&meta.file_name);
                newly_written_path = Some(seg_path.clone());
                new_segments.push(Arc::new(SegmentEntry::new(
                    meta,
                    seg_path,
                    Arc::new(RoaringTreemap::new()),
                    Some(Arc::new(rowids)),
                    Some(Arc::new(combined)),
                    Arc::clone(&self.budget),
                )));
            }
        }

        let next = TableSnapshot {
            table_name: old.table_name.clone(),
            has_rowid: old.has_rowid,
            pk_col_indices: old.pk_col_indices.clone(),
            schema_fingerprint: old.schema_fingerprint.clone(),
            schema_version: old.schema_version,
            user_schema: Arc::clone(&old.user_schema),
            olap_schema: Arc::clone(&old.olap_schema),
            storage_schema: Arc::clone(&old.storage_schema),
            column_affinities: old.column_affinities.clone(),
            dirty_columns: old.dirty_columns.clone(),
            segments: new_segments,
            deltas: Vec::new(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.committed_seq,
            columnar_ready: true,
            last_flush: Instant::now(),
        };
        if let Err(e) = persist_manifest(&self.dir, &next) {
            if let Some(p) = newly_written_path {
                let _ = std::fs::remove_file(p);
            }
            return Err(e);
        }
        self.snapshot.store(Arc::new(next));
        Ok(true)
    }

    /// Compact multiple segments and physically reclaim deleted rows.
    /// Heavy Parquet read/concat/compress I/O runs WITHOUT holding `mutate_lock` so writer commits
    /// are never blocked; any deletes or newly flushed segments arriving during compaction are merged
    /// atomically under a brief `mutate_lock` critical section.
    pub fn compact(&self, force: bool) -> Result<bool> {
        let _compact_guard = self.compact_lock.lock();
        let old = self.snapshot.load_full();
        if !old.columnar_ready || old.segments.is_empty() {
            return Ok(false);
        }

        let should_compact = force
            || old.segments.len() >= self.cfg.compact_min_segments
            || old.delete_ratio() >= self.cfg.compact_delete_ratio;
        if !should_compact {
            return Ok(false);
        }
        if !force && old.segments.len() == 1 && old.segments[0].deleted.is_empty() {
            return Ok(false);
        }

        let compacted_old_deletes: HashMap<u64, Arc<RoaringTreemap>> = old
            .segments
            .iter()
            .map(|s| (s.meta.seg_id, Arc::clone(&s.deleted)))
            .collect();

        // Phase 1 (off mutate_lock): read live rows & write compacted Parquet segments
        let mut all_live = Vec::new();
        for seg in &old.segments {
            let batches = seg.read_all_live(&old.storage_schema)?;
            all_live.extend(batches);
        }

        let mut new_segments: Vec<Arc<SegmentEntry>> = Vec::new();
        let mut written_paths: Vec<PathBuf> = Vec::new();

        if !all_live.is_empty() {
            let combined = if all_live.len() == 1 {
                all_live.pop().unwrap()
            } else {
                datafusion::arrow::compute::concat_batches(&old.storage_schema, &all_live)
                    .map_err(|e| RustSqlError::Olap(format!("compaction concat error: {e}")))?
            };

            let target_seg_rows = (self.cfg.flush_max_rows * 8).max(524_288);
            let mut offset = 0usize;
            while offset < combined.num_rows() {
                let len = target_seg_rows.min(combined.num_rows() - offset);
                let slice = combined.slice(offset, len);
                let rowids = extract_rowids_from_batch(&slice)?;
                let seg_id = self.alloc_seg_id();
                let meta = write_parquet_segment(
                    &self.dir,
                    seg_id,
                    &slice,
                    &self.cfg.compression,
                )?;
                let seg_path = self.dir.join(&meta.file_name);
                written_paths.push(seg_path.clone());
                new_segments.push(Arc::new(SegmentEntry::new(
                    meta,
                    seg_path,
                    Arc::new(RoaringTreemap::new()),
                    Some(Arc::new(rowids)),
                    Some(Arc::new(slice)),
                    Arc::clone(&self.budget),
                )));
                offset += len;
            }
        }

        // Phase 2 (brief mutate_lock): reconcile concurrent deletes/flushes and swap snapshot
        {
            let _guard = self.mutate_lock.lock();
            let cur = self.snapshot.load_full();
            if !cur.columnar_ready || cur.schema_fingerprint != old.schema_fingerprint {
                // Schema changed or table rebuilt concurrently; discard our compacted files cleanly.
                for p in written_paths {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(false);
            }

            // Collect any deletes applied to the compacted segments while we were compacting
            let mut concurrent_deletes = RoaringTreemap::new();
            let mut trailing_segments = Vec::new();
            for cur_seg in &cur.segments {
                if let Some(prev_del) = compacted_old_deletes.get(&cur_seg.meta.seg_id) {
                    if cur_seg.deleted.len() > prev_del.len() {
                        concurrent_deletes |= cur_seg.deleted.as_ref() - prev_del.as_ref();
                    }
                } else {
                    // Segment added by flush_deltas during compaction; preserve it!
                    trailing_segments.push(Arc::clone(cur_seg));
                }
            }

            if !concurrent_deletes.is_empty() {
                for seg in &mut new_segments {
                    let seg_rowids = seg.rowids()?;
                    let exact_hits = seg_rowids.as_ref() & &concurrent_deletes;
                    if !exact_hits.is_empty() {
                        *seg = Arc::new(seg.with_deleted(Arc::new(exact_hits)));
                    }
                }
            }

            new_segments.extend(trailing_segments);

            let next = TableSnapshot {
                table_name: cur.table_name.clone(),
                has_rowid: cur.has_rowid,
                pk_col_indices: cur.pk_col_indices.clone(),
                schema_fingerprint: cur.schema_fingerprint.clone(),
                schema_version: cur.schema_version,
                user_schema: Arc::clone(&cur.user_schema),
                olap_schema: Arc::clone(&cur.olap_schema),
                storage_schema: Arc::clone(&cur.storage_schema),
                column_affinities: cur.column_affinities.clone(),
                dirty_columns: cur.dirty_columns.clone(),
                segments: new_segments,
                deltas: cur.deltas.clone(),
                next_seg_id: self.next_seg_id.load(Ordering::Acquire),
                committed_seq: cur.committed_seq,
                flushed_seq: cur.flushed_seq,
                columnar_ready: true,
                last_flush: cur.last_flush,
            };
            if let Err(e) = persist_manifest(&self.dir, &next) {
                for p in written_paths {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
            self.snapshot.store(Arc::new(next));
        }

        // Phase 3 (off mutate_lock): defer unlinking superseded segments until all in-flight
        // cold readers holding `old` drop their `Arc<SegmentEntry>`.
        for seg in &old.segments {
            seg.mark_for_deletion();
        }
        Ok(true)
    }
}

fn persist_manifest(dir: &Path, snap: &TableSnapshot) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut deletes_hex = HashMap::new();
    for seg in &snap.segments {
        if !seg.deleted.is_empty() {
            let mut buf = Vec::new();
            seg.deleted
                .serialize_into(&mut buf)
                .map_err(|e| RustSqlError::Io(format!("roaring serialize error: {e}")))?;
            deletes_hex.insert(seg.meta.seg_id, rustsql_common::auth::hex_encode(&buf));
        }
    }

    let manifest = TableManifest {
        table_name: snap.table_name.clone(),
        schema_fingerprint: snap.schema_fingerprint.clone(),
        schema_version: snap.schema_version,
        next_seg_id: snap.next_seg_id,
        flushed_seq: snap.flushed_seq,
        dirty_columns: snap.dirty_columns.iter().cloned().collect(),
        segments: snap.segments.iter().map(|s| s.meta.clone()).collect(),
        segment_deletes_hex: deletes_hex,
    };

    let tmp_path = dir.join(".manifest.json.tmp");
    let final_path = dir.join("manifest.json");
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| RustSqlError::Internal(format!("manifest json error: {e}")))?;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, &final_path)?;
    crate::columnar::segment::sync_dir_best_effort(dir);
    Ok(())
}

/// Convert SQLite rows into an Arrow storage RecordBatch, detecting dynamic weak-type mismatches
/// and recording affected columns into `dirty_columns` so queries safely fall back to SQLite.
fn build_storage_batch(
    storage_schema: &SchemaRef,
    affinities: &[ColumnAffinity],
    rows: &[(i64, Vec<SqlValue>)],
    dirty_columns: &mut HashSet<String>,
) -> Result<(RecordBatch, RoaringTreemap)> {
    let n = rows.len();
    let mut rowid_builder = Int64Builder::with_capacity(n);
    let mut rowids = RoaringTreemap::new();
    for (rid, _) in rows {
        rowid_builder.append_value(*rid);
        rowids.insert(encode_rowid(*rid));
    }

    let mut cols: Vec<ArrayRef> = Vec::with_capacity(storage_schema.fields().len());
    cols.push(Arc::new(rowid_builder.finish()));

    for (col_idx, aff) in affinities.iter().enumerate() {
        let field_name = storage_schema.field(col_idx + 1).name();
        match aff {
            ColumnAffinity::Integer => {
                let mut b = Int64Builder::with_capacity(n);
                for (_, vals) in rows {
                    match vals.get(col_idx).unwrap_or(&SqlValue::Null) {
                        SqlValue::Null => b.append_null(),
                        SqlValue::Integer(v) => b.append_value(*v),
                        _ => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_null();
                        }
                    }
                }
                cols.push(Arc::new(b.finish()));
            }
            ColumnAffinity::Real => {
                let mut b = Float64Builder::with_capacity(n);
                for (_, vals) in rows {
                    match vals.get(col_idx).unwrap_or(&SqlValue::Null) {
                        SqlValue::Null => b.append_null(),
                        SqlValue::Real(v) => b.append_value(*v),
                        SqlValue::Integer(v) => b.append_value(*v as f64),
                        _ => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_null();
                        }
                    }
                }
                cols.push(Arc::new(b.finish()));
            }
            ColumnAffinity::Numeric => {
                // SQLite NUMERIC affinity preserves exact 64-bit INTEGER storage class and
                // precision (>2^53) rather than forcing Float64; mark dirty when integers appear
                // so queries referencing this column fall back to SQLite with exact semantics.
                let mut b = Float64Builder::with_capacity(n);
                for (_, vals) in rows {
                    match vals.get(col_idx).unwrap_or(&SqlValue::Null) {
                        SqlValue::Null => b.append_null(),
                        SqlValue::Real(v) => b.append_value(*v),
                        SqlValue::Integer(v) => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_value(*v as f64);
                        }
                        _ => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_null();
                        }
                    }
                }
                cols.push(Arc::new(b.finish()));
            }
            ColumnAffinity::Text => {
                let mut b = StringBuilder::with_capacity(n, n * 16);
                for (_, vals) in rows {
                    match vals.get(col_idx).unwrap_or(&SqlValue::Null) {
                        SqlValue::Null => b.append_null(),
                        SqlValue::Text(s) => b.append_value(s),
                        SqlValue::Integer(v) => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_value(v.to_string());
                        }
                        SqlValue::Real(v) => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_value(v.to_string());
                        }
                        SqlValue::Blob(_) => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_null();
                        }
                    }
                }
                cols.push(Arc::new(b.finish()));
            }
            ColumnAffinity::Blob => {
                let mut b = BinaryBuilder::with_capacity(n, n * 16);
                for (_, vals) in rows {
                    match vals.get(col_idx).unwrap_or(&SqlValue::Null) {
                        SqlValue::Null => b.append_null(),
                        SqlValue::Blob(bytes) => b.append_value(bytes),
                        _ => {
                            dirty_columns.insert(field_name.to_ascii_lowercase());
                            b.append_null();
                        }
                    }
                }
                cols.push(Arc::new(b.finish()));
            }
        }
    }

    let batch = RecordBatch::try_new(Arc::clone(storage_schema), cols)
        .map_err(|e| RustSqlError::Olap(format!("failed to build storage RecordBatch: {e}")))?;
    Ok((batch, rowids))
}
