mod snapshot;
mod storage;

pub use snapshot::{
    DeltaEntry, TableManifest, TableSnapshot, affinity_to_arrow_type, build_arrow_schemas,
    compute_pk_rowid,
};

use crate::columnar::segment::{SegmentCacheBudget, encode_rowid};
use crate::sqlite_util::TableSchemaInfo;
use crate::writer::RowChange;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use roaring::RoaringTreemap;
use rustsql_common::{ColumnarConfig, Result, SqlValue};
use snapshot::{build_storage_batch, extract_pk_indices};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tracing::warn;

/// Manages a single table's columnar snapshot, atomic mutations, Parquet flush & compaction.
pub struct ColumnarTable {
    pub table_name: String,
    pub dir: PathBuf,
    pub(super) snapshot: ArcSwap<TableSnapshot>,
    /// Serializes short in-memory snapshot commits & flushes while readers stay lock-free.
    pub(super) mutate_lock: Mutex<()>,
    /// Serializes background compaction disk I/O without blocking writer commits.
    pub(super) compact_lock: Mutex<()>,
    /// Monotonic segment ID generator shared across flush, rebuild, and off-lock compaction.
    pub(super) next_seg_id: AtomicU64,
    /// Set when the table has been dropped so in-flight flushes/compactions abort cleanly
    /// and never resurrect directories or overwrite a recreated same-name table's manifest.
    pub(super) dropped: AtomicBool,
    pub(super) budget: Arc<SegmentCacheBudget>,
    pub(super) cfg: ColumnarConfig,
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
        let indexed_columns: HashSet<String> = info.indexed_columns.iter().cloned().collect();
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
            indexed_columns,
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
            dropped: AtomicBool::new(false),
            budget,
            cfg,
        }
    }

    pub fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }

    /// Degrade this table's columnar mirror so OLAP queries safely fall back to SQLite
    /// after a write-apply or DDL-rebuild error instead of serving stale or incomplete rows.
    pub fn mark_not_ready(&self) {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        if !old.columnar_ready {
            return;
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
            indexed_columns: old.indexed_columns.clone(),
            segments: old.segments.clone(),
            deltas: old.deltas.clone(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: false,
            last_flush: old.last_flush,
        };
        self.snapshot.store(Arc::new(next));
    }

    /// Mark this table dropped, wait for any in-flight flush or compaction to exit under locks,
    /// and schedule all existing segments for deferred deletion once readers release them.
    pub fn mark_dropped_and_drain(&self) {
        self.dropped.store(true, Ordering::Release);
        let _compact_guard = self.compact_lock.lock();
        let _mutate_guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        for seg in &old.segments {
            seg.mark_for_deletion();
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
            indexed_columns: old.indexed_columns.clone(),
            segments: Vec::new(),
            deltas: Vec::new(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: false,
            last_flush: old.last_flush,
        };
        self.snapshot.store(Arc::new(next));
    }

    pub(super) fn alloc_seg_id(&self) -> u64 {
        self.next_seg_id.fetch_add(1, Ordering::AcqRel)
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
            return Ok(());
        }
        if !old.columnar_ready {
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
                indexed_columns: old.indexed_columns.clone(),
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

        let mut deleted_old_rowids = RoaringTreemap::new();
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
                        deleted_old_rowids.insert(encode_rowid(eff_new));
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

        let mut new_segments = old.segments.clone();
        let mut new_deltas = old.deltas.clone();

        if !deleted_old_rowids.is_empty() {
            for seg in &mut new_segments {
                let seg_min = encode_rowid(seg.meta.min_rowid);
                let seg_max = encode_rowid(seg.meta.max_rowid);
                let range_overlaps = deleted_old_rowids
                    .iter()
                    .any(|enc| enc >= seg_min && enc <= seg_max && !seg.deleted.contains(enc));
                if range_overlaps {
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
            indexed_columns: old.indexed_columns.clone(),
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
        if self.is_dropped() {
            return;
        }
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
            indexed_columns: new_info.indexed_columns.iter().cloned().collect(),
            segments: old.segments.clone(),
            deltas: old.deltas.clone(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: old.columnar_ready,
            last_flush: old.last_flush,
        };
        if let Err(e) = storage::persist_manifest(&self.dir, &next) {
            warn!(
                "failed to persist manifest after ADD COLUMN for '{}': {e}",
                next.table_name
            );
        }
        self.snapshot.store(Arc::new(next));
    }

    /// Update cached SQLite leading indexed columns after `CREATE INDEX` / `DROP INDEX`
    /// without rewriting any Parquet files.
    pub fn update_indexed_columns(&self, cols: &[String]) {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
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
            indexed_columns: cols.iter().cloned().collect(),
            segments: old.segments.clone(),
            deltas: old.deltas.clone(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: old.columnar_ready,
            last_flush: old.last_flush,
        };
        self.snapshot.store(Arc::new(next));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_util::TableColumnInfo;

    #[test]
    fn update_moving_to_existing_rowid_marks_target_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let info = TableSchemaInfo {
            name: "t".to_string(),
            create_sql: "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)".to_string(),
            rootpage: 2,
            columns: vec![
                TableColumnInfo {
                    cid: 0,
                    name: "id".to_string(),
                    decl_type: "INTEGER".to_string(),
                    not_null: true,
                    pk: 1,
                    default_value: None,
                },
                TableColumnInfo {
                    cid: 1,
                    name: "v".to_string(),
                    decl_type: "TEXT".to_string(),
                    not_null: false,
                    pk: 0,
                    default_value: None,
                },
            ],
            has_rowid: true,
            collated_columns: Vec::new(),
            indexed_columns: vec!["id".to_string()],
        };
        let tbl = ColumnarTable::new_empty(
            &info,
            1,
            dir.path().to_path_buf(),
            SegmentCacheBudget::new(8),
            ColumnarConfig::default(),
            true,
        );
        let ins1 = RowChange::Insert {
            table: "t".into(),
            rowid: 1,
            values: vec![SqlValue::Integer(1), SqlValue::Text("a".into())],
        };
        let ins2 = RowChange::Insert {
            table: "t".into(),
            rowid: 2,
            values: vec![SqlValue::Integer(2), SqlValue::Text("b".into())],
        };
        tbl.apply_changes(&[&ins1, &ins2], 1).unwrap();

        // Update rowid 1 -> rowid 2 without an explicit prior Delete for rowid 2
        let upd = RowChange::Update {
            table: "t".into(),
            old_rowid: 1,
            new_rowid: 2,
            old_values: None,
            values: vec![SqlValue::Integer(2), SqlValue::Text("replaced".into())],
        };
        tbl.apply_changes(&[&upd], 2).unwrap();

        let snap = tbl.snapshot();
        // Delta 0 originally held rowids 1 and 2; BOTH must now be marked deleted so only Delta 1's rowid 2 is live.
        assert!(snap.deltas[0].deleted.contains(encode_rowid(1)));
        assert!(snap.deltas[0].deleted.contains(encode_rowid(2)));
        assert_eq!(snap.total_live_rows(), 1);
    }

    #[test]
    fn dropped_table_never_resurrects_directory_on_flush_or_compact() {
        let dir = tempfile::tempdir().unwrap();
        let tbl_dir = dir.path().join("ephemeral");
        let info = TableSchemaInfo {
            name: "ephemeral".to_string(),
            create_sql: "CREATE TABLE ephemeral (id INTEGER PRIMARY KEY, v TEXT)".to_string(),
            rootpage: 2,
            columns: vec![
                TableColumnInfo {
                    cid: 0,
                    name: "id".to_string(),
                    decl_type: "INTEGER".to_string(),
                    not_null: true,
                    pk: 1,
                    default_value: None,
                },
                TableColumnInfo {
                    cid: 1,
                    name: "v".to_string(),
                    decl_type: "TEXT".to_string(),
                    not_null: false,
                    pk: 0,
                    default_value: None,
                },
            ],
            has_rowid: true,
            collated_columns: Vec::new(),
            indexed_columns: vec!["id".to_string()],
        };
        let tbl = ColumnarTable::new_empty(
            &info,
            1,
            tbl_dir.clone(),
            SegmentCacheBudget::new(8),
            ColumnarConfig::default(),
            true,
        );
        let ins = RowChange::Insert {
            table: "ephemeral".into(),
            rowid: 1,
            values: vec![SqlValue::Integer(1), SqlValue::Text("x".into())],
        };
        tbl.apply_changes(&[&ins], 1).unwrap();
        tbl.mark_dropped_and_drain();
        let _ = std::fs::remove_dir_all(&tbl_dir);

        assert!(!tbl.flush_deltas(true).unwrap());
        assert!(!tbl.compact(true).unwrap());
        assert!(
            !tbl_dir.exists(),
            "dropped table flush/compact must never recreate table directory or manifest"
        );
    }
}
