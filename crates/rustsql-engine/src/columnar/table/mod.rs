mod snapshot;
mod sort_merge;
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
        let sort_key = info.infer_default_sort_key();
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
            sort_key,
            explicit_sort_key: false,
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
            sort_key: old.sort_key.clone(),
            explicit_sort_key: old.explicit_sort_key,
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
            sort_key: old.sort_key.clone(),
            explicit_sort_key: old.explicit_sort_key,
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
    pub fn apply_changes(&self, changes: Vec<RowChange>, committed_seq: u64) -> Result<()> {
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
                sort_key: old.sort_key.clone(),
                explicit_sort_key: old.explicit_sort_key,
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

        // Fast zero-clone, zero-HashMap path for pure strictly-ascending `INSERT` batches on
        // rowid tables (covers bulk loads & T5 batch inserts with O(1) non-overlapping segment skip).
        let is_pure_ascending_inserts = old.has_rowid
            && !changes.is_empty()
            && {
                let mut prev: Option<i64> = None;
                let mut ok = true;
                for ch in &changes {
                    match ch {
                        RowChange::Insert { rowid, .. } => {
                            if prev.is_some_and(|p| *rowid <= p) {
                                ok = false;
                                break;
                            }
                            prev = Some(*rowid);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                ok
            };

        let mut new_segments = old.segments.clone();
        let mut new_deltas = old.deltas.clone();
        let mut new_dirty = old.dirty_columns.clone();

        if is_pure_ascending_inserts {
            let mut rows_vec: Vec<(i64, Vec<SqlValue>)> = Vec::with_capacity(changes.len());
            for ch in changes {
                if let RowChange::Insert { rowid, values, .. } = ch {
                    rows_vec.push((rowid, values));
                }
            }
            let min_enc = encode_rowid(rows_vec[0].0);
            let max_enc = encode_rowid(rows_vec[rows_vec.len() - 1].0);

            let (batch, rowids) = build_storage_batch(
                &old.storage_schema,
                &old.column_affinities,
                &rows_vec,
                &mut new_dirty,
            )?;

            // Only touch existing segments/deltas whose rowid range actually overlaps [min_enc, max_enc].
            for seg in &mut new_segments {
                let seg_min = encode_rowid(seg.meta.min_rowid);
                let seg_max = encode_rowid(seg.meta.max_rowid);
                if max_enc < seg_min || min_enc > seg_max {
                    continue;
                }
                let seg_rowids = seg.rowids()?;
                let exact_hits = seg_rowids.as_ref() & &rowids;
                if !exact_hits.is_empty() && !exact_hits.is_subset(&seg.deleted) {
                    let mut next_del = (*seg.deleted).clone();
                    next_del |= exact_hits;
                    *seg = Arc::new(seg.with_deleted(Arc::new(next_del)));
                }
            }
            for delta in &mut new_deltas {
                let (Some(d_min), Some(d_max)) = (delta.rowids.min(), delta.rowids.max()) else {
                    continue;
                };
                if max_enc < d_min || min_enc > d_max {
                    continue;
                }
                let intersection = &delta.rowids & &rowids;
                if !intersection.is_empty() {
                    let mut next_del = (*delta.deleted).clone();
                    next_del |= intersection;
                    *delta = Arc::new(DeltaEntry {
                        batch: Arc::clone(&delta.batch),
                        rowids: delta.rowids.clone(),
                        deleted: Arc::new(next_del),
                    });
                }
            }

            new_deltas.push(Arc::new(DeltaEntry {
                batch: Arc::new(batch),
                rowids,
                deleted: Arc::new(RoaringTreemap::new()),
            }));
        } else {
            let mut deleted_old_rowids = RoaringTreemap::new();
            let mut final_inserts: HashMap<i64, Vec<SqlValue>> = HashMap::new();
            let mut insert_order: Vec<i64> = Vec::new();

            for ch in changes {
                match ch {
                    RowChange::Insert { rowid, values, .. } => {
                        let eff_id = if old.has_rowid {
                            rowid
                        } else {
                            compute_pk_rowid(&values, &old.pk_col_indices)
                        };
                        if !final_inserts.contains_key(&eff_id) {
                            deleted_old_rowids.insert(encode_rowid(eff_id));
                            insert_order.push(eff_id);
                        }
                        final_inserts.insert(eff_id, values);
                    }
                    RowChange::Update {
                        old_rowid,
                        new_rowid,
                        old_values,
                        values,
                        ..
                    } => {
                        let eff_old = if old.has_rowid {
                            old_rowid
                        } else if let Some(ref ov) = old_values {
                            compute_pk_rowid(ov, &old.pk_col_indices)
                        } else {
                            compute_pk_rowid(&values, &old.pk_col_indices)
                        };
                        let eff_new = if old.has_rowid {
                            new_rowid
                        } else {
                            compute_pk_rowid(&values, &old.pk_col_indices)
                        };
                        if final_inserts.remove(&eff_old).is_none() {
                            deleted_old_rowids.insert(encode_rowid(eff_old));
                        }
                        if !final_inserts.contains_key(&eff_new) {
                            deleted_old_rowids.insert(encode_rowid(eff_new));
                            insert_order.push(eff_new);
                        }
                        final_inserts.insert(eff_new, values);
                    }
                    RowChange::Delete {
                        old_rowid,
                        old_values,
                        ..
                    } => {
                        let eff_old = if old.has_rowid {
                            old_rowid
                        } else if let Some(ref ov) = old_values {
                            compute_pk_rowid(ov, &old.pk_col_indices)
                        } else {
                            old_rowid
                        };
                        if final_inserts.remove(&eff_old).is_none() {
                            deleted_old_rowids.insert(encode_rowid(eff_old));
                        }
                    }
                }
            }

            if !deleted_old_rowids.is_empty() {
                if deleted_old_rowids.len() <= 256 {
                    // Fast zero-allocation point-probe path for OLTP single-row / small-batch writes.
                    // Avoids allocating a RoaringTreemap intersection against every sorted segment
                    // whose `min_rowid..=max_rowid` spans overlap after sort-key compaction.
                    let mut remaining_seg: Vec<u64> = deleted_old_rowids.iter().collect();
                    let mut hits_buf: Vec<u64> = Vec::new();
                    for seg in &mut new_segments {
                        if remaining_seg.is_empty() {
                            break;
                        }
                        let seg_min = encode_rowid(seg.meta.min_rowid);
                        let seg_max = encode_rowid(seg.meta.max_rowid);
                        let may_overlap = remaining_seg.iter().any(|&enc| {
                            enc >= seg_min && enc <= seg_max && !seg.deleted.contains(enc)
                        });
                        if !may_overlap {
                            continue;
                        }
                        let seg_rowids = seg.rowids()?;
                        hits_buf.clear();
                        let mut i = 0;
                        while i < remaining_seg.len() {
                            let enc = remaining_seg[i];
                            if enc >= seg_min
                                && enc <= seg_max
                                && !seg.deleted.contains(enc)
                                && seg_rowids.contains(enc)
                            {
                                hits_buf.push(enc);
                                // For rowid tables, a live rowid exists in at most one segment/delta.
                                if old.has_rowid {
                                    remaining_seg.swap_remove(i);
                                    continue;
                                }
                            }
                            i += 1;
                        }
                        if !hits_buf.is_empty() {
                            let mut next_del = (*seg.deleted).clone();
                            for &enc in &hits_buf {
                                next_del.insert(enc);
                            }
                            *seg = Arc::new(seg.with_deleted(Arc::new(next_del)));
                        }
                    }

                    // For rowid tables, any rowid already matched as live in a segment cannot also
                    // be live in an in-memory delta; for WITHOUT ROWID tables probe all targets.
                    let mut remaining_delta: Vec<u64> = if old.has_rowid {
                        remaining_seg
                    } else {
                        deleted_old_rowids.iter().collect()
                    };
                    for delta in &mut new_deltas {
                        if remaining_delta.is_empty() {
                            break;
                        }
                        hits_buf.clear();
                        let mut i = 0;
                        while i < remaining_delta.len() {
                            let enc = remaining_delta[i];
                            if !delta.deleted.contains(enc) && delta.rowids.contains(enc) {
                                hits_buf.push(enc);
                                if old.has_rowid {
                                    remaining_delta.swap_remove(i);
                                    continue;
                                }
                            }
                            i += 1;
                        }
                        if !hits_buf.is_empty() {
                            let mut next_del = (*delta.deleted).clone();
                            for &enc in &hits_buf {
                                next_del.insert(enc);
                            }
                            *delta = Arc::new(DeltaEntry {
                                batch: Arc::clone(&delta.batch),
                                rowids: delta.rowids.clone(),
                                deleted: Arc::new(next_del),
                            });
                        }
                    }
                } else {
                    let del_min = deleted_old_rowids.min().unwrap_or(u64::MAX);
                    let del_max = deleted_old_rowids.max().unwrap_or(0);
                    for seg in &mut new_segments {
                        let seg_min = encode_rowid(seg.meta.min_rowid);
                        let seg_max = encode_rowid(seg.meta.max_rowid);
                        if del_max < seg_min || del_min > seg_max {
                            continue;
                        }
                        let seg_rowids = seg.rowids()?;
                        let exact_hits = seg_rowids.as_ref() & &deleted_old_rowids;
                        if !exact_hits.is_empty() && !exact_hits.is_subset(&seg.deleted) {
                            let mut next_del = (*seg.deleted).clone();
                            next_del |= exact_hits;
                            *seg = Arc::new(seg.with_deleted(Arc::new(next_del)));
                        }
                    }

                    for delta in &mut new_deltas {
                        let (Some(d_min), Some(d_max)) = (delta.rowids.min(), delta.rowids.max())
                        else {
                            continue;
                        };
                        if del_max < d_min || del_min > d_max {
                            continue;
                        }
                        let intersection = &delta.rowids & &deleted_old_rowids;
                        if !intersection.is_empty() {
                            let mut next_del = (*delta.deleted).clone();
                            next_del |= intersection;
                            *delta = Arc::new(DeltaEntry {
                                batch: Arc::clone(&delta.batch),
                                rowids: delta.rowids.clone(),
                                deleted: Arc::new(next_del),
                            });
                        }
                    }
                }
            }

            if !final_inserts.is_empty() {
                let mut rows_vec: Vec<(i64, Vec<SqlValue>)> =
                    Vec::with_capacity(final_inserts.len());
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
            sort_key: old.sort_key.clone(),
            explicit_sort_key: old.explicit_sort_key,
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
            sort_key: if old.explicit_sort_key {
                old.sort_key.clone()
            } else {
                new_info.infer_default_sort_key()
            },
            explicit_sort_key: old.explicit_sort_key,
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

    /// Update cached SQLite leading indexed columns (and auto-inferred sort key unless explicitly
    /// overridden) after `CREATE INDEX` / `DROP INDEX` without rewriting any Parquet files.
    pub fn update_index_metadata(&self, cols: &[String], inferred_sort_key: &[String]) {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        let sort_key = if old.explicit_sort_key {
            old.sort_key.clone()
        } else {
            inferred_sort_key.to_vec()
        };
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
            sort_key,
            explicit_sort_key: old.explicit_sort_key,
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

    /// Explicitly set the columnar clustering sort key via `OPTIMIZE TABLE tbl ORDER BY (...)`.
    /// Validates that every column exists in the table schema and is sortable (non-BLOB).
    pub fn set_explicit_sort_key(&self, cols: Vec<String>) -> Result<()> {
        let _guard = self.mutate_lock.lock();
        let old = self.snapshot.load_full();
        let mut normalized = Vec::with_capacity(cols.len());
        for raw in cols {
            let lower = raw.to_ascii_lowercase();
            let idx = old.olap_schema.index_of(&lower).map_err(|_| {
                rustsql_common::RustSqlError::Protocol(format!(
                    "ORDER BY column '{raw}' does not exist on table '{}'",
                    old.table_name
                ))
            })?;
            if matches!(
                old.storage_schema.field(idx + 1).data_type(),
                datafusion::arrow::datatypes::DataType::Binary
            ) {
                return Err(rustsql_common::RustSqlError::Protocol(format!(
                    "cannot use BLOB column '{raw}' as columnar ORDER BY sort key"
                )));
            }
            if !normalized.contains(&lower) {
                normalized.push(lower);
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
            indexed_columns: old.indexed_columns.clone(),
            sort_key: normalized,
            explicit_sort_key: true,
            segments: old.segments.clone(),
            deltas: old.deltas.clone(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq: old.committed_seq,
            flushed_seq: old.flushed_seq,
            columnar_ready: old.columnar_ready,
            last_flush: old.last_flush,
        };
        self.snapshot.store(Arc::new(next));
        Ok(())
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
            secondary_indexes: Vec::new(),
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
        tbl.apply_changes(vec![ins1, ins2], 1).unwrap();

        // Update rowid 1 -> rowid 2 without an explicit prior Delete for rowid 2
        let upd = RowChange::Update {
            table: "t".into(),
            old_rowid: 1,
            new_rowid: 2,
            old_values: None,
            values: vec![SqlValue::Integer(2), SqlValue::Text("replaced".into())],
        };
        tbl.apply_changes(vec![upd], 2).unwrap();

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
            secondary_indexes: Vec::new(),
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
        tbl.apply_changes(vec![ins], 1).unwrap();
        tbl.mark_dropped_and_drain();
        let _ = std::fs::remove_dir_all(&tbl_dir);

        assert!(!tbl.flush_deltas(true).unwrap());
        assert!(!tbl.compact(true).unwrap());
        assert!(
            !tbl_dir.exists(),
            "dropped table flush/compact must never recreate table directory or manifest"
        );
    }

    #[test]
    fn point_probe_updates_across_overlapping_sorted_segments_and_deltas() {
        let dir = tempfile::tempdir().unwrap();
        let info = TableSchemaInfo {
            name: "sorted_upd".to_string(),
            create_sql: "CREATE TABLE sorted_upd (id INTEGER PRIMARY KEY, dt TEXT)".to_string(),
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
                    name: "dt".to_string(),
                    decl_type: "TEXT".to_string(),
                    not_null: false,
                    pk: 0,
                    default_value: None,
                },
            ],
            has_rowid: true,
            collated_columns: Vec::new(),
            indexed_columns: vec!["id".to_string(), "dt".to_string()],
            secondary_indexes: vec![vec!["dt".to_string()]],
        };
        let tbl = ColumnarTable::new_empty(
            &info,
            1,
            dir.path().to_path_buf(),
            SegmentCacheBudget::new(8),
            ColumnarConfig::default(),
            true,
        );

        // Flush two segments with interleaved odd/even rowids so their min_rowid..=max_rowid overlap completely.
        let odd_changes: Vec<RowChange> = (1..=100i64)
            .step_by(2)
            .map(|id| RowChange::Insert {
                table: "sorted_upd".into(),
                rowid: id,
                values: vec![SqlValue::Integer(id), SqlValue::Text("2026-01-01".into())],
            })
            .collect();
        tbl.apply_changes(odd_changes, 1).unwrap();
        assert!(tbl.flush_deltas(true).unwrap());

        let even_changes: Vec<RowChange> = (2..=100i64)
            .step_by(2)
            .map(|id| RowChange::Insert {
                table: "sorted_upd".into(),
                rowid: id,
                values: vec![SqlValue::Integer(id), SqlValue::Text("2026-02-01".into())],
            })
            .collect();
        tbl.apply_changes(even_changes, 2).unwrap();
        assert!(tbl.flush_deltas(true).unwrap());

        let snap0 = tbl.snapshot();
        assert_eq!(snap0.segments.len(), 2);
        assert_eq!(snap0.total_live_rows(), 100);

        // Single-row update hitting segment 0 (odd id=51), then update the SAME rowid again
        // while its live copy now lives in an in-memory delta (segment 0 already marked deleted).
        let upd1 = RowChange::Update {
            table: "sorted_upd".into(),
            old_rowid: 51,
            new_rowid: 51,
            old_values: None,
            values: vec![SqlValue::Integer(51), SqlValue::Text("2026-03-01".into())],
        };
        tbl.apply_changes(vec![upd1], 3).unwrap();
        let snap1 = tbl.snapshot();
        assert!(snap1.segments[0].deleted.contains(encode_rowid(51)));
        assert!(!snap1.segments[1].deleted.contains(encode_rowid(51)));
        assert_eq!(snap1.total_live_rows(), 100);

        let upd2 = RowChange::Update {
            table: "sorted_upd".into(),
            old_rowid: 51,
            new_rowid: 51,
            old_values: None,
            values: vec![SqlValue::Integer(51), SqlValue::Text("2026-04-01".into())],
        };
        tbl.apply_changes(vec![upd2], 4).unwrap();
        let snap2 = tbl.snapshot();
        assert!(snap2.deltas[0].deleted.contains(encode_rowid(51)));
        assert!(!snap2.deltas[1].deleted.contains(encode_rowid(51)));
        assert_eq!(snap2.total_live_rows(), 100);

        // Single-row delete hitting segment 1 (even id=52).
        let del52 = RowChange::Delete {
            table: "sorted_upd".into(),
            old_rowid: 52,
            old_values: None,
        };
        tbl.apply_changes(vec![del52], 5).unwrap();
        let snap3 = tbl.snapshot();
        assert!(snap3.segments[1].deleted.contains(encode_rowid(52)));
        assert_eq!(snap3.total_live_rows(), 99);
    }
}
