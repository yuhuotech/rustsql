use super::ColumnarTable;
use super::snapshot::{
    TableManifest, TableSnapshot, build_arrow_schemas, build_storage_batch, compute_pk_rowid,
    extract_pk_indices,
};
use super::sort_merge::{ExternalBatchSorter, resolve_sort_key_indices};
use crate::columnar::segment::{
    DEFAULT_STREAM_BATCH_ROWS, MAX_CACHED_ROWS, MAX_CACHED_SEGMENT_BYTES, SegmentCacheBudget,
    SegmentEntry, StreamingSegmentWriter, TARGET_SEGMENT_UNCOMPRESSED_BYTES,
    TARGET_SMALL_SEGMENT_FILE_BYTES, align_and_filter_batch, record_batch_logical_bytes,
    sync_dir_best_effort,
};
use crate::columnar::trim_allocator_memory;
use crate::sqlite_util::{TableSchemaInfo, map_sqlite_err, rusqlite_ref_to_sql_value};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use roaring::RoaringTreemap;
use rusqlite::Connection;
use rustsql_common::{ColumnarConfig, Result, RustSqlError, SqlValue};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tracing::{debug, info};

impl ColumnarTable {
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
                let valid_parquet = std::fs::File::open(&seg_path)
                    .ok()
                    .and_then(|f| {
                        if f.metadata().ok()?.len() == 0 {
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
                let mut dirty_columns: HashSet<String> =
                    manifest.dirty_columns.into_iter().collect();
                for c in &info.collated_columns {
                    dirty_columns.insert(c.clone());
                }
                let (sort_key, explicit_sort_key) = if manifest.explicit_sort_key {
                    (manifest.sort_key, true)
                } else {
                    let inferred = info.infer_default_sort_key();
                    if !inferred.is_empty() {
                        (inferred, false)
                    } else {
                        (manifest.sort_key, false)
                    }
                };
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
                    indexed_columns: info.indexed_columns.iter().cloned().collect(),
                    sort_key,
                    explicit_sort_key,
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
                        dropped: AtomicBool::new(false),
                        budget,
                        cfg,
                    },
                    false,
                );
            }
        }

        let tbl = Self::new_empty(info, schema_version, dir, budget, cfg, false);
        (tbl, true)
    }

    /// Export the entire SQLite table cleanly into Parquet segments (used on initial load,
    /// crash recovery when manifest lags SQLite, VACUUM, or breaking DDL rebuild).
    pub fn rebuild_from_sqlite(
        &self,
        conn: &Connection,
        info: &TableSchemaInfo,
        schema_version: i64,
        committed_seq: u64,
    ) -> Result<()> {
        let _compact_guard = self.compact_lock.lock();
        let _guard = self.mutate_lock.lock();
        if self.is_dropped() {
            return Ok(());
        }
        let prev_snap = self.snapshot.load_full();
        let prev_paths: HashSet<PathBuf> = prev_snap.segments.iter().map(|s| s.path.clone()).collect();
        let (user_schema, olap_schema, storage_schema, column_affinities) =
            build_arrow_schemas(info);

        std::fs::create_dir_all(&self.dir)?;

        let mut orphan_files: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let ext = p.extension().and_then(|s| s.to_str());
                if (ext == Some("parquet") || ext == Some("tmp")) && !prev_paths.contains(&p) {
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
        let (sort_key, explicit_sort_key) = if prev_snap.explicit_sort_key {
            (prev_snap.sort_key.clone(), true)
        } else {
            (info.infer_default_sort_key(), false)
        };
        let sort_indices = resolve_sort_key_indices(&storage_schema, &sort_key, &dirty_columns);
        let mut segments: Vec<Arc<SegmentEntry>> = Vec::new();
        let target_seg_rows = self.target_segment_rows();
        const REBUILD_BATCH_ROWS: usize = 16_384;
        const REBUILD_BATCH_BYTES: usize = 16 * 1024 * 1024;
        let mut buf: Vec<(i64, Vec<SqlValue>)> = Vec::with_capacity(4096);
        let mut buf_bytes = 0usize;
        let mut active_writer: Option<StreamingSegmentWriter> = None;
        let mut sorter: Option<ExternalBatchSorter> = if !sort_indices.is_empty() {
            Some(ExternalBatchSorter::new(
                &self.dir,
                Arc::clone(&storage_schema),
                sort_indices,
            ))
        } else {
            None
        };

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
            buf_bytes = buf_bytes.saturating_add(estimate_sql_row_bytes(&vals));
            buf.push((rid, vals));
            if buf.len() >= REBUILD_BATCH_ROWS || buf_bytes >= REBUILD_BATCH_BYTES {
                if let Some(s) = sorter.as_mut() {
                    let (batch, _) = build_storage_batch(
                        &storage_schema,
                        &column_affinities,
                        &buf,
                        &mut dirty_columns,
                    )?;
                    s.push_batch(batch)?;
                } else {
                    self.stream_rebuild_batch(
                        &storage_schema,
                        &column_affinities,
                        &buf,
                        &mut dirty_columns,
                        &mut active_writer,
                        &mut segments,
                        target_seg_rows,
                    )?;
                }
                buf.clear();
                buf_bytes = 0;
            }
        }

        if !buf.is_empty() {
            if let Some(s) = sorter.as_mut() {
                let (batch, _) = build_storage_batch(
                    &storage_schema,
                    &column_affinities,
                    &buf,
                    &mut dirty_columns,
                )?;
                s.push_batch(batch)?;
            } else {
                self.stream_rebuild_batch(
                    &storage_schema,
                    &column_affinities,
                    &buf,
                    &mut dirty_columns,
                    &mut active_writer,
                    &mut segments,
                    target_seg_rows,
                )?;
            }
            buf.clear();
        }
        if let Some(s) = sorter.take() {
            let applied_sort_key = sort_key.clone();
            s.finish_streaming(
                || false,
                |sorted_batch| {
                    self.write_sorted_segment_batch(
                        &storage_schema,
                        &sorted_batch,
                        &mut active_writer,
                        &mut segments,
                        target_seg_rows,
                        &applied_sort_key,
                    )
                },
            )?;
        }
        if let Some(writer) = active_writer.take() {
            let (meta, seg_path, rowids) = writer.finish()?;
            segments.push(Arc::new(SegmentEntry::new(
                meta,
                seg_path,
                Arc::new(RoaringTreemap::new()),
                Some(Arc::new(rowids)),
                None,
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
            indexed_columns: info.indexed_columns.iter().cloned().collect(),
            sort_key,
            explicit_sort_key,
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
        trim_allocator_memory();
        Ok(())
    }

    fn target_segment_rows(&self) -> u64 {
        (self.cfg.flush_max_rows.saturating_mul(4)).clamp(131_072, 262_144) as u64
    }

    /// Prepare a direct streaming Parquet write plan for server-side `COPY FROM` / `LOAD DATA`.
    /// Flushes any pending in-memory deltas first so `flushed_seq` stays contiguous after commit.
    pub fn prepare_direct_bulk_load(
        self: &Arc<Self>,
    ) -> Option<crate::writer::bulk_load::DirectColumnarBulkPlan> {
        if self.is_dropped() {
            return None;
        }
        let snap = self.snapshot.load_full();
        if !snap.columnar_ready || !snap.has_rowid {
            return None;
        }
        if !snap.deltas.is_empty() && self.flush_deltas(true).is_err() {
            return None;
        }
        let fresh = self.snapshot.load_full();
        if !fresh.columnar_ready || !fresh.deltas.is_empty() {
            return None;
        }
        let tbl_clone = Arc::clone(self);
        Some(crate::writer::bulk_load::DirectColumnarBulkPlan {
            table_key: fresh.table_name.to_ascii_lowercase(),
            dir: self.dir.clone(),
            compression: self.cfg.compression.clone(),
            storage_schema: Arc::clone(&fresh.storage_schema),
            column_affinities: fresh.column_affinities.clone(),
            target_seg_rows: self.target_segment_rows(),
            alloc_seg_id: Box::new(move || tbl_clone.alloc_seg_id()),
        })
    }

    /// Atomically attach directly-written Parquet segments to the table snapshot and persist
    /// `manifest.json` right after SQLite commits a `COPY FROM` / `LOAD DATA` transaction.
    pub fn commit_direct_bulk_load(
        &self,
        output: crate::writer::bulk_load::DirectColumnarBulkOutput,
        committed_seq: u64,
    ) -> Result<bool> {
        let _guard = self.mutate_lock.lock();
        if self.is_dropped() {
            output.cleanup_files();
            return Ok(false);
        }
        let old = self.snapshot.load_full();
        if !old.columnar_ready || !old.deltas.is_empty() {
            output.cleanup_files();
            return Ok(false);
        }
        let written_paths: Vec<PathBuf> = output.segments.iter().map(|(_, p, _)| p.clone()).collect();
        let added = crate::writer::bulk_load::materialize_direct_segments(output, &self.budget);
        let mut new_segments = old.segments.clone();
        new_segments.extend(added);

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
            segments: new_segments,
            deltas: Vec::new(),
            next_seg_id: self.next_seg_id.load(Ordering::Acquire),
            committed_seq,
            flushed_seq: committed_seq,
            columnar_ready: true,
            last_flush: Instant::now(),
        };
        if let Err(e) = persist_manifest(&self.dir, &next) {
            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }
            return Err(e);
        }
        self.snapshot.store(Arc::new(next));
        Ok(true)
    }

    fn write_sorted_segment_batch(
        &self,
        storage_schema: &datafusion::arrow::datatypes::SchemaRef,
        batch: &datafusion::arrow::array::RecordBatch,
        active_writer: &mut Option<StreamingSegmentWriter>,
        segments: &mut Vec<Arc<SegmentEntry>>,
        target_seg_rows: u64,
        sorted_by_key: &[String],
    ) -> Result<()> {
        if batch.num_rows() == 0 {
            return Ok(());
        }
        let batch_rows = batch.num_rows() as u64;
        let batch_bytes = record_batch_logical_bytes(batch);
        if let Some(writer) = active_writer.as_ref()
            && writer.row_count() > 0
            && (writer.row_count().saturating_add(batch_rows) > target_seg_rows
                || writer.approx_bytes().saturating_add(batch_bytes)
                    > TARGET_SEGMENT_UNCOMPRESSED_BYTES)
        {
            let finished = active_writer.take().unwrap();
            let (meta, seg_path, rowids) = finished.finish()?;
            segments.push(Arc::new(SegmentEntry::new(
                meta,
                seg_path,
                Arc::new(RoaringTreemap::new()),
                Some(Arc::new(rowids)),
                None,
                Arc::clone(&self.budget),
            )));
        }
        if active_writer.is_none() {
            let seg_id = self.alloc_seg_id();
            let mut w = StreamingSegmentWriter::try_new(
                &self.dir,
                seg_id,
                Arc::clone(storage_schema),
                &self.cfg.compression,
            )?;
            if !sorted_by_key.is_empty() {
                w.set_sorted_by_key(sorted_by_key.to_vec());
            }
            *active_writer = Some(w);
        }
        let writer = active_writer.as_mut().unwrap();
        writer.write_batch(batch)?;
        if writer.row_count() >= target_seg_rows
            || writer.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES
        {
            let finished = active_writer.take().unwrap();
            let (meta, seg_path, rowids) = finished.finish()?;
            segments.push(Arc::new(SegmentEntry::new(
                meta,
                seg_path,
                Arc::new(RoaringTreemap::new()),
                Some(Arc::new(rowids)),
                None,
                Arc::clone(&self.budget),
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_rebuild_batch(
        &self,
        storage_schema: &datafusion::arrow::datatypes::SchemaRef,
        column_affinities: &[rustsql_common::ColumnAffinity],
        rows: &[(i64, Vec<SqlValue>)],
        dirty_columns: &mut HashSet<String>,
        active_writer: &mut Option<StreamingSegmentWriter>,
        segments: &mut Vec<Arc<SegmentEntry>>,
        target_seg_rows: u64,
    ) -> Result<()> {
        let (batch, _batch_rowids) =
            build_storage_batch(storage_schema, column_affinities, rows, dirty_columns)?;
        self.write_sorted_segment_batch(
            storage_schema,
            &batch,
            active_writer,
            segments,
            target_seg_rows,
            &[],
        )
    }

    /// Flush in-memory DeltaBuffer to a new Parquet segment and persist manifest.
    pub fn flush_deltas(&self, force: bool) -> Result<bool> {
        let _guard = self.mutate_lock.lock();
        if self.is_dropped() {
            return Ok(false);
        }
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

        let all_cols: Vec<usize> = (0..old.storage_schema.fields().len()).collect();
        let mut live_batches = Vec::new();
        for d in &old.deltas {
            if d.live_rows() == 0 {
                continue;
            }
            let aligned =
                align_and_filter_batch(&d.batch, &old.storage_schema, &all_cols, &d.deleted)?;
            if aligned.num_rows() > 0 {
                live_batches.push(aligned);
            }
        }

        let mut new_segments = old.segments.clone();
        let mut newly_written_path: Option<PathBuf> = None;

        if !live_batches.is_empty() {
            let seg_id = self.alloc_seg_id();
            let mut writer = StreamingSegmentWriter::try_new(
                &self.dir,
                seg_id,
                Arc::clone(&old.storage_schema),
                &self.cfg.compression,
            )?;
            for b in &live_batches {
                writer.write_batch(b)?;
            }
            if writer.row_count() > 0 {
                let approx_bytes = writer.approx_bytes();
                let (meta, seg_path, rowids) = writer.finish()?;
                newly_written_path = Some(seg_path.clone());
                // Only keep an immediate RAM cache copy when a single small batch was flushed;
                // avoid duplicating memory via `concat_batches` for multi-batch or wide flushes.
                let initial_cache = if live_batches.len() == 1
                    && meta.row_count <= MAX_CACHED_ROWS
                    && approx_bytes <= MAX_CACHED_SEGMENT_BYTES
                {
                    Some(Arc::new(live_batches.pop().unwrap()))
                } else {
                    None
                };
                new_segments.push(Arc::new(SegmentEntry::new(
                    meta,
                    seg_path,
                    Arc::new(RoaringTreemap::new()),
                    Some(Arc::new(rowids)),
                    initial_cache,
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
            indexed_columns: old.indexed_columns.clone(),
            sort_key: old.sort_key.clone(),
            explicit_sort_key: old.explicit_sort_key,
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

    /// Compact fragmented or high-delete segments using bounded O(1)-memory streaming I/O
    /// without holding `mutate_lock` during disk writes.
    pub fn compact(&self, force: bool) -> Result<bool> {
        let _compact_guard = self.compact_lock.lock();
        if self.is_dropped() {
            return Ok(false);
        }
        let old = self.snapshot.load_full();
        if !old.columnar_ready || old.segments.is_empty() {
            return Ok(false);
        }

        let target_seg_rows = self.target_segment_rows();
        let small_uncompressed_limit = (TARGET_SEGMENT_UNCOMPRESSED_BYTES as u64) / 2;
        let is_small_seg = |s: &Arc<SegmentEntry>| -> bool {
            s.meta.row_count < target_seg_rows / 2
                && s.file_bytes() < TARGET_SMALL_SEGMENT_FILE_BYTES
                && s.meta.uncompressed_bytes < small_uncompressed_limit
        };

        let sort_indices =
            resolve_sort_key_indices(&old.storage_schema, &old.sort_key, &old.dirty_columns);

        let (selected_segments, has_reclaimable_deletes): (Vec<Arc<SegmentEntry>>, bool) = if force
        {
            if old.segments.len() == 1
                && old.segments[0].deleted.is_empty()
                && sort_indices.is_empty()
            {
                return Ok(false);
            }
            (old.segments.clone(), true)
        } else {
            let has_empty = old.segments.iter().any(|s| s.live_rows() == 0);
            let has_high_delete = old
                .segments
                .iter()
                .any(|s| s.delete_ratio() >= self.cfg.compact_delete_ratio)
                || old.delete_ratio() >= self.cfg.compact_delete_ratio;
            let small_count = old.segments.iter().filter(|s| is_small_seg(s)).count();

            if !has_empty && !has_high_delete && small_count < self.cfg.compact_min_segments {
                return Ok(false);
            }

            let selected: Vec<Arc<SegmentEntry>> = if has_high_delete {
                // Reclaim every segment carrying deletes plus small fragments; leave clean full
                // large segments untouched to avoid endless full-table write amplification.
                old.segments
                    .iter()
                    .filter(|s| !s.deleted.is_empty() || s.live_rows() == 0 || is_small_seg(s))
                    .cloned()
                    .collect()
            } else {
                // Only merge small fragments / empty segments; preserve healthy full segments.
                old.segments
                    .iter()
                    .filter(|s| s.live_rows() == 0 || is_small_seg(s))
                    .cloned()
                    .collect()
            };

            let reclaimable = has_empty || has_high_delete;
            (selected, reclaimable)
        };

        if selected_segments.is_empty() {
            return Ok(false);
        }
        if !force
            && selected_segments.len() == 1
            && selected_segments[0].deleted.is_empty()
            && selected_segments[0].live_rows() > 0
        {
            return Ok(false);
        }

        let compacted_old_deletes: HashMap<u64, Arc<RoaringTreemap>> = selected_segments
            .iter()
            .map(|s| (s.meta.seg_id, Arc::clone(&s.deleted)))
            .collect();

        let mut new_segments: Vec<Arc<SegmentEntry>> = Vec::new();
        let mut written_paths: Vec<PathBuf> = Vec::new();
        let mut active_writer: Option<StreamingSegmentWriter> = None;

        let flush_writer = |writer_opt: &mut Option<StreamingSegmentWriter>,
                            new_segs: &mut Vec<Arc<SegmentEntry>>,
                            paths: &mut Vec<PathBuf>|
         -> Result<()> {
            if let Some(writer) = writer_opt.take()
                && writer.row_count() > 0
            {
                let (meta, seg_path, rowids) = writer.finish()?;
                paths.push(seg_path.clone());
                new_segs.push(Arc::new(SegmentEntry::new(
                    meta,
                    seg_path,
                    Arc::new(RoaringTreemap::new()),
                    Some(Arc::new(rowids)),
                    None,
                    Arc::clone(&self.budget),
                )));
            }
            Ok(())
        };

        let mut aborted_by_drop = false;
        let applied_sort_key: Vec<String> = if !sort_indices.is_empty() {
            old.sort_key.clone()
        } else {
            Vec::new()
        };
        let stream_res: Result<()> = (|| {
            let mut emit_to_writer = |batch: &datafusion::arrow::array::RecordBatch| -> Result<()> {
                if batch.num_rows() == 0 {
                    return Ok(());
                }
                let batch_rows = batch.num_rows() as u64;
                let batch_bytes = record_batch_logical_bytes(batch);
                if let Some(writer) = active_writer.as_ref()
                    && writer.row_count() > 0
                    && (writer.row_count().saturating_add(batch_rows) > target_seg_rows
                        || writer.approx_bytes().saturating_add(batch_bytes)
                            > TARGET_SEGMENT_UNCOMPRESSED_BYTES)
                {
                    flush_writer(&mut active_writer, &mut new_segments, &mut written_paths)?;
                }
                if active_writer.is_none() {
                    let seg_id = self.alloc_seg_id();
                    let mut w = StreamingSegmentWriter::try_new(
                        &self.dir,
                        seg_id,
                        Arc::clone(&old.storage_schema),
                        &self.cfg.compression,
                    )?;
                    if !applied_sort_key.is_empty() {
                        w.set_sorted_by_key(applied_sort_key.clone());
                    }
                    active_writer = Some(w);
                }
                let writer = active_writer.as_mut().unwrap();
                writer.write_batch(batch)?;
                if writer.row_count() >= target_seg_rows
                    || writer.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES
                {
                    flush_writer(&mut active_writer, &mut new_segments, &mut written_paths)?;
                }
                Ok(())
            };

            if !sort_indices.is_empty() {
                // Bounded-memory MergeTree-style external K-way sort clustering so output
                // Parquet segments have disjoint sort-key ZoneMap ranges.
                let mut sorter = ExternalBatchSorter::new(
                    &self.dir,
                    Arc::clone(&old.storage_schema),
                    sort_indices,
                );
                for seg in &selected_segments {
                    if self.is_dropped() {
                        aborted_by_drop = true;
                        return Ok(());
                    }
                    seg.stream_live_batches(
                        &old.storage_schema,
                        DEFAULT_STREAM_BATCH_ROWS,
                        |batch| {
                            if self.is_dropped() {
                                aborted_by_drop = true;
                                return Ok(());
                            }
                            sorter.push_batch(batch)
                        },
                    )?;
                    if aborted_by_drop {
                        return Ok(());
                    }
                }
                let completed = sorter.finish_streaming(
                    || self.is_dropped(),
                    |sorted_batch| emit_to_writer(&sorted_batch),
                )?;
                if !completed {
                    aborted_by_drop = true;
                    return Ok(());
                }
            } else {
                for seg in &selected_segments {
                    if self.is_dropped() {
                        aborted_by_drop = true;
                        return Ok(());
                    }
                    seg.stream_live_batches(
                        &old.storage_schema,
                        DEFAULT_STREAM_BATCH_ROWS,
                        |batch| {
                            if self.is_dropped() {
                                aborted_by_drop = true;
                                return Ok(());
                            }
                            emit_to_writer(&batch)
                        },
                    )?;
                    if aborted_by_drop {
                        return Ok(());
                    }
                }
            }
            flush_writer(&mut active_writer, &mut new_segments, &mut written_paths)?;
            Ok(())
        })();

        if aborted_by_drop || self.is_dropped() {
            drop(active_writer);
            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }
            return Ok(false);
        }

        if let Err(e) = stream_res {
            drop(active_writer);
            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }
            return Err(e);
        }

        // Defense-in-depth anti-loop guard: never replace fragments with the same or more
        // segments when there are no deletes or empty segments to reclaim, except for a
        // one-time legacy manifest backfill that marks newly written full-size segments so
        // subsequent ticks skip them in O(1).
        let backfilled_full_seg = selected_segments
            .iter()
            .any(|s| s.meta.uncompressed_bytes == 0)
            && new_segments
                .iter()
                .any(|s| s.meta.uncompressed_bytes >= small_uncompressed_limit);
        if !force
            && !has_reclaimable_deletes
            && new_segments.len() >= selected_segments.len()
            && !backfilled_full_seg
        {
            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }
            return Ok(false);
        }

        {
            let _guard = self.mutate_lock.lock();
            let cur = self.snapshot.load_full();
            if self.is_dropped()
                || !cur.columnar_ready
                || cur.schema_fingerprint != old.schema_fingerprint
            {
                for p in written_paths {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(false);
            }

            let mut concurrent_deletes = RoaringTreemap::new();
            let mut preserved_segments = Vec::new();
            for cur_seg in &cur.segments {
                if let Some(prev_del) = compacted_old_deletes.get(&cur_seg.meta.seg_id) {
                    if cur_seg.deleted.len() > prev_del.len() {
                        concurrent_deletes |= cur_seg.deleted.as_ref() - prev_del.as_ref();
                    }
                } else {
                    // Includes both healthy full segments skipped by partial compaction and any
                    // new trailing segments flushed while compaction was running off-lock.
                    preserved_segments.push(Arc::clone(cur_seg));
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

            preserved_segments.extend(new_segments);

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
                indexed_columns: cur.indexed_columns.clone(),
                sort_key: cur.sort_key.clone(),
                explicit_sort_key: cur.explicit_sort_key,
                segments: preserved_segments,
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

        for seg in &selected_segments {
            seg.mark_for_deletion();
        }
        trim_allocator_memory();
        Ok(true)
    }
}

#[inline]
fn estimate_sql_row_bytes(vals: &[SqlValue]) -> usize {
    let mut sum = 64usize;
    for v in vals {
        sum = sum.saturating_add(match v {
            SqlValue::Null => 8,
            SqlValue::Integer(_) | SqlValue::Real(_) => 16,
            SqlValue::Text(s) => 24 + s.len(),
            SqlValue::Blob(b) => 24 + b.len(),
        });
    }
    sum
}

pub(super) fn persist_manifest(dir: &Path, snap: &TableSnapshot) -> Result<()> {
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
        sort_key: snap.sort_key.clone(),
        explicit_sort_key: snap.explicit_sort_key,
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
    sync_dir_best_effort(dir);
    Ok(())
}
