use super::snapshot::{
    TableManifest, TableSnapshot, build_arrow_schemas, build_storage_batch, compute_pk_rowid,
    extract_pk_indices,
};
use super::ColumnarTable;
use crate::columnar::segment::{
    SegmentCacheBudget, SegmentEntry, align_and_filter_batch, extract_rowids_from_batch,
    sync_dir_best_effort, write_parquet_segment,
};
use crate::sqlite_util::{TableSchemaInfo, map_sqlite_err, rusqlite_ref_to_sql_value};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use roaring::RoaringTreemap;
use rusqlite::Connection;
use rustsql_common::{ColumnarConfig, Result, RustSqlError, SqlValue};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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
        let prev_snap = self.snapshot.load_full();
        let prev_paths: HashSet<PathBuf> = prev_snap.segments.iter().map(|s| s.path.clone()).collect();
        let (user_schema, olap_schema, storage_schema, column_affinities) =
            build_arrow_schemas(info);

        std::fs::create_dir_all(&self.dir)?;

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
                self.flush_rebuild_chunk(
                    &storage_schema,
                    &column_affinities,
                    &buf,
                    &mut dirty_columns,
                    &mut segments,
                )?;
                buf.clear();
            }
        }

        if !buf.is_empty() {
            self.flush_rebuild_chunk(
                &storage_schema,
                &column_affinities,
                &buf,
                &mut dirty_columns,
                &mut segments,
            )?;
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

    fn flush_rebuild_chunk(
        &self,
        storage_schema: &datafusion::arrow::datatypes::SchemaRef,
        column_affinities: &[rustsql_common::ColumnAffinity],
        rows: &[(i64, Vec<SqlValue>)],
        dirty_columns: &mut HashSet<String>,
        segments: &mut Vec<Arc<SegmentEntry>>,
    ) -> Result<()> {
        let (batch, rowids) =
            build_storage_batch(storage_schema, column_affinities, rows, dirty_columns)?;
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
            let combined = if live_batches.len() == 1 {
                live_batches.pop().unwrap()
            } else {
                datafusion::arrow::compute::concat_batches(&old.storage_schema, &live_batches)
                    .map_err(|e| RustSqlError::Olap(format!("delta concat error: {e}")))?
            };

            if combined.num_rows() > 0 {
                let rowids = extract_rowids_from_batch(&combined)?;
                let seg_id = self.alloc_seg_id();
                let meta =
                    write_parquet_segment(&self.dir, seg_id, &combined, &self.cfg.compression)?;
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

    /// Compact multiple segments and physically reclaim deleted rows without holding `mutate_lock`
    /// during heavy Parquet I/O.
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
                let meta = write_parquet_segment(&self.dir, seg_id, &slice, &self.cfg.compression)?;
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

        {
            let _guard = self.mutate_lock.lock();
            let cur = self.snapshot.load_full();
            if !cur.columnar_ready || cur.schema_fingerprint != old.schema_fingerprint {
                for p in written_paths {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(false);
            }

            let mut concurrent_deletes = RoaringTreemap::new();
            let mut trailing_segments = Vec::new();
            for cur_seg in &cur.segments {
                if let Some(prev_del) = compacted_old_deletes.get(&cur_seg.meta.seg_id) {
                    if cur_seg.deleted.len() > prev_del.len() {
                        concurrent_deletes |= cur_seg.deleted.as_ref() - prev_del.as_ref();
                    }
                } else {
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

        for seg in &old.segments {
            seg.mark_for_deletion();
        }
        Ok(true)
    }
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
