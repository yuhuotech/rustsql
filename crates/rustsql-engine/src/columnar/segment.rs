use datafusion::arrow::array::{
    Array, ArrayRef, BinaryArray, Float64Array, Int64Array, RecordBatch, StringArray,
    new_null_array,
};
use datafusion::arrow::compute::filter_record_batch;
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::arrow::arrow_reader::{
    ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder,
};
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::properties::WriterProperties;
use parking_lot::RwLock;
use roaring::RoaringTreemap;
use rustsql_common::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

pub const ROWID_COL_NAME: &str = "__rustsql_rowid__";

/// Hard per-segment RAM cache limits so wide high-entropy segments stream via column pruning
/// instead of blowing heap memory with full-width decodes. Kept above
/// `TARGET_SEGMENT_UNCOMPRESSED_BYTES` (128 MiB) so normal target-sized segments cache cleanly
/// instead of repeatedly decoding and aborting.
pub const MAX_CACHED_SEGMENT_BYTES: usize = 160 * 1024 * 1024;
pub const MAX_CACHED_FILE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CACHED_ROWS: u64 = 262_144;

/// Streaming read / write bounds.
pub const DEFAULT_STREAM_BATCH_ROWS: usize = 16_384;
pub const TARGET_STREAM_BATCH_BYTES: usize = 4 * 1024 * 1024;
pub const TARGET_SEGMENT_UNCOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
pub const TARGET_SMALL_SEGMENT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const WRITER_FLUSH_BYTES: usize = 32 * 1024 * 1024;

/// Order-preserving bijection from SQLite signed i64 rowid to u64 for RoaringTreemap.
#[inline]
pub fn encode_rowid(id: i64) -> u64 {
    (id as u64) ^ (1u64 << 63)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnMinMax {
    pub min_i64: Option<i64>,
    pub max_i64: Option<i64>,
    pub min_f64: Option<f64>,
    pub max_f64: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_str: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_str: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentManifestEntry {
    pub seg_id: u64,
    pub file_name: String,
    pub row_count: u64,
    pub min_rowid: i64,
    pub max_rowid: i64,
    pub col_stats: HashMap<String, ColumnMinMax>,
}

/// Shared memory budget tracker for physical-machine hot columnar segment cache.
#[derive(Debug)]
pub struct SegmentCacheBudget {
    used_bytes: AtomicUsize,
    max_bytes: usize,
}

impl SegmentCacheBudget {
    pub fn new(max_mb: u64) -> Arc<Self> {
        Arc::new(Self {
            used_bytes: AtomicUsize::new(0),
            max_bytes: (max_mb as usize).saturating_mul(1024 * 1024),
        })
    }

    pub fn try_reserve(&self, bytes: usize) -> bool {
        if self.max_bytes == 0 || bytes > self.max_bytes {
            return false;
        }
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.max_bytes {
                return false;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn remaining_bytes(&self) -> usize {
        self.max_bytes
            .saturating_sub(self.used_bytes.load(Ordering::Acquire))
    }

    pub fn release(&self, bytes: usize) {
        let _ = self
            .used_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Relaxed)
    }
}

/// Shared ref-counted cached RecordBatch so `SegmentEntry::with_deleted` can clone
/// the `Arc<CachedBatch>` without double-charging `SegmentCacheBudget`.
#[derive(Debug)]
struct CachedBatch {
    batch: Arc<RecordBatch>,
    bytes: usize,
    budget: Arc<SegmentCacheBudget>,
}

impl Drop for CachedBatch {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Shared per-physical-segment cache slot with a non-blocking singleflight flag so concurrent
/// OLAP queries never duplicate full-segment decodes on the same cold Parquet file, plus a
/// sticky rejection bit when a segment exceeds `MAX_CACHED_SEGMENT_BYTES` so subsequent queries
/// go straight to column-pruned streaming without full-width decode-and-discard thrashing.
#[derive(Debug)]
struct SegmentCacheSlot {
    batch: RwLock<Option<Arc<CachedBatch>>>,
    filling: AtomicBool,
    cache_rejected: AtomicBool,
}

impl SegmentCacheSlot {
    fn new(initial: Option<Arc<CachedBatch>>) -> Arc<Self> {
        Arc::new(Self {
            batch: RwLock::new(initial),
            filling: AtomicBool::new(false),
            cache_rejected: AtomicBool::new(false),
        })
    }
}

struct FillingGuard<'a>(&'a AtomicBool);

impl Drop for FillingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Reference-counted segment file lifetime guard.
/// When a segment is superseded by compaction, rebuild, or `DROP TABLE`, callers mark it
/// for deletion rather than unlinking immediately; the file is deleted only once the last
/// in-flight `TableSnapshot` reader drops its `Arc<SegmentFileGuard>`, eliminating ENOENT races.
#[derive(Debug)]
struct SegmentFileGuard {
    path: PathBuf,
    delete_on_drop: AtomicBool,
}

impl SegmentFileGuard {
    fn new(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            path,
            delete_on_drop: AtomicBool::new(false),
        })
    }

    fn mark_for_deletion(&self) {
        self.delete_on_drop.store(true, Ordering::Release);
    }
}

impl Drop for SegmentFileGuard {
    fn drop(&mut self) {
        if self.delete_on_drop.load(Ordering::Acquire) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Choose a batch row count that targets ~`TARGET_STREAM_BATCH_BYTES` uncompressed per batch,
/// keeping narrow tables fast (up to `max_rows`) while preventing wide high-entropy tables from
/// decoding 100+ MiB per batch.
#[inline]
fn adaptive_batch_rows(file_len: u64, row_count: u64, max_rows: usize) -> usize {
    let cap = max_rows.max(1024);
    let est_row_bytes = (file_len / row_count.max(1))
        .saturating_mul(2)
        .max(64) as usize;
    (TARGET_STREAM_BATCH_BYTES / est_row_bytes).clamp(1024, cap)
}

#[derive(Debug)]
pub struct SegmentEntry {
    pub meta: SegmentManifestEntry,
    pub path: PathBuf,
    file_bytes: u64,
    file_guard: Arc<SegmentFileGuard>,
    /// Deleted/overwritten encoded rowids inside this immutable Parquet segment.
    pub deleted: Arc<RoaringTreemap>,
    /// Exact set of encoded rowids contained in this segment (populated eagerly on write/compact,
    /// or lazily loaded from only `__rustsql_rowid__` after cold restart when a delete hits [min, max]).
    rowids: OnceLock<Arc<RoaringTreemap>>,
    /// Shared hot in-memory decoded RecordBatch (full storage_schema) + singleflight guard.
    cache_slot: Arc<SegmentCacheSlot>,
    budget: Arc<SegmentCacheBudget>,
}

impl SegmentEntry {
    pub fn new(
        meta: SegmentManifestEntry,
        path: PathBuf,
        deleted: Arc<RoaringTreemap>,
        initial_rowids: Option<Arc<RoaringTreemap>>,
        initial_cache: Option<Arc<RecordBatch>>,
        budget: Arc<SegmentCacheBudget>,
    ) -> Self {
        let file_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let cached = initial_cache.and_then(|batch| {
            let sz = batch.get_array_memory_size();
            if meta.row_count <= MAX_CACHED_ROWS
                && sz <= MAX_CACHED_SEGMENT_BYTES
                && budget.try_reserve(sz)
            {
                Some(Arc::new(CachedBatch {
                    batch,
                    bytes: sz,
                    budget: Arc::clone(&budget),
                }))
            } else {
                None
            }
        });
        let rowids = OnceLock::new();
        if let Some(r) = initial_rowids {
            let _ = rowids.set(r);
        }
        let file_guard = SegmentFileGuard::new(path.clone());
        Self {
            meta,
            path,
            file_bytes,
            file_guard,
            deleted,
            rowids,
            cache_slot: SegmentCacheSlot::new(cached),
            budget,
        }
    }

    pub fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    pub fn is_cached(&self) -> bool {
        self.cache_slot.batch.read().is_some()
    }

    /// Schedule the backing Parquet file to be unlinked once all in-flight readers drop this segment.
    pub fn mark_for_deletion(&self) {
        self.file_guard.mark_for_deletion();
    }

    pub fn with_deleted(&self, new_deleted: Arc<RoaringTreemap>) -> Self {
        let rowids = OnceLock::new();
        if let Some(r) = self.rowids.get() {
            let _ = rowids.set(Arc::clone(r));
        }
        Self {
            meta: self.meta.clone(),
            path: self.path.clone(),
            file_bytes: self.file_bytes,
            file_guard: Arc::clone(&self.file_guard),
            deleted: new_deleted,
            rowids,
            cache_slot: Arc::clone(&self.cache_slot),
            budget: Arc::clone(&self.budget),
        }
    }

    /// Return the exact set of encoded rowids stored in this immutable Parquet segment.
    pub fn rowids(&self) -> Result<Arc<RoaringTreemap>> {
        if let Some(r) = self.rowids.get() {
            return Ok(Arc::clone(r));
        }
        if let Some(cached) = self.cache_slot.batch.read().as_ref() {
            let map = Arc::new(extract_rowids_from_batch(&cached.batch)?);
            let _ = self.rowids.set(Arc::clone(&map));
            return Ok(map);
        }
        // Cold path: project ONLY `__rustsql_rowid__` from Parquet file
        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
        let file_schema = builder.schema().clone();
        let rid_idx = file_schema
            .index_of(ROWID_COL_NAME)
            .map_err(|_| RustSqlError::Olap("missing __rustsql_rowid__ column".to_string()))?;
        let mask = datafusion::parquet::arrow::ProjectionMask::roots(
            builder.parquet_schema(),
            [rid_idx],
        );
        let reader = builder
            .with_projection(mask)
            .with_batch_size(65536)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("parquet rowid reader error: {e}")))?;

        let mut map = RoaringTreemap::new();
        for b in reader {
            let batch = b.map_err(|e| RustSqlError::Olap(format!("parquet rowid read error: {e}")))?;
            let arr = batch
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| RustSqlError::Olap("corrupt __rustsql_rowid__ column".to_string()))?;
            for i in 0..arr.len() {
                map.insert(encode_rowid(arr.value(i)));
            }
        }
        let arc = Arc::new(map);
        let _ = self.rowids.set(Arc::clone(&arc));
        Ok(arc)
    }

    pub fn live_rows(&self) -> u64 {
        self.meta.row_count.saturating_sub(self.deleted.len())
    }

    pub fn delete_ratio(&self) -> f64 {
        if self.meta.row_count == 0 {
            0.0
        } else {
            self.deleted.len() as f64 / self.meta.row_count as f64
        }
    }

    /// Open a pull-based incremental iterator yielding projected, delete-filtered batches one at a
    /// time. Callers can drive it lazily on demand so unpolled partitions hold zero buffers and
    /// concurrent multi-table JOINs can never deadlock on scan permits.
    pub fn open_projected_iter(
        &self,
        target_user_schema: SchemaRef,
        projection: Vec<usize>,
        max_batch_rows: usize,
    ) -> Result<ProjectedSegmentIter> {
        if self.live_rows() == 0 {
            return Ok(ProjectedSegmentIter::empty());
        }
        let chunk_rows = max_batch_rows.max(1024);

        // Fast path: hot RAM cache hit -> zero-copy sliced projection + optional Roaring filter
        let cached_opt = self.cache_slot.batch.read().clone();
        if let Some(cached) = cached_opt {
            return Ok(ProjectedSegmentIter::cached(
                Arc::clone(&cached.batch),
                target_user_schema,
                projection,
                Arc::clone(&self.deleted),
                chunk_rows,
            ));
        }

        // Cold path: open Parquet segment from disk
        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let file_len = file
            .metadata()
            .map(|m| m.len())
            .unwrap_or(self.file_bytes);
        let has_deletes = !self.deleted.is_empty();

        // Attempt full-segment RAM cache fill ONLY for bounded hot segments, guarded by a
        // non-blocking singleflight flag so concurrent queries never duplicate full-width decodes.
        let remaining_budget = self.budget.remaining_bytes();
        let estimated_uncompressed = (file_len as usize).saturating_mul(3);
        let cache_eligible = !self.cache_slot.cache_rejected.load(Ordering::Acquire)
            && self.meta.row_count <= MAX_CACHED_ROWS
            && file_len <= MAX_CACHED_FILE_BYTES as u64
            && remaining_budget > 0
            && estimated_uncompressed <= remaining_budget.min(MAX_CACHED_SEGMENT_BYTES);

        if cache_eligible
            && self
                .cache_slot
                .filling
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let _fill_guard = FillingGuard(&self.cache_slot.filling);
            let already_cached = self.cache_slot.batch.read().clone();
            if let Some(cached) = already_cached {
                return Ok(ProjectedSegmentIter::cached(
                    Arc::clone(&cached.batch),
                    target_user_schema,
                    projection,
                    Arc::clone(&self.deleted),
                    chunk_rows,
                ));
            }

            if let Ok(cloned) = file.try_clone()
                && let Ok(builder) = ParquetRecordBatchReaderBuilder::try_new(cloned)
            {
                let file_schema = builder.schema().clone();
                let read_rows = adaptive_batch_rows(file_len, self.meta.row_count, chunk_rows);
                if let Ok(reader) = builder.with_batch_size(read_rows).build() {
                    let mut raw_batches = Vec::new();
                    let mut accum_bytes = 0usize;
                    let mut aborted_for_size = false;
                    for b in reader {
                        let batch = b
                            .map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
                        accum_bytes = accum_bytes.saturating_add(batch.get_array_memory_size());
                        if accum_bytes > MAX_CACHED_SEGMENT_BYTES {
                            aborted_for_size = true;
                            break;
                        }
                        raw_batches.push(batch);
                    }
                    if aborted_for_size {
                        self.cache_slot.cache_rejected.store(true, Ordering::Release);
                    }
                    if !aborted_for_size && !raw_batches.is_empty() {
                        let combined = if raw_batches.len() == 1 {
                            raw_batches.pop().unwrap()
                        } else {
                            datafusion::arrow::compute::concat_batches(&file_schema, &raw_batches)
                                .map_err(|e| {
                                    RustSqlError::Olap(format!("concat_batches error: {e}"))
                                })?
                        };
                        drop(raw_batches);
                        let sz = combined.get_array_memory_size();
                        let arc_batch = Arc::new(combined);
                        if sz > MAX_CACHED_SEGMENT_BYTES {
                            self.cache_slot.cache_rejected.store(true, Ordering::Release);
                        } else if self.budget.try_reserve(sz) {
                            let mut guard = self.cache_slot.batch.write();
                            if guard.is_none() {
                                *guard = Some(Arc::new(CachedBatch {
                                    batch: Arc::clone(&arc_batch),
                                    bytes: sz,
                                    budget: Arc::clone(&self.budget),
                                }));
                            } else {
                                self.budget.release(sz);
                            }
                        }
                        return Ok(ProjectedSegmentIter::cached(
                            arc_batch,
                            target_user_schema,
                            projection,
                            Arc::clone(&self.deleted),
                            chunk_rows,
                        ));
                    }
                }
            }
        }

        // True streaming column-pruned Parquet read (decode ONLY needed columns, batch by batch)
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
        let file_schema = builder.schema().clone();
        let parquet_schema = builder.parquet_schema();

        let mut needed_file_indices = Vec::new();
        if has_deletes
            && let Ok(idx) = file_schema.index_of(ROWID_COL_NAME)
        {
            needed_file_indices.push(idx);
        }
        for &target_col_idx in &projection {
            let col_name = target_user_schema.field(target_col_idx).name();
            if let Some(file_idx) = find_col_index_ci(&file_schema, col_name)
                && !needed_file_indices.contains(&file_idx)
            {
                needed_file_indices.push(file_idx);
            }
        }
        needed_file_indices.sort_unstable();

        // Fast-path when no Parquet columns need decoding from disk (e.g. cold `SELECT COUNT(*)`
        // or selecting only newly added NULL columns with no deletes).
        if needed_file_indices.is_empty() && !has_deletes {
            let remaining = self.live_rows() as usize;
            if remaining == 0 {
                return Ok(ProjectedSegmentIter::empty());
            }
            if projection.is_empty() {
                return Ok(ProjectedSegmentIter {
                    inner: ProjectedIterKind::EmptyProjection {
                        remaining,
                        chunk_rows,
                        schema: Arc::new(Schema::empty()),
                    },
                });
            }
            let out_fields: Vec<Field> = projection
                .iter()
                .map(|&idx| target_user_schema.field(idx).clone())
                .collect();
            let out_schema = Arc::new(Schema::new(out_fields.clone()));
            return Ok(ProjectedSegmentIter {
                inner: ProjectedIterKind::NullProjection {
                    remaining,
                    chunk_rows,
                    fields: out_fields,
                    schema: out_schema,
                },
            });
        }

        let mask = datafusion::parquet::arrow::ProjectionMask::roots(
            parquet_schema,
            needed_file_indices,
        );
        let read_rows = adaptive_batch_rows(file_len, self.meta.row_count, chunk_rows);
        let reader = builder
            .with_projection(mask)
            .with_batch_size(read_rows)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("parquet projected reader error: {e}")))?;

        Ok(ProjectedSegmentIter {
            inner: ProjectedIterKind::ParquetStream {
                reader,
                target_schema: target_user_schema,
                projection,
                deleted: Arc::clone(&self.deleted),
            },
        })
    }

    /// Stream projected batches aligned to `target_user_schema`, filtering out deleted rowids.
    /// Calls `on_batch` incrementally for each decoded batch; returning `false` from `on_batch`
    /// immediately halts Parquet decoding so memory stays strictly O(1) bounded.
    pub fn stream_projected<F>(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
        max_batch_rows: usize,
        mut on_batch: F,
    ) -> Result<()>
    where
        F: FnMut(RecordBatch) -> bool,
    {
        let mut iter = self.open_projected_iter(
            Arc::clone(target_user_schema),
            projection.to_vec(),
            max_batch_rows,
        )?;
        while let Some(batch) = iter.next_batch()? {
            if !on_batch(batch) {
                break;
            }
        }
        Ok(())
    }

    /// Convenience wrapper collecting all projected batches (for unit tests / small callers).
    pub fn read_projected(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
    ) -> Result<Vec<RecordBatch>> {
        let mut results = Vec::new();
        self.stream_projected(
            target_user_schema,
            projection,
            DEFAULT_STREAM_BATCH_ROWS,
            |b| {
                results.push(b);
                true
            },
        )?;
        Ok(results)
    }

    /// Stream live storage-schema batches (including `__rustsql_rowid__`) for O(1)-memory Compaction.
    pub fn stream_live_batches<F>(
        &self,
        target_storage_schema: &SchemaRef,
        max_batch_rows: usize,
        mut on_batch: F,
    ) -> Result<()>
    where
        F: FnMut(RecordBatch) -> Result<()>,
    {
        if self.live_rows() == 0 {
            return Ok(());
        }
        let chunk_rows = max_batch_rows.max(1024);
        let all_indices: Vec<usize> = (0..target_storage_schema.fields().len()).collect();

        let cached_opt = self.cache_slot.batch.read().clone();
        if let Some(cached) = cached_opt {
            let total = cached.batch.num_rows();
            let mut offset = 0usize;
            while offset < total {
                let len = chunk_rows.min(total - offset);
                let slice = cached.batch.slice(offset, len);
                let aligned = align_and_filter_batch(
                    &slice,
                    target_storage_schema,
                    &all_indices,
                    &self.deleted,
                )?;
                offset += len;
                if aligned.num_rows() > 0 {
                    on_batch(aligned)?;
                }
            }
            return Ok(());
        }

        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let file_len = file
            .metadata()
            .map(|m| m.len())
            .unwrap_or(self.file_bytes);
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
        let read_rows = adaptive_batch_rows(file_len, self.meta.row_count, chunk_rows);
        let reader = builder
            .with_batch_size(read_rows)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("parquet reader error: {e}")))?;

        for b in reader {
            let batch = b.map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
            let aligned = align_and_filter_batch(
                &batch,
                target_storage_schema,
                &all_indices,
                &self.deleted,
            )?;
            if aligned.num_rows() > 0 {
                on_batch(aligned)?;
            }
        }
        Ok(())
    }

    /// Read full raw live batches (including `__rustsql_rowid__`).
    pub fn read_all_live(&self, target_storage_schema: &SchemaRef) -> Result<Vec<RecordBatch>> {
        let mut out = Vec::new();
        self.stream_live_batches(target_storage_schema, DEFAULT_STREAM_BATCH_ROWS, |b| {
            out.push(b);
            Ok(())
        })?;
        Ok(out)
    }
}

/// Pull-based incremental batch iterator over a single `SegmentEntry`.
pub struct ProjectedSegmentIter {
    inner: ProjectedIterKind,
}

enum ProjectedIterKind {
    Empty,
    CachedSlice {
        batch: Arc<RecordBatch>,
        offset: usize,
        chunk_rows: usize,
        target_schema: SchemaRef,
        projection: Vec<usize>,
        deleted: Arc<RoaringTreemap>,
    },
    EmptyProjection {
        remaining: usize,
        chunk_rows: usize,
        schema: SchemaRef,
    },
    NullProjection {
        remaining: usize,
        chunk_rows: usize,
        fields: Vec<Field>,
        schema: SchemaRef,
    },
    ParquetStream {
        reader: ParquetRecordBatchReader,
        target_schema: SchemaRef,
        projection: Vec<usize>,
        deleted: Arc<RoaringTreemap>,
    },
}

impl ProjectedSegmentIter {
    fn empty() -> Self {
        Self {
            inner: ProjectedIterKind::Empty,
        }
    }

    fn cached(
        batch: Arc<RecordBatch>,
        target_schema: SchemaRef,
        projection: Vec<usize>,
        deleted: Arc<RoaringTreemap>,
        chunk_rows: usize,
    ) -> Self {
        Self {
            inner: ProjectedIterKind::CachedSlice {
                batch,
                offset: 0,
                chunk_rows,
                target_schema,
                projection,
                deleted,
            },
        }
    }

    /// Decode and return the next non-empty projected batch, or `Ok(None)` when exhausted.
    pub fn next_batch(&mut self) -> Result<Option<RecordBatch>> {
        match &mut self.inner {
            ProjectedIterKind::Empty => Ok(None),
            ProjectedIterKind::CachedSlice {
                batch,
                offset,
                chunk_rows,
                target_schema,
                projection,
                deleted,
            } => {
                let total = batch.num_rows();
                while *offset < total {
                    let len = (*chunk_rows).min(total - *offset);
                    let slice = batch.slice(*offset, len);
                    *offset += len;
                    let out = align_and_filter_batch(&slice, target_schema, projection, deleted)?;
                    if out.num_rows() > 0 {
                        return Ok(Some(out));
                    }
                }
                Ok(None)
            }
            ProjectedIterKind::EmptyProjection {
                remaining,
                chunk_rows,
                schema,
            } => {
                if *remaining == 0 {
                    return Ok(None);
                }
                let take = (*remaining).min(*chunk_rows);
                *remaining -= take;
                let options = datafusion::arrow::array::RecordBatchOptions::new()
                    .with_row_count(Some(take));
                let batch = RecordBatch::try_new_with_options(
                    Arc::clone(schema),
                    vec![],
                    &options,
                )
                .map_err(|e| {
                    RustSqlError::Olap(format!("empty-projection RecordBatch error: {e}"))
                })?;
                Ok(Some(batch))
            }
            ProjectedIterKind::NullProjection {
                remaining,
                chunk_rows,
                fields,
                schema,
            } => {
                if *remaining == 0 {
                    return Ok(None);
                }
                let take = (*remaining).min(*chunk_rows);
                *remaining -= take;
                let out_cols: Vec<ArrayRef> = fields
                    .iter()
                    .map(|f| new_null_array(f.data_type(), take))
                    .collect();
                let batch = RecordBatch::try_new(Arc::clone(schema), out_cols).map_err(|e| {
                    RustSqlError::Olap(format!("null-projection RecordBatch error: {e}"))
                })?;
                Ok(Some(batch))
            }
            ProjectedIterKind::ParquetStream {
                reader,
                target_schema,
                projection,
                deleted,
            } => {
                for batch_res in reader.by_ref() {
                    let batch = batch_res
                        .map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
                    let out = align_and_filter_batch(&batch, target_schema, projection, deleted)?;
                    if out.num_rows() > 0 {
                        return Ok(Some(out));
                    }
                }
                Ok(None)
            }
        }
    }
}

fn find_col_index_ci(schema: &Schema, name: &str) -> Option<usize> {
    schema
        .index_of(name)
        .ok()
        .or_else(|| schema.fields().iter().position(|f| f.name().eq_ignore_ascii_case(name)))
}

/// Extract exact encoded rowid bitmap from a storage-schema RecordBatch.
pub fn extract_rowids_from_batch(batch: &RecordBatch) -> Result<RoaringTreemap> {
    let idx = batch
        .schema()
        .index_of(ROWID_COL_NAME)
        .map_err(|_| RustSqlError::Olap("missing __rustsql_rowid__ column".to_string()))?;
    let arr = batch
        .column(idx)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or_else(|| RustSqlError::Olap("invalid __rustsql_rowid__ array".to_string()))?;
    let mut map = RoaringTreemap::new();
    for i in 0..arr.len() {
        map.insert(encode_rowid(arr.value(i)));
    }
    Ok(map)
}

/// Align a batch (possibly from an older schema prior to `ALTER TABLE ADD COLUMN`) to
/// `target_schema` restricted to `projection`, and filter out rows whose `__rustsql_rowid__`
/// appears in `deleted`.
pub fn align_and_filter_batch(
    batch: &RecordBatch,
    target_schema: &SchemaRef,
    projection: &[usize],
    deleted: &RoaringTreemap,
) -> Result<RecordBatch> {
    let filtered_batch: std::borrow::Cow<'_, RecordBatch> = if deleted.is_empty() {
        std::borrow::Cow::Borrowed(batch)
    } else if let Ok(rid_idx) = batch.schema().index_of(ROWID_COL_NAME) {
        let rid_col = batch
            .column(rid_idx)
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or_else(|| RustSqlError::Olap("corrupt __rustsql_rowid__ column".to_string()))?;

        let mut keep_any = false;
        let mut drop_any = false;
        let mut mask_builder = datafusion::arrow::array::BooleanBuilder::with_capacity(rid_col.len());
        for i in 0..rid_col.len() {
            let keep = !deleted.contains(encode_rowid(rid_col.value(i)));
            keep_any |= keep;
            drop_any |= !keep;
            mask_builder.append_value(keep);
        }
        if !keep_any {
            let proj_schema = Arc::new(
                target_schema
                    .project(projection)
                    .map_err(|e| RustSqlError::Olap(format!("schema project error: {e}")))?,
            );
            return Ok(RecordBatch::new_empty(proj_schema));
        }
        if !drop_any {
            std::borrow::Cow::Borrowed(batch)
        } else {
            let mask = mask_builder.finish();
            let filtered = filter_record_batch(batch, &mask)
                .map_err(|e| RustSqlError::Olap(format!("filter_record_batch error: {e}")))?;
            std::borrow::Cow::Owned(filtered)
        }
    } else {
        std::borrow::Cow::Borrowed(batch)
    };

    let num_rows = filtered_batch.num_rows();
    let src_schema = filtered_batch.schema();
    let mut out_fields: Vec<Arc<Field>> = Vec::with_capacity(projection.len());
    let mut out_cols: Vec<ArrayRef> = Vec::with_capacity(projection.len());

    for &idx in projection {
        let field = target_schema.field(idx);
        out_fields.push(Arc::new(field.clone()));
        if let Some(src_idx) = find_col_index_ci(&src_schema, field.name()) {
            let col = filtered_batch.column(src_idx);
            if col.data_type() == field.data_type() {
                out_cols.push(Arc::clone(col));
            } else {
                let casted = datafusion::arrow::compute::cast(col, field.data_type())
                    .map_err(|e| RustSqlError::Olap(format!("column cast error: {e}")))?;
                out_cols.push(casted);
            }
        } else {
            // Column added later via ALTER TABLE ADD COLUMN -> fill with nulls
            out_cols.push(new_null_array(field.data_type(), num_rows));
        }
    }

    let proj_schema = Arc::new(Schema::new(out_fields));
    if out_cols.is_empty() {
        // Projection = [] (e.g., SELECT COUNT(*) FROM t)
        let options =
            datafusion::arrow::array::RecordBatchOptions::new().with_row_count(Some(num_rows));
        RecordBatch::try_new_with_options(proj_schema, vec![], &options)
            .map_err(|e| RustSqlError::Olap(format!("empty-projection RecordBatch error: {e}")))
    } else {
        RecordBatch::try_new(proj_schema, out_cols)
            .map_err(|e| RustSqlError::Olap(format!("RecordBatch construction error: {e}")))
    }
}

/// Streaming Parquet segment writer that encodes batches directly to disk while incrementally
/// computing rowid bounds, exact rowid bitmap, and numeric ZoneMap min/max stats.
/// Cleans up its `.tmp` file automatically if dropped before `finish()`.
pub struct StreamingSegmentWriter {
    dir: PathBuf,
    seg_id: u64,
    file_name: String,
    tmp_path: PathBuf,
    final_path: PathBuf,
    writer: Option<ArrowWriter<File>>,
    row_count: u64,
    approx_bytes: usize,
    min_rowid: i64,
    max_rowid: i64,
    col_stats: HashMap<String, ColumnMinMax>,
    skipped_str_cols: std::collections::HashSet<String>,
    rowids: RoaringTreemap,
    finished: bool,
}

impl StreamingSegmentWriter {
    pub fn try_new(
        dir: &Path,
        seg_id: u64,
        schema: SchemaRef,
        compression_name: &str,
    ) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file_name = format!("seg_{seg_id:08}.parquet");
        let final_path = dir.join(&file_name);
        let tmp_path = dir.join(format!(".{file_name}.tmp"));

        let compression = match compression_name.to_ascii_lowercase().as_str() {
            "lz4" => Compression::LZ4_RAW,
            "snappy" => Compression::SNAPPY,
            "none" | "uncompressed" => Compression::UNCOMPRESSED,
            _ => Compression::ZSTD(ZstdLevel::try_new(3).unwrap()),
        };

        let props = WriterProperties::builder()
            .set_compression(compression)
            .set_max_row_group_row_count(Some(32_768))
            .build();

        let file = File::create(&tmp_path)?;
        let writer = ArrowWriter::try_new(file, schema, Some(props))
            .map_err(|e| RustSqlError::Olap(format!("parquet writer init error: {e}")))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            seg_id,
            file_name,
            tmp_path,
            final_path,
            writer: Some(writer),
            row_count: 0,
            approx_bytes: 0,
            min_rowid: i64::MAX,
            max_rowid: i64::MIN,
            col_stats: HashMap::new(),
            skipped_str_cols: std::collections::HashSet::new(),
            rowids: RoaringTreemap::new(),
            finished: false,
        })
    }

    pub fn row_count(&self) -> u64 {
        self.row_count
    }

    pub fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    pub fn write_batch(&mut self, batch: &RecordBatch) -> Result<()> {
        if batch.num_rows() == 0 {
            return Ok(());
        }
        update_rowid_stats(batch, &mut self.min_rowid, &mut self.max_rowid, &mut self.rowids)?;
        update_col_stats(batch, &mut self.col_stats, &mut self.skipped_str_cols);

        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| RustSqlError::Olap("parquet writer already closed".to_string()))?;
        writer
            .write(batch)
            .map_err(|e| RustSqlError::Olap(format!("parquet write error: {e}")))?;
        if writer.in_progress_size() >= WRITER_FLUSH_BYTES {
            writer
                .flush()
                .map_err(|e| RustSqlError::Olap(format!("parquet rowgroup flush error: {e}")))?;
        }

        self.row_count = self.row_count.saturating_add(batch.num_rows() as u64);
        self.approx_bytes = self
            .approx_bytes
            .saturating_add(batch.get_array_memory_size());
        Ok(())
    }

    pub fn finish(mut self) -> Result<(SegmentManifestEntry, PathBuf, RoaringTreemap)> {
        let writer = self
            .writer
            .take()
            .ok_or_else(|| RustSqlError::Olap("parquet writer already closed".to_string()))?;
        let file = writer
            .into_inner()
            .map_err(|e| RustSqlError::Olap(format!("parquet close error: {e}")))?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&self.tmp_path, &self.final_path)?;
        sync_dir_best_effort(&self.dir);
        self.finished = true;

        let (min_rowid, max_rowid) = if self.row_count == 0 {
            (0, 0)
        } else {
            (self.min_rowid, self.max_rowid)
        };

        let meta = SegmentManifestEntry {
            seg_id: self.seg_id,
            file_name: std::mem::take(&mut self.file_name),
            row_count: self.row_count,
            min_rowid,
            max_rowid,
            col_stats: std::mem::take(&mut self.col_stats),
        };
        let path = std::mem::take(&mut self.final_path);
        let rowids = std::mem::take(&mut self.rowids);
        Ok((meta, path, rowids))
    }
}

impl Drop for StreamingSegmentWriter {
    fn drop(&mut self) {
        if !self.finished {
            // Drop writer first so Windows releases the file handle before unlink.
            let _ = self.writer.take();
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

/// Write a storage-schema RecordBatch (with `__rustsql_rowid__`) atomically to a Parquet segment.
pub fn write_parquet_segment(
    dir: &Path,
    seg_id: u64,
    batch: &RecordBatch,
    compression_name: &str,
) -> Result<SegmentManifestEntry> {
    let mut writer =
        StreamingSegmentWriter::try_new(dir, seg_id, batch.schema(), compression_name)?;
    writer.write_batch(batch)?;
    let (meta, _, _) = writer.finish()?;
    Ok(meta)
}

pub(crate) fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn update_rowid_stats(
    batch: &RecordBatch,
    min_v: &mut i64,
    max_v: &mut i64,
    rowids: &mut RoaringTreemap,
) -> Result<()> {
    let idx = batch
        .schema()
        .index_of(ROWID_COL_NAME)
        .map_err(|_| RustSqlError::Olap("missing __rustsql_rowid__ column".to_string()))?;
    let arr = batch
        .column(idx)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or_else(|| RustSqlError::Olap("invalid __rustsql_rowid__ array".to_string()))?;
    for i in 0..arr.len() {
        let v = arr.value(i);
        if v < *min_v {
            *min_v = v;
        }
        if v > *max_v {
            *max_v = v;
        }
        rowids.insert(encode_rowid(v));
    }
    Ok(())
}

const MAX_ZONEMAP_STR_BYTES: usize = 128;

fn update_col_stats(
    batch: &RecordBatch,
    map: &mut HashMap<String, ColumnMinMax>,
    skipped_str_cols: &mut std::collections::HashSet<String>,
) {
    let schema = batch.schema();
    for (i, field) in schema.fields().iter().enumerate() {
        if field.name() == ROWID_COL_NAME {
            continue;
        }
        match field.data_type() {
            DataType::Int64 => {
                if let Some(arr) = batch.column(i).as_any().downcast_ref::<Int64Array>() {
                    let mut mn = None;
                    let mut mx = None;
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            mn = Some(mn.map_or(v, |c: i64| c.min(v)));
                            mx = Some(mx.map_or(v, |c: i64| c.max(v)));
                        }
                    }
                    if let (Some(bmin), Some(bmax)) = (mn, mx) {
                        map.entry(field.name().clone())
                            .and_modify(|e| {
                                e.min_i64 = Some(e.min_i64.map_or(bmin, |c| c.min(bmin)));
                                e.max_i64 = Some(e.max_i64.map_or(bmax, |c| c.max(bmax)));
                            })
                            .or_insert(ColumnMinMax {
                                min_i64: Some(bmin),
                                max_i64: Some(bmax),
                                min_f64: None,
                                max_f64: None,
                                min_str: None,
                                max_str: None,
                            });
                    }
                }
            }
            DataType::Float64 => {
                if let Some(arr) = batch.column(i).as_any().downcast_ref::<Float64Array>() {
                    let mut mn = None;
                    let mut mx = None;
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            if !v.is_nan() {
                                mn = Some(mn.map_or(v, |c: f64| c.min(v)));
                                mx = Some(mx.map_or(v, |c: f64| c.max(v)));
                            }
                        }
                    }
                    if let (Some(bmin), Some(bmax)) = (mn, mx) {
                        map.entry(field.name().clone())
                            .and_modify(|e| {
                                e.min_f64 = Some(e.min_f64.map_or(bmin, |c| c.min(bmin)));
                                e.max_f64 = Some(e.max_f64.map_or(bmax, |c| c.max(bmax)));
                            })
                            .or_insert(ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: Some(bmin),
                                max_f64: Some(bmax),
                                min_str: None,
                                max_str: None,
                            });
                    }
                }
            }
            DataType::Utf8 => {
                if skipped_str_cols.contains(field.name()) {
                    continue;
                }
                if let Some(arr) = batch.column(i).as_any().downcast_ref::<StringArray>() {
                    let mut mn: Option<&str> = None;
                    let mut mx: Option<&str> = None;
                    let mut too_wide = false;
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            if v.len() > MAX_ZONEMAP_STR_BYTES {
                                too_wide = true;
                                break;
                            }
                            mn = Some(mn.map_or(v, |c| if v < c { v } else { c }));
                            mx = Some(mx.map_or(v, |c| if v > c { v } else { c }));
                        }
                    }
                    if too_wide {
                        skipped_str_cols.insert(field.name().clone());
                        if let Some(e) = map.get_mut(field.name()) {
                            e.min_str = None;
                            e.max_str = None;
                        }
                    } else if let (Some(bmin), Some(bmax)) = (mn, mx) {
                        map.entry(field.name().clone())
                            .and_modify(|e| {
                                if e.min_str.as_deref().is_none_or(|c| bmin < c) {
                                    e.min_str = Some(bmin.to_string());
                                }
                                if e.max_str.as_deref().is_none_or(|c| bmax > c) {
                                    e.max_str = Some(bmax.to_string());
                                }
                            })
                            .or_insert(ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: None,
                                max_f64: None,
                                min_str: Some(bmin.to_string()),
                                max_str: Some(bmax.to_string()),
                            });
                    }
                }
            }
            DataType::Binary => {
                let _ = batch.column(i).as_any().downcast_ref::<BinaryArray>();
            }
            _ => {}
        }
    }
}
