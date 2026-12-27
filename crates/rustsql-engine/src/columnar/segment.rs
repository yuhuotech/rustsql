use datafusion::arrow::array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, Float64Array, Int64Array, LargeBinaryArray,
    LargeStringArray, RecordBatch, StringArray, StringViewArray, StringViewBuilder, new_null_array,
};
use datafusion::arrow::compute::{concat, filter_record_batch};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::arrow::arrow_reader::{
    ArrowReaderOptions, ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder, RowSelection,
    RowSelector,
};
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::metadata::PageIndexPolicy;
use datafusion::parquet::file::page_index::column_index::ColumnIndexMetaData;
use datafusion::parquet::file::properties::{EnabledStatistics, WriterProperties};
use parking_lot::{Mutex, RwLock};
use roaring::RoaringTreemap;
use rustsql_common::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};

pub const ROWID_COL_NAME: &str = "__rustsql_rowid__";

/// Per-column RAM cache cap so narrow analytical columns stay hot in memory even on wide
/// tables while giant BLOB/JSON columns bypass RAM caching and stream directly from Parquet.
pub const MAX_CACHED_COLUMN_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CACHED_SEGMENT_BYTES: usize = 160 * 1024 * 1024;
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

/// Conservative single-column bound used for Parquet Page Index (8,192-row page) skipping
/// during cold streaming scans. Any page with missing/incompatible statistics is always kept.
#[derive(Debug, Clone)]
pub enum PageFilterBound {
    Int64 {
        col_lower: String,
        min_inc: Option<i64>,
        max_inc: Option<i64>,
    },
    Float64 {
        col_lower: String,
        min_inc: Option<f64>,
        max_inc: Option<f64>,
    },
    Utf8 {
        col_lower: String,
        min_inc: Option<String>,
        max_inc: Option<String>,
    },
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub null_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum_i64: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum_f64: Option<f64>,
}

#[inline]
fn offset_byte_array_logical_bytes<O: datafusion::arrow::array::OffsetSizeTrait>(
    offsets: &[O],
    len: usize,
) -> usize {
    let payload = offsets[len].as_usize().saturating_sub(offsets[0].as_usize());
    payload.saturating_add(len.saturating_add(1).saturating_mul(std::mem::size_of::<O>()))
}

#[inline]
fn byte_view_logical_bytes(views: &[u128], len: usize) -> usize {
    let out_of_line: usize = views
        .iter()
        .map(|v| {
            let slen = (*v as u32) as usize;
            if slen > 12 { slen } else { 0 }
        })
        .sum();
    len.saturating_mul(16).saturating_add(out_of_line)
}

/// Estimate the logical uncompressed byte size of `arr` over only its visible slice
/// `[offset .. offset + len)`, avoiding `Array::get_array_memory_size()` overcounting shared
/// backing buffers on zero-copy `RecordBatch::slice()` views.
pub fn array_logical_bytes(arr: &dyn Array) -> usize {
    let len = arr.len();
    if len == 0 {
        return 0;
    }
    let null_bytes = if arr.nulls().is_some() {
        len.div_ceil(8)
    } else {
        0
    };
    let data_bytes = if let Some(width) = arr.data_type().primitive_width() {
        len.saturating_mul(width)
    } else {
        match arr.data_type() {
            DataType::Boolean => len.div_ceil(8),
            DataType::FixedSizeBinary(w) => len.saturating_mul((*w).max(0) as usize),
            DataType::Utf8 => arr
                .as_any()
                .downcast_ref::<StringArray>()
                .map_or(0, |a| offset_byte_array_logical_bytes(a.value_offsets(), len)),
            DataType::Binary => arr
                .as_any()
                .downcast_ref::<BinaryArray>()
                .map_or(0, |a| offset_byte_array_logical_bytes(a.value_offsets(), len)),
            DataType::LargeUtf8 => arr
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .map_or(0, |a| offset_byte_array_logical_bytes(a.value_offsets(), len)),
            DataType::LargeBinary => arr
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .map_or(0, |a| offset_byte_array_logical_bytes(a.value_offsets(), len)),
            DataType::Utf8View => arr
                .as_any()
                .downcast_ref::<StringViewArray>()
                .map_or(0, |a| byte_view_logical_bytes(a.views(), len)),
            DataType::BinaryView => arr
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .map_or(0, |a| byte_view_logical_bytes(a.views(), len)),
            DataType::Null => 0,
            _ => arr.get_array_memory_size(),
        }
    };
    data_bytes.saturating_add(null_bytes)
}

/// Estimate the logical uncompressed byte size of a `RecordBatch` over only its visible slice.
pub fn record_batch_logical_bytes(batch: &RecordBatch) -> usize {
    batch
        .columns()
        .iter()
        .fold(0usize, |acc, col| acc.saturating_add(array_logical_bytes(col.as_ref())))
}

#[inline]
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentManifestEntry {
    pub seg_id: u64,
    pub file_name: String,
    pub row_count: u64,
    pub min_rowid: i64,
    pub max_rowid: i64,
    pub col_stats: HashMap<String, ColumnMinMax>,
    /// Physical `ASC NULLS FIRST` sort-key columns when written by `ExternalBatchSorter`.
    /// Empty for unsorted delta flushes so `output_ordering` is only advertised when provably valid.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sorted_by_key: Vec<String>,
    /// Logical uncompressed byte size written into this segment, used to align segment-split
    /// cutoffs with `is_small_seg` compaction selection even on wide high-compression tables.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub uncompressed_bytes: u64,
}

#[derive(Debug)]
struct EvictionEntry {
    slot: Weak<SegmentColumnCache>,
    col_key: String,
}

/// Shared memory budget tracker with lock-free read-hit Clock (second-chance) eviction
/// for per-column hot Arrow arrays.
#[derive(Debug)]
pub struct SegmentCacheBudget {
    used_bytes: AtomicUsize,
    max_bytes: usize,
    eviction_queue: Mutex<VecDeque<EvictionEntry>>,
}

impl SegmentCacheBudget {
    pub fn new(max_mb: u64) -> Arc<Self> {
        Arc::new(Self {
            used_bytes: AtomicUsize::new(0),
            max_bytes: (max_mb as usize).saturating_mul(1024 * 1024),
            eviction_queue: Mutex::new(VecDeque::new()),
        })
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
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

    /// Reserve `bytes`, evicting cold cached columns via Clock second-chance when full.
    /// Never holds `eviction_queue` while touching a `SegmentColumnCache` lock.
    pub fn reserve_with_eviction(&self, bytes: usize) -> bool {
        if self.max_bytes == 0 || bytes > self.max_bytes {
            return false;
        }
        if self.try_reserve(bytes) {
            return true;
        }

        // Bound live lock-acquiring work per miss while cheaply discarding dropped segments
        // (`strong_count == 0`) so dead compaction entries cannot starve live eviction.
        const MAX_LIVE_EVICTION_STEPS: usize = 128;
        let mut requeue: Vec<EvictionEntry> = Vec::new();
        let mut reserved = false;
        let mut live_steps = 0usize;
        while live_steps < MAX_LIVE_EVICTION_STEPS {
            let entry = {
                let mut q = self.eviction_queue.lock();
                loop {
                    match q.pop_front() {
                        Some(e) if e.slot.strong_count() == 0 => {
                            // Segment already dropped; purge stale entry without counting
                            // against the live eviction step cap.
                            continue;
                        }
                        other => break other,
                    }
                }
            };
            let Some(entry) = entry else {
                break;
            };
            let Some(slot) = entry.slot.upgrade() else {
                continue;
            };
            let mut should_requeue = false;
            let mut inspected_live = false;
            let evicted_col = {
                let mut cols = slot.cols.write();
                if let Some(existing) = cols.get(&entry.col_key) {
                    inspected_live = true;
                    if existing.accessed.swap(false, Ordering::Relaxed) {
                        should_requeue = true;
                        None
                    } else {
                        cols.remove(&entry.col_key)
                    }
                } else {
                    None
                }
            };
            drop(evicted_col);
            if should_requeue {
                requeue.push(entry);
            }
            if inspected_live {
                live_steps += 1;
            }
            if self.try_reserve(bytes) {
                reserved = true;
                break;
            }
        }
        if !requeue.is_empty() {
            let mut q = self.eviction_queue.lock();
            for e in requeue {
                q.push_back(e);
            }
        }
        reserved
    }

    fn record_cached_column(&self, slot: &Arc<SegmentColumnCache>, col_key: String) {
        let mut q = self.eviction_queue.lock();
        // Opportunistically trim dead entries at the front so repeated compactions below
        // budget never grow the eviction queue unboundedly.
        while q.front().is_some_and(|e| e.slot.strong_count() == 0) {
            q.pop_front();
        }
        q.push_back(EvictionEntry {
            slot: Arc::downgrade(slot),
            col_key,
        });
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

/// Ref-counted single cached Arrow column array for one segment.
/// Automatically returns its reserved bytes to `SegmentCacheBudget` on Drop.
#[derive(Debug)]
struct CachedColumn {
    array: ArrayRef,
    bytes: usize,
    accessed: AtomicBool,
    budget: Arc<SegmentCacheBudget>,
}

impl CachedColumn {
    #[inline]
    fn touch(&self) {
        if !self.accessed.load(Ordering::Relaxed) {
            self.accessed.store(true, Ordering::Relaxed);
        }
    }
}

impl Drop for CachedColumn {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Shared per-physical-segment column cache so `SegmentEntry::with_deleted` clones share
/// cached columns without re-decoding or double-charging `SegmentCacheBudget`.
#[derive(Debug)]
struct SegmentColumnCache {
    /// Keyed by lowercase column name (including `__rustsql_rowid__` when needed for deletes).
    cols: RwLock<HashMap<String, Arc<CachedColumn>>>,
    /// Columns currently being decoded from Parquet by a reader thread (per-column singleflight).
    filling: Mutex<HashSet<String>>,
    /// Columns rejected from RAM cache because they exceeded `MAX_CACHED_COLUMN_BYTES`.
    rejected: RwLock<HashSet<String>>,
    /// Lowercase column names confirmed absent from this segment's Parquet file (e.g. added via
    /// later `ALTER TABLE ADD COLUMN`) so warm hits do not re-open the Parquet file.
    known_missing_cols: RwLock<HashSet<String>>,
}

impl SegmentColumnCache {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cols: RwLock::new(HashMap::new()),
            filling: Mutex::new(HashSet::new()),
            rejected: RwLock::new(HashSet::new()),
            known_missing_cols: RwLock::new(HashSet::new()),
        })
    }

    fn insert_column(
        self: &Arc<Self>,
        col_key: String,
        array: ArrayRef,
        budget: &Arc<SegmentCacheBudget>,
    ) -> bool {
        let bytes = array.get_array_memory_size();
        if bytes > MAX_CACHED_COLUMN_BYTES {
            self.rejected.write().insert(col_key);
            return false;
        }
        if !budget.reserve_with_eviction(bytes) {
            return false;
        }
        let cached = Arc::new(CachedColumn {
            array,
            bytes,
            accessed: AtomicBool::new(true),
            budget: Arc::clone(budget),
        });
        let inserted = {
            let mut guard = self.cols.write();
            if guard.contains_key(&col_key) {
                false
            } else {
                guard.insert(col_key.clone(), cached);
                true
            }
        };
        if inserted {
            budget.record_cached_column(self, col_key);
        }
        inserted
    }
}

struct FillingColsGuard<'a> {
    filling: &'a Mutex<HashSet<String>>,
    claimed: Vec<String>,
}

impl Drop for FillingColsGuard<'_> {
    fn drop(&mut self) {
        if !self.claimed.is_empty() {
            let mut guard = self.filling.lock();
            for k in &self.claimed {
                guard.remove(k);
            }
        }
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
    /// Shared per-column hot RAM cache + per-column singleflight guard.
    col_cache: Arc<SegmentColumnCache>,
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
        let col_cache = SegmentColumnCache::new();
        if let Some(batch) = initial_cache
            && budget.max_bytes() > 0
        {
            let schema = batch.schema();
            for (idx, field) in schema.fields().iter().enumerate() {
                let col_key = field.name().to_ascii_lowercase();
                let mut arr = Arc::clone(batch.column(idx));
                if col_key != ROWID_COL_NAME
                    && *arr.data_type() == DataType::Utf8
                    && let Ok(view_arr) = datafusion::arrow::compute::cast(&arr, &DataType::Utf8View)
                {
                    arr = view_arr;
                }
                let _ = col_cache.insert_column(col_key, arr, &budget);
            }
        }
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
            col_cache,
            budget,
        }
    }

    pub fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    pub fn is_cached(&self) -> bool {
        !self.col_cache.cols.read().is_empty()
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
            col_cache: Arc::clone(&self.col_cache),
            budget: Arc::clone(&self.budget),
        }
    }

    /// Return the exact set of encoded rowids stored in this immutable Parquet segment.
    pub fn rowids(&self) -> Result<Arc<RoaringTreemap>> {
        if let Some(r) = self.rowids.get() {
            return Ok(Arc::clone(r));
        }
        if let Some(rid_col) = self.col_cache.cols.read().get(ROWID_COL_NAME).cloned() {
            rid_col.touch();
            let arr = rid_col
                .array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| RustSqlError::Olap("invalid __rustsql_rowid__ array".to_string()))?;
            let mut map = RoaringTreemap::new();
            for i in 0..arr.len() {
                map.insert(encode_rowid(arr.value(i)));
            }
            let arc = Arc::new(map);
            let _ = self.rowids.set(Arc::clone(&arc));
            return Ok(arc);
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

    /// Fast non-mutating check: returns `true` when all needed columns for `projection`
    /// are currently resident in RAM cache (or require no disk I/O), enabling balanced
    /// intra-segment row-range splitting across all OLAP worker partitions.
    pub fn is_projection_cached(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
    ) -> bool {
        if self.live_rows() == 0 {
            return true;
        }
        let has_deletes = !self.deleted.is_empty();
        if projection.is_empty() && !has_deletes {
            return true;
        }
        let cols_guard = self.col_cache.cols.read();
        if has_deletes && !cols_guard.contains_key(ROWID_COL_NAME) {
            return false;
        }
        let missing_guard = self.col_cache.known_missing_cols.read();
        for &idx in projection {
            let key = target_user_schema.field(idx).name().to_ascii_lowercase();
            if !cols_guard.contains_key(&key) && !missing_guard.contains(&key) {
                return false;
            }
        }
        true
    }

    /// Zero-I/O inline fast path over the entire segment.
    pub fn try_open_cached_iter(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
        max_batch_rows: usize,
    ) -> Option<Result<ProjectedSegmentIter>> {
        self.try_open_cached_iter_range(target_user_schema, projection, max_batch_rows, None)
    }

    /// Zero-I/O inline fast path over an optional `[start_row, end_row)` slice of this segment.
    /// Returns `Some(...)` if all projected columns (plus `__rustsql_rowid__` when deletes exist)
    /// are already resident in the per-column RAM cache or require no disk reads.
    pub fn try_open_cached_iter_range(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
        max_batch_rows: usize,
        row_range: Option<(usize, usize)>,
    ) -> Option<Result<ProjectedSegmentIter>> {
        let live = self.live_rows();
        if live == 0 {
            return Some(Ok(ProjectedSegmentIter::empty()));
        }
        let chunk_rows = max_batch_rows.max(1024);
        let has_deletes = !self.deleted.is_empty();

        if projection.is_empty() && !has_deletes {
            let total = live as usize;
            let (start, end) = match row_range {
                Some((s, e)) => (s.min(total), e.min(total)),
                None => (0, total),
            };
            if start >= end {
                return Some(Ok(ProjectedSegmentIter::empty()));
            }
            return Some(Ok(ProjectedSegmentIter {
                inner: ProjectedIterKind::EmptyProjection {
                    remaining: end - start,
                    chunk_rows,
                    schema: Arc::new(Schema::empty()),
                },
            }));
        }

        let cols_guard = self.col_cache.cols.read();
        let missing_guard = self.col_cache.known_missing_cols.read();

        let rowid_col = if has_deletes {
            let c = cols_guard.get(ROWID_COL_NAME)?;
            c.touch();
            Some(Arc::clone(&c.array))
        } else {
            None
        };

        let mut sources = Vec::with_capacity(projection.len());
        let mut out_fields = Vec::with_capacity(projection.len());
        for &idx in projection {
            let field = target_user_schema.field(idx);
            let key = field.name().to_ascii_lowercase();
            out_fields.push(Arc::new(field.clone()));
            if let Some(cached) = cols_guard.get(&key) {
                cached.touch();
                sources.push(CachedColSource::Array(Arc::clone(&cached.array)));
            } else if missing_guard.contains(&key) {
                sources.push(CachedColSource::MissingNull(field.data_type().clone()));
            } else {
                return None;
            }
        }
        drop(missing_guard);
        drop(cols_guard);

        let total_rows = rowid_col
            .as_ref()
            .map(|a| a.len())
            .or_else(|| {
                sources.iter().find_map(|s| match s {
                    CachedColSource::Array(a) => Some(a.len()),
                    CachedColSource::MissingNull(_) => None,
                })
            })
            .unwrap_or(self.meta.row_count as usize);

        let (start, end) = match row_range {
            Some((s, e)) => (s.min(total_rows), e.min(total_rows)),
            None => (0, total_rows),
        };
        if start >= end {
            return Some(Ok(ProjectedSegmentIter::empty()));
        }

        Some(Ok(ProjectedSegmentIter::cached_cols_range(
            Arc::new(Schema::new(out_fields)),
            sources,
            rowid_col,
            start,
            end,
            Arc::clone(&self.deleted),
            chunk_rows,
        )))
    }

    /// Open a pull-based incremental iterator yielding projected, delete-filtered batches one at a
    /// time over the entire segment.
    pub fn open_projected_iter(
        &self,
        target_user_schema: SchemaRef,
        projection: Vec<usize>,
        max_batch_rows: usize,
    ) -> Result<ProjectedSegmentIter> {
        self.open_projected_iter_range(target_user_schema, projection, max_batch_rows, None)
    }

    /// Open a pull-based incremental iterator over an optional `[start_row, end_row)` raw-row
    /// slice of this segment. Decodes ONLY the missing projected columns from Parquet, populates
    /// the per-column hot RAM cache for columns within `MAX_CACHED_COLUMN_BYTES`, and falls back
    /// to strict O(1) Parquet streaming (with exact raw-row windowing) for oversized wide columns.
    pub fn open_projected_iter_range(
        &self,
        target_user_schema: SchemaRef,
        projection: Vec<usize>,
        max_batch_rows: usize,
        row_range: Option<(usize, usize)>,
    ) -> Result<ProjectedSegmentIter> {
        self.open_projected_iter_range_with_page_filters(
            target_user_schema,
            projection,
            max_batch_rows,
            row_range,
            &[],
        )
    }

    pub fn open_projected_iter_range_with_page_filters(
        &self,
        target_user_schema: SchemaRef,
        projection: Vec<usize>,
        max_batch_rows: usize,
        row_range: Option<(usize, usize)>,
        page_filters: &[PageFilterBound],
    ) -> Result<ProjectedSegmentIter> {
        if let Some(res) = self.try_open_cached_iter_range(
            &target_user_schema,
            &projection,
            max_batch_rows,
            row_range,
        ) {
            return res;
        }
        let chunk_rows = max_batch_rows.max(1024);
        let has_deletes = !self.deleted.is_empty();

        // Cold path: open Parquet segment from disk
        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let file_len = file
            .metadata()
            .map(|m| m.len())
            .unwrap_or(self.file_bytes);
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
        let file_schema = builder.schema().clone();
        let parquet_schema = builder.parquet_schema();

        // Partition requested columns into: already cached, confirmed absent, and missing from cache.
        let mut cached_map: HashMap<String, ArrayRef> = HashMap::new();
        let mut missing_to_read: Vec<(usize, String)> = Vec::new();
        let mut seen_file_indices: HashSet<usize> = HashSet::new();
        let mut newly_known_missing: Vec<String> = Vec::new();

        {
            let cols_guard = self.col_cache.cols.read();
            if has_deletes {
                if let Some(c) = cols_guard.get(ROWID_COL_NAME) {
                    c.touch();
                    cached_map.insert(ROWID_COL_NAME.to_string(), Arc::clone(&c.array));
                } else if let Ok(rid_idx) = file_schema.index_of(ROWID_COL_NAME) {
                    seen_file_indices.insert(rid_idx);
                    missing_to_read.push((rid_idx, ROWID_COL_NAME.to_string()));
                }
            }
            for &target_col_idx in &projection {
                let col_name = target_user_schema.field(target_col_idx).name();
                let key = col_name.to_ascii_lowercase();
                if cached_map.contains_key(&key) {
                    continue;
                }
                if let Some(c) = cols_guard.get(&key) {
                    c.touch();
                    cached_map.insert(key, Arc::clone(&c.array));
                } else if let Some(file_idx) = find_col_index_ci(&file_schema, col_name) {
                    if seen_file_indices.insert(file_idx) {
                        missing_to_read.push((file_idx, key));
                    }
                } else {
                    newly_known_missing.push(key);
                }
            }
        }

        if !newly_known_missing.is_empty() {
            let mut m = self.col_cache.known_missing_cols.write();
            for k in newly_known_missing {
                m.insert(k);
            }
        }

        // Fast-path when no Parquet columns need decoding from disk (e.g. only newly added NULL
        // columns or all file columns were already in RAM cache).
        if missing_to_read.is_empty() {
            if cached_map.is_empty() && !has_deletes {
                let total = self.live_rows() as usize;
                let (start, end) = match row_range {
                    Some((s, e)) => (s.min(total), e.min(total)),
                    None => (0, total),
                };
                let remaining = end.saturating_sub(start);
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
            return Ok(build_cached_cols_iter(
                &target_user_schema,
                &projection,
                &cached_map,
                self.meta.row_count as usize,
                Arc::clone(&self.deleted),
                chunk_rows,
                row_range,
            ));
        }

        missing_to_read.sort_unstable_by_key(|(idx, _)| *idx);

        // Determine if all missing columns are eligible for per-column RAM caching.
        // If any requested column was previously rejected (> 64 MiB), stream directly from Parquet
        // without trying to materialize the oversized column in RAM.
        let any_rejected = {
            let rej = self.col_cache.rejected.read();
            missing_to_read.iter().any(|(_, k)| rej.contains(k))
        };
        let can_populate_cache = !any_rejected && self.budget.max_bytes() > 0;

        if can_populate_cache {
            // Non-blocking per-column singleflight claim: if another reader is already decoding
            // the same columns, fall through to streaming so we never block across threads.
            let claimed: Vec<String> = {
                let mut fguard = self.col_cache.filling.lock();
                if missing_to_read.iter().all(|(_, k)| !fguard.contains(k)) {
                    let mut v = Vec::with_capacity(missing_to_read.len());
                    for (_, k) in &missing_to_read {
                        fguard.insert(k.clone());
                        v.push(k.clone());
                    }
                    v
                } else {
                    Vec::new()
                }
            };

            if !claimed.is_empty() {
                let _fill_guard = FillingColsGuard {
                    filling: &self.col_cache.filling,
                    claimed,
                };

                // Re-check if columns were populated just before we acquired the singleflight claim.
                let still_missing: Vec<(usize, String)> = {
                    let cols_guard = self.col_cache.cols.read();
                    let mut rem = Vec::new();
                    for (file_idx, key) in &missing_to_read {
                        if let Some(c) = cols_guard.get(key) {
                            c.touch();
                            cached_map.insert(key.clone(), Arc::clone(&c.array));
                        } else {
                            rem.push((*file_idx, key.clone()));
                        }
                    }
                    rem
                };

                if still_missing.is_empty() {
                    return Ok(build_cached_cols_iter(
                        &target_user_schema,
                        &projection,
                        &cached_map,
                        self.meta.row_count as usize,
                        Arc::clone(&self.deleted),
                        chunk_rows,
                        row_range,
                    ));
                }

                let file_indices: Vec<usize> = still_missing.iter().map(|(i, _)| *i).collect();
                let mask = datafusion::parquet::arrow::ProjectionMask::roots(
                    parquet_schema,
                    file_indices,
                );
                let read_rows = adaptive_batch_rows(file_len, self.meta.row_count, 65_536);
                if let Ok(reader) = builder
                    .with_projection(mask)
                    .with_batch_size(read_rows)
                    .build()
                {
                    let num_cols = still_missing.len();
                    let mut col_chunks: Vec<Vec<ArrayRef>> = vec![Vec::new(); num_cols];
                    let mut col_bytes: Vec<usize> = vec![0; num_cols];
                    let mut oversized_col: Option<String> = None;

                    for b in reader {
                        let batch = b
                            .map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
                        for (c_pos, (_, key)) in still_missing.iter().enumerate() {
                            let arr = Arc::clone(batch.column(c_pos));
                            col_bytes[c_pos] =
                                col_bytes[c_pos].saturating_add(arr.get_array_memory_size());
                            if col_bytes[c_pos] > MAX_CACHED_COLUMN_BYTES {
                                oversized_col = Some(key.clone());
                                break;
                            }
                            col_chunks[c_pos].push(arr);
                        }
                        if oversized_col.is_some() {
                            break;
                        }
                    }

                    if let Some(bad_key) = oversized_col {
                        self.col_cache.rejected.write().insert(bad_key);
                        drop(col_chunks);
                        if let Ok(f) = File::open(&self.path) {
                            return open_parquet_stream_iter(
                                f,
                                file_len,
                                self.meta.row_count,
                                target_user_schema,
                                projection,
                                Arc::clone(&self.deleted),
                                chunk_rows,
                                row_range,
                                page_filters,
                            );
                        }
                    } else {
                        for ((_, key), mut chunks) in
                            still_missing.into_iter().zip(col_chunks)
                        {
                            if chunks.is_empty() {
                                continue;
                            }
                            let want_utf8_view = key != ROWID_COL_NAME
                                && *chunks[0].data_type() == DataType::Utf8
                                && target_user_schema.fields().iter().any(|f| {
                                    f.name().eq_ignore_ascii_case(&key)
                                        && *f.data_type() == DataType::Utf8View
                                });
                            // Direct single-pass Utf8 chunks -> StringViewArray conversion avoids
                            // intermediate StringArray `concat` + second `cast` allocation/copy.
                            let combined: ArrayRef = if want_utf8_view {
                                let total_rows: usize = chunks.iter().map(|c| c.len()).sum();
                                let mut svb = StringViewBuilder::with_capacity(total_rows);
                                for chunk in &chunks {
                                    if let Some(sa) = chunk.as_any().downcast_ref::<StringArray>() {
                                        for opt_s in sa.iter() {
                                            match opt_s {
                                                Some(s) => svb.append_value(s),
                                                None => svb.append_null(),
                                            }
                                        }
                                    }
                                }
                                Arc::new(svb.finish())
                            } else if chunks.len() == 1 {
                                chunks.pop().unwrap()
                            } else {
                                let refs: Vec<&dyn Array> =
                                    chunks.iter().map(|a| a.as_ref()).collect();
                                concat(&refs).map_err(|e| {
                                    RustSqlError::Olap(format!("arrow concat column error: {e}"))
                                })?
                            };
                            let _ = self.col_cache.insert_column(
                                key.clone(),
                                Arc::clone(&combined),
                                &self.budget,
                            );
                            cached_map.insert(key, combined);
                        }
                        return Ok(build_cached_cols_iter(
                            &target_user_schema,
                            &projection,
                            &cached_map,
                            self.meta.row_count as usize,
                            Arc::clone(&self.deleted),
                            chunk_rows,
                            row_range,
                        ));
                    }
                }
            }
        }

        // True streaming column-pruned Parquet read (O(1) RAM fallback for rejected wide columns,
        // cache_memory_mb == 0, or concurrent singleflight followers).
        let stream_file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        open_parquet_stream_iter(
            stream_file,
            file_len,
            self.meta.row_count,
            target_user_schema,
            projection,
            Arc::clone(&self.deleted),
            chunk_rows,
            row_range,
            page_filters,
        )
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

        // Fast path: if all storage columns happen to be cached, stream directly from RAM
        // without touching disk (does not populate cache on misses).
        if let Some(iter_res) =
            self.try_open_cached_iter(target_storage_schema, &all_indices, chunk_rows)
        {
            let mut iter = iter_res?;
            while let Some(batch) = iter.next_batch()? {
                if batch.num_rows() > 0 {
                    on_batch(batch)?;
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

#[allow(clippy::too_many_arguments)]
fn open_parquet_stream_iter(
    file: File,
    file_len: u64,
    row_count: u64,
    target_user_schema: SchemaRef,
    projection: Vec<usize>,
    deleted: Arc<RoaringTreemap>,
    chunk_rows: usize,
    row_range: Option<(usize, usize)>,
    page_filters: &[PageFilterBound],
) -> Result<ProjectedSegmentIter> {
    let use_page_index = !page_filters.is_empty() && row_range.is_none();
    let builder = if use_page_index {
        let opts = ArrowReaderOptions::new().with_page_index_policy(PageIndexPolicy::Optional);
        ParquetRecordBatchReaderBuilder::try_new_with_options(file, opts)
    } else {
        ParquetRecordBatchReaderBuilder::try_new(file)
    }
    .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
    let file_schema = builder.schema().clone();
    let parquet_schema = builder.parquet_schema();
    let has_deletes = !deleted.is_empty();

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

    if needed_file_indices.is_empty() && !has_deletes {
        let total = row_count.saturating_sub(deleted.len()) as usize;
        let (start, end) = match row_range {
            Some((s, e)) => (s.min(total), e.min(total)),
            None => (0, total),
        };
        let remaining = end.saturating_sub(start);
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

    let page_selection = if use_page_index {
        build_page_index_row_selection(builder.metadata(), &file_schema, page_filters)
    } else {
        None
    };
    if let Some(ref sel) = page_selection
        && sel.row_count() == 0
    {
        return Ok(ProjectedSegmentIter::empty());
    }

    let mask =
        datafusion::parquet::arrow::ProjectionMask::roots(parquet_schema, needed_file_indices);
    let read_rows = adaptive_batch_rows(file_len, row_count, chunk_rows);
    let mut b = builder.with_projection(mask).with_batch_size(read_rows);
    if let Some(sel) = page_selection {
        b = b.with_row_selection(sel);
    }
    let reader = b
        .build()
        .map_err(|e| RustSqlError::Olap(format!("parquet projected reader error: {e}")))?;

    Ok(ProjectedSegmentIter {
        inner: ProjectedIterKind::ParquetStream {
            reader,
            target_schema: target_user_schema,
            projection,
            deleted,
            raw_offset: 0,
            row_range,
        },
    })
}

/// Build a conservative `RowSelection` from Parquet `ColumnIndex` + `OffsetIndex` so cold
/// streaming reads skip 8,192-row pages provably disjoint from pushed-down range predicates.
fn build_page_index_row_selection(
    meta: &datafusion::parquet::file::metadata::ParquetMetaData,
    file_schema: &Schema,
    page_filters: &[PageFilterBound],
) -> Option<RowSelection> {
    meta.page_index()?;

    let mut combined: Option<RowSelection> = None;
    let mut any_pruned = false;

    for bound in page_filters {
        let col_name = match bound {
            PageFilterBound::Int64 { col_lower, .. }
            | PageFilterBound::Float64 { col_lower, .. }
            | PageFilterBound::Utf8 { col_lower, .. } => col_lower.as_str(),
        };
        let Some(col_idx) = find_col_index_ci(file_schema, col_name) else {
            continue;
        };

        let mut selectors: Vec<RowSelector> = Vec::new();
        let mut bound_pruned = false;
        let mut valid = true;

        for rg_idx in 0..meta.num_row_groups() {
            let rg_rows = meta.row_group(rg_idx).num_rows() as usize;
            let rg_pi = meta.page_index_for_row_group(rg_idx);
            let Some(c_idx) = rg_pi.column_index(col_idx) else {
                selectors.push(RowSelector::select(rg_rows));
                continue;
            };
            let Some(o_idx) = rg_pi.offset_index(col_idx) else {
                selectors.push(RowSelector::select(rg_rows));
                continue;
            };
            let pages = o_idx.page_locations();
            if pages.is_empty() {
                selectors.push(RowSelector::select(rg_rows));
                continue;
            }
            for p_idx in 0..pages.len() {
                let first_row = pages[p_idx].first_row_index as usize;
                let next_row = if p_idx + 1 < pages.len() {
                    pages[p_idx + 1].first_row_index as usize
                } else {
                    rg_rows
                };
                if next_row < first_row || next_row > rg_rows {
                    valid = false;
                    break;
                }
                let page_rows = next_row - first_row;
                if page_rows == 0 {
                    continue;
                }
                let keep = page_might_match_bound(c_idx, p_idx, bound);
                if keep {
                    selectors.push(RowSelector::select(page_rows));
                } else {
                    selectors.push(RowSelector::skip(page_rows));
                    bound_pruned = true;
                }
            }
            if !valid {
                break;
            }
        }

        if valid && bound_pruned {
            any_pruned = true;
            let sel = RowSelection::from(selectors);
            combined = Some(match combined {
                None => sel,
                Some(prev) => prev.intersection(&sel),
            });
        }
    }

    if any_pruned { combined } else { None }
}

fn page_might_match_bound(
    c_idx: &ColumnIndexMetaData,
    p_idx: usize,
    bound: &PageFilterBound,
) -> bool {
    // Null-only pages cannot satisfy any non-NULL comparison predicate (`>=`, `<=`, `=`).
    if c_idx.is_null_page(p_idx) {
        return false;
    }
    match (c_idx, bound) {
        (
            ColumnIndexMetaData::INT64(idx),
            PageFilterBound::Int64 {
                min_inc, max_inc, ..
            },
        ) => {
            if let (Some(&lo), Some(&mx)) = (min_inc.as_ref(), idx.max_value(p_idx))
                && mx < lo
            {
                return false;
            }
            if let (Some(&hi), Some(&mn)) = (max_inc.as_ref(), idx.min_value(p_idx))
                && mn > hi
            {
                return false;
            }
            true
        }
        (
            ColumnIndexMetaData::DOUBLE(idx),
            PageFilterBound::Float64 {
                min_inc, max_inc, ..
            },
        ) => {
            if let (Some(&lo), Some(&mx)) = (min_inc.as_ref(), idx.max_value(p_idx))
                && mx < lo
            {
                return false;
            }
            if let (Some(&hi), Some(&mn)) = (max_inc.as_ref(), idx.min_value(p_idx))
                && mn > hi
            {
                return false;
            }
            true
        }
        (
            ColumnIndexMetaData::BYTE_ARRAY(idx),
            PageFilterBound::Utf8 {
                min_inc, max_inc, ..
            },
        ) => {
            if let (Some(lo), Some(mx)) = (min_inc.as_deref(), idx.max_value(p_idx))
                && mx < lo.as_bytes()
            {
                return false;
            }
            if let (Some(hi), Some(mn)) = (max_inc.as_deref(), idx.min_value(p_idx))
                && mn > hi.as_bytes()
            {
                return false;
            }
            true
        }
        _ => true,
    }
}

fn build_cached_cols_iter(
    target_user_schema: &SchemaRef,
    projection: &[usize],
    cached_map: &HashMap<String, ArrayRef>,
    fallback_rows: usize,
    deleted: Arc<RoaringTreemap>,
    chunk_rows: usize,
    row_range: Option<(usize, usize)>,
) -> ProjectedSegmentIter {
    let rowid_col = if !deleted.is_empty() {
        cached_map.get(ROWID_COL_NAME).cloned()
    } else {
        None
    };
    let mut sources = Vec::with_capacity(projection.len());
    let mut out_fields = Vec::with_capacity(projection.len());
    for &idx in projection {
        let field = target_user_schema.field(idx);
        let key = field.name().to_ascii_lowercase();
        out_fields.push(Arc::new(field.clone()));
        if let Some(arr) = cached_map.get(&key) {
            sources.push(CachedColSource::Array(Arc::clone(arr)));
        } else {
            sources.push(CachedColSource::MissingNull(field.data_type().clone()));
        }
    }
    let total_rows = rowid_col
        .as_ref()
        .map(|a| a.len())
        .or_else(|| {
            sources.iter().find_map(|s| match s {
                CachedColSource::Array(a) => Some(a.len()),
                CachedColSource::MissingNull(_) => None,
            })
        })
        .unwrap_or(fallback_rows);
    let (start, end) = match row_range {
        Some((s, e)) => (s.min(total_rows), e.min(total_rows)),
        None => (0, total_rows),
    };
    if start >= end {
        return ProjectedSegmentIter::empty();
    }
    ProjectedSegmentIter::cached_cols_range(
        Arc::new(Schema::new(out_fields)),
        sources,
        rowid_col,
        start,
        end,
        deleted,
        chunk_rows,
    )
}

enum CachedColSource {
    Array(ArrayRef),
    MissingNull(DataType),
}

/// Pull-based incremental batch iterator over a single `SegmentEntry`.
pub struct ProjectedSegmentIter {
    inner: ProjectedIterKind,
}

enum ProjectedIterKind {
    Empty,
    CachedCols {
        projected_schema: SchemaRef,
        sources: Vec<CachedColSource>,
        rowid_col: Option<ArrayRef>,
        total_rows: usize,
        offset: usize,
        chunk_rows: usize,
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
        raw_offset: usize,
        row_range: Option<(usize, usize)>,
    },
}

impl ProjectedSegmentIter {
    fn empty() -> Self {
        Self {
            inner: ProjectedIterKind::Empty,
        }
    }

    fn cached_cols_range(
        projected_schema: SchemaRef,
        sources: Vec<CachedColSource>,
        rowid_col: Option<ArrayRef>,
        start_row: usize,
        end_row: usize,
        deleted: Arc<RoaringTreemap>,
        chunk_rows: usize,
    ) -> Self {
        Self {
            inner: ProjectedIterKind::CachedCols {
                projected_schema,
                sources,
                rowid_col,
                total_rows: end_row,
                offset: start_row,
                chunk_rows,
                deleted,
            },
        }
    }

    /// Returns `true` when `next_batch()` is pure in-memory work that performs no disk I/O
    /// and can be executed inline without `spawn_blocking`.
    #[inline]
    pub fn is_in_memory(&self) -> bool {
        !matches!(self.inner, ProjectedIterKind::ParquetStream { .. })
    }

    /// Decode and return the next non-empty projected batch, or `Ok(None)` when exhausted.
    pub fn next_batch(&mut self) -> Result<Option<RecordBatch>> {
        match &mut self.inner {
            ProjectedIterKind::Empty => Ok(None),
            ProjectedIterKind::CachedCols {
                projected_schema,
                sources,
                rowid_col,
                total_rows,
                offset,
                chunk_rows,
                deleted,
            } => {
                while *offset < *total_rows {
                    let len = (*chunk_rows).min(*total_rows - *offset);
                    let slice_start = *offset;
                    *offset += len;

                    // Optional Roaring delete mask on just this slice.
                    let delete_mask = if !deleted.is_empty()
                        && let Some(rid_arr_ref) = rowid_col.as_ref()
                    {
                        let rid_arr = rid_arr_ref
                            .as_any()
                            .downcast_ref::<Int64Array>()
                            .ok_or_else(|| {
                                RustSqlError::Olap("corrupt __rustsql_rowid__ column".to_string())
                            })?;
                        let mut keep_any = false;
                        let mut drop_any = false;
                        let mut mask_builder =
                            datafusion::arrow::array::BooleanBuilder::with_capacity(len);
                        for i in slice_start..slice_start + len {
                            let keep = !deleted.contains(encode_rowid(rid_arr.value(i)));
                            keep_any |= keep;
                            drop_any |= !keep;
                            mask_builder.append_value(keep);
                        }
                        if !keep_any {
                            continue;
                        }
                        if drop_any {
                            Some(mask_builder.finish())
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if sources.is_empty() {
                        let live_rows = match &delete_mask {
                            Some(m) => m.true_count(),
                            None => len,
                        };
                        if live_rows == 0 {
                            continue;
                        }
                        let options = datafusion::arrow::array::RecordBatchOptions::new()
                            .with_row_count(Some(live_rows));
                        let batch = RecordBatch::try_new_with_options(
                            Arc::clone(projected_schema),
                            vec![],
                            &options,
                        )
                        .map_err(|e| {
                            RustSqlError::Olap(format!("empty-projection RecordBatch error: {e}"))
                        })?;
                        return Ok(Some(batch));
                    }

                    let mut out_cols: Vec<ArrayRef> = Vec::with_capacity(sources.len());
                    for (col_idx, src) in sources.iter().enumerate() {
                        let target_dt = projected_schema.field(col_idx).data_type();
                        let col = match src {
                            CachedColSource::Array(arr) => {
                                let sliced = arr.slice(slice_start, len);
                                if sliced.data_type() == target_dt {
                                    sliced
                                } else {
                                    datafusion::arrow::compute::cast(&sliced, target_dt).map_err(
                                        |e| RustSqlError::Olap(format!("column cast error: {e}")),
                                    )?
                                }
                            }
                            CachedColSource::MissingNull(dt) => new_null_array(dt, len),
                        };
                        out_cols.push(col);
                    }

                    let batch = RecordBatch::try_new(Arc::clone(projected_schema), out_cols)
                        .map_err(|e| {
                            RustSqlError::Olap(format!("RecordBatch construction error: {e}"))
                        })?;
                    let final_batch = if let Some(mask) = delete_mask {
                        filter_record_batch(&batch, &mask).map_err(|e| {
                            RustSqlError::Olap(format!("filter_record_batch error: {e}"))
                        })?
                    } else {
                        batch
                    };
                    if final_batch.num_rows() > 0 {
                        return Ok(Some(final_batch));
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
                raw_offset,
                row_range,
            } => {
                for batch_res in reader.by_ref() {
                    let batch = batch_res
                        .map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
                    let b_start = *raw_offset;
                    let b_len = batch.num_rows();
                    *raw_offset = b_start.saturating_add(b_len);
                    let window_batch = if let Some((rs, re)) = *row_range {
                        if b_start + b_len <= rs {
                            continue;
                        }
                        if b_start >= re {
                            return Ok(None);
                        }
                        let lo = rs.saturating_sub(b_start);
                        let hi = re.min(b_start + b_len) - b_start;
                        if lo == 0 && hi == b_len {
                            batch
                        } else {
                            batch.slice(lo, hi - lo)
                        }
                    } else {
                        batch
                    };
                    let out =
                        align_and_filter_batch(&window_batch, target_schema, projection, deleted)?;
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
    tainted_f64_sum_cols: std::collections::HashSet<String>,
    rowids: RoaringTreemap,
    sorted_by_key: Vec<String>,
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
            "zstd3" => Compression::ZSTD(ZstdLevel::try_new(3).unwrap()),
            _ => Compression::ZSTD(ZstdLevel::try_new(1).unwrap()),
        };

        let props = WriterProperties::builder()
            .set_compression(compression)
            .set_max_row_group_row_count(Some(32_768))
            .set_data_page_row_count_limit(8_192)
            .set_statistics_enabled(EnabledStatistics::Page)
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
            tainted_f64_sum_cols: std::collections::HashSet::new(),
            rowids: RoaringTreemap::new(),
            sorted_by_key: Vec::new(),
            finished: false,
        })
    }

    pub fn set_sorted_by_key(&mut self, key: Vec<String>) {
        self.sorted_by_key = key;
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
        update_col_stats(
            batch,
            &mut self.col_stats,
            &mut self.skipped_str_cols,
            &mut self.tainted_f64_sum_cols,
        );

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
            .saturating_add(record_batch_logical_bytes(batch));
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
            sorted_by_key: std::mem::take(&mut self.sorted_by_key),
            uncompressed_bytes: self.approx_bytes as u64,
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
    tainted_f64_sum_cols: &mut std::collections::HashSet<String>,
) {
    let schema = batch.schema();
    for (i, field) in schema.fields().iter().enumerate() {
        if field.name() == ROWID_COL_NAME {
            continue;
        }
        let col = batch.column(i);
        let batch_nulls = col.null_count() as u64;
        match field.data_type() {
            DataType::Int64 => {
                if let Some(arr) = col.as_any().downcast_ref::<Int64Array>() {
                    let mut mn = None;
                    let mut mx = None;
                    let mut sum: Option<i128> = None;
                    let mut sum_overflow = false;
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            mn = Some(mn.map_or(v, |c: i64| c.min(v)));
                            mx = Some(mx.map_or(v, |c: i64| c.max(v)));
                            if !sum_overflow {
                                match sum.unwrap_or(0).checked_add(v as i128) {
                                    Some(next) => sum = Some(next),
                                    None => {
                                        sum = None;
                                        sum_overflow = true;
                                    }
                                }
                            }
                        }
                    }
                    map.entry(field.name().clone())
                        .and_modify(|e| {
                            e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                            if let (Some(bmin), Some(bmax)) = (mn, mx) {
                                e.min_i64 = Some(e.min_i64.map_or(bmin, |c| c.min(bmin)));
                                e.max_i64 = Some(e.max_i64.map_or(bmax, |c| c.max(bmax)));
                            }
                            if sum_overflow {
                                e.sum_i64 = None;
                            } else if let Some(bsum) = sum {
                                e.sum_i64 = match e.sum_i64 {
                                    Some(prev) => prev.checked_add(bsum),
                                    None => Some(bsum),
                                };
                            }
                        })
                        .or_insert(ColumnMinMax {
                            min_i64: mn,
                            max_i64: mx,
                            min_f64: None,
                            max_f64: None,
                            min_str: None,
                            max_str: None,
                            null_count: Some(batch_nulls),
                            sum_i64: if sum_overflow { None } else { sum },
                            sum_f64: None,
                        });
                }
            }
            DataType::Float64 => {
                if let Some(arr) = col.as_any().downcast_ref::<Float64Array>() {
                    let mut mn = None;
                    let mut mx = None;
                    let mut sum: Option<f64> = None;
                    let mut sum_bad = false;
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            if !v.is_nan() {
                                mn = Some(mn.map_or(v, |c: f64| c.min(v)));
                                mx = Some(mx.map_or(v, |c: f64| c.max(v)));
                            }
                            if v.is_finite() && !sum_bad {
                                let next = sum.unwrap_or(0.0) + v;
                                if next.is_finite() {
                                    sum = Some(next);
                                } else {
                                    sum = None;
                                    sum_bad = true;
                                }
                            } else {
                                sum = None;
                                sum_bad = true;
                            }
                        }
                    }
                    map.entry(field.name().clone())
                        .and_modify(|e| {
                            e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                            if let (Some(bmin), Some(bmax)) = (mn, mx) {
                                e.min_f64 = Some(e.min_f64.map_or(bmin, |c| c.min(bmin)));
                                e.max_f64 = Some(e.max_f64.map_or(bmax, |c| c.max(bmax)));
                            }
                            if sum_bad || tainted_f64_sum_cols.contains(field.name()) {
                                tainted_f64_sum_cols.insert(field.name().clone());
                                e.sum_f64 = None;
                            } else if let Some(bsum) = sum {
                                let next = e.sum_f64.unwrap_or(0.0) + bsum;
                                if next.is_finite() {
                                    e.sum_f64 = Some(next);
                                } else {
                                    tainted_f64_sum_cols.insert(field.name().clone());
                                    e.sum_f64 = None;
                                }
                            }
                        })
                        .or_insert_with(|| {
                            if sum_bad {
                                tainted_f64_sum_cols.insert(field.name().clone());
                            }
                            ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: mn,
                                max_f64: mx,
                                min_str: None,
                                max_str: None,
                                null_count: Some(batch_nulls),
                                sum_i64: None,
                                sum_f64: if sum_bad { None } else { sum },
                            }
                        });
                }
            }
            DataType::Utf8 => {
                if skipped_str_cols.contains(field.name()) {
                    map.entry(field.name().clone())
                        .and_modify(|e| {
                            e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                        })
                        .or_insert(ColumnMinMax {
                            min_i64: None,
                            max_i64: None,
                            min_f64: None,
                            max_f64: None,
                            min_str: None,
                            max_str: None,
                            null_count: Some(batch_nulls),
                            sum_i64: None,
                            sum_f64: None,
                        });
                    continue;
                }
                if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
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
                        map.entry(field.name().clone())
                            .and_modify(|e| {
                                e.min_str = None;
                                e.max_str = None;
                                e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                            })
                            .or_insert(ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: None,
                                max_f64: None,
                                min_str: None,
                                max_str: None,
                                null_count: Some(batch_nulls),
                                sum_i64: None,
                                sum_f64: None,
                            });
                    } else {
                        map.entry(field.name().clone())
                            .and_modify(|e| {
                                e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                                if let (Some(bmin), Some(bmax)) = (mn, mx) {
                                    if e.min_str.as_deref().is_none_or(|c| bmin < c) {
                                        e.min_str = Some(bmin.to_string());
                                    }
                                    if e.max_str.as_deref().is_none_or(|c| bmax > c) {
                                        e.max_str = Some(bmax.to_string());
                                    }
                                }
                            })
                            .or_insert(ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: None,
                                max_f64: None,
                                min_str: mn.map(str::to_string),
                                max_str: mx.map(str::to_string),
                                null_count: Some(batch_nulls),
                                sum_i64: None,
                                sum_f64: None,
                            });
                    }
                }
            }
            DataType::Binary => {
                let _ = col.as_any().downcast_ref::<BinaryArray>();
                map.entry(field.name().clone())
                    .and_modify(|e| {
                        e.null_count = Some(e.null_count.unwrap_or(0).saturating_add(batch_nulls));
                    })
                    .or_insert(ColumnMinMax {
                        min_i64: None,
                        max_i64: None,
                        min_f64: None,
                        max_f64: None,
                        min_str: None,
                        max_str: None,
                        null_count: Some(batch_nulls),
                        sum_i64: None,
                        sum_f64: None,
                    });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_eviction_enforces_budget_and_keeps_hot_columns() {
        // 1 MiB budget; each Int64Array of 60_000 elements is ~480 KiB -> fits 2 columns,
        // so inserting a 3rd column must evict a cold column while keeping budget bounded.
        let budget = SegmentCacheBudget::new(1);
        let cache = SegmentColumnCache::new();
        let make_arr = |v: i64| -> ArrayRef { Arc::new(Int64Array::from(vec![v; 60_000])) };

        assert!(cache.insert_column("cold_col".to_string(), make_arr(1), &budget));
        assert!(cache.insert_column("hot_col".to_string(), make_arr(2), &budget));
        assert!(budget.used_bytes() <= budget.max_bytes());

        // Clear accessed bit on cold_col only, touch hot_col so Clock prefers evicting cold_col.
        {
            let cols = cache.cols.read();
            cols.get("cold_col").unwrap().accessed.store(false, Ordering::Relaxed);
            cols.get("hot_col").unwrap().touch();
        }

        assert!(cache.insert_column("new_col".to_string(), make_arr(3), &budget));
        assert!(budget.used_bytes() <= budget.max_bytes());
        let cols = cache.cols.read();
        assert!(cols.get("cold_col").is_none(), "cold column should be evicted first");
        assert!(cols.get("hot_col").is_some(), "hot column should survive second-chance");
        assert!(cols.get("new_col").is_some(), "newly inserted column must be cached");
    }

    #[test]
    fn clock_eviction_purges_dead_weak_entries_without_starving_live_eviction() {
        let budget = SegmentCacheBudget::new(1);

        // Accumulate > 200 dead Weak entries (exceeding MAX_LIVE_EVICTION_STEPS = 128)
        // simulating repeated segment compactions across many databases.
        for i in 0..220 {
            let transient = SegmentColumnCache::new();
            let tiny: ArrayRef = Arc::new(Int64Array::from(vec![i as i64; 16]));
            assert!(transient.insert_column(format!("dead_{i}"), tiny, &budget));
        }
        assert_eq!(budget.used_bytes(), 0, "dropped transient caches release all bytes");

        // Now fill the 1 MiB budget with 2 live ~480 KiB columns.
        let live_cache = SegmentColumnCache::new();
        let make_arr = |v: i64| -> ArrayRef { Arc::new(Int64Array::from(vec![v; 60_000])) };
        assert!(live_cache.insert_column("cold_live".to_string(), make_arr(1), &budget));
        assert!(live_cache.insert_column("hot_live".to_string(), make_arr(2), &budget));
        // Opportunistic front trim in `record_cached_column` should have pruned the 220 dead fronts.
        assert!(
            budget.eviction_queue.lock().len() <= 4,
            "record_cached_column must prune dead Weak entries at queue front"
        );

        // Push 200 more dead Weak entries directly to the front to specifically stress
        // `reserve_with_eviction`'s dead-entry skip loop under full budget.
        {
            let mut q = budget.eviction_queue.lock();
            for i in 0..200 {
                let dead_slot = SegmentColumnCache::new();
                q.push_front(EvictionEntry {
                    slot: Arc::downgrade(&dead_slot),
                    col_key: format!("stale_front_{i}"),
                });
            }
        }
        {
            let cols = live_cache.cols.read();
            cols.get("cold_live")
                .unwrap()
                .accessed
                .store(false, Ordering::Relaxed);
            cols.get("hot_live").unwrap().touch();
        }

        assert!(
            live_cache.insert_column("new_live".to_string(), make_arr(3), &budget),
            "dead Weak entries must not exhaust the live eviction step budget"
        );
        assert!(budget.used_bytes() <= budget.max_bytes());
        let cols = live_cache.cols.read();
        assert!(cols.get("cold_live").is_none());
        assert!(cols.get("hot_live").is_some());
        assert!(cols.get("new_live").is_some());
    }

    #[test]
    fn record_batch_logical_bytes_respects_zero_copy_slices() {
        use datafusion::arrow::array::{
            BooleanArray, Decimal128Array, FixedSizeBinaryArray, Int8Array, Int16Array, Int32Array,
            NullArray,
        };

        let n = 1_000usize;
        let long_str = "x".repeat(200);
        let short_str = "short";
        let schema = Arc::new(Schema::new(vec![
            Field::new(ROWID_COL_NAME, DataType::Int64, false),
            Field::new("b", DataType::Boolean, true),
            Field::new("i8", DataType::Int8, false),
            Field::new("i16", DataType::Int16, false),
            Field::new("i32", DataType::Int32, false),
            Field::new("f64", DataType::Float64, false),
            Field::new("dec", DataType::Decimal128(18, 2), false),
            Field::new("fsb", DataType::FixedSizeBinary(4), false),
            Field::new("s", DataType::Utf8, true),
            Field::new("bin", DataType::Binary, false),
            Field::new("ls", DataType::LargeUtf8, false),
            Field::new("lb", DataType::LargeBinary, false),
            Field::new("sv", DataType::Utf8View, false),
            Field::new("bv", DataType::BinaryView, false),
            Field::new("nul", DataType::Null, true),
        ]));

        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from_iter_values(0..n as i64)),
                Arc::new(BooleanArray::from(
                    (0..n).map(|i| if i % 2 == 0 { Some(true) } else { None }).collect::<Vec<_>>(),
                )),
                Arc::new(Int8Array::from(vec![1i8; n])),
                Arc::new(Int16Array::from(vec![2i16; n])),
                Arc::new(Int32Array::from(vec![3i32; n])),
                Arc::new(Float64Array::from(vec![1.5f64; n])),
                Arc::new(
                    Decimal128Array::from(vec![12345i128; n])
                        .with_precision_and_scale(18, 2)
                        .unwrap(),
                ),
                Arc::new(
                    FixedSizeBinaryArray::try_from_iter((0..n).map(|_| [1u8, 2, 3, 4])).unwrap(),
                ),
                Arc::new(StringArray::from(
                    (0..n)
                        .map(|i| if i % 10 == 0 { None } else { Some(long_str.as_str()) })
                        .collect::<Vec<_>>(),
                )),
                Arc::new(BinaryArray::from_iter_values((0..n).map(|_| long_str.as_bytes()))),
                Arc::new(LargeStringArray::from_iter_values((0..n).map(|_| long_str.as_str()))),
                Arc::new(LargeBinaryArray::from_iter_values(
                    (0..n).map(|_| long_str.as_bytes()),
                )),
                Arc::new(StringViewArray::from(
                    (0..n)
                        .map(|i| if i % 2 == 0 { long_str.as_str() } else { short_str })
                        .collect::<Vec<_>>(),
                )),
                Arc::new(BinaryViewArray::from(
                    (0..n)
                        .map(|i| {
                            if i % 2 == 0 {
                                long_str.as_bytes()
                            } else {
                                short_str.as_bytes()
                            }
                        })
                        .collect::<Vec<_>>(),
                )),
                Arc::new(NullArray::new(n)),
            ],
        )
        .unwrap();

        let full_logical = record_batch_logical_bytes(&batch);
        let slice_100 = batch.slice(500, 100);
        let slice_logical = record_batch_logical_bytes(&slice_100);
        let slice_mem_overcount = slice_100.get_array_memory_size();

        assert_eq!(record_batch_logical_bytes(&batch.slice(0, 0)), 0);
        assert!(
            slice_mem_overcount > full_logical / 2,
            "Arrow get_array_memory_size overcounts shared parent buffers ({slice_mem_overcount})"
        );
        // 100 rows out of 1000 must report ~10% of the logical bytes, NOT the whole parent buffer.
        assert!(
            slice_logical * 8 < full_logical && slice_logical * 12 > full_logical,
            "expected ~1/10th of full_logical ({full_logical}), got slice_logical={slice_logical}"
        );

        // StreamingSegmentWriter must accumulate slice logical bytes (not 10x parent buffer)
        // and persist `uncompressed_bytes` into SegmentManifestEntry.
        let dir = tempfile::tempdir().unwrap();
        let simple_schema = Arc::new(Schema::new(vec![
            Field::new(ROWID_COL_NAME, DataType::Int64, false),
            Field::new("s", DataType::Utf8, false),
        ]));
        let simple_batch = RecordBatch::try_new(
            Arc::clone(&simple_schema),
            vec![
                Arc::new(Int64Array::from_iter_values(0..n as i64)),
                Arc::new(StringArray::from_iter_values((0..n).map(|_| long_str.as_str()))),
            ],
        )
        .unwrap();
        let expected_full = record_batch_logical_bytes(&simple_batch);
        let mut writer =
            StreamingSegmentWriter::try_new(dir.path(), 1, simple_schema, "zstd").unwrap();
        for off in (0..n).step_by(100) {
            writer.write_batch(&simple_batch.slice(off, 100)).unwrap();
        }
        let writer_bytes = writer.approx_bytes();
        let (meta, _, _) = writer.finish().unwrap();
        assert_eq!(meta.uncompressed_bytes, writer_bytes as u64);
        assert!(
            writer_bytes <= expected_full + 400,
            "sliced streaming write must not multiply buffer bytes: writer_bytes={writer_bytes}, expected_full={expected_full}"
        );

        // Exercise fallback arm for non-primitive/nested Arrow types and skip_serializing_if on zero.
        let mut list_builder = datafusion::arrow::array::ListBuilder::new(
            datafusion::arrow::array::Int32Builder::new(),
        );
        list_builder.values().append_value(1);
        list_builder.append(true);
        let list_arr = list_builder.finish();
        assert!(array_logical_bytes(&list_arr) > 0);
        assert!(is_zero_u64(&0));
        let mut zero_meta = meta;
        zero_meta.uncompressed_bytes = 0;
        let json_str = serde_json::to_string(&zero_meta).unwrap();
        assert!(!json_str.contains("uncompressed_bytes"));
    }
}
