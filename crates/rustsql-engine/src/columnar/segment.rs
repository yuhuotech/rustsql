use datafusion::arrow::array::{
    Array, ArrayRef, BinaryArray, Float64Array, Int64Array, RecordBatch, StringArray,
    new_null_array,
};
use datafusion::arrow::compute::filter_record_batch;
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::properties::WriterProperties;
use parking_lot::RwLock;
use roaring::RoaringTreemap;
use rustsql_common::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const ROWID_COL_NAME: &str = "__rustsql_rowid__";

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
        self.max_bytes.saturating_sub(self.used_bytes.load(Ordering::Acquire))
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

#[derive(Debug)]
pub struct SegmentEntry {
    pub meta: SegmentManifestEntry,
    pub path: PathBuf,
    file_guard: Arc<SegmentFileGuard>,
    /// Deleted/overwritten encoded rowids inside this immutable Parquet segment.
    pub deleted: Arc<RoaringTreemap>,
    /// Exact set of encoded rowids contained in this segment (populated eagerly on write/compact,
    /// or lazily loaded from only `__rustsql_rowid__` after cold restart when a delete hits [min, max]).
    rowids: OnceLock<Arc<RoaringTreemap>>,
    /// Optional hot in-memory decoded RecordBatch (full storage_schema).
    cached_batch: RwLock<Option<Arc<CachedBatch>>>,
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
        let cached = initial_cache.and_then(|batch| {
            let sz = batch.get_array_memory_size();
            if budget.try_reserve(sz) {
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
            file_guard,
            deleted,
            rowids,
            cached_batch: RwLock::new(cached),
            budget,
        }
    }

    /// Schedule the backing Parquet file to be unlinked once all in-flight readers drop this segment.
    pub fn mark_for_deletion(&self) {
        self.file_guard.mark_for_deletion();
    }

    pub fn with_deleted(&self, new_deleted: Arc<RoaringTreemap>) -> Self {
        let cached = self.cached_batch.read().as_ref().map(Arc::clone);
        let rowids = OnceLock::new();
        if let Some(r) = self.rowids.get() {
            let _ = rowids.set(Arc::clone(r));
        }
        Self {
            meta: self.meta.clone(),
            path: self.path.clone(),
            file_guard: Arc::clone(&self.file_guard),
            deleted: new_deleted,
            rowids,
            cached_batch: RwLock::new(cached),
            budget: Arc::clone(&self.budget),
        }
    }

    /// Return the exact set of encoded rowids stored in this immutable Parquet segment.
    pub fn rowids(&self) -> Result<Arc<RoaringTreemap>> {
        if let Some(r) = self.rowids.get() {
            return Ok(Arc::clone(r));
        }
        if let Some(cached) = self.cached_batch.read().as_ref() {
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

    /// Read this segment aligned to `target_user_schema`, applying `projection` (indices into
    /// `target_user_schema`) and filtering out deleted `_rowid` entries.
    pub fn read_projected(
        &self,
        target_user_schema: &SchemaRef,
        projection: &[usize],
    ) -> Result<Vec<RecordBatch>> {
        if self.live_rows() == 0 {
            return Ok(Vec::new());
        }

        // Fast path: hot RAM cache hit -> pure zero-copy projection + optional Roaring filter
        if let Some(cached) = self.cached_batch.read().as_ref() {
            let aligned = align_and_filter_batch(
                &cached.batch,
                target_user_schema,
                projection,
                &self.deleted,
            )?;
            return Ok(if aligned.num_rows() > 0 {
                vec![aligned]
            } else {
                Vec::new()
            });
        }

        // Cold path: read Parquet from NVMe SSD
        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let file_len = file.metadata().map(|m| m.len() as usize).unwrap_or(usize::MAX);
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;

        let file_schema = builder.schema().clone();
        let has_deletes = !self.deleted.is_empty();

        // Only decode the full segment into RAM cache when remaining cache budget can plausibly
        // hold the uncompressed batch; otherwise fall through to column-pruned streaming reads
        // so wide tables don't blow RAM or waste disk I/O once the cache is full.
        let remaining_budget = self.budget.remaining_bytes();
        let estimated_uncompressed = file_len.saturating_mul(4);
        let try_cache = self.meta.row_count <= 1_048_576
            && remaining_budget > 0
            && estimated_uncompressed <= remaining_budget;
        if try_cache {
            let reader = builder
                .with_batch_size(65536)
                .build()
                .map_err(|e| RustSqlError::Olap(format!("parquet reader build error: {e}")))?;
            let mut raw_batches = Vec::new();
            for b in reader {
                raw_batches
                    .push(b.map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?);
            }
            if !raw_batches.is_empty() {
                let combined = if raw_batches.len() == 1 {
                    raw_batches.pop().unwrap()
                } else {
                    datafusion::arrow::compute::concat_batches(&file_schema, &raw_batches)
                        .map_err(|e| RustSqlError::Olap(format!("concat_batches error: {e}")))?
                };
                let sz = combined.get_array_memory_size();
                if self.budget.try_reserve(sz) {
                    let mut guard = self.cached_batch.write();
                    if guard.is_none() {
                        *guard = Some(Arc::new(CachedBatch {
                            batch: Arc::new(combined.clone()),
                            bytes: sz,
                            budget: Arc::clone(&self.budget),
                        }));
                    } else {
                        self.budget.release(sz);
                    }
                }
                let out = align_and_filter_batch(
                    &combined,
                    target_user_schema,
                    projection,
                    &self.deleted,
                )?;
                return Ok(if out.num_rows() > 0 { vec![out] } else { Vec::new() });
            }
            return Ok(Vec::new());
        }

        // Streaming projected Parquet read (only decode needed columns from disk!)
        let parquet_schema = builder.parquet_schema();
        let mut needed_file_indices = Vec::new();
        if has_deletes
            && let Ok(idx) = file_schema.index_of(ROWID_COL_NAME)
        {
            needed_file_indices.push(idx);
        }
        for &target_col_idx in projection {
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
            let live = self.live_rows() as usize;
            if live == 0 {
                return Ok(Vec::new());
            }
            if projection.is_empty() {
                let options = datafusion::arrow::array::RecordBatchOptions::new()
                    .with_row_count(Some(live));
                let batch = RecordBatch::try_new_with_options(
                    Arc::new(Schema::empty()),
                    vec![],
                    &options,
                )
                .map_err(|e| {
                    RustSqlError::Olap(format!("empty-projection RecordBatch error: {e}"))
                })?;
                return Ok(vec![batch]);
            }
            let out_fields: Vec<_> = projection
                .iter()
                .map(|&idx| target_user_schema.field(idx).clone())
                .collect();
            let out_cols: Vec<ArrayRef> = out_fields
                .iter()
                .map(|f| new_null_array(f.data_type(), live))
                .collect();
            let batch = RecordBatch::try_new(Arc::new(Schema::new(out_fields)), out_cols)
                .map_err(|e| RustSqlError::Olap(format!("null-projection RecordBatch error: {e}")))?;
            return Ok(vec![batch]);
        }

        let mask = datafusion::parquet::arrow::ProjectionMask::roots(
            parquet_schema,
            needed_file_indices,
        );
        let reader = builder
            .with_projection(mask)
            .with_batch_size(65536)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("parquet projected reader error: {e}")))?;

        let mut results = Vec::new();
        for batch_res in reader {
            let batch =
                batch_res.map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
            let out =
                align_and_filter_batch(&batch, target_user_schema, projection, &self.deleted)?;
            if out.num_rows() > 0 {
                results.push(out);
            }
        }
        Ok(results)
    }

    /// Read full raw live batch (including `__rustsql_rowid__`) for Compaction.
    pub fn read_all_live(&self, target_storage_schema: &SchemaRef) -> Result<Vec<RecordBatch>> {
        if self.live_rows() == 0 {
            return Ok(Vec::new());
        }
        let all_indices: Vec<usize> = (0..target_storage_schema.fields().len()).collect();
        if let Some(cached) = self.cached_batch.read().as_ref() {
            let out = align_and_filter_batch(
                &cached.batch,
                target_storage_schema,
                &all_indices,
                &self.deleted,
            )?;
            return Ok(if out.num_rows() > 0 { vec![out] } else { Vec::new() });
        }

        let file = File::open(&self.path).map_err(|e| {
            RustSqlError::Io(format!("failed to open segment {}: {e}", self.path.display()))
        })?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("parquet open error: {e}")))?;
        let reader = builder
            .with_batch_size(65536)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("parquet reader build error: {e}")))?;

        let mut out = Vec::new();
        for b in reader {
            let batch = b.map_err(|e| RustSqlError::Olap(format!("parquet read error: {e}")))?;
            let aligned = align_and_filter_batch(
                &batch,
                target_storage_schema,
                &all_indices,
                &self.deleted,
            )?;
            if aligned.num_rows() > 0 {
                out.push(aligned);
            }
        }
        Ok(out)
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

/// Write a storage-schema RecordBatch (with `__rustsql_rowid__`) atomically to a Parquet segment.
pub fn write_parquet_segment(
    dir: &Path,
    seg_id: u64,
    batch: &RecordBatch,
    compression_name: &str,
) -> Result<SegmentManifestEntry> {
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
        .set_max_row_group_row_count(Some(65536))
        .build();

    {
        let file = File::create(&tmp_path)?;
        let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))
            .map_err(|e| RustSqlError::Olap(format!("parquet writer init error: {e}")))?;
        writer
            .write(batch)
            .map_err(|e| RustSqlError::Olap(format!("parquet write error: {e}")))?;
        let file = writer
            .into_inner()
            .map_err(|e| RustSqlError::Olap(format!("parquet close error: {e}")))?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp_path, &final_path)?;
    sync_dir_best_effort(dir);

    // Compute min/max rowid and numeric column stats
    let (min_rowid, max_rowid) = compute_rowid_bounds(batch)?;
    let col_stats = compute_col_stats(batch);

    Ok(SegmentManifestEntry {
        seg_id,
        file_name,
        row_count: batch.num_rows() as u64,
        min_rowid,
        max_rowid,
        col_stats,
    })
}

pub(crate) fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn compute_rowid_bounds(batch: &RecordBatch) -> Result<(i64, i64)> {
    let idx = batch
        .schema()
        .index_of(ROWID_COL_NAME)
        .map_err(|_| RustSqlError::Olap("missing __rustsql_rowid__ column".to_string()))?;
    let arr = batch
        .column(idx)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or_else(|| RustSqlError::Olap("invalid __rustsql_rowid__ array".to_string()))?;
    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;
    for i in 0..arr.len() {
        let v = arr.value(i);
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    if arr.is_empty() {
        Ok((0, 0))
    } else {
        Ok((min_v, max_v))
    }
}

fn compute_col_stats(batch: &RecordBatch) -> HashMap<String, ColumnMinMax> {
    let mut map = HashMap::new();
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
                    if mn.is_some() {
                        map.insert(
                            field.name().clone(),
                            ColumnMinMax {
                                min_i64: mn,
                                max_i64: mx,
                                min_f64: None,
                                max_f64: None,
                            },
                        );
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
                    if mn.is_some() {
                        map.insert(
                            field.name().clone(),
                            ColumnMinMax {
                                min_i64: None,
                                max_i64: None,
                                min_f64: mn,
                                max_f64: mx,
                            },
                        );
                    }
                }
            }
            DataType::Utf8 | DataType::Binary => {
                // Skip string/binary min-max in manifest for compactness; Parquet file itself has RowGroup stats.
                let _ = (
                    batch.column(i).as_any().downcast_ref::<StringArray>(),
                    batch.column(i).as_any().downcast_ref::<BinaryArray>(),
                );
            }
            _ => {}
        }
    }
    map
}
