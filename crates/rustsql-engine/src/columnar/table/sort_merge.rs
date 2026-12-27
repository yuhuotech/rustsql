use crate::columnar::segment::{DEFAULT_STREAM_BATCH_ROWS, record_batch_logical_bytes};
use datafusion::arrow::array::{ArrayRef, RecordBatch};
use datafusion::arrow::compute::{SortColumn, SortOptions, concat_batches, lexsort_to_indices, take};
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::arrow::row::{OwnedRow, RowConverter, Rows, SortField};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::arrow::arrow_reader::{
    ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder,
};
use datafusion::parquet::basic::Compression;
use datafusion::parquet::file::properties::WriterProperties;
use rustsql_common::{Result, RustSqlError};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

/// Hard memory cap for each in-memory sorted run before spilling to a temporary LZ4 Parquet run.
/// Keeps peak compaction RAM strictly bounded even on 10M–100M+ row tables.
const SORT_RUN_MAX_ROWS: usize = 262_144;
const SORT_RUN_MAX_BYTES: usize = 96 * 1024 * 1024;
/// Maximum number of sorted run files merged simultaneously in one K-way pass (bounds FDs & RAM).
const MAX_MERGE_FAN_IN: usize = 48;
const MERGE_INTERMEDIATE_FAN_IN: usize = 32;
const MERGE_RUN_READ_BATCH_ROWS: usize = 8_192;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

const ASC_NULLS_FIRST: SortOptions = SortOptions {
    descending: false,
    nulls_first: true,
};

/// RAII cleanup guard for temporary external-sort Parquet spill files.
struct TempRunFiles {
    paths: Vec<PathBuf>,
}

impl TempRunFiles {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn push(&mut self, p: PathBuf) {
        self.paths.push(p);
    }

    fn cleanup_now(&mut self) {
        for p in self.paths.drain(..) {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for TempRunFiles {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

/// Resolve lowercase sort key column names into column indices in `storage_schema`.
/// Returns an empty Vec if no valid sort key columns exist (or if any column is Binary/missing).
pub fn resolve_sort_key_indices(
    storage_schema: &SchemaRef,
    sort_key: &[String],
    dirty_columns: &std::collections::HashSet<String>,
) -> Vec<usize> {
    if sort_key.is_empty() {
        return Vec::new();
    }
    let mut indices = Vec::with_capacity(sort_key.len());
    for key_col in sort_key {
        let lower = key_col.to_ascii_lowercase();
        if dirty_columns.contains(&lower) {
            return Vec::new();
        }
        let Some(idx) = storage_schema
            .fields()
            .iter()
            .position(|f| f.name().eq_ignore_ascii_case(&lower))
        else {
            return Vec::new();
        };
        if matches!(
            storage_schema.field(idx).data_type(),
            datafusion::arrow::datatypes::DataType::Binary
                | datafusion::arrow::datatypes::DataType::LargeBinary
                | datafusion::arrow::datatypes::DataType::BinaryView
        ) {
            return Vec::new();
        }
        if !indices.contains(&idx) {
            indices.push(idx);
        }
    }
    indices
}

/// Bounded-memory streaming external merge sorter over `storage_schema` Arrow RecordBatches.
///
/// - Small inputs (<= 262,144 rows & <= 96 MiB) are sorted purely in memory with zero temp I/O.
/// - Larger inputs spill sorted runs as fast LZ4 Parquet temp files under `work_dir`, then
///   K-way merge them in strictly bounded RAM (`<= ~64 MiB`) and bounded open FDs (`<= 48`).
pub struct ExternalBatchSorter {
    work_dir: PathBuf,
    schema: SchemaRef,
    key_indices: Vec<usize>,
    run_max_rows: usize,
    run_max_bytes: usize,
    max_merge_fan_in: usize,
    intermediate_fan_in: usize,
    pending_batches: Vec<RecordBatch>,
    pending_rows: usize,
    pending_bytes: usize,
    spilled_runs: TempRunFiles,
}

impl ExternalBatchSorter {
    pub fn new(work_dir: &Path, schema: SchemaRef, key_indices: Vec<usize>) -> Self {
        Self {
            work_dir: work_dir.to_path_buf(),
            schema,
            key_indices,
            run_max_rows: SORT_RUN_MAX_ROWS,
            run_max_bytes: SORT_RUN_MAX_BYTES,
            max_merge_fan_in: MAX_MERGE_FAN_IN,
            intermediate_fan_in: MERGE_INTERMEDIATE_FAN_IN,
            pending_batches: Vec::new(),
            pending_rows: 0,
            pending_bytes: 0,
            spilled_runs: TempRunFiles::new(),
        }
    }

    #[cfg(test)]
    fn with_limits(
        work_dir: &Path,
        schema: SchemaRef,
        key_indices: Vec<usize>,
        run_max_rows: usize,
        run_max_bytes: usize,
        max_merge_fan_in: usize,
        intermediate_fan_in: usize,
    ) -> Self {
        Self {
            work_dir: work_dir.to_path_buf(),
            schema,
            key_indices,
            run_max_rows,
            run_max_bytes,
            max_merge_fan_in,
            intermediate_fan_in,
            pending_batches: Vec::new(),
            pending_rows: 0,
            pending_bytes: 0,
            spilled_runs: TempRunFiles::new(),
        }
    }

    pub fn push_batch(&mut self, batch: RecordBatch) -> Result<()> {
        if batch.num_rows() == 0 {
            return Ok(());
        }
        let rows = batch.num_rows();
        let bytes = record_batch_logical_bytes(&batch);
        if self.pending_rows > 0
            && (self.pending_rows.saturating_add(rows) > self.run_max_rows
                || self.pending_bytes.saturating_add(bytes) > self.run_max_bytes)
        {
            self.spill_pending_run()?;
        }
        self.pending_rows = self.pending_rows.saturating_add(rows);
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.pending_batches.push(batch);
        if self.pending_rows >= self.run_max_rows || self.pending_bytes >= self.run_max_bytes {
            self.spill_pending_run()?;
        }
        Ok(())
    }

    fn sort_pending_into_batch(&mut self) -> Result<Option<RecordBatch>> {
        if self.pending_batches.is_empty() {
            return Ok(None);
        }
        let batches = std::mem::take(&mut self.pending_batches);
        self.pending_rows = 0;
        self.pending_bytes = 0;
        let combined = if batches.len() == 1 {
            batches.into_iter().next().unwrap()
        } else {
            concat_batches(&self.schema, &batches)
                .map_err(|e| RustSqlError::Olap(format!("sort concat_batches error: {e}")))?
        };
        if combined.num_rows() <= 1 {
            return Ok(Some(combined));
        }
        let sorted = sort_batch_by_indices(&combined, &self.key_indices)?;
        Ok(Some(sorted))
    }

    fn spill_pending_run(&mut self) -> Result<()> {
        let Some(sorted) = self.sort_pending_into_batch()? else {
            return Ok(());
        };
        let path = write_temp_run(&self.work_dir, &self.schema, &sorted)?;
        self.spilled_runs.push(path);
        Ok(())
    }

    /// Finish sorting and emit sorted `RecordBatch`es of up to `DEFAULT_STREAM_BATCH_ROWS` rows
    /// to `on_batch`. Stops early if `should_abort()` returns `true`, cleaning up all temp runs.
    pub fn finish_streaming<F, A>(mut self, mut should_abort: A, mut on_batch: F) -> Result<bool>
    where
        A: FnMut() -> bool,
        F: FnMut(RecordBatch) -> Result<()>,
    {
        if should_abort() {
            return Ok(false);
        }

        // Fast path: everything fit in a single in-memory run -> zero temp Parquet spill I/O!
        if self.spilled_runs.paths.is_empty() {
            if let Some(sorted) = self.sort_pending_into_batch()? {
                let total = sorted.num_rows();
                let mut offset = 0usize;
                while offset < total {
                    if should_abort() {
                        return Ok(false);
                    }
                    let len = DEFAULT_STREAM_BATCH_ROWS.min(total - offset);
                    on_batch(sorted.slice(offset, len))?;
                    offset += len;
                }
            }
            return Ok(true);
        }

        // Spill any trailing in-memory batches as the final sorted run.
        self.spill_pending_run()?;

        // Multi-level fan-in reduction if there are more than MAX_MERGE_FAN_IN runs (e.g. >12M rows).
        let mut active_runs = std::mem::take(&mut self.spilled_runs.paths);
        let mut temp_guard = TempRunFiles {
            paths: active_runs.clone(),
        };

        while active_runs.len() > self.max_merge_fan_in {
            if should_abort() {
                return Ok(false);
            }
            let mut next_level = Vec::new();
            for chunk in active_runs.chunks(self.intermediate_fan_in) {
                if chunk.len() == 1 {
                    next_level.push(chunk[0].clone());
                    continue;
                }
                let merged_path = next_temp_run_path(&self.work_dir);
                let props = WriterProperties::builder()
                    .set_compression(Compression::LZ4_RAW)
                    .set_max_row_group_row_count(Some(32_768))
                    .build();
                let file = File::create(&merged_path)?;
                let mut writer = ArrowWriter::try_new(file, Arc::clone(&self.schema), Some(props))
                    .map_err(|e| RustSqlError::Olap(format!("temp merge writer error: {e}")))?;
                temp_guard.push(merged_path.clone());

                let ok = kway_merge_runs(
                    chunk,
                    &self.schema,
                    &self.key_indices,
                    &mut should_abort,
                    |b| {
                        writer
                            .write(&b)
                            .map_err(|e| RustSqlError::Olap(format!("temp merge write error: {e}")))
                    },
                )?;
                if !ok {
                    drop(writer);
                    return Ok(false);
                }
                writer
                    .close()
                    .map_err(|e| RustSqlError::Olap(format!("temp merge close error: {e}")))?;
                // Delete consumed lower-level runs immediately to keep temp disk usage bounded.
                for consumed in chunk {
                    let _ = std::fs::remove_file(consumed);
                }
                next_level.push(merged_path);
            }
            active_runs = next_level;
        }

        let completed = kway_merge_runs(
            &active_runs,
            &self.schema,
            &self.key_indices,
            &mut should_abort,
            on_batch,
        )?;
        temp_guard.cleanup_now();
        Ok(completed)
    }
}

fn sort_batch_by_indices(batch: &RecordBatch, key_indices: &[usize]) -> Result<RecordBatch> {
    let sort_cols: Vec<SortColumn> = key_indices
        .iter()
        .map(|&idx| SortColumn {
            values: Arc::clone(batch.column(idx)),
            options: Some(ASC_NULLS_FIRST),
        })
        .collect();
    let indices = lexsort_to_indices(&sort_cols, None)
        .map_err(|e| RustSqlError::Olap(format!("lexsort_to_indices error: {e}")))?;
    let mut cols: Vec<ArrayRef> = Vec::with_capacity(batch.num_columns());
    for c in batch.columns() {
        let taken = take(c.as_ref(), &indices, None)
            .map_err(|e| RustSqlError::Olap(format!("arrow take sort error: {e}")))?;
        cols.push(taken);
    }
    RecordBatch::try_new(batch.schema(), cols)
        .map_err(|e| RustSqlError::Olap(format!("sorted RecordBatch error: {e}")))
}

fn next_temp_run_path(dir: &Path) -> PathBuf {
    let seq = RUN_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".sort_run_{pid}_{seq}.parquet.tmp"))
}

fn write_temp_run(dir: &Path, schema: &SchemaRef, batch: &RecordBatch) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = next_temp_run_path(dir);
    let props = WriterProperties::builder()
        .set_compression(Compression::LZ4_RAW)
        .set_max_row_group_row_count(Some(32_768))
        .build();
    let file = File::create(&path)?;
    let mut writer = ArrowWriter::try_new(file, Arc::clone(schema), Some(props))
        .map_err(|e| RustSqlError::Olap(format!("temp sort run writer init error: {e}")))?;
    writer
        .write(batch)
        .map_err(|e| RustSqlError::Olap(format!("temp sort run write error: {e}")))?;
    writer
        .close()
        .map_err(|e| RustSqlError::Olap(format!("temp sort run close error: {e}")))?;
    Ok(path)
}

struct RunReaderState {
    reader: ParquetRecordBatchReader,
    batch: Option<RecordBatch>,
    rows: Option<Rows>,
    pos: usize,
}

impl RunReaderState {
    fn open(path: &Path, converter: &RowConverter, key_indices: &[usize]) -> Result<Self> {
        let file = File::open(path).map_err(|e| {
            RustSqlError::Io(format!("failed to open sort run {}: {e}", path.display()))
        })?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| RustSqlError::Olap(format!("sort run parquet open error: {e}")))?
            .with_batch_size(MERGE_RUN_READ_BATCH_ROWS)
            .build()
            .map_err(|e| RustSqlError::Olap(format!("sort run parquet reader error: {e}")))?;
        let mut st = Self {
            reader,
            batch: None,
            rows: None,
            pos: 0,
        };
        st.advance_batch(converter, key_indices)?;
        Ok(st)
    }

    fn advance_batch(&mut self, converter: &RowConverter, key_indices: &[usize]) -> Result<bool> {
        for next in self.reader.by_ref() {
            let b = next.map_err(|e| RustSqlError::Olap(format!("sort run read error: {e}")))?;
            if b.num_rows() == 0 {
                continue;
            }
            let key_cols: Vec<ArrayRef> = key_indices
                .iter()
                .map(|&idx| Arc::clone(b.column(idx)))
                .collect();
            let rows = converter
                .convert_columns(&key_cols)
                .map_err(|e| RustSqlError::Olap(format!("RowConverter error: {e}")))?;
            self.batch = Some(b);
            self.rows = Some(rows);
            self.pos = 0;
            return Ok(true);
        }
        self.batch = None;
        self.rows = None;
        self.pos = 0;
        Ok(false)
    }
}

struct HeapItem {
    key: OwnedRow,
    run_idx: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key.row() == other.key.row() && self.run_idx == other.run_idx
    }
}

impl Eq for HeapItem {}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap via reversed comparison; tie-break by run_idx for deterministic order.
        other
            .key
            .row()
            .cmp(&self.key.row())
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}

fn kway_merge_runs<F, A>(
    run_paths: &[PathBuf],
    schema: &SchemaRef,
    key_indices: &[usize],
    should_abort: &mut A,
    mut on_batch: F,
) -> Result<bool>
where
    A: FnMut() -> bool,
    F: FnMut(RecordBatch) -> Result<()>,
{
    let sort_fields: Vec<SortField> = key_indices
        .iter()
        .map(|&idx| {
            SortField::new_with_options(schema.field(idx).data_type().clone(), ASC_NULLS_FIRST)
        })
        .collect();
    let converter = RowConverter::new(sort_fields)
        .map_err(|e| RustSqlError::Olap(format!("RowConverter init error: {e}")))?;

    let mut runs: Vec<RunReaderState> = Vec::with_capacity(run_paths.len());
    let mut heap: BinaryHeap<HeapItem> = BinaryHeap::with_capacity(run_paths.len());

    for (run_idx, path) in run_paths.iter().enumerate() {
        let st = RunReaderState::open(path, &converter, key_indices)?;
        if let Some(ref rows) = st.rows {
            heap.push(HeapItem {
                key: rows.row(0).owned(),
                run_idx,
            });
        }
        runs.push(st);
    }

    let mut out_slices: Vec<RecordBatch> = Vec::new();
    let mut out_rows: usize = 0;

    while let Some(top) = heap.pop() {
        if should_abort() {
            return Ok(false);
        }
        let run_idx = top.run_idx;
        let next_bound: Option<&HeapItem> = heap.peek();

        let (slice, exhausted_batch) = {
            let run = &mut runs[run_idx];
            let batch = run.batch.as_ref().unwrap();
            let rows = run.rows.as_ref().unwrap();
            let total = batch.num_rows();
            let start = run.pos;
            let mut end = start + 1;
            let max_take = DEFAULT_STREAM_BATCH_ROWS.saturating_sub(out_rows).max(1);
            let limit_end = total.min(start + max_take);

            if let Some(bound) = next_bound {
                let bound_row = bound.key.row();
                while end < limit_end {
                    let cur = rows.row(end);
                    let cmp = cur.cmp(&bound_row);
                    if cmp == Ordering::Less
                        || (cmp == Ordering::Equal && run_idx < bound.run_idx)
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
            } else {
                end = limit_end;
            }
            run.pos = end;
            (batch.slice(start, end - start), end >= total)
        };

        out_rows += slice.num_rows();
        out_slices.push(slice);

        // Re-push run's next key onto heap (advancing to next Parquet batch if needed).
        if exhausted_batch {
            if runs[run_idx].advance_batch(&converter, key_indices)?
                && let Some(ref rows) = runs[run_idx].rows
            {
                heap.push(HeapItem {
                    key: rows.row(0).owned(),
                    run_idx,
                });
            }
        } else if let Some(ref rows) = runs[run_idx].rows {
            let p = runs[run_idx].pos;
            heap.push(HeapItem {
                key: rows.row(p).owned(),
                run_idx,
            });
        }

        if out_rows >= DEFAULT_STREAM_BATCH_ROWS || out_slices.len() >= 2048 {
            let merged = if out_slices.len() == 1 {
                out_slices.pop().unwrap()
            } else {
                concat_batches(schema, &out_slices)
                    .map_err(|e| RustSqlError::Olap(format!("kway merge concat error: {e}")))?
            };
            out_slices.clear();
            out_rows = 0;
            on_batch(merged)?;
        }
    }

    if !out_slices.is_empty() {
        let merged = if out_slices.len() == 1 {
            out_slices.pop().unwrap()
        } else {
            concat_batches(schema, &out_slices)
                .map_err(|e| RustSqlError::Olap(format!("kway merge concat error: {e}")))?
        };
        on_batch(merged)?;
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use datafusion::arrow::array::{Array, Int64Array, StringArray};
    use datafusion::arrow::datatypes::{DataType, Field, Schema};

    fn test_schema() -> SchemaRef {
        Arc::new(Schema::new(vec![
            Field::new("__rustsql_rowid__", DataType::Int64, false),
            Field::new("dt", DataType::Utf8, true),
            Field::new("region_id", DataType::Int64, true),
            Field::new("payload", DataType::Binary, true),
        ]))
    }

    fn make_batch(schema: &SchemaRef, rows: &[(i64, Option<&str>, Option<i64>)]) -> RecordBatch {
        let rids = Int64Array::from_iter_values(rows.iter().map(|r| r.0));
        let dts = StringArray::from_iter(rows.iter().map(|r| r.1));
        let regs = Int64Array::from_iter(rows.iter().map(|r| r.2));
        let blobs = datafusion::arrow::array::BinaryArray::from_iter(
            rows.iter().map(|_| Option::<&[u8]>::None),
        );
        RecordBatch::try_new(
            Arc::clone(schema),
            vec![Arc::new(rids), Arc::new(dts), Arc::new(regs), Arc::new(blobs)],
        )
        .unwrap()
    }

    fn count_temp_runs(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".sort_run_"))
            .count()
    }

    #[test]
    fn resolve_sort_key_validates_dirty_missing_and_blob_columns() {
        let schema = test_schema();
        let empty = std::collections::HashSet::new();
        assert_eq!(
            resolve_sort_key_indices(&schema, &["dt".into(), "region_id".into(), "dt".into()], &empty),
            vec![1, 2]
        );
        assert!(resolve_sort_key_indices(&schema, &["missing".into()], &empty).is_empty());
        assert!(resolve_sort_key_indices(&schema, &["payload".into()], &empty).is_empty());

        let mut dirty = std::collections::HashSet::new();
        dirty.insert("dt".to_string());
        assert!(resolve_sort_key_indices(&schema, &["dt".into()], &dirty).is_empty());
    }

    #[test]
    fn external_sorter_single_run_in_memory_and_multilevel_kway_merge() {
        let dir = tempfile::tempdir().unwrap();
        let schema = test_schema();

        // 1. Single-run in-memory path (zero spill files).
        let mut sorter = ExternalBatchSorter::new(dir.path(), Arc::clone(&schema), vec![1, 2]);
        let input = vec![
            (1, Some("2026-03-01"), Some(5)),
            (2, None, Some(2)),
            (3, Some("2026-01-01"), Some(9)),
            (4, Some("2026-01-01"), None),
            (5, Some("2026-01-01"), Some(1)),
            (6, None, None),
        ];
        sorter.push_batch(make_batch(&schema, &input)).unwrap();
        assert_eq!(count_temp_runs(dir.path()), 0);

        let mut out_single = Vec::new();
        let done = sorter
            .finish_streaming(
                || false,
                |b| {
                    let rids = b.column(0).as_any().downcast_ref::<Int64Array>().unwrap();
                    let dts = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
                    let regs = b.column(2).as_any().downcast_ref::<Int64Array>().unwrap();
                    for i in 0..b.num_rows() {
                        out_single.push((
                            rids.value(i),
                            if dts.is_null(i) { None } else { Some(dts.value(i).to_string()) },
                            if regs.is_null(i) { None } else { Some(regs.value(i)) },
                        ));
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert!(done);
        assert_eq!(count_temp_runs(dir.path()), 0);
        // NULLS FIRST on both dt and region_id.
        let rids_single: Vec<i64> = out_single.iter().map(|x| x.0).collect();
        assert_eq!(rids_single, vec![6, 2, 4, 5, 3, 1]);

        // 2. Forced multi-level external spill + K-way merge (> 25 runs with fan-in cap 4 -> 3 levels).
        let mut ext = ExternalBatchSorter::with_limits(
            dir.path(),
            Arc::clone(&schema),
            vec![1, 2],
            64,
            1024 * 1024,
            4,
            3,
        );
        let mut expected: Vec<(Option<String>, Option<i64>, i64)> = Vec::new();
        let mut batch_rows = Vec::new();
        for i in 0..1_800i64 {
            let day = ((i * 73 + 17) % 90) + 1;
            let dt = if i % 41 == 0 {
                None
            } else {
                Some(format!("2026-{:02}-{:02}", (day - 1) / 30 + 1, (day - 1) % 30 + 1))
            };
            let reg = if i % 53 == 0 { None } else { Some((i * 19 + 3) % 17) };
            expected.push((dt.clone(), reg, i + 1));
            batch_rows.push((i + 1, dt, reg));
            if batch_rows.len() == 50 {
                let refs: Vec<(i64, Option<&str>, Option<i64>)> = batch_rows
                    .iter()
                    .map(|(r, d, g)| (*r, d.as_deref(), *g))
                    .collect();
                ext.push_batch(make_batch(&schema, &refs)).unwrap();
                batch_rows.clear();
            }
        }
        assert!(count_temp_runs(dir.path()) > 10, "expected multi-run spill to disk");

        let mut actual: Vec<(Option<String>, Option<i64>, i64)> = Vec::new();
        let done = ext
            .finish_streaming(
                || false,
                |b| {
                    let rids = b.column(0).as_any().downcast_ref::<Int64Array>().unwrap();
                    let dts = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
                    let regs = b.column(2).as_any().downcast_ref::<Int64Array>().unwrap();
                    for i in 0..b.num_rows() {
                        actual.push((
                            if dts.is_null(i) { None } else { Some(dts.value(i).to_string()) },
                            if regs.is_null(i) { None } else { Some(regs.value(i)) },
                            rids.value(i),
                        ));
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert!(done);
        assert_eq!(count_temp_runs(dir.path()), 0, "all temp runs must be unlinked");
        assert_eq!(actual.len(), expected.len());

        // Verify monotonic non-decreasing sort order on (dt, region_id) with NULLS FIRST.
        for w in actual.windows(2) {
            assert!(
                (w[0].0.as_ref(), w[0].1) <= (w[1].0.as_ref(), w[1].1),
                "out of order: {:?} > {:?}",
                w[0],
                w[1]
            );
        }
        // Verify exact row multiset preservation (zero lost or duplicated rows).
        expected.sort();
        actual.sort();
        assert_eq!(actual, expected);
    }

    #[test]
    fn external_sorter_abort_cleans_all_spilled_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let schema = test_schema();
        let mut ext = ExternalBatchSorter::with_limits(
            dir.path(),
            Arc::clone(&schema),
            vec![1],
            32,
            1024 * 1024,
            4,
            2,
        );
        for chunk in 0..10i64 {
            let rows: Vec<(i64, Option<&str>, Option<i64>)> = (0..40)
                .map(|j| (chunk * 40 + j + 1, Some("2026-05-01"), Some(j)))
                .collect();
            ext.push_batch(make_batch(&schema, &rows)).unwrap();
        }
        assert!(count_temp_runs(dir.path()) >= 5);

        let mut calls = 0usize;
        let done = ext
            .finish_streaming(
                || {
                    calls += 1;
                    calls > 2
                },
                |_b| Ok(()),
            )
            .unwrap();
        assert!(!done);
        assert_eq!(count_temp_runs(dir.path()), 0, "abort must clean up all temp files");
    }
}
