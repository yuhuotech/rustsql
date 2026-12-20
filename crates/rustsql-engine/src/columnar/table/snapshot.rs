use crate::columnar::segment::{ROWID_COL_NAME, SegmentEntry, SegmentManifestEntry, encode_rowid};
use crate::sqlite_util::TableSchemaInfo;
use datafusion::arrow::array::{
    ArrayRef, BinaryBuilder, Float64Builder, Int64Builder, RecordBatch, StringBuilder,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use roaring::RoaringTreemap;
use rustsql_common::{ColumnAffinity, Result, RustSqlError, SqlValue, TableStats};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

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
    /// Optional MergeTree-style columnar clustering sort key (lowercase column names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sort_key: Vec<String>,
    /// True when `sort_key` was explicitly configured via `OPTIMIZE TABLE ... ORDER BY (...)`.
    #[serde(default)]
    pub explicit_sort_key: bool,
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

pub(super) fn extract_pk_indices(info: &TableSchemaInfo) -> Vec<usize> {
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
    pub indexed_columns: HashSet<String>,
    pub sort_key: Vec<String>,
    pub explicit_sort_key: bool,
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
        let storage_dt = affinity_to_arrow_type(aff);
        // Expose TEXT columns as `Utf8View` to DataFusion 56 so <= 12-byte strings
        // (`dt`, `channel`, `tier`, `category`) stay inline with zero pointer chasing,
        // while keeping on-disk Parquet `storage_schema` as standard `Utf8`.
        let olap_dt = match &storage_dt {
            DataType::Utf8 => DataType::Utf8View,
            other => other.clone(),
        };
        let f = Field::new(&col.name, storage_dt, true);
        let olap_f = Field::new(col.name.to_ascii_lowercase(), olap_dt, true);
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

/// Convert SQLite rows into an Arrow storage RecordBatch, detecting dynamic weak-type mismatches
/// and recording affected columns into `dirty_columns` so queries safely fall back to SQLite.
pub(super) fn build_storage_batch(
    storage_schema: &SchemaRef,
    affinities: &[ColumnAffinity],
    rows: &[(i64, Vec<SqlValue>)],
    dirty_columns: &mut HashSet<String>,
) -> Result<(RecordBatch, RoaringTreemap)> {
    for (_, vals) in rows {
        if vals.len() != affinities.len() {
            return Err(RustSqlError::Internal(format!(
                "columnar row width mismatch: got {} values for {} schema columns",
                vals.len(),
                affinities.len()
            )));
        }
    }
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
