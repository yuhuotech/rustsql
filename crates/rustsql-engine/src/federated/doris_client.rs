use crate::columnar::segment::{
    ROWID_COL_NAME, SegmentManifestEntry, StreamingSegmentWriter,
    TARGET_SEGMENT_UNCOMPRESSED_BYTES,
};
use crate::federated::catalog::{DorisColumnMeta, DorisPartitionMeta, DorisTableSchema};
use async_trait::async_trait;
use datafusion::arrow::array::{
    ArrayRef, BinaryBuilder, Decimal128Builder, Float64Builder, Int64Builder, RecordBatch,
    StringBuilder,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use hmac::{Hmac, Mac};
use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::prelude::*;
use mysql_async::{Column, OptsBuilder, Pool, PoolConstraints, PoolOpts, Row, SslOpts, Value};
use rustsql_common::{
    ColumnMeta, CosExportConfig, Result, RustSqlError, SqlValue, UpstreamConfig,
    resolve_secret_value,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

const STREAM_BATCH_ROWS: usize = 32_768;
const STREAM_BATCH_MAX_BYTES: usize = 16 * 1024 * 1024;
const STREAM_LOAD_TIMEOUT_SECS: u64 = 600;
const COS_HTTP_TIMEOUT_SECS: u64 = 120;

/// Raw query output returned by upstream Doris.
#[derive(Debug, Clone)]
pub struct DorisQueryOutput {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<SqlValue>>,
}

/// Output of loading a partition/table into local Parquet segments.
#[derive(Debug, Clone)]
pub struct ParquetLoadResult {
    pub segments: Vec<(SegmentManifestEntry, PathBuf)>,
    pub row_count: u64,
    pub disk_bytes: u64,
    pub used_cos_export: bool,
}

/// Abstract read-only Doris upstream interface (implemented by `MysqlDorisUpstream` in production
/// and mockable in unit/integration tests for deterministic verification).
#[async_trait]
pub trait DorisUpstream: Send + Sync {
    fn upstream_label(&self) -> String;

    async fn ping(&self) -> Result<()>;

    async fn fetch_table_schemas(
        &self,
        tables: &[(String, String)],
    ) -> Result<HashMap<(String, String), DorisTableSchema>>;

    async fn list_partitions(
        &self,
        src_db: &str,
        src_table: &str,
    ) -> Result<Vec<DorisPartitionMeta>>;

    async fn max_column_value(
        &self,
        src_db: &str,
        src_table: &str,
        col: &str,
    ) -> Result<Option<String>>;

    async fn query_rows(&self, sql: &str, timeout: Duration) -> Result<DorisQueryOutput>;

    #[allow(clippy::too_many_arguments)]
    async fn load_to_parquet_segments(
        &self,
        src_db: &str,
        src_table: &str,
        columns: &[DorisColumnMeta],
        partition: Option<&str>,
        where_clause: Option<&str>,
        out_dir: &Path,
        compression: &str,
        prefer_cos_export: bool,
    ) -> Result<ParquetLoadResult>;

    /// Gracefully close pooled upstream connections during DB shutdown.
    async fn disconnect(&self) {}
}

/// Escape a Doris single-quoted string literal safely for `COM_QUERY` text protocol.
pub fn quote_doris_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        match ch {
            '\x00' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\x1a' => out.push_str("\\Z"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

pub fn escape_doris_ident(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

/// Parse Doris `DataSize` column values such as `"9.742 GB"`, `"512.000 MB"`, `"12.5KB"`, `"0.000 "`.
pub fn parse_doris_data_size(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let num_end = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let num_str = &trimmed[..num_end];
    let unit_str = trimmed[num_end..].trim();
    let num: f64 = num_str.parse().unwrap_or(0.0);
    if !num.is_finite() || num <= 0.0 {
        return 0;
    }
    let mult: f64 = match unit_str.to_ascii_uppercase().as_str() {
        "" | "B" | "BYTES" => 1.0,
        "KB" | "K" | "KIB" => 1024.0,
        "MB" | "M" | "MIB" => 1024.0 * 1024.0,
        "GB" | "G" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "T" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "PB" | "P" | "PIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (num * mult) as u64
}

/// Parse Doris `SHOW PARTITIONS` `Range` string such as:
/// `[types: [DATEV2]; keys: [2026-12-01]; ..types: [DATEV2]; keys: [2027-01-01]; )`
/// into `(range_lo, range_hi)` where `MINVALUE` / `MAXVALUE` map to `None`.
/// Multi-column range keys (`keys: [2026-01-01, 10]`) conservatively return `(None, None)`
/// so single-column pruning never drops valid rows.
pub fn parse_doris_partition_range(raw: &str) -> (Option<String>, Option<String>) {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("NULL") {
        return (None, None);
    }
    let Some((left_part, right_part)) = s.split_once("..") else {
        return (None, None);
    };
    let extract_key = |seg: &str| -> std::result::Result<Option<String>, ()> {
        let Some(idx) = seg.find("keys:") else {
            return Ok(None);
        };
        let after = &seg[idx + 5..];
        let Some(lb) = after.find('[') else {
            return Ok(None);
        };
        let rest = &after[lb + 1..];
        let Some(rb) = rest.find(']') else {
            return Ok(None);
        };
        let inner = rest[..rb].trim();
        // Multi-column range partition key tuple -> bail out conservatively
        if inner.contains(',') {
            return Err(());
        }
        let val = inner.trim_matches('\'').trim_matches('"');
        if val.is_empty()
            || val.eq_ignore_ascii_case("MINVALUE")
            || val.eq_ignore_ascii_case("MAXVALUE")
            || val.eq_ignore_ascii_case("NULL")
        {
            Ok(None)
        } else {
            Ok(Some(val.to_string()))
        }
    };
    match (extract_key(left_part), extract_key(right_part)) {
        (Ok(lo), Ok(hi)) => (lo, hi),
        _ => (None, None),
    }
}

/// Strip single-quoted and double-quoted string literals and SQL comments so DDL keyword scans
/// never false-match inside `COMMENT '...'` or view bodies.
fn strip_ddl_strings_and_comments(ddl: &str) -> String {
    let bytes = ddl.as_bytes();
    let mut out = String::with_capacity(ddl.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let q = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    if i + 1 < bytes.len() && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(' ');
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = ddl[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extract the balanced substring inside the first `(...)` starting at or after `s`.
fn extract_balanced_parens(s: &str) -> Option<&str> {
    let lp = s.find('(')?;
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for (offset, &b) in bytes[lp..].iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(&s[lp + 1..lp + offset]);
            }
        }
    }
    None
}

/// Parse partition key column name and table model (`UNIQUE`, `DUPLICATE`, `AGGREGATE`) from
/// `SHOW CREATE TABLE` DDL text. Supports standard `PARTITION BY RANGE(dt)` as well as
/// Doris 3.0 `AUTO PARTITION BY RANGE (date_trunc(`dt`, 'month')) ()`. Conservatively returns
/// `None` for views, `LIST` partitions, and multi-column `RANGE(a, b)` partitions.
pub fn parse_doris_create_table_meta(ddl: &str) -> (Option<String>, Option<String>) {
    let stripped = strip_ddl_strings_and_comments(ddl);
    let upper = stripped.to_ascii_uppercase();
    if upper.trim_start().starts_with("CREATE VIEW")
        || upper.trim_start().starts_with("CREATE OR REPLACE VIEW")
    {
        return (None, None);
    }
    let model = if upper.contains("UNIQUE KEY") {
        Some("UNIQUE".to_string())
    } else if upper.contains("DUPLICATE KEY") {
        Some("DUPLICATE".to_string())
    } else if upper.contains("AGGREGATE KEY") {
        Some("AGGREGATE".to_string())
    } else {
        None
    };

    let mut part_key = None;
    if let Some(pos) = upper.find("PARTITION BY") {
        let rest = stripped[pos + "PARTITION BY".len()..].trim_start();
        let rest_upper = rest.to_ascii_uppercase();
        // Only single-column RANGE partitions support range-bound pruning
        if rest_upper.starts_with("RANGE")
            && let Some(inside) = extract_balanced_parens(&rest["RANGE".len()..])
        {
            let trimmed = inside.trim();
            // Check for `date_trunc(`dt`, 'day')` auto-partition expression
            let trimmed_upper = trimmed.to_ascii_uppercase();
            let candidate = if trimmed_upper.starts_with("DATE_TRUNC") {
                extract_balanced_parens(&trimmed["DATE_TRUNC".len()..]).and_then(|args| {
                    // Doris `date_trunc(`dt`, 'month')` puts column first; strip literals (`strip_ddl_strings_and_comments` replaced `'month'` with space)
                    args.split(',')
                        .map(|a| a.trim().trim_matches('`').trim_matches('"'))
                        .find(|a| !a.is_empty())
                })
            } else if !trimmed.contains(',') && !trimmed.contains('(') {
                Some(trimmed.trim_matches('`').trim_matches('"'))
            } else {
                // Multi-column RANGE(a, b) or unsupported expression -> conservative None
                None
            };
            if let Some(col) = candidate
                && !col.is_empty()
                && col
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                part_key = Some(col.to_string());
            }
        }
    }
    (part_key, model)
}

/// Convert `Vec<Vec<SqlValue>>` rows into an Arrow `RecordBatch` conforming to `schema`.
/// When `include_rowid_start` is `Some(start_id)`, prepends `__rustsql_rowid__` column (index 0).
pub fn build_arrow_batch_from_sql_rows(
    schema: &SchemaRef,
    rows: &[Vec<SqlValue>],
    include_rowid_start: Option<i64>,
) -> Result<RecordBatch> {
    let num_rows = rows.len();
    let col_offset = usize::from(include_rowid_start.is_some());
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(schema.fields().len());

    if let Some(start_id) = include_rowid_start {
        let mut rb = Int64Builder::with_capacity(num_rows);
        for i in 0..num_rows {
            rb.append_value(start_id + i as i64);
        }
        arrays.push(Arc::new(rb.finish()));
    }

    for (field_idx, field) in schema.fields().iter().enumerate().skip(col_offset) {
        let src_col = field_idx - col_offset;
        match field.data_type() {
            DataType::Int64 => {
                let mut b = Int64Builder::with_capacity(num_rows);
                for row in rows {
                    match row.get(src_col) {
                        Some(SqlValue::Integer(v)) => b.append_value(*v),
                        Some(SqlValue::Real(f)) if f.is_finite() => b.append_value(*f as i64),
                        Some(SqlValue::Text(s)) => {
                            let tr = s.trim();
                            if let Ok(v) = tr.parse::<i64>() {
                                b.append_value(v);
                            } else if tr.eq_ignore_ascii_case("true") {
                                b.append_value(1);
                            } else if tr.eq_ignore_ascii_case("false") {
                                b.append_value(0);
                            } else {
                                b.append_null();
                            }
                        }
                        _ => b.append_null(),
                    }
                }
                arrays.push(Arc::new(b.finish()));
            }
            DataType::Float64 => {
                let mut b = Float64Builder::with_capacity(num_rows);
                for row in rows {
                    match row.get(src_col) {
                        Some(SqlValue::Real(f)) if f.is_finite() => b.append_value(*f),
                        Some(SqlValue::Integer(v)) => b.append_value(*v as f64),
                        Some(SqlValue::Text(s)) => match s.trim().parse::<f64>() {
                            Ok(v) if v.is_finite() => b.append_value(v),
                            _ => b.append_null(),
                        },
                        _ => b.append_null(),
                    }
                }
                arrays.push(Arc::new(b.finish()));
            }
            DataType::Decimal128(precision, scale) => {
                let mut b = Decimal128Builder::with_capacity(num_rows)
                    .with_precision_and_scale(*precision, *scale)
                    .map_err(|e| {
                        RustSqlError::Olap(format!("invalid Decimal128({precision},{scale}): {e}"))
                    })?;
                for row in rows {
                    match row.get(src_col) {
                        Some(SqlValue::Text(s)) => match parse_decimal128_str(s, *scale) {
                            Some(v) => b.append_value(v),
                            None => b.append_null(),
                        },
                        Some(SqlValue::Integer(v)) => {
                            match scale_i128(*v as i128, *scale) {
                                Some(scaled) => b.append_value(scaled),
                                None => b.append_null(),
                            }
                        }
                        Some(SqlValue::Real(f)) if f.is_finite() => {
                            let s = format!("{:.*}", (*scale).max(0) as usize, *f);
                            match parse_decimal128_str(&s, *scale) {
                                Some(v) => b.append_value(v),
                                None => b.append_null(),
                            }
                        }
                        _ => b.append_null(),
                    }
                }
                arrays.push(Arc::new(b.finish()));
            }
            DataType::Binary => {
                let mut b = BinaryBuilder::with_capacity(num_rows, num_rows * 16);
                for row in rows {
                    match row.get(src_col) {
                        Some(SqlValue::Blob(v)) => b.append_value(v),
                        Some(SqlValue::Text(s)) => b.append_value(s.as_bytes()),
                        _ => b.append_null(),
                    }
                }
                arrays.push(Arc::new(b.finish()));
            }
            _ => {
                let mut b = StringBuilder::with_capacity(num_rows, num_rows * 16);
                for row in rows {
                    match row.get(src_col) {
                        Some(SqlValue::Text(s)) => b.append_value(s),
                        Some(SqlValue::Integer(v)) => b.append_value(v.to_string()),
                        Some(SqlValue::Real(f)) => b.append_value(f.to_string()),
                        Some(SqlValue::Blob(bytes)) => {
                            b.append_value(String::from_utf8_lossy(bytes));
                        }
                        _ => b.append_null(),
                    }
                }
                arrays.push(Arc::new(b.finish()));
            }
        }
    }

    RecordBatch::try_new(Arc::clone(schema), arrays)
        .map_err(|e| RustSqlError::Olap(format!("failed to build Arrow batch: {e}")))
}

fn scale_i128(v: i128, scale: i8) -> Option<i128> {
    if scale >= 0 {
        let factor = 10i128.checked_pow(scale as u32)?;
        v.checked_mul(factor)
    } else {
        let factor = 10i128.checked_pow(scale.unsigned_abs() as u32)?;
        Some(v / factor)
    }
}

/// Parse an exact ASCII decimal string (e.g. `"-12345.6700"`) into scaled `i128` without `f64` rounding.
pub(crate) fn parse_decimal128_str(raw: &str, scale: i8) -> Option<i128> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, f),
        None => (rest, ""),
    };
    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let target_scale = scale.max(0) as usize;
    let mut acc: i128 = 0;
    for b in int_part.bytes() {
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as i128)?;
    }
    let frac_bytes = frac_part.as_bytes();
    for idx in 0..target_scale {
        let d = if idx < frac_bytes.len() {
            (frac_bytes[idx] - b'0') as i128
        } else {
            0
        };
        acc = acc.checked_mul(10)?.checked_add(d)?;
    }
    // Round half-away-from-zero if source had more fractional digits than target_scale.
    if frac_bytes.len() > target_scale && frac_bytes[target_scale] >= b'5' {
        acc = acc.checked_add(1)?;
    }
    if scale < 0 {
        let factor = 10i128.checked_pow(scale.unsigned_abs() as u32)?;
        let rem = acc % factor;
        acc /= factor;
        if rem >= factor / 2 {
            acc = acc.checked_add(1)?;
        }
    }
    if neg { acc.checked_neg() } else { Some(acc) }
}

/// Write a stream of `SqlValue` rows into one or more ZSTD Parquet segments compatible with
/// RustSQL's native `SegmentEntry` + `RustSqlTableProvider`.
pub fn write_rows_to_parquet_segments(
    columns: &[DorisColumnMeta],
    rows: &[Vec<SqlValue>],
    out_dir: &Path,
    compression: &str,
) -> Result<ParquetLoadResult> {
    std::fs::create_dir_all(out_dir)?;
    let storage_schema = build_storage_schema(columns);
    let mut segments = Vec::new();
    let mut next_seg_id = 1u64;
    let mut next_rowid = 1i64;
    let mut writer = StreamingSegmentWriter::try_new(
        out_dir,
        next_seg_id,
        Arc::clone(&storage_schema),
        compression,
    )?;

    for chunk in rows.chunks(STREAM_BATCH_ROWS) {
        let batch =
            build_arrow_batch_from_sql_rows(&storage_schema, chunk, Some(next_rowid))?;
        next_rowid += chunk.len() as i64;
        writer.write_batch(&batch)?;
        if writer.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES {
            let (meta, path, _) = writer.finish()?;
            segments.push((meta, path));
            next_seg_id += 1;
            writer = StreamingSegmentWriter::try_new(
                out_dir,
                next_seg_id,
                Arc::clone(&storage_schema),
                compression,
            )?;
        }
    }
    if writer.row_count() > 0 || segments.is_empty() {
        let (meta, path, _) = writer.finish()?;
        segments.push((meta, path));
    }
    let disk_bytes: u64 = segments
        .iter()
        .map(|(_, p)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    Ok(ParquetLoadResult {
        segments,
        row_count: rows.len() as u64,
        disk_bytes,
        used_cos_export: false,
    })
}

pub(crate) fn build_storage_schema(columns: &[DorisColumnMeta]) -> SchemaRef {
    let mut fields = Vec::with_capacity(columns.len() + 1);
    fields.push(Field::new(ROWID_COL_NAME, DataType::Int64, false));
    for c in columns {
        fields.push(Field::new(&c.name, c.arrow_data_type(), true));
    }
    Arc::new(Schema::new(fields))
}

/// Real production `DorisUpstream` backed by an async `mysql_async::Pool` (pure Rustls)
/// plus optional Doris BE parallel `EXPORT TABLE ... FORMAT AS PARQUET` via COS/S3 SigV4.
pub struct MysqlDorisUpstream {
    name: String,
    host: String,
    port: u16,
    connect_timeout: Duration,
    default_query_timeout: Duration,
    default_query_timeout_secs: u64,
    pool: Pool,
    cos_export: CosExportConfig,
}

fn map_mysql_err(context: &str, err: mysql_async::Error) -> RustSqlError {
    match err {
        mysql_async::Error::Server(se) => RustSqlError::Olap(format!(
            "{context}: Doris error {} ({}): {}",
            se.code, se.state, se.message
        )),
        other => RustSqlError::Io(format!("{context}: {other}")),
    }
}

fn redact_secrets(msg: &str, secrets: &[&str]) -> String {
    let mut out = msg.to_string();
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out
}

fn disconnect_conn_bg(conn: mysql_async::Conn) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async move {
            let _ = conn.disconnect().await;
        });
    }
}

impl MysqlDorisUpstream {
    pub fn from_config(cfg: &UpstreamConfig) -> Result<Self> {
        cfg.validate()?;
        let password = resolve_secret_value(&cfg.password)?;
        let pool_max = cfg.max_pool_size.clamp(1, 128);
        let pool_opts = PoolOpts::default()
            .with_constraints(PoolConstraints::new(0, pool_max).expect("valid constraints"))
            .with_inactive_connection_ttl(Duration::from_secs(60))
            .with_reset_connection(false);
        let query_timeout_secs = (cfg.query_timeout_ms / 1000).max(1);
        // Pin charset, East-8 timezone, NO_BACKSLASH_ESCAPES (defense-in-depth against SQLi
        // & SQLite literal semantics), and default query_timeout on every new pooled connection.
        let init_sqls = vec![
            "SET NAMES utf8mb4".to_string(),
            "SET time_zone = 'Asia/Shanghai'".to_string(),
            "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'".to_string(),
            format!("SET query_timeout = {query_timeout_secs}"),
        ];
        let mut builder = OptsBuilder::default()
            .ip_or_hostname(cfg.host.clone())
            .tcp_port(cfg.port)
            .user(Some(cfg.username.clone()))
            .pass(Some(password))
            .prefer_socket(false)
            .stmt_cache_size(0)
            .tcp_keepalive(Some(30_000u32))
            .init(init_sqls)
            .pool_opts(pool_opts);
        if cfg.tls {
            builder = builder.ssl_opts(SslOpts::default());
        }
        let pool = Pool::new(builder);
        Ok(Self {
            name: cfg.name.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            default_query_timeout: Duration::from_millis(cfg.query_timeout_ms),
            default_query_timeout_secs: query_timeout_secs,
            pool,
            cos_export: cfg.cos_export.clone(),
        })
    }

    async fn get_conn(&self) -> Result<mysql_async::Conn> {
        tokio::time::timeout(self.connect_timeout, self.pool.get_conn())
            .await
            .map_err(|_| {
                RustSqlError::Timeout(format!(
                    "Doris upstream '{}' connect timed out ({}:{})",
                    self.name, self.host, self.port
                ))
            })?
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "Doris upstream '{}' connect failed ({}:{}): {e}",
                    self.name, self.host, self.port
                ))
            })
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_cos_export_to_parquet(
        &self,
        src_db: &str,
        src_table: &str,
        columns: &[DorisColumnMeta],
        partition: Option<&str>,
        where_clause: Option<&str>,
        out_dir: &Path,
        compression: &str,
    ) -> Result<ParquetLoadResult> {
        let ak = resolve_secret_value(&self.cos_export.access_key)?;
        let sk = resolve_secret_value(&self.cos_export.secret_key)?;
        if ak.trim().is_empty() || sk.trim().is_empty() {
            return Err(RustSqlError::Config(
                "COS export access_key/secret_key resolved to empty string".to_string(),
            ));
        }
        let nonce = format!(
            "rs_{}_{}",
            chrono::Utc::now().timestamp_millis(),
            rand::random::<u32>()
        );
        let prefix = self.cos_export.prefix.trim_matches('/');
        let obj_prefix = if prefix.is_empty() {
            format!("{nonce}/")
        } else {
            format!("{prefix}/{nonce}/")
        };
        let s3_uri = format!(
            "s3://{}/{obj_prefix}part_",
            self.cos_export.bucket.trim_matches('/')
        );

        let ep_host = url::Url::parse(self.cos_export.endpoint.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let use_path_style = ep_host.parse::<std::net::IpAddr>().is_ok()
            || ep_host.eq_ignore_ascii_case("localhost");

        let col_list = columns
            .iter()
            .map(|c| escape_doris_ident(&c.name))
            .collect::<Vec<_>>()
            .join(", ");
        let part_clause = partition
            .map(|p| format!(" PARTITION({})", escape_doris_ident(p)))
            .unwrap_or_default();
        let where_sql = where_clause
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .map(|w| format!(" WHERE {w}"))
            .unwrap_or_default();

        let outfile_sql = format!(
            "SELECT {col_list} FROM {}.{}{part_clause}{where_sql} \
             INTO OUTFILE {} FORMAT AS PARQUET \
             PROPERTIES ( \
               's3.endpoint' = {}, \
               's3.region' = {}, \
               's3.access_key' = {}, \
               's3.secret_key' = {}, \
               'use_path_style' = '{}' \
             )",
            escape_doris_ident(src_db),
            escape_doris_ident(src_table),
            quote_doris_string(&s3_uri),
            quote_doris_string(&self.cos_export.endpoint),
            quote_doris_string(&self.cos_export.region),
            quote_doris_string(&ak),
            quote_doris_string(&sk),
            if use_path_style { "true" } else { "false" },
        );

        let out = self
            .query_rows(&outfile_sql, Duration::from_secs(300))
            .await
            .map_err(|e| {
                RustSqlError::Olap(redact_secrets(&e.to_string(), &[&ak, &sk]))
            })?;

        // Extract exported file URLs from Doris OUTFILE result (`FileNumber`, `TotalRows`, `FileSize`, `URL`)
        let url_col_idx = out
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case("URL"))
            .unwrap_or_else(|| out.columns.len().saturating_sub(1));
        let file_num_idx = out
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case("FileNumber"));
        let mut expected_files: u64 = 0;
        let mut urls: Vec<String> = Vec::new();
        for r in &out.rows {
            if let Some(fidx) = file_num_idx
                && let Some(n) = r.get(fidx).and_then(|v| v.as_i64())
                && n > 0
            {
                expected_files = expected_files.saturating_add(n as u64);
            }
            if let Some(u) = r.get(url_col_idx).and_then(|v| v.as_str())
                && !u.is_empty()
            {
                urls.push(u.to_string());
            }
        }
        urls.sort();
        if expected_files > urls.len() as u64 {
            // Clean up whatever URLs were returned and fall back to streaming so we never drop split files.
            for u in &urls {
                let key = extract_s3_object_key(u, &self.cos_export.bucket);
                let _ = s3_sigv4_delete_object(&self.cos_export, &ak, &sk, &key).await;
            }
            return Err(RustSqlError::Olap(format!(
                "Doris OUTFILE reported FileNumber={expected_files} but returned only {} URL(s); falling back to streaming",
                urls.len()
            )));
        }

        let keys_to_cleanup: Vec<String> = urls
            .iter()
            .map(|u| extract_s3_object_key(u, &self.cos_export.bucket))
            .collect();

        let ingest_res: Result<ParquetLoadResult> = async {
            std::fs::create_dir_all(out_dir)?;
            let storage_schema = build_storage_schema(columns);
            let mut segments = Vec::new();
            let mut next_seg_id = 1u64;
            let mut next_rowid = 1i64;
            let mut total_rows = 0u64;
            let mut writer = StreamingSegmentWriter::try_new(
                out_dir,
                next_seg_id,
                Arc::clone(&storage_schema),
                compression,
            )?;

            for object_key in &keys_to_cleanup {
                let bytes = s3_sigv4_get_object(&self.cos_export, &ak, &sk, object_key).await?;
                let tmp_parquet = out_dir.join(format!(".cos_dl_{next_seg_id}.parquet"));
                std::fs::write(&tmp_parquet, &bytes)?;
                drop(bytes);
                let read_res = ingest_external_parquet_into_writer(
                    &tmp_parquet,
                    &storage_schema,
                    &mut writer,
                    &mut next_rowid,
                    &mut total_rows,
                    &mut segments,
                    &mut next_seg_id,
                    out_dir,
                    compression,
                );
                let _ = std::fs::remove_file(&tmp_parquet);
                read_res?;
            }

            if writer.row_count() > 0 || segments.is_empty() {
                let (meta, path, _) = writer.finish()?;
                segments.push((meta, path));
            }
            let disk_bytes: u64 = segments
                .iter()
                .map(|(_, p)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .sum();
            Ok(ParquetLoadResult {
                segments,
                row_count: total_rows,
                disk_bytes,
                used_cos_export: true,
            })
        }
        .await;

        // Always delete ALL temporary exported objects from COS, even if ingestion failed mid-loop.
        for object_key in &keys_to_cleanup {
            if let Err(e) = s3_sigv4_delete_object(&self.cos_export, &ak, &sk, object_key).await {
                warn!("failed to clean up temporary COS object '{object_key}': {e}");
            }
        }

        ingest_res.map_err(|e| RustSqlError::Olap(redact_secrets(&e.to_string(), &[&ak, &sk])))
    }
}

#[async_trait]
impl DorisUpstream for MysqlDorisUpstream {
    fn upstream_label(&self) -> String {
        format!("{} ({}:{})", self.name, self.host, self.port)
    }

    async fn disconnect(&self) {
        let _ = self.pool.clone().disconnect().await;
    }

    async fn ping(&self) -> Result<()> {
        let mut conn = self.get_conn().await?;
        match tokio::time::timeout(self.connect_timeout, conn.query_first::<i64, _>("SELECT 1"))
            .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(map_mysql_err("Doris ping failed", e)),
            Err(_) => {
                disconnect_conn_bg(conn);
                Err(RustSqlError::Timeout("Doris ping timed out".to_string()))
            }
        }
    }

    async fn fetch_table_schemas(
        &self,
        tables: &[(String, String)],
    ) -> Result<HashMap<(String, String), DorisTableSchema>> {
        if tables.is_empty() {
            return Ok(HashMap::new());
        }
        let mut by_db: HashMap<String, Vec<String>> = HashMap::new();
        for (db, tbl) in tables {
            by_db.entry(db.clone()).or_default().push(tbl.clone());
        }

        let mut out: HashMap<(String, String), DorisTableSchema> = HashMap::new();
        let mut conn = self.get_conn().await?;

        for (db, tbls) in by_db {
            let mut uniq: Vec<String> = tbls
                .into_iter()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            uniq.sort();
            for chunk in uniq.chunks(64) {
                let in_list = chunk
                    .iter()
                    .map(|t| quote_doris_string(t))
                    .collect::<Vec<_>>()
                    .join(", ");
                let col_sql = format!(
                    "SELECT table_name, column_name, data_type, column_type, is_nullable, column_key, COALESCE(column_comment, ''), column_default \
                     FROM information_schema.columns \
                     WHERE table_catalog = 'internal' AND table_schema = {} AND table_name IN ({in_list}) \
                     ORDER BY table_name, ordinal_position",
                    quote_doris_string(&db)
                );
                let rows: Vec<Row> = match tokio::time::timeout(
                    self.default_query_timeout,
                    conn.query(&col_sql),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        // Compatibility fallback for older Doris/mock MySQL without `table_catalog` or `column_default`
                        let msg = e.to_string();
                        if msg.contains("table_catalog") || msg.contains("column_default") {
                            let compat_sql = format!(
                                "SELECT table_name, column_name, data_type, column_type, is_nullable, column_key, COALESCE(column_comment, '') \
                                 FROM information_schema.columns \
                                 WHERE table_schema = {} AND table_name IN ({in_list}) \
                                 ORDER BY table_name, ordinal_position",
                                quote_doris_string(&db)
                            );
                            match tokio::time::timeout(
                                self.default_query_timeout,
                                conn.query(&compat_sql),
                            )
                            .await
                            {
                                Ok(Ok(r2)) => r2,
                                Ok(Err(e2)) => {
                                    return Err(map_mysql_err("Doris schema fetch failed", e2));
                                }
                                Err(_) => {
                                    disconnect_conn_bg(conn);
                                    return Err(RustSqlError::Timeout(
                                        "Doris schema fetch timed out".to_string(),
                                    ));
                                }
                            }
                        } else {
                            return Err(map_mysql_err("Doris schema fetch failed", e));
                        }
                    }
                    Err(_) => {
                        disconnect_conn_bg(conn);
                        return Err(RustSqlError::Timeout(
                            "Doris schema fetch timed out".to_string(),
                        ));
                    }
                };

                for row in rows {
                    let tname = mysql_row_str(&row, 0);
                    let cname = mysql_row_str(&row, 1);
                    let dtype = mysql_row_str(&row, 2);
                    let ctype = mysql_row_str(&row, 3);
                    let is_null = mysql_row_str(&row, 4).eq_ignore_ascii_case("YES");
                    let ckey = mysql_row_str(&row, 5);
                    let comment = mysql_row_str(&row, 6);
                    let col_default = if row.len() > 7 {
                        match row.as_ref(7) {
                            None | Some(Value::NULL) => None,
                            _ => {
                                let s = mysql_row_str(&row, 7);
                                if s.eq_ignore_ascii_case("NULL") {
                                    None
                                } else {
                                    Some(s)
                                }
                            }
                        }
                    } else {
                        None
                    };
                    let key = (db.to_ascii_lowercase(), tname.to_ascii_lowercase());
                    let entry = out.entry(key).or_insert_with(|| DorisTableSchema {
                        src_db: db.clone(),
                        src_table: tname.clone(),
                        columns: Vec::new(),
                        partition_key: None,
                        table_model: None,
                    });
                    entry.columns.push(DorisColumnMeta {
                        name: cname,
                        doris_data_type: dtype,
                        doris_column_type: ctype,
                        nullable: is_null,
                        is_key: !ckey.is_empty(),
                        comment,
                        column_default: col_default,
                    });
                }
            }
        }

        // Fetch SHOW CREATE TABLE for partition key & table model.
        // Never reuse a connection that timed out (prevents wire desynchronization / cross-table DDL mixup).
        for schema in out.values_mut() {
            let ddl_sql = format!(
                "SHOW CREATE TABLE {}.{}",
                escape_doris_ident(&schema.src_db),
                escape_doris_ident(&schema.src_table)
            );
            match tokio::time::timeout(
                self.connect_timeout,
                conn.query_first::<Row, _>(&ddl_sql),
            )
            .await
            {
                Ok(Ok(Some(row))) => {
                    let ddl = mysql_row_str(&row, 1);
                    let (pk, model) = parse_doris_create_table_meta(&ddl);
                    schema.partition_key = pk;
                    schema.table_model = model;
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    debug!(
                        "SHOW CREATE TABLE {}.{} failed: {e}",
                        schema.src_db, schema.src_table
                    );
                }
                Err(_) => {
                    debug!(
                        "SHOW CREATE TABLE {}.{} timed out; replacing connection",
                        schema.src_db, schema.src_table
                    );
                    let stale = conn;
                    disconnect_conn_bg(stale);
                    match self.get_conn().await {
                        Ok(fresh) => conn = fresh,
                        Err(_) => break,
                    }
                }
            }
        }

        Ok(out)
    }

    async fn list_partitions(
        &self,
        src_db: &str,
        src_table: &str,
    ) -> Result<Vec<DorisPartitionMeta>> {
        let mut conn = self.get_conn().await?;
        let sql = format!(
            "SHOW PARTITIONS FROM {}.{}",
            escape_doris_ident(src_db),
            escape_doris_ident(src_table)
        );
        let rows: Vec<Row> = match tokio::time::timeout(self.default_query_timeout, conn.query(&sql))
            .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err(map_mysql_err(
                    &format!("SHOW PARTITIONS FROM {src_db}.{src_table} failed"),
                    e,
                ));
            }
            Err(_) => {
                disconnect_conn_bg(conn);
                return Err(RustSqlError::Timeout(format!(
                    "SHOW PARTITIONS FROM {src_db}.{src_table} timed out"
                )));
            }
        };

        let mut parts = Vec::with_capacity(rows.len());
        for row in &rows {
            let name = mysql_row_by_name(row, "PartitionName");
            if name.is_empty() {
                continue;
            }
            let state = mysql_row_by_name(row, "State");
            if !state.is_empty() && !state.eq_ignore_ascii_case("NORMAL") {
                continue;
            }
            let version = mysql_row_by_name(row, "VisibleVersion")
                .trim()
                .parse::<i64>()
                .unwrap_or(0);
            let version_time = mysql_row_by_name(row, "VisibleVersionTime");
            let pkey_raw = mysql_row_by_name(row, "PartitionKey");
            let range_raw = mysql_row_by_name(row, "Range");
            let (range_lo, range_hi) = if pkey_raw.contains(',') {
                (None, None)
            } else {
                parse_doris_partition_range(&range_raw)
            };
            let row_count_raw = mysql_row_by_name(row, "RowCount");
            let row_count = if !row_count_raw.trim().is_empty() {
                row_count_raw.trim().parse::<u64>().unwrap_or(0)
            } else {
                mysql_row_by_name(row, "Rows")
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(0)
            };
            let data_size_bytes = parse_doris_data_size(&mysql_row_by_name(row, "DataSize"));
            parts.push(DorisPartitionMeta {
                partition_name: name,
                range_lo,
                range_hi,
                visible_version: version,
                visible_version_time: version_time,
                row_count,
                data_size_bytes,
            });
        }
        Ok(parts)
    }

    async fn max_column_value(
        &self,
        src_db: &str,
        src_table: &str,
        col: &str,
    ) -> Result<Option<String>> {
        let sql = format!(
            "SELECT CAST(MAX({}) AS STRING) FROM {}.{}",
            escape_doris_ident(col),
            escape_doris_ident(src_db),
            escape_doris_ident(src_table)
        );
        let out = self.query_rows(&sql, self.default_query_timeout).await?;
        Ok(out
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| match v {
                SqlValue::Null => None,
                SqlValue::Text(s) => Some(s.clone()),
                SqlValue::Integer(n) => Some(n.to_string()),
                SqlValue::Real(f) => Some(f.to_string()),
                SqlValue::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
            }))
    }

    async fn query_rows(&self, sql: &str, timeout: Duration) -> Result<DorisQueryOutput> {
        let mut conn = self.get_conn().await?;
        let secs = timeout.as_secs().max(1);
        let need_set_timeout = secs != self.default_query_timeout_secs;

        let res = tokio::time::timeout(timeout, async {
            if need_set_timeout {
                let _ = conn.query_drop(format!("SET query_timeout = {secs}")).await;
            }
            let mut stream = conn
                .query_iter(sql)
                .await
                .map_err(|e| map_mysql_err("Doris query failed", e))?;
            let cols_meta: Vec<Column> = stream
                .columns()
                .as_ref()
                .map(|c| c.to_vec())
                .unwrap_or_default();
            let columns: Vec<ColumnMeta> = cols_meta
                .iter()
                .map(|c| {
                    let decl = mysql_col_to_sqlite_decl(c);
                    ColumnMeta::new(c.name_str().to_string(), decl)
                })
                .collect();
            let mut rows = Vec::new();
            while let Some(row) = stream
                .next()
                .await
                .map_err(|e| map_mysql_err("Doris row stream error", e))?
            {
                let mut vals = Vec::with_capacity(cols_meta.len());
                for idx in 0..cols_meta.len() {
                    vals.push(mysql_value_to_sql_value(row.as_ref(idx), cols_meta.get(idx)));
                }
                rows.push(vals);
            }
            drop(stream);
            if need_set_timeout {
                let _ = conn
                    .query_drop(format!(
                        "SET query_timeout = {}",
                        self.default_query_timeout_secs
                    ))
                    .await;
            }
            Ok::<DorisQueryOutput, RustSqlError>(DorisQueryOutput { columns, rows })
        })
        .await;

        match res {
            Ok(inner) => inner,
            Err(_) => {
                // Explicitly close the timed-out socket so it never returns desynchronized to the pool.
                disconnect_conn_bg(conn);
                Err(RustSqlError::Timeout(format!(
                    "Doris query timed out after {}s",
                    timeout.as_secs()
                )))
            }
        }
    }

    async fn load_to_parquet_segments(
        &self,
        src_db: &str,
        src_table: &str,
        columns: &[DorisColumnMeta],
        partition: Option<&str>,
        where_clause: Option<&str>,
        out_dir: &Path,
        compression: &str,
        prefer_cos_export: bool,
    ) -> Result<ParquetLoadResult> {
        if columns.is_empty() {
            return Err(RustSqlError::Olap(format!(
                "cannot load {src_db}.{src_table} into L2 Parquet: table has 0 columns"
            )));
        }
        if prefer_cos_export && self.cos_export.enabled {
            match self
                .try_cos_export_to_parquet(
                    src_db,
                    src_table,
                    columns,
                    partition,
                    where_clause,
                    out_dir,
                    compression,
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(e) => {
                    warn!(
                        "Doris COS EXPORT fallback to streaming SELECT for {src_db}.{src_table} ({partition:?}): {e}"
                    );
                }
            }
        }

        // Streaming MySQL SELECT -> RustSQL ZSTD Parquet segments with bounded memory & timeout
        std::fs::create_dir_all(out_dir)?;
        let col_list = columns
            .iter()
            .map(|c| escape_doris_ident(&c.name))
            .collect::<Vec<_>>()
            .join(", ");
        let part_clause = partition
            .map(|p| format!(" PARTITION({})", escape_doris_ident(p)))
            .unwrap_or_default();
        let where_sql = where_clause
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .map(|w| format!(" WHERE {w}"))
            .unwrap_or_default();
        let sql = format!(
            "SELECT {col_list} FROM {}.{}{part_clause}{where_sql}",
            escape_doris_ident(src_db),
            escape_doris_ident(src_table)
        );

        let mut conn = self.get_conn().await?;
        let load_timeout = Duration::from_secs(STREAM_LOAD_TIMEOUT_SECS);
        let default_secs = self.default_query_timeout_secs;

        let res = tokio::time::timeout(load_timeout, async {
            let _ = conn
                .query_drop(format!("SET query_timeout = {STREAM_LOAD_TIMEOUT_SECS}"))
                .await;
            let mut stream = conn
                .query_iter(&sql)
                .await
                .map_err(|e| map_mysql_err("Doris L2 stream query failed", e))?;
            let cols_meta: Vec<Column> = stream
                .columns()
                .as_ref()
                .map(|c| c.to_vec())
                .unwrap_or_default();

            let storage_schema = build_storage_schema(columns);
            let mut segments = Vec::new();
            let mut next_seg_id = 1u64;
            let mut next_rowid = 1i64;
            let mut total_rows = 0u64;
            let mut approx_buf_bytes = 0usize;
            let mut buf: Vec<Vec<SqlValue>> = Vec::with_capacity(STREAM_BATCH_ROWS.min(4096));
            let mut writer = StreamingSegmentWriter::try_new(
                out_dir,
                next_seg_id,
                Arc::clone(&storage_schema),
                compression,
            )?;

            while let Some(row) = stream
                .next()
                .await
                .map_err(|e| map_mysql_err("Doris L2 stream read error", e))?
            {
                let mut vals = Vec::with_capacity(columns.len());
                for idx in 0..columns.len() {
                    let sv = mysql_value_to_sql_value(row.as_ref(idx), cols_meta.get(idx));
                    approx_buf_bytes += match &sv {
                        SqlValue::Text(s) => s.len() + 24,
                        SqlValue::Blob(b) => b.len() + 24,
                        _ => 16,
                    };
                    vals.push(sv);
                }
                buf.push(vals);
                if buf.len() >= STREAM_BATCH_ROWS || approx_buf_bytes >= STREAM_BATCH_MAX_BYTES {
                    let batch =
                        build_arrow_batch_from_sql_rows(&storage_schema, &buf, Some(next_rowid))?;
                    next_rowid += buf.len() as i64;
                    total_rows += buf.len() as u64;
                    buf.clear();
                    approx_buf_bytes = 0;
                    writer.write_batch(&batch)?;
                    if writer.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES {
                        let (meta, path, _) = writer.finish()?;
                        segments.push((meta, path));
                        next_seg_id += 1;
                        writer = StreamingSegmentWriter::try_new(
                            out_dir,
                            next_seg_id,
                            Arc::clone(&storage_schema),
                            compression,
                        )?;
                    }
                }
            }
            drop(stream);
            let _ = conn
                .query_drop(format!("SET query_timeout = {default_secs}"))
                .await;

            if !buf.is_empty() {
                let batch =
                    build_arrow_batch_from_sql_rows(&storage_schema, &buf, Some(next_rowid))?;
                total_rows += buf.len() as u64;
                buf.clear();
                writer.write_batch(&batch)?;
            }
            if writer.row_count() > 0 || segments.is_empty() {
                let (meta, path, _) = writer.finish()?;
                segments.push((meta, path));
            }
            let disk_bytes: u64 = segments
                .iter()
                .map(|(_, p)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .sum();
            Ok::<ParquetLoadResult, RustSqlError>(ParquetLoadResult {
                segments,
                row_count: total_rows,
                disk_bytes,
                used_cos_export: false,
            })
        })
        .await;

        match res {
            Ok(inner) => inner,
            Err(_) => {
                disconnect_conn_bg(conn);
                Err(RustSqlError::Timeout(format!(
                    "Doris L2 stream load for {src_db}.{src_table} timed out after {STREAM_LOAD_TIMEOUT_SECS}s"
                )))
            }
        }
    }
}

/// Format an Arrow cell value consistently with `mysql_value_to_sql_value`, ensuring COS-exported
/// Parquet `Date32`/`Date64`/`Timestamp` columns render as `"YYYY-MM-DD"` / `"YYYY-MM-DD HH:MM:SS[.ffffff]"`
/// instead of raw epoch integers.
fn external_parquet_cell_to_sql(col: &ArrayRef, row: usize) -> SqlValue {
    use datafusion::arrow::array::{
        Date32Array, Date64Array, TimestampMicrosecondArray, TimestampMillisecondArray,
        TimestampNanosecondArray, TimestampSecondArray,
    };
    use datafusion::arrow::datatypes::TimeUnit;

    if col.is_null(row) {
        return SqlValue::Null;
    }
    match col.data_type() {
        DataType::Date32 => {
            if let Some(arr) = col.as_any().downcast_ref::<Date32Array>() {
                let days = arr.value(row);
                let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
                if let Some(d) = epoch.checked_add_signed(chrono::Duration::days(days as i64)) {
                    return SqlValue::Text(d.format("%Y-%m-%d").to_string());
                }
            }
        }
        DataType::Date64 => {
            if let Some(arr) = col.as_any().downcast_ref::<Date64Array>() {
                let ms = arr.value(row);
                if let Some(dt) = chrono::DateTime::from_timestamp_millis(ms) {
                    return SqlValue::Text(dt.naive_utc().format("%Y-%m-%d").to_string());
                }
            }
        }
        DataType::Timestamp(unit, _) => {
            let ndt = match unit {
                TimeUnit::Second => col
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .and_then(|a| chrono::DateTime::from_timestamp(a.value(row), 0))
                    .map(|dt| dt.naive_utc()),
                TimeUnit::Millisecond => col
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .and_then(|a| chrono::DateTime::from_timestamp_millis(a.value(row)))
                    .map(|dt| dt.naive_utc()),
                TimeUnit::Microsecond => col
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .and_then(|a| chrono::DateTime::from_timestamp_micros(a.value(row)))
                    .map(|dt| dt.naive_utc()),
                TimeUnit::Nanosecond => col
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .map(|a| {
                        chrono::DateTime::from_timestamp_nanos(a.value(row)).naive_utc()
                    }),
            };
            if let Some(naive) = ndt {
                let us = naive.and_utc().timestamp_subsec_micros();
                let formatted = if us == 0 {
                    naive.format("%Y-%m-%d %H:%M:%S").to_string()
                } else {
                    format!("{}.{:06}", naive.format("%Y-%m-%d %H:%M:%S"), us)
                };
                return SqlValue::Text(formatted);
            }
        }
        _ => {}
    }
    crate::olap::arrow_value_to_sql(col, row)
}

#[allow(clippy::too_many_arguments)]
fn ingest_external_parquet_into_writer(
    parquet_path: &Path,
    storage_schema: &SchemaRef,
    writer: &mut StreamingSegmentWriter,
    next_rowid: &mut i64,
    total_rows: &mut u64,
    segments: &mut Vec<(SegmentManifestEntry, PathBuf)>,
    next_seg_id: &mut u64,
    out_dir: &Path,
    compression: &str,
) -> Result<()> {
    use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    let file = std::fs::File::open(parquet_path)?;
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(|e| RustSqlError::Olap(format!("open exported parquet: {e}")))?
        .with_batch_size(STREAM_BATCH_ROWS)
        .build()
        .map_err(|e| RustSqlError::Olap(format!("build parquet reader: {e}")))?;

    for batch_res in reader {
        let raw_batch = batch_res
            .map_err(|e| RustSqlError::Olap(format!("read exported parquet batch: {e}")))?;
        let n = raw_batch.num_rows();
        if n == 0 {
            continue;
        }
        let mut rows = Vec::with_capacity(n);
        for r in 0..n {
            let mut row = Vec::with_capacity(raw_batch.num_columns());
            for c in 0..raw_batch.num_columns() {
                row.push(external_parquet_cell_to_sql(raw_batch.column(c), r));
            }
            rows.push(row);
        }
        let aligned =
            build_arrow_batch_from_sql_rows(storage_schema, &rows, Some(*next_rowid))?;
        *next_rowid += n as i64;
        *total_rows += n as u64;
        writer.write_batch(&aligned)?;
        if writer.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES {
            let finished = std::mem::replace(
                writer,
                StreamingSegmentWriter::try_new(
                    out_dir,
                    *next_seg_id + 1,
                    Arc::clone(storage_schema),
                    compression,
                )?,
            );
            let (meta, path, _) = finished.finish()?;
            segments.push((meta, path));
            *next_seg_id += 1;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal zero-extra-dependency S3 / Tencent COS SigV4 GET / DELETE client
// ---------------------------------------------------------------------------

type HmacSha256 = Hmac<Sha256>;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn extract_s3_object_key(file_url: &str, bucket: &str) -> String {
    let trimmed = file_url.trim();
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        let prefix = format!("{}/", bucket.trim_matches('/'));
        return rest
            .strip_prefix(&prefix)
            .unwrap_or(rest)
            .trim_start_matches('/')
            .to_string();
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let path = parsed.path().trim_start_matches('/');
        let b_prefix = format!("{}/", bucket.trim_matches('/'));
        return path.strip_prefix(&b_prefix).unwrap_or(path).to_string();
    }
    trimmed.trim_start_matches('/').to_string()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_s3_sigv4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    region: &str,
    ak: &str,
    sk: &str,
    amz_date: &str,
    date_stamp: &str,
) -> String {
    let payload_hash = sha256_hex(b"");
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{sk}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "{method} {canonical_uri} HTTP/1.1\r\n\
         Host: {host}\r\n\
         x-amz-date: {amz_date}\r\n\
         x-amz-content-sha256: {payload_hash}\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={sig}\r\n\
         Connection: close\r\n\r\n"
    )
}

fn uri_encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode_http_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(RustSqlError::Io("malformed chunked HTTP body from COS".to_string()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| RustSqlError::Io(format!("invalid HTTP chunk size '{size_line}'")))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err(RustSqlError::Io("truncated chunked HTTP body from COS".to_string()));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

async fn s3_sigv4_request(
    cfg: &CosExportConfig,
    ak: &str,
    sk: &str,
    method: &str,
    object_key: &str,
) -> Result<Vec<u8>> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    let parsed = url::Url::parse(endpoint)
        .map_err(|e| RustSqlError::Config(format!("invalid cos_export.endpoint: {e}")))?;
    let use_tls = parsed.scheme().eq_ignore_ascii_case("https");
    let ep_host = parsed
        .host_str()
        .ok_or_else(|| RustSqlError::Config("cos_export.endpoint missing host".to_string()))?;
    let default_port = if use_tls { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let bucket = cfg.bucket.trim_matches('/');
    let is_ip_or_local = ep_host.parse::<std::net::IpAddr>().is_ok()
        || ep_host.eq_ignore_ascii_case("localhost");
    // Virtual-hosted style for Tencent COS (`<bucket>.<endpoint_host>`), or path-style for IP/localhost S3 endpoints.
    let (connect_host, host_hdr, canonical_uri) = if is_ip_or_local {
        (
            ep_host.to_string(),
            format!("{ep_host}:{port}"),
            uri_encode_s3_path(&format!("/{bucket}/{}", object_key.trim_start_matches('/'))),
        )
    } else {
        let vhost = if ep_host.starts_with(&format!("{bucket}.")) {
            ep_host.to_string()
        } else {
            format!("{bucket}.{ep_host}")
        };
        let hdr = if port == default_port {
            vhost.clone()
        } else {
            format!("{vhost}:{port}")
        };
        (
            vhost,
            hdr,
            uri_encode_s3_path(&format!("/{}", object_key.trim_start_matches('/'))),
        )
    };
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let req = build_s3_sigv4_headers(
        method,
        &host_hdr,
        &canonical_uri,
        &cfg.region,
        ak,
        sk,
        &amz_date,
        &date_stamp,
    );

    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        TcpStream::connect((connect_host.as_str(), port)),
    )
    .await
    .map_err(|_| RustSqlError::Timeout(format!("COS connect timed out ({connect_host}:{port})")))?
    .map_err(|e| RustSqlError::Io(format!("COS connect failed ({connect_host}:{port}): {e}")))?;

    let io_timeout = Duration::from_secs(COS_HTTP_TIMEOUT_SECS);
    let raw_resp = tokio::time::timeout(io_timeout, async {
        if use_tls {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
            let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| RustSqlError::Config(format!("COS TLS config error: {e}")))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = rustls::pki_types::ServerName::try_from(connect_host.clone())
                .map_err(|e| RustSqlError::Io(format!("COS TLS server name error: {e}")))?;
            let mut tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| RustSqlError::Io(format!("COS TLS handshake error: {e}")))?;
            tls_stream.write_all(req.as_bytes()).await?;
            let mut buf = Vec::new();
            tls_stream.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, RustSqlError>(buf)
        } else {
            let mut s = tcp;
            s.write_all(req.as_bytes()).await?;
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, RustSqlError>(buf)
        }
    })
    .await
    .map_err(|_| {
        RustSqlError::Timeout(format!(
            "COS {method} {canonical_uri} timed out after {COS_HTTP_TIMEOUT_SECS}s"
        ))
    })??;

    let header_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RustSqlError::Io("malformed HTTP response from COS".to_string()))?;
    let header_str = String::from_utf8_lossy(&raw_resp[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(RustSqlError::Io(format!(
            "COS {method} {canonical_uri} failed with HTTP {status_code}: {status_line}"
        )));
    }
    let is_chunked = header_str.lines().any(|line| {
        let low = line.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let raw_body = &raw_resp[header_end + 4..];
    if is_chunked {
        decode_http_chunked_body(raw_body)
    } else {
        Ok(raw_body.to_vec())
    }
}

async fn s3_sigv4_get_object(
    cfg: &CosExportConfig,
    ak: &str,
    sk: &str,
    object_key: &str,
) -> Result<Vec<u8>> {
    s3_sigv4_request(cfg, ak, sk, "GET", object_key).await
}

async fn s3_sigv4_delete_object(
    cfg: &CosExportConfig,
    ak: &str,
    sk: &str,
    object_key: &str,
) -> Result<Vec<u8>> {
    s3_sigv4_request(cfg, ak, sk, "DELETE", object_key).await
}

// ---------------------------------------------------------------------------
// MySQL wire value conversion helpers
// ---------------------------------------------------------------------------

fn mysql_row_str(row: &Row, idx: usize) -> String {
    match row.as_ref(idx) {
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(Value::Int(n)) => n.to_string(),
        Some(Value::UInt(u)) => u.to_string(),
        Some(Value::Float(f)) => f.to_string(),
        Some(Value::Double(d)) => d.to_string(),
        Some(Value::Date(y, m, d, hh, mm, ss, us)) => {
            if *hh == 0 && *mm == 0 && *ss == 0 && *us == 0 {
                format!("{y:04}-{m:02}-{d:02}")
            } else if *us == 0 {
                format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
            } else {
                format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{us:06}")
            }
        }
        Some(Value::Time(neg, days, hh, mm, ss, us)) => {
            let total_h = (*days as u64) * 24 + (*hh as u64);
            let sign = if *neg { "-" } else { "" };
            if *us == 0 {
                format!("{sign}{total_h:02}:{mm:02}:{ss:02}")
            } else {
                format!("{sign}{total_h:02}:{mm:02}:{ss:02}.{us:06}")
            }
        }
        _ => String::new(),
    }
}

fn mysql_row_by_name(row: &Row, col_name: &str) -> String {
    row.columns_ref()
        .iter()
        .position(|c| c.name_str().eq_ignore_ascii_case(col_name))
        .map(|i| mysql_row_str(row, i))
        .unwrap_or_default()
}

fn mysql_col_to_sqlite_decl(col: &Column) -> std::borrow::Cow<'static, str> {
    match col.column_type() {
        ColumnType::MYSQL_TYPE_TINY
        | ColumnType::MYSQL_TYPE_SHORT
        | ColumnType::MYSQL_TYPE_INT24
        | ColumnType::MYSQL_TYPE_LONG
        | ColumnType::MYSQL_TYPE_LONGLONG
        | ColumnType::MYSQL_TYPE_YEAR
        | ColumnType::MYSQL_TYPE_BIT => std::borrow::Cow::Borrowed("INTEGER"),
        ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE => {
            std::borrow::Cow::Borrowed("REAL")
        }
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => {
            let scale = col.decimals().min(38);
            std::borrow::Cow::Owned(format!("DECIMAL(38,{scale})"))
        }
        ColumnType::MYSQL_TYPE_BLOB
        | ColumnType::MYSQL_TYPE_TINY_BLOB
        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
        | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_STRING
        | ColumnType::MYSQL_TYPE_VAR_STRING
            if col.character_set() == 63 =>
        {
            std::borrow::Cow::Borrowed("BLOB")
        }
        _ => std::borrow::Cow::Borrowed("TEXT"),
    }
}

pub(crate) fn mysql_value_to_sql_value(val: Option<&Value>, col: Option<&Column>) -> SqlValue {
    let ct = col.map(|c| c.column_type());
    let is_unsigned = col.is_some_and(|c| c.flags().contains(ColumnFlags::UNSIGNED_FLAG));
    let is_binary = col.is_some_and(|c| c.character_set() == 63);
    match val {
        None | Some(Value::NULL) => SqlValue::Null,
        Some(Value::Int(i)) => SqlValue::Integer(*i),
        Some(Value::UInt(u)) => match i64::try_from(*u) {
            Ok(i) => SqlValue::Integer(i),
            Err(_) => SqlValue::Text(u.to_string()),
        },
        Some(Value::Float(f)) => SqlValue::Real(*f as f64),
        Some(Value::Double(d)) => SqlValue::Real(*d),
        Some(Value::Bytes(b)) => {
            if let Some(t) = ct {
                match t {
                    ColumnType::MYSQL_TYPE_TINY
                    | ColumnType::MYSQL_TYPE_SHORT
                    | ColumnType::MYSQL_TYPE_INT24
                    | ColumnType::MYSQL_TYPE_LONG
                    | ColumnType::MYSQL_TYPE_LONGLONG
                    | ColumnType::MYSQL_TYPE_YEAR => {
                        if let Ok(s) = std::str::from_utf8(b) {
                            let tr = s.trim();
                            if !is_unsigned
                                && let Ok(i) = tr.parse::<i64>()
                            {
                                return SqlValue::Integer(i);
                            }
                            if let Ok(u) = tr.parse::<u64>() {
                                return match i64::try_from(u) {
                                    Ok(i) => SqlValue::Integer(i),
                                    Err(_) => SqlValue::Text(u.to_string()),
                                };
                            }
                        }
                    }
                    ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE => {
                        if let Ok(s) = std::str::from_utf8(b)
                            && let Ok(f) = s.trim().parse::<f64>()
                        {
                            return SqlValue::Real(f);
                        }
                    }
                    ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => {
                        // Preserve exact ASCII fixed-point decimal string (up to 38 digits, exact scale)
                        if let Ok(s) = std::str::from_utf8(b) {
                            return SqlValue::Text(s.trim().to_string());
                        }
                    }
                    ColumnType::MYSQL_TYPE_BIT => {
                        if b.len() <= 8 {
                            let mut acc = 0u64;
                            for &byte in b {
                                acc = (acc << 8) | (byte as u64);
                            }
                            if let Ok(i) = i64::try_from(acc) {
                                return SqlValue::Integer(i);
                            }
                        }
                    }
                    ColumnType::MYSQL_TYPE_BLOB
                    | ColumnType::MYSQL_TYPE_TINY_BLOB
                    | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
                    | ColumnType::MYSQL_TYPE_LONG_BLOB
                    | ColumnType::MYSQL_TYPE_STRING
                    | ColumnType::MYSQL_TYPE_VAR_STRING
                        if is_binary =>
                    {
                        return SqlValue::Blob(b.clone());
                    }
                    _ => {}
                }
            }
            match std::str::from_utf8(b) {
                Ok(s) => SqlValue::Text(s.to_string()),
                Err(_) => SqlValue::Blob(b.clone()),
            }
        }
        Some(Value::Date(y, m, d, hh, mm, ss, us)) => {
            let date_only = matches!(
                ct,
                Some(ColumnType::MYSQL_TYPE_DATE | ColumnType::MYSQL_TYPE_NEWDATE)
            );
            let dt_col = matches!(
                ct,
                Some(
                    ColumnType::MYSQL_TYPE_DATETIME
                        | ColumnType::MYSQL_TYPE_DATETIME2
                        | ColumnType::MYSQL_TYPE_TIMESTAMP
                        | ColumnType::MYSQL_TYPE_TIMESTAMP2
                )
            );
            if date_only || (!dt_col && *hh == 0 && *mm == 0 && *ss == 0 && *us == 0) {
                SqlValue::Text(format!("{y:04}-{m:02}-{d:02}"))
            } else if *us == 0 {
                SqlValue::Text(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"))
            } else {
                SqlValue::Text(format!(
                    "{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{us:06}"
                ))
            }
        }
        Some(Value::Time(neg, days, hh, mm, ss, us)) => {
            let total_h = (*days as u64) * 24 + (*hh as u64);
            let sign = if *neg { "-" } else { "" };
            if *us == 0 {
                SqlValue::Text(format!("{sign}{total_h:02}:{mm:02}:{ss:02}"))
            } else {
                SqlValue::Text(format!("{sign}{total_h:02}:{mm:02}:{ss:02}.{us:06}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_doris_data_sizes_ranges_and_create_table_ddl() {
        assert_eq!(parse_doris_data_size("0.000 "), 0);
        assert_eq!(parse_doris_data_size("512 B"), 512);
        assert_eq!(parse_doris_data_size("2 KB"), 2048);
        assert_eq!(parse_doris_data_size("1.5 MB"), (1.5 * 1024.0 * 1024.0) as u64);
        assert_eq!(
            parse_doris_data_size("9.742 GB"),
            (9.742 * 1024.0 * 1024.0 * 1024.0) as u64
        );
        assert_eq!(
            parse_doris_data_size("1 TB"),
            1024u64 * 1024 * 1024 * 1024
        );

        let (lo, hi) = parse_doris_partition_range(
            "[types: [DATEV2]; keys: [2026-12-01]; ..types: [DATEV2]; keys: [2027-01-01]; )",
        );
        assert_eq!(lo.as_deref(), Some("2026-12-01"));
        assert_eq!(hi.as_deref(), Some("2027-01-01"));

        let (lo2, hi2) = parse_doris_partition_range(
            "[types: [DATEV2]; keys: [MINVALUE]; ..types: [DATEV2]; keys: [MAXVALUE]; )",
        );
        assert!(lo2.is_none());
        assert!(hi2.is_none());
        assert_eq!(parse_doris_partition_range(""), (None, None));

        let ddl = "CREATE TABLE `dwd_orders` (\n  `dt` date,\n  `id` bigint\n) ENGINE=OLAP\nUNIQUE KEY(`dt`, `id`)\nPARTITION BY RANGE(`dt`) ()";
        let (pk, model) = parse_doris_create_table_meta(ddl);
        assert_eq!(pk.as_deref(), Some("dt"));
        assert_eq!(model.as_deref(), Some("UNIQUE"));

        let dup_ddl = "CREATE TABLE `dwd_customer_df` (`id` bigint) DUPLICATE KEY(`id`)";
        let (pk2, model2) = parse_doris_create_table_meta(dup_ddl);
        assert!(pk2.is_none());
        assert_eq!(model2.as_deref(), Some("DUPLICATE"));
    }

    #[test]
    fn quotes_strings_extracts_s3_keys_and_signs_sigv4() {
        assert_eq!(quote_doris_string("a'b\\c\n"), "'a\\'b\\\\c\\n'");
        assert_eq!(escape_doris_ident("a`b"), "`a``b`");
        assert_eq!(
            extract_s3_object_key("s3://mybucket/doris-cache/p1/part_0.parquet", "mybucket"),
            "doris-cache/p1/part_0.parquet"
        );
        assert_eq!(
            extract_s3_object_key(
                "https://mybucket.cos.ap-shanghai.myqcloud.com/doris-cache/p1.parquet",
                "mybucket"
            ),
            "doris-cache/p1.parquet"
        );
        let req = build_s3_sigv4_headers(
            "GET",
            "mybucket.cos.ap-shanghai.myqcloud.com",
            "/doris-cache/p1.parquet",
            "ap-shanghai",
            "AKID123",
            "SECRET456",
            "20261226T100000Z",
            "20261226",
        );
        assert!(req.starts_with("GET /doris-cache/p1.parquet HTTP/1.1\r\n"));
        assert!(req.contains("AWS4-HMAC-SHA256 Credential=AKID123/20261226/ap-shanghai/s3/aws4_request"));
        assert!(req.contains("Signature="));
    }

    #[test]
    fn converts_mysql_values_and_writes_parquet_segments() {
        assert_eq!(mysql_value_to_sql_value(None, None), SqlValue::Null);
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Int(42)), None),
            SqlValue::Integer(42)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Double(3.5)), None),
            SqlValue::Real(3.5)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Date(2026, 12, 26, 0, 0, 0, 0)), None),
            SqlValue::Text("2026-12-26".to_string())
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Date(2026, 12, 26, 14, 5, 9, 0)), None),
            SqlValue::Text("2026-12-26 14:05:09".to_string())
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Time(true, 1, 2, 3, 4, 0)), None),
            SqlValue::Text("-26:03:04".to_string())
        );

        let cols = vec![
            DorisColumnMeta {
                name: "id".to_string(),
                doris_data_type: "bigint".to_string(),
                doris_column_type: "bigint".to_string(),
                nullable: false,
                is_key: true,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "amt".to_string(),
                doris_data_type: "double".to_string(),
                doris_column_type: "double".to_string(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "dt".to_string(),
                doris_data_type: "date".to_string(),
                doris_column_type: "date".to_string(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
        ];
        let rows = vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Real(99.5),
                SqlValue::Text("2026-12-26".to_string()),
            ],
            vec![
                SqlValue::Integer(2),
                SqlValue::Null,
                SqlValue::Text("2026-12-26".to_string()),
            ],
        ];
        let tmp = tempfile::tempdir().unwrap();
        let res = write_rows_to_parquet_segments(&cols, &rows, tmp.path(), "zstd").unwrap();
        assert_eq!(res.row_count, 2);
        assert_eq!(res.segments.len(), 1);
        assert!(res.disk_bytes > 0);
        assert!(res.segments[0].1.exists());

        // Exercise type coercions (Real->Int64, Text->Int64, Int->Float64, Binary, Int->Utf8)
        let rich_cols = vec![
            DorisColumnMeta {
                name: "i".into(),
                doris_data_type: "bigint".into(),
                doris_column_type: "bigint".into(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "f".into(),
                doris_data_type: "double".into(),
                doris_column_type: "double".into(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "b".into(),
                doris_data_type: "varbinary".into(),
                doris_column_type: "varbinary".into(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "s".into(),
                doris_data_type: "varchar".into(),
                doris_column_type: "varchar".into(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
        ];
        let rich_rows = vec![
            vec![
                SqlValue::Real(12.8),
                SqlValue::Integer(5),
                SqlValue::Blob(vec![1, 2, 3]),
                SqlValue::Integer(99),
            ],
            vec![
                SqlValue::Text("42".into()),
                SqlValue::Text("3.14".into()),
                SqlValue::Text("raw".into()),
                SqlValue::Real(1.5),
            ],
            vec![
                SqlValue::Text("bad".into()),
                SqlValue::Text("bad".into()),
                SqlValue::Null,
                SqlValue::Blob(b"hi".to_vec()),
            ],
        ];
        let storage = build_storage_schema(&rich_cols);
        let batch = build_arrow_batch_from_sql_rows(&storage, &rich_rows, Some(1)).unwrap();
        assert_eq!(batch.num_rows(), 3);

        // Additional MySQL wire value conversions & DDL model parsing
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Int(-7)), None),
            SqlValue::Integer(-7)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::UInt(88)), None),
            SqlValue::Integer(88)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::UInt(u64::MAX)), None),
            SqlValue::Text(u64::MAX.to_string())
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Float(2.5)), None),
            SqlValue::Real(2.5)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::Double(7.25)), None),
            SqlValue::Real(7.25)
        );
        assert_eq!(
            mysql_value_to_sql_value(Some(&Value::NULL), None),
            SqlValue::Null
        );
        assert_eq!(
            parse_doris_create_table_meta("CREATE TABLE t (a INT) AGGREGATE KEY(`a`)"),
            (None, Some("AGGREGATE".into()))
        );
        assert_eq!(
            parse_doris_create_table_meta("CREATE TABLE t (a INT) UNIQUE KEY(`a`)"),
            (None, Some("UNIQUE".into()))
        );
    }

    #[tokio::test]
    async fn s3_sigv4_http_get_delete_and_stream_parquet_repack_work() {
        // Produce a valid source Parquet file first
        let src_dir = tempfile::tempdir().unwrap();
        let cols = vec![
            DorisColumnMeta {
                name: "id".into(),
                doris_data_type: "bigint".into(),
                doris_column_type: "bigint".into(),
                nullable: false,
                is_key: true,
                comment: String::new(),
                column_default: None,
            },
            DorisColumnMeta {
                name: "name".into(),
                doris_data_type: "varchar".into(),
                doris_column_type: "varchar".into(),
                nullable: true,
                is_key: false,
                comment: String::new(),
                column_default: None,
            },
        ];
        let src_schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, true),
            Field::new("name", DataType::Utf8, true),
        ]));
        let raw_batch = build_arrow_batch_from_sql_rows(
            &src_schema,
            &[
                vec![SqlValue::Integer(1), SqlValue::Text("alpha".into())],
                vec![SqlValue::Integer(2), SqlValue::Text("beta".into())],
            ],
            None,
        )
        .unwrap();
        let pq_path = src_dir.path().join("export_0.parquet");
        {
            let file = std::fs::File::create(&pq_path).unwrap();
            let mut w =
                datafusion::parquet::arrow::ArrowWriter::try_new(file, src_schema, None).unwrap();
            w.write(&raw_batch).unwrap();
            w.close().unwrap();
        }
        let pq_bytes = Arc::new(std::fs::read(&pq_path).unwrap());

        // Start a minimal local HTTP/1.1 mock S3/COS endpoint serving GET (200), DELETE (204), and 404
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bytes_srv = Arc::clone(&pq_bytes);
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0u8; 4096];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first = req_str.lines().next().unwrap_or("");
                if first.starts_with("GET ") && first.contains("part_0.parquet") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes_srv.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&bytes_srv).await;
                } else if first.starts_with("DELETE ") {
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nmissing")
                        .await;
                }
                let _ = s.shutdown().await;
            }
        });

        let cos_cfg = CosExportConfig {
            enabled: true,
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            region: "ap-shanghai".into(),
            bucket: "test-bucket".into(),
            prefix: "exports".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        };

        let got = s3_sigv4_get_object(&cos_cfg, "ak", "sk", "exports/part_0.parquet")
            .await
            .unwrap();
        assert_eq!(got, *pq_bytes);

        let dl_dir = tempfile::tempdir().unwrap();
        let dl_file = dl_dir.path().join("dl.parquet");
        std::fs::write(&dl_file, &got).unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let storage_schema = build_storage_schema(&cols);
        let mut writer =
            StreamingSegmentWriter::try_new(out_dir.path(), 1, Arc::clone(&storage_schema), "zstd")
                .unwrap();
        let mut next_seg_id = 1u64;
        let mut next_rowid = 1i64;
        let mut total_rows = 0u64;
        let mut segments = Vec::new();
        ingest_external_parquet_into_writer(
            &dl_file,
            &storage_schema,
            &mut writer,
            &mut next_rowid,
            &mut total_rows,
            &mut segments,
            &mut next_seg_id,
            out_dir.path(),
            "zstd",
        )
        .unwrap();
        let (meta, seg_path, _) = writer.finish().unwrap();
        segments.push((meta, seg_path));
        assert_eq!(total_rows, 2);
        assert_eq!(segments.len(), 1);

        // DELETE succeeds (204) and missing key errors cleanly (404)
        s3_sigv4_delete_object(&cos_cfg, "ak", "sk", "exports/part_0.parquet")
            .await
            .unwrap();
        assert!(
            s3_sigv4_get_object(&cos_cfg, "ak", "sk", "exports/missing.parquet")
                .await
                .is_err()
        );
        let _ = srv.await;
    }

    #[test]
    fn parses_auto_partition_rejects_views_list_and_multi_col_and_formats_parquet_dates() {
        // AUTO PARTITION BY RANGE (date_trunc(dt, 'day'))
        let auto_ddl = "CREATE TABLE `t_auto` (`dt` DATEV2, `v` INT) \
                        DUPLICATE KEY(`dt`) \
                        AUTO PARTITION BY RANGE (date_trunc(`dt`, 'day')) ()";
        let (part_key, model) = parse_doris_create_table_meta(auto_ddl);
        assert_eq!(part_key.as_deref(), Some("dt"));
        assert_eq!(model.as_deref(), Some("DUPLICATE"));

        // Reject VIEWs -> conservatively returns (None, None)
        assert_eq!(
            parse_doris_create_table_meta("CREATE VIEW `v_test` AS SELECT 1"),
            (None, None)
        );

        // Multi-column range / LIST partitioning treated conservatively as None (no bad pruning)
        let (list_key, _) = parse_doris_create_table_meta(
            "CREATE TABLE `t_list` (`city` VARCHAR(20)) PARTITION BY LIST (`city`) ()",
        );
        assert!(list_key.is_none());

        let (multi_key, _) = parse_doris_create_table_meta(
            "CREATE TABLE `t_multi` (`dt` DATE, `k` INT) PARTITION BY RANGE (`dt`, `k`) ()",
        );
        assert!(multi_key.is_none());

        // Data size parser handles no-space and binary IEC units
        assert_eq!(parse_doris_data_size("100KB"), 100 * 1024);
        assert_eq!(parse_doris_data_size("2MiB"), 2 * 1024 * 1024);
        assert_eq!(parse_doris_data_size("512B"), 512);

        // Parquet Date32 & TimestampMicrosecond format cleanly as ISO date/datetime strings
        let d_arr: ArrayRef = Arc::new(datafusion::arrow::array::Date32Array::from(vec![Some(
            20_089,
        )])); // 2025-01-01
        assert_eq!(
            external_parquet_cell_to_sql(&d_arr, 0),
            SqlValue::Text("2025-01-01".into())
        );
        let ts_arr: ArrayRef = Arc::new(
            datafusion::arrow::array::TimestampMicrosecondArray::from(vec![Some(
                1_735_689_600_123_456i64, // 2025-01-01 00:00:00.123456 UTC
            )]),
        );
        assert_eq!(
            external_parquet_cell_to_sql(&ts_arr, 0),
            SqlValue::Text("2025-01-01 00:00:00.123456".into())
        );
    }

    #[test]
    fn parses_decimal128_strings_and_builds_exact_decimal_arrow_batches() {
        assert_eq!(parse_decimal128_str("12.50", 2), Some(1250));
        assert_eq!(parse_decimal128_str("-0.05", 2), Some(-5));
        assert_eq!(parse_decimal128_str(" +42 ", 2), Some(4200));
        assert_eq!(parse_decimal128_str("1.2345", 2), Some(123));
        assert_eq!(parse_decimal128_str("1.236", 2), Some(124));
        assert_eq!(parse_decimal128_str("-1.236", 2), Some(-124));
        assert_eq!(parse_decimal128_str("99999999999999999999.99", 2), Some(9_999_999_999_999_999_999_999));
        assert_eq!(parse_decimal128_str("", 2), None);
        assert_eq!(parse_decimal128_str("abc", 2), None);
        assert_eq!(parse_decimal128_str("1.2.3", 2), None);

        let schema = Arc::new(Schema::new(vec![
            Field::new("amt", DataType::Decimal128(18, 2), true),
        ]));
        let rows = vec![
            vec![SqlValue::Text("123456789012345.67".into())],
            vec![SqlValue::Integer(5)],
            vec![SqlValue::Real(-3.25)],
            vec![SqlValue::Null],
        ];
        let batch = build_arrow_batch_from_sql_rows(&schema, &rows, None).unwrap();
        assert_eq!(batch.num_rows(), 4);
        assert_eq!(
            crate::olap::context::arrow_value_to_sql(batch.column(0), 0),
            SqlValue::Text("123456789012345.67".into())
        );
        assert_eq!(
            crate::olap::context::arrow_value_to_sql(batch.column(0), 1),
            SqlValue::Text("5.00".into())
        );
        assert_eq!(
            crate::olap::context::arrow_value_to_sql(batch.column(0), 2),
            SqlValue::Text("-3.25".into())
        );
        assert_eq!(
            crate::olap::context::arrow_value_to_sql(batch.column(0), 3),
            SqlValue::Null
        );

        // decode_http_chunked_body valid, chunk extension, and malformed/truncated errors
        let chunked = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_http_chunked_body(chunked).unwrap(), b"hello world");
        assert!(decode_http_chunked_body(b"no-crlf").is_err());
        assert!(decode_http_chunked_body(b"zz\r\nab").is_err());
        assert!(decode_http_chunked_body(b"a\r\nshort").is_err());

        // external_parquet_cell_to_sql across Date64 & Timestamp(Second/Millisecond/Nanosecond)
        use datafusion::arrow::array::{
            Date64Array, TimestampMillisecondArray, TimestampNanosecondArray, TimestampSecondArray,
        };
        let d64: ArrayRef = Arc::new(Date64Array::from(vec![Some(1_735_689_600_000i64)]));
        assert_eq!(external_parquet_cell_to_sql(&d64, 0), SqlValue::Text("2025-01-01".into()));
        let ts_s: ArrayRef = Arc::new(TimestampSecondArray::from(vec![Some(1_735_689_600i64)]));
        assert_eq!(external_parquet_cell_to_sql(&ts_s, 0), SqlValue::Text("2025-01-01 00:00:00".into()));
        let ts_ms: ArrayRef = Arc::new(TimestampMillisecondArray::from(vec![Some(1_735_689_600_500i64)]));
        assert_eq!(external_parquet_cell_to_sql(&ts_ms, 0), SqlValue::Text("2025-01-01 00:00:00.500000".into()));
        let ts_ns: ArrayRef = Arc::new(TimestampNanosecondArray::from(vec![Some(1_735_689_600_000_001_000i64)]));
        assert_eq!(external_parquet_cell_to_sql(&ts_ns, 0), SqlValue::Text("2025-01-01 00:00:00.000001".into()));

        // parse_decimal128_str negative scale & scale_i128 edge cases
        assert_eq!(parse_decimal128_str("1200", -2), Some(12));
        assert_eq!(parse_decimal128_str("-0.004", 2), Some(0));
        assert_eq!(scale_i128(5, 2), Some(500));
        assert_eq!(scale_i128(500, -2), Some(5));
    }
}
