mod stage;
mod store;

pub use stage::{StageMark, TxCdcStage};
pub use store::{CdcBinlog, CdcBinlogMetrics, PreparedTxAppend};

use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rusqlite::types::ValueRef;
use rustsql_common::{CdcEvent, CdcOp, Result, RustSqlError, SqlValue};
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_CDC_FETCH_LIMIT: u32 = 10_000;
pub const MAX_CDC_WAIT_MS: u32 = 30_000;
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_SEGMENT_EVENTS: u64 = 100_000;
pub const MAX_MEM_STAGE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) const SEGMENT_MAGIC: &[u8; 8] = b"RSCDC01\0";
pub(crate) const OP_INSERT: u8 = 1;
pub(crate) const OP_UPDATE: u8 = 2;
pub(crate) const OP_DELETE: u8 = 3;
pub(crate) const OP_DDL: u8 = 4;

/// Cached physical column metadata for a table so CDC write hot paths avoid
/// per-row `Vec<String>` cloning and repeated `serde_json::to_string` serialization.
#[derive(Debug, Clone)]
pub struct CachedTableColumns {
    pub names: Arc<[String]>,
    pub json: Arc<str>,
}

pub type CdcColumnCache = HashMap<String, CachedTableColumns>;

/// Fast IEEE 802.3 CRC32 (zero external dependencies) for binlog frame integrity.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
};

#[inline]
pub(crate) fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    crc = !crc;
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[inline]
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_update(0, bytes)
}

pub(crate) fn op_to_byte(op: CdcOp) -> u8 {
    match op {
        CdcOp::Insert => OP_INSERT,
        CdcOp::Update => OP_UPDATE,
        CdcOp::Delete => OP_DELETE,
        CdcOp::Ddl => OP_DDL,
    }
}

pub(crate) fn byte_to_op(b: u8) -> Result<CdcOp> {
    match b {
        OP_INSERT => Ok(CdcOp::Insert),
        OP_UPDATE => Ok(CdcOp::Update),
        OP_DELETE => Ok(CdcOp::Delete),
        OP_DDL => Ok(CdcOp::Ddl),
        other => Err(RustSqlError::Internal(format!(
            "corrupt CDC binlog frame: unknown op tag {other}"
        ))),
    }
}

/// Compact lossless binary encoding for a row's `SqlValue` slice.
pub fn encode_sql_values(vals: &[SqlValue]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + vals.len() * 9);
    encode_sql_values_into(vals, &mut out);
    out
}

/// Encode `vals` into a caller-owned reusable scratch buffer to avoid per-row allocations.
pub fn encode_sql_values_into(vals: &[SqlValue], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(4 + vals.len() * 9);
    out.extend_from_slice(&(vals.len() as u32).to_be_bytes());
    for v in vals {
        match v {
            SqlValue::Null => out.push(0),
            SqlValue::Integer(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_be_bytes());
            }
            SqlValue::Real(f) => {
                out.push(2);
                out.extend_from_slice(&f.to_be_bytes());
            }
            SqlValue::Text(s) => {
                out.push(3);
                out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            SqlValue::Blob(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
    }
}

/// Encode a single SQLite `ValueRef` directly into our compact binary format without
/// allocating intermediate `SqlValue` / `String` / `Vec<u8>` objects.
#[inline]
fn encode_value_ref(v: ValueRef<'_>, out: &mut Vec<u8>) {
    match v {
        ValueRef::Null => out.push(0),
        ValueRef::Integer(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_be_bytes());
        }
        ValueRef::Real(f) => {
            out.push(2);
            out.extend_from_slice(&f.to_be_bytes());
        }
        ValueRef::Text(bytes) => {
            out.push(3);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        ValueRef::Blob(bytes) => {
            out.push(4);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
    }
}

/// Encode row images straight from SQLite's `PreUpdateCase` accessors into reusable buffers
/// (`before_buf`, `after_buf`) with zero intermediate `Vec<SqlValue>` heap allocations.
pub fn encode_preupdate_case(
    case: &PreUpdateCase,
    before_buf: &mut Vec<u8>,
    after_buf: &mut Vec<u8>,
) -> (CdcOp, i64, i64, usize, bool, bool) {
    match case {
        PreUpdateCase::Insert(acc) => {
            let count = acc.get_column_count().max(0);
            after_buf.clear();
            after_buf.reserve(4 + (count as usize) * 9);
            after_buf.extend_from_slice(&(count as u32).to_be_bytes());
            for i in 0..count {
                match acc.get_new_column_value(i) {
                    Ok(vr) => encode_value_ref(vr, after_buf),
                    Err(_) => after_buf.push(0),
                }
            }
            (
                CdcOp::Insert,
                acc.get_new_row_id(),
                0,
                count as usize,
                false,
                true,
            )
        }
        PreUpdateCase::Update {
            old_value_accessor,
            new_value_accessor,
        } => {
            let old_cnt = old_value_accessor.get_column_count().max(0);
            before_buf.clear();
            before_buf.reserve(4 + (old_cnt as usize) * 9);
            before_buf.extend_from_slice(&(old_cnt as u32).to_be_bytes());
            for i in 0..old_cnt {
                match old_value_accessor.get_old_column_value(i) {
                    Ok(vr) => encode_value_ref(vr, before_buf),
                    Err(_) => before_buf.push(0),
                }
            }
            let new_cnt = new_value_accessor.get_column_count().max(0);
            after_buf.clear();
            after_buf.reserve(4 + (new_cnt as usize) * 9);
            after_buf.extend_from_slice(&(new_cnt as u32).to_be_bytes());
            for i in 0..new_cnt {
                match new_value_accessor.get_new_column_value(i) {
                    Ok(vr) => encode_value_ref(vr, after_buf),
                    Err(_) => after_buf.push(0),
                }
            }
            (
                CdcOp::Update,
                new_value_accessor.get_new_row_id(),
                old_value_accessor.get_old_row_id(),
                new_cnt as usize,
                true,
                true,
            )
        }
        PreUpdateCase::Delete(acc) => {
            let old_cnt = acc.get_column_count().max(0);
            before_buf.clear();
            before_buf.reserve(4 + (old_cnt as usize) * 9);
            before_buf.extend_from_slice(&(old_cnt as u32).to_be_bytes());
            for i in 0..old_cnt {
                match acc.get_old_column_value(i) {
                    Ok(vr) => encode_value_ref(vr, before_buf),
                    Err(_) => before_buf.push(0),
                }
            }
            (
                CdcOp::Delete,
                0,
                acc.get_old_row_id(),
                old_cnt as usize,
                true,
                false,
            )
        }
        _ => (CdcOp::Insert, 0, 0, 0, false, false),
    }
}

/// Decode a compact binary `SqlValue` slice previously written by `encode_sql_values`.
pub fn decode_sql_values(data: &[u8]) -> Result<Vec<SqlValue>> {
    if data.len() < 4 {
        return Err(RustSqlError::Internal(
            "corrupt CDC row blob: truncated count".to_string(),
        ));
    }
    let count = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut pos = 4usize;
    if count > data.len().saturating_sub(pos) {
        return Err(RustSqlError::Internal(format!(
            "corrupt CDC row blob: column count {count} exceeds payload"
        )));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= data.len() {
            return Err(RustSqlError::Internal(
                "corrupt CDC row blob: unexpected EOF reading tag".to_string(),
            ));
        }
        let tag = data[pos];
        pos += 1;
        match tag {
            0 => out.push(SqlValue::Null),
            1 => {
                if pos + 8 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated integer".to_string(),
                    ));
                }
                let n = i64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(SqlValue::Integer(n));
            }
            2 => {
                if pos + 8 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated real".to_string(),
                    ));
                }
                let f = f64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(SqlValue::Real(f));
            }
            3 => {
                if pos + 4 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated text length".to_string(),
                    ));
                }
                let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated text bytes".to_string(),
                    ));
                }
                let s = String::from_utf8(data[pos..pos + len].to_vec()).map_err(|e| {
                    RustSqlError::Internal(format!("corrupt CDC row blob: invalid UTF-8: {e}"))
                })?;
                pos += len;
                out.push(SqlValue::Text(s));
            }
            4 => {
                if pos + 4 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated blob length".to_string(),
                    ));
                }
                let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated blob bytes".to_string(),
                    ));
                }
                out.push(SqlValue::Blob(data[pos..pos + len].to_vec()));
                pos += len;
            }
            other => {
                return Err(RustSqlError::Internal(format!(
                    "corrupt CDC row blob: unknown value tag {other}"
                )));
            }
        }
    }
    Ok(out)
}

/// Encode a single staged event payload (everything except `event_id`, `committed_seq`, `ts_ms`)
/// into `out`. Used both by `TxCdcStage` and directly copied verbatim into segment frames on commit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_staged_payload(
    out: &mut Vec<u8>,
    op: CdcOp,
    rowid: i64,
    old_rowid: i64,
    table: &str,
    columns_json: &str,
    before_blob: Option<&[u8]>,
    after_blob: Option<&[u8]>,
    ddl_sql: Option<&str>,
) {
    out.clear();
    let table_b = table.as_bytes();
    let cols_b = columns_json.as_bytes();
    let before_len = before_blob.map_or(0, |b| b.len());
    let after_len = after_blob.map_or(0, |b| b.len());
    let ddl_len = ddl_sql.map_or(0, |s| s.len());
    out.reserve(
        1 + 8 + 8 + 2 + table_b.len() + 4 + cols_b.len() + 15 + before_len + after_len + ddl_len,
    );

    out.push(op_to_byte(op));
    out.extend_from_slice(&rowid.to_le_bytes());
    out.extend_from_slice(&old_rowid.to_le_bytes());
    out.extend_from_slice(&(table_b.len() as u16).to_le_bytes());
    out.extend_from_slice(table_b);
    out.extend_from_slice(&(cols_b.len() as u32).to_le_bytes());
    out.extend_from_slice(cols_b);
    match before_blob {
        Some(b) => {
            out.push(1);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        None => out.push(0),
    }
    match after_blob {
        Some(b) => {
            out.push(1);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        None => out.push(0),
    }
    match ddl_sql {
        Some(s) => {
            let sb = s.as_bytes();
            out.push(1);
            out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
            out.extend_from_slice(sb);
        }
        None => out.push(0),
    }
}

/// Fast zero-copy extraction of `table_name` from a staged payload slice (offset 17).
pub(crate) fn staged_payload_table(payload: &[u8]) -> Result<&str> {
    if payload.len() < 19 {
        return Err(RustSqlError::Internal(
            "corrupt CDC staged payload: truncated header".to_string(),
        ));
    }
    let tlen = u16::from_le_bytes([payload[17], payload[18]]) as usize;
    if 19 + tlen > payload.len() {
        return Err(RustSqlError::Internal(
            "corrupt CDC staged payload: truncated table name".to_string(),
        ));
    }
    std::str::from_utf8(&payload[19..19 + tlen]).map_err(|e| {
        RustSqlError::Internal(format!("corrupt CDC staged payload: invalid UTF-8 table: {e}"))
    })
}

/// Decode a full committed binlog frame body (`[event_id:8][committed_seq:8][ts_ms:8][staged_payload...]`)
/// into a public `CdcEvent`.
pub(crate) fn decode_committed_frame(body: &[u8]) -> Result<CdcEvent> {
    if body.len() < 24 + 19 {
        return Err(RustSqlError::Internal(
            "corrupt CDC binlog frame: truncated header".to_string(),
        ));
    }
    let event_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let committed_seq = u64::from_le_bytes(body[8..16].try_into().unwrap());
    let ts_ms = i64::from_le_bytes(body[16..24].try_into().unwrap());

    let p = &body[24..];
    let op = byte_to_op(p[0])?;
    let rowid = i64::from_le_bytes(p[1..9].try_into().unwrap());
    let old_rowid = i64::from_le_bytes(p[9..17].try_into().unwrap());
    let mut pos = 17usize;

    let tlen = u16::from_le_bytes([p[pos], p[pos + 1]]) as usize;
    pos += 2;
    if pos + tlen + 4 > p.len() {
        return Err(RustSqlError::Internal(
            "corrupt CDC binlog frame: truncated table".to_string(),
        ));
    }
    let table = String::from_utf8(p[pos..pos + tlen].to_vec()).map_err(|e| {
        RustSqlError::Internal(format!("corrupt CDC binlog frame: invalid table UTF-8: {e}"))
    })?;
    pos += tlen;

    let clen = u32::from_le_bytes(p[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + clen > p.len() {
        return Err(RustSqlError::Internal(
            "corrupt CDC binlog frame: truncated columns_json".to_string(),
        ));
    }
    let cols_str = std::str::from_utf8(&p[pos..pos + clen]).map_err(|e| {
        RustSqlError::Internal(format!(
            "corrupt CDC binlog frame: invalid columns_json UTF-8: {e}"
        ))
    })?;
    let columns: Vec<String> = serde_json::from_str(cols_str).unwrap_or_default();
    pos += clen;

    let before = read_opt_blob(p, &mut pos)?;
    let before = match before {
        Some(b) => Some(decode_sql_values(b)?),
        None => None,
    };
    let after = read_opt_blob(p, &mut pos)?;
    let after = match after {
        Some(b) => Some(decode_sql_values(b)?),
        None => None,
    };
    let ddl_sql = match read_opt_blob(p, &mut pos)? {
        Some(b) => Some(String::from_utf8(b.to_vec()).map_err(|e| {
            RustSqlError::Internal(format!("corrupt CDC binlog frame: invalid ddl UTF-8: {e}"))
        })?),
        None => None,
    };

    Ok(CdcEvent {
        event_id,
        committed_seq,
        ts_ms,
        table,
        op,
        rowid,
        old_rowid,
        columns,
        before,
        after,
        ddl_sql,
    })
}

fn read_opt_blob<'a>(p: &'a [u8], pos: &mut usize) -> Result<Option<&'a [u8]>> {
    if *pos >= p.len() {
        return Err(RustSqlError::Internal(
            "corrupt CDC binlog frame: unexpected EOF reading presence flag".to_string(),
        ));
    }
    let flag = p[*pos];
    *pos += 1;
    match flag {
        0 => Ok(None),
        1 => {
            if *pos + 4 > p.len() {
                return Err(RustSqlError::Internal(
                    "corrupt CDC binlog frame: truncated blob length".to_string(),
                ));
            }
            let len = u32::from_le_bytes(p[*pos..*pos + 4].try_into().unwrap()) as usize;
            *pos += 4;
            if *pos + len > p.len() {
                return Err(RustSqlError::Internal(
                    "corrupt CDC binlog frame: truncated blob bytes".to_string(),
                ));
            }
            let slice = &p[*pos..*pos + len];
            *pos += len;
            Ok(Some(slice))
        }
        other => Err(RustSqlError::Internal(format!(
            "corrupt CDC binlog frame: invalid presence flag {other}"
        ))),
    }
}

/// Query all user tables' physical column lists and pre-serialized JSON arrays from SQLite
/// (called outside `preupdate_hook` on open and after schema changes).
pub fn refresh_schema_column_cache(conn: &Connection, cache: &mut CdcColumnCache) {
    cache.clear();
    let Ok(mut stmt) = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table'
         AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%'",
    ) else {
        return;
    };
    let names: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default();
    drop(stmt);
    for name in names {
        refresh_single_table_columns(conn, &name, cache);
    }
}

pub fn refresh_single_table_columns(conn: &Connection, table: &str, cache: &mut CdcColumnCache) {
    let escaped = table.replace('"', "\"\"");
    let sql = format!("PRAGMA table_xinfo(\"{escaped}\")");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let name: String = row.get(1)?;
        let hidden: i64 = row.get(6).unwrap_or(0);
        Ok((name, hidden))
    }) else {
        return;
    };
    let mut cols = Vec::new();
    for r in rows.flatten() {
        // sqlite3_preupdate_count() returns pTab->nCol including normal (0), virtual generated (2),
        // and stored generated (3) columns; exclude only SQLite internal hidden columns (1).
        if r.1 != 1 {
            cols.push(r.0);
        }
    }
    let key = table.to_ascii_lowercase();
    if cols.is_empty() {
        cache.remove(&key);
    } else {
        let json: Arc<str> = serde_json::to_string(&cols)
            .unwrap_or_else(|_| "[]".into())
            .into();
        cache.insert(
            key,
            CachedTableColumns {
                names: cols.into(),
                json,
            },
        );
    }
}

/// Lookup cached pre-serialized `columns_json` without touching SQLite (safe inside `preupdate_hook`).
/// Returns `None` if the table is not yet cached or column count differs (e.g. `CREATE TABLE AS SELECT`).
#[inline]
pub fn lookup_cached_columns_json<'a>(
    cache: &'a CdcColumnCache,
    table_lower: &str,
    expected_len: usize,
) -> Option<&'a str> {
    let entry = cache.get(table_lower)?;
    if expected_len == 0 || entry.names.len() == expected_len {
        Some(entry.json.as_ref())
    } else {
        None
    }
}

/// Resolve fallback `columns_json` for a table+column-count outside `preupdate_hook`.
pub(crate) fn fallback_columns_json(cache: &CdcColumnCache, table: &str, expected_len: usize) -> String {
    let key = table.to_ascii_lowercase();
    if let Some(entry) = cache.get(&key)
        && (expected_len == 0 || entry.names.len() == expected_len)
    {
        return entry.json.to_string();
    }
    let mut cols: Vec<String> = cache
        .get(&key)
        .map(|e| e.names.as_ref().to_vec())
        .unwrap_or_default();
    if expected_len > 0 && cols.len() != expected_len {
        cols.truncate(expected_len);
        while cols.len() < expected_len {
            cols.push(format!("col_{}", cols.len()));
        }
    }
    serde_json::to_string(&cols).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_util::open_sqlite_conn;
    use rustsql_common::SqliteConfig;
    use std::fs::OpenOptions;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn encode_decode_sql_values_and_corrupt_payload_rejection() {
        let sample = vec![
            SqlValue::Null,
            SqlValue::Integer(-9_007_199_254_740_993),
            SqlValue::Real(std::f64::consts::PI),
            SqlValue::Text("享佳 RustSQL 🚀".to_string()),
            SqlValue::Blob(vec![0x00, 0xFF, 0x10, 0xAB]),
        ];
        let bytes = encode_sql_values(&sample);
        assert_eq!(decode_sql_values(&bytes).unwrap(), sample);

        assert!(decode_sql_values(&[0, 1]).is_err());
        assert!(decode_sql_values(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 99]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 1, 0, 1]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 2, 0, 1]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 3, 0, 0, 0, 5, b'a']).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 3, 0, 0, 0, 2, 0xFF, 0xFE]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 4, 0, 0, 0, 5, 1, 2]).is_err());
        assert!(byte_to_op(99).is_err());
        assert!(staged_payload_table(&[1, 2]).is_err());
        assert!(decode_committed_frame(&[0u8; 10]).is_err());
    }

    #[test]
    fn tx_stage_spill_to_disk_savepoint_truncate_and_ddl_splice() {
        let dir = tempdir().unwrap();
        let mut stage = TxCdcStage::with_mem_limit(dir.path().to_path_buf(), 2048);
        let mut payload = Vec::new();
        let mut after_buf = Vec::new();

        for i in 0..50i64 {
            encode_sql_values_into(
                &[SqlValue::Integer(i), SqlValue::Text("x".repeat(80))],
                &mut after_buf,
            );
            encode_staged_payload(
                &mut payload,
                CdcOp::Insert,
                i,
                0,
                "orders",
                "[\"id\",\"val\"]",
                None,
                Some(&after_buf),
                None,
            );
            stage.push_payload(&payload, false).unwrap();
        }
        assert!(stage.is_spilled(), "large tx must spill beyond 2 KiB RAM cap");
        assert_eq!(stage.event_count(), 50);

        let sp = stage.mark();
        for i in 50..70i64 {
            encode_staged_payload(
                &mut payload,
                CdcOp::Insert,
                i,
                0,
                "orders",
                "[\"id\",\"val\"]",
                None,
                Some(&after_buf),
                None,
            );
            stage.push_payload(&payload, false).unwrap();
        }
        assert_eq!(stage.event_count(), 70);
        stage.truncate(sp);
        assert_eq!(stage.event_count(), 50);

        let mut count = 0u64;
        stage
            .for_each_payload(|rec| {
                assert_eq!(staged_payload_table(rec)?, "orders");
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 50);

        // Combined DDL+DML splice with unresolved columns on spilled stage
        let pre_ctas = stage.mark();
        encode_sql_values_into(
            &[SqlValue::Integer(1), SqlValue::Text("ctas".into())],
            &mut after_buf,
        );
        encode_staged_payload(
            &mut payload,
            CdcOp::Insert,
            1,
            0,
            "ctas_tbl",
            "",
            None,
            Some(&after_buf),
            None,
        );
        stage.push_payload(&payload, true).unwrap();
        assert!(stage.has_unresolved_cols());

        let mut cache = HashMap::new();
        cache.insert(
            "ctas_tbl".to_string(),
            CachedTableColumns {
                names: vec!["k".into(), "v".into()].into(),
                json: "[\"k\",\"v\"]".into(),
            },
        );
        stage
            .finalize_ddl_stmt(
                pre_ctas,
                &["ctas_tbl".to_string()],
                "CREATE TABLE ctas_tbl AS SELECT 1 AS k, 'ctas' AS v",
                &cache,
            )
            .unwrap();
        assert_eq!(stage.event_count(), 52);
        assert!(!stage.has_unresolved_cols());

        stage.reset();
        assert!(stage.is_empty());
        assert!(!stage.is_spilled());
        assert!(!dir.path().join(".tx_stage.tmp").exists());
    }

    #[test]
    fn binlog_rotation_whole_segment_unlink_table_skip_2pc_abort_and_crash_recovery() {
        let dir = tempdir().unwrap();
        let cdc_dir = dir.path().join("cdc");
        let binlog = CdcBinlog::open_with_limits(cdc_dir.clone(), 0, 1024 * 1024, 25).unwrap();
        let mut stage = TxCdcStage::new(cdc_dir.clone());
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();

        for tx in 1..=4u64 {
            let tbl = if tx % 2 == 1 { "orders" } else { "users" };
            let ts = (tx as i64) * 1_000_000;
            for i in 1..=25i64 {
                encode_sql_values_into(&[SqlValue::Integer(i)], &mut val_buf);
                encode_staged_payload(
                    &mut payload,
                    CdcOp::Insert,
                    i,
                    0,
                    tbl,
                    "[\"id\"]",
                    None,
                    Some(&val_buf),
                    None,
                );
                stage.push_payload(&payload, false).unwrap();
            }
            let prep = binlog.prepare_append_tx(&mut stage, tx, ts).unwrap().unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }

        let st = binlog.status(true, 3600, 4);
        assert_eq!(st.min_event_id, 1);
        assert_eq!(st.latest_event_id, 100);
        assert_eq!(st.pruned_through_id, 0);

        let users_only = binlog
            .fetch(true, 0, &["USERS".to_string()], 100)
            .unwrap();
        assert_eq!(users_only.events.len(), 50);
        assert!(users_only.events.iter().all(|e| e.table == "users"));
        assert!(!users_only.has_more);

        let page1 = binlog.fetch(true, 0, &[], 10).unwrap();
        assert_eq!(page1.events.len(), 10);
        assert!(page1.has_more);
        assert_eq!(page1.events[0].event_id, 1);
        assert_eq!(page1.events[9].event_id, 10);

        // 2PC abort test
        encode_staged_payload(
            &mut payload,
            CdcOp::Insert,
            999,
            0,
            "orders",
            "[\"id\"]",
            None,
            Some(&val_buf),
            None,
        );
        stage.push_payload(&payload, false).unwrap();
        let aborted = binlog
            .prepare_append_tx(&mut stage, 5, 5_000_000)
            .unwrap()
            .unwrap();
        binlog.abort_append_tx(aborted);
        stage.reset();
        assert_eq!(binlog.status(true, 3600, 4).latest_event_id, 100);

        let seg_files_before: usize = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog"))
            .count();
        assert!(seg_files_before >= 4);

        let pruned = binlog.prune(36000, 30, 0, 4_000_500).unwrap();
        assert_eq!(pruned, 70);
        assert_eq!(binlog.status(true, 3600, 4).pruned_through_id, 70);
        assert_eq!(binlog.status(true, 3600, 4).min_event_id, 71);

        let seg_files_after: usize = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog"))
            .count();
        assert!(
            seg_files_after < seg_files_before,
            "sealed pruned segments must be unlinked from disk ({seg_files_after} vs {seg_files_before})"
        );

        let gap = binlog.fetch(true, 10, &[], 10).unwrap();
        assert!(gap.gap_detected);
        assert!(gap.events.is_empty());

        let resumed = binlog.fetch(true, 70, &[], 100).unwrap();
        assert!(!resumed.gap_detected);
        assert_eq!(resumed.events.len(), 30);
        assert_eq!(resumed.events[0].event_id, 71);
        assert_eq!(resumed.events[29].event_id, 100);

        // Crash recovery: prepared tx 5 (committed_seq=5 > db_max=4) + trailing garbage bytes
        encode_staged_payload(
            &mut payload,
            CdcOp::Insert,
            888,
            0,
            "orders",
            "[\"id\"]",
            None,
            Some(&val_buf),
            None,
        );
        stage.push_payload(&payload, false).unwrap();
        let _leaked_uncommitted = binlog
            .prepare_append_tx(&mut stage, 5, 5_000_000)
            .unwrap()
            .unwrap();
        stage.reset();
        drop(binlog);

        let mut segs: Vec<_> = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog"))
            .map(|e| e.path())
            .collect();
        segs.sort();
        let mut f = OpenOptions::new().append(true).open(segs.last().unwrap()).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]).unwrap();
        drop(f);

        let recovered = CdcBinlog::open_with_limits(cdc_dir.clone(), 4, 1024 * 1024, 25).unwrap();
        let st_rec = recovered.status(true, 3600, 4);
        assert_eq!(st_rec.latest_event_id, 100);
        assert_eq!(st_rec.pruned_through_id, 70);
        let after_rec = recovered.fetch(true, 70, &[], 100).unwrap();
        assert_eq!(after_rec.events.len(), 30);

        let pruned_all = recovered.prune(1, 1000, 0, 10_000_000).unwrap();
        assert_eq!(pruned_all, 30);
        assert_eq!(recovered.status(true, 3600, 4).min_event_id, 0);
        assert_eq!(recovered.status(true, 3600, 4).latest_event_id, 100);
        assert!(recovered.fetch(false, 100, &[], 10).is_err());

        let db_path = dir.path().join("schema.db");
        let conn = open_sqlite_conn(&db_path, &SqliteConfig::default(), false).unwrap();
        conn.execute_batch("CREATE TABLE t1 (id INTEGER PRIMARY KEY, note TEXT)")
            .unwrap();
        let mut cache = HashMap::new();
        refresh_schema_column_cache(&conn, &mut cache);
        assert_eq!(
            lookup_cached_columns_json(&cache, "t1", 2),
            Some("[\"id\",\"note\"]")
        );
        assert_eq!(lookup_cached_columns_json(&cache, "t1", 3), None);
        assert_eq!(fallback_columns_json(&cache, "t1", 3), "[\"id\",\"note\",\"col_2\"]");
        recovered.flush_and_sync();
    }

    #[test]
    fn binlog_boundary_time_prune_crc_corruption_inmem_splice_and_preupdate_codec() {
        let dir = tempdir().unwrap();
        let cdc_dir = dir.path().join("cdc_edge");
        let binlog = CdcBinlog::open_with_limits(cdc_dir.clone(), 0, 1024 * 1024, 1000).unwrap();

        // 1. In-memory stage DDL splice + patch_unresolved_tail (without spilling to disk)
        let mut stage = TxCdcStage::with_mem_limit(cdc_dir.clone(), 64 * 1024);
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();
        encode_sql_values_into(
            &[SqlValue::Integer(7), SqlValue::Text("hello".into())],
            &mut val_buf,
        );
        let mark0 = stage.mark();
        encode_staged_payload(
            &mut payload,
            CdcOp::Insert,
            7,
            0,
            "m_tbl",
            "",
            None,
            Some(&val_buf),
            None,
        );
        stage.push_payload(&payload, true).unwrap();
        let mut cache = HashMap::new();
        cache.insert(
            "m_tbl".to_string(),
            CachedTableColumns {
                names: vec!["id".into(), "msg".into()].into(),
                json: "[\"id\",\"msg\"]".into(),
            },
        );
        stage.patch_unresolved_tail(mark0, &cache).unwrap();
        assert!(!stage.has_unresolved_cols());
        assert!(!stage.is_spilled());

        // Add pure DDL (0 DML rows added since mark)
        let ddl_mark = stage.mark();
        stage
            .finalize_ddl_stmt(ddl_mark, &["m_tbl".to_string()], "ALTER TABLE m_tbl ADD COLUMN x INT", &cache)
            .unwrap();
        let prep1 = binlog.prepare_append_tx(&mut stage, 1, 1_000_000).unwrap().unwrap();
        binlog.publish_tx(prep1);
        stage.reset();

        // Second tx at newer timestamp inside the SAME segment
        encode_staged_payload(
            &mut payload,
            CdcOp::Update,
            7,
            7,
            "m_tbl",
            "[\"id\",\"msg\"]",
            Some(&val_buf),
            Some(&val_buf),
            None,
        );
        stage.push_payload(&payload, false).unwrap();
        let prep2 = binlog.prepare_append_tx(&mut stage, 2, 5_000_000).unwrap().unwrap();
        binlog.publish_tx(prep2);
        stage.reset();

        // Boundary time prune inside single segment: cutoff = 5_000_000 - 2_000_000 = 3_000_000
        // Expires tx 1 (events 1..=2) while keeping tx 2 (event 3)!
        let pruned = binlog.prune(2_000, 1000, 0, 5_000_000).unwrap();
        assert_eq!(pruned, 2);
        let rem = binlog.fetch(true, 2, &[], 10).unwrap();
        assert_eq!(rem.events.len(), 1);
        assert_eq!(rem.events[0].event_id, 3);
        assert_eq!(rem.events[0].op, CdcOp::Update);

        // Huge cursor > i64::MAX returns empty batch without panic
        let empty = binlog.fetch(true, u64::MAX, &[], 10).unwrap();
        assert!(empty.events.is_empty() && !empty.gap_detected);

        // Corrupt a payload byte inside the active segment -> fetch must return CRC32 error
        let seg_path = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().ends_with(".rlog"))
            .unwrap();
        let mut raw = std::fs::read(&seg_path).unwrap();
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0xFF;
        std::fs::write(&seg_path, &raw).unwrap();
        assert!(binlog.fetch(true, 2, &[], 10).is_err());

        // Exercise encode_preupdate_case directly via real SQLite preupdate_hook (Insert/Update/Delete)
        let db_path = dir.path().join("hook.db");
        let mut conn = open_sqlite_conn(&db_path, &SqliteConfig::default(), false).unwrap();
        conn.execute_batch("CREATE TABLE h (id INTEGER PRIMARY KEY, f REAL, t TEXT, b BLOB, n TEXT)")
            .unwrap();
        let captured = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<(CdcOp, Vec<u8>, Vec<u8>)>::new()));
        let cap_clone = std::sync::Arc::clone(&captured);
        conn.preupdate_hook(Some(
            move |_: rusqlite::hooks::Action, _: &str, _: &str, case: &PreUpdateCase| {
            let mut b = Vec::new();
            let mut a = Vec::new();
            let (op, _, _, _, hb, ha) = encode_preupdate_case(case, &mut b, &mut a);
            cap_clone.lock().push((
                op,
                if hb { b } else { Vec::new() },
                if ha { a } else { Vec::new() },
            ));
        }))
        .unwrap();
        conn.execute("INSERT INTO h VALUES (1, 1.5, 'hi', X'AABB', NULL)", [])
            .unwrap();
        conn.execute("UPDATE h SET t = 'bye' WHERE id = 1", []).unwrap();
        conn.execute("DELETE FROM h WHERE id = 1", []).unwrap();
        let recs = captured.lock();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].0, CdcOp::Insert);
        assert_eq!(decode_sql_values(&recs[0].2).unwrap()[2], SqlValue::Text("hi".into()));
        assert_eq!(recs[1].0, CdcOp::Update);
        assert_eq!(decode_sql_values(&recs[1].1).unwrap()[2], SqlValue::Text("hi".into()));
        assert_eq!(decode_sql_values(&recs[1].2).unwrap()[2], SqlValue::Text("bye".into()));
        assert_eq!(recs[2].0, CdcOp::Delete);
        assert_eq!(decode_sql_values(&recs[2].1).unwrap()[3], SqlValue::Blob(vec![0xAA, 0xBB]));
    }

    #[test]
    fn binlog_seekable_zstd_compression_byte_prune_and_compressed_recovery() {
        let dir = tempdir().unwrap();
        let cdc_dir = dir.path().join("shared_call").join("cdc");
        let binlog = CdcBinlog::open_with_options(
            "shared_call".into(),
            cdc_dir.clone(),
            0,
            1024 * 1024,
            30,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        let mut stage = TxCdcStage::new(cdc_dir.clone());
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();

        // 6 transactions x 30 events = 180 events -> 5 sealed segments + 1 active segment.
        // Put 2 distinct timestamps inside seg 1 (events 1..=15 at ts=1_000_000, 16..=30 at ts=2_000_000)
        // so we can also test straddling-segment time pruning on a compressed `.rlog.zst`!
        let mut seq = 0u64;
        for batch in 0..12u64 {
            seq += 1;
            let tbl = if batch % 2 == 0 {
                "call_mirror_tags"
            } else {
                "call_mirror_customers"
            };
            let ts = ((batch + 1) as i64) * 1_000_000;
            for i in 1..=15i64 {
                let rowid = (batch as i64) * 15 + i;
                encode_sql_values_into(
                    &[
                        SqlValue::Text("2026-12-15".into()),
                        SqlValue::Integer(10_000 + rowid),
                        SqlValue::Text("high_value_repeat_tag_name_001".into()),
                    ],
                    &mut val_buf,
                );
                encode_staged_payload(
                    &mut payload,
                    CdcOp::Insert,
                    rowid,
                    0,
                    tbl,
                    "[\"dt\",\"customer_id\",\"tag_name\"]",
                    None,
                    Some(&val_buf),
                    None,
                );
                stage.push_payload(&payload, false).unwrap();
            }
            let prep = binlog
                .prepare_append_tx(&mut stage, seq, ts)
                .unwrap()
                .unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }

        let before = binlog.metrics(12_500_000);
        assert_eq!(before.retained_events, 180);
        assert_eq!(before.segment_count, 6);
        assert_eq!(before.compressed_segments, 0);
        assert_eq!(before.disk_bytes, before.raw_bytes);

        // Early stop flag must abort compression immediately without touching files.
        assert_eq!(
            binlog
                .compress_sealed_segments_with_block_events(3, 10, || true)
                .unwrap(),
            0
        );

        // Compress all 5 sealed segments with 10 events per independent zstd frame (3 frames/seg).
        let compressed = binlog
            .compress_sealed_segments_with_block_events(3, 10, || false)
            .unwrap();
        assert_eq!(compressed, 5);
        // Second pass is an idempotent no-op.
        assert_eq!(
            binlog
                .compress_sealed_segments_with_block_events(3, 10, || false)
                .unwrap(),
            0
        );

        let after = binlog.metrics(12_500_000);
        assert_eq!(after.compressed_segments, 5);
        assert!(
            after.disk_bytes < before.disk_bytes / 2,
            "zstd compression must shrink binlog significantly: {} -> {}",
            before.disk_bytes,
            after.disk_bytes
        );
        assert!(after.oldest_event_age_secs >= 11_000);

        // Verify disk has 5 `.rlog.zst` sealed files and 1 active `.rlog` file.
        let zst_files: Vec<_> = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog.zst"))
            .collect();
        let rlog_files: Vec<_> = std::fs::read_dir(&cdc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog"))
            .collect();
        assert_eq!(zst_files.len(), 5);
        assert_eq!(rlog_files.len(), 1);

        // Full fetch across all 5 compressed segments + 1 active segment.
        let all = binlog.fetch(true, 0, &[], 500).unwrap();
        assert_eq!(all.events.len(), 180);
        assert!(!all.gap_detected && !all.has_more);
        assert_eq!(all.events[0].event_id, 1);
        assert_eq!(all.events[179].event_id, 180);

        // Sparse-index seeking into block 1 (after_event_id=12) and block 2 (after_event_id=24)
        // inside compressed segment 1, then continuing seamlessly across segments.
        let mid1 = binlog.fetch(true, 12, &[], 25).unwrap();
        assert_eq!(mid1.events.len(), 25);
        assert!(mid1.has_more);
        assert_eq!(mid1.events[0].event_id, 13);
        assert_eq!(mid1.events[24].event_id, 37);

        let mid2 = binlog.fetch(true, 24, &[], 10).unwrap();
        assert_eq!(mid2.events.len(), 10);
        assert_eq!(mid2.events[0].event_id, 25);
        assert_eq!(mid2.events[9].event_id, 34);

        // Table filter across compressed + active segments.
        let tags_only = binlog
            .fetch(true, 0, &["CALL_MIRROR_TAGS".into()], 500)
            .unwrap();
        assert_eq!(tags_only.events.len(), 90);
        assert!(tags_only.events.iter().all(|e| e.table == "call_mirror_tags"));

        // Straddling time prune inside compressed seg 1 (ts 1_000_000 vs 2_000_000):
        // now_ms = 2_500_000, retention = 1_000s -> cutoff = 1_500_000 -> expires events 1..=15.
        let pruned_time = binlog.prune(1_000, 0, 0, 2_500_000).unwrap();
        assert_eq!(pruned_time, 15);
        let after_time = binlog.fetch(true, 15, &[], 500).unwrap();
        assert_eq!(after_time.events.len(), 165);
        assert_eq!(after_time.events[0].event_id, 16);

        // Reopen fast path with leftover duplicate `.rlog` + `.rlog.zst.tmp` cleanup.
        drop(binlog);
        std::fs::write(cdc_dir.join("seg_0000000000000001.rlog"), b"leftover").unwrap();
        std::fs::write(cdc_dir.join("seg_0000000000000002.rlog.zst.tmp"), b"partial").unwrap();
        let reopened = CdcBinlog::open_with_options(
            "shared_call".into(),
            cdc_dir.clone(),
            12,
            1024 * 1024,
            30,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        assert!(!cdc_dir.join("seg_0000000000000001.rlog").exists());
        assert!(!cdc_dir.join("seg_0000000000000002.rlog.zst.tmp").exists());
        assert_eq!(reopened.metrics(12_500_000).compressed_segments, 5);
        assert_eq!(reopened.fetch(true, 15, &[], 500).unwrap().events.len(), 165);

        // Fallback recovery from `.rlog.zst` when `meta.json` is deleted completely.
        drop(reopened);
        std::fs::remove_file(cdc_dir.join("meta.json")).unwrap();
        let rebuilt = CdcBinlog::open_with_options(
            "shared_call".into(),
            cdc_dir.clone(),
            12,
            1024 * 1024,
            30,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        assert_eq!(rebuilt.metrics(12_500_000).compressed_segments, 5);
        assert_eq!(rebuilt.fetch(true, 0, &[], 500).unwrap().events.len(), 180);

        // Byte-based pruning (`max_bytes`) with `max_events = 0` and huge `retention_secs`:
        // shrink total disk bytes below half of current compressed footprint -> evicts oldest `.rlog.zst` segs.
        let m_before_cap = rebuilt.metrics(12_500_000);
        let active_bytes = m_before_cap.disk_bytes
            - std::fs::read_dir(&cdc_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".rlog.zst"))
                .map(|e| e.metadata().unwrap().len())
                .sum::<u64>();
        let cap = active_bytes + (m_before_cap.disk_bytes - active_bytes) / 2;
        let pruned_bytes = rebuilt.prune(86_400, 0, cap, 12_500_000).unwrap();
        assert!(pruned_bytes >= 60, "expected >=2 sealed segments pruned, got {pruned_bytes}");
        let m_after_cap = rebuilt.metrics(12_500_000);
        assert!(
            m_after_cap.disk_bytes <= cap,
            "disk_bytes {} should be <= cap {}",
            m_after_cap.disk_bytes,
            cap
        );
        assert!(m_after_cap.compressed_segments < 5);
        assert!(rebuilt.fetch(true, 1, &[], 10).unwrap().gap_detected);

        // Crash recovery when db_max_committed_seq rolled back into the middle of a compressed segment.
        drop(rebuilt);
        std::fs::remove_file(cdc_dir.join("meta.json")).unwrap();
        let rolled = CdcBinlog::open_with_options(
            "shared_call".into(),
            cdc_dir.clone(),
            9, // drops seq 10..=12 (events 136..=180)
            1024 * 1024,
            30,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        assert_eq!(rolled.status(true, 86_400, 9).latest_event_id, 135);
        let rem = rolled.fetch(true, 90, &[], 100).unwrap();
        assert!(!rem.gap_detected);
        assert_eq!(rem.events.last().unwrap().event_id, 135);
    }

    #[test]
    fn try_fast_fetch_covers_disabled_gap_caught_up_table_miss_and_hit() {
        let dir = tempfile::tempdir().unwrap();
        let cdc_dir = dir.path().join("cdc");
        let binlog = CdcBinlog::open_with_options(
            "orders_db".into(),
            cdc_dir.clone(),
            0,
            1024 * 1024,
            5,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();

        // Disabled CDC errors immediately without touching disk.
        assert!(binlog.try_fast_fetch(false, 0, &[]).is_err());

        // Empty binlog caught up at cursor 0.
        let empty = binlog.try_fast_fetch(true, 0, &[]).unwrap().unwrap();
        assert!(!empty.gap_detected);
        assert!(!empty.has_more);
        assert!(empty.events.is_empty());
        assert_eq!(empty.latest_event_id, 0);

        // Append 10 events across two segments on table `orders`.
        let mut stage = TxCdcStage::new(cdc_dir);
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();
        for seq in 1..=2u64 {
            for i in 0..5i64 {
                let rowid = seq as i64 * 10 + i;
                encode_sql_values_into(&[SqlValue::Integer(rowid)], &mut val_buf);
                encode_staged_payload(
                    &mut payload,
                    CdcOp::Insert,
                    rowid,
                    0,
                    "orders",
                    "[\"id\"]",
                    None,
                    Some(&val_buf),
                    None,
                );
                stage.push_payload(&payload, false).unwrap();
            }
            let prep = binlog
                .prepare_append_tx(&mut stage, seq, (seq as i64) * 1_000_000)
                .unwrap()
                .unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }

        // Exact caught-up cursor and future cursor both hit fast path.
        let at_latest = binlog
            .try_fast_fetch(true, 10, &["orders".into()])
            .unwrap()
            .unwrap();
        assert!(!at_latest.gap_detected);
        assert!(at_latest.events.is_empty());
        assert_eq!(at_latest.latest_event_id, 10);

        let future = binlog.try_fast_fetch(true, 999, &[]).unwrap().unwrap();
        assert!(future.events.is_empty());
        assert_eq!(future.latest_event_id, 10);

        // Table filter miss across segments also resolves purely in memory.
        let miss = binlog
            .try_fast_fetch(true, 0, &["other_table".into()])
            .unwrap()
            .unwrap();
        assert!(!miss.gap_detected);
        assert!(miss.events.is_empty());
        assert_eq!(miss.latest_event_id, 10);

        // Matching table or unfiltered behind latest returns None (needs disk read).
        assert!(
            binlog
                .try_fast_fetch(true, 0, &["ORDERS".into()])
                .unwrap()
                .is_none()
        );
        assert!(binlog.try_fast_fetch(true, 0, &[]).unwrap().is_none());

        // Prune first 5 events -> cursor < 5 detects gap in memory; cursor == 5 needs disk read.
        let pruned = binlog.prune(1_000, 0, 0, 2_500_000).unwrap();
        assert_eq!(pruned, 5);
        let gap = binlog
            .try_fast_fetch(true, 2, &["orders".into()])
            .unwrap()
            .unwrap();
        assert!(gap.gap_detected);
        assert_eq!(gap.pruned_through_id, 5);
        assert!(gap.events.is_empty());
        assert!(
            binlog
                .try_fast_fetch(true, 5, &["orders".into()])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn concurrent_persist_meta_snapshot_and_compress_never_races() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let dir = tempfile::tempdir().unwrap();
        let cdc_dir = dir.path().join("cdc");
        let binlog = Arc::new(
            CdcBinlog::open_with_options(
                "shared_call".into(),
                cdc_dir.clone(),
                0,
                1024 * 1024,
                5,
                rustsql_common::CdcTableFilter::all(),
            )
            .unwrap(),
        );

        let done = Arc::new(AtomicBool::new(false));
        let b_comp = Arc::clone(&binlog);
        let done_comp = Arc::clone(&done);
        let compressor = std::thread::spawn(move || -> Result<usize> {
            let mut total = 0usize;
            while !done_comp.load(Ordering::Acquire) {
                total += b_comp.compress_sealed_segments_with_block_events(1, 5, || false)?;
                std::thread::yield_now();
            }
            total += b_comp.compress_sealed_segments_with_block_events(1, 5, || false)?;
            Ok(total)
        });

        let b_flush = Arc::clone(&binlog);
        let done_flush = Arc::clone(&done);
        let flusher = std::thread::spawn(move || {
            while !done_flush.load(Ordering::Acquire) {
                b_flush.flush_and_sync();
                std::thread::yield_now();
            }
        });

        // Writer commits 40 rotating segments while compressor and flusher concurrently persist meta.json.
        let mut stage = TxCdcStage::new(cdc_dir.clone());
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();
        for seq in 1..=40u64 {
            for i in 0..5i64 {
                let rowid = seq as i64 * 10 + i;
                encode_sql_values_into(
                    &[
                        SqlValue::Integer(rowid),
                        SqlValue::Text("concurrent meta snapshot stress".into()),
                    ],
                    &mut val_buf,
                );
                encode_staged_payload(
                    &mut payload,
                    CdcOp::Insert,
                    rowid,
                    0,
                    "call_mirror_calls",
                    "[\"id\",\"note\"]",
                    None,
                    Some(&val_buf),
                    None,
                );
                stage.push_payload(&payload, false).unwrap();
            }
            let prep = binlog
                .prepare_append_tx(&mut stage, seq, 1_700_000_000_000 + seq as i64 * 1000)
                .unwrap()
                .unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }

        done.store(true, Ordering::Release);
        let compressed = compressor.join().unwrap().unwrap();
        flusher.join().unwrap();
        assert!(compressed > 0, "expected sealed segments to compress");

        // Verify meta.json is intact and reopening recovers all 200 events cleanly.
        drop(binlog);
        let reopened = CdcBinlog::open_with_options(
            "shared_call".into(),
            cdc_dir,
            40,
            1024 * 1024,
            5,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        let all = reopened.fetch(true, 0, &[], 500).unwrap();
        assert_eq!(all.events.len(), 200);
        assert_eq!(all.latest_event_id, 200);
    }

    #[test]
    fn binlog_crash_recovery_sealed_pruned_floor_and_u64_max_retention() {
        let dir = tempfile::tempdir().unwrap();
        let cdc_dir = dir.path().join("cdc");
        let binlog = CdcBinlog::open_with_options(
            "orders_db".into(),
            cdc_dir.clone(),
            0,
            1024 * 1024,
            5,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();

        let mut stage = TxCdcStage::new(cdc_dir.clone());
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();
        for seq in 1..=3u64 {
            for i in 0..5i64 {
                let rowid = (seq as i64) * 10 + i;
                encode_sql_values_into(&[SqlValue::Integer(rowid)], &mut val_buf);
                encode_staged_payload(
                    &mut payload,
                    CdcOp::Insert,
                    rowid,
                    0,
                    "orders",
                    "[\"id\"]",
                    None,
                    Some(&val_buf),
                    None,
                );
                stage.push_payload(&payload, false).unwrap();
            }
            let prep = binlog
                .prepare_append_tx(&mut stage, seq, 1_700_000_000_000 + (seq as i64) * 1000)
                .unwrap()
                .unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }

        // 1. Huge retention_secs (u64::MAX) must NOT overflow negative and wipe the binlog.
        let pruned_huge = binlog
            .prune(u64::MAX, 0, 0, 1_700_000_100_000)
            .unwrap();
        assert_eq!(pruned_huge, 0, "u64::MAX retention_secs must not wipe events");
        assert_eq!(binlog.fetch(true, 0, &[], 100).unwrap().events.len(), 15);
        drop(binlog);

        // 2. Crash recovery without meta.json must mark non-tail recovered segments as sealed
        //    so background compression actually compresses them.
        std::fs::remove_file(cdc_dir.join("meta.json")).unwrap();
        let recovered = CdcBinlog::open_with_options(
            "orders_db".into(),
            cdc_dir.clone(),
            3,
            1024 * 1024,
            5,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        let compressed_cnt = recovered.compress_sealed_segments(3, || false).unwrap();
        assert!(
            compressed_cnt >= 2,
            "recovered historical segments must be marked sealed and compressed, got {compressed_cnt}"
        );
        drop(recovered);

        // 3. If earliest segment file vanished while meta.json still had pruned_through_id = 0,
        //    reopening must raise pruned_through_id to first_event_id - 1 so consumers see gap_detected.
        let seg1_zst = cdc_dir.join("seg_0000000000000001.rlog.zst");
        assert!(seg1_zst.exists(), "expected compressed segment 1 on disk");
        std::fs::remove_file(&seg1_zst).unwrap();
        let after_missing = CdcBinlog::open_with_options(
            "orders_db".into(),
            cdc_dir,
            3,
            1024 * 1024,
            5,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        let batch = after_missing.fetch(true, 2, &[], 100).unwrap();
        assert!(
            batch.gap_detected,
            "consumer at cursor 2 must observe gap_detected when events 1..=5 are gone"
        );
        assert!(batch.pruned_through_id >= 5);
    }

    #[tokio::test]
    async fn cdc_fetch_byte_budget_stage_poison_virtual_col_and_alter_rename() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Large-row CdcBinlog::fetch must paginate by byte budget (< 64 MiB wire limit)
        let cdc_dir = dir.path().join("big_cdc");
        let binlog = CdcBinlog::open_with_options(
            "big_db".into(),
            cdc_dir.clone(),
            0,
            64 * 1024 * 1024,
            1000,
            rustsql_common::CdcTableFilter::all(),
        )
        .unwrap();
        let big_text = "x".repeat(3 * 1024 * 1024); // 3 MiB per row
        let mut stage = TxCdcStage::new(cdc_dir.clone());
        let mut payload = Vec::new();
        let mut val_buf = Vec::new();
        for seq in 1..=20u64 {
            encode_sql_values_into(
                &[SqlValue::Integer(seq as i64), SqlValue::Text(big_text.clone())],
                &mut val_buf,
            );
            encode_staged_payload(
                &mut payload,
                CdcOp::Insert,
                seq as i64,
                0,
                "blobs",
                "[\"id\",\"body\"]",
                None,
                Some(&val_buf),
                None,
            );
            stage.push_payload(&payload, false).unwrap();
            let prep = binlog
                .prepare_append_tx(&mut stage, seq, 1_700_000_000_000 + seq as i64 * 1000)
                .unwrap()
                .unwrap();
            binlog.publish_tx(prep);
            stage.reset();
        }
        // 20 * 3 MiB = 60 MiB raw; must paginate below the 48 MiB batch budget
        let b1 = binlog.fetch(true, 0, &[], 1000).unwrap();
        assert!(
            b1.has_more && b1.events.len() < 20,
            "60 MiB CDC fetch must paginate by byte budget instead of emitting an oversized frame (got {} events, has_more={})",
            b1.events.len(),
            b1.has_more
        );
        let b2 = binlog
            .fetch(true, b1.events.last().unwrap().event_id, &[], 1000)
            .unwrap();
        assert_eq!(b1.events.len() + b2.events.len(), 20);
        assert!(!b2.has_more);

        // 2. Poisoned TxCdcStage (spill path parent is a regular file -> ENOTDIR) must fail prepare_append_tx
        let bad_dir = dir.path().join("not_a_dir_file");
        std::fs::write(&bad_dir, b"blocker").unwrap();
        let mut bad_stage = TxCdcStage::with_mem_limit(bad_dir, 1024);
        assert!(bad_stage.push_payload(&[1u8; 32], false).is_ok());
        assert!(
            bad_stage.push_payload(&[2u8; 2048], false).is_err(),
            "spill to missing directory must fail"
        );
        assert!(
            binlog
                .prepare_append_tx(&mut bad_stage, 99, 1_700_000_999_000)
                .is_err(),
            "poisoned TxCdcStage must abort prepare_append_tx rather than silently dropping events"
        );

        // 3. End-to-end ALTER TABLE RENAME TO + VIRTUAL generated column CDC metadata
        let mut cfg = rustsql_common::Config::default();
        cfg.server.data_dir = dir.path().join("db_data");
        cfg.cdc.enabled = true;
        cfg.columnar.enabled = false;
        let mgr = crate::DatabaseManager::open(cfg).unwrap();
        mgr.execute(
            "default",
            1,
            "CREATE TABLE staging (id INTEGER PRIMARY KEY, v TEXT)",
            rustsql_common::QueryParams::None,
            rustsql_common::EngineHint::Sqlite,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "ALTER TABLE staging RENAME TO target_orders",
            rustsql_common::QueryParams::None,
            rustsql_common::EngineHint::Sqlite,
        )
        .await
        .unwrap();
        let db = mgr.get_db("default").unwrap();
        let renamed_ev = db
            .cdc_fetch(0, &["target_orders".to_string()], 100)
            .await
            .unwrap();
        assert!(
            renamed_ev
                .events
                .iter()
                .any(|e| e.op == CdcOp::Ddl && e.table.eq_ignore_ascii_case("target_orders")),
            "ALTER TABLE staging RENAME TO target_orders must emit DDL event matching target_orders: {:?}",
            renamed_ev.events
        );

        mgr.execute(
            "default",
            1,
            "CREATE TABLE vgen (id INTEGER PRIMARY KEY, a INT, b INT GENERATED ALWAYS AS (a * 2) VIRTUAL)",
            rustsql_common::QueryParams::None,
            rustsql_common::EngineHint::Sqlite,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO vgen (id, a) VALUES (1, 10)",
            rustsql_common::QueryParams::None,
            rustsql_common::EngineHint::Sqlite,
        )
        .await
        .unwrap();
        let vgen_ev = db
            .cdc_fetch(0, &["vgen".to_string()], 100)
            .await
            .unwrap();
        let ins = vgen_ev
            .events
            .iter()
            .find(|e| e.op == CdcOp::Insert)
            .expect("expected insert event for vgen");
        assert_eq!(
            ins.columns,
            vec!["id".to_string(), "a".to_string(), "b".to_string()],
            "VIRTUAL generated column must use real column name, not synthetic col_2"
        );
        mgr.shutdown().await;
    }

    #[test]
    fn cdc_large_valid_frame_above_64mib_survives_fetch_compression_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let binlog_dir = dir.path().join("cdc_large");
        let binlog = CdcBinlog::open_with_limits(
            binlog_dir.clone(),
            10,
            128 * 1024 * 1024,
            1000,
        )
        .unwrap();

        // Simulate an UPDATE carrying a 33 MiB before + 33 MiB after blob (> 64 MiB total frame)
        // followed by a normal small event on another table in the same segment.
        let mut stage = TxCdcStage::new(binlog_dir.clone());
        let big_blob = vec![0u8; 33 * 1024 * 1024];
        let encoded_big = encode_sql_values(&[
            SqlValue::Integer(1),
            SqlValue::Blob(big_blob),
        ]);
        let mut payload = Vec::new();
        encode_staged_payload(
            &mut payload,
            CdcOp::Update,
            1,
            1,
            "blobs",
            r#"["id","data"]"#,
            Some(&encoded_big),
            Some(&encoded_big),
            None,
        );
        stage.push_payload(&payload, false).unwrap();
        let encoded_small_42 = encode_sql_values(&[SqlValue::Integer(42)]);
        let mut small_payload = Vec::new();
        encode_staged_payload(
            &mut small_payload,
            CdcOp::Insert,
            42,
            0,
            "orders",
            r#"["id"]"#,
            None,
            Some(&encoded_small_42),
            None,
        );
        stage.push_payload(&small_payload, false).unwrap();

        let prep = binlog
            .prepare_append_tx(&mut stage, 1, 1_700_000_000_000)
            .unwrap()
            .unwrap();
        binlog.publish_tx(prep);

        // Filtered fetch for unrelated small table must NOT brick on the >64 MiB frame.
        let orders_batch = binlog
            .fetch(true, 0, &["orders".to_string()], 100)
            .unwrap();
        assert_eq!(orders_batch.events.len(), 1);
        assert_eq!(orders_batch.events[0].table, "orders");

        let encoded_small_43 = encode_sql_values(&[SqlValue::Integer(43)]);
        let mut p3 = Vec::new();
        encode_staged_payload(
            &mut p3,
            CdcOp::Insert,
            43,
            0,
            "orders",
            r#"["id"]"#,
            None,
            Some(&encoded_small_43),
            None,
        );
        let mut stage2 = TxCdcStage::new(binlog_dir.clone());
        stage2.push_payload(&p3, false).unwrap();
        let prep2 = binlog
            .prepare_append_tx(&mut stage2, 2, 1_700_000_001_000)
            .unwrap()
            .unwrap();
        binlog.publish_tx(prep2);

        // Reopen with smaller segment limit so pushing one more event seals seg 1, then compress & recover.
        drop(binlog);
        let binlog2 = CdcBinlog::open_with_limits(
            binlog_dir.clone(),
            10,
            64 * 1024 * 1024,
            1000,
        )
        .unwrap();
        let mut stage3 = TxCdcStage::new(binlog_dir.clone());
        stage3.push_payload(&p3, false).unwrap();
        let prep3 = binlog2
            .prepare_append_tx(&mut stage3, 3, 1_700_000_002_000)
            .unwrap()
            .unwrap();
        binlog2.publish_tx(prep3);
        let compressed = binlog2.compress_sealed_segments(1, || false).unwrap();
        assert!(compressed >= 1, "segment with >64 MiB frame must compress cleanly");
        drop(binlog2);

        // Remove meta.json so compressed recovery runs from scratch: must NOT truncate >64 MiB frame!
        let _ = std::fs::remove_file(binlog_dir.join("meta.json"));
        let recovered = CdcBinlog::open_with_limits(
            binlog_dir,
            10,
            64 * 1024 * 1024,
            1000,
        )
        .unwrap();
        let after_rec = recovered
            .fetch(true, 0, &["orders".to_string()], 100)
            .unwrap();
        assert_eq!(
            after_rec.events.len(),
            3,
            "compressed crash recovery must keep all 3 orders events after >64 MiB frame"
        );
    }
}
