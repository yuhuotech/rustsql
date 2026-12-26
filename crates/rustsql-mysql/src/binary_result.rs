use crate::packet::{
    MYSQL_TYPE_BIT, MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_DOUBLE,
    MYSQL_TYPE_FLOAT, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL,
    MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT, MYSQL_TYPE_STRING, MYSQL_TYPE_TIME, MYSQL_TYPE_TIMESTAMP,
    MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_YEAR, put_lenenc_str, read_lenenc_int,
};
use bytes::{BufMut, BytesMut};
use rustsql_common::{ColumnMeta, Result, RustSqlError, SqlValue};
use std::collections::HashMap;

/// Decode parameters from MySQL `COM_STMT_EXECUTE` payload (starting after stmt_id, flags, iter_count),
/// optionally merging chunks pre-uploaded via `COM_STMT_SEND_LONG_DATA`.
pub fn decode_stmt_execute_params(
    data: &[u8],
    param_count: usize,
    cached_types: &mut Vec<(u8, bool)>,
    long_data: &HashMap<u16, Vec<u8>>,
) -> Result<Vec<SqlValue>> {
    if param_count == 0 {
        return Ok(Vec::new());
    }
    let null_bitmap_len = param_count.div_ceil(8);
    if data.len() < null_bitmap_len + 1 {
        return Err(RustSqlError::Protocol(
            "COM_STMT_EXECUTE payload truncated".into(),
        ));
    }

    let null_bitmap = &data[0..null_bitmap_len];
    let mut pos = null_bitmap_len;
    let new_params_bound = data[pos];
    pos += 1;

    if new_params_bound == 1 {
        let need_bytes = param_count
            .checked_mul(2)
            .ok_or_else(|| RustSqlError::Protocol("COM_STMT_EXECUTE param_count overflow".into()))?;
        if data.len().saturating_sub(pos) < need_bytes {
            return Err(RustSqlError::Protocol(
                "COM_STMT_EXECUTE param types truncated".into(),
            ));
        }
        cached_types.clear();
        for _ in 0..param_count {
            let t = data[pos];
            let unsigned = (data[pos + 1] & 0x80) != 0;
            cached_types.push((t, unsigned));
            pos += 2;
        }
    }

    let mut params = Vec::with_capacity(param_count);
    for i in 0..param_count {
        if let Ok(idx16) = u16::try_from(i)
            && let Some(raw) = long_data.get(&idx16)
        {
            let (field_type, _) = cached_types
                .get(i)
                .copied()
                .unwrap_or((MYSQL_TYPE_BLOB, false));
            if matches!(field_type, MYSQL_TYPE_BLOB | 0xf9..=0xfb | MYSQL_TYPE_BIT) {
                params.push(SqlValue::Blob(raw.clone()));
            } else {
                params.push(SqlValue::Text(String::from_utf8_lossy(raw).into_owned()));
            }
            continue;
        }
        let is_null = (null_bitmap[i / 8] & (1 << (i % 8))) != 0;
        if is_null {
            params.push(SqlValue::Null);
            continue;
        }
        let (field_type, unsigned) = cached_types
            .get(i)
            .copied()
            .unwrap_or((MYSQL_TYPE_VAR_STRING, false));
        let val = decode_binary_value(data, &mut pos, field_type, unsigned)?;
        params.push(val);
    }
    Ok(params)
}

fn read_lenenc_usize(data: &[u8], pos: &mut usize) -> Result<usize> {
    let raw = read_lenenc_int(data, pos)?;
    usize::try_from(raw).map_err(|_| RustSqlError::Protocol("binary param length overflow".into()))
}

fn decode_binary_value(
    data: &[u8],
    pos: &mut usize,
    field_type: u8,
    unsigned: bool,
) -> Result<SqlValue> {
    match field_type {
        MYSQL_TYPE_NULL => Ok(SqlValue::Null),
        MYSQL_TYPE_TINY => {
            ensure(data, *pos, 1)?;
            let b = data[*pos];
            *pos += 1;
            Ok(SqlValue::Integer(if unsigned {
                b as i64
            } else {
                (b as i8) as i64
            }))
        }
        MYSQL_TYPE_SHORT => {
            ensure(data, *pos, 2)?;
            let raw = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
            *pos += 2;
            Ok(SqlValue::Integer(if unsigned {
                raw as i64
            } else {
                (raw as i16) as i64
            }))
        }
        MYSQL_TYPE_YEAR => {
            ensure(data, *pos, 2)?;
            let raw = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
            *pos += 2;
            Ok(SqlValue::Integer(raw as i64))
        }
        MYSQL_TYPE_LONG | 0x09 /* INT24 */ => {
            ensure(data, *pos, 4)?;
            let raw = u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
            *pos += 4;
            Ok(SqlValue::Integer(if unsigned {
                raw as i64
            } else {
                (raw as i32) as i64
            }))
        }
        MYSQL_TYPE_LONGLONG => {
            ensure(data, *pos, 8)?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&data[*pos..*pos + 8]);
            *pos += 8;
            if unsigned {
                let u = u64::from_le_bytes(arr);
                if u <= i64::MAX as u64 {
                    Ok(SqlValue::Integer(u as i64))
                } else {
                    // Preserve exact unsigned 64-bit value as decimal text rather than wrapping negative
                    Ok(SqlValue::Text(u.to_string()))
                }
            } else {
                Ok(SqlValue::Integer(i64::from_le_bytes(arr)))
            }
        }
        MYSQL_TYPE_FLOAT => {
            ensure(data, *pos, 4)?;
            let v = f32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
            *pos += 4;
            Ok(SqlValue::Real(v as f64))
        }
        MYSQL_TYPE_DOUBLE => {
            ensure(data, *pos, 8)?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&data[*pos..*pos + 8]);
            *pos += 8;
            Ok(SqlValue::Real(f64::from_le_bytes(arr)))
        }
        MYSQL_TYPE_DATE | MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => {
            ensure(data, *pos, 1)?;
            let len = data[*pos] as usize;
            *pos += 1;
            ensure(data, *pos, len)?;
            let bytes = &data[*pos..*pos + len];
            *pos += len;
            let formatted = match len {
                0 => {
                    if field_type == MYSQL_TYPE_DATE {
                        "0000-00-00".to_string()
                    } else {
                        "0000-00-00 00:00:00".to_string()
                    }
                }
                4 => {
                    let y = u16::from_le_bytes([bytes[0], bytes[1]]);
                    format!("{y:04}-{:02}-{:02}", bytes[2], bytes[3])
                }
                7 => {
                    let y = u16::from_le_bytes([bytes[0], bytes[1]]);
                    format!(
                        "{y:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6]
                    )
                }
                11 => {
                    let y = u16::from_le_bytes([bytes[0], bytes[1]]);
                    let micro = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
                    format!(
                        "{y:04}-{:02}-{:02} {:02}:{:02}:{:02}.{micro:06}",
                        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6]
                    )
                }
                _ => {
                    return Err(RustSqlError::Protocol(format!(
                        "invalid MySQL binary DATE/DATETIME length: {len}"
                    )));
                }
            };
            Ok(SqlValue::Text(formatted))
        }
        MYSQL_TYPE_TIME => {
            ensure(data, *pos, 1)?;
            let len = data[*pos] as usize;
            *pos += 1;
            ensure(data, *pos, len)?;
            let bytes = &data[*pos..*pos + len];
            *pos += len;
            let formatted = match len {
                0 => "00:00:00".to_string(),
                8 => {
                    let neg = bytes[0] != 0;
                    let days = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                    let hours = days.saturating_mul(24).saturating_add(bytes[5] as u32);
                    let sign = if neg { "-" } else { "" };
                    format!("{sign}{hours:02}:{:02}:{:02}", bytes[6], bytes[7])
                }
                12 => {
                    let neg = bytes[0] != 0;
                    let days = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                    let hours = days.saturating_mul(24).saturating_add(bytes[5] as u32);
                    let micro = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
                    let sign = if neg { "-" } else { "" };
                    format!("{sign}{hours:02}:{:02}:{:02}.{micro:06}", bytes[6], bytes[7])
                }
                _ => {
                    return Err(RustSqlError::Protocol(format!(
                        "invalid MySQL binary TIME length: {len}"
                    )));
                }
            };
            Ok(SqlValue::Text(formatted))
        }
        MYSQL_TYPE_BLOB | MYSQL_TYPE_BIT | 0xf9..=0xfb => {
            let len = read_lenenc_usize(data, pos)?;
            ensure(data, *pos, len)?;
            let b = data[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(SqlValue::Blob(b))
        }
        MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_STRING | 0x0f /* VARCHAR */ | 0x00 | 0xf6 /* DECIMAL */ => {
            let len = read_lenenc_usize(data, pos)?;
            ensure(data, *pos, len)?;
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(SqlValue::Text(s))
        }
        _ => {
            // Fallback: length-encoded string/bytes
            let len = read_lenenc_usize(data, pos)?;
            ensure(data, *pos, len)?;
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(SqlValue::Text(s))
        }
    }
}

fn ensure(data: &[u8], pos: usize, need: usize) -> Result<()> {
    if data.len().saturating_sub(pos) < need {
        return Err(RustSqlError::Protocol(format!(
            "truncated binary param: need {need} bytes at {pos}"
        )));
    }
    Ok(())
}

/// Infer the most accurate MySQL wire column type for a column across its result rows:
/// - For columns with an explicit SQLite `decl_type`, honors declared affinity while downgrading
///   to `VAR_STRING` whenever SQLite dynamic typing mixed incompatible values (e.g. text/blob in
///   an INTEGER/NUMERIC column), so strongly-typed MySQL drivers never fail parsing text/binary rows.
/// - For untyped expression columns (`decl_type.is_empty()`, e.g. `COUNT(*)`, `SUM()`, `DATEDIFF()`,
///   `REGEXP_LIKE()`, `1 + 1`), infers `LONGLONG` / `DOUBLE` / `BLOB` from non-null row values
///   so typed drivers (`pymysql`, JDBC, `go-sql-driver/mysql`, `mysql2`) receive native numbers.
pub fn resolve_text_column_types(columns: &[ColumnMeta], rows: &[Vec<SqlValue>]) -> Vec<u8> {
    let mut types: Vec<u8> = columns
        .iter()
        .enumerate()
        .map(|(col_idx, col)| {
            if col.decl_type.is_empty() {
                infer_untyped_column_wire_type(col_idx, rows)
            } else {
                crate::packet::mysql_type_for_column(col)
            }
        })
        .collect();
    downgrade_mixed_numeric_columns(&mut types, rows);
    types
}

fn is_valid_decimal_ascii(s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix(['+', '-']).unwrap_or(t);
    if t.is_empty() {
        return false;
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in t.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_digit
}

fn downgrade_mixed_numeric_columns(types: &mut [u8], rows: &[Vec<SqlValue>]) {
    for (col_idx, col_type) in types.iter_mut().enumerate() {
        if *col_type == MYSQL_TYPE_LONGLONG
            || *col_type == MYSQL_TYPE_DOUBLE
            || *col_type == MYSQL_TYPE_NEWDECIMAL
        {
            let mut has_incompatible = false;
            for row in rows {
                if let Some(val) = row.get(col_idx) {
                    match (*col_type, val) {
                        (_, SqlValue::Null) => {}
                        (MYSQL_TYPE_LONGLONG, SqlValue::Integer(_)) => {}
                        (MYSQL_TYPE_DOUBLE, SqlValue::Real(_) | SqlValue::Integer(_)) => {}
                        (MYSQL_TYPE_NEWDECIMAL, SqlValue::Integer(_) | SqlValue::Real(_)) => {}
                        (MYSQL_TYPE_NEWDECIMAL, SqlValue::Text(s))
                            if is_valid_decimal_ascii(s) => {}
                        _ => {
                            has_incompatible = true;
                            break;
                        }
                    }
                }
            }
            if has_incompatible {
                *col_type = MYSQL_TYPE_VAR_STRING;
            }
        }
    }
}

fn infer_untyped_column_wire_type(col_idx: usize, rows: &[Vec<SqlValue>]) -> u8 {
    let mut saw_int = false;
    let mut saw_real = false;
    let mut saw_blob = false;
    let mut saw_text = false;
    for row in rows {
        if let Some(val) = row.get(col_idx) {
            match val {
                SqlValue::Null => {}
                SqlValue::Integer(_) => saw_int = true,
                SqlValue::Real(_) => saw_real = true,
                SqlValue::Blob(_) => saw_blob = true,
                SqlValue::Text(_) => saw_text = true,
            }
        }
    }
    if saw_text {
        MYSQL_TYPE_VAR_STRING
    } else if saw_blob && !saw_int && !saw_real {
        MYSQL_TYPE_BLOB
    } else if saw_real && !saw_blob {
        MYSQL_TYPE_DOUBLE
    } else if saw_int && !saw_blob {
        MYSQL_TYPE_LONGLONG
    } else {
        MYSQL_TYPE_VAR_STRING
    }
}

/// Resolve wire MySQL column types for binary resultsets so mixed SQLite dynamic values
/// never emit length-encoded strings into a column advertised as fixed-width LONGLONG/DOUBLE.
pub fn resolve_binary_column_types(columns: &[ColumnMeta], rows: &[Vec<SqlValue>]) -> Vec<u8> {
    resolve_text_column_types(columns, rows)
}

/// Encode a single row in MySQL Binary Resultset format (for `COM_STMT_EXECUTE`),
/// strictly matching the wire types advertised in ColumnDefinition41 packets.
pub fn encode_binary_row(columns: &[ColumnMeta], row: &[SqlValue]) -> Vec<u8> {
    let col_types: Vec<u8> = columns
        .iter()
        .map(crate::packet::mysql_type_for_column)
        .collect();
    encode_binary_row_with_types(&col_types, row)
}

pub fn encode_binary_row_with_types(col_types: &[u8], row: &[SqlValue]) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(64);
    buf.put_u8(0x00); // packet header

    // NULL bitmap has 2-bit offset per MySQL binary protocol spec
    let bitmap_len = (col_types.len() + 2).div_ceil(8);
    let mut bitmap = vec![0u8; bitmap_len];
    for (i, val) in row.iter().enumerate() {
        if val.is_null() {
            let bit_pos = i + 2;
            bitmap[bit_pos / 8] |= 1 << (bit_pos % 8);
        }
    }
    buf.put_slice(&bitmap);

    for (&col_type, val) in col_types.iter().zip(row.iter()) {
        if val.is_null() {
            continue;
        }
        match (col_type, val) {
            (MYSQL_TYPE_LONGLONG, SqlValue::Integer(v)) => buf.put_i64_le(*v),
            (MYSQL_TYPE_LONGLONG, SqlValue::Real(v)) => buf.put_i64_le(*v as i64),
            (MYSQL_TYPE_LONGLONG, other) => {
                let parsed = other.as_str().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0);
                buf.put_i64_le(parsed);
            }
            (MYSQL_TYPE_DOUBLE, SqlValue::Real(v)) => buf.put_f64_le(*v),
            (MYSQL_TYPE_DOUBLE, SqlValue::Integer(v)) => buf.put_f64_le(*v as f64),
            (MYSQL_TYPE_DOUBLE, other) => {
                let parsed = other.as_str().and_then(|s| s.trim().parse::<f64>().ok()).unwrap_or(0.0);
                buf.put_f64_le(parsed);
            }
            (_, SqlValue::Blob(b)) => put_lenenc_str(&mut buf, b),
            (_, SqlValue::Text(s)) => put_lenenc_str(&mut buf, s.as_bytes()),
            (_, other) => {
                let s = other.to_string();
                put_lenenc_str(&mut buf, s.as_bytes());
            }
        }
    }
    buf.to_vec()
}
