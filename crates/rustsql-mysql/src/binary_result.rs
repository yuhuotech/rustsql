use crate::packet::{
    MYSQL_TYPE_BLOB, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_FLOAT, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
    MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT, MYSQL_TYPE_STRING, MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING,
    put_lenenc_str, read_lenenc_int,
};
use bytes::{BufMut, BytesMut};
use rustsql_common::{ColumnMeta, Result, RustSqlError, SqlValue};

/// Decode parameters from MySQL `COM_STMT_EXECUTE` payload (starting after stmt_id, flags, iter_count).
pub fn decode_stmt_execute_params(
    data: &[u8],
    param_count: usize,
    cached_types: &mut Vec<(u8, bool)>,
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
        if pos + param_count * 2 > data.len() {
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
            Ok(SqlValue::Integer(i64::from_le_bytes(arr)))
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
        MYSQL_TYPE_BLOB | 0xf9..=0xfb => {
            let len = read_lenenc_int(data, pos)? as usize;
            ensure(data, *pos, len)?;
            let b = data[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(SqlValue::Blob(b))
        }
        MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_STRING | 0x0f /* VARCHAR */ | 0x00 | 0xf6 /* DECIMAL */ => {
            let len = read_lenenc_int(data, pos)? as usize;
            ensure(data, *pos, len)?;
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(SqlValue::Text(s))
        }
        _ => {
            // Fallback: length-encoded string/bytes
            let len = read_lenenc_int(data, pos)? as usize;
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

/// Resolve wire MySQL column types for binary resultsets so mixed SQLite dynamic values
/// never emit length-encoded strings into a column advertised as fixed-width LONGLONG/DOUBLE.
pub fn resolve_binary_column_types(columns: &[ColumnMeta], rows: &[Vec<SqlValue>]) -> Vec<u8> {
    let mut types: Vec<u8> = columns
        .iter()
        .map(crate::packet::mysql_type_for_column)
        .collect();
    for (col_idx, col_type) in types.iter_mut().enumerate() {
        if *col_type == MYSQL_TYPE_LONGLONG || *col_type == MYSQL_TYPE_DOUBLE {
            let mut has_incompatible = false;
            for row in rows {
                if let Some(val) = row.get(col_idx) {
                    match (*col_type, val) {
                        (_, SqlValue::Null) => {}
                        (MYSQL_TYPE_LONGLONG, SqlValue::Integer(_)) => {}
                        (MYSQL_TYPE_DOUBLE, SqlValue::Real(_) | SqlValue::Integer(_)) => {}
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
    types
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
