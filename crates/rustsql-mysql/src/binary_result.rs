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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_stmt_execute_params_covers_all_binary_types_long_data_and_errors() {
        // 0 params fast path
        let mut cached = Vec::new();
        assert!(decode_stmt_execute_params(&[], 0, &mut cached, &HashMap::new()).unwrap().is_empty());

        // Truncated payload & truncated types error paths
        assert!(decode_stmt_execute_params(&[0], 1, &mut cached, &HashMap::new()).is_err());
        assert!(decode_stmt_execute_params(&[0, 1, MYSQL_TYPE_TINY], 1, &mut cached, &HashMap::new()).is_err());

        // Build payload with 16 params covering TINY(s/u), SHORT(s/u), YEAR, LONG(s/u),
        // LONGLONG(s/u + >i64::MAX), FLOAT, DOUBLE, DATE(0/4), DATETIME(0/7/11),
        // TIME(0/8/12), BLOB, VAR_STRING, NULL, unknown fallback type, and long_data blob/text.
        let types: Vec<(u8, u8)> = vec![
            (MYSQL_TYPE_TINY, 0x00),
            (MYSQL_TYPE_TINY, 0x80),
            (MYSQL_TYPE_SHORT, 0x00),
            (MYSQL_TYPE_SHORT, 0x80),
            (MYSQL_TYPE_YEAR, 0x00),
            (MYSQL_TYPE_LONG, 0x00),
            (MYSQL_TYPE_LONG, 0x80),
            (MYSQL_TYPE_LONGLONG, 0x00),
            (MYSQL_TYPE_LONGLONG, 0x80),
            (MYSQL_TYPE_LONGLONG, 0x80),
            (MYSQL_TYPE_FLOAT, 0x00),
            (MYSQL_TYPE_DOUBLE, 0x00),
            (MYSQL_TYPE_DATE, 0x00),
            (MYSQL_TYPE_DATE, 0x00),
            (MYSQL_TYPE_DATETIME, 0x00),
            (MYSQL_TYPE_DATETIME, 0x00),
            (MYSQL_TYPE_DATETIME, 0x00),
            (MYSQL_TYPE_TIME, 0x00),
            (MYSQL_TYPE_TIME, 0x00),
            (MYSQL_TYPE_TIME, 0x00),
            (MYSQL_TYPE_BLOB, 0x00),
            (MYSQL_TYPE_VAR_STRING, 0x00),
            (MYSQL_TYPE_NULL, 0x00),
            (0xfe, 0x00), // unknown fallback lenenc string
            (MYSQL_TYPE_BLOB, 0x00),       // overridden by long_data blob
            (MYSQL_TYPE_VAR_STRING, 0x00), // overridden by long_data text
        ];
        let param_count = types.len();
        let mut payload = vec![0u8; param_count.div_ceil(8)];
        payload.push(1); // new_params_bound = 1
        for (t, f) in &types {
            payload.push(*t);
            payload.push(*f);
        }
        payload.push((-2i8) as u8);
        payload.push(250u8);
        payload.extend_from_slice(&(-300i16).to_le_bytes());
        payload.extend_from_slice(&60000u16.to_le_bytes());
        payload.extend_from_slice(&2026u16.to_le_bytes());
        payload.extend_from_slice(&(-70000i32).to_le_bytes());
        payload.extend_from_slice(&3_000_000_000u32.to_le_bytes());
        payload.extend_from_slice(&(-9_000_000_000i64).to_le_bytes());
        payload.extend_from_slice(&42u64.to_le_bytes());
        payload.extend_from_slice(&u64::MAX.to_le_bytes());
        payload.extend_from_slice(&1.5f32.to_le_bytes());
        payload.extend_from_slice(&2.75f64.to_le_bytes());
        // DATE len=0 and len=4
        payload.push(0);
        payload.push(4);
        payload.extend_from_slice(&2026u16.to_le_bytes());
        payload.extend_from_slice(&[12, 26]);
        // DATETIME len=0, len=7, len=11
        payload.push(0);
        payload.push(7);
        payload.extend_from_slice(&2026u16.to_le_bytes());
        payload.extend_from_slice(&[12, 26, 9, 8, 7]);
        payload.push(11);
        payload.extend_from_slice(&2026u16.to_le_bytes());
        payload.extend_from_slice(&[12, 26, 9, 8, 7]);
        payload.extend_from_slice(&123456u32.to_le_bytes());
        // TIME len=0, len=8 (positive), len=12 (negative + micro)
        payload.push(0);
        payload.push(8);
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&[2, 3, 4]);
        payload.push(12);
        payload.push(1);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[5, 6, 7]);
        payload.extend_from_slice(&999u32.to_le_bytes());
        // BLOB, VAR_STRING, NULL (0 bytes), fallback lenenc
        payload.extend_from_slice(&[2, 0xaa, 0xbb]);
        payload.extend_from_slice(&[2, b'h', b'i']);
        payload.extend_from_slice(&[3, b'f', b'o', b'o']);

        let mut long_data = HashMap::new();
        long_data.insert(24u16, vec![1, 2, 3]);
        long_data.insert(25u16, b"longtext".to_vec());

        let vals = decode_stmt_execute_params(&payload, param_count, &mut cached, &long_data).unwrap();
        assert_eq!(vals[0], SqlValue::Integer(-2));
        assert_eq!(vals[1], SqlValue::Integer(250));
        assert_eq!(vals[2], SqlValue::Integer(-300));
        assert_eq!(vals[3], SqlValue::Integer(60000));
        assert_eq!(vals[4], SqlValue::Integer(2026));
        assert_eq!(vals[5], SqlValue::Integer(-70000));
        assert_eq!(vals[6], SqlValue::Integer(3_000_000_000));
        assert_eq!(vals[7], SqlValue::Integer(-9_000_000_000));
        assert_eq!(vals[8], SqlValue::Integer(42));
        assert_eq!(vals[9], SqlValue::Text(u64::MAX.to_string()));
        assert_eq!(vals[10], SqlValue::Real(1.5));
        assert_eq!(vals[11], SqlValue::Real(2.75));
        assert_eq!(vals[12], SqlValue::Text("0000-00-00".into()));
        assert_eq!(vals[13], SqlValue::Text("2026-12-26".into()));
        assert_eq!(vals[14], SqlValue::Text("0000-00-00 00:00:00".into()));
        assert_eq!(vals[15], SqlValue::Text("2026-12-26 09:08:07".into()));
        assert_eq!(vals[16], SqlValue::Text("2026-12-26 09:08:07.123456".into()));
        assert_eq!(vals[17], SqlValue::Text("00:00:00".into()));
        assert_eq!(vals[18], SqlValue::Text("26:03:04".into()));
        assert_eq!(vals[19], SqlValue::Text("-05:06:07.000999".into()));
        assert_eq!(vals[20], SqlValue::Blob(vec![0xaa, 0xbb]));
        assert_eq!(vals[21], SqlValue::Text("hi".into()));
        assert_eq!(vals[22], SqlValue::Null);
        assert_eq!(vals[23], SqlValue::Text("foo".into()));
        assert_eq!(vals[24], SqlValue::Blob(vec![1, 2, 3]));
        assert_eq!(vals[25], SqlValue::Text("longtext".into()));

        // Invalid DATE length, invalid TIME length, truncated param error paths
        assert!(decode_binary_value(&[3, 1, 2, 3], &mut 0, MYSQL_TYPE_DATE, false).is_err());
        assert!(decode_binary_value(&[3, 1, 2, 3], &mut 0, MYSQL_TYPE_TIME, false).is_err());
        assert!(decode_binary_value(&[1], &mut 0, MYSQL_TYPE_LONG, false).is_err());

        // encode_binary_row & encode_binary_row_with_types cover LONGLONG, DOUBLE, NEWDECIMAL, BLOB, VAR_STRING & NULL
        let cols = vec![
            ColumnMeta::new("i", "INTEGER"),
            ColumnMeta::new("r", "REAL"),
            ColumnMeta::new("d", "DECIMAL(10,2)"),
            ColumnMeta::new("b", "BLOB"),
            ColumnMeta::new("s", "TEXT"),
            ColumnMeta::new("n", "INTEGER"),
        ];
        let row = vec![
            SqlValue::Integer(99),
            SqlValue::Real(3.5),
            SqlValue::Text("12.50".into()),
            SqlValue::Blob(vec![7, 8]),
            SqlValue::Text("ok".into()),
            SqlValue::Null,
        ];
        let encoded = encode_binary_row(&cols, &row);
        assert_eq!(encoded[0], 0x00); // binary row header
        // 6 columns -> null bitmap is (6 + 7 + 2)/8 = 1 byte; col index 5 -> bit (5 + 2) = 7
        assert_eq!(encoded[1], 1 << 7, "NULL bitmap must set bit 7 for col 5");
        let mut rpos = 2usize;
        assert_eq!(
            decode_binary_value(&encoded, &mut rpos, MYSQL_TYPE_LONGLONG, false).unwrap(),
            SqlValue::Integer(99)
        );
        assert_eq!(
            decode_binary_value(&encoded, &mut rpos, MYSQL_TYPE_DOUBLE, false).unwrap(),
            SqlValue::Real(3.5)
        );
        assert_eq!(
            decode_binary_value(&encoded, &mut rpos, MYSQL_TYPE_NEWDECIMAL, false).unwrap(),
            SqlValue::Text("12.50".into())
        );
        assert_eq!(
            decode_binary_value(&encoded, &mut rpos, MYSQL_TYPE_BLOB, false).unwrap(),
            SqlValue::Blob(vec![7, 8])
        );
        assert_eq!(
            decode_binary_value(&encoded, &mut rpos, MYSQL_TYPE_VAR_STRING, false).unwrap(),
            SqlValue::Text("ok".into())
        );
        assert_eq!(rpos, encoded.len());

        // Also verify integer-in-DOUBLE, float-in-LONGLONG, and fallback string encoding roundtrip
        let mixed_types = vec![MYSQL_TYPE_DOUBLE, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING];
        let mixed_row = vec![SqlValue::Integer(5), SqlValue::Real(2.0), SqlValue::Integer(7)];
        let enc_mixed = encode_binary_row_with_types(&mixed_types, &mixed_row);
        assert_eq!(enc_mixed[0], 0x00);
        assert_eq!(enc_mixed[1], 0x00);
        let mut mpos = 2usize;
        assert_eq!(
            decode_binary_value(&enc_mixed, &mut mpos, MYSQL_TYPE_DOUBLE, false).unwrap(),
            SqlValue::Real(5.0)
        );
        assert_eq!(
            decode_binary_value(&enc_mixed, &mut mpos, MYSQL_TYPE_LONGLONG, false).unwrap(),
            SqlValue::Integer(2)
        );
        assert_eq!(
            decode_binary_value(&enc_mixed, &mut mpos, MYSQL_TYPE_VAR_STRING, false).unwrap(),
            SqlValue::Text("7".into())
        );
        assert_eq!(mpos, enc_mixed.len());
    }
}
