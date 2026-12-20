use crate::message::{ColumnDef, Message, MsgType, RowChunkData};
use bytes::{Buf, BufMut, BytesMut};
use rustsql_common::{
    CdcBatch, CdcEvent, CdcOp, CdcStatus, EngineHint, EngineKind, QueryParams, Result,
    RustSqlError, SqlValue,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_MAGIC: [u8; 2] = [0x52, 0x53]; // "RS"
pub const FRAME_HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024 * 1024;
/// Tight frame ceiling for pre-authentication handshake messages (AuthHello / AuthResponse).
pub const MAX_HANDSHAKE_PAYLOAD_LEN: usize = 64 * 1024;
pub const PROTO_VERSION: u16 = 1;

pub const FLAG_COMPRESSED: u8 = 0x01;
pub const FLAG_ARROW_IPC: u8 = 0x02;
pub const FLAG_MORE: u8 = 0x04;

pub const CAP_ZSTD: u32 = 0x01;
pub const CAP_ARROW_IPC: u32 = 0x02;
pub const CAP_CDC: u32 = 0x04;

const ZSTD_COMPRESS_THRESHOLD: usize = 2048;
const ZSTD_OFFLOAD_THRESHOLD: usize = 64 * 1024;

pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &Message,
    allow_zstd: bool,
) -> Result<()> {
    let mut flags = 0u8;
    let raw_payload = encode_payload(msg, &mut flags)?;

    // Validate uncompressed payload size BEFORE compressing so peers never receive
    // a frame whose decompressed size exceeds MAX_PAYLOAD_LEN.
    if raw_payload.len() > MAX_PAYLOAD_LEN {
        return Err(RustSqlError::Protocol(format!(
            "frame payload too large: {} bytes (limit {MAX_PAYLOAD_LEN})",
            raw_payload.len()
        )));
    }

    let payload = if allow_zstd && raw_payload.len() >= ZSTD_COMPRESS_THRESHOLD {
        if raw_payload.len() >= ZSTD_OFFLOAD_THRESHOLD {
            let raw_len = raw_payload.len();
            let input = raw_payload;
            let (orig, res) = tokio::task::spawn_blocking(move || {
                let c = zstd::bulk::compress(&input, 1);
                (input, c)
            })
            .await
            .map_err(|e| RustSqlError::Internal(format!("zstd compress task error: {e}")))?;
            match res {
                Ok(compressed) if compressed.len() < raw_len => {
                    flags |= FLAG_COMPRESSED;
                    compressed
                }
                _ => orig,
            }
        } else {
            match zstd::bulk::compress(&raw_payload, 1) {
                Ok(compressed) if compressed.len() < raw_payload.len() => {
                    flags |= FLAG_COMPRESSED;
                    compressed
                }
                _ => raw_payload,
            }
        }
    } else {
        raw_payload
    };

    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(RustSqlError::Protocol(format!(
            "frame payload too large: {} bytes",
            payload.len()
        )));
    }

    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = FRAME_MAGIC[0];
    header[1] = FRAME_MAGIC[1];
    header[2] = msg.msg_type() as u8;
    header[3] = flags;
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());

    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(&payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Message>> {
    read_message_limited(reader, MAX_PAYLOAD_LEN, true).await
}

/// Read a single frame with explicit upper bound on payload size and compression allowance
/// (used during pre-auth handshake and post-auth capability enforcement).
pub async fn read_message_limited<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_len: usize,
    allow_compressed: bool,
) -> Result<Option<Message>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(RustSqlError::Io(e.to_string())),
    }

    if header[0] != FRAME_MAGIC[0] || header[1] != FRAME_MAGIC[1] {
        return Err(RustSqlError::Protocol(format!(
            "invalid frame magic: {:02x} {:02x}",
            header[0], header[1]
        )));
    }

    let msg_type = MsgType::from_u8(header[2])
        .ok_or_else(|| RustSqlError::Protocol(format!("unknown message type: 0x{:02x}", header[2])))?;
    let flags = header[3];
    let payload_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;

    if payload_len > max_payload_len {
        return Err(RustSqlError::Protocol(format!(
            "payload length {payload_len} exceeds limit {max_payload_len}"
        )));
    }

    if (flags & FLAG_COMPRESSED) != 0 && !allow_compressed {
        return Err(RustSqlError::Protocol(
            "compressed frame received when compression is not allowed".to_string(),
        ));
    }

    let mut payload = Vec::new();
    let mut remaining = payload_len;
    while remaining > 0 {
        let step = remaining.min(64 * 1024);
        let start = payload.len();
        payload.resize(start + step, 0);
        reader.read_exact(&mut payload[start..]).await?;
        remaining -= step;
    }

    let decoded_payload = if flags & FLAG_COMPRESSED != 0 {
        tokio::task::spawn_blocking(move || decompress_zstd_bounded(&payload, max_payload_len))
            .await
            .map_err(|e| RustSqlError::Internal(format!("zstd decompress task error: {e}")))??
    } else {
        payload
    };

    let msg = decode_payload(msg_type, flags, &decoded_payload)?;
    Ok(Some(msg))
}

fn encode_payload(msg: &Message, flags: &mut u8) -> Result<Vec<u8>> {
    let mut buf = BytesMut::new();
    match msg {
        Message::AuthHello {
            proto_version,
            username,
            database,
            client_caps,
        } => {
            buf.put_u16(*proto_version);
            put_str(&mut buf, username);
            put_str(&mut buf, database);
            buf.put_u32(*client_caps);
        }
        Message::AuthChallenge {
            nonce,
            server_version,
            server_caps,
        } => {
            buf.put_slice(nonce);
            put_str(&mut buf, server_version);
            buf.put_u32(*server_caps);
        }
        Message::AuthResponse { auth_mac } => {
            buf.put_slice(auth_mac);
        }
        Message::AuthOk {
            session_id,
            database,
        } => {
            buf.put_u64(*session_id);
            put_str(&mut buf, database);
        }
        Message::Query { hint, sql, params } => {
            buf.put_u8(*hint as u8);
            put_str(&mut buf, sql);
            put_params(&mut buf, params);
        }
        Message::Prepare { sql } => {
            put_str(&mut buf, sql);
        }
        Message::PrepareOk {
            stmt_id,
            param_count,
        } => {
            buf.put_u32(*stmt_id);
            buf.put_u32(*param_count);
        }
        Message::Execute {
            stmt_id,
            hint,
            params,
        } => {
            buf.put_u32(*stmt_id);
            buf.put_u8(*hint as u8);
            put_params(&mut buf, params);
        }
        Message::CloseStmt { stmt_id } => {
            buf.put_u32(*stmt_id);
        }
        Message::ResultHeader { engine, columns } => {
            buf.put_u8(*engine as u8);
            buf.put_u32(columns.len() as u32);
            for col in columns {
                put_str(&mut buf, &col.name);
                put_str(&mut buf, &col.decl_type);
            }
        }
        Message::RowChunk { data, more } => {
            if *more {
                *flags |= FLAG_MORE;
            }
            match data {
                RowChunkData::CompactRows(rows) => {
                    buf.put_u32(rows.len() as u32);
                    let col_count = rows.first().map(|r| r.len()).unwrap_or(0) as u32;
                    buf.put_u32(col_count);
                    for row in rows {
                        for val in row {
                            put_value(&mut buf, val);
                        }
                    }
                }
                RowChunkData::ArrowIpc(ipc_bytes) => {
                    *flags |= FLAG_ARROW_IPC;
                    buf.put_slice(ipc_bytes);
                }
            }
        }
        Message::ResultEnd {
            engine,
            rows_affected,
            last_insert_rowid,
            total_rows,
            elapsed_us,
        } => {
            buf.put_u8(*engine as u8);
            buf.put_u64(*rows_affected);
            buf.put_i64(*last_insert_rowid);
            buf.put_u64(*total_rows);
            buf.put_u64(*elapsed_us);
        }
        Message::Error {
            code,
            sqlite_code,
            message,
        } => {
            buf.put_u32(*code);
            buf.put_i32(*sqlite_code);
            put_str(&mut buf, message);
        }
        Message::Ping | Message::Pong | Message::DumpDb | Message::CdcStatus => {}
        Message::UseDb { database } => {
            put_str(&mut buf, database);
        }
        Message::DumpChunk { data, more } => {
            if *more {
                *flags |= FLAG_MORE;
            }
            buf.put_slice(data);
        }
        Message::CdcStatusResp(st) => {
            buf.put_u8(u8::from(st.enabled));
            put_str(&mut buf, &st.db_uuid);
            buf.put_u64(st.min_event_id);
            buf.put_u64(st.latest_event_id);
            buf.put_u64(st.pruned_through_id);
            buf.put_u64(st.committed_seq);
            buf.put_u64(st.retention_secs);
        }
        Message::CdcFetch {
            after_event_id,
            tables,
            limit,
            wait_ms,
        } => {
            buf.put_u64(*after_event_id);
            buf.put_u32(tables.len() as u32);
            for t in tables {
                put_str(&mut buf, t);
            }
            buf.put_u32(*limit);
            buf.put_u32(*wait_ms);
        }
        Message::CdcBatch(batch) => {
            put_str(&mut buf, &batch.db_uuid);
            buf.put_u64(batch.latest_event_id);
            buf.put_u64(batch.pruned_through_id);
            let mut bflags = 0u8;
            if batch.gap_detected {
                bflags |= 0x01;
            }
            if batch.has_more {
                bflags |= 0x02;
            }
            buf.put_u8(bflags);
            buf.put_u32(batch.events.len() as u32);
            for ev in &batch.events {
                buf.put_u64(ev.event_id);
                buf.put_u64(ev.committed_seq);
                buf.put_i64(ev.ts_ms);
                put_str(&mut buf, &ev.table);
                buf.put_u8(ev.op as u8);
                buf.put_i64(ev.rowid);
                buf.put_i64(ev.old_rowid);
                buf.put_u32(ev.columns.len() as u32);
                for c in &ev.columns {
                    put_str(&mut buf, c);
                }
                let mut pflags = 0u8;
                if ev.before.is_some() {
                    pflags |= 0x01;
                }
                if ev.after.is_some() {
                    pflags |= 0x02;
                }
                if ev.ddl_sql.is_some() {
                    pflags |= 0x04;
                }
                buf.put_u8(pflags);
                if let Some(vals) = &ev.before {
                    buf.put_u32(vals.len() as u32);
                    for v in vals {
                        put_value(&mut buf, v);
                    }
                }
                if let Some(vals) = &ev.after {
                    buf.put_u32(vals.len() as u32);
                    for v in vals {
                        put_value(&mut buf, v);
                    }
                }
                if let Some(sql) = &ev.ddl_sql {
                    put_str(&mut buf, sql);
                }
            }
        }
    }
    Ok(buf.to_vec())
}

fn decode_payload(msg_type: MsgType, flags: u8, data: &[u8]) -> Result<Message> {
    let mut cur = data;
    let msg = match msg_type {
        MsgType::AuthHello => {
            let proto_version = get_u16(&mut cur)?;
            let username = get_str(&mut cur)?;
            let database = get_str(&mut cur)?;
            let client_caps = get_u32(&mut cur)?;
            Message::AuthHello {
                proto_version,
                username,
                database,
                client_caps,
            }
        }
        MsgType::AuthChallenge => {
            let nonce = get_bytes32(&mut cur)?;
            let server_version = get_str(&mut cur)?;
            let server_caps = get_u32(&mut cur)?;
            Message::AuthChallenge {
                nonce,
                server_version,
                server_caps,
            }
        }
        MsgType::AuthResponse => {
            let auth_mac = get_bytes32(&mut cur)?;
            Message::AuthResponse { auth_mac }
        }
        MsgType::AuthOk => {
            let session_id = get_u64(&mut cur)?;
            let database = get_str(&mut cur)?;
            Message::AuthOk {
                session_id,
                database,
            }
        }
        MsgType::Query => {
            let hint = EngineHint::from_u8(get_u8(&mut cur)?);
            let sql = get_str(&mut cur)?;
            let params = get_params(&mut cur)?;
            Message::Query { hint, sql, params }
        }
        MsgType::Prepare => {
            let sql = get_str(&mut cur)?;
            Message::Prepare { sql }
        }
        MsgType::PrepareOk => {
            let stmt_id = get_u32(&mut cur)?;
            let param_count = get_u32(&mut cur)?;
            Message::PrepareOk {
                stmt_id,
                param_count,
            }
        }
        MsgType::Execute => {
            let stmt_id = get_u32(&mut cur)?;
            let hint = EngineHint::from_u8(get_u8(&mut cur)?);
            let params = get_params(&mut cur)?;
            Message::Execute {
                stmt_id,
                hint,
                params,
            }
        }
        MsgType::CloseStmt => {
            let stmt_id = get_u32(&mut cur)?;
            Message::CloseStmt { stmt_id }
        }
        MsgType::ResultHeader => {
            let engine = EngineKind::from_u8(get_u8(&mut cur)?);
            let col_count = get_u32(&mut cur)? as usize;
            // Each ColumnDef requires at least 8 bytes (two u32 lengths)
            if col_count > cur.len() / 8 {
                return Err(RustSqlError::Protocol(format!(
                    "ResultHeader col_count {col_count} exceeds frame bounds"
                )));
            }
            let mut columns = Vec::with_capacity(col_count);
            for _ in 0..col_count {
                let name = get_str(&mut cur)?;
                let decl_type = get_str(&mut cur)?;
                columns.push(ColumnDef { name, decl_type });
            }
            Message::ResultHeader { engine, columns }
        }
        MsgType::RowChunk => {
            let more = flags & FLAG_MORE != 0;
            if flags & FLAG_ARROW_IPC != 0 {
                Message::RowChunk {
                    data: RowChunkData::ArrowIpc(cur.to_vec()),
                    more,
                }
            } else {
                let row_count = get_u32(&mut cur)? as usize;
                let col_count = get_u32(&mut cur)? as usize;
                if row_count > 0 && col_count == 0 {
                    return Err(RustSqlError::Protocol(format!(
                        "RowChunk invalid dimensions: {row_count} rows with 0 columns"
                    )));
                }
                // Each cell takes at least 1 byte (type tag)
                let min_bytes = row_count.checked_mul(col_count).ok_or_else(|| {
                    RustSqlError::Protocol("RowChunk dimensions overflow".to_string())
                })?;
                if min_bytes > cur.len() {
                    return Err(RustSqlError::Protocol(format!(
                        "RowChunk cells ({row_count}x{col_count}) exceed frame bounds"
                    )));
                }
                let mut rows = Vec::with_capacity(row_count);
                for _ in 0..row_count {
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        row.push(get_value(&mut cur)?);
                    }
                    rows.push(row);
                }
                Message::RowChunk {
                    data: RowChunkData::CompactRows(rows),
                    more,
                }
            }
        }
        MsgType::ResultEnd => {
            let engine = EngineKind::from_u8(get_u8(&mut cur)?);
            let rows_affected = get_u64(&mut cur)?;
            let last_insert_rowid = get_i64(&mut cur)?;
            let total_rows = get_u64(&mut cur)?;
            let elapsed_us = get_u64(&mut cur)?;
            Message::ResultEnd {
                engine,
                rows_affected,
                last_insert_rowid,
                total_rows,
                elapsed_us,
            }
        }
        MsgType::Error => {
            let code = get_u32(&mut cur)?;
            let sqlite_code = get_i32(&mut cur)?;
            let message = get_str(&mut cur)?;
            Message::Error {
                code,
                sqlite_code,
                message,
            }
        }
        MsgType::Ping => Message::Ping,
        MsgType::Pong => Message::Pong,
        MsgType::UseDb => {
            let database = get_str(&mut cur)?;
            Message::UseDb { database }
        }
        MsgType::DumpDb => Message::DumpDb,
        MsgType::DumpChunk => Message::DumpChunk {
            data: cur.to_vec(),
            more: flags & FLAG_MORE != 0,
        },
        MsgType::CdcStatus => Message::CdcStatus,
        MsgType::CdcStatusResp => {
            let enabled = get_u8(&mut cur)? != 0;
            let db_uuid = get_str(&mut cur)?;
            let min_event_id = get_u64(&mut cur)?;
            let latest_event_id = get_u64(&mut cur)?;
            let pruned_through_id = get_u64(&mut cur)?;
            let committed_seq = get_u64(&mut cur)?;
            let retention_secs = get_u64(&mut cur)?;
            Message::CdcStatusResp(CdcStatus {
                enabled,
                db_uuid,
                min_event_id,
                latest_event_id,
                pruned_through_id,
                committed_seq,
                retention_secs,
            })
        }
        MsgType::CdcFetch => {
            let after_event_id = get_u64(&mut cur)?;
            let table_count = get_u32(&mut cur)? as usize;
            if table_count > cur.len() / 4 {
                return Err(RustSqlError::Protocol(format!(
                    "CdcFetch table_count {table_count} exceeds frame bounds"
                )));
            }
            let mut tables = Vec::with_capacity(table_count);
            for _ in 0..table_count {
                tables.push(get_str(&mut cur)?);
            }
            let limit = get_u32(&mut cur)?;
            let wait_ms = get_u32(&mut cur)?;
            Message::CdcFetch {
                after_event_id,
                tables,
                limit,
                wait_ms,
            }
        }
        MsgType::CdcBatch => {
            let db_uuid = get_str(&mut cur)?;
            let latest_event_id = get_u64(&mut cur)?;
            let pruned_through_id = get_u64(&mut cur)?;
            let bflags = get_u8(&mut cur)?;
            let gap_detected = (bflags & 0x01) != 0;
            let has_more = (bflags & 0x02) != 0;
            let event_count = get_u32(&mut cur)? as usize;
            // Minimum encoded size per CdcEvent is 50 bytes (u64*2 + i64*3 + u32 table len + u8 op + u32 col_count + u8 pflags)
            if event_count > cur.len() / 50 {
                return Err(RustSqlError::Protocol(format!(
                    "CdcBatch event_count {event_count} exceeds frame bounds"
                )));
            }
            let mut events = Vec::with_capacity(event_count);
            for _ in 0..event_count {
                let event_id = get_u64(&mut cur)?;
                let committed_seq = get_u64(&mut cur)?;
                let ts_ms = get_i64(&mut cur)?;
                let table = get_str(&mut cur)?;
                let op_raw = get_u8(&mut cur)?;
                let op = CdcOp::from_u8(op_raw).ok_or_else(|| {
                    RustSqlError::Protocol(format!("invalid CdcOp tag: {op_raw}"))
                })?;
                let rowid = get_i64(&mut cur)?;
                let old_rowid = get_i64(&mut cur)?;
                let col_count = get_u32(&mut cur)? as usize;
                if col_count > cur.len() / 4 {
                    return Err(RustSqlError::Protocol(format!(
                        "CdcEvent col_count {col_count} exceeds frame bounds"
                    )));
                }
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    columns.push(get_str(&mut cur)?);
                }
                let pflags = get_u8(&mut cur)?;
                let before = if (pflags & 0x01) != 0 {
                    let n = get_u32(&mut cur)? as usize;
                    if n > cur.len() {
                        return Err(RustSqlError::Protocol(format!(
                            "CdcEvent before count {n} exceeds frame bounds"
                        )));
                    }
                    let mut vals = Vec::with_capacity(n);
                    for _ in 0..n {
                        vals.push(get_value(&mut cur)?);
                    }
                    Some(vals)
                } else {
                    None
                };
                let after = if (pflags & 0x02) != 0 {
                    let n = get_u32(&mut cur)? as usize;
                    if n > cur.len() {
                        return Err(RustSqlError::Protocol(format!(
                            "CdcEvent after count {n} exceeds frame bounds"
                        )));
                    }
                    let mut vals = Vec::with_capacity(n);
                    for _ in 0..n {
                        vals.push(get_value(&mut cur)?);
                    }
                    Some(vals)
                } else {
                    None
                };
                let ddl_sql = if (pflags & 0x04) != 0 {
                    Some(get_str(&mut cur)?)
                } else {
                    None
                };
                events.push(CdcEvent {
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
                });
            }
            Message::CdcBatch(CdcBatch {
                db_uuid,
                latest_event_id,
                pruned_through_id,
                gap_detected,
                has_more,
                events,
            })
        }
    };
    Ok(msg)
}

fn put_str(buf: &mut BytesMut, s: &str) {
    buf.put_u32(s.len() as u32);
    buf.put_slice(s.as_bytes());
}

fn put_bytes(buf: &mut BytesMut, b: &[u8]) {
    buf.put_u32(b.len() as u32);
    buf.put_slice(b);
}

fn put_value(buf: &mut BytesMut, val: &SqlValue) {
    match val {
        SqlValue::Null => buf.put_u8(0),
        SqlValue::Integer(v) => {
            buf.put_u8(1);
            buf.put_i64(*v);
        }
        SqlValue::Real(v) => {
            buf.put_u8(2);
            buf.put_f64(*v);
        }
        SqlValue::Text(s) => {
            buf.put_u8(3);
            put_str(buf, s);
        }
        SqlValue::Blob(b) => {
            buf.put_u8(4);
            put_bytes(buf, b);
        }
    }
}

fn put_params(buf: &mut BytesMut, params: &QueryParams) {
    match params {
        QueryParams::None => buf.put_u8(0),
        QueryParams::Positional(vals) => {
            buf.put_u8(1);
            buf.put_u32(vals.len() as u32);
            for v in vals {
                put_value(buf, v);
            }
        }
        QueryParams::Named(pairs) => {
            buf.put_u8(2);
            buf.put_u32(pairs.len() as u32);
            for (k, v) in pairs {
                put_str(buf, k);
                put_value(buf, v);
            }
        }
    }
}

fn ensure_remaining(cur: &[u8], n: usize) -> Result<()> {
    if cur.len() < n {
        return Err(RustSqlError::Protocol(format!(
            "unexpected EOF decoding frame: need {n} bytes, have {}",
            cur.len()
        )));
    }
    Ok(())
}

fn get_u8(cur: &mut &[u8]) -> Result<u8> {
    ensure_remaining(cur, 1)?;
    Ok(cur.get_u8())
}

fn get_u16(cur: &mut &[u8]) -> Result<u16> {
    ensure_remaining(cur, 2)?;
    Ok(cur.get_u16())
}

fn get_u32(cur: &mut &[u8]) -> Result<u32> {
    ensure_remaining(cur, 4)?;
    Ok(cur.get_u32())
}

fn get_i32(cur: &mut &[u8]) -> Result<i32> {
    ensure_remaining(cur, 4)?;
    Ok(cur.get_i32())
}

fn get_u64(cur: &mut &[u8]) -> Result<u64> {
    ensure_remaining(cur, 8)?;
    Ok(cur.get_u64())
}

fn get_i64(cur: &mut &[u8]) -> Result<i64> {
    ensure_remaining(cur, 8)?;
    Ok(cur.get_i64())
}

fn get_f64(cur: &mut &[u8]) -> Result<f64> {
    ensure_remaining(cur, 8)?;
    Ok(cur.get_f64())
}

fn get_bytes32(cur: &mut &[u8]) -> Result<[u8; 32]> {
    ensure_remaining(cur, 32)?;
    let mut out = [0u8; 32];
    cur.copy_to_slice(&mut out);
    Ok(out)
}

fn get_bytes(cur: &mut &[u8]) -> Result<Vec<u8>> {
    let len = get_u32(cur)? as usize;
    ensure_remaining(cur, len)?;
    let mut out = vec![0u8; len];
    cur.copy_to_slice(&mut out);
    Ok(out)
}

fn get_str(cur: &mut &[u8]) -> Result<String> {
    let bytes = get_bytes(cur)?;
    String::from_utf8(bytes)
        .map_err(|e| RustSqlError::Protocol(format!("invalid UTF-8 string in frame: {e}")))
}

fn get_value(cur: &mut &[u8]) -> Result<SqlValue> {
    let tag = get_u8(cur)?;
    match tag {
        0 => Ok(SqlValue::Null),
        1 => Ok(SqlValue::Integer(get_i64(cur)?)),
        2 => Ok(SqlValue::Real(get_f64(cur)?)),
        3 => Ok(SqlValue::Text(get_str(cur)?)),
        4 => Ok(SqlValue::Blob(get_bytes(cur)?)),
        other => Err(RustSqlError::Protocol(format!(
            "invalid SqlValue tag: {other}"
        ))),
    }
}

fn get_params(cur: &mut &[u8]) -> Result<QueryParams> {
    let mode = get_u8(cur)?;
    match mode {
        0 => Ok(QueryParams::None),
        1 => {
            let count = get_u32(cur)? as usize;
            // Each positional value requires at least 1 byte (type tag)
            if count > cur.len() {
                return Err(RustSqlError::Protocol(format!(
                    "positional param count {count} exceeds frame bounds"
                )));
            }
            let mut vals = Vec::with_capacity(count);
            for _ in 0..count {
                vals.push(get_value(cur)?);
            }
            Ok(QueryParams::Positional(vals))
        }
        2 => {
            let count = get_u32(cur)? as usize;
            // Each named param requires at least 4-byte name len + 1-byte value tag
            if count > cur.len() / 5 {
                return Err(RustSqlError::Protocol(format!(
                    "named param count {count} exceeds frame bounds"
                )));
            }
            let mut pairs = Vec::with_capacity(count);
            for _ in 0..count {
                let k = get_str(cur)?;
                let v = get_value(cur)?;
                pairs.push((k, v));
            }
            Ok(QueryParams::Named(pairs))
        }
        other => Err(RustSqlError::Protocol(format!(
            "invalid param mode: {other}"
        ))),
    }
}

fn decompress_zstd_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| RustSqlError::Protocol(format!("zstd decoder init failed: {e}")))?;
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| RustSqlError::Protocol(format!("zstd decompress failed: {e}")))?;
    if out.len() > max_bytes {
        return Err(RustSqlError::Protocol(format!(
            "decompressed zstd payload exceeds limit {max_bytes}"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_messages_and_zstd() {
        let mut buf = Vec::new();
        let big_rows: Vec<Vec<SqlValue>> = (0..300)
            .map(|i| {
                vec![
                    SqlValue::Integer(i),
                    SqlValue::Real(i as f64 * 1.5),
                    SqlValue::Text(format!("department_{}", i % 10)),
                    SqlValue::Blob(vec![1, 2, 3, 4]),
                    SqlValue::Null,
                ]
            })
            .collect();

        let original = Message::RowChunk {
            data: RowChunkData::CompactRows(big_rows),
            more: true,
        };
        write_message(&mut buf, &original, true).await.unwrap();
        assert_ne!(buf[3] & FLAG_COMPRESSED, 0, "large payload should be zstd compressed");

        let mut slice = buf.as_slice();
        let decoded = read_message(&mut slice).await.unwrap().unwrap();
        assert_eq!(decoded, original);
    }

    #[tokio::test]
    async fn reject_malicious_counts_and_zstd_bomb() {
        // 1. Forged ResultHeader claiming 0xFFFF_FFFF columns in 5-byte payload
        let mut frame = vec![0x52, 0x53, MsgType::ResultHeader as u8, 0, 0, 0, 0, 5];
        frame.push(0); // engine
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut slice = frame.as_slice();
        assert!(read_message(&mut slice).await.is_err());

        // 2. Forged Query with 0xFFFF_FFFF positional params
        let mut qframe = vec![0x52, 0x53, MsgType::Query as u8, 0, 0, 0, 0, 10];
        qframe.push(0); // hint
        qframe.extend_from_slice(&0u32.to_be_bytes()); // empty sql
        qframe.push(1); // positional
        qframe.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut slice = qframe.as_slice();
        assert!(read_message(&mut slice).await.is_err());

        // 3. Forged 16-byte RowChunk with row_count = u32::MAX, col_count = 0 (OOM DoS guard)
        let mut rframe = vec![0x52, 0x53, MsgType::RowChunk as u8, 0, 0, 0, 0, 8];
        rframe.extend_from_slice(&u32::MAX.to_be_bytes());
        rframe.extend_from_slice(&0u32.to_be_bytes());
        let mut slice = rframe.as_slice();
        assert!(read_message(&mut slice).await.is_err());

        // 4. Handshake frame reader rejects compressed & oversized frames
        let mut zframe = vec![0x52, 0x53, MsgType::Ping as u8, FLAG_COMPRESSED, 0, 0, 0, 0];
        let mut slice = zframe.as_slice();
        assert!(read_message_limited(&mut slice, MAX_HANDSHAKE_PAYLOAD_LEN, false).await.is_err());
        zframe[3] = 0;
        let mut slice = zframe.as_slice();
        assert!(read_message_limited(&mut slice, MAX_HANDSHAKE_PAYLOAD_LEN, false).await.is_ok());

        // 5. Zstd decompression limit enforcement
        let raw = vec![b'A'; 64 * 1024];
        let compressed = zstd::bulk::compress(&raw, 1).unwrap();
        assert!(decompress_zstd_bounded(&compressed, 1024).is_err());
        assert_eq!(
            decompress_zstd_bounded(&compressed, 64 * 1024).unwrap().len(),
            64 * 1024
        );
    }

    #[tokio::test]
    async fn roundtrip_cdc_messages_and_bounds() {
        let msgs = vec![
            Message::CdcStatus,
            Message::CdcStatusResp(CdcStatus {
                enabled: true,
                db_uuid: "rs-db-0123456789abcdef".to_string(),
                min_event_id: 11,
                latest_event_id: 25,
                pruned_through_id: 10,
                committed_seq: 9,
                retention_secs: 259200,
            }),
            Message::CdcFetch {
                after_event_id: 10,
                tables: vec!["orders".to_string(), "users".to_string()],
                limit: 500,
                wait_ms: 2000,
            },
            Message::CdcBatch(CdcBatch {
                db_uuid: "rs-db-0123456789abcdef".to_string(),
                latest_event_id: 14,
                pruned_through_id: 10,
                gap_detected: false,
                has_more: true,
                events: vec![
                    CdcEvent {
                        event_id: 11,
                        committed_seq: 5,
                        ts_ms: 1700000000123,
                        table: "orders".to_string(),
                        op: CdcOp::Insert,
                        rowid: 1,
                        old_rowid: 0,
                        columns: vec!["id".into(), "amt".into(), "raw".into(), "note".into()],
                        before: None,
                        after: Some(vec![
                            SqlValue::Integer(101),
                            SqlValue::Real(99.5),
                            SqlValue::Blob(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                            SqlValue::Null,
                        ]),
                        ddl_sql: None,
                    },
                    CdcEvent {
                        event_id: 12,
                        committed_seq: 6,
                        ts_ms: 1700000000456,
                        table: "orders".to_string(),
                        op: CdcOp::Update,
                        rowid: 1,
                        old_rowid: 1,
                        columns: vec!["id".into(), "amt".into()],
                        before: Some(vec![SqlValue::Integer(101), SqlValue::Real(99.5)]),
                        after: Some(vec![SqlValue::Integer(101), SqlValue::Real(120.0)]),
                        ddl_sql: None,
                    },
                    CdcEvent {
                        event_id: 13,
                        committed_seq: 7,
                        ts_ms: 1700000000789,
                        table: "orders".to_string(),
                        op: CdcOp::Delete,
                        rowid: 0,
                        old_rowid: 1,
                        columns: vec!["id".into(), "amt".into()],
                        before: Some(vec![SqlValue::Integer(101), SqlValue::Real(120.0)]),
                        after: None,
                        ddl_sql: None,
                    },
                    CdcEvent {
                        event_id: 14,
                        committed_seq: 8,
                        ts_ms: 1700000001000,
                        table: "orders".to_string(),
                        op: CdcOp::Ddl,
                        rowid: 0,
                        old_rowid: 0,
                        columns: vec![],
                        before: None,
                        after: None,
                        ddl_sql: Some("ALTER TABLE orders ADD COLUMN tag TEXT".to_string()),
                    },
                ],
            }),
        ];

        for msg in msgs {
            let mut buf = Vec::new();
            write_message(&mut buf, &msg, true).await.unwrap();
            let mut slice = buf.as_slice();
            let decoded = read_message(&mut slice).await.unwrap().unwrap();
            assert_eq!(decoded, msg);
        }

        // Forged CdcFetch with huge table_count must fail cleanly
        let mut bad = vec![0x52, 0x53, MsgType::CdcFetch as u8, 0, 0, 0, 0, 12];
        bad.extend_from_slice(&0u64.to_be_bytes());
        bad.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut slice = bad.as_slice();
        assert!(read_message(&mut slice).await.is_err());

        // Forged CdcBatch with huge event_count must fail cleanly
        let mut bad_b = vec![0x52, 0x53, MsgType::CdcBatch as u8, 0, 0, 0, 0, 25];
        bad_b.extend_from_slice(&0u32.to_be_bytes()); // db_uuid len
        bad_b.extend_from_slice(&0u64.to_be_bytes()); // latest_event_id
        bad_b.extend_from_slice(&0u64.to_be_bytes()); // pruned_through_id
        bad_b.push(0); // bflags
        bad_b.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut slice = bad_b.as_slice();
        assert!(read_message(&mut slice).await.is_err());
    }
}
