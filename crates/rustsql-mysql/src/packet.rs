use bytes::{BufMut, BytesMut};
use rustsql_common::{ColumnAffinity, ColumnMeta, Result, RustSqlError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// MySQL capability flags
pub const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
pub const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
pub const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
pub const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
pub const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
pub const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
pub const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
pub const CLIENT_PS_MULTI_RESULTS: u32 = 0x0004_0000;
pub const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
pub const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

pub const SERVER_CAPABILITIES: u32 = CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    | CLIENT_DEPRECATE_EOF;

pub const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
pub const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
pub const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;
pub const CHARSET_UTF8MB4: u8 = 45;

// MySQL command bytes
pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_FIELD_LIST: u8 = 0x04;
pub const COM_REFRESH: u8 = 0x07;
pub const COM_STATISTICS: u8 = 0x09;
pub const COM_PING: u8 = 0x0e;
pub const COM_STMT_PREPARE: u8 = 0x16;
pub const COM_STMT_EXECUTE: u8 = 0x17;
pub const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
pub const COM_STMT_CLOSE: u8 = 0x19;
pub const COM_STMT_RESET: u8 = 0x1a;
pub const COM_SET_OPTION: u8 = 0x1b;
pub const COM_RESET_CONNECTION: u8 = 0x1f;

// MySQL column type constants
pub const MYSQL_TYPE_TINY: u8 = 0x01;
pub const MYSQL_TYPE_SHORT: u8 = 0x02;
pub const MYSQL_TYPE_LONG: u8 = 0x03;
pub const MYSQL_TYPE_FLOAT: u8 = 0x04;
pub const MYSQL_TYPE_DOUBLE: u8 = 0x05;
pub const MYSQL_TYPE_NULL: u8 = 0x06;
pub const MYSQL_TYPE_TIMESTAMP: u8 = 0x07;
pub const MYSQL_TYPE_LONGLONG: u8 = 0x08;
pub const MYSQL_TYPE_DATE: u8 = 0x0a;
pub const MYSQL_TYPE_TIME: u8 = 0x0b;
pub const MYSQL_TYPE_DATETIME: u8 = 0x0c;
pub const MYSQL_TYPE_YEAR: u8 = 0x0d;
pub const MYSQL_TYPE_BIT: u8 = 0x10;
pub const MYSQL_TYPE_NEWDECIMAL: u8 = 0xf6;
pub const MYSQL_TYPE_BLOB: u8 = 0xfc;
pub const MYSQL_TYPE_VAR_STRING: u8 = 0xfd;
pub const MYSQL_TYPE_STRING: u8 = 0xfe;

pub const MAX_PACKET_LEN: usize = 0x00ff_ffff;
/// Hard ceiling on a single logical MySQL packet (matches `@@max_allowed_packet = 64 MiB`).
pub const MAX_ALLOWED_PACKET: usize = 64 * 1024 * 1024;
/// Tight packet ceiling before authentication completes (prevents pre-auth memory amplification).
pub const MAX_HANDSHAKE_PACKET: usize = 64 * 1024;
/// Incremental read chunk ceiling so a 4-byte length header never pre-allocates 16 MiB upfront.
const READ_CHUNK_STEP: usize = 64 * 1024;

pub struct PacketStream<S> {
    pub inner: S,
    pub seq: u8,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PacketStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, seq: 0 }
    }

    pub fn reset_seq(&mut self) {
        self.seq = 0;
    }

    pub async fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        self.read_packet_limited(MAX_ALLOWED_PACKET).await
    }

    pub async fn read_packet_limited(&mut self, max_len: usize) -> Result<Option<Vec<u8>>> {
        let mut payload = Vec::new();
        loop {
            let mut hdr = [0u8; 4];
            match self.inner.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    if payload.is_empty() {
                        return Ok(None);
                    }
                    return Err(RustSqlError::Protocol("truncated mysql packet".to_string()));
                }
                Err(e) => return Err(RustSqlError::Io(e.to_string())),
            }

            let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            self.seq = hdr[3].wrapping_add(1);

            let new_total = payload.len().saturating_add(len);
            if new_total > max_len {
                return Err(RustSqlError::Protocol(format!(
                    "mysql packet exceeds allowed limit ({new_total} > {max_len})"
                )));
            }

            let mut remaining = len;
            while remaining > 0 {
                let step = remaining.min(READ_CHUNK_STEP);
                let start = payload.len();
                payload.resize(start + step, 0);
                self.inner.read_exact(&mut payload[start..]).await?;
                remaining -= step;
            }
            if len < MAX_PACKET_LEN {
                break;
            }
        }
        Ok(Some(payload))
    }

    pub async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        loop {
            let chunk_len = (data.len() - offset).min(MAX_PACKET_LEN);
            let mut hdr = [0u8; 4];
            hdr[0] = (chunk_len & 0xff) as u8;
            hdr[1] = ((chunk_len >> 8) & 0xff) as u8;
            hdr[2] = ((chunk_len >> 16) & 0xff) as u8;
            hdr[3] = self.seq;
            self.seq = self.seq.wrapping_add(1);

            self.inner.write_all(&hdr).await?;
            if chunk_len > 0 {
                self.inner
                    .write_all(&data[offset..offset + chunk_len])
                    .await?;
            }
            offset += chunk_len;
            if chunk_len < MAX_PACKET_LEN {
                break;
            }
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.inner.flush().await?;
        Ok(())
    }
}

pub fn build_handshake_v10(conn_id: u32, scramble: &[u8; 20], tls_enabled: bool) -> Vec<u8> {
    let caps = if tls_enabled {
        SERVER_CAPABILITIES | CLIENT_SSL
    } else {
        SERVER_CAPABILITIES
    };
    let mut buf = BytesMut::with_capacity(128);
    buf.put_u8(10); // protocol version 10
    buf.put_slice(concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION"), "\0").as_bytes());
    buf.put_u32_le(conn_id);
    buf.put_slice(&scramble[0..8]);
    buf.put_u8(0); // filler
    buf.put_u16_le((caps & 0xffff) as u16);
    buf.put_u8(CHARSET_UTF8MB4);
    buf.put_u16_le(SERVER_STATUS_AUTOCOMMIT);
    buf.put_u16_le(((caps >> 16) & 0xffff) as u16);
    buf.put_u8(21); // auth_plugin_data_len (20 + 1 NUL)
    buf.put_slice(&[0u8; 10]); // reserved
    buf.put_slice(&scramble[8..20]);
    buf.put_u8(0); // NUL terminator for part 2
    buf.put_slice(b"caching_sha2_password\0");
    buf.to_vec()
}

/// MySQL `AuthMoreData` packet (`0x01` followed by plugin-specific code).
/// For `caching_sha2_password`: `0x03` = fast auth success, `0x04` = perform full authentication.
pub const AUTH_MORE_FAST_AUTH_SUCCESS: u8 = 0x03;
pub const AUTH_MORE_PERFORM_FULL_AUTH: u8 = 0x04;

pub fn build_auth_more_data(code: u8) -> Vec<u8> {
    vec![0x01, code]
}

pub fn build_auth_switch_request(scramble: &[u8; 20]) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(64);
    buf.put_u8(0xfe);
    buf.put_slice(b"mysql_native_password\0");
    buf.put_slice(scramble);
    buf.put_u8(0);
    buf.to_vec()
}

pub fn build_ok_packet(
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
    warnings: u16,
) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(32);
    buf.put_u8(0x00);
    put_lenenc_int(&mut buf, affected_rows);
    put_lenenc_int(&mut buf, last_insert_id);
    buf.put_u16_le(status_flags);
    buf.put_u16_le(warnings);
    buf.to_vec()
}

pub fn build_eof_packet(status_flags: u16, warnings: u16, deprecate_eof: bool) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(16);
    buf.put_u8(0xfe);
    if deprecate_eof {
        // OK-like EOF marker when CLIENT_DEPRECATE_EOF is negotiated
        put_lenenc_int(&mut buf, 0);
        put_lenenc_int(&mut buf, 0);
        buf.put_u16_le(status_flags);
        buf.put_u16_le(warnings);
    } else {
        buf.put_u16_le(warnings);
        buf.put_u16_le(status_flags);
    }
    buf.to_vec()
}

pub fn build_err_packet(error_code: u16, sql_state: &[u8; 5], message: &str) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(16 + message.len());
    buf.put_u8(0xff);
    buf.put_u16_le(error_code);
    buf.put_u8(b'#');
    buf.put_slice(sql_state);
    buf.put_slice(message.as_bytes());
    buf.to_vec()
}

/// Map a `RustSqlError` to a standard MySQL 8.0 `(error_code, SQLSTATE)` pair so ORMs and drivers
/// (JDBC, GORM, SQLAlchemy, pymysql, mysql2) can handle duplicate keys, missing tables, syntax
/// errors, permission errors, and lock timeouts idiomatically.
pub fn mysql_error_for_rustsql(err: &RustSqlError) -> (u16, &'static [u8; 5]) {
    match err {
        RustSqlError::Auth(_) => (1045, b"28000"),
        RustSqlError::Permission(_) => (1142, b"42000"),
        RustSqlError::DatabaseNotFound(_) => (1049, b"42000"),
        RustSqlError::Timeout(_) => (1205, b"HY000"),
        RustSqlError::Sqlite { code, message } => {
            let lower = message.to_ascii_lowercase();
            // Extended SQLite constraint codes: UNIQUE (2067), PRIMARYKEY (1555)
            if *code == 2067
                || *code == 1555
                || lower.contains("unique constraint failed")
                || lower.contains("primary key constraint failed")
            {
                (1062, b"23000")
            // NOTNULL (1299)
            } else if *code == 1299 || lower.contains("not null constraint failed") {
                (1048, b"23000")
            // FOREIGNKEY (787)
            } else if *code == 787 || lower.contains("foreign key constraint failed") {
                (1452, b"23000")
            // CHECK (275)
            } else if *code == 275 || lower.contains("check constraint failed") {
                (3819, b"HY000")
            } else if lower.contains("no such table") || lower.contains("no such view") {
                (1146, b"42S02")
            } else if lower.contains("no such column") || lower.contains("has no column named") {
                (1054, b"42S22")
            } else if lower.contains("duplicate column name") {
                (1060, b"42S21")
            } else if lower.contains("already exists") {
                (1050, b"42S01")
            } else if lower.contains("syntax error")
                || lower.contains("incomplete input")
                || lower.contains("unrecognized token")
            {
                (1064, b"42000")
            } else if lower.contains("no such function") {
                (1305, b"42000")
            } else if *code == 5
                || *code == 6
                || lower.contains("database is locked")
                || lower.contains("database table is locked")
            {
                (1205, b"HY000")
            } else {
                (1105, b"HY000")
            }
        }
        _ => (1105, b"HY000"),
    }
}

pub fn mysql_type_for_column(col: &ColumnMeta) -> u8 {
    let decl = col.decl_type.trim().to_ascii_uppercase();
    let base = decl.split(['(', ' ']).next().unwrap_or("");
    match base {
        "DATETIME" | "TIMESTAMP" | "DATE" | "TIME" | "YEAR" | "JSON" | "ENUM" | "SET" | "UUID" => {
            return MYSQL_TYPE_VAR_STRING;
        }
        "BOOL" | "BOOLEAN" | "BIT" => {
            return MYSQL_TYPE_LONGLONG;
        }
        "DECIMAL" | "DEC" | "NUMERIC" | "FIXED" => {
            return MYSQL_TYPE_NEWDECIMAL;
        }
        _ => {}
    }
    match col.affinity {
        ColumnAffinity::Integer => MYSQL_TYPE_LONGLONG,
        ColumnAffinity::Real | ColumnAffinity::Numeric => MYSQL_TYPE_DOUBLE,
        ColumnAffinity::Blob => {
            if col.decl_type.is_empty() {
                MYSQL_TYPE_VAR_STRING
            } else {
                MYSQL_TYPE_BLOB
            }
        }
        ColumnAffinity::Text => MYSQL_TYPE_VAR_STRING,
    }
}

pub fn build_column_def41(schema: &str, table: &str, col: &ColumnMeta) -> Vec<u8> {
    build_column_def41_with_type(schema, table, col, mysql_type_for_column(col))
}

pub fn build_column_def41_with_type(
    schema: &str,
    table: &str,
    col: &ColumnMeta,
    col_type: u8,
) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(64);
    put_lenenc_str(&mut buf, b"def"); // catalog
    put_lenenc_str(&mut buf, schema.as_bytes());
    put_lenenc_str(&mut buf, table.as_bytes()); // table
    put_lenenc_str(&mut buf, table.as_bytes()); // org_table
    put_lenenc_str(&mut buf, col.name.as_bytes()); // name
    put_lenenc_str(&mut buf, col.name.as_bytes()); // org_name
    buf.put_u8(0x0c); // length of fixed-length fields
    let charset: u16 = if col_type == MYSQL_TYPE_BLOB {
        63 // binary
    } else {
        CHARSET_UTF8MB4 as u16
    };
    buf.put_u16_le(charset);
    buf.put_u32_le(65535); // column_length
    buf.put_u8(col_type);
    let flags: u16 = if col_type == MYSQL_TYPE_BLOB {
        0x0080 // BINARY_FLAG
    } else {
        0
    };
    buf.put_u16_le(flags);
    let decimals: u8 = if col_type == MYSQL_TYPE_DOUBLE {
        31
    } else if col_type == MYSQL_TYPE_NEWDECIMAL {
        parse_decl_decimal_scale(&col.decl_type).unwrap_or(0)
    } else {
        0
    };
    buf.put_u8(decimals); // decimals
    buf.put_u16_le(0); // filler
    buf.to_vec()
}

fn parse_decl_decimal_scale(decl_type: &str) -> Option<u8> {
    let open = decl_type.find('(')?;
    let close = decl_type[open + 1..].find(')')?;
    let inside = &decl_type[open + 1..open + 1 + close];
    let scale_str = inside.split(',').nth(1)?.trim();
    scale_str.parse::<u8>().ok().map(|s| s.min(31))
}

pub fn put_lenenc_int(buf: &mut BytesMut, v: u64) {
    if v < 251 {
        buf.put_u8(v as u8);
    } else if v < 65536 {
        buf.put_u8(0xfc);
        buf.put_u16_le(v as u16);
    } else if v < 16_777_216 {
        buf.put_u8(0xfd);
        buf.put_u8((v & 0xff) as u8);
        buf.put_u8(((v >> 8) & 0xff) as u8);
        buf.put_u8(((v >> 16) & 0xff) as u8);
    } else {
        buf.put_u8(0xfe);
        buf.put_u64_le(v);
    }
}

pub fn put_lenenc_str(buf: &mut BytesMut, s: &[u8]) {
    put_lenenc_int(buf, s.len() as u64);
    buf.put_slice(s);
}

pub fn read_lenenc_int(data: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= data.len() {
        return Err(RustSqlError::Protocol("unexpected EOF reading lenenc_int".into()));
    }
    let first = data[*pos];
    *pos += 1;
    match first {
        0..=250 => Ok(first as u64),
        0xfc => {
            if data.len().saturating_sub(*pos) < 2 {
                return Err(RustSqlError::Protocol("truncated lenenc_int(2)".into()));
            }
            let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        0xfd => {
            if data.len().saturating_sub(*pos) < 3 {
                return Err(RustSqlError::Protocol("truncated lenenc_int(3)".into()));
            }
            let v = (data[*pos] as u64)
                | ((data[*pos + 1] as u64) << 8)
                | ((data[*pos + 2] as u64) << 16);
            *pos += 3;
            Ok(v)
        }
        0xfe => {
            if data.len().saturating_sub(*pos) < 8 {
                return Err(RustSqlError::Protocol("truncated lenenc_int(8)".into()));
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&data[*pos..*pos + 8]);
            *pos += 8;
            Ok(u64::from_le_bytes(arr))
        }
        _ => Err(RustSqlError::Protocol(format!(
            "invalid lenenc_int prefix 0x{first:02x}"
        ))),
    }
}

pub fn read_nul_str(data: &[u8], pos: &mut usize) -> Result<String> {
    let start = *pos;
    while *pos < data.len() && data[*pos] != 0 {
        *pos += 1;
    }
    let s = String::from_utf8_lossy(&data[start..*pos]).into_owned();
    if *pos < data.len() && data[*pos] == 0 {
        *pos += 1;
    }
    Ok(s)
}

pub struct HandshakeResponse {
    pub capabilities: u32,
    pub username: String,
    pub auth_response: Vec<u8>,
    pub database: Option<String>,
    pub auth_plugin: Option<String>,
}

pub fn parse_handshake_response41(data: &[u8]) -> Result<HandshakeResponse> {
    if data.len() < 32 {
        return Err(RustSqlError::Protocol(
            "HandshakeResponse41 too short".to_string(),
        ));
    }
    let capabilities = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mut pos = 32; // skip max_packet_size(4), charset(1), reserved(23)
    let username = read_nul_str(data, &mut pos)?;

    let auth_response = if capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        let len_u64 = read_lenenc_int(data, &mut pos)?;
        let len = usize::try_from(len_u64)
            .map_err(|_| RustSqlError::Protocol("auth_response length overflow".into()))?;
        if data.len().saturating_sub(pos) < len {
            return Err(RustSqlError::Protocol("truncated auth_response".into()));
        }
        let v = data[pos..pos + len].to_vec();
        pos += len;
        v
    } else if capabilities & CLIENT_SECURE_CONNECTION != 0 {
        if pos >= data.len() {
            return Err(RustSqlError::Protocol("missing auth len".into()));
        }
        let len = data[pos] as usize;
        pos += 1;
        if data.len().saturating_sub(pos) < len {
            return Err(RustSqlError::Protocol("truncated secure auth".into()));
        }
        let v = data[pos..pos + len].to_vec();
        pos += len;
        v
    } else {
        read_nul_str(data, &mut pos)?.into_bytes()
    };

    let database = if capabilities & CLIENT_CONNECT_WITH_DB != 0 && pos < data.len() {
        let db = read_nul_str(data, &mut pos)?;
        if db.is_empty() { None } else { Some(db) }
    } else {
        None
    };

    let auth_plugin = if capabilities & CLIENT_PLUGIN_AUTH != 0 && pos < data.len() {
        let p = read_nul_str(data, &mut pos)?;
        if p.is_empty() { None } else { Some(p) }
    } else {
        None
    };

    Ok(HandshakeResponse {
        capabilities,
        username,
        auth_response,
        database,
        auth_plugin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_error_mapping_covers_standard_codes_and_sqlstates() {
        let cases = [
            (
                RustSqlError::Sqlite {
                    code: 2067,
                    message: "UNIQUE constraint failed: users.email".into(),
                },
                (1062, b"23000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1299,
                    message: "NOT NULL constraint failed: users.name".into(),
                },
                (1048, b"23000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 787,
                    message: "FOREIGN KEY constraint failed".into(),
                },
                (1452, b"23000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 275,
                    message: "CHECK constraint failed: age > 0".into(),
                },
                (3819, b"HY000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "no such table: missing".into(),
                },
                (1146, b"42S02"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "no such column: nope".into(),
                },
                (1054, b"42S22"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "duplicate column name: c".into(),
                },
                (1060, b"42S21"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "table users already exists".into(),
                },
                (1050, b"42S01"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "near \"FROM\": syntax error".into(),
                },
                (1064, b"42000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 1,
                    message: "no such function: FOO".into(),
                },
                (1305, b"42000"),
            ),
            (
                RustSqlError::Sqlite {
                    code: 5,
                    message: "database is locked".into(),
                },
                (1205, b"HY000"),
            ),
            (RustSqlError::Auth("bad".into()), (1045, b"28000")),
            (RustSqlError::Permission("ro".into()), (1142, b"42000")),
            (RustSqlError::DatabaseNotFound("x".into()), (1049, b"42000")),
            (RustSqlError::Timeout("slow".into()), (1205, b"HY000")),
            (RustSqlError::Internal("boom".into()), (1105, b"HY000")),
        ];
        for (err, expected) in cases {
            assert_eq!(mysql_error_for_rustsql(&err), expected, "for {err:?}");
        }
    }

    #[test]
    fn lenenc_int_handshake_and_eof_encoding_boundaries() {
        // Roundtrip all 4 lenenc_int width tiers (1, 2, 3, 8 bytes)
        let mut buf = BytesMut::new();
        for &v in &[0u64, 250, 251, 65_535, 65_536, 16_777_215, 16_777_216, u64::MAX] {
            put_lenenc_int(&mut buf, v);
        }
        let mut pos = 0usize;
        for &expected in &[0u64, 250, 251, 65_535, 65_536, 16_777_215, 16_777_216, u64::MAX] {
            assert_eq!(read_lenenc_int(&buf, &mut pos).unwrap(), expected);
        }
        // EOF, truncated 2/3/8-byte, and invalid prefix 0xfb
        assert!(read_lenenc_int(&[], &mut 0).is_err());
        assert!(read_lenenc_int(&[0xfc, 0x01], &mut 0).is_err());
        assert!(read_lenenc_int(&[0xfd, 0x01, 0x02], &mut 0).is_err());
        assert!(read_lenenc_int(&[0xfe, 1, 2, 3, 4], &mut 0).is_err());
        assert!(read_lenenc_int(&[0xfb], &mut 0).is_err());

        // Handshake v10 TLS flag & deprecate_eof EOF packet
        let hs_tls = build_handshake_v10(1, &[0x11; 20], true);
        assert_eq!(hs_tls[0], 10);
        let eof_dep = build_eof_packet(SERVER_STATUS_AUTOCOMMIT, 0, true);
        assert_eq!(eof_dep[0], 0xfe);
        assert_eq!(eof_dep.len(), 7);

        // Parse HandshakeResponse41: too short, lenenc auth data, legacy NUL auth, and truncations
        assert!(parse_handshake_response41(&[0u8; 10]).is_err());

        let mut lenenc_pkt = Vec::new();
        let caps = CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH;
        lenenc_pkt.extend_from_slice(&caps.to_le_bytes());
        lenenc_pkt.extend_from_slice(&[0u8; 28]);
        lenenc_pkt.extend_from_slice(b"u1\0");
        lenenc_pkt.push(3);
        lenenc_pkt.extend_from_slice(b"abc");
        lenenc_pkt.extend_from_slice(b"db1\0");
        lenenc_pkt.extend_from_slice(b"caching_sha2_password\0");
        let parsed = parse_handshake_response41(&lenenc_pkt).unwrap();
        assert_eq!(parsed.username, "u1");
        assert_eq!(parsed.auth_response, b"abc");
        assert_eq!(parsed.database.as_deref(), Some("db1"));
        assert_eq!(parsed.auth_plugin.as_deref(), Some("caching_sha2_password"));

        // Truncated lenenc auth_response & truncated secure-connection auth_response
        let mut trunc_lenenc = Vec::new();
        trunc_lenenc.extend_from_slice(&CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA.to_le_bytes());
        trunc_lenenc.extend_from_slice(&[0u8; 28]);
        trunc_lenenc.extend_from_slice(b"u\0\x0a12");
        assert!(parse_handshake_response41(&trunc_lenenc).is_err());

        let mut trunc_sec = Vec::new();
        trunc_sec.extend_from_slice(&CLIENT_SECURE_CONNECTION.to_le_bytes());
        trunc_sec.extend_from_slice(&[0u8; 28]);
        trunc_sec.extend_from_slice(b"u\0");
        assert!(parse_handshake_response41(&trunc_sec).is_err());
        trunc_sec.extend_from_slice(b"\x0a12");
        assert!(parse_handshake_response41(&trunc_sec).is_err());

        // Legacy NUL-terminated password without SECURE_CONNECTION
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&0u32.to_le_bytes());
        legacy.extend_from_slice(&[0u8; 28]);
        legacy.extend_from_slice(b"u\0pw\0");
        let parsed_leg = parse_handshake_response41(&legacy).unwrap();
        assert_eq!(parsed_leg.auth_response, b"pw");
        assert!(parsed_leg.database.is_none());
        assert!(parsed_leg.auth_plugin.is_none());
    }

    #[test]
    fn mysql_column_types_do_not_advertise_datetime_json_or_mixed_text_as_double() {
        for decl in [
            "DATETIME",
            "DATETIME(6)",
            "DATE",
            "TIMESTAMP",
            "TIME",
            "JSON",
            "ENUM('a','b')",
        ] {
            let col = ColumnMeta::new("c", decl);
            assert_eq!(
                mysql_type_for_column(&col),
                MYSQL_TYPE_VAR_STRING,
                "decl_type={decl} must map to MYSQL_TYPE_VAR_STRING, not DOUBLE"
            );
        }
        for decl in ["BOOL", "BOOLEAN", "BIT(1)"] {
            let col = ColumnMeta::new("flag", decl);
            assert_eq!(
                mysql_type_for_column(&col),
                MYSQL_TYPE_LONGLONG,
                "decl_type={decl} must map to MYSQL_TYPE_LONGLONG"
            );
        }

        // Dynamic SQLite text value inside an INTEGER/DECIMAL column must downgrade if non-numeric,
        // while valid decimal strings keep MYSQL_TYPE_NEWDECIMAL for full MySQL/Doris parity.
        let cols = vec![
            ColumnMeta::new("ts", "DATETIME(6)"),
            ColumnMeta::new("mixed_int", "INTEGER"),
            ColumnMeta::new("valid_dec", "DECIMAL(10,2)"),
            ColumnMeta::new("mixed_dec", "DECIMAL(10,2)"),
        ];
        let rows = vec![vec![
            rustsql_common::SqlValue::Text("2026-12-20 10:00:00".to_string()),
            rustsql_common::SqlValue::Text("not-an-int".to_string()),
            rustsql_common::SqlValue::Text("123.45".to_string()),
            rustsql_common::SqlValue::Text("not-a-decimal".to_string()),
        ]];
        let types = crate::binary_result::resolve_text_column_types(&cols, &rows);
        assert_eq!(
            types,
            vec![
                MYSQL_TYPE_VAR_STRING,
                MYSQL_TYPE_VAR_STRING,
                MYSQL_TYPE_NEWDECIMAL,
                MYSQL_TYPE_VAR_STRING,
            ]
        );

        // Verify parse_decl_decimal_scale & build_column_def41_with_type wire bytes (charset/type/flags/decimals)
        assert_eq!(parse_decl_decimal_scale("DECIMAL(18, 4)"), Some(4));
        assert_eq!(parse_decl_decimal_scale("DECIMAL(18, 99)"), Some(31));
        assert_eq!(parse_decl_decimal_scale("DECIMAL(10)"), None);
        assert_eq!(parse_decl_decimal_scale("TEXT"), None);

        let dec_col = ColumnMeta::new("amt", "DECIMAL(18,4)");
        let dec_pkt = build_column_def41_with_type("shenta", "t", &dec_col, MYSQL_TYPE_NEWDECIMAL);
        let n = dec_pkt.len();
        assert_eq!(dec_pkt[n - 6], MYSQL_TYPE_NEWDECIMAL);
        assert_eq!(dec_pkt[n - 3], 4, "decimals byte must encode scale=4");
        assert_eq!(&dec_pkt[n - 2..], &[0, 0], "trailing filler must be zero");

        let blob_col = ColumnMeta::new("raw", "BLOB");
        let blob_pkt = build_column_def41_with_type("shenta", "t", &blob_col, MYSQL_TYPE_BLOB);
        let bn = blob_pkt.len();
        assert_eq!(u16::from_le_bytes([blob_pkt[bn - 12], blob_pkt[bn - 11]]), 63);
        assert_eq!(blob_pkt[bn - 6], MYSQL_TYPE_BLOB);
        assert_eq!(u16::from_le_bytes([blob_pkt[bn - 5], blob_pkt[bn - 4]]), 0x0080);
        assert_eq!(blob_pkt[bn - 3], 0);

        let empty_decl = ColumnMeta::new("expr", "");
        assert_eq!(mysql_type_for_column(&empty_decl), MYSQL_TYPE_VAR_STRING);
    }
}
