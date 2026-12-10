use rand::RngCore;
use rustsql_common::auth::{verify_native_auth, verify_native_auth_dummy};
use rustsql_common::{
    EngineHint, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::DatabaseManager;
use rustsql_engine::manager::sanitize_db_name;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_proto::{
    CAP_ZSTD, ColumnDef, MAX_HANDSHAKE_PAYLOAD_LEN, MAX_PAYLOAD_LEN, Message, PROTO_VERSION,
    RowChunkData, read_message_limited, write_message,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, warn};

const ROW_CHUNK_SIZE: usize = 4096;
const ROW_CHUNK_MAX_BYTES: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PREPARED_STMTS: usize = 1024;
const MAX_PREPARED_SQL_LEN: usize = 1024 * 1024;
const MAX_PREPARED_TOTAL_BYTES: usize = 8 * 1024 * 1024;

struct SessionGuard {
    mgr: Arc<DatabaseManager>,
    session_id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.mgr.session_closed(self.session_id);
    }
}

/// Handle a single `rustsql://` native binary protocol connection.
pub async fn handle_native_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    handle_native_connection_with_shutdown(stream, mgr, session_id, rx).await
}

/// Handle a `rustsql://` native binary protocol connection with cooperative shutdown notification.
pub async fn handle_native_connection_with_shutdown<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _guard = SessionGuard {
        mgr: Arc::clone(&mgr),
        session_id,
    };

    // 1-4. Complete authentication handshake within HANDSHAKE_TIMEOUT (strict frame cap, no Zstd)
    let auth_fut = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let Some(hello) =
            read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false).await?
        else {
            return Ok::<_, RustSqlError>(None);
        };
        let (proto_version, username, req_db, client_caps) = match hello {
            Message::AuthHello {
                proto_version,
                username,
                database,
                client_caps,
            } => (proto_version, username, database, client_caps),
            other => {
                send_error(
                    &mut stream,
                    &RustSqlError::Protocol(format!(
                        "expected AuthHello, got {:?}",
                        other.msg_type()
                    )),
                    false,
                )
                .await?;
                return Ok(None);
            }
        };

        if proto_version != PROTO_VERSION {
            send_error(
                &mut stream,
                &RustSqlError::Protocol(format!("unsupported protocol version {proto_version}")),
                false,
            )
            .await?;
            return Ok(None);
        }

        let allow_zstd = (client_caps & CAP_ZSTD) != 0;
        let server_caps = CAP_ZSTD;

        let mut nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce);
        write_message(
            &mut stream,
            &Message::AuthChallenge {
                nonce,
                server_version: format!("rustsql/{}", env!("CARGO_PKG_VERSION")),
                server_caps,
            },
            false,
        )
        .await?;

        let Some(auth_resp) =
            read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false).await?
        else {
            return Ok(None);
        };
        let client_mac = match auth_resp {
            Message::AuthResponse { auth_mac } => auth_mac,
            _ => {
                send_error(
                    &mut stream,
                    &RustSqlError::Auth("expected AuthResponse".into()),
                    false,
                )
                .await?;
                return Ok(None);
            }
        };

        let user: UserConfig = match mgr.config().find_user(&username) {
            Some(u) if verify_native_auth(&u.password_hash, &nonce, &client_mac) => u.clone(),
            Some(_) => {
                send_error(
                    &mut stream,
                    &RustSqlError::Auth(format!("authentication failed for user '{username}'")),
                    false,
                )
                .await?;
                return Ok(None);
            }
            None => {
                // Execute constant-work dummy verification to reduce username enumeration timing side-channels.
                verify_native_auth_dummy(&nonce, &client_mac);
                send_error(
                    &mut stream,
                    &RustSqlError::Auth(format!("authentication failed for user '{username}'")),
                    false,
                )
                .await?;
                return Ok(None);
            }
        };

        let raw_db = if req_db.is_empty() {
            mgr.config().server.default_database.clone()
        } else {
            req_db
        };
        let current_db = match sanitize_db_name(&raw_db) {
            Ok(db) => db,
            Err(e) => {
                send_error(&mut stream, &e, false).await?;
                return Ok(None);
            }
        };

        if !user.can_access_db(&current_db) {
            send_error(
                &mut stream,
                &RustSqlError::Permission(format!(
                    "user '{}' cannot access database '{current_db}'",
                    user.username
                )),
                false,
            )
            .await?;
            return Ok(None);
        }
        if let Err(e) = mgr.get_db(&current_db) {
            send_error(&mut stream, &e, false).await?;
            return Ok(None);
        }

        write_message(
            &mut stream,
            &Message::AuthOk {
                session_id,
                database: current_db.clone(),
            },
            false,
        )
        .await?;

        Ok(Some((user, current_db, allow_zstd)))
    });

    let auth_outcome = tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_rx) => return Ok(()),
        res = auth_fut => {
            res.map_err(|_| RustSqlError::Timeout("native authentication handshake timed out".to_string()))??
        }
    };

    let Some((user, mut current_db, allow_zstd)) = auth_outcome else {
        return Ok(());
    };

    let mut prepared: HashMap<u32, String> = HashMap::new();
    let mut prepared_total_bytes = 0usize;
    let mut next_stmt_id = 1u32;
    let slow_us = mgr.config().server.slow_query_ms * 1000;

    // 5. Command loop (cooperatively exits when server initiates graceful shutdown)
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let msg = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_message_limited(&mut stream, MAX_PAYLOAD_LEN, allow_zstd) => {
                match res? {
                    Some(m) => m,
                    None => break,
                }
            }
        };

        match msg {
            Message::Ping => {
                write_message(&mut stream, &Message::Pong, false).await?;
            }
            Message::DumpDb => match mgr.dump_database_tempfile(&current_db).await {
                Ok(tmp) => {
                    let mut file = match tokio::fs::File::open(tmp.path()).await {
                        Ok(f) => f,
                        Err(e) => {
                            send_error(&mut stream, &RustSqlError::from(e), allow_zstd).await?;
                            continue;
                        }
                    };
                    stream_dump_file(&mut stream, &mut file, allow_zstd).await?;
                }
                Err(e) => send_error(&mut stream, &e, allow_zstd).await?,
            },
            Message::UseDb { database } => {
                let target_db = match sanitize_db_name(&database) {
                    Ok(db) => db,
                    Err(e) => {
                        send_error(&mut stream, &e, allow_zstd).await?;
                        continue;
                    }
                };
                if !user.can_access_db(&target_db) {
                    send_error(
                        &mut stream,
                        &RustSqlError::Permission(format!("access denied to '{target_db}'")),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                if current_db != target_db && mgr.is_session_in_tx(&current_db, session_id) {
                    send_error(
                        &mut stream,
                        &RustSqlError::Protocol(format!(
                            "cannot switch database from '{current_db}' to '{target_db}' while a transaction is active; COMMIT or ROLLBACK first"
                        )),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                match mgr.get_db(&target_db) {
                    Ok(_) => {
                        if current_db != target_db {
                            prepared.clear();
                            prepared_total_bytes = 0;
                        }
                        current_db = target_db.clone();
                        write_message(
                            &mut stream,
                            &Message::AuthOk {
                                session_id,
                                database: target_db,
                            },
                            false,
                        )
                        .await?;
                    }
                    Err(e) => send_error(&mut stream, &e, allow_zstd).await?,
                }
            }
            Message::Prepare { sql } => {
                if prepared.len() >= MAX_PREPARED_STMTS {
                    send_error(
                        &mut stream,
                        &RustSqlError::Protocol(
                            "max prepared statements per connection exceeded".into(),
                        ),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                if sql.len() > MAX_PREPARED_SQL_LEN {
                    send_error(
                        &mut stream,
                        &RustSqlError::Protocol(format!(
                            "prepared SQL exceeds max length ({MAX_PREPARED_SQL_LEN} bytes)"
                        )),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                if prepared_total_bytes.saturating_add(sql.len()) > MAX_PREPARED_TOTAL_BYTES {
                    send_error(
                        &mut stream,
                        &RustSqlError::Protocol(format!(
                            "total prepared SQL memory exceeds limit ({MAX_PREPARED_TOTAL_BYTES} bytes)"
                        )),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                if let SqlAccess::Forbidden(reason) = classify_sql_access(&sql) {
                    send_error(&mut stream, &RustSqlError::Permission(reason), allow_zstd).await?;
                    continue;
                }
                match mgr.prepare_param_count(&current_db, &sql).await {
                    Ok(param_count) => {
                        let mut stmt_id = next_stmt_id;
                        while prepared.contains_key(&stmt_id) {
                            stmt_id = stmt_id.wrapping_add(1).max(1);
                        }
                        next_stmt_id = stmt_id.wrapping_add(1).max(1);
                        prepared_total_bytes = prepared_total_bytes.saturating_add(sql.len());
                        prepared.insert(stmt_id, sql);
                        write_message(
                            &mut stream,
                            &Message::PrepareOk {
                                stmt_id,
                                param_count,
                            },
                            false,
                        )
                        .await?;
                    }
                    Err(e) => send_error(&mut stream, &e, allow_zstd).await?,
                }
            }
            Message::CloseStmt { stmt_id } => {
                if let Some(removed) = prepared.remove(&stmt_id) {
                    prepared_total_bytes = prepared_total_bytes.saturating_sub(removed.len());
                }
            }
            Message::Execute {
                stmt_id,
                hint,
                params,
            } => {
                let Some(sql) = prepared.get(&stmt_id).cloned() else {
                    send_error(
                        &mut stream,
                        &RustSqlError::Protocol(format!("unknown prepared stmt_id {stmt_id}")),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                };
                run_and_send(
                    &mut stream,
                    &mgr,
                    &current_db,
                    &user,
                    session_id,
                    &sql,
                    params,
                    hint,
                    allow_zstd,
                    slow_us,
                )
                .await?;
            }
            Message::Query { hint, sql, params } => {
                debug!(session_id, db = %current_db, "native Query: {sql}");
                run_and_send(
                    &mut stream,
                    &mgr,
                    &current_db,
                    &user,
                    session_id,
                    &sql,
                    params,
                    hint,
                    allow_zstd,
                    slow_us,
                )
                .await?;
            }
            other => {
                send_error(
                    &mut stream,
                    &RustSqlError::Protocol(format!(
                        "unexpected message {:?}",
                        other.msg_type()
                    )),
                    allow_zstd,
                )
                .await?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_and_send<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    session_id: u64,
    sql: &str,
    params: QueryParams,
    hint: EngineHint,
    allow_zstd: bool,
    slow_us: u64,
) -> Result<()> {
    match classify_sql_access(sql) {
        SqlAccess::ReadOnly => {}
        SqlAccess::Forbidden(reason) => {
            return send_error(stream, &RustSqlError::Permission(reason), allow_zstd).await;
        }
        SqlAccess::Write => {
            if !user.role.can_write() {
                return send_error(
                    stream,
                    &RustSqlError::Permission(format!("user '{}' is read-only", user.username)),
                    allow_zstd,
                )
                .await;
            }
        }
        SqlAccess::AdminDb { target } => {
            if !user.role.is_admin() || !user.can_access_db(&target) {
                return send_error(
                    stream,
                    &RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for database '{target}'",
                        user.username
                    )),
                    allow_zstd,
                )
                .await;
            }
        }
    }

    match mgr.execute(current_db, session_id, sql, params, hint).await {
        Ok(res) => {
            if slow_us > 0 && res.elapsed_us() >= slow_us {
                warn!(
                    session_id,
                    db = %current_db,
                    engine = res.engine().as_str(),
                    elapsed_ms = res.elapsed_us() / 1000,
                    "slow query: {sql}"
                );
            }
            send_query_result(stream, res, allow_zstd).await
        }
        Err(e) => send_error(stream, &e, allow_zstd).await,
    }
}

async fn send_query_result<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    res: QueryResult,
    allow_zstd: bool,
) -> Result<()> {
    match res {
        QueryResult::Exec {
            rows_affected,
            last_insert_rowid,
            engine,
            elapsed_us,
        } => {
            write_message(
                stream,
                &Message::ResultEnd {
                    engine,
                    rows_affected,
                    last_insert_rowid,
                    total_rows: 0,
                    elapsed_us,
                },
                false,
            )
            .await
        }
        QueryResult::Rows {
            columns,
            rows,
            engine,
            elapsed_us,
        } => {
            let total_rows = rows.len() as u64;
            let col_defs = columns
                .into_iter()
                .map(|c| ColumnDef {
                    name: c.name,
                    decl_type: c.decl_type,
                })
                .collect();

            write_message(
                stream,
                &Message::ResultHeader {
                    engine,
                    columns: col_defs,
                },
                false,
            )
            .await?;

            if !rows.is_empty() {
                let mut iter = rows.into_iter().peekable();
                while iter.peek().is_some() {
                    let mut chunk = Vec::new();
                    let mut chunk_bytes = 0usize;
                    while let Some(next_row) = iter.peek() {
                        let row_bytes = estimate_row_wire_bytes(next_row);
                        if !chunk.is_empty()
                            && (chunk.len() >= ROW_CHUNK_SIZE
                                || chunk_bytes.saturating_add(row_bytes) > ROW_CHUNK_MAX_BYTES)
                        {
                            break;
                        }
                        chunk_bytes = chunk_bytes.saturating_add(row_bytes);
                        chunk.push(iter.next().unwrap());
                    }
                    let more = iter.peek().is_some();
                    write_message(
                        stream,
                        &Message::RowChunk {
                            data: RowChunkData::CompactRows(chunk),
                            more,
                        },
                        allow_zstd,
                    )
                    .await?;
                }
            }

            write_message(
                stream,
                &Message::ResultEnd {
                    engine,
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    total_rows,
                    elapsed_us,
                },
                false,
            )
            .await
        }
    }
}

async fn send_error<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    err: &RustSqlError,
    allow_zstd: bool,
) -> Result<()> {
    write_message(
        stream,
        &Message::Error {
            code: err.error_code(),
            sqlite_code: err.sqlite_code(),
            message: err.to_string(),
        },
        allow_zstd,
    )
    .await
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn read_chunk_full(file: &mut tokio::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..]).await?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

async fn stream_dump_file<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    file: &mut tokio::fs::File,
    allow_zstd: bool,
) -> Result<()> {
    const CHUNK_SIZE: usize = 1024 * 1024;
    let mut cur_buf = vec![0u8; CHUNK_SIZE];
    let mut next_buf = vec![0u8; CHUNK_SIZE];
    let mut cur_len = read_chunk_full(file, &mut cur_buf).await?;
    if cur_len == 0 {
        return write_message(
            stream,
            &Message::DumpChunk {
                data: Vec::new(),
                more: false,
            },
            allow_zstd,
        )
        .await;
    }
    loop {
        let next_len = read_chunk_full(file, &mut next_buf).await?;
        let more = next_len > 0;
        write_message(
            stream,
            &Message::DumpChunk {
                data: cur_buf[..cur_len].to_vec(),
                more,
            },
            allow_zstd,
        )
        .await?;
        if !more {
            break;
        }
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }
    Ok(())
}

fn estimate_row_wire_bytes(row: &[SqlValue]) -> usize {
    let mut total = 4usize;
    for v in row {
        total = total.saturating_add(match v {
            SqlValue::Null => 1,
            SqlValue::Integer(_) | SqlValue::Real(_) => 9,
            SqlValue::Text(s) => 5 + s.len(),
            SqlValue::Blob(b) => 5 + b.len(),
        });
    }
    total
}
