use rand::RngCore;
use rustsql_common::auth::verify_native_auth;
use rustsql_common::{
    EngineHint, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::DatabaseManager;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_proto::{
    CAP_ZSTD, ColumnDef, Message, PROTO_VERSION, RowChunkData, read_message, write_message,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, warn};

const ROW_CHUNK_SIZE: usize = 4096;
const ROW_CHUNK_MAX_BYTES: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PREPARED_STMTS: usize = 1024;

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
    mut stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
) -> Result<()> {
    let _guard = SessionGuard {
        mgr: Arc::clone(&mgr),
        session_id,
    };

    // 1-4. Complete authentication handshake within HANDSHAKE_TIMEOUT
    let auth_outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let Some(hello) = read_message(&mut stream).await? else {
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

        let Some(auth_resp) = read_message(&mut stream).await? else {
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
            _ => {
                send_error(
                    &mut stream,
                    &RustSqlError::Auth(format!("authentication failed for user '{username}'")),
                    false,
                )
                .await?;
                return Ok(None);
            }
        };

        let current_db = if req_db.is_empty() {
            mgr.config().server.default_database.clone()
        } else {
            req_db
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
    })
    .await
    .map_err(|_| RustSqlError::Timeout("native authentication handshake timed out".to_string()))??;

    let Some((user, mut current_db, allow_zstd)) = auth_outcome else {
        return Ok(());
    };

    let mut prepared: HashMap<u32, String> = HashMap::new();
    let mut next_stmt_id = 1u32;
    let slow_us = mgr.config().server.slow_query_ms * 1000;

    // 5. Command loop
    while let Some(msg) = read_message(&mut stream).await? {
        match msg {
            Message::Ping => {
                write_message(&mut stream, &Message::Pong, false).await?;
            }
            Message::DumpDb => match mgr.dump_database_bytes(&current_db).await {
                Ok(bytes) => {
                    const CHUNK_SIZE: usize = 1024 * 1024;
                    if bytes.is_empty() {
                        write_message(
                            &mut stream,
                            &Message::DumpChunk {
                                data: Vec::new(),
                                more: false,
                            },
                            allow_zstd,
                        )
                        .await?;
                    } else {
                        let chunks: Vec<&[u8]> = bytes.chunks(CHUNK_SIZE).collect();
                        let last_idx = chunks.len() - 1;
                        for (i, ch) in chunks.into_iter().enumerate() {
                            write_message(
                                &mut stream,
                                &Message::DumpChunk {
                                    data: ch.to_vec(),
                                    more: i < last_idx,
                                },
                                allow_zstd,
                            )
                            .await?;
                        }
                    }
                }
                Err(e) => send_error(&mut stream, &e, allow_zstd).await?,
            },
            Message::UseDb { database } => {
                if !user.can_access_db(&database) {
                    send_error(
                        &mut stream,
                        &RustSqlError::Permission(format!("access denied to '{database}'")),
                        allow_zstd,
                    )
                    .await?;
                    continue;
                }
                match mgr.get_db(&database) {
                    Ok(_) => {
                        if current_db != database {
                            prepared.clear();
                        }
                        current_db = database.clone();
                        write_message(
                            &mut stream,
                            &Message::AuthOk {
                                session_id,
                                database,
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
                match mgr.prepare_param_count(&current_db, &sql).await {
                    Ok(param_count) => {
                        let stmt_id = next_stmt_id;
                        next_stmt_id = next_stmt_id.wrapping_add(1).max(1);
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
                prepared.remove(&stmt_id);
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
