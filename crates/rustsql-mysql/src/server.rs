use crate::binary_result::{
    decode_stmt_execute_params, encode_binary_row_with_types, resolve_binary_column_types,
};
use crate::compat::{CompatOutcome, intercept_mysql_compat};
use crate::packet::{
    CLIENT_DEPRECATE_EOF, CLIENT_SSL, COM_FIELD_LIST, COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT,
    COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET, PacketStream,
    SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS, build_auth_switch_request,
    build_column_def41, build_column_def41_with_type, build_eof_packet, build_err_packet,
    build_handshake_v10, build_ok_packet, parse_handshake_response41, put_lenenc_int,
    put_lenenc_str,
};
use bytes::{BufMut, BytesMut};
use rand::RngCore;
use rustsql_common::auth::verify_mysql_native_password;
use rustsql_common::{
    ColumnMeta, EngineHint, QueryParams, QueryResult, Result, RustSqlError, UserConfig,
};
use rustsql_engine::DatabaseManager;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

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

enum MysqlStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for MysqlStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MysqlStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

struct PreparedStmt {
    sql: String,
    param_count: usize,
    param_types: Vec<(u8, bool)>,
}

/// Handle a single MySQL Wire Protocol v10 client connection with optional `SSLRequest` TLS upgrade.
pub async fn handle_mysql_connection_with_tls(
    stream: TcpStream,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    tls_acceptor: Option<TlsAcceptor>,
) -> Result<()> {
    let _guard = SessionGuard {
        mgr: Arc::clone(&mgr),
        session_id,
    };
    let tls_enabled = tls_acceptor.is_some();
    let mut ps = PacketStream::new(MysqlStream::Plain(stream));
    let mut scramble = [0u8; 20];
    rand::rng().fill_bytes(&mut scramble);

    // 1. Send initial HandshakeV10 + handle optional SSLRequest upgrade within handshake timeout
    let handshake_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
        let handshake = build_handshake_v10(session_id as u32, &scramble, tls_enabled);
        ps.write_packet(&handshake).await?;
        ps.flush().await?;

        let Some(first_pkt) = ps.read_packet().await? else {
            return Ok::<_, RustSqlError>(None);
        };

        // Detect MySQL SSLRequest (32 bytes with CLIENT_SSL flag set)
        let resp_pkt = if first_pkt.len() == 32
            && (u32::from_le_bytes([first_pkt[0], first_pkt[1], first_pkt[2], first_pkt[3]])
                & CLIENT_SSL)
                != 0
        {
            let Some(acceptor) = tls_acceptor else {
                return Err(RustSqlError::Protocol(
                    "client requested MySQL SSL upgrade but server TLS is disabled".to_string(),
                ));
            };
            let seq = ps.seq;
            let plain = match ps.inner {
                MysqlStream::Plain(tcp) => tcp,
                MysqlStream::Tls(_) => unreachable!(),
            };
            let tls_stream = acceptor
                .accept(plain)
                .await
                .map_err(|e| RustSqlError::Io(format!("MySQL TLS handshake error: {e}")))?;
            ps = PacketStream::new(MysqlStream::Tls(Box::new(tls_stream)));
            ps.seq = seq;

            let Some(next_pkt) = ps.read_packet().await? else {
                return Ok(None);
            };
            next_pkt
        } else {
            first_pkt
        };

        let resp = parse_handshake_response41(&resp_pkt)?;
        let auth_bytes = if let Some(plugin) = &resp.auth_plugin
            && plugin != "mysql_native_password"
        {
            let switch = build_auth_switch_request(&scramble);
            ps.write_packet(&switch).await?;
            ps.flush().await?;
            let Some(switch_resp) = ps.read_packet().await? else {
                return Ok(None);
            };
            switch_resp
        } else {
            resp.auth_response.clone()
        };

        Ok(Some((ps, resp, auth_bytes)))
    })
    .await
    .map_err(|_| RustSqlError::Timeout("MySQL authentication handshake timed out".to_string()))??;

    let Some((mut ps, resp, auth_bytes)) = handshake_res else {
        return Ok(());
    };
    let deprecate_eof = (resp.capabilities & CLIENT_DEPRECATE_EOF) != 0;

    run_mysql_authenticated_loop(
        &mut ps,
        mgr,
        session_id,
        &scramble,
        resp,
        auth_bytes,
        deprecate_eof,
    )
    .await
}

/// Handle a single plain-stream MySQL Wire Protocol v10 client connection.
pub async fn handle_mysql_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
) -> Result<()> {
    let _guard = SessionGuard {
        mgr: Arc::clone(&mgr),
        session_id,
    };
    let mut ps = PacketStream::new(stream);
    let mut scramble = [0u8; 20];
    rand::rng().fill_bytes(&mut scramble);

    let handshake_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let handshake = build_handshake_v10(session_id as u32, &scramble, false);
        ps.write_packet(&handshake).await?;
        ps.flush().await?;

        let Some(resp_pkt) = ps.read_packet().await? else {
            return Ok::<_, RustSqlError>(None);
        };
        let resp = parse_handshake_response41(&resp_pkt)?;
        let auth_bytes = if let Some(plugin) = &resp.auth_plugin
            && plugin != "mysql_native_password"
        {
            let switch = build_auth_switch_request(&scramble);
            ps.write_packet(&switch).await?;
            ps.flush().await?;
            let Some(switch_resp) = ps.read_packet().await? else {
                return Ok(None);
            };
            switch_resp
        } else {
            resp.auth_response.clone()
        };
        Ok(Some((resp, auth_bytes)))
    })
    .await
    .map_err(|_| RustSqlError::Timeout("MySQL authentication handshake timed out".to_string()))??;

    let Some((resp, auth_bytes)) = handshake_res else {
        return Ok(());
    };
    let deprecate_eof = (resp.capabilities & CLIENT_DEPRECATE_EOF) != 0;

    run_mysql_authenticated_loop(
        &mut ps,
        mgr,
        session_id,
        &scramble,
        resp,
        auth_bytes,
        deprecate_eof,
    )
    .await
}

async fn run_mysql_authenticated_loop<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    scramble: &[u8; 20],
    resp: crate::packet::HandshakeResponse,
    auth_bytes: Vec<u8>,
    deprecate_eof: bool,
) -> Result<()> {
    // 3. Authenticate user
    let user: UserConfig = match mgr.config().find_user(&resp.username) {
        Some(u) if verify_mysql_native_password(&u.password_hash, scramble, &auth_bytes) => {
            u.clone()
        }
        _ => {
            let err = build_err_packet(
                1045,
                b"28000",
                &format!("Access denied for user '{}'", resp.username),
            );
            ps.write_packet(&err).await?;
            ps.flush().await?;
            return Ok(());
        }
    };

    let mut current_db = resp
        .database
        .unwrap_or_else(|| mgr.config().server.default_database.clone());
    if !user.can_access_db(&current_db) {
        let err = build_err_packet(
            1044,
            b"42000",
            &format!("Access denied for user '{}' to database '{current_db}'", user.username),
        );
        ps.write_packet(&err).await?;
        ps.flush().await?;
        return Ok(());
    }
    if mgr.get_db(&current_db).is_err() {
        let err = build_err_packet(1049, b"42000", &format!("Unknown database '{current_db}'"));
        ps.write_packet(&err).await?;
        ps.flush().await?;
        return Ok(());
    }

    let ok = build_ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0);
    ps.write_packet(&ok).await?;
    ps.flush().await?;

    let mut stmts: HashMap<u32, PreparedStmt> = HashMap::new();
    let mut next_stmt_id = 1u32;

    // 4. Command loop
    while let Some(pkt) = ps.read_packet().await? {
        if pkt.is_empty() {
            continue;
        }
        let cmd = pkt[0];
        let payload = &pkt[1..];
        let cur_status = status_flags_for(&mgr, &current_db, session_id);

        match cmd {
            COM_QUIT => break,
            COM_PING => {
                ps.write_packet(&build_ok_packet(0, 0, cur_status, 0))
                    .await?;
                ps.flush().await?;
            }
            COM_INIT_DB => {
                let db_name = String::from_utf8_lossy(payload).trim().to_string();
                if !user.can_access_db(&db_name) {
                    ps.write_packet(&build_err_packet(
                        1044,
                        b"42000",
                        &format!("Access denied to database '{db_name}'"),
                    ))
                    .await?;
                } else if mgr.get_db(&db_name).is_ok() {
                    if current_db != db_name {
                        stmts.clear();
                    }
                    current_db = db_name;
                    let new_status = status_flags_for(&mgr, &current_db, session_id);
                    ps.write_packet(&build_ok_packet(0, 0, new_status, 0))
                        .await?;
                } else {
                    ps.write_packet(&build_err_packet(
                        1049,
                        b"42000",
                        &format!("Unknown database '{db_name}'"),
                    ))
                    .await?;
                }
                ps.flush().await?;
            }
            COM_FIELD_LIST => {
                let tbl = String::from_utf8_lossy(payload)
                    .split('\0')
                    .next()
                    .unwrap_or("")
                    .to_string();
                let res = intercept_mysql_compat(
                    &mgr,
                    &current_db,
                    &user,
                    session_id,
                    &format!("DESC {tbl}"),
                )
                .await;
                match res {
                    Ok(CompatOutcome::Handled(QueryResult::Rows { rows, .. })) => {
                        for r in rows {
                            let name = r
                                .first()
                                .and_then(|v| v.as_str())
                                .unwrap_or("col")
                                .to_string();
                            let decl = r
                                .get(1)
                                .and_then(|v| v.as_str())
                                .unwrap_or("TEXT")
                                .to_string();
                            let col = ColumnMeta::new(name, decl);
                            let mut def = build_column_def41(&current_db, &tbl, &col);
                            def.push(0x00); // default value lenenc
                            ps.write_packet(&def).await?;
                        }
                        ps.write_packet(&build_eof_packet(cur_status, 0, deprecate_eof))
                            .await?;
                    }
                    _ => {
                        ps.write_packet(&build_eof_packet(cur_status, 0, deprecate_eof))
                            .await?;
                    }
                }
                ps.flush().await?;
            }
            COM_QUERY => {
                let sql = String::from_utf8_lossy(payload).into_owned();
                debug!(session_id, db = %current_db, "mysql COM_QUERY: {sql}");
                let prev_db = current_db.clone();
                match execute_mysql_sql(
                    &mgr,
                    &mut current_db,
                    &user,
                    session_id,
                    &sql,
                    QueryParams::None,
                )
                .await
                {
                    Ok(res) => {
                        if current_db != prev_db {
                            stmts.clear();
                        }
                        let st = status_flags_for(&mgr, &current_db, session_id);
                        send_text_result(ps, &current_db, res, deprecate_eof, st).await?;
                    }
                    Err(e) => {
                        warn!(session_id, "mysql query error: {e}");
                        ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                            .await?;
                    }
                }
                ps.flush().await?;
            }
            COM_STMT_PREPARE => {
                if stmts.len() >= MAX_PREPARED_STMTS {
                    ps.write_packet(&build_err_packet(
                        1461,
                        b"42000",
                        "max prepared statements per connection exceeded",
                    ))
                    .await?;
                    ps.flush().await?;
                    continue;
                }
                let sql = String::from_utf8_lossy(payload).into_owned();
                match mgr.prepare_param_count(&current_db, &sql).await {
                    Ok(param_count) => {
                        let stmt_id = next_stmt_id;
                        next_stmt_id = next_stmt_id.wrapping_add(1).max(1);
                        stmts.insert(
                            stmt_id,
                            PreparedStmt {
                                sql,
                                param_count: param_count as usize,
                                param_types: Vec::new(),
                            },
                        );

                        let mut ok = BytesMut::with_capacity(12);
                        ok.put_u8(0x00);
                        ok.put_u32_le(stmt_id);
                        ok.put_u16_le(0); // num_columns (sent cleanly on execute)
                        ok.put_u16_le(param_count as u16);
                        ok.put_u8(0); // filler
                        ok.put_u16_le(0); // warning_count
                        ps.write_packet(&ok).await?;

                        if param_count > 0 {
                            for i in 0..param_count {
                                let col = ColumnMeta::new(format!("?{}", i + 1), "TEXT");
                                ps.write_packet(&build_column_def41("", "", &col)).await?;
                            }
                            if !deprecate_eof {
                                ps.write_packet(&build_eof_packet(cur_status, 0, false))
                                    .await?;
                            }
                        }
                    }
                    Err(e) => {
                        ps.write_packet(&build_err_packet(1064, b"42000", &e.to_string()))
                            .await?;
                    }
                }
                ps.flush().await?;
            }
            COM_STMT_EXECUTE => {
                if payload.len() < 9 {
                    ps.write_packet(&build_err_packet(
                        1210,
                        b"HY000",
                        "invalid COM_STMT_EXECUTE payload",
                    ))
                    .await?;
                    ps.flush().await?;
                    continue;
                }
                let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let params_res = if let Some(st) = stmts.get_mut(&stmt_id) {
                    decode_stmt_execute_params(&payload[9..], st.param_count, &mut st.param_types)
                        .map(|p| (st.sql.clone(), p))
                } else {
                    Err(RustSqlError::Protocol(format!("unknown stmt_id {stmt_id}")))
                };

                match params_res {
                    Ok((sql, params)) => {
                        let prev_db = current_db.clone();
                        match execute_mysql_sql(
                            &mgr,
                            &mut current_db,
                            &user,
                            session_id,
                            &sql,
                            QueryParams::Positional(params),
                        )
                        .await
                        {
                            Ok(res) => {
                                if current_db != prev_db {
                                    stmts.clear();
                                }
                                let st = status_flags_for(&mgr, &current_db, session_id);
                                send_binary_result(ps, &current_db, res, deprecate_eof, st).await?;
                            }
                            Err(e) => {
                                ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                                    .await?;
                            }
                        }
                    }
                    Err(e) => {
                        ps.write_packet(&build_err_packet(1210, b"HY000", &e.to_string()))
                            .await?;
                    }
                }
                ps.flush().await?;
            }
            COM_STMT_CLOSE => {
                if payload.len() >= 4 {
                    let stmt_id =
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    stmts.remove(&stmt_id);
                }
            }
            COM_STMT_RESET => {
                ps.write_packet(&build_ok_packet(0, 0, cur_status, 0))
                    .await?;
                ps.flush().await?;
            }
            other => {
                ps.write_packet(&build_err_packet(
                    1047,
                    b"08S01",
                    &format!("Unsupported MySQL command 0x{other:02x}"),
                ))
                .await?;
                ps.flush().await?;
            }
        }
    }

    Ok(())
}

fn status_flags_for(mgr: &DatabaseManager, current_db: &str, session_id: u64) -> u16 {
    if mgr.is_session_in_tx(current_db, session_id) {
        SERVER_STATUS_IN_TRANS
    } else {
        SERVER_STATUS_AUTOCOMMIT
    }
}

async fn execute_mysql_sql(
    mgr: &Arc<DatabaseManager>,
    current_db: &mut String,
    user: &UserConfig,
    session_id: u64,
    sql: &str,
    params: QueryParams,
) -> Result<QueryResult> {
    if params.is_empty() {
        match intercept_mysql_compat(mgr, current_db, user, session_id, sql).await? {
            CompatOutcome::Handled(res) => return Ok(res),
            CompatOutcome::SwitchDb(target) => {
                if !user.can_access_db(&target) {
                    return Err(RustSqlError::Permission(format!(
                        "access denied to database '{target}'"
                    )));
                }
                mgr.get_db(&target)?;
                *current_db = target;
                return Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: 0,
                });
            }
            CompatOutcome::PassThrough(rewritten) => {
                check_sql_permission(user, &rewritten)?;
                return mgr
                    .execute(current_db, session_id, &rewritten, params, EngineHint::Auto)
                    .await;
            }
        }
    }

    check_sql_permission(user, sql)?;
    mgr.execute(current_db, session_id, sql, params, EngineHint::Auto)
        .await
}

fn check_sql_permission(user: &UserConfig, sql: &str) -> Result<()> {
    match classify_sql_access(sql) {
        SqlAccess::ReadOnly => Ok(()),
        SqlAccess::Write => {
            if !user.role.can_write() {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' has read-only privileges",
                    user.username
                )));
            }
            Ok(())
        }
        SqlAccess::AdminDb { target } => {
            if !user.role.is_admin() || !user.can_access_db(&target) {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for database '{target}'",
                    user.username
                )));
            }
            Ok(())
        }
    }
}

async fn send_text_result<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    db_name: &str,
    res: QueryResult,
    deprecate_eof: bool,
    status_flags: u16,
) -> Result<()> {
    match res {
        QueryResult::Exec {
            rows_affected,
            last_insert_rowid,
            ..
        } => {
            ps.write_packet(&build_ok_packet(
                rows_affected,
                last_insert_rowid.max(0) as u64,
                status_flags,
                0,
            ))
            .await?;
        }
        QueryResult::Rows { columns, rows, .. } => {
            let mut count_pkt = BytesMut::with_capacity(9);
            put_lenenc_int(&mut count_pkt, columns.len() as u64);
            ps.write_packet(&count_pkt).await?;

            for col in &columns {
                ps.write_packet(&build_column_def41(db_name, "", col))
                    .await?;
            }
            if !deprecate_eof {
                ps.write_packet(&build_eof_packet(status_flags, 0, false))
                    .await?;
            }

            for row in &rows {
                let mut row_buf = BytesMut::with_capacity(64);
                for val in row {
                    match val.to_mysql_text() {
                        None => row_buf.put_u8(0xfb), // NULL
                        Some(bytes) => put_lenenc_str(&mut row_buf, &bytes),
                    }
                }
                ps.write_packet(&row_buf).await?;
            }

            ps.write_packet(&build_eof_packet(status_flags, 0, deprecate_eof))
                .await?;
        }
    }
    Ok(())
}

async fn send_binary_result<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    db_name: &str,
    res: QueryResult,
    deprecate_eof: bool,
    status_flags: u16,
) -> Result<()> {
    match res {
        QueryResult::Exec {
            rows_affected,
            last_insert_rowid,
            ..
        } => {
            ps.write_packet(&build_ok_packet(
                rows_affected,
                last_insert_rowid.max(0) as u64,
                status_flags,
                0,
            ))
            .await?;
        }
        QueryResult::Rows { columns, rows, .. } => {
            let col_types = resolve_binary_column_types(&columns, &rows);
            let mut count_pkt = BytesMut::with_capacity(9);
            put_lenenc_int(&mut count_pkt, columns.len() as u64);
            ps.write_packet(&count_pkt).await?;

            for (col, &col_type) in columns.iter().zip(col_types.iter()) {
                ps.write_packet(&build_column_def41_with_type(db_name, "", col, col_type))
                    .await?;
            }
            if !deprecate_eof {
                ps.write_packet(&build_eof_packet(status_flags, 0, false))
                    .await?;
            }

            for row in &rows {
                let encoded = encode_binary_row_with_types(&col_types, row);
                ps.write_packet(&encoded).await?;
            }

            ps.write_packet(&build_eof_packet(status_flags, 0, deprecate_eof))
                .await?;
        }
    }
    Ok(())
}
