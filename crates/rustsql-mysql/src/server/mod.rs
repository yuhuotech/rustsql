mod session;

use crate::packet::{
    CLIENT_DEPRECATE_EOF, CLIENT_MULTI_STATEMENTS, CLIENT_SSL, HandshakeResponse, PacketStream,
    SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS, build_auth_switch_request, build_err_packet,
    build_handshake_v10, build_ok_packet, parse_handshake_response41,
};
use rand::RngCore;
use rustsql_common::auth::{verify_mysql_native_password, verify_mysql_native_password_dummy};
use rustsql_common::{Result, RustSqlError, UserConfig};
use rustsql_engine::{DatabaseManager, QueryBackend, StandaloneBackend};
use rustsql_engine::manager::sanitize_db_name;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use session::MysqlSession;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

struct SessionGuard {
    backend: Arc<dyn QueryBackend>,
    session_id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.backend.session_closed(self.session_id);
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

/// Handle a single MySQL Wire Protocol v10 client connection with optional `SSLRequest` TLS upgrade.
pub async fn handle_mysql_connection_with_tls(
    stream: TcpStream,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    tls_acceptor: Option<TlsAcceptor>,
) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    handle_mysql_connection_with_tls_and_shutdown(stream, mgr, session_id, tls_acceptor, rx).await
}

/// Handle a MySQL connection with TLS enforcement and cooperative server shutdown notification.
pub async fn handle_mysql_connection_with_tls_and_shutdown(
    stream: TcpStream,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let backend: Arc<dyn QueryBackend> = StandaloneBackend::new(mgr);
    handle_mysql_connection_with_backend(stream, backend, session_id, tls_acceptor, shutdown_rx)
        .await
}

/// Handle a MySQL connection backed by any `QueryBackend` (Standalone or OpenRaft Cluster).
pub async fn handle_mysql_connection_with_backend(
    stream: TcpStream,
    backend: Arc<dyn QueryBackend>,
    session_id: u64,
    tls_acceptor: Option<TlsAcceptor>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _guard = SessionGuard {
        backend: Arc::clone(&backend),
        session_id,
    };
    let tls_enabled = tls_acceptor.is_some();
    let mut ps = PacketStream::new(MysqlStream::Plain(stream));
    let mut scramble = [0u8; 20];
    rand::rng().fill_bytes(&mut scramble);

    let handshake_fut = tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
        let handshake = build_handshake_v10(session_id as u32, &scramble, tls_enabled);
        ps.write_packet(&handshake).await?;
        ps.flush().await?;

        let Some(first_pkt) = ps.read_packet().await? else {
            return Ok::<_, RustSqlError>(None);
        };

        let is_ssl_req = first_pkt.len() == 32
            && (u32::from_le_bytes([first_pkt[0], first_pkt[1], first_pkt[2], first_pkt[3]])
                & CLIENT_SSL)
                != 0;
        let resp_pkt = if is_ssl_req {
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
            // Enforce TLS when server TLS is enabled to prevent silent plaintext downgrade
            if tls_acceptor.is_some() {
                let err = build_err_packet(
                    3159,
                    b"HY000",
                    "Connections using insecure transport are prohibited while TLS is enabled.",
                );
                ps.write_packet(&err).await?;
                ps.flush().await?;
                return Ok(None);
            }
            first_pkt
        };

        let resp = parse_handshake_response41(&resp_pkt)?;
        let Some(auth_bytes) = complete_auth_switch(&mut ps, &resp, &scramble).await? else {
            return Ok(None);
        };
        Ok(Some((ps, resp, auth_bytes)))
    });

    let handshake_res = tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_rx) => return Ok(()),
        res = handshake_fut => {
            res.map_err(|_| RustSqlError::Timeout("MySQL authentication handshake timed out".to_string()))??
        }
    };

    let Some((mut ps, resp, auth_bytes)) = handshake_res else {
        return Ok(());
    };
    let Some(mut session) =
        authenticate_session(&mut ps, backend, session_id, &scramble, resp, &auth_bytes).await?
    else {
        return Ok(());
    };
    session.run_loop(&mut ps, shutdown_rx).await
}

/// Handle a single plain-stream MySQL Wire Protocol v10 client connection.
pub async fn handle_mysql_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
) -> Result<()> {
    let (_tx, shutdown_rx) = watch::channel(false);
    let backend: Arc<dyn QueryBackend> = StandaloneBackend::new(mgr);
    let _guard = SessionGuard {
        backend: Arc::clone(&backend),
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
        let Some(auth_bytes) = complete_auth_switch(&mut ps, &resp, &scramble).await? else {
            return Ok(None);
        };
        Ok(Some((resp, auth_bytes)))
    })
    .await
    .map_err(|_| RustSqlError::Timeout("MySQL authentication handshake timed out".to_string()))??;

    let Some((resp, auth_bytes)) = handshake_res else {
        return Ok(());
    };
    let Some(mut session) =
        authenticate_session(&mut ps, backend, session_id, &scramble, resp, &auth_bytes).await?
    else {
        return Ok(());
    };
    session.run_loop(&mut ps, shutdown_rx).await
}

async fn complete_auth_switch<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    resp: &HandshakeResponse,
    scramble: &[u8; 20],
) -> Result<Option<Vec<u8>>> {
    if let Some(plugin) = &resp.auth_plugin
        && plugin != "mysql_native_password"
    {
        let switch = build_auth_switch_request(scramble);
        ps.write_packet(&switch).await?;
        ps.flush().await?;
        return ps.read_packet().await;
    }
    Ok(Some(resp.auth_response.clone()))
}

async fn authenticate_session<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    backend: Arc<dyn QueryBackend>,
    session_id: u64,
    scramble: &[u8; 20],
    resp: HandshakeResponse,
    auth_bytes: &[u8],
) -> Result<Option<MysqlSession>> {
    let mgr = backend.local_manager();
    let user: UserConfig = match mgr.config().find_user(&resp.username) {
        Some(u) if verify_mysql_native_password(&u.password_hash, scramble, auth_bytes) => {
            u.clone()
        }
        Some(_) => {
            send_auth_err(
                ps,
                1045,
                b"28000",
                &format!("Access denied for user '{}'", resp.username),
            )
            .await?;
            return Ok(None);
        }
        None => {
            verify_mysql_native_password_dummy(scramble, auth_bytes);
            send_auth_err(
                ps,
                1045,
                b"28000",
                &format!("Access denied for user '{}'", resp.username),
            )
            .await?;
            return Ok(None);
        }
    };

    let raw_db = resp
        .database
        .unwrap_or_else(|| mgr.config().server.default_database.clone());
    let current_db = match sanitize_db_name(&raw_db) {
        Ok(d) => d,
        Err(_) => {
            send_auth_err(ps, 1049, b"42000", &format!("Unknown database '{raw_db}'")).await?;
            return Ok(None);
        }
    };
    let is_virtual_is = current_db.eq_ignore_ascii_case("information_schema");
    let current_db = if is_virtual_is {
        "information_schema".to_string()
    } else {
        if !user.can_access_db(&current_db) {
            send_auth_err(
                ps,
                1044,
                b"42000",
                &format!(
                    "Access denied for user '{}' to database '{current_db}'",
                    user.username
                ),
            )
            .await?;
            return Ok(None);
        }
        if mgr.get_db(&current_db).is_err() {
            let _ = backend.sync_read(session_id, "").await;
            if mgr.get_db(&current_db).is_err() {
                send_auth_err(
                    ps,
                    1049,
                    b"42000",
                    &format!("Unknown database '{current_db}'"),
                )
                .await?;
                return Ok(None);
            }
        }
        current_db
    };

    let ok = build_ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0);
    ps.write_packet(&ok).await?;
    ps.flush().await?;

    let deprecate_eof = (resp.capabilities & CLIENT_DEPRECATE_EOF) != 0;
    let client_multi_statements = (resp.capabilities & CLIENT_MULTI_STATEMENTS) != 0;
    Ok(Some(MysqlSession::new(
        backend,
        user,
        current_db,
        session_id,
        deprecate_eof,
        client_multi_statements,
    )))
}

async fn send_auth_err<S: AsyncRead + AsyncWrite + Unpin>(
    ps: &mut PacketStream<S>,
    code: u16,
    state: &[u8; 5],
    msg: &str,
) -> Result<()> {
    ps.write_packet(&build_err_packet(code, state, msg)).await?;
    ps.flush().await
}

pub(super) fn status_flags_for(
    backend: &dyn QueryBackend,
    current_db: &str,
    session_id: u64,
) -> u16 {
    if backend.is_session_in_tx(current_db, session_id) {
        SERVER_STATUS_IN_TRANS
    } else {
        SERVER_STATUS_AUTOCOMMIT
    }
}

pub(super) fn check_sql_permission(user: &UserConfig, sql: &str) -> Result<()> {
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
        SqlAccess::AdminCluster => {
            if !user.role.is_admin() {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' requires admin privilege for cluster operations",
                    user.username
                )));
            }
            Ok(())
        }
        SqlAccess::Forbidden(reason) => Err(RustSqlError::Permission(reason)),
    }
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
