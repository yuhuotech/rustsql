use rand::RngCore;
use rustsql_common::auth::{verify_native_auth, verify_native_auth_dummy};
use rustsql_common::{
    EngineHint, QUERY_ERROR_LOG_TARGET, QueryParams, QueryResult, Result, RustSqlError,
    SLOW_QUERY_LOG_TARGET, SqlValue, UserConfig, truncate_sql_for_log,
};
use rustsql_engine::{DatabaseManager, QueryBackend, SessionAuthContext, StandaloneBackend};
use rustsql_engine::manager::sanitize_db_name;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_engine::security::admin::{SessionAuthCommand, parse_session_auth_command};
use rustsql_proto::{
    CAP_CDC, CAP_ZSTD, ColumnDef, MAX_HANDSHAKE_PAYLOAD_LEN, MAX_PAYLOAD_LEN, Message,
    PROTO_VERSION, RowChunkData, read_message_limited, write_message,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, error, warn};

const ROW_CHUNK_SIZE: usize = 4096;
const ROW_CHUNK_MAX_BYTES: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PREPARED_STMTS: usize = 1024;
const MAX_PREPARED_SQL_LEN: usize = 1024 * 1024;
const MAX_PREPARED_TOTAL_BYTES: usize = 8 * 1024 * 1024;

struct SessionGuard {
    backend: Arc<dyn QueryBackend>,
    session_id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.backend.session_closed(self.session_id);
    }
}

struct NativeSession {
    backend: Arc<dyn QueryBackend>,
    auth: SessionAuthContext,
    current_db: String,
    session_id: u64,
    allow_zstd: bool,
    slow_us: u64,
    max_sql_len: usize,
    prepared: HashMap<u32, String>,
    prepared_total_bytes: usize,
    next_stmt_id: u32,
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
    stream: S,
    mgr: Arc<DatabaseManager>,
    session_id: u64,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let backend: Arc<dyn QueryBackend> = StandaloneBackend::new(mgr);
    handle_native_connection_with_backend(stream, backend, session_id, shutdown_rx).await
}

/// Handle a `rustsql://` native connection backed by any `QueryBackend` (Standalone or Cluster).
pub async fn handle_native_connection_with_backend<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    backend: Arc<dyn QueryBackend>,
    session_id: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _guard = SessionGuard {
        backend: Arc::clone(&backend),
        session_id,
    };
    let mgr = backend.local_manager();

    let auth_fut = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        perform_native_auth(&mut stream, &backend, session_id),
    );
    let auth_outcome = tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_rx) => return Ok(()),
        res = auth_fut => {
            res.map_err(|_| RustSqlError::Timeout("native authentication handshake timed out".to_string()))??
        }
    };

    let Some((user, current_db, allow_zstd)) = auth_outcome else {
        return Ok(());
    };

    let slow_us = mgr.config().server.slow_query_ms.saturating_mul(1000);
    let max_sql_len = mgr.config().logging.max_sql_len;
    let mut session = NativeSession {
        backend,
        auth: SessionAuthContext::new(user.username),
        current_db,
        session_id,
        allow_zstd,
        slow_us,
        max_sql_len,
        prepared: HashMap::new(),
        prepared_total_bytes: 0,
        next_stmt_id: 1,
    };
    session.run_loop(&mut stream, shutdown_rx).await
}

async fn perform_native_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    backend: &Arc<dyn QueryBackend>,
    session_id: u64,
) -> Result<Option<(UserConfig, String, bool)>> {
    let mgr = backend.local_manager();
    let Some(hello) = read_message_limited(stream, MAX_HANDSHAKE_PAYLOAD_LEN, false).await? else {
        return Ok(None);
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
                stream,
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
            stream,
            &RustSqlError::Protocol(format!("unsupported protocol version {proto_version}")),
            false,
        )
        .await?;
        return Ok(None);
    }

    let allow_zstd = (client_caps & CAP_ZSTD) != 0;
    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    write_message(
        stream,
        &Message::AuthChallenge {
            nonce,
            server_version: format!("rustsql/{}", env!("CARGO_PKG_VERSION")),
            server_caps: CAP_ZSTD | CAP_CDC,
        },
        false,
    )
    .await?;

    let Some(auth_resp) =
        read_message_limited(stream, MAX_HANDSHAKE_PAYLOAD_LEN, false).await?
    else {
        return Ok(None);
    };
    let client_mac = match auth_resp {
        Message::AuthResponse { auth_mac } => auth_mac,
        _ => {
            send_error(
                stream,
                &RustSqlError::Auth("expected AuthResponse".into()),
                false,
            )
            .await?;
            return Ok(None);
        }
    };

    if mgr.config().cluster.enabled {
        let is_bootstrap = mgr
            .security()
            .snapshot()
            .user(&username)
            .is_some_and(|u| u.is_bootstrap);
        if !is_bootstrap
            && mgr.config().cluster.read_consistency
                == rustsql_common::ReadConsistency::Linearizable
            && let Err(e) = backend.sync_read(session_id, "SELECT 1").await
        {
            send_error(stream, &e, false).await?;
            return Ok(None);
        }
    }

    let mut matched = mgr
        .security()
        .find_user_for_auth(&username)
        .filter(|u| verify_native_auth(&u.password_hash, &nonce, &client_mac));
    if matched.is_none() && mgr.config().cluster.enabled {
        // Retry once after catching up with leader in case user/password was just replicated.
        let _ = backend.sync_read(session_id, "SELECT 1").await;
        matched = mgr
            .security()
            .find_user_for_auth(&username)
            .filter(|u| verify_native_auth(&u.password_hash, &nonce, &client_mac));
    }

    let user: UserConfig = match matched {
        Some(u) => u,
        None => {
            if mgr.security().find_user_for_auth(&username).is_none() {
                // Execute constant-work dummy verification to reduce username enumeration timing side-channels.
                verify_native_auth_dummy(&nonce, &client_mac);
            }
            mgr.security().record_audit(
                "AUTH_FAIL",
                "native",
                &username,
                &username,
                &req_db,
                "",
                "DENIED",
                "invalid credentials or disabled user",
            );
            send_error(
                stream,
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
            send_error(stream, &e, false).await?;
            return Ok(None);
        }
    };

    if !mgr.security().snapshot().can_access_db(&user.username, &current_db)
        && mgr.config().cluster.enabled
    {
        let _ = backend.sync_read(session_id, "SELECT 1").await;
    }
    if !mgr.security().snapshot().can_access_db(&user.username, &current_db) {
        mgr.security().record_audit(
            "ACCESS_DENIED",
            "native",
            &user.username,
            &user.username,
            &current_db,
            &current_db,
            "DENIED",
            "database access denied during login",
        );
        send_error(
            stream,
            &RustSqlError::Permission(format!(
                "user '{}' cannot access database '{current_db}'",
                user.username
            )),
            false,
        )
        .await?;
        return Ok(None);
    }
    if mgr.get_db(&current_db).is_err() {
        let _ = backend.sync_read(session_id, "").await;
        if let Err(e) = mgr.get_db(&current_db) {
            send_error(stream, &e, false).await?;
            return Ok(None);
        }
    }

    write_message(
        stream,
        &Message::AuthOk {
            session_id,
            database: current_db.clone(),
        },
        false,
    )
    .await?;

    mgr.security().log_audit_stream(
        "AUTH_OK",
        "native",
        &user.username,
        &user.username,
        &current_db,
        "",
        "OK",
        "login succeeded",
    );
    Ok(Some((user, current_db, allow_zstd)))
}

impl NativeSession {
    async fn run_loop<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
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
                res = read_message_limited(stream, MAX_PAYLOAD_LEN, self.allow_zstd) => {
                    match res? {
                        Some(m) => m,
                        None => break,
                    }
                }
            };

            match msg {
                Message::Ping => {
                    write_message(stream, &Message::Pong, false).await?;
                }
                Message::DumpDb => self.handle_dump_db(stream).await?,
                Message::UseDb { database } => self.handle_use_db(stream, &database).await?,
                Message::Prepare { sql } => self.handle_prepare(stream, sql).await?,
                Message::CloseStmt { stmt_id } => self.handle_close_stmt(stmt_id),
                Message::Execute {
                    stmt_id,
                    hint,
                    params,
                } => self.handle_execute(stream, stmt_id, hint, params).await?,
                Message::Query { hint, sql, params } => {
                    debug!(session_id = self.session_id, db = %self.current_db, "native Query: {sql}");
                    self.run_and_send(stream, &sql, params, hint).await?;
                }
                Message::CdcStatus => {
                    self.handle_cdc_status(stream).await?;
                }
                Message::CdcFetch {
                    after_event_id,
                    tables,
                    limit,
                    wait_ms,
                } => {
                    self.handle_cdc_fetch(
                        stream,
                        after_event_id,
                        tables,
                        limit,
                        wait_ms,
                        &mut shutdown_rx,
                    )
                    .await?;
                }
                other => {
                    send_error(
                        stream,
                        &RustSqlError::Protocol(format!(
                            "unexpected message {:?}",
                            other.msg_type()
                        )),
                        self.allow_zstd,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn handle_cdc_status<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<()> {
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            return send_error(stream, &e, self.allow_zstd).await;
        }
        let snap = self.backend.local_manager().security().snapshot();
        if !snap.can_cdc_db(&self.auth.effective_user, &self.current_db, &[]) {
            return send_error(
                stream,
                &RustSqlError::Permission(format!(
                    "user '{}' cannot access CDC for database '{}'",
                    self.auth.effective_user, self.current_db
                )),
                self.allow_zstd,
            )
            .await;
        }
        let db = match self.backend.local_manager().get_db(&self.current_db) {
            Ok(db) => db,
            Err(e) => return send_error(stream, &e, self.allow_zstd).await,
        };
        match db.cdc_status().await {
            Ok(status) => write_message(stream, &Message::CdcStatusResp(status), false).await,
            Err(e) => send_error(stream, &e, self.allow_zstd).await,
        }
    }

    async fn handle_cdc_fetch<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        after_event_id: u64,
        tables: Vec<String>,
        limit: u32,
        wait_ms: u32,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            return send_error(stream, &e, self.allow_zstd).await;
        }
        let snap = self.backend.local_manager().security().snapshot();
        if !snap.can_cdc_db(&self.auth.effective_user, &self.current_db, &tables) {
            return send_error(
                stream,
                &RustSqlError::Permission(format!(
                    "user '{}' cannot fetch CDC for database '{}'",
                    self.auth.effective_user, self.current_db
                )),
                self.allow_zstd,
            )
            .await;
        }
        let db = match self.backend.local_manager().get_db(&self.current_db) {
            Ok(db) => db,
            Err(e) => return send_error(stream, &e, self.allow_zstd).await,
        };
        let eff_limit = limit.clamp(1, rustsql_engine::cdc::MAX_CDC_FETCH_LIMIT);
        let eff_wait_ms = wait_ms.min(rustsql_engine::cdc::MAX_CDC_WAIT_MS);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(eff_wait_ms as u64);

        loop {
            // Register Notify listener BEFORE reading so commits racing with the read never miss a wakeup.
            let notified = db.cdc_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let batch = match db.cdc_fetch(after_event_id, &tables, eff_limit).await {
                Ok(b) => b,
                Err(e) => return send_error(stream, &e, self.allow_zstd).await,
            };

            if !batch.events.is_empty() || batch.gap_detected || eff_wait_ms == 0 {
                return write_message(stream, &Message::CdcBatch(batch), self.allow_zstd).await;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline || *shutdown_rx.borrow() {
                return write_message(stream, &Message::CdcBatch(batch), self.allow_zstd).await;
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::select! {
                biased;
                _ = wait_shutdown(shutdown_rx) => {
                    return write_message(stream, &Message::CdcBatch(batch), self.allow_zstd).await;
                }
                _ = &mut notified => {
                    // Commit arrived; loop immediately to fetch fresh rows.
                }
                _ = tokio::time::sleep(remaining) => {
                    // Final check after wait expires before returning empty batch.
                    let final_batch = match db.cdc_fetch(after_event_id, &tables, eff_limit).await {
                        Ok(b) => b,
                        Err(e) => return send_error(stream, &e, self.allow_zstd).await,
                    };
                    return write_message(stream, &Message::CdcBatch(final_batch), self.allow_zstd).await;
                }
            }
        }
    }

    async fn handle_dump_db<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<()> {
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            return send_error(stream, &e, self.allow_zstd).await;
        }
        let snap = self.backend.local_manager().security().snapshot();
        if !snap.can_dump_db(&self.auth.effective_user, &self.current_db) {
            return send_error(
                stream,
                &RustSqlError::Permission(format!(
                    "user '{}' cannot DumpDb on '{}' while table/row/column policies apply",
                    self.auth.effective_user, self.current_db
                )),
                self.allow_zstd,
            )
            .await;
        }
        match self
            .backend
            .local_manager()
            .dump_database_tempfile(&self.current_db)
            .await
        {
            Ok(tmp) => {
                let mut file = match tokio::fs::File::open(tmp.path()).await {
                    Ok(f) => f,
                    Err(e) => {
                        return send_error(stream, &RustSqlError::from(e), self.allow_zstd).await;
                    }
                };
                stream_dump_file(stream, &mut file, self.allow_zstd).await
            }
            Err(e) => send_error(stream, &e, self.allow_zstd).await,
        }
    }

    async fn handle_use_db<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        database: &str,
    ) -> Result<()> {
        let target_db = match sanitize_db_name(database) {
            Ok(db) => db,
            Err(e) => return send_error(stream, &e, self.allow_zstd).await,
        };
        if self.current_db != target_db
            && self
                .backend
                .is_session_in_tx(&self.current_db, self.session_id)
        {
            return send_error(
                stream,
                &RustSqlError::Protocol(format!(
                    "cannot switch database from '{}' to '{target_db}' while a transaction is active; COMMIT or ROLLBACK first",
                    self.current_db
                )),
                self.allow_zstd,
            )
            .await;
        }
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            return send_error(stream, &e, self.allow_zstd).await;
        }
        let snap = self.backend.local_manager().security().snapshot();
        if !snap.can_access_db(&self.auth.effective_user, &target_db) {
            return send_error(
                stream,
                &RustSqlError::Permission(format!("access denied to '{target_db}'")),
                self.allow_zstd,
            )
            .await;
        }
        match self.backend.local_manager().get_db(&target_db) {
            Ok(_) => {
                if self.current_db != target_db {
                    self.prepared.clear();
                    self.prepared_total_bytes = 0;
                }
                self.current_db = target_db.clone();
                write_message(
                    stream,
                    &Message::AuthOk {
                        session_id: self.session_id,
                        database: target_db,
                    },
                    false,
                )
                .await
            }
            Err(e) => send_error(stream, &e, self.allow_zstd).await,
        }
    }

    async fn handle_prepare<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: String,
    ) -> Result<()> {
        if self.prepared.len() >= MAX_PREPARED_STMTS {
            return send_error(
                stream,
                &RustSqlError::Protocol("max prepared statements per connection exceeded".into()),
                self.allow_zstd,
            )
            .await;
        }
        if sql.len() > MAX_PREPARED_SQL_LEN {
            return send_error(
                stream,
                &RustSqlError::Protocol(format!(
                    "prepared SQL exceeds max length ({MAX_PREPARED_SQL_LEN} bytes)"
                )),
                self.allow_zstd,
            )
            .await;
        }
        if self.prepared_total_bytes.saturating_add(sql.len()) > MAX_PREPARED_TOTAL_BYTES {
            return send_error(
                stream,
                &RustSqlError::Protocol(format!(
                    "total prepared SQL memory exceeds limit ({MAX_PREPARED_TOTAL_BYTES} bytes)"
                )),
                self.allow_zstd,
            )
            .await;
        }
        if let Err(e) = self.backend.sync_read(self.session_id, &sql).await {
            return send_error(stream, &e, self.allow_zstd).await;
        }
        let snap = self.backend.local_manager().security().snapshot();
        if let Err(err) = self.authorize_sql_for_session(&snap, &sql) {
            self.log_query_error(&sql, &err);
            return send_error(stream, &err, self.allow_zstd).await;
        }
        match self
            .backend
            .local_manager()
            .prepare_for_user(&self.current_db, &self.auth, &sql)
            .await
        {
            Ok((param_count, _)) => {
                let mut stmt_id = self.next_stmt_id;
                while self.prepared.contains_key(&stmt_id) {
                    stmt_id = stmt_id.wrapping_add(1).max(1);
                }
                self.next_stmt_id = stmt_id.wrapping_add(1).max(1);
                self.prepared_total_bytes = self.prepared_total_bytes.saturating_add(sql.len());
                self.prepared.insert(stmt_id, sql);
                write_message(
                    stream,
                    &Message::PrepareOk {
                        stmt_id,
                        param_count,
                    },
                    false,
                )
                .await
            }
            Err(e) => {
                self.log_query_error(&sql, &e);
                send_error(stream, &e, self.allow_zstd).await
            }
        }
    }

    fn handle_close_stmt(&mut self, stmt_id: u32) {
        if let Some(removed) = self.prepared.remove(&stmt_id) {
            self.prepared_total_bytes = self.prepared_total_bytes.saturating_sub(removed.len());
        }
    }

    async fn handle_execute<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        stmt_id: u32,
        hint: EngineHint,
        params: QueryParams,
    ) -> Result<()> {
        let Some(sql) = self.prepared.get(&stmt_id).cloned() else {
            return send_error(
                stream,
                &RustSqlError::Protocol(format!("unknown prepared stmt_id {stmt_id}")),
                self.allow_zstd,
            )
            .await;
        };
        self.run_and_send(stream, &sql, params, hint).await
    }

    async fn run_and_send<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<()> {
        // Handle SET / RESET SESSION AUTHORIZATION directly on the session before DB routing.
        if let Some(cmd) = parse_session_auth_command(sql) {
            if self
                .backend
                .is_session_in_tx(&self.current_db, self.session_id)
            {
                let err = RustSqlError::Protocol(
                    "cannot change session authorization inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                );
                self.log_query_error(sql, &err);
                return send_error(stream, &err, self.allow_zstd).await;
            }
            match cmd {
                SessionAuthCommand::ResetAuthorization => {
                    let prev = self.auth.effective_user.clone();
                    self.auth.effective_user = self.auth.auth_user.clone();
                    self.prepared.clear();
                    self.prepared_total_bytes = 0;
                    self.backend.local_manager().security().record_audit(
                        "IMPERSONATE_RESET",
                        "native",
                        &self.auth.auth_user,
                        &self.auth.effective_user,
                        &self.current_db,
                        &prev,
                        "OK",
                        "RESET SESSION AUTHORIZATION",
                    );
                }
                SessionAuthCommand::SetAuthorization(target) => {
                    let cluster_cfg = &self.backend.local_manager().config().cluster;
                    if cluster_cfg.enabled
                        && cluster_cfg.read_consistency
                            == rustsql_common::ReadConsistency::Linearizable
                        && let Err(e) = self.backend.sync_read(self.session_id, "SELECT 1").await
                    {
                        self.log_query_error(sql, &e);
                        return send_error(stream, &e, self.allow_zstd).await;
                    }
                    let mut res = self
                        .backend
                        .local_manager()
                        .security()
                        .validate_impersonation(&self.auth.auth_user, &target);
                    if res.is_err() && cluster_cfg.enabled {
                        let _ = self.backend.sync_read(self.session_id, "SELECT 1").await;
                        res = self
                            .backend
                            .local_manager()
                            .security()
                            .validate_impersonation(&self.auth.auth_user, &target);
                    }
                    match res {
                        Ok(rec) => {
                            self.auth.effective_user = rec.username;
                            self.prepared.clear();
                            self.prepared_total_bytes = 0;
                            self.backend.local_manager().security().record_audit(
                                "IMPERSONATE_SET",
                                "native",
                                &self.auth.auth_user,
                                &self.auth.effective_user,
                                &self.current_db,
                                &self.auth.effective_user,
                                "OK",
                                sql,
                            );
                        }
                        Err(e) => {
                            self.backend.local_manager().security().record_audit(
                                "IMPERSONATE_DENY",
                                "native",
                                &self.auth.auth_user,
                                &self.auth.effective_user,
                                &self.current_db,
                                &target,
                                "DENIED",
                                &e.to_string(),
                            );
                            self.log_query_error(sql, &e);
                            return send_error(stream, &e, self.allow_zstd).await;
                        }
                    }
                }
            }
            return send_query_result(
                stream,
                QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: 0,
                },
                self.allow_zstd,
            )
            .await;
        }

        {
            let mgr = self.backend.local_manager();
            let cluster_cfg = &mgr.config().cluster;
            if cluster_cfg.enabled
                && cluster_cfg.read_consistency == rustsql_common::ReadConsistency::Linearizable
                && !mgr
                    .security()
                    .snapshot()
                    .user(&self.auth.effective_user)
                    .is_some_and(|u| u.is_bootstrap)
                && let Err(e) = self.backend.sync_read(self.session_id, "SELECT 1").await
            {
                self.log_query_error(sql, &e);
                return send_error(stream, &e, self.allow_zstd).await;
            }
        }

        let snap = self.backend.local_manager().security().snapshot();
        if let Err(err) = self.authorize_sql_for_session(&snap, sql) {
            self.log_query_error(sql, &err);
            return send_error(stream, &err, self.allow_zstd).await;
        }

        match self
            .backend
            .execute_for_user(
                &self.current_db,
                self.session_id,
                &self.auth,
                sql,
                params,
                hint,
            )
            .await
        {
            Ok(mut res) => {
                // Enforce per-user database RBAC filtering on `SHOW RUSTSQL DATABASES`.
                if is_show_rustsql_databases(sql)
                    && let QueryResult::Rows { ref mut rows, .. } = res
                {
                    let live_snap = self.backend.local_manager().security().snapshot();
                    rows.retain(|r| {
                        r.first()
                            .and_then(|v| v.as_str())
                            .is_some_and(|db| live_snap.can_access_db(&self.auth.effective_user, db))
                    });
                }
                let elapsed_us = res.elapsed_us();
                if self.slow_us > 0 && elapsed_us >= self.slow_us {
                    warn!(
                        target: SLOW_QUERY_LOG_TARGET,
                        protocol = "native",
                        session_id = self.session_id,
                        user = %self.auth.effective_user,
                        db = %self.current_db,
                        engine = res.engine().as_str(),
                        elapsed_ms = elapsed_us / 1000,
                        elapsed_us,
                        sql = %truncate_sql_for_log(&rustsql_engine::security::redact_sensitive_sql(sql), self.max_sql_len),
                        "slow query"
                    );
                }
                if self.auth.is_impersonating() {
                    self.backend.local_manager().security().log_audit_stream(
                        "DATA_QUERY",
                        "native",
                        &self.auth.auth_user,
                        &self.auth.effective_user,
                        &self.current_db,
                        "",
                        "OK",
                        sql,
                    );
                }
                send_query_result(stream, res, self.allow_zstd).await
            }
            Err(e) => {
                self.log_query_error(sql, &e);
                send_error(stream, &e, self.allow_zstd).await
            }
        }
    }

    fn authorize_sql_for_session(
        &self,
        snap: &rustsql_engine::security::SecuritySnapshot,
        sql: &str,
    ) -> Result<()> {
        let Some(eff_user) = snap.user(&self.auth.effective_user).filter(|u| u.enabled) else {
            return Err(RustSqlError::Permission(format!(
                "user '{}' is disabled or no longer exists",
                self.auth.effective_user
            )));
        };
        match classify_sql_access(sql) {
            SqlAccess::ReadOnly | SqlAccess::SessionAuth => Ok(()),
            SqlAccess::Forbidden(reason) => Err(RustSqlError::Permission(reason)),
            SqlAccess::Write => {
                if !eff_user.base_role.can_write() {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' is read-only",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
            SqlAccess::AdminDb { target } => {
                if !eff_user.base_role.is_admin()
                    || !snap.can_access_db(&eff_user.username, &target)
                {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for database '{target}'",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
            SqlAccess::AdminFederated { target_db } => {
                if !eff_user.base_role.is_admin()
                    || target_db
                        .as_deref()
                        .is_some_and(|t| !snap.can_access_db(&eff_user.username, t))
                {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for federated database management",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
            SqlAccess::AdminCluster => {
                if !eff_user.base_role.is_admin() {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for cluster operations",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
            SqlAccess::AdminBulkLoad => {
                if !eff_user.base_role.is_admin() {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for server-side COPY FROM / LOAD DATA INFILE",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
            SqlAccess::AdminSecurity => {
                if !eff_user.base_role.is_admin() {
                    Err(RustSqlError::Permission(format!(
                        "user '{}' requires admin privilege for security management statements",
                        eff_user.username
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn log_query_error(&self, sql: &str, err: &RustSqlError) {
        error!(
            target: QUERY_ERROR_LOG_TARGET,
            source = "query",
            protocol = "native",
            session_id = self.session_id,
            user = %self.auth.effective_user,
            db = %self.current_db,
            code = err.error_code(),
            sql = %truncate_sql_for_log(&rustsql_engine::security::redact_sensitive_sql(sql), self.max_sql_len),
            error = %err,
            "query error"
        );
        if matches!(err, RustSqlError::Permission(_)) {
            self.backend.local_manager().security().record_audit(
                "ACCESS_DENIED",
                "native",
                &self.auth.auth_user,
                &self.auth.effective_user,
                &self.current_db,
                "",
                "DENIED",
                &format!("{err} | sql={sql}"),
            );
        }
    }
}

fn is_show_rustsql_databases(sql: &str) -> bool {
    let clean = rustsql_engine::sqlite_util::strip_leading_comments(sql)
        .trim()
        .trim_end_matches(';')
        .trim();
    let tokens: Vec<String> = clean
        .split_whitespace()
        .map(|t| t.to_ascii_uppercase())
        .collect();
    tokens.len() == 3
        && tokens[0] == "SHOW"
        && tokens[1] == "RUSTSQL"
        && tokens[2] == "DATABASES"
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
