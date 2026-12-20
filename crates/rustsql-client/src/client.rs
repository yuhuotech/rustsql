use crate::row::{FromSqlValue, Row};
use crate::transport::{
    ClientStream, build_tls_config_from_ca_pem, connect_endpoint, map_server_error,
};
use crate::tx::{Transaction, escape_ident};
use rustls::ClientConfig;
use rustsql_common::auth::compute_native_auth_mac;
use rustsql_common::sql_lexer::{leading_words, split_sql_statements};
use rustsql_common::{
    CdcBatch, CdcStatus, ColumnMeta, EngineHint, EngineKind, QueryParams, QueryResult, Result,
    RustSqlError, SqlValue,
};
use rustsql_proto::{
    CAP_CDC, CAP_ZSTD, Dsn, MAX_HANDSHAKE_PAYLOAD_LEN, Message, PROTO_VERSION, RowChunkData,
    read_message, read_message_limited, write_message,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct PreparedHandle {
    pub stmt_id: u32,
    pub param_count: u32,
}

/// Official async Rust client for RustSQL (`rustsql://user:pass@host:6330/db`).
pub struct Client {
    stream: ClientStream,
    dsn: Dsn,
    session_id: u64,
    pub(crate) database: String,
    allow_zstd: bool,
    server_caps: u32,
    last_engine: EngineKind,
    last_elapsed_us: u64,
    pub(crate) in_transaction: bool,
    pub(crate) explicit_tx: bool,
    pub(crate) savepoints: Vec<String>,
    pub(crate) pending_rollback: bool,
    pub(crate) pending_savepoint_rollbacks: Vec<String>,
    prepared_sql: HashMap<u32, String>,
    pub(crate) in_flight: bool,
    pub(crate) broken: bool,
}

impl Client {
    pub async fn connect(dsn_str: &str) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Self::connect_dsn(dsn).await
    }

    pub async fn connect_dsn(dsn: Dsn) -> Result<Self> {
        Self::connect_dsn_with_tls(dsn, None).await
    }

    pub async fn connect_with_tls_config(
        dsn_str: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Self::connect_dsn_with_tls(dsn, Some(tls_config)).await
    }

    pub async fn connect_with_ca_pem(
        dsn_str: &str,
        ca_pem_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let tls_cfg = build_tls_config_from_ca_pem(ca_pem_path)?;
        Self::connect_with_tls_config(dsn_str, tls_cfg).await
    }

    pub async fn connect_dsn_with_tls(
        dsn: Dsn,
        tls_config: Option<Arc<ClientConfig>>,
    ) -> Result<Self> {
        let timeout = Duration::from_millis(dsn.timeout_ms.max(100));
        let endpoints = dsn.effective_endpoints();
        let mut last_err: Option<RustSqlError> = None;

        for ep in &endpoints {
            match Self::connect_single_endpoint(ep, &dsn, tls_config.clone(), timeout).await {
                Ok(client) => return Ok(client),
                Err(e) => {
                    // Fail fast on deterministic credential/config/permission/database errors;
                    // fail over to the next endpoint on network/timeout/cluster unavailability.
                    if matches!(
                        e,
                        RustSqlError::Auth(_)
                            | RustSqlError::Permission(_)
                            | RustSqlError::Config(_)
                            | RustSqlError::DatabaseNotFound(_)
                    ) {
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| RustSqlError::Config("DSN has no endpoints".to_string())))
    }

    async fn connect_single_endpoint(
        endpoint: &rustsql_proto::DsnEndpoint,
        dsn: &Dsn,
        tls_config: Option<Arc<ClientConfig>>,
        timeout: Duration,
    ) -> Result<Self> {
        let mut stream = connect_endpoint(endpoint, dsn, tls_config, timeout).await?;

        // 1-4. Handshake within timeout (capped frame length, no Zstd before AuthOk)
        let (session_id, database, server_caps) = tokio::time::timeout(timeout, async {
            let client_caps = CAP_ZSTD;
            write_message(
                &mut stream,
                &Message::AuthHello {
                    proto_version: PROTO_VERSION,
                    username: dsn.username.clone(),
                    database: dsn.database.clone(),
                    client_caps,
                },
                false,
            )
            .await?;

            let challenge = read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false)
                .await?
                .ok_or_else(|| {
                    RustSqlError::Protocol("connection closed during handshake".into())
                })?;
            let (nonce, server_caps) = match challenge {
                Message::AuthChallenge {
                    nonce, server_caps, ..
                } => (nonce, server_caps),
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => return Err(map_server_error(code, sqlite_code, message)),
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "expected AuthChallenge, got {:?}",
                        other.msg_type()
                    )));
                }
            };

            let auth_mac = compute_native_auth_mac(&dsn.password, &nonce);
            write_message(&mut stream, &Message::AuthResponse { auth_mac }, false).await?;

            let resp = read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false)
                .await?
                .ok_or_else(|| {
                    RustSqlError::Protocol("connection closed waiting for AuthOk".into())
                })?;
            match resp {
                Message::AuthOk {
                    session_id,
                    database,
                } => Ok((session_id, database, server_caps)),
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => Err(map_server_error(code, sqlite_code, message)),
                other => Err(RustSqlError::Protocol(format!(
                    "expected AuthOk, got {:?}",
                    other.msg_type()
                ))),
            }
        })
        .await
        .map_err(|_| RustSqlError::Timeout("authentication handshake timeout".to_string()))??;

        let allow_zstd = (server_caps & CAP_ZSTD) != 0;
        Ok(Self {
            stream,
            dsn: dsn.clone(),
            session_id,
            database,
            allow_zstd,
            server_caps,
            last_engine: EngineKind::Sqlite,
            last_elapsed_us: 0,
            in_transaction: false,
            explicit_tx: false,
            savepoints: Vec::new(),
            pending_rollback: false,
            pending_savepoint_rollbacks: Vec::new(),
            prepared_sql: HashMap::new(),
            in_flight: false,
            broken: false,
        })
    }

    fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.dsn.timeout_ms.max(100))
    }

    pub(crate) fn begin_inflight(&mut self) -> Result<()> {
        if self.broken || self.in_flight {
            self.broken = true;
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        self.in_flight = true;
        Ok(())
    }

    pub(crate) fn finish_inflight(&mut self) {
        self.in_flight = false;
    }

    pub(crate) async fn send_frame(&mut self, msg: &Message, compress: bool) -> Result<()> {
        if self.broken {
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        let res = tokio::time::timeout(
            self.io_timeout(),
            write_message(&mut self.stream, msg, compress),
        )
        .await;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(RustSqlError::Timeout("write frame timed out".into()))
            }
        }
    }

    pub(crate) async fn recv_frame(&mut self) -> Result<Option<Message>> {
        if self.broken {
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        let res = tokio::time::timeout(self.io_timeout(), read_message(&mut self.stream)).await;
        match res {
            Ok(Ok(m)) => {
                if m.is_none() {
                    self.broken = true;
                }
                Ok(m)
            }
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(RustSqlError::Timeout("read frame timed out".into()))
            }
        }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn last_engine(&self) -> EngineKind {
        self.last_engine
    }

    pub fn last_elapsed_us(&self) -> u64 {
        self.last_elapsed_us
    }

    pub fn in_transaction(&self) -> bool {
        self.in_transaction && !self.pending_rollback
    }

    pub fn server_supports_cdc(&self) -> bool {
        (self.server_caps & CAP_CDC) != 0
    }

    pub async fn cdc_status(&mut self) -> Result<CdcStatus> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        let res = async {
            self.send_frame(&Message::CdcStatus, false).await?;
            match self.recv_frame().await? {
                Some(Message::CdcStatusResp(st)) => Ok(st),
                Some(Message::Error {
                    code,
                    sqlite_code,
                    message,
                }) => Err(map_server_error(code, sqlite_code, message)),
                Some(other) => {
                    self.broken = true;
                    Err(RustSqlError::Protocol(format!(
                        "expected CdcStatusResp, got {:?}",
                        other.msg_type()
                    )))
                }
                None => Err(RustSqlError::Io("connection closed".into())),
            }
        }
        .await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        res
    }

    pub async fn cdc_fetch(
        &mut self,
        after_event_id: u64,
        tables: &[String],
        limit: u32,
        wait_ms: u32,
    ) -> Result<CdcBatch> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        let res = async {
            self.send_frame(
                &Message::CdcFetch {
                    after_event_id,
                    tables: tables.to_vec(),
                    limit,
                    wait_ms,
                },
                false,
            )
            .await?;
            let read_timeout = self
                .io_timeout()
                .max(Duration::from_millis((wait_ms as u64).saturating_add(5000)));
            let frame = match tokio::time::timeout(read_timeout, read_message(&mut self.stream))
                .await
            {
                Ok(Ok(m)) => {
                    if m.is_none() {
                        self.broken = true;
                    }
                    m
                }
                Ok(Err(e)) => {
                    self.broken = true;
                    return Err(e);
                }
                Err(_) => {
                    self.broken = true;
                    return Err(RustSqlError::Timeout("CdcFetch read timed out".into()));
                }
            };
            match frame {
                Some(Message::CdcBatch(batch)) => Ok(batch),
                Some(Message::Error {
                    code,
                    sqlite_code,
                    message,
                }) => Err(map_server_error(code, sqlite_code, message)),
                Some(other) => {
                    self.broken = true;
                    Err(RustSqlError::Protocol(format!(
                        "expected CdcBatch, got {:?}",
                        other.msg_type()
                    )))
                }
                None => Err(RustSqlError::Io("connection closed".into())),
            }
        }
        .await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        res
    }

    pub(crate) async fn flush_pending_cleanup(&mut self) -> Result<()> {
        if self.broken || self.in_flight {
            self.broken = true;
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        if self.pending_rollback {
            self.pending_savepoint_rollbacks.clear();
            match self
                .send_query_raw("ROLLBACK", QueryParams::None, EngineHint::Sqlite)
                .await
            {
                Ok(_) => {
                    self.pending_rollback = false;
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoints.clear();
                    return Ok(());
                }
                Err(RustSqlError::Sqlite { ref message, .. })
                    if message
                        .to_ascii_lowercase()
                        .contains("no transaction is active") =>
                {
                    self.pending_rollback = false;
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoints.clear();
                    return Ok(());
                }
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            }
        }
        while let Some(sp) = self.pending_savepoint_rollbacks.pop() {
            let escaped = escape_ident(&sp);
            let sql = format!("ROLLBACK TO SAVEPOINT \"{escaped}\"; RELEASE SAVEPOINT \"{escaped}\"");
            match self
                .send_query_raw(&sql, QueryParams::None, EngineHint::Sqlite)
                .await
            {
                Ok(_) => {
                    self.release_savepoint_name(&sp);
                }
                Err(RustSqlError::Sqlite { ref message, .. })
                    if message
                        .to_ascii_lowercase()
                        .contains("no such savepoint") =>
                {
                    self.release_savepoint_name(&sp);
                }
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub async fn ping(&mut self) -> Result<()> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::Ping, false).await?;
        match self.recv_frame().await? {
            Some(Message::Pong) => {
                self.finish_inflight();
                Ok(())
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected ping response".into()))
            }
        }
    }

    pub async fn use_database(&mut self, database: &str) -> Result<()> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(
            &Message::UseDb {
                database: database.to_string(),
            },
            false,
        )
        .await?;
        match self.recv_frame().await? {
            Some(Message::AuthOk { database, .. }) => {
                self.finish_inflight();
                if self.database != database {
                    self.prepared_sql.clear();
                }
                self.database = database;
                Ok(())
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected UseDb response".into()))
            }
        }
    }

    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.query_with_hint(sql, params, self.dsn.engine_hint).await
    }

    pub async fn query_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.flush_pending_cleanup().await?;
        match self.send_query_raw(sql, params, hint).await {
            Ok(res) => {
                self.update_tx_state(sql);
                Ok(res)
            }
            Err(e) => {
                if !self.broken {
                    self.mark_tx_if_failed_multi_stmt(sql);
                }
                Err(e)
            }
        }
    }

    pub(crate) async fn send_query_raw(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.begin_inflight()?;
        let msg = Message::Query {
            hint,
            sql: sql.to_string(),
            params,
        };
        let compress = self.allow_zstd;
        self.send_frame(&msg, compress).await?;
        let res = self.read_query_result().await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        res
    }

    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        match self.query(sql, params).await? {
            QueryResult::Exec {
                rows_affected,
                last_insert_rowid,
                ..
            } => Ok((rows_affected, last_insert_rowid)),
            QueryResult::Rows { rows, .. } => Ok((rows.len() as u64, 0)),
        }
    }

    /// Execute a semicolon-separated SQL batch script (e.g. DDL migrations).
    pub async fn execute_batch(&mut self, sql: &str) -> Result<()> {
        let _ = self
            .query_with_hint(sql, QueryParams::None, EngineHint::Sqlite)
            .await?;
        Ok(())
    }

    /// Execute a query and return typed [`Row`] objects.
    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.query_rows_with_hint(sql, params, self.dsn.engine_hint)
            .await
    }

    pub async fn query_rows_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<Vec<Row>> {
        match self.query_with_hint(sql, params, hint).await? {
            QueryResult::Rows { columns, rows, .. } => {
                let cols = Arc::new(columns);
                Ok(rows
                    .into_iter()
                    .map(|values| Row {
                        columns: Arc::clone(&cols),
                        values,
                    })
                    .collect())
            }
            QueryResult::Exec { .. } => Ok(Vec::new()),
        }
    }

    /// Execute a query and map every returned row with closure `f`.
    pub async fn query_map<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        mut f: F,
    ) -> Result<Vec<T>>
    where
        F: FnMut(&Row) -> Result<T>,
    {
        let rows = self.query_rows(sql, params).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(f(row)?);
        }
        Ok(out)
    }

    /// Execute a query expected to return at least one row and map the first row.
    pub async fn query_row<T, F>(&mut self, sql: &str, params: QueryParams, f: F) -> Result<T>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.query_optional(sql, params, f).await?.ok_or_else(|| {
            RustSqlError::Sqlite {
                code: 101, // SQLITE_DONE
                message: "query returned no rows".to_string(),
            }
        })
    }

    /// Execute a query and map the first row if present, returning `Ok(None)` if empty.
    pub async fn query_optional<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Option<T>>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        let rows = self.query_rows(sql, params).await?;
        match rows.first() {
            Some(row) => Ok(Some(f(row)?)),
            None => Ok(None),
        }
    }

    /// Execute a query and return the first column of the first row.
    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.query_row(sql, params, |r| r.get(0)).await
    }

    /// Begin a deferred SQLite transaction with RAII auto-rollback on drop.
    pub async fn begin(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN").await
    }

    /// Begin an immediate write transaction (`BEGIN IMMEDIATE`) with RAII auto-rollback on drop.
    pub async fn begin_immediate(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN IMMEDIATE").await
    }

    /// Begin an exclusive transaction (`BEGIN EXCLUSIVE`) with RAII auto-rollback on drop.
    pub async fn begin_exclusive(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN EXCLUSIVE").await
    }

    async fn begin_with(&mut self, begin_sql: &str) -> Result<Transaction<'_>> {
        self.flush_pending_cleanup().await?;
        self.send_query_raw(begin_sql, QueryParams::None, EngineHint::Sqlite)
            .await?;
        self.in_transaction = true;
        self.explicit_tx = true;
        Ok(Transaction::new(self))
    }

    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedHandle> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(
            &Message::Prepare {
                sql: sql.to_string(),
            },
            false,
        )
        .await?;
        match self.recv_frame().await? {
            Some(Message::PrepareOk {
                stmt_id,
                param_count,
            }) => {
                self.finish_inflight();
                self.prepared_sql.insert(stmt_id, sql.to_string());
                Ok(PreparedHandle {
                    stmt_id,
                    param_count,
                })
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected Prepare response".into()))
            }
        }
    }

    pub async fn execute_prepared(
        &mut self,
        stmt: &PreparedHandle,
        params: QueryParams,
    ) -> Result<QueryResult> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        let msg = Message::Execute {
            stmt_id: stmt.stmt_id,
            hint: self.dsn.engine_hint,
            params,
        };
        let compress = self.allow_zstd;
        self.send_frame(&msg, compress).await?;
        let res = self.read_query_result().await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        let out = res?;
        if let Some(sql) = self.prepared_sql.get(&stmt.stmt_id).cloned() {
            self.update_tx_state(&sql);
        }
        Ok(out)
    }

    pub async fn close_prepared(&mut self, stmt: PreparedHandle) -> Result<()> {
        self.begin_inflight()?;
        self.prepared_sql.remove(&stmt.stmt_id);
        let res = self
            .send_frame(
                &Message::CloseStmt {
                    stmt_id: stmt.stmt_id,
                },
                false,
            )
            .await;
        if res.is_ok() {
            self.finish_inflight();
        }
        res
    }

    pub(crate) fn push_savepoint_name(&mut self, name: &str) {
        self.in_transaction = true;
        self.savepoints.push(name.to_ascii_lowercase());
    }

    pub(crate) fn release_savepoint_name(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|n| n == &lower) {
            self.savepoints.truncate(pos);
        } else {
            self.savepoints.pop();
        }
        if !self.explicit_tx && self.savepoints.is_empty() {
            self.in_transaction = false;
        }
    }

    fn rollback_to_savepoint_name(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|n| n == &lower) {
            self.savepoints.truncate(pos + 1);
        }
    }

    fn mark_tx_if_failed_multi_stmt(&mut self, sql: &str) {
        let stmts = split_sql_statements(sql);
        if stmts.len() <= 1 {
            return;
        }
        for stmt in stmts {
            let toks = leading_words(stmt, 1);
            match toks.first().map(String::as_str) {
                Some("BEGIN") => {
                    self.in_transaction = true;
                    self.explicit_tx = true;
                }
                Some("SAVEPOINT") => {
                    self.in_transaction = true;
                }
                _ => {}
            }
        }
    }

    fn update_tx_state(&mut self, sql: &str) {
        for stmt in split_sql_statements(sql) {
            let toks = lex_stmt_head_tokens(stmt, 5);
            if toks.is_empty() {
                continue;
            }
            match toks[0].to_ascii_uppercase().as_str() {
                "BEGIN" => {
                    self.in_transaction = true;
                    self.explicit_tx = true;
                }
                "COMMIT" | "END" => {
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoints.clear();
                }
                "SAVEPOINT" => {
                    let name = toks.get(1).map(String::as_str).unwrap_or("");
                    self.push_savepoint_name(name);
                }
                "RELEASE" => {
                    let name = if toks
                        .get(1)
                        .is_some_and(|w| w.eq_ignore_ascii_case("SAVEPOINT"))
                    {
                        toks.get(2).map(String::as_str).unwrap_or("")
                    } else {
                        toks.get(1).map(String::as_str).unwrap_or("")
                    };
                    self.release_savepoint_name(name);
                }
                "ROLLBACK" => {
                    let mut idx = 1usize;
                    if toks
                        .get(idx)
                        .is_some_and(|w| w.eq_ignore_ascii_case("TRANSACTION"))
                    {
                        idx += 1;
                    }
                    if toks.get(idx).is_some_and(|w| w.eq_ignore_ascii_case("TO")) {
                        idx += 1;
                        if toks
                            .get(idx)
                            .is_some_and(|w| w.eq_ignore_ascii_case("SAVEPOINT"))
                        {
                            idx += 1;
                        }
                        if let Some(name) = toks.get(idx) {
                            self.rollback_to_savepoint_name(name);
                        }
                    } else {
                        self.in_transaction = false;
                        self.explicit_tx = false;
                        self.savepoints.clear();
                    }
                }
                _ => {}
            }
        }
    }

    async fn read_query_result(&mut self) -> Result<QueryResult> {
        let mut columns: Option<Vec<ColumnMeta>> = None;
        let mut rows: Vec<Vec<SqlValue>> = Vec::new();

        loop {
            let msg = self
                .recv_frame()
                .await?
                .ok_or_else(|| RustSqlError::Protocol("connection closed reading result".into()))?;
            match msg {
                Message::ResultHeader {
                    columns: cols, ..
                } => {
                    columns = Some(
                        cols.into_iter()
                            .map(|c| ColumnMeta::new(c.name, c.decl_type))
                            .collect(),
                    );
                }
                Message::RowChunk { data, .. } => {
                    let Some(ref cols) = columns else {
                        self.broken = true;
                        return Err(RustSqlError::Protocol(
                            "received RowChunk before ResultHeader".into(),
                        ));
                    };
                    match data {
                        RowChunkData::CompactRows(mut chunk) => {
                            for row in &chunk {
                                if row.len() != cols.len() {
                                    self.broken = true;
                                    return Err(RustSqlError::Protocol(format!(
                                        "RowChunk column count mismatch: expected {}, got {}",
                                        cols.len(),
                                        row.len()
                                    )));
                                }
                            }
                            rows.append(&mut chunk);
                        }
                        RowChunkData::ArrowIpc(_) => {
                            self.broken = true;
                            return Err(RustSqlError::Protocol(
                                "unexpected ArrowIpc chunk when CAP_ARROW_IPC not requested".into(),
                            ));
                        }
                    }
                }
                Message::ResultEnd {
                    engine: eng,
                    rows_affected,
                    last_insert_rowid,
                    elapsed_us,
                    ..
                } => {
                    self.last_engine = eng;
                    self.last_elapsed_us = elapsed_us;
                    if let Some(cols) = columns {
                        return Ok(QueryResult::Rows {
                            columns: cols,
                            rows,
                            engine: eng,
                            elapsed_us,
                        });
                    }
                    return Ok(QueryResult::Exec {
                        rows_affected,
                        last_insert_rowid,
                        engine: eng,
                        elapsed_us,
                    });
                }
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => {
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} in result stream",
                        other.msg_type()
                    )));
                }
            }
        }
    }
}

/// Lex up to `max_tokens` leading SQL identifier/keyword tokens (including quoted savepoint names).
fn lex_stmt_head_tokens(stmt: &str, max_tokens: usize) -> Vec<String> {
    let bytes = stmt.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::with_capacity(max_tokens);
    while i < n && out.len() < max_tokens {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < n { i + 2 } else { n };
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            let q = b;
            i += 1;
            let mut buf = Vec::new();
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        buf.push(q);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                buf.push(bytes[i]);
                i += 1;
            }
            out.push(String::from_utf8_lossy(&buf).into_owned());
            continue;
        }
        if b == b'[' {
            i += 1;
            let s = i;
            while i < n && bytes[i] != b']' {
                i += 1;
            }
            out.push(stmt[s..i].to_string());
            if i < n {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(stmt[s..i].to_string());
            continue;
        }
        break;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_mock_cdc_unexpected_frame_server(unexpected_on_fetch: bool) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // AuthHello
            let _hello = read_message(&mut sock).await.unwrap().unwrap();
            let nonce = [7u8; 32];
            write_message(
                &mut sock,
                &Message::AuthChallenge {
                    server_version: "0.1.13".to_string(),
                    nonce,
                    server_caps: CAP_CDC,
                },
                false,
            )
            .await
            .unwrap();
            // AuthResponse
            let _resp = read_message(&mut sock).await.unwrap().unwrap();
            write_message(
                &mut sock,
                &Message::AuthOk {
                    session_id: 1,
                    database: "default".to_string(),
                },
                false,
            )
            .await
            .unwrap();

            // Receive CdcStatus or CdcFetch and reply with an unexpected Pong frame.
            let msg = read_message(&mut sock).await.unwrap().unwrap();
            if unexpected_on_fetch {
                assert!(matches!(msg, Message::CdcFetch { .. }));
            } else {
                assert!(matches!(msg, Message::CdcStatus));
            }
            write_message(&mut sock, &Message::Pong, false).await.unwrap();

            // If a buggy client reuses the desynced connection for ping, reply Pong to expose reuse.
            if let Ok(Some(Message::Ping)) = read_message(&mut sock).await {
                let _ = write_message(&mut sock, &Message::Pong, false).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn cdc_status_unexpected_frame_marks_connection_broken() {
        let addr = spawn_mock_cdc_unexpected_frame_server(false).await;
        let dsn = format!("rustsql://root:root@{addr}/default?tls=off");
        let mut client = Client::connect(&dsn).await.unwrap();
        let err = client.cdc_status().await.unwrap_err();
        assert!(matches!(err, RustSqlError::Protocol(_)));
        assert!(
            client.broken,
            "cdc_status unexpected frame must poison connection as broken"
        );
        assert!(
            client.ping().await.is_err(),
            "broken connection after cdc_status desync must refuse subsequent commands"
        );
    }

    #[tokio::test]
    async fn cdc_fetch_unexpected_frame_marks_connection_broken() {
        let addr = spawn_mock_cdc_unexpected_frame_server(true).await;
        let dsn = format!("rustsql://root:root@{addr}/default?tls=off");
        let mut client = Client::connect(&dsn).await.unwrap();
        let err = client.cdc_fetch(0, &[], 10, 0).await.unwrap_err();
        assert!(matches!(err, RustSqlError::Protocol(_)));
        assert!(
            client.broken,
            "cdc_fetch unexpected frame must poison connection as broken"
        );
        assert!(
            client.ping().await.is_err(),
            "broken connection after cdc_fetch desync must refuse subsequent commands"
        );
    }
}
