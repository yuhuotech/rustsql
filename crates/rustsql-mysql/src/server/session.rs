use super::{check_sql_permission, status_flags_for};
use crate::binary_result::{
    decode_stmt_execute_params, encode_binary_row_with_types, resolve_binary_column_types,
    resolve_text_column_types,
};
use crate::compat::{
    CompatOutcome, MysqlExecPlan, SessionMetrics, intercept_mysql_compat_with_metrics,
    is_virtual_info_schema_query, normalize_mysql_hash_comments, prepare_mysql_exec_plan,
    prepare_virtual_info_schema_stmt, show_columns_for_table, split_mysql_statements,
    substitute_session_functions,
};
use crate::packet::{
    COM_FIELD_LIST, COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_REFRESH, COM_RESET_CONNECTION,
    COM_SET_OPTION, COM_STATISTICS, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
    COM_STMT_RESET, COM_STMT_SEND_LONG_DATA, PacketStream, SERVER_MORE_RESULTS_EXISTS,
    build_column_def41, build_column_def41_with_type, build_eof_packet, build_err_packet,
    build_ok_packet, mysql_error_for_rustsql, put_lenenc_int, put_lenenc_str,
};
use bytes::{BufMut, BytesMut};
use rustsql_common::{
    ColumnMeta, EngineHint, QUERY_ERROR_LOG_TARGET, QueryParams, QueryResult, Result, RustSqlError,
    SLOW_QUERY_LOG_TARGET, UserConfig, truncate_sql_for_log,
};
use rustsql_engine::{QueryBackend, SessionAuthContext};
use rustsql_engine::manager::sanitize_db_name;
use rustsql_engine::security::admin::{
    SessionAuthCommand, is_security_admin_sql, is_self_password_change_sql,
    parse_session_auth_command,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, error, warn};

const MAX_PREPARED_STMTS: usize = 1024;
const MAX_PREPARED_SQL_LEN: usize = 1024 * 1024;
const MAX_PREPARED_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_LONG_DATA_PER_STMT: usize = 16 * 1024 * 1024;
const MAX_LONG_DATA_PER_CONN: usize = 32 * 1024 * 1024;

struct PreparedStmt {
    sql: String,
    param_count: usize,
    param_types: Vec<(u8, bool)>,
    long_data: HashMap<u16, Vec<u8>>,
    long_data_bytes: usize,
    long_data_overflow: bool,
}

pub(super) struct MysqlSession {
    backend: Arc<dyn QueryBackend>,
    auth: SessionAuthContext,
    fallback_user: UserConfig,
    /// True whenever the authenticated user existed in `SecurityManager` at login time
    /// (always true in production). Once true, a later `DROP USER` MUST fail closed instead
    /// of falling back to `fallback_user` or ungoverned `backend.execute`.
    registered_in_security: bool,
    current_db: String,
    session_id: u64,
    deprecate_eof: bool,
    client_multi_statements: bool,
    metrics: SessionMetrics,
    stmts: HashMap<u32, PreparedStmt>,
    stmts_sql_bytes: usize,
    total_long_data_bytes: usize,
    next_stmt_id: u32,
}

impl MysqlSession {
    pub(super) fn new(
        backend: Arc<dyn QueryBackend>,
        user: UserConfig,
        current_db: String,
        session_id: u64,
        deprecate_eof: bool,
        client_multi_statements: bool,
    ) -> Self {
        let auth = SessionAuthContext::new(user.username.clone());
        let registered_in_security = backend
            .local_manager()
            .security()
            .snapshot()
            .user(&user.username)
            .is_some();
        Self {
            backend,
            auth,
            fallback_user: user,
            registered_in_security,
            current_db,
            session_id,
            deprecate_eof,
            client_multi_statements,
            metrics: SessionMetrics::default(),
            stmts: HashMap::new(),
            stmts_sql_bytes: 0,
            total_long_data_bytes: 0,
            next_stmt_id: 1,
        }
    }

    fn effective_user_config(&self) -> Result<UserConfig> {
        let snap = self.backend.local_manager().security().snapshot();
        if let Some(rec) = snap.user(&self.auth.effective_user) {
            if !rec.enabled {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' is disabled",
                    rec.username
                )));
            }
            return Ok(rec.to_user_config());
        }
        // Fallback ONLY for unit tests that construct MysqlSession directly with an ad-hoc
        // UserConfig that was never registered in rustsql.toml / security.db.
        if !self.registered_in_security
            && self
                .fallback_user
                .username
                .eq_ignore_ascii_case(&self.auth.effective_user)
        {
            return Ok(self.fallback_user.clone());
        }
        Err(RustSqlError::Permission(format!(
            "user '{}' does not exist",
            self.auth.effective_user
        )))
    }

    fn can_access_db_effective(&self, db_name: &str) -> bool {
        let snap = self.backend.local_manager().security().snapshot();
        if self.registered_in_security || snap.user(&self.auth.effective_user).is_some() {
            return snap.can_access_db(&self.auth.effective_user, db_name);
        }
        self.fallback_user.can_access_db(db_name)
    }

    fn clear_all_stmts(&mut self) {
        self.stmts.clear();
        self.stmts_sql_bytes = 0;
        self.total_long_data_bytes = 0;
    }

    pub(super) async fn run_loop<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let pkt = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => break,
                res = ps.read_packet() => match res? {
                    Some(p) => p,
                    None => break,
                },
            };
            if pkt.is_empty() {
                continue;
            }
            let cmd = pkt[0];
            let payload = &pkt[1..];
            let cur_status = status_flags_for(&*self.backend, &self.current_db, self.session_id);

            match cmd {
                COM_QUIT => break,
                COM_PING => {
                    ps.write_packet(&build_ok_packet(0, 0, cur_status, 0))
                        .await?;
                    ps.flush().await?;
                }
                COM_INIT_DB => self.handle_init_db(ps, payload).await?,
                COM_FIELD_LIST => self.handle_field_list(ps, payload, cur_status).await?,
                COM_REFRESH => {
                    ps.write_packet(&build_ok_packet(0, 0, cur_status, 0))
                        .await?;
                    ps.flush().await?;
                }
                COM_STATISTICS => {
                    let stats = b"Uptime: 1  Threads: 1  Questions: 1  Slow queries: 0  Opens: 1  Flush tables: 1  Open tables: 1  Queries per second avg: 0.000";
                    ps.write_packet(stats).await?;
                    ps.flush().await?;
                }
                COM_SET_OPTION => {
                    if payload.len() >= 2 {
                        let opt = u16::from_le_bytes([payload[0], payload[1]]);
                        match opt {
                            0 => self.client_multi_statements = true,
                            1 => self.client_multi_statements = false,
                            _ => {}
                        }
                    }
                    ps.write_packet(&build_eof_packet(cur_status, 0, self.deprecate_eof))
                        .await?;
                    ps.flush().await?;
                }
                COM_RESET_CONNECTION => {
                    self.clear_all_stmts();
                    self.metrics = SessionMetrics::default();
                    if self.auth.is_impersonating() {
                        let prev_eff = self.auth.effective_user.clone();
                        self.auth.effective_user = self.auth.auth_user.clone();
                        self.backend.local_manager().security().record_audit(
                            "IMPERSONATE_RESET",
                            "mysql",
                            &self.auth.auth_user,
                            &self.auth.effective_user,
                            &self.current_db,
                            &prev_eff,
                            "OK",
                            "COM_RESET_CONNECTION",
                        );
                    } else {
                        self.auth.effective_user = self.auth.auth_user.clone();
                    }
                    if self
                        .backend
                        .is_session_in_tx(&self.current_db, self.session_id)
                    {
                        let _ = self
                            .backend
                            .execute(
                                &self.current_db,
                                self.session_id,
                                "ROLLBACK",
                                QueryParams::None,
                                EngineHint::Auto,
                            )
                            .await;
                    }
                    let new_status =
                        status_flags_for(&*self.backend, &self.current_db, self.session_id);
                    ps.write_packet(&build_ok_packet(0, 0, new_status, 0))
                        .await?;
                    ps.flush().await?;
                }
                COM_QUERY => self.handle_query(ps, payload).await?,
                COM_STMT_PREPARE => self.handle_stmt_prepare(ps, payload, cur_status).await?,
                COM_STMT_SEND_LONG_DATA => self.handle_stmt_send_long_data(payload),
                COM_STMT_EXECUTE => self.handle_stmt_execute(ps, payload).await?,
                COM_STMT_CLOSE => self.handle_stmt_close(payload),
                COM_STMT_RESET => self.handle_stmt_reset(ps, payload, cur_status).await?,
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

    async fn handle_init_db<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
    ) -> Result<()> {
        let raw_name = String::from_utf8_lossy(payload).trim().to_string();
        let Ok(db_name) = sanitize_db_name(&raw_name) else {
            ps.write_packet(&build_err_packet(
                1049,
                b"42000",
                &format!("Unknown database '{raw_name}'"),
            ))
            .await?;
            return ps.flush().await;
        };
        let is_virtual_is = db_name.eq_ignore_ascii_case("information_schema");
        if self.current_db != db_name
            && self.backend.is_session_in_tx(&self.current_db, self.session_id)
        {
            ps.write_packet(&build_err_packet(
                1192,
                b"25000",
                "Cannot switch database while a transaction is active; commit or rollback first",
            ))
            .await?;
            return ps.flush().await;
        }
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        if let Err(e) = self.effective_user_config() {
            ps.write_packet(&build_err_packet(1044, b"42000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        if !is_virtual_is && !self.can_access_db_effective(&db_name) {
            ps.write_packet(&build_err_packet(
                1044,
                b"42000",
                &format!("Access denied to database '{db_name}'"),
            ))
            .await?;
        } else if is_virtual_is || self.backend.local_manager().get_db(&db_name).is_ok() {
            let target_db = if is_virtual_is {
                "information_schema".to_string()
            } else {
                db_name
            };
            if self.current_db != target_db {
                self.clear_all_stmts();
            }
            self.current_db = target_db;
            let new_status = status_flags_for(&*self.backend, &self.current_db, self.session_id);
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
        ps.flush().await
    }

    async fn handle_field_list<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
        cur_status: u16,
    ) -> Result<()> {
        let tbl = String::from_utf8_lossy(payload)
            .split('\0')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        let eff_user = match self.effective_user_config() {
            Ok(u) => u,
            Err(e) => {
                ps.write_packet(&build_err_packet(1142, b"42000", &e.to_string()))
                    .await?;
                return ps.flush().await;
            }
        };
        let res = show_columns_for_table(
            self.backend.local_manager(),
            &self.current_db,
            &eff_user,
            &tbl,
            false,
            Instant::now(),
        )
        .await;
        match res {
            Ok(QueryResult::Rows { rows, .. }) => {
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
                    let mut def = build_column_def41(&self.current_db, &tbl, &col);
                    def.push(0x00); // default value lenenc
                    ps.write_packet(&def).await?;
                }
                ps.write_packet(&build_eof_packet(cur_status, 0, self.deprecate_eof))
                    .await?;
            }
            Ok(_) => {
                ps.write_packet(&build_eof_packet(cur_status, 0, self.deprecate_eof))
                    .await?;
            }
            Err(e) => {
                ps.write_packet(&build_err_packet(1146, b"42S02", &e.to_string()))
                    .await?;
            }
        }
        ps.flush().await
    }

    async fn handle_query<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
    ) -> Result<()> {
        let raw_sql = String::from_utf8_lossy(payload);
        let sql = normalize_mysql_hash_comments(&raw_sql).into_owned();
        debug!(session_id = self.session_id, db = %self.current_db, "mysql COM_QUERY: {sql}");

        if self.client_multi_statements {
            let stmts = split_mysql_statements(&sql);
            if stmts.len() > 1 {
                for (idx, stmt) in stmts.iter().enumerate() {
                    let prev_db = self.current_db.clone();
                    match self.execute_mysql_sql(stmt, QueryParams::None).await {
                        Ok(res) => {
                            if self.auth.is_impersonating() {
                                self.backend.local_manager().security().log_audit_stream(
                                    "DATA_QUERY",
                                    "mysql",
                                    &self.auth.auth_user,
                                    &self.auth.effective_user,
                                    &self.current_db,
                                    "",
                                    "OK",
                                    stmt,
                                );
                            }
                            if self.current_db != prev_db {
                                self.clear_all_stmts();
                            }
                            let mut st =
                                status_flags_for(&*self.backend, &self.current_db, self.session_id);
                            if idx + 1 < stmts.len() {
                                st |= SERVER_MORE_RESULTS_EXISTS;
                            }
                            send_text_result(ps, &self.current_db, res, self.deprecate_eof, st)
                                .await?;
                        }
                        Err(e) => {
                            let (code, state) = mysql_error_for_rustsql(&e);
                            self.log_query_error(code, stmt, &e);
                            ps.write_packet(&build_err_packet(code, state, &e.to_string()))
                                .await?;
                            break;
                        }
                    }
                }
                return ps.flush().await;
            }
        }

        let prev_db = self.current_db.clone();
        match self.execute_mysql_sql(&sql, QueryParams::None).await {
            Ok(res) => {
                if self.auth.is_impersonating() {
                    self.backend.local_manager().security().log_audit_stream(
                        "DATA_QUERY",
                        "mysql",
                        &self.auth.auth_user,
                        &self.auth.effective_user,
                        &self.current_db,
                        "",
                        "OK",
                        &sql,
                    );
                }
                if self.current_db != prev_db {
                    self.clear_all_stmts();
                }
                let st = status_flags_for(&*self.backend, &self.current_db, self.session_id);
                send_text_result(ps, &self.current_db, res, self.deprecate_eof, st).await?;
            }
            Err(e) => {
                let (code, state) = mysql_error_for_rustsql(&e);
                self.log_query_error(code, &sql, &e);
                ps.write_packet(&build_err_packet(code, state, &e.to_string()))
                    .await?;
            }
        }
        ps.flush().await
    }

    async fn handle_stmt_prepare<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
        cur_status: u16,
    ) -> Result<()> {
        if self.stmts.len() >= MAX_PREPARED_STMTS
            || payload.len() > MAX_PREPARED_SQL_LEN
            || self.stmts_sql_bytes.saturating_add(payload.len()) > MAX_PREPARED_TOTAL_BYTES
        {
            ps.write_packet(&build_err_packet(
                1461,
                b"42000",
                "prepared statement limit or SQL memory budget exceeded",
            ))
            .await?;
            return ps.flush().await;
        }
        let raw_sql = String::from_utf8_lossy(payload);
        let sql = normalize_mysql_hash_comments(&raw_sql).into_owned();
        if sql.len() > MAX_PREPARED_SQL_LEN
            || self.stmts_sql_bytes.saturating_add(sql.len()) > MAX_PREPARED_TOTAL_BYTES
        {
            ps.write_packet(&build_err_packet(
                1461,
                b"42000",
                "prepared statement limit or SQL memory budget exceeded",
            ))
            .await?;
            return ps.flush().await;
        }
        if let Err(e) = self.backend.sync_read(self.session_id, &sql).await {
            ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        let eff_user = match self.effective_user_config() {
            Ok(u) => u,
            Err(e) => {
                ps.write_packet(&build_err_packet(1142, b"42000", &e.to_string()))
                    .await?;
                return ps.flush().await;
            }
        };
        if let Err(e) = check_sql_permission(&eff_user, &sql) {
            ps.write_packet(&build_err_packet(1142, b"42000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        let prepare_res = if is_virtual_info_schema_query(&self.current_db, &sql) {
            let db_owned = self.current_db.clone();
            let user_owned = eff_user.username.clone();
            let sql_owned = sql.clone();
            tokio::task::spawn_blocking(move || {
                prepare_virtual_info_schema_stmt(&db_owned, &user_owned, &sql_owned)
            })
            .await
            .map_err(|e| RustSqlError::Internal(format!("information_schema prepare error: {e}")))?
        } else {
            let with_session = substitute_session_functions(
                &sql,
                &self.current_db,
                &eff_user.username,
                &self.auth.auth_user,
                self.session_id,
                self.metrics,
            );
            match prepare_mysql_exec_plan(
                self.backend.local_manager(),
                &self.current_db,
                &with_session,
            )
            .await
            {
                Ok(MysqlExecPlan::Statements {
                    target_db,
                    statements,
                }) => {
                    if target_db != self.current_db && !self.can_access_db_effective(&target_db) {
                        Err(RustSqlError::Permission(format!(
                            "access denied to database '{target_db}'"
                        )))
                    } else if statements.len() != 1 {
                        Err(RustSqlError::Protocol(
                            "multi-statement DDL cannot be prepared via COM_STMT_PREPARE"
                                .to_string(),
                        ))
                    } else if let Err(e) = check_sql_permission(&eff_user, &statements[0]) {
                        Err(e)
                    } else {
                        self.backend
                            .local_manager()
                            .prepare_for_user(&target_db, &self.auth, &statements[0])
                            .await
                    }
                }
                Ok(MysqlExecPlan::NoOpAlterTable { .. }) => Err(RustSqlError::Protocol(
                    "metadata-only ALTER TABLE cannot be prepared via COM_STMT_PREPARE".to_string(),
                )),
                Err(e) => Err(e),
            }
        };
        match prepare_res {
            Ok((param_count, col_metas)) => {
                if param_count > u16::MAX as u32 || col_metas.len() > u16::MAX as usize {
                    ps.write_packet(&build_err_packet(
                        1390,
                        b"HY000",
                        "prepared statement exceeds MySQL u16 parameter/column limit",
                    ))
                    .await?;
                    return ps.flush().await;
                }
                let mut stmt_id = self.next_stmt_id;
                while self.stmts.contains_key(&stmt_id) {
                    stmt_id = stmt_id.wrapping_add(1).max(1);
                }
                self.next_stmt_id = stmt_id.wrapping_add(1).max(1);
                self.stmts_sql_bytes = self.stmts_sql_bytes.saturating_add(sql.len());
                self.stmts.insert(
                    stmt_id,
                    PreparedStmt {
                        sql,
                        param_count: param_count as usize,
                        param_types: Vec::new(),
                        long_data: HashMap::new(),
                        long_data_bytes: 0,
                        long_data_overflow: false,
                    },
                );

                let mut ok = BytesMut::with_capacity(12);
                ok.put_u8(0x00);
                ok.put_u32_le(stmt_id);
                ok.put_u16_le(col_metas.len() as u16);
                ok.put_u16_le(param_count as u16);
                ok.put_u8(0); // filler
                ok.put_u16_le(0); // warning_count
                ps.write_packet(&ok).await?;

                if param_count > 0 {
                    for i in 0..param_count {
                        let col = ColumnMeta::new(format!("?{}", i + 1), "TEXT");
                        ps.write_packet(&build_column_def41("", "", &col)).await?;
                    }
                    if !self.deprecate_eof {
                        ps.write_packet(&build_eof_packet(cur_status, 0, false))
                            .await?;
                    }
                }
                if !col_metas.is_empty() {
                    for col in &col_metas {
                        ps.write_packet(&build_column_def41(&self.current_db, "", col))
                            .await?;
                    }
                    if !self.deprecate_eof {
                        ps.write_packet(&build_eof_packet(cur_status, 0, false))
                            .await?;
                    }
                }
            }
            Err(e) => {
                let (code, state) = mysql_error_for_rustsql(&e);
                self.log_query_error(code, &sql, &e);
                ps.write_packet(&build_err_packet(code, state, &e.to_string()))
                    .await?;
            }
        }
        ps.flush().await
    }

    fn handle_stmt_send_long_data(&mut self, payload: &[u8]) {
        // MySQL protocol mandates NO server response for COM_STMT_SEND_LONG_DATA (0x18).
        // Record overflow explicitly so COM_STMT_EXECUTE returns an error instead of silently truncating data.
        if payload.len() >= 6 {
            let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let param_id = u16::from_le_bytes([payload[4], payload[5]]);
            let chunk = &payload[6..];
            if let Some(st) = self.stmts.get_mut(&stmt_id)
                && (param_id as usize) < st.param_count
            {
                let stmt_next = st.long_data_bytes.saturating_add(chunk.len());
                let conn_next = self.total_long_data_bytes.saturating_add(chunk.len());
                if st.long_data_overflow
                    || stmt_next > MAX_LONG_DATA_PER_STMT
                    || conn_next > MAX_LONG_DATA_PER_CONN
                {
                    st.long_data_overflow = true;
                    st.long_data.clear();
                    self.total_long_data_bytes =
                        self.total_long_data_bytes.saturating_sub(st.long_data_bytes);
                    st.long_data_bytes = 0;
                } else {
                    st.long_data_bytes = stmt_next;
                    self.total_long_data_bytes = conn_next;
                    st.long_data
                        .entry(param_id)
                        .or_default()
                        .extend_from_slice(chunk);
                }
            }
        }
    }

    async fn handle_stmt_execute<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
    ) -> Result<()> {
        if payload.len() < 9 {
            ps.write_packet(&build_err_packet(
                1210,
                b"HY000",
                "invalid COM_STMT_EXECUTE payload",
            ))
            .await?;
            return ps.flush().await;
        }
        let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let params_res = if let Some(st) = self.stmts.get_mut(&stmt_id) {
            let res = if st.long_data_overflow {
                Err(RustSqlError::Protocol(format!(
                    "COM_STMT_SEND_LONG_DATA exceeded maximum statement budget ({MAX_LONG_DATA_PER_STMT} bytes)"
                )))
            } else {
                decode_stmt_execute_params(
                    &payload[9..],
                    st.param_count,
                    &mut st.param_types,
                    &st.long_data,
                )
                .map(|p| (st.sql.clone(), p))
            };
            st.long_data.clear();
            self.total_long_data_bytes =
                self.total_long_data_bytes.saturating_sub(st.long_data_bytes);
            st.long_data_bytes = 0;
            st.long_data_overflow = false;
            res
        } else {
            Err(RustSqlError::Protocol(format!("unknown stmt_id {stmt_id}")))
        };

        match params_res {
            Ok((sql, params)) => {
                let prev_db = self.current_db.clone();
                match self
                    .execute_mysql_sql(&sql, QueryParams::Positional(params))
                    .await
                {
                    Ok(res) => {
                        if self.auth.is_impersonating() {
                            self.backend.local_manager().security().log_audit_stream(
                                "DATA_QUERY",
                                "mysql",
                                &self.auth.auth_user,
                                &self.auth.effective_user,
                                &self.current_db,
                                "",
                                "OK",
                                &sql,
                            );
                        }
                        if self.current_db != prev_db {
                            self.stmts.clear();
                            self.stmts_sql_bytes = 0;
                        }
                        let st = status_flags_for(&*self.backend, &self.current_db, self.session_id);
                        send_binary_result(ps, &self.current_db, res, self.deprecate_eof, st)
                            .await?;
                    }
                    Err(e) => {
                        let (code, state) = mysql_error_for_rustsql(&e);
                        self.log_query_error(code, &sql, &e);
                        ps.write_packet(&build_err_packet(code, state, &e.to_string()))
                            .await?;
                    }
                }
            }
            Err(e) => {
                ps.write_packet(&build_err_packet(1210, b"HY000", &e.to_string()))
                    .await?;
            }
        }
        ps.flush().await
    }

    fn handle_stmt_close(&mut self, payload: &[u8]) {
        if payload.len() >= 4 {
            let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if let Some(removed) = self.stmts.remove(&stmt_id) {
                self.stmts_sql_bytes = self.stmts_sql_bytes.saturating_sub(removed.sql.len());
                self.total_long_data_bytes = self
                    .total_long_data_bytes
                    .saturating_sub(removed.long_data_bytes);
            }
        }
    }

    async fn handle_stmt_reset<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        ps: &mut PacketStream<S>,
        payload: &[u8],
        cur_status: u16,
    ) -> Result<()> {
        if payload.len() < 4 {
            ps.write_packet(&build_err_packet(
                1210,
                b"HY000",
                "invalid COM_STMT_RESET payload",
            ))
            .await?;
        } else {
            let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if let Some(st) = self.stmts.get_mut(&stmt_id) {
                st.param_types.clear();
                st.long_data.clear();
                self.total_long_data_bytes =
                    self.total_long_data_bytes.saturating_sub(st.long_data_bytes);
                st.long_data_bytes = 0;
                st.long_data_overflow = false;
                ps.write_packet(&build_ok_packet(0, 0, cur_status, 0))
                    .await?;
            } else {
                ps.write_packet(&build_err_packet(
                    1243,
                    b"HY000",
                    &format!("Unknown prepared statement handler ({stmt_id})"),
                ))
                .await?;
            }
        }
        ps.flush().await
    }

    async fn execute_mysql_sql(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        // Handle SET / RESET SESSION AUTHORIZATION directly on the MySQL session.
        if let Some(cmd) = parse_session_auth_command(sql) {
            if self
                .backend
                .is_session_in_tx(&self.current_db, self.session_id)
            {
                return Err(RustSqlError::Protocol(
                    "cannot change session authorization inside an active transaction; COMMIT or ROLLBACK first"
                        .to_string(),
                ));
            }
            match cmd {
                SessionAuthCommand::ResetAuthorization => {
                    let prev = self.auth.effective_user.clone();
                    self.auth.effective_user = self.auth.auth_user.clone();
                    self.clear_all_stmts();
                    self.backend.local_manager().security().record_audit(
                        "IMPERSONATE_RESET",
                        "mysql",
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
                    {
                        self.backend.sync_read(self.session_id, "SELECT 1").await?;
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
                    let rec = match res {
                        Ok(r) => r,
                        Err(e) => {
                            self.backend.local_manager().security().record_audit(
                                "IMPERSONATE_DENY",
                                "mysql",
                                &self.auth.auth_user,
                                &self.auth.effective_user,
                                &self.current_db,
                                &target,
                                "DENIED",
                                &e.to_string(),
                            );
                            return Err(e);
                        }
                    };
                    self.auth.effective_user = rec.username;
                    self.clear_all_stmts();
                    self.backend.local_manager().security().record_audit(
                        "IMPERSONATE_SET",
                        "mysql",
                        &self.auth.auth_user,
                        &self.auth.effective_user,
                        &self.current_db,
                        &self.auth.effective_user,
                        "OK",
                        sql,
                    );
                }
            }
            return Ok(QueryResult::Exec {
                rows_affected: 0,
                last_insert_rowid: 0,
                engine: rustsql_common::EngineKind::Sqlite,
                elapsed_us: 0,
            });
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
            {
                self.backend.sync_read(self.session_id, "SELECT 1").await?;
            }
        }

        let eff_user = self.effective_user_config()?;
        match intercept_mysql_compat_with_metrics(
            &self.backend,
            &self.current_db,
            &eff_user,
            &self.auth.auth_user,
            self.session_id,
            sql,
            &params,
            self.metrics,
        )
        .await?
        {
            CompatOutcome::Handled(res) => Ok(res),
            CompatOutcome::SwitchDb(target_raw) => {
                let target = sanitize_db_name(&target_raw)?;
                let is_virtual_is = target.eq_ignore_ascii_case("information_schema");
                let normalized = if is_virtual_is {
                    "information_schema".to_string()
                } else {
                    target.clone()
                };
                if self.current_db != normalized
                    && self
                        .backend
                        .is_session_in_tx(&self.current_db, self.session_id)
                {
                    return Err(RustSqlError::Protocol(
                        "cannot switch database while a transaction is active; commit or rollback first"
                            .to_string(),
                    ));
                }
                self.backend.sync_read(self.session_id, "").await?;
                let _ = self.effective_user_config()?;
                if !is_virtual_is && !self.can_access_db_effective(&target) {
                    return Err(RustSqlError::Permission(format!(
                        "access denied to database '{target}'"
                    )));
                }
                if !is_virtual_is {
                    self.backend.local_manager().get_db(&normalized)?;
                }
                self.current_db = normalized;
                Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: 0,
                })
            }
            CompatOutcome::PassThrough(rewritten) => {
                // Preserve `CURRENT_USER()` / `SESSION_USER()` verbatim inside security policy
                // definitions and `CREATE [OR REPLACE] VIEW` DDL so they evaluate dynamically
                // per querying user rather than baking the admin's username at creation time.
                let skip_session_sub = is_security_admin_sql(&rewritten)
                    || is_self_password_change_sql(&rewritten)
                    || is_create_view_ddl(&rewritten);
                let with_session = if skip_session_sub {
                    rewritten
                } else {
                    substitute_session_functions(
                        &rewritten,
                        &self.current_db,
                        &eff_user.username,
                        &self.auth.auth_user,
                        self.session_id,
                        self.metrics,
                    )
                };
                let plan = prepare_mysql_exec_plan(
                    self.backend.local_manager(),
                    &self.current_db,
                    &with_session,
                )
                .await?;
                let target_db = match &plan {
                    MysqlExecPlan::Statements { target_db, .. }
                    | MysqlExecPlan::NoOpAlterTable { target_db, .. } => target_db.clone(),
                };
                if target_db != self.current_db {
                    if !self.can_access_db_effective(&target_db) {
                        return Err(RustSqlError::Permission(format!(
                            "access denied to database '{target_db}'"
                        )));
                    }
                    if self
                        .backend
                        .is_session_in_tx(&self.current_db, self.session_id)
                    {
                        return Err(RustSqlError::Protocol(format!(
                            "cannot query database '{target_db}' while a transaction is active on '{}'; commit or rollback first",
                            self.current_db
                        )));
                    }
                }

                match plan {
                    MysqlExecPlan::NoOpAlterTable { table, .. } => {
                        if !eff_user.role.can_write() {
                            return Err(RustSqlError::Permission(format!(
                                "user '{}' has read-only privileges",
                                eff_user.username
                            )));
                        }
                        self.backend.sync_read(self.session_id, "").await?;
                        let db = self.backend.local_manager().get_db(&target_db)?;
                        if db.federated.is_some() {
                            return Err(RustSqlError::Permission(format!(
                                "database '{target_db}' is a read-only DORIS_CACHE federated database; ALTER TABLE is prohibited (use ALTER DATABASE {target_db} ALTER TABLE ... SET (...))"
                            )));
                        }
                        let exists = match db
                            .readers
                            .query(
                                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND lower(name) = lower(?) LIMIT 1"
                                    .to_string(),
                                QueryParams::Positional(vec![rustsql_common::SqlValue::Text(
                                    table.clone(),
                                )]),
                            )
                            .await?
                        {
                            QueryResult::Rows { rows, .. } => !rows.is_empty(),
                            _ => false,
                        };
                        if !exists {
                            return Err(RustSqlError::Sqlite {
                                code: 1,
                                message: format!("no such table: {table}"),
                            });
                        }
                        self.metrics.last_rows_affected = 0;
                        Ok(QueryResult::Exec {
                            rows_affected: 0,
                            last_insert_rowid: 0,
                            engine: rustsql_common::EngineKind::Sqlite,
                            elapsed_us: 0,
                        })
                    }
                    MysqlExecPlan::Statements { statements, .. } => {
                        for stmt in &statements {
                            check_sql_permission(&eff_user, stmt)?;
                        }
                        let start = Instant::now();
                        let use_user_governance = self.registered_in_security
                            || self
                                .backend
                                .local_manager()
                                .security()
                                .snapshot()
                                .user(&self.auth.effective_user)
                                .is_some();
                        let mut res = if statements.len() == 1 {
                            if use_user_governance {
                                self.backend
                                    .execute_for_user(
                                        &target_db,
                                        self.session_id,
                                        &self.auth,
                                        &statements[0],
                                        params,
                                        EngineHint::Auto,
                                    )
                                    .await?
                            } else {
                                self.backend
                                    .execute(
                                        &target_db,
                                        self.session_id,
                                        &statements[0],
                                        params,
                                        EngineHint::Auto,
                                    )
                                    .await?
                            }
                        } else {
                            if !params.is_empty() {
                                return Err(RustSqlError::Protocol(
                                    "multi-statement DDL cannot bind parameters".to_string(),
                                ));
                            }
                            let mut last_res = QueryResult::Exec {
                                rows_affected: 0,
                                last_insert_rowid: 0,
                                engine: rustsql_common::EngineKind::Sqlite,
                                elapsed_us: 0,
                            };
                            for stmt in &statements {
                                last_res = if use_user_governance {
                                    self.backend
                                        .execute_for_user(
                                            &target_db,
                                            self.session_id,
                                            &self.auth,
                                            stmt,
                                            QueryParams::None,
                                            EngineHint::Auto,
                                        )
                                        .await?
                                } else {
                                    self.backend
                                        .execute(
                                            &target_db,
                                            self.session_id,
                                            stmt,
                                            QueryParams::None,
                                            EngineHint::Auto,
                                        )
                                        .await?
                                };
                            }
                            last_res
                        };
                        // Enforce per-user database RBAC filtering on `SHOW RUSTSQL DATABASES` over MySQL wire.
                        if statements.last().is_some_and(|s| is_show_rustsql_databases(s))
                            && let QueryResult::Rows { ref mut rows, .. } = res
                        {
                            rows.retain(|r| {
                                r.first()
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|db| self.can_access_db_effective(db))
                            });
                        }
                        match &res {
                            QueryResult::Exec {
                                rows_affected,
                                last_insert_rowid,
                                ..
                            } => {
                                self.metrics.last_rows_affected = *rows_affected as i64;
                                if *last_insert_rowid > 0 {
                                    self.metrics.last_insert_id = *last_insert_rowid;
                                }
                            }
                            QueryResult::Rows { rows, .. } => {
                                self.metrics.last_rows_affected = -1;
                                self.metrics.last_found_rows = rows.len() as u64;
                            }
                        }
                        let cfg = self.backend.local_manager().config();
                        let slow_ms = cfg.server.slow_query_ms;
                        let elapsed_us = start.elapsed().as_micros() as u64;
                        if slow_ms > 0 && elapsed_us >= slow_ms.saturating_mul(1000) {
                            let max_sql_len = cfg.logging.max_sql_len;
                            warn!(
                                target: SLOW_QUERY_LOG_TARGET,
                                protocol = "mysql",
                                session_id = self.session_id,
                                user = %eff_user.username,
                                db = %target_db,
                                engine = res.engine().as_str(),
                                elapsed_ms = elapsed_us / 1000,
                                elapsed_us,
                                sql = %truncate_sql_for_log(&rustsql_engine::security::redact_sensitive_sql(&statements[0]), max_sql_len),
                                "slow query"
                            );
                        }
                        Ok(res)
                    }
                }
            }
        }
    }

    fn log_query_error(&self, code: u16, sql: &str, err: &RustSqlError) {
        let mgr = self.backend.local_manager();
        let max_sql_len = mgr.config().logging.max_sql_len;
        error!(
            target: QUERY_ERROR_LOG_TARGET,
            source = "query",
            protocol = "mysql",
            session_id = self.session_id,
            user = %self.auth.effective_user,
            db = %self.current_db,
            code,
            sql = %truncate_sql_for_log(&rustsql_engine::security::redact_sensitive_sql(sql), max_sql_len),
            error = %err,
            "query error"
        );
        if matches!(err, RustSqlError::Permission(_)) {
            mgr.security().record_audit(
                "ACCESS_DENIED",
                "mysql",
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

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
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
            let col_types = resolve_text_column_types(&columns, &rows);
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

fn is_create_view_ddl(sql: &str) -> bool {
    let clean = rustsql_engine::sqlite_util::strip_leading_comments(sql).trim();
    let mut words = clean.split_whitespace();
    let Some(w0) = words.next() else {
        return false;
    };
    if !w0.eq_ignore_ascii_case("CREATE") {
        return false;
    }
    words.take(10).any(|w| w.eq_ignore_ascii_case("VIEW"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustsql_common::{Config, UserRole};

    #[tokio::test]
    async fn send_long_data_overflow_sets_error_flag_instead_of_truncating() {
        let dir_path = std::env::temp_dir().join(format!(
            "rustsql_mysql_long_data_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir_path);
        std::fs::create_dir_all(&dir_path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir_path.clone());
        let mut cfg = Config::default();
        cfg.server.data_dir = dir_path;
        let mgr = rustsql_engine::DatabaseManager::open(cfg).unwrap();
        let backend: Arc<dyn QueryBackend> = rustsql_engine::StandaloneBackend::new(mgr);
        let user = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };
        let mut sess = MysqlSession::new(backend, user, "default".into(), 1, false, false);
        sess.stmts.insert(
            1,
            PreparedStmt {
                sql: "SELECT ?".into(),
                param_count: 1,
                param_types: Vec::new(),
                long_data: HashMap::new(),
                long_data_bytes: MAX_LONG_DATA_PER_STMT - 4,
                long_data_overflow: false,
            },
        );
        // Send 8 bytes -> exceeds MAX_LONG_DATA_PER_STMT
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes()); // stmt_id = 1
        payload.extend_from_slice(&0u16.to_le_bytes()); // param_id = 0
        payload.extend_from_slice(b"12345678");
        sess.handle_stmt_send_long_data(&payload);

        let st = sess.stmts.get(&1).unwrap();
        assert!(st.long_data_overflow, "overflow flag must be set");
        assert!(st.long_data.is_empty(), "buffered data should be freed on overflow");

        // Now execute via in-memory duplex stream and verify ERR packet (0xFF) is returned
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let mut ps = PacketStream::new(server_io);
        let exec_payload = [
            1, 0, 0, 0, // stmt_id = 1
            0, // flags
            1, 0, 0, 0, // iteration_count = 1
        ];
        sess.handle_stmt_execute(&mut ps, &exec_payload).await.unwrap();
        let mut client_ps = PacketStream::new(&mut client_io);
        let resp = client_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(resp[0], 0xFF, "COM_STMT_EXECUTE must return MySQL ERR packet on long_data overflow");
        assert!(
            String::from_utf8_lossy(&resp).contains("COM_STMT_SEND_LONG_DATA"),
            "ERR message must explain long_data overflow"
        );
        // Flag must be cleared for next execution
        assert!(!sess.stmts.get(&1).unwrap().long_data_overflow);
    }

    #[tokio::test]
    async fn mysql_dos_guards_handshake_limit_and_conn_long_data_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        let mgr = rustsql_engine::DatabaseManager::open(cfg).unwrap();

        // 1. Pre-auth oversized packet header (1 MiB, zero body bytes sent) must be rejected immediately
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let mgr_c = Arc::clone(&mgr);
        let srv = tokio::spawn(async move {
            crate::server::handle_mysql_connection(server_io, mgr_c, 99).await
        });
        // Read server HandshakeV10
        let mut client_ps = PacketStream::new(&mut client_io);
        let _hs = client_ps.read_packet().await.unwrap().unwrap();
        // Send only a 4-byte MySQL packet header claiming 1 MiB payload, then keep stream open
        tokio::io::AsyncWriteExt::write_all(&mut client_io, &[0x00, 0x00, 0x10, 0x01])
            .await
            .unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_millis(500), srv)
            .await
            .expect("server must reject oversized pre-auth packet immediately without waiting for 1 MiB body")
            .unwrap();
        assert!(res.is_err(), "oversized pre-auth packet must fail handshake");

        // 2. Per-connection total long_data cap across multiple prepared statements
        let backend: Arc<dyn QueryBackend> = rustsql_engine::StandaloneBackend::new(mgr);
        let user = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };
        let mut sess = MysqlSession::new(backend, user, "default".into(), 2, false, false);
        for id in 1..=3u32 {
            sess.stmts.insert(
                id,
                PreparedStmt {
                    sql: "SELECT ?".into(),
                    param_count: 1,
                    param_types: Vec::new(),
                    long_data: HashMap::new(),
                    long_data_bytes: 0,
                    long_data_overflow: false,
                },
            );
        }
        // Send 12 MiB to stmt 1, 12 MiB to stmt 2 (24 MiB total <= 32 MiB), then 12 MiB to stmt 3 (36 MiB > 32 MiB)
        let big_chunk = vec![b'a'; 12 * 1024 * 1024];
        for id in 1..=3u32 {
            let mut p = Vec::with_capacity(6 + big_chunk.len());
            p.extend_from_slice(&id.to_le_bytes());
            p.extend_from_slice(&0u16.to_le_bytes());
            p.extend_from_slice(&big_chunk);
            sess.handle_stmt_send_long_data(&p);
        }
        assert!(!sess.stmts.get(&1).unwrap().long_data_overflow);
        assert!(!sess.stmts.get(&2).unwrap().long_data_overflow);
        assert!(
            sess.stmts.get(&3).unwrap().long_data_overflow,
            "stmt 3 must overflow per-connection long_data budget"
        );
    }

    async fn read_resultset_packets(
        client_ps: &mut PacketStream<&mut tokio::io::DuplexStream>,
    ) -> (Vec<Vec<String>>, u16) {
        let count_pkt = client_ps.read_packet().await.unwrap().unwrap();
        assert_ne!(
            count_pkt[0], 0xFF,
            "unexpected ERR packet: {}",
            String::from_utf8_lossy(&count_pkt)
        );
        let col_count = count_pkt[0] as usize;
        for _ in 0..col_count {
            let _col_def = client_ps.read_packet().await.unwrap().unwrap();
        }
        let eof1 = client_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(eof1[0], 0xFE, "expected EOF after column definitions");

        let mut rows = Vec::new();
        loop {
            let pkt = client_ps.read_packet().await.unwrap().unwrap();
            if pkt[0] == 0xFE && pkt.len() < 9 {
                let status = u16::from_le_bytes([pkt[3], pkt[4]]);
                return (rows, status);
            }
            let mut pos = 0usize;
            let mut row = Vec::new();
            while pos < pkt.len() {
                if pkt[pos] == 0xFB {
                    row.push("NULL".to_string());
                    pos += 1;
                } else {
                    let len = pkt[pos] as usize;
                    pos += 1;
                    row.push(String::from_utf8_lossy(&pkt[pos..pos + len]).into_owned());
                    pos += len;
                }
            }
            rows.push(row);
        }
    }

    #[tokio::test]
    async fn multi_statement_com_query_frames_navicat_probes_and_blocks_attach() {
        let dir_path = std::env::temp_dir().join(format!(
            "rustsql_mysql_multi_stmt_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir_path);
        std::fs::create_dir_all(&dir_path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir_path.clone());
        let mut cfg = Config::default();
        cfg.server.data_dir = dir_path;
        cfg.columnar.enabled = false;
        let mgr = rustsql_engine::DatabaseManager::open(cfg).unwrap();
        let backend: Arc<dyn QueryBackend> = rustsql_engine::StandaloneBackend::new(mgr);
        let user = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };
        let mut sess = MysqlSession::new(backend, user, "default".into(), 1, false, true);

        // 1. Multi-statement Navicat probe: SHOW VARIABLES LIKE 'lower_case_%'; SELECT ENGINE FROM information_schema.ENGINES
        let (mut client_io, server_io) = tokio::io::duplex(16384);
        let mut ps = PacketStream::new(server_io);
        sess.handle_query(
            &mut ps,
            b"SHOW VARIABLES LIKE 'lower_case_%'; SELECT ENGINE, SUPPORT FROM information_schema.ENGINES;",
        )
        .await
        .unwrap();

        let mut client_ps = PacketStream::new(&mut client_io);
        let (rows1, status1) = read_resultset_packets(&mut client_ps).await;
        assert_ne!(
            status1 & SERVER_MORE_RESULTS_EXISTS,
            0,
            "first result set must set SERVER_MORE_RESULTS_EXISTS"
        );
        assert_eq!(rows1.len(), 2);
        assert_eq!(rows1[0][0], "lower_case_file_system");
        assert_eq!(rows1[1][0], "lower_case_table_names");

        let (rows2, status2) = read_resultset_packets(&mut client_ps).await;
        assert_eq!(
            status2 & SERVER_MORE_RESULTS_EXISTS,
            0,
            "final result set must NOT set SERVER_MORE_RESULTS_EXISTS"
        );
        assert_eq!(rows2, vec![vec!["RustSQL".to_string(), "DEFAULT".to_string()]]);

        // 2. Security: multi-statement ATTACH attempt must fail on statement 1 with ERR packet
        let (mut client_io2, server_io2) = tokio::io::duplex(4096);
        let mut ps2 = PacketStream::new(server_io2);
        sess.handle_query(
            &mut ps2,
            b"ATTACH DATABASE '/tmp/pwn.db' AS pwn; SELECT * FROM information_schema.SCHEMATA",
        )
        .await
        .unwrap();
        let mut client_ps2 = PacketStream::new(&mut client_io2);
        let err_pkt = client_ps2.read_packet().await.unwrap().unwrap();
        assert_eq!(err_pkt[0], 0xFF, "ATTACH in multi-statement must return MySQL ERR");

        // 3. COM_STMT_PREPARE against virtual information_schema must succeed
        let (mut client_io3, server_io3) = tokio::io::duplex(8192);
        let mut ps3 = PacketStream::new(server_io3);
        sess.handle_stmt_prepare(
            &mut ps3,
            b"SELECT ENGINE, SUPPORT FROM information_schema.ENGINES WHERE SUPPORT = ?",
            0x0002,
        )
        .await
        .unwrap();
        let mut client_ps3 = PacketStream::new(&mut client_io3);
        let prep_ok = client_ps3.read_packet().await.unwrap().unwrap();
        assert_eq!(prep_ok[0], 0x00, "COM_STMT_PREPARE on information_schema.ENGINES must succeed");
        let num_cols = u16::from_le_bytes([prep_ok[5], prep_ok[6]]);
        let num_params = u16::from_le_bytes([prep_ok[7], prep_ok[8]]);
        assert_eq!(num_cols, 2);
        assert_eq!(num_params, 1);

        // 4. Navicat cross-DB qualified table SELECT & COM_STMT_PREPARE while current_db = 'default'
        sess.backend
            .local_manager()
            .create_database("audit", true)
            .await
            .unwrap();
        sess.backend
            .execute(
                "audit",
                99,
                "CREATE TABLE _schema_migrations (id INTEGER PRIMARY KEY, ver TEXT); INSERT INTO _schema_migrations VALUES (1, 'init');",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        let (mut client_io4, server_io4) = tokio::io::duplex(8192);
        let mut ps4 = PacketStream::new(server_io4);
        sess.handle_query(
            &mut ps4,
            b"SELECT id, ver FROM `audit`.`_schema_migrations` LIMIT 0, 1000",
        )
        .await
        .unwrap();
        let mut client_ps4 = PacketStream::new(&mut client_io4);
        let (rows4, _) = read_resultset_packets(&mut client_ps4).await;
        assert_eq!(rows4, vec![vec!["1".to_string(), "init".to_string()]]);

        // Restricted user without access to `audit` must get ERR packet
        let restricted = UserConfig {
            username: "only_default".into(),
            password_hash: String::new(),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        };
        let mut restricted_sess =
            MysqlSession::new(Arc::clone(&sess.backend), restricted, "default".into(), 2, false, true);
        let (mut client_io5, server_io5) = tokio::io::duplex(4096);
        let mut ps5 = PacketStream::new(server_io5);
        restricted_sess
            .handle_query(&mut ps5, b"SELECT * FROM `audit`.`_schema_migrations`")
            .await
            .unwrap();
        let mut client_ps5 = PacketStream::new(&mut client_io5);
        let denied_pkt = client_ps5.read_packet().await.unwrap().unwrap();
        assert_eq!(denied_pkt[0], 0xFF, "unauthorized cross-DB query must fail with ERR");

        // SHOW RUSTSQL DATABASES over MySQL wire must also filter databases by RBAC
        let (mut client_io6, server_io6) = tokio::io::duplex(4096);
        let mut ps6 = PacketStream::new(server_io6);
        restricted_sess
            .handle_query(&mut ps6, b"SHOW RUSTSQL DATABASES")
            .await
            .unwrap();
        let mut client_ps6 = PacketStream::new(&mut client_io6);
        let (rows6, _) = read_resultset_packets(&mut client_ps6).await;
        assert_eq!(
            rows6,
            vec![vec!["default".to_string()]],
            "SHOW RUSTSQL DATABASES over MySQL protocol must filter out unauthorized databases"
        );
    }

    #[tokio::test]
    async fn dropped_dynamic_user_active_mysql_session_must_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        cfg.sqlite.read_pool_size = 1;
        cfg.users = vec![UserConfig {
            username: "admin".into(),
            password_hash: rustsql_common::auth::hash_password("adm"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        }];
        let mgr = rustsql_engine::DatabaseManager::open(cfg).unwrap();
        let backend: Arc<dyn QueryBackend> =
            rustsql_engine::StandaloneBackend::new(Arc::clone(&mgr));

        backend
            .execute(
                "default",
                1,
                "CREATE TABLE orders (id INTEGER PRIMARY KEY, dept_id TEXT, cost_amt REAL); \
                 INSERT INTO orders VALUES (1, 'D01', 100.0), (2, 'D02', 200.0);",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        for sql in [
            "CREATE USER emp_drop IDENTIFIED BY 'pw' ROLE readonly DATABASES ('default')",
            "CREATE ROW POLICY p_drop ON default.orders FOR USER emp_drop USING (dept_id = 'D01')",
            "CREATE COLUMN POLICY c_drop ON default.orders.cost_amt FOR ALL DENY",
        ] {
            mgr.security()
                .try_execute_admin_sql("admin", "default", sql)
                .unwrap()
                .unwrap();
        }

        let emp_cfg = mgr.security().find_user_for_auth("emp_drop").unwrap();
        let mut emp_sess =
            MysqlSession::new(Arc::clone(&backend), emp_cfg, "default".into(), 10, false, false);

        // Before DROP USER: active session sees only D01 and no cost_amt.
        let (mut c_before, s_before) = tokio::io::duplex(8192);
        let mut ps_before = PacketStream::new(s_before);
        emp_sess
            .handle_query(&mut ps_before, b"SELECT * FROM orders")
            .await
            .unwrap();
        let mut cps_before = PacketStream::new(&mut c_before);
        let (rows_before, _) = read_resultset_packets(&mut cps_before).await;
        assert_eq!(rows_before, vec![vec!["1".to_string(), "D01".to_string()]]);

        // Admin drops the user while their MySQL connection remains open.
        mgr.security()
            .try_execute_admin_sql("admin", "default", "DROP USER emp_drop")
            .unwrap()
            .unwrap();

        // After DROP USER: active session MUST fail closed (never fall back to ungoverned execute!).
        for sql in [
            &b"SELECT * FROM orders"[..],
            &b"SHOW TABLES"[..],
            &b"USE default"[..],
        ] {
            let (mut c_after, s_after) = tokio::io::duplex(8192);
            let mut ps_after = PacketStream::new(s_after);
            emp_sess.handle_query(&mut ps_after, sql).await.unwrap();
            let mut cps_after = PacketStream::new(&mut c_after);
            let pkt = cps_after.read_packet().await.unwrap().unwrap();
            assert_eq!(
                pkt[0],
                0xFF,
                "dropped user query `{}` must return MySQL ERR packet, got 0x{:02x}",
                String::from_utf8_lossy(sql),
                pkt[0]
            );
        }

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn sync_read_runs_before_init_db_and_use_db_authorization() {
        struct DisableOnSyncBackend {
            mgr: Arc<rustsql_engine::DatabaseManager>,
            target_user: String,
        }
        impl QueryBackend for DisableOnSyncBackend {
            fn local_manager(&self) -> &Arc<rustsql_engine::DatabaseManager> {
                &self.mgr
            }
            fn execute<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                db_name: &'life1 str,
                session_id: u64,
                sql: &'life2 str,
                params: QueryParams,
                hint: EngineHint,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<QueryResult>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    self.mgr.execute(db_name, session_id, sql, params, hint).await
                })
            }
            fn sync_read<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _session_id: u64,
                _sql: &'life1 str,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<()>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let _ = self.mgr.security().try_execute_admin_sql(
                        "admin",
                        "default",
                        &format!("ALTER USER {} DISABLE", self.target_user),
                    );
                    Ok(())
                })
            }
            fn is_session_in_tx(&self, db_name: &str, session_id: u64) -> bool {
                self.mgr.is_session_in_tx(db_name, session_id)
            }
            fn session_closed(&self, session_id: u64) {
                self.mgr.session_closed(session_id);
            }
            fn shutdown<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    self.mgr.shutdown().await;
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        cfg.sqlite.read_pool_size = 1;
        cfg.users = vec![UserConfig {
            username: "admin".into(),
            password_hash: rustsql_common::auth::hash_password("adm"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        }];
        let mgr = rustsql_engine::DatabaseManager::open(cfg).unwrap();
        mgr.security()
            .try_execute_admin_sql(
                "admin",
                "default",
                "CREATE USER emp_sync1 IDENTIFIED BY 'pw' ROLE readonly DATABASES ('default')",
            )
            .unwrap()
            .unwrap();
        mgr.security()
            .try_execute_admin_sql(
                "admin",
                "default",
                "CREATE USER emp_sync2 IDENTIFIED BY 'pw' ROLE readonly DATABASES ('default')",
            )
            .unwrap()
            .unwrap();

        // 1. COM_INIT_DB must sync_read BEFORE authorizing user/db.
        let b1: Arc<dyn QueryBackend> = Arc::new(DisableOnSyncBackend {
            mgr: Arc::clone(&mgr),
            target_user: "emp_sync1".into(),
        });
        let u1 = mgr.security().find_user_for_auth("emp_sync1").unwrap();
        let mut s1 = MysqlSession::new(b1, u1, "default".into(), 11, false, false);
        let (mut c1, sv1) = tokio::io::duplex(4096);
        let mut ps1 = PacketStream::new(sv1);
        s1.handle_init_db(&mut ps1, b"default").await.unwrap();
        let mut cps1 = PacketStream::new(&mut c1);
        let pkt1 = cps1.read_packet().await.unwrap().unwrap();
        assert_eq!(
            pkt1[0], 0xFF,
            "COM_INIT_DB must reject user disabled during sync_read, got 0x{:02x}",
            pkt1[0]
        );

        // 2. USE <db> (`CompatOutcome::SwitchDb`) must sync_read BEFORE authorizing user/db.
        let b2: Arc<dyn QueryBackend> = Arc::new(DisableOnSyncBackend {
            mgr: Arc::clone(&mgr),
            target_user: "emp_sync2".into(),
        });
        let u2 = mgr.security().find_user_for_auth("emp_sync2").unwrap();
        let mut s2 = MysqlSession::new(b2, u2, "default".into(), 12, false, false);
        let (mut c2, sv2) = tokio::io::duplex(4096);
        let mut ps2 = PacketStream::new(sv2);
        s2.handle_query(&mut ps2, b"USE default").await.unwrap();
        let mut cps2 = PacketStream::new(&mut c2);
        let pkt2 = cps2.read_packet().await.unwrap().unwrap();
        assert_eq!(
            pkt2[0], 0xFF,
            "USE <db> must reject user disabled during sync_read, got 0x{:02x}",
            pkt2[0]
        );

        mgr.shutdown().await;
    }
}
