use super::{check_sql_permission, status_flags_for};
use crate::binary_result::{
    decode_stmt_execute_params, encode_binary_row_with_types, resolve_binary_column_types,
};
use crate::compat::{CompatOutcome, intercept_mysql_compat, show_columns_for_table};
use crate::packet::{
    COM_FIELD_LIST, COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_STMT_CLOSE, COM_STMT_EXECUTE,
    COM_STMT_PREPARE, COM_STMT_RESET, COM_STMT_SEND_LONG_DATA, PacketStream, build_column_def41,
    build_column_def41_with_type, build_eof_packet, build_err_packet, build_ok_packet,
    put_lenenc_int, put_lenenc_str,
};
use bytes::{BufMut, BytesMut};
use rustsql_common::{
    ColumnMeta, EngineHint, QueryParams, QueryResult, Result, RustSqlError, UserConfig,
};
use rustsql_engine::QueryBackend;
use rustsql_engine::manager::sanitize_db_name;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, warn};

const MAX_PREPARED_STMTS: usize = 1024;
const MAX_PREPARED_SQL_LEN: usize = 1024 * 1024;
const MAX_PREPARED_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_LONG_DATA_PER_STMT: usize = 16 * 1024 * 1024;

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
    user: UserConfig,
    current_db: String,
    session_id: u64,
    deprecate_eof: bool,
    stmts: HashMap<u32, PreparedStmt>,
    stmts_sql_bytes: usize,
    next_stmt_id: u32,
}

impl MysqlSession {
    pub(super) fn new(
        backend: Arc<dyn QueryBackend>,
        user: UserConfig,
        current_db: String,
        session_id: u64,
        deprecate_eof: bool,
    ) -> Self {
        Self {
            backend,
            user,
            current_db,
            session_id,
            deprecate_eof,
            stmts: HashMap::new(),
            stmts_sql_bytes: 0,
            next_stmt_id: 1,
        }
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
        if !self.user.can_access_db(&db_name) {
            ps.write_packet(&build_err_packet(
                1044,
                b"42000",
                &format!("Access denied to database '{db_name}'"),
            ))
            .await?;
        } else if self.current_db != db_name
            && self.backend.is_session_in_tx(&self.current_db, self.session_id)
        {
            ps.write_packet(&build_err_packet(
                1192,
                b"25000",
                "Cannot switch database while a transaction is active; commit or rollback first",
            ))
            .await?;
        } else if let Err(e) = self.backend.sync_read(self.session_id, "").await {
            ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                .await?;
        } else if self.backend.local_manager().get_db(&db_name).is_ok() {
            if self.current_db != db_name {
                self.stmts.clear();
                self.stmts_sql_bytes = 0;
            }
            self.current_db = db_name;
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
        let res = show_columns_for_table(
            self.backend.local_manager(),
            &self.current_db,
            &self.user,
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
        let sql = String::from_utf8_lossy(payload).into_owned();
        debug!(session_id = self.session_id, db = %self.current_db, "mysql COM_QUERY: {sql}");
        let prev_db = self.current_db.clone();
        match self.execute_mysql_sql(&sql, QueryParams::None).await {
            Ok(res) => {
                if self.current_db != prev_db {
                    self.stmts.clear();
                    self.stmts_sql_bytes = 0;
                }
                let st = status_flags_for(&*self.backend, &self.current_db, self.session_id);
                send_text_result(ps, &self.current_db, res, self.deprecate_eof, st).await?;
            }
            Err(e) => {
                warn!(session_id = self.session_id, "mysql query error: {e}");
                ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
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
        let sql = String::from_utf8_lossy(payload).into_owned();
        if self.stmts.len() >= MAX_PREPARED_STMTS
            || sql.len() > MAX_PREPARED_SQL_LEN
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
        if let Err(e) = check_sql_permission(&self.user, &sql) {
            ps.write_packet(&build_err_packet(1142, b"42000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        if let Err(e) = self.backend.sync_read(self.session_id, &sql).await {
            ps.write_packet(&build_err_packet(1105, b"HY000", &e.to_string()))
                .await?;
            return ps.flush().await;
        }
        match self
            .backend
            .local_manager()
            .prepare_stmt_info(&self.current_db, &sql)
            .await
        {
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
                ps.write_packet(&build_err_packet(1064, b"42000", &e.to_string()))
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
                if st.long_data_overflow
                    || st.long_data_bytes.saturating_add(chunk.len()) > MAX_LONG_DATA_PER_STMT
                {
                    st.long_data_overflow = true;
                    st.long_data.clear();
                    st.long_data_bytes = 0;
                } else {
                    st.long_data_bytes = st.long_data_bytes.saturating_add(chunk.len());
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
                        if self.current_db != prev_db {
                            self.stmts.clear();
                            self.stmts_sql_bytes = 0;
                        }
                        let st = status_flags_for(&*self.backend, &self.current_db, self.session_id);
                        send_binary_result(ps, &self.current_db, res, self.deprecate_eof, st)
                            .await?;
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
        ps.flush().await
    }

    fn handle_stmt_close(&mut self, payload: &[u8]) {
        if payload.len() >= 4 {
            let stmt_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if let Some(removed) = self.stmts.remove(&stmt_id) {
                self.stmts_sql_bytes = self.stmts_sql_bytes.saturating_sub(removed.sql.len());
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
        match intercept_mysql_compat(
            &self.backend,
            &self.current_db,
            &self.user,
            self.session_id,
            sql,
            &params,
        )
        .await?
        {
            CompatOutcome::Handled(res) => Ok(res),
            CompatOutcome::SwitchDb(target_raw) => {
                let target = sanitize_db_name(&target_raw)?;
                if !self.user.can_access_db(&target) {
                    return Err(RustSqlError::Permission(format!(
                        "access denied to database '{target}'"
                    )));
                }
                if self.current_db != target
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
                self.backend.local_manager().get_db(&target)?;
                self.current_db = target;
                Ok(QueryResult::Exec {
                    rows_affected: 0,
                    last_insert_rowid: 0,
                    engine: rustsql_common::EngineKind::Sqlite,
                    elapsed_us: 0,
                })
            }
            CompatOutcome::PassThrough(rewritten) => {
                check_sql_permission(&self.user, &rewritten)?;
                let start = Instant::now();
                let res = self
                    .backend
                    .execute(
                        &self.current_db,
                        self.session_id,
                        &rewritten,
                        params,
                        EngineHint::Auto,
                    )
                    .await?;
                let slow_ms = self.backend.local_manager().config().server.slow_query_ms;
                let elapsed_us = start.elapsed().as_micros() as u64;
                if slow_ms > 0 && elapsed_us >= slow_ms.saturating_mul(1000) {
                    warn!(
                        session_id = self.session_id,
                        db = %self.current_db,
                        elapsed_us,
                        "slow mysql query: {rewritten}"
                    );
                }
                Ok(res)
            }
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
        let mut sess = MysqlSession::new(backend, user, "default".into(), 1, false);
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
}
