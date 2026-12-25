use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::{ToSqlOutput, Value as RusqliteValue, ValueRef};
use rusqlite::{Connection, OpenFlags, ToSql};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig,
};
use std::cell::Cell;
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

/// Maximum SQLite string/blob allocation size (64 MiB, aligned with wire protocol `MAX_PAYLOAD_LEN`)
/// to prevent single-query OOM DoS via `zeroblob()`/`randomblob()`/`printf()` on compact nodes.
pub(crate) const MAX_SQLITE_VALUE_BYTES: usize = 64 * 1024 * 1024;
/// Default synchronous WAL autocheckpoint threshold (16,000 × 4 KiB ≈ 64 MiB) for standalone connections.
pub const DEFAULT_WAL_AUTOCHECKPOINT_PAGES: i32 = 16_000;
/// High safety-valve synchronous WAL autocheckpoint threshold (65,536 × 4 KiB ≈ 256 MiB) when
/// `Database` performs asynchronous background `PASSIVE` checkpointing off the writer thread.
pub const BG_MANAGED_WAL_AUTOCHECKPOINT_PAGES: i32 = 65_536;
/// Cap persistent `-wal` file size after reset (64 MiB) so bursty transactions do not leave
/// hundreds of MiB permanently allocated on disk.
pub const DEFAULT_JOURNAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;
/// Trigger background `PASSIVE` WAL checkpoint once `-wal` reaches 16 MiB and new writes occurred.
pub const BG_WAL_CHECKPOINT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
/// Gently checkpoint smaller non-empty `-wal` files (>= 1 MiB) once writes go quiet.
pub const BG_WAL_IDLE_CHECKPOINT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalCheckpointStats {
    pub busy: bool,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

thread_local! {
    /// Internal guard allowing engine-owned maintenance code to create/update `_rustsql_meta`.
    static ALLOW_INTERNAL_META: Cell<bool> = const { Cell::new(false) };
    /// Internal guard set only while executing a validated plain `VACUUM` (never `VACUUM INTO`).
    static ALLOW_INTERNAL_VACUUM: Cell<bool> = const { Cell::new(false) };
}

/// Run a closure with temporary permission to modify internal `_rustsql_*` metadata tables.
pub fn with_internal_meta_access<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            ALLOW_INTERNAL_META.with(|c| c.set(self.0));
        }
    }
    let prev = ALLOW_INTERNAL_META.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    let _reset = Reset(prev);
    f()
}

fn with_internal_vacuum_access<T>(conn: &Connection, f: impl FnOnce() -> T) -> T {
    struct VacuumGuard<'a> {
        conn: &'a Connection,
        prev_flag: bool,
    }
    impl Drop for VacuumGuard<'_> {
        fn drop(&mut self) {
            ALLOW_INTERNAL_VACUUM.with(|c| c.set(self.prev_flag));
            let _ = self.conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
        }
    }
    let prev_flag = ALLOW_INTERNAL_VACUUM.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 1);
    let _guard = VacuumGuard { conn, prev_flag };
    f()
}

/// Returns true iff `sql` is a plain `VACUUM` or `VACUUM main` (no `INTO` target).
fn is_plain_vacuum_statement(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<String> = Vec::new();
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b';' {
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
            i = (i + 2).min(n);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(sql[s..i].to_ascii_uppercase());
            if tokens.len() > 2 {
                return false;
            }
            continue;
        }
        return false;
    }
    matches!(tokens.len(), 1 if tokens[0] == "VACUUM")
        || matches!(tokens.len(), 2 if tokens[0] == "VACUUM" && tokens[1] == "MAIN")
}

pub fn map_sqlite_err(err: rusqlite::Error) -> RustSqlError {
    let raw_msg = match &err {
        rusqlite::Error::SqliteFailure(_, Some(msg)) => msg.clone(),
        _ => err.to_string(),
    };
    if let Some(pos) = raw_msg.find("__RUSTSQL_RLS_DENIED__:") {
        let reason = raw_msg[pos + "__RUSTSQL_RLS_DENIED__:".len()..].trim();
        return RustSqlError::Permission(reason.to_string());
    }
    match &err {
        rusqlite::Error::SqliteFailure(ffi_err, msg) => RustSqlError::Sqlite {
            code: ffi_err.extended_code,
            message: msg.clone().unwrap_or_else(|| err.to_string()),
        },
        _ => RustSqlError::Sqlite {
            code: 1,
            message: err.to_string(),
        },
    }
}

pub fn sql_value_to_rusqlite(val: &SqlValue) -> RusqliteValue {
    match val {
        SqlValue::Null => RusqliteValue::Null,
        SqlValue::Integer(v) => RusqliteValue::Integer(*v),
        SqlValue::Real(v) => RusqliteValue::Real(*v),
        SqlValue::Text(s) => RusqliteValue::Text(s.clone()),
        SqlValue::Blob(b) => RusqliteValue::Blob(b.clone()),
    }
}

pub fn rusqlite_ref_to_sql_value(val: ValueRef<'_>) -> SqlValue {
    match val {
        ValueRef::Null => SqlValue::Null,
        ValueRef::Integer(v) => SqlValue::Integer(v),
        ValueRef::Real(v) => SqlValue::Real(v),
        ValueRef::Text(bytes) => SqlValue::Text(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => SqlValue::Blob(bytes.to_vec()),
    }
}

/// Open an arbitrary SQLite database file read-only with all built-in RustSQL UDFs and
/// FTS5 tokenizers (`rustsql_zh`) registered, then run `PRAGMA quick_check;`.
/// Used by `rustsql check-db` (called from `backup.sh` / `restore.sh`) so databases containing
/// custom FTS5 tokenizers or expression indexes validate cleanly without external extensions.
pub fn check_sqlite_db_quick(path: &Path) -> Result<()> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(map_sqlite_err)?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))
        .map_err(map_sqlite_err)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(map_sqlite_err)?;
    crate::mysql_udfs::register_mysql_compat_functions(&conn)?;
    crate::vector_udfs::register_vector_functions(&conn)?;
    crate::fts_zh::register_fts5_zh_tokenizer(&conn)?;
    let mut stmt = conn.prepare("PRAGMA quick_check;").map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(map_sqlite_err)?;
    let mut results = Vec::new();
    for item in rows {
        results.push(item.map_err(map_sqlite_err)?);
    }
    if results.len() == 1 && results[0].eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        let summary = results
            .into_iter()
            .take(5)
            .collect::<Vec<_>>()
            .join("; ");
        Err(RustSqlError::Sqlite {
            code: 11,
            message: format!("PRAGMA quick_check failed: {summary}"),
        })
    }
}

pub fn open_sqlite_conn(path: &Path, cfg: &SqliteConfig, read_only: bool) -> Result<Connection> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let mut conn = if read_only {
        Connection::open_with_flags(path, flags).map_err(map_sqlite_err)?
    } else {
        crate::det_vfs::ensure_det_vfs_registered()?;
        let c = Connection::open_with_flags_and_vfs(path, flags, crate::det_vfs::DET_VFS_NAME)
            .map_err(map_sqlite_err)?;
        crate::det_vfs::install_deterministic_rng_functions(&c)?;
        c
    };
    apply_pragmas(&conn, cfg, read_only)?;
    crate::mysql_udfs::register_mysql_compat_functions(&conn)?;
    crate::vector_udfs::register_vector_functions(&conn)?;
    crate::fts_zh::register_fts5_zh_tokenizer(&conn)?;
    harden_sqlite_conn(&mut conn, read_only)?;
    Ok(conn)
}

fn is_internal_meta_ident(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("_rustsql_") || lower.starts_with("sqlite_autoindex__rustsql_")
}

fn action_targets_internal_meta(action: &AuthAction<'_>) -> bool {
    match action {
        AuthAction::Insert { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::CreateTable { table_name }
        | AuthAction::CreateTempTable { table_name }
        | AuthAction::DropTable { table_name }
        | AuthAction::DropTempTable { table_name }
        | AuthAction::Update { table_name, .. }
        | AuthAction::AlterTable { table_name, .. }
        | AuthAction::CreateVtable { table_name, .. }
        | AuthAction::DropVtable { table_name, .. }
        | AuthAction::Analyze { table_name } => is_internal_meta_ident(table_name),
        AuthAction::CreateIndex {
            index_name,
            table_name,
        }
        | AuthAction::CreateTempIndex {
            index_name,
            table_name,
        }
        | AuthAction::DropIndex {
            index_name,
            table_name,
        }
        | AuthAction::DropTempIndex {
            index_name,
            table_name,
        } => is_internal_meta_ident(table_name) || is_internal_meta_ident(index_name),
        AuthAction::CreateTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::CreateTempTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::DropTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::DropTempTrigger {
            trigger_name,
            table_name,
        } => is_internal_meta_ident(table_name) || is_internal_meta_ident(trigger_name),
        AuthAction::CreateView { view_name }
        | AuthAction::CreateTempView { view_name }
        | AuthAction::DropView { view_name }
        | AuthAction::DropTempView { view_name } => is_internal_meta_ident(view_name),
        AuthAction::Reindex { index_name } => is_internal_meta_ident(index_name),
        _ => false,
    }
}

/// Harden any engine SQLite connection against cross-DB `ATTACH`/`DETACH`, `VACUUM INTO`,
/// user tampering with internal `_rustsql_*` metadata tables, direct writes to virtual-table
/// shadow tables (`SQLITE_DBCONFIG_DEFENSIVE`), and reader-pool PRAGMA mutations.
pub fn harden_sqlite_conn(conn: &mut Connection, read_only: bool) -> Result<()> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(map_sqlite_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(map_sqlite_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES as i32)
        .map_err(map_sqlite_err)?;
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if action_targets_internal_meta(&ctx.action) {
            // Only top-level engine SQL (never user triggers/views) may touch `_rustsql_*`.
            return if ctx.accessor.is_none()
                && (ALLOW_INTERNAL_META.with(|c| c.get())
                    || (!read_only && ALLOW_INTERNAL_VACUUM.with(|c| c.get())))
            {
                Authorization::Allow
            } else {
                Authorization::Deny
            };
        }
        match ctx.action {
            AuthAction::Attach { filename } => {
                if !read_only && ALLOW_INTERNAL_VACUUM.with(|c| c.get()) && filename.is_empty() {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            AuthAction::Detach { database_name } => {
                if !read_only
                    && ALLOW_INTERNAL_VACUUM.with(|c| c.get())
                    && database_name.eq_ignore_ascii_case("vacuum_db")
                {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } => {
                if !read_only
                    && (ALLOW_INTERNAL_META.with(|c| c.get())
                        || ALLOW_INTERNAL_VACUUM.with(|c| c.get()))
                {
                    return Authorization::Allow;
                }
                let lower = pragma_name.to_ascii_lowercase();
                if pragma_value.is_some() {
                    if is_introspection_pragma_name(&lower)
                        || (!read_only && is_safe_writer_pragma_name(&lower))
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                } else if is_introspection_pragma_name(&lower)
                    || is_read_setting_pragma_name(&lower)
                    || (!read_only && is_safe_writer_pragma_name(&lower))
                {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            _ => Authorization::Allow,
        }
    }))
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// Lock down an ephemeral in-memory SQLite connection (such as MySQL virtual `information_schema`)
/// so arbitrary client queries can strictly only perform read-only `SELECT` operations.
pub fn install_strict_readonly_authorizer(conn: &mut Connection) -> Result<()> {
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(map_sqlite_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(map_sqlite_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES as i32)
        .map_err(map_sqlite_err)?;
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        _ => Authorization::Deny,
    }))
    .map_err(map_sqlite_err)?;
    Ok(())
}

pub fn is_introspection_pragma_name(lower: &str) -> bool {
    matches!(
        lower,
        "table_info"
            | "table_xinfo"
            | "table_list"
            | "index_list"
            | "index_info"
            | "index_xinfo"
            | "foreign_key_list"
            | "database_list"
            | "compile_options"
            | "collation_list"
            | "function_list"
            | "module_list"
            | "pragma_list"
            | "integrity_check"
            | "quick_check"
            | "foreign_key_check"
    )
}

pub fn is_read_setting_pragma_name(lower: &str) -> bool {
    matches!(
        lower,
        "journal_mode"
            | "synchronous"
            | "foreign_keys"
            | "cache_size"
            | "page_size"
            | "page_count"
            | "freelist_count"
            | "schema_version"
            | "user_version"
            | "application_id"
            | "encoding"
            | "busy_timeout"
            | "query_only"
            | "temp_store"
            | "mmap_size"
            | "journal_size_limit"
            | "wal_autocheckpoint"
            | "max_page_count"
            | "auto_vacuum"
            | "data_version"
            | "read_uncommitted"
    )
}

pub fn is_safe_writer_pragma_name(lower: &str) -> bool {
    matches!(
        lower,
        "foreign_keys" | "user_version" | "application_id" | "optimize" | "shrink_memory"
    )
}

/// Detect `ALTER TABLE <old> RENAME TO <new>` targeting the internal `_rustsql_*` namespace.
/// SQLite's `AuthAction::AlterTable` only exposes the old table name, so we also guard the target.
pub fn targets_internal_rename(stmt_sql: &str) -> bool {
    let bytes = stmt_sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<String> = Vec::with_capacity(16);

    while i < n && tokens.len() < 16 {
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
            i = (i + 2).min(n);
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' || b == b'[' {
            let close = if b == b'[' { b']' } else { b };
            i += 1;
            let mut val = String::new();
            while i < n {
                if bytes[i] == close {
                    if close != b']' && i + 1 < n && bytes[i + 1] == close {
                        val.push(close as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = stmt_sql[i..].chars().next().unwrap();
                val.push(ch);
                i += ch.len_utf8();
            }
            tokens.push(val);
            continue;
        }
        // SQLite unquoted identifiers permit ASCII alphanumerics, `_`, `$`, and non-ASCII bytes.
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80 {
            let start = i;
            while i < n
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            tokens.push(stmt_sql[start..i].to_string());
            continue;
        }
        tokens.push((b as char).to_string());
        i += 1;
    }

    if tokens.len() < 5
        || !tokens[0].eq_ignore_ascii_case("ALTER")
        || !tokens[1].eq_ignore_ascii_case("TABLE")
    {
        return false;
    }
    // Skip `<old_table>` or `<schema>.<old_table>`
    let mut idx = 3;
    if tokens.get(idx).map(String::as_str) == Some(".") {
        idx += 2;
    }
    if tokens
        .get(idx)
        .is_some_and(|t| t.eq_ignore_ascii_case("RENAME"))
        && tokens
            .get(idx + 1)
            .is_some_and(|t| t.eq_ignore_ascii_case("TO"))
        && let Some(target) = tokens.get(idx + 2)
    {
        return is_internal_meta_ident(target);
    }
    false
}

pub fn apply_pragmas(conn: &Connection, cfg: &SqliteConfig, read_only: bool) -> Result<()> {
    let mmap_bytes = cfg.mmap_size_mb.saturating_mul(1024 * 1024);
    let cache_kb = -cfg.cache_size_kb.saturating_abs();

    conn.busy_timeout(std::time::Duration::from_millis(5000))
        .map_err(map_sqlite_err)?;

    if read_only {
        conn.execute_batch(&format!(
            "PRAGMA query_only = ON;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA mmap_size = {mmap_bytes};\
             PRAGMA cache_size = {cache_kb};"
        ))
        .map_err(map_sqlite_err)?;
    } else {
        let sync_mode = match cfg.synchronous.to_ascii_uppercase().as_str() {
            "OFF" => "OFF",
            "FULL" => "FULL",
            "EXTRA" => "EXTRA",
            _ => "NORMAL",
        };
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = {sync_mode};\
             PRAGMA temp_store = MEMORY;\
             PRAGMA foreign_keys = ON;\
             PRAGMA mmap_size = {mmap_bytes};\
             PRAGMA cache_size = {cache_kb};\
             PRAGMA journal_size_limit = {DEFAULT_JOURNAL_SIZE_LIMIT_BYTES};\
             PRAGMA wal_autocheckpoint = {DEFAULT_WAL_AUTOCHECKPOINT_PAGES};"
        ))
        .map_err(map_sqlite_err)?;
    }
    Ok(())
}

/// Adjust `PRAGMA wal_autocheckpoint` on an open read-write SQLite connection.
pub fn set_wal_autocheckpoint(conn: &Connection, pages: i32) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(&format!("PRAGMA wal_autocheckpoint = {};", pages.max(0)))
            .map_err(map_sqlite_err)
    })
}

/// Run `PRAGMA wal_checkpoint(PASSIVE|TRUNCATE)` on an open read-write connection without
/// blocking writers (for `PASSIVE`) or to shrink an idle WAL file (for `TRUNCATE`).
pub fn wal_checkpoint(conn: &Connection, mode: &str) -> Result<WalCheckpointStats> {
    let sql = match mode {
        "PASSIVE" => "PRAGMA wal_checkpoint(PASSIVE);",
        "TRUNCATE" => "PRAGMA wal_checkpoint(TRUNCATE);",
        other => {
            return Err(RustSqlError::Internal(format!(
                "unsupported wal_checkpoint mode: {other}"
            )));
        }
    };
    let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
        with_internal_meta_access(|| {
            conn.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(map_sqlite_err)
        })?;
    Ok(WalCheckpointStats {
        busy: busy != 0,
        log_frames,
        checkpointed_frames,
    })
}

/// Execute any SQL statement (SELECT, PRAGMA, EXPLAIN, INSERT/UPDATE/DELETE [RETURNING], DDL)
/// on a SQLite connection.
pub fn execute_on_conn(
    conn: &Connection,
    sql: &str,
    params: &QueryParams,
) -> Result<QueryResult> {
    let start = Instant::now();
    let trimmed = sql.trim();

    // Multi-statement batch without params (e.g. migration script or semicolon-separated DDL)
    if params.is_empty() && has_multiple_statements(trimmed) {
        let before = conn.total_changes();
        for piece in split_sql_statements(trimmed) {
            if !ALLOW_INTERNAL_META.with(|c| c.get()) && targets_internal_rename(piece) {
                return Err(RustSqlError::Permission(
                    "renaming objects into the internal _rustsql_* namespace is prohibited"
                        .to_string(),
                ));
            }
            if is_plain_vacuum_statement(piece) {
                with_internal_vacuum_access(conn, || conn.execute_batch(piece))
                    .map_err(map_sqlite_err)?;
            } else {
                conn.execute_batch(piece).map_err(map_sqlite_err)?;
            }
        }
        let rows_affected = conn.total_changes().saturating_sub(before);
        return Ok(QueryResult::Exec {
            rows_affected,
            last_insert_rowid: conn.last_insert_rowid(),
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        });
    }

    if !ALLOW_INTERNAL_META.with(|c| c.get()) && targets_internal_rename(trimmed) {
        return Err(RustSqlError::Permission(
            "renaming objects into the internal _rustsql_* namespace is prohibited".to_string(),
        ));
    }

    if params.is_empty() && is_plain_vacuum_statement(trimmed) {
        let before = conn.total_changes();
        with_internal_vacuum_access(conn, || conn.execute_batch(trimmed))
            .map_err(map_sqlite_err)?;
        let rows_affected = conn.total_changes().saturating_sub(before);
        return Ok(QueryResult::Exec {
            rows_affected,
            last_insert_rowid: conn.last_insert_rowid(),
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        });
    }

    let mut stmt = conn.prepare(trimmed).map_err(map_sqlite_err)?;
    let col_count = stmt.column_count();

    if col_count > 0 {
        let columns: Vec<ColumnMeta> = stmt
            .columns()
            .map(|col| {
                let name = col.name().to_string();
                let decl = col.decl_type().unwrap_or("").to_string();
                ColumnMeta::new(name, decl)
            })
            .collect();

        let rows = query_rows_with_params(&mut stmt, col_count, params)?;
        Ok(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    } else {
        let affected = exec_with_params(&mut stmt, params)?;
        Ok(QueryResult::Exec {
            rows_affected: affected as u64,
            last_insert_rowid: conn.last_insert_rowid(),
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }
}

struct SqlParamRef<'a>(&'a SqlValue);

impl ToSql for SqlParamRef<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(sql_value_to_rusqlite(self.0)))
    }
}

fn query_rows_with_params(
    stmt: &mut rusqlite::Statement<'_>,
    col_count: usize,
    params: &QueryParams,
) -> Result<Vec<Vec<SqlValue>>> {
    let mut out = Vec::new();
    match params {
        QueryParams::None => {
            let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(extract_row(row, col_count)?);
            }
        }
        QueryParams::Positional(vals) => {
            let refs: Vec<SqlParamRef<'_>> = vals.iter().map(SqlParamRef).collect();
            let dyn_refs: Vec<&dyn ToSql> = refs.iter().map(|r| r as &dyn ToSql).collect();
            let mut rows = stmt.query(dyn_refs.as_slice()).map_err(map_sqlite_err)?;
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(extract_row(row, col_count)?);
            }
        }
        QueryParams::Named(pairs) => {
            // Only bind named parameters that are actually referenced in the prepared SQL
            // (matches native SQLite / Python sqlite3 dict-binding semantics).
            let normalized: Vec<(String, SqlParamRef<'_>)> = pairs
                .iter()
                .filter_map(|(k, v)| resolve_named_param_key(stmt, k).map(|rk| (rk, SqlParamRef(v))))
                .collect();
            let named_refs: Vec<(&str, &dyn ToSql)> = normalized
                .iter()
                .map(|(k, v)| (k.as_str(), v as &dyn ToSql))
                .collect();
            let mut rows = stmt.query(named_refs.as_slice()).map_err(map_sqlite_err)?;
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(extract_row(row, col_count)?);
            }
        }
    }
    Ok(out)
}

fn exec_with_params(stmt: &mut rusqlite::Statement<'_>, params: &QueryParams) -> Result<usize> {
    match params {
        QueryParams::None => stmt.execute([]).map_err(map_sqlite_err),
        QueryParams::Positional(vals) => {
            let refs: Vec<SqlParamRef<'_>> = vals.iter().map(SqlParamRef).collect();
            let dyn_refs: Vec<&dyn ToSql> = refs.iter().map(|r| r as &dyn ToSql).collect();
            stmt.execute(dyn_refs.as_slice()).map_err(map_sqlite_err)
        }
        QueryParams::Named(pairs) => {
            let normalized: Vec<(String, SqlParamRef<'_>)> = pairs
                .iter()
                .filter_map(|(k, v)| resolve_named_param_key(stmt, k).map(|rk| (rk, SqlParamRef(v))))
                .collect();
            let named_refs: Vec<(&str, &dyn ToSql)> = normalized
                .iter()
                .map(|(k, v)| (k.as_str(), v as &dyn ToSql))
                .collect();
            stmt.execute(named_refs.as_slice()).map_err(map_sqlite_err)
        }
    }
}

/// Resolve a named parameter key against the prepared statement so bare keys match `:k`, `@k`, or `$k`,
/// returning `None` for unreferenced extra keys (matching native SQLite / Python sqlite3 behavior).
fn resolve_named_param_key(stmt: &rusqlite::Statement<'_>, key: &str) -> Option<String> {
    if key.starts_with(':') || key.starts_with('@') || key.starts_with('$') {
        return if matches!(stmt.parameter_index(key), Ok(Some(_))) {
            Some(key.to_string())
        } else {
            None
        };
    }
    for prefix in [':', '@', '$'] {
        let candidate = format!("{prefix}{key}");
        if matches!(stmt.parameter_index(&candidate), Ok(Some(_))) {
            return Some(candidate);
        }
    }
    None
}

fn extract_row(row: &rusqlite::Row<'_>, col_count: usize) -> Result<Vec<SqlValue>> {
    let mut vals = Vec::with_capacity(col_count);
    for i in 0..col_count {
        let v = row.get_ref(i).map_err(map_sqlite_err)?;
        vals.push(rusqlite_ref_to_sql_value(v));
    }
    Ok(vals)
}

pub use rustsql_common::sql_lexer::{
    has_multiple_statements, split_sql_statements, strip_leading_comments,
};

/// Authoritative SQLite check: does a table have an integer rowid?
pub fn table_has_rowid(conn: &Connection, table: &str) -> bool {
    let escaped = table.replace('"', "\"\"");
    conn.prepare(&format!("SELECT _rowid_ FROM \"{escaped}\" LIMIT 0"))
        .is_ok()
}

pub fn get_schema_version(conn: &Connection) -> Result<i64> {
    conn.query_row("PRAGMA schema_version", [], |row| row.get(0))
        .map_err(map_sqlite_err)
}

#[derive(Debug, Clone)]
pub struct TableColumnInfo {
    pub cid: i32,
    pub name: String,
    pub decl_type: String,
    pub not_null: bool,
    pub default_value: Option<String>,
    pub pk: i32,
}

#[derive(Debug, Clone)]
pub struct TableSchemaInfo {
    pub name: String,
    pub has_rowid: bool,
    pub rootpage: i64,
    pub columns: Vec<TableColumnInfo>,
    /// Lowercase column names declared with non-BINARY SQLite `COLLATE` (e.g. `NOCASE`, `RTRIM`),
    /// which must stay marked dirty so OLAP routes queries referencing them back to SQLite.
    pub collated_columns: Vec<String>,
    /// Lowercase leading column names of SQLite PRIMARY KEY and non-partial B-tree indexes,
    /// used by the auto router to keep selective indexed lookups on SQLite's O(log N) reader pool.
    pub indexed_columns: Vec<String>,
    /// Ordered lowercase column lists of non-partial explicit SQLite secondary indexes,
    /// used to automatically infer a MergeTree-style columnar sort/clustering key.
    pub secondary_indexes: Vec<Vec<String>>,
    pub create_sql: String,
}

impl TableSchemaInfo {
    /// Automatically infer a default columnar sort/clustering key (up to 2 leading columns)
    /// from existing secondary indexes, favoring date/time/range-leading composite indexes
    /// (e.g. `(dt, region_id)`) while skipping BLOB and non-BINARY collated columns.
    pub fn infer_default_sort_key(&self) -> Vec<String> {
        let ineligible: std::collections::HashSet<String> = self
            .collated_columns
            .iter()
            .cloned()
            .chain(self.columns.iter().filter_map(|c| {
                if matches!(
                    rustsql_common::ColumnAffinity::from_decl_type(&c.decl_type),
                    rustsql_common::ColumnAffinity::Blob
                ) {
                    Some(c.name.to_ascii_lowercase())
                } else {
                    None
                }
            }))
            .collect();

        let is_range_time_name = |name: &str| -> bool {
            matches!(
                name,
                "dt" | "date"
                    | "ts"
                    | "ts_ms"
                    | "ts_us"
                    | "ts_ns"
                    | "time"
                    | "timestamp"
                    | "day"
                    | "month"
                    | "ym"
                    | "period"
                    | "created_at"
                    | "updated_at"
                    | "event_time"
                    | "order_date"
                    | "stat_date"
            ) || name.ends_with("_dt")
                || name.ends_with("_date")
                || name.ends_with("_ts")
                || name.ends_with("_at")
                || name.ends_with("_time")
                || name.ends_with("_day")
        };

        let mut best: Option<(u32, Vec<String>)> = None;
        for idx_cols in &self.secondary_indexes {
            let Some(first) = idx_cols.first() else {
                continue;
            };
            if ineligible.contains(first) {
                continue;
            }
            let mut key = vec![first.clone()];
            let mut score = 0u32;
            if is_range_time_name(first) {
                score += 100;
            }
            if let Some(second) = idx_cols.get(1)
                && !ineligible.contains(second)
                && second != first
            {
                key.push(second.clone());
                score += 20;
            }
            if score < 20 {
                continue;
            }
            if best.as_ref().is_none_or(|(best_score, best_key)| {
                score > *best_score || (score == *best_score && key < *best_key)
            }) {
                best = Some((score, key));
            }
        }
        best.map(|(_, k)| k).unwrap_or_default()
    }
    /// Per-table structural fingerprint so unrelated DDL elsewhere in the DB
    /// does not force this table to rebuild on restart.
    pub fn schema_fingerprint(&self) -> String {
        let mut s = format!(
            "rowid={};root={};",
            if self.has_rowid { 1 } else { 0 },
            self.rootpage
        );
        for c in &self.columns {
            s.push_str(&c.name.to_ascii_lowercase());
            s.push(':');
            s.push_str(&c.decl_type.to_ascii_uppercase());
            s.push(':');
            s.push_str(c.default_value.as_deref().unwrap_or(""));
            s.push(':');
            s.push_str(&c.pk.to_string());
            s.push(';');
        }
        if !self.collated_columns.is_empty() {
            s.push_str("collate=");
            s.push_str(&self.collated_columns.join(","));
            s.push(';');
        }
        s
    }
}

pub fn is_virtual_table_ddl(create_sql: &str) -> bool {
    let clean = strip_leading_comments(create_sql);
    let mut iter = clean.split_whitespace();
    matches!(
        (iter.next(), iter.next(), iter.next()),
        (Some(a), Some(b), Some(c))
            if a.eq_ignore_ascii_case("CREATE")
                && b.eq_ignore_ascii_case("VIRTUAL")
                && c.eq_ignore_ascii_case("TABLE")
    )
}

/// Authoritatively list virtual-table shadow tables (`type = 'shadow'` in `PRAGMA table_list`,
/// e.g. FTS5 `*_data`, `*_idx`, `*_content`, `*_docsize`, `*_config`) in `main` (lowercase).
pub fn introspect_shadow_tables(conn: &Connection) -> HashSet<String> {
    introspect_table_list_by_type(conn, "shadow")
}

/// Authoritatively list virtual tables (`type = 'virtual'` in `PRAGMA table_list`, e.g. FTS5)
/// in `main` (lowercase).
pub fn introspect_virtual_tables(conn: &Connection) -> HashSet<String> {
    introspect_table_list_by_type(conn, "virtual")
}

fn introspect_table_list_by_type(conn: &Connection, target_type: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(mut stmt) = conn.prepare("PRAGMA table_list") else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    }) else {
        return out;
    };
    for (schema, name, tbl_type) in rows.flatten() {
        if schema.eq_ignore_ascii_case("main") && tbl_type.eq_ignore_ascii_case(target_type) {
            out.insert(name.to_ascii_lowercase());
        }
    }
    out
}

/// Inspect a `CREATE TABLE` statement to find columns declaring non-BINARY `COLLATE` (e.g. `NOCASE`, `RTRIM`).
fn detect_non_binary_collated_columns(create_sql: &str, columns: &[TableColumnInfo]) -> Vec<String> {
    if !create_sql.to_ascii_uppercase().contains("COLLATE") {
        return Vec::new();
    }
    let dialect = datafusion::sql::sqlparser::dialect::SQLiteDialect {};
    if let Ok(stmts) = datafusion::sql::sqlparser::parser::Parser::parse_sql(&dialect, create_sql)
        && let Some(datafusion::sql::sqlparser::ast::Statement::CreateTable(ct)) = stmts.first()
    {
        let mut out = Vec::new();
        for col in &ct.columns {
            let has_non_binary = col.options.iter().any(|opt| {
                if let datafusion::sql::sqlparser::ast::ColumnOption::Collation(coll) = &opt.option {
                    let name = coll
                        .0
                        .last()
                        .map(|p| p.to_string().trim_matches(['"', '`', '[', ']']).to_string())
                        .unwrap_or_default();
                    !name.eq_ignore_ascii_case("BINARY")
                } else {
                    false
                }
            });
            if has_non_binary {
                out.push(col.name.value.to_ascii_lowercase());
            }
        }
        out.sort();
        out.dedup();
        return out;
    }
    // Conservative fallback if CREATE TABLE failed to parse but mentions COLLATE:
    // mark all TEXT columns collated so OLAP falls back safely to SQLite.
    columns
        .iter()
        .map(|c| c.name.to_ascii_lowercase())
        .collect()
}

pub fn introspect_user_tables(conn: &Connection) -> Result<Vec<TableSchemaInfo>> {
    let shadow_tables = introspect_shadow_tables(conn);
    let mut stmt = conn
        .prepare(
            "SELECT name, COALESCE(sql, ''), COALESCE(rootpage, 0) FROM sqlite_master \
             WHERE type = 'table' \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_rustsql_%' \
             ORDER BY name",
        )
        .map_err(map_sqlite_err)?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut tables = Vec::new();
    for item in rows {
        let (name, create_sql, rootpage) = item.map_err(map_sqlite_err)?;
        // Skip virtual tables (e.g. FTS5) and their internal shadow tables (`*_data`, `*_content`, etc.).
        if is_virtual_table_ddl(&create_sql) || shadow_tables.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let (columns, has_generated) = introspect_table_columns_xinfo(conn, &name)?;
        // Exclude tables with VIRTUAL/STORED generated columns from columnar mirroring so
        // preupdate_hook column indices and SELECT * remain 100% faithful via SQLite.
        if has_generated {
            continue;
        }
        let has_rowid = table_has_rowid(conn, &name);
        let collated_columns = detect_non_binary_collated_columns(&create_sql, &columns);
        let (indexed_columns, secondary_indexes) = introspect_table_indexes(conn, &name, &columns);
        tables.push(TableSchemaInfo {
            name,
            has_rowid,
            rootpage,
            columns,
            collated_columns,
            indexed_columns,
            secondary_indexes,
            create_sql,
        });
    }
    Ok(tables)
}

fn introspect_table_indexes(
    conn: &Connection,
    table: &str,
    columns: &[TableColumnInfo],
) -> (Vec<String>, Vec<Vec<String>>) {
    let mut cols: Vec<String> = columns
        .iter()
        .filter(|c| c.pk == 1)
        .map(|c| c.name.to_ascii_lowercase())
        .collect();
    let mut secondary_indexes: Vec<Vec<String>> = Vec::new();

    let escaped = table.replace('"', "\"\"");
    if let Ok(mut stmt) = conn.prepare(&format!("PRAGMA index_list(\"{escaped}\")"))
        && let Ok(rows) = stmt.query_map([], |row| {
            let idx_name: String = row.get(1)?;
            let origin: String = row.get(3).unwrap_or_default();
            let partial: i32 = row.get(4).unwrap_or(0);
            Ok((idx_name, origin, partial))
        })
    {
        let indexes: Vec<(String, String)> = rows
            .flatten()
            .filter(|(_, _, partial)| *partial == 0)
            .map(|(n, origin, _)| (n, origin))
            .collect();
        for (idx_name, origin) in indexes {
            let idx_esc = idx_name.replace('"', "\"\"");
            if let Ok(mut is) = conn.prepare(&format!("PRAGMA index_info(\"{idx_esc}\")"))
                && let Ok(irows) = is.query_map([], |row| {
                    let seqno: i32 = row.get(0)?;
                    let col_name: Option<String> = row.get(2)?;
                    Ok((seqno, col_name))
                })
            {
                let mut ordered: Vec<(i32, String)> = Vec::new();
                for (seqno, col_name) in irows.flatten() {
                    if let Some(name) = col_name {
                        ordered.push((seqno, name.to_ascii_lowercase()));
                    }
                }
                ordered.sort_by_key(|(seq, _)| *seq);
                if let Some((0, first)) = ordered.first() {
                    cols.push(first.clone());
                }
                // Explicit `CREATE INDEX` indexes have origin == "c".
                if origin == "c" && !ordered.is_empty() {
                    secondary_indexes.push(ordered.into_iter().map(|(_, n)| n).collect());
                }
            }
        }
    }

    cols.sort();
    cols.dedup();
    (cols, secondary_indexes)
}

fn introspect_table_columns_xinfo(
    conn: &Connection,
    table: &str,
) -> Result<(Vec<TableColumnInfo>, bool)> {
    let escaped = table.replace('"', "\"\"");
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_xinfo(\"{escaped}\")"))
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                TableColumnInfo {
                    cid: row.get(0)?,
                    name: row.get(1)?,
                    decl_type: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    not_null: row.get::<_, i32>(3)? != 0,
                    default_value: row.get(4)?,
                    pk: row.get(5)?,
                },
                row.get::<_, i32>(6)?, // hidden: 0=normal, 1=hidden, 2=virtual generated, 3=stored generated
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut cols = Vec::new();
    let mut has_generated = false;
    for r in rows {
        let (col, hidden) = r.map_err(map_sqlite_err)?;
        if hidden == 2 || hidden == 3 {
            has_generated = true;
        } else if hidden == 0 {
            cols.push(col);
        }
    }
    Ok((cols, has_generated))
}

pub fn introspect_table_columns(conn: &Connection, table: &str) -> Result<Vec<TableColumnInfo>> {
    Ok(introspect_table_columns_xinfo(conn, table)?.0)
}
