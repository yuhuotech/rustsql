use rusqlite::types::{ToSqlOutput, Value as RusqliteValue, ValueRef};
use rusqlite::{Connection, OpenFlags, ToSql};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, SqliteConfig,
};
use std::path::Path;
use std::time::Instant;

pub fn map_sqlite_err(err: rusqlite::Error) -> RustSqlError {
    match &err {
        rusqlite::Error::SqliteFailure(ffi_err, msg) => RustSqlError::Sqlite {
            code: ffi_err.extended_code,
            message: msg
                .clone()
                .unwrap_or_else(|| err.to_string()),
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

pub fn open_sqlite_conn(path: &Path, cfg: &SqliteConfig, read_only: bool) -> Result<Connection> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let conn = Connection::open_with_flags(path, flags).map_err(map_sqlite_err)?;
    apply_pragmas(&conn, cfg, read_only)?;
    Ok(conn)
}

pub fn apply_pragmas(conn: &Connection, cfg: &SqliteConfig, read_only: bool) -> Result<()> {
    let mmap_bytes = cfg.mmap_size_mb.saturating_mul(1024 * 1024);
    let cache_kb = -cfg.cache_size_kb.abs();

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
             PRAGMA wal_autocheckpoint = 4000;"
        ))
        .map_err(map_sqlite_err)?;
    }
    Ok(())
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
        conn.execute_batch(trimmed).map_err(map_sqlite_err)?;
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
            let normalized: Vec<(String, SqlParamRef<'_>)> = pairs
                .iter()
                .map(|(k, v)| {
                    let key = if k.starts_with(':') || k.starts_with('@') || k.starts_with('$') {
                        k.clone()
                    } else {
                        format!(":{k}")
                    };
                    (key, SqlParamRef(v))
                })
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
                .map(|(k, v)| {
                    let key = if k.starts_with(':') || k.starts_with('@') || k.starts_with('$') {
                        k.clone()
                    } else {
                        format!(":{k}")
                    };
                    (key, SqlParamRef(v))
                })
                .collect();
            let named_refs: Vec<(&str, &dyn ToSql)> = normalized
                .iter()
                .map(|(k, v)| (k.as_str(), v as &dyn ToSql))
                .collect();
            stmt.execute(named_refs.as_slice()).map_err(map_sqlite_err)
        }
    }
}

fn extract_row(row: &rusqlite::Row<'_>, col_count: usize) -> Result<Vec<SqlValue>> {
    let mut vals = Vec::with_capacity(col_count);
    for i in 0..col_count {
        let v = row.get_ref(i).map_err(map_sqlite_err)?;
        vals.push(rusqlite_ref_to_sql_value(v));
    }
    Ok(vals)
}

/// Detect if SQL contains multiple semicolon-separated statements outside quotes/comments.
pub fn has_multiple_statements(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut saw_semi = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }

        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b';' {
            saw_semi = true;
            i += 1;
            continue;
        }
        if saw_semi && !b.is_ascii_whitespace() {
            return true;
        }
        i += 1;
    }
    false
}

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
    pub columns: Vec<TableColumnInfo>,
    pub create_sql: String,
}

pub fn introspect_user_tables(conn: &Connection) -> Result<Vec<TableSchemaInfo>> {
    let mut stmt = conn
        .prepare(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master \
             WHERE type = 'table' \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_rustsql_%' \
             ORDER BY name",
        )
        .map_err(map_sqlite_err)?;

    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let mut tables = Vec::new();
    for item in rows {
        let (name, create_sql) = item.map_err(map_sqlite_err)?;
        // Skip virtual tables
        if create_sql
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("CREATE VIRTUAL TABLE")
        {
            continue;
        }
        let has_rowid = table_has_rowid(conn, &name);
        let columns = introspect_table_columns(conn, &name)?;
        tables.push(TableSchemaInfo {
            name,
            has_rowid,
            columns,
            create_sql,
        });
    }
    Ok(tables)
}

pub fn introspect_table_columns(conn: &Connection, table: &str) -> Result<Vec<TableColumnInfo>> {
    let escaped = table.replace('"', "\"\"");
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(TableColumnInfo {
                cid: row.get(0)?,
                name: row.get(1)?,
                decl_type: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                not_null: row.get::<_, i32>(3)? != 0,
                default_value: row.get(4)?,
                pk: row.get(5)?,
            })
        })
        .map_err(map_sqlite_err)?;

    let mut cols = Vec::new();
    for r in rows {
        cols.push(r.map_err(map_sqlite_err)?);
    }
    Ok(cols)
}
