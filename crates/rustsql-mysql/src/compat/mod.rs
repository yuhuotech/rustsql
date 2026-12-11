mod info_schema;
mod show;

use info_schema::{query_virtual_information_schema, references_information_schema_outside_literals};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::QueryBackend;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_engine::sqlite_util::{has_multiple_statements, strip_leading_comments};
use show::handle_show_command;
use std::sync::Arc;
use std::time::Instant;

pub(crate) use show::show_columns_for_table;

pub enum CompatOutcome {
    Handled(QueryResult),
    SwitchDb(String),
    PassThrough(String),
}

/// Intercept MySQL administrative / metadata / session-probe statements so Navicat, DBeaver,
/// DataGrip, `mysql` CLI, and BI tools manage RustSQL smoothly while business SQLite SQL passes through.
pub async fn intercept_mysql_compat(
    backend: &Arc<dyn QueryBackend>,
    current_db: &str,
    user: &UserConfig,
    session_id: u64,
    raw_sql: &str,
    params: &QueryParams,
) -> Result<CompatOutcome> {
    let mgr = backend.local_manager();
    let start = Instant::now();
    let trimmed = raw_sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }

    // Never intercept multi-statement scripts via single-statement compat shortcuts
    if has_multiple_statements(trimmed) {
        return Ok(CompatOutcome::PassThrough(raw_sql.to_string()));
    }

    // Handle a standalone MySQL conditional comment `/*!40101 ... */` ONLY when the entire
    // statement is a single comment block (never swallow trailing SQL like `/*!40101*/ INSERT ...`).
    if is_single_conditional_comment(trimmed) {
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }

    let clean = strip_leading_comments(trimmed)
        .trim()
        .trim_end_matches(';')
        .trim();
    if clean.is_empty() {
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }
    let upper = clean.to_ascii_uppercase();

    // 1. Virtual `information_schema` queries (supports both plain and parameterized SELECTs!)
    //    Strictly gated to single read-only queries referencing `information_schema.` outside
    //    quotes/comments, and executed on a locked-down read-only in-memory SQLite connection.
    if references_information_schema_outside_literals(clean)
        && classify_sql_access(clean) == SqlAccess::ReadOnly
    {
        backend.sync_read(session_id, raw_sql).await?;
        let mgr_c = Arc::clone(mgr);
        let user_c = user.clone();
        let sql_owned = clean.to_string();
        let params_owned = params.clone();
        let res = tokio::task::spawn_blocking(move || {
            query_virtual_information_schema(&mgr_c, &user_c, &sql_owned, &params_owned)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("information_schema task error: {e}")))??;
        return Ok(CompatOutcome::Handled(res));
    }

    // Remaining session/admin intercepts apply only to unparameterized statements
    if !params.is_empty() {
        return Ok(CompatOutcome::PassThrough(raw_sql.to_string()));
    }

    // 2. USE <db>
    if let Some(rest) = strip_prefix_ci(clean, "USE ") {
        let db = unquote_ident(rest.trim());
        return Ok(CompatOutcome::SwitchDb(db));
    }

    // 3. SET ... (MySQL session variables from drivers/GUIs; explicitly translate `SET autocommit = 0`)
    if upper.starts_with("SET ") {
        let compact: String = upper.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == "SETAUTOCOMMIT=0"
            || compact == "SETSESSIONAUTOCOMMIT=0"
            || compact == "SET@@AUTOCOMMIT=0"
            || compact == "SET@@SESSION.AUTOCOMMIT=0"
        {
            return Ok(CompatOutcome::PassThrough("BEGIN".to_string()));
        }
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }

    // 4. Common MySQL driver handshake & session probe SELECTs (SELECT @@..., SELECT DATABASE(), etc.)
    if upper.starts_with("SELECT ")
        && (upper.contains("@@")
            || upper.contains("DATABASE()")
            || upper.contains("USER()")
            || upper.contains("VERSION()")
            || upper.contains("CONNECTION_ID()"))
        && !upper.contains(" FROM ")
        && let Some(res) =
            eval_mysql_probe_select(clean, current_db, &user.username, session_id, start)
    {
        return Ok(CompatOutcome::Handled(res));
    }

    // 5. SHOW ... commands
    if upper.starts_with("SHOW ") {
        // Keep `SHOW RUSTSQL ...` passing through to RustSQL engine's native admin handler
        if upper.starts_with("SHOW RUSTSQL") {
            return Ok(CompatOutcome::PassThrough(raw_sql.to_string()));
        }
        backend.sync_read(session_id, raw_sql).await?;
        return handle_show_command(mgr, current_db, user, clean, &upper, start).await;
    }

    // 6. DESCRIBE / DESC [db.]<table>
    if upper.starts_with("DESCRIBE ") || upper.starts_with("DESC ") {
        backend.sync_read(session_id, raw_sql).await?;
        let target = clean.split_whitespace().nth(1).unwrap_or("");
        let (tbl, target_db) = parse_qualified_table(target, current_db);
        let res = show_columns_for_table(mgr, &target_db, user, &tbl, false, start).await?;
        return Ok(CompatOutcome::Handled(res));
    }

    // 7. Rewrite single-statement `START TRANSACTION [options]` -> `BEGIN` for SQLite compatibility
    if upper == "START TRANSACTION" || upper.starts_with("START TRANSACTION ") {
        return Ok(CompatOutcome::PassThrough("BEGIN".to_string()));
    }

    Ok(CompatOutcome::PassThrough(raw_sql.to_string()))
}

fn is_single_conditional_comment(s: &str) -> bool {
    if !s.starts_with("/*!") {
        return false;
    }
    match s.find("*/") {
        Some(end_idx) => end_idx + 2 == s.len(),
        None => false,
    }
}

pub(super) fn ok_exec(start: Instant) -> QueryResult {
    QueryResult::Exec {
        rows_affected: 0,
        last_insert_rowid: 0,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}

pub(super) fn check_db_access(user: &UserConfig, db_name: &str) -> Result<()> {
    if !user.can_access_db(db_name) {
        return Err(RustSqlError::Permission(format!(
            "user '{}' cannot access database '{db_name}'",
            user.username
        )));
    }
    Ok(())
}

fn eval_mysql_probe_select(
    sql: &str,
    current_db: &str,
    username: &str,
    session_id: u64,
    start: Instant,
) -> Option<QueryResult> {
    let body = sql.trim()[6..].trim(); // after "SELECT"
    let items = split_top_level_commas(body);
    let mut columns = Vec::with_capacity(items.len());
    let mut row = Vec::with_capacity(items.len());

    for item in items {
        let (expr_raw, alias) = split_alias(&item);
        let expr_clean = expr_raw.trim();
        let expr_up = expr_clean.to_ascii_uppercase();
        let col_name = alias.unwrap_or_else(|| expr_clean.to_string());

        let val = match expr_up.as_str() {
            "@@VERSION" | "@@GLOBAL.VERSION" | "@@SESSION.VERSION" | "VERSION()" => {
                SqlValue::Text(concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION")).to_string())
            }
            "@@VERSION_COMMENT" => SqlValue::Text("RustSQL (SQLite + DataFusion OLAP)".to_string()),
            "@@MAX_ALLOWED_PACKET" | "@@GLOBAL.MAX_ALLOWED_PACKET" => SqlValue::Integer(67_108_864),
            "@@TRANSACTION_ISOLATION"
            | "@@SESSION.TRANSACTION_ISOLATION"
            | "@@TX_ISOLATION"
            | "@@SESSION.TX_ISOLATION" => SqlValue::Text("SERIALIZABLE".to_string()),
            "@@TRANSACTION_READ_ONLY" | "@@TX_READ_ONLY" | "@@SESSION.TRANSACTION_READ_ONLY" => {
                SqlValue::Integer(0)
            }
            "@@AUTOCOMMIT" | "@@SESSION.AUTOCOMMIT" => SqlValue::Integer(1),
            "@@AUTO_INCREMENT_INCREMENT" | "@@SESSION.AUTO_INCREMENT_INCREMENT" => {
                SqlValue::Integer(1)
            }
            "@@LOWER_CASE_TABLE_NAMES" => SqlValue::Integer(1),
            "@@SQL_MODE" | "@@SESSION.SQL_MODE" | "@@GLOBAL.SQL_MODE" => {
                SqlValue::Text("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION".to_string())
            }
            "@@CHARACTER_SET_CLIENT"
            | "@@CHARACTER_SET_CONNECTION"
            | "@@CHARACTER_SET_RESULTS"
            | "@@CHARACTER_SET_SERVER" => SqlValue::Text("utf8mb4".to_string()),
            "@@COLLATION_CONNECTION" | "@@COLLATION_SERVER" => {
                SqlValue::Text("utf8mb4_general_ci".to_string())
            }
            "@@TIME_ZONE" | "@@SYSTEM_TIME_ZONE" => SqlValue::Text("UTC".to_string()),
            "@@INTERACTIVE_TIMEOUT" | "@@WAIT_TIMEOUT" => SqlValue::Integer(28800),
            "@@NET_WRITE_TIMEOUT" | "@@NET_READ_TIMEOUT" => SqlValue::Integer(60),
            "@@INIT_CONNECT" => SqlValue::Text(String::new()),
            "@@LICENSE" => SqlValue::Text("Apache-2.0".to_string()),
            "DATABASE()" | "SCHEMA()" => SqlValue::Text(current_db.to_string()),
            "USER()" | "CURRENT_USER()" | "SESSION_USER()" => {
                SqlValue::Text(format!("{username}@%"))
            }
            "CONNECTION_ID()" => SqlValue::Integer(session_id as i64),
            _ => {
                if expr_up.starts_with("@@") {
                    SqlValue::Text(String::new())
                } else {
                    return None;
                }
            }
        };
        columns.push(ColumnMeta::new(col_name, "TEXT"));
        row.push(val);
    }

    Some(QueryResult::Rows {
        columns,
        rows: vec![row],
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    // Compare raw bytes first so slicing never panics on multi-byte UTF-8 boundaries (e.g. `-- 中文`)
    let sb = s.as_bytes();
    let pb = prefix.as_bytes();
    if sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb) {
        Some(&s[pb.len()..])
    } else {
        None
    }
}

pub(super) fn split_ci_once<'a>(s: &'a str, pat: &str) -> Option<(&'a str, &'a str)> {
    let sb = s.as_bytes();
    let pb = pat.as_bytes();
    if pb.is_empty() || sb.len() < pb.len() {
        return None;
    }
    for i in 0..=(sb.len() - pb.len()) {
        if sb[i..i + pb.len()].eq_ignore_ascii_case(pb)
            && s.is_char_boundary(i)
            && s.is_char_boundary(i + pb.len())
        {
            return Some((&s[..i], &s[i + pb.len()..]));
        }
    }
    None
}

pub(super) fn unquote_ident(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '`' || c == '"' || c == '[' || c == ']')
        .to_string()
}

pub(super) fn extract_from_db(sql: &str) -> Option<String> {
    let (_, after) = split_ci_once(sql, " FROM ").or_else(|| split_ci_once(sql, " IN "))?;
    let tok = after.split_whitespace().next()?;
    Some(unquote_ident(tok))
}

pub(super) fn parse_table_and_opt_db(after_from: &str, default_db: &str) -> (String, String) {
    let tokens: Vec<&str> = after_from.split_whitespace().collect();
    if tokens.is_empty() {
        return (String::new(), default_db.to_string());
    }
    let (tbl, mut db) = parse_qualified_table(tokens[0], default_db);
    if tokens.len() >= 3
        && (tokens[1].eq_ignore_ascii_case("FROM") || tokens[1].eq_ignore_ascii_case("IN"))
    {
        db = unquote_ident(tokens[2]);
    }
    (tbl, db)
}

pub(super) fn parse_qualified_table(raw: &str, default_db: &str) -> (String, String) {
    if let Some((db, tbl)) = raw.split_once('.') {
        (unquote_ident(tbl), unquote_ident(db))
    } else {
        (unquote_ident(raw), default_db.to_string())
    }
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_single = false;
    for c in s.chars() {
        match c {
            '\'' => {
                in_single = !in_single;
                cur.push(c);
            }
            '(' if !in_single => {
                depth += 1;
                cur.push(c);
            }
            ')' if !in_single => {
                depth -= 1;
                cur.push(c);
            }
            ',' if !in_single && depth == 0 => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn split_alias(item: &str) -> (String, Option<String>) {
    if let Some((left, right)) = split_ci_once(item, " AS ") {
        (left.trim().to_string(), Some(unquote_ident(right)))
    } else {
        (item.trim().to_string(), None)
    }
}
