mod ddl;
mod dialect;
mod info_schema;
mod show;

use chrono::Utc;
use ddl::{DdlRewriteResult, normalize_mysql_ddl_and_upsert};
use dialect::{rewrite_mysql_dialect_sql, rewrite_mysql_dialect_sql_for_federated};
use info_schema::{
    prepare_virtual_info_schema_stmt as prepare_is_stmt, query_virtual_information_schema,
    references_information_schema_outside_literals,
};
use rand::RngCore;
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::{DatabaseManager, QueryBackend};
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_engine::sqlite_util::{has_multiple_statements, strip_leading_comments};
use show::handle_show_command;
use std::sync::Arc;
use std::time::Instant;

pub(crate) use dialect::{normalize_mysql_hash_comments, split_mysql_statements};
pub(crate) use show::show_columns_for_table;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SessionMetrics {
    pub last_insert_id: i64,
    pub last_rows_affected: i64,
    pub last_found_rows: u64,
}

pub enum CompatOutcome {
    Handled(QueryResult),
    SwitchDb(String),
    PassThrough(String),
}

pub(crate) enum MysqlExecPlan {
    /// One or more normalized SQLite statements targeting `target_db`.
    Statements {
        target_db: String,
        statements: Vec<String>,
    },
    /// Pure MySQL storage-engine metadata `ALTER TABLE` no-op (caller checks write privilege & table existence).
    NoOpAlterTable {
        target_db: String,
        table: String,
    },
}

/// Resolve `<db>.<table>` qualification, apply MySQL lexical dialect rewrites, and normalize
/// MySQL DDL / `INSERT ... ON DUPLICATE KEY UPDATE` into executable SQLite statement(s).
pub(crate) async fn prepare_mysql_exec_plan(
    mgr: &DatabaseManager,
    current_db: &str,
    sql: &str,
) -> Result<MysqlExecPlan> {
    let sql_norm = dialect::normalize_mysql_hash_comments(sql);
    // Preserve security governance DDL (`GRANT ... ON db.tbl`, `CREATE ROW/COLUMN POLICY ...`)
    // verbatim without stripping `db.` qualifiers or applying MySQL DDL normalization.
    if rustsql_engine::security::admin::is_security_admin_sql(&sql_norm)
        || rustsql_engine::security::admin::is_self_password_change_sql(&sql_norm)
        || rustsql_engine::federated::is_federated_sql(&sql_norm)
    {
        return Ok(MysqlExecPlan::Statements {
            target_db: current_db.to_string(),
            statements: vec![sql_norm.into_owned()],
        });
    }
    let (target_db, dialect_sql) = rewrite_db_qualified_sql(mgr, current_db, &sql_norm)?;
    match normalize_mysql_ddl_and_upsert(mgr, &target_db, &dialect_sql).await? {
        DdlRewriteResult::Statements(statements) => Ok(MysqlExecPlan::Statements {
            target_db,
            statements,
        }),
        DdlRewriteResult::NoOpAlterTable { table } => {
            Ok(MysqlExecPlan::NoOpAlterTable { target_db, table })
        }
        DdlRewriteResult::PassThrough => Ok(MysqlExecPlan::Statements {
            target_db,
            statements: vec![dialect_sql],
        }),
    }
}

pub(crate) fn substitute_session_functions(
    sql: &str,
    current_db: &str,
    username: &str,
    auth_user: &str,
    session_id: u64,
    metrics: SessionMetrics,
) -> String {
    let norm = dialect::normalize_mysql_hash_comments(sql);
    dialect::substitute_mysql_session_funcs(
        &norm,
        current_db,
        username,
        auth_user,
        session_id,
        metrics.last_insert_id,
        metrics.last_rows_affected,
        metrics.last_found_rows,
    )
}

/// Returns `true` if `raw_sql` is a single read-only query targeting the virtual `information_schema`
/// (either explicitly via `information_schema.<tbl>` or implicitly while `current_db` is `information_schema`).
pub(crate) fn is_virtual_info_schema_query(current_db: &str, raw_sql: &str) -> bool {
    let norm = dialect::normalize_mysql_hash_comments(raw_sql);
    let trimmed = norm.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() || has_multiple_statements(trimmed) || is_single_conditional_comment(trimmed)
    {
        return false;
    }
    let clean = strip_leading_comments(trimmed)
        .trim()
        .trim_end_matches(';')
        .trim();
    if clean.is_empty() || classify_sql_access(clean) != SqlAccess::ReadOnly {
        return false;
    }
    if references_information_schema_outside_literals(clean) {
        return true;
    }
    if current_db.eq_ignore_ascii_case("information_schema") {
        let upper_norm = normalize_upper_outside_quotes(clean);
        return upper_norm.starts_with("SELECT ") && !is_mysql_probe_select(&upper_norm);
    }
    false
}

pub(crate) fn prepare_virtual_info_schema_stmt(
    current_db: &str,
    username: &str,
    raw_sql: &str,
) -> Result<(u32, Vec<ColumnMeta>)> {
    let norm = dialect::normalize_mysql_hash_comments(raw_sql);
    let clean = strip_leading_comments(norm.trim().trim_end_matches(';').trim())
        .trim()
        .trim_end_matches(';')
        .trim();
    prepare_is_stmt(current_db, username, clean)
}

/// Resolve and strip MySQL `<db>.<table>` / `<db>.<table>.<col|*>` qualifiers targeting a single
/// managed database so Navicat / DBeaver / DataGrip queries like
/// ``SELECT * FROM `audit`.`_schema_migrations` LIMIT 0, 1000`` run cleanly on SQLite & OLAP.
///
/// Returns `(target_db, rewritten_sql)`. Leaves table aliases that happen to share a database name
/// (e.g. `SELECT audit.id FROM my_tbl AS audit`) untouched, and rejects queries spanning >1 database.
pub(crate) fn rewrite_db_qualified_sql(
    mgr: &DatabaseManager,
    current_db: &str,
    sql: &str,
) -> Result<(String, String)> {
    let known_dbs: std::collections::HashMap<String, String> = mgr
        .list_databases()
        .into_iter()
        .filter(|d| {
            !d.eq_ignore_ascii_case("main")
                && !d.eq_ignore_ascii_case("temp")
                && !d.eq_ignore_ascii_case("information_schema")
        })
        .map(|d| (d.to_ascii_lowercase(), d))
        .collect();
    if known_dbs.is_empty() {
        return Ok((current_db.to_string(), sql.to_string()));
    }

    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut referenced_dbs: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut expect_table = false;
    let mut in_from_depths: Vec<usize> = Vec::new();

    while i < n {
        let b = bytes[i];

        // Skip whitespace verbatim
        if b.is_ascii_whitespace() {
            out.push(b as char);
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push_str(&sql[start..i]);
            continue;
        }
        // Single-quoted string literal (respects both SQL `''` and MySQL `\'` escapes)
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&sql[start..i]);
            expect_table = false;
            continue;
        }

        // Parentheses & commas
        if b == b'(' {
            paren_depth += 1;
            expect_table = false;
            out.push('(');
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            while in_from_depths.last().is_some_and(|&d| paren_depth < d) {
                in_from_depths.pop();
            }
            expect_table = false;
            out.push(')');
            i += 1;
            continue;
        }
        if b == b',' {
            if in_from_depths.last() == Some(&paren_depth) {
                expect_table = true;
            }
            out.push(',');
            i += 1;
            continue;
        }
        if b == b';' {
            expect_table = false;
            in_from_depths.clear();
            out.push(';');
            i += 1;
            continue;
        }

        // Identifier or keyword (quoted or unquoted)
        if let Some((ident1_name, end1, is_quoted1)) = parse_sql_ident(sql, i) {
            // Check if followed by `.` + ident2 (qualified reference)
            let after1 = skip_ws(bytes, end1);
            if after1 < n && bytes[after1] == b'.' {
                let start2 = skip_ws(bytes, after1 + 1);
                if let Some((_ident2_name, end2, _)) = parse_sql_ident(sql, start2)
                    && let Some(canon_db) = known_dbs.get(&ident1_name.to_ascii_lowercase())
                {
                    let after2 = skip_ws(bytes, end2);
                    let is_three_part = after2 < n
                        && bytes[after2] == b'.'
                        && {
                            let start3 = skip_ws(bytes, after2 + 1);
                            start3 < n
                                && (bytes[start3] == b'*'
                                    || parse_sql_ident(sql, start3).is_some())
                        };
                    if expect_table || is_three_part {
                        if !referenced_dbs.iter().any(|d| d == canon_db) {
                            referenced_dbs.push(canon_db.clone());
                        }
                        // Strip `<db>.` and resume right at `<table_ident>`
                        expect_table = false;
                        i = start2;
                        continue;
                    }
                }
            }

            // Update clause state for unquoted SQL keywords
            if !is_quoted1 {
                let kw = ident1_name.to_ascii_uppercase();
                match kw.as_str() {
                    "FROM" => {
                        expect_table = true;
                        if in_from_depths.last() != Some(&paren_depth) {
                            in_from_depths.push(paren_depth);
                        }
                    }
                    "JOIN" | "STRAIGHT_JOIN" => {
                        expect_table = true;
                    }
                    "INTO" | "UPDATE" | "TABLE" | "VIEW" | "TRUNCATE" | "REFERENCES" => {
                        expect_table = true;
                        if kw != "REFERENCES" && in_from_depths.last() == Some(&paren_depth) {
                            in_from_depths.pop();
                        }
                    }
                    "ON" => {
                        expect_table = in_from_depths.last() != Some(&paren_depth);
                    }
                    "IF" | "NOT" | "EXISTS" | "OR" | "ROLLBACK" | "ABORT" | "REPLACE"
                    | "FAIL" | "IGNORE" | "ONLY" | "TEMP" | "TEMPORARY" | "LOW_PRIORITY"
                    | "QUICK" if expect_table => {}
                    "WHERE" | "GROUP" | "HAVING" | "ORDER" | "LIMIT" | "UNION" | "EXCEPT"
                    | "INTERSECT" | "SET" | "VALUES" | "SELECT" | "RETURNING" | "WINDOW" => {
                        expect_table = false;
                        if in_from_depths.last() == Some(&paren_depth) {
                            in_from_depths.pop();
                        }
                    }
                    _ => {
                        expect_table = false;
                    }
                }
            } else {
                expect_table = false;
            }

            out.push_str(&sql[i..end1]);
            i = end1;
            continue;
        }

        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    let (target_db, rewritten) = match referenced_dbs.len() {
        0 => (current_db.to_string(), sql),
        1 => (referenced_dbs.into_iter().next().unwrap(), out.as_str()),
        _ => {
            return Err(RustSqlError::Protocol(format!(
                "cross-database SQL referencing multiple databases ({}) is not supported in a single statement",
                referenced_dbs.join(", ")
            )));
        }
    };
    let dialect_sql = if mgr.get_federated_db(&target_db).is_ok() {
        rewrite_mysql_dialect_sql_for_federated(rewritten)
    } else {
        rewrite_mysql_dialect_sql(rewritten)
    };
    Ok((target_db, dialect_sql))
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Skip the first two whitespace-separated SQL keywords (e.g. `RENAME   \t TABLE `) safely
/// without slicing by a hardcoded byte offset.
fn strip_leading_two_keywords(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = skip_ws(bytes, 0);
    for _ in 0..2 {
        let start = i;
        while i < n && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == start {
            return None;
        }
        i = skip_ws(bytes, i);
    }
    Some(&s[i..])
}

/// Parse an identifier (backtick, double-quoted, bracket-quoted, or unquoted ASCII) at `start`.
/// Returns `(unquoted_name, end_byte_idx, is_quoted)`.
fn parse_sql_ident(sql: &str, start: usize) -> Option<(String, usize, bool)> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    if start >= n {
        return None;
    }
    match bytes[start] {
        b'`' | b'"' => {
            let q = bytes[start];
            let mut i = start + 1;
            let mut name = String::new();
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        name.push(q as char);
                        i += 2;
                        continue;
                    }
                    return Some((name, i + 1, true));
                }
                let ch = sql[i..].chars().next()?;
                name.push(ch);
                i += ch.len_utf8();
            }
            None
        }
        b'[' => {
            let end = sql[start + 1..].find(']')?;
            let name = sql[start + 1..start + 1 + end].to_string();
            Some((name, start + 1 + end + 1, true))
        }
        b if b.is_ascii_alphabetic() || b == b'_' => {
            let mut i = start + 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            Some((sql[start..i].to_string(), i, false))
        }
        _ => None,
    }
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
    intercept_mysql_compat_with_metrics(
        backend,
        current_db,
        user,
        &user.username,
        session_id,
        raw_sql,
        params,
        SessionMetrics::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn intercept_mysql_compat_with_metrics(
    backend: &Arc<dyn QueryBackend>,
    current_db: &str,
    user: &UserConfig,
    auth_user: &str,
    session_id: u64,
    raw_sql: &str,
    params: &QueryParams,
    metrics: SessionMetrics,
) -> Result<CompatOutcome> {
    let norm_owned = dialect::normalize_mysql_hash_comments(raw_sql);
    let raw_sql = norm_owned.as_ref();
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
    let upper = normalize_upper_outside_quotes(clean);

    // 0. Never swallow RustSQL security governance DDL (`SET USER ATTRIBUTE`, `CREATE/DROP USER`,
    //    `GRANT/REVOKE`, `SHOW RUSTSQL USERS/ROLES/GRANTS/POLICIES`) or `SET SESSION AUTHORIZATION`.
    if rustsql_engine::security::admin::is_security_admin_sql(clean)
        || rustsql_engine::security::admin::is_self_password_change_sql(clean)
        || rustsql_engine::security::admin::parse_session_auth_command(clean).is_some()
        || rustsql_engine::federated::is_federated_sql(clean)
    {
        return Ok(CompatOutcome::PassThrough(raw_sql.to_string()));
    }

    // 1. Virtual `information_schema` queries (supports both plain and parameterized SELECTs!)
    //    Strictly gated to single read-only queries referencing `information_schema.` outside
    //    quotes/comments (or read-only SELECTs while `USE information_schema` is active),
    //    and executed on a locked-down read-only in-memory SQLite connection.
    let explicit_info_schema = references_information_schema_outside_literals(clean);
    let implicit_info_schema = current_db.eq_ignore_ascii_case("information_schema")
        && upper.starts_with("SELECT ")
        && !is_mysql_probe_select(&upper);
    if (explicit_info_schema || implicit_info_schema)
        && classify_sql_access(clean) == SqlAccess::ReadOnly
    {
        backend.sync_read(session_id, raw_sql).await?;
        let mgr_c = Arc::clone(mgr);
        let db_owned = current_db.to_string();
        let user_c = user.clone();
        let auth_owned = auth_user.to_string();
        let sql_owned = clean.to_string();
        let params_owned = params.clone();
        let res = tokio::task::spawn_blocking(move || {
            query_virtual_information_schema(
                &mgr_c,
                &db_owned,
                &user_c,
                &auth_owned,
                &sql_owned,
                &params_owned,
            )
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
    if upper.starts_with("USE ") {
        let target = clean.split_whitespace().nth(1).unwrap_or("");
        let db = unquote_ident(target);
        return Ok(CompatOutcome::SwitchDb(db));
    }

    // 3. SET ... (MySQL session variables from drivers/GUIs; handle autocommit=0/1)
    if upper.starts_with("SET ") {
        let compact: String = upper.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == "SETAUTOCOMMIT=0"
            || compact == "SETSESSIONAUTOCOMMIT=0"
            || compact == "SET@@AUTOCOMMIT=0"
            || compact == "SET@@SESSION.AUTOCOMMIT=0"
        {
            return Ok(CompatOutcome::PassThrough("BEGIN".to_string()));
        }
        if (compact == "SETAUTOCOMMIT=1"
            || compact == "SETSESSIONAUTOCOMMIT=1"
            || compact == "SET@@AUTOCOMMIT=1"
            || compact == "SET@@SESSION.AUTOCOMMIT=1")
            && backend.is_session_in_tx(current_db, session_id)
        {
            return Ok(CompatOutcome::PassThrough("COMMIT".to_string()));
        }
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }

    // 4. Common MySQL driver handshake & session probe SELECTs (SELECT @@..., SELECT DATABASE(), etc.)
    if is_mysql_probe_select(&upper)
        && let Some(res) = eval_mysql_probe_select(
            clean,
            current_db,
            &user.username,
            auth_user,
            session_id,
            metrics,
            start,
        )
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
        return handle_show_command(mgr, current_db, user, clean, start).await;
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

    // 8. MySQL dump / admin compatibility commands (`LOCK TABLES`, `UNLOCK TABLES`, `FLUSH`,
    //    `CHECK`/`REPAIR`/`ANALYZE TABLE`, `ALTER DATABASE`, `TRUNCATE TABLE`, `RENAME TABLE`)
    if upper.starts_with("LOCK TABLES ")
        || upper == "UNLOCK TABLES"
        || upper.starts_with("LOCK TABLE ")
    {
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }
    if upper.starts_with("FLUSH ") {
        if upper.contains("PRIVILEGES") && !user.role.can_write() {
            return Err(RustSqlError::Permission(format!(
                "user '{}' has read-only privileges",
                user.username
            )));
        }
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }
    if upper.starts_with("ALTER DATABASE ") || upper.starts_with("ALTER SCHEMA ") {
        // Only treat standard MySQL charset/collation/encryption/read-only metadata options as
        // compatibility no-ops; misspelled federated DDL (e.g. `ALTER DATABASE dw ADD_TABLE ...`)
        // must fail fast instead of returning a silent fake OK.
        let mut parts = clean.split_whitespace();
        let _ = parts.next(); // ALTER
        let _ = parts.next(); // DATABASE/SCHEMA
        let target = parts.next().unwrap_or("");
        let rest_upper = parts.collect::<Vec<_>>().join(" ").to_ascii_uppercase();
        let is_mysql_charset_noop = rest_upper.starts_with("DEFAULT ")
            || rest_upper.starts_with("CHARACTER ")
            || rest_upper.starts_with("CHARSET")
            || rest_upper.starts_with("COLLATE")
            || rest_upper.starts_with("ENCRYPTION")
            || rest_upper.starts_with("READ ");
        if !is_mysql_charset_noop {
            return Err(RustSqlError::Protocol(format!(
                "unsupported ALTER DATABASE syntax near '{rest_upper}': expected SET (...), ADD TABLE, ALTER TABLE, DROP TABLE, or CHARACTER SET"
            )));
        }
        let db = unquote_ident(target);
        if !user.role.is_admin() || check_db_access_with_mgr(mgr, user, &db).is_err() {
            return Err(RustSqlError::Permission(format!(
                "user '{}' requires admin privilege for database '{db}'",
                user.username
            )));
        }
        let _ = mgr.get_db(&db)?;
        return Ok(CompatOutcome::Handled(ok_exec(start)));
    }
    if upper.starts_with("CHECK TABLE ")
        || upper.starts_with("REPAIR TABLE ")
        || upper.starts_with("ANALYZE TABLE ")
    {
        let op = if upper.starts_with("CHECK ") {
            "check"
        } else if upper.starts_with("REPAIR ") {
            "repair"
        } else {
            "analyze"
        };
        if op != "check" && !user.role.can_write() {
            return Err(RustSqlError::Permission(format!(
                "user '{}' has read-only privileges",
                user.username
            )));
        }
        let target = clean.split_whitespace().nth(2).unwrap_or("");
        let (tbl, target_db) = parse_qualified_table(target, current_db);
        check_db_access_with_mgr(mgr, user, &target_db)?;
        let snap = mgr.security().snapshot();
        if snap.user(&user.username).is_some()
            && !snap.has_table_privilege(
                &user.username,
                &target_db,
                &tbl,
                rustsql_engine::security::PRIV_SELECT,
            )
        {
            return Err(RustSqlError::Permission(format!(
                "permission denied: user '{}' lacks SELECT privilege on '{target_db}.{tbl}'",
                user.username
            )));
        }
        let _ = mgr.get_db(&target_db)?;
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Table", "TEXT"),
                ColumnMeta::new("Op", "TEXT"),
                ColumnMeta::new("Msg_type", "TEXT"),
                ColumnMeta::new("Msg_text", "TEXT"),
            ],
            rows: vec![vec![
                SqlValue::Text(format!("{target_db}.{tbl}")),
                SqlValue::Text(op.into()),
                SqlValue::Text("status".into()),
                SqlValue::Text("OK".into()),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }
    if upper.starts_with("TRUNCATE ") {
        let tokens: Vec<&str> = clean.split_whitespace().collect();
        let target_tok = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("TABLE") {
            tokens[2]
        } else if tokens.len() >= 2 {
            tokens[1]
        } else {
            ""
        };
        if !target_tok.is_empty() {
            return Ok(CompatOutcome::PassThrough(format!("DELETE FROM {target_tok}")));
        }
    }
    if upper.starts_with("RENAME TABLE ")
        && let Some(rest) = strip_leading_two_keywords(clean)
        && !rest.contains(',')
        && let Some((lhs, rhs)) = split_ci_once(rest, " TO ")
    {
        let (old_tbl, old_db) = parse_qualified_table(lhs.trim(), current_db);
        let (new_tbl, new_db) = parse_qualified_table(rhs.trim(), &old_db);
        if old_db.eq_ignore_ascii_case(&new_db) && !old_tbl.is_empty() && !new_tbl.is_empty() {
            let old_db_q = old_db.replace('`', "``");
            let old_q = old_tbl.replace('`', "``");
            let new_q = new_tbl.replace('`', "``");
            return Ok(CompatOutcome::PassThrough(format!(
                "ALTER TABLE `{old_db_q}`.`{old_q}` RENAME TO `{new_q}`"
            )));
        }
    }

    if current_db.eq_ignore_ascii_case("information_schema") {
        return Err(RustSqlError::Permission(
            "database 'information_schema' is read-only".to_string(),
        ));
    }

    Ok(CompatOutcome::PassThrough(raw_sql.to_string()))
}

fn is_mysql_probe_select(upper_norm: &str) -> bool {
    let has_non_dual_from = upper_norm.contains(" FROM ")
        && !(upper_norm.ends_with(" FROM DUAL") || upper_norm.contains(" FROM DUAL LIMIT "));
    upper_norm.starts_with("SELECT ")
        && (upper_norm.contains("@@")
            || upper_norm.contains("DATABASE()")
            || upper_norm.contains("SCHEMA()")
            || upper_norm.contains("USER()")
            || upper_norm.contains("VERSION()")
            || upper_norm.contains("CONNECTION_ID()")
            || upper_norm.contains("LAST_INSERT_ID()")
            || upper_norm.contains("ROW_COUNT()")
            || upper_norm.contains("FOUND_ROWS()")
            || upper_norm.contains("NOW()")
            || upper_norm.contains("SYSDATE()")
            || upper_norm.contains("CURDATE()")
            || upper_norm.contains("CURRENT_DATE()")
            || upper_norm.contains("CURTIME()")
            || upper_norm.contains("CURRENT_TIME()")
            || upper_norm.contains("UNIX_TIMESTAMP()")
            || upper_norm.contains("UUID()"))
        && !has_non_dual_from
}

/// Uppercase ASCII text and collapse runs of ASCII whitespace into a single space outside
/// single-quoted literals so multi-line or tab-indented MySQL commands match consistently.
pub(super) fn normalize_upper_outside_quotes(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut in_single = false;
    let mut prev_ws = false;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            out.push(c);
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    out.push(chars.next().unwrap());
                } else {
                    in_single = false;
                }
            }
            prev_ws = false;
            continue;
        }
        if c == '\'' {
            in_single = true;
            prev_ws = false;
            out.push(c);
            continue;
        }
        if c.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(c.to_ascii_uppercase());
            prev_ws = false;
        }
    }
    out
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

pub(super) fn check_db_access_with_mgr(
    mgr: &DatabaseManager,
    user: &UserConfig,
    db_name: &str,
) -> Result<()> {
    let snap = mgr.security().snapshot();
    let allowed = if snap.user(&user.username).is_some() {
        snap.can_access_db(&user.username, db_name)
    } else {
        user.can_access_db(db_name)
    };
    if !allowed {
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
    auth_user: &str,
    session_id: u64,
    metrics: SessionMetrics,
    start: Instant,
) -> Option<QueryResult> {
    let body_raw = sql.trim()[6..].trim(); // after "SELECT"
    // Strip optional trailing `LIMIT <n>` and `FROM DUAL`
    let body_no_limit = strip_trailing_limit(body_raw);
    let body = if body_no_limit.len() >= 10
        && body_no_limit.as_bytes()[body_no_limit.len() - 10..].eq_ignore_ascii_case(b" FROM DUAL")
    {
        body_no_limit[..body_no_limit.len() - 10].trim_end()
    } else {
        body_no_limit
    };
    let items = split_top_level_commas(body);
    let mut columns = Vec::with_capacity(items.len());
    let mut row = Vec::with_capacity(items.len());

    for item in items {
        let (expr_raw, alias) = split_alias(&item);
        let expr_clean = expr_raw.trim();
        let expr_up = expr_clean.to_ascii_uppercase();
        let col_name = alias.unwrap_or_else(|| expr_clean.to_string());

        let val = if let Some(var_rest) = expr_up.strip_prefix("@@") {
            let var_name = var_rest
                .strip_prefix("GLOBAL.")
                .or_else(|| var_rest.strip_prefix("SESSION."))
                .or_else(|| var_rest.strip_prefix("LOCAL."))
                .unwrap_or(var_rest);
            match var_name {
                "VERSION" => SqlValue::Text(
                    concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION")).to_string(),
                ),
                "VERSION_COMMENT" => SqlValue::Text("RustSQL (SQLite + DataFusion OLAP)".into()),
                "VERSION_COMPILE_OS" => SqlValue::Text(std::env::consts::OS.to_string()),
                "VERSION_COMPILE_MACHINE" => SqlValue::Text(std::env::consts::ARCH.to_string()),
                "MAX_ALLOWED_PACKET" => SqlValue::Integer(67_108_864),
                "MAX_CONNECTIONS" => SqlValue::Integer(2000),
                "GROUP_CONCAT_MAX_LEN" => SqlValue::Integer(1_048_576),
                "FT_MIN_WORD_LEN" => SqlValue::Integer(4),
                "PORT" => SqlValue::Integer(3307),
                "SERVER_ID" => SqlValue::Integer(1),
                "HOSTNAME" => SqlValue::Text("rustsql".into()),
                "TRANSACTION_ISOLATION" | "TX_ISOLATION" => SqlValue::Text("SERIALIZABLE".into()),
                "TRANSACTION_READ_ONLY" | "TX_READ_ONLY" | "READ_ONLY" | "SUPER_READ_ONLY" => {
                    SqlValue::Integer(0)
                }
                "AUTOCOMMIT" | "AUTO_INCREMENT_INCREMENT" | "AUTO_INCREMENT_OFFSET"
                | "LOWER_CASE_TABLE_NAMES" => SqlValue::Integer(1),
                "LOWER_CASE_FILE_SYSTEM" => SqlValue::Text("ON".into()),
                "SQL_MODE" => {
                    SqlValue::Text("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION".into())
                }
                "SQL_SELECT_LIMIT" => SqlValue::Integer(i64::MAX),
                "CHARACTER_SET_CLIENT"
                | "CHARACTER_SET_CONNECTION"
                | "CHARACTER_SET_RESULTS"
                | "CHARACTER_SET_DATABASE"
                | "CHARACTER_SET_SERVER" => SqlValue::Text("utf8mb4".into()),
                "CHARACTER_SET_SYSTEM" => SqlValue::Text("utf8mb3".into()),
                "CHARACTER_SET_FILESYSTEM" => SqlValue::Text("binary".into()),
                "COLLATION_CONNECTION" | "COLLATION_DATABASE" | "COLLATION_SERVER" => {
                    SqlValue::Text("utf8mb4_general_ci".into())
                }
                "DEFAULT_STORAGE_ENGINE" => SqlValue::Text("RustSQL".into()),
                "TIME_ZONE" | "SYSTEM_TIME_ZONE" => SqlValue::Text("UTC".into()),
                "INTERACTIVE_TIMEOUT" | "WAIT_TIMEOUT" => SqlValue::Integer(28800),
                "NET_WRITE_TIMEOUT" | "NET_READ_TIMEOUT" => SqlValue::Integer(60),
                "PROFILING" | "PERFORMANCE_SCHEMA" | "WARNING_COUNT" | "ERROR_COUNT" => {
                    SqlValue::Integer(0)
                }
                "HAVE_PROFILING" => SqlValue::Text("NO".into()),
                "EVENT_SCHEDULER" => SqlValue::Text("OFF".into()),
                "INIT_CONNECT" => SqlValue::Text(String::new()),
                "LICENSE" => SqlValue::Text("Apache-2.0".into()),
                _ => SqlValue::Text(String::new()),
            }
        } else {
            match expr_up.as_str() {
                "VERSION()" => SqlValue::Text(
                    concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION")).to_string(),
                ),
                "DATABASE()" | "SCHEMA()" => SqlValue::Text(current_db.to_string()),
                "USER()" | "CURRENT_USER()" | "SYSTEM_USER()" => {
                    SqlValue::Text(format!("{username}@%"))
                }
                "SESSION_USER()" => SqlValue::Text(format!("{auth_user}@%")),
                "CONNECTION_ID()" => SqlValue::Integer(session_id as i64),
                "LAST_INSERT_ID()" => SqlValue::Integer(metrics.last_insert_id),
                "ROW_COUNT()" => SqlValue::Integer(metrics.last_rows_affected),
                "FOUND_ROWS()" => SqlValue::Integer(metrics.last_found_rows as i64),
                "NOW()" | "SYSDATE()" => {
                    SqlValue::Text(Utc::now().format("%Y-%m-%d %H:%M:%S").to_string())
                }
                "CURDATE()" | "CURRENT_DATE()" => {
                    SqlValue::Text(Utc::now().format("%Y-%m-%d").to_string())
                }
                "CURTIME()" | "CURRENT_TIME()" => {
                    SqlValue::Text(Utc::now().format("%H:%M:%S").to_string())
                }
                "UNIX_TIMESTAMP()" => SqlValue::Integer(Utc::now().timestamp()),
                "UUID()" => SqlValue::Text(generate_v4_uuid()),
                "NULL" => SqlValue::Null,
                "TRUE" => SqlValue::Integer(1),
                "FALSE" => SqlValue::Integer(0),
                _ => {
                    if let Ok(i) = expr_clean.parse::<i64>() {
                        SqlValue::Integer(i)
                    } else if let Ok(f) = expr_clean.parse::<f64>() {
                        SqlValue::Real(f)
                    } else if expr_clean.len() >= 2
                        && expr_clean.starts_with('\'')
                        && expr_clean.ends_with('\'')
                        && !expr_clean[1..expr_clean.len() - 1].contains('\'')
                    {
                        SqlValue::Text(expr_clean[1..expr_clean.len() - 1].to_string())
                    } else {
                        return None;
                    }
                }
            }
        };
        let decl = match &val {
            SqlValue::Integer(_) => "INTEGER",
            SqlValue::Real(_) => "REAL",
            SqlValue::Blob(_) => "BLOB",
            _ => "TEXT",
        };
        columns.push(ColumnMeta::new(col_name, decl));
        row.push(val);
    }

    Some(QueryResult::Rows {
        columns,
        rows: vec![row],
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    })
}

fn generate_v4_uuid() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn strip_trailing_limit(s: &str) -> &str {
    let trimmed = s.trim_end();
    if let Some((before, after)) = split_ci_once(trimmed, " LIMIT ")
        && after
            .trim()
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c.is_ascii_whitespace())
        && !after.trim().is_empty()
    {
        return before.trim_end();
    }
    trimmed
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

/// Extract optional `FROM <db>` / `IN <db>` clause from a `SHOW` command, stopping before any
/// `LIKE` or `WHERE` filter so `WHERE col IN (...)` is never misread as a database name.
pub(super) fn extract_from_db(sql: &str) -> Option<String> {
    let before_filter = truncate_before_like_or_where(sql);
    let (_, after) =
        split_ci_once(before_filter, " FROM ").or_else(|| split_ci_once(before_filter, " IN "))?;
    let tok = after.split_whitespace().next()?;
    Some(unquote_ident(tok))
}

fn truncate_before_like_or_where(sql: &str) -> &str {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    while i < n {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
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
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                i += 1;
                continue;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            let boundary = start == 0
                || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if boundary {
                let word = &sql[start..i];
                if word.eq_ignore_ascii_case("LIKE") || word.eq_ignore_ascii_case("WHERE") {
                    return &sql[..start];
                }
            }
            continue;
        }
        i += 1;
    }
    sql
}

pub(super) fn parse_table_and_opt_db(after_from: &str, default_db: &str) -> (String, String) {
    let before_filter = truncate_before_like_or_where(after_from);
    let tokens: Vec<&str> = before_filter.split_whitespace().collect();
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustsql_common::{Config, EngineHint, UserRole};
    use rustsql_engine::{DatabaseManager, StandaloneBackend};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TestEnv {
        _dir: std::path::PathBuf,
        backend: Arc<dyn QueryBackend>,
        admin: UserConfig,
        reader: UserConfig,
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self._dir);
        }
    }

    async fn setup_env() -> TestEnv {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_mysql_compat_test_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.clone();
        cfg.columnar.enabled = false;
        let mgr = DatabaseManager::open(cfg).unwrap();
        let backend: Arc<dyn QueryBackend> = StandaloneBackend::new(mgr);
        let admin = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };
        let reader = UserConfig {
            username: "reader".into(),
            password_hash: String::new(),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        };
        backend
            .execute(
                "default",
                1,
                "CREATE TABLE parents (id INTEGER PRIMARY KEY, code TEXT UNIQUE)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parents(id) ON DELETE CASCADE, name TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "CREATE INDEX idx_children_name ON children(name)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "CREATE VIEW v_children AS SELECT id, name FROM children",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "CREATE TRIGGER trg_children_ins AFTER INSERT ON children BEGIN SELECT 1; END",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        TestEnv {
            _dir: dir,
            backend,
            admin,
            reader,
        }
    }

    async fn run_rows(
        env: &TestEnv,
        db: &str,
        user: &UserConfig,
        sql: &str,
    ) -> (Vec<ColumnMeta>, Vec<Vec<SqlValue>>) {
        match intercept_mysql_compat(&env.backend, db, user, 1, sql, &QueryParams::None)
            .await
            .expect(sql)
        {
            CompatOutcome::Handled(QueryResult::Rows { columns, rows, .. }) => (columns, rows),
            other => panic!("expected Handled Rows for `{sql}`, got {:?}", std::mem::discriminant(&other)),
        }
    }

    #[tokio::test]
    async fn navicat_information_schema_tables_and_mysql8_columns() {
        let env = setup_env().await;

        // Exact Navicat failure: information_schema.ENGINES
        let (_, engines) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT ENGINE, SUPPORT, TRANSACTIONS, SAVEPOINTS FROM information_schema.ENGINES",
        )
        .await;
        assert_eq!(
            engines,
            vec![vec![
                SqlValue::Text("RustSQL".into()),
                SqlValue::Text("DEFAULT".into()),
                SqlValue::Text("YES".into()),
                SqlValue::Text("YES".into()),
            ]]
        );

        // CHARACTER_SETS, COLLATIONS, COLLATION_CHARACTER_SET_APPLICABILITY
        let (_, charsets) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT CHARACTER_SET_NAME, DEFAULT_COLLATE_NAME FROM information_schema.CHARACTER_SETS WHERE CHARACTER_SET_NAME = 'utf8mb4'",
        )
        .await;
        assert_eq!(charsets.len(), 1);

        let (_, collations) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT COLLATION_NAME, PAD_ATTRIBUTE FROM information_schema.COLLATIONS WHERE CHARACTER_SET_NAME = 'utf8mb4' AND IS_DEFAULT = 'Yes'",
        )
        .await;
        assert_eq!(
            collations,
            vec![vec![
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("PAD SPACE".into()),
            ]]
        );

        let (_, app) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT COUNT(*) FROM information_schema.COLLATION_CHARACTER_SET_APPLICABILITY",
        )
        .await;
        assert!(app[0][0].as_i64().unwrap() >= 4);

        // MySQL 8.0 extra columns + DATABASE() / IF() scalar functions
        let (_, schemata) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT SCHEMA_NAME, DEFAULT_ENCRYPTION FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = DATABASE()",
        )
        .await;
        assert_eq!(
            schemata,
            vec![vec![
                SqlValue::Text("default".into()),
                SqlValue::Text("NO".into()),
            ]]
        );

        let (_, cols) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT COLUMN_NAME, SRS_ID, IF(IS_NULLABLE = 'YES', 'Y', 'N') FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = SCHEMA() AND TABLE_NAME = 'children' ORDER BY ORDINAL_POSITION",
        )
        .await;
        assert_eq!(cols.len(), 3);
        assert_eq!(cols[0][0], SqlValue::Text("id".into()));
        assert_eq!(cols[0][1], SqlValue::Null);

        let (_, stats) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT INDEX_NAME, IS_VISIBLE, EXPRESSION FROM information_schema.STATISTICS WHERE TABLE_NAME = 'children' AND INDEX_NAME = 'idx_children_name'",
        )
        .await;
        assert_eq!(
            stats,
            vec![vec![
                SqlValue::Text("idx_children_name".into()),
                SqlValue::Text("YES".into()),
                SqlValue::Null,
            ]]
        );

        // Constraints, Foreign Keys & Triggers
        let (_, constraints) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT CONSTRAINT_TYPE, ENFORCED FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_NAME = 'children' ORDER BY CONSTRAINT_TYPE",
        )
        .await;
        assert_eq!(
            constraints,
            vec![
                vec![SqlValue::Text("FOREIGN KEY".into()), SqlValue::Text("YES".into())],
                vec![SqlValue::Text("PRIMARY KEY".into()), SqlValue::Text("YES".into())],
            ]
        );

        let (_, refs) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT TABLE_NAME, REFERENCED_TABLE_NAME, DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE TABLE_NAME = 'children'",
        )
        .await;
        assert_eq!(
            refs,
            vec![vec![
                SqlValue::Text("children".into()),
                SqlValue::Text("parents".into()),
                SqlValue::Text("CASCADE".into()),
            ]]
        );

        let (_, trigs) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT TRIGGER_NAME, EVENT_MANIPULATION, ACTION_TIMING, EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()",
        )
        .await;
        assert_eq!(
            trigs,
            vec![vec![
                SqlValue::Text("trg_children_ins".into()),
                SqlValue::Text("INSERT".into()),
                SqlValue::Text("AFTER".into()),
                SqlValue::Text("children".into()),
            ]]
        );

        // Empty MySQL 8.0 metadata tables Navicat/DBeaver probe without errors
        for tbl in [
            "ROUTINES",
            "PARAMETERS",
            "EVENTS",
            "PARTITIONS",
            "CHECK_CONSTRAINTS",
            "PLUGINS",
            "PROCESSLIST",
            "TABLESPACES",
            "FILES",
            "PROFILING",
            "USER_PRIVILEGES",
            "SCHEMA_PRIVILEGES",
            "TABLE_PRIVILEGES",
            "COLUMN_PRIVILEGES",
        ] {
            let sql = format!("SELECT * FROM information_schema.{tbl}");
            let _ = run_rows(&env, "default", &env.admin, &sql).await;
        }

        // Implicit `USE information_schema` read-only queries work, writes rejected
        let (_, implicit_eng) =
            run_rows(&env, "information_schema", &env.reader, "SELECT ENGINE FROM ENGINES").await;
        assert_eq!(implicit_eng, vec![vec![SqlValue::Text("RustSQL".into())]]);
        let write_err = intercept_mysql_compat(
            &env.backend,
            "information_schema",
            &env.admin,
            1,
            "DELETE FROM ENGINES",
            &QueryParams::None,
        )
        .await;
        assert!(write_err.is_err(), "writes inside information_schema must be rejected");
    }

    #[tokio::test]
    async fn show_commands_like_where_whitespace_and_navicat_probes() {
        let env = setup_env().await;

        // Exact Navicat probe: SHOW VARIABLES LIKE 'lower_case_%' (with tabs/newlines & escaped underscores)
        let (_, vars) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW\n\tVARIABLES  LIKE 'lower\\_case\\_%'",
        )
        .await;
        let names: Vec<&str> = vars.iter().filter_map(|r| r[0].as_str()).collect();
        assert_eq!(names, vec!["lower_case_file_system", "lower_case_table_names"]);

        // SHOW VARIABLES WHERE
        let (_, where_vars) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW VARIABLES WHERE Variable_name IN ('profiling', 'default_storage_engine')",
        )
        .await;
        assert_eq!(where_vars.len(), 2);

        // SHOW FULL TABLES WHERE Table_type != 'VIEW' & WHERE ... IN (...) (must not misread IN as DB!)
        let (_, base_tables) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW FULL TABLES WHERE Table_type != 'VIEW'",
        )
        .await;
        assert!(base_tables.iter().all(|r| r[1] == SqlValue::Text("BASE TABLE".into())));
        assert!(base_tables.iter().any(|r| r[0] == SqlValue::Text("children".into())));

        let (_, in_filtered) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW TABLES WHERE Tables_in_default IN ('parents', 'children')",
        )
        .await;
        assert_eq!(in_filtered.len(), 2);

        // SHOW TABLE STATUS LIKE
        let (_, status_rows) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW TABLE STATUS FROM `default` LIKE 'child%'",
        )
        .await;
        assert_eq!(status_rows.len(), 1);
        assert_eq!(status_rows[0][0], SqlValue::Text("children".into()));

        // SHOW CREATE DATABASE / VIEW / TRIGGER / TRIGGERS / ROUTINES / EVENTS / GRANTS
        let (_, create_db) =
            run_rows(&env, "default", &env.admin, "SHOW CREATE DATABASE IF NOT EXISTS `default`")
                .await;
        assert_eq!(create_db[0][0], SqlValue::Text("default".into()));

        let (_, create_view) =
            run_rows(&env, "default", &env.admin, "SHOW CREATE VIEW `v_children`").await;
        assert_eq!(create_view[0][0], SqlValue::Text("v_children".into()));

        let (_, create_trig) =
            run_rows(&env, "default", &env.admin, "SHOW CREATE TRIGGER `trg_children_ins`").await;
        assert_eq!(create_trig[0][0], SqlValue::Text("trg_children_ins".into()));

        let (_, show_trigs) =
            run_rows(&env, "default", &env.admin, "SHOW TRIGGERS FROM `default` LIKE 'child%'").await;
        assert_eq!(show_trigs.len(), 1);

        let (fn_cols, fn_rows) =
            run_rows(&env, "default", &env.admin, "SHOW FUNCTION STATUS WHERE Db = 'default'").await;
        assert_eq!(fn_cols.len(), 11);
        assert!(fn_rows.is_empty());

        let (proc_cols, _) =
            run_rows(&env, "default", &env.admin, "SHOW PROCEDURE STATUS WHERE Db = 'default'").await;
        assert_eq!(proc_cols.len(), 11);

        let (ev_cols, _) =
            run_rows(&env, "default", &env.admin, "SHOW EVENTS FROM `default`").await;
        assert_eq!(ev_cols.len(), 15);

        let (_, grants) = run_rows(&env, "default", &env.admin, "SHOW GRANTS").await;
        assert!(grants[0][0].as_str().unwrap().contains("ALL PRIVILEGES"));

        let (_, is_tables) =
            run_rows(&env, "information_schema", &env.reader, "SHOW FULL TABLES LIKE 'ENG%'").await;
        assert_eq!(
            is_tables,
            vec![vec![
                SqlValue::Text("ENGINES".into()),
                SqlValue::Text("SYSTEM VIEW".into()),
            ]]
        );

        // SELECT probe with trailing LIMIT 1 & SCHEMA()
        let (_, probe) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT @@version_comment, SCHEMA() LIMIT 1",
        )
        .await;
        assert_eq!(
            probe,
            vec![vec![
                SqlValue::Text("RustSQL (SQLite + DataFusion OLAP)".into()),
                SqlValue::Text("default".into()),
            ]]
        );
    }

    #[tokio::test]
    async fn show_all_metadata_variants_and_error_paths() {
        let env = setup_env().await;

        let (_, dbs) = run_rows(&env, "default", &env.admin, "SHOW DATABASES LIKE 'def%'").await;
        assert_eq!(dbs, vec![vec![SqlValue::Text("default".into())]]);

        let (_, cols) = run_rows(
            &env,
            "default",
            &env.admin,
            "SHOW FULL COLUMNS FROM `default`.`children` LIKE 'parent%'",
        )
        .await;
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0][0], SqlValue::Text("parent_id".into()));

        let (_, desc) = run_rows(&env, "default", &env.admin, "DESCRIBE children").await;
        assert_eq!(desc.len(), 3);

        let (_, create_tbl) =
            run_rows(&env, "default", &env.admin, "SHOW CREATE TABLE `default`.`parents`").await;
        assert_eq!(create_tbl[0][0], SqlValue::Text("parents".into()));

        let (_, idxs) =
            run_rows(&env, "default", &env.admin, "SHOW INDEX FROM children LIKE 'idx_%'").await;
        assert_eq!(idxs.len(), 1);
        assert_eq!(idxs[0][2], SqlValue::Text("idx_children_name".into()));

        let (_, status) = run_rows(&env, "default", &env.admin, "SHOW GLOBAL STATUS LIKE 'Up%'").await;
        assert_eq!(status[0][0], SqlValue::Text("Uptime".into()));

        let (_, coll) =
            run_rows(&env, "default", &env.admin, "SHOW COLLATION LIKE 'utf8mb4%'").await;
        assert!(coll.len() >= 4);

        let (_, charset) =
            run_rows(&env, "default", &env.admin, "SHOW CHARACTER SET LIKE 'utf8%'").await;
        assert!(charset.len() >= 3);

        let (_, engines) = run_rows(&env, "default", &env.admin, "SHOW ENGINES").await;
        assert_eq!(engines[0][0], SqlValue::Text("RustSQL".into()));

        let (_, warnings) = run_rows(&env, "default", &env.admin, "SHOW WARNINGS").await;
        assert!(warnings.is_empty());

        let (_, procs) = run_rows(&env, "default", &env.admin, "SHOW FULL PROCESSLIST").await;
        assert_eq!(procs.len(), 1);

        let (_, plugins) = run_rows(&env, "default", &env.admin, "SHOW PLUGINS").await;
        assert!(plugins.is_empty());

        let (_, open_tbls) = run_rows(&env, "default", &env.admin, "SHOW OPEN TABLES").await;
        assert!(open_tbls.is_empty());

        let (_, unknown_show) = run_rows(&env, "default", &env.admin, "SHOW MASTER STATUS").await;
        assert!(unknown_show.is_empty());

        // Virtual information_schema SHOW TABLE STATUS & SHOW TRIGGERS
        let (_, is_status) = run_rows(
            &env,
            "information_schema",
            &env.reader,
            "SHOW TABLE STATUS LIKE 'ENG%'",
        )
        .await;
        assert_eq!(is_status.len(), 1);
        assert_eq!(is_status[0][0], SqlValue::Text("ENGINES".into()));

        let (_, is_trigs) =
            run_rows(&env, "information_schema", &env.reader, "SHOW TRIGGERS").await;
        assert!(is_trigs.is_empty());

        // Scoped reader SHOW GRANTS & denied DB access error path
        let (_, reader_grants) = run_rows(&env, "default", &env.reader, "SHOW GRANTS").await;
        assert!(reader_grants[0][0].as_str().unwrap().contains("ON `default`.*"));

        let denied = intercept_mysql_compat(
            &env.backend,
            "default",
            &env.reader,
            1,
            "SHOW TABLES FROM other_secret_db",
            &QueryParams::None,
        )
        .await;
        assert!(denied.is_err());

        // Malformed WHERE in SHOW must fail fast (never silently swallow error)
        let bad_where = intercept_mysql_compat(
            &env.backend,
            "default",
            &env.admin,
            1,
            "SHOW VARIABLES WHERE invalid syntax ===",
            &QueryParams::None,
        )
        .await;
        assert!(bad_where.is_err());
    }

    #[tokio::test]
    async fn navicat_routines_group_concat_separator_and_db_qualified_sql() {
        let env = setup_env().await;
        env.backend
            .local_manager()
            .create_database("audit", true)
            .await
            .unwrap();
        env.backend
            .execute(
                "audit",
                1,
                "CREATE TABLE _schema_migrations (id INTEGER PRIMARY KEY, ver TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();

        // 1. Exact Navicat ROUTINES + PARAMETERS query with MySQL GROUP_CONCAT(... ORDER BY ... SEPARATOR ', ')
        let navicat_routines_sql = "SELECT DISTINCT ROUTINE_SCHEMA, ROUTINE_NAME, PARAMS.PARAMETER \
            FROM information_schema.ROUTINES \
            LEFT JOIN ( \
                SELECT SPECIFIC_SCHEMA, SPECIFIC_NAME, \
                       GROUP_CONCAT(CONCAT(DATA_TYPE, ' ', PARAMETER_NAME) ORDER BY ORDINAL_POSITION SEPARATOR ', ') PARAMETER, \
                       ROUTINE_TYPE \
                FROM information_schema.PARAMETERS \
                GROUP BY SPECIFIC_SCHEMA, SPECIFIC_NAME, ROUTINE_TYPE \
            ) PARAMS \
            ON ROUTINES.ROUTINE_SCHEMA = PARAMS.SPECIFIC_SCHEMA \
               AND ROUTINES.ROUTINE_NAME = PARAMS.SPECIFIC_NAME \
               AND ROUTINES.ROUTINE_TYPE = PARAMS.ROUTINE_TYPE \
            WHERE ROUTINE_SCHEMA = 'audit' \
            ORDER BY ROUTINE_SCHEMA";
        let (_, r_rows) = run_rows(&env, "default", &env.admin, navicat_routines_sql).await;
        assert!(r_rows.is_empty());

        // Simple GROUP_CONCAT(... SEPARATOR ';') without ORDER BY
        let (_, gc_rows) = run_rows(
            &env,
            "default",
            &env.admin,
            "SELECT GROUP_CONCAT(ENGINE SEPARATOR ';') FROM information_schema.ENGINES",
        )
        .await;
        assert_eq!(gc_rows, vec![vec![SqlValue::Text("RustSQL".into())]]);

        // 2. Database-qualified table & 3-part column stripping (same DB and cross-DB)
        let mgr = env.backend.local_manager();
        let (db1, sql1) = rewrite_db_qualified_sql(
            mgr,
            "default",
            "SELECT * FROM `audit`.`_schema_migrations` LIMIT 0, 1000",
        )
        .unwrap();
        assert_eq!(db1, "audit");
        assert_eq!(sql1, "SELECT * FROM `_schema_migrations` LIMIT 0, 1000");

        let (db2, sql2) = rewrite_db_qualified_sql(
            mgr,
            "audit",
            "SELECT `audit`.`_schema_migrations`.`id`, `audit`.`_schema_migrations`.* FROM `audit`.`_schema_migrations` WHERE `audit`.`_schema_migrations`.`id` = 1",
        )
        .unwrap();
        assert_eq!(db2, "audit");
        assert_eq!(
            sql2,
            "SELECT `_schema_migrations`.`id`, `_schema_migrations`.* FROM `_schema_migrations` WHERE `_schema_migrations`.`id` = 1"
        );

        let (db3, sql3) = rewrite_db_qualified_sql(
            mgr,
            "default",
            "UPDATE OR REPLACE `audit`.`_schema_migrations` SET ver = 'v2' WHERE id = 1",
        )
        .unwrap();
        assert_eq!(db3, "audit");
        assert_eq!(
            sql3,
            "UPDATE OR REPLACE `_schema_migrations` SET ver = 'v2' WHERE id = 1"
        );

        let (db4, sql4) = rewrite_db_qualified_sql(
            mgr,
            "default",
            "SELECT * FROM `audit`.`t1`, `audit`.`t2` JOIN `audit`.`t3` ON t1.id = t3.id",
        )
        .unwrap();
        assert_eq!(db4, "audit");
        assert_eq!(
            sql4,
            "SELECT * FROM `t1`, `t2` JOIN `t3` ON t1.id = t3.id"
        );

        // Table alias matching a DB name must NOT be rewritten
        let (db_alias, sql_alias) = rewrite_db_qualified_sql(
            mgr,
            "default",
            "SELECT audit.id, 'audit._schema_migrations' FROM parents AS audit WHERE audit.id > 0",
        )
        .unwrap();
        assert_eq!(db_alias, "default");
        assert_eq!(
            sql_alias,
            "SELECT audit.id, 'audit._schema_migrations' FROM parents AS audit WHERE audit.id > 0"
        );

        // Multi-DB query in a single statement must fail fast
        let cross_err = rewrite_db_qualified_sql(
            mgr,
            "default",
            "SELECT * FROM `audit`.`_schema_migrations` JOIN `default`.`parents` ON 1=1",
        );
        assert!(cross_err.is_err());
    }

    #[test]
    fn mysql_rewriters_never_panic_on_multibyte_utf8_or_unclosed_quotes() {
        // 1. dialect.rs: rewrite_mysql_explain on multi-byte comment at byte offset 7
        let s1 = dialect::rewrite_mysql_dialect_sql("-- 中文注释\nSELECT 1");
        assert!(s1.contains("SELECT 1"));

        // 2. dialect.rs: unclosed trailing quote after COLLATE
        let s2a = dialect::rewrite_mysql_dialect_sql("SELECT a COLLATE `");
        assert!(s2a.contains("SELECT a"));
        let s2b = dialect::rewrite_mysql_dialect_sql("SELECT a COLLATE \"");
        assert!(s2b.contains("SELECT a"));

        // 3. dialect.rs: GROUP_CONCAT ORDER followed by multi-byte chars
        let s3 = dialect::rewrite_mysql_dialect_sql(
            "SELECT GROUP_CONCAT(a ORDER 中文 SEPARATOR ',') FROM t",
        );
        assert!(s3.contains("GROUP_CONCAT"));

        // 4. compat/mod.rs: eval_mysql_probe_select trailing 10-byte slice inside UTF-8 char
        let _ = eval_mysql_probe_select(
            "SELECT @@version AS '中中中a'",
            "default",
            "root",
            "root",
            1,
            SessionMetrics::default(),
            Instant::now(),
        );
    }

    #[tokio::test]
    async fn show_where_recursive_cte_is_bounded_and_offloaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        let mgr = DatabaseManager::open(cfg).unwrap();
        let user = UserConfig {
            username: "reader".into(),
            password_hash: String::new(),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        };
        let malicious = "SHOW VARIABLES WHERE 1 IN (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c LIMIT 100000000) SELECT x FROM c)";
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            show::handle_show_command(&mgr, "default", &user, malicious, Instant::now()),
        )
        .await
        .expect("SHOW ... WHERE recursive CTE must be interrupted quickly, not stall Tokio workers");
        assert!(
            res.is_err(),
            "runaway SHOW ... WHERE query must return error when interrupted"
        );
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn fix15b_nested_from_db_qual_rename_whitespace_and_mysql_splitter() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        let mgr = DatabaseManager::open(cfg).unwrap();
        mgr.create_database("app", true).await.unwrap();

        // 1. Subquery inside FROM must NOT clobber outer FROM depth for subsequent comma-joined table
        let (target_db, rewritten) = rewrite_db_qualified_sql(
            &mgr,
            "default",
            "SELECT * FROM (SELECT id FROM app.sub) s, app.orders",
        )
        .unwrap();
        assert_eq!(target_db, "app");
        assert_eq!(rewritten, "SELECT * FROM (SELECT id FROM sub) s, orders");

        // 2. RENAME TABLE with multi-whitespace/newline must not slice mid-word
        let backend: Arc<dyn QueryBackend> =
            rustsql_engine::StandaloneBackend::new(Arc::clone(&mgr));
        let admin = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };
        let out = intercept_mysql_compat(
            &backend,
            "app",
            &admin,
            1,
            "RENAME   \t TABLE\n  `app`.`old_t` TO `app`.`new_t`",
            &QueryParams::None,
        )
        .await
        .unwrap();
        match out {
            CompatOutcome::PassThrough(sql) => {
                assert_eq!(sql, "ALTER TABLE `app`.`old_t` RENAME TO `new_t`");
            }
            _ => panic!("expected PassThrough for RENAME TABLE"),
        }

        // 3. MySQL multi-statement splitter handles `\'` escapes, `#` comments, trigger CASE..END, and trailing comments
        let parts = split_mysql_statements("SELECT 'it\\'s;still_one'; # ignored ; comment\nSELECT 2");
        assert_eq!(parts, vec!["SELECT 'it\\'s;still_one'", "# ignored ; comment\nSELECT 2"]);

        let trig_parts = split_mysql_statements(
            "CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT CASE WHEN NEW.x > 0 THEN 1 ELSE 0 END; INSERT INTO log VALUES (NEW.x); END; SELECT 1;",
        );
        assert_eq!(
            trig_parts.len(),
            2,
            "CASE...END inside trigger body must not split trigger prematurely: {trig_parts:?}"
        );
        assert_eq!(
            split_mysql_statements("SELECT 1; -- trailing comment"),
            vec!["SELECT 1"]
        );
        assert_eq!(
            split_mysql_statements("SELECT 1; /* trailing block */ # trailing hash"),
            vec!["SELECT 1"]
        );
        // Executing a MySQL statement containing a `#` line comment via compat layer must succeed in SQLite!
        let hash_out = intercept_mysql_compat(
            &backend,
            "app",
            &admin,
            1,
            "# ignored ; comment\nSELECT 2",
            &QueryParams::None,
        )
        .await
        .unwrap();
        match hash_out {
            CompatOutcome::PassThrough(rewritten) => {
                backend
                    .execute("app", 1, &rewritten, QueryParams::None, EngineHint::Auto)
                    .await
                    .expect("MySQL # line comment must execute cleanly in SQLite after compat rewrite");
            }
            _ => panic!("expected PassThrough for # comment SELECT"),
        }

        // 4. Post-unescape trailing-backslash string literals `'C:\\'` must NEVER flip quote parity
        //    in DATE_ADD / ISNULL / DDL versioned-comment passes.
        let rewritten_bs = dialect::rewrite_mysql_dialect_sql(
            "SELECT 'C:\\\\', DATE_ADD('2026-01-01', INTERVAL 1 DAY), ISNULL(1), 'ISNULL(x)', '#tag'",
        );
        assert!(
            rewritten_bs.contains("'C:\\'")
                && rewritten_bs.contains("datetime('2026-01-01'")
                && rewritten_bs.contains("(1 IS NULL)")
                && rewritten_bs.contains("'ISNULL(x)'")
                && rewritten_bs.contains("'#tag'"),
            "trailing backslash literal must preserve quote parity: {rewritten_bs}"
        );
        let ddl_plan = prepare_mysql_exec_plan(
            &mgr,
            "app",
            "CREATE TABLE bs_tbl (p TEXT DEFAULT 'C:\\\\', s TEXT DEFAULT '/*!50002 keep */') /*!40100 ENGINE=InnoDB */",
        )
        .await
        .unwrap();
        match ddl_plan {
            MysqlExecPlan::Statements { statements, .. } => {
                assert!(
                    statements[0].contains("'/*!50002 keep */'"),
                    "default literal must not be corrupted by versioned comment unwrapping: {:?}",
                    statements
                );
                assert!(
                    !statements[0].contains("ENGINE=InnoDB"),
                    "outer versioned ENGINE=InnoDB comment must be unwrapped and stripped: {:?}",
                    statements
                );
            }
            _ => panic!("expected Statements plan"),
        }

        // 5. `SELECT 1-#comment\n2` must not fuse `-` with `--`, and prepared `#` comment queries
        //    must work for virtual information_schema & session functions.
        assert_eq!(
            normalize_mysql_hash_comments("SELECT 1-#comment\n2").as_ref(),
            "SELECT 1- --comment\n2"
        );
        let (pcount, _) = prepare_virtual_info_schema_stmt(
            "app",
            "root",
            "# don't break\nSELECT * FROM information_schema.ENGINES WHERE ENGINE = ?",
        )
        .expect("prepare_virtual_info_schema_stmt must handle # comment with apostrophe");
        assert_eq!(pcount, 1);
        let sub_db = substitute_session_functions(
            "# don't break\nSELECT DATABASE(), ?",
            "app",
            "root",
            "root",
            1,
            SessionMetrics::default(),
        );
        assert!(
            sub_db.contains("'app'"),
            "substitute_session_functions must handle # comment with apostrophe: {sub_db}"
        );

        mgr.shutdown().await;
    }
}
