use rusqlite::Connection;
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::DatabaseManager;
use rustsql_engine::router::{SqlAccess, classify_sql_access};
use rustsql_engine::sqlite_util::{
    execute_on_conn, has_multiple_statements, install_strict_readonly_authorizer,
    introspect_user_tables, map_sqlite_err, strip_leading_comments,
};
use std::sync::Arc;
use std::time::Instant;

pub enum CompatOutcome {
    Handled(QueryResult),
    SwitchDb(String),
    PassThrough(String),
}

/// Intercept MySQL administrative / metadata / session-probe statements so Navicat, DBeaver,
/// DataGrip, `mysql` CLI, and BI tools manage RustSQL smoothly while business SQLite SQL passes through.
pub async fn intercept_mysql_compat(
    mgr: &Arc<DatabaseManager>,
    current_db: &str,
    user: &UserConfig,
    session_id: u64,
    raw_sql: &str,
    params: &QueryParams,
) -> Result<CompatOutcome> {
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

    let clean = strip_leading_comments(trimmed).trim().trim_end_matches(';').trim();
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
        return handle_show_command(mgr, current_db, user, clean, &upper, start).await;
    }

    // 6. DESCRIBE / DESC [db.]<table>
    if upper.starts_with("DESCRIBE ") || upper.starts_with("DESC ") {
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

/// Lexically scan SQL outside single-quoted string literals and comments to detect
/// genuine `information_schema.` table references (avoiding false positives on string literals).
fn references_information_schema_outside_literals(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let lower = sql.to_ascii_lowercase();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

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
        if let Some(rest) = lower.get(i..)
            && (rest.starts_with("information_schema.")
                || rest.starts_with("`information_schema`.")
                || rest.starts_with("\"information_schema\"."))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn ok_exec(start: Instant) -> QueryResult {
    QueryResult::Exec {
        rows_affected: 0,
        last_insert_rowid: 0,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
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
                SqlValue::Text("8.0.36-rustsql-0.1.0".to_string())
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

fn check_db_access(user: &UserConfig, db_name: &str) -> Result<()> {
    if !user.can_access_db(db_name) {
        return Err(RustSqlError::Permission(format!(
            "user '{}' cannot access database '{db_name}'",
            user.username
        )));
    }
    Ok(())
}

async fn handle_show_command(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    upper: &str,
    start: Instant,
) -> Result<CompatOutcome> {
    if upper.starts_with("SHOW DATABASES") || upper.starts_with("SHOW SCHEMAS") {
        let dbs = mgr.list_databases();
        let rows = dbs
            .into_iter()
            .filter(|d| user.can_access_db(d))
            .map(|d| vec![SqlValue::Text(d)])
            .collect();
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![ColumnMeta::new("Database", "TEXT")],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW TABLES") || upper.starts_with("SHOW FULL TABLES") {
        let full = upper.starts_with("SHOW FULL TABLES");
        let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
        check_db_access(user, &target_db)?;
        let db = mgr.get_db(&target_db)?;
        let res = db
            .readers
            .query(
                "SELECT name, type FROM sqlite_master \
                 WHERE type IN ('table', 'view') \
                   AND name NOT LIKE 'sqlite_%' \
                   AND name NOT LIKE '_rustsql_%' \
                 ORDER BY name"
                    .to_string(),
                QueryParams::None,
            )
            .await?;

        let mut rows = Vec::new();
        if let QueryResult::Rows { rows: raw, .. } = res {
            for r in raw {
                let name = r.first().cloned().unwrap_or(SqlValue::Null);
                if full {
                    let typ = match r.get(1).and_then(|v| v.as_str()) {
                        Some("view") => "VIEW",
                        _ => "BASE TABLE",
                    };
                    rows.push(vec![name, SqlValue::Text(typ.to_string())]);
                } else {
                    rows.push(vec![name]);
                }
            }
        }
        let mut columns = vec![ColumnMeta::new(format!("Tables_in_{target_db}"), "TEXT")];
        if full {
            columns.push(ColumnMeta::new("Table_type", "TEXT"));
        }
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns,
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW COLUMNS FROM ")
        || upper.starts_with("SHOW FULL COLUMNS FROM ")
        || upper.starts_with("SHOW FIELDS FROM ")
        || upper.starts_with("SHOW FULL FIELDS FROM ")
    {
        let full = upper.contains(" FULL ");
        let after_from = split_ci_once(sql, " FROM ").map(|(_, r)| r).unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        let res = show_columns_for_table(mgr, &target_db, user, &tbl, full, start).await?;
        return Ok(CompatOutcome::Handled(res));
    }

    if upper.starts_with("SHOW CREATE TABLE ") {
        let rest = sql[18..].trim();
        let (tbl, target_db) = parse_qualified_table(rest, current_db);
        check_db_access(user, &target_db)?;
        let db = mgr.get_db(&target_db)?;
        let res = db
            .readers
            .query(
                "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND lower(name)=lower(?)"
                    .to_string(),
                QueryParams::Positional(vec![SqlValue::Text(tbl.clone())]),
            )
            .await?;
        let rows = match res {
            QueryResult::Rows { rows, .. } => rows,
            _ => vec![],
        };
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Table", "TEXT"),
                ColumnMeta::new("Create Table", "TEXT"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW INDEX") || upper.starts_with("SHOW KEYS") {
        let after_from = split_ci_once(sql, " FROM ")
            .or_else(|| split_ci_once(sql, " IN "))
            .map(|(_, r)| r)
            .unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        check_db_access(user, &target_db)?;
        let res = show_indexes_for_table(mgr, &target_db, &tbl, start).await?;
        return Ok(CompatOutcome::Handled(res));
    }

    if upper.starts_with("SHOW TABLE STATUS") {
        let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
        check_db_access(user, &target_db)?;
        let db = mgr.get_db(&target_db)?;
        let stats = db.columnar.table_stats();
        let rows = stats
            .into_iter()
            .map(|t| {
                vec![
                    SqlValue::Text(t.table_name),
                    SqlValue::Text("RustSQL".into()),
                    SqlValue::Integer(10),
                    SqlValue::Text("Dynamic".into()),
                    SqlValue::Integer(t.total_rows as i64),
                    SqlValue::Integer(0),
                    SqlValue::Integer(0),
                    SqlValue::Integer(0),
                    SqlValue::Integer(0),
                    SqlValue::Integer(0),
                    SqlValue::Null,
                    SqlValue::Null,
                    SqlValue::Null,
                    SqlValue::Null,
                    SqlValue::Text("utf8mb4_general_ci".into()),
                    SqlValue::Null,
                    SqlValue::Text(String::new()),
                    SqlValue::Text(String::new()),
                ]
            })
            .collect();
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: [
                "Name",
                "Engine",
                "Version",
                "Row_format",
                "Rows",
                "Avg_row_length",
                "Data_length",
                "Max_data_length",
                "Index_length",
                "Data_free",
                "Auto_increment",
                "Create_time",
                "Update_time",
                "Check_time",
                "Collation",
                "Checksum",
                "Create_options",
                "Comment",
            ]
            .into_iter()
            .map(|n| ColumnMeta::new(n, "TEXT"))
            .collect(),
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW VARIABLES")
        || upper.starts_with("SHOW GLOBAL VARIABLES")
        || upper.starts_with("SHOW SESSION VARIABLES")
    {
        let vars = vec![
            ("character_set_client", "utf8mb4"),
            ("character_set_connection", "utf8mb4"),
            ("character_set_database", "utf8mb4"),
            ("character_set_results", "utf8mb4"),
            ("character_set_server", "utf8mb4"),
            ("collation_connection", "utf8mb4_general_ci"),
            ("collation_database", "utf8mb4_general_ci"),
            ("collation_server", "utf8mb4_general_ci"),
            ("lower_case_table_names", "1"),
            ("max_allowed_packet", "67108864"),
            ("sql_mode", "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"),
            ("time_zone", "UTC"),
            ("transaction_isolation", "SERIALIZABLE"),
            ("version", "8.0.36-rustsql-0.1.0"),
            ("version_comment", "RustSQL (SQLite + DataFusion OLAP)"),
        ];
        let rows = vars
            .into_iter()
            .map(|(k, v)| vec![SqlValue::Text(k.into()), SqlValue::Text(v.into())])
            .collect();
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Variable_name", "TEXT"),
                ColumnMeta::new("Value", "TEXT"),
            ],
            rows,
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW ENGINES") {
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Engine", "TEXT"),
                ColumnMeta::new("Support", "TEXT"),
                ColumnMeta::new("Comment", "TEXT"),
                ColumnMeta::new("Transactions", "TEXT"),
                ColumnMeta::new("XA", "TEXT"),
                ColumnMeta::new("Savepoints", "TEXT"),
            ],
            rows: vec![vec![
                SqlValue::Text("RustSQL".into()),
                SqlValue::Text("DEFAULT".into()),
                SqlValue::Text("SQLite WAL + Arrow/Parquet DataFusion OLAP".into()),
                SqlValue::Text("YES".into()),
                SqlValue::Text("NO".into()),
                SqlValue::Text("YES".into()),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW COLLATION") {
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Collation", "TEXT"),
                ColumnMeta::new("Charset", "TEXT"),
                ColumnMeta::new("Id", "INTEGER"),
                ColumnMeta::new("Default", "TEXT"),
                ColumnMeta::new("Compiled", "TEXT"),
                ColumnMeta::new("Sortlen", "INTEGER"),
            ],
            rows: vec![vec![
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(45),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW CHARACTER SET") || upper.starts_with("SHOW CHARSET") {
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Charset", "TEXT"),
                ColumnMeta::new("Description", "TEXT"),
                ColumnMeta::new("Default collation", "TEXT"),
                ColumnMeta::new("Maxlen", "INTEGER"),
            ],
            rows: vec![vec![
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("UTF-8 Unicode".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Integer(4),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW WARNINGS") || upper.starts_with("SHOW ERRORS") {
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Level", "TEXT"),
                ColumnMeta::new("Code", "INTEGER"),
                ColumnMeta::new("Message", "TEXT"),
            ],
            rows: vec![],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    if upper.starts_with("SHOW STATUS")
        || upper.starts_with("SHOW GLOBAL STATUS")
        || upper.starts_with("SHOW SESSION STATUS")
    {
        return Ok(CompatOutcome::Handled(QueryResult::Rows {
            columns: vec![
                ColumnMeta::new("Variable_name", "TEXT"),
                ColumnMeta::new("Value", "TEXT"),
            ],
            rows: vec![vec![
                SqlValue::Text("Uptime".into()),
                SqlValue::Text("1".into()),
            ]],
            engine: EngineKind::Sqlite,
            elapsed_us: start.elapsed().as_micros() as u64,
        }));
    }

    Ok(CompatOutcome::Handled(QueryResult::Rows {
        columns: vec![ColumnMeta::new("Info", "TEXT")],
        rows: vec![],
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }))
}

pub(crate) async fn show_columns_for_table(
    mgr: &DatabaseManager,
    db_name: &str,
    user: &UserConfig,
    table: &str,
    full: bool,
    start: Instant,
) -> Result<QueryResult> {
    check_db_access(user, db_name)?;
    let db = mgr.get_db(db_name)?;
    let escaped = table.replace('"', "\"\"");
    let res = db
        .readers
        .query(format!("PRAGMA table_info(\"{escaped}\")"), QueryParams::None)
        .await?;

    let mut rows = Vec::new();
    if let QueryResult::Rows { rows: raw, .. } = res {
        for r in raw {
            let name = r.get(1).cloned().unwrap_or(SqlValue::Null);
            let decl = r
                .get(2)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("TEXT")
                .to_string();
            let not_null = r.get(3).and_then(|v| v.as_i64()).unwrap_or(0) != 0;
            let dflt = r.get(4).cloned().unwrap_or(SqlValue::Null);
            let pk = r.get(5).and_then(|v| v.as_i64()).unwrap_or(0) != 0;

            let mut out = vec![name, SqlValue::Text(decl)];
            if full {
                out.push(SqlValue::Text("utf8mb4_general_ci".into()));
            }
            out.push(SqlValue::Text(if not_null { "NO" } else { "YES" }.into()));
            out.push(SqlValue::Text(if pk { "PRI" } else { "" }.into()));
            out.push(dflt);
            out.push(SqlValue::Text(String::new()));
            if full {
                out.push(SqlValue::Text("select,insert,update,references".into()));
                out.push(SqlValue::Text(String::new()));
            }
            rows.push(out);
        }
    }

    let mut columns = vec![
        ColumnMeta::new("Field", "TEXT"),
        ColumnMeta::new("Type", "TEXT"),
    ];
    if full {
        columns.push(ColumnMeta::new("Collation", "TEXT"));
    }
    columns.extend([
        ColumnMeta::new("Null", "TEXT"),
        ColumnMeta::new("Key", "TEXT"),
        ColumnMeta::new("Default", "TEXT"),
        ColumnMeta::new("Extra", "TEXT"),
    ]);
    if full {
        columns.push(ColumnMeta::new("Privileges", "TEXT"));
        columns.push(ColumnMeta::new("Comment", "TEXT"));
    }

    Ok(QueryResult::Rows {
        columns,
        rows,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    })
}

async fn show_indexes_for_table(
    mgr: &DatabaseManager,
    db_name: &str,
    table: &str,
    start: Instant,
) -> Result<QueryResult> {
    let db = mgr.get_db(db_name)?;
    let escaped = table.replace('"', "\"\"");
    let idx_list = db
        .readers
        .query(format!("PRAGMA index_list(\"{escaped}\")"), QueryParams::None)
        .await?;

    let mut rows = Vec::new();
    if let QueryResult::Rows { rows: idxs, .. } = idx_list {
        for idx in idxs {
            let idx_name = idx
                .get(1)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let unique = idx.get(2).and_then(|v| v.as_i64()).unwrap_or(0) != 0;
            let idx_escaped = idx_name.replace('"', "\"\"");
            let cols = db
                .readers
                .query(
                    format!("PRAGMA index_info(\"{idx_escaped}\")"),
                    QueryParams::None,
                )
                .await?;
            if let QueryResult::Rows { rows: c_rows, .. } = cols {
                for c in c_rows {
                    let seqno = c.first().and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                    let col_name = c.get(2).cloned().unwrap_or(SqlValue::Null);
                    rows.push(vec![
                        SqlValue::Text(table.to_string()),
                        SqlValue::Integer(if unique { 0 } else { 1 }),
                        SqlValue::Text(idx_name.clone()),
                        SqlValue::Integer(seqno),
                        col_name,
                        SqlValue::Text("A".into()),
                        SqlValue::Integer(0),
                        SqlValue::Null,
                        SqlValue::Null,
                        SqlValue::Text("YES".into()),
                        SqlValue::Text("BTREE".into()),
                        SqlValue::Text(String::new()),
                        SqlValue::Text(String::new()),
                    ]);
                }
            }
        }
    }

    let columns = [
        "Table",
        "Non_unique",
        "Key_name",
        "Seq_in_index",
        "Column_name",
        "Collation",
        "Cardinality",
        "Sub_part",
        "Packed",
        "Null",
        "Index_type",
        "Comment",
        "Index_comment",
    ]
    .into_iter()
    .map(|n| ColumnMeta::new(n, "TEXT"))
    .collect();

    Ok(QueryResult::Rows {
        columns,
        rows,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    })
}

/// Populate a lightweight ephemeral in-memory SQLite DB with live `information_schema` tables
/// so arbitrary read-only SQL queries from Navicat / DBeaver / DataGrip / SQLAlchemy execute safely.
fn query_virtual_information_schema(
    mgr: &DatabaseManager,
    user: &UserConfig,
    sql: &str,
    params: &QueryParams,
) -> Result<QueryResult> {
    let mut mem = Connection::open_in_memory().map_err(map_sqlite_err)?;
    mem.execute_batch(
        "CREATE TABLE SCHEMATA (
            CATALOG_NAME TEXT, SCHEMA_NAME TEXT, DEFAULT_CHARACTER_SET_NAME TEXT,
            DEFAULT_COLLATION_NAME TEXT, SQL_PATH TEXT
        );
        CREATE TABLE TABLES (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, TABLE_TYPE TEXT,
            ENGINE TEXT, VERSION INTEGER, ROW_FORMAT TEXT, TABLE_ROWS INTEGER,
            AVG_ROW_LENGTH INTEGER, DATA_LENGTH INTEGER, MAX_DATA_LENGTH INTEGER,
            INDEX_LENGTH INTEGER, DATA_FREE INTEGER, AUTO_INCREMENT INTEGER,
            CREATE_TIME TEXT, UPDATE_TIME TEXT, CHECK_TIME TEXT,
            TABLE_COLLATION TEXT, CHECKSUM TEXT, CREATE_OPTIONS TEXT, TABLE_COMMENT TEXT
        );
        CREATE TABLE COLUMNS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT,
            ORDINAL_POSITION INTEGER, COLUMN_DEFAULT TEXT, IS_NULLABLE TEXT, DATA_TYPE TEXT,
            CHARACTER_MAXIMUM_LENGTH INTEGER, CHARACTER_OCTET_LENGTH INTEGER,
            NUMERIC_PRECISION INTEGER, NUMERIC_SCALE INTEGER, DATETIME_PRECISION INTEGER,
            CHARACTER_SET_NAME TEXT, COLLATION_NAME TEXT, COLUMN_TYPE TEXT,
            COLUMN_KEY TEXT, EXTRA TEXT, PRIVILEGES TEXT, COLUMN_COMMENT TEXT,
            GENERATION_EXPRESSION TEXT
        );
        CREATE TABLE STATISTICS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, NON_UNIQUE INTEGER,
            INDEX_SCHEMA TEXT, INDEX_NAME TEXT, SEQ_IN_INDEX INTEGER, COLUMN_NAME TEXT,
            COLLATION TEXT, CARDINALITY INTEGER, SUB_PART INTEGER, PACKED TEXT,
            NULLABLE TEXT, INDEX_TYPE TEXT, COMMENT TEXT, INDEX_COMMENT TEXT
        );
        CREATE TABLE KEY_COLUMN_USAGE (
            CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT,
            ORDINAL_POSITION INTEGER, POSITION_IN_UNIQUE_CONSTRAINT INTEGER,
            REFERENCED_TABLE_SCHEMA TEXT, REFERENCED_TABLE_NAME TEXT, REFERENCED_COLUMN_NAME TEXT
        );
        CREATE TABLE VIEWS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, VIEW_DEFINITION TEXT,
            CHECK_OPTION TEXT, IS_UPDATABLE TEXT, DEFINER TEXT, SECURITY_TYPE TEXT,
            CHARACTER_SET_CLIENT TEXT, COLLATION_CONNECTION TEXT
        );",
    )
    .map_err(map_sqlite_err)?;

    for db_name in mgr.list_databases() {
        if !user.can_access_db(&db_name) {
            continue;
        }
        mem.execute(
            "INSERT INTO SCHEMATA VALUES ('def', ?, 'utf8mb4', 'utf8mb4_general_ci', NULL)",
            rusqlite::params![db_name],
        )
        .map_err(map_sqlite_err)?;

        let db_path = mgr.config().server.data_dir.join(&db_name).join("main.db");
        if !db_path.exists() {
            continue;
        }
        let Ok(conn) = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) else {
            continue;
        };

        let table_rows_map: std::collections::HashMap<String, u64> = mgr
            .get_db(&db_name)
            .map(|d| {
                d.columnar
                    .table_stats()
                    .into_iter()
                    .map(|t| (t.table_name.to_ascii_lowercase(), t.total_rows))
                    .collect()
            })
            .unwrap_or_default();

        if let Ok(tables) = introspect_user_tables(&conn) {
            for tbl in tables {
                let row_cnt = table_rows_map
                    .get(&tbl.name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0) as i64;
                mem.execute(
                    "INSERT INTO TABLES VALUES (
                        'def', ?, ?, 'BASE TABLE', 'RustSQL', 10, 'Dynamic', ?,
                        0, 0, 0, 0, 0, NULL, NULL, NULL, NULL, 'utf8mb4_general_ci', NULL, '', ''
                    )",
                    rusqlite::params![db_name, tbl.name, row_cnt],
                )
                .map_err(map_sqlite_err)?;

                for (pos, col) in tbl.columns.iter().enumerate() {
                    let decl = if col.decl_type.is_empty() {
                        "TEXT"
                    } else {
                        col.decl_type.as_str()
                    };
                    let data_type = decl.split('(').next().unwrap_or(decl).to_ascii_lowercase();
                    let is_nullable = if col.not_null { "NO" } else { "YES" };
                    let col_key = if col.pk > 0 { "PRI" } else { "" };

                    mem.execute(
                        "INSERT INTO COLUMNS VALUES (
                            'def', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL,
                            'utf8mb4', 'utf8mb4_general_ci', ?, ?, '', 'select,insert,update,references', '', ''
                        )",
                        rusqlite::params![
                            db_name,
                            tbl.name,
                            col.name,
                            (pos + 1) as i64,
                            col.default_value,
                            is_nullable,
                            data_type,
                            decl.to_ascii_lowercase(),
                            col_key,
                        ],
                    )
                    .map_err(map_sqlite_err)?;

                    if col.pk > 0 {
                        mem.execute(
                            "INSERT INTO KEY_COLUMN_USAGE VALUES (
                                'def', ?, 'PRIMARY', 'def', ?, ?, ?, ?, NULL, NULL, NULL, NULL
                            )",
                            rusqlite::params![db_name, db_name, tbl.name, col.name, col.pk],
                        )
                        .map_err(map_sqlite_err)?;
                    }
                }
            }
        }
    }

    // Lock down the ephemeral DB strictly to read-only SELECT before running any user SQL
    // (blocks ATTACH, DETACH, writes, PRAGMA mutations, and multi-statement tricks).
    install_strict_readonly_authorizer(&mut mem)?;

    // Rewrite `information_schema.` (case-insensitive, with or without backticks) -> `main.`
    let rewritten = strip_information_schema_qualifier(sql);
    execute_on_conn(&mem, &rewritten, params)
}

fn strip_information_schema_qualifier(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.chars().collect();
    let lower: String = sql.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut i = 0;

    while i < lower_bytes.len() {
        let rest = &lower[i..];
        if rest.starts_with("`information_schema`.") {
            out.push_str("main.");
            i += "`information_schema`.".len();
        } else if rest.starts_with("\"information_schema\".") {
            out.push_str("main.");
            i += "\"information_schema\".".len();
        } else if rest.starts_with("information_schema.") {
            out.push_str("main.");
            i += "information_schema.".len();
        } else {
            // Advance one UTF-8 character safely
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    let _ = chars;
    out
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

fn split_ci_once<'a>(s: &'a str, pat: &str) -> Option<(&'a str, &'a str)> {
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

fn unquote_ident(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '`' || c == '"' || c == '[' || c == ']')
        .to_string()
}

fn extract_from_db(sql: &str) -> Option<String> {
    let (_, after) = split_ci_once(sql, " FROM ").or_else(|| split_ci_once(sql, " IN "))?;
    let tok = after.split_whitespace().next()?;
    Some(unquote_ident(tok))
}

fn parse_table_and_opt_db(after_from: &str, default_db: &str) -> (String, String) {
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

fn parse_qualified_table(raw: &str, default_db: &str) -> (String, String) {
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
