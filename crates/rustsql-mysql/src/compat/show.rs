use super::dialect::unwrap_mysql_versioned_comments;
use super::info_schema::{VIRTUAL_INFO_SCHEMA_TABLES, parse_trigger_timing_and_event};
use super::{
    CompatOutcome, check_db_access_with_mgr, extract_from_db, normalize_upper_outside_quotes,
    parse_qualified_table, parse_table_and_opt_db, split_ci_once, unquote_ident,
};
use rusqlite::Connection;
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue, UserConfig,
};
use rustsql_engine::DatabaseManager;
use rustsql_engine::security::PRIV_SELECT;
use rustsql_engine::sqlite_util::{
    execute_on_conn, install_strict_readonly_authorizer, map_sqlite_err,
};
use std::time::Instant;

pub(super) async fn handle_show_command(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    raw_sql: &str,
    start: Instant,
) -> Result<CompatOutcome> {
    let unwrapped = unwrap_mysql_versioned_comments(raw_sql);
    let sql = unwrapped.trim();
    let upper = normalize_upper_outside_quotes(sql);
    let res = if upper.starts_with("SHOW DATABASES") || upper.starts_with("SHOW SCHEMAS") {
        filter_show_result(show_databases(mgr, user, start), sql, 0).await?
    } else if upper.starts_with("SHOW TABLES") || upper.starts_with("SHOW FULL TABLES") {
        let raw = show_tables(mgr, current_db, user, sql, &upper, start).await?;
        filter_show_result(raw, sql, 0).await?
    } else if upper.starts_with("SHOW COLUMNS FROM ")
        || upper.starts_with("SHOW FULL COLUMNS FROM ")
        || upper.starts_with("SHOW FIELDS FROM ")
        || upper.starts_with("SHOW FULL FIELDS FROM ")
        || upper.starts_with("SHOW COLUMNS IN ")
        || upper.starts_with("SHOW FULL COLUMNS IN ")
        || upper.starts_with("SHOW FIELDS IN ")
        || upper.starts_with("SHOW FULL FIELDS IN ")
    {
        let full = upper.contains(" FULL ");
        let after_from = split_ci_once(sql, " FROM ")
            .or_else(|| split_ci_once(sql, " IN "))
            .map(|(_, r)| r)
            .unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        let raw = show_columns_for_table(mgr, &target_db, user, &tbl, full, start).await?;
        filter_show_result(raw, sql, 0).await?
    } else if upper.starts_with("SHOW CREATE TABLE ") {
        show_create_table(mgr, current_db, user, sql, start).await?
    } else if upper.starts_with("SHOW CREATE VIEW ") {
        show_create_view(mgr, current_db, user, sql, start).await?
    } else if upper.starts_with("SHOW CREATE TRIGGER ") {
        show_create_trigger(mgr, current_db, user, sql, start).await?
    } else if upper.starts_with("SHOW CREATE DATABASE ")
        || upper.starts_with("SHOW CREATE SCHEMA ")
    {
        show_create_database(mgr, user, sql, start)?
    } else if upper.starts_with("SHOW CREATE PROCEDURE ")
        || upper.starts_with("SHOW CREATE FUNCTION ")
        || upper.starts_with("SHOW CREATE EVENT ")
    {
        show_create_empty_object(&upper, start)
    } else if upper.starts_with("SHOW INDEX") || upper.starts_with("SHOW KEYS") {
        let after_from = split_ci_once(sql, " FROM ")
            .or_else(|| split_ci_once(sql, " IN "))
            .map(|(_, r)| r)
            .unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        check_db_access_with_mgr(mgr, user, &target_db)?;
        let snap = mgr.security().snapshot();
        if snap.user(&user.username).is_some()
            && !snap.has_table_privilege(&user.username, &target_db, &tbl, PRIV_SELECT)
        {
            return Err(RustSqlError::Permission(format!(
                "permission denied: user '{}' lacks SELECT privilege on '{target_db}.{tbl}'",
                user.username
            )));
        }
        let raw = show_indexes_for_table(mgr, &target_db, user, &tbl, start).await?;
        filter_show_result(raw, sql, 2).await?
    } else if upper.starts_with("SHOW TABLE STATUS") {
        let raw = show_table_status(mgr, current_db, user, sql, start).await?;
        filter_show_result(raw, sql, 0).await?
    } else if upper.starts_with("SHOW TRIGGERS") {
        // Per MySQL spec, `SHOW TRIGGERS LIKE 'pat'` matches Table (column index 2), not Trigger name.
        let raw = show_triggers(mgr, current_db, user, sql, start).await?;
        filter_show_result(raw, sql, 2).await?
    } else if upper.starts_with("SHOW FUNCTION STATUS")
        || upper.starts_with("SHOW PROCEDURE STATUS")
    {
        filter_show_result(show_routine_status(start), sql, 1).await?
    } else if upper.starts_with("SHOW EVENTS") {
        filter_show_result(show_events(start), sql, 1).await?
    } else if upper.starts_with("SHOW GRANTS") {
        show_grants(user, start)
    } else if upper.starts_with("SHOW VARIABLES")
        || upper.starts_with("SHOW GLOBAL VARIABLES")
        || upper.starts_with("SHOW SESSION VARIABLES")
    {
        filter_show_result(show_variables(start), sql, 0).await?
    } else if upper.starts_with("SHOW STATUS")
        || upper.starts_with("SHOW GLOBAL STATUS")
        || upper.starts_with("SHOW SESSION STATUS")
    {
        filter_show_result(show_status(start), sql, 0).await?
    } else if upper.starts_with("SHOW COLLATION") {
        filter_show_result(show_collations(start), sql, 0).await?
    } else if upper.starts_with("SHOW CHARACTER SET") || upper.starts_with("SHOW CHARSET") {
        filter_show_result(show_charsets(start), sql, 0).await?
    } else {
        show_static_metadata(&upper, current_db, user, start)
    };

    Ok(CompatOutcome::Handled(res))
}

fn show_databases(mgr: &DatabaseManager, user: &UserConfig, start: Instant) -> QueryResult {
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    let rows = mgr
        .list_databases()
        .into_iter()
        .filter(|d| {
            if has_sec {
                snap.can_access_db(&user.username, d)
            } else {
                user.can_access_db(d)
            }
        })
        .map(|d| vec![SqlValue::Text(d)])
        .collect();
    rows_result(vec![ColumnMeta::new("Database", "TEXT")], rows, start)
}

async fn show_tables(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    upper: &str,
    start: Instant,
) -> Result<QueryResult> {
    let full = upper.starts_with("SHOW FULL TABLES");
    let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
    if target_db.eq_ignore_ascii_case("information_schema") {
        let rows = VIRTUAL_INFO_SCHEMA_TABLES
            .iter()
            .map(|&name| {
                if full {
                    vec![
                        SqlValue::Text(name.to_string()),
                        SqlValue::Text("SYSTEM VIEW".to_string()),
                    ]
                } else {
                    vec![SqlValue::Text(name.to_string())]
                }
            })
            .collect();
        let mut columns = vec![ColumnMeta::new("Tables_in_information_schema", "TEXT")];
        if full {
            columns.push(ColumnMeta::new("Table_type", "TEXT"));
        }
        return Ok(rows_result(columns, rows, start));
    }

    check_db_access_with_mgr(mgr, user, &target_db)?;
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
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
            if let Some(n_str) = name.as_str() {
                if db.columnar.is_shadow_table(&n_str.to_ascii_lowercase()) {
                    continue;
                }
                if has_sec && !snap.is_table_visible(&user.username, &target_db, n_str) {
                    continue;
                }
            }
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
    Ok(rows_result(columns, rows, start))
}

fn extract_show_create_target(sql: &str) -> String {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    // Skip `SHOW CREATE <KIND> [IF NOT EXISTS]`
    let mut idx = 3;
    if tokens.len() >= idx + 3
        && tokens[idx].eq_ignore_ascii_case("IF")
        && tokens[idx + 1].eq_ignore_ascii_case("NOT")
        && tokens[idx + 2].eq_ignore_ascii_case("EXISTS")
    {
        idx += 3;
    }
    tokens.get(idx).copied().unwrap_or("").to_string()
}

fn is_internal_hidden_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("_rustsql_") || lower.starts_with("sqlite_")
}

async fn show_create_table(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let rest = extract_show_create_target(sql);
    let (tbl, target_db) = parse_qualified_table(&rest, current_db);
    check_db_access_with_mgr(mgr, user, &target_db)?;
    let snap = mgr.security().snapshot();
    if snap.user(&user.username).is_some() {
        if !snap.has_table_privilege(&user.username, &target_db, &tbl, PRIV_SELECT) {
            return Err(RustSqlError::Permission(format!(
                "permission denied: user '{}' lacks SELECT privilege on '{target_db}.{tbl}'",
                user.username
            )));
        }
        if snap.has_denied_columns(&user.username, &target_db, &tbl) {
            return Err(RustSqlError::Permission(format!(
                "permission denied: SHOW CREATE TABLE restricted on '{target_db}.{tbl}' due to column policies"
            )));
        }
    }
    let columns = vec![
        ColumnMeta::new("Table", "TEXT"),
        ColumnMeta::new("Create Table", "TEXT"),
    ];
    if is_internal_hidden_name(&tbl) {
        return Ok(rows_result(columns, vec![], start));
    }
    let db = mgr.get_db(&target_db)?;
    let res = db
        .readers
        .query(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND lower(name)=lower(?)"
                .to_string(),
            QueryParams::Positional(vec![SqlValue::Text(tbl)]),
        )
        .await?;
    let rows = match res {
        QueryResult::Rows { rows, .. } => rows,
        _ => vec![],
    };
    Ok(rows_result(columns, rows, start))
}

async fn show_create_view(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let rest = extract_show_create_target(sql);
    let (view_name, target_db) = parse_qualified_table(&rest, current_db);
    check_db_access_with_mgr(mgr, user, &target_db)?;
    let snap = mgr.security().snapshot();
    if snap.user(&user.username).is_some() {
        if !snap.has_table_privilege(&user.username, &target_db, &view_name, PRIV_SELECT) {
            return Err(RustSqlError::Permission(format!(
                "permission denied: user '{}' lacks SELECT privilege on '{target_db}.{view_name}'",
                user.username
            )));
        }
        if snap.is_restricted_for_db(&user.username, &target_db) {
            return Err(RustSqlError::Permission(format!(
                "permission denied: SHOW CREATE VIEW restricted on '{target_db}.{view_name}' under active security policies"
            )));
        }
    }
    let columns = vec![
        ColumnMeta::new("View", "TEXT"),
        ColumnMeta::new("Create View", "TEXT"),
        ColumnMeta::new("character_set_client", "TEXT"),
        ColumnMeta::new("collation_connection", "TEXT"),
    ];
    if is_internal_hidden_name(&view_name) {
        return Ok(rows_result(columns, vec![], start));
    }
    let db = mgr.get_db(&target_db)?;
    let res = db
        .readers
        .query(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='view' AND lower(name)=lower(?)"
                .to_string(),
            QueryParams::Positional(vec![SqlValue::Text(view_name)]),
        )
        .await?;
    let mut rows = Vec::new();
    if let QueryResult::Rows { rows: raw, .. } = res {
        for r in raw {
            let name = r.first().cloned().unwrap_or(SqlValue::Null);
            let ddl = r.get(1).cloned().unwrap_or(SqlValue::Text(String::new()));
            rows.push(vec![
                name,
                ddl,
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
            ]);
        }
    }
    Ok(rows_result(columns, rows, start))
}

async fn show_create_trigger(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let rest = extract_show_create_target(sql);
    let (trig_name, target_db) = parse_qualified_table(&rest, current_db);
    check_db_access_with_mgr(mgr, user, &target_db)?;
    let columns = vec![
        ColumnMeta::new("Trigger", "TEXT"),
        ColumnMeta::new("sql_mode", "TEXT"),
        ColumnMeta::new("SQL Original Statement", "TEXT"),
        ColumnMeta::new("character_set_client", "TEXT"),
        ColumnMeta::new("collation_connection", "TEXT"),
        ColumnMeta::new("Database Collation", "TEXT"),
        ColumnMeta::new("Created", "TEXT"),
    ];
    if is_internal_hidden_name(&trig_name) {
        return Ok(rows_result(columns, vec![], start));
    }
    let db = mgr.get_db(&target_db)?;
    let res = db
        .readers
        .query(
            "SELECT name, tbl_name, COALESCE(sql, '') FROM sqlite_master WHERE type='trigger' AND lower(name)=lower(?)"
                .to_string(),
            QueryParams::Positional(vec![SqlValue::Text(trig_name)]),
        )
        .await?;
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    let mut rows = Vec::new();
    if let QueryResult::Rows { rows: raw, .. } = res {
        for r in raw {
            let tbl = r.get(1).and_then(|v| v.as_str()).unwrap_or("");
            if has_sec && !snap.is_table_visible(&user.username, &target_db, tbl) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: user '{}' lacks SELECT privilege on trigger table '{target_db}.{tbl}'",
                    user.username
                )));
            }
            let name = r.first().cloned().unwrap_or(SqlValue::Null);
            let ddl = r.get(2).cloned().unwrap_or(SqlValue::Text(String::new()));
            rows.push(vec![
                name,
                SqlValue::Text("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION".into()),
                ddl,
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Null,
            ]);
        }
    }
    Ok(rows_result(columns, rows, start))
}

fn show_create_database(
    mgr: &DatabaseManager,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let db_name = unquote_ident(&extract_show_create_target(sql));
    check_db_access_with_mgr(mgr, user, &db_name)?;
    let db = mgr.get_db(&db_name)?;
    let ddl = if let Some(ref fed) = db.federated {
        let opts = fed.options();
        let def = rustsql_engine::federated::FederatedDbOptions::default();
        let mut parts = vec![format!("upstream = '{}'", opts.upstream.replace('\'', "''"))];
        if opts.version_poll_secs != def.version_poll_secs {
            parts.push(format!("version_poll_secs = {}", opts.version_poll_secs));
        }
        if opts.schema_sync_secs != def.schema_sync_secs {
            parts.push(format!("schema_sync_secs = {}", opts.schema_sync_secs));
        }
        if opts.max_upstream_concurrency != def.max_upstream_concurrency {
            parts.push(format!(
                "max_upstream_concurrency = {}",
                opts.max_upstream_concurrency
            ));
        }
        if opts.upstream_query_timeout_secs != def.upstream_query_timeout_secs {
            parts.push(format!(
                "upstream_query_timeout_secs = {}",
                opts.upstream_query_timeout_secs
            ));
        }
        if opts.l1_max_memory_mb != def.l1_max_memory_mb {
            parts.push(format!("l1_max_memory_mb = {}", opts.l1_max_memory_mb));
        }
        if opts.l1_max_disk_gb != def.l1_max_disk_gb {
            parts.push(format!("l1_max_disk_gb = {}", opts.l1_max_disk_gb));
        }
        if opts.l1_max_result_mb != def.l1_max_result_mb {
            parts.push(format!("l1_max_result_mb = {}", opts.l1_max_result_mb));
        }
        if opts.l2_max_disk_gb != def.l2_max_disk_gb {
            parts.push(format!("l2_max_disk_gb = {}", opts.l2_max_disk_gb));
        }
        if opts.partial_hit_max_rows != def.partial_hit_max_rows {
            parts.push(format!(
                "partial_hit_max_rows = {}",
                opts.partial_hit_max_rows
            ));
        }
        if opts.partial_hit_max_partitions != def.partial_hit_max_partitions {
            parts.push(format!(
                "partial_hit_max_partitions = {}",
                opts.partial_hit_max_partitions
            ));
        }
        if opts.refresh_cooldown_secs != def.refresh_cooldown_secs {
            parts.push(format!(
                "refresh_cooldown_secs = {}",
                opts.refresh_cooldown_secs
            ));
        }
        if opts.max_concurrent_loads != def.max_concurrent_loads {
            parts.push(format!(
                "max_concurrent_loads = {}",
                opts.max_concurrent_loads
            ));
        }
        format!(
            "CREATE DATABASE `{db_name}` TYPE DORIS_CACHE WITH ({})",
            parts.join(", ")
        )
    } else {
        format!(
            "CREATE DATABASE `{db_name}` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci */"
        )
    };
    Ok(rows_result(
        vec![
            ColumnMeta::new("Database", "TEXT"),
            ColumnMeta::new("Create Database", "TEXT"),
        ],
        vec![vec![SqlValue::Text(db_name), SqlValue::Text(ddl)]],
        start,
    ))
}

async fn show_triggers(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
    let columns = [
        "Trigger",
        "Event",
        "Table",
        "Statement",
        "Timing",
        "Created",
        "sql_mode",
        "Definer",
        "character_set_client",
        "collation_connection",
        "Database Collation",
    ]
    .into_iter()
    .map(|n| ColumnMeta::new(n, "TEXT"))
    .collect();

    if target_db.eq_ignore_ascii_case("information_schema") {
        return Ok(rows_result(columns, vec![], start));
    }
    check_db_access_with_mgr(mgr, user, &target_db)?;
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    let db = mgr.get_db(&target_db)?;
    let res = db
        .readers
        .query(
            "SELECT name, tbl_name, COALESCE(sql, '') FROM sqlite_master \
             WHERE type = 'trigger' \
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
            let name = r.first().and_then(|v| v.as_str()).unwrap_or("").to_string();
            let tbl = r.get(1).and_then(|v| v.as_str()).unwrap_or("").to_string();
            if has_sec && !snap.is_table_visible(&user.username, &target_db, &tbl) {
                continue;
            }
            let ddl = r.get(2).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let (timing, event) = parse_trigger_timing_and_event(&ddl);
            rows.push(vec![
                SqlValue::Text(name),
                SqlValue::Text(event.into()),
                SqlValue::Text(tbl),
                SqlValue::Text(ddl),
                SqlValue::Text(timing.into()),
                SqlValue::Null,
                SqlValue::Text("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION".into()),
                SqlValue::Text(format!("{}@%", user.username)),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
            ]);
        }
    }
    Ok(rows_result(columns, rows, start))
}

fn show_routine_status(start: Instant) -> QueryResult {
    let columns = [
        "Db",
        "Name",
        "Type",
        "Definer",
        "Modified",
        "Created",
        "Security_type",
        "Comment",
        "character_set_client",
        "collation_connection",
        "Database Collation",
    ]
    .into_iter()
    .map(|n| ColumnMeta::new(n, "TEXT"))
    .collect();
    rows_result(columns, vec![], start)
}

fn show_events(start: Instant) -> QueryResult {
    let columns = [
        "Db",
        "Name",
        "Definer",
        "Time zone",
        "Type",
        "Execute at",
        "Interval value",
        "Interval field",
        "Starts",
        "Ends",
        "Status",
        "Originator",
        "character_set_client",
        "collation_connection",
        "Database Collation",
    ]
    .into_iter()
    .map(|n| ColumnMeta::new(n, "TEXT"))
    .collect();
    rows_result(columns, vec![], start)
}

fn show_grants(user: &UserConfig, start: Instant) -> QueryResult {
    let col_name = format!("Grants for {}@%", user.username);
    let priv_desc = if user.role.is_admin() {
        "ALL PRIVILEGES"
    } else if user.role.can_write() {
        "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX"
    } else {
        "SELECT"
    };
    let rows: Vec<Vec<SqlValue>> = if user.databases.iter().any(|d| d == "*") {
        vec![vec![SqlValue::Text(format!(
            "GRANT {priv_desc} ON *.* TO `{}`@`%`",
            user.username
        ))]]
    } else {
        user.databases
            .iter()
            .map(|db| {
                vec![SqlValue::Text(format!(
                    "GRANT {priv_desc} ON `{db}`.* TO `{}`@`%`",
                    user.username
                ))]
            })
            .collect()
    };
    rows_result(vec![ColumnMeta::new(col_name, "TEXT")], rows, start)
}

async fn show_table_status(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
    let columns: Vec<ColumnMeta> = [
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
    .collect();

    if target_db.eq_ignore_ascii_case("information_schema") {
        let rows = VIRTUAL_INFO_SCHEMA_TABLES
            .iter()
            .map(|&name| {
                vec![
                    SqlValue::Text(name.to_string()),
                    SqlValue::Text("MEMORY".into()),
                    SqlValue::Integer(10),
                    SqlValue::Text("Fixed".into()),
                    SqlValue::Null,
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
        return Ok(rows_result(columns, rows, start));
    }

    check_db_access_with_mgr(mgr, user, &target_db)?;
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    let db = mgr.get_db(&target_db)?;
    let row_counts: std::collections::HashMap<String, i64> = db
        .columnar
        .table_stats()
        .into_iter()
        .map(|t| (t.table_name.to_ascii_lowercase(), t.total_rows as i64))
        .collect();
    let master = db
        .readers
        .query(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_rustsql_%' \
             ORDER BY name"
                .to_string(),
            QueryParams::None,
        )
        .await?;
    let mut rows = Vec::new();
    if let QueryResult::Rows { rows: tbl_rows, .. } = master {
        for r in tbl_rows {
            let Some(tbl_name) = r.first().and_then(|v| v.as_str()) else {
                continue;
            };
            if db.columnar.is_shadow_table(&tbl_name.to_ascii_lowercase()) {
                continue;
            }
            if has_sec && !snap.is_table_visible(&user.username, &target_db, tbl_name) {
                continue;
            }
            let (engine_name, cnt, data_len) = if let Some(ref fed) = db.federated {
                let (r, b) = fed.table_stats_for_mysql(tbl_name).unwrap_or((0, 0));
                ("DorisCache", r as i64, b as i64)
            } else {
                let c = row_counts
                    .get(&tbl_name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0);
                ("RustSQL", c, 0)
            };
            rows.push(vec![
                SqlValue::Text(tbl_name.to_string()),
                SqlValue::Text(engine_name.into()),
                SqlValue::Integer(10),
                SqlValue::Text("Dynamic".into()),
                SqlValue::Integer(cnt),
                SqlValue::Integer(0),
                SqlValue::Integer(data_len),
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
            ]);
        }
    }
    Ok(rows_result(columns, rows, start))
}

pub(super) fn system_variables() -> Vec<(&'static str, &'static str)> {
    vec![
        ("auto_increment_increment", "1"),
        ("auto_increment_offset", "1"),
        ("autocommit", "ON"),
        ("character_set_client", "utf8mb4"),
        ("character_set_connection", "utf8mb4"),
        ("character_set_database", "utf8mb4"),
        ("character_set_filesystem", "binary"),
        ("character_set_results", "utf8mb4"),
        ("character_set_server", "utf8mb4"),
        ("character_set_system", "utf8mb3"),
        ("collation_connection", "utf8mb4_general_ci"),
        ("collation_database", "utf8mb4_general_ci"),
        ("collation_server", "utf8mb4_general_ci"),
        ("default_storage_engine", "RustSQL"),
        ("event_scheduler", "OFF"),
        ("ft_min_word_len", "4"),
        ("group_concat_max_len", "1048576"),
        ("have_profiling", "NO"),
        ("hostname", "rustsql"),
        ("init_connect", ""),
        ("interactive_timeout", "28800"),
        ("license", "Apache-2.0"),
        ("lower_case_file_system", "ON"),
        ("lower_case_table_names", "1"),
        ("max_allowed_packet", "67108864"),
        ("max_connections", "2000"),
        ("net_read_timeout", "60"),
        ("net_write_timeout", "60"),
        ("performance_schema", "OFF"),
        ("port", "3307"),
        ("profiling", "OFF"),
        ("read_only", "OFF"),
        ("server_id", "1"),
        ("sql_mode", "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"),
        ("sql_select_limit", "18446744073709551615"),
        ("super_read_only", "OFF"),
        ("system_time_zone", "UTC"),
        ("time_zone", "UTC"),
        ("transaction_isolation", "SERIALIZABLE"),
        ("transaction_read_only", "OFF"),
        ("version", concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION"))),
        ("version_comment", "RustSQL (SQLite + DataFusion OLAP)"),
        ("version_compile_machine", std::env::consts::ARCH),
        ("version_compile_os", std::env::consts::OS),
        ("wait_timeout", "28800"),
    ]
}

pub(super) fn status_variables() -> &'static [(&'static str, &'static str)] {
    &[
        ("Questions", "1"),
        ("Threads_connected", "1"),
        ("Threads_running", "1"),
        ("Uptime", "1"),
    ]
}

fn show_variables(start: Instant) -> QueryResult {
    let rows = system_variables()
        .into_iter()
        .map(|(k, v)| vec![SqlValue::Text(k.into()), SqlValue::Text(v.into())])
        .collect();
    rows_result(
        vec![
            ColumnMeta::new("Variable_name", "TEXT"),
            ColumnMeta::new("Value", "TEXT"),
        ],
        rows,
        start,
    )
}

fn show_status(start: Instant) -> QueryResult {
    let rows = status_variables()
        .iter()
        .map(|&(k, v)| vec![SqlValue::Text(k.into()), SqlValue::Text(v.into())])
        .collect();
    rows_result(
        vec![
            ColumnMeta::new("Variable_name", "TEXT"),
            ColumnMeta::new("Value", "TEXT"),
        ],
        rows,
        start,
    )
}

fn show_create_empty_object(upper: &str, start: Instant) -> QueryResult {
    let cols: &[&str] = if upper.starts_with("SHOW CREATE PROCEDURE ") {
        &[
            "Procedure",
            "sql_mode",
            "Create Procedure",
            "character_set_client",
            "collation_connection",
            "Database Collation",
        ]
    } else if upper.starts_with("SHOW CREATE FUNCTION ") {
        &[
            "Function",
            "sql_mode",
            "Create Function",
            "character_set_client",
            "collation_connection",
            "Database Collation",
        ]
    } else {
        &[
            "Event",
            "sql_mode",
            "time_zone",
            "Create Event",
            "character_set_client",
            "collation_connection",
            "Database Collation",
        ]
    };
    rows_result(
        cols.iter().map(|&n| ColumnMeta::new(n, "TEXT")).collect(),
        vec![],
        start,
    )
}

fn show_collations(start: Instant) -> QueryResult {
    rows_result(
        vec![
            ColumnMeta::new("Collation", "TEXT"),
            ColumnMeta::new("Charset", "TEXT"),
            ColumnMeta::new("Id", "INTEGER"),
            ColumnMeta::new("Default", "TEXT"),
            ColumnMeta::new("Compiled", "TEXT"),
            ColumnMeta::new("Sortlen", "INTEGER"),
            ColumnMeta::new("Pad_attribute", "TEXT"),
        ],
        vec![
            vec![
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(45),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
                SqlValue::Text("PAD SPACE".into()),
            ],
            vec![
                SqlValue::Text("utf8mb4_unicode_ci".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(224),
                SqlValue::Text(String::new()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(8),
                SqlValue::Text("PAD SPACE".into()),
            ],
            vec![
                SqlValue::Text("utf8mb4_0900_ai_ci".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(255),
                SqlValue::Text(String::new()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(0),
                SqlValue::Text("NO PAD".into()),
            ],
            vec![
                SqlValue::Text("utf8mb4_bin".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(46),
                SqlValue::Text(String::new()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
                SqlValue::Text("PAD SPACE".into()),
            ],
            vec![
                SqlValue::Text("utf8_general_ci".into()),
                SqlValue::Text("utf8".into()),
                SqlValue::Integer(33),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
                SqlValue::Text("PAD SPACE".into()),
            ],
            vec![
                SqlValue::Text("latin1_swedish_ci".into()),
                SqlValue::Text("latin1".into()),
                SqlValue::Integer(8),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
                SqlValue::Text("PAD SPACE".into()),
            ],
            vec![
                SqlValue::Text("binary".into()),
                SqlValue::Text("binary".into()),
                SqlValue::Integer(63),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
                SqlValue::Text("NO PAD".into()),
            ],
        ],
        start,
    )
}

fn show_charsets(start: Instant) -> QueryResult {
    rows_result(
        vec![
            ColumnMeta::new("Charset", "TEXT"),
            ColumnMeta::new("Description", "TEXT"),
            ColumnMeta::new("Default collation", "TEXT"),
            ColumnMeta::new("Maxlen", "INTEGER"),
        ],
        vec![
            vec![
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("UTF-8 Unicode".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Integer(4),
            ],
            vec![
                SqlValue::Text("utf8".into()),
                SqlValue::Text("UTF-8 Unicode".into()),
                SqlValue::Text("utf8_general_ci".into()),
                SqlValue::Integer(3),
            ],
            vec![
                SqlValue::Text("utf8mb3".into()),
                SqlValue::Text("UTF-8 Unicode".into()),
                SqlValue::Text("utf8mb3_general_ci".into()),
                SqlValue::Integer(3),
            ],
            vec![
                SqlValue::Text("latin1".into()),
                SqlValue::Text("cp1252 West European".into()),
                SqlValue::Text("latin1_swedish_ci".into()),
                SqlValue::Integer(1),
            ],
            vec![
                SqlValue::Text("binary".into()),
                SqlValue::Text("Binary pseudo charset".into()),
                SqlValue::Text("binary".into()),
                SqlValue::Integer(1),
            ],
        ],
        start,
    )
}

fn show_static_metadata(
    upper: &str,
    current_db: &str,
    user: &UserConfig,
    start: Instant,
) -> QueryResult {
    if upper.starts_with("SHOW ENGINES") || upper.starts_with("SHOW STORAGE ENGINES") {
        return rows_result(
            vec![
                ColumnMeta::new("Engine", "TEXT"),
                ColumnMeta::new("Support", "TEXT"),
                ColumnMeta::new("Comment", "TEXT"),
                ColumnMeta::new("Transactions", "TEXT"),
                ColumnMeta::new("XA", "TEXT"),
                ColumnMeta::new("Savepoints", "TEXT"),
            ],
            vec![vec![
                SqlValue::Text("RustSQL".into()),
                SqlValue::Text("DEFAULT".into()),
                SqlValue::Text("SQLite WAL + Arrow/Parquet DataFusion OLAP".into()),
                SqlValue::Text("YES".into()),
                SqlValue::Text("NO".into()),
                SqlValue::Text("YES".into()),
            ]],
            start,
        );
    }

    if upper.starts_with("SHOW COUNT(*) WARNINGS") || upper.starts_with("SHOW COUNT(*) ERRORS") {
        let col = if upper.ends_with("ERRORS") {
            "@@session.error_count"
        } else {
            "@@session.warning_count"
        };
        return rows_result(
            vec![ColumnMeta::new(col, "INTEGER")],
            vec![vec![SqlValue::Integer(0)]],
            start,
        );
    }

    if upper.starts_with("SHOW WARNINGS") || upper.starts_with("SHOW ERRORS") {
        return rows_result(
            vec![
                ColumnMeta::new("Level", "TEXT"),
                ColumnMeta::new("Code", "INTEGER"),
                ColumnMeta::new("Message", "TEXT"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW PROFILES") {
        return rows_result(
            vec![
                ColumnMeta::new("Query_ID", "INTEGER"),
                ColumnMeta::new("Duration", "REAL"),
                ColumnMeta::new("Query", "TEXT"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW PROFILE") {
        return rows_result(
            vec![
                ColumnMeta::new("Status", "TEXT"),
                ColumnMeta::new("Duration", "REAL"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW PRIVILEGES") {
        return rows_result(
            vec![
                ColumnMeta::new("Privilege", "TEXT"),
                ColumnMeta::new("Context", "TEXT"),
                ColumnMeta::new("Comment", "TEXT"),
            ],
            vec![
                vec![
                    SqlValue::Text("Select".into()),
                    SqlValue::Text("Tables".into()),
                    SqlValue::Text("To retrieve rows from table".into()),
                ],
                vec![
                    SqlValue::Text("Insert".into()),
                    SqlValue::Text("Tables".into()),
                    SqlValue::Text("To insert data into tables".into()),
                ],
                vec![
                    SqlValue::Text("Update".into()),
                    SqlValue::Text("Tables".into()),
                    SqlValue::Text("To update existing rows".into()),
                ],
                vec![
                    SqlValue::Text("Delete".into()),
                    SqlValue::Text("Tables".into()),
                    SqlValue::Text("To delete existing rows".into()),
                ],
            ],
            start,
        );
    }

    if upper.starts_with("SHOW MASTER STATUS")
        || upper.starts_with("SHOW BINARY LOG STATUS")
    {
        return rows_result(
            vec![
                ColumnMeta::new("File", "TEXT"),
                ColumnMeta::new("Position", "INTEGER"),
                ColumnMeta::new("Binlog_Do_DB", "TEXT"),
                ColumnMeta::new("Binlog_Ignore_DB", "TEXT"),
                ColumnMeta::new("Executed_Gtid_Set", "TEXT"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW BINARY LOGS") || upper.starts_with("SHOW MASTER LOGS") {
        return rows_result(
            vec![
                ColumnMeta::new("Log_name", "TEXT"),
                ColumnMeta::new("File_size", "INTEGER"),
                ColumnMeta::new("Encrypted", "TEXT"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW PROCESSLIST") || upper.starts_with("SHOW FULL PROCESSLIST") {
        return rows_result(
            vec![
                ColumnMeta::new("Id", "INTEGER"),
                ColumnMeta::new("User", "TEXT"),
                ColumnMeta::new("Host", "TEXT"),
                ColumnMeta::new("db", "TEXT"),
                ColumnMeta::new("Command", "TEXT"),
                ColumnMeta::new("Time", "INTEGER"),
                ColumnMeta::new("State", "TEXT"),
                ColumnMeta::new("Info", "TEXT"),
            ],
            vec![vec![
                SqlValue::Integer(1),
                SqlValue::Text(user.username.clone()),
                SqlValue::Text("localhost".into()),
                SqlValue::Text(current_db.to_string()),
                SqlValue::Text("Query".into()),
                SqlValue::Integer(0),
                SqlValue::Text("executing".into()),
                SqlValue::Text("SHOW PROCESSLIST".into()),
            ]],
            start,
        );
    }

    if upper.starts_with("SHOW PLUGINS") {
        return rows_result(
            vec![
                ColumnMeta::new("Name", "TEXT"),
                ColumnMeta::new("Status", "TEXT"),
                ColumnMeta::new("Type", "TEXT"),
                ColumnMeta::new("Library", "TEXT"),
                ColumnMeta::new("License", "TEXT"),
            ],
            vec![],
            start,
        );
    }

    if upper.starts_with("SHOW OPEN TABLES") {
        return rows_result(
            vec![
                ColumnMeta::new("Database", "TEXT"),
                ColumnMeta::new("Table", "TEXT"),
                ColumnMeta::new("In_use", "INTEGER"),
                ColumnMeta::new("Name_locked", "INTEGER"),
            ],
            vec![],
            start,
        );
    }

    rows_result(vec![ColumnMeta::new("Info", "TEXT")], vec![], start)
}

/// Apply optional `LIKE 'pattern'` or `WHERE <expr>` filtering from a MySQL `SHOW ...` statement.
async fn filter_show_result(
    res: QueryResult,
    sql: &str,
    like_col_idx: usize,
) -> Result<QueryResult> {
    let Some(clause) = extract_show_filter_clause(sql) else {
        return Ok(res);
    };
    let QueryResult::Rows {
        columns,
        rows,
        engine,
        elapsed_us,
    } = res
    else {
        return Ok(res);
    };

    match clause {
        ShowFilter::Like(pattern) => {
            let filtered = rows
                .into_iter()
                .filter(|row| {
                    row.get(like_col_idx)
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| mysql_like_match(s, &pattern))
                })
                .collect();
            Ok(QueryResult::Rows {
                columns,
                rows: filtered,
                engine,
                elapsed_us,
            })
        }
        ShowFilter::Where(predicate) => {
            tokio::task::spawn_blocking(move || {
                let mut mem = Connection::open_in_memory().map_err(map_sqlite_err)?;
                let col_defs: Vec<String> = columns
                    .iter()
                    .map(|c| {
                        let name = c.name.replace('"', "\"\"");
                        let ty = if c.decl_type.eq_ignore_ascii_case("INTEGER") {
                            "INTEGER"
                        } else {
                            "TEXT"
                        };
                        format!("\"{name}\" {ty}")
                    })
                    .collect();
                let create_sql = format!("CREATE TABLE _show ({})", col_defs.join(", "));
                mem.execute(&create_sql, []).map_err(map_sqlite_err)?;

                let placeholders = vec!["?"; columns.len()].join(", ");
                let insert_sql = format!("INSERT INTO _show VALUES ({placeholders})");
                {
                    let mut stmt = mem.prepare(&insert_sql).map_err(map_sqlite_err)?;
                    for row in &rows {
                        let params: Vec<rusqlite::types::Value> = row
                            .iter()
                            .map(|v| match v {
                                SqlValue::Null => rusqlite::types::Value::Null,
                                SqlValue::Integer(i) => rusqlite::types::Value::Integer(*i),
                                SqlValue::Real(f) => rusqlite::types::Value::Real(*f),
                                SqlValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
                                SqlValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
                            })
                            .collect();
                        stmt.execute(rusqlite::params_from_iter(params))
                            .map_err(map_sqlite_err)?;
                    }
                }
                install_strict_readonly_authorizer(&mut mem)?;
                let started = Instant::now();
                let mut ticks = 0u32;
                mem.progress_handler(
                    10_000,
                    Some(move || {
                        ticks = ticks.saturating_add(1);
                        ticks > 200 || started.elapsed() > std::time::Duration::from_millis(400)
                    }),
                )
                .map_err(map_sqlite_err)?;
                let query_sql = format!("SELECT * FROM _show WHERE {predicate}");
                let filtered = execute_on_conn(&mem, &query_sql, &QueryParams::None)?;
                match filtered {
                    QueryResult::Rows { rows: f_rows, .. } => Ok(QueryResult::Rows {
                        columns,
                        rows: f_rows,
                        engine,
                        elapsed_us,
                    }),
                    other => Ok(other),
                }
            })
            .await
            .map_err(|e| {
                rustsql_common::RustSqlError::Internal(format!("SHOW WHERE task join error: {e}"))
            })?
        }
    }
}

enum ShowFilter {
    Like(String),
    Where(String),
}

fn extract_show_filter_clause(sql: &str) -> Option<ShowFilter> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < n {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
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
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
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
            let boundary = start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if boundary {
                let word = &sql[start..i];
                if word.eq_ignore_ascii_case("WHERE") {
                    let rest = sql[i..].trim();
                    if !rest.is_empty() {
                        return Some(ShowFilter::Where(rest.to_string()));
                    }
                    return None;
                }
                if word.eq_ignore_ascii_case("LIKE") {
                    let rest = sql[i..].trim();
                    if let Some(pat) = parse_sql_string_literal(rest) {
                        return Some(ShowFilter::Like(pat));
                    }
                    return None;
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

fn parse_sql_string_literal(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let quote = chars.next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            // Preserve `\%` / `\_` / `\\` escapes for LIKE matcher, unescape `\'` / `\"`
            if let Some(next) = chars.next() {
                if next == quote {
                    out.push(next);
                } else {
                    out.push('\\');
                    out.push(next);
                }
            }
        } else if c == quote {
            if chars.clone().next() == Some(quote) {
                chars.next();
                out.push(quote);
            } else {
                return Some(out);
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Case-insensitive MySQL `LIKE` pattern matcher supporting `%`, `_`, and `\` escapes (`\%`, `\_`, `\\`).
fn mysql_like_match(text: &str, pattern: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Token {
        AnySeq,
        AnyOne,
        Lit(char),
    }

    let mut toks = Vec::with_capacity(pattern.len());
    let mut p_chars = pattern.chars();
    while let Some(c) = p_chars.next() {
        match c {
            '\\' => {
                if let Some(next) = p_chars.next() {
                    toks.push(Token::Lit(next.to_ascii_lowercase()));
                } else {
                    toks.push(Token::Lit('\\'));
                }
            }
            '%' => {
                if !matches!(toks.last(), Some(Token::AnySeq)) {
                    toks.push(Token::AnySeq);
                }
            }
            '_' => toks.push(Token::AnyOne),
            other => toks.push(Token::Lit(other.to_ascii_lowercase())),
        }
    }

    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < toks.len() {
            match toks[pi] {
                Token::AnyOne => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                Token::Lit(ch) if ch == t[ti] => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                Token::AnySeq => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < toks.len() && matches!(toks[pi], Token::AnySeq) {
        pi += 1;
    }
    pi == toks.len()
}

pub(crate) async fn show_columns_for_table(
    mgr: &DatabaseManager,
    db_name: &str,
    user: &UserConfig,
    table: &str,
    full: bool,
    start: Instant,
) -> Result<QueryResult> {
    check_db_access_with_mgr(mgr, user, db_name)?;
    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    if has_sec && !snap.has_table_privilege(&user.username, db_name, table, PRIV_SELECT) {
        return Err(RustSqlError::Permission(format!(
            "permission denied: user '{}' lacks SELECT privilege on '{db_name}.{table}'",
            user.username
        )));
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
    if is_internal_hidden_name(table) {
        return Ok(rows_result(columns, vec![], start));
    }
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
            if has_sec
                && let Some(col_name) = name.as_str()
                && rustsql_engine::security::rewrite::is_col_denied_on_table_or_view(
                    &snap,
                    &user.username,
                    db_name,
                    table,
                    col_name,
                    db.columnar.as_ref(),
                )
            {
                continue;
            }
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

    Ok(rows_result(columns, rows, start))
}

async fn show_indexes_for_table(
    mgr: &DatabaseManager,
    db_name: &str,
    user: &UserConfig,
    table: &str,
    start: Instant,
) -> Result<QueryResult> {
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
    if is_internal_hidden_name(table) {
        return Ok(rows_result(columns, vec![], start));
    }

    let snap = mgr.security().snapshot();
    let has_sec = snap.user(&user.username).is_some();
    let db = mgr.get_db(db_name)?;
    let escaped = table.replace('"', "\"\"");
    let mut rows = Vec::new();

    // Synthesize `PRIMARY` rows from `PRAGMA table_info` so `INTEGER PRIMARY KEY` (which SQLite
    // omits from `PRAGMA index_list`) is visible in `SHOW INDEX` just like MySQL.
    if let Ok(QueryResult::Rows { rows: col_rows, .. }) = db
        .readers
        .query(format!("PRAGMA table_info(\"{escaped}\")"), QueryParams::None)
        .await
    {
        let mut pk_cols: Vec<(i64, String, bool)> = col_rows
            .into_iter()
            .filter_map(|r| {
                let pk_ord = r.get(5).and_then(SqlValue::as_i64).unwrap_or(0);
                if pk_ord <= 0 {
                    return None;
                }
                let name = r.get(1).and_then(SqlValue::as_str)?.to_string();
                if has_sec && snap.is_column_denied(&user.username, db_name, table, &name) {
                    return None;
                }
                let not_null = r.get(3).and_then(SqlValue::as_i64).unwrap_or(0) != 0;
                Some((pk_ord, name, not_null))
            })
            .collect();
        pk_cols.sort_by_key(|(ord, _, _)| *ord);
        for (pk_ord, col_name, not_null) in pk_cols {
            rows.push(vec![
                SqlValue::Text(table.to_string()),
                SqlValue::Integer(0),
                SqlValue::Text("PRIMARY".into()),
                SqlValue::Integer(pk_ord),
                SqlValue::Text(col_name),
                SqlValue::Text("A".into()),
                SqlValue::Integer(0),
                SqlValue::Null,
                SqlValue::Null,
                SqlValue::Text(if not_null { "" } else { "YES" }.into()),
                SqlValue::Text("BTREE".into()),
                SqlValue::Text(String::new()),
                SqlValue::Text(String::new()),
            ]);
        }
    }

    let idx_list = db
        .readers
        .query(format!("PRAGMA index_list(\"{escaped}\")"), QueryParams::None)
        .await?;

    if let QueryResult::Rows { rows: idxs, .. } = idx_list {
        for idx in idxs {
            let idx_name = idx
                .get(1)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let unique = idx.get(2).and_then(|v| v.as_i64()).unwrap_or(0) != 0;
            let origin = idx.get(3).and_then(|v| v.as_str()).unwrap_or("");
            if origin.eq_ignore_ascii_case("pk") {
                // Already emitted as `PRIMARY` above from `PRAGMA table_info`.
                continue;
            }
            let display_name = super::ddl::unscope_index_display_name(&idx_name).to_string();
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
                    if has_sec
                        && let Some(col_str) = col_name.as_str()
                        && snap.is_column_denied(&user.username, db_name, table, col_str)
                    {
                        continue;
                    }
                    rows.push(vec![
                        SqlValue::Text(table.to_string()),
                        SqlValue::Integer(if unique { 0 } else { 1 }),
                        SqlValue::Text(display_name.clone()),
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

    Ok(rows_result(columns, rows, start))
}

fn rows_result(columns: Vec<ColumnMeta>, rows: Vec<Vec<SqlValue>>, start: Instant) -> QueryResult {
    QueryResult::Rows {
        columns,
        rows,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}
