use super::{
    CompatOutcome, check_db_access, extract_from_db, parse_qualified_table,
    parse_table_and_opt_db, split_ci_once,
};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryParams, QueryResult, Result, SqlValue, UserConfig,
};
use rustsql_engine::DatabaseManager;
use std::time::Instant;

pub(super) async fn handle_show_command(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    upper: &str,
    start: Instant,
) -> Result<CompatOutcome> {
    let res = if upper.starts_with("SHOW DATABASES") || upper.starts_with("SHOW SCHEMAS") {
        show_databases(mgr, user, start)
    } else if upper.starts_with("SHOW TABLES") || upper.starts_with("SHOW FULL TABLES") {
        show_tables(mgr, current_db, user, sql, upper, start).await?
    } else if upper.starts_with("SHOW COLUMNS FROM ")
        || upper.starts_with("SHOW FULL COLUMNS FROM ")
        || upper.starts_with("SHOW FIELDS FROM ")
        || upper.starts_with("SHOW FULL FIELDS FROM ")
    {
        let full = upper.contains(" FULL ");
        let after_from = split_ci_once(sql, " FROM ").map(|(_, r)| r).unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        show_columns_for_table(mgr, &target_db, user, &tbl, full, start).await?
    } else if upper.starts_with("SHOW CREATE TABLE ") {
        show_create_table(mgr, current_db, user, sql, start).await?
    } else if upper.starts_with("SHOW INDEX") || upper.starts_with("SHOW KEYS") {
        let after_from = split_ci_once(sql, " FROM ")
            .or_else(|| split_ci_once(sql, " IN "))
            .map(|(_, r)| r)
            .unwrap_or("");
        let (tbl, target_db) = parse_table_and_opt_db(after_from, current_db);
        check_db_access(user, &target_db)?;
        show_indexes_for_table(mgr, &target_db, &tbl, start).await?
    } else if upper.starts_with("SHOW TABLE STATUS") {
        show_table_status(mgr, current_db, user, sql, start).await?
    } else if upper.starts_with("SHOW VARIABLES")
        || upper.starts_with("SHOW GLOBAL VARIABLES")
        || upper.starts_with("SHOW SESSION VARIABLES")
    {
        show_variables(start)
    } else {
        show_static_metadata(upper, start)
    };

    Ok(CompatOutcome::Handled(res))
}

fn show_databases(mgr: &DatabaseManager, user: &UserConfig, start: Instant) -> QueryResult {
    let rows = mgr
        .list_databases()
        .into_iter()
        .filter(|d| user.can_access_db(d))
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
    Ok(rows_result(columns, rows, start))
}

async fn show_create_table(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let rest = sql[18..].trim();
    let (tbl, target_db) = parse_qualified_table(rest, current_db);
    check_db_access(user, &target_db)?;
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
    Ok(rows_result(
        vec![
            ColumnMeta::new("Table", "TEXT"),
            ColumnMeta::new("Create Table", "TEXT"),
        ],
        rows,
        start,
    ))
}

async fn show_table_status(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    start: Instant,
) -> Result<QueryResult> {
    let target_db = extract_from_db(sql).unwrap_or_else(|| current_db.to_string());
    check_db_access(user, &target_db)?;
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
            let cnt = row_counts
                .get(&tbl_name.to_ascii_lowercase())
                .copied()
                .unwrap_or(0);
            rows.push(vec![
                SqlValue::Text(tbl_name.to_string()),
                SqlValue::Text("RustSQL".into()),
                SqlValue::Integer(10),
                SqlValue::Text("Dynamic".into()),
                SqlValue::Integer(cnt),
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
            ]);
        }
    }
    let columns = [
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
    Ok(rows_result(columns, rows, start))
}

fn show_variables(start: Instant) -> QueryResult {
    let vars = [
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
        ("version", concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION"))),
        ("version_comment", "RustSQL (SQLite + DataFusion OLAP)"),
    ];
    let rows = vars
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

fn show_static_metadata(upper: &str, start: Instant) -> QueryResult {
    if upper.starts_with("SHOW ENGINES") {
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

    if upper.starts_with("SHOW COLLATION") {
        return rows_result(
            vec![
                ColumnMeta::new("Collation", "TEXT"),
                ColumnMeta::new("Charset", "TEXT"),
                ColumnMeta::new("Id", "INTEGER"),
                ColumnMeta::new("Default", "TEXT"),
                ColumnMeta::new("Compiled", "TEXT"),
                ColumnMeta::new("Sortlen", "INTEGER"),
            ],
            vec![vec![
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Integer(45),
                SqlValue::Text("Yes".into()),
                SqlValue::Text("Yes".into()),
                SqlValue::Integer(1),
            ]],
            start,
        );
    }

    if upper.starts_with("SHOW CHARACTER SET") || upper.starts_with("SHOW CHARSET") {
        return rows_result(
            vec![
                ColumnMeta::new("Charset", "TEXT"),
                ColumnMeta::new("Description", "TEXT"),
                ColumnMeta::new("Default collation", "TEXT"),
                ColumnMeta::new("Maxlen", "INTEGER"),
            ],
            vec![vec![
                SqlValue::Text("utf8mb4".into()),
                SqlValue::Text("UTF-8 Unicode".into()),
                SqlValue::Text("utf8mb4_general_ci".into()),
                SqlValue::Integer(4),
            ]],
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

    if upper.starts_with("SHOW STATUS")
        || upper.starts_with("SHOW GLOBAL STATUS")
        || upper.starts_with("SHOW SESSION STATUS")
    {
        return rows_result(
            vec![
                ColumnMeta::new("Variable_name", "TEXT"),
                ColumnMeta::new("Value", "TEXT"),
            ],
            vec![vec![
                SqlValue::Text("Uptime".into()),
                SqlValue::Text("1".into()),
            ]],
            start,
        );
    }

    rows_result(vec![ColumnMeta::new("Info", "TEXT")], vec![], start)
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

    Ok(rows_result(columns, rows, start))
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
