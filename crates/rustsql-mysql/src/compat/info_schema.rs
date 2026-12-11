use rusqlite::Connection;
use rustsql_common::{QueryParams, QueryResult, Result, UserConfig};
use rustsql_engine::DatabaseManager;
use rustsql_engine::sqlite_util::{
    execute_on_conn, install_strict_readonly_authorizer, introspect_user_tables, map_sqlite_err,
};

/// Lexically scan SQL outside single-quoted string literals and comments to detect
/// genuine `information_schema.` table references (avoiding false positives on string literals).
pub(super) fn references_information_schema_outside_literals(sql: &str) -> bool {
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
        if let Some(rest) = lower.get(i..) {
            let word_boundary = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if (word_boundary && rest.starts_with("information_schema."))
                || rest.starts_with("`information_schema`.")
                || rest.starts_with("\"information_schema\".")
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Populate a lightweight ephemeral in-memory SQLite DB with live `information_schema` tables
/// so arbitrary read-only SQL queries from Navicat / DBeaver / DataGrip / SQLAlchemy execute safely.
pub(super) fn query_virtual_information_schema(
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
        populate_database_metadata(&mem, mgr, &db_name)?;
    }

    // Lock down the ephemeral DB strictly to read-only SELECT before running any user SQL
    // (blocks ATTACH, DETACH, writes, PRAGMA mutations, and multi-statement tricks).
    install_strict_readonly_authorizer(&mut mem)?;

    // Rewrite `information_schema.` (case-insensitive, with or without backticks) -> `main.`
    let rewritten = strip_information_schema_qualifier(sql);
    execute_on_conn(&mem, &rewritten, params)
}

fn populate_database_metadata(
    mem: &Connection,
    mgr: &DatabaseManager,
    db_name: &str,
) -> Result<()> {
    mem.execute(
        "INSERT INTO SCHEMATA VALUES ('def', ?, 'utf8mb4', 'utf8mb4_general_ci', NULL)",
        rusqlite::params![db_name],
    )
    .map_err(map_sqlite_err)?;

    let db_path = mgr.config().server.data_dir.join(db_name).join("main.db");
    if !db_path.exists() {
        return Ok(());
    }
    let Ok(conn) =
        Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return Ok(());
    };

    let table_rows_map: std::collections::HashMap<String, u64> = mgr
        .get_db(db_name)
        .map(|d| {
            d.columnar
                .table_stats()
                .into_iter()
                .map(|t| (t.table_name.to_ascii_lowercase(), t.total_rows))
                .collect()
        })
        .unwrap_or_default();

    let Ok(tables) = introspect_user_tables(&conn) else {
        return Ok(());
    };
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
                mem.execute(
                    "INSERT INTO STATISTICS VALUES (
                        'def', ?, ?, 0, ?, 'PRIMARY', ?, ?, 'A', 0, NULL, NULL, ?, 'BTREE', '', ''
                    )",
                    rusqlite::params![db_name, tbl.name, db_name, col.pk, col.name, is_nullable],
                )
                .map_err(map_sqlite_err)?;
            }
        }

        // Populate secondary / explicit indexes into information_schema.STATISTICS
        let escaped_tbl = tbl.name.replace('"', "\"\"");
        if let Ok(mut idx_stmt) = conn.prepare(&format!("PRAGMA index_list(\"{escaped_tbl}\")"))
            && let Ok(idx_rows) = idx_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3).unwrap_or_default(),
                ))
            })
        {
            for idx_item in idx_rows.flatten() {
                let (idx_name, is_unique, origin) = idx_item;
                if origin.eq_ignore_ascii_case("pk") {
                    continue;
                }
                let escaped_idx = idx_name.replace('"', "\"\"");
                if let Ok(mut col_stmt) =
                    conn.prepare(&format!("PRAGMA index_info(\"{escaped_idx}\")"))
                    && let Ok(col_rows) = col_stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })
                {
                    let non_unique = if is_unique != 0 { 0i64 } else { 1i64 };
                    for (seqno, col_opt) in col_rows.flatten() {
                        if let Some(col_name) = col_opt {
                            mem.execute(
                                "INSERT INTO STATISTICS VALUES (
                                    'def', ?, ?, ?, ?, ?, ?, ?, 'A', 0, NULL, NULL, 'YES', 'BTREE', '', ''
                                )",
                                rusqlite::params![
                                    db_name,
                                    tbl.name,
                                    non_unique,
                                    db_name,
                                    idx_name,
                                    seqno + 1,
                                    col_name,
                                ],
                            )
                            .map_err(map_sqlite_err)?;
                        }
                    }
                }
            }
        }
    }

    // Populate user views into information_schema.VIEWS and information_schema.TABLES
    if let Ok(mut view_stmt) = conn.prepare(
        "SELECT name, COALESCE(sql, '') FROM sqlite_master \
         WHERE type = 'view' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%' \
         ORDER BY name",
    ) && let Ok(view_rows) = view_stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        for (vname, vsql) in view_rows.flatten() {
            mem.execute(
                "INSERT INTO VIEWS VALUES (
                    'def', ?, ?, ?, 'NONE', 'NO', 'root@%', 'DEFINER', 'utf8mb4', 'utf8mb4_general_ci'
                )",
                rusqlite::params![db_name, vname, vsql],
            )
            .map_err(map_sqlite_err)?;
            mem.execute(
                "INSERT INTO TABLES VALUES (
                    'def', ?, ?, 'VIEW', NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'VIEW'
                )",
                rusqlite::params![db_name, vname],
            )
            .map_err(map_sqlite_err)?;
        }
    }
    Ok(())
}

fn strip_information_schema_qualifier(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let lower = sql.to_ascii_lowercase();
    let bytes = sql.as_bytes();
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
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("/*");
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if let Some(rest) = lower.get(i..) {
            let word_boundary = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if rest.starts_with("`information_schema`.") {
                out.push_str("main.");
                i += "`information_schema`.".len();
                continue;
            }
            if rest.starts_with("\"information_schema\".") {
                out.push_str("main.");
                i += "\"information_schema\".".len();
                continue;
            }
            if word_boundary && rest.starts_with("information_schema.") {
                out.push_str("main.");
                i += "information_schema.".len();
                continue;
            }
        }
        if let Some(ch) = sql[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
