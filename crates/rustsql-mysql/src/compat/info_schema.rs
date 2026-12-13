use super::dialect::rewrite_mysql_dialect_sql;
use super::show::{status_variables, system_variables};
use chrono::Utc;
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rustsql_common::{ColumnMeta, QueryParams, QueryResult, Result, UserConfig};
use rustsql_engine::DatabaseManager;
use rustsql_engine::sqlite_util::{
    execute_on_conn, install_strict_readonly_authorizer, introspect_user_tables, map_sqlite_err,
};

pub(super) const VIRTUAL_INFO_SCHEMA_TABLES: &[&str] = &[
    "ADMINISTRABLE_ROLE_AUTHORIZATIONS",
    "APPLICABLE_ROLES",
    "CHARACTER_SETS",
    "CHECK_CONSTRAINTS",
    "COLLATIONS",
    "COLLATION_CHARACTER_SET_APPLICABILITY",
    "COLUMN_PRIVILEGES",
    "COLUMN_STATISTICS",
    "COLUMNS",
    "ENABLED_ROLES",
    "ENGINES",
    "EVENTS",
    "FILES",
    "GLOBAL_STATUS",
    "GLOBAL_VARIABLES",
    "INNODB_LOCKS",
    "INNODB_LOCK_WAITS",
    "INNODB_METRICS",
    "INNODB_TRX",
    "KEY_COLUMN_USAGE",
    "KEYWORDS",
    "OPTIMIZER_TRACE",
    "PARAMETERS",
    "PARTITIONS",
    "PLUGINS",
    "PROCESSLIST",
    "PROFILING",
    "REFERENTIAL_CONSTRAINTS",
    "RESOURCE_GROUPS",
    "ROLE_COLUMN_GRANTS",
    "ROLE_ROUTINE_GRANTS",
    "ROLE_TABLE_GRANTS",
    "ROUTINES",
    "SCHEMATA",
    "SCHEMATA_EXTENSIONS",
    "SCHEMA_PRIVILEGES",
    "SESSION_STATUS",
    "SESSION_VARIABLES",
    "STATISTICS",
    "ST_GEOMETRY_COLUMNS",
    "ST_SPATIAL_REFERENCE_SYSTEMS",
    "TABLES",
    "TABLESPACES",
    "TABLES_EXTENSIONS",
    "TABLE_CONSTRAINTS",
    "TABLE_CONSTRAINTS_EXTENSIONS",
    "TABLE_PRIVILEGES",
    "TRIGGERS",
    "USER_PRIVILEGES",
    "VIEWS",
    "VIEW_ROUTINE_USAGE",
    "VIEW_TABLE_USAGE",
];

const DYNAMIC_INFO_SCHEMA_TABLES: &[&str] = &[
    "schemata",
    "tables",
    "columns",
    "statistics",
    "key_column_usage",
    "table_constraints",
    "referential_constraints",
    "check_constraints",
    "views",
    "triggers",
    "routines",
    "parameters",
    "events",
    "partitions",
    "schema_privileges",
    "table_privileges",
    "column_privileges",
];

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
            if (word_boundary
                && (rest.starts_with("information_schema.")
                    || rest.starts_with("performance_schema.")))
                || rest.starts_with("`information_schema`.")
                || rest.starts_with("\"information_schema\".")
                || rest.starts_with("`performance_schema`.")
                || rest.starts_with("\"performance_schema\".")
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn create_virtual_info_schema_conn(
    current_db: &str,
    username: &str,
    populate_static: bool,
) -> Result<Connection> {
    let mem = Connection::open_in_memory().map_err(map_sqlite_err)?;
    register_mysql_compat_functions(&mem, current_db, username)?;
    mem.execute_batch(
        "CREATE TABLE SCHEMATA (
            CATALOG_NAME TEXT, SCHEMA_NAME TEXT, DEFAULT_CHARACTER_SET_NAME TEXT,
            DEFAULT_COLLATION_NAME TEXT, SQL_PATH TEXT, DEFAULT_ENCRYPTION TEXT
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
            GENERATION_EXPRESSION TEXT, SRS_ID INTEGER
        );
        CREATE TABLE STATISTICS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, NON_UNIQUE INTEGER,
            INDEX_SCHEMA TEXT, INDEX_NAME TEXT, SEQ_IN_INDEX INTEGER, COLUMN_NAME TEXT,
            COLLATION TEXT, CARDINALITY INTEGER, SUB_PART INTEGER, PACKED TEXT,
            NULLABLE TEXT, INDEX_TYPE TEXT, COMMENT TEXT, INDEX_COMMENT TEXT,
            IS_VISIBLE TEXT, EXPRESSION TEXT
        );
        CREATE TABLE KEY_COLUMN_USAGE (
            CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT,
            ORDINAL_POSITION INTEGER, POSITION_IN_UNIQUE_CONSTRAINT INTEGER,
            REFERENCED_TABLE_SCHEMA TEXT, REFERENCED_TABLE_NAME TEXT, REFERENCED_COLUMN_NAME TEXT
        );
        CREATE TABLE TABLE_CONSTRAINTS (
            CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT,
            TABLE_SCHEMA TEXT, TABLE_NAME TEXT, CONSTRAINT_TYPE TEXT, ENFORCED TEXT
        );
        CREATE TABLE REFERENTIAL_CONSTRAINTS (
            CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT,
            UNIQUE_CONSTRAINT_CATALOG TEXT, UNIQUE_CONSTRAINT_SCHEMA TEXT,
            UNIQUE_CONSTRAINT_NAME TEXT, MATCH_OPTION TEXT, UPDATE_RULE TEXT,
            DELETE_RULE TEXT, TABLE_NAME TEXT, REFERENCED_TABLE_NAME TEXT
        );
        CREATE TABLE CHECK_CONSTRAINTS (
            CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT,
            CONSTRAINT_NAME TEXT, CHECK_CLAUSE TEXT
        );
        CREATE TABLE VIEWS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, VIEW_DEFINITION TEXT,
            CHECK_OPTION TEXT, IS_UPDATABLE TEXT, DEFINER TEXT, SECURITY_TYPE TEXT,
            CHARACTER_SET_CLIENT TEXT, COLLATION_CONNECTION TEXT
        );
        CREATE TABLE TRIGGERS (
            TRIGGER_CATALOG TEXT, TRIGGER_SCHEMA TEXT, TRIGGER_NAME TEXT,
            EVENT_MANIPULATION TEXT, EVENT_OBJECT_CATALOG TEXT, EVENT_OBJECT_SCHEMA TEXT,
            EVENT_OBJECT_TABLE TEXT, ACTION_ORDER INTEGER, ACTION_CONDITION TEXT,
            ACTION_STATEMENT TEXT, ACTION_ORIENTATION TEXT, ACTION_TIMING TEXT,
            ACTION_REFERENCE_OLD_TABLE TEXT, ACTION_REFERENCE_NEW_TABLE TEXT,
            ACTION_REFERENCE_OLD_ROW TEXT, ACTION_REFERENCE_NEW_ROW TEXT,
            CREATED TEXT, SQL_MODE TEXT, DEFINER TEXT,
            CHARACTER_SET_CLIENT TEXT, COLLATION_CONNECTION TEXT, DATABASE_COLLATION TEXT
        );
        CREATE TABLE ENGINES (
            ENGINE TEXT, SUPPORT TEXT, COMMENT TEXT,
            TRANSACTIONS TEXT, XA TEXT, SAVEPOINTS TEXT
        );
        CREATE TABLE CHARACTER_SETS (
            CHARACTER_SET_NAME TEXT, DEFAULT_COLLATE_NAME TEXT,
            DESCRIPTION TEXT, MAXLEN INTEGER
        );
        CREATE TABLE COLLATIONS (
            COLLATION_NAME TEXT, CHARACTER_SET_NAME TEXT, ID INTEGER,
            IS_DEFAULT TEXT, IS_COMPILED TEXT, SORTLEN INTEGER, PAD_ATTRIBUTE TEXT
        );
        CREATE TABLE COLLATION_CHARACTER_SET_APPLICABILITY (
            COLLATION_NAME TEXT, CHARACTER_SET_NAME TEXT
        );
        CREATE TABLE ROUTINES (
            SPECIFIC_NAME TEXT, ROUTINE_CATALOG TEXT, ROUTINE_SCHEMA TEXT, ROUTINE_NAME TEXT,
            ROUTINE_TYPE TEXT, DATA_TYPE TEXT, CHARACTER_MAXIMUM_LENGTH INTEGER,
            CHARACTER_OCTET_LENGTH INTEGER, NUMERIC_PRECISION INTEGER, NUMERIC_SCALE INTEGER,
            DATETIME_PRECISION INTEGER, CHARACTER_SET_NAME TEXT, COLLATION_NAME TEXT,
            DTD_IDENTIFIER TEXT, ROUTINE_BODY TEXT, ROUTINE_DEFINITION TEXT,
            EXTERNAL_NAME TEXT, EXTERNAL_LANGUAGE TEXT, PARAMETER_STYLE TEXT,
            IS_DETERMINISTIC TEXT, SQL_DATA_ACCESS TEXT, SQL_PATH TEXT,
            SECURITY_TYPE TEXT, CREATED TEXT, LAST_ALTERED TEXT, SQL_MODE TEXT,
            ROUTINE_COMMENT TEXT, DEFINER TEXT, CHARACTER_SET_CLIENT TEXT,
            COLLATION_CONNECTION TEXT, DATABASE_COLLATION TEXT
        );
        CREATE TABLE PARAMETERS (
            SPECIFIC_CATALOG TEXT, SPECIFIC_SCHEMA TEXT, SPECIFIC_NAME TEXT,
            ORDINAL_POSITION INTEGER, PARAMETER_MODE TEXT, PARAMETER_NAME TEXT,
            DATA_TYPE TEXT, CHARACTER_MAXIMUM_LENGTH INTEGER, CHARACTER_OCTET_LENGTH INTEGER,
            NUMERIC_PRECISION INTEGER, NUMERIC_SCALE INTEGER, DATETIME_PRECISION INTEGER,
            CHARACTER_SET_NAME TEXT, COLLATION_NAME TEXT, DTD_IDENTIFIER TEXT, ROUTINE_TYPE TEXT
        );
        CREATE TABLE EVENTS (
            EVENT_CATALOG TEXT, EVENT_SCHEMA TEXT, EVENT_NAME TEXT, DEFINER TEXT,
            TIME_ZONE TEXT, EVENT_BODY TEXT, EVENT_DEFINITION TEXT, EVENT_TYPE TEXT,
            EXECUTE_AT TEXT, INTERVAL_VALUE TEXT, INTERVAL_FIELD TEXT, SQL_MODE TEXT,
            STARTS TEXT, ENDS TEXT, STATUS TEXT, ON_COMPLETION TEXT, CREATED TEXT,
            LAST_ALTERED TEXT, LAST_EXECUTED TEXT, EVENT_COMMENT TEXT, ORIGINATOR INTEGER,
            CHARACTER_SET_CLIENT TEXT, COLLATION_CONNECTION TEXT, DATABASE_COLLATION TEXT
        );
        CREATE TABLE PARTITIONS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            PARTITION_NAME TEXT, SUBPARTITION_NAME TEXT,
            PARTITION_ORDINAL_POSITION INTEGER, SUBPARTITION_ORDINAL_POSITION INTEGER,
            PARTITION_METHOD TEXT, SUBPARTITION_METHOD TEXT,
            PARTITION_EXPRESSION TEXT, SUBPARTITION_EXPRESSION TEXT,
            PARTITION_DESCRIPTION TEXT, TABLE_ROWS INTEGER, AVG_ROW_LENGTH INTEGER,
            DATA_LENGTH INTEGER, MAX_DATA_LENGTH INTEGER, INDEX_LENGTH INTEGER,
            DATA_FREE INTEGER, CREATE_TIME TEXT, UPDATE_TIME TEXT, CHECK_TIME TEXT,
            CHECKSUM TEXT, PARTITION_COMMENT TEXT, NODEGROUP TEXT, TABLESPACE_NAME TEXT
        );
        CREATE TABLE USER_PRIVILEGES (
            GRANTEE TEXT, TABLE_CATALOG TEXT, PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE SCHEMA_PRIVILEGES (
            GRANTEE TEXT, TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT,
            PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE TABLE_PRIVILEGES (
            GRANTEE TEXT, TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT,
            TABLE_NAME TEXT, PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE COLUMN_PRIVILEGES (
            GRANTEE TEXT, TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT,
            TABLE_NAME TEXT, COLUMN_NAME TEXT, PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE PLUGINS (
            PLUGIN_NAME TEXT, PLUGIN_VERSION TEXT, PLUGIN_STATUS TEXT,
            PLUGIN_TYPE TEXT, PLUGIN_TYPE_VERSION TEXT, PLUGIN_LIBRARY TEXT,
            PLUGIN_LIBRARY_VERSION TEXT, PLUGIN_AUTHOR TEXT, PLUGIN_DESCRIPTION TEXT,
            PLUGIN_LICENSE TEXT, LOAD_OPTION TEXT
        );
        CREATE TABLE PROCESSLIST (
            ID INTEGER, USER TEXT, HOST TEXT, DB TEXT,
            COMMAND TEXT, TIME INTEGER, STATE TEXT, INFO TEXT
        );
        CREATE TABLE TABLESPACES (
            TABLESPACE_NAME TEXT, ENGINE TEXT, TABLESPACE_TYPE TEXT,
            LOGFILE_GROUP_NAME TEXT, EXTENT_SIZE INTEGER, AUTOEXTEND_SIZE INTEGER,
            MAXIMUM_SIZE INTEGER, NODEGROUP_ID INTEGER, TABLESPACE_COMMENT TEXT
        );
        CREATE TABLE FILES (
            FILE_ID INTEGER, FILE_NAME TEXT, FILE_TYPE TEXT, TABLESPACE_NAME TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            LOGFILE_GROUP_NAME TEXT, LOGFILE_GROUP_NUMBER INTEGER, ENGINE TEXT,
            FULLTEXT_KEYS TEXT, DELETED_ROWS INTEGER, UPDATE_COUNT INTEGER,
            FREE_EXTENTS INTEGER, TOTAL_EXTENTS INTEGER, EXTENT_SIZE INTEGER,
            INITIAL_SIZE INTEGER, MAXIMUM_SIZE INTEGER, AUTOEXTEND_SIZE INTEGER,
            CREATION_TIME TEXT, LAST_UPDATE_TIME TEXT, LAST_ACCESS_TIME TEXT,
            RECOVER_TIME INTEGER, TRANSACTION_COUNTER INTEGER, VERSION INTEGER,
            ROW_FORMAT TEXT, TABLE_ROWS INTEGER, AVG_ROW_LENGTH INTEGER,
            DATA_LENGTH INTEGER, MAX_DATA_LENGTH INTEGER, INDEX_LENGTH INTEGER,
            DATA_FREE INTEGER, CREATE_TIME TEXT, UPDATE_TIME TEXT, CHECK_TIME TEXT,
            CHECKSUM INTEGER, STATUS TEXT, EXTRA TEXT
        );
        CREATE TABLE PROFILING (
            QUERY_ID INTEGER, SEQ INTEGER, STATE TEXT, DURATION REAL,
            CPU_USER REAL, CPU_SYSTEM REAL, CONTEXT_VOLUNTARY INTEGER,
            CONTEXT_INVOLUNTARY INTEGER, BLOCK_OPS_IN INTEGER, BLOCK_OPS_OUT INTEGER,
            MESSAGES_SENT INTEGER, MESSAGES_RECEIVED INTEGER, PAGE_FAULTS_MAJOR INTEGER,
            PAGE_FAULTS_MINOR INTEGER, SWAPS INTEGER, SOURCE_FUNCTION TEXT,
            SOURCE_FILE TEXT, SOURCE_LINE INTEGER
        );
        CREATE TABLE GLOBAL_VARIABLES (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);
        CREATE TABLE SESSION_VARIABLES (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);
        CREATE TABLE GLOBAL_STATUS (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);
        CREATE TABLE SESSION_STATUS (VARIABLE_NAME TEXT, VARIABLE_VALUE TEXT);
        CREATE TABLE KEYWORDS (WORD TEXT, RESERVED INTEGER);
        CREATE TABLE OPTIMIZER_TRACE (
            QUERY TEXT, TRACE TEXT, MISSING_BYTES_BEYOND_MAX_MEM_SIZE INTEGER,
            INSUFFICIENT_PRIVILEGES INTEGER
        );
        CREATE TABLE RESOURCE_GROUPS (
            RESOURCE_GROUP_NAME TEXT, RESOURCE_GROUP_TYPE TEXT,
            RESOURCE_GROUP_ENABLED INTEGER, VCPU_IDS TEXT, THREAD_PRIORITY INTEGER
        );
        CREATE TABLE ST_SPATIAL_REFERENCE_SYSTEMS (
            SRS_NAME TEXT, SRS_ID INTEGER, ORGANIZATION TEXT,
            ORGANIZATION_COORDSYS_ID INTEGER, DEFINITION TEXT, DESCRIPTION TEXT
        );
        CREATE TABLE ST_GEOMETRY_COLUMNS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT,
            SRS_NAME TEXT, SRS_ID INTEGER, GEOMETRY_TYPE_NAME TEXT
        );
        CREATE TABLE TABLE_CONSTRAINTS_EXTENSIONS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            CONSTRAINT_NAME TEXT, ENGINE_ATTRIBUTE TEXT, SECONDARY_ENGINE_ATTRIBUTE TEXT
        );
        CREATE TABLE TABLES_EXTENSIONS (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            ENGINE_ATTRIBUTE TEXT, SECONDARY_ENGINE_ATTRIBUTE TEXT
        );
        CREATE TABLE SCHEMATA_EXTENSIONS (
            CATALOG_NAME TEXT, SCHEMA_NAME TEXT, OPTIONS TEXT
        );
        CREATE TABLE COLUMN_STATISTICS (
            SCHEMA_NAME TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT, HISTOGRAM TEXT
        );
        CREATE TABLE ENABLED_ROLES (
            ROLE_NAME TEXT, ROLE_HOST TEXT, IS_DEFAULT TEXT, IS_MANDATORY TEXT
        );
        CREATE TABLE APPLICABLE_ROLES (
            USER TEXT, HOST TEXT, GRANTEE TEXT, GRANTEE_HOST TEXT,
            ROLE_NAME TEXT, ROLE_HOST TEXT, IS_GRANTABLE TEXT, IS_DEFAULT TEXT, IS_MANDATORY TEXT
        );
        CREATE TABLE ADMINISTRABLE_ROLE_AUTHORIZATIONS (
            USER TEXT, HOST TEXT, GRANTEE TEXT, GRANTEE_HOST TEXT,
            ROLE_NAME TEXT, ROLE_HOST TEXT, IS_GRANTABLE TEXT, IS_DEFAULT TEXT, IS_MANDATORY TEXT
        );
        CREATE TABLE ROLE_TABLE_GRANTS (
            GRANTOR TEXT, GRANTOR_HOST TEXT, GRANTEE TEXT, GRANTEE_HOST TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE ROLE_COLUMN_GRANTS (
            GRANTOR TEXT, GRANTOR_HOST TEXT, GRANTEE TEXT, GRANTEE_HOST TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT,
            PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE ROLE_ROUTINE_GRANTS (
            GRANTOR TEXT, GRANTOR_HOST TEXT, GRANTEE TEXT, GRANTEE_HOST TEXT,
            SPECIFIC_CATALOG TEXT, SPECIFIC_SCHEMA TEXT, SPECIFIC_NAME TEXT,
            ROUTINE_CATALOG TEXT, ROUTINE_SCHEMA TEXT, ROUTINE_NAME TEXT,
            PRIVILEGE_TYPE TEXT, IS_GRANTABLE TEXT
        );
        CREATE TABLE VIEW_ROUTINE_USAGE (
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT,
            SPECIFIC_CATALOG TEXT, SPECIFIC_SCHEMA TEXT, SPECIFIC_NAME TEXT
        );
        CREATE TABLE VIEW_TABLE_USAGE (
            VIEW_CATALOG TEXT, VIEW_SCHEMA TEXT, VIEW_NAME TEXT,
            TABLE_CATALOG TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT
        );
        CREATE TABLE INNODB_METRICS (
            NAME TEXT, SUBSYSTEM TEXT, COUNT INTEGER, MAX_COUNT INTEGER,
            MIN_COUNT INTEGER, AVG_COUNT REAL, COUNT_RESET INTEGER,
            MAX_COUNT_RESET INTEGER, MIN_COUNT_RESET INTEGER, AVG_COUNT_RESET REAL,
            TIME_ENABLED TEXT, TIME_DISABLED TEXT, TIME_ELAPSED INTEGER,
            TIME_RESET TEXT, STATUS TEXT, TYPE TEXT, COMMENT TEXT
        );
        CREATE TABLE INNODB_TRX (
            trx_id TEXT, trx_state TEXT, trx_started TEXT, trx_requested_lock_id TEXT,
            trx_wait_started TEXT, trx_weight INTEGER, trx_mysql_thread_id INTEGER,
            trx_query TEXT, trx_operation_state TEXT, trx_tables_in_use INTEGER,
            trx_tables_locked INTEGER, trx_lock_structs INTEGER, trx_lock_memory_bytes INTEGER,
            trx_rows_locked INTEGER, trx_rows_modified INTEGER, trx_concurrency_tickets INTEGER,
            trx_isolation_level TEXT, trx_unique_checks INTEGER, trx_foreign_key_checks INTEGER,
            trx_last_foreign_key_error TEXT, trx_adaptive_hash_latched INTEGER,
            trx_adaptive_hash_timeout INTEGER, trx_is_read_only INTEGER,
            trx_autocommit_non_locking INTEGER
        );
        CREATE TABLE INNODB_LOCKS (
            lock_id TEXT, lock_trx_id TEXT, lock_mode TEXT, lock_type TEXT,
            lock_table TEXT, lock_index TEXT, lock_space INTEGER, lock_page INTEGER,
            lock_rec INTEGER, lock_data TEXT
        );
        CREATE TABLE INNODB_LOCK_WAITS (
            requesting_trx_id TEXT, requested_lock_id TEXT,
            blocking_trx_id TEXT, blocking_lock_id TEXT
        );",
    )
    .map_err(map_sqlite_err)?;

    if populate_static {
        populate_static_metadata(&mem, username)?;
    }
    Ok(mem)
}

fn register_mysql_compat_functions(
    mem: &Connection,
    current_db: &str,
    username: &str,
) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    let db_val = current_db.to_string();
    mem.create_scalar_function("DATABASE", 0, flags, move |_| Ok(db_val.clone()))
        .map_err(map_sqlite_err)?;
    let schema_val = current_db.to_string();
    mem.create_scalar_function("SCHEMA", 0, flags, move |_| Ok(schema_val.clone()))
        .map_err(map_sqlite_err)?;
    let user_val = format!("{username}@%");
    for fname in ["USER", "CURRENT_USER", "SESSION_USER", "SYSTEM_USER"] {
        let uv = user_val.clone();
        mem.create_scalar_function(fname, 0, flags, move |_| Ok(uv.clone()))
            .map_err(map_sqlite_err)?;
    }
    mem.create_scalar_function("CONNECTION_ID", 0, flags, |_| Ok(1i64))
        .map_err(map_sqlite_err)?;
    let ver_val = concat!("8.0.36-rustsql-", env!("CARGO_PKG_VERSION")).to_string();
    mem.create_scalar_function("VERSION", 0, flags, move |_| Ok(ver_val.clone()))
        .map_err(map_sqlite_err)?;
    mem.create_scalar_function("NOW", 0, flags, |_| {
        Ok(Utc::now().format("%Y-%m-%d %H:%M:%S").to_string())
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("SYSDATE", 0, flags, |_| {
        Ok(Utc::now().format("%Y-%m-%d %H:%M:%S").to_string())
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("CURDATE", 0, flags, |_| {
        Ok(Utc::now().format("%Y-%m-%d").to_string())
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("CURTIME", 0, flags, |_| {
        Ok(Utc::now().format("%H:%M:%S").to_string())
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("UNIX_TIMESTAMP", 0, flags, |_| Ok(Utc::now().timestamp()))
        .map_err(map_sqlite_err)?;
    mem.create_scalar_function("LCASE", 1, flags, |ctx| {
        Ok(ctx.get::<Option<String>>(0)?.map(|s| s.to_lowercase()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("UCASE", 1, flags, |ctx| {
        Ok(ctx.get::<Option<String>>(0)?.map(|s| s.to_uppercase()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("LEFT", 2, flags, |ctx| {
        let Some(s) = ctx.get::<Option<String>>(0)? else {
            return Ok(None);
        };
        let n = ctx.get::<i64>(1)?.max(0) as usize;
        Ok(Some(s.chars().take(n).collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("RIGHT", 2, flags, |ctx| {
        let Some(s) = ctx.get::<Option<String>>(0)? else {
            return Ok(None);
        };
        let n = ctx.get::<i64>(1)?.max(0) as usize;
        let chars: Vec<char> = s.chars().collect();
        let start = chars.len().saturating_sub(n);
        Ok(Some(chars[start..].iter().collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("MID", 3, flags, |ctx| {
        let Some(s) = ctx.get::<Option<String>>(0)? else {
            return Ok(None);
        };
        let pos = ctx.get::<i64>(1)?;
        let len = ctx.get::<i64>(2)?.max(0) as usize;
        let chars: Vec<char> = s.chars().collect();
        let start = if pos > 0 {
            (pos - 1) as usize
        } else if pos < 0 {
            chars.len().saturating_sub(pos.unsigned_abs() as usize)
        } else {
            return Ok(Some(String::new()));
        };
        Ok(Some(chars.into_iter().skip(start).take(len).collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("LOCATE", 2, flags, |ctx| {
        let (Some(sub), Some(s)) = (ctx.get::<Option<String>>(0)?, ctx.get::<Option<String>>(1)?)
        else {
            return Ok(None);
        };
        if sub.is_empty() {
            return Ok(Some(1i64));
        }
        let s_low = s.to_lowercase();
        let sub_low = sub.to_lowercase();
        Ok(Some(
            s_low
                .find(&sub_low)
                .map(|byte_idx| s_low[..byte_idx].chars().count() as i64 + 1)
                .unwrap_or(0),
        ))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("LOCATE", 3, flags, |ctx| {
        let (Some(sub), Some(s)) = (ctx.get::<Option<String>>(0)?, ctx.get::<Option<String>>(1)?)
        else {
            return Ok(None);
        };
        let pos = ctx.get::<i64>(2)?.max(1) as usize;
        let chars: Vec<char> = s.to_lowercase().chars().collect();
        if pos - 1 > chars.len() {
            return Ok(Some(0i64));
        }
        let tail: String = chars[pos - 1..].iter().collect();
        let sub_low = sub.to_lowercase();
        Ok(Some(
            tail.find(&sub_low)
                .map(|byte_idx| (pos - 1 + tail[..byte_idx].chars().count()) as i64 + 1)
                .unwrap_or(0),
        ))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("FIND_IN_SET", 2, flags, |ctx| {
        let (Some(needle), Some(haystack)) =
            (ctx.get::<Option<String>>(0)?, ctx.get::<Option<String>>(1)?)
        else {
            return Ok(None);
        };
        if haystack.is_empty() || needle.contains(',') {
            return Ok(Some(0i64));
        }
        for (idx, item) in haystack.split(',').enumerate() {
            if item.eq_ignore_ascii_case(&needle) {
                return Ok(Some((idx + 1) as i64));
            }
        }
        Ok(Some(0i64))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("SPACE", 1, flags, |ctx| {
        let n = ctx.get::<i64>(0)?.clamp(0, 65536) as usize;
        Ok(" ".repeat(n))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("REPEAT", 2, flags, |ctx| {
        let Some(s) = ctx.get::<Option<String>>(0)? else {
            return Ok(None);
        };
        let n = ctx.get::<i64>(1)?.clamp(0, 1024) as usize;
        Ok(Some(s.repeat(n)))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("REVERSE", 1, flags, |ctx| {
        Ok(ctx
            .get::<Option<String>>(0)?
            .map(|s| s.chars().rev().collect::<String>()))
    })
    .map_err(map_sqlite_err)?;
    mem.create_scalar_function("IF", 3, flags, |ctx| {
        let truthy = match ctx.get_raw(0) {
            ValueRef::Null => false,
            ValueRef::Integer(i) => i != 0,
            ValueRef::Real(f) => f != 0.0,
            ValueRef::Text(bytes) => {
                let s = std::str::from_utf8(bytes).unwrap_or("").trim();
                !s.is_empty() && s != "0"
            }
            ValueRef::Blob(bytes) => !bytes.is_empty(),
        };
        let chosen = if truthy {
            ctx.get_raw(1)
        } else {
            ctx.get_raw(2)
        };
        let owned = match chosen {
            ValueRef::Null => SqliteValue::Null,
            ValueRef::Integer(i) => SqliteValue::Integer(i),
            ValueRef::Real(f) => SqliteValue::Real(f),
            ValueRef::Text(b) => SqliteValue::Text(String::from_utf8_lossy(b).into_owned()),
            ValueRef::Blob(b) => SqliteValue::Blob(b.to_vec()),
        };
        Ok(owned)
    })
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn populate_static_metadata(mem: &Connection, username: &str) -> Result<()> {
    mem.execute_batch(
        "INSERT INTO ENGINES VALUES
            ('RustSQL', 'DEFAULT', 'SQLite WAL + Arrow/Parquet DataFusion OLAP', 'YES', 'NO', 'YES');
        INSERT INTO CHARACTER_SETS VALUES
            ('utf8mb4', 'utf8mb4_general_ci', 'UTF-8 Unicode', 4),
            ('utf8', 'utf8_general_ci', 'UTF-8 Unicode', 3),
            ('utf8mb3', 'utf8mb3_general_ci', 'UTF-8 Unicode', 3),
            ('latin1', 'latin1_swedish_ci', 'cp1252 West European', 1),
            ('binary', 'binary', 'Binary pseudo charset', 1);
        INSERT INTO COLLATIONS VALUES
            ('utf8mb4_general_ci', 'utf8mb4', 45, 'Yes', 'Yes', 1, 'PAD SPACE'),
            ('utf8mb4_unicode_ci', 'utf8mb4', 224, '', 'Yes', 8, 'PAD SPACE'),
            ('utf8mb4_0900_ai_ci', 'utf8mb4', 255, '', 'Yes', 0, 'NO PAD'),
            ('utf8mb4_bin', 'utf8mb4', 46, '', 'Yes', 1, 'PAD SPACE'),
            ('utf8_general_ci', 'utf8', 33, 'Yes', 'Yes', 1, 'PAD SPACE'),
            ('utf8mb3_general_ci', 'utf8mb3', 33, 'Yes', 'Yes', 1, 'PAD SPACE'),
            ('latin1_swedish_ci', 'latin1', 8, 'Yes', 'Yes', 1, 'PAD SPACE'),
            ('binary', 'binary', 63, 'Yes', 'Yes', 1, 'NO PAD');
        INSERT INTO COLLATION_CHARACTER_SET_APPLICABILITY
            SELECT COLLATION_NAME, CHARACTER_SET_NAME FROM COLLATIONS;",
    )
    .map_err(map_sqlite_err)?;

    let grantee = format!("'{username}'@'%'");
    mem.execute(
        "INSERT INTO USER_PRIVILEGES VALUES (?, 'def', 'USAGE', 'NO')",
        rusqlite::params![grantee],
    )
    .map_err(map_sqlite_err)?;

    for (k, v) in system_variables() {
        mem.execute(
            "INSERT INTO GLOBAL_VARIABLES VALUES (?, ?)",
            rusqlite::params![k, v],
        )
        .map_err(map_sqlite_err)?;
        mem.execute(
            "INSERT INTO SESSION_VARIABLES VALUES (?, ?)",
            rusqlite::params![k, v],
        )
        .map_err(map_sqlite_err)?;
    }
    for &(k, v) in status_variables() {
        mem.execute(
            "INSERT INTO GLOBAL_STATUS VALUES (?, ?)",
            rusqlite::params![k, v],
        )
        .map_err(map_sqlite_err)?;
        mem.execute(
            "INSERT INTO SESSION_STATUS VALUES (?, ?)",
            rusqlite::params![k, v],
        )
        .map_err(map_sqlite_err)?;
    }
    Ok(())
}

fn references_dynamic_info_schema_tables(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    DYNAMIC_INFO_SCHEMA_TABLES
        .iter()
        .any(|tbl| lower.contains(tbl))
}

/// Prepare a read-only query against the virtual `information_schema` schema (for `COM_STMT_PREPARE`).
pub(super) fn prepare_virtual_info_schema_stmt(
    current_db: &str,
    username: &str,
    sql: &str,
) -> Result<(u32, Vec<ColumnMeta>)> {
    let mut mem = create_virtual_info_schema_conn(current_db, username, false)?;
    install_strict_readonly_authorizer(&mut mem)?;
    let rewritten = rewrite_mysql_dialect_sql(&strip_information_schema_qualifier(sql));
    let stmt = mem.prepare(&rewritten).map_err(map_sqlite_err)?;
    let param_count = stmt.parameter_count() as u32;
    let columns = stmt
        .columns()
        .map(|col| ColumnMeta::new(col.name().to_string(), col.decl_type().unwrap_or("TEXT")))
        .collect();
    Ok((param_count, columns))
}

/// Populate a lightweight ephemeral in-memory SQLite DB with live `information_schema` tables
/// so arbitrary read-only SQL queries from Navicat / DBeaver / DataGrip / SQLAlchemy execute safely.
pub(super) fn query_virtual_information_schema(
    mgr: &DatabaseManager,
    current_db: &str,
    user: &UserConfig,
    sql: &str,
    params: &QueryParams,
) -> Result<QueryResult> {
    let mut mem = create_virtual_info_schema_conn(current_db, &user.username, true)?;

    if references_dynamic_info_schema_tables(sql) {
        let grantee = format!("'{}'@'%'", user.username);
        for db_name in mgr.list_databases() {
            if !user.can_access_db(&db_name) {
                continue;
            }
            populate_database_metadata(&mem, mgr, &db_name, &grantee, user.role.can_write())?;
        }
    }

    // Lock down the ephemeral DB strictly to read-only SELECT before running any user SQL
    // (blocks ATTACH, DETACH, writes, PRAGMA mutations, and multi-statement tricks).
    install_strict_readonly_authorizer(&mut mem)?;

    // Rewrite `information_schema.`/`performance_schema.` -> `main.` and MySQL dialect expressions
    let rewritten = rewrite_mysql_dialect_sql(&strip_information_schema_qualifier(sql));
    execute_on_conn(&mem, &rewritten, params)
}

fn populate_database_metadata(
    mem: &Connection,
    mgr: &DatabaseManager,
    db_name: &str,
    grantee: &str,
    can_write: bool,
) -> Result<()> {
    mem.execute(
        "INSERT INTO SCHEMATA VALUES ('def', ?, 'utf8mb4', 'utf8mb4_general_ci', NULL, 'NO')",
        rusqlite::params![db_name],
    )
    .map_err(map_sqlite_err)?;

    let privs: &[&str] = if can_write {
        &["SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX"]
    } else {
        &["SELECT"]
    };
    for p in privs {
        mem.execute(
            "INSERT INTO SCHEMA_PRIVILEGES VALUES (?, 'def', ?, ?, 'NO')",
            rusqlite::params![grantee, db_name, *p],
        )
        .map_err(map_sqlite_err)?;
    }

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

        let mut has_pk = false;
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
                    'utf8mb4', 'utf8mb4_general_ci', ?, ?, '', 'select,insert,update,references', '', '', NULL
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
                has_pk = true;
                mem.execute(
                    "INSERT INTO KEY_COLUMN_USAGE VALUES (
                        'def', ?, 'PRIMARY', 'def', ?, ?, ?, ?, NULL, NULL, NULL, NULL
                    )",
                    rusqlite::params![db_name, db_name, tbl.name, col.name, col.pk],
                )
                .map_err(map_sqlite_err)?;
                mem.execute(
                    "INSERT INTO STATISTICS VALUES (
                        'def', ?, ?, 0, ?, 'PRIMARY', ?, ?, 'A', 0, NULL, NULL, ?, 'BTREE', '', '', 'YES', NULL
                    )",
                    rusqlite::params![db_name, tbl.name, db_name, col.pk, col.name, is_nullable],
                )
                .map_err(map_sqlite_err)?;
            }
        }

        if has_pk {
            mem.execute(
                "INSERT INTO TABLE_CONSTRAINTS VALUES (
                    'def', ?, 'PRIMARY', ?, ?, 'PRIMARY KEY', 'YES'
                )",
                rusqlite::params![db_name, db_name, tbl.name],
            )
            .map_err(map_sqlite_err)?;
        }

        // Populate secondary / explicit indexes into STATISTICS & UNIQUE into TABLE_CONSTRAINTS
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
                if is_unique != 0 {
                    mem.execute(
                        "INSERT INTO TABLE_CONSTRAINTS VALUES (
                            'def', ?, ?, ?, ?, 'UNIQUE', 'YES'
                        )",
                        rusqlite::params![db_name, idx_name, db_name, tbl.name],
                    )
                    .map_err(map_sqlite_err)?;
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
                                    'def', ?, ?, ?, ?, ?, ?, ?, 'A', 0, NULL, NULL, 'YES', 'BTREE', '', '', 'YES', NULL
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

        // Populate foreign keys into TABLE_CONSTRAINTS, REFERENTIAL_CONSTRAINTS, KEY_COLUMN_USAGE
        if let Ok(mut fk_stmt) =
            conn.prepare(&format!("PRAGMA foreign_key_list(\"{escaped_tbl}\")"))
            && let Ok(fk_rows) = fk_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5).unwrap_or_else(|_| "NO ACTION".into()),
                    r.get::<_, String>(6).unwrap_or_else(|_| "NO ACTION".into()),
                ))
            })
        {
            let mut seen_fk_ids = std::collections::HashSet::new();
            for (fk_id, seq, ref_table, from_col, to_col_opt, on_update, on_delete) in
                fk_rows.flatten()
            {
                let fk_name = format!("fk_{}_{fk_id}", tbl.name);
                if seen_fk_ids.insert(fk_id) {
                    mem.execute(
                        "INSERT INTO TABLE_CONSTRAINTS VALUES (
                            'def', ?, ?, ?, ?, 'FOREIGN KEY', 'YES'
                        )",
                        rusqlite::params![db_name, fk_name, db_name, tbl.name],
                    )
                    .map_err(map_sqlite_err)?;
                    mem.execute(
                        "INSERT INTO REFERENTIAL_CONSTRAINTS VALUES (
                            'def', ?, ?, 'def', ?, 'PRIMARY', 'NONE', ?, ?, ?, ?
                        )",
                        rusqlite::params![
                            db_name, fk_name, db_name, on_update, on_delete, tbl.name, ref_table
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                }
                mem.execute(
                    "INSERT INTO KEY_COLUMN_USAGE VALUES (
                        'def', ?, ?, 'def', ?, ?, ?, ?, ?, ?, ?, ?
                    )",
                    rusqlite::params![
                        db_name,
                        fk_name,
                        db_name,
                        tbl.name,
                        from_col,
                        seq + 1,
                        seq + 1,
                        db_name,
                        ref_table,
                        to_col_opt.unwrap_or_else(|| "id".into()),
                    ],
                )
                .map_err(map_sqlite_err)?;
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

    // Populate user triggers into information_schema.TRIGGERS
    if let Ok(mut trig_stmt) = conn.prepare(
        "SELECT name, tbl_name, COALESCE(sql, '') FROM sqlite_master \
         WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%' \
         ORDER BY name",
    ) && let Ok(trig_rows) = trig_stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) {
        for (tname, tbl_name, tsql) in trig_rows.flatten() {
            let (timing, event) = parse_trigger_timing_and_event(&tsql);
            mem.execute(
                "INSERT INTO TRIGGERS VALUES (
                    'def', ?, ?, ?, 'def', ?, ?, 1, NULL, ?, 'ROW', ?,
                    NULL, NULL, 'OLD', 'NEW', NULL, 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION',
                    'root@%', 'utf8mb4', 'utf8mb4_general_ci', 'utf8mb4_general_ci'
                )",
                rusqlite::params![db_name, tname, event, db_name, tbl_name, tsql, timing],
            )
            .map_err(map_sqlite_err)?;
        }
    }
    Ok(())
}

pub(super) fn parse_trigger_timing_and_event(sql: &str) -> (&'static str, &'static str) {
    let up = sql.to_ascii_uppercase();
    let timing = if up.contains(" BEFORE ") {
        "BEFORE"
    } else if up.contains(" INSTEAD OF ") {
        "INSTEAD OF"
    } else {
        "AFTER"
    };
    let event = if up.contains(" DELETE ") {
        "DELETE"
    } else if up.contains(" UPDATE ") {
        "UPDATE"
    } else {
        "INSERT"
    };
    (timing, event)
}

fn strip_information_schema_qualifier(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let lower = sql.to_ascii_lowercase();
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    'outer: while i < bytes.len() {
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
            for prefix in [
                "`information_schema`.",
                "\"information_schema\".",
                "`performance_schema`.",
                "\"performance_schema\".",
            ] {
                if rest.starts_with(prefix) {
                    out.push_str("main.");
                    i += prefix.len();
                    continue 'outer;
                }
            }
            if word_boundary {
                for prefix in ["information_schema.", "performance_schema."] {
                    if rest.starts_with(prefix) {
                        out.push_str("main.");
                        i += prefix.len();
                        continue 'outer;
                    }
                }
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
