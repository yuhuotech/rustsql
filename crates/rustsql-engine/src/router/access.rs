use super::{AdminCommand, parse_admin_command};
use crate::sqlite_util::{
    has_multiple_statements, is_introspection_pragma_name, is_read_setting_pragma_name,
    split_sql_statements, strip_leading_comments,
};
use datafusion::sql::sqlparser::ast::{
    ObjectName, ObjectNamePart, Query, SetExpr, Statement, ValueWithSpan,
};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::ClusterRole;

/// Database-level admin DDL detected before routing to a specific database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbAdminCommand {
    CreateDatabase { target: String, if_not_exists: bool },
    DropDatabase { target: String, if_exists: bool },
}

/// Cluster-level admin DDL (`ALTER CLUSTER ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterAdminCommand {
    AddNode {
        id: u64,
        addr: String,
        role: ClusterRole,
    },
    RemoveNode {
        id: u64,
    },
    TransferLeader {
        target_id: u64,
    },
}

/// Security classification of a SQL statement for RBAC enforcement (shared by Native & MySQL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlAccess {
    ReadOnly,
    Write,
    AdminDb { target: String },
    AdminFederated { target_db: Option<String> },
    AdminCluster,
    AdminBulkLoad,
    AdminSecurity,
    SessionAuth,
    Forbidden(String),
}

/// Strip `-- ...` line comments and non-versioned `/* ... */` block comments outside quotes,
/// while unwrapping MySQL versioned comments (`/*!40100 ... */`) so options inside them remain visible.
fn strip_sql_comments_preserve_versioned(sql: &str) -> String {
    let b = sql.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_versioned = false;
    while i < n {
        if let Some(q) = quote {
            out.push(b[i]);
            if b[i] == q {
                if i + 1 < n && b[i + 1] == q {
                    out.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            quote = Some(b[i]);
            out.push(b[i]);
            i += 1;
            continue;
        }
        if b[i] == b'-' && i + 1 < n && b[i + 1] == b'-' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            if i + 2 < n && b[i + 2] == b'!' {
                in_versioned = true;
                out.push(b' ');
                i += 3;
                continue;
            }
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(b' ');
            continue;
        }
        if in_versioned && b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
            in_versioned = false;
            out.push(b' ');
            i += 2;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    // SAFETY: input `sql` is valid UTF-8 and we only inspect/replace single-byte ASCII tokens,
    // preserving all multi-byte UTF-8 sequences verbatim.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Parse `CREATE DATABASE|SCHEMA [IF NOT EXISTS] <db> [CHARACTER SET ... COLLATE ...]`
/// and `DROP DATABASE|SCHEMA [IF EXISTS] <db>` safely after stripping SQL comments.
pub fn parse_db_admin_sql(sql: &str) -> Option<DbAdminCommand> {
    let kw0 = leading_keyword(sql);
    if kw0 != "CREATE" && kw0 != "DROP" {
        return None;
    }
    if has_multiple_statements(sql) {
        return None;
    }
    let normalized = strip_sql_comments_preserve_versioned(sql);
    let clean = normalized.trim().trim_end_matches(';').trim();
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let w0 = tokens[0].to_ascii_uppercase();
    let w1 = tokens[1].to_ascii_uppercase();
    let is_db_kw = w1 == "DATABASE" || w1 == "SCHEMA";
    if w0 == "CREATE" && is_db_kw {
        let (target_idx, if_not_exists) = if tokens.len() >= 6
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("NOT")
            && tokens[4].eq_ignore_ascii_case("EXISTS")
        {
            (5, true)
        } else {
            (2, false)
        };
        let target = unquote_ident(tokens[target_idx]);
        if target.is_empty() {
            return None;
        }
        let trailing = &tokens[target_idx + 1..];
        if is_valid_create_db_options(trailing) {
            return Some(DbAdminCommand::CreateDatabase {
                target,
                if_not_exists,
            });
        }
    } else if w0 == "DROP" && is_db_kw {
        if tokens.len() == 5
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("EXISTS")
        {
            let target = unquote_ident(tokens[4]);
            if target.is_empty() {
                return None;
            }
            return Some(DbAdminCommand::DropDatabase {
                target,
                if_exists: true,
            });
        }
        if tokens.len() == 3 {
            let target = unquote_ident(tokens[2]);
            if target.is_empty() {
                return None;
            }
            return Some(DbAdminCommand::DropDatabase {
                target,
                if_exists: false,
            });
        }
    }
    None
}

fn is_valid_create_db_options(trailing: &[&str]) -> bool {
    let mut i = 0usize;
    while i < trailing.len() {
        let raw = trailing[i];
        // Skip optional 5-digit MySQL version tag leftover from `/*!40100 ... */`
        if raw.len() == 5 && raw.bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let kw = raw.to_ascii_uppercase();
        if kw == "DEFAULT" {
            i += 1;
            continue;
        }
        if kw == "CHARACTER"
            && i + 1 < trailing.len()
            && trailing[i + 1].eq_ignore_ascii_case("SET")
        {
            i += 2;
            if i < trailing.len() && trailing[i] == "=" {
                i += 1;
            }
            if i >= trailing.len() {
                return false;
            }
            i += 1;
            continue;
        }
        if kw == "CHARSET" || kw == "COLLATE" || kw == "ENCRYPTION" {
            i += 1;
            if i < trailing.len() && trailing[i] == "=" {
                i += 1;
            }
            if i >= trailing.len() {
                return false;
            }
            i += 1;
            continue;
        }
        if kw.starts_with("CHARSET=")
            || kw.starts_with("COLLATE=")
            || kw.starts_with("ENCRYPTION=")
        {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

fn unquote_ident(s: &str) -> String {
    s.trim_matches(['"', '`', '[', ']']).to_string()
}

fn unquote_literal(s: &str) -> String {
    s.trim_matches(['\'', '"', '`']).to_string()
}

/// Parse cluster membership / leadership management DDL:
/// - `ALTER CLUSTER ADD NODE <id> '<addr>' [DATA|VOTER]`
/// - `ALTER CLUSTER REMOVE NODE <id>`
/// - `ALTER CLUSTER TRANSFER LEADER TO <id>`
pub fn parse_cluster_admin_sql(sql: &str) -> Option<ClusterAdminCommand> {
    if leading_keyword(sql) != "ALTER" {
        return None;
    }
    if has_multiple_statements(sql) {
        return None;
    }
    let clean = strip_leading_comments(sql)
        .trim()
        .trim_end_matches(';')
        .trim();
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() < 5
        || !tokens[0].eq_ignore_ascii_case("ALTER")
        || !tokens[1].eq_ignore_ascii_case("CLUSTER")
    {
        return None;
    }
    if tokens[2].eq_ignore_ascii_case("ADD")
        && tokens[3].eq_ignore_ascii_case("NODE")
        && (tokens.len() == 6 || tokens.len() == 7)
    {
        let id: u64 = tokens[4].parse().ok()?;
        let addr = unquote_literal(tokens[5]);
        if id == 0 || addr.is_empty() {
            return None;
        }
        let role = match tokens.get(6).map(|s| s.to_ascii_uppercase()).as_deref() {
            None | Some("DATA") => ClusterRole::Data,
            Some("VOTER") => ClusterRole::Voter,
            _ => return None,
        };
        return Some(ClusterAdminCommand::AddNode { id, addr, role });
    }
    if tokens[2].eq_ignore_ascii_case("REMOVE")
        && tokens[3].eq_ignore_ascii_case("NODE")
        && tokens.len() == 5
    {
        let id: u64 = tokens[4].parse().ok()?;
        if id == 0 {
            return None;
        }
        return Some(ClusterAdminCommand::RemoveNode { id });
    }
    if tokens[2].eq_ignore_ascii_case("TRANSFER")
        && tokens[3].eq_ignore_ascii_case("LEADER")
        && tokens.len() == 6
        && tokens[4].eq_ignore_ascii_case("TO")
    {
        let target_id: u64 = tokens[5].parse().ok()?;
        if target_id == 0 {
            return None;
        }
        return Some(ClusterAdminCommand::TransferLeader { target_id });
    }
    None
}

/// Recursively verify a parsed `Query` contains ONLY read-only `SetExpr` nodes (no data-modifying
/// `WITH ... INSERT/UPDATE/DELETE/MERGE` inside either the query body or any CTE).
pub(super) fn query_is_pure_read(q: &Query) -> bool {
    if let Some(with) = &q.with {
        for cte in &with.cte_tables {
            if !query_is_pure_read(&cte.query) {
                return false;
            }
        }
    }
    set_expr_is_pure_read(&q.body)
}

fn set_expr_is_pure_read(body: &SetExpr) -> bool {
    match body {
        SetExpr::Select(_) | SetExpr::Values(_) | SetExpr::Table(_) => true,
        SetExpr::Query(inner) => query_is_pure_read(inner),
        SetExpr::SetOperation { left, right, .. } => {
            set_expr_is_pure_read(left) && set_expr_is_pure_read(right)
        }
        _ => false,
    }
}

fn check_forbidden_statement(stmt_sql: &str) -> Option<String> {
    let clean = strip_leading_comments(stmt_sql).trim();
    let kw = leading_keyword(clean);
    match kw.as_str() {
        "ATTACH" | "DETACH" => {
            return Some("ATTACH/DETACH DATABASE is prohibited for security isolation".to_string());
        }
        "VACUUM" => {
            let tokens: Vec<String> = clean
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| !t.is_empty())
                .map(|t| t.to_ascii_uppercase())
                .collect();
            if tokens.iter().skip(1).any(|t| t == "INTO") {
                return Some("VACUUM INTO is prohibited for security isolation".to_string());
            }
        }
        "ALTER" if crate::sqlite_util::targets_internal_rename(clean) => {
            return Some(
                "renaming objects into the internal _rustsql_* namespace is prohibited".to_string(),
            );
        }
        _ => {}
    }
    None
}

pub(super) fn pragma_ast_is_read_only(
    name: &ObjectName,
    value: &Option<ValueWithSpan>,
    is_eq: bool,
) -> bool {
    if is_eq {
        return false;
    }
    let pragma_name = object_name_last_ident(name).to_ascii_lowercase();
    if is_introspection_pragma_name(&pragma_name) {
        return true;
    }
    if is_read_setting_pragma_name(&pragma_name) {
        return value.is_none();
    }
    false
}

/// Strictly classify whether a SQL statement is ReadOnly, Write, AdminDb, or Forbidden.
/// Fail-safe: any multi-statement script, unparsed WITH/DML, or non-whitelisted PRAGMA is Write.
pub fn classify_sql_access(sql: &str) -> SqlAccess {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return SqlAccess::ReadOnly;
    }
    let parts = split_sql_statements(trimmed);
    for &part in &parts {
        if let Some(reason) = check_forbidden_statement(part) {
            return SqlAccess::Forbidden(reason);
        }
    }
    if parts.len() > 1 {
        return SqlAccess::Write;
    }
    let clean = strip_leading_comments(trimmed);
    if crate::security::admin::parse_session_auth_command(clean).is_some()
        || crate::security::admin::is_self_password_change_sql(clean)
    {
        return SqlAccess::SessionAuth;
    }
    if crate::security::admin::is_security_admin_sql(clean) {
        return SqlAccess::AdminSecurity;
    }
    if crate::writer::bulk_load::is_bulk_load_statement(clean) {
        return SqlAccess::AdminBulkLoad;
    }
    let kw = leading_keyword(clean);
    // Fast O(1) path for unambiguous single-statement DML / transaction control: avoids
    // copying & AST-parsing multi-hundred-KB bulk `INSERT INTO ... VALUES (...), (...)` SQL.
    if matches!(
        kw.as_str(),
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "REPLACE"
            | "BEGIN"
            | "COMMIT"
            | "END"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "RELEASE"
    ) {
        return SqlAccess::Write;
    }
    if crate::federated::is_federated_sql(clean) {
        return match crate::federated::parse_federated_admin_sql(clean) {
            Ok(Some(cmd)) if cmd.is_read_only() => SqlAccess::ReadOnly,
            Ok(Some(cmd)) => SqlAccess::AdminFederated {
                target_db: cmd.explicit_db_name().map(ToString::to_string),
            },
            Ok(None) | Err(_) => {
                // Even syntactically invalid federated DDL/admin commands require admin privilege
                // so unauthorized users cannot probe admin syntax.
                let upper = clean.to_ascii_uppercase();
                if upper.starts_with("SHOW RUSTSQL FEDERATED") {
                    SqlAccess::ReadOnly
                } else {
                    SqlAccess::AdminFederated { target_db: None }
                }
            }
        };
    }
    if let Some(cmd) = parse_db_admin_sql(trimmed) {
        let target = match cmd {
            DbAdminCommand::CreateDatabase { target, .. }
            | DbAdminCommand::DropDatabase { target, .. } => target,
        };
        return SqlAccess::AdminDb { target };
    }
    if parse_cluster_admin_sql(trimmed).is_some() {
        return SqlAccess::AdminCluster;
    }
    if let Some(admin) = parse_admin_command(clean) {
        return match admin {
            AdminCommand::ShowRustSqlStatus
            | AdminCommand::ShowRustSqlTables
            | AdminCommand::ShowRustSqlCluster
            | AdminCommand::ShowRustSqlDatabases
            | AdminCommand::ShowRustSqlCdc => SqlAccess::ReadOnly,
            AdminCommand::ShowRustSqlUpstreams => SqlAccess::AdminFederated { target_db: None },
            AdminCommand::OptimizeTable { .. } => SqlAccess::Write,
        };
    }

    let dialect = SQLiteDialect {};
    if let Ok(stmts) = Parser::parse_sql(&dialect, clean) {
        if stmts.len() != 1 {
            return SqlAccess::Write;
        }
        return match &stmts[0] {
            Statement::Query(q) if query_is_pure_read(q) => SqlAccess::ReadOnly,
            Statement::Explain { analyze, .. } if !*analyze => SqlAccess::ReadOnly,
            Statement::ExplainTable { .. } => SqlAccess::ReadOnly,
            Statement::Pragma { name, value, is_eq } => {
                if pragma_ast_is_read_only(name, value, *is_eq) {
                    SqlAccess::ReadOnly
                } else {
                    SqlAccess::Write
                }
            }
            Statement::ShowTables { .. }
            | Statement::ShowColumns { .. }
            | Statement::ShowDatabases { .. }
            | Statement::ShowCreate { .. }
            | Statement::ShowVariable { .. }
            | Statement::ShowVariables { .. }
            | Statement::ShowStatus { .. }
            | Statement::ShowCollation { .. } => SqlAccess::ReadOnly,
            _ => SqlAccess::Write,
        };
    }

    match kw.as_str() {
        "SELECT" | "VALUES" | "SHOW" => SqlAccess::ReadOnly,
        "EXPLAIN" => {
            if clean.to_ascii_uppercase().contains("ANALYZE") {
                SqlAccess::Write
            } else {
                SqlAccess::ReadOnly
            }
        }
        "PRAGMA" => {
            if is_read_only_pragma(clean) {
                SqlAccess::ReadOnly
            } else {
                SqlAccess::Write
            }
        }
        _ => SqlAccess::Write,
    }
}

/// Strict whitelist for read-only SQLite PRAGMAs:
/// - Introspection pragmas (`table_info`, `index_list`, ...) allow parenthesized targets but never `=`.
/// - Setting-reading pragmas (`journal_mode`, `query_only`, ...) reject BOTH `=` AND `(...)`/values.
pub fn is_read_only_pragma(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let rest = match clean.get(..6) {
        Some(p) if p.eq_ignore_ascii_case("PRAGMA") => clean[6..].trim_start(),
        _ => return false,
    };
    if rest.contains('=') {
        return false;
    }
    let split_idx = rest
        .find(|c: char| c == '(' || c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let name_part = &rest[..split_idx];
    let trailing = rest[split_idx..].trim();
    let pragma_name = name_part
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim_matches(['"', '`', '[', ']'])
        .to_ascii_lowercase();

    if is_introspection_pragma_name(&pragma_name) {
        return true;
    }
    if is_read_setting_pragma_name(&pragma_name) {
        return trailing.is_empty();
    }
    false
}

pub(super) fn leading_keyword(sql: &str) -> String {
    let s = strip_leading_comments(sql);
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

pub(super) fn object_name_last_ident(name: &ObjectName) -> String {
    match name.0.last() {
        Some(ObjectNamePart::Identifier(ident)) => ident.value.clone(),
        Some(other) => other
            .to_string()
            .trim_matches(['"', '`', '[', ']'])
            .to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_db_admin_supports_mysql_charset_collation_and_schema_aliases() {
        assert_eq!(
            parse_db_admin_sql("CREATE DATABASE `nav_db` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"),
            Some(DbAdminCommand::CreateDatabase {
                target: "nav_db".into(),
                if_not_exists: false,
            })
        );
        assert_eq!(
            parse_db_admin_sql("CREATE SCHEMA IF NOT EXISTS `s1` /*!40100 DEFAULT CHARACTER SET = utf8mb4 COLLATE=utf8mb4_0900_ai_ci */"),
            Some(DbAdminCommand::CreateDatabase {
                target: "s1".into(),
                if_not_exists: true,
            })
        );
        assert_eq!(
            parse_db_admin_sql("DROP SCHEMA IF EXISTS `s1`"),
            Some(DbAdminCommand::DropDatabase {
                target: "s1".into(),
                if_exists: true,
            })
        );
        assert_eq!(
            parse_db_admin_sql("CREATE DATABASE `bad` UNKNOWN OPTION"),
            None
        );
        assert_eq!(
            parse_db_admin_sql("CREATE DATABASE `bad` CHARACTER SET"),
            None
        );
    }
}
