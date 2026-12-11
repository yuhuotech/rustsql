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
    AdminCluster,
    Forbidden(String),
}

/// Parse `CREATE DATABASE [IF NOT EXISTS] <db>` / `DROP DATABASE [IF EXISTS] <db>` safely
/// after stripping leading SQL comments and handling arbitrary whitespace.
pub fn parse_db_admin_sql(sql: &str) -> Option<DbAdminCommand> {
    if has_multiple_statements(sql) {
        return None;
    }
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let w0 = tokens[0].to_ascii_uppercase();
    let w1 = tokens[1].to_ascii_uppercase();
    if w0 == "CREATE" && w1 == "DATABASE" {
        if tokens.len() >= 6
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("NOT")
            && tokens[4].eq_ignore_ascii_case("EXISTS")
        {
            return Some(DbAdminCommand::CreateDatabase {
                target: unquote_ident(tokens[5]),
                if_not_exists: true,
            });
        }
        if tokens.len() == 3 {
            return Some(DbAdminCommand::CreateDatabase {
                target: unquote_ident(tokens[2]),
                if_not_exists: false,
            });
        }
    } else if w0 == "DROP" && w1 == "DATABASE" {
        if tokens.len() >= 5
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("EXISTS")
        {
            return Some(DbAdminCommand::DropDatabase {
                target: unquote_ident(tokens[4]),
                if_exists: true,
            });
        }
        if tokens.len() == 3 {
            return Some(DbAdminCommand::DropDatabase {
                target: unquote_ident(tokens[2]),
                if_exists: false,
            });
        }
    }
    None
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
    for part in split_sql_statements(trimmed) {
        if let Some(reason) = check_forbidden_statement(part) {
            return SqlAccess::Forbidden(reason);
        }
    }
    if has_multiple_statements(trimmed) {
        return SqlAccess::Write;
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
    let clean = strip_leading_comments(trimmed);
    if let Some(admin) = parse_admin_command(clean) {
        return match admin {
            AdminCommand::ShowRustSqlStatus
            | AdminCommand::ShowRustSqlTables
            | AdminCommand::ShowRustSqlCluster => SqlAccess::ReadOnly,
            AdminCommand::OptimizeTable(_) => SqlAccess::Write,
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

    let kw = leading_keyword(clean);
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
