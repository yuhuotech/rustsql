mod access;
mod rewrite;

pub use access::{
    ClusterAdminCommand, DbAdminCommand, SqlAccess, classify_sql_access, is_read_only_pragma,
    parse_cluster_admin_sql, parse_db_admin_sql,
};
pub use rewrite::{OlapRewritePlan, rewrite_sql_for_federated_olap};

use crate::columnar::ColumnarStore;
use crate::sqlite_util::{has_multiple_statements, strip_leading_comments};
use datafusion::common::ScalarValue;
use datafusion::sql::sqlparser::ast::Statement;
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::{EngineHint, QueryParams, ReadConsistency};

#[derive(Debug, Clone)]
pub enum RouteDecision {
    Admin(AdminCommand),
    Writer,
    SqliteReader,
    Olap {
        rewritten_sql: String,
        tables: Vec<String>,
        expected_col_names: Vec<Option<String>>,
        df_params: Vec<ScalarValue>,
        forced: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCommand {
    ShowRustSqlStatus,
    ShowRustSqlTables,
    ShowRustSqlCluster,
    ShowRustSqlDatabases,
    ShowRustSqlUpstreams,
    ShowRustSqlCdc,
    OptimizeTable {
        table: Option<String>,
        order_by: Option<Vec<String>>,
    },
}

/// Extract leading `/*+ ... */` optimizer hint bodies while skipping ordinary leading
/// `-- ...` line comments and `/* ... */` block comments.
fn extract_leading_hint_blocks(sql: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut rest = sql.trim_start();
    loop {
        if let Some(after_line) = rest.strip_prefix("--") {
            match after_line.find('\n') {
                Some(nl) => rest = after_line[nl + 1..].trim_start(),
                None => break,
            }
        } else if let Some(after_hint) = rest.strip_prefix("/*+") {
            let Some((inside, tail)) = after_hint.split_once("*/") else {
                break;
            };
            let compact: String = inside
                .chars()
                .filter(|c| !c.is_whitespace())
                .map(|c| c.to_ascii_uppercase())
                .collect();
            blocks.push(compact);
            rest = tail.trim_start();
        } else if let Some(after_block) = rest.strip_prefix("/*") {
            let Some((_, tail)) = after_block.split_once("*/") else {
                break;
            };
            rest = tail.trim_start();
        } else {
            break;
        }
    }
    blocks
}

/// Extract optional `/*+ ENGINE(OLAP) */` or `/*+ ENGINE(SQLITE) */` SQL hint across leading hint blocks.
pub fn parse_engine_hint(sql: &str, default_hint: EngineHint) -> EngineHint {
    for compact in extract_leading_hint_blocks(sql) {
        if compact.contains("ENGINE(OLAP)") {
            return EngineHint::Olap;
        }
        if compact.contains("ENGINE(SQLITE)") {
            return EngineHint::Sqlite;
        }
    }
    default_hint
}

/// Extract optional `/*+ CONSISTENCY(LOCAL|SESSION|STRONG|LINEARIZABLE) */` SQL hint.
pub fn parse_consistency_hint(sql: &str) -> Option<ReadConsistency> {
    for compact in extract_leading_hint_blocks(sql) {
        if compact.contains("CONSISTENCY(LOCAL)") {
            return Some(ReadConsistency::Local);
        }
        if compact.contains("CONSISTENCY(SESSION)") {
            return Some(ReadConsistency::Session);
        }
        if compact.contains("CONSISTENCY(STRONG)") || compact.contains("CONSISTENCY(LINEARIZABLE)")
        {
            return Some(ReadConsistency::Linearizable);
        }
    }
    None
}

/// Decide whether a statement should execute on Admin, Writer, SQLite ReaderPool, or DataFusion OLAP.
pub fn route_sql(
    sql: &str,
    params: &QueryParams,
    hint: EngineHint,
    in_explicit_tx: bool,
    store: &ColumnarStore,
    min_rows_for_olap: u64,
) -> RouteDecision {
    let trimmed = sql.trim();

    if has_multiple_statements(trimmed) {
        return RouteDecision::Writer;
    }

    let clean = strip_leading_comments(trimmed);
    if let Some(admin) = parse_admin_command(clean) {
        if in_explicit_tx && matches!(admin, AdminCommand::OptimizeTable { .. }) {
            return RouteDecision::Writer;
        }
        return RouteDecision::Admin(admin);
    }

    if in_explicit_tx {
        return RouteDecision::Writer;
    }

    if crate::writer::bulk_load::is_bulk_load_statement(clean) {
        return RouteDecision::Writer;
    }

    // Fast O(1) routing for unambiguous single-statement writes / DDL / tx control so large
    // multi-row `INSERT INTO ... VALUES (...)` batches skip redundant `sqlparser` AST building.
    let lead_kw = access::leading_keyword(clean);
    if matches!(
        lead_kw.as_str(),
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
            | "CREATE"
            | "DROP"
            | "ALTER"
            | "REINDEX"
            | "VACUUM"
            | "ANALYZE"
    ) {
        return RouteDecision::Writer;
    }

    let effective_hint = parse_engine_hint(trimmed, hint);

    let dialect = SQLiteDialect {};
    let Ok(mut stmts) = Parser::parse_sql(&dialect, trimmed) else {
        return fallback_keyword_route(trimmed);
    };

    if stmts.len() != 1 {
        return RouteDecision::Writer;
    }

    let stmt = &mut stmts[0];
    match stmt {
        Statement::Query(query) if access::query_is_pure_read(query) => {
            if effective_hint == EngineHint::Sqlite || !store.is_enabled() {
                return RouteDecision::SqliteReader;
            }
            match rewrite::analyze_and_rewrite_for_olap(
                query,
                params,
                store,
                min_rows_for_olap,
                effective_hint == EngineHint::Olap,
            ) {
                Some(plan) => RouteDecision::Olap {
                    rewritten_sql: plan.rewritten_sql,
                    tables: plan.tables,
                    expected_col_names: plan.expected_col_names,
                    df_params: plan.df_params,
                    forced: effective_hint == EngineHint::Olap,
                },
                None => RouteDecision::SqliteReader,
            }
        }
        Statement::Explain { analyze: false, .. } | Statement::ExplainTable { .. } => {
            RouteDecision::SqliteReader
        }
        Statement::Pragma { name, value, is_eq } => {
            if access::pragma_ast_is_read_only(name, value, *is_eq) {
                RouteDecision::SqliteReader
            } else {
                RouteDecision::Writer
            }
        }
        _ => RouteDecision::Writer,
    }
}

pub fn parse_admin_command(sql: &str) -> Option<AdminCommand> {
    if has_multiple_statements(sql) {
        return None;
    }
    let clean = strip_leading_comments(sql.trim())
        .trim()
        .trim_end_matches(';')
        .trim();
    let upper = clean.to_ascii_uppercase();
    let tokens: Vec<&str> = upper.split_whitespace().collect();

    if tokens.as_slice() == ["SHOW", "RUSTSQL", "STATUS"] {
        return Some(AdminCommand::ShowRustSqlStatus);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "TABLES"] {
        return Some(AdminCommand::ShowRustSqlTables);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "CLUSTER"] {
        return Some(AdminCommand::ShowRustSqlCluster);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "DATABASES"] {
        return Some(AdminCommand::ShowRustSqlDatabases);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "UPSTREAMS"] {
        return Some(AdminCommand::ShowRustSqlUpstreams);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "CDC"] {
        return Some(AdminCommand::ShowRustSqlCdc);
    }
    if tokens.len() >= 2 && tokens[0] == "OPTIMIZE" && tokens[1] == "TABLE" {
        if tokens.len() == 2 {
            return Some(AdminCommand::OptimizeTable {
                table: None,
                order_by: None,
            });
        }
        let orig_tokens: Vec<&str> = clean.split_whitespace().collect();
        let tbl = orig_tokens[2]
            .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
            .to_string();
        if tbl.is_empty() {
            return None;
        }
        if tokens.len() == 3 {
            return Some(AdminCommand::OptimizeTable {
                table: Some(tbl),
                order_by: None,
            });
        }
        // Optional `ORDER BY (col1, col2)` or `ORDER BY col1, col2` clustering sort key.
        if tokens.len() >= 6 && tokens[3] == "ORDER" && tokens[4] == "BY" {
            let rest = orig_tokens[5..].join(" ");
            let trimmed_rest = rest.trim();
            let inner = if trimmed_rest.starts_with('(') && trimmed_rest.ends_with(')') {
                &trimmed_rest[1..trimmed_rest.len() - 1]
            } else if trimmed_rest.contains('(') || trimmed_rest.contains(')') {
                return None;
            } else {
                trimmed_rest
            };
            let mut cols = Vec::new();
            for part in inner.split(',') {
                let c = part
                    .trim()
                    .trim_matches(|ch| ch == '"' || ch == '`' || ch == '[' || ch == ']');
                if c.is_empty() || c.chars().any(|ch| ch.is_whitespace()) {
                    return None;
                }
                cols.push(c.to_string());
            }
            if cols.is_empty() {
                return None;
            }
            return Some(AdminCommand::OptimizeTable {
                table: Some(tbl),
                order_by: Some(cols),
            });
        }
        return None;
    }
    None
}

fn fallback_keyword_route(sql: &str) -> RouteDecision {
    let clean = strip_leading_comments(sql);
    let kw = access::leading_keyword(clean);
    match kw.as_str() {
        "SELECT" | "VALUES" | "EXPLAIN" => RouteDecision::SqliteReader,
        "PRAGMA" => {
            if is_read_only_pragma(clean) {
                RouteDecision::SqliteReader
            } else {
                RouteDecision::Writer
            }
        }
        _ => RouteDecision::Writer,
    }
}
