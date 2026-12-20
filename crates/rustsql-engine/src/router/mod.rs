mod access;
mod rewrite;

pub use access::{
    ClusterAdminCommand, DbAdminCommand, SqlAccess, classify_sql_access, is_read_only_pragma,
    parse_cluster_admin_sql, parse_db_admin_sql,
};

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

#[derive(Debug, Clone)]
pub enum AdminCommand {
    ShowRustSqlStatus,
    ShowRustSqlTables,
    ShowRustSqlCluster,
    ShowRustSqlDatabases,
    ShowRustSqlCdc,
    OptimizeTable(Option<String>),
}

/// Extract optional `/*+ ENGINE(OLAP) */` or `/*+ ENGINE(SQLITE) */` SQL hint across leading hint blocks.
pub fn parse_engine_hint(sql: &str, default_hint: EngineHint) -> EngineHint {
    let mut rest = sql.trim_start();
    while let Some(after) = rest.strip_prefix("/*+") {
        let Some((inside, tail)) = after.split_once("*/") else {
            break;
        };
        let upper = inside.to_ascii_uppercase();
        if upper.contains("ENGINE(OLAP)") {
            return EngineHint::Olap;
        }
        if upper.contains("ENGINE(SQLITE)") {
            return EngineHint::Sqlite;
        }
        rest = tail.trim_start();
    }
    default_hint
}

/// Extract optional `/*+ CONSISTENCY(LOCAL|SESSION|STRONG|LINEARIZABLE) */` SQL hint.
pub fn parse_consistency_hint(sql: &str) -> Option<ReadConsistency> {
    let mut rest = sql.trim_start();
    while let Some(after) = rest.strip_prefix("/*+") {
        let Some((inside, tail)) = after.split_once("*/") else {
            break;
        };
        let upper = inside.to_ascii_uppercase();
        if upper.contains("CONSISTENCY(LOCAL)") {
            return Some(ReadConsistency::Local);
        }
        if upper.contains("CONSISTENCY(SESSION)") {
            return Some(ReadConsistency::Session);
        }
        if upper.contains("CONSISTENCY(STRONG)") || upper.contains("CONSISTENCY(LINEARIZABLE)") {
            return Some(ReadConsistency::Linearizable);
        }
        rest = tail.trim_start();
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

    let clean = strip_leading_comments(trimmed);
    if let Some(admin) = parse_admin_command(clean) {
        return RouteDecision::Admin(admin);
    }

    if in_explicit_tx {
        return RouteDecision::Writer;
    }

    if has_multiple_statements(trimmed) {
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
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "CDC"] {
        return Some(AdminCommand::ShowRustSqlCdc);
    }
    if tokens.len() >= 2 && tokens[0] == "OPTIMIZE" && tokens[1] == "TABLE" {
        if tokens.len() == 2 {
            return Some(AdminCommand::OptimizeTable(None));
        }
        let orig_tokens: Vec<&str> = clean.split_whitespace().collect();
        let tbl = orig_tokens[2]
            .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
            .to_string();
        return Some(AdminCommand::OptimizeTable(Some(tbl)));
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
