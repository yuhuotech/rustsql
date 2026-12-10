use crate::columnar::ColumnarStore;
use crate::olap::is_supported_olap_function;
use crate::sqlite_util::has_multiple_statements;
use datafusion::sql::sqlparser::ast::{
    BinaryOperator, CastKind, DataType as SqlDataType, Expr, FunctionArg, FunctionArgExpr,
    FunctionArguments, Ident, LimitClause, ObjectName, Offset, OffsetRows, OrderByKind,
    OrderBySort, Query, SetExpr, Statement, TableFactor, UnaryOperator, Value, VisitMut,
    VisitorMut,
};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::{EngineHint, QueryParams, SqlValue};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

#[derive(Debug, Clone)]
pub enum RouteDecision {
    Admin(AdminCommand),
    Writer,
    SqliteReader,
    Olap {
        rewritten_sql: String,
        tables: Vec<String>,
        forced: bool,
    },
}

#[derive(Debug, Clone)]
pub enum AdminCommand {
    ShowRustSqlStatus,
    ShowRustSqlTables,
    OptimizeTable(Option<String>),
}

/// Extract optional `/*+ ENGINE(OLAP) */` or `/*+ ENGINE(SQLITE) */` SQL hint.
pub fn parse_engine_hint(sql: &str, default_hint: EngineHint) -> EngineHint {
    let trimmed = sql.trim_start();
    if let Some(rest) = trimmed.strip_prefix("/*+")
        && let Some((inside, _)) = rest.split_once("*/")
    {
        let upper = inside.to_ascii_uppercase();
        if upper.contains("ENGINE(OLAP)") {
            return EngineHint::Olap;
        }
        if upper.contains("ENGINE(SQLITE)") {
            return EngineHint::Sqlite;
        }
    }
    default_hint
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

    // 1. Check built-in RustSQL management commands first
    if let Some(admin) = parse_admin_command(trimmed) {
        return RouteDecision::Admin(admin);
    }

    // 2. Active explicit transactions ALWAYS execute on the Writer connection for strict isolation.
    if in_explicit_tx {
        return RouteDecision::Writer;
    }

    // 3. Multi-statement SQL scripts always execute on Writer.
    if has_multiple_statements(trimmed) {
        return RouteDecision::Writer;
    }

    let effective_hint = parse_engine_hint(trimmed, hint);

    // 4. Parse using SQLiteDialect
    let dialect = SQLiteDialect {};
    let Ok(mut stmts) = Parser::parse_sql(&dialect, trimmed) else {
        // Any SQLite syntax sqlparser does not recognize (PRAGMA variants, triggers, virtual tables, etc.)
        // routes safely based on leading keyword.
        return fallback_keyword_route(trimmed);
    };

    if stmts.len() != 1 {
        return RouteDecision::Writer;
    }

    let stmt = &mut stmts[0];
    match stmt {
        Statement::Query(query) => {
            if effective_hint == EngineHint::Sqlite || !store.is_enabled() {
                return RouteDecision::SqliteReader;
            }
            match analyze_and_rewrite_for_olap(
                query,
                params,
                store,
                min_rows_for_olap,
                effective_hint == EngineHint::Olap,
            ) {
                Some((rewritten_sql, tables)) => RouteDecision::Olap {
                    rewritten_sql,
                    tables,
                    forced: effective_hint == EngineHint::Olap,
                },
                None => RouteDecision::SqliteReader,
            }
        }
        Statement::Explain { .. } | Statement::ExplainTable { .. } => RouteDecision::SqliteReader,
        _ => RouteDecision::Writer,
    }
}

fn parse_admin_command(sql: &str) -> Option<AdminCommand> {
    let clean = sql.trim().trim_end_matches(';').trim();
    let upper = clean.to_ascii_uppercase();
    let tokens: Vec<&str> = upper.split_whitespace().collect();

    if tokens.as_slice() == ["SHOW", "RUSTSQL", "STATUS"] {
        return Some(AdminCommand::ShowRustSqlStatus);
    }
    if tokens.as_slice() == ["SHOW", "RUSTSQL", "TABLES"] {
        return Some(AdminCommand::ShowRustSqlTables);
    }
    if tokens.len() >= 2 && tokens[0] == "OPTIMIZE" && tokens[1] == "TABLE" {
        if tokens.len() == 2 {
            return Some(AdminCommand::OptimizeTable(None));
        }
        // Extract original-case table name
        let orig_tokens: Vec<&str> = clean.split_whitespace().collect();
        let tbl = orig_tokens[2]
            .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
            .to_string();
        return Some(AdminCommand::OptimizeTable(Some(tbl)));
    }
    None
}

fn fallback_keyword_route(sql: &str) -> RouteDecision {
    let kw = leading_keyword(sql);
    match kw.as_str() {
        "SELECT" | "WITH" | "VALUES" | "EXPLAIN" => RouteDecision::SqliteReader,
        "PRAGMA" => {
            // Read-only PRAGMAs have no `=`
            if sql.contains('=') {
                RouteDecision::Writer
            } else {
                RouteDecision::SqliteReader
            }
        }
        _ => RouteDecision::Writer,
    }
}

fn leading_keyword(sql: &str) -> String {
    let mut s = sql.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, t)| t).unwrap_or("").trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, t)| t).unwrap_or("").trim_start();
        } else {
            break;
        }
    }
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

struct OlapRewriteVisitor<'a> {
    cte_names: HashSet<String>,
    referenced_tables: Vec<String>,
    referenced_cols: HashSet<String>,
    has_agg_or_group: bool,
    has_join: bool,
    has_window: bool,
    has_subquery_or_setop: bool,
    unsupported_reason: Option<String>,
    params: &'a QueryParams,
    next_pos_idx: usize,
    named_map: HashMap<String, &'a SqlValue>,
}

impl<'a> OlapRewriteVisitor<'a> {
    fn new(params: &'a QueryParams) -> Self {
        let mut named_map = HashMap::new();
        if let QueryParams::Named(pairs) = params {
            for (k, v) in pairs {
                let clean = k.trim_start_matches([':', '@', '$']).to_ascii_lowercase();
                named_map.insert(clean, v);
            }
        }
        Self {
            cte_names: HashSet::new(),
            referenced_tables: Vec::new(),
            referenced_cols: HashSet::new(),
            has_agg_or_group: false,
            has_join: false,
            has_window: false,
            has_subquery_or_setop: false,
            unsupported_reason: None,
            params,
            next_pos_idx: 0,
            named_map,
        }
    }

    fn reject(&mut self, reason: impl Into<String>) -> ControlFlow<()> {
        self.unsupported_reason = Some(reason.into());
        ControlFlow::Break(())
    }

    fn resolve_placeholder(&mut self, placeholder: &str) -> Option<Expr> {
        let val: &SqlValue = if placeholder == "?" {
            if let QueryParams::Positional(vals) = self.params {
                let v = vals.get(self.next_pos_idx)?;
                self.next_pos_idx += 1;
                v
            } else {
                return None;
            }
        } else if let Some(num_str) = placeholder.strip_prefix('?') {
            let idx: usize = num_str.parse::<usize>().ok()?.checked_sub(1)?;
            if let QueryParams::Positional(vals) = self.params {
                vals.get(idx)?
            } else {
                return None;
            }
        } else if placeholder.starts_with(':')
            || placeholder.starts_with('@')
            || placeholder.starts_with('$')
        {
            let key = placeholder[1..].to_ascii_lowercase();
            *self.named_map.get(&key)?
        } else {
            return None;
        };

        sql_value_to_ast_expr(val)
    }
}

impl VisitorMut for OlapRewriteVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        // Record CTE names so we don't treat them as physical tables
        if let Some(with) = &query.with {
            if with.recursive {
                return self.reject("recursive CTE routed to SQLite");
            }
            for cte in &with.cte_tables {
                self.cte_names
                    .insert(cte.alias.name.value.to_ascii_lowercase());
            }
        }

        // Align default NULL ordering with SQLite (NULL < any non-NULL):
        // ASC -> NULLS FIRST, DESC -> NULLS LAST (preserving any explicit NULLS FIRST/LAST).
        if let Some(ref mut ob) = query.order_by
            && let OrderByKind::Expressions(ref mut exprs) = ob.kind
        {
            for o in exprs.iter_mut() {
                if o.options.nulls_first.is_none() {
                    let is_desc = matches!(o.options.sort, Some(OrderBySort::Desc));
                    o.options.nulls_first = Some(!is_desc);
                }
            }
        }

        // Rewrite SQLite `LIMIT offset, count` to DataFusion `LIMIT count OFFSET offset`
        if matches!(query.limit_clause, Some(LimitClause::OffsetCommaLimit { .. }))
            && let Some(LimitClause::OffsetCommaLimit { offset, limit }) = query.limit_clause.take()
        {
            query.limit_clause = Some(LimitClause::LimitOffset {
                limit: Some(limit),
                offset: Some(Offset {
                    value: offset,
                    rows: OffsetRows::None,
                }),
                limit_by: vec![],
            });
        }

        // Inspect Select / SetOperation
        match query.body.as_ref() {
            SetExpr::Select(sel) => {
                if !matches!(
                    &sel.group_by,
                    datafusion::sql::sqlparser::ast::GroupByExpr::Expressions(v, _) if v.is_empty()
                ) {
                    self.has_agg_or_group = true;
                }
                if sel.having.is_some() || sel.distinct.is_some() {
                    self.has_agg_or_group = true;
                }
                for twj in &sel.from {
                    if !twj.joins.is_empty() {
                        self.has_join = true;
                    }
                }
            }
            SetExpr::SetOperation { .. } => {
                self.has_subquery_or_setop = true;
            }
            _ => {}
        }

        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &mut TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, args, .. } = tf {
            if args.is_some() {
                return self.reject("table-valued function routed to SQLite");
            }
            if name.0.len() > 1 {
                // Schema-qualified tables like `information_schema.*` or attached DBs -> SQLite
                return self.reject("schema-qualified table routed to SQLite");
            }
            let tbl = name
                .0
                .last()
                .map(|p| p.to_string().trim_matches(['"', '`', '[', ']']).to_string())
                .unwrap_or_default();
            let lower = tbl.to_ascii_lowercase();
            if lower.starts_with("sqlite_") || lower.starts_with("_rustsql_") {
                return self.reject("system table routed to SQLite");
            }
            if !self.cte_names.contains(&lower) && !self.referenced_tables.contains(&lower) {
                self.referenced_tables.push(lower);
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) => {
                let lower = ident.value.to_ascii_lowercase();
                if matches!(lower.as_str(), "rowid" | "_rowid_" | "oid") {
                    return self.reject("explicit rowid reference routed to SQLite");
                }
                self.referenced_cols.insert(lower);
            }
            Expr::CompoundIdentifier(parts) => {
                if let Some(last) = parts.last() {
                    let lower = last.value.to_ascii_lowercase();
                    if matches!(lower.as_str(), "rowid" | "_rowid_" | "oid") {
                        return self.reject("explicit rowid reference routed to SQLite");
                    }
                    self.referenced_cols.insert(lower);
                }
            }
            Expr::Collate { .. } => {
                return self.reject("COLLATE expression routed to SQLite");
            }
            Expr::Function(func) => {
                let mut fname = func
                    .name
                    .0
                    .last()
                    .map(|p| p.to_string().trim_matches(['"', '`']).to_ascii_lowercase())
                    .unwrap_or_default();

                // SQLite 2+-arg scalar MAX(a, b, ...) / MIN(a, b, ...) -> DataFusion GREATEST / LEAST
                if let FunctionArguments::List(ref mut arg_list) = func.args {
                    if arg_list.args.len() >= 2 && (fname == "max" || fname == "min") {
                        let target = if fname == "max" { "greatest" } else { "least" };
                        func.name = ObjectName::from(vec![Ident::new(target)]);
                        fname = target.to_string();
                    }

                    // SQLite SUM(bool_expr) -> DataFusion SUM(CAST(bool_expr AS BIGINT))
                    if fname == "sum" && arg_list.args.len() == 1 {
                        if let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))) =
                            arg_list.args.first_mut()
                        {
                            rewrite_bool_to_int_for_sum(arg_expr);
                        }
                    }
                }

                if matches!(
                    fname.as_str(),
                    "count" | "sum" | "avg" | "min" | "max" | "total" | "group_concat" | "string_agg"
                ) {
                    self.has_agg_or_group = true;
                }
                if func.over.is_some() {
                    self.has_window = true;
                }
                if !is_supported_olap_function(&fname) {
                    return self.reject(format!("unsupported OLAP function '{fname}'"));
                }
            }
            Expr::Like {
                negated,
                any,
                expr: inner,
                pattern,
                escape_char,
            } => {
                // SQLite LIKE is ASCII case-insensitive by default -> rewrite to DataFusion ILIKE
                if escape_char.is_none() {
                    *expr = Expr::ILike {
                        negated: *negated,
                        any: *any,
                        expr: inner.clone(),
                        pattern: pattern.clone(),
                        escape_char: None,
                    };
                }
            }
            Expr::Value(val_with_span) => {
                if let Value::Placeholder(ph) = &val_with_span.value {
                    if let Some(bound) = self.resolve_placeholder(ph) {
                        *expr = bound;
                    } else {
                        return self.reject("unbound or blob placeholder routed to SQLite");
                    }
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn is_boolean_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Nested(inner) => is_boolean_expr(inner),
        Expr::BinaryOp { op, .. } => matches!(
            op,
            BinaryOperator::Eq
                | BinaryOperator::NotEq
                | BinaryOperator::Lt
                | BinaryOperator::LtEq
                | BinaryOperator::Gt
                | BinaryOperator::GtEq
                | BinaryOperator::And
                | BinaryOperator::Or
                | BinaryOperator::Xor
        ),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            ..
        } => true,
        Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::IsTrue(_)
        | Expr::IsFalse(_)
        | Expr::InList { .. }
        | Expr::InSubquery { .. }
        | Expr::Between { .. }
        | Expr::Like { .. }
        | Expr::ILike { .. }
        | Expr::Exists { .. } => true,
        _ => false,
    }
}

fn wrap_cast_bigint(expr: &mut Expr) {
    let placeholder = Expr::Value(Value::Null.into());
    let orig = std::mem::replace(expr, placeholder);
    *expr = Expr::Cast {
        kind: CastKind::Cast,
        expr: Box::new(orig),
        data_type: SqlDataType::BigInt(None),
        format: None,
    };
}

/// Rewrite SQLite boolean-as-integer expressions inside `SUM(...)` (including `SUM(CASE ... THEN x>0 END)`).
fn rewrite_bool_to_int_for_sum(expr: &mut Expr) {
    if is_boolean_expr(expr) {
        wrap_cast_bigint(expr);
        return;
    }
    match expr {
        Expr::Nested(inner) => rewrite_bool_to_int_for_sum(inner),
        Expr::Case {
            conditions,
            else_result,
            ..
        } => {
            let any_bool = conditions.iter().any(|cw| is_boolean_expr(&cw.result))
                || else_result.as_deref().is_some_and(is_boolean_expr);
            if any_bool {
                for cw in conditions.iter_mut() {
                    if is_boolean_expr(&cw.result) {
                        wrap_cast_bigint(&mut cw.result);
                    }
                }
                if let Some(el) = else_result.as_deref_mut()
                    && is_boolean_expr(el)
                {
                    wrap_cast_bigint(el);
                }
            }
        }
        _ => {}
    }
}

fn sql_value_to_ast_expr(val: &SqlValue) -> Option<Expr> {
    match val {
        SqlValue::Null => Some(Expr::Value(Value::Null.into())),
        SqlValue::Integer(v) => {
            if *v < 0 {
                Some(Expr::UnaryOp {
                    op: datafusion::sql::sqlparser::ast::UnaryOperator::Minus,
                    expr: Box::new(Expr::Value(
                        Value::Number(v.unsigned_abs().to_string(), false).into(),
                    )),
                })
            } else {
                Some(Expr::Value(Value::Number(v.to_string(), false).into()))
            }
        }
        SqlValue::Real(v) => {
            if v.is_nan() || v.is_infinite() {
                return None;
            }
            if *v < 0.0 {
                Some(Expr::UnaryOp {
                    op: datafusion::sql::sqlparser::ast::UnaryOperator::Minus,
                    expr: Box::new(Expr::Value(
                        Value::Number(v.abs().to_string(), false).into(),
                    )),
                })
            } else {
                Some(Expr::Value(Value::Number(v.to_string(), false).into()))
            }
        }
        SqlValue::Text(s) => Some(Expr::Value(Value::SingleQuotedString(s.clone()).into())),
        SqlValue::Blob(_) => None,
    }
}

fn analyze_and_rewrite_for_olap(
    query: &mut Query,
    params: &QueryParams,
    store: &ColumnarStore,
    min_rows_for_olap: u64,
    forced_olap: bool,
) -> Option<(String, Vec<String>)> {
    let mut visitor = OlapRewriteVisitor::new(params);
    let _ = query.visit(&mut visitor);

    if visitor.unsupported_reason.is_some() {
        return None;
    }

    // Queries without any physical table (e.g. `SELECT 1+1`) stay on SQLite unless forced
    if visitor.referenced_tables.is_empty() {
        return if forced_olap {
            Some((query.to_string(), vec![]))
        } else {
            None
        };
    }

    // Verify every referenced table exists in ColumnarStore, is ready, and has no dirty referenced columns
    let mut max_rows = 0u64;
    for tbl_name in &visitor.referenced_tables {
        let tbl = store.get_table(tbl_name)?;
        let snap = tbl.snapshot();
        if !snap.columnar_ready {
            return None;
        }
        // If query uses `SELECT *` or references any column that has dynamic weak-type contamination,
        // safely route back to SQLite so results are 100% identical to native SQLite.
        if !snap.dirty_columns.is_empty() {
            if visitor.referenced_cols.is_empty() {
                return None;
            }
            for dirty_col in &snap.dirty_columns {
                if visitor.referenced_cols.contains(dirty_col) {
                    return None;
                }
            }
        }
        max_rows = max_rows.max(snap.total_live_rows());
    }

    // Decide whether OLAP beats SQLite B-Tree for this query
    if !forced_olap {
        let is_analytical = visitor.has_agg_or_group
            || visitor.has_window
            || visitor.has_join
            || visitor.has_subquery_or_setop;

        if !is_analytical && max_rows < min_rows_for_olap {
            return None;
        }
        if is_analytical && max_rows < (min_rows_for_olap / 5).max(500) {
            // Very tiny table (<500 rows): SQLite in-memory page cache is already sub-millisecond
            return None;
        }
        if !is_analytical && is_simple_point_lookup(query) {
            // Single-row PK/index point lookup is faster on SQLite B-Tree
            return None;
        }
    }

    Some((query.to_string(), visitor.referenced_tables))
}

fn is_simple_point_lookup(query: &Query) -> bool {
    let SetExpr::Select(sel) = query.body.as_ref() else {
        return false;
    };
    if let Some(Expr::BinaryOp { left, op, right }) = &sel.selection
        && *op == datafusion::sql::sqlparser::ast::BinaryOperator::Eq
    {
        let col_eq_lit = matches!(
            (left.as_ref(), right.as_ref()),
            (Expr::Identifier(_) | Expr::CompoundIdentifier(_), Expr::Value(_))
                | (Expr::Value(_), Expr::Identifier(_) | Expr::CompoundIdentifier(_))
        );
        if col_eq_lit {
            return true;
        }
    }
    false
}
