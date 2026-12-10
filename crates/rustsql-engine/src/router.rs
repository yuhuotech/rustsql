use crate::columnar::ColumnarStore;
use crate::olap::is_supported_olap_function;
use crate::sqlite_util::{has_multiple_statements, strip_leading_comments};
use datafusion::sql::sqlparser::ast::{
    BinaryOperator, CastKind, DataType as SqlDataType, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArgumentList, FunctionArguments, Ident, LimitClause, ObjectName,
    Offset, OffsetRows, OrderByKind, OrderBySort, Query, SelectItem, SetExpr, Statement,
    TableFactor, UnaryOperator, Value, VisitMut, VisitorMut,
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

/// Database-level admin DDL detected before routing to a specific database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbAdminCommand {
    CreateDatabase { target: String, if_not_exists: bool },
    DropDatabase { target: String, if_exists: bool },
}

/// Security classification of a SQL statement for RBAC enforcement (shared by Native & MySQL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlAccess {
    ReadOnly,
    Write,
    AdminDb { target: String },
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
            let target = unquote_ident(tokens[5]);
            return Some(DbAdminCommand::CreateDatabase {
                target,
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
            let target = unquote_ident(tokens[4]);
            return Some(DbAdminCommand::DropDatabase {
                target,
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

/// Recursively verify a parsed `Query` contains ONLY read-only `SetExpr` nodes (no data-modifying
/// `WITH ... INSERT/UPDATE/DELETE/MERGE` inside either the query body or any CTE).
fn query_is_pure_read(q: &Query) -> bool {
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

/// Strictly classify whether a SQL statement is ReadOnly, Write, or AdminDb (CREATE/DROP DATABASE).
/// Fail-safe: any multi-statement script, unparsed WITH/DML, or non-whitelisted PRAGMA is classified as Write.
pub fn classify_sql_access(sql: &str) -> SqlAccess {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return SqlAccess::ReadOnly;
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
    let clean = strip_leading_comments(trimmed);
    if let Some(admin) = parse_admin_command(clean) {
        return match admin {
            AdminCommand::ShowRustSqlStatus | AdminCommand::ShowRustSqlTables => {
                SqlAccess::ReadOnly
            }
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

    // Fallback when sqlparser does not recognize SQLite/MySQL syntax
    let kw = leading_keyword(clean);
    match kw.as_str() {
        "SELECT" | "VALUES" | "SHOW" => SqlAccess::ReadOnly,
        "EXPLAIN" => {
            // Reject EXPLAIN ANALYZE just in case
            let upper = clean.to_ascii_uppercase();
            if upper.contains("ANALYZE") {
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

/// Strict whitelist for read-only SQLite PRAGMAs (rejects `=`, `wal_checkpoint`, `optimize`,
/// `shrink_memory`, `incremental_vacuum`, etc.).
pub fn is_read_only_pragma(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let rest = match clean.get(..6) {
        Some(p) if p.eq_ignore_ascii_case("PRAGMA") => clean[6..].trim_start(),
        _ => return false,
    };
    if rest.contains('=') {
        return false;
    }
    // Extract PRAGMA name (optionally schema-qualified like main.table_info)
    let name_part = rest
        .split(|c: char| c == '(' || c.is_ascii_whitespace())
        .next()
        .unwrap_or("");
    let pragma_name = name_part
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim_matches(['"', '`', '[', ']'])
        .to_ascii_lowercase();

    matches!(
        pragma_name.as_str(),
        "table_info"
            | "table_xinfo"
            | "table_list"
            | "index_list"
            | "index_info"
            | "index_xinfo"
            | "foreign_key_list"
            | "database_list"
            | "compile_options"
            | "collation_list"
            | "function_list"
            | "module_list"
            | "pragma_list"
            | "integrity_check"
            | "quick_check"
            | "foreign_key_check"
            | "journal_mode"
            | "synchronous"
            | "foreign_keys"
            | "cache_size"
            | "page_size"
            | "page_count"
            | "freelist_count"
            | "schema_version"
            | "user_version"
            | "application_id"
            | "encoding"
            | "busy_timeout"
            | "query_only"
            | "temp_store"
            | "mmap_size"
            | "wal_autocheckpoint"
            | "max_page_count"
            | "auto_vacuum"
            | "data_version"
            | "read_uncommitted"
    )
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
        Statement::Query(query) if query_is_pure_read(query) => {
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
        Statement::Explain { analyze: false, .. } | Statement::ExplainTable { .. } => {
            RouteDecision::SqliteReader
        }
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
    let clean = strip_leading_comments(sql);
    let kw = leading_keyword(clean);
    match kw.as_str() {
        "SELECT" | "VALUES" | "EXPLAIN" => RouteDecision::SqliteReader,
        "PRAGMA" => {
            if is_read_only_pragma(clean) {
                RouteDecision::SqliteReader
            } else {
                RouteDecision::Writer
            }
        }
        // Unparsed WITH (e.g. WITH ... INSERT/UPDATE/DELETE) or any unknown statement -> Writer
        _ => RouteDecision::Writer,
    }
}

fn leading_keyword(sql: &str) -> String {
    let s = strip_leading_comments(sql);
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

struct OlapRewriteVisitor<'a> {
    cte_names: HashSet<String>,
    quoted_aliases: HashMap<String, String>,
    referenced_tables: Vec<String>,
    referenced_cols: HashSet<String>,
    has_wildcard: bool,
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
            quoted_aliases: HashMap::new(),
            referenced_tables: Vec::new(),
            referenced_cols: HashSet::new(),
            has_wildcard: false,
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
        // Record CTE names so we don't treat them as physical tables, and normalize CTE identifiers
        if let Some(with) = &mut query.with {
            if with.recursive {
                return self.reject("recursive CTE routed to SQLite");
            }
            for cte in &mut with.cte_tables {
                let lower = cte.alias.name.value.to_ascii_lowercase();
                cte.alias.name = Ident::new(lower.clone());
                for col in &mut cte.alias.columns {
                    col.name = Ident::new(col.name.value.to_ascii_lowercase());
                }
                self.cte_names.insert(lower);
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
                for item in &sel.projection {
                    match item {
                        SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => {
                            self.has_wildcard = true;
                        }
                        SelectItem::ExprWithAlias { alias, .. }
                            if alias.quote_style.is_some()
                                && alias.value.chars().any(|c| c.is_ascii_uppercase()) =>
                        {
                            self.quoted_aliases
                                .insert(alias.value.to_ascii_lowercase(), alias.value.clone());
                        }
                        _ => {}
                    }
                }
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
        match tf {
            TableFactor::Table {
                name, args, alias, ..
            } => {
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
                // Normalize table name to lowercase to match SQLite case-insensitivity in DataFusion
                *name = ObjectName::from(vec![Ident::with_quote('"', lower.clone())]);
                if let Some(a) = alias {
                    a.name = Ident::with_quote('"', a.name.value.to_ascii_lowercase());
                    for col in &mut a.columns {
                        col.name = Ident::with_quote('"', col.name.value.to_ascii_lowercase());
                    }
                }
                if !self.cte_names.contains(&lower) && !self.referenced_tables.contains(&lower) {
                    self.referenced_tables.push(lower);
                }
            }
            TableFactor::Derived {
                alias: Some(a), ..
            } => {
                a.name = Ident::with_quote('"', a.name.value.to_ascii_lowercase());
                for col in &mut a.columns {
                    col.name = Ident::with_quote('"', col.name.value.to_ascii_lowercase());
                }
            }
            _ => {}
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
                if let Some(orig) = self.quoted_aliases.get(&lower) {
                    ident.value = orig.clone();
                    ident.quote_style = Some('"');
                } else {
                    ident.value = lower.clone();
                    if ident.quote_style.is_some() {
                        ident.quote_style = Some('"');
                    }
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
                for p in parts.iter_mut() {
                    p.value = p.value.to_ascii_lowercase();
                    if p.quote_style.is_some() {
                        p.quote_style = Some('"');
                    }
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

                if let FunctionArguments::List(ref mut arg_list) = func.args {
                    // SQLite 2+-arg scalar MAX(a, b, ...) / MIN(a, b, ...) propagates NULL
                    // (unlike DataFusion GREATEST/LEAST which ignores NULL).
                    if arg_list.args.len() >= 2 && (fname == "max" || fname == "min") {
                        let target = if fname == "max" {
                            "sqlite_scalar_max"
                        } else {
                            "sqlite_scalar_min"
                        };
                        func.name = ObjectName::from(vec![Ident::new(target)]);
                        fname = target.to_string();
                    }

                    // SQLite substr/substring negative/zero start & negative length semantics
                    if fname == "substr" || fname == "substring" {
                        let target = "sqlite_substr";
                        func.name = ObjectName::from(vec![Ident::new(target)]);
                        fname = target.to_string();
                    }

                    // SQLite SUM(bool_expr) -> DataFusion SUM(CAST(bool_expr AS BIGINT))
                    if fname == "sum"
                        && arg_list.args.len() == 1
                        && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))) =
                            arg_list.args.first_mut()
                    {
                        rewrite_bool_to_int_for_sum(arg_expr);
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
            Expr::Substring {
                expr: target,
                substring_from,
                substring_for,
                ..
            } => {
                let mut fn_args = vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(
                    (**target).clone(),
                ))];
                if let Some(from_expr) = substring_from {
                    fn_args.push(FunctionArg::Unnamed(FunctionArgExpr::Expr(
                        (**from_expr).clone(),
                    )));
                } else {
                    fn_args.push(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(
                        Value::Number("1".to_string(), false).into(),
                    ))));
                }
                if let Some(for_expr) = substring_for {
                    fn_args.push(FunctionArg::Unnamed(FunctionArgExpr::Expr(
                        (**for_expr).clone(),
                    )));
                }
                *expr = Expr::Function(Function {
                    name: ObjectName::from(vec![Ident::new("sqlite_substr")]),
                    uses_odbc_syntax: false,
                    parameters: FunctionArguments::None,
                    args: FunctionArguments::List(FunctionArgumentList {
                        duplicate_treatment: None,
                        args: fn_args,
                        clauses: vec![],
                    }),
                    filter: None,
                    null_treatment: None,
                    over: None,
                    within_group: vec![],
                });
            }
            Expr::Like {
                negated,
                any,
                expr: inner,
                pattern,
                escape_char,
            } => {
                // SQLite LIKE is ASCII case-insensitive by default -> rewrite to DataFusion ILIKE.
                // LIKE ... ESCAPE is routed to SQLite so case-insensitivity + escape match SQLite exactly.
                if escape_char.is_some() {
                    return self.reject("LIKE with ESCAPE routed to SQLite");
                }
                *expr = Expr::ILike {
                    negated: *negated,
                    any: *any,
                    expr: inner.clone(),
                    pattern: pattern.clone(),
                    escape_char: None,
                };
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
            if visitor.has_wildcard || visitor.referenced_cols.is_empty() {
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
