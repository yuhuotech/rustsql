use crate::federated::catalog::{DorisPartitionMeta, FederatedTableEntry, base_doris_type};
use crate::federated::doris_client::{escape_doris_ident, quote_doris_string};
use datafusion::sql::sqlparser::ast::{
    BinaryOperator, CastKind, DataType as SqlDataType, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArgumentClause, FunctionArgumentList, FunctionArguments, Ident,
    JoinConstraint, ObjectName, ObjectNamePart, Query, Select, SelectItem, SetExpr, Statement,
    TableFactor, Value, Visit, VisitMut, Visitor, VisitorMut,
};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::{QueryParams, Result, RustSqlError, SqlValue};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;

/// Returns `true` if `sql` is deterministic with respect to table snapshots and safe to cache in L1.
/// Returns `false` if the query invokes wall-clock or random functions (`NOW()`, `CURDATE()`,
/// `CURRENT_DATE`, `CURRENT_TIMESTAMP`, `date('now', ...)`, `RANDOM()`, `RAND()`, `UUID()`, etc.).
pub fn is_cacheable_in_l1(sql: &str) -> bool {
    let Ok(stmts) = parse_federated_sql(sql) else {
        return false;
    };
    if stmts.len() != 1 {
        return false;
    }
    struct VolatilityChecker {
        volatile: bool,
    }
    impl Visitor for VolatilityChecker {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
            match expr {
                Expr::Function(f) => {
                    let name = object_name_last(&f.name).to_ascii_lowercase();
                    match name.as_str() {
                        "now" | "curdate" | "current_date" | "current_time"
                        | "current_timestamp" | "localtime" | "localtimestamp" | "sysdate"
                        | "utc_date" | "utc_time" | "utc_timestamp" | "random" | "rand"
                        | "uuid" | "uuid_short" | "randomblob" => {
                            self.volatile = true;
                            return ControlFlow::Break(());
                        }
                        "unixepoch" | "unix_timestamp" | "date" | "datetime" | "time"
                        | "julianday" => {
                            let is_now_or_empty = match &f.args {
                                FunctionArguments::None => true,
                                FunctionArguments::List(list) => {
                                    list.args.is_empty()
                                        || matches!(
                                            list.args.first(),
                                            Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(e)))
                                                if extract_string_literal(e).is_some_and(|s| s.eq_ignore_ascii_case("now"))
                                        )
                                }
                                _ => false,
                            };
                            if is_now_or_empty {
                                self.volatile = true;
                                return ControlFlow::Break(());
                            }
                        }
                        "strftime" => {
                            if let FunctionArguments::List(list) = &f.args
                                && (list.args.len() < 2
                                    || matches!(
                                        list.args.get(1),
                                        Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(e)))
                                            if extract_string_literal(e).is_some_and(|s| s.eq_ignore_ascii_case("now"))
                                    ))
                            {
                                self.volatile = true;
                                return ControlFlow::Break(());
                            }
                        }
                        _ => {}
                    }
                }
                Expr::Identifier(id) => {
                    if matches!(
                        id.value.to_ascii_lowercase().as_str(),
                        "current_date" | "current_time" | "current_timestamp"
                    ) {
                        self.volatile = true;
                        return ControlFlow::Break(());
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut chk = VolatilityChecker { volatile: false };
    let _ = stmts[0].visit(&mut chk);
    !chk.volatile
}

fn looks_like_array_literal_bracket(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains(',')
        || trimmed.contains('\'')
        || trimmed.contains('"')
        || trimmed.contains('(')
        || trimmed.contains(')')
        || trimmed.contains('[')
        || trimmed.contains(']')
    {
        return true;
    }
    matches!(trimmed.as_bytes()[0], b'0'..=b'9' | b'-' | b'+')
}

fn ast_has_bracket_array_literal(stmts: &[Statement]) -> bool {
    struct BracketArrayChecker(bool);
    impl Visitor for BracketArrayChecker {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
            if let Expr::Identifier(id) = expr
                && id.quote_style == Some('[')
                && looks_like_array_literal_bracket(&id.value)
            {
                self.0 = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
    }
    let mut chk = BracketArrayChecker(false);
    for s in stmts {
        let _ = s.visit(&mut chk);
        if chk.0 {
            return true;
        }
    }
    false
}

fn parse_federated_sql(
    sql: &str,
) -> std::result::Result<Vec<Statement>, datafusion::sql::sqlparser::parser::ParserError> {
    if let Ok(stmts) = Parser::parse_sql(&SQLiteDialect {}, sql) {
        if !ast_has_bracket_array_literal(&stmts) {
            return Ok(stmts);
        }
        if let Ok(gen_stmts) =
            Parser::parse_sql(&datafusion::sql::sqlparser::dialect::GenericDialect {}, sql)
        {
            return Ok(gen_stmts);
        }
        return Ok(stmts);
    }
    Parser::parse_sql(&datafusion::sql::sqlparser::dialect::MySqlDialect {}, sql)
        .or_else(|_| Parser::parse_sql(&datafusion::sql::sqlparser::dialect::GenericDialect {}, sql))
}

/// Safe, pure read-only Apache Doris table-valued functions (TVFs) permitted in `FROM`/`JOIN`.
/// External I/O TVFs (`s3`, `hdfs`, `http`, `local`, `mysql`, `jdbc`, `file`, etc.) remain blocked.
fn is_allowed_doris_tvf(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "numbers"
            | "explode_split"
            | "explode_numbers"
            | "explode"
            | "explode_outer"
            | "explode_bitmap"
            | "explode_json_array_int"
            | "explode_json_array_double"
            | "explode_json_array_string"
            | "explode_json_array_json"
            | "explode_map"
            | "explode_variant_array"
            | "generate_series"
    )
}

/// Higher-order Apache Doris array functions whose arguments contain lambda arrows (`e -> expr`),
/// NOT MySQL JSON extraction operators (`col -> '$.path'`).
fn is_doris_lambda_fn(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "array_map"
            | "array_filter"
            | "array_sortby"
            | "array_exists"
            | "array_all"
            | "array_first"
            | "array_last"
            | "array_first_index"
            | "array_last_index"
            | "array_count"
            | "array_split"
            | "array_reverse_split"
            | "array_apply"
            | "array_cum_sum"
            | "array_fold"
    )
}

/// Returns `true` if the SQL query invokes any permitted Doris table-valued function (e.g. `numbers(...)`).
pub fn query_uses_doris_tvf(sql: &str) -> bool {
    let Ok(stmts) = parse_federated_sql(sql) else {
        return false;
    };
    struct TvfFinder(bool);
    impl Visitor for TvfFinder {
        type Break = ();
        fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
            if let TableFactor::Table { name, args: Some(_), .. } = tf
                && is_allowed_doris_tvf(&object_name_last(name).to_ascii_lowercase())
            {
                self.0 = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
    }
    let mut finder = TvfFinder(false);
    for stmt in &stmts {
        let _ = stmt.visit(&mut finder);
        if finder.0 {
            return true;
        }
    }
    false
}

/// Table names referenced by a read-only SQL query (excluding CTE aliases).
/// Correctly handles non-recursive CTE shadowing (`WITH t AS (SELECT * FROM t) SELECT * FROM t`).
pub fn extract_referenced_tables(sql: &str) -> Result<Vec<String>> {
    let stmts = parse_federated_sql(sql)
        .map_err(|e| RustSqlError::Protocol(format!("SQL parse error: {e}")))?;
    if stmts.len() != 1 {
        return Err(RustSqlError::Protocol(
            "federated read query must be a single SELECT statement".to_string(),
        ));
    }
    let mut tables = Vec::new();
    let mut cte_stack: Vec<HashSet<String>> = Vec::new();
    if let Statement::Query(q) = &stmts[0] {
        collect_tables_in_query(q, &mut cte_stack, &mut tables);
    }
    tables.sort();
    tables.dedup();
    Ok(tables)
}

fn collect_tables_in_query(
    query: &Query,
    cte_stack: &mut Vec<HashSet<String>>,
    tables: &mut Vec<String>,
) {
    let mut scope = HashSet::new();
    if let Some(with) = &query.with {
        if with.recursive {
            for cte in &with.cte_tables {
                scope.insert(cte.alias.name.value.to_ascii_lowercase());
            }
            cte_stack.push(scope);
            for cte in &with.cte_tables {
                collect_tables_in_query(&cte.query, cte_stack, tables);
            }
        } else {
            cte_stack.push(scope);
            for cte in &with.cte_tables {
                // Non-recursive CTE body cannot reference itself (may reference base table of same name).
                collect_tables_in_query(&cte.query, cte_stack, tables);
                if let Some(top) = cte_stack.last_mut() {
                    top.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
        }
    } else {
        cte_stack.push(scope);
    }

    collect_tables_in_set_expr(&query.body, cte_stack, tables);
    // Also inspect any scalar subqueries in ORDER BY / LIMIT etc.
    if let Some(order_by) = &query.order_by {
        let mut sub = ExprTableCollector { cte_stack, tables };
        let _ = order_by.visit(&mut sub);
    }
    cte_stack.pop();
}

fn collect_tables_in_set_expr(
    body: &SetExpr,
    cte_stack: &mut Vec<HashSet<String>>,
    tables: &mut Vec<String>,
) {
    match body {
        SetExpr::Select(sel) => {
            for twj in &sel.from {
                collect_tables_in_tf(&twj.relation, cte_stack, tables);
                for j in &twj.joins {
                    collect_tables_in_tf(&j.relation, cte_stack, tables);
                    let mut sub = ExprTableCollector { cte_stack, tables };
                    let _ = j.join_operator.visit(&mut sub);
                }
            }
            let mut sub = ExprTableCollector { cte_stack, tables };
            let _ = sel.projection.visit(&mut sub);
            let _ = sel.selection.visit(&mut sub);
            let _ = sel.group_by.visit(&mut sub);
            let _ = sel.having.visit(&mut sub);
        }
        SetExpr::SetOperation { left, right, .. } => {
            collect_tables_in_set_expr(left, cte_stack, tables);
            collect_tables_in_set_expr(right, cte_stack, tables);
        }
        SetExpr::Query(q) => collect_tables_in_query(q, cte_stack, tables),
        _ => {}
    }
}

fn collect_tables_in_tf(
    tf: &TableFactor,
    cte_stack: &mut Vec<HashSet<String>>,
    tables: &mut Vec<String>,
) {
    match tf {
        TableFactor::Table { name, args, .. } => {
            let tbl = object_name_last(name).to_ascii_lowercase();
            if args.is_some() && is_allowed_doris_tvf(&tbl) {
                return;
            }
            let is_cte = cte_stack.iter().any(|s| s.contains(&tbl));
            if !tbl.is_empty() && !is_cte {
                tables.push(tbl);
            }
        }
        TableFactor::Derived { subquery, .. } => {
            collect_tables_in_query(subquery, cte_stack, tables);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_tables_in_tf(&table_with_joins.relation, cte_stack, tables);
            for j in &table_with_joins.joins {
                collect_tables_in_tf(&j.relation, cte_stack, tables);
            }
        }
        _ => {}
    }
}

struct ExprTableCollector<'a> {
    cte_stack: &'a mut Vec<HashSet<String>>,
    tables: &'a mut Vec<String>,
}

impl Visitor for ExprTableCollector<'_> {
    type Break = ();
    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        collect_tables_in_query(query, self.cte_stack, self.tables);
        // Stop Visitor from double-visiting the inner query
        ControlFlow::Break(())
    }
}

/// Output of translating a RustSQL (SQLite dialect) SELECT query into a Doris-compatible SQL string.
#[derive(Debug, Clone)]
pub struct TranslatedDorisQuery {
    pub doris_sql: String,
    pub referenced_tables: Vec<String>,
}

/// Translate a governed RustSQL (SQLite dialect) `SELECT` statement into Doris SQL:
/// - Substitutes each registered federated table with `` `src_db`.`src_table` `` (and optional
///   `PARTITION(...)` clauses when `partition_overrides` specifies a table's target partitions).
/// - Resolves positional (`?`, `?1`) and named (`:name`, `@name`, `$name`) parameters safely.
/// - Translates RustSQL/SQLite functions and constructs into Doris equivalents.
/// - Fails fast on unsupported SQLite-only extensions (FTS5 `MATCH`, `vec_cosine_similarity`, etc.).
pub fn translate_rustsql_to_doris(
    sql: &str,
    params: &QueryParams,
    tables: &HashMap<String, Arc<FederatedTableEntry>>,
    partition_overrides: Option<&HashMap<String, Vec<String>>>,
) -> Result<TranslatedDorisQuery> {
    let mut stmts = parse_federated_sql(sql)
        .map_err(|e| RustSqlError::Protocol(format!("SQL parse error: {e}")))?;
    if stmts.len() != 1 {
        return Err(RustSqlError::Protocol(
            "only single SELECT statements can be forwarded to Doris".to_string(),
        ));
    }
    let Statement::Query(ref mut query) = stmts[0] else {
        return Err(RustSqlError::Permission(
            "DORIS_CACHE federated databases are strictly read-only".to_string(),
        ));
    };

    let mut translator = DorisSqlTranslator::new(params, tables, partition_overrides);
    let _ = query.visit(&mut translator);
    if let Some(err) = translator.error {
        return Err(err);
    }

    // Serialize AST using MySQL/Doris-style backtick quoting (partitions injected directly into AST!)
    let rendered = query.to_string();

    let mut refs = translator.referenced_tables;
    refs.sort();
    refs.dedup();
    Ok(TranslatedDorisQuery {
        doris_sql: rendered,
        referenced_tables: refs,
    })
}

struct DorisSqlTranslator<'a> {
    params: &'a QueryParams,
    next_pos_idx: usize,
    exact_named: HashMap<String, &'a SqlValue>,
    bare_named: HashMap<String, &'a SqlValue>,
    tables: &'a HashMap<String, Arc<FederatedTableEntry>>,
    partition_overrides: Option<&'a HashMap<String, Vec<String>>>,
    cte_stack: Vec<HashSet<String>>,
    saved_withs: Vec<Option<datafusion::sql::sqlparser::ast::With>>,
    referenced_tables: Vec<String>,
    doris_lambda_depth: usize,
    error: Option<RustSqlError>,
}

impl<'a> DorisSqlTranslator<'a> {
    fn new(
        params: &'a QueryParams,
        tables: &'a HashMap<String, Arc<FederatedTableEntry>>,
        partition_overrides: Option<&'a HashMap<String, Vec<String>>>,
    ) -> Self {
        let mut exact_named = HashMap::new();
        let mut bare_named = HashMap::new();
        if let QueryParams::Named(pairs) = params {
            for (k, v) in pairs {
                if k.starts_with(':') || k.starts_with('@') || k.starts_with('$') {
                    exact_named.insert(k.clone(), v);
                    bare_named.insert(k[1..].to_string(), v);
                } else {
                    bare_named.insert(k.clone(), v);
                }
            }
        }
        Self {
            params,
            next_pos_idx: 0,
            exact_named,
            bare_named,
            tables,
            partition_overrides,
            cte_stack: Vec::new(),
            saved_withs: Vec::new(),
            referenced_tables: Vec::new(),
            doris_lambda_depth: 0,
            error: None,
        }
    }

    fn is_cte(&self, lower: &str) -> bool {
        self.cte_stack.iter().any(|s| s.contains(lower))
    }

    fn fail(&mut self, err: RustSqlError) -> ControlFlow<()> {
        if self.error.is_none() {
            self.error = Some(err);
        }
        ControlFlow::Break(())
    }

    fn resolve_placeholder(&mut self, ph: &str) -> Result<Expr> {
        let val: Option<&SqlValue> = if ph == "?" {
            match self.params {
                QueryParams::Positional(vals) => {
                    let v = vals.get(self.next_pos_idx);
                    self.next_pos_idx += 1;
                    v
                }
                _ => None,
            }
        } else if let Some(num) = ph.strip_prefix('?') {
            let idx = num.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
            match (self.params, idx) {
                (QueryParams::Positional(vals), Some(i)) => {
                    self.next_pos_idx = self.next_pos_idx.max(i + 1);
                    vals.get(i)
                }
                _ => None,
            }
        } else if ph.starts_with(':') || ph.starts_with('@') || ph.starts_with('$') {
            self.exact_named
                .get(ph)
                .copied()
                .or_else(|| self.bare_named.get(&ph[1..]).copied())
        } else {
            None
        };
        let Some(v) = val else {
            return Err(RustSqlError::Protocol(format!(
                "missing bound parameter for placeholder '{ph}'"
            )));
        };
        Ok(sql_value_to_doris_expr(v))
    }

    fn translate_function(&mut self, func: &mut Function) -> ControlFlow<()> {
        let raw_name = object_name_last(&func.name);
        let lower = raw_name.to_ascii_lowercase();

        // Fail fast on SQLite-only extensions (FTS5, vector UDFs, JSON table-valued, session helpers)
        if matches!(
            lower.as_str(),
            "vec_cosine_similarity"
                | "vec_cosine_distance"
                | "vec_l2_distance"
                | "vec_dot_product"
                | "vec_dot"
                | "vec_norm"
                | "vec_dims"
                | "vec_from_json"
                | "vec_to_json"
                | "bm25"
                | "highlight"
                | "snippet"
                | "json_each"
                | "json_tree"
                | "load_extension"
                | "sqlite_version"
                | "changes"
                | "last_insert_rowid"
        ) {
            return self.fail(RustSqlError::Protocol(format!(
                "function '{raw_name}' is not supported for Doris upstream passthrough"
            )));
        }

        // Handle `agg(...) FILTER (WHERE cond)` -> `agg(CASE WHEN cond THEN expr END)`
        if let Some(filter_expr) = func.filter.take()
            && let FunctionArguments::List(ref mut list) = func.args
        {
            if lower == "count"
                && (list.args.is_empty()
                    || matches!(
                        list.args.first(),
                        Some(FunctionArg::Unnamed(FunctionArgExpr::Wildcard))
                    ))
            {
                // COUNT(*) FILTER (WHERE cond) -> COUNT(IF(cond, 1, NULL)) so empty tables return 0, not NULL!
                func.name = unquoted_object_name("COUNT");
                list.args = vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(make_fn(
                    "IF",
                    vec![*filter_expr, int_expr(1), Expr::Value(Value::Null.into())],
                )))];
            } else if let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(first_arg))) =
                list.args.first_mut()
            {
                let inner = std::mem::replace(first_arg, Expr::Value(Value::Null.into()));
                *first_arg = Expr::Case {
                    case_token: datafusion::sql::sqlparser::ast::helpers::attached_token::AttachedToken::empty(),
                    end_token: datafusion::sql::sqlparser::ast::helpers::attached_token::AttachedToken::empty(),
                    operand: None,
                    conditions: vec![datafusion::sql::sqlparser::ast::CaseWhen {
                        condition: *filter_expr,
                        result: inner,
                    }],
                    else_result: None,
                };
            }
        }

        match lower.as_str() {
            "iif" => {
                func.name = unquoted_object_name("IF");
            }
            "ifnull" => {
                func.name = unquoted_object_name("IFNULL");
            }
            "substr" => {
                func.name = unquoted_object_name("SUBSTRING");
            }
            "random" => {
                func.name = unquoted_object_name("RAND");
            }
            "json_array_length" => {
                func.name = unquoted_object_name("json_length");
            }
            "json_type" => {
                // Doris 3.0 requires 2 args: `json_type(doc, '$')`
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() == 1
                {
                    list.args
                        .push(FunctionArg::Unnamed(FunctionArgExpr::Expr(str_expr("$"))));
                }
            }
            "timestampdiff" => {
                // Reverse MySQL compat dialect rewrite: `TIMESTAMPDIFF('DAY', a, b)` -> `TIMESTAMPDIFF(DAY, a, b)`
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() == 3
                    && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(first))) =
                        list.args.first_mut()
                    && let Some(unit) = extract_string_literal(first)
                {
                    let u = unit.trim().to_ascii_uppercase();
                    if matches!(
                        u.as_str(),
                        "MICROSECOND"
                            | "SECOND"
                            | "MINUTE"
                            | "HOUR"
                            | "DAY"
                            | "WEEK"
                            | "MONTH"
                            | "QUARTER"
                            | "YEAR"
                    ) {
                        *first = Expr::Identifier(Ident::new(u));
                    }
                }
            }
            "max" | "min" => {
                if let FunctionArguments::List(ref list) = func.args
                    && list.args.len() >= 2
                {
                    func.name =
                        unquoted_object_name(if lower == "max" { "GREATEST" } else { "LEAST" });
                }
            }
            "sum" => {
                // SQLite idiom: `SUM(status = 1)` or `SUM(CASE WHEN cond THEN a > 0 END)` -> numeric 1/0 preserving NULLs
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() == 1
                    && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))) =
                        list.args.first_mut()
                    && is_boolean_expr(arg_expr)
                {
                    let cond = std::mem::replace(arg_expr, Expr::Value(Value::Null.into()));
                    *arg_expr = make_fn("IF", vec![cond, int_expr(1), int_expr(0)]);
                }
            }
            "avg" => {
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() == 1
                    && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))) =
                        list.args.first_mut()
                    && is_boolean_expr(arg_expr)
                {
                    let cond = std::mem::replace(arg_expr, Expr::Value(Value::Null.into()));
                    *arg_expr = make_fn("IF", vec![cond, float_expr(1.0), float_expr(0.0)]);
                }
            }
            "group_concat" => {
                // Apache Doris 3.0 natively accepts SQLite-style 2-arg `GROUP_CONCAT(x, sep)`
                // and rejects MySQL `SEPARATOR` syntax! If a client sent `SEPARATOR sep`, normalize to 2-arg.
                if let FunctionArguments::List(ref mut list) = func.args {
                    let mut sep_val = None;
                    list.clauses.retain(|cl| {
                        if let FunctionArgumentClause::Separator(v) = cl {
                            sep_val = Some(v.clone());
                            false
                        } else {
                            true
                        }
                    });
                    if let Some(v) = sep_val
                        && list.args.len() == 1
                    {
                        list.args.push(FunctionArg::Unnamed(FunctionArgExpr::Expr(
                            Expr::Value(v),
                        )));
                    }
                }
            }
            "strftime" => {
                // `strftime(fmt, time_val[, modifiers...])` -> `DATE_FORMAT(translated_time, doris_fmt)`
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() >= 2
                {
                    let raw_args: Vec<Expr> = list
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => Some(e.clone()),
                            _ => None,
                        })
                        .collect();
                    if raw_args.len() == list.args.len() {
                        let Some(fmt_str) = extract_string_literal(&raw_args[0]) else {
                            return self.fail(RustSqlError::Protocol(
                                "strftime() format argument must be a string literal for Doris translation".to_string(),
                            ));
                        };
                        let doris_fmt = match translate_strftime_format(&fmt_str) {
                            Ok(f) => f,
                            Err(e) => return self.fail(e),
                        };
                        let dt_expr =
                            match translate_sqlite_time_expr(&raw_args[1], &raw_args[2..], true) {
                                Ok(e) => e,
                                Err(e) => return self.fail(e),
                            };
                        func.name = unquoted_object_name("DATE_FORMAT");
                        list.args = vec![
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(dt_expr)),
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(str_expr(&doris_fmt))),
                        ];
                    }
                }
            }
            "unixepoch" => {
                if let FunctionArguments::List(ref mut list) = func.args {
                    let raw_args: Vec<Expr> = list
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => Some(e.clone()),
                            _ => None,
                        })
                        .collect();
                    if raw_args.is_empty() {
                        func.name = unquoted_object_name("UNIX_TIMESTAMP");
                    } else if raw_args.len() == list.args.len() {
                        match translate_sqlite_time_expr(&raw_args[0], &raw_args[1..], true) {
                            Ok(dt_expr) => {
                                func.name = unquoted_object_name("UNIX_TIMESTAMP");
                                list.args =
                                    vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(dt_expr))];
                            }
                            Err(e) => return self.fail(e),
                        }
                    }
                }
            }
            "typeof" => {
                // Approximate typeof via CASE not easily portable; fail fast cleanly
                return self.fail(RustSqlError::Protocol(
                    "SQLite typeof() has no exact Doris equivalent; run against cached L2 table or rewrite SQL".to_string(),
                ));
            }
            _ => {}
        }

        ControlFlow::Continue(())
    }
}

fn normalize_ident_quote(id: &mut Ident) {
    if matches!(id.quote_style, Some('"') | Some('[')) {
        id.quote_style = Some('`');
    }
}

impl<'a> VisitorMut for DorisSqlTranslator<'a> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let scope = HashSet::new();
        if let Some(mut with) = query.with.take() {
            if with.recursive {
                query.with = Some(with);
                return self.fail(RustSqlError::Protocol(
                    "WITH RECURSIVE is not supported by Apache Doris 3.0".to_string(),
                ));
            }
            self.cte_stack.push(scope);
            for cte in &mut with.cte_tables {
                normalize_ident_quote(&mut cte.alias.name);
                for col in &mut cte.alias.columns {
                    normalize_ident_quote(&mut col.name);
                }
                // Translate CTE body BEFORE inserting its own alias so `WITH t AS (SELECT * FROM t)`
                // correctly qualifies base table `t` instead of shadowing it!
                let _ = VisitMut::visit(&mut *cte.query, self);
                if self.error.is_some() {
                    query.with = Some(with);
                    return ControlFlow::Break(());
                }
                if let Some(top) = self.cte_stack.last_mut() {
                    top.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
            self.saved_withs.push(Some(with));
        } else {
            self.cte_stack.push(scope);
            self.saved_withs.push(None);
        }
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.cte_stack.pop();
        if let Some(saved) = self.saved_withs.pop()
            && saved.is_some()
        {
            query.with = saved;
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, sel: &mut Select) -> ControlFlow<Self::Break> {
        for item in &mut sel.projection {
            match item {
                SelectItem::ExprWithAlias { alias, .. } => normalize_ident_quote(alias),
                SelectItem::QualifiedWildcard(
                    datafusion::sql::sqlparser::ast::SelectItemQualifiedWildcardKind::ObjectName(
                        obj,
                    ),
                    _,
                ) => {
                    for part in &mut obj.0 {
                        if let ObjectNamePart::Identifier(id) = part {
                            normalize_ident_quote(id);
                        }
                    }
                }
                _ => {}
            }
        }
        for twj in &mut sel.from {
            for j in &mut twj.joins {
                let constraint = match &mut j.join_operator {
                    datafusion::sql::sqlparser::ast::JoinOperator::Join(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::Inner(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::Left(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::LeftOuter(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::Right(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::RightOuter(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::FullOuter(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::LeftSemi(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::RightSemi(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::LeftAnti(c)
                    | datafusion::sql::sqlparser::ast::JoinOperator::RightAnti(c) => Some(c),
                    _ => None,
                };
                if let Some(JoinConstraint::Using(cols)) = constraint {
                    for obj in cols {
                        for part in &mut obj.0 {
                            if let ObjectNamePart::Identifier(id) = part {
                                normalize_ident_quote(id);
                            }
                        }
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &mut TableFactor) -> ControlFlow<Self::Break> {
        match tf {
            TableFactor::Table {
                name,
                alias,
                args,
                partitions,
                ..
            } => {
                if let Some(al) = alias {
                    normalize_ident_quote(&mut al.name);
                    for c in &mut al.columns {
                        normalize_ident_quote(&mut c.name);
                    }
                }
                let local_orig = object_name_last(name);
                let lower = local_orig.to_ascii_lowercase();
                if args.is_some() && is_allowed_doris_tvf(&lower) {
                    return ControlFlow::Continue(());
                }
                if self.is_cte(&lower) {
                    for part in &mut name.0 {
                        if let ObjectNamePart::Identifier(id) = part {
                            normalize_ident_quote(id);
                        }
                    }
                    return ControlFlow::Continue(());
                }
                let Some(entry) = self.tables.get(&lower) else {
                    return self.fail(RustSqlError::Sqlite {
                        code: 1,
                        message: format!("no such federated table: {local_orig}"),
                    });
                };
                self.referenced_tables.push(lower.clone());
                // Preserve local table name as alias if the query has no explicit alias, so qualified
                // references like `dwd_orders.id` remain valid after replacing table with `src_db`.`src_table`.
                if alias.is_none() {
                    *alias = Some(datafusion::sql::sqlparser::ast::TableAlias {
                        explicit: false,
                        name: Ident::with_quote('`', &local_orig),
                        columns: Vec::new(),
                        at: None,
                    });
                }
                if let Some(ov) = self.partition_overrides
                    && let Some(part_list) = ov.get(&lower)
                    && !part_list.is_empty()
                {
                    *partitions = part_list
                        .iter()
                        .map(|p| Ident::with_quote('`', p))
                        .collect();
                }
                *name = ObjectName(vec![
                    ObjectNamePart::Identifier(Ident::with_quote('`', &entry.src_db)),
                    ObjectNamePart::Identifier(Ident::with_quote('`', &entry.src_table)),
                ]);
            }
            TableFactor::Derived {
                alias: Some(al), ..
            } => {
                normalize_ident_quote(&mut al.name);
                for c in &mut al.columns {
                    normalize_ident_quote(&mut c.name);
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(f) => {
                let lower = object_name_last(&f.name).to_ascii_lowercase();
                if is_doris_lambda_fn(&lower) {
                    self.doris_lambda_depth += 1;
                }
            }
            Expr::Identifier(id) => {
                normalize_ident_quote(id);
            }
            Expr::CompoundIdentifier(ids) => {
                // Strip 3-part `db.local_tbl.col` -> `local_tbl.col` when `local_tbl` is a federated table
                if ids.len() == 3 && self.tables.contains_key(&ids[1].value.to_ascii_lowercase()) {
                    ids.remove(0);
                }
                for id in ids.iter_mut() {
                    normalize_ident_quote(id);
                }
            }
            Expr::Value(val_span) => {
                if let Value::Placeholder(ph) = &val_span.value {
                    match self.resolve_placeholder(ph) {
                        Ok(resolved) => *expr = resolved,
                        Err(e) => return self.fail(e),
                    }
                    return ControlFlow::Continue(());
                }
                // Defense-in-depth: neutralize any literal containing `'`, `\`, or control chars
                // via `UNHEX(...)` so sqlparser's heuristic escaping never corrupts or injects SQL.
                if let Value::SingleQuotedString(s) = &val_span.value
                    && needs_unhex_encoding(s)
                {
                    *expr = safe_doris_string_expr(s);
                    return ControlFlow::Continue(());
                }
            }
            Expr::MatchAgainst { .. } => {
                return self.fail(RustSqlError::Protocol(
                    "FTS5 MATCH is not supported for Doris upstream passthrough".to_string(),
                ));
            }
            Expr::IsNotDistinctFrom(l, r) => {
                let left = std::mem::replace(l.as_mut(), Expr::Value(Value::Null.into()));
                let right = std::mem::replace(r.as_mut(), Expr::Value(Value::Null.into()));
                *expr = Expr::BinaryOp {
                    left: Box::new(left),
                    op: BinaryOperator::Spaceship,
                    right: Box::new(right),
                };
            }
            Expr::IsDistinctFrom(l, r) => {
                let left = std::mem::replace(l.as_mut(), Expr::Value(Value::Null.into()));
                let right = std::mem::replace(r.as_mut(), Expr::Value(Value::Null.into()));
                *expr = Expr::UnaryOp {
                    op: datafusion::sql::sqlparser::ast::UnaryOperator::Not,
                    expr: Box::new(Expr::Nested(Box::new(Expr::BinaryOp {
                        left: Box::new(left),
                        op: BinaryOperator::Spaceship,
                        right: Box::new(right),
                    }))),
                };
            }
            Expr::BinaryOp { left, op, right } => match op {
                BinaryOperator::Match => {
                    return self.fail(RustSqlError::Protocol(
                        "FTS5 MATCH is not supported for Doris upstream passthrough".to_string(),
                    ));
                }
                BinaryOperator::StringConcat => {
                    // Flatten nested `a || b || c` -> `CONCAT(a, b, c)`
                    let mut parts = Vec::new();
                    flatten_concat_expr(
                        std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into())),
                        &mut parts,
                    );
                    flatten_concat_expr(
                        std::mem::replace(right.as_mut(), Expr::Value(Value::Null.into())),
                        &mut parts,
                    );
                    *expr = make_fn("CONCAT", parts);
                }
                BinaryOperator::Arrow if self.doris_lambda_depth == 0 => {
                    let l = std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into()));
                    let r = normalize_json_path_expr(std::mem::replace(
                        right.as_mut(),
                        Expr::Value(Value::Null.into()),
                    ));
                    *expr = make_fn("json_extract", vec![l, r]);
                }
                BinaryOperator::LongArrow => {
                    let l = std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into()));
                    let r = normalize_json_path_expr(std::mem::replace(
                        right.as_mut(),
                        Expr::Value(Value::Null.into()),
                    ));
                    *expr = make_fn("json_extract_string", vec![l, r]);
                }
                BinaryOperator::Eq
                | BinaryOperator::NotEq
                | BinaryOperator::Lt
                | BinaryOperator::LtEq
                | BinaryOperator::Gt
                | BinaryOperator::GtEq => {
                    // Handle `lhs COLLATE NOCASE <cmp> rhs` in pre_visit BEFORE post_visit strips
                    // standalone `Expr::Collate`, so both sides are wrapped in `LOWER(...)` even
                    // when the right-hand side is a placeholder `?` resolved in child traversal.
                    let left_nocase = unwrap_collate_nocase_in_place(left);
                    let right_nocase = unwrap_collate_nocase_in_place(right);
                    if left_nocase || right_nocase {
                        let l = std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into()));
                        let r = std::mem::replace(right.as_mut(), Expr::Value(Value::Null.into()));
                        **left = make_fn("LOWER", vec![l]);
                        **right = make_fn("LOWER", vec![r]);
                    }
                }
                _ => {}
            },
            Expr::Cast {
                kind,
                data_type,
                ..
            } => {
                // Apache Doris 3.0.9 does not support `TRY_CAST` (use standard `CAST` which returns NULL on invalid conversions in Doris)
                if matches!(kind, CastKind::TryCast | CastKind::DoubleColon) {
                    *kind = CastKind::Cast;
                }
                if matches!(data_type, SqlDataType::Blob(_)) {
                    return self.fail(RustSqlError::Protocol(
                        "CAST(... AS BLOB) is not supported for Doris upstream passthrough"
                            .to_string(),
                    ));
                }
                translate_cast_type(data_type);
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        // Handle `GLOB` in post_visit so bound `?` parameters have already been substituted!
        if let Expr::BinaryOp { left, op, right } = expr
            && matches!(op, BinaryOperator::Glob)
        {
            let Some(pat) = extract_string_or_unhex_literal(right) else {
                return self.fail(RustSqlError::Protocol(
                    "GLOB pattern must be a string literal or bound string parameter for Doris translation"
                        .to_string(),
                ));
            };
            let regex_pat = glob_to_regex(&pat);
            *expr = Expr::RLike {
                negated: false,
                expr: Box::new(std::mem::replace(
                    left.as_mut(),
                    Expr::Value(Value::Null.into()),
                )),
                pattern: Box::new(safe_doris_string_expr(&regex_pat)),
                regexp: true,
            };
            return ControlFlow::Continue(());
        }

        // Handle remaining standalone `expr COLLATE NOCASE` (e.g. inside ORDER BY / GROUP BY)
        if let Expr::Collate { expr: inner, collation } = expr {
            let cname = object_name_last(collation).to_ascii_uppercase();
            if cname == "NOCASE" {
                let unwrapped = std::mem::replace(inner.as_mut(), Expr::Value(Value::Null.into()));
                *expr = make_fn("LOWER", vec![unwrapped]);
            } else if cname == "BINARY" || cname == "RTRIM" {
                let unwrapped = std::mem::replace(inner.as_mut(), Expr::Value(Value::Null.into()));
                *expr = unwrapped;
            } else {
                return self.fail(RustSqlError::Protocol(format!(
                    "unsupported COLLATE '{cname}' for Doris upstream passthrough"
                )));
            }
            return ControlFlow::Continue(());
        }

        // Handle functions that replace the whole `Expr` (`total`, `date`, `datetime`, `julianday`)
        if let Expr::Function(func) = expr {
            let orig_lower = object_name_last(&func.name).to_ascii_lowercase();
            if is_doris_lambda_fn(&orig_lower) {
                self.doris_lambda_depth = self.doris_lambda_depth.saturating_sub(1);
            }
            if let ControlFlow::Break(()) = self.translate_function(func) {
                return ControlFlow::Break(());
            }
            let lower = object_name_last(&func.name).to_ascii_lowercase();
            if lower == "total" {
                // Preserve FILTER (already applied by translate_function), DISTINCT, and OVER!
                func.name = unquoted_object_name("SUM");
                let sum_expr = std::mem::replace(expr, Expr::Value(Value::Null.into()));
                *expr = make_fn("COALESCE", vec![sum_expr, float_expr(0.0)]);
                return ControlFlow::Continue(());
            }
            if lower == "date" || lower == "datetime" {
                let is_dt = lower == "datetime";
                let raw_args: Vec<Expr> = match &func.args {
                    FunctionArguments::List(list) => list
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => Some(e.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                if raw_args.is_empty() {
                    *expr = make_fn(if is_dt { "NOW" } else { "CURDATE" }, vec![]);
                    return ControlFlow::Continue(());
                }
                let translated =
                    match translate_sqlite_time_expr(&raw_args[0], &raw_args[1..], is_dt) {
                        Ok(e) => e,
                        Err(e) => return self.fail(e),
                    };
                if is_dt {
                    if matches!(translated, Expr::Function(_)) {
                        *expr = translated;
                    } else {
                        *expr = Expr::Cast {
                            kind: CastKind::Cast,
                            expr: Box::new(translated),
                            data_type: SqlDataType::Datetime(None),
                            format: None,
                        };
                    }
                } else {
                    let already_date = matches!(
                        &translated,
                        Expr::Function(f) if {
                            let n = object_name_last(&f.name);
                            n.eq_ignore_ascii_case("CURDATE")
                                || n.eq_ignore_ascii_case("TO_DATE")
                                || (n.eq_ignore_ascii_case("DAYS_ADD")
                                    && matches!(
                                        &f.args,
                                        FunctionArguments::List(l)
                                            if matches!(
                                                l.args.first(),
                                                Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Function(inner))))
                                                    if object_name_last(&inner.name).eq_ignore_ascii_case("CURDATE")
                                            )
                                    ))
                        }
                    );
                    *expr = if already_date {
                        translated
                    } else {
                        make_fn("TO_DATE", vec![translated])
                    };
                }
                return ControlFlow::Continue(());
            }
            if lower == "julianday" {
                let raw_args: Vec<Expr> = match &func.args {
                    FunctionArguments::List(list) => list
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => Some(e.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let dt_expr = if raw_args.is_empty() {
                    make_fn("NOW", vec![])
                } else {
                    match translate_sqlite_time_expr(&raw_args[0], &raw_args[1..], true) {
                        Ok(e) => e,
                        Err(e) => return self.fail(e),
                    }
                };
                let unix = make_fn("UNIX_TIMESTAMP", vec![dt_expr]);
                let div = Expr::BinaryOp {
                    left: Box::new(unix),
                    op: BinaryOperator::Divide,
                    right: Box::new(float_expr(86400.0)),
                };
                *expr = Expr::BinaryOp {
                    left: Box::new(div),
                    op: BinaryOperator::Plus,
                    right: Box::new(float_expr(2440587.5)),
                };
                return ControlFlow::Continue(());
            }
        }
        ControlFlow::Continue(())
    }
}

fn unwrap_collate_nocase_in_place(expr: &mut Expr) -> bool {
    if let Expr::Collate {
        expr: inner,
        collation,
    } = expr
        && object_name_last(collation).eq_ignore_ascii_case("NOCASE")
    {
        let unwrapped = std::mem::replace(inner.as_mut(), Expr::Value(Value::Null.into()));
        *expr = unwrapped;
        return true;
    }
    false
}

fn normalize_json_path_expr(path_expr: Expr) -> Expr {
    if let Some(s) = extract_string_or_unhex_literal(&path_expr)
        && !s.starts_with('$')
    {
        return safe_doris_string_expr(&format!("$.{s}"));
    }
    if let Expr::Value(vs) = &path_expr
        && let Value::Number(n, _) = &vs.value
        && n.parse::<usize>().is_ok()
    {
        return str_expr(&format!("$[{n}]"));
    }
    path_expr
}

fn flatten_concat_expr(expr: Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::StringConcat,
            right,
        } => {
            flatten_concat_expr(*left, out);
            flatten_concat_expr(*right, out);
        }
        other => out.push(other),
    }
}

fn translate_cast_type(dt: &mut SqlDataType) {
    match dt {
        SqlDataType::Int(_) | SqlDataType::Integer(_) => *dt = SqlDataType::BigInt(None),
        SqlDataType::Real | SqlDataType::Float(_) => {
            *dt = SqlDataType::Double(datafusion::sql::sqlparser::ast::ExactNumberInfo::None);
        }
        SqlDataType::Text
        | SqlDataType::Char(_)
        | SqlDataType::Varchar(_)
        | SqlDataType::String(_) => {
            *dt = SqlDataType::String(None);
        }
        SqlDataType::Numeric(info) => {
            // Bare `NUMERIC` without precision maps to DOUBLE to avoid Doris `DECIMAL(9,0)` truncation.
            if matches!(info, datafusion::sql::sqlparser::ast::ExactNumberInfo::None) {
                *dt = SqlDataType::Double(datafusion::sql::sqlparser::ast::ExactNumberInfo::None);
            } else {
                *dt = SqlDataType::Decimal(*info);
            }
        }
        _ => {}
    }
}

fn translate_strftime_format(sqlite_fmt: &str) -> Result<String> {
    // Supported SQLite strftime specifiers -> Doris DATE_FORMAT specifiers
    let mut out = String::with_capacity(sqlite_fmt.len() + 8);
    let chars: Vec<char> = sqlite_fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            match chars[i + 1] {
                'Y' => out.push_str("%Y"),
                'm' => out.push_str("%m"),
                'd' => out.push_str("%d"),
                'H' => out.push_str("%H"),
                'M' => out.push_str("%i"),
                'S' => out.push_str("%s"),
                'f' => out.push_str("%s.%f"),
                'j' => out.push_str("%j"),
                'W' => out.push_str("%u"),
                '%' => out.push_str("%%"),
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported strftime format specifier '%{other}' for Doris translation"
                    )));
                }
            }
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn translate_sqlite_time_expr(
    base_arg: &Expr,
    modifiers: &[Expr],
    is_datetime: bool,
) -> Result<Expr> {
    let started_from_now =
        extract_string_literal(base_arg).is_some_and(|s| s.eq_ignore_ascii_case("now"));
    let mut cur = if started_from_now {
        if is_datetime {
            make_fn("NOW", vec![])
        } else {
            make_fn("CURDATE", vec![])
        }
    } else {
        base_arg.clone()
    };

    for m in modifiers {
        // Reverse MySQL compat dialect rewrite: `datetime(col, MYSQL_DATE_ADD_MOD((n), 'days'))`
        if let Expr::Function(f) = m
            && object_name_last(&f.name).eq_ignore_ascii_case("MYSQL_DATE_ADD_MOD")
            && let FunctionArguments::List(list) = &f.args
            && list.args.len() == 2
            && let (
                FunctionArg::Unnamed(FunctionArgExpr::Expr(delta_expr)),
                FunctionArg::Unnamed(FunctionArgExpr::Expr(unit_expr)),
            ) = (&list.args[0], &list.args[1])
            && let Some(unit_raw) = extract_string_or_unhex_literal(unit_expr)
        {
            let unit_fn = match unit_raw.trim().to_ascii_lowercase().trim_end_matches('s') {
                "day" => "DAYS_ADD",
                "month" => "MONTHS_ADD",
                "year" => "YEARS_ADD",
                "hour" => "HOURS_ADD",
                "minute" => "MINUTES_ADD",
                "second" => "SECONDS_ADD",
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported date interval unit '{other}'"
                    )));
                }
            };
            cur = make_fn(unit_fn, vec![cur, delta_expr.clone()]);
            continue;
        }

        let Some(mod_str) = extract_string_or_unhex_literal(m) else {
            return Err(RustSqlError::Protocol(
                "SQLite date/strftime modifiers must be string literals for Doris translation"
                    .to_string(),
            ));
        };
        let lower = mod_str.trim().to_ascii_lowercase();
        if (lower == "localtime" || lower == "+8 hours") && started_from_now {
            // Doris runs in Asia/Shanghai (+08:00) natively; skip redundant UTC->+8h shift on NOW()/CURDATE()
            continue;
        }
        if lower == "start of month" {
            cur = make_fn("DATE_TRUNC", vec![cur, str_expr("MONTH")]);
            continue;
        }
        if lower == "start of year" {
            cur = make_fn("DATE_TRUNC", vec![cur, str_expr("YEAR")]);
            continue;
        }
        if lower == "start of day" {
            cur = make_fn("DATE_TRUNC", vec![cur, str_expr("DAY")]);
            continue;
        }
        // Parse `[+-]N unit` such as `-7 days`, `-30 days`, `+1 month`, `-2 hours`, `-1 week`
        let parts: Vec<&str> = lower.split_whitespace().collect();
        if parts.len() == 2
            && let Ok(delta) = parts[0].parse::<i64>()
        {
            let (unit_fn, eff_delta) = match parts[1].trim_end_matches('s') {
                "day" => ("DAYS_ADD", delta),
                "week" => ("DAYS_ADD", delta.saturating_mul(7)),
                "month" => ("MONTHS_ADD", delta),
                "year" => ("YEARS_ADD", delta),
                "hour" => ("HOURS_ADD", delta),
                "minute" => ("MINUTES_ADD", delta),
                "second" => ("SECONDS_ADD", delta),
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported SQLite date modifier unit '{other}'"
                    )));
                }
            };
            cur = make_fn(unit_fn, vec![cur, int_expr(eff_delta)]);
            continue;
        }
        return Err(RustSqlError::Protocol(format!(
            "unsupported SQLite date modifier '{mod_str}' for Doris translation"
        )));
    }
    Ok(cur)
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => {
                // Translate SQLite character class `[abc]` / `[!abc]` -> RE2 `[abc]` / `[^abc]`
                out.push('[');
                i += 1;
                if i < chars.len() && chars[i] == '!' {
                    out.push('^');
                    i += 1;
                } else if i < chars.len() && chars[i] == '^' {
                    out.push_str("\\^");
                    i += 1;
                }
                while i < chars.len() && chars[i] != ']' {
                    if chars[i] == '\\' {
                        out.push_str("\\\\");
                    } else {
                        out.push(chars[i]);
                    }
                    i += 1;
                }
                if i < chars.len() && chars[i] == ']' {
                    out.push(']');
                }
            }
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '\\' => {
                out.push('\\');
                out.push(chars[i]);
            }
            other => out.push(other),
        }
        i += 1;
    }
    out.push('$');
    out
}

fn is_boolean_expr(e: &Expr) -> bool {
    match e {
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
                | BinaryOperator::Spaceship
        ),
        Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::IsTrue(_)
        | Expr::IsNotTrue(_)
        | Expr::IsFalse(_)
        | Expr::IsNotFalse(_)
        | Expr::IsDistinctFrom(_, _)
        | Expr::IsNotDistinctFrom(_, _)
        | Expr::InList { .. }
        | Expr::Between { .. }
        | Expr::Like { .. }
        | Expr::ILike { .. }
        | Expr::RLike { .. } => true,
        Expr::UnaryOp {
            op: datafusion::sql::sqlparser::ast::UnaryOperator::Not,
            ..
        } => true,
        Expr::Case { conditions, .. } => {
            !conditions.is_empty() && conditions.iter().all(|c| is_boolean_expr(&c.result))
        }
        Expr::Nested(inner) => is_boolean_expr(inner),
        _ => false,
    }
}

fn needs_unhex_encoding(s: &str) -> bool {
    s.bytes().any(|b| b == b'\'' || b == b'\\' || b < 0x20)
}

fn safe_doris_string_expr(s: &str) -> Expr {
    if needs_unhex_encoding(s) {
        let hex: String = s.as_bytes().iter().map(|x| format!("{x:02x}")).collect();
        make_fn("UNHEX", vec![str_expr(&hex)])
    } else {
        str_expr(s)
    }
}

fn sql_value_to_doris_expr(v: &SqlValue) -> Expr {
    match v {
        SqlValue::Null => Expr::Value(Value::Null.into()),
        SqlValue::Integer(n) => int_expr(*n),
        SqlValue::Real(f) => {
            if f.is_finite() {
                float_expr(*f)
            } else {
                Expr::Value(Value::Null.into())
            }
        }
        SqlValue::Text(s) => safe_doris_string_expr(s),
        SqlValue::Blob(b) => {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            make_fn("UNHEX", vec![str_expr(&hex)])
        }
    }
}

fn int_expr(n: i64) -> Expr {
    if n < 0 {
        Expr::UnaryOp {
            op: datafusion::sql::sqlparser::ast::UnaryOperator::Minus,
            expr: Box::new(Expr::Value(
                Value::Number(n.unsigned_abs().to_string(), false).into(),
            )),
        }
    } else {
        Expr::Value(Value::Number(n.to_string(), false).into())
    }
}

fn float_expr(f: f64) -> Expr {
    Expr::Value(Value::Number(f.to_string(), false).into())
}

fn str_expr(s: &str) -> Expr {
    Expr::Value(Value::SingleQuotedString(s.to_string()).into())
}

fn decode_hex_utf8(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(s, 16).ok()?);
    }
    String::from_utf8(bytes).ok()
}

fn extract_string_or_unhex_literal(e: &Expr) -> Option<String> {
    if let Some(s) = extract_string_literal(e) {
        return Some(s);
    }
    if let Expr::Function(f) = e
        && object_name_last(&f.name).eq_ignore_ascii_case("UNHEX")
        && let FunctionArguments::List(list) = &f.args
        && list.args.len() == 1
        && let FunctionArg::Unnamed(FunctionArgExpr::Expr(arg)) = &list.args[0]
        && let Some(hex) = extract_string_literal(arg)
    {
        return decode_hex_utf8(&hex);
    }
    None
}

fn unquoted_object_name(name: &str) -> ObjectName {
    ObjectName(vec![ObjectNamePart::Identifier(Ident::new(name))])
}

fn make_fn(name: &str, args: Vec<Expr>) -> Expr {
    Expr::Function(Function {
        name: unquoted_object_name(name),
        uses_odbc_syntax: false,
        parameters: FunctionArguments::None,
        args: FunctionArguments::List(FunctionArgumentList {
            duplicate_treatment: None,
            args: args
                .into_iter()
                .map(|e| FunctionArg::Unnamed(FunctionArgExpr::Expr(e)))
                .collect(),
            clauses: Vec::new(),
        }),
        filter: None,
        null_treatment: None,
        over: None,
        within_group: Vec::new(),
    })
}

fn extract_string_literal(e: &Expr) -> Option<String> {
    match e {
        Expr::Value(vs) => match &vs.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => Some(s.clone()),
            _ => None,
        },
        Expr::Nested(inner) => extract_string_literal(inner),
        _ => None,
    }
}

fn object_name_last(name: &ObjectName) -> String {
    name.0
        .last()
        .map(|part| match part {
            ObjectNamePart::Identifier(id) => id.value.clone(),
            ObjectNamePart::Function(f) => f.name.value.clone(),
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Conservative Typed AST Partition Pruner & Latest-Snapshot Matcher
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartitionKeyKind {
    Integer,
    Date,
    DateTime,
    Text,
}

fn infer_partition_key_kind(table: &FederatedTableEntry, part_col: &str) -> PartitionKeyKind {
    if let Some(col) = table
        .columns
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(part_col))
    {
        let base = base_doris_type(&col.doris_data_type).to_ascii_lowercase();
        match base.as_str() {
            "tinyint" | "smallint" | "int" | "integer" | "bigint" | "largeint" => {
                return PartitionKeyKind::Integer;
            }
            "date" | "datev2" => return PartitionKeyKind::Date,
            "datetime" | "datetimev2" => return PartitionKeyKind::DateTime,
            _ => {}
        }
    }
    PartitionKeyKind::Text
}

fn parse_naive_date_flexible(raw: &str) -> Option<chrono::NaiveDate> {
    let s = raw.trim();
    if s == "0000-01-01" || s == "0000-00-00" {
        return Some(chrono::NaiveDate::MIN);
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(d);
    }
    // Strip time component if present (e.g. `2026-12-01 00:00:00`)
    if let Some((date_part, _)) = s.split_once([' ', 'T'])
        && let Ok(d) = chrono::NaiveDate::parse_from_str(date_part, "%Y-%m-%d")
    {
        return Some(d);
    }
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        return chrono::NaiveDate::parse_from_str(s, "%Y%m%d").ok();
    }
    // Support unpadded `YYYY-M-D`
    let mut parts = s.split('-');
    if let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
        && let (Ok(yi), Ok(mi), Ok(di)) = (y.parse::<i32>(), m.parse::<u32>(), d.parse::<u32>())
    {
        return chrono::NaiveDate::from_ymd_opt(yi, mi, di);
    }
    None
}

fn parse_naive_datetime_flexible(raw: &str, end_of_day_if_date_only: bool) -> Option<chrono::NaiveDateTime> {
    let s = raw.trim();
    if s.starts_with("0000-01-01") || s.starts_with("0000-00-00") {
        return Some(chrono::NaiveDateTime::MIN);
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(dt);
        }
    }
    if let Some(d) = parse_naive_date_flexible(s) {
        return if end_of_day_if_date_only {
            d.and_hms_micro_opt(23, 59, 59, 999_999)
        } else {
            d.and_hms_opt(0, 0, 0)
        };
    }
    None
}

/// Compare two values according to the partition key's type.
/// Returns `None` if either value cannot be parsed safely in that type (caller must stay conservative!).
fn compare_typed(a: &str, b: &str, kind: PartitionKeyKind, a_is_upper_date_bound: bool) -> Option<std::cmp::Ordering> {
    match kind {
        PartitionKeyKind::Integer => {
            let ai = a.trim().parse::<i128>().ok()?;
            let bi = b.trim().parse::<i128>().ok()?;
            Some(ai.cmp(&bi))
        }
        PartitionKeyKind::Date => {
            let ad = parse_naive_date_flexible(a)?;
            let bd = parse_naive_date_flexible(b)?;
            Some(ad.cmp(&bd))
        }
        PartitionKeyKind::DateTime => {
            let ad = parse_naive_datetime_flexible(a, a_is_upper_date_bound)?;
            let bd = parse_naive_datetime_flexible(b, false)?;
            Some(ad.cmp(&bd))
        }
        PartitionKeyKind::Text => Some(a.cmp(b)),
    }
}

/// Extracted predicate summary on a single partition / snapshot column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionFilterSummary {
    /// No safe static bound could be extracted; must conservatively scan all partitions.
    Unbounded,
    /// Exact set of allowed literal values (`col = 'a'` or `col IN ('a', 'b')`).
    ExactSet(BTreeSet<String>),
    /// Closed/open comparable range (`lo` / `hi` with inclusivity flags).
    Range {
        lo: Option<(String, bool)>,
        hi: Option<(String, bool)>,
    },
}

impl PartitionFilterSummary {
    /// True if this filter statically guarantees `col = target_val` (and nothing else).
    pub fn statically_equals_only(&self, target_val: &str) -> bool {
        match self {
            Self::ExactSet(set) => set.len() == 1 && set.contains(target_val),
            Self::Range {
                lo: Some((l, true)),
                hi: Some((h, true)),
            } => l == target_val && h == target_val,
            _ => false,
        }
    }

    /// True if a Doris partition `[p.range_lo, p.range_hi)` may contain matching rows.
    pub fn might_match_partition(&self, part: &DorisPartitionMeta) -> bool {
        self.might_match_partition_typed(part, PartitionKeyKind::Text)
    }

    fn might_match_partition_typed(&self, part: &DorisPartitionMeta, kind: PartitionKeyKind) -> bool {
        if part.is_unpartitioned_single() {
            return true;
        }
        match self {
            Self::Unbounded => true,
            Self::ExactSet(vals) => vals
                .iter()
                .any(|v| value_in_half_open_range_typed(v, part, kind)),
            Self::Range { lo, hi } => ranges_overlap_typed(lo.as_ref(), hi.as_ref(), part, kind),
        }
    }
}

fn value_in_half_open_range_typed(
    val: &str,
    part: &DorisPartitionMeta,
    kind: PartitionKeyKind,
) -> bool {
    if let Some(ref p_lo) = part.range_lo {
        match compare_typed(val, p_lo, kind, false) {
            Some(std::cmp::Ordering::Less) => {
                // For DateTime with date-only literal `'2026-12-01'`, also check end-of-day overlap
                if kind == PartitionKeyKind::DateTime {
                    if matches!(compare_typed(val, p_lo, kind, true), Some(std::cmp::Ordering::Less)) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            None => return true, // Unparseable -> conservative keep!
            _ => {}
        }
    }
    if let Some(ref p_hi) = part.range_hi {
        match compare_typed(val, p_hi, kind, false) {
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) => return false,
            None => return true,
            _ => {}
        }
    }
    true
}

fn ranges_overlap_typed(
    q_lo: Option<&(String, bool)>,
    q_hi: Option<&(String, bool)>,
    part: &DorisPartitionMeta,
    kind: PartitionKeyKind,
) -> bool {
    // Partition is [p_lo, p_hi).
    if let (Some((ql, _)), Some(ph)) = (q_lo, part.range_hi.as_deref()) {
        match compare_typed(ql, ph, kind, false) {
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) => return false,
            None => return true,
            _ => {}
        }
    }
    if let (Some((qh, qh_inc)), Some(pl)) = (q_hi, part.range_lo.as_deref()) {
        match compare_typed(qh, pl, kind, *qh_inc) {
            Some(std::cmp::Ordering::Less) => return false,
            Some(std::cmp::Ordering::Equal) if !*qh_inc => return false,
            None => return true,
            _ => {}
        }
    }
    true
}

/// Prune a table's partitions based on static `WHERE` predicates in `sql`.
/// Always conservative: returns all non-empty partitions if the query has no prunable predicate.
pub fn prune_partitions_for_query(
    sql: &str,
    params: &QueryParams,
    table_entry: &FederatedTableEntry,
) -> Vec<String> {
    let all_non_empty: Vec<String> = table_entry
        .partitions
        .values()
        .filter(|p| p.row_count > 0 || p.visible_version > 1 || p.is_unpartitioned_single())
        .map(|p| p.partition_name.clone())
        .collect();

    if !table_entry.is_partitioned() {
        return if all_non_empty.is_empty() {
            table_entry.partitions.keys().cloned().collect()
        } else {
            all_non_empty
        };
    }
    let Some(part_col) = table_entry.partition_key.as_deref() else {
        return all_non_empty;
    };
    let key_kind = infer_partition_key_kind(table_entry, part_col);
    let summary =
        extract_column_filter_summary_typed(sql, params, &table_entry.local_name, part_col, key_kind);
    table_entry
        .partitions
        .values()
        .filter(|p| {
            (p.row_count > 0 || p.visible_version > 1 || p.is_unpartitioned_single())
                && summary.might_match_partition_typed(p, key_kind)
        })
        .map(|p| p.partition_name.clone())
        .collect()
}

/// Extract a conservative filter summary on `target_col` for `target_table` from `sql`.
pub fn extract_column_filter_summary(
    sql: &str,
    params: &QueryParams,
    target_table: &str,
    target_col: &str,
) -> PartitionFilterSummary {
    extract_column_filter_summary_typed(
        sql,
        params,
        target_table,
        target_col,
        PartitionKeyKind::Text,
    )
}

fn extract_column_filter_summary_typed(
    sql: &str,
    params: &QueryParams,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
) -> PartitionFilterSummary {
    let Ok(stmts) = parse_federated_sql(sql) else {
        return PartitionFilterSummary::Unbounded;
    };
    let Some(Statement::Query(query)) = stmts.first() else {
        return PartitionFilterSummary::Unbounded;
    };
    // Pre-resolve every placeholder in exact AST traversal order so unnamed `?` works accurately!
    let resolver = ParamResolver::from_query(query, params);
    let mut found: Vec<PartitionFilterSummary> = Vec::new();
    let mut cte_stack: Vec<HashSet<String>> = Vec::new();
    collect_query_filters(
        query,
        target_table,
        target_col,
        kind,
        &resolver,
        &mut cte_stack,
        &mut found,
    );
    if found.is_empty() {
        return PartitionFilterSummary::Unbounded;
    }
    let mut combined = found[0].clone();
    for f in &found[1..] {
        combined = union_filters(combined, f.clone(), kind);
    }
    combined
}

fn collect_query_filters(
    query: &Query,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
    cte_stack: &mut Vec<HashSet<String>>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    let mut scope = HashSet::new();
    if let Some(with) = &query.with {
        if with.recursive {
            for cte in &with.cte_tables {
                scope.insert(cte.alias.name.value.to_ascii_lowercase());
            }
            cte_stack.push(scope);
            for cte in &with.cte_tables {
                collect_query_filters(
                    &cte.query,
                    target_table,
                    target_col,
                    kind,
                    params,
                    cte_stack,
                    out,
                );
            }
        } else {
            cte_stack.push(scope);
            for cte in &with.cte_tables {
                collect_query_filters(
                    &cte.query,
                    target_table,
                    target_col,
                    kind,
                    params,
                    cte_stack,
                    out,
                );
                if let Some(top) = cte_stack.last_mut() {
                    top.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
        }
    } else {
        cte_stack.push(scope);
    }
    collect_select_filters(
        query.body.as_ref(),
        target_table,
        target_col,
        kind,
        params,
        cte_stack,
        out,
    );
    cte_stack.pop();
}

fn collect_select_filters(
    body: &SetExpr,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
    cte_stack: &mut Vec<HashSet<String>>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    match body {
        SetExpr::Select(sel) => {
            collect_from_single_select(sel, target_table, target_col, kind, params, cte_stack, out);
        }
        SetExpr::SetOperation { left, right, .. } => {
            collect_select_filters(left, target_table, target_col, kind, params, cte_stack, out);
            collect_select_filters(right, target_table, target_col, kind, params, cte_stack, out);
        }
        SetExpr::Query(q) => {
            collect_query_filters(q, target_table, target_col, kind, params, cte_stack, out);
        }
        _ => {}
    }
}

/// Checks whether a derived subquery is a simple pass-through wrapper (such as SecurityManager's
/// RLS/CLS `(SELECT col1, col2 FROM target_table WHERE rls_pred)`) that projects `target_col`
/// unmodified from `target_table`, so outer `WHERE alias.target_col` predicates can be safely
/// intersected with inner predicates.
fn derived_is_simple_passthrough(subquery: &Query, target_table: &str, target_col: &str) -> bool {
    if subquery.with.is_some() || subquery.limit_clause.is_some() {
        return false;
    }
    let SetExpr::Select(sel) = subquery.body.as_ref() else {
        return false;
    };
    if sel.distinct.is_some()
        || sel.having.is_some()
        || !matches!(
            &sel.group_by,
            datafusion::sql::sqlparser::ast::GroupByExpr::Expressions(v, _) if v.is_empty()
        )
    {
        return false;
    }
    if sel.from.len() != 1 || !sel.from[0].joins.is_empty() {
        return false;
    }
    let TableFactor::Table { name, .. } = &sel.from[0].relation else {
        return false;
    };
    if !object_name_last(name).eq_ignore_ascii_case(target_table) {
        return false;
    }
    // Check that `target_col` is projected unmodified (either via `*` or direct column ref with matching name/alias).
    for item in &sel.projection {
        match item {
            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => return true,
            SelectItem::UnnamedExpr(Expr::Identifier(id))
                if id.value.eq_ignore_ascii_case(target_col) =>
            {
                return true;
            }
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts))
                if parts
                    .last()
                    .is_some_and(|id| id.value.eq_ignore_ascii_case(target_col)) =>
            {
                return true;
            }
            SelectItem::ExprWithAlias { expr, alias }
                if alias.value.eq_ignore_ascii_case(target_col) =>
            {
                let same_col = match expr {
                    Expr::Identifier(id) => id.value.eq_ignore_ascii_case(target_col),
                    Expr::CompoundIdentifier(parts) => parts
                        .last()
                        .is_some_and(|id| id.value.eq_ignore_ascii_case(target_col)),
                    _ => false,
                };
                if same_col {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// One occurrence of `target_table` in a `SELECT`'s `FROM` clause, evaluated independently so
/// self-joins (`orders a JOIN orders b`) union their partition sets instead of intersecting them!
struct MatchedTableRef {
    aliases: HashSet<String>,
    inner_filter: PartitionFilterSummary,
}

fn collect_from_single_select(
    sel: &Select,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
    cte_stack: &mut Vec<HashSet<String>>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    let mut matched_refs: Vec<MatchedTableRef> = Vec::new();
    let mut total_relations = 0usize;

    for twj in &sel.from {
        total_relations += 1 + twj.joins.len();
        collect_tf_matches(
            &twj.relation,
            target_table,
            target_col,
            kind,
            params,
            cte_stack,
            &mut matched_refs,
            out,
        );
        for j in &twj.joins {
            collect_tf_matches(
                &j.relation,
                target_table,
                target_col,
                kind,
                params,
                cte_stack,
                &mut matched_refs,
                out,
            );
            // Also scan subqueries embedded in JOIN ON expressions!
            collect_subquery_filters_in_join_op(
                &j.join_operator,
                target_table,
                target_col,
                kind,
                params,
                cte_stack,
                out,
            );
        }
    }

    let single_table = total_relations == 1 && matched_refs.len() == 1;
    for mref in matched_refs {
        let outer = if let Some(ref wh) = sel.selection {
            eval_expr_filter(wh, target_col, &mref.aliases, single_table, kind, params)
        } else {
            PartitionFilterSummary::Unbounded
        };
        // Intersect inner RLS/derived predicate with outer predicate for this specific table ref!
        out.push(intersect_filters(mref.inner_filter, outer, kind));
    }

    // Scan subqueries inside WHERE / SELECT / HAVING / GROUP BY so CTE/EXISTS/IN references
    // to `target_table` are NEVER missed!
    let mut sub_finder = SubqueryFilterVisitor {
        target_table,
        target_col,
        kind,
        params,
        cte_stack,
        out,
    };
    let _ = sel.projection.visit(&mut sub_finder);
    let _ = sel.selection.visit(&mut sub_finder);
    let _ = sel.having.visit(&mut sub_finder);
    let _ = sel.group_by.visit(&mut sub_finder);
}

fn collect_subquery_filters_in_join_op(
    op: &datafusion::sql::sqlparser::ast::JoinOperator,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
    cte_stack: &mut Vec<HashSet<String>>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    let mut sub_finder = SubqueryFilterVisitor {
        target_table,
        target_col,
        kind,
        params,
        cte_stack,
        out,
    };
    let _ = op.visit(&mut sub_finder);
}

struct SubqueryFilterVisitor<'a> {
    target_table: &'a str,
    target_col: &'a str,
    kind: PartitionKeyKind,
    params: &'a ParamResolver<'a>,
    cte_stack: &'a mut Vec<HashSet<String>>,
    out: &'a mut Vec<PartitionFilterSummary>,
}

impl Visitor for SubqueryFilterVisitor<'_> {
    type Break = ();
    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        collect_query_filters(
            query,
            self.target_table,
            self.target_col,
            self.kind,
            self.params,
            self.cte_stack,
            self.out,
        );
        ControlFlow::Break(())
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_tf_matches(
    tf: &TableFactor,
    target_table: &str,
    target_col: &str,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
    cte_stack: &mut Vec<HashSet<String>>,
    matched_refs: &mut Vec<MatchedTableRef>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tname = object_name_last(name).to_ascii_lowercase();
            let is_cte = cte_stack.iter().any(|s| s.contains(&tname));
            if !is_cte && tname == target_table.to_ascii_lowercase() {
                let mut aliases = HashSet::new();
                if let Some(al) = alias {
                    aliases.insert(al.name.value.to_ascii_lowercase());
                } else {
                    aliases.insert(tname);
                }
                matched_refs.push(MatchedTableRef {
                    aliases,
                    inner_filter: PartitionFilterSummary::Unbounded,
                });
            }
        }
        TableFactor::Derived {
            subquery, alias, ..
        } => {
            let mut inner_out = Vec::new();
            collect_query_filters(
                subquery,
                target_table,
                target_col,
                kind,
                params,
                cte_stack,
                &mut inner_out,
            );
            if inner_out.is_empty() {
                return;
            }
            let mut inner_combined = inner_out[0].clone();
            for f in &inner_out[1..] {
                inner_combined = union_filters(inner_combined, f.clone(), kind);
            }
            // Only intersect outer predicates when this derived subquery is a simple pass-through
            // projection of `target_table.target_col` (e.g. SecurityManager RLS/CLS wrapper).
            if derived_is_simple_passthrough(subquery, target_table, target_col) {
                let mut aliases = HashSet::new();
                if let Some(al) = alias {
                    aliases.insert(al.name.value.to_ascii_lowercase());
                } else {
                    aliases.insert(target_table.to_ascii_lowercase());
                }
                matched_refs.push(MatchedTableRef {
                    aliases,
                    inner_filter: inner_combined,
                });
            } else {
                out.push(inner_combined);
            }
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_tf_matches(
                &table_with_joins.relation,
                target_table,
                target_col,
                kind,
                params,
                cte_stack,
                matched_refs,
                out,
            );
            for j in &table_with_joins.joins {
                collect_tf_matches(
                    &j.relation,
                    target_table,
                    target_col,
                    kind,
                    params,
                    cte_stack,
                    matched_refs,
                    out,
                );
            }
        }
        _ => {}
    }
}

fn eval_expr_filter(
    expr: &Expr,
    target_col: &str,
    aliases: &HashSet<String>,
    single_table: bool,
    kind: PartitionKeyKind,
    params: &ParamResolver<'_>,
) -> PartitionFilterSummary {
    match expr {
        Expr::Nested(inner) => {
            eval_expr_filter(inner, target_col, aliases, single_table, kind, params)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            let l = eval_expr_filter(left, target_col, aliases, single_table, kind, params);
            let r = eval_expr_filter(right, target_col, aliases, single_table, kind, params);
            intersect_filters(l, r, kind)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => {
            let l = eval_expr_filter(left, target_col, aliases, single_table, kind, params);
            let r = eval_expr_filter(right, target_col, aliases, single_table, kind, params);
            union_filters(l, r, kind)
        }
        Expr::BinaryOp { left, op, right } => {
            if matches_target_col(left, target_col, aliases, single_table)
                && let Some(val) = eval_constant_str(right, params)
            {
                return cmp_filter(op.clone(), val);
            }
            if matches_target_col(right, target_col, aliases, single_table)
                && let Some(val) = eval_constant_str(left, params)
            {
                let flipped = match op {
                    BinaryOperator::Eq => BinaryOperator::Eq,
                    BinaryOperator::Lt => BinaryOperator::Gt,
                    BinaryOperator::LtEq => BinaryOperator::GtEq,
                    BinaryOperator::Gt => BinaryOperator::Lt,
                    BinaryOperator::GtEq => BinaryOperator::LtEq,
                    _ => return PartitionFilterSummary::Unbounded,
                };
                return cmp_filter(flipped, val);
            }
            PartitionFilterSummary::Unbounded
        }
        Expr::Between {
            expr: inner,
            negated: false,
            low,
            high,
        } => {
            if matches_target_col(inner, target_col, aliases, single_table)
                && let (Some(lo), Some(hi)) =
                    (eval_constant_str(low, params), eval_constant_str(high, params))
            {
                return PartitionFilterSummary::Range {
                    lo: Some((lo, true)),
                    hi: Some((hi, true)),
                };
            }
            PartitionFilterSummary::Unbounded
        }
        Expr::InList {
            expr: inner,
            list,
            negated: false,
        } => {
            if matches_target_col(inner, target_col, aliases, single_table) && !list.is_empty() {
                let mut set = BTreeSet::new();
                for item in list {
                    let Some(v) = eval_constant_str(item, params) else {
                        return PartitionFilterSummary::Unbounded;
                    };
                    set.insert(v);
                }
                return PartitionFilterSummary::ExactSet(set);
            }
            PartitionFilterSummary::Unbounded
        }
        _ => PartitionFilterSummary::Unbounded,
    }
}

fn cmp_filter(op: BinaryOperator, val: String) -> PartitionFilterSummary {
    match op {
        BinaryOperator::Eq => {
            let mut s = BTreeSet::new();
            s.insert(val);
            PartitionFilterSummary::ExactSet(s)
        }
        BinaryOperator::Gt => PartitionFilterSummary::Range {
            lo: Some((val, false)),
            hi: None,
        },
        BinaryOperator::GtEq => PartitionFilterSummary::Range {
            lo: Some((val, true)),
            hi: None,
        },
        BinaryOperator::Lt => PartitionFilterSummary::Range {
            lo: None,
            hi: Some((val, false)),
        },
        BinaryOperator::LtEq => PartitionFilterSummary::Range {
            lo: None,
            hi: Some((val, true)),
        },
        _ => PartitionFilterSummary::Unbounded,
    }
}

fn intersect_filters(
    a: PartitionFilterSummary,
    b: PartitionFilterSummary,
    kind: PartitionKeyKind,
) -> PartitionFilterSummary {
    match (a, b) {
        (PartitionFilterSummary::Unbounded, x) | (x, PartitionFilterSummary::Unbounded) => x,
        (PartitionFilterSummary::ExactSet(sa), PartitionFilterSummary::ExactSet(sb)) => {
            PartitionFilterSummary::ExactSet(sa.intersection(&sb).cloned().collect())
        }
        (PartitionFilterSummary::ExactSet(s), PartitionFilterSummary::Range { lo, hi })
        | (PartitionFilterSummary::Range { lo, hi }, PartitionFilterSummary::ExactSet(s)) => {
            let kept: BTreeSet<String> = s
                .into_iter()
                .filter(|v| {
                    let lo_ok = lo.as_ref().is_none_or(|(l, inc)| {
                        match compare_typed(v, l, kind, false) {
                            Some(std::cmp::Ordering::Greater) => true,
                            Some(std::cmp::Ordering::Equal) => *inc,
                            Some(std::cmp::Ordering::Less) => false,
                            None => true,
                        }
                    });
                    let hi_ok = hi.as_ref().is_none_or(|(h, inc)| {
                        match compare_typed(v, h, kind, false) {
                            Some(std::cmp::Ordering::Less) => true,
                            Some(std::cmp::Ordering::Equal) => *inc,
                            Some(std::cmp::Ordering::Greater) => false,
                            None => true,
                        }
                    });
                    lo_ok && hi_ok
                })
                .collect();
            PartitionFilterSummary::ExactSet(kept)
        }
        (
            PartitionFilterSummary::Range { lo: l1, hi: h1 },
            PartitionFilterSummary::Range { lo: l2, hi: h2 },
        ) => {
            let lo = match (l1, l2) {
                (None, x) | (x, None) => x,
                (Some((v1, i1)), Some((v2, i2))) => match compare_typed(&v1, &v2, kind, false) {
                    Some(std::cmp::Ordering::Greater) => Some((v1, i1)),
                    Some(std::cmp::Ordering::Less) => Some((v2, i2)),
                    Some(std::cmp::Ordering::Equal) => Some((v1, i1 && i2)),
                    None => None,
                },
            };
            let hi = match (h1, h2) {
                (None, x) | (x, None) => x,
                (Some((v1, i1)), Some((v2, i2))) => match compare_typed(&v1, &v2, kind, false) {
                    Some(std::cmp::Ordering::Less) => Some((v1, i1)),
                    Some(std::cmp::Ordering::Greater) => Some((v2, i2)),
                    Some(std::cmp::Ordering::Equal) => Some((v1, i1 && i2)),
                    None => None,
                },
            };
            PartitionFilterSummary::Range { lo, hi }
        }
    }
}

fn union_filters(
    a: PartitionFilterSummary,
    b: PartitionFilterSummary,
    kind: PartitionKeyKind,
) -> PartitionFilterSummary {
    match (a, b) {
        (PartitionFilterSummary::Unbounded, _) | (_, PartitionFilterSummary::Unbounded) => {
            PartitionFilterSummary::Unbounded
        }
        (PartitionFilterSummary::ExactSet(mut sa), PartitionFilterSummary::ExactSet(sb)) => {
            sa.extend(sb);
            PartitionFilterSummary::ExactSet(sa)
        }
        (a, b) => {
            // Safe bounding hull
            let (l1, h1) = to_bounds(&a, kind);
            let (l2, h2) = to_bounds(&b, kind);
            let lo = match (l1, l2) {
                (Some((v1, i1)), Some((v2, i2))) => match compare_typed(&v1, &v2, kind, false) {
                    Some(std::cmp::Ordering::Less) => Some((v1, i1)),
                    Some(std::cmp::Ordering::Greater) => Some((v2, i2)),
                    Some(std::cmp::Ordering::Equal) => Some((v1, i1 || i2)),
                    None => None,
                },
                _ => None,
            };
            let hi = match (h1, h2) {
                (Some((v1, i1)), Some((v2, i2))) => match compare_typed(&v1, &v2, kind, false) {
                    Some(std::cmp::Ordering::Greater) => Some((v1, i1)),
                    Some(std::cmp::Ordering::Less) => Some((v2, i2)),
                    Some(std::cmp::Ordering::Equal) => Some((v1, i1 || i2)),
                    None => None,
                },
                _ => None,
            };
            if lo.is_none() && hi.is_none() {
                PartitionFilterSummary::Unbounded
            } else {
                PartitionFilterSummary::Range { lo, hi }
            }
        }
    }
}

type PartitionRangeBound = Option<(String, bool)>;

fn to_bounds(
    f: &PartitionFilterSummary,
    kind: PartitionKeyKind,
) -> (PartitionRangeBound, PartitionRangeBound) {
    match f {
        PartitionFilterSummary::Unbounded => (None, None),
        PartitionFilterSummary::ExactSet(s) => {
            let mut min_v: Option<&String> = None;
            let mut max_v: Option<&String> = None;
            for v in s {
                min_v = match min_v {
                    None => Some(v),
                    Some(cur) => match compare_typed(v, cur, kind, false) {
                        Some(std::cmp::Ordering::Less) => Some(v),
                        None => return (None, None),
                        _ => Some(cur),
                    },
                };
                max_v = match max_v {
                    None => Some(v),
                    Some(cur) => match compare_typed(v, cur, kind, false) {
                        Some(std::cmp::Ordering::Greater) => Some(v),
                        None => return (None, None),
                        _ => Some(cur),
                    },
                };
            }
            (min_v.cloned().map(|v| (v, true)), max_v.cloned().map(|v| (v, true)))
        }
        PartitionFilterSummary::Range { lo, hi } => (lo.clone(), hi.clone()),
    }
}

fn matches_target_col(
    expr: &Expr,
    target_col: &str,
    aliases: &HashSet<String>,
    single_table: bool,
) -> bool {
    match expr {
        Expr::Identifier(id) => single_table && id.value.eq_ignore_ascii_case(target_col),
        Expr::CompoundIdentifier(ids) if ids.len() >= 2 => {
            let tbl = ids[ids.len() - 2].value.to_ascii_lowercase();
            let col = &ids[ids.len() - 1].value;
            aliases.contains(&tbl) && col.eq_ignore_ascii_case(target_col)
        }
        Expr::Nested(inner) => matches_target_col(inner, target_col, aliases, single_table),
        _ => false,
    }
}

struct ParamResolver<'a> {
    params: &'a QueryParams,
    /// Maps each AST `Expr::Value` pointer address (for unnamed `?`) to its 0-based positional index
    /// computed in canonical `Visit` order.
    qmark_positions: HashMap<usize, usize>,
    _fallback_idx: Cell<usize>,
}

impl<'a> ParamResolver<'a> {
    fn from_query(query: &Query, params: &'a QueryParams) -> Self {
        struct QMarkIndexer {
            next_idx: usize,
            map: HashMap<usize, usize>,
        }
        impl Visitor for QMarkIndexer {
            type Break = ();
            fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
                if let Expr::Value(vs) = expr
                    && let Value::Placeholder(ph) = &vs.value
                {
                    if ph == "?" {
                        self.map.insert(expr as *const Expr as usize, self.next_idx);
                        self.next_idx += 1;
                    } else if let Some(num) = ph.strip_prefix('?')
                        && let Ok(n) = num.parse::<usize>()
                    {
                        self.next_idx = self.next_idx.max(n);
                    }
                }
                ControlFlow::Continue(())
            }
        }
        let mut indexer = QMarkIndexer {
            next_idx: 0,
            map: HashMap::new(),
        };
        let _ = query.visit(&mut indexer);
        Self {
            params,
            qmark_positions: indexer.map,
            _fallback_idx: Cell::new(0),
        }
    }

    fn resolve_expr_str(&self, expr: &Expr, ph: &str) -> Option<String> {
        let val = if ph == "?" {
            let idx = self
                .qmark_positions
                .get(&(expr as *const Expr as usize))
                .copied()?;
            match self.params {
                QueryParams::Positional(v) => v.get(idx),
                _ => None,
            }
        } else if let Some(num) = ph.strip_prefix('?') {
            let idx = num.parse::<usize>().ok()?.checked_sub(1)?;
            match self.params {
                QueryParams::Positional(v) => v.get(idx),
                _ => None,
            }
        } else if ph.starts_with(':') || ph.starts_with('@') || ph.starts_with('$') {
            match self.params {
                QueryParams::Named(pairs) => pairs
                    .iter()
                    .find(|(k, _)| k == ph || k == &ph[1..])
                    .map(|(_, v)| v),
                _ => None,
            }
        } else {
            None
        }?;
        match val {
            SqlValue::Text(s) => Some(s.clone()),
            SqlValue::Integer(n) => Some(n.to_string()),
            _ => None,
        }
    }
}

fn eval_constant_str(expr: &Expr, params: &ParamResolver<'_>) -> Option<String> {
    match expr {
        Expr::Value(vs) => match &vs.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => Some(s.clone()),
            Value::Number(n, _) => Some(n.clone()),
            Value::Placeholder(ph) => params.resolve_expr_str(expr, ph),
            _ => None,
        },
        Expr::UnaryOp {
            op: datafusion::sql::sqlparser::ast::UnaryOperator::Minus,
            expr: inner,
        } => {
            if let Expr::Value(vs) = inner.as_ref()
                && let Value::Number(n, _) = &vs.value
            {
                return Some(format!("-{n}"));
            }
            None
        }
        Expr::Nested(inner) => eval_constant_str(inner, params),
        _ => None,
    }
}

/// Also used for building a `WHERE` clause from simple DataFusion `Expr` filters when pushing down
/// to Doris during hybrid partial-hit execution.
pub fn datafusion_filter_to_doris_sql(expr: &datafusion::logical_expr::Expr) -> Option<String> {
    use datafusion::common::ScalarValue;
    use datafusion::logical_expr::{Between, BinaryExpr, Expr as DfExpr, Operator, expr::InList};

    match expr {
        DfExpr::BinaryExpr(BinaryExpr { left, op, right }) => {
            let op_s = match op {
                Operator::Eq => "=",
                Operator::NotEq => "!=",
                Operator::Lt => "<",
                Operator::LtEq => "<=",
                Operator::Gt => ">",
                Operator::GtEq => ">=",
                Operator::And => "AND",
                Operator::Or => "OR",
                _ => return None,
            };
            let l = datafusion_filter_to_doris_sql(left)?;
            let r = datafusion_filter_to_doris_sql(right)?;
            Some(format!("({l} {op_s} {r})"))
        }
        DfExpr::Column(c) => Some(escape_doris_ident(&c.name)),
        DfExpr::Literal(sv, _) => match sv {
            ScalarValue::Int64(Some(v)) => Some(v.to_string()),
            ScalarValue::Int32(Some(v)) => Some(v.to_string()),
            ScalarValue::Float64(Some(f)) if f.is_finite() => Some(f.to_string()),
            ScalarValue::Utf8(Some(s)) | ScalarValue::Utf8View(Some(s)) => {
                Some(quote_doris_string(s))
            }
            ScalarValue::Boolean(Some(b)) => Some(if *b { "1" } else { "0" }.to_string()),
            _ => None,
        },
        DfExpr::IsNull(inner) => {
            Some(format!("({} IS NULL)", datafusion_filter_to_doris_sql(inner)?))
        }
        DfExpr::IsNotNull(inner) => Some(format!(
            "({} IS NOT NULL)",
            datafusion_filter_to_doris_sql(inner)?
        )),
        DfExpr::Between(Between {
            expr,
            negated,
            low,
            high,
        }) => {
            let e = datafusion_filter_to_doris_sql(expr)?;
            let l = datafusion_filter_to_doris_sql(low)?;
            let h = datafusion_filter_to_doris_sql(high)?;
            let not = if *negated { "NOT " } else { "" };
            Some(format!("({e} {not}BETWEEN {l} AND {h})"))
        }
        DfExpr::InList(InList {
            expr,
            list,
            negated,
        }) if !list.is_empty() => {
            let e = datafusion_filter_to_doris_sql(expr)?;
            let items: Option<Vec<String>> =
                list.iter().map(datafusion_filter_to_doris_sql).collect();
            let not = if *negated { "NOT " } else { "" };
            Some(format!("({e} {not}IN ({}))", items?.join(", ")))
        }
        DfExpr::Cast(c) => {
            // Only unwrap provably lossless UTF-8 representation casts (Utf8 <-> Utf8View <-> LargeUtf8).
            // Never strip value-altering casts (e.g. CAST(price AS BIGINT) = 10) or Doris will drop matching rows!
            if matches!(
                c.field.data_type(),
                datafusion::arrow::datatypes::DataType::Utf8
                    | datafusion::arrow::datatypes::DataType::Utf8View
                    | datafusion::arrow::datatypes::DataType::LargeUtf8
            ) && matches!(
                c.expr.as_ref(),
                DfExpr::Column(_) | DfExpr::Literal(ScalarValue::Utf8(_) | ScalarValue::Utf8View(_), _)
            ) {
                datafusion_filter_to_doris_sql(&c.expr)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federated::catalog::{DorisColumnMeta, FederatedTableStatus};
    use crate::federated::ddl::FederatedTableOptions;
    use std::collections::BTreeMap;

    fn mock_tables() -> HashMap<String, Arc<FederatedTableEntry>> {
        let mut parts = BTreeMap::new();
        for (name, lo, hi, ver) in [
            ("p202610", "2026-10-01", "2026-11-01", 3),
            ("p202611", "2026-11-01", "2026-12-01", 4),
            ("p202612", "2026-12-01", "2027-01-01", 8),
        ] {
            parts.insert(
                name.to_string(),
                DorisPartitionMeta {
                    partition_name: name.to_string(),
                    range_lo: Some(lo.to_string()),
                    range_hi: Some(hi.to_string()),
                    visible_version: ver,
                    visible_version_time: "2026-12-26 10:00:00".to_string(),
                    row_count: 1000,
                    data_size_bytes: 1024 * 1024,
                },
            );
        }
        let mut m = HashMap::new();
        m.insert(
            "dwd_orders".to_string(),
            Arc::new(FederatedTableEntry {
                local_name: "dwd_orders".to_string(),
                src_db: "dw_dwd".to_string(),
                src_table: "dwd_ord_orders_hf".to_string(),
                options: FederatedTableOptions::default(),
                columns: vec![DorisColumnMeta {
                    name: "dt".to_string(),
                    doris_data_type: "date".to_string(),
                    doris_column_type: "date".to_string(),
                    nullable: true,
                    is_key: false,
                    comment: String::new(),
                    column_default: None,
                }],
                partition_key: Some("dt".to_string()),
                table_model: Some("UNIQUE".to_string()),
                status: FederatedTableStatus::Active,
                schema_epoch: 1,
                latest_snapshot_val: Some("2026-12-26".to_string()),
                partitions: parts,
                updated_at_ms: 0,
            }),
        );
        m
    }

    #[test]
    fn translates_sqlite_dialect_constructs_to_doris() {
        let tables = mock_tables();
        let sql = r#"
            WITH base AS (
                SELECT
                    "dept" || '-' || "team" AS dept_team,
                    strftime('%Y-%m', dt) AS ym,
                    iif(amt > 0, amt, 0) AS pos_amt,
                    ifnull(channel, 'other') AS ch,
                    SUM(status = 1) AS paid_cnt,
                    COUNT(*) FILTER (WHERE amt > 100) AS big_cnt,
                    TOTAL(amt) AS total_amt,
                    MAX(amt, 0) AS non_neg,
                    GROUP_CONCAT(sku, ',') AS skus,
                    CAST(order_id AS INTEGER) AS oid,
                    CAST(name AS TEXT) AS cname,
                    payload ->> '$.src' AS psrc
                FROM dwd_orders
                WHERE dt >= date('now', '+8 hours', '-30 days')
                  AND region = ?
                  AND name COLLATE NOCASE = :uname
            )
            SELECT * FROM base LIMIT 10 OFFSET 5
        "#;
        let params = QueryParams::Positional(vec![SqlValue::Text("east".to_string())]);
        // Test positional first (use positional for both)
        let sql_pos = sql.replace(":uname", "?");
        let params_pos = QueryParams::Positional(vec![
            SqlValue::Text("east".to_string()),
            SqlValue::Text("alice".to_string()),
        ]);
        let translated = translate_rustsql_to_doris(&sql_pos, &params_pos, &tables, None).unwrap();
        let out = &translated.doris_sql;
        assert!(out.contains("`dw_dwd`.`dwd_ord_orders_hf`"), "got: {out}");
        assert!(out.contains("CONCAT(`dept`, '-', `team`)"), "got: {out}");
        assert!(out.contains("DATE_FORMAT(dt, '%Y-%m')"), "got: {out}");
        assert!(out.contains("IF(amt > 0, amt, 0)"), "got: {out}");
        assert!(out.contains("SUM(IF(status = 1, 1, 0))"), "got: {out}");
        assert!(out.contains("COUNT(IF(amt > 100, 1, NULL))"), "got: {out}");
        assert!(out.contains("COALESCE(SUM(amt), 0)"), "got: {out}");
        assert!(out.contains("GREATEST(amt, 0)"), "got: {out}");
        assert!(out.contains("GROUP_CONCAT(sku, ',')"), "got: {out}");
        assert!(out.contains("CAST(order_id AS BIGINT)"), "got: {out}");
        assert!(out.contains("CAST(name AS STRING)"), "got: {out}");
        assert!(out.contains("json_extract_string(payload, '$.src')"), "got: {out}");
        assert!(out.contains("DAYS_ADD(CURDATE(), -30)"), "got: {out}");
        assert!(!out.contains("COLLATE"), "got: {out}");
        assert!(out.contains("LOWER(name) = LOWER('alice')"), "got: {out}");
        assert!(out.contains("'east'") && out.contains("'alice'"), "got: {out}");
        assert_eq!(translated.referenced_tables, vec!["dwd_orders".to_string()]);
        let _ = params;
    }

    #[test]
    fn injects_partition_clause_and_rejects_unsupported_sqlite_extensions() {
        let tables = mock_tables();
        let mut ov = HashMap::new();
        ov.insert(
            "dwd_orders".to_string(),
            vec!["p202611".to_string(), "p202612".to_string()],
        );
        let res = translate_rustsql_to_doris(
            "SELECT COUNT(*) FROM dwd_orders WHERE dt >= '2026-11-15'",
            &QueryParams::None,
            &tables,
            Some(&ov),
        )
        .unwrap();
        assert!(
            res.doris_sql
                .contains("`dw_dwd`.`dwd_ord_orders_hf` PARTITION (`p202611`, `p202612`)")
                || res
                    .doris_sql
                    .contains("`dw_dwd`.`dwd_ord_orders_hf` PARTITION(`p202611`, `p202612`)"),
            "got: {}",
            res.doris_sql
        );

        assert!(
            translate_rustsql_to_doris(
                "SELECT vec_cosine_similarity(a, b) FROM dwd_orders",
                &QueryParams::None,
                &tables,
                None
            )
            .is_err()
        );
        assert!(
            translate_rustsql_to_doris(
                "SELECT * FROM unknown_tbl",
                &QueryParams::None,
                &tables,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn partition_pruning_handles_ranges_in_between_rls_subqueries_and_latest_snapshot() {
        let tables = mock_tables();
        let entry = &tables["dwd_orders"];

        // Exact month
        assert_eq!(
            prune_partitions_for_query(
                "SELECT * FROM dwd_orders WHERE dt = '2026-12-15'",
                &QueryParams::None,
                entry
            ),
            vec!["p202612".to_string()]
        );

        // BETWEEN across two months
        assert_eq!(
            prune_partitions_for_query(
                "SELECT * FROM dwd_orders WHERE dt BETWEEN '2026-11-10' AND '2026-12-20'",
                &QueryParams::None,
                entry
            ),
            vec!["p202611".to_string(), "p202612".to_string()]
        );

        // RLS-rewritten derived table wrapper
        assert_eq!(
            prune_partitions_for_query(
                "SELECT COUNT(*) FROM (SELECT dt FROM dwd_orders WHERE bu_code = 'east') AS dwd_orders WHERE dwd_orders.dt >= '2026-12-01'",
                &QueryParams::None,
                entry
            ),
            vec!["p202612".to_string()]
        );

        // Unbounded falls back conservatively to all 3 partitions
        assert_eq!(
            prune_partitions_for_query(
                "SELECT COUNT(*) FROM dwd_orders WHERE bu_code = 'east'",
                &QueryParams::None,
                entry
            ),
            vec![
                "p202610".to_string(),
                "p202611".to_string(),
                "p202612".to_string()
            ]
        );

        // Latest snapshot matcher
        let s1 = extract_column_filter_summary(
            "SELECT * FROM dwd_orders WHERE dt = '2026-12-26'",
            &QueryParams::None,
            "dwd_orders",
            "dt",
        );
        assert!(s1.statically_equals_only("2026-12-26"));
        assert!(!s1.statically_equals_only("2026-12-25"));

        let s2 = extract_column_filter_summary(
            "SELECT * FROM dwd_orders WHERE dt >= '2026-12-25'",
            &QueryParams::None,
            "dwd_orders",
            "dt",
        );
        assert!(!s2.statically_equals_only("2026-12-26"));
    }

    #[test]
    fn translates_extended_functions_params_filters_and_pruning() {
        let tables = mock_tables();
        let entry = tables.get("dwd_orders").unwrap();

        // Named parameters (`:dept`, `@dt`, `$n`) + positional `?1`
        let named = QueryParams::Named(vec![
            (":dept".into(), SqlValue::Text("east".into())),
            ("amt".into(), SqlValue::Real(12.5)),
            ("@flag".into(), SqlValue::Integer(1)),
            ("$nil".into(), SqlValue::Null),
        ]);
        let t_named = translate_rustsql_to_doris(
            "SELECT \"dwd_orders\".\"id\", \
                    total(amount) AS t_amt, \
                    datetime('now', '+8 hours', '-1 month', '+2 days') AS ts_adj, \
                    date('now', 'start of month') AS som, \
                    unixepoch('2026-12-26 00:00:00') AS ue, \
                    julianday(dt) AS jd, \
                    strftime('%Y-%m-%d %H:%M:%f', dt) AS fmt, \
                    payload -> '$.a' AS j_raw, \
                    payload ->> '$.b' AS j_str, \
                    json_array_length(payload) AS j_len, \
                    COUNT(*) FILTER (WHERE amount > :amt) AS big_cnt \
             FROM dwd_orders \
             WHERE bu_code = :dept AND amount >= :amt AND id > @flag AND COALESCE(extra, $nil) = 'x' \
               AND bu_code GLOB 'hl*?'",
            &named,
            &tables,
            None,
        )
        .unwrap();
        let s = &t_named.doris_sql;
        assert!(s.contains("COALESCE(SUM("), "total(): {s}");
        assert!(s.contains("MONTHS_ADD") || s.contains("MONTHS_SUB"), "month modifier: {s}");
        assert!(s.contains("DATE_TRUNC"), "start of month: {s}");
        assert!(s.contains("UNIX_TIMESTAMP"), "unixepoch: {s}");
        assert!(s.contains("2440587.5"), "julianday: {s}");
        assert!(s.contains("DATE_FORMAT(dt, '%Y-%m-%d %H:%i:%s.%f')"), "strftime: {s}");
        assert!(s.contains("json_extract"), "-> arrow: {s}");
        assert!(s.contains("json_extract_string"), "->> arrow: {s}");
        assert!(s.contains("json_length"), "json_array_length: {s}");
        assert!(s.contains("COUNT(IF("), "FILTER (WHERE): {s}");
        assert!(s.contains("REGEXP '^hl.*.$'"), "GLOB -> REGEXP: {s}");
        // Unsupported strftime specifier fails fast cleanly
        assert!(
            translate_rustsql_to_doris(
                "SELECT strftime('%w', dt) FROM dwd_orders",
                &QueryParams::None,
                &tables,
                None
            )
            .is_err()
        );

        // Positional `?1` & missing placeholder fails cleanly
        let pos = QueryParams::Positional(vec![SqlValue::Text("2026-12-05".into())]);
        let t_pos = translate_rustsql_to_doris(
            "SELECT id FROM dwd_orders WHERE dt = ?1",
            &pos,
            &tables,
            None,
        )
        .unwrap();
        assert!(t_pos.doris_sql.contains("'2026-12-05'"));
        assert!(
            translate_rustsql_to_doris("SELECT id FROM dwd_orders WHERE dt = ?5", &pos, &tables, None)
                .is_err()
        );
        assert!(
            translate_rustsql_to_doris(
                "SELECT id FROM dwd_orders WHERE dt = :missing",
                &named,
                &tables,
                None
            )
            .is_err()
        );

        // UNION ALL & OR & flipped comparisons & IN list partition pruning
        assert_eq!(
            prune_partitions_for_query(
                "SELECT id FROM dwd_orders WHERE '2026-12-01' <= dt",
                &QueryParams::None,
                entry
            ),
            vec!["p202612".to_string()]
        );
        assert_eq!(
            prune_partitions_for_query(
                "SELECT id FROM dwd_orders WHERE dt = '2026-10-05' OR dt = '2026-12-10'",
                &QueryParams::None,
                entry
            ),
            vec!["p202610".to_string(), "p202612".to_string()]
        );
        assert_eq!(
            prune_partitions_for_query(
                "SELECT id FROM dwd_orders WHERE dt IN ('2026-10-02', '2026-11-15')",
                &QueryParams::None,
                entry
            ),
            vec!["p202610".to_string(), "p202611".to_string()]
        );
        assert_eq!(
            prune_partitions_for_query(
                "SELECT id FROM dwd_orders WHERE dt = ?1 \
                 UNION ALL \
                 SELECT id FROM dwd_orders WHERE dt = '2026-12-20'",
                &QueryParams::Positional(vec![SqlValue::Text("2026-10-10".into())]),
                entry
            ),
            vec!["p202610".to_string(), "p202612".to_string()]
        );

        // DataFusion filter pushdown translator covering all supported operators & literals
        use datafusion::common::ScalarValue;
        use datafusion::logical_expr::{Between, BinaryExpr, Cast, Expr as DfExpr, Operator, col as df_col, lit};
        use datafusion::logical_expr::expr::InList;

        let f_and = df_col("id")
            .eq(lit(10i64))
            .and(df_col("region").not_eq(lit("NA")))
            .and(df_col("amt").gt(lit(1.5f64)))
            .and(df_col("flag").eq(DfExpr::Literal(ScalarValue::Boolean(Some(true)), None)))
            .or(df_col("dt").lt_eq(DfExpr::Literal(ScalarValue::Utf8View(Some("2026-12-31".into())), None)));
        let sql_f = datafusion_filter_to_doris_sql(&f_and).unwrap();
        assert!(sql_f.contains("`id` = 10") && sql_f.contains("`region` != 'NA'") && sql_f.contains("OR"));

        let f_nulls = DfExpr::BinaryExpr(BinaryExpr::new(
            Box::new(DfExpr::IsNull(Box::new(df_col("a")))),
            Operator::Or,
            Box::new(DfExpr::IsNotNull(Box::new(df_col("b")))),
        ));
        let sql_nulls = datafusion_filter_to_doris_sql(&f_nulls).unwrap();
        assert!(sql_nulls.contains("IS NULL") && sql_nulls.contains("IS NOT NULL"));

        let f_between = DfExpr::Between(Between::new(
            Box::new(df_col("dt")),
            false,
            Box::new(lit("2026-11-01")),
            Box::new(lit("2026-12-31")),
        ));
        assert!(datafusion_filter_to_doris_sql(&f_between).unwrap().contains("BETWEEN"));

        // Value-altering numeric Cast is NOT stripped (prevents silent row loss in Hybrid pushdown)
        let f_in_num_cast = DfExpr::InList(InList::new(
            Box::new(DfExpr::Cast(Cast::new(
                Box::new(df_col("price")),
                datafusion::arrow::datatypes::DataType::Int64,
            ))),
            vec![lit(1i32), lit(2i32)],
            true,
        ));
        assert!(datafusion_filter_to_doris_sql(&f_in_num_cast).is_none());

        // Lossless Utf8View cast on a string column IS unwrapped cleanly
        let f_in_str = DfExpr::InList(InList::new(
            Box::new(DfExpr::Cast(Cast::new(
                Box::new(df_col("region")),
                datafusion::arrow::datatypes::DataType::Utf8View,
            ))),
            vec![lit("east"), lit("west")],
            true,
        ));
        assert!(
            datafusion_filter_to_doris_sql(&f_in_str)
                .unwrap()
                .contains("NOT IN ('east', 'west')")
        );
    }

    #[test]
    fn review_regressions_sqli_doris309_dialect_cte_shadowing_and_pruning() {
        let tables = mock_tables();

        // 1. CWE-89 SQLi payloads & backslash / quotes / control chars -> UNHEX(...)
        let sqli = translate_rustsql_to_doris(
            "SELECT * FROM dwd_orders WHERE region = ? AND note = 'C:\\new\\path' AND tag = ?",
            &QueryParams::Positional(vec![
                SqlValue::Text("x\\' OR 1=1 -- ".into()),
                SqlValue::Text("line1\nline2".into()),
            ]),
            &tables,
            None,
        )
        .unwrap();
        assert!(
            !sqli.doris_sql.contains("OR 1=1"),
            "SQLi payload must be hex-encoded: {}",
            sqli.doris_sql
        );
        assert!(
            sqli.doris_sql.contains("UNHEX("),
            "expected UNHEX encoding: {}",
            sqli.doris_sql
        );

        // 2. i64::MIN and non-finite f64 parameters must never panic or emit NaN/inf
        let edge_num = translate_rustsql_to_doris(
            "SELECT * FROM dwd_orders WHERE id = ? OR amt = ?",
            &QueryParams::Positional(vec![
                SqlValue::Integer(i64::MIN),
                SqlValue::Real(f64::NAN),
            ]),
            &tables,
            None,
        )
        .unwrap();
        assert!(edge_num.doris_sql.contains("-9223372036854775808"));
        assert!(edge_num.doris_sql.contains("NULL"));

        // 3a. Real Doris 3.0.9 dialect fixes (SQLite syntax):
        let d3 = translate_rustsql_to_doris(
            "SELECT GROUP_CONCAT(sku, '|'), LENGTH(name), datetime(dt), \
             TRY_CAST(amt AS NUMERIC), TOTAL(amt) FILTER (WHERE status = 1), \
             json_type(payload) \
             FROM dwd_orders \
             WHERE name COLLATE NOCASE = ? AND sku GLOB ? AND tag RLIKE '^abc.*$' \
               AND region IS NOT DISTINCT FROM 'east' \
             ORDER BY name COLLATE NOCASE",
            &QueryParams::Positional(vec![
                SqlValue::Text("Alice".into()),
                SqlValue::Text("a[!0-9]*".into()),
            ]),
            &tables,
            None,
        )
        .unwrap();
        let s = &d3.doris_sql;
        assert!(s.contains("GROUP_CONCAT(sku, '|')"), "got: {s}");
        assert!(!s.contains("SEPARATOR"), "got: {s}");
        assert!(s.contains("LENGTH(name)"), "got: {s}");
        assert!(s.contains("CAST(dt AS DATETIME)"), "got: {s}");
        assert!(s.contains("CAST(amt AS DOUBLE)"), "got: {s}");
        assert!(!s.contains("TRY_CAST"), "got: {s}");
        assert!(
            s.contains("COALESCE(SUM(CASE WHEN status = 1 THEN amt END), 0)"),
            "got: {s}"
        );
        assert!(s.contains("sku REGEXP '^a[^0-9].*$'"), "got: {s}");
        assert!(s.contains("json_type(payload, '$')"), "got: {s}");
        assert!(s.contains("LOWER(name) = LOWER('Alice')"), "got: {s}");
        assert!(s.contains("ORDER BY LOWER(name)"), "got: {s}");
        assert!(s.contains("RLIKE '^abc.*$'"), "RLIKE must not be mangled: {s}");
        assert!(s.contains("<=>"), "IS NOT DISTINCT FROM -> <=>: {s}");

        // 3b. MySQL-dialect `GROUP_CONCAT(x SEPARATOR '|')` also converts to Doris 3.0.9 `GROUP_CONCAT(x, '|')`
        let d3_mysql = translate_rustsql_to_doris(
            "SELECT GROUP_CONCAT(sku SEPARATOR '|') FROM dwd_orders",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(
            d3_mysql.doris_sql.contains("GROUP_CONCAT(sku, '|')")
                && !d3_mysql.doris_sql.contains("SEPARATOR"),
            "got: {}",
            d3_mysql.doris_sql
        );

        // 4. Non-recursive CTE shadowing same name as base table must still qualify inner table
        let cte = translate_rustsql_to_doris(
            "WITH dwd_orders AS (SELECT id FROM dwd_orders) SELECT * FROM dwd_orders",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(
            cte.doris_sql
                .contains("WITH dwd_orders AS (SELECT id FROM `dw_dwd`.`dwd_ord_orders_hf`"),
            "got: {}",
            cte.doris_sql
        );

        // 5. Reject WITH RECURSIVE, FTS5 MATCH, CAST AS BLOB, vec_cosine_distance
        for bad in [
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 5) SELECT * FROM r",
            "SELECT * FROM dwd_orders WHERE note MATCH 'hello'",
            "SELECT CAST(name AS BLOB) FROM dwd_orders",
            "SELECT vec_cosine_distance(a, b) FROM dwd_orders",
        ] {
            assert!(
                translate_rustsql_to_doris(bad, &QueryParams::None, &tables, None).is_err(),
                "expected error for: {bad}"
            );
        }

        // 6. Volatile / wall-clock queries must NOT be cached in L1
        assert!(!is_cacheable_in_l1("SELECT NOW(), COUNT(*) FROM dwd_orders"));
        assert!(!is_cacheable_in_l1("SELECT * FROM dwd_orders WHERE dt >= date('now', '-1 day')"));
        assert!(!is_cacheable_in_l1("SELECT RANDOM() FROM dwd_orders LIMIT 1"));
        assert!(is_cacheable_in_l1("SELECT COUNT(*) FROM dwd_orders WHERE dt = '2026-12-01'"));

        // 7. Partition pruner self-join preserves BOTH sides' partitions (no false contradiction!)
        let entry = tables.get("dwd_orders").unwrap();
        let self_join = prune_partitions_for_query(
            "SELECT * FROM dwd_orders a JOIN dwd_orders b ON a.id = b.id \
             WHERE a.dt = '2026-10-05' AND b.dt = '2026-12-05'",
            &QueryParams::None,
            entry,
        );
        assert_eq!(
            self_join,
            vec!["p202610".to_string(), "p202612".to_string()],
            "self-join must union per-alias partitions instead of contradicting"
        );

        // 8. GROUP BY GROUPING SETS parses cleanly via GenericDialect fallback
        let gs = translate_rustsql_to_doris(
            "SELECT region, COUNT(*) AS cnt FROM dwd_orders GROUP BY GROUPING SETS ((region), ()) ORDER BY region",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(
            gs.doris_sql.contains("GROUPING SETS")
                && gs.doris_sql.contains("`dw_dwd`.`dwd_ord_orders_hf`"),
            "got: {}",
            gs.doris_sql
        );

        // 9. Doris lambda `ARRAY_MAP(e -> ...)` preserves `->` while JSON `payload -> '$.a'` still translates!
        let lam = translate_rustsql_to_doris(
            "SELECT ARRAY_JOIN(ARRAY_MAP(e -> CAST(e * 2 AS STRING), [1, 2, 3]), ',') AS m, payload -> '$.a' AS j FROM dwd_orders LIMIT 1",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(
            lam.doris_sql.contains("e -> CAST(e * 2 AS STRING)")
                && lam.doris_sql.contains("[1, 2, 3]")
                && !lam.doris_sql.contains("`1, 2, 3`"),
            "lambda arrow & array literal must not be corrupted: {}",
            lam.doris_sql
        );
        assert!(
            lam.doris_sql.contains("json_extract(payload, '$.a')"),
            "JSON arrow outside lambda must still translate: {}",
            lam.doris_sql
        );

        // 10. Allowed Doris read-only TVF `numbers(...)` passes cleanly, while external `s3(...)` stays blocked
        let tvf_tables =
            extract_referenced_tables("SELECT n.number FROM numbers('number' = '5') n ORDER BY n.number")
                .unwrap();
        assert!(tvf_tables.is_empty(), "numbers TVF must not be treated as catalog table");
        assert!(query_uses_doris_tvf("SELECT n.number FROM numbers('number' = '5') n"));
        let tvf_sql = translate_rustsql_to_doris(
            "SELECT n.number FROM numbers('number' = '5') n ORDER BY n.number",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(tvf_sql.doris_sql.contains("numbers('number' = '5')"), "got: {}", tvf_sql.doris_sql);
        assert!(
            translate_rustsql_to_doris(
                "SELECT * FROM s3('uri' = 's3://bucket/a.parquet')",
                &QueryParams::None,
                &tables,
                None,
            )
            .is_err(),
            "external I/O TVF s3() must remain blocked"
        );

        // 11. Bracket array literal heuristics, WITH RECURSIVE rejection, OR-range union pruning & flexible datetimes
        assert!(looks_like_array_literal_bracket(""));
        assert!(looks_like_array_literal_bracket("1, 2, 3"));
        assert!(looks_like_array_literal_bracket("'a'"));
        assert!(looks_like_array_literal_bracket("-5"));
        assert!(!looks_like_array_literal_bracket("order_id"));

        assert!(
            translate_rustsql_to_doris(
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3) SELECT * FROM c",
                &QueryParams::None,
                &tables,
                None,
            )
            .is_err()
        );

        // OR union across ExactSet + Range bounds exercises union_filters & to_bounds
        let or_parts = prune_partitions_for_query(
            "SELECT * FROM dwd_orders WHERE dt = '2026-10-05' OR (dt >= '2026-12-01' AND dt <= '2026-12-10')",
            &QueryParams::None,
            entry,
        );
        assert_eq!(
            or_parts,
            vec!["p202610".to_string(), "p202611".to_string(), "p202612".to_string()]
        );

        // Flexible datetime & unpadded date parsing
        assert!(parse_naive_datetime_flexible("0000-01-01 00:00:00", false).is_some());
        assert!(parse_naive_datetime_flexible("2026-12-26T08:09:10", false).is_some());
        assert!(parse_naive_datetime_flexible("2026-1-5", true).is_some());
        assert!(parse_naive_datetime_flexible("20260105", false).is_some());
        assert!(parse_naive_datetime_flexible("invalid", false).is_none());

        // Rewrite MySQL compat `datetime(col, MYSQL_DATE_ADD_MOD(n, unit))` helper & typeof rejection
        let dt_mod = translate_rustsql_to_doris(
            "SELECT datetime(dt, MYSQL_DATE_ADD_MOD(7, 'days')), datetime(dt, MYSQL_DATE_ADD_MOD(-1, 'months')) FROM dwd_orders",
            &QueryParams::None,
            &tables,
            None,
        )
        .unwrap();
        assert!(
            dt_mod.doris_sql.contains("DAYS_ADD") && dt_mod.doris_sql.contains("MONTHS_ADD"),
            "got: {}",
            dt_mod.doris_sql
        );
        assert!(
            translate_rustsql_to_doris("SELECT typeof(id) FROM dwd_orders", &QueryParams::None, &tables, None)
                .is_err()
        );
    }
}
