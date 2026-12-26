use crate::federated::catalog::{DorisPartitionMeta, FederatedTableEntry};
use crate::federated::doris_client::{escape_doris_ident, quote_doris_string};
use datafusion::sql::sqlparser::ast::{
    BinaryOperator, CastKind, DataType as SqlDataType, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArgumentClause, FunctionArgumentList, FunctionArguments, Ident,
    ObjectName, ObjectNamePart, Query, Select, SelectItem, SetExpr, Statement, TableFactor, Value,
    Visit, VisitMut, Visitor, VisitorMut,
};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::{QueryParams, Result, RustSqlError, SqlValue};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;

/// Table names referenced by a read-only SQL query (excluding CTE aliases).
pub fn extract_referenced_tables(sql: &str) -> Result<Vec<String>> {
    let dialect = SQLiteDialect {};
    let stmts = Parser::parse_sql(&dialect, sql)
        .map_err(|e| RustSqlError::Protocol(format!("SQL parse error: {e}")))?;
    if stmts.len() != 1 {
        return Err(RustSqlError::Protocol(
            "federated read query must be a single SELECT statement".to_string(),
        ));
    }
    let mut collector = TableCollector {
        cte_stack: Vec::new(),
        tables: Vec::new(),
    };
    let _ = stmts[0].visit(&mut collector);
    collector.tables.sort();
    collector.tables.dedup();
    Ok(collector.tables)
}

struct TableCollector {
    cte_stack: Vec<HashSet<String>>,
    tables: Vec<String>,
}

impl TableCollector {
    fn is_cte(&self, lower: &str) -> bool {
        self.cte_stack.iter().any(|s| s.contains(lower))
    }
}

impl Visitor for TableCollector {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let mut scope = HashSet::new();
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                scope.insert(cte.alias.name.value.to_ascii_lowercase());
            }
        }
        self.cte_stack.push(scope);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.cte_stack.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, .. } = tf {
            let tbl = object_name_last(name).to_ascii_lowercase();
            if !tbl.is_empty() && !self.is_cte(&tbl) {
                self.tables.push(tbl);
            }
        }
        ControlFlow::Continue(())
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
    let dialect = SQLiteDialect {};
    let mut stmts = Parser::parse_sql(&dialect, sql)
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

    // Serialize AST using MySQL-style backtick quoting by normalizing ident quote_style first
    let mut rendered = query.to_string();

    // Inject `PARTITION(p1, p2)` right after replaced table names when requested
    if let Some(ov) = partition_overrides {
        for (local_lower, part_list) in ov {
            if part_list.is_empty() {
                continue;
            }
            if let Some(entry) = tables.get(local_lower) {
                let target_fqn = format!(
                    "{}.{}",
                    escape_doris_ident(&entry.src_db),
                    escape_doris_ident(&entry.src_table)
                );
                let part_clause = format!(
                    " PARTITION({})",
                    part_list
                        .iter()
                        .map(|p| escape_doris_ident(p))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                rendered = inject_partition_clause_after_fqn(&rendered, &target_fqn, &part_clause);
            }
        }
    }

    let mut refs = translator.referenced_tables;
    refs.sort();
    refs.dedup();
    Ok(TranslatedDorisQuery {
        doris_sql: rendered,
        referenced_tables: refs,
    })
}

fn inject_partition_clause_after_fqn(sql: &str, fqn: &str, part_clause: &str) -> String {
    // Only replace occurrences outside single-quoted string literals
    let bytes = sql.as_bytes();
    let fqn_len = fqn.len();
    let mut out = String::with_capacity(sql.len() + part_clause.len() * 2);
    let mut i = 0usize;
    let mut in_single = false;
    while i < bytes.len() {
        if in_single {
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let nch = sql[i..].chars().next().unwrap();
                out.push(nch);
                i += nch.len_utf8();
            } else if ch == '\'' {
                if i < bytes.len() && bytes[i] == b'\'' {
                    out.push('\'');
                    i += 1;
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if sql[i..].starts_with(fqn) {
            out.push_str(fqn);
            out.push_str(part_clause);
            i += fqn_len;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct DorisSqlTranslator<'a> {
    params: &'a QueryParams,
    next_pos_idx: usize,
    exact_named: HashMap<String, &'a SqlValue>,
    bare_named: HashMap<String, &'a SqlValue>,
    tables: &'a HashMap<String, Arc<FederatedTableEntry>>,
    _partition_overrides: Option<&'a HashMap<String, Vec<String>>>,
    cte_stack: Vec<HashSet<String>>,
    referenced_tables: Vec<String>,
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
            _partition_overrides: partition_overrides,
            cte_stack: Vec::new(),
            referenced_tables: Vec::new(),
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

        // Fail fast on SQLite-only extensions that have no Doris equivalent
        if matches!(
            lower.as_str(),
            "vec_cosine_similarity"
                | "vec_l2_distance"
                | "vec_dot_product"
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
        if let Some(filter_expr) = func.filter.take() {
            if let FunctionArguments::List(ref mut list) = func.args {
                if lower == "count"
                    && (list.args.is_empty()
                        || matches!(
                            list.args.first(),
                            Some(FunctionArg::Unnamed(FunctionArgExpr::Wildcard))
                        ))
                {
                    // COUNT(*) FILTER (WHERE cond) -> SUM(IF(cond, 1, 0))
                    func.name = unquoted_object_name("SUM");
                    list.args = vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(make_fn(
                        "IF",
                        vec![*filter_expr, int_expr(1), int_expr(0)],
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
            "max" | "min" => {
                if let FunctionArguments::List(ref list) = func.args
                    && list.args.len() >= 2
                {
                    func.name =
                        unquoted_object_name(if lower == "max" { "GREATEST" } else { "LEAST" });
                }
            }
            "sum" => {
                // SQLite idiom: `SUM(status = 1)` or `SUM(a > 0 AND b IS NOT NULL)` -> `SUM(IF(cond, 1, 0))`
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
            "group_concat" => {
                // SQLite `GROUP_CONCAT(x, ',')` -> Doris `GROUP_CONCAT(x SEPARATOR ',')`
                if let FunctionArguments::List(ref mut list) = func.args
                    && list.args.len() == 2
                {
                    let sep_arg = list.args.pop().unwrap();
                    if let FunctionArg::Unnamed(FunctionArgExpr::Expr(sep_expr)) = sep_arg {
                        list.clauses.push(FunctionArgumentClause::Separator(
                            match sep_expr {
                                Expr::Value(v) => v,
                                other => Value::SingleQuotedString(other.to_string()).into(),
                            },
                        ));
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
                        let dt_expr = match translate_sqlite_time_expr(&raw_args[1], &raw_args[2..], true) {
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
            "date" | "datetime" => {
                if let FunctionArguments::List(ref mut list) = func.args
                    && !list.args.is_empty()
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
                        let is_dt = lower == "datetime";
                        match translate_sqlite_time_expr(&raw_args[0], &raw_args[1..], is_dt) {
                            Ok(Expr::Function(new_fn)) => {
                                *func = new_fn;
                            }
                            Ok(other_expr) => {
                                // Wrap in TO_DATE / CAST(x AS DATETIME)
                                if is_dt {
                                    func.name = unquoted_object_name("CAST");
                                } else {
                                    func.name = unquoted_object_name("TO_DATE");
                                    list.args =
                                        vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(other_expr))];
                                }
                            }
                            Err(e) => return self.fail(e),
                        }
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

impl<'a> VisitorMut for DorisSqlTranslator<'a> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let mut scope = HashSet::new();
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                scope.insert(cte.alias.name.value.to_ascii_lowercase());
            }
        }
        if let SetExpr::Select(sel) = query.body.as_mut() {
            for item in &mut sel.projection {
                if let SelectItem::ExprWithAlias { alias, .. } = item
                    && alias.quote_style == Some('"')
                {
                    alias.quote_style = Some('`');
                }
            }
        }
        self.cte_stack.push(scope);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
        self.cte_stack.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &mut TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, alias, .. } = tf {
            let local_orig = object_name_last(name);
            let lower = local_orig.to_ascii_lowercase();
            if self.is_cte(&lower) {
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
            *name = ObjectName(vec![
                ObjectNamePart::Identifier(Ident::with_quote('`', &entry.src_db)),
                ObjectNamePart::Identifier(Ident::with_quote('`', &entry.src_table)),
            ]);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        // Normalize identifier quotes `"col"` -> `` `col` ``
        match expr {
            Expr::Identifier(id) => {
                if id.quote_style == Some('"') {
                    id.quote_style = Some('`');
                }
            }
            Expr::CompoundIdentifier(ids) => {
                for id in ids.iter_mut() {
                    if id.quote_style == Some('"') {
                        id.quote_style = Some('`');
                    }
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
            }
            Expr::Collate { expr: inner, .. } => {
                // Strip `COLLATE NOCASE` (Doris uses UTF-8 collation)
                let unwrapped = std::mem::replace(inner.as_mut(), Expr::Value(Value::Null.into()));
                *expr = unwrapped;
            }
            Expr::MatchAgainst { .. } => {
                return self.fail(RustSqlError::Protocol(
                    "FTS5 MATCH is not supported for Doris upstream passthrough".to_string(),
                ));
            }
            Expr::BinaryOp { left, op, right } => match op {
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
                BinaryOperator::Arrow => {
                    let l = std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into()));
                    let r = std::mem::replace(right.as_mut(), Expr::Value(Value::Null.into()));
                    *expr = make_fn("json_extract", vec![l, r]);
                }
                BinaryOperator::LongArrow => {
                    let l = std::mem::replace(left.as_mut(), Expr::Value(Value::Null.into()));
                    let r = std::mem::replace(right.as_mut(), Expr::Value(Value::Null.into()));
                    *expr = make_fn("json_extract_string", vec![l, r]);
                }
                BinaryOperator::Glob => {
                    if let Some(pat) = extract_string_literal(right) {
                        let regex_pat = glob_to_regex(&pat);
                        *expr = Expr::RLike {
                            negated: false,
                            expr: Box::new(std::mem::replace(
                                left.as_mut(),
                                Expr::Value(Value::Null.into()),
                            )),
                            pattern: Box::new(str_expr(&regex_pat)),
                            regexp: true,
                        };
                    }
                }
                _ => {}
            },
            Expr::RLike {
                negated,
                expr: target,
                pattern,
                regexp: false,
            } => {
                // SQLite `GLOB` parses as `RLike { regexp: false }` or `Like` depending on parser;
                // convert glob pattern literal to regex if possible.
                if let Some(pat) = extract_string_literal(pattern) {
                    let regex_pat = glob_to_regex(&pat);
                    *expr = Expr::RLike {
                        negated: *negated,
                        expr: Box::new(std::mem::replace(
                            target.as_mut(),
                            Expr::Value(Value::Null.into()),
                        )),
                        pattern: Box::new(str_expr(&regex_pat)),
                        regexp: true,
                    };
                }
            }
            Expr::Cast {
                kind: CastKind::Cast | CastKind::TryCast,
                data_type,
                ..
            } => {
                translate_cast_type(data_type);
            }
            Expr::Function(func) => {
                // Handle `total(x)` -> `COALESCE(SUM(x), 0.0)` and `julianday(x)` -> arithmetic expression
                let lower = object_name_last(&func.name).to_ascii_lowercase();
                if lower == "total"
                    && let FunctionArguments::List(ref list) = func.args
                    && list.args.len() == 1
                    && let FunctionArg::Unnamed(FunctionArgExpr::Expr(inner)) = &list.args[0]
                {
                    let sum_fn = make_fn("SUM", vec![inner.clone()]);
                    *expr = make_fn("COALESCE", vec![sum_fn, float_expr(0.0)]);
                    return ControlFlow::Continue(());
                }
                if lower == "julianday"
                    && let FunctionArguments::List(ref list) = func.args
                    && !list.args.is_empty()
                    && let FunctionArg::Unnamed(FunctionArgExpr::Expr(inner)) = &list.args[0]
                {
                    let unix = make_fn("UNIX_TIMESTAMP", vec![inner.clone()]);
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
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr {
            return self.translate_function(func);
        }
        ControlFlow::Continue(())
    }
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
        SqlDataType::Real | SqlDataType::Float(_) => *dt = SqlDataType::Double(
            datafusion::sql::sqlparser::ast::ExactNumberInfo::None,
        ),
        SqlDataType::Text
        | SqlDataType::Char(_)
        | SqlDataType::Varchar(_)
        | SqlDataType::String(_) => {
            *dt = SqlDataType::String(None);
        }
        SqlDataType::Numeric(info) => {
            *dt = SqlDataType::Decimal(*info);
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
    let mut cur = if extract_string_literal(base_arg)
        .is_some_and(|s| s.eq_ignore_ascii_case("now"))
    {
        if is_datetime {
            make_fn("NOW", vec![])
        } else {
            make_fn("CURDATE", vec![])
        }
    } else {
        base_arg.clone()
    };

    for m in modifiers {
        let Some(mod_str) = extract_string_literal(m) else {
            return Err(RustSqlError::Protocol(
                "SQLite date/strftime modifiers must be string literals for Doris translation"
                    .to_string(),
            ));
        };
        let lower = mod_str.trim().to_ascii_lowercase();
        if lower == "localtime" || lower == "+8 hours" {
            // Doris runs in Asia/Shanghai (+08:00) natively; skip redundant UTC->+8h shift on NOW()/CURDATE()
            if matches!(
                &cur,
                Expr::Function(f) if {
                    let n = object_name_last(&f.name);
                    n.eq_ignore_ascii_case("NOW") || n.eq_ignore_ascii_case("CURDATE")
                }
            ) {
                continue;
            }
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
        // Parse `[+-]N unit` such as `-7 days`, `-30 days`, `+1 month`, `-2 hours`
        let parts: Vec<&str> = lower.split_whitespace().collect();
        if parts.len() == 2
            && let Ok(delta) = parts[0].parse::<i64>()
        {
            let (fn_name, abs_val) = if delta < 0 {
                ("DATE_SUB", -delta)
            } else {
                ("DATE_ADD", delta)
            };
            let unit_fn = match parts[1].trim_end_matches('s') {
                "day" => "DAYS_ADD",
                "month" => "MONTHS_ADD",
                "year" => "YEARS_ADD",
                "hour" => "HOURS_ADD",
                "minute" => "MINUTES_ADD",
                "second" => "SECONDS_ADD",
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported SQLite date modifier unit '{other}'"
                    )));
                }
            };
            let _ = (fn_name, abs_val);
            // Doris natively supports DAYS_ADD(expr, -30), MONTHS_ADD(expr, -1), HOURS_ADD(expr, 8), etc.!
            cur = make_fn(unit_fn, vec![cur, int_expr(delta)]);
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
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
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
        ),
        Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::InList { .. }
        | Expr::Between { .. }
        | Expr::Like { .. }
        | Expr::ILike { .. }
        | Expr::RLike { .. } => true,
        Expr::UnaryOp {
            op: datafusion::sql::sqlparser::ast::UnaryOperator::Not,
            ..
        } => true,
        Expr::Nested(inner) => is_boolean_expr(inner),
        _ => false,
    }
}

fn sql_value_to_doris_expr(v: &SqlValue) -> Expr {
    match v {
        SqlValue::Null => Expr::Value(Value::Null.into()),
        SqlValue::Integer(n) => int_expr(*n),
        SqlValue::Real(f) => float_expr(*f),
        SqlValue::Text(s) => {
            // `quote_doris_string` wraps in single quotes; sqlparser Value::SingleQuotedString
            // emits single quotes itself, so store raw text and let sqlparser escape `'`.
            Expr::Value(Value::SingleQuotedString(s.clone()).into())
        }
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
            expr: Box::new(Expr::Value(Value::Number((-n).to_string(), false).into())),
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
// Conservative AST Partition Pruner & Latest-Snapshot Matcher
// ---------------------------------------------------------------------------

/// Extracted predicate summary on a single partition / snapshot column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionFilterSummary {
    /// No safe static bound could be extracted; must conservatively scan all partitions.
    Unbounded,
    /// Exact set of allowed literal values (`col = 'a'` or `col IN ('a', 'b')`).
    ExactSet(BTreeSet<String>),
    /// Closed/open string-comparable range (`lo` / `hi` with inclusivity flags).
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
        if part.is_unpartitioned_single() {
            return true;
        }
        match self {
            Self::Unbounded => true,
            Self::ExactSet(vals) => vals.iter().any(|v| value_in_half_open_range(v, part)),
            Self::Range { lo, hi } => ranges_overlap(lo.as_ref(), hi.as_ref(), part),
        }
    }
}

fn value_in_half_open_range(val: &str, part: &DorisPartitionMeta) -> bool {
    if let Some(ref p_lo) = part.range_lo
        && val < p_lo.as_str()
    {
        return false;
    }
    if let Some(ref p_hi) = part.range_hi
        && val >= p_hi.as_str()
    {
        return false;
    }
    true
}

fn ranges_overlap(
    q_lo: Option<&(String, bool)>,
    q_hi: Option<&(String, bool)>,
    part: &DorisPartitionMeta,
) -> bool {
    // Partition is [p_lo, p_hi).
    if let (Some((ql, _)), Some(ph)) = (q_lo, part.range_hi.as_deref()) {
        // Query starts at or after partition's exclusive upper bound => disjoint
        if ql.as_str() >= ph {
            return false;
        }
    }
    if let (Some((qh, qh_inc)), Some(pl)) = (q_hi, part.range_lo.as_deref()) {
        // Query ends before partition's inclusive lower bound => disjoint
        if qh.as_str() < pl || (!qh_inc && qh.as_str() == pl) {
            return false;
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
    let summary = extract_column_filter_summary(sql, params, &table_entry.local_name, part_col);
    let matched: Vec<String> = table_entry
        .partitions
        .values()
        .filter(|p| {
            (p.row_count > 0 || p.visible_version > 1 || p.is_unpartitioned_single())
                && summary.might_match_partition(p)
        })
        .map(|p| p.partition_name.clone())
        .collect();
    matched
}

/// Extract a conservative filter summary on `target_col` for `target_table` from `sql`.
pub fn extract_column_filter_summary(
    sql: &str,
    params: &QueryParams,
    target_table: &str,
    target_col: &str,
) -> PartitionFilterSummary {
    let dialect = SQLiteDialect {};
    let Ok(stmts) = Parser::parse_sql(&dialect, sql) else {
        return PartitionFilterSummary::Unbounded;
    };
    let Some(Statement::Query(query)) = stmts.first() else {
        return PartitionFilterSummary::Unbounded;
    };
    // Resolve params into a lookup table
    let resolver = ParamResolver::new(params);
    let mut found: Vec<PartitionFilterSummary> = Vec::new();
    collect_select_filters(
        query.body.as_ref(),
        target_table,
        target_col,
        &resolver,
        &mut found,
    );
    if found.is_empty() {
        return PartitionFilterSummary::Unbounded;
    }
    // If the table is referenced multiple times (e.g. UNION ALL), union all extracted filters
    let mut combined = found[0].clone();
    for f in &found[1..] {
        combined = union_filters(combined, f.clone());
    }
    combined
}

fn collect_select_filters(
    body: &SetExpr,
    target_table: &str,
    target_col: &str,
    params: &ParamResolver<'_>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    match body {
        SetExpr::Select(sel) => {
            collect_from_single_select(sel, target_table, target_col, params, out);
        }
        SetExpr::SetOperation { left, right, .. } => {
            collect_select_filters(left, target_table, target_col, params, out);
            collect_select_filters(right, target_table, target_col, params, out);
        }
        SetExpr::Query(q) => {
            collect_select_filters(q.body.as_ref(), target_table, target_col, params, out);
        }
        _ => {}
    }
}

fn collect_from_single_select(
    sel: &Select,
    target_table: &str,
    target_col: &str,
    params: &ParamResolver<'_>,
    out: &mut Vec<PartitionFilterSummary>,
) {
    // Detect aliases bound to `target_table` in this SELECT (including RLS derived subqueries!)
    let mut aliases: HashSet<String> = HashSet::new();
    let mut matched_here = false;
    for twj in &sel.from {
        check_table_factor_for_target(
            &twj.relation,
            target_table,
            target_col,
            params,
            &mut aliases,
            &mut matched_here,
            out,
        );
        for j in &twj.joins {
            check_table_factor_for_target(
                &j.relation,
                target_table,
                target_col,
                params,
                &mut aliases,
                &mut matched_here,
                out,
            );
        }
    }
    if matched_here {
        let single_table = sel.from.len() == 1 && sel.from[0].joins.is_empty();
        if let Some(ref wh) = sel.selection {
            out.push(eval_expr_filter(
                wh,
                target_col,
                &aliases,
                single_table,
                params,
            ));
        } else {
            out.push(PartitionFilterSummary::Unbounded);
        }
    }
}

fn check_table_factor_for_target(
    tf: &TableFactor,
    target_table: &str,
    target_col: &str,
    params: &ParamResolver<'_>,
    aliases: &mut HashSet<String>,
    matched_here: &mut bool,
    out: &mut Vec<PartitionFilterSummary>,
) {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tname = object_name_last(name).to_ascii_lowercase();
            if tname == target_table.to_ascii_lowercase() {
                *matched_here = true;
                aliases.insert(tname);
                if let Some(al) = alias {
                    aliases.insert(al.name.value.to_ascii_lowercase());
                }
            }
        }
        TableFactor::Derived {
            subquery, alias, ..
        } => {
            // SecurityManager wraps restricted tables in `(SELECT ... FROM target_table WHERE rls) AS alias`.
            // If outer query filters on `alias.dt`, treat it as filtering `target_table` too AND recurse.
            let mut inner_out = Vec::new();
            collect_select_filters(
                subquery.body.as_ref(),
                target_table,
                target_col,
                params,
                &mut inner_out,
            );
            if !inner_out.is_empty() {
                // Only bubble up outer predicates if this derived query directly wraps target_table
                *matched_here = true;
                if let Some(al) = alias {
                    aliases.insert(al.name.value.to_ascii_lowercase());
                }
                // Intersect inner RLS predicates with outer predicates by pushing inner if constrained
                for f in inner_out {
                    if f != PartitionFilterSummary::Unbounded {
                        out.push(f);
                    }
                }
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
    params: &ParamResolver<'_>,
) -> PartitionFilterSummary {
    match expr {
        Expr::Nested(inner) => eval_expr_filter(inner, target_col, aliases, single_table, params),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            let l = eval_expr_filter(left, target_col, aliases, single_table, params);
            let r = eval_expr_filter(right, target_col, aliases, single_table, params);
            intersect_filters(l, r)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => {
            let l = eval_expr_filter(left, target_col, aliases, single_table, params);
            let r = eval_expr_filter(right, target_col, aliases, single_table, params);
            union_filters(l, r)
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
                    let lo_ok = lo
                        .as_ref()
                        .is_none_or(|(l, inc)| if *inc { v >= l } else { v > l });
                    let hi_ok = hi
                        .as_ref()
                        .is_none_or(|(h, inc)| if *inc { v <= h } else { v < h });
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
                (Some((v1, i1)), Some((v2, i2))) => {
                    if v1 > v2 {
                        Some((v1, i1))
                    } else if v2 > v1 {
                        Some((v2, i2))
                    } else {
                        Some((v1, i1 && i2))
                    }
                }
            };
            let hi = match (h1, h2) {
                (None, x) | (x, None) => x,
                (Some((v1, i1)), Some((v2, i2))) => {
                    if v1 < v2 {
                        Some((v1, i1))
                    } else if v2 < v1 {
                        Some((v2, i2))
                    } else {
                        Some((v1, i1 && i2))
                    }
                }
            };
            PartitionFilterSummary::Range { lo, hi }
        }
    }
}

fn union_filters(a: PartitionFilterSummary, b: PartitionFilterSummary) -> PartitionFilterSummary {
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
            let (l1, h1) = to_bounds(&a);
            let (l2, h2) = to_bounds(&b);
            let lo = match (l1, l2) {
                (Some((v1, i1)), Some((v2, i2))) => {
                    if v1 < v2 {
                        Some((v1, i1))
                    } else if v2 < v1 {
                        Some((v2, i2))
                    } else {
                        Some((v1, i1 || i2))
                    }
                }
                _ => None,
            };
            let hi = match (h1, h2) {
                (Some((v1, i1)), Some((v2, i2))) => {
                    if v1 > v2 {
                        Some((v1, i1))
                    } else if v2 > v1 {
                        Some((v2, i2))
                    } else {
                        Some((v1, i1 || i2))
                    }
                }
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

fn to_bounds(
    f: &PartitionFilterSummary,
) -> (Option<(String, bool)>, Option<(String, bool)>) {
    match f {
        PartitionFilterSummary::Unbounded => (None, None),
        PartitionFilterSummary::ExactSet(s) => {
            let min = s.iter().next().cloned().map(|v| (v, true));
            let max = s.iter().next_back().cloned().map(|v| (v, true));
            (min, max)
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
}

impl<'a> ParamResolver<'a> {
    fn new(params: &'a QueryParams) -> Self {
        Self { params }
    }

    fn resolve_str(&self, ph: &str) -> Option<String> {
        let val = if let Some(num) = ph.strip_prefix('?') {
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
            Value::Placeholder(ph) => params.resolve_str(ph),
            _ => None,
        },
        Expr::Cast { expr: inner, .. } | Expr::Nested(inner) => eval_constant_str(inner, params),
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
        DfExpr::Cast(c) => datafusion_filter_to_doris_sql(&c.expr),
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
        assert!(out.contains("SUM(IF(amt > 100, 1, 0))"), "got: {out}");
        assert!(out.contains("COALESCE(SUM(amt), 0)"), "got: {out}");
        assert!(out.contains("GREATEST(amt, 0)"), "got: {out}");
        assert!(out.contains("SEPARATOR ','"), "got: {out}");
        assert!(out.contains("CAST(order_id AS BIGINT)"), "got: {out}");
        assert!(out.contains("CAST(name AS STRING)"), "got: {out}");
        assert!(out.contains("json_extract_string(payload, '$.src')"), "got: {out}");
        assert!(out.contains("DAYS_ADD(CURDATE(), -30)"), "got: {out}");
        assert!(!out.contains("COLLATE"), "got: {out}");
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
        assert!(s.contains("SUM(IF("), "FILTER (WHERE): {s}");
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

        let f_in = DfExpr::InList(InList::new(
            Box::new(DfExpr::Cast(Cast::new(
                Box::new(df_col("id")),
                datafusion::arrow::datatypes::DataType::Int64,
            ))),
            vec![lit(1i32), lit(2i32)],
            true,
        ));
        assert!(datafusion_filter_to_doris_sql(&f_in).unwrap().contains("NOT IN (1, 2)"));
    }
}
