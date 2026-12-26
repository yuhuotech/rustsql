use super::access::object_name_last_ident;
use crate::columnar::ColumnarStore;
use crate::olap::is_supported_olap_function;
use datafusion::common::ScalarValue;
use datafusion::sql::sqlparser::ast::{
    BinaryOperator, CastKind, DataType as SqlDataType, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArgumentClause, FunctionArgumentList, FunctionArguments, Ident,
    JoinConstraint, JoinOperator, LimitClause, ObjectName, ObjectNamePart, Offset, OffsetRows,
    OrderByExpr, OrderByKind, OrderBySort, Query, SelectItem, SelectItemQualifiedWildcardKind,
    SetExpr, TableFactor, UnaryOperator, Value, VisitMut, VisitorMut, WindowType,
};
use rustsql_common::{QueryParams, SqlValue};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

fn apply_sqlite_nulls_ordering(exprs: &mut [OrderByExpr]) {
    for o in exprs.iter_mut() {
        if o.options.nulls_first.is_none() {
            let is_desc = matches!(o.options.sort, Some(OrderBySort::Desc));
            o.options.nulls_first = Some(!is_desc);
        }
    }
}

struct OlapRewriteVisitor<'a> {
    cte_stack: Vec<HashSet<String>>,
    referenced_tables: Vec<String>,
    referenced_cols: HashSet<String>,
    has_wildcard: bool,
    has_agg_or_group: bool,
    has_join: bool,
    has_window: bool,
    has_subquery_or_setop: bool,
    has_vector_scan: bool,
    unsupported_reason: Option<String>,
    params: &'a QueryParams,
    next_pos_idx: usize,
    exact_named_map: HashMap<String, &'a SqlValue>,
    bare_named_map: HashMap<String, Option<&'a SqlValue>>,
    df_params: Vec<ScalarValue>,
    df_text_param_idx: HashMap<String, usize>,
    df_blob_param_idx: HashMap<Vec<u8>, usize>,
    federated_mode: bool,
}

impl<'a> OlapRewriteVisitor<'a> {
    fn new(params: &'a QueryParams) -> Self {
        let mut exact_named_map = HashMap::new();
        let mut bare_named_map: HashMap<String, Option<&'a SqlValue>> = HashMap::new();
        if let QueryParams::Named(pairs) = params {
            for (k, v) in pairs {
                if k.starts_with(':') || k.starts_with('@') || k.starts_with('$') {
                    exact_named_map.insert(k.clone(), v);
                } else {
                    bare_named_map
                        .entry(k.clone())
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(v));
                }
            }
        }
        Self {
            cte_stack: Vec::new(),
            referenced_tables: Vec::new(),
            referenced_cols: HashSet::new(),
            has_wildcard: false,
            has_agg_or_group: false,
            has_join: false,
            has_window: false,
            has_subquery_or_setop: false,
            has_vector_scan: false,
            unsupported_reason: None,
            params,
            next_pos_idx: 0,
            exact_named_map,
            bare_named_map,
            df_params: Vec::new(),
            df_text_param_idx: HashMap::new(),
            df_blob_param_idx: HashMap::new(),
            federated_mode: false,
        }
    }

    fn push_text_param(&mut self, s: String) -> Expr {
        let idx = if let Some(&existing) = self.df_text_param_idx.get(&s) {
            existing
        } else {
            self.df_params.push(ScalarValue::Utf8(Some(s.clone())));
            let new_idx = self.df_params.len();
            self.df_text_param_idx.insert(s, new_idx);
            new_idx
        };
        Expr::Value(Value::Placeholder(format!("${idx}")).into())
    }

    fn push_blob_param(&mut self, b: Vec<u8>) -> Expr {
        let idx = if let Some(&existing) = self.df_blob_param_idx.get(&b) {
            existing
        } else {
            self.df_params.push(ScalarValue::Binary(Some(b.clone())));
            let new_idx = self.df_params.len();
            self.df_blob_param_idx.insert(b, new_idx);
            new_idx
        };
        Expr::Value(Value::Placeholder(format!("${idx}")).into())
    }

    fn is_cte_in_scope(&self, lower_name: &str) -> bool {
        self.cte_stack.iter().any(|scope| scope.contains(lower_name))
    }

    fn reject(&mut self, reason: impl Into<String>) -> ControlFlow<()> {
        self.unsupported_reason = Some(reason.into());
        ControlFlow::Break(())
    }

    fn peek_placeholder_is_ascii_text(&self, placeholder: &str, lhs_has_no_placeholders: bool) -> bool {
        let val: Option<&SqlValue> = if placeholder == "?" {
            if !lhs_has_no_placeholders {
                return false;
            }
            match self.params {
                QueryParams::Positional(vals) => vals.get(self.next_pos_idx),
                _ => None,
            }
        } else if let Some(num_str) = placeholder.strip_prefix('?') {
            let idx = num_str.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
            match (self.params, idx) {
                (QueryParams::Positional(vals), Some(i)) => vals.get(i),
                _ => None,
            }
        } else if placeholder.starts_with(':')
            || placeholder.starts_with('@')
            || placeholder.starts_with('$')
        {
            self.exact_named_map
                .get(placeholder)
                .copied()
                .or_else(|| self.bare_named_map.get(&placeholder[1..]).copied().flatten())
        } else {
            None
        };
        // `sqlite_like_ascii` matches SQLite LIKE semantics exactly for ASCII patterns
        // (including literal `\`, ASCII-only case folding, and UTF-8 `_` matching).
        matches!(val, Some(SqlValue::Text(s)) if s.is_ascii())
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
                let v = vals.get(idx)?;
                self.next_pos_idx = self.next_pos_idx.max(idx + 1);
                v
            } else {
                return None;
            }
        } else if placeholder.starts_with(':')
            || placeholder.starts_with('@')
            || placeholder.starts_with('$')
        {
            if let Some(exact) = self.exact_named_map.get(placeholder) {
                exact
            } else {
                let bare = &placeholder[1..];
                (*self.bare_named_map.get(bare)?)?
            }
        } else {
            return None;
        };

        match val {
            SqlValue::Text(s) => Some(self.push_text_param(s.clone())),
            SqlValue::Blob(b) => Some(self.push_blob_param(b.clone())),
            _ => sql_value_to_ast_expr(val),
        }
    }

    fn rewrite_function(&mut self, func: &mut Function) -> ControlFlow<()> {
        let mut fname = object_name_last_ident(&func.name).to_ascii_lowercase();

        if let FunctionArguments::List(ref mut arg_list) = func.args {
            if arg_list.args.len() >= 2 && (fname == "max" || fname == "min") {
                let target = if fname == "max" {
                    "sqlite_scalar_max"
                } else {
                    "sqlite_scalar_min"
                };
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "greatest" || fname == "least" {
                let target = if fname == "greatest" {
                    "sqlite_scalar_max"
                } else {
                    "sqlite_scalar_min"
                };
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "left" || fname == "right" {
                let target = if fname == "left" {
                    "mysql_left"
                } else {
                    "mysql_right"
                };
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "coalesce" {
                let target = "sqlite_coalesce";
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "nullif" {
                let target = "sqlite_nullif";
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "substr" || fname == "substring" {
                let target = "sqlite_substr";
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if fname == "round" {
                let target = "sqlite_round";
                func.name = ObjectName::from(vec![Ident::new(target)]);
                fname = target.to_string();
            }

            if matches!(fname.as_str(), "sum" | "avg" | "total")
                && arg_list.args.len() == 1
                && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(arg_expr))) =
                    arg_list.args.first_mut()
            {
                rewrite_bool_to_int_for_sum(arg_expr);
            }

            for clause in &mut arg_list.clauses {
                if let FunctionArgumentClause::OrderBy(order_exprs) = clause {
                    apply_sqlite_nulls_ordering(order_exprs);
                }
            }
        }

        if let Some(WindowType::WindowSpec(spec)) = &mut func.over {
            apply_sqlite_nulls_ordering(&mut spec.order_by);
        }
        if !func.within_group.is_empty() {
            apply_sqlite_nulls_ordering(&mut func.within_group);
        }

        if is_aggregate_function_name(&fname) {
            self.has_agg_or_group = true;
        }
        if matches!(
            fname.as_str(),
            "vec_cosine_distance"
                | "vec_cosine_similarity"
                | "vec_l2_distance"
                | "vec_dot"
                | "vec_norm"
        ) {
            self.has_vector_scan = true;
        }
        if func.over.is_some() {
            self.has_window = true;
        }
        if !is_supported_olap_function(&fname) {
            return self.reject(format!("unsupported OLAP function '{fname}'"));
        }
        ControlFlow::Continue(())
    }
}

impl VisitorMut for OlapRewriteVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let mut local_ctes = HashSet::new();
        if let Some(with) = &mut query.with {
            if with.recursive {
                return self.reject("recursive CTE routed to SQLite");
            }
            for cte in &mut with.cte_tables {
                let lower = cte.alias.name.value.to_ascii_lowercase();
                cte.alias.name = Ident::with_quote('"', lower.clone());
                for col in &mut cte.alias.columns {
                    col.name = Ident::with_quote('"', col.name.value.to_ascii_lowercase());
                }
                local_ctes.insert(lower);
            }
        }
        self.cte_stack.push(local_ctes);

        if let Some(ref mut ob) = query.order_by
            && let OrderByKind::Expressions(ref mut exprs) = ob.kind
        {
            apply_sqlite_nulls_ordering(exprs);
        }

        match query.body.as_mut() {
            SetExpr::Select(sel) => {
                for item in &mut sel.projection {
                    match item {
                        SelectItem::Wildcard(_) => {
                            self.has_wildcard = true;
                        }
                        SelectItem::QualifiedWildcard(kind, _) => {
                            self.has_wildcard = true;
                            if let SelectItemQualifiedWildcardKind::ObjectName(obj_name) = kind {
                                for p in &mut obj_name.0 {
                                    if let ObjectNamePart::Identifier(ident) = p {
                                        ident.value = ident.value.to_ascii_lowercase();
                                        ident.quote_style = Some('"');
                                    }
                                }
                            }
                        }
                        SelectItem::ExprWithAlias { alias, .. } => {
                            alias.value = alias.value.to_ascii_lowercase();
                            alias.quote_style = Some('"');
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
                for twj in &mut sel.from {
                    if !twj.joins.is_empty() {
                        self.has_join = true;
                    }
                    for join in &mut twj.joins {
                        let constraint = match &mut join.join_operator {
                            JoinOperator::Join(c)
                            | JoinOperator::Inner(c)
                            | JoinOperator::Left(c)
                            | JoinOperator::LeftOuter(c)
                            | JoinOperator::Right(c)
                            | JoinOperator::RightOuter(c)
                            | JoinOperator::FullOuter(c)
                            | JoinOperator::Semi(c)
                            | JoinOperator::LeftSemi(c)
                            | JoinOperator::RightSemi(c)
                            | JoinOperator::Anti(c)
                            | JoinOperator::LeftAnti(c)
                            | JoinOperator::RightAnti(c)
                            | JoinOperator::CrossJoin(c) => Some(c),
                            _ => None,
                        };
                        if let Some(c) = constraint {
                            match c {
                                JoinConstraint::Natural => {
                                    self.has_wildcard = true;
                                }
                                JoinConstraint::Using(cols) => {
                                    for col in cols.iter_mut() {
                                        let lower =
                                            object_name_last_ident(col).to_ascii_lowercase();
                                        self.referenced_cols.insert(lower.clone());
                                        *col = ObjectName::from(vec![Ident::with_quote('"', lower)]);
                                    }
                                }
                                _ => {}
                            }
                        }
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

    fn post_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.cte_stack.pop();

        if let SetExpr::Select(sel) = query.body.as_mut() {
            expand_having_aggregate_aliases(sel);
        }

        if matches!(query.limit_clause, Some(LimitClause::OffsetCommaLimit { .. }))
            && let Some(LimitClause::OffsetCommaLimit { offset, limit }) =
                query.limit_clause.take()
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
                    return self.reject("schema-qualified table routed to SQLite");
                }
                let tbl = object_name_last_ident(name);
                let lower = tbl.to_ascii_lowercase();
                if lower.starts_with("sqlite_") || lower.starts_with("_rustsql_") {
                    return self.reject("system table routed to SQLite");
                }
                *name = ObjectName::from(vec![Ident::with_quote('"', lower.clone())]);
                if let Some(a) = alias {
                    a.name = Ident::with_quote('"', a.name.value.to_ascii_lowercase());
                    for col in &mut a.columns {
                        col.name = Ident::with_quote('"', col.name.value.to_ascii_lowercase());
                    }
                }
                if !self.is_cte_in_scope(&lower) && !self.referenced_tables.contains(&lower) {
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
                ident.value = lower.clone();
                if ident.quote_style.is_some() {
                    ident.quote_style = Some('"');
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
            Expr::Cast { expr: inner, .. } => {
                // `CAST(json_extract(...) AS ...)` explicitly specifies the target type, so allow
                // coercing JSON numbers/booleans through `json_extract_text` without falling back.
                if let Expr::Function(func) = inner.as_mut()
                    && object_name_last_ident(&func.name).eq_ignore_ascii_case("json_extract")
                {
                    func.name = ObjectName::from(vec![Ident::new("json_extract_text")]);
                }
            }
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Modulo,
                right,
            } => {
                *expr = Expr::Function(Function {
                    name: ObjectName::from(vec![Ident::new("sqlite_mod")]),
                    uses_odbc_syntax: false,
                    parameters: FunctionArguments::None,
                    args: FunctionArguments::List(FunctionArgumentList {
                        duplicate_treatment: None,
                        args: vec![
                            FunctionArg::Unnamed(FunctionArgExpr::Expr((**left).clone())),
                            FunctionArg::Unnamed(FunctionArgExpr::Expr((**right).clone())),
                        ],
                        clauses: vec![],
                    }),
                    filter: None,
                    null_treatment: None,
                    over: None,
                    within_group: vec![],
                });
            }
            Expr::Function(func) => {
                return self.rewrite_function(func);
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
                if *any {
                    return self.reject("LIKE ANY routed to SQLite");
                }
                if escape_char.is_some() {
                    return self.reject("LIKE with ESCAPE routed to SQLite");
                }
                // SQLite LIKE folds ASCII case only and treats `\` as literal unless ESCAPE is set.
                // Rewrite ASCII patterns (including literal `\`) to our SIMD `sqlite_like_ascii`
                // UDF; keep non-ASCII or dynamic patterns routed to SQLite for full fidelity.
                let lhs_simple = matches!(
                    inner.as_ref(),
                    Expr::Identifier(_) | Expr::CompoundIdentifier(_)
                );
                let pattern_ascii_ok = match pattern.as_ref() {
                    Expr::Value(v) => match &v.value {
                        Value::SingleQuotedString(s) => s.is_ascii(),
                        Value::Placeholder(ph) => self.peek_placeholder_is_ascii_text(ph, lhs_simple),
                        _ => false,
                    },
                    _ => false,
                };
                if !pattern_ascii_ok {
                    if self.federated_mode {
                        // In DORIS_CACHE federated mode, DataFusion native UTF-8 `LIKE` matches
                        // Doris UTF-8 semantics so Chinese/non-ASCII `LIKE` stays on local L2 Parquet!
                        return ControlFlow::Continue(());
                    }
                    return self.reject("non-ASCII or dynamic LIKE pattern routed to SQLite");
                }
                let call = Expr::Function(Function {
                    name: ObjectName::from(vec![Ident::new("sqlite_like_ascii")]),
                    uses_odbc_syntax: false,
                    parameters: FunctionArguments::None,
                    args: FunctionArguments::List(FunctionArgumentList {
                        duplicate_treatment: None,
                        args: vec![
                            FunctionArg::Unnamed(FunctionArgExpr::Expr((**inner).clone())),
                            FunctionArg::Unnamed(FunctionArgExpr::Expr((**pattern).clone())),
                        ],
                        clauses: vec![],
                    }),
                    filter: None,
                    null_treatment: None,
                    over: None,
                    within_group: vec![],
                });
                *expr = if *negated {
                    Expr::UnaryOp {
                        op: UnaryOperator::Not,
                        expr: Box::new(call),
                    }
                } else {
                    call
                };
            }
            Expr::Value(val_with_span) => match &val_with_span.value {
                Value::Placeholder(ph) => {
                    let ph = ph.clone();
                    if let Some(bound) = self.resolve_placeholder(&ph) {
                        *expr = bound;
                    } else {
                        return self.reject("unbound or blob placeholder routed to SQLite");
                    }
                }
                Value::SingleQuotedString(s) if s.contains('\'') || s.contains('\\') => {
                    // Bypass sqlparser's Display heuristic that skips escaping `\'` and `''`.
                    let s = s.clone();
                    *expr = self.push_text_param(s);
                }
                _ => {}
            },
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn is_aggregate_function_name(fname: &str) -> bool {
    matches!(
        fname,
        "count"
            | "sum"
            | "avg"
            | "min"
            | "max"
            | "total"
            | "group_concat"
            | "string_agg"
            | "approx_distinct"
            | "median"
            | "stddev"
            | "variance"
    )
}

fn expr_contains_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Function(f) => {
            if f.over.is_none()
                && is_aggregate_function_name(&object_name_last_ident(&f.name).to_ascii_lowercase())
            {
                return true;
            }
            if let FunctionArguments::List(arg_list) = &f.args {
                for arg in &arg_list.args {
                    let arg_expr = match arg {
                        FunctionArg::Unnamed(e)
                        | FunctionArg::Named { arg: e, .. }
                        | FunctionArg::ExprNamed { arg: e, .. } => e,
                    };
                    if let FunctionArgExpr::Expr(e) = arg_expr
                        && expr_contains_aggregate(e)
                    {
                        return true;
                    }
                }
            }
            false
        }
        Expr::Nested(e)
        | Expr::UnaryOp { expr: e, .. }
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull(e)
        | Expr::IsNotNull(e)
        | Expr::IsTrue(e)
        | Expr::IsFalse(e)
        | Expr::IsUnknown(e)
        | Expr::IsNotUnknown(e) => expr_contains_aggregate(e),
        Expr::InList { expr: e, list, .. } => {
            expr_contains_aggregate(e) || list.iter().any(expr_contains_aggregate)
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right) => {
            expr_contains_aggregate(left) || expr_contains_aggregate(right)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_contains_aggregate(expr)
                || expr_contains_aggregate(low)
                || expr_contains_aggregate(high)
        }
        Expr::Like { expr, pattern, .. } | Expr::ILike { expr, pattern, .. } => {
            expr_contains_aggregate(expr) || expr_contains_aggregate(pattern)
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            operand.as_deref().is_some_and(expr_contains_aggregate)
                || conditions.iter().any(|cw| {
                    expr_contains_aggregate(&cw.condition) || expr_contains_aggregate(&cw.result)
                })
                || else_result.as_deref().is_some_and(expr_contains_aggregate)
        }
        _ => false,
    }
}

fn replace_having_aliases(expr: &mut Expr, agg_aliases: &HashMap<String, Expr>) {
    match expr {
        Expr::Identifier(ident) => {
            let lower = ident.value.to_ascii_lowercase();
            if let Some(target) = agg_aliases.get(&lower) {
                *expr = Expr::Nested(Box::new(target.clone()));
            }
        }
        Expr::Function(f) => {
            // Identifiers inside an aggregate call refer to input table columns, never SELECT aliases.
            if f.over.is_none()
                && is_aggregate_function_name(&object_name_last_ident(&f.name).to_ascii_lowercase())
            {
                return;
            }
            if let FunctionArguments::List(ref mut arg_list) = f.args {
                for arg in &mut arg_list.args {
                    let arg_expr = match arg {
                        FunctionArg::Unnamed(e)
                        | FunctionArg::Named { arg: e, .. }
                        | FunctionArg::ExprNamed { arg: e, .. } => e,
                    };
                    if let FunctionArgExpr::Expr(e) = arg_expr {
                        replace_having_aliases(e, agg_aliases);
                    }
                }
            }
        }
        Expr::Subquery(_) | Expr::Exists { .. } => {}
        Expr::InSubquery { expr: inner, .. } => {
            replace_having_aliases(inner, agg_aliases);
        }
        Expr::Nested(e)
        | Expr::UnaryOp { expr: e, .. }
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull(e)
        | Expr::IsNotNull(e)
        | Expr::IsTrue(e)
        | Expr::IsFalse(e)
        | Expr::IsUnknown(e)
        | Expr::IsNotUnknown(e) => {
            replace_having_aliases(e, agg_aliases);
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right) => {
            replace_having_aliases(left, agg_aliases);
            replace_having_aliases(right, agg_aliases);
        }
        Expr::Between {
            expr: inner,
            low,
            high,
            ..
        } => {
            replace_having_aliases(inner, agg_aliases);
            replace_having_aliases(low, agg_aliases);
            replace_having_aliases(high, agg_aliases);
        }
        Expr::InList {
            expr: inner, list, ..
        } => {
            replace_having_aliases(inner, agg_aliases);
            for item in list {
                replace_having_aliases(item, agg_aliases);
            }
        }
        Expr::Like {
            expr: inner,
            pattern,
            ..
        }
        | Expr::ILike {
            expr: inner,
            pattern,
            ..
        } => {
            replace_having_aliases(inner, agg_aliases);
            replace_having_aliases(pattern, agg_aliases);
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand.as_deref_mut() {
                replace_having_aliases(op, agg_aliases);
            }
            for cw in conditions {
                replace_having_aliases(&mut cw.condition, agg_aliases);
                replace_having_aliases(&mut cw.result, agg_aliases);
            }
            if let Some(el) = else_result.as_deref_mut() {
                replace_having_aliases(el, agg_aliases);
            }
        }
        _ => {}
    }
}

/// Expand bare aggregate SELECT aliases inside `HAVING` so SQLite/MySQL-legal queries like
/// `SELECT COALESCE(SUM(s.reject_qty), 0) AS reject_qty ... HAVING reject_qty > 0` work in
/// DataFusion even when the alias shares the name of an input column.
fn expand_having_aggregate_aliases(sel: &mut datafusion::sql::sqlparser::ast::Select) {
    let Some(ref mut having) = sel.having else {
        return;
    };
    let mut group_by_idents: HashSet<String> = HashSet::new();
    if let datafusion::sql::sqlparser::ast::GroupByExpr::Expressions(exprs, _) = &sel.group_by {
        for g in exprs {
            match g {
                Expr::Identifier(id) => {
                    group_by_idents.insert(id.value.to_ascii_lowercase());
                }
                Expr::CompoundIdentifier(parts) => {
                    if let Some(last) = parts.last() {
                        group_by_idents.insert(last.value.to_ascii_lowercase());
                    }
                }
                Expr::Value(val_with_span) => {
                    if let Value::Number(num_str, _) = &val_with_span.value
                        && let Ok(pos) = num_str.parse::<usize>()
                        && pos >= 1
                        && let Some(proj) = sel.projection.get(pos - 1)
                    {
                        match proj {
                            SelectItem::ExprWithAlias { expr, alias } => {
                                group_by_idents.insert(alias.value.to_ascii_lowercase());
                                match expr {
                                    Expr::Identifier(id) => {
                                        group_by_idents.insert(id.value.to_ascii_lowercase());
                                    }
                                    Expr::CompoundIdentifier(parts) => {
                                        if let Some(last) = parts.last() {
                                            group_by_idents.insert(last.value.to_ascii_lowercase());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            SelectItem::UnnamedExpr(Expr::Identifier(id)) => {
                                group_by_idents.insert(id.value.to_ascii_lowercase());
                            }
                            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => {
                                if let Some(last) = parts.last() {
                                    group_by_idents.insert(last.value.to_ascii_lowercase());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut candidate_aliases: HashMap<String, Option<Expr>> = HashMap::new();
    for item in &sel.projection {
        if let SelectItem::ExprWithAlias { expr, alias } = item {
            let key = alias.value.to_ascii_lowercase();
            if group_by_idents.contains(&key) {
                continue;
            }
            if expr_contains_aggregate(expr) {
                candidate_aliases
                    .entry(key)
                    .and_modify(|slot| *slot = None)
                    .or_insert_with(|| Some(expr.clone()));
            } else {
                // Non-aggregate alias with the same name makes expansion ambiguous.
                candidate_aliases.insert(key, None);
            }
        }
    }

    let agg_aliases: HashMap<String, Expr> = candidate_aliases
        .into_iter()
        .filter_map(|(k, v)| v.map(|expr| (k, expr)))
        .collect();
    if agg_aliases.is_empty() {
        return;
    }
    replace_having_aliases(having, &agg_aliases);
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
        | Expr::IsUnknown(_)
        | Expr::IsNotUnknown(_)
        | Expr::IsDistinctFrom(_, _)
        | Expr::IsNotDistinctFrom(_, _)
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
            if *v == i64::MIN {
                Some(Expr::Nested(Box::new(Expr::BinaryOp {
                    left: Box::new(Expr::UnaryOp {
                        op: UnaryOperator::Minus,
                        expr: Box::new(Expr::Value(
                            Value::Number(i64::MAX.to_string(), false).into(),
                        )),
                    }),
                    op: BinaryOperator::Minus,
                    right: Box::new(Expr::Value(Value::Number("1".to_string(), false).into())),
                })))
            } else if *v < 0 {
                Some(Expr::Nested(Box::new(Expr::UnaryOp {
                    op: UnaryOperator::Minus,
                    expr: Box::new(Expr::Value(
                        Value::Number(v.unsigned_abs().to_string(), false).into(),
                    )),
                })))
            } else {
                Some(Expr::Value(Value::Number(v.to_string(), false).into()))
            }
        }
        SqlValue::Real(v) => {
            if !v.is_finite() {
                return None;
            }
            let fmt_real = |x: f64| -> String {
                let mut s = x.to_string();
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                s
            };
            if *v < 0.0 {
                Some(Expr::Nested(Box::new(Expr::UnaryOp {
                    op: UnaryOperator::Minus,
                    expr: Box::new(Expr::Value(Value::Number(fmt_real(v.abs()), false).into())),
                })))
            } else {
                Some(Expr::Value(Value::Number(fmt_real(*v), false).into()))
            }
        }
        SqlValue::Text(_) | SqlValue::Blob(_) => None,
    }
}

fn capture_top_level_col_names(query: &Query, store: &ColumnarStore) -> Vec<Option<String>> {
    let SetExpr::Select(sel) = query.body.as_ref() else {
        return Vec::new();
    };
    if sel.projection.iter().any(|item| {
        matches!(
            item,
            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _)
        )
    }) {
        return Vec::new();
    }
    let mut col_case_map: HashMap<String, String> = HashMap::new();
    for twj in &sel.from {
        if let TableFactor::Table { name, .. } = &twj.relation {
            let tbl = object_name_last_ident(name).to_ascii_lowercase();
            if let Some(t) = store.get_table(&tbl) {
                for f in t.snapshot().user_schema.fields() {
                    col_case_map
                        .entry(f.name().to_ascii_lowercase())
                        .or_insert_with(|| f.name().clone());
                }
            }
        }
        for join in &twj.joins {
            if let TableFactor::Table { name, .. } = &join.relation {
                let tbl = object_name_last_ident(name).to_ascii_lowercase();
                if let Some(t) = store.get_table(&tbl) {
                    for f in t.snapshot().user_schema.fields() {
                        col_case_map
                            .entry(f.name().to_ascii_lowercase())
                            .or_insert_with(|| f.name().clone());
                    }
                }
            }
        }
    }

    sel.projection
        .iter()
        .map(|item| match item {
            SelectItem::ExprWithAlias { alias, .. } => Some(alias.value.clone()),
            SelectItem::UnnamedExpr(Expr::Identifier(id)) => Some(
                col_case_map
                    .get(&id.value.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| id.value.clone()),
            ),
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts.last().map(|id| {
                col_case_map
                    .get(&id.value.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| id.value.clone())
            }),
            _ => None,
        })
        .collect()
}

pub struct OlapRewritePlan {
    pub rewritten_sql: String,
    pub tables: Vec<String>,
    pub expected_col_names: Vec<Option<String>>,
    pub df_params: Vec<ScalarValue>,
}

/// Rewrite a SQLite-syntax SELECT query for DataFusion execution against custom federated
/// `TableProvider`s (reusing `OlapRewriteVisitor` for SQLite UDFs, parameter binding,
/// `NULLS FIRST/LAST`, and boolean `SUM(...)` casts). Returns `None` if the query uses a
/// construct DataFusion cannot evaluate natively (signaling fallback to Doris passthrough).
pub fn rewrite_sql_for_federated_olap(
    sql: &str,
    params: &QueryParams,
    table_columns: &HashMap<String, Vec<String>>,
) -> Option<OlapRewritePlan> {
    let dialect = datafusion::sql::sqlparser::dialect::SQLiteDialect {};
    let mut stmts = datafusion::sql::sqlparser::parser::Parser::parse_sql(&dialect, sql).ok()?;
    if stmts.len() != 1 {
        return None;
    }
    let datafusion::sql::sqlparser::ast::Statement::Query(mut query) = stmts.remove(0) else {
        return None;
    };
    if !super::access::query_is_pure_read(&query) {
        return None;
    }
    let expected_col_names = capture_top_level_col_names_from_map(&query, table_columns);
    let mut visitor = OlapRewriteVisitor::new(params);
    visitor.federated_mode = true;
    let _ = query.visit(&mut visitor);
    if visitor.unsupported_reason.is_some() {
        return None;
    }
    if let QueryParams::Positional(vals) = params
        && visitor.next_pos_idx < vals.len()
    {
        return None;
    }
    Some(OlapRewritePlan {
        rewritten_sql: query.to_string(),
        tables: visitor.referenced_tables,
        expected_col_names,
        df_params: visitor.df_params,
    })
}

fn capture_top_level_col_names_from_map(
    query: &Query,
    table_columns: &HashMap<String, Vec<String>>,
) -> Vec<Option<String>> {
    let SetExpr::Select(sel) = query.body.as_ref() else {
        return Vec::new();
    };
    if sel.projection.iter().any(|item| {
        matches!(
            item,
            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _)
        )
    }) {
        return Vec::new();
    }
    let mut col_case_map: HashMap<String, String> = HashMap::new();
    for twj in &sel.from {
        if let TableFactor::Table { name, .. } = &twj.relation {
            let tbl = object_name_last_ident(name).to_ascii_lowercase();
            if let Some(cols) = table_columns.get(&tbl) {
                for c in cols {
                    col_case_map
                        .entry(c.to_ascii_lowercase())
                        .or_insert_with(|| c.clone());
                }
            }
        }
        for join in &twj.joins {
            if let TableFactor::Table { name, .. } = &join.relation {
                let tbl = object_name_last_ident(name).to_ascii_lowercase();
                if let Some(cols) = table_columns.get(&tbl) {
                    for c in cols {
                        col_case_map
                            .entry(c.to_ascii_lowercase())
                            .or_insert_with(|| c.clone());
                    }
                }
            }
        }
    }
    sel.projection
        .iter()
        .map(|item| match item {
            SelectItem::ExprWithAlias { alias, .. } => Some(alias.value.clone()),
            SelectItem::UnnamedExpr(Expr::Identifier(id)) => Some(
                col_case_map
                    .get(&id.value.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| id.value.clone()),
            ),
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts.last().map(|id| {
                col_case_map
                    .get(&id.value.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| id.value.clone())
            }),
            _ => None,
        })
        .collect()
}

pub(super) fn analyze_and_rewrite_for_olap(
    query: &mut Query,
    params: &QueryParams,
    store: &ColumnarStore,
    min_rows_for_olap: u64,
    forced_olap: bool,
) -> Option<OlapRewritePlan> {
    let expected_col_names = capture_top_level_col_names(query, store);
    let mut visitor = OlapRewriteVisitor::new(params);
    let _ = query.visit(&mut visitor);

    if visitor.unsupported_reason.is_some() {
        return None;
    }

    // Reject excess unused positional parameters so SQLite reports SQLITE_RANGE consistently.
    if let QueryParams::Positional(vals) = params
        && visitor.next_pos_idx < vals.len()
    {
        return None;
    }

    if visitor.referenced_tables.is_empty() {
        return if forced_olap {
            Some(OlapRewritePlan {
                rewritten_sql: query.to_string(),
                tables: vec![],
                expected_col_names,
                df_params: visitor.df_params,
            })
        } else {
            None
        };
    }

    let mut max_rows = 0u64;
    let mut largest_table: Option<String> = None;
    for tbl_name in &visitor.referenced_tables {
        let tbl = store.get_table(tbl_name)?;
        let snap = tbl.snapshot();
        if !snap.columnar_ready {
            return None;
        }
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
        let rows = snap.total_live_rows();
        if rows >= max_rows {
            max_rows = rows;
            largest_table = Some(tbl_name.clone());
        }
    }

    if !forced_olap {
        let is_analytical = visitor.has_agg_or_group
            || visitor.has_window
            || visitor.has_join
            || visitor.has_subquery_or_setop
            || visitor.has_vector_scan;

        if !is_analytical && max_rows < min_rows_for_olap {
            return None;
        }
        if is_analytical && max_rows < (min_rows_for_olap / 5).max(500) {
            return None;
        }
        if !is_analytical && is_simple_point_lookup(query) {
            return None;
        }
        // Keep selective B-tree index equality lookups (and PK point/entity lookups) on SQLite's
        // O(log N) reader pool rather than forcing full columnar scans + multi-table hash joins.
        if let Some(ref driving) = largest_table
            && has_selective_indexed_filter(query, driving, max_rows, is_analytical, store)
        {
            return None;
        }
    }

    Some(OlapRewritePlan {
        rewritten_sql: query.to_string(),
        tables: visitor.referenced_tables,
        expected_col_names,
        df_params: visitor.df_params,
    })
}

const INDEX_EQUALITY_OLAP_CUTOFF_ROWS: u64 = 500_000;
const INDEX_LIMIT_SQLITE_MAX_ROWS: u64 = 1_000;
const INDEX_LIMIT_SQLITE_MAX_OFFSET: u64 = 10_000;

fn parse_non_neg_u64_literal(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Nested(inner) => parse_non_neg_u64_literal(inner),
        Expr::Value(val_with_span) => match &val_with_span.value {
            Value::Number(s, _) => s.parse::<u64>().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// True when the query has an explicit small `LIMIT <= max_limit` (and bounded `OFFSET`),
/// making a secondary-index B-tree lookup on SQLite O(log N + K) regardless of table size.
fn query_has_small_limit(query: &Query, max_limit: u64) -> bool {
    match &query.limit_clause {
        Some(LimitClause::LimitOffset { limit, offset, .. }) => {
            let Some(lim_expr) = limit else {
                return false;
            };
            let Some(lim) = parse_non_neg_u64_literal(lim_expr) else {
                return false;
            };
            if lim > max_limit {
                return false;
            }
            if let Some(off) = offset {
                let Some(off_val) = parse_non_neg_u64_literal(&off.value) else {
                    return false;
                };
                if off_val > INDEX_LIMIT_SQLITE_MAX_OFFSET {
                    return false;
                }
            }
            true
        }
        Some(LimitClause::OffsetCommaLimit { offset, limit }) => {
            let Some(lim) = parse_non_neg_u64_literal(limit) else {
                return false;
            };
            let Some(off_val) = parse_non_neg_u64_literal(offset) else {
                return false;
            };
            lim <= max_limit && off_val <= INDEX_LIMIT_SQLITE_MAX_OFFSET
        }
        None => false,
    }
}

fn is_literal_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Value(_) => true,
        Expr::Nested(inner) => is_literal_expr(inner),
        Expr::UnaryOp {
            op: UnaryOperator::Minus | UnaryOperator::Plus,
            expr,
        } => matches!(expr.as_ref(), Expr::Value(_)),
        _ => false,
    }
}

fn extract_col_ref(expr: &Expr) -> Option<(Option<String>, String)> {
    match expr {
        Expr::Nested(inner) => extract_col_ref(inner),
        Expr::Identifier(id) => Some((None, id.value.to_ascii_lowercase())),
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
            let col = parts[parts.len() - 1].value.to_ascii_lowercase();
            Some((Some(qual), col))
        }
        _ => None,
    }
}

fn collect_conjunctive_eq_cols(expr: &Expr, out: &mut Vec<(Option<String>, String, bool)>) {
    match expr {
        Expr::Nested(inner) => collect_conjunctive_eq_cols(inner, out),
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::And => {
                collect_conjunctive_eq_cols(left, out);
                collect_conjunctive_eq_cols(right, out);
            }
            BinaryOperator::Eq => {
                if let Some((qual, col)) = extract_col_ref(left)
                    && is_literal_expr(right)
                {
                    out.push((qual, col, true));
                } else if let Some((qual, col)) = extract_col_ref(right)
                    && is_literal_expr(left)
                {
                    out.push((qual, col, true));
                }
            }
            _ => {}
        },
        Expr::InList {
            expr,
            list,
            negated: false,
        } if !list.is_empty() && list.len() <= 16 && list.iter().all(is_literal_expr) => {
            if let Some((qual, col)) = extract_col_ref(expr) {
                out.push((qual, col, false));
            }
        }
        _ => {}
    }
}

fn collect_from_aliases(sel: &datafusion::sql::sqlparser::ast::Select) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut record = |factor: &TableFactor| {
        if let TableFactor::Table { name, alias, .. } = factor {
            let tbl_lower = object_name_last_ident(name).to_ascii_lowercase();
            if !tbl_lower.is_empty() {
                map.insert(tbl_lower.clone(), tbl_lower.clone());
                if let Some(a) = alias {
                    map.insert(a.name.value.to_ascii_lowercase(), tbl_lower);
                }
            }
        }
    };
    for twj in &sel.from {
        record(&twj.relation);
        for j in &twj.joins {
            record(&j.relation);
        }
    }
    map
}

fn has_selective_indexed_filter(
    query: &Query,
    driving_table: &str,
    driving_rows: u64,
    is_analytical: bool,
    store: &ColumnarStore,
) -> bool {
    let SetExpr::Select(sel) = query.body.as_ref() else {
        return false;
    };
    let Some(selection) = &sel.selection else {
        return false;
    };
    let Some(tbl) = store.get_table(driving_table) else {
        return false;
    };
    let snap = tbl.snapshot();
    if snap.indexed_columns.is_empty() {
        return false;
    }

    let leading_pk_col: Option<String> = snap
        .pk_col_indices
        .first()
        .and_then(|&idx| snap.user_schema.fields().get(idx))
        .map(|f| f.name().to_ascii_lowercase());
    let driving_lower = driving_table.to_ascii_lowercase();
    let alias_map = collect_from_aliases(sel);
    let non_agg_small_limit = !is_analytical && query_has_small_limit(query, INDEX_LIMIT_SQLITE_MAX_ROWS);

    let mut eq_cols = Vec::new();
    collect_conjunctive_eq_cols(selection, &mut eq_cols);
    for (qual, col, is_direct_eq) in eq_cols {
        let targets_driving = match qual {
            Some(ref q) => alias_map.get(q).is_some_and(|t| t == &driving_lower),
            None => alias_map.values().all(|t| t == &driving_lower)
                || snap.olap_schema.index_of(&col).is_ok(),
        };
        if !targets_driving {
            continue;
        }
        // Single-column PK equality lookup is O(log N) on any table size.
        if snap.pk_col_indices.len() == 1 && leading_pk_col.as_deref() == Some(col.as_str()) {
            return true;
        }
        // Leading column of a SQLite B-tree index on tables up to 500k rows.
        if driving_rows <= INDEX_EQUALITY_OLAP_CUTOFF_ROWS && snap.indexed_columns.contains(&col) {
            return true;
        }
        // Non-analytical selective index lookup with small LIMIT (e.g. "latest 50 orders of
        // customer X") stays O(log N + K) on SQLite even on 10M+ row tables.
        if non_agg_small_limit && is_direct_eq && snap.indexed_columns.contains(&col) {
            return true;
        }
    }
    false
}

fn is_simple_point_lookup(query: &Query) -> bool {
    let SetExpr::Select(sel) = query.body.as_ref() else {
        return false;
    };
    if let Some(Expr::BinaryOp { left, op, right }) = &sel.selection
        && *op == BinaryOperator::Eq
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::columnar::ColumnarStore;
    use datafusion::sql::sqlparser::ast::Statement;
    use datafusion::sql::sqlparser::dialect::SQLiteDialect;
    use datafusion::sql::sqlparser::parser::Parser;
    use rusqlite::Connection;
    use rustsql_common::ColumnarConfig;

    fn parse_query(sql: &str) -> Query {
        let mut stmts = Parser::parse_sql(&SQLiteDialect {}, sql).unwrap();
        match stmts.remove(0) {
            Statement::Query(q) => *q,
            other => panic!("expected Query, got {other:?}"),
        }
    }

    #[test]
    fn selective_indexed_small_limit_routes_to_sqlite_even_at_10m_rows() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE _rustsql_meta (
                table_name TEXT PRIMARY KEY,
                committed_seq INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE orders (
                order_id INTEGER PRIMARY KEY,
                dt TEXT NOT NULL,
                ts_ms INTEGER NOT NULL,
                customer_id INTEGER NOT NULL,
                region_id INTEGER NOT NULL,
                status INTEGER NOT NULL,
                pay_cents INTEGER NOT NULL
            );
            CREATE INDEX idx_orders_cust ON orders(customer_id, ts_ms);
            CREATE INDEX idx_orders_dt_reg ON orders(dt, region_id);",
        )
        .unwrap();
        let store = ColumnarStore::open(
            "test".to_string(),
            dir.path().to_path_buf(),
            ColumnarConfig::default(),
            &conn,
        )
        .unwrap();

        // Q10: non-analytical indexed equality + LIMIT 50 on 10M rows -> SQLite (true)
        let q10 = parse_query(
            "SELECT order_id, dt, status, pay_cents FROM orders \
             WHERE customer_id = 42 AND dt >= '2026-06-01' \
             ORDER BY ts_ms DESC, order_id DESC LIMIT 50",
        );
        assert!(has_selective_indexed_filter(&q10, "orders", 10_000_000, false, &store));

        // Same query with OFFSET 500, LIMIT 100 -> still SQLite (true)
        let q10_off = parse_query(
            "SELECT order_id FROM orders WHERE customer_id = 42 LIMIT 100 OFFSET 500",
        );
        assert!(has_selective_indexed_filter(&q10_off, "orders", 10_000_000, false, &store));

        // Large LIMIT (> 1000) or huge OFFSET (> 10000) on 10M rows -> stay OLAP (false)
        let q_big_lim = parse_query("SELECT order_id FROM orders WHERE customer_id = 42 LIMIT 5000");
        assert!(!has_selective_indexed_filter(&q_big_lim, "orders", 10_000_000, false, &store));
        let q_big_off = parse_query(
            "SELECT order_id FROM orders WHERE customer_id = 42 LIMIT 50 OFFSET 50000",
        );
        assert!(!has_selective_indexed_filter(&q_big_off, "orders", 10_000_000, false, &store));

        // Analytical query (GROUP BY / SUM) on indexed column at 10M rows -> stay OLAP (false)
        let q_agg = parse_query(
            "SELECT status, SUM(pay_cents) FROM orders WHERE customer_id = 42 GROUP BY status LIMIT 50",
        );
        assert!(!has_selective_indexed_filter(&q_agg, "orders", 10_000_000, true, &store));

        // Q12: non-indexed status + non-leading region_id IN (...) -> stay OLAP (false)
        let q12 = parse_query(
            "SELECT order_id, pay_cents FROM orders \
             WHERE status = 30 AND region_id IN (1, 5, 9) \
             ORDER BY pay_cents DESC LIMIT 100",
        );
        assert!(!has_selective_indexed_filter(&q12, "orders", 10_000_000, false, &store));

        // IN-list on secondary index at 10M rows (not direct Eq) -> stay OLAP (false)
        let q_in = parse_query(
            "SELECT order_id FROM orders WHERE customer_id IN (1, 2, 3) LIMIT 50",
        );
        assert!(!has_selective_indexed_filter(&q_in, "orders", 10_000_000, false, &store));

        // Single-column PK lookup always stays on SQLite regardless of row count or LIMIT
        let q_pk = parse_query("SELECT * FROM orders WHERE order_id = 12345");
        assert!(has_selective_indexed_filter(&q_pk, "orders", 10_000_000, false, &store));
    }
}
