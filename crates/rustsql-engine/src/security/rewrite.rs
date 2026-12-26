use super::{
    ColumnPolicyAction, PRIV_DELETE, PRIV_INSERT, PRIV_SELECT, PRIV_UPDATE, SecuritySnapshot,
    SessionAuthContext,
};
use crate::sqlite_util::{has_multiple_statements, split_sql_statements, strip_leading_comments};
use datafusion::sql::sqlparser::ast::{
    Assignment, AssignmentTarget, BinaryOperator, Cte, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArguments, Ident, JoinConstraint, JoinOperator, LimitClause,
    NamedWindowExpr, ObjectName, ObjectNamePart, OnConflictAction, OnInsert, OrderByKind, Query,
    Select, SelectItem, SelectItemQualifiedWildcardKind, SetExpr, SqliteOnConflict, Statement,
    TableAlias, TableFactor, TableObject, TableWithJoins, UpdateTableFromKind, Value, Visit,
    VisitMut, Visitor, VisitorMut,
};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::{Result, RustSqlError};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

const MAX_VIEW_EXPANSION_DEPTH: usize = 8;

/// Lightweight view/table schema lookup abstraction implemented by `Database` and mockable in tests.
pub trait DbSchemaProvider {
    /// Ordered column names of a physical table (`table_name_lower`).
    fn table_columns(&self, table_name_lower: &str) -> Option<Vec<String>>;
    /// Full `CREATE VIEW ... AS <select>` definition for `view_name_lower`, if it is a view.
    fn view_definition(&self, view_name_lower: &str) -> Option<String>;
    /// Ordered output column names of a user view (`view_name_lower`), if known.
    fn view_columns(&self, _view_name_lower: &str) -> Option<Vec<String>> {
        None
    }
    /// O(1) fast check whether this database currently defines any user views.
    fn has_any_views(&self) -> bool;
    /// O(1) check whether `table_name_lower` is an internal virtual-table shadow table
    /// (e.g. FTS5 `*_data`, `*_idx`, `*_content`, `*_docsize`, `*_config`).
    fn is_shadow_table(&self, _table_name_lower: &str) -> bool {
        false
    }
    /// O(1) check whether `table_name_lower` is a SQLite virtual table (e.g. FTS5).
    fn is_virtual_table(&self, _table_name_lower: &str) -> bool {
        false
    }
}

/// Extract leading `/*+ ... */` optimizer/consistency hint comments (and leading `--` comments)
/// so they are preserved verbatim when `sqlparser` serializes a rewritten AST.
fn split_leading_hint_prefix(sql: &str) -> (&str, &str) {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut has_hint = false;
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 2 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' && bytes[i + 2] == b'+' {
            if let Some(rel) = sql[i + 3..].find("*/") {
                has_hint = true;
                i = i + 3 + rel + 2;
                continue;
            }
            break;
        }
        if i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if let Some(rel) = sql[i + 2..].find("*/") {
                i = i + 2 + rel + 2;
                continue;
            }
            break;
        }
        break;
    }
    if has_hint {
        (&sql[..i], &sql[i..])
    } else {
        ("", sql)
    }
}

fn sql_might_mention_session_fn(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    // Quick ASCII case-insensitive substring check without allocating a full uppercased String.
    contains_ascii_ci(bytes, b"current_user")
        || contains_ascii_ci(bytes, b"session_user")
        || contains_ascii_ci(bytes, b"current_attr")
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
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

fn is_system_catalog_table(lower: &str) -> bool {
    lower.starts_with("sqlite_")
        || lower.starts_with("pragma_")
        || lower.starts_with("_rustsql_")
}

fn is_restricted_internal_table(lower: &str, schema: &dyn DbSchemaProvider) -> bool {
    is_system_catalog_table(lower) || schema.is_shadow_table(lower)
}

/// Core governance entry point: validates table/view RBAC, blocks catalog/EXPLAIN bypasses,
/// expands views for OLAP execution & base-table policy inheritance, injects unbypassable
/// inner-subquery RLS + CLS/masking wrappers, and folds `CURRENT_USER()` / `CURRENT_ATTR()`.
///
/// Fast-path: returns `Ok(Cow::Borrowed(sql))` with ZERO parsing overhead whenever the user
/// is unrestricted on `db_name`, no views exist in `db_name`, and the SQL does not reference
/// `CURRENT_USER()` / `SESSION_USER()` / `CURRENT_ATTR()`.
pub fn govern_and_rewrite_sql<'a>(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    sql: &'a str,
    schema: &dyn DbSchemaProvider,
) -> Result<Cow<'a, str>> {
    let restricted = snap.is_restricted_for_db(&auth.effective_user, db_name);
    let mentions_fn = sql_might_mention_session_fn(sql);
    let has_views = schema.has_any_views();

    if !restricted && !mentions_fn && !has_views {
        return Ok(Cow::Borrowed(sql));
    }

    if has_multiple_statements(sql) {
        if !restricted && !mentions_fn {
            return Ok(Cow::Borrowed(sql));
        }
        let stmts = split_sql_statements(sql);
        let mut rewritten = Vec::with_capacity(stmts.len());
        let mut any_changed = false;
        for s in stmts {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            let out = govern_single_stmt(snap, auth, db_name, trimmed, schema, restricted)?;
            if matches!(out, Cow::Owned(_)) {
                any_changed = true;
            }
            rewritten.push(out.into_owned());
        }
        return if any_changed {
            Ok(Cow::Owned(rewritten.join("; ")))
        } else {
            Ok(Cow::Borrowed(sql))
        };
    }

    govern_single_stmt(snap, auth, db_name, sql, schema, restricted)
}

fn govern_single_stmt<'a>(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    sql: &'a str,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
) -> Result<Cow<'a, str>> {
    let clean = strip_leading_comments(sql).trim();
    if clean.is_empty() {
        return Ok(Cow::Borrowed(sql));
    }

    let lead_word = clean
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();

    // Transaction control statements access no tables or columns.
    if matches!(
        lead_word.as_str(),
        "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
    ) {
        return Ok(Cow::Borrowed(sql));
    }

    // RustSQL internal admin commands (`SHOW RUSTSQL ...`) are handled by Database::handle_admin
    // (and SHOW RUSTSQL TABLES / DATABASES are filtered per user). `OPTIMIZE TABLE` is a
    // maintenance operation and is restricted to admins whenever fine-grained policies apply.
    if lead_word == "SHOW" {
        return Ok(Cow::Borrowed(sql));
    }
    if lead_word == "OPTIMIZE" {
        if restricted {
            return Err(RustSqlError::Permission(format!(
                "user '{}' requires admin privilege to run OPTIMIZE TABLE under active security policies",
                auth.effective_user
            )));
        }
        return Ok(Cow::Borrowed(sql));
    }

    // PRAGMA inspection guard for restricted users.
    if lead_word == "PRAGMA" {
        if restricted {
            check_pragma_permission(snap, auth, db_name, clean, schema)?;
        }
        return Ok(Cow::Borrowed(sql));
    }

    let (hint_prefix, body_sql) = split_leading_hint_prefix(sql);
    let dialect = SQLiteDialect {};
    let parsed = Parser::parse_sql(&dialect, body_sql);
    let mut stmts = match parsed {
        Ok(s) if s.len() == 1 => s,
        _ => {
            if restricted {
                return Err(RustSqlError::Permission(
                    "statement could not be verified under active security policies".into(),
                ));
            }
            return Ok(Cow::Borrowed(sql));
        }
    };

    let stmt = &mut stmts[0];
    let mut modified = false;

    match stmt {
        Statement::Query(query) => {
            // Stage 1: Table/View RBAC & explicit DENY column checks on the user's ORIGINAL AST.
            if restricted {
                verify_query_rbac_and_denied_cols(snap, auth, db_name, query, schema)?;
            }

            // Stage 2: Recursive view expansion (for BOTH governed users and admins so views
            // route straight to DataFusion OLAP and automatically inherit base-table RLS/CLS).
            let mut visiting = Vec::new();
            let expanded = expand_views_in_query(
                snap,
                auth,
                db_name,
                query,
                schema,
                restricted,
                &mut visiting,
            )?;
            if expanded {
                modified = true;
            }

            // Stage 3: Wrap every physical table subject to RLS or CLS in an unbypassable
            // inner derived subquery `(SELECT <visible/masked cols> FROM tbl WHERE <rls>)`.
            if restricted {
                let wrapped = wrap_physical_tables_in_query(snap, auth, db_name, query, schema)?;
                if wrapped {
                    modified = true;
                }
            }

            // Stage 4: Fold CURRENT_USER() / SESSION_USER() / CURRENT_ATTR('k') across the AST.
            if fold_session_functions_in_query(snap, auth, query) {
                modified = true;
            }
        }
        Statement::Explain { .. } | Statement::ExplainTable { .. } => {
            if restricted {
                return Err(RustSqlError::Permission(
                    "EXPLAIN is disabled for users with active table/row/column security policies"
                        .into(),
                ));
            }
        }
        Statement::Insert(ins) => {
            if restricted {
                if !ins.multi_table_into_clauses.is_empty()
                    || !ins.multi_table_when_clauses.is_empty()
                    || ins.multi_table_else_clause.is_some()
                {
                    return Err(RustSqlError::Permission(
                        "multi-table INSERT is not permitted under active security policies".into(),
                    ));
                }
                let target_tbl = table_object_name(&ins.table).to_ascii_lowercase();
                let write_mode =
                    check_write_target(snap, auth, db_name, &target_tbl, PRIV_INSERT, schema)?;

                let is_replace =
                    ins.replace_into || matches!(ins.or, Some(SqliteOnConflict::Replace));
                if is_replace {
                    if matches!(write_mode, WritePolicyMode::RlsChecked { .. }) {
                        return Err(RustSqlError::Permission(format!(
                            "INSERT OR REPLACE / REPLACE INTO on RLS-protected table '{db_name}.{target_tbl}' is not permitted for non-admin users"
                        )));
                    }
                    // REPLACE deletes conflicting rows, so it requires DELETE privilege as well.
                    let _ =
                        check_write_target(snap, auth, db_name, &target_tbl, PRIV_DELETE, schema)?;
                }

                let is_upsert_update = match &ins.on {
                    Some(OnInsert::DuplicateKeyUpdate(_)) => true,
                    Some(OnInsert::OnConflict(oc)) => {
                        matches!(oc.action, OnConflictAction::DoUpdate(_))
                    }
                    _ => false,
                };
                if is_upsert_update {
                    if matches!(write_mode, WritePolicyMode::RlsChecked { .. }) {
                        return Err(RustSqlError::Permission(format!(
                            "INSERT ... ON CONFLICT DO UPDATE on RLS-protected table '{db_name}.{target_tbl}' is not permitted for non-admin users"
                        )));
                    }
                    // Upsert DO UPDATE mutates existing rows, so it requires UPDATE privilege.
                    let _ =
                        check_write_target(snap, auth, db_name, &target_tbl, PRIV_UPDATE, schema)?;
                }

                // Govern ALL user-supplied queries inside INSERT (source SELECT/VALUES,
                // ON CONFLICT DO UPDATE assignments/WHERE, RETURNING subqueries, etc.)
                // BEFORE injecting WITH CHECK so SECURITY DEFINER subqueries stay untouched.
                if govern_subquery_reads_in_stmt(snap, auth, db_name, stmt, schema)? {
                    modified = true;
                }
                if let WritePolicyMode::RlsChecked { check_filter, .. } = write_mode
                    && let Statement::Insert(ins) = stmt
                {
                    rewrite_insert_with_check(
                        ins,
                        db_name,
                        &target_tbl,
                        &check_filter,
                        schema,
                    )?;
                    modified = true;
                }
            }
            if fold_session_functions_in_stmt(snap, auth, stmt) {
                modified = true;
            }
        }
        Statement::Update(upd) => {
            if restricted {
                let target_tbl = match &upd.table.relation {
                    TableFactor::Table { name, .. } => object_name_last(name).to_ascii_lowercase(),
                    _ => String::new(),
                };
                let write_mode =
                    check_write_target(snap, auth, db_name, &target_tbl, PRIV_UPDATE, schema)?;
                if matches!(upd.or, Some(SqliteOnConflict::Replace)) {
                    if matches!(write_mode, WritePolicyMode::RlsChecked { .. }) {
                        return Err(RustSqlError::Permission(format!(
                            "UPDATE OR REPLACE on RLS-protected table '{db_name}.{target_tbl}' is not permitted for non-admin users"
                        )));
                    }
                    let _ =
                        check_write_target(snap, auth, db_name, &target_tbl, PRIV_DELETE, schema)?;
                }
                let has_aux_tables = upd.from.is_some() || !upd.table.joins.is_empty();
                if matches!(write_mode, WritePolicyMode::RlsChecked { .. }) && has_aux_tables {
                    return Err(RustSqlError::Permission(format!(
                        "UPDATE with JOIN/FROM on RLS-protected table '{db_name}.{target_tbl}' is not permitted for non-admin users"
                    )));
                }
                if has_aux_tables {
                    verify_update_aux_tables_and_exprs(snap, auth, db_name, upd, schema)?;
                }
                // Govern user-supplied subqueries FIRST so admin-defined SECURITY DEFINER
                // subqueries inside injected USING / WITH CHECK predicates are never rejected.
                if govern_subquery_reads_in_stmt(snap, auth, db_name, stmt, schema)? {
                    modified = true;
                }
                if has_aux_tables
                    && let Statement::Update(upd) = stmt
                    && expand_and_wrap_update_aux_tables(snap, auth, db_name, upd, schema)?
                {
                    modified = true;
                }
                if let WritePolicyMode::RlsChecked {
                    using_filter,
                    check_filter,
                } = write_mode
                    && let Statement::Update(upd) = stmt
                {
                    rewrite_update_with_rls(
                        upd,
                        db_name,
                        &target_tbl,
                        &using_filter,
                        &check_filter,
                    )?;
                    modified = true;
                }
            }
            if fold_session_functions_in_stmt(snap, auth, stmt) {
                modified = true;
            }
        }
        Statement::Delete(del) => {
            if restricted {
                let target_tbls = extract_delete_targets(del);
                if target_tbls.is_empty() {
                    return Err(RustSqlError::Permission(
                        "unable to verify DELETE target under active security policies".into(),
                    ));
                }
                let has_aux_tables = del.using.is_some() || delete_has_joins(del);
                let mut rls_using: Option<String> = None;
                for t in &target_tbls {
                    let mode = check_write_target(snap, auth, db_name, t, PRIV_DELETE, schema)?;
                    if let WritePolicyMode::RlsChecked { using_filter, .. } = mode {
                        if target_tbls.len() > 1 || has_aux_tables {
                            return Err(RustSqlError::Permission(format!(
                                "multi-table or JOIN/USING DELETE involving RLS-protected table '{db_name}.{t}' is not permitted"
                            )));
                        }
                        rls_using = Some(using_filter);
                    }
                }
                if has_aux_tables {
                    verify_delete_aux_tables_and_exprs(snap, auth, db_name, del, schema)?;
                }
                if govern_subquery_reads_in_stmt(snap, auth, db_name, stmt, schema)? {
                    modified = true;
                }
                if has_aux_tables
                    && let Statement::Delete(del) = stmt
                    && expand_and_wrap_delete_aux_tables(snap, auth, db_name, del, schema)?
                {
                    modified = true;
                }
                if let Some(using_filter) = rls_using
                    && let Statement::Delete(del) = stmt
                {
                    rewrite_delete_with_rls(del, &using_filter)?;
                    modified = true;
                }
            }
            if fold_session_functions_in_stmt(snap, auth, stmt) {
                modified = true;
            }
        }
        _ => {
            if restricted {
                return Err(RustSqlError::Permission(format!(
                    "user '{}' is restricted by table/row/column policies and cannot execute DDL or administrative statements",
                    auth.effective_user
                )));
            }
            if fold_session_functions_in_stmt(snap, auth, stmt) {
                modified = true;
            }
        }
    }

    if !modified {
        return Ok(Cow::Borrowed(sql));
    }

    let rendered = stmt.to_string();
    if hint_prefix.is_empty() {
        Ok(Cow::Owned(rendered))
    } else {
        Ok(Cow::Owned(format!("{hint_prefix}{rendered}")))
    }
}

fn table_object_name(to: &TableObject) -> String {
    match to {
        TableObject::TableName(name) => object_name_last(name),
        TableObject::TableFunction(f) => f.name.to_string(),
        TableObject::TableQuery(_) => String::new(),
    }
}

fn extract_delete_targets(del: &datafusion::sql::sqlparser::ast::Delete) -> Vec<String> {
    let mut out = Vec::new();
    let twjs: &[TableWithJoins] = match &del.from {
        datafusion::sql::sqlparser::ast::FromTable::WithFromKeyword(v) => v,
        datafusion::sql::sqlparser::ast::FromTable::WithoutKeyword(v) => v,
    };
    if !del.tables.is_empty() {
        let mut alias_to_tbl = HashMap::new();
        let empty_ctes: Vec<HashSet<String>> = Vec::new();
        for twj in twjs {
            collect_table_aliases(&twj.relation, &empty_ctes, &mut alias_to_tbl);
            for j in &twj.joins {
                collect_table_aliases(&j.relation, &empty_ctes, &mut alias_to_tbl);
            }
        }
        for t in &del.tables {
            let name = object_name_last(t).to_ascii_lowercase();
            let resolved = alias_to_tbl.get(&name).cloned().unwrap_or(name);
            out.push(resolved);
        }
        return out;
    }
    for twj in twjs {
        if let TableFactor::Table { name, .. } = &twj.relation {
            out.push(object_name_last(name).to_ascii_lowercase());
        }
    }
    out
}

fn delete_has_joins(del: &datafusion::sql::sqlparser::ast::Delete) -> bool {
    let twjs: &[TableWithJoins] = match &del.from {
        datafusion::sql::sqlparser::ast::FromTable::WithFromKeyword(v) => v,
        datafusion::sql::sqlparser::ast::FromTable::WithoutKeyword(v) => v,
    };
    twjs.iter().any(|t| !t.joins.is_empty())
}

/// Verify SELECT privileges on direct auxiliary tables (`TableFactor::Table`) referenced by
/// `UPDATE ... FROM / JOIN` or `DELETE ... USING / JOIN` without re-verifying already-handled
/// subqueries (`TableFactor::Derived` is governed by `govern_subquery_reads_in_stmt`).
fn verify_dml_aux_table_factor(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    tf: &TableFactor,
    schema: &dyn DbSchemaProvider,
    local_aliases: &mut HashMap<String, String>,
) -> Result<()> {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tbl_lower = object_name_last(name).to_ascii_lowercase();
            if is_restricted_internal_table(&tbl_lower, schema) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: direct access to internal/shadow table '{tbl_lower}' is restricted"
                )));
            }
            if !snap.has_table_privilege(&auth.effective_user, db_name, &tbl_lower, PRIV_SELECT) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: user '{}' lacks SELECT privilege on '{db_name}.{tbl_lower}'",
                    auth.effective_user
                )));
            }
            let alias_key = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_lowercase())
                .unwrap_or_else(|| tbl_lower.clone());
            local_aliases.insert(alias_key, tbl_lower);
            Ok(())
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            verify_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &table_with_joins.relation,
                schema,
                local_aliases,
            )?;
            for join in &table_with_joins.joins {
                verify_dml_aux_table_factor(
                    snap,
                    auth,
                    db_name,
                    &join.relation,
                    schema,
                    local_aliases,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_dml_aux_twj(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    twj: &TableWithJoins,
    schema: &dyn DbSchemaProvider,
    local_aliases: &mut HashMap<String, String>,
) -> Result<()> {
    verify_dml_aux_table_factor(snap, auth, db_name, &twj.relation, schema, local_aliases)?;
    for join in &twj.joins {
        verify_dml_aux_table_factor(snap, auth, db_name, &join.relation, schema, local_aliases)?;
    }
    Ok(())
}

fn verify_update_aux_tables_and_exprs(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    upd: &datafusion::sql::sqlparser::ast::Update,
    schema: &dyn DbSchemaProvider,
) -> Result<()> {
    let mut local_aliases = HashMap::new();
    let empty_ctes: Vec<HashSet<String>> = Vec::new();
    collect_table_aliases(&upd.table.relation, &empty_ctes, &mut local_aliases);
    for join in &upd.table.joins {
        verify_dml_aux_table_factor(
            snap,
            auth,
            db_name,
            &join.relation,
            schema,
            &mut local_aliases,
        )?;
    }
    if let Some(from_kind) = &upd.from {
        let twjs = match from_kind {
            UpdateTableFromKind::BeforeSet(v) | UpdateTableFromKind::AfterSet(v) => v,
        };
        for twj in twjs {
            verify_dml_aux_twj(snap, auth, db_name, twj, schema, &mut local_aliases)?;
        }
    }

    let mut cte_scopes = Vec::new();
    let mut outer_alias_maps = vec![local_aliases];
    verify_join_operators_in_twj(
        snap,
        auth,
        db_name,
        &upd.table,
        schema,
        &mut cte_scopes,
        &mut outer_alias_maps,
    )?;
    if let Some(from_kind) = &upd.from {
        let twjs = match from_kind {
            UpdateTableFromKind::BeforeSet(v) | UpdateTableFromKind::AfterSet(v) => v,
        };
        for twj in twjs {
            verify_join_operators_in_twj(
                snap,
                auth,
                db_name,
                twj,
                schema,
                &mut cte_scopes,
                &mut outer_alias_maps,
            )?;
        }
    }
    for assign in &upd.assignments {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            &assign.value,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(sel) = &upd.selection {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            sel,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(ret) = &upd.returning {
        for item in ret {
            match item {
                SelectItem::UnnamedExpr(e)
                | SelectItem::ExprWithAlias { expr: e, .. }
                | SelectItem::ExprWithAliases { expr: e, .. } => {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        e,
                        schema,
                        &mut cte_scopes,
                        &mut outer_alias_maps,
                    )?;
                }
                _ => {}
            }
        }
    }
    for ob in &upd.order_by {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            &ob.expr,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(lim) = &upd.limit {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            lim,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    Ok(())
}

fn verify_delete_aux_tables_and_exprs(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    del: &datafusion::sql::sqlparser::ast::Delete,
    schema: &dyn DbSchemaProvider,
) -> Result<()> {
    let mut local_aliases = HashMap::new();
    let empty_ctes: Vec<HashSet<String>> = Vec::new();
    let twjs: &[TableWithJoins] = match &del.from {
        datafusion::sql::sqlparser::ast::FromTable::WithFromKeyword(v) => v,
        datafusion::sql::sqlparser::ast::FromTable::WithoutKeyword(v) => v,
    };
    for twj in twjs {
        collect_table_aliases(&twj.relation, &empty_ctes, &mut local_aliases);
        for join in &twj.joins {
            verify_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &join.relation,
                schema,
                &mut local_aliases,
            )?;
        }
    }
    if let Some(using) = &del.using {
        for twj in using {
            verify_dml_aux_twj(snap, auth, db_name, twj, schema, &mut local_aliases)?;
        }
    }
    let mut cte_scopes = Vec::new();
    let mut outer_alias_maps = vec![local_aliases];
    for twj in twjs {
        verify_join_operators_in_twj(
            snap,
            auth,
            db_name,
            twj,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(using) = &del.using {
        for twj in using {
            verify_join_operators_in_twj(
                snap,
                auth,
                db_name,
                twj,
                schema,
                &mut cte_scopes,
                &mut outer_alias_maps,
            )?;
        }
    }
    if let Some(sel) = &del.selection {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            sel,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(ret) = &del.returning {
        for item in ret {
            match item {
                SelectItem::UnnamedExpr(e)
                | SelectItem::ExprWithAlias { expr: e, .. }
                | SelectItem::ExprWithAliases { expr: e, .. } => {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        e,
                        schema,
                        &mut cte_scopes,
                        &mut outer_alias_maps,
                    )?;
                }
                _ => {}
            }
        }
    }
    for ob in &del.order_by {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            &ob.expr,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    if let Some(lim) = &del.limit {
        verify_expr_for_denied_cols_and_subqueries(
            snap,
            auth,
            db_name,
            lim,
            schema,
            &mut cte_scopes,
            &mut outer_alias_maps,
        )?;
    }
    Ok(())
}

/// Expand views and wrap RLS/CLS physical tables for direct `TableFactor::Table` nodes in
/// DML `FROM`/`USING`/`JOIN` clauses (skipping pre-existing `TableFactor::Derived`, which
/// were already governed by `govern_subquery_reads_in_stmt`).
fn expand_and_wrap_dml_aux_table_factor(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    tf: &mut TableFactor,
    schema: &dyn DbSchemaProvider,
) -> Result<bool> {
    match tf {
        TableFactor::Table { .. } => {
            let mut visiting = Vec::new();
            let mut cte_scopes = Vec::new();
            let expanded = expand_views_table_factor(
                snap,
                auth,
                db_name,
                tf,
                schema,
                true,
                &mut visiting,
                &mut cte_scopes,
            )?;
            let wrapped = wrap_table_factor(snap, auth, db_name, tf, schema, &mut cte_scopes)?;
            Ok(expanded || wrapped)
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            let mut changed = expand_and_wrap_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &mut table_with_joins.relation,
                schema,
            )?;
            for join in &mut table_with_joins.joins {
                if expand_and_wrap_dml_aux_table_factor(
                    snap,
                    auth,
                    db_name,
                    &mut join.relation,
                    schema,
                )? {
                    changed = true;
                }
            }
            Ok(changed)
        }
        _ => Ok(false),
    }
}

fn expand_and_wrap_update_aux_tables(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    upd: &mut datafusion::sql::sqlparser::ast::Update,
    schema: &dyn DbSchemaProvider,
) -> Result<bool> {
    let mut changed = false;
    for join in &mut upd.table.joins {
        if expand_and_wrap_dml_aux_table_factor(snap, auth, db_name, &mut join.relation, schema)? {
            changed = true;
        }
    }
    if let Some(from_kind) = &mut upd.from {
        let twjs = match from_kind {
            UpdateTableFromKind::BeforeSet(v) | UpdateTableFromKind::AfterSet(v) => v,
        };
        for twj in twjs {
            if expand_and_wrap_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &mut twj.relation,
                schema,
            )? {
                changed = true;
            }
            for join in &mut twj.joins {
                if expand_and_wrap_dml_aux_table_factor(
                    snap,
                    auth,
                    db_name,
                    &mut join.relation,
                    schema,
                )? {
                    changed = true;
                }
            }
        }
    }
    Ok(changed)
}

fn expand_and_wrap_delete_aux_tables(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    del: &mut datafusion::sql::sqlparser::ast::Delete,
    schema: &dyn DbSchemaProvider,
) -> Result<bool> {
    let mut changed = false;
    let twjs: &mut [TableWithJoins] = match &mut del.from {
        datafusion::sql::sqlparser::ast::FromTable::WithFromKeyword(v) => v,
        datafusion::sql::sqlparser::ast::FromTable::WithoutKeyword(v) => v,
    };
    for twj in twjs {
        for join in &mut twj.joins {
            if expand_and_wrap_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &mut join.relation,
                schema,
            )? {
                changed = true;
            }
        }
    }
    if let Some(using) = &mut del.using {
        for twj in using {
            if expand_and_wrap_dml_aux_table_factor(
                snap,
                auth,
                db_name,
                &mut twj.relation,
                schema,
            )? {
                changed = true;
            }
            for join in &mut twj.joins {
                if expand_and_wrap_dml_aux_table_factor(
                    snap,
                    auth,
                    db_name,
                    &mut join.relation,
                    schema,
                )? {
                    changed = true;
                }
            }
        }
    }
    Ok(changed)
}

enum WritePolicyMode {
    Unrestricted,
    RlsChecked {
        using_filter: String,
        check_filter: String,
    },
}

fn check_write_target(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    target_tbl: &str,
    priv_bit: u8,
    schema: &dyn DbSchemaProvider,
) -> Result<WritePolicyMode> {
    if target_tbl.is_empty() || is_restricted_internal_table(target_tbl, schema) {
        return Err(RustSqlError::Permission(format!(
            "write access denied on '{db_name}.{target_tbl}'"
        )));
    }
    if !snap.has_table_privilege(&auth.effective_user, db_name, target_tbl, priv_bit) {
        return Err(RustSqlError::Permission(format!(
            "permission denied: user '{}' lacks write privilege on '{db_name}.{target_tbl}'",
            auth.effective_user
        )));
    }
    // Fail-closed: tables with active DENY/MASK column policies cannot be safely written by non-admins.
    if snap.table_has_cls(&auth.effective_user, db_name, target_tbl) {
        return Err(RustSqlError::Permission(format!(
            "permission denied: writes to column-policy protected table '{db_name}.{target_tbl}' require admin privilege"
        )));
    }
    match snap.effective_row_check_filter(&auth.effective_user, db_name, target_tbl) {
        None => Ok(WritePolicyMode::Unrestricted),
        Some(None) => Err(RustSqlError::Permission(format!(
            "permission denied: writes to row-policy protected table '{db_name}.{target_tbl}' require a WITH CHECK policy or admin privilege"
        ))),
        Some(Some(check_filter)) => {
            let using_filter = snap
                .effective_row_filter(&auth.effective_user, db_name, target_tbl)
                .unwrap_or_else(|| "1 = 0".to_string());
            Ok(WritePolicyMode::RlsChecked {
                using_filter,
                check_filter,
            })
        }
    }
}

fn parse_sql_expr_ast(expr_sql: &str) -> Result<Expr> {
    let dialect = SQLiteDialect {};
    let mut parser = Parser::new(&dialect)
        .try_with_sql(expr_sql)
        .map_err(|e| RustSqlError::Internal(format!("failed to parse policy expression: {e}")))?;
    let expr = parser
        .parse_expr()
        .map_err(|e| RustSqlError::Internal(format!("failed to parse policy expression: {e}")))?;
    if parser.peek_token().token != datafusion::sql::sqlparser::tokenizer::Token::EOF {
        return Err(RustSqlError::Internal(
            "failed to parse policy expression: unexpected trailing tokens".into(),
        ));
    }
    Ok(expr)
}

fn build_rls_check_call_expr(check_expr_sql: &str, msg: &str) -> Result<Expr> {
    let escaped_msg = msg.replace('\'', "''");
    parse_sql_expr_ast(&format!(
        "_rustsql_rls_check(({check_expr_sql}), '{escaped_msg}')"
    ))
}

fn rewrite_delete_with_rls(
    del: &mut datafusion::sql::sqlparser::ast::Delete,
    using_filter: &str,
) -> Result<()> {
    let rls_expr = parse_sql_expr_ast(using_filter)?;
    del.selection = Some(match del.selection.take() {
        Some(orig) => Expr::BinaryOp {
            left: Box::new(Expr::Nested(Box::new(rls_expr))),
            op: BinaryOperator::And,
            right: Box::new(Expr::Nested(Box::new(orig))),
        },
        None => rls_expr,
    });
    Ok(())
}

fn substitute_assignments_in_expr(
    expr: &mut Expr,
    assignments: &[Assignment],
    target_tbl: &str,
    target_alias: Option<&str>,
) -> Result<()> {
    let mut subst_map: HashMap<String, Expr> = HashMap::new();
    for a in assignments {
        match &a.target {
            AssignmentTarget::ColumnName(obj) => {
                let col = object_name_last(obj).to_ascii_lowercase();
                subst_map.insert(col, a.value.clone());
            }
            AssignmentTarget::Tuple(_) => {
                return Err(RustSqlError::Permission(
                    "tuple SET assignments are not supported on RLS-protected tables".into(),
                ));
            }
        }
    }
    struct ColSubstitutor<'a> {
        map: &'a HashMap<String, Expr>,
        target_tbl: &'a str,
        target_alias: Option<&'a str>,
        query_depth: usize,
    }
    impl VisitorMut for ColSubstitutor<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, _q: &mut Query) -> ControlFlow<Self::Break> {
            self.query_depth += 1;
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _q: &mut Query) -> ControlFlow<Self::Break> {
            self.query_depth = self.query_depth.saturating_sub(1);
            ControlFlow::Continue(())
        }
        // Perform substitution in `post_visit_expr` (after children have been visited) so
        // self-referencing (`SET dept_id = dept_id`) and swap (`SET a = b, b = a`) assignments
        // are NEVER re-visited recursively, preserving SQL simultaneous old-row evaluation.
        fn post_visit_expr(&mut self, e: &mut Expr) -> ControlFlow<Self::Break> {
            if self.query_depth > 0 {
                return ControlFlow::Continue(());
            }
            let col_opt = match e {
                Expr::Identifier(id) => Some(id.value.to_ascii_lowercase()),
                Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
                    let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
                    let matches_target = qual == self.target_tbl
                        || self.target_alias.is_some_and(|a| qual == a);
                    matches_target.then(|| parts.last().unwrap().value.to_ascii_lowercase())
                }
                _ => None,
            };
            if let Some(col) = col_opt
                && let Some(rhs) = self.map.get(&col)
            {
                *e = Expr::Nested(Box::new(rhs.clone()));
            }
            ControlFlow::Continue(())
        }
    }
    let mut sub = ColSubstitutor {
        map: &subst_map,
        target_tbl,
        target_alias,
        query_depth: 0,
    };
    let _ = expr.visit(&mut sub);
    Ok(())
}

fn rewrite_update_with_rls(
    upd: &mut datafusion::sql::sqlparser::ast::Update,
    db_name: &str,
    target_tbl: &str,
    using_filter: &str,
    check_filter: &str,
) -> Result<()> {
    let target_alias = match &upd.table.relation {
        TableFactor::Table { alias, .. } => alias.as_ref().map(|a| a.name.value.to_ascii_lowercase()),
        _ => None,
    };
    let using_expr = parse_sql_expr_ast(using_filter)?;
    let mut check_expr = parse_sql_expr_ast(check_filter)?;
    substitute_assignments_in_expr(
        &mut check_expr,
        &upd.assignments,
        target_tbl,
        target_alias.as_deref(),
    )?;
    let check_call = build_rls_check_call_expr(
        &check_expr.to_string(),
        &format!("UPDATE violates ROW POLICY WITH CHECK on '{db_name}.{target_tbl}'"),
    )?;
    let visible_cond = match upd.selection.take() {
        Some(orig) => Expr::BinaryOp {
            left: Box::new(Expr::Nested(Box::new(using_expr))),
            op: BinaryOperator::And,
            right: Box::new(Expr::Nested(Box::new(orig))),
        },
        None => using_expr,
    };
    upd.selection = Some(Expr::BinaryOp {
        left: Box::new(Expr::Nested(Box::new(visible_cond))),
        op: BinaryOperator::And,
        right: Box::new(check_call),
    });
    Ok(())
}

fn rewrite_insert_with_check(
    ins: &mut datafusion::sql::sqlparser::ast::Insert,
    db_name: &str,
    target_tbl: &str,
    check_filter: &str,
    schema: &dyn DbSchemaProvider,
) -> Result<()> {
    let target_cols: Vec<String> = if !ins.columns.is_empty() {
        ins.columns.iter().map(object_name_last).collect()
    } else {
        schema.table_columns(target_tbl).ok_or_else(|| {
            RustSqlError::Permission(format!(
                "cannot verify INSERT columns against WITH CHECK on '{db_name}.{target_tbl}'"
            ))
        })?
    };
    if target_cols.is_empty() {
        return Err(RustSqlError::Permission(format!(
            "cannot verify INSERT columns against WITH CHECK on '{db_name}.{target_tbl}'"
        )));
    }
    let Some(src) = ins.source.as_deref_mut() else {
        return Err(RustSqlError::Permission(format!(
            "INSERT DEFAULT VALUES is not permitted on RLS-protected table '{db_name}.{target_tbl}'"
        )));
    };
    let col_select_list: String = target_cols
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let escaped_msg = format!("INSERT violates ROW POLICY WITH CHECK on '{db_name}.{target_tbl}'")
        .replace('\'', "''");

    let inner_sql = match src.body.as_ref() {
        SetExpr::Values(values) => {
            if values.rows.is_empty() {
                return Err(RustSqlError::Permission(
                    "empty VALUES list in INSERT".into(),
                ));
            }
            let mut row_selects = Vec::with_capacity(values.rows.len());
            for row in &values.rows {
                if row.len() != target_cols.len() {
                    return Err(RustSqlError::Protocol(format!(
                        "INSERT column count ({}) does not match VALUES count ({})",
                        target_cols.len(),
                        row.len()
                    )));
                }
                let items: Vec<String> = row
                    .iter()
                    .zip(&target_cols)
                    .map(|(v, c)| format!("({v}) AS \"{}\"", c.replace('"', "\"\"")))
                    .collect();
                row_selects.push(format!("SELECT {}", items.join(", ")));
            }
            row_selects.join(" UNION ALL ")
        }
        _ => {
            let mut aliased = src.clone();
            apply_view_column_aliases(&mut aliased, &target_cols);
            aliased.to_string()
        }
    };

    let checked_sql = format!(
        "SELECT {col_select_list} FROM ({inner_sql}) AS _rs_ins_chk \
         WHERE _rustsql_rls_check(({check_filter}), '{escaped_msg}')"
    );
    let dialect = SQLiteDialect {};
    let mut parsed = Parser::parse_sql(&dialect, &checked_sql)
        .map_err(|e| RustSqlError::Internal(format!("INSERT WITH CHECK rewrite failed: {e}")))?;
    if let Statement::Query(new_src) = parsed.remove(0) {
        *src = *new_src;
        Ok(())
    } else {
        Err(RustSqlError::Internal(
            "INSERT WITH CHECK rewrite produced non-query source".into(),
        ))
    }
}

fn govern_subquery_reads_in_stmt(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    stmt: &mut Statement,
    schema: &dyn DbSchemaProvider,
) -> Result<bool> {
    struct SubqueryGovernor<'a> {
        snap: &'a SecuritySnapshot,
        auth: &'a SessionAuthContext,
        db_name: &'a str,
        schema: &'a dyn DbSchemaProvider,
        query_depth: usize,
        changed: bool,
        err: Option<RustSqlError>,
    }
    impl VisitorMut for SubqueryGovernor<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
            let top_level = self.query_depth == 0;
            self.query_depth += 1;
            if top_level {
                if let Err(e) = verify_query_rbac_and_denied_cols(
                    self.snap,
                    self.auth,
                    self.db_name,
                    query,
                    self.schema,
                ) {
                    self.err = Some(e);
                    return ControlFlow::Break(());
                }
                let mut visiting = Vec::new();
                match expand_views_in_query(
                    self.snap,
                    self.auth,
                    self.db_name,
                    query,
                    self.schema,
                    true,
                    &mut visiting,
                ) {
                    Ok(c) => {
                        if c {
                            self.changed = true;
                        }
                    }
                    Err(e) => {
                        self.err = Some(e);
                        return ControlFlow::Break(());
                    }
                }
                match wrap_physical_tables_in_query(
                    self.snap,
                    self.auth,
                    self.db_name,
                    query,
                    self.schema,
                ) {
                    Ok(c) => {
                        if c {
                            self.changed = true;
                        }
                    }
                    Err(e) => {
                        self.err = Some(e);
                        return ControlFlow::Break(());
                    }
                }
            }
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
            self.query_depth = self.query_depth.saturating_sub(1);
            ControlFlow::Continue(())
        }
    }
    let mut gov = SubqueryGovernor {
        snap,
        auth,
        db_name,
        schema,
        query_depth: 0,
        changed: false,
        err: None,
    };
    let _ = stmt.visit(&mut gov);
    if let Some(e) = gov.err {
        return Err(e);
    }
    Ok(gov.changed)
}

fn check_pragma_permission(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    clean_sql: &str,
    schema: &dyn DbSchemaProvider,
) -> Result<()> {
    let trimmed = clean_sql.trim_end_matches(';').trim();
    let rest = match trimmed.get(..6) {
        Some(p) if p.eq_ignore_ascii_case("PRAGMA") => trimmed[6..].trim(),
        _ => {
            return Err(RustSqlError::Permission(
                "permission denied: unrecognized PRAGMA under active security policies".into(),
            ));
        }
    };
    if rest.contains('=') {
        return Err(RustSqlError::Permission(
            "permission denied: PRAGMA assignment/equality syntax is restricted under active security policies"
                .into(),
        ));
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

    // Strict allowlist for restricted users:
    // 1. Table introspection PRAGMAs (`table_info`, `table_xinfo`) are permitted ONLY with an
    //    explicit parenthesized target table that the user can SELECT and has NO DENY columns.
    //    `index_info`/`index_xinfo` take an index name (not a table name) and `foreign_key_list`
    //    can disclose ungranted referenced tables, so they are blocked under fine-grained RBAC/CLS.
    if matches!(pragma_name.as_str(), "table_info" | "table_xinfo") {
        if let Some(inner) = trailing.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let target = inner
                .trim()
                .trim_matches(['\'', '"', '`', '[', ']'])
                .to_ascii_lowercase();
            if target.is_empty()
                || is_restricted_internal_table(&target, schema)
                || !snap.has_table_privilege(&auth.effective_user, db_name, &target, PRIV_SELECT)
                || snap.has_denied_columns(&auth.effective_user, db_name, &target)
            {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: PRAGMA {pragma_name} restricted on '{db_name}.{target}'"
                )));
            }
            return Ok(());
        }
        return Err(RustSqlError::Permission(format!(
            "permission denied: PRAGMA {pragma_name} requires explicit accessible table"
        )));
    }
    // 2. Harmless parameterless session-setting queries needed by generic SQLite drivers.
    if trailing.is_empty()
        && matches!(
            pragma_name.as_str(),
            "foreign_keys" | "encoding" | "journal_mode" | "busy_timeout" | "query_only"
        )
    {
        return Ok(());
    }
    Err(RustSqlError::Permission(format!(
        "permission denied: PRAGMA {pragma_name} is restricted under fine-grained security policies"
    )))
}

/// Stage 1: Verify `SELECT` privilege on every referenced table/view in the user's ORIGINAL query
/// and reject any explicit reference to a `DENY` column (while permitting `SELECT *` which is
/// safely pruned in Stage 3).
fn verify_query_rbac_and_denied_cols(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &Query,
    schema: &dyn DbSchemaProvider,
) -> Result<()> {
    let mut cte_scopes: Vec<HashSet<String>> = Vec::new();
    let mut outer_alias_maps: Vec<HashMap<String, String>> = Vec::new();
    verify_query_rec(
        snap,
        auth,
        db_name,
        query,
        schema,
        &mut cte_scopes,
        &mut outer_alias_maps,
    )
}

fn verify_query_rec(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &Query,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
) -> Result<()> {
    let mut pushed_cte = false;
    if let Some(with) = &query.with {
        if with.recursive {
            let mut names = HashSet::new();
            for cte in &with.cte_tables {
                names.insert(cte.alias.name.value.to_ascii_lowercase());
            }
            cte_scopes.push(names);
            pushed_cte = true;
            for cte in &with.cte_tables {
                verify_query_rec(
                    snap,
                    auth,
                    db_name,
                    &cte.query,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                )?;
            }
        } else {
            // Non-recursive WITH: each CTE sees prior CTEs in the same WITH clause,
            // while NOT shadowing a same-named physical table inside its own definition.
            cte_scopes.push(HashSet::new());
            pushed_cte = true;
            for cte in &with.cte_tables {
                verify_query_rec(
                    snap,
                    auth,
                    db_name,
                    &cte.query,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                )?;
                if let Some(scope) = cte_scopes.last_mut() {
                    scope.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
        }
    }

    verify_set_expr(
        snap,
        auth,
        db_name,
        &query.body,
        schema,
        cte_scopes,
        outer_alias_maps,
    )?;

    // Verify ORDER BY / LIMIT / OFFSET / FETCH expressions across ALL query bodies
    // (SELECT, UNION/INTERSECT/EXCEPT, VALUES, etc.). When the body is a SELECT, push its
    // top-level FROM aliases so `SELECT id FROM orders ORDER BY cost_amt` fails fast on DENY cols.
    let has_tail_clauses =
        query.order_by.is_some() || query.limit_clause.is_some() || query.fetch.is_some();
    if has_tail_clauses {
        let pushed_top = if let SetExpr::Select(sel) = query.body.as_ref() {
            let mut top_aliases = HashMap::new();
            for twj in &sel.from {
                collect_table_aliases(&twj.relation, cte_scopes, &mut top_aliases);
                for join in &twj.joins {
                    collect_table_aliases(&join.relation, cte_scopes, &mut top_aliases);
                }
            }
            outer_alias_maps.push(top_aliases);
            true
        } else {
            false
        };
        let res = (|| -> Result<()> {
            if let Some(order_by) = &query.order_by
                && let OrderByKind::Expressions(order_exprs) = &order_by.kind
            {
                for ob in order_exprs {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        &ob.expr,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
            }
            if let Some(limit_clause) = &query.limit_clause {
                match limit_clause {
                    LimitClause::LimitOffset {
                        limit,
                        offset,
                        limit_by,
                    } => {
                        if let Some(e) = limit {
                            verify_expr_for_denied_cols_and_subqueries(
                                snap,
                                auth,
                                db_name,
                                e,
                                schema,
                                cte_scopes,
                                outer_alias_maps,
                            )?;
                        }
                        if let Some(off) = offset {
                            verify_expr_for_denied_cols_and_subqueries(
                                snap,
                                auth,
                                db_name,
                                &off.value,
                                schema,
                                cte_scopes,
                                outer_alias_maps,
                            )?;
                        }
                        for e in limit_by {
                            verify_expr_for_denied_cols_and_subqueries(
                                snap,
                                auth,
                                db_name,
                                e,
                                schema,
                                cte_scopes,
                                outer_alias_maps,
                            )?;
                        }
                    }
                    LimitClause::OffsetCommaLimit { offset, limit } => {
                        verify_expr_for_denied_cols_and_subqueries(
                            snap,
                            auth,
                            db_name,
                            offset,
                            schema,
                            cte_scopes,
                            outer_alias_maps,
                        )?;
                        verify_expr_for_denied_cols_and_subqueries(
                            snap,
                            auth,
                            db_name,
                            limit,
                            schema,
                            cte_scopes,
                            outer_alias_maps,
                        )?;
                    }
                }
            }
            if let Some(fetch) = &query.fetch
                && let Some(qty) = &fetch.quantity
            {
                verify_expr_for_denied_cols_and_subqueries(
                    snap,
                    auth,
                    db_name,
                    qty,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                )?;
            }
            Ok(())
        })();
        if pushed_top {
            outer_alias_maps.pop();
        }
        res?;
    }

    if pushed_cte {
        cte_scopes.pop();
    }
    Ok(())
}

fn collect_table_aliases(
    tf: &TableFactor,
    cte_scopes: &[HashSet<String>],
    out: &mut HashMap<String, String>,
) {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tbl_lower = object_name_last(name).to_ascii_lowercase();
            if cte_scopes.iter().any(|s| s.contains(&tbl_lower)) {
                return;
            }
            let key = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_lowercase())
                .unwrap_or_else(|| tbl_lower.clone());
            out.insert(key, tbl_lower);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_table_aliases(&table_with_joins.relation, cte_scopes, out);
            for j in &table_with_joins.joins {
                collect_table_aliases(&j.relation, cte_scopes, out);
            }
        }
        _ => {}
    }
}

fn verify_set_expr(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    body: &SetExpr,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
) -> Result<()> {
    match body {
        SetExpr::Select(sel) => {
            verify_select(snap, auth, db_name, sel, schema, cte_scopes, outer_alias_maps)
        }
        SetExpr::Query(q) => {
            verify_query_rec(snap, auth, db_name, q, schema, cte_scopes, outer_alias_maps)
        }
        SetExpr::SetOperation { left, right, .. } => {
            verify_set_expr(snap, auth, db_name, left, schema, cte_scopes, outer_alias_maps)?;
            verify_set_expr(snap, auth, db_name, right, schema, cte_scopes, outer_alias_maps)
        }
        SetExpr::Values(values) => {
            for row in &values.rows {
                for expr in row.iter() {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        expr,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_select(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    sel: &Select,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
) -> Result<()> {
    // 1. Collect alias -> concrete table/view name in this SELECT's FROM + JOINs,
    // verifying SELECT privilege on every referenced non-CTE object.
    let mut local_aliases: HashMap<String, String> = HashMap::new();
    for twj in &sel.from {
        verify_table_factor(
            snap,
            auth,
            db_name,
            &twj.relation,
            schema,
            cte_scopes,
            outer_alias_maps,
            &mut local_aliases,
        )?;
        for join in &twj.joins {
            verify_table_factor(
                snap,
                auth,
                db_name,
                &join.relation,
                schema,
                cte_scopes,
                outer_alias_maps,
                &mut local_aliases,
            )?;
        }
    }

    // 2. Push local_aliases so correlated subqueries & expressions inside this SELECT can check DENY cols.
    outer_alias_maps.push(local_aliases);

    let check_res = (|| -> Result<()> {
        for item in &sel.projection {
            match item {
                SelectItem::UnnamedExpr(e)
                | SelectItem::ExprWithAlias { expr: e, .. }
                | SelectItem::ExprWithAliases { expr: e, .. } => {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        e,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => {}
            }
        }
        for twj in &sel.from {
            verify_join_operators_in_twj(
                snap,
                auth,
                db_name,
                twj,
                schema,
                cte_scopes,
                outer_alias_maps,
            )?;
        }
        if let Some(selection) = &sel.selection {
            verify_expr_for_denied_cols_and_subqueries(
                snap,
                auth,
                db_name,
                selection,
                schema,
                cte_scopes,
                outer_alias_maps,
            )?;
        }
        if let datafusion::sql::sqlparser::ast::GroupByExpr::Expressions(exprs, _) = &sel.group_by {
            for e in exprs {
                verify_expr_for_denied_cols_and_subqueries(
                    snap,
                    auth,
                    db_name,
                    e,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                )?;
            }
        }
        if let Some(having) = &sel.having {
            verify_expr_for_denied_cols_and_subqueries(
                snap,
                auth,
                db_name,
                having,
                schema,
                cte_scopes,
                outer_alias_maps,
            )?;
        }
        if let Some(qualify) = &sel.qualify {
            verify_expr_for_denied_cols_and_subqueries(
                snap,
                auth,
                db_name,
                qualify,
                schema,
                cte_scopes,
                outer_alias_maps,
            )?;
        }
        for nw in &sel.named_window {
            if let NamedWindowExpr::WindowSpec(spec) = &nw.1 {
                for e in &spec.partition_by {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        e,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
                for ob in &spec.order_by {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        &ob.expr,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
            }
        }
        Ok(())
    })();

    outer_alias_maps.pop();
    check_res
}

fn verify_join_operators_in_twj(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    twj: &TableWithJoins,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
) -> Result<()> {
    if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = &twj.relation
    {
        verify_join_operators_in_twj(
            snap,
            auth,
            db_name,
            table_with_joins,
            schema,
            cte_scopes,
            outer_alias_maps,
        )?;
    }
    for join in &twj.joins {
        if let TableFactor::NestedJoin {
            table_with_joins, ..
        } = &join.relation
        {
            verify_join_operators_in_twj(
                snap,
                auth,
                db_name,
                table_with_joins,
                schema,
                cte_scopes,
                outer_alias_maps,
            )?;
        }
        let constraint = match &join.join_operator {
            JoinOperator::Join(c)
            | JoinOperator::Inner(c)
            | JoinOperator::Left(c)
            | JoinOperator::LeftOuter(c)
            | JoinOperator::Right(c)
            | JoinOperator::RightOuter(c)
            | JoinOperator::FullOuter(c)
            | JoinOperator::CrossJoin(c)
            | JoinOperator::Semi(c)
            | JoinOperator::LeftSemi(c)
            | JoinOperator::RightSemi(c)
            | JoinOperator::Anti(c)
            | JoinOperator::LeftAnti(c)
            | JoinOperator::RightAnti(c)
            | JoinOperator::StraightJoin(c) => Some(c),
            JoinOperator::AsOf {
                match_condition,
                constraint,
            } => {
                verify_expr_for_denied_cols_and_subqueries(
                    snap,
                    auth,
                    db_name,
                    match_condition,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                )?;
                Some(constraint)
            }
            _ => None,
        };
        if let Some(c) = constraint {
            match c {
                JoinConstraint::On(e) => {
                    verify_expr_for_denied_cols_and_subqueries(
                        snap,
                        auth,
                        db_name,
                        e,
                        schema,
                        cte_scopes,
                        outer_alias_maps,
                    )?;
                }
                JoinConstraint::Using(cols) => {
                    if let Some(cur_scope) = outer_alias_maps.last() {
                        for col_obj in cols {
                            let col = object_name_last(col_obj).to_ascii_lowercase();
                            for tbl in cur_scope.values() {
                                if is_col_denied_on_table_or_view(
                                    snap,
                                    &auth.effective_user,
                                    db_name,
                                    tbl,
                                    &col,
                                    schema,
                                ) {
                                    return Err(RustSqlError::Permission(format!(
                                        "permission denied: column '{db_name}.{tbl}.{col}' is restricted for user '{}'",
                                        auth.effective_user
                                    )));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_table_factor(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    tf: &TableFactor,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
    local_aliases: &mut HashMap<String, String>,
) -> Result<()> {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tbl_lower = object_name_last(name).to_ascii_lowercase();
            let is_cte = cte_scopes.iter().any(|s| s.contains(&tbl_lower));
            if is_cte {
                return Ok(());
            }
            if is_restricted_internal_table(&tbl_lower, schema) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: direct access to internal/shadow table '{tbl_lower}' is restricted"
                )));
            }
            if !snap.has_table_privilege(&auth.effective_user, db_name, &tbl_lower, PRIV_SELECT) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: user '{}' lacks SELECT privilege on '{db_name}.{tbl_lower}'",
                    auth.effective_user
                )));
            }
            let alias_key = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_lowercase())
                .unwrap_or_else(|| tbl_lower.clone());
            local_aliases.insert(alias_key, tbl_lower);
            Ok(())
        }
        TableFactor::Derived { subquery, .. } => {
            verify_query_rec(snap, auth, db_name, subquery, schema, cte_scopes, outer_alias_maps)
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            verify_table_factor(
                snap,
                auth,
                db_name,
                &table_with_joins.relation,
                schema,
                cte_scopes,
                outer_alias_maps,
                local_aliases,
            )?;
            for join in &table_with_joins.joins {
                verify_table_factor(
                    snap,
                    auth,
                    db_name,
                    &join.relation,
                    schema,
                    cte_scopes,
                    outer_alias_maps,
                    local_aliases,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_expr_for_denied_cols_and_subqueries(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    expr: &Expr,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    outer_alias_maps: &mut Vec<HashMap<String, String>>,
) -> Result<()> {
    struct ExprValidator<'a> {
        snap: &'a SecuritySnapshot,
        auth: &'a SessionAuthContext,
        db_name: &'a str,
        schema: &'a dyn DbSchemaProvider,
        cte_scopes: &'a mut Vec<HashSet<String>>,
        outer_alias_maps: &'a mut Vec<HashMap<String, String>>,
        query_depth: usize,
        err: Option<RustSqlError>,
    }

    impl Visitor for ExprValidator<'_> {
        type Break = ();

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
            let top_level = self.query_depth == 0;
            self.query_depth += 1;
            if top_level
                && let Err(e) = verify_query_rec(
                    self.snap,
                    self.auth,
                    self.db_name,
                    query,
                    self.schema,
                    self.cte_scopes,
                    self.outer_alias_maps,
                )
            {
                self.err = Some(e);
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
            self.query_depth = self.query_depth.saturating_sub(1);
            ControlFlow::Continue(())
        }

        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<Self::Break> {
            if self.query_depth > 0 {
                return ControlFlow::Continue(());
            }
            match e {
                Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
                    let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
                    let col = parts[parts.len() - 1].value.to_ascii_lowercase();
                    for scope in self.outer_alias_maps.iter().rev() {
                        if let Some(tbl) = scope.get(&qual) {
                            if is_col_denied_on_table_or_view(
                                self.snap,
                                &self.auth.effective_user,
                                self.db_name,
                                tbl,
                                &col,
                                self.schema,
                            ) {
                                self.err = Some(RustSqlError::Permission(format!(
                                    "permission denied: column '{}.{}.{}' is restricted for user '{}'",
                                    self.db_name, tbl, col, self.auth.effective_user
                                )));
                                return ControlFlow::Break(());
                            }
                            break;
                        }
                    }
                }
                Expr::Identifier(id) => {
                    let col = id.value.to_ascii_lowercase();
                    for scope in self.outer_alias_maps.iter().rev() {
                        let mut bound_in_scope = false;
                        for tbl in scope.values() {
                            if is_col_denied_on_table_or_view(
                                self.snap,
                                &self.auth.effective_user,
                                self.db_name,
                                tbl,
                                &col,
                                self.schema,
                            ) {
                                self.err = Some(RustSqlError::Permission(format!(
                                    "permission denied: column '{}.{}.{}' is restricted for user '{}'",
                                    self.db_name, tbl, col, self.auth.effective_user
                                )));
                                return ControlFlow::Break(());
                            }
                            if table_or_view_has_column(self.schema, tbl, &col) {
                                bound_in_scope = true;
                            }
                        }
                        if bound_in_scope {
                            break;
                        }
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }

    let mut v = ExprValidator {
        snap,
        auth,
        db_name,
        schema,
        cte_scopes,
        outer_alias_maps,
        query_depth: 0,
        err: None,
    };
    let _ = expr.visit(&mut v);
    if let Some(e) = v.err {
        return Err(e);
    }
    Ok(())
}

/// Extract `(optional_column_aliases, select_sql)` from a `CREATE VIEW ... AS <select>` definition.
fn extract_view_select(view_ddl: &str) -> Option<(Vec<String>, String)> {
    let dialect = SQLiteDialect {};
    let stmts = Parser::parse_sql(&dialect, view_ddl).ok()?;
    let stmt = stmts.into_iter().next()?;
    if let Statement::CreateView(cv) = stmt {
        let cols: Vec<String> = cv
            .columns
            .into_iter()
            .map(|c| c.name.value)
            .collect();
        return Some((cols, cv.query.to_string()));
    }
    None
}

/// Apply explicit `CREATE VIEW v(a, b) AS SELECT x, y ...` column aliases onto the view's top-level
/// projection (including leftmost branch of `UNION`/`INTERSECT`/`EXCEPT` and parenthesized queries)
/// so the derived subquery works identically on both SQLite and DataFusion.
fn apply_view_column_aliases(query: &mut Query, col_aliases: &[String]) {
    if col_aliases.is_empty() {
        return;
    }
    apply_set_expr_column_aliases(query.body.as_mut(), col_aliases);
}

fn apply_set_expr_column_aliases(body: &mut SetExpr, col_aliases: &[String]) {
    match body {
        SetExpr::Select(sel) if sel.projection.len() == col_aliases.len() => {
            for (item, alias_name) in sel.projection.iter_mut().zip(col_aliases.iter()) {
                let new_alias = Ident::with_quote('"', alias_name.clone());
                match item {
                    SelectItem::UnnamedExpr(e) => {
                        let expr = e.clone();
                        *item = SelectItem::ExprWithAlias {
                            expr,
                            alias: new_alias,
                        };
                    }
                    SelectItem::ExprWithAlias { alias, .. } => {
                        *alias = new_alias;
                    }
                    SelectItem::ExprWithAliases { expr, .. } => {
                        let expr = expr.clone();
                        *item = SelectItem::ExprWithAlias {
                            expr,
                            alias: new_alias,
                        };
                    }
                    _ => {}
                }
            }
        }
        SetExpr::Query(inner) => apply_view_column_aliases(inner, col_aliases),
        SetExpr::SetOperation { left, .. } => {
            apply_set_expr_column_aliases(left.as_mut(), col_aliases);
        }
        _ => {}
    }
}

/// Stage 2: Recursively inline view definitions as derived subqueries so queries against shared
/// views run on DataFusion OLAP and automatically inherit all physical base-table RLS/CLS policies.
fn expand_views_in_query(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &mut Query,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
    visiting: &mut Vec<String>,
) -> Result<bool> {
    if !schema.has_any_views() {
        return Ok(false);
    }
    let mut cte_scopes: Vec<HashSet<String>> = Vec::new();
    expand_views_query_rec(
        snap,
        auth,
        db_name,
        query,
        schema,
        restricted,
        visiting,
        &mut cte_scopes,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_views_query_rec(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &mut Query,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
    visiting: &mut Vec<String>,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    let mut changed = false;
    let mut pushed = false;
    if let Some(with) = &mut query.with {
        if with.recursive {
            let mut names = HashSet::new();
            for cte in &with.cte_tables {
                names.insert(cte.alias.name.value.to_ascii_lowercase());
            }
            cte_scopes.push(names);
            pushed = true;
            for cte in &mut with.cte_tables {
                if expand_views_query_rec(
                    snap,
                    auth,
                    db_name,
                    &mut cte.query,
                    schema,
                    restricted,
                    visiting,
                    cte_scopes,
                )? {
                    changed = true;
                }
            }
        } else {
            cte_scopes.push(HashSet::new());
            pushed = true;
            for cte in &mut with.cte_tables {
                if expand_views_query_rec(
                    snap,
                    auth,
                    db_name,
                    &mut cte.query,
                    schema,
                    restricted,
                    visiting,
                    cte_scopes,
                )? {
                    changed = true;
                }
                if let Some(scope) = cte_scopes.last_mut() {
                    scope.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
        }
    }

    if expand_views_set_expr(
        snap,
        auth,
        db_name,
        &mut query.body,
        schema,
        restricted,
        visiting,
        cte_scopes,
    )? {
        changed = true;
    }

    if query.order_by.is_some() || query.limit_clause.is_some() || query.fetch.is_some() {
        let mut exp = SubqueryViewExpander {
            snap,
            auth,
            db_name,
            schema,
            restricted,
            visiting,
            cte_scopes,
            query_depth: 0,
            changed: false,
            err: None,
        };
        visit_query_tail_clauses_mut(query, &mut exp);
        if let Some(e) = exp.err.take() {
            if pushed {
                cte_scopes.pop();
            }
            return Err(e);
        }
        if exp.changed {
            changed = true;
        }
    }

    if pushed {
        cte_scopes.pop();
    }
    Ok(changed)
}

struct SubqueryViewExpander<'a> {
    snap: &'a SecuritySnapshot,
    auth: &'a SessionAuthContext,
    db_name: &'a str,
    schema: &'a dyn DbSchemaProvider,
    restricted: bool,
    visiting: &'a mut Vec<String>,
    cte_scopes: &'a mut Vec<HashSet<String>>,
    query_depth: usize,
    changed: bool,
    err: Option<RustSqlError>,
}

impl VisitorMut for SubqueryViewExpander<'_> {
    type Break = ();
    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let top_level = self.query_depth == 0;
        self.query_depth += 1;
        if top_level {
            match expand_views_query_rec(
                self.snap,
                self.auth,
                self.db_name,
                query,
                self.schema,
                self.restricted,
                self.visiting,
                self.cte_scopes,
            ) {
                Ok(c) => {
                    if c {
                        self.changed = true;
                    }
                }
                Err(e) => {
                    self.err = Some(e);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    }
    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
        self.query_depth = self.query_depth.saturating_sub(1);
        ControlFlow::Continue(())
    }
}

fn visit_join_operators_mut_in_twj<V: VisitorMut>(twj: &mut TableWithJoins, visitor: &mut V) {
    if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = &mut twj.relation
    {
        visit_join_operators_mut_in_twj(table_with_joins, visitor);
    }
    for join in &mut twj.joins {
        if let TableFactor::NestedJoin {
            table_with_joins, ..
        } = &mut join.relation
        {
            visit_join_operators_mut_in_twj(table_with_joins, visitor);
        }
        let constraint = match &mut join.join_operator {
            JoinOperator::Join(c)
            | JoinOperator::Inner(c)
            | JoinOperator::Left(c)
            | JoinOperator::LeftOuter(c)
            | JoinOperator::Right(c)
            | JoinOperator::RightOuter(c)
            | JoinOperator::FullOuter(c)
            | JoinOperator::CrossJoin(c)
            | JoinOperator::Semi(c)
            | JoinOperator::LeftSemi(c)
            | JoinOperator::RightSemi(c)
            | JoinOperator::Anti(c)
            | JoinOperator::LeftAnti(c)
            | JoinOperator::RightAnti(c)
            | JoinOperator::StraightJoin(c) => Some(c),
            JoinOperator::AsOf {
                match_condition,
                constraint,
            } => {
                let _ = VisitMut::visit(match_condition, visitor);
                Some(constraint)
            }
            _ => None,
        };
        if let Some(JoinConstraint::On(e)) = constraint {
            let _ = VisitMut::visit(e, visitor);
        }
    }
}

fn visit_query_tail_clauses_mut<V: VisitorMut>(query: &mut Query, visitor: &mut V) {
    if let Some(ob) = &mut query.order_by
        && let OrderByKind::Expressions(exprs) = &mut ob.kind
    {
        for item in exprs {
            let _ = VisitMut::visit(&mut item.expr, visitor);
        }
    }
    if let Some(lc) = &mut query.limit_clause {
        match lc {
            LimitClause::LimitOffset {
                limit,
                offset,
                limit_by,
            } => {
                if let Some(e) = limit {
                    let _ = VisitMut::visit(e, visitor);
                }
                if let Some(off) = offset {
                    let _ = VisitMut::visit(&mut off.value, visitor);
                }
                for e in limit_by {
                    let _ = VisitMut::visit(e, visitor);
                }
            }
            LimitClause::OffsetCommaLimit { offset, limit } => {
                let _ = VisitMut::visit(offset, visitor);
                let _ = VisitMut::visit(limit, visitor);
            }
        }
    }
    if let Some(f) = &mut query.fetch
        && let Some(qty) = &mut f.quantity
    {
        let _ = VisitMut::visit(qty, visitor);
    }
}

fn visit_select_extra_clauses_mut<V: VisitorMut>(sel: &mut Select, visitor: &mut V) {
    if let datafusion::sql::sqlparser::ast::GroupByExpr::Expressions(exprs, _) = &mut sel.group_by {
        for e in exprs {
            let _ = VisitMut::visit(e, visitor);
        }
    }
    if let Some(q) = &mut sel.qualify {
        let _ = VisitMut::visit(q, visitor);
    }
    for nw in &mut sel.named_window {
        if let NamedWindowExpr::WindowSpec(spec) = &mut nw.1 {
            for e in &mut spec.partition_by {
                let _ = VisitMut::visit(e, visitor);
            }
            for ob in &mut spec.order_by {
                let _ = VisitMut::visit(&mut ob.expr, visitor);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_views_set_expr(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    body: &mut SetExpr,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
    visiting: &mut Vec<String>,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    match body {
        SetExpr::Select(sel) => expand_views_select(
            snap,
            auth,
            db_name,
            sel,
            schema,
            restricted,
            visiting,
            cte_scopes,
        ),
        SetExpr::Query(q) => expand_views_query_rec(
            snap,
            auth,
            db_name,
            q,
            schema,
            restricted,
            visiting,
            cte_scopes,
        ),
        SetExpr::SetOperation { left, right, .. } => {
            let a = expand_views_set_expr(
                snap, auth, db_name, left, schema, restricted, visiting, cte_scopes,
            )?;
            let b = expand_views_set_expr(
                snap, auth, db_name, right, schema, restricted, visiting, cte_scopes,
            )?;
            Ok(a || b)
        }
        SetExpr::Values(values) => {
            let mut exp = SubqueryViewExpander {
                snap,
                auth,
                db_name,
                schema,
                restricted,
                visiting,
                cte_scopes,
                query_depth: 0,
                changed: false,
                err: None,
            };
            for row in &mut values.rows {
                for e in row.iter_mut() {
                    let _ = VisitMut::visit(e, &mut exp);
                    if let Some(err) = exp.err.take() {
                        return Err(err);
                    }
                }
            }
            Ok(exp.changed)
        }
        _ => Ok(false),
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_views_select(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    sel: &mut Select,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
    visiting: &mut Vec<String>,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    let mut changed = false;
    for twj in &mut sel.from {
        if expand_views_table_factor(
            snap,
            auth,
            db_name,
            &mut twj.relation,
            schema,
            restricted,
            visiting,
            cte_scopes,
        )? {
            changed = true;
        }
        for join in &mut twj.joins {
            if expand_views_table_factor(
                snap,
                auth,
                db_name,
                &mut join.relation,
                schema,
                restricted,
                visiting,
                cte_scopes,
            )? {
                changed = true;
            }
        }
    }

    // Also expand views inside subqueries appearing in SELECT/JOIN ON/WHERE/GROUP BY/HAVING/QUALIFY/WINDOW.
    let mut exp = SubqueryViewExpander {
        snap,
        auth,
        db_name,
        schema,
        restricted,
        visiting,
        cte_scopes,
        query_depth: 0,
        changed: false,
        err: None,
    };
    for item in &mut sel.projection {
        match item {
            SelectItem::UnnamedExpr(e)
            | SelectItem::ExprWithAlias { expr: e, .. }
            | SelectItem::ExprWithAliases { expr: e, .. } => {
                let _ = e.visit(&mut exp);
            }
            _ => {}
        }
        if let Some(e) = exp.err.take() {
            return Err(e);
        }
    }
    for twj in &mut sel.from {
        visit_join_operators_mut_in_twj(twj, &mut exp);
        if let Some(e) = exp.err.take() {
            return Err(e);
        }
    }
    if let Some(w) = &mut sel.selection {
        let _ = VisitMut::visit(w, &mut exp);
        if let Some(e) = exp.err.take() {
            return Err(e);
        }
    }
    if let Some(h) = &mut sel.having {
        let _ = VisitMut::visit(h, &mut exp);
        if let Some(e) = exp.err.take() {
            return Err(e);
        }
    }
    visit_select_extra_clauses_mut(sel, &mut exp);
    if let Some(e) = exp.err.take() {
        return Err(e);
    }
    Ok(changed || exp.changed)
}

#[allow(clippy::too_many_arguments)]
fn expand_views_table_factor(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    tf: &mut TableFactor,
    schema: &dyn DbSchemaProvider,
    restricted: bool,
    visiting: &mut Vec<String>,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let orig_ident = object_name_last(name);
            let tbl_lower = orig_ident.to_ascii_lowercase();
            if cte_scopes.iter().any(|s| s.contains(&tbl_lower)) {
                return Ok(false);
            }
            let Some(view_ddl) = schema.view_definition(&tbl_lower) else {
                return Ok(false);
            };
            if visiting.len() >= MAX_VIEW_EXPANSION_DEPTH || visiting.contains(&tbl_lower) {
                return Err(RustSqlError::Protocol(format!(
                    "cyclic or overly nested view expansion detected for '{tbl_lower}'"
                )));
            }
            let Some((col_aliases, select_sql)) = extract_view_select(&view_ddl) else {
                if restricted {
                    return Err(RustSqlError::Permission(format!(
                        "cannot safely expand view '{db_name}.{tbl_lower}' under active security policies"
                    )));
                }
                return Ok(false);
            };
            let dialect = SQLiteDialect {};
            let mut parsed = match Parser::parse_sql(&dialect, &select_sql) {
                Ok(s) if s.len() == 1 => s,
                _ => {
                    if restricted {
                        return Err(RustSqlError::Permission(format!(
                            "cannot parse view '{db_name}.{tbl_lower}' under active security policies"
                        )));
                    }
                    return Ok(false);
                }
            };
            let Statement::Query(mut view_query) = parsed.remove(0) else {
                return Ok(false);
            };
            apply_view_column_aliases(&mut view_query, &col_aliases);

            visiting.push(tbl_lower.clone());
            // Prune any top-level view projection items that reference a base table or nested
            // view's DENY column BEFORE expanding nested views (so `FROM nested_view` aliases are
            // still intact for transitive taint lookup). If all columns are pruned, fail closed.
            let pruned_base_denied = if restricted {
                let res = prune_denied_view_projections(
                    snap,
                    &auth.effective_user,
                    db_name,
                    &tbl_lower,
                    &mut view_query,
                    schema,
                    visiting,
                );
                match res {
                    Ok(pruned) => pruned,
                    Err(e) => {
                        visiting.pop();
                        return Err(e);
                    }
                }
            } else {
                HashSet::new()
            };

            // Expand nested views inside this view using fresh CTE scope.
            let mut inner_ctes = Vec::new();
            let res = expand_views_query_rec(
                snap,
                auth,
                db_name,
                &mut view_query,
                schema,
                restricted,
                visiting,
                &mut inner_ctes,
            );
            visiting.pop();
            res?;

            // Apply explicit view-level RLS and/or CLS policies attached directly to the view name.
            if restricted {
                let view_rls =
                    snap.effective_row_filter(&auth.effective_user, db_name, &tbl_lower);
                let view_cls = snap.effective_column_actions_for_table(
                    &auth.effective_user,
                    db_name,
                    &tbl_lower,
                );
                if view_rls.is_some() || !view_cls.is_empty() {
                    let mut out_cols: Option<Vec<String>> = if !col_aliases.is_empty() {
                        Some(col_aliases.clone())
                    } else {
                        schema.view_columns(&tbl_lower)
                    };
                    if let Some(ref mut cols) = out_cols {
                        cols.retain(|c| !pruned_base_denied.contains(&c.to_ascii_lowercase()));
                    }
                    let select_list = if !view_cls.is_empty() {
                        let Some(cols) = out_cols else {
                            return Err(RustSqlError::Permission(format!(
                                "cannot safely apply column policies to view '{db_name}.{tbl_lower}' without known column metadata"
                            )));
                        };
                        let mut proj = Vec::with_capacity(cols.len());
                        for col in &cols {
                            let col_l = col.to_ascii_lowercase();
                            let escaped = col.replace('"', "\"\"");
                            match view_cls.get(&col_l) {
                                Some(ColumnPolicyAction::Deny) => continue,
                                Some(act) => {
                                    let expr = build_mask_sql_expr(col, act);
                                    proj.push(format!("{expr} AS \"{escaped}\""));
                                }
                                None => proj.push(format!("\"{escaped}\"")),
                            }
                        }
                        if proj.is_empty() {
                            return Err(RustSqlError::Permission(format!(
                                "permission denied: all columns of view '{db_name}.{tbl_lower}' are restricted for user '{}'",
                                auth.effective_user
                            )));
                        }
                        proj.join(", ")
                    } else {
                        "*".to_string()
                    };
                    let where_clause = if let Some(ref rls) = view_rls {
                        format!(" WHERE ({rls})")
                    } else {
                        String::new()
                    };
                    let wrapped_sql = format!(
                        "SELECT {select_list} FROM ({view_query}) AS \"{}\"{where_clause}",
                        tbl_lower.replace('"', "\"\"")
                    );
                    let mut wrapped_parsed = Parser::parse_sql(&dialect, &wrapped_sql)
                        .map_err(|e| {
                            RustSqlError::Internal(format!("view RLS/CLS wrap error: {e}"))
                        })?;
                    if let Statement::Query(wq) = wrapped_parsed.remove(0) {
                        view_query = wq;
                    }
                }
            }

            let effective_alias = alias.clone().unwrap_or_else(|| TableAlias {
                explicit: true,
                name: Ident::with_quote('"', orig_ident),
                columns: Vec::new(),
                at: None,
            });
            *tf = TableFactor::Derived {
                lateral: false,
                subquery: view_query,
                alias: Some(effective_alias),
                sample: None,
            };
            Ok(true)
        }
        TableFactor::Derived { subquery, .. } => expand_views_query_rec(
            snap, auth, db_name, subquery, schema, restricted, visiting, cte_scopes,
        ),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            let mut changed = expand_views_table_factor(
                snap,
                auth,
                db_name,
                &mut table_with_joins.relation,
                schema,
                restricted,
                visiting,
                cte_scopes,
            )?;
            for join in &mut table_with_joins.joins {
                if expand_views_table_factor(
                    snap,
                    auth,
                    db_name,
                    &mut join.relation,
                    schema,
                    restricted,
                    visiting,
                    cte_scopes,
                )? {
                    changed = true;
                }
            }
            Ok(changed)
        }
        _ => Ok(false),
    }
}

/// Build an OLAP+SQLite-compatible masking SQL expression for column `col_name`.
pub fn build_mask_sql_expr(col_name: &str, action: &ColumnPolicyAction) -> String {
    let q = format!("\"{}\"", col_name.replace('"', "\"\""));
    match action {
        ColumnPolicyAction::Allow => q,
        ColumnPolicyAction::Deny => "NULL".to_string(),
        ColumnPolicyAction::MaskNull => "NULL".to_string(),
        ColumnPolicyAction::MaskRedact => {
            format!("CASE WHEN {q} IS NULL THEN NULL ELSE '***' END")
        }
        ColumnPolicyAction::MaskPhone => format!(
            "CASE WHEN {q} IS NULL THEN NULL \
             WHEN length(CAST({q} AS TEXT)) >= 7 \
             THEN substr(CAST({q} AS TEXT), 1, 3) || '****' || substr(CAST({q} AS TEXT), length(CAST({q} AS TEXT)) - 3, 4) \
             ELSE '***' END"
        ),
        ColumnPolicyAction::MaskEmail => format!(
            "CASE WHEN {q} IS NULL THEN NULL \
             WHEN instr(CAST({q} AS TEXT), '@') > 1 \
             THEN substr(CAST({q} AS TEXT), 1, 1) || '***' || substr(CAST({q} AS TEXT), instr(CAST({q} AS TEXT), '@')) \
             ELSE '***' END"
        ),
        ColumnPolicyAction::MaskHash => {
            format!("CASE WHEN {q} IS NULL THEN NULL ELSE md5(CAST({q} AS TEXT)) END")
        }
        ColumnPolicyAction::MaskExpr(expr) => {
            if expr.contains("--") {
                format!("({expr}\n)")
            } else {
                format!("({expr})")
            }
        }
    }
}

/// Stage 3: Wrap every physical table scan that has active RLS or CLS policies into an
/// unbypassable inner derived subquery `(SELECT <visible/masked cols> FROM tbl WHERE <rls>)`.
/// Recurses into existing user/view subqueries FIRST so admin-defined `SECURITY DEFINER`
/// subqueries inside injected RLS predicates are never re-wrapped.
fn wrap_physical_tables_in_query(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &mut Query,
    schema: &dyn DbSchemaProvider,
) -> Result<bool> {
    let mut cte_scopes: Vec<HashSet<String>> = Vec::new();
    wrap_query_rec(snap, auth, db_name, query, schema, &mut cte_scopes)
}

fn wrap_query_rec(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    query: &mut Query,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    let mut changed = false;
    let mut pushed = false;
    if let Some(with) = &mut query.with {
        if with.recursive {
            let mut names = HashSet::new();
            for cte in &with.cte_tables {
                names.insert(cte.alias.name.value.to_ascii_lowercase());
            }
            cte_scopes.push(names);
            pushed = true;
            for cte in &mut with.cte_tables {
                if wrap_cte(snap, auth, db_name, cte, schema, cte_scopes)? {
                    changed = true;
                }
            }
        } else {
            cte_scopes.push(HashSet::new());
            pushed = true;
            for cte in &mut with.cte_tables {
                if wrap_cte(snap, auth, db_name, cte, schema, cte_scopes)? {
                    changed = true;
                }
                if let Some(scope) = cte_scopes.last_mut() {
                    scope.insert(cte.alias.name.value.to_ascii_lowercase());
                }
            }
        }
    }
    let order_by_has_fts = query
        .order_by
        .as_ref()
        .is_some_and(|ob| match &ob.kind {
            OrderByKind::Expressions(exprs) => exprs.iter().any(|e| expr_uses_fts_syntax(&e.expr)),
            _ => false,
        });
    if wrap_set_expr(
        snap,
        auth,
        db_name,
        &mut query.body,
        schema,
        cte_scopes,
        order_by_has_fts,
    )? {
        changed = true;
    }
    if query.order_by.is_some() || query.limit_clause.is_some() || query.fetch.is_some() {
        let mut w = ExprSubqueryWrapper {
            snap,
            auth,
            db_name,
            schema,
            cte_scopes,
            query_depth: 0,
            changed: false,
            err: None,
        };
        visit_query_tail_clauses_mut(query, &mut w);
        if let Some(e) = w.err.take() {
            if pushed {
                cte_scopes.pop();
            }
            return Err(e);
        }
        if w.changed {
            changed = true;
        }
    }
    if pushed {
        cte_scopes.pop();
    }
    Ok(changed)
}

struct ExprSubqueryWrapper<'a> {
    snap: &'a SecuritySnapshot,
    auth: &'a SessionAuthContext,
    db_name: &'a str,
    schema: &'a dyn DbSchemaProvider,
    cte_scopes: &'a mut Vec<HashSet<String>>,
    query_depth: usize,
    changed: bool,
    err: Option<RustSqlError>,
}

impl VisitorMut for ExprSubqueryWrapper<'_> {
    type Break = ();
    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let top_level = self.query_depth == 0;
        self.query_depth += 1;
        if top_level {
            match wrap_query_rec(
                self.snap,
                self.auth,
                self.db_name,
                query,
                self.schema,
                self.cte_scopes,
            ) {
                Ok(c) => {
                    if c {
                        self.changed = true;
                    }
                }
                Err(e) => {
                    self.err = Some(e);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    }
    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
        self.query_depth = self.query_depth.saturating_sub(1);
        ControlFlow::Continue(())
    }
}

fn wrap_cte(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    cte: &mut Cte,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    wrap_query_rec(snap, auth, db_name, &mut cte.query, schema, cte_scopes)
}

fn expr_uses_fts_syntax(expr: &Expr) -> bool {
    struct FtsDetector {
        found: bool,
        subquery_depth: usize,
    }
    impl Visitor for FtsDetector {
        type Break = ();
        fn pre_visit_query(&mut self, _q: &Query) -> ControlFlow<Self::Break> {
            self.subquery_depth += 1;
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _q: &Query) -> ControlFlow<Self::Break> {
            self.subquery_depth = self.subquery_depth.saturating_sub(1);
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
            if self.subquery_depth > 0 {
                return ControlFlow::Continue(());
            }
            match expr {
                Expr::BinaryOp {
                    op: BinaryOperator::Match,
                    ..
                } => {
                    self.found = true;
                    return ControlFlow::Break(());
                }
                Expr::Function(f) => {
                    let fname = object_name_last(&f.name).to_ascii_lowercase();
                    if matches!(fname.as_str(), "bm25" | "snippet" | "highlight" | "fts5") {
                        self.found = true;
                        return ControlFlow::Break(());
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut det = FtsDetector {
        found: false,
        subquery_depth: 0,
    };
    let _ = Visit::visit(expr, &mut det);
    det.found
}

fn select_uses_fts_syntax(sel: &Select) -> bool {
    for item in &sel.projection {
        let e = match item {
            SelectItem::UnnamedExpr(e)
            | SelectItem::ExprWithAlias { expr: e, .. }
            | SelectItem::ExprWithAliases { expr: e, .. } => e,
            _ => continue,
        };
        if expr_uses_fts_syntax(e) {
            return true;
        }
    }
    if sel.selection.as_ref().is_some_and(expr_uses_fts_syntax) {
        return true;
    }
    if sel.having.as_ref().is_some_and(expr_uses_fts_syntax) {
        return true;
    }
    false
}

fn wrap_set_expr(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    body: &mut SetExpr,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    order_by_has_fts: bool,
) -> Result<bool> {
    match body {
        SetExpr::Select(sel) => wrap_select(
            snap,
            auth,
            db_name,
            sel,
            schema,
            cte_scopes,
            order_by_has_fts,
        ),
        SetExpr::Query(q) => wrap_query_rec(snap, auth, db_name, q, schema, cte_scopes),
        SetExpr::SetOperation { left, right, .. } => {
            let a = wrap_set_expr(snap, auth, db_name, left, schema, cte_scopes, false)?;
            let b = wrap_set_expr(snap, auth, db_name, right, schema, cte_scopes, false)?;
            Ok(a || b)
        }
        SetExpr::Values(values) => {
            let mut w = ExprSubqueryWrapper {
                snap,
                auth,
                db_name,
                schema,
                cte_scopes,
                query_depth: 0,
                changed: false,
                err: None,
            };
            for row in &mut values.rows {
                for e in row.iter_mut() {
                    let _ = VisitMut::visit(e, &mut w);
                    if let Some(err) = w.err.take() {
                        return Err(err);
                    }
                }
            }
            Ok(w.changed)
        }
        _ => Ok(false),
    }
}

fn wrap_select(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    sel: &mut Select,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
    order_by_has_fts: bool,
) -> Result<bool> {
    let mut changed = false;

    // 1. Recurse into user subqueries inside expressions BEFORE wrapping FROM tables,
    // so RLS subqueries injected in step 2 are treated as SECURITY DEFINER and untouched.
    let mut w = ExprSubqueryWrapper {
        snap,
        auth,
        db_name,
        schema,
        cte_scopes,
        query_depth: 0,
        changed: false,
        err: None,
    };
    for item in &mut sel.projection {
        match item {
            SelectItem::UnnamedExpr(e)
            | SelectItem::ExprWithAlias { expr: e, .. }
            | SelectItem::ExprWithAliases { expr: e, .. } => {
                let _ = e.visit(&mut w);
            }
            _ => {}
        }
        if let Some(e) = w.err.take() {
            return Err(e);
        }
    }
    for twj in &mut sel.from {
        visit_join_operators_mut_in_twj(twj, &mut w);
        if let Some(e) = w.err.take() {
            return Err(e);
        }
    }
    if let Some(selection) = &mut sel.selection {
        let _ = VisitMut::visit(selection, &mut w);
        if let Some(e) = w.err.take() {
            return Err(e);
        }
    }
    if let Some(having) = &mut sel.having {
        let _ = VisitMut::visit(having, &mut w);
        if let Some(e) = w.err.take() {
            return Err(e);
        }
    }
    visit_select_extra_clauses_mut(sel, &mut w);
    if let Some(e) = w.err.take() {
        return Err(e);
    }
    if w.changed {
        changed = true;
    }

    // 2. Handle virtual FTS tables cleanly before standard FROM wrapping:
    // SQLite FTS5 `MATCH`, `bm25()`, `snippet()`, and `highlight()` only operate directly on the
    // physical virtual table (never on a derived subquery). For single-table RLS-only FTS queries,
    // inject the RLS predicate directly into `WHERE`; reject CLS masking/deny combined with FTS
    // syntax (since `snippet()`/`highlight()` read raw index text) and joined FTS queries with policies.
    let uses_fts = order_by_has_fts || select_uses_fts_syntax(sel);
    if sel.from.len() == 1
        && sel.from[0].joins.is_empty()
        && let TableFactor::Table { name, args, .. } = &sel.from[0].relation
        && (uses_fts || args.is_some())
    {
        let tbl_lower = object_name_last(name).to_ascii_lowercase();
        if !cte_scopes.iter().any(|s| s.contains(&tbl_lower)) && schema.is_virtual_table(&tbl_lower)
        {
            let rls_filter =
                snap.effective_row_filter(&auth.effective_user, db_name, &tbl_lower);
            let col_actions = snap.effective_column_actions_for_table(
                &auth.effective_user,
                db_name,
                &tbl_lower,
            );
            if !col_actions.is_empty() {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: column policies on virtual FTS table '{db_name}.{tbl_lower}' cannot be combined with MATCH or FTS auxiliary functions"
                )));
            }
            if let Some(cond) = rls_filter {
                let dialect = SQLiteDialect {};
                let cond_expr = Parser::new(&dialect)
                    .try_with_sql(&cond)
                    .and_then(|mut p| p.parse_expr())
                    .map_err(|e| {
                        RustSqlError::Internal(format!(
                            "failed to parse RLS predicate for virtual table '{db_name}.{tbl_lower}': {e}"
                        ))
                    })?;
                sel.selection = Some(match sel.selection.take() {
                    Some(existing) => Expr::BinaryOp {
                        left: Box::new(Expr::Nested(Box::new(existing))),
                        op: BinaryOperator::And,
                        right: Box::new(Expr::Nested(Box::new(cond_expr))),
                    },
                    None => Expr::Nested(Box::new(cond_expr)),
                });
                changed = true;
            }
            return Ok(changed);
        }
    }

    if uses_fts {
        for twj in &sel.from {
            for tf in std::iter::once(&twj.relation).chain(twj.joins.iter().map(|j| &j.relation)) {
                if let TableFactor::Table { name, .. } = tf {
                    let tbl_lower = object_name_last(name).to_ascii_lowercase();
                    if !cte_scopes.iter().any(|s| s.contains(&tbl_lower))
                        && schema.is_virtual_table(&tbl_lower)
                        && (snap
                            .effective_row_filter(&auth.effective_user, db_name, &tbl_lower)
                            .is_some()
                            || !snap
                                .effective_column_actions_for_table(
                                    &auth.effective_user,
                                    db_name,
                                    &tbl_lower,
                                )
                                .is_empty())
                    {
                        return Err(RustSqlError::Permission(format!(
                            "permission denied: FTS MATCH/auxiliary functions with JOIN on policy-protected virtual table '{db_name}.{tbl_lower}' are not supported; query the FTS table in a CTE or standalone SELECT"
                        )));
                    }
                }
            }
        }
    }

    // 3. Wrap FROM / JOIN table scans.
    for twj in &mut sel.from {
        if wrap_table_factor(snap, auth, db_name, &mut twj.relation, schema, cte_scopes)? {
            changed = true;
        }
        for join in &mut twj.joins {
            if wrap_table_factor(snap, auth, db_name, &mut join.relation, schema, cte_scopes)? {
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn wrap_table_factor(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    db_name: &str,
    tf: &mut TableFactor,
    schema: &dyn DbSchemaProvider,
    cte_scopes: &mut Vec<HashSet<String>>,
) -> Result<bool> {
    match tf {
        TableFactor::Table {
            name, alias, args, ..
        } => {
            let orig_ident = object_name_last(name);
            let tbl_lower = orig_ident.to_ascii_lowercase();
            if cte_scopes.iter().any(|s| s.contains(&tbl_lower)) {
                return Ok(false);
            }
            let rls_filter = snap.effective_row_filter(&auth.effective_user, db_name, &tbl_lower);
            let col_actions =
                snap.effective_column_actions_for_table(&auth.effective_user, db_name, &tbl_lower);
            if rls_filter.is_none() && col_actions.is_empty() {
                return Ok(false);
            }
            if args.is_some() && schema.is_virtual_table(&tbl_lower) {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: table-valued FTS query with JOIN/auxiliary clause on policy-protected virtual table '{db_name}.{tbl_lower}' is not supported; query the FTS table in a CTE or standalone SELECT"
                )));
            }

            let proj_sql = if col_actions.is_empty() {
                "*".to_string()
            } else {
                let cols = schema.table_columns(&tbl_lower).ok_or_else(|| {
                    RustSqlError::Permission(format!(
                        "cannot enforce column policies: schema unavailable for '{db_name}.{tbl_lower}'"
                    ))
                })?;
                // Fail-closed: if an upstream schema change dropped or renamed a column
                // governed by a masking policy (`MASK_*`), refuse the query instead of silently
                // ignoring the stale rule. (`DENY` on an already-absent column cannot leak data
                // because the column does not exist in `cols`, and `SHOW RUSTSQL ORPHAN POLICIES`
                // flags it for cleanup.)
                let mut missing_policy_cols: Vec<&str> = col_actions
                    .iter()
                    .filter(|(policy_col, act)| {
                        !matches!(act, ColumnPolicyAction::Allow | ColumnPolicyAction::Deny)
                            && !cols.iter().any(|c| c.eq_ignore_ascii_case(policy_col))
                    })
                    .map(|(policy_col, _)| policy_col.as_str())
                    .collect();
                if !missing_policy_cols.is_empty() {
                    missing_policy_cols.sort_unstable();
                    return Err(RustSqlError::Permission(format!(
                        "cannot enforce column policies on '{db_name}.{tbl_lower}': protected column(s) [{}] no longer exist in current schema (update or purge stale column policies)",
                        missing_policy_cols.join(", ")
                    )));
                }
                let mut items = Vec::with_capacity(cols.len());
                for c in cols {
                    let cl = c.to_ascii_lowercase();
                    let quoted_c = format!("\"{}\"", c.replace('"', "\"\""));
                    match col_actions.get(&cl) {
                        Some(ColumnPolicyAction::Deny) => {
                            // Omitted completely from inner projection -> SELECT * skips it
                            // and explicit references can never access its raw value.
                        }
                        Some(act) => {
                            let mask_expr = build_mask_sql_expr(&c, act);
                            items.push(format!("{mask_expr} AS {quoted_c}"));
                        }
                        None => items.push(quoted_c),
                    }
                }
                if items.is_empty() {
                    return Err(RustSqlError::Permission(format!(
                        "permission denied: all columns of '{db_name}.{tbl_lower}' are restricted for user '{}'",
                        auth.effective_user
                    )));
                }
                items.join(", ")
            };

            let quoted_tbl = format!("\"{}\"", orig_ident.replace('"', "\"\""));
            let inner_sql = match rls_filter {
                Some(ref cond) => format!("SELECT {proj_sql} FROM {quoted_tbl} WHERE ({cond})"),
                None => format!("SELECT {proj_sql} FROM {quoted_tbl}"),
            };

            let dialect = SQLiteDialect {};
            let mut parsed = Parser::parse_sql(&dialect, &inner_sql).map_err(|e| {
                RustSqlError::Internal(format!(
                    "failed to build governed subquery for '{db_name}.{tbl_lower}': {e}"
                ))
            })?;
            let Statement::Query(inner_query) = parsed.remove(0) else {
                return Err(RustSqlError::Internal(
                    "governed subquery did not parse as SELECT".into(),
                ));
            };

            let effective_alias = alias.clone().unwrap_or_else(|| TableAlias {
                explicit: true,
                name: Ident::with_quote('"', orig_ident),
                columns: Vec::new(),
                at: None,
            });
            *tf = TableFactor::Derived {
                lateral: false,
                subquery: inner_query,
                alias: Some(effective_alias),
                sample: None,
            };
            Ok(true)
        }
        TableFactor::Derived { subquery, .. } => {
            wrap_query_rec(snap, auth, db_name, subquery, schema, cte_scopes)
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            let mut changed = wrap_table_factor(
                snap,
                auth,
                db_name,
                &mut table_with_joins.relation,
                schema,
                cte_scopes,
            )?;
            for join in &mut table_with_joins.joins {
                if wrap_table_factor(snap, auth, db_name, &mut join.relation, schema, cte_scopes)? {
                    changed = true;
                }
            }
            Ok(changed)
        }
        _ => Ok(false),
    }
}

/// Stage 4: Constant-fold `CURRENT_USER()`, `SESSION_USER()`, and `CURRENT_ATTR('key')`
/// across the AST so they work identically across Native/MySQL and SQLite/DataFusion OLAP
/// (and push down directly into Parquet ZoneMaps).
fn fold_session_functions_in_query(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    query: &mut Query,
) -> bool {
    let mut folder = SessionFnFolder {
        snap,
        auth,
        changed: false,
    };
    let _ = query.visit(&mut folder);
    folder.changed
}

fn fold_session_functions_in_stmt(
    snap: &SecuritySnapshot,
    auth: &SessionAuthContext,
    stmt: &mut Statement,
) -> bool {
    let mut folder = SessionFnFolder {
        snap,
        auth,
        changed: false,
    };
    let _ = stmt.visit(&mut folder);
    folder.changed
}

struct SessionFnFolder<'a> {
    snap: &'a SecuritySnapshot,
    auth: &'a SessionAuthContext,
    changed: bool,
}

impl SessionFnFolder<'_> {
    fn try_fold_function(&self, f: &Function) -> Option<Expr> {
        let fname = object_name_last(&f.name).to_ascii_uppercase();
        let args = match &f.args {
            FunctionArguments::List(list) => list.args.as_slice(),
            FunctionArguments::None => &[],
            _ => return None,
        };
        match fname.as_str() {
            "CURRENT_USER" if args.is_empty() => Some(Expr::Value(
                Value::SingleQuotedString(self.auth.effective_user.clone()).into(),
            )),
            "SESSION_USER" if args.is_empty() => Some(Expr::Value(
                Value::SingleQuotedString(self.auth.auth_user.clone()).into(),
            )),
            "CURRENT_ATTR" | "CURRENT_ATTR_LIST" if args.len() == 1 => {
                if let FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(vs))) = &args[0]
                    && let Value::SingleQuotedString(key) = &vs.value
                {
                    return match self.snap.attr_for(&self.auth.effective_user, key) {
                        Some(val) => Some(Expr::Value(
                            Value::SingleQuotedString(val.to_string()).into(),
                        )),
                        None => Some(Expr::Value(Value::Null.into())),
                    };
                }
                None
            }
            _ => None,
        }
    }

    fn try_expand_attr_list_arg(&self, expr: &Expr) -> Option<Vec<Expr>> {
        let Expr::Function(f) = expr else {
            return None;
        };
        let fname = object_name_last(&f.name).to_ascii_uppercase();
        if fname != "CURRENT_ATTR_LIST" {
            return None;
        }
        let args = match &f.args {
            FunctionArguments::List(list) => list.args.as_slice(),
            _ => return None,
        };
        if args.len() != 1 {
            return None;
        }
        if let FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(vs))) = &args[0]
            && let Value::SingleQuotedString(key) = &vs.value
        {
            let items: Vec<Expr> = self
                .snap
                .attr_for(&self.auth.effective_user, key)
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Expr::Value(Value::SingleQuotedString(s.to_string()).into()))
                        .collect()
                })
                .unwrap_or_default();
            // Empty or missing multi-value attribute folds to `IN (NULL)` (Fail-Closed in SQL).
            return Some(if items.is_empty() {
                vec![Expr::Value(Value::Null.into())]
            } else {
                items
            });
        }
        None
    }
}

impl VisitorMut for SessionFnFolder<'_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        if let Expr::InList { list, .. } = expr {
            let mut expanded = Vec::with_capacity(list.len());
            let mut did_expand = false;
            for item in list.iter() {
                if let Some(vals) = self.try_expand_attr_list_arg(item) {
                    expanded.extend(vals);
                    did_expand = true;
                } else {
                    expanded.push(item.clone());
                }
            }
            if did_expand {
                *list = expanded;
                self.changed = true;
            }
        }
        if let Expr::Function(f) = expr
            && let Some(replacement) = self.try_fold_function(f)
        {
            *expr = replacement;
            self.changed = true;
        }
        ControlFlow::Continue(())
    }
}

fn table_or_view_has_column(
    schema: &dyn DbSchemaProvider,
    tbl_or_view: &str,
    col_lower: &str,
) -> bool {
    if let Some(cols) = schema.table_columns(tbl_or_view) {
        return cols.iter().any(|c| c.eq_ignore_ascii_case(col_lower));
    }
    if let Some(cols) = schema.view_columns(tbl_or_view) {
        return cols.iter().any(|c| c.eq_ignore_ascii_case(col_lower));
    }
    false
}

/// Check whether `col_lower` on `tbl_or_view` is denied either directly (via a COLUMN POLICY on
/// `tbl_or_view`) or transitively through any level of nested views (including `SELECT *` views,
/// derived subqueries, CTEs, and `UNION` branches).
pub fn is_col_denied_on_table_or_view(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    tbl_or_view: &str,
    col_lower: &str,
    schema: &dyn DbSchemaProvider,
) -> bool {
    let mut visiting = Vec::new();
    let denied = collect_denied_cols_for_table_or_view(
        snap,
        username,
        db_name,
        tbl_or_view,
        schema,
        &mut visiting,
    );
    denied.contains(&col_lower.to_ascii_lowercase())
}

/// Collect the complete set of lowercase column names on `tbl_or_view` that are denied for
/// `username`, either directly via a `DENY` column policy or transitively through nested views.
fn collect_denied_cols_for_table_or_view(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    tbl_or_view: &str,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
) -> HashSet<String> {
    let tbl_lower = tbl_or_view.to_ascii_lowercase();
    let mut denied: HashSet<String> = snap
        .effective_column_actions_for_table(username, db_name, &tbl_lower)
        .into_iter()
        .filter_map(|(col, act)| matches!(act, ColumnPolicyAction::Deny).then_some(col))
        .collect();

    if visiting.len() >= MAX_VIEW_EXPANSION_DEPTH || visiting.contains(&tbl_lower) {
        return denied;
    }
    let Some(view_ddl) = schema.view_definition(&tbl_lower) else {
        return denied;
    };
    let Some((col_aliases, select_sql)) = extract_view_select(&view_ddl) else {
        return denied;
    };
    let dialect = SQLiteDialect {};
    let Ok(mut parsed) = Parser::parse_sql(&dialect, &select_sql) else {
        return denied;
    };
    if parsed.len() != 1 {
        return denied;
    }
    let Statement::Query(mut q) = parsed.remove(0) else {
        return denied;
    };
    apply_view_column_aliases(&mut q, &col_aliases);

    visiting.push(tbl_lower);
    let inner_tainted =
        collect_tainted_query_output_cols(snap, username, db_name, &q, schema, visiting);
    visiting.pop();
    denied.extend(inner_tainted);
    denied
}

fn projection_output_names(item: &SelectItem) -> Vec<String> {
    match item {
        SelectItem::ExprWithAlias { alias, .. } => vec![alias.value.to_ascii_lowercase()],
        SelectItem::ExprWithAliases { aliases, .. } => aliases
            .iter()
            .map(|a| a.value.to_ascii_lowercase())
            .collect(),
        SelectItem::UnnamedExpr(Expr::Identifier(id)) => vec![id.value.to_ascii_lowercase()],
        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) if !parts.is_empty() => {
            vec![parts.last().unwrap().value.to_ascii_lowercase()]
        }
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_alias_denied_map_from_tf(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    tf: &TableFactor,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    cte_tainted: &HashMap<String, HashSet<String>>,
    out: &mut HashMap<String, HashSet<String>>,
) {
    match tf {
        TableFactor::Table { name, alias, .. } => {
            let tbl_lower = object_name_last(name).to_ascii_lowercase();
            let key = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_lowercase())
                .unwrap_or_else(|| tbl_lower.clone());
            let cols = if let Some(cte_cols) = cte_tainted.get(&tbl_lower) {
                cte_cols.clone()
            } else {
                collect_denied_cols_for_table_or_view(
                    snap, username, db_name, &tbl_lower, schema, visiting,
                )
            };
            out.entry(key).or_default().extend(cols);
        }
        TableFactor::Derived {
            subquery, alias, ..
        } => {
            let key = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_lowercase())
                .unwrap_or_default();
            let cols = collect_tainted_query_output_cols(
                snap, username, db_name, subquery, schema, visiting,
            );
            out.entry(key).or_default().extend(cols);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_alias_denied_map_from_tf(
                snap,
                username,
                db_name,
                &table_with_joins.relation,
                schema,
                visiting,
                cte_tainted,
                out,
            );
            for j in &table_with_joins.joins {
                collect_alias_denied_map_from_tf(
                    snap,
                    username,
                    db_name,
                    &j.relation,
                    schema,
                    visiting,
                    cte_tainted,
                    out,
                );
            }
        }
        _ => {}
    }
}

fn build_select_alias_denied_map(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    sel: &Select,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    cte_tainted: &HashMap<String, HashSet<String>>,
) -> HashMap<String, HashSet<String>> {
    let mut alias_denied = HashMap::new();
    for twj in &sel.from {
        collect_alias_denied_map_from_tf(
            snap,
            username,
            db_name,
            &twj.relation,
            schema,
            visiting,
            cte_tainted,
            &mut alias_denied,
        );
        for j in &twj.joins {
            collect_alias_denied_map_from_tf(
                snap,
                username,
                db_name,
                &j.relation,
                schema,
                visiting,
                cte_tainted,
                &mut alias_denied,
            );
        }
    }
    alias_denied
}

fn expr_references_denied_col(
    expr: &Expr,
    alias_denied: &HashMap<String, HashSet<String>>,
) -> bool {
    struct DenyRefFinder<'a> {
        alias_denied: &'a HashMap<String, HashSet<String>>,
        query_depth: usize,
        found: bool,
    }
    impl Visitor for DenyRefFinder<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, _q: &Query) -> ControlFlow<Self::Break> {
            self.query_depth += 1;
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _q: &Query) -> ControlFlow<Self::Break> {
            self.query_depth = self.query_depth.saturating_sub(1);
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<Self::Break> {
            if self.query_depth > 0 {
                return ControlFlow::Continue(());
            }
            match e {
                Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
                    let qual = parts[parts.len() - 2].value.to_ascii_lowercase();
                    let col = parts[parts.len() - 1].value.to_ascii_lowercase();
                    if self
                        .alias_denied
                        .get(&qual)
                        .is_some_and(|denied| denied.contains(&col))
                    {
                        self.found = true;
                        return ControlFlow::Break(());
                    }
                }
                Expr::Identifier(id) => {
                    let col = id.value.to_ascii_lowercase();
                    if self.alias_denied.values().any(|denied| denied.contains(&col)) {
                        self.found = true;
                        return ControlFlow::Break(());
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut finder = DenyRefFinder {
        alias_denied,
        query_depth: 0,
        found: false,
    };
    let _ = expr.visit(&mut finder);
    finder.found
}

struct TaintedSetInfo {
    ordered_names: Vec<Option<String>>,
    tainted_names: HashSet<String>,
    tainted_indices: HashSet<usize>,
}

fn collect_tainted_query_info(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    query: &Query,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
) -> TaintedSetInfo {
    let empty_ctes = HashMap::new();
    collect_tainted_query_info_with_ctes(
        snap,
        username,
        db_name,
        query,
        schema,
        visiting,
        &empty_ctes,
    )
}

fn collect_tainted_query_info_with_ctes(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    query: &Query,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    outer_cte_tainted: &HashMap<String, HashSet<String>>,
) -> TaintedSetInfo {
    let mut cte_tainted = outer_cte_tainted.clone();
    if let Some(with) = &query.with {
        if with.recursive {
            for cte in &with.cte_tables {
                cte_tainted.insert(cte.alias.name.value.to_ascii_lowercase(), HashSet::new());
            }
        }
        for cte in &with.cte_tables {
            let cte_info = collect_tainted_query_info_with_ctes(
                snap,
                username,
                db_name,
                &cte.query,
                schema,
                visiting,
                &cte_tainted,
            );
            cte_tainted.insert(
                cte.alias.name.value.to_ascii_lowercase(),
                cte_info.tainted_names,
            );
        }
    }
    collect_tainted_set_expr_info(
        snap,
        username,
        db_name,
        query.body.as_ref(),
        schema,
        visiting,
        &cte_tainted,
    )
}

fn collect_tainted_set_expr_info(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    body: &SetExpr,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    cte_tainted: &HashMap<String, HashSet<String>>,
) -> TaintedSetInfo {
    match body {
        SetExpr::Select(sel) => {
            let alias_denied = build_select_alias_denied_map(
                snap,
                username,
                db_name,
                sel,
                schema,
                visiting,
                cte_tainted,
            );
            let mut ordered_names = Vec::with_capacity(sel.projection.len());
            let mut tainted_names = HashSet::new();
            let mut tainted_indices = HashSet::new();
            for (idx, item) in sel.projection.iter().enumerate() {
                match item {
                    SelectItem::Wildcard(_) => {
                        ordered_names.push(None);
                        for cols in alias_denied.values() {
                            tainted_names.extend(cols.iter().cloned());
                        }
                    }
                    SelectItem::QualifiedWildcard(kind, _) => {
                        ordered_names.push(None);
                        if let SelectItemQualifiedWildcardKind::ObjectName(obj) = kind {
                            let qual = object_name_last(obj).to_ascii_lowercase();
                            if let Some(cols) = alias_denied.get(&qual) {
                                tainted_names.extend(cols.iter().cloned());
                            }
                        }
                    }
                    SelectItem::UnnamedExpr(e)
                    | SelectItem::ExprWithAlias { expr: e, .. }
                    | SelectItem::ExprWithAliases { expr: e, .. } => {
                        let names = projection_output_names(item);
                        ordered_names.push(names.first().cloned());
                        if expr_references_denied_col(e, &alias_denied) {
                            tainted_indices.insert(idx);
                            tainted_names.extend(names);
                        }
                    }
                }
            }
            TaintedSetInfo {
                ordered_names,
                tainted_names,
                tainted_indices,
            }
        }
        SetExpr::Query(inner) => collect_tainted_query_info_with_ctes(
            snap,
            username,
            db_name,
            inner,
            schema,
            visiting,
            cte_tainted,
        ),
        SetExpr::SetOperation { left, right, .. } => {
            let mut left_info = collect_tainted_set_expr_info(
                snap,
                username,
                db_name,
                left,
                schema,
                visiting,
                cte_tainted,
            );
            let right_info = collect_tainted_set_expr_info(
                snap,
                username,
                db_name,
                right,
                schema,
                visiting,
                cte_tainted,
            );
            left_info.tainted_names.extend(right_info.tainted_names);
            for idx in right_info.tainted_indices {
                left_info.tainted_indices.insert(idx);
                if let Some(Some(name)) = left_info.ordered_names.get(idx) {
                    left_info.tainted_names.insert(name.clone());
                }
            }
            left_info
        }
        _ => TaintedSetInfo {
            ordered_names: Vec::new(),
            tainted_names: HashSet::new(),
            tainted_indices: HashSet::new(),
        },
    }
}

fn collect_tainted_query_output_cols(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    view_query: &Query,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
) -> HashSet<String> {
    collect_tainted_query_info(snap, username, db_name, view_query, schema, visiting).tainted_names
}

fn prune_set_expr_by_indices(
    body: &mut SetExpr,
    drop_indices: &HashSet<usize>,
    db_name: &str,
    view_name: &str,
    username: &str,
) -> Result<()> {
    match body {
        SetExpr::Select(sel) => {
            let mut kept = Vec::with_capacity(sel.projection.len());
            for (idx, item) in std::mem::take(&mut sel.projection).into_iter().enumerate() {
                if !drop_indices.contains(&idx) {
                    kept.push(item);
                }
            }
            if kept.is_empty() {
                return Err(RustSqlError::Permission(format!(
                    "permission denied: all columns of view '{db_name}.{view_name}' are restricted for user '{username}'"
                )));
            }
            sel.projection = kept;
            Ok(())
        }
        SetExpr::Query(inner) => prune_set_expr_by_indices(
            inner.body.as_mut(),
            drop_indices,
            db_name,
            view_name,
            username,
        ),
        SetExpr::SetOperation { left, right, .. } => {
            prune_set_expr_by_indices(left.as_mut(), drop_indices, db_name, view_name, username)?;
            prune_set_expr_by_indices(right.as_mut(), drop_indices, db_name, view_name, username)
        }
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn prune_derived_in_table_factor(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    view_name: &str,
    tf: &mut TableFactor,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    cte_tainted: &HashMap<String, HashSet<String>>,
) -> Result<()> {
    match tf {
        TableFactor::Derived { subquery, .. } => {
            let _ = prune_query_tainted_rec(
                snap,
                username,
                db_name,
                view_name,
                subquery,
                schema,
                visiting,
                cte_tainted,
            )?;
            Ok(())
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            prune_derived_in_table_factor(
                snap,
                username,
                db_name,
                view_name,
                &mut table_with_joins.relation,
                schema,
                visiting,
                cte_tainted,
            )?;
            for j in &mut table_with_joins.joins {
                prune_derived_in_table_factor(
                    snap,
                    username,
                    db_name,
                    view_name,
                    &mut j.relation,
                    schema,
                    visiting,
                    cte_tainted,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn prune_derived_in_set_expr(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    view_name: &str,
    body: &mut SetExpr,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    cte_tainted: &HashMap<String, HashSet<String>>,
) -> Result<()> {
    match body {
        SetExpr::Select(sel) => {
            for twj in &mut sel.from {
                prune_derived_in_table_factor(
                    snap,
                    username,
                    db_name,
                    view_name,
                    &mut twj.relation,
                    schema,
                    visiting,
                    cte_tainted,
                )?;
                for j in &mut twj.joins {
                    prune_derived_in_table_factor(
                        snap,
                        username,
                        db_name,
                        view_name,
                        &mut j.relation,
                        schema,
                        visiting,
                        cte_tainted,
                    )?;
                }
            }
            Ok(())
        }
        SetExpr::Query(inner) => {
            let _ = prune_query_tainted_rec(
                snap,
                username,
                db_name,
                view_name,
                inner,
                schema,
                visiting,
                cte_tainted,
            )?;
            Ok(())
        }
        SetExpr::SetOperation { left, right, .. } => {
            prune_derived_in_set_expr(
                snap,
                username,
                db_name,
                view_name,
                left.as_mut(),
                schema,
                visiting,
                cte_tainted,
            )?;
            prune_derived_in_set_expr(
                snap,
                username,
                db_name,
                view_name,
                right.as_mut(),
                schema,
                visiting,
                cte_tainted,
            )
        }
        _ => Ok(()),
    }
}

/// Recursively prune tainted projection items across CTEs, derived subqueries, and top-level
/// `SetExpr` inside a view, returning `(dropped_top_level_names, all_tainted_output_names)`.
#[allow(clippy::too_many_arguments)]
fn prune_query_tainted_rec(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    view_name: &str,
    view_query: &mut Query,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
    outer_cte_tainted: &HashMap<String, HashSet<String>>,
) -> Result<(HashSet<String>, HashSet<String>)> {
    let mut cte_tainted = outer_cte_tainted.clone();
    if let Some(with) = &mut view_query.with {
        if with.recursive {
            for cte in &with.cte_tables {
                cte_tainted.insert(cte.alias.name.value.to_ascii_lowercase(), HashSet::new());
            }
        }
        for cte in &mut with.cte_tables {
            let (_, tainted_names) = prune_query_tainted_rec(
                snap,
                username,
                db_name,
                view_name,
                &mut cte.query,
                schema,
                visiting,
                &cte_tainted,
            )?;
            cte_tainted.insert(cte.alias.name.value.to_ascii_lowercase(), tainted_names);
        }
    }

    let info = collect_tainted_set_expr_info(
        snap,
        username,
        db_name,
        view_query.body.as_ref(),
        schema,
        visiting,
        &cte_tainted,
    );
    let mut dropped = HashSet::new();
    if !info.tainted_indices.is_empty() {
        prune_set_expr_by_indices(
            view_query.body.as_mut(),
            &info.tainted_indices,
            db_name,
            view_name,
            username,
        )?;
        for idx in info.tainted_indices {
            if let Some(Some(name)) = info.ordered_names.get(idx) {
                dropped.insert(name.clone());
            }
        }
    }
    // Also prune any inline derived subqueries in FROM/JOIN after outer projections are pruned.
    prune_derived_in_set_expr(
        snap,
        username,
        db_name,
        view_name,
        view_query.body.as_mut(),
        schema,
        visiting,
        &cte_tainted,
    )?;
    Ok((dropped, info.tainted_names))
}

/// Drop top-level (and inner CTE / derived) projection items in a view query that reference any
/// base table or nested view's `DENY` column (returning the set of dropped lowercase top-level
/// output column names). Fails closed with `Permission` if every projection column is pruned.
fn prune_denied_view_projections(
    snap: &SecuritySnapshot,
    username: &str,
    db_name: &str,
    view_name: &str,
    view_query: &mut Query,
    schema: &dyn DbSchemaProvider,
    visiting: &mut Vec<String>,
) -> Result<HashSet<String>> {
    let empty_ctes = HashMap::new();
    let (dropped, _) = prune_query_tainted_rec(
        snap,
        username,
        db_name,
        view_name,
        view_query,
        schema,
        visiting,
        &empty_ctes,
    )?;
    Ok(dropped)
}
