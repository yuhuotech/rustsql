use super::{
    ColumnPolicy, ColumnPolicyAction, Grantee, OrphanPolicyEntry, PRIV_ALL, PRIV_DELETE,
    PRIV_INSERT, PRIV_SELECT, PRIV_UPDATE, RowPolicy, RowPolicyMode, SecurityManager,
    SessionAuthContext, format_privileges, format_ts_ms, validate_sec_ident,
};
use crate::manager::sanitize_db_name;
use crate::sqlite_util::{has_multiple_statements, strip_leading_comments};
use datafusion::sql::sqlparser::ast::{SetExpr, Statement};
use datafusion::sql::sqlparser::dialect::SQLiteDialect;
use datafusion::sql::sqlparser::parser::Parser;
use rustsql_common::auth::{hash_password, validate_password_hash, verify_plain_password};
use rustsql_common::{
    ColumnMeta, EngineKind, QueryResult, Result, RustSqlError, SqlValue, UserRole,
};
use std::time::Instant;

/// Session-level authorization command handled directly by Native / MySQL session loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAuthCommand {
    SetAuthorization(String),
    ResetAuthorization,
}

/// Parse `SET SESSION AUTHORIZATION '<user>'` / `RESET SESSION AUTHORIZATION`.
pub fn parse_session_auth_command(sql: &str) -> Option<SessionAuthCommand> {
    if has_multiple_statements(sql) {
        return None;
    }
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let toks = tokenize(clean).ok()?;
    if toks.len() == 3
        && toks[0].is_word("RESET")
        && toks[1].is_word("SESSION")
        && toks[2].is_word("AUTHORIZATION")
    {
        return Some(SessionAuthCommand::ResetAuthorization);
    }
    if toks.len() >= 4
        && toks[0].is_word("SET")
        && toks[1].is_word("SESSION")
        && toks[2].is_word("AUTHORIZATION")
    {
        let idx = if toks.len() == 5 && toks[3].raw == "=" {
            4
        } else if toks.len() == 4 {
            3
        } else {
            return None;
        };
        if toks[idx].is_word("DEFAULT") {
            return Some(SessionAuthCommand::ResetAuthorization);
        }
        return Some(SessionAuthCommand::SetAuthorization(
            toks[idx].val.to_ascii_lowercase(),
        ));
    }
    None
}

/// Detect whether a SQL statement is a self-service password change command
/// (`ALTER CURRENT USER IDENTIFIED BY ... [OLD PASSWORD ...]`).
pub fn is_self_password_change_sql(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let words: Vec<String> = match tokenize(clean) {
        Ok(toks) => toks.into_iter().take(4).map(|t| t.upper()).collect(),
        Err(_) => clean
            .split_whitespace()
            .take(4)
            .map(|w| w.to_ascii_uppercase())
            .collect(),
    };
    words.len() >= 3 && words[0] == "ALTER" && words[1] == "CURRENT" && words[2] == "USER"
}

/// Detect whether a SQL statement is `SHOW RUSTSQL ORPHAN POLICIES` (`Some(false)`) or
/// `PURGE RUSTSQL ORPHAN POLICIES` (`Some(true)`).
pub fn parse_orphan_policies_command(sql: &str) -> Option<bool> {
    if has_multiple_statements(sql) {
        return None;
    }
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let toks = tokenize(clean).ok()?;
    if toks.len() == 4
        && toks[1].is_word("RUSTSQL")
        && toks[2].is_word("ORPHAN")
        && toks[3].is_word("POLICIES")
    {
        if toks[0].is_word("SHOW") {
            return Some(false);
        }
        if toks[0].is_word("PURGE") {
            return Some(true);
        }
    }
    None
}

/// Validate a self-service `ALTER CURRENT USER` statement and return the canonical
/// `ALTER USER <self> IDENTIFIED BY HASH '<hash>'` mutation SQL (so plaintext passwords never
/// enter audit logs or Raft replication logs).
pub fn prepare_self_password_change_sql(
    mgr: &SecurityManager,
    auth: &SessionAuthContext,
    sql: &str,
) -> Result<Option<String>> {
    if !is_self_password_change_sql(sql) {
        return Ok(None);
    }
    if has_multiple_statements(sql) {
        return Err(RustSqlError::Protocol(
            "ALTER CURRENT USER cannot contain multiple statements".into(),
        ));
    }
    if auth.is_impersonating() {
        return Err(RustSqlError::Permission(
            "cannot execute ALTER CURRENT USER while session impersonation is active; RESET SESSION AUTHORIZATION first"
                .into(),
        ));
    }
    let snap = mgr.snapshot();
    let Some(user) = snap.user(&auth.auth_user).filter(|u| u.enabled) else {
        return Err(RustSqlError::Permission(format!(
            "user '{}' is disabled or does not exist",
            auth.auth_user
        )));
    };
    if user.is_bootstrap {
        return Err(RustSqlError::Permission(format!(
            "cannot change password of static bootstrap user '{}' defined in rustsql.toml",
            user.username
        )));
    }
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let toks = tokenize(clean)?;
    let mut pos = 3usize;
    let mut new_hash: Option<String> = None;
    let mut old_pw: Option<String> = None;

    while pos < toks.len() {
        if toks[pos].is_word("IDENTIFIED") && toks.get(pos + 1).is_some_and(|t| t.is_word("BY")) {
            pos += 2;
            if toks.get(pos).is_some_and(|t| t.is_word("HASH")) {
                pos += 1;
                let h = toks.get(pos).ok_or_else(|| {
                    RustSqlError::Protocol("expected hash after IDENTIFIED BY HASH".into())
                })?;
                validate_password_hash(&h.val)?;
                new_hash = Some(h.val.clone());
                pos += 1;
            } else {
                let p = toks.get(pos).ok_or_else(|| {
                    RustSqlError::Protocol("expected password after IDENTIFIED BY".into())
                })?;
                new_hash = Some(hash_password(&p.val));
                pos += 1;
            }
        } else if toks[pos].is_word("OLD")
            && toks.get(pos + 1).is_some_and(|t| t.is_word("PASSWORD"))
        {
            let p = toks.get(pos + 2).ok_or_else(|| {
                RustSqlError::Protocol("expected password literal after OLD PASSWORD".into())
            })?;
            old_pw = Some(p.val.clone());
            pos += 3;
        } else {
            return Err(RustSqlError::Protocol(format!(
                "unexpected token '{}' in ALTER CURRENT USER",
                toks[pos].raw
            )));
        }
    }

    let hash = new_hash.ok_or_else(|| {
        RustSqlError::Protocol(
            "ALTER CURRENT USER requires IDENTIFIED BY '<new_password>'".into(),
        )
    })?;
    if let Some(ref old) = old_pw
        && !verify_plain_password(&user.password_hash, old.as_bytes())
    {
        return Err(RustSqlError::Auth(format!(
            "old password verification failed for user '{}'",
            user.username
        )));
    }
    let escaped_hash = hash.replace('\'', "''");
    Ok(Some(format!(
        "ALTER USER {} IDENTIFIED BY HASH '{escaped_hash}'",
        user.username
    )))
}

/// Format `OrphanPolicyEntry` rows into a `QueryResult::Rows` for `SHOW RUSTSQL ORPHAN POLICIES`.
pub fn format_orphan_policies_result(
    orphans: Vec<OrphanPolicyEntry>,
    start: Instant,
) -> QueryResult {
    let rows = orphans
        .into_iter()
        .map(|o| {
            vec![
                SqlValue::Text(o.object_kind.into()),
                SqlValue::Text(o.db_name),
                SqlValue::Text(o.object_name),
                SqlValue::Text(o.column_name),
                SqlValue::Text(o.rule_name),
                SqlValue::Text(format!("{}:{}", o.grantee.kind_str(), o.grantee.name_str())),
                SqlValue::Text(o.reason),
            ]
        })
        .collect();
    QueryResult::Rows {
        columns: vec![
            ColumnMeta::new("object_kind", "TEXT"),
            ColumnMeta::new("db_name", "TEXT"),
            ColumnMeta::new("object_name", "TEXT"),
            ColumnMeta::new("column_name", "TEXT"),
            ColumnMeta::new("rule_name", "TEXT"),
            ColumnMeta::new("grantee", "TEXT"),
            ColumnMeta::new("reason", "TEXT"),
        ],
        rows,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}

/// Detect whether a SQL statement is a read-only security catalog inspection command
/// (`SHOW RUSTSQL USERS | ROLES | GRANTS | POLICIES | AUDIT | ORPHAN POLICIES`).
pub fn is_security_read_sql(sql: &str) -> bool {
    if has_multiple_statements(sql) {
        return false;
    }
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let Ok(toks) = tokenize(clean) else {
        return false;
    };
    if toks.len() >= 3 && toks[0].is_word("SHOW") && toks[1].is_word("RUSTSQL") {
        if matches!(
            toks[2].upper().as_str(),
            "USERS" | "ROLES" | "GRANTS" | "POLICIES" | "AUDIT"
        ) {
            return true;
        }
        if toks.len() == 4 && toks[2].is_word("ORPHAN") && toks[3].is_word("POLICIES") {
            return true;
        }
    }
    false
}

/// Detect whether a SQL statement is a mutating security governance command that must be
/// replicated through OpenRaft in cluster mode.
pub fn is_security_mutation_sql(sql: &str) -> bool {
    is_security_admin_sql(sql) && !is_security_read_sql(sql)
}

/// Detect whether a SQL statement starts with a security governance admin command
/// (used by `router::classify_sql_access` to enforce admin-only RBAC before execution).
/// Multi-statement or malformed payloads (e.g., unterminated quotes) starting with a security
/// admin verb are still recognized here and explicitly rejected by `try_execute_admin_sql`
/// so they never silently fall through to SQLite.
pub fn is_security_admin_sql(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let words: Vec<String> = match tokenize(clean) {
        Ok(toks) => toks.into_iter().take(4).map(|t| t.upper()).collect(),
        Err(_) => clean
            .split_whitespace()
            .take(4)
            .map(|w| w.to_ascii_uppercase())
            .collect(),
    };
    if words.len() < 2 {
        return false;
    }
    match (words[0].as_str(), words[1].as_str()) {
        ("CREATE", "USER")
        | ("ALTER", "USER")
        | ("DROP", "USER")
        | ("CREATE", "ROLE")
        | ("DROP", "ROLE")
        | ("GRANT", _)
        | ("REVOKE", _) => true,
        ("SET", "USER") => true,
        ("CREATE", "ROW") | ("CREATE", "COLUMN") | ("DROP", "ROW") | ("DROP", "COLUMN") => true,
        ("CREATE", "OR") if words.len() >= 4 => {
            words[2] == "REPLACE" && (words[3] == "ROW" || words[3] == "COLUMN")
        }
        ("SHOW", "RUSTSQL") if words.len() >= 3 => {
            matches!(
                words[2].as_str(),
                "USERS" | "ROLES" | "GRANTS" | "POLICIES" | "AUDIT"
            ) || (words.len() >= 4 && words[2] == "ORPHAN" && words[3] == "POLICIES")
        }
        ("PURGE", "RUSTSQL") if words.len() >= 4 => {
            words[2] == "ORPHAN" && words[3] == "POLICIES"
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct Tok {
    raw: String,
    val: String,
    quoted: bool,
    start: usize,
}

impl Tok {
    fn upper(&self) -> String {
        if self.quoted {
            String::new()
        } else {
            self.val.to_ascii_uppercase()
        }
    }

    fn is_word(&self, expected_upper: &str) -> bool {
        !self.quoted && self.val.eq_ignore_ascii_case(expected_upper)
    }
}

fn tokenize(sql: &str) -> Result<Vec<Tok>> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            let start = i;
            let q = b;
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        val.push(q as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = sql[i..].chars().next().ok_or_else(|| {
                    RustSqlError::Protocol("invalid UTF-8 in security SQL".into())
                })?;
                val.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(RustSqlError::Protocol(
                    "unterminated quoted literal in security SQL".into(),
                ));
            }
            out.push(Tok {
                raw: sql[start..i].to_string(),
                val,
                quoted: true,
                start,
            });
            continue;
        }
        if matches!(b, b'(' | b')' | b',' | b'=' | b'.' | b'*' | b';') {
            let s = sql[i..i + 1].to_string();
            out.push(Tok {
                raw: s.clone(),
                val: s,
                quoted: false,
                start: i,
            });
            i += 1;
            continue;
        }
        let start = i;
        while i < n
            && !bytes[i].is_ascii_whitespace()
            && !matches!(
                bytes[i],
                b'(' | b')' | b',' | b'=' | b'.' | b'*' | b';' | b'\'' | b'"' | b'`'
            )
        {
            let ch = sql[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
        let slice = sql[start..i].to_string();
        out.push(Tok {
            raw: slice.clone(),
            val: slice,
            quoted: false,
            start,
        });
    }
    Ok(out)
}

fn extract_paren_expr(sql: &str, open_paren_byte: usize) -> Result<(String, usize)> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    if bytes.get(open_paren_byte) != Some(&b'(') {
        return Err(RustSqlError::Protocol("expected '(' before expression".into()));
    }
    let mut i = open_paren_byte + 1;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    while i < n {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                if i + 1 < n && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                let inner = sql[open_paren_byte + 1..i].trim().to_string();
                if inner.is_empty() {
                    return Err(RustSqlError::Protocol(
                        "empty expression inside parentheses".into(),
                    ));
                }
                return Ok((inner, i + 1));
            }
        }
        i += 1;
    }
    Err(RustSqlError::Protocol(
        "unbalanced parentheses in policy expression".into(),
    ))
}

fn validate_sql_expr(label: &str, expr: &str) -> Result<()> {
    if has_multiple_statements(expr) {
        return Err(RustSqlError::Protocol(format!(
            "{label} expression cannot contain multiple statements"
        )));
    }
    let wrapped = format!("SELECT ({expr})");
    let stmts = Parser::parse_sql(&SQLiteDialect {}, &wrapped).map_err(|e| {
        RustSqlError::Protocol(format!("invalid {label} SQL expression '{expr}': {e}"))
    })?;
    if stmts.len() != 1 {
        return Err(RustSqlError::Protocol(format!(
            "invalid {label} SQL expression"
        )));
    }
    match &stmts[0] {
        Statement::Query(q) => {
            if !matches!(q.body.as_ref(), SetExpr::Select(_)) {
                return Err(RustSqlError::Protocol(format!(
                    "invalid {label} SQL expression"
                )));
            }
            Ok(())
        }
        _ => Err(RustSqlError::Protocol(format!(
            "invalid {label} SQL expression"
        ))),
    }
}

fn exec_ok(start: Instant) -> QueryResult {
    QueryResult::Exec {
        rows_affected: 1,
        last_insert_rowid: 0,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}

fn parse_role_keyword(s: &str) -> Result<UserRole> {
    match s.trim().to_ascii_lowercase().as_str() {
        "admin" => Ok(UserRole::Admin),
        "readwrite" => Ok(UserRole::ReadWrite),
        "readonly" => Ok(UserRole::ReadOnly),
        other => Err(RustSqlError::Config(format!(
            "unknown base role '{other}'; expected admin, readwrite, or readonly"
        ))),
    }
}

fn parse_db_list(toks: &[Tok], pos: &mut usize) -> Result<Vec<String>> {
    if toks.get(*pos).map(|t| t.raw.as_str()) != Some("(") {
        return Err(RustSqlError::Protocol(
            "expected '(' after DATABASES".into(),
        ));
    }
    *pos += 1;
    let mut dbs = Vec::new();
    while *pos < toks.len() {
        if toks[*pos].raw == ")" {
            *pos += 1;
            return Ok(dbs);
        }
        let val = toks[*pos].val.trim();
        if val == "*" {
            dbs.push("*".to_string());
        } else {
            dbs.push(sanitize_db_name(val)?);
        }
        *pos += 1;
        if toks.get(*pos).map(|t| t.raw.as_str()) == Some(",") {
            *pos += 1;
        }
    }
    Err(RustSqlError::Protocol("unterminated DATABASES (...) list".into()))
}

fn parse_db_table_ref(
    toks: &[Tok],
    pos: &mut usize,
    default_db: &str,
) -> Result<(String, String)> {
    let first = toks
        .get(*pos)
        .ok_or_else(|| RustSqlError::Protocol("expected table reference".into()))?;
    if toks.get(*pos + 1).map(|t| t.raw.as_str()) == Some(".") {
        let db = if first.val == "*" {
            "*".to_string()
        } else {
            sanitize_db_name(&first.val)?
        };
        let second = toks
            .get(*pos + 2)
            .ok_or_else(|| RustSqlError::Protocol("expected object name after '.'".into()))?;
        let obj = if second.val == "*" {
            "*".to_string()
        } else {
            validate_sec_ident("object name", &second.val)?
        };
        *pos += 3;
        Ok((db, obj))
    } else {
        let db = sanitize_db_name(default_db)?;
        let obj = if first.val == "*" {
            "*".to_string()
        } else {
            validate_sec_ident("object name", &first.val)?
        };
        *pos += 1;
        Ok((db, obj))
    }
}

fn parse_db_table_col_ref(
    toks: &[Tok],
    pos: &mut usize,
    default_db: &str,
) -> Result<(String, String, String)> {
    let first = toks
        .get(*pos)
        .ok_or_else(|| RustSqlError::Protocol("expected column reference".into()))?;
    if toks.get(*pos + 1).map(|t| t.raw.as_str()) != Some(".") {
        return Err(RustSqlError::Protocol(
            "expected [db.]table.column target for COLUMN POLICY".into(),
        ));
    }
    let second = toks
        .get(*pos + 2)
        .ok_or_else(|| RustSqlError::Protocol("expected table/column name after '.'".into()))?;
    if toks.get(*pos + 3).map(|t| t.raw.as_str()) == Some(".") {
        let third = toks
            .get(*pos + 4)
            .ok_or_else(|| RustSqlError::Protocol("expected column name after '.'".into()))?;
        let db = sanitize_db_name(&first.val)?;
        let tbl = validate_sec_ident("table name", &second.val)?;
        let col = validate_sec_ident("column name", &third.val)?;
        *pos += 5;
        Ok((db, tbl, col))
    } else {
        let db = sanitize_db_name(default_db)?;
        let tbl = validate_sec_ident("table name", &first.val)?;
        let col = validate_sec_ident("column name", &second.val)?;
        *pos += 3;
        Ok((db, tbl, col))
    }
}

fn parse_grantee_clause(
    mgr: &SecurityManager,
    toks: &[Tok],
    pos: &mut usize,
    allow_all: bool,
) -> Result<Grantee> {
    let cur = toks
        .get(*pos)
        .ok_or_else(|| RustSqlError::Protocol("expected grantee (USER/ROLE/ALL)".into()))?;
    if allow_all && cur.is_word("ALL") {
        *pos += 1;
        return Ok(Grantee::All);
    }
    if cur.is_word("ROLE") {
        let name_tok = toks
            .get(*pos + 1)
            .ok_or_else(|| RustSqlError::Protocol("expected role name after ROLE".into()))?;
        let role = validate_sec_ident("role name", &name_tok.val)?;
        if !mgr.snapshot().roles.contains_key(&role) {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("role '{role}' does not exist"),
            });
        }
        *pos += 2;
        return Ok(Grantee::Role(role));
    }
    if cur.is_word("USER") {
        let name_tok = toks
            .get(*pos + 1)
            .ok_or_else(|| RustSqlError::Protocol("expected username after USER".into()))?;
        let user = validate_sec_ident("username", &name_tok.val)?;
        if mgr.snapshot().user(&user).is_none() {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("user '{user}' does not exist"),
            });
        }
        *pos += 2;
        return Ok(Grantee::User(user));
    }
    // Unqualified name: resolve unambiguously against existing roles/users.
    let ident = validate_sec_ident("grantee", &cur.val)?;
    let snap = mgr.snapshot();
    let is_role = snap.roles.contains_key(&ident);
    let is_user = snap.user(&ident).is_some();
    match (is_user, is_role) {
        (true, false) => {
            *pos += 1;
            Ok(Grantee::User(ident))
        }
        (false, true) => {
            *pos += 1;
            Ok(Grantee::Role(ident))
        }
        (true, true) => Err(RustSqlError::Protocol(format!(
            "ambiguous grantee '{ident}' matches both a user and a role; specify USER {ident} or ROLE {ident}"
        ))),
        (false, false) => Err(RustSqlError::Sqlite {
            code: 1,
            message: format!("grantee '{ident}' does not exist as a user or role"),
        }),
    }
}

pub(super) fn try_execute_admin_sql(
    mgr: &SecurityManager,
    effective_user: &str,
    default_db: &str,
    sql: &str,
) -> Result<Option<QueryResult>> {
    if !is_security_admin_sql(sql) {
        return Ok(None);
    }
    if !mgr.snapshot().is_admin(effective_user) {
        return Err(RustSqlError::Permission(format!(
            "user '{effective_user}' requires admin privilege for security management statements"
        )));
    }
    if has_multiple_statements(sql) {
        return Err(RustSqlError::Protocol(
            "security management statements cannot contain multiple statements".into(),
        ));
    }
    let start = Instant::now();
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let toks = tokenize(clean)?;
    if toks.len() < 2 {
        return Ok(None);
    }

    if toks[0].is_word("SHOW") && toks[1].is_word("RUSTSQL") {
        return handle_show_security(mgr, &toks, start).map(Some);
    }

    let _op = mgr.store.lock_op();
    let res = dispatch_admin_mutation(mgr, clean, &toks, default_db, start)?;
    if res.is_some() {
        mgr.reload_snapshot()?;
        drop(_op);
        mgr.record_audit(
            "ADMIN_SQL",
            "local",
            effective_user,
            effective_user,
            default_db,
            "",
            "OK",
            sql,
        );
    }
    Ok(res)
}

/// Execute a Raft-committed security governance mutation without re-checking admin role
/// (authorization was already verified at the client edge before Raft proposal).
/// Caller MUST hold `mgr.store.lock_op()`, manage the SQLite transaction, and call
/// `mgr.reload_snapshot()` after COMMIT.
pub(super) fn execute_replicated_mutation_in_tx(
    mgr: &SecurityManager,
    default_db: &str,
    sql: &str,
) -> Result<QueryResult> {
    if has_multiple_statements(sql) {
        return Err(RustSqlError::Protocol(
            "security management statements cannot contain multiple statements".into(),
        ));
    }
    let start = Instant::now();
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    let toks = tokenize(clean)?;
    if toks.len() < 2 {
        return Err(RustSqlError::Protocol(
            "empty security management statement".into(),
        ));
    }
    dispatch_admin_mutation(mgr, clean, &toks, default_db, start)?.ok_or_else(|| {
        RustSqlError::Protocol(format!("unrecognized replicated security command: {sql}"))
    })
}

fn dispatch_admin_mutation(
    mgr: &SecurityManager,
    clean: &str,
    toks: &[Tok],
    default_db: &str,
    start: Instant,
) -> Result<Option<QueryResult>> {
    let w0 = toks[0].upper();
    let w1 = toks[1].upper();

    match (w0.as_str(), w1.as_str()) {
        ("CREATE", "USER") => handle_create_user(mgr, toks, start).map(Some),
        ("ALTER", "USER") => handle_alter_user(mgr, toks, start).map(Some),
        ("DROP", "USER") => {
            if toks.get(2).is_some_and(|t| t.is_word("ATTRIBUTE")) {
                handle_drop_user_attr(mgr, toks, start).map(Some)
            } else {
                handle_drop_user(mgr, toks, start).map(Some)
            }
        }
        ("SET", "USER") => handle_set_user_attr(mgr, toks, start).map(Some),
        ("CREATE", "ROLE") => handle_create_role(mgr, toks, start).map(Some),
        ("DROP", "ROLE") => handle_drop_role(mgr, toks, start).map(Some),
        ("GRANT", "ROLE") => handle_grant_revoke_role(mgr, toks, true, start).map(Some),
        ("REVOKE", "ROLE") => handle_grant_revoke_role(mgr, toks, false, start).map(Some),
        ("GRANT", _) => handle_grant_revoke_table(mgr, toks, default_db, true, start).map(Some),
        ("REVOKE", _) => handle_grant_revoke_table(mgr, toks, default_db, false, start).map(Some),
        ("CREATE", "ROW") => handle_create_row_policy(mgr, clean, toks, default_db, false, start).map(Some),
        ("CREATE", "COLUMN") => {
            handle_create_col_policy(mgr, clean, toks, default_db, false, start).map(Some)
        }
        ("CREATE", "OR") => {
            if toks.get(3).is_some_and(|t| t.is_word("ROW")) {
                handle_create_row_policy(mgr, clean, toks, default_db, true, start).map(Some)
            } else {
                handle_create_col_policy(mgr, clean, toks, default_db, true, start).map(Some)
            }
        }
        ("DROP", "ROW") => handle_drop_row_policy(mgr, toks, default_db, start).map(Some),
        ("DROP", "COLUMN") => handle_drop_col_policy(mgr, toks, default_db, start).map(Some),
        _ => Ok(None),
    }
}

fn handle_create_user(
    mgr: &SecurityManager,
    toks: &[Tok],
    start: Instant,
) -> Result<QueryResult> {
    let mut pos = 2usize;
    let if_not_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("NOT"))
        && toks.get(pos + 2).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 3;
        true
    } else {
        false
    };
    let uname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected username in CREATE USER".into()))?;
    let username = validate_sec_ident("username", &uname_tok.val)?;
    pos += 1;

    let mut password_hash: Option<String> = None;
    let mut base_role = UserRole::ReadOnly;
    let mut databases: Vec<String> = Vec::new();
    let mut explicit_dbs = false;
    let mut can_impersonate = false;
    let mut comment = String::new();

    while pos < toks.len() {
        if toks[pos].is_word("IDENTIFIED") && toks.get(pos + 1).is_some_and(|t| t.is_word("BY")) {
            pos += 2;
            if toks.get(pos).is_some_and(|t| t.is_word("HASH")) {
                pos += 1;
                let h = toks
                    .get(pos)
                    .ok_or_else(|| RustSqlError::Protocol("expected hash after IDENTIFIED BY HASH".into()))?;
                validate_password_hash(&h.val)?;
                password_hash = Some(h.val.clone());
                pos += 1;
            } else {
                let p = toks
                    .get(pos)
                    .ok_or_else(|| RustSqlError::Protocol("expected password after IDENTIFIED BY".into()))?;
                password_hash = Some(hash_password(&p.val));
                pos += 1;
            }
        } else if toks[pos].is_word("ROLE") {
            let r = toks
                .get(pos + 1)
                .ok_or_else(|| RustSqlError::Protocol("expected role after ROLE".into()))?;
            base_role = parse_role_keyword(&r.val)?;
            pos += 2;
        } else if toks[pos].is_word("DATABASES") {
            pos += 1;
            databases = parse_db_list(toks, &mut pos)?;
            explicit_dbs = true;
        } else if toks[pos].is_word("ALLOW")
            && toks.get(pos + 1).is_some_and(|t| t.is_word("IMPERSONATE"))
        {
            can_impersonate = true;
            pos += 2;
        } else if toks[pos].is_word("COMMENT") {
            let c = toks
                .get(pos + 1)
                .ok_or_else(|| RustSqlError::Protocol("expected string after COMMENT".into()))?;
            comment = c.val.clone();
            pos += 2;
        } else {
            return Err(RustSqlError::Protocol(format!(
                "unexpected token '{}' in CREATE USER",
                toks[pos].raw
            )));
        }
    }

    let pw = password_hash.ok_or_else(|| {
        RustSqlError::Protocol("CREATE USER requires IDENTIFIED BY '<password>'".into())
    })?;
    let default_deny = !explicit_dbs || databases.is_empty();
    mgr.store.create_user(
        &username,
        &pw,
        base_role,
        &databases,
        default_deny,
        can_impersonate || base_role.is_admin(),
        &comment,
        if_not_exists,
    )?;
    Ok(exec_ok(start))
}

fn handle_alter_user(mgr: &SecurityManager, toks: &[Tok], start: Instant) -> Result<QueryResult> {
    let uname_tok = toks
        .get(2)
        .ok_or_else(|| RustSqlError::Protocol("expected username in ALTER USER".into()))?;
    let username = validate_sec_ident("username", &uname_tok.val)?;
    let mut pos = 3usize;
    let mut pw_hash: Option<String> = None;
    let mut base_role: Option<UserRole> = None;
    let mut databases: Option<Vec<String>> = None;
    let mut can_impersonate: Option<bool> = None;
    let mut enabled: Option<bool> = None;
    let mut comment: Option<String> = None;

    while pos < toks.len() {
        if toks[pos].is_word("IDENTIFIED") && toks.get(pos + 1).is_some_and(|t| t.is_word("BY")) {
            pos += 2;
            if toks.get(pos).is_some_and(|t| t.is_word("HASH")) {
                pos += 1;
                let h = toks
                    .get(pos)
                    .ok_or_else(|| RustSqlError::Protocol("expected hash after IDENTIFIED BY HASH".into()))?;
                validate_password_hash(&h.val)?;
                pw_hash = Some(h.val.clone());
                pos += 1;
            } else {
                let p = toks
                    .get(pos)
                    .ok_or_else(|| RustSqlError::Protocol("expected password after IDENTIFIED BY".into()))?;
                pw_hash = Some(hash_password(&p.val));
                pos += 1;
            }
        } else if toks[pos].is_word("ROLE") {
            let r = toks
                .get(pos + 1)
                .ok_or_else(|| RustSqlError::Protocol("expected role after ROLE".into()))?;
            base_role = Some(parse_role_keyword(&r.val)?);
            pos += 2;
        } else if toks[pos].is_word("DATABASES") {
            pos += 1;
            databases = Some(parse_db_list(toks, &mut pos)?);
        } else if toks[pos].is_word("ALLOW")
            && toks.get(pos + 1).is_some_and(|t| t.is_word("IMPERSONATE"))
        {
            can_impersonate = Some(true);
            pos += 2;
        } else if toks[pos].is_word("DENY")
            && toks.get(pos + 1).is_some_and(|t| t.is_word("IMPERSONATE"))
        {
            can_impersonate = Some(false);
            pos += 2;
        } else if toks[pos].is_word("ENABLE") {
            enabled = Some(true);
            pos += 1;
        } else if toks[pos].is_word("DISABLE") {
            enabled = Some(false);
            pos += 1;
        } else if toks[pos].is_word("COMMENT") {
            let c = toks
                .get(pos + 1)
                .ok_or_else(|| RustSqlError::Protocol("expected string after COMMENT".into()))?;
            comment = Some(c.val.clone());
            pos += 2;
        } else {
            return Err(RustSqlError::Protocol(format!(
                "unexpected token '{}' in ALTER USER",
                toks[pos].raw
            )));
        }
    }

    mgr.store.alter_user(
        &username,
        pw_hash.as_deref(),
        base_role,
        databases.as_deref(),
        can_impersonate,
        enabled,
        comment.as_deref(),
    )?;
    Ok(exec_ok(start))
}

fn handle_drop_user(mgr: &SecurityManager, toks: &[Tok], start: Instant) -> Result<QueryResult> {
    let mut pos = 2usize;
    let if_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 2;
        true
    } else {
        false
    };
    let uname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected username in DROP USER".into()))?;
    let username = validate_sec_ident("username", &uname_tok.val)?;
    mgr.store.drop_user(&username, if_exists)?;
    Ok(exec_ok(start))
}

fn handle_set_user_attr(
    mgr: &SecurityManager,
    toks: &[Tok],
    start: Instant,
) -> Result<QueryResult> {
    // SET USER ATTRIBUTE <username> <key> = '<value>'
    if !toks.get(2).is_some_and(|t| t.is_word("ATTRIBUTE")) || toks.len() != 7 || toks[5].raw != "=" {
        return Err(RustSqlError::Protocol(
            "syntax: SET USER ATTRIBUTE <username> <key> = '<value>'".into(),
        ));
    }
    let username = validate_sec_ident("username", &toks[3].val)?;
    if mgr.snapshot().user(&username).is_none() {
        return Err(RustSqlError::Sqlite {
            code: 1,
            message: format!("user '{username}' does not exist"),
        });
    }
    let key = validate_sec_ident("attribute key", &toks[4].val)?;
    mgr.store.set_user_attribute(&username, &key, &toks[6].val)?;
    Ok(exec_ok(start))
}

fn handle_drop_user_attr(
    mgr: &SecurityManager,
    toks: &[Tok],
    start: Instant,
) -> Result<QueryResult> {
    // DROP USER ATTRIBUTE <username> <key>
    if toks.len() != 5 {
        return Err(RustSqlError::Protocol(
            "syntax: DROP USER ATTRIBUTE <username> <key>".into(),
        ));
    }
    let username = validate_sec_ident("username", &toks[3].val)?;
    let key = validate_sec_ident("attribute key", &toks[4].val)?;
    mgr.store.drop_user_attribute(&username, &key)?;
    Ok(exec_ok(start))
}

fn handle_create_role(mgr: &SecurityManager, toks: &[Tok], start: Instant) -> Result<QueryResult> {
    let mut pos = 2usize;
    let if_not_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("NOT"))
        && toks.get(pos + 2).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 3;
        true
    } else {
        false
    };
    let rtok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected role name in CREATE ROLE".into()))?;
    let role = validate_sec_ident("role name", &rtok.val)?;
    pos += 1;
    let mut description = String::new();
    if pos < toks.len() {
        if toks[pos].is_word("COMMENT") {
            let c = toks
                .get(pos + 1)
                .ok_or_else(|| RustSqlError::Protocol("expected string after COMMENT".into()))?;
            description = c.val.clone();
            pos += 2;
        }
        if pos < toks.len() {
            return Err(RustSqlError::Protocol(format!(
                "unexpected token '{}' in CREATE ROLE",
                toks[pos].raw
            )));
        }
    }
    mgr.store.create_role(&role, &description, if_not_exists)?;
    Ok(exec_ok(start))
}

fn handle_drop_role(mgr: &SecurityManager, toks: &[Tok], start: Instant) -> Result<QueryResult> {
    let mut pos = 2usize;
    let if_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 2;
        true
    } else {
        false
    };
    let rtok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected role name in DROP ROLE".into()))?;
    let role = validate_sec_ident("role name", &rtok.val)?;
    mgr.store.drop_role(&role, if_exists)?;
    Ok(exec_ok(start))
}

fn handle_grant_revoke_role(
    mgr: &SecurityManager,
    toks: &[Tok],
    is_grant: bool,
    start: Instant,
) -> Result<QueryResult> {
    // GRANT ROLE <parent_role> TO [USER <user> | ROLE <child_role> | <user>]
    // REVOKE ROLE <parent_role> FROM [USER <user> | ROLE <child_role> | <user>]
    let prep = if is_grant { "TO" } else { "FROM" };
    if toks.len() < 5 || !toks[3].is_word(prep) {
        return Err(RustSqlError::Protocol(format!(
            "syntax: {} ROLE <role_name> {prep} [USER <username> | ROLE <child_role>]",
            if is_grant { "GRANT" } else { "REVOKE" }
        )));
    }
    let parent_role = validate_sec_ident("role name", &toks[2].val)?;
    let snap = mgr.snapshot();

    // Nested role inheritance: `GRANT/REVOKE ROLE <parent> TO/FROM ROLE <child>`
    if toks.get(4).is_some_and(|t| t.is_word("ROLE")) {
        let ctok = toks
            .get(5)
            .ok_or_else(|| RustSqlError::Protocol("expected child role name after ROLE".into()))?;
        let child_role = validate_sec_ident("role name", &ctok.val)?;
        if is_grant {
            if !snap.roles.contains_key(&parent_role) {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!("role '{parent_role}' does not exist"),
                });
            }
            if !snap.roles.contains_key(&child_role) {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!("role '{child_role}' does not exist"),
                });
            }
            if snap.would_create_role_cycle(&child_role, &parent_role) {
                return Err(RustSqlError::Protocol(format!(
                    "cyclic role inheritance detected: granting role '{parent_role}' to role '{child_role}' forms a cycle"
                )));
            }
            mgr.store.grant_role_to_role(&parent_role, &child_role)?;
        } else {
            mgr.store
                .revoke_role_from_role(&parent_role, &child_role)?;
        }
        return Ok(exec_ok(start));
    }

    let user_idx = if toks.get(4).is_some_and(|t| t.is_word("USER")) {
        5
    } else {
        4
    };
    let utok = toks
        .get(user_idx)
        .ok_or_else(|| RustSqlError::Protocol("expected username".into()))?;
    let username = validate_sec_ident("username", &utok.val)?;
    if is_grant {
        if !snap.roles.contains_key(&parent_role) {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("role '{parent_role}' does not exist"),
            });
        }
        if snap.user(&username).is_none() {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("user '{username}' does not exist"),
            });
        }
        mgr.store.grant_role(&parent_role, &username)?;
    } else {
        mgr.store.revoke_role(&parent_role, &username)?;
    }
    Ok(exec_ok(start))
}

fn handle_grant_revoke_table(
    mgr: &SecurityManager,
    toks: &[Tok],
    default_db: &str,
    is_grant: bool,
    start: Instant,
) -> Result<QueryResult> {
    let mut pos = 1usize;
    let mut mask = 0u8;
    while pos < toks.len() && !toks[pos].is_word("ON") {
        if toks[pos].raw == "," || toks[pos].is_word("PRIVILEGES") {
            pos += 1;
            continue;
        }
        match toks[pos].upper().as_str() {
            "ALL" => mask |= PRIV_ALL,
            "SELECT" => mask |= PRIV_SELECT,
            "INSERT" => mask |= PRIV_INSERT,
            "UPDATE" => mask |= PRIV_UPDATE,
            "DELETE" => mask |= PRIV_DELETE,
            other => {
                return Err(RustSqlError::Protocol(format!(
                    "unsupported privilege '{other}'; expected SELECT, INSERT, UPDATE, DELETE, or ALL"
                )));
            }
        }
        pos += 1;
    }
    if mask == 0 || !toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        return Err(RustSqlError::Protocol(
            "expected privilege list followed by ON [db.]<table>".into(),
        ));
    }
    pos += 1;
    if toks.get(pos).is_some_and(|t| t.is_word("TABLE") || t.is_word("VIEW")) {
        pos += 1;
    }
    let (db_name, object_name) = parse_db_table_ref(toks, &mut pos, default_db)?;
    let prep = if is_grant { "TO" } else { "FROM" };
    if !toks.get(pos).is_some_and(|t| t.is_word(prep)) {
        return Err(RustSqlError::Protocol(format!(
            "expected '{prep}' before grantee"
        )));
    }
    pos += 1;
    let grantee = parse_grantee_clause(mgr, toks, &mut pos, false)?;
    if is_grant {
        mgr.store
            .grant_table_privs(&grantee, &db_name, &object_name, mask)?;
    } else {
        mgr.store
            .revoke_table_privs(&grantee, &db_name, &object_name, mask)?;
    }
    Ok(exec_ok(start))
}

fn handle_create_row_policy(
    mgr: &SecurityManager,
    clean_sql: &str,
    toks: &[Tok],
    default_db: &str,
    or_replace: bool,
    start: Instant,
) -> Result<QueryResult> {
    let mut pos = if or_replace { 3 } else { 1 };
    if !toks.get(pos).is_some_and(|t| t.is_word("ROW"))
        || !toks.get(pos + 1).is_some_and(|t| t.is_word("POLICY"))
    {
        return Err(RustSqlError::Protocol("expected ROW POLICY".into()));
    }
    pos += 2;
    let pname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected policy name".into()))?;
    let policy_name = validate_sec_ident("policy name", &pname_tok.val)?;
    pos += 1;
    if !toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        return Err(RustSqlError::Protocol("expected ON [db.]<table>".into()));
    }
    pos += 1;
    let (db_name, table_name) = parse_db_table_ref(toks, &mut pos, default_db)?;
    if db_name == "*" || table_name == "*" {
        return Err(RustSqlError::Protocol(
            "ROW POLICY target must be a concrete database and table name".into(),
        ));
    }

    let mut mode = RowPolicyMode::Permissive;
    if toks.get(pos).is_some_and(|t| t.is_word("AS")) {
        pos += 1;
        let mtok = toks
            .get(pos)
            .ok_or_else(|| RustSqlError::Protocol("expected PERMISSIVE or RESTRICTIVE".into()))?;
        mode = RowPolicyMode::parse(&mtok.val).ok_or_else(|| {
            RustSqlError::Protocol(format!(
                "invalid row policy mode '{}'; expected PERMISSIVE or RESTRICTIVE",
                mtok.val
            ))
        })?;
        pos += 1;
    }

    if !toks.get(pos).is_some_and(|t| t.is_word("FOR")) {
        return Err(RustSqlError::Protocol(
            "expected FOR ALL | FOR ROLE <role> | FOR USER <user>".into(),
        ));
    }
    pos += 1;
    let grantee = parse_grantee_clause(mgr, toks, &mut pos, true)?;

    if !toks.get(pos).is_some_and(|t| t.is_word("USING")) {
        return Err(RustSqlError::Protocol(
            "expected USING (<boolean_expr>) in CREATE ROW POLICY".into(),
        ));
    }
    pos += 1;
    let open_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected '(' after USING".into()))?;
    let (filter_expr, mut cursor_byte) = extract_paren_expr(clean_sql, open_tok.start)?;
    validate_sql_expr("ROW POLICY USING", &filter_expr)?;

    let mut check_expr: Option<String> = None;
    let mut comment = String::new();
    while !clean_sql[cursor_byte..].trim().is_empty() {
        let rest = &clean_sql[cursor_byte..];
        let rest_toks = tokenize(rest)?;
        if rest_toks.is_empty() {
            break;
        }
        if rest_toks[0].is_word("WITH")
            && rest_toks.get(1).is_some_and(|t| t.is_word("CHECK"))
        {
            let chk_open = rest_toks.get(2).ok_or_else(|| {
                RustSqlError::Protocol("expected '(' after WITH CHECK".into())
            })?;
            let (expr, end_rel) = extract_paren_expr(rest, chk_open.start)?;
            validate_sql_expr("ROW POLICY WITH CHECK", &expr)?;
            check_expr = Some(expr);
            cursor_byte += end_rel;
        } else if rest_toks[0].is_word("COMMENT") {
            let ctok = rest_toks.get(1).ok_or_else(|| {
                RustSqlError::Protocol("expected string literal after COMMENT".into())
            })?;
            comment = ctok.val.clone();
            cursor_byte += ctok.start + ctok.raw.len();
        } else {
            return Err(RustSqlError::Protocol(format!(
                "unexpected trailing tokens after USING (...): '{}'",
                rest.trim()
            )));
        }
    }

    let policy = RowPolicy {
        db_name,
        table_name,
        policy_name,
        grantee,
        mode,
        filter_expr,
        check_expr,
        comment,
        created_at_ms: 0,
        updated_at_ms: 0,
    };
    mgr.store.upsert_row_policy(&policy, or_replace)?;
    Ok(exec_ok(start))
}

fn handle_drop_row_policy(
    mgr: &SecurityManager,
    toks: &[Tok],
    default_db: &str,
    start: Instant,
) -> Result<QueryResult> {
    if !toks.get(2).is_some_and(|t| t.is_word("POLICY")) {
        return Err(RustSqlError::Protocol("expected DROP ROW POLICY".into()));
    }
    let mut pos = 3usize;
    let if_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 2;
        true
    } else {
        false
    };
    let pname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected policy name".into()))?;
    let policy_name = validate_sec_ident("policy name", &pname_tok.val)?;
    pos += 1;
    if !toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        return Err(RustSqlError::Protocol("expected ON [db.]<table>".into()));
    }
    pos += 1;
    let (db_name, table_name) = parse_db_table_ref(toks, &mut pos, default_db)?;
    mgr.store
        .drop_row_policy(&db_name, &table_name, &policy_name, if_exists)?;
    Ok(exec_ok(start))
}

fn handle_create_col_policy(
    mgr: &SecurityManager,
    clean_sql: &str,
    toks: &[Tok],
    default_db: &str,
    or_replace: bool,
    start: Instant,
) -> Result<QueryResult> {
    let mut pos = if or_replace { 3 } else { 1 };
    if !toks.get(pos).is_some_and(|t| t.is_word("COLUMN"))
        || !toks.get(pos + 1).is_some_and(|t| t.is_word("POLICY"))
    {
        return Err(RustSqlError::Protocol("expected COLUMN POLICY".into()));
    }
    pos += 2;
    let pname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected policy name".into()))?;
    let policy_name = validate_sec_ident("policy name", &pname_tok.val)?;
    pos += 1;
    if !toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        return Err(RustSqlError::Protocol(
            "expected ON [db.]<table>.<column>".into(),
        ));
    }
    pos += 1;
    let (db_name, table_name, column_name) = parse_db_table_col_ref(toks, &mut pos, default_db)?;

    if !toks.get(pos).is_some_and(|t| t.is_word("FOR")) {
        return Err(RustSqlError::Protocol(
            "expected FOR ALL | FOR ROLE <role> | FOR USER <user>".into(),
        ));
    }
    pos += 1;
    let grantee = parse_grantee_clause(mgr, toks, &mut pos, true)?;

    let act_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected column policy action".into()))?;
    let mut tail_byte: usize;
    let action = if act_tok.is_word("DENY") {
        tail_byte = act_tok.start + act_tok.raw.len();
        ColumnPolicyAction::Deny
    } else if act_tok.is_word("ALLOW") {
        tail_byte = act_tok.start + act_tok.raw.len();
        ColumnPolicyAction::Allow
    } else if act_tok.is_word("MASK") {
        let kind = toks
            .get(pos + 1)
            .ok_or_else(|| RustSqlError::Protocol("expected mask mode after MASK".into()))?;
        tail_byte = kind.start + kind.raw.len();
        match kind.upper().as_str() {
            "NULL" => ColumnPolicyAction::MaskNull,
            "REDACT" => ColumnPolicyAction::MaskRedact,
            "PHONE" => ColumnPolicyAction::MaskPhone,
            "EMAIL" => ColumnPolicyAction::MaskEmail,
            "HASH" => ColumnPolicyAction::MaskHash,
            "EXPR" => {
                let open_tok = toks.get(pos + 2).ok_or_else(|| {
                    RustSqlError::Protocol("expected '(' after MASK EXPR".into())
                })?;
                let (expr, end_byte) = extract_paren_expr(clean_sql, open_tok.start)?;
                validate_sql_expr("COLUMN POLICY MASK EXPR", &expr)?;
                tail_byte = end_byte;
                ColumnPolicyAction::MaskExpr(expr)
            }
            other => {
                return Err(RustSqlError::Protocol(format!(
                    "unsupported MASK mode '{other}'; expected NULL, REDACT, PHONE, EMAIL, HASH, or EXPR (...)"
                )));
            }
        }
    } else {
        return Err(RustSqlError::Protocol(format!(
            "unsupported column policy action '{}'; expected DENY, ALLOW, or MASK ...",
            act_tok.raw
        )));
    };

    let mut comment = String::new();
    let tail = clean_sql[tail_byte..].trim();
    if !tail.is_empty() {
        let tail_toks = tokenize(tail)?;
        if tail_toks.len() == 2 && tail_toks[0].is_word("COMMENT") {
            comment = tail_toks[1].val.clone();
        } else {
            return Err(RustSqlError::Protocol(format!(
                "unexpected trailing tokens in CREATE COLUMN POLICY: '{tail}'"
            )));
        }
    }

    let policy = ColumnPolicy {
        db_name,
        table_name,
        column_name,
        policy_name,
        grantee,
        action,
        comment,
        created_at_ms: 0,
        updated_at_ms: 0,
    };
    mgr.store.upsert_column_policy(&policy, or_replace)?;
    Ok(exec_ok(start))
}

fn handle_drop_col_policy(
    mgr: &SecurityManager,
    toks: &[Tok],
    default_db: &str,
    start: Instant,
) -> Result<QueryResult> {
    if !toks.get(2).is_some_and(|t| t.is_word("POLICY")) {
        return Err(RustSqlError::Protocol("expected DROP COLUMN POLICY".into()));
    }
    let mut pos = 3usize;
    let if_exists = if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("EXISTS"))
    {
        pos += 2;
        true
    } else {
        false
    };
    let pname_tok = toks
        .get(pos)
        .ok_or_else(|| RustSqlError::Protocol("expected policy name".into()))?;
    let policy_name = validate_sec_ident("policy name", &pname_tok.val)?;
    pos += 1;
    if !toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        return Err(RustSqlError::Protocol(
            "expected ON [db.]<table>.<column>".into(),
        ));
    }
    pos += 1;
    let (db_name, table_name, column_name) = parse_db_table_col_ref(toks, &mut pos, default_db)?;
    mgr.store
        .drop_column_policy(&db_name, &table_name, &column_name, &policy_name, if_exists)?;
    Ok(exec_ok(start))
}

fn handle_show_security(
    mgr: &SecurityManager,
    toks: &[Tok],
    start: Instant,
) -> Result<QueryResult> {
    let snap = mgr.snapshot();
    match toks[2].upper().as_str() {
        "USERS" => {
            let mut rows = Vec::new();
            for u in snap.users.values() {
                let mut roles: Vec<String> = snap
                    .roles_for(&u.username)
                    .into_iter()
                    .collect();
                roles.sort();
                let attrs = snap
                    .user_attrs
                    .get(&u.username)
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let role_str = match u.base_role {
                    UserRole::Admin => "admin",
                    UserRole::ReadWrite => "readwrite",
                    UserRole::ReadOnly => "readonly",
                };
                rows.push(vec![
                    SqlValue::Text(u.username.clone()),
                    SqlValue::Text(role_str.into()),
                    SqlValue::Text(u.databases.join(",")),
                    SqlValue::Text(roles.join(",")),
                    SqlValue::Integer(if u.default_deny { 1 } else { 0 }),
                    SqlValue::Integer(if u.can_impersonate { 1 } else { 0 }),
                    SqlValue::Integer(if u.enabled { 1 } else { 0 }),
                    SqlValue::Text(if u.is_bootstrap { "config" } else { "dynamic" }.into()),
                    SqlValue::Text(attrs),
                    SqlValue::Text(u.comment.clone()),
                    SqlValue::Text(format_ts_ms(u.created_at_ms)),
                    SqlValue::Text(format_ts_ms(u.updated_at_ms)),
                ]);
            }
            Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("username", "TEXT"),
                    ColumnMeta::new("base_role", "TEXT"),
                    ColumnMeta::new("databases", "TEXT"),
                    ColumnMeta::new("roles", "TEXT"),
                    ColumnMeta::new("default_deny", "INTEGER"),
                    ColumnMeta::new("can_impersonate", "INTEGER"),
                    ColumnMeta::new("enabled", "INTEGER"),
                    ColumnMeta::new("source", "TEXT"),
                    ColumnMeta::new("attributes", "TEXT"),
                    ColumnMeta::new("comment", "TEXT"),
                    ColumnMeta::new("created_at", "TEXT"),
                    ColumnMeta::new("updated_at", "TEXT"),
                ],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            })
        }
        "ROLES" => {
            let rows = snap
                .roles
                .values()
                .map(|r| {
                    let mut members: Vec<&str> = snap
                        .user_roles
                        .iter()
                        .filter(|(_, rs)| rs.contains(&r.role_name))
                        .map(|(u, _)| u.as_str())
                        .collect();
                    members.sort_unstable();
                    let mut parents: Vec<&str> = snap
                        .role_parents
                        .get(&r.role_name)
                        .map(|ps| ps.iter().map(String::as_str).collect())
                        .unwrap_or_default();
                    parents.sort_unstable();
                    vec![
                        SqlValue::Text(r.role_name.clone()),
                        SqlValue::Text(members.join(",")),
                        SqlValue::Text(parents.join(",")),
                        SqlValue::Text(r.description.clone()),
                        SqlValue::Text(format_ts_ms(r.created_at_ms)),
                        SqlValue::Text(format_ts_ms(r.updated_at_ms)),
                    ]
                })
                .collect();
            Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("role_name", "TEXT"),
                    ColumnMeta::new("members", "TEXT"),
                    ColumnMeta::new("parent_roles", "TEXT"),
                    ColumnMeta::new("comment", "TEXT"),
                    ColumnMeta::new("created_at", "TEXT"),
                    ColumnMeta::new("updated_at", "TEXT"),
                ],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            })
        }
        "GRANTS" => {
            let mut filter_kind: Option<&str> = None;
            let mut filter_name: Option<String> = None;
            if toks.get(3).is_some_and(|t| t.is_word("FOR")) {
                if toks.get(4).is_some_and(|t| t.is_word("USER")) && toks.len() >= 6 {
                    filter_kind = Some("user");
                    filter_name = Some(toks[5].val.to_ascii_lowercase());
                } else if toks.get(4).is_some_and(|t| t.is_word("ROLE")) && toks.len() >= 6 {
                    filter_kind = Some("role");
                    filter_name = Some(toks[5].val.to_ascii_lowercase());
                }
            }
            let rows = snap
                .table_grants
                .iter()
                .filter(|g| {
                    filter_kind.is_none_or(|k| g.grantee.kind_str() == k)
                        && filter_name.as_deref().is_none_or(|n| g.grantee.name_str() == n)
                })
                .map(|g| {
                    vec![
                        SqlValue::Text(g.grantee.kind_str().into()),
                        SqlValue::Text(g.grantee.name_str().into()),
                        SqlValue::Text(g.db_name.clone()),
                        SqlValue::Text(g.object_name.clone()),
                        SqlValue::Text(format_privileges(g.privileges)),
                    ]
                })
                .collect();
            Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("grantee_type", "TEXT"),
                    ColumnMeta::new("grantee_name", "TEXT"),
                    ColumnMeta::new("db_name", "TEXT"),
                    ColumnMeta::new("object_name", "TEXT"),
                    ColumnMeta::new("privileges", "TEXT"),
                ],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            })
        }
        "POLICIES" => {
            let mut filter_db: Option<String> = None;
            let mut filter_tbl: Option<String> = None;
            if toks.get(3).is_some_and(|t| t.is_word("ON")) && toks.len() >= 5 {
                if toks.get(5).map(|t| t.raw.as_str()) == Some(".") && toks.len() >= 7 {
                    filter_db = Some(toks[4].val.to_ascii_lowercase());
                    filter_tbl = Some(toks[6].val.to_ascii_lowercase());
                } else {
                    filter_db = Some(toks[4].val.to_ascii_lowercase());
                }
            }
            let mut rows = Vec::new();
            for policies in snap.row_policies.values() {
                for p in policies {
                    if filter_db.as_deref().is_some_and(|d| p.db_name != d)
                        || filter_tbl.as_deref().is_some_and(|t| p.table_name != t)
                    {
                        continue;
                    }
                    rows.push(vec![
                        SqlValue::Text("ROW".into()),
                        SqlValue::Text(p.db_name.clone()),
                        SqlValue::Text(p.table_name.clone()),
                        SqlValue::Text("*".into()),
                        SqlValue::Text(p.policy_name.clone()),
                        SqlValue::Text(format!("{}:{}", p.grantee.kind_str(), p.grantee.name_str())),
                        SqlValue::Text(p.mode.as_str().to_ascii_uppercase()),
                        SqlValue::Text(p.filter_expr.clone()),
                        SqlValue::Text(p.check_expr.clone().unwrap_or_default()),
                        SqlValue::Text(p.comment.clone()),
                        SqlValue::Text(format_ts_ms(p.created_at_ms)),
                        SqlValue::Text(format_ts_ms(p.updated_at_ms)),
                    ]);
                }
            }
            for policies in snap.column_policies.values() {
                for p in policies {
                    if filter_db.as_deref().is_some_and(|d| p.db_name != d)
                        || filter_tbl.as_deref().is_some_and(|t| p.table_name != t)
                    {
                        continue;
                    }
                    rows.push(vec![
                        SqlValue::Text("COLUMN".into()),
                        SqlValue::Text(p.db_name.clone()),
                        SqlValue::Text(p.table_name.clone()),
                        SqlValue::Text(p.column_name.clone()),
                        SqlValue::Text(p.policy_name.clone()),
                        SqlValue::Text(format!("{}:{}", p.grantee.kind_str(), p.grantee.name_str())),
                        SqlValue::Text(p.action.display_label()),
                        SqlValue::Text(String::new()),
                        SqlValue::Text(String::new()),
                        SqlValue::Text(p.comment.clone()),
                        SqlValue::Text(format_ts_ms(p.created_at_ms)),
                        SqlValue::Text(format_ts_ms(p.updated_at_ms)),
                    ]);
                }
            }
            rows.sort_by(|a, b| {
                let key = |r: &Vec<SqlValue>| {
                    (
                        r[0].as_str().unwrap_or("").to_string(),
                        r[1].as_str().unwrap_or("").to_string(),
                        r[2].as_str().unwrap_or("").to_string(),
                        r[3].as_str().unwrap_or("").to_string(),
                        r[4].as_str().unwrap_or("").to_string(),
                    )
                };
                key(a).cmp(&key(b))
            });
            Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("policy_type", "TEXT"),
                    ColumnMeta::new("db_name", "TEXT"),
                    ColumnMeta::new("table_name", "TEXT"),
                    ColumnMeta::new("column_name", "TEXT"),
                    ColumnMeta::new("policy_name", "TEXT"),
                    ColumnMeta::new("grantee", "TEXT"),
                    ColumnMeta::new("mode_or_action", "TEXT"),
                    ColumnMeta::new("expression", "TEXT"),
                    ColumnMeta::new("check_expression", "TEXT"),
                    ColumnMeta::new("comment", "TEXT"),
                    ColumnMeta::new("created_at", "TEXT"),
                    ColumnMeta::new("updated_at", "TEXT"),
                ],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            })
        }
        "AUDIT" => {
            // SHOW RUSTSQL AUDIT [FOR USER <name>] [TYPE <event_type>] [LIMIT <n>]
            let mut user_filter: Option<String> = None;
            let mut type_filter: Option<String> = None;
            let mut limit: usize = 100;
            let mut pos = 3usize;
            while pos < toks.len() {
                if toks[pos].is_word("FOR") && toks.get(pos + 1).is_some_and(|t| t.is_word("USER"))
                {
                    let u = toks.get(pos + 2).ok_or_else(|| {
                        RustSqlError::Protocol("expected username after FOR USER".into())
                    })?;
                    user_filter = Some(u.val.to_ascii_lowercase());
                    pos += 3;
                } else if toks[pos].is_word("TYPE") {
                    let t = toks.get(pos + 1).ok_or_else(|| {
                        RustSqlError::Protocol("expected event type after TYPE".into())
                    })?;
                    type_filter = Some(t.val.to_ascii_uppercase());
                    pos += 2;
                } else if toks[pos].is_word("LIMIT") {
                    let n_tok = toks.get(pos + 1).ok_or_else(|| {
                        RustSqlError::Protocol("expected integer after LIMIT".into())
                    })?;
                    limit = n_tok.val.parse::<usize>().map_err(|_| {
                        RustSqlError::Protocol(format!("invalid LIMIT '{}'", n_tok.raw))
                    })?;
                    pos += 2;
                } else {
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected token '{}' in SHOW RUSTSQL AUDIT",
                        toks[pos].raw
                    )));
                }
            }
            let entries =
                mgr.query_audit_log(user_filter.as_deref(), type_filter.as_deref(), limit)?;
            let rows = entries
                .into_iter()
                .map(|e| {
                    vec![
                        SqlValue::Integer(e.id),
                        SqlValue::Text(format_ts_ms(e.ts_ms)),
                        SqlValue::Text(e.event_type),
                        SqlValue::Text(e.protocol),
                        SqlValue::Text(e.auth_user),
                        SqlValue::Text(e.effective_user),
                        SqlValue::Text(e.db_name),
                        SqlValue::Text(e.target),
                        SqlValue::Text(e.status),
                        SqlValue::Text(e.detail),
                    ]
                })
                .collect();
            Ok(QueryResult::Rows {
                columns: vec![
                    ColumnMeta::new("id", "INTEGER"),
                    ColumnMeta::new("ts", "TEXT"),
                    ColumnMeta::new("event_type", "TEXT"),
                    ColumnMeta::new("protocol", "TEXT"),
                    ColumnMeta::new("auth_user", "TEXT"),
                    ColumnMeta::new("effective_user", "TEXT"),
                    ColumnMeta::new("db_name", "TEXT"),
                    ColumnMeta::new("target", "TEXT"),
                    ColumnMeta::new("status", "TEXT"),
                    ColumnMeta::new("detail", "TEXT"),
                ],
                rows,
                engine: EngineKind::Sqlite,
                elapsed_us: start.elapsed().as_micros() as u64,
            })
        }
        _ => Err(RustSqlError::Protocol("unknown SHOW RUSTSQL security command".into())),
    }
}
