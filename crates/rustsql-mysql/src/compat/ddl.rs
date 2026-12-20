//! Structural MySQL 8.0 DDL & Upsert (`ON DUPLICATE KEY UPDATE`) normalizer.
//!
//! Translates ORM / GUI / `mysqldump` MySQL DDL (`CREATE TABLE` with `AUTO_INCREMENT`,
//! `ENGINE=...`, `CHARSET`, `COMMENT`, `UNSIGNED`, `ENUM`/`SET`, inline `KEY`/`UNIQUE KEY`,
//! `CREATE OR REPLACE VIEW`, `ALTER TABLE ADD/DROP INDEX`, `DROP INDEX ... ON tbl`) and
//! `INSERT ... [AS alias] ON DUPLICATE KEY UPDATE` into native SQLite statements.

use super::dialect::{
    find_matching_paren, map_mysql_collation, split_top_level_args,
    unwrap_mysql_versioned_comments_sqlite,
};
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError, SqlValue};
use rustsql_engine::DatabaseManager;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DdlRewriteResult {
    /// One or more executable SQLite statements (e.g. `CREATE TABLE` + extracted `CREATE INDEX`es).
    Statements(Vec<String>),
    /// Pure storage-engine metadata `ALTER TABLE` (e.g. `ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).
    /// Caller still verifies write privilege and table existence before returning OK.
    NoOpAlterTable { table: String },
    /// Not a specialized MySQL DDL / Upsert statement; execute as normal SQL.
    PassThrough,
}

/// Normalize MySQL-specific DDL or `INSERT ... ON DUPLICATE KEY UPDATE` into SQLite statement(s).
/// Expects `sql` to have already had `<db>.` stripped (targeting `target_db`) and basic lexical
/// dialect rewrites applied.
pub(super) async fn normalize_mysql_ddl_and_upsert(
    mgr: &DatabaseManager,
    target_db: &str,
    sql: &str,
) -> Result<DdlRewriteResult> {
    let unwrapped = if sql.contains("/*!") {
        unwrap_mysql_versioned_comments_sqlite(sql)
    } else {
        sql.to_string()
    };
    let trimmed = rustsql_engine::sqlite_util::strip_leading_comments(
        unwrapped.trim().trim_end_matches(';').trim(),
    )
    .trim();
    if trimmed.is_empty() {
        return Ok(DdlRewriteResult::PassThrough);
    }

    let first_word = leading_word_upper(trimmed);
    match first_word.as_str() {
        "CREATE" => {
            if let Some(stmts) = normalize_create_table(trimmed) {
                return Ok(DdlRewriteResult::Statements(stmts));
            }
            if let Some(stmts) = normalize_create_view(trimmed) {
                return Ok(DdlRewriteResult::Statements(stmts));
            }
            if let Some(stmts) = normalize_create_index(trimmed) {
                return Ok(DdlRewriteResult::Statements(stmts));
            }
        }
        "DROP" => {
            if let Some(stmts) = normalize_drop_index(mgr, target_db, trimmed).await? {
                return Ok(DdlRewriteResult::Statements(stmts));
            }
        }
        "ALTER" => {
            if let Some(res) = normalize_alter_table_async(mgr, target_db, trimmed).await? {
                return Ok(res);
            }
        }
        "INSERT" => {
            if let Some(rewritten) =
                normalize_insert_on_duplicate_key_update(mgr, target_db, trimmed).await?
            {
                return Ok(DdlRewriteResult::Statements(vec![rewritten]));
            }
        }
        _ => {}
    }

    Ok(DdlRewriteResult::PassThrough)
}

#[derive(Debug, Clone)]
enum Tok {
    Word(String),
    QuotedIdent(String),
    StringLit(String),
    Paren(String),
    Symbol(String),
}

impl Tok {
    fn as_word_upper(&self) -> Option<String> {
        match self {
            Tok::Word(w) => Some(w.to_ascii_uppercase()),
            _ => None,
        }
    }

    fn is_word(&self, kw: &str) -> bool {
        matches!(self, Tok::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    fn ident_unquoted(&self) -> Option<String> {
        match self {
            Tok::Word(w) => Some(w.clone()),
            Tok::QuotedIdent(raw) => Some(unquote_ident_raw(raw)),
            _ => None,
        }
    }

    fn raw_text(&self) -> &str {
        match self {
            Tok::Word(s)
            | Tok::QuotedIdent(s)
            | Tok::StringLit(s)
            | Tok::Paren(s)
            | Tok::Symbol(s) => s.as_str(),
        }
    }
}

fn unquote_ident_raw(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 {
        if t.starts_with('`') && t.ends_with('`') {
            return t[1..t.len() - 1].replace("``", "`");
        }
        if t.starts_with('"') && t.ends_with('"') {
            return t[1..t.len() - 1].replace("\"\"", "\"");
        }
        if t.starts_with('[') && t.ends_with(']') {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Encode a MySQL table-scoped index name into a database-unique SQLite physical index name
/// using length-prefixed encoding so two tables can share `UNIQUE KEY uk_code` without colliding,
/// and `unscope_index_display_name` remains reversible even after `ALTER TABLE RENAME TO`.
pub(super) fn scoped_index_physical_name(table: &str, idx_name: &str) -> String {
    let tbl = table.to_ascii_lowercase();
    format!("__rsidx_{}_{}__{}", tbl.len(), tbl, idx_name)
}

/// Decode a physical SQLite index name produced by `scoped_index_physical_name` back to its
/// MySQL display name; passes legacy/unscoped index names through unchanged.
pub(super) fn unscope_index_display_name(physical: &str) -> &str {
    if let Some(rest) = physical.strip_prefix("__rsidx_")
        && let Some((len_str, after_len)) = rest.split_once('_')
        && let Ok(tbl_len) = len_str.parse::<usize>()
        && after_len.len() > tbl_len + 2
        && after_len.is_char_boundary(tbl_len)
        && after_len[tbl_len..].starts_with("__")
    {
        return &after_len[tbl_len + 2..];
    }
    physical
}

async fn resolve_table_index_physical_name(
    mgr: &DatabaseManager,
    target_db: &str,
    table_name: &str,
    logical_idx_name: &str,
) -> Result<Option<String>> {
    let Ok(db) = mgr.get_db(target_db) else {
        return Ok(None);
    };
    let res = db
        .readers
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND lower(tbl_name) = lower(?)"
                .to_string(),
            QueryParams::Positional(vec![SqlValue::Text(table_name.to_string())]),
        )
        .await?;
    if let QueryResult::Rows { rows, .. } = res {
        for r in rows {
            if let Some(phys) = r.first().and_then(SqlValue::as_str)
                && (phys.eq_ignore_ascii_case(logical_idx_name)
                    || unscope_index_display_name(phys).eq_ignore_ascii_case(logical_idx_name))
            {
                return Ok(Some(phys.to_string()));
            }
        }
    }
    Ok(None)
}

fn leading_word_upper(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    s[start..i].to_ascii_uppercase()
}

/// Tokenize a SQL fragment at top level, grouping balanced `(...)` into `Tok::Paren`.
fn tokenize_top_level(s: &str) -> Vec<Tok> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut toks = Vec::new();
    let mut i = 0usize;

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
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            toks.push(Tok::StringLit(s[start..i].to_string()));
            continue;
        }
        if b == b'`' || b == b'"' {
            let q = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            toks.push(Tok::QuotedIdent(s[start..i].to_string()));
            continue;
        }
        if b == b'[' {
            let start = i;
            if let Some(rel) = s[i + 1..].find(']') {
                i = i + 1 + rel + 1;
                toks.push(Tok::QuotedIdent(s[start..i].to_string()));
                continue;
            }
        }
        if b == b'('
            && let Some(close) = find_matching_paren(s, i)
        {
            toks.push(Tok::Paren(s[i..=close].to_string()));
            i = close + 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < n
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            toks.push(Tok::Word(s[start..i].to_string()));
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        toks.push(Tok::Symbol(ch.to_string()));
        i += ch.len_utf8();
    }
    toks
}

fn join_toks(toks: &[Tok]) -> String {
    let mut out = String::new();
    for (idx, t) in toks.iter().enumerate() {
        let raw = t.raw_text();
        if idx > 0 {
            let prev = toks[idx - 1].raw_text();
            let no_space = raw == ","
                || raw == "."
                || prev == "."
                || (matches!(t, Tok::Paren(_))
                    && matches!(toks[idx - 1], Tok::Word(_))
                    && !matches!(
                        prev.to_ascii_uppercase().as_str(),
                        "DEFAULT" | "CHECK" | "IN" | "AS" | "VALUES" | "KEY" | "UNIQUE" | "ON"
                    ));
            if !no_space {
                out.push(' ');
            }
        }
        out.push_str(raw);
    }
    out
}

/// Strip MySQL index column prefix lengths (`col(64)` -> `col`) and `USING BTREE|HASH` inside `(...)`.
fn clean_index_col_list(paren_raw: &str) -> String {
    let inner = paren_raw
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(paren_raw);
    let parts = split_top_level_args(inner);
    let mut cleaned = Vec::with_capacity(parts.len());
    for part in parts {
        let toks = tokenize_top_level(part);
        if toks.is_empty() {
            continue;
        }
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < toks.len() {
            // Skip prefix length `(64)` immediately after an identifier
            if i == 1
                && let Tok::Paren(p) = &toks[i]
                && p[1..p.len() - 1].trim().chars().all(|c| c.is_ascii_digit())
            {
                i += 1;
                continue;
            }
            if toks[i].is_word("USING") && i + 1 < toks.len() {
                i += 2;
                continue;
            }
            out.push(toks[i].clone());
            i += 1;
        }
        cleaned.push(join_toks(&out));
    }
    cleaned.join(", ")
}

/// Normalize MySQL `CREATE [TEMPORARY] TABLE [IF NOT EXISTS] tbl (...) <table_options>`
/// into a valid SQLite `CREATE TABLE` plus follow-up `CREATE [UNIQUE] INDEX` statements.
fn normalize_create_table(sql: &str) -> Option<Vec<String>> {
    let toks = tokenize_top_level(sql);
    let mut pos = 0usize;
    if !toks.get(pos)?.is_word("CREATE") {
        return None;
    }
    pos += 1;
    let mut is_temp = false;
    if toks
        .get(pos)
        .is_some_and(|t| t.is_word("TEMPORARY") || t.is_word("TEMP"))
    {
        is_temp = true;
        pos += 1;
    }
    if !toks.get(pos)?.is_word("TABLE") {
        return None;
    }
    pos += 1;
    let mut if_not_exists = false;
    if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("NOT"))
        && toks.get(pos + 2).is_some_and(|t| t.is_word("EXISTS"))
    {
        if_not_exists = true;
        pos += 3;
    }
    let tbl_tok = toks.get(pos)?;
    let tbl_raw = tbl_tok.raw_text().to_string();
    let tbl_unquoted = tbl_tok.ident_unquoted()?;
    pos += 1;

    // Must have a parenthesized column/constraint list (skip `CREATE TABLE t AS SELECT ...`)
    let Tok::Paren(body_paren) = toks.get(pos)? else {
        return None;
    };
    pos += 1;

    // Preserve SQLite-specific trailing table modifiers (`WITHOUT ROWID`, `STRICT`) while
    // dropping MySQL table options (`ENGINE=...`, `DEFAULT CHARSET=...`, `COMMENT=...`, etc.)
    let trailing = &toks[pos..];
    let mut sqlite_table_suffix = Vec::new();
    let mut ti = 0usize;
    while ti < trailing.len() {
        if trailing[ti].is_word("WITHOUT")
            && trailing.get(ti + 1).is_some_and(|t| t.is_word("ROWID"))
        {
            sqlite_table_suffix.push("WITHOUT ROWID");
            ti += 2;
            continue;
        }
        if trailing[ti].is_word("STRICT") {
            sqlite_table_suffix.push("STRICT");
            ti += 1;
            continue;
        }
        ti += 1;
    }

    let body_inner = &body_paren[1..body_paren.len() - 1];
    let items: Vec<&str> = split_top_level_args(body_inner)
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return None;
    }

    // Pass 1: find single-column table-level PRIMARY KEY and any AUTO_INCREMENT column
    let mut table_single_pk_col: Option<String> = None;
    let mut auto_inc_col: Option<String> = None;
    for item in &items {
        let itoks = tokenize_top_level(item);
        if itoks.is_empty() {
            continue;
        }
        if let Some(pk_cols) = extract_table_pk_cols(&itoks) {
            if pk_cols.len() == 1 {
                table_single_pk_col = Some(pk_cols[0].to_ascii_lowercase());
            }
            continue;
        }
        if !is_table_level_item(&itoks)
            && itoks.iter().any(|t| t.is_word("AUTO_INCREMENT"))
            && let Some(col_name) = itoks[0].ident_unquoted()
        {
            auto_inc_col = Some(col_name.to_ascii_lowercase());
        }
    }

    let merge_table_pk_into_auto_inc =
        auto_inc_col.is_some() && auto_inc_col == table_single_pk_col;

    // Pass 2: rewrite columns & constraints, extracting inline MySQL indexes
    let mut cleaned_items = Vec::with_capacity(items.len());
    let mut extra_indexes = Vec::new();
    let mut anon_idx_counter = 0usize;

    for item in &items {
        let itoks = tokenize_top_level(item);
        if itoks.is_empty() {
            continue;
        }

        // Table-level PRIMARY KEY
        if extract_table_pk_cols(&itoks).is_some() {
            if merge_table_pk_into_auto_inc {
                continue;
            }
            if let Some(cleaned_pk) = clean_table_primary_key(&itoks) {
                cleaned_items.push(cleaned_pk);
            }
            continue;
        }

        // Table-level inline KEY / INDEX / UNIQUE KEY / FULLTEXT / SPATIAL
        if let Some(idx_sql) =
            extract_inline_index_to_create(&itoks, &tbl_raw, &tbl_unquoted, &mut anon_idx_counter)
        {
            extra_indexes.push(idx_sql);
            continue;
        }

        // Table-level UNIQUE (col1, col2) without name or CONSTRAINT name UNIQUE (...)
        if let Some(cleaned_uniq) = clean_table_unique_constraint(&itoks) {
            cleaned_items.push(cleaned_uniq);
            continue;
        }

        // Table-level FOREIGN KEY or CONSTRAINT ... FOREIGN KEY
        if let Some(cleaned_fk) = clean_table_foreign_key(&itoks) {
            cleaned_items.push(cleaned_fk);
            continue;
        }

        // Table-level CHECK or CONSTRAINT ... CHECK
        if let Some(cleaned_chk) = clean_table_check(&itoks) {
            cleaned_items.push(cleaned_chk);
            continue;
        }

        // Regular column definition
        let col_lower = itoks[0]
            .ident_unquoted()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let force_pk_autoinc =
            merge_table_pk_into_auto_inc && auto_inc_col.as_deref() == Some(col_lower.as_str());
        cleaned_items.push(clean_mysql_column_def(&itoks, force_pk_autoinc));
    }

    let mut create_sql = String::from("CREATE ");
    if is_temp {
        create_sql.push_str("TEMP ");
    }
    create_sql.push_str("TABLE ");
    if if_not_exists {
        create_sql.push_str("IF NOT EXISTS ");
    }
    create_sql.push_str(&tbl_raw);
    create_sql.push_str(" (");
    create_sql.push_str(&cleaned_items.join(", "));
    create_sql.push(')');
    if !sqlite_table_suffix.is_empty() {
        create_sql.push(' ');
        create_sql.push_str(&sqlite_table_suffix.join(", "));
    }

    let mut out = Vec::with_capacity(1 + extra_indexes.len());
    out.push(create_sql);
    out.extend(extra_indexes);
    Some(out)
}

fn is_table_level_item(itoks: &[Tok]) -> bool {
    let Some(w0) = itoks.first().and_then(Tok::as_word_upper) else {
        return false;
    };
    match w0.as_str() {
        "PRIMARY" | "CONSTRAINT" | "FOREIGN" | "CHECK" | "KEY" | "INDEX" | "FULLTEXT"
        | "SPATIAL" => true,
        "UNIQUE" => {
            // `UNIQUE (col)` or `UNIQUE KEY ...` or `UNIQUE INDEX ...`
            itoks.get(1).is_some_and(|t| {
                matches!(t, Tok::Paren(_)) || t.is_word("KEY") || t.is_word("INDEX")
            })
        }
        _ => false,
    }
}

fn extract_table_pk_cols(itoks: &[Tok]) -> Option<Vec<String>> {
    let mut i = 0usize;
    if itoks.get(i).is_some_and(|t| t.is_word("CONSTRAINT")) {
        i += 2; // CONSTRAINT <name>
    }
    if itoks.get(i).is_some_and(|t| t.is_word("PRIMARY"))
        && itoks.get(i + 1).is_some_and(|t| t.is_word("KEY"))
    {
        i += 2;
        if itoks.get(i).is_some_and(|t| t.is_word("USING")) {
            i += 2;
        }
        if let Some(Tok::Paren(p)) = itoks.get(i) {
            let cols = split_top_level_args(&p[1..p.len() - 1])
                .into_iter()
                .filter_map(|part| tokenize_top_level(part).first()?.ident_unquoted())
                .collect();
            return Some(cols);
        }
    }
    None
}

fn clean_table_primary_key(itoks: &[Tok]) -> Option<String> {
    let mut i = 0usize;
    let mut prefix = String::new();
    if itoks.get(i).is_some_and(|t| t.is_word("CONSTRAINT")) && i + 1 < itoks.len() {
        prefix = format!("CONSTRAINT {} ", itoks[i + 1].raw_text());
        i += 2;
    }
    if !(itoks.get(i).is_some_and(|t| t.is_word("PRIMARY"))
        && itoks.get(i + 1).is_some_and(|t| t.is_word("KEY")))
    {
        return None;
    }
    i += 2;
    if itoks.get(i).is_some_and(|t| t.is_word("USING")) {
        i += 2;
    }
    let Tok::Paren(p) = itoks.get(i)? else {
        return None;
    };
    let cols = clean_index_col_list(p);
    Some(format!("{prefix}PRIMARY KEY ({cols})"))
}

/// Extract MySQL inline `KEY`/`INDEX`/`UNIQUE KEY`/`UNIQUE INDEX`/`FULLTEXT`/`SPATIAL`
/// inside `CREATE TABLE (...)` into a standalone `CREATE [UNIQUE] INDEX IF NOT EXISTS ...`.
fn extract_inline_index_to_create(
    itoks: &[Tok],
    tbl_raw: &str,
    tbl_unquoted: &str,
    anon_counter: &mut usize,
) -> Option<String> {
    let mut i = 0usize;
    let mut constraint_name: Option<String> = None;
    if itoks.get(i).is_some_and(|t| t.is_word("CONSTRAINT")) && i + 1 < itoks.len() {
        constraint_name = itoks[i + 1].ident_unquoted();
        i += 2;
    }

    let mut is_unique = false;
    let mut matched_index_kw = false;
    if itoks.get(i).is_some_and(|t| t.is_word("UNIQUE")) {
        is_unique = true;
        i += 1;
        if itoks
            .get(i)
            .is_some_and(|t| t.is_word("KEY") || t.is_word("INDEX"))
        {
            matched_index_kw = true;
            i += 1;
        } else if constraint_name.is_none() {
            // Bare `UNIQUE (col)` -> keep inline as SQLite UNIQUE constraint
            return None;
        } else {
            // `CONSTRAINT uk_name UNIQUE (col)` -> create named unique index so SHOW INDEX shows uk_name
            matched_index_kw = true;
        }
    } else if itoks
        .get(i)
        .is_some_and(|t| t.is_word("FULLTEXT") || t.is_word("SPATIAL"))
    {
        matched_index_kw = true;
        i += 1;
        if itoks
            .get(i)
            .is_some_and(|t| t.is_word("KEY") || t.is_word("INDEX"))
        {
            i += 1;
        }
    } else if itoks
        .get(i)
        .is_some_and(|t| t.is_word("KEY") || t.is_word("INDEX"))
    {
        matched_index_kw = true;
        i += 1;
    }

    if !matched_index_kw {
        return None;
    }

    // Optional USING BTREE|HASH before index name or column list
    if itoks.get(i).is_some_and(|t| t.is_word("USING")) {
        i += 2;
    }

    // Optional index name before `(...)`
    let mut idx_name = constraint_name;
    if let Some(tok) = itoks.get(i)
        && !matches!(tok, Tok::Paren(_))
        && !tok.is_word("USING")
    {
        idx_name = tok.ident_unquoted();
        i += 1;
    }

    if itoks.get(i).is_some_and(|t| t.is_word("USING")) {
        i += 2;
    }

    let Tok::Paren(col_paren) = itoks.get(i)? else {
        return None;
    };
    let clean_cols = clean_index_col_list(col_paren);
    if clean_cols.is_empty() {
        return None;
    }

    let final_idx_name = idx_name.unwrap_or_else(|| {
        *anon_counter += 1;
        let first_col = split_top_level_args(&clean_cols)
            .first()
            .and_then(|s| tokenize_top_level(s).first()?.ident_unquoted())
            .unwrap_or_else(|| "col".to_string());
        format!("idx_{tbl_unquoted}_{first_col}_{}", *anon_counter)
    });
    let phys_idx_name = scoped_index_physical_name(tbl_unquoted, &final_idx_name);

    let unique_kw = if is_unique { "UNIQUE " } else { "" };
    Some(format!(
        "CREATE {unique_kw}INDEX IF NOT EXISTS {} ON {tbl_raw} ({clean_cols})",
        quote_sqlite_ident(&phys_idx_name)
    ))
}

fn clean_table_unique_constraint(itoks: &[Tok]) -> Option<String> {
    if !itoks.first()?.is_word("UNIQUE") {
        return None;
    }
    let Tok::Paren(p) = itoks.get(1)? else {
        return None;
    };
    let cols = clean_index_col_list(p);
    Some(format!("UNIQUE ({cols})"))
}

fn clean_table_foreign_key(itoks: &[Tok]) -> Option<String> {
    let mut i = 0usize;
    let mut out = Vec::new();
    if itoks.get(i).is_some_and(|t| t.is_word("CONSTRAINT")) && i + 1 < itoks.len() {
        out.push(itoks[i].clone());
        out.push(itoks[i + 1].clone());
        i += 2;
    }
    if !(itoks.get(i).is_some_and(|t| t.is_word("FOREIGN"))
        && itoks.get(i + 1).is_some_and(|t| t.is_word("KEY")))
    {
        return None;
    }
    out.push(itoks[i].clone());
    out.push(itoks[i + 1].clone());
    i += 2;
    // Strip optional MySQL index name right after `FOREIGN KEY` before `(cols)`
    if itoks.get(i).is_some_and(|t| !matches!(t, Tok::Paren(_))) {
        i += 1;
    }
    while i < itoks.len() {
        out.push(itoks[i].clone());
        i += 1;
    }
    Some(join_toks(&out))
}

fn clean_table_check(itoks: &[Tok]) -> Option<String> {
    let mut i = 0usize;
    let mut out = Vec::new();
    if itoks.get(i).is_some_and(|t| t.is_word("CONSTRAINT")) && i + 1 < itoks.len() {
        out.push(itoks[i].clone());
        out.push(itoks[i + 1].clone());
        i += 2;
    }
    if !itoks.get(i).is_some_and(|t| t.is_word("CHECK")) {
        return None;
    }
    while i < itoks.len() {
        if itoks[i].is_word("NOT") && itoks.get(i + 1).is_some_and(|t| t.is_word("ENFORCED")) {
            i += 2;
            continue;
        }
        if itoks[i].is_word("ENFORCED") {
            i += 1;
            continue;
        }
        out.push(itoks[i].clone());
        i += 1;
    }
    Some(join_toks(&out))
}

/// Clean a single MySQL column definition (used by both `CREATE TABLE` and `ALTER TABLE ADD COLUMN`).
fn clean_mysql_column_def(itoks: &[Tok], merge_table_pk: bool) -> String {
    if itoks.len() < 2 {
        return join_toks(itoks);
    }
    let has_auto_inc = itoks.iter().any(|t| t.is_word("AUTO_INCREMENT"));
    let has_inline_pk = itoks
        .windows(2)
        .any(|w| w[0].is_word("PRIMARY") && w[1].is_word("KEY"));
    let promote_integer_pk_autoinc = has_auto_inc && (has_inline_pk || merge_table_pk);

    let mut out: Vec<Tok> = Vec::with_capacity(itoks.len());
    out.push(itoks[0].clone()); // column name

    let mut i = 1usize;
    // Column data type
    if promote_integer_pk_autoinc {
        out.push(Tok::Word("INTEGER".into()));
        out.push(Tok::Word("PRIMARY".into()));
        out.push(Tok::Word("KEY".into()));
        out.push(Tok::Word("AUTOINCREMENT".into()));
        // Skip original integer type word and optional width `(11)` / `(20)`
        i += 1;
        if matches!(itoks.get(i), Some(Tok::Paren(_))) {
            i += 1;
        }
    } else if itoks[i].is_word("ENUM") || itoks[i].is_word("SET") {
        out.push(Tok::Word("TEXT".into()));
        i += 1;
        if matches!(itoks.get(i), Some(Tok::Paren(_))) {
            i += 1;
        }
    } else {
        out.push(itoks[i].clone());
        i += 1;
        // Handle multi-word numeric types like `DOUBLE PRECISION`
        if itoks.get(i).is_some_and(|t| t.is_word("PRECISION")) {
            out.push(itoks[i].clone());
            i += 1;
        }
        if matches!(itoks.get(i), Some(Tok::Paren(_))) {
            out.push(itoks[i].clone());
            i += 1;
        }
    }

    // Column constraints & MySQL modifiers
    while i < itoks.len() {
        let t = &itoks[i];
        if t.is_word("UNSIGNED")
            || t.is_word("SIGNED")
            || t.is_word("ZEROFILL")
            || t.is_word("AUTO_INCREMENT")
            || t.is_word("VISIBLE")
            || t.is_word("INVISIBLE")
        {
            i += 1;
            continue;
        }
        if t.is_word("CHARACTER") && itoks.get(i + 1).is_some_and(|x| x.is_word("SET")) {
            i = (i + 3).min(itoks.len());
            continue;
        }
        if t.is_word("CHARSET") {
            i = (i + 2).min(itoks.len());
            continue;
        }
        if t.is_word("BINARY") {
            out.push(Tok::Word("COLLATE".into()));
            out.push(Tok::Word("BINARY".into()));
            i += 1;
            continue;
        }
        if t.is_word("COLLATE") && i + 1 < itoks.len() {
            let cname = itoks[i + 1]
                .ident_unquoted()
                .unwrap_or_else(|| itoks[i + 1].raw_text().to_string());
            out.push(Tok::Word("COLLATE".into()));
            out.push(Tok::Word(map_mysql_collation(&cname).to_string()));
            i += 2;
            continue;
        }
        if t.is_word("COMMENT") && i + 1 < itoks.len() {
            i += 2;
            continue;
        }
        if (t.is_word("COLUMN_FORMAT") || t.is_word("STORAGE")) && i + 1 < itoks.len() {
            i += 2;
            continue;
        }
        // Strip MySQL column auto-update `ON UPDATE CURRENT_TIMESTAMP[(n)]` while preserving FK `ON UPDATE CASCADE`
        if t.is_word("ON")
            && itoks.get(i + 1).is_some_and(|x| x.is_word("UPDATE"))
            && itoks
                .get(i + 2)
                .is_some_and(|x| x.is_word("CURRENT_TIMESTAMP") || x.is_word("NOW"))
        {
            i += 3;
            if matches!(itoks.get(i), Some(Tok::Paren(_))) {
                i += 1;
            }
            continue;
        }
        if t.is_word("DEFAULT")
            && itoks
                .get(i + 1)
                .is_some_and(|x| x.is_word("CURRENT_TIMESTAMP") || x.is_word("NOW"))
        {
            out.push(Tok::Word("DEFAULT".into()));
            out.push(Tok::Word("CURRENT_TIMESTAMP".into()));
            i += 2;
            if matches!(itoks.get(i), Some(Tok::Paren(_))) {
                i += 1;
            }
            continue;
        }
        if t.is_word("PRIMARY") && itoks.get(i + 1).is_some_and(|x| x.is_word("KEY")) {
            if !promote_integer_pk_autoinc {
                out.push(Tok::Word("PRIMARY".into()));
                out.push(Tok::Word("KEY".into()));
            }
            i += 2;
            continue;
        }
        if t.is_word("UNIQUE") && itoks.get(i + 1).is_some_and(|x| x.is_word("KEY")) {
            out.push(Tok::Word("UNIQUE".into()));
            i += 2;
            continue;
        }
        out.push(t.clone());
        i += 1;
    }

    join_toks(&out)
}

/// Normalize `CREATE [UNIQUE|FULLTEXT|SPATIAL] INDEX [IF NOT EXISTS] idx [USING BTREE] ON tbl (cols) [options]`.
fn normalize_create_index(sql: &str) -> Option<Vec<String>> {
    let toks = tokenize_top_level(sql);
    let mut pos = 0usize;
    if !toks.get(pos)?.is_word("CREATE") {
        return None;
    }
    pos += 1;
    let mut is_unique = false;
    if toks.get(pos).is_some_and(|t| t.is_word("UNIQUE")) {
        is_unique = true;
        pos += 1;
    } else if toks
        .get(pos)
        .is_some_and(|t| t.is_word("FULLTEXT") || t.is_word("SPATIAL"))
    {
        pos += 1;
    }
    if !toks.get(pos)?.is_word("INDEX") {
        return None;
    }
    pos += 1;
    let mut if_not_exists = false;
    if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("NOT"))
        && toks.get(pos + 2).is_some_and(|t| t.is_word("EXISTS"))
    {
        if_not_exists = true;
        pos += 3;
    }
    let idx_raw = toks.get(pos)?.raw_text();
    pos += 1;
    if toks.get(pos).is_some_and(|t| t.is_word("USING")) {
        pos += 2;
    }
    if !toks.get(pos)?.is_word("ON") {
        return None;
    }
    pos += 1;
    let tbl_raw = toks.get(pos)?.raw_text();
    pos += 1;
    let Tok::Paren(cols_paren) = toks.get(pos)? else {
        return None;
    };
    let clean_cols = clean_index_col_list(cols_paren);
    let unique_kw = if is_unique { "UNIQUE " } else { "" };
    let ine_kw = if if_not_exists { "IF NOT EXISTS " } else { "" };

    // Preserve SQLite partial index `WHERE ...` if present
    let rest = &toks[pos + 1..];
    let mut where_clause = String::new();
    if let Some(w_pos) = rest.iter().position(|t| t.is_word("WHERE")) {
        where_clause = format!(" {}", join_toks(&rest[w_pos..]));
    }
    Some(vec![format!(
        "CREATE {unique_kw}INDEX {ine_kw}{idx_raw} ON {tbl_raw} ({clean_cols}){where_clause}"
    )])
}

/// Normalize `CREATE [OR REPLACE] [ALGORITHM=...] [DEFINER=...] [SQL SECURITY ...] VIEW <name> AS <select>`.
fn normalize_create_view(sql: &str) -> Option<Vec<String>> {
    let toks = tokenize_top_level(sql);
    if !toks.first()?.is_word("CREATE") {
        return None;
    }
    let mut pos = 1usize;
    let mut or_replace = false;
    let mut had_mysql_opts = false;

    if toks.get(pos).is_some_and(|t| t.is_word("OR"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("REPLACE"))
    {
        or_replace = true;
        pos += 2;
    }
    // Skip optional MySQL view header clauses (`ALGORITHM = ...`, `DEFINER = user@host`, `SQL SECURITY ...`)
    while pos < toks.len() && !toks[pos].is_word("VIEW") {
        if toks[pos].is_word("TABLE")
            || toks[pos].is_word("INDEX")
            || toks[pos].is_word("TRIGGER")
            || toks[pos].is_word("DATABASE")
            || toks[pos].is_word("SCHEMA")
            || toks[pos].is_word("UNIQUE")
            || toks[pos].is_word("TEMPORARY")
            || toks[pos].is_word("TEMP")
            || toks[pos].is_word("VIRTUAL")
        {
            return None;
        }
        had_mysql_opts = true;
        pos += 1;
    }
    if !toks.get(pos)?.is_word("VIEW") {
        return None;
    }
    if !or_replace && !had_mysql_opts {
        return None;
    }

    // Locate `VIEW` keyword position in the original SQL so the SELECT body keeps exact formatting
    let view_byte = find_keyword_byte_pos(sql, "VIEW")?;
    let after_view = sql[view_byte + 4..].trim_start();
    let after_toks = tokenize_top_level(after_view);
    let mut name_idx = 0usize;
    if after_toks.first().is_some_and(|t| t.is_word("IF"))
        && after_toks.get(1).is_some_and(|t| t.is_word("NOT"))
        && after_toks.get(2).is_some_and(|t| t.is_word("EXISTS"))
    {
        name_idx = 3;
    }
    let view_raw = after_toks.get(name_idx)?.raw_text().to_string();

    let create_stmt = format!("CREATE VIEW {after_view}");
    if or_replace {
        Some(vec![format!("DROP VIEW IF EXISTS {view_raw}"), create_stmt])
    } else {
        Some(vec![create_stmt])
    }
}

/// Normalize MySQL `DROP INDEX [IF EXISTS] <idx> ON <tbl> [options]` -> `DROP INDEX [IF EXISTS] <phys_idx>`.
async fn normalize_drop_index(
    mgr: &DatabaseManager,
    target_db: &str,
    sql: &str,
) -> Result<Option<Vec<String>>> {
    let Some((if_exists, idx_unquoted, _idx_raw, tbl_unquoted)) = parse_drop_index_on(sql) else {
        return Ok(None);
    };
    let resolved =
        resolve_table_index_physical_name(mgr, target_db, &tbl_unquoted, &idx_unquoted).await?;
    let target_sql = match resolved {
        Some(phys) => quote_sqlite_ident(&phys),
        None => quote_sqlite_ident(&scoped_index_physical_name(
            &tbl_unquoted,
            &idx_unquoted,
        )),
    };
    let ie = if if_exists { "IF EXISTS " } else { "" };
    Ok(Some(vec![format!("DROP INDEX {ie}{target_sql}")]))
}

fn parse_drop_index_on(sql: &str) -> Option<(bool, String, String, String)> {
    let toks = tokenize_top_level(sql);
    if !(toks.first()?.is_word("DROP") && toks.get(1)?.is_word("INDEX")) {
        return None;
    }
    let mut pos = 2usize;
    let mut if_exists = false;
    if toks.get(pos).is_some_and(|t| t.is_word("IF"))
        && toks.get(pos + 1).is_some_and(|t| t.is_word("EXISTS"))
    {
        if_exists = true;
        pos += 2;
    }
    let idx_tok = toks.get(pos)?;
    let idx_raw = idx_tok.raw_text().to_string();
    let idx_unquoted = idx_tok.ident_unquoted()?;
    pos += 1;
    if toks.get(pos).is_some_and(|t| t.is_word("ON")) {
        let tbl_unquoted = toks.get(pos + 1)?.ident_unquoted()?;
        return Some((if_exists, idx_unquoted, idx_raw, tbl_unquoted));
    }
    None
}

async fn normalize_alter_table_async(
    mgr: &DatabaseManager,
    target_db: &str,
    sql: &str,
) -> Result<Option<DdlRewriteResult>> {
    let toks = tokenize_top_level(sql);
    if toks.first().is_some_and(|t| t.is_word("ALTER"))
        && toks.get(1).is_some_and(|t| t.is_word("TABLE"))
        && let Some(tbl_unquoted) = toks.get(2).and_then(Tok::ident_unquoted)
    {
        let rest = &toks[3..];
        if rest.len() >= 3
            && rest[0].is_word("DROP")
            && (rest[1].is_word("INDEX") || rest[1].is_word("KEY"))
            && !rest.iter().any(|t| t.raw_text() == ",")
            && let Some(idx_unquoted) = rest[2].ident_unquoted()
        {
            let resolved =
                resolve_table_index_physical_name(mgr, target_db, &tbl_unquoted, &idx_unquoted)
                    .await?;
            let target_phys = resolved.unwrap_or_else(|| {
                scoped_index_physical_name(&tbl_unquoted, &idx_unquoted)
            });
            return Ok(Some(DdlRewriteResult::Statements(vec![format!(
                "DROP INDEX IF EXISTS {}",
                quote_sqlite_ident(&target_phys)
            )])));
        }
    }
    Ok(normalize_alter_table(sql))
}

/// Normalize common MySQL `ALTER TABLE` variants into SQLite equivalents.
fn normalize_alter_table(sql: &str) -> Option<DdlRewriteResult> {
    let toks = tokenize_top_level(sql);
    if !(toks.first()?.is_word("ALTER") && toks.get(1)?.is_word("TABLE")) {
        return None;
    }
    let tbl_tok = toks.get(2)?;
    let tbl_raw = tbl_tok.raw_text();
    let tbl_unquoted = tbl_tok.ident_unquoted()?;
    let rest = &toks[3..];
    if rest.is_empty() {
        return None;
    }

    // 1. `ALTER TABLE tbl RENAME AS new_tbl` -> `ALTER TABLE tbl RENAME TO new_tbl`
    if rest.len() == 3 && rest[0].is_word("RENAME") && rest[1].is_word("AS") {
        return Some(DdlRewriteResult::Statements(vec![format!(
            "ALTER TABLE {tbl_raw} RENAME TO {}",
            rest[2].raw_text()
        )]));
    }

    // 2. `ALTER TABLE tbl DROP INDEX|KEY idx_name` -> `DROP INDEX IF EXISTS "<scoped>"`
    if rest.len() >= 3
        && rest[0].is_word("DROP")
        && (rest[1].is_word("INDEX") || rest[1].is_word("KEY"))
        && !rest.iter().any(|t| t.raw_text() == ",")
    {
        let target = rest[2]
            .ident_unquoted()
            .map(|n| quote_sqlite_ident(&scoped_index_physical_name(&tbl_unquoted, &n)))
            .unwrap_or_else(|| rest[2].raw_text().to_string());
        return Some(DdlRewriteResult::Statements(vec![format!(
            "DROP INDEX IF EXISTS {target}"
        )]));
    }

    // 3. `ALTER TABLE tbl ADD [UNIQUE|FULLTEXT|SPATIAL] INDEX|KEY [idx_name] [USING BTREE] (cols)`
    if rest[0].is_word("ADD") && !rest.iter().any(|t| t.raw_text() == ",") {
        let mut p = 1usize;
        let mut is_unique = false;
        let mut is_index = false;
        if rest.get(p).is_some_and(|t| t.is_word("UNIQUE")) {
            is_unique = true;
            p += 1;
            if rest
                .get(p)
                .is_some_and(|t| t.is_word("INDEX") || t.is_word("KEY"))
            {
                is_index = true;
                p += 1;
            }
        } else if rest
            .get(p)
            .is_some_and(|t| t.is_word("FULLTEXT") || t.is_word("SPATIAL"))
        {
            is_index = true;
            p += 1;
            if rest
                .get(p)
                .is_some_and(|t| t.is_word("INDEX") || t.is_word("KEY"))
            {
                p += 1;
            }
        } else if rest
            .get(p)
            .is_some_and(|t| t.is_word("INDEX") || t.is_word("KEY"))
        {
            is_index = true;
            p += 1;
        }

        if is_index {
            if rest.get(p).is_some_and(|t| t.is_word("USING")) {
                p += 2;
            }
            let mut idx_name = None;
            if let Some(t) = rest.get(p)
                && !matches!(t, Tok::Paren(_))
                && !t.is_word("USING")
            {
                idx_name = t.ident_unquoted();
                p += 1;
            }
            if rest.get(p).is_some_and(|t| t.is_word("USING")) {
                p += 2;
            }
            if let Some(Tok::Paren(cols_paren)) = rest.get(p) {
                let clean_cols = clean_index_col_list(cols_paren);
                let final_name = idx_name.unwrap_or_else(|| {
                    let first_col = split_top_level_args(&clean_cols)
                        .first()
                        .and_then(|s| tokenize_top_level(s).first()?.ident_unquoted())
                        .unwrap_or_else(|| "col".to_string());
                    format!("idx_{tbl_unquoted}_{first_col}")
                });
                let phys_name = scoped_index_physical_name(&tbl_unquoted, &final_name);
                let uniq = if is_unique { "UNIQUE " } else { "" };
                return Some(DdlRewriteResult::Statements(vec![format!(
                    "CREATE {uniq}INDEX IF NOT EXISTS {} ON {tbl_raw} ({clean_cols})",
                    quote_sqlite_ident(&phys_name)
                )]));
            }
        }

        // 4. `ALTER TABLE tbl ADD [COLUMN] <col_def> [FIRST | AFTER other_col]`
        let col_start = if rest.get(1).is_some_and(|t| t.is_word("COLUMN")) {
            2
        } else {
            1
        };
        let is_non_col_add = rest.get(col_start).is_some_and(|t| {
            t.is_word("PRIMARY")
                || t.is_word("FOREIGN")
                || t.is_word("CONSTRAINT")
                || t.is_word("CHECK")
                || t.is_word("UNIQUE")
                || t.is_word("PARTITION")
        });
        if !is_non_col_add && col_start + 1 < rest.len() {
            let mut col_slice = &rest[col_start..];
            // Strip trailing `FIRST` or `AFTER <col>`
            if col_slice.last().is_some_and(|t| t.is_word("FIRST")) {
                col_slice = &col_slice[..col_slice.len() - 1];
            } else if col_slice.len() >= 2 && col_slice[col_slice.len() - 2].is_word("AFTER") {
                col_slice = &col_slice[..col_slice.len() - 2];
            }
            let cleaned = clean_mysql_column_def(col_slice, false);
            return Some(DdlRewriteResult::Statements(vec![format!(
                "ALTER TABLE {tbl_raw} ADD COLUMN {cleaned}"
            )]));
        }
    }

    // 5. Pure MySQL table-metadata options (`ENGINE=...`, `DEFAULT CHARSET=...`, `COMMENT=...`,
    //    `AUTO_INCREMENT=...`, `ROW_FORMAT=...`, `CONVERT TO CHARACTER SET ...`)
    if is_pure_table_metadata_alter(rest) {
        return Some(DdlRewriteResult::NoOpAlterTable {
            table: tbl_unquoted,
        });
    }

    None
}

fn is_pure_table_metadata_alter(rest: &[Tok]) -> bool {
    let mut i = 0usize;
    let mut saw_any = false;
    while i < rest.len() {
        if rest[i].raw_text() == "," {
            i += 1;
            continue;
        }
        let Some(w) = rest[i].as_word_upper() else {
            return false;
        };
        match w.as_str() {
            "ENGINE" | "AUTO_INCREMENT" | "COMMENT" | "ROW_FORMAT" | "COLLATE" | "CHARSET"
            | "PACK_KEYS" | "STATS_PERSISTENT" | "ENCRYPTION" | "COMPRESSION" | "ALGORITHM"
            | "LOCK" => {
                saw_any = true;
                i += 1;
                if rest.get(i).is_some_and(|t| t.raw_text() == "=") {
                    i += 1;
                }
                if i >= rest.len() {
                    return false;
                }
                i += 1;
            }
            "DEFAULT" => {
                saw_any = true;
                i += 1;
            }
            "CHARACTER" if rest.get(i + 1).is_some_and(|t| t.is_word("SET")) => {
                saw_any = true;
                i += 2;
                if rest.get(i).is_some_and(|t| t.raw_text() == "=") {
                    i += 1;
                }
                if i >= rest.len() {
                    return false;
                }
                i += 1;
            }
            "CONVERT"
                if rest.get(i + 1).is_some_and(|t| t.is_word("TO"))
                    && rest.get(i + 2).is_some_and(|t| t.is_word("CHARACTER"))
                    && rest.get(i + 3).is_some_and(|t| t.is_word("SET")) =>
            {
                saw_any = true;
                i = (i + 5).min(rest.len());
            }
            _ => return false,
        }
    }
    saw_any
}

/// Normalize `INSERT [...] INTO tbl [(cols)] VALUES (...) [AS alias] ON DUPLICATE KEY UPDATE ...`
/// into SQLite `INSERT [...] INTO tbl [(cols)] VALUES (...) ON CONFLICT(pk_or_uk) DO UPDATE SET ...`.
async fn normalize_insert_on_duplicate_key_update(
    mgr: &DatabaseManager,
    target_db: &str,
    sql: &str,
) -> Result<Option<String>> {
    if !sql.to_ascii_uppercase().contains("DUPLICATE") {
        return Ok(None);
    }
    let Some((on_pos, after_update_pos)) = find_on_duplicate_key_update_span(sql) else {
        return Ok(None);
    };

    let raw_prefix = sql[..on_pos].trim_end();
    let raw_assignments = sql[after_update_pos..].trim();
    if raw_assignments.is_empty() {
        return Ok(None);
    }

    // Check for MySQL 8.0 row alias `... VALUES (...) AS alias` immediately before ON DUPLICATE KEY
    let (insert_prefix, row_alias) = strip_trailing_mysql_row_alias(raw_prefix);

    // Extract table name & optional explicit column list from `insert_prefix`
    let prefix_toks = tokenize_top_level(insert_prefix);
    let into_idx = prefix_toks.iter().position(|t| t.is_word("INTO"));
    let tbl_idx = match into_idx {
        Some(idx) => idx + 1,
        None => return Ok(None),
    };
    let Some(tbl_name) = prefix_toks.get(tbl_idx).and_then(Tok::ident_unquoted) else {
        return Ok(None);
    };
    let insert_cols: Vec<String> = match prefix_toks.get(tbl_idx + 1) {
        Some(Tok::Paren(p)) => split_top_level_args(&p[1..p.len() - 1])
            .into_iter()
            .filter_map(|part| tokenize_top_level(part).first()?.ident_unquoted())
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        _ => Vec::new(),
    };

    let conflict_key_sets =
        resolve_upsert_conflict_columns(mgr, target_db, &tbl_name, &insert_cols).await?;
    let rewritten_assignments = rewrite_upsert_assignments(raw_assignments, row_alias.as_deref());
    let disambiguated_prefix = maybe_disambiguate_insert_select_for_upsert(insert_prefix, &prefix_toks);

    // When chaining multiple `ON CONFLICT(...) DO UPDATE SET ...` clauses, number bare `?`
    // placeholders inside the UPDATE assignments (`?{k+1}`, `?{k+2}`, ...) so every clause
    // binds to the exact same parameter slots and `stmt.parameter_count()` does not inflate.
    let final_assignments = if conflict_key_sets.len() > 1 {
        let prefix_params = count_bare_qmarks(&disambiguated_prefix);
        number_bare_qmarks(&rewritten_assignments, prefix_params + 1)
    } else {
        rewritten_assignments
    };

    let mut out = disambiguated_prefix;
    for key_cols in conflict_key_sets {
        let conflict_csv = key_cols
            .iter()
            .map(|c| quote_sqlite_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            " ON CONFLICT({conflict_csv}) DO UPDATE SET {final_assignments}"
        ));
    }

    Ok(Some(out))
}

/// Count unnumbered SQLite `?` placeholders outside quotes and SQL comments.
fn count_bare_qmarks(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut count = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < n && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'?' if !(i + 1 < n && bytes[i + 1].is_ascii_digit()) => count += 1,
            _ => {}
        }
        i += 1;
    }
    count
}

/// Replace bare `?` placeholders outside quotes and SQL comments with numbered `?{idx}` slots.
fn number_bare_qmarks(sql: &str, mut next_idx: usize) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 16);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    while i < n {
        let b = bytes[i];
        let ch = sql[i..].chars().next().unwrap();
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < n && bytes[i + 1] == b'`' {
                    out.push_str("``");
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("/*");
            i += 2;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                out.push('\'');
                i += 1;
            }
            b'"' => {
                in_double = true;
                out.push('"');
                i += 1;
            }
            b'`' => {
                in_backtick = true;
                out.push('`');
                i += 1;
            }
            b'?' if !(i + 1 < n && bytes[i + 1].is_ascii_digit()) => {
                out.push_str(&format!("?{next_idx}"));
                next_idx += 1;
                i += 1;
            }
            _ => {
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// SQLite parses `INSERT INTO t SELECT ... FROM s ON CONFLICT` ambiguously as a JOIN `ON` clause
/// unless `WHERE` / `GROUP` / `HAVING` / `WINDOW` / `ORDER` / `LIMIT` follows the trailing `FROM`,
/// or a compound operator (`UNION`/`INTERSECT`/`EXCEPT`) or `VALUES` starts a subsequent branch
/// without a `FROM` clause.
fn maybe_disambiguate_insert_select_for_upsert(prefix: &str, prefix_toks: &[Tok]) -> String {
    let has_select = prefix_toks.iter().any(|t| t.is_word("SELECT"));
    if !has_select {
        return prefix.to_string();
    }
    let Some(last_from_idx) = prefix_toks.iter().rposition(|t| t.is_word("FROM")) else {
        return prefix.to_string();
    };
    let tail = &prefix_toks[last_from_idx + 1..];
    let has_disambiguator = tail.iter().any(|t| {
        t.is_word("WHERE")
            || t.is_word("GROUP")
            || t.is_word("HAVING")
            || t.is_word("WINDOW")
            || t.is_word("ORDER")
            || t.is_word("LIMIT")
            || t.is_word("UNION")
            || t.is_word("INTERSECT")
            || t.is_word("EXCEPT")
            || t.is_word("VALUES")
    });
    if has_disambiguator {
        prefix.to_string()
    } else {
        format!("{prefix} WHERE true")
    }
}

fn find_on_duplicate_key_update_span(sql: &str) -> Option<(usize, usize)> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let left_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if left_ok
                    && let Some(end_pos) =
                        match_word_sequence(sql, i, &["ON", "DUPLICATE", "KEY", "UPDATE"])
                {
                    return Some((i, end_pos));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn match_word_sequence(sql: &str, mut pos: usize, words: &[&str]) -> Option<usize> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    for &expected in words {
        while pos < n && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let start = pos;
        while pos < n && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        if !sql[start..pos].eq_ignore_ascii_case(expected) {
            return None;
        }
    }
    Some(pos)
}

/// Detect and strip MySQL 8.0 trailing `AS <alias>` right after `VALUES (...)`
/// (tolerating trailing whitespace or `-- ...` line comments before `ON DUPLICATE KEY`).
fn strip_trailing_mysql_row_alias(prefix: &str) -> (&str, Option<String>) {
    // Trim trailing whitespace and trailing `-- ...` single-line comments
    let mut trimmed = prefix.trim_end();
    loop {
        let last_nl = trimmed.rfind('\n').map(|p| p + 1).unwrap_or(0);
        let tail_line = &trimmed[last_nl..];
        if let Some(c_pos) = find_line_comment_outside_quotes(tail_line) {
            trimmed = trimmed[..last_nl + c_pos].trim_end();
            continue;
        }
        break;
    }
    let bytes = trimmed.as_bytes();
    let n = bytes.len();
    if n == 0 {
        return (prefix, None);
    }
    let end = n;
    // Extract trailing alias token (quoted or unquoted)
    let (alias_name, alias_start) = if end > 0 && (bytes[end - 1] == b'`' || bytes[end - 1] == b'"')
    {
        let q = bytes[end - 1];
        let mut s = end - 1;
        while s > 0 && bytes[s - 1] != q {
            s -= 1;
        }
        if s == 0 {
            return (prefix, None);
        }
        let raw = &trimmed[s - 1..end];
        (unquote_ident_raw(raw), s - 1)
    } else {
        let mut s = end;
        while s > 0 && (bytes[s - 1].is_ascii_alphanumeric() || bytes[s - 1] == b'_') {
            s -= 1;
        }
        if s == end {
            return (prefix, None);
        }
        (trimmed[s..end].to_string(), s)
    };

    let mut before_alias = alias_start;
    while before_alias > 0 && bytes[before_alias - 1].is_ascii_whitespace() {
        before_alias -= 1;
    }
    if before_alias >= 2
        && bytes[before_alias - 2..before_alias].eq_ignore_ascii_case(b"AS")
        && (before_alias == 2 || bytes[before_alias - 3].is_ascii_whitespace())
    {
        let mut before_as = before_alias - 2;
        while before_as > 0 && bytes[before_as - 1].is_ascii_whitespace() {
            before_as -= 1;
        }
        // Only strip when immediately preceded by `)` (end of `VALUES (...)`)
        if before_as > 0 && bytes[before_as - 1] == b')' {
            return (&trimmed[..before_as], Some(alias_name));
        }
    }
    (prefix, None)
}

fn find_line_comment_outside_quotes(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Inspect SQLite table metadata via the database's pooled reader to collect ALL candidate
/// `ON CONFLICT(...)` targets (PK + non-partial UNIQUE indexes) whose columns are supplied in
/// `insert_cols`, enabling chained multi-key `ON CONFLICT` upserts matching MySQL behavior.
async fn resolve_upsert_conflict_columns(
    mgr: &DatabaseManager,
    target_db: &str,
    table_name: &str,
    insert_cols: &[String],
) -> Result<Vec<Vec<String>>> {
    let db = mgr.get_db(target_db)?;
    let escaped_tbl = table_name.replace('"', "\"\"");

    let mut pk_pairs: Vec<(i64, String)> = Vec::new();
    let table_info = db
        .readers
        .query(
            format!("PRAGMA table_info(\"{escaped_tbl}\")"),
            QueryParams::None,
        )
        .await?;
    if let QueryResult::Rows { rows, .. } = table_info {
        if rows.is_empty() {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("no such table: {table_name}"),
            });
        }
        for row in rows {
            let col_name = row.get(1).and_then(SqlValue::as_str).unwrap_or("");
            let pk_ord = row.get(5).and_then(SqlValue::as_i64).unwrap_or(0);
            if pk_ord > 0 && !col_name.is_empty() {
                pk_pairs.push((pk_ord, col_name.to_string()));
            }
        }
    }
    pk_pairs.sort_by_key(|(ord, _)| *ord);
    let pk_cols: Vec<String> = pk_pairs.into_iter().map(|(_, c)| c).collect();

    let mut candidate_keys: Vec<Vec<String>> = Vec::new();
    if !pk_cols.is_empty() {
        candidate_keys.push(pk_cols);
    }

    // Collect explicit & auto UNIQUE indexes (non-partial)
    if let Ok(QueryResult::Rows { rows, .. }) = db
        .readers
        .query(
            format!("PRAGMA index_list(\"{escaped_tbl}\")"),
            QueryParams::None,
        )
        .await
    {
        for row in rows {
            let idx_name = row.get(1).and_then(SqlValue::as_str).unwrap_or("");
            let is_unique = row.get(2).and_then(SqlValue::as_i64).unwrap_or(0);
            let is_partial = row.get(4).and_then(SqlValue::as_i64).unwrap_or(0);
            if is_unique == 0 || is_partial != 0 || idx_name.is_empty() {
                continue;
            }
            let esc_idx = idx_name.replace('"', "\"\"");
            if let Ok(QueryResult::Rows { rows: irows, .. }) = db
                .readers
                .query(format!("PRAGMA index_info(\"{esc_idx}\")"), QueryParams::None)
                .await
            {
                let mut pairs: Vec<(i64, String)> = irows
                    .into_iter()
                    .filter_map(|r| {
                        let seq = r.first().and_then(SqlValue::as_i64)?;
                        let col = r.get(2).and_then(SqlValue::as_str)?.to_string();
                        Some((seq, col))
                    })
                    .collect();
                pairs.sort_by_key(|(seq, _)| *seq);
                let cols: Vec<String> = pairs.into_iter().map(|(_, c)| c).collect();
                if !cols.is_empty() && !candidate_keys.contains(&cols) {
                    candidate_keys.push(cols);
                }
            }
        }
    }

    if candidate_keys.is_empty() {
        return Err(RustSqlError::Sqlite {
            code: 1,
            message: format!(
                "ON DUPLICATE KEY UPDATE requires a PRIMARY KEY or UNIQUE index on table '{table_name}'"
            ),
        });
    }

    if !insert_cols.is_empty() {
        let matched: Vec<Vec<String>> = candidate_keys
            .iter()
            .filter(|key| {
                key.iter()
                    .all(|kc| insert_cols.iter().any(|ic| ic.eq_ignore_ascii_case(kc)))
            })
            .cloned()
            .collect();
        if !matched.is_empty() {
            return Ok(matched);
        }
    }
    Ok(candidate_keys)
}

/// Rewrite `VALUES(col)` and MySQL 8.0 `<row_alias>.col` references inside
/// `ON DUPLICATE KEY UPDATE` assignments to SQLite `excluded.col`.
fn rewrite_upsert_assignments(assignments: &str, row_alias: Option<&str>) -> String {
    let bytes = assignments.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 16);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char_at(assignments, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char_at(assignments, &mut i, &mut out);
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char_at(assignments, &mut i, &mut out);
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            push_char_at(assignments, &mut i, &mut out);
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            push_char_at(assignments, &mut i, &mut out);
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("/*");
            i += 2;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                out.push('\'');
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                out.push('"');
                i += 1;
                continue;
            }
            b'`' => {
                // Check quoted `<alias>.<col>` if row_alias is active
                if let Some(alias) = row_alias
                    && let Some(end_q) = assignments[i + 1..].find('`')
                {
                    let ident = &assignments[i + 1..i + 1 + end_q];
                    let after_q = i + 1 + end_q + 1;
                    if ident.eq_ignore_ascii_case(alias)
                        && after_q < n
                        && bytes[after_q] == b'.'
                    {
                        out.push_str("excluded.");
                        i = after_q + 1;
                        continue;
                    }
                }
                in_backtick = true;
                out.push('`');
                i += 1;
                continue;
            }
            _ => {}
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &assignments[start..i];

            // 1. `VALUES(col)` -> `excluded.col`
            if word.eq_ignore_ascii_case("VALUES") {
                let mut ws = i;
                while ws < n && bytes[ws].is_ascii_whitespace() {
                    ws += 1;
                }
                if ws < n
                    && bytes[ws] == b'('
                    && let Some(close) = find_matching_paren(assignments, ws)
                {
                    let inner_col = assignments[ws + 1..close].trim();
                    out.push_str("excluded.");
                    out.push_str(inner_col);
                    i = close + 1;
                    continue;
                }
            }

            // 2. MySQL 8.0 `<alias>.col` -> `excluded.col`
            if let Some(alias) = row_alias
                && word.eq_ignore_ascii_case(alias)
                && i < n
                && bytes[i] == b'.'
            {
                out.push_str("excluded.");
                i += 1;
                continue;
            }

            out.push_str(word);
            continue;
        }

        push_char_at(assignments, &mut i, &mut out);
    }
    out
}

fn find_keyword_byte_pos(sql: &str, kw: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let kw_len = kw.len();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < n && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                i += 1;
                continue;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if left_ok
            && i + kw_len <= n
            && bytes[i..i + kw_len].eq_ignore_ascii_case(kw.as_bytes())
        {
            let right_ok = i + kw_len == n
                || !(bytes[i + kw_len].is_ascii_alphanumeric() || bytes[i + kw_len] == b'_');
            if right_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn push_char_at(s: &str, i: &mut usize, out: &mut String) {
    if let Some(ch) = s[*i..].chars().next() {
        out.push(ch);
        *i += ch.len_utf8();
    } else {
        *i = s.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsql_common::{Config, EngineHint};
    use rustsql_engine::{QueryBackend, StandaloneBackend};
    use std::sync::Arc;

    #[test]
    fn normalize_gorm_and_navicat_create_table_with_indexes() {
        let sql = "CREATE TABLE IF NOT EXISTS `orders` (
            `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'pk',
            `user_id` BIGINT UNSIGNED NOT NULL,
            `code` VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL,
            `status` ENUM('new', 'paid', 'done') NOT NULL DEFAULT 'new',
            `tags` SET('vip', 'rush') DEFAULT NULL,
            `updated_at` DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
            PRIMARY KEY (`id`),
            KEY `idx_user` (`user_id`) USING BTREE,
            UNIQUE KEY `uk_code` (`code`(32)) COMMENT 'unique code',
            KEY (`status`),
            FULLTEXT KEY `ft_tags` (`tags`),
            CONSTRAINT `fk_orders_user` FOREIGN KEY `idx_fk_u` (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE ON UPDATE CASCADE,
            CONSTRAINT `chk_uid` CHECK (`user_id` > 0) ENFORCED
        ) ENGINE=InnoDB AUTO_INCREMENT=100 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='orders'";

        let stmts = normalize_create_table(sql).expect("should rewrite CREATE TABLE");
        assert_eq!(stmts.len(), 5, "expected CREATE TABLE + 4 indexes: {stmts:#?}");
        let ct = &stmts[0];
        assert!(ct.contains("`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL"));
        assert!(ct.contains("`status` TEXT NOT NULL DEFAULT 'new'"));
        assert!(ct.contains("`tags` TEXT DEFAULT NULL"));
        assert!(ct.contains("COLLATE NOCASE"));
        assert!(ct.contains("DEFAULT CURRENT_TIMESTAMP"));
        assert!(!ct.contains("ON UPDATE CURRENT_TIMESTAMP"));
        assert!(ct.contains("ON UPDATE CASCADE"));
        assert!(ct.contains("FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)"));
        assert!(ct.contains("CHECK (`user_id` > 0)"));
        assert!(!ct.contains("ENFORCED"));
        assert!(!ct.contains("ENGINE"));
        assert!(!ct.contains("AUTO_INCREMENT"));
        assert!(!ct.contains("UNSIGNED"));
        assert_eq!(stmts[1], "CREATE INDEX IF NOT EXISTS \"__rsidx_6_orders__idx_user\" ON `orders` (`user_id`)");
        assert_eq!(stmts[2], "CREATE UNIQUE INDEX IF NOT EXISTS \"__rsidx_6_orders__uk_code\" ON `orders` (`code`)");
        assert_eq!(stmts[3], "CREATE INDEX IF NOT EXISTS \"__rsidx_6_orders__idx_orders_status_1\" ON `orders` (`status`)");
        assert_eq!(stmts[4], "CREATE INDEX IF NOT EXISTS \"__rsidx_6_orders__ft_tags\" ON `orders` (`tags`)");

        // Native SQLite WITHOUT ROWID / STRICT preserved; CTAS skipped
        let native = normalize_create_table("CREATE TABLE kv (k TEXT PRIMARY KEY, v BLOB) WITHOUT ROWID STRICT").unwrap();
        assert!(native[0].ends_with("WITHOUT ROWID, STRICT"));
        assert!(normalize_create_table("CREATE TABLE t2 AS SELECT 1").is_none());
    }

    #[test]
    fn normalize_views_indexes_and_alter_table_variants() {
        let view = normalize_create_view(
            "CREATE OR REPLACE ALGORITHM=UNDEFINED DEFINER=`root`@`%` SQL SECURITY DEFINER VIEW `v_u` AS SELECT 1",
        )
        .unwrap();
        assert_eq!(
            view,
            vec![
                "DROP VIEW IF EXISTS `v_u`".to_string(),
                "CREATE VIEW `v_u` AS SELECT 1".to_string(),
            ]
        );

        let idx = normalize_create_index(
            "CREATE FULLTEXT INDEX idx_ft USING BTREE ON articles (title(32), body) COMMENT 'ft'",
        )
        .unwrap();
        assert_eq!(idx, vec!["CREATE INDEX idx_ft ON articles (title, body)"]);

        let drop = parse_drop_index_on("DROP INDEX IF EXISTS idx_ft ON articles ALGORITHM=INPLACE").unwrap();
        assert_eq!(drop, (true, "idx_ft".to_string(), "idx_ft".to_string(), "articles".to_string()));

        assert_eq!(
            normalize_alter_table("ALTER TABLE users ADD COLUMN bio VARCHAR(200) CHARACTER SET utf8mb4 COMMENT 'b' AFTER name"),
            Some(DdlRewriteResult::Statements(vec![
                "ALTER TABLE users ADD COLUMN bio VARCHAR(200)".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE users ADD UNIQUE INDEX uk_mail USING BTREE (email(64))"),
            Some(DdlRewriteResult::Statements(vec![
                "CREATE UNIQUE INDEX IF NOT EXISTS \"__rsidx_5_users__uk_mail\" ON users (email)".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE users DROP KEY uk_mail"),
            Some(DdlRewriteResult::Statements(vec![
                "DROP INDEX IF EXISTS \"__rsidx_5_users__uk_mail\"".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE users RENAME AS users_v2"),
            Some(DdlRewriteResult::Statements(vec![
                "ALTER TABLE users RENAME TO users_v2".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE users ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='ok'"),
            Some(DdlRewriteResult::NoOpAlterTable {
                table: "users".to_string()
            })
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE users CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"),
            Some(DdlRewriteResult::NoOpAlterTable {
                table: "users".to_string()
            })
        );
    }

    #[tokio::test]
    async fn normalize_upsert_picks_pk_or_unique_index_and_rewrites_alias() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        let mgr = DatabaseManager::open(cfg).unwrap();
        let backend = StandaloneBackend::new(Arc::clone(&mgr));
        backend
            .execute(
                "default",
                1,
                "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, name TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "CREATE TABLE no_key (a INT, b TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();

        // 1. Both PK and UNIQUE(email) supplied -> chained ON CONFLICT clauses cover both keys!
        let r1 = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO users (id, email, name) VALUES (1, 'a@b.com', 'Alice') ON DUPLICATE KEY UPDATE name = VALUES(name)",
        )
        .await
        .unwrap();
        assert_eq!(
            r1,
            DdlRewriteResult::Statements(vec![
                "INSERT INTO users (id, email, name) VALUES (1, 'a@b.com', 'Alice') ON CONFLICT(\"id\") DO UPDATE SET name = excluded.name ON CONFLICT(\"email\") DO UPDATE SET name = excluded.name".to_string()
            ])
        );

        // 2. Auto-increment PK omitted -> must automatically pick UNIQUE(email) conflict target!
        let r2 = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO users (email, name) VALUES ('a@b.com', 'Alice2') AS new_u ON DUPLICATE KEY UPDATE name = new_u.name",
        )
        .await
        .unwrap();
        assert_eq!(
            r2,
            DdlRewriteResult::Statements(vec![
                "INSERT INTO users (email, name) VALUES ('a@b.com', 'Alice2') ON CONFLICT(\"email\") DO UPDATE SET name = excluded.name".to_string()
            ])
        );

        // 3. Table with no PK/UNIQUE index fails fast explicitly
        let err = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO no_key (a, b) VALUES (1, 'x') ON DUPLICATE KEY UPDATE b = VALUES(b)",
        )
        .await;
        assert!(err.is_err());

        // 4. Quoted MySQL 8.0 alias `` `nu`.name `` + comments inside upsert + missing table fails fast
        let r3 = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "/* comment */ INSERT INTO users (email, name) VALUES ('x@y.com', 'X') AS `nu` -- line\n ON DUPLICATE KEY UPDATE name = `nu`.name",
        )
        .await
        .unwrap();
        assert!(matches!(r3, DdlRewriteResult::Statements(ref s) if s[0].contains("excluded.name")));
        assert!(
            normalize_mysql_ddl_and_upsert(
                &mgr,
                "default",
                "INSERT INTO missing_tbl (id) VALUES (1) ON DUPLICATE KEY UPDATE id = 1",
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn ddl_additional_table_view_index_and_alter_edge_cases() {
        // CREATE TEMPORARY TABLE, composite PK with USING BTREE, bare UNIQUE, CONSTRAINT UNIQUE,
        // DOUBLE PRECISION, UNIQUE KEY column, comments, double-quoted & bracketed idents
        let tmp_sql = "-- leading comment\n/* block */ CREATE TEMPORARY TABLE \"tmp_items\" (
            [a] INT UNSIGNED NOT NULL,
            \"b\" DOUBLE PRECISION ZEROFILL DEFAULT 0.5,
            c VARCHAR(32) UNIQUE KEY CHARSET utf8mb4 COLUMN_FORMAT DYNAMIC STORAGE MEMORY VISIBLE,
            d INT CHECK (d > 0) NOT ENFORCED,
            CONSTRAINT pk_ab PRIMARY KEY USING BTREE ([a], \"b\"),
            UNIQUE (c),
            CONSTRAINT uk_ab UNIQUE (\"b\", c(16))
        ) ENGINE=InnoDB";
        let stmts = normalize_create_table(tmp_sql).unwrap();
        assert_eq!(stmts.len(), 2);
        assert!(stmts[0].starts_with("CREATE TEMP TABLE \"tmp_items\""));
        assert!(stmts[0].contains("CONSTRAINT pk_ab PRIMARY KEY ([a], \"b\")"));
        assert!(stmts[0].contains("UNIQUE (c)"));
        assert!(stmts[0].contains("DOUBLE PRECISION DEFAULT 0.5"));
        assert_eq!(
            stmts[1],
            "CREATE UNIQUE INDEX IF NOT EXISTS \"__rsidx_9_tmp_items__uk_ab\" ON \"tmp_items\" (\"b\", c)"
        );

        // CREATE VIEW with MySQL ALGORITHM/DEFINER but WITHOUT OR REPLACE
        let v_plain = normalize_create_view(
            "CREATE ALGORITHM=MERGE DEFINER='root'@'%' VIEW IF NOT EXISTS v_m AS SELECT 1",
        )
        .unwrap();
        assert_eq!(v_plain, vec!["CREATE VIEW IF NOT EXISTS v_m AS SELECT 1"]);
        assert!(normalize_create_view("CREATE VIEW v_ok AS SELECT 1").is_none());

        // CREATE UNIQUE INDEX IF NOT EXISTS with SQLite partial WHERE clause
        let p_idx = normalize_create_index(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_u USING BTREE ON items (code(16)) WHERE code IS NOT NULL",
        )
        .unwrap();
        assert_eq!(
            p_idx,
            vec!["CREATE UNIQUE INDEX IF NOT EXISTS idx_u ON items (code) WHERE code IS NOT NULL"]
        );

        // ALTER TABLE ADD COLUMN FIRST, anonymous ADD INDEX, ADD FULLTEXT INDEX
        assert_eq!(
            normalize_alter_table("ALTER TABLE items ADD rank INT UNSIGNED DEFAULT 0 FIRST"),
            Some(DdlRewriteResult::Statements(vec![
                "ALTER TABLE items ADD COLUMN rank INT DEFAULT 0".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE items ADD INDEX (rank)"),
            Some(DdlRewriteResult::Statements(vec![
                "CREATE INDEX IF NOT EXISTS \"__rsidx_5_items__idx_items_rank\" ON items (rank)".to_string()
            ]))
        );
        assert_eq!(
            normalize_alter_table("ALTER TABLE items ADD FULLTEXT KEY ft_c USING BTREE (c)"),
            Some(DdlRewriteResult::Statements(vec![
                "CREATE INDEX IF NOT EXISTS \"__rsidx_5_items__ft_c\" ON items (c)".to_string()
            ]))
        );
    }

    #[test]
    fn strip_trailing_mysql_row_alias_handles_multibyte_utf8() {
        let (prefix, alias) = strip_trailing_mysql_row_alias("INSERT INTO t VALUES (1) 中a");
        assert_eq!(prefix, "INSERT INTO t VALUES (1) 中a");
        assert!(alias.is_none());
    }

    #[tokio::test]
    async fn fix15a_scoped_indexes_multi_key_upsert_insert_select_view_binary_and_show_hiding() {
        use super::super::{CompatOutcome, intercept_mysql_compat};
        use rustsql_common::{UserConfig, UserRole};

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        let mgr = DatabaseManager::open(cfg).unwrap();
        let backend: Arc<dyn QueryBackend> = StandaloneBackend::new(Arc::clone(&mgr));
        let admin = UserConfig {
            username: "root".into(),
            password_hash: String::new(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        };

        // 1. Two tables with the SAME inline UNIQUE KEY name `uk_code` must BOTH enforce uniqueness!
        let stmts_a = normalize_create_table(
            "CREATE TABLE tbl_a (id BIGINT AUTO_INCREMENT PRIMARY KEY, code VARCHAR(64) BINARY NOT NULL, UNIQUE KEY uk_code (code))",
        )
        .unwrap();
        assert!(
            stmts_a[0].contains("COLLATE BINARY"),
            "VARCHAR(64) BINARY must preserve binary collation: {}",
            stmts_a[0]
        );
        for s in &stmts_a {
            backend
                .execute("default", 1, s, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap();
        }
        let stmts_b = normalize_create_table(
            "CREATE TABLE tbl_b (id BIGINT AUTO_INCREMENT PRIMARY KEY, code VARCHAR(64) NOT NULL, UNIQUE KEY uk_code (code))",
        )
        .unwrap();
        for s in &stmts_b {
            backend
                .execute("default", 1, s, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap();
        }
        backend
            .execute(
                "default",
                1,
                "INSERT INTO tbl_b (code) VALUES ('DUP')",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        assert!(
            backend
                .execute(
                    "default",
                    1,
                    "INSERT INTO tbl_b (code) VALUES ('DUP')",
                    QueryParams::None,
                    EngineHint::Auto,
                )
                .await
                .is_err(),
            "tbl_b UNIQUE KEY uk_code must NOT be silently dropped by tbl_a's uk_code"
        );

        // 2. SHOW INDEX must unmap display name back to `uk_code` AND include INTEGER PRIMARY KEY `PRIMARY`
        let idx_res = intercept_mysql_compat(
            &backend,
            "default",
            &admin,
            1,
            "SHOW INDEX FROM tbl_b",
            &QueryParams::None,
        )
        .await
        .unwrap();
        let CompatOutcome::Handled(QueryResult::Rows { rows, .. }) = idx_res else {
            panic!("expected SHOW INDEX rows");
        };
        let key_names: Vec<&str> = rows
            .iter()
            .filter_map(|r| r.get(2).and_then(SqlValue::as_str))
            .collect();
        assert!(
            key_names.contains(&"PRIMARY"),
            "SHOW INDEX must include INTEGER PRIMARY KEY: {key_names:?}"
        );
        assert!(
            key_names.contains(&"uk_code"),
            "SHOW INDEX must unscope physical index name back to uk_code: {key_names:?}"
        );

        // Dropping `uk_code` on tbl_b must drop tbl_b's index while keeping tbl_a's `uk_code` intact!
        let DdlRewriteResult::Statements(drop_b) =
            normalize_mysql_ddl_and_upsert(&mgr, "default", "ALTER TABLE tbl_b DROP INDEX uk_code")
                .await
                .unwrap()
        else {
            panic!("expected drop index rewrite");
        };
        backend
            .execute("default", 1, &drop_b[0], QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "INSERT INTO tbl_a (code) VALUES ('KEEP')",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        assert!(
            backend
                .execute(
                    "default",
                    1,
                    "INSERT INTO tbl_a (code) VALUES ('KEEP')",
                    QueryParams::None,
                    EngineHint::Auto,
                )
                .await
                .is_err(),
            "dropping tbl_b's uk_code must NOT drop tbl_a's uk_code"
        );

        // 3. Multi-key ON DUPLICATE KEY UPDATE must handle conflicts on BOTH PK and secondary UNIQUE key
        backend
            .execute(
                "default",
                1,
                "CREATE TABLE u_multi (id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        backend
            .execute(
                "default",
                1,
                "INSERT INTO u_multi VALUES (1, 'a@x', 'A')",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        let DdlRewriteResult::Statements(up_stmts) = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO u_multi (id, email, name) VALUES (2, 'a@x', 'A2') ON DUPLICATE KEY UPDATE /* VALUES(id) */ name = VALUES(name)",
        )
        .await
        .unwrap()
        else {
            panic!("expected rewritten upsert");
        };
        backend
            .execute("default", 1, &up_stmts[0], QueryParams::None, EngineHint::Auto)
            .await
            .expect("multi-key upsert conflicting on secondary UNIQUE email must update instead of failing");

        // 4. INSERT ... SELECT ... FROM ... ON DUPLICATE KEY UPDATE must disambiguate `ON` with WHERE true
        let DdlRewriteResult::Statements(ins_sel) = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO u_multi (id, email, name) SELECT id, email, 'A3' FROM u_multi ON DUPLICATE KEY UPDATE name = VALUES(name)",
        )
        .await
        .unwrap()
        else {
            panic!("expected rewritten INSERT SELECT upsert");
        };
        backend
            .execute("default", 1, &ins_sel[0], QueryParams::None, EngineHint::Auto)
            .await
            .expect("INSERT ... SELECT ... ON DUPLICATE KEY UPDATE must succeed");

        // 4b. Multi-key parameterized ON DUPLICATE KEY UPDATE must NOT duplicate bare `?` slots
        let DdlRewriteResult::Statements(param_up) = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO u_multi (id, email, name) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE name = ?",
        )
        .await
        .unwrap()
        else {
            panic!("expected rewritten parameterized upsert");
        };
        backend
            .execute(
                "default",
                1,
                &param_up[0],
                QueryParams::Positional(vec![
                    SqlValue::Integer(10),
                    SqlValue::Text("a@x".into()),
                    SqlValue::Text("Ignored".into()),
                    SqlValue::Text("BoundUpdated".into()),
                ]),
                EngineHint::Auto,
            )
            .await
            .expect("4-param multi-key ON DUPLICATE KEY UPDATE must execute without parameter count mismatch");

        // 4c. Compound `SELECT ... FROM ... UNION ALL VALUES (...) ON DUPLICATE KEY UPDATE` must not append `WHERE true`
        let DdlRewriteResult::Statements(union_up) = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "INSERT INTO u_multi (id, email, name) SELECT id, email, name FROM u_multi UNION ALL VALUES (99, 'z@x', 'Z') ON DUPLICATE KEY UPDATE name = VALUES(name)",
        )
        .await
        .unwrap()
        else {
            panic!("expected rewritten compound UNION ALL VALUES upsert");
        };
        backend
            .execute("default", 1, &union_up[0], QueryParams::None, EngineHint::Auto)
            .await
            .expect("compound SELECT ... UNION ALL VALUES ... ON DUPLICATE KEY UPDATE must succeed");

        // 4d. DROP INDEX on wrong table must NOT silently drop another table's standalone unscoped index
        backend
            .execute(
                "default",
                1,
                "CREATE INDEX idx_standalone_a ON tbl_a (code)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        let DdlRewriteResult::Statements(bad_drop) = normalize_mysql_ddl_and_upsert(
            &mgr,
            "default",
            "DROP INDEX idx_standalone_a ON tbl_b",
        )
        .await
        .unwrap()
        else {
            panic!("expected rewritten DROP INDEX");
        };
        assert!(
            backend
                .execute("default", 1, &bad_drop[0], QueryParams::None, EngineHint::Auto)
                .await
                .is_err(),
            "DROP INDEX idx_standalone_a ON tbl_b must fail when tbl_b has no such index"
        );
        // Verify tbl_a's standalone index is still intact!
        let idx_check = backend
            .execute(
                "default",
                1,
                "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_standalone_a'",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
        match idx_check {
            QueryResult::Rows { rows, .. } => {
                assert_eq!(rows.len(), 1, "tbl_a's standalone index must remain intact");
            }
            _ => panic!("expected rows"),
        }

        // 5. CREATE VIEW with backticked DEFINER `view` or comment mentioning VIEW
        let view_stmts = normalize_create_view(
            "CREATE /* VIEW note */ OR REPLACE DEFINER=`view`@`%` VIEW `v_real` AS SELECT 1",
        )
        .unwrap();
        assert_eq!(
            view_stmts,
            vec![
                "DROP VIEW IF EXISTS `v_real`".to_string(),
                "CREATE VIEW `v_real` AS SELECT 1".to_string(),
            ]
        );

        // 6. SHOW CREATE TABLE / SHOW COLUMNS / SHOW INDEX must hide internal `_rustsql_*` tables
        for hide_sql in [
            "SHOW CREATE TABLE _rustsql_meta",
            "SHOW COLUMNS FROM _rustsql_meta",
            "SHOW INDEX FROM _rustsql_meta",
        ] {
            let out = intercept_mysql_compat(
                &backend,
                "default",
                &admin,
                1,
                hide_sql,
                &QueryParams::None,
            )
            .await
            .unwrap();
            let CompatOutcome::Handled(QueryResult::Rows { rows, .. }) = out else {
                panic!("expected Handled rows for {hide_sql}");
            };
            assert!(
                rows.is_empty(),
                "internal _rustsql_meta must be hidden in `{hide_sql}`, got {rows:?}"
            );
        }

        mgr.shutdown().await;
    }
}
