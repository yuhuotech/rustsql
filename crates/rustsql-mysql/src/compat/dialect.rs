//! Lexical MySQL-to-SQLite SQL dialect normalization helpers for GUI clients & drivers
//! (Navicat, DBeaver, DataGrip / JDBC, TablePlus, HeidiSQL, mysqldump, SQLAlchemy, etc.).

const MYSQL_CHARSET_INTRODUCERS: &[&str] = &[
    "_utf8mb4", "_utf8mb3", "_utf8", "_latin1", "_ascii", "_binary", "_ucs2", "_utf16", "_utf32",
    "_gbk", "_gb2312", "_gb18030", "_big5",
];

const SELECT_MODIFIERS: &[&str] = &[
    "SQL_CALC_FOUND_ROWS",
    "SQL_NO_CACHE",
    "SQL_CACHE",
    "SQL_SMALL_RESULT",
    "SQL_BIG_RESULT",
    "SQL_BUFFER_RESULT",
    "HIGH_PRIORITY",
];

const UNARY_BINARY_PREV_KEYWORDS: &[&str] = &[
    "WHERE", "AND", "OR", "NOT", "ON", "BY", "SELECT", "HAVING", "WHEN", "THEN", "ELSE", "LIKE",
    "IN", "BETWEEN", "IS", "SET", "VALUES", "DISTINCT", "RETURN",
];

/// Convert MySQL `#` line comments outside quotes and `/* ... */` comments into standard
/// SQLite `--` line comments. Fast-paths with zero allocation when `sql` contains no `#`.
pub(crate) fn normalize_mysql_hash_comments(sql: &str) -> std::borrow::Cow<'_, str> {
    if !sql.contains('#') {
        return std::borrow::Cow::Borrowed(sql);
    }
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 8);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut changed = false;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_single {
            if b == b'\\' && i + 1 < n {
                out.push('\\');
                i += 1;
                push_char(sql, &mut i, &mut out);
                continue;
            }
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < n {
                out.push('\\');
                i += 1;
                push_char(sql, &mut i, &mut out);
                continue;
            }
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
        if b == b'#' {
            in_line_comment = true;
            changed = true;
            if out.ends_with('-') {
                out.push_str(" --");
            } else {
                out.push_str("--");
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            _ => {}
        }
        push_char(sql, &mut i, &mut out);
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(sql)
    }
}

/// Unwrap MySQL versioned conditional comments `/*!NNNNN content */` (where version <= 80036)
/// into `content` so `SHOW /*!50002 GLOBAL */ STATUS` and
/// `CREATE DATABASE x /*!40100 DEFAULT CHARACTER SET utf8mb4 */` normalize cleanly.
/// Call on raw MySQL SQL (pre-unescape); for post-unescape SQLite-quoted SQL use
/// [`unwrap_mysql_versioned_comments_sqlite`].
pub(super) fn unwrap_mysql_versioned_comments(sql: &str) -> String {
    unwrap_mysql_versioned_comments_inner(sql, true)
}

/// Variant of [`unwrap_mysql_versioned_comments`] for SQL that has already passed through
/// `unescape_mysql_string_escapes` (standard SQLite quoting where `\` inside quotes is literal).
pub(super) fn unwrap_mysql_versioned_comments_sqlite(sql: &str) -> String {
    unwrap_mysql_versioned_comments_inner(sql, false)
}

fn unwrap_mysql_versioned_comments_inner(sql: &str, mysql_backslash_escapes: bool) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_single {
            if mysql_backslash_escapes && b == b'\\' && i + 1 < n {
                out.push('\\');
                i += 1;
                push_char(sql, &mut i, &mut out);
                continue;
            }
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_double {
            if mysql_backslash_escapes && b == b'\\' && i + 1 < n {
                out.push('\\');
                i += 1;
                push_char(sql, &mut i, &mut out);
                continue;
            }
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if mysql_backslash_escapes && b == b'#' {
            in_line_comment = true;
            if out.ends_with('-') {
                out.push_str(" --");
            } else {
                out.push_str("--");
            }
            i += 1;
            continue;
        }
        if b == b'/'
            && i + 2 < n
            && bytes[i + 1] == b'*'
            && bytes[i + 2] == b'!'
            && let Some(end_rel) = sql[i + 3..].find("*/")
        {
            let mut body = &sql[i + 3..i + 3 + end_rel];
            // Strip optional 5-digit MySQL version tag (e.g. `50002`, `40100`)
            if body.len() >= 5 && body.as_bytes()[..5].iter().all(|c| c.is_ascii_digit()) {
                let ver: u32 = body[..5].parse().unwrap_or(99999);
                if ver <= 80036 {
                    body = &body[5..];
                    out.push(' ');
                    out.push_str(body.trim());
                    out.push(' ');
                }
            } else {
                out.push(' ');
                out.push_str(body.trim());
                out.push(' ');
            }
            i = i + 3 + end_rel + 2;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            _ => {}
        }
        push_char(sql, &mut i, &mut out);
    }
    out
}

/// Apply all safe lexical MySQL-to-SQLite rewrites to a single SQL statement:
/// - MySQL backslash escapes inside single-quoted string literals (`\'` -> `''`, `\n`, `\\`, etc.)
/// - `DATE_ADD`/`ADDDATE`/`DATE_SUB`/`SUBDATE(expr, INTERVAL n UNIT)` & `TIMESTAMPDIFF(UNIT, ...)`
/// - `GROUP_CONCAT(expr [ORDER BY ord] SEPARATOR sep)` -> `GROUP_CONCAT(expr, sep [ORDER BY ord])`
/// - `ISNULL(expr)` -> `(expr IS NULL)` (SQLite reserves `ISNULL` as a postfix operator)
/// - `SELECT` modifiers, `INSERT/UPDATE/DELETE IGNORE`, `FROM DUAL`, `STRAIGHT_JOIN`, `RLIKE`, `<=>`,
///   `CURRENT_TIMESTAMP(n)` / `CURRENT_DATE()` / `CURRENT_TIME()`, unary `BINARY`, charset introducers,
///   `COLLATE <mysql_collation>`, `EXPLAIN FORMAT=...`, and trailing `FOR UPDATE` / `LOCK IN SHARE MODE`.
pub(super) fn rewrite_mysql_dialect_sql(sql: &str) -> String {
    let step0 = unescape_mysql_string_escapes(sql);
    let step1 = rewrite_mysql_date_functions(&step0);
    let step2 = rewrite_mysql_group_concat_separator(&step1);
    let step3 = rewrite_mysql_isnull(&step2);
    let step4 = rewrite_mysql_tokens(&step3);
    let step5 = rewrite_mysql_explain(&step4);
    strip_mysql_locking_clause(&step5)
}

/// Lighter lexical MySQL rewrite for `TYPE DORIS_CACHE` federated databases.
/// Preserves native Doris/MySQL date functions (`DATE_ADD`, `DATE_SUB`, `SUBDATE`, `TIMESTAMPDIFF`,
/// `CURRENT_DATE()`) and operators intact so neither L2 DataFusion nor Doris Passthrough suffers
/// lossy SQLite-only conversions (such as turning `DATE_ADD(date_col, INTERVAL 7 DAY)` into `datetime(...)`).
pub(super) fn rewrite_mysql_dialect_sql_for_federated(sql: &str) -> String {
    let step0 = unescape_mysql_string_escapes(sql);
    let step1 = rewrite_mysql_group_concat_separator(&step0);
    let step2 = rewrite_mysql_isnull(&step1);
    strip_mysql_locking_clause(&step2)
}

/// Convert MySQL single-quoted string backslash escapes (`\'`, `\"`, `\n`, `\r`, `\t`, `\\`)
/// into standard SQLite string literals while preserving `\%`, `\_` (LIKE wildcards) and
/// unrecognized `\x` sequences (such as regex `\d`, `\s`, `\w`).
pub(super) fn unescape_mysql_string_escapes(sql: &str) -> String {
    if !sql.contains('\\') {
        return sql.to_string();
    }
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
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
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_single {
            if b == b'\\' && i + 1 < n {
                match bytes[i + 1] {
                    b'\'' => {
                        out.push_str("''");
                        i += 2;
                        continue;
                    }
                    b'"' => {
                        out.push('"');
                        i += 2;
                        continue;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 2;
                        continue;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                        continue;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                        continue;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                        continue;
                    }
                    _ => {
                        // Preserve `\%`, `\_`, `\d`, `\s`, etc. verbatim
                        out.push('\\');
                        i += 1;
                        push_char(sql, &mut i, &mut out);
                        continue;
                    }
                }
            }
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            push_char(sql, &mut i, &mut out);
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
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            _ => {}
        }
        push_char(sql, &mut i, &mut out);
    }
    out
}

/// Rewrite MySQL `DATE_ADD`/`ADDDATE`/`DATE_SUB`/`SUBDATE(expr, INTERVAL n UNIT)` into SQLite
/// `datetime(expr, '+/-n units')`, and quote the unquoted unit keyword in `TIMESTAMPDIFF(UNIT, d1, d2)`.
fn rewrite_mysql_date_functions(sql: &str) -> String {
    let lower = sql.to_ascii_lowercase();
    if !lower.contains("date_add")
        && !lower.contains("date_sub")
        && !lower.contains("adddate")
        && !lower.contains("subdate")
        && !lower.contains("timestampdiff")
    {
        return sql.to_string();
    }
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
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
                in_backtick = true;
                out.push('`');
                i += 1;
                continue;
            }
            _ => {}
        }

        let boundary =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary {
            let matched = [
                ("date_add", 8usize, 1i64),
                ("adddate", 7usize, 1i64),
                ("date_sub", 8usize, -1i64),
                ("subdate", 7usize, -1i64),
            ]
            .into_iter()
            .find(|(kw, _, _)| lower[i..].starts_with(kw));

            if let Some((_, kw_len, sign)) = matched
                && let Some(open_rel) = sql[i + kw_len..].find('(')
                && sql[i + kw_len..i + kw_len + open_rel]
                    .chars()
                    .all(|c| c.is_ascii_whitespace())
            {
                let open_idx = i + kw_len + open_rel;
                if let Some(close_idx) = find_matching_paren(sql, open_idx) {
                    let inner = &sql[open_idx + 1..close_idx];
                    if let Some(rewritten) = rewrite_date_add_sub_args(inner, sign) {
                        out.push_str(&rewritten);
                        i = close_idx + 1;
                        continue;
                    }
                }
            }

            if lower[i..].starts_with("timestampdiff")
                && let Some(open_rel) = sql[i + 13..].find('(')
                && sql[i + 13..i + 13 + open_rel]
                    .chars()
                    .all(|c| c.is_ascii_whitespace())
            {
                let open_idx = i + 13 + open_rel;
                if let Some(close_idx) = find_matching_paren(sql, open_idx) {
                    let inner = &sql[open_idx + 1..close_idx];
                    let parts = split_top_level_args(inner);
                    if parts.len() == 3 {
                        let unit_raw = parts[0].trim();
                        if !unit_raw.starts_with('\'') && !unit_raw.starts_with('"') {
                            let d1 = rewrite_mysql_date_functions(parts[1].trim());
                            let d2 = rewrite_mysql_date_functions(parts[2].trim());
                            out.push_str(&format!(
                                "TIMESTAMPDIFF('{}', {d1}, {d2})",
                                unit_raw.to_ascii_uppercase()
                            ));
                            i = close_idx + 1;
                            continue;
                        }
                    }
                }
            }
        }

        push_char(sql, &mut i, &mut out);
    }
    out
}

fn rewrite_date_add_sub_args(inner: &str, sign: i64) -> Option<String> {
    let args = split_top_level_args(inner);
    if args.len() != 2 {
        return None;
    }
    let base_expr = rewrite_mysql_date_functions(args[0].trim());
    let arg2 = args[1].trim();
    // ADDDATE(d, days) / SUBDATE(d, days) shorthand without INTERVAL keyword
    if let Ok(days) = arg2.parse::<i64>() {
        let delta = days.saturating_mul(sign);
        let prefix = if delta >= 0 { "+" } else { "" };
        return Some(format!("datetime({base_expr}, '{prefix}{delta} days')"));
    }
    // INTERVAL <expr> <UNIT>
    let after_kw = arg2.get(..8)?;
    if !after_kw.eq_ignore_ascii_case("INTERVAL") {
        return None;
    }
    let rest = arg2[8..].trim();
    let last_ws = rest.rfind(|c: char| c.is_ascii_whitespace())?;
    let val_expr = rest[..last_ws].trim();
    let unit_up = rest[last_ws..].trim().to_ascii_uppercase();
    let (sqlite_unit, mult): (&str, i64) = match unit_up.as_str() {
        "SECOND" | "SECONDS" => ("seconds", 1),
        "MINUTE" | "MINUTES" => ("minutes", 1),
        "HOUR" | "HOURS" => ("hours", 1),
        "DAY" | "DAYS" => ("days", 1),
        "WEEK" | "WEEKS" => ("days", 7),
        "MONTH" | "MONTHS" => ("months", 1),
        "QUARTER" | "QUARTERS" => ("months", 3),
        "YEAR" | "YEARS" => ("years", 1),
        _ => return None,
    };
    let factor = sign * mult;
    if let Ok(lit) = val_expr.parse::<i64>() {
        let delta = lit.saturating_mul(factor);
        let prefix = if delta >= 0 { "+" } else { "" };
        Some(format!(
            "datetime({base_expr}, '{prefix}{delta} {sqlite_unit}')"
        ))
    } else {
        let scaled = if factor == 1 {
            format!("({val_expr})")
        } else {
            format!("(({val_expr}) * {factor})")
        };
        Some(format!(
            "datetime({base_expr}, MYSQL_DATE_ADD_MOD({scaled}, '{sqlite_unit}'))"
        ))
    }
}

pub(super) fn split_top_level_args(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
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
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start <= n {
        parts.push(&s[start..]);
    }
    parts
}

/// Rewrite MySQL `ISNULL(expr)` function calls into SQLite `(expr IS NULL)` while leaving
/// SQLite postfix `x ISNULL` (not followed by `(`) untouched.
fn rewrite_mysql_isnull(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let lower = sql.to_ascii_lowercase();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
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
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
            push_char(sql, &mut i, &mut out);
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
                in_backtick = true;
                out.push('`');
                i += 1;
                continue;
            }
            _ => {}
        }

        let boundary =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary
            && lower[i..].starts_with("isnull")
            && let Some(open_rel) = sql[i + 6..].find('(')
            && sql[i + 6..i + 6 + open_rel]
                .chars()
                .all(|c| c.is_ascii_whitespace())
        {
            let open_idx = i + 6 + open_rel;
            if let Some(close_idx) = find_matching_paren(sql, open_idx) {
                let inner = rewrite_mysql_isnull(&sql[open_idx + 1..close_idx]);
                out.push('(');
                out.push_str(inner.trim());
                out.push_str(" IS NULL)");
                i = close_idx + 1;
                continue;
            }
        }

        push_char(sql, &mut i, &mut out);
    }
    out
}

/// Token-level MySQL normalizer: SELECT/DML modifiers (`IGNORE`, `LOW_PRIORITY`, `QUICK`, `DELAYED`),
/// `FROM DUAL`, `STRAIGHT_JOIN`, `RLIKE`, `<=>`, `CURRENT_TIMESTAMP(n)`/`CURRENT_DATE()`/`CURRENT_TIME()`,
/// unary `BINARY`, charset string introducers (`_utf8mb4'...'` / `N'...'`), and MySQL `COLLATE <name>`.
fn rewrite_mysql_tokens(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut after_select = false;
    let mut after_collate = false;
    let mut after_insert = false;
    let mut after_update = false;
    let mut after_delete = false;
    let mut prev_is_default = false;
    let mut prev_allows_unary_binary = false;

    while i < n {
        let b = bytes[i];

        if b.is_ascii_whitespace() {
            out.push(b as char);
            i += 1;
            continue;
        }
        // Line comment
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment (preserve `/*+ ... */` hints and other comments)
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push_str(&sql[start..i]);
            continue;
        }
        // Null-safe equality `<=>`:
        // - `<=> NULL` -> `IS NULL` (index-friendly & universally supported)
        // - `<=> <expr>` -> `IS NOT DISTINCT FROM <expr>` (supported natively by SQLite 3.39+,
        //   DataFusion OLAP, and sqlparser -> Doris `<=>`, unlike SQLite-only `a IS 'x'`)
        if b == b'<' && i + 2 < n && bytes[i + 1] == b'=' && bytes[i + 2] == b'>' {
            if !out.ends_with(|c: char| c.is_ascii_whitespace()) {
                out.push(' ');
            }
            let mut j = i + 3;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let followed_by_null = j + 4 <= n
                && sql[j..j + 4].eq_ignore_ascii_case("NULL")
                && (j + 4 == n
                    || !(bytes[j + 4].is_ascii_alphanumeric() || bytes[j + 4] == b'_'));
            if followed_by_null {
                out.push_str("IS");
            } else {
                out.push_str("IS NOT DISTINCT FROM");
            }
            i += 3;
            if i < n && !bytes[i].is_ascii_whitespace() {
                out.push(' ');
            }
            after_select = false;
            after_collate = false;
            after_insert = false;
            after_update = false;
            after_delete = false;
            prev_is_default = false;
            prev_allows_unary_binary = true;
            continue;
        }
        // Single-quoted string literal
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
            out.push_str(&sql[start..i]);
            after_select = false;
            after_collate = false;
            after_insert = false;
            after_update = false;
            after_delete = false;
            prev_is_default = false;
            prev_allows_unary_binary = false;
            continue;
        }
        // Quoted identifiers (backtick / double-quote / bracket)
        if b == b'`' || b == b'"' {
            let start = i;
            let q = b;
            let mut closed = false;
            i += 1;
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if after_collate {
                let inner_end = if closed { i.saturating_sub(1) } else { i };
                let inner = sql.get(start + 1..inner_end).unwrap_or("").trim();
                out.push_str(map_mysql_collation(inner));
                after_collate = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            after_select = false;
            after_insert = false;
            after_update = false;
            after_delete = false;
            prev_is_default = false;
            prev_allows_unary_binary = false;
            continue;
        }
        if b == b'[' {
            let start = i;
            if let Some(rel) = sql[i + 1..].find(']') {
                i = i + 1 + rel + 1;
                out.push_str(&sql[start..i]);
            } else {
                out.push('[');
                i += 1;
            }
            after_select = false;
            after_collate = false;
            after_insert = false;
            after_update = false;
            after_delete = false;
            prev_is_default = false;
            prev_allows_unary_binary = false;
            continue;
        }

        // Unquoted word / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            let lower = word.to_ascii_lowercase();
            let upper = word.to_ascii_uppercase();

            // 1. Charset string introducer immediately before `'...'` (e.g. `_utf8mb4'audit'`, `N'abc'`)
            if i < n
                && bytes[i] == b'\''
                && (upper == "N" || MYSQL_CHARSET_INTRODUCERS.contains(&lower.as_str()))
            {
                after_select = false;
                after_collate = false;
                after_insert = false;
                after_update = false;
                after_delete = false;
                prev_is_default = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // 2. Map MySQL `COLLATE <name>` to SQLite `BINARY` / `NOCASE`
            if after_collate {
                out.push_str(map_mysql_collation(word));
                after_collate = false;
                after_select = false;
                prev_is_default = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // 3. DML MySQL modifiers:
            //    `INSERT [LOW_PRIORITY|DELAYED|HIGH_PRIORITY] [IGNORE]`
            if after_insert {
                if matches!(upper.as_str(), "LOW_PRIORITY" | "DELAYED" | "HIGH_PRIORITY") {
                    i = skip_ws(bytes, i);
                    continue;
                }
                if upper == "IGNORE" {
                    out.push_str("OR IGNORE");
                    after_insert = false;
                    continue;
                }
                after_insert = false;
            }
            //    `UPDATE [LOW_PRIORITY] [IGNORE]`
            if after_update {
                if upper == "LOW_PRIORITY" {
                    i = skip_ws(bytes, i);
                    continue;
                }
                if upper == "IGNORE" {
                    out.push_str("OR IGNORE");
                    after_update = false;
                    continue;
                }
                after_update = false;
            }
            //    `DELETE [LOW_PRIORITY|QUICK|IGNORE]+ FROM`
            if after_delete {
                if matches!(upper.as_str(), "LOW_PRIORITY" | "QUICK" | "IGNORE") {
                    i = skip_ws(bytes, i);
                    continue;
                }
                after_delete = false;
            }

            // 4. Strip MySQL `SELECT` modifier keywords immediately after `SELECT`
            if after_select && SELECT_MODIFIERS.contains(&upper.as_str()) {
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }

            // 5. Strip standalone `FROM DUAL` (HikariCP / Druid / MyBatis / Oracle-style probes)
            if upper == "FROM"
                && let Some(after_dual) = match_standalone_dual(sql, i)
            {
                // Trim single trailing space before `FROM` if we emitted one
                if out.ends_with(' ') && after_dual < n && !bytes[after_dual].is_ascii_whitespace() {
                    // keep single separator space
                } else if out.ends_with(' ') && after_dual >= n {
                    out.pop();
                }
                i = after_dual;
                after_select = false;
                prev_is_default = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // 6. Strip unary prefix `BINARY <expr>` (only in operator/clause positions)
            if upper == "BINARY" && prev_allows_unary_binary {
                let next_non_ws = skip_ws(bytes, i);
                if next_non_ws < n && bytes[next_non_ws] != b',' && bytes[next_non_ws] != b')' {
                    while i < n && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    prev_allows_unary_binary = false;
                    continue;
                }
            }

            // 7. Rewrite `STRAIGHT_JOIN` -> `JOIN`, `RLIKE` -> `REGEXP`
            if upper == "STRAIGHT_JOIN" {
                out.push_str("JOIN");
                after_select = false;
                prev_is_default = false;
                prev_allows_unary_binary = false;
                continue;
            }
            if upper == "RLIKE" {
                out.push_str("REGEXP");
                after_select = false;
                prev_is_default = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // 8. Rewrite `CURRENT_TIMESTAMP([n])`, `CURRENT_DATE()`, `CURRENT_TIME()` (SQLite rejects parens!)
            if matches!(
                upper.as_str(),
                "CURRENT_TIMESTAMP" | "CURRENT_DATE" | "CURRENT_TIME"
            ) {
                let next_non_ws = skip_ws(bytes, i);
                if next_non_ws < n && bytes[next_non_ws] == b'('
                    && let Some(close_idx) = find_matching_paren(sql, next_non_ws)
                {
                    let inner = sql[next_non_ws + 1..close_idx].trim();
                    if prev_is_default {
                        out.push_str(&upper);
                    } else if upper == "CURRENT_TIMESTAMP" {
                        if inner.is_empty() {
                            out.push_str("NOW()");
                        } else {
                            out.push_str(&format!("NOW({inner})"));
                        }
                    } else if upper == "CURRENT_DATE" {
                        out.push_str("CURDATE()");
                    } else {
                        out.push_str("CURTIME()");
                    }
                    i = close_idx + 1;
                    after_select = false;
                    prev_is_default = false;
                    prev_allows_unary_binary = false;
                    continue;
                }
            }

            // Update state machine
            after_select =
                upper == "SELECT" || (after_select && (upper == "DISTINCT" || upper == "ALL"));
            after_collate = upper == "COLLATE";
            after_insert = upper == "INSERT";
            after_update = upper == "UPDATE";
            after_delete = upper == "DELETE";
            prev_is_default = upper == "DEFAULT";
            prev_allows_unary_binary = UNARY_BINARY_PREV_KEYWORDS.contains(&upper.as_str());

            out.push_str(word);
            continue;
        }

        // Punctuation & operators
        after_select = false;
        after_collate = false;
        after_insert = false;
        after_update = false;
        after_delete = false;
        prev_is_default = false;
        prev_allows_unary_binary = matches!(b, b'=' | b'<' | b'>' | b'!' | b'(' | b',');
        push_char(sql, &mut i, &mut out);
    }

    out
}

/// If `sql[from_end..]` starts with whitespace + unquoted `DUAL` (not followed by `.`, `,`, or `JOIN`),
/// return the byte index right after `DUAL`.
fn match_standalone_dual(sql: &str, from_end: usize) -> Option<usize> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let w_start = skip_ws(bytes, from_end);
    if w_start == from_end || w_start + 4 > n {
        return None;
    }
    if !bytes[w_start..w_start + 4].eq_ignore_ascii_case(b"DUAL") {
        return None;
    }
    let w_end = w_start + 4;
    if w_end < n && (bytes[w_end].is_ascii_alphanumeric() || bytes[w_end] == b'_') {
        return None;
    }
    let after = skip_ws(bytes, w_end);
    if after < n {
        if matches!(bytes[after], b'.' | b',') {
            return None;
        }
        // Do not strip if followed by JOIN / CROSS / INNER / LEFT / RIGHT / STRAIGHT_JOIN
        if bytes[after].is_ascii_alphabetic() {
            let mut k = after;
            while k < n && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                k += 1;
            }
            let next_kw = sql[after..k].to_ascii_uppercase();
            if matches!(
                next_kw.as_str(),
                "JOIN" | "INNER" | "LEFT" | "RIGHT" | "CROSS" | "NATURAL" | "STRAIGHT_JOIN"
            ) {
                return None;
            }
        }
    }
    Some(w_end)
}

/// Rewrite MySQL `EXPLAIN [FORMAT = JSON|TRADITIONAL|TREE] [EXTENDED|PARTITIONS|ANALYZE] <stmt>`
/// into `EXPLAIN QUERY PLAN <stmt>` while leaving native SQLite `EXPLAIN` / `EXPLAIN QUERY PLAN` intact.
fn rewrite_mysql_explain(sql: &str) -> String {
    let trimmed = sql.trim_start();
    if trimmed.len() < 8
        || !trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"EXPLAIN")
        || !trimmed.as_bytes()[7].is_ascii_whitespace()
    {
        return sql.to_string();
    }
    let rest = trimmed[7..].trim_start();
    let rest_up = rest.to_ascii_uppercase();
    if rest_up.starts_with("QUERY ") {
        return sql.to_string();
    }
    // Check for MySQL-only EXPLAIN options
    if rest_up.starts_with("FORMAT") {
        let mut idx = 6;
        let b = rest.as_bytes();
        idx = skip_ws(b, idx);
        if idx < b.len() && b[idx] == b'=' {
            idx = skip_ws(b, idx + 1);
            while idx < b.len() && (b[idx].is_ascii_alphanumeric() || b[idx] == b'_') {
                idx += 1;
            }
            let tail = rest[idx..].trim_start();
            if !tail.is_empty() {
                return format!("EXPLAIN QUERY PLAN {tail}");
            }
        }
    }
    for kw in ["EXTENDED", "PARTITIONS", "ANALYZE"] {
        if rest_up.starts_with(kw)
            && rest.len() > kw.len()
            && rest.as_bytes()[kw.len()].is_ascii_whitespace()
        {
            let tail = rest[kw.len()..].trim_start();
            if !tail.is_empty() {
                return format!("EXPLAIN QUERY PLAN {tail}");
            }
        }
    }
    sql.to_string()
}

/// Strip top-level trailing MySQL locking clauses:
/// `FOR UPDATE [OF ...] [NOWAIT | SKIP LOCKED]`,
/// `FOR SHARE [OF ...] [NOWAIT | SKIP LOCKED]`,
/// `LOCK IN SHARE MODE`.
fn strip_mysql_locking_clause(sql: &str) -> String {
    let up = sql.to_ascii_uppercase();
    if !up.contains("FOR ") && !up.contains("LOCK ") {
        return sql.to_string();
    }
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut i = 0usize;
    let mut cut_at: Option<usize> = None;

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
                if left_ok {
                    let tail_trimmed = sql[i..].trim_end().trim_end_matches(';').trim_end();
                    if is_mysql_locking_suffix(tail_trimmed) {
                        cut_at = Some(i);
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(pos) = cut_at {
        let had_semi = sql.trim_end().ends_with(';');
        let mut res = sql[..pos].trim_end().to_string();
        if had_semi {
            res.push(';');
        }
        res
    } else {
        sql.to_string()
    }
}

fn is_mysql_locking_suffix(tail: &str) -> bool {
    let words: Vec<String> = tail
        .split_whitespace()
        .map(|w| w.to_ascii_uppercase())
        .collect();
    if words == ["LOCK", "IN", "SHARE", "MODE"] {
        return true;
    }
    if words.len() < 2 || words[0] != "FOR" || (words[1] != "UPDATE" && words[1] != "SHARE") {
        return false;
    }
    let mut idx = 2usize;
    if idx < words.len() && words[idx] == "OF" {
        idx += 1;
        // Consume comma-separated table list until NOWAIT / SKIP / end
        let start = idx;
        while idx < words.len() && words[idx] != "NOWAIT" && words[idx] != "SKIP" {
            idx += 1;
        }
        if idx == start {
            return false;
        }
    }
    let rest: Vec<&str> = words[idx..].iter().map(String::as_str).collect();
    matches!(rest.as_slice(), [] | ["NOWAIT"] | ["SKIP", "LOCKED"])
}

pub(super) fn map_mysql_collation(name: &str) -> &str {
    let up = name.to_ascii_uppercase();
    if up == "BINARY" || up == "NOCASE" || up == "RTRIM" {
        return name;
    }
    if up.ends_with("_BIN") || up == "BINARY" {
        "BINARY"
    } else {
        "NOCASE"
    }
}

/// Rewrite MySQL `GROUP_CONCAT(expr [ORDER BY ord] SEPARATOR sep)` into SQLite 3.44+ syntax
/// `GROUP_CONCAT(expr, sep [ORDER BY ord])` so Navicat / DBeaver metadata queries execute cleanly.
pub(super) fn rewrite_mysql_group_concat_separator(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let lower = sql.to_ascii_lowercase();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("/*");
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }

        let boundary =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary
            && lower[i..].starts_with("group_concat")
            && let Some(open_rel) = sql[i + 12..].find('(')
            && sql[i + 12..i + 12 + open_rel]
                .chars()
                .all(|c| c.is_ascii_whitespace())
        {
            let open_idx = i + 12 + open_rel;
            if let Some(close_idx) = find_matching_paren(sql, open_idx) {
                let inner = &sql[open_idx + 1..close_idx];
                let rewritten_inner = rewrite_group_concat_inner(inner);
                out.push_str(&sql[i..=open_idx]);
                out.push_str(&rewritten_inner);
                out.push(')');
                i = close_idx + 1;
                continue;
            }
        }

        push_char(sql, &mut i, &mut out);
    }
    out
}

pub(super) fn find_matching_paren(sql: &str, open_idx: usize) -> Option<usize> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut i = open_idx;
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
        if b == b'#' {
            in_line_comment = true;
            i += 1;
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
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Returns `true` if `piece` contains any executable SQL outside whitespace and ordinary
/// `--`, `#`, or `/* ... */` comments (MySQL versioned comments `/*! ... */` count as SQL).
fn has_non_comment_sql(piece: &str) -> bool {
    let bytes = piece.as_bytes();
    let n = bytes.len();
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
        if b == b'#' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            if i + 2 < n && bytes[i + 2] == b'!' {
                return true;
            }
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        return true;
    }
    false
}

/// Split a MySQL multi-statement `COM_QUERY` string on top-level semicolons while respecting
/// MySQL backslash escapes (`\'`, `\"`), `''`/`""`/`` `` `` quotes, `--`/`#`/`/* */` comments,
/// and `CREATE TRIGGER ... BEGIN ... END` bodies (including nested `CASE ... END` expressions).
pub(crate) fn split_mysql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_trigger_body = false;
    let mut case_depth = 0usize;
    let mut prev_word = String::new();
    let mut saw_create_trigger = false;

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
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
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
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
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
        if b == b'#' {
            in_line_comment = true;
            i += 1;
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
            b';' if !in_trigger_body => {
                let piece = sql[start..i].trim();
                if has_non_comment_sql(piece) {
                    parts.push(piece);
                }
                start = i + 1;
                saw_create_trigger = false;
                case_depth = 0;
                prev_word.clear();
                i += 1;
                continue;
            }
            _ => {}
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let wstart = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &sql[wstart..i];
            if w.eq_ignore_ascii_case("TRIGGER")
                && (prev_word.eq_ignore_ascii_case("CREATE")
                    || prev_word.eq_ignore_ascii_case("TEMP")
                    || prev_word.eq_ignore_ascii_case("TEMPORARY"))
            {
                saw_create_trigger = true;
            } else if saw_create_trigger && !in_trigger_body && w.eq_ignore_ascii_case("BEGIN") {
                in_trigger_body = true;
                case_depth = 0;
            } else if in_trigger_body {
                if w.eq_ignore_ascii_case("CASE") {
                    case_depth += 1;
                } else if w.eq_ignore_ascii_case("END") {
                    if case_depth > 0 {
                        case_depth -= 1;
                    } else {
                        in_trigger_body = false;
                        saw_create_trigger = false;
                    }
                }
            }
            prev_word.clear();
            prev_word.push_str(w);
            continue;
        }
        i += 1;
    }
    let tail = sql[start..].trim();
    if has_non_comment_sql(tail) {
        parts.push(tail);
    }
    parts
}

fn rewrite_group_concat_inner(inner: &str) -> String {
    let Some((before_sep, sep_expr)) = split_top_level_keyword(inner, "SEPARATOR") else {
        return inner.to_string();
    };
    let sep = sep_expr.trim();
    let starts_distinct = before_sep
        .trim_start()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("DISTINCT ") || p.eq_ignore_ascii_case("DISTINCT\t"));
    if let Some((expr_part, order_part)) = split_top_level_keyword(before_sep, "ORDER") {
        let ord_rest = order_part.trim_start();
        if ord_rest.len() >= 2
            && ord_rest.as_bytes()[..2].eq_ignore_ascii_case(b"BY")
            && (ord_rest.len() == 2 || ord_rest.as_bytes()[2].is_ascii_whitespace())
        {
            if starts_distinct && sep == "','" {
                return format!("{} ORDER {}", expr_part.trim_end(), ord_rest);
            }
            return format!("{}, {sep} ORDER {}", expr_part.trim_end(), ord_rest);
        }
    }
    if starts_distinct && sep == "','" {
        return before_sep.trim_end().to_string();
    }
    format!("{}, {sep}", before_sep.trim_end())
}

pub(super) fn split_top_level_keyword<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let kw_len = kw.len();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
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
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let start = i;
                let left_ok = start == 0
                    || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
                if left_ok
                    && start + kw_len <= n
                    && bytes[start..start + kw_len].eq_ignore_ascii_case(kw.as_bytes())
                {
                    let right_ok = start + kw_len == n
                        || !(bytes[start + kw_len].is_ascii_alphanumeric()
                            || bytes[start + kw_len] == b'_');
                    if right_ok {
                        return Some((&s[..start], &s[start + kw_len..]));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Substitute zero-arg MySQL session context functions (`DATABASE()`, `SCHEMA()`, `USER()`,
/// `CURRENT_USER()`, `SESSION_USER()`, `SYSTEM_USER()`, `CONNECTION_ID()`, `LAST_INSERT_ID()`,
/// `ROW_COUNT()`, `FOUND_ROWS()`) outside quotes/comments so they work in arbitrary expressions,
/// business-table SELECTs, and DML (e.g. `SELECT DATABASE(), COUNT(*) FROM t`,
/// `INSERT INTO log VALUES (CURRENT_USER(), NOW())`).
#[allow(clippy::too_many_arguments)]
pub(super) fn substitute_mysql_session_funcs(
    sql: &str,
    current_db: &str,
    username: &str,
    auth_user: &str,
    session_id: u64,
    last_insert_id: i64,
    last_rows_affected: i64,
    last_found_rows: u64,
) -> String {
    if !sql.contains('(') {
        return sql.to_string();
    }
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
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_single {
            if b == b'\\' && i + 1 < n {
                push_char(sql, &mut i, &mut out);
                push_char(sql, &mut i, &mut out);
                continue;
            }
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            push_char(sql, &mut i, &mut out);
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            push_char(sql, &mut i, &mut out);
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
                in_backtick = true;
                out.push('`');
                i += 1;
                continue;
            }
            _ => {}
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let prev_is_dot = start > 0 && bytes[start - 1] == b'.';
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            if !prev_is_dot {
                let ws = skip_ws(bytes, i);
                if ws < n && bytes[ws] == b'(' {
                    let after_open = skip_ws(bytes, ws + 1);
                    if after_open < n && bytes[after_open] == b')' {
                        let upper = word.to_ascii_uppercase();
                        let replacement = match upper.as_str() {
                            "DATABASE" | "SCHEMA" => {
                                Some(format!("'{}'", current_db.replace('\'', "''")))
                            }
                            "USER" | "CURRENT_USER" | "SYSTEM_USER" => {
                                Some(format!("'{}@%'", username.replace('\'', "''")))
                            }
                            "SESSION_USER" => {
                                Some(format!("'{}@%'", auth_user.replace('\'', "''")))
                            }
                            "CONNECTION_ID" => Some(session_id.to_string()),
                            "LAST_INSERT_ID" => Some(last_insert_id.to_string()),
                            "ROW_COUNT" => Some(last_rows_affected.to_string()),
                            "FOUND_ROWS" => Some(last_found_rows.to_string()),
                            _ => None,
                        };
                        if let Some(rep) = replacement {
                            out.push_str(&rep);
                            i = after_open + 1;
                            continue;
                        }
                    }
                }
            }
            out.push_str(word);
            continue;
        }

        push_char(sql, &mut i, &mut out);
    }
    out
}

fn push_char(sql: &str, i: &mut usize, out: &mut String) {
    if let Some(ch) = sql[*i..].chars().next() {
        out.push(ch);
        *i += ch.len_utf8();
    } else {
        *i = sql.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_string_backslash_unescaping_preserves_like_and_regex() {
        assert_eq!(
            unescape_mysql_string_escapes("INSERT INTO t VALUES ('O\\'Brien', 'a\\\\b', 'x\\ny\\tz', '\"hi\"')"),
            "INSERT INTO t VALUES ('O''Brien', 'a\\b', 'x\ny\tz', '\"hi\"')"
        );
        // Preserve LIKE \% / \_ and regex \d / \s escapes untouched
        assert_eq!(
            unescape_mysql_string_escapes("SELECT * FROM t WHERE a LIKE '100\\%\\_ok' AND b REGEXP '\\d+\\s+'"),
            "SELECT * FROM t WHERE a LIKE '100\\%\\_ok' AND b REGEXP '\\d+\\s+'"
        );
        // Preserve already-escaped SQLite '' and comments
        assert_eq!(
            unescape_mysql_string_escapes("-- O\\'comment\n/* \\n */ SELECT 'it''s \\'ok\\''"),
            "-- O\\'comment\n/* \\n */ SELECT 'it''s ''ok'''"
        );
    }

    #[test]
    fn mysql_date_add_sub_and_timestampdiff_rewrites() {
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT DATE_ADD('2026-01-01 00:00:00', INTERVAL 7 DAY)"),
            "SELECT datetime('2026-01-01 00:00:00', '+7 days')"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT DATE_SUB('2026-01-15', INTERVAL 2 WEEK)"),
            "SELECT datetime('2026-01-15', '-14 days')"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT ADDDATE('2026-01-01', 5), SUBDATE('2026-01-10', INTERVAL -3 MONTH)"),
            "SELECT datetime('2026-01-01', '+5 days'), datetime('2026-01-10', '+3 months')"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT TIMESTAMPDIFF(DAY, '2026-01-01', '2026-01-10')"),
            "SELECT TIMESTAMPDIFF('DAY', '2026-01-01', '2026-01-10')"
        );
        let dyn_sql = rewrite_mysql_dialect_sql("SELECT DATE_ADD(created_at, INTERVAL n HOUR) FROM t");
        assert!(dyn_sql.contains("datetime(created_at,"));
        assert!(dyn_sql.contains("'hours'"));
    }

    #[test]
    fn mysql_dml_modifiers_dual_rlike_nullsafe_explain_and_locking() {
        assert_eq!(
            rewrite_mysql_dialect_sql("INSERT LOW_PRIORITY IGNORE INTO t VALUES (1)"),
            "INSERT OR IGNORE INTO t VALUES (1)"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("UPDATE LOW_PRIORITY IGNORE t SET a = 1"),
            "UPDATE OR IGNORE t SET a = 1"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("DELETE QUICK IGNORE FROM t WHERE id = 1"),
            "DELETE FROM t WHERE id = 1"
        );
        assert_eq!(rewrite_mysql_dialect_sql("SELECT 1 FROM DUAL"), "SELECT 1");
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT * FROM dual_table"),
            "SELECT * FROM dual_table"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT a RLIKE '^abc', a <=> NULL, a <=> 'x', CURRENT_TIMESTAMP(), CURRENT_DATE(), CURRENT_TIME()"),
            "SELECT a REGEXP '^abc', a IS NULL, a IS NOT DISTINCT FROM 'x', NOW(), CURDATE(), CURTIME()"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT * FROM t WHERE id = 1 FOR UPDATE SKIP LOCKED"),
            "SELECT * FROM t WHERE id = 1"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT * FROM t WHERE id = 1 FOR SHARE OF t NOWAIT"),
            "SELECT * FROM t WHERE id = 1"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT * FROM t LOCK IN SHARE MODE;"),
            "SELECT * FROM t;"
        );
        // String literal containing FOR UPDATE must NOT be truncated
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT 'FOR UPDATE'"),
            "SELECT 'FOR UPDATE'"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN FORMAT=JSON SELECT * FROM t"),
            "EXPLAIN QUERY PLAN SELECT * FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN ANALYZE SELECT * FROM t"),
            "EXPLAIN QUERY PLAN SELECT * FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN SELECT * FROM t"),
            "EXPLAIN SELECT * FROM t"
        );
        assert_eq!(
            unwrap_mysql_versioned_comments("SELECT /*!50002 1 */ /*!99999 IGNORED */"),
            "SELECT  1  "
        );
        assert_eq!(
            unwrap_mysql_versioned_comments(
                "-- line\nSELECT \"a\", `b`, 'x''y', /*! 2 */ FROM t"
            ),
            "-- line\nSELECT \"a\", `b`, 'x''y',  2  FROM t"
        );
    }

    #[test]
    fn dialect_comments_quotes_collations_and_date_units_edge_cases() {
        // Escapes + double/backtick quotes + comments across passes
        assert_eq!(
            unescape_mysql_string_escapes(
                "-- c\n/* b */ SELECT \"col\", `k`, 'a\\\"b\\rc\\\\d'"
            ),
            "-- c\n/* b */ SELECT \"col\", `k`, 'a\"b\rc\\d'"
        );
        // Backticked COLLATE, DEFAULT CURRENT_TIMESTAMP(6), CURRENT_TIMESTAMP(3), EXPLAIN variants
        assert_eq!(
            rewrite_mysql_dialect_sql(
                "SELECT a COLLATE `utf8mb4_bin`, CURRENT_TIMESTAMP(3) FROM t"
            ),
            "SELECT a COLLATE BINARY, NOW(3) FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("CREATE TABLE t (ts DATETIME DEFAULT CURRENT_TIMESTAMP(6))"),
            "CREATE TABLE t (ts DATETIME DEFAULT CURRENT_TIMESTAMP)"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT * FROM dual JOIN t ON 1=1"),
            "SELECT * FROM dual JOIN t ON 1=1"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN FORMAT = TREE SELECT * FROM t"),
            "EXPLAIN QUERY PLAN SELECT * FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN EXTENDED SELECT * FROM t"),
            "EXPLAIN QUERY PLAN SELECT * FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("EXPLAIN QUERY PLAN SELECT * FROM t"),
            "EXPLAIN QUERY PLAN SELECT * FROM t"
        );
        // All DATE_ADD/DATE_SUB units + dynamic DATE_SUB + comments/quotes inside date pass
        assert_eq!(
            rewrite_mysql_dialect_sql(
                "-- c\n/* b */ SELECT \"x\", `y`, DATE_ADD('2026-01-01', INTERVAL 5 SECOND), \
                 DATE_ADD('2026-01-01', INTERVAL 3 MINUTE), DATE_ADD('2026-01-01', INTERVAL 1 QUARTER), \
                 DATE_SUB('2026-01-01', INTERVAL 2 YEAR)"
            ),
            "-- c\n/* b */ SELECT \"x\", `y`, datetime('2026-01-01', '+5 seconds'), \
             datetime('2026-01-01', '+3 minutes'), datetime('2026-01-01', '+3 months'), \
             datetime('2026-01-01', '-2 years')"
        );
        let dyn_sub = rewrite_mysql_dialect_sql("SELECT DATE_SUB(d, INTERVAL n DAY) FROM t");
        assert!(dyn_sub.contains("* -1"));
        // Locking strip skips comments, quotes, and non-locking FOR clauses
        assert_eq!(
            rewrite_mysql_dialect_sql("-- c\n/* b */ SELECT \"a\", `b`, 'x''y' FROM t FOR UPDATE"),
            "-- c\n/* b */ SELECT \"a\", `b`, 'x''y' FROM t"
        );
        assert_eq!(
            rewrite_mysql_dialect_sql("SELECT ISNULL(\"a\") -- c\n/* b */"),
            "SELECT (\"a\" IS NULL) -- c\n/* b */"
        );
        // Session function substitution outside quotes/comments
        assert_eq!(
            substitute_mysql_session_funcs(
                "-- DATABASE()\n/* USER() */ SELECT DATABASE(), SCHEMA(), CURRENT_USER(), SESSION_USER(), CONNECTION_ID(), LAST_INSERT_ID(), ROW_COUNT(), FOUND_ROWS(), 'DATABASE()', \"a\", `b`",
                "app",
                "alice",
                "gw",
                7,
                42,
                3,
                10,
            ),
            "-- DATABASE()\n/* USER() */ SELECT 'app', 'app', 'alice@%', 'gw@%', 7, 42, 3, 10, 'DATABASE()', \"a\", `b`"
        );
    }

    #[test]
    fn fix15b_date_add_placeholder_count_and_find_matching_paren_comments() {
        let add_q = rewrite_mysql_dialect_sql("SELECT DATE_ADD(ts, INTERVAL ? DAY) FROM t");
        assert_eq!(
            add_q.matches('?').count(),
            1,
            "DATE_ADD with dynamic `?` placeholder must not duplicate `?`: {add_q}"
        );
        let sub_q = rewrite_mysql_dialect_sql("SELECT DATE_SUB(ts, INTERVAL ? WEEK) FROM t");
        assert_eq!(
            sub_q.matches('?').count(),
            1,
            "DATE_SUB with dynamic `?` placeholder must not duplicate `?`: {sub_q}"
        );

        let tricky = "(')' /* ) */ -- )\n# )\n\" ) \" ` ) ` 1)";
        assert_eq!(
            find_matching_paren(tricky, 0),
            Some(tricky.len() - 1),
            "find_matching_paren must ignore parens in quotes and --/#//* */ comments"
        );
    }

    #[test]
    fn federated_mysql_dialect_preserves_doris_date_functions_and_normalizes_separator() {
        let sql = "SELECT DATE_ADD(onboard_date, INTERVAL 7 DAY), SUBDATE(onboard_date, 30), \
                   TIMESTAMPDIFF(HOUR, a, b), CURRENT_DATE(), GROUP_CONCAT(x SEPARATOR ';'), \
                   ISNULL(y), 'it\\'s' FROM dim_employee FOR UPDATE";
        let out = rewrite_mysql_dialect_sql_for_federated(sql);
        assert!(out.contains("DATE_ADD(onboard_date, INTERVAL 7 DAY)"), "got: {out}");
        assert!(out.contains("SUBDATE(onboard_date, 30)"), "got: {out}");
        assert!(out.contains("TIMESTAMPDIFF(HOUR, a, b)"), "got: {out}");
        assert!(out.contains("CURRENT_DATE()"), "got: {out}");
        assert!(out.contains("GROUP_CONCAT(x, ';')"), "got: {out}");
        assert!(out.contains("(y IS NULL)"), "got: {out}");
        assert!(out.contains("'it''s'"), "got: {out}");
        assert!(!out.contains("FOR UPDATE"), "got: {out}");
    }
}
