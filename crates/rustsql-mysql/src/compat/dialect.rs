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

/// Unwrap MySQL versioned conditional comments `/*!NNNNN content */` (where version <= 80036)
/// into `content` and strip ordinary `/* ... */` comments so `SHOW /*!50002 GLOBAL */ STATUS`
/// and `CREATE DATABASE x /*!40100 DEFAULT CHARACTER SET utf8mb4 */` normalize cleanly.
pub(super) fn unwrap_mysql_versioned_comments(sql: &str) -> String {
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
/// - `SELECT SQL_CALC_FOUND_ROWS / SQL_NO_CACHE / HIGH_PRIORITY ...` modifier stripping
/// - `STRAIGHT_JOIN` -> `JOIN`
/// - `ISNULL(expr)` -> `(expr IS NULL)` (SQLite reserves `ISNULL` as a postfix operator)
/// - Unary prefix `BINARY expr` -> `expr` (SQLite TEXT `=` is already binary byte-exact)
/// - Charset string introducers `_utf8mb4'...'` / `N'...'` -> `'...'`
/// - `COLLATE <mysql_collation>` -> `COLLATE BINARY` / `COLLATE NOCASE`
/// - `GROUP_CONCAT(expr [ORDER BY ord] SEPARATOR sep)` -> `GROUP_CONCAT(expr, sep [ORDER BY ord])`
pub(super) fn rewrite_mysql_dialect_sql(sql: &str) -> String {
    let step1 = rewrite_mysql_group_concat_separator(sql);
    let step2 = rewrite_mysql_isnull(&step1);
    rewrite_mysql_tokens(&step2)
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

/// Token-level MySQL normalizer: SELECT modifiers, STRAIGHT_JOIN, unary BINARY, charset
/// string introducers (`_utf8mb4'...'` / `N'...'`), and MySQL `COLLATE <name>` mapping.
fn rewrite_mysql_tokens(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut after_select = false;
    let mut after_collate = false;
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
            prev_allows_unary_binary = false;
            continue;
        }
        // Quoted identifiers (backtick / double-quote / bracket)
        if b == b'`' || b == b'"' {
            let start = i;
            let q = b;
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
            if after_collate {
                let inner = sql[start + 1..i.saturating_sub(1)].trim();
                out.push_str(map_mysql_collation(inner));
                after_collate = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            after_select = false;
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
                prev_allows_unary_binary = false;
                continue;
            }

            // 2. Map MySQL `COLLATE <name>` to SQLite `BINARY` / `NOCASE`
            if after_collate {
                out.push_str(map_mysql_collation(word));
                after_collate = false;
                after_select = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // 3. Strip MySQL `SELECT` modifier keywords immediately after `SELECT`
            if after_select && SELECT_MODIFIERS.contains(&upper.as_str()) {
                // Skip trailing whitespace after stripped modifier to avoid double spaces
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }

            // 4. Strip unary prefix `BINARY <expr>` (only in operator/clause positions)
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

            // 5. Rewrite `STRAIGHT_JOIN` -> `JOIN`
            if upper == "STRAIGHT_JOIN" {
                out.push_str("JOIN");
                after_select = false;
                prev_allows_unary_binary = false;
                continue;
            }

            // Update state machine
            after_select = upper == "SELECT" || (after_select && (upper == "DISTINCT" || upper == "ALL"));
            after_collate = upper == "COLLATE";
            prev_allows_unary_binary = UNARY_BINARY_PREV_KEYWORDS.contains(&upper.as_str());

            out.push_str(word);
            continue;
        }

        // Punctuation & operators
        after_select = false;
        after_collate = false;
        prev_allows_unary_binary = matches!(b, b'=' | b'<' | b'>' | b'!' | b'(' | b',');
        push_char(sql, &mut i, &mut out);
    }

    out
}

fn map_mysql_collation(name: &str) -> &str {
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

fn find_matching_paren(sql: &str, open_idx: usize) -> Option<usize> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = open_idx;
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
        match b {
            b'\'' => in_single = true,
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
            && ord_rest[..2].eq_ignore_ascii_case("BY")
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

fn split_top_level_keyword<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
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

fn push_char(sql: &str, i: &mut usize, out: &mut String) {
    if let Some(ch) = sql[*i..].chars().next() {
        out.push(ch);
        *i += ch.len_utf8();
    } else {
        *i = sql.len();
    }
}
