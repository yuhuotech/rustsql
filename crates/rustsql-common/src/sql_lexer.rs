//! Shared lexical SQL scanning helpers used across the engine, client, and CLI.
//!
//! Handles single/double/backtick/bracket quotes, `--` and `/* ... */` comments,
//! and `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... (CASE ... END)* ... END` bodies.

/// Strip leading whitespace and SQL comments (`-- ...` and `/* ... */`).
pub fn strip_leading_comments(mut sql: &str) -> &str {
    loop {
        sql = sql.trim_start();
        if let Some(rest) = sql.strip_prefix("--") {
            sql = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
        } else if let Some(rest) = sql.strip_prefix("/*") {
            sql = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("");
        } else {
            return sql;
        }
    }
}

/// Extract up to `max_words` leading ASCII keyword/identifier tokens (uppercased),
/// skipping leading/intervening whitespace and SQL comments.
pub fn leading_words(sql: &str, max_words: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(max_words.min(8));
    let mut rest = sql;
    while out.len() < max_words {
        rest = strip_leading_comments(rest);
        let bytes = rest.as_bytes();
        if bytes.is_empty() {
            break;
        }
        let b0 = bytes[0];
        if b0.is_ascii_alphabetic() || b0 == b'_' {
            let mut end = 1;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            out.push(rest[..end].to_ascii_uppercase());
            rest = &rest[end..];
        } else {
            break;
        }
    }
    out
}

#[derive(Default)]
struct ScanState {
    in_single: bool,
    in_double: bool,
    in_backtick: bool,
    in_bracket: bool,
    in_line_comment: bool,
    in_block_comment: bool,
    stmt_words: Vec<String>,
    is_trigger_stmt: bool,
    in_trigger_body: bool,
    case_depth: usize,
    last_code_is_semi: bool,
}

impl ScanState {
    fn reset_stmt(&mut self) {
        self.stmt_words.clear();
        self.is_trigger_stmt = false;
        self.in_trigger_body = false;
        self.case_depth = 0;
    }

    fn is_unterminated(&self) -> bool {
        self.in_single
            || self.in_double
            || self.in_backtick
            || self.in_bracket
            || self.in_block_comment
            || self.in_trigger_body
    }

    fn observe_word(&mut self, word_raw: &str) {
        let word = word_raw.to_ascii_uppercase();
        if self.stmt_words.len() < 4 {
            self.stmt_words.push(word.clone());
            if !self.is_trigger_stmt {
                let refs: Vec<&str> = self.stmt_words.iter().map(String::as_str).collect();
                self.is_trigger_stmt = matches!(
                    refs.as_slice(),
                    ["CREATE", "TRIGGER", ..]
                        | ["CREATE", "TEMP", "TRIGGER", ..]
                        | ["CREATE", "TEMPORARY", "TRIGGER", ..]
                );
            }
        }
        if self.is_trigger_stmt {
            if !self.in_trigger_body && word == "BEGIN" {
                self.in_trigger_body = true;
                self.case_depth = 0;
            } else if self.in_trigger_body {
                if word == "CASE" {
                    self.case_depth += 1;
                } else if word == "END" {
                    if self.case_depth > 0 {
                        self.case_depth -= 1;
                    } else {
                        self.in_trigger_body = false;
                    }
                }
            }
        }
    }
}

fn scan_sql(sql: &str, collect_stmts: bool) -> (Vec<&str>, ScanState) {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut st = ScanState::default();

    while i < n {
        let b = bytes[i];
        if st.in_line_comment {
            if b == b'\n' {
                st.in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if st.in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                st.in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if st.in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                st.in_single = false;
            }
            i += 1;
            continue;
        }
        if st.in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                st.in_double = false;
            }
            i += 1;
            continue;
        }
        if st.in_backtick {
            if b == b'`' {
                if i + 1 < n && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                st.in_backtick = false;
            }
            i += 1;
            continue;
        }
        if st.in_bracket {
            if b == b']' {
                st.in_bracket = false;
            }
            i += 1;
            continue;
        }

        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            st.in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            st.in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            st.in_single = true;
            st.last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'"' {
            st.in_double = true;
            st.last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'`' {
            st.in_backtick = true;
            st.last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'[' {
            st.in_bracket = true;
            st.last_code_is_semi = false;
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let w_start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            st.observe_word(&sql[w_start..i]);
            st.last_code_is_semi = false;
            continue;
        }

        if b == b';' {
            if !st.in_trigger_body {
                if collect_stmts {
                    let part = strip_leading_comments(&sql[start..i]).trim();
                    if !part.is_empty() {
                        out.push(part);
                    }
                    start = i + 1;
                }
                st.reset_stmt();
                st.last_code_is_semi = true;
            } else {
                st.last_code_is_semi = false;
            }
        } else {
            st.last_code_is_semi = false;
        }
        i += 1;
    }

    if collect_stmts && start < sql.len() {
        let part = strip_leading_comments(&sql[start..]).trim();
        if !part.is_empty() {
            out.push(part);
        }
    }
    (out, st)
}

/// Split SQL text into individual non-empty statements outside quotes, comments,
/// and `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END` bodies.
pub fn split_sql_statements(sql: &str) -> Vec<&str> {
    scan_sql(sql, true).0
}

/// Detect if SQL contains multiple semicolon-separated statements outside quotes/comments.
pub fn has_multiple_statements(sql: &str) -> bool {
    split_sql_statements(sql).len() > 1
}

/// Lexical completeness check for interactive REPL input: returns `true` only when
/// all quotes, comments, and trigger bodies are closed and the last code token is `;`.
pub fn is_statement_complete(sql: &str) -> bool {
    let (_, st) = scan_sql(sql, false);
    !st.is_unterminated() && st.last_code_is_semi
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_handles_triggers_quotes_and_comments() {
        let sql = "-- lead\nCREATE TEMP TRIGGER tr AFTER INSERT ON t BEGIN \
                   SELECT CASE WHEN NEW.x > 0 THEN 'a;b' ELSE 'c' END; \
                   INSERT INTO log VALUES (NEW.x); END; SELECT 1;";
        let stmts = split_sql_statements(sql);
        assert_eq!(stmts.len(), 2);
        assert!(stmts[0].starts_with("CREATE TEMP TRIGGER"));
        assert!(stmts[0].ends_with("END"));
        assert_eq!(stmts[1], "SELECT 1");
        assert!(has_multiple_statements(sql));
        assert!(is_statement_complete(sql));
        assert!(!is_statement_complete(
            "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO log VALUES (1);"
        ));
    }

    #[test]
    fn leading_words_skips_comments() {
        assert_eq!(
            leading_words("/* a */ -- b\n rollback /* c */ transaction to sp1", 4),
            vec!["ROLLBACK", "TRANSACTION", "TO", "SP1"]
        );
    }
}
