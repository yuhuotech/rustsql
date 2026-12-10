use clap::Parser;
use rustsql_client::Client;
use rustsql_common::{QueryParams, QueryResult};
use std::io::{self, BufRead, IsTerminal, Write};

#[derive(Parser, Debug)]
#[command(
    name = "rustsql-cli",
    version,
    about = "Interactive CLI for RustSQL (rustsql://user:pass@host:6330/db)"
)]
struct Args {
    /// RustSQL connection URI
    #[arg(default_value = "rustsql://root:root@127.0.0.1:6330/default")]
    dsn: String,

    /// Execute a single SQL query and exit
    #[arg(short = 'e', long = "execute")]
    execute: Option<String>,

    /// Path to PEM-encoded CA certificate for TLS verification
    #[arg(long = "ca-pem")]
    ca_pem: Option<String>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let connect_res = if let Some(ref ca) = args.ca_pem {
        Client::connect_with_ca_pem(&args.dsn, ca).await
    } else {
        Client::connect(&args.dsn).await
    };
    let mut client = match connect_res {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Connection failed: {e}");
            std::process::exit(1);
        }
    };

    if let Some(sql) = args.execute {
        if !execute_cli_sql(&mut client, &sql).await {
            std::process::exit(1);
        }
        return;
    }

    let is_tty = io::stdin().is_terminal();
    if is_tty {
        println!(
            "Connected to RustSQL (session={}, db={}). Type SQL ending with ';' or \\q to quit.",
            client.session_id(),
            client.database()
        );
    }

    let stdin = io::stdin();
    let mut buf = String::new();
    let mut stdout = io::stdout();
    let mut had_error = false;

    loop {
        if is_tty {
            let prompt = if buf.is_empty() {
                format!("rustsql({})> ", client.database())
            } else {
                "         -> ".to_string()
            };
            print!("{prompt}");
            let _ = stdout.flush();
        }

        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => {
                if !buf.trim().is_empty() && !execute_cli_sql(&mut client, buf.trim()).await {
                    had_error = true;
                }
                break;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("Read error: {e}");
                had_error = true;
                break;
            }
        }

        let trimmed = line.trim();
        if buf.is_empty() && matches!(trimmed, "\\q" | "quit" | "exit" | ".quit" | ".exit") {
            break;
        }
        if buf.is_empty() && trimmed.is_empty() {
            continue;
        }

        buf.push_str(&line);
        if is_statement_complete(&buf) {
            let sql = buf.trim().to_string();
            buf.clear();
            if !execute_cli_sql(&mut client, &sql).await {
                had_error = true;
            }
        }
    }

    if !is_tty && had_error {
        std::process::exit(1);
    }
}

async fn execute_cli_sql(client: &mut Client, sql: &str) -> bool {
    if let Some(db) = parse_use_db_command(sql) {
        match client.use_database(&db).await {
            Ok(()) => {
                println!("Database changed to '{}'.", client.database());
                true
            }
            Err(e) => {
                eprintln!("Error: {e}");
                false
            }
        }
    } else {
        match client.query(sql, QueryParams::None).await {
            Ok(res) => {
                print_result(&res);
                true
            }
            Err(e) => {
                eprintln!("Error: {e}");
                false
            }
        }
    }
}

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, tail)| tail).unwrap_or("");
        } else {
            return s;
        }
    }
}

fn parse_use_db_command(sql: &str) -> Option<String> {
    let s = strip_leading_comments(sql).trim_end();
    let clean = s.trim_end_matches(';').trim();
    if clean.contains(';') {
        return None;
    }
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() == 2 && tokens[0].eq_ignore_ascii_case("USE") {
        let db = tokens[1].trim_matches(['"', '`', '[', ']']);
        if !db.is_empty() {
            return Some(db.to_string());
        }
    }
    None
}

/// Lexical completeness check for REPL input: ignores `;` inside quotes, identifiers, comments,
/// and `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END` bodies.
fn is_statement_complete(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut saw_create = false;
    let mut saw_trigger = false;
    let mut trigger_begin_depth = 0usize;
    let mut case_depth = 0usize;
    let mut last_code_is_semi = false;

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
            } else {
                i += 1;
            }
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
        if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }

        if b.is_ascii_whitespace() {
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
        if b == b'\'' {
            in_single = true;
            last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            last_code_is_semi = false;
            i += 1;
            continue;
        }
        if b == b'[' {
            in_bracket = true;
            last_code_is_semi = false;
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let word_start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &sql[word_start..i];
            if trigger_begin_depth == 0 {
                if !saw_create && w.eq_ignore_ascii_case("CREATE") {
                    saw_create = true;
                } else if saw_create && !saw_trigger && w.eq_ignore_ascii_case("TRIGGER") {
                    saw_trigger = true;
                } else if saw_trigger && w.eq_ignore_ascii_case("BEGIN") {
                    trigger_begin_depth = 1;
                }
            } else if w.eq_ignore_ascii_case("CASE") {
                case_depth += 1;
            } else if w.eq_ignore_ascii_case("END") {
                if case_depth > 0 {
                    case_depth -= 1;
                } else {
                    trigger_begin_depth = 0;
                    saw_create = false;
                    saw_trigger = false;
                }
            }
            last_code_is_semi = false;
            continue;
        }

        if b == b';' {
            if trigger_begin_depth == 0 {
                saw_create = false;
                saw_trigger = false;
                case_depth = 0;
                last_code_is_semi = true;
            } else {
                last_code_is_semi = false;
            }
        } else {
            last_code_is_semi = false;
        }
        i += 1;
    }

    !in_single
        && !in_double
        && !in_backtick
        && !in_bracket
        && !in_block_comment
        && trigger_begin_depth == 0
        && last_code_is_semi
}

fn print_result(res: &QueryResult) {
    match res {
        QueryResult::Exec {
            rows_affected,
            last_insert_rowid,
            engine,
            elapsed_us,
        } => {
            println!(
                "Query OK, {rows_affected} row(s) affected, last_insert_rowid={last_insert_rowid} [{} {:.2} ms]",
                engine.as_str(),
                *elapsed_us as f64 / 1000.0
            );
        }
        QueryResult::Rows {
            columns,
            rows,
            engine,
            elapsed_us,
        } => {
            if columns.is_empty() {
                println!("Empty set [{} {:.2} ms]", engine.as_str(), *elapsed_us as f64 / 1000.0);
                return;
            }

            const MAX_COL_WIDTH: usize = 64;
            let header_names: Vec<String> = columns
                .iter()
                .map(|c| truncate_display(&sanitize_cell(&c.name), MAX_COL_WIDTH))
                .collect();
            let mut widths: Vec<usize> = header_names
                .iter()
                .map(|h| display_width(h))
                .collect();
            let str_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| {
                    r.iter()
                        .enumerate()
                        .map(|(i, v)| {
                            let s = truncate_display(&sanitize_cell(&v.to_string()), MAX_COL_WIDTH);
                            let w = display_width(&s);
                            if i < widths.len() && w > widths[i] {
                                widths[i] = w;
                            }
                            s
                        })
                        .collect()
                })
                .collect();

            let sep = format!(
                "+{}+",
                widths
                    .iter()
                    .map(|w| "-".repeat(*w + 2))
                    .collect::<Vec<_>>()
                    .join("+")
            );
            println!("{sep}");
            let header = header_names
                .iter()
                .enumerate()
                .map(|(i, h)| format!(" {} ", pad_right(h, widths[i])))
                .collect::<Vec<_>>()
                .join("|");
            println!("|{header}|");
            println!("{sep}");
            for r in &str_rows {
                let line = widths
                    .iter()
                    .enumerate()
                    .map(|(i, &w)| {
                        let cell = r.get(i).map(|s| s.as_str()).unwrap_or("");
                        format!(" {} ", pad_right(cell, w))
                    })
                    .collect::<Vec<_>>()
                    .join("|");
                println!("|{line}|");
            }
            println!("{sep}");
            println!(
                "{} row(s) in set [{} {:.2} ms]",
                rows.len(),
                engine.as_str(),
                *elapsed_us as f64 / 1000.0
            );
        }
    }
}

fn sanitize_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("    "),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if c.is_control() {
        return 0;
    }
    // Combining diacritical marks
    if (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
    {
        return 0;
    }
    // East Asian Wide / Fullwidth ranges (CJK, Kana, Hangul, Fullwidth symbols/emoji)
    if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3041..=0x33FF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x4E00..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF01..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn truncate_display(s: &str, max_width: usize) -> String {
    if display_width(s) <= max_width {
        return s.to_string();
    }
    let limit = max_width.saturating_sub(3);
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = char_display_width(ch);
        if w + cw > limit {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push_str("...");
    out
}

fn pad_right(s: &str, width: usize) -> String {
    let len = display_width(s);
    if len >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - len))
    }
}
