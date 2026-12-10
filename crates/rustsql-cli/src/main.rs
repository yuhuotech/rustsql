use clap::Parser;
use rustsql_client::Client;
use rustsql_common::{QueryParams, QueryResult};
use std::io::{self, BufRead, Write};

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
        match client.query(&sql, QueryParams::None).await {
            Ok(res) => print_result(&res),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    println!(
        "Connected to RustSQL (session={}, db={}). Type SQL ending with ';' or \\q to quit.",
        client.session_id(),
        client.database()
    );

    let stdin = io::stdin();
    let mut buf = String::new();
    let mut stdout = io::stdout();

    loop {
        let prompt = if buf.is_empty() {
            format!("rustsql({})> ", client.database())
        } else {
            "         -> ".to_string()
        };
        print!("{prompt}");
        let _ = stdout.flush();

        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("Read error: {e}");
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
        if buf.trim_end().ends_with(';') {
            let sql = buf.trim().to_string();
            buf.clear();
            let clean = sql.trim_end_matches(';').trim();
            let tokens: Vec<&str> = clean.split_whitespace().collect();
            if tokens.len() == 2 && tokens[0].eq_ignore_ascii_case("USE") {
                let db = tokens[1].trim_matches(['"', '`', '[', ']']);
                match client.use_database(db).await {
                    Ok(()) => println!("Database changed to '{}'.", client.database()),
                    Err(e) => eprintln!("Error: {e}"),
                }
                continue;
            }
            match client.query(&sql, QueryParams::None).await {
                Ok(res) => print_result(&res),
                Err(e) => eprintln!("Error: {e}"),
            }
        }
    }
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

            let mut widths: Vec<usize> = columns
                .iter()
                .map(|c| c.name.chars().count())
                .collect();
            let str_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| {
                    r.iter()
                        .enumerate()
                        .map(|(i, v)| {
                            let s = v.to_string();
                            let w = s.chars().count();
                            if i < widths.len() && w > widths[i] {
                                widths[i] = w.min(64);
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
            let header = columns
                .iter()
                .enumerate()
                .map(|(i, c)| format!(" {} ", pad_right(&c.name, widths[i])))
                .collect::<Vec<_>>()
                .join("|");
            println!("|{header}|");
            println!("{sep}");
            for r in &str_rows {
                let line = r
                    .iter()
                    .enumerate()
                    .map(|(i, s)| format!(" {} ", pad_right(s, widths[i])))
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

fn pad_right(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - len))
    }
}
