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
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let mut client = match Client::connect(&args.dsn).await {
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

            let mut widths: Vec<usize> = columns.iter().map(|c| c.name.len()).collect();
            let str_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| {
                    r.iter()
                        .enumerate()
                        .map(|(i, v)| {
                            let s = v.to_string();
                            if i < widths.len() && s.len() > widths[i] {
                                widths[i] = s.len().min(64);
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
                .map(|(i, c)| format!(" {:<w$} ", c.name, w = widths[i]))
                .collect::<Vec<_>>()
                .join("|");
            println!("|{header}|");
            println!("{sep}");
            for r in &str_rows {
                let line = r
                    .iter()
                    .enumerate()
                    .map(|(i, s)| format!(" {:<w$} ", s, w = widths[i]))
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
