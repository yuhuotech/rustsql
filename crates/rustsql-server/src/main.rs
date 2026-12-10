use clap::{Parser, Subcommand};
use rustsql_common::Config;
use rustsql_common::auth::hash_password;
use std::path::PathBuf;
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(
    name = "rustsql",
    version,
    about = "RustSQL - Single-binary remote SQLite + Arrow/DataFusion OLAP database server"
)]
struct Cli {
    /// Path to rustsql.toml configuration file
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Override data directory
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Override native protocol listen address (e.g. 0.0.0.0:6330)
    #[arg(long, global = true)]
    native_listen: Option<String>,

    /// Override MySQL protocol listen address (e.g. 0.0.0.0:3307)
    #[arg(long, global = true)]
    mysql_listen: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the RustSQL database server (default)
    Serve,
    /// Generate a secure password hash for rustsql.toml (supports both native and MySQL auth)
    HashPassword { password: String },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if let Some(Commands::HashPassword { password }) = cli.command {
        println!("{}", hash_password(&password));
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut cfg = match &cli.config {
        Some(path) => match Config::from_file(path) {
            Ok(c) => c,
            Err(e) => {
                error!("failed to load config {}: {e}", path.display());
                std::process::exit(1);
            }
        },
        None => Config::default(),
    };

    if let Some(d) = cli.data_dir {
        cfg.server.data_dir = d;
    }
    if let Some(addr) = cli.native_listen {
        cfg.server.native_listen = addr;
    }
    if let Some(addr) = cli.mysql_listen {
        cfg.server.mysql_listen = addr;
    }

    let running = match rustsql_server::start_server(cfg).await {
        Ok(r) => r,
        Err(e) => {
            error!("failed to start RustSQL server: {e}");
            std::process::exit(1);
        }
    };

    info!("RustSQL server started. Press Ctrl+C to shut down gracefully.");
    wait_for_shutdown_signal().await;
    info!("Shutdown signal received; flushing columnar segments and stopping...");
    running.shutdown().await;
    info!("RustSQL server stopped cleanly.");
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
