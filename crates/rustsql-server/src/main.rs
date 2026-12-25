use clap::{Parser, Subcommand};
use rustsql_common::Config;
use rustsql_common::auth::hash_password;
use std::io::Read;
use std::path::PathBuf;
use tracing::{error, info, warn};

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
    HashPassword {
        /// Plaintext password to hash (prefer --stdin to avoid shell history / argv exposure)
        password: Option<String>,
        /// Read password from stdin instead of command-line arguments
        #[arg(long)]
        stdin: bool,
    },
    /// Run read-only SQLite PRAGMA quick_check with built-in RustSQL UDFs and FTS5 tokenizers
    CheckDb {
        /// Path to a SQLite database file (e.g. main.db or security.db)
        path: PathBuf,
    },
}

/// Configure Linux glibc malloc before spawning worker threads to prevent multi-thread arena
/// proliferation and return >=128 KiB transient Arrow/Parquet buffers directly to the kernel.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn configure_allocator(cpus: usize) {
    unsafe extern "C" {
        fn mallopt(param: std::ffi::c_int, value: std::ffi::c_int) -> std::ffi::c_int;
    }
    const M_TRIM_THRESHOLD: std::ffi::c_int = -1;
    const M_MMAP_THRESHOLD: std::ffi::c_int = -3;
    const M_ARENA_MAX: std::ffi::c_int = -8;

    let max_arenas = cpus.clamp(4, 16) as std::ffi::c_int;
    // SAFETY: `mallopt` is called on the main thread before any worker threads start.
    unsafe {
        let _ = mallopt(M_ARENA_MAX, max_arenas);
        let _ = mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        let _ = mallopt(M_TRIM_THRESHOLD, 128 * 1024);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn configure_allocator(_cpus: usize) {}

fn main() {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    configure_allocator(cpus);

    let cli = Cli::parse();

    if let Some(Commands::HashPassword { password, stdin }) = cli.command {
        let raw = if stdin {
            if password.is_some() {
                eprintln!("Error: specify either a positional password or --stdin, not both");
                std::process::exit(1);
            }
            let mut input = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut input) {
                eprintln!("Error: failed to read password from stdin: {e}");
                std::process::exit(1);
            }
            input.trim_end_matches(['\r', '\n']).to_string()
        } else if let Some(pw) = password {
            pw
        } else {
            eprintln!("Error: provide a password argument or pass --stdin");
            std::process::exit(1);
        };
        println!("{}", hash_password(&raw));
        return;
    }

    if let Some(Commands::CheckDb { path }) = cli.command {
        match rustsql_engine::sqlite_util::check_sqlite_db_quick(&path) {
            Ok(()) => {
                println!("ok");
                return;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
    }

    // Bound Tokio's blocking pool (default 512) to prevent thread explosion and per-thread
    // allocator fragmentation under sustained concurrent SQLite/OLAP load.
    let max_blocking = cpus.saturating_mul(5).clamp(24, 64);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(cpus)
        .max_blocking_threads(max_blocking)
        .thread_keep_alive(std::time::Duration::from_secs(30))
        .build()
        .expect("failed to build Tokio runtime");

    rt.block_on(async_main(cli));
}

async fn async_main(cli: Cli) {
    let mut used_default_cfg = false;
    let mut cfg = match &cli.config {
        Some(path) => match Config::from_file(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: failed to load config {}: {e}", path.display());
                std::process::exit(1);
            }
        },
        None => {
            used_default_cfg = true;
            Config::default()
        }
    };

    if let Err(e) = rustsql_server::logging::init_logging(&cfg.logging) {
        eprintln!("Error: failed to initialize logging: {e}");
        std::process::exit(1);
    }

    if used_default_cfg {
        warn!(
            "No --config specified: starting with default development credentials (root/root) bound to 127.0.0.1. Provide a rustsql.toml with hashed passwords before exposing to a network."
        );
    }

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
