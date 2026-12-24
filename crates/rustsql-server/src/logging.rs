//! Three-channel structured logging for RustSQL:
//!
//! - `rustsql.log`: server lifecycle, storage/columnar, and Raft cluster operational logs
//!   (excludes slow queries and client query errors to keep operational logs clean).
//! - `slow.log`: dedicated slow query log for both MySQL and Native protocols (`rustsql::slow_query`).
//! - `error.log`: unified error log combining system runtime `ERROR` events (`source=system`)
//!   and client query/protocol/permission errors (`source=query`).
//!
//! When `logging.dir` is empty (default), logs emit only to stdout so containers, systemd/journald,
//! and local dev setups continue working with zero configuration.

use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use parking_lot::Mutex;
use rustsql_common::{
    LoggingConfig, QUERY_ERROR_LOG_TARGET, Result, RustSqlError, SECURITY_AUDIT_LOG_TARGET,
    SLOW_QUERY_LOG_TARGET,
};
use std::fmt as stdfmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::FilterFn;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

type DateProvider = Arc<dyn Fn() -> NaiveDate + Send + Sync>;

struct RotatingState {
    current_date: NaiveDate,
    file: Option<File>,
}

/// Thread-safe daily rotating file writer keeping the active log at `<dir>/<base_name>`
/// and rotating previous days to `<dir>/<base_name>.YYYY-MM-DD`.
#[derive(Clone)]
pub struct DailyRotatingWriter {
    dir: PathBuf,
    base_name: String,
    retention_days: u32,
    date_provider: DateProvider,
    state: Arc<Mutex<RotatingState>>,
}

impl DailyRotatingWriter {
    pub fn open(dir: &Path, base_name: &str, retention_days: u32) -> Result<Self> {
        Self::open_with_clock(
            dir,
            base_name,
            retention_days,
            Arc::new(|| Local::now().date_naive()),
        )
    }

    fn open_with_clock(
        dir: &Path,
        base_name: &str,
        retention_days: u32,
        date_provider: DateProvider,
    ) -> Result<Self> {
        fs::create_dir_all(dir).map_err(|e| {
            RustSqlError::Io(format!(
                "failed to create log directory '{}': {e}",
                dir.display()
            ))
        })?;
        let today = date_provider();
        let active_path = dir.join(base_name);

        // If an existing active log file belongs to an earlier date, rotate it before appending.
        if let Ok(meta) = fs::metadata(&active_path)
            && meta.len() > 0
            && let Ok(mtime) = meta.modified()
        {
            let mdate = DateTime::<Local>::from(mtime).date_naive();
            if mdate < today {
                rotate_file_to_date(dir, base_name, mdate)?;
            }
        }
        prune_expired_archives(dir, base_name, today, retention_days);

        let file = open_append(&active_path)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            base_name: base_name.to_string(),
            retention_days,
            date_provider,
            state: Arc::new(Mutex::new(RotatingState {
                current_date: today,
                file: Some(file),
            })),
        })
    }

    fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        let mut prune_today: Option<NaiveDate> = None;
        let written = {
            let mut guard = self.state.lock();
            let today = (self.date_provider)();
            let active_path = self.dir.join(&self.base_name);
            if today > guard.current_date {
                let old_date = guard.current_date;
                // Close active handle before rename/remove so Windows file locking never blocks rotation.
                if let Some(mut old_file) = guard.file.take() {
                    let _ = old_file.flush();
                    drop(old_file);
                }
                let rotated = rotate_file_to_date(&self.dir, &self.base_name, old_date).is_ok();
                if rotated {
                    guard.current_date = today;
                    prune_today = Some(today);
                }
                if let Ok(new_file) = open_append(&active_path) {
                    guard.file = Some(new_file);
                }
            }
            if guard.file.is_none() {
                let reopened = open_append(&active_path).map_err(io::Error::other)?;
                guard.file = Some(reopened);
            }
            guard.file.as_mut().unwrap().write(buf)?
        };
        // Perform directory scan & expired archive deletion outside the write lock.
        if let Some(today) = prune_today {
            prune_expired_archives(&self.dir, &self.base_name, today, self.retention_days);
        }
        Ok(written)
    }

    fn flush_file(&self) -> io::Result<()> {
        let mut guard = self.state.lock();
        if let Some(ref mut file) = guard.file {
            file.flush()
        } else {
            Ok(())
        }
    }
}

pub struct RotatingGuard<'a> {
    writer: &'a DailyRotatingWriter,
}

impl io::Write for RotatingGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush_file()
    }
}

impl<'a> MakeWriter<'a> for DailyRotatingWriter {
    type Writer = RotatingGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingGuard { writer: self }
    }
}

fn open_append(path: &Path) -> Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| RustSqlError::Io(format!("failed to open log file '{}': {e}", path.display())))
}

fn rotate_file_to_date(dir: &Path, base_name: &str, date: NaiveDate) -> Result<()> {
    let active = dir.join(base_name);
    if !active.exists() {
        return Ok(());
    }
    let archive = dir.join(format!("{base_name}.{}", date.format("%Y-%m-%d")));
    if archive.exists() {
        // Same-day archive already exists (e.g. multiple restarts): append rather than overwriting.
        let mut src = File::open(&active)?;
        let mut dst = open_append(&archive)?;
        io::copy(&mut src, &mut dst)?;
        let _ = fs::remove_file(&active);
    } else {
        fs::rename(&active, &archive)?;
    }
    Ok(())
}

fn prune_expired_archives(dir: &Path, base_name: &str, today: NaiveDate, retention_days: u32) {
    if retention_days == 0 {
        return;
    }
    let Some(cutoff) = today.checked_sub_days(Days::new(u64::from(retention_days))) else {
        return;
    };
    let prefix = format!("{base_name}.");
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(date_str) = name_str.strip_prefix(&prefix)
            && let Ok(file_date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
            && file_date < cutoff
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Formatter for `error.log` that tags every event with `source=system` or `source=query`
/// so SRE alerting can distinguish server faults from client SQL errors with a single grep.
struct ErrorLogFormat;

impl<S, N> FormatEvent<S, N> for ErrorLogFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> stdfmt::Result {
        let meta = event.metadata();
        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ");
        let is_query = meta.target() == QUERY_ERROR_LOG_TARGET;
        if is_query {
            // Query error events already carry `source = "query"` in their fields.
            write!(writer, "{ts} {:>5} ", meta.level())?;
        } else {
            write!(
                writer,
                "{ts} {:>5} source=system target={} ",
                meta.level(),
                meta.target()
            )?;
        }
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

fn build_env_filter(default_level: &str) -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::try_new(default_level).unwrap_or_else(|_| EnvFilter::new("info"))
    })
}

/// Build the configured tracing subscriber without installing it globally (useful for tests).
pub fn build_subscriber(cfg: &LoggingConfig) -> Result<Box<dyn Subscriber + Send + Sync>> {
    let has_dir = !cfg.dir.as_os_str().is_empty();
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = Vec::new();

    if has_dir {
        let server_writer =
            DailyRotatingWriter::open(&cfg.dir, "rustsql.log", cfg.retention_days)?;
        let slow_writer = DailyRotatingWriter::open(&cfg.dir, "slow.log", cfg.retention_days)?;
        let error_writer = DailyRotatingWriter::open(&cfg.dir, "error.log", cfg.retention_days)?;
        let audit_writer = DailyRotatingWriter::open(&cfg.dir, "audit.log", cfg.retention_days)?;

        // 1. Operational server log (`rustsql.log`): excludes slow queries, query errors & security audit
        let server_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(server_writer)
            .with_filter(FilterFn::new(|meta| {
                meta.target() != SLOW_QUERY_LOG_TARGET
                    && meta.target() != QUERY_ERROR_LOG_TARGET
                    && meta.target() != SECURITY_AUDIT_LOG_TARGET
            }))
            .with_filter(build_env_filter(&cfg.level));
        layers.push(Box::new(server_layer));

        // 2. Dedicated slow query log (`slow.log`)
        let slow_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(false)
            .with_writer(slow_writer)
            .with_filter(FilterFn::new(|meta| {
                meta.target() == SLOW_QUERY_LOG_TARGET
            }));
        layers.push(Box::new(slow_layer));

        // 3. Unified error log (`error.log`): system `ERROR`s (`source=system`) + client query errors (`source=query`)
        let error_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .event_format(ErrorLogFormat)
            .with_writer(error_writer)
            .with_filter(FilterFn::new(|meta| {
                meta.target() == QUERY_ERROR_LOG_TARGET || *meta.level() == Level::ERROR
            }));
        layers.push(Box::new(error_layer));

        // 4. Dedicated security & governance audit log (`audit.log`)
        let audit_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(false)
            .with_writer(audit_writer)
            .with_filter(FilterFn::new(|meta| {
                meta.target() == SECURITY_AUDIT_LOG_TARGET
            }));
        layers.push(Box::new(audit_layer));
    }

    // 4. Stdout mirror (always active when `logging.dir` is empty; optional when `logging.dir` is set)
    if !has_dir || cfg.stdout {
        let stdout_layer = tracing_subscriber::fmt::layer()
            .with_filter(build_env_filter(&cfg.level));
        layers.push(Box::new(stdout_layer));
    }

    Ok(Box::new(Registry::default().with(layers)))
}

/// Initialize the global tracing subscriber according to `[logging]` configuration.
pub fn init_logging(cfg: &LoggingConfig) -> Result<()> {
    let sub = build_subscriber(cfg)?;
    sub.try_init()
        .map_err(|e| RustSqlError::Internal(format!("failed to initialize logging: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use std::sync::atomic::{AtomicI64, Ordering};

    #[test]
    fn three_channel_logging_routes_server_slow_and_error_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = LoggingConfig {
            dir: dir.path().to_path_buf(),
            level: "info".to_string(),
            stdout: false,
            retention_days: 7,
            max_sql_len: 1024,
        };
        let sub = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(sub, || {
            tracing::info!("server booted cleanly");
            tracing::warn!("compaction threshold reached");
            tracing::error!("disk flush failed: EIO");
            tracing::warn!(
                target: SLOW_QUERY_LOG_TARGET,
                protocol = "mysql",
                session_id = 9,
                user = "xiangshu",
                db = "audit",
                engine = "sqlite",
                elapsed_ms = 350,
                elapsed_us = 350_120,
                sql = "SELECT * FROM big_tbl",
                "slow query"
            );
            tracing::error!(
                target: QUERY_ERROR_LOG_TARGET,
                source = "query",
                protocol = "mysql",
                session_id = 9,
                user = "xiangshu",
                db = "audit",
                code = 1146,
                sql = "SELECT * FROM missing_tbl",
                error = "RustSQL error (1): no such table: missing_tbl",
                "query error"
            );
        });

        let server_log = fs::read_to_string(dir.path().join("rustsql.log")).unwrap();
        let slow_log = fs::read_to_string(dir.path().join("slow.log")).unwrap();
        let error_log = fs::read_to_string(dir.path().join("error.log")).unwrap();

        // 1. `rustsql.log` has server lifecycle/warn/error, NO slow query and NO client SQL error
        assert!(server_log.contains("server booted cleanly"));
        assert!(server_log.contains("compaction threshold reached"));
        assert!(server_log.contains("disk flush failed: EIO"));
        assert!(!server_log.contains("SELECT * FROM big_tbl"));
        assert!(!server_log.contains("SELECT * FROM missing_tbl"));

        // 2. `slow.log` has ONLY the slow query with full fields
        assert!(slow_log.contains("SELECT * FROM big_tbl"));
        assert!(slow_log.contains("elapsed_ms=350"));
        assert!(slow_log.contains("protocol=\"mysql\""));
        assert!(!slow_log.contains("server booted cleanly"));
        assert!(!slow_log.contains("disk flush failed"));

        // 3. `error.log` has BOTH system ERROR (tagged `source=system`) and query error (`source=query`)
        assert!(error_log.contains("source=system"));
        assert!(error_log.contains("disk flush failed: EIO"));
        assert!(error_log.contains("source=\"query\"") || error_log.contains("source=query"));
        assert!(error_log.contains("code=1146"));
        assert!(error_log.contains("RustSQL error (1): no such table: missing_tbl"));
        assert!(!error_log.contains("server booted cleanly"));
        assert!(!error_log.contains("SELECT * FROM big_tbl"));
    }

    #[test]
    fn daily_rotation_and_retention_pruning() {
        let dir = tempfile::tempdir().unwrap();
        // Start at 2026-12-10
        let day_offset = Arc::new(AtomicI64::new(0));
        let base_day = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let offset_c = Arc::clone(&day_offset);
        let clock: DateProvider = Arc::new(move || {
            base_day + Duration::days(offset_c.load(Ordering::SeqCst))
        });

        // Pre-create an expired archive (2026-12-01) and a retained archive (2026-12-09)
        fs::write(dir.path().join("slow.log.2026-12-01"), b"ancient\n").unwrap();
        fs::write(dir.path().join("slow.log.2026-12-09"), b"recent\n").unwrap();

        let writer =
            DailyRotatingWriter::open_with_clock(dir.path(), "slow.log", 3, clock).unwrap();
        // Expired file pruned at open, recent retained
        assert!(!dir.path().join("slow.log.2026-12-01").exists());
        assert!(dir.path().join("slow.log.2026-12-09").exists());

        writer.write_bytes(b"day0-line\n").unwrap();
        writer.flush_file().unwrap();

        // Advance clock by 1 day -> triggers rotation of 2026-12-10
        day_offset.store(1, Ordering::SeqCst);
        writer.write_bytes(b"day1-line\n").unwrap();
        writer.flush_file().unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("slow.log.2026-12-10")).unwrap(),
            "day0-line\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("slow.log")).unwrap(),
            "day1-line\n"
        );

        // Advance to day +4 (2026-12-14): cutoff = 2026-12-11, so 12-09 and 12-10 are pruned while 12-11 stays
        day_offset.store(4, Ordering::SeqCst);
        writer.write_bytes(b"day4-line\n").unwrap();
        assert!(!dir.path().join("slow.log.2026-12-09").exists());
        assert!(!dir.path().join("slow.log.2026-12-10").exists());
        assert!(dir.path().join("slow.log.2026-12-11").exists());
    }

    #[test]
    fn stdout_only_mode_builds_cleanly_when_dir_empty() {
        let cfg = LoggingConfig::default();
        assert!(cfg.dir.as_os_str().is_empty());
        let sub = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(sub, || {
            tracing::info!("stdout only ok");
        });
    }

    #[test]
    fn same_day_archive_appends_and_zero_retention_keeps_archives() {
        let dir = tempfile::tempdir().unwrap();
        let d0 = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        // Existing archive for 2026-12-10 + active file rotated into same date -> appends, never truncates
        fs::write(dir.path().join("rustsql.log.2026-12-10"), b"first\n").unwrap();
        fs::write(dir.path().join("rustsql.log"), b"second\n").unwrap();
        rotate_file_to_date(dir.path(), "rustsql.log", d0).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("rustsql.log.2026-12-10")).unwrap(),
            "first\nsecond\n"
        );
        // retention_days = 0 keeps ancient archives intact
        let ancient = dir.path().join("rustsql.log.2020-01-01");
        fs::write(&ancient, b"keep\n").unwrap();
        prune_expired_archives(dir.path(), "rustsql.log", d0, 0);
        assert!(ancient.exists());
        // With dir + stdout = true builds cleanly
        let cfg = LoggingConfig {
            dir: dir.path().to_path_buf(),
            level: "info".to_string(),
            stdout: true,
            retention_days: 0,
            max_sql_len: 512,
        };
        let sub = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(sub, || {
            tracing::info!("dir plus stdout ok");
        });
    }

    #[test]
    fn extreme_retention_days_does_not_panic_and_keeps_archives() {
        let dir = tempfile::tempdir().unwrap();
        let d0 = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let archive = dir.path().join("rustsql.log.2026-12-01");
        fs::write(&archive, b"keep-me\n").unwrap();
        prune_expired_archives(dir.path(), "rustsql.log", d0, u32::MAX);
        assert!(archive.exists());
    }

    #[test]
    fn four_channel_logging_routes_security_audit_to_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = LoggingConfig {
            dir: dir.path().to_path_buf(),
            level: "info".to_string(),
            stdout: false,
            retention_days: 7,
            max_sql_len: 1024,
        };
        let sub = build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(sub, || {
            tracing::info!("regular server info");
            tracing::info!(
                target: SECURITY_AUDIT_LOG_TARGET,
                event_type = "ACCESS_DENIED",
                protocol = "mysql",
                auth_user = "api_gw",
                effective_user = "emp_d1",
                db = "default",
                target = "dwd_orders",
                status = "DENY",
                detail = "column 'cost_amt' is denied",
                "security audit"
            );
        });

        let server_log = fs::read_to_string(dir.path().join("rustsql.log")).unwrap();
        let slow_log = fs::read_to_string(dir.path().join("slow.log")).unwrap();
        let error_log = fs::read_to_string(dir.path().join("error.log")).unwrap();
        let audit_log = fs::read_to_string(dir.path().join("audit.log")).unwrap();

        assert!(server_log.contains("regular server info"));
        assert!(!server_log.contains("ACCESS_DENIED"));
        assert!(!slow_log.contains("ACCESS_DENIED"));
        assert!(!error_log.contains("ACCESS_DENIED"));

        assert!(audit_log.contains("ACCESS_DENIED"));
        assert!(audit_log.contains("effective_user=\"emp_d1\""));
        assert!(audit_log.contains("column 'cost_amt' is denied"));
        assert!(!audit_log.contains("regular server info"));
    }
}
