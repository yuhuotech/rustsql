use crate::sqlite_util::{execute_on_conn, open_sqlite_conn};
use parking_lot::Mutex;
use rusqlite::Connection;
use rustsql_common::{ColumnMeta, QueryParams, QueryResult, Result, RustSqlError, SqliteConfig};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_CONCURRENT_DUMPS: usize = 2;

/// Default idle duration before excess read-only SQLite connections are closed and the
/// single retained warm connection runs `PRAGMA shrink_memory` to release `RssAnon` pages.
pub const DEFAULT_READER_IDLE_TTL: Duration = Duration::from_secs(60);

/// RAII handle to a consistent SQLite binary snapshot stored in a private `0600` temp file.
/// Dropping this handle automatically deletes the snapshot (and any SQLite sidecar files)
/// and releases the dump concurrency permit.
pub struct TempDumpFile {
    file: tempfile::NamedTempFile,
    _permit: OwnedSemaphorePermit,
}

impl TempDumpFile {
    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

impl Drop for TempDumpFile {
    fn drop(&mut self) {
        let p = self.file.path();
        let _ = std::fs::remove_file(format!("{}-wal", p.display()));
        let _ = std::fs::remove_file(format!("{}-shm", p.display()));
    }
}

struct IdleConn {
    conn: Connection,
    last_used: Instant,
    shrunk: bool,
}

/// RAII guard that guarantees a checked-out SQLite connection is always returned to `ReaderPool`
/// BEFORE its concurrency permit is released, even if a blocking task panics.
struct PooledConn {
    conn: Option<Connection>,
    pool: Arc<ReaderPool>,
    _permit: OwnedSemaphorePermit,
}

impl PooledConn {
    fn new(conn: Connection, pool: Arc<ReaderPool>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            conn: Some(conn),
            pool,
            _permit: permit,
        }
    }

    fn as_ref(&self) -> &Connection {
        self.conn.as_ref().expect("pooled connection present")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.idle.lock().push(IdleConn {
                conn,
                last_used: Instant::now(),
                shrunk: false,
            });
        }
    }
}

/// Lazy LIFO pool of read-only WAL SQLite connections bounded by `read_pool_size`.
///
/// Opens 1 warm connection at startup (validating DB access immediately) and spawns extra
/// connections only under concurrent load, reusing the most-recently-used connection first
/// so low-concurrency workloads do not duplicate private SQLite page caches across all slots.
pub struct ReaderPool {
    db_path: PathBuf,
    cfg: SqliteConfig,
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<IdleConn>>,
    dump_tmp_dir: PathBuf,
    dump_sem: Arc<Semaphore>,
}

fn is_pragma_sql(sql: &str) -> bool {
    let trimmed = crate::sqlite_util::strip_leading_comments(sql).trim_start();
    trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("PRAGMA"))
}

impl ReaderPool {
    pub fn open(db_path: &Path, cfg: &SqliteConfig) -> Result<Arc<Self>> {
        let max_size = cfg.read_pool_size.max(1);
        let initial_conn = open_sqlite_conn(db_path, cfg, true)?;
        let mut idle = Vec::with_capacity(max_size);
        idle.push(IdleConn {
            conn: initial_conn,
            last_used: Instant::now(),
            shrunk: false,
        });
        let dump_tmp_dir = db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".tmp");
        ensure_private_dir(&dump_tmp_dir)?;
        Ok(Arc::new(Self {
            db_path: db_path.to_path_buf(),
            cfg: cfg.clone(),
            permits: Arc::new(Semaphore::new(max_size)),
            idle: Mutex::new(idle),
            dump_tmp_dir,
            dump_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DUMPS)),
        }))
    }

    async fn checkout(self: &Arc<Self>) -> Result<PooledConn> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;

        if let Some(entry) = self.idle.lock().pop() {
            return Ok(PooledConn::new(entry.conn, Arc::clone(self), permit));
        }

        let db_path = self.db_path.clone();
        let cfg = self.cfg.clone();
        let conn = tokio::task::spawn_blocking(move || open_sqlite_conn(&db_path, &cfg, true))
            .await
            .map_err(|e| RustSqlError::Internal(format!("reader open task join error: {e}")))??;

        Ok(PooledConn::new(conn, Arc::clone(self), permit))
    }

    /// Number of currently idle open SQLite connections in this pool.
    pub fn idle_count(&self) -> usize {
        self.idle.lock().len()
    }

    /// Close excess idle reader connections (> 1) past `idle_ttl` and shrink the page cache of
    /// the remaining warm connection once after `idle_ttl`. Returns `true` if any memory was
    /// reclaimed (callers may follow up with allocator trimming).
    pub fn reap_idle_connections(&self, idle_ttl: Duration) -> bool {
        let now = Instant::now();
        let mut to_close: Vec<Connection> = Vec::new();
        let mut to_shrink: Option<(IdleConn, OwnedSemaphorePermit)> = None;

        {
            let mut idle = self.idle.lock();
            // LIFO stack invariant: front entries are the oldest (`last_used`).
            while idle.len() > 1 && now.saturating_duration_since(idle[0].last_used) >= idle_ttl {
                to_close.push(idle.remove(0).conn);
            }
            if idle.len() == 1
                && !idle[0].shrunk
                && now.saturating_duration_since(idle[0].last_used) >= idle_ttl
                && let Ok(permit) = self.permits.clone().try_acquire_owned()
            {
                let entry = idle.pop().expect("idle has 1 element");
                to_shrink = Some((entry, permit));
            }
        }

        let mut reclaimed = !to_close.is_empty();
        drop(to_close);

        if let Some((mut entry, permit)) = to_shrink {
            let _ = entry.conn.execute_batch("PRAGMA shrink_memory;");
            entry.shrunk = true;
            // Insert at index 0 to preserve oldest-first / LIFO ordering if newer connections
            // were returned while shrinking.
            self.idle.lock().insert(0, entry);
            drop(permit);
            reclaimed = true;
        }
        reclaimed
    }

    pub async fn query(self: &Arc<Self>, sql: String, params: QueryParams) -> Result<QueryResult> {
        let guard = self.checkout().await?;

        tokio::task::spawn_blocking(move || {
            // SQLite compiles introspection PRAGMAs (index_list, foreign_key_list, etc.)
            // against the connection's cached in-memory schema without checking the WAL
            // schema_cookie first; probe sqlite_master to trigger a reload after Writer DDL.
            if is_pragma_sql(&sql) {
                let _ = guard
                    .as_ref()
                    .execute_batch("SELECT 1 FROM sqlite_master LIMIT 0");
            }
            execute_on_conn(guard.as_ref(), &sql, &params)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("reader task join error: {e}")))?
    }

    /// Execute a read-only closure directly against a checked-out pooled SQLite connection.
    pub async fn with_conn<T, F>(self: &Arc<Self>, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let guard = self.checkout().await?;
        tokio::task::spawn_blocking(move || f(guard.as_ref()))
            .await
            .map_err(|e| RustSqlError::Internal(format!("reader task join error: {e}")))?
    }

    pub async fn prepare_param_count(self: &Arc<Self>, sql: String) -> Result<u32> {
        let (param_count, _) = self.prepare_stmt_info(sql).await?;
        Ok(param_count)
    }

    /// Inspect prepared statement parameter count and result column metadata on a read-only SQLite connection.
    /// Mutating single-statement `PRAGMA`s are validated on an isolated ephemeral `:memory:` connection
    /// so they neither fail the reader authorizer nor mutate pooled connections during `PREPARE`.
    pub async fn prepare_stmt_info(
        self: &Arc<Self>,
        sql: String,
    ) -> Result<(u32, Vec<ColumnMeta>)> {
        let is_pragma = is_pragma_sql(&sql);
        let is_write_pragma = !crate::sqlite_util::has_multiple_statements(&sql)
            && is_pragma
            && !matches!(
                crate::router::classify_sql_access(&sql),
                crate::router::SqlAccess::ReadOnly
            );
        if is_write_pragma {
            return tokio::task::spawn_blocking(move || {
                let mut mem = rusqlite::Connection::open_in_memory()
                    .map_err(crate::sqlite_util::map_sqlite_err)?;
                crate::mysql_udfs::register_mysql_compat_functions(&mem)?;
                crate::vector_udfs::register_vector_functions(&mem)?;
                crate::fts_zh::register_fts5_zh_tokenizer(&mem)?;
                crate::sqlite_util::harden_sqlite_conn(&mut mem, false)?;
                let stmt = mem
                    .prepare(&sql)
                    .map_err(crate::sqlite_util::map_sqlite_err)?;
                let param_count = stmt.parameter_count() as u32;
                let cols = stmt
                    .columns()
                    .map(|c| {
                        ColumnMeta::new(
                            c.name().to_string(),
                            c.decl_type().unwrap_or("").to_string(),
                        )
                    })
                    .collect();
                Ok((param_count, cols))
            })
            .await
            .map_err(|e| RustSqlError::Internal(format!("prepare task join error: {e}")))?;
        }

        let guard = self.checkout().await?;

        tokio::task::spawn_blocking(move || {
            if is_pragma {
                let _ = guard
                    .as_ref()
                    .execute_batch("SELECT 1 FROM sqlite_master LIMIT 0");
            }
            let stmt = guard
                .as_ref()
                .prepare(&sql)
                .map_err(crate::sqlite_util::map_sqlite_err)?;
            let param_count = stmt.parameter_count() as u32;
            let cols = stmt
                .columns()
                .map(|c| {
                    ColumnMeta::new(
                        c.name().to_string(),
                        c.decl_type().unwrap_or("").to_string(),
                    )
                })
                .collect();
            Ok((param_count, cols))
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("prepare task join error: {e}")))?
    }

    /// Create a consistent SQLite binary database snapshot in a private `0600` temp file under
    /// `<db_dir>/.tmp` (bounded concurrency) for low-memory streaming over `DumpDb`.
    pub async fn dump_sqlite_to_tempfile(self: &Arc<Self>) -> Result<TempDumpFile> {
        let permit = self
            .dump_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RustSqlError::Internal("dump semaphore closed".to_string()))?;
        let guard = self.checkout().await?;
        let tmp_dir = self.dump_tmp_dir.clone();

        let file =
            tokio::task::spawn_blocking(move || dump_conn_to_tempfile(guard.as_ref(), &tmp_dir))
                .await
                .map_err(|e| RustSqlError::Internal(format!("dump task join error: {e}")))??;
        Ok(TempDumpFile {
            file,
            _permit: permit,
        })
    }

    /// Create a consistent SQLite binary database snapshot in memory (retained for internal callers/tests).
    pub async fn dump_sqlite_bytes(self: &Arc<Self>) -> Result<Vec<u8>> {
        let tmp = self.dump_sqlite_to_tempfile().await?;
        let path = tmp.path().to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(&path))
            .await
            .map_err(|e| RustSqlError::Internal(format!("dump read task error: {e}")))??;
        drop(tmp);
        Ok(bytes)
    }
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn dump_conn_to_tempfile(conn: &Connection, tmp_dir: &Path) -> Result<tempfile::NamedTempFile> {
    ensure_private_dir(tmp_dir)?;
    let tmp = tempfile::Builder::new()
        .prefix("rustsql_dump_")
        .suffix(".db")
        .tempfile_in(tmp_dir)?;
    let tmp_path = tmp.path().to_path_buf();
    let res = backup_to_temp_file(conn, &tmp_path);
    let _ = std::fs::remove_file(format!("{}-wal", tmp_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp_path.display()));
    res?;
    Ok(tmp)
}

fn backup_to_temp_file(conn: &Connection, tmp_path: &Path) -> Result<()> {
    let mut dst = Connection::open(tmp_path).map_err(crate::sqlite_util::map_sqlite_err)?;
    {
        let backup = rusqlite::backup::Backup::new(conn, &mut dst)
            .map_err(crate::sqlite_util::map_sqlite_err)?;
        backup
            .run_to_completion(256, std::time::Duration::from_millis(0), None)
            .map_err(crate::sqlite_util::map_sqlite_err)?;
    }
    // Switch snapshot header from WAL (2,2) to standard DELETE mode (1,1)
    // so sqlite3_deserialize() into :memory: works without sidecar files.
    let _: String = dst
        .query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))
        .map_err(crate::sqlite_util::map_sqlite_err)?;
    drop(dst);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    #[tokio::test]
    async fn lazy_lifo_expansion_concurrency_bound_and_idle_reaping() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("main.db");
        let cfg = SqliteConfig {
            read_pool_size: 4,
            ..SqliteConfig::default()
        };

        // Create database with WAL mode and seed table.
        {
            let conn = open_sqlite_conn(&db_path, &cfg, false).unwrap();
            conn.execute_batch(
                "CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT);
                 INSERT INTO kv VALUES (1, 'alpha'), (2, 'beta');",
            )
            .unwrap();
        }

        // Fail-fast check on nonexistent directory.
        let bad_path = dir.path().join("no_such_dir").join("main.db");
        assert!(ReaderPool::open(&bad_path, &cfg).is_err());

        let pool = ReaderPool::open(&db_path, &cfg).unwrap();
        // Starts with exactly 1 warm connection instead of eagerly opening all 4.
        assert_eq!(pool.idle_count(), 1);

        // Sequential queries reuse the single LIFO connection without opening extras.
        for _ in 0..8 {
            let res = pool
                .query("SELECT COUNT(*) FROM kv".into(), QueryParams::None)
                .await
                .unwrap();
            match res {
                QueryResult::Rows { rows, .. } => {
                    assert_eq!(rows[0][0], rustsql_common::SqlValue::Integer(2));
                }
                other => panic!("expected rows, got {other:?}"),
            }
        }
        assert_eq!(pool.idle_count(), 1);

        // True concurrent load lazily expands up to 3 connections.
        let barrier = Arc::new(Barrier::new(3));
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let p = Arc::clone(&pool);
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let guard = p.checkout().await.unwrap();
                b.wait().await;
                let cnt: i64 = guard
                    .as_ref()
                    .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(cnt, 2);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(pool.idle_count(), 3);

        // Over-subscribed concurrency (6 tasks on pool size 4) strictly obeys read_pool_size.
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut burst = Vec::new();
        for _ in 0..6 {
            let p = Arc::clone(&pool);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            burst.push(tokio::spawn(async move {
                p.with_conn(move |conn| {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(15));
                    let v: i64 = conn
                        .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
                        .map_err(crate::sqlite_util::map_sqlite_err)?;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(v)
                })
                .await
            }));
        }
        for t in burst {
            assert_eq!(t.await.unwrap().unwrap(), 2);
        }
        assert!(peak.load(Ordering::SeqCst) <= 4);
        assert_eq!(pool.idle_count(), 4);

        // Before TTL expires, reaping is a no-op.
        assert!(!pool.reap_idle_connections(Duration::from_secs(3600)));
        assert_eq!(pool.idle_count(), 4);

        // After TTL expires, reaping closes 3 excess connections and shrinks the remaining 1.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(pool.reap_idle_connections(Duration::from_millis(10)));
        assert_eq!(pool.idle_count(), 1);

        // Immediate second reap is an O(1) no-op (warm conn already shrunk).
        assert!(!pool.reap_idle_connections(Duration::from_millis(10)));
        assert_eq!(pool.idle_count(), 1);

        // Running a query resets `shrunk`, so after idling again it shrinks once more.
        let _ = pool
            .query("SELECT k FROM kv ORDER BY k LIMIT 1".into(), QueryParams::None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(pool.reap_idle_connections(Duration::from_millis(10)));
        assert_eq!(pool.idle_count(), 1);

        // Prepare introspection (read SELECT, read PRAGMA, write PRAGMA on isolated :memory:)
        assert_eq!(
            pool.prepare_param_count("SELECT v FROM kv WHERE k = ?".into())
                .await
                .unwrap(),
            1
        );
        let (p_cnt, cols) = pool
            .prepare_stmt_info("PRAGMA table_info(kv)".into())
            .await
            .unwrap();
        assert_eq!(p_cnt, 0);
        assert!(!cols.is_empty());
        let (wp_cnt, _) = pool
            .prepare_stmt_info("PRAGMA foreign_keys = ON".into())
            .await
            .unwrap();
        assert_eq!(wp_cnt, 0);

        // Read PRAGMA query path reloads schema cleanly
        let pragma_res = pool
            .query("PRAGMA table_info(kv)".into(), QueryParams::None)
            .await
            .unwrap();
        match pragma_res {
            QueryResult::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected pragma rows, got {other:?}"),
        }

        // Snapshot dump to tempfile and bytes (verifies TempDumpFile Drop cleanup too)
        let dump_bytes = pool.dump_sqlite_bytes().await.unwrap();
        assert!(dump_bytes.starts_with(b"SQLite format 3\0"));
        let tmp = pool.dump_sqlite_to_tempfile().await.unwrap();
        let tmp_path = tmp.path().to_path_buf();
        assert!(tmp_path.exists());
        drop(tmp);
        assert!(!tmp_path.exists());
    }
}
