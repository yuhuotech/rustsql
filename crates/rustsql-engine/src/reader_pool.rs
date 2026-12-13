use crate::sqlite_util::{execute_on_conn, open_sqlite_conn};
use flume::{Receiver, Sender};
use rusqlite::Connection;
use rustsql_common::{ColumnMeta, QueryParams, QueryResult, Result, RustSqlError, SqliteConfig};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_CONCURRENT_DUMPS: usize = 2;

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

/// RAII guard that guarantees a checked-out SQLite connection is always returned to `ReaderPool`,
/// even if a blocking task panics.
struct PooledConn {
    conn: Option<Connection>,
    return_tx: Sender<Connection>,
}

impl PooledConn {
    fn new(conn: Connection, return_tx: Sender<Connection>) -> Self {
        Self {
            conn: Some(conn),
            return_tx,
        }
    }

    fn as_ref(&self) -> &Connection {
        self.conn.as_ref().expect("pooled connection present")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = self.return_tx.send(conn);
        }
    }
}

/// Pool of read-only WAL SQLite connections for ultra-fast point lookups & 100% dialect fallback.
pub struct ReaderPool {
    tx: Sender<Connection>,
    rx: Receiver<Connection>,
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
        let size = cfg.read_pool_size.max(1);
        let (tx, rx) = flume::bounded(size);
        for _ in 0..size {
            let conn = open_sqlite_conn(db_path, cfg, true)?;
            tx.send(conn)
                .map_err(|_| RustSqlError::Internal("reader pool init failed".to_string()))?;
        }
        let dump_tmp_dir = db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".tmp");
        ensure_private_dir(&dump_tmp_dir)?;
        Ok(Arc::new(Self {
            tx,
            rx,
            dump_tmp_dir,
            dump_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DUMPS)),
        }))
    }

    pub async fn query(self: &Arc<Self>, sql: String, params: QueryParams) -> Result<QueryResult> {
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());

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
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());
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

        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());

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
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());
        let tmp_dir = self.dump_tmp_dir.clone();

        let file = tokio::task::spawn_blocking(move || dump_conn_to_tempfile(guard.as_ref(), &tmp_dir))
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
