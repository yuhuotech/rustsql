use crate::sqlite_util::{execute_on_conn, open_sqlite_conn};
use flume::{Receiver, Sender};
use rusqlite::Connection;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError, SqliteConfig};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static DUMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
        Ok(Arc::new(Self { tx, rx }))
    }

    pub async fn query(self: &Arc<Self>, sql: String, params: QueryParams) -> Result<QueryResult> {
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());

        tokio::task::spawn_blocking(move || execute_on_conn(guard.as_ref(), &sql, &params))
            .await
            .map_err(|e| RustSqlError::Internal(format!("reader task join error: {e}")))?
    }

    pub async fn prepare_param_count(self: &Arc<Self>, sql: String) -> Result<u32> {
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());

        tokio::task::spawn_blocking(move || {
            guard
                .as_ref()
                .prepare(&sql)
                .map(|stmt| stmt.parameter_count() as u32)
                .map_err(crate::sqlite_util::map_sqlite_err)
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("prepare task join error: {e}")))?
    }

    /// Create a consistent SQLite binary database snapshot using the SQLite Online Backup API.
    pub async fn dump_sqlite_bytes(self: &Arc<Self>) -> Result<Vec<u8>> {
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let guard = PooledConn::new(conn, self.tx.clone());

        tokio::task::spawn_blocking(move || dump_conn_to_bytes(guard.as_ref()))
            .await
            .map_err(|e| RustSqlError::Internal(format!("dump task join error: {e}")))?
    }
}

fn dump_conn_to_bytes(conn: &Connection) -> Result<Vec<u8>> {
    let seq = DUMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "rustsql_dump_{}_{}.db",
        std::process::id(),
        seq
    ));
    let dump_res = backup_to_temp_file(conn, &tmp_path);
    let _ = std::fs::remove_file(&tmp_path);
    let _ = std::fs::remove_file(format!("{}-wal", tmp_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp_path.display()));
    dump_res
}

fn backup_to_temp_file(conn: &Connection, tmp_path: &Path) -> Result<Vec<u8>> {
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
    let bytes = std::fs::read(tmp_path)?;
    Ok(bytes)
}
