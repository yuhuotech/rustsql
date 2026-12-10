use crate::sqlite_util::{execute_on_conn, open_sqlite_conn};
use flume::{Receiver, Sender};
use rusqlite::Connection;
use rustsql_common::{QueryParams, QueryResult, Result, RustSqlError, SqliteConfig};
use std::path::Path;
use std::sync::Arc;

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
        let return_tx = self.tx.clone();

        tokio::task::spawn_blocking(move || {
            let res = execute_on_conn(&conn, &sql, &params);
            let _ = return_tx.send(conn);
            res
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("reader task join error: {e}")))?
    }

    pub async fn prepare_param_count(self: &Arc<Self>, sql: String) -> Result<u32> {
        let conn = self
            .rx
            .recv_async()
            .await
            .map_err(|_| RustSqlError::Internal("reader pool closed".to_string()))?;
        let return_tx = self.tx.clone();

        tokio::task::spawn_blocking(move || {
            let res = conn
                .prepare(&sql)
                .map(|stmt| stmt.parameter_count() as u32)
                .map_err(crate::sqlite_util::map_sqlite_err);
            let _ = return_tx.send(conn);
            res
        })
        .await
        .map_err(|e| RustSqlError::Internal(format!("prepare task join error: {e}")))?
    }
}
