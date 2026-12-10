pub mod native;
pub mod tls;

use rustsql_common::{Config, Result, RustSqlError};
use rustsql_engine::DatabaseManager;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tracing::{error, info, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct RunningServer {
    pub native_addr: Option<SocketAddr>,
    pub mysql_addr: Option<SocketAddr>,
    pub mgr: Arc<DatabaseManager>,
    shutdown_tx: watch::Sender<bool>,
    join_handles: Vec<tokio::task::JoinHandle<()>>,
    conn_sem: Arc<Semaphore>,
    max_connections: u32,
}

impl RunningServer {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for h in self.join_handles {
            let _ = h.await;
        }
        // Gracefully wait up to 2s for in-flight connection tasks to drain before closing DBs.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.conn_sem.acquire_many(self.max_connections),
        )
        .await;
        self.mgr.shutdown().await;
    }
}

/// Start the RustSQL server (both native `rustsql://` and MySQL Wire Protocol listeners).
pub async fn start_server(cfg: Config) -> Result<RunningServer> {
    cfg.validate()?;
    let tls_acceptor = tls::build_tls_acceptor(&cfg.tls)?;
    let mgr = DatabaseManager::open(cfg.clone())?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let max_conns = cfg.server.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let next_sid = Arc::new(AtomicU64::new(1));
    let mut join_handles = Vec::new();

    // 1. Native `rustsql://` protocol listener
    let native_addr = if !cfg.server.native_listen.is_empty() {
        let listener = TcpListener::bind(&cfg.server.native_listen)
            .await
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "failed to bind native listener {}: {e}",
                    cfg.server.native_listen
                ))
            })?;
        let local_addr = listener.local_addr()?;
        info!(
            "RustSQL native protocol listening on rustsql://{local_addr} (tls={})",
            tls_acceptor.is_some()
        );

        let mgr_c = Arc::clone(&mgr);
        let sem_c = Arc::clone(&conn_sem);
        let sid_c = Arc::clone(&next_sid);
        let mut rx = shutdown_rx.clone();
        let tls_c = tls_acceptor.clone();

        join_handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let Ok(permit) = sem_c.clone().try_acquire_owned() else {
                                    warn!("max_connections reached, rejecting {peer}");
                                    continue;
                                };
                                let sid = sid_c.fetch_add(1, Ordering::Relaxed);
                                let mgr_conn = Arc::clone(&mgr_c);
                                let tls_conn = tls_c.clone();
                                mgr_conn.inc_connections();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let res = if let Some(acceptor) = tls_conn {
                                        match tokio::time::timeout(
                                            TLS_HANDSHAKE_TIMEOUT,
                                            acceptor.accept(stream),
                                        )
                                        .await
                                        {
                                            Ok(Ok(tls_stream)) => {
                                                native::handle_native_connection(
                                                    tls_stream,
                                                    Arc::clone(&mgr_conn),
                                                    sid,
                                                )
                                                .await
                                            }
                                            Ok(Err(e)) => {
                                                Err(RustSqlError::Io(format!(
                                                    "TLS handshake error: {e}"
                                                )))
                                            }
                                            Err(_) => Err(RustSqlError::Timeout(
                                                "TLS handshake timeout".to_string(),
                                            )),
                                        }
                                    } else {
                                        native::handle_native_connection(
                                            stream,
                                            Arc::clone(&mgr_conn),
                                            sid,
                                        )
                                        .await
                                    };
                                    if let Err(e) = res {
                                        warn!(session_id = sid, %peer, "native connection closed with error: {e}");
                                    }
                                    mgr_conn.dec_connections();
                                });
                            }
                            Err(e) => error!("native accept error: {e}"),
                        }
                    }
                }
            }
        }));
        Some(local_addr)
    } else {
        None
    };

    // 2. MySQL Wire Protocol compatibility listener
    let mysql_addr = if !cfg.server.mysql_listen.is_empty() {
        let listener = TcpListener::bind(&cfg.server.mysql_listen)
            .await
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "failed to bind MySQL listener {}: {e}",
                    cfg.server.mysql_listen
                ))
            })?;
        let local_addr = listener.local_addr()?;
        info!(
            "RustSQL MySQL protocol listening on {local_addr} (tls={})",
            tls_acceptor.is_some()
        );

        let mgr_c = Arc::clone(&mgr);
        let sem_c = Arc::clone(&conn_sem);
        let sid_c = Arc::clone(&next_sid);
        let mut rx = shutdown_rx.clone();
        let tls_c = tls_acceptor.clone();

        join_handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let Ok(permit) = sem_c.clone().try_acquire_owned() else {
                                    warn!("max_connections reached, rejecting mysql {peer}");
                                    continue;
                                };
                                let sid = sid_c.fetch_add(1, Ordering::Relaxed);
                                let mgr_conn = Arc::clone(&mgr_c);
                                let tls_conn = tls_c.clone();
                                mgr_conn.inc_connections();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = rustsql_mysql::handle_mysql_connection_with_tls(
                                        stream,
                                        Arc::clone(&mgr_conn),
                                        sid,
                                        tls_conn,
                                    ).await {
                                        warn!(session_id = sid, %peer, "mysql connection closed with error: {e}");
                                    }
                                    mgr_conn.dec_connections();
                                });
                            }
                            Err(e) => error!("mysql accept error: {e}"),
                        }
                    }
                }
            }
        }));
        Some(local_addr)
    } else {
        None
    };

    Ok(RunningServer {
        native_addr,
        mysql_addr,
        mgr,
        shutdown_tx,
        join_handles,
        conn_sem,
        max_connections: max_conns as u32,
    })
}
