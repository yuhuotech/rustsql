pub mod native;
pub mod tls;

use rustsql_common::{Config, Result, RustSqlError};
use rustsql_engine::DatabaseManager;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tracing::{error, info, warn};

pub struct RunningServer {
    pub native_addr: Option<SocketAddr>,
    pub mysql_addr: Option<SocketAddr>,
    pub mgr: Arc<DatabaseManager>,
    shutdown_tx: watch::Sender<bool>,
    join_handles: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for h in self.join_handles {
            let _ = h.await;
        }
        self.mgr.shutdown().await;
    }
}

/// Start the RustSQL server (both native `rustsql://` and MySQL Wire Protocol listeners).
pub async fn start_server(cfg: Config) -> Result<RunningServer> {
    cfg.validate()?;
    let tls_acceptor = tls::build_tls_acceptor(&cfg.tls)?;
    let mgr = DatabaseManager::open(cfg.clone())?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let conn_sem = Arc::new(Semaphore::new(cfg.server.max_connections.max(1)));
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
                                        match acceptor.accept(stream).await {
                                            Ok(tls_stream) => native::handle_native_connection(tls_stream, Arc::clone(&mgr_conn), sid).await,
                                            Err(e) => Err(RustSqlError::Io(format!("TLS handshake error: {e}"))),
                                        }
                                    } else {
                                        native::handle_native_connection(stream, Arc::clone(&mgr_conn), sid).await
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
        info!("RustSQL MySQL protocol listening on {local_addr}");

        let mgr_c = Arc::clone(&mgr);
        let sem_c = Arc::clone(&conn_sem);
        let sid_c = Arc::clone(&next_sid);
        let mut rx = shutdown_rx.clone();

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
                                mgr_conn.inc_connections();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = rustsql_mysql::handle_mysql_connection(
                                        stream,
                                        Arc::clone(&mgr_conn),
                                        sid,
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
    })
}
