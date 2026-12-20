pub mod logging;
pub mod native;
pub mod tls;

use rustsql_cluster::ClusterCoordinator;
use rustsql_common::{Config, Result, RustSqlError};
use rustsql_engine::{DatabaseManager, QueryBackend, StandaloneBackend};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tracing::{error, info, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// RAII guard ensuring `active_connections` is always decremented even on task panic or abort.
struct ConnCountGuard {
    mgr: Arc<DatabaseManager>,
}

impl ConnCountGuard {
    fn new(mgr: Arc<DatabaseManager>) -> Self {
        mgr.inc_connections();
        Self { mgr }
    }
}

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        self.mgr.dec_connections();
    }
}

pub struct RunningServer {
    pub native_addr: Option<SocketAddr>,
    pub mysql_addr: Option<SocketAddr>,
    pub cluster_addr: Option<SocketAddr>,
    pub mgr: Arc<DatabaseManager>,
    pub backend: Arc<dyn QueryBackend>,
    pub cluster: Option<Arc<ClusterCoordinator>>,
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
        self.backend.shutdown().await;
    }
}

/// Start the RustSQL server (native `rustsql://`, MySQL Wire Protocol, and optional OpenRaft cluster).
pub async fn start_server(cfg: Config) -> Result<RunningServer> {
    cfg.validate()?;
    let cfg = cfg.effective_runtime_config();
    let tls_acceptor = tls::build_tls_acceptor(&cfg.tls)?;

    // Bind protocol listeners BEFORE opening DB threads or starting OpenRaft so bind errors
    // fail fast without leaking writer threads or the internal cluster RPC port.
    let native_listener = if !cfg.server.native_listen.is_empty() {
        let listener = TcpListener::bind(&cfg.server.native_listen)
            .await
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "failed to bind native listener {}: {e}",
                    cfg.server.native_listen
                ))
            })?;
        let local_addr = listener.local_addr()?;
        Some((listener, local_addr))
    } else {
        None
    };

    let mysql_listener = if !cfg.server.mysql_listen.is_empty() {
        let listener = TcpListener::bind(&cfg.server.mysql_listen)
            .await
            .map_err(|e| {
                RustSqlError::Io(format!(
                    "failed to bind MySQL listener {}: {e}",
                    cfg.server.mysql_listen
                ))
            })?;
        let local_addr = listener.local_addr()?;
        Some((listener, local_addr))
    } else {
        None
    };

    let mgr = DatabaseManager::open(cfg.clone())?;

    let (backend, cluster, cluster_addr): (
        Arc<dyn QueryBackend>,
        Option<Arc<ClusterCoordinator>>,
        Option<SocketAddr>,
    ) = if cfg.cluster.enabled {
        let coord = match ClusterCoordinator::start(Arc::clone(&mgr), &cfg).await {
            Ok(c) => c,
            Err(e) => {
                mgr.shutdown().await;
                return Err(e);
            }
        };
        let addr = coord.cluster_addr();
        (
            Arc::clone(&coord) as Arc<dyn QueryBackend>,
            Some(coord),
            Some(addr),
        )
    } else {
        (StandaloneBackend::new(Arc::clone(&mgr)), None, None)
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let max_conns = cfg.server.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let next_sid = Arc::new(AtomicU64::new(1));
    let mut join_handles = Vec::new();

    // 1. Native `rustsql://` protocol listener
    let native_addr = if let Some((listener, local_addr)) = native_listener {
        info!(
            "RustSQL native protocol listening on rustsql://{local_addr} (tls={})",
            tls_acceptor.is_some()
        );

        let mgr_c = Arc::clone(&mgr);
        let backend_c = Arc::clone(&backend);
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
                                let backend_conn = Arc::clone(&backend_c);
                                let tls_conn = tls_c.clone();
                                let conn_guard = ConnCountGuard::new(Arc::clone(&mgr_conn));
                                let conn_shutdown = rx.clone();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _conn_guard = conn_guard;
                                    let mut conn_shutdown = conn_shutdown;
                                    let res = if let Some(acceptor) = tls_conn {
                                        let tls_fut = tokio::time::timeout(
                                            TLS_HANDSHAKE_TIMEOUT,
                                            acceptor.accept(stream),
                                        );
                                        let accepted = tokio::select! {
                                            biased;
                                            _ = async {
                                                if *conn_shutdown.borrow() {
                                                    return;
                                                }
                                                while conn_shutdown.changed().await.is_ok() {
                                                    if *conn_shutdown.borrow() {
                                                        return;
                                                    }
                                                }
                                            } => None,
                                            r = tls_fut => Some(r),
                                        };
                                        match accepted {
                                            None => Ok(()),
                                            Some(Ok(Ok(tls_stream))) => {
                                                native::handle_native_connection_with_backend(
                                                    tls_stream,
                                                    Arc::clone(&backend_conn),
                                                    sid,
                                                    conn_shutdown,
                                                )
                                                .await
                                            }
                                            Some(Ok(Err(e))) => Err(RustSqlError::Io(format!(
                                                "TLS handshake error: {e}"
                                            ))),
                                            Some(Err(_)) => Err(RustSqlError::Timeout(
                                                "TLS handshake timeout".to_string(),
                                            )),
                                        }
                                    } else {
                                        native::handle_native_connection_with_backend(
                                            stream,
                                            Arc::clone(&backend_conn),
                                            sid,
                                            conn_shutdown,
                                        )
                                        .await
                                    };
                                    if let Err(e) = res {
                                        warn!(session_id = sid, %peer, "native connection closed with error: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                error!("native accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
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
    let mysql_addr = if let Some((listener, local_addr)) = mysql_listener {
        info!(
            "RustSQL MySQL protocol listening on {local_addr} (tls={})",
            tls_acceptor.is_some()
        );

        let mgr_c = Arc::clone(&mgr);
        let backend_c = Arc::clone(&backend);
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
                                let backend_conn = Arc::clone(&backend_c);
                                let tls_conn = tls_c.clone();
                                let conn_guard = ConnCountGuard::new(Arc::clone(&mgr_conn));
                                let conn_shutdown = rx.clone();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _conn_guard = conn_guard;
                                    if let Err(e) = rustsql_mysql::handle_mysql_connection_with_backend(
                                        stream,
                                        Arc::clone(&backend_conn),
                                        sid,
                                        tls_conn,
                                        conn_shutdown,
                                    ).await {
                                        warn!(session_id = sid, %peer, "mysql connection closed with error: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                error!("mysql accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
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
        cluster_addr,
        mgr,
        backend,
        cluster,
        shutdown_tx,
        join_handles,
        conn_sem,
        max_connections: max_conns as u32,
    })
}
