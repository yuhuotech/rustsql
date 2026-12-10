use crate::client::Client;
use crate::transport::build_tls_config_from_ca_pem;
use parking_lot::Mutex as SyncMutex;
use rustls::ClientConfig;
use rustsql_common::{Result, RustSqlError};
use rustsql_proto::Dsn;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Lightweight async connection pool for Rust applications connecting to RustSQL.
pub struct ClientPool {
    dsn: Dsn,
    tls_config: Option<Arc<ClientConfig>>,
    idle: Arc<SyncMutex<VecDeque<Client>>>,
    permits: Arc<Semaphore>,
}

impl ClientPool {
    pub fn new(dsn_str: &str, max_size: usize) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Ok(Self {
            dsn,
            tls_config: None,
            idle: Arc::new(SyncMutex::new(VecDeque::new())),
            permits: Arc::new(Semaphore::new(max_size.max(1))),
        })
    }

    pub fn new_with_tls_config(
        dsn_str: &str,
        max_size: usize,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Ok(Self {
            dsn,
            tls_config: Some(tls_config),
            idle: Arc::new(SyncMutex::new(VecDeque::new())),
            permits: Arc::new(Semaphore::new(max_size.max(1))),
        })
    }

    pub fn new_with_ca_pem(
        dsn_str: &str,
        max_size: usize,
        ca_pem_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let tls_cfg = build_tls_config_from_ca_pem(ca_pem_path)?;
        Self::new_with_tls_config(dsn_str, max_size, tls_cfg)
    }

    pub async fn get(&self) -> Result<PooledClient> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RustSqlError::Internal("pool closed".into()))?;

        let existing = self.idle.lock().pop_front();
        let client = match existing {
            Some(mut c) => {
                let mut reusable = !c.broken
                    && !c.in_flight
                    && c.flush_pending_cleanup().await.is_ok()
                    && c.ping().await.is_ok();
                if reusable
                    && !self.dsn.database.is_empty()
                    && !c.database.eq_ignore_ascii_case(&self.dsn.database)
                {
                    reusable = c.use_database(&self.dsn.database).await.is_ok();
                }
                if reusable {
                    c
                } else {
                    Client::connect_dsn_with_tls(self.dsn.clone(), self.tls_config.clone()).await?
                }
            }
            None => Client::connect_dsn_with_tls(self.dsn.clone(), self.tls_config.clone()).await?,
        };

        Ok(PooledClient {
            client: Some(client),
            idle: Arc::clone(&self.idle),
            _permit: permit,
        })
    }
}

pub struct PooledClient {
    client: Option<Client>,
    idle: Arc<SyncMutex<VecDeque<Client>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl std::ops::Deref for PooledClient {
    type Target = Client;
    fn deref(&self) -> &Self::Target {
        self.client.as_ref().unwrap()
    }
}

impl std::ops::DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client.as_mut().unwrap()
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        if let Some(c) = self.client.take() {
            // Never park broken, cancelled mid-flight, or dirty-transaction connections in the pool;
            // dropping them closes the TCP socket immediately so the server releases any held Writer lock.
            if !c.broken
                && !c.in_flight
                && !c.in_transaction
                && !c.pending_rollback
                && c.pending_savepoint_rollbacks.is_empty()
            {
                self.idle.lock().push_back(c);
            }
        }
    }
}
