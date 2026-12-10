use rustsql_common::auth::compute_native_auth_mac;
use rustsql_common::{
    ColumnMeta, EngineHint, QueryParams, QueryResult, Result, RustSqlError, SqlValue,
};
use rustsql_proto::{
    CAP_ZSTD, Dsn, Message, PROTO_VERSION, RowChunkData, TlsMode, read_message, write_message,
};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

/// Official async Rust client for RustSQL (`rustsql://user:pass@host:6330/db`).
pub struct Client {
    stream: TcpStream,
    dsn: Dsn,
    session_id: u64,
    database: String,
    allow_zstd: bool,
}

impl Client {
    pub async fn connect(dsn_str: &str) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Self::connect_dsn(dsn).await
    }

    pub async fn connect_dsn(dsn: Dsn) -> Result<Self> {
        if dsn.tls == TlsMode::Require {
            return Err(RustSqlError::Config(
                "client TLS custom CA verification requires connect_with_tls_config; use tls=off for plaintext"
                    .to_string(),
            ));
        }

        let timeout = Duration::from_millis(dsn.timeout_ms.max(1000));
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(dsn.addr()))
            .await
            .map_err(|_| RustSqlError::Timeout(format!("connect timeout to {}", dsn.addr())))??;
        let _ = stream.set_nodelay(true);

        // 1. AuthHello
        let client_caps = CAP_ZSTD;
        write_message(
            &mut stream,
            &Message::AuthHello {
                proto_version: PROTO_VERSION,
                username: dsn.username.clone(),
                database: dsn.database.clone(),
                client_caps,
            },
            false,
        )
        .await?;

        // 2. AuthChallenge
        let challenge = read_message(&mut stream)
            .await?
            .ok_or_else(|| RustSqlError::Protocol("connection closed during handshake".into()))?;
        let (nonce, server_caps) = match challenge {
            Message::AuthChallenge {
                nonce, server_caps, ..
            } => (nonce, server_caps),
            Message::Error { message, .. } => return Err(RustSqlError::Auth(message)),
            other => {
                return Err(RustSqlError::Protocol(format!(
                    "expected AuthChallenge, got {:?}",
                    other.msg_type()
                )));
            }
        };

        // 3. AuthResponse (HMAC-SHA256)
        let auth_mac = compute_native_auth_mac(&dsn.password, &nonce);
        write_message(&mut stream, &Message::AuthResponse { auth_mac }, false).await?;

        // 4. AuthOk
        let resp = read_message(&mut stream)
            .await?
            .ok_or_else(|| RustSqlError::Protocol("connection closed waiting for AuthOk".into()))?;
        let (session_id, database) = match resp {
            Message::AuthOk {
                session_id,
                database,
            } => (session_id, database),
            Message::Error { message, .. } => return Err(RustSqlError::Auth(message)),
            other => {
                return Err(RustSqlError::Protocol(format!(
                    "expected AuthOk, got {:?}",
                    other.msg_type()
                )));
            }
        };

        let allow_zstd = (server_caps & CAP_ZSTD) != 0;
        Ok(Self {
            stream,
            dsn,
            session_id,
            database,
            allow_zstd,
        })
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub async fn ping(&mut self) -> Result<()> {
        write_message(&mut self.stream, &Message::Ping, false).await?;
        match read_message(&mut self.stream).await? {
            Some(Message::Pong) => Ok(()),
            Some(Message::Error { message, .. }) => Err(RustSqlError::Protocol(message)),
            _ => Err(RustSqlError::Protocol("unexpected ping response".into())),
        }
    }

    pub async fn use_database(&mut self, database: &str) -> Result<()> {
        write_message(
            &mut self.stream,
            &Message::UseDb {
                database: database.to_string(),
            },
            false,
        )
        .await?;
        match read_message(&mut self.stream).await? {
            Some(Message::AuthOk { database, .. }) => {
                self.database = database;
                Ok(())
            }
            Some(Message::Error { message, .. }) => Err(RustSqlError::DatabaseNotFound(message)),
            _ => Err(RustSqlError::Protocol("unexpected UseDb response".into())),
        }
    }

    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.query_with_hint(sql, params, self.dsn.engine_hint).await
    }

    pub async fn query_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        write_message(
            &mut self.stream,
            &Message::Query {
                hint,
                sql: sql.to_string(),
                params,
            },
            self.allow_zstd,
        )
        .await?;
        self.read_query_result().await
    }

    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        match self.query(sql, params).await? {
            QueryResult::Exec {
                rows_affected,
                last_insert_rowid,
                ..
            } => Ok((rows_affected, last_insert_rowid)),
            QueryResult::Rows { rows, .. } => Ok((rows.len() as u64, 0)),
        }
    }

    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedHandle> {
        write_message(
            &mut self.stream,
            &Message::Prepare {
                sql: sql.to_string(),
            },
            false,
        )
        .await?;
        match read_message(&mut self.stream).await? {
            Some(Message::PrepareOk {
                stmt_id,
                param_count,
            }) => Ok(PreparedHandle {
                stmt_id,
                param_count,
            }),
            Some(Message::Error {
                sqlite_code,
                message,
                ..
            }) => Err(RustSqlError::Sqlite {
                code: sqlite_code,
                message,
            }),
            _ => Err(RustSqlError::Protocol("unexpected Prepare response".into())),
        }
    }

    pub async fn execute_prepared(
        &mut self,
        stmt: &PreparedHandle,
        params: QueryParams,
    ) -> Result<QueryResult> {
        write_message(
            &mut self.stream,
            &Message::Execute {
                stmt_id: stmt.stmt_id,
                hint: self.dsn.engine_hint,
                params,
            },
            self.allow_zstd,
        )
        .await?;
        self.read_query_result().await
    }

    pub async fn close_prepared(&mut self, stmt: PreparedHandle) -> Result<()> {
        write_message(
            &mut self.stream,
            &Message::CloseStmt {
                stmt_id: stmt.stmt_id,
            },
            false,
        )
        .await
    }

    async fn read_query_result(&mut self) -> Result<QueryResult> {
        let mut columns: Option<Vec<ColumnMeta>> = None;
        let mut rows: Vec<Vec<SqlValue>> = Vec::new();

        loop {
            let msg = read_message(&mut self.stream)
                .await?
                .ok_or_else(|| RustSqlError::Protocol("connection closed reading result".into()))?;
            match msg {
                Message::ResultHeader {
                    columns: cols, ..
                } => {
                    columns = Some(
                        cols.into_iter()
                            .map(|c| ColumnMeta::new(c.name, c.decl_type))
                            .collect(),
                    );
                }
                Message::RowChunk { data, .. } => match data {
                    RowChunkData::CompactRows(mut chunk) => rows.append(&mut chunk),
                    RowChunkData::ArrowIpc(_) => {
                        return Err(RustSqlError::Protocol(
                            "unexpected ArrowIpc chunk when CAP_ARROW_IPC not requested".into(),
                        ));
                    }
                },
                Message::ResultEnd {
                    engine: eng,
                    rows_affected,
                    last_insert_rowid,
                    elapsed_us,
                    ..
                } => {
                    if let Some(cols) = columns {
                        return Ok(QueryResult::Rows {
                            columns: cols,
                            rows,
                            engine: eng,
                            elapsed_us,
                        });
                    }
                    return Ok(QueryResult::Exec {
                        rows_affected,
                        last_insert_rowid,
                        engine: eng,
                        elapsed_us,
                    });
                }
                Message::Error {
                    sqlite_code,
                    message,
                    ..
                } => {
                    return Err(RustSqlError::Sqlite {
                        code: sqlite_code,
                        message,
                    });
                }
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} in result stream",
                        other.msg_type()
                    )));
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PreparedHandle {
    pub stmt_id: u32,
    pub param_count: u32,
}

/// Lightweight async connection pool for Rust applications connecting to RustSQL.
pub struct ClientPool {
    dsn: Dsn,
    idle: Arc<Mutex<VecDeque<Client>>>,
    permits: Arc<Semaphore>,
}

impl ClientPool {
    pub fn new(dsn_str: &str, max_size: usize) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Ok(Self {
            dsn,
            idle: Arc::new(Mutex::new(VecDeque::new())),
            permits: Arc::new(Semaphore::new(max_size.max(1))),
        })
    }

    pub async fn get(&self) -> Result<PooledClient> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RustSqlError::Internal("pool closed".into()))?;

        let existing = self.idle.lock().await.pop_front();
        let client = match existing {
            Some(mut c) => {
                if c.ping().await.is_ok() {
                    c
                } else {
                    Client::connect_dsn(self.dsn.clone()).await?
                }
            }
            None => Client::connect_dsn(self.dsn.clone()).await?,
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
    idle: Arc<Mutex<VecDeque<Client>>>,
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
            let idle = Arc::clone(&self.idle);
            tokio::spawn(async move {
                idle.lock().await.push_back(c);
            });
        }
    }
}
