use parking_lot::Mutex as SyncMutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustsql_common::auth::compute_native_auth_mac;
pub use rustsql_common::{
    ColumnMeta, EngineHint, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue,
};
use rustsql_proto::{
    CAP_ZSTD, Dsn, MAX_HANDSHAKE_PAYLOAD_LEN, Message, PROTO_VERSION, RowChunkData, TlsMode,
    read_message, read_message_limited, write_message,
};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

static BACKUP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Build positional [`QueryParams`] ergonomically, similar to `rusqlite::params!`.
///
/// ```ignore
/// use rustsql_client::params;
/// client.execute("INSERT INTO t VALUES (?, ?)", params![1i64, "alice"]).await?;
/// ```
#[macro_export]
macro_rules! params {
    () => {
        $crate::QueryParams::None
    };
    ($($val:expr),+ $(,)?) => {
        $crate::QueryParams::Positional(vec![$($crate::SqlValue::from($val)),+])
    };
}

// ---------------------------------------------------------------------------
// Transport abstraction (Plain TCP or tokio-rustls TLS)
// ---------------------------------------------------------------------------
enum ClientStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

/// Load one or more PEM-encoded CA certificates and construct a `rustls::ClientConfig`.
pub fn build_tls_config_from_ca_pem(ca_pem_path: impl AsRef<Path>) -> Result<Arc<ClientConfig>> {
    let file = File::open(ca_pem_path.as_ref())
        .map_err(|e| RustSqlError::Config(format!("failed to open CA PEM: {e}")))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| RustSqlError::Config(format!("invalid CA PEM certificate: {e}")))?;
    if certs.is_empty() {
        return Err(RustSqlError::Config(
            "no certificates found in CA PEM file".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| RustSqlError::Config(format!("failed to add CA cert to store: {e}")))?;
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

// ---------------------------------------------------------------------------
// Row & FromSqlValue helpers (rusqlite / sqlx ergonomics)
// ---------------------------------------------------------------------------

/// Type-safe extraction from a [`SqlValue`] cell.
pub trait FromSqlValue: Sized {
    fn from_sql_value(val: &SqlValue) -> Result<Self>;
}

impl FromSqlValue for SqlValue {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        Ok(val.clone())
    }
}

impl FromSqlValue for i64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Integer(v) => Ok(*v),
            other => Err(RustSqlError::Protocol(format!(
                "expected INTEGER, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for i32 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        i32::try_from(v).map_err(|_| RustSqlError::Protocol(format!("i32 overflow: {v}")))
    }
}

impl FromSqlValue for u64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        u64::try_from(v).map_err(|_| RustSqlError::Protocol(format!("negative u64: {v}")))
    }
}

impl FromSqlValue for usize {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        usize::try_from(v).map_err(|_| RustSqlError::Protocol(format!("usize overflow: {v}")))
    }
}

impl FromSqlValue for f64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Real(v) => Ok(*v),
            SqlValue::Integer(v) => Ok(*v as f64),
            other => Err(RustSqlError::Protocol(format!(
                "expected REAL, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for f32 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        Ok(f64::from_sql_value(val)? as f32)
    }
}

impl FromSqlValue for bool {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Integer(v) => Ok(*v != 0),
            other => Err(RustSqlError::Protocol(format!(
                "expected INTEGER/BOOL, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for String {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Text(s) => Ok(s.clone()),
            other => Err(RustSqlError::Protocol(format!(
                "expected TEXT, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Blob(b) => Ok(b.clone()),
            SqlValue::Text(s) => Ok(s.as_bytes().to_vec()),
            other => Err(RustSqlError::Protocol(format!(
                "expected BLOB, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Null => Ok(None),
            other => Ok(Some(T::from_sql_value(other)?)),
        }
    }
}

/// A single result row with column metadata for index- or name-based extraction.
#[derive(Debug, Clone)]
pub struct Row {
    columns: Arc<Vec<ColumnMeta>>,
    values: Vec<SqlValue>,
}

impl Row {
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn columns(&self) -> &[ColumnMeta] {
        &self.columns
    }

    pub fn column_names(&self) -> Vec<&str> {
        self.columns.iter().map(|c| c.name.as_str()).collect()
    }

    pub fn values(&self) -> &[SqlValue] {
        &self.values
    }

    pub fn get<T: FromSqlValue>(&self, idx: usize) -> Result<T> {
        let val = self.values.get(idx).ok_or_else(|| {
            RustSqlError::Protocol(format!(
                "column index {idx} out of bounds (len={})",
                self.values.len()
            ))
        })?;
        T::from_sql_value(val)
    }

    pub fn get_by_name<T: FromSqlValue>(&self, name: &str) -> Result<T> {
        let idx = self
            .columns
            .iter()
            .position(|c| c.name == name)
            .or_else(|| {
                self.columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(name))
            })
            .ok_or_else(|| RustSqlError::Protocol(format!("column '{name}' not found")))?;
        self.get(idx)
    }
}

// ---------------------------------------------------------------------------
// Official Async Rust Client
// ---------------------------------------------------------------------------

/// Build an explicit opt-in insecure TLS config for `tls=insecure` (testing / self-signed certs only).
fn build_insecure_tls_config() -> Arc<ClientConfig> {
    #[derive(Debug)]
    struct InsecureServerVerifier;

    impl ServerCertVerifier for InsecureServerVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ED25519,
            ]
        }
    }

    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

fn map_server_error(code: u32, sqlite_code: i32, message: String) -> RustSqlError {
    match code {
        1001 => RustSqlError::Sqlite {
            code: sqlite_code,
            message,
        },
        1002 => RustSqlError::Olap(message),
        1003 => RustSqlError::Protocol(message),
        1004 => RustSqlError::Auth(message),
        1005 => RustSqlError::Permission(message),
        1006 => RustSqlError::DatabaseNotFound(message),
        1007 => RustSqlError::Config(message),
        1008 => RustSqlError::Timeout(message),
        1009 => RustSqlError::Io(message),
        _ => RustSqlError::Internal(message),
    }
}

/// Official async Rust client for RustSQL (`rustsql://user:pass@host:6330/db`).
pub struct Client {
    stream: ClientStream,
    dsn: Dsn,
    session_id: u64,
    database: String,
    allow_zstd: bool,
    last_engine: EngineKind,
    last_elapsed_us: u64,
    in_transaction: bool,
    explicit_tx: bool,
    savepoint_depth: usize,
    pending_rollback: bool,
    pending_savepoint_rollbacks: Vec<String>,
    prepared_sql: HashMap<u32, String>,
    in_flight: bool,
    broken: bool,
}

impl Client {
    pub async fn connect(dsn_str: &str) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Self::connect_dsn(dsn).await
    }

    pub async fn connect_dsn(dsn: Dsn) -> Result<Self> {
        Self::connect_dsn_with_tls(dsn, None).await
    }

    pub async fn connect_with_tls_config(
        dsn_str: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self> {
        let dsn = Dsn::parse(dsn_str)?;
        Self::connect_dsn_with_tls(dsn, Some(tls_config)).await
    }

    pub async fn connect_with_ca_pem(
        dsn_str: &str,
        ca_pem_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let tls_cfg = build_tls_config_from_ca_pem(ca_pem_path)?;
        Self::connect_with_tls_config(dsn_str, tls_cfg).await
    }

    pub async fn connect_dsn_with_tls(
        dsn: Dsn,
        tls_config: Option<Arc<ClientConfig>>,
    ) -> Result<Self> {
        let effective_tls = match (dsn.tls, tls_config) {
            (_, Some(cfg)) => Some(cfg),
            (TlsMode::Off, None) => None,
            (TlsMode::Insecure, None) => Some(build_insecure_tls_config()),
            (TlsMode::Require, None) => {
                if let Some(ref ca_path) = dsn.ca_pem {
                    Some(build_tls_config_from_ca_pem(ca_path)?)
                } else {
                    return Err(RustSqlError::Config(
                        "tls=require needs ca_pem in DSN, connect_with_ca_pem(), or connect_with_tls_config()"
                            .to_string(),
                    ));
                }
            }
            (TlsMode::Prefer, None) => {
                if let Some(ref ca_path) = dsn.ca_pem {
                    Some(build_tls_config_from_ca_pem(ca_path)?)
                } else {
                    None
                }
            }
        };

        let timeout = Duration::from_millis(dsn.timeout_ms.max(100));
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(dsn.addr()))
            .await
            .map_err(|_| RustSqlError::Timeout(format!("connect timeout to {}", dsn.addr())))??;
        let _ = tcp.set_nodelay(true);

        let mut stream = if let Some(cfg) = effective_tls {
            let server_name_str = dsn.tls_server_name().to_string();
            let server_name = ServerName::try_from(server_name_str).map_err(|e| {
                RustSqlError::Config(format!("invalid TLS server name '{}': {e}", dsn.host))
            })?;
            let connector = TlsConnector::from(cfg);
            match tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await {
                Ok(Ok(tls_stream)) => ClientStream::Tls(Box::new(tls_stream)),
                Ok(Err(_)) if dsn.tls == TlsMode::Prefer => {
                    let plain_tcp =
                        tokio::time::timeout(timeout, TcpStream::connect(dsn.addr()))
                            .await
                            .map_err(|_| {
                                RustSqlError::Timeout(format!(
                                    "connect timeout to {}",
                                    dsn.addr()
                                ))
                            })??;
                    let _ = plain_tcp.set_nodelay(true);
                    ClientStream::Plain(plain_tcp)
                }
                Ok(Err(e)) => {
                    return Err(RustSqlError::Io(format!("TLS handshake failed: {e}")));
                }
                Err(_) => {
                    return Err(RustSqlError::Timeout("TLS handshake timeout".to_string()));
                }
            }
        } else {
            ClientStream::Plain(tcp)
        };

        // 1-4. Handshake within timeout (capped frame length, no Zstd before AuthOk)
        let (session_id, database, server_caps) = tokio::time::timeout(timeout, async {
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

            let challenge =
                read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false)
                    .await?
                    .ok_or_else(|| {
                        RustSqlError::Protocol("connection closed during handshake".into())
                    })?;
            let (nonce, server_caps) = match challenge {
                Message::AuthChallenge {
                    nonce, server_caps, ..
                } => (nonce, server_caps),
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => return Err(map_server_error(code, sqlite_code, message)),
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "expected AuthChallenge, got {:?}",
                        other.msg_type()
                    )));
                }
            };

            let auth_mac = compute_native_auth_mac(&dsn.password, &nonce);
            write_message(&mut stream, &Message::AuthResponse { auth_mac }, false).await?;

            let resp = read_message_limited(&mut stream, MAX_HANDSHAKE_PAYLOAD_LEN, false)
                .await?
                .ok_or_else(|| {
                    RustSqlError::Protocol("connection closed waiting for AuthOk".into())
                })?;
            match resp {
                Message::AuthOk {
                    session_id,
                    database,
                } => Ok((session_id, database, server_caps)),
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => Err(map_server_error(code, sqlite_code, message)),
                other => Err(RustSqlError::Protocol(format!(
                    "expected AuthOk, got {:?}",
                    other.msg_type()
                ))),
            }
        })
        .await
        .map_err(|_| RustSqlError::Timeout("authentication handshake timeout".to_string()))??;

        let allow_zstd = (server_caps & CAP_ZSTD) != 0;
        Ok(Self {
            stream,
            dsn,
            session_id,
            database,
            allow_zstd,
            last_engine: EngineKind::Sqlite,
            last_elapsed_us: 0,
            in_transaction: false,
            explicit_tx: false,
            savepoint_depth: 0,
            pending_rollback: false,
            pending_savepoint_rollbacks: Vec::new(),
            prepared_sql: HashMap::new(),
            in_flight: false,
            broken: false,
        })
    }

    fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.dsn.timeout_ms.max(100))
    }

    fn begin_inflight(&mut self) -> Result<()> {
        if self.broken || self.in_flight {
            self.broken = true;
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        self.in_flight = true;
        Ok(())
    }

    fn finish_inflight(&mut self) {
        self.in_flight = false;
    }

    async fn send_frame(&mut self, msg: &Message, compress: bool) -> Result<()> {
        if self.broken {
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        let res = tokio::time::timeout(
            self.io_timeout(),
            write_message(&mut self.stream, msg, compress),
        )
        .await;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(RustSqlError::Timeout("write frame timed out".into()))
            }
        }
    }

    async fn recv_frame(&mut self) -> Result<Option<Message>> {
        if self.broken {
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        let res = tokio::time::timeout(self.io_timeout(), read_message(&mut self.stream)).await;
        match res {
            Ok(Ok(m)) => {
                if m.is_none() {
                    self.broken = true;
                }
                Ok(m)
            }
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(RustSqlError::Timeout("read frame timed out".into()))
            }
        }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn last_engine(&self) -> EngineKind {
        self.last_engine
    }

    pub fn last_elapsed_us(&self) -> u64 {
        self.last_elapsed_us
    }

    pub fn in_transaction(&self) -> bool {
        self.in_transaction && !self.pending_rollback
    }

    async fn flush_pending_cleanup(&mut self) -> Result<()> {
        if self.broken || self.in_flight {
            self.broken = true;
            return Err(RustSqlError::Io("connection is closed or broken".into()));
        }
        if self.pending_rollback {
            self.pending_savepoint_rollbacks.clear();
            match self
                .send_query_raw("ROLLBACK", QueryParams::None, EngineHint::Sqlite)
                .await
            {
                Ok(_) => {
                    self.pending_rollback = false;
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoint_depth = 0;
                    return Ok(());
                }
                Err(RustSqlError::Sqlite { ref message, .. })
                    if message
                        .to_ascii_lowercase()
                        .contains("no transaction is active") =>
                {
                    self.pending_rollback = false;
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoint_depth = 0;
                    return Ok(());
                }
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            }
        }
        while let Some(sp) = self.pending_savepoint_rollbacks.pop() {
            let escaped = escape_ident(&sp);
            let sql = format!("ROLLBACK TO SAVEPOINT \"{escaped}\"; RELEASE SAVEPOINT \"{escaped}\"");
            match self
                .send_query_raw(&sql, QueryParams::None, EngineHint::Sqlite)
                .await
            {
                Ok(_) => {
                    self.savepoint_depth = self.savepoint_depth.saturating_sub(1);
                    if !self.explicit_tx && self.savepoint_depth == 0 {
                        self.in_transaction = false;
                    }
                }
                Err(RustSqlError::Sqlite { ref message, .. })
                    if message
                        .to_ascii_lowercase()
                        .contains("no such savepoint") =>
                {
                    self.savepoint_depth = self.savepoint_depth.saturating_sub(1);
                    if !self.explicit_tx && self.savepoint_depth == 0 {
                        self.in_transaction = false;
                    }
                }
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub async fn ping(&mut self) -> Result<()> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::Ping, false).await?;
        match self.recv_frame().await? {
            Some(Message::Pong) => {
                self.finish_inflight();
                Ok(())
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected ping response".into()))
            }
        }
    }

    pub async fn use_database(&mut self, database: &str) -> Result<()> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(
            &Message::UseDb {
                database: database.to_string(),
            },
            false,
        )
        .await?;
        match self.recv_frame().await? {
            Some(Message::AuthOk { database, .. }) => {
                self.finish_inflight();
                if self.database != database {
                    self.prepared_sql.clear();
                }
                self.database = database;
                Ok(())
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected UseDb response".into()))
            }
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
        self.flush_pending_cleanup().await?;
        let res = self.send_query_raw(sql, params, hint).await?;
        self.update_tx_state(sql);
        Ok(res)
    }

    async fn send_query_raw(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.begin_inflight()?;
        let msg = Message::Query {
            hint,
            sql: sql.to_string(),
            params,
        };
        let compress = self.allow_zstd;
        self.send_frame(&msg, compress).await?;
        let res = self.read_query_result().await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        res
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

    /// Execute a semicolon-separated SQL batch script (e.g. DDL migrations).
    pub async fn execute_batch(&mut self, sql: &str) -> Result<()> {
        let _ = self
            .query_with_hint(sql, QueryParams::None, EngineHint::Sqlite)
            .await?;
        Ok(())
    }

    /// Execute a query and return typed [`Row`] objects.
    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.query_rows_with_hint(sql, params, self.dsn.engine_hint)
            .await
    }

    pub async fn query_rows_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<Vec<Row>> {
        match self.query_with_hint(sql, params, hint).await? {
            QueryResult::Rows { columns, rows, .. } => {
                let cols = Arc::new(columns);
                Ok(rows
                    .into_iter()
                    .map(|values| Row {
                        columns: Arc::clone(&cols),
                        values,
                    })
                    .collect())
            }
            QueryResult::Exec { .. } => Ok(Vec::new()),
        }
    }

    /// Execute a query and map every returned row with closure `f`.
    pub async fn query_map<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        mut f: F,
    ) -> Result<Vec<T>>
    where
        F: FnMut(&Row) -> Result<T>,
    {
        let rows = self.query_rows(sql, params).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(f(row)?);
        }
        Ok(out)
    }

    /// Execute a query expected to return at least one row and map the first row.
    pub async fn query_row<T, F>(&mut self, sql: &str, params: QueryParams, f: F) -> Result<T>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.query_optional(sql, params, f).await?.ok_or_else(|| {
            RustSqlError::Sqlite {
                code: 101, // SQLITE_DONE
                message: "query returned no rows".to_string(),
            }
        })
    }

    /// Execute a query and map the first row if present, returning `Ok(None)` if empty.
    pub async fn query_optional<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Option<T>>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        let rows = self.query_rows(sql, params).await?;
        match rows.first() {
            Some(row) => Ok(Some(f(row)?)),
            None => Ok(None),
        }
    }

    /// Execute a query and return the first column of the first row.
    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.query_row(sql, params, |r| r.get(0)).await
    }

    /// Begin a deferred SQLite transaction with RAII auto-rollback on drop.
    pub async fn begin(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN").await
    }

    /// Begin an immediate write transaction (`BEGIN IMMEDIATE`) with RAII auto-rollback on drop.
    pub async fn begin_immediate(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN IMMEDIATE").await
    }

    /// Begin an exclusive transaction (`BEGIN EXCLUSIVE`) with RAII auto-rollback on drop.
    pub async fn begin_exclusive(&mut self) -> Result<Transaction<'_>> {
        self.begin_with("BEGIN EXCLUSIVE").await
    }

    async fn begin_with(&mut self, begin_sql: &str) -> Result<Transaction<'_>> {
        self.flush_pending_cleanup().await?;
        self.send_query_raw(begin_sql, QueryParams::None, EngineHint::Sqlite)
            .await?;
        self.in_transaction = true;
        self.explicit_tx = true;
        Ok(Transaction {
            client: self,
            finished: false,
        })
    }

    /// Download a consistent SQLite binary snapshot of the current database via Online Backup API.
    pub async fn serialize(&mut self) -> Result<Vec<u8>> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::DumpDb, false).await?;
        let mut out = Vec::new();
        loop {
            let msg = self
                .recv_frame()
                .await?
                .ok_or_else(|| RustSqlError::Protocol("connection closed during DumpDb".into()))?;
            match msg {
                Message::DumpChunk { mut data, more } => {
                    out.append(&mut data);
                    if !more {
                        self.finish_inflight();
                        return Ok(out);
                    }
                }
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => {
                    self.finish_inflight();
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} during DumpDb",
                        other.msg_type()
                    )));
                }
            }
        }
    }

    /// Download a consistent remote SQLite database snapshot and write it atomically to `dest_path`
    /// by streaming chunks directly to a synced temporary file.
    pub async fn backup(&mut self, dest_path: impl AsRef<Path>) -> Result<u64> {
        let dest = dest_path.as_ref();
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::DumpDb, false).await?;

        let seq = BACKUP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = OsString::from(dest.as_os_str());
        tmp_os.push(format!(".tmp.{}.{}", std::process::id(), seq));
        let tmp = PathBuf::from(tmp_os);

        let mut file: Option<tokio::fs::File> = None;
        let mut total_bytes = 0u64;

        loop {
            let msg = match self.recv_frame().await {
                Ok(Some(m)) => m,
                Ok(None) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.broken = true;
                    return Err(RustSqlError::Protocol(
                        "connection closed during DumpDb".into(),
                    ));
                }
                Err(e) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(e);
                }
            };
            match msg {
                Message::DumpChunk { data, more } => {
                    if file.is_none() {
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        opts.mode(0o600);
                        match opts.open(&tmp).await {
                            Ok(f) => file = Some(f),
                            Err(e) => {
                                if more {
                                    self.broken = true;
                                } else {
                                    self.finish_inflight();
                                }
                                return Err(e.into());
                            }
                        }
                    }
                    if !data.is_empty() {
                        if let Err(e) = file.as_mut().unwrap().write_all(&data).await {
                            drop(file);
                            let _ = tokio::fs::remove_file(&tmp).await;
                            if more {
                                self.broken = true;
                            } else {
                                self.finish_inflight();
                            }
                            return Err(e.into());
                        }
                        total_bytes = total_bytes.saturating_add(data.len() as u64);
                    }
                    if !more {
                        self.finish_inflight();
                        if let Some(f) = file.take() {
                            if let Err(e) = f.sync_all().await {
                                drop(f);
                                let _ = tokio::fs::remove_file(&tmp).await;
                                return Err(e.into());
                            }
                            drop(f);
                        }
                        if let Err(e) = tokio::fs::rename(&tmp, dest).await {
                            let _ = tokio::fs::remove_file(&tmp).await;
                            return Err(e.into());
                        }
                        return Ok(total_bytes);
                    }
                }
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.finish_inflight();
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} during DumpDb",
                        other.msg_type()
                    )));
                }
            }
        }
    }

    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedHandle> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(
            &Message::Prepare {
                sql: sql.to_string(),
            },
            false,
        )
        .await?;
        match self.recv_frame().await? {
            Some(Message::PrepareOk {
                stmt_id,
                param_count,
            }) => {
                self.finish_inflight();
                self.prepared_sql.insert(stmt_id, sql.to_string());
                Ok(PreparedHandle {
                    stmt_id,
                    param_count,
                })
            }
            Some(Message::Error {
                code,
                sqlite_code,
                message,
            }) => {
                self.finish_inflight();
                Err(map_server_error(code, sqlite_code, message))
            }
            _ => {
                self.broken = true;
                Err(RustSqlError::Protocol("unexpected Prepare response".into()))
            }
        }
    }

    pub async fn execute_prepared(
        &mut self,
        stmt: &PreparedHandle,
        params: QueryParams,
    ) -> Result<QueryResult> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        let msg = Message::Execute {
            stmt_id: stmt.stmt_id,
            hint: self.dsn.engine_hint,
            params,
        };
        let compress = self.allow_zstd;
        self.send_frame(&msg, compress).await?;
        let res = self.read_query_result().await;
        if res.is_ok() || !self.broken {
            self.finish_inflight();
        }
        let out = res?;
        if let Some(sql) = self.prepared_sql.get(&stmt.stmt_id).cloned() {
            self.update_tx_state(&sql);
        }
        Ok(out)
    }

    pub async fn close_prepared(&mut self, stmt: PreparedHandle) -> Result<()> {
        self.begin_inflight()?;
        self.prepared_sql.remove(&stmt.stmt_id);
        let res = self
            .send_frame(
                &Message::CloseStmt {
                    stmt_id: stmt.stmt_id,
                },
                false,
            )
            .await;
        if res.is_ok() {
            self.finish_inflight();
        }
        res
    }

    fn update_tx_state(&mut self, sql: &str) {
        for stmt in split_sql_statements_lexical(sql) {
            let mut toks = leading_sql_keywords(stmt, 4);
            if toks.is_empty() {
                continue;
            }
            let first = toks.remove(0);
            match first.as_str() {
                "BEGIN" => {
                    self.in_transaction = true;
                    self.explicit_tx = true;
                }
                "COMMIT" | "END" => {
                    self.in_transaction = false;
                    self.explicit_tx = false;
                    self.savepoint_depth = 0;
                }
                "SAVEPOINT" => {
                    self.in_transaction = true;
                    self.savepoint_depth = self.savepoint_depth.saturating_add(1);
                }
                "RELEASE" => {
                    self.savepoint_depth = self.savepoint_depth.saturating_sub(1);
                    if !self.explicit_tx && self.savepoint_depth == 0 {
                        self.in_transaction = false;
                    }
                }
                "ROLLBACK" => {
                    let is_to = match toks.first().map(|s| s.as_str()) {
                        Some("TO") => true,
                        Some("TRANSACTION") => matches!(toks.get(1).map(|s| s.as_str()), Some("TO")),
                        _ => false,
                    };
                    if !is_to {
                        self.in_transaction = false;
                        self.explicit_tx = false;
                        self.savepoint_depth = 0;
                    }
                }
                _ => {}
            }
        }
    }

    async fn read_query_result(&mut self) -> Result<QueryResult> {
        let mut columns: Option<Vec<ColumnMeta>> = None;
        let mut rows: Vec<Vec<SqlValue>> = Vec::new();

        loop {
            let msg = self
                .recv_frame()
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
                Message::RowChunk { data, .. } => {
                    let Some(ref cols) = columns else {
                        self.broken = true;
                        return Err(RustSqlError::Protocol(
                            "received RowChunk before ResultHeader".into(),
                        ));
                    };
                    match data {
                        RowChunkData::CompactRows(mut chunk) => {
                            for row in &chunk {
                                if row.len() != cols.len() {
                                    self.broken = true;
                                    return Err(RustSqlError::Protocol(format!(
                                        "RowChunk column count mismatch: expected {}, got {}",
                                        cols.len(),
                                        row.len()
                                    )));
                                }
                            }
                            rows.append(&mut chunk);
                        }
                        RowChunkData::ArrowIpc(_) => {
                            self.broken = true;
                            return Err(RustSqlError::Protocol(
                                "unexpected ArrowIpc chunk when CAP_ARROW_IPC not requested".into(),
                            ));
                        }
                    }
                }
                Message::ResultEnd {
                    engine: eng,
                    rows_affected,
                    last_insert_rowid,
                    elapsed_us,
                    ..
                } => {
                    self.last_engine = eng;
                    self.last_elapsed_us = elapsed_us;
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
                    code,
                    sqlite_code,
                    message,
                } => {
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} in result stream",
                        other.msg_type()
                    )));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RAII Transaction & Savepoint
// ---------------------------------------------------------------------------

/// RAII transaction guard. If dropped without calling [`commit`](Self::commit) or
/// [`rollback`](Self::rollback), the underlying [`Client`] deterministically executes
/// `ROLLBACK` before its next operation.
pub struct Transaction<'a> {
    client: &'a mut Client,
    finished: bool,
}

impl<'a> Transaction<'a> {
    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.client.query(sql, params).await
    }

    pub async fn query_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.client.query_with_hint(sql, params, hint).await
    }

    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        self.client.execute(sql, params).await
    }

    pub async fn execute_batch(&mut self, sql: &str) -> Result<()> {
        self.client.execute_batch(sql).await
    }

    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.client.query_rows(sql, params).await
    }

    pub async fn query_map<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Vec<T>>
    where
        F: FnMut(&Row) -> Result<T>,
    {
        self.client.query_map(sql, params, f).await
    }

    pub async fn query_row<T, F>(&mut self, sql: &str, params: QueryParams, f: F) -> Result<T>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.client.query_row(sql, params, f).await
    }

    pub async fn query_optional<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Option<T>>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.client.query_optional(sql, params, f).await
    }

    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.client.query_scalar(sql, params).await
    }

    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedHandle> {
        self.client.prepare(sql).await
    }

    pub async fn execute_prepared(
        &mut self,
        stmt: &PreparedHandle,
        params: QueryParams,
    ) -> Result<QueryResult> {
        self.client.execute_prepared(stmt, params).await
    }

    pub async fn close_prepared(&mut self, stmt: PreparedHandle) -> Result<()> {
        self.client.close_prepared(stmt).await
    }

    /// Create a nested RAII savepoint inside this transaction.
    pub async fn savepoint(&mut self, name: &str) -> Result<Savepoint<'_>> {
        self.client.flush_pending_cleanup().await?;
        let escaped = escape_ident(name);
        self.client
            .send_query_raw(
                &format!("SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.client.savepoint_depth = self.client.savepoint_depth.saturating_add(1);
        let pending_base_len = self.client.pending_savepoint_rollbacks.len();
        Ok(Savepoint {
            client: self.client,
            name: name.to_string(),
            pending_base_len,
            finished: false,
        })
    }

    pub async fn commit(mut self) -> Result<()> {
        self.client.flush_pending_cleanup().await?;
        self.client
            .send_query_raw("COMMIT", QueryParams::None, EngineHint::Sqlite)
            .await?;
        // Only clear transaction flags after COMMIT succeeds; if COMMIT failed, Drop sets
        // `pending_rollback = true` and keeps `in_transaction = true` so the pool never reuses it.
        self.finished = true;
        self.client.in_transaction = false;
        self.client.explicit_tx = false;
        self.client.savepoint_depth = 0;
        Ok(())
    }

    pub async fn rollback(mut self) -> Result<()> {
        self.client.pending_savepoint_rollbacks.clear();
        self.client
            .send_query_raw("ROLLBACK", QueryParams::None, EngineHint::Sqlite)
            .await?;
        self.finished = true;
        self.client.pending_rollback = false;
        self.client.in_transaction = false;
        self.client.explicit_tx = false;
        self.client.savepoint_depth = 0;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.pending_rollback = true;
            self.client.pending_savepoint_rollbacks.clear();
        }
    }
}

/// RAII nested savepoint guard. Dropping without calling [`commit`](Self::commit) or
/// [`rollback`](Self::rollback) automatically rolls back and releases the savepoint before
/// the next statement on the connection.
pub struct Savepoint<'a> {
    client: &'a mut Client,
    name: String,
    pending_base_len: usize,
    finished: bool,
}

impl<'a> Savepoint<'a> {
    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        self.client.execute(sql, params).await
    }

    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.client.query(sql, params).await
    }

    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.client.query_rows(sql, params).await
    }

    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.client.query_scalar(sql, params).await
    }

    pub async fn savepoint(&mut self, name: &str) -> Result<Savepoint<'_>> {
        self.client.flush_pending_cleanup().await?;
        let escaped = escape_ident(name);
        self.client
            .send_query_raw(
                &format!("SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.client.savepoint_depth = self.client.savepoint_depth.saturating_add(1);
        let pending_base_len = self.client.pending_savepoint_rollbacks.len();
        Ok(Savepoint {
            client: self.client,
            name: name.to_string(),
            pending_base_len,
            finished: false,
        })
    }

    pub async fn commit(mut self) -> Result<()> {
        self.client.flush_pending_cleanup().await?;
        let escaped = escape_ident(&self.name);
        self.client
            .send_query_raw(
                &format!("RELEASE SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.finished = true;
        self.client.savepoint_depth = self.client.savepoint_depth.saturating_sub(1);
        Ok(())
    }

    pub async fn rollback(mut self) -> Result<()> {
        // Rolling back to this outer savepoint supersedes any pending inner savepoint rollbacks.
        self.client
            .pending_savepoint_rollbacks
            .truncate(self.pending_base_len);
        let escaped = escape_ident(&self.name);
        self.client
            .send_query_raw(
                &format!("ROLLBACK TO SAVEPOINT \"{escaped}\"; RELEASE SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.finished = true;
        self.client.savepoint_depth = self.client.savepoint_depth.saturating_sub(1);
        Ok(())
    }
}

impl Drop for Savepoint<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.pending_savepoint_rollbacks.push(self.name.clone());
        }
    }
}

fn escape_ident(name: &str) -> String {
    name.replace('"', "\"\"")
}

fn split_sql_statements_lexical(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut saw_create = false;
    let mut saw_trigger = false;
    let mut trigger_begin_depth = 0usize;
    let mut case_depth = 0usize;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < n && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }

        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            i += 1;
            continue;
        }
        if b == b'[' {
            in_bracket = true;
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let word_start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &sql[word_start..i];
            if trigger_begin_depth == 0 {
                if !saw_create && w.eq_ignore_ascii_case("CREATE") {
                    saw_create = true;
                } else if saw_create && !saw_trigger && w.eq_ignore_ascii_case("TRIGGER") {
                    saw_trigger = true;
                } else if saw_trigger && w.eq_ignore_ascii_case("BEGIN") {
                    trigger_begin_depth = 1;
                }
            } else if w.eq_ignore_ascii_case("CASE") {
                case_depth += 1;
            } else if w.eq_ignore_ascii_case("END") {
                if case_depth > 0 {
                    case_depth -= 1;
                } else {
                    trigger_begin_depth = 0;
                    saw_create = false;
                    saw_trigger = false;
                }
            }
            continue;
        }

        if b == b';' && trigger_begin_depth == 0 {
            let seg = sql[start..i].trim();
            if !seg.is_empty() {
                out.push(seg);
            }
            start = i + 1;
            saw_create = false;
            saw_trigger = false;
            case_depth = 0;
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn leading_sql_keywords(sql: &str, max_tokens: usize) -> Vec<String> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::with_capacity(max_tokens);
    while i < n && out.len() < max_tokens {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(sql[s..i].to_ascii_uppercase());
        } else {
            break;
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub struct PreparedHandle {
    pub stmt_id: u32,
    pub param_count: u32,
}

// ---------------------------------------------------------------------------
// Async Connection Pool (supports both Plain TCP and TLS)
// ---------------------------------------------------------------------------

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
