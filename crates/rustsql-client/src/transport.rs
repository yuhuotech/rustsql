use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustsql_common::{Result, RustSqlError};
use rustsql_proto::{Dsn, DsnEndpoint, TlsMode};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub(crate) enum ClientStream {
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

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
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
    let cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| RustSqlError::Config(format!("rustls ClientConfig error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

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

    let cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

fn is_tls_cert_verification_error(err: &std::io::Error) -> bool {
    if let Some(tls_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return matches!(tls_err, rustls::Error::InvalidCertificate(_));
    }
    false
}

pub(crate) async fn connect_endpoint(
    endpoint: &DsnEndpoint,
    dsn: &Dsn,
    tls_config: Option<Arc<ClientConfig>>,
    timeout: Duration,
) -> Result<ClientStream> {
    let explicit_tls_cfg = tls_config.is_some();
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

    let addr = endpoint.addr();
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| RustSqlError::Timeout(format!("connect timeout to {addr}")))??;
    let _ = tcp.set_nodelay(true);

    if let Some(cfg) = effective_tls {
        let server_name_str = endpoint.tls_server_name().to_string();
        let server_name = ServerName::try_from(server_name_str).map_err(|e| {
            RustSqlError::Config(format!("invalid TLS server name '{}': {e}", endpoint.host))
        })?;
        let connector = TlsConnector::from(cfg);
        match tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await {
            Ok(Ok(tls_stream)) => Ok(ClientStream::Tls(Box::new(tls_stream))),
            Ok(Err(e))
                if dsn.tls == TlsMode::Prefer
                    && !explicit_tls_cfg
                    && !is_tls_cert_verification_error(&e) =>
            {
                let plain_tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| RustSqlError::Timeout(format!("connect timeout to {addr}")))??;
                let _ = plain_tcp.set_nodelay(true);
                Ok(ClientStream::Plain(plain_tcp))
            }
            Ok(Err(e)) => Err(RustSqlError::Io(format!("TLS handshake failed: {e}"))),
            Err(_) => Err(RustSqlError::Timeout("TLS handshake timeout".to_string())),
        }
    } else {
        Ok(ClientStream::Plain(tcp))
    }
}

pub(crate) fn map_server_error(code: u32, sqlite_code: i32, message: String) -> RustSqlError {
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
        1010 => RustSqlError::Cluster(message),
        _ => RustSqlError::Internal(message),
    }
}
