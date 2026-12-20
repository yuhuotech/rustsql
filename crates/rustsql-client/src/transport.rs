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

fn load_ca_bundle_file(path: &Path) -> Result<Arc<ClientConfig>> {
    let file = File::open(path)
        .map_err(|e| RustSqlError::Config(format!("failed to open CA bundle '{}': {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .filter_map(|r| r.ok())
        .collect();
    if certs.is_empty() {
        return Err(RustSqlError::Config(format!(
            "no certificates found in CA bundle '{}'",
            path.display()
        )));
    }
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(RustSqlError::Config(format!(
            "no valid CA certificates found in '{}'",
            path.display()
        )));
    }
    let cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| RustSqlError::Config(format!("rustls ClientConfig error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Best-effort loader for the host OS CA certificate bundle (via `SSL_CERT_FILE` or
/// standard Unix bundle paths) without introducing extra crate dependencies.
/// If `SSL_CERT_FILE` is explicitly set and non-empty, ONLY that file is consulted and
/// any failure to read/parse it returns `Err(RustSqlError::Config)` (fail-closed under both
/// `tls=require` and `tls=prefer`), while still using `add_parsable_certificates` so real
/// multi-root OS/corporate bundles containing occasional legacy roots load cleanly.
fn load_system_ca_tls_config() -> Result<Option<Arc<ClientConfig>>> {
    let env_val = std::env::var_os("SSL_CERT_FILE");
    load_system_ca_tls_config_with_env(env_val.as_deref())
}

fn load_system_ca_tls_config_with_env(
    env_path: Option<&std::ffi::OsStr>,
) -> Result<Option<Arc<ClientConfig>>> {
    const STANDARD_CA_PATHS: &[&str] = &[
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/certs/ca-bundle.crt",
    ];
    if let Some(env_path) = env_path
        && !env_path.is_empty()
    {
        return load_ca_bundle_file(Path::new(env_path)).map(Some);
    }

    for path in STANDARD_CA_PATHS {
        if let Ok(cfg) = load_ca_bundle_file(Path::new(path)) {
            return Ok(Some(cfg));
        }
    }
    Ok(None)
}

fn is_tls_cert_verification_error(err: &std::io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|tls_err| {
            matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
                    | rustls::Error::InvalidCertRevocationList(_)
            )
        })
}

/// Allowlist of TLS handshake errors that specifically indicate the peer is a plaintext
/// RustSQL listener (closing the socket or replying with a non-TLS `RS...` frame) rather
/// than a TLS server rejecting/failing verification or timing out.
fn is_plaintext_tls_rejection(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::TimedOut {
        return false;
    }
    if let Some(tls_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return matches!(
            tls_err,
            rustls::Error::InvalidMessage(
                rustls::InvalidMessage::InvalidContentType
                    | rustls::InvalidMessage::UnknownProtocolVersion
            )
        );
    }
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
    )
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
            } else if let Some(sys_cfg) = load_system_ca_tls_config()? {
                Some(sys_cfg)
            } else {
                return Err(RustSqlError::Config(
                    "tls=require needs ca_pem in DSN, connect_with_ca_pem(), connect_with_tls_config(), or a system CA bundle"
                        .to_string(),
                ));
            }
        }
        (TlsMode::Prefer, None) => {
            if let Some(ref ca_path) = dsn.ca_pem {
                Some(build_tls_config_from_ca_pem(ca_path)?)
            } else {
                load_system_ca_tls_config()?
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
                    && is_plaintext_tls_rejection(&e) =>
            {
                let plain_tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| RustSqlError::Timeout(format!("connect timeout to {addr}")))??;
                let _ = plain_tcp.set_nodelay(true);
                Ok(ClientStream::Plain(plain_tcp))
            }
            Ok(Err(e)) if is_tls_cert_verification_error(&e) => {
                // Map certificate verification failures to Config so multi-host failover
                // fails fast instead of silently dialing subsequent endpoints.
                Err(RustSqlError::Config(format!("TLS handshake failed: {e}")))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tls_prefer_does_not_downgrade_on_tls_alert_and_attempts_tls_with_system_ca() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = accepts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let mut peek = [0u8; 2];
                let _ = sock.read_exact(&mut peek).await;
                if n == 1 {
                    // Reply with a valid TLS 1.2 fatal handshake_failure alert (0x15 0x03 0x03 0x00 0x02 0x02 0x28).
                    // If the client sent plaintext instead of ClientHello, this proves tls=prefer skipped TLS!
                    assert_eq!(
                        peek[0], 0x16,
                        "tls=prefer must attempt TLS ClientHello first instead of plaintext, got {:02x?}",
                        peek
                    );
                    let _ = sock
                        .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                        .await;
                    let _ = sock.flush().await;
                }
            }
        });

        let dsn = Dsn::parse(&format!(
            "rustsql://root:root@{addr}/default?tls=prefer&timeout_ms=1500"
        ))
        .unwrap();
        let ep = &dsn.effective_endpoints()[0];
        let res = connect_endpoint(ep, &dsn, None, Duration::from_millis(1500)).await;
        assert!(
            res.is_err(),
            "tls=prefer receiving a TLS fatal alert must fail closed, not downgrade to plaintext"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "tls=prefer must not open a second plaintext TCP connection after a TLS alert"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn tls_prefer_falls_back_to_plaintext_when_peer_rejects_client_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let srv = tokio::spawn(async move {
            // Connection 1: simulate a plaintext RustSQL listener closing upon seeing non-"RS" bytes.
            if let Ok((mut sock, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let mut peek = [0u8; 2];
                let _ = sock.read_exact(&mut peek).await;
                assert_eq!(peek[0], 0x16, "first attempt must send TLS ClientHello");
                drop(sock);
            }
            // Connection 2: plaintext fallback succeeds.
            if let Ok((_sock, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
            }
        });

        let dsn = Dsn::parse(&format!(
            "rustsql://root:root@{addr}/default?tls=prefer&timeout_ms=1500"
        ))
        .unwrap();
        let ep = &dsn.effective_endpoints()[0];
        let stream = connect_endpoint(ep, &dsn, None, Duration::from_millis(1500))
            .await
            .expect("tls=prefer must fall back to plaintext when peer closes on ClientHello");
        assert!(matches!(stream, ClientStream::Plain(_)));
        srv.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn cert_verification_error_is_classified_for_failover_fail_fast() {
        let cert_io = std::io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert!(is_tls_cert_verification_error(&cert_io));
        assert!(!is_plaintext_tls_rejection(&cert_io));

        let alert_io = std::io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure,
        ));
        assert!(!is_plaintext_tls_rejection(&alert_io));

        // Explicit invalid SSL_CERT_FILE must fail closed with Config error (never fall back to OS CAs or plaintext).
        let env_err = load_system_ca_tls_config_with_env(Some(std::ffi::OsStr::new(
            "/nonexistent/rustsql_bad_ssl_cert_file.pem",
        )))
        .unwrap_err();
        assert!(matches!(env_err, RustSqlError::Config(_)));
        // Real host CA bundle via SSL_CERT_FILE must load cleanly via add_parsable_certificates.
        if Path::new("/etc/ssl/cert.pem").exists() {
            assert!(
                load_system_ca_tls_config_with_env(Some(std::ffi::OsStr::new("/etc/ssl/cert.pem")))
                    .unwrap()
                    .is_some()
            );
        }
    }
}
