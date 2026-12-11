use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustsql_common::{Result, RustSqlError, TlsConfig};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub fn build_tls_acceptor(cfg: &TlsConfig) -> Result<Option<TlsAcceptor>> {
    if !cfg.enabled {
        return Ok(None);
    }

    let cert_file = File::open(&cfg.cert_path)
        .map_err(|e| RustSqlError::Config(format!("failed to open TLS cert: {e}")))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| RustSqlError::Config(format!("invalid TLS cert PEM: {e}")))?;

    let key_file = File::open(&cfg.key_path)
        .map_err(|e| RustSqlError::Config(format!("failed to open TLS key: {e}")))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| RustSqlError::Config(format!("invalid TLS key PEM: {e}")))?
        .ok_or_else(|| RustSqlError::Config("no private key found in TLS key PEM".into()))?;

    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RustSqlError::Config(format!("rustls ServerConfig error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| RustSqlError::Config(format!("rustls ServerConfig error: {e}")))?;

    Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
}
