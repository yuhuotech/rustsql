use rustsql_common::{EngineHint, Result, RustSqlError};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    #[default]
    Off,
    Prefer,
    Require,
    Insecure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dsn {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub database: String,
    pub tls: TlsMode,
    pub ca_pem: Option<String>,
    pub timeout_ms: u64,
    pub engine_hint: EngineHint,
}

impl Dsn {
    /// Parse `rustsql://[user[:password]@]host[:port][/database][?tls=...&ca_pem=...&timeout_ms=...&engine=...]`.
    pub fn parse(input: &str) -> Result<Self> {
        let url = Url::parse(input)
            .map_err(|e| RustSqlError::Config(format!("invalid rustsql DSN: {e}")))?;

        if url.scheme() != "rustsql" {
            return Err(RustSqlError::Config(format!(
                "unsupported DSN scheme '{}', expected 'rustsql'",
                url.scheme()
            )));
        }

        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| RustSqlError::Config("DSN missing host".to_string()))?
            .to_string();
        let port = match url.port() {
            Some(0) => {
                return Err(RustSqlError::Config(
                    "invalid port 0 in DSN: must be in 1..=65535".to_string(),
                ));
            }
            Some(p) => p,
            None => 6330,
        };
        let username = if url.username().is_empty() {
            "root".to_string()
        } else {
            percent_decode_simple(url.username())
        };
        let password = url
            .password()
            .map(percent_decode_simple)
            .unwrap_or_default();
        let database = url
            .path()
            .trim_start_matches('/')
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(percent_decode_simple)
            .unwrap_or_else(|| "default".to_string());

        let mut tls = TlsMode::Off;
        let mut tls_explicit = false;
        let mut ca_pem: Option<String> = None;
        let mut timeout_ms = 10_000u64;
        let mut engine_hint = EngineHint::Auto;

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "tls" => {
                    tls_explicit = true;
                    tls = match v.to_ascii_lowercase().as_str() {
                        "require" | "true" | "1" | "on" => TlsMode::Require,
                        "prefer" => TlsMode::Prefer,
                        "insecure" => TlsMode::Insecure,
                        "" | "off" | "false" | "0" => TlsMode::Off,
                        other => {
                            return Err(RustSqlError::Config(format!(
                                "invalid tls mode '{other}': expected off|prefer|require|insecure"
                            )));
                        }
                    };
                }
                "ca_pem" => {
                    if v.is_empty() {
                        return Err(RustSqlError::Config(
                            "ca_pem parameter must not be empty".to_string(),
                        ));
                    }
                    ca_pem = Some(v.into_owned());
                }
                "timeout_ms" => {
                    timeout_ms = v
                        .parse()
                        .map_err(|_| RustSqlError::Config(format!("invalid timeout_ms: {v}")))?;
                    if timeout_ms == 0 {
                        return Err(RustSqlError::Config("timeout_ms must be > 0".to_string()));
                    }
                }
                "engine" => {
                    engine_hint = match v.to_ascii_lowercase().as_str() {
                        "olap" => EngineHint::Olap,
                        "sqlite" => EngineHint::Sqlite,
                        "" | "auto" => EngineHint::Auto,
                        other => {
                            return Err(RustSqlError::Config(format!(
                                "invalid engine hint '{other}': expected auto|olap|sqlite"
                            )));
                        }
                    };
                }
                _ => {}
            }
        }

        if ca_pem.is_some() && !tls_explicit {
            tls = TlsMode::Require;
        }

        Ok(Self {
            host,
            port,
            username,
            password,
            database,
            tls,
            ca_pem,
            timeout_ms,
            engine_hint,
        })
    }

    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Host name suitable for TLS SNI / IP SAN verification (strips IPv6 brackets `[...]`).
    pub fn tls_server_name(&self) -> &str {
        self.host.trim_matches(['[', ']'])
    }
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dsn_full() {
        let dsn = Dsn::parse(
            "rustsql://admin:s3cr%40t@172.16.1.1:6330/analytics?tls=require&timeout_ms=3000&engine=olap",
        )
        .unwrap();
        assert_eq!(dsn.username, "admin");
        assert_eq!(dsn.password, "s3cr@t");
        assert_eq!(dsn.host, "172.16.1.1");
        assert_eq!(dsn.port, 6330);
        assert_eq!(dsn.database, "analytics");
        assert_eq!(dsn.tls, TlsMode::Require);
        assert_eq!(dsn.timeout_ms, 3000);
        assert_eq!(dsn.engine_hint, EngineHint::Olap);

        let insecure = Dsn::parse("rustsql://127.0.0.1/my%5Fdb?tls=insecure").unwrap();
        assert_eq!(insecure.tls, TlsMode::Insecure);
        assert_eq!(insecure.database, "my_db");
        assert!(Dsn::parse("rustsql://127.0.0.1/default?tls=bogus").is_err());
        assert!(Dsn::parse("rustsql://127.0.0.1:0/default").is_err());

        let v6 = Dsn::parse("rustsql://[::1]:6330/default?tls=1&ca_pem=/tmp/ca.pem").unwrap();
        assert_eq!(v6.addr(), "[::1]:6330");
        assert_eq!(v6.tls_server_name(), "::1");
        assert_eq!(v6.ca_pem.as_deref(), Some("/tmp/ca.pem"));

        // FIX-06a: ca_pem without explicit tls implies Require; explicit tls=off is respected
        let implicit_tls = Dsn::parse("rustsql://127.0.0.1/default?ca_pem=/tmp/ca.pem").unwrap();
        assert_eq!(implicit_tls.tls, TlsMode::Require);
        let explicit_off =
            Dsn::parse("rustsql://127.0.0.1/default?tls=off&ca_pem=/tmp/ca.pem").unwrap();
        assert_eq!(explicit_off.tls, TlsMode::Off);
    }
}
