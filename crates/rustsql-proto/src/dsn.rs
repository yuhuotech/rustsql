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
pub struct DsnEndpoint {
    pub host: String,
    pub port: u16,
}

impl DsnEndpoint {
    pub fn addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn tls_server_name(&self) -> &str {
        self.host.trim_matches(['[', ']'])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dsn {
    pub host: String,
    pub port: u16,
    /// Ordered failover endpoints (`rustsql://user:pass@host1:6330,host2:6330/db`).
    /// Always non-empty when created via `Dsn::parse`; `endpoints[0]` matches `(host, port)`.
    pub endpoints: Vec<DsnEndpoint>,
    pub username: String,
    pub password: String,
    pub database: String,
    pub tls: TlsMode,
    pub ca_pem: Option<String>,
    pub timeout_ms: u64,
    pub engine_hint: EngineHint,
}

fn split_multi_host_dsn(input: &str) -> Result<(String, Vec<DsnEndpoint>)> {
    let Some(rest) = input.strip_prefix("rustsql://") else {
        // Let `Url::parse` emit the standard scheme error message.
        return Ok((input.to_string(), Vec::new()));
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let suffix = &rest[auth_end..];
    let (userinfo, hosts_part) = match authority.rfind('@') {
        Some(at) => (&authority[..=at], &authority[at + 1..]),
        None => ("", authority),
    };
    if !hosts_part.contains(',') {
        return Ok((input.to_string(), Vec::new()));
    }

    let mut endpoints = Vec::new();
    let mut first_raw = String::new();
    for raw_ep in hosts_part.split(',') {
        let ep = raw_ep.trim();
        if ep.is_empty() {
            return Err(RustSqlError::Config(
                "empty host entry in multi-host DSN".to_string(),
            ));
        }
        let parsed = parse_single_endpoint(ep)?;
        if first_raw.is_empty() {
            first_raw = ep.to_string();
        }
        endpoints.push(parsed);
    }
    let normalized = format!("rustsql://{userinfo}{first_raw}{suffix}");
    Ok((normalized, endpoints))
}

fn parse_single_endpoint(ep: &str) -> Result<DsnEndpoint> {
    if let Some(after_lbrack) = ep.strip_prefix('[') {
        let Some(rbrack) = after_lbrack.find(']') else {
            return Err(RustSqlError::Config(format!(
                "unclosed IPv6 bracket in DSN endpoint '{ep}'"
            )));
        };
        let inner = &after_lbrack[..rbrack];
        if inner.is_empty() {
            return Err(RustSqlError::Config("DSN missing IPv6 host".to_string()));
        }
        let rest = &after_lbrack[rbrack + 1..];
        let port = if rest.is_empty() {
            6330
        } else if let Some(p_str) = rest.strip_prefix(':') {
            parse_port(p_str)?
        } else {
            return Err(RustSqlError::Config(format!(
                "invalid IPv6 endpoint '{ep}' in DSN"
            )));
        };
        return Ok(DsnEndpoint {
            host: format!("[{inner}]"),
            port,
        });
    }

    if let Some((h, p_str)) = ep.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(RustSqlError::Config(format!(
                "invalid host endpoint '{ep}' in DSN (bracket IPv6 addresses with [...])"
            )));
        }
        let port = parse_port(p_str)?;
        Ok(DsnEndpoint {
            host: h.to_string(),
            port,
        })
    } else {
        Ok(DsnEndpoint {
            host: ep.to_string(),
            port: 6330,
        })
    }
}

fn parse_port(p_str: &str) -> Result<u16> {
    let port: u16 = p_str
        .parse()
        .map_err(|_| RustSqlError::Config(format!("invalid port '{p_str}' in DSN")))?;
    if port == 0 {
        return Err(RustSqlError::Config(
            "invalid port 0 in DSN: must be in 1..=65535".to_string(),
        ));
    }
    Ok(port)
}

impl Dsn {
    /// Parse `rustsql://[user[:password]@]host1[:port1][,host2[:port2]...][/database][?tls=...&ca_pem=...&timeout_ms=...&engine=...]`.
    pub fn parse(input: &str) -> Result<Self> {
        let (normalized, mut endpoints) = split_multi_host_dsn(input)?;
        let url = Url::parse(&normalized)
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
        if endpoints.is_empty() {
            endpoints.push(DsnEndpoint {
                host: host.clone(),
                port,
            });
        } else {
            endpoints[0] = DsnEndpoint {
                host: host.clone(),
                port,
            };
        }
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
            endpoints,
            username,
            password,
            database,
            tls,
            ca_pem,
            timeout_ms,
            engine_hint,
        })
    }

    pub fn effective_endpoints(&self) -> Vec<DsnEndpoint> {
        if self.endpoints.is_empty() {
            vec![DsnEndpoint {
                host: self.host.clone(),
                port: self.port,
            }]
        } else {
            self.endpoints.clone()
        }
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

        let multi = Dsn::parse(
            "rustsql://admin:pw@10.0.0.1:6330,10.0.0.2:6331,10.0.0.3/analytics?tls=require&ca_pem=/tmp/ca.pem",
        )
        .unwrap();
        assert_eq!(multi.host, "10.0.0.1");
        assert_eq!(multi.port, 6330);
        assert_eq!(multi.endpoints.len(), 3);
        assert_eq!(multi.endpoints[0].addr(), "10.0.0.1:6330");
        assert_eq!(multi.endpoints[1].addr(), "10.0.0.2:6331");
        assert_eq!(multi.endpoints[2].addr(), "10.0.0.3:6330");
        assert_eq!(multi.database, "analytics");

        let multi_v6 = Dsn::parse("rustsql://[::1]:6330,[::1]:6331/default").unwrap();
        assert_eq!(multi_v6.endpoints.len(), 2);
        assert_eq!(multi_v6.endpoints[1].addr(), "[::1]:6331");
        assert_eq!(multi_v6.endpoints[1].tls_server_name(), "::1");

        assert!(Dsn::parse("rustsql://10.0.0.1:6330,,10.0.0.2:6330/default").is_err());
        assert!(Dsn::parse("rustsql://10.0.0.1:6330,10.0.0.2:0/default").is_err());
    }
}
