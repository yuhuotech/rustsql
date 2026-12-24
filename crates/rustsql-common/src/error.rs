use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RustSqlError>;

/// Tracing target dedicated to slow query logs (`slow.log`).
pub const SLOW_QUERY_LOG_TARGET: &str = "rustsql::slow_query";

/// Tracing target dedicated to client query / protocol / auth error logs (`error.log`, `source=query`).
pub const QUERY_ERROR_LOG_TARGET: &str = "rustsql::query_error";

/// Tracing target dedicated to structured security & governance audit logs (`audit.log`).
pub const SECURITY_AUDIT_LOG_TARGET: &str = "rustsql::security_audit";

/// Normalize newlines/excess whitespace and truncate SQL safely on a UTF-8 char boundary for logs.
pub fn truncate_sql_for_log(sql: &str, max_bytes: usize) -> String {
    let limit = max_bytes.max(64);
    let mut compact = String::with_capacity(sql.len().min(limit + 32));
    let mut prev_ws = false;
    for ch in sql.trim().chars() {
        let out_ch = if ch.is_whitespace() { ' ' } else { ch };
        if out_ch == ' ' {
            if prev_ws {
                continue;
            }
            prev_ws = true;
        } else {
            prev_ws = false;
        }
        if compact.len() + out_ch.len_utf8() > limit {
            compact.push_str("...[truncated]");
            return compact;
        }
        compact.push(out_ch);
    }
    compact
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum RustSqlError {
    #[error("RustSQL error ({code}): {message}")]
    Sqlite { code: i32, message: String },

    #[error("OLAP execution error: {0}")]
    Olap(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("Permission denied: {0}")]
    Permission(String),

    #[error("Database not found: {0}")]
    DatabaseNotFound(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Timeout: {0}")]
    Timeout(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("Cluster error: {0}")]
    Cluster(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl RustSqlError {
    pub fn error_code(&self) -> u32 {
        match self {
            Self::Sqlite { .. } => 1001,
            Self::Olap(_) => 1002,
            Self::Protocol(_) => 1003,
            Self::Auth(_) => 1004,
            Self::Permission(_) => 1005,
            Self::DatabaseNotFound(_) => 1006,
            Self::Config(_) => 1007,
            Self::Timeout(_) => 1008,
            Self::Io(_) => 1009,
            Self::Cluster(_) => 1010,
            Self::Internal(_) => 1999,
        }
    }

    pub fn sqlite_code(&self) -> i32 {
        match self {
            Self::Sqlite { code, .. } => *code,
            _ => 0,
        }
    }
}

impl From<std::io::Error> for RustSqlError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_uses_rustsql_branding_and_codes() {
        let err = RustSqlError::Sqlite {
            code: 1,
            message: "no such table: users".to_string(),
        };
        let msg = err.to_string();
        assert_eq!(msg, "RustSQL error (1): no such table: users");
        assert!(!msg.contains("SQLite"));
        assert_eq!(err.error_code(), 1001);
        assert_eq!(err.sqlite_code(), 1);
        assert_eq!(RustSqlError::Olap("x".into()).error_code(), 1002);
        assert_eq!(RustSqlError::Protocol("bad".into()).error_code(), 1003);
        assert_eq!(RustSqlError::Protocol("bad".into()).sqlite_code(), 0);
        assert_eq!(RustSqlError::Auth("a".into()).error_code(), 1004);
        assert_eq!(RustSqlError::Permission("p".into()).error_code(), 1005);
        assert_eq!(RustSqlError::DatabaseNotFound("d".into()).error_code(), 1006);
        assert_eq!(RustSqlError::Config("c".into()).error_code(), 1007);
        assert_eq!(RustSqlError::Timeout("t".into()).error_code(), 1008);
        assert_eq!(
            RustSqlError::from(std::io::Error::other("disk")).error_code(),
            1009
        );
        assert_eq!(RustSqlError::Cluster("r".into()).error_code(), 1010);
        assert_eq!(RustSqlError::Internal("i".into()).error_code(), 1999);
    }

    #[test]
    fn truncate_sql_for_log_collapses_whitespace_and_respects_utf8() {
        let sql = "SELECT  '你好世界'\n  FROM\tusers   WHERE id = 1";
        assert_eq!(
            truncate_sql_for_log(sql, 256),
            "SELECT '你好世界' FROM users WHERE id = 1"
        );
        let long_utf8 = format!("SELECT '{}'", "中".repeat(40));
        let truncated = truncate_sql_for_log(&long_utf8, 64);
        assert!(truncated.ends_with("...[truncated]"));
        assert!(truncated.len() <= 64 + "...[truncated]".len());
    }
}
