use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RustSqlError>;

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum RustSqlError {
    #[error("SQLite error ({code}): {message}")]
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
