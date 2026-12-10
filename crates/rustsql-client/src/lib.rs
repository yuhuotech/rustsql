mod backup;
mod client;
mod pool;
mod row;
mod transport;
mod tx;

pub use client::{Client, PreparedHandle};
pub use pool::{ClientPool, PooledClient};
pub use row::{FromSqlValue, Row};
pub use rustsql_common::{
    ColumnMeta, EngineHint, EngineKind, QueryParams, QueryResult, Result, RustSqlError, SqlValue,
};
pub use transport::build_tls_config_from_ca_pem;
pub use tx::{Savepoint, Transaction};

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
