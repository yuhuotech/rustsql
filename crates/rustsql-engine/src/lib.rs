pub mod backend;
pub mod cdc;
pub mod columnar;
pub mod det_vfs;
pub mod federated;
pub mod fts_zh;
pub mod manager;
pub mod mysql_udfs;
pub mod olap;
pub mod reader_pool;
pub mod router;
pub mod security;
pub mod sqlite_util;
pub mod vector_udfs;
pub mod writer;

pub use backend::{QueryBackend, StandaloneBackend};
pub use columnar::ColumnarStore;
pub use manager::{Database, DatabaseManager, is_federated_view_ddl};
pub use olap::OlapEngine;
pub use reader_pool::ReaderPool;
pub use security::{SecurityManager, SessionAuthContext};
pub use writer::{ChangeSink, DeterministicSqlItem, NoopChangeSink, RowChange, WriterHandle};

#[cfg(test)]
mod tests;
