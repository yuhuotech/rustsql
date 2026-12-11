use crate::SqlValue;
use serde::{Deserialize, Serialize};

/// Official SQLite 3.1 column type affinity rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnAffinity {
    Integer,
    Text,
    Blob,
    Real,
    Numeric,
}

impl ColumnAffinity {
    /// Determine SQLite column affinity from a declared column type string
    /// per https://www.sqlite.org/datatype3.html#determination_of_column_affinity
    pub fn from_decl_type(decl_type: &str) -> Self {
        let upper = decl_type.to_ascii_uppercase();
        if upper.contains("INT") {
            Self::Integer
        } else if upper.contains("CHAR") || upper.contains("CLOB") || upper.contains("TEXT") {
            Self::Text
        } else if upper.is_empty() || upper.contains("BLOB") {
            Self::Blob
        } else if upper.contains("REAL") || upper.contains("FLOA") || upper.contains("DOUB") {
            Self::Real
        } else {
            Self::Numeric
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnMeta {
    pub name: String,
    pub decl_type: String,
    pub affinity: ColumnAffinity,
}

impl ColumnMeta {
    pub fn new(name: impl Into<String>, decl_type: impl Into<String>) -> Self {
        let decl_type = decl_type.into();
        let affinity = ColumnAffinity::from_decl_type(&decl_type);
        Self {
            name: name.into(),
            decl_type,
            affinity,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EngineKind {
    Sqlite = 0,
    Olap = 1,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "SQLITE",
            Self::Olap => "OLAP",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Olap,
            _ => Self::Sqlite,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum EngineHint {
    #[default]
    Auto = 0,
    Olap = 1,
    Sqlite = 2,
}

impl EngineHint {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Olap,
            2 => Self::Sqlite,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum QueryParams {
    #[default]
    None,
    Positional(Vec<SqlValue>),
    Named(Vec<(String, SqlValue)>),
}

impl QueryParams {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::Positional(v) => v.is_empty(),
            Self::Named(v) => v.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum QueryResult {
    Rows {
        columns: Vec<ColumnMeta>,
        rows: Vec<Vec<SqlValue>>,
        engine: EngineKind,
        elapsed_us: u64,
    },
    Exec {
        rows_affected: u64,
        last_insert_rowid: i64,
        engine: EngineKind,
        elapsed_us: u64,
    },
}

impl QueryResult {
    pub fn engine(&self) -> EngineKind {
        match self {
            Self::Rows { engine, .. } | Self::Exec { engine, .. } => *engine,
        }
    }

    pub fn elapsed_us(&self) -> u64 {
        match self {
            Self::Rows { elapsed_us, .. } | Self::Exec { elapsed_us, .. } => *elapsed_us,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableStats {
    pub database: String,
    pub table_name: String,
    pub total_rows: u64,
    pub segments: usize,
    pub delta_rows: u64,
    pub deleted_rows: u64,
    pub dirty_columns: Vec<String>,
    pub columnar_ready: bool,
    pub committed_seq: u64,
    pub flushed_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseStats {
    pub name: String,
    pub sqlite_queries: u64,
    pub olap_queries: u64,
    pub write_batches: u64,
    pub write_ops: u64,
    pub tables: Vec<TableStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStats {
    pub active_connections: u64,
    pub databases: Vec<DatabaseStats>,
}
