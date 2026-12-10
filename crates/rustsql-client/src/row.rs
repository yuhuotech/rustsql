use rustsql_common::{ColumnMeta, Result, RustSqlError, SqlValue};
use std::sync::Arc;

/// Type-safe extraction from a [`SqlValue`] cell.
pub trait FromSqlValue: Sized {
    fn from_sql_value(val: &SqlValue) -> Result<Self>;
}

impl FromSqlValue for SqlValue {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        Ok(val.clone())
    }
}

impl FromSqlValue for i64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Integer(v) => Ok(*v),
            other => Err(RustSqlError::Protocol(format!(
                "expected INTEGER, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for i32 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        i32::try_from(v).map_err(|_| RustSqlError::Protocol(format!("i32 overflow: {v}")))
    }
}

impl FromSqlValue for u64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        u64::try_from(v).map_err(|_| RustSqlError::Protocol(format!("negative u64: {v}")))
    }
}

impl FromSqlValue for usize {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        let v = i64::from_sql_value(val)?;
        usize::try_from(v).map_err(|_| RustSqlError::Protocol(format!("usize overflow: {v}")))
    }
}

impl FromSqlValue for f64 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Real(v) => Ok(*v),
            SqlValue::Integer(v) => Ok(*v as f64),
            other => Err(RustSqlError::Protocol(format!(
                "expected REAL, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for f32 {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        Ok(f64::from_sql_value(val)? as f32)
    }
}

impl FromSqlValue for bool {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Integer(v) => Ok(*v != 0),
            other => Err(RustSqlError::Protocol(format!(
                "expected INTEGER/BOOL, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for String {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Text(s) => Ok(s.clone()),
            other => Err(RustSqlError::Protocol(format!(
                "expected TEXT, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Blob(b) => Ok(b.clone()),
            SqlValue::Text(s) => Ok(s.as_bytes().to_vec()),
            other => Err(RustSqlError::Protocol(format!(
                "expected BLOB, got {}",
                other.sqlite_typeof()
            ))),
        }
    }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(val: &SqlValue) -> Result<Self> {
        match val {
            SqlValue::Null => Ok(None),
            other => Ok(Some(T::from_sql_value(other)?)),
        }
    }
}

/// A single result row with column metadata for index- or name-based extraction.
#[derive(Debug, Clone)]
pub struct Row {
    pub(crate) columns: Arc<Vec<ColumnMeta>>,
    pub(crate) values: Vec<SqlValue>,
}

impl Row {
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn columns(&self) -> &[ColumnMeta] {
        &self.columns
    }

    pub fn column_names(&self) -> Vec<&str> {
        self.columns.iter().map(|c| c.name.as_str()).collect()
    }

    pub fn values(&self) -> &[SqlValue] {
        &self.values
    }

    pub fn get<T: FromSqlValue>(&self, idx: usize) -> Result<T> {
        let val = self.values.get(idx).ok_or_else(|| {
            RustSqlError::Protocol(format!(
                "column index {idx} out of bounds (len={})",
                self.values.len()
            ))
        })?;
        T::from_sql_value(val)
    }

    pub fn get_by_name<T: FromSqlValue>(&self, name: &str) -> Result<T> {
        let idx = self
            .columns
            .iter()
            .position(|c| c.name == name)
            .or_else(|| {
                self.columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(name))
            })
            .ok_or_else(|| RustSqlError::Protocol(format!("column '{name}' not found")))?;
        self.get(idx)
    }
}
