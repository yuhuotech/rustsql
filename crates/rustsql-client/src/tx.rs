use crate::client::{Client, PreparedHandle};
use crate::row::{FromSqlValue, Row};
use rustsql_common::{EngineHint, QueryParams, QueryResult, Result};

/// RAII transaction guard. If dropped without calling [`commit`](Self::commit) or
/// [`rollback`](Self::rollback), the underlying [`Client`] deterministically executes
/// `ROLLBACK` before its next operation.
pub struct Transaction<'a> {
    client: &'a mut Client,
    finished: bool,
}

impl<'a> Transaction<'a> {
    pub(crate) fn new(client: &'a mut Client) -> Self {
        Self {
            client,
            finished: false,
        }
    }

    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.client.query(sql, params).await
    }

    pub async fn query_with_hint(
        &mut self,
        sql: &str,
        params: QueryParams,
        hint: EngineHint,
    ) -> Result<QueryResult> {
        self.client.query_with_hint(sql, params, hint).await
    }

    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        self.client.execute(sql, params).await
    }

    pub async fn execute_batch(&mut self, sql: &str) -> Result<()> {
        self.client.execute_batch(sql).await
    }

    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.client.query_rows(sql, params).await
    }

    pub async fn query_map<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Vec<T>>
    where
        F: FnMut(&Row) -> Result<T>,
    {
        self.client.query_map(sql, params, f).await
    }

    pub async fn query_row<T, F>(&mut self, sql: &str, params: QueryParams, f: F) -> Result<T>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.client.query_row(sql, params, f).await
    }

    pub async fn query_optional<T, F>(
        &mut self,
        sql: &str,
        params: QueryParams,
        f: F,
    ) -> Result<Option<T>>
    where
        F: FnOnce(&Row) -> Result<T>,
    {
        self.client.query_optional(sql, params, f).await
    }

    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.client.query_scalar(sql, params).await
    }

    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedHandle> {
        self.client.prepare(sql).await
    }

    pub async fn execute_prepared(
        &mut self,
        stmt: &PreparedHandle,
        params: QueryParams,
    ) -> Result<QueryResult> {
        self.client.execute_prepared(stmt, params).await
    }

    pub async fn close_prepared(&mut self, stmt: PreparedHandle) -> Result<()> {
        self.client.close_prepared(stmt).await
    }

    /// Create a nested RAII savepoint inside this transaction.
    pub async fn savepoint(&mut self, name: &str) -> Result<Savepoint<'_>> {
        create_savepoint(self.client, name).await
    }

    pub async fn commit(mut self) -> Result<()> {
        self.client.flush_pending_cleanup().await?;
        self.client
            .send_query_raw("COMMIT", QueryParams::None, EngineHint::Sqlite)
            .await?;
        // Only clear transaction flags after COMMIT succeeds; if COMMIT failed, Drop sets
        // `pending_rollback = true` and keeps `in_transaction = true` so the pool never reuses it.
        self.finished = true;
        self.client.in_transaction = false;
        self.client.explicit_tx = false;
        self.client.savepoints.clear();
        Ok(())
    }

    pub async fn rollback(mut self) -> Result<()> {
        self.client.pending_savepoint_rollbacks.clear();
        match self
            .client
            .send_query_raw("ROLLBACK", QueryParams::None, EngineHint::Sqlite)
            .await
        {
            Ok(_) => {}
            Err(rustsql_common::RustSqlError::Sqlite { ref message, .. })
                if message
                    .to_ascii_lowercase()
                    .contains("no transaction is active") => {}
            Err(e) => return Err(e),
        }
        self.finished = true;
        self.client.pending_rollback = false;
        self.client.in_transaction = false;
        self.client.explicit_tx = false;
        self.client.savepoints.clear();
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.pending_rollback = true;
            self.client.pending_savepoint_rollbacks.clear();
        }
    }
}

/// RAII nested savepoint guard. Dropping without calling [`commit`](Self::commit) or
/// [`rollback`](Self::rollback) automatically rolls back and releases the savepoint before
/// the next statement on the connection.
pub struct Savepoint<'a> {
    client: &'a mut Client,
    name: String,
    pending_base_len: usize,
    finished: bool,
}

impl<'a> Savepoint<'a> {
    pub async fn execute(&mut self, sql: &str, params: QueryParams) -> Result<(u64, i64)> {
        self.client.execute(sql, params).await
    }

    pub async fn query(&mut self, sql: &str, params: QueryParams) -> Result<QueryResult> {
        self.client.query(sql, params).await
    }

    pub async fn query_rows(&mut self, sql: &str, params: QueryParams) -> Result<Vec<Row>> {
        self.client.query_rows(sql, params).await
    }

    pub async fn query_scalar<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: QueryParams,
    ) -> Result<T> {
        self.client.query_scalar(sql, params).await
    }

    pub async fn savepoint(&mut self, name: &str) -> Result<Savepoint<'_>> {
        create_savepoint(self.client, name).await
    }

    pub async fn commit(mut self) -> Result<()> {
        self.client.flush_pending_cleanup().await?;
        let escaped = escape_ident(&self.name);
        self.client
            .send_query_raw(
                &format!("RELEASE SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.finished = true;
        self.client.release_savepoint_name(&self.name);
        Ok(())
    }

    pub async fn rollback(mut self) -> Result<()> {
        // Rolling back to this outer savepoint supersedes any pending inner savepoint rollbacks.
        self.client
            .pending_savepoint_rollbacks
            .truncate(self.pending_base_len);
        let escaped = escape_ident(&self.name);
        self.client
            .send_query_raw(
                &format!("ROLLBACK TO SAVEPOINT \"{escaped}\"; RELEASE SAVEPOINT \"{escaped}\""),
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await?;
        self.finished = true;
        self.client.release_savepoint_name(&self.name);
        Ok(())
    }
}

impl Drop for Savepoint<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.pending_savepoint_rollbacks.push(self.name.clone());
        }
    }
}

async fn create_savepoint<'a>(client: &'a mut Client, name: &str) -> Result<Savepoint<'a>> {
    client.flush_pending_cleanup().await?;
    let escaped = escape_ident(name);
    client
        .send_query_raw(
            &format!("SAVEPOINT \"{escaped}\""),
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await?;
    client.push_savepoint_name(name);
    let pending_base_len = client.pending_savepoint_rollbacks.len();
    Ok(Savepoint {
        client,
        name: name.to_string(),
        pending_base_len,
        finished: false,
    })
}

pub(crate) fn escape_ident(name: &str) -> String {
    name.replace('"', "\"\"")
}
