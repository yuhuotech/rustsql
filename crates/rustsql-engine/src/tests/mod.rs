mod federated_doris_tests;
mod fts_vector_tests;
mod olap_tests;
mod regression_round1_tests;
mod regression_round2_tests;
mod writer_tests;

use crate::{ChangeSink, RowChange};
use parking_lot::Mutex;
use rusqlite::Connection;
use rustsql_common::{EngineKind, QueryResult, Result, SqlValue};

pub(super) struct RecordingSink {
    pub(super) events: Mutex<Vec<(u64, Vec<RowChange>)>>,
    pub(super) schema_changes: Mutex<Vec<i64>>,
}

impl ChangeSink for RecordingSink {
    fn on_commit(&self, _conn: &Connection, changes: Vec<RowChange>, committed_seq: u64) {
        self.events.lock().push((committed_seq, changes));
    }
    fn on_schema_change(&self, _conn: &Connection, new_schema_version: i64) {
        self.schema_changes.lock().push(new_schema_version);
    }
    fn on_optimize_table(&self, _conn: &Connection, _table: Option<&str>) -> Result<()> {
        Ok(())
    }
}

pub(super) fn extract_rows(res: QueryResult) -> (EngineKind, Vec<Vec<SqlValue>>) {
    match res {
        QueryResult::Rows { engine, rows, .. } => (engine, rows),
        other => panic!("expected rows, got {other:?}"),
    }
}
