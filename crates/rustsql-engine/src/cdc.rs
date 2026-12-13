use crate::det_vfs;
use crate::sqlite_util::{map_sqlite_err, with_internal_meta_access};
use crate::writer::{RowChange, read_max_committed_seq};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as RusqliteValue};
use rustsql_common::{CdcBatch, CdcEvent, CdcOp, CdcStatus, Result, RustSqlError, SqlValue};
use std::collections::HashMap;

pub const MAX_CDC_FETCH_LIMIT: u32 = 10_000;
pub const MAX_CDC_WAIT_MS: u32 = 30_000;
pub const DEFAULT_PRUNE_BATCH_SIZE: usize = 10_000;
const MAX_SQL_IN_TABLES: usize = 900;

/// Ordered, schema-snapshotted CDC event staged inside an explicit transaction so:
/// - DML and DDL events commit in exact statement execution order;
/// - column names are captured before subsequent `DROP COLUMN` / `DROP TABLE` in the same tx;
/// - `ROLLBACK TO SAVEPOINT` cleanly truncates both DML and DDL events together.
#[derive(Debug, Clone)]
pub enum StagedCdcEvent {
    Dml {
        table: String,
        op: CdcOp,
        rowid: i64,
        old_rowid: i64,
        columns: Vec<String>,
        before: Option<Vec<SqlValue>>,
        after: Option<Vec<SqlValue>>,
    },
    Ddl {
        table: String,
        ddl_sql: String,
    },
}

struct ReadTxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> ReadTxGuard<'a> {
    fn begin(conn: &'a Connection) -> Result<Self> {
        if conn.is_autocommit() {
            conn.execute_batch("BEGIN DEFERRED")
                .map_err(map_sqlite_err)?;
            Ok(Self { conn, active: true })
        } else {
            Ok(Self {
                conn,
                active: false,
            })
        }
    }

    fn finish(mut self) {
        if self.active {
            let _ = self.conn.execute_batch("COMMIT");
            self.active = false;
        }
    }
}

impl Drop for ReadTxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK");
            self.active = false;
        }
    }
}

/// Initialize internal `_rustsql_cdc_meta` and `_rustsql_cdc_log` tables for a database.
/// Must be called on the writable connection when `cdc.enabled = true`.
pub fn init_cdc_tables(conn: &Connection) -> Result<()> {
    with_internal_meta_access(|| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _rustsql_cdc_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS _rustsql_cdc_log (
                event_id INTEGER PRIMARY KEY,
                committed_seq INTEGER NOT NULL,
                ts_ms INTEGER NOT NULL,
                table_name TEXT COLLATE NOCASE NOT NULL,
                op TEXT NOT NULL,
                rowid INTEGER NOT NULL,
                old_rowid INTEGER NOT NULL,
                columns_json TEXT NOT NULL,
                before_data BLOB,
                after_data BLOB,
                ddl_sql TEXT
            );
            CREATE INDEX IF NOT EXISTS _rustsql_cdc_log_tbl_idx
                ON _rustsql_cdc_log (table_name, event_id);
            CREATE INDEX IF NOT EXISTS _rustsql_cdc_log_ts_idx
                ON _rustsql_cdc_log (ts_ms, event_id);",
        )
        .map_err(map_sqlite_err)?;

        let uuid = format!(
            "rs-{:016x}{:016x}",
            det_vfs::next_random_u64(),
            det_vfs::next_random_u64()
        );
        conn.execute(
            "INSERT OR IGNORE INTO _rustsql_cdc_meta (k, v) VALUES ('db_uuid', ?1)",
            params![uuid],
        )
        .map_err(map_sqlite_err)?;
        conn.execute(
            "INSERT OR IGNORE INTO _rustsql_cdc_meta (k, v) VALUES ('pruned_through_id', '0')",
            [],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    })
}

fn cdc_tables_exist(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_rustsql_cdc_log' LIMIT 1",
        [],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

pub fn read_pruned_through_id(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT v FROM _rustsql_cdc_meta WHERE k = 'pruned_through_id'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| s.parse::<u64>().ok())
    .unwrap_or(0)
}

pub fn read_db_uuid(conn: &Connection) -> String {
    conn.query_row(
        "SELECT v FROM _rustsql_cdc_meta WHERE k = 'db_uuid'",
        [],
        |r| r.get::<_, String>(0),
    )
    .unwrap_or_default()
}

/// Returns the next monotonic `event_id` to assign (`max(MAX(event_id), pruned_through_id) + 1`).
pub fn read_next_event_id(conn: &Connection) -> u64 {
    if !cdc_tables_exist(conn) {
        return 1;
    }
    let max_in_log: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0) FROM _rustsql_cdc_log",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|v| v.max(0) as u64)
        .unwrap_or(0);
    let pruned = read_pruned_through_id(conn);
    max_in_log.max(pruned).saturating_add(1)
}

/// Compact lossless binary encoding for a row's `SqlValue` slice stored in `_rustsql_cdc_log`.
pub fn encode_sql_values(vals: &[SqlValue]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + vals.len() * 9);
    out.extend_from_slice(&(vals.len() as u32).to_be_bytes());
    for v in vals {
        match v {
            SqlValue::Null => out.push(0),
            SqlValue::Integer(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_be_bytes());
            }
            SqlValue::Real(f) => {
                out.push(2);
                out.extend_from_slice(&f.to_be_bytes());
            }
            SqlValue::Text(s) => {
                out.push(3);
                out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            SqlValue::Blob(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
    }
    out
}

/// Decode a compact binary `SqlValue` slice previously written by `encode_sql_values`.
pub fn decode_sql_values(data: &[u8]) -> Result<Vec<SqlValue>> {
    if data.len() < 4 {
        return Err(RustSqlError::Internal(
            "corrupt CDC row blob: truncated count".to_string(),
        ));
    }
    let count = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut pos = 4usize;
    if count > data.len().saturating_sub(pos) {
        return Err(RustSqlError::Internal(format!(
            "corrupt CDC row blob: column count {count} exceeds payload"
        )));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= data.len() {
            return Err(RustSqlError::Internal(
                "corrupt CDC row blob: unexpected EOF reading tag".to_string(),
            ));
        }
        let tag = data[pos];
        pos += 1;
        match tag {
            0 => out.push(SqlValue::Null),
            1 => {
                if pos + 8 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated integer".to_string(),
                    ));
                }
                let n = i64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(SqlValue::Integer(n));
            }
            2 => {
                if pos + 8 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated real".to_string(),
                    ));
                }
                let f = f64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(SqlValue::Real(f));
            }
            3 => {
                if pos + 4 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated text length".to_string(),
                    ));
                }
                let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated text bytes".to_string(),
                    ));
                }
                let s = String::from_utf8(data[pos..pos + len].to_vec()).map_err(|e| {
                    RustSqlError::Internal(format!("corrupt CDC row blob: invalid UTF-8: {e}"))
                })?;
                pos += len;
                out.push(SqlValue::Text(s));
            }
            4 => {
                if pos + 4 > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated blob length".to_string(),
                    ));
                }
                let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > data.len() {
                    return Err(RustSqlError::Internal(
                        "corrupt CDC row blob: truncated blob bytes".to_string(),
                    ));
                }
                out.push(SqlValue::Blob(data[pos..pos + len].to_vec()));
                pos += len;
            }
            other => {
                return Err(RustSqlError::Internal(format!(
                    "corrupt CDC row blob: unknown value tag {other}"
                )));
            }
        }
    }
    Ok(out)
}

fn query_table_physical_columns(conn: &Connection, table: &str) -> Vec<String> {
    let escaped = table.replace('"', "\"\"");
    let sql = format!("PRAGMA table_xinfo(\"{escaped}\")");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let name: String = row.get(1)?;
        let hidden: i64 = row.get(6).unwrap_or(0);
        Ok((name, hidden))
    }) else {
        return Vec::new();
    };
    let mut cols = Vec::new();
    for r in rows.flatten() {
        // hidden == 0 (normal) and hidden == 3 (stored generated) exist in SQLite record layout;
        // hidden == 2 (virtual generated) is excluded from preupdate column count.
        if r.1 != 2 {
            cols.push(r.0);
        }
    }
    cols
}

fn resolve_columns_for_len(
    conn: &Connection,
    table: &str,
    expected_len: usize,
    cache: &mut HashMap<String, Vec<String>>,
) -> Vec<String> {
    let key = table.to_ascii_lowercase();
    let needs_refresh = match cache.get(&key) {
        Some(cols) => expected_len > 0 && cols.len() != expected_len,
        None => true,
    };
    if needs_refresh {
        let fresh = query_table_physical_columns(conn, table);
        if !fresh.is_empty() {
            cache.insert(key.clone(), fresh);
        }
    }
    let mut cols = cache.get(&key).cloned().unwrap_or_default();
    if expected_len > 0 && cols.len() != expected_len {
        cols.truncate(expected_len);
        while cols.len() < expected_len {
            cols.push(format!("col_{}", cols.len()));
        }
    }
    cols
}

/// Snapshot a slice of `RowChange` items into ordered `StagedCdcEvent`s using the table's
/// current physical columns on `conn`.
pub fn snapshot_row_changes(
    conn: &Connection,
    changes: &[RowChange],
    col_cache: &mut HashMap<String, Vec<String>>,
) -> Vec<StagedCdcEvent> {
    let mut out = Vec::with_capacity(changes.len());
    for ch in changes {
        match ch {
            RowChange::Insert {
                table,
                rowid,
                values,
            } => {
                let cols = resolve_columns_for_len(conn, table, values.len(), col_cache);
                out.push(StagedCdcEvent::Dml {
                    table: table.clone(),
                    op: CdcOp::Insert,
                    rowid: *rowid,
                    old_rowid: 0,
                    columns: cols,
                    before: None,
                    after: Some(values.clone()),
                });
            }
            RowChange::Update {
                table,
                old_rowid,
                new_rowid,
                old_values,
                values,
            } => {
                let cols = resolve_columns_for_len(conn, table, values.len(), col_cache);
                out.push(StagedCdcEvent::Dml {
                    table: table.clone(),
                    op: CdcOp::Update,
                    rowid: *new_rowid,
                    old_rowid: *old_rowid,
                    columns: cols,
                    before: old_values.clone(),
                    after: Some(values.clone()),
                });
            }
            RowChange::Delete {
                table,
                old_rowid,
                old_values,
            } => {
                let expected = old_values.as_ref().map_or(0, Vec::len);
                let cols = resolve_columns_for_len(conn, table, expected, col_cache);
                out.push(StagedCdcEvent::Dml {
                    table: table.clone(),
                    op: CdcOp::Delete,
                    rowid: 0,
                    old_rowid: *old_rowid,
                    columns: cols,
                    before: old_values.clone(),
                    after: None,
                });
            }
        }
    }
    out
}

/// Persist ordered, pre-snapshotted CDC events (both DML and DDL) atomically in exact order.
pub fn persist_staged_cdc_events(
    conn: &Connection,
    next_event_id: &mut u64,
    events: &[StagedCdcEvent],
    committed_seq: u64,
    ts_ms: i64,
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    with_internal_meta_access(|| {
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO _rustsql_cdc_log
                 (event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid, columns_json, before_data, after_data, ddl_sql)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .map_err(map_sqlite_err)?;

        for ev in events {
            let ev_id = *next_event_id;
            *next_event_id = next_event_id.saturating_add(1);
            match ev {
                StagedCdcEvent::Dml {
                    table,
                    op,
                    rowid,
                    old_rowid,
                    columns,
                    before,
                    after,
                } => {
                    let cols_json = serde_json::to_string(columns).unwrap_or_else(|_| "[]".into());
                    let before_blob = before.as_deref().map(encode_sql_values);
                    let after_blob = after.as_deref().map(encode_sql_values);
                    stmt.execute(params![
                        ev_id as i64,
                        committed_seq as i64,
                        ts_ms,
                        table,
                        op.as_str(),
                        *rowid,
                        *old_rowid,
                        cols_json,
                        before_blob,
                        after_blob,
                        Option::<&str>::None,
                    ])
                    .map_err(map_sqlite_err)?;
                }
                StagedCdcEvent::Ddl { table, ddl_sql } => {
                    stmt.execute(params![
                        ev_id as i64,
                        committed_seq as i64,
                        ts_ms,
                        table,
                        CdcOp::Ddl.as_str(),
                        0i64,
                        0i64,
                        "[]",
                        Option::<Vec<u8>>::None,
                        Option::<Vec<u8>>::None,
                        Some(ddl_sql.as_str()),
                    ])
                    .map_err(map_sqlite_err)?;
                }
            }
        }
        Ok(())
    })
}

/// Persist row-level `RowChange` items into `_rustsql_cdc_log` inside the caller's active transaction.
pub fn persist_cdc_changes(
    conn: &Connection,
    next_event_id: &mut u64,
    changes: &[RowChange],
    committed_seq: u64,
    ts_ms: i64,
    col_cache: &mut HashMap<String, Vec<String>>,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    with_internal_meta_access(|| {
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO _rustsql_cdc_log
                 (event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid, columns_json, before_data, after_data, ddl_sql)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            )
            .map_err(map_sqlite_err)?;

        for ch in changes {
            let ev_id = *next_event_id;
            *next_event_id = next_event_id.saturating_add(1);

            match ch {
                RowChange::Insert {
                    table,
                    rowid,
                    values,
                } => {
                    let cols = resolve_columns_for_len(conn, table, values.len(), col_cache);
                    let cols_json = serde_json::to_string(&cols).unwrap_or_else(|_| "[]".into());
                    let after_blob = encode_sql_values(values);
                    stmt.execute(params![
                        ev_id as i64,
                        committed_seq as i64,
                        ts_ms,
                        table,
                        CdcOp::Insert.as_str(),
                        *rowid,
                        0i64,
                        cols_json,
                        Option::<Vec<u8>>::None,
                        Some(after_blob),
                    ])
                    .map_err(map_sqlite_err)?;
                }
                RowChange::Update {
                    table,
                    old_rowid,
                    new_rowid,
                    old_values,
                    values,
                } => {
                    let cols = resolve_columns_for_len(conn, table, values.len(), col_cache);
                    let cols_json = serde_json::to_string(&cols).unwrap_or_else(|_| "[]".into());
                    let before_blob = old_values.as_deref().map(encode_sql_values);
                    let after_blob = encode_sql_values(values);
                    stmt.execute(params![
                        ev_id as i64,
                        committed_seq as i64,
                        ts_ms,
                        table,
                        CdcOp::Update.as_str(),
                        *new_rowid,
                        *old_rowid,
                        cols_json,
                        before_blob,
                        Some(after_blob),
                    ])
                    .map_err(map_sqlite_err)?;
                }
                RowChange::Delete {
                    table,
                    old_rowid,
                    old_values,
                } => {
                    let expected = old_values.as_ref().map_or(0, Vec::len);
                    let cols = resolve_columns_for_len(conn, table, expected, col_cache);
                    let cols_json = serde_json::to_string(&cols).unwrap_or_else(|_| "[]".into());
                    let before_blob = old_values.as_deref().map(encode_sql_values);
                    stmt.execute(params![
                        ev_id as i64,
                        committed_seq as i64,
                        ts_ms,
                        table,
                        CdcOp::Delete.as_str(),
                        0i64,
                        *old_rowid,
                        cols_json,
                        before_blob,
                        Option::<Vec<u8>>::None,
                    ])
                    .map_err(map_sqlite_err)?;
                }
            }
        }
        Ok(())
    })
}

/// Persist a committed DDL statement event into `_rustsql_cdc_log`.
pub fn persist_cdc_ddl(
    conn: &Connection,
    next_event_id: &mut u64,
    table_name: &str,
    ddl_sql: &str,
    committed_seq: u64,
    ts_ms: i64,
) -> Result<()> {
    let ev_id = *next_event_id;
    *next_event_id = next_event_id.saturating_add(1);
    with_internal_meta_access(|| {
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO _rustsql_cdc_log
                 (event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid, columns_json, before_data, after_data, ddl_sql)
                 VALUES (?1, ?2, ?3, ?4, 'DDL', 0, 0, '[]', NULL, NULL, ?5)",
            )
            .map_err(map_sqlite_err)?;
        stmt.execute(params![
            ev_id as i64,
            committed_seq as i64,
            ts_ms,
            table_name,
            ddl_sql,
        ])
        .map_err(map_sqlite_err)?;
        Ok(())
    })
}

/// Prune expired or overflow CDC log rows in bounded batches, atomically advancing `pruned_through_id`
/// so consumers can strictly detect pruned cursor gaps.
pub fn prune_cdc_log(
    conn: &Connection,
    retention_secs: u64,
    max_events: u64,
    now_ms: i64,
    max_delete_per_sweep: usize,
) -> Result<u64> {
    if !cdc_tables_exist(conn) {
        return Ok(0);
    }
    let cutoff_ts = now_ms.saturating_sub((retention_secs as i64).saturating_mul(1000));
    let time_cutoff: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0) FROM _rustsql_cdc_log WHERE ts_ms < ?1",
            params![cutoff_ts],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|v| v.max(0) as u64)
        .unwrap_or(0);

    let count_cutoff: u64 = if max_events > 0 {
        let total: u64 = conn
            .query_row("SELECT COUNT(*) FROM _rustsql_cdc_log", [], |r| {
                r.get::<_, i64>(0)
            })
            .ok()
            .map(|v| v.max(0) as u64)
            .unwrap_or(0);
        if total > max_events {
            conn.query_row(
                "SELECT event_id FROM _rustsql_cdc_log ORDER BY event_id DESC LIMIT 1 OFFSET ?1",
                params![max_events as i64],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|v| v.max(0) as u64)
            .unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };

    let target_cutoff = time_cutoff.max(count_cutoff);
    if target_cutoff == 0 {
        return Ok(0);
    }

    let batch_limit = max_delete_per_sweep.max(1) as i64;
    let batch_cutoff: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0) FROM (
                SELECT event_id FROM _rustsql_cdc_log
                WHERE event_id <= ?1
                ORDER BY event_id ASC
                LIMIT ?2
            )",
            params![target_cutoff as i64, batch_limit],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|v| v.max(0) as u64)
        .unwrap_or(0);
    if batch_cutoff == 0 {
        return Ok(0);
    }

    with_internal_meta_access(|| {
        let opened_tx = conn.is_autocommit();
        if opened_tx {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(map_sqlite_err)?;
        }
        let res = (|| -> Result<u64> {
            let prev_pruned = read_pruned_through_id(conn);
            let new_pruned = prev_pruned.max(batch_cutoff);
            conn.execute(
                "INSERT INTO _rustsql_cdc_meta (k, v) VALUES ('pruned_through_id', ?1)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![new_pruned.to_string()],
            )
            .map_err(map_sqlite_err)?;
            let deleted = conn
                .execute(
                    "DELETE FROM _rustsql_cdc_log WHERE event_id <= ?1",
                    params![batch_cutoff as i64],
                )
                .map_err(map_sqlite_err)? as u64;
            Ok(deleted)
        })();
        if opened_tx {
            match res {
                Ok(deleted) => {
                    conn.execute_batch("COMMIT").map_err(map_sqlite_err)?;
                    Ok(deleted)
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        } else {
            res
        }
    })
}

/// Query current CDC metadata & cursor bounds on a consistent read-only WAL snapshot.
pub fn query_cdc_status(conn: &Connection, enabled: bool, retention_secs: u64) -> Result<CdcStatus> {
    let tx_guard = ReadTxGuard::begin(conn)?;
    let committed_seq = read_max_committed_seq(conn);
    if !cdc_tables_exist(conn) {
        tx_guard.finish();
        return Ok(CdcStatus {
            enabled,
            db_uuid: String::new(),
            min_event_id: 0,
            latest_event_id: 0,
            pruned_through_id: 0,
            committed_seq,
            retention_secs,
        });
    }
    let db_uuid = read_db_uuid(conn);
    let pruned_through_id = read_pruned_through_id(conn);
    let (min_id, max_id): (u64, u64) = conn
        .query_row(
            "SELECT COALESCE(MIN(event_id), 0), COALESCE(MAX(event_id), 0) FROM _rustsql_cdc_log",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as u64,
                    r.get::<_, i64>(1)?.max(0) as u64,
                ))
            },
        )
        .map_err(map_sqlite_err)?;
    tx_guard.finish();

    Ok(CdcStatus {
        enabled,
        db_uuid,
        min_event_id: min_id,
        latest_event_id: max_id.max(pruned_through_id),
        pruned_through_id,
        committed_seq,
        retention_secs,
    })
}

/// Fetch a bounded batch of committed CDC events strictly after `after_event_id` on a single WAL snapshot.
pub fn query_cdc_batch(
    conn: &Connection,
    enabled: bool,
    after_event_id: u64,
    tables: &[String],
    limit: u32,
) -> Result<CdcBatch> {
    if !enabled {
        return Err(RustSqlError::Protocol(
            "CDC is disabled on this server (set [cdc] enabled = true in rustsql.toml)".to_string(),
        ));
    }
    let tx_guard = ReadTxGuard::begin(conn)?;
    if !cdc_tables_exist(conn) {
        tx_guard.finish();
        return Ok(CdcBatch {
            db_uuid: String::new(),
            latest_event_id: 0,
            pruned_through_id: 0,
            gap_detected: false,
            has_more: false,
            events: Vec::new(),
        });
    }

    let db_uuid = read_db_uuid(conn);
    let pruned_through_id = read_pruned_through_id(conn);
    let max_id: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0) FROM _rustsql_cdc_log",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(map_sqlite_err)?
        .max(0) as u64;
    let latest_event_id = max_id.max(pruned_through_id);

    if pruned_through_id > 0 && after_event_id < pruned_through_id {
        tx_guard.finish();
        return Ok(CdcBatch {
            db_uuid,
            latest_event_id,
            pruned_through_id,
            gap_detected: true,
            has_more: false,
            events: Vec::new(),
        });
    }

    let eff_limit = limit.clamp(1, MAX_CDC_FETCH_LIMIT) as usize;
    let fetch_plus_one = (eff_limit + 1) as i64;
    let clean_tables: Vec<&str> = tables
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let use_in_memory_table_filter = clean_tables.len() > MAX_SQL_IN_TABLES;
    let filter_set: std::collections::HashSet<String> = if use_in_memory_table_filter {
        clean_tables
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .collect()
    } else {
        std::collections::HashSet::new()
    };

    let (sql, bind_vals): (String, Vec<RusqliteValue>) = if clean_tables.is_empty() {
        (
            "SELECT event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid,
                    columns_json, before_data, after_data, ddl_sql
             FROM _rustsql_cdc_log
             WHERE event_id > ?1
             ORDER BY event_id ASC
             LIMIT ?2"
                .to_string(),
            vec![
                RusqliteValue::Integer(after_event_id.min(i64::MAX as u64) as i64),
                RusqliteValue::Integer(fetch_plus_one),
            ],
        )
    } else if use_in_memory_table_filter {
        (
            "SELECT event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid,
                    columns_json, before_data, after_data, ddl_sql
             FROM _rustsql_cdc_log
             WHERE event_id > ?1
             ORDER BY event_id ASC"
                .to_string(),
            vec![RusqliteValue::Integer(
                after_event_id.min(i64::MAX as u64) as i64,
            )],
        )
    } else {
        let mut placeholders = Vec::with_capacity(clean_tables.len());
        let mut vals = Vec::with_capacity(clean_tables.len() + 2);
        vals.push(RusqliteValue::Integer(
            after_event_id.min(i64::MAX as u64) as i64,
        ));
        for (i, tbl) in clean_tables.iter().enumerate() {
            placeholders.push(format!("?{}", i + 2));
            vals.push(RusqliteValue::Text((*tbl).to_string()));
        }
        let limit_idx = clean_tables.len() + 2;
        vals.push(RusqliteValue::Integer(fetch_plus_one));
        (
            format!(
                "SELECT event_id, committed_seq, ts_ms, table_name, op, rowid, old_rowid,
                        columns_json, before_data, after_data, ddl_sql
                 FROM _rustsql_cdc_log
                 WHERE event_id > ?1 AND table_name IN ({})
                 ORDER BY event_id ASC
                 LIMIT ?{limit_idx}",
                placeholders.join(", ")
            ),
            vals,
        )
    };

    let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params_from_iter(bind_vals), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<Vec<u8>>>(8)?,
                row.get::<_, Option<Vec<u8>>>(9)?,
                row.get::<_, Option<String>>(10)?,
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut events = Vec::with_capacity(eff_limit);
    let mut has_more = false;
    for r in rows {
        let (
            event_id,
            committed_seq,
            ts_ms,
            table,
            op_str,
            rowid,
            old_rowid,
            cols_json,
            before_blob,
            after_blob,
            ddl_sql,
        ) = r.map_err(map_sqlite_err)?;
        if use_in_memory_table_filter && !filter_set.contains(&table.to_ascii_lowercase()) {
            continue;
        }
        if events.len() >= eff_limit {
            has_more = true;
            break;
        }
        let op = CdcOp::from_db_str(&op_str).ok_or_else(|| {
            RustSqlError::Internal(format!("invalid op '{op_str}' in _rustsql_cdc_log"))
        })?;
        let columns: Vec<String> = serde_json::from_str(&cols_json).unwrap_or_default();
        let before = match before_blob {
            Some(b) => Some(decode_sql_values(&b)?),
            None => None,
        };
        let after = match after_blob {
            Some(b) => Some(decode_sql_values(&b)?),
            None => None,
        };
        events.push(CdcEvent {
            event_id: event_id.max(0) as u64,
            committed_seq: committed_seq.max(0) as u64,
            ts_ms,
            table,
            op,
            rowid,
            old_rowid,
            columns,
            before,
            after,
            ddl_sql,
        });
    }
    drop(stmt);
    tx_guard.finish();

    Ok(CdcBatch {
        db_uuid,
        latest_event_id,
        pruned_through_id,
        gap_detected: false,
        has_more,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_util::open_sqlite_conn;
    use rustsql_common::SqliteConfig;

    #[test]
    fn encode_decode_sql_values_roundtrip_and_corrupt_rejection() {
        let sample = vec![
            SqlValue::Null,
            SqlValue::Integer(-9_007_199_254_740_993),
            SqlValue::Real(std::f64::consts::PI),
            SqlValue::Text("享佳 RustSQL 🚀".to_string()),
            SqlValue::Blob(vec![0x00, 0xFF, 0x10, 0xAB]),
        ];
        let bytes = encode_sql_values(&sample);
        assert_eq!(decode_sql_values(&bytes).unwrap(), sample);

        // Truncated count / oversized count / unknown tag must return error
        assert!(decode_sql_values(&[0, 1]).is_err());
        assert!(decode_sql_values(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(decode_sql_values(&[0, 0, 0, 1, 99]).is_err());
    }

    #[test]
    fn cdc_persist_fetch_table_filter_and_prune_gap_detection() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("main.db");
        let conn = open_sqlite_conn(&db_path, &SqliteConfig::default(), false).unwrap();
        with_internal_meta_access(|| {
            conn.execute_batch(
                "CREATE TABLE _rustsql_meta (table_name TEXT PRIMARY KEY, committed_seq INTEGER NOT NULL) WITHOUT ROWID;",
            )
            .unwrap();
        });
        init_cdc_tables(&conn).unwrap();
        conn.execute_batch("CREATE TABLE orders (id INTEGER PRIMARY KEY, name TEXT, amt REAL)")
            .unwrap();

        let mut next_id = read_next_event_id(&conn);
        assert_eq!(next_id, 1);
        let mut cache = HashMap::new();

        persist_cdc_changes(
            &conn,
            &mut next_id,
            &[
                RowChange::Insert {
                    table: "orders".into(),
                    rowid: 1,
                    values: vec![
                        SqlValue::Integer(1),
                        SqlValue::Text("a".into()),
                        SqlValue::Real(12.5),
                    ],
                },
                RowChange::Update {
                    table: "orders".into(),
                    old_rowid: 1,
                    new_rowid: 1,
                    old_values: Some(vec![
                        SqlValue::Integer(1),
                        SqlValue::Text("a".into()),
                        SqlValue::Real(12.5),
                    ]),
                    values: vec![
                        SqlValue::Integer(1),
                        SqlValue::Text("b".into()),
                        SqlValue::Real(20.0),
                    ],
                },
                RowChange::Delete {
                    table: "orders".into(),
                    old_rowid: 1,
                    old_values: Some(vec![
                        SqlValue::Integer(1),
                        SqlValue::Text("b".into()),
                        SqlValue::Real(20.0),
                    ]),
                },
            ],
            1,
            1_000_000,
            &mut cache,
        )
        .unwrap();
        persist_cdc_ddl(
            &conn,
            &mut next_id,
            "orders",
            "ALTER TABLE orders ADD COLUMN note TEXT",
            2,
            2_000_000,
        )
        .unwrap();

        let st = query_cdc_status(&conn, true, 3600).unwrap();
        assert!(st.enabled);
        assert!(!st.db_uuid.is_empty());
        assert_eq!(st.min_event_id, 1);
        assert_eq!(st.latest_event_id, 4);
        assert_eq!(st.pruned_through_id, 0);

        // Fetch with limit=2 and case-insensitive table filter
        let b1 = query_cdc_batch(&conn, true, 0, &["ORDERS".to_string()], 2).unwrap();
        assert!(!b1.gap_detected);
        assert!(b1.has_more);
        assert_eq!(b1.events.len(), 2);
        assert_eq!(b1.events[0].op, CdcOp::Insert);
        assert_eq!(b1.events[0].columns, vec!["id", "name", "amt"]);
        assert_eq!(b1.events[1].op, CdcOp::Update);
        assert!(b1.events[1].before.is_some());

        // Fetch remaining
        let b2 = query_cdc_batch(&conn, true, 2, &[], 10).unwrap();
        assert!(!b2.has_more);
        assert_eq!(b2.events.len(), 2);
        assert_eq!(b2.events[0].op, CdcOp::Delete);
        assert_eq!(b2.events[1].op, CdcOp::Ddl);
        assert_eq!(
            b2.events[1].ddl_sql.as_deref(),
            Some("ALTER TABLE orders ADD COLUMN note TEXT")
        );

        // Prune events older than ts=1_500_000 (events 1..=3)
        let deleted = prune_cdc_log(&conn, 500, 1000, 2_000_000, 100).unwrap();
        assert_eq!(deleted, 3);
        assert_eq!(read_pruned_through_id(&conn), 3);

        // Cursor before pruned_through_id => gap_detected = true
        let gap = query_cdc_batch(&conn, true, 1, &[], 10).unwrap();
        assert!(gap.gap_detected);
        assert!(gap.events.is_empty());

        // Cursor at pruned_through_id => resumes cleanly at event 4
        let ok = query_cdc_batch(&conn, true, 3, &[], 10).unwrap();
        assert!(!ok.gap_detected);
        assert_eq!(ok.events.len(), 1);
        assert_eq!(ok.events[0].event_id, 4);

        // Disabled CDC rejects fetch
        assert!(query_cdc_batch(&conn, false, 0, &[], 10).is_err());

        // Boundary: after_event_id > i64::MAX does not panic or wrap negative
        let huge_after = query_cdc_batch(&conn, true, u64::MAX, &[], 10).unwrap();
        assert!(!huge_after.gap_detected);
        assert!(huge_after.events.is_empty());

        // Boundary: >900 tables falls back cleanly to in-memory case-insensitive table filter
        let mut many_tables: Vec<String> = (0..950).map(|i| format!("t_{i}")).collect();
        many_tables.push("ORDERS".to_string());
        let big_filter = query_cdc_batch(&conn, true, 3, &many_tables, 10).unwrap();
        assert!(!big_filter.gap_detected);
        assert_eq!(big_filter.events.len(), 1);
        assert_eq!(big_filter.events[0].event_id, 4);

        // Negative: decode_sql_values rejects truncated int/real/text/blob and invalid UTF-8
        assert!(decode_sql_values(&[0, 0, 0, 1, 1, 0, 1]).is_err()); // truncated i64
        assert!(decode_sql_values(&[0, 0, 0, 1, 2, 0, 1]).is_err()); // truncated f64
        assert!(decode_sql_values(&[0, 0, 0, 1, 3, 0, 0, 0, 5, b'a']).is_err()); // truncated text
        assert!(decode_sql_values(&[0, 0, 0, 1, 3, 0, 0, 0, 2, 0xFF, 0xFE]).is_err()); // bad UTF-8
        assert!(decode_sql_values(&[0, 0, 0, 1, 4, 0, 0, 0, 5, 1, 2]).is_err()); // truncated blob
    }
}
