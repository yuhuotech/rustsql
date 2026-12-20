use crate::types::TypeConfig;
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::type_config::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::entry::RaftEntry;
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::io;
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const KEY_VOTE: &str = "vote";
const KEY_COMMITTED: &str = "committed";
const KEY_LAST_PURGED: &str = "last_purged";
/// Cumulative byte ceiling for a single OpenRaft `AppendEntries` batch fetched via
/// `limited_get_log_entries`. Kept <= `MAX_CLUSTER_CMD_BYTES` (88 MiB) so the encoded
/// `AppendEntriesRequest` stays safely below `MAX_RPC_FRAME_BYTES` (96 MiB) even when
/// multiple large writes are pipelined or replayed during follower catch-up.
const MAX_APPEND_ENTRIES_BATCH_BYTES: usize = crate::rpc::MAX_CLUSTER_CMD_BYTES;

fn io_err(msg: impl std::fmt::Display) -> io::Error {
    io::Error::other(msg.to_string())
}

fn open_raft_log_conn(path: &Path) -> io::Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path).map_err(io_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         CREATE TABLE IF NOT EXISTS raft_meta (
             k TEXT PRIMARY KEY,
             v BLOB NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS raft_logs (
             log_index INTEGER PRIMARY KEY,
             payload BLOB NOT NULL
         );",
    )
    .map_err(io_err)?;
    Ok(conn)
}

fn open_raft_log_readonly_conn(path: &Path) -> io::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(io_err)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA query_only = ON;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(io_err)?;
    Ok(conn)
}

fn read_meta_json_conn<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    key: &str,
) -> io::Result<Option<T>> {
    let raw: Option<Vec<u8>> = conn
        .query_row("SELECT v FROM raft_meta WHERE k = ?1", params![key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(io_err)?;
    match raw {
        Some(bytes) => {
            let val = serde_json::from_slice(&bytes).map_err(io_err)?;
            Ok(Some(val))
        }
        None => Ok(None),
    }
}

fn query_entries_range_limited_conn(
    conn: &Connection,
    start: u64,
    end_inclusive: u64,
    max_bytes: usize,
) -> io::Result<Vec<EntryOf<TypeConfig>>> {
    if start > end_inclusive {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare_cached(
            "SELECT payload FROM raft_logs WHERE log_index >= ?1 AND log_index <= ?2 ORDER BY log_index ASC",
        )
        .map_err(io_err)?;
    let rows = stmt
        .query_map(params![start as i64, end_inclusive as i64], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(io_err)?;
    let mut out = Vec::new();
    let mut total_bytes: usize = 0;
    for r in rows {
        let bytes = r.map_err(io_err)?;
        // Always include at least one entry so any single valid entry makes forward progress,
        // then stop once adding the next entry would exceed the RPC frame payload budget.
        if !out.is_empty() && total_bytes.saturating_add(bytes.len()) > max_bytes {
            break;
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        let entry: EntryOf<TypeConfig> = serde_json::from_slice(&bytes).map_err(io_err)?;
        out.push(entry);
    }
    Ok(out)
}

fn query_entries_range_conn(
    conn: &Connection,
    start: u64,
    end_inclusive: u64,
) -> io::Result<Vec<EntryOf<TypeConfig>>> {
    query_entries_range_limited_conn(conn, start, end_inclusive, usize::MAX)
}

fn read_last_log_id_conn(conn: &Connection) -> io::Result<Option<LogIdOf<TypeConfig>>> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT payload FROM raft_logs ORDER BY log_index DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(io_err)?;
    match raw {
        Some(bytes) => {
            let entry: EntryOf<TypeConfig> = serde_json::from_slice(&bytes).map_err(io_err)?;
            Ok(Some(entry.log_id()))
        }
        None => Ok(None),
    }
}

/// Dedicated read-only WAL connection for OpenRaft replication log readers,
/// eliminating lock contention with writer `append()` fsyncs.
#[derive(Clone)]
pub struct SqliteLogReader {
    conn: Arc<Mutex<Connection>>,
}

impl RaftLogReader<TypeConfig> for SqliteLogReader {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        let (start, end) = resolve_range(range);
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            query_entries_range_conn(&guard, start, end)
        })
        .await
        .map_err(io_err)?
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        if start >= end {
            return Ok(Vec::new());
        }
        let end_inclusive = end - 1;
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            query_entries_range_limited_conn(
                &guard,
                start,
                end_inclusive,
                MAX_APPEND_ENTRIES_BATCH_BYTES,
            )
        })
        .await
        .map_err(io_err)?
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            read_meta_json_conn(&guard, KEY_VOTE)
        })
        .await
        .map_err(io_err)?
    }
}

/// ACID SQLite-backed OpenRaft log store (`<data_dir>/.cluster/raft_log.db`).
/// Zero external storage dependencies; crash-safe vote, committed, and log persistence.
#[derive(Clone)]
pub struct SqliteLogStore {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl SqliteLogStore {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let conn = open_raft_log_conn(&path)?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_meta_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> io::Result<Option<T>> {
        let conn = self.conn.lock();
        read_meta_json_conn(&conn, key)
    }

    fn write_meta_json<T: serde::Serialize>(&self, key: &str, value: &T) -> io::Result<()> {
        let bytes = serde_json::to_vec(value).map_err(io_err)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO raft_meta (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, bytes],
        )
        .map_err(io_err)?;
        Ok(())
    }

    fn delete_meta(&self, key: &str) -> io::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM raft_meta WHERE k = ?1", params![key])
            .map_err(io_err)?;
        Ok(())
    }

    fn query_entries_range(&self, start: u64, end_inclusive: u64) -> io::Result<Vec<EntryOf<TypeConfig>>> {
        let conn = self.conn.lock();
        query_entries_range_conn(&conn, start, end_inclusive)
    }
}

fn resolve_range<RB: RangeBounds<u64>>(range: RB) -> (u64, u64) {
    let start = match range.start_bound() {
        Bound::Included(&s) => s,
        Bound::Excluded(&s) => s.saturating_add(1),
        Bound::Unbounded => 0,
    };
    let end = match range.end_bound() {
        Bound::Included(&e) => e,
        Bound::Excluded(&0) => return (1, 0),
        Bound::Excluded(&e) => e - 1,
        Bound::Unbounded => i64::MAX as u64,
    };
    (start, end.min(i64::MAX as u64))
}

impl RaftLogReader<TypeConfig> for SqliteLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        let (start, end) = resolve_range(range);
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.query_entries_range(start, end))
            .await
            .map_err(io_err)?
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        if start >= end {
            return Ok(Vec::new());
        }
        let end_inclusive = end - 1;
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let conn = store.conn.lock();
            query_entries_range_limited_conn(
                &conn,
                start,
                end_inclusive,
                MAX_APPEND_ENTRIES_BATCH_BYTES,
            )
        })
        .await
        .map_err(io_err)?
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.read_meta_json(KEY_VOTE))
            .await
            .map_err(io_err)?
    }
}

impl RaftLogStorage<TypeConfig> for SqliteLogStore {
    type LogReader = SqliteLogReader;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let conn = store.conn.lock();
            let last_purged_log_id: Option<LogIdOf<TypeConfig>> =
                read_meta_json_conn(&conn, KEY_LAST_PURGED)?;
            let last_log_id = match read_last_log_id_conn(&conn)? {
                Some(id) => Some(id),
                None => last_purged_log_id,
            };
            Ok(LogState {
                last_purged_log_id,
                last_log_id,
            })
        })
        .await
        .map_err(io_err)?
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        let path = self.path.clone();
        let fallback = Arc::clone(&self.conn);
        let conn = tokio::task::spawn_blocking(move || open_raft_log_readonly_conn(&path))
            .await
            .ok()
            .and_then(|res| res.ok())
            .map(|c| Arc::new(Mutex::new(c)))
            .unwrap_or(fallback);
        SqliteLogReader { conn }
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        let store = self.clone();
        let vote = *vote;
        tokio::task::spawn_blocking(move || store.write_meta_json(KEY_VOTE, &vote))
            .await
            .map_err(io_err)?
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || match committed {
            Some(c) => store.write_meta_json(KEY_COMMITTED, &c),
            None => store.delete_meta(KEY_COMMITTED),
        })
        .await
        .map_err(io_err)?
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.read_meta_json(KEY_COMMITTED))
            .await
            .map_err(io_err)?
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<TypeConfig>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<(u64, Vec<u8>)> = entries
            .into_iter()
            .map(|e| {
                let idx = e.index();
                let bytes = serde_json::to_vec(&e).map_err(io_err)?;
                Ok((idx, bytes))
            })
            .collect::<io::Result<Vec<_>>>()?;

        let store = self.clone();
        let res: io::Result<()> = tokio::task::spawn_blocking(move || {
            let mut conn = store.conn.lock();
            let tx = conn.transaction().map_err(io_err)?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO raft_logs (log_index, payload) VALUES (?1, ?2)",
                    )
                    .map_err(io_err)?;
                for (idx, payload) in batch {
                    stmt.execute(params![idx as i64, payload]).map_err(io_err)?;
                }
            }
            tx.commit().map_err(io_err)?;
            Ok(())
        })
        .await
        .map_err(io_err)?;

        match res {
            Ok(()) => {
                callback.io_completed(Ok(()));
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                callback.io_completed(Err(io_err(msg)));
                Err(e)
            }
        }
    }

    async fn truncate_after(
        &mut self,
        last_log_id: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let conn = store.conn.lock();
            match last_log_id {
                Some(id) => {
                    conn.execute(
                        "DELETE FROM raft_logs WHERE log_index > ?1",
                        params![id.index as i64],
                    )
                    .map_err(io_err)?;
                }
                None => {
                    conn.execute("DELETE FROM raft_logs", []).map_err(io_err)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(io_err)?
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> Result<(), io::Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = store.conn.lock();
            let tx = conn.transaction().map_err(io_err)?;
            let meta_bytes = serde_json::to_vec(&log_id).map_err(io_err)?;
            tx.execute(
                "INSERT INTO raft_meta (k, v) VALUES (?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![KEY_LAST_PURGED, meta_bytes],
            )
            .map_err(io_err)?;
            tx.execute(
                "DELETE FROM raft_logs WHERE log_index <= ?1",
                params![log_id.index as i64],
            )
            .map_err(io_err)?;
            tx.commit().map_err(io_err)?;
            Ok(())
        })
        .await
        .map_err(io_err)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ClusterCommand;
    use openraft::impls::leader_id_adv::LeaderId;
    use openraft::vote::RaftLeaderId;
    use openraft::{Entry, EntryPayload, LogId, Vote};

    #[tokio::test]
    async fn sqlite_log_store_persists_vote_entries_truncate_and_purge() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("raft_log.db");

        {
            let mut store = SqliteLogStore::open(db_path.clone()).unwrap();
            let st = store.get_log_state().await.unwrap();
            assert!(st.last_purged_log_id.is_none());
            assert!(st.last_log_id.is_none());

            let vote = Vote::new(3, 1);
            store.save_vote(&vote).await.unwrap();
            assert_eq!(store.read_vote().await.unwrap(), Some(vote));

            let lid = LeaderId::new(3, 1);
            let entries: Vec<EntryOf<TypeConfig>> = (1..=5)
                .map(|i| Entry {
                    log_id: LogId::new(lid, i),
                    payload: EntryPayload::Normal(ClusterCommand::Noop),
                })
                .collect();
            store.append(entries, IOFlushed::noop()).await.unwrap();

            let committed = LogId::new(lid, 3);
            store.save_committed(Some(committed)).await.unwrap();
            assert_eq!(store.read_committed().await.unwrap(), Some(committed));

            let mut reader = store.get_log_reader().await;
            let got = reader.try_get_log_entries(2..=4).await.unwrap();
            assert_eq!(got.len(), 3);
            assert_eq!(got[0].log_id.index, 2);
            assert_eq!(got[2].log_id.index, 4);

            // Truncate after index 3 -> keeps 1..=3
            store.truncate_after(Some(LogId::new(lid, 3))).await.unwrap();
            assert_eq!(
                store.get_log_state().await.unwrap().last_log_id,
                Some(LogId::new(lid, 3))
            );

            // Purge through index 2 -> keeps only index 3
            store.purge(LogId::new(lid, 2)).await.unwrap();
            let got_after_purge = store.try_get_log_entries(1..=5).await.unwrap();
            assert_eq!(got_after_purge.len(), 1);
            assert_eq!(got_after_purge[0].log_id.index, 3);
        }

        // Reopen from disk and verify durable recovery
        let mut reopened = SqliteLogStore::open(db_path).unwrap();
        assert_eq!(reopened.read_vote().await.unwrap(), Some(Vote::new(3, 1)));
        let st = reopened.get_log_state().await.unwrap();
        assert_eq!(st.last_purged_log_id.unwrap().index, 2);
        assert_eq!(st.last_log_id.unwrap().index, 3);
    }

    #[tokio::test]
    async fn sqlite_log_reader_does_not_block_on_writer_mutex() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("raft_log.db");
        let mut store = SqliteLogStore::open(db_path).unwrap();

        let l1 = LogId::new(LeaderId::new(1, 1), 1);
        let e1: EntryOf<TypeConfig> = Entry {
            log_id: l1,
            payload: EntryPayload::Normal(ClusterCommand::Noop),
        };
        {
            let conn = store.conn.lock();
            conn.execute(
                "INSERT INTO raft_logs (log_index, payload) VALUES (?1, ?2)",
                params![1i64, serde_json::to_vec(&e1).unwrap()],
            )
            .unwrap();
        }
        let mut reader = store.get_log_reader().await;

        // Hold the writer mutex on a blocking thread (simulating an in-flight fsync inside append());
        // an independent WAL LogReader MUST still read committed entries without blocking.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer_conn = Arc::clone(&store.conn);
        let holder = std::thread::spawn(move || {
            let _guard = writer_conn.lock();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        let entries = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            reader.try_get_log_entries(1..=1),
        )
        .await
        .expect("LogReader deadlocked waiting on writer mutex instead of using a dedicated WAL reader")
        .unwrap();
        let _ = release_tx.send(());
        holder.join().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].index(), 1);
    }

    #[tokio::test]
    async fn limited_get_log_entries_caps_cumulative_payload_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("raft_log.db");
        let mut store = SqliteLogStore::open(db_path).unwrap();

        let lid = LeaderId::new(1, 1);
        let big_sql = "X".repeat(600);
        let entries: Vec<EntryOf<TypeConfig>> = (1..=4)
            .map(|i| Entry {
                log_id: LogId::new(lid, i),
                payload: EntryPayload::Normal(ClusterCommand::ExecSql {
                    db: "default".to_string(),
                    item: rustsql_engine::writer::DeterministicSqlItem {
                        sql: big_sql.clone(),
                        params: rustsql_common::QueryParams::None,
                        wall_time_ms: i as i64,
                        rng_seed: i,
                    },
                }),
            })
            .collect();
        store.append(entries, IOFlushed::noop()).await.unwrap();

        // Budget of 1000 bytes allows only 1 entry of ~700 bytes, never returning empty and never
        // exceeding the budget with a 2nd entry.
        {
            let guard = store.conn.lock();
            let batch1 = query_entries_range_limited_conn(&guard, 1, 4, 1000).unwrap();
            assert_eq!(batch1.len(), 1);
            assert_eq!(batch1[0].index(), 1);

            // Even if a single entry exceeds the budget, it must still return 1 entry to make progress.
            let batch_tiny = query_entries_range_limited_conn(&guard, 1, 4, 10).unwrap();
            assert_eq!(batch_tiny.len(), 1);
            assert_eq!(batch_tiny[0].index(), 1);

            // Budget of 1600 bytes fits exactly 2 entries (~1400 bytes), stopping before the 3rd.
            let batch2 = query_entries_range_limited_conn(&guard, 1, 4, 1600).unwrap();
            assert_eq!(batch2.len(), 2);
            assert_eq!(batch2[0].index(), 1);
            assert_eq!(batch2[1].index(), 2);
        }

        // Standard RaftLogReader::limited_get_log_entries returns all 4 small entries cleanly.
        let mut reader = store.get_log_reader().await;
        let all = reader.limited_get_log_entries(1, 5).await.unwrap();
        assert_eq!(all.len(), 4);
    }
}
