use crate::snapshot::{
    SnapshotFileHandle, pack_databases_snapshot, unpack_and_verify_snapshot,
};
use crate::types::{ClusterCommand, ClusterResponse, TypeConfig};
use futures::StreamExt;
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine};
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf};
use openraft::entry::RaftEntry;
use openraft::{EntryPayload, Snapshot, SnapshotMeta, StoredMembership};
use parking_lot::RwLock;
use rustsql_common::{EngineKind, QueryResult, RustSqlError};
use rustsql_engine::{DatabaseManager, DeterministicSqlItem};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tracing::{info, warn};

fn io_err(msg: impl std::fmt::Display) -> io::Error {
    io::Error::other(msg.to_string())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSmMeta {
    last_applied_log_id: Option<LogIdOf<TypeConfig>>,
    last_membership: StoredMembershipOf<TypeConfig>,
    current_snapshot: Option<PersistedSnapshotRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSnapshotRef {
    meta: SnapshotMetaOf<TypeConfig>,
    file_name: String,
}

fn load_sm_meta(path: &Path) -> io::Result<PersistedSmMeta> {
    if !path.exists() {
        return Ok(PersistedSmMeta::default());
    }
    let raw = std::fs::read(path)?;
    serde_json::from_slice(&raw).map_err(io_err)
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn save_sm_meta_atomic(path: &Path, meta: &PersistedSmMeta) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(meta).map_err(io_err)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{seq}.tmp"));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Persistent OpenRaft State Machine driving RustSQL's `DatabaseManager`
/// (SQLite WAL + real-time Arrow/Parquet `ColumnarStore` on data nodes).
#[derive(Clone)]
pub struct RustSqlStateMachine {
    mgr: Arc<DatabaseManager>,
    cluster_dir: PathBuf,
    meta_path: PathBuf,
    snapshots_dir: PathBuf,
    meta: Arc<RwLock<PersistedSmMeta>>,
    /// Serializes `sm_meta.json` disk publication between `apply()` and background `build_snapshot()`
    /// so newer `last_applied_log_id` updates are never overwritten out-of-order.
    meta_io_lock: Arc<parking_lot::Mutex<()>>,
}

impl RustSqlStateMachine {
    pub fn open(mgr: Arc<DatabaseManager>, cluster_dir: PathBuf) -> io::Result<Self> {
        let snapshots_dir = cluster_dir.join("snapshots");
        std::fs::create_dir_all(&snapshots_dir)?;
        let meta_path = cluster_dir.join("sm_meta.json");
        let loaded = load_sm_meta(&meta_path)?;
        Ok(Self {
            mgr,
            cluster_dir,
            meta_path,
            snapshots_dir,
            meta: Arc::new(RwLock::new(loaded)),
            meta_io_lock: Arc::new(parking_lot::Mutex::new(())),
        })
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    pub fn last_applied_index(&self) -> u64 {
        self.meta
            .read()
            .last_applied_log_id
            .map(|id| id.index)
            .unwrap_or(0)
    }

    fn update_and_persist_meta<R>(&self, f: impl FnOnce(&mut PersistedSmMeta) -> R) -> io::Result<R> {
        let _io_guard = self.meta_io_lock.lock();
        let (out, snapshot) = {
            let mut m = self.meta.write();
            let out = f(&mut m);
            (out, m.clone())
        };
        save_sm_meta_atomic(&self.meta_path, &snapshot)?;
        Ok(out)
    }

    async fn persist_last_applied_async(&self, last_log_id: LogIdOf<TypeConfig>) -> io::Result<()> {
        let sm = self.clone();
        tokio::task::spawn_blocking(move || {
            sm.update_and_persist_meta(|m| {
                m.last_applied_log_id = Some(last_log_id);
            })
        })
        .await
        .map_err(io_err)?
    }

    async fn flush_sql_run(
        &self,
        db_name: &str,
        run: Vec<(
            LogIdOf<TypeConfig>,
            DeterministicSqlItem,
            Option<openraft::storage::ApplyResponder<TypeConfig>>,
        )>,
    ) -> io::Result<()> {
        if run.is_empty() {
            return Ok(());
        }
        let last_log_id = run.last().expect("non-empty run").0;
        let mut items = Vec::with_capacity(run.len());
        let mut responders = Vec::with_capacity(run.len());
        for (log_id, item, resp) in run {
            items.push(item);
            responders.push((log_id.index, resp));
        }

        let results: Vec<rustsql_common::Result<QueryResult>> = match self.mgr.get_db(db_name) {
            Ok(db) => db
                .writer
                .apply_deterministic_batch(items)
                .await
                .map_err(io_err)?,
            Err(e) => (0..responders.len()).map(|_| Err(e.clone())).collect(),
        };

        // Persist last_applied_log_id durably BEFORE sending client-visible responses.
        self.persist_last_applied_async(last_log_id).await?;

        for ((log_index, resp_opt), res) in responders.into_iter().zip(results) {
            if let Some(resp) = resp_opt {
                resp.send(ClusterResponse {
                    result: res,
                    log_index,
                });
            }
        }
        Ok(())
    }
}

impl RaftSnapshotBuilder<TypeConfig> for RustSqlStateMachine {
    type SnapshotData = SnapshotFileHandle;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<TypeConfig, Self::SnapshotData>, io::Error> {
        let (last_applied_log, last_membership) = {
            let m = self.meta.read();
            (m.last_applied_log_id, m.last_membership.clone())
        };
        let snap_seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let snap_id = format!(
            "{}-{}-{}",
            last_applied_log.map(|id| id.leader_id.term).unwrap_or(0),
            last_applied_log.map(|id| id.index).unwrap_or(0),
            snap_seq
        );
        let meta: SnapshotMetaOf<TypeConfig> = SnapshotMeta {
            last_log_id: last_applied_log,
            last_membership,
        };

        let dumps = self
            .mgr
            .export_all_databases_for_snapshot()
            .await
            .map_err(io_err)?;
        let file_name = format!("snap_{snap_id}.rssnap");
        let dest_path = self.snapshots_dir.join(&file_name);

        let meta_for_pack = meta.clone();
        let dest_for_pack = dest_path.clone();
        tokio::task::spawn_blocking(move || {
            pack_databases_snapshot(&meta_for_pack, dumps, &dest_for_pack)
        })
        .await
        .map_err(io_err)??;

        let sm = self.clone();
        let meta_for_save = meta.clone();
        let file_name_save = file_name.clone();
        tokio::task::spawn_blocking(move || {
            sm.update_and_persist_meta(|m| {
                m.current_snapshot = Some(PersistedSnapshotRef {
                    meta: meta_for_save,
                    file_name: file_name_save,
                });
            })
        })
        .await
        .map_err(io_err)??;

        info!(
            snapshot_id = %snap_id,
            last_log = ?meta.last_log_id,
            "built Raft cluster snapshot"
        );
        Ok(Snapshot {
            meta,
            snapshot: SnapshotFileHandle::new(dest_path),
        })
    }
}

impl RaftStateMachine<TypeConfig> for RustSqlStateMachine {
    type SnapshotData = SnapshotFileHandle;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>), io::Error> {
        let m = self.meta.read();
        Ok((m.last_applied_log_id, m.last_membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: futures::Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>> + Unpin + Send,
    {
        // Drain currently available items to maximize same-DB Group Commit batching.
        let mut pending: Vec<EntryResponder<TypeConfig>> = Vec::new();
        while let Some(item) = entries.next().await {
            pending.push(item?);
        }
        if pending.is_empty() {
            return Ok(());
        }

        let mut sql_run_db: Option<String> = None;
        let mut sql_run = Vec::new();

        for (entry, responder) in pending {
            let log_id = entry.log_id();
            match entry.payload {
                EntryPayload::Normal(ClusterCommand::ExecSql { db, item }) => {
                    if sql_run_db.as_deref() == Some(db.as_str()) {
                        sql_run.push((log_id, item, responder));
                    } else {
                        if let Some(prev_db) = sql_run_db.take() {
                            let batch = std::mem::take(&mut sql_run);
                            self.flush_sql_run(&prev_db, batch).await?;
                        }
                        sql_run_db = Some(db);
                        sql_run.push((log_id, item, responder));
                    }
                    continue;
                }
                other_payload => {
                    if let Some(prev_db) = sql_run_db.take() {
                        let batch = std::mem::take(&mut sql_run);
                        self.flush_sql_run(&prev_db, batch).await?;
                    }

                    let response_res: Option<rustsql_common::Result<QueryResult>> =
                        match other_payload {
                            EntryPayload::Blank => None,
                            EntryPayload::Membership(mem) => {
                                let mut m = self.meta.write();
                                m.last_membership = StoredMembership::new(Some(log_id), mem);
                                None
                            }
                            EntryPayload::Normal(ClusterCommand::ExecTx { db, steps }) => {
                                let res = match self.mgr.get_db(&db) {
                                    Ok(database) => database.writer.apply_deterministic_tx(steps).await,
                                    Err(e) => Err(e),
                                };
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::CreateDatabase {
                                name,
                                if_not_exists,
                            }) => {
                                let start = Instant::now();
                                let res = self
                                    .mgr
                                    .create_database(&name, if_not_exists)
                                    .await
                                    .map(|_| QueryResult::Exec {
                                        rows_affected: 1,
                                        last_insert_rowid: 0,
                                        engine: EngineKind::Sqlite,
                                        elapsed_us: start.elapsed().as_micros() as u64,
                                    });
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::DropDatabase {
                                name,
                                if_exists,
                            }) => {
                                let start = Instant::now();
                                let res = match self.mgr.drop_database(&name).await {
                                    Ok(()) => Ok(QueryResult::Exec {
                                        rows_affected: 1,
                                        last_insert_rowid: 0,
                                        engine: EngineKind::Sqlite,
                                        elapsed_us: start.elapsed().as_micros() as u64,
                                    }),
                                    Err(RustSqlError::DatabaseNotFound(_)) if if_exists => {
                                        Ok(QueryResult::Exec {
                                            rows_affected: 0,
                                            last_insert_rowid: 0,
                                            engine: EngineKind::Sqlite,
                                            elapsed_us: start.elapsed().as_micros() as u64,
                                        })
                                    }
                                    Err(e) => Err(e),
                                };
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::Noop) => Some(Ok(QueryResult::Exec {
                                rows_affected: 0,
                                last_insert_rowid: 0,
                                engine: EngineKind::Sqlite,
                                elapsed_us: 0,
                            })),
                            EntryPayload::Normal(ClusterCommand::ExecSql { .. }) => unreachable!(),
                        };

                    self.persist_last_applied_async(log_id).await?;

                    if let Some(resp) = responder {
                        let result = response_res.unwrap_or(Ok(QueryResult::Exec {
                            rows_affected: 0,
                            last_insert_rowid: 0,
                            engine: EngineKind::Sqlite,
                            elapsed_us: 0,
                        }));
                        resp.send(ClusterResponse {
                            result,
                            log_index: log_id.index,
                        });
                    }
                }
            }
        }

        if let Some(prev_db) = sql_run_db.take() {
            self.flush_sql_run(&prev_db, sql_run).await?;
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let extract_dir = tempfile::Builder::new()
            .prefix("rs_snap_extract_")
            .tempdir_in(&self.cluster_dir)?;
        let extract_path = extract_dir.path().to_path_buf();
        let src_path = snapshot.path.clone();

        let (archive_meta, extracted_dbs) = tokio::task::spawn_blocking(move || {
            unpack_and_verify_snapshot(&src_path, &extract_path)
        })
        .await
        .map_err(io_err)??;

        if archive_meta.last_log_id != meta.last_log_id {
            warn!(
                expected = ?meta.last_log_id,
                actual = ?archive_meta.last_log_id,
                "snapshot metadata last_log_id mismatch; rejecting snapshot"
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot metadata mismatch",
            ));
        }

        self.mgr
            .replace_all_databases_from_snapshot(extracted_dbs)
            .await
            .map_err(io_err)?;

        let snap_seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let snap_tag = format!(
            "{}-{}-{}",
            meta.last_log_id.map(|id| id.leader_id.term).unwrap_or(0),
            meta.last_log_id.map(|id| id.index).unwrap_or(0),
            snap_seq
        );
        let file_name = format!("snap_{snap_tag}.rssnap");
        let persisted_path = self.snapshots_dir.join(&file_name);
        if snapshot.path != persisted_path {
            let tmp_copy = persisted_path.with_extension(format!("install.{snap_seq}.tmp"));
            tokio::fs::copy(&snapshot.path, &tmp_copy).await?;
            tokio::fs::rename(&tmp_copy, &persisted_path).await?;
        }

        let sm = self.clone();
        let meta_save = meta.clone();
        let file_name_save = file_name.clone();
        tokio::task::spawn_blocking(move || {
            sm.update_and_persist_meta(|m| {
                m.last_applied_log_id = meta_save.last_log_id;
                m.last_membership = meta_save.last_membership.clone();
                m.current_snapshot = Some(PersistedSnapshotRef {
                    meta: meta_save,
                    file_name: file_name_save,
                });
            })
        })
        .await
        .map_err(io_err)??;

        info!(
            last_log = ?meta.last_log_id,
            "installed Raft cluster snapshot"
        );
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let snap_ref = self.meta.read().current_snapshot.clone();
        let Some(sr) = snap_ref else {
            return Ok(None);
        };
        let path = self.snapshots_dir.join(&sr.file_name);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            meta: sr.meta,
            snapshot: SnapshotFileHandle::new(path),
        }))
    }
}
