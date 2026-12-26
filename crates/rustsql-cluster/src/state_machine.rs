use crate::snapshot::{
    SnapshotFileHandle, SnapshotRegistry, cleanup_orphan_snapshots, pack_databases_snapshot,
    unpack_and_verify_snapshot,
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
    meta_path: PathBuf,
    snapshots_dir: PathBuf,
    meta: Arc<RwLock<PersistedSmMeta>>,
    /// Serializes `sm_meta.json` disk publication between `apply()` and background `build_snapshot()`
    /// so newer `last_applied_log_id` updates are never overwritten out-of-order.
    meta_io_lock: Arc<parking_lot::Mutex<()>>,
    /// Coordinates point-in-time state machine operations (`apply`, snapshot DB capture, and
    /// `install_snapshot`) so `build_snapshot` never captures writes past its reported `last_log_id`.
    sm_op_lock: Arc<tokio::sync::Mutex<()>>,
    /// Tracks active snapshot handles so retired `.rssnap` files are reclaimed safely.
    snapshot_registry: Arc<SnapshotRegistry>,
}

fn is_infra_apply_error(err: &RustSqlError) -> bool {
    match err {
        RustSqlError::Io(_) | RustSqlError::Internal(_) => true,
        RustSqlError::Sqlite { code, .. } => {
            matches!(code & 0xFF, 5 | 6 | 7 | 8 | 10 | 11 | 13 | 14 | 15 | 26)
        }
        _ => false,
    }
}

impl RustSqlStateMachine {
    pub fn open(mgr: Arc<DatabaseManager>, cluster_dir: PathBuf) -> io::Result<Self> {
        let snapshots_dir = cluster_dir.join("snapshots");
        std::fs::create_dir_all(&snapshots_dir)?;
        let meta_path = cluster_dir.join("sm_meta.json");
        let loaded = load_sm_meta(&meta_path)?;
        let snapshot_registry = SnapshotRegistry::new();
        let keep_name = loaded.current_snapshot.as_ref().map(|s| s.file_name.as_str());
        cleanup_orphan_snapshots(&snapshots_dir, keep_name);
        if let Some(name) = keep_name {
            let p = snapshots_dir.join(name);
            if p.exists() {
                snapshot_registry.register_current(&p);
            }
        }
        Ok(Self {
            mgr,
            meta_path,
            snapshots_dir,
            meta: Arc::new(RwLock::new(loaded)),
            meta_io_lock: Arc::new(parking_lot::Mutex::new(())),
            sm_op_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_registry,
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
        self.update_and_persist_meta_with_post(f, |_| {})
    }

    fn update_and_persist_meta_with_post<R>(
        &self,
        f: impl FnOnce(&mut PersistedSmMeta) -> R,
        post: impl FnOnce(&R),
    ) -> io::Result<R> {
        let _io_guard = self.meta_io_lock.lock();
        let mut candidate = self.meta.read().clone();
        let out = f(&mut candidate);
        save_sm_meta_atomic(&self.meta_path, &candidate)?;
        *self.meta.write() = candidate;
        post(&out);
        Ok(out)
    }

    async fn persist_applied_async(
        &self,
        last_log_id: LogIdOf<TypeConfig>,
        new_membership: Option<StoredMembershipOf<TypeConfig>>,
    ) -> io::Result<()> {
        let sm = self.clone();
        tokio::task::spawn_blocking(move || {
            sm.update_and_persist_meta(|m| {
                m.last_applied_log_id = Some(last_log_id);
                if let Some(mem) = new_membership {
                    m.last_membership = mem;
                }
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
            items.push((log_id.index, item));
            responders.push((log_id.index, resp));
        }

        let results: Vec<rustsql_common::Result<QueryResult>> = {
            let _op = self.sm_op_lock.lock().await;
            let res: Vec<rustsql_common::Result<QueryResult>> = match self.mgr.get_db(db_name) {
                Ok(db) => db
                    .writer
                    .apply_deterministic_batch(items)
                    .await
                    .map_err(io_err)?,
                Err(e) => (0..responders.len()).map(|_| Err(e.clone())).collect(),
            };
            if let Some(infra_err) = res
                .iter()
                .find_map(|r| r.as_ref().err().filter(|e| is_infra_apply_error(e)))
            {
                return Err(io_err(format!(
                    "state machine SQL apply infrastructure failure on db '{db_name}': {infra_err}"
                )));
            }
            // Persist last_applied_log_id durably BEFORE releasing sm_op_lock or sending client responses.
            self.persist_applied_async(last_log_id, None).await?;
            res
        };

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
        // Hold `sm_op_lock` only while capturing the exact `(meta, SQLite dumps, security dump)`
        // point-in-time view; release it immediately before zstd compression & SHA-256 hashing so
        // writes continue concurrently.
        let (meta, dumps, sec_dump) = {
            let _op = self.sm_op_lock.lock().await;
            let (last_applied_log, last_membership) = {
                let m = self.meta.read();
                (m.last_applied_log_id, m.last_membership.clone())
            };
            let meta: SnapshotMetaOf<TypeConfig> = SnapshotMeta {
                last_log_id: last_applied_log,
                last_membership,
            };
            let dumps = self
                .mgr
                .export_all_databases_for_snapshot()
                .await
                .map_err(io_err)?;
            let sec_mgr = Arc::clone(self.mgr.security());
            let sec_dump = tokio::task::spawn_blocking(move || sec_mgr.export_for_snapshot())
                .await
                .map_err(io_err)?
                .map_err(io_err)?;
            (meta, dumps, sec_dump)
        };

        let snap_seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let snap_id = format!(
            "{}-{}-{}",
            meta.last_log_id.map(|id| id.leader_id.term).unwrap_or(0),
            meta.last_log_id.map(|id| id.index).unwrap_or(0),
            snap_seq
        );
        let file_name = format!("snap_{snap_id}.rssnap");
        let dest_path = self.snapshots_dir.join(&file_name);

        let meta_for_pack = meta.clone();
        let dest_for_pack = dest_path.clone();
        tokio::task::spawn_blocking(move || {
            pack_databases_snapshot(&meta_for_pack, dumps, Some(sec_dump), &dest_for_pack)
        })
        .await
        .map_err(io_err)??;

        let handle = self.snapshot_registry.acquire_handle(dest_path.clone());

        let sm = self.clone();
        let meta_for_save = meta.clone();
        let file_name_save = file_name.clone();
        let dest_for_reg = dest_path.clone();
        let persist_res = tokio::task::spawn_blocking(move || {
            let sm_post = sm.clone();
            sm.update_and_persist_meta_with_post(
                |m| {
                    let should_replace = m.current_snapshot.as_ref().is_none_or(|cur| {
                        meta_for_save.last_log_id >= cur.meta.last_log_id
                    });
                    if should_replace {
                        let prev = m.current_snapshot.replace(PersistedSnapshotRef {
                            meta: meta_for_save,
                            file_name: file_name_save.clone(),
                        });
                        (true, prev.map(|p| p.file_name))
                    } else {
                        (false, None)
                    }
                },
                |(adopted, prev_file_name)| {
                    if *adopted {
                        sm_post.snapshot_registry.register_current(&dest_for_reg);
                        if let Some(prev_name) = prev_file_name
                            && prev_name != &file_name_save
                        {
                            sm_post
                                .snapshot_registry
                                .retire(sm_post.snapshots_dir.join(prev_name));
                        }
                    } else {
                        // A newer snapshot was already published while this one was compressing.
                        sm_post.snapshot_registry.retire(dest_for_reg.clone());
                    }
                },
            )
        })
        .await
        .map_err(io_err);
        if let Err(e) = persist_res.and_then(|r| r) {
            self.snapshot_registry.retire(dest_path);
            return Err(e);
        }

        info!(
            snapshot_id = %snap_id,
            last_log = ?meta.last_log_id,
            "built Raft cluster snapshot"
        );
        Ok(Snapshot {
            meta,
            snapshot: handle,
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

                    let response_res: Option<rustsql_common::Result<QueryResult>> = {
                        let _op = self.sm_op_lock.lock().await;
                        let mut new_membership: Option<StoredMembershipOf<TypeConfig>> = None;
                        let res: Option<rustsql_common::Result<QueryResult>> = match other_payload {
                            EntryPayload::Blank => None,
                            EntryPayload::Membership(mem) => {
                                new_membership = Some(StoredMembership::new(Some(log_id), mem));
                                None
                            }
                            EntryPayload::Normal(ClusterCommand::ExecTx { db, steps }) => {
                                let res = match self.mgr.get_db(&db) {
                                    Ok(database) => {
                                        database
                                            .writer
                                            .apply_deterministic_tx(log_id.index, steps)
                                            .await
                                    }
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
                            EntryPayload::Normal(ClusterCommand::ExecSecurityAdmin {
                                default_db,
                                sql,
                                auth_user,
                                effective_user,
                            }) => {
                                let sec_mgr = Arc::clone(self.mgr.security());
                                let log_idx = log_id.index;
                                let res = tokio::task::spawn_blocking(move || {
                                    sec_mgr.apply_replicated_admin_sql(
                                        log_idx,
                                        &default_db,
                                        &sql,
                                        &auth_user,
                                        &effective_user,
                                    )
                                })
                                .await
                                .map_err(io_err)?;
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::PurgeOrphanSecurityPolicies {
                                auth_user,
                                effective_user,
                            }) => {
                                let mgr = Arc::clone(&self.mgr);
                                let log_idx = log_id.index;
                                let start = Instant::now();
                                let res = tokio::task::spawn_blocking(move || {
                                    mgr.purge_orphan_security_policies(Some(log_idx)).map(|removed| {
                                        let au = if auth_user.is_empty() {
                                            "raft"
                                        } else {
                                            &auth_user
                                        };
                                        let eu = if effective_user.is_empty() {
                                            au
                                        } else {
                                            &effective_user
                                        };
                                        mgr.security().record_audit(
                                            "ADMIN_SQL",
                                            "cluster",
                                            au,
                                            eu,
                                            "*",
                                            "orphan_policies",
                                            "OK",
                                            &format!("PURGE RUSTSQL ORPHAN POLICIES (removed={removed})"),
                                        );
                                        QueryResult::Exec {
                                            rows_affected: removed,
                                            last_insert_rowid: 0,
                                            engine: EngineKind::Sqlite,
                                            elapsed_us: start.elapsed().as_micros() as u64,
                                        }
                                    })
                                })
                                .await
                                .map_err(io_err)?;
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::CreateFederatedDatabase {
                                name,
                                if_not_exists,
                                options_json,
                                auth_user,
                                effective_user,
                            }) => {
                                let start = Instant::now();
                                let res = match serde_json::from_str::<
                                    rustsql_engine::federated::FederatedDbOptions,
                                >(&options_json)
                                {
                                    Ok(opts) => self
                                        .mgr
                                        .create_federated_database(&name, if_not_exists, opts)
                                        .await
                                        .map(|_| {
                                            let au = if auth_user.is_empty() {
                                                "raft"
                                            } else {
                                                &auth_user
                                            };
                                            let eu = if effective_user.is_empty() {
                                                au
                                            } else {
                                                &effective_user
                                            };
                                            self.mgr.security().record_audit(
                                                "FEDERATED_ADMIN",
                                                "cluster",
                                                au,
                                                eu,
                                                &name,
                                                "federated",
                                                "OK",
                                                &format!("CREATE DATABASE {name} TYPE DORIS_CACHE"),
                                            );
                                            QueryResult::Exec {
                                                rows_affected: 1,
                                                last_insert_rowid: 0,
                                                engine: EngineKind::Sqlite,
                                                elapsed_us: start.elapsed().as_micros() as u64,
                                            }
                                        }),
                                    Err(e) => Err(RustSqlError::Cluster(format!(
                                        "invalid replicated federated db options: {e}"
                                    ))),
                                };
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::AlterFederatedDatabase {
                                db,
                                kv,
                                auth_user,
                                effective_user,
                            }) => {
                                let res = self
                                    .mgr
                                    .get_federated_db(&db)
                                    .and_then(|fed| fed.apply_alter_db_options(&kv));
                                if res.is_ok() {
                                    let au = if auth_user.is_empty() {
                                        "raft"
                                    } else {
                                        &auth_user
                                    };
                                    let eu = if effective_user.is_empty() {
                                        au
                                    } else {
                                        &effective_user
                                    };
                                    self.mgr.security().record_audit(
                                        "FEDERATED_ADMIN",
                                        "cluster",
                                        au,
                                        eu,
                                        &db,
                                        "federated",
                                        "OK",
                                        &format!("ALTER DATABASE {db} SET (...)"),
                                    );
                                }
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::UpsertFederatedTable {
                                db,
                                if_not_exists,
                                entry_json,
                                auth_user,
                                effective_user,
                            }) => {
                                let res = match serde_json::from_str::<
                                    rustsql_engine::federated::FederatedTableEntry,
                                >(&entry_json)
                                {
                                    Ok(entry) => {
                                        let tbl = entry.local_name.clone();
                                        let r = self.mgr.apply_replicated_federated_add_table(
                                            &db,
                                            entry,
                                            if_not_exists,
                                        );
                                        if r.is_ok() {
                                            let au = if auth_user.is_empty() {
                                                "raft"
                                            } else {
                                                &auth_user
                                            };
                                            let eu = if effective_user.is_empty() {
                                                au
                                            } else {
                                                &effective_user
                                            };
                                            self.mgr.security().record_audit(
                                                "FEDERATED_ADMIN",
                                                "cluster",
                                                au,
                                                eu,
                                                &db,
                                                &tbl,
                                                "OK",
                                                &format!("ALTER DATABASE {db} ADD TABLE {tbl}"),
                                            );
                                        }
                                        r
                                    }
                                    Err(e) => Err(RustSqlError::Cluster(format!(
                                        "invalid replicated federated table entry: {e}"
                                    ))),
                                };
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::AlterFederatedTable {
                                db,
                                local_table,
                                kv,
                                auth_user,
                                effective_user,
                            }) => {
                                let res = self.mgr.get_federated_db(&db).and_then(|fed| {
                                    fed.apply_alter_table_options(&local_table, &kv)
                                });
                                if res.is_ok() {
                                    let au = if auth_user.is_empty() {
                                        "raft"
                                    } else {
                                        &auth_user
                                    };
                                    let eu = if effective_user.is_empty() {
                                        au
                                    } else {
                                        &effective_user
                                    };
                                    self.mgr.security().record_audit(
                                        "FEDERATED_ADMIN",
                                        "cluster",
                                        au,
                                        eu,
                                        &db,
                                        &local_table,
                                        "OK",
                                        &format!(
                                            "ALTER DATABASE {db} ALTER TABLE {local_table} SET (...)"
                                        ),
                                    );
                                }
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::DropFederatedTable {
                                db,
                                local_table,
                                if_exists,
                                auth_user,
                                effective_user,
                            }) => {
                                let res = self
                                    .mgr
                                    .get_federated_db(&db)
                                    .and_then(|fed| fed.apply_drop_table(&local_table, if_exists));
                                if res.is_ok() {
                                    let au = if auth_user.is_empty() {
                                        "raft"
                                    } else {
                                        &auth_user
                                    };
                                    let eu = if effective_user.is_empty() {
                                        au
                                    } else {
                                        &effective_user
                                    };
                                    self.mgr.security().record_audit(
                                        "FEDERATED_ADMIN",
                                        "cluster",
                                        au,
                                        eu,
                                        &db,
                                        &local_table,
                                        "OK",
                                        &format!("ALTER DATABASE {db} DROP TABLE {local_table}"),
                                    );
                                }
                                Some(res)
                            }
                            EntryPayload::Normal(ClusterCommand::Noop) => Some(Ok(
                                QueryResult::Exec {
                                    rows_affected: 0,
                                    last_insert_rowid: 0,
                                    engine: EngineKind::Sqlite,
                                    elapsed_us: 0,
                                },
                            )),
                            EntryPayload::Normal(ClusterCommand::ExecSql { .. }) => unreachable!(),
                        };

                        if let Some(Err(ref e)) = res
                            && is_infra_apply_error(e)
                        {
                            return Err(io_err(format!(
                                "state machine apply infrastructure failure at log {log_id}: {e}"
                            )));
                        }

                        self.persist_applied_async(log_id, new_membership).await?;
                        res
                    };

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
            .tempdir_in(&self.snapshots_dir)?;
        let extract_path = extract_dir.path().to_path_buf();
        let src_path = snapshot.path.clone();

        let unpacked = tokio::task::spawn_blocking(move || {
            unpack_and_verify_snapshot(&src_path, &extract_path)
        })
        .await
        .map_err(io_err)??;
        let archive_meta = unpacked.meta;
        let extracted_dbs = unpacked.databases;
        let extracted_sec_db = unpacked.security_db;

        if archive_meta.last_log_id != meta.last_log_id
            || archive_meta.last_membership != meta.last_membership
        {
            warn!(
                expected_log = ?meta.last_log_id,
                actual_log = ?archive_meta.last_log_id,
                "snapshot metadata mismatch; rejecting snapshot"
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot metadata mismatch",
            ));
        }

        let _op = self.sm_op_lock.lock().await;

        self.mgr
            .replace_all_databases_from_snapshot(extracted_dbs)
            .await
            .map_err(io_err)?;
        if let Some(sec_path) = extracted_sec_db {
            let sec_mgr = Arc::clone(self.mgr.security());
            tokio::task::spawn_blocking(move || sec_mgr.replace_from_snapshot(&sec_path))
                .await
                .map_err(io_err)?
                .map_err(io_err)?;
        }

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
            if let Err(e) = tokio::fs::copy(&snapshot.path, &tmp_copy).await {
                let _ = tokio::fs::remove_file(&tmp_copy).await;
                return Err(e);
            }
            if let Err(e) = tokio::fs::rename(&tmp_copy, &persisted_path).await {
                let _ = tokio::fs::remove_file(&tmp_copy).await;
                return Err(e);
            }
        }

        let sm = self.clone();
        let meta_save = meta.clone();
        let file_name_save = file_name.clone();
        let persisted_for_reg = persisted_path.clone();
        tokio::task::spawn_blocking(move || {
            let sm_post = sm.clone();
            sm.update_and_persist_meta_with_post(
                |m| {
                    m.last_applied_log_id = meta_save.last_log_id;
                    m.last_membership = meta_save.last_membership.clone();
                    m.current_snapshot
                        .replace(PersistedSnapshotRef {
                            meta: meta_save,
                            file_name: file_name_save.clone(),
                        })
                        .map(|p| p.file_name)
                },
                |prev_file_name| {
                    sm_post
                        .snapshot_registry
                        .register_current(&persisted_for_reg);
                    if let Some(prev_name) = prev_file_name
                        && prev_name != &file_name_save
                    {
                        sm_post
                            .snapshot_registry
                            .retire(sm_post.snapshots_dir.join(prev_name));
                    }
                },
            )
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
        let (meta, handle) = {
            let guard = self.meta.read();
            let Some(sr) = guard.current_snapshot.as_ref() else {
                return Ok(None);
            };
            let path = self.snapshots_dir.join(&sr.file_name);
            if !path.exists() {
                return Ok(None);
            }
            (sr.meta.clone(), self.snapshot_registry.acquire_handle(path))
        };
        Ok(Some(Snapshot {
            meta,
            snapshot: handle,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::impls::leader_id_adv::LeaderId;
    use openraft::vote::RaftLeaderId;
    use openraft::{Entry, LogId};
    use rustsql_common::{Config, QueryParams};

    fn make_entry(index: u64, sql: &str) -> EntryResponder<TypeConfig> {
        let lid = LeaderId::new(1, 1);
        let entry = Entry {
            log_id: LogId::new(lid, index),
            payload: EntryPayload::Normal(ClusterCommand::exec_sql(
                "default".to_string(),
                sql.to_string(),
                QueryParams::None,
                1_700_000_000_000 + index as i64,
                index,
            )),
        };
        (entry, None)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn snapshot_matches_exact_last_log_id_under_concurrent_apply_and_prunes_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        cfg.sqlite.read_pool_size = 2;

        let mgr = DatabaseManager::open(cfg).unwrap();
        let cluster_dir = dir.path().join(".cluster");
        let mut sm = RustSqlStateMachine::open(Arc::clone(&mgr), cluster_dir.clone()).unwrap();

        // Log 1: CREATE TABLE; Log 2: INSERT initial value 0
        let init_entries = vec![
            Ok(make_entry(1, "CREATE TABLE ctr (v INTEGER NOT NULL)")),
            Ok(make_entry(2, "INSERT INTO ctr VALUES (0)")),
        ];
        sm.apply(futures::stream::iter(init_entries)).await.unwrap();

        // Concurrently apply 60 single-log increments while repeatedly building snapshots.
        // Every snapshot MUST contain the exact counter value matching `meta.last_log_id.index - 2`.
        let mut sm_writer = sm.clone();
        let writer_task = tokio::spawn(async move {
            for idx in 3..=62u64 {
                let strm = futures::stream::iter(vec![Ok(make_entry(
                    idx,
                    "UPDATE ctr SET v = v + 1",
                ))]);
                sm_writer.apply(strm).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let mut built_count = 0usize;
        for _ in 0..8 {
            let mut builder = sm.get_snapshot_builder().await;
            let snap = builder.build_snapshot().await.unwrap();
            let snap_idx = snap.meta.last_log_id.map(|id| id.index).unwrap_or(0);
            let expected_val = snap_idx.saturating_sub(2) as i64;

            let extract_dir = tempfile::tempdir().unwrap();
            let unpacked =
                unpack_and_verify_snapshot(&snap.snapshot.path, extract_dir.path()).unwrap();
            let dbs = unpacked.databases;
            let (_, db_path) = dbs.iter().find(|(n, _)| n == "default").unwrap();
            let conn = rusqlite::Connection::open(db_path).unwrap();
            let actual_val: i64 = conn
                .query_row("SELECT v FROM ctr", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                actual_val, expected_val,
                "snapshot DB state (ctr={actual_val}) diverged from snapshot meta last_log_id={snap_idx} (expected ctr={expected_val})"
            );
            built_count += 1;
            drop(snap);
        }

        writer_task.await.unwrap();
        assert!(built_count >= 8);

        // Verify a held SnapshotFileHandle keeps its retired file alive until dropped, then cleans up.
        let held = sm.get_current_snapshot().await.unwrap().expect("current snapshot");
        let held_path = held.snapshot.path.clone();
        let mut builder = sm.get_snapshot_builder().await;
        let newer = builder.build_snapshot().await.unwrap();
        assert_ne!(held_path, newer.snapshot.path);
        assert!(held_path.exists(), "held retired snapshot must remain readable while leased");
        drop(held);
        assert!(!held_path.exists(), "retired snapshot must be deleted once last handle drops");
        drop(newer);

        // After all older SnapshotFileHandles are dropped, only the single current snapshot should remain on disk.
        let remaining_snaps: Vec<_> = std::fs::read_dir(sm.snapshots_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(".rssnap")
            })
            .collect();
        assert_eq!(
            remaining_snaps.len(),
            1,
            "expected retired snapshot files to be pruned, found {}",
            remaining_snaps.len()
        );

        mgr.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crash_recovery_replay_is_idempotent_when_sm_meta_lags_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        cfg.sqlite.read_pool_size = 1;

        let cluster_dir = dir.path().join(".cluster");
        let meta_path = cluster_dir.join("sm_meta.json");

        {
            let mgr = DatabaseManager::open(cfg.clone()).unwrap();
            let mut sm = RustSqlStateMachine::open(Arc::clone(&mgr), cluster_dir.clone()).unwrap();

            sm.apply(futures::stream::iter(vec![
                Ok(make_entry(1, "CREATE TABLE bal (amt INTEGER NOT NULL)")),
                Ok(make_entry(2, "INSERT INTO bal VALUES (100)")),
            ]))
            .await
            .unwrap();

            // Save sm_meta.json at index 2 to simulate crash after index 3..=4 commit to SQLite
            // but before sm_meta.json is renamed on disk.
            let stale_meta = std::fs::read(&meta_path).unwrap();

            sm.apply(futures::stream::iter(vec![
                Ok(make_entry(3, "UPDATE bal SET amt = amt + 25")),
                Ok(make_entry(4, "UPDATE bal SET amt = amt + 50")),
            ]))
            .await
            .unwrap();

            // Simulate ExecTx (log 5) also committed before crash
            let lid = LeaderId::new(1, 1);
            let tx_entry = Entry {
                log_id: LogId::new(lid, 5),
                payload: EntryPayload::Normal(ClusterCommand::ExecTx {
                    db: "default".to_string(),
                    steps: vec![DeterministicSqlItem {
                        sql: "UPDATE bal SET amt = amt + 10".to_string(),
                        params: QueryParams::None,
                        wall_time_ms: 1_700_000_000_005,
                        rng_seed: 5,
                    }],
                }),
            };
            sm.apply(futures::stream::iter(vec![Ok((tx_entry, None))]))
                .await
                .unwrap();

            mgr.shutdown().await;
            std::fs::write(&meta_path, stale_meta).unwrap();
        }

        // Restart node and replay committed logs 3, 4, 5 as OpenRaft does on recovery
        let mgr = DatabaseManager::open(cfg).unwrap();
        let mut sm = RustSqlStateMachine::open(Arc::clone(&mgr), cluster_dir).unwrap();
        assert_eq!(sm.last_applied_index(), 2);

        let lid = LeaderId::new(1, 1);
        let tx_entry = Entry {
            log_id: LogId::new(lid, 5),
            payload: EntryPayload::Normal(ClusterCommand::ExecTx {
                db: "default".to_string(),
                steps: vec![DeterministicSqlItem {
                    sql: "UPDATE bal SET amt = amt + 10".to_string(),
                    params: QueryParams::None,
                    wall_time_ms: 1_700_000_000_005,
                    rng_seed: 5,
                }],
            }),
        };
        sm.apply(futures::stream::iter(vec![
            Ok(make_entry(3, "UPDATE bal SET amt = amt + 25")),
            Ok(make_entry(4, "UPDATE bal SET amt = amt + 50")),
            Ok((tx_entry, None)),
            Ok(make_entry(6, "UPDATE bal SET amt = amt + 1")),
        ]))
        .await
        .unwrap();

        let res = mgr
            .execute(
                "default",
                1,
                "SELECT amt FROM bal",
                QueryParams::None,
                rustsql_common::EngineHint::Sqlite,
            )
            .await
            .unwrap();
        let amt = match res {
            QueryResult::Rows { rows, .. } => match rows[0][0] {
                rustsql_common::SqlValue::Integer(v) => v,
                _ => panic!("expected integer"),
            },
            _ => panic!("expected rows"),
        };
        // Expected: 100 + 25 + 50 + 10 + 1 = 186 (NOT 100 + 2*(25+50+10) + 1 = 271!)
        assert_eq!(amt, 186, "crash recovery replay applied already-committed logs twice");
        mgr.shutdown().await;
    }

    #[test]
    fn is_infra_apply_error_classifies_storage_vs_sql_errors() {
        assert!(is_infra_apply_error(&RustSqlError::Io("disk full".into())));
        assert!(is_infra_apply_error(&RustSqlError::Internal("writer dead".into())));
        assert!(is_infra_apply_error(&RustSqlError::Sqlite {
            code: 13, // SQLITE_FULL
            message: "database or disk is full".into(),
        }));
        assert!(is_infra_apply_error(&RustSqlError::Sqlite {
            code: 10 | (1 << 8), // SQLITE_IOERR_READ
            message: "disk I/O error".into(),
        }));
        assert!(!is_infra_apply_error(&RustSqlError::Sqlite {
            code: 19, // SQLITE_CONSTRAINT
            message: "UNIQUE constraint failed".into(),
        }));
        assert!(!is_infra_apply_error(&RustSqlError::DatabaseNotFound("missing".into())));
        assert!(!is_infra_apply_error(&RustSqlError::Protocol("unterminated tx".into())));
    }

    #[tokio::test]
    async fn unterminated_multi_stmt_tx_returns_error_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.enabled = false;
        cfg.sqlite.read_pool_size = 1;
        let mgr = DatabaseManager::open(cfg).unwrap();
        let db = mgr.get_db("default").unwrap();
        let init = db
            .writer
            .apply_deterministic_batch(vec![(
                1,
                DeterministicSqlItem {
                    sql: "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);"
                        .to_string(),
                    params: QueryParams::None,
                    wall_time_ms: 1_700_000_000_001,
                    rng_seed: 1,
                },
            )])
            .await
            .unwrap();
        assert!(init[0].is_ok(), "multi-stmt DDL+DML should succeed: {:?}", init[0]);

        let unterminated = db
            .writer
            .apply_deterministic_batch(vec![(
                2,
                DeterministicSqlItem {
                    sql: "BEGIN; INSERT INTO t VALUES (2);".to_string(),
                    params: QueryParams::None,
                    wall_time_ms: 1_700_000_000_002,
                    rng_seed: 2,
                },
            )])
            .await
            .unwrap();
        assert!(
            matches!(unterminated[0], Err(RustSqlError::Protocol(_))),
            "unterminated multi-stmt tx must fail explicitly instead of silently returning Ok: {:?}",
            unterminated[0]
        );

        // Writer must remain healthy and row (2) must not be committed.
        let follow = db
            .writer
            .apply_deterministic_batch(vec![(
                3,
                DeterministicSqlItem {
                    sql: "INSERT INTO t VALUES (3)".to_string(),
                    params: QueryParams::None,
                    wall_time_ms: 1_700_000_000_003,
                    rng_seed: 3,
                },
            )])
            .await
            .unwrap();
        assert!(follow[0].is_ok());

        let res = mgr
            .execute(
                "default",
                1,
                "SELECT id FROM t ORDER BY id",
                QueryParams::None,
                rustsql_common::EngineHint::Sqlite,
            )
            .await
            .unwrap();
        match res {
            QueryResult::Rows { rows, .. } => {
                let ids: Vec<i64> = rows
                    .into_iter()
                    .map(|r| match r[0] {
                        rustsql_common::SqlValue::Integer(v) => v,
                        _ => panic!("expected integer"),
                    })
                    .collect();
                assert_eq!(ids, vec![1, 3]);
            }
            _ => panic!("expected rows"),
        }
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn replicated_security_admin_apply_idempotency_and_snapshot_install() {
        let dir1 = tempfile::tempdir().unwrap();
        let mut cfg1 = Config::default();
        cfg1.server.data_dir = dir1.path().to_path_buf();
        cfg1.columnar.enabled = false;
        cfg1.sqlite.read_pool_size = 1;
        let mgr1 = DatabaseManager::open(cfg1).unwrap();
        let mut sm1 = RustSqlStateMachine::open(Arc::clone(&mgr1), dir1.path().join(".cluster"))
            .unwrap();

        let make_sec_entry = |idx: u64, sql: &str| -> EntryResponder<TypeConfig> {
            let lid = LeaderId::new(1, 1);
            let entry = Entry {
                log_id: LogId::new(lid, idx),
                payload: EntryPayload::Normal(ClusterCommand::ExecSecurityAdmin {
                    default_db: "default".to_string(),
                    sql: sql.to_string(),
                    auth_user: "admin".to_string(),
                    effective_user: "admin".to_string(),
                }),
            };
            (entry, None)
        };

        let entries = vec![
            Ok(make_sec_entry(1, "CREATE ROLE r_sm")),
            Ok(make_sec_entry(2, "CREATE USER emp_sm IDENTIFIED BY 'sm_pw'")),
            Ok(make_sec_entry(3, "SET USER ATTRIBUTE emp_sm dept_id = 'D42'")),
            Ok(make_sec_entry(4, "GRANT ROLE r_sm TO USER emp_sm")),
            Ok(make_sec_entry(5, "GRANT SELECT ON default.orders TO ROLE r_sm")),
            Ok(make_sec_entry(
                6,
                "CREATE ROW POLICY p_sm ON default.orders FOR ROLE r_sm USING (dept_id = CURRENT_ATTR('dept_id'))",
            )),
            Ok(make_sec_entry(
                7,
                "CREATE COLUMN POLICY c_sm ON default.orders.phone FOR ALL MASK PHONE",
            )),
        ];
        sm1.apply(futures::stream::iter(entries)).await.unwrap();
        assert!(mgr1.security().snapshot().user("emp_sm").is_some());

        let mut builder = sm1.get_snapshot_builder().await;
        let snap = builder.build_snapshot().await.unwrap();

        // Install snapshot onto a brand-new node 2 state machine and verify security catalog copied.
        let dir2 = tempfile::tempdir().unwrap();
        let mut cfg2 = Config::default();
        cfg2.server.data_dir = dir2.path().to_path_buf();
        cfg2.columnar.enabled = false;
        cfg2.sqlite.read_pool_size = 1;
        let mgr2 = DatabaseManager::open(cfg2).unwrap();
        let mut sm2 = RustSqlStateMachine::open(Arc::clone(&mgr2), dir2.path().join(".cluster"))
            .unwrap();

        sm2.install_snapshot(&snap.meta, snap.snapshot).await.unwrap();
        let snap2 = mgr2.security().snapshot();
        assert!(snap2.user("emp_sm").is_some());
        assert_eq!(
            snap2
                .user_attrs
                .get("emp_sm")
                .and_then(|m| m.get("dept_id"))
                .map(String::as_str),
            Some("D42")
        );
        assert!(snap2.effective_row_filter("emp_sm", "default", "orders").is_some());
        assert!(snap2.effective_column_action("emp_sm", "default", "orders", "phone").is_some());

        // Crash-recovery replay of an already-applied index on node 2 stays idempotent.
        sm2.apply(futures::stream::iter(vec![Ok(make_sec_entry(
            2,
            "CREATE USER emp_sm IDENTIFIED BY 'sm_pw'",
        ))]))
        .await
        .unwrap();

        mgr1.shutdown().await;
        mgr2.shutdown().await;
    }
}
