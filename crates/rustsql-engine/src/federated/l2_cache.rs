use crate::columnar::segment::{SegmentCacheBudget, SegmentEntry, SegmentManifestEntry};
use crate::federated::catalog::{FederatedCatalogSnapshot, FederatedTableEntry};
use crate::federated::ddl::FederatedCacheMode;
use crate::federated::doris_client::ParquetLoadResult;
use parking_lot::{Mutex, RwLock};
use roaring::RoaringTreemap;
use rustsql_common::{Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LATEST_SNAPSHOT_PARTITION_NAME: &str = "_latest_snapshot";
const HIT_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
const STALE_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;
const DISK_HIGH_WATERMARK_PCT: u128 = 85;
const DISK_LOW_WATERMARK_PCT: u128 = 70;

pub fn segment_parquet_schema_matches(
    path: &Path,
    expected: &datafusion::arrow::datatypes::SchemaRef,
) -> bool {
    use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(builder) = ParquetRecordBatchReaderBuilder::try_new(file) else {
        return false;
    };
    let actual = builder.schema();
    if actual.fields().len() != expected.fields().len() {
        return false;
    }
    actual
        .fields()
        .iter()
        .zip(expected.fields().iter())
        .all(|(a, e)| a.name().eq_ignore_ascii_case(e.name()) && a.data_type() == e.data_type())
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum L2PartitionState {
    Fresh,
    Stale,
}

impl L2PartitionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "FRESH",
            Self::Stale => "STALE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedL2Entry {
    table_lower: String,
    partition_name: String,
    #[serde(default)]
    upstream: String,
    #[serde(default)]
    src_db: String,
    #[serde(default)]
    src_table: String,
    state: L2PartitionState,
    schema_epoch: u64,
    visible_version: i64,
    rel_dir: String,
    segments: Vec<SegmentManifestEntry>,
    row_count: u64,
    disk_bytes: u64,
    cached_at_ms: i64,
    last_accessed_ms: i64,
    access_count: u64,
    stale_since_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedL2Manifest {
    entries: Vec<PersistedL2Entry>,
}

#[derive(Debug)]
struct LiveL2Entry {
    table_lower: String,
    partition_name: String,
    upstream: String,
    src_db: String,
    src_table: String,
    state: L2PartitionState,
    schema_epoch: u64,
    visible_version: i64,
    rel_dir: String,
    segments: Vec<Arc<SegmentEntry>>,
    row_count: u64,
    disk_bytes: u64,
    cached_at_ms: i64,
    last_accessed_ms: AtomicI64,
    access_count: AtomicU64,
    stale_since_ms: Option<i64>,
}

/// Public snapshot of one cached L2 partition for `SHOW RUSTSQL FEDERATED PARTITIONS`.
#[derive(Debug, Clone)]
pub struct L2PartitionInfo {
    pub table_lower: String,
    pub partition_name: String,
    pub state: L2PartitionState,
    pub schema_epoch: u64,
    pub visible_version: i64,
    pub row_count: u64,
    pub disk_bytes: u64,
    pub segment_count: usize,
    pub cached_at_ms: i64,
    pub last_accessed_ms: i64,
    pub access_count: u64,
}

/// Summary statistics for L2 cache used in `SHOW RUSTSQL FEDERATED STATUS`.
#[derive(Debug, Clone, Default)]
pub struct L2CacheStats {
    pub fresh_partitions: usize,
    pub stale_partitions: usize,
    pub loading_partitions: usize,
    pub total_segments: usize,
    pub total_rows: u64,
    pub total_disk_bytes: u64,
    pub max_disk_bytes: u64,
}

/// Partition-level pure-Parquet L2 cache manager.
///
/// Zero rows ever touch SQLite `main.db`: every cached partition is stored under
/// `<l2_dir>/<table_lower>/<safe_partition>/e<epoch>_v<ver>/seg_*.parquet` and exposed
/// to DataFusion via `SegmentEntry` sharing the process-wide `SegmentCacheBudget`.
pub struct L2PartitionCache {
    base_dir: PathBuf,
    manifest_path: PathBuf,
    noop: bool,
    budget: Arc<SegmentCacheBudget>,
    entries: RwLock<BTreeMap<(String, String), LiveL2Entry>>,
    /// Monotonic load generation counter so reloading the same `(epoch, version)` after eviction
    /// uses a distinct directory and never collides with an active reader's `SegmentFileGuard`.
    next_load_gen: AtomicU64,
    /// Active background loads keyed by `(table_lower, partition_name)` for Single-Flight dedup.
    loading: Mutex<HashSet<(String, String)>>,
    /// Notified whenever any partition finishes loading so explicit `WARMUP` can wait cleanly.
    load_done_notify: tokio::sync::Notify,
    /// Last completed/started load timestamp per partition for `refresh_cooldown_secs` debounce.
    last_load_ms: Mutex<HashMap<(String, String), i64>>,
    /// 24h sliding window of `(ts_ms, query_fingerprint)` per `(table_lower, partition_name)`.
    hit_log: Mutex<HitLogMap>,
    /// Pending version-directory cleanup paths whose Parquet files were marked for deletion.
    pending_dir_cleanup: Mutex<Vec<PathBuf>>,
    /// Protects manifest atomic write sequencing.
    manifest_lock: Mutex<()>,
}

type HitLogMap = HashMap<(String, String), VecDeque<(i64, u64)>>;

impl L2PartitionCache {
    /// No-op in-memory instance for OpenRaft voter nodes (creates zero directories/files on disk).
    pub fn new_noop(base_dir: PathBuf, budget: Arc<SegmentCacheBudget>) -> Self {
        let manifest_path = base_dir.join("manifest.json");
        Self {
            base_dir,
            manifest_path,
            noop: true,
            budget,
            entries: RwLock::new(BTreeMap::new()),
            next_load_gen: AtomicU64::new(1),
            loading: Mutex::new(HashSet::new()),
            load_done_notify: tokio::sync::Notify::new(),
            last_load_ms: Mutex::new(HashMap::new()),
            hit_log: Mutex::new(HashMap::new()),
            pending_dir_cleanup: Mutex::new(Vec::new()),
            manifest_lock: Mutex::new(()),
        }
    }

    pub fn open(base_dir: PathBuf, budget: Arc<SegmentCacheBudget>) -> Result<Self> {
        std::fs::create_dir_all(&base_dir)?;
        let manifest_path = base_dir.join("manifest.json");
        let mut entries = BTreeMap::new();
        let mut active_rel_dirs = HashSet::new();

        if manifest_path.exists()
            && let Ok(raw) = std::fs::read_to_string(&manifest_path)
            && let Ok(parsed) = serde_json::from_str::<PersistedL2Manifest>(&raw)
        {
            for item in parsed.entries {
                let dir = base_dir.join(&item.rel_dir);
                let mut segs = Vec::with_capacity(item.segments.len());
                let mut all_present = true;
                let mut actual_disk_bytes = 0u64;
                for meta in &item.segments {
                    let seg_path = dir.join(&meta.file_name);
                    let Ok(fs_meta) = std::fs::metadata(&seg_path) else {
                        all_present = false;
                        break;
                    };
                    actual_disk_bytes = actual_disk_bytes.saturating_add(fs_meta.len());
                    segs.push(Arc::new(SegmentEntry::new(
                        meta.clone(),
                        seg_path,
                        Arc::new(RoaringTreemap::new()),
                        None,
                        None,
                        Arc::clone(&budget),
                    )));
                }
                if all_present {
                    active_rel_dirs.insert(item.rel_dir.clone());
                    let key = (item.table_lower.clone(), item.partition_name.clone());
                    entries.insert(
                        key,
                        LiveL2Entry {
                            table_lower: item.table_lower,
                            partition_name: item.partition_name,
                            upstream: item.upstream,
                            src_db: item.src_db,
                            src_table: item.src_table,
                            state: item.state,
                            schema_epoch: item.schema_epoch,
                            visible_version: item.visible_version,
                            rel_dir: item.rel_dir,
                            segments: segs,
                            row_count: item.row_count,
                            disk_bytes: if actual_disk_bytes > 0 {
                                actual_disk_bytes
                            } else {
                                item.disk_bytes
                            },
                            cached_at_ms: item.cached_at_ms,
                            last_accessed_ms: AtomicI64::new(item.last_accessed_ms),
                            access_count: AtomicU64::new(item.access_count),
                            stale_since_ms: item.stale_since_ms,
                        },
                    );
                }
            }
        }

        // Remove orphan leftover temp or superseded version directories from previous crashes.
        cleanup_orphan_version_dirs(&base_dir, &active_rel_dirs);

        let seed_gen = ((now_ms().max(1) as u64) << 16).max(1);
        Ok(Self {
            base_dir,
            manifest_path,
            noop: false,
            budget,
            entries: RwLock::new(entries),
            next_load_gen: AtomicU64::new(seed_gen),
            loading: Mutex::new(HashSet::new()),
            load_done_notify: tokio::sync::Notify::new(),
            last_load_ms: Mutex::new(HashMap::new()),
            hit_log: Mutex::new(HashMap::new()),
            pending_dir_cleanup: Mutex::new(Vec::new()),
            manifest_lock: Mutex::new(()),
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn budget(&self) -> &Arc<SegmentCacheBudget> {
        &self.budget
    }

    /// Unique version directory for loading one `(table, partition, epoch, version)` into Parquet.
    /// Includes a monotonic load generation so evict+reload of the same `(epoch, version)` while
    /// an active reader holds an older `SegmentFileGuard` never collides on file paths.
    pub fn build_version_dir(
        &self,
        table_lower: &str,
        partition_name: &str,
        schema_epoch: u64,
        visible_version: i64,
    ) -> (String, PathBuf) {
        let safe_tbl = sanitize_path_component(table_lower);
        let safe_part = sanitize_path_component(partition_name);
        let load_gen = self.next_load_gen.fetch_add(1, Ordering::Relaxed);
        let rel = format!("{safe_tbl}/{safe_part}/e{schema_epoch}_v{visible_version}_g{load_gen}");
        let full = self.base_dir.join(&rel);
        (rel, full)
    }

    /// Return fresh cached `SegmentEntry`s if `(table, partition)` matches exact `(epoch, version)`.
    /// Uses a shared read lock + atomics so concurrent OLAP queries never contend on a write lock.
    pub fn get_fresh_segments(
        &self,
        table: &str,
        partition: &str,
        expected_epoch: u64,
        expected_version: i64,
    ) -> Option<Vec<Arc<SegmentEntry>>> {
        let key = (table.to_ascii_lowercase(), partition.to_string());
        let guard = self.entries.read();
        let entry = guard.get(&key)?;
        if entry.state != L2PartitionState::Fresh
            || entry.schema_epoch != expected_epoch
            || entry.visible_version != expected_version
        {
            return None;
        }
        entry.last_accessed_ms.store(now_ms(), Ordering::Relaxed);
        entry.access_count.fetch_add(1, Ordering::Relaxed);
        Some(entry.segments.clone())
    }

    /// Non-mutating check of whether a partition is fresh at exact `(epoch, version)`.
    pub fn is_fresh(
        &self,
        table: &str,
        partition: &str,
        expected_epoch: u64,
        expected_version: i64,
    ) -> bool {
        let key = (table.to_ascii_lowercase(), partition.to_string());
        let guard = self.entries.read();
        guard.get(&key).is_some_and(|e| {
            e.state == L2PartitionState::Fresh
                && e.schema_epoch == expected_epoch
                && e.visible_version == expected_version
        })
    }

    pub fn is_loading(&self, table: &str, partition: &str) -> bool {
        self.loading
            .lock()
            .contains(&(table.to_ascii_lowercase(), partition.to_string()))
    }

    /// Record a query access for 24h hit-count admission and return the number of distinct
    /// query fingerprints hitting `(table, partition)` in the trailing 24 hours.
    pub fn record_query_hit(&self, table: &str, partition: &str, query_fp: u64) -> usize {
        self.record_query_hit_at(table, partition, query_fp, now_ms())
    }

    pub fn record_query_hit_at(
        &self,
        table: &str,
        partition: &str,
        query_fp: u64,
        ts_ms: i64,
    ) -> usize {
        let key = (table.to_ascii_lowercase(), partition.to_string());
        let mut guard = self.hit_log.lock();
        let deque = guard.entry(key).or_default();
        let cutoff = ts_ms.saturating_sub(HIT_WINDOW_MS);
        while deque.front().is_some_and(|(t, _)| *t < cutoff) {
            deque.pop_front();
        }
        deque.push_back((ts_ms, query_fp));
        // Bound per-partition history to prevent unbounded RAM growth under heavy query rates.
        if deque.len() > 2048 {
            deque.pop_front();
        }
        let distinct: HashSet<u64> = deque.iter().map(|(_, fp)| *fp).collect();
        distinct.len()
    }

    /// Decide whether a missed partition qualifies for L2 admission under table & DB policy.
    pub fn should_admit_partition(
        &self,
        table: &FederatedTableEntry,
        partition_name: &str,
        partition_size_bytes: u64,
        distinct_24h_hits: usize,
    ) -> bool {
        let max_part_bytes = table.options.max_partition_bytes();
        if max_part_bytes > 0 && partition_size_bytes > max_part_bytes {
            return false;
        }
        match table.options.cache_mode {
            FederatedCacheMode::L1Only => false,
            FederatedCacheMode::L2Full => true,
            FederatedCacheMode::L2LatestSnapshot => {
                partition_name == LATEST_SNAPSHOT_PARTITION_NAME
                    && table.options.snapshot_column.is_some()
                    && table.latest_snapshot_val.is_some()
            }
            FederatedCacheMode::L2Partition => {
                let threshold = table.options.admit_hits.max(1) as usize;
                table.options.pinned || distinct_24h_hits >= threshold
            }
        }
    }

    /// Try claiming the Single-Flight load slot for `(table, partition)` respecting cooldown.
    /// Returns `true` if the caller owns the load slot and must call `finish_load_slot`.
    pub fn try_claim_load_slot(
        &self,
        table: &str,
        partition: &str,
        cooldown_secs: u64,
        bypass_cooldown: bool,
    ) -> bool {
        self.try_claim_load_slot_at(table, partition, cooldown_secs, bypass_cooldown, now_ms())
    }

    pub fn try_claim_load_slot_at(
        &self,
        table: &str,
        partition: &str,
        cooldown_secs: u64,
        bypass_cooldown: bool,
        ts_ms: i64,
    ) -> bool {
        let key = (table.to_ascii_lowercase(), partition.to_string());
        if !bypass_cooldown && cooldown_secs > 0 {
            let last = self.last_load_ms.lock().get(&key).copied();
            if let Some(prev) = last
                && ts_ms.saturating_sub(prev) < (cooldown_secs as i64).saturating_mul(1000)
            {
                return false;
            }
        }
        let mut loading = self.loading.lock();
        if loading.contains(&key) {
            return false;
        }
        loading.insert(key);
        true
    }

    pub fn finish_load_slot(&self, table: &str, partition: &str, mark_cooldown: bool) {
        let key = (table.to_ascii_lowercase(), partition.to_string());
        self.loading.lock().remove(&key);
        if mark_cooldown {
            self.last_load_ms.lock().insert(key, now_ms());
        }
        self.load_done_notify.notify_waiters();
    }

    /// Wait until an in-flight background load for `(table, partition)` completes.
    /// Uses `tokio::pin!` + `.enable()` before re-checking `is_loading` to prevent lost wakeups.
    pub async fn wait_until_not_loading(&self, table: &str, partition: &str) {
        while self.is_loading(table, partition) {
            let notified = self.load_done_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_loading(table, partition) {
                break;
            }
            notified.await;
        }
    }

    /// Atomically promote newly written Parquet segments into `Fresh` L2 state.
    pub fn promote_loaded_partition(
        &self,
        table: &str,
        partition_name: &str,
        schema_epoch: u64,
        visible_version: i64,
        rel_dir: String,
        loaded: ParquetLoadResult,
    ) -> Result<()> {
        self.promote_loaded_partition_with_source(
            table,
            partition_name,
            "",
            "",
            "",
            schema_epoch,
            visible_version,
            rel_dir,
            loaded,
        )
    }

    /// Atomically promote newly written Parquet segments with full upstream source identity
    /// (`upstream`, `src_db`, `src_table`) so snapshot/recreate mismatches are caught on reload.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_loaded_partition_with_source(
        &self,
        table: &str,
        partition_name: &str,
        upstream: &str,
        src_db: &str,
        src_table: &str,
        schema_epoch: u64,
        visible_version: i64,
        rel_dir: String,
        loaded: ParquetLoadResult,
    ) -> Result<()> {
        if self.noop {
            return Ok(());
        }
        let table_lower = table.to_ascii_lowercase();
        let ts = now_ms();
        let segs: Vec<Arc<SegmentEntry>> = loaded
            .segments
            .into_iter()
            .map(|(meta, path)| {
                Arc::new(SegmentEntry::new(
                    meta,
                    path,
                    Arc::new(RoaringTreemap::new()),
                    None,
                    None,
                    Arc::clone(&self.budget),
                ))
            })
            .collect();

        let old = {
            let mut guard = self.entries.write();
            let key = (table_lower.clone(), partition_name.to_string());
            let prev_access_count = guard
                .get(&key)
                .map(|e| e.access_count.load(Ordering::Relaxed))
                .unwrap_or(0);
            let new_entry = LiveL2Entry {
                table_lower,
                partition_name: partition_name.to_string(),
                upstream: upstream.to_string(),
                src_db: src_db.to_string(),
                src_table: src_table.to_string(),
                state: L2PartitionState::Fresh,
                schema_epoch,
                visible_version,
                rel_dir,
                segments: segs,
                row_count: loaded.row_count,
                disk_bytes: loaded.disk_bytes,
                cached_at_ms: ts,
                last_accessed_ms: AtomicI64::new(ts),
                access_count: AtomicU64::new(prev_access_count.max(1)),
                stale_since_ms: None,
            };
            guard.insert(key, new_entry)
        };
        if let Some(prev) = old {
            self.retire_entry(prev);
        }
        self.persist_manifest()
    }

    /// Reconcile cached partitions against updated upstream catalog versions/epochs.
    ///
    /// - Upstream/source-table mismatch or breaking `schema_epoch` bump -> evict immediately.
    /// - `visible_version` bump -> transition `Fresh` -> `Stale` (never served again).
    /// - Dropped partition -> evict immediately.
    ///
    /// Returns `(table_lower, partition_name)` pairs eligible for proactive `hot_async` refresh
    /// (pinned tables, `l2_full`, `l2_latest_snapshot`, or partitions inside `hot_partitions`).
    pub fn reconcile_with_catalog(
        &self,
        catalog: &FederatedCatalogSnapshot,
    ) -> Result<Vec<(String, String)>> {
        if self.noop {
            return Ok(Vec::new());
        }
        let ts = now_ms();
        let mut stale_refresh_candidates = Vec::new();
        let mut to_retire = Vec::new();
        let mut changed = false;
        let mut dropped_tables: HashSet<String> = HashSet::new();

        // Precompute hot partition sets per table so warm/cold historical partitions stay lazy.
        let hot_sets: HashMap<String, HashSet<String>> = catalog
            .tables
            .iter()
            .map(|(k, t)| (k.clone(), t.hot_partition_names().into_iter().collect()))
            .collect();

        {
            let mut guard = self.entries.write();
            let keys: Vec<(String, String)> = guard.keys().cloned().collect();
            for key in keys {
                let (ref tbl_lower, ref part_name) = key;
                let Some(tbl) = catalog.get(tbl_lower) else {
                    if let Some(removed) = guard.remove(&key) {
                        to_retire.push(removed);
                        dropped_tables.insert(tbl_lower.clone());
                        changed = true;
                    }
                    continue;
                };

                let expected_version = expected_l2_version_for_partition(tbl, part_name);
                let Some(entry) = guard.get_mut(&key) else {
                    continue;
                };

                let source_mismatch = (!entry.upstream.is_empty()
                    && !entry
                        .upstream
                        .eq_ignore_ascii_case(&catalog.db_options.upstream))
                    || (!entry.src_db.is_empty() && !entry.src_db.eq_ignore_ascii_case(&tbl.src_db))
                    || (!entry.src_table.is_empty()
                        && !entry.src_table.eq_ignore_ascii_case(&tbl.src_table));

                let parquet_schema_mismatch = entry.segments.first().is_some_and(|seg| {
                    !segment_parquet_schema_matches(&seg.path, &tbl.storage_schema())
                });

                if source_mismatch || entry.schema_epoch != tbl.schema_epoch || parquet_schema_mismatch {
                    let is_hot = parquet_schema_mismatch
                        && (tbl.options.pinned
                            || matches!(
                                tbl.options.cache_mode,
                                FederatedCacheMode::L2Full | FederatedCacheMode::L2LatestSnapshot
                            )
                            || hot_sets
                                .get(tbl_lower)
                                .is_some_and(|s| s.contains(part_name.as_str())));
                    if let Some(removed) = guard.remove(&key) {
                        to_retire.push(removed);
                        changed = true;
                    }
                    if is_hot {
                        stale_refresh_candidates.push((tbl_lower.clone(), part_name.clone()));
                    }
                    continue;
                }

                match expected_version {
                    None => {
                        if let Some(removed) = guard.remove(&key) {
                            to_retire.push(removed);
                            changed = true;
                        }
                    }
                    Some(cur_ver) if entry.visible_version != cur_ver => {
                        if entry.state == L2PartitionState::Fresh {
                            entry.state = L2PartitionState::Stale;
                            entry.stale_since_ms = Some(ts);
                            changed = true;
                        }
                        let is_hot = tbl.options.pinned
                            || matches!(
                                tbl.options.cache_mode,
                                FederatedCacheMode::L2Full | FederatedCacheMode::L2LatestSnapshot
                            )
                            || hot_sets
                                .get(tbl_lower)
                                .is_some_and(|s| s.contains(part_name.as_str()));
                        if is_hot {
                            stale_refresh_candidates.push((tbl_lower.clone(), part_name.clone()));
                        }
                    }
                    Some(_) => {}
                }
            }
        }

        if !dropped_tables.is_empty() {
            let mut hits = self.hit_log.lock();
            hits.retain(|(t, _), _| !dropped_tables.contains(t));
            let mut cools = self.last_load_ms.lock();
            cools.retain(|(t, _), _| !dropped_tables.contains(t));
        }

        for r in to_retire {
            self.retire_entry(r);
        }
        if changed {
            self.persist_manifest()?;
            self.try_cleanup_pending_dirs();
        }
        Ok(stale_refresh_candidates)
    }

    /// Evict L2 cache entries for one table (all partitions or specific partition names).
    pub fn evict_table(&self, table: &str, partitions: Option<&[String]>) -> Result<usize> {
        let lower = table.to_ascii_lowercase();
        let part_set: Option<HashSet<&str>> =
            partitions.map(|ps| ps.iter().map(|s| s.as_str()).collect());
        let mut to_retire = Vec::new();
        {
            let mut guard = self.entries.write();
            let keys: Vec<(String, String)> = guard
                .keys()
                .filter(|(t, p)| {
                    t == &lower
                        && match &part_set {
                            None => true,
                            Some(set) => set.contains(p.as_str()),
                        }
                })
                .cloned()
                .collect();
            for k in keys {
                if let Some(ent) = guard.remove(&k) {
                    to_retire.push(ent);
                }
            }
        }
        let count = to_retire.len();
        {
            let mut hits = self.hit_log.lock();
            hits.retain(|(t, p), _| {
                !(t == &lower
                    && match &part_set {
                        None => true,
                        Some(set) => set.contains(p.as_str()),
                    })
            });
            let mut cools = self.last_load_ms.lock();
            cools.retain(|(t, p), _| {
                !(t == &lower
                    && match &part_set {
                        None => true,
                        Some(set) => set.contains(p.as_str()),
                    })
            });
        }
        for r in to_retire {
            self.retire_entry(r);
        }
        if count > 0 {
            self.persist_manifest()?;
            self.try_cleanup_pending_dirs();
        }
        Ok(count)
    }

    /// Evict all cached partitions across all tables.
    pub fn evict_all(&self) -> Result<usize> {
        let to_retire: Vec<LiveL2Entry> = {
            let mut guard = self.entries.write();
            std::mem::take(&mut *guard).into_values().collect()
        };
        self.hit_log.lock().clear();
        self.last_load_ms.lock().clear();
        let count = to_retire.len();
        for r in to_retire {
            self.retire_entry(r);
        }
        if count > 0 {
            self.persist_manifest()?;
            self.try_cleanup_pending_dirs();
        }
        Ok(count)
    }

    /// Flush current manifest (including updated atomic access timestamps/counts) to disk.
    pub fn flush_manifest(&self) -> Result<()> {
        if self.noop {
            return Ok(());
        }
        self.persist_manifest()
    }

    /// Run TTL expiration, stale-segment reclamation (>24h), and disk-watermark LRU eviction
    /// (`> 85%` -> `<= 70%`, skipping `pinned` tables).
    pub fn run_gc(
        &self,
        catalog: &FederatedCatalogSnapshot,
        max_disk_gb: u64,
        default_ttl_days: u32,
    ) -> Result<usize> {
        self.run_gc_at(
            catalog,
            max_disk_gb.saturating_mul(1024 * 1024 * 1024),
            default_ttl_days,
            STALE_RETENTION_MS,
            now_ms(),
        )
    }

    pub fn run_gc_at(
        &self,
        catalog: &FederatedCatalogSnapshot,
        max_disk_bytes: u64,
        default_ttl_days: u32,
        stale_retention_ms: i64,
        ts_ms: i64,
    ) -> Result<usize> {
        let mut to_retire = Vec::new();

        {
            let mut guard = self.entries.write();

            // 1. Reclaim expired Stale partitions and TTL-expired non-pinned Fresh partitions.
            let mut expire_keys = Vec::new();
            for (k, entry) in guard.iter() {
                let tbl = catalog.get(&entry.table_lower);
                let is_pinned = tbl.is_some_and(|t| t.options.pinned);
                let ttl_days = tbl
                    .map(|t| t.options.ttl_days)
                    .unwrap_or(default_ttl_days);

                if entry.state == L2PartitionState::Stale {
                    let since = entry.stale_since_ms.unwrap_or(entry.cached_at_ms);
                    if ts_ms.saturating_sub(since) >= stale_retention_ms {
                        expire_keys.push(k.clone());
                    }
                } else if !is_pinned && ttl_days > 0 {
                    let ttl_ms = (ttl_days as i64).saturating_mul(86_400_000);
                    let last_acc = entry.last_accessed_ms.load(Ordering::Relaxed);
                    if ts_ms.saturating_sub(last_acc) >= ttl_ms {
                        expire_keys.push(k.clone());
                    }
                }
            }
            for k in expire_keys {
                if let Some(ent) = guard.remove(&k) {
                    to_retire.push(ent);
                }
            }

            // 2. Enforce disk high/low watermark (85% -> 70%) via `access_count / age_hours` score,
            // breaking ties by `last_accessed_ms` ascending (true LRU).
            // `max_disk_bytes == 0` disables L2 disk retention for non-pinned entries.
            {
                let mut total_bytes: u64 = guard.values().map(|e| e.disk_bytes).sum();
                let high = ((max_disk_bytes as u128) * DISK_HIGH_WATERMARK_PCT / 100) as u64;
                let low = ((max_disk_bytes as u128) * DISK_LOW_WATERMARK_PCT / 100) as u64;

                if total_bytes > high {
                    // Evict Stale first, then lowest heat score among non-pinned Fresh entries.
                    let mut candidates: Vec<((String, String), bool, f64, i64)> = guard
                        .iter()
                        .filter_map(|(k, e)| {
                            let is_pinned =
                                catalog.get(&e.table_lower).is_some_and(|t| t.options.pinned);
                            if is_pinned && e.state == L2PartitionState::Fresh {
                                return None;
                            }
                            let last_acc = e.last_accessed_ms.load(Ordering::Relaxed);
                            let acc_cnt = e.access_count.load(Ordering::Relaxed);
                            let age_hours =
                                ((ts_ms.saturating_sub(last_acc)).max(0) as f64 / 3_600_000.0)
                                    .max(1.0);
                            let heat = (acc_cnt.max(1) as f64) / age_hours;
                            Some((k.clone(), e.state == L2PartitionState::Stale, heat, last_acc))
                        })
                        .collect();

                    candidates.sort_by(|a, b| {
                        // Stale before Fresh, then ascending heat score, then oldest last_accessed_ms.
                        b.1.cmp(&a.1)
                            .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                            .then_with(|| a.3.cmp(&b.3))
                    });

                    for (k, _, _, _) in candidates {
                        if total_bytes <= low {
                            break;
                        }
                        if let Some(ent) = guard.remove(&k) {
                            total_bytes = total_bytes.saturating_sub(ent.disk_bytes);
                            to_retire.push(ent);
                        }
                    }
                }
            }
        }

        let evicted = to_retire.len();
        for r in to_retire {
            self.retire_entry(r);
        }
        if evicted > 0 {
            self.persist_manifest()?;
        }
        self.try_cleanup_pending_dirs();
        Ok(evicted)
    }

    pub fn list_partitions(&self, table_filter: Option<&str>) -> Vec<L2PartitionInfo> {
        let filter_lower = table_filter.map(|s| s.to_ascii_lowercase());
        let guard = self.entries.read();
        guard
            .values()
            .filter(|e| {
                filter_lower
                    .as_deref()
                    .is_none_or(|f| e.table_lower == f)
            })
            .map(|e| L2PartitionInfo {
                table_lower: e.table_lower.clone(),
                partition_name: e.partition_name.clone(),
                state: e.state,
                schema_epoch: e.schema_epoch,
                visible_version: e.visible_version,
                row_count: e.row_count,
                disk_bytes: e.disk_bytes,
                segment_count: e.segments.len(),
                cached_at_ms: e.cached_at_ms,
                last_accessed_ms: e.last_accessed_ms.load(Ordering::Relaxed),
                access_count: e.access_count.load(Ordering::Relaxed),
            })
            .collect()
    }

    pub fn stats(&self, max_disk_gb: u64) -> L2CacheStats {
        let guard = self.entries.read();
        let mut st = L2CacheStats {
            max_disk_bytes: max_disk_gb.saturating_mul(1024 * 1024 * 1024),
            loading_partitions: self.loading.lock().len(),
            ..Default::default()
        };
        for e in guard.values() {
            match e.state {
                L2PartitionState::Fresh => st.fresh_partitions += 1,
                L2PartitionState::Stale => st.stale_partitions += 1,
            }
            st.total_segments += e.segments.len();
            st.total_rows = st.total_rows.saturating_add(e.row_count);
            st.total_disk_bytes = st.total_disk_bytes.saturating_add(e.disk_bytes);
        }
        st
    }

    fn retire_entry(&self, entry: LiveL2Entry) {
        let dir = self.base_dir.join(&entry.rel_dir);
        for seg in &entry.segments {
            seg.mark_for_deletion();
        }
        drop(entry);
        // Attempt immediate removal if no active DataFusion readers hold a segment guard.
        if std::fs::remove_dir(&dir).is_ok() {
            self.prune_empty_parents(&dir);
        } else {
            self.pending_dir_cleanup.lock().push(dir);
        }
    }

    fn try_cleanup_pending_dirs(&self) {
        let mut pending = self.pending_dir_cleanup.lock();
        pending.retain(|dir| {
            if !dir.exists() {
                self.prune_empty_parents(dir);
                return false;
            }
            if std::fs::remove_dir(dir).is_ok() {
                self.prune_empty_parents(dir);
                false
            } else {
                true
            }
        });
    }

    fn prune_empty_parents(&self, version_dir: &Path) {
        // Remove empty `<base>/<tbl>/<part>` and `<base>/<tbl>` directories without touching `base_dir`.
        if let Some(part_dir) = version_dir.parent()
            && part_dir != self.base_dir
            && std::fs::remove_dir(part_dir).is_ok()
            && let Some(tbl_dir) = part_dir.parent()
            && tbl_dir != self.base_dir
        {
            let _ = std::fs::remove_dir(tbl_dir);
        }
    }

    fn persist_manifest(&self) -> Result<()> {
        if self.noop {
            return Ok(());
        }
        let _lock = self.manifest_lock.lock();
        let payload = {
            let guard = self.entries.read();
            let entries = guard
                .values()
                .map(|e| PersistedL2Entry {
                    table_lower: e.table_lower.clone(),
                    partition_name: e.partition_name.clone(),
                    upstream: e.upstream.clone(),
                    src_db: e.src_db.clone(),
                    src_table: e.src_table.clone(),
                    state: e.state,
                    schema_epoch: e.schema_epoch,
                    visible_version: e.visible_version,
                    rel_dir: e.rel_dir.clone(),
                    segments: e.segments.iter().map(|s| s.meta.clone()).collect(),
                    row_count: e.row_count,
                    disk_bytes: e.disk_bytes,
                    cached_at_ms: e.cached_at_ms,
                    last_accessed_ms: e.last_accessed_ms.load(Ordering::Relaxed),
                    access_count: e.access_count.load(Ordering::Relaxed),
                    stale_since_ms: e.stale_since_ms,
                })
                .collect();
            PersistedL2Manifest { entries }
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| RustSqlError::Internal(format!("L2 manifest serialize error: {e}")))?;
        let tmp = self.manifest_path.with_extension("json.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.manifest_path)?;
        Ok(())
    }
}

/// Compute the logical version expected for a cached partition in `tbl`.
/// For `l2_latest_snapshot`, we derive a deterministic hash over `(latest_snapshot_val,
/// sorted partition visible versions)` so either a new snapshot day OR an in-place rewrite
/// of today's snapshot invalidates the cached `_latest_snapshot` partition immediately.
pub fn expected_l2_version_for_partition(
    tbl: &FederatedTableEntry,
    partition_name: &str,
) -> Option<i64> {
    if partition_name == LATEST_SNAPSHOT_PARTITION_NAME {
        if tbl.options.cache_mode != FederatedCacheMode::L2LatestSnapshot {
            return None;
        }
        let snap_val = tbl.latest_snapshot_val.as_deref()?;
        return Some(compute_latest_snapshot_version(tbl, snap_val));
    }
    tbl.partitions.get(partition_name).map(|p| p.visible_version)
}

pub fn compute_latest_snapshot_version(tbl: &FederatedTableEntry, snap_val: &str) -> i64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x100000001b3);
        }
    };
    feed(&mut h, snap_val.as_bytes());
    feed(&mut h, b"|");
    for (pname, pmeta) in &tbl.partitions {
        feed(&mut h, pname.as_bytes());
        feed(&mut h, &pmeta.visible_version.to_le_bytes());
    }
    (h & 0x7fff_ffff_ffff_ffff) as i64
}

fn sanitize_path_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut altered = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
            altered = true;
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        altered = true;
        out = "_part".to_string();
    }
    if altered {
        let mut h: u32 = 0x811c9dc5;
        for &b in s.as_bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(0x01000193);
        }
        format!("{out}_{h:08x}")
    } else {
        out
    }
}

fn cleanup_orphan_version_dirs(base_dir: &Path, active_rel_dirs: &HashSet<String>) {
    let Ok(tables_rd) = std::fs::read_dir(base_dir) else {
        return;
    };
    for tbl_ent in tables_rd.flatten() {
        let tbl_path = tbl_ent.path();
        if !tbl_path.is_dir() {
            continue;
        }
        let tbl_name = tbl_ent.file_name().to_string_lossy().into_owned();
        let Ok(parts_rd) = std::fs::read_dir(&tbl_path) else {
            continue;
        };
        for part_ent in parts_rd.flatten() {
            let part_path = part_ent.path();
            if !part_path.is_dir() {
                continue;
            }
            let part_name = part_ent.file_name().to_string_lossy().into_owned();
            let Ok(vers_rd) = std::fs::read_dir(&part_path) else {
                continue;
            };
            for ver_ent in vers_rd.flatten() {
                let ver_path = ver_ent.path();
                if !ver_path.is_dir() {
                    continue;
                }
                let ver_name = ver_ent.file_name().to_string_lossy().into_owned();
                let rel = format!("{tbl_name}/{part_name}/{ver_name}");
                if !active_rel_dirs.contains(&rel) {
                    let _ = std::fs::remove_dir_all(&ver_path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federated::catalog::{
        DorisColumnMeta, DorisPartitionMeta, FederatedTableStatus,
    };
    use crate::federated::ddl::FederatedTableOptions;
    use crate::federated::doris_client::write_rows_to_parquet_segments;
    use rustsql_common::SqlValue;

    fn sample_table(mode: FederatedCacheMode, pinned: bool) -> FederatedTableEntry {
        let mut parts = BTreeMap::new();
        parts.insert(
            "p202612".to_string(),
            DorisPartitionMeta {
                partition_name: "p202612".into(),
                range_lo: Some("2026-12-01".into()),
                range_hi: Some("2027-01-01".into()),
                visible_version: 10,
                visible_version_time: "2026-12-26 08:00:00".into(),
                row_count: 100,
                data_size_bytes: 1024,
            },
        );
        parts.insert(
            "p202611".to_string(),
            DorisPartitionMeta {
                partition_name: "p202611".into(),
                range_lo: Some("2026-11-01".into()),
                range_hi: Some("2026-12-01".into()),
                visible_version: 5,
                visible_version_time: "2026-11-30 08:00:00".into(),
                row_count: 100,
                data_size_bytes: 1024,
            },
        );
        FederatedTableEntry {
            local_name: "orders".into(),
            src_db: "dwd".into(),
            src_table: "orders".into(),
            options: FederatedTableOptions {
                cache_mode: mode,
                pinned,
                ttl_days: 7,
                admit_hits: 2,
                max_partition_gb: 10.0,
                snapshot_column: if mode == FederatedCacheMode::L2LatestSnapshot {
                    Some("dt".into())
                } else {
                    None
                },
                ..Default::default()
            },
            columns: vec![
                DorisColumnMeta {
                    name: "id".into(),
                    doris_data_type: "bigint".into(),
                    doris_column_type: "bigint".into(),
                    nullable: false,
                    is_key: true,
                    comment: String::new(),
                    column_default: None,
                },
                DorisColumnMeta {
                    name: "dt".into(),
                    doris_data_type: "date".into(),
                    doris_column_type: "date".into(),
                    nullable: false,
                    is_key: false,
                    comment: String::new(),
                    column_default: None,
                },
            ],
            partition_key: Some("dt".into()),
            table_model: Some("DUPLICATE".into()),
            status: FederatedTableStatus::Active,
            schema_epoch: 1,
            latest_snapshot_val: Some("2026-12-26".into()),
            partitions: parts,
            updated_at_ms: now_ms(),
        }
    }

    fn make_parquet(dir: &Path, cols: &[DorisColumnMeta], n: usize) -> ParquetLoadResult {
        let rows: Vec<Vec<SqlValue>> = (0..n)
            .map(|i| {
                vec![
                    SqlValue::Integer(i as i64),
                    SqlValue::Text("2026-12-26".into()),
                ]
            })
            .collect();
        write_rows_to_parquet_segments(cols, &rows, dir, "zstd").unwrap()
    }

    #[test]
    fn promote_persist_reload_and_version_reconcile_work() {
        let dir = tempfile::tempdir().unwrap();
        let budget = SegmentCacheBudget::new(32);
        let cache = L2PartitionCache::open(dir.path().to_path_buf(), Arc::clone(&budget)).unwrap();
        let mut tbl = sample_table(FederatedCacheMode::L2Partition, false);

        let (rel, full) = cache.build_version_dir("orders", "p202612", 1, 10);
        let loaded = make_parquet(&full, &tbl.columns, 50);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 10, rel, loaded)
            .unwrap();

        let segs = cache.get_fresh_segments("orders", "p202612", 1, 10).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].live_rows(), 50);
        assert!(cache.get_fresh_segments("orders", "p202612", 1, 11).is_none());

        // Reload from manifest.json after simulated restart
        drop(segs);
        drop(cache);
        let cache2 = L2PartitionCache::open(dir.path().to_path_buf(), Arc::clone(&budget)).unwrap();
        assert!(cache2.is_fresh("orders", "p202612", 1, 10));

        // Upstream version bump marks partition Stale and proposes proactive refresh
        tbl.partitions.get_mut("p202612").unwrap().visible_version = 11;
        let mut map = HashMap::new();
        map.insert("orders".into(), Arc::new(tbl.clone()));
        let snap = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: map,
        };
        let refresh = cache2.reconcile_with_catalog(&snap).unwrap();
        assert_eq!(refresh, vec![("orders".to_string(), "p202612".to_string())]);
        assert!(cache2.get_fresh_segments("orders", "p202612", 1, 10).is_none());
        assert_eq!(cache2.stats(10).stale_partitions, 1);

        // Breaking schema_epoch bump immediately evicts L2 entry
        tbl.schema_epoch = 2;
        let mut map2 = HashMap::new();
        map2.insert("orders".into(), Arc::new(tbl));
        let snap2 = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: map2,
        };
        cache2.reconcile_with_catalog(&snap2).unwrap();
        assert_eq!(cache2.stats(10).stale_partitions, 0);
        assert_eq!(cache2.stats(10).fresh_partitions, 0);
    }

    #[test]
    fn hit_window_admission_cooldown_and_watermark_gc_respect_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let budget = SegmentCacheBudget::new(32);
        let cache = L2PartitionCache::open(dir.path().to_path_buf(), budget).unwrap();

        let tbl_unpinned = sample_table(FederatedCacheMode::L2Partition, false);
        let mut tbl_pinned = sample_table(FederatedCacheMode::L2Partition, true);
        tbl_pinned.local_name = "dim_shop".into();

        // Hit window counts distinct query fingerprints within 24h
        let base_ts = 1_700_000_000_000i64;
        assert_eq!(cache.record_query_hit_at("orders", "p202612", 101, base_ts), 1);
        assert_eq!(cache.record_query_hit_at("orders", "p202612", 101, base_ts + 1000), 1);
        assert!(!cache.should_admit_partition(&tbl_unpinned, "p202612", 1024, 1));
        assert_eq!(cache.record_query_hit_at("orders", "p202612", 202, base_ts + 2000), 2);
        assert!(cache.should_admit_partition(&tbl_unpinned, "p202612", 1024, 2));
        // Oversized partition rejected
        assert!(!cache.should_admit_partition(
            &tbl_unpinned,
            "p202612",
            20 * 1024 * 1024 * 1024,
            5,
        ));

        // Cooldown + single-flight slot claim
        assert!(cache.try_claim_load_slot_at("orders", "p202612", 60, false, base_ts));
        assert!(!cache.try_claim_load_slot_at("orders", "p202612", 60, false, base_ts + 100));
        cache.finish_load_slot("orders", "p202612", true);
        // Immediate re-claim blocked by cooldown unless bypassed
        assert!(!cache.try_claim_load_slot_at("orders", "p202612", 60, false, now_ms()));
        assert!(cache.try_claim_load_slot_at("orders", "p202612", 60, true, now_ms()));
        cache.finish_load_slot("orders", "p202612", false);

        // Watermark GC evicts unpinned entry while preserving pinned table
        let (rel1, full1) = cache.build_version_dir("orders", "p202612", 1, 10);
        let l1 = make_parquet(&full1, &tbl_unpinned.columns, 40);
        let seg_bytes = l1.disk_bytes;
        cache
            .promote_loaded_partition("orders", "p202612", 1, 10, rel1, l1)
            .unwrap();

        let (rel2, full2) = cache.build_version_dir("dim_shop", "p202612", 1, 10);
        let l2 = make_parquet(&full2, &tbl_pinned.columns, 40);
        cache
            .promote_loaded_partition("dim_shop", "p202612", 1, 10, rel2, l2)
            .unwrap();

        let mut map = HashMap::new();
        map.insert("orders".into(), Arc::new(tbl_unpinned));
        map.insert("dim_shop".into(), Arc::new(tbl_pinned));
        let snap = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: map,
        };

        // Cap disk smaller than 2 entries -> unpinned `orders` evicted, pinned `dim_shop` kept!
        let evicted = cache
            .run_gc_at(&snap, seg_bytes.saturating_add(1), 7, STALE_RETENTION_MS, now_ms())
            .unwrap();
        assert_eq!(evicted, 1);
        assert!(!cache.is_fresh("orders", "p202612", 1, 10));
        assert!(cache.is_fresh("dim_shop", "p202612", 1, 10));
    }

    #[test]
    fn covers_all_cache_modes_ttl_stale_reclaim_orphan_dirs_and_listing() {
        let dir = tempfile::tempdir().unwrap();
        // Plant an orphan version directory before `open()` to verify cleanup
        let orphan = dir.path().join("ghost/p0/e1_v1");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("seg.parquet"), b"orphan").unwrap();

        let budget = SegmentCacheBudget::new(32);
        let cache = L2PartitionCache::open(dir.path().to_path_buf(), budget).unwrap();
        assert!(!orphan.exists());
        assert_eq!(cache.base_dir(), dir.path());
        assert_eq!(L2PartitionState::Fresh.as_str(), "FRESH");
        assert_eq!(L2PartitionState::Stale.as_str(), "STALE");

        let tbl_l1 = sample_table(FederatedCacheMode::L1Only, false);
        let tbl_full = sample_table(FederatedCacheMode::L2Full, false);
        let tbl_snap = sample_table(FederatedCacheMode::L2LatestSnapshot, false);
        assert!(!cache.should_admit_partition(&tbl_l1, "p202612", 1024, 99));
        assert!(cache.should_admit_partition(&tbl_full, "p202612", 1024, 0));
        assert!(cache.should_admit_partition(
            &tbl_snap,
            LATEST_SNAPSHOT_PARTITION_NAME,
            1024,
            0
        ));
        assert!(!cache.should_admit_partition(&tbl_snap, "p202612", 1024, 99));

        // Promote two partitions, list with & without table filter, then test TTL & Stale GC
        let mut tbl_a = sample_table(FederatedCacheMode::L2Partition, false);
        let (r1, f1) = cache.build_version_dir("orders", "p202612", 1, 10);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 10, r1, make_parquet(&f1, &tbl_a.columns, 10))
            .unwrap();
        let (r2, f2) = cache.build_version_dir("orders", "p202611", 1, 5);
        cache
            .promote_loaded_partition("orders", "p202611", 1, 5, r2, make_parquet(&f2, &tbl_a.columns, 10))
            .unwrap();

        assert_eq!(cache.list_partitions(None).len(), 2);
        assert_eq!(cache.list_partitions(Some("orders")).len(), 2);
        assert_eq!(cache.list_partitions(Some("other")).len(), 0);

        // Drop `p202611` upstream and bump `p202612` version -> p202611 evicted, p202612 Stale
        tbl_a.partitions.remove("p202611");
        tbl_a.partitions.get_mut("p202612").unwrap().visible_version = 11;
        let mut map = HashMap::new();
        map.insert("orders".into(), Arc::new(tbl_a.clone()));
        let snap = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: map,
        };
        cache.reconcile_with_catalog(&snap).unwrap();
        assert_eq!(cache.list_partitions(None).len(), 1);
        assert_eq!(cache.list_partitions(None)[0].state, L2PartitionState::Stale);

        // Advance time beyond stale retention -> GC reclaims the Stale partition
        let future_ts = now_ms() + STALE_RETENTION_MS + 10_000;
        let reclaimed = cache
            .run_gc_at(&snap, 1024 * 1024 * 1024, 7, STALE_RETENTION_MS, future_ts)
            .unwrap();
        assert_eq!(reclaimed, 1);
        assert_eq!(cache.list_partitions(None).len(), 0);

        // Promote again and test TTL expiration on Fresh entry + evict_all + dropped table reconcile
        let (r3, f3) = cache.build_version_dir("orders", "p202612", 1, 11);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 11, r3, make_parquet(&f3, &tbl_a.columns, 10))
            .unwrap();
        let ttl_future = now_ms() + 10 * 86_400_000;
        assert_eq!(
            cache
                .run_gc_at(&snap, 1024 * 1024 * 1024, 7, STALE_RETENTION_MS, ttl_future)
                .unwrap(),
            1
        );

        let (r4, f4) = cache.build_version_dir("orders", "p202612", 1, 11);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 11, r4, make_parquet(&f4, &tbl_a.columns, 10))
            .unwrap();
        // Dropped table in catalog evicts its cached partitions
        let empty_snap = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: HashMap::new(),
        };
        cache.reconcile_with_catalog(&empty_snap).unwrap();
        assert_eq!(cache.list_partitions(None).len(), 0);

        let (r5, f5) = cache.build_version_dir("orders", "p202612", 1, 11);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 11, r5, make_parquet(&f5, &tbl_a.columns, 10))
            .unwrap();
        assert_eq!(cache.evict_all().unwrap(), 1);
        assert_eq!(cache.list_partitions(None).len(), 0);
    }

    #[test]
    fn active_reader_guard_does_not_delete_same_version_reload_and_zero_budget_gc_evicts() {
        let dir = tempfile::tempdir().unwrap();
        let budget = SegmentCacheBudget::new(64);
        let cache = L2PartitionCache::open(dir.path().to_path_buf(), budget).unwrap();
        let tbl = sample_table(FederatedCacheMode::L2Partition, false);

        // 1. Load v10, acquire active reader guard (holding SegmentFileGuard on old gen1 dir)
        let (r1, f1) = cache.build_version_dir("orders", "p202612", 1, 10);
        cache
            .promote_loaded_partition("orders", "p202612", 1, 10, r1, make_parquet(&f1, &tbl.columns, 5))
            .unwrap();
        let old_guard = cache.get_fresh_segments("orders", "p202612", 1, 10).unwrap();

        // 2. Evict while reader is still active, then reload SAME (epoch=1, ver=10) -> unique gen2 dir
        cache.evict_table("orders", Some(&["p202612".into()])).unwrap();
        let (r2, f2) = cache.build_version_dir("orders", "p202612", 1, 10);
        assert_ne!(f1, f2, "reload of same version must use a distinct generation directory");
        cache
            .promote_loaded_partition("orders", "p202612", 1, 10, r2, make_parquet(&f2, &tbl.columns, 5))
            .unwrap();

        // 3. Dropping old reader unlinks ONLY old parquet segments inside f1; reloaded dir f2 stays intact!
        drop(old_guard);
        let old_parquets: Vec<_> = std::fs::read_dir(&f1)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("parquet"))
            .collect();
        assert!(
            old_parquets.is_empty(),
            "old evicted parquet segments should be unlinked on last reader drop"
        );
        assert!(f2.exists(), "newly reloaded version dir must survive old guard drop");
        let fresh = cache.get_fresh_segments("orders", "p202612", 1, 10).unwrap();
        assert_eq!(fresh.len(), 1);
        drop(fresh);

        // 4. Setting max_disk_bytes = 0 evicts non-pinned entries cleanly AND cleans pending dirs
        let mut map = HashMap::new();
        map.insert("orders".into(), Arc::new(tbl));
        let snap = FederatedCatalogSnapshot {
            db_options: Default::default(),
            tables: map,
        };
        let evicted = cache
            .run_gc_at(&snap, 0, 7, STALE_RETENTION_MS, now_ms())
            .unwrap();
        assert_eq!(evicted, 1);
        assert!(!f1.exists(), "pending empty old dir f1 should be removed by GC");
        assert!(cache.list_partitions(None).is_empty());

        // 5. segment_parquet_schema_matches rejects missing file, corrupt parquet, and wrong field count
        let tbl_schema = sample_table(FederatedCacheMode::L2Full, false).storage_schema();
        assert!(!segment_parquet_schema_matches(&dir.path().join("missing.parquet"), &tbl_schema));
        let corrupt = dir.path().join("corrupt.parquet");
        std::fs::write(&corrupt, b"not a parquet file").unwrap();
        assert!(!segment_parquet_schema_matches(&corrupt, &tbl_schema));
        let extra_schema = Arc::new(datafusion::arrow::datatypes::Schema::new(vec![
            datafusion::arrow::datatypes::Field::new("only_one", datafusion::arrow::datatypes::DataType::Int64, true),
        ]));
        let (_, f3) = cache.build_version_dir("orders", "p202612", 1, 11);
        let segs3 = make_parquet(&f3, &sample_table(FederatedCacheMode::L2Full, false).columns, 2);
        assert!(!segment_parquet_schema_matches(&segs3.segments[0].1, &extra_schema));
    }
}
