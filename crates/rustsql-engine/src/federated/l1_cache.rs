use crate::sqlite_util::strip_leading_comments;
use parking_lot::Mutex;
use rustsql_common::{ColumnMeta, QueryParams, Result, RustSqlError, SqlValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::watch;

const SINGLEFLIGHT_CANCELLED_MSG: &str =
    "single-flight upstream request cancelled before completion";
const ENTRY_META_OVERHEAD_BYTES: usize = 256;

/// Cached query payload serialized + Zstd compressed in L1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L1CachedPayload {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<SqlValue>>,
}

/// Snapshot of L1 cache runtime statistics for `SHOW RUSTSQL FEDERATED STATUS`.
#[derive(Debug, Clone, Default)]
pub struct L1CacheStats {
    pub entries_memory: usize,
    pub entries_disk: usize,
    pub memory_bytes: usize,
    pub disk_bytes: usize,
    pub max_memory_bytes: usize,
    pub max_disk_bytes: usize,
    pub max_result_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub singleflight_coalesced: u64,
}

#[derive(Debug, Clone)]
enum L1Storage {
    Memory(Arc<Vec<u8>>),
    /// Transitional state while spilling `data` to `path` outside `inner` lock:
    /// concurrent `get()` still reads `data` from RAM with zero `ENOENT` races.
    Spilling {
        data: Arc<Vec<u8>>,
        path: PathBuf,
    },
    Disk(PathBuf),
}

#[derive(Debug, Clone)]
struct L1Entry {
    key: String,
    tables: Vec<String>,
    compressed_bytes: usize,
    mem_accounted_bytes: usize,
    access_tick: u64,
    storage: L1Storage,
}

struct L1Inner {
    entries: HashMap<String, L1Entry>,
    /// LRU ordering for memory-resident entries: `(access_tick, key)`.
    mem_lru: BTreeSet<(u64, String)>,
    /// LRU ordering for disk-spilled entries: `(access_tick, key)`.
    disk_lru: BTreeSet<(u64, String)>,
    /// Reverse index `table_lower -> set of cache keys` for O(K) table invalidation.
    table_index: HashMap<String, HashSet<String>>,
    mem_used_bytes: usize,
    disk_used_bytes: usize,
    max_memory_bytes: usize,
    max_disk_bytes: usize,
    max_result_bytes: usize,
    tick: u64,
}

impl L1Inner {
    fn new(max_memory_mb: u64, max_disk_gb: u64, max_result_mb: u64) -> Self {
        Self {
            entries: HashMap::new(),
            mem_lru: BTreeSet::new(),
            disk_lru: BTreeSet::new(),
            table_index: HashMap::new(),
            mem_used_bytes: 0,
            disk_used_bytes: 0,
            max_memory_bytes: (max_memory_mb as usize).saturating_mul(1024 * 1024),
            max_disk_bytes: (max_disk_gb as usize).saturating_mul(1024 * 1024 * 1024),
            max_result_bytes: (max_result_mb as usize).saturating_mul(1024 * 1024),
            tick: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn remove_entry(&mut self, key: &str, files_to_delete: &mut Vec<PathBuf>) -> bool {
        let Some(entry) = self.entries.remove(key) else {
            return false;
        };
        match entry.storage {
            L1Storage::Memory(_) => {
                self.mem_lru.remove(&(entry.access_tick, entry.key.clone()));
                self.mem_used_bytes = self
                    .mem_used_bytes
                    .saturating_sub(entry.mem_accounted_bytes);
            }
            L1Storage::Spilling { path, .. } | L1Storage::Disk(path) => {
                self.disk_lru
                    .remove(&(entry.access_tick, entry.key.clone()));
                self.disk_used_bytes = self.disk_used_bytes.saturating_sub(entry.compressed_bytes);
                files_to_delete.push(path);
            }
        }
        for tbl in &entry.tables {
            if let Some(set) = self.table_index.get_mut(tbl) {
                set.remove(key);
                if set.is_empty() {
                    self.table_index.remove(tbl);
                }
            }
        }
        true
    }
}

type InflightOutcome = std::result::Result<Arc<L1CachedPayload>, RustSqlError>;

struct InflightGuard<'a> {
    inflight: &'a Mutex<HashMap<String, watch::Receiver<Option<InflightOutcome>>>>,
    key: String,
    tx: Option<watch::Sender<Option<InflightOutcome>>>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.inflight.lock().remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(Err(RustSqlError::Internal(
                SINGLEFLIGHT_CANCELLED_MSG.to_string(),
            ))));
        }
    }
}

fn update_len_prefixed(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// `(table_name, schema_epoch, [(partition_name, visible_version)])` key binding tuple.
pub type L1TableVersionTuple = (String, u64, Vec<(String, i64)>);

/// Deterministic length-prefixed SHA-256 cache key binding normalized governed SQL
/// (stripped of leading hint comments), canonical parameters, and exact
/// `(table, schema_epoch, [(partition, visible_version)])` metadata.
pub fn compute_l1_cache_key(
    governed_sql: &str,
    params: &QueryParams,
    table_versions: &[L1TableVersionTuple],
) -> String {
    let mut h = Sha256::new();
    h.update(b"rustsql_fed_l1_v2\0");
    let norm_sql = strip_leading_comments(governed_sql).trim();
    update_len_prefixed(&mut h, norm_sql.as_bytes());

    // Canonicalize QueryParams: empty Positional/Named match None; Named sorted by key.
    match params {
        QueryParams::None => {
            h.update([0u8]);
        }
        QueryParams::Positional(vals) if vals.is_empty() => {
            h.update([0u8]);
        }
        QueryParams::Named(pairs) if pairs.is_empty() => {
            h.update([0u8]);
        }
        QueryParams::Positional(vals) => {
            h.update([1u8]);
            let p_json = serde_json::to_vec(vals).unwrap_or_default();
            update_len_prefixed(&mut h, &p_json);
        }
        QueryParams::Named(pairs) => {
            h.update([2u8]);
            let mut sorted_pairs = pairs.clone();
            sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let p_json = serde_json::to_vec(&sorted_pairs).unwrap_or_default();
            update_len_prefixed(&mut h, &p_json);
        }
    }

    let mut normalized_tables: Vec<L1TableVersionTuple> = table_versions
        .iter()
        .map(|(tbl, epoch, parts)| {
            let mut p = parts.clone();
            p.sort_by(|a, b| a.0.cmp(&b.0));
            p.dedup();
            (tbl.to_ascii_lowercase(), *epoch, p)
        })
        .collect();
    normalized_tables.sort_by(|a, b| a.0.cmp(&b.0));
    h.update((normalized_tables.len() as u64).to_le_bytes());
    for (tbl_lower, epoch, parts) in normalized_tables {
        update_len_prefixed(&mut h, tbl_lower.as_bytes());
        h.update(epoch.to_le_bytes());
        h.update((parts.len() as u64).to_le_bytes());
        for (pname, ver) in parts {
            update_len_prefixed(&mut h, pname.as_bytes());
            h.update(ver.to_le_bytes());
        }
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Version-bound L1 query result cache with Zstd compression, memory LRU + disk spill,
/// table-level reverse invalidation, generation-fenced writes, and Single-Flight protection.
pub struct L1ResultCache {
    spill_dir: PathBuf,
    noop: bool,
    inner: Mutex<L1Inner>,
    inflight: Mutex<HashMap<String, watch::Receiver<Option<InflightOutcome>>>>,
    next_file_gen: AtomicU64,
    evict_gen: AtomicU64,
    table_gens: Mutex<HashMap<String, u64>>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    singleflight_coalesced: AtomicU64,
}

impl L1ResultCache {
    /// No-op in-memory instance for OpenRaft voter nodes (creates zero directories/files on disk).
    pub fn new_noop(spill_dir: PathBuf) -> Self {
        Self {
            spill_dir,
            noop: true,
            inner: Mutex::new(L1Inner::new(0, 0, 0)),
            inflight: Mutex::new(HashMap::new()),
            next_file_gen: AtomicU64::new(1),
            evict_gen: AtomicU64::new(0),
            table_gens: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            singleflight_coalesced: AtomicU64::new(0),
        }
    }

    pub fn open(
        spill_dir: PathBuf,
        max_memory_mb: u64,
        max_disk_gb: u64,
        max_result_mb: u64,
    ) -> Result<Self> {
        std::fs::create_dir_all(&spill_dir)?;
        // Clean any leftover spilled L1 `.zst` and `.tmp` files from a previous process run;
        // L1 is a version-bound volatile result cache rebuilt cleanly on demand.
        if let Ok(rd) = std::fs::read_dir(&spill_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if matches!(p.extension().and_then(|e| e.to_str()), Some("zst" | "tmp")) {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        Ok(Self {
            spill_dir,
            noop: false,
            inner: Mutex::new(L1Inner::new(max_memory_mb, max_disk_gb, max_result_mb)),
            inflight: Mutex::new(HashMap::new()),
            next_file_gen: AtomicU64::new(1),
            evict_gen: AtomicU64::new(0),
            table_gens: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            singleflight_coalesced: AtomicU64::new(0),
        })
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn update_limits(&self, max_memory_mb: u64, max_disk_gb: u64, max_result_mb: u64) {
        if self.noop {
            return;
        }
        let mut spill_writes: Vec<(String, PathBuf, Arc<Vec<u8>>)> = Vec::new();
        let mut files_to_delete: Vec<PathBuf> = Vec::new();
        let mut evict_count = 0u64;
        {
            let mut inner = self.inner.lock();
            inner.max_memory_bytes = (max_memory_mb as usize).saturating_mul(1024 * 1024);
            inner.max_disk_bytes = (max_disk_gb as usize).saturating_mul(1024 * 1024 * 1024);
            inner.max_result_bytes = (max_result_mb as usize).saturating_mul(1024 * 1024);
            self.enforce_budgets_locked(
                &mut inner,
                &mut spill_writes,
                &mut files_to_delete,
                &mut evict_count,
            );
        }
        self.finish_disk_ops(spill_writes, files_to_delete);
        if evict_count > 0 {
            self.evictions.fetch_add(evict_count, Ordering::Relaxed);
        }
    }

    /// Look up a cached entry by exact version-bound key.
    pub fn get(&self, key: &str) -> Option<L1CachedPayload> {
        if self.noop {
            return None;
        }
        enum Lookup {
            Miss,
            Memory(Arc<Vec<u8>>),
            Disk(PathBuf),
        }

        let lookup = {
            let mut inner = self.inner.lock();
            let tick = inner.next_tick();
            if let Some(entry) = inner.entries.get_mut(key) {
                let old_tick = entry.access_tick;
                entry.access_tick = tick;
                match &entry.storage {
                    L1Storage::Memory(bytes) => {
                        let cloned = Arc::clone(bytes);
                        let k = entry.key.clone();
                        inner.mem_lru.remove(&(old_tick, k.clone()));
                        inner.mem_lru.insert((tick, k));
                        Lookup::Memory(cloned)
                    }
                    L1Storage::Spilling { data, .. } => {
                        let cloned = Arc::clone(data);
                        let k = entry.key.clone();
                        inner.disk_lru.remove(&(old_tick, k.clone()));
                        inner.disk_lru.insert((tick, k));
                        Lookup::Memory(cloned)
                    }
                    L1Storage::Disk(path) => {
                        let p = path.clone();
                        let k = entry.key.clone();
                        inner.disk_lru.remove(&(old_tick, k.clone()));
                        inner.disk_lru.insert((tick, k));
                        Lookup::Disk(p)
                    }
                }
            } else {
                Lookup::Miss
            }
        };

        let compressed: Vec<u8> = match lookup {
            Lookup::Miss => return None,
            Lookup::Memory(b) => match decode_payload(&b) {
                Some(p) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(p);
                }
                None => {
                    let mut del = Vec::new();
                    self.inner.lock().remove_entry(key, &mut del);
                    Self::delete_files(del);
                    return None;
                }
            },
            Lookup::Disk(path) => match std::fs::read(&path) {
                Ok(raw) => raw,
                Err(_) => {
                    let mut del = Vec::new();
                    self.inner.lock().remove_entry(key, &mut del);
                    Self::delete_files(del);
                    return None;
                }
            },
        };

        match decode_payload(&compressed) {
            Some(payload) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(payload)
            }
            None => {
                let mut del = Vec::new();
                self.inner.lock().remove_entry(key, &mut del);
                Self::delete_files(del);
                None
            }
        }
    }

    /// Insert a payload into L1. Returns `true` if cached, `false` if skipped due to size limits.
    pub fn put(&self, key: &str, tables: &[String], payload: &L1CachedPayload) -> bool {
        if self.noop {
            return false;
        }
        let max_result_bytes = self.inner.lock().max_result_bytes;
        if max_result_bytes == 0 {
            return false;
        }
        let Ok(raw_json) = serde_json::to_vec(payload) else {
            return false;
        };
        if raw_json.len() > max_result_bytes {
            return false;
        }
        let Ok(compressed) = zstd::encode_all(&raw_json[..], 1) else {
            return false;
        };
        if compressed.len() > max_result_bytes {
            return false;
        }

        let norm_tables: Vec<String> = {
            let mut s: Vec<String> = tables.iter().map(|t| t.to_ascii_lowercase()).collect();
            s.sort();
            s.dedup();
            s
        };

        let mut spill_writes: Vec<(String, PathBuf, Arc<Vec<u8>>)> = Vec::new();
        let mut files_to_delete: Vec<PathBuf> = Vec::new();
        let mut evict_count = 0u64;
        let stored_ok;

        {
            let mut inner = self.inner.lock();
            if inner.max_memory_bytes == 0 && inner.max_disk_bytes == 0 {
                return false;
            }
            let _ = inner.remove_entry(key, &mut files_to_delete);

            let comp_len = compressed.len();
            let mem_accounted = comp_len.saturating_add(ENTRY_META_OVERHEAD_BYTES);
            let tick = inner.next_tick();
            let comp_arc = Arc::new(compressed);

            if inner.max_memory_bytes >= mem_accounted {
                inner.mem_used_bytes = inner.mem_used_bytes.saturating_add(mem_accounted);
                inner.mem_lru.insert((tick, key.to_string()));
                for tbl in &norm_tables {
                    inner
                        .table_index
                        .entry(tbl.clone())
                        .or_default()
                        .insert(key.to_string());
                }
                inner.entries.insert(
                    key.to_string(),
                    L1Entry {
                        key: key.to_string(),
                        tables: norm_tables,
                        compressed_bytes: comp_len,
                        mem_accounted_bytes: mem_accounted,
                        access_tick: tick,
                        storage: L1Storage::Memory(comp_arc),
                    },
                );
                stored_ok = true;
            } else if inner.max_disk_bytes >= comp_len {
                let path = self.unique_spill_path(key);
                spill_writes.push((key.to_string(), path.clone(), Arc::clone(&comp_arc)));
                inner.disk_used_bytes = inner.disk_used_bytes.saturating_add(comp_len);
                inner.disk_lru.insert((tick, key.to_string()));
                for tbl in &norm_tables {
                    inner
                        .table_index
                        .entry(tbl.clone())
                        .or_default()
                        .insert(key.to_string());
                }
                inner.entries.insert(
                    key.to_string(),
                    L1Entry {
                        key: key.to_string(),
                        tables: norm_tables,
                        compressed_bytes: comp_len,
                        mem_accounted_bytes: mem_accounted,
                        access_tick: tick,
                        storage: L1Storage::Spilling {
                            data: comp_arc,
                            path,
                        },
                    },
                );
                stored_ok = true;
            } else {
                stored_ok = false;
            }

            if stored_ok {
                self.enforce_budgets_locked(
                    &mut inner,
                    &mut spill_writes,
                    &mut files_to_delete,
                    &mut evict_count,
                );
            }
        }

        self.finish_disk_ops(spill_writes, files_to_delete);
        if evict_count > 0 {
            self.evictions.fetch_add(evict_count, Ordering::Relaxed);
        }
        stored_ok
    }

    fn snapshot_invalidation_gens(&self, tables: &[String]) -> (u64, Vec<(String, u64)>) {
        let evict_gen = self.evict_gen.load(Ordering::SeqCst);
        let guard = self.table_gens.lock();
        let tgens = tables
            .iter()
            .map(|t| {
                let lower = t.to_ascii_lowercase();
                let g = guard.get(&lower).copied().unwrap_or(0);
                (lower, g)
            })
            .collect();
        (evict_gen, tgens)
    }

    fn invalidation_gens_unchanged(&self, evict_gen: u64, tgens: &[(String, u64)]) -> bool {
        if self.evict_gen.load(Ordering::SeqCst) != evict_gen {
            return false;
        }
        let guard = self.table_gens.lock();
        tgens
            .iter()
            .all(|(tbl, expected)| guard.get(tbl).copied().unwrap_or(0) == *expected)
    }

    /// Execute `loader` with L1 caching and Single-Flight stampede protection.
    /// Returns `(columns, rows, was_cache_hit)`.
    pub async fn get_or_load<F, Fut>(
        &self,
        key: &str,
        tables: &[String],
        loader: F,
    ) -> Result<(Vec<ColumnMeta>, Vec<Vec<SqlValue>>, bool)>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(Vec<ColumnMeta>, Vec<Vec<SqlValue>>)>>,
    {
        if let Some(hit) = self.get(key) {
            return Ok((hit.columns, hit.rows, true));
        }

        let mut loader_opt = Some(loader);
        for attempt in 0..3u8 {
            // Single-flight registration: either become the leader or wait on leader's watch channel.
            let role = {
                let mut map = self.inflight.lock();
                if let Some(rx) = map.get(key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel::<Option<InflightOutcome>>(None);
                    map.insert(key.to_string(), rx);
                    Ok(tx)
                }
            };

            match role {
                Err(mut rx) => {
                    self.singleflight_coalesced.fetch_add(1, Ordering::Relaxed);
                    let wait_res = loop {
                        if let Some(res) = rx.borrow().clone() {
                            break res;
                        }
                        if rx.changed().await.is_err() {
                            break Err(RustSqlError::Internal(
                                SINGLEFLIGHT_CANCELLED_MSG.to_string(),
                            ));
                        }
                    };
                    match wait_res {
                        Ok(payload) => {
                            return Ok((payload.columns.clone(), payload.rows.clone(), true));
                        }
                        Err(RustSqlError::Internal(ref msg))
                            if msg == SINGLEFLIGHT_CANCELLED_MSG && attempt < 2 =>
                        {
                            // Leader was cancelled (e.g. client timeout); loop to re-check L1 or elect new leader.
                            if let Some(hit) = self.get(key) {
                                return Ok((hit.columns, hit.rows, true));
                            }
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Ok(tx) => {
                    let mut guard = InflightGuard {
                        inflight: &self.inflight,
                        key: key.to_string(),
                        tx: Some(tx),
                    };

                    // Re-check L1 once after becoming leader to close tiny race window.
                    if let Some(hit) = self.get(key) {
                        let arc = Arc::new(hit);
                        if let Some(sender) = guard.tx.take() {
                            let _ = sender.send(Some(Ok(Arc::clone(&arc))));
                        }
                        return Ok((arc.columns.clone(), arc.rows.clone(), true));
                    }

                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let (evict_gen, tgens) = self.snapshot_invalidation_gens(tables);
                    let loader_fn = loader_opt.take().ok_or_else(|| {
                        RustSqlError::Internal("single-flight loader already consumed".to_string())
                    })?;

                    match loader_fn().await {
                        Ok((columns, rows)) => {
                            let payload = Arc::new(L1CachedPayload { columns, rows });
                            // Fence against concurrent EVICT / DROP / VersionWatcher invalidation
                            // so in-flight loads never resurrect invalidated results.
                            if self.invalidation_gens_unchanged(evict_gen, &tgens) {
                                self.put(key, tables, &payload);
                            }
                            if let Some(sender) = guard.tx.take() {
                                let _ = sender.send(Some(Ok(Arc::clone(&payload))));
                            }
                            return Ok((payload.columns.clone(), payload.rows.clone(), false));
                        }
                        Err(err) => {
                            if let Some(sender) = guard.tx.take() {
                                let _ = sender.send(Some(Err(err.clone())));
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        Err(RustSqlError::Internal(
            SINGLEFLIGHT_CANCELLED_MSG.to_string(),
        ))
    }

    /// Remove every L1 cache entry referencing `table` (case-insensitive).
    pub fn invalidate_table(&self, table: &str) -> usize {
        let lower = table.to_ascii_lowercase();
        {
            let mut tgens = self.table_gens.lock();
            let g = tgens.entry(lower.clone()).or_insert(0);
            *g = g.saturating_add(1);
        }
        let mut files_to_delete = Vec::new();
        let removed = {
            let mut inner = self.inner.lock();
            let keys: Vec<String> = inner
                .table_index
                .remove(&lower)
                .map(|s| s.into_iter().collect())
                .unwrap_or_default();
            let mut count = 0usize;
            for k in keys {
                if inner.remove_entry(&k, &mut files_to_delete) {
                    count += 1;
                }
            }
            count
        };
        Self::delete_files(files_to_delete);
        removed
    }

    /// Clear all L1 memory and disk entries.
    pub fn evict_all(&self) -> usize {
        self.evict_gen.fetch_add(1, Ordering::SeqCst);
        let mut files_to_delete = Vec::new();
        let count = {
            let mut inner = self.inner.lock();
            let n = inner.entries.len();
            for (_, entry) in inner.entries.drain() {
                match entry.storage {
                    L1Storage::Disk(p) | L1Storage::Spilling { path: p, .. } => {
                        files_to_delete.push(p);
                    }
                    L1Storage::Memory(_) => {}
                }
            }
            inner.mem_lru.clear();
            inner.disk_lru.clear();
            inner.table_index.clear();
            inner.mem_used_bytes = 0;
            inner.disk_used_bytes = 0;
            n
        };
        Self::delete_files(files_to_delete);
        count
    }

    pub fn stats(&self) -> L1CacheStats {
        let inner = self.inner.lock();
        L1CacheStats {
            entries_memory: inner.mem_lru.len(),
            entries_disk: inner.disk_lru.len(),
            memory_bytes: inner.mem_used_bytes,
            disk_bytes: inner.disk_used_bytes,
            max_memory_bytes: inner.max_memory_bytes,
            max_disk_bytes: inner.max_disk_bytes,
            max_result_bytes: inner.max_result_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            singleflight_coalesced: self.singleflight_coalesced.load(Ordering::Relaxed),
        }
    }

    fn unique_spill_path(&self, key: &str) -> PathBuf {
        let file_gen = self.next_file_gen.fetch_add(1, Ordering::Relaxed);
        self.spill_dir.join(format!("{key}.{file_gen}.zst"))
    }

    fn enforce_budgets_locked(
        &self,
        inner: &mut L1Inner,
        spill_writes: &mut Vec<(String, PathBuf, Arc<Vec<u8>>)>,
        files_to_delete: &mut Vec<PathBuf>,
        evict_count: &mut u64,
    ) {
        while inner.mem_used_bytes > inner.max_memory_bytes {
            let Some((_, victim_key)) = inner.mem_lru.pop_first() else {
                break;
            };
            let (comp_bytes, mem_bytes) = match inner.entries.get(&victim_key) {
                Some(v) => (v.compressed_bytes, v.mem_accounted_bytes),
                None => continue,
            };

            if inner.max_disk_bytes >= comp_bytes {
                inner.mem_used_bytes = inner.mem_used_bytes.saturating_sub(mem_bytes);
                if let Some(victim) = inner.entries.get_mut(&victim_key)
                    && let L1Storage::Memory(data) =
                        std::mem::replace(&mut victim.storage, L1Storage::Disk(PathBuf::new()))
                {
                    let path = self.unique_spill_path(&victim_key);
                    victim.storage = L1Storage::Spilling {
                        data: Arc::clone(&data),
                        path: path.clone(),
                    };
                    let tick = victim.access_tick;
                    inner.disk_used_bytes = inner.disk_used_bytes.saturating_add(comp_bytes);
                    inner.disk_lru.insert((tick, victim_key.clone()));
                    spill_writes.push((victim_key, path, data));
                }
            } else {
                // Disk spill disabled or too small -> drop completely (remove_entry subtracts mem_used_bytes once).
                let _ = inner.remove_entry(&victim_key, files_to_delete);
                *evict_count += 1;
            }
        }

        while inner.disk_used_bytes > inner.max_disk_bytes {
            let Some((_, victim_key)) = inner.disk_lru.pop_first() else {
                break;
            };
            if inner.remove_entry(&victim_key, files_to_delete) {
                *evict_count += 1;
            }
        }
    }

    fn delete_files(files_to_delete: Vec<PathBuf>) {
        for path in files_to_delete {
            let _ = std::fs::remove_file(path);
        }
    }

    fn finish_disk_ops(
        &self,
        spill_writes: Vec<(String, PathBuf, Arc<Vec<u8>>)>,
        files_to_delete: Vec<PathBuf>,
    ) {
        // Delete superseded files first (unique filenames already prevent aliasing).
        Self::delete_files(files_to_delete);

        for (key, path, data) in spill_writes {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let tmp = temp_sibling_path(&path);
            let write_ok = std::fs::write(&tmp, data.as_slice())
                .and_then(|_| std::fs::rename(&tmp, &path))
                .is_ok();
            if !write_ok {
                let _ = std::fs::remove_file(&tmp);
            }

            let mut orphan_to_delete = false;
            {
                let mut inner = self.inner.lock();
                let matches_spilling = inner.entries.get(&key).is_some_and(|e| {
                    matches!(&e.storage, L1Storage::Spilling { path: p, .. } if p == &path)
                });
                if matches_spilling {
                    if write_ok {
                        if let Some(entry) = inner.entries.get_mut(&key) {
                            entry.storage = L1Storage::Disk(path.clone());
                        }
                    } else {
                        let mut dummy = Vec::new();
                        inner.remove_entry(&key, &mut dummy);
                    }
                } else if write_ok {
                    // Entry was invalidated/replaced while spilling: unlink the orphan file immediately.
                    orphan_to_delete = true;
                }
            }
            if orphan_to_delete {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| format!(".{}.tmp", s.to_string_lossy()))
        .unwrap_or_else(|| ".l1.tmp".to_string());
    path.with_file_name(name)
}

fn decode_payload(compressed: &[u8]) -> Option<L1CachedPayload> {
    let raw = zstd::decode_all(compressed).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn sample_payload(rows: usize, pad_len: usize) -> L1CachedPayload {
        let cols = vec![
            ColumnMeta::new("id", "INTEGER"),
            ColumnMeta::new("txt", "TEXT"),
        ];
        let mut out = Vec::with_capacity(rows);
        for i in 0..rows {
            out.push(vec![
                SqlValue::Integer(i as i64),
                SqlValue::Text(format!("row_{i:06}_{}", "x".repeat(pad_len))),
            ]);
        }
        L1CachedPayload {
            columns: cols,
            rows: out,
        }
    }

    #[test]
    fn cache_key_changes_when_version_epoch_or_params_change() {
        let k1 = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::Positional(vec![SqlValue::Integer(1)]),
            &[("orders".into(), 1, vec![("p202612".into(), 10)])],
        );
        let k2 = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::Positional(vec![SqlValue::Integer(1)]),
            &[("orders".into(), 1, vec![("p202612".into(), 11)])],
        );
        let k3 = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::Positional(vec![SqlValue::Integer(1)]),
            &[("orders".into(), 2, vec![("p202612".into(), 10)])],
        );
        let k4 = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::Positional(vec![SqlValue::Integer(2)]),
            &[("orders".into(), 1, vec![("p202612".into(), 10)])],
        );
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
        // Partition ordering does not affect key determinism
        let ka = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::None,
            &[(
                "orders".into(),
                1,
                vec![("p2".into(), 2), ("p1".into(), 1)],
            )],
        );
        let kb = compute_l1_cache_key(
            "SELECT * FROM orders",
            &QueryParams::None,
            &[(
                "orders".into(),
                1,
                vec![("p1".into(), 1), ("p2".into(), 2)],
            )],
        );
        assert_eq!(ka, kb);
    }

    #[test]
    fn put_get_invalidate_and_disk_spill_work() {
        let dir = tempfile::tempdir().unwrap();
        let cache = L1ResultCache::open(dir.path().to_path_buf(), 1, 1, 10).unwrap();
        let p = sample_payload(20, 16);
        assert!(cache.put("k1", &["orders".into(), "users".into()], &p));
        let got = cache.get("k1").unwrap();
        assert_eq!(got.rows.len(), 20);
        assert_eq!(cache.stats().hits, 1);

        // Invalidate one table removes all keys referencing it
        assert_eq!(cache.invalidate_table("USERS"), 1);
        assert!(cache.get("k1").is_none());

        // Spill to disk when memory limit is 0 MB and disk limit is 1 GB
        cache.update_limits(0, 1, 10);
        assert!(cache.put("k_disk", &["orders".into()], &p));
        let st = cache.stats();
        assert_eq!(st.entries_memory, 0);
        assert_eq!(st.entries_disk, 1);
        let got_disk = cache.get("k_disk").unwrap();
        assert_eq!(got_disk.rows.len(), 20);

        assert_eq!(cache.evict_all(), 1);
        assert!(cache.get("k_disk").is_none());
    }

    #[test]
    fn skips_payload_exceeding_max_result_limit() {
        let dir = tempfile::tempdir().unwrap();
        let cache = L1ResultCache::open(dir.path().to_path_buf(), 16, 1, 1).unwrap();
        // ~1.5 MB uncompressed JSON exceeds 1 MB limit
        let huge = sample_payload(1500, 1024);
        assert!(!cache.put("huge", &["big".into()], &huge));
        assert!(cache.get("huge").is_none());
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_misses_to_one_upstream_call() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(L1ResultCache::open(dir.path().to_path_buf(), 16, 1, 10).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..20 {
            let c = Arc::clone(&cache);
            let calls_ref = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                c.get_or_load("same_key", &["orders".into()], || async move {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    Ok((
                        vec![ColumnMeta::new("cnt", "INTEGER")],
                        vec![vec![SqlValue::Integer(42)]],
                    ))
                })
                .await
            }));
        }

        for h in handles {
            let (cols, rows, _hit) = h.await.unwrap().unwrap();
            assert_eq!(cols.len(), 1);
            assert_eq!(rows, vec![vec![SqlValue::Integer(42)]]);
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "20 concurrent misses must execute upstream exactly once"
        );
        let st = cache.stats();
        assert_eq!(st.misses, 1);
        assert_eq!(st.singleflight_coalesced, 19);
    }

    #[tokio::test]
    async fn single_flight_propagates_upstream_error_and_allows_retry() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(L1ResultCache::open(dir.path().to_path_buf(), 16, 1, 10).unwrap());
        let err = cache
            .get_or_load("fail_key", &["t".into()], || async {
                Err(RustSqlError::Olap("doris down".into()))
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("doris down"));

        // Retry after failure must succeed (guard cleaned inflight map)
        let (_, rows, hit) = cache
            .get_or_load("fail_key", &["t".into()], || async {
                Ok((
                    vec![ColumnMeta::new("v", "INTEGER")],
                    vec![vec![SqlValue::Integer(7)]],
                ))
            })
            .await
            .unwrap();
        assert!(!hit);
        assert_eq!(rows, vec![vec![SqlValue::Integer(7)]]);
    }

    #[test]
    fn memory_eviction_spills_to_disk_handles_corrupt_spill_and_cleans_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        // Pre-seed a stale `.zst` leftover to verify `open()` cleans it cleanly
        std::fs::write(dir.path().join("leftover.zst"), b"stale").unwrap();
        let cache = L1ResultCache::open(dir.path().to_path_buf(), 1, 1, 10).unwrap();
        assert!(!dir.path().join("leftover.zst").exists());

        // High-entropy payload (~400 KB compressed) so 3 entries exceed 1 MiB RAM and spill to disk
        let make_noisy = |seed: u64| -> L1CachedPayload {
            let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
            let mut rows = Vec::with_capacity(4000);
            for i in 0..4000i64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                rows.push(vec![
                    SqlValue::Integer(i),
                    SqlValue::Text(format!("{x:016x}_{:016x}_{:016x}", x.rotate_left(19), x.rotate_right(11))),
                ]);
            }
            L1CachedPayload {
                columns: vec![
                    ColumnMeta::new("id", "INTEGER"),
                    ColumnMeta::new("blob", "TEXT"),
                ],
                rows,
            }
        };

        for idx in 1..=12u64 {
            assert!(cache.put(&format!("noisy_{idx}"), &["t".into()], &make_noisy(idx)));
        }
        let st = cache.stats();
        assert!(
            st.entries_disk > 0,
            "exceeding 1 MiB RAM budget must spill older LRU entries to disk: {st:?}"
        );
        // Oldest entry spilled to disk must still decode cleanly via `get()`
        let got = cache.get("noisy_1").unwrap();
        assert_eq!(got.rows.len(), 4000);

        // Corrupt a spilled file -> `get()` removes it cleanly and returns None
        let spilled_noisy_1 = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("noisy_1.") && s.ends_with(".zst"))
            })
            .expect("noisy_1 spill file should exist");
        std::fs::write(&spilled_noisy_1, b"not-valid-zstd").unwrap();
        assert!(cache.get("noisy_1").is_none());

        // Overwriting an existing disk-spilled key must NOT self-delete the new file
        cache.update_limits(0, 1, 10);
        let p_disk = sample_payload(10, 8);
        assert!(cache.put("overwrite_disk", &["t".into()], &p_disk));
        assert!(cache.put("overwrite_disk", &["t".into()], &p_disk));
        assert_eq!(cache.get("overwrite_disk").unwrap().rows.len(), 10);

        // Tightening both memory & disk to 0 MB evicts remaining entries and increments eviction counter
        cache.update_limits(0, 0, 10);
        let st2 = cache.stats();
        assert_eq!(st2.entries_memory, 0);
        assert_eq!(st2.entries_disk, 0);
        assert!(st2.evictions > 0);
    }

    #[tokio::test]
    async fn single_flight_invalidation_fence_prevents_stale_resurrection() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(L1ResultCache::open(dir.path().to_path_buf(), 16, 1, 8).unwrap());
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let c1 = Arc::clone(&cache);
        let e1 = Arc::clone(&entered);
        let r1 = Arc::clone(&release);
        let loader = tokio::spawn(async move {
            c1.get_or_load("k_fence", &["orders".into()], move || async move {
                e1.notify_one();
                r1.notified().await;
                let p = sample_payload(2, 4);
                Ok((p.columns, p.rows))
            })
            .await
        });

        entered.notified().await;
        // Evict / invalidate table while upstream query is still in flight
        cache.invalidate_table("orders");
        release.notify_one();

        let (_cols, rows, hit) = loader.await.unwrap().unwrap();
        assert!(!hit);
        assert_eq!(rows.len(), 2);
        // Stale in-flight result MUST NOT have been written into L1 after invalidation!
        assert!(
            cache.get("k_fence").is_none(),
            "invalidated in-flight query must not resurrect stale L1 entry"
        );
    }
}
