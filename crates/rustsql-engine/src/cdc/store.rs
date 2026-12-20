use super::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_MAX_SEGMENT_EVENTS, MAX_CDC_FETCH_LIMIT, SEGMENT_MAGIC,
    TxCdcStage, crc32_ieee, crc32_update, decode_committed_frame, staged_payload_table,
};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use rustsql_common::{CdcBatch, CdcEvent, CdcStatus, CdcTableFilter, Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;

const SPARSE_INDEX_STRIDE: u64 = 2_048;
const META_SYNC_COMMITS: u64 = 256;
const META_SYNC_INTERVAL: Duration = Duration::from_secs(2);
const FRAME_HDR_LEN: usize = 8; // [body_len: u32 LE][crc32: u32 LE]
const COMMIT_PREFIX_LEN: usize = 24; // [event_id: u64 LE][committed_seq: u64 LE][ts_ms: i64 LE]
/// Symmetric upper bound for a single on-disk CDC frame body (256 MiB).
/// Must exceed 2 * MAX_SQLITE_VALUE_BYTES (128 MiB for UPDATE before+after of a 64 MiB value
/// plus column/table metadata) so valid SQLite writes can never brick fetch() or get truncated
/// as corrupt tails during crash recovery.
const MAX_CDC_FRAME_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SegmentMeta {
    seg_id: u64,
    first_event_id: u64,
    last_event_id: u64,
    last_committed_seq: u64,
    min_ts_ms: i64,
    max_ts_ms: i64,
    event_count: u64,
    valid_bytes: u64,
    sealed: bool,
    #[serde(default)]
    compressed: bool,
    #[serde(default)]
    disk_bytes: u64,
    tables: Vec<String>,
    /// Sparse `(event_id, file_byte_offset)` entries sampled every `SPARSE_INDEX_STRIDE` events.
    /// For uncompressed `.rlog`, `file_byte_offset` points to a frame header; for compressed
    /// `.rlog.zst`, it points to the start byte of an independent zstd frame.
    sparse_index: Vec<(u64, u64)>,
}

impl SegmentMeta {
    fn new_empty(seg_id: u64) -> Self {
        Self {
            seg_id,
            first_event_id: 0,
            last_event_id: 0,
            last_committed_seq: 0,
            min_ts_ms: 0,
            max_ts_ms: 0,
            event_count: 0,
            valid_bytes: SEGMENT_MAGIC.len() as u64,
            sealed: false,
            compressed: false,
            disk_bytes: SEGMENT_MAGIC.len() as u64,
            tables: Vec::new(),
            sparse_index: Vec::new(),
        }
    }

    fn effective_disk_bytes(&self) -> u64 {
        if self.disk_bytes > 0 {
            self.disk_bytes
        } else {
            self.valid_bytes
        }
    }

    fn record_table(&mut self, tbl_lower: &str) {
        if !self.tables.iter().any(|t| t == tbl_lower) {
            self.tables.push(tbl_lower.to_string());
        }
    }

    fn matches_tables(&self, filter_set: &HashSet<String>) -> bool {
        if filter_set.is_empty() {
            return true;
        }
        self.tables.iter().any(|t| filter_set.contains(t))
    }

    fn seek_offset_for(&self, target_event_id: u64) -> u64 {
        let mut off = if self.compressed {
            0
        } else {
            SEGMENT_MAGIC.len() as u64
        };
        for &(ev_id, byte_off) in &self.sparse_index {
            if ev_id <= target_event_id {
                off = byte_off;
            } else {
                break;
            }
        }
        off
    }
}

/// Live in-memory operational telemetry for a database's CDC binlog (O(segments), zero disk I/O).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdcBinlogMetrics {
    pub retained_events: u64,
    pub disk_bytes: u64,
    pub raw_bytes: u64,
    pub segment_count: usize,
    pub compressed_segments: usize,
    pub oldest_event_age_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BinlogMetaFile {
    db_uuid: String,
    pruned_through_id: u64,
    latest_event_id: u64,
    next_seg_id: u64,
    segments: Vec<SegmentMeta>,
}

struct BinlogState {
    db_uuid: String,
    pruned_through_id: u64,
    latest_event_id: u64,
    next_seg_id: u64,
    segments: Vec<SegmentMeta>,
}

struct ActiveWriter {
    seg_id: u64,
    writer: BufWriter<File>,
    file_pos: u64,
    /// When `Some(start_seg_id)`, a prepared 2PC append has written uncommitted bytes to
    /// segments `>= start_seg_id`; background pruning must not unlink/truncate those segments.
    in_flight_start_seg_id: Option<u64>,
    commits_since_meta_sync: u64,
    last_meta_sync: Instant,
}

/// Token returned by `CdcBinlog::prepare_append_tx` before SQLite `COMMIT`, consumed by either
/// `publish_tx` (on commit success) or `abort_append_tx` (on commit failure).
#[derive(Debug)]
pub struct PreparedTxAppend {
    pre_seg_id: u64,
    pre_file_len: u64,
    created_seg_ids: Vec<u64>,
    updated_segments: Vec<SegmentMeta>,
    new_latest_event_id: u64,
    new_next_seg_id: u64,
    rotated: bool,
}

/// Append-only segmented CDC binlog stored independently of SQLite `main.db` under `<db_dir>/cdc/`.
///
/// Key properties:
/// - **Zero `main.db` write amplification**: no SQLite B-Tree / secondary index maintenance.
/// - **Bounded RAM**: streams from `TxCdcStage` in 64 KiB chunks.
/// - **Seekable Zstd compression**: sealed segments compress asynchronously into independent
///   block-aligned zstd frames (`.rlog.zst`) while preserving O(1) `sparse_index` seeking.
/// - **O(1) pruning & instant disk reclamation**: unlinks sealed segment files by `retention_secs`,
///   `max_bytes`, and optional `max_events`.
/// - **2PC crash safety**: CRC32-protected frames + `committed_seq <= db_max_committed_seq` recovery.
pub struct CdcBinlog {
    db_name: String,
    dir: PathBuf,
    max_segment_bytes: u64,
    max_segment_events: u64,
    table_filter: CdcTableFilter,
    state: RwLock<BinlogState>,
    writer: Mutex<ActiveWriter>,
    compress_lock: Mutex<()>,
    /// Serializes `meta.json.tmp` -> `meta.json` writes across writer commits, background
    /// compression, pruning, and shutdown so concurrent renames never race with `ENOENT`
    /// or let an older snapshot overwrite a newer one.
    meta_persist_lock: Mutex<()>,
}

impl CdcBinlog {
    pub fn open(cdc_dir: PathBuf, db_max_committed_seq: u64) -> Result<Self> {
        let db_name = infer_db_name(&cdc_dir);
        Self::open_with_options(
            db_name,
            cdc_dir,
            db_max_committed_seq,
            DEFAULT_MAX_SEGMENT_BYTES,
            DEFAULT_MAX_SEGMENT_EVENTS,
            CdcTableFilter::all(),
        )
    }

    pub fn open_for_db(
        db_name: String,
        cdc_dir: PathBuf,
        db_max_committed_seq: u64,
        table_filter: CdcTableFilter,
        max_bytes: u64,
        max_events: u64,
    ) -> Result<Self> {
        // Scale segment rotation limits down when a database configures a tight byte/event cap
        // so active segments rotate before exceeding the retention ceiling.
        let max_seg_bytes = if max_bytes > 0 {
            DEFAULT_MAX_SEGMENT_BYTES.min((max_bytes / 4).max(64 * 1024))
        } else {
            DEFAULT_MAX_SEGMENT_BYTES
        };
        let max_seg_events = if max_events > 0 {
            DEFAULT_MAX_SEGMENT_EVENTS.min((max_events / 4).max(16))
        } else {
            DEFAULT_MAX_SEGMENT_EVENTS
        };
        Self::open_with_options(
            db_name,
            cdc_dir,
            db_max_committed_seq,
            max_seg_bytes,
            max_seg_events,
            table_filter,
        )
    }

    pub fn open_with_limits(
        cdc_dir: PathBuf,
        db_max_committed_seq: u64,
        max_segment_bytes: u64,
        max_segment_events: u64,
    ) -> Result<Self> {
        let db_name = infer_db_name(&cdc_dir);
        Self::open_with_options(
            db_name,
            cdc_dir,
            db_max_committed_seq,
            max_segment_bytes,
            max_segment_events,
            CdcTableFilter::all(),
        )
    }

    pub fn open_with_options(
        db_name: String,
        cdc_dir: PathBuf,
        db_max_committed_seq: u64,
        max_segment_bytes: u64,
        max_segment_events: u64,
        table_filter: CdcTableFilter,
    ) -> Result<Self> {
        fs::create_dir_all(&cdc_dir)?;
        // Clean up any temp files from a prior crash
        let _ = fs::remove_file(cdc_dir.join(".tx_stage.tmp"));
        let _ = fs::remove_file(cdc_dir.join(".tx_stage.splice.tmp"));
        let _ = fs::remove_file(cdc_dir.join("meta.json.tmp"));
        cleanup_temp_zst_files(&cdc_dir);

        let meta_path = cdc_dir.join("meta.json");
        let loaded_meta: Option<BinlogMetaFile> = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());

        let db_uuid = loaded_meta
            .as_ref()
            .map(|m| m.db_uuid.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(generate_db_uuid);
        let mut pruned_through_id = loaded_meta.as_ref().map_or(0, |m| m.pruned_through_id);

        let trusted_map: std::collections::HashMap<u64, SegmentMeta> = loaded_meta
            .as_ref()
            .map(|m| m.segments.iter().map(|s| (s.seg_id, s.clone())).collect())
            .unwrap_or_default();

        let disk_segs = list_segment_files(&cdc_dir)?;
        let mut segments: Vec<SegmentMeta> = Vec::new();
        let mut truncate_after = false;

        for (seg_id, has_rlog, has_zst) in disk_segs {
            let rlog_path = segment_path(&cdc_dir, seg_id);
            let zst_path = compressed_segment_path(&cdc_dir, seg_id);
            if truncate_after {
                if has_rlog {
                    let _ = fs::remove_file(&rlog_path);
                }
                if has_zst {
                    let _ = fs::remove_file(&zst_path);
                }
                continue;
            }

            // Handle segments that already have a compressed `.rlog.zst` file on disk.
            if has_zst {
                let zst_len = fs::metadata(&zst_path).map(|m| m.len()).unwrap_or(0);
                if let Some(tm) = trusted_map.get(&seg_id)
                    && tm.sealed
                    && tm.compressed
                    && tm.effective_disk_bytes() == zst_len
                    && tm.last_committed_seq <= db_max_committed_seq
                {
                    if has_rlog {
                        // Crash occurred right after persisting meta.json before unlinking old .rlog
                        let _ = fs::remove_file(&rlog_path);
                    }
                    let mut m = tm.clone();
                    m.disk_bytes = zst_len;
                    segments.push(m);
                    continue;
                }
                if has_rlog {
                    // Crash occurred before meta.json flipped to compressed; recover cleanly from .rlog.
                    let _ = fs::remove_file(&zst_path);
                } else {
                    let (seg_meta, hit_uncommitted) =
                        recover_compressed_segment(&zst_path, seg_id, db_max_committed_seq)?;
                    if hit_uncommitted {
                        truncate_after = true;
                    }
                    if seg_meta.event_count > 0 {
                        segments.push(seg_meta);
                    } else {
                        let _ = fs::remove_file(&zst_path);
                    }
                    continue;
                }
            }

            // Uncompressed `.rlog` segment path.
            let file_len = fs::metadata(&rlog_path).map(|m| m.len()).unwrap_or(0);
            if let Some(tm) = trusted_map.get(&seg_id)
                && tm.sealed
                && !tm.compressed
                && tm.valid_bytes == file_len
                && tm.last_committed_seq <= db_max_committed_seq
            {
                let mut m = tm.clone();
                m.disk_bytes = file_len;
                segments.push(m);
                continue;
            }
            let (seg_meta, hit_uncommitted) =
                recover_segment(&rlog_path, seg_id, db_max_committed_seq)?;
            if hit_uncommitted {
                truncate_after = true;
            }
            if seg_meta.event_count > 0 || segments.is_empty() {
                segments.push(seg_meta);
            } else {
                let _ = fs::remove_file(&rlog_path);
            }
        }

        // Any non-tail recovered segment is historical and immutable; mark it sealed so
        // compression, pruning, and fast-path reopening apply consistently after crash recovery.
        if segments.len() > 1 {
            let last_idx = segments.len() - 1;
            for seg in &mut segments[..last_idx] {
                seg.sealed = true;
            }
        }

        // Remove any fully-pruned sealed segments left behind if crash happened mid-prune
        segments.retain(|s| {
            if s.sealed && s.last_event_id > 0 && s.last_event_id <= pruned_through_id {
                let _ = fs::remove_file(segment_path(&cdc_dir, s.seg_id));
                let _ = fs::remove_file(compressed_segment_path(&cdc_dir, s.seg_id));
                false
            } else {
                true
            }
        });

        // If the earliest surviving on-disk event starts past event_id 1 (e.g. a segment file
        // disappeared before meta.json updated), raise pruned_through_id to first_event_id - 1
        // so consumers reliably observe gap_detected rather than silently skipping lost events.
        if let Some(min_surviving_id) = segments
            .iter()
            .filter_map(|s| (s.event_count > 0 && s.first_event_id > 0).then_some(s.first_event_id))
            .min()
            && min_surviving_id > 1
        {
            pruned_through_id = pruned_through_id.max(min_surviving_id - 1);
        }

        let mut next_seg_id = loaded_meta
            .as_ref()
            .map_or(1, |m| m.next_seg_id)
            .max(segments.last().map_or(1, |s| s.seg_id + 1));

        // Ensure there is always an open active (unsealed, uncompressed) segment at the tail
        if segments.last().is_none_or(|s| s.sealed || s.compressed) {
            let seg_id = next_seg_id;
            next_seg_id += 1;
            create_empty_segment(&cdc_dir, seg_id)?;
            segments.push(SegmentMeta::new_empty(seg_id));
        }

        let active_meta = segments.last().unwrap().clone();
        let latest_event_id = segments
            .iter()
            .rev()
            .find_map(|s| (s.last_event_id > 0).then_some(s.last_event_id))
            .unwrap_or(0)
            .max(pruned_through_id);
        if pruned_through_id > latest_event_id {
            pruned_through_id = latest_event_id;
        }

        let active_writer = open_active_writer(&cdc_dir, active_meta.seg_id, active_meta.valid_bytes)?;
        let binlog = Self {
            db_name,
            dir: cdc_dir,
            max_segment_bytes: max_segment_bytes.max(1024),
            max_segment_events: max_segment_events.max(1),
            table_filter,
            state: RwLock::new(BinlogState {
                db_uuid,
                pruned_through_id,
                latest_event_id,
                next_seg_id,
                segments,
            }),
            writer: Mutex::new(active_writer),
            compress_lock: Mutex::new(()),
            meta_persist_lock: Mutex::new(()),
        };
        binlog.persist_meta_snapshot()?;
        Ok(binlog)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn table_filter(&self) -> &CdcTableFilter {
        &self.table_filter
    }

    pub fn matches_table(&self, table: &str) -> bool {
        self.table_filter.matches(table)
    }

    /// Phase 1 of 2PC commit: stream staged events sequentially into the active binlog segment
    /// and flush to the OS before SQLite `COMMIT`. Readers cannot see these events until
    /// `publish_tx` runs after SQLite `COMMIT` succeeds.
    pub fn prepare_append_tx(
        &self,
        stage: &mut TxCdcStage,
        committed_seq: u64,
        ts_ms: i64,
    ) -> Result<Option<PreparedTxAppend>> {
        stage.check_healthy()?;
        if stage.is_empty() {
            return Ok(None);
        }

        let mut w = self.writer.lock();
        let (mut next_ev_id, mut next_seg_id, mut cur_seg) = {
            let st = self.state.read();
            let active = st
                .segments
                .last()
                .cloned()
                .ok_or_else(|| RustSqlError::Internal("CDC binlog has no active segment".into()))?;
            (st.latest_event_id + 1, st.next_seg_id, active)
        };

        let pre_seg_id = w.seg_id;
        let pre_file_len = w.file_pos;
        w.in_flight_start_seg_id = Some(pre_seg_id);

        let mut created_seg_ids: Vec<u64> = Vec::new();
        let mut updated_segments: Vec<SegmentMeta> = Vec::new();
        let mut rotated = false;
        let mut prefix = [0u8; COMMIT_PREFIX_LEN];
        let mut hdr = [0u8; FRAME_HDR_LEN];
        let mut last_tbl_raw = String::new();
        let mut last_tbl_lower = String::new();

        let append_res = stage.for_each_payload(|payload| {
            let body_len_usize = COMMIT_PREFIX_LEN.saturating_add(payload.len());
            if body_len_usize > MAX_CDC_FRAME_BYTES {
                return Err(RustSqlError::Io(format!(
                    "CDC event frame size ({body_len_usize} bytes) exceeds maximum allowed ({MAX_CDC_FRAME_BYTES} bytes)"
                )));
            }
            // Rotate segment when current active segment already has events and exceeds limit
            let frame_bytes = (FRAME_HDR_LEN + body_len_usize) as u64;
            if cur_seg.event_count > 0
                && (cur_seg.valid_bytes + frame_bytes > self.max_segment_bytes
                    || cur_seg.event_count >= self.max_segment_events)
            {
                w.writer.flush()?;
                let _ = w.writer.get_ref().sync_data();
                cur_seg.sealed = true;
                updated_segments.push(cur_seg.clone());

                let new_seg_id = next_seg_id;
                next_seg_id += 1;
                create_empty_segment(&self.dir, new_seg_id)?;
                created_seg_ids.push(new_seg_id);
                let new_file = open_active_writer(&self.dir, new_seg_id, SEGMENT_MAGIC.len() as u64)?;
                w.seg_id = new_file.seg_id;
                w.writer = new_file.writer;
                w.file_pos = new_file.file_pos;
                cur_seg = SegmentMeta::new_empty(new_seg_id);
                rotated = true;
            }

            let ev_id = next_ev_id;
            next_ev_id += 1;

            prefix[0..8].copy_from_slice(&ev_id.to_le_bytes());
            prefix[8..16].copy_from_slice(&committed_seq.to_le_bytes());
            prefix[16..24].copy_from_slice(&ts_ms.to_le_bytes());

            let body_len = (COMMIT_PREFIX_LEN + payload.len()) as u32;
            let crc = crc32_update(crc32_ieee(&prefix), payload);
            hdr[0..4].copy_from_slice(&body_len.to_le_bytes());
            hdr[4..8].copy_from_slice(&crc.to_le_bytes());

            let frame_off = w.file_pos;
            w.writer.write_all(&hdr)?;
            w.writer.write_all(&prefix)?;
            w.writer.write_all(payload)?;
            w.file_pos += frame_bytes;

            if cur_seg.event_count == 0 {
                cur_seg.first_event_id = ev_id;
                cur_seg.min_ts_ms = ts_ms;
                cur_seg.max_ts_ms = ts_ms;
            } else {
                cur_seg.min_ts_ms = cur_seg.min_ts_ms.min(ts_ms);
                cur_seg.max_ts_ms = cur_seg.max_ts_ms.max(ts_ms);
            }
            if cur_seg.event_count.is_multiple_of(SPARSE_INDEX_STRIDE) {
                cur_seg.sparse_index.push((ev_id, frame_off));
            }
            cur_seg.last_event_id = ev_id;
            cur_seg.last_committed_seq = committed_seq;
            cur_seg.event_count += 1;
            cur_seg.valid_bytes = w.file_pos;
            cur_seg.disk_bytes = w.file_pos;

            if let Ok(tbl) = staged_payload_table(payload) {
                if tbl != last_tbl_raw {
                    last_tbl_raw.clear();
                    last_tbl_raw.push_str(tbl);
                    last_tbl_lower.clear();
                    last_tbl_lower.push_str(&tbl.to_ascii_lowercase());
                }
                cur_seg.record_table(&last_tbl_lower);
            }
            Ok(())
        });

        if let Err(e) = append_res.and_then(|()| w.writer.flush().map_err(RustSqlError::from)) {
            Self::rollback_writer_files(&self.dir, &mut w, pre_seg_id, pre_file_len, &created_seg_ids);
            w.in_flight_start_seg_id = None;
            return Err(e);
        }

        updated_segments.push(cur_seg);
        Ok(Some(PreparedTxAppend {
            pre_seg_id,
            pre_file_len,
            created_seg_ids,
            updated_segments,
            new_latest_event_id: next_ev_id - 1,
            new_next_seg_id: next_seg_id,
            rotated,
        }))
    }

    /// Phase 2 (commit succeeded): atomically publish the prepared events to readers.
    pub fn publish_tx(&self, prepared: PreparedTxAppend) {
        let should_sync_meta = {
            let mut w = self.writer.lock();
            {
                let mut st = self.state.write();
                for upd in prepared.updated_segments {
                    if let Some(existing) = st.segments.iter_mut().find(|s| s.seg_id == upd.seg_id)
                    {
                        *existing = upd;
                    } else {
                        st.segments.push(upd);
                    }
                }
                st.latest_event_id = prepared.new_latest_event_id;
                st.next_seg_id = prepared.new_next_seg_id;
            }
            w.in_flight_start_seg_id = None;
            w.commits_since_meta_sync += 1;
            if prepared.rotated
                || w.commits_since_meta_sync >= META_SYNC_COMMITS
                || w.last_meta_sync.elapsed() >= META_SYNC_INTERVAL
            {
                w.commits_since_meta_sync = 0;
                w.last_meta_sync = Instant::now();
                true
            } else {
                false
            }
        };
        if should_sync_meta {
            let _ = self.persist_meta_snapshot();
        }
    }

    /// Phase 2 (commit failed): truncate the active segment back to `pre_file_len` and remove
    /// any segments rolled during the failed append so uncommitted events never leak.
    pub fn abort_append_tx(&self, prepared: PreparedTxAppend) {
        let mut w = self.writer.lock();
        Self::rollback_writer_files(
            &self.dir,
            &mut w,
            prepared.pre_seg_id,
            prepared.pre_file_len,
            &prepared.created_seg_ids,
        );
        w.in_flight_start_seg_id = None;
    }

    /// Asynchronously compress sealed, uncompressed `.rlog` segments into seekable multi-frame
    /// `.rlog.zst` files (each independent zstd frame aligns to `SPARSE_INDEX_STRIDE` events so
    /// `fetch()` keeps O(1) sparse-index seeking). Never holds `writer` or `state` locks during
    /// compression I/O.
    pub fn compress_sealed_segments(
        &self,
        level: i32,
        should_stop: impl Fn() -> bool,
    ) -> Result<usize> {
        self.compress_sealed_segments_with_block_events(level, SPARSE_INDEX_STRIDE, should_stop)
    }

    pub(crate) fn compress_sealed_segments_with_block_events(
        &self,
        level: i32,
        block_events: u64,
        should_stop: impl Fn() -> bool,
    ) -> Result<usize> {
        let _guard = self.compress_lock.lock();
        let in_flight_floor = self.writer.lock().in_flight_start_seg_id;
        let candidates: Vec<(u64, u64)> = {
            let st = self.state.read();
            st.segments
                .iter()
                .filter(|s| {
                    s.sealed
                        && !s.compressed
                        && s.event_count > 0
                        && in_flight_floor.is_none_or(|f| s.seg_id < f)
                })
                .map(|s| (s.seg_id, s.valid_bytes))
                .collect()
        };

        let block_events = block_events.max(1);
        let mut compressed_count = 0usize;

        for (seg_id, valid_bytes) in candidates {
            if should_stop() {
                break;
            }
            // Re-verify segment is still present and uncompressed before doing disk I/O.
            {
                let st = self.state.read();
                let still_eligible = st
                    .segments
                    .iter()
                    .any(|s| s.seg_id == seg_id && s.sealed && !s.compressed);
                if !still_eligible {
                    continue;
                }
            }

            let rlog_path = segment_path(&self.dir, seg_id);
            let zst_path = compressed_segment_path(&self.dir, seg_id);
            let tmp_path = temp_compressed_segment_path(&self.dir, seg_id);

            let (zst_bytes, new_sparse_index) = match compress_segment_to_zst(
                &rlog_path,
                &tmp_path,
                valid_bytes,
                level,
                block_events,
            ) {
                Ok(Some(res)) => res,
                Ok(None) => {
                    let _ = fs::remove_file(&tmp_path);
                    continue;
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    if !rlog_path.exists() {
                        // Concurrently pruned while compressing; not an error.
                        continue;
                    }
                    return Err(e);
                }
            };

            if let Err(e) = fs::rename(&tmp_path, &zst_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }

            let swapped = {
                let mut st = self.state.write();
                if let Some(seg) = st.segments.iter_mut().find(|s| s.seg_id == seg_id)
                    && seg.sealed
                    && !seg.compressed
                {
                    seg.compressed = true;
                    seg.disk_bytes = zst_bytes;
                    seg.sparse_index = new_sparse_index;
                    true
                } else {
                    false
                }
            };

            if swapped {
                self.persist_meta_snapshot()?;
                let _ = fs::remove_file(&rlog_path);
                compressed_count += 1;
            } else {
                // Segment was concurrently pruned before swap; discard orphaned .rlog.zst.
                let _ = fs::remove_file(&zst_path);
            }
        }

        Ok(compressed_count)
    }

    /// O(1) whole-segment pruning by retention window (`retention_secs`), optional event count cap
    /// (`max_events`, `0` = disabled), and disk footprint cap (`max_bytes`, `0` = disabled).
    /// Never touches SQLite `main.db` and immediately reclaims disk space via `fs::remove_file`.
    pub fn prune(
        &self,
        retention_secs: u64,
        max_events: u64,
        max_bytes: u64,
        now_ms: i64,
    ) -> Result<u64> {
        // 1. Time-based cutoff outside `writer.lock()` so slow disk/zstd boundary scans
        //    never stall concurrent OLTP writers.
        let (snap_old_pruned, snap_latest_id, seg_snapshot) = {
            let st = self.state.read();
            (st.pruned_through_id, st.latest_event_id, st.segments.clone())
        };
        if snap_latest_id == 0 || snap_latest_id <= snap_old_pruned {
            return Ok(0);
        }

        let retention_ms = i64::try_from(retention_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        let cutoff_ts = now_ms.saturating_sub(retention_ms);
        let mut time_cutoff = 0u64;
        for seg in &seg_snapshot {
            if seg.event_count == 0 || seg.last_event_id <= snap_old_pruned {
                continue;
            }
            if seg.max_ts_ms < cutoff_ts {
                time_cutoff = time_cutoff.max(seg.last_event_id);
            } else if seg.min_ts_ms < cutoff_ts {
                let res = if seg.compressed {
                    let path = compressed_segment_path(&self.dir, seg.seg_id);
                    find_time_cutoff_in_compressed_segment(&path, cutoff_ts)
                } else {
                    let path = segment_path(&self.dir, seg.seg_id);
                    find_time_cutoff_in_segment(&path, seg.valid_bytes, cutoff_ts)
                };
                if let Ok(boundary_id) = res {
                    time_cutoff = time_cutoff.max(boundary_id);
                }
                break;
            } else {
                break;
            }
        }

        // 2. Acquire writer lock briefly to compute exact count/byte cutoffs on fresh state,
        //    prepare any replacement active segment BEFORE mutating in-memory state, and commit.
        let mut w = self.writer.lock();
        let (old_pruned, latest_event_id, fresh_segs, fresh_next_seg_id) = {
            let st = self.state.read();
            (
                st.pruned_through_id,
                st.latest_event_id,
                st.segments.clone(),
                st.next_seg_id,
            )
        };
        if latest_event_id == 0 || latest_event_id <= old_pruned {
            return Ok(0);
        }

        // Count-based cutoff: exact O(1) integer subtraction (disabled when max_events == 0).
        let live_count = latest_event_id.saturating_sub(old_pruned);
        let count_cutoff = if max_events > 0 && live_count > max_events {
            latest_event_id.saturating_sub(max_events)
        } else {
            0
        };

        // Disk-byte cutoff: evict oldest sealed segments until total disk_bytes <= max_bytes.
        let in_flight_floor = w.in_flight_start_seg_id;
        let active_seg_id_snap = fresh_segs.last().map(|s| s.seg_id).unwrap_or(0);
        let mut remaining_bytes: u64 = fresh_segs
            .iter()
            .map(SegmentMeta::effective_disk_bytes)
            .sum();
        let mut byte_cutoff = 0u64;
        if max_bytes > 0 && remaining_bytes > max_bytes {
            for seg in &fresh_segs {
                if remaining_bytes <= max_bytes {
                    break;
                }
                let protected = in_flight_floor.is_some_and(|floor| seg.seg_id >= floor);
                if protected || seg.seg_id == active_seg_id_snap {
                    break;
                }
                if seg.last_event_id > old_pruned {
                    byte_cutoff = byte_cutoff.max(seg.last_event_id);
                }
                remaining_bytes = remaining_bytes.saturating_sub(seg.effective_disk_bytes());
            }
        }

        let target_cutoff = time_cutoff.max(count_cutoff).max(byte_cutoff);
        if target_cutoff <= old_pruned {
            return Ok(0);
        }
        let new_pruned = target_cutoff.min(latest_event_id);
        let newly_pruned = new_pruned.saturating_sub(old_pruned);
        let early_cap_triggered = target_cutoff > time_cutoff;

        // Check if active segment needs empty replacement and create it BEFORE taking state.write()
        // or mutating `st.segments`, so any ENOSPC/EMFILE error leaves the binlog completely intact.
        let will_rotate_active = in_flight_floor.is_none()
            && fresh_segs
                .last()
                .is_some_and(|active| active.event_count > 0 && active.last_event_id <= new_pruned);
        let prepared_fresh = if will_rotate_active {
            let fresh_seg_id = fresh_next_seg_id;
            create_empty_segment(&self.dir, fresh_seg_id)?;
            match open_active_writer(&self.dir, fresh_seg_id, SEGMENT_MAGIC.len() as u64) {
                Ok(new_w) => Some((fresh_seg_id, new_w)),
                Err(e) => {
                    let _ = fs::remove_file(segment_path(&self.dir, fresh_seg_id));
                    return Err(e);
                }
            }
        } else {
            None
        };

        // 3. Atomically update in-memory state and collect old files to unlink AFTER meta.json persists.
        let mut to_unlink: Vec<PathBuf> = Vec::new();
        let (post_disk_bytes, post_oldest_age_secs);

        {
            let mut st = self.state.write();
            st.pruned_through_id = st.pruned_through_id.max(new_pruned);
            let cur_pruned = st.pruned_through_id;
            let active_seg_id = st.segments.last().map(|s| s.seg_id).unwrap_or(0);

            st.segments.retain(|seg| {
                let protected = in_flight_floor.is_some_and(|floor| seg.seg_id >= floor);
                if !protected
                    && seg.seg_id != active_seg_id
                    && seg.last_event_id > 0
                    && seg.last_event_id <= cur_pruned
                {
                    to_unlink.push(segment_file_path(&self.dir, seg.seg_id, seg.compressed));
                    false
                } else {
                    true
                }
            });

            if let Some((fresh_seg_id, new_w)) = prepared_fresh {
                if let Some(old_active) = st.segments.pop() {
                    st.next_seg_id = st.next_seg_id.max(fresh_seg_id + 1);
                    w.seg_id = new_w.seg_id;
                    w.writer = new_w.writer;
                    w.file_pos = new_w.file_pos;
                    st.segments.push(SegmentMeta::new_empty(fresh_seg_id));
                    to_unlink.push(segment_file_path(
                        &self.dir,
                        old_active.seg_id,
                        old_active.compressed,
                    ));
                } else {
                    drop(new_w);
                    let _ = fs::remove_file(segment_path(&self.dir, fresh_seg_id));
                }
            }

            post_disk_bytes = st
                .segments
                .iter()
                .map(SegmentMeta::effective_disk_bytes)
                .sum::<u64>();
            let oldest_min_ts = st
                .segments
                .iter()
                .filter(|s| s.event_count > 0 && s.min_ts_ms > 0)
                .map(|s| s.min_ts_ms)
                .min();
            post_oldest_age_secs = oldest_min_ts
                .map(|ts| now_ms.saturating_sub(ts).max(0) as u64 / 1000)
                .unwrap_or(0);
        }

        drop(w);
        // Crash-safe ordering: persist new pruned_through_id to meta.json BEFORE unlinking files.
        self.persist_meta_snapshot()?;

        let unlinked_segments = to_unlink.len();
        for path in to_unlink {
            let _ = fs::remove_file(path);
        }

        if early_cap_triggered {
            let reason = if byte_cutoff >= count_cutoff {
                "max_bytes"
            } else {
                "max_events"
            };
            warn!(
                db = %self.db_name,
                reason,
                pruned_events = newly_pruned,
                unlinked_segments,
                retained_disk_bytes = post_disk_bytes,
                max_bytes,
                max_events,
                configured_retention_secs = retention_secs,
                effective_window_secs = post_oldest_age_secs,
                "CDC binlog hit capacity cap before retention_secs expired; effective maintenance window narrowed"
            );
        }

        Ok(newly_pruned)
    }

    /// O(1) in-memory CDC cursor & metadata query (zero SQLite or disk IO).
    pub fn status(&self, enabled: bool, retention_secs: u64, committed_seq: u64) -> CdcStatus {
        let st = self.state.read();
        let min_event_id = if st.latest_event_id > st.pruned_through_id {
            st.pruned_through_id + 1
        } else {
            0
        };
        CdcStatus {
            enabled,
            db_uuid: st.db_uuid.clone(),
            min_event_id,
            latest_event_id: st.latest_event_id,
            pruned_through_id: st.pruned_through_id,
            committed_seq,
            retention_secs,
        }
    }

    /// In-memory operational telemetry (disk usage, compression count, effective window age).
    pub fn metrics(&self, now_ms: i64) -> CdcBinlogMetrics {
        let st = self.state.read();
        let retained_events = st.latest_event_id.saturating_sub(st.pruned_through_id);
        let disk_bytes: u64 = st.segments.iter().map(SegmentMeta::effective_disk_bytes).sum();
        let raw_bytes: u64 = st.segments.iter().map(|s| s.valid_bytes).sum();
        let compressed_segments = st.segments.iter().filter(|s| s.compressed).count();
        let oldest_min_ts = st
            .segments
            .iter()
            .filter(|s| s.event_count > 0 && s.min_ts_ms > 0)
            .map(|s| s.min_ts_ms)
            .min();
        let oldest_event_age_secs = oldest_min_ts
            .map(|ts| now_ms.saturating_sub(ts).max(0) as u64 / 1000)
            .unwrap_or(0);
        CdcBinlogMetrics {
            retained_events,
            disk_bytes,
            raw_bytes,
            segment_count: st.segments.len(),
            compressed_segments,
            oldest_event_age_secs,
        }
    }

    /// Pure in-memory fast path for `fetch()`: resolves disabled CDC, pruned-gap detection,
    /// caught-up cursors (`after_event_id >= latest_event_id`), and table filters with zero
    /// matching segments without spawning a blocking worker or touching disk.
    pub fn try_fast_fetch(
        &self,
        enabled: bool,
        after_event_id: u64,
        tables: &[String],
    ) -> Result<Option<CdcBatch>> {
        if !enabled {
            return Err(RustSqlError::Protocol(
                "CDC is disabled on this server (set [cdc] enabled = true in rustsql.toml)"
                    .to_string(),
            ));
        }

        let st = self.state.read();
        if st.pruned_through_id > 0 && after_event_id < st.pruned_through_id {
            return Ok(Some(CdcBatch {
                db_uuid: st.db_uuid.clone(),
                latest_event_id: st.latest_event_id,
                pruned_through_id: st.pruned_through_id,
                gap_detected: true,
                has_more: false,
                events: Vec::new(),
            }));
        }
        if after_event_id >= st.latest_event_id {
            return Ok(Some(CdcBatch {
                db_uuid: st.db_uuid.clone(),
                latest_event_id: st.latest_event_id,
                pruned_through_id: st.pruned_through_id,
                gap_detected: false,
                has_more: false,
                events: Vec::new(),
            }));
        }
        let filter_set: HashSet<String> = tables
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let has_candidate = st.segments.iter().any(|s| {
            s.event_count > 0 && s.last_event_id > after_event_id && s.matches_tables(&filter_set)
        });
        if !has_candidate {
            return Ok(Some(CdcBatch {
                db_uuid: st.db_uuid.clone(),
                latest_event_id: st.latest_event_id,
                pruned_through_id: st.pruned_through_id,
                gap_detected: false,
                has_more: false,
                events: Vec::new(),
            }));
        }
        Ok(None)
    }

    /// Stream committed CDC events strictly after `after_event_id` with O(1) table-set segment
    /// skipping and sparse-index seeking across both `.rlog` and seekable `.rlog.zst` segments.
    /// Never holds locks during disk I/O and never touches SQLite.
    pub fn fetch(
        &self,
        enabled: bool,
        after_event_id: u64,
        tables: &[String],
        limit: u32,
    ) -> Result<CdcBatch> {
        if !enabled {
            return Err(RustSqlError::Protocol(
                "CDC is disabled on this server (set [cdc] enabled = true in rustsql.toml)"
                    .to_string(),
            ));
        }

        let eff_limit = limit.clamp(1, MAX_CDC_FETCH_LIMIT) as usize;
        let filter_set: HashSet<String> = tables
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let (db_uuid, latest_event_id, pruned_through_id, candidates) = {
            let st = self.state.read();
            if st.pruned_through_id > 0 && after_event_id < st.pruned_through_id {
                return Ok(CdcBatch {
                    db_uuid: st.db_uuid.clone(),
                    latest_event_id: st.latest_event_id,
                    pruned_through_id: st.pruned_through_id,
                    gap_detected: true,
                    has_more: false,
                    events: Vec::new(),
                });
            }
            if after_event_id >= st.latest_event_id {
                return Ok(CdcBatch {
                    db_uuid: st.db_uuid.clone(),
                    latest_event_id: st.latest_event_id,
                    pruned_through_id: st.pruned_through_id,
                    gap_detected: false,
                    has_more: false,
                    events: Vec::new(),
                });
            }
            let cands: Vec<SegmentMeta> = st
                .segments
                .iter()
                .filter(|s| {
                    s.event_count > 0
                        && s.last_event_id > after_event_id
                        && s.matches_tables(&filter_set)
                })
                .cloned()
                .collect();
            (
                st.db_uuid.clone(),
                st.latest_event_id,
                st.pruned_through_id,
                cands,
            )
        };

        const MAX_CDC_BATCH_WIRE_BYTES: usize = 48 * 1024 * 1024;

        let mut events: Vec<CdcEvent> = Vec::with_capacity(eff_limit.min(1024));
        let mut batch_wire_bytes: usize = 0;
        let mut has_more = false;
        let mut hdr = [0u8; FRAME_HDR_LEN];
        let mut body = Vec::with_capacity(1024);

        'segs: for mut seg in candidates {
            let mut open_attempts = 0u8;
            let file = loop {
                let path = segment_file_path(&self.dir, seg.seg_id, seg.compressed);
                match File::open(&path) {
                    Ok(f) => break Some(f),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let st = self.state.read();
                        if st.pruned_through_id > 0 && after_event_id < st.pruned_through_id {
                            return Ok(CdcBatch {
                                db_uuid: st.db_uuid.clone(),
                                latest_event_id: st.latest_event_id,
                                pruned_through_id: st.pruned_through_id,
                                gap_detected: true,
                                has_more: false,
                                events: Vec::new(),
                            });
                        }
                        // Background compression may have swapped `.rlog` -> `.rlog.zst` right
                        // before File::open; refresh segment metadata and retry once.
                        if open_attempts == 0
                            && let Some(fresh) = st.segments.iter().find(|s| s.seg_id == seg.seg_id)
                            && fresh.compressed != seg.compressed
                        {
                            seg = fresh.clone();
                            open_attempts += 1;
                            continue;
                        }
                        break None;
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let Some(file) = file else {
                continue;
            };

            let start_off = seg.seek_offset_for(after_event_id.saturating_add(1));
            let mut buf_reader = BufReader::with_capacity(64 * 1024, file);
            buf_reader.seek(SeekFrom::Start(start_off))?;

            if seg.compressed {
                let mut decoder = zstd::stream::read::Decoder::with_buffer(buf_reader)?;
                while read_frame_hdr_or_eof(&mut decoder, &mut hdr)? {
                    let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                    let expected_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                    if !(COMMIT_PREFIX_LEN + 19..=MAX_CDC_FRAME_BYTES).contains(&body_len) {
                        return Err(RustSqlError::Internal(format!(
                            "corrupt CDC frame length {body_len} in compressed segment {}",
                            seg.seg_id
                        )));
                    }
                    body.resize(body_len, 0);
                    decoder.read_exact(&mut body)?;

                    let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    if ev_id <= after_event_id {
                        continue;
                    }
                    if ev_id > latest_event_id {
                        break 'segs;
                    }
                    if !filter_set.is_empty() {
                        let tbl = staged_payload_table(&body[COMMIT_PREFIX_LEN..])?;
                        if !filter_set.contains(&tbl.to_ascii_lowercase()) {
                            continue;
                        }
                    }
                    if crc32_ieee(&body) != expected_crc {
                        return Err(RustSqlError::Internal(format!(
                            "CDC binlog CRC32 mismatch at compressed segment {} event_id {}",
                            seg.seg_id, ev_id
                        )));
                    }
                    let est_wire = body_len.saturating_add(64);
                    if events.len() >= eff_limit
                        || (!events.is_empty()
                            && batch_wire_bytes.saturating_add(est_wire) > MAX_CDC_BATCH_WIRE_BYTES)
                    {
                        has_more = true;
                        break 'segs;
                    }
                    events.push(decode_committed_frame(&body)?);
                    batch_wire_bytes = batch_wire_bytes.saturating_add(est_wire);
                }
            } else {
                let mut pos = start_off;
                while pos + (FRAME_HDR_LEN as u64) <= seg.valid_bytes {
                    buf_reader.read_exact(&mut hdr)?;
                    let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                    let expected_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                    let next_pos = pos + FRAME_HDR_LEN as u64 + body_len as u64;
                    if next_pos > seg.valid_bytes
                        || !(COMMIT_PREFIX_LEN + 19..=MAX_CDC_FRAME_BYTES).contains(&body_len)
                    {
                        return Err(RustSqlError::Internal(format!(
                            "corrupt CDC frame length {body_len} in segment {} at offset {pos}",
                            seg.seg_id
                        )));
                    }
                    body.resize(body_len, 0);
                    buf_reader.read_exact(&mut body)?;
                    pos = next_pos;

                    let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    if ev_id <= after_event_id {
                        continue;
                    }
                    if ev_id > latest_event_id {
                        break 'segs;
                    }
                    if !filter_set.is_empty() {
                        let tbl = staged_payload_table(&body[COMMIT_PREFIX_LEN..])?;
                        if !filter_set.contains(&tbl.to_ascii_lowercase()) {
                            continue;
                        }
                    }
                    if crc32_ieee(&body) != expected_crc {
                        return Err(RustSqlError::Internal(format!(
                            "CDC binlog CRC32 mismatch at segment {} event_id {}",
                            seg.seg_id, ev_id
                        )));
                    }
                    let est_wire = body_len.saturating_add(64);
                    if events.len() >= eff_limit
                        || (!events.is_empty()
                            && batch_wire_bytes.saturating_add(est_wire) > MAX_CDC_BATCH_WIRE_BYTES)
                    {
                        has_more = true;
                        break 'segs;
                    }
                    events.push(decode_committed_frame(&body)?);
                    batch_wire_bytes = batch_wire_bytes.saturating_add(est_wire);
                }
            }
        }

        Ok(CdcBatch {
            db_uuid,
            latest_event_id,
            pruned_through_id,
            gap_detected: false,
            has_more,
            events,
        })
    }

    /// Flush active segment and persist `meta.json` cleanly on graceful shutdown.
    pub fn flush_and_sync(&self) {
        {
            let mut w = self.writer.lock();
            let _ = w.writer.flush();
            let _ = w.writer.get_ref().sync_data();
        }
        let _ = self.persist_meta_snapshot();
    }

    fn persist_meta_snapshot(&self) -> Result<()> {
        let _persist_guard = self.meta_persist_lock.lock();
        let meta = {
            let st = self.state.read();
            BinlogMetaFile {
                db_uuid: st.db_uuid.clone(),
                pruned_through_id: st.pruned_through_id,
                latest_event_id: st.latest_event_id,
                next_seg_id: st.next_seg_id,
                segments: st.segments.clone(),
            }
        };
        let bytes = serde_json::to_vec(&meta)
            .map_err(|e| RustSqlError::Internal(format!("serialize CDC meta failed: {e}")))?;
        let tmp_path = self.dir.join("meta.json.tmp");
        let final_path = self.dir.join("meta.json");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    }

    fn rollback_writer_files(
        dir: &Path,
        w: &mut ActiveWriter,
        pre_seg_id: u64,
        pre_file_len: u64,
        created_seg_ids: &[u64],
    ) {
        let _ = w.writer.flush();
        if w.seg_id != pre_seg_id
            && let Ok(reopened) = open_active_writer(dir, pre_seg_id, pre_file_len)
        {
            w.seg_id = reopened.seg_id;
            w.writer = reopened.writer;
            w.file_pos = reopened.file_pos;
        }
        for &sid in created_seg_ids {
            if sid != w.seg_id {
                let _ = fs::remove_file(segment_path(dir, sid));
            }
        }
        if w.seg_id == pre_seg_id {
            let f = w.writer.get_mut();
            let _ = f.set_len(pre_file_len);
            let _ = f.seek(SeekFrom::Start(pre_file_len));
            w.file_pos = pre_file_len;
        }
    }
}

fn infer_db_name(cdc_dir: &Path) -> String {
    cdc_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

fn generate_db_uuid() -> String {
    format!(
        "rs-{:016x}{:016x}",
        rand::rng().random::<u64>(),
        rand::rng().random::<u64>()
    )
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("seg_{seg_id:016}.rlog"))
}

fn compressed_segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("seg_{seg_id:016}.rlog.zst"))
}

fn temp_compressed_segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("seg_{seg_id:016}.rlog.zst.tmp"))
}

fn segment_file_path(dir: &Path, seg_id: u64, compressed: bool) -> PathBuf {
    if compressed {
        compressed_segment_path(dir, seg_id)
    } else {
        segment_path(dir, seg_id)
    }
}

fn cleanup_temp_zst_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.starts_with("seg_")
            && s.ends_with(".rlog.zst.tmp")
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Lists all segments present on disk grouped by `seg_id` as `(seg_id, has_rlog, has_zst)`.
fn list_segment_files(dir: &Path) -> Result<Vec<(u64, bool, bool)>> {
    let mut map: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(mid) = s.strip_prefix("seg_").and_then(|x| x.strip_suffix(".rlog"))
            && let Ok(id) = mid.parse::<u64>()
        {
            map.entry(id).or_insert((false, false)).0 = true;
        } else if let Some(mid) = s
            .strip_prefix("seg_")
            .and_then(|x| x.strip_suffix(".rlog.zst"))
            && let Ok(id) = mid.parse::<u64>()
        {
            map.entry(id).or_insert((false, false)).1 = true;
        }
    }
    Ok(map.into_iter().map(|(id, (r, z))| (id, r, z)).collect())
}

/// Reads an 8-byte frame header, returning `Ok(false)` on clean EOF at a frame boundary
/// and `Err(UnexpectedEof)` if a truncated partial header is encountered.
fn read_frame_hdr_or_eof(
    reader: &mut impl Read,
    hdr: &mut [u8; FRAME_HDR_LEN],
) -> io::Result<bool> {
    let mut filled = 0usize;
    while filled < FRAME_HDR_LEN {
        match reader.read(&mut hdr[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated CDC frame header",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

type CompressedSegmentOutput = (u64, Vec<(u64, u64)>);

/// Compresses an uncompressed sealed `.rlog` segment into seekable concatenated zstd frames,
/// one independent zstd frame per `block_events` events, returning `(zst_bytes, sparse_index)`.
fn compress_segment_to_zst(
    rlog_path: &Path,
    tmp_zst_path: &Path,
    valid_bytes: u64,
    level: i32,
    block_events: u64,
) -> Result<Option<CompressedSegmentOutput>> {
    let src = File::open(rlog_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, src);
    reader.seek(SeekFrom::Start(SEGMENT_MAGIC.len() as u64))?;

    let dst = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(tmp_zst_path)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, dst);
    let mut compressor = zstd::bulk::Compressor::new(level)
        .map_err(|e| RustSqlError::Internal(format!("zstd compressor init failed: {e}")))?;

    let mut pos = SEGMENT_MAGIC.len() as u64;
    let mut hdr = [0u8; FRAME_HDR_LEN];
    let mut body = Vec::with_capacity(1024);
    let mut raw_block = Vec::with_capacity(256 * 1024);
    let mut sparse_index: Vec<(u64, u64)> = Vec::new();
    let mut zst_pos = 0u64;
    let mut block_first_ev = 0u64;
    let mut block_count = 0u64;
    let mut total_events = 0u64;

    let flush_block = |compressor: &mut zstd::bulk::Compressor<'_>,
                       raw_block: &mut Vec<u8>,
                       writer: &mut BufWriter<File>,
                       sparse_index: &mut Vec<(u64, u64)>,
                       zst_pos: &mut u64,
                       first_ev: u64|
     -> Result<()> {
        if raw_block.is_empty() {
            return Ok(());
        }
        let compressed = compressor
            .compress(raw_block)
            .map_err(|e| RustSqlError::Internal(format!("zstd compress CDC block failed: {e}")))?;
        sparse_index.push((first_ev, *zst_pos));
        writer.write_all(&compressed)?;
        *zst_pos += compressed.len() as u64;
        raw_block.clear();
        Ok(())
    };

    while pos + (FRAME_HDR_LEN as u64) <= valid_bytes {
        reader.read_exact(&mut hdr)?;
        let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let next_pos = pos + FRAME_HDR_LEN as u64 + body_len as u64;
        if next_pos > valid_bytes || body_len < COMMIT_PREFIX_LEN + 19 {
            break;
        }
        body.resize(body_len, 0);
        reader.read_exact(&mut body)?;
        pos = next_pos;

        let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        if block_count == 0 {
            block_first_ev = ev_id;
        }
        raw_block.extend_from_slice(&hdr);
        raw_block.extend_from_slice(&body);
        block_count += 1;
        total_events += 1;

        const MAX_ZSTD_BLOCK_BYTES: usize = 4 * 1024 * 1024;
        if block_count >= block_events || raw_block.len() >= MAX_ZSTD_BLOCK_BYTES {
            flush_block(
                &mut compressor,
                &mut raw_block,
                &mut writer,
                &mut sparse_index,
                &mut zst_pos,
                block_first_ev,
            )?;
            block_count = 0;
        }
    }

    if total_events == 0 {
        return Ok(None);
    }

    flush_block(
        &mut compressor,
        &mut raw_block,
        &mut writer,
        &mut sparse_index,
        &mut zst_pos,
        block_first_ev,
    )?;
    writer.flush()?;
    writer.get_ref().sync_data()?;
    Ok(Some((zst_pos, sparse_index)))
}

fn create_empty_segment(dir: &Path, seg_id: u64) -> Result<()> {
    let path = segment_path(dir, seg_id);
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)?;
    f.write_all(SEGMENT_MAGIC)?;
    f.sync_data()?;
    Ok(())
}

fn open_active_writer(dir: &Path, seg_id: u64, offset: u64) -> Result<ActiveWriter> {
    let path = segment_path(dir, seg_id);
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)?;
    let len = f.metadata()?.len();
    if len < SEGMENT_MAGIC.len() as u64 {
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(SEGMENT_MAGIC)?;
    }
    let pos = offset.max(SEGMENT_MAGIC.len() as u64);
    f.seek(SeekFrom::Start(pos))?;
    Ok(ActiveWriter {
        seg_id,
        writer: BufWriter::with_capacity(64 * 1024, f),
        file_pos: pos,
        in_flight_start_seg_id: None,
        commits_since_meta_sync: 0,
        last_meta_sync: Instant::now(),
    })
}

/// Scan a segment file during crash recovery, validating CRC32 and discarding any trailing
/// partial frames or uncommitted frames (`committed_seq > db_max_committed_seq`).
fn recover_segment(
    path: &Path,
    seg_id: u64,
    db_max_committed_seq: u64,
) -> Result<(SegmentMeta, bool)> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = f.metadata()?.len();
    let mut meta = SegmentMeta::new_empty(seg_id);

    if file_len < SEGMENT_MAGIC.len() as u64 {
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(SEGMENT_MAGIC)?;
        return Ok((meta, false));
    }

    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)?;
    if &magic != SEGMENT_MAGIC {
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(SEGMENT_MAGIC)?;
        return Ok((meta, false));
    }

    let mut reader = BufReader::with_capacity(64 * 1024, f.try_clone()?);
    reader.seek(SeekFrom::Start(SEGMENT_MAGIC.len() as u64))?;
    let mut valid_pos = SEGMENT_MAGIC.len() as u64;
    let mut hdr = [0u8; FRAME_HDR_LEN];
    let mut body = Vec::with_capacity(1024);
    let mut hit_uncommitted = false;

    while valid_pos + (FRAME_HDR_LEN as u64) <= file_len {
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let frame_end = valid_pos + FRAME_HDR_LEN as u64 + body_len as u64;
        if frame_end > file_len || !(COMMIT_PREFIX_LEN + 19..=MAX_CDC_FRAME_BYTES).contains(&body_len) {
            break;
        }
        body.resize(body_len, 0);
        if reader.read_exact(&mut body).is_err() {
            break;
        }
        if crc32_ieee(&body) != expected_crc {
            break;
        }
        let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let cseq = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let ts_ms = i64::from_le_bytes(body[16..24].try_into().unwrap());
        if cseq > db_max_committed_seq {
            hit_uncommitted = true;
            break;
        }
        if meta.event_count == 0 {
            meta.first_event_id = ev_id;
            meta.min_ts_ms = ts_ms;
            meta.max_ts_ms = ts_ms;
        } else {
            meta.min_ts_ms = meta.min_ts_ms.min(ts_ms);
            meta.max_ts_ms = meta.max_ts_ms.max(ts_ms);
        }
        if meta.event_count.is_multiple_of(SPARSE_INDEX_STRIDE) {
            meta.sparse_index.push((ev_id, valid_pos));
        }
        meta.last_event_id = ev_id;
        meta.last_committed_seq = cseq;
        meta.event_count += 1;
        if let Ok(tbl) = staged_payload_table(&body[COMMIT_PREFIX_LEN..]) {
            meta.record_table(&tbl.to_ascii_lowercase());
        }
        valid_pos = frame_end;
    }

    if valid_pos < file_len {
        f.set_len(valid_pos)?;
        let _ = f.sync_data();
    }
    meta.valid_bytes = valid_pos;
    meta.disk_bytes = valid_pos;
    Ok((meta, hit_uncommitted))
}

/// Fallback recovery for a compressed `.rlog.zst` segment when `meta.json` is missing/corrupt
/// or `committed_seq` was rolled back. Re-writes a clean compressed segment if truncation is needed.
fn recover_compressed_segment(
    path: &Path,
    seg_id: u64,
    db_max_committed_seq: u64,
) -> Result<(SegmentMeta, bool)> {
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut meta = SegmentMeta::new_empty(seg_id);
    meta.sealed = true;
    meta.compressed = true;
    meta.disk_bytes = file_len;

    if file_len == 0 {
        return Ok((meta, false));
    }

    let f = File::open(path)?;
    let mut decoder = match zstd::stream::read::Decoder::new(BufReader::with_capacity(64 * 1024, f))
    {
        Ok(d) => d,
        Err(_) => return Ok((meta, false)),
    };

    let mut hdr = [0u8; FRAME_HDR_LEN];
    let mut body = Vec::with_capacity(1024);
    let mut valid_raw_bytes = SEGMENT_MAGIC.len() as u64;
    let mut hit_uncommitted = false;
    let mut hit_corrupt_tail = false;
    let mut valid_frames: Vec<(u64, Vec<u8>)> = Vec::new();

    loop {
        match read_frame_hdr_or_eof(&mut decoder, &mut hdr) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                hit_corrupt_tail = true;
                break;
            }
        }
        let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if !(COMMIT_PREFIX_LEN + 19..=MAX_CDC_FRAME_BYTES).contains(&body_len) {
            hit_corrupt_tail = true;
            break;
        }
        body.resize(body_len, 0);
        if decoder.read_exact(&mut body).is_err() {
            hit_corrupt_tail = true;
            break;
        }
        if crc32_ieee(&body) != expected_crc {
            hit_corrupt_tail = true;
            break;
        }
        let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let cseq = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let ts_ms = i64::from_le_bytes(body[16..24].try_into().unwrap());
        if cseq > db_max_committed_seq {
            hit_uncommitted = true;
            break;
        }
        if meta.event_count == 0 {
            meta.first_event_id = ev_id;
            meta.min_ts_ms = ts_ms;
            meta.max_ts_ms = ts_ms;
            meta.sparse_index.push((ev_id, 0));
        } else {
            meta.min_ts_ms = meta.min_ts_ms.min(ts_ms);
            meta.max_ts_ms = meta.max_ts_ms.max(ts_ms);
        }
        meta.last_event_id = ev_id;
        meta.last_committed_seq = cseq;
        meta.event_count += 1;
        valid_raw_bytes += FRAME_HDR_LEN as u64 + body_len as u64;
        if let Ok(tbl) = staged_payload_table(&body[COMMIT_PREFIX_LEN..]) {
            meta.record_table(&tbl.to_ascii_lowercase());
        }
        let mut frame = Vec::with_capacity(FRAME_HDR_LEN + body_len);
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(&body);
        valid_frames.push((ev_id, frame));
    }

    meta.valid_bytes = valid_raw_bytes;
    if (hit_uncommitted || hit_corrupt_tail) && meta.event_count > 0 {
        // Rewrite only the validated prefix into a clean seekable `.rlog.zst` so no uncommitted
        // or corrupt bytes remain on disk.
        let tmp = path.with_extension("zst.tmp");
        let dst = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, dst);
        let mut compressor = zstd::bulk::Compressor::new(3)
            .map_err(|e| RustSqlError::Internal(format!("zstd compressor init failed: {e}")))?;
        let mut raw_block = Vec::with_capacity(256 * 1024);
        let mut new_sparse = Vec::new();
        let mut zst_pos = 0u64;
        let mut block_first_ev = 0u64;
        let mut block_count = 0u64;

        for (ev_id, frame) in &valid_frames {
            if block_count == 0 {
                block_first_ev = *ev_id;
            }
            raw_block.extend_from_slice(frame);
            block_count += 1;
            if block_count >= SPARSE_INDEX_STRIDE {
                let comp = compressor.compress(&raw_block).map_err(|e| {
                    RustSqlError::Internal(format!("zstd recover compress failed: {e}"))
                })?;
                new_sparse.push((block_first_ev, zst_pos));
                writer.write_all(&comp)?;
                zst_pos += comp.len() as u64;
                raw_block.clear();
                block_count = 0;
            }
        }
        if !raw_block.is_empty() {
            let comp = compressor.compress(&raw_block).map_err(|e| {
                RustSqlError::Internal(format!("zstd recover compress failed: {e}"))
            })?;
            new_sparse.push((block_first_ev, zst_pos));
            writer.write_all(&comp)?;
            zst_pos += comp.len() as u64;
        }
        writer.flush()?;
        writer.get_ref().sync_data()?;
        drop(writer);
        fs::rename(&tmp, path)?;
        meta.disk_bytes = zst_pos;
        meta.sparse_index = new_sparse;
    }

    Ok((meta, hit_uncommitted))
}

fn find_time_cutoff_in_segment(path: &Path, valid_bytes: u64, cutoff_ts: i64) -> Result<u64> {
    let f = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    reader.seek(SeekFrom::Start(SEGMENT_MAGIC.len() as u64))?;
    let mut pos = SEGMENT_MAGIC.len() as u64;
    let mut hdr = [0u8; FRAME_HDR_LEN];
    let mut prefix = [0u8; COMMIT_PREFIX_LEN];
    let mut max_expired_id = 0u64;

    while pos + (FRAME_HDR_LEN as u64) <= valid_bytes {
        reader.read_exact(&mut hdr)?;
        let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as u64;
        let next_pos = pos + FRAME_HDR_LEN as u64 + body_len;
        if next_pos > valid_bytes || body_len < COMMIT_PREFIX_LEN as u64 {
            break;
        }
        reader.read_exact(&mut prefix)?;
        let ev_id = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
        let ts_ms = i64::from_le_bytes(prefix[16..24].try_into().unwrap());
        if ts_ms < cutoff_ts {
            max_expired_id = max_expired_id.max(ev_id);
        } else {
            break;
        }
        let skip = body_len - COMMIT_PREFIX_LEN as u64;
        if skip > 0 {
            reader.seek(SeekFrom::Current(skip as i64))?;
        }
        pos = next_pos;
    }
    Ok(max_expired_id)
}

fn find_time_cutoff_in_compressed_segment(path: &Path, cutoff_ts: i64) -> Result<u64> {
    let f = File::open(path)?;
    let mut decoder = zstd::stream::read::Decoder::new(BufReader::with_capacity(64 * 1024, f))?;
    let mut hdr = [0u8; FRAME_HDR_LEN];
    let mut prefix = [0u8; COMMIT_PREFIX_LEN];
    let mut max_expired_id = 0u64;

    while read_frame_hdr_or_eof(&mut decoder, &mut hdr)? {
        let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as u64;
        if body_len < COMMIT_PREFIX_LEN as u64 {
            break;
        }
        decoder.read_exact(&mut prefix)?;
        let ev_id = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
        let ts_ms = i64::from_le_bytes(prefix[16..24].try_into().unwrap());
        if ts_ms < cutoff_ts {
            max_expired_id = max_expired_id.max(ev_id);
        } else {
            break;
        }
        let skip = body_len - COMMIT_PREFIX_LEN as u64;
        if skip > 0 {
            io::copy(&mut (&mut decoder).take(skip), &mut io::sink())?;
        }
    }
    Ok(max_expired_id)
}
