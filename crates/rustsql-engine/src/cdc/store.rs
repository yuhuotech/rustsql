use super::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_MAX_SEGMENT_EVENTS, MAX_CDC_FETCH_LIMIT, SEGMENT_MAGIC,
    TxCdcStage, crc32_ieee, crc32_update, decode_committed_frame, staged_payload_table,
};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use rustsql_common::{CdcBatch, CdcEvent, CdcStatus, Result, RustSqlError};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SPARSE_INDEX_STRIDE: u64 = 2_048;
const META_SYNC_COMMITS: u64 = 256;
const META_SYNC_INTERVAL: Duration = Duration::from_secs(2);
const FRAME_HDR_LEN: usize = 8; // [body_len: u32 LE][crc32: u32 LE]
const COMMIT_PREFIX_LEN: usize = 24; // [event_id: u64 LE][committed_seq: u64 LE][ts_ms: i64 LE]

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
    tables: Vec<String>,
    /// Sparse `(event_id, file_byte_offset)` entries sampled every `SPARSE_INDEX_STRIDE` events.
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
            tables: Vec::new(),
            sparse_index: Vec::new(),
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
        let mut off = SEGMENT_MAGIC.len() as u64;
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
/// - **O(1) pruning & instant disk reclamation**: unlinks sealed segment files via `fs::remove_file`.
/// - **2PC crash safety**: CRC32-protected frames + `committed_seq <= db_max_committed_seq` recovery.
pub struct CdcBinlog {
    dir: PathBuf,
    max_segment_bytes: u64,
    max_segment_events: u64,
    state: RwLock<BinlogState>,
    writer: Mutex<ActiveWriter>,
}

impl CdcBinlog {
    pub fn open(cdc_dir: PathBuf, db_max_committed_seq: u64) -> Result<Self> {
        Self::open_with_limits(
            cdc_dir,
            db_max_committed_seq,
            DEFAULT_MAX_SEGMENT_BYTES,
            DEFAULT_MAX_SEGMENT_EVENTS,
        )
    }

    pub fn open_with_limits(
        cdc_dir: PathBuf,
        db_max_committed_seq: u64,
        max_segment_bytes: u64,
        max_segment_events: u64,
    ) -> Result<Self> {
        fs::create_dir_all(&cdc_dir)?;
        // Clean up any temp files from a prior crash
        let _ = fs::remove_file(cdc_dir.join(".tx_stage.tmp"));
        let _ = fs::remove_file(cdc_dir.join(".tx_stage.splice.tmp"));
        let _ = fs::remove_file(cdc_dir.join("meta.json.tmp"));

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

        let disk_seg_ids = list_segment_ids(&cdc_dir)?;
        let mut segments: Vec<SegmentMeta> = Vec::new();
        let mut truncate_after = false;

        for seg_id in disk_seg_ids {
            let path = segment_path(&cdc_dir, seg_id);
            if truncate_after {
                let _ = fs::remove_file(&path);
                continue;
            }
            let file_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if let Some(tm) = trusted_map.get(&seg_id)
                && tm.sealed
                && tm.valid_bytes == file_len
                && tm.last_committed_seq <= db_max_committed_seq
            {
                segments.push(tm.clone());
                continue;
            }
            let (seg_meta, hit_uncommitted) =
                recover_segment(&path, seg_id, db_max_committed_seq)?;
            if hit_uncommitted {
                truncate_after = true;
            }
            if seg_meta.event_count > 0 || segments.is_empty() {
                segments.push(seg_meta);
            } else {
                let _ = fs::remove_file(&path);
            }
        }

        // Remove any fully-pruned sealed segments left behind if crash happened mid-prune
        segments.retain(|s| {
            if s.sealed && s.last_event_id > 0 && s.last_event_id <= pruned_through_id {
                let _ = fs::remove_file(segment_path(&cdc_dir, s.seg_id));
                false
            } else {
                true
            }
        });

        let mut next_seg_id = loaded_meta
            .as_ref()
            .map_or(1, |m| m.next_seg_id)
            .max(segments.last().map_or(1, |s| s.seg_id + 1));

        // Ensure there is always an open active (unsealed) segment at the tail
        if segments.last().is_none_or(|s| s.sealed) {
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
            dir: cdc_dir,
            max_segment_bytes: max_segment_bytes.max(1024),
            max_segment_events: max_segment_events.max(1),
            state: RwLock::new(BinlogState {
                db_uuid,
                pruned_through_id,
                latest_event_id,
                next_seg_id,
                segments,
            }),
            writer: Mutex::new(active_writer),
        };
        binlog.persist_meta_snapshot()?;
        Ok(binlog)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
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
            // Rotate segment when current active segment already has events and exceeds limit
            let frame_bytes = (FRAME_HDR_LEN + COMMIT_PREFIX_LEN + payload.len()) as u64;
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

    /// O(1) whole-segment pruning by retention window (`retention_secs`) and event count cap
    /// (`max_events`). Never touches SQLite `main.db` and immediately reclaims disk space via
    /// `fs::remove_file`.
    pub fn prune(&self, retention_secs: u64, max_events: u64, now_ms: i64) -> Result<u64> {
        let mut w = self.writer.lock();
        let (old_pruned, latest_event_id, seg_snapshot) = {
            let st = self.state.read();
            (st.pruned_through_id, st.latest_event_id, st.segments.clone())
        };
        if latest_event_id == 0 || latest_event_id <= old_pruned {
            return Ok(0);
        }

        // 1. Time-based cutoff: skip whole segments within retention, whole-expire older ones,
        //    and scan at most ONE straddling boundary segment.
        let cutoff_ts = now_ms.saturating_sub((retention_secs as i64).saturating_mul(1000));
        let mut time_cutoff = 0u64;
        for seg in &seg_snapshot {
            if seg.event_count == 0 || seg.last_event_id <= old_pruned {
                continue;
            }
            if seg.max_ts_ms < cutoff_ts {
                time_cutoff = time_cutoff.max(seg.last_event_id);
            } else if seg.min_ts_ms < cutoff_ts {
                let path = segment_path(&self.dir, seg.seg_id);
                if let Ok(boundary_id) =
                    find_time_cutoff_in_segment(&path, seg.valid_bytes, cutoff_ts)
                {
                    time_cutoff = time_cutoff.max(boundary_id);
                }
                break;
            } else {
                break;
            }
        }

        // 2. Count-based cutoff: exact O(1) integer subtraction (event_ids are strictly contiguous).
        let live_count = latest_event_id.saturating_sub(old_pruned);
        let count_cutoff = if max_events > 0 && live_count > max_events {
            latest_event_id.saturating_sub(max_events)
        } else {
            0
        };

        let target_cutoff = time_cutoff.max(count_cutoff);
        if target_cutoff <= old_pruned {
            return Ok(0);
        }
        let new_pruned = target_cutoff.min(latest_event_id);
        let newly_pruned = new_pruned.saturating_sub(old_pruned);

        // 3. Advance pruned_through_id and unlink every fully-pruned segment file.
        let in_flight_floor = w.in_flight_start_seg_id;
        let mut to_unlink: Vec<PathBuf> = Vec::new();
        let mut rotate_active_empty = false;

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
                    to_unlink.push(segment_path(&self.dir, seg.seg_id));
                    false
                } else {
                    true
                }
            });

            // If ALL events in the active segment are now pruned and no 2PC append is in flight,
            // unlink & recreate a fresh empty segment so 100% of disk space is reclaimed immediately.
            if in_flight_floor.is_none()
                && let Some(active) = st.segments.last()
                && active.event_count > 0
                && active.last_event_id <= cur_pruned
            {
                rotate_active_empty = true;
            }

            if rotate_active_empty {
                let old_active_id = st.segments.pop().unwrap().seg_id;
                let fresh_seg_id = st.next_seg_id;
                st.next_seg_id += 1;
                create_empty_segment(&self.dir, fresh_seg_id)?;
                let new_w =
                    open_active_writer(&self.dir, fresh_seg_id, SEGMENT_MAGIC.len() as u64)?;
                w.seg_id = new_w.seg_id;
                w.writer = new_w.writer;
                w.file_pos = new_w.file_pos;
                st.segments.push(SegmentMeta::new_empty(fresh_seg_id));
                to_unlink.push(segment_path(&self.dir, old_active_id));
            }
        }

        for path in to_unlink {
            let _ = fs::remove_file(path);
        }
        drop(w);
        self.persist_meta_snapshot()?;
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

    /// Stream committed CDC events strictly after `after_event_id` with O(1) table-set segment
    /// skipping and sparse-index seeking. Never holds locks during disk I/O and never touches SQLite.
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

        let mut events: Vec<CdcEvent> = Vec::with_capacity(eff_limit.min(1024));
        let mut has_more = false;
        let mut hdr = [0u8; FRAME_HDR_LEN];
        let mut body = Vec::with_capacity(1024);

        'segs: for seg in candidates {
            let path = segment_path(&self.dir, seg.seg_id);
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Concurrent prune unlinked this segment right before open: check gap cleanly.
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
                    continue;
                }
                Err(e) => return Err(e.into()),
            };

            let start_off = seg.seek_offset_for(after_event_id.saturating_add(1));
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            reader.seek(SeekFrom::Start(start_off))?;
            let mut pos = start_off;

            while pos + (FRAME_HDR_LEN as u64) <= seg.valid_bytes {
                reader.read_exact(&mut hdr)?;
                let body_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let expected_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                let next_pos = pos + FRAME_HDR_LEN as u64 + body_len as u64;
                if next_pos > seg.valid_bytes || body_len < COMMIT_PREFIX_LEN + 19 {
                    break;
                }
                body.resize(body_len, 0);
                reader.read_exact(&mut body)?;
                pos = next_pos;

                let ev_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
                if ev_id <= after_event_id {
                    continue;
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
                if events.len() >= eff_limit {
                    has_more = true;
                    break 'segs;
                }
                events.push(decode_committed_frame(&body)?);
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
        if w.seg_id != pre_seg_id {
            if let Ok(reopened) = open_active_writer(dir, pre_seg_id, pre_file_len) {
                w.seg_id = reopened.seg_id;
                w.writer = reopened.writer;
                w.file_pos = reopened.file_pos;
            }
            for &sid in created_seg_ids {
                let _ = fs::remove_file(segment_path(dir, sid));
            }
        }
        let f = w.writer.get_mut();
        let _ = f.set_len(pre_file_len);
        let _ = f.seek(SeekFrom::Start(pre_file_len));
        w.file_pos = pre_file_len;
    }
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

fn list_segment_ids(dir: &Path) -> Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(mid) = s.strip_prefix("seg_").and_then(|x| x.strip_suffix(".rlog"))
            && let Ok(id) = mid.parse::<u64>()
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    Ok(ids)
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
        if frame_end > file_len || body_len < COMMIT_PREFIX_LEN + 19 {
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
        }
        let skip = body_len - COMMIT_PREFIX_LEN as u64;
        if skip > 0 {
            reader.seek(SeekFrom::Current(skip as i64))?;
        }
        pos = next_pos;
    }
    Ok(max_expired_id)
}
