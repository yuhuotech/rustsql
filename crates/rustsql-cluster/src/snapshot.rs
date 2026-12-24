use crate::types::TypeConfig;
use openraft::type_config::alias::SnapshotMetaOf;
use parking_lot::Mutex;
use rustsql_engine::reader_pool::TempDumpFile;
use rustsql_engine::security::SecuritySnapshotDump;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SNAPSHOT_MAGIC: &[u8; 8] = b"RSSNAP01";
const MAX_SNAPSHOT_DB_COUNT: u32 = 10_000;

struct SnapshotEntryState {
    active_handles: usize,
    retired: bool,
}

/// Tracks managed snapshot files in `.cluster/snapshots/` so retired snapshots are
/// unlinked immediately once no outgoing replication stream or handle references them.
#[derive(Default)]
pub struct SnapshotRegistry {
    state: Mutex<HashMap<PathBuf, SnapshotEntryState>>,
}

impl SnapshotRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_current(self: &Arc<Self>, path: &Path) {
        let mut guard = self.state.lock();
        let entry = guard
            .entry(path.to_path_buf())
            .or_insert(SnapshotEntryState {
                active_handles: 0,
                retired: false,
            });
        entry.retired = false;
    }

    pub fn acquire_handle(self: &Arc<Self>, path: PathBuf) -> SnapshotFileHandle {
        {
            let mut guard = self.state.lock();
            let entry = guard.entry(path.clone()).or_insert(SnapshotEntryState {
                active_handles: 0,
                retired: false,
            });
            entry.active_handles += 1;
        }
        SnapshotFileHandle {
            path: path.clone(),
            _lease: Some(Arc::new(SnapshotLease {
                path,
                registry: Arc::clone(self),
            })),
        }
    }

    /// Mark `path` as retired; delete immediately if no live handles exist, otherwise
    /// the last `SnapshotLease::drop` will unlink it.
    pub fn retire(self: &Arc<Self>, path: PathBuf) {
        let delete_now = {
            let mut guard = self.state.lock();
            match guard.get_mut(&path) {
                Some(entry) if entry.active_handles > 0 => {
                    entry.retired = true;
                    false
                }
                _ => {
                    guard.remove(&path);
                    true
                }
            }
        };
        if delete_now {
            let _ = std::fs::remove_file(&path);
        }
    }

    fn release_handle(&self, path: &Path) {
        let delete_now = {
            let mut guard = self.state.lock();
            if let Some(entry) = guard.get_mut(path) {
                entry.active_handles = entry.active_handles.saturating_sub(1);
                if entry.active_handles == 0 && entry.retired {
                    guard.remove(path);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if delete_now {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct SnapshotLease {
    path: PathBuf,
    registry: Arc<SnapshotRegistry>,
}

impl std::fmt::Debug for SnapshotLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotLease")
            .field("path", &self.path)
            .finish()
    }
}

impl Drop for SnapshotLease {
    fn drop(&mut self) {
        self.registry.release_handle(&self.path);
    }
}

/// Opaque snapshot file handle passed between `RaftStateMachine`, `RaftSnapshotBuilder`,
/// and `RaftNetworkV2::full_snapshot`.
#[derive(Debug, Clone)]
pub struct SnapshotFileHandle {
    pub path: PathBuf,
    _lease: Option<Arc<SnapshotLease>>,
}

impl SnapshotFileHandle {
    pub fn new(path: PathBuf) -> Self {
        Self { path, _lease: None }
    }
}

/// Remove any stale temp files, extraction dirs, or unreferenced `.rssnap` archives in `snapshots_dir` at startup.
pub fn cleanup_orphan_snapshots(snapshots_dir: &Path, keep_file_name: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(snapshots_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if name.starts_with("rs_snap_extract_") {
                let _ = std::fs::remove_dir_all(&path);
            }
            continue;
        }
        if !path.is_file() {
            continue;
        }
        if keep_file_name.is_some_and(|k| k == name) {
            continue;
        }
        if name.ends_with(".tmp") || (name.starts_with("snap_") && name.ends_with(".rssnap")) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotArchiveHeader {
    meta: SnapshotMetaOf<TypeConfig>,
    db_names: Vec<String>,
    #[serde(default)]
    has_security_db: bool,
}

struct TempPathGuard(Option<PathBuf>);
impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    fn path(&self) -> &Path {
        self.0.as_deref().expect("temp path present")
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Pack consistent SQLite database dump tempfiles (plus optional `.security/security.db` dump)
/// into a single zstd-compressed, SHA-256 checksummed snapshot file atomically placed at `dest_path`.
pub fn pack_databases_snapshot(
    meta: &SnapshotMetaOf<TypeConfig>,
    dumps: Vec<(String, TempDumpFile)>,
    security_dump: Option<SecuritySnapshotDump>,
    dest_path: &Path,
) -> io::Result<()> {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let db_names: Vec<String> = dumps.iter().map(|(n, _)| n.clone()).collect();
    let header = SnapshotArchiveHeader {
        meta: meta.clone(),
        db_names,
        has_security_db: security_dump.is_some(),
    };
    let header_json = serde_json::to_vec(&header).map_err(io::Error::other)?;

    // Build zstd-compressed payload into an auto-cleaned temp file while computing SHA-256.
    let tmp_compressed = tempfile::Builder::new()
        .prefix("rs_snap_zst_")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    let tmp_compressed_path = tmp_compressed.path().to_path_buf();
    let compressed_hash = {
        let raw_out = tmp_compressed.reopen()?;
        let mut encoder = zstd::Encoder::new(raw_out, 3)?;

        encoder.write_all(&(header_json.len() as u32).to_be_bytes())?;
        encoder.write_all(&header_json)?;
        encoder.write_all(&(dumps.len() as u32).to_be_bytes())?;

        let mut buf = vec![0u8; 64 * 1024];
        for (name, dump) in &dumps {
            let name_bytes = name.as_bytes();
            encoder.write_all(&(name_bytes.len() as u32).to_be_bytes())?;
            encoder.write_all(name_bytes)?;

            let mut src = File::open(dump.path())?;
            let file_len = src.metadata()?.len();
            encoder.write_all(&file_len.to_be_bytes())?;

            let mut remaining = file_len;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = src.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("truncated dump file for database '{name}'"),
                    ));
                }
                encoder.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
        }
        if let Some(ref sec_dump) = security_dump {
            let mut src = File::open(sec_dump.path())?;
            let file_len = src.metadata()?.len();
            encoder.write_all(&file_len.to_be_bytes())?;
            let mut remaining = file_len;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = src.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated security.db dump file",
                    ));
                }
                encoder.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
        }
        let mut out_file = encoder.finish()?;
        out_file.flush()?;
        drop(out_file);

        // Compute SHA-256 of the compressed payload
        let mut hasher = Sha256::new();
        let mut f = File::open(&tmp_compressed_path)?;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        digest
    };

    // Assemble final file: [MAGIC 8B][SHA256 32B][COMPRESSED_PAYLOAD] and rename atomically
    let tmp_final_file = tempfile::Builder::new()
        .prefix("rs_snap_final_")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    let (mut out, tmp_final_path) = tmp_final_file
        .keep()
        .map_err(|e| e.error)?;
    let mut final_guard = TempPathGuard::new(tmp_final_path);
    out.write_all(SNAPSHOT_MAGIC)?;
    out.write_all(&compressed_hash)?;
    let mut src = File::open(&tmp_compressed_path)?;
    io::copy(&mut src, &mut out)?;
    out.sync_all()?;
    drop(out);
    drop(src);
    drop(tmp_compressed);

    std::fs::rename(final_guard.path(), dest_path)?;
    final_guard.disarm();
    Ok(())
}

/// Result of unpacking and verifying a snapshot archive.
pub struct UnpackedSnapshot {
    pub meta: SnapshotMetaOf<TypeConfig>,
    pub databases: Vec<(String, PathBuf)>,
    pub security_db: Option<PathBuf>,
}

/// Verify magic & SHA-256 integrity of a snapshot file and extract every database `main.db`
/// (and optional `.security/security.db`) into `extract_dir`.
pub fn unpack_and_verify_snapshot(
    snapshot_path: &Path,
    extract_dir: &Path,
) -> io::Result<UnpackedSnapshot> {
    std::fs::create_dir_all(extract_dir)?;

    // Pass 1: Verify magic & SHA-256 over the compressed payload before trusting any bytes
    {
        let mut f = File::open(snapshot_path)?;
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic)?;
        if &magic != SNAPSHOT_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid RustSQL snapshot magic header",
            ));
        }
        let mut expected_hash = [0u8; 32];
        f.read_exact(&mut expected_hash)?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual_hash: [u8; 32] = hasher.finalize().into();
        if actual_hash != expected_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot SHA-256 checksum mismatch (corrupted or truncated transfer)",
            ));
        }
    }

    // Pass 2: Stream-decode zstd archive into extracted per-db files
    let mut f = File::open(snapshot_path)?;
    let mut skip = [0u8; 40];
    f.read_exact(&mut skip)?;

    let mut decoder = zstd::Decoder::new(f)?;
    let header_len = read_u32_be(&mut decoder)? as usize;
    if header_len == 0 || header_len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid snapshot header length {header_len}"),
        ));
    }
    let mut header_bytes = vec![0u8; header_len];
    decoder.read_exact(&mut header_bytes)?;
    let header: SnapshotArchiveHeader =
        serde_json::from_slice(&header_bytes).map_err(io::Error::other)?;

    let db_count = read_u32_be(&mut decoder)?;
    if db_count > MAX_SNAPSHOT_DB_COUNT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot db_count {db_count} exceeds limit"),
        ));
    }

    if header.db_names.len() != db_count as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot header db_names count ({}) does not match db_count ({db_count})",
                header.db_names.len()
            ),
        ));
    }

    let mut seen_dbs = HashSet::with_capacity(db_count as usize);
    let mut extracted = Vec::with_capacity(db_count as usize);
    let mut buf = vec![0u8; 64 * 1024];
    for _ in 0..db_count {
        let name_len = read_u32_be(&mut decoder)? as usize;
        if name_len == 0 || name_len > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid database name length in snapshot",
            ));
        }
        let mut name_bytes = vec![0u8; name_len];
        decoder.read_exact(&mut name_bytes)?;
        let raw_name = String::from_utf8(name_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let name = rustsql_engine::manager::sanitize_db_name(&raw_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !seen_dbs.insert(name.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate database '{name}' in snapshot archive"),
            ));
        }

        let db_len = read_u64_be(&mut decoder)?;
        let out_path = extract_dir.join(format!("{name}.db"));
        let mut out_file = File::create(&out_path)?;
        let mut remaining = db_len;
        while remaining > 0 {
            let to_read = remaining.min(buf.len() as u64) as usize;
            decoder.read_exact(&mut buf[..to_read])?;
            out_file.write_all(&buf[..to_read])?;
            remaining -= to_read as u64;
        }
        out_file.sync_all()?;
        extracted.push((name, out_path));
    }

    let security_db = if header.has_security_db {
        let sec_len = read_u64_be(&mut decoder)?;
        let out_path = extract_dir.join("__security.db");
        let mut out_file = File::create(&out_path)?;
        let mut remaining = sec_len;
        while remaining > 0 {
            let to_read = remaining.min(buf.len() as u64) as usize;
            decoder.read_exact(&mut buf[..to_read])?;
            out_file.write_all(&buf[..to_read])?;
            remaining -= to_read as u64;
        }
        out_file.sync_all()?;
        Some(out_path)
    } else {
        None
    };

    Ok(UnpackedSnapshot {
        meta: header.meta,
        databases: extracted,
        security_db,
    })
}

fn read_u32_be<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn read_u64_be<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}
