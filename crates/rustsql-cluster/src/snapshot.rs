use crate::types::TypeConfig;
use openraft::type_config::alias::SnapshotMetaOf;
use rustsql_engine::reader_pool::TempDumpFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const SNAPSHOT_MAGIC: &[u8; 8] = b"RSSNAP01";
const MAX_SNAPSHOT_DB_COUNT: u32 = 10_000;

/// Opaque snapshot file handle passed between `RaftStateMachine`, `RaftSnapshotBuilder`,
/// and `RaftNetworkV2::full_snapshot`.
#[derive(Debug, Clone)]
pub struct SnapshotFileHandle {
    pub path: PathBuf,
}

impl SnapshotFileHandle {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotArchiveHeader {
    meta: SnapshotMetaOf<TypeConfig>,
    db_names: Vec<String>,
}

/// Pack consistent SQLite database dump tempfiles into a single zstd-compressed,
/// SHA-256 checksummed snapshot file atomically placed at `dest_path`.
pub fn pack_databases_snapshot(
    meta: &SnapshotMetaOf<TypeConfig>,
    dumps: Vec<(String, TempDumpFile)>,
    dest_path: &Path,
) -> io::Result<()> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let db_names: Vec<String> = dumps.iter().map(|(n, _)| n.clone()).collect();
    let header = SnapshotArchiveHeader {
        meta: meta.clone(),
        db_names,
    };
    let header_json = serde_json::to_vec(&header).map_err(io::Error::other)?;

    // Build zstd-compressed payload into a temp file while computing SHA-256.
    let tmp_compressed = dest_path.with_extension("zst.tmp");
    let compressed_hash = {
        let raw_out = File::create(&tmp_compressed)?;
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
        let mut out_file = encoder.finish()?;
        out_file.flush()?;
        drop(out_file);

        // Compute SHA-256 of the compressed payload
        let mut hasher = Sha256::new();
        let mut f = File::open(&tmp_compressed)?;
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
    let tmp_final = dest_path.with_extension("snap.tmp");
    {
        let mut out = File::create(&tmp_final)?;
        out.write_all(SNAPSHOT_MAGIC)?;
        out.write_all(&compressed_hash)?;
        let mut src = File::open(&tmp_compressed)?;
        io::copy(&mut src, &mut out)?;
        out.sync_all()?;
    }
    let _ = std::fs::remove_file(&tmp_compressed);
    std::fs::rename(&tmp_final, dest_path)?;
    Ok(())
}

/// Result of unpacking and verifying a snapshot archive: `(meta, Vec<(db_name, extracted_db_path)>)`.
pub type UnpackedSnapshot = (SnapshotMetaOf<TypeConfig>, Vec<(String, PathBuf)>);

/// Verify magic & SHA-256 integrity of a snapshot file and extract every database `main.db`
/// into `extract_dir`, returning `(meta, Vec<(db_name, extracted_db_path)>)`.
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

        let db_len = read_u64_be(&mut decoder)?;
        let out_path = extract_dir.join(format!("{name}.db"));
        let mut out_file = File::create(&out_path)?;
        let mut remaining = db_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            decoder.read_exact(&mut buf[..to_read])?;
            out_file.write_all(&buf[..to_read])?;
            remaining -= to_read as u64;
        }
        out_file.sync_all()?;
        extracted.push((name, out_path));
    }

    Ok((header.meta, extracted))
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
