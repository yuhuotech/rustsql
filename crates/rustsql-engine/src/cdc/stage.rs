use super::{
    CdcColumnCache, MAX_MEM_STAGE_BYTES, OP_DDL, encode_staged_payload, fallback_columns_json,
};
use rustsql_common::{CdcOp, Result, RustSqlError};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

/// O(1) savepoint bookmark inside `TxCdcStage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StageMark {
    pub byte_len: u64,
    pub event_count: u64,
}

/// Bounded-memory streaming transaction CDC staging buffer (inspired by MySQL `binlog_cache_size`).
///
/// - Small/medium transactions stay completely in RAM (`<= max_mem_bytes`, default 4 MiB) with
///   zero temp-file syscalls.
/// - Massive transactions (e.g. 1M–10M row bulk `DELETE`/`INSERT`) seamlessly spill to
///   `<cdc_dir>/.tx_stage.tmp` so RSS remains strictly capped regardless of transaction size.
/// - Savepoint rollback (`ROLLBACK TO SAVEPOINT`) is an O(1) truncate to `StageMark`.
pub struct TxCdcStage {
    spill_path: PathBuf,
    max_mem_bytes: usize,
    mem: Vec<u8>,
    spill: Option<BufWriter<File>>,
    byte_len: u64,
    event_count: u64,
    has_unresolved_cols: bool,
    poison_err: Option<String>,
}

impl TxCdcStage {
    pub fn new(cdc_dir: PathBuf) -> Self {
        Self::with_mem_limit(cdc_dir, MAX_MEM_STAGE_BYTES)
    }

    pub fn with_mem_limit(cdc_dir: PathBuf, max_mem_bytes: usize) -> Self {
        Self {
            spill_path: cdc_dir.join(".tx_stage.tmp"),
            max_mem_bytes: max_mem_bytes.max(1024),
            mem: Vec::new(),
            spill: None,
            byte_len: 0,
            event_count: 0,
            has_unresolved_cols: false,
            poison_err: None,
        }
    }

    #[inline]
    pub fn is_poisoned(&self) -> bool {
        self.poison_err.is_some()
    }

    pub fn check_healthy(&self) -> Result<()> {
        if let Some(ref msg) = self.poison_err {
            return Err(RustSqlError::Io(format!(
                "CDC staging failed earlier in transaction: {msg}"
            )));
        }
        Ok(())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.event_count == 0
    }

    #[inline]
    pub fn event_count(&self) -> u64 {
        self.event_count
    }

    #[inline]
    pub fn byte_len(&self) -> u64 {
        self.byte_len
    }

    #[inline]
    pub fn is_spilled(&self) -> bool {
        self.spill.is_some()
    }

    #[inline]
    pub fn has_unresolved_cols(&self) -> bool {
        self.has_unresolved_cols
    }

    #[inline]
    pub fn mark(&self) -> StageMark {
        StageMark {
            byte_len: self.byte_len,
            event_count: self.event_count,
        }
    }

    /// Append a pre-encoded staged payload (`[len: u32 LE][payload]`) into the buffer or spill file.
    pub fn push_payload(&mut self, payload: &[u8], unresolved_cols: bool) -> Result<()> {
        self.check_healthy()?;
        if unresolved_cols {
            self.has_unresolved_cols = true;
        }
        let rec_len = (payload.len() as u32).to_le_bytes();
        let added = 4u64 + payload.len() as u64;

        if self.spill.is_none()
            && (self.mem.len() as u64 + added) > self.max_mem_bytes as u64
            && let Err(e) = self.spill_to_disk()
        {
            self.poison_err = Some(e.to_string());
            return Err(e);
        }

        if let Some(ref mut w) = self.spill {
            if let Err(e) = w.write_all(&rec_len).and_then(|_| w.write_all(payload)) {
                // Roll back any partial frame bytes written before failing and poison this tx stage.
                let _ = w.flush();
                let f = w.get_mut();
                let _ = f.set_len(self.byte_len);
                let _ = f.seek(SeekFrom::Start(self.byte_len));
                let err = RustSqlError::Io(e.to_string());
                self.poison_err = Some(err.to_string());
                return Err(err);
            }
        } else {
            self.mem.extend_from_slice(&rec_len);
            self.mem.extend_from_slice(payload);
        }
        self.byte_len += added;
        self.event_count += 1;
        Ok(())
    }

    /// Append a DDL event at the tail of the current transaction stage.
    pub fn push_ddl(&mut self, table: &str, ddl_sql: &str, scratch: &mut Vec<u8>) -> Result<()> {
        encode_staged_payload(
            scratch,
            CdcOp::Ddl,
            0,
            0,
            table,
            "[]",
            None,
            None,
            Some(ddl_sql),
        );
        self.push_payload(scratch, false)
    }

    /// O(1) rollback to a savepoint mark.
    pub fn truncate(&mut self, mark: StageMark) {
        if mark.byte_len >= self.byte_len {
            return;
        }
        if let Some(ref mut w) = self.spill {
            let _ = w.flush();
            let f = w.get_mut();
            let _ = f.set_len(mark.byte_len);
            let _ = f.seek(SeekFrom::Start(mark.byte_len));
        } else {
            self.mem.truncate(mark.byte_len as usize);
        }
        self.byte_len = mark.byte_len;
        self.event_count = mark.event_count;
        if self.event_count == 0 {
            self.has_unresolved_cols = false;
        }
    }

    /// Reset stage after commit or rollback, releasing both spill files and oversized RAM capacity.
    pub fn reset(&mut self) {
        self.mem.clear();
        if self.mem.capacity() > 64 * 1024 {
            self.mem.shrink_to(0);
        }
        if let Some(w) = self.spill.take() {
            drop(w);
            let _ = std::fs::remove_file(&self.spill_path);
        }
        self.byte_len = 0;
        self.event_count = 0;
        self.has_unresolved_cols = false;
        self.poison_err = None;
    }

    /// After a DDL statement executes:
    /// - Common case (pure DDL like `CREATE TABLE`, `ALTER TABLE`, `DROP TABLE` with 0 DML rows):
    ///   simply appends DDL record(s) in O(1).
    /// - Rare combined DDL+DML case (`CREATE TABLE t AS SELECT ...`):
    ///   splices DDL record(s) at `pre_mark` BEFORE the inserted rows and patches any empty
    ///   `columns_json` placeholders using the refreshed `schema_cols`.
    pub fn finalize_ddl_stmt(
        &mut self,
        pre_mark: StageMark,
        ddl_targets: &[String],
        ddl_sql: &str,
        schema_cols: &CdcColumnCache,
    ) -> Result<()> {
        let mut scratch = Vec::new();
        if self.event_count == pre_mark.event_count {
            for tbl in ddl_targets {
                self.push_ddl(tbl, ddl_sql, &mut scratch)?;
            }
            return Ok(());
        }

        // Combined DDL+DML statement (e.g. `CREATE TABLE t AS SELECT ...`):
        // Stream tail `[pre_mark.byte_len .. self.byte_len]` to a temp file/buffer,
        // rewind to `pre_mark`, write DDL first, then replay patched DML records.
        let tail_start = pre_mark.byte_len;
        let tail_len = self.byte_len.saturating_sub(tail_start);
        let tail_tmp_path = self.spill_path.with_extension("splice.tmp");
        let mut tail_in_mem: Option<Vec<u8>> = None;

        if self.spill.is_some() || tail_len > self.max_mem_bytes as u64 {
            if let Some(ref mut w) = self.spill {
                w.flush()?;
            }
            let mut out_f = BufWriter::new(
                OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&tail_tmp_path)?,
            );
            if let Some(ref mut w) = self.spill {
                let f = w.get_mut();
                f.seek(SeekFrom::Start(tail_start))?;
                let mut reader = BufReader::new(f.try_clone()?);
                std::io::copy(&mut reader, &mut out_f)?;
            } else {
                out_f.write_all(&self.mem[tail_start as usize..])?;
            }
            out_f.flush()?;
            drop(out_f);
        } else {
            tail_in_mem = Some(self.mem[tail_start as usize..].to_vec());
        }

        self.truncate(pre_mark);
        for tbl in ddl_targets {
            self.push_ddl(tbl, ddl_sql, &mut scratch)?;
        }

        let mut patched = Vec::new();
        if let Some(buf) = tail_in_mem {
            let mut pos = 0usize;
            while pos + 4 <= buf.len() {
                let rlen = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + rlen > buf.len() {
                    break;
                }
                let rec = &buf[pos..pos + rlen];
                pos += rlen;
                let final_rec = patch_record_cols_if_empty(rec, schema_cols, &mut patched)?;
                self.push_payload(final_rec, false)?;
            }
        } else {
            let f = File::open(&tail_tmp_path)?;
            let mut reader = BufReader::with_capacity(64 * 1024, f);
            let mut rec_buf = Vec::new();
            let mut len_buf = [0u8; 4];
            while reader.read_exact(&mut len_buf).is_ok() {
                let rlen = u32::from_le_bytes(len_buf) as usize;
                rec_buf.resize(rlen, 0);
                reader.read_exact(&mut rec_buf)?;
                let final_rec = patch_record_cols_if_empty(&rec_buf, schema_cols, &mut patched)?;
                self.push_payload(final_rec, false)?;
            }
            let _ = std::fs::remove_file(&tail_tmp_path);
        }
        self.has_unresolved_cols = false;
        Ok(())
    }

    /// Resolve any empty `columns_json` placeholders left during a pure DML statement whose
    /// table was missing from `schema_cols` (rare fallback).
    pub fn patch_unresolved_tail(
        &mut self,
        pre_mark: StageMark,
        schema_cols: &CdcColumnCache,
    ) -> Result<()> {
        if !self.has_unresolved_cols || self.event_count == pre_mark.event_count {
            self.has_unresolved_cols = false;
            return Ok(());
        }
        self.finalize_ddl_stmt(pre_mark, &[], "", schema_cols)
    }

    /// Stream all staged payloads sequentially in bounded O(1) memory to `visitor`.
    pub fn for_each_payload<F>(&mut self, mut visitor: F) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.event_count == 0 {
            return Ok(());
        }
        if let Some(ref mut w) = self.spill {
            w.flush()?;
            let mut f = w.get_ref().try_clone()?;
            f.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::with_capacity(64 * 1024, f);
            let mut len_buf = [0u8; 4];
            let mut rec_buf = Vec::with_capacity(1024);
            let mut read_bytes = 0u64;
            while read_bytes < self.byte_len {
                reader.read_exact(&mut len_buf)?;
                let rlen = u32::from_le_bytes(len_buf) as usize;
                rec_buf.resize(rlen, 0);
                reader.read_exact(&mut rec_buf)?;
                read_bytes += 4 + rlen as u64;
                visitor(&rec_buf)?;
            }
        } else {
            let mut pos = 0usize;
            let total = self.byte_len as usize;
            while pos < total {
                if pos + 4 > total {
                    return Err(RustSqlError::Internal(
                        "corrupt in-memory CDC stage: truncated length".to_string(),
                    ));
                }
                let rlen = u32::from_le_bytes(self.mem[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + rlen > total {
                    return Err(RustSqlError::Internal(
                        "corrupt in-memory CDC stage: truncated payload".to_string(),
                    ));
                }
                visitor(&self.mem[pos..pos + rlen])?;
                pos += rlen;
            }
        }
        Ok(())
    }

    fn spill_to_disk(&mut self) -> Result<()> {
        if let Some(parent) = self.spill_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&self.spill_path)?;
        let mut w = BufWriter::with_capacity(64 * 1024, file);
        if !self.mem.is_empty() {
            w.write_all(&self.mem)?;
            self.mem.clear();
            self.mem.shrink_to(0);
        }
        self.spill = Some(w);
        Ok(())
    }
}

impl Drop for TxCdcStage {
    fn drop(&mut self) {
        if let Some(w) = self.spill.take() {
            drop(w);
            let _ = std::fs::remove_file(&self.spill_path);
        }
    }
}

/// Inspect a staged payload; if it is a DML record with `cols_len == 0`, rebuild it with
/// resolved `columns_json` into `out` and return `&out`, otherwise return `rec` zero-copy.
fn patch_record_cols_if_empty<'a>(
    rec: &'a [u8],
    schema_cols: &CdcColumnCache,
    out: &'a mut Vec<u8>,
) -> Result<&'a [u8]> {
    if rec.len() < 19 || rec[0] == OP_DDL {
        return Ok(rec);
    }
    let tlen = u16::from_le_bytes([rec[17], rec[18]]) as usize;
    let cols_len_off = 19 + tlen;
    if cols_len_off + 4 > rec.len() {
        return Ok(rec);
    }
    let clen = u32::from_le_bytes(rec[cols_len_off..cols_len_off + 4].try_into().unwrap()) as usize;
    if clen > 0 {
        return Ok(rec);
    }
    let table = std::str::from_utf8(&rec[19..19 + tlen]).map_err(|e| {
        RustSqlError::Internal(format!("corrupt staged CDC table UTF-8: {e}"))
    })?;
    let rest = &rec[cols_len_off + 4..];
    // Peek value column count from after_blob or before_blob (first 4 BE bytes of blob).
    let expected_len = peek_col_count_from_rest(rest);
    let resolved_json = fallback_columns_json(schema_cols, table, expected_len);
    let jb = resolved_json.as_bytes();

    out.clear();
    out.reserve(rec.len() + jb.len());
    out.extend_from_slice(&rec[..cols_len_off]);
    out.extend_from_slice(&(jb.len() as u32).to_le_bytes());
    out.extend_from_slice(jb);
    out.extend_from_slice(rest);
    Ok(out.as_slice())
}

fn peek_col_count_from_rest(rest: &[u8]) -> usize {
    let mut pos = 0usize;
    // Check before_blob, then after_blob
    for _ in 0..2 {
        if pos >= rest.len() {
            return 0;
        }
        let present = rest[pos];
        pos += 1;
        if present == 1 {
            if pos + 4 > rest.len() {
                return 0;
            }
            let blen = u32::from_le_bytes(rest[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if blen >= 4 && pos + 4 <= rest.len() {
                return u32::from_be_bytes(rest[pos..pos + 4].try_into().unwrap()) as usize;
            }
            pos = pos.saturating_add(blen);
        }
    }
    0
}
