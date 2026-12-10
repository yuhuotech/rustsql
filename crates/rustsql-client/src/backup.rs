use crate::client::Client;
use crate::transport::map_server_error;
use rustsql_common::{Result, RustSqlError};
use rustsql_proto::Message;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncWriteExt;

static BACKUP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

impl Client {
    /// Download a consistent SQLite binary snapshot of the current database via Online Backup API.
    pub async fn serialize(&mut self) -> Result<Vec<u8>> {
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::DumpDb, false).await?;
        let mut out = Vec::new();
        loop {
            let msg = self
                .recv_frame()
                .await?
                .ok_or_else(|| RustSqlError::Protocol("connection closed during DumpDb".into()))?;
            match msg {
                Message::DumpChunk { mut data, more } => {
                    out.append(&mut data);
                    if !more {
                        self.finish_inflight();
                        return Ok(out);
                    }
                }
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => {
                    self.finish_inflight();
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} during DumpDb",
                        other.msg_type()
                    )));
                }
            }
        }
    }

    /// Download a consistent remote SQLite database snapshot and write it atomically to `dest_path`
    /// by streaming chunks directly to a synced temporary file.
    pub async fn backup(&mut self, dest_path: impl AsRef<Path>) -> Result<u64> {
        let dest = dest_path.as_ref();
        self.flush_pending_cleanup().await?;
        self.begin_inflight()?;
        self.send_frame(&Message::DumpDb, false).await?;

        let seq = BACKUP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = OsString::from(dest.as_os_str());
        tmp_os.push(format!(".tmp.{}.{}", std::process::id(), seq));
        let tmp = PathBuf::from(tmp_os);

        let mut file: Option<tokio::fs::File> = None;
        let mut total_bytes = 0u64;

        loop {
            let msg = match self.recv_frame().await {
                Ok(Some(m)) => m,
                Ok(None) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.broken = true;
                    return Err(RustSqlError::Protocol(
                        "connection closed during DumpDb".into(),
                    ));
                }
                Err(e) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(e);
                }
            };
            match msg {
                Message::DumpChunk { data, more } => {
                    if file.is_none() {
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        opts.mode(0o600);
                        match opts.open(&tmp).await {
                            Ok(f) => file = Some(f),
                            Err(e) => {
                                if more {
                                    self.broken = true;
                                } else {
                                    self.finish_inflight();
                                }
                                return Err(e.into());
                            }
                        }
                    }
                    if !data.is_empty() {
                        if let Err(e) = file.as_mut().unwrap().write_all(&data).await {
                            drop(file);
                            let _ = tokio::fs::remove_file(&tmp).await;
                            if more {
                                self.broken = true;
                            } else {
                                self.finish_inflight();
                            }
                            return Err(e.into());
                        }
                        total_bytes = total_bytes.saturating_add(data.len() as u64);
                    }
                    if !more {
                        self.finish_inflight();
                        if let Some(f) = file.take() {
                            if let Err(e) = f.sync_all().await {
                                drop(f);
                                let _ = tokio::fs::remove_file(&tmp).await;
                                return Err(e.into());
                            }
                            drop(f);
                        }
                        if let Err(e) = tokio::fs::rename(&tmp, dest).await {
                            let _ = tokio::fs::remove_file(&tmp).await;
                            return Err(e.into());
                        }
                        return Ok(total_bytes);
                    }
                }
                Message::Error {
                    code,
                    sqlite_code,
                    message,
                } => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.finish_inflight();
                    return Err(map_server_error(code, sqlite_code, message));
                }
                other => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&tmp).await;
                    self.broken = true;
                    return Err(RustSqlError::Protocol(format!(
                        "unexpected message {:?} during DumpDb",
                        other.msg_type()
                    )));
                }
            }
        }
    }
}
