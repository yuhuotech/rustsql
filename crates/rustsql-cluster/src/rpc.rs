use crate::snapshot::SnapshotFileHandle;
use crate::types::{ClusterNodeMeta, RustSqlRaft, TypeConfig};
use hmac::{Hmac, Mac};
use openraft::raft::{
    AppendEntriesRequest, SnapshotResponse, StreamAppendResult, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::type_config::alias::{SnapshotMetaOf, VoteOf};
use openraft::Snapshot;
use parking_lot::Mutex;
use rand::RngCore;
use rustsql_common::{EngineHint, QueryParams, QueryResult, Result};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tracing::{debug, error, warn};

const RPC_MAGIC: [u8; 2] = [0x52, 0x43]; // "RC" - RustSQL Cluster
const FLAG_ZSTD: u8 = 0x01;
const MAX_RPC_FRAME_BYTES: usize = 96 * 1024 * 1024;
/// Ceiling for a single proposed Raft command JSON payload (leaves headroom for AppendEntries framing).
pub(crate) const MAX_CLUSTER_CMD_BYTES: usize = 88 * 1024 * 1024;
const RPC_READ_CHUNK_STEP: usize = 64 * 1024;
const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CLUSTER_RPC_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CLUSTER_RPC_CONNS: usize = 512;
const MAX_IDLE_STREAMS_PER_PEER: usize = 16;
const IDLE_STREAM_TTL: Duration = Duration::from_secs(60);
const CLIENT_MAC_DOMAIN: &[u8] = b"rustsql-cluster-v1:client:";
const SERVER_MAC_DOMAIN: &[u8] = b"rustsql-cluster-v1:server:";

type HmacSha256 = Hmac<Sha256>;

/// Lossless cluster-wide client session identifier (supports arbitrary `u64` node IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GlobalSessionKey {
    pub origin_node_id: u64,
    pub session_id: u64,
}

/// Structured cluster RPC transport error distinguishing pre-send dial/handshake failures
/// (safe to retry even for non-idempotent requests) from post-send ambiguous failures
/// (where the remote leader may have already executed or committed the command).
#[derive(Debug)]
pub struct RpcCallError {
    pub pre_send: bool,
    pub source: io::Error,
}

impl std::fmt::Display for RpcCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for RpcCallError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardExecReply {
    pub result: Result<QueryResult>,
    pub committed_log_index: u64,
    pub in_tx: bool,
    pub forward_to_leader: Option<(u64, String)>,
    #[serde(default)]
    pub retryable_not_leader: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadIndexReply {
    pub read_index: u64,
    pub forward_to_leader: Option<(u64, String)>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterRpcRequest {
    AppendEntries(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    PreVote(VoteRequest<TypeConfig>),
    TransferLeader(TransferLeaderRequest<TypeConfig>),
    /// Chunked snapshot stream protocol (always run sequentially over one dedicated connection).
    SnapshotStart {
        vote: VoteOf<TypeConfig>,
        meta: SnapshotMetaOf<TypeConfig>,
    },
    SnapshotChunk {
        #[serde(with = "rustsql_common::value::serde_blob_base64")]
        data: Vec<u8>,
    },
    SnapshotFinish,
    /// Transparent follower-to-leader execution & session lifecycle forwarding.
    ForwardExec {
        db: String,
        session: GlobalSessionKey,
        sql: String,
        params: QueryParams,
        hint: EngineHint,
        #[serde(default)]
        expect_in_tx: bool,
        #[serde(default)]
        auth_user: String,
        #[serde(default)]
        effective_user: String,
    },
    ForwardSessionClosed {
        session: GlobalSessionKey,
    },
    /// Quorum-confirmed ReadIndex request for linearizable follower reads.
    ReadIndex,
}

impl ClusterRpcRequest {
    fn is_idempotent(&self) -> bool {
        matches!(self, Self::ReadIndex | Self::ForwardSessionClosed { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterRpcResponse {
    AppendEntries(StreamAppendResult<TypeConfig>),
    Vote(VoteResponse<TypeConfig>),
    PreVote(VoteResponse<TypeConfig>),
    TransferLeader(TransferLeaderResponse<TypeConfig>),
    SnapshotAck,
    SnapshotDone(SnapshotResponse<TypeConfig>),
    ForwardExec(ForwardExecReply),
    Ack,
    ReadIndex(ReadIndexReply),
    Error(String),
}

/// Callbacks provided by `ClusterCoordinator` to handle non-Raft forwarding RPCs on the server.
#[async_trait::async_trait]
pub trait ClusterForwardHandler: Send + Sync + 'static {
    #[allow(clippy::too_many_arguments)]
    async fn handle_forward_exec(
        &self,
        db: String,
        session: GlobalSessionKey,
        sql: String,
        params: QueryParams,
        hint: EngineHint,
        expect_in_tx: bool,
        auth_user: String,
        effective_user: String,
    ) -> ForwardExecReply;

    async fn handle_forward_session_closed(&self, session: GlobalSessionKey);

    async fn handle_read_index(&self) -> ReadIndexReply;
}

struct PooledRpcStream {
    stream: TcpStream,
    idle_since: Instant,
}

/// Low-level framed authenticated client for talking to a peer's `cluster.listen` endpoint,
/// with a bounded per-peer idle connection pool to avoid per-RPC TCP/HMAC handshakes on the hot path.
#[derive(Clone)]
pub struct ClusterRpcClient {
    auth_secret: String,
    pool: Arc<Mutex<HashMap<String, Vec<PooledRpcStream>>>>,
}

impl ClusterRpcClient {
    pub fn new(auth_secret: String) -> Self {
        Self {
            auth_secret,
            pool: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn connect_authed(&self, addr: &str, timeout: Duration) -> io::Result<TcpStream> {
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect timeout to {addr}")))??;
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(timeout, client_handshake(&mut stream, &self.auth_secret))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "cluster auth handshake timeout"))??;
        Ok(stream)
    }

    fn pop_healthy_stream(&self, addr: &str) -> Option<TcpStream> {
        let mut probe = [0u8; 1];
        loop {
            let candidate = {
                let mut map = self.pool.lock();
                let list = map.get_mut(addr)?;
                let item = list.pop();
                if list.is_empty() {
                    map.remove(addr);
                }
                item?
            };
            if candidate.idle_since.elapsed() >= IDLE_STREAM_TTL {
                continue;
            }
            // Non-blocking liveness probe: an idle RPC stream must have neither EOF nor unread bytes.
            match candidate.stream.try_read(&mut probe) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Some(candidate.stream),
                _ => continue,
            }
        }
    }

    fn put_idle_stream(&self, addr: &str, stream: TcpStream) {
        let mut map = self.pool.lock();
        let list = map.entry(addr.to_string()).or_default();
        list.retain(|entry| entry.idle_since.elapsed() < IDLE_STREAM_TTL);
        if list.len() < MAX_IDLE_STREAMS_PER_PEER {
            list.push(PooledRpcStream {
                stream,
                idle_since: Instant::now(),
            });
        }
    }

    pub async fn call(
        &self,
        addr: &str,
        req: &ClusterRpcRequest,
        timeout: Duration,
    ) -> io::Result<ClusterRpcResponse> {
        self.call_checked(addr, req, timeout)
            .await
            .map_err(|e| e.source)
    }

    pub async fn call_checked(
        &self,
        addr: &str,
        req: &ClusterRpcRequest,
        timeout: Duration,
    ) -> std::result::Result<ClusterRpcResponse, RpcCallError> {
        if let Some(mut stream) = self.pop_healthy_stream(addr) {
            let res = tokio::time::timeout(timeout, async {
                write_rpc_frame(&mut stream, req).await?;
                read_rpc_frame(&mut stream).await
            })
            .await;
            match res {
                Ok(Ok(resp)) => {
                    self.put_idle_stream(addr, stream);
                    return Ok(resp);
                }
                Err(_) => {
                    return Err(RpcCallError {
                        pre_send: false,
                        source: io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("cluster RPC timeout to {addr}"),
                        ),
                    });
                }
                Ok(Err(e)) => {
                    // Only redial transparently on a stale pooled socket for idempotent requests,
                    // never risking duplicate execution of non-idempotent writes like ForwardExec.
                    let retryable_stale = req.is_idempotent()
                        && matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::UnexpectedEof
                        );
                    if !retryable_stale {
                        return Err(RpcCallError {
                            pre_send: false,
                            source: e,
                        });
                    }
                }
            }
        }

        let mut stream = self
            .connect_authed(addr, timeout)
            .await
            .map_err(|source| RpcCallError {
                pre_send: true,
                source,
            })?;
        let resp = tokio::time::timeout(timeout, async {
            write_rpc_frame(&mut stream, req).await?;
            read_rpc_frame(&mut stream).await
        })
        .await
        .map_err(|_| RpcCallError {
            pre_send: false,
            source: io::Error::new(
                io::ErrorKind::TimedOut,
                format!("cluster RPC timeout to {addr}"),
            ),
        })?
        .map_err(|source| RpcCallError {
            pre_send: false,
            source,
        })?;
        self.put_idle_stream(addr, stream);
        Ok(resp)
    }
}

pub async fn write_rpc_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> io::Result<()> {
    let raw = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if raw.len() > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "cluster RPC uncompressed frame exceeds limit ({} bytes > {MAX_RPC_FRAME_BYTES})",
                raw.len()
            ),
        ));
    }
    let (flags, payload) = if raw.len() >= 1024 {
        let compressed = zstd::bulk::compress(&raw, 1).map_err(io::Error::other)?;
        if compressed.len() < raw.len() {
            (FLAG_ZSTD, compressed)
        } else {
            (0u8, raw)
        }
    } else {
        (0u8, raw)
    };
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cluster RPC frame exceeds limit ({} bytes)", payload.len()),
        ));
    }
    let mut header = [0u8; 8];
    header[0..2].copy_from_slice(&RPC_MAGIC);
    header[2] = flags;
    header[3] = 0;
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

fn decompress_rpc_zstd_bounded(compressed: &[u8]) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let decoder = zstd::stream::read::Decoder::new(compressed)?;
    let mut out = Vec::new();
    let mut limited = decoder.take((MAX_RPC_FRAME_BYTES as u64) + 1);
    limited.read_to_end(&mut out)?;
    if out.len() > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "decompressed cluster RPC frame exceeds limit ({MAX_RPC_FRAME_BYTES} bytes)"
            ),
        ));
    }
    Ok(out)
}

pub async fn read_rpc_frame<T: serde::de::DeserializeOwned>(stream: &mut TcpStream) -> io::Result<T> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    if header[0..2] != RPC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cluster RPC frame magic",
        ));
    }
    let flags = header[2];
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid cluster RPC frame length {len}"),
        ));
    }
    let mut buf = Vec::new();
    let mut remaining = len;
    while remaining > 0 {
        let step = remaining.min(RPC_READ_CHUNK_STEP);
        let start = buf.len();
        buf.resize(start + step, 0);
        stream.read_exact(&mut buf[start..]).await?;
        remaining -= step;
    }
    let raw = if (flags & FLAG_ZSTD) != 0 {
        tokio::task::spawn_blocking(move || decompress_rpc_zstd_bounded(&buf))
            .await
            .map_err(io::Error::other)??
    } else {
        buf
    };
    serde_json::from_slice(&raw).map_err(io::Error::other)
}

fn compute_hmac(
    secret: &str,
    domain: &[u8],
    first_nonce: &[u8; 32],
    second_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts arbitrary key size");
    mac.update(domain);
    mac.update(first_nonce);
    mac.update(second_nonce);
    mac.finalize().into_bytes().into()
}

fn verify_hmac(
    secret: &str,
    domain: &[u8],
    first_nonce: &[u8; 32],
    second_nonce: &[u8; 32],
    tag: &[u8; 32],
) -> bool {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts arbitrary key size");
    mac.update(domain);
    mac.update(first_nonce);
    mac.update(second_nonce);
    mac.verify_slice(tag).is_ok()
}

pub(crate) async fn server_handshake(stream: &mut TcpStream, secret: &str) -> io::Result<()> {
    let mut server_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut server_nonce);
    let auth_required: u8 = if secret.is_empty() { 0 } else { 1 };
    stream.write_all(&RPC_MAGIC).await?;
    stream.write_all(&[auth_required]).await?;
    stream.write_all(&server_nonce).await?;
    stream.flush().await?;

    if auth_required == 0 {
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
        if ack[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cluster handshake rejected by client",
            ));
        }
        return Ok(());
    }

    let mut client_nonce = [0u8; 32];
    stream.read_exact(&mut client_nonce).await?;
    let mut client_mac = [0u8; 32];
    stream.read_exact(&mut client_mac).await?;
    if !verify_hmac(
        secret,
        CLIENT_MAC_DOMAIN,
        &server_nonce,
        &client_nonce,
        &client_mac,
    ) {
        let _ = stream.write_all(&[0u8]).await;
        let _ = stream.flush().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cluster HMAC authentication failed",
        ));
    }

    let server_mac = compute_hmac(secret, SERVER_MAC_DOMAIN, &client_nonce, &server_nonce);
    stream.write_all(&[1u8]).await?;
    stream.write_all(&server_mac).await?;
    stream.flush().await?;
    Ok(())
}

async fn client_handshake(stream: &mut TcpStream, secret: &str) -> io::Result<()> {
    let mut magic = [0u8; 2];
    stream.read_exact(&mut magic).await?;
    if magic != RPC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cluster server handshake magic",
        ));
    }
    let mut auth_flag = [0u8; 1];
    stream.read_exact(&mut auth_flag).await?;
    let mut server_nonce = [0u8; 32];
    stream.read_exact(&mut server_nonce).await?;

    if auth_flag[0] == 0 {
        if !secret.is_empty() {
            let _ = stream.write_all(&[0u8]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remote cluster peer disabled auth_secret while local node requires it",
            ));
        }
        stream.write_all(&[1u8]).await?;
        stream.flush().await?;
        return Ok(());
    }
    if auth_flag[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid cluster auth flag {}", auth_flag[0]),
        ));
    }
    if secret.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remote cluster peer requires auth_secret",
        ));
    }

    let mut client_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut client_nonce);
    let client_mac = compute_hmac(secret, CLIENT_MAC_DOMAIN, &server_nonce, &client_nonce);
    stream.write_all(&client_nonce).await?;
    stream.write_all(&client_mac).await?;
    stream.flush().await?;

    let mut ok = [0u8; 1];
    stream.read_exact(&mut ok).await?;
    if ok[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cluster peer rejected HMAC secret",
        ));
    }

    let mut server_mac = [0u8; 32];
    stream.read_exact(&mut server_mac).await?;
    if !verify_hmac(
        secret,
        SERVER_MAC_DOMAIN,
        &client_nonce,
        &server_nonce,
        &server_mac,
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cluster peer failed mutual HMAC verification",
        ));
    }
    Ok(())
}

/// Spawn the internal cluster RPC server on an already-bound `TcpListener`,
/// handling both OpenRaft RPCs and Follower-to-Leader write forwarding.
pub fn spawn_cluster_rpc_server(
    listener: TcpListener,
    auth_secret: String,
    raft: RustSqlRaft,
    snapshots_dir: PathBuf,
    forward_handler: Arc<dyn ClusterForwardHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CLUSTER_RPC_CONNS));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer)) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                warn!(%peer, limit = MAX_CLUSTER_RPC_CONNS, "cluster RPC connection limit reached; rejecting connection");
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let secret = auth_secret.clone();
                            let raft_c = raft.clone();
                            let snap_dir = snapshots_dir.clone();
                            let fwd = Arc::clone(&forward_handler);
                            let mut conn_stop = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = handle_cluster_conn(
                                    stream,
                                    &secret,
                                    raft_c,
                                    snap_dir,
                                    fwd,
                                    &mut conn_stop,
                                ).await {
                                    debug!(%peer, "cluster RPC connection closed: {e}");
                                }
                            });
                        }
                        Err(e) => error!("cluster RPC accept error: {e}"),
                    }
                }
            }
        }
    })
}

/// RAII guard that removes an incoming snapshot staging file on ANY exit path
/// (normal completion, malformed frame error, write timeout, disconnect, or task abort).
struct SnapshotTempFileGuard {
    path: PathBuf,
}

impl Drop for SnapshotTempFileGuard {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            warn!(path = %self.path.display(), "failed to clean up snapshot recv temp file: {e}");
        }
    }
}

struct IncomingSnapshotState {
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
    /// Declared before `_tmp_guard` so the file descriptor closes before the path is unlinked.
    file: Option<tokio::fs::File>,
    tmp_guard: SnapshotTempFileGuard,
}

async fn handle_cluster_conn(
    mut stream: TcpStream,
    secret: &str,
    raft: RustSqlRaft,
    snapshots_dir: PathBuf,
    fwd: Arc<dyn ClusterForwardHandler>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, server_handshake(&mut stream, secret))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "cluster auth timeout"))??;

    let mut incoming_snap: Option<IncomingSnapshotState> = None;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let req: ClusterRpcRequest = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(CLUSTER_RPC_IDLE_TIMEOUT, read_rpc_frame(&mut stream)) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "cluster RPC connection idle timeout",
                        ));
                    }
                }
            }
        };

        let resp = match req {
            ClusterRpcRequest::AppendEntries(rpc) => match raft.append_entries(rpc).await {
                Ok(res) => ClusterRpcResponse::AppendEntries(res.map_err(Into::into)),
                Err(e) => ClusterRpcResponse::Error(e.to_string()),
            },
            ClusterRpcRequest::Vote(rpc) => match raft.vote(rpc).await {
                Ok(res) => ClusterRpcResponse::Vote(res),
                Err(e) => ClusterRpcResponse::Error(e.to_string()),
            },
            ClusterRpcRequest::PreVote(rpc) => match raft.pre_vote(rpc).await {
                Ok(res) => ClusterRpcResponse::PreVote(res),
                Err(e) => ClusterRpcResponse::Error(e.to_string()),
            },
            ClusterRpcRequest::TransferLeader(rpc) => match raft.handle_transfer_leader(rpc).await {
                Ok(res) => ClusterRpcResponse::TransferLeader(res),
                Err(e) => ClusterRpcResponse::Error(e.to_string()),
            },
            ClusterRpcRequest::SnapshotStart { vote, meta } => {
                // Dropping any previous IncomingSnapshotState automatically closes & removes its temp file.
                let _ = incoming_snap.take();
                tokio::fs::create_dir_all(&snapshots_dir).await?;
                let tmp_name = format!(
                    "recv_{}_{}.tmp",
                    meta.last_log_id.map(|id| id.index).unwrap_or(0),
                    rand::rng().next_u64()
                );
                let tmp_path = snapshots_dir.join(tmp_name);
                match tokio::fs::File::create(&tmp_path).await {
                    Ok(file) => {
                        incoming_snap = Some(IncomingSnapshotState {
                            vote,
                            meta,
                            file: Some(file),
                            tmp_guard: SnapshotTempFileGuard { path: tmp_path },
                        });
                        ClusterRpcResponse::SnapshotAck
                    }
                    Err(e) => ClusterRpcResponse::Error(format!("create snapshot recv file: {e}")),
                }
            }
            ClusterRpcRequest::SnapshotChunk { data } => match incoming_snap.as_mut() {
                Some(state) => match state.file.as_mut() {
                    Some(file) => match file.write_all(&data).await {
                        Ok(()) => ClusterRpcResponse::SnapshotAck,
                        Err(e) => ClusterRpcResponse::Error(format!("write snapshot chunk: {e}")),
                    },
                    None => ClusterRpcResponse::Error("snapshot file already closed".to_string()),
                },
                None => ClusterRpcResponse::Error("SnapshotChunk without SnapshotStart".to_string()),
            },
            ClusterRpcRequest::SnapshotFinish => match incoming_snap.take() {
                Some(mut state) => {
                    let sync_res = match state.file.take() {
                        Some(file) => file.sync_all().await,
                        None => Err(io::Error::other("snapshot file already closed")),
                    };
                    if let Err(e) = sync_res {
                        ClusterRpcResponse::Error(format!("sync snapshot recv file: {e}"))
                    } else {
                        let snap = Snapshot {
                            meta: state.meta,
                            snapshot: SnapshotFileHandle::new(state.tmp_guard.path.clone()),
                        };
                        let res = raft.install_full_snapshot(state.vote, snap).await;
                        // `_tmp_guard` drops right here and cleans up `recv_*.tmp`.
                        drop(state.tmp_guard);
                        match res {
                            Ok(snap_resp) => ClusterRpcResponse::SnapshotDone(snap_resp),
                            Err(e) => ClusterRpcResponse::Error(format!("install_full_snapshot: {e}")),
                        }
                    }
                }
                None => ClusterRpcResponse::Error("SnapshotFinish without SnapshotStart".to_string()),
            },
            ClusterRpcRequest::ForwardExec {
                db,
                session,
                sql,
                params,
                hint,
                expect_in_tx,
                auth_user,
                effective_user,
            } => {
                let reply = fwd
                    .handle_forward_exec(
                        db,
                        session,
                        sql,
                        params,
                        hint,
                        expect_in_tx,
                        auth_user,
                        effective_user,
                    )
                    .await;
                ClusterRpcResponse::ForwardExec(reply)
            }
            ClusterRpcRequest::ForwardSessionClosed { session } => {
                fwd.handle_forward_session_closed(session).await;
                ClusterRpcResponse::Ack
            }
            ClusterRpcRequest::ReadIndex => {
                let reply = fwd.handle_read_index().await;
                ClusterRpcResponse::ReadIndex(reply)
            }
        };

        tokio::time::timeout(RPC_WRITE_TIMEOUT, write_rpc_frame(&mut stream, &resp))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "cluster RPC response write timeout",
                )
            })??;
    }

    if let Some(leftover) = incoming_snap.take() {
        warn!(path = %leftover.tmp_guard.path.display(), "cleaning up interrupted snapshot transfer");
    }
    Ok(())
}

/// Helper for looking up a leader's network address from membership or static peer metadata.
pub fn resolve_node_addr(
    metrics: &openraft::RaftMetrics<TypeConfig>,
    target_id: u64,
    fallback_peers: &[(u64, ClusterNodeMeta)],
) -> Option<String> {
    if let Some(node) = metrics.membership_config.membership().get_node(&target_id) {
        return Some(node.addr.clone());
    }
    fallback_peers
        .iter()
        .find(|(id, _)| *id == target_id)
        .map(|(_, n)| n.addr.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::ClusterCoordinator;
    use openraft::storage::SnapshotMeta;
    use openraft::type_config::alias::LeaderIdOf;
    use openraft::vote::RaftLeaderId;
    use openraft::{LogId, Vote};
    use rustsql_common::config::{ClusterPeerConfig, ClusterRole, Config};
    use rustsql_engine::{DatabaseManager, QueryBackend};

    #[tokio::test]
    async fn mutual_auth_rejects_rogue_server_without_secret() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // A rogue server that does not know the shared secret: sends challenge, ignores client MAC,
        // and immediately replies [1u8] + forged server MAC.
        let rogue_srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let nonce = [0x42u8; 32];
            s.write_all(&RPC_MAGIC).await.unwrap();
            s.write_all(&[1u8]).await.unwrap();
            s.write_all(&nonce).await.unwrap();
            s.flush().await.unwrap();
            // Drain client challenge response (either 32B old or 64B mutual) with short timeout.
            let mut buf = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_millis(150), s.read(&mut buf)).await;
            // Reply ok=1 with bogus server MAC bytes.
            let mut reply = [0u8; 33];
            reply[0] = 1;
            reply[1..33].fill(0xAA);
            let _ = s.write_all(&reply).await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let client = ClusterRpcClient::new("real-cluster-secret".to_string());
        let res = client
            .connect_authed(&addr.to_string(), Duration::from_secs(2))
            .await;
        rogue_srv.await.unwrap();
        let err = res.expect_err(
            "client MUST reject a rogue server that cannot prove knowledge of auth_secret",
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Verify matching secret succeeds mutually and wrong client secret is rejected by server.
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s1, _) = srv_listener.accept().await.unwrap();
            assert!(server_handshake(&mut s1, "shared-secret").await.is_ok());
            let (mut s2, _) = srv_listener.accept().await.unwrap();
            let err = server_handshake(&mut s2, "shared-secret")
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        });

        let ok_client = ClusterRpcClient::new("shared-secret".to_string());
        ok_client
            .connect_authed(&srv_addr.to_string(), Duration::from_secs(2))
            .await
            .unwrap();
        let bad_client = ClusterRpcClient::new("wrong-secret".to_string());
        let bad_err = bad_client
            .connect_authed(&srv_addr.to_string(), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(bad_err.kind(), io::ErrorKind::PermissionDenied);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_temp_file_cleaned_up_on_malformed_frame() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = tmp.path().to_path_buf();
        cfg.cluster.enabled = true;
        cfg.cluster.node_id = 1;
        cfg.cluster.role = ClusterRole::Data;
        cfg.cluster.listen = "127.0.0.1:0".to_string();
        cfg.cluster.advertise_addr = "127.0.0.1:1".to_string();
        cfg.cluster.bootstrap = true;
        cfg.cluster.auth_secret = "snap-test-secret".to_string();
        cfg.cluster.peers = vec![ClusterPeerConfig {
            id: 1,
            addr: "127.0.0.1:1".to_string(),
            role: ClusterRole::Data,
        }];

        let mgr = DatabaseManager::open(cfg.clone()).unwrap();
        let coord = ClusterCoordinator::start(Arc::clone(&mgr), &cfg)
            .await
            .unwrap();
        let addr = coord.cluster_addr();

        let client = ClusterRpcClient::new("snap-test-secret".to_string());
        let mut stream = client
            .connect_authed(&addr.to_string(), Duration::from_secs(2))
            .await
            .unwrap();

        let meta = SnapshotMeta {
            last_log_id: Some(LogId::new(LeaderIdOf::<TypeConfig>::new(1, 1), 42)),
            last_membership: Default::default(),
        };
        write_rpc_frame(
            &mut stream,
            &ClusterRpcRequest::SnapshotStart {
                vote: Vote::new(1, 1),
                meta,
            },
        )
        .await
        .unwrap();
        let ack: ClusterRpcResponse = read_rpc_frame(&mut stream).await.unwrap();
        assert!(matches!(ack, ClusterRpcResponse::SnapshotAck));

        write_rpc_frame(
            &mut stream,
            &ClusterRpcRequest::SnapshotChunk {
                data: vec![0x55; 1024],
            },
        )
        .await
        .unwrap();
        let ack2: ClusterRpcResponse = read_rpc_frame(&mut stream).await.unwrap();
        assert!(matches!(ack2, ClusterRpcResponse::SnapshotAck));

        // Corrupt the framing magic so handle_cluster_conn exits via `Err(InvalidData)` instead of EOF.
        stream
            .write_all(&[0xDE, 0xAD, 0, 0, 0, 0, 0, 4])
            .await
            .unwrap();
        stream.flush().await.unwrap();
        drop(stream);

        // Give server task a moment to observe the bad frame and exit.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let snap_dir = tmp.path().join(".cluster").join("snapshots");
        let leaked: Vec<_> = std::fs::read_dir(&snap_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("recv_") && n.ends_with(".tmp"))
            .collect();

        coord.shutdown().await;

        assert!(
            leaked.is_empty(),
            "interrupted snapshot temp files leaked after malformed frame: {leaked:?}"
        );
    }

    #[tokio::test]
    async fn rpc_client_reuses_pooled_connections_and_discards_closed_idle_sockets() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let secret = "pool-test-secret".to_string();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);
        let secret_srv = secret.clone();

        // Server accepts connections: conn #1 serves 3 requests then closes; conn #2 serves indefinitely.
        let srv = tokio::spawn(async move {
            for conn_idx in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                accept_count_srv.fetch_add(1, Ordering::SeqCst);
                server_handshake(&mut s, &secret_srv).await.unwrap();
                let max_reqs = if conn_idx == 0 { 3 } else { 2 };
                for _ in 0..max_reqs {
                    let _req: ClusterRpcRequest = read_rpc_frame(&mut s).await.unwrap();
                    write_rpc_frame(&mut s, &ClusterRpcResponse::Ack)
                        .await
                        .unwrap();
                }
            }
        });

        let client = ClusterRpcClient::new(secret);
        let req = ClusterRpcRequest::ForwardSessionClosed {
            session: GlobalSessionKey {
                origin_node_id: 1,
                session_id: 7,
            },
        };

        for _ in 0..3 {
            let resp = client
                .call(&addr, &req, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(matches!(resp, ClusterRpcResponse::Ack));
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "3 sequential RPC calls should reuse 1 pooled TCP connection"
        );

        // Server closed conn #1 after its 3rd reply; give FIN a moment to arrive, then send 2 more calls.
        tokio::time::sleep(Duration::from_millis(50)).await;
        for _ in 0..2 {
            let resp = client
                .call(&addr, &req, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(matches!(resp, ClusterRpcResponse::Ack));
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "closed idle socket should be discarded and replaced by 1 fresh pooled connection"
        );
        srv.await.unwrap();
    }

    #[test]
    fn cluster_serde_roundtrips_non_finite_floats_and_compact_blobs_and_snapshot_chunks() {
        use rustsql_common::SqlValue;

        for val in [
            SqlValue::Real(f64::INFINITY),
            SqlValue::Real(f64::NEG_INFINITY),
            SqlValue::Real(f64::NAN),
            SqlValue::Real(std::f64::consts::PI),
        ] {
            let encoded = serde_json::to_vec(&val).unwrap();
            let decoded: SqlValue = serde_json::from_slice(&encoded)
                .unwrap_or_else(|e| panic!("failed to deserialize {val:?} from JSON: {e}"));
            match (val, decoded) {
                (SqlValue::Real(a), SqlValue::Real(b)) if a.is_nan() => assert!(b.is_nan()),
                (a, b) => assert_eq!(a, b),
            }
        }

        // 1 MiB SqlValue::Blob and 512 KiB SnapshotChunk must not expand 4x into JSON arrays.
        let blob = SqlValue::Blob(vec![0xFF; 1024 * 1024]);
        let blob_json = serde_json::to_vec(&blob).unwrap();
        assert!(
            blob_json.len() < 1_500_000,
            "1 MiB SqlValue::Blob bloated to {} bytes",
            blob_json.len()
        );
        let blob_back: SqlValue = serde_json::from_slice(&blob_json).unwrap();
        assert_eq!(blob_back, blob);

        let chunk_req = ClusterRpcRequest::SnapshotChunk {
            data: vec![0xAB; 512 * 1024],
        };
        let chunk_json = serde_json::to_vec(&chunk_req).unwrap();
        assert!(
            chunk_json.len() < 750_000,
            "512 KiB SnapshotChunk bloated to {} bytes",
            chunk_json.len()
        );
        let chunk_back: ClusterRpcRequest = serde_json::from_slice(&chunk_json).unwrap();
        match chunk_back {
            ClusterRpcRequest::SnapshotChunk { data } => {
                assert_eq!(data.len(), 512 * 1024);
                assert!(data.iter().all(|&b| b == 0xAB));
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }
}
