use crate::snapshot::SnapshotFileHandle;
use crate::types::{ClusterNodeMeta, RustSqlRaft, TypeConfig};
use hmac::{Hmac, Mac};
use openraft::raft::{
    AppendEntriesRequest, SnapshotResponse, StreamAppendResult, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::type_config::alias::{SnapshotMetaOf, VoteOf};
use openraft::Snapshot;
use rand::RngCore;
use rustsql_common::{EngineHint, QueryParams, QueryResult, Result};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, error, warn};

const RPC_MAGIC: [u8; 2] = [0x52, 0x43]; // "RC" - RustSQL Cluster
const FLAG_ZSTD: u8 = 0x01;
const MAX_RPC_FRAME_BYTES: usize = 64 * 1024 * 1024;
const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type HmacSha256 = Hmac<Sha256>;

/// Lossless cluster-wide client session identifier (supports arbitrary `u64` node IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GlobalSessionKey {
    pub origin_node_id: u64,
    pub session_id: u64,
}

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
    },
    ForwardSessionClosed {
        session: GlobalSessionKey,
    },
    /// Quorum-confirmed ReadIndex request for linearizable follower reads.
    ReadIndex,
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
    async fn handle_forward_exec(
        &self,
        db: String,
        session: GlobalSessionKey,
        sql: String,
        params: QueryParams,
        hint: EngineHint,
        expect_in_tx: bool,
    ) -> ForwardExecReply;

    async fn handle_forward_session_closed(&self, session: GlobalSessionKey);

    async fn handle_read_index(&self) -> ReadIndexReply;
}

/// Low-level framed authenticated client for talking to a peer's `cluster.listen` endpoint.
#[derive(Clone)]
pub struct ClusterRpcClient {
    auth_secret: String,
}

impl ClusterRpcClient {
    pub fn new(auth_secret: String) -> Self {
        Self { auth_secret }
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

    pub async fn call(
        &self,
        addr: &str,
        req: &ClusterRpcRequest,
        timeout: Duration,
    ) -> io::Result<ClusterRpcResponse> {
        let mut stream = self.connect_authed(addr, timeout).await?;
        tokio::time::timeout(timeout, async {
            write_rpc_frame(&mut stream, req).await?;
            read_rpc_frame(&mut stream).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("cluster RPC timeout to {addr}")))?
    }
}

pub async fn write_rpc_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> io::Result<()> {
    let raw = serde_json::to_vec(msg).map_err(io::Error::other)?;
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
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let raw = if (flags & FLAG_ZSTD) != 0 {
        zstd::bulk::decompress(&buf, MAX_RPC_FRAME_BYTES).map_err(io::Error::other)?
    } else {
        buf
    };
    serde_json::from_slice(&raw).map_err(io::Error::other)
}

fn compute_hmac(secret: &str, nonce: &[u8; 32]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts arbitrary key size");
    mac.update(b"rustsql-cluster-v1:");
    mac.update(nonce);
    mac.finalize().into_bytes().into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

async fn server_handshake(stream: &mut TcpStream, secret: &str) -> io::Result<()> {
    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    let auth_required: u8 = if secret.is_empty() { 0 } else { 1 };
    stream.write_all(&RPC_MAGIC).await?;
    stream.write_all(&[auth_required]).await?;
    stream.write_all(&nonce).await?;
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

    let mut client_mac = [0u8; 32];
    stream.read_exact(&mut client_mac).await?;
    let expected = compute_hmac(secret, &nonce);
    if !ct_eq(&client_mac, &expected) {
        let _ = stream.write_all(&[0u8]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cluster HMAC authentication failed",
        ));
    }
    stream.write_all(&[1u8]).await?;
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
    let mut nonce = [0u8; 32];
    stream.read_exact(&mut nonce).await?;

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
    if secret.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remote cluster peer requires auth_secret",
        ));
    }
    let mac = compute_hmac(secret, &nonce);
    stream.write_all(&mac).await?;
    stream.flush().await?;

    let mut ok = [0u8; 1];
    stream.read_exact(&mut ok).await?;
    if ok[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cluster peer rejected HMAC secret",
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
                            let _ = stream.set_nodelay(true);
                            let secret = auth_secret.clone();
                            let raft_c = raft.clone();
                            let snap_dir = snapshots_dir.clone();
                            let fwd = Arc::clone(&forward_handler);
                            let mut conn_stop = shutdown_rx.clone();
                            tokio::spawn(async move {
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

struct IncomingSnapshotState {
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
    tmp_path: PathBuf,
    file: tokio::fs::File,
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
            res = read_rpc_frame(&mut stream) => {
                match res {
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e),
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
                if let Some(prev) = incoming_snap.take() {
                    let _ = tokio::fs::remove_file(&prev.tmp_path).await;
                }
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
                            tmp_path,
                            file,
                        });
                        ClusterRpcResponse::SnapshotAck
                    }
                    Err(e) => ClusterRpcResponse::Error(format!("create snapshot recv file: {e}")),
                }
            }
            ClusterRpcRequest::SnapshotChunk { data } => match incoming_snap.as_mut() {
                Some(state) => match state.file.write_all(&data).await {
                    Ok(()) => ClusterRpcResponse::SnapshotAck,
                    Err(e) => ClusterRpcResponse::Error(format!("write snapshot chunk: {e}")),
                },
                None => ClusterRpcResponse::Error("SnapshotChunk without SnapshotStart".to_string()),
            },
            ClusterRpcRequest::SnapshotFinish => match incoming_snap.take() {
                Some(state) => {
                    if let Err(e) = state.file.sync_all().await {
                        let _ = tokio::fs::remove_file(&state.tmp_path).await;
                        ClusterRpcResponse::Error(format!("sync snapshot recv file: {e}"))
                    } else {
                        drop(state.file);
                        let snap = Snapshot {
                            meta: state.meta,
                            snapshot: SnapshotFileHandle::new(state.tmp_path.clone()),
                        };
                        let res = raft.install_full_snapshot(state.vote, snap).await;
                        let _ = tokio::fs::remove_file(&state.tmp_path).await;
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
            } => {
                let reply = fwd
                    .handle_forward_exec(db, session, sql, params, hint, expect_in_tx)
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

        write_rpc_frame(&mut stream, &resp).await?;
    }

    if let Some(leftover) = incoming_snap.take() {
        warn!(path = %leftover.tmp_path.display(), "cleaning up interrupted snapshot transfer");
        let _ = tokio::fs::remove_file(&leftover.tmp_path).await;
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
