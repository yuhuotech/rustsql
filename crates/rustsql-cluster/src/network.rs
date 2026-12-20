use crate::rpc::{
    ClusterRpcClient, ClusterRpcRequest, ClusterRpcResponse, read_rpc_frame, write_rpc_frame,
};
use crate::snapshot::SnapshotFileHandle;
use crate::types::{ClusterNodeMeta, TypeConfig};
use openraft::errors::{
    NetworkError, RPCError, ReplicationClosed, StreamingError, Timeout, Unreachable,
};
use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::type_config::alias::{SnapshotOf, VoteOf};
use openraft::{AnyError, RPCTypes};
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const SNAPSHOT_CHUNK_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct ClusterNetworkFactory {
    self_id: u64,
    client: ClusterRpcClient,
}

impl ClusterNetworkFactory {
    pub fn new(self_id: u64, auth_secret: String) -> Self {
        Self {
            self_id,
            client: ClusterRpcClient::new(auth_secret),
        }
    }
}

impl RaftNetworkFactory<TypeConfig> for ClusterNetworkFactory {
    type Network = ClusterNetwork;

    async fn new_client(&mut self, target: u64, node: &ClusterNodeMeta) -> Self::Network {
        ClusterNetwork {
            self_id: self.self_id,
            target,
            target_addr: node.addr.clone(),
            client: self.client.clone(),
            conn: None,
        }
    }
}

pub struct ClusterNetwork {
    self_id: u64,
    target: u64,
    target_addr: String,
    client: ClusterRpcClient,
    /// Persistent authenticated TCP stream to this peer; dropped and re-dialed cleanly on any error.
    conn: Option<tokio::net::TcpStream>,
}

impl ClusterNetwork {
    async fn call_persistent(
        &mut self,
        req: &ClusterRpcRequest,
        timeout: Duration,
    ) -> io::Result<ClusterRpcResponse> {
        if let Some(mut stream) = self.conn.take() {
            let res = tokio::time::timeout(timeout, async {
                write_rpc_frame(&mut stream, req).await?;
                read_rpc_frame(&mut stream).await
            })
            .await;
            match res {
                Ok(Ok(resp)) => {
                    self.conn = Some(stream);
                    return Ok(resp);
                }
                Err(_) => {
                    // Do not redial on timeout; drop the stalled stream and report timeout immediately.
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("cluster RPC timeout to {}", self.target_addr),
                    ));
                }
                Ok(Err(_)) => {
                    // Cached connection was closed/reset by peer; drop it and reconnect once below.
                }
            }
        }
        let mut stream = self.client.connect_authed(&self.target_addr, timeout).await?;
        let resp: ClusterRpcResponse = tokio::time::timeout(timeout, async {
            write_rpc_frame(&mut stream, req).await?;
            read_rpc_frame(&mut stream).await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("cluster RPC timeout to {}", self.target_addr),
            )
        })??;
        self.conn = Some(stream);
        Ok(resp)
    }

    fn map_io_err(
        &self,
        err: io::Error,
        rpc_type: RPCTypes,
        timeout: Duration,
    ) -> RPCError<TypeConfig> {
        match err.kind() {
            io::ErrorKind::TimedOut => RPCError::Timeout(Timeout {
                action: rpc_type,
                id: self.self_id,
                target: self.target,
                timeout,
            }),
            io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::AddrNotAvailable => RPCError::Unreachable(Unreachable::new(&err)),
            _ => RPCError::Network(NetworkError::new(&err)),
        }
    }
}

impl RaftNetworkV2<TypeConfig> for ClusterNetwork {
    type SnapshotData = SnapshotFileHandle;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let timeout = option.soft_ttl().max(Duration::from_millis(200));
        let resp = self
            .call_persistent(&ClusterRpcRequest::AppendEntries(rpc), timeout)
            .await
            .map_err(|e| self.map_io_err(e, RPCTypes::AppendEntries, timeout))?;
        match resp {
            ClusterRpcResponse::AppendEntries(r) => Ok(r.map_err(Into::into)),
            ClusterRpcResponse::Error(msg) => {
                Err(RPCError::Network(NetworkError::new(&AnyError::error(msg))))
            }
            other => Err(RPCError::Network(NetworkError::new(&AnyError::error(
                format!("unexpected response to AppendEntries: {other:?}"),
            )))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let timeout = option.soft_ttl().max(Duration::from_millis(200));
        let resp = self
            .call_persistent(&ClusterRpcRequest::Vote(rpc), timeout)
            .await
            .map_err(|e| self.map_io_err(e, RPCTypes::Vote, timeout))?;
        match resp {
            ClusterRpcResponse::Vote(r) => Ok(r),
            ClusterRpcResponse::Error(msg) => {
                Err(RPCError::Network(NetworkError::new(&AnyError::error(msg))))
            }
            other => Err(RPCError::Network(NetworkError::new(&AnyError::error(
                format!("unexpected response to Vote: {other:?}"),
            )))),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let timeout = option.soft_ttl().max(Duration::from_millis(200));
        let resp = self
            .call_persistent(&ClusterRpcRequest::PreVote(rpc), timeout)
            .await
            .map_err(|e| self.map_io_err(e, RPCTypes::Vote, timeout))?;
        match resp {
            ClusterRpcResponse::PreVote(r) => Ok(r),
            ClusterRpcResponse::Error(msg) => {
                Err(RPCError::Network(NetworkError::new(&AnyError::error(msg))))
            }
            other => Err(RPCError::Network(NetworkError::new(&AnyError::error(
                format!("unexpected response to PreVote: {other:?}"),
            )))),
        }
    }

    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RPCError<TypeConfig>> {
        let timeout = option.soft_ttl().max(Duration::from_millis(200));
        let resp = self
            .call_persistent(&ClusterRpcRequest::TransferLeader(req), timeout)
            .await
            .map_err(|e| self.map_io_err(e, RPCTypes::TransferLeader, timeout))?;
        match resp {
            ClusterRpcResponse::TransferLeader(r) => Ok(r),
            ClusterRpcResponse::Error(msg) => {
                Err(RPCError::Network(NetworkError::new(&AnyError::error(msg))))
            }
            other => Err(RPCError::Network(NetworkError::new(&AnyError::error(
                format!("unexpected response to TransferLeader: {other:?}"),
            )))),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Self::SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let chunk_timeout = option.soft_ttl().max(Duration::from_secs(5));
        let mut cancel = std::pin::pin!(cancel);

        let mut stream = tokio::select! {
            closed = &mut cancel => return Err(StreamingError::Closed(closed)),
            res = self.client.connect_authed(&self.target_addr, chunk_timeout) => {
                res.map_err(|e| StreamingError::from(self.map_io_err(e, RPCTypes::InstallSnapshot, chunk_timeout)))?
            }
        };

        let start_req = ClusterRpcRequest::SnapshotStart {
            vote,
            meta: snapshot.meta,
        };
        send_and_expect_ack(
            &mut stream,
            &start_req,
            chunk_timeout,
            self,
            &mut cancel,
        )
        .await?;

        let mut file = tokio::fs::File::open(&snapshot.snapshot.path)
            .await
            .map_err(|e| StreamingError::Network(NetworkError::new(&e)))?;
        let mut total_bytes: u64 = 0;
        let mut buf = vec![0u8; SNAPSHOT_CHUNK_BYTES];
        loop {
            let n = file
                .read(&mut buf)
                .await
                .map_err(|e| StreamingError::Network(NetworkError::new(&e)))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            let chunk_req = ClusterRpcRequest::SnapshotChunk {
                data: buf[..n].to_vec(),
            };
            send_and_expect_ack(
                &mut stream,
                &chunk_req,
                chunk_timeout,
                self,
                &mut cancel,
            )
            .await?;
        }

        // Scale SnapshotFinish timeout with snapshot size so large zstd decompress + columnar rebuilds
        // on slow storage don't abort prematurely (base 120s + 60s per 100 MiB, capped at 30 min).
        let scaled_secs = 120u64
            .saturating_add((total_bytes / (100 * 1024 * 1024)).saturating_mul(60))
            .min(1800);
        let finish_timeout = chunk_timeout.max(Duration::from_secs(scaled_secs));
        let resp: ClusterRpcResponse = tokio::select! {
            closed = &mut cancel => return Err(StreamingError::Closed(closed)),
            res = tokio::time::timeout(finish_timeout, async {
                write_rpc_frame(&mut stream, &ClusterRpcRequest::SnapshotFinish).await?;
                read_rpc_frame(&mut stream).await
            }) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return Err(StreamingError::from(self.map_io_err(e, RPCTypes::InstallSnapshot, finish_timeout))),
                    Err(_) => return Err(StreamingError::Timeout(Timeout {
                        action: RPCTypes::InstallSnapshot,
                        id: self.self_id,
                        target: self.target,
                        timeout: finish_timeout,
                    })),
                }
            }
        };

        match resp {
            ClusterRpcResponse::SnapshotDone(sr) => Ok(sr),
            ClusterRpcResponse::Error(msg) => Err(StreamingError::Network(NetworkError::new(
                &AnyError::error(msg),
            ))),
            other => Err(StreamingError::Network(NetworkError::new(&AnyError::error(
                format!("unexpected response to SnapshotFinish: {other:?}"),
            )))),
        }
    }
}

async fn send_and_expect_ack<F>(
    stream: &mut tokio::net::TcpStream,
    req: &ClusterRpcRequest,
    timeout: Duration,
    net: &ClusterNetwork,
    cancel: &mut std::pin::Pin<&mut F>,
) -> Result<(), StreamingError<TypeConfig>>
where
    F: Future<Output = ReplicationClosed>,
{
    let resp: ClusterRpcResponse = tokio::select! {
        closed = cancel.as_mut() => return Err(StreamingError::Closed(closed)),
        res = tokio::time::timeout(timeout, async {
            write_rpc_frame(stream, req).await?;
            read_rpc_frame(stream).await
        }) => {
            match res {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(StreamingError::from(net.map_io_err(e, RPCTypes::InstallSnapshot, timeout))),
                Err(_) => return Err(StreamingError::Timeout(Timeout {
                    action: RPCTypes::InstallSnapshot,
                    id: net.self_id,
                    target: net.target,
                    timeout,
                })),
            }
        }
    };
    match resp {
        ClusterRpcResponse::SnapshotAck => Ok(()),
        ClusterRpcResponse::Error(msg) => Err(StreamingError::Network(NetworkError::new(
            &AnyError::error(msg),
        ))),
        other => Err(StreamingError::Network(NetworkError::new(&AnyError::error(
            format!("unexpected snapshot chunk response: {other:?}"),
        )))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::server_handshake;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn call_persistent_does_not_redial_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let secret = "net-timeout-secret".to_string();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let secret_srv = secret.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let sec = secret_srv.clone();
                tokio::spawn(async move {
                    if server_handshake(&mut s, &sec).await.is_ok() {
                        let _ = read_rpc_frame::<ClusterRpcRequest>(&mut s).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
            }
        });

        let client = ClusterRpcClient::new(secret);
        let stream = client
            .connect_authed(&addr, Duration::from_secs(2))
            .await
            .unwrap();
        let mut net = ClusterNetwork {
            self_id: 1,
            target: 2,
            target_addr: addr,
            client,
            conn: Some(stream),
        };

        let err = net
            .call_persistent(&ClusterRpcRequest::ReadIndex, Duration::from_millis(120))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "call_persistent must NOT redial a second connection on RPC timeout"
        );
        srv.abort();
    }
}
