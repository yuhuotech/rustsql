use openraft::async_runtime::WatchReceiver;
use rustsql_client::{Client, params};
use rustsql_common::{
    ClusterConfig, ClusterPeerConfig, ClusterRole, Config, EngineKind, QueryParams, QueryResult,
    ReadConsistency, SqlValue,
};
use rustsql_server::{RunningServer, start_server};
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// Serialize multi-node cluster integration tests so default macOS `ulimit -n 256`
// does not exhaust file descriptors when all 6 integration tests run concurrently.
pub(crate) static CLUSTER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn reserve_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

struct NodeSpec<'a> {
    data_dir: &'a Path,
    node_id: u64,
    role: ClusterRole,
    cluster_port: u16,
    peers: Vec<ClusterPeerConfig>,
    bootstrap: bool,
    secret: &'a str,
    snapshot_logs: u64,
}

fn build_node_config(spec: NodeSpec<'_>) -> Config {
    let mut cfg = Config::default();
    cfg.server.data_dir = spec.data_dir.to_path_buf();
    if spec.role == ClusterRole::Voter {
        cfg.server.native_listen = String::new();
        cfg.server.mysql_listen = String::new();
    } else {
        cfg.server.native_listen = "127.0.0.1:0".to_string();
        cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    }
    cfg.sqlite.read_pool_size = 1;
    cfg.sqlite.group_commit_max_wait_us = 1000;
    cfg.columnar.enabled = true; // Must be auto-disabled on Voter by effective_runtime_config()
    cfg.olap.min_rows_for_olap = 100;
    cfg.cluster = ClusterConfig {
        enabled: true,
        node_id: spec.node_id,
        role: spec.role,
        listen: format!("127.0.0.1:{}", spec.cluster_port),
        advertise_addr: format!("127.0.0.1:{}", spec.cluster_port),
        bootstrap: spec.bootstrap,
        auth_secret: spec.secret.to_string(),
        read_consistency: ReadConsistency::Session,
        heartbeat_interval_ms: 80,
        election_timeout_min_ms: if spec.role == ClusterRole::Voter {
            900
        } else {
            220
        },
        election_timeout_max_ms: if spec.role == ClusterRole::Voter {
            1500
        } else {
            420
        },
        snapshot_logs_since_last: spec.snapshot_logs,
        max_in_snapshot_log_to_keep: 5,
        forward_timeout_ms: 10_000,
        sync_read_timeout_ms: 5_000,
        peers: spec.peers,
    };
    cfg
}

async fn wait_for_leader(nodes: &[&RunningServer], timeout: Duration) -> u64 {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut agreed: Option<u64> = None;
        let mut all_ready = !nodes.is_empty();
        for n in nodes {
            let cur = n
                .cluster
                .as_ref()
                .and_then(|c| c.raft().metrics().borrow_watched().current_leader);
            match (agreed, cur) {
                (None, Some(id)) => agreed = Some(id),
                (Some(prev), Some(id)) if prev == id => {}
                _ => {
                    all_ready = false;
                    break;
                }
            }
        }
        if all_ready && let Some(leader_id) = agreed {
            return leader_id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for cluster leader election"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_all_applied_at_least(nodes: &[&RunningServer], target_idx: u64, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let all_ok = nodes.iter().all(|n| {
            n.cluster
                .as_ref()
                .and_then(|c| c.raft().metrics().borrow_watched().last_applied)
                .map(|id| id.index)
                .unwrap_or(0)
                >= target_idx
        });
        if all_ok {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for all nodes to apply log_index {target_idx}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// Minimal MySQL v10 client query helper to verify real MySQL wire protocol against a cluster Follower.
async fn mysql_exec_single_query(addr: std::net::SocketAddr, sql: &str) -> Vec<Vec<String>> {
    use sha1::{Digest, Sha1};

    let mut s = TcpStream::connect(addr).await.expect("connect mysql");
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut pkt = vec![0u8; len];
    s.read_exact(&mut pkt).await.unwrap();

    let mut pos = 1;
    while pkt[pos] != 0 {
        pos += 1;
    }
    pos += 1 + 4;
    let mut scramble = [0u8; 20];
    scramble[0..8].copy_from_slice(&pkt[pos..pos + 8]);
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..20].copy_from_slice(&pkt[pos..pos + 12]);

    let stage1 = Sha1::digest(b"root");
    let stage2 = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(stage2);
    let mask = h.finalize();
    let mut token = [0u8; 20];
    for i in 0..20 {
        token[i] = stage1[i] ^ mask[i];
    }

    let caps: u32 = 0x0000_0001 | 0x0000_0008 | 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    let mut body = Vec::new();
    body.extend_from_slice(&caps.to_le_bytes());
    body.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    body.push(45);
    body.extend_from_slice(&[0u8; 23]);
    body.extend_from_slice(b"root\0");
    body.push(20);
    body.extend_from_slice(&token);
    body.extend_from_slice(b"default\0");
    body.extend_from_slice(b"mysql_native_password\0");

    let mut out = Vec::new();
    let blen = body.len();
    out.push((blen & 0xff) as u8);
    out.push(((blen >> 8) & 0xff) as u8);
    out.push(((blen >> 16) & 0xff) as u8);
    out.push(1);
    out.extend_from_slice(&body);
    s.write_all(&out).await.unwrap();

    s.read_exact(&mut hdr).await.unwrap();
    let rlen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut rpkt = vec![0u8; rlen];
    s.read_exact(&mut rpkt).await.unwrap();
    assert_eq!(
        rpkt[0],
        0x00,
        "MySQL auth failed: {:?}",
        String::from_utf8_lossy(&rpkt)
    );

    let mut qbody = Vec::with_capacity(1 + sql.len());
    qbody.push(0x03);
    qbody.extend_from_slice(sql.as_bytes());
    let qlen = qbody.len();
    let mut qout = vec![
        (qlen & 0xff) as u8,
        ((qlen >> 8) & 0xff) as u8,
        ((qlen >> 16) & 0xff) as u8,
        0,
    ];
    qout.extend_from_slice(&qbody);
    s.write_all(&qout).await.unwrap();

    s.read_exact(&mut hdr).await.unwrap();
    let clen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut first = vec![0u8; clen];
    s.read_exact(&mut first).await.unwrap();
    assert_ne!(
        first[0],
        0xff,
        "MySQL query error: {:?}",
        String::from_utf8_lossy(&first)
    );
    if first[0] == 0x00 {
        return Vec::new();
    }
    let col_count = first[0] as usize;
    for _ in 0..col_count {
        s.read_exact(&mut hdr).await.unwrap();
        let l = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut buf = vec![0u8; l];
        s.read_exact(&mut buf).await.unwrap();
    }
    s.read_exact(&mut hdr).await.unwrap();
    let elen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut eof = vec![0u8; elen];
    s.read_exact(&mut eof).await.unwrap();
    assert_eq!(eof[0], 0xfe);

    let mut rows = Vec::new();
    loop {
        s.read_exact(&mut hdr).await.unwrap();
        let l = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut buf = vec![0u8; l];
        s.read_exact(&mut buf).await.unwrap();
        if buf[0] == 0xfe && buf.len() < 9 {
            break;
        }
        let mut row = Vec::new();
        let mut p = 0;
        for _ in 0..col_count {
            if buf[p] == 0xfb {
                row.push("NULL".to_string());
                p += 1;
            } else {
                let slen = buf[p] as usize;
                p += 1;
                row.push(String::from_utf8_lossy(&buf[p..p + slen]).into_owned());
                p += slen;
            }
        }
        rows.push(row);
    }
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_2plus1_raft_forwarding_olap_determinism_tx_mysql_and_failover() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let p1 = reserve_free_port();
    let p2 = reserve_free_port();
    let p3 = reserve_free_port();
    let secret = "test-2plus1-cluster-hmac-secret";

    let peers = vec![
        ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 2,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 3,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];

    let cfg1 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n1"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: peers.clone(),
        bootstrap: true,
        secret,
        snapshot_logs: 2000,
    });
    let cfg2 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n2"),
        node_id: 2,
        role: ClusterRole::Data,
        cluster_port: p2,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });
    let cfg3 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n3"),
        node_id: 3,
        role: ClusterRole::Voter,
        cluster_port: p3,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });

    let n1 = start_server(cfg1).await.expect("start data node 1");
    let n2 = start_server(cfg2).await.expect("start data node 2");
    let n3 = start_server(cfg3).await.expect("start voter node 3");

    // Verify 2+1 Voter auto-hardening (columnar disabled, no client listeners)
    assert!(!n3.mgr.config().columnar.enabled);
    assert_eq!(n3.mgr.config().sqlite.read_pool_size, 1);
    assert!(n3.native_addr.is_none());
    assert!(n3.mysql_addr.is_none());

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(10)).await;
    assert!(
        leader_id == 1 || leader_id == 2,
        "expected a Data node (1 or 2) to win election, got {leader_id}"
    );

    let (leader_node, follower_node) = if leader_id == 1 {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };
    let leader_native = leader_node.native_addr.unwrap();
    let follower_native = follower_node.native_addr.unwrap();
    let follower_mysql = follower_node.mysql_addr.unwrap();

    // 1. Connect directly to the FOLLOWER data node and test SHOW RUSTSQL CLUSTER + transparent write forwarding
    let mut f_client = Client::connect(&format!("rustsql://root:root@{follower_native}/default"))
        .await
        .expect("connect follower");

    let status_rows = f_client
        .query_rows("SHOW RUSTSQL CLUSTER", QueryParams::None)
        .await
        .unwrap();
    let status_map: std::collections::HashMap<String, SqlValue> = status_rows
        .into_iter()
        .map(|r| (r.get::<String>(0).unwrap(), r.values()[1].clone()))
        .collect();
    assert_eq!(
        status_map.get("mode"),
        Some(&SqlValue::Text("cluster".into()))
    );
    assert_eq!(
        status_map.get("current_leader"),
        Some(&SqlValue::Integer(leader_id as i64))
    );

    // 2. DDL + deterministic timestamp & random() inserts forwarded through Follower
    f_client
        .execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT, ts TEXT DEFAULT CURRENT_TIMESTAMP, rnd INTEGER, tok TEXT)",
            QueryParams::None,
        )
        .await
        .unwrap();
    f_client
        .execute(
            "INSERT INTO events(tag, rnd, tok) VALUES (?1, random(), hex(randomblob(16)))",
            params!["via_follower"],
        )
        .await
        .unwrap();

    // Session Read-Your-Writes on Follower immediately sees the forwarded insert
    let f_row = f_client
        .query_rows(
            "SELECT tag, ts, rnd, tok FROM events WHERE id = 1",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0);
    let expected_tuple = (
        f_row.get::<String>(0).unwrap(),
        f_row.get::<String>(1).unwrap(),
        f_row.get::<i64>(2).unwrap(),
        f_row.get::<String>(3).unwrap(),
    );
    assert_eq!(expected_tuple.0, "via_follower");
    assert_eq!(expected_tuple.3.len(), 32);

    // Verify bit-for-bit identical deterministic timestamp & random() across Leader, Follower, AND Voter!
    let committed_idx = leader_node
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .unwrap()
        .index;
    wait_all_applied_at_least(&[&n1, &n2, &n3], committed_idx, Duration::from_secs(5)).await;

    let mut l_client = Client::connect(&format!("rustsql://root:root@{leader_native}/default"))
        .await
        .expect("connect leader");
    let l_row = l_client
        .query_rows(
            "SELECT tag, ts, rnd, tok FROM events WHERE id = 1",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        (
            l_row.get::<String>(0).unwrap(),
            l_row.get::<String>(1).unwrap(),
            l_row.get::<i64>(2).unwrap(),
            l_row.get::<String>(3).unwrap(),
        ),
        expected_tuple,
        "Leader and Follower must have 100% identical CURRENT_TIMESTAMP and random() outputs"
    );

    let voter_res = n3
        .mgr
        .execute(
            "default",
            999,
            "SELECT tag, ts, rnd, tok FROM events WHERE id = 1",
            QueryParams::None,
            rustsql_common::EngineHint::Sqlite,
        )
        .await
        .unwrap();
    if let QueryResult::Rows { rows, .. } = voter_res {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], SqlValue::Text(expected_tuple.0.clone()));
        assert_eq!(rows[0][1], SqlValue::Text(expected_tuple.1.clone()));
        assert_eq!(rows[0][2], SqlValue::Integer(expected_tuple.2));
        assert_eq!(rows[0][3], SqlValue::Text(expected_tuple.3.clone()));
    } else {
        panic!("expected rows from voter");
    }

    // 3. Interactive explicit transaction + SAVEPOINT + ROLLBACK TO forwarded through Follower
    f_client.execute("BEGIN", QueryParams::None).await.unwrap();
    f_client
        .execute(
            "INSERT INTO events(tag, rnd, tok) VALUES ('tx_keep', 11, 'aa')",
            QueryParams::None,
        )
        .await
        .unwrap();
    let uncommitted_cnt: i64 = f_client
        .query_rows(
            "SELECT COUNT(*) FROM events WHERE tag = 'tx_keep'",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(uncommitted_cnt, 1);

    f_client
        .execute("SAVEPOINT sp1", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute(
            "INSERT INTO events(tag, rnd, tok) VALUES ('tx_drop', 22, 'bb')",
            QueryParams::None,
        )
        .await
        .unwrap();
    f_client
        .execute("ROLLBACK TO sp1", QueryParams::None)
        .await
        .unwrap();
    f_client.execute("COMMIT", QueryParams::None).await.unwrap();

    let keep_cnt: i64 = f_client
        .query_rows(
            "SELECT COUNT(*) FROM events WHERE tag = 'tx_keep'",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    let drop_cnt: i64 = f_client
        .query_rows(
            "SELECT COUNT(*) FROM events WHERE tag = 'tx_drop'",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(keep_cnt, 1);
    assert_eq!(drop_cnt, 0);

    // Explicit ROLLBACK leaves zero trace
    f_client.execute("BEGIN", QueryParams::None).await.unwrap();
    f_client
        .execute(
            "INSERT INTO events(tag, rnd, tok) VALUES ('tx_aborted', 33, 'cc')",
            QueryParams::None,
        )
        .await
        .unwrap();
    f_client
        .execute("ROLLBACK", QueryParams::None)
        .await
        .unwrap();
    let abort_cnt: i64 = l_client
        .query_rows(
            "SELECT COUNT(*) FROM events WHERE tag = 'tx_aborted'",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(abort_cnt, 0);

    // 4. DataFusion OLAP real-time columnar consistency across BOTH Data nodes
    f_client
        .execute(
            "CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER)",
            QueryParams::None,
        )
        .await
        .unwrap();
    f_client.execute("BEGIN", QueryParams::None).await.unwrap();
    for i in 1..=250i64 {
        let region = if i % 2 == 0 { "east" } else { "west" };
        f_client
            .execute(
                "INSERT INTO sales(id, region, amount) VALUES (?1, ?2, ?3)",
                params![i, region, i * 10],
            )
            .await
            .unwrap();
    }
    f_client.execute("COMMIT", QueryParams::None).await.unwrap();

    let olap_sql = "/*+ ENGINE(OLAP) */ SELECT region, COUNT(*), SUM(amount) FROM sales GROUP BY region ORDER BY region";
    let f_olap = f_client.query_rows(olap_sql, QueryParams::None).await.unwrap();
    assert_eq!(f_client.last_engine(), EngineKind::Olap);
    let l_olap = l_client
        .query_rows(
            "/*+ ENGINE(OLAP) CONSISTENCY(STRONG) */ SELECT region, COUNT(*), SUM(amount) FROM sales GROUP BY region ORDER BY region",
            QueryParams::None,
        )
        .await
        .unwrap();
    assert_eq!(l_client.last_engine(), EngineKind::Olap);
    assert_eq!(f_olap.len(), 2);
    assert_eq!(f_olap[0].get::<String>(0).unwrap(), "east");
    assert_eq!(f_olap[0].get::<i64>(1).unwrap(), 125);
    assert_eq!(
        f_olap[0].get::<i64>(2).unwrap(),
        l_olap[0].get::<i64>(2).unwrap()
    );
    assert_eq!(
        f_olap[1].get::<i64>(2).unwrap(),
        l_olap[1].get::<i64>(2).unwrap()
    );

    // 5. Cluster-wide CREATE DATABASE / USE / DROP DATABASE via Follower
    f_client
        .execute("CREATE DATABASE analytics_cluster", QueryParams::None)
        .await
        .unwrap();
    f_client.use_database("analytics_cluster").await.unwrap();
    f_client
        .execute("CREATE TABLE t_sub (v INTEGER)", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("INSERT INTO t_sub VALUES (777)", QueryParams::None)
        .await
        .unwrap();
    let v_sub: i64 = f_client
        .query_rows("SELECT v FROM t_sub", QueryParams::None)
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(v_sub, 777);
    f_client.use_database("default").await.unwrap();
    f_client
        .execute("DROP DATABASE analytics_cluster", QueryParams::None)
        .await
        .unwrap();

    // 6. MySQL Wire Protocol write forwarding & SHOW RUSTSQL CLUSTER against Follower
    mysql_exec_single_query(
        follower_mysql,
        "INSERT INTO events(tag, rnd, tok) VALUES ('via_mysql_follower', 42, 'beef')",
    )
    .await;
    let mysql_rows = mysql_exec_single_query(
        follower_mysql,
        "SELECT tag, rnd FROM events WHERE tag = 'via_mysql_follower'",
    )
    .await;
    assert_eq!(
        mysql_rows,
        vec![vec!["via_mysql_follower".to_string(), "42".to_string()]]
    );

    let mysql_cluster = mysql_exec_single_query(follower_mysql, "SHOW RUSTSQL CLUSTER").await;
    assert!(
        mysql_cluster
            .iter()
            .any(|r| r[0] == "mode" && r[1] == "cluster")
    );

    // 7. Failover test: KILL current Leader -> surviving Data node + Voter auto-elect new Leader (0 data loss)
    //    and multi-host DSN automatically fails over from dead Leader address to surviving Data node!
    drop(f_client);
    drop(l_client);

    let (surviving_data, dead_leader_addr, surviving_addr) = if leader_id == 1 {
        n1.shutdown().await;
        (n2, leader_native, follower_native)
    } else {
        n2.shutdown().await;
        (n1, leader_native, follower_native)
    };
    let expected_new_leader = if leader_id == 1 { 2 } else { 1 };

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let cur = surviving_data
            .cluster
            .as_ref()
            .unwrap()
            .raft()
            .metrics()
            .borrow_watched()
            .current_leader;
        if cur == Some(expected_new_leader) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected surviving data node {expected_new_leader} to become leader after crash, got {cur:?}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Multi-host failover DSN lists the DEAD leader FIRST, surviving node SECOND!
    let failover_dsn = format!("rustsql://root:root@{dead_leader_addr},{surviving_addr}/default");
    let mut failover_client = Client::connect(&failover_dsn)
        .await
        .expect("multi-host DSN must fail over cleanly to surviving node");

    let total_sales: i64 = failover_client
        .query_rows("/*+ ENGINE(OLAP) */ SELECT COUNT(*) FROM sales", QueryParams::None)
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(total_sales, 250);
    assert_eq!(failover_client.last_engine(), EngineKind::Olap);

    failover_client
        .execute(
            "INSERT INTO events(tag, rnd, tok) VALUES ('after_failover', 99, 'ff')",
            QueryParams::None,
        )
        .await
        .unwrap();
    let after_cnt: i64 = failover_client
        .query_rows(
            "SELECT COUNT(*) FROM events WHERE tag = 'after_failover'",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0)
        .get(0)
        .unwrap();
    assert_eq!(after_cnt, 1);

    drop(failover_client);
    surviving_data.shutdown().await;
    n3.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_snapshot_install_dynamic_join_and_voter_yields_leadership() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let p1 = reserve_free_port();
    let p2 = reserve_free_port();
    let p3 = reserve_free_port();
    let p4 = reserve_free_port();
    let secret = "snap-join-secret";

    let peers = vec![
        ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 2,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 3,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];

    let n1 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n1"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: peers.clone(),
        bootstrap: true,
        secret,
        snapshot_logs: 12,
    }))
    .await
    .unwrap();
    let n2 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n2"),
        node_id: 2,
        role: ClusterRole::Data,
        cluster_port: p2,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 12,
    }))
    .await
    .unwrap();
    let n3 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n3"),
        node_id: 3,
        role: ClusterRole::Voter,
        cluster_port: p3,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 12,
    }))
    .await
    .unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(10)).await;
    let entry_addr = if leader_id == 1 {
        n1.native_addr.unwrap()
    } else {
        n2.native_addr.unwrap()
    };

    let mut client = Client::connect(&format!("rustsql://root:root@{entry_addr}/default"))
        .await
        .unwrap();
    client
        .execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER)",
            QueryParams::None,
        )
        .await
        .unwrap();
    for i in 1..=35i64 {
        client
            .execute(
                "INSERT INTO items(id, val) VALUES (?1, ?2)",
                params![i, i * 2],
            )
            .await
            .unwrap();
    }

    // Verify Voter leadership transfer watchdog: force transfer to Voter 3, confirm term advances
    // across both transfers (Data -> Voter 3 -> Data) and leadership returns to Data 1 or 2!
    let before_term = n1
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .current_term;
    client
        .execute("ALTER CLUSTER TRANSFER LEADER TO 3", QueryParams::None)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let m = n1
            .cluster
            .as_ref()
            .unwrap()
            .raft()
            .metrics()
            .borrow_watched()
            .clone();
        if (m.current_leader == Some(1) || m.current_leader == Some(2))
            && m.current_term >= before_term + 2
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected voter 3 to take leadership then yield back to a data node, leader={:?}, term={} (before={before_term})",
            m.current_leader,
            m.current_term
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Start a brand-new empty Data node 4 (not in initial peers, bootstrap = false)
    let cfg4 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n4"),
        node_id: 4,
        role: ClusterRole::Data,
        cluster_port: p4,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 12,
    });
    let n4 = start_server(cfg4).await.unwrap();
    let n4_native = n4.native_addr.unwrap();

    // Dynamically join Node 4 -> forces snapshot transfer + install + columnar rebuild!
    client
        .execute(
            &format!("ALTER CLUSTER ADD NODE 4 '127.0.0.1:{p4}' DATA"),
            QueryParams::None,
        )
        .await
        .unwrap();

    // Write additional rows AFTER Node 4 joined
    for i in 36..=120i64 {
        client
            .execute(
                "INSERT INTO items(id, val) VALUES (?1, ?2)",
                params![i, i * 2],
            )
            .await
            .unwrap();
    }

    let leader_idx = n1
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_log_index
        .unwrap_or(0);
    wait_all_applied_at_least(&[&n1, &n2, &n3, &n4], leader_idx, Duration::from_secs(10)).await;

    // Query Node 4 directly with DataFusion OLAP to verify snapshot + incremental tail + columnar sync!
    let mut c4 = Client::connect(&format!("rustsql://root:root@{n4_native}/default"))
        .await
        .unwrap();
    let row = c4
        .query_rows(
            "/*+ ENGINE(OLAP) */ SELECT COUNT(*), SUM(val) FROM items",
            QueryParams::None,
        )
        .await
        .unwrap()
        .remove(0);
    assert_eq!(c4.last_engine(), EngineKind::Olap);
    assert_eq!(row.get::<i64>(0).unwrap(), 120);
    assert_eq!(
        row.get::<i64>(1).unwrap(),
        (1..=120i64).map(|x| x * 2).sum::<i64>()
    );

    drop(c4);
    drop(client);
    n4.shutdown().await;
    n3.shutdown().await;
    n2.shutdown().await;
    n1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_explicit_tx_multi_stmt_savepoint_and_admin_isolation() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let p1 = reserve_free_port();
    let p2 = reserve_free_port();
    let p3 = reserve_free_port();
    let secret = "tx-edge-secret";

    let peers = vec![
        ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 2,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 3,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];

    let n1 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n1"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: peers.clone(),
        bootstrap: true,
        secret,
        snapshot_logs: 2000,
    }))
    .await
    .unwrap();
    let n2 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n2"),
        node_id: 2,
        role: ClusterRole::Data,
        cluster_port: p2,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    }))
    .await
    .unwrap();
    let n3 = start_server(build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n3"),
        node_id: 3,
        role: ClusterRole::Voter,
        cluster_port: p3,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    }))
    .await
    .unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(10)).await;
    let (leader_node, follower_node) = if leader_id == 1 {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };

    let mut l_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        leader_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    let mut f_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        follower_node.native_addr.unwrap()
    ))
    .await
    .unwrap();

    l_client
        .execute("CREATE TABLE tx_t (k TEXT PRIMARY KEY)", QueryParams::None)
        .await
        .unwrap();

    // 1. Multi-statement COMMIT inside active preview TX must replicate via Raft (never commit locally only)
    l_client.execute("BEGIN", QueryParams::None).await.unwrap();
    l_client
        .execute(
            "INSERT INTO tx_t VALUES ('multi_commit'); COMMIT;",
            QueryParams::None,
        )
        .await
        .unwrap();

    // 2. Multi-statement SAVEPOINT + INSERT inside active preview TX must mark has_mutations=true and replicate
    l_client.execute("BEGIN", QueryParams::None).await.unwrap();
    l_client
        .execute(
            "SAVEPOINT sp_lead; INSERT INTO tx_t VALUES ('sp_lead_insert');",
            QueryParams::None,
        )
        .await
        .unwrap();
    l_client.execute("COMMIT", QueryParams::None).await.unwrap();

    // 3. Duplicate savepoint names: inner RELEASE must keep outer savepoint tx open until outer RELEASE
    f_client
        .execute("SAVEPOINT dup", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("INSERT INTO tx_t VALUES ('dup_outer')", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("SAVEPOINT dup", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("INSERT INTO tx_t VALUES ('dup_inner')", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("RELEASE dup", QueryParams::None)
        .await
        .unwrap();
    // Outer `dup` is still active; rolling back to it must undo both rows!
    f_client
        .execute("ROLLBACK TO dup", QueryParams::None)
        .await
        .unwrap();
    f_client
        .execute("RELEASE dup", QueryParams::None)
        .await
        .unwrap();

    // 4. DB/Cluster admin DDL inside an active TX must be rejected without dropping tx tracking
    f_client.execute("BEGIN", QueryParams::None).await.unwrap();
    f_client
        .execute("INSERT INTO tx_t VALUES ('admin_guard')", QueryParams::None)
        .await
        .unwrap();
    assert!(
        f_client
            .execute("CREATE DATABASE forbidden_in_tx", QueryParams::None)
            .await
            .is_err(),
        "CREATE DATABASE inside an active transaction must fail"
    );
    f_client.execute("ROLLBACK", QueryParams::None).await.unwrap();

    // 5. Aborted explicit TX after leadership bounce must NEVER silently autocommit follow-up writes!
    l_client.execute("BEGIN", QueryParams::None).await.unwrap();
    l_client
        .execute("INSERT INTO tx_t VALUES ('lost_in_bounce')", QueryParams::None)
        .await
        .unwrap();

    // Transfer leadership to the other Data node, then transfer back to the original Leader
    let other_data_id = if leader_id == 1 { 2 } else { 1 };
    let mut admin_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        leader_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    admin_client
        .execute(
            &format!("ALTER CLUSTER TRANSFER LEADER TO {other_data_id}"),
            QueryParams::None,
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(5)).await == other_data_id {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    admin_client
        .execute(
            &format!("ALTER CLUSTER TRANSFER LEADER TO {leader_id}"),
            QueryParams::None,
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(5)).await == leader_id {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(admin_client);

    // Now l_client's follow-up statement MUST fail (not silently autocommit!)
    assert!(
        l_client
            .execute(
                "INSERT INTO tx_t VALUES ('must_not_autocommit')",
                QueryParams::None,
            )
            .await
            .is_err(),
        "statement after aborted preview TX must fail instead of autocommitting"
    );
    // ROLLBACK clears the aborted-TX state cleanly
    l_client.execute("ROLLBACK", QueryParams::None).await.unwrap();

    // Wait for follower & voter to apply up to leader's last log index
    let leader_idx = leader_node
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_log_index
        .unwrap_or(0);
    wait_all_applied_at_least(&[&n1, &n2, &n3], leader_idx, Duration::from_secs(5)).await;

    // Follower MUST have BOTH `multi_commit` and `sp_lead_insert`, and NONE of `dup_*`, `admin_guard`,
    // `lost_in_bounce`, or `must_not_autocommit`!
    let f_keys: Vec<String> = f_client
        .query_map("SELECT k FROM tx_t ORDER BY k", QueryParams::None, |r| {
            r.get(0)
        })
        .await
        .unwrap();
    assert_eq!(
        f_keys,
        vec!["multi_commit".to_string(), "sp_lead_insert".to_string()],
        "follower diverged from leader after multi-stmt/savepoint/bounced explicit transactions"
    );

    drop(f_client);
    drop(l_client);
    n3.shutdown().await;
    n2.shutdown().await;
    n1.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_idle_preview_tx_expires_and_releases_db_write_gate() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let p1 = reserve_free_port();
    let p2 = reserve_free_port();
    let p3 = reserve_free_port();
    let secret = "tx-timeout-reaper-secret";

    // Use node IDs that share the same low 16 bits (1 vs 65537) to verify no global session ID collision!
    let node_id_a: u64 = 1;
    let node_id_b: u64 = 65_537;
    let node_id_v: u64 = 3;

    let peers = vec![
        ClusterPeerConfig {
            id: node_id_a,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: node_id_b,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: node_id_v,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];

    let mut cfg1 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n1"),
        node_id: node_id_a,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: peers.clone(),
        bootstrap: true,
        secret,
        snapshot_logs: 2000,
    });
    let mut cfg2 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n2"),
        node_id: node_id_b,
        role: ClusterRole::Data,
        cluster_port: p2,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });
    let mut cfg3 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n3"),
        node_id: node_id_v,
        role: ClusterRole::Voter,
        cluster_port: p3,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });
    cfg1.sqlite.tx_timeout_ms = 1000;
    cfg2.sqlite.tx_timeout_ms = 1000;
    cfg3.sqlite.tx_timeout_ms = 1000;

    let n1 = start_server(cfg1).await.unwrap();
    let n2 = start_server(cfg2).await.unwrap();
    let n3 = start_server(cfg3).await.unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(10)).await;
    let (leader_node, follower_node) = if leader_id == node_id_a {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };

    let mut idle_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        follower_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    let mut other_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        leader_node.native_addr.unwrap()
    ))
    .await
    .unwrap();

    other_client
        .execute("CREATE TABLE gate_t (id INTEGER PRIMARY KEY)", QueryParams::None)
        .await
        .unwrap();

    // Idle client opens a preview TX via Follower and goes silent (without disconnecting).
    idle_client.execute("BEGIN", QueryParams::None).await.unwrap();
    idle_client
        .execute("INSERT INTO gate_t VALUES (1)", QueryParams::None)
        .await
        .unwrap();

    // Wait past tx_timeout_ms (1000ms); Leader's TX reaper MUST release db_tx_gates so other_client does not deadlock!
    tokio::time::sleep(Duration::from_millis(1600)).await;

    let write_res = tokio::time::timeout(
        Duration::from_secs(3),
        other_client.execute("INSERT INTO gate_t VALUES (2)", QueryParams::None),
    )
    .await
    .expect("write from another client deadlocked because idle preview TX never released db_tx_gates");
    write_res.unwrap();

    // Idle client's subsequent writes must fail explicitly (aborted by timeout) rather than autocommitting.
    assert!(
        idle_client
            .execute("INSERT INTO gate_t VALUES (3)", QueryParams::None)
            .await
            .is_err(),
        "timed-out preview TX client must get an error on next write"
    );
    assert!(
        idle_client
            .execute("INSERT INTO gate_t VALUES (30)", QueryParams::None)
            .await
            .is_err(),
        "second write before ROLLBACK must still fail instead of autocommitting"
    );
    idle_client.execute("ROLLBACK", QueryParams::None).await.unwrap();
    // After ROLLBACK, the session can resume normal autocommit writes cleanly.
    idle_client
        .execute("INSERT INTO gate_t VALUES (4)", QueryParams::None)
        .await
        .unwrap();

    let rows: Vec<i64> = other_client
        .query_map("SELECT id FROM gate_t ORDER BY id", QueryParams::None, |r| {
            r.get(0)
        })
        .await
        .unwrap();
    assert_eq!(rows, vec![2, 4]);

    drop(idle_client);
    drop(other_client);
    n3.shutdown().await;
    n2.shutdown().await;
    n1.shutdown().await;
}

async fn mysql_connect_authed(addr: std::net::SocketAddr) -> TcpStream {
    use sha1::{Digest, Sha1};

    let mut s = TcpStream::connect(addr).await.expect("connect mysql");
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut pkt = vec![0u8; len];
    s.read_exact(&mut pkt).await.unwrap();

    let mut pos = 1;
    while pkt[pos] != 0 {
        pos += 1;
    }
    pos += 1 + 4;
    let mut scramble = [0u8; 20];
    scramble[0..8].copy_from_slice(&pkt[pos..pos + 8]);
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..20].copy_from_slice(&pkt[pos..pos + 12]);

    let stage1 = Sha1::digest(b"root");
    let stage2 = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(stage2);
    let mask = h.finalize();
    let mut token = [0u8; 20];
    for i in 0..20 {
        token[i] = stage1[i] ^ mask[i];
    }

    let caps: u32 = 0x0000_0001 | 0x0000_0008 | 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    let mut body = Vec::new();
    body.extend_from_slice(&caps.to_le_bytes());
    body.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    body.push(45);
    body.extend_from_slice(&[0u8; 23]);
    body.extend_from_slice(b"root\0");
    body.push(20);
    body.extend_from_slice(&token);
    body.extend_from_slice(b"default\0");
    body.extend_from_slice(b"mysql_native_password\0");

    let mut out = Vec::new();
    let blen = body.len();
    out.push((blen & 0xff) as u8);
    out.push(((blen >> 8) & 0xff) as u8);
    out.push(((blen >> 16) & 0xff) as u8);
    out.push(1);
    out.extend_from_slice(&body);
    s.write_all(&out).await.unwrap();

    s.read_exact(&mut hdr).await.unwrap();
    let rlen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut rpkt = vec![0u8; rlen];
    s.read_exact(&mut rpkt).await.unwrap();
    assert_eq!(
        rpkt[0],
        0x00,
        "MySQL auth failed: {:?}",
        String::from_utf8_lossy(&rpkt)
    );
    s
}

/// Send a MySQL command packet (`cmd_byte` + `payload`) and return `true` iff the first response
/// packet is a MySQL ERR packet (`0xff`).
async fn mysql_command_returns_err(s: &mut TcpStream, cmd_byte: u8, payload: &[u8]) -> bool {
    let len = 1 + payload.len();
    let mut out = vec![
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        0,
        cmd_byte,
    ];
    out.extend_from_slice(payload);
    s.write_all(&out).await.unwrap();

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.unwrap();
    let rlen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut first = vec![0u8; rlen];
    s.read_exact(&mut first).await.unwrap();
    first[0] == 0xff
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_linearizable_consistency_enforced_on_prepare_dump_use_and_mysql_metadata() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let p1 = reserve_free_port();
    let p2 = reserve_free_port();
    let p3 = reserve_free_port();
    let peers = vec![
        ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 2,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 3,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];
    let secret = "linearizable-meta-secret";
    let mut cfg1 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n1"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: peers.clone(),
        bootstrap: true,
        secret,
        snapshot_logs: 2000,
    });
    let mut cfg2 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n2"),
        node_id: 2,
        role: ClusterRole::Data,
        cluster_port: p2,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });
    let mut cfg3 = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("n3"),
        node_id: 3,
        role: ClusterRole::Voter,
        cluster_port: p3,
        peers: peers.clone(),
        bootstrap: false,
        secret,
        snapshot_logs: 2000,
    });
    for c in [&mut cfg1, &mut cfg2, &mut cfg3] {
        c.cluster.read_consistency = rustsql_common::ReadConsistency::Linearizable;
        c.cluster.sync_read_timeout_ms = 600;
    }

    let n1 = start_server(cfg1).await.unwrap();
    let n2 = start_server(cfg2).await.unwrap();
    let n3 = start_server(cfg3).await.unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(10)).await;
    let (leader_node, follower_node) = if leader_id == 1 {
        (n1, n2)
    } else {
        (n2, n1)
    };

    let mut leader_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        leader_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    leader_client
        .execute("CREATE TABLE meta_sync_t (id INTEGER PRIMARY KEY, v TEXT)", QueryParams::None)
        .await
        .unwrap();
    drop(leader_client);

    let mut follower_client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        follower_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    let follower_mysql_addr = follower_node.mysql_addr.unwrap();

    // While quorum is healthy, PREPARE, DumpDb (serialize), USE, and MySQL metadata all succeed.
    let stmt = follower_client
        .prepare("SELECT v FROM meta_sync_t WHERE id = ?")
        .await
        .unwrap();
    follower_client.close_prepared(stmt).await.unwrap();
    assert!(!follower_client.serialize().await.unwrap().is_empty());
    follower_client.use_database("default").await.unwrap();
    let tables = mysql_exec_single_query(follower_mysql_addr, "SHOW TABLES").await;
    assert!(tables.iter().any(|r| r.first().map(|s| s.as_str()) == Some("meta_sync_t")));

    // Keep open MySQL connections before quorum loss so we test session handlers directly.
    let mut mysql_show = mysql_connect_authed(follower_mysql_addr).await;
    let mut mysql_desc = mysql_connect_authed(follower_mysql_addr).await;
    let mut mysql_is = mysql_connect_authed(follower_mysql_addr).await;
    let mut mysql_prep = mysql_connect_authed(follower_mysql_addr).await;
    let mut mysql_initdb = mysql_connect_authed(follower_mysql_addr).await;

    // Shut down Leader and Voter so Follower loses quorum completely.
    leader_node.shutdown().await;
    n3.shutdown().await;

    // Under Linearizable consistency without quorum, NO read/metadata/prepare/dump path may serve stale local state!
    assert!(
        follower_client
            .prepare("SELECT v FROM meta_sync_t WHERE id = ?")
            .await
            .is_err(),
        "Native PREPARE bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        follower_client.serialize().await.is_err(),
        "Native DumpDb bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        follower_client.use_database("default").await.is_err(),
        "Native USE bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        mysql_command_returns_err(&mut mysql_show, 0x03, b"SHOW TABLES").await,
        "MySQL SHOW TABLES bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        mysql_command_returns_err(&mut mysql_desc, 0x03, b"DESCRIBE meta_sync_t").await,
        "MySQL DESCRIBE bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        mysql_command_returns_err(
            &mut mysql_is,
            0x03,
            b"SELECT table_name FROM information_schema.tables"
        )
        .await,
        "MySQL information_schema bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        mysql_command_returns_err(&mut mysql_prep, 0x16, b"SELECT v FROM meta_sync_t WHERE id = ?")
            .await,
        "MySQL COM_STMT_PREPARE bypassed Linearizable sync_read on partitioned follower"
    );
    assert!(
        mysql_command_returns_err(&mut mysql_initdb, 0x02, b"default").await,
        "MySQL COM_INIT_DB bypassed Linearizable sync_read on partitioned follower"
    );

    drop(follower_client);
    drop(mysql_show);
    drop(mysql_desc);
    drop(mysql_is);
    drop(mysql_prep);
    drop(mysql_initdb);
    follower_node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_admin_validation_and_startup_bind_failure_cleanup() {
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();

    // Part A: If native_listen fails to bind, start_server MUST NOT leak the cluster RPC port.
    let occupied_native = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_native_addr = occupied_native.local_addr().unwrap();
    let cluster_port = reserve_free_port();
    let mut bad_cfg = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("bind_fail"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port,
        peers: vec![ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{cluster_port}"),
            role: ClusterRole::Data,
        }],
        bootstrap: true,
        secret: "bind-fail-secret",
        snapshot_logs: 2000,
    });
    bad_cfg.server.native_listen = busy_native_addr.to_string();

    assert!(
        start_server(bad_cfg).await.is_err(),
        "start_server must fail when native_listen is already in use"
    );
    // The cluster RPC port must remain completely free (not leaked by an orphaned ClusterCoordinator).
    let rebind = tokio::net::TcpListener::bind(format!("127.0.0.1:{cluster_port}")).await;
    assert!(
        rebind.is_ok(),
        "cluster RPC port {cluster_port} was leaked after start_server bind failure: {:?}",
        rebind.err()
    );
    drop(rebind);
    drop(occupied_native);

    // Part B: ALTER CLUSTER TRANSFER LEADER / REMOVE NODE validation on a live cluster.
    let p1 = reserve_free_port();
    let cfg = build_node_config(NodeSpec {
        data_dir: &tmp.path().join("admin_node"),
        node_id: 1,
        role: ClusterRole::Data,
        cluster_port: p1,
        peers: vec![ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        }],
        bootstrap: true,
        secret: "admin-val-secret",
        snapshot_logs: 2000,
    });
    let n1 = start_server(cfg).await.unwrap();
    let leader_id = wait_for_leader(&[&n1], Duration::from_secs(10)).await;
    assert_eq!(leader_id, 1);

    let mut client = Client::connect(&format!(
        "rustsql://root:root@{}/default",
        n1.native_addr.unwrap()
    ))
    .await
    .unwrap();

    // Transferring leadership to a non-existent/non-voter node MUST fail without stalling proposals.
    assert!(
        client
            .execute("ALTER CLUSTER TRANSFER LEADER TO 999", QueryParams::None)
            .await
            .is_err(),
        "ALTER CLUSTER TRANSFER LEADER TO non-voter 999 must be rejected"
    );
    // Removing an unknown node MUST fail instead of silently succeeding.
    assert!(
        client
            .execute("ALTER CLUSTER REMOVE NODE 999", QueryParams::None)
            .await
            .is_err(),
        "ALTER CLUSTER REMOVE NODE for unknown node 999 must be rejected"
    );
    // Removing the last remaining voter MUST fail.
    assert!(
        client
            .execute("ALTER CLUSTER REMOVE NODE 1", QueryParams::None)
            .await
            .is_err(),
        "ALTER CLUSTER REMOVE NODE for the last remaining voter must be rejected"
    );
    // Transferring leadership to self must be a clean no-op (rows_affected == 0) without stalling writes.
    let (affected, _) = client
        .execute("ALTER CLUSTER TRANSFER LEADER TO 1", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(affected, 0);
    client
        .execute("CREATE TABLE after_self_transfer (id INTEGER PRIMARY KEY)", QueryParams::None)
        .await
        .unwrap();

    drop(client);
    n1.shutdown().await;
}
