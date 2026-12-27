use mysql_async::prelude::Queryable;
use openraft::async_runtime::WatchReceiver;
use parking_lot::Mutex;
use rusqlite::Connection;
use rustsql_client::Client;
use rustsql_common::auth::hash_password;
use rustsql_common::{
    ClusterConfig, ClusterPeerConfig, ClusterRole, Config, QueryParams, QueryResult,
    ReadConsistency, SqlValue, UpstreamConfig, UserConfig, UserRole,
};
use rustsql_server::{RunningServer, start_server};
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ────────────────────────────────────────────────────────────────────────────
// Real TCP MySQL v10 Mock Doris Server (exercises real `MysqlDorisUpstream`)
// ────────────────────────────────────────────────────────────────────────────

struct MockDorisState {
    p11_version: i64,
    p12_version: i64,
    rows_p11: Vec<(i64, String, String, f64)>,
    rows_p12: Vec<(i64, String, String, f64)>,
    queries: Vec<String>,
}

struct MockDorisTcpServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockDorisState>>,
    select_count: Arc<AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockDorisTcpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockDorisState {
            p11_version: 11,
            p12_version: 12,
            rows_p11: vec![
                (1, "2026-11-10".into(), "APAC".into(), 100.0),
                (2, "2026-11-20".into(), "EMEA".into(), 200.0),
            ],
            rows_p12: vec![
                (3, "2026-12-05".into(), "APAC".into(), 300.0),
                (4, "2026-12-18".into(), "NA".into(), 400.0),
            ],
            queries: Vec::new(),
        }));
        let select_count = Arc::new(AtomicUsize::new(0));
        let st_bg = Arc::clone(&state);
        let cnt_bg = Arc::clone(&select_count);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = Arc::clone(&st_bg);
                let c = Arc::clone(&cnt_bg);
                tokio::spawn(async move {
                    let _ = handle_mock_doris_conn(stream, s, c).await;
                });
            }
        });
        Self {
            addr,
            state,
            select_count,
            handle,
        }
    }

    fn select_count(&self) -> usize {
        self.select_count.load(Ordering::SeqCst)
    }

    fn shutdown(self) {
        self.handle.abort();
    }
}

async fn write_mysql_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    stream.write_all(&hdr).await?;
    stream.write_all(payload).await?;
    Ok(())
}

async fn read_mysql_packet(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let seq = hdr[3];
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((seq, payload))
}

fn put_lenenc_int(buf: &mut Vec<u8>, v: u64) {
    if v < 251 {
        buf.push(v as u8);
    } else if v < 65536 {
        buf.push(0xfc);
        buf.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v < (1 << 24) {
        buf.push(0xfd);
        buf.push((v & 0xff) as u8);
        buf.push(((v >> 8) & 0xff) as u8);
        buf.push(((v >> 16) & 0xff) as u8);
    } else {
        buf.push(0xfe);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn put_lenenc_str(buf: &mut Vec<u8>, s: &str) {
    put_lenenc_int(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

fn build_col_def(name: &str, col_type: u8) -> Vec<u8> {
    let mut p = Vec::new();
    put_lenenc_str(&mut p, "def");
    put_lenenc_str(&mut p, "");
    put_lenenc_str(&mut p, "");
    put_lenenc_str(&mut p, "");
    put_lenenc_str(&mut p, name);
    put_lenenc_str(&mut p, name);
    p.push(0x0c); // fixed length fields
    p.extend_from_slice(&45u16.to_le_bytes()); // utf8mb4
    p.extend_from_slice(&255u32.to_le_bytes()); // col length
    p.push(col_type);
    p.extend_from_slice(&0u16.to_le_bytes()); // flags
    p.push(0x00); // decimals
    p.extend_from_slice(&0u16.to_le_bytes()); // filler
    p
}

async fn write_resultset(
    stream: &mut TcpStream,
    cols: &[(&str, u8)],
    rows: &[Vec<Option<String>>],
) -> std::io::Result<()> {
    let mut seq = 1u8;
    let mut cnt = Vec::new();
    put_lenenc_int(&mut cnt, cols.len() as u64);
    write_mysql_packet(stream, seq, &cnt).await?;
    seq = seq.wrapping_add(1);

    for &(cname, ctype) in cols {
        let def = build_col_def(cname, ctype);
        write_mysql_packet(stream, seq, &def).await?;
        seq = seq.wrapping_add(1);
    }
    // EOF after columns
    write_mysql_packet(stream, seq, &[0xfe, 0x00, 0x00, 0x02, 0x00]).await?;
    seq = seq.wrapping_add(1);

    for r in rows {
        let mut pkt = Vec::new();
        for cell in r {
            match cell {
                None => pkt.push(0xfb),
                Some(s) => put_lenenc_str(&mut pkt, s),
            }
        }
        write_mysql_packet(stream, seq, &pkt).await?;
        seq = seq.wrapping_add(1);
    }
    // EOF after rows
    write_mysql_packet(stream, seq, &[0xfe, 0x00, 0x00, 0x02, 0x00]).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_ok(stream: &mut TcpStream, seq: u8) -> std::io::Result<()> {
    write_mysql_packet(stream, seq, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).await?;
    stream.flush().await
}

async fn handle_mock_doris_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockDorisState>>,
    select_count: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    // 1. Send MySQL v10 Initial Handshake (non-deprecate-EOF, mysql_native_password)
    let mut hs = Vec::new();
    hs.push(0x0a);
    hs.extend_from_slice(b"8.0.32-doris-3.0.9\0");
    hs.extend_from_slice(&1u32.to_le_bytes());
    hs.extend_from_slice(b"12345678");
    hs.push(0x00);
    // Lower caps: LONG_PASSWORD | FOUND_ROWS | LONG_FLAG | CONNECT_WITH_DB | PROTOCOL_41 | TRANSACTIONS | SECURE_CONNECTION
    hs.extend_from_slice(&0xf7ffu16.to_le_bytes());
    hs.push(45); // utf8mb4
    hs.extend_from_slice(&0x0002u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
    hs.extend_from_slice(&0x0008u16.to_le_bytes()); // CLIENT_PLUGIN_AUTH
    hs.push(21); // auth plugin data len
    hs.extend_from_slice(&[0u8; 10]);
    hs.extend_from_slice(b"abcdefghijkl\0");
    hs.extend_from_slice(b"mysql_native_password\0");
    write_mysql_packet(&mut stream, 0, &hs).await?;
    stream.flush().await?;

    // 2. Read HandshakeResponse41 and reply OK
    let _ = read_mysql_packet(&mut stream).await?;
    write_ok(&mut stream, 2).await?;

    // 3. Command loop
    loop {
        let Ok((_, pkt)) = read_mysql_packet(&mut stream).await else {
            break;
        };
        if pkt.is_empty() {
            break;
        }
        match pkt[0] {
            0x01 => break, // COM_QUIT
            0x0e => write_ok(&mut stream, 1).await?,
            0x03 => {
                let sql = String::from_utf8_lossy(&pkt[1..]).trim().to_string();
                let upper = sql.to_ascii_uppercase();
                if upper.starts_with("SET ") {
                    write_ok(&mut stream, 1).await?;
                } else if upper.contains("INTO OUTFILE") {
                    let url_out = {
                        let mut g = state.lock();
                        g.queries.push(sql.clone());
                        g.queries
                            .iter()
                            .find_map(|q| q.strip_prefix("__COS_URL__:").map(ToString::to_string))
                            .unwrap_or_else(|| "s3://test-bucket/exports/part_0.parquet".into())
                    };
                    write_resultset(
                        &mut stream,
                        &[
                            ("FileNumber", 0x08),
                            ("TotalRows", 0x08),
                            ("FileSize", 0x08),
                            ("URL", 0xfd),
                        ],
                        &[vec![
                            Some("1".into()),
                            Some("2".into()),
                            Some("512".into()),
                            Some(url_out),
                        ]],
                    )
                    .await?;
                } else if upper.contains("@@MAX_ALLOWED_PACKET") {
                    write_resultset(
                        &mut stream,
                        &[("@@max_allowed_packet", 0x08), ("@@wait_timeout", 0x08)],
                        &[vec![Some("67108864".into()), Some("28800".into())]],
                    )
                    .await?;
                } else if upper.contains("INFORMATION_SCHEMA.COLUMNS") {
                    let cols = [
                        ("table_name", 0xfdu8),
                        ("column_name", 0xfd),
                        ("data_type", 0xfd),
                        ("column_type", 0xfd),
                        ("is_nullable", 0xfd),
                        ("column_key", 0xfd),
                        ("column_comment", 0xfd),
                    ];
                    let rows = vec![
                        vec![
                            Some("dwd_orders".into()),
                            Some("id".into()),
                            Some("bigint".into()),
                            Some("bigint".into()),
                            Some("NO".into()),
                            Some("DUP".into()),
                            Some("order id".into()),
                        ],
                        vec![
                            Some("dwd_orders".into()),
                            Some("dt".into()),
                            Some("date".into()),
                            Some("datev2".into()),
                            Some("NO".into()),
                            Some("".into()),
                            Some("biz date".into()),
                        ],
                        vec![
                            Some("dwd_orders".into()),
                            Some("region".into()),
                            Some("varchar".into()),
                            Some("varchar(32)".into()),
                            Some("YES".into()),
                            Some("".into()),
                            Some("region".into()),
                        ],
                        vec![
                            Some("dwd_orders".into()),
                            Some("amount".into()),
                            Some("double".into()),
                            Some("double".into()),
                            Some("YES".into()),
                            Some("".into()),
                            Some("amount".into()),
                        ],
                    ];
                    write_resultset(&mut stream, &cols, &rows).await?;
                } else if upper.starts_with("SHOW CREATE TABLE") {
                    let cols = [("Table", 0xfdu8), ("Create Table", 0xfd)];
                    let ddl = "CREATE TABLE `dwd_orders` (\n\
                        `id` bigint NOT NULL,\n\
                        `dt` date NOT NULL,\n\
                        `region` varchar(32),\n\
                        `amount` double\n\
                        ) ENGINE=OLAP\n\
                        DUPLICATE KEY(`id`)\n\
                        PARTITION BY RANGE(`dt`) ()\n\
                        DISTRIBUTED BY HASH(`id`) BUCKETS 4";
                    let rows = vec![vec![Some("dwd_orders".into()), Some(ddl.into())]];
                    write_resultset(&mut stream, &cols, &rows).await?;
                } else if upper.starts_with("SHOW PARTITIONS") {
                    let (v11, v12, n11, n12) = {
                        let g = state.lock();
                        (g.p11_version, g.p12_version, g.rows_p11.len(), g.rows_p12.len())
                    };
                    let cols = [
                        ("PartitionId", 0x08u8),
                        ("PartitionName", 0xfd),
                        ("VisibleVersion", 0x08),
                        ("VisibleVersionTime", 0xfd),
                        ("State", 0xfd),
                        ("PartitionKey", 0xfd),
                        ("Range", 0xfd),
                        ("DataSize", 0xfd),
                        ("RowCount", 0x08),
                    ];
                    let rows = vec![
                        vec![
                            Some("1001".into()),
                            Some("p202611".into()),
                            Some(v11.to_string()),
                            Some("2026-11-30 23:00:00".into()),
                            Some("NORMAL".into()),
                            Some("dt".into()),
                            Some("[types: [DATEV2]; keys: [2026-11-01]; ..types: [DATEV2]; keys: [2026-12-01]; )".into()),
                            Some("1024 B".into()),
                            Some(n11.to_string()),
                        ],
                        vec![
                            Some("1002".into()),
                            Some("p202612".into()),
                            Some(v12.to_string()),
                            Some("2026-12-26 08:00:00".into()),
                            Some("NORMAL".into()),
                            Some("dt".into()),
                            Some("[types: [DATEV2]; keys: [2026-12-01]; ..types: [DATEV2]; keys: [2027-01-01]; )".into()),
                            Some("2048 B".into()),
                            Some(n12.to_string()),
                        ],
                    ];
                    write_resultset(&mut stream, &cols, &rows).await?;
                } else if upper == "SELECT 1" {
                    write_resultset(&mut stream, &[("1", 0x08)], &[vec![Some("1".into())]]).await?;
                } else {
                    select_count.fetch_add(1, Ordering::SeqCst);
                    let (cols, rows) = {
                        let mut g = state.lock();
                        g.queries.push(sql.clone());
                        eval_mock_doris_select(&sql, &g.rows_p11, &g.rows_p12)
                    };
                    let col_refs: Vec<(&str, u8)> =
                        cols.iter().map(|(n, t)| (n.as_str(), *t)).collect();
                    write_resultset(&mut stream, &col_refs, &rows).await?;
                }
            }
            _ => write_ok(&mut stream, 1).await?,
        }
    }
    Ok(())
}

type MockDorisEvalResult = (Vec<(String, u8)>, Vec<Vec<Option<String>>>);

fn eval_mock_doris_select(
    doris_sql: &str,
    rows_p11: &[(i64, String, String, f64)],
    rows_p12: &[(i64, String, String, f64)],
) -> MockDorisEvalResult {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute(
        "CREATE TABLE `dwd_orders` (`id` INTEGER, `dt` TEXT, `region` TEXT, `amount` REAL)",
        [],
    )
    .unwrap();

    let mut rewritten = doris_sql.to_string();
    let fq = "`dw_dwd`.`dwd_orders`";
    let mut part_filter: Option<Vec<String>> = None;
    if let Some(pos) = rewritten.find(fq) {
        let after = &rewritten[pos + fq.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed
            .strip_prefix("PARTITION(")
            .or_else(|| trimmed.strip_prefix("partition("))
            && let Some(rp) = rest.find(')')
        {
            part_filter = Some(
                rest[..rp]
                    .split(',')
                    .map(|s| s.trim().trim_matches('`').to_string())
                    .collect(),
            );
            let ws_len = after.len() - trimmed.len();
            let clause_len = ws_len + "PARTITION(".len() + rp + 1;
            let mut next = String::new();
            next.push_str(&rewritten[..pos]);
            next.push_str("`dwd_orders`");
            next.push_str(&rewritten[pos + fq.len() + clause_len..]);
            rewritten = next;
        } else {
            rewritten = rewritten.replacen(fq, "`dwd_orders`", 1);
        }
    }

    let mut parts_map: BTreeMap<&str, &[(i64, String, String, f64)]> = BTreeMap::new();
    parts_map.insert("p202611", rows_p11);
    parts_map.insert("p202612", rows_p12);
    for (pname, prows) in parts_map {
        if let Some(ref allowed) = part_filter
            && !allowed.iter().any(|a| a == pname)
        {
            continue;
        }
        for (id, dt, reg, amt) in prows {
            conn.execute(
                "INSERT INTO `dwd_orders` VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![id, dt, reg, amt],
            )
            .unwrap();
        }
    }

    let sqlite_sql = rewritten
        .replace("AS DOUBLE", "AS REAL")
        .replace("AS STRING", "AS TEXT");
    let mut stmt = conn
        .prepare(&sqlite_sql)
        .unwrap_or_else(|e| panic!("mock doris SQL failed '{sqlite_sql}': {e}"));
    let n = stmt.column_count();
    let mut cols: Vec<(String, u8)> = (0..n)
        .map(|i| {
            let name = stmt.column_name(i).unwrap_or("col").to_string();
            let decl = stmt
                .columns()
                .nth(i)
                .and_then(|c| c.decl_type().map(|s| s.to_ascii_uppercase()))
                .unwrap_or_default();
            let ty = if decl.contains("INT") {
                0x08u8
            } else if decl.contains("REAL") || decl.contains("DOUB") {
                0x05u8
            } else {
                0x00u8 // infer from first non-null row value (like Doris aggregate types)
            };
            (name, ty)
        })
        .collect();
    let mut out_rows = Vec::new();
    let mut q = stmt.query([]).unwrap();
    while let Some(r) = q.next().unwrap() {
        let mut row = Vec::with_capacity(n);
        for (i, col_meta) in cols.iter_mut().enumerate().take(n) {
            let v = match r.get_ref(i).unwrap() {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Integer(x) => {
                    if col_meta.1 == 0x00 {
                        col_meta.1 = 0x08;
                    }
                    Some(x.to_string())
                }
                rusqlite::types::ValueRef::Real(x) => {
                    if col_meta.1 == 0x00 {
                        col_meta.1 = 0x05;
                    }
                    Some(x.to_string())
                }
                rusqlite::types::ValueRef::Text(b) => {
                    if col_meta.1 == 0x00 {
                        col_meta.1 = 0xfd;
                    }
                    Some(String::from_utf8_lossy(b).into_owned())
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    if col_meta.1 == 0x00 {
                        col_meta.1 = 0xfd;
                    }
                    Some(String::from_utf8_lossy(b).into_owned())
                }
            };
            row.push(v);
        }
        out_rows.push(row);
    }
    for (_, ty) in &mut cols {
        if *ty == 0x00 {
            *ty = 0xfd;
        }
    }
    (cols, out_rows)
}

fn mock_upstream_config(addr: SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        name: "doris_mock".into(),
        kind: "doris".into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        username: "ro_user".into(),
        password: "secret_mock_pass".into(),
        tls: false,
        connect_timeout_ms: 3000,
        query_timeout_ms: 15_000,
        max_pool_size: 4,
        cos_export: Default::default(),
    }
}

fn extract_rows(res: QueryResult) -> Vec<Vec<SqlValue>> {
    match res {
        QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected rows, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_federated_real_native_and_mysql_clients() {
    let mock_doris = MockDorisTcpServer::start().await;
    let dir = tempdir().unwrap();

    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".into();
    cfg.server.mysql_listen = "127.0.0.1:0".into();
    cfg.upstreams = vec![mock_upstream_config(mock_doris.addr)];
    cfg.users = vec![
        UserConfig {
            username: "admin".into(),
            password_hash: hash_password("s3cret!"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        },
        UserConfig {
            username: "analyst".into(),
            password_hash: hash_password("ro_pass"),
            role: UserRole::ReadOnly,
            databases: vec!["dw".into()],
        },
    ];

    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    // 1. Real Native rustsql:// client creates DORIS_CACHE DB & adds table from REAL TCP Mock Doris!
    let admin_dsn = format!("rustsql://admin:s3cret%21@{native_addr}/default");
    let mut admin = Client::connect(&admin_dsn).await.unwrap();
    // Admin can inspect configured upstreams (redacted — never returns password/keys)
    let upstreams_rows = extract_rows(
        admin
            .query("SHOW RUSTSQL UPSTREAMS", QueryParams::None)
            .await
            .unwrap(),
    );
    assert_eq!(upstreams_rows.len(), 1);
    assert_eq!(upstreams_rows[0][0], SqlValue::Text("doris_mock".into()));
    assert_eq!(upstreams_rows[0][1], SqlValue::Text("doris".into()));
    assert_eq!(upstreams_rows[0][9], SqlValue::Integer(0));
    assert!(
        !format!("{upstreams_rows:?}").contains("secret_mock_pass"),
        "SHOW RUSTSQL UPSTREAMS must never expose upstream password"
    );
    admin
        .execute(
            "CREATE DATABASE dw TYPE DORIS_CACHE WITH (upstream = 'doris_mock', version_poll_secs = 300, schema_sync_secs = 600)",
            QueryParams::None,
        )
        .await
        .unwrap();

    let dw_dsn = format!("rustsql://admin:s3cret%21@{native_addr}/dw");
    let mut dw_admin = Client::connect(&dw_dsn).await.unwrap();
    dw_admin
        .execute(
            "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition')",
            QueryParams::None,
        )
        .await
        .unwrap();

    // Passthrough via real `MysqlDorisUpstream` over TCP
    let pass = extract_rows(
        dw_admin
            .query(
                "SELECT region, ROUND(SUM(amount), 2) FROM orders GROUP BY region ORDER BY region",
                QueryParams::None,
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        pass,
        vec![
            vec![SqlValue::Text("APAC".into()), SqlValue::Real(400.0)],
            vec![SqlValue::Text("EMEA".into()), SqlValue::Real(200.0)],
            vec![SqlValue::Text("NA".into()), SqlValue::Real(400.0)],
        ]
    );
    assert_eq!(mock_doris.select_count(), 1);

    // L1 cache hit over Native protocol -> 0 additional upstream queries
    let hit_l1 = extract_rows(
        dw_admin
            .query(
                "SELECT region, ROUND(SUM(amount), 2) FROM orders GROUP BY region ORDER BY region",
                QueryParams::None,
            )
            .await
            .unwrap(),
    );
    assert_eq!(hit_l1, pass);
    assert_eq!(mock_doris.select_count(), 1);

    // Warm p202611 via real streaming `MysqlDorisUpstream` -> Parquet, then run Partial-Hit Hybrid!
    dw_admin
        .execute("WARMUP TABLE orders PARTITION (p202611)", QueryParams::None)
        .await
        .unwrap();
    let count_after_warm = mock_doris.select_count();

    // Query spanning p202611 (L2 Parquet) + p202612 (remote TCP Mock Doris) with fresh SQL
    let hybrid = extract_rows(
        dw_admin
            .query(
                "SELECT region, COUNT(*) AS c, ROUND(SUM(amount), 2) AS s \
                 FROM orders WHERE dt >= '2026-11-01' AND dt < '2027-01-01' \
                 GROUP BY region ORDER BY region",
                QueryParams::None,
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        hybrid,
        vec![
            vec![
                SqlValue::Text("APAC".into()),
                SqlValue::Integer(2),
                SqlValue::Real(400.0),
            ],
            vec![
                SqlValue::Text("EMEA".into()),
                SqlValue::Integer(1),
                SqlValue::Real(200.0),
            ],
            vec![
                SqlValue::Text("NA".into()),
                SqlValue::Integer(1),
                SqlValue::Real(400.0),
            ],
        ]
    );
    assert_eq!(mock_doris.select_count(), count_after_warm + 1);
    assert!(
        mock_doris
            .state
            .lock()
            .queries
            .last()
            .unwrap()
            .contains("PARTITION(`p202612`)"),
        "Hybrid query must fetch only missing p202612 from real TCP Doris"
    );

    // Warm p202612 -> now 100% L2 Local with 0 upstream queries!
    dw_admin
        .execute("WARMUP TABLE orders PARTITION (p202612)", QueryParams::None)
        .await
        .unwrap();
    let count_before_local = mock_doris.select_count();
    let stmt = dw_admin
        .prepare("SELECT id, amount FROM orders WHERE region = ? ORDER BY id")
        .await
        .unwrap();
    let prep_rows = extract_rows(
        dw_admin
            .execute_prepared(&stmt, QueryParams::Positional(vec![SqlValue::Text("APAC".into())]))
            .await
            .unwrap(),
    );
    assert_eq!(
        prep_rows,
        vec![
            vec![SqlValue::Integer(1), SqlValue::Real(100.0)],
            vec![SqlValue::Integer(3), SqlValue::Real(300.0)],
        ]
    );
    assert_eq!(
        mock_doris.select_count(),
        count_before_local,
        "100% L2 prepared query must hit 0 upstream TCP queries"
    );
    dw_admin.close_prepared(stmt).await.unwrap();

    // Grant & RLS for non-admin analyst over Native protocol
    dw_admin
        .execute("GRANT SELECT ON dw.orders TO analyst", QueryParams::None)
        .await
        .unwrap();
    dw_admin
        .execute(
            "CREATE ROW POLICY rls_apac ON dw.orders FOR analyst USING (region = 'APAC')",
            QueryParams::None,
        )
        .await
        .unwrap();
    let ro_dsn = format!("rustsql://analyst:ro_pass@{native_addr}/dw");
    let mut ro = Client::connect(&ro_dsn).await.unwrap();
    assert!(
        ro.execute("EVICT CACHE", QueryParams::None).await.is_err(),
        "non-admin must be blocked from EVICT CACHE"
    );
    assert!(
        ro.query("SHOW RUSTSQL UPSTREAMS", QueryParams::None)
            .await
            .is_err(),
        "non-admin must be blocked from SHOW RUSTSQL UPSTREAMS"
    );
    let ro_rows = extract_rows(
        ro.query("SELECT COUNT(*) FROM orders", QueryParams::None)
            .await
            .unwrap(),
    );
    assert_eq!(ro_rows, vec![vec![SqlValue::Integer(2)]]);

    // 2. Real MySQL Wire Client (`mysql_async`) connecting to RustSQL's `:3307` port!
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(mysql_addr.port())
        .user(Some("admin"))
        .pass(Some("s3cret!"))
        .db_name(Some("dw"));
    let pool = mysql_async::Pool::new(opts);
    let mut conn = pool.get_conn().await.unwrap();

    let tables: Vec<String> = conn.query("SHOW TABLES").await.unwrap();
    assert_eq!(tables, vec!["orders".to_string()]);

    // SHOW TABLE STATUS reports `Engine = DorisCache` and real upstream row count (4)
    let status_rows: Vec<mysql_async::Row> = conn.query("SHOW TABLE STATUS").await.unwrap();
    assert_eq!(status_rows.len(), 1);
    let engine: String = status_rows[0].get("Engine").unwrap();
    let row_cnt: i64 = status_rows[0].get("Rows").unwrap();
    assert_eq!(engine, "DorisCache");
    assert_eq!(row_cnt, 4);

    // information_schema.TABLES reports `ENGINE = DorisCache` & `TABLE_ROWS = 4`
    let is_rows: Vec<(String, String, i64)> = conn
        .query("SELECT TABLE_NAME, ENGINE, TABLE_ROWS FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'dw'")
        .await
        .unwrap();
    assert_eq!(is_rows, vec![("orders".into(), "DorisCache".into(), 4)]);

    // DESCRIBE orders works from zero-row SQLite schema stub
    let desc_rows: Vec<mysql_async::Row> = conn.query("DESCRIBE orders").await.unwrap();
    assert_eq!(desc_rows.len(), 4);

    // SHOW CREATE DATABASE dw reports TYPE DORIS_CACHE
    let create_db: Vec<(String, String)> = conn.query("SHOW CREATE DATABASE dw").await.unwrap();
    assert!(create_db[0].1.contains("TYPE DORIS_CACHE"));

    // SHOW RUSTSQL UPSTREAMS over MySQL wire returns configured upstreams safely
    let mysql_upstreams: Vec<mysql_async::Row> =
        conn.query("SHOW RUSTSQL UPSTREAMS").await.unwrap();
    assert_eq!(mysql_upstreams.len(), 1);
    let up_name: String = mysql_upstreams[0].get("name").unwrap();
    assert_eq!(up_name, "doris_mock");

    // Federated ALTER DATABASE SET passes through MySQL compat without being swallowed!
    conn.query_drop("ALTER DATABASE dw SET (version_poll_secs = 45)")
        .await
        .unwrap();
    let fed_status: Vec<(String, String)> = conn
        .query("SHOW RUSTSQL FEDERATED STATUS")
        .await
        .unwrap();
    assert!(
        fed_status
            .iter()
            .any(|(k, v)| k == "version_poll_secs" && v == "45"),
        "ALTER DATABASE dw SET must apply through MySQL protocol, got: {fed_status:?}"
    );

    // Analytical SELECT over MySQL wire returns exact totals from local L2 cache
    let mysql_agg: Vec<(String, f64)> = conn
        .query("SELECT region, ROUND(SUM(amount), 2) FROM orders GROUP BY region ORDER BY region")
        .await
        .unwrap();
    assert_eq!(
        mysql_agg,
        vec![
            ("APAC".into(), 400.0),
            ("EMEA".into(), 200.0),
            ("NA".into(), 400.0),
        ]
    );

    drop(conn);
    pool.disconnect().await.unwrap();
    server.shutdown().await;
    mock_doris.shutdown();
}

fn reserve_free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn build_cluster_node_cfg(
    data_dir: &Path,
    node_id: u64,
    role: ClusterRole,
    cluster_port: u16,
    peers: Vec<ClusterPeerConfig>,
    bootstrap: bool,
    doris_addr: SocketAddr,
) -> Config {
    let mut cfg = Config::default();
    cfg.server.data_dir = data_dir.to_path_buf();
    cfg.users = vec![UserConfig {
        username: "admin".into(),
        password_hash: hash_password("rustsql"),
        role: UserRole::Admin,
        databases: vec!["*".into()],
    }];
    if role == ClusterRole::Voter {
        cfg.server.native_listen = String::new();
        cfg.server.mysql_listen = String::new();
    } else {
        cfg.server.native_listen = "127.0.0.1:0".into();
        cfg.server.mysql_listen = "127.0.0.1:0".into();
        cfg.upstreams = vec![mock_upstream_config(doris_addr)];
    }
    cfg.sqlite.read_pool_size = 1;
    cfg.sqlite.group_commit_max_wait_us = 1000;
    cfg.cluster = ClusterConfig {
        enabled: true,
        node_id,
        role,
        listen: format!("127.0.0.1:{cluster_port}"),
        advertise_addr: format!("127.0.0.1:{cluster_port}"),
        bootstrap,
        auth_secret: "fed-cluster-secret".into(),
        read_consistency: ReadConsistency::Session,
        heartbeat_interval_ms: 80,
        election_timeout_min_ms: if role == ClusterRole::Voter { 900 } else { 220 },
        election_timeout_max_ms: if role == ClusterRole::Voter { 1500 } else { 420 },
        snapshot_logs_since_last: 500,
        max_in_snapshot_log_to_keep: 5,
        forward_timeout_ms: 10_000,
        sync_read_timeout_ms: 5_000,
        peers,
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
            "cluster did not elect a leader in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn e2e_federated_openraft_3node_cluster_with_voter() {
    let _serial = crate::cluster_ha::CLUSTER_TEST_LOCK.lock().await;
    let mock_doris = MockDorisTcpServer::start().await;

    let d1 = tempdir().unwrap();
    let d2 = tempdir().unwrap();
    let d3 = tempdir().unwrap();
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

    let n1 = start_server(build_cluster_node_cfg(
        d1.path(),
        1,
        ClusterRole::Data,
        p1,
        peers.clone(),
        true,
        mock_doris.addr,
    ))
    .await
    .unwrap();
    let n2 = start_server(build_cluster_node_cfg(
        d2.path(),
        2,
        ClusterRole::Data,
        p2,
        peers.clone(),
        false,
        mock_doris.addr,
    ))
    .await
    .unwrap();
    let n3 = start_server(build_cluster_node_cfg(
        d3.path(),
        3,
        ClusterRole::Voter,
        p3,
        peers,
        false,
        mock_doris.addr,
    ))
    .await
    .unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3], Duration::from_secs(15)).await;
    let (leader_node, follower_node) = if leader_id == 1 {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };

    // 1. Leader executes federated DB & table DDL -> replicates deterministically via OpenRaft
    let mut c_leader = Client::connect(&format!(
        "rustsql://admin:rustsql@{}/default",
        leader_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    c_leader
        .execute(
            "CREATE DATABASE dw TYPE DORIS_CACHE WITH (upstream = 'doris_mock', version_poll_secs = 300)",
            QueryParams::None,
        )
        .await
        .unwrap();
    c_leader
        .execute(
            "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition')",
            QueryParams::None,
        )
        .await
        .unwrap();

    // 2. Data Follower automatically sees `dw` & `orders`, queries & warms its own independent L2 cache,
    //    AND forwards `ALTER DATABASE dw ALTER TABLE orders SET (pinned = true)` to Leader!
    let mut c_follower = Client::connect(&format!(
        "rustsql://admin:rustsql@{}/dw",
        follower_node.native_addr.unwrap()
    ))
    .await
    .unwrap();
    let f_rows = extract_rows(
        c_follower
            .query(
                "/*+ CONSISTENCY(LINEARIZABLE) */ SELECT COUNT(*), ROUND(SUM(amount), 2) FROM orders",
                QueryParams::None,
            )
            .await
            .unwrap(),
    );
    assert_eq!(f_rows, vec![vec![SqlValue::Integer(4), SqlValue::Real(1000.0)]]);

    c_follower
        .execute("WARMUP TABLE orders", QueryParams::None)
        .await
        .unwrap();
    let before_local = mock_doris.select_count();
    let f_local = extract_rows(
        c_follower
            .query(
                "SELECT region, SUM(amount) FROM orders GROUP BY region ORDER BY region",
                QueryParams::None,
            )
            .await
            .unwrap(),
    );
    assert_eq!(f_local.len(), 3);
    assert_eq!(
        mock_doris.select_count(),
        before_local,
        "Follower must serve warmed L2 partitions locally without hitting Doris"
    );

    // Forwarded federated ALTER TABLE from Follower -> Leader -> Raft -> All 3 nodes
    c_follower
        .execute(
            "ALTER DATABASE dw ALTER TABLE orders SET (pinned = true)",
            QueryParams::None,
        )
        .await
        .unwrap();

    // Reject illegal OLTP write on federated DB BEFORE hitting Raft log
    assert!(
        c_follower
            .execute("INSERT INTO orders (id) VALUES (99)", QueryParams::None)
            .await
            .is_err()
    );

    // 3. Voter node (Node 3) replicated metadata cleanly WITHOUT configuring `upstreams`!
    // Wait briefly for voter apply catchup.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(voter_fed) = n3.mgr.get_federated_db("dw")
            && let Some(tbl) = voter_fed.catalog_snapshot().get("orders")
            && tbl.options.pinned
        {
            assert!(voter_fed.is_voter());
            assert!(
                voter_fed
                    .execute_query("SELECT COUNT(*) FROM orders", &QueryParams::None)
                    .await
                    .is_err(),
                "voter must reject direct federated query execution"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "voter did not replicate federated metadata in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    n1.shutdown().await;
    n2.shutdown().await;
    n3.shutdown().await;
    mock_doris.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_mysql_doris_upstream_cos_export_ping_and_max_value() {
    use rustsql_engine::federated::{DorisColumnMeta, DorisUpstream, MysqlDorisUpstream};

    let mock_doris = MockDorisTcpServer::start().await;

    // Build a valid Parquet file that the local HTTP mock COS server will return on GET
    let pq_tmp = tempdir().unwrap();
    let cols = vec![
        DorisColumnMeta {
            name: "id".into(),
            doris_data_type: "bigint".into(),
            doris_column_type: "bigint".into(),
            nullable: false,
            is_key: true,
            comment: String::new(),
            column_default: None,
        },
        DorisColumnMeta {
            name: "dt".into(),
            doris_data_type: "date".into(),
            doris_column_type: "date".into(),
            nullable: false,
            is_key: false,
            comment: String::new(),
            column_default: None,
        },
        DorisColumnMeta {
            name: "region".into(),
            doris_data_type: "varchar".into(),
            doris_column_type: "varchar(32)".into(),
            nullable: true,
            is_key: false,
            comment: String::new(),
            column_default: None,
        },
        DorisColumnMeta {
            name: "amount".into(),
            doris_data_type: "double".into(),
            doris_column_type: "double".into(),
            nullable: true,
            is_key: false,
            comment: String::new(),
            column_default: None,
        },
    ];
    let sample_rows = vec![
        vec![
            SqlValue::Integer(10),
            SqlValue::Text("2026-12-10".into()),
            SqlValue::Text("APAC".into()),
            SqlValue::Real(88.5),
        ],
        vec![
            SqlValue::Integer(11),
            SqlValue::Text("2026-12-11".into()),
            SqlValue::Text("EMEA".into()),
            SqlValue::Real(99.5),
        ],
    ];
    let pq_bytes = {
        use rustsql_engine::federated::doris_client::build_arrow_batch_from_sql_rows;
        let schema = Arc::new(datafusion::arrow::datatypes::Schema::new(
            cols.iter()
                .map(|c| {
                    datafusion::arrow::datatypes::Field::new(
                        &c.name,
                        c.arrow_data_type(),
                        true,
                    )
                })
                .collect::<Vec<_>>(),
        ));
        let batch = build_arrow_batch_from_sql_rows(&schema, &sample_rows, None).unwrap();
        let path = pq_tmp.path().join("doris_export.parquet");
        let f = std::fs::File::create(&path).unwrap();
        let mut w =
            datafusion::parquet::arrow::ArrowWriter::try_new(f, schema, None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
        Arc::new(std::fs::read(&path).unwrap())
    };

    // Local HTTP/1.1 mock COS/S3 server handling GET (200) and DELETE (204)
    let cos_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cos_addr = cos_listener.local_addr().unwrap();
    let deleted_count = Arc::new(AtomicUsize::new(0));
    let bytes_bg = Arc::clone(&pq_bytes);
    let del_bg = Arc::clone(&deleted_count);
    let cos_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = cos_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET ") {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes_bg.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&bytes_bg).await;
            } else if first.starts_with("DELETE ") {
                del_bg.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
            }
            let _ = s.shutdown().await;
        }
    });

    mock_doris
        .state
        .lock()
        .queries
        .push("__COS_URL__:s3://test-bucket/exports/part_0.parquet".into());

    let mut ucfg = mock_upstream_config(mock_doris.addr);
    ucfg.cos_export = rustsql_common::CosExportConfig {
        enabled: true,
        endpoint: format!("http://127.0.0.1:{}", cos_addr.port()),
        region: "ap-shanghai".into(),
        bucket: "test-bucket".into(),
        prefix: "exports".into(),
        access_key: "mock_ak".into(),
        secret_key: "mock_sk".into(),
    };

    let upstream = MysqlDorisUpstream::from_config(&ucfg).unwrap();
    assert!(upstream.upstream_label().contains("doris_mock"));
    upstream.ping().await.unwrap();

    let max_dt = upstream
        .max_column_value("dw_dwd", "dwd_orders", "dt")
        .await
        .unwrap();
    assert_eq!(max_dt.as_deref(), Some("2026-12-18"));

    let out_dir = tempdir().unwrap();
    let loaded = upstream
        .load_to_parquet_segments(
            "dw_dwd",
            "dwd_orders",
            &cols,
            Some("p202612"),
            None,
            out_dir.path(),
            "zstd",
            true, // prefer_cos_export -> exercises real COS OUTFILE -> GET -> repack -> DELETE!
        )
        .await
        .unwrap();
    assert!(loaded.used_cos_export);
    assert_eq!(loaded.row_count, 2);
    assert_eq!(loaded.segments.len(), 1);
    assert!(loaded.disk_bytes > 0);
    let _ = cos_srv.await;
    assert_eq!(deleted_count.load(Ordering::SeqCst), 1);

    mock_doris.shutdown();
}
