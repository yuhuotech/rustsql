use rustsql_client::{Client, ClientPool};
use rustsql_common::{Config, EngineHint, EngineKind, QueryParams, QueryResult};
use rustsql_server::start_server;
use std::process::Command;
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_client_exhaustive_tx_helpers_backup_and_tls() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.olap.min_rows_for_olap = 5;

    let server = start_server(cfg).await.unwrap();
    let addr = server.native_addr.unwrap();
    let dsn = format!("rustsql://root:root@{addr}/default");

    let mut client = Client::connect(&dsn).await.unwrap();

    // 1. execute_batch + params![] + query_scalar + query_row + query_optional + query_map
    client
        .execute_batch(
            "CREATE TABLE rust_items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL);
             INSERT INTO rust_items VALUES (1, 'alpha', 10.5), (2, 'beta', 20.0);",
        )
        .await
        .unwrap();

    let cnt: i64 = client
        .query_scalar("SELECT COUNT(*) FROM rust_items", rustsql_client::params![])
        .await
        .unwrap();
    assert_eq!(cnt, 2);

    let (name, price): (String, f64) = client
        .query_row(
            "SELECT name, price FROM rust_items WHERE id = ?",
            rustsql_client::params![2i64],
            |row| Ok((row.get_by_name("NAME")?, row.get(1)?)),
        )
        .await
        .unwrap();
    assert_eq!(name, "beta");
    assert!((price - 20.0).abs() < 1e-9);

    let missing: Option<String> = client
        .query_optional(
            "SELECT name FROM rust_items WHERE id = ?",
            rustsql_client::params![999i64],
            |row| row.get(0),
        )
        .await
        .unwrap();
    assert_eq!(missing, None);

    // 2. RAII Transaction drop auto-rollback
    {
        let mut tx = client.begin_immediate().await.unwrap();
        tx.execute(
            "INSERT INTO rust_items VALUES (?, ?, ?)",
            rustsql_client::params![99i64, "dropped_tx", 1.0],
        )
        .await
        .unwrap();
    }
    let after_drop: i64 = client
        .query_scalar(
            "SELECT COUNT(*) FROM rust_items WHERE id = 99",
            QueryParams::None,
        )
        .await
        .unwrap();
    assert_eq!(after_drop, 0, "dropped Transaction must auto-rollback");
    assert!(!client.in_transaction());

    // 3. RAII Transaction commit + nested Savepoint drop auto-rollback + explicit commit
    {
        let mut tx = client.begin().await.unwrap();
        tx.execute(
            "INSERT INTO rust_items VALUES (?, ?, ?)",
            rustsql_client::params![3i64, "gamma", 30.0],
        )
        .await
        .unwrap();

        {
            let mut sp_drop = tx.savepoint("sp_abort").await.unwrap();
            sp_drop
                .execute(
                    "INSERT INTO rust_items VALUES (?, ?, ?)",
                    rustsql_client::params![4i64, "rolled_back_sp", 40.0],
                )
                .await
                .unwrap();
        }

        {
            let mut sp_ok = tx.savepoint("sp_keep").await.unwrap();
            sp_ok
                .execute(
                    "INSERT INTO rust_items VALUES (?, ?, ?)",
                    rustsql_client::params![5i64, "delta", 50.0],
                )
                .await
                .unwrap();
            sp_ok.commit().await.unwrap();
        }

        tx.commit().await.unwrap();
    }

    let names: Vec<String> = client
        .query_map(
            "SELECT name FROM rust_items ORDER BY id",
            QueryParams::None,
            |row| row.get(0),
        )
        .await
        .unwrap();
    assert_eq!(names, vec!["alpha", "beta", "gamma", "delta"]);

    // Verify OLAP matches exact committed state (savepoint rollback did not leak!)
    let olap_cnt: i64 = match client
        .query_with_hint(
            "SELECT COUNT(*) FROM rust_items",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap()
    {
        QueryResult::Rows { rows, engine, .. } => {
            assert_eq!(engine, EngineKind::Olap);
            rows[0][0].as_i64().unwrap()
        }
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(olap_cnt, 4);
    assert_eq!(client.last_engine(), EngineKind::Olap);

    // 4. Online serialize() and backup()
    let raw = client.serialize().await.unwrap();
    assert!(raw.starts_with(b"SQLite format 3\0"));

    let backup_path = dir.path().join("rust_backup.db");
    let written = client.backup(&backup_path).await.unwrap();
    assert_eq!(written as usize, raw.len());
    let disk_bytes = std::fs::read(&backup_path).unwrap();
    assert!(disk_bytes.starts_with(b"SQLite format 3\0"));

    // 4b. FIX-09: Savepoint name stack & failed multi-statement tx tracking
    client.execute("SAVEPOINT sp_outer", QueryParams::None).await.unwrap();
    assert!(client.in_transaction());
    client.execute("SAVEPOINT sp_inner", QueryParams::None).await.unwrap();
    client.execute("RELEASE sp_outer", QueryParams::None).await.unwrap();
    assert!(
        !client.in_transaction(),
        "FIX-09: RELEASE sp_outer must pop nested sp_inner and clear in_transaction()"
    );
    assert!(
        client
            .execute_batch("BEGIN; SELECT * FROM missing_tbl_fix09;")
            .await
            .is_err()
    );
    assert!(
        client.in_transaction(),
        "FIX-09: failed multi-statement script after BEGIN must keep in_transaction() = true"
    );
    client.execute("ROLLBACK", QueryParams::None).await.unwrap();
    assert!(!client.in_transaction());

    server.shutdown().await;

    // 5. Real end-to-end TLS test with proper CA -> leaf server cert chain (IP:127.0.0.1 SAN)
    let openssl_ok = Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if openssl_ok {
        run_ca_tls_and_mysql_upgrade_checks().await;
    }
}

async fn run_ca_tls_and_mysql_upgrade_checks() {
    let tls_dir = tempdir().unwrap();
    let ca_key = tls_dir.path().join("ca.key");
    let ca_cert = tls_dir.path().join("ca.crt");
    let srv_key = tls_dir.path().join("server.key");
    let srv_csr = tls_dir.path().join("server.csr");
    let srv_cert = tls_dir.path().join("server.crt");
    let ext_file = tls_dir.path().join("ext.cnf");
    std::fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();

    let ca_gen = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=RustSQL Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ])
        .output()
        .unwrap();
    assert!(
        ca_gen.status.success(),
        "openssl CA gen failed: {}",
        String::from_utf8_lossy(&ca_gen.stderr)
    );

    let csr_gen = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(csr_gen.status.success());

    let sign = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "openssl leaf sign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    let mut tls_cfg = Config::default();
    tls_cfg.server.data_dir = tls_dir.path().join("data");
    tls_cfg.server.native_listen = "127.0.0.1:0".to_string();
    tls_cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    tls_cfg.tls.enabled = true;
    tls_cfg.tls.cert_path = srv_cert.to_string_lossy().into_owned();
    tls_cfg.tls.key_path = srv_key.to_string_lossy().into_owned();
    tls_cfg.users.push(rustsql_common::UserConfig {
        username: "mysql_tls_user".to_string(),
        password_hash: rustsql_common::auth::hash_password(""),
        role: rustsql_common::UserRole::Admin,
        databases: vec!["*".to_string()],
    });

    let tls_server = start_server(tls_cfg).await.unwrap();
    let tls_addr = tls_server.native_addr.unwrap();
    let mysql_tls_addr = tls_server.mysql_addr.unwrap();
    let tls_dsn = format!("rustsql://root:root@{tls_addr}/default?tls=require");

    // Plain connect must refuse tls=require without CA config
    assert!(Client::connect(&tls_dsn).await.is_err());

    // Verified TLS connect + ClientPool over TLS trusting ca.crt
    let mut tls_client = Client::connect_with_ca_pem(&tls_dsn, &ca_cert)
        .await
        .unwrap();
    let v: i64 = tls_client
        .query_scalar("SELECT 42", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(v, 42);

    let tls_pool = ClientPool::new_with_ca_pem(&tls_dsn, 2, &ca_cert).unwrap();
    let mut pooled = tls_pool.get().await.unwrap();
    pooled.ping().await.unwrap();
    let v2: i64 = pooled
        .query_scalar("SELECT 7 * 6", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(v2, 42);

    // Verify tls=insecure connects directly without CA PEM
    let insecure_dsn = format!("rustsql://root:root@{tls_addr}/default?tls=insecure");
    let mut insecure_client = Client::connect(&insecure_dsn).await.unwrap();
    let v3: i64 = insecure_client
        .query_scalar("SELECT 99", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(v3, 99);

    // FIX-06b: tls=prefer with an untrusted CA must fail closed on TLS certificate verification
    // instead of silently falling back to a plaintext connection attempt.
    let wrong_ca_key = tls_dir.path().join("wrong_ca.key");
    let wrong_ca_cert = tls_dir.path().join("wrong_ca.crt");
    let wrong_ca_gen = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            wrong_ca_key.to_str().unwrap(),
            "-out",
            wrong_ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=WrongCA",
        ])
        .output()
        .unwrap();
    assert!(wrong_ca_gen.status.success());
    let wrong_prefer_dsn = format!(
        "rustsql://root:root@{tls_addr}/default?tls=prefer&ca_pem={}",
        wrong_ca_cert.to_str().unwrap()
    );
    let wrong_prefer_err = Client::connect(&wrong_prefer_dsn)
        .await
        .err()
        .expect("tls=prefer with untrusted CA must fail");
    let err_str = wrong_prefer_err.to_string();
    assert!(
        err_str.contains("TLS handshake failed"),
        "tls=prefer with untrusted CA must fail directly at TLS verification, not fall back to plaintext; got: {err_str}"
    );

    verify_mysql_ssl_upgrade(mysql_tls_addr, &ca_cert).await;

    drop(tls_client);
    drop(pooled);
    drop(tls_pool);
    drop(insecure_client);
    tls_server.shutdown().await;
}

async fn verify_mysql_ssl_upgrade(mysql_tls_addr: std::net::SocketAddr, ca_cert: &std::path::Path) {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut tcp = TcpStream::connect(mysql_tls_addr).await.unwrap();
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr).await.unwrap();
    let plen = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut hs = vec![0u8; plen];
    tcp.read_exact(&mut hs).await.unwrap();
    let nul_pos = hs[1..].iter().position(|&b| b == 0).unwrap() + 1;
    let cap_low_off = nul_pos + 1 + 4 + 8 + 1;
    let cap_low = u16::from_le_bytes([hs[cap_low_off], hs[cap_low_off + 1]]) as u32;
    assert_ne!(cap_low & 0x0800, 0, "MySQL server must advertise CLIENT_SSL");

    // Send 32-byte SSLRequest (seq=1)
    let mut ssl_req = Vec::with_capacity(36);
    ssl_req.extend_from_slice(&[32, 0, 0, 1]);
    let client_flags: u32 = 0x0000_0200 | 0x0000_0800 | 0x0000_8000 | 0x0008_0000;
    ssl_req.extend_from_slice(&client_flags.to_le_bytes());
    ssl_req.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    ssl_req.push(45); // utf8mb4
    ssl_req.extend_from_slice(&[0u8; 23]);
    tcp.write_all(&ssl_req).await.unwrap();

    // Perform real CA-verified TLS handshake
    let mut root_store = rustls::RootCertStore::empty();
    let ca_bytes = std::fs::read(ca_cert).unwrap();
    let mut ca_reader = std::io::BufReader::new(ca_bytes.as_slice());
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        root_store.add(cert.unwrap()).unwrap();
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls_stream = connector.connect(sni, tcp).await.unwrap();

    // Send HandshakeResponse41 (seq=2) for empty-password user
    let mut resp = Vec::new();
    resp.extend_from_slice(&client_flags.to_le_bytes());
    resp.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    resp.push(45);
    resp.extend_from_slice(&[0u8; 23]);
    resp.extend_from_slice(b"mysql_tls_user\0");
    resp.push(0); // 0-length auth response for empty password
    resp.extend_from_slice(b"mysql_native_password\0");
    let rlen = resp.len();
    let rhdr = [
        (rlen & 0xff) as u8,
        ((rlen >> 8) & 0xff) as u8,
        ((rlen >> 16) & 0xff) as u8,
        2,
    ];
    tls_stream.write_all(&rhdr).await.unwrap();
    tls_stream.write_all(&resp).await.unwrap();
    tls_stream.flush().await.unwrap();

    // Expect OK packet (0x00)
    tls_stream.read_exact(&mut hdr).await.unwrap();
    let ok_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut ok_body = vec![0u8; ok_len];
    tls_stream.read_exact(&mut ok_body).await.unwrap();
    assert_eq!(ok_body[0], 0x00, "MySQL TLS auth must succeed with OK packet");

    // Send COM_PING (0x0e) over TLS and expect OK packet
    tls_stream.write_all(&[1, 0, 0, 0, 0x0e]).await.unwrap();
    tls_stream.flush().await.unwrap();
    tls_stream.read_exact(&mut hdr).await.unwrap();
    let ping_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut ping_body = vec![0u8; ping_len];
    tls_stream.read_exact(&mut ping_body).await.unwrap();
    assert_eq!(ping_body[0], 0x00, "MySQL COM_PING over TLS must return OK");
}
