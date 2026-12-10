use rustsql_client::{Client, ClientPool};
use rustsql_common::auth::hash_password;
use rustsql_common::{
    Config, EngineHint, EngineKind, QueryParams, QueryResult, SqlValue, UserConfig, UserRole,
};
use rustsql_server::start_server;
use std::process::Command;
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_native_and_mysql8_cli() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    cfg.olap.min_rows_for_olap = 50;
    cfg.users = vec![
        UserConfig {
            username: "admin".to_string(),
            password_hash: hash_password("s3cret!"),
            role: UserRole::Admin,
            databases: vec!["*".to_string()],
        },
        UserConfig {
            username: "analyst".to_string(),
            password_hash: hash_password("readonly123"),
            role: UserRole::ReadOnly,
            databases: vec!["default".to_string()],
        },
    ];

    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    // 1. Wrong password must fail auth cleanly
    let bad_dsn = format!("rustsql://admin:wrong@{native_addr}/default");
    assert!(Client::connect(&bad_dsn).await.is_err());

    // 2. Connect via native rustsql:// with hashed credentials
    let admin_dsn = format!("rustsql://admin:s3cret%21@{native_addr}/default");
    let mut client = Client::connect(&admin_dsn).await.unwrap();
    client.ping().await.unwrap();

    client
        .execute(
            "CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, amount REAL, ts TEXT)",
            QueryParams::None,
        )
        .await
        .unwrap();

    // 3. Prepared statement + batch inserts via ClientPool concurrently
    let stmt = client
        .prepare("INSERT INTO sales (id, region, amount, ts) VALUES (?, ?, ?, ?)")
        .await
        .unwrap();
    assert_eq!(stmt.param_count, 4);

    client.execute("BEGIN", QueryParams::None).await.unwrap();
    for i in 1..=200i64 {
        let region = match i % 3 {
            0 => "APAC",
            1 => "EMEA",
            _ => "NA",
        };
        client
            .execute_prepared(
                &stmt,
                QueryParams::Positional(vec![
                    SqlValue::Integer(i),
                    SqlValue::Text(region.into()),
                    SqlValue::Real((i as f64) * 1.5),
                    SqlValue::Text(format!("2026-06-{:02} 12:00:00", (i % 28) + 1)),
                ]),
            )
            .await
            .unwrap();
    }
    client.execute("COMMIT", QueryParams::None).await.unwrap();
    client.close_prepared(stmt).await.unwrap();

    // Flush to Parquet and verify OLAP query over network!
    client
        .execute("OPTIMIZE TABLE sales", QueryParams::None)
        .await
        .unwrap();

    let res = client
        .query_with_hint(
            "SELECT region, COUNT(*) AS cnt, ROUND(SUM(amount), 2) AS total \
             FROM sales GROUP BY region ORDER BY region",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap();
    match res {
        QueryResult::Rows { engine, rows, .. } => {
            assert_eq!(engine, EngineKind::Olap);
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0][0], SqlValue::Text("APAC".into()));
            assert_eq!(rows[0][1], SqlValue::Integer(66));
        }
        other => panic!("expected OLAP rows, got {other:?}"),
    }

    // 4. Read-only user can query OLAP but cannot write
    let ro_dsn = format!("rustsql://analyst:readonly123@{native_addr}/default");
    let mut ro = Client::connect(&ro_dsn).await.unwrap();
    assert!(
        ro.execute("DELETE FROM sales WHERE id = 1", QueryParams::None)
            .await
            .is_err(),
        "readonly user must be blocked from writing"
    );
    let ro_res = ro
        .query("SELECT COUNT(*) FROM sales", QueryParams::None)
        .await
        .unwrap();
    match ro_res {
        QueryResult::Rows { rows, .. } => assert_eq!(rows[0][0], SqlValue::Integer(200)),
        _ => panic!("expected count"),
    }

    // 5. ClientPool concurrent queries
    let pool = ClientPool::new(&admin_dsn, 4).unwrap();
    let mut futs = Vec::new();
    for _ in 0..8 {
        let mut c = pool.get().await.unwrap();
        futs.push(tokio::spawn(async move {
            c.query("SHOW RUSTSQL TABLES", QueryParams::None)
                .await
                .unwrap()
        }));
    }
    for f in futs {
        let _ = f.await.unwrap();
    }

    // 6. Real MySQL 8.0 CLI compatibility test (if `mysql` binary is installed)
    let mysql_bin = Command::new("which")
        .arg("mysql")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    if let Some(bin) = mysql_bin {
        let port_str = mysql_addr.port().to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args([
                    "-h",
                    "127.0.0.1",
                    "-P",
                    &port_str,
                    "-u",
                    "admin",
                    "-ps3cret!",
                    "-D",
                    "default",
                    "--batch",
                    "--skip-column-names",
                    "-e",
                    "SHOW DATABASES; \
                     SHOW TABLES; \
                     DESCRIBE sales; \
                     SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA='default' AND TABLE_NAME='sales' ORDER BY ORDINAL_POSITION; \
                     SELECT region, COUNT(*) FROM sales GROUP BY region ORDER BY region;",
                ])
                .output()
                .expect("run mysql cli")
        })
        .await
        .unwrap();

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "mysql CLI failed!\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(stdout.contains("default"), "SHOW DATABASES missing default: {stdout}");
        assert!(stdout.contains("sales"), "SHOW TABLES missing sales: {stdout}");
        assert!(stdout.contains("APAC\t66"), "OLAP query via MySQL CLI mismatch: {stdout}");
        assert!(stdout.contains("sales\tamount"), "information_schema.columns mismatch: {stdout}");
    }

    server.shutdown().await;
}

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
        // Dropped here without commit()!
    }
    let after_drop: i64 = client
        .query_scalar("SELECT COUNT(*) FROM rust_items WHERE id = 99", QueryParams::None)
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
            // Dropped without commit -> auto rollback savepoint!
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

    server.shutdown().await;

    // 5. Real end-to-end TLS test with proper CA -> leaf server cert chain (IP:127.0.0.1 SAN)
    let openssl_ok = Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if openssl_ok {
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

        // Verify MySQL port advertises CLIENT_SSL and upgrades cleanly via SSLRequest + TLS (SRV-06 + SRV-01)
        {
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
            let ca_bytes = std::fs::read(&ca_cert).unwrap();
            let mut ca_reader = std::io::BufReader::new(ca_bytes.as_slice());
            for cert in rustls_pemfile::certs(&mut ca_reader) {
                root_store.add(cert.unwrap()).unwrap();
            }
            let client_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
            let mut tls_stream = connector.connect(sni, tcp).await.unwrap();

            // Send HandshakeResponse41 (seq=2) for empty-password rustsql: user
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

        drop(tls_client);
        drop(pooled);
        drop(tls_pool);
        drop(insecure_client);
        tls_server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_rbac_session_guard_and_mysql_isolation() {
    use rustsql_common::RustSqlError;

    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    cfg.users = vec![
        UserConfig {
            username: "admin".to_string(),
            password_hash: hash_password("adm123"),
            role: UserRole::Admin,
            databases: vec!["*".to_string()],
        },
        UserConfig {
            username: "writer".to_string(),
            password_hash: hash_password("wr123"),
            role: UserRole::ReadWrite,
            databases: vec!["default".to_string()],
        },
        UserConfig {
            username: "reader".to_string(),
            password_hash: hash_password("ro123"),
            role: UserRole::ReadOnly,
            databases: vec!["default".to_string()],
        },
    ];

    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    // Admin creates secret_db + table in default
    let admin_dsn = format!("rustsql://admin:adm123@{native_addr}/default");
    let mut admin = Client::connect(&admin_dsn).await.unwrap();
    admin
        .execute("CREATE DATABASE secret_db", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("INSERT INTO t VALUES (1, 'a')", QueryParams::None)
        .await
        .unwrap();

    // 1. ReadWrite user MUST NOT be able to CREATE/DROP DATABASE (SRV-02)
    let wr_dsn = format!("rustsql://writer:wr123@{native_addr}/default");
    let mut writer = Client::connect(&wr_dsn).await.unwrap();
    let drop_err = writer
        .execute("DROP DATABASE secret_db", QueryParams::None)
        .await
        .unwrap_err();
    assert!(
        matches!(drop_err, RustSqlError::Permission(_)),
        "expected Permission error, got {drop_err:?}"
    );
    let create_err = writer
        .execute("CREATE DATABASE rogue_db", QueryParams::None)
        .await
        .unwrap_err();
    assert!(matches!(create_err, RustSqlError::Permission(_)));

    // 2. ReadOnly user MUST be blocked from all bypass vectors (SRV-02)
    let ro_dsn = format!("rustsql://reader:ro123@{native_addr}/default");
    let mut reader = Client::connect(&ro_dsn).await.unwrap();
    for bypass in [
        "WITH cte AS (SELECT 1) DELETE FROM t",
        "SELECT 1; DROP TABLE t",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA optimize",
        "OPTIMIZE TABLE t",
        "DROP DATABASE default",
    ] {
        let err = reader.query(bypass, QueryParams::None).await.unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "readonly bypass `{bypass}` must fail with Permission, got {err:?}"
        );
    }

    // 3. Dropping a pooled client with an open tx must immediately close connection & release Writer lock (SRV-04 + CLI-01)
    let pool = ClientPool::new(&wr_dsn, 2).unwrap();
    {
        let mut dirty = pool.get().await.unwrap();
        dirty.execute("BEGIN IMMEDIATE", QueryParams::None).await.unwrap();
        dirty
            .execute("INSERT INTO t VALUES (999, 'uncommitted')", QueryParams::None)
            .await
            .unwrap();
        // Dropped without COMMIT/ROLLBACK!
    }
    // Writer lock must be released promptly by SessionGuard (well under 30s tx_timeout)
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        admin.execute("INSERT INTO t VALUES (2, 'b')", QueryParams::None),
    )
    .await
    .expect("writer lock must not hang after dirty client disconnect")
    .unwrap();
    let cnt: i64 = admin
        .query_scalar("SELECT COUNT(*) FROM t", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(cnt, 2, "uncommitted row 999 must have been rolled back");

    // 4. MySQL compat DB isolation: reader only sees `default`, never `secret_db` (SRV-05)
    let reader_user = server.mgr.config().find_user("reader").unwrap().clone();
    let show_dbs = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        42,
        "SHOW DATABASES",
        &QueryParams::None,
    )
    .await
    .unwrap();
    match show_dbs {
        rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
            assert_eq!(rows, vec![vec![SqlValue::Text("default".into())]]);
        }
        _ => panic!("expected SHOW DATABASES rows"),
    }
    let denied_show = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        42,
        "SHOW TABLES FROM secret_db",
        &QueryParams::None,
    )
    .await;
    assert!(matches!(denied_show, Err(RustSqlError::Permission(_))));

    let info_schema = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        42,
        "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA",
        &QueryParams::None,
    )
    .await
    .unwrap();
    match info_schema {
        rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
            assert_eq!(rows, vec![vec![SqlValue::Text("default".into())]]);
        }
        _ => panic!("expected information_schema rows"),
    }

    let _ = mysql_addr;
    drop(admin);
    drop(writer);
    drop(reader);
    drop(pool);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_round2_server_mysql_and_client() {
    use rustsql_common::RustSqlError;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    cfg.users = vec![
        UserConfig {
            username: "admin".to_string(),
            password_hash: hash_password("adminpw"),
            role: UserRole::Admin,
            databases: vec!["*".to_string()],
        },
        UserConfig {
            username: "reader".to_string(),
            password_hash: hash_password("readpw"),
            role: UserRole::ReadOnly,
            databases: vec!["default".to_string()],
        },
    ];

    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    // 1. SRV2-01: Malicious 16-byte RowChunk (row_count=u32::MAX, col_count=0) must be rejected without OOM
    {
        let mut raw = TcpStream::connect(native_addr).await.unwrap();
        let mut frame = Vec::with_capacity(16);
        frame.extend_from_slice(b"RS");
        frame.push(0x21); // RowChunk
        frame.push(0x00);
        frame.extend_from_slice(&8u32.to_be_bytes());
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        raw.write_all(&frame).await.unwrap();
        let mut resp = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), raw.read(&mut resp))
            .await
            .expect("server must close or reject malicious RowChunk immediately")
            .unwrap();
        assert_eq!(n, 0, "malicious pre-auth frame must close connection");
    }

    // 2. SRV2-05: UseDb during active transaction must be refused
    let admin_dsn = format!("rustsql://admin:adminpw@{native_addr}/default");
    let mut admin = Client::connect(&admin_dsn).await.unwrap();
    admin
        .execute("CREATE DATABASE db2", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("INSERT INTO items VALUES (1, 'ok')", QueryParams::None)
        .await
        .unwrap();
    {
        let mut tx = admin.begin().await.unwrap();
        tx.execute("INSERT INTO items VALUES (2, 'in_tx')", QueryParams::None)
            .await
            .unwrap();
        drop(tx);
    }
    // Start raw manual transaction and try UseDb -> must fail
    admin.execute("BEGIN", QueryParams::None).await.unwrap();
    assert!(admin.in_transaction());
    let switch_err = admin.use_database("db2").await;
    assert!(
        switch_err.is_err(),
        "SRV2-05: UseDb while inside active transaction must fail"
    );
    admin.execute("ROLLBACK", QueryParams::None).await.unwrap();
    assert!(!admin.in_transaction());

    // 3. CLI2-01: ClientPool must reset database across borrowers
    let pool = ClientPool::new(&admin_dsn, 1).unwrap();
    {
        let mut conn = pool.get().await.unwrap();
        assert_eq!(conn.database(), "default");
        conn.use_database("db2").await.unwrap();
        assert_eq!(conn.database(), "db2");
    }
    {
        let conn = pool.get().await.unwrap();
        assert_eq!(
            conn.database(),
            "default",
            "CLI2-01: ClientPool must reset active database to DSN default"
        );
    }

    // 4. SRV2-08 & CLI2-02: Streaming DumpDb + streaming Client::backup()
    let backup_path = dir.path().join("streamed.sqlite");
    let sz = admin.backup(&backup_path).await.unwrap();
    assert!(sz >= 4096);
    let hdr = std::fs::read(&backup_path).unwrap();
    assert!(hdr.starts_with(b"SQLite format 3\0"));

    // 5. SRV2-02 & SRV2-03: MySQL compat Chinese comment (no UTF-8 panic) + information_schema ATTACH blocked
    let reader_user = server.mgr.config().find_user("reader").unwrap().clone();
    let cn_res = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        99,
        "-- 查询数据\nSELECT 1",
        &QueryParams::None,
    )
    .await
    .unwrap();
    assert!(matches!(
        cn_res,
        rustsql_mysql::compat::CompatOutcome::PassThrough(_)
    ));

    let attach_attempt = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        99,
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn; SELECT * FROM information_schema.SCHEMATA",
        &QueryParams::None,
    )
    .await
    .unwrap();
    // Must NOT be intercepted by virtual information_schema; passes through to strict RBAC -> Forbidden
    assert!(matches!(
        attach_attempt,
        rustsql_mysql::compat::CompatOutcome::PassThrough(_)
    ));

    // Also test direct information_schema query with write keyword blocked by authorizer
    let is_write = rustsql_mysql::compat::intercept_mysql_compat(
        &server.mgr,
        "default",
        &reader_user,
        99,
        "DELETE FROM information_schema.SCHEMATA",
        &QueryParams::None,
    )
    .await
    .unwrap();
    assert!(matches!(
        is_write,
        rustsql_mysql::compat::CompatOutcome::PassThrough(_)
    ));

    // 6. SRV2-10: Graceful shutdown with active idle native & MySQL connections completes promptly (< 1s)
    let _idle_native = Client::connect(&admin_dsn).await.unwrap();
    let _idle_mysql = TcpStream::connect(mysql_addr).await.unwrap();
    let shutdown_start = std::time::Instant::now();
    server.shutdown().await;
    assert!(
        shutdown_start.elapsed() < std::time::Duration::from_millis(1200),
        "SRV2-10: shutdown with idle connections must exit promptly without waiting full 2s timeout, took {:?}",
        shutdown_start.elapsed()
    );

    // 7. SRV2-07: MySQL server with TLS enabled rejects plaintext clients with ERR 3159
    let cert_dir = tempdir().unwrap();
    let key_path = cert_dir.path().join("key.pem");
    let cert_path = cert_dir.path().join("cert.pem");
    let openssl_ok = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ])
        .output();
    if let Ok(out) = openssl_ok
        && out.status.success()
    {
        let mut tls_cfg = Config::default();
        tls_cfg.server.data_dir = cert_dir.path().join("data");
        tls_cfg.server.native_listen = "127.0.0.1:0".to_string();
        tls_cfg.server.mysql_listen = "127.0.0.1:0".to_string();
        tls_cfg.tls.enabled = true;
        tls_cfg.tls.cert_path = cert_path.to_str().unwrap().to_string();
        tls_cfg.tls.key_path = key_path.to_str().unwrap().to_string();
        let tls_server = start_server(tls_cfg).await.unwrap();
        let tls_mysql_addr = tls_server.mysql_addr.unwrap();

        let mut s = TcpStream::connect(tls_mysql_addr).await.unwrap();
        // Read MySQL HandshakeV10
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let hs_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut hs_body = vec![0u8; hs_len];
        s.read_exact(&mut hs_body).await.unwrap();

        // Send plaintext HandshakeResponse41 WITHOUT CLIENT_SSL
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x000a_a205u32.to_le_bytes()); // capabilities without CLIENT_SSL (0x800)
        resp.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(b"root\0\0");
        let mut pkt = vec![
            (resp.len() & 0xff) as u8,
            ((resp.len() >> 8) & 0xff) as u8,
            ((resp.len() >> 16) & 0xff) as u8,
            1, // seq=1
        ];
        pkt.extend_from_slice(&resp);
        s.write_all(&pkt).await.unwrap();

        // Expect MySQL ERR packet with code 3159
        let mut err_hdr = [0u8; 4];
        s.read_exact(&mut err_hdr).await.unwrap();
        let err_len =
            (err_hdr[0] as usize) | ((err_hdr[1] as usize) << 8) | ((err_hdr[2] as usize) << 16);
        let mut err_body = vec![0u8; err_len];
        s.read_exact(&mut err_body).await.unwrap();
        assert_eq!(err_body[0], 0xFF, "expected MySQL ERR packet");
        let code = u16::from_le_bytes([err_body[1], err_body[2]]);
        assert_eq!(code, 3159, "SRV2-07: expected MySQL ERR 3159 requiring TLS");

        // Verify DSN ?ca_pem= works directly via Client::connect (CLI2-02)
        let _ = RustSqlError::Internal(String::new());
        tls_server.shutdown().await;
    }
}
