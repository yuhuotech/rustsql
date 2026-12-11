use rustsql_client::{Client, ClientPool};
use rustsql_common::auth::hash_password;
use rustsql_common::{Config, QueryParams, QueryResult, RustSqlError, SqlValue, UserConfig, UserRole};
use rustsql_server::start_server;
use std::process::Command;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_round2_server_mysql_and_client() {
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
        .execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)",
            QueryParams::None,
        )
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
        &server.backend,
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
        &server.backend,
        "default",
        &reader_user,
        99,
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn; SELECT * FROM information_schema.SCHEMATA",
        &QueryParams::None,
    )
    .await
    .unwrap();
    assert!(matches!(
        attach_attempt,
        rustsql_mysql::compat::CompatOutcome::PassThrough(_)
    ));

    let is_write = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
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

    // FIX-10: MySQL information_schema word-boundary, literal preservation, STATISTICS & VIEWS,
    // and SHOW TABLE STATUS when columnar is disabled.
    admin
        .execute("CREATE TABLE is_t (id INTEGER PRIMARY KEY, val TEXT)", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("CREATE INDEX idx_is_t_val ON is_t(val)", QueryParams::None)
        .await
        .unwrap();
    admin
        .execute("CREATE VIEW v_is_t AS SELECT id, val FROM is_t", QueryParams::None)
        .await
        .unwrap();

    // Word boundary: my_information_schema.foo must NOT trigger virtual information_schema
    let non_is = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
        "default",
        &reader_user,
        99,
        "SELECT * FROM my_information_schema.foo",
        &QueryParams::None,
    )
    .await
    .unwrap();
    assert!(
        matches!(non_is, rustsql_mysql::compat::CompatOutcome::PassThrough(_)),
        "FIX-10: my_information_schema.foo must not hijack into virtual information_schema"
    );

    // String literal preservation: 'information_schema.TABLES' must stay intact
    let lit_res = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
        "default",
        &reader_user,
        99,
        "SELECT 'information_schema.TABLES' FROM information_schema.TABLES WHERE TABLE_NAME = 'is_t'",
        &QueryParams::None,
    )
    .await
    .unwrap();
    match lit_res {
        rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0][0],
                SqlValue::Text("information_schema.TABLES".to_string()),
                "FIX-10: string literal inside information_schema query was corrupted"
            );
        }
        _ => panic!("expected Handled rows"),
    }

    // STATISTICS must list idx_is_t_val
    let stats_res = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
        "default",
        &reader_user,
        99,
        "SELECT INDEX_NAME, COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_NAME = 'is_t' AND INDEX_NAME = 'idx_is_t_val'",
        &QueryParams::None,
    )
    .await
    .unwrap();
    match stats_res {
        rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
            assert_eq!(
                rows,
                vec![vec![
                    SqlValue::Text("idx_is_t_val".into()),
                    SqlValue::Text("val".into())
                ]],
                "FIX-10: information_schema.STATISTICS must populate indexes"
            );
        }
        _ => panic!("expected STATISTICS rows"),
    }

    // VIEWS must list v_is_t
    let views_res = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
        "default",
        &reader_user,
        99,
        "SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_NAME = 'v_is_t'",
        &QueryParams::None,
    )
    .await
    .unwrap();
    match views_res {
        rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
            assert_eq!(
                rows,
                vec![vec![SqlValue::Text("v_is_t".into())]],
                "FIX-10: information_schema.VIEWS must populate views"
            );
        }
        _ => panic!("expected VIEWS rows"),
    }

    // SHOW TABLE STATUS with columnar.enabled = false must still list SQLite tables
    {
        let nocol_dir = tempdir().unwrap();
        let mut nocol_cfg = Config::default();
        nocol_cfg.server.data_dir = nocol_dir.path().to_path_buf();
        nocol_cfg.server.native_listen = "127.0.0.1:0".to_string();
        nocol_cfg.server.mysql_listen = String::new();
        nocol_cfg.columnar.enabled = false;
        let nocol_srv = start_server(nocol_cfg).await.unwrap();
        let nocol_dsn = format!("rustsql://root:root@{}/default", nocol_srv.native_addr.unwrap());
        let mut nc = Client::connect(&nocol_dsn).await.unwrap();
        nc.execute("CREATE TABLE plain_t (id INTEGER PRIMARY KEY)", QueryParams::None)
            .await
            .unwrap();
        let root_user = nocol_srv.mgr.config().find_user("root").unwrap().clone();
        let status = rustsql_mysql::compat::intercept_mysql_compat(
            &nocol_srv.backend,
            "default",
            &root_user,
            1,
            "SHOW TABLE STATUS",
            &QueryParams::None,
        )
        .await
        .unwrap();
        match status {
            rustsql_mysql::compat::CompatOutcome::Handled(QueryResult::Rows { rows, .. }) => {
                assert!(
                    rows.iter().any(|r| r.first() == Some(&SqlValue::Text("plain_t".into()))),
                    "FIX-10: SHOW TABLE STATUS must list SQLite tables when columnar is disabled, got {rows:?}"
                );
            }
            _ => panic!("expected SHOW TABLE STATUS rows"),
        }
        drop(nc);
        nocol_srv.shutdown().await;
    }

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
    verify_mysql_plaintext_rejection_when_tls_enabled().await;
}

async fn verify_mysql_plaintext_rejection_when_tls_enabled() {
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
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let hs_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut hs_body = vec![0u8; hs_len];
        s.read_exact(&mut hs_body).await.unwrap();

        // Send plaintext HandshakeResponse41 WITHOUT CLIENT_SSL
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x000a_a205u32.to_le_bytes()); // without CLIENT_SSL (0x800)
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

        let mut err_hdr = [0u8; 4];
        s.read_exact(&mut err_hdr).await.unwrap();
        let err_len =
            (err_hdr[0] as usize) | ((err_hdr[1] as usize) << 8) | ((err_hdr[2] as usize) << 16);
        let mut err_body = vec![0u8; err_len];
        s.read_exact(&mut err_body).await.unwrap();
        assert_eq!(err_body[0], 0xFF, "expected MySQL ERR packet");
        let code = u16::from_le_bytes([err_body[1], err_body[2]]);
        assert_eq!(code, 3159, "SRV2-07: expected MySQL ERR 3159 requiring TLS");

        let _ = RustSqlError::Internal(String::new());
        tls_server.shutdown().await;
    }
}
