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
        tls_cfg.server.mysql_listen = String::new();
        tls_cfg.tls.enabled = true;
        tls_cfg.tls.cert_path = srv_cert.to_string_lossy().into_owned();
        tls_cfg.tls.key_path = srv_key.to_string_lossy().into_owned();

        let tls_server = start_server(tls_cfg).await.unwrap();
        let tls_addr = tls_server.native_addr.unwrap();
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

        tls_server.shutdown().await;
    }
}
