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
        assert!(
            stdout.contains("default"),
            "SHOW DATABASES missing default: {stdout}"
        );
        assert!(
            stdout.contains("sales"),
            "SHOW TABLES missing sales: {stdout}"
        );
        assert!(
            stdout.contains("APAC\t66"),
            "OLAP query via MySQL CLI mismatch: {stdout}"
        );
        assert!(
            stdout.contains("sales\tamount"),
            "information_schema.columns mismatch: {stdout}"
        );
    }

    server.shutdown().await;
}
