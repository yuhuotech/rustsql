use rustsql_client::{Client, ClientPool};
use rustsql_common::auth::hash_password;
use rustsql_common::{
    Config, QueryParams, QueryResult, RustSqlError, SqlValue, UserConfig, UserRole,
};
use rustsql_server::start_server;
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_rbac_session_guard_and_mysql_isolation() {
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
        .execute(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
            QueryParams::None,
        )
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

    // 1b. ReadWrite user MUST NOT be able to attach triggers/indexes/temp shadows to _rustsql_*
    for meta_attack in [
        "CREATE TRIGGER evil_meta AFTER INSERT ON _rustsql_meta BEGIN DELETE FROM _rustsql_meta; END",
        "CREATE TEMP TRIGGER evil_meta_tmp AFTER UPDATE ON _rustsql_meta BEGIN SELECT RAISE(ABORT, 'dos'); END",
        "CREATE INDEX evil_meta_idx ON _rustsql_meta(committed_seq)",
        "CREATE TEMP INDEX evil_meta_tidx ON _rustsql_meta(committed_seq)",
        "CREATE TEMP TABLE _rustsql_meta (table_name TEXT PRIMARY KEY, committed_seq INTEGER NOT NULL)",
        "CREATE VIEW _rustsql_shadow AS SELECT 1",
        "REINDEX _rustsql_meta",
    ] {
        let res = writer.execute(meta_attack, QueryParams::None).await;
        assert!(
            res.is_err(),
            "internal metadata tampering `{meta_attack}` must be denied, got {res:?}"
        );
    }
    // Verify writer can still insert cleanly and _rustsql_meta was not corrupted
    writer
        .execute("INSERT INTO t VALUES (10, 'ok')", QueryParams::None)
        .await
        .unwrap();
    writer
        .execute("DELETE FROM t WHERE id = 10", QueryParams::None)
        .await
        .unwrap();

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
        dirty
            .execute("BEGIN IMMEDIATE", QueryParams::None)
            .await
            .unwrap();
        dirty
            .execute(
                "INSERT INTO t VALUES (999, 'uncommitted')",
                QueryParams::None,
            )
            .await
            .unwrap();
    }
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
        &server.backend,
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
        &server.backend,
        "default",
        &reader_user,
        42,
        "SHOW TABLES FROM secret_db",
        &QueryParams::None,
    )
    .await;
    assert!(matches!(denied_show, Err(RustSqlError::Permission(_))));

    let info_schema = rustsql_mysql::compat::intercept_mysql_compat(
        &server.backend,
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
