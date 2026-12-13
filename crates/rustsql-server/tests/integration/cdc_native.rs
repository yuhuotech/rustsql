use rustsql_client::{Client, params};
use rustsql_common::{CdcOp, Config, QueryResult, SqlValue, UserConfig, UserRole};
use rustsql_server::start_server;
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_cdc_full_lifecycle_long_poll_rollback_without_rowid_and_rbac_databases() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.cdc.enabled = true;
    cfg.cdc.retention_secs = 3600;
    cfg.cdc.max_events = 10_000;
    cfg.cdc.prune_interval_secs = 60;
    cfg.users.push(UserConfig {
        username: "limited".to_string(),
        password_hash: "plain:secret".to_string(),
        role: UserRole::ReadOnly,
        databases: vec!["default".to_string()],
    });

    let server = start_server(cfg).await.unwrap();
    let addr = server.native_addr.unwrap();
    let admin_dsn = format!("rustsql://root:root@{addr}/default");
    let limited_dsn = format!("rustsql://limited:secret@{addr}/default");

    let mut admin = Client::connect(&admin_dsn).await.unwrap();
    assert!(admin.server_supports_cdc());

    // 1. SHOW RUSTSQL DATABASES respects RBAC
    admin
        .execute("CREATE DATABASE analytics", params![])
        .await
        .unwrap();
    let all_dbs: Vec<String> = admin
        .query_map("SHOW RUSTSQL DATABASES", params![], |r| r.get(0))
        .await
        .unwrap();
    assert!(all_dbs.contains(&"default".to_string()));
    assert!(all_dbs.contains(&"analytics".to_string()));

    let mut limited = Client::connect(&limited_dsn).await.unwrap();
    let limited_dbs: Vec<String> = limited
        .query_map("SHOW RUSTSQL DATABASES", params![], |r| r.get(0))
        .await
        .unwrap();
    assert_eq!(limited_dbs, vec!["default".to_string()]);

    // 2. Initial CDC status & SHOW RUSTSQL CDC
    let st0 = admin.cdc_status().await.unwrap();
    assert!(st0.enabled);
    assert!(!st0.db_uuid.is_empty());
    assert_eq!(st0.latest_event_id, 0);

    let cdc_rows = admin
        .query("SHOW RUSTSQL CDC", params![])
        .await
        .unwrap();
    assert!(matches!(cdc_rows, QueryResult::Rows { ref rows, .. } if !rows.is_empty()));

    // 3. Normal rowid table + WITHOUT ROWID table: INSERT / UPDATE / DELETE / DDL
    admin
        .execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, amount REAL, payload BLOB)",
            params![],
        )
        .await
        .unwrap();
    admin
        .execute(
            "CREATE TABLE kv_store (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID",
            params![],
        )
        .await
        .unwrap();

    admin
        .execute(
            "INSERT INTO orders VALUES (?, ?, ?, ?)",
            params![1i64, "alice", 99.5f64, vec![1u8, 2, 3]],
        )
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE orders SET amount = ?, customer = ? WHERE id = ?",
            params![120.25f64, "alice_v2", 1i64],
        )
        .await
        .unwrap();
    admin
        .execute("DELETE FROM orders WHERE id = ?", params![1i64])
        .await
        .unwrap();

    // WITHOUT ROWID insert/update/delete
    admin
        .execute("INSERT INTO kv_store VALUES ('k1', 'v1')", params![])
        .await
        .unwrap();
    admin
        .execute("UPDATE kv_store SET v = 'v2' WHERE k = 'k1'", params![])
        .await
        .unwrap();
    admin
        .execute("DELETE FROM kv_store WHERE k = 'k1'", params![])
        .await
        .unwrap();

    // 4. Rolled-back transaction & savepoint must NOT emit CDC events
    {
        let mut tx = admin.begin_immediate().await.unwrap();
        tx.execute(
            "INSERT INTO orders VALUES (999, 'ghost', 0.0, NULL)",
            params![],
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
    }
    {
        let mut tx = admin.begin_immediate().await.unwrap();
        tx.execute(
            "INSERT INTO orders VALUES (2, 'bob', 10.0, NULL)",
            params![],
        )
        .await
        .unwrap();
        let mut sp = tx.savepoint("sp1").await.unwrap();
        sp.execute(
            "INSERT INTO orders VALUES (3, 'rolled_sp', 5.0, NULL)",
            params![],
        )
        .await
        .unwrap();
        sp.rollback().await.unwrap();
        tx.commit().await.unwrap();
    }

    // Fetch all events for orders
    let orders_batch = admin
        .cdc_fetch(0, &["orders".to_string()], 100, 0)
        .await
        .unwrap();
    assert!(!orders_batch.gap_detected);
    assert!(!orders_batch.has_more);
    // Expected: DDL(CREATE TABLE), Insert(1), Update(1), Delete(1), Insert(2)
    let ops: Vec<CdcOp> = orders_batch.events.iter().map(|e| e.op).collect();
    assert_eq!(
        ops,
        vec![
            CdcOp::Ddl,
            CdcOp::Insert,
            CdcOp::Update,
            CdcOp::Delete,
            CdcOp::Insert
        ]
    );
    // Verify normal rowid table captured full old_values on UPDATE and DELETE!
    assert_eq!(
        orders_batch.events[2].before.as_ref().unwrap()[1],
        SqlValue::Text("alice".into())
    );
    assert_eq!(
        orders_batch.events[2].after.as_ref().unwrap()[1],
        SqlValue::Text("alice_v2".into())
    );
    assert_eq!(
        orders_batch.events[3].before.as_ref().unwrap()[0],
        SqlValue::Integer(1)
    );
    assert_eq!(
        orders_batch.events[3].before.as_ref().unwrap()[3],
        SqlValue::Blob(vec![1, 2, 3])
    );
    // Verify rolled-back 999 & savepoint-rolled-back 3 never appeared
    assert_eq!(
        orders_batch.events[4].after.as_ref().unwrap()[0],
        SqlValue::Integer(2)
    );

    // Verify WITHOUT ROWID captured full old_values too
    let kv_batch = admin
        .cdc_fetch(0, &["kv_store".to_string()], 100, 0)
        .await
        .unwrap();
    let kv_ops: Vec<CdcOp> = kv_batch.events.iter().map(|e| e.op).collect();
    assert_eq!(
        kv_ops,
        vec![CdcOp::Ddl, CdcOp::Insert, CdcOp::Update, CdcOp::Delete]
    );
    assert_eq!(
        kv_batch.events[3].before.as_ref().unwrap(),
        &vec![SqlValue::Text("k1".into()), SqlValue::Text("v2".into())]
    );

    // 5. Long-poll wait_ms wakes up immediately on concurrent commit
    let cursor = admin.cdc_status().await.unwrap().latest_event_id;
    let writer_dsn = admin_dsn.clone();
    let writer_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut w = Client::connect(&writer_dsn).await.unwrap();
        w.execute(
            "INSERT INTO orders VALUES (42, 'realtime', 88.8, NULL)",
            params![],
        )
        .await
        .unwrap();
    });
    let t0 = Instant::now();
    let live_batch = admin
        .cdc_fetch(cursor, &["orders".to_string()], 100, 5000)
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    writer_task.await.unwrap();
    assert_eq!(live_batch.events.len(), 1);
    assert_eq!(
        live_batch.events[0].after.as_ref().unwrap()[0],
        SqlValue::Integer(42)
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "long-poll should wake immediately upon commit, took {elapsed:?}"
    );

    // 6. Prune & gap_detected verification
    let db = server.mgr.get_db("default").unwrap();
    let pruned = db.writer.prune_cdc_now(3600, 2).await.unwrap();
    assert!(pruned > 0);
    let gap_batch = admin.cdc_fetch(0, &[], 100, 0).await.unwrap();
    assert!(gap_batch.gap_detected);
    assert!(gap_batch.events.is_empty());

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_cdc_disabled_reports_status_and_rejects_fetch() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.cdc.enabled = false;

    let server = start_server(cfg).await.unwrap();
    let addr = server.native_addr.unwrap();
    let dsn = format!("rustsql://root:root@{addr}/default");

    let mut client = Client::connect(&dsn).await.unwrap();
    let st = client.cdc_status().await.unwrap();
    assert!(!st.enabled);
    assert!(client.cdc_fetch(0, &[], 10, 0).await.is_err());

    server.shutdown().await;
}
