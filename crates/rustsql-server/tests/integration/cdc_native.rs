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
    cfg.sqlite.read_pool_size = 2;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_cdc_tx_ordering_multi_ddl_savepoint_ddl_rollback_and_drop_columns() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.sqlite.read_pool_size = 2;
    cfg.cdc.enabled = true;
    cfg.cdc.retention_secs = 3600;
    cfg.cdc.max_events = 10_000;
    cfg.cdc.prune_interval_secs = 60;
    cfg.users.push(UserConfig {
        username: "reader_only".to_string(),
        password_hash: "plain:rdpass".to_string(),
        role: UserRole::ReadOnly,
        databases: vec!["default".to_string()],
    });

    let server = start_server(cfg).await.unwrap();
    let addr = server.native_addr.unwrap();
    let admin_dsn = format!("rustsql://root:root@{addr}/default");
    let mut admin = Client::connect(&admin_dsn).await.unwrap();

    // 1. Explicit tx: CREATE TABLE -> multiple ALTER TABLEs on SAME table -> INSERT -> SAVEPOINT + ALTER + ROLLBACK TO -> COMMIT
    {
        let mut tx = admin.begin_immediate().await.unwrap();
        tx.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, title TEXT)",
            params![],
        )
        .await
        .unwrap();
        tx.execute("ALTER TABLE items ADD COLUMN price REAL", params![])
            .await
            .unwrap();
        tx.execute("ALTER TABLE items ADD COLUMN tag TEXT", params![])
            .await
            .unwrap();
        tx.execute(
            "INSERT INTO items (id, title, price, tag) VALUES (1, 'book', 49.9, 'hot')",
            params![],
        )
        .await
        .unwrap();
        // Savepoint rolls back BOTH a DDL and a DML; neither may appear in CDC!
        let mut sp = tx.savepoint("sp_ddl").await.unwrap();
        sp.execute("ALTER TABLE items ADD COLUMN ghost_col TEXT", params![])
            .await
            .unwrap();
        sp.execute(
            "INSERT INTO items (id, title, price, tag, ghost_col) VALUES (2, 'ghost', 0.0, 'x', 'y')",
            params![],
        )
        .await
        .unwrap();
        sp.rollback().await.unwrap();
        // Subsequent insert after savepoint rollback must still use 4-column schema (not ghost_col)
        tx.execute(
            "INSERT INTO items (id, title, price, tag) VALUES (3, 'pen', 5.5, 'sale')",
            params![],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let b1 = admin
        .cdc_fetch(0, &["items".to_string()], 100, 0)
        .await
        .unwrap();
    let ops1: Vec<CdcOp> = b1.events.iter().map(|e| e.op).collect();
    // Exact order: CREATE -> ALTER(price) -> ALTER(tag) -> INSERT(1) -> INSERT(3)
    assert_eq!(
        ops1,
        vec![
            CdcOp::Ddl,
            CdcOp::Ddl,
            CdcOp::Ddl,
            CdcOp::Insert,
            CdcOp::Insert,
        ],
        "events={:?}",
        b1.events
    );
    assert!(b1.events[0]
        .ddl_sql
        .as_deref()
        .unwrap()
        .contains("CREATE TABLE items"));
    assert!(b1.events[1]
        .ddl_sql
        .as_deref()
        .unwrap()
        .contains("ADD COLUMN price"));
    assert!(b1.events[2]
        .ddl_sql
        .as_deref()
        .unwrap()
        .contains("ADD COLUMN tag"));
    assert_eq!(
        b1.events[3].columns,
        vec!["id", "title", "price", "tag"]
    );
    assert_eq!(
        b1.events[4].columns,
        vec!["id", "title", "price", "tag"]
    );
    assert_eq!(
        b1.events[4].after.as_ref().unwrap()[0],
        SqlValue::Integer(3)
    );
    assert!(
        !b1.events
            .iter()
            .any(|e| e.ddl_sql.as_deref().is_some_and(|s| s.contains("ghost_col"))),
        "rolled-back savepoint DDL leaked into CDC"
    );

    // 2. Explicit tx: INSERT then DROP TABLE in same tx must preserve real column names on INSERT!
    let c1 = b1.latest_event_id;
    {
        let mut tx = admin.begin_immediate().await.unwrap();
        tx.execute(
            "INSERT INTO items (id, title, price, tag) VALUES (4, 'last', 1.0, 'end')",
            params![],
        )
        .await
        .unwrap();
        tx.execute("DROP TABLE items", params![]).await.unwrap();
        tx.commit().await.unwrap();
    }
    let b2 = admin
        .cdc_fetch(c1, &["items".to_string()], 100, 0)
        .await
        .unwrap();
    assert_eq!(b2.events.len(), 2);
    assert_eq!(b2.events[0].op, CdcOp::Insert);
    assert_eq!(
        b2.events[0].columns,
        vec!["id", "title", "price", "tag"],
        "columns must be snapshotted before DROP TABLE"
    );
    assert_eq!(b2.events[1].op, CdcOp::Ddl);
    assert!(b2.events[1]
        .ddl_sql
        .as_deref()
        .unwrap()
        .contains("DROP TABLE items"));

    // 3. Standalone CREATE TABLE ... AS SELECT captures DDL (SQLite preupdate_hook does not fire on CTAS),
    //    while INSERT INTO ... SELECT captures every inserted row in order.
    let c2 = b2.latest_event_id;
    admin
        .execute("CREATE TABLE src_t (k INTEGER PRIMARY KEY, v TEXT)", params![])
        .await
        .unwrap();
    admin
        .execute("INSERT INTO src_t VALUES (10, 'hello'), (11, 'world')", params![])
        .await
        .unwrap();
    let c3 = admin.cdc_status().await.unwrap().latest_event_id;
    admin
        .execute("CREATE TABLE copy_t AS SELECT k, v FROM src_t", params![])
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO copy_t SELECT k + 100, v || '_2' FROM src_t",
            params![],
        )
        .await
        .unwrap();
    let b3 = admin
        .cdc_fetch(c3, &["copy_t".to_string()], 100, 0)
        .await
        .unwrap();
    assert_eq!(b3.events.len(), 3, "events={:?}", b3.events);
    assert_eq!(b3.events[0].op, CdcOp::Ddl);
    assert_eq!(b3.events[1].op, CdcOp::Insert);
    assert_eq!(b3.events[1].columns, vec!["k", "v"]);
    assert_eq!(b3.events[1].after.as_ref().unwrap()[0], SqlValue::Integer(110));
    assert_eq!(b3.events[2].op, CdcOp::Insert);
    assert_eq!(b3.events[2].after.as_ref().unwrap()[0], SqlValue::Integer(111));

    // 4. Boundary & negative checks:
    // - after_event_id > latest_event_id returns empty without gap_detected
    let future_batch = admin.cdc_fetch(999_999, &[], 10, 0).await.unwrap();
    assert!(!future_batch.gap_detected);
    assert!(future_batch.events.is_empty());

    // - ReadOnly user CAN read CDC on authorized DB, CANNOT access unauthorized DB
    admin
        .execute("CREATE DATABASE private_db", params![])
        .await
        .unwrap();
    let mut ro = Client::connect(&format!("rustsql://reader_only:rdpass@{addr}/default"))
        .await
        .unwrap();
    let ro_st = ro.cdc_status().await.unwrap();
    assert!(ro_st.enabled);
    assert!(ro.cdc_fetch(c2, &[], 10, 0).await.is_ok());
    assert!(
        Client::connect(&format!("rustsql://reader_only:rdpass@{addr}/private_db"))
            .await
            .is_err()
    );

    // - Extreme SqlValue roundtrip (i64::MIN, i64::MAX, negative float, empty/binary blob, UTF-8 emoji, NULL)
    let c4 = admin.cdc_status().await.unwrap().latest_event_id;
    admin
        .execute(
            "CREATE TABLE extremes (id INTEGER PRIMARY KEY, n INTEGER, f REAL, s TEXT, b BLOB)",
            params![],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO extremes VALUES (?, ?, ?, ?, ?)",
            params![
                1i64,
                i64::MIN,
                -1.23456789012345f64,
                "中文🚀'\"\\\n\t",
                vec![0u8, 1u8, 255u8, 128u8]
            ],
        )
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE extremes SET id = ?, n = ?, b = NULL WHERE id = 1",
            params![i64::MAX, i64::MAX],
        )
        .await
        .unwrap();
    let b4 = admin
        .cdc_fetch(c4, &["extremes".to_string()], 100, 0)
        .await
        .unwrap();
    assert_eq!(b4.events.len(), 3);
    assert_eq!(b4.events[1].after.as_ref().unwrap()[1], SqlValue::Integer(i64::MIN));
    assert_eq!(
        b4.events[1].after.as_ref().unwrap()[3],
        SqlValue::Text("中文🚀'\"\\\n\t".into())
    );
    assert_eq!(
        b4.events[1].after.as_ref().unwrap()[4],
        SqlValue::Blob(vec![0u8, 1u8, 255u8, 128u8])
    );
    // PK update captures both old PK (1) and new PK (i64::MAX)
    assert_eq!(b4.events[2].op, CdcOp::Update);
    assert_eq!(b4.events[2].before.as_ref().unwrap()[0], SqlValue::Integer(1));
    assert_eq!(
        b4.events[2].after.as_ref().unwrap()[0],
        SqlValue::Integer(i64::MAX)
    );
    assert_eq!(b4.events[2].after.as_ref().unwrap()[4], SqlValue::Null);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_cdc_per_database_overrides_table_filter_and_show_status_metrics() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.sqlite.read_pool_size = 2;
    cfg.cdc.enabled = true;
    cfg.cdc.retention_secs = 259_200;
    cfg.cdc.max_events = 0;
    cfg.cdc.max_bytes = 16 * 1024 * 1024;
    cfg.cdc.compress_sealed = true;
    cfg.cdc.prune_interval_secs = 60;

    cfg.cdc.databases.insert(
        "disabled_db".to_string(),
        rustsql_common::CdcDatabaseConfig {
            enabled: Some(false),
            ..Default::default()
        },
    );
    cfg.cdc.databases.insert(
        "filtered_db".to_string(),
        rustsql_common::CdcDatabaseConfig {
            retention_secs: Some(86_400),
            max_bytes: Some(32 * 1024 * 1024),
            exclude_tables: Some(vec!["tmp_*".to_string(), "call_mirror_*".to_string()]),
            ..Default::default()
        },
    );

    let server = start_server(cfg).await.unwrap();
    let addr = server.native_addr.unwrap();
    let mut admin = Client::connect(&format!("rustsql://root:root@{addr}/default"))
        .await
        .unwrap();

    admin
        .execute("CREATE DATABASE disabled_db", params![])
        .await
        .unwrap();
    admin
        .execute("CREATE DATABASE filtered_db", params![])
        .await
        .unwrap();

    // 1. Per-DB disabled override: CDC status disabled & fetch rejected
    let mut dis_cli = Client::connect(&format!("rustsql://root:root@{addr}/disabled_db"))
        .await
        .unwrap();
    let dis_st = dis_cli.cdc_status().await.unwrap();
    assert!(!dis_st.enabled);
    assert!(dis_cli.cdc_fetch(0, &[], 10, 0).await.is_err());

    // 2. Per-DB filtered override: excluded tables skip both DDL and DML in CDC,
    //    while SQLite storage and included tables remain 100% intact.
    let mut flt_cli = Client::connect(&format!("rustsql://root:root@{addr}/filtered_db"))
        .await
        .unwrap();
    let flt_st = flt_cli.cdc_status().await.unwrap();
    assert!(flt_st.enabled);
    assert_eq!(flt_st.retention_secs, 86_400);

    // Standalone statements
    flt_cli
        .execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, amt INT)",
            params![],
        )
        .await
        .unwrap();
    flt_cli
        .execute(
            "CREATE TABLE call_mirror_tags (id INTEGER PRIMARY KEY, tag TEXT)",
            params![],
        )
        .await
        .unwrap();
    flt_cli
        .execute("INSERT INTO orders VALUES (1, 100)", params![])
        .await
        .unwrap();
    flt_cli
        .execute("INSERT INTO call_mirror_tags VALUES (1, 'vip')", params![])
        .await
        .unwrap();

    // Explicit transaction mixing included and excluded tables
    {
        let mut tx = flt_cli.begin_immediate().await.unwrap();
        tx.execute("CREATE TABLE tmp_stage (id INTEGER PRIMARY KEY)", params![])
            .await
            .unwrap();
        tx.execute("INSERT INTO tmp_stage VALUES (99)", params![])
            .await
            .unwrap();
        tx.execute("UPDATE orders SET amt = 200 WHERE id = 1", params![])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Excluded tables still stored normally in SQLite
    let cnt_rows = match flt_cli
        .query("SELECT count(*) FROM call_mirror_tags", params![])
        .await
        .unwrap()
    {
        rustsql_common::QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected rows, got {other:?}"),
    };
    assert_eq!(cnt_rows[0][0], SqlValue::Integer(1));

    // CDC stream only contains `orders` (CREATE TABLE + INSERT + UPDATE = 3 events)
    let batch = flt_cli.cdc_fetch(0, &[], 100, 0).await.unwrap();
    assert_eq!(batch.events.len(), 3);
    assert!(batch.events.iter().all(|e| e.table == "orders"));
    assert_eq!(batch.events[0].op, CdcOp::Ddl);
    assert_eq!(batch.events[1].op, CdcOp::Insert);
    assert_eq!(batch.events[2].op, CdcOp::Update);

    // 3. SHOW RUSTSQL CDC exposes extended operational telemetry
    let status_rows = match flt_cli.query("SHOW RUSTSQL CDC", params![]).await.unwrap() {
        rustsql_common::QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected rows, got {other:?}"),
    };
    let metrics: std::collections::HashMap<String, SqlValue> = status_rows
        .into_iter()
        .map(|r| {
            let k = match &r[0] {
                SqlValue::Text(s) => s.clone(),
                _ => panic!("expected text metric key"),
            };
            (k, r[1].clone())
        })
        .collect();
    assert_eq!(metrics.get("enabled"), Some(&SqlValue::Text("true".into())));
    assert_eq!(
        metrics.get("retention_secs"),
        Some(&SqlValue::Integer(86_400))
    );
    assert_eq!(metrics.get("max_events"), Some(&SqlValue::Integer(0)));
    assert_eq!(
        metrics.get("max_bytes"),
        Some(&SqlValue::Integer(32 * 1024 * 1024))
    );
    assert_eq!(
        metrics.get("compress_sealed"),
        Some(&SqlValue::Text("true".into()))
    );
    assert_eq!(metrics.get("retained_events"), Some(&SqlValue::Integer(3)));
    assert!(matches!(metrics.get("disk_bytes"), Some(&SqlValue::Integer(n)) if n > 0));
    assert!(matches!(metrics.get("raw_bytes"), Some(&SqlValue::Integer(n)) if n > 0));
    assert_eq!(metrics.get("segment_count"), Some(&SqlValue::Integer(1)));
    assert_eq!(
        metrics.get("compressed_segments"),
        Some(&SqlValue::Integer(0))
    );
    assert!(metrics.contains_key("oldest_event_age_secs"));

    server.shutdown().await;
}
