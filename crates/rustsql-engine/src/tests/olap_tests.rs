use super::extract_rows;
use crate::DatabaseManager;
use rusqlite::Connection;
use rustsql_common::{Config, EngineHint, EngineKind, QueryParams, SqlValue};
use std::sync::Arc;
use tempfile::tempdir;

#[tokio::test]
async fn olap_strong_consistency_udfs_ddl_dirty_fallback_and_recovery() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.flush_max_rows = 200;
    cfg.columnar.flush_interval_ms = 60_000;
    cfg.olap.min_rows_for_olap = 100;

    let mgr = DatabaseManager::open(cfg.clone()).unwrap();

    // 1. Create analytical table
    mgr.execute(
        "default",
        1,
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            dept TEXT,
            amount REAL,
            created_at TEXT,
            meta TEXT
        )",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 2. Insert 1,000 rows in a single transaction
    mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    for i in 1..=1000i64 {
        let dept = match i % 4 {
            0 => "Sales",
            1 => "Eng",
            2 => "Ops",
            _ => "Marketing",
        };
        let day = (i % 28) + 1;
        let ts = format!("2026-05-{day:02} 10:30:00");
        let meta = format!(r#"{{"tier":{},"tag":"t{}","tags":["a","b"]}}"#, i % 3, i % 3);
        mgr.execute(
            "default",
            1,
            "INSERT INTO orders (id, dept, amount, created_at, meta) VALUES (?, ?, ?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Integer(i),
                SqlValue::Text(dept.into()),
                SqlValue::Real((i % 100) as f64 + 0.5),
                SqlValue::Text(ts),
                SqlValue::Text(meta),
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // 3. Immediate strong-consistent OLAP query (still in DeltaBuffer!) vs SQLite
    let sql_agg = "SELECT dept, COUNT(*) AS cnt, ROUND(SUM(amount), 2) AS s, \
                   ROUND(TOTAL(amount), 2) AS t, \
                   COUNT(DISTINCT strftime('%Y-%m-%d', created_at)) AS days \
                   FROM orders WHERE dept LIKE 's%' OR dept LIKE 'e%' \
                   GROUP BY dept ORDER BY dept";

    let (eng_olap, rows_olap) = extract_rows(
        mgr.execute("default", 2, sql_agg, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (eng_sql, rows_sql) = extract_rows(
        mgr.execute("default", 2, sql_agg, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_olap, EngineKind::Olap);
    assert_eq!(eng_sql, EngineKind::Sqlite);
    assert_eq!(rows_olap, rows_sql, "OLAP must match SQLite exactly on immediate read");

    // Verify JSON & SQLite scalar UDFs + LIMIT offset, count
    let sql_udf = "SELECT CAST(json_extract(meta, '$.tier') AS INTEGER) AS tier, \
                   json_extract(meta, '$.tag') AS tag, \
                   json_array_length(meta, '$.tags') AS tag_len, \
                   COUNT(*) AS cnt \
                   FROM orders \
                   WHERE json_valid(meta) = 1 AND instr(dept, 'e') >= 0 \
                   GROUP BY tier, tag, tag_len ORDER BY tier LIMIT 1, 2";
    let (_, r_olap) = extract_rows(
        mgr.execute("default", 2, sql_udf, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_sql) = extract_rows(
        mgr.execute("default", 2, sql_udf, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(r_olap, r_sql, "SQLite JSON/instr/LIMIT offset,count must match exactly");

    // Verify standard LIMIT N and LIMIT N OFFSET M are preserved in OLAP mode
    let sql_std_limit = "SELECT dept, COUNT(*) AS cnt FROM orders GROUP BY dept ORDER BY dept LIMIT 2 OFFSET 1";
    let (_, r_lim_olap) = extract_rows(
        mgr.execute("default", 2, sql_std_limit, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_lim_sql) = extract_rows(
        mgr.execute("default", 2, sql_std_limit, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(r_lim_olap.len(), 2);
    assert_eq!(r_lim_olap, r_lim_sql);

    // 4. Flush to Parquet + perform UPDATE and DELETE across Parquet segments, verify RoaringTreemap
    mgr.execute("default", 1, "OPTIMIZE TABLE orders", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    mgr.execute(
        "default",
        1,
        "UPDATE orders SET amount = amount + 100.0 WHERE id <= 50",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "DELETE FROM orders WHERE id > 900",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let (eng_post, rows_post_olap) = extract_rows(
        mgr.execute("default", 2, sql_agg, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, rows_post_sql) = extract_rows(
        mgr.execute("default", 2, sql_agg, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_post, EngineKind::Olap);
    assert_eq!(
        rows_post_olap, rows_post_sql,
        "OLAP must stay 100% exact after Parquet flush + UPDATE + DELETE"
    );

    // 5. Hot ALTER TABLE ADD COLUMN (zero-rewrite)
    mgr.execute(
        "default",
        1,
        "ALTER TABLE orders ADD COLUMN region TEXT",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO orders (id, dept, amount, created_at, meta, region) \
         VALUES (2001, 'Sales', 500.0, '2026-06-01 00:00:00', '{}', 'APAC')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let sql_newcol = "SELECT IFNULL(region, 'UNKNOWN') AS r, COUNT(*) FROM orders GROUP BY r ORDER BY r";
    let (eng_nc, r_nc_olap) = extract_rows(
        mgr.execute("default", 2, sql_newcol, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_nc_sql) = extract_rows(
        mgr.execute("default", 2, sql_newcol, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_nc, EngineKind::Olap);
    assert_eq!(r_nc_olap, r_nc_sql);

    // 6. Dynamic weak-type contamination fallback: insert text into INTEGER column
    mgr.execute(
        "default",
        1,
        "CREATE TABLE mixed (id INTEGER PRIMARY KEY, score INTEGER)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO mixed VALUES (1, 10), (2, 'bad_int')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (eng_mixed, rows_mixed) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, score, typeof(score) FROM mixed ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_mixed, EngineKind::Sqlite, "dirty column must fall back to SQLite");
    assert_eq!(rows_mixed[1][1], SqlValue::Text("bad_int".into()));
    assert_eq!(rows_mixed[1][2], SqlValue::Text("text".into()));

    // 7. Graceful shutdown & restart -> instant restore from manifest + Parquet
    mgr.shutdown().await;

    let mgr2 = DatabaseManager::open(cfg.clone()).unwrap();
    let (eng_reopen, rows_reopen_olap) = extract_rows(
        mgr2.execute("default", 3, sql_agg, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, rows_reopen_sql) = extract_rows(
        mgr2.execute("default", 3, sql_agg, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_reopen, EngineKind::Olap);
    assert_eq!(rows_reopen_olap, rows_reopen_sql);
    mgr2.shutdown().await;

    // 8. Simulated crash recovery: SQLite committed newer row & bumped seq while manifest lagged
    {
        let raw_conn = Connection::open(dir.path().join("default").join("main.db")).unwrap();
        raw_conn
            .execute(
                "INSERT INTO orders (id, dept, amount, created_at, meta, region) \
                 VALUES (2002, 'Eng', 777.0, '2026-06-02 00:00:00', '{}', 'EU')",
                [],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE _rustsql_meta SET committed_seq = committed_seq + 1 WHERE table_name = 'orders'",
                [],
            )
            .unwrap();
    }
    let mgr3 = DatabaseManager::open(cfg).unwrap();
    let (eng_rec, rows_rec_olap) = extract_rows(
        mgr3.execute("default", 4, sql_agg, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, rows_rec_sql) = extract_rows(
        mgr3.execute("default", 4, sql_agg, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_rec, EngineKind::Olap);
    assert_eq!(
        rows_rec_olap, rows_rec_sql,
        "crash recovery must rebuild lagged columnar table accurately"
    );

    // 9. SQLite SUM(boolean_expr), 2-arg scalar MAX/MIN, and WITHOUT ROWID table OLAP support
    let sql_bool_max = "SELECT dept, SUM(amount > 50) AS gt50, \
                        SUM(amount > 50 AND dept = 'Sales') AS sales_gt50, \
                        ROUND(SUM(MAX(0, amount - 50.0)), 2) AS excess, \
                        ROUND(SUM(MIN(amount, 30.0)), 2) AS capped \
                        FROM orders GROUP BY dept ORDER BY dept";
    let (eng_bm, r_bm_olap) = extract_rows(
        mgr3.execute("default", 4, sql_bool_max, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_bm_sql) = extract_rows(
        mgr3.execute("default", 4, sql_bool_max, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_bm, EngineKind::Olap);
    assert_eq!(r_bm_olap, r_bm_sql, "SUM(bool) and scalar MAX/MIN must match SQLite exactly");

    // Verify SQLite ORDER BY default NULL ordering (ASC -> NULLS FIRST, DESC -> NULLS LAST)
    let sql_null_ord = "SELECT region, COUNT(*) AS cnt FROM orders GROUP BY region ORDER BY region ASC";
    let (eng_no, r_no_olap) = extract_rows(
        mgr3.execute("default", 4, sql_null_ord, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_no_sql) = extract_rows(
        mgr3.execute("default", 4, sql_null_ord, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_no, EngineKind::Olap);
    assert_eq!(r_no_olap, r_no_sql, "ORDER BY default NULL ordering must match SQLite");
    assert_eq!(r_no_olap[0][0], SqlValue::Null);

    mgr3.execute(
        "default",
        4,
        "CREATE TABLE wr_tags (tag_id INTEGER NOT NULL, cid TEXT NOT NULL, PRIMARY KEY (tag_id, cid)) WITHOUT ROWID",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr3.execute(
        "default",
        4,
        "INSERT INTO wr_tags VALUES (1, 'c1'), (1, 'c2'), (2, 'c1'), (2, 'c3')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr3.execute("default", 4, "OPTIMIZE TABLE wr_tags", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr3.execute(
        "default",
        4,
        "DELETE FROM wr_tags WHERE tag_id = 1 AND cid = 'c2'",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let sql_wr = "SELECT tag_id, COUNT(*) AS cnt FROM wr_tags GROUP BY tag_id ORDER BY tag_id";
    let (eng_wr, r_wr_olap) = extract_rows(
        mgr3.execute("default", 4, sql_wr, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, r_wr_sql) = extract_rows(
        mgr3.execute("default", 4, sql_wr, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_wr, EngineKind::Olap);
    assert_eq!(r_wr_olap, r_wr_sql, "WITHOUT ROWID table OLAP + DELETE must match SQLite");

    mgr3.shutdown().await;
}

#[tokio::test]
async fn olap_fix11_spill_dir_udfs_excess_params_and_cold_count() {
    let dir = tempdir().unwrap();
    let custom_spill = dir.path().join("custom_spill_root");
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().join("data");
    cfg.olap.spill_dir = custom_spill.clone();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.cache_memory_mb = 0; // force cold projected Parquet scan

    let mgr = DatabaseManager::open(cfg).unwrap();
    assert!(
        custom_spill.join("default").exists(),
        "FIX-11: configured olap.spill_dir must be respected instead of hardcoded db_dir/.spill"
    );

    mgr.execute(
        "default",
        1,
        "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, raw BLOB)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO items VALUES (1, '20', X'7B2261223A317D'), (2, '30', X'7B2261223A327D')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute("default", 1, "OPTIMIZE TABLE items", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // 1. Mixed scalar MIN(100, label): forced OLAP refuses silent wrong coercion; Auto falls back to SQLite accurately
    assert!(
        mgr.execute(
            "default",
            1,
            "SELECT MIN(100, label) FROM items WHERE id = 1",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .is_err(),
        "FIX-11: forced OLAP must reject mixed-type scalar MIN instead of returning wrong TEXT result"
    );
    let (_, auto_min) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT MIN(100, label), COUNT(*) FROM items GROUP BY label ORDER BY label",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    let (_, sql_min) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT MIN(100, label), COUNT(*) FROM items GROUP BY label ORDER BY label",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(auto_min, sql_min, "FIX-11: Auto fallback for mixed scalar MIN must match SQLite");

    // 2. datetime() with space + timezone offset without seconds
    let (eng_dt, olap_dt) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT datetime('2026-06-15 12:00+08:00'), datetime('2026-06-15T12:00Z') FROM items WHERE id = 1",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    let (_, sql_dt) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT datetime('2026-06-15 12:00+08:00'), datetime('2026-06-15T12:00Z') FROM items WHERE id = 1",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_dt, EngineKind::Olap);
    assert_eq!(olap_dt, sql_dt, "FIX-11: datetime without seconds + tz must match SQLite");

    // 3. json_extract on BLOB column: forced OLAP refuses silent NULL; Auto falls back to SQLite accurately
    assert!(
        mgr.execute(
            "default",
            1,
            "SELECT json_extract(raw, '$.a') FROM items WHERE id = 1",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .is_err(),
        "FIX-11: forced OLAP must reject json_extract on BLOB instead of returning silent NULL"
    );
    let (_, auto_jb) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT json_extract(raw, '$.a'), COUNT(*) FROM items GROUP BY id ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    let (_, sql_jb) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT json_extract(raw, '$.a'), COUNT(*) FROM items GROUP BY id ORDER BY id",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        auto_jb, sql_jb,
        "FIX-11: Auto fallback for json_extract on BLOB must match SQLite"
    );

    // 4. Excess positional parameters must fail (matching SQLite), not silently succeed in OLAP
    let excess_res = mgr
        .execute(
            "default",
            1,
            "SELECT COUNT(*) FROM items",
            QueryParams::Positional(vec![SqlValue::Integer(99)]),
            EngineHint::Olap,
        )
        .await;
    assert!(
        excess_res.is_err(),
        "FIX-11: excess positional parameter must return error, got {excess_res:?}"
    );

    // 5. Cold Parquet COUNT(*) with cache_memory_mb = 0
    let (eng_cnt, rows_cnt) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT COUNT(*) FROM items",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_cnt, EngineKind::Olap);
    assert_eq!(rows_cnt, vec![vec![SqlValue::Integer(2)]]);

    mgr.shutdown().await;
}

#[tokio::test]
async fn olap_streaming_scan_concurrent_joins_singleflight_and_streaming_compaction() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.olap.worker_threads = 2; // small permit pool (4) so 16 concurrent JOINs strongly stress deadlock freedom
    cfg.columnar.flush_max_rows = 200;
    cfg.columnar.flush_interval_ms = 60_000;
    cfg.columnar.compact_min_segments = 4;
    cfg.columnar.compact_delete_ratio = 0.20;
    cfg.columnar.cache_memory_mb = 1; // tight 1 MiB RAM cache budget

    let mgr = Arc::new(DatabaseManager::open(cfg.clone()).unwrap());

    mgr.execute(
        "default",
        1,
        "CREATE TABLE big_customers (id INTEGER PRIMARY KEY, tier TEXT NOT NULL, bio TEXT NOT NULL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TABLE big_orders (id INTEGER PRIMARY KEY, cid INTEGER NOT NULL, region TEXT NOT NULL, amount REAL NOT NULL, payload TEXT NOT NULL, raw BLOB NOT NULL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Seed customers across 2 flushed segments
    let tiers = ["bronze", "silver", "gold", "platinum"];
    for batch in 0..2 {
        mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        for i in 1..=150 {
            let cid = batch * 150 + i;
            let bio = format!("bio_{cid}_{}", "x".repeat(512));
            mgr.execute(
                "default",
                1,
                "INSERT INTO big_customers VALUES (?, ?, ?)",
                QueryParams::Positional(vec![
                    SqlValue::Integer(cid),
                    SqlValue::Text(tiers[(cid as usize) % tiers.len()].to_string()),
                    SqlValue::Text(bio),
                ]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
        }
        mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.get_db("default")
            .unwrap()
            .columnar
            .get_table("big_customers")
            .unwrap()
            .flush_deltas(true)
            .unwrap();
    }

    // Seed orders across 6 flushed segments (~2.4K rows with wide payloads + blobs)
    let regions = ["APAC", "EU", "US", "LATAM"];
    for seg_i in 0..6 {
        mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        for j in 1..=400 {
            let oid = seg_i * 400 + j;
            let payload = format!("p_{oid}_{}", ((oid * 7919) % 99991)).repeat(24);
            let raw = vec![(oid % 251) as u8; 384];
            mgr.execute(
                "default",
                1,
                "INSERT INTO big_orders VALUES (?, ?, ?, ?, ?, ?)",
                QueryParams::Positional(vec![
                    SqlValue::Integer(oid),
                    SqlValue::Integer(((oid - 1) % 300) + 1),
                    SqlValue::Text(regions[(oid as usize) % regions.len()].to_string()),
                    SqlValue::Real(((oid % 500) + 10) as f64 * 1.25),
                    SqlValue::Text(payload),
                    SqlValue::Blob(raw),
                ]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
        }
        mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.get_db("default")
            .unwrap()
            .columnar
            .get_table("big_orders")
            .unwrap()
            .flush_deltas(true)
            .unwrap();
    }

    // Delete 30% of rows in segment 0 and 100% of rows in segment 1 to exercise partial + empty segment compaction
    mgr.execute(
        "default",
        1,
        "DELETE FROM big_orders WHERE (id <= 150) OR (id BETWEEN 401 AND 800)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. Verify early-stop streaming on SegmentEntry (callback returning false halts after 1st batch)
    {
        let tbl = mgr
            .get_db("default")
            .unwrap()
            .columnar
            .get_table("big_orders")
            .unwrap();
        let snap = tbl.snapshot();
        let seg = &snap.segments[0];
        let mut emitted_batches = 0usize;
        seg.stream_projected(&snap.olap_schema, &[0, 2], 1024, |_b| {
            emitted_batches += 1;
            false
        })
        .unwrap();
        assert_eq!(emitted_batches, 1, "stream_projected must stop immediately when callback returns false");
    }

    // 2. Verify 16 concurrent multi-table JOINs exceed scan_permits without deadlock and match SQLite
    let join_sql = "SELECT c.tier, o.region, COUNT(*) AS cnt, ROUND(SUM(o.amount), 2) AS total \
                    FROM big_orders o INNER JOIN big_customers c ON o.cid = c.id \
                    GROUP BY c.tier, o.region ORDER BY c.tier, o.region";
    let (_, expected_join) = extract_rows(
        mgr.execute("default", 2, join_sql, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert!(!expected_join.is_empty());

    let join_tasks = (0..16).map(|idx| {
        let m = Arc::clone(&mgr);
        async move {
            let (eng, rows) = extract_rows(
                m.execute(
                    "default",
                    100 + idx as u64,
                    join_sql,
                    QueryParams::None,
                    EngineHint::Olap,
                )
                .await
                .unwrap(),
            );
            assert_eq!(eng, EngineKind::Olap);
            rows
        }
    });
    let all_results = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        futures::future::join_all(join_tasks),
    )
    .await
    .expect("16 concurrent OLAP JOINs must not deadlock on scan permits");
    for res in all_results {
        assert_eq!(res, expected_join);
    }

    // Cache usage must strictly obey configured 1 MiB budget
    let cache_used = mgr.get_db("default").unwrap().columnar.cache_used_bytes();
    assert!(
        cache_used <= 1024 * 1024,
        "columnar cache exceeded configured 1 MiB budget: {cache_used}"
    );

    // 3. Streaming partial compaction (`compact(false)`) + full `OPTIMIZE TABLE`
    let compacted = mgr
        .get_db("default")
        .unwrap()
        .columnar
        .get_table("big_orders")
        .unwrap()
        .compact(false)
        .unwrap();
    assert!(compacted, "high-delete & fragmented segments must trigger streaming compaction");

    let (eng_after_c, olap_after_c) = extract_rows(
        mgr.execute("default", 3, join_sql, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(eng_after_c, EngineKind::Olap);
    assert_eq!(olap_after_c, expected_join, "streaming compaction must preserve exact rows");

    mgr.execute(
        "default",
        1,
        "OPTIMIZE TABLE big_orders",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "OPTIMIZE TABLE big_customers",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 4. Cold restart recovery from manifest.json written by StreamingSegmentWriter
    mgr.shutdown().await;
    drop(mgr);

    let mgr2 = DatabaseManager::open(cfg).unwrap();
    let (eng_reopen, olap_reopen) = extract_rows(
        mgr2.execute("default", 1, join_sql, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(eng_reopen, EngineKind::Olap);
    assert_eq!(
        olap_reopen, expected_join,
        "cold restart after streaming compaction must match SQLite exactly"
    );
    mgr2.shutdown().await;
}

#[tokio::test]
async fn optimize_table_runs_off_writer_thread_without_blocking_writes() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.flush_max_rows = 200;
    cfg.columnar.flush_interval_ms = 60_000;
    cfg.columnar.compact_min_segments = 100;
    cfg.columnar.cache_memory_mb = 4;

    let mgr = Arc::new(DatabaseManager::open(cfg).unwrap());
    mgr.execute(
        "default",
        1,
        "CREATE TABLE heavy_tbl (id INTEGER PRIMARY KEY, val INTEGER NOT NULL, pad TEXT NOT NULL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TABLE other_tbl (id INTEGER PRIMARY KEY, cnt INTEGER NOT NULL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Create 6 segments in heavy_tbl so OPTIMIZE TABLE does real streaming Parquet compaction
    for s in 0..6 {
        mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        for j in 1..=300 {
            let id = s * 300 + j;
            mgr.execute(
                "default",
                1,
                "INSERT INTO heavy_tbl VALUES (?, ?, ?)",
                QueryParams::Positional(vec![
                    SqlValue::Integer(id),
                    SqlValue::Integer(id * 2),
                    SqlValue::Text(format!("row_{id}_{}", "z".repeat(512))),
                ]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
        }
        mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.get_db("default")
            .unwrap()
            .columnar
            .get_table("heavy_tbl")
            .unwrap()
            .flush_deltas(true)
            .unwrap();
    }

    // Run OPTIMIZE TABLE concurrently with writes to both `other_tbl` and `heavy_tbl`
    let m_opt = Arc::clone(&mgr);
    let opt_task = tokio::spawn(async move {
        m_opt
            .execute(
                "default",
                10,
                "OPTIMIZE TABLE heavy_tbl",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap();
    });

    let m_w = Arc::clone(&mgr);
    let write_task = tokio::spawn(async move {
        for i in 1..=120 {
            m_w.execute(
                "default",
                20,
                "INSERT INTO other_tbl VALUES (?, ?)",
                QueryParams::Positional(vec![SqlValue::Integer(i), SqlValue::Integer(i * 10)]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
            if i % 4 == 0 {
                m_w.execute(
                    "default",
                    20,
                    "DELETE FROM heavy_tbl WHERE id = ?",
                    QueryParams::Positional(vec![SqlValue::Integer(i)]),
                    EngineHint::Auto,
                )
                .await
                .unwrap();
            }
        }
    });

    opt_task.await.unwrap();
    write_task.await.unwrap();

    // Verify exact OLAP vs SQLite parity on both tables after concurrent optimize + writes/deletes
    for sql in [
        "SELECT COUNT(*), SUM(val) FROM heavy_tbl",
        "SELECT COUNT(*), SUM(cnt) FROM other_tbl",
    ] {
        let (eng, olap_rows) = extract_rows(
            mgr.execute("default", 30, sql, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap(),
        );
        let (_, sql_rows) = extract_rows(
            mgr.execute("default", 30, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(eng, EngineKind::Olap);
        assert_eq!(olap_rows, sql_rows, "parity mismatch for {sql}");
    }
    mgr.shutdown().await;
}

#[tokio::test]
async fn olap_indexed_selective_routing_and_utf8_zonemap_stats() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.flush_max_rows = 200;
    cfg.columnar.flush_interval_ms = 60_000;
    cfg.olap.min_rows_for_olap = 100;

    let mgr = DatabaseManager::open(cfg).unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TABLE placements (id INTEGER PRIMARY KEY, prod TEXT, dt TEXT, cost REAL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE INDEX idx_pl_prod ON placements(prod)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    for i in 1..=600i64 {
        let dt = if i <= 300 { "2026-11-15" } else { "2026-12-12" };
        let prod = format!("prod_{}", i % 20);
        mgr.execute(
            "default",
            1,
            "INSERT INTO placements VALUES (?, ?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Integer(i),
                SqlValue::Text(prod),
                SqlValue::Text(dt.into()),
                SqlValue::Real((i % 50) as f64 + 10.0),
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // Flush to Parquet segments so UTF-8 min_str/max_str ZoneMap stats are written
    mgr.execute("default", 1, "OPTIMIZE TABLE placements", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // 1. Selective equality on indexed column `prod` routes to SQLite reader under Auto
    let sql_indexed = "SELECT COUNT(*), SUM(cost) FROM placements WHERE prod = 'prod_3'";
    let (eng_auto_idx, rows_auto_idx) = extract_rows(
        mgr.execute("default", 2, sql_indexed, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(eng_auto_idx, EngineKind::Sqlite);

    // Explicit OLAP hint still executes on DataFusion with identical output
    let (eng_forced, rows_forced) = extract_rows(
        mgr.execute("default", 2, sql_indexed, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(eng_forced, EngineKind::Olap);
    assert_eq!(rows_auto_idx, rows_forced);

    // 2. Non-indexed full-table aggregation routes to OLAP under Auto and matches SQLite
    let sql_full = "SELECT dt, COUNT(*), ROUND(SUM(cost), 2) FROM placements WHERE dt >= '2026-12-01' GROUP BY dt ORDER BY dt";
    let (eng_auto_full, rows_olap) = extract_rows(
        mgr.execute("default", 2, sql_full, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    let (_, rows_sql) = extract_rows(
        mgr.execute("default", 2, sql_full, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_auto_full, EngineKind::Olap);
    assert_eq!(rows_olap, rows_sql);
    assert_eq!(rows_olap.len(), 1);

    mgr.shutdown().await;
}

#[tokio::test]
async fn test_olap_having_aggregate_alias_shadowing_input_columns() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 0;
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE sku_sales (id INTEGER PRIMARY KEY, sku_code TEXT, qty INTEGER, reject_qty INTEGER, return_qty INTEGER)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    for (id, sku, qty, rej, ret) in [
        (1, "SKU_A", 10, 0, 0),
        (2, "SKU_A", 5, 2, 1),
        (3, "SKU_B", 0, 3, 0),
        (4, "SKU_C", 0, 0, 0),
        (5, "SKU_D", -2, 0, 4),
    ] {
        mgr.execute(
            "default",
            1,
            &format!(
                "INSERT INTO sku_sales VALUES ({id}, '{sku}', {qty}, {rej}, {ret})"
            ),
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute(
        "default",
        1,
        "OPTIMIZE TABLE sku_sales",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let queries = [
        // Exact production pattern: aggregate aliases share input column names (`qty`, `reject_qty`)
        "SELECT s.sku_code, COALESCE(SUM(s.qty), 0) AS qty, COALESCE(SUM(s.reject_qty), 0) AS reject_qty \
         FROM sku_sales s GROUP BY s.sku_code HAVING qty > 0 OR reject_qty > 0 ORDER BY s.sku_code",
        // Aggregate call in HAVING referencing input column of the same name must NOT double-expand
        "SELECT sku_code, COALESCE(SUM(reject_qty), 0) AS reject_qty \
         FROM sku_sales GROUP BY sku_code HAVING SUM(reject_qty) > 0 ORDER BY sku_code",
        // Arithmetic precedence + scalar function + CASE + BETWEEN over aggregate aliases
        "SELECT sku_code, SUM(qty) AS qty, SUM(reject_qty) + SUM(return_qty) AS bad_qty \
         FROM sku_sales GROUP BY sku_code \
         HAVING ABS(qty) + bad_qty BETWEEN 3 AND 20 AND CASE WHEN bad_qty > 0 THEN 1 ELSE 0 END = 1 \
         ORDER BY sku_code",
        // GROUP BY column in HAVING alongside aggregate alias
        "SELECT sku_code, SUM(qty) AS qty FROM sku_sales GROUP BY sku_code \
         HAVING sku_code <> 'SKU_C' AND qty >= 0 ORDER BY sku_code",
        // Subquery inside HAVING must stay untouched while outer alias expands
        "SELECT sku_code, SUM(qty) AS qty FROM sku_sales GROUP BY sku_code \
         HAVING qty IN (SELECT qty FROM sku_sales WHERE qty > 0) OR qty > 10 ORDER BY sku_code",
    ];

    for sql in queries {
        let (eng_olap, rows_olap) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap_or_else(|e| panic!("forced OLAP failed for `{sql}`: {e}")),
        );
        let (_, rows_sql) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(eng_olap, EngineKind::Olap, "expected OLAP for `{sql}`");
        assert_eq!(rows_olap, rows_sql, "OLAP vs SQLite mismatch for `{sql}`");
    }

    mgr.shutdown().await;
}

#[tokio::test]
async fn test_olap_param_injection_double_quotes_and_negative_unary_safety() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 0;
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE secrets (id INTEGER PRIMARY KEY, tenant_id INTEGER, owner TEXT, secret TEXT)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO secrets VALUES (1, 1, 'alice', 't1-secret'), (2, 2, 'bob', 't2-secret')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. Backslash + single quote in bound text parameter must NOT cause SQL injection.
    let inj_params = QueryParams::Positional(vec![SqlValue::Text(r"\' OR 1=1 --".to_string())]);
    let inj_sql = "SELECT id, secret FROM secrets WHERE owner = ? AND tenant_id = 1 ORDER BY id";
    let (eng_inj, rows_inj_olap) = extract_rows(
        mgr.execute("default", 2, inj_sql, inj_params.clone(), EngineHint::Olap)
            .await
            .expect("OLAP must execute safely without SQL injection"),
    );
    let (_, rows_inj_sql) = extract_rows(
        mgr.execute("default", 2, inj_sql, inj_params.clone(), EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_inj, EngineKind::Olap);
    assert_eq!(rows_inj_olap, rows_inj_sql);
    assert!(rows_inj_olap.is_empty(), "injection payload must match 0 rows");

    // 2. Embedded doubled single quotes (`a''b`) in text params and raw literals must be preserved verbatim.
    let dq_params = QueryParams::Positional(vec![SqlValue::Text("a''b".to_string())]);
    let dq_sql = "SELECT ? AS val FROM secrets WHERE id = 1";
    let (eng_dq, rows_dq_olap) = extract_rows(
        mgr.execute("default", 2, dq_sql, dq_params.clone(), EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, rows_dq_sql) = extract_rows(
        mgr.execute("default", 2, dq_sql, dq_params, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_dq, EngineKind::Olap);
    assert_eq!(rows_dq_olap, rows_dq_sql);
    assert_eq!(rows_dq_olap, vec![vec![SqlValue::Text("a''b".to_string())]]);

    let lit_sql = r#"SELECT 'foo\''' AS a, 'x''''y' AS b FROM secrets WHERE id = 1"#;
    let (eng_lit, rows_lit_olap) = extract_rows(
        mgr.execute("default", 2, lit_sql, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, rows_lit_sql) = extract_rows(
        mgr.execute("default", 2, lit_sql, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_lit, EngineKind::Olap);
    assert_eq!(rows_lit_olap, rows_lit_sql);

    // 3. Unary minus before negative integer/float param must NOT serialize as `--` SQL comment.
    let neg_sql = "SELECT -? AS a, -? AS b FROM secrets WHERE id = 1";
    let neg_params =
        QueryParams::Positional(vec![SqlValue::Integer(-5), SqlValue::Real(-2.5)]);
    let (eng_neg, rows_neg_olap) = extract_rows(
        mgr.execute("default", 2, neg_sql, neg_params.clone(), EngineHint::Olap)
            .await
            .expect("unary minus on negative bound params must not become `--` comment"),
    );
    let (_, rows_neg_sql) = extract_rows(
        mgr.execute("default", 2, neg_sql, neg_params, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_neg, EngineKind::Olap);
    assert_eq!(rows_neg_olap, rows_neg_sql);

    // 4. Cross-parameter newline injection via `-?` + `\n...` must NOT bypass WHERE.
    let cross_sql = "SELECT id, -? AS n, ? AS tag FROM secrets WHERE tenant_id = 1 ORDER BY id";
    let cross_params = QueryParams::Positional(vec![
        SqlValue::Integer(-5),
        SqlValue::Text("\nsecret FROM secrets --".to_string()),
    ]);
    let (eng_cross, rows_cross_olap) = extract_rows(
        mgr.execute("default", 2, cross_sql, cross_params.clone(), EngineHint::Olap)
            .await
            .expect("cross-param negative + newline must execute safely"),
    );
    let (_, rows_cross_sql) = extract_rows(
        mgr.execute("default", 2, cross_sql, cross_params, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_cross, EngineKind::Olap);
    assert_eq!(rows_cross_olap, rows_cross_sql);
    assert_eq!(rows_cross_olap.len(), 1);

    mgr.shutdown().await;
}

#[tokio::test]
async fn test_olap_vs_sqlite_semantic_parity_and_router_hardening() {
    use crate::router::{
        DbAdminCommand, parse_admin_command, parse_consistency_hint, parse_db_admin_sql,
        parse_engine_hint,
    };
    use rustsql_common::ReadConsistency;

    // Router / hint / admin parser edge cases
    assert!(parse_admin_command("OPTIMIZE TABLE t; DROP TABLE u").is_none());
    assert!(parse_admin_command("OPTIMIZE TABLE t EXTRA").is_none());
    assert!(parse_admin_command("OPTIMIZE TABLE \"\"").is_none());
    assert_eq!(
        parse_engine_hint(
            "-- leading note\n/* block */ /*+ ENGINE( OLAP ) */ SELECT 1",
            EngineHint::Auto
        ),
        EngineHint::Olap
    );
    assert_eq!(
        parse_consistency_hint("/* a */ /*+ CONSISTENCY( LINEARIZABLE ) */ SELECT 1"),
        Some(ReadConsistency::Linearizable)
    );
    assert!(parse_db_admin_sql("DROP DATABASE \"\"").is_none());
    assert!(parse_db_admin_sql("DROP DATABASE IF EXISTS ``").is_none());
    assert_eq!(
        parse_db_admin_sql("DROP DATABASE foo -- trailing comment"),
        Some(DbAdminCommand::DropDatabase {
            target: "foo".to_string(),
            if_exists: false,
        })
    );

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE parity (id INTEGER PRIMARY KEY, grp INTEGER, val REAL, txt TEXT, js TEXT)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO parity VALUES \
         (1, 1, 5.7, 'hello', '{\"n\":10,\"obj\":{\"k\":1}}'), \
         (2, 2, 9007199254740991.0, 'ä', '{\"n\":2,\"arr\":[1,2,3]}'), \
         (3, 1, 1.0, 'a\\x', '{\"n\":3}'), \
         (4, 2, 2.0, 'a%', '{\"n\":4}')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Queries that MUST execute identically in forced OLAP vs SQLite
    let olap_parity_queries = [
        "SELECT id, GREATEST(id, NULL, 10), LEAST(id, NULL, 0) FROM parity ORDER BY id",
        "SELECT id, LEFT(txt, -2), RIGHT(txt, -2), LEFT(txt, 2), RIGHT(txt, 2) FROM parity ORDER BY id",
        "SELECT id, val % 2.1, id % 0, id % 2 FROM parity ORDER BY id",
        "SELECT id, json_array_length(js), json_array_length(js, '$.arr'), json_array_length(js, '$.missing') FROM parity ORDER BY id",
        "SELECT id, round(val, 2) FROM parity ORDER BY id",
        "SELECT id, IIF('1abc', 1, 0), IIF('NaN', 1, 0), IIF('inf', 1, 0) FROM parity ORDER BY id",
        "SELECT id, datetime('now', 'unixepoch') FROM parity ORDER BY id",
        "SELECT grp, SUM(val) AS tot FROM parity GROUP BY 1 HAVING grp > 1 AND tot > 0 ORDER BY 1",
        "SELECT COALESCE(txt, 'N''A') AS g, COUNT(*) FROM parity GROUP BY COALESCE(txt, 'N''A') ORDER BY 1",
    ];
    for sql in olap_parity_queries {
        let (eng_olap, rows_olap) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap_or_else(|e| panic!("OLAP failed for `{sql}`: {e}")),
        );
        let (_, rows_sql) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(eng_olap, EngineKind::Olap, "expected OLAP for `{sql}`");
        assert_eq!(rows_olap, rows_sql, "OLAP vs SQLite mismatch for `{sql}`");
    }

    // Queries that MUST produce exact SQLite results in Auto mode (falling back cleanly where needed)
    let auto_parity_queries = [
        "SELECT id, COALESCE(id, 'fallback'), NULLIF(id, '1') FROM parity ORDER BY id",
        "SELECT id, json_extract(js, '$.n') FROM parity ORDER BY json_extract(js, '$.n')",
        "SELECT id FROM parity WHERE txt LIKE 'Ä' ORDER BY id",
        "SELECT id FROM parity WHERE txt LIKE 'a\\%' ORDER BY id",
        "SELECT grp, SUM(val) AS grp FROM parity GROUP BY 1 HAVING grp > 1 ORDER BY 1",
    ];
    for sql in auto_parity_queries {
        let (_, rows_auto) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap_or_else(|e| panic!("Auto failed for `{sql}`: {e}")),
        );
        let (_, rows_sql) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(rows_auto, rows_sql, "Auto vs SQLite mismatch for `{sql}`");
    }

    // Backslash LIKE with bound parameter must also match SQLite (literal `\`, not escape).
    let like_params = QueryParams::Positional(vec![SqlValue::Text("a\\%".to_string())]);
    let (_, rows_like_auto) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id FROM parity WHERE txt LIKE ? ORDER BY id",
            like_params.clone(),
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    let (_, rows_like_sql) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id FROM parity WHERE txt LIKE ? ORDER BY id",
            like_params,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(rows_like_auto, rows_like_sql);
    assert_eq!(rows_like_auto, vec![vec![SqlValue::Integer(3)]]);

    mgr.shutdown().await;
}

#[tokio::test]
async fn phase1_per_column_cache_eviction_exact_stats_zonemap_and_zero_alloc_udfs() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.flush_max_rows = 256;
    cfg.columnar.cache_memory_mb = 2; // Tight budget to exercise per-column caching & eviction
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE fact (
            id INTEGER PRIMARY KEY,
            dt TEXT,
            region_id INTEGER,
            status INTEGER,
            qty INTEGER,
            amt REAL,
            all_null_i INTEGER,
            txt TEXT,
            payload TEXT
        )",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TABLE dim_reg (region_id INTEGER PRIMARY KEY, rname TEXT)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO dim_reg VALUES (1, 'North'), (2, 'South'), (3, 'East'), (4, 'West')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Insert 400 rows (including negative values, NULLs, ASCII + UTF-8/emoji strings, wide payload)
    let mut vals = Vec::new();
    for i in 1..=400i64 {
        let dt = match i % 4 {
            0 => "2026-01-15",
            1 => "2026-04-20",
            2 => "2026-09-25",
            _ => "2026-11-30",
        };
        let reg = (i % 4) + 1;
        let st = if i % 10 == 0 { "NULL".to_string() } else { format!("{}", ((i % 5) + 1) * 10) };
        let qty = if i % 20 == 0 { "NULL".to_string() } else { format!("{}", i - 50) };
        let amt = if i % 15 == 0 { "NULL".to_string() } else { format!("{}.25", i) };
        let txt = match i % 5 {
            0 => "NULL".to_string(),
            1 => "'2026-09-25_alpha'".to_string(),
            2 => "'你好世界🚀RustSQL'".to_string(),
            3 => "'promo_7_match'".to_string(),
            _ => "'abc'".to_string(),
        };
        let payload = format!("'pad_{i:04}_{}'", "x".repeat(256));
        vals.push(format!("({i}, '{dt}', {reg}, {st}, {qty}, {amt}, NULL, {txt}, {payload})"));
    }
    let insert_sql = format!("INSERT INTO fact VALUES {}", vals.join(","));
    mgr.execute("default", 1, &insert_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // Flush & compact into clean Parquet segments so ColumnMinMax (null_count, sum_i64) is populated.
    mgr.execute("default", 1, "OPTIMIZE TABLE fact", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "OPTIMIZE TABLE dim_reg", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // Reopen cleanly from disk so RAM cache starts completely cold.
    mgr.shutdown().await;
    let mut cfg2 = Config::default();
    cfg2.server.data_dir = dir.path().to_path_buf();
    cfg2.olap.min_rows_for_olap = 1;
    cfg2.columnar.cache_memory_mb = 2;
    let mgr = DatabaseManager::open(cfg2).unwrap();

    // 1. Query only `qty` -> must populate ONLY `qty` in per-column cache (leaving `payload` uncached).
    let (eng_q1, rows_q1) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*), COUNT(qty), SUM(qty), MIN(qty), MAX(qty), COUNT(all_null_i), SUM(all_null_i) FROM fact",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    let (_, rows_q1_sql) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*), COUNT(qty), SUM(qty), MIN(qty), MAX(qty), COUNT(all_null_i), SUM(all_null_i) FROM fact",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_q1, EngineKind::Olap);
    assert_eq!(rows_q1, rows_q1_sql, "exact stats aggregate must match SQLite 100%");

    // Touch `region_id` and `qty` via GROUP BY so those columns populate cache; verify inline hit
    // on cached columns while `payload` remains uncached.
    let _ = mgr
        .execute(
            "default",
            2,
            "SELECT region_id, SUM(qty) FROM fact GROUP BY region_id",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap();
    let db = mgr.get_db("default").unwrap();
    let snap = db.columnar.get_table("fact").unwrap().snapshot();
    assert!(!snap.segments.is_empty());
    let seg0 = &snap.segments[0];
    let qty_idx = snap.olap_schema.index_of("qty").unwrap();
    let payload_idx = snap.olap_schema.index_of("payload").unwrap();
    assert!(
        seg0.try_open_cached_iter(&snap.olap_schema, &[qty_idx], 1024)
            .is_some(),
        "queried column `qty` must hit inline per-column cache"
    );
    assert!(
        seg0.try_open_cached_iter(&snap.olap_schema, &[payload_idx], 1024)
            .is_none(),
        "unqueried column `payload` must NOT be loaded into per-column cache"
    );
    // Verify sum_i64 and null_count metadata were persisted accurately on segment write.
    let qty_stat = seg0.meta.col_stats.get("qty").unwrap();
    assert!(qty_stat.sum_i64.is_some());
    assert!(qty_stat.null_count.is_some());

    // 2. Comprehensive SQLite parity across ZoneMap (IN, BETWEEN, IS NULL, IS NOT NULL, prefix LIKE),
    //    JOIN with Statistics, and zero-alloc UDFs (SUBSTR, LEFT, RIGHT, INSTR, IFNULL).
    let parity_queries = [
        // ZoneMap predicates
        "SELECT COUNT(*), SUM(qty) FROM fact WHERE region_id IN (1, 3)",
        "SELECT COUNT(*), SUM(qty) FROM fact WHERE region_id IN (99, 100)",
        "SELECT COUNT(*), SUM(qty) FROM fact WHERE dt BETWEEN '2026-04-01' AND '2026-09-30'",
        "SELECT COUNT(*) FROM fact WHERE all_null_i IS NOT NULL",
        "SELECT COUNT(*) FROM fact WHERE all_null_i IS NULL",
        "SELECT COUNT(*) FROM fact WHERE status IS NULL",
        "SELECT COUNT(*) FROM fact WHERE status IS NOT NULL",
        "SELECT COUNT(*) FROM fact WHERE dt LIKE '2026-09%'",
        "SELECT COUNT(*) FROM fact WHERE dt LIKE '2099-%'",
        // JOIN using Statistics / CollectLeft broadcast
        "SELECT d.rname, COUNT(*), SUM(f.qty) FROM fact f JOIN dim_reg d ON f.region_id = d.region_id WHERE f.status IS NOT NULL GROUP BY d.rname ORDER BY d.rname",
        // Zero-alloc SUBSTR edge cases (ASCII, UTF-8/emoji, start=0, negative start, negative len, omitted len, numeric)
        "SELECT id, SUBSTR(dt, 1, 7), SUBSTR(txt, 1, 4), SUBSTR(txt, 0, 3), SUBSTR(txt, -4, 3), SUBSTR(txt, 4, -2), SUBSTR(txt, 3), SUBSTR(id, 1, 2) FROM fact WHERE id <= 25 ORDER BY id",
        // Zero-alloc LEFT / RIGHT / INSTR / IFNULL (mixed nulls, zero nulls, all nulls)
        "SELECT id, LEFT(txt, 4), RIGHT(txt, 4), LEFT(txt, 0), RIGHT(txt, -3), INSTR(txt, '世界'), INSTR(txt, 'promo'), INSTR(txt, ''), IFNULL(status, -1), IFNULL(id, -1), IFNULL(all_null_i, 777) FROM fact WHERE id <= 25 ORDER BY id",
    ];
    for sql in parity_queries {
        let (eng, olap_rows) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap_or_else(|e| panic!("OLAP error on `{sql}`: {e}")),
        );
        let (_, sql_rows) = extract_rows(
            mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(eng, EngineKind::Olap, "expected OLAP for `{sql}`");
        assert_eq!(olap_rows, sql_rows, "parity mismatch on `{sql}`");
    }

    // 3. Mutate table (DELETE + UPDATE + INSERT delta + ALTER TABLE ADD COLUMN) and verify
    //    Statistics never serve stale cached aggregates and inline per-column cache handles
    //    deletes & missing evolved columns accurately.
    mgr.execute("default", 1, "DELETE FROM fact WHERE id <= 10", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "default",
        1,
        "UPDATE fact SET qty = 9999 WHERE id = 11",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "INSERT INTO fact VALUES (401, '2026-12-01', 2, 30, 500, 12.5, NULL, 'delta_row', 'p')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "ALTER TABLE fact ADD COLUMN evolved_col INTEGER",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    for sql in [
        "SELECT COUNT(*), COUNT(qty), SUM(qty), MIN(qty), MAX(qty) FROM fact",
        "SELECT COUNT(*), COUNT(evolved_col), SUM(evolved_col) FROM fact",
        "SELECT region_id, SUM(qty) FROM fact GROUP BY region_id ORDER BY region_id",
    ] {
        // Run twice so second run exercises warm inline cache with deleted RoaringTreemap & known_missing_cols.
        for _ in 0..2 {
            let (_, olap_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap(),
            );
            let (_, sql_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                    .await
                    .unwrap(),
            );
            assert_eq!(olap_rows, sql_rows, "post-mutation parity mismatch on `{sql}`");
        }
    }

    mgr.shutdown().await;
}

#[tokio::test]
async fn phase2_sorted_compaction_morsel_utf8view_and_simd_like() {
    use crate::router::{AdminCommand, parse_admin_command};
    use datafusion::arrow::array::Array;

    // Verify OPTIMIZE TABLE ORDER BY parser forms & strict rejection of trailing garbage.
    assert_eq!(
        parse_admin_command("OPTIMIZE TABLE orders ORDER BY (dt, region_id)"),
        Some(AdminCommand::OptimizeTable {
            table: Some("orders".to_string()),
            order_by: Some(vec!["dt".to_string(), "region_id".to_string()]),
        })
    );
    assert_eq!(
        parse_admin_command("OPTIMIZE TABLE orders ORDER BY dt, region_id;"),
        Some(AdminCommand::OptimizeTable {
            table: Some("orders".to_string()),
            order_by: Some(vec!["dt".to_string(), "region_id".to_string()]),
        })
    );
    assert!(parse_admin_command("OPTIMIZE TABLE orders ORDER BY ()").is_none());
    assert!(parse_admin_command("OPTIMIZE TABLE orders EXTRA").is_none());

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.flush_max_rows = 200;
    cfg.columnar.cache_memory_mb = 32;

    {
        let mgr = DatabaseManager::open(cfg.clone()).unwrap();
        mgr.execute(
            "default",
            1,
            "CREATE TABLE orders_p2 (
                id INTEGER PRIMARY KEY,
                dt TEXT,
                region_id INTEGER,
                amount REAL,
                note TEXT,
                raw_bin BLOB
            )",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        // Insert scrambled dates across multiple segments so segments initially overlap heavily.
        mgr.execute("default", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        for i in 1..=600i64 {
            let month = ((i * 7) % 12) + 1;
            let day = ((i * 13) % 28) + 1;
            let dt = format!("2026-{month:02}-{day:02}");
            let region = (i * 5) % 10 + 1;
            let amt = (i as f64) * 1.25;
            let note = match i % 8 {
                0 => format!("order PROMO_{} fast", i % 10),
                1 => format!("vip promo-{} special", i % 10),
                2 => format!("a\\x_{i}"),
                3 => "你好世界".to_string(),
                4 => "ä".to_string(),
                5 => format!("prefix_2026-{month:02}_tail"),
                6 => "".to_string(),
                _ => format!("std order {i}"),
            };
            mgr.execute(
                "default",
                1,
                "INSERT INTO orders_p2 VALUES (?, ?, ?, ?, ?, NULL)",
                QueryParams::Positional(vec![
                    SqlValue::Integer(i),
                    SqlValue::Text(dt),
                    SqlValue::Integer(region),
                    SqlValue::Real(amt),
                    SqlValue::Text(note),
                ]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
        }
        // Add a NULL row to verify NULLS FIRST sorting & LIKE NULL propagation.
        mgr.execute(
            "default",
            1,
            "INSERT INTO orders_p2 VALUES (601, NULL, NULL, 0.0, NULL, NULL)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute("default", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();

        // Create secondary index on (dt, region_id): must auto-infer default sort key.
        mgr.execute(
            "default",
            1,
            "CREATE INDEX idx_orders_p2_dt_reg ON orders_p2(dt, region_id)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let db = mgr.get_db("default").unwrap();
        let snap_before = db.columnar.get_table("orders_p2").unwrap().snapshot();
        assert_eq!(snap_before.sort_key, vec!["dt".to_string(), "region_id".to_string()]);
        assert!(!snap_before.explicit_sort_key);
        // OLAP schema TEXT columns must use Utf8View while storage_schema stays standard Utf8.
        assert_eq!(
            snap_before.olap_schema.field_with_name("dt").unwrap().data_type(),
            &datafusion::arrow::datatypes::DataType::Utf8View
        );
        assert_eq!(
            snap_before.storage_schema.field_with_name("dt").unwrap().data_type(),
            &datafusion::arrow::datatypes::DataType::Utf8
        );

        // Run OPTIMIZE TABLE -> triggers MergeTree-style external sort compaction by (dt, region_id).
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE orders_p2",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let snap_sorted = db.columnar.get_table("orders_p2").unwrap().snapshot();
        assert!(!snap_sorted.segments.is_empty());
        // Verify physical row order inside compacted segment(s) is monotonically sorted by (dt, region_id) NULLS FIRST.
        let mut phys_keys: Vec<(Option<String>, Option<i64>)> = Vec::new();
        for seg in &snap_sorted.segments {
            let batches = seg
                .read_projected(&snap_sorted.olap_schema, &[1, 2])
                .unwrap();
            for b in batches {
                let dt_arr = b
                    .column(0)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::StringViewArray>()
                    .expect("dt must be Utf8View in OLAP scan");
                let reg_arr = b
                    .column(1)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::Int64Array>()
                    .unwrap();
                for row in 0..b.num_rows() {
                    phys_keys.push((
                        if dt_arr.is_null(row) {
                            None
                        } else {
                            Some(dt_arr.value(row).to_string())
                        },
                        if reg_arr.is_null(row) {
                            None
                        } else {
                            Some(reg_arr.value(row))
                        },
                    ));
                }
            }
        }
        assert_eq!(phys_keys.len(), 601);
        assert_eq!(phys_keys[0], (None, None), "NULLS FIRST must lead sorted segment");
        for w in phys_keys.windows(2) {
            assert!(w[0] <= w[1], "sorted segment out of order: {:?} > {:?}", w[0], w[1]);
        }

        // Delete a subset of rows and verify Morsel row-range slicing matches full scan identically
        // on BOTH hot cached path AND cold ParquetStream fallback path.
        mgr.execute(
            "default",
            1,
            "DELETE FROM orders_p2 WHERE id % 11 = 0",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let snap_del = db.columnar.get_table("orders_p2").unwrap().snapshot();
        let seg0 = Arc::clone(&snap_del.segments[0]);
        let total_raw = seg0.meta.row_count as usize;
        // Full reference IDs
        let mut full_ids = Vec::new();
        for b in seg0.read_projected(&snap_del.olap_schema, &[0]).unwrap() {
            let arr = b
                .column(0)
                .as_any()
                .downcast_ref::<datafusion::arrow::array::Int64Array>()
                .unwrap();
            for i in 0..arr.len() {
                full_ids.push(arr.value(i));
            }
        }
        // Morsel range slices (5 slices over cached columns)
        let mut sliced_cached_ids = Vec::new();
        let step = total_raw.div_ceil(5);
        for s in (0..total_raw).step_by(step) {
            let e = (s + step).min(total_raw);
            let mut it = seg0
                .open_projected_iter_range(
                    Arc::clone(&snap_del.olap_schema),
                    vec![0],
                    128,
                    Some((s, e)),
                )
                .unwrap();
            assert!(it.is_in_memory(), "expected hot inline cached morsel slice");
            while let Some(b) = it.next_batch().unwrap() {
                let arr = b
                    .column(0)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::Int64Array>()
                    .unwrap();
                for i in 0..arr.len() {
                    sliced_cached_ids.push(arr.value(i));
                }
            }
        }
        assert_eq!(sliced_cached_ids, full_ids);

        // Now force cold ParquetStream fallback (0-byte cache budget) and verify identical morsel slices!
        let cold_seg = crate::columnar::segment::SegmentEntry::new(
            seg0.meta.clone(),
            seg0.path.clone(),
            Arc::clone(&seg0.deleted),
            None,
            None,
            crate::columnar::segment::SegmentCacheBudget::new(0),
        );
        let mut sliced_cold_ids = Vec::new();
        for s in (0..total_raw).step_by(step) {
            let e = (s + step).min(total_raw);
            let mut it = cold_seg
                .open_projected_iter_range(
                    Arc::clone(&snap_del.olap_schema),
                    vec![0],
                    64,
                    Some((s, e)),
                )
                .unwrap();
            assert!(!it.is_in_memory(), "expected cold ParquetStream morsel fallback");
            while let Some(b) = it.next_batch().unwrap() {
                let arr = b
                    .column(0)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::Int64Array>()
                    .unwrap();
                for i in 0..arr.len() {
                    sliced_cold_ids.push(arr.value(i));
                }
            }
        }
        assert_eq!(sliced_cold_ids, full_ids);

        // Exhaustive OLAP vs SQLite parity for Utf8View UDFs + SIMD sqlite_like_ascii.
        let olap_queries = [
            "SELECT substr(dt, 1, 7) AS ym, COUNT(*), ROUND(SUM(amount), 2) FROM orders_p2 GROUP BY 1 ORDER BY 1",
            "SELECT LEFT(dt, 7), RIGHT(dt, 2), COUNT(*) FROM orders_p2 GROUP BY 1, 2 ORDER BY 1, 2",
            "SELECT COUNT(*), ROUND(SUM(amount), 2) FROM orders_p2 WHERE note LIKE '%promo_7%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%PROMO_7%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note NOT LIKE '%promo_7%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE 'order%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%FAST'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%2026-09%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE 'a\\%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE ''",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%%%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '____'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '___'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE 'order%promo%fast'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%_%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE dt LIKE '2026-09%'",
            "SELECT COUNT(*) FROM orders_p2 WHERE COALESCE(note, 'missing') LIKE '%missing%'",
        ];
        for sql in olap_queries {
            let (eng, olap_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap_or_else(|e| panic!("OLAP failed on `{sql}`: {e}")),
            );
            let (_, sql_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                    .await
                    .unwrap(),
            );
            assert_eq!(eng, EngineKind::Olap, "expected OLAP for `{sql}`");
            assert_eq!(olap_rows, sql_rows, "OLAP vs SQLite mismatch on `{sql}`");
        }

        // Parameterized literal-backslash LIKE must now also run natively in OLAP and match SQLite.
        let (eng_bs, olap_bs) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE ?",
                QueryParams::Positional(vec![SqlValue::Text("a\\%".to_string())]),
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, sql_bs) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE ?",
                QueryParams::Positional(vec![SqlValue::Text("a\\%".to_string())]),
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(eng_bs, EngineKind::Olap);
        assert_eq!(olap_bs, sql_bs);

        // Non-ASCII LIKE ('Ä' must NOT fold 'ä') and ESCAPE must still match SQLite in Auto mode.
        for sql in [
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE 'Ä'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '_好__'",
            "SELECT COUNT(*) FROM orders_p2 WHERE note LIKE '%promo\\_7%' ESCAPE '\\'",
        ] {
            let (_, auto_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap(),
            );
            let (_, sql_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                    .await
                    .unwrap(),
            );
            assert_eq!(auto_rows, sql_rows, "Auto vs SQLite mismatch on `{sql}`");
        }

        // Explicit OPTIMIZE TABLE ORDER BY validation: reject unknown & BLOB columns.
        assert!(
            mgr.execute(
                "default",
                1,
                "OPTIMIZE TABLE orders_p2 ORDER BY (no_such_col)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .is_err()
        );
        assert!(
            mgr.execute(
                "default",
                1,
                "OPTIMIZE TABLE orders_p2 ORDER BY (raw_bin)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .is_err()
        );

        // Explicit OPTIMIZE TABLE ORDER BY (region_id, dt) re-clusters and persists explicit_sort_key=true.
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE orders_p2 ORDER BY (region_id, dt)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let snap_exp = db.columnar.get_table("orders_p2").unwrap().snapshot();
        assert_eq!(
            snap_exp.sort_key,
            vec!["region_id".to_string(), "dt".to_string()]
        );
        assert!(snap_exp.explicit_sort_key);

        mgr.shutdown().await;
    }

    // Reopen from disk and confirm manifest restored explicit sort_key cleanly.
    let mgr2 = DatabaseManager::open(cfg).unwrap();
    let snap_reopened = mgr2
        .get_db("default")
        .unwrap()
        .columnar
        .get_table("orders_p2")
        .unwrap()
        .snapshot();
    assert_eq!(
        snap_reopened.sort_key,
        vec!["region_id".to_string(), "dt".to_string()]
    );
    assert!(snap_reopened.explicit_sort_key);
    mgr2.shutdown().await;
}

#[tokio::test]
async fn phase3_page_index_plan_cache_ordering_and_dynamic_filters() {
    use crate::columnar::segment::{PageFilterBound, SegmentCacheBudget, SegmentEntry};
    use datafusion::arrow::array::Array;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.flush_max_rows = 8_000;
    cfg.columnar.cache_memory_mb = 32;
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE p3_sales (id INTEGER PRIMARY KEY, dt TEXT, region_id INTEGER, amount INTEGER, channel TEXT)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Load 20,000 rows via CSV COPY (also validates >2 Parquet 8,192-row pages in one sorted segment).
    let csv_path = dir.path().join("p3_sales.csv");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&csv_path).unwrap();
        writeln!(f, "id,dt,region_id,amount,channel").unwrap();
        for i in 1..=20_000i64 {
            let day = ((i * 37) % 300) + 1;
            let month = (day - 1) / 30 + 1;
            let dom = (day - 1) % 30 + 1;
            let dt = format!("2026-{month:02}-{dom:02}");
            let reg = (i % 10) + 1;
            let amt = ((i * 9973) % 100_000) + 1;
            let ch = match i % 4 {
                0 => "web",
                1 => "app",
                2 => "mini",
                _ => "store",
            };
            writeln!(f, "{i},{dt},{reg},{amt},{ch}").unwrap();
        }
    }

    let copy_sql = format!(
        "COPY p3_sales FROM '{}' WITH (FORMAT csv, HEADER true)",
        csv_path.display()
    );
    let copy_res = mgr
        .execute("default", 1, &copy_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    match copy_res {
        rustsql_common::QueryResult::Exec { rows_affected, .. } => assert_eq!(rows_affected, 20_000),
        other => panic!("expected Exec, got {other:?}"),
    }

    mgr.execute(
        "default",
        1,
        "CREATE INDEX idx_p3_dt_reg ON p3_sales(dt, region_id)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute("default", 1, "OPTIMIZE TABLE p3_sales", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // 1. Verify sorted_by_key persisted on compacted segment and Parquet Page Index pruning works
    //    accurately on cold streaming reads (0-byte cache budget).
    let db = mgr.get_db("default").unwrap();
    let snap = db.columnar.get_table("p3_sales").unwrap().snapshot();
    assert_eq!(snap.segments.len(), 1);
    assert_eq!(
        snap.segments[0].meta.sorted_by_key,
        vec!["dt".to_string(), "region_id".to_string()]
    );

    let cold_seg = SegmentEntry::new(
        snap.segments[0].meta.clone(),
        snap.segments[0].path.clone(),
        Arc::clone(&snap.segments[0].deleted),
        None,
        None,
        SegmentCacheBudget::new(0),
    );
    let bounds = vec![PageFilterBound::Utf8 {
        col_lower: "dt".to_string(),
        min_inc: Some("2026-05-10".to_string()),
        max_inc: Some("2026-05-15".to_string()),
    }];
    let mut it = cold_seg
        .open_projected_iter_range_with_page_filters(
            Arc::clone(&snap.olap_schema),
            vec![1],
            4096,
            None,
            &bounds,
        )
        .unwrap();
    let mut cold_scanned_rows = 0usize;
    let mut cold_matched_rows = 0usize;
    while let Some(b) = it.next_batch().unwrap() {
        cold_scanned_rows += b.num_rows();
        let arr = b
            .column(0)
            .as_any()
            .downcast_ref::<datafusion::arrow::array::StringViewArray>()
            .unwrap();
        for i in 0..b.num_rows() {
            if !arr.is_null(i) {
                let s = arr.value(i);
                if ("2026-05-10"..="2026-05-15").contains(&s) {
                    cold_matched_rows += 1;
                }
            }
        }
    }
    // Page index must prune most of the 20,000 rows while retaining 100% of matching rows.
    assert!(
        cold_scanned_rows < 15_000,
        "expected Parquet Page Index to prune disjoint 8192-row pages (scanned {cold_scanned_rows}/20000)"
    );
    let (_, sql_cnt) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*) FROM p3_sales WHERE dt >= '2026-05-10' AND dt <= '2026-05-15'",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(sql_cnt, vec![vec![SqlValue::Integer(cold_matched_rows as i64)]]);

    // 2. Verify LogicalPlan cache serves live snapshot updates, Top-K dynamic filter pushdown,
    //    provable output_ordering queries, and invalidates cleanly on ALTER TABLE ADD COLUMN.
    let queries = [
        "SELECT SUBSTR(dt, 1, 7) AS ym, channel, COUNT(*), SUM(amount) FROM p3_sales GROUP BY 1, 2 ORDER BY 1, 2",
        "SELECT id, dt, amount FROM p3_sales WHERE region_id IN (1, 3, 5) ORDER BY amount DESC, id ASC LIMIT 25",
        "SELECT dt, COUNT(*), SUM(amount) FROM p3_sales GROUP BY dt ORDER BY dt ASC LIMIT 30",
        "SELECT id, dt FROM p3_sales ORDER BY dt DESC, id DESC LIMIT 20",
    ];
    for sql in queries {
        // Run twice: first builds LogicalPlan template, second hits LogicalPlan cache.
        for _ in 0..2 {
            let (eng, olap_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Olap)
                    .await
                    .unwrap(),
            );
            let (_, sql_rows) = extract_rows(
                mgr.execute("default", 2, sql, QueryParams::None, EngineHint::Sqlite)
                    .await
                    .unwrap(),
            );
            assert_eq!(eng, EngineKind::Olap);
            assert_eq!(olap_rows, sql_rows, "parity mismatch for `{sql}`");
        }
    }

    // Mutate with an out-of-order delta + ALTER TABLE ADD COLUMN: cached plan must immediately
    // reflect the new row and invalidate on schema change without stale ordering or schema errors.
    mgr.execute(
        "default",
        1,
        "INSERT INTO p3_sales VALUES (20001, '2025-01-01', 1, 9999999, 'vip')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, olap_top) = extract_rows(
        mgr.execute("default", 2, queries[1], QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, sql_top) = extract_rows(
        mgr.execute("default", 2, queries[1], QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(olap_top, sql_top);
    assert_eq!(olap_top[0][0], SqlValue::Integer(20001));

    let (_, olap_ord) = extract_rows(
        mgr.execute("default", 2, queries[2], QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, sql_ord) = extract_rows(
        mgr.execute("default", 2, queries[2], QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(olap_ord, sql_ord);
    assert_eq!(olap_ord[0][0], SqlValue::Text("2025-01-01".to_string()));

    mgr.execute(
        "default",
        1,
        "ALTER TABLE p3_sales ADD COLUMN extra_tag TEXT",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, olap_evolved) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*), COUNT(extra_tag) FROM p3_sales",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        olap_evolved,
        vec![vec![SqlValue::Integer(20001), SqlValue::Integer(0)]]
    );

    mgr.shutdown().await;
}

#[tokio::test]
async fn phase4_bulk_load_copy_load_data_acid_rollback_triggers_cdc_and_rbac() {
    use crate::router::{SqlAccess, classify_sql_access};
    use std::io::Write;

    assert_eq!(
        classify_sql_access("COPY orders FROM '/tmp/x.csv' (HEADER true)"),
        SqlAccess::AdminBulkLoad
    );
    assert_eq!(
        classify_sql_access("LOAD DATA INFILE '/tmp/x.csv' INTO TABLE orders"),
        SqlAccess::AdminBulkLoad
    );
    assert_eq!(
        classify_sql_access("INSERT INTO orders VALUES (1, 'a'), (2, 'b')"),
        SqlAccess::Write
    );

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    let mgr = DatabaseManager::open(cfg.clone()).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE bl_items (id INTEGER PRIMARY KEY, name TEXT, score REAL, note TEXT DEFAULT 'def_note')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. MySQL LOAD DATA INFILE with quotes, escaped quotes, NULL (\N), and IGNORE 1 LINES (direct fast path).
    let csv1 = dir.path().join("items1.csv");
    {
        let mut f = std::fs::File::create(&csv1).unwrap();
        writeln!(f, "id,name,score,note").unwrap();
        writeln!(f, "1,\"alpha, inc\",12.5,\"say \"\"ok\"\"\"").unwrap();
        writeln!(f, "2,beta,\\N,\\N").unwrap();
        writeln!(f, "3,gamma,99.0,plain").unwrap();
    }
    let load_sql = format!(
        "LOAD DATA INFILE '{}' INTO TABLE bl_items FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '\"' LINES TERMINATED BY '\\n' IGNORE 1 LINES",
        csv1.display()
    );
    mgr.execute("default", 1, &load_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    let (eng, olap_rows) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, name, score, note FROM bl_items ORDER BY id",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    let (_, sql_rows) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, name, score, note FROM bl_items ORDER BY id",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng, EngineKind::Olap);
    assert_eq!(olap_rows, sql_rows);
    assert_eq!(olap_rows[0][1], SqlValue::Text("alpha, inc".to_string()));
    assert_eq!(olap_rows[0][3], SqlValue::Text("say \"ok\"".to_string()));
    assert_eq!(olap_rows[1][2], SqlValue::Null);
    assert_eq!(olap_rows[1][3], SqlValue::Null);

    // 2. ACID rollback on PK constraint violation mid-file: zero partial rows in SQLite OR columnar.
    let csv_bad = dir.path().join("items_bad.csv");
    {
        let mut f = std::fs::File::create(&csv_bad).unwrap();
        writeln!(f, "id,name,score,note").unwrap();
        writeln!(f, "10,good_row,1.0,ok").unwrap();
        writeln!(f, "1,duplicate_pk,2.0,boom").unwrap();
    }
    let bad_sql = format!(
        "COPY bl_items FROM '{}' WITH (FORMAT csv, HEADER true)",
        csv_bad.display()
    );
    assert!(
        mgr.execute("default", 1, &bad_sql, QueryParams::None, EngineHint::Auto)
            .await
            .is_err()
    );
    let (_, cnt_olap) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*) FROM bl_items",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    let (_, cnt_sql) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT COUNT(*) FROM bl_items",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cnt_olap, vec![vec![SqlValue::Integer(3)]]);
    assert_eq!(cnt_sql, vec![vec![SqlValue::Integer(3)]]);

    // 3. Partial-column COPY must fall back cleanly so DEFAULT 'def_note' populates accurately.
    let csv_partial = dir.path().join("items_partial.csv");
    {
        let mut f = std::fs::File::create(&csv_partial).unwrap();
        writeln!(f, "4,delta,5.5").unwrap();
    }
    let partial_sql = format!(
        "COPY bl_items (id, name, score) FROM '{}' (FORMAT csv, HEADER false)",
        csv_partial.display()
    );
    mgr.execute("default", 1, &partial_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, row4) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, note FROM bl_items WHERE id = 4",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        row4,
        vec![vec![SqlValue::Integer(4), SqlValue::Text("def_note".to_string())]]
    );

    // 4. Table with TRIGGER must automatically disable direct bypass and fire triggers reliably.
    mgr.execute(
        "default",
        1,
        "CREATE TABLE bl_audit (item_id INTEGER)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TRIGGER trg_bl_ins AFTER INSERT ON bl_items BEGIN INSERT INTO bl_audit VALUES (NEW.id); END",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let csv_trg = dir.path().join("items_trg.csv");
    {
        let mut f = std::fs::File::create(&csv_trg).unwrap();
        writeln!(f, "5,epsilon,7.5,triggered").unwrap();
    }
    let trg_sql = format!(
        "COPY bl_items FROM '{}' WITH (FORMAT csv, HEADER false)",
        csv_trg.display()
    );
    mgr.execute("default", 1, &trg_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, audit_rows) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT item_id FROM bl_audit",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(audit_rows, vec![vec![SqlValue::Integer(5)]]);

    // 5. Mixed dynamic type into typed column triggers safe post-commit rebuild with SQLite parity.
    mgr.execute(
        "default",
        1,
        "CREATE TABLE bl_dirty (id INTEGER PRIMARY KEY, qty INTEGER)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let csv_dirty = dir.path().join("dirty.csv");
    {
        let mut f = std::fs::File::create(&csv_dirty).unwrap();
        writeln!(f, "1,10").unwrap();
        writeln!(f, "2,not_an_int").unwrap();
    }
    let dirty_sql = format!(
        "COPY bl_dirty FROM '{}' (FORMAT csv, HEADER false)",
        csv_dirty.display()
    );
    mgr.execute("default", 1, &dirty_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, dirty_auto) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, qty FROM bl_dirty ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    let (_, dirty_sql_rows) = extract_rows(
        mgr.execute(
            "default",
            2,
            "SELECT id, qty FROM bl_dirty ORDER BY id",
            QueryParams::None,
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    assert_eq!(dirty_auto, dirty_sql_rows);

    // 6. COPY inside active explicit transaction is explicitly rejected.
    mgr.execute("default", 9, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    assert!(
        mgr.execute("default", 9, &dirty_sql, QueryParams::None, EngineHint::Auto)
            .await
            .is_err()
    );
    mgr.execute("default", 9, "ROLLBACK", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    mgr.shutdown().await;

    // 7. CDC-enabled DB must capture every bulk-loaded row in CDC binlog (never bypassed).
    let cdc_dir = tempfile::tempdir().unwrap();
    let mut cdc_cfg = Config::default();
    cdc_cfg.server.data_dir = cdc_dir.path().to_path_buf();
    cdc_cfg.cdc.enabled = true;
    let cdc_mgr = DatabaseManager::open(cdc_cfg).unwrap();
    cdc_mgr
        .execute(
            "default",
            1,
            "CREATE TABLE bl_cdc (id INTEGER PRIMARY KEY, v TEXT)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
    let csv_cdc = cdc_dir.path().join("cdc.csv");
    {
        let mut f = std::fs::File::create(&csv_cdc).unwrap();
        writeln!(f, "1,one").unwrap();
        writeln!(f, "2,two").unwrap();
    }
    let cdc_sql = format!("COPY bl_cdc FROM '{}' (FORMAT csv)", csv_cdc.display());
    cdc_mgr
        .execute("default", 1, &cdc_sql, QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let batch = cdc_mgr
        .get_db("default")
        .unwrap()
        .cdc_fetch(0, &["bl_cdc".to_string()], 100)
        .await
        .unwrap();
    let insert_events = batch
        .events
        .iter()
        .filter(|e| matches!(e.op, rustsql_common::CdcOp::Insert))
        .count();
    assert_eq!(insert_events, 2, "CDC must capture all bulk-loaded inserts");
    cdc_mgr.shutdown().await;
}
