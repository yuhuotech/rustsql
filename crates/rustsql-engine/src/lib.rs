pub mod columnar;
pub mod manager;
pub mod olap;
pub mod reader_pool;
pub mod router;
pub mod sqlite_util;
pub mod writer;

pub use columnar::ColumnarStore;
pub use manager::{Database, DatabaseManager};
pub use olap::OlapEngine;
pub use reader_pool::ReaderPool;
pub use writer::{ChangeSink, NoopChangeSink, RowChange, WriterHandle};

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use rusqlite::Connection;
    use rustsql_common::{
        Config, EngineHint, EngineKind, QueryParams, QueryResult, Result, SqlValue, SqliteConfig,
    };
    use std::sync::Arc;
    use tempfile::tempdir;

    struct RecordingSink {
        events: Mutex<Vec<(u64, Vec<RowChange>)>>,
        schema_changes: Mutex<Vec<i64>>,
    }

    impl ChangeSink for RecordingSink {
        fn on_commit(&self, _conn: &Connection, changes: Vec<RowChange>, committed_seq: u64) {
            self.events.lock().push((committed_seq, changes));
        }
        fn on_schema_change(&self, _conn: &Connection, new_schema_version: i64) {
            self.schema_changes.lock().push(new_schema_version);
        }
        fn on_optimize_table(&self, _conn: &Connection, _table: Option<&str>) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn writer_group_commit_isolation_tx_and_cdc() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("main.db");
        let cfg = SqliteConfig {
            group_commit_max_batch: 64,
            group_commit_max_wait_us: 5000,
            ..SqliteConfig::default()
        };
        let sink = Arc::new(RecordingSink {
            events: Mutex::new(Vec::new()),
            schema_changes: Mutex::new(Vec::new()),
        });

        let writer =
            Arc::new(WriterHandle::spawn(db_path.clone(), cfg.clone(), sink.clone()).unwrap());
        let readers = ReaderPool::open(&db_path, &cfg).unwrap();

        writer
            .execute(
                1,
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT UNIQUE, amount REAL)".into(),
                QueryParams::None,
            )
            .await
            .unwrap();
        assert!(!sink.schema_changes.lock().is_empty());

        let mut handles = Vec::new();
        for i in 0..50i64 {
            let w = Arc::clone(&writer);
            let name = if i == 25 {
                "item_0".to_string()
            } else {
                format!("item_{i}")
            };
            handles.push(tokio::spawn(async move {
                w.execute(
                    (i + 10) as u64,
                    "INSERT INTO items (name, amount) VALUES (?, ?)".into(),
                    QueryParams::Positional(vec![
                        SqlValue::Text(name),
                        SqlValue::Real(i as f64 * 10.0),
                    ]),
                )
                .await
            }));
        }

        let mut ok_count = 0usize;
        let mut err_count = 0usize;
        for h in handles {
            match h.await.unwrap() {
                Ok(_) => ok_count += 1,
                Err(_) => err_count += 1,
            }
        }
        assert_eq!(ok_count, 49);
        assert_eq!(err_count, 1);

        let res = readers
            .query("SELECT COUNT(*) FROM items".into(), QueryParams::None)
            .await
            .unwrap();
        match res {
            QueryResult::Rows { rows, .. } => assert_eq!(rows[0][0], SqlValue::Integer(49)),
            _ => panic!("expected rows"),
        }

        let total_captured: usize = sink.events.lock().iter().map(|(_, ch)| ch.len()).sum();
        assert_eq!(total_captured, 49);

        writer.execute(99, "BEGIN".into(), QueryParams::None).await.unwrap();
        assert!(writer.is_session_in_tx(99));
        writer
            .execute(
                99,
                "INSERT INTO items (name, amount) VALUES ('temp_tx', 999.0)".into(),
                QueryParams::None,
            )
            .await
            .unwrap();
        writer
            .execute(99, "ROLLBACK".into(), QueryParams::None)
            .await
            .unwrap();
        assert!(!writer.is_session_in_tx(99));

        let total_after_rb: usize = sink.events.lock().iter().map(|(_, ch)| ch.len()).sum();
        assert_eq!(total_after_rb, 49);

        let events_before_del = sink.events.lock().len();
        writer
            .execute(1, "DELETE FROM items".into(), QueryParams::None)
            .await
            .unwrap();
        let delete_events: usize = sink.events.lock()[events_before_del..]
            .iter()
            .flat_map(|(_, ch)| ch.iter())
            .filter(|c| matches!(c, RowChange::Delete { .. }))
            .count();
        assert_eq!(delete_events, 49);

        writer.shutdown().await;
    }

    fn extract_rows(res: QueryResult) -> (EngineKind, Vec<Vec<SqlValue>>) {
        match res {
            QueryResult::Rows { engine, rows, .. } => (engine, rows),
            other => panic!("expected rows, got {other:?}"),
        }
    }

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
        mgr.execute(
            "default",
            1,
            "OPTIMIZE TABLE orders",
            QueryParams::None,
            EngineHint::Auto,
        )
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
        mgr3.execute(
            "default",
            4,
            "OPTIMIZE TABLE wr_tags",
            QueryParams::None,
            EngineHint::Auto,
        )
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
    async fn regression_eng01_to_eng06_and_sql_access_classifier() {
        use crate::router::{SqlAccess, classify_sql_access};

        // 1. SQL RBAC access classifier (SRV-02)
        assert_eq!(classify_sql_access("SELECT 1"), SqlAccess::ReadOnly);
        assert_eq!(classify_sql_access("PRAGMA table_info(orders)"), SqlAccess::ReadOnly);
        assert_eq!(classify_sql_access("SHOW RUSTSQL STATUS"), SqlAccess::ReadOnly);
        assert_eq!(
            classify_sql_access("WITH cte AS (SELECT 1) DELETE FROM orders"),
            SqlAccess::Write
        );
        assert_eq!(
            classify_sql_access("SELECT 1; DROP TABLE orders"),
            SqlAccess::Write
        );
        assert_eq!(
            classify_sql_access("PRAGMA wal_checkpoint(TRUNCATE)"),
            SqlAccess::Write
        );
        assert_eq!(classify_sql_access("PRAGMA optimize"), SqlAccess::Write);
        assert_eq!(classify_sql_access("OPTIMIZE TABLE orders"), SqlAccess::Write);
        assert_eq!(
            classify_sql_access("/* hi */ DROP   DATABASE IF EXISTS secret_db;"),
            SqlAccess::AdminDb {
                target: "secret_db".to_string()
            }
        );
        assert_eq!(
            classify_sql_access("CREATE DATABASE analytics"),
            SqlAccess::AdminDb {
                target: "analytics".to_string()
            }
        );

        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.flush_max_rows = 2;
        cfg.columnar.flush_interval_ms = 60_000;
        cfg.columnar.compact_min_segments = 100;
        cfg.olap.min_rows_for_olap = 1;
        let mgr = DatabaseManager::open(cfg.clone()).unwrap();

        // 2. ENG-01: WITHOUT ROWID multi-segment phantom delete must NOT drop live segments!
        mgr.execute(
            "default",
            1,
            "CREATE TABLE wr_multi (k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        // Create segment 1 with 2 surviving keys
        mgr.execute(
            "default",
            1,
            "INSERT INTO wr_multi VALUES ('keep_a', 10), ('keep_b', 20)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.get_db("default")
            .unwrap()
            .columnar
            .get_table("wr_multi")
            .unwrap()
            .flush_deltas(true)
            .unwrap();
        // Create segment 2 with 20 rows and delete all 20 of them; FNV-1a hashes will span segment 1's [min, max]
        for i in 0..20 {
            mgr.execute(
                "default",
                1,
                "INSERT INTO wr_multi VALUES (?, ?)",
                QueryParams::Positional(vec![
                    SqlValue::Text(format!("ephemeral_key_{i}")),
                    SqlValue::Integer(i),
                ]),
                EngineHint::Auto,
            )
            .await
            .unwrap();
        }
        mgr.get_db("default")
            .unwrap()
            .columnar
            .get_table("wr_multi")
            .unwrap()
            .flush_deltas(true)
            .unwrap();
        mgr.execute(
            "default",
            1,
            "DELETE FROM wr_multi WHERE k LIKE 'ephemeral_key_%'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let (eng_wr, wr_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT k, v FROM wr_multi ORDER BY k",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, wr_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT k, v FROM wr_multi ORDER BY k",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(eng_wr, EngineKind::Olap);
        assert_eq!(wr_olap, wr_sql, "ENG-01: surviving segment rows must NOT vanish");
        assert_eq!(wr_olap.len(), 2);

        // 3. ENG-02: ADD COLUMN with non-NULL DEFAULT + VACUUM must stay exact
        mgr.execute(
            "default",
            1,
            "CREATE TABLE def_t (name TEXT, val INTEGER)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO def_t VALUES ('a', 1), ('b', 2), ('c', 3)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute("default", 1, "OPTIMIZE TABLE def_t", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.execute(
            "default",
            1,
            "ALTER TABLE def_t ADD COLUMN status TEXT DEFAULT 'pending'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, def_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT name, status FROM def_t ORDER BY name",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, def_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT name, status FROM def_t ORDER BY name",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(def_olap, def_sql, "ENG-02: ADD COLUMN DEFAULT must match SQLite");
        assert_eq!(def_olap[0][1], SqlValue::Text("pending".into()));

        // Delete row 'a' and VACUUM (shifts _rowid_ of remaining rows), then delete 'b'
        mgr.execute(
            "default",
            1,
            "DELETE FROM def_t WHERE name = 'a'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute("default", 1, "VACUUM", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.execute(
            "default",
            1,
            "DELETE FROM def_t WHERE name = 'b'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, vac_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT name, val FROM def_t ORDER BY name",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, vac_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT name, val FROM def_t ORDER BY name",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(vac_olap, vac_sql, "ENG-02: VACUUM + subsequent DELETE must match SQLite");
        assert_eq!(vac_olap.len(), 1);

        // 4. ENG-03: SELECT * with WHERE on clean column must STILL fall back to SQLite for dirty table
        mgr.execute(
            "default",
            1,
            "CREATE TABLE dirty_t (id INTEGER PRIMARY KEY, score INTEGER)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO dirty_t VALUES (1, 10), (2, 'not_an_int')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (eng_star, star_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT * FROM dirty_t WHERE id > 1",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(eng_star, EngineKind::Sqlite, "ENG-03: SELECT * WHERE must fallback on dirty col");
        assert_eq!(star_rows[0][1], SqlValue::Text("not_an_int".into()));

        // 5. ENG-05 + ENG-06: scalar MAX/MIN NULL propagation, substr negative start,
        //    0-row batch UDF (no panic), datetime +1 month & %W, CamelCase table/columns, @/$ named params
        mgr.execute(
            "default",
            1,
            "CREATE TABLE CamelEvents (EventId INTEGER PRIMARY KEY, Label TEXT, Amt REAL, Ts TEXT)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO CamelEvents VALUES \
             (1, 'abcdef', NULL, '2024-01-31 00:00:00'), \
             (2, 'hello', 42.5, '2026-01-01 12:00:00')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        let sql_sem = "SELECT EventId, MAX(0, Amt), MIN(100, Amt), \
                       substr(Label, -2), substr(Label, 0, 2), substr(Label, 4, -2), \
                       date(Ts, '+1 month'), strftime('%W', Ts) \
                       FROM CamelEvents ORDER BY EventId";
        let (eng_sem, sem_olap) = extract_rows(
            mgr.execute("default", 2, sql_sem, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap(),
        );
        let (_, sem_sql) = extract_rows(
            mgr.execute("default", 2, sql_sem, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap(),
        );
        assert_eq!(eng_sem, EngineKind::Olap, "CamelCase table/columns must run on OLAP");
        assert_eq!(sem_olap, sem_sql, "ENG-05: scalar MAX/MIN, substr, date +1 month, %W must match SQLite");
        assert_eq!(sem_olap[0][1], SqlValue::Null);
        assert_eq!(sem_olap[0][2], SqlValue::Null);

        // 0-row batch UDF invocation must not panic
        let (_, empty_udf) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT IFNULL(Label, 'x'), IIF(EventId > 0, 1, 0), substr(Label, 1, 2) \
                 FROM CamelEvents WHERE EventId > 9999",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert!(empty_udf.is_empty());

        // Unsupported datetime modifier ('localtime') must fall back to SQLite in Auto mode
        let (eng_loc, _) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT datetime(Ts, 'localtime') FROM CamelEvents ORDER BY EventId",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(eng_loc, EngineKind::Sqlite);

        // Named parameters with @name and $name when client sends bare key
        let (_, named_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT EventId FROM CamelEvents WHERE Label = @lbl OR EventId = $eid ORDER BY EventId",
                QueryParams::Named(vec![
                    ("lbl".into(), SqlValue::Text("hello".into())),
                    ("eid".into(), SqlValue::Integer(1)),
                ]),
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(named_rows.len(), 2);

        // 6. ENG-04: Partial multi-statement failure must not lose earlier committed CDC
        let err = mgr
            .execute(
                "default",
                1,
                "INSERT INTO CamelEvents VALUES (3, 'kept', 1.0, '2026-01-05 00:00:00'); \
                 INSERT INTO CamelEvents VALUES (1, 'dup_pk', 2.0, '2026-01-05 00:00:00');",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await;
        assert!(err.is_err());
        let (_, after_partial_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT EventId FROM CamelEvents ORDER BY EventId",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, after_partial_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT EventId FROM CamelEvents ORDER BY EventId",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(after_partial_olap, after_partial_sql);
        assert_eq!(after_partial_olap.len(), 3);

        // 7. ENG-04: Group commit with ON CONFLICT ROLLBACK must not report Ok for rolled-back siblings
        mgr.execute(
            "default",
            1,
            "CREATE TABLE gc_rb (id INTEGER PRIMARY KEY)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO gc_rb VALUES (1)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let db = mgr.get_db("default").unwrap();
        let w1 = Arc::clone(&db);
        let w2 = Arc::clone(&db);
        let (r1, r2) = tokio::join!(
            w1.execute(
                10,
                "INSERT INTO gc_rb VALUES (2)",
                QueryParams::None,
                EngineHint::Auto,
                None
            ),
            w2.execute(
                11,
                "INSERT OR ROLLBACK INTO gc_rb VALUES (1)",
                QueryParams::None,
                EngineHint::Auto,
                None
            ),
        );
        assert!(r1.is_ok(), "sibling insert must survive ON CONFLICT ROLLBACK");
        assert!(r2.is_err(), "conflicting ON CONFLICT ROLLBACK must error");
        let (_, gc_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id FROM gc_rb ORDER BY id",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(gc_rows, vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(2)]]);

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn regression_round2_engine_olap_writer_and_security() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.path().to_path_buf();
        cfg.columnar.flush_interval_ms = 50;
        cfg.sqlite.tx_timeout_ms = 1000;
        let mgr = DatabaseManager::open(cfg).unwrap();

        // 1. ENG2-01: CREATE TRIGGER ... BEGIN ... CASE ... END; ... END; must not split on inner ';'
        mgr.execute(
            "default",
            1,
            "CREATE TABLE trig_src (id INTEGER PRIMARY KEY, val INT); \
             CREATE TABLE trig_log (src_id INT, tag TEXT); \
             CREATE TRIGGER trg_after_ins AFTER INSERT ON trig_src \
             BEGIN \
               INSERT INTO trig_log VALUES (NEW.id, CASE WHEN NEW.val > 10 THEN 'hi' ELSE 'lo' END); \
             END;",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "INSERT INTO trig_src VALUES (1, 20), (2, 5)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, log_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT src_id, tag FROM trig_log ORDER BY src_id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            log_rows,
            vec![
                vec![SqlValue::Integer(1), SqlValue::Text("hi".into())],
                vec![SqlValue::Integer(2), SqlValue::Text("lo".into())],
            ]
        );

        // 2. ENG2-02: Same-tx DROP TABLE + CREATE TABLE (reuses rootpage) must rebuild columnar store
        mgr.execute(
            "default",
            1,
            "CREATE TABLE swap_t (id INTEGER PRIMARY KEY, name TEXT); \
             INSERT INTO swap_t VALUES (1, 'old1'), (2, 'old2');",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "default",
            1,
            "BEGIN; DROP TABLE swap_t; CREATE TABLE swap_t (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO swap_t VALUES (10, 'new10'); COMMIT;",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, swap_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id, name FROM swap_t ORDER BY id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            swap_olap,
            vec![vec![SqlValue::Integer(10), SqlValue::Text("new10".into())]]
        );

        // 3. ENG2-03: Table with GENERATED ALWAYS AS (... STORED/VIRTUAL) must stay accurate via SQLite
        mgr.execute(
            "default",
            1,
            "CREATE TABLE gen_t (id INTEGER PRIMARY KEY, a INT, b INT GENERATED ALWAYS AS (a * 2) STORED, c INT GENERATED ALWAYS AS (a + 1) VIRTUAL); \
             INSERT INTO gen_t (id, a) VALUES (1, 5), (2, 7);",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, gen_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id, a, b, c FROM gen_t ORDER BY id",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            gen_rows,
            vec![
                vec![SqlValue::Integer(1), SqlValue::Integer(5), SqlValue::Integer(10), SqlValue::Integer(6)],
                vec![SqlValue::Integer(2), SqlValue::Integer(7), SqlValue::Integer(14), SqlValue::Integer(8)],
            ]
        );

        // 4. ENG2-04: ON CONFLICT FAIL commits earlier rows before erroring — OLAP must preserve them
        mgr.execute(
            "default",
            1,
            "CREATE TABLE fail_t (id INTEGER PRIMARY KEY, v INT UNIQUE); \
             INSERT INTO fail_t VALUES (1, 100);",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let fail_res = mgr
            .execute(
                "default",
                1,
                "INSERT OR FAIL INTO fail_t VALUES (2, 200), (3, 100)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await;
        assert!(fail_res.is_err());
        let (_, fail_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id, v FROM fail_t ORDER BY id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, fail_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id, v FROM fail_t ORDER BY id",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(fail_olap, fail_sql);
        assert_eq!(fail_olap.len(), 2);

        // 5. ENG2-05: LIMIT ?, ? order, Real(2.0) division, ?N advance, named prefix/case, i64::MIN
        mgr.execute(
            "default",
            1,
            "CREATE TABLE param_t (id INTEGER PRIMARY KEY, n INT); \
             INSERT INTO param_t VALUES (1, 10), (2, 20), (3, 30), (4, 40);",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, lim_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id FROM param_t ORDER BY id LIMIT ?, ?",
                QueryParams::Positional(vec![SqlValue::Integer(1), SqlValue::Integer(2)]),
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, lim_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id FROM param_t ORDER BY id LIMIT ?, ?",
                QueryParams::Positional(vec![SqlValue::Integer(1), SqlValue::Integer(2)]),
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(lim_olap, lim_sql);
        assert_eq!(lim_olap, vec![vec![SqlValue::Integer(2)], vec![SqlValue::Integer(3)]]);

        let (_, div_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT 5 / ? FROM param_t WHERE id = 1",
                QueryParams::Positional(vec![SqlValue::Real(2.0)]),
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(div_olap, vec![vec![SqlValue::Real(2.5)]]);

        let (_, idx_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id FROM param_t WHERE id IN (?2, ?) ORDER BY id",
                QueryParams::Positional(vec![
                    SqlValue::Integer(99),
                    SqlValue::Integer(1),
                    SqlValue::Integer(3),
                ]),
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(idx_olap, vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(3)]]);

        let (_, min_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT ? FROM param_t WHERE id = 1",
                QueryParams::Positional(vec![SqlValue::Integer(i64::MIN)]),
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(min_olap, vec![vec![SqlValue::Integer(i64::MIN)]]);

        // 6. ENG2-06 & ENG2-07 & ENG2-10: COLLATE NOCASE, window NULL order, Numeric > 2^53,
        //    IFNULL/IIF mixed types, datetime overflow DoS, unknown strftime, ROUND(-1), JSON edge cases,
        //    original camelCase column names, quoted alias + WHERE, USING dirty-col protection
        mgr.execute(
            "default",
            1,
            "CREATE TABLE sem_t (Id INTEGER PRIMARY KEY, Name TEXT COLLATE NOCASE, BigNum NUMERIC, Score REAL, Payload TEXT); \
             INSERT INTO sem_t VALUES (1, 'Alice', 9007199254740993, NULL, '{\"a.b\": 42, \"arr\": [10, 20]}'), \
                                      (2, 'bob',   100,              12.34, 'not-json');",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        // Column casing preserved even on OLAP
        let col_res = mgr
            .execute(
                "default",
                2,
                "SELECT Id, Score FROM sem_t ORDER BY Id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap();
        match col_res {
            QueryResult::Rows { columns, .. } => {
                let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
                assert_eq!(names, vec!["Id", "Score"]);
            }
            _ => panic!("expected rows"),
        }

        // Quoted alias matching lowercase column must not break WHERE
        let (_, alias_rows) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT Score AS \"Score\" FROM sem_t WHERE Score > 10",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(alias_rows, vec![vec![SqlValue::Real(12.34)]]);

        // COLLATE NOCASE must match SQLite under Auto
        let (_, ci_auto) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT Id FROM sem_t WHERE Name = 'alice'",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(ci_auto, vec![vec![SqlValue::Integer(1)]]);

        // Numeric > 2^53 exact integer preserved under Auto
        let (_, big_auto) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT BigNum FROM sem_t WHERE Id = 1",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(big_auto, vec![vec![SqlValue::Integer(9_007_199_254_740_993)]]);

        // Window OVER (ORDER BY) NULL ordering matches SQLite
        let (_, win_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT Id, ROW_NUMBER() OVER (ORDER BY Score) FROM sem_t ORDER BY Id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        let (_, win_sql) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT Id, ROW_NUMBER() OVER (ORDER BY Score) FROM sem_t ORDER BY Id",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .unwrap(),
        );
        assert_eq!(win_olap, win_sql);

        // Extreme datetime modifier must not panic (ENG2-07)
        let (_, dt_over) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT date('2026-01-01', '+999999999 days') FROM sem_t WHERE Id = 1",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(dt_over, vec![vec![SqlValue::Null]]);

        // Unknown strftime specifier & negative ROUND precision & mixed-type IFNULL match SQLite under Auto
        for q in [
            "SELECT strftime('%Q', '2026-01-01') FROM sem_t WHERE Id = 1",
            "SELECT ROUND(123.45, -1) FROM sem_t WHERE Id = 1",
            "SELECT IFNULL(Score, 'fallback') FROM sem_t ORDER BY Id",
            "SELECT json_extract(Payload, '$.\"a.b\"') FROM sem_t WHERE Id = 1",
            "SELECT json_extract(Payload, '$.arr[#-1]') FROM sem_t WHERE Id = 1",
        ] {
            let (_, a) = extract_rows(
                mgr.execute("default", 2, q, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap(),
            );
            let (_, s) = extract_rows(
                mgr.execute("default", 2, q, QueryParams::None, EngineHint::Sqlite)
                    .await
                    .unwrap(),
            );
            assert_eq!(a, s, "Auto vs SQLite mismatch for: {q}");
        }

        // 7. SRV2-02 & SRV2-04: SQLite authorizer & PRAGMA classification
        assert!(matches!(
            router::classify_sql_access("ATTACH DATABASE '/tmp/x.db' AS x"),
            router::SqlAccess::Forbidden(_)
        ));
        assert!(matches!(
            router::classify_sql_access("VACUUM INTO '/tmp/x.db'"),
            router::SqlAccess::Forbidden(_)
        ));
        assert_eq!(
            router::classify_sql_access("PRAGMA table_info('sem_t')"),
            router::SqlAccess::ReadOnly
        );
        assert_eq!(
            router::classify_sql_access("PRAGMA query_only(OFF)"),
            router::SqlAccess::Write
        );
        // Even calling engine directly must block ATTACH, VACUUM INTO, and _rustsql_meta tampering
        assert!(
            mgr.execute(
                "default",
                1,
                "ATTACH DATABASE ':memory:' AS leaked",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .is_err()
        );
        assert!(
            mgr.execute(
                "default",
                1,
                "DELETE FROM _rustsql_meta",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .is_err()
        );
        assert!(
            mgr.execute(
                "default",
                2,
                "PRAGMA table_info('sem_t')",
                QueryParams::None,
                EngineHint::Sqlite,
            )
            .await
            .is_ok()
        );

        // 8. ENG2-11: CREATE DATABASE without IF NOT EXISTS fails if DB already exists
        assert!(
            mgr.execute(
                "default",
                1,
                "CREATE DATABASE default",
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
                "CREATE DATABASE IF NOT EXISTS default",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .is_ok()
        );

        // 9. ENG2-09: Quoted/spaced savepoint rollback must not leak ghost rows into OLAP
        mgr.execute(
            "default",
            1,
            "BEGIN; INSERT INTO param_t VALUES (10, 100); SAVEPOINT 'my sp'; INSERT INTO param_t VALUES (11, 110); ROLLBACK TO 'my sp'; RELEASE 'my sp'; COMMIT;",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let (_, sp_olap) = extract_rows(
            mgr.execute(
                "default",
                2,
                "SELECT id FROM param_t WHERE id >= 10 ORDER BY id",
                QueryParams::None,
                EngineHint::Olap,
            )
            .await
            .unwrap(),
        );
        assert_eq!(sp_olap, vec![vec![SqlValue::Integer(10)]]);

        // 10. ENG2-09: Transaction timeout auto-rollback rejects subsequent writes instead of silent autocommit
        mgr.execute("default", 77, "BEGIN", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
        mgr.execute(
            "default",
            77,
            "INSERT INTO param_t VALUES (77, 770)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        // Another session's write triggers timeout cleanup on session 77
        mgr.execute(
            "default",
            78,
            "INSERT INTO param_t VALUES (78, 780)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
        let after_to = mgr
            .execute(
                "default",
                77,
                "INSERT INTO param_t VALUES (79, 790)",
                QueryParams::None,
                EngineHint::Auto,
            )
            .await;
        assert!(
            matches!(after_to, Err(rustsql_common::RustSqlError::Timeout(_))),
            "expected explicit Timeout error after tx auto-rollback, got {after_to:?}"
        );
        // Session 77 recovers cleanly on explicit ROLLBACK
        mgr.execute(
            "default",
            77,
            "ROLLBACK",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();

        mgr.shutdown().await;
    }
}
