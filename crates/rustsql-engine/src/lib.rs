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
}
