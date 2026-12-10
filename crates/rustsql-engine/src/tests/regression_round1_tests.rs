use super::extract_rows;
use crate::DatabaseManager;
use crate::router::{SqlAccess, classify_sql_access};
use rustsql_common::{Config, EngineHint, EngineKind, QueryParams, SqlValue};
use std::sync::Arc;
use tempfile::tempdir;

#[tokio::test]
async fn regression_eng01_to_eng06_and_sql_access_classifier() {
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
        mgr.execute("default", 2, "SELECT k, v FROM wr_multi ORDER BY k", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, wr_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT k, v FROM wr_multi ORDER BY k", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(eng_wr, EngineKind::Olap);
    assert_eq!(wr_olap, wr_sql, "ENG-01: surviving segment rows must NOT vanish");
    assert_eq!(wr_olap.len(), 2);

    // 3. ENG-02: ADD COLUMN with non-NULL DEFAULT + VACUUM must stay exact
    mgr.execute("default", 1, "CREATE TABLE def_t (name TEXT, val INTEGER)", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "INSERT INTO def_t VALUES ('a', 1), ('b', 2), ('c', 3)", QueryParams::None, EngineHint::Auto)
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
        mgr.execute("default", 2, "SELECT name, status FROM def_t ORDER BY name", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, def_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT name, status FROM def_t ORDER BY name", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(def_olap, def_sql, "ENG-02: ADD COLUMN DEFAULT must match SQLite");
    assert_eq!(def_olap[0][1], SqlValue::Text("pending".into()));

    mgr.execute("default", 1, "DELETE FROM def_t WHERE name = 'a'", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "VACUUM", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "DELETE FROM def_t WHERE name = 'b'", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, vac_olap) = extract_rows(
        mgr.execute("default", 2, "SELECT name, val FROM def_t ORDER BY name", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, vac_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT name, val FROM def_t ORDER BY name", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(vac_olap, vac_sql, "ENG-02: VACUUM + subsequent DELETE must match SQLite");
    assert_eq!(vac_olap.len(), 1);

    // 4. ENG-03: SELECT * with WHERE on clean column must STILL fall back to SQLite for dirty table
    mgr.execute("default", 1, "CREATE TABLE dirty_t (id INTEGER PRIMARY KEY, score INTEGER)", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "INSERT INTO dirty_t VALUES (1, 10), (2, 'not_an_int')", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (eng_star, star_rows) = extract_rows(
        mgr.execute("default", 2, "SELECT * FROM dirty_t WHERE id > 1", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(eng_star, EngineKind::Sqlite, "ENG-03: SELECT * WHERE must fallback on dirty col");
    assert_eq!(star_rows[0][1], SqlValue::Text("not_an_int".into()));

    // 5. ENG-05 + ENG-06: scalar MAX/MIN NULL propagation, substr, datetime, CamelCase, @/$ named params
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
        mgr.execute("default", 2, "SELECT EventId FROM CamelEvents ORDER BY EventId", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, after_partial_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT EventId FROM CamelEvents ORDER BY EventId", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(after_partial_olap, after_partial_sql);
    assert_eq!(after_partial_olap.len(), 3);

    // 7. ENG-04: Group commit with ON CONFLICT ROLLBACK must not report Ok for rolled-back siblings
    mgr.execute("default", 1, "CREATE TABLE gc_rb (id INTEGER PRIMARY KEY)", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("default", 1, "INSERT INTO gc_rb VALUES (1)", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let db = mgr.get_db("default").unwrap();
    let w1 = Arc::clone(&db);
    let w2 = Arc::clone(&db);
    let (r1, r2) = tokio::join!(
        w1.execute(10, "INSERT INTO gc_rb VALUES (2)", QueryParams::None, EngineHint::Auto, None),
        w2.execute(11, "INSERT OR ROLLBACK INTO gc_rb VALUES (1)", QueryParams::None, EngineHint::Auto, None),
    );
    assert!(r1.is_ok(), "sibling insert must survive ON CONFLICT ROLLBACK");
    assert!(r2.is_err(), "conflicting ON CONFLICT ROLLBACK must error");
    let (_, gc_rows) = extract_rows(
        mgr.execute("default", 2, "SELECT id FROM gc_rb ORDER BY id", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(gc_rows, vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(2)]]);

    mgr.shutdown().await;
}
