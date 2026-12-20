use super::extract_rows;
use crate::{DatabaseManager, router};
use rustsql_common::{Config, EngineHint, QueryParams, QueryResult, SqlValue};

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
    mgr.execute("default", 1, "INSERT INTO trig_src VALUES (1, 20), (2, 5)", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, log_rows) = extract_rows(
        mgr.execute("default", 2, "SELECT src_id, tag FROM trig_log ORDER BY src_id", QueryParams::None, EngineHint::Olap)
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
        mgr.execute("default", 2, "SELECT id, name FROM swap_t ORDER BY id", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(swap_olap, vec![vec![SqlValue::Integer(10), SqlValue::Text("new10".into())]]);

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
        mgr.execute("default", 2, "SELECT id, a, b, c FROM gen_t ORDER BY id", QueryParams::None, EngineHint::Auto)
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
        .execute("default", 1, "INSERT OR FAIL INTO fail_t VALUES (2, 200), (3, 100)", QueryParams::None, EngineHint::Auto)
        .await;
    assert!(fail_res.is_err());
    let (_, fail_olap) = extract_rows(
        mgr.execute("default", 2, "SELECT id, v FROM fail_t ORDER BY id", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, fail_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT id, v FROM fail_t ORDER BY id", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(fail_olap, fail_sql);
    assert_eq!(fail_olap.len(), 2);

    // 5. ENG2-05: LIMIT ?, ? order, Real(2.0) division, ?N advance, i64::MIN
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
            QueryParams::Positional(vec![SqlValue::Integer(99), SqlValue::Integer(1), SqlValue::Integer(3)]),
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

    // 6. ENG2-06, ENG2-07 & ENG2-10: COLLATE, window NULL order, Numeric > 2^53, UDFs, original casing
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

    let col_res = mgr
        .execute("default", 2, "SELECT Id, Score FROM sem_t ORDER BY Id", QueryParams::None, EngineHint::Olap)
        .await
        .unwrap();
    match col_res {
        QueryResult::Rows { columns, .. } => {
            let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, vec!["Id", "Score"]);
        }
        _ => panic!("expected rows"),
    }

    let (_, alias_rows) = extract_rows(
        mgr.execute("default", 2, "SELECT Score AS \"Score\" FROM sem_t WHERE Score > 10", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(alias_rows, vec![vec![SqlValue::Real(12.34)]]);

    let (_, ci_auto) = extract_rows(
        mgr.execute("default", 2, "SELECT Id FROM sem_t WHERE Name = 'alice'", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(ci_auto, vec![vec![SqlValue::Integer(1)]]);

    let (_, big_auto) = extract_rows(
        mgr.execute("default", 2, "SELECT BigNum FROM sem_t WHERE Id = 1", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(big_auto, vec![vec![SqlValue::Integer(9_007_199_254_740_993)]]);

    let (_, win_olap) = extract_rows(
        mgr.execute("default", 2, "SELECT Id, ROW_NUMBER() OVER (ORDER BY Score) FROM sem_t ORDER BY Id", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    let (_, win_sql) = extract_rows(
        mgr.execute("default", 2, "SELECT Id, ROW_NUMBER() OVER (ORDER BY Score) FROM sem_t ORDER BY Id", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert_eq!(win_olap, win_sql);

    let (_, dt_over) = extract_rows(
        mgr.execute("default", 2, "SELECT date('2026-01-01', '+999999999 days') FROM sem_t WHERE Id = 1", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(dt_over, vec![vec![SqlValue::Null]]);

    for q in [
        "SELECT strftime('%Q', '2026-01-01') FROM sem_t WHERE Id = 1",
        "SELECT ROUND(123.45, -1) FROM sem_t WHERE Id = 1",
        "SELECT IFNULL(Score, 'fallback') FROM sem_t ORDER BY Id",
        "SELECT json_extract(Payload, '$.\"a.b\"') FROM sem_t WHERE Id = 1",
        "SELECT json_extract(Payload, '$.arr[#-1]') FROM sem_t WHERE Id = 1",
    ] {
        let (_, a) = extract_rows(mgr.execute("default", 2, q, QueryParams::None, EngineHint::Auto).await.unwrap());
        let (_, s) = extract_rows(mgr.execute("default", 2, q, QueryParams::None, EngineHint::Sqlite).await.unwrap());
        assert_eq!(a, s, "Auto vs SQLite mismatch for: {q}");
    }

    // 7. SRV2-02 & SRV2-04: SQLite authorizer & PRAGMA classification & write-PRAGMA prepare isolation
    assert!(matches!(router::classify_sql_access("ATTACH DATABASE '/tmp/x.db' AS x"), router::SqlAccess::Forbidden(_)));
    assert!(matches!(router::classify_sql_access("VACUUM INTO '/tmp/x.db'"), router::SqlAccess::Forbidden(_)));
    assert_eq!(router::classify_sql_access("PRAGMA table_info('sem_t')"), router::SqlAccess::ReadOnly);
    assert_eq!(router::classify_sql_access("PRAGMA query_only(OFF)"), router::SqlAccess::Write);
    assert!(mgr.execute("default", 1, "ATTACH DATABASE ':memory:' AS leaked", QueryParams::None, EngineHint::Sqlite).await.is_err());
    assert!(mgr.execute("default", 1, "DELETE FROM _rustsql_meta", QueryParams::None, EngineHint::Sqlite).await.is_err());
    assert!(mgr.execute("default", 2, "PRAGMA table_info('sem_t')", QueryParams::None, EngineHint::Sqlite).await.is_ok());
    assert!(mgr.prepare_stmt_info("default", "PRAGMA user_version = 1").await.is_ok());
    assert!(mgr.prepare_stmt_info("default", "PRAGMA journal_mode = WAL").await.is_err());

    // 8. ENG2-11: CREATE DATABASE without IF NOT EXISTS fails if DB already exists
    assert!(mgr.execute("default", 1, "CREATE DATABASE default", QueryParams::None, EngineHint::Auto).await.is_err());
    assert!(mgr.execute("default", 1, "CREATE DATABASE IF NOT EXISTS default", QueryParams::None, EngineHint::Auto).await.is_ok());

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
        mgr.execute("default", 2, "SELECT id FROM param_t WHERE id >= 10 ORDER BY id", QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(sp_olap, vec![vec![SqlValue::Integer(10)]]);

    // 10. ENG2-09: Transaction timeout auto-rollback rejects subsequent writes instead of silent autocommit
    mgr.execute("default", 77, "BEGIN", QueryParams::None, EngineHint::Auto).await.unwrap();
    mgr.execute("default", 77, "INSERT INTO param_t VALUES (77, 770)", QueryParams::None, EngineHint::Auto).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    mgr.execute("default", 78, "INSERT INTO param_t VALUES (78, 780)", QueryParams::None, EngineHint::Auto).await.unwrap();
    let after_to = mgr.execute("default", 77, "INSERT INTO param_t VALUES (79, 790)", QueryParams::None, EngineHint::Auto).await;
    assert!(
        matches!(after_to, Err(rustsql_common::RustSqlError::Timeout(_))),
        "expected explicit Timeout error after tx auto-rollback, got {after_to:?}"
    );
    mgr.execute("default", 77, "ROLLBACK", QueryParams::None, EngineHint::Auto).await.unwrap();

    // 11. ReaderPool PRAGMA introspection must refresh SQLite schema cache after DDL
    for _ in 0..8 {
        let _ = mgr
            .execute("default", 2, "SELECT name FROM sqlite_master", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap();
    }
    mgr.execute("default", 1, "CREATE TABLE fk_parent (id INTEGER PRIMARY KEY)", QueryParams::None, EngineHint::Sqlite)
        .await
        .unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE TABLE fk_child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES fk_parent(id))",
        QueryParams::None,
        EngineHint::Sqlite,
    )
    .await
    .unwrap();
    mgr.execute("default", 1, "CREATE INDEX idx_fk_child_pid ON fk_child(pid)", QueryParams::None, EngineHint::Sqlite)
        .await
        .unwrap();
    let (_, idx_rows) = extract_rows(
        mgr.execute("default", 2, "PRAGMA index_list(\"fk_child\")", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert!(
        idx_rows.iter().any(|r| r.get(1) == Some(&SqlValue::Text("idx_fk_child_pid".into()))),
        "PRAGMA index_list must see newly created index on pooled readers, got {idx_rows:?}"
    );
    let (_, fk_rows) = extract_rows(
        mgr.execute("default", 2, "PRAGMA foreign_key_list(\"fk_child\")", QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    assert!(
        fk_rows.iter().any(|r| r.get(2) == Some(&SqlValue::Text("fk_parent".into()))),
        "PRAGMA foreign_key_list must see newly created FK on pooled readers, got {fk_rows:?}"
    );

    mgr.shutdown().await;
}

#[tokio::test]
async fn security_writer_pragma_and_internal_rename_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute(
        "default",
        1,
        "CREATE TABLE victim (id INTEGER PRIMARY KEY, v TEXT)",
        QueryParams::None,
        EngineHint::Sqlite,
    )
    .await
    .unwrap();

    // Dangerous PRAGMAs must be rejected even on the shared write connection.
    for dangerous in [
        "PRAGMA writable_schema = ON",
        "PRAGMA query_only = ON",
        "PRAGMA max_page_count = 1",
        "PRAGMA journal_mode = DELETE",
        "PRAGMA synchronous = OFF",
        "PRAGMA locking_mode = EXCLUSIVE",
        "PRAGMA busy_timeout = 0",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA wal_autocheckpoint = 0",
    ] {
        assert!(
            mgr.execute("default", 1, dangerous, QueryParams::None, EngineHint::Sqlite)
                .await
                .is_err(),
            "dangerous write PRAGMA must be rejected: {dangerous}"
        );
    }

    // Safe user PRAGMAs remain usable on writer and reader connections.
    for safe in [
        "PRAGMA foreign_keys = ON",
        "PRAGMA user_version = 7",
        "PRAGMA user_version",
        "PRAGMA journal_mode",
        "PRAGMA table_info('victim')",
        "PRAGMA optimize",
    ] {
        assert!(
            mgr.execute("default", 1, safe, QueryParams::None, EngineHint::Sqlite)
                .await
                .is_ok(),
            "safe PRAGMA must still succeed: {safe}"
        );
    }

    // Renaming a user table into the internal `_rustsql_*` namespace must be blocked at both
    // router classification and engine execution layers.
    for rename_sql in [
        "ALTER TABLE victim RENAME TO _rustsql_raft_state",
        "ALTER TABLE victim RENAME TO \"_RUSTSQL_hijack\"",
        "ALTER TABLE victim RENAME TO `_rustsql_meta`",
        "ALTER TABLE a$b RENAME TO _rustsql_pwn",
        "ALTER TABLE main.a$b RENAME TO _rustsql_pwn",
    ] {
        assert!(
            matches!(router::classify_sql_access(rename_sql), router::SqlAccess::Forbidden(_)),
            "classify_sql_access must forbid internal rename: {rename_sql}"
        );
        assert!(
            mgr.execute("default", 1, rename_sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .is_err(),
            "engine must reject internal rename: {rename_sql}"
        );
    }

    // Shared writer connection remains healthy and writable after rejected attacks.
    mgr.execute(
        "default",
        2,
        "INSERT INTO victim VALUES (1, 'ok')",
        QueryParams::None,
        EngineHint::Sqlite,
    )
    .await
    .unwrap();

    mgr.shutdown().await;
}

#[tokio::test]
async fn cluster_mixed_ddl_dml_batch_syncs_non_ddl_table_to_columnar() {
    use crate::writer::DeterministicSqlItem;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    let mgr = DatabaseManager::open(cfg).unwrap();

    let db = mgr.get_db("default").unwrap();
    db.writer
        .apply_deterministic_batch(vec![(
            1,
            DeterministicSqlItem {
                sql: "CREATE TABLE orders (id INTEGER PRIMARY KEY, amount INTEGER)".to_string(),
                params: QueryParams::None,
                wall_time_ms: 1_700_000_000_000,
                rng_seed: 1,
            },
        )])
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .unwrap();

    // Mixed DDL (audit_log) + DML (orders) inside one multi-statement deterministic batch.
    db.writer
        .apply_deterministic_batch(vec![(
            2,
            DeterministicSqlItem {
                sql: "CREATE TABLE audit_log (id INTEGER PRIMARY KEY); INSERT INTO orders VALUES (99, 500);"
                    .to_string(),
                params: QueryParams::None,
                wall_time_ms: 1_700_000_000_001,
                rng_seed: 2,
            },
        )])
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .unwrap();

    let (_, rows) = extract_rows(
        mgr.execute(
            "default",
            1,
            "SELECT COUNT(*), SUM(amount) FROM orders",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Integer(500)]],
        "OLAP columnar store must reflect DML on non-DDL table in mixed DDL+DML batch"
    );

    mgr.shutdown().await;
}
