use super::extract_rows;
use crate::DatabaseManager;
use crate::security::SessionAuthContext;
use crate::sqlite_util::check_sqlite_db_quick;
use rustsql_common::{Config, EngineHint, EngineKind, QueryParams, RustSqlError, SqlValue};
use tempfile::tempdir;

fn encode_f32_vec(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

#[tokio::test]
async fn fts5_rustsql_zh_full_lifecycle_through_database_manager() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    let mgr = DatabaseManager::open(cfg).unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE DATABASE IF NOT EXISTS kb_test",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    mgr.execute(
        "kb_test",
        1,
        "CREATE TABLE kb_chunk (
            id TEXT PRIMARY KEY,
            kb_id TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        )",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    mgr.execute(
        "kb_test",
        1,
        "CREATE VIRTUAL TABLE kb_chunk_fts USING fts5(
            chunk_id UNINDEXED,
            kb_id UNINDEXED,
            title,
            content,
            tokenize = 'rustsql_zh'
        )",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Insert inside explicit transaction
    mgr.execute("kb_test", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    for (id, kb, title, body) in [
        (
            "c1",
            "kb_team_1",
            "2026会服激励考核办法",
            "针对高净值客户退款与退拒口径，净ROI低于1.2触发预警，退拒率超过8%需复盘。",
        ),
        (
            "c2",
            "kb_personal_1",
            "胖塔塔知识库架构笔记",
            "支持腾讯云COS存储与多模态图片OCR识别，享佳健康个人知识库默认仅本人可查看。",
        ),
        (
            "c3",
            "kb_team_2",
            "供应链移库SOP",
            "支持客户压力预警规则，发生移库异常需在T+1上午十点前提交工单。",
        ),
    ] {
        mgr.execute(
            "kb_test",
            1,
            "INSERT INTO kb_chunk (id, kb_id, title, content) VALUES (?, ?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Text(id.into()),
                SqlValue::Text(kb.into()),
                SqlValue::Text(title.into()),
                SqlValue::Text(body.into()),
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
        mgr.execute(
            "kb_test",
            1,
            "INSERT INTO kb_chunk_fts (chunk_id, kb_id, title, content) VALUES (?, ?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Text(id.into()),
                SqlValue::Text(kb.into()),
                SqlValue::Text(title.into()),
                SqlValue::Text(body.into()),
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute("kb_test", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // Verify Chinese + English spaced search, unspaced multi-word queries, phrases, and 2-char OOV substrings
    for (match_q, expected_id) in [
        ("预警 净ROI", "c1"),
        ("高净值客户", "c1"),
        ("\"高净值客户\"", "c1"),
        ("高净", "c1"),
        ("退拒口径", "c1"),
        ("考核", "c1"),
        ("办法", "c1"),
        ("胖塔塔", "c2"),
        ("胖塔", "c2"),
        ("享佳健康", "c2"),
        ("佳健", "c2"),
        ("知识库架构", "c2"),
        ("腾讯云COS", "c2"),
        ("图片OCR", "c2"),
        ("客户压力", "c3"),
        ("\"客户 压力\"", "c3"),
    ] {
        let (engine, rows) = extract_rows(
            mgr.execute(
                "kb_test",
                2,
                "SELECT chunk_id, title, bm25(kb_chunk_fts) AS rank
                   FROM kb_chunk_fts
                  WHERE kb_chunk_fts MATCH ?1
                  ORDER BY rank ASC",
                QueryParams::Positional(vec![SqlValue::Text(match_q.into())]),
                EngineHint::Auto,
            )
            .await
            .unwrap(),
        );
        assert_eq!(engine, EngineKind::Sqlite);
        assert!(
            rows.iter().any(|r| r[0] == SqlValue::Text(expected_id.into())),
            "query `{match_q}` did not return expected chunk `{expected_id}`: {rows:?}"
        );
    }

    // Verify rollback leaves FTS index untouched
    mgr.execute("kb_test", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "kb_test",
        1,
        "DELETE FROM kb_chunk_fts WHERE chunk_id = 'c2'",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute("kb_test", 1, "ROLLBACK", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    let (_, rows3) = extract_rows(
        mgr.execute(
            "kb_test",
            2,
            "SELECT chunk_id FROM kb_chunk_fts WHERE kb_chunk_fts MATCH '胖塔塔'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(rows3.len(), 1);
    assert_eq!(rows3[0][0], SqlValue::Text("c2".into()));

    // Verify offline check-db quick_check succeeds with rustsql_zh registered
    let db_path = dir.path().join("kb_test").join("main.db");
    check_sqlite_db_quick(&db_path).expect("rustsql check-db must pass on rustsql_zh FTS5 DB");
}

#[tokio::test]
async fn fts5_shadow_tables_are_excluded_from_columnar_cdc_and_defensive_writes() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.enabled = true;
    cfg.cdc.enabled = true;
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute("default", 1, "CREATE DATABASE kb_iso", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "kb_iso",
        1,
        "CREATE TABLE kb_chunk (id TEXT PRIMARY KEY, body TEXT);
         CREATE VIRTUAL TABLE kb_chunk_fts USING fts5(chunk_id UNINDEXED, body, tokenize = 'rustsql_zh');
         INSERT INTO kb_chunk VALUES ('c1', '普通业务数据');
         INSERT INTO kb_chunk_fts (chunk_id, body) VALUES ('c1', '胖塔塔知识库测试文档');",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Additional standalone FTS DML (INSERT/UPDATE/DELETE)
    mgr.execute(
        "kb_iso",
        1,
        "INSERT INTO kb_chunk_fts (chunk_id, body) VALUES ('c2', '享佳健康预警规则')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "kb_iso",
        1,
        "DELETE FROM kb_chunk_fts WHERE chunk_id = 'c2'",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. SHOW RUSTSQL TABLES (ColumnarStore) must list ONLY `kb_chunk`, never any `kb_chunk_fts_*` shadow table
    let (_, tbl_rows) = extract_rows(
        mgr.execute("kb_iso", 1, "SHOW RUSTSQL TABLES", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    let tbl_names: Vec<String> = tbl_rows
        .iter()
        .filter_map(|r| r.first().and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    assert_eq!(tbl_names, vec!["kb_chunk".to_string()]);

    // 2. CDC binlog must NOT contain any FTS5 shadow-table events (`*_data`, `*_idx`, `*_content`, `*_docsize`, `*_config`)
    let db = mgr.get_db("kb_iso").unwrap();
    let cdc = db.cdc_fetch(0, &[], 200).await.unwrap();
    assert!(
        !cdc.events.is_empty(),
        "expected user table kb_chunk CDC events"
    );
    for ev in &cdc.events {
        assert!(
            !ev.table.to_ascii_lowercase().starts_with("kb_chunk_fts_"),
            "FTS5 shadow table leaked into CDC binlog: {:?}",
            ev
        );
    }

    // 3. SQLITE_DBCONFIG_DEFENSIVE must reject direct SQL writes to shadow tables
    let tamper = mgr
        .execute(
            "kb_iso",
            1,
            "DELETE FROM kb_chunk_fts_content",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await;
    assert!(
        tamper.is_err(),
        "direct write to FTS5 shadow table must be blocked by SQLITE_DBCONFIG_DEFENSIVE"
    );
}

#[tokio::test]
async fn fts5_security_rls_cls_and_shadow_table_protection() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    let mgr = DatabaseManager::open(cfg).unwrap();

    mgr.execute("default", 1, "CREATE DATABASE sec_fts", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "sec_fts",
        1,
        "CREATE TABLE kb_meta (chunk_id TEXT PRIMARY KEY, owner TEXT);
         INSERT INTO kb_meta VALUES ('c1', 'team1'), ('c2', 'secret');
         CREATE VIRTUAL TABLE kb_chunk_fts USING fts5(chunk_id UNINDEXED, kb_id UNINDEXED, body, tokenize = 'rustsql_zh');
         INSERT INTO kb_chunk_fts (chunk_id, kb_id, body) VALUES
           ('c1', 'team1', '高净值客户预警规则'),
           ('c2', 'secret', '机密客户预警规则');",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let admin = SessionAuthContext::new("root");
    for ddl in [
        "CREATE USER alice IDENTIFIED BY 'StrongPass123!' ROLE readonly DATABASES ('sec_fts')",
        "GRANT SELECT ON sec_fts.* TO USER alice",
        "CREATE ROW POLICY p_kb ON sec_fts.kb_chunk_fts FOR USER alice USING (kb_id = 'team1')",
        "CREATE USER carol IDENTIFIED BY 'StrongPass123!' ROLE readonly DATABASES ('sec_fts')",
        "GRANT SELECT ON sec_fts.kb_chunk_fts TO USER carol",
        "CREATE COLUMN POLICY p_mask ON sec_fts.kb_chunk_fts.body FOR USER carol MASK REDACT",
    ] {
        mgr.execute_for_user(
            "sec_fts",
            1,
            &admin,
            ddl,
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_or_else(|e| panic!("security DDL `{ddl}` failed: {e}"));
    }

    let alice = SessionAuthContext::new("alice");

    // 1. RLS + MATCH + bm25 + highlight must succeed and return ONLY `team1` row (`c1`)
    let (_, r_match) = extract_rows(
        mgr.execute_for_user(
            "sec_fts",
            2,
            &alice,
            "SELECT chunk_id, kb_id, highlight(kb_chunk_fts, 2, '[', ']')
               FROM kb_chunk_fts
              WHERE kb_chunk_fts MATCH '预警规则'
              ORDER BY bm25(kb_chunk_fts)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .expect("RLS-governed FTS5 MATCH query should succeed"),
    );
    assert_eq!(r_match.len(), 1);
    assert_eq!(r_match[0][0], SqlValue::Text("c1".into()));
    assert_eq!(r_match[0][1], SqlValue::Text("team1".into()));
    assert_eq!(r_match[0][2], SqlValue::Text("高净值客户[预警规则]".into()));

    // 2. Table-valued FTS syntax `FROM kb_chunk_fts('预警')` also enforces RLS
    let (_, r_tvf) = extract_rows(
        mgr.execute_for_user(
            "sec_fts",
            2,
            &alice,
            "SELECT chunk_id FROM kb_chunk_fts('预警')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .expect("RLS-governed FTS5 table-valued query should succeed"),
    );
    assert_eq!(r_tvf, vec![vec![SqlValue::Text("c1".into())]]);

    // 3. CTE + JOIN pattern works cleanly under RLS
    let (_, r_cte) = extract_rows(
        mgr.execute_for_user(
            "sec_fts",
            2,
            &alice,
            "WITH hits AS (SELECT chunk_id FROM kb_chunk_fts WHERE kb_chunk_fts MATCH '预警')
             SELECT m.chunk_id, m.owner FROM hits h JOIN kb_meta m ON m.chunk_id = h.chunk_id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .expect("CTE + JOIN over RLS-governed FTS5 should succeed"),
    );
    assert_eq!(
        r_cte,
        vec![vec![SqlValue::Text("c1".into()), SqlValue::Text("team1".into())]]
    );

    // 4. Direct access to FTS5 shadow tables MUST be denied (blocks RLS bypass!)
    for shadow_sql in [
        "SELECT * FROM kb_chunk_fts_content",
        "SELECT * FROM kb_chunk_fts_data",
        "PRAGMA table_info(kb_chunk_fts_content)",
    ] {
        let err = mgr
            .execute_for_user(
                "sec_fts",
                2,
                &alice,
                shadow_sql,
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "expected Permission error for `{shadow_sql}`, got {err:?}"
        );
    }

    // 5. Direct JOIN with MATCH or table-valued FTS on RLS-protected virtual table is explicitly rejected (fail-closed)
    for bad_join_sql in [
        "SELECT f.chunk_id FROM kb_chunk_fts f JOIN kb_meta m ON m.chunk_id = f.chunk_id WHERE kb_chunk_fts MATCH '预警'",
        "SELECT f.chunk_id FROM kb_chunk_fts('预警') f JOIN kb_meta m ON m.chunk_id = f.chunk_id",
    ] {
        let join_err = mgr
            .execute_for_user(
                "sec_fts",
                2,
                &alice,
                bad_join_sql,
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(join_err, RustSqlError::Permission(_)),
            "expected Permission error for `{bad_join_sql}`, got {join_err:?}"
        );
    }

    // 6. CLS masking/deny combined with MATCH/snippet/highlight is rejected (prevents raw index leak)
    let carol = SessionAuthContext::new("carol");
    let cls_err = mgr
        .execute_for_user(
            "sec_fts",
            3,
            &carol,
            "SELECT chunk_id, snippet(kb_chunk_fts, 2, '[', ']', '...', 8)
               FROM kb_chunk_fts
              WHERE kb_chunk_fts MATCH '预警'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err();
    assert!(matches!(cls_err, RustSqlError::Permission(_)));
}

#[tokio::test]
async fn vector_udfs_match_between_sqlite_and_datafusion_olap() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.flush_max_rows = 50;
    cfg.olap.min_rows_for_olap = 1;
    let mgr = DatabaseManager::open(cfg).unwrap();
    mgr.execute(
        "default",
        1,
        "CREATE DATABASE IF NOT EXISTS vec_test",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Verify SQLITE_INNOCUOUS allows vec_dims inside CHECK constraints
    mgr.execute(
        "vec_test",
        1,
        "CREATE TABLE kb_vec (
            id TEXT PRIMARY KEY,
            kb_id TEXT NOT NULL,
            embedding_blob BLOB,
            raw_json TEXT
        );
        CREATE TABLE strict_vec (
            id TEXT PRIMARY KEY,
            emb BLOB NOT NULL CHECK (vec_dims(emb) = 4)
        );",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    mgr.execute(
        "vec_test",
        1,
        "INSERT INTO strict_vec VALUES ('ok', vec_from_json('[1,2,3,4]'))",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert!(
        mgr.execute(
            "vec_test",
            1,
            "INSERT INTO strict_vec VALUES ('bad', vec_from_json('[1,2]'))",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );

    type VecSample<'a> = (&'a str, &'a str, Option<Vec<u8>>, Option<&'a str>);
    let samples: Vec<VecSample<'_>> = vec![
        ("v1", "kb_a", Some(encode_f32_vec(&[1.0, 0.0, 0.0, 0.0])), Some("[1,0,0,0]")),
        ("v2", "kb_a", Some(encode_f32_vec(&[0.8, 0.6, 0.0, 0.0])), Some("[0.8,0.6,0,0]")),
        ("v3", "kb_b", Some(encode_f32_vec(&[1.0, 0.0, 0.0, 0.0])), Some("[1,0,0,0]")),
        ("v4", "kb_a", Some(encode_f32_vec(&[0.0, 1.0, 0.0, 0.0])), Some("[0,1,0,0]")),
        ("v5", "kb_a", Some(encode_f32_vec(&[-1.0, 0.0, 0.0, 0.0])), Some("[-1,0,0,0]")),
        ("v_null", "kb_a", None, None),
        ("v_zero", "kb_a", Some(encode_f32_vec(&[0.0, 0.0, 0.0, 0.0])), Some("[0,0,0,0]")),
        ("v_short", "kb_a", Some(encode_f32_vec(&[1.0, 0.0])), Some("[1,0]")),
        ("v_unaligned", "kb_a", Some(vec![1, 2, 3]), Some("not_json")),
        ("v_nan", "kb_a", Some(encode_f32_vec(&[f32::NAN, 0.0, 0.0, 0.0])), None),
        ("v_inf", "kb_a", Some(encode_f32_vec(&[f32::INFINITY, 0.0, 0.0, 0.0])), None),
    ];

    mgr.execute("vec_test", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    for (id, kb, blob, raw_json) in &samples {
        mgr.execute(
            "vec_test",
            1,
            "INSERT INTO kb_vec (id, kb_id, embedding_blob, raw_json) VALUES (?, ?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Text((*id).into()),
                SqlValue::Text((*kb).into()),
                match blob {
                    Some(b) => SqlValue::Blob(b.clone()),
                    None => SqlValue::Null,
                },
                match raw_json {
                    Some(j) => SqlValue::Text((*j).into()),
                    None => SqlValue::Null,
                },
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute("vec_test", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    mgr.execute(
        "vec_test",
        1,
        "OPTIMIZE TABLE kb_vec",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let query_blob = encode_f32_vec(&[1.0, 0.0, 0.0, 0.0]);

    // 1. Full parity across normal + NULL + zero + short + unaligned + NaN + Inf + swapped (scalar, col) + col-vs-col + vec_from_json/vec_to_json
    let sql = "SELECT id,
                      vec_dims(embedding_blob) AS dims,
                      vec_cosine_similarity(embedding_blob, ?1) AS sim,
                      vec_cosine_similarity(?1, embedding_blob) AS sim_rev,
                      vec_cosine_distance(embedding_blob, ?1) AS cdist,
                      vec_l2_distance(embedding_blob, ?1) AS l2,
                      vec_dot(embedding_blob, ?1) AS dot_v,
                      vec_norm(embedding_blob) AS norm_v,
                      vec_dot(embedding_blob, vec_from_json(raw_json)) AS self_dot,
                      vec_to_json(embedding_blob) AS as_json
                 FROM kb_vec
                WHERE kb_id IN ('kb_a')
                ORDER BY cdist ASC, id ASC";

    let (e_sq, rows_sq) = extract_rows(
        mgr.execute(
            "vec_test",
            2,
            sql,
            QueryParams::Positional(vec![SqlValue::Blob(query_blob.clone())]),
            EngineHint::Sqlite,
        )
        .await
        .unwrap(),
    );
    let (e_olap, rows_olap) = extract_rows(
        mgr.execute(
            "vec_test",
            2,
            sql,
            QueryParams::Positional(vec![SqlValue::Blob(query_blob.clone())]),
            EngineHint::Olap,
        )
        .await
        .unwrap(),
    );

    assert_eq!(e_sq, EngineKind::Sqlite);
    assert_eq!(e_olap, EngineKind::Olap);
    assert_eq!(rows_sq.len(), 10);
    assert_eq!(rows_olap.len(), 10);

    for (r_sq, r_ol) in rows_sq.iter().zip(rows_olap.iter()) {
        assert_eq!(r_sq[0], r_ol[0], "row ordering mismatch");
        assert_eq!(r_sq[1], r_ol[1], "dims mismatch for {:?}", r_sq[0]);
        assert_eq!(r_sq[9], r_ol[9], "vec_to_json mismatch for {:?}", r_sq[0]);
        for col in 2..9 {
            match (&r_sq[col], &r_ol[col]) {
                (SqlValue::Null, SqlValue::Null) => {}
                (SqlValue::Real(a), SqlValue::Real(b)) => {
                    assert!(
                        (a - b).abs() < 1e-6,
                        "mismatch at col {col} for {:?}: sqlite={a} olap={b}",
                        r_sq[0]
                    );
                }
                (a, b) => panic!("type mismatch at col {col} for {:?}: sqlite={a:?} olap={b:?}", r_sq[0]),
            }
        }
    }

    // 2. Scalar-scalar & hex-literal calls match between SQLite and OLAP
    let scalar_sql = "SELECT vec_cosine_similarity(vec_from_json('[1,0]'), vec_from_json('[0,1]')),
                             vec_cosine_distance(X'0000803f00000000', X'0000803f00000000'),
                             vec_norm(vec_from_json('[3,4]')),
                             vec_dims(vec_from_json('[3,4]')),
                             vec_to_json(vec_from_json('[3,4]'))";
    let (_, sc_sq) = extract_rows(
        mgr.execute("vec_test", 2, scalar_sql, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap(),
    );
    let (_, sc_ol) = extract_rows(
        mgr.execute("vec_test", 2, scalar_sql, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap(),
    );
    assert_eq!(sc_sq, sc_ol);
}

#[tokio::test]
async fn vector_auto_routing_uses_olap_for_analytical_vector_scans() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 500;
    let mgr = DatabaseManager::open(cfg).unwrap();
    mgr.execute("default", 1, "CREATE DATABASE vec_route", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "vec_route",
        1,
        "CREATE TABLE vecs (id INTEGER PRIMARY KEY, kb_id TEXT NOT NULL, emb BLOB NOT NULL)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let v = encode_f32_vec(&[1.0, 0.0, 0.0, 0.0]);
    mgr.execute("vec_route", 1, "BEGIN", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    for i in 0..600i64 {
        mgr.execute(
            "vec_route",
            1,
            "INSERT INTO vecs VALUES (?, ?, ?)",
            QueryParams::Positional(vec![
                SqlValue::Integer(i),
                SqlValue::Text(if i % 2 == 0 { "kb_a" } else { "kb_b" }.into()),
                SqlValue::Blob(v.clone()),
            ]),
            EngineHint::Auto,
        )
        .await
        .unwrap();
    }
    mgr.execute("vec_route", 1, "COMMIT", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute("vec_route", 1, "OPTIMIZE TABLE vecs", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // Analytical vector top-K scan over 600 rows (above analytical threshold 500) routes to OLAP under Auto
    let (eng_scan, rows) = extract_rows(
        mgr.execute(
            "vec_route",
            2,
            "SELECT id, vec_cosine_similarity(emb, ?1) AS sim
               FROM vecs
              WHERE kb_id = 'kb_a'
              ORDER BY sim DESC, id ASC
              LIMIT 5",
            QueryParams::Positional(vec![SqlValue::Blob(v.clone())]),
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_scan, EngineKind::Olap);
    assert_eq!(rows.len(), 5);

    // Single-column PK lookup stays on SQLite
    let (eng_pk, pk_rows) = extract_rows(
        mgr.execute(
            "vec_route",
            2,
            "SELECT id, vec_cosine_similarity(emb, ?1) AS sim FROM vecs WHERE id = 10",
            QueryParams::Positional(vec![SqlValue::Blob(v)]),
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng_pk, EngineKind::Sqlite);
    assert_eq!(pk_rows.len(), 1);
}
