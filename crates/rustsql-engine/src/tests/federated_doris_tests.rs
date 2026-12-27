use crate::DatabaseManager;
use crate::federated::doris_client::write_rows_to_parquet_segments;
use crate::federated::{
    DorisColumnMeta, DorisPartitionMeta, DorisQueryOutput, DorisTableSchema, DorisUpstream,
    FederatedDbOptions, ParquetLoadResult,
};
use crate::security::SessionAuthContext;
use async_trait::async_trait;
use parking_lot::Mutex;
use rusqlite::Connection;
use rustsql_common::auth::hash_password;
use rustsql_common::{
    ColumnMeta, Config, EngineHint, QueryParams, QueryResult, Result, RustSqlError, SqlValue,
    UserConfig, UserRole,
};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::tempdir;

#[derive(Clone)]
struct FakeTable {
    schema: DorisTableSchema,
    partitions: BTreeMap<String, DorisPartitionMeta>,
    /// Rows per partition name.
    rows_by_partition: BTreeMap<String, Vec<Vec<SqlValue>>>,
}

/// Realistic fake Doris upstream backed by in-memory SQLite execution:
/// every translated Doris SQL query (`SELECT ... FROM `db`.`tbl` [PARTITION(...)] ...`)
/// is genuinely executed against the exact partition rows so every assertion tests real
/// computation rather than canned outputs.
type FakeLoadRecord = (String, Option<String>, Option<String>);

struct FakeDorisUpstream {
    tables: Mutex<HashMap<(String, String), FakeTable>>,
    query_log: Mutex<Vec<String>>,
    load_log: Mutex<Vec<FakeLoadRecord>>,
    schema_fetch_log: Mutex<Vec<Vec<(String, String)>>>,
    query_count: AtomicUsize,
    query_delay: Mutex<Option<Duration>>,
}

impl FakeDorisUpstream {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tables: Mutex::new(HashMap::new()),
            query_log: Mutex::new(Vec::new()),
            load_log: Mutex::new(Vec::new()),
            schema_fetch_log: Mutex::new(Vec::new()),
            query_count: AtomicUsize::new(0),
            query_delay: Mutex::new(None),
        })
    }

    fn schema_fetch_batches(&self) -> Vec<Vec<(String, String)>> {
        self.schema_fetch_log.lock().clone()
    }

    fn set_table(&self, table: FakeTable) {
        let key = (
            table.schema.src_db.to_ascii_lowercase(),
            table.schema.src_table.to_ascii_lowercase(),
        );
        self.tables.lock().insert(key, table);
    }

    fn drop_table(&self, src_db: &str, src_table: &str) {
        self.tables
            .lock()
            .remove(&(src_db.to_ascii_lowercase(), src_table.to_ascii_lowercase()));
    }

    fn query_count(&self) -> usize {
        self.query_count.load(Ordering::SeqCst)
    }

    fn recorded_queries(&self) -> Vec<String> {
        self.query_log.lock().clone()
    }

    fn set_delay(&self, d: Option<Duration>) {
        *self.query_delay.lock() = d;
    }

    fn execute_in_memory(&self, doris_sql: &str) -> Result<DorisQueryOutput> {
        let guard = self.tables.lock();
        let conn = Connection::open_in_memory().map_err(|e| RustSqlError::Olap(e.to_string()))?;
        crate::mysql_udfs::register_mysql_compat_functions(&conn)
            .map_err(|e| RustSqlError::Olap(e.to_string()))?;

        // Extract optional `PARTITION(p1, p2)` clause per table reference and normalize `db`.`tbl` -> `tbl`.
        let mut rewritten = doris_sql.to_string();
        for tbl in guard.values() {
            let fq = format!("`{}`.`{}`", tbl.schema.src_db, tbl.schema.src_table);
            let mut active_parts: Option<Vec<String>> = None;

            if let Some(pos) = rewritten.find(&fq) {
                let after = &rewritten[pos + fq.len()..];
                let trimmed_after = after.trim_start();
                if let Some(rest) = trimmed_after
                    .strip_prefix("PARTITION(")
                    .or_else(|| trimmed_after.strip_prefix("partition("))
                    && let Some(rp) = rest.find(')')
                {
                    let inner = &rest[..rp];
                    let plist: Vec<String> = inner
                        .split(',')
                        .map(|s| s.trim().trim_matches('`').to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    active_parts = Some(plist);
                    // Remove the `PARTITION(...)` clause for SQLite execution
                    let ws_len = after.len() - trimmed_after.len();
                    let clause_len = ws_len + "PARTITION(".len() + rp + 1;
                    let mut next = String::with_capacity(rewritten.len());
                    next.push_str(&rewritten[..pos]);
                    next.push('`');
                    next.push_str(&tbl.schema.src_table);
                    next.push('`');
                    next.push_str(&rewritten[pos + fq.len() + clause_len..]);
                    rewritten = next;
                } else {
                    rewritten = rewritten.replacen(&fq, &format!("`{}`", tbl.schema.src_table), 1);
                }
            }

            // Create table & populate selected partitions in temp SQLite DB
            let col_defs: Vec<String> = tbl
                .schema
                .columns
                .iter()
                .map(|c| format!("`{}` {}", c.name, c.sqlite_decl_type()))
                .collect();
            conn.execute(
                &format!("CREATE TABLE `{}` ({})", tbl.schema.src_table, col_defs.join(", ")),
                [],
            )
            .map_err(|e| RustSqlError::Olap(e.to_string()))?;

            let placeholders = vec!["?"; tbl.schema.columns.len()].join(", ");
            let ins_sql = format!(
                "INSERT INTO `{}` VALUES ({placeholders})",
                tbl.schema.src_table
            );
            let mut ins = conn
                .prepare(&ins_sql)
                .map_err(|e| RustSqlError::Olap(e.to_string()))?;
            for (pname, prows) in &tbl.rows_by_partition {
                if let Some(ref allowed) = active_parts
                    && !allowed.iter().any(|a| a == pname)
                {
                    continue;
                }
                for row in prows {
                    let params: Vec<rusqlite::types::Value> = row
                        .iter()
                        .map(|v| match v {
                            SqlValue::Null => rusqlite::types::Value::Null,
                            SqlValue::Integer(i) => rusqlite::types::Value::Integer(*i),
                            SqlValue::Real(f) => rusqlite::types::Value::Real(*f),
                            SqlValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
                            SqlValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
                        })
                        .collect();
                    ins.execute(rusqlite::params_from_iter(params))
                        .map_err(|e| RustSqlError::Olap(e.to_string()))?;
                }
            }
        }

        // Replace Doris-only `DATE_FORMAT(x, '%Y-%m')` or `CAST(... AS DOUBLE)` cleanly for SQLite
        let sqlite_sql = rewritten
            .replace("AS DOUBLE", "AS REAL")
            .replace("AS STRING", "AS TEXT");

        let mut stmt = conn.prepare(&sqlite_sql).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("no such column:") {
                RustSqlError::Olap(format!("Doris error 1054 (42S22): Unknown column ({msg})"))
            } else {
                RustSqlError::Olap(format!("fake doris prepare '{sqlite_sql}': {e}"))
            }
        })?;
        let col_count = stmt.column_count();
        let columns: Vec<ColumnMeta> = (0..col_count)
            .map(|i| {
                let name = stmt.column_name(i).unwrap_or("col").to_string();
                let decl = stmt
                    .columns()
                    .nth(i)
                    .and_then(|c| c.decl_type().map(ToString::to_string))
                    .unwrap_or_else(|| "TEXT".to_string());
                ColumnMeta::new(name, decl)
            })
            .collect();

        let mut rows = Vec::new();
        let mut q = stmt
            .query([])
            .map_err(|e| RustSqlError::Olap(e.to_string()))?;
        while let Some(r) = q.next().map_err(|e| RustSqlError::Olap(e.to_string()))? {
            let mut vals = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let rv = r
                    .get_ref(i)
                    .map_err(|e| RustSqlError::Olap(e.to_string()))?;
                vals.push(match rv {
                    rusqlite::types::ValueRef::Null => SqlValue::Null,
                    rusqlite::types::ValueRef::Integer(v) => SqlValue::Integer(v),
                    rusqlite::types::ValueRef::Real(v) => SqlValue::Real(v),
                    rusqlite::types::ValueRef::Text(b) => {
                        SqlValue::Text(String::from_utf8_lossy(b).into_owned())
                    }
                    rusqlite::types::ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
                });
            }
            rows.push(vals);
        }
        Ok(DorisQueryOutput { columns, rows })
    }
}

#[async_trait]
impl DorisUpstream for FakeDorisUpstream {
    fn upstream_label(&self) -> String {
        "fake-doris".to_string()
    }

    async fn ping(&self) -> Result<()> {
        Ok(())
    }

    async fn fetch_table_schemas(
        &self,
        tables: &[(String, String)],
    ) -> Result<HashMap<(String, String), DorisTableSchema>> {
        self.schema_fetch_log.lock().push(tables.to_vec());
        let guard = self.tables.lock();
        let mut out = HashMap::new();
        for (db, tbl) in tables {
            let k = (db.to_ascii_lowercase(), tbl.to_ascii_lowercase());
            if let Some(ft) = guard.get(&k) {
                out.insert(k, ft.schema.clone());
            }
        }
        Ok(out)
    }

    async fn list_partitions(
        &self,
        src_db: &str,
        src_table: &str,
    ) -> Result<Vec<DorisPartitionMeta>> {
        let guard = self.tables.lock();
        let k = (src_db.to_ascii_lowercase(), src_table.to_ascii_lowercase());
        let ft = guard.get(&k).ok_or_else(|| {
            RustSqlError::Olap(format!("upstream table {src_db}.{src_table} not found"))
        })?;
        Ok(ft.partitions.values().cloned().collect())
    }

    async fn max_column_value(
        &self,
        src_db: &str,
        src_table: &str,
        col: &str,
    ) -> Result<Option<String>> {
        let guard = self.tables.lock();
        let k = (src_db.to_ascii_lowercase(), src_table.to_ascii_lowercase());
        let ft = guard.get(&k).ok_or_else(|| {
            RustSqlError::Olap(format!("upstream table {src_db}.{src_table} not found"))
        })?;
        let col_idx = ft
            .schema
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(col))
            .ok_or_else(|| RustSqlError::Olap(format!("column '{col}' not found")))?;
        let mut best: Option<String> = None;
        for rows in ft.rows_by_partition.values() {
            for r in rows {
                if let Some(SqlValue::Text(s)) = r.get(col_idx)
                    && best.as_deref().is_none_or(|b| s.as_str() > b)
                {
                    best = Some(s.clone());
                }
            }
        }
        Ok(best)
    }

    async fn query_rows(&self, sql: &str, _timeout: Duration) -> Result<DorisQueryOutput> {
        let delay = *self.query_delay.lock();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        self.query_count.fetch_add(1, Ordering::SeqCst);
        self.query_log.lock().push(sql.to_string());
        self.execute_in_memory(sql)
    }

    async fn load_to_parquet_segments(
        &self,
        src_db: &str,
        src_table: &str,
        columns: &[DorisColumnMeta],
        partition: Option<&str>,
        where_clause: Option<&str>,
        out_dir: &Path,
        compression: &str,
        _prefer_cos_export: bool,
    ) -> Result<ParquetLoadResult> {
        self.load_log.lock().push((
            format!("{src_db}.{src_table}"),
            partition.map(ToString::to_string),
            where_clause.map(ToString::to_string),
        ));
        let mut sql = format!("SELECT * FROM `{src_db}`.`{src_table}`");
        if let Some(p) = partition {
            sql.push_str(&format!(" PARTITION(`{p}`)"));
        }
        if let Some(w) = where_clause {
            sql.push_str(&format!(" WHERE {w}"));
        }
        let out = self.execute_in_memory(&sql)?;
        write_rows_to_parquet_segments(columns, &out.rows, out_dir, compression)
    }
}

fn col(name: &str, doris_ty: &str) -> DorisColumnMeta {
    DorisColumnMeta {
        name: name.to_string(),
        doris_data_type: doris_ty.to_string(),
        doris_column_type: doris_ty.to_string(),
        nullable: true,
        is_key: name == "id",
        comment: String::new(),
        column_default: None,
    }
}

fn build_orders_table(v10: i64, v11: i64, v12: i64) -> FakeTable {
    let schema = DorisTableSchema {
        src_db: "dw_dwd".into(),
        src_table: "dwd_orders".into(),
        columns: vec![
            col("id", "bigint"),
            col("dt", "date"),
            col("region", "varchar"),
            col("user_id", "bigint"),
            col("phone", "varchar"),
            col("amount", "double"),
            col("cost_price", "double"),
        ],
        partition_key: Some("dt".into()),
        table_model: Some("DUPLICATE".into()),
    };

    let p10_rows = vec![
        vec![
            SqlValue::Integer(1),
            SqlValue::Text("2026-10-15".into()),
            SqlValue::Text("APAC".into()),
            SqlValue::Integer(101),
            SqlValue::Text("13800138001".into()),
            SqlValue::Real(100.0),
            SqlValue::Real(60.0),
        ],
        vec![
            SqlValue::Integer(2),
            SqlValue::Text("2026-10-20".into()),
            SqlValue::Text("EMEA".into()),
            SqlValue::Integer(102),
            SqlValue::Text("13900139002".into()),
            SqlValue::Real(200.0),
            SqlValue::Real(120.0),
        ],
    ];
    let p11_rows = vec![
        vec![
            SqlValue::Integer(3),
            SqlValue::Text("2026-11-10".into()),
            SqlValue::Text("APAC".into()),
            SqlValue::Integer(101),
            SqlValue::Text("13800138001".into()),
            SqlValue::Real(150.0),
            SqlValue::Real(90.0),
        ],
        vec![
            SqlValue::Integer(4),
            SqlValue::Text("2026-11-18".into()),
            SqlValue::Text("NA".into()),
            SqlValue::Integer(103),
            SqlValue::Text("13700137003".into()),
            SqlValue::Real(300.0),
            SqlValue::Real(180.0),
        ],
    ];
    let p12_rows = vec![
        vec![
            SqlValue::Integer(5),
            SqlValue::Text("2026-12-05".into()),
            SqlValue::Text("APAC".into()),
            SqlValue::Integer(104),
            SqlValue::Text("13600136004".into()),
            SqlValue::Real(250.0),
            SqlValue::Real(150.0),
        ],
        vec![
            SqlValue::Integer(6),
            SqlValue::Text("2026-12-20".into()),
            SqlValue::Text("EMEA".into()),
            SqlValue::Integer(102),
            SqlValue::Text("13900139002".into()),
            SqlValue::Real(400.0),
            SqlValue::Real(240.0),
        ],
    ];

    let mut partitions = BTreeMap::new();
    partitions.insert(
        "p202610".into(),
        DorisPartitionMeta {
            partition_name: "p202610".into(),
            range_lo: Some("2026-10-01".into()),
            range_hi: Some("2026-11-01".into()),
            visible_version: v10,
            visible_version_time: "2026-10-31 23:00:00".into(),
            row_count: p10_rows.len() as u64,
            data_size_bytes: 1024,
        },
    );
    partitions.insert(
        "p202611".into(),
        DorisPartitionMeta {
            partition_name: "p202611".into(),
            range_lo: Some("2026-11-01".into()),
            range_hi: Some("2026-12-01".into()),
            visible_version: v11,
            visible_version_time: "2026-11-30 23:00:00".into(),
            row_count: p11_rows.len() as u64,
            data_size_bytes: 1024,
        },
    );
    partitions.insert(
        "p202612".into(),
        DorisPartitionMeta {
            partition_name: "p202612".into(),
            range_lo: Some("2026-12-01".into()),
            range_hi: Some("2027-01-01".into()),
            visible_version: v12,
            visible_version_time: "2026-12-26 08:00:00".into(),
            row_count: p12_rows.len() as u64,
            data_size_bytes: 1024,
        },
    );

    let mut rows_by_partition = BTreeMap::new();
    rows_by_partition.insert("p202610".into(), p10_rows);
    rows_by_partition.insert("p202611".into(), p11_rows);
    rows_by_partition.insert("p202612".into(), p12_rows);

    FakeTable {
        schema,
        partitions,
        rows_by_partition,
    }
}

fn build_snapshot_customers_table(snap_day: &str, version: i64) -> FakeTable {
    let schema = DorisTableSchema {
        src_db: "dw_dim".into(),
        src_table: "dim_customer_df".into(),
        columns: vec![
            col("cust_id", "bigint"),
            col("dt", "date"),
            col("name", "varchar"),
            col("tier", "varchar"),
        ],
        partition_key: Some("dt".into()),
        table_model: Some("UNIQUE".into()),
    };

    let mut rows_by_partition = BTreeMap::new();
    rows_by_partition.insert(
        "p_old".into(),
        vec![vec![
            SqlValue::Integer(1),
            SqlValue::Text("2026-12-20".into()),
            SqlValue::Text("Alice_Old".into()),
            SqlValue::Text("SILVER".into()),
        ]],
    );
    rows_by_partition.insert(
        "p_cur".into(),
        vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Text(snap_day.into()),
                SqlValue::Text("Alice_New".into()),
                SqlValue::Text("GOLD".into()),
            ],
            vec![
                SqlValue::Integer(2),
                SqlValue::Text(snap_day.into()),
                SqlValue::Text("Bob".into()),
                SqlValue::Text("VIP".into()),
            ],
        ],
    );

    let mut partitions = BTreeMap::new();
    partitions.insert(
        "p_old".into(),
        DorisPartitionMeta {
            partition_name: "p_old".into(),
            range_lo: Some("2026-12-20".into()),
            range_hi: Some("2026-12-21".into()),
            visible_version: 2,
            visible_version_time: "2026-12-20 06:00:00".into(),
            row_count: 1,
            data_size_bytes: 512,
        },
    );
    partitions.insert(
        "p_cur".into(),
        DorisPartitionMeta {
            partition_name: "p_cur".into(),
            range_lo: Some(snap_day.into()),
            range_hi: Some("2027-01-01".into()),
            visible_version: version,
            visible_version_time: format!("{snap_day} 06:00:00"),
            row_count: 2,
            data_size_bytes: 1024,
        },
    );

    FakeTable {
        schema,
        partitions,
        rows_by_partition,
    }
}

fn test_manager_with_users(dir: &Path) -> Arc<DatabaseManager> {
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.to_path_buf();
    cfg.users = vec![
        UserConfig {
            username: "admin".into(),
            password_hash: hash_password("admin123"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        },
        UserConfig {
            username: "analyst".into(),
            password_hash: hash_password("analyst123"),
            role: UserRole::ReadOnly,
            databases: vec!["dw".into()],
        },
    ];
    DatabaseManager::open(cfg).unwrap()
}

fn extract_rows(res: QueryResult) -> Vec<Vec<SqlValue>> {
    match res {
        QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected rows, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_lifecycle_l1_singleflight_strong_consistency_and_readonly_guard() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let upstream = FakeDorisUpstream::new();
    upstream.set_table(build_orders_table(10, 11, 12));

    let opts = FederatedDbOptions {
        upstream: "doris_prod".into(),
        ..Default::default()
    };
    let db = mgr
        .create_federated_database_with_upstream("dw", false, opts, Arc::clone(&upstream) as Arc<dyn DorisUpstream>)
        .await
        .unwrap();
    let fed = db.federated.clone().unwrap();

    // Register federated table
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition', admit_hits = 2)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Verify SQLite stub exists with ZERO rows
    let raw_cnt = extract_rows(
        db.readers
            .query("SELECT COUNT(*) FROM orders".into(), QueryParams::None)
            .await
            .unwrap(),
    );
    assert_eq!(raw_cnt[0][0], SqlValue::Integer(0));

    // Read-only enforcement: writes, table DDL, BEGIN, OPTIMIZE TABLE must all fail fast
    for bad_sql in [
        "INSERT INTO orders (id) VALUES (999)",
        "UPDATE orders SET amount = 0",
        "DELETE FROM orders",
        "CREATE TABLE local_illegal (id INT)",
        "DROP TABLE orders",
        "BEGIN",
        "OPTIMIZE TABLE orders",
    ] {
        assert!(
            mgr.execute("dw", 1, bad_sql, QueryParams::None, EngineHint::Auto)
                .await
                .is_err(),
            "federated DB must reject: {bad_sql}"
        );
    }

    // Read-only PRAGMA & sqlite_master introspection succeed against stub
    let pragma_rows = extract_rows(
        mgr.execute(
            "dw",
            1,
            "PRAGMA table_info('orders')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(pragma_rows.len(), 7);

    // 1. Cold query -> Doris passthrough + L1 cache fill
    let q = "SELECT region, ROUND(SUM(amount), 2) AS total FROM orders WHERE dt >= '2026-10-01' AND dt < '2026-12-01' GROUP BY region ORDER BY region";
    let r1 = extract_rows(
        mgr.execute("dw", 2, q, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(
        r1,
        vec![
            vec![SqlValue::Text("APAC".into()), SqlValue::Real(250.0)],
            vec![SqlValue::Text("EMEA".into()), SqlValue::Real(200.0)],
            vec![SqlValue::Text("NA".into()), SqlValue::Real(300.0)],
        ]
    );
    assert_eq!(upstream.query_count(), 1);
    assert_eq!(fed.metrics().upstream_passthroughs, 1);

    // 2. Identical query hits L1 with 0 upstream calls
    let r2 = extract_rows(
        mgr.execute("dw", 2, q, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(r2, r1);
    assert_eq!(upstream.query_count(), 1);
    assert_eq!(fed.metrics().l1_hits, 1);

    // 3. Single-flight stampede test: 16 concurrent misses execute upstream ONCE
    upstream.set_delay(Some(Duration::from_millis(40)));
    let before = upstream.query_count();
    let sf_sql = "SELECT COUNT(*) FROM orders WHERE region = 'APAC'";
    let mut handles = Vec::new();
    for sid in 10..26u64 {
        let m = Arc::clone(&mgr);
        handles.push(tokio::spawn(async move {
            extract_rows(
                m.execute("dw", sid, sf_sql, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap(),
            )
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), vec![vec![SqlValue::Integer(3)]]);
    }
    assert_eq!(upstream.query_count(), before + 1);
    upstream.set_delay(None);

    // 4. Upstream VisibleVersion bump + `/*+ CONSISTENCY(STRONG) */` invalidates L1 immediately
    let mut updated_tbl = build_orders_table(10, 11, 13);
    updated_tbl
        .rows_by_partition
        .get_mut("p202612")
        .unwrap()
        .push(vec![
            SqlValue::Integer(7),
            SqlValue::Text("2026-12-25".into()),
            SqlValue::Text("APAC".into()),
            SqlValue::Integer(105),
            SqlValue::Text("13500135005".into()),
            SqlValue::Real(500.0),
            SqlValue::Real(300.0),
        ]);
    updated_tbl
        .partitions
        .get_mut("p202612")
        .unwrap()
        .row_count = 3;
    upstream.set_table(updated_tbl);

    let strong_rows = extract_rows(
        mgr.execute(
            "dw",
            30,
            "/*+ CONSISTENCY(STRONG) */ SELECT COUNT(*) FROM orders WHERE region = 'APAC'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(strong_rows, vec![vec![SqlValue::Integer(4)]]);

    // 5. SHOW RUSTSQL FEDERATED STATUS / TABLES / PARTITIONS + ALTER DATABASE / ALTER TABLE / DROP TABLE
    let status_rows = extract_rows(
        mgr.execute(
            "dw",
            30,
            "SHOW RUSTSQL FEDERATED STATUS",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert!(
        status_rows
            .iter()
            .any(|r| r[0] == SqlValue::Text("type".into()) && r[1] == SqlValue::Text("DORIS_CACHE".into()))
    );

    mgr.execute(
        "dw",
        30,
        "ALTER DATABASE dw SET (version_poll_secs = 25, partial_hit_max_rows = 100000)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert_eq!(fed.options().version_poll_secs, 25);

    mgr.execute(
        "dw",
        30,
        "ALTER DATABASE dw ALTER TABLE orders SET (pinned = true, ttl_days = 30)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert!(fed.catalog_snapshot().get("orders").unwrap().options.pinned);

    mgr.execute(
        "dw",
        30,
        "ALTER DATABASE dw DROP TABLE orders",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert!(fed.catalog_snapshot().get("orders").is_none());

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_l2_local_hybrid_partial_hit_cost_gate_and_latest_snapshot() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let upstream = FakeDorisUpstream::new();
    upstream.set_table(build_orders_table(10, 11, 12));
    upstream.set_table(build_snapshot_customers_table("2026-12-26", 5));

    let opts = FederatedDbOptions {
        upstream: "doris_prod".into(),
        partial_hit_max_partitions: 2,
        partial_hit_max_rows: 1000,
        ..Default::default()
    };
    let db = mgr
        .create_federated_database_with_upstream("dw", false, opts, Arc::clone(&upstream) as Arc<dyn DorisUpstream>)
        .await
        .unwrap();
    let fed = db.federated.clone().unwrap();

    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition', admit_hits = 2)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE customers FROM dw_dim.dim_customer_df WITH (cache_mode = 'l2_latest_snapshot', snapshot_column = 'dt')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. Warm ONLY p202610 and p202611 into L2 Parquet; leave p202612 strictly remote!
    let warm_rows = extract_rows(
        mgr.execute(
            "dw",
            1,
            "WARMUP TABLE orders PARTITION (p202610, p202611)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(warm_rows.len(), 2);
    assert_eq!(warm_rows[0][2], SqlValue::Text("LOADED".into()));

    // 2. Query touching ONLY p202610 & p202611 executes 100% LOCALLY on L2 Parquet (0 upstream calls!)
    let upstream_before = upstream.query_count();
    let local_res = extract_rows(
        mgr.execute(
            "dw",
            2,
            "SELECT region, COUNT(*) AS cnt, ROUND(SUM(amount), 2) AS gmv \
             FROM orders WHERE dt >= '2026-10-01' AND dt < '2026-12-01' \
             GROUP BY region ORDER BY region",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(upstream.query_count(), upstream_before, "100% L2 query must make 0 Doris calls");
    assert_eq!(fed.metrics().l2_local_hits, 1);
    assert_eq!(
        local_res,
        vec![
            vec![
                SqlValue::Text("APAC".into()),
                SqlValue::Integer(2),
                SqlValue::Real(250.0)
            ],
            vec![
                SqlValue::Text("EMEA".into()),
                SqlValue::Integer(1),
                SqlValue::Real(200.0)
            ],
            vec![
                SqlValue::Text("NA".into()),
                SqlValue::Integer(1),
                SqlValue::Real(300.0)
            ],
        ]
    );

    // 3. PARTIAL HIT across ALL 3 partitions (p202610+p202611 local Parquet + p202612 remote Doris via UnionExec!)
    let queries_before = upstream.recorded_queries().len();
    let hybrid_sql = "SELECT region, COUNT(*) AS cnt, COUNT(DISTINCT user_id) AS uv, \
                      ROUND(SUM(amount), 2) AS gmv, ROUND(AVG(amount), 2) AS avg_amt \
                      FROM orders WHERE dt >= '2026-10-01' AND dt < '2027-01-01' \
                      GROUP BY region ORDER BY region";
    let hybrid_res = extract_rows(
        mgr.execute("dw", 3, hybrid_sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(fed.metrics().hybrid_queries, 1, "partial hit must execute via Hybrid UnionExec");
    let new_queries = &upstream.recorded_queries()[queries_before..];
    assert_eq!(new_queries.len(), 1);
    assert!(
        new_queries[0].contains("PARTITION(`p202612`)"),
        "Hybrid remote scan must pull ONLY missing p202612, got: {}",
        new_queries[0]
    );
    assert!(
        !new_queries[0].contains("p202610") && !new_queries[0].contains("p202611"),
        "Hybrid remote scan must not re-read cached partitions"
    );
    // Exact ground-truth check across all 6 rows in 3 partitions:
    // APAC: 3 rows (users 101, 101, 104 => uv=2), amounts 100+150+250=500, avg=166.67
    // EMEA: 2 rows (users 102, 102 => uv=1), amounts 200+400=600, avg=300.0
    // NA:   1 row  (user 103 => uv=1), amount 300, avg=300.0
    assert_eq!(
        hybrid_res,
        vec![
            vec![
                SqlValue::Text("APAC".into()),
                SqlValue::Integer(3),
                SqlValue::Integer(2),
                SqlValue::Real(500.0),
                SqlValue::Real(166.67),
            ],
            vec![
                SqlValue::Text("EMEA".into()),
                SqlValue::Integer(2),
                SqlValue::Integer(1),
                SqlValue::Real(600.0),
                SqlValue::Real(300.0),
            ],
            vec![
                SqlValue::Text("NA".into()),
                SqlValue::Integer(1),
                SqlValue::Integer(1),
                SqlValue::Real(300.0),
                SqlValue::Real(300.0),
            ],
        ]
    );

    // 4. Cost Gate fallback: tighten `partial_hit_max_partitions = 0`, clear L1, re-run same query ->
    // must fall back to whole-SQL Doris passthrough with IDENTICAL rows!
    mgr.execute(
        "dw",
        3,
        "ALTER DATABASE dw SET (partial_hit_max_partitions = 0)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    fed.l1_cache().evict_all();
    let passthrough_before = fed.metrics().upstream_passthroughs;
    let fallback_res = extract_rows(
        mgr.execute("dw", 4, hybrid_sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(fed.metrics().hybrid_queries, 1, "Cost Gate must bypass Hybrid");
    assert_eq!(fed.metrics().upstream_passthroughs, passthrough_before + 1);
    assert_eq!(fallback_res, hybrid_res);

    // 5. `l2_latest_snapshot`: warm latest snapshot -> dt = '2026-12-26' hits L2 locally;
    // historical dt = '2026-12-20' bypasses L2 and queries Doris!
    mgr.execute(
        "dw",
        5,
        "WARMUP TABLE customers",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let up_before_snap = upstream.query_count();
    let latest_rows = extract_rows(
        mgr.execute(
            "dw",
            5,
            "SELECT cust_id, name, tier FROM customers WHERE dt = '2026-12-26' ORDER BY cust_id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        upstream.query_count(),
        up_before_snap,
        "latest snapshot query must serve 100% from L2"
    );
    assert_eq!(
        latest_rows,
        vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Text("Alice_New".into()),
                SqlValue::Text("GOLD".into())
            ],
            vec![
                SqlValue::Integer(2),
                SqlValue::Text("Bob".into()),
                SqlValue::Text("VIP".into())
            ],
        ]
    );

    // Historical day must go upstream and return Alice_Old
    let hist_rows = extract_rows(
        mgr.execute(
            "dw",
            5,
            "SELECT cust_id, name FROM customers WHERE dt = '2026-12-20'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(upstream.query_count(), up_before_snap + 1);
    assert_eq!(
        hist_rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Text("Alice_Old".into())]]
    );

    // EVICT CACHE clears L1 & L2 cleanly
    let evict_rows = extract_rows(
        mgr.execute(
            "dw",
            5,
            "EVICT CACHE dw orders PARTITION (p202610)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(evict_rows[0][2], SqlValue::Integer(1));
    assert!(!fed.l2_cache().is_fresh("orders", "p202610", 1, 10));
    assert!(fed.l2_cache().is_fresh("orders", "p202611", 1, 11));

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_auto_schema_sync_orphan_policies_and_security_governance() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let upstream = FakeDorisUpstream::new();
    upstream.set_table(build_orders_table(10, 11, 12));

    let opts = FederatedDbOptions {
        upstream: "doris_prod".into(),
        partial_hit_max_partitions: 2,
        partial_hit_max_rows: 1000,
        ..Default::default()
    };
    let db = mgr
        .create_federated_database_with_upstream("dw", false, opts, Arc::clone(&upstream) as Arc<dyn DorisUpstream>)
        .await
        .unwrap();
    let fed = db.federated.clone().unwrap();

    let admin = SessionAuthContext::new("admin");
    let analyst = SessionAuthContext::new("analyst");

    // Non-admin CANNOT execute federated DDL or cache ops
    assert!(
        mgr.execute_for_user(
            "dw",
            1,
            &analyst,
            "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders",
            QueryParams::None,
            EngineHint::Auto
        )
        .await
        .is_err()
    );

    // Admin registers table, sets up RBAC + RLS + CLS + View
    for ddl in [
        "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition')",
        "GRANT SELECT ON dw.orders TO analyst",
        "SET USER ATTRIBUTE analyst dept = 'APAC'",
        "CREATE ROW POLICY rls_dept ON dw.orders FOR analyst USING (region = CURRENT_ATTR('dept'))",
        "CREATE COLUMN POLICY mask_phone ON dw.orders.phone FOR ALL MASK PHONE",
        "CREATE COLUMN POLICY deny_cost ON dw.orders.cost_price FOR ALL DENY",
        "CREATE VIEW v_orders AS SELECT id, dt, region, phone, amount FROM orders",
        "GRANT SELECT ON dw.v_orders TO analyst",
    ] {
        mgr.execute_for_user("dw", 1, &admin, ddl, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_or_else(|e| panic!("admin DDL failed: {ddl} -> {e}"));
    }

    // 1. Security Governance on Passthrough path
    assert!(
        mgr.execute_for_user(
            "dw",
            2,
            &analyst,
            "SELECT id, cost_price FROM orders",
            QueryParams::None,
            EngineHint::Auto
        )
        .await
        .is_err(),
        "DENY column must be rejected on federated table"
    );
    assert!(
        mgr.prepare_for_user("dw", &analyst, "SELECT id, cost_price FROM orders")
            .await
            .is_err(),
        "PREPARE must reject DENY column on federated table"
    );
    let (_, prep_cols) = mgr
        .prepare_for_user("dw", &analyst, "SELECT id, region, phone FROM orders")
        .await
        .unwrap();
    assert_eq!(prep_cols.len(), 3);

    let pass_rows = extract_rows(
        mgr.execute_for_user(
            "dw",
            2,
            &analyst,
            "SELECT id, region, phone FROM orders ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    // Only APAC rows (ids 1, 3, 5) with masked phone (`138****8001`)!
    assert_eq!(
        pass_rows,
        vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Text("APAC".into()),
                SqlValue::Text("138****8001".into())
            ],
            vec![
                SqlValue::Integer(3),
                SqlValue::Text("APAC".into()),
                SqlValue::Text("138****8001".into())
            ],
            vec![
                SqlValue::Integer(5),
                SqlValue::Text("APAC".into()),
                SqlValue::Text("136****6004".into())
            ],
        ]
    );

    // 2. Security Governance on Hybrid (p202610+p202611 L2 + p202612 remote) AND View expansion!
    mgr.execute_for_user(
        "dw",
        1,
        &admin,
        "WARMUP TABLE orders PARTITION (p202610, p202611)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    fed.l1_cache().evict_all();
    let hybrid_sec = extract_rows(
        mgr.execute_for_user(
            "dw",
            3,
            &analyst,
            "SELECT id, region, phone FROM v_orders ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(hybrid_sec, pass_rows);
    assert_eq!(fed.metrics().hybrid_queries, 1);

    // 3. Security Governance on 100% L2 Local path
    mgr.execute_for_user(
        "dw",
        1,
        &admin,
        "WARMUP TABLE orders PARTITION (p202612)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    fed.l1_cache().evict_all();
    let local_sec = extract_rows(
        mgr.execute_for_user(
            "dw",
            4,
            &analyst,
            "SELECT id, region, phone FROM orders ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(local_sec, pass_rows);
    assert_eq!(fed.metrics().l2_local_hits, 1);

    // 4. Additive Schema Sync: ADD COLUMN `vip_level` -> schema_epoch stays 1, L2 segments PRESERVED!
    let mut additive = build_orders_table(10, 11, 12);
    additive.schema.columns.push(col("vip_level", "varchar"));
    for prows in additive.rows_by_partition.values_mut() {
        for r in prows {
            r.push(SqlValue::Text("GOLD".into()));
        }
    }
    upstream.set_table(additive);
    let sync1 = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "REFRESH DORIS SCHEMA dw orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(sync1[0][1], SqlValue::Text("ADDITIVE_SYNCED".into()));
    assert_eq!(sync1[0][2], SqlValue::Integer(1));
    assert!(
        fed.l2_cache().is_fresh("orders", "p202610", 1, 10),
        "additive column sync must preserve existing L2 Parquet cache"
    );

    // 5. Breaking Schema Sync: DROP COLUMN `cost_price` -> schema_epoch bumps to 2, L2 evicted,
    //    AND `SHOW RUSTSQL ORPHAN POLICIES` immediately flags orphaned `deny_cost` CLS policy!
    let mut breaking = build_orders_table(10, 11, 12);
    breaking.schema.columns.retain(|c| c.name != "cost_price");
    for prows in breaking.rows_by_partition.values_mut() {
        for r in prows {
            r.pop();
        }
    }
    upstream.set_table(breaking);
    let sync2 = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "REFRESH DORIS SCHEMA dw orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(sync2[0][1], SqlValue::Text("BREAKING_EVICTED".into()));
    assert_eq!(sync2[0][2], SqlValue::Integer(2));
    assert!(!fed.l2_cache().is_fresh("orders", "p202610", 1, 10));

    let orphans = mgr.find_orphan_security_policies();
    assert!(
        orphans.iter().any(|o| o.rule_name == "deny_cost"),
        "dropping upstream column must surface orphaned CLS policy, got: {orphans:?}"
    );

    // 6. Upstream table disappears -> UPSTREAM_MISSING (local stub & policies preserved, queries Fail-Fast!)
    upstream.drop_table("dw_dwd", "dwd_orders");
    let sync3 = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "REFRESH DORIS SCHEMA dw orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(sync3[0][1], SqlValue::Text("UPSTREAM_MISSING".into()));
    let miss_err = mgr
        .execute_for_user(
            "dw",
            1,
            &admin,
            "SELECT COUNT(*) FROM orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err();
    assert!(miss_err.to_string().contains("UPSTREAM_MISSING"));
    assert!(fed.catalog_snapshot().get("orders").is_some());

    // 7. Upstream table returns -> REFRESH DORIS SCHEMA recovers to ACTIVE
    upstream.set_table(build_orders_table(10, 11, 12));
    let sync4 = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "REFRESH DORIS SCHEMA dw orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(sync4[0][1], SqlValue::Text("ADDITIVE_SYNCED".into()));

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_hybrid_empty_proj_join_show_commands_l1_only_l2_full_and_errors() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let upstream = FakeDorisUpstream::new();
    upstream.set_table(build_orders_table(10, 11, 12));

    // Add an unpartitioned dimension table (`dim_region`) for `l2_full` + Hybrid JOIN
    let mut dim_parts = BTreeMap::new();
    dim_parts.insert(
        "dim_region".into(),
        DorisPartitionMeta {
            partition_name: "dim_region".into(),
            range_lo: None,
            range_hi: None,
            visible_version: 2,
            visible_version_time: "2026-12-01 00:00:00".into(),
            row_count: 3,
            data_size_bytes: 256,
        },
    );
    let mut dim_rows = BTreeMap::new();
    dim_rows.insert(
        "dim_region".into(),
        vec![
            vec![SqlValue::Text("APAC".into()), SqlValue::Text("Asia".into())],
            vec![SqlValue::Text("EMEA".into()), SqlValue::Text("Europe".into())],
            vec![SqlValue::Text("NA".into()), SqlValue::Text("Americas".into())],
        ],
    );
    upstream.set_table(FakeTable {
        schema: DorisTableSchema {
            src_db: "dw_dim".into(),
            src_table: "dim_region".into(),
            columns: vec![col("region", "varchar"), col("region_label", "varchar")],
            partition_key: None,
            table_model: Some("UNIQUE".into()),
        },
        partitions: dim_parts,
        rows_by_partition: dim_rows,
    });
    upstream.set_table(build_snapshot_customers_table("2026-12-26", 5));

    let opts = FederatedDbOptions {
        upstream: "doris_prod".into(),
        partial_hit_max_partitions: 2,
        partial_hit_max_rows: 1000,
        ..Default::default()
    };
    let db = mgr
        .create_federated_database_with_upstream(
            "dw",
            false,
            opts,
            Arc::clone(&upstream) as Arc<dyn DorisUpstream>,
        )
        .await
        .unwrap();
    let fed = db.federated.clone().unwrap();

    // Constant query on federated DB (0 table refs)
    let const_rows = extract_rows(
        mgr.execute("dw", 1, "SELECT 1 + 2 AS v", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(const_rows, vec![vec![SqlValue::Integer(3)]]);

    // Register all 4 modes across tables
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE orders FROM dw_dwd.dwd_orders WITH (cache_mode = 'l2_partition')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE dim_region FROM dw_dim.dim_region WITH (cache_mode = 'l2_full', pinned = true)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE raw_log FROM dw_dwd.dwd_orders WITH (cache_mode = 'l1_only')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute(
        "dw",
        1,
        "ALTER DATABASE dw ADD TABLE customers FROM dw_dim.dim_customer_df WITH (cache_mode = 'l2_latest_snapshot', snapshot_column = 'dt')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // Warm dim_region (100% L2), orders p202610+p202611 (partial L2), and customers (_latest_snapshot)
    mgr.execute("dw", 1, "WARMUP TABLE dim_region", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute(
        "dw",
        1,
        "WARMUP TABLE orders PARTITION (p202610, p202611)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute("dw", 1, "WARMUP TABLE customers", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();

    // 1. Hybrid empty projection (`SELECT COUNT(*) FROM orders`) exercises `cols.is_empty()` in DorisRemotePartitionExec
    let cnt_rows = extract_rows(
        mgr.execute(
            "dw",
            2,
            "SELECT COUNT(*) FROM orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cnt_rows, vec![vec![SqlValue::Integer(6)]]);
    assert_eq!(fed.metrics().hybrid_queries, 1);

    // 2. Hybrid JOIN: 100% Local `dim_region` JOIN Partially-Cached `orders`!
    let join_rows = extract_rows(
        mgr.execute(
            "dw",
            3,
            "SELECT d.region_label, ROUND(SUM(o.amount), 2) AS total \
             FROM orders o JOIN dim_region d ON o.region = d.region \
             GROUP BY d.region_label ORDER BY d.region_label",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        join_rows,
        vec![
            vec![SqlValue::Text("Americas".into()), SqlValue::Real(300.0)],
            vec![SqlValue::Text("Asia".into()), SqlValue::Real(500.0)],
            vec![SqlValue::Text("Europe".into()), SqlValue::Real(600.0)],
        ]
    );
    assert_eq!(fed.metrics().hybrid_queries, 2);

    // 3. `l1_only` query goes strictly to Doris passthrough + L1 (never L2), and WARMUP rejects it
    let l1_rows = extract_rows(
        mgr.execute(
            "dw",
            4,
            "SELECT COUNT(*) FROM raw_log",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(l1_rows, vec![vec![SqlValue::Integer(6)]]);
    assert!(
        mgr.execute("dw", 4, "WARMUP TABLE raw_log", QueryParams::None, EngineHint::Auto)
            .await
            .is_err()
    );

    // 4. SHOW RUSTSQL FEDERATED TABLES & PARTITIONS (including `_latest_snapshot` row and RBAC filter)
    let all_tbls = extract_rows(
        mgr.execute(
            "dw",
            4,
            "SHOW RUSTSQL FEDERATED TABLES",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(all_tbls.len(), 4);

    let ord_parts = extract_rows(
        mgr.execute(
            "dw",
            4,
            "SHOW RUSTSQL FEDERATED PARTITIONS orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(ord_parts.len(), 3);
    assert!(ord_parts.iter().any(|r| r[7] == SqlValue::Text("FRESH".into())));
    assert!(ord_parts.iter().any(|r| r[7] == SqlValue::Text("REMOTE".into())));

    let cust_parts = extract_rows(
        mgr.execute(
            "dw",
            4,
            "SHOW RUSTSQL FEDERATED PARTITIONS customers",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert!(
        cust_parts
            .iter()
            .any(|r| r[0] == SqlValue::Text("_latest_snapshot".into()))
    );

    // Grant analyst ONLY `dim_region` (enabling fine-grained table RBAC):
    // SHOW TABLES must show only `dim_region`, and SHOW PARTITIONS on ungranted `orders` must be denied!
    let admin = SessionAuthContext::new("admin");
    mgr.execute_for_user(
        "dw",
        5,
        &admin,
        "GRANT SELECT ON dw.dim_region TO analyst",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let analyst = SessionAuthContext::new("analyst");
    let visible = extract_rows(
        mgr.execute_for_user(
            "dw",
            5,
            &analyst,
            "SHOW RUSTSQL FEDERATED TABLES",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0][0], SqlValue::Text("dim_region".into()));
    assert!(
        mgr.execute_for_user(
            "dw",
            5,
            &analyst,
            "SHOW RUSTSQL FEDERATED PARTITIONS orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );

    // 5. REFRESH DORIS VERSION (all tables & single table & unknown table error)
    upstream.set_table(build_orders_table(10, 11, 20));
    let rv_all = extract_rows(
        mgr.execute("dw", 6, "REFRESH DORIS VERSION", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    // Both `orders` and `raw_log` map to `dw_dwd.dwd_orders`, so both refresh (2 updated tables)
    assert_eq!(rv_all[0][1], SqlValue::Integer(2));
    let rv_one = extract_rows(
        mgr.execute(
            "dw",
            6,
            "REFRESH DORIS VERSION dw orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(rv_one[0][1], SqlValue::Integer(0));
    assert!(
        mgr.execute(
            "dw",
            6,
            "REFRESH DORIS VERSION dw nonexistent",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );
    assert!(
        mgr.execute(
            "dw",
            6,
            "REFRESH DORIS SCHEMA dw nonexistent",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );

    // 6. WARMUP error branches & latest_days & reload_catalog_from_disk & EVICT ALL
    assert!(
        mgr.execute(
            "dw",
            6,
            "WARMUP TABLE orders PARTITION (no_such_part)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );
    assert!(
        mgr.execute("dw", 6, "WARMUP TABLE no_such_tbl", QueryParams::None, EngineHint::Auto)
            .await
            .is_err()
    );
    let warm_days = fed.cmd_warmup_table("orders", None, Some(30)).await.unwrap();
    assert!(!extract_rows(warm_days).is_empty());

    // Downgrading `dim_region` to `l1_only` automatically evicts its L2 segments
    mgr.execute(
        "dw",
        6,
        "ALTER DATABASE dw ALTER TABLE dim_region SET (cache_mode = 'l1_only')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert!(fed.l2_cache().list_partitions(Some("dim_region")).is_empty());

    fed.reload_catalog_from_disk().unwrap();

    let evict_all = extract_rows(
        mgr.execute("dw", 6, "EVICT CACHE", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(evict_all[0][0], SqlValue::Text("ALL".into()));
    assert!(fed.l2_cache().list_partitions(None).is_empty());

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_review_regressions_chinese_like_l2_cls_failclosed_rls_orphan_and_ddl_guards() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let admin = SessionAuthContext::new("admin");
    let analyst = SessionAuthContext::new("analyst");

    let upstream = FakeDorisUpstream::new();
    let mut partitions = BTreeMap::new();
    partitions.insert(
        "p202612".into(),
        DorisPartitionMeta {
            partition_name: "p202612".into(),
            range_lo: Some("2026-12-01".into()),
            range_hi: Some("2027-01-01".into()),
            visible_version: 1,
            visible_version_time: "2026-12-20 00:00:00".into(),
            row_count: 3,
            data_size_bytes: 2048,
        },
    );
    // Empty future dynamic partition should be skipped by unqualified WARMUP
    partitions.insert(
        "p202701".into(),
        DorisPartitionMeta {
            partition_name: "p202701".into(),
            range_lo: Some("2027-01-01".into()),
            range_hi: Some("2027-02-01".into()),
            visible_version: 1,
            visible_version_time: "2026-12-20 00:00:00".into(),
            row_count: 0,
            data_size_bytes: 0,
        },
    );
    let mut rows_by_partition = BTreeMap::new();
    rows_by_partition.insert(
        "p202612".into(),
        vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Text("2026-12-10".into()),
                SqlValue::Text("上海市浦东新区".into()),
                SqlValue::Text("13800138001".into()),
                SqlValue::Text("EAST".into()),
            ],
            vec![
                SqlValue::Integer(2),
                SqlValue::Text("2026-12-12".into()),
                SqlValue::Text("北京市海淀区".into()),
                SqlValue::Text("13900139002".into()),
                SqlValue::Text("NORTH".into()),
            ],
            vec![
                SqlValue::Integer(3),
                SqlValue::Text("2026-12-15".into()),
                SqlValue::Text("江苏省南京市".into()),
                SqlValue::Text("13700137003".into()),
                SqlValue::Text("EAST".into()),
            ],
        ],
    );
    let mut cn_tbl = FakeTable {
        schema: DorisTableSchema {
            src_db: "dw_ads".into(),
            src_table: "ads_cn_sales".into(),
            columns: vec![
                col("id", "bigint"),
                col("dt", "date"),
                col("city", "varchar"),
                col("phone", "varchar"),
                col("region", "varchar"),
            ],
            partition_key: Some("dt".into()),
            table_model: Some("DUPLICATE".into()),
        },
        partitions,
        rows_by_partition,
    };
    upstream.set_table(cn_tbl.clone());

    let db_opts = FederatedDbOptions {
        upstream: "mock_doris".into(),
        ..Default::default()
    };
    mgr.create_federated_database_with_upstream("dw", false, db_opts, upstream.clone())
        .await
        .unwrap();
    let fed = mgr.get_federated_db("dw").unwrap();

    mgr.execute_for_user(
        "dw",
        1,
        &admin,
        "ALTER DATABASE dw ADD TABLE cn_sales FROM dw_ads.ads_cn_sales",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 1. Unqualified WARMUP skips empty future dynamic partition p202701 and loads p202612
    let warm = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "WARMUP TABLE cn_sales",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(warm.len(), 1, "empty future partition should be skipped: {warm:?}");
    assert_eq!(warm[0][0], SqlValue::Text("cn_sales".into()));
    assert_eq!(warm[0][1], SqlValue::Text("p202612".into()));
    assert_eq!(warm[0][2], SqlValue::Text("LOADED".into()));

    // 2. Chinese `LIKE '%上海%'` executes 100% locally on L2 Parquet (0 upstream calls!)
    let calls_before = upstream.query_count();
    let cn_rows = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "SELECT id, city FROM cn_sales WHERE dt >= '2026-12-01' AND dt < '2027-01-01' AND city LIKE '%上海%'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cn_rows.len(), 1);
    assert_eq!(cn_rows[0][0], SqlValue::Integer(1));
    assert_eq!(
        upstream.query_count(),
        calls_before,
        "Chinese LIKE must hit 100% L2 DataFusion without falling back to Doris"
    );
    assert!(fed.metrics().l2_local_hits >= 1);

    // 3. View/EXPLAIN/read-only bypass attacks are all blocked
    for bad_ddl in [
        "CREATE /* VIEW */ TABLE hack(id INT)",
        "CREATE TEMP TABLE hack(id INT)",
        "CREATE TEMP VIEW v_tmp AS SELECT * FROM cn_sales",
        "CREATE VIEW _rustsql_fed_tables AS SELECT 1",
        "EXPLAIN INSERT INTO cn_sales VALUES (9, '2026-12-20', 'x', 'y', 'z')",
    ] {
        assert!(
            mgr.execute_for_user("dw", 1, &admin, bad_ddl, QueryParams::None, EngineHint::Auto)
                .await
                .is_err(),
            "bypass DDL must be rejected: {bad_ddl}"
        );
    }

    // 4. Single-identifier EVICT CACHE <table_name> works against current_db
    let ev = extract_rows(
        mgr.execute_for_user(
            "dw",
            1,
            &admin,
            "EVICT CACHE cn_sales",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(ev[0][0], SqlValue::Text("cn_sales".into()));
    assert!(fed.l2_cache().list_partitions(Some("cn_sales")).is_empty());

    // 5. CLS Fail-Closed + RLS orphan column detection when upstream drops governed columns
    for ddl in [
        "GRANT SELECT ON dw.cn_sales TO analyst",
        "CREATE ROW POLICY p_east ON dw.cn_sales FOR USER analyst USING (region = 'EAST')",
        "CREATE COLUMN POLICY mask_phone ON dw.cn_sales.phone FOR USER analyst MASK PHONE",
    ] {
        mgr.execute_for_user("dw", 1, &admin, ddl, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }
    // Works cleanly before schema drift
    let ok_rows = extract_rows(
        mgr.execute_for_user(
            "dw",
            2,
            &analyst,
            "SELECT id, phone FROM cn_sales ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(ok_rows.len(), 2);
    assert_eq!(ok_rows[0][1], SqlValue::Text("138****8001".into()));

    // Upstream drops both `phone` (CLS) and `region` (RLS)!
    cn_tbl.schema.columns = vec![col("id", "bigint"), col("dt", "date"), col("city", "varchar")];
    upstream.set_table(cn_tbl);
    mgr.execute_for_user(
        "dw",
        1,
        &admin,
        "REFRESH DORIS SCHEMA cn_sales",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // CLS Fail-Closed: querying even surviving columns (`id, city`) fails closed while stale CLS policy exists
    let fail_closed = mgr
        .execute_for_user(
            "dw",
            2,
            &analyst,
            "SELECT id, city FROM cn_sales",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await;
    assert!(
        fail_closed.is_err(),
        "stale CLS policy referencing dropped column must fail closed"
    );

    // Orphan policy audit detects BOTH the broken COLUMN_POLICY (`phone`) AND ROW_POLICY (`region`)!
    let orphans = mgr.find_orphan_security_policies();
    assert!(
        orphans
            .iter()
            .any(|o| o.object_kind == "COLUMN_POLICY" && o.column_name == "phone"),
        "expected orphan COLUMN_POLICY for phone: {orphans:?}"
    );
    assert!(
        orphans
            .iter()
            .any(|o| o.object_kind == "ROW_POLICY" && o.column_name.contains("region")),
        "expected orphan ROW_POLICY for dropped column region: {orphans:?}"
    );

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_l2_supports_qualified_names_doris_functions_distinct_group_concat_and_decimal128() {
    let dir = tempdir().unwrap();
    let mgr = test_manager_with_users(dir.path());
    let admin = SessionAuthContext::new("admin");

    let upstream = FakeDorisUpstream::new();
    let mut partitions = BTreeMap::new();
    partitions.insert(
        "dim_org_department".into(),
        DorisPartitionMeta {
            partition_name: "dim_org_department".into(),
            range_lo: None,
            range_hi: None,
            visible_version: 2,
            visible_version_time: "2026-12-25 00:00:00".into(),
            row_count: 4,
            data_size_bytes: 2048,
        },
    );
    let mut tbl = FakeTable {
        schema: DorisTableSchema {
            src_db: "xjdw_dim".into(),
            src_table: "dim_org_department".into(),
            columns: vec![
                col("org_id", "bigint"),
                col("source_code", "tinyint"),
                col("system_id", "tinyint"),
                col("org_name", "varchar(200)"),
                col("onboard_date", "datev2"),
                col("update_time", "datetimev2(0)"),
                DorisColumnMeta {
                    name: "ratio".into(),
                    doris_data_type: "decimalv3".into(),
                    doris_column_type: "decimalv3(11,2)".into(),
                    nullable: true,
                    is_key: false,
                    comment: String::new(),
                    column_default: None,
                },
            ],
            partition_key: None,
            table_model: Some("UNIQUE".into()),
        },
        partitions,
        rows_by_partition: BTreeMap::from([(
            "dim_org_department".into(),
            vec![
                vec![
                    SqlValue::Integer(10),
                    SqlValue::Integer(1),
                    SqlValue::Integer(10),
                    SqlValue::Text("方案服务中心".into()),
                    SqlValue::Text("2021-12-14".into()),
                    SqlValue::Text("2026-12-25 10:20:30".into()),
                    SqlValue::Text("12.50".into()),
                ],
                vec![
                    SqlValue::Integer(20),
                    SqlValue::Integer(1),
                    SqlValue::Integer(10),
                    SqlValue::Text("会员创新中心".into()),
                    SqlValue::Text("2022-01-31".into()),
                    SqlValue::Text("2026-12-25 14:00:00".into()),
                    SqlValue::Text("0.00".into()),
                ],
                vec![
                    SqlValue::Integer(30),
                    SqlValue::Integer(2),
                    SqlValue::Integer(11),
                    SqlValue::Text("专题1部2组".into()),
                    SqlValue::Text("2023-05-15".into()),
                    SqlValue::Text("2026-12-26 08:30:00".into()),
                    SqlValue::Text("99.95".into()),
                ],
                vec![
                    SqlValue::Integer(40),
                    SqlValue::Integer(2),
                    SqlValue::Integer(11),
                    SqlValue::Text("专题1部3组".into()),
                    SqlValue::Text("2023-05-20".into()),
                    SqlValue::Text("2026-12-26 09:00:00".into()),
                    SqlValue::Null,
                ],
            ],
        )]),
    };
    upstream.set_table(tbl.clone());

    let db_opts = FederatedDbOptions {
        upstream: "doris_ro".into(),
        ..Default::default()
    };
    mgr.create_federated_database_with_upstream("shenta", false, db_opts, upstream.clone())
        .await
        .unwrap();

    for ddl in [
        "ALTER DATABASE shenta ADD TABLE dim_org_department FROM xjdw_dim.dim_org_department WITH (cache_mode = 'l2_full')",
        "WARMUP TABLE shenta.dim_org_department",
    ] {
        mgr.execute_for_user("shenta", 1, &admin, ddl, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    let fed = mgr.get_federated_db("shenta").unwrap();
    let calls_before = upstream.query_count();

    // 1. 2-part & 3-part Doris schema prefixes hit L2 locally (ZERO upstream Doris calls!)
    for sql in [
        "SELECT COUNT(*) FROM xjdw_dim.dim_org_department",
        "SELECT COUNT(*) FROM `xjdw_dim`.`dim_org_department`",
        "SELECT COUNT(*) FROM internal.xjdw_dim.dim_org_department",
        "SELECT COUNT(*) FROM shenta.dim_org_department",
    ] {
        let rows = extract_rows(
            mgr.execute_for_user("shenta", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap(),
        );
        assert_eq!(rows[0][0], SqlValue::Integer(4), "sql={sql}");
    }

    // 2. GROUP_CONCAT(DISTINCT expr, '、') deduplicates properly AND GROUP_CONCAT(..., ORDER BY ...) runs locally
    let gc_distinct = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT source_code, GROUP_CONCAT(DISTINCT CAST(system_id AS CHAR), '、') AS sids \
             FROM xjdw_dim.dim_org_department GROUP BY source_code ORDER BY source_code",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(gc_distinct[0][1], SqlValue::Text("10".into()));
    assert_eq!(gc_distinct[1][1], SqlValue::Text("11".into()));

    let gc_ordered = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT source_code, GROUP_CONCAT(CAST(org_id AS CHAR), ';' ORDER BY org_id DESC) AS ids \
             FROM dim_org_department GROUP BY source_code ORDER BY source_code",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(gc_ordered[0][1], SqlValue::Text("20;10".into()));
    assert_eq!(gc_ordered[1][1], SqlValue::Text("40;30".into()));

    // 3. DATE_ADD / DATE_SUB / SUBDATE preserve DATE format, DATE_FORMAT, DATE_TRUNC(col, 'month'),
    //    CONCAT(NULL), LENGTH(UTF-8 bytes) vs CHAR_LENGTH, float div / div-by-zero / DIV, IF, REGEXP, MAX_BY, Decimal128
    let fn_rows = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT \
                DATE_ADD(onboard_date, INTERVAL 7 DAY), \
                DATE_SUB(onboard_date, INTERVAL 1 MONTH), \
                SUBDATE(onboard_date, 30), \
                DATE_FORMAT(update_time, '%Y-%m-%d %H:%i:%s'), \
                DATE_TRUNC(onboard_date, 'month'), \
                CONCAT('a', NULL), \
                LENGTH(org_name), \
                CHAR_LENGTH(org_name), \
                1 / 2, \
                1 / 0, \
                25 DIV 12, \
                IF(org_id = 10, 'yes', 'no'), \
                LOCATE('中心', org_name), \
                ratio, \
                CAST(org_id AS DECIMAL(10, 2)), \
                CAST(org_id AS SIGNED) \
             FROM xjdw_dim.dim_org_department WHERE org_id = 10",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(fn_rows[0][0], SqlValue::Text("2021-12-21".into()));
    assert_eq!(fn_rows[0][1], SqlValue::Text("2021-11-14".into()));
    assert_eq!(fn_rows[0][2], SqlValue::Text("2021-11-14".into()));
    assert_eq!(fn_rows[0][3], SqlValue::Text("2026-12-25 10:20:30".into()));
    assert_eq!(fn_rows[0][4], SqlValue::Text("2021-12-01".into()));
    assert_eq!(fn_rows[0][5], SqlValue::Null);
    assert_eq!(fn_rows[0][6], SqlValue::Integer(18)); // 6 Chinese chars = 18 UTF-8 bytes
    assert_eq!(fn_rows[0][7], SqlValue::Integer(6));
    assert_eq!(fn_rows[0][8], SqlValue::Real(0.5));
    assert_eq!(fn_rows[0][9], SqlValue::Null);
    assert_eq!(fn_rows[0][10], SqlValue::Integer(2));
    assert_eq!(fn_rows[0][11], SqlValue::Text("yes".into()));
    assert_eq!(fn_rows[0][12], SqlValue::Integer(5));
    assert_eq!(fn_rows[0][13], SqlValue::Text("12.50".into()));
    assert_eq!(fn_rows[0][14], SqlValue::Text("10.00".into()));
    assert_eq!(fn_rows[0][15], SqlValue::Integer(10));

    // 4. GROUP BY GROUPING SETS + MAX_BY + COUNT(DISTINCT IF(...)) + REGEXP run 100% on L2!
    let gs_rows = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT source_code, COUNT(*) AS cnt, MAX_BY(org_name, org_id) AS top_name, \
                    COUNT(DISTINCT IF(org_name REGEXP '中心|专题', org_id, NULL)) AS matched \
             FROM xjdw_dim.dim_org_department \
             GROUP BY GROUPING SETS ((source_code), ()) \
             ORDER BY source_code",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(gs_rows.len(), 3);
    assert_eq!(gs_rows[0][0], SqlValue::Null);
    assert_eq!(gs_rows[0][1], SqlValue::Integer(4));
    assert_eq!(gs_rows[0][2], SqlValue::Text("专题1部3组".into()));
    assert_eq!(gs_rows[0][3], SqlValue::Integer(4));

    // 5. SQL column casing preserved (`SELECT ORG_ID, Org_Name`)
    let case_res = mgr
        .execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT ORG_ID, Org_Name FROM dim_org_department ORDER BY org_id LIMIT 1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap();
    if let QueryResult::Rows { columns, .. } = case_res {
        assert_eq!(columns[0].name, "ORG_ID");
        assert_eq!(columns[1].name, "Org_Name");
    } else {
        panic!("expected Rows");
    }

    // 5b. WHERE `col REGEXP '...'` (SQLiteDialect BinaryOperator::Regexp) & unnamed `CAST + ORDER BY`
    let re_rows = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT COUNT(*) FROM dim_org_department WHERE org_name REGEXP '中心|专题'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(re_rows[0][0], SqlValue::Integer(4));

    let cast_ord_rows = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT CAST(org_id AS DECIMAL(10, 2)), CAST(org_id AS SIGNED) \
             FROM dim_org_department ORDER BY org_id LIMIT 2",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cast_ord_rows.len(), 2);
    assert_eq!(cast_ord_rows[0][0], SqlValue::Text("10.00".into()));
    assert_eq!(cast_ord_rows[0][1], SqlValue::Integer(10));

    // Verify ZERO upstream Doris calls across ALL of the above L2 queries!
    assert_eq!(
        upstream.query_count(),
        calls_before,
        "all L2 queries must execute locally on Parquet with zero Doris fallbacks"
    );
    assert!(fed.metrics().l2_local_hits >= 6);

    // 6. Upgrade-safe Parquet schema compatibility check: changing decimal column precision triggers reconcile eviction
    tbl.schema.columns[6].doris_column_type = "decimalv3(18,4)".into();
    upstream.set_table(tbl);
    mgr.execute_for_user(
        "shenta",
        1,
        &admin,
        "REFRESH DORIS SCHEMA shenta dim_org_department",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let snap = fed.catalog_snapshot();
    let candidates = fed.l2_cache().reconcile_with_catalog(&snap).unwrap();
    assert!(
        candidates.iter().any(|(t, _)| t == "dim_org_department")
            || fed.l2_cache().list_partitions(Some("dim_org_department")).is_empty(),
        "incompatible Parquet decimal schema must be retired on reconcile"
    );

    // 7. Unknown column triggers scoped reactive schema sync ONLY for referenced table, then 30s debounce
    let unrelated = FakeTable {
        schema: DorisTableSchema {
            src_db: "xjdw_dim".into(),
            src_table: "dim_unrelated".into(),
            columns: vec![DorisColumnMeta {
                name: "id".into(),
                doris_data_type: "bigint".into(),
                doris_column_type: "bigint".into(),
                nullable: false,
                is_key: true,
                comment: String::new(),
                column_default: None,
            }],
            partition_key: None,
            table_model: Some("DUPLICATE".into()),
        },
        partitions: BTreeMap::from([(
            "dim_unrelated".into(),
            DorisPartitionMeta {
                partition_name: "dim_unrelated".into(),
                range_lo: None,
                range_hi: None,
                visible_version: 2,
                visible_version_time: "2026-12-26 00:00:00".into(),
                row_count: 1,
                data_size_bytes: 64,
            },
        )]),
        rows_by_partition: BTreeMap::from([("dim_unrelated".into(), vec![vec![SqlValue::Integer(1)]])]),
    };
    upstream.set_table(unrelated);
    mgr.execute_for_user(
        "shenta",
        1,
        &admin,
        "ALTER DATABASE shenta ADD TABLE dim_unrelated FROM xjdw_dim.dim_unrelated WITH (cache_mode = 'l1_only')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    let fetches_before = upstream.schema_fetch_batches().len();
    let err1 = mgr
        .execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT no_such_col_alpha FROM dim_org_department LIMIT 1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await;
    assert!(err1.is_err());
    let fetches_after_1 = upstream.schema_fetch_batches();
    assert_eq!(
        fetches_after_1.len(),
        fetches_before + 1,
        "first Unknown column must trigger exactly one scoped schema sync"
    );
    assert_eq!(
        fetches_after_1.last().unwrap(),
        &vec![("xjdw_dim".to_string(), "dim_org_department".to_string())],
        "reactive schema sync must scope strictly to referenced table, never unrelated tables"
    );

    let err2 = mgr
        .execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT no_such_col_beta FROM dim_org_department LIMIT 1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await;
    assert!(err2.is_err());
    assert_eq!(
        upstream.schema_fetch_batches().len(),
        fetches_before + 1,
        "second Unknown column within 30s must be debounced without hitting upstream schema API"
    );

    // 8. Pure constant expression executes locally without upstream calls
    let const_rows = extract_rows(
        mgr.execute_for_user(
            "shenta",
            1,
            &admin,
            "SELECT 1 + 2, CONCAT('a', NULL), LENGTH('中文')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(const_rows[0][0], SqlValue::Integer(3));
    assert_eq!(const_rows[0][1], SqlValue::Null);
    assert_eq!(const_rows[0][2], SqlValue::Integer(6));

    mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_create_federated_db_starts_background_tasks_and_loads_l2() {
    use crate::federated::{FederatedCacheMode, FederatedTableOptions};
    use rustsql_common::{ClusterRole, UpstreamConfig};

    // 1. Standalone/data node: dynamically created DORIS_CACHE DB must start background tasks
    //    (regression test: pre-resolved upstream previously routed into spawn_background=false).
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.upstreams.push(UpstreamConfig {
        name: "doris_prod_ro".to_string(),
        host: "127.0.0.1".to_string(),
        port: 19030,
        username: "ro_user".to_string(),
        password: "ro_password".to_string(),
        connect_timeout_ms: 1000,
        query_timeout_ms: 5000,
        max_pool_size: 4,
        ..Default::default()
    });
    let mgr = DatabaseManager::open(cfg).unwrap();
    let db_opts = FederatedDbOptions {
        upstream: "doris_prod_ro".into(),
        version_poll_secs: 3600,
        schema_sync_secs: 3600,
        ..Default::default()
    };
    mgr.create_federated_database("dyn_shenta", false, db_opts.clone())
        .await
        .unwrap();
    let fed = mgr.get_federated_db("dyn_shenta").unwrap();
    assert!(
        fed.has_background_tasks(),
        "dynamically created DORIS_CACHE database must start CacheLoader/VersionWatcher/SchemaWatcher/CacheGC"
    );
    mgr.shutdown().await;

    // 2. Voter node must NOT start background tasks on dynamically created DORIS_CACHE DB.
    let voter_dir = tempdir().unwrap();
    let mut voter_cfg = Config::default();
    voter_cfg.server.data_dir = voter_dir.path().to_path_buf();
    voter_cfg.cluster.enabled = true;
    voter_cfg.cluster.role = ClusterRole::Voter;
    let voter_mgr = DatabaseManager::open(voter_cfg).unwrap();
    voter_mgr
        .create_federated_database("dyn_voter_fed", false, db_opts)
        .await
        .unwrap();
    let voter_fed = voter_mgr.get_federated_db("dyn_voter_fed").unwrap();
    assert!(
        !voter_fed.has_background_tasks(),
        "voter node must not spawn federated background workers"
    );
    voter_mgr.shutdown().await;

    // 3. End-to-end automatic background L2 admission WITHOUT explicit WARMUP:
    //    first query passes through to upstream and enqueues async L2 load;
    //    subsequent brand-new SQL shape executes locally on Parquet L2 with 0 upstream calls.
    let l2_dir = tempdir().unwrap();
    let mut l2_cfg = Config::default();
    l2_cfg.server.data_dir = l2_dir.path().to_path_buf();
    let upstream = FakeDorisUpstream::new();
    upstream.set_table(FakeTable {
        schema: DorisTableSchema {
            src_db: "xjdw_dim".into(),
            src_table: "dim_bu".into(),
            columns: vec![col("id", "BIGINT"), col("biz_code", "VARCHAR(32)")],
            partition_key: None,
            table_model: Some("UNIQUE".into()),
        },
        partitions: BTreeMap::from([(
            "dim_bu".into(),
            DorisPartitionMeta {
                partition_name: "dim_bu".into(),
                range_lo: None,
                range_hi: None,
                visible_version: 2,
                visible_version_time: "2026-12-27 00:00:00".into(),
                row_count: 2,
                data_size_bytes: 1024,
            },
        )]),
        rows_by_partition: BTreeMap::from([(
            "dim_bu".into(),
            vec![
                vec![SqlValue::Integer(1), SqlValue::Text("xjjk".into())],
                vec![SqlValue::Integer(2), SqlValue::Text("mta".into())],
            ],
        )]),
    });

    let db_path = l2_dir.path().join("auto_l2");
    std::fs::create_dir_all(&db_path).unwrap();
    {
        let main_db = db_path.join("main.db");
        let conn = crate::sqlite_util::open_sqlite_conn(&main_db, &l2_cfg.sqlite, false).unwrap();
        crate::federated::init_federated_meta_schema(&conn).unwrap();
        crate::federated::catalog::save_db_options(
            &conn,
            &FederatedDbOptions {
                upstream: "doris_ro".into(),
                version_poll_secs: 3600,
                schema_sync_secs: 3600,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let db = crate::manager::Database::open_with_shared_resources_and_upstream(
        "auto_l2".into(),
        db_path,
        &l2_cfg,
        crate::columnar::segment::SegmentCacheBudget::new(32),
        crate::olap::OlapEngine::build_memory_pool(128),
        Some(Arc::clone(&upstream) as Arc<dyn DorisUpstream>),
        true,
    )
    .unwrap();
    let auto_fed = db.federated.as_ref().expect("federated db");
    assert!(auto_fed.has_background_tasks());

    auto_fed
        .add_table(
            "dim_bu".into(),
            "xjdw_dim".into(),
            "dim_bu".into(),
            FederatedTableOptions {
                cache_mode: FederatedCacheMode::L2Full,
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();

    // First query: cold miss -> passthrough + automatic background L2 enqueue (no WARMUP!)
    let cold = extract_rows(
        auto_fed
            .execute_query("SELECT COUNT(*) FROM dim_bu", &QueryParams::None)
            .await
            .unwrap(),
    );
    assert_eq!(cold[0][0], SqlValue::Integer(2));
    assert_eq!(auto_fed.metrics().upstream_passthroughs, 1);

    // Wait up to 3s for background CacheLoader worker to persist L2 Parquet
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while auto_fed.metrics().bg_loads_succeeded == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        auto_fed.metrics().bg_loads_succeeded,
        1,
        "background CacheLoader must automatically load l2_full partition after first query"
    );
    assert_eq!(auto_fed.l2_cache().stats(1).fresh_partitions, 1);

    // Brand-new SQL shape bypasses L1 and must hit L2 locally with ZERO upstream calls
    let calls_before = upstream.query_count();
    let warm_l2 = extract_rows(
        auto_fed
            .execute_query("SELECT biz_code FROM dim_bu ORDER BY id", &QueryParams::None)
            .await
            .unwrap(),
    );
    assert_eq!(
        warm_l2,
        vec![
            vec![SqlValue::Text("xjjk".into())],
            vec![SqlValue::Text("mta".into())],
        ]
    );
    assert_eq!(upstream.query_count(), calls_before);
    assert_eq!(auto_fed.metrics().l2_local_hits, 1);

    db.shutdown().await;
}
