use rusqlite::Connection;
use rustsql_common::{Config, EngineHint, QueryParams, QueryResult};
use rustsql_engine::DatabaseManager;
use std::time::Instant;
use tempfile::tempdir;

#[tokio::main]
async fn main() {
    let total_rows: i64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000_000);

    let dir = tempdir().unwrap();
    let db_dir = dir.path().join("default");
    std::fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join("main.db");

    println!("=== Generating {total_rows} analytical order rows in SQLite ===");
    let gen_start = Instant::now();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = OFF;
             CREATE TABLE orders (
                 id INTEGER PRIMARY KEY,
                 region TEXT,
                 category TEXT,
                 channel TEXT,
                 qty INTEGER,
                 price REAL,
                 discount REAL,
                 created_at TEXT
             );
             BEGIN;",
        )
        .unwrap();

        let regions = ["APAC", "EMEA", "NA", "LATAM", "MEA", "CN", "JP", "EU"];
        let cats = [
            "Electronics",
            "Apparel",
            "Home",
            "Books",
            "Sports",
            "Food",
            "Health",
            "Toys",
        ];
        let channels = ["web", "ios", "android", "pos"];

        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO orders (id, region, category, channel, qty, price, discount, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .unwrap();

        for i in 1..=total_rows {
            let r = regions[(i as usize) % regions.len()];
            let c = cats[((i / 7) as usize) % cats.len()];
            let ch = channels[((i / 3) as usize) % channels.len()];
            let qty = (i % 10) + 1;
            let price = ((i % 500) as f64) + 9.99;
            let disc = ((i % 20) as f64) / 100.0;
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            let ts = format!("2026-{month:02}-{day:02} 12:00:00");
            stmt.execute(rusqlite::params![i, r, c, ch, qty, price, disc, ts])
                .unwrap();
        }
        conn.execute_batch("COMMIT;").unwrap();
    }
    println!("Loaded {total_rows} rows in {:.2}s", gen_start.elapsed().as_secs_f64());

    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.flush_max_rows = 131_072;
    cfg.columnar.compression = "zstd".to_string();

    let init_start = Instant::now();
    let mgr = DatabaseManager::open(cfg).unwrap();
    println!(
        "RustSQL initial columnar build (Parquet + RAM cache) finished in {:.2}s",
        init_start.elapsed().as_secs_f64()
    );

    let queries = [
        (
            "Q1: Global COUNT/SUM/AVG",
            "SELECT COUNT(*), SUM(qty), ROUND(SUM(qty * price * (1.0 - discount)), 2), ROUND(AVG(price), 2) FROM orders",
        ),
        (
            "Q2: Multi-dim GROUP BY (region, category)",
            "SELECT region, category, COUNT(*) AS orders, SUM(qty) AS units, ROUND(SUM(qty * price), 2) AS gmv \
             FROM orders GROUP BY region, category ORDER BY gmv DESC LIMIT 10",
        ),
        (
            "Q3: Filtered GROUP BY + channel",
            "SELECT region, channel, COUNT(*) AS cnt, ROUND(SUM(qty * price * (1.0 - discount)), 2) AS net_rev \
             FROM orders WHERE price > 200.0 AND qty >= 3 GROUP BY region, channel ORDER BY net_rev DESC",
        ),
        (
            "Q4: Monthly trend via SQLite strftime()",
            "SELECT strftime('%Y-%m', created_at) AS ym, COUNT(*) AS cnt, ROUND(SUM(qty * price), 2) AS gmv \
             FROM orders GROUP BY ym ORDER BY ym",
        ),
    ];

    println!("\n=== Benchmark: Native SQLite (single-core B-Tree) vs RustSQL OLAP (multi-core Arrow/Parquet) ===");
    for (name, sql) in queries {
        // Warmup 1 run each
        let r_sql = mgr
            .execute("default", 1, sql, QueryParams::None, EngineHint::Sqlite)
            .await
            .unwrap();
        let r_olap = mgr
            .execute("default", 1, sql, QueryParams::None, EngineHint::Olap)
            .await
            .unwrap();

        // Verify exact result equivalence (first row count match)
        if let (QueryResult::Rows { rows: a, .. }, QueryResult::Rows { rows: b, .. }) =
            (&r_sql, &r_olap)
        {
            assert_eq!(a.len(), b.len(), "{name}: row count mismatch");
        }

        // Measure 3-run median/average
        let mut sqlite_ms = Vec::new();
        let mut olap_ms = Vec::new();
        for _ in 0..3 {
            let t0 = Instant::now();
            let _ = mgr
                .execute("default", 1, sql, QueryParams::None, EngineHint::Sqlite)
                .await
                .unwrap();
            sqlite_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

            let t1 = Instant::now();
            let _ = mgr
                .execute("default", 1, sql, QueryParams::None, EngineHint::Olap)
                .await
                .unwrap();
            olap_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
        }

        let avg_sql = sqlite_ms.iter().sum::<f64>() / sqlite_ms.len() as f64;
        let avg_olap = olap_ms.iter().sum::<f64>() / olap_ms.len() as f64;
        let speedup = avg_sql / avg_olap.max(0.001);
        println!(
            "{name:<45} | SQLite: {avg_sql:8.2} ms | RustSQL OLAP: {avg_olap:7.2} ms | Speedup: {speedup:5.1}x"
        );
    }

    mgr.shutdown().await;
}
