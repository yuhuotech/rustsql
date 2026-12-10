use super::RecordingSink;
use crate::{ReaderPool, RowChange, WriterHandle};
use parking_lot::Mutex;
use rustsql_common::{QueryParams, QueryResult, SqlValue, SqliteConfig};
use std::sync::Arc;
use tempfile::tempdir;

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
