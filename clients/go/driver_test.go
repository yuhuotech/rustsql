package rustsql_test

import (
	"database/sql"
	"os"
	"testing"

	_ "github.com/yuhuotech/rustsql/clients/go"
)

func TestRustSQLGoDriverEndToEnd(t *testing.T) {
	dsn := os.Getenv("RUSTSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("RUSTSQL_TEST_DSN not set")
	}

	db, err := sql.Open("rustsql", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS go_events (
		id INTEGER PRIMARY KEY,
		category TEXT,
		score REAL,
		payload BLOB
	)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO go_events (id, category, score, payload) VALUES (?, ?, ?, ?)`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	for i := 1; i <= 100; i++ {
		cat := "alpha"
		if i%2 == 0 {
			cat = "beta"
		}
		if _, err := stmt.Exec(i, cat, float64(i)*2.5, []byte{1, 2, byte(i % 255)}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	rows, err := db.Query(`/*+ ENGINE(OLAP) */ SELECT category, COUNT(*), ROUND(SUM(score), 1) FROM go_events GROUP BY category ORDER BY category`)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()

	type row struct {
		cat string
		cnt int64
		sum float64
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.cat, &r.cnt, &r.sum); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, r)
	}
	if len(got) != 2 || got[0].cat != "alpha" || got[0].cnt != 50 || got[1].cat != "beta" || got[1].cnt != 50 {
		t.Fatalf("unexpected OLAP aggregation result: %+v", got)
	}
}
