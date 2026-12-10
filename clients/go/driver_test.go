package rustsql_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	rustsql "github.com/yuhuotech/rustsql/clients/go"
)

type typedNilValuer struct {
	v string
}

func (t *typedNilValuer) Value() (driver.Value, error) {
	return t.v, nil
}

func TestRustSQLGoDriverExhaustive(t *testing.T) {
	dsn := os.Getenv("RUSTSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("RUSTSQL_TEST_DSN not set")
	}

	ctx := context.Background()

	// 1. OpenConnector + sql.OpenDB (driver.DriverContext / driver.Connector)
	connector, err := rustsql.OpenConnector(dsn)
	if err != nil {
		t.Fatalf("OpenConnector: %v", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxOpenConns(4)

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext: %v", err)
	}

	// 2. DDL + BeginTx (Commit + Rollback) + PrepareContext + CheckNamedValue (wide numeric types)
	if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS go_events`); err != nil {
		t.Fatalf("drop table: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE go_events (
		id INTEGER PRIMARY KEY,
		category TEXT,
		score REAL,
		payload BLOB,
		note TEXT,
		created_at TEXT
	)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO go_events (id, category, score, payload, note, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatalf("PrepareContext: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	for i := 1; i <= 100; i++ {
		cat := "alpha"
		if i%2 == 0 {
			cat = "beta"
		}
		note := sql.NullString{String: "ok", Valid: i%5 != 0}
		// Mix uint16, float32, []byte, sql.NullString, time.Time to exercise NamedValueChecker
		if _, err := stmt.ExecContext(ctx, uint16(i), cat, float32(float64(i)*2.5), []byte{1, 2, byte(i % 255)}, note, now); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatalf("stmt.Close: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("tx.Commit: %v", err)
	}

	// Verify Rollback leaves data untouched
	tx2, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("BeginTx 2: %v", err)
	}
	if _, err := tx2.ExecContext(ctx, `INSERT INTO go_events (id, category, score) VALUES (9999, 'tmp', 0.0)`); err != nil {
		t.Fatalf("insert rollback row: %v", err)
	}
	if err := tx2.Rollback(); err != nil {
		t.Fatalf("tx2.Rollback: %v", err)
	}
	var count9999 int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM go_events WHERE id = 9999`).Scan(&count9999); err != nil {
		t.Fatalf("verify rollback: %v", err)
	}
	if count9999 != 0 {
		t.Fatalf("expected 0 rows after rollback, got %d", count9999)
	}

	// 3. Structured *rustsql.Error check on UNIQUE constraint violation
	_, err = db.ExecContext(ctx, `INSERT INTO go_events (id, category, score) VALUES (1, 'dup', 1.0)`)
	if err == nil {
		t.Fatalf("expected UNIQUE constraint error")
	}
	var rsErr *rustsql.Error
	if !errors.As(err, &rsErr) {
		t.Fatalf("expected *rustsql.Error, got %T (%v)", err, err)
	}
	if (rsErr.SQLiteCode & 0xFF) != 19 {
		t.Fatalf("expected SQLITE_CONSTRAINT (19), got sqlite=%d msg=%s", rsErr.SQLiteCode, rsErr.Message)
	}

	// 4. sql.Named parameters + RowsColumnTypeDatabaseTypeName / ScanType / Nullable
	rows, err := db.QueryContext(ctx, `SELECT id, category, score, payload FROM go_events WHERE id <= :max_id ORDER BY id`, sql.Named("max_id", int32(3)))
	if err != nil {
		t.Fatalf("named query: %v", err)
	}
	colTypes, err := rows.ColumnTypes()
	if err != nil {
		t.Fatalf("ColumnTypes: %v", err)
	}
	if len(colTypes) != 4 {
		t.Fatalf("expected 4 columns, got %d", len(colTypes))
	}
	if colTypes[0].DatabaseTypeName() != "INTEGER" || colTypes[0].ScanType() != reflect.TypeOf(int64(0)) {
		t.Fatalf("unexpected col[0] metadata: type=%s scan=%v", colTypes[0].DatabaseTypeName(), colTypes[0].ScanType())
	}
	if colTypes[1].DatabaseTypeName() != "TEXT" || colTypes[1].ScanType() != reflect.TypeOf("") {
		t.Fatalf("unexpected col[1] metadata: type=%s scan=%v", colTypes[1].DatabaseTypeName(), colTypes[1].ScanType())
	}
	if colTypes[2].DatabaseTypeName() != "REAL" || colTypes[2].ScanType() != reflect.TypeOf(float64(0)) {
		t.Fatalf("unexpected col[2] metadata: type=%s scan=%v", colTypes[2].DatabaseTypeName(), colTypes[2].ScanType())
	}
	if colTypes[3].DatabaseTypeName() != "BLOB" || colTypes[3].ScanType() != reflect.TypeOf([]byte(nil)) {
		t.Fatalf("unexpected col[3] metadata: type=%s scan=%v", colTypes[3].DatabaseTypeName(), colTypes[3].ScanType())
	}
	if nullable, ok := colTypes[0].Nullable(); ok || nullable {
		t.Fatalf("expected nullable=(false,false), got (%v,%v)", nullable, ok)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var cat string
		var score float64
		var blob []byte
		if err := rows.Scan(&id, &cat, &score, &blob); err != nil {
			t.Fatalf("scan named row: %v", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) != 3 || ids[0] != 1 || ids[2] != 3 {
		t.Fatalf("unexpected named query ids: %v", ids)
	}

	// 5. OLAP aggregation + sql.Conn.Raw() inspecting LastEngine, SessionID, Serialize, Backup
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	defer conn.Close()

	olapRows, err := conn.QueryContext(ctx, `/*+ ENGINE(OLAP) */ SELECT category, COUNT(*), ROUND(SUM(score), 1) FROM go_events GROUP BY category ORDER BY category`)
	if err != nil {
		t.Fatalf("olap query: %v", err)
	}
	type agg struct {
		cat string
		cnt int64
		sum float64
	}
	var got []agg
	for olapRows.Next() {
		var r agg
		if err := olapRows.Scan(&r.cat, &r.cnt, &r.sum); err != nil {
			t.Fatalf("scan olap: %v", err)
		}
		got = append(got, r)
	}
	olapRows.Close()
	if len(got) != 2 || got[0].cat != "alpha" || got[0].cnt != 50 || got[1].cat != "beta" || got[1].cnt != 50 {
		t.Fatalf("unexpected OLAP aggregation result: %+v", got)
	}

	backupPath := filepath.Join(t.TempDir(), "go_backup.db")
	err = conn.Raw(func(driverConn any) error {
		rc, ok := driverConn.(*rustsql.Conn)
		if !ok {
			t.Fatalf("expected *rustsql.Conn, got %T", driverConn)
		}
		if rc.SessionID() == 0 || rc.Database() != "default" {
			t.Fatalf("unexpected session metadata: id=%d db=%s", rc.SessionID(), rc.Database())
		}
		if rc.LastEngine() != "OLAP" {
			t.Fatalf("expected LastEngine=OLAP, got %s", rc.LastEngine())
		}
		rawBytes, err := rc.Serialize(ctx)
		if err != nil {
			return err
		}
		if !bytes.HasPrefix(rawBytes, []byte("SQLite format 3\x00")) {
			t.Fatalf("Serialize output missing SQLite header (len=%d)", len(rawBytes))
		}
		if err := rc.Backup(ctx, backupPath); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("conn.Raw: %v", err)
	}

	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup file: %v", err)
	}
	if !bytes.HasPrefix(backupBytes, []byte("SQLite format 3\x00")) {
		t.Fatalf("backup file missing SQLite header")
	}

	// 6. Expired context must fail fast
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := db.PingContext(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 7. Also verify standard sql.Open("rustsql", dsn) registration works seamlessly
	db2, err := sql.Open("rustsql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db2.Close()
	var total int
	if err := db2.QueryRowContext(ctx, `SELECT COUNT(*) FROM go_events`).Scan(&total); err != nil {
		t.Fatalf("db2 count: %v", err)
	}
	if total != 100 {
		t.Fatalf("expected 100 rows via sql.Open, got %d", total)
	}

	// 8. Regression checks: invalid TLS / timeout_ms fail fast; mixed positional+named rejected
	if _, err := rustsql.OpenConnector("rustsql://root:root@127.0.0.1:6330/default?tls=bogus"); err == nil {
		t.Fatalf("expected error for unknown tls mode")
	}
	if _, err := rustsql.OpenConnector("rustsql://root:root@127.0.0.1:6330/default?timeout_ms=0"); err == nil {
		t.Fatalf("expected error for non-positive timeout_ms")
	}
	if _, err := db2.QueryContext(ctx, `SELECT ?, :b`, 1, sql.Named("b", 2)); err == nil {
		t.Fatalf("expected error for mixed positional and named params")
	}

	// 9. Round 2 regressions (GO2-01..GO2-05)
	// GO2-01: typed-nil driver.Valuer pointer must bind SQL NULL instead of panicking
	var nilValuer *typedNilValuer
	var nilType string
	if err := db2.QueryRowContext(ctx, `SELECT typeof(?)`, nilValuer).Scan(&nilType); err != nil {
		t.Fatalf("GO2-01 typed-nil driver.Valuer failed: %v", err)
	}
	if nilType != "null" {
		t.Fatalf("GO2-01 expected typeof(typed-nil)='null', got %q", nilType)
	}

	// GO2-04: []byte(nil) -> SQL NULL, []byte{} -> empty BLOB
	var nilSliceType, emptySliceType string
	var emptySliceLen int
	if err := db2.QueryRowContext(ctx, `SELECT typeof(?), typeof(?), length(?)`, []byte(nil), []byte{}, []byte{}).
		Scan(&nilSliceType, &emptySliceType, &emptySliceLen); err != nil {
		t.Fatalf("GO2-04 []byte nil/empty check failed: %v", err)
	}
	if nilSliceType != "null" || emptySliceType != "blob" || emptySliceLen != 0 {
		t.Fatalf("GO2-04 unexpected types: nil=%q empty=%q len=%d", nilSliceType, emptySliceType, emptySliceLen)
	}

	// GO2-04: BeginTx(ReadOnly: true) must reject writes and allow reads
	roTx, err := db2.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("GO2-04 BeginTx(ReadOnly): %v", err)
	}
	var roCnt int
	if err := roTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM go_events`).Scan(&roCnt); err != nil {
		t.Fatalf("GO2-04 read in ReadOnly tx: %v", err)
	}
	if _, err := roTx.ExecContext(ctx, `INSERT INTO go_events (id, category, score) VALUES (8888, 'ro', 1.0)`); err == nil {
		t.Fatalf("GO2-04 expected write inside ReadOnly tx to fail")
	}
	if err := roTx.Rollback(); err != nil {
		t.Fatalf("GO2-04 roTx.Rollback: %v", err)
	}

	// GO2-05: port 0 rejected; WithTLSConfig clones external tls.Config
	if _, err := rustsql.OpenConnector("rustsql://root:root@127.0.0.1:0/default"); err == nil {
		t.Fatalf("GO2-05 expected error for port 0")
	}
	origTLS := &tls.Config{ServerName: "orig.example"}
	c1, err := rustsql.OpenConnector("rustsql://root:root@127.0.0.1:6330/default")
	if err != nil {
		t.Fatalf("OpenConnector: %v", err)
	}
	_ = c1.WithTLSConfig(origTLS)
	if origTLS.ServerName != "orig.example" {
		t.Fatalf("GO2-05 WithTLSConfig mutated caller tls.Config")
	}
}
