package rustsql

import "testing"

func TestSplitSQLStatementsStrictTriggerAndComments(t *testing.T) {
	// Identifier collisions with CREATE / TRIGGER / BEGIN must NOT enter trigger mode.
	stmts := splitSQLStatements("SELECT create_col, trigger, begin FROM t; DROP TABLE t")
	if len(stmts) != 2 {
		t.Fatalf("expected 2 statements for identifier collision, got %d: %#v", len(stmts), stmts)
	}
	stmts2 := splitSQLStatements("SELECT create, trigger, begin FROM t; DROP TABLE t")
	if len(stmts2) != 2 {
		t.Fatalf("expected 2 statements for SELECT create, trigger, begin; DROP TABLE, got %d: %#v", len(stmts2), stmts2)
	}

	// Real CREATE [TEMP] TRIGGER with nested CASE..END and internal semicolons must stay 1 statement.
	trig := `CREATE TEMP TRIGGER trg AFTER INSERT ON t BEGIN
		INSERT INTO log VALUES (CASE WHEN NEW.id > 0 THEN 1 ELSE 0 END);
		UPDATE stats SET n = n + 1;
	END; SELECT 1; -- trailing comment`
	stmts3 := splitSQLStatements(trig)
	if len(stmts3) != 2 {
		t.Fatalf("expected 2 statements (trigger + SELECT 1), got %d: %#v", len(stmts3), stmts3)
	}
}

func TestIsReadOnlyTxSQL(t *testing.T) {
	cases := []struct {
		sql  string
		want bool
	}{
		{"SELECT 1", true},
		{"SELECT 1; -- trailing comment", true},
		{"WITH c AS (SELECT 'abc' AS s) SELECT REPLACE(s, 'a', 'z') FROM c", true},
		{"WITH RECURSIVE c(n) AS MATERIALIZED (VALUES(1) UNION ALL SELECT n+1 FROM c WHERE n<3) SELECT * FROM c", true},
		{"WITH c AS (SELECT 1) DELETE FROM t", false},
		{"WITH c AS (SELECT 1) INSERT INTO t VALUES (1)", false},
		{"WITH c AS (SELECT 1) UPDATE t SET v = 1", false},
		{"WITH c AS (SELECT 1) REPLACE INTO t VALUES (1)", false},
		{"SELECT create, trigger, begin FROM t; DROP TABLE t", false},
		{"PRAGMA table_info(t)", true},
		{"PRAGMA foreign_keys", true},
		{"PRAGMA optimize", false},
		{"PRAGMA wal_checkpoint", false},
		{"PRAGMA wal_checkpoint(TRUNCATE)", false},
		{"PRAGMA user_version(42)", false},
		{"PRAGMA user_version = 42", false},
		{"PRAGMA shrink_memory", false},
	}
	for _, tc := range cases {
		if got := isReadOnlyTxSQL(tc.sql); got != tc.want {
			t.Errorf("isReadOnlyTxSQL(%q) = %v, want %v", tc.sql, got, tc.want)
		}
	}
}

func TestUpdateTxStateSavepointStack(t *testing.T) {
	c := &Conn{}
	c.updateTxState("SAVEPOINT sp1")
	c.updateTxState("SAVEPOINT sp2")
	if !c.inTx {
		t.Fatalf("expected inTx=true after SAVEPOINT")
	}
	c.updateTxState("RELEASE sp1")
	if c.inTx {
		t.Fatalf("FIX-09: RELEASE outer sp1 must pop nested sp2 and clear inTx")
	}

	// ROLLBACK TO outer discards inner savepoints while keeping outer active
	c.updateTxState("SAVEPOINT a")
	c.updateTxState("SAVEPOINT b")
	c.updateTxState("ROLLBACK TO SAVEPOINT a")
	if !c.inTx {
		t.Fatalf("ROLLBACK TO a must keep a active")
	}
	c.updateTxState("RELEASE a")
	if c.inTx {
		t.Fatalf("RELEASE a after ROLLBACK TO a must end implicit tx")
	}
}

