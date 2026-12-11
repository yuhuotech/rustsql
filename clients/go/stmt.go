package rustsql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"
)

type tx struct {
	conn *Conn
	done bool
}

func (t *tx) Commit() error {
	if t.done {
		return sql.ErrTxDone
	}
	t.conn.readOnlyTx = false
	_, err := t.conn.execInternal(context.Background(), "COMMIT", nil)
	t.done = true
	t.conn.inTx = false
	t.conn.explicitTx = false
	t.conn.savepoints = nil
	if err != nil {
		t.conn.bad = true
	}
	return err
}

func (t *tx) Rollback() error {
	if t.done {
		return sql.ErrTxDone
	}
	t.conn.readOnlyTx = false
	_, err := t.conn.execInternal(context.Background(), "ROLLBACK", nil)
	t.done = true
	t.conn.inTx = false
	t.conn.explicitTx = false
	t.conn.savepoints = nil
	if err != nil {
		if isNoActiveTxError(err) {
			return nil
		}
		t.conn.bad = true
	}
	return err
}

type stmt struct {
	conn     *Conn
	id       uint32
	numInput int
	query    string
	closed   bool
}

func (s *stmt) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.conn.closed || s.conn.bad {
		return nil
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], s.id)
	_ = s.conn.raw.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := s.conn.writeFrame(msgCloseStmt, 0, p[:])
	_ = s.conn.raw.SetWriteDeadline(time.Time{})
	return err
}

func (s *stmt) NumInput() int { return s.numInput }

func (s *stmt) CheckNamedValue(nv *driver.NamedValue) error {
	return checkNamedValue(nv)
}

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), toNamedValues(args))
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), toNamedValues(args))
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	res, err := s.execute(ctx, args)
	if err != nil {
		return nil, err
	}
	return &execResult{affected: res.rowsAffected, lastID: res.lastInsertID}, nil
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	res, err := s.execute(ctx, args)
	if err != nil {
		return nil, err
	}
	return &rowsResult{columns: res.columns, declTypes: res.declTypes, rows: res.rows}, nil
}

func (s *stmt) execute(ctx context.Context, args []driver.NamedValue) (*rawResult, error) {
	if s.closed {
		return nil, errors.New("rustsql: statement is closed")
	}
	if s.conn.closed || s.conn.bad {
		return nil, driver.ErrBadConn
	}
	if s.conn.readOnlyTx && !isReadOnlyTxSQL(s.query) {
		return nil, errors.New("rustsql: cannot execute write statement inside read-only transaction")
	}
	var payload []byte
	payload = binary.BigEndian.AppendUint32(payload, s.id)
	payload = append(payload, s.conn.engineHint)
	var err error
	payload, err = appendParams(payload, args)
	if err != nil {
		return nil, err
	}
	var res *rawResult
	err = s.conn.withContext(ctx, func() error {
		if err := s.conn.writeFrame(msgExecute, 0, payload); err != nil {
			return err
		}
		r, err := s.conn.readResult()
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.conn.lastEngine = res.engine
	s.conn.lastElapsedUs = res.elapsedUs
	s.conn.updateTxState(s.query)
	return res, nil
}

type execResult struct {
	affected int64
	lastID   int64
}

func (r *execResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r *execResult) RowsAffected() (int64, error) { return r.affected, nil }

type rowsResult struct {
	columns   []string
	declTypes []string
	rows      [][]driver.Value
	idx       int
}

func (r *rowsResult) Columns() []string { return r.columns }
func (r *rowsResult) Close() error {
	r.rows = nil
	r.idx = 0
	return nil
}

func (r *rowsResult) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// ColumnTypeDatabaseTypeName implements driver.RowsColumnTypeDatabaseTypeName.
func (r *rowsResult) ColumnTypeDatabaseTypeName(index int) string {
	if index < 0 {
		return ""
	}
	if index < len(r.declTypes) && r.declTypes[index] != "" {
		return strings.ToUpper(r.declTypes[index])
	}
	for _, row := range r.rows {
		if index < len(row) && row[index] != nil {
			switch row[index].(type) {
			case int64:
				return "INTEGER"
			case float64:
				return "REAL"
			case string:
				return "TEXT"
			case []byte:
				return "BLOB"
			}
		}
	}
	return ""
}

// ColumnTypeScanType implements driver.RowsColumnTypeScanType.
func (r *rowsResult) ColumnTypeScanType(index int) reflect.Type {
	dt := r.ColumnTypeDatabaseTypeName(index)
	switch {
	case strings.Contains(dt, "INT") || strings.Contains(dt, "BOOL"):
		return reflect.TypeOf(int64(0))
	case strings.Contains(dt, "REAL") || strings.Contains(dt, "FLOA") || strings.Contains(dt, "DOUB") || strings.Contains(dt, "DEC") || strings.Contains(dt, "NUM"):
		return reflect.TypeOf(float64(0))
	case strings.Contains(dt, "CHAR") || strings.Contains(dt, "CLOB") || strings.Contains(dt, "TEXT") || strings.Contains(dt, "DATE") || strings.Contains(dt, "TIME"):
		return reflect.TypeOf("")
	case strings.Contains(dt, "BLOB") || strings.Contains(dt, "BIN") || strings.Contains(dt, "BYTE"):
		return reflect.TypeOf([]byte(nil))
	default:
		return reflect.TypeOf(new(any)).Elem()
	}
}

// ColumnTypeNullable implements driver.RowsColumnTypeNullable.
func (r *rowsResult) ColumnTypeNullable(index int) (nullable, ok bool) {
	return false, false
}
