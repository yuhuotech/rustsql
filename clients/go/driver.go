package rustsql

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	protoVersion   uint16 = 1
	maxPayloadLen  uint32 = 64 * 1024 * 1024
	msgAuthHello   byte   = 0x01
	msgAuthChall   byte   = 0x02
	msgAuthResp    byte   = 0x03
	msgAuthOk      byte   = 0x04
	msgQuery       byte   = 0x10
	msgPrepare     byte   = 0x11
	msgPrepareOk   byte   = 0x12
	msgExecute     byte   = 0x13
	msgCloseStmt   byte   = 0x14
	msgResultHdr   byte   = 0x20
	msgRowChunk    byte   = 0x21
	msgResultEnd   byte   = 0x22
	msgError       byte   = 0x30
	msgPing        byte   = 0x40
	msgPong        byte   = 0x41
	msgUseDb       byte   = 0x42
)

func init() {
	sql.Register("rustsql", &Driver{})
}

// Driver implements database/sql/driver.Driver for `rustsql://user:pass@host:6330/db`.
type Driver struct{}

func (d *Driver) Open(dsn string) (driver.Conn, error) {
	return Connect(context.Background(), dsn)
}

type dsnConfig struct {
	addr       string
	user       string
	password   string
	database   string
	timeout    time.Duration
	engineHint byte
}

func parseDSN(raw string) (*dsnConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("rustsql: invalid DSN: %w", err)
	}
	if u.Scheme != "rustsql" {
		return nil, fmt.Errorf("rustsql: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("rustsql: missing host")
	}
	port := u.Port()
	if port == "" {
		port = "6330"
	}
	user := "root"
	password := ""
	if u.User != nil {
		if u.User.Username() != "" {
			user = u.User.Username()
		}
		if p, ok := u.User.Password(); ok {
			password = p
		}
	}
	db := strings.TrimPrefix(u.Path, "/")
	if idx := strings.IndexByte(db, '/'); idx >= 0 {
		db = db[:idx]
	}
	if db == "" {
		db = "default"
	}

	timeout := 10 * time.Second
	var hint byte = 0
	q := u.Query()
	if ms := q.Get("timeout_ms"); ms != "" {
		if v, err := strconv.Atoi(ms); err == nil && v > 0 {
			timeout = time.Duration(v) * time.Millisecond
		}
	}
	switch strings.ToLower(q.Get("engine")) {
	case "olap":
		hint = 1
	case "sqlite":
		hint = 2
	}

	return &dsnConfig{
		addr:       net.JoinHostPort(host, port),
		user:       user,
		password:   password,
		database:   db,
		timeout:    timeout,
		engineHint: hint,
	}, nil
}

// Conn represents a single TCP connection to a RustSQL server.
type Conn struct {
	raw        net.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	sessionID  uint64
	database   string
	engineHint byte
	closed     bool
}

// Connect establishes an authenticated connection using `rustsql://...`.
func Connect(ctx context.Context, dsn string) (*Conn, error) {
	cfg, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: cfg.timeout}
	nc, err := dialer.DialContext(ctx, "tcp", cfg.addr)
	if err != nil {
		return nil, fmt.Errorf("rustsql: connect failed: %w", err)
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c := &Conn{
		raw:        nc,
		br:         bufio.NewReaderSize(nc, 64*1024),
		bw:         bufio.NewWriterSize(nc, 64*1024),
		engineHint: cfg.engineHint,
	}

	// 1. AuthHello
	var hello []byte
	hello = binary.BigEndian.AppendUint16(hello, protoVersion)
	hello = appendStr(hello, cfg.user)
	hello = appendStr(hello, cfg.database)
	hello = binary.BigEndian.AppendUint32(hello, 0) // client_caps = 0 (uncompressed pure stdlib)
	if err := c.writeFrame(msgAuthHello, 0, hello); err != nil {
		_ = nc.Close()
		return nil, err
	}

	// 2. AuthChallenge
	mt, _, payload, err := c.readFrame()
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	if mt == msgError {
		_ = nc.Close()
		return nil, decodeError(payload)
	}
	if mt != msgAuthChall || len(payload) < 32 {
		_ = nc.Close()
		return nil, fmt.Errorf("rustsql: unexpected handshake response 0x%02x", mt)
	}
	nonce := payload[:32]

	// 3. AuthResponse: HMAC-SHA256(SHA256(password), nonce)
	key := sha256.Sum256([]byte(cfg.password))
	mac := hmac.New(sha256.New, key[:])
	mac.Write(nonce)
	authMac := mac.Sum(nil)
	if err := c.writeFrame(msgAuthResp, 0, authMac); err != nil {
		_ = nc.Close()
		return nil, err
	}

	// 4. AuthOk
	mt, _, payload, err = c.readFrame()
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	if mt == msgError {
		_ = nc.Close()
		return nil, decodeError(payload)
	}
	if mt != msgAuthOk || len(payload) < 8 {
		_ = nc.Close()
		return nil, fmt.Errorf("rustsql: auth failed (msg 0x%02x)", mt)
	}
	c.sessionID = binary.BigEndian.Uint64(payload[:8])
	dbName, _, err := readStr(payload, 8)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	c.database = dbName
	return c, nil
}

func (c *Conn) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	return c.raw.Close()
}

func (c *Conn) Ping(ctx context.Context) error {
	if err := c.writeFrame(msgPing, 0, nil); err != nil {
		return driver.ErrBadConn
	}
	mt, _, payload, err := c.readFrame()
	if err != nil {
		return driver.ErrBadConn
	}
	if mt == msgError {
		return decodeError(payload)
	}
	if mt != msgPong {
		return fmt.Errorf("rustsql: unexpected ping reply 0x%02x", mt)
	}
	return nil
}

func (c *Conn) Begin() (driver.Tx, error) {
	if _, err := c.execInternal("BEGIN", nil); err != nil {
		return nil, err
	}
	return &tx{conn: c}, nil
}

func (c *Conn) Prepare(query string) (driver.Stmt, error) {
	payload := appendStr(nil, query)
	if err := c.writeFrame(msgPrepare, 0, payload); err != nil {
		return nil, err
	}
	mt, _, resp, err := c.readFrame()
	if err != nil {
		return nil, err
	}
	if mt == msgError {
		return nil, decodeError(resp)
	}
	if mt != msgPrepareOk || len(resp) < 8 {
		return nil, fmt.Errorf("rustsql: unexpected prepare reply 0x%02x", mt)
	}
	stmtID := binary.BigEndian.Uint32(resp[0:4])
	paramCount := int(binary.BigEndian.Uint32(resp[4:8]))
	return &stmt{conn: c, id: stmtID, numInput: paramCount}, nil
}

func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.execInternal(query, args)
}

func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.queryInternal(query, args)
}

func (c *Conn) execInternal(query string, args []driver.NamedValue) (driver.Result, error) {
	res, err := c.sendQuery(query, args)
	if err != nil {
		return nil, err
	}
	return &execResult{affected: res.rowsAffected, lastID: res.lastInsertID}, nil
}

func (c *Conn) queryInternal(query string, args []driver.NamedValue) (driver.Rows, error) {
	res, err := c.sendQuery(query, args)
	if err != nil {
		return nil, err
	}
	return &rowsResult{columns: res.columns, rows: res.rows}, nil
}

type rawResult struct {
	columns      []string
	rows         [][]driver.Value
	rowsAffected int64
	lastInsertID int64
	engine       byte
	elapsedUs    uint64
}

func (c *Conn) sendQuery(query string, args []driver.NamedValue) (*rawResult, error) {
	var payload []byte
	payload = append(payload, c.engineHint)
	payload = appendStr(payload, query)
	var err error
	payload, err = appendParams(payload, args)
	if err != nil {
		return nil, err
	}
	if err := c.writeFrame(msgQuery, 0, payload); err != nil {
		return nil, err
	}
	return c.readResult()
}

func (c *Conn) readResult() (*rawResult, error) {
	res := &rawResult{}
	for {
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch mt {
		case msgResultHdr:
			if len(payload) < 5 {
				return nil, errors.New("rustsql: malformed ResultHeader")
			}
			res.engine = payload[0]
			colCount := int(binary.BigEndian.Uint32(payload[1:5]))
			pos := 5
			res.columns = make([]string, colCount)
			for i := 0; i < colCount; i++ {
				var name string
				name, pos, err = readStr(payload, pos)
				if err != nil {
					return nil, err
				}
				// skip decl_type
				_, pos, err = readStr(payload, pos)
				if err != nil {
					return nil, err
				}
				res.columns[i] = name
			}
		case msgRowChunk:
			if len(payload) < 8 {
				return nil, errors.New("rustsql: malformed RowChunk")
			}
			rowCount := int(binary.BigEndian.Uint32(payload[0:4]))
			colCount := int(binary.BigEndian.Uint32(payload[4:8]))
			pos := 8
			for r := 0; r < rowCount; r++ {
				row := make([]driver.Value, colCount)
				for col := 0; col < colCount; col++ {
					var val driver.Value
					val, pos, err = readValue(payload, pos)
					if err != nil {
						return nil, err
					}
					row[col] = val
				}
				res.rows = append(res.rows, row)
			}
		case msgResultEnd:
			if len(payload) < 33 {
				return nil, errors.New("rustsql: malformed ResultEnd")
			}
			res.engine = payload[0]
			res.rowsAffected = int64(binary.BigEndian.Uint64(payload[1:9]))
			res.lastInsertID = int64(binary.BigEndian.Uint64(payload[9:17]))
			res.elapsedUs = binary.BigEndian.Uint64(payload[25:33])
			return res, nil
		case msgError:
			return nil, decodeError(payload)
		default:
			return nil, fmt.Errorf("rustsql: unexpected result message 0x%02x", mt)
		}
	}
}

type tx struct{ conn *Conn }

func (t *tx) Commit() error {
	_, err := t.conn.execInternal("COMMIT", nil)
	return err
}

func (t *tx) Rollback() error {
	_, err := t.conn.execInternal("ROLLBACK", nil)
	return err
}

type stmt struct {
	conn     *Conn
	id       uint32
	numInput int
}

func (s *stmt) Close() error {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], s.id)
	return s.conn.writeFrame(msgCloseStmt, 0, p[:])
}

func (s *stmt) NumInput() int { return s.numInput }

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	named := toNamedValues(args)
	return s.ExecContext(context.Background(), named)
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	named := toNamedValues(args)
	return s.QueryContext(context.Background(), named)
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	res, err := s.execute(args)
	if err != nil {
		return nil, err
	}
	return &execResult{affected: res.rowsAffected, lastID: res.lastInsertID}, nil
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	res, err := s.execute(args)
	if err != nil {
		return nil, err
	}
	return &rowsResult{columns: res.columns, rows: res.rows}, nil
}

func (s *stmt) execute(args []driver.NamedValue) (*rawResult, error) {
	var payload []byte
	payload = binary.BigEndian.AppendUint32(payload, s.id)
	payload = append(payload, s.conn.engineHint)
	var err error
	payload, err = appendParams(payload, args)
	if err != nil {
		return nil, err
	}
	if err := s.conn.writeFrame(msgExecute, 0, payload); err != nil {
		return nil, err
	}
	return s.conn.readResult()
}

type execResult struct {
	affected int64
	lastID   int64
}

func (r *execResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r *execResult) RowsAffected() (int64, error) { return r.affected, nil }

type rowsResult struct {
	columns []string
	rows    [][]driver.Value
	idx     int
}

func (r *rowsResult) Columns() []string { return r.columns }
func (r *rowsResult) Close() error      { return nil }
func (r *rowsResult) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// --- Binary framing helpers ---

func (c *Conn) writeFrame(msgType byte, flags byte, payload []byte) error {
	var hdr [8]byte
	hdr[0] = 0x52
	hdr[1] = 0x53
	hdr[2] = msgType
	hdr[3] = flags
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if _, err := c.bw.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			return err
		}
	}
	return c.bw.Flush()
}

func (c *Conn) readFrame() (byte, byte, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	if hdr[0] != 0x52 || hdr[1] != 0x53 {
		return 0, 0, nil, fmt.Errorf("rustsql: bad frame magic %02x %02x", hdr[0], hdr[1])
	}
	length := binary.BigEndian.Uint32(hdr[4:8])
	if length > maxPayloadLen {
		return 0, 0, nil, fmt.Errorf("rustsql: payload too large (%d)", length)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return hdr[2], hdr[3], payload, nil
}

func appendStr(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}

func appendBytes(buf []byte, b []byte) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
	return append(buf, b...)
}

func appendValue(buf []byte, v any) ([]byte, error) {
	if v == nil {
		return append(buf, 0), nil
	}
	switch x := v.(type) {
	case int64:
		buf = append(buf, 1)
		return binary.BigEndian.AppendUint64(buf, uint64(x)), nil
	case int:
		buf = append(buf, 1)
		return binary.BigEndian.AppendUint64(buf, uint64(int64(x))), nil
	case float64:
		buf = append(buf, 2)
		return binary.BigEndian.AppendUint64(buf, math.Float64bits(x)), nil
	case bool:
		buf = append(buf, 1)
		if x {
			return binary.BigEndian.AppendUint64(buf, 1), nil
		}
		return binary.BigEndian.AppendUint64(buf, 0), nil
	case string:
		buf = append(buf, 3)
		return appendStr(buf, x), nil
	case []byte:
		buf = append(buf, 4)
		return appendBytes(buf, x), nil
	case time.Time:
		buf = append(buf, 3)
		return appendStr(buf, x.UTC().Format("2006-01-02 15:04:05")), nil
	default:
		return nil, fmt.Errorf("rustsql: unsupported param type %T", v)
	}
}

func appendParams(buf []byte, args []driver.NamedValue) ([]byte, error) {
	if len(args) == 0 {
		return append(buf, 0), nil
	}
	hasNames := args[0].Name != ""
	if hasNames {
		buf = append(buf, 2)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(args)))
		for _, a := range args {
			buf = appendStr(buf, a.Name)
			var err error
			buf, err = appendValue(buf, a.Value)
			if err != nil {
				return nil, err
			}
		}
		return buf, nil
	}
	buf = append(buf, 1)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(args)))
	for _, a := range args {
		var err error
		buf, err = appendValue(buf, a.Value)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func readStr(buf []byte, pos int) (string, int, error) {
	if pos+4 > len(buf) {
		return "", pos, errors.New("rustsql: truncated string length")
	}
	n := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	if pos+n > len(buf) {
		return "", pos, errors.New("rustsql: truncated string bytes")
	}
	return string(buf[pos : pos+n]), pos + n, nil
}

func readValue(buf []byte, pos int) (driver.Value, int, error) {
	if pos >= len(buf) {
		return nil, pos, errors.New("rustsql: truncated value tag")
	}
	tag := buf[pos]
	pos++
	switch tag {
	case 0:
		return nil, pos, nil
	case 1:
		if pos+8 > len(buf) {
			return nil, pos, errors.New("rustsql: truncated int64")
		}
		v := int64(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 2:
		if pos+8 > len(buf) {
			return nil, pos, errors.New("rustsql: truncated float64")
		}
		v := math.Float64frombits(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 3:
		s, next, err := readStr(buf, pos)
		return s, next, err
	case 4:
		if pos+4 > len(buf) {
			return nil, pos, errors.New("rustsql: truncated blob len")
		}
		n := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if pos+n > len(buf) {
			return nil, pos, errors.New("rustsql: truncated blob bytes")
		}
		out := make([]byte, n)
		copy(out, buf[pos:pos+n])
		return out, pos + n, nil
	default:
		return nil, pos, fmt.Errorf("rustsql: unknown value tag %d", tag)
	}
}

func decodeError(payload []byte) error {
	if len(payload) < 8 {
		return errors.New("rustsql: server error")
	}
	code := binary.BigEndian.Uint32(payload[0:4])
	sqliteCode := int32(binary.BigEndian.Uint32(payload[4:8]))
	msg, _, _ := readStr(payload, 8)
	return fmt.Errorf("rustsql error (code=%d sqlite=%d): %s", code, sqliteCode, msg)
}

func toNamedValues(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
