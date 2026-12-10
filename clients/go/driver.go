package rustsql

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const (
	protoVersion   uint16 = 1
	maxPayloadLen  uint32 = 64 * 1024 * 1024
	flagCompressed byte   = 0x01
	flagArrowIPC   byte   = 0x02
	flagMore       byte   = 0x04

	msgAuthHello byte = 0x01
	msgAuthChall byte = 0x02
	msgAuthResp  byte = 0x03
	msgAuthOk    byte = 0x04
	msgQuery     byte = 0x10
	msgPrepare   byte = 0x11
	msgPrepareOk byte = 0x12
	msgExecute   byte = 0x13
	msgCloseStmt byte = 0x14
	msgResultHdr byte = 0x20
	msgRowChunk  byte = 0x21
	msgResultEnd byte = 0x22
	msgError     byte = 0x30
	msgPing      byte = 0x40
	msgPong      byte = 0x41
	msgUseDb     byte = 0x42
	msgDumpDb    byte = 0x43
	msgDumpChunk byte = 0x44
)

// Compile-time checks guaranteeing full database/sql/driver compatibility.
var (
	_ driver.Driver                         = (*Driver)(nil)
	_ driver.DriverContext                  = (*Driver)(nil)
	_ driver.Connector                      = (*Connector)(nil)
	_ driver.Conn                           = (*Conn)(nil)
	_ driver.Pinger                         = (*Conn)(nil)
	_ driver.ConnBeginTx                    = (*Conn)(nil)
	_ driver.ConnPrepareContext             = (*Conn)(nil)
	_ driver.Execer                         = (*Conn)(nil)
	_ driver.ExecerContext                  = (*Conn)(nil)
	_ driver.Queryer                        = (*Conn)(nil)
	_ driver.QueryerContext                 = (*Conn)(nil)
	_ driver.SessionResetter                = (*Conn)(nil)
	_ driver.Validator                      = (*Conn)(nil)
	_ driver.NamedValueChecker              = (*Conn)(nil)
	_ driver.Stmt                           = (*stmt)(nil)
	_ driver.StmtExecContext                = (*stmt)(nil)
	_ driver.StmtQueryContext               = (*stmt)(nil)
	_ driver.NamedValueChecker              = (*stmt)(nil)
	_ driver.Tx                             = (*tx)(nil)
	_ driver.Result                         = (*execResult)(nil)
	_ driver.Rows                           = (*rowsResult)(nil)
	_ driver.RowsColumnTypeDatabaseTypeName = (*rowsResult)(nil)
	_ driver.RowsColumnTypeScanType         = (*rowsResult)(nil)
	_ driver.RowsColumnTypeNullable         = (*rowsResult)(nil)
)

func init() {
	sql.Register("rustsql", &Driver{})
}

// Error represents a structured error returned by a RustSQL server.
type Error struct {
	Code       uint32
	SQLiteCode int32
	Message    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("rustsql error (code=%d sqlite=%d): %s", e.Code, e.SQLiteCode, e.Message)
}

// Driver implements database/sql/driver.Driver and driver.DriverContext
// for `rustsql://user:pass@host:6330/db`.
type Driver struct{}

func (d *Driver) Open(dsn string) (driver.Conn, error) {
	return Connect(context.Background(), dsn)
}

func (d *Driver) OpenConnector(dsn string) (driver.Connector, error) {
	return OpenConnector(dsn)
}

// Connector implements database/sql/driver.Connector for use with sql.OpenDB.
type Connector struct {
	dsn       string
	cfg       *dsnConfig
	tlsConfig *tls.Config
	driver    *Driver
}

// OpenConnector parses a RustSQL DSN and returns a reusable driver.Connector.
func OpenConnector(dsn string) (*Connector, error) {
	cfg, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return &Connector{
		dsn:    dsn,
		cfg:    cfg,
		driver: &Driver{},
	}, nil
}

// WithTLSConfig returns a shallow copy of the Connector using a cloned custom *tls.Config.
func (c *Connector) WithTLSConfig(tlsCfg *tls.Config) *Connector {
	cp := *c
	if tlsCfg != nil {
		cp.tlsConfig = tlsCfg.Clone()
	} else {
		cp.tlsConfig = nil
	}
	return &cp
}

func (c *Connector) Connect(ctx context.Context) (driver.Conn, error) {
	return connectConfig(ctx, c.cfg, c.tlsConfig)
}

func (c *Connector) Driver() driver.Driver {
	return c.driver
}

type dsnConfig struct {
	addr       string
	host       string
	user       string
	password   string
	database   string
	timeout    time.Duration
	engineHint byte
	tlsMode    string
	caPEMPath  string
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
	} else {
		pv, perr := strconv.Atoi(port)
		if perr != nil || pv < 1 || pv > 65535 {
			return nil, fmt.Errorf("rustsql: invalid port %q", port)
		}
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
	escapedPath := strings.TrimPrefix(u.EscapedPath(), "/")
	if idx := strings.IndexByte(escapedPath, '/'); idx >= 0 {
		escapedPath = escapedPath[:idx]
	}
	db, uerr := url.PathUnescape(escapedPath)
	if uerr != nil {
		return nil, fmt.Errorf("rustsql: invalid database path: %w", uerr)
	}
	if db == "" {
		db = "default"
	}

	timeout := 10 * time.Second
	var hint byte
	q := u.Query()
	if ms := q.Get("timeout_ms"); ms != "" {
		v, err := strconv.Atoi(ms)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("rustsql: invalid timeout_ms %q", ms)
		}
		timeout = time.Duration(v) * time.Millisecond
	}
	switch strings.ToLower(q.Get("engine")) {
	case "", "auto":
		hint = 0
	case "olap":
		hint = 1
	case "sqlite":
		hint = 2
	default:
		return nil, fmt.Errorf("rustsql: invalid engine hint %q", q.Get("engine"))
	}
	tlsMode := strings.ToLower(q.Get("tls"))
	switch tlsMode {
	case "", "off", "false", "0":
		tlsMode = "off"
	case "require", "on", "true", "1":
		tlsMode = "require"
	case "prefer":
		tlsMode = "prefer"
	case "insecure":
		tlsMode = "insecure"
	default:
		return nil, fmt.Errorf("rustsql: invalid tls mode %q", q.Get("tls"))
	}
	caPEM := q.Get("ca_pem")

	return &dsnConfig{
		addr:       net.JoinHostPort(host, port),
		host:       host,
		user:       user,
		password:   password,
		database:   db,
		timeout:    timeout,
		engineHint: hint,
		tlsMode:    tlsMode,
		caPEMPath:  caPEM,
	}, nil
}

// Conn represents a single TCP/TLS connection to a RustSQL server.
// Callers using database/sql can access extended methods (Serialize, Backup,
// UseDatabase, LastEngine) via sql.Conn.Raw().
type Conn struct {
	raw            net.Conn
	br             *bufio.Reader
	bw             *bufio.Writer
	sessionID      uint64
	initialDB      string
	database       string
	engineHint     byte
	defaultTimeout time.Duration
	inTx           bool
	explicitTx     bool
	savepointDepth int
	readOnlyTx     bool
	closed         bool
	bad            bool
	lastEngine     byte
	lastElapsedUs  uint64
}

// Connect establishes an authenticated connection using `rustsql://...`.
func Connect(ctx context.Context, dsn string) (*Conn, error) {
	cfg, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return connectConfig(ctx, cfg, nil)
}

func connectConfig(ctx context.Context, cfg *dsnConfig, customTLS *tls.Config) (*Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && cfg.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, cfg.timeout)
		defer cancel()
	}

	dialer := &net.Dialer{Timeout: cfg.timeout}
	var nc net.Conn
	var err error

	if customTLS != nil || cfg.tlsMode == "require" || cfg.tlsMode == "insecure" || cfg.tlsMode == "prefer" {
		var tlsCfg *tls.Config
		if customTLS != nil {
			tlsCfg = customTLS.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = cfg.host
			}
		} else {
			tlsCfg = &tls.Config{
				ServerName:         cfg.host,
				InsecureSkipVerify: cfg.tlsMode == "insecure",
				MinVersion:         tls.VersionTLS12,
			}
			if cfg.caPEMPath != "" {
				pemBytes, rerr := os.ReadFile(cfg.caPEMPath)
				if rerr != nil {
					return nil, fmt.Errorf("rustsql: failed to read ca_pem %q: %w", cfg.caPEMPath, rerr)
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(pemBytes) {
					return nil, fmt.Errorf("rustsql: invalid CA PEM in %q", cfg.caPEMPath)
				}
				tlsCfg.RootCAs = pool
			}
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		nc, err = tlsDialer.DialContext(ctx, "tcp", cfg.addr)
		if err != nil && cfg.tlsMode == "prefer" && customTLS == nil {
			nc, err = dialer.DialContext(ctx, "tcp", cfg.addr)
		}
	} else {
		nc, err = dialer.DialContext(ctx, "tcp", cfg.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("rustsql: connect failed: %w", err)
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c := &Conn{
		raw:            nc,
		br:             bufio.NewReaderSize(nc, 64*1024),
		bw:             bufio.NewWriterSize(nc, 64*1024),
		engineHint:     cfg.engineHint,
		defaultTimeout: cfg.timeout,
	}

	err = c.withContext(ctx, func() error {
		// 1. AuthHello
		var hello []byte
		hello = binary.BigEndian.AppendUint16(hello, protoVersion)
		hello = appendStr(hello, cfg.user)
		hello = appendStr(hello, cfg.database)
		hello = binary.BigEndian.AppendUint32(hello, 0) // client_caps = 0 (uncompressed pure stdlib)
		if err := c.writeFrame(msgAuthHello, 0, hello); err != nil {
			return err
		}

		// 2. AuthChallenge
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return err
		}
		if mt == msgError {
			return c.decodeError(payload)
		}
		if mt != msgAuthChall || len(payload) < 32 {
			return fmt.Errorf("rustsql: unexpected handshake response 0x%02x", mt)
		}
		nonce := payload[:32]

		// 3. AuthResponse: HMAC-SHA256(SHA256(password), nonce)
		key := sha256.Sum256([]byte(cfg.password))
		mac := hmac.New(sha256.New, key[:])
		mac.Write(nonce)
		if err := c.writeFrame(msgAuthResp, 0, mac.Sum(nil)); err != nil {
			return err
		}

		// 4. AuthOk
		mt, _, payload, err = c.readFrame()
		if err != nil {
			return err
		}
		if mt == msgError {
			return c.decodeError(payload)
		}
		if mt != msgAuthOk || len(payload) < 8 {
			return fmt.Errorf("rustsql: auth failed (msg 0x%02x)", mt)
		}
		c.sessionID = binary.BigEndian.Uint64(payload[:8])
		dbName, _, err := readStr(payload, 8)
		if err != nil {
			return err
		}
		c.database = dbName
		c.initialDB = dbName
		return nil
	})
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

// SessionID returns the server-assigned session ID.
func (c *Conn) SessionID() uint64 { return c.sessionID }

// Database returns the active database name on this connection.
func (c *Conn) Database() string { return c.database }

// LastEngine returns "OLAP" or "SQLITE" for the most recent query on this connection.
func (c *Conn) LastEngine() string {
	if c.lastEngine == 1 {
		return "OLAP"
	}
	return "SQLITE"
}

// LastElapsedUs returns the server execution time in microseconds of the last query.
func (c *Conn) LastElapsedUs() uint64 { return c.lastElapsedUs }

func (c *Conn) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	return c.raw.Close()
}

// IsValid implements driver.Validator.
func (c *Conn) IsValid() bool {
	return !c.closed && !c.bad
}

// ResetSession implements driver.SessionResetter.
func (c *Conn) ResetSession(ctx context.Context) error {
	if c.closed || c.bad {
		return driver.ErrBadConn
	}
	if c.inTx {
		c.readOnlyTx = false
		if _, err := c.execInternal(ctx, "ROLLBACK", nil); err != nil {
			c.bad = true
			return driver.ErrBadConn
		}
		c.inTx = false
		c.explicitTx = false
		c.savepointDepth = 0
	}
	c.readOnlyTx = false
	if c.initialDB != "" && c.database != c.initialDB {
		if err := c.UseDatabase(ctx, c.initialDB); err != nil {
			c.bad = true
			return driver.ErrBadConn
		}
	}
	return nil
}

// Ping implements driver.Pinger.
func (c *Conn) Ping(ctx context.Context) error {
	if c.closed || c.bad {
		return driver.ErrBadConn
	}
	err := c.withContext(ctx, func() error {
		if err := c.writeFrame(msgPing, 0, nil); err != nil {
			return driver.ErrBadConn
		}
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return driver.ErrBadConn
		}
		if mt == msgError {
			return c.decodeError(payload)
		}
		if mt != msgPong {
			c.bad = true
			return fmt.Errorf("rustsql: unexpected ping reply 0x%02x", mt)
		}
		return nil
	})
	return err
}

// UseDatabase switches the active database on this session.
func (c *Conn) UseDatabase(ctx context.Context, database string) error {
	if c.closed || c.bad {
		return driver.ErrBadConn
	}
	return c.withContext(ctx, func() error {
		if err := c.writeFrame(msgUseDb, 0, appendStr(nil, database)); err != nil {
			return err
		}
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return err
		}
		if mt == msgError {
			return c.decodeError(payload)
		}
		if mt != msgAuthOk || len(payload) < 8 {
			c.bad = true
			return fmt.Errorf("rustsql: unexpected UseDb reply 0x%02x", mt)
		}
		dbName, _, err := readStr(payload, 8)
		if err != nil {
			c.bad = true
			return err
		}
		c.database = dbName
		return nil
	})
}

// Serialize downloads a consistent SQLite binary snapshot of the current remote database
// using the server's online SQLite Backup API (MSG_DUMP_DB).
func (c *Conn) Serialize(ctx context.Context) ([]byte, error) {
	if c.closed || c.bad {
		return nil, driver.ErrBadConn
	}
	var out []byte
	err := c.withContext(ctx, func() error {
		if err := c.writeFrame(msgDumpDb, 0, nil); err != nil {
			return err
		}
		for {
			mt, flags, payload, err := c.readFrame()
			if err != nil {
				return err
			}
			if mt == msgError {
				return c.decodeError(payload)
			}
			if mt != msgDumpChunk {
				c.bad = true
				return fmt.Errorf("rustsql: unexpected dump message 0x%02x", mt)
			}
			out = append(out, payload...)
			if (flags & flagMore) == 0 {
				return nil
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Backup downloads a consistent remote SQLite snapshot streaming directly to a temp file,
// calls Sync(), and renames it atomically to destPath.
func (c *Conn) Backup(ctx context.Context, destPath string) error {
	if c.closed || c.bad {
		return driver.ErrBadConn
	}
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".rustsql-backup-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	err = c.withContext(ctx, func() error {
		if err := c.writeFrame(msgDumpDb, 0, nil); err != nil {
			return err
		}
		for {
			mt, flags, payload, err := c.readFrame()
			if err != nil {
				return err
			}
			if mt == msgError {
				return c.decodeError(payload)
			}
			if mt != msgDumpChunk {
				c.bad = true
				return fmt.Errorf("rustsql: unexpected dump message 0x%02x", mt)
			}
			if len(payload) > 0 {
				if _, werr := tmp.Write(payload); werr != nil {
					c.bad = true
					return werr
				}
			}
			if (flags & flagMore) == 0 {
				return nil
			}
		}
	})
	if err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (c *Conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx implements driver.ConnBeginTx.
func (c *Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.closed || c.bad {
		return nil, driver.ErrBadConn
	}
	switch sql.IsolationLevel(opts.Isolation) {
	case sql.LevelDefault,
		sql.LevelReadUncommitted,
		sql.LevelReadCommitted,
		sql.LevelWriteCommitted,
		sql.LevelRepeatableRead,
		sql.LevelSerializable,
		sql.LevelLinearizable:
		// SQLite provides serializable transactions by default.
	default:
		return nil, fmt.Errorf("rustsql: unsupported isolation level %v", sql.IsolationLevel(opts.Isolation))
	}
	beginSQL := "BEGIN"
	if opts.ReadOnly {
		beginSQL = "BEGIN DEFERRED"
	}
	if _, err := c.execInternal(ctx, beginSQL, nil); err != nil {
		return nil, err
	}
	c.inTx = true
	c.explicitTx = true
	c.readOnlyTx = opts.ReadOnly
	return &tx{conn: c}, nil
}

func (c *Conn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

// PrepareContext implements driver.ConnPrepareContext.
func (c *Conn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c.closed || c.bad {
		return nil, driver.ErrBadConn
	}
	var st *stmt
	err := c.withContext(ctx, func() error {
		payload := appendStr(nil, query)
		if err := c.writeFrame(msgPrepare, 0, payload); err != nil {
			return err
		}
		mt, _, resp, err := c.readFrame()
		if err != nil {
			return err
		}
		if mt == msgError {
			return c.decodeError(resp)
		}
		if mt != msgPrepareOk || len(resp) < 8 {
			c.bad = true
			return fmt.Errorf("rustsql: unexpected prepare reply 0x%02x", mt)
		}
		stmtID := binary.BigEndian.Uint32(resp[0:4])
		paramCountU := binary.BigEndian.Uint32(resp[4:8])
		if uint64(paramCountU) > uint64(math.MaxInt) {
			c.bad = true
			return fmt.Errorf("rustsql: parameter count %d overflows int", paramCountU)
		}
		st = &stmt{conn: c, id: stmtID, numInput: int(paramCountU), query: query}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Exec implements driver.Execer.
func (c *Conn) Exec(query string, args []driver.Value) (driver.Result, error) {
	return c.ExecContext(context.Background(), query, toNamedValues(args))
}

// ExecContext implements driver.ExecerContext.
func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.execInternal(ctx, query, args)
}

// Query implements driver.Queryer.
func (c *Conn) Query(query string, args []driver.Value) (driver.Rows, error) {
	return c.QueryContext(context.Background(), query, toNamedValues(args))
}

// QueryContext implements driver.QueryerContext.
func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.queryInternal(ctx, query, args)
}

// CheckNamedValue implements driver.NamedValueChecker.
func (c *Conn) CheckNamedValue(nv *driver.NamedValue) error {
	return checkNamedValue(nv)
}

func checkNamedValue(nv *driver.NamedValue) error {
	if nv.Value == nil {
		return nil
	}
	if valuer, ok := nv.Value.(driver.Valuer); ok {
		// Guard against typed-nil pointers implementing driver.Valuer (which would panic on deref).
		if rv := reflect.ValueOf(nv.Value); rv.Kind() == reflect.Pointer && rv.IsNil() {
			nv.Value = nil
			return nil
		}
		v, err := valuer.Value()
		if err != nil {
			return err
		}
		nv.Value = v
		if v == nil {
			return nil
		}
	}
	switch x := nv.Value.(type) {
	case int64, float64, bool, string, []byte, time.Time:
		return nil
	case int:
		nv.Value = int64(x)
		return nil
	case int8:
		nv.Value = int64(x)
		return nil
	case int16:
		nv.Value = int64(x)
		return nil
	case int32:
		nv.Value = int64(x)
		return nil
	case uint:
		if uint64(x) > math.MaxInt64 {
			return fmt.Errorf("rustsql: uint value %d overflows int64", x)
		}
		nv.Value = int64(x)
		return nil
	case uint8:
		nv.Value = int64(x)
		return nil
	case uint16:
		nv.Value = int64(x)
		return nil
	case uint32:
		nv.Value = int64(x)
		return nil
	case uint64:
		if x > math.MaxInt64 {
			return fmt.Errorf("rustsql: uint64 value %d overflows int64", x)
		}
		nv.Value = int64(x)
		return nil
	case float32:
		nv.Value = float64(x)
		return nil
	default:
		v, err := driver.DefaultParameterConverter.ConvertValue(nv.Value)
		if err != nil {
			return err
		}
		nv.Value = v
		return nil
	}
}

func (c *Conn) execInternal(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	res, err := c.sendQuery(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return &execResult{affected: res.rowsAffected, lastID: res.lastInsertID}, nil
}

func (c *Conn) queryInternal(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	res, err := c.sendQuery(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return &rowsResult{columns: res.columns, declTypes: res.declTypes, rows: res.rows}, nil
}

type rawResult struct {
	columns      []string
	declTypes    []string
	rows         [][]driver.Value
	rowsAffected int64
	lastInsertID int64
	engine       byte
	elapsedUs    uint64
}

func (c *Conn) sendQuery(ctx context.Context, query string, args []driver.NamedValue) (*rawResult, error) {
	if c.closed || c.bad {
		return nil, driver.ErrBadConn
	}
	if c.readOnlyTx && !isReadOnlyTxSQL(query) {
		return nil, errors.New("rustsql: cannot execute write statement inside read-only transaction")
	}
	var payload []byte
	payload = append(payload, c.engineHint)
	payload = appendStr(payload, query)
	var err error
	payload, err = appendParams(payload, args)
	if err != nil {
		return nil, err
	}
	var res *rawResult
	err = c.withContext(ctx, func() error {
		if err := c.writeFrame(msgQuery, 0, payload); err != nil {
			return err
		}
		r, err := c.readResult()
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.lastEngine = res.engine
	c.lastElapsedUs = res.elapsedUs
	c.updateTxState(query)
	return res, nil
}

func (c *Conn) readResult() (*rawResult, error) {
	res := &rawResult{}
	seenHeader := false
	for {
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch mt {
		case msgResultHdr:
			if len(payload) < 5 {
				c.bad = true
				return nil, errors.New("rustsql: malformed ResultHeader")
			}
			res.engine = payload[0]
			colCountU := binary.BigEndian.Uint32(payload[1:5])
			// Each column encodes at least 2 u32 lengths (8 bytes)
			if uint64(colCountU) > uint64(len(payload)-5)/8 {
				c.bad = true
				return nil, fmt.Errorf("rustsql: invalid ResultHeader colCount %d", colCountU)
			}
			colCount := int(colCountU)
			pos := 5
			res.columns = make([]string, colCount)
			res.declTypes = make([]string, colCount)
			for i := 0; i < colCount; i++ {
				var name, decl string
				name, pos, err = readStr(payload, pos)
				if err != nil {
					c.bad = true
					return nil, err
				}
				decl, pos, err = readStr(payload, pos)
				if err != nil {
					c.bad = true
					return nil, err
				}
				res.columns[i] = name
				res.declTypes[i] = decl
			}
			seenHeader = true
		case msgRowChunk:
			if !seenHeader {
				c.bad = true
				return nil, errors.New("rustsql: received RowChunk before ResultHeader")
			}
			if len(payload) < 8 {
				c.bad = true
				return nil, errors.New("rustsql: malformed RowChunk")
			}
			rowCountU := uint64(binary.BigEndian.Uint32(payload[0:4]))
			colCountU := uint64(binary.BigEndian.Uint32(payload[4:8]))
			remaining := uint64(len(payload) - 8)
			if rowCountU > 0 && (colCountU == 0 || colCountU != uint64(len(res.columns)) || rowCountU > remaining/colCountU) {
				c.bad = true
				return nil, fmt.Errorf("rustsql: invalid RowChunk dims %dx%d (expected cols=%d)", rowCountU, colCountU, len(res.columns))
			}
			rowCount := int(rowCountU)
			colCount := int(colCountU)
			pos := 8
			for r := 0; r < rowCount; r++ {
				row := make([]driver.Value, colCount)
				for col := 0; col < colCount; col++ {
					var val driver.Value
					val, pos, err = readValue(payload, pos)
					if err != nil {
						c.bad = true
						return nil, err
					}
					row[col] = val
				}
				res.rows = append(res.rows, row)
			}
		case msgResultEnd:
			if len(payload) < 33 {
				c.bad = true
				return nil, errors.New("rustsql: malformed ResultEnd")
			}
			res.engine = payload[0]
			res.rowsAffected = int64(binary.BigEndian.Uint64(payload[1:9]))
			res.lastInsertID = int64(binary.BigEndian.Uint64(payload[9:17]))
			res.elapsedUs = binary.BigEndian.Uint64(payload[25:33])
			return res, nil
		case msgError:
			return nil, c.decodeError(payload)
		default:
			c.bad = true
			return nil, fmt.Errorf("rustsql: unexpected result message 0x%02x", mt)
		}
	}
}

func (c *Conn) withContext(ctx context.Context, fn func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.defaultTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
		defer cancel()
	}
	dl, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = c.raw.SetDeadline(dl)
	}
	var done, stopped chan struct{}
	if ctx.Done() != nil {
		done = make(chan struct{})
		stopped = make(chan struct{})
		go func() {
			defer close(stopped)
			select {
			case <-ctx.Done():
				_ = c.raw.SetDeadline(time.Now())
			case <-done:
			}
		}()
	}

	err := fn()

	if done != nil {
		close(done)
		<-stopped
	}
	// Always clear any deadline set by either ctx.Deadline or the cancel goroutine
	_ = c.raw.SetDeadline(time.Time{})

	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			c.bad = true
			_ = c.raw.Close()
			return cerr
		}
		// Resolve netpoll vs context.timerCtx race where the socket deadline fires right before ctx.Err() updates
		if hasDeadline {
			var ne net.Error
			if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
				c.bad = true
				_ = c.raw.Close()
				return context.DeadlineExceeded
			}
		}
	}
	return err
}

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
	t.conn.savepointDepth = 0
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
	t.conn.savepointDepth = 0
	if err != nil {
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

// --- Binary framing helpers ---

func (c *Conn) writeFrame(msgType byte, flags byte, payload []byte) error {
	if uint64(len(payload)) > uint64(maxPayloadLen) {
		return fmt.Errorf("rustsql: outbound payload exceeds 64 MiB limit (%d)", len(payload))
	}
	var hdr [8]byte
	hdr[0] = 0x52
	hdr[1] = 0x53
	hdr[2] = msgType
	hdr[3] = flags
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if _, err := c.bw.Write(hdr[:]); err != nil {
		c.bad = true
		return err
	}
	if len(payload) > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			c.bad = true
			return err
		}
	}
	if err := c.bw.Flush(); err != nil {
		c.bad = true
		return err
	}
	return nil
}

func (c *Conn) readFrame() (byte, byte, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		c.bad = true
		return 0, 0, nil, err
	}
	if hdr[0] != 0x52 || hdr[1] != 0x53 {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: bad frame magic %02x %02x", hdr[0], hdr[1])
	}
	flags := hdr[3]
	if (flags & (flagCompressed | flagArrowIPC)) != 0 {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: unsupported frame flags 0x%02x", flags)
	}
	length := binary.BigEndian.Uint32(hdr[4:8])
	if length > maxPayloadLen {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: payload too large (%d)", length)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			c.bad = true
			return 0, 0, nil, err
		}
	}
	return hdr[2], flags, payload, nil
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
		if x == nil {
			return append(buf, 0), nil
		}
		buf = append(buf, 4)
		return appendBytes(buf, x), nil
	case time.Time:
		buf = append(buf, 3)
		return appendStr(buf, x.UTC().Format("2006-01-02 15:04:05.999999999")), nil
	default:
		return nil, fmt.Errorf("rustsql: unsupported param type %T", v)
	}
}

func appendParams(buf []byte, args []driver.NamedValue) ([]byte, error) {
	if len(args) == 0 {
		return append(buf, 0), nil
	}
	hasNames := args[0].Name != ""
	for _, a := range args[1:] {
		if (a.Name != "") != hasNames {
			return nil, errors.New("rustsql: cannot mix positional and named parameters")
		}
	}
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
	if pos < 0 || len(buf)-pos < 4 {
		return "", pos, errors.New("rustsql: truncated string length")
	}
	n := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	if n > uint64(len(buf)-pos) {
		return "", pos, errors.New("rustsql: truncated string bytes")
	}
	ni := int(n)
	return string(buf[pos : pos+ni]), pos + ni, nil
}

func readValue(buf []byte, pos int) (driver.Value, int, error) {
	if pos < 0 || pos >= len(buf) {
		return nil, pos, errors.New("rustsql: truncated value tag")
	}
	tag := buf[pos]
	pos++
	switch tag {
	case 0:
		return nil, pos, nil
	case 1:
		if len(buf)-pos < 8 {
			return nil, pos, errors.New("rustsql: truncated int64")
		}
		v := int64(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 2:
		if len(buf)-pos < 8 {
			return nil, pos, errors.New("rustsql: truncated float64")
		}
		v := math.Float64frombits(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 3:
		s, next, err := readStr(buf, pos)
		return s, next, err
	case 4:
		if len(buf)-pos < 4 {
			return nil, pos, errors.New("rustsql: truncated blob len")
		}
		n := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if n > uint64(len(buf)-pos) {
			return nil, pos, errors.New("rustsql: truncated blob bytes")
		}
		ni := int(n)
		out := make([]byte, ni)
		copy(out, buf[pos:pos+ni])
		return out, pos + ni, nil
	default:
		return nil, pos, fmt.Errorf("rustsql: unknown value tag %d", tag)
	}
}

func (c *Conn) decodeError(payload []byte) error {
	if len(payload) < 8 {
		c.bad = true
		return errors.New("rustsql: malformed Error frame")
	}
	code := binary.BigEndian.Uint32(payload[0:4])
	sqliteCode := int32(binary.BigEndian.Uint32(payload[4:8]))
	msg, _, err := readStr(payload, 8)
	if err != nil {
		c.bad = true
		return fmt.Errorf("rustsql: malformed Error message: %w", err)
	}
	return &Error{Code: code, SQLiteCode: sqliteCode, Message: msg}
}

func (c *Conn) updateTxState(query string) {
	for _, stmt := range splitSQLStatements(query) {
		toks := leadingSQLTokens(stmt, 4)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "BEGIN":
			c.inTx = true
			c.explicitTx = true
		case "COMMIT", "END":
			c.inTx = false
			c.explicitTx = false
			c.savepointDepth = 0
			c.readOnlyTx = false
		case "SAVEPOINT":
			c.inTx = true
			c.savepointDepth++
		case "RELEASE":
			if c.savepointDepth > 0 {
				c.savepointDepth--
			}
			if !c.explicitTx && c.savepointDepth == 0 {
				c.inTx = false
			}
		case "ROLLBACK":
			isTo := len(toks) >= 2 && toks[1] == "TO"
			if !isTo && len(toks) >= 3 && toks[1] == "TRANSACTION" && toks[2] == "TO" {
				isTo = true
			}
			if !isTo {
				c.inTx = false
				c.explicitTx = false
				c.savepointDepth = 0
				c.readOnlyTx = false
			}
		}
	}
}

func isReadOnlyTxSQL(query string) bool {
	stmts := splitSQLStatements(query)
	if len(stmts) == 0 {
		return true
	}
	for _, stmt := range stmts {
		toks := leadingSQLTokens(stmt, 3)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "SELECT", "VALUES", "EXPLAIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE":
			continue
		case "WITH":
			// Reject CTE containing write keywords outside quotes/comments
			if sqlContainsWriteKeyword(stmt) {
				return false
			}
		case "PRAGMA":
			if strings.Contains(stmt, "=") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func sqlContainsWriteKeyword(sqlStr string) bool {
	n := len(sqlStr)
	for i := 0; i < n; {
		b := sqlStr[i]
		if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
			continue
		}
		if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			q := b
			i++
			for i < n {
				if sqlStr[i] == q {
					if i+1 < n && sqlStr[i+1] == q {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if b == '[' {
			i++
			for i < n && sqlStr[i] != ']' {
				i++
			}
			i++
			continue
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			start := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			switch strings.ToUpper(sqlStr[start:i]) {
			case "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "ATTACH", "DETACH", "VACUUM":
				return true
			}
			continue
		}
		i++
	}
	return false
}

func splitSQLStatements(sqlStr string) []string {
	n := len(sqlStr)
	var out []string
	start := 0
	inSingle, inDouble, inBacktick, inBracket := false, false, false, false
	inLineComment, inBlockComment := false, false
	sawCreate, sawTrigger := false, false
	triggerDepth, caseDepth := 0, 0
	for i := 0; i < n; {
		b := sqlStr[i]
		if inLineComment {
			if b == '\n' {
				inLineComment = false
			}
			i++
			continue
		}
		if inBlockComment {
			if b == '*' && i+1 < n && sqlStr[i+1] == '/' {
				inBlockComment = false
				i += 2
			} else {
				i++
			}
			continue
		}
		if inSingle {
			if b == '\'' {
				if i+1 < n && sqlStr[i+1] == '\'' {
					i += 2
					continue
				}
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if b == '"' {
				if i+1 < n && sqlStr[i+1] == '"' {
					i += 2
					continue
				}
				inDouble = false
			}
			i++
			continue
		}
		if inBacktick {
			if b == '`' {
				if i+1 < n && sqlStr[i+1] == '`' {
					i += 2
					continue
				}
				inBacktick = false
			}
			i++
			continue
		}
		if inBracket {
			if b == ']' {
				inBracket = false
			}
			i++
			continue
		}
		if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			inLineComment = true
			i += 2
			continue
		}
		if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			inBlockComment = true
			i += 2
			continue
		}
		if b == '\'' {
			inSingle = true
			i++
			continue
		}
		if b == '"' {
			inDouble = true
			i++
			continue
		}
		if b == '`' {
			inBacktick = true
			i++
			continue
		}
		if b == '[' {
			inBracket = true
			i++
			continue
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			ws := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			w := strings.ToUpper(sqlStr[ws:i])
			if triggerDepth == 0 {
				if !sawCreate && w == "CREATE" {
					sawCreate = true
				} else if sawCreate && !sawTrigger && w == "TRIGGER" {
					sawTrigger = true
				} else if sawTrigger && w == "BEGIN" {
					triggerDepth = 1
				}
			} else if w == "CASE" {
				caseDepth++
			} else if w == "END" {
				if caseDepth > 0 {
					caseDepth--
				} else {
					triggerDepth = 0
					sawCreate = false
					sawTrigger = false
				}
			}
			continue
		}
		if b == ';' && triggerDepth == 0 {
			seg := strings.TrimSpace(sqlStr[start:i])
			if seg != "" {
				out = append(out, seg)
			}
			start = i + 1
			sawCreate, sawTrigger = false, false
			caseDepth = 0
		}
		i++
	}
	if tail := strings.TrimSpace(sqlStr[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func leadingSQLTokens(sqlStr string, maxTokens int) []string {
	n := len(sqlStr)
	out := make([]string, 0, maxTokens)
	for i := 0; i < n && len(out) < maxTokens; {
		b := sqlStr[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' {
			i++
		} else if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
		} else if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			i += 2
		} else if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			s := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			out = append(out, strings.ToUpper(sqlStr[s:i]))
		} else {
			break
		}
	}
	return out
}

func toNamedValues(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
