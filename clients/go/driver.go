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
	"os"
	"path/filepath"
	"syscall"
	"time"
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
	savepoints     []string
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
	var rootCAs *x509.CertPool
	if customTLS == nil && (cfg.tlsMode == "require" || cfg.tlsMode == "insecure" || cfg.tlsMode == "prefer") && cfg.caPEMPath != "" {
		pemBytes, rerr := os.ReadFile(cfg.caPEMPath)
		if rerr != nil {
			return nil, fmt.Errorf("rustsql: failed to read ca_pem %q: %w", cfg.caPEMPath, rerr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("rustsql: invalid CA PEM in %q", cfg.caPEMPath)
		}
		rootCAs = pool
	}
	endpoints := cfg.endpoints
	if len(endpoints) == 0 {
		endpoints = []dsnEndpoint{{addr: cfg.addr, host: cfg.host}}
	}
	var lastErr error
	for _, ep := range endpoints {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		c, err := connectEndpoint(ctx, cfg, ep, customTLS, rootCAs)
		if err == nil {
			return c, nil
		}
		var srvErr *Error
		if errors.As(err, &srvErr) && (srvErr.Code == 1004 || srvErr.Code == 1005 || srvErr.Code == 1006 || srvErr.Code == 1007) {
			return nil, err
		}
		if isTLSCertVerifyError(err) || ctx.Err() != nil {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

func connectEndpoint(ctx context.Context, cfg *dsnConfig, ep dsnEndpoint, customTLS *tls.Config, rootCAs *x509.CertPool) (*Conn, error) {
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
				tlsCfg.ServerName = ep.host
			}
		} else {
			tlsCfg = &tls.Config{
				ServerName:         ep.host,
				InsecureSkipVerify: cfg.tlsMode == "insecure",
				MinVersion:         tls.VersionTLS12,
				RootCAs:            rootCAs,
			}
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		nc, err = tlsDialer.DialContext(ctx, "tcp", ep.addr)
		if err != nil && cfg.tlsMode == "prefer" && customTLS == nil && ctx.Err() == nil && isPlaintextTLSRejection(err) {
			nc, err = dialer.DialContext(ctx, "tcp", ep.addr)
		}
	} else {
		nc, err = dialer.DialContext(ctx, "tcp", ep.addr)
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
		return c.performHandshake(cfg)
	})
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isPlaintextTLSRejection returns true ONLY for handshake errors that indicate the peer
// is a plaintext listener rejecting ClientHello (non-TLS record header or immediate socket
// close/reset), failing closed on TLS fatal alerts, certificate verification errors, and timeouts.
func isPlaintextTLSRejection(err error) bool {
	if err == nil || isTimeoutError(err) || isTLSCertVerifyError(err) {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return false
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return true
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED)
}

func isTLSCertVerifyError(err error) bool {
	var certVerifyErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalidErr x509.CertificateInvalidError
	var sysRootsErr x509.SystemRootsError
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuthErr) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalidErr) ||
		errors.As(err, &sysRootsErr)
}

func (c *Conn) performHandshake(cfg *dsnConfig) error {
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
		if _, err := c.execInternal(ctx, "ROLLBACK", nil); err != nil && !isNoActiveTxError(err) {
			c.bad = true
			return driver.ErrBadConn
		}
		c.inTx = false
		c.explicitTx = false
		c.savepoints = nil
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
			return err
		}
		mt, _, payload, err := c.readFrame()
		if err != nil {
			return err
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
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var rsErr *Error
	if errors.As(err, &rsErr) {
		return err
	}
	c.bad = true
	return driver.ErrBadConn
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
		if !c.bad {
			c.markTxIfFailedMultiStmt(query)
		}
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
