package rustsql

import (
	"context"
	"crypto/tls"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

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

type dsnEndpoint struct {
	addr string
	host string
}

type dsnConfig struct {
	addr       string
	host       string
	endpoints  []dsnEndpoint
	user       string
	password   string
	database   string
	timeout    time.Duration
	engineHint byte
	tlsMode    string
	caPEMPath  string
}

func splitMultiHostDSN(raw string) (string, []dsnEndpoint, error) {
	if !strings.HasPrefix(raw, "rustsql://") {
		return raw, nil, nil
	}
	rest := raw[len("rustsql://"):]
	authEnd := strings.IndexAny(rest, "/?#")
	if authEnd < 0 {
		authEnd = len(rest)
	}
	authority := rest[:authEnd]
	suffix := rest[authEnd:]
	at := strings.LastIndexByte(authority, '@')
	userinfo := ""
	hostsPart := authority
	if at >= 0 {
		userinfo = authority[:at+1]
		hostsPart = authority[at+1:]
	}
	if !strings.ContainsRune(hostsPart, ',') {
		return raw, nil, nil
	}
	parts := strings.Split(hostsPart, ",")
	endpoints := make([]dsnEndpoint, 0, len(parts))
	firstRaw := ""
	for _, rawEp := range parts {
		ep := strings.TrimSpace(rawEp)
		if ep == "" {
			return "", nil, errors.New("rustsql: empty host entry in multi-host DSN")
		}
		h, p, err := parseSingleEndpoint(ep)
		if err != nil {
			return "", nil, err
		}
		if firstRaw == "" {
			firstRaw = ep
		}
		endpoints = append(endpoints, dsnEndpoint{
			addr: net.JoinHostPort(h, p),
			host: h,
		})
	}
	return "rustsql://" + userinfo + firstRaw + suffix, endpoints, nil
}

func parseSingleEndpoint(ep string) (string, string, error) {
	if strings.HasPrefix(ep, "[") {
		rbr := strings.IndexByte(ep, ']')
		if rbr < 0 {
			return "", "", fmt.Errorf("rustsql: unclosed IPv6 bracket in %q", ep)
		}
		host := ep[1:rbr]
		if host == "" {
			return "", "", errors.New("rustsql: missing IPv6 host")
		}
		rem := ep[rbr+1:]
		if rem == "" {
			return host, "6330", nil
		}
		if !strings.HasPrefix(rem, ":") {
			return "", "", fmt.Errorf("rustsql: invalid IPv6 endpoint %q", ep)
		}
		port := rem[1:]
		pv, err := strconv.Atoi(port)
		if err != nil || pv < 1 || pv > 65535 {
			return "", "", fmt.Errorf("rustsql: invalid port %q", port)
		}
		return host, port, nil
	}
	if idx := strings.LastIndexByte(ep, ':'); idx >= 0 {
		host := ep[:idx]
		port := ep[idx+1:]
		if host == "" || strings.ContainsRune(host, ':') {
			return "", "", fmt.Errorf("rustsql: invalid endpoint %q", ep)
		}
		pv, err := strconv.Atoi(port)
		if err != nil || pv < 1 || pv > 65535 {
			return "", "", fmt.Errorf("rustsql: invalid port %q", port)
		}
		return host, port, nil
	}
	return ep, "6330", nil
}

func redactDSN(raw string) string {
	s := strings.TrimSpace(raw)
	idx := strings.Index(s, "://")
	if idx < 0 {
		return s
	}
	authStart := idx + 3
	tail := s[authStart:]
	authEnd := strings.IndexAny(tail, "/?#")
	if authEnd < 0 {
		authEnd = len(tail)
	}
	authority := tail[:authEnd]
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return s
	}
	colon := strings.IndexByte(authority[:at], ':')
	if colon < 0 {
		return s
	}
	return s[:authStart+colon+1] + "***" + s[authStart+at:]
}

func parseDSN(raw string) (*dsnConfig, error) {
	normalized, endpoints, serr := splitMultiHostDSN(raw)
	if serr != nil {
		return nil, serr
	}
	u, err := url.Parse(normalized)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("rustsql: invalid DSN %q: %v", redactDSN(raw), ue.Err)
		}
		return nil, fmt.Errorf("rustsql: invalid DSN %q", redactDSN(raw))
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
	q, qerr := url.ParseQuery(u.RawQuery)
	if qerr != nil {
		return nil, fmt.Errorf("rustsql: invalid DSN query: %w", qerr)
	}
	const maxTimeoutMs = math.MaxInt64 / int64(time.Millisecond)
	if vals, ok := q["timeout_ms"]; ok {
		ms := ""
		if len(vals) > 0 {
			ms = vals[0]
		}
		v, err := strconv.ParseInt(ms, 10, 64)
		if err != nil || v <= 0 || v > maxTimeoutMs {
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
	_, tlsExplicit := q["tls"]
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
	caPEM := ""
	if vals, ok := q["ca_pem"]; ok {
		if len(vals) == 0 || vals[0] == "" {
			return nil, errors.New("rustsql: ca_pem cannot be empty")
		}
		caPEM = vals[0]
	}
	if caPEM != "" && !tlsExplicit {
		tlsMode = "require"
	}

	firstAddr := net.JoinHostPort(host, port)
	if len(endpoints) == 0 {
		endpoints = []dsnEndpoint{{addr: firstAddr, host: host}}
	} else {
		endpoints[0] = dsnEndpoint{addr: firstAddr, host: host}
	}

	return &dsnConfig{
		addr:       firstAddr,
		host:       host,
		endpoints:  endpoints,
		user:       user,
		password:   password,
		database:   db,
		timeout:    timeout,
		engineHint: hint,
		tlsMode:    tlsMode,
		caPEMPath:  caPEM,
	}, nil
}
