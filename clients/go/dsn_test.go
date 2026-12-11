package rustsql

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql/driver"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseDSNFailClosedAndRedaction(t *testing.T) {
	// Malformed query must NOT silently drop tls=require
	if _, err := parseDSN("rustsql://root:s3cr3t@127.0.0.1:6330/default?bad=%ZZ&tls=require"); err == nil {
		t.Fatalf("expected error for malformed query string")
	}

	// Malformed URL error must redact password
	_, err := parseDSN("rustsql://root:supersecretpw@127.0.0.1:badport/default")
	if err == nil {
		t.Fatalf("expected error for invalid port")
	}
	if strings.Contains(err.Error(), "supersecretpw") {
		t.Fatalf("error leaked plaintext password: %v", err)
	}

	// Empty timeout_ms / ca_pem and overflow timeout_ms must fail
	for _, bad := range []string{
		"rustsql://127.0.0.1:6330/default?timeout_ms=",
		"rustsql://127.0.0.1:6330/default?timeout_ms=9223372036854775807",
		"rustsql://127.0.0.1:6330/default?ca_pem=",
	} {
		if _, err := parseDSN(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// ca_pem without explicit tls implies require; explicit tls=off is respected
	cfg, err := parseDSN("rustsql://127.0.0.1:6330/default?ca_pem=/tmp/ca.pem")
	if err != nil {
		t.Fatalf("parseDSN with ca_pem failed: %v", err)
	}
	if cfg.tlsMode != "require" {
		t.Fatalf("expected tlsMode=require when ca_pem set without tls, got %q", cfg.tlsMode)
	}
	cfgOff, err := parseDSN("rustsql://127.0.0.1:6330/default?tls=off&ca_pem=/tmp/ca.pem")
	if err != nil {
		t.Fatalf("parseDSN with explicit tls=off failed: %v", err)
	}
	if cfgOff.tlsMode != "off" {
		t.Fatalf("expected explicit tls=off to be honored, got %q", cfgOff.tlsMode)
	}
}

func TestWithTLSConfigClonesAndIsolatesConnector(t *testing.T) {
	origTLS := &tls.Config{ServerName: "orig.example"}
	c1, err := OpenConnector("rustsql://root:root@127.0.0.1:6330/default")
	if err != nil {
		t.Fatalf("OpenConnector: %v", err)
	}
	c2 := c1.WithTLSConfig(origTLS)
	origTLS.ServerName = "mutated.example"
	if c1.tlsConfig != nil {
		t.Fatalf("WithTLSConfig mutated original connector")
	}
	if c2.tlsConfig == nil || c2.tlsConfig.ServerName != "orig.example" {
		t.Fatalf("WithTLSConfig failed to defensively clone tls.Config: got %+v", c2.tlsConfig)
	}
}

type deadlineRaceConn struct {
	net.Conn
}

func (d deadlineRaceConn) Read(_ []byte) (int, error) {
	return 0, os.ErrDeadlineExceeded
}

func TestConnPingPreservesDeadlineAndReturnsBadConnOnEOF(t *testing.T) {
	// 1. Socket deadline firing slightly before ctx.Err() updates must return context.DeadlineExceeded, NOT driver.ErrBadConn
	clientSock, serverSock := net.Pipe()
	defer serverSock.Close()
	go func() {
		buf := make([]byte, 64)
		_, _ = serverSock.Read(buf)
	}()
	wrapped := deadlineRaceConn{Conn: clientSock}
	c := &Conn{
		raw:            wrapped,
		br:             bufio.NewReader(wrapped),
		bw:             bufio.NewWriter(wrapped),
		defaultTimeout: time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := c.Ping(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("FIX-16: Ping socket deadline race must return context.DeadlineExceeded, got %v", err)
	}

	// 2. Dead connection (EOF) must still return driver.ErrBadConn so database/sql evicts it
	clientSock2, serverSock2 := net.Pipe()
	_ = serverSock2.Close()
	c2 := &Conn{
		raw:            clientSock2,
		br:             bufio.NewReader(clientSock2),
		bw:             bufio.NewWriter(clientSock2),
		defaultTimeout: time.Second,
	}
	err2 := c2.Ping(context.Background())
	if !errors.Is(err2, driver.ErrBadConn) {
		t.Fatalf("FIX-16: Ping on closed peer must return driver.ErrBadConn, got %v", err2)
	}
}
