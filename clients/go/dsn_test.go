package rustsql

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql/driver"
	"errors"
	"fmt"
	"math/big"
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

func TestParseMultiHostDSN(t *testing.T) {
	cfg, err := parseDSN("rustsql://alice:pw123@10.0.0.1:6330,10.0.0.2,[::1]:6332/analytics?timeout_ms=3000&tls=off")
	if err != nil {
		t.Fatalf("parseDSN multi-host failed: %v", err)
	}
	if len(cfg.endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d (%+v)", len(cfg.endpoints), cfg.endpoints)
	}
	if cfg.endpoints[0].addr != "10.0.0.1:6330" || cfg.endpoints[0].host != "10.0.0.1" {
		t.Fatalf("unexpected endpoint[0]: %+v", cfg.endpoints[0])
	}
	if cfg.endpoints[1].addr != "10.0.0.2:6330" || cfg.endpoints[1].host != "10.0.0.2" {
		t.Fatalf("unexpected endpoint[1]: %+v", cfg.endpoints[1])
	}
	if cfg.endpoints[2].addr != "[::1]:6332" || cfg.endpoints[2].host != "::1" {
		t.Fatalf("unexpected endpoint[2]: %+v", cfg.endpoints[2])
	}
	if cfg.user != "alice" || cfg.password != "pw123" || cfg.database != "analytics" {
		t.Fatalf("unexpected credentials/db: user=%q db=%q", cfg.user, cfg.database)
	}

	// Empty endpoint entry must fail and redact password
	_, err = parseDSN("rustsql://alice:topsecret@10.0.0.1:6330,,10.0.0.2:6330/default")
	if err == nil {
		t.Fatalf("expected error for empty endpoint in multi-host DSN")
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("multi-host DSN error leaked password: %v", err)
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

func TestConnectConfigStopsOnCanceledCtxAndInvalidCAPEM(t *testing.T) {
	// 1. Canceled/expired context during endpoint 1 must stop failover before dialing endpoint 2.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ep1: %v", err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ep2: %v", err)
	}
	defer ln2.Close()

	ep2Accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln1.Accept()
		if err == nil {
			time.Sleep(300 * time.Millisecond)
			_ = conn.Close()
		}
	}()
	go func() {
		conn, err := ln2.Accept()
		if err == nil {
			ep2Accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	dsn := fmt.Sprintf("rustsql://root:root@%s,%s/default?timeout_ms=500", ln1.Addr().String(), ln2.Addr().String())
	_, err = Connect(ctx, dsn)
	if err == nil {
		t.Fatalf("expected error on expired ctx")
	}
	select {
	case <-ep2Accepted:
		t.Fatalf("connectConfig dialed endpoint 2 even though ctx was already canceled/expired")
	case <-time.After(80 * time.Millisecond):
	}

	// 2. Missing/invalid ca_pem must fail fast before dialing any endpoint.
	ln3, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ep3: %v", err)
	}
	defer ln3.Close()
	ep3Accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln3.Accept()
		if err == nil {
			ep3Accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	badCaDsn := fmt.Sprintf("rustsql://root:root@%s,%s/default?tls=require&ca_pem=/nonexistent/rustsql_missing_ca.pem", ln3.Addr().String(), ln2.Addr().String())
	_, err = Connect(context.Background(), badCaDsn)
	if err == nil {
		t.Fatalf("expected error for missing ca_pem")
	}
	select {
	case <-ep3Accepted:
		t.Fatalf("connectConfig dialed endpoint before validating ca_pem")
	case <-time.After(50 * time.Millisecond):
	}

	// 3. TLS certificate verification failure on endpoint 1 must fail fast without dialing endpoint 2.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "untrusted.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsLn1, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer tlsLn1.Close()
	go func() {
		conn, err := tlsLn1.Accept()
		if err == nil {
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
			_ = conn.Close()
		}
	}()

	ln4, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ep4: %v", err)
	}
	defer ln4.Close()
	ep4Accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln4.Accept()
		if err == nil {
			ep4Accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	untrustedDsn := fmt.Sprintf("rustsql://root:root@%s,%s/default?tls=require&timeout_ms=1000", tlsLn1.Addr().String(), ln4.Addr().String())
	_, err = Connect(context.Background(), untrustedDsn)
	if err == nil {
		t.Fatalf("expected TLS cert verification failure")
	}
	select {
	case <-ep4Accepted:
		t.Fatalf("connectConfig dialed endpoint 2 after TLS certificate verification failure on endpoint 1")
	case <-time.After(80 * time.Millisecond):
	}
}

func TestTlsPreferDoesNotDowngradeOnHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()

	// Caller ctx has a generous deadline (5s), while DSN timeout_ms is 80ms:
	// when the peer stalls the TLS handshake past 80ms, dialer.Timeout fires while ctx.Err() == nil.
	// tls=prefer MUST NOT downgrade to plaintext TCP and open a second connection!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dsn := fmt.Sprintf("rustsql://root:root@%s/default?tls=prefer&timeout_ms=80", ln.Addr().String())
	_, err = Connect(ctx, dsn)
	if err == nil {
		t.Fatalf("expected timeout error from stalled TLS peer")
	}

	// Drain accepted connections; exactly 1 connection (the timed-out TLS attempt) is allowed.
	accepted := 0
	timeout := time.After(150 * time.Millisecond)
drain:
	for {
		select {
		case c := <-conns:
			accepted++
			_ = c.Close()
		case <-timeout:
			break drain
		}
	}
	if accepted != 1 {
		t.Fatalf("tls=prefer downgraded to plaintext after handshake timeout: accepted %d connections (expected 1)", accepted)
	}
}

func TestTlsPreferDoesNotDowngradeOnTLSFatalAlert(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
			// Read ClientHello header and reply with a valid TLS 1.2 fatal handshake_failure alert.
			buf := make([]byte, 5)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			_ = c.Close()
		}
	}()

	dsn := fmt.Sprintf("rustsql://root:root@%s/default?tls=prefer&timeout_ms=1000", ln.Addr().String())
	_, err = Connect(context.Background(), dsn)
	if err == nil {
		t.Fatalf("expected error on TLS fatal alert")
	}

	accepted := 0
	timeout := time.After(150 * time.Millisecond)
drain:
	for {
		select {
		case <-conns:
			accepted++
		case <-timeout:
			break drain
		}
	}
	if accepted != 1 {
		t.Fatalf("tls=prefer downgraded to plaintext after TLS fatal alert: accepted %d connections (expected 1)", accepted)
	}
}
