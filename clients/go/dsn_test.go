package rustsql

import (
	"strings"
	"testing"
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
