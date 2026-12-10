package main

import (
	"strings"
	"testing"
)

func TestClientHelloLineDoesNotEmitDnsWireFrame(t *testing.T) {
	line, ok := clientHelloLine(42, clientHelloMetadata{
		SNI:       "example.test",
		ALPN:      "h2",
		JA4:       "t13d1516h2_8daaf6152771_02713d6af862",
		JA3Hash:   "ja3-hash",
		Transport: "tls",
	})
	if !ok {
		t.Fatal("expected clientHelloLine to accept a valid SNI")
	}
	if !strings.HasPrefix(line, "H\t42\t") {
		t.Fatalf("unexpected line: %q", line)
	}
	if strings.HasPrefix(line, "D\t") || strings.Contains(line, "\nD\t") {
		t.Fatalf("clientHelloLine must not double-count SNI as DNS_WIRE: %q", line)
	}
}

func TestClientHelloLineRejectsEmptyIdentity(t *testing.T) {
	if line, ok := clientHelloLine(0, clientHelloMetadata{SNI: "example.test"}); ok || line != "" {
		t.Fatalf("flow id 0 must be rejected, got %q", line)
	}
	if line, ok := clientHelloLine(1, clientHelloMetadata{}); ok || line != "" {
		t.Fatalf("empty SNI/JA4 must be rejected, got %q", line)
	}
}
