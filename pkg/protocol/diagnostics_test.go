package protocol

import (
	"strings"
	"testing"
)

func TestProbeDiagnostic(t *testing.T) {
	if ProbeDiagnostic("") != "" {
		t.Fatal("successful probes must have no error")
	}
	for _, raw := range []string{
		"read tcp 192.0.2.5:1234->[2001:db8::1]:443: connection refused",
		"GET https://[2001:db8::1]:443/private?token=abc",
		"热切换端口失败: listen tcp 192.0.2.5:443",
		"probe write failed: 192.0.2.5: i/o timeout",
		"HTTP 401\n192.0.2.5",
		"TLS SPKI mismatch: 192.0.2.5",
	} {
		got := ProbeDiagnostic(raw)
		if got == "" || got != ProbeDiagnostic(got) || strings.ContainsAny(got, ":./\n") {
			t.Fatalf("unsafe or unstable display reason: %q", got)
		}
	}
}
