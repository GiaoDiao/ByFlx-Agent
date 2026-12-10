package wsclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// §13.1 #16 & §9.1: Production mode rejects ws://, accepts wss://; status.json + CheckHealth work with zero secrets.
func TestControlURLValidationAndHealthCheck(t *testing.T) {
	if err := ValidateControlServerURL("ws://example.com/ws/agent", false); err == nil {
		t.Fatalf("expected ws:// to be rejected in production mode")
	}
	if err := ValidateControlServerURL("wss://example.com/ws/agent", false); err != nil {
		t.Fatalf("expected wss:// to be accepted in production mode: %v", err)
	}
	if err := ValidateControlServerURL("ws://127.0.0.1:18080/ws/agent", true); err != nil {
		t.Fatalf("expected ws:// to be accepted in dev mode: %v", err)
	}

	dir := t.TempDir()
	WriteStatusSnapshot(dir, StatusSnapshot{
		NodeID: "node-test", Version: "1.8.0", Online: true, Reachability: "public",
	})
	if err := CheckHealth(dir); err != nil {
		t.Fatalf("CheckHealth failed on fresh online snapshot: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil {
		t.Fatalf("read status.json: %v", err)
	}
	lowerRaw := strings.ToLower(string(raw))
	if strings.Contains(lowerRaw, "byflx_key") || strings.Contains(lowerRaw, "flux_key") {
		t.Fatalf("status.json must not contain secrets")
	}
}
