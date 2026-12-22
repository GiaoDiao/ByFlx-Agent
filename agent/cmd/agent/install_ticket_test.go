package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fluxnet/pkg/protocol"
)

func TestNativeInstallCodeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	// PowerShell pipes a line ending. A reinstall must replace the old code
	// without changing case, even if only one character differs.
	for _, code := range []string{"Ab3Xy9Z", "ab3Xy9Z"} {
		if err := prepareBinding(dir, strings.NewReader(code+"\r\n")); err != nil {
			t.Fatal(err)
		}
		if got, err := loadInstallTicket(dir, false); err != nil || got != code {
			t.Fatal("native installer changed the pairing code", err)
		}
	}
}

func TestDockerInstallTicketLifecycle(t *testing.T) {
	dir := t.TempDir()
	first := "BF" + strings.Repeat("a", 64)
	second := "BF" + strings.Repeat("b", 64)
	read := func(env, want string) {
		t.Helper()
		t.Setenv("BYFLX_TICKET", env)
		got, err := loadInstallTicket(dir, true)
		if err != nil || got != want || os.Getenv("BYFLX_TICKET") != "" {
			t.Fatalf("unexpected Docker enrollment state: %v", err)
		}
	}
	read(first, first)
	mac, _ := hex.DecodeString(first[2:])
	read(protocol.EncodeInstallTicket(mac), first) // Same pending account, new spelling.
	if err := os.WriteFile(filepath.Join(dir, "fluxnet.key"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	read("", first) // Pending installation survives a restart or Compose startup.
	if _, err := loadInstallTicket(dir, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BYFLX_TICKET", second)
	if _, err := loadInstallTicket(dir, true); err == nil {
		t.Fatal("a pending account ticket must not be replaced")
	}
	path := filepath.Join(dir, "install.ticket")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mac, _ = hex.DecodeString(second[2:])
	compact := protocol.EncodeInstallTicket(mac)
	read(compact, compact)
	read(second, compact)
	read("", compact)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("Docker restart did not preserve the fixed ticket")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	read("Ax3eP8W", "Ax3eP8W")
	read("Ax3eP8W", "Ax3eP8W") // Pending: retry before the first auth_ack.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	read("Ax3eP8W", "") // Successful bind: reconnect by identity, even after expiry.
	read("n2W8qJ9", "n2W8qJ9")
	read("F76se3B", "F76se3B") // Explicit new command replaces an expired pending code.
	read("", "F76se3B")
}

func TestDockerInstallTicketFailsClosed(t *testing.T) {
	dir := t.TempDir()
	for _, invalid := range []string{"", strings.Repeat("a", 32), "BF" + strings.Repeat("a", 30), "BF" + strings.Repeat("z", 64)} {
		t.Setenv("BYFLX_TICKET", invalid)
		if _, err := loadInstallTicket(dir, true); err == nil || (invalid != "" && strings.Contains(err.Error(), invalid)) {
			t.Fatal("missing, malformed or account key accepted or echoed")
		}
	}
	t.Setenv("BYFLX_TICKET", "BF"+strings.Repeat("a", 64))
	if _, err := loadInstallTicket(dir, false); err == nil {
		t.Fatal("native install should ignore the Docker environment")
	}
	if err := os.WriteFile(filepath.Join(dir, "quota.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadInstallTicket(dir, true); err == nil {
		t.Fatal("must not replace a missing node identity")
	}
	if _, err := os.Stat(filepath.Join(dir, "install.ticket")); !os.IsNotExist(err) {
		t.Fatal("rejected ticket persisted")
	}
}
