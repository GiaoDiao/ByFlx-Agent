package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	read(second, second)
	read("", second)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("Docker restart did not preserve the fixed ticket")
	}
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
