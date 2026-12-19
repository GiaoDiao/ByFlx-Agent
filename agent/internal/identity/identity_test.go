package identity

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCorruptIdentityKeyFailsClosedWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "fluxnet.key")
	corruptBytes := []byte("corrupted-not-valid-hex-key\n")
	if err := os.WriteFile(keyPath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected corrupt fluxnet.key to fail closed")
	}
	got, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(corruptBytes) {
		t.Fatalf("corrupt fluxnet.key was silently overwritten: got %q", string(got))
	}
}

func TestCoordinatorSecretLifetime(t *testing.T) {
	dir := t.TempDir()
	load := func() *Identity {
		id, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := load()
	if !id.SecretRotatedAt().IsZero() {
		t.Fatal("initial secret used host date")
	}
	if err := os.WriteFile(filepath.Join(dir, "endpoint.meta.json"), []byte(`{"version":4,"rotated_at":"2099-01-01T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	id = load()
	server := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := id.InitSecretClock(server); err != nil {
		t.Fatal(err)
	}
	id = load()
	if err := id.InitSecretClock(server.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !id.SecretRotatedAt().Equal(server) {
		t.Fatal("restart reset the rotation baseline")
	}
	rotated := server.Add(24 * time.Hour)
	if _, v, err := id.RotateEndpointSecret(time.Minute, rotated); err != nil || v != 5 {
		t.Fatalf("rotation: v=%d err=%v", v, err)
	}
	if len(id.ActiveEndpointSecrets()) != 2 || id.prevSecretExp == id.prevSecretExp.Round(0) {
		t.Fatal("grace must retain monotonic time")
	}
	id.prevSecretExp = time.Now().Add(-time.Second)
	if len(id.ActiveEndpointSecrets()) != 1 {
		t.Fatal("expired secret still active")
	}
	if !load().SecretRotatedAt().Equal(rotated) {
		t.Fatal("coordinator rotation time not persisted")
	}
}
