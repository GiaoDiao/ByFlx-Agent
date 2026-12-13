package identity

import (
	"os"
	"path/filepath"
	"testing"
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
