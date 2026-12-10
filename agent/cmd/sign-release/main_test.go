package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fluxnet/agent/internal/updater"
)

func TestSignReleaseKeygenPackageSignAndVerify(t *testing.T) {
	workDir := t.TempDir()
	keyPath := filepath.Join(workDir, "release.key")
	pubPath := filepath.Join(workDir, "release.pub")
	distDir := filepath.Join(workDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Keygen
	var buf bytes.Buffer
	if err := run([]string{"-keygen", "-key-out", keyPath, "-pub-out", pubPath}, &buf); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pubHexRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := strings.TrimSpace(string(pubHexRaw))
	if len(pubHex) != ed25519.PublicKeySize*2 {
		t.Fatalf("unexpected pubkey hex length: %d", len(pubHex))
	}

	// 2. Create dummy release archives in distDir
	if err := os.WriteFile(filepath.Join(distDir, "byflx-agent-linux-amd64.tar.gz"), []byte("linux-amd64-archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "byflx-agent-windows-amd64.zip"), []byte("windows-amd64-archive"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Package & sign directory -> SHA256SUMS + manifest.json + manifest.json.sig
	buf.Reset()
	if err := run([]string{"-dir", distDir, "-version", "v1.9.0", "-repo", "byflx/byflx", "-key", keyPath}, &buf); err != nil {
		t.Fatalf("package & sign failed: %v", err)
	}

	manifestPath := filepath.Join(distDir, "manifest.json")
	sigPath := filepath.Join(distDir, "manifest.json.sig")
	sumsPath := filepath.Join(distDir, "SHA256SUMS")

	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m updater.Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.Version != "v1.9.0" || m.GitHubRepo != "byflx/byflx" || len(m.Assets) != 2 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if _, ok := m.Assets["linux-amd64"]; !ok {
		t.Fatalf("missing linux-amd64 asset in manifest: %+v", m.Assets)
	}
	if _, err := os.Stat(sumsPath); err != nil {
		t.Fatalf("SHA256SUMS missing: %v", err)
	}

	// 4. Verify via CLI -verify and directly via updater.VerifyManifestSignature
	buf.Reset()
	if err := run([]string{"-verify", "-manifest", manifestPath, "-pub", pubPath}, &buf); err != nil {
		t.Fatalf("-verify failed: %v", err)
	}
	pubBytes, _ := hex.DecodeString(pubHex)
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := updater.VerifyManifestSignature(rawManifest, sigRaw, []ed25519.PublicKey{pubBytes}); err != nil {
		t.Fatalf("updater.VerifyManifestSignature failed: %v", err)
	}

	// 5. Tampering manifest.json MUST fail verification
	tampered := bytes.ReplaceAll(rawManifest, []byte("v1.9.0"), []byte("v1.9.9"))
	if err := os.WriteFile(manifestPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-verify", "-manifest", manifestPath, "-pub", pubHex}, &buf); err == nil {
		t.Fatal("expected tampered manifest to fail -verify")
	}
}

func TestSignReleaseCheckKeyRotationAndManifestOnly(t *testing.T) {
	workDir := t.TempDir()
	key1 := filepath.Join(workDir, "k1.key")
	pub1File := filepath.Join(workDir, "k1.pub")
	key2 := filepath.Join(workDir, "k2.key")
	pub2File := filepath.Join(workDir, "k2.pub")

	var buf bytes.Buffer
	if err := run([]string{"-keygen", "-key-out", key1, "-pub-out", pub1File}, &buf); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-keygen", "-key-out", key2, "-pub-out", pub2File}, &buf); err != nil {
		t.Fatal(err)
	}
	pub1Raw, _ := os.ReadFile(pub1File)
	pub2Raw, _ := os.ReadFile(pub2File)
	pub1 := strings.TrimSpace(string(pub1Raw))
	pub2 := strings.TrimSpace(string(pub2Raw))

	// Check-key matches primary or secondary in comma-separated list
	buf.Reset()
	if err := run([]string{"-check-key", "-key", key1, "-expect-pub", pub1}, &buf); err != nil {
		t.Fatalf("-check-key primary failed: %v", err)
	}
	buf.Reset()
	if err := run([]string{"-check-key", "-key", key2, "-expect-pub", pub1 + "," + pub2}, &buf); err != nil {
		t.Fatalf("-check-key secondary failed: %v", err)
	}
	// Mismatched key MUST fail closed
	if err := run([]string{"-check-key", "-key", key2, "-expect-pub", pub1}, &buf); err == nil {
		t.Fatal("expected mismatched -check-key to fail closed")
	}

	// -manifest-only generates SHA256SUMS + manifest.json without signing key
	distDir := filepath.Join(workDir, "dist-unsigned")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "byflx-agent-linux-amd64.tar.gz"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := run([]string{"-dir", distDir, "-version", "v1.9.0-rc.1", "-repo", "GiaoDiao/ByFlx-Agent", "-manifest-only"}, &buf); err != nil {
		t.Fatalf("-manifest-only failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(distDir, "manifest.json")); err != nil {
		t.Fatalf("manifest.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(distDir, "manifest.json.sig")); !os.IsNotExist(err) {
		t.Fatalf("manifest.json.sig should not exist in -manifest-only mode")
	}

	// Sign with -expect-pub mismatch fails closed; matching comma list succeeds and verifies with comma list
	if err := run([]string{"-dir", distDir, "-version", "v1.9.0-rc.1", "-repo", "GiaoDiao/ByFlx-Agent", "-key", key2, "-expect-pub", pub1}, &buf); err == nil {
		t.Fatal("expected -dir with mismatched -expect-pub to fail")
	}
	if err := run([]string{"-dir", distDir, "-version", "v1.9.0-rc.1", "-repo", "GiaoDiao/ByFlx-Agent", "-key", key2, "-expect-pub", pub1 + "," + pub2}, &buf); err != nil {
		t.Fatalf("-dir with matched -expect-pub failed: %v", err)
	}
	if err := run([]string{"-verify", "-manifest", filepath.Join(distDir, "manifest.json"), "-pub", pub1 + "," + pub2}, &buf); err != nil {
		t.Fatalf("-verify with rotated comma pubkeys failed: %v", err)
	}

	// Nested -pub-out directory creation, 32-byte seed env fallback, and invalid -version path traversal rejection
	nestedKey := filepath.Join(workDir, "nested", "priv.key")
	nestedPub := filepath.Join(workDir, "nested-pub", "sub", "pub.hex")
	if err := run([]string{"-keygen", "-key-out", nestedKey, "-pub-out", nestedPub}, &buf); err != nil {
		t.Fatalf("nested keygen failed: %v", err)
	}
	fullPrivHexRaw, err := os.ReadFile(nestedKey)
	if err != nil {
		t.Fatal(err)
	}
	seedHex := strings.TrimSpace(string(fullPrivHexRaw))[:64]
	t.Setenv("AGENT_RELEASE_SIGNING_KEY", seedHex)
	if err := run([]string{"-check-key", "-expect-pub", nestedPub}, &buf); err != nil {
		t.Fatalf("32-byte seed env fallback -check-key failed: %v", err)
	}
	if err := run([]string{"-dir", distDir, "-version", "../evil", "-repo", "GiaoDiao/ByFlx-Agent", "-manifest-only"}, &buf); err == nil {
		t.Fatal("expected invalid -version with path traversal to fail")
	}
}
