package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"fluxnet/pkg/protocol"
)

func buildTestTarGz(t *testing.T, name string, payload []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0o755,
		Size: int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestValidateDownloadURLRepoLock(t *testing.T) {
	valid := []string{
		"https://github.com/bytetide-org/bytetide/releases/latest/download/manifest.json",
		"https://github.com/bytetide-org/bytetide/releases/download/v1.8.0/bytetide-agent-linux-amd64.tar.gz",
		"https://objects.githubusercontent.com/github-production-release-asset/123",
		"https://release-assets.githubusercontent.com/abc",
	}
	for _, u := range valid {
		if err := ValidateDownloadURLForRepo(u, "bytetide-org/bytetide", false); err != nil {
			t.Fatalf("expected valid GitHub URL %s, got %v", u, err)
		}
	}
	invalid := []string{
		"http://github.com/bytetide-org/bytetide/releases/latest/download/manifest.json",
		"https://github.com/attacker-org/evil-repo/releases/latest/download/manifest.json",
		"https://github.com/bytetide-org/bytetide/raw/main/manifest.json",
		"https://evil@github.com/bytetide-org/bytetide/releases/latest/download/manifest.json",
		"https://github.com:8443/bytetide-org/bytetide/releases/latest/download/manifest.json",
		"https://evil.example.com/bytetide-agent.tar.gz",
		"file:///etc/passwd",
		"http://127.0.0.1:8080/agent.tar.gz",
	}
	for _, u := range invalid {
		if err := ValidateDownloadURLForRepo(u, "bytetide-org/bytetide", false); err == nil {
			t.Fatalf("expected untrusted/wrong-repo URL %s to be rejected", u)
		}
	}
}

func TestPerformSignedManifestAntiTamperAndAntiDowngrade(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	archiveBytes, archiveSHA := buildTestTarGz(t, "bytetide-agent", []byte("NEW_BYTETIDE_BINARY_V180"))
	plat := PlatformKey()

	var srv *httptest.Server
	marshalSigned := func(m Manifest, signer ed25519.PrivateKey) ([]byte, []byte) {
		raw, _ := json.Marshal(m)
		if signer == nil {
			return raw, nil
		}
		sig := SignManifest(signer, raw)
		return raw, []byte(hex.EncodeToString(sig))
	}

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodManifest := Manifest{
			Version:    "v1.8.0",
			GitHubRepo: "test/bytetide",
			Assets: map[string]ManifestAsset{
				plat: {
					Filename: "bytetide-agent-" + plat + ".tar.gz",
					URL:      srv.URL + "/agent.tar.gz",
					SHA256:   archiveSHA,
					Size:     int64(len(archiveBytes)),
				},
			},
		}
		switch r.URL.Path {
		case "/manifest.json":
			raw, _ := marshalSigned(goodManifest, priv)
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			_, sig := marshalSigned(goodManifest, priv)
			_, _ = w.Write(sig)

		case "/wrong-sig.json":
			raw, _ := marshalSigned(goodManifest, wrongPriv)
			_, _ = w.Write(raw)
		case "/wrong-sig.json.sig":
			_, sig := marshalSigned(goodManifest, wrongPriv)
			_, _ = w.Write(sig)

		case "/unsigned.json":
			raw, _ := marshalSigned(goodManifest, nil)
			_, _ = w.Write(raw)

		case "/wrong-repo.json":
			badRepo := goodManifest
			badRepo.GitHubRepo = "attacker/evil"
			raw, _ := marshalSigned(badRepo, priv)
			_, _ = w.Write(raw)
		case "/wrong-repo.json.sig":
			badRepo := goodManifest
			badRepo.GitHubRepo = "attacker/evil"
			_, sig := marshalSigned(badRepo, priv)
			_, _ = w.Write(sig)

		case "/downgrade.json":
			oldM := goodManifest
			oldM.Version = "v1.4.0"
			raw, _ := marshalSigned(oldM, priv)
			_, _ = w.Write(raw)
		case "/downgrade.json.sig":
			oldM := goodManifest
			oldM.Version = "v1.4.0"
			_, sig := marshalSigned(oldM, priv)
			_, _ = w.Write(sig)

		case "/bad-sha.json":
			bad := goodManifest
			bad.Assets = map[string]ManifestAsset{
				plat: {
					Filename: "bytetide-agent-" + plat + ".tar.gz",
					URL:      srv.URL + "/agent.tar.gz",
					SHA256:   "0000000000000000000000000000000000000000000000000000000000000000",
					Size:     int64(len(archiveBytes)),
				},
			}
			raw, _ := marshalSigned(bad, priv)
			_, _ = w.Write(raw)
		case "/bad-sha.json.sig":
			bad := goodManifest
			bad.Assets = map[string]ManifestAsset{
				plat: {
					Filename: "bytetide-agent-" + plat + ".tar.gz",
					URL:      srv.URL + "/agent.tar.gz",
					SHA256:   "0000000000000000000000000000000000000000000000000000000000000000",
					Size:     int64(len(archiveBytes)),
				},
			}
			_, sig := marshalSigned(bad, priv)
			_, _ = w.Write(sig)

		case "/agent.tar.gz":
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "bytetide-agent")
	if err := os.WriteFile(exePath, []byte("OLD_BINARY_V170"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		CurrentVersion:       "1.7.0",
		GitHubRepo:           "test/bytetide",
		ExecutablePath:       exePath,
		ReleasePubKeys:       []ed25519.PublicKey{pub},
		AllowInsecureTestURL: true,
		SkipExecSmokeCheck:   true,
	}

	// 1. Missing signature must fail closed
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/unsigned.json"}, nil); err == nil {
		t.Fatal("expected unsigned manifest to be rejected")
	}
	// 2. Wrong signing key must fail closed
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/wrong-sig.json"}, nil); err == nil {
		t.Fatal("expected wrong-signature manifest to be rejected")
	}
	// 3. Mismatched github_repo in manifest must fail closed
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/wrong-repo.json"}, nil); err == nil {
		t.Fatal("expected mismatched github_repo manifest to be rejected")
	}
	// 4. Direct DownloadURL bypass must fail closed
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{DownloadURL: srv.URL + "/agent.tar.gz", SHA256: archiveSHA}, nil); err == nil {
		t.Fatal("expected direct unsigned download_url to be rejected")
	}
	// 5. Downgrade (even with remote Force: true) must fail closed unless AllowDowngradeOnForce is set
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/downgrade.json", Force: true}, nil); err == nil {
		t.Fatal("expected remote downgrade to be rejected")
	}
	// 6. Tampered SHA-256 even on signed manifest must fail closed
	if _, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/bad-sha.json"}, nil); err == nil {
		t.Fatal("expected tampered checksum upgrade to fail")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "OLD_BINARY_V170" {
		t.Fatalf("original binary was altered after failed checks: %q", string(got))
	}

	// 7. Same version without Force skips cleanly
	sameCfg := cfg
	sameCfg.CurrentVersion = "1.8.0"
	resSkip, err := Perform(context.Background(), sameCfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/manifest.json"}, nil)
	if err != nil || !resSkip.Skipped || resSkip.Upgraded {
		t.Fatalf("expected skip on same version, got res=%+v err=%v", resSkip, err)
	}

	// 8. Valid signed manifest + matching repo + valid SHA-256 swaps binary cleanly
	res, err := Perform(context.Background(), cfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/manifest.json"}, nil)
	if err != nil || !res.Upgraded || res.TargetVersion != "v1.8.0" {
		t.Fatalf("expected successful signed upgrade, got res=%+v err=%v", res, err)
	}
	got2, _ := os.ReadFile(exePath)
	if string(got2) != "NEW_BYTETIDE_BINARY_V180" {
		t.Fatalf("binary not swapped cleanly: %q", string(got2))
	}

	// 9. Local CLI manual downgrade with AllowDowngradeOnForce + Force succeeds
	manualCfg := cfg
	manualCfg.CurrentVersion = "1.8.0"
	manualCfg.AllowDowngradeOnForce = true
	resDown, err := Perform(context.Background(), manualCfg, protocol.UpgradePushPayload{ManifestURL: srv.URL + "/downgrade.json", Force: true}, nil)
	if err != nil || !resDown.Upgraded || resDown.TargetVersion != "v1.4.0" {
		t.Fatalf("expected manual forced downgrade to succeed, got res=%+v err=%v", resDown, err)
	}
}

func TestUpdaterFailsClosedWithoutPubKeysAndRollsBackUnhealthyUpgrade(t *testing.T) {
	// 1. Strict GitHub allowlist rejects business domains (byflx.com)
	for _, u := range []string{
		"https://byflx.com/releases/manifest.json",
		"https://edge.byflx.com/agent.tar.gz",
	} {
		if err := ValidateDownloadURLForRepo(u, "byflx/byflx", false); err == nil {
			t.Fatalf("expected business domain URL %s to be rejected by strict GitHub allowlist", u)
		}
	}

	// 2. Without embedded or configured Ed25519 pubkey, production Perform fails closed immediately
	if _, err := Perform(context.Background(), Config{
		CurrentVersion: "1.8.0",
		GitHubRepo:     "byflx/byflx",
	}, protocol.UpgradePushPayload{TargetVersion: "v1.9.0"}, nil); err == nil {
		t.Fatal("expected Perform without configured release pubkeys to fail closed")
	}

	// 3. Automatic .bak rollback after 2 startup failures, and cleanup on healthy confirmation
	dir := t.TempDir()
	dataDir := t.TempDir()
	exePath := filepath.Join(dir, "byflx-agent")
	newPath := filepath.Join(dir, "byflx-agent.new")
	if err := os.WriteFile(exePath, []byte("GOOD_V180"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte("BAD_V190_CRASH"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := atomicSwapBinary(exePath, newPath); err != nil {
		t.Fatalf("atomicSwapBinary failed: %v", err)
	}
	if err := RecordUpgradePending(dataDir, exePath, "v1.9.0"); err != nil {
		t.Fatalf("RecordUpgradePending: %v", err)
	}
	// First boot attempt increments failures to 1 (does not roll back yet)
	rolled, err := CheckAndRollbackIfUnhealthy(dataDir)
	if err != nil || rolled {
		t.Fatalf("first boot should not roll back yet: rolled=%v err=%v", rolled, err)
	}
	// Second crash boot triggers automatic .bak rollback!
	rolled, err = CheckAndRollbackIfUnhealthy(dataDir)
	if err != nil || !rolled {
		t.Fatalf("expected second unhealthy boot to roll back: rolled=%v err=%v", rolled, err)
	}
	restored, err := os.ReadFile(exePath)
	if err != nil || string(restored) != "GOOD_V180" {
		t.Fatalf("expected binary restored to GOOD_V180, got %q err=%v", string(restored), err)
	}

	// 4. Healthy confirmation removes .bak and upgrade.pending
	if err := os.WriteFile(newPath, []byte("GOOD_V191"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := atomicSwapBinary(exePath, newPath); err != nil {
		t.Fatal(err)
	}
	if err := RecordUpgradePending(dataDir, exePath, "v1.9.1"); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmUpgradeHealthy(dataDir); err != nil {
		t.Fatalf("ConfirmUpgradeHealthy: %v", err)
	}
	if _, err := os.Stat(exePath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("expected .bak removed after ConfirmUpgradeHealthy, got err=%v", err)
	}
}

func TestExtractBinaryToFileRejectsTraversalSymlinkAndCompanionFiles(t *testing.T) {
	dir := t.TempDir()

	// Build a zip containing: (1) traversal entry, (2) symlink entry, (3) .txt companion, (4) valid binary
	zipPath := filepath.Join(dir, "byflx-agent-windows-amd64.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	addZipEntry := func(name string, mode os.FileMode, content string) {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	addZipEntry("../byflx-agent.exe", 0o755, "EVIL_TRAVERSAL")
	addZipEntry("byflx-agent-link.exe", os.ModeSymlink|0o777, "/etc/passwd")
	addZipEntry("byflx-agent.txt", 0o644, "README_TEXT")
	addZipEntry("byflx-agent.exe", 0o755, "REAL_WINDOWS_BINARY")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	var out bytes.Buffer
	if err := extractBinaryToFile("https://github.com/GiaoDiao/ByFlx-Agent/releases/download/v1.8.0/byflx-agent-windows-amd64.zip", zipPath, &out); err != nil {
		t.Fatalf("extract zip failed: %v", err)
	}
	if out.String() != "REAL_WINDOWS_BINARY" {
		t.Fatalf("expected REAL_WINDOWS_BINARY, got %q", out.String())
	}

	// Archive with ONLY traversal entry must fail
	badZipPath := filepath.Join(dir, "bad.zip")
	bf, err := os.Create(badZipPath)
	if err != nil {
		t.Fatal(err)
	}
	bzw := zip.NewWriter(bf)
	w, _ := bzw.Create("../../byflx-agent.exe")
	_, _ = w.Write([]byte("TRAVERSAL"))
	_ = bzw.Close()
	_ = bf.Close()

	out.Reset()
	if err := extractBinaryToFile("https://example.com/bad.zip", badZipPath, &out); err == nil {
		t.Fatal("expected traversal-only zip archive to fail extraction")
	}

	// Dual embedded key rotation verification
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	orig1, orig2 := ReleasePubKey1Hex, ReleasePubKey2Hex
	defer func() {
		ReleasePubKey1Hex, ReleasePubKey2Hex = orig1, orig2
	}()
	ReleasePubKey1Hex = hex.EncodeToString(pub1)
	ReleasePubKey2Hex = hex.EncodeToString(pub2)
	keys := EmbeddedReleasePubKeys()
	if len(keys) != 2 {
		t.Fatalf("expected 2 embedded release pubkeys, got %d", len(keys))
	}
	raw := []byte(`{"version":"v1.8.1"}`)
	sig := SignManifest(priv2, raw)
	if err := VerifyManifestSignature(raw, []byte(hex.EncodeToString(sig)), keys); err != nil {
		t.Fatalf("expected secondary rotation key to verify manifest: %v", err)
	}
}
