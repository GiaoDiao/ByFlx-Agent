package updater

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"fluxnet/pkg/protocol"
)

const (
	maxArchiveBytes         = 100 * 1024 * 1024 // 100 MiB archive safety cap
	maxExtractedBinaryBytes = 64 * 1024 * 1024  // 64 MiB extracted binary safety cap
	streamCopyBufSize       = 32 * 1024         // 32 KiB fixed buffer to prevent 192M OOM
	upgradePendingFilename  = "upgrade.pending"
)

// Embedded offline release signing Ed25519 public keys (hex-encoded 32 bytes each).
// Supports 2 slots for seamless key rotation; injected at build time via -ldflags in release-agent.yml.
var (
	ReleasePubKey1Hex = ""
	ReleasePubKey2Hex = ""
)

var trustedGitHubAssetHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

type ManifestAsset struct {
	Filename string `json:"filename"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

type Manifest struct {
	Version    string                   `json:"version"`
	GitHubRepo string                   `json:"github_repo"`
	Assets     map[string]ManifestAsset `json:"assets"`
}

type Config struct {
	CurrentVersion        string
	GitHubRepo            string
	DataDir               string              // optional data dir for upgrade.pending rollback tracking
	ExecutablePath        string              // optional override (defaults to os.Executable())
	ReleasePubKeys        []ed25519.PublicKey // optional explicit override; defaults to embedded ReleasePubKey1Hex/2Hex
	AllowDowngradeOnForce bool                // true ONLY for local CLI `-upgrade -upgrade-force`; MUST be false for remote upgrade_push
	AllowUnsignedForTest  bool                // test-only: permits manifests without .sig when no pubkeys are configured
	AllowInsecureTestURL  bool                // test-only: permits local loopback httptest URLs
	SkipExecSmokeCheck    bool                // test-only: skips running "<newbin> -version"
}

// UpgradePendingState tracks an in-flight self-upgrade until the new binary confirms healthy online status.
type UpgradePendingState struct {
	ExePath       string    `json:"exe_path"`
	BakPath       string    `json:"bak_path"`
	TargetVersion string    `json:"target_version"`
	CreatedAt     time.Time `json:"created_at"`
	Failures      int       `json:"failures"`
}

type Result struct {
	Upgraded      bool
	Skipped       bool
	TargetVersion string
	ExePath       string
	Message       string
}

// PlatformKey returns the canonical GitHub release asset platform key (e.g. "linux-amd64").
func PlatformKey() string {
	goos := runtime.GOOS
	arch := runtime.GOARCH
	if goos == "linux" && arch == "arm" {
		arch = "armv7"
	}
	return goos + "-" + arch
}

// EmbeddedReleasePubKeys parses any build-time embedded Ed25519 release signing public keys.
func EmbeddedReleasePubKeys() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, rawHex := range []string{ReleasePubKey1Hex, ReleasePubKey2Hex} {
		rawHex = strings.TrimSpace(rawHex)
		if rawHex == "" {
			continue
		}
		b, err := hex.DecodeString(rawHex)
		if err == nil && len(b) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(b))
		}
	}
	return keys
}

// SignManifest creates a domain-separated Ed25519 signature over raw manifest.json bytes.
func SignManifest(priv ed25519.PrivateKey, rawManifest []byte) []byte {
	msg := canonicalManifestSigPayload(rawManifest)
	return ed25519.Sign(priv, msg)
}

func canonicalManifestSigPayload(rawManifest []byte) []byte {
	const domain = "BYTETIDE_AGENT_MANIFEST_V1:"
	out := make([]byte, 0, len(domain)+len(rawManifest))
	out = append(out, []byte(domain)...)
	out = append(out, rawManifest...)
	return out
}

// ParseManifestSignature accepts raw 64-byte binary, 128-char hex, or base64 Ed25519 signatures.
func ParseManifestSignature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SignatureSize*2 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	return nil, errors.New("invalid manifest signature encoding")
}

// VerifyManifestSignature verifies that rawManifest was signed by at least one trusted offline release key.
// Supports both domain-separated signatures and raw-bytes Ed25519 signatures for tooling interoperability.
func VerifyManifestSignature(rawManifest, sigRaw []byte, pubKeys []ed25519.PublicKey) error {
	if len(pubKeys) == 0 {
		return errors.New("no trusted release signing public keys configured")
	}
	sig, err := ParseManifestSignature(sigRaw)
	if err != nil {
		return err
	}
	domPayload := canonicalManifestSigPayload(rawManifest)
	for _, pub := range pubKeys {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pub, domPayload, sig) || ed25519.Verify(pub, rawManifest, sig) {
			return nil
		}
	}
	return errors.New("manifest Ed25519 signature verification failed")
}

// ValidateDownloadURL enforces HTTPS + trusted GitHub hosts (compatible wrapper; prefers ValidateDownloadURLForRepo).
func ValidateDownloadURL(rawURL string, allowLoopbackHTTP bool) error {
	return ValidateDownloadURLForRepo(rawURL, "", allowLoopbackHTTP)
}

// ValidateDownloadURLForRepo enforces HTTPS, trusted GitHub release hosts, and strict owner/repo path locking (§7).
func ValidateDownloadURLForRepo(rawURL, expectedRepo string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return errors.New("invalid upgrade URL")
	}
	host := strings.ToLower(u.Hostname())
	if allowLoopbackHTTP {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() && (u.Scheme == "http" || u.Scheme == "https") {
			return nil
		}
		if host == "localhost" && (u.Scheme == "http" || u.Scheme == "https") {
			return nil
		}
	}
	if u.Scheme != "https" {
		return fmt.Errorf("upgrade URL must use https (got %q)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("upgrade URL must not contain userinfo")
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("upgrade URL port %q is not allowed (only default 443)", port)
	}
	if !trustedGitHubAssetHosts[host] {
		return fmt.Errorf("upgrade host %q is not in trusted GitHub allowlist", host)
	}
	repo := strings.Trim(strings.TrimSpace(expectedRepo), "/")
	if host == "github.com" {
		cleanPath := filepath.ToSlash(u.Path)
		if strings.Contains(cleanPath, "..") {
			return errors.New("invalid path traversal in upgrade URL")
		}
		if repo != "" {
			wantPrefix := "/" + strings.ToLower(repo) + "/releases/"
			if !strings.HasPrefix(strings.ToLower(cleanPath), wantPrefix) {
				return fmt.Errorf("upgrade URL path %q does not match locked repository %q", cleanPath, repo)
			}
		}
	}
	return nil
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(v), "v")
}

func parseSemverCore(v string) ([3]int, bool) {
	v = normalizeVersion(v)
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// CompareSemver returns -1 if a < b, 0 if a == b, +1 if a > b (core major.minor.patch).
func CompareSemver(a, b string) (int, bool) {
	pa, okA := parseSemverCore(a)
	pb, okB := parseSemverCore(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1, true
		}
		if pa[i] > pb[i] {
			return 1, true
		}
	}
	return 0, true
}

// DefaultManifestURL builds the canonical GitHub Releases manifest URL for a repo & version.
func DefaultManifestURL(repo, targetVersion string) string {
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if repo == "" {
		repo = "GiaoDiao/ByFlx-Agent"
	}
	ver := strings.TrimSpace(targetVersion)
	if ver == "" || strings.EqualFold(ver, "latest") {
		return fmt.Sprintf("https://github.com/%s/releases/latest/download/manifest.json", repo)
	}
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/manifest.json", repo, ver)
}

func manifestSigURL(manifestURL string) string {
	if idx := strings.Index(manifestURL, "?"); idx >= 0 {
		return manifestURL[:idx] + ".sig" + manifestURL[idx:]
	}
	return manifestURL + ".sig"
}

func newSecureHTTPClient(expectedRepo string, allowLoopbackHTTP bool) *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			return ValidateDownloadURLForRepo(req.URL.String(), expectedRepo, allowLoopbackHTTP)
		},
	}
}

// Perform downloads, verifies Ed25519 manifest signature + locked repo + anti-downgrade + SHA-256 + -version smoke-test,
// and atomically installs a new Agent binary (§7).
func Perform(ctx context.Context, cfg Config, req protocol.UpgradePushPayload, report func(stage, msg string)) (Result, error) {
	if report == nil {
		report = func(string, string) {}
	}
	expectedRepo := strings.Trim(strings.TrimSpace(cfg.GitHubRepo), "/")
	if expectedRepo == "" {
		expectedRepo = "GiaoDiao/ByFlx-Agent"
	}
	pubKeys := cfg.ReleasePubKeys
	if len(pubKeys) == 0 {
		pubKeys = EmbeddedReleasePubKeys()
	}
	if !cfg.AllowUnsignedForTest && len(pubKeys) == 0 {
		return Result{}, errors.New("refusing upgrade: no trusted offline Ed25519 release signing public keys configured")
	}

	client := newSecureHTTPClient(expectedRepo, cfg.AllowInsecureTestURL)

	targetVer := strings.TrimSpace(req.TargetVersion)
	downloadURL := strings.TrimSpace(req.DownloadURL)
	expectedSHA := strings.ToLower(strings.TrimSpace(req.SHA256))

	// §7 Anti-tampering: remote upgrade_push cannot bypass signed manifest verification via raw DownloadURL.
	if downloadURL != "" && !cfg.AllowUnsignedForTest {
		return Result{}, errors.New("refusing direct unverified download_url: signed release manifest is required")
	}

	if downloadURL == "" {
		manifestURL := strings.TrimSpace(req.ManifestURL)
		if manifestURL == "" {
			manifestURL = DefaultManifestURL(expectedRepo, targetVer)
		}
		if err := ValidateDownloadURLForRepo(manifestURL, expectedRepo, cfg.AllowInsecureTestURL); err != nil {
			return Result{}, err
		}
		report("downloading", "fetching signed release manifest from GitHub")
		rawManifest, m, err := fetchManifest(ctx, client, manifestURL)
		if err != nil {
			return Result{}, fmt.Errorf("fetch manifest: %w", err)
		}
		// §7 Verify offline Ed25519 release signature (.sig)
		if len(pubKeys) > 0 || !cfg.AllowUnsignedForTest {
			report("verifying", "verifying offline Ed25519 release signature")
			sigURL := manifestSigURL(manifestURL)
			if err := ValidateDownloadURLForRepo(sigURL, expectedRepo, cfg.AllowInsecureTestURL); err != nil {
				return Result{}, fmt.Errorf("invalid manifest signature URL: %w", err)
			}
			sigRaw, err := fetchSignature(ctx, client, sigURL)
			if err != nil {
				return Result{}, fmt.Errorf("fetch manifest signature: %w", err)
			}
			if err := VerifyManifestSignature(rawManifest, sigRaw, pubKeys); err != nil {
				return Result{}, err
			}
		}
		// §7 Verify manifest repository matches locked repository
		if m.GitHubRepo == "" || !strings.EqualFold(strings.Trim(m.GitHubRepo, "/"), expectedRepo) {
			return Result{}, fmt.Errorf("manifest github_repo %q does not match locked repo %q", m.GitHubRepo, expectedRepo)
		}
		if m.Version != "" {
			targetVer = m.Version
		}
		// §7 Anti-downgrade & idempotency check
		if cmp, ok := CompareSemver(targetVer, cfg.CurrentVersion); ok {
			if cmp < 0 && !(req.Force && cfg.AllowDowngradeOnForce) {
				return Result{}, fmt.Errorf("refusing downgrade from %s to %s (manual -upgrade -upgrade-force required)", cfg.CurrentVersion, targetVer)
			}
			if cmp == 0 && !req.Force {
				report("skipped", "already running target version "+targetVer)
				return Result{Skipped: true, TargetVersion: targetVer, Message: "already up to date"}, nil
			}
		} else if !req.Force && targetVer != "" && normalizeVersion(targetVer) == normalizeVersion(cfg.CurrentVersion) {
			report("skipped", "already running target version "+targetVer)
			return Result{Skipped: true, TargetVersion: targetVer, Message: "already up to date"}, nil
		}

		plat := PlatformKey()
		asset, ok := m.Assets[plat]
		if !ok {
			return Result{}, fmt.Errorf("no release asset found for platform %s", plat)
		}
		downloadURL = asset.URL
		expectedSHA = strings.ToLower(strings.TrimSpace(asset.SHA256))
	} else {
		if cmp, ok := CompareSemver(targetVer, cfg.CurrentVersion); ok {
			if cmp < 0 && !(req.Force && cfg.AllowDowngradeOnForce) {
				return Result{}, fmt.Errorf("refusing downgrade from %s to %s", cfg.CurrentVersion, targetVer)
			}
			if cmp == 0 && !req.Force {
				report("skipped", "already running target version "+targetVer)
				return Result{Skipped: true, TargetVersion: targetVer, Message: "already up to date"}, nil
			}
		}
	}

	if err := ValidateDownloadURLForRepo(downloadURL, expectedRepo, cfg.AllowInsecureTestURL); err != nil {
		return Result{}, err
	}
	if len(expectedSHA) != 64 {
		return Result{}, errors.New("refusing unverified upgrade: valid 64-hex SHA-256 digest is required")
	}
	if _, err := hex.DecodeString(expectedSHA); err != nil {
		return Result{}, errors.New("invalid expected SHA-256 hex")
	}

	exePath := cfg.ExecutablePath
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return Result{}, fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = resolved
		}
	}

	exeDir := filepath.Dir(exePath)

	report("downloading", "downloading verified archive "+filepath.Base(downloadURL))
	archivePath, actualSHA, err := downloadAndHashToFile(ctx, client, downloadURL, exeDir)
	if err != nil {
		return Result{}, fmt.Errorf("download archive: %w", err)
	}
	defer os.Remove(archivePath)

	report("verifying", "verifying SHA-256 checksum")
	if actualSHA != expectedSHA {
		return Result{}, fmt.Errorf("SHA-256 checksum mismatch: expected %s got %s", expectedSHA, actualSHA)
	}

	report("installing", "extracting and validating new binary")
	tmpFile, err := os.CreateTemp(exeDir, ".byflx-upgrade-*")
	if err != nil {
		return Result{}, fmt.Errorf("create temp binary in %s: %w", exeDir, err)
	}
	tmpPath := tmpFile.Name()
	if runtime.GOOS == "windows" {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		tmpPath = tmpPath + ".exe"
		tmpFile, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return Result{}, fmt.Errorf("create temp windows binary: %w", err)
		}
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := extractBinaryToFile(downloadURL, archivePath, tmpFile); err != nil {
		_ = tmpFile.Close()
		return Result{}, fmt.Errorf("extract binary: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return Result{}, fmt.Errorf("sync temp binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return Result{}, err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil && runtime.GOOS != "windows" {
		return Result{}, fmt.Errorf("chmod temp binary: %w", err)
	}

	if !cfg.SkipExecSmokeCheck {
		checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		out, err := exec.CommandContext(checkCtx, tmpPath, "-version").CombinedOutput()
		cancel()
		if err != nil {
			return Result{}, fmt.Errorf("new binary failed -version check: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	if err := atomicSwapBinary(exePath, tmpPath); err != nil {
		return Result{}, fmt.Errorf("swap binary: %w", err)
	}
	cleanupTmp = false
	if cfg.DataDir != "" {
		_ = RecordUpgradePending(cfg.DataDir, exePath, targetVer)
	}

	report("restarting", "upgrade installed ("+targetVer+"); restarting agent")
	return Result{
		Upgraded:      true,
		TargetVersion: targetVer,
		ExePath:       exePath,
		Message:       "upgraded successfully to " + targetVer,
	}, nil
}

func fetchManifest(ctx context.Context, client *http.Client, manifestURL string) ([]byte, *Manifest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "ByFlx-Agent-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("manifest HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, err
	}
	if len(m.Assets) == 0 {
		return nil, nil, errors.New("manifest has no assets")
	}
	return raw, &m, nil
}

func fetchSignature(ctx context.Context, client *http.Client, sigURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sigURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ByFlx-Agent-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest signature HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4096))
}

// downloadAndHashToFile streams the archive directly to a temporary file in destDir while computing SHA-256,
// keeping peak memory flat (32 KiB buffer) even under systemd MemoryMax=192M (HD-P0-16).
func downloadAndHashToFile(ctx context.Context, client *http.Client, rawURL, destDir string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "ByFlx-Agent-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("archive HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(destDir, ".byflx-dl-*.tmp")
	if err != nil {
		return "", "", fmt.Errorf("create temp archive: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, streamCopyBufSize)
	written, err := io.CopyBuffer(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, maxArchiveBytes+1), buf)
	if err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if written > maxArchiveBytes {
		_ = tmp.Close()
		return "", "", errors.New("archive exceeds 100 MiB safety limit")
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	cleanup = false
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func copyStreamBounded(dst io.Writer, src io.Reader, limit int64) error {
	buf := make([]byte, streamCopyBufSize)
	n, err := io.CopyBuffer(dst, io.LimitReader(src, limit+1), buf)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("extracted agent binary is empty")
	}
	if n > limit {
		return fmt.Errorf("extracted binary exceeds %d MiB safety limit", limit/(1024*1024))
	}
	return nil
}

func isSafeArchiveEntryPath(name string) bool {
	if name == "" {
		return false
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(norm, "/") {
		return false
	}
	// Reject Windows drive-letter paths (e.g. "C:/...")
	if len(norm) >= 2 && norm[1] == ':' {
		return false
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func isAgentBinaryName(name string) bool {
	if !isSafeArchiveEntryPath(name) {
		return false
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	base := strings.ToLower(norm)
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	if !(strings.HasPrefix(base, "byflx-agent") || strings.HasPrefix(base, "bytetide-agent") || strings.HasPrefix(base, "fluxnet-agent")) {
		return false
	}
	// Reject non-executable companion files (e.g. .txt, .md, .sig, .sha256, .json)
	for _, badExt := range []string{".txt", ".md", ".sig", ".sha256", ".json", ".yml", ".yaml", ".sh", ".ps1"} {
		if strings.HasSuffix(base, badExt) {
			return false
		}
	}
	return true
}

// extractBinaryToFile streams the agent binary directly from archivePath to dst without buffering the full archive or binary in RAM.
func extractBinaryToFile(rawURL, archivePath string, dst io.Writer) error {
	lower := strings.ToLower(rawURL)
	if idx := strings.Index(lower, "?"); idx >= 0 {
		lower = lower[:idx]
	}
	if strings.HasSuffix(lower, ".zip") {
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			mode := f.Mode()
			// Reject directories, symlinks, and non-regular entries; also guard against path traversal in archive names.
			if f.FileInfo().IsDir() || mode&os.ModeSymlink != 0 || (mode != 0 && !mode.IsRegular()) || !isAgentBinaryName(f.Name) {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			copyErr := copyStreamBounded(dst, rc, maxExtractedBinaryBytes)
			_ = rc.Close()
			return copyErr
		}
		return errors.New("agent binary not found inside zip archive")
	}

	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		f, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if hdr.Typeflag != tar.TypeReg || !isAgentBinaryName(hdr.Name) {
				continue
			}
			return copyStreamBounded(dst, tr, maxExtractedBinaryBytes)
		}
		return errors.New("agent binary not found inside tar.gz archive")
	}

	// Fallback: raw standalone binary
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	return copyStreamBounded(dst, f, maxExtractedBinaryBytes)
}

func copyFileStreaming(srcPath, dstPath string, perm os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	buf := make([]byte, streamCopyBufSize)
	if _, err := io.CopyBuffer(dst, src, buf); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	return dst.Close()
}

// atomicSwapBinary swaps newPath into exePath while retaining exePath+".bak" with zero full-file RAM copy.
// The .bak file is kept until ConfirmUpgradeHealthy succeeds, enabling automatic rollback on restart failure (HD-P0-16).
func atomicSwapBinary(exePath, newPath string) error {
	bakPath := exePath + ".bak"
	_ = os.Remove(bakPath)

	if runtime.GOOS == "windows" {
		if _, err := os.Stat(exePath); err == nil {
			if err := os.Rename(exePath, bakPath); err != nil {
				return err
			}
		}
		if err := os.Rename(newPath, exePath); err != nil {
			_ = os.Rename(bakPath, exePath)
			return err
		}
		return nil
	}

	if _, err := os.Stat(exePath); err == nil {
		if linkErr := os.Link(exePath, bakPath); linkErr != nil {
			_ = copyFileStreaming(exePath, bakPath, 0o755)
		}
	}
	if err := os.Rename(newPath, exePath); err != nil {
		if _, statErr := os.Stat(bakPath); statErr == nil {
			_ = os.Rename(bakPath, exePath)
		}
		return err
	}
	return nil
}

// RollbackBinary atomically restores exePath+".bak" back to exePath after an abnormal upgrade restart.
func RollbackBinary(exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		return errors.New("empty executable path")
	}
	bakPath := exePath + ".bak"
	if _, err := os.Stat(bakPath); err != nil {
		return fmt.Errorf("rollback backup %s not found: %w", bakPath, err)
	}
	if runtime.GOOS == "windows" {
		failedPath := exePath + ".failed"
		_ = os.Remove(failedPath)
		if _, err := os.Stat(exePath); err == nil {
			if err := os.Rename(exePath, failedPath); err != nil {
				return err
			}
		}
		if err := os.Rename(bakPath, exePath); err != nil {
			_ = os.Rename(failedPath, exePath)
			return err
		}
		_ = os.Remove(failedPath)
		return nil
	}
	return os.Rename(bakPath, exePath)
}

func upgradePendingPath(dataDir string) string {
	return filepath.Join(dataDir, upgradePendingFilename)
}

func writeUpgradePending(dataDir string, st UpgradePendingState) error {
	if dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, ".upgrade-pending-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, upgradePendingPath(dataDir))
}

// RecordUpgradePending persists a pending-upgrade marker so repeated crashes on startup trigger automatic .bak rollback.
func RecordUpgradePending(dataDir, exePath, targetVersion string) error {
	return writeUpgradePending(dataDir, UpgradePendingState{
		ExePath:       exePath,
		BakPath:       exePath + ".bak",
		TargetVersion: targetVersion,
		CreatedAt:     time.Now().UTC(),
		Failures:      0,
	})
}

// CheckAndRollbackIfUnhealthy checks whether a pending upgrade has repeatedly crashed before reaching healthy online status.
// If failures reach >= 2, it restores .bak and clears upgrade.pending so the supervisor restarts the previous known-good binary.
func CheckAndRollbackIfUnhealthy(dataDir string) (bool, error) {
	if dataDir == "" {
		return false, nil
	}
	p := upgradePendingPath(dataDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var st UpgradePendingState
	if err := json.Unmarshal(raw, &st); err != nil || st.ExePath == "" {
		_ = os.Remove(p)
		return false, nil
	}
	st.Failures++
	if st.Failures >= 2 {
		if err := RollbackBinary(st.ExePath); err != nil {
			return false, err
		}
		_ = os.Remove(p)
		return true, nil
	}
	return false, writeUpgradePending(dataDir, st)
}

// ConfirmUpgradeHealthy clears the upgrade.pending marker and removes the retained .bak binary once the upgraded Agent is online.
func ConfirmUpgradeHealthy(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	p := upgradePendingPath(dataDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st UpgradePendingState
	if json.Unmarshal(raw, &st) == nil {
		if st.BakPath != "" {
			_ = os.Remove(st.BakPath)
		}
		if st.ExePath != "" {
			_ = os.Remove(st.ExePath + ".bak")
			_ = os.Remove(st.ExePath + ".failed")
		}
	}
	return os.Remove(p)
}
