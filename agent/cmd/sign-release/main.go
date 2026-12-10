// Command sign-release is a lightweight offline Ed25519 release packaging & signing CLI for ByFlx Agent.
//
// Usage:
//
//  1. Generate offline Ed25519 signing keypair:
//     sign-release -keygen -key-out release-signing.key -pub-out release-signing.pub
//
//  2. Package & sign a directory of release archives (generates SHA256SUMS, manifest.json, manifest.json.sig):
//     sign-release -dir ./dist -version v1.8.0 -repo GiaoDiao/ByFlx-Agent -key release-signing.key
//
//  3. Sign an existing manifest.json directly into manifest.json.sig:
//     sign-release -manifest ./dist/manifest.json -key release-signing.key
//
//  4. Verify manifest.json + manifest.json.sig offline (supports comma-separated pubkeys for rotation):
//     sign-release -verify -manifest ./dist/manifest.json -pub <64-hex[,64-hex2]-or-file>
//
//  5. Check that a private key matches at least one expected public key hex (for CI release gates):
//     sign-release -check-key -expect-pub <64-hex[,64-hex2]> [-key release-signing.key]
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"fluxnet/agent/internal/updater"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "sign-release error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign-release", flag.ContinueOnError)
	var (
		keygenMode   = fs.Bool("keygen", false, "Generate a fresh offline Ed25519 release signing keypair")
		checkKeyMode = fs.Bool("check-key", false, "Verify that the private key mathematically derives one of -expect-pub")
		verifyMode   = fs.Bool("verify", false, "Verify manifest.json against manifest.json.sig using Ed25519 public key(s)")
		manifestOnly = fs.Bool("manifest-only", false, "With -dir, generate SHA256SUMS and manifest.json without signing (prerelease only)")
		keyOutPath   = fs.String("key-out", "release-signing.key", "Output file path for generated Ed25519 private key (mode 0600)")
		pubOutPath   = fs.String("pub-out", "", "Optional output file path for generated Ed25519 public key hex")
		keyPath      = fs.String("key", "", "Path to Ed25519 private key file (hex seed or 64-byte privkey; fallback: AGENT_RELEASE_SIGNING_KEY env)")
		pubInput     = fs.String("pub", "", "Ed25519 public key hex (comma-separated for key rotation) or path to public key file (for -verify)")
		expectPub    = fs.String("expect-pub", "", "Expected Ed25519 public key hex(es), comma-separated; fails closed if signing key does not match")
		distDir      = fs.String("dir", "", "Directory containing byflx-agent-* release archives to package and sign")
		manifestPath = fs.String("manifest", "", "Path to manifest.json (when signing an existing manifest or verifying)")
		sigPath      = fs.String("sig", "", "Optional explicit signature output/input path (defaults to <manifest>.sig)")
		version      = fs.String("version", "", "Release tag version (e.g. v1.8.0) required with -dir")
		repo         = fs.String("repo", "GiaoDiao/ByFlx-Agent", "GitHub repository owner/repo for canonical release URLs")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *keygenMode {
		return handleKeygen(*keyOutPath, *pubOutPath, out)
	}
	if *checkKeyMode {
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		if strings.TrimSpace(*expectPub) == "" {
			return errors.New("-expect-pub is required for -check-key")
		}
		matchedHex, err := verifyPrivateKeyMatchesExpected(priv, *expectPub)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "OK: signing private key matches expected pubkey %s\n", matchedHex)
		return nil
	}
	if *verifyMode {
		mPath := strings.TrimSpace(*manifestPath)
		if mPath == "" {
			return errors.New("-manifest is required for -verify")
		}
		sPath := strings.TrimSpace(*sigPath)
		if sPath == "" {
			sPath = mPath + ".sig"
		}
		pubs, err := loadPublicKeys(*pubInput)
		if err != nil {
			return err
		}
		return verifyManifestFiles(mPath, sPath, pubs, out)
	}

	if *manifestOnly {
		if strings.TrimSpace(*distDir) == "" {
			return errors.New("-dir is required with -manifest-only")
		}
		return packageDirOnly(*distDir, *version, *repo, out)
	}

	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*expectPub) != "" {
		if _, err := verifyPrivateKeyMatchesExpected(priv, *expectPub); err != nil {
			return err
		}
	}

	if strings.TrimSpace(*distDir) != "" {
		return packageAndSignDir(*distDir, *version, *repo, priv, out)
	}

	mPath := strings.TrimSpace(*manifestPath)
	if mPath == "" {
		return errors.New("specify -keygen, -check-key, -verify, -dir <dist-dir>, or -manifest <manifest.json>")
	}
	sPath := strings.TrimSpace(*sigPath)
	if sPath == "" {
		sPath = mPath + ".sig"
	}
	return signManifestFile(mPath, sPath, priv, out)
}

func handleKeygen(keyOut, pubOut string, out io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	privHex := hex.EncodeToString(priv) + "\n"
	pubHex := hex.EncodeToString(pub)
	if err := os.MkdirAll(filepath.Dir(keyOut), 0o700); err != nil && filepath.Dir(keyOut) != "." {
		return err
	}
	if err := os.WriteFile(keyOut, []byte(privHex), 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if strings.TrimSpace(pubOut) != "" {
		if pubDir := filepath.Dir(pubOut); pubDir != "" && pubDir != "." {
			if err := os.MkdirAll(pubDir, 0o755); err != nil {
				return fmt.Errorf("mkdir public key dir: %w", err)
			}
		}
		if err := os.WriteFile(pubOut, []byte(pubHex+"\n"), 0o644); err != nil {
			return fmt.Errorf("write public key: %w", err)
		}
	}
	fmt.Fprintf(out, "Generated offline Ed25519 signing key -> %s (0600)\n", keyOut)
	fmt.Fprintf(out, "Public Key Hex (ReleasePubKey1Hex): %s\n", pubHex)
	fmt.Fprintf(out, "Build ldflags: -X fluxnet/agent/internal/updater.ReleasePubKey1Hex=%s\n", pubHex)
	return nil
}

func loadPrivateKey(keyPath string) (ed25519.PrivateKey, error) {
	var raw string
	if strings.TrimSpace(keyPath) != "" {
		b, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read private key %s: %w", keyPath, err)
		}
		raw = string(b)
	} else if envKey := strings.TrimSpace(os.Getenv("AGENT_RELEASE_SIGNING_KEY")); envKey != "" {
		raw = envKey
	} else {
		return nil, errors.New("missing private key: pass -key <file> or set AGENT_RELEASE_SIGNING_KEY")
	}
	raw = strings.TrimSpace(raw)
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode private key hex: %w", err)
	}
	switch len(b) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	default:
		return nil, fmt.Errorf("invalid ed25519 private key length %d (want 32-byte seed or 64-byte key)", len(b))
	}
}

func loadPublicKey(pubArg string) (ed25519.PublicKey, error) {
	pubArg = strings.TrimSpace(pubArg)
	if pubArg == "" {
		return nil, errors.New("missing -pub (64-char hex or public key file path)")
	}
	raw := pubArg
	if b, err := os.ReadFile(pubArg); err == nil {
		raw = strings.TrimSpace(string(b))
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key (expected 64 hex chars)")
	}
	return ed25519.PublicKey(b), nil
}

func loadPublicKeys(pubArg string) ([]ed25519.PublicKey, error) {
	pubArg = strings.TrimSpace(pubArg)
	if pubArg == "" {
		return nil, errors.New("missing -pub (64-char hex, comma-separated hex list, or public key file path)")
	}
	var keys []ed25519.PublicKey
	for _, part := range strings.Split(pubArg, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, err := loadPublicKey(part)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no valid ed25519 public keys supplied")
	}
	return keys, nil
}

func verifyPrivateKeyMatchesExpected(priv ed25519.PrivateKey, expectPubArg string) (string, error) {
	expectedKeys, err := loadPublicKeys(expectPubArg)
	if err != nil {
		return "", fmt.Errorf("invalid -expect-pub: %w", err)
	}
	derived := priv.Public().(ed25519.PublicKey)
	derivedHex := hex.EncodeToString(derived)
	for _, exp := range expectedKeys {
		if derived.Equal(exp) {
			return derivedHex, nil
		}
	}
	return "", fmt.Errorf("signing private key pubkey %s does not match any expected pubkey in -expect-pub", derivedHex)
}

func extractPlatformKeyFromFilename(filename string) (string, bool) {
	lower := strings.ToLower(filename)
	var rest string
	switch {
	case strings.HasPrefix(lower, "byflx-agent-"):
		rest = lower[len("byflx-agent-"):]
	case strings.HasPrefix(lower, "bytetide-agent-"):
		rest = lower[len("bytetide-agent-"):]
	default:
		return "", false
	}
	for _, ext := range []string{".tar.gz", ".tgz", ".zip"} {
		if strings.HasSuffix(rest, ext) {
			plat := strings.TrimSuffix(rest, ext)
			if strings.Count(plat, "-") == 1 && !strings.HasPrefix(plat, "-") && !strings.HasSuffix(plat, "-") {
				return plat, true
			}
		}
	}
	return "", false
}

func hashFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func packageDirManifest(dir, version, repo string) (string, int, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return "", 0, errors.New("-version is required with -dir (e.g. v1.8.0)")
	}
	if strings.ContainsAny(version, "/\\ \t\r\n") || strings.Contains(version, "..") {
		return "", 0, fmt.Errorf("invalid -version %q", version)
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if repo == "" || strings.Count(repo, "/") != 1 {
		return "", 0, fmt.Errorf("invalid -repo %q (expected owner/repo)", repo)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, fmt.Errorf("read dir %s: %w", dir, err)
	}

	assets := make(map[string]updater.ManifestAsset)
	var sumLines []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		plat, ok := extractPlatformKeyFromFilename(name)
		if !ok {
			continue
		}
		shaHex, size, err := hashFileSHA256(filepath.Join(dir, name))
		if err != nil {
			return "", 0, fmt.Errorf("hash %s: %w", name, err)
		}
		assetURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, version, name)
		assets[plat] = updater.ManifestAsset{
			Filename: name,
			URL:      assetURL,
			SHA256:   shaHex,
			Size:     size,
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s", shaHex, name))
	}
	if len(assets) == 0 {
		return "", 0, fmt.Errorf("no release archives matching byflx-agent-<os>-<arch>.(tar.gz|zip) found in %s", dir)
	}
	sort.Strings(sumLines)

	sumsPath := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte(strings.Join(sumLines, "\n")+"\n"), 0o644); err != nil {
		return "", 0, fmt.Errorf("write SHA256SUMS: %w", err)
	}

	manifest := updater.Manifest{
		Version:    version,
		GitHubRepo: repo,
		Assets:     assets,
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", 0, err
	}
	rawManifest = append(rawManifest, '\n')
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, rawManifest, 0o644); err != nil {
		return "", 0, fmt.Errorf("write manifest.json: %w", err)
	}
	return manifestPath, len(assets), nil
}

func packageDirOnly(dir, version, repo string, out io.Writer) error {
	manifestPath, count, err := packageDirManifest(dir, version, repo)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Generated %s and SHA256SUMS (assets=%d, unsigned)\n", manifestPath, count)
	return nil
}

func packageAndSignDir(dir, version, repo string, priv ed25519.PrivateKey, out io.Writer) error {
	manifestPath, _, err := packageDirManifest(dir, version, repo)
	if err != nil {
		return err
	}
	return signManifestFile(manifestPath, manifestPath+".sig", priv, out)
}

func signManifestFile(manifestPath, sigPath string, priv ed25519.PrivateKey, out io.Writer) error {
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	var m updater.Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil || len(m.Assets) == 0 {
		return fmt.Errorf("invalid manifest.json in %s", manifestPath)
	}
	sig := updater.SignManifest(priv, rawManifest)
	sigHex := hex.EncodeToString(sig)
	pub := priv.Public().(ed25519.PublicKey)
	if err := updater.VerifyManifestSignature(rawManifest, []byte(sigHex), []ed25519.PublicKey{pub}); err != nil {
		return fmt.Errorf("self-verification failed: %w", err)
	}
	if sigDir := filepath.Dir(sigPath); sigDir != "" && sigDir != "." {
		if err := os.MkdirAll(sigDir, 0o755); err != nil {
			return fmt.Errorf("mkdir signature dir: %w", err)
		}
	}
	if err := os.WriteFile(sigPath, []byte(sigHex+"\n"), 0o644); err != nil {
		return fmt.Errorf("write signature %s: %w", sigPath, err)
	}
	fmt.Fprintf(out, "Signed %s -> %s (assets=%d, pubkey=%s)\n", manifestPath, sigPath, len(m.Assets), hex.EncodeToString(pub))
	return nil
}

func verifyManifestFiles(manifestPath, sigPath string, pubs []ed25519.PublicKey, out io.Writer) error {
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	if err := updater.VerifyManifestSignature(rawManifest, sigRaw, pubs); err != nil {
		return err
	}
	fmt.Fprintf(out, "OK: %s signature verified against %d trusted pubkey(s) (primary=%s)\n", manifestPath, len(pubs), hex.EncodeToString(pubs[0])[:16])
	return nil
}
