package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"fluxnet/pkg/protocol"
)

const maxPinnedCoordinatorKeys = 2

func atomicWriteFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".byflx-id-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	syncDirBestEffort(dir)
	return nil
}

func syncDirBestEffort(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func tightenFileMode0600(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(path, 0o600)
	}
}

type endpointSecretMeta struct {
	Version   int       `json:"version"`
	RotatedAt time.Time `json:"rotated_at"`
}

// Identity manages the node's long-lived Ed25519 identity key, separate ECDSA P-256 (or custom)
// transport TLS certificate, rotatable 32-byte endpoint_secret, and Coordinator pubkey pin (§4.2, §4.7).
type Identity struct {
	NewlyCreated bool
	DataDir      string
	PublicKey    ed25519.PublicKey
	PrivateKey   ed25519.PrivateKey
	NodeID       string
	PubKeyHex    string

	// LegacyTLSCert is retained only for transitional fallback when dialing pre-v1.8 legacy listeners.
	TLSCert tls.Certificate

	mu sync.RWMutex
	// Endpoint secret state (current + grace-period previous)
	endpointSecret []byte
	secretVersion  int
	secretRotated  time.Time
	prevSecret     []byte
	prevSecretExp  time.Time

	// Transport TLS certificate state (ECDSA P-256 self-signed or BYOC custom)
	serverCert     tls.Certificate
	clientCert     tls.Certificate
	tlsSPKI        [32]byte
	tlsNotAfter    time.Time
	tlsBindingSig  []byte
	tlsCertMode    string // "self_signed" | "custom"
	customCertFile string
	customKeyFile  string
	customCertMod  time.Time
	tlsCertPath    string
	tlsKeyPath     string
}

// LoadOrCreate loads or initializes all node cryptographic material using self-signed ECDSA P-256 transport TLS.
func LoadOrCreate(dataDir string) (*Identity, error) {
	return LoadOrCreateWithOptions(dataDir, "", "")
}

// LoadOrCreateWithOptions loads or initializes the node identity, endpoint secret, and transport TLS cert
// (supporting optional bring-your-own-certificate mode via customCertFile & customKeyFile per §4.7.5).
func LoadOrCreateWithOptions(dataDir, customCertFile, customKeyFile string) (*Identity, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir data dir: %w", err)
	}
	keyPath := filepath.Join(dataDir, "fluxnet.key")

	var priv ed25519.PrivateKey
	if raw, err := os.ReadFile(keyPath); err == nil {
		tightenFileMode0600(keyPath)
		b, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(b) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("corrupt identity key %s (refusing to overwrite; restore from backup or remove manually)", keyPath)
		}
		priv = ed25519.PrivateKey(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read fluxnet.key: %w", err)
	}
	newlyCreated := len(priv) == 0
	if newlyCreated {
		_, p, _, err := protocol.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		priv = p
		if err := atomicWriteFile0600(keyPath, []byte(hex.EncodeToString(priv)+"\n")); err != nil {
			return nil, fmt.Errorf("write fluxnet.key: %w", err)
		}
	}

	pub := priv.Public().(ed25519.PublicKey)
	legacyCert, err := protocol.GenerateNodeTLSCert(priv)
	if err != nil {
		return nil, fmt.Errorf("generate legacy tls cert: %w", err)
	}

	id := &Identity{
		NewlyCreated:   newlyCreated,
		DataDir:        dataDir,
		PublicKey:      pub,
		PrivateKey:     priv,
		NodeID:         protocol.DeriveNodeID(pub),
		PubKeyHex:      hex.EncodeToString(pub),
		TLSCert:        legacyCert,
		customCertFile: strings.TrimSpace(customCertFile),
		customKeyFile:  strings.TrimSpace(customKeyFile),
		tlsCertPath:    filepath.Join(dataDir, "tls.crt"),
		tlsKeyPath:     filepath.Join(dataDir, "tls.key"),
	}

	if err := id.initEndpointSecret(); err != nil {
		return nil, err
	}
	if err := id.initTransportCerts(); err != nil {
		return nil, err
	}
	return id, nil
}

func (id *Identity) initEndpointSecret() error {
	secPath := filepath.Join(id.DataDir, "endpoint.key")
	metaPath := filepath.Join(id.DataDir, "endpoint.meta.json")

	var secret []byte
	if raw, err := os.ReadFile(secPath); err == nil {
		tightenFileMode0600(secPath)
		b, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(b) == 32 {
			secret = b
		}
	}
	var meta endpointSecretMeta
	if raw, err := os.ReadFile(metaPath); err == nil {
		tightenFileMode0600(metaPath)
		_ = json.Unmarshal(raw, &meta)
	}
	if len(secret) != 32 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return fmt.Errorf("generate endpoint.key: %w", err)
		}
		if err := atomicWriteFile0600(secPath, []byte(hex.EncodeToString(secret)+"\n")); err != nil {
			return fmt.Errorf("write endpoint.key: %w", err)
		}
		if meta.Version < 1 {
			meta.Version = 1
		}
		meta.RotatedAt = time.Now().UTC()
		if raw, err := json.Marshal(meta); err == nil {
			_ = atomicWriteFile0600(metaPath, raw)
		}
	}
	if meta.Version < 1 {
		meta.Version = 1
	}
	if meta.RotatedAt.IsZero() {
		meta.RotatedAt = time.Now().UTC()
	}

	id.mu.Lock()
	id.endpointSecret = secret
	id.secretVersion = meta.Version
	id.secretRotated = meta.RotatedAt
	id.mu.Unlock()
	return nil
}

func (id *Identity) initTransportCerts() error {
	if id.customCertFile != "" && id.customKeyFile != "" {
		srvCert, spki, notAfter, err := protocol.LoadCustomTLSCert(id.customCertFile, id.customKeyFile)
		if err != nil {
			return fmt.Errorf("load custom TLS cert: %w", err)
		}
		var modTime time.Time
		if st, err := os.Stat(id.customCertFile); err == nil {
			modTime = st.ModTime()
		}
		id.mu.Lock()
		id.serverCert = srvCert
		id.clientCert = srvCert
		id.tlsSPKI = spki
		id.tlsNotAfter = notAfter
		id.tlsBindingSig = protocol.SignTLSBinding(id.PrivateKey, spki, notAfter.Unix())
		id.tlsCertMode = "custom"
		id.customCertMod = modTime
		id.mu.Unlock()
		return nil
	}

	// Self-signed de-fingerprinted ECDSA P-256 cert (rotate if missing or < 7 days left)
	cert, spki, notAfter, err := protocol.LoadCustomTLSCert(id.tlsCertPath, id.tlsKeyPath)
	if err != nil || time.Until(notAfter) < 7*24*time.Hour {
		cert, spki, notAfter, err = protocol.GenerateTransportTLSCert(id.tlsCertPath, id.tlsKeyPath)
		if err != nil {
			return fmt.Errorf("generate transport TLS cert: %w", err)
		}
	}
	id.mu.Lock()
	id.serverCert = cert
	id.clientCert = cert
	id.tlsSPKI = spki
	id.tlsNotAfter = notAfter
	id.tlsBindingSig = protocol.SignTLSBinding(id.PrivateKey, spki, notAfter.Unix())
	id.tlsCertMode = "self_signed"
	id.mu.Unlock()
	return nil
}

// CurrentEndpointSecret returns a copy of the current 32-byte endpoint secret and its version.
func (id *Identity) CurrentEndpointSecret() ([]byte, int) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	cp := make([]byte, len(id.endpointSecret))
	copy(cp, id.endpointSecret)
	return cp, id.secretVersion
}

// SecretRotatedAt returns the persisted timestamp of the last endpoint secret rotation.
func (id *Identity) SecretRotatedAt() time.Time {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.secretRotated
}

// ActiveEndpointSecrets returns all currently valid secrets (current + grace-period previous if unexpired).
func (id *Identity) ActiveEndpointSecrets(now time.Time) [][]byte {
	id.mu.RLock()
	defer id.mu.RUnlock()
	out := make([][]byte, 0, 2)
	if len(id.endpointSecret) == 32 {
		cp := make([]byte, 32)
		copy(cp, id.endpointSecret)
		out = append(out, cp)
	}
	if len(id.prevSecret) == 32 && now.Before(id.prevSecretExp) {
		cp := make([]byte, 32)
		copy(cp, id.prevSecret)
		out = append(out, cp)
	}
	return out
}

// RotateEndpointSecret generates a fresh 32-byte endpoint secret, increments version, persists it (0600),
// and retains the previous secret for the configured grace window (§4.2).
func (id *Identity) RotateEndpointSecret(grace time.Duration) ([]byte, int, error) {
	if grace <= 0 {
		grace = 10 * time.Minute
	}
	next := make([]byte, 32)
	if _, err := rand.Read(next); err != nil {
		return nil, 0, err
	}

	id.mu.Lock()
	nextVer := id.secretVersion + 1
	old := id.endpointSecret
	id.prevSecret = old
	id.prevSecretExp = time.Now().UTC().Add(grace)
	id.endpointSecret = next
	id.secretVersion = nextVer
	id.secretRotated = time.Now().UTC()
	meta := endpointSecretMeta{Version: nextVer, RotatedAt: id.secretRotated}
	id.mu.Unlock()

	if err := atomicWriteFile0600(filepath.Join(id.DataDir, "endpoint.key"), []byte(hex.EncodeToString(next)+"\n")); err != nil {
		return nil, 0, err
	}
	if raw, err := json.Marshal(meta); err == nil {
		_ = atomicWriteFile0600(filepath.Join(id.DataDir, "endpoint.meta.json"), raw)
	}
	cp := make([]byte, 32)
	copy(cp, next)
	return cp, nextVer, nil
}

// ServerTLSCert is passed to tls.Config.GetCertificate so cert rotation takes effect live with zero downtime.
func (id *Identity) ServerTLSCert(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	id.mu.RLock()
	c := id.serverCert
	id.mu.RUnlock()
	return &c, nil
}

// ClientTLSCert returns the transport certificate used for outbound data-plane dialing.
func (id *Identity) ClientTLSCert() tls.Certificate {
	id.mu.RLock()
	c := id.clientCert
	id.mu.RUnlock()
	return c
}

// TLSMeta returns the current server transport SPKI SHA-256 hex, Ed25519 binding signature hex, expiry Unix sec, and mode.
func (id *Identity) TLSMeta() (spkiHex, sigHex string, notAfterUnix int64, mode string) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return hex.EncodeToString(id.tlsSPKI[:]), hex.EncodeToString(id.tlsBindingSig), id.tlsNotAfter.Unix(), id.tlsCertMode
}

// ClientTLSSPKIHex returns the SPKI SHA-256 hex of the outbound client certificate (same as server cert in self_signed mode).
func (id *Identity) ClientTLSSPKIHex() string {
	id.mu.RLock()
	cli := id.clientCert
	mode := id.tlsCertMode
	srvSPKI := id.tlsSPKI
	id.mu.RUnlock()
	if mode != "custom" || cli.Leaf == nil {
		return hex.EncodeToString(srvSPKI[:])
	}
	if spki, err := protocol.ComputeCertSPKISHA256(cli.Leaf); err == nil {
		return hex.EncodeToString(spki[:])
	}
	return hex.EncodeToString(srvSPKI[:])
}

// RotateTransportCert regenerates the self-signed ECDSA P-256 certificate and re-signs its Ed25519 binding (§4.7.4 #5).
func (id *Identity) RotateTransportCert() (bool, error) {
	id.mu.RLock()
	mode := id.tlsCertMode
	certPath := id.tlsCertPath
	keyPath := id.tlsKeyPath
	id.mu.RUnlock()
	if mode == "custom" {
		return id.ReloadCustomCertIfChanged()
	}
	cert, spki, notAfter, err := protocol.GenerateTransportTLSCert(certPath, keyPath)
	if err != nil {
		return false, err
	}
	sig := protocol.SignTLSBinding(id.PrivateKey, spki, notAfter.Unix())
	id.mu.Lock()
	id.serverCert = cert
	id.clientCert = cert
	id.tlsSPKI = spki
	id.tlsNotAfter = notAfter
	id.tlsBindingSig = sig
	id.mu.Unlock()
	return true, nil
}

// ReloadCustomCertIfChanged checks custom cert mtime/SPKI and hot-reloads on renewal (§4.7.5).
func (id *Identity) ReloadCustomCertIfChanged() (bool, error) {
	id.mu.RLock()
	mode := id.tlsCertMode
	certFile := id.customCertFile
	keyFile := id.customKeyFile
	prevSPKI := id.tlsSPKI
	id.mu.RUnlock()
	if mode != "custom" || certFile == "" || keyFile == "" {
		return false, nil
	}
	cert, spki, notAfter, err := protocol.LoadCustomTLSCert(certFile, keyFile)
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare(prevSPKI[:], spki[:]) == 1 {
		return false, nil
	}
	var modTime time.Time
	if st, err := os.Stat(certFile); err == nil {
		modTime = st.ModTime()
	}
	sig := protocol.SignTLSBinding(id.PrivateKey, spki, notAfter.Unix())
	id.mu.Lock()
	id.serverCert = cert
	id.clientCert = cert
	id.tlsSPKI = spki
	id.tlsNotAfter = notAfter
	id.tlsBindingSig = sig
	id.customCertMod = modTime
	id.mu.Unlock()
	return true, nil
}

// ParseCoordinatorPins parses one or more 64-hex Ed25519 Coordinator public keys separated by
// commas or whitespace/newlines (backward-compatible with single-key coordinator.pin files).
func ParseCoordinatorPins(raw string) ([]string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" {
			continue
		}
		b, err := hex.DecodeString(f)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid pinned coordinator pubkey hex %q", f[:min(12, len(f))])
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

func matchAnyPin(pubHex string, pins []string) bool {
	for _, p := range pins {
		if subtle.ConstantTimeCompare([]byte(pubHex), []byte(p)) == 1 {
			return true
		}
	}
	return false
}

// LoadPinnedCoordinatorPubKeys reads all currently pinned Coordinator public key hex strings from coordinator.pin.
func LoadPinnedCoordinatorPubKeys(dataDir string) ([]string, error) {
	if dataDir == "" {
		return nil, nil
	}
	pinPath := filepath.Join(dataDir, "coordinator.pin")
	raw, err := os.ReadFile(pinPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	tightenFileMode0600(pinPath)
	pins, err := ParseCoordinatorPins(string(raw))
	if err != nil || len(pins) == 0 {
		return nil, fmt.Errorf("corrupt coordinator.pin %s (refusing to trust unpinned key)", pinPath)
	}
	return pins, nil
}

// VerifyOrPinCoordinatorPubKey enforces TOFU / explicit Coordinator signing public key pinning (§4.7.6).
// Supports multi-pubkey pins in both COORD_PUBKEY_PIN (comma-separated) and coordinator.pin (newline/comma-separated),
// while remaining 100% backward-compatible with legacy single-key coordinator.pin files.
func VerifyOrPinCoordinatorPubKey(dataDir, pubHex, envPin string) error {
	pubHex = strings.ToLower(strings.TrimSpace(pubHex))
	rawPub, err := hex.DecodeString(pubHex)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return errors.New("invalid coordinator public key hex")
	}
	if strings.TrimSpace(envPin) != "" {
		pins, err := ParseCoordinatorPins(envPin)
		if err != nil || len(pins) == 0 {
			return fmt.Errorf("invalid COORD_PUBKEY_PIN configuration: %v", err)
		}
		if !matchAnyPin(pubHex, pins) {
			return fmt.Errorf("coordinator pubkey mismatch against COORD_PUBKEY_PIN (got %s want one of %d pinned keys)", pubHex[:12], len(pins))
		}
		return nil
	}
	if dataDir == "" {
		return nil
	}
	pinPath := filepath.Join(dataDir, "coordinator.pin")
	existing, err := os.ReadFile(pinPath)
	if err == nil {
		tightenFileMode0600(pinPath)
		pins, parseErr := ParseCoordinatorPins(string(existing))
		if parseErr != nil || len(pins) == 0 {
			return fmt.Errorf("corrupt coordinator.pin %s: refusing connection to prevent MITM/hijack", pinPath)
		}
		if !matchAnyPin(pubHex, pins) {
			return fmt.Errorf("coordinator pubkey changed unexpectedly (pinned %s got %s); refusing connection to prevent MITM/hijack", pins[0][:12], pubHex[:12])
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read coordinator.pin: %w", err)
	}
	return atomicWriteFile0600(pinPath, []byte(pubHex+"\n"))
}

// RotatePinnedCoordinatorPubKey verifies the old key's signature over newPub before atomically updating
// coordinator.pin with a rolling multi-pubkey set (new primary + previous grace key, capped at 2) (§4.7.6).
func RotatePinnedCoordinatorPubKey(dataDir, oldPubHex, newPubHex, sigHex string) error {
	oldPubHex = strings.ToLower(strings.TrimSpace(oldPubHex))
	newPubHex = strings.ToLower(strings.TrimSpace(newPubHex))
	oldPub, err := hex.DecodeString(oldPubHex)
	if err != nil || len(oldPub) != ed25519.PublicKeySize {
		return errors.New("invalid old coordinator pubkey")
	}
	newPub, err := hex.DecodeString(newPubHex)
	if err != nil || len(newPub) != ed25519.PublicKeySize {
		return errors.New("invalid new coordinator pubkey")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid rotation signature")
	}
	if !protocol.VerifyCoordKeyRotation(oldPub, newPub, sig) {
		return errors.New("coordinator key rotation signature verification failed")
	}
	if dataDir == "" {
		return nil
	}
	pinPath := filepath.Join(dataDir, "coordinator.pin")
	existingPins, err := LoadPinnedCoordinatorPubKeys(dataDir)
	if err != nil {
		return err
	}
	if len(existingPins) > 0 && !matchAnyPin(oldPubHex, existingPins) {
		return errors.New("coordinator key rotation rejected: signing old key is not in coordinator.pin")
	}
	nextPins := []string{newPubHex}
	if oldPubHex != newPubHex && maxPinnedCoordinatorKeys > 1 {
		nextPins = append(nextPins, oldPubHex)
	}
	return atomicWriteFile0600(pinPath, []byte(strings.Join(nextPins, "\n")+"\n"))
}
