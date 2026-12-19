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
	Version         int       `json:"version"`
	RotatedAt       time.Time `json:"rotated_at"`
	CoordinatorTime bool      `json:"coordinator_time,omitempty"`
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
		meta.RotatedAt = time.Time{}
		meta.CoordinatorTime = false
		if raw, err := json.Marshal(meta); err == nil {
			_ = atomicWriteFile0600(metaPath, raw)
		}
	}
	if meta.Version < 1 {
		meta.Version = 1
	}
	if !meta.CoordinatorTime {
		// Legacy metadata used the host date and may be far in the future.
		meta.RotatedAt = time.Time{}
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

	// Defer age-based rotation until the coordinator supplies the current time.
	cert, spki, notAfter, err := protocol.LoadCustomTLSCert(id.tlsCertPath, id.tlsKeyPath)
	if err != nil {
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

// InitSecretClock establishes a persistent baseline only after authenticated sync.
func (id *Identity) InitSecretClock(now time.Time) error {
	id.mu.Lock()
	defer id.mu.Unlock()
	if !id.secretRotated.IsZero() && !id.secretRotated.After(now) {
		return nil
	}
	if err := id.saveSecretTime(id.secretVersion, now); err != nil {
		return err
	}
	id.secretRotated = now.UTC()
	return nil
}

func (id *Identity) saveSecretTime(version int, now time.Time) error {
	raw, err := json.Marshal(endpointSecretMeta{Version: version, RotatedAt: now.UTC(), CoordinatorTime: true})
	if err != nil {
		return err
	}
	return atomicWriteFile0600(filepath.Join(id.DataDir, "endpoint.meta.json"), raw)
}

// SecretRotatedAt returns the persisted timestamp of the last endpoint secret rotation.
func (id *Identity) SecretRotatedAt() time.Time {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.secretRotated
}

// ActiveEndpointSecrets returns all currently valid secrets (current + grace-period previous if unexpired).
func (id *Identity) ActiveEndpointSecrets() [][]byte {
	id.mu.RLock()
	defer id.mu.RUnlock()
	out := make([][]byte, 0, 2)
	if len(id.endpointSecret) == 32 {
		cp := make([]byte, 32)
		copy(cp, id.endpointSecret)
		out = append(out, cp)
	}
	if len(id.prevSecret) == 32 && time.Until(id.prevSecretExp) > 0 {
		cp := make([]byte, 32)
		copy(cp, id.prevSecret)
		out = append(out, cp)
	}
	return out
}

// RotateEndpointSecret generates a fresh 32-byte endpoint secret, increments version, persists it (0600),
// and retains the previous secret for the configured grace window (§4.2).
func (id *Identity) RotateEndpointSecret(grace time.Duration, now time.Time) ([]byte, int, error) {
	if grace <= 0 {
		grace = 10 * time.Minute
	}
	next := make([]byte, 32)
	if _, err := rand.Read(next); err != nil {
		return nil, 0, err
	}

	id.mu.Lock()
	defer id.mu.Unlock()
	nextVer := id.secretVersion + 1
	if err := atomicWriteFile0600(filepath.Join(id.DataDir, "endpoint.key"), []byte(hex.EncodeToString(next)+"\n")); err != nil {
		return nil, 0, err
	}
	id.prevSecret = id.endpointSecret
	// Keep the monotonic reading: UTC conversion would discard it. Previous
	// secrets live only in memory and must expire after exactly one grace period.
	id.prevSecretExp = time.Now().Add(grace)
	id.endpointSecret = next
	id.secretVersion = nextVer
	id.secretRotated = now.UTC()
	_ = id.saveSecretTime(nextVer, now)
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
	return id.RotateTransportCertAt(time.Now().UTC())
}

func (id *Identity) RotateTransportCertAt(now time.Time) (bool, error) {
	id.mu.RLock()
	mode := id.tlsCertMode
	certPath := id.tlsCertPath
	keyPath := id.tlsKeyPath
	id.mu.RUnlock()
	if mode == "custom" {
		return id.ReloadCustomCertIfChanged()
	}
	cert, spki, notAfter, err := protocol.GenerateTransportTLSCertAt(certPath, keyPath, now)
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
