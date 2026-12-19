package protocol

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

const (
	ALPNData   = "fluxnet-data/1"
	ALPNProbe  = "fluxnet-probe/1"
	ALPNHTTP11 = "http/1.1"

	signDomainTLSBind     = "BT-TLS-BIND-v1"
	certValidityClockSkew = 5 * time.Minute
)

// GenerateTransportTLSCert generates a de-fingerprinted self-signed ECDSA P-256 TLS certificate (§4.7.4).
// The certificate uses a random innocuous hostname CN/SAN (zero product names or NodeIDs) and 90-day validity.
// If certPath and keyPath are non-empty, it persists PEM files with 0600 permissions.
func GenerateTransportTLSCert(certPath, keyPath string) (tls.Certificate, [32]byte, time.Time, error) {
	return GenerateTransportTLSCertAt(certPath, keyPath, time.Now().UTC())
}

func GenerateTransportTLSCertAt(certPath, keyPath string, now time.Time) (tls.Certificate, [32]byte, time.Time, error) {
	var zero [32]byte
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	var hostRnd [3]byte
	if _, err := rand.Read(hostRnd[:]); err != nil {
		return tls.Certificate{}, zero, time.Time{}, fmt.Errorf("rand hostname: %w", err)
	}
	hostName := "srv-" + hex.EncodeToString(hostRnd[:]) + ".local"

	notAfter := now.Add(90 * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: hostName,
		},
		DNSNames:              []string{hostName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	spki, err := ComputeCertSPKISHA256(leaf)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	if certPath != "" && keyPath != "" {
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return tls.Certificate{}, zero, time.Time{}, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			return tls.Certificate{}, zero, time.Time{}, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return tls.Certificate{}, zero, time.Time{}, err
		}
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, spki, leaf.NotAfter, nil
}

// LoadCustomTLSCert loads an X.509 certificate and private key from disk (for persisted self-signed or BYOC mode §4.7.5).
func LoadCustomTLSCert(certFile, keyFile string) (tls.Certificate, [32]byte, time.Time, error) {
	var zero [32]byte
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, zero, time.Time{}, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	cert.Leaf = leaf
	spki, err := ComputeCertSPKISHA256(leaf)
	if err != nil {
		return tls.Certificate{}, zero, time.Time{}, err
	}
	return cert, spki, leaf.NotAfter, nil
}

// ComputeCertSPKISHA256 returns the SHA-256 fingerprint of a certificate's RawSubjectPublicKeyInfo (§4.7.4).
func ComputeCertSPKISHA256(cert *x509.Certificate) ([32]byte, error) {
	var zero [32]byte
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return zero, errors.New("certificate missing SPKI")
	}
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo), nil
}

// ExtractPeerSPKISHA256 extracts the lowercase hex SPKI SHA-256 fingerprint from a peer's TLS certificate.
func ExtractPeerSPKISHA256(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate")
	}
	spki, err := ComputeCertSPKISHA256(state.PeerCertificates[0])
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(spki[:]), nil
}

func tlsBindingPayload(spkiSHA256 [32]byte, notAfterUnix int64) []byte {
	buf := make([]byte, 0, len(signDomainTLSBind)+32+8)
	buf = append(buf, []byte(signDomainTLSBind)...)
	buf = append(buf, spkiSHA256[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(notAfterUnix))
	buf = append(buf, ts[:]...)
	return buf
}

// SignTLSBinding binds a transport TLS SPKI fingerprint & expiry to the node's Ed25519 identity key (§4.7.4 #3).
func SignTLSBinding(idPriv ed25519.PrivateKey, spkiSHA256 [32]byte, notAfterUnix int64) []byte {
	return ed25519.Sign(idPriv, tlsBindingPayload(spkiSHA256, notAfterUnix))
}

// VerifyCertValidity enforces X.509 NotBefore / NotAfter validity with a ±5 minute clock-skew tolerance (AGENT-11).
func VerifyCertValidity(cert *x509.Certificate, now time.Time) error {
	if cert == nil {
		return errors.New("certificate is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Add(certValidityClockSkew).Before(cert.NotBefore) {
		return fmt.Errorf("peer certificate not yet valid (NotBefore=%s)", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.Add(-certValidityClockSkew).After(cert.NotAfter) {
		return fmt.Errorf("peer certificate expired (NotAfter=%s)", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// VerifyTLSBinding verifies a node's Ed25519 binding signature over its transport TLS SPKI fingerprint & expiry.
func VerifyTLSBinding(idPub ed25519.PublicKey, spkiSHA256 [32]byte, notAfterUnix int64, sig []byte) bool {
	if len(idPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if notAfterUnix <= 0 || time.Now().UTC().Add(-certValidityClockSkew).After(time.Unix(notAfterUnix, 0)) {
		return false
	}
	return ed25519.Verify(idPub, tlsBindingPayload(spkiSHA256, notAfterUnix), sig)
}

// VerifyPeerCertSPKI verifies that rawCerts[0] is within its X.509 validity window
// and that its SPKI SHA-256 matches one of the expected hex fingerprints.
func VerifyPeerCertSPKI(rawCerts [][]byte, expectedHexes ...string) error {
	return verifyPeerCertSPKIAt(rawCerts, time.Now(), expectedHexes...)
}

func verifyPeerCertSPKIAt(rawCerts [][]byte, now time.Time, expectedHexes ...string) error {
	if len(rawCerts) == 0 {
		return errors.New("peer presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse peer cert: %w", err)
	}
	if err := VerifyCertValidity(cert, now); err != nil {
		return err
	}
	spki, err := ComputeCertSPKISHA256(cert)
	if err != nil {
		return err
	}
	actualHex := hex.EncodeToString(spki[:])
	for _, want := range expectedHexes {
		want = strings.ToLower(strings.TrimSpace(want))
		if want != "" && subtle.ConstantTimeCompare([]byte(actualHex), []byte(want)) == 1 {
			return nil
		}
	}
	return fmt.Errorf("peer TLS SPKI mismatch: got %s", actualHex[:12])
}

// NewHardenedServerTLSConfig returns a TLS 1.3 server config with RequestClientCert
// (so scanners without a client cert receive generic nginx 404 instead of an mTLS alert,
// while data-plane Upgrade still strictly verifies the client cert SPKI), dynamic cert reload,
// and innocuous http/1.1 ALPN (§4.1, §4.7.4).
func NewHardenedServerTLSConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: getCert,
		ClientAuth:     tls.RequestClientCert,
		NextProtos:     []string{ALPNHTTP11},
	}
}

// NewPinnedClientTLSConfig returns a TLS 1.3 client config pinned strictly to expectedSPKIHexes with http/1.1 ALPN (§4.7.4 #4).
func NewPinnedClientTLSConfig(getCert func() tls.Certificate, expectedSPKIHexes ...string) *tls.Config {
	return NewPinnedClientTLSConfigWithClock(getCert, time.Now, expectedSPKIHexes...)
}

func NewPinnedClientTLSConfigWithClock(getCert func() tls.Certificate, now func() time.Time, expectedSPKIHexes ...string) *tls.Config {
	return &tls.Config{
		Time:       now,
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c := getCert()
			return &c, nil
		},
		InsecureSkipVerify: true, // Strict SPKI SHA-256 pinning performed below in VerifyPeerCertificate
		NextProtos:         []string{ALPNHTTP11},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerCertSPKIAt(rawCerts, now(), expectedSPKIHexes...)
		},
	}
}

// =========================================================================
// Legacy Ed25519 TLS Helpers (retained for transitional backwards compatibility)
// =========================================================================

// GenerateNodeTLSCert creates an ephemeral self-signed X.509 certificate backed by the node's Ed25519 identity key.
func GenerateNodeTLSCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return tls.Certificate{}, errors.New("expected ed25519 private key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	nodeID := DeriveNodeID(pub)
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "fluxnet-node-" + nodeID,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// VerifyPeerCertNodeID verifies that a peer's presented TLS certificate is within its validity window
// and contains an Ed25519 public key whose derived NodeID equals expectedNodeID.
func VerifyPeerCertNodeID(rawCerts [][]byte, expectedNodeID string) error {
	return verifyPeerCertNodeIDAt(rawCerts, expectedNodeID, time.Now())
}

func verifyPeerCertNodeIDAt(rawCerts [][]byte, expectedNodeID string, now time.Time) error {
	if len(rawCerts) == 0 {
		return errors.New("peer presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse peer cert: %w", err)
	}
	if err := VerifyCertValidity(cert, now); err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("peer cert public key is not ed25519")
	}
	actualID := DeriveNodeID(pub)
	if expectedNodeID != "" && actualID != expectedNodeID {
		return fmt.Errorf("peer nodeID mismatch: got %s want %s", actualID, expectedNodeID)
	}
	return nil
}

// ExtractPeerNodeID extracts the Ed25519-derived NodeID from a verified TLS connection state.
func ExtractPeerNodeID(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate")
	}
	pub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("peer cert key is not ed25519")
	}
	return DeriveNodeID(pub), nil
}

// NewNodeServerTLSConfig returns a legacy TLS 1.3 server config (used only in legacy compatibility tests).
func NewNodeServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
		NextProtos:   []string{ALPNData, ALPNProbe},
	}
}

// NewNodeClientTLSConfig returns a legacy TLS 1.3 client config pinned to expectedPeerNodeID.
func NewNodeClientTLSConfig(cert tls.Certificate, expectedPeerNodeID, alpn string) *tls.Config {
	return NewNodeClientTLSConfigWithClock(cert, expectedPeerNodeID, alpn, time.Now)
}

func NewNodeClientTLSConfigWithClock(cert tls.Certificate, expectedPeerNodeID, alpn string, now func() time.Time) *tls.Config {
	return &tls.Config{
		Time:               now,
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerCertNodeIDAt(rawCerts, expectedPeerNodeID, now())
		},
	}
}
