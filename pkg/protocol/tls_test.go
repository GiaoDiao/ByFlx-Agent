package protocol

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func makeECDSACert(t *testing.T, notBefore, notAfter time.Time) ([]byte, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ecdsa.local"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := ComputeCertSPKISHA256(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return der, hex.EncodeToString(spki[:])
}

func makeEd25519Cert(t *testing.T, notBefore, notAfter time.Time) ([]byte, string) {
	t.Helper()
	pub, priv, nodeID, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-ed25519.local"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der, nodeID
}

func TestVerifyPeerCertSPKIEnforcesValidity(t *testing.T) {
	now := time.Now().UTC()

	// 1. Valid certificate passes
	validDER, validSPKI := makeECDSACert(t, now.Add(-time.Hour), now.Add(time.Hour))
	if err := VerifyPeerCertSPKI([][]byte{validDER}, validSPKI); err != nil {
		t.Fatalf("expected valid cert to pass, got %v", err)
	}

	// 2. Expired 10 minutes ago must be rejected even with matching SPKI
	expiredDER, expiredSPKI := makeECDSACert(t, now.Add(-2*time.Hour), now.Add(-10*time.Minute))
	if err := VerifyPeerCertSPKI([][]byte{expiredDER}, expiredSPKI); err == nil {
		t.Fatal("expected expired cert to be rejected by VerifyPeerCertSPKI")
	}

	// 3. Not yet valid (10 minutes in the future) must be rejected
	futureDER, futureSPKI := makeECDSACert(t, now.Add(10*time.Minute), now.Add(2*time.Hour))
	if err := VerifyPeerCertSPKI([][]byte{futureDER}, futureSPKI); err == nil {
		t.Fatal("expected not-yet-valid cert to be rejected by VerifyPeerCertSPKI")
	}

	// 4. Within ±5m clock skew tolerance passes
	skewDER, skewSPKI := makeECDSACert(t, now.Add(2*time.Minute), now.Add(time.Hour))
	if err := VerifyPeerCertSPKI([][]byte{skewDER}, skewSPKI); err != nil {
		t.Fatalf("expected cert within 5m clock skew tolerance to pass, got %v", err)
	}
}

func TestVerifyPeerCertNodeIDEnforcesValidity(t *testing.T) {
	now := time.Now().UTC()

	validDER, validNode := makeEd25519Cert(t, now.Add(-time.Hour), now.Add(time.Hour))
	if err := VerifyPeerCertNodeID([][]byte{validDER}, validNode); err != nil {
		t.Fatalf("expected valid Ed25519 cert to pass, got %v", err)
	}

	expiredDER, expiredNode := makeEd25519Cert(t, now.Add(-2*time.Hour), now.Add(-10*time.Minute))
	if err := VerifyPeerCertNodeID([][]byte{expiredDER}, expiredNode); err == nil {
		t.Fatal("expected expired Ed25519 cert to be rejected")
	}

	futureDER, futureNode := makeEd25519Cert(t, now.Add(10*time.Minute), now.Add(2*time.Hour))
	if err := VerifyPeerCertNodeID([][]byte{futureDER}, futureNode); err == nil {
		t.Fatal("expected future Ed25519 cert to be rejected")
	}
}

func TestVerifyTLSBindingEnforcesExpiry(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var spki [32]byte
	spki[0] = 0x42
	now := time.Now().UTC()

	validExp := now.Add(time.Hour).Unix()
	validSig := SignTLSBinding(priv, spki, validExp)
	if !VerifyTLSBinding(pub, spki, validExp, validSig) {
		t.Fatal("expected non-expired TLS binding to verify")
	}

	expiredExp := now.Add(-10 * time.Minute).Unix()
	expiredSig := SignTLSBinding(priv, spki, expiredExp)
	if VerifyTLSBinding(pub, spki, expiredExp, expiredSig) {
		t.Fatal("expected expired TLS binding to be rejected")
	}

	if VerifyTLSBinding(ed25519.PublicKey{}, spki, validExp, validSig) {
		t.Fatal("expected empty pubkey to fail")
	}
}
