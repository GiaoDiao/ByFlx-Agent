package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/pkg/protocol"
)

func TestStrictPeerIPDefaultsFalse(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(id, quota.NewGuard(dir, protocol.LocalLimits{}), "")
	if eng.SecurityPolicy().StrictPeerIP {
		t.Fatal("expected StrictPeerIP to default to false (HD-P0-14)")
	}
}

func TestValidateOutboundPeerAddrAntiSSRF(t *testing.T) {
	blockedCases := []struct {
		name   string
		addr   string
		family int
	}{
		{"loopback_v4", "127.0.0.1:8080", 4},
		{"loopback_v4_high", "127.255.255.254:49152", 4},
		{"loopback_v6", "[::1]:8080", 6},
		{"cloud_metadata_port80", "169.254.169.254:80", 4},
		{"cloud_metadata_highport", "169.254.169.254:49152", 4},
		{"rfc1918_10", "10.0.0.1:49152", 4},
		{"rfc1918_172", "172.16.0.1:49152", 4},
		{"rfc1918_192", "192.168.1.1:49152", 4},
		{"cgnat_low", "100.64.0.1:9000", 4},
		{"cgnat_high", "100.127.255.254:49152", 4},
		{"ula_fc00", "[fc00::1]:49152", 6},
		{"ula_fd00", "[fd12:3456::1]:49152", 6},
		{"link_local_v6", "[fe80::1]:8080", 6},
		{"v4_mapped_loopback", "[::ffff:127.0.0.1]:8080", 6},
		{"v4_mapped_metadata", "[::ffff:169.254.169.254]:49152", 6},
		{"v4_mapped_public", "[::ffff:1.1.1.1]:49152", 6},
		{"multicast_v4", "224.0.0.1:49152", 4},
		{"multicast_v6", "[ff02::1]:49152", 6},
		{"unspecified_v4", "0.0.0.0:49152", 4},
		{"unspecified_v6", "[::]:49152", 6},
		{"doc_v4", "203.0.113.10:49152", 4},
		{"doc_v6", "[2001:db8::1]:49152", 6},
		{"doc_rfc9637_v6", "[3fff::1]:49152", 6},
		{"teredo_v6", "[2001::1]:49152", 6},
		{"6to4_loopback_v6", "[2002:7f00:1::1]:49152", 6},
		{"site_local_v6", "[fec0::1]:49152", 6},
		{"orchidv2_v6", "[2001:20::1]:49152", 6},
		{"deprecated_6to4_relay_v4", "192.88.99.1:49152", 4},
		{"benchmark_v4", "198.18.0.1:49152", 4},
		{"domain_localhost", "localhost:49152", 4},
		{"domain_example", "example.com:49152", 4},
		{"domain_metadata", "metadata.google.internal:80", 4},
		{"privileged_port_80", "1.1.1.1:80", 4},
		{"privileged_port_1023", "1.1.1.1:1023", 4},
		{"family_mismatch_v6_on_4", "[2606:4700:4700::1111]:49152", 4},
		{"family_mismatch_v4_on_6", "1.1.1.1:49152", 6},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateOutboundPeerAddr(tc.addr, tc.family, false); err == nil {
				t.Fatalf("expected %s (family=%d) to be blocked in non-dev mode", tc.addr, tc.family)
			}
		})
	}

	allowedCases := []struct {
		addr   string
		family int
	}{
		{"1.1.1.1:49152", 4},
		{"8.8.8.8:1024", 4},
		{"[2606:4700:4700::1111]:49152", 6},
	}
	for _, tc := range allowedCases {
		if err := ValidateOutboundPeerAddr(tc.addr, tc.family, false); err != nil {
			t.Fatalf("expected valid public peer %s (family=%d) to pass, got %v", tc.addr, tc.family, err)
		}
	}
}

func TestOutboundDialBlocksLoopbackBeforeConnect(t *testing.T) {
	// Start a local TCP listener to assert ZERO SYN/accept attempts occur when dialing loopback in prod mode.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	coordPub, coordPriv, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dirA := t.TempDir()
	dirB := t.TempDir()
	idA, err := identity.LoadOrCreate(dirA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := identity.LoadOrCreate(dirB)
	if err != nil {
		t.Fatal(err)
	}
	engA := NewEngine(idA, quota.NewGuard(dirA, protocol.LocalLimits{}), "")
	engA.SetCoordinatorPubKey(coordPub)
	// engA.devMode defaults to false (production fail-closed).

	tok := makeSignedTaskToken(t, coordPriv, idA, idB, 65536, time.Now().Add(time.Minute))
	// Test both hash-path and legacy dial paths plus Control hook directly.
	for _, useHashPath := range []bool{true, false} {
		assign := protocol.TaskAssignPayload{
			Role:        "sender",
			DialMode:    "A_DIALS_B",
			PeerAddr:    ln.Addr().String(),
			PeerPubKey:  idB.PubKeyHex,
			UseHashPath: useHashPath,
			HashPath:    "/test-path",
			SeedHex:     protocol.RandomHex(32),
			Token:       tok,
		}
		res := engA.ExecuteTask(context.Background(), assign)
		if res.Err == nil || res.Stage != "dial" {
			t.Fatalf("useHashPath=%v: expected pre-dial SSRF rejection, got stage=%q err=%v", useHashPath, res.Stage, res.Err)
		}
	}

	// Verify Control hook directly blocks connect() on the underlying dialer too.
	dialer := engA.newOutboundDialer(4)
	if c, err := dialer.DialContext(context.Background(), "tcp4", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("expected net.Dialer.Control hook to block loopback connect")
	}

	time.Sleep(30 * time.Millisecond)
	if got := accepted.Load(); got != 0 {
		t.Fatalf("expected 0 connections reaching local listener, got %d", got)
	}
}

func TestHandleIncomingRejectsExpiredClientCert(t *testing.T) {
	coordPub, coordPriv, _, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dirA := t.TempDir()
	dirB := t.TempDir()
	idA, err := identity.LoadOrCreate(dirA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := identity.LoadOrCreate(dirB)
	if err != nil {
		t.Fatal(err)
	}
	engB := NewEngine(idB, quota.NewGuard(dirB, protocol.LocalLimits{}), "127.0.0.1:0")
	engB.SetCoordinatorPubKey(coordPub)
	engB.SetDevMode(true)
	port, err := engB.StartListener()
	if err != nil {
		t.Fatal(err)
	}
	defer engB.Close()

	// Mint an expired client certificate for dialer A
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "expired-peer.local"},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(-15 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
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
	spki, err := protocol.ComputeCertSPKISHA256(leaf)
	if err != nil {
		t.Fatal(err)
	}
	expiredSPKI := hex.EncodeToString(spki[:])
	expiredClientCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}

	tok := makeSignedTaskToken(t, coordPriv, idA, idB, 65536, now.Add(time.Minute))
	secBytes, _ := idB.CurrentEndpointSecret()
	hashPath := protocol.ComputeDataPath(secBytes, tok.TaskID, idA.NodeID, idB.NodeID, tok.ExpiresUnix)
	engB.registerPending(protocol.TaskAssignPayload{
		Role:           "receiver",
		DialMode:       "A_DIALS_B",
		PeerPubKey:     idA.PubKeyHex,
		PeerSPKISHA256: expiredSPKI,
		UseHashPath:    true,
		Token:          tok,
	})

	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{expiredClientCert},
		InsecureSkipVerify: true,
		NextProtos:         []string{protocol.ALPNHTTP11},
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()

	encodedTok, err := protocol.EncodeTaskTokenBase64URL(&tok)
	if err != nil {
		t.Fatal(err)
	}
	reqStr := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-BT-Token: %s\r\nContent-Length: 0\r\n\r\n",
		hashPath, protocol.UpgradeProtocolName, encodedTok)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	if !strings.Contains(string(respBytes), "404 Not Found") {
		t.Fatalf("expected generic 404 for expired client cert, got %q", string(respBytes))
	}
}
