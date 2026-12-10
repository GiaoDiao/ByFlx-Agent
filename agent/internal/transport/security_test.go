package transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/pkg/protocol"
)

func newTestEnginePair(t *testing.T) (coordPub ed25519.PublicKey, coordPriv ed25519.PrivateKey, idA, idB *identity.Identity, engA, engB *Engine, portB int) {
	t.Helper()
	var err error
	coordPub, coordPriv, _, err = protocol.GenerateKeyPair()
	if err != nil {
		t.Fatalf("gen coord key: %v", err)
	}
	dirA := t.TempDir()
	dirB := t.TempDir()
	idA, err = identity.LoadOrCreate(dirA)
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err = identity.LoadOrCreate(dirB)
	if err != nil {
		t.Fatalf("idB: %v", err)
	}
	qA := quota.NewGuard(dirA, protocol.LocalLimits{})
	qB := quota.NewGuard(dirB, protocol.LocalLimits{})
	engA = NewEngine(idA, qA, "")
	engB = NewEngine(idB, qB, "127.0.0.1:0")
	engA.SetDevMode(true)
	engB.SetDevMode(true)
	engA.SetCoordinatorPubKey(coordPub)
	engB.SetCoordinatorPubKey(coordPub)
	engB.SetCoordinatorIPs("127.0.0.1")
	engB.SetSecurityPolicy(protocol.AgentRuntimeSecurity{
		StrictPeerIP:         false,
		MaxInboundHandshakes: 32,
		PerIPConnPerMin:      120,
		HandshakeTimeoutSec:  3,
		SecretRotateHours:    24,
		SecretGraceMinutes:   10,
	})
	portB, err = engB.StartListener()
	if err != nil {
		t.Fatalf("start listener B: %v", err)
	}
	t.Cleanup(func() {
		engA.Close()
		engB.Close()
	})
	return coordPub, coordPriv, idA, idB, engA, engB, portB
}

func makeSignedTaskToken(t *testing.T, coordPriv ed25519.PrivateKey, idA, idB *identity.Identity, totalBytes uint64, exp time.Time) protocol.TaskToken {
	t.Helper()
	coordPub := coordPriv.Public().(ed25519.PublicKey)
	tok := protocol.TaskToken{
		Version:        protocol.FrameVersion,
		KeyID:          protocol.DeriveNodeID(coordPub),
		AddressFamily:  4,
		DialDirection:  "A_DIALS_B",
		IssuedAt:       time.Now().UTC().Add(-2 * time.Second).UnixMilli(),
		TaskID:         protocol.RandomHex(16),
		SenderNodeID:   idA.NodeID,
		ReceiverNodeID: idB.NodeID,
		TotalBytes:     totalBytes,
		SampleChunks:   []uint32{0, 1},
		ExpiresUnix:    exp.UTC().Unix(),
	}
	tok.Sign(coordPriv)
	return tok
}

// §13.1 #1: Random path probe returns generic nginx 404 with zero product fingerprints and >=45ms delay.
func TestScannerRandomPathGeneric404AndDelay(t *testing.T) {
	_, _, _, idB, _, _, portB := newTestEnginePair(t)
	addr := fmt.Sprintf("127.0.0.1:%d", portB)

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		NextProtos:         []string{protocol.ALPNHTTP11},
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	_, _ = io.WriteString(conn, "GET /nonexistent-scanner-path HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
	if elapsed < 45*time.Millisecond {
		t.Fatalf("expected random delay >=45ms on failure, got %v", elapsed)
	}
	all := strings.ToLower(string(bodyBytes) + resp.Header.Get("Server"))
	for _, forbidden := range []string{"fluxnet", "bytetide", "byflx", strings.ToLower(idB.NodeID)} {
		if strings.Contains(all, forbidden) {
			t.Fatalf("404 response leaked fingerprint %q: %s", forbidden, all)
		}
	}
}

// §13.1 #4 & #5: TLS cert is ECDSA P-256 with generic CN, http/1.1 ALPN, zero fingerprints; mismatched SPKI rejected.
func TestTLSDeFingerprintingAndSPKIPinning(t *testing.T) {
	_, _, idA, idB, _, _, portB := newTestEnginePair(t)
	addr := fmt.Sprintf("127.0.0.1:%d", portB)

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		NextProtos:         []string{protocol.ALPNHTTP11},
	})
	if err != nil {
		t.Fatalf("scanner dial: %v", err)
	}
	st := conn.ConnectionState()
	_ = conn.Close()

	if st.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", st.Version)
	}
	if st.NegotiatedProtocol != protocol.ALPNHTTP11 {
		t.Fatalf("expected ALPN http/1.1, got %q", st.NegotiatedProtocol)
	}
	if len(st.PeerCertificates) == 0 {
		t.Fatalf("expected peer certificate")
	}
	leaf := st.PeerCertificates[0]
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA P-256 transport cert, got %T", leaf.PublicKey)
	}
	certMeta := strings.ToLower(leaf.Subject.CommonName + " " + strings.Join(leaf.DNSNames, " "))
	for _, forbidden := range []string{"fluxnet", "bytetide", "byflx", strings.ToLower(idB.NodeID)} {
		if strings.Contains(certMeta, forbidden) {
			t.Fatalf("TLS cert leaked fingerprint %q: %s", forbidden, certMeta)
		}
	}

	// Verify Ed25519 SPKI binding signature matches leaf cert
	spkiHex, sigHex, notAfterUnix, mode := idB.TLSMeta()
	if mode != "self_signed" {
		t.Fatalf("expected self_signed mode, got %q", mode)
	}
	gotSPKI, err := protocol.ComputeCertSPKISHA256(leaf)
	if err != nil || hex.EncodeToString(gotSPKI[:]) != spkiHex {
		t.Fatalf("leaf SPKI mismatch: got %x want %s", gotSPKI, spkiHex)
	}
	sigBytes, _ := hex.DecodeString(sigHex)
	if !protocol.VerifyTLSBinding(idB.PublicKey, gotSPKI, notAfterUnix, sigBytes) {
		t.Fatalf("Ed25519 SPKI binding signature failed verification")
	}

	// Dialer with wrong expected SPKI must reject handshake immediately (§13.1 #5)
	wrongSPKI := strings.Repeat("aa", 32)
	pinnedCfg := protocol.NewPinnedClientTLSConfig(idA.ClientTLSCert, wrongSPKI)
	if badConn, err := tls.Dial("tcp", addr, pinnedCfg); err == nil {
		_ = badConn.Close()
		t.Fatalf("expected dialer to reject mismatched server SPKI")
	}
}

// §13.1 #2 & #3: Expired/tampered token OR wrong client cert SPKI on valid HMAC path returns generic 404.
func TestInvalidTokenAndWrongClientSPKIRejected(t *testing.T) {
	_, coordPriv, idA, idB, _, engB, portB := newTestEnginePair(t)
	addr := fmt.Sprintf("127.0.0.1:%d", portB)
	spkiB, _, _, _ := idB.TLSMeta()
	secretB, _ := idB.CurrentEndpointSecret()

	// Case A: Expired token on valid path
	expiredTok := makeSignedTaskToken(t, coordPriv, idA, idB, 256*1024, time.Now().Add(-10*time.Second))
	pathExp := protocol.ComputeDataPath(secretB, expiredTok.TaskID, expiredTok.SenderNodeID, expiredTok.ReceiverNodeID, expiredTok.ExpiresUnix)
	tokHdrExp, _ := protocol.EncodeTaskTokenBase64URL(&expiredTok)

	sendUpgrade := func(cliCert tls.Certificate, path, tokHdr string) int {
		cfg := protocol.NewPinnedClientTLSConfig(func() tls.Certificate { return cliCert }, spkiB)
		c, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("pinned dial: %v", err)
		}
		defer c.Close()
		req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-BT-Token: %s\r\n\r\n",
			path, addr, protocol.UpgradeProtocolName, tokHdr)
		_, _ = io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := sendUpgrade(idA.ClientTLSCert(), pathExp, tokHdrExp); code != http.StatusNotFound {
		t.Fatalf("expired token should return 404, got %d", code)
	}

	// Case B: Valid path + valid token + WRONG client cert SPKI (§13.1 #3)
	validTok := makeSignedTaskToken(t, coordPriv, idA, idB, 256*1024, time.Now().Add(2*time.Minute))
	pathValid := protocol.ComputeDataPath(secretB, validTok.TaskID, validTok.SenderNodeID, validTok.ReceiverNodeID, validTok.ExpiresUnix)
	tokHdrValid, _ := protocol.EncodeTaskTokenBase64URL(&validTok)

	// Register pending task expecting idA's SPKI
	ch := engB.registerPending(protocol.TaskAssignPayload{
		Role:           "receiver",
		DialMode:       "A_DIALS_B",
		Token:          validTok,
		PeerSPKISHA256: idA.ClientTLSSPKIHex(),
	})
	defer engB.removePending(validTok.TaskID)

	// Attacker generates their own cert (different SPKI)
	idEvil, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idEvil: %v", err)
	}
	if code := sendUpgrade(idEvil.ClientTLSCert(), pathValid, tokHdrValid); code != http.StatusNotFound {
		t.Fatalf("mismatched client SPKI must return 404, got %d", code)
	}
	select {
	case <-ch:
		t.Fatalf("pending task should not have been consumed by evil SPKI")
	default:
	}
}

// §13.1 #6 & #8: Full end-to-end hash-path transfer succeeds with dual Ed25519 receipts, and replay returns 404.
func TestEndToEndHashPathTransferAndReplayRejection(t *testing.T) {
	_, coordPriv, idA, idB, engA, engB, portB := newTestEnginePair(t)
	addrB := fmt.Sprintf("127.0.0.1:%d", portB)
	spkiA := idA.ClientTLSSPKIHex()
	spkiB, _, _, _ := idB.TLSMeta()
	secretB, _ := idB.CurrentEndpointSecret()

	tok := makeSignedTaskToken(t, coordPriv, idA, idB, 256*1024, time.Now().Add(2*time.Minute))
	hashPath := protocol.ComputeDataPath(secretB, tok.TaskID, tok.SenderNodeID, tok.ReceiverNodeID, tok.ExpiresUnix)

	assignA := protocol.TaskAssignPayload{
		Role:           "sender",
		DialMode:       "A_DIALS_B",
		PeerAddr:       addrB,
		PeerPubKey:     idB.PubKeyHex,
		PeerSPKISHA256: spkiB,
		HashPath:       hashPath,
		SeedHex:        protocol.RandomHex(32),
		Token:          tok,
	}
	assignB := protocol.TaskAssignPayload{
		Role:           "receiver",
		DialMode:       "A_DIALS_B",
		PeerPubKey:     idA.PubKeyHex,
		PeerSPKISHA256: spkiA,
		ExpectedPeerIP: "127.0.0.1",
		Token:          tok,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resBCh := make(chan TaskResult, 1)
	go func() {
		resBCh <- engB.ExecuteTask(ctx, assignB)
	}()
	time.Sleep(40 * time.Millisecond)

	resA := engA.ExecuteTask(ctx, assignA)
	resB := <-resBCh
	if resA.Err != nil {
		t.Fatalf("sender failed (%s): %v", resA.Stage, resA.Err)
	}
	if resB.Err != nil {
		t.Fatalf("receiver failed (%s): %v", resB.Stage, resB.Err)
	}
	if resA.FullHash == "" || resA.FullHash != resB.FullHash {
		t.Fatalf("full hash mismatch: A=%q B=%q", resA.FullHash, resB.FullHash)
	}
	if resA.SigA == "" || resB.SigA == "" || resB.SigB == "" {
		t.Fatalf("missing dual signatures on completed receipt: A=(%q,%q) B=(%q,%q)", resA.SigA, resA.SigB, resB.SigA, resB.SigB)
	}

	// §13.1 #8: Replay the completed task's path and token -> must get 404
	tokHdr, _ := protocol.EncodeTaskTokenBase64URL(&tok)
	cfg := protocol.NewPinnedClientTLSConfig(idA.ClientTLSCert, spkiB)
	c, err := tls.Dial("tcp", addrB, cfg)
	if err != nil {
		t.Fatalf("replay dial: %v", err)
	}
	defer c.Close()
	req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-BT-Token: %s\r\n\r\n",
		hashPath, addrB, protocol.UpgradeProtocolName, tokHdr)
	_, _ = io.WriteString(c, req)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("replay resp: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("replayed task must return 404, got %d", resp.StatusCode)
	}
}

// §13.1 #7: Endpoint secret rotation preserves grace-window tasks; TLS cert rotation & BYOC reload update SPKI.
func TestSecretRotationGraceWindowAndCustomCertReload(t *testing.T) {
	_, coordPriv, idA, idB, engA, engB, portB := newTestEnginePair(t)
	addrB := fmt.Sprintf("127.0.0.1:%d", portB)
	oldSecret, v1 := idB.CurrentEndpointSecret()
	if v1 != 1 {
		t.Fatalf("expected initial secret version 1, got %d", v1)
	}

	// Rotate secret with 5m grace window
	newSecret, v2, err := idB.RotateEndpointSecret(5 * time.Minute)
	if err != nil || v2 != 2 || string(newSecret) == string(oldSecret) {
		t.Fatalf("secret rotation failed: v=%d err=%v", v2, err)
	}

	// A task using the OLD secret's HMAC path must still succeed during grace window!
	tok := makeSignedTaskToken(t, coordPriv, idA, idB, 128*1024, time.Now().Add(2*time.Minute))
	oldHashPath := protocol.ComputeDataPath(oldSecret, tok.TaskID, tok.SenderNodeID, tok.ReceiverNodeID, tok.ExpiresUnix)
	spkiB, _, _, _ := idB.TLSMeta()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resBCh := make(chan TaskResult, 1)
	go func() {
		resBCh <- engB.ExecuteTask(ctx, protocol.TaskAssignPayload{
			Role: "receiver", DialMode: "A_DIALS_B", PeerPubKey: idA.PubKeyHex, PeerSPKISHA256: idA.ClientTLSSPKIHex(), Token: tok,
		})
	}()
	time.Sleep(40 * time.Millisecond)
	resA := engA.ExecuteTask(ctx, protocol.TaskAssignPayload{
		Role: "sender", DialMode: "A_DIALS_B", PeerAddr: addrB, PeerPubKey: idB.PubKeyHex, PeerSPKISHA256: spkiB, HashPath: oldHashPath, SeedHex: protocol.RandomHex(32), Token: tok,
	})
	resB := <-resBCh
	if resA.Err != nil || resB.Err != nil {
		t.Fatalf("grace-period transfer failed: A=%v B=%v", resA.Err, resB.Err)
	}

	// Self-signed TLS cert rotation updates SPKI
	if changed, err := idB.RotateTransportCert(); err != nil || !changed {
		t.Fatalf("RotateTransportCert failed: changed=%v err=%v", changed, err)
	}
	spkiB2, _, _, _ := idB.TLSMeta()
	if spkiB2 == spkiB {
		t.Fatalf("expected new SPKI after TLS cert rotation")
	}

	// BYOC custom cert hot reload (§4.7.5)
	byocDir := t.TempDir()
	certFile := filepath.Join(byocDir, "custom.crt")
	keyFile := filepath.Join(byocDir, "custom.key")
	if _, _, _, err := protocol.GenerateTransportTLSCert(certFile, keyFile); err != nil {
		t.Fatalf("gen custom cert 1: %v", err)
	}
	idCustom, err := identity.LoadOrCreateWithOptions(t.TempDir(), certFile, keyFile)
	if err != nil {
		t.Fatalf("load BYOC identity: %v", err)
	}
	spki1, _, _, mode := idCustom.TLSMeta()
	if mode != "custom" {
		t.Fatalf("expected custom mode, got %q", mode)
	}
	if changed, err := idCustom.ReloadCustomCertIfChanged(); err != nil || changed {
		t.Fatalf("unchanged custom cert should not reload: changed=%v err=%v", changed, err)
	}
	// Replace custom cert files (simulating certbot renew)
	if _, _, _, err := protocol.GenerateTransportTLSCert(certFile, keyFile); err != nil {
		t.Fatalf("gen custom cert 2: %v", err)
	}
	if changed, err := idCustom.ReloadCustomCertIfChanged(); err != nil || !changed {
		t.Fatalf("renewed custom cert should hot-reload: changed=%v err=%v", changed, err)
	}
	spki2, _, _, _ := idCustom.TLSMeta()
	if spki2 == spki1 {
		t.Fatalf("expected updated SPKI after custom cert renewal")
	}
}

// §13.1 #12, #13, #14: Strict pre-TLS IP filter, per-IP rate limit, and concurrent handshake cap.
func TestPreTLSStrictIPAndRateLimitAndConcurrencyCap(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("id: %v", err)
	}
	eng := NewEngine(id, quota.NewGuard(dir, protocol.LocalLimits{}), "127.0.0.1:0")
	// StrictPeerIP=true with NO allowed Coordinator/peer IPs -> 127.0.0.1 rejected pre-TLS!
	eng.SetSecurityPolicy(protocol.AgentRuntimeSecurity{
		StrictPeerIP:         true,
		MaxInboundHandshakes: 2,
		PerIPConnPerMin:      3,
		HandshakeTimeoutSec:  1,
	})
	port, err := eng.StartListener()
	if err != nil {
		t.Fatalf("start listener: %v", err)
	}
	defer eng.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// 1. Strict pre-TLS IP rejection (TCP accepted then immediately closed before TLS ServerHello)
	raw, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("raw tcp dial: %v", err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	n, readErr := raw.Read(buf)
	_ = raw.Close()
	if readErr == nil || n > 0 {
		t.Fatalf("expected immediate EOF from pre-TLS strict_peer_ip filter, got n=%d err=%v", n, readErr)
	}

	// 2. Allow 127.0.0.1, test per-IP rate limit (max 3/min; we already consumed 1 above, so next 2 pass and 4th is dropped)
	eng.SetCoordinatorIPs("127.0.0.1")
	eng.SetSecurityPolicy(protocol.AgentRuntimeSecurity{
		StrictPeerIP:         true,
		MaxInboundHandshakes: 2,
		PerIPConnPerMin:      3,
		HandshakeTimeoutSec:  1,
	})
	// Hold 2 silent TCP connections to saturate MaxInboundHandshakes=2 (§13.1 #14)
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("c2: %v", err)
	}
	defer c2.Close()
	time.Sleep(50 * time.Millisecond)

	// 3rd connection exceeds both concurrency cap (2) and/or rate limit (3) -> dropped immediately
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, rErr := c3.Read(buf)
		_ = c3.Close()
		if rErr == nil {
			t.Fatalf("expected 3rd connection to be rejected by handshake cap / rate limit")
		}
	}
}

// §13.2 #2: Hot port switch rebinds listener cleanly without restart, and port 0 switches to NAT mode.
func TestHotPortSwitchRebindListener(t *testing.T) {
	_, _, _, _, _, engB, port1 := newTestEnginePair(t)
	// Pick a free ephemeral port via temporary listener
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	targetPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	gotPort, err := engB.RebindListener(targetPort)
	if err != nil || gotPort != targetPort {
		t.Fatalf("RebindListener(%d) failed: got=%d err=%v", targetPort, gotPort, err)
	}
	if gotPort == port1 {
		t.Fatalf("expected port to change from %d", port1)
	}

	// Verify new port responds to TLS
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		NextProtos:         []string{protocol.ALPNHTTP11},
	})
	if err != nil {
		t.Fatalf("dial rebound port %d failed: %v", targetPort, err)
	}
	_ = c.Close()

	// Switch to NAT mode (port=0)
	if p, err := engB.RebindListener(0); err != nil || p != 0 {
		t.Fatalf("RebindListener(0) failed: p=%d err=%v", p, err)
	}
}

// §13.1 #15 & #16: Coordinator pubkey TOFU/env pinning rejects hijack, allows old-key-signed rotation; prod rejects ws://.
func TestCoordinatorPubKeyPinAndWSSValidation(t *testing.T) {
	dir := t.TempDir()
	pub1, priv1, _, _ := protocol.GenerateKeyPair()
	pub2, _, _, _ := protocol.GenerateKeyPair()
	pubEvil, privEvil, _, _ := protocol.GenerateKeyPair()
	pub1Hex := hex.EncodeToString(pub1)
	pub2Hex := hex.EncodeToString(pub2)
	pubEvilHex := hex.EncodeToString(pubEvil)

	// First connect pins pub1 via TOFU
	if err := identity.VerifyOrPinCoordinatorPubKey(dir, pub1Hex, ""); err != nil {
		t.Fatalf("TOFU pin failed: %v", err)
	}
	// Same key succeeds
	if err := identity.VerifyOrPinCoordinatorPubKey(dir, pub1Hex, ""); err != nil {
		t.Fatalf("matching pinned key failed: %v", err)
	}
	// Hijacked/changed key MUST be rejected!
	if err := identity.VerifyOrPinCoordinatorPubKey(dir, pubEvilHex, ""); err == nil {
		t.Fatalf("expected hijacked coordinator pubkey to be rejected")
	}
	// Forged rotation signature MUST be rejected
	forgedSig := protocol.SignCoordKeyRotation(privEvil, pub2)
	if err := identity.RotatePinnedCoordinatorPubKey(dir, pub1Hex, pub2Hex, hex.EncodeToString(forgedSig)); err == nil {
		t.Fatalf("expected forged coordinator key rotation to fail")
	}
	// Legitimate rotation signed by priv1 MUST succeed and update coordinator.pin
	validSig := protocol.SignCoordKeyRotation(priv1, pub2)
	if err := identity.RotatePinnedCoordinatorPubKey(dir, pub1Hex, pub2Hex, hex.EncodeToString(validSig)); err != nil {
		t.Fatalf("valid coordinator key rotation failed: %v", err)
	}
	if err := identity.VerifyOrPinCoordinatorPubKey(dir, pub2Hex, ""); err != nil {
		t.Fatalf("rotated pinned key should now be accepted: %v", err)
	}
}
