package wsclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/pkg/protocol"

	"github.com/coder/websocket"
)

func TestFullJitterReconnectBackoffBoundsAndDistribution(t *testing.T) {
	// Deterministic boundary checks
	if got := calcReconnectBackoff(0, time.Second, 30*time.Second, 500*time.Millisecond, func(n int64) int64 { return 0 }); got != 500*time.Millisecond {
		t.Fatalf("expected min floor 500ms, got %v", got)
	}
	if got := calcReconnectBackoff(10, time.Second, 30*time.Second, 500*time.Millisecond, func(n int64) int64 { return n - 1 }); got != 30*time.Second {
		t.Fatalf("expected max cap 30s, got %v", got)
	}

	// Spread check across pseudo-random draws (anti-thundering-herd)
	seen := make(map[time.Duration]bool)
	for i := int64(0); i < 100; i++ {
		d := calcReconnectBackoff(4, time.Second, 30*time.Second, 500*time.Millisecond, func(n int64) int64 {
			return (i * 997_123_456) % n
		})
		if d < 500*time.Millisecond || d > 16*time.Second {
			t.Fatalf("backoff out of bounds [500ms, 16s]: %v", d)
		}
		seen[d] = true
	}
	if len(seen) < 20 {
		t.Fatalf("expected well-distributed jitter values, got only %d unique values", len(seen))
	}
}

func TestAuthChallengePreloadsCoordinatorProbeIPsAndKeepaliveDetectsSilentPeer(t *testing.T) {
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	q := quota.NewGuard(dir, protocol.LocalLimits{})
	tr := transport.NewEngine(id, q, "")
	tr.SetDevMode(true)

	// Verify StrictPeerIP defaults to false on Client too (HD-P0-14)
	cli := NewClient(Config{
		FluxToken:        key,
		DataDir:          dir,
		DevMode:          true,
		PingInterval:     120 * time.Millisecond,
		PingTimeout:      120 * time.Millisecond,
		ReadTimeout:      400 * time.Millisecond,
		HandshakeTimeout: 2 * time.Second,
	}, id, q, tr)
	if cli.secPolicy.StrictPeerIP {
		t.Fatal("expected wsclient default StrictPeerIP=false")
	}

	// Spin up a mock WS server that:
	// 1. Sends object-form auth_challenge with CoordinatorProbeIPs BEFORE auth_ack;
	// 2. Reads auth_proof and sends auth_ack;
	// 3. Then STOPS reading (simulating unidirectional drop / frozen peer so WS Ping gets no Pong).
	stopHold := make(chan struct{})
	defer close(stopHold)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		// Read auth
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
		// Send auth_challenge with string payload + top-level coordinator_probe_ips (HD-P0-14 / board #54 format)
		challenge := "FLUXNET_AGENT_AUTH_V1:" + protocol.RandomHex(32)
		rawCh, _ := json.Marshal(struct {
			Type                string   `json:"type"`
			Payload             string   `json:"payload"`
			CoordinatorProbeIPs []string `json:"coordinator_probe_ips,omitempty"`
		}{
			Type:                "auth_challenge",
			Payload:             challenge,
			CoordinatorProbeIPs: []string{"198.51.100.42", "203.0.113.99"},
		})
		if err := conn.Write(r.Context(), websocket.MessageText, rawCh); err != nil {
			return
		}
		// Read auth_proof
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
		// Send auth_ack
		coordPub, _, _, _ := protocol.GenerateKeyPair()
		rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
			NodeID:         id.NodeID,
			AccountAlias:   "testnode",
			CoordinatorPub: string([]byte{}),
			Reachability:   "public",
		})
		_ = coordPub
		if err := conn.Write(r.Context(), websocket.MessageText, rawAck); err != nil {
			return
		}
		// Freeze server (never call conn.Read again, so coder/websocket won't reply to client Ping)
		<-stopHold
	}))
	defer srv.Close()

	cli.cfg.ServerURL = "ws" + strings.TrimPrefix(srv.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	fatal, runErr := cli.runOnce(ctx)
	elapsed := time.Since(start)
	cli.writeStatus(false)

	if fatal {
		t.Fatalf("expected non-fatal disconnect on frozen peer, got fatal err=%v", runErr)
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "ping") {
		t.Fatalf("expected ws ping/pong timeout error, got %v", runErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("keepalive took too long to detect frozen peer: %v", elapsed)
	}
	// Verify CoordinatorProbeIPs from auth_challenge were preloaded on transport immediately!
	if !tr.IsCoordinatorIP("198.51.100.42") || !tr.IsCoordinatorIP("203.0.113.99") {
		t.Fatal("expected CoordinatorProbeIPs from auth_challenge to be registered on transport immediately")
	}

	// Verify status.json accurately reflects disconnected state after ping failure
	rawStatus, err := os.ReadFile(filepath.Join(dir, statusFilename))
	if err != nil {
		t.Fatalf("read status.json: %v", err)
	}
	var snap StatusSnapshot
	if err := json.Unmarshal(rawStatus, &snap); err != nil {
		t.Fatalf("unmarshal status.json: %v", err)
	}
	if snap.Online || snap.State != "disconnected" {
		t.Fatalf("expected status.json online=false state=disconnected after ping failure, got %+v", snap)
	}
}

func TestIsRunningAsRootCallable(t *testing.T) {
	// Smoke test: ensures platform-specific privilege detection executes without error/panic.
	_ = IsRunningAsRoot()
}

func TestAuthChallengeHandshakeKeyRotationAndForgedFailClosed(t *testing.T) {
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	oldPub, oldPriv, _, _ := protocol.GenerateKeyPair()
	newPub, _, _, _ := protocol.GenerateKeyPair()
	_, evilPriv, _, _ := protocol.GenerateKeyPair()
	oldHex := hex.EncodeToString(oldPub)
	newHex := hex.EncodeToString(newPub)
	validRotSigHex := hex.EncodeToString(protocol.SignCoordKeyRotation(oldPriv, newPub))
	forgedRotSigHex := hex.EncodeToString(protocol.SignCoordKeyRotation(evilPriv, newPub))

	runScenario := func(t *testing.T, rotSigHex string, closeAfterAck bool) (bool, error, []string) {
		t.Helper()
		dir := t.TempDir()
		id, err := identity.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		// Pre-pin old Coordinator public key
		if err := identity.VerifyOrPinCoordinatorPubKey(dir, oldHex, ""); err != nil {
			t.Fatalf("pre-pin old key: %v", err)
		}
		q := quota.NewGuard(dir, protocol.LocalLimits{})
		tr := transport.NewEngine(id, q, "")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()

			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			challenge := "FLUXNET_AGENT_AUTH_V1:" + protocol.RandomHex(32)
			rawCh, _ := json.Marshal(struct {
				Type                string   `json:"type"`
				Payload             string   `json:"payload"`
				CoordinatorProbeIPs []string `json:"coordinator_probe_ips,omitempty"`
				CoordinatorPub      string   `json:"coordinator_pub,omitempty"`
				CoordinatorPubPrev  string   `json:"coordinator_pub_prev,omitempty"`
				CoordKeyRotateSig   string   `json:"coord_key_rotate_sig,omitempty"`
			}{
				Type:                "auth_challenge",
				Payload:             challenge,
				CoordinatorProbeIPs: []string{"198.51.100.77"},
				CoordinatorPub:      newHex,
				CoordinatorPubPrev:  oldHex,
				CoordKeyRotateSig:   rotSigHex,
			})
			if err := conn.Write(r.Context(), websocket.MessageText, rawCh); err != nil {
				return
			}
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
				NodeID:         id.NodeID,
				AccountAlias:   "rot-test",
				CoordinatorPub: newHex,
				Reachability:   "public",
			})
			if err := conn.Write(r.Context(), websocket.MessageText, rawAck); err != nil {
				return
			}
			if closeAfterAck {
				time.Sleep(50 * time.Millisecond)
				_ = conn.Close(websocket.StatusNormalClosure, "done")
			} else {
				_, _, _ = conn.Read(r.Context())
			}
		}))
		defer srv.Close()

		cli := NewClient(Config{
			ServerURL:        "ws" + strings.TrimPrefix(srv.URL, "http"),
			FluxToken:        key,
			DataDir:          dir,
			DevMode:          false, // Production pin enforcement!
			PingInterval:     time.Second,
			PingTimeout:      time.Second,
			HandshakeTimeout: 2 * time.Second,
		}, id, q, tr)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		fatal, runErr := cli.runOnce(ctx)
		pins, _ := identity.LoadPinnedCoordinatorPubKeys(dir)
		return fatal, runErr, pins
	}

	// (a) Valid coord_key_rotate_sig in auth_challenge seamlessly rotates pin and passes auth_ack (fatal=false on clean close)
	fatalOK, errOK, pinsOK := runScenario(t, validRotSigHex, true)
	if fatalOK {
		t.Fatalf("expected valid handshake key rotation to pass auth_ack (fatal=false), got fatal=true err=%v", errOK)
	}
	if len(pinsOK) != 2 || pinsOK[0] != newHex || pinsOK[1] != oldHex {
		t.Fatalf("expected rotated pins [new, old], got %v", pinsOK)
	}

	// (b) Forged coord_key_rotate_sig MUST NOT update coordinator.pin and MUST fail closed at auth_ack (fatal=true)
	fatalBad, errBad, pinsBad := runScenario(t, forgedRotSigHex, false)
	if !fatalBad || errBad == nil {
		t.Fatalf("expected forged handshake key rotation to fail closed with fatal=true, got fatal=%v err=%v", fatalBad, errBad)
	}
	if len(pinsBad) != 1 || pinsBad[0] != oldHex {
		t.Fatalf("forged rotation must leave original pin untouched, got %v", pinsBad)
	}
}

func TestKeepaliveHealthyIdleSurvivesAndReadTimeoutFiresWhenSilent(t *testing.T) {
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}

	// (a) Healthy idle session: server keeps reading (so WS Pong replies automatically) but sends NO JSON after auth_ack.
	// Connection must remain healthy past ReadTimeout (Pong refreshes lastPeerSeen) until ctx is cancelled cleanly.
	t.Run("healthy_idle_survives_via_pong", func(t *testing.T) {
		dir := t.TempDir()
		id, err := identity.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		q := quota.NewGuard(dir, protocol.LocalLimits{})
		tr := transport.NewEngine(id, q, "")
		tr.SetDevMode(true)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			ch := "FLUXNET_AGENT_AUTH_V1:" + protocol.RandomHex(32)
			rawCh, _ := protocol.MarshalEnvelope("auth_challenge", ch)
			if err := conn.Write(r.Context(), websocket.MessageText, rawCh); err != nil {
				return
			}
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
				NodeID:       id.NodeID,
				AccountAlias: "idle-ok",
				Reachability: "public",
			})
			if err := conn.Write(r.Context(), websocket.MessageText, rawAck); err != nil {
				return
			}
			// Actively drain reads so coder/websocket responds to WS Pings with Pongs, without sending any JSON frames.
			for {
				if _, _, err := conn.Read(r.Context()); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		cli := NewClient(Config{
			ServerURL:        "ws" + strings.TrimPrefix(srv.URL, "http"),
			FluxToken:        key,
			DataDir:          dir,
			DevMode:          true,
			PingInterval:     80 * time.Millisecond,
			PingTimeout:      120 * time.Millisecond,
			ReadTimeout:      200 * time.Millisecond,
			HandshakeTimeout: 2 * time.Second,
		}, id, q, tr)

		ctx, cancel := context.WithTimeout(context.Background(), 420*time.Millisecond)
		defer cancel()
		fatal, runErr := cli.runOnce(ctx)
		if fatal {
			t.Fatalf("unexpected fatal error on healthy idle session: %v", runErr)
		}
		if runErr != nil && (strings.Contains(runErr.Error(), "ping") || strings.Contains(runErr.Error(), "read timeout")) {
			t.Fatalf("healthy idle session was falsely killed by keepalive: %v", runErr)
		}
	})

	// (b) Silent peer with ReadTimeout < PingInterval triggers ws peer read timeout (proving readTimeout watchdog is active).
	t.Run("read_timeout_watchdog_fires", func(t *testing.T) {
		dir := t.TempDir()
		id, err := identity.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		q := quota.NewGuard(dir, protocol.LocalLimits{})
		tr := transport.NewEngine(id, q, "")
		tr.SetDevMode(true)

		hold := make(chan struct{})
		defer close(hold)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			ch := "FLUXNET_AGENT_AUTH_V1:" + protocol.RandomHex(32)
			rawCh, _ := protocol.MarshalEnvelope("auth_challenge", ch)
			_ = conn.Write(r.Context(), websocket.MessageText, rawCh)
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
				NodeID:       id.NodeID,
				AccountAlias: "silent-read-timeout",
				Reachability: "public",
			})
			_ = conn.Write(r.Context(), websocket.MessageText, rawAck)
			<-hold
		}))
		defer srv.Close()

		cli := NewClient(Config{
			ServerURL:        "ws" + strings.TrimPrefix(srv.URL, "http"),
			FluxToken:        key,
			DataDir:          dir,
			DevMode:          true,
			PingInterval:     5 * time.Second,
			PingTimeout:      1 * time.Second,
			ReadTimeout:      180 * time.Millisecond,
			HandshakeTimeout: 2 * time.Second,
		}, id, q, tr)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		fatal, runErr := cli.runOnce(ctx)
		if fatal || runErr == nil || !strings.Contains(runErr.Error(), "ws peer read timeout") {
			t.Fatalf("expected non-fatal ws peer read timeout, got fatal=%v err=%v", fatal, runErr)
		}
	})
}

func TestLocalConfigFingerprintSyncLifecycleAndPaceDefault(t *testing.T) {
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}

	var confirmLimits atomic.Bool
	var receivedAuths []protocol.AuthPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			return
		}
		var auth protocol.AuthPayload
		if err := json.Unmarshal(env.Payload, &auth); err != nil {
			return
		}
		receivedAuths = append(receivedAuths, auth)

		ch := "FLUXNET_AGENT_AUTH_V1:" + protocol.RandomHex(32)
		rawCh, _ := protocol.MarshalEnvelope("auth_challenge", ch)
		if err := conn.Write(r.Context(), websocket.MessageText, rawCh); err != nil {
			return
		}
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
		rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
			NodeID:          id.NodeID,
			AccountAlias:    "sync-test",
			Reachability:    "public",
			EffectiveLimits: auth.LocalLimits,
			LimitsSynced:    auth.SyncLocalLimits && confirmLimits.Load(),
		})
		if err := conn.Write(r.Context(), websocket.MessageText, rawAck); err != nil {
			return
		}
		time.Sleep(40 * time.Millisecond)
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. Default PaceMode must normalize to "burst", and first startup must send HasLocalLimits=true & SyncLocalLimits=true.
	lim1 := protocol.LocalLimits{
		QuotaTimezone:          "Asia/Shanghai",
		MinTaskIntervalSec:     10,
		LimitPerTaskBytes:      50 * 1024 * 1024,
		LimitDailyBytes:        10 * 1024 * 1024 * 1024,
		LimitMonthlyBytes:      100 * 1024 * 1024 * 1024,
		MonthlyResetDay:        1,
		BandwidthThresholdMbps: 50,
	}
	q1 := quota.NewGuard(dir, lim1)
	tr1 := transport.NewEngine(id, q1, "")
	cli1 := NewClient(Config{
		ServerURL:           wsURL,
		FluxToken:           key,
		DataDir:             dir,
		ListenPort:          49152,
		AdvertisePort:       49152,
		DevMode:             true,
		LocalLimits:         lim1,
		ExplicitLocalLimits: true,
	}, id, q1, tr1)
	if cli1.cfg.PaceMode != "burst" {
		t.Fatalf("expected default PaceMode=burst, got %q", cli1.cfg.PaceMode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = cli1.runOnce(ctx)

	if len(receivedAuths) != 1 {
		t.Fatalf("expected 1 auth message, got %d", len(receivedAuths))
	}
	if !receivedAuths[0].HasLocalLimits || !receivedAuths[0].SyncLocalLimits || !receivedAuths[0].ExplicitLocalLimits {
		t.Fatalf("expected first connect Has=true Sync=true Explicit=true, got %+v", receivedAuths[0])
	}
	if receivedAuths[0].PaceMode != "burst" {
		t.Fatalf("expected PaceMode=burst, got %q", receivedAuths[0].PaceMode)
	}
	if _, err := os.Stat(filepath.Join(dir, localLimitsHashFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unconfirmed auth_ack wrote fingerprint: %v", err)
	}
	if !cli1.shouldSyncLocalLimits() {
		t.Fatal("unconfirmed limits must remain pending")
	}
	confirmLimits.Store(true)
	_, _ = cli1.runOnce(ctx)
	if _, err := os.Stat(filepath.Join(dir, localLimitsHashFilename)); err != nil {
		t.Fatalf("expected %s persisted after auth_ack: %v", localLimitsHashFilename, err)
	}

	// 2. Normal reconnect (new client with SAME config) must send SyncLocalLimits=false so Web console edits are preserved.
	cli2 := NewClient(Config{
		ServerURL:           wsURL,
		FluxToken:           key,
		DataDir:             dir,
		ListenPort:          49152,
		AdvertisePort:       49152,
		DevMode:             true,
		LocalLimits:         lim1,
		ExplicitLocalLimits: true,
	}, id, q1, tr1)
	_, _ = cli2.runOnce(ctx)
	if len(receivedAuths) != 3 {
		t.Fatalf("expected 3 auth messages, got %d", len(receivedAuths))
	}
	if receivedAuths[2].SyncLocalLimits {
		t.Fatalf("expected SyncLocalLimits=false on unchanged reconnect, got true")
	}

	// 3. Reinstall / config change (e.g. PaceMode=even + unlimited daily) must flip SyncLocalLimits=true again.
	lim3 := lim1
	lim3.LimitDailyBytes = 0
	q3 := quota.NewGuard(dir, lim3)
	tr3 := transport.NewEngine(id, q3, "")
	cli3 := NewClient(Config{
		ServerURL:           wsURL,
		FluxToken:           key,
		DataDir:             dir,
		ListenPort:          49152,
		AdvertisePort:       49152,
		PaceMode:            "even",
		DevMode:             true,
		LocalLimits:         lim3,
		ExplicitLocalLimits: true,
	}, id, q3, tr3)
	_, _ = cli3.runOnce(ctx)
	if len(receivedAuths) != 4 {
		t.Fatalf("expected 4 auth messages, got %d", len(receivedAuths))
	}
	if !receivedAuths[3].SyncLocalLimits || receivedAuths[3].PaceMode != "even" || receivedAuths[3].LocalLimits.LimitDailyBytes != 0 {
		t.Fatalf("expected SyncLocalLimits=true PaceMode=even Daily=0 after config change, got %+v", receivedAuths[3])
	}
}

func TestLegacyAgentKeepsRemoteLimitsAndIgnoresPortAndSystemTimezone(t *testing.T) {
	dir := t.TempDir()
	if _, err := identity.LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DataDir: dir, ListenPort: 49152, LocalLimits: protocol.LocalLimits{QuotaTimezone: "UTC"}}
	first := NewClient(cfg, id, nil, nil)
	if first.shouldSyncLocalLimits() {
		t.Fatal("existing identity with default limits requested sync on migration")
	}
	if _, err := os.Stat(first.localConfigHashPath()); err != nil {
		t.Fatal(err)
	}
	cfg.ListenPort, cfg.AdvertisePort = 50000, 50001
	cfg.LocalLimits.QuotaTimezone = "Asia/Shanghai"
	if NewClient(cfg, id, nil, nil).shouldSyncLocalLimits() {
		t.Fatal("port and implicit system timezone changes must not trigger sync")
	}
	cfg.ExplicitQuotaTimezone = true
	if !NewClient(cfg, id, nil, nil).shouldSyncLocalLimits() {
		t.Fatal("explicit quota timezone changes must trigger sync")
	}
}

func TestMaintenance503ExposesClampedRetryAfter(t *testing.T) {
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	q := quota.NewGuard(dir, protocol.LocalLimits{})
	tr := transport.NewEngine(id, q, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "200")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := NewClient(Config{DataDir: dir, FluxToken: key, ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http")}, id, q, tr)
	fatal, err := c.runOnce(context.Background())
	var retry *maintenanceRetryError
	if fatal || !errors.As(err, &retry) || retry.delay != 200*time.Second {
		t.Fatalf("fatal=%t retry=%+v err=%v", fatal, retry, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for raw, want := range map[string]time.Duration{
		"1": 5 * time.Second, "400": 300 * time.Second, "invalid": 30 * time.Second,
		now.Add(time.Minute).Format(http.TimeFormat): time.Minute,
	} {
		if got := maintenanceRetryDelay(raw, now); got != want {
			t.Errorf("Retry-After %q parsed as %v, want %v", raw, got, want)
		}
	}
}
