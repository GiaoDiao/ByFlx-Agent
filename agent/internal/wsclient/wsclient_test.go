package wsclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		rawAck, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{
			ServerTimeMs:   time.Now().UnixMilli(),
			CoordinatorPub: testTaskSigningPub,
			NodeID:         id.NodeID,
			AccountAlias:   "testnode",
			Reachability:   "public",
		})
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
				ServerTimeMs:   time.Now().UnixMilli(),
				CoordinatorPub: testTaskSigningPub,
				NodeID:         id.NodeID,
				AccountAlias:   "idle-ok",
				Reachability:   "public",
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
		if !errors.Is(runErr, context.DeadlineExceeded) {
			t.Fatalf("healthy idle session must survive until parent deadline: %v", runErr)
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
				ServerTimeMs:   time.Now().UnixMilli(),
				CoordinatorPub: testTaskSigningPub,
				NodeID:         id.NodeID,
				AccountAlias:   "silent-read-timeout",
				Reachability:   "public",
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
