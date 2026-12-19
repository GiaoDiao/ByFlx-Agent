package wsclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fluxnet/agent/internal/coordclock"
	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/pkg/protocol"
	"github.com/coder/websocket"
)

func TestSyncRetriesAndExpiry(t *testing.T) {
	start := time.Now()
	var clock coordclock.Clock
	clock.Start(start.UnixMilli(), start)
	s := sessionSync{lastGood: start}
	var previous string
	for _, sec := range []int{0, 15, 45, 105, 225, 345} {
		now := start.Add(time.Duration(sec) * time.Second)
		if sec != 0 {
			if n, stale := s.probe(now.Add(-time.Millisecond)); n != "" || stale {
				t.Fatal("retried too soon")
			}
		}
		nonce, stale := s.probe(now)
		if stale || nonce == "" || nonce == previous {
			t.Fatalf("bad retry at %ds", sec)
		}
		if sec == 15 && s.needsReconnect(&clock, protocol.TimeSyncReply{Nonce: nonce, ServerTimeMs: now.UnixMilli()}, now.Add(4*time.Second)) {
			t.Fatal("late reply caused reconnect")
		}
		if sec == 45 && s.needsReconnect(&clock, protocol.TimeSyncReply{Nonce: nonce}, now) {
			t.Fatal("malformed reply caused reconnect")
		}
		previous = nonce
	}
	good := start.Add(345 * time.Second)
	received := good.Add(200 * time.Millisecond)
	if s.needsReconnect(&clock, protocol.TimeSyncReply{Nonce: previous, ServerTimeMs: good.Add(100 * time.Millisecond).UnixMilli()}, received) {
		t.Fatal("valid sync rejected")
	}
	if n, _ := s.probe(good.Add(299 * time.Second)); n != "" {
		t.Fatal("retry not reset")
	}
	if n, _ := s.probe(good.Add(300 * time.Second)); n == "" {
		t.Fatal("normal sync not resumed")
	}
	if n, _ := s.probe(good.Add(315 * time.Second)); n == "" {
		t.Fatal("backoff not reset")
	}
	if _, stale := s.probe(received.Add(15 * time.Minute)); !stale {
		t.Fatal("stale clock did not require reconnect")
	}
}

func TestTransientReconnectCannotRollOverQuota(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	server := time.Date(2026, 1, 31, 23, 59, 0, 0, time.UTC)
	if _, err := id.RotateTransportCertAt(server); err != nil {
		t.Fatal(err)
	}
	limits := protocol.LocalLimits{QuotaTimezone: "UTC", LimitDailyBytes: 1000, LimitMonthlyBytes: 1000}
	guard := quota.NewGuardWithOptions(dir, limits, quota.Options{OverheadFactor: 1})
	engine := transport.NewEngine(id, guard, "")
	defer engine.Close()
	engine.Clock.Start(server.UnixMilli(), time.Now())
	if err := guard.ApplyRemote(limits); err != nil {
		t.Fatal(err)
	}
	guard.RecordBytes(900)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	samples := make(chan time.Time, 2)
	samples <- server.Add(2 * time.Minute)
	samples <- server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		sample := <-samples
		ack, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{NodeID: id.NodeID, CoordinatorPub: testTaskSigningPub, ServerTimeMs: sample.UnixMilli(), EffectiveLimits: limits})
		if conn.Write(ctx, websocket.MessageText, ack) != nil {
			return
		}
		_, raw, err := conn.Read(ctx)
		if sample.After(server) {
			if err == nil {
				t.Error("unexpected heartbeat before confirmation")
			}
			return
		}
		var env protocol.Envelope
		var hb protocol.HeartbeatPayload
		if err != nil || json.Unmarshal(raw, &env) != nil || env.Type != "heartbeat" || json.Unmarshal(env.Payload, &hb) != nil || hb.UsedDailyBytes != 900 || hb.UsedMonthlyBytes != 900 {
			t.Error("corrected session lost quota")
		}
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	}))
	defer srv.Close()
	client := NewClient(Config{FluxToken: key, DataDir: dir, DevMode: true, ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http")}, id, guard, engine)
	if fatal, err := client.runOnce(ctx); fatal || err == nil || !strings.Contains(err.Error(), "requires confirmation") {
		t.Fatalf("jump not rejected: %v", err)
	}
	if fatal, err := client.runOnce(ctx); fatal || websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("normal reconnect failed: %v", err)
	}
	reloaded := quota.NewGuardWithOptions(dir, limits, quota.Options{OverheadFactor: 1})
	reloaded.SetClock(engine.Clock.Now)
	if d, m, _, _, _ := reloaded.Snapshot(); d != 900 || m != 900 || reloaded.AllowTask(900) {
		t.Fatalf("usage after restart: %d/%d", d, m)
	}
}

func TestSessionTimeSync(t *testing.T) {
	for _, tc := range []struct {
		name      string
		offset    time.Duration
		wantError string
	}{
		{"missing", 0, "missing or invalid coordinator time"},
		{"slow_host", 206 * time.Second, ""},
		{"fast_host", -206 * time.Second, ""},
		{"future_cert", -time.Hour, "transport certificate renewed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			dir := t.TempDir()
			id, err := identity.LoadOrCreate(dir)
			if err != nil {
				t.Fatal(err)
			}
			key, err := protocol.GenerateAccessKey()
			if err != nil {
				t.Fatal(err)
			}
			q := quota.NewGuard(dir, protocol.LocalLimits{})
			engine := transport.NewEngine(id, q, "")
			defer engine.Close()
			serverNow := func() time.Time { return time.Now().Add(tc.offset) }
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				_, raw, err := conn.Read(ctx)
				var env protocol.Envelope
				var auth protocol.AuthPayload
				if err != nil || json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.Payload, &auth) != nil || auth.TLSSPKISHA256 != id.ClientTLSSPKIHex() {
					t.Error("missing or stale certificate pin")
					return
				}
				ms := serverNow().UnixMilli()
				if tc.name == "missing" {
					ms = 0
				}
				ack, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{NodeID: id.NodeID, CoordinatorPub: testTaskSigningPub, ServerTimeMs: ms})
				if conn.Write(ctx, websocket.MessageText, ack) != nil {
					return
				}
				_, raw, err = conn.Read(ctx)
				if err != nil {
					return
				}
				var hb protocol.HeartbeatPayload
				if json.Unmarshal(raw, &env) != nil || env.Type != "heartbeat" || json.Unmarshal(env.Payload, &hb) != nil || len(hb.TimeNonce) != 32 || time.UnixMilli(hb.SyncedTimeMs).Sub(serverNow()).Abs() > time.Second {
					t.Error("first heartbeat did not use the coordinator clock")
					return
				}
				for _, reply := range []protocol.TimeSyncReply{
					{Nonce: protocol.RandomHex(16), ServerTimeMs: ms + 60000},
					{Nonce: hb.TimeNonce, ServerTimeMs: serverNow().Add(2 * time.Second).UnixMilli()},
					{Nonce: hb.TimeNonce, ServerTimeMs: ms + 60000},
				} {
					msg, _ := protocol.MarshalEnvelope("time_sync", reply)
					if conn.Write(ctx, websocket.MessageText, msg) != nil {
						return
					}
				}
				_ = conn.Close(websocket.StatusNormalClosure, "done")
			}))
			defer srv.Close()
			client := NewClient(Config{FluxToken: key, DataDir: dir, DevMode: true, ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http")}, id, q, engine)
			oldPin := id.ClientTLSSPKIHex()
			fatal, err := client.runOnce(ctx)
			if tc.wantError != "" {
				if fatal || err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected retryable %q, got %v", tc.wantError, err)
				}
				if tc.name == "missing" {
					if client.bound.Load() {
						t.Fatal("missing time accepted")
					}
					return
				}
				if id.ClientTLSSPKIHex() == oldPin {
					t.Fatal("certificate was not regenerated")
				}
				fatal, err = client.runOnce(ctx)
			}
			if fatal || websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Fatalf("unexpected session failure: %v", err)
			}
			if delta := engine.Clock.Now().Sub(serverNow()); (delta - 2*time.Second).Abs() > time.Second {
				t.Fatalf("time sync offset = %v", delta)
			}
		})
	}
}
