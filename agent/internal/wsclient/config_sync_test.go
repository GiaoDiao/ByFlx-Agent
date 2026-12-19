package wsclient

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/pkg/protocol"

	"github.com/coder/websocket"
)

func TestLiveConfigAppliesAndAcknowledgesListenerChanges(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	accessKey, err := protocol.GenerateAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	limits := protocol.LocalLimits{LimitDailyBytes: 1000}
	guard := quota.NewGuard(dir, limits)
	engine := transport.NewEngine(id, guard, "")
	defer engine.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	messages := make(chan protocol.Envelope, 4)
	var srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		_, raw, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var env protocol.Envelope
		var auth protocol.AuthPayload
		if json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.Payload, &auth) != nil || !protocol.HasCapability(auth.Capabilities, protocol.CapConfigAckV1) {
			return
		}
		ack, _ := protocol.MarshalEnvelope("auth_ack", protocol.AuthAckPayload{NodeID: id.NodeID, CoordinatorPub: testTaskSigningPub, EffectiveLimits: limits, ServerTimeMs: time.Now().UnixMilli()})
		if ws.Write(ctx, websocket.MessageText, ack) != nil {
			return
		}
		busy, err := net.Listen("tcp", ":0")
		if err != nil {
			return
		}
		defer busy.Close()
		port := busy.Addr().(*net.TCPAddr).Port
		for _, config := range []protocol.ConfigPushPayload{
			{ConfigID: 1, ListenPort: &port, EffectiveLimits: protocol.LocalLimits{LimitDailyBytes: 500}},
			{ConfigID: 2, EffectiveLimits: protocol.LocalLimits{LimitDailyBytes: 200}},
		} {
			push, _ := protocol.MarshalEnvelope("config_push", config)
			if ws.Write(ctx, websocket.MessageText, push) != nil {
				return
			}
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil || json.Unmarshal(raw, &env) != nil {
					return
				}
				if env.Type == "heartbeat" {
					continue
				}
				messages <- protocol.Envelope{Type: env.Type, Payload: append(json.RawMessage(nil), env.Payload...)}
				if env.Type == "config_ack" {
					break
				}
			}
		}
	}))
	defer srv.Close()
	client := NewClient(Config{FluxToken: accessKey, DataDir: dir, DevMode: true, LocalLimits: limits, ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http")}, id, guard, engine)
	_, _ = client.runOnce(ctx)
	if len(messages) != 3 {
		t.Fatalf("expected port failure, failed acknowledgment, and successful acknowledgment, got %d messages", len(messages))
	}
	portReport := <-messages
	failed := <-messages
	applied := <-messages
	var first, second protocol.ConfigAckPayload
	_ = json.Unmarshal(failed.Payload, &first)
	_ = json.Unmarshal(applied.Payload, &second)
	if portReport.Type != "port_changed" || failed.Type != "config_ack" || first.ConfigID != 1 || first.Error == "" || applied.Type != "config_ack" || second.ConfigID != 2 || second.Error != "" {
		t.Fatalf("unexpected config acknowledgments: %+v / %+v / %+v", portReport, first, second)
	}
	_, _, remaining, _, _ := guard.Snapshot()
	if remaining != 200 {
		t.Fatalf("expected 200 bytes remaining after latest push, got %d", remaining)
	}
}
