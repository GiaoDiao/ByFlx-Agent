package transport

import (
	"context"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/pkg/protocol"
)

func TestRejectionSummaryUsesFamilyNotSubnet(t *testing.T) {
	eng := NewEngine(nil, nil, "")
	eng.recordFailure("192.0.2.14", "tls_hs")
	eng.recordFailure("::ffff:198.51.100.2", "tls_hs")
	eng.recordFailure("2001:db8::1", "rate_limit")
	if len(eng.failAgg) != 2 || eng.failAgg["ipv4|tls_hs"] != 2 || eng.failAgg["ipv6|rate_limit"] != 1 {
		t.Fatal("expected rejection counts grouped only by address family and reason")
	}
}

func TestExecuteTaskFailsClosedWithoutCoordinatorPubKey(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	q := quota.NewGuard(dir, protocol.LocalLimits{LimitPerTaskBytes: 1024 * 1024})
	eng := NewEngine(id, q, "")

	res := eng.ExecuteTask(context.Background(), protocol.TaskAssignPayload{
		Role:     "sender",
		DialMode: "A_DIALS_B",
		Token: protocol.TaskToken{
			Version:       protocol.FrameVersion,
			TaskID:        protocol.NewUUIDv7(),
			TotalBytes:    65536,
			AddressFamily: 4,
			DialDirection: "A_DIALS_B",
			IssuedAt:      time.Now().UnixMilli(),
			ExpiresUnix:   time.Now().Add(time.Minute).Unix(),
		},
	})
	if res.Err == nil || res.Stage != "handshake" {
		t.Fatalf("expected fail-closed handshake error when coordPub is unset, got stage=%q err=%v", res.Stage, res.Err)
	}
}
