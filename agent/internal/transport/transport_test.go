package transport

import (
	"context"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/pkg/protocol"
)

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
