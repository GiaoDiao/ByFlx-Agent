package wsclient

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/updater"
	"fluxnet/pkg/protocol"
)

func TestUpgradePushRequiresLocalOptInEvenWithForce(t *testing.T) {
	old1, old2 := updater.ReleasePubKey1Hex, updater.ReleasePubKey2Hex
	defer func() { updater.ReleasePubKey1Hex, updater.ReleasePubKey2Hex = old1, old2 }()
	updater.ReleasePubKey1Hex, updater.ReleasePubKey2Hex = strings.Repeat("ab", 32), ""
	c := &Client{id: &identity.Identity{NodeID: "test-node"}, cfg: Config{InstallMode: "script"}}
	for _, mode := range []string{"script", "docker"} {
		c.cfg.InstallMode = mode
		c.cfg.AllowRemoteUpgrade = mode == "docker"
		if c.remoteUpgradeAllowed() {
			t.Fatal("unexpected upgrade capability")
		}
		ch := make(chan []byte, 1)
		c.handleRemoteUpgrade(context.Background(), ch, protocol.UpgradePushPayload{TargetVersion: "latest", Force: true, DownloadURL: "https://example.invalid/"})
		var env protocol.Envelope
		var status protocol.UpgradeStatusPayload
		select {
		case raw := <-ch:
			if json.Unmarshal(raw, &env) != nil || env.Type != "upgrade_status" || json.Unmarshal(env.Payload, &status) != nil || status.Stage != "skipped" {
				t.Fatal("local refusal was not reported")
			}
		default:
			t.Fatal("missing refusal")
		}
	}
	c.cfg.InstallMode = "script"
	if !c.remoteUpgradeAllowed() {
		t.Fatal("authorized signed native agent should accept")
	}
	updater.ReleasePubKey1Hex = ""
	if c.remoteUpgradeAllowed() {
		t.Fatal("missing trust root")
	}
}
