package wsclient

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/pkg/protocol"
	"github.com/coder/websocket"
)

func TestFamilyCheckProofOnly(t *testing.T) {
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := protocol.FamilyCheckRequest{Family: 4, Nonce: protocol.RandomHex(16)}
	verified := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx := r.Context()
		_, raw, err := conn.Read(ctx)
		var env protocol.Envelope
		var auth protocol.AuthPayload
		if err != nil || json.Unmarshal(raw, &env) != nil || env.Type != "auth" || json.Unmarshal(env.Payload, &auth) != nil || auth.FamilyCheck != check.Nonce || auth.PublicKey != id.PubKeyHex || auth.FluxToken != "" || auth.EndpointSecret != "" || !auth.KeyChallenge {
			return
		}
		challenge := "FLUXNET_FAMILY_V1:" + check.Nonce + ":" + protocol.RandomHex(32)
		msg, _ := protocol.MarshalEnvelope("auth_challenge", challenge)
		if conn.Write(ctx, websocket.MessageText, msg) != nil {
			return
		}
		_, raw, err = conn.Read(ctx)
		var sig string
		if err != nil || json.Unmarshal(raw, &env) != nil || env.Type != "auth_proof" || json.Unmarshal(env.Payload, &sig) != nil {
			return
		}
		proof, _ := hex.DecodeString(sig)
		verified <- ed25519.Verify(id.PublicKey, []byte(challenge), proof)
	}))
	defer srv.Close()
	c := Client{id: id, cfg: Config{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), FluxToken: "not-for-secondary"}}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c.checkFamily(ctx, check)
	if len(verified) != 1 || !<-verified {
		t.Fatal("missing isolated proof")
	}
}
