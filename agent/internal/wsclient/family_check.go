package wsclient

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fluxnet/pkg/protocol"
	"github.com/coder/websocket"
)

// checkFamily connects only to the configured coordinator. A proxy would prove
// the proxy's network family, so skip the optional check when one is required.
func (c *Client) checkFamily(parent context.Context, check protocol.FamilyCheckRequest) {
	if (check.Family != 4 && check.Family != 6) || len(check.Nonce) != 32 {
		return
	}
	if _, err := hex.DecodeString(check.Nonce); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 18*time.Second)
	defer cancel()
	client := familyClient(check.Family)
	defer client.CloseIdleConnections()
	conn, _, err := websocket.Dial(ctx, c.cfg.ServerURL, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(16 << 10)
	auth, _ := protocol.MarshalEnvelope("auth", protocol.AuthPayload{FamilyCheck: check.Nonce, KeyChallenge: true, PublicKey: c.id.PubKeyHex})
	if conn.Write(ctx, websocket.MessageText, auth) != nil {
		return
	}
	_, raw, err := conn.Read(ctx)
	var env protocol.Envelope
	var challenge string
	prefix := "FLUXNET_FAMILY_V1:" + check.Nonce + ":"
	if err != nil || json.Unmarshal(raw, &env) != nil || env.Type != "auth_challenge" || json.Unmarshal(env.Payload, &challenge) != nil || !strings.HasPrefix(challenge, prefix) || len(challenge) != len(prefix)+64 {
		return
	}
	proof, _ := protocol.MarshalEnvelope("auth_proof", hex.EncodeToString(ed25519.Sign(c.id.PrivateKey, []byte(challenge))))
	if conn.Write(ctx, websocket.MessageText, proof) == nil {
		// The server closes this proof-only socket once the check finishes.
		_, _, _ = conn.Read(ctx)
	}
}

func familyClient(family int) *http.Client {
	network := "tcp4"
	if family == 6 {
		network = "tcp6"
	}
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: func(r *http.Request) (*url.URL, error) {
				proxy, err := http.ProxyFromEnvironment(r)
				if proxy != nil {
					return nil, http.ErrNotSupported
				}
				return nil, err
			},
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, network, addr)
			},
		},
	}
	return client
}
