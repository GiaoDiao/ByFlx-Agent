package wsclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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

const testAccessKey = "a1F2b3L4c5Y6d7x8e9m0g1n2h3p4j5q6"

func TestLoadAccessKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accessKeyFilename)

	if key, err := LoadAccessKey(dir, ""); !errors.Is(err, ErrAccessKeyRequired) || key != "" {
		t.Fatalf("missing key should return ErrAccessKeyRequired, got key=%q err=%v", key, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key must not create access.key: %v", err)
	}
	if key, err := LoadAccessKey(dir, "   "); !errors.Is(err, ErrAccessKeyRequired) || key != "" {
		t.Fatalf("whitespace-only key without file should return ErrAccessKeyRequired, got key=%q err=%v", key, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("whitespace-only key must not create access.key: %v", err)
	}
	if !strings.Contains(ErrAccessKeyRequired.Error(), "https://byflx.com") {
		t.Fatalf("ErrAccessKeyRequired should guide users to https://byflx.com: %v", ErrAccessKeyRequired)
	}

	if _, err := LoadAccessKey(dir, "invalid"); !errors.Is(err, protocol.ErrInvalidAccessKey) {
		t.Fatalf("expected ErrInvalidAccessKey for invalid explicit key, got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid explicit key wrote a file: %v", err)
	}

	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAccessKey(dir, ""); !errors.Is(err, ErrAccessKeyRequired) {
		t.Fatalf("expected ErrAccessKeyRequired for empty key on disk, got %v", err)
	}

	if err := os.WriteFile(path, []byte("invalid"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAccessKey(dir, ""); !errors.Is(err, protocol.ErrInvalidAccessKey) {
		t.Fatalf("expected ErrInvalidAccessKey for invalid key on disk, got %v", err)
	}

	// Non-alphanumeric 32-char key must fail with opaque error without leaking rules
	if err := ValidateAccessKeyFormat(strings.Repeat("!", 32)); !errors.Is(err, protocol.ErrInvalidAccessKey) {
		t.Fatalf("expected ErrInvalidAccessKey for non-alphanumeric key, got %v", err)
	}
	// Client-side syntax check accepts any 32-char ASCII alphanumeric string;
	// hidden signature validation is enforced strictly server-side.
	if err := ValidateAccessKeyFormat(strings.Repeat("A", 32)); err != nil {
		t.Fatalf("expected client-side format check to accept 32-char alphanumeric key, got %v", err)
	}

	if key, err := LoadAccessKey(dir, " "+testAccessKey+"\n"); err != nil || key != testAccessKey {
		t.Fatalf("could not set explicit key: %v", err)
	}
	checkSavedKey(t, dir)
}

func TestEmptyKeyAnd401ErrorsAreFatal(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("empty_key_halts_before_dial", func(t *testing.T) {
		var dialCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dialCount.Add(1)
			http.Error(w, "should not dial", http.StatusTeapot)
		}))
		defer server.Close()

		cfg := Config{ServerURL: "ws" + strings.TrimPrefix(server.URL, "http"), DataDir: dir, DevMode: true}
		q := quota.NewGuard(dir, cfg.LocalLimits)
		tr := transport.NewEngine(id, q, "")
		defer tr.Close()

		client := NewClient(cfg, id, q, tr)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		fatal, runOnceErr := client.runOnce(ctx)
		if !fatal || !errors.Is(runOnceErr, ErrAccessKeyRequired) {
			t.Fatalf("expected fatal ErrAccessKeyRequired from runOnce, got fatal=%v err=%v", fatal, runOnceErr)
		}
		if runErr := client.Run(ctx); !errors.Is(runErr, ErrAccessKeyRequired) {
			t.Fatalf("expected ErrAccessKeyRequired from Run, got %v", runErr)
		}
		if got := dialCount.Load(); got != 0 {
			t.Fatalf("empty key must not dial coordinator, got %d dial(s)", got)
		}
	})

	for _, tc := range []struct {
		name    string
		code    string
		message string
	}{
		{
			name:    "401_INVALID_KEY",
			code:    "401_INVALID_KEY",
			message: "invalid or unregistered access key: please verify your key or register at https://byflx.com",
		},
		{
			name:    "401_KEY_REQUIRED",
			code:    "401_KEY_REQUIRED",
			message: "access key required: please register at https://byflx.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dialCount.Add(1)
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.CloseNow()
				if _, _, err := conn.Read(r.Context()); err != nil {
					t.Error(err)
					return
				}
				msg, err := protocol.MarshalEnvelope("error", map[string]string{
					"code":    tc.code,
					"message": tc.message,
				})
				if err != nil {
					t.Error(err)
					return
				}
				if err := conn.Write(r.Context(), websocket.MessageText, msg); err != nil {
					t.Error(err)
					return
				}
				conn.Close(websocket.StatusPolicyViolation, tc.code)
			}))
			defer server.Close()

			cfg := Config{
				ServerURL: "ws" + strings.TrimPrefix(server.URL, "http"),
				FluxToken: testAccessKey,
				DataDir:   dir,
				DevMode:   true,
			}
			q := quota.NewGuard(dir, cfg.LocalLimits)
			tr := transport.NewEngine(id, q, "")
			defer tr.Close()

			client := NewClient(cfg, id, q, tr)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			fatal, err := client.runOnce(ctx)
			if !fatal {
				t.Fatalf("expected fatal=true for %s, got fatal=false err=%v", tc.code, err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.code) || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected error containing code %q and message %q, got %v", tc.code, tc.message, err)
			}

			runErr := client.Run(ctx)
			var denial *Rejection
			if !errors.As(runErr, &denial) || denial.Code != tc.code {
				t.Fatalf("expected typed permanent rejection, got %v", runErr)
			}
			client.writeStatus(true) // A late ping from the previous session must not restore health.
			if err := CheckHealth(dir); err == nil || !strings.Contains(err.Error(), tc.code) {
				t.Fatalf("health must report rejection: %v", err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, statusFilename))
			if err != nil || strings.Contains(string(raw), tc.message) || strings.Contains(string(raw), testAccessKey) {
				t.Fatal("status must include only a sanitized rejection code")
			}
			if runErr == nil || !strings.Contains(runErr.Error(), tc.code) || !strings.Contains(runErr.Error(), tc.message) {
				t.Fatalf("expected Run to halt immediately with code %q and message %q, got %v", tc.code, tc.message, runErr)
			}
			if got := dialCount.Load(); got != 2 {
				t.Fatalf("expected exactly 2 dials (1 runOnce + 1 Run without retry), got %d", got)
			}
		})
	}
}

func TestAuthAckAccessKeyDoesNotOverwriteLocalKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadAccessKey(dir, testAccessKey); err != nil {
		t.Fatal(err)
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}

	const serverInjectedKey = "Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4"
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		_, data, err := conn.Read(r.Context())
		var env protocol.Envelope
		var req protocol.AuthPayload
		if err != nil || json.Unmarshal(data, &env) != nil || env.Type != "auth" ||
			json.Unmarshal(env.Payload, &req) != nil || req.PublicKey != id.PubKeyHex || !req.KeyChallenge {
			t.Errorf("invalid auth request: %v", err)
			return
		}
		received <- req.FluxToken

		// Construct auth_ack JSON with a legacy access_key field without referencing
		// protocol.AuthAckPayload.AccessKey so the agent remains decoupled after removal.
		msg, err := protocol.MarshalEnvelope("auth_ack", map[string]any{
			"server_time_ms":  time.Now().UnixMilli(),
			"coordinator_pub": testTaskSigningPub,
			"node_id":         id.NodeID,
			"account_alias":   "Test Agent",
			"access_key":      serverInjectedKey,
		})
		if err != nil {
			t.Error(err)
			return
		}
		if err := conn.Write(r.Context(), websocket.MessageText, msg); err != nil {
			t.Error(err)
			return
		}
		conn.Close(websocket.StatusNormalClosure, "")
	}))
	defer server.Close()

	cfg := Config{
		ServerURL: "ws" + strings.TrimPrefix(server.URL, "http"),
		FluxToken: testAccessKey,
		DataDir:   dir,
		DevMode:   true,
	}
	q := quota.NewGuard(dir, cfg.LocalLimits)
	tr := transport.NewEngine(id, q, "")
	defer tr.Close()

	client := NewClient(cfg, id, q, tr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if fatal, err := client.runOnce(ctx); fatal || websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("unexpected disconnect (fatal=%t): %v", fatal, err)
	}

	select {
	case sent := <-received:
		if sent != testAccessKey {
			t.Fatalf("auth sent unexpected key %q, want %q", sent, testAccessKey)
		}
	case <-ctx.Done():
		t.Fatal("auth did not reach coordinator")
	}

	if client.cfg.FluxToken != testAccessKey {
		t.Fatalf("auth_ack overwrote in-memory FluxToken: got %q, want %q", client.cfg.FluxToken, testAccessKey)
	}
	checkSavedKey(t, dir)
}

func checkSavedKey(t *testing.T, dir string) {
	t.Helper()
	if key, err := LoadAccessKey(dir, ""); err != nil || key != testAccessKey {
		t.Fatalf("could not load saved key: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, accessKeyFilename))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("access.key has mode %o", info.Mode().Perm())
		}
	}
}
