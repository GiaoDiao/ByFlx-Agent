package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
)

const (
	HashPathDataDomain  = "BT-DATA-v1"
	HashPathProbeDomain = "BT-PROBE-v1"
	ProbeRespDomain     = "BT-PROBE-RESP-v1"
	CoordKeyRotDomain   = "BT-COORD-ROTATE-v1"
	UpgradeProtocolName = "bytetide-data/1"
)

// ComputeDataPath computes the one-time HMAC-SHA256 data-plane path (§4.3):
// "/" + hex(HMAC-SHA256(endpoint_secret, "BT-DATA-v1" || task_id || dialer_node_id || listener_node_id || U64BE(expires_unix)))
func ComputeDataPath(secret []byte, taskID, dialerNodeID, listenerNodeID string, expiresUnix int64) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(HashPathDataDomain))
	_, _ = mac.Write([]byte(taskID))
	_, _ = mac.Write([]byte(dialerNodeID))
	_, _ = mac.Write([]byte(listenerNodeID))
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(expiresUnix))
	_, _ = mac.Write(ts[:])
	return "/" + hex.EncodeToString(mac.Sum(nil))
}

// ComputeProbePath computes the one-time HMAC-SHA256 reachability probe path (§4.5):
// "/" + hex(HMAC-SHA256(endpoint_secret, "BT-PROBE-v1" || nonce || U64BE(ts_unix)))
func ComputeProbePath(secret []byte, nonce string, tsUnix int64) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(HashPathProbeDomain))
	_, _ = mac.Write([]byte(nonce))
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(tsUnix))
	_, _ = mac.Write(ts[:])
	return "/" + hex.EncodeToString(mac.Sum(nil))
}

// ConstantTimePathEqual compares two HTTP paths in constant time.
func ConstantTimePathEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func probeRespPayload(nodeID, nonce string, tsUnix int64) []byte {
	buf := make([]byte, 0, len(ProbeRespDomain)+len(nodeID)+len(nonce)+8)
	buf = append(buf, []byte(ProbeRespDomain)...)
	buf = append(buf, []byte(nodeID)...)
	buf = append(buf, []byte(nonce)...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(tsUnix))
	buf = append(buf, ts[:]...)
	return buf
}

// SignProbeResponse signs a reachability probe challenge using the node's Ed25519 identity key (§4.5).
func SignProbeResponse(priv ed25519.PrivateKey, nodeID, nonce string, tsUnix int64) []byte {
	return ed25519.Sign(priv, probeRespPayload(nodeID, nonce, tsUnix))
}

// VerifyProbeResponse verifies a node's signed reachability probe response (§4.5).
func VerifyProbeResponse(pub ed25519.PublicKey, nodeID, nonce string, tsUnix int64, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, probeRespPayload(nodeID, nonce, tsUnix), sig)
}

// SignCoordKeyRotation signs a new Coordinator Ed25519 public key with the old Coordinator private key (§4.7.6).
func SignCoordKeyRotation(oldPriv ed25519.PrivateKey, newPub ed25519.PublicKey) []byte {
	msg := append([]byte(CoordKeyRotDomain), newPub...)
	return ed25519.Sign(oldPriv, msg)
}

// VerifyCoordKeyRotation verifies a Coordinator key rotation announcement (§4.7.6).
func VerifyCoordKeyRotation(oldPub, newPub ed25519.PublicKey, sig []byte) bool {
	if len(oldPub) != ed25519.PublicKeySize || len(newPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := append([]byte(CoordKeyRotDomain), newPub...)
	return ed25519.Verify(oldPub, msg, sig)
}

// EncodeTaskTokenBase64URL encodes a signed TaskToken as base64url JSON for the X-BT-Token HTTP header (§4.4).
func EncodeTaskTokenBase64URL(tok *TaskToken) (string, error) {
	if tok == nil {
		return "", errors.New("nil task token")
	}
	raw, err := json.Marshal(tok)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeTaskTokenBase64URL decodes a base64url JSON TaskToken from the X-BT-Token HTTP header (§4.4).
func DecodeTaskTokenBase64URL(encoded string) (*TaskToken, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New("invalid base64url task token")
		}
	}
	var tok TaskToken
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

// EncryptEndpointSecret encrypts a 32-byte endpoint secret using AES-256-GCM (§4.2).
// encKey must be 32 bytes (derived from AGENT_SECRET_ENC_KEY). Output is nonce(12B) || ciphertext || tag(16B).
func EncryptEndpointSecret(encKey, plain []byte) ([]byte, error) {
	if len(encKey) != 32 {
		return nil, errors.New("endpoint secret encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

// DecryptEndpointSecret decrypts an AES-256-GCM encrypted endpoint secret (§4.2).
func DecryptEndpointSecret(encKey, ciphertext []byte) ([]byte, error) {
	if len(encKey) != 32 {
		return nil, errors.New("endpoint secret encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

// IsSameSubnet returns true if ipA and ipB are the same IP or share an IPv4 /24 or IPv6 /48 subnet (§4.1 ①).
func IsSameSubnet(ipA, ipB string) bool {
	a, errA := netip.ParseAddr(ipA)
	b, errB := netip.ParseAddr(ipB)
	if errA != nil || errB != nil {
		return false
	}
	a = a.Unmap()
	b = b.Unmap()
	if a == b {
		return true
	}
	if a.Is4() && b.Is4() {
		pA, _ := a.Prefix(24)
		pB, _ := b.Prefix(24)
		return pA == pB
	}
	if a.Is6() && b.Is6() {
		pA, _ := a.Prefix(48)
		pB, _ := b.Prefix(48)
		return pA == pB
	}
	return false
}
