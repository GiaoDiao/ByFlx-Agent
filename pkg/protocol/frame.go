package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	FrameMagic   = "FLX1"
	FrameVersion = byte(0x01)
	MaxHeaderLen = 8192
)

// TaskToken is signed by the Coordinator's Ed25519 key and presented on data-plane TCP handshake.
// Receiving agent validates this within <1ms to reject unauthorized connections / DDoS scans.
type TaskToken struct {
	Version        byte     `json:"version"`
	KeyID          string   `json:"key_id"`
	AddressFamily  int      `json:"address_family"`
	DialDirection  string   `json:"dial_direction"`
	IssuedAt       int64    `json:"issued_at"` // Unix milliseconds
	TaskID         string   `json:"task_id"`
	SenderNodeID   string   `json:"sender_node_id"`
	ReceiverNodeID string   `json:"receiver_node_id"`
	TotalBytes     uint64   `json:"total_bytes"`
	SampleChunks   []uint32 `json:"sample_chunks"`
	ExpiresUnix    int64    `json:"expires_unix"`
	CoordinatorSig string   `json:"coordinator_sig"` // hex Ed25519 signature over canonical token bytes
}

func (t *TaskToken) canonicalBytes() []byte {
	buf := make([]byte, 0, 128)
	buf = append(buf, []byte(SignDomainToken)...)
	buf = append(buf, t.Version)
	buf = binary.BigEndian.AppendUint64(buf, uint64(t.AddressFamily))
	buf = binary.BigEndian.AppendUint64(buf, uint64(t.IssuedAt))
	for _, field := range []string{t.KeyID, t.TaskID, t.SenderNodeID, t.ReceiverNodeID, t.DialDirection} {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(field)))
		buf = append(buf, field...)
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], t.TotalBytes)
	buf = append(buf, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], uint64(t.ExpiresUnix))
	buf = append(buf, tmp[:]...)
	for _, c := range t.SampleChunks {
		var c4 [4]byte
		binary.BigEndian.PutUint32(c4[:], c)
		buf = append(buf, c4[:]...)
	}
	return buf
}

// Sign signs the TaskToken with the Coordinator private key.
func (t *TaskToken) Sign(coordPriv ed25519.PrivateKey) {
	sig := ed25519.Sign(coordPriv, t.canonicalBytes())
	t.CoordinatorSig = hex.EncodeToString(sig)
}

// Verify checks Coordinator signature and expiration timestamp (with 30s NTP clock-skew tolerance).
func (t *TaskToken) Verify(coordPub ed25519.PublicKey, now time.Time) error {
	const maxClockSkewMs = 30_000
	if len(coordPub) != ed25519.PublicKeySize {
		return errors.New("missing or invalid coordinator public key")
	}
	if t.Version != FrameVersion || t.KeyID != DeriveNodeID(coordPub) ||
		(t.AddressFamily != 4 && t.AddressFamily != 6) ||
		(t.DialDirection != "A_DIALS_B" && t.DialDirection != "B_DIALS_A") {
		return errors.New("invalid task token metadata")
	}
	if t.IssuedAt <= 0 || t.IssuedAt > now.UnixMilli()+maxClockSkewMs || now.Unix() >= t.ExpiresUnix {
		return errors.New("task token expired")
	}
	sig, err := hex.DecodeString(t.CoordinatorSig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid coordinator signature format")
	}
	if !ed25519.Verify(coordPub, t.canonicalBytes(), sig) {
		return errors.New("invalid coordinator signature")
	}
	return nil
}

// FrameHeader is transmitted at the beginning of a data-plane TCP session.
// Kind: "transfer" for actual traffic exchange, "probe" for coordinator reachability check.
type FrameHeader struct {
	Kind       string     `json:"kind"` // "transfer" | "probe"
	ProbeNonce string     `json:"probe_nonce,omitempty"`
	Token      *TaskToken `json:"token,omitempty"`
}

// WriteFrameHeader writes Magic(4B) + Ver(1B) + HdrLen(2B BE) + JSON Header.
func WriteFrameHeader(w io.Writer, hdr *FrameHeader) error {
	raw, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if len(raw) > MaxHeaderLen {
		return errors.New("frame header exceeds max length")
	}
	var prefix [7]byte
	copy(prefix[:4], FrameMagic)
	prefix[4] = FrameVersion
	binary.BigEndian.PutUint16(prefix[5:7], uint16(len(raw)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

// ReadFrameHeader reads and validates Magic, Version, length, and unmarshals FrameHeader.
func ReadFrameHeader(r io.Reader) (*FrameHeader, error) {
	var prefix [7]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	if string(prefix[:4]) != FrameMagic {
		return nil, errors.New("invalid frame magic")
	}
	if prefix[4] != FrameVersion {
		return nil, fmt.Errorf("unsupported frame version: %d", prefix[4])
	}
	hLen := int(binary.BigEndian.Uint16(prefix[5:7]))
	if hLen == 0 || hLen > MaxHeaderLen {
		return nil, fmt.Errorf("invalid frame header length: %d", hLen)
	}
	raw := make([]byte, hLen)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	var hdr FrameHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return nil, err
	}
	return &hdr, nil
}
