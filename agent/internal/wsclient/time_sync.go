package wsclient

import (
	"sync"
	"time"

	"fluxnet/agent/internal/coordclock"
	"fluxnet/pkg/protocol"
)

const (
	heartbeatInterval = 15 * time.Second
	syncInterval      = 5 * time.Minute
	syncMaxAge        = 15 * time.Minute
)

// One per authenticated session. Scheduling an attempt is not proof of sync:
// a full send queue, a lost reply and an excessive RTT all use the same retry.
type sessionSync struct {
	mu                   sync.Mutex
	lastGood, next, sent time.Time
	retry                time.Duration
	nonce                string
}

func (s *sessionSync) probe(now time.Time) (nonce string, stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastGood) >= syncMaxAge {
		return "", true
	}
	if now.Before(s.next) {
		return "", false
	}
	s.nonce = protocol.RandomHex(16)
	s.sent = now
	s.retry = min(2*time.Minute, max(heartbeatInterval, 2*s.retry))
	s.next = now.Add(s.retry)
	return s.nonce, false
}

// Only an on-time, matching reply can signal a discontinuity requiring a new handshake.
func (s *sessionSync) needsReconnect(clock *coordclock.Clock, reply protocol.TimeSyncReply, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nonce == "" || s.nonce != reply.Nonce {
		return false
	}
	s.nonce = ""
	if !coordclock.ValidTime(reply.ServerTimeMs) || now.Before(s.sent) || now.Sub(s.sent) > 3*time.Second {
		return false
	}
	if !clock.Refresh(reply.ServerTimeMs, s.sent, now) {
		return true
	}
	s.lastGood = now
	// Keep the next request aligned with the heartbeat that carried this one.
	s.next = s.sent.Add(syncInterval)
	s.retry = 0
	return false
}
