package ratchet

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/go-noise/internal/securemem"
)

// arrivals is a row of messages without long pauses.
type arrivals struct {
	mu          sync.Mutex
	first, last time.Time
	// acked is set once the peer acknowledged a message on any session.
	acked atomic.Bool
}

// add adds a message that arrives now.
func (a *arrivals) add() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if now.Sub(a.last) > maxArrivalPause {
		a.first = now
	}
	a.last = now
}

// began returns when the row began, or zero if it has ended.
func (a *arrivals) began() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.last) > maxArrivalPause {
		return time.Time{}
	}
	return a.first
}

// heardFromLocked returns the arrivals that the sessions with a peer share. It may
// use another one than we do.
// Must be called with sm.mu held.
func (sm *SessionManager) heardFromLocked(remotePubKey [32]byte) *arrivals {
	for _, session := range sm.sessions {
		if session.RemotePublicKey == remotePubKey {
			return session.heard
		}
	}
	return &arrivals{}
}

// needsNewSession reports whether payload must be sent as a New Session, although
// there is a session with the peer. unreadable are the messages from anyone that we
// can't read.
// Must be called with session.mu held.
func (s *Session) needsNewSession(payload []byte, unreadable *arrivals) bool {
	if s.isInitiator && s.handshakeState != nil || s.peerIsSilent() {
		return true
	}
	if !s.holdsTagsBack() && !s.peerMissesMessages(unreadable) {
		return false
	}
	// A payload that can't open a session continues ours. If the peer opened it,
	// the caller has to open one of its own.
	return !s.isInitiator || ValidateNewSessionPayload(payload) == nil
}

// peerMissesMessages reports whether the next message should be a New Session,
// because the peer probably lost more messages in a row than it looks ahead. It
// can't read any later Existing Session message then. This lasts until the peer
// acknowledges a message. One that never did says nothing by not doing so.
//
// Spec ref: ecies.md §"Parameters" - "Tagset look ahead of tag N: min(tsmax,
// tsmin + N/4)", with tsmax 160.
// Must be called with session.mu held.
func (s *Session) peerMissesMessages(unreadable *arrivals) bool {
	if s.handshakeState != nil || !s.heard.acked.Load() || s.askedAt.IsZero() {
		return false
	}
	if !s.restarting {
		few := s.MessageCounter-min(s.ackedCounter, s.MessageCounter) < min(tagWindowMin+s.ackedCounter/4, 160)
		if few || !s.ackIsOverdue(unreadable) {
			return false
		}
		s.restarting = true
	}
	return !s.probeIsDue()
}

// ackIsOverdue reports whether an acknowledgement would have arrived by now. Time
// in which nothing arrives does not count: the peer may read our messages, and if
// it replaces the session, its reply has to reach us. What arrives may be unreadable
// because we missed too many messages ourselves.
// Must be called with session.mu held.
func (s *Session) ackIsOverdue(unreadable *arrivals) bool {
	began := s.heard.began()
	if began.IsZero() {
		began = unreadable.began()
	}
	return !began.IsZero() && time.Since(began) >= ackOverdueAfter && time.Since(s.askedAt) >= ackOverdueAfter
}

// probeIsDue reports whether the next message should be sent on the session although
// the peer probably can't read it. Only Existing Session messages can ask for an
// acknowledgement, and maybe only the acknowledgements were lost. We stop after a
// while, because every such message may be lost, and the peer may never replace the
// session if it has another one with us.
// Must be called with session.mu held.
func (s *Session) probeIsDue() bool {
	if time.Since(s.askedAt) > peerSilenceTimeout {
		return false
	}
	if s.probedAt.IsZero() {
		s.probedAt = time.Now()
	}
	if time.Since(s.probedAt) < restartProbeInterval {
		return false
	}
	s.probedAt = time.Time{}
	return true
}

// stopWaitingForAck is called when an acknowledgement arrives or none is expected.
// Must be called with session.mu held.
func (s *Session) stopWaitingForAck() {
	s.askedAt, s.probedAt, s.restarting = time.Time{}, time.Time{}, false
}

// peerStartsOver reports whether a New Session that the peer sent at sentAt
// replaces this one although it is young. Otherwise the peer sends nothing but New
// Sessions until then. It can't reach us on this session if nothing readable arrives
// on it. If it misses our messages, it doesn't see our acknowledgements either. A
// New Session from the time when it opened this one is only late.
func (s *Session) peerStartsOver(sentAt time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isInitiator || sentAt.Sub(s.openedAt) < ackOverdueAfter {
		return false
	}
	return s.restarting || time.Since(s.lastReceived) >= ackOverdueAfter
}

// repliedToRestart reports whether hs belongs to a New Session that we sent on an
// established session. The peer only replies to it if it has replaced the session.
// Must be called with session.mu held.
func (s *Session) repliedToRestart(hs *noiseHandshakeState) bool {
	for _, ns := range s.pendingNS {
		if ns.hs == hs {
			return ns.restarts
		}
	}
	return false
}

// restart prepares an established session for the keys of a new handshake. What the
// peer sent with the old ones can still be read for a while.
// Must be called with session.mu held.
func (s *Session) restart() {
	s.archiveRecvTagset()
	for _, dir := range []*dhDirection{s.sendDir, s.recvDir} {
		if dir != nil {
			securemem.SecureZero(dir.ourPriv[:])
		}
	}
	s.sendDir, s.recvDir = nil, nil
	s.sendKeyID, s.recvKeyID = 0, 0
	s.sendTagSetID, s.recvTagSetID = 0, 0
	s.usedTags, s.recvTagsetIndex = 0, 0
	s.pendingAcks, s.expectedAcks = nil, nil
	s.confirmed, s.ackedCounter = false, 0
	s.stopWaitingForAck()
	s.Established = time.Now()
	for i := range s.pendingNS {
		s.pendingNS[i].restarts = false
	}
}
