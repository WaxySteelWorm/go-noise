package ratchet

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lossyPair is a session on which messages of alice get lost.
type lossyPair struct {
	t                     *testing.T
	alice, bob            *SessionManager
	destHash, sessionHash [32]byte
	payload               []byte
	acks                  int
}

// newLossyPair returns a session on which bob has acknowledged a message.
func newLossyPair(t *testing.T) *lossyPair {
	p := &lossyPair{t: t, payload: mustBuildNSPayload(t, []byte("hello"))}
	p.alice, p.bob = createLinkedManagers(t)
	p.destHash, p.sessionHash = mustBootstrapSessionWithHash(t, p.alice, p.bob)
	require.True(t, p.arrives(p.send()))
	p.bobSends()
	require.Equal(t, 1, p.acks)
	return p
}

// send returns a message of alice, which asks for an acknowledgement if possible.
func (p *lossyPair) send() (msg []byte, asked bool) {
	p.t.Helper()
	msg, asked, err := p.alice.EncryptGarlicMessageWithAck(p.destHash, p.bob.GetPublicKey(), p.payload, func() { p.acks++ })
	require.NoError(p.t, err)
	return msg, asked
}

// arrives reports whether bob can read a message of alice.
func (p *lossyPair) arrives(msg []byte, _ bool) bool {
	_, _, _, err := p.bob.DecryptGarlicMessage(msg)
	return err == nil
}

func (p *lossyPair) bobSends() {
	p.t.Helper()
	mustExchangeES(p.t, p.bob, p.alice, p.sessionHash, p.alice.GetPublicKey(), mustBuildNSReplyPayload(p.t, []byte("reply")))
}

// lose sends n messages that bob never gets, and lets the time for an
// acknowledgement pass while messages of bob arrive.
func (p *lossyPair) lose(n int) *Session {
	p.t.Helper()
	for range n {
		_, asked := p.send()
		require.True(p.t, asked)
	}
	session := requireSessionByHash(p.t, p.alice, p.destHash)
	session.askedAt = session.askedAt.Add(-ackOverdueAfter)
	session.heard.first = session.heard.first.Add(-ackOverdueAfter)
	return session
}

// TestLostMessages_PeerKeepsSession verifies that a peer that missed more messages
// than it looks ahead can read the next ones, and still reaches us with its own.
func TestLostMessages_PeerKeepsSession(t *testing.T) {
	p := newLossyPair(t)
	session := p.lose(10 * tagWindowMin)

	for range 5 {
		require.True(t, p.arrives(p.send()))
		p.bobSends()
	}
	session.heard.last = time.Time{}
	require.True(t, p.arrives(p.send()), "the peer may have moved to another session")
	assert.Same(t, session, requireSessionByHash(t, p.alice, p.destHash))
}

// TestLostMessages_BeforeAsking verifies that lost messages count even if we only
// asked for an acknowledgement after them.
func TestLostMessages_BeforeAsking(t *testing.T) {
	p := newLossyPair(t)
	for range 10 * tagWindowMin {
		_, err := p.alice.EncryptGarlicMessage(p.destHash, p.bob.GetPublicKey(), p.payload)
		require.NoError(t, err)
	}
	p.lose(1)
	require.True(t, p.arrives(p.send()))
}

// TestLostMessages_PeerReplacesSession verifies that both sides use the new keys
// once the peer replies, and that messages sent with the old ones stay readable.
func TestLostMessages_PeerReplacesSession(t *testing.T) {
	p := newLossyPair(t)
	session := p.lose(10 * tagWindowMin)
	late, err := p.bob.EncryptGarlicMessage(p.sessionHash, p.alice.GetPublicKey(), mustBuildNSReplyPayload(t, []byte("late")))
	require.NoError(t, err)
	firstSession(t, p.bob).Established = time.Now().Add(-sessionReplaceAge - time.Second)

	msg, _ := p.send()
	_, _, peer, err := p.bob.DecryptGarlicMessage(msg)
	require.NoError(t, err)
	require.NotNil(t, peer)
	p.sessionHash = *peer
	// The reply takes long.
	session.lastReceived = time.Now().Add(-peerSilenceTimeout - time.Second)
	session.Established = time.Now().Add(-sessionReplaceAge - time.Second)
	p.send()
	mustCompleteNSR(t, p.alice, p.bob, p.sessionHash)

	_, _, _, err = p.alice.DecryptGarlicMessage(late)
	require.NoError(t, err)
	for range 2 * tagWindowMin {
		msg, asked := p.send()
		require.True(t, asked, "sent as New Session")
		require.True(t, p.arrives(msg, asked))
		p.bobSends()
	}
}

// TestLostMessages_BothWays verifies that messages that we can't read show that a
// reply would reach us.
func TestLostMessages_BothWays(t *testing.T) {
	p := newLossyPair(t)
	p.lose(10 * tagWindowMin).heard.last = time.Time{}

	_, _, _, err := p.alice.DecryptGarlicMessage(make([]byte, 200))
	require.Error(t, err)
	_, asked := p.send()
	require.True(t, asked)
	p.alice.unreadable.first = time.Now().Add(-ackOverdueAfter)
	require.True(t, p.arrives(p.send()))
}

// bobHearsNothing lets bob's session look as if nothing arrived on it for a while.
func (p *lossyPair) bobHearsNothing() {
	session := firstSession(p.t, p.bob)
	session.openedAt = session.openedAt.Add(-ackOverdueAfter)
	session.lastReceived = session.lastReceived.Add(-ackOverdueAfter)
}

// bobReplies lets bob answer a New Session of alice without being told to reply.
func (p *lossyPair) bobReplies() {
	p.t.Helper()
	payload := mustBuildNSReplyPayload(p.t, []byte("reply"))
	reply, err := p.bob.EncryptGarlicMessage(p.sessionHash, p.alice.GetPublicKey(), payload)
	require.NoError(p.t, err)
	_, err = p.bob.EncryptGarlicMessage(p.sessionHash, p.alice.GetPublicKey(), payload)
	require.Error(p.t, err, "alice may not have the keys yet")
	_, err = p.bob.EncryptNewSessionReply(p.sessionHash, payload)
	require.Error(p.t, err, "a second reply has other keys")
	_, _, _, err = p.alice.DecryptGarlicMessage(reply)
	require.NoError(p.t, err)
}

// TestLostMessages_PeerRepliesSoon verifies that the peer replaces a young session
// that we can't use any more, instead of getting only New Sessions for 3 minutes.
func TestLostMessages_PeerRepliesSoon(t *testing.T) {
	p := newLossyPair(t)
	p.lose(10 * tagWindowMin)
	p.bobHearsNothing()
	require.True(t, p.arrives(p.send()))
	p.bobReplies()

	for range 2 * tagWindowMin {
		msg, asked := p.send()
		require.True(t, asked, "sent as New Session")
		require.True(t, p.arrives(msg, asked))
		p.bobSends()
	}
}

// TestLostMessages_Unconfirmed is the same for a session on which none of our
// Existing Session messages arrived.
func TestLostMessages_Unconfirmed(t *testing.T) {
	p := &lossyPair{t: t, payload: mustBuildNSPayload(t, []byte("hello"))}
	p.alice, p.bob = createLinkedManagers(t)
	p.destHash, p.sessionHash = mustBootstrapSessionWithHash(t, p.alice, p.bob)
	session := requireSessionByHash(t, p.alice, p.destHash)
	for session.MessageCounter < tagWindowMin {
		session.lastSent = time.Time{}
		p.send()
	}
	p.bobHearsNothing()
	require.True(t, p.arrives(p.send()))
	p.bobReplies()

	msg, asked := p.send()
	require.True(t, asked, "sent as New Session")
	require.True(t, p.arrives(msg, asked))
	p.bobSends()
}

// TestPeerStartsOver covers the New Sessions that must not replace a young session.
func TestPeerStartsOver(t *testing.T) {
	now := time.Now()
	old := now.Add(-ackOverdueAfter)
	for name, tc := range map[string]struct {
		session *Session
		want    bool
	}{
		"nothing readable":       {&Session{openedAt: old, lastReceived: old}, true},
		"peer misses ours":       {&Session{openedAt: old, lastReceived: now, restarting: true}, true},
		"in use":                 {&Session{openedAt: old, lastReceived: now}, false},
		"late":                   {&Session{openedAt: now, lastReceived: old}, false},
		"late, peer misses ours": {&Session{openedAt: now, lastReceived: now, restarting: true}, false},
		"opened by us":           {&Session{isInitiator: true, lastReceived: old}, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.session.peerStartsOver(now))
		})
	}
}

// TestHeard_IsSharedByPeer verifies that the sessions with a peer share what we hear
// from it, because it may use another one than we do.
func TestHeard_IsSharedByPeer(t *testing.T) {
	alice, bob := createLinkedManagers(t)
	destHash := mustBootstrapSession(t, alice, bob)
	_, sessionHash := mustBootstrapSessionWithHash(t, bob, alice)

	ours, theirs := requireSessionByHash(t, alice, destHash), requireSessionByHash(t, alice, sessionHash)
	require.NotSame(t, ours, theirs)
	assert.Same(t, ours.heard, theirs.heard)
	assert.False(t, ours.heard.began().IsZero())

	// One that acknowledges on one of them does so on the other.
	ours.takeExpectedAcks([]AckEntry{{}})
	assert.True(t, theirs.heard.acked.Load())

	require.Len(t, bob.sessions, 2)
	for _, session := range bob.sessions {
		assert.Same(t, bob.heardFromLocked(alice.GetPublicKey()), session.heard)
	}
}

// TestOutage_PeerMayAnswer verifies that the peer has time to acknowledge a message
// after nothing arrived for a while.
func TestOutage_PeerMayAnswer(t *testing.T) {
	p := newLossyPair(t)
	session := p.lose(10 * tagWindowMin)
	session.heard.last = time.Now().Add(-maxArrivalPause - time.Second)

	for range 2 {
		_, asked := p.send()
		require.True(t, asked)
		p.bob.sessions[p.sessionHash].pendingAcks = nil
		p.bobSends()
	}
	session.heard.first = session.heard.first.Add(-ackOverdueAfter)
	_, asked := p.send()
	require.False(t, asked)
}

// TestLostAcks_SessionIsUsedAgain verifies that we return to the session soon if
// only the acknowledgements were lost.
func TestLostAcks_SessionIsUsedAgain(t *testing.T) {
	p := newLossyPair(t)
	for range 10 * tagWindowMin {
		require.True(t, p.arrives(p.send()))
	}
	_, err := p.bob.EncryptGarlicMessage(p.sessionHash, p.alice.GetPublicKey(), mustBuildNSReplyPayload(t, []byte("lost")))
	require.NoError(t, err)
	session := p.lose(1)

	_, asked := p.send()
	require.False(t, asked)
	session.probedAt = session.probedAt.Add(-restartProbeInterval)
	require.True(t, p.arrives(p.send()))
	p.bobSends()
	for range tagWindowMin {
		_, asked = p.send()
		require.True(t, asked)
	}
}

// TestLostMessages_ProbesEnd verifies that no message is sent any more on a session
// that the peer neither reads nor replaces.
func TestLostMessages_ProbesEnd(t *testing.T) {
	p := newLossyPair(t)
	session := p.lose(10 * tagWindowMin)
	require.True(t, p.arrives(p.send()))

	session.probedAt = time.Now().Add(-restartProbeInterval)
	require.False(t, p.arrives(p.send()), "sent on the session")
	session.askedAt = time.Now().Add(-peerSilenceTimeout - time.Second)
	for range 3 {
		session.probedAt = time.Now().Add(-restartProbeInterval)
		require.True(t, p.arrives(p.send()))
	}
}

// TestPeerMissesMessages covers the peers that are quiet although all is well.
func TestPeerMissesMessages(t *testing.T) {
	overdue := time.Now().Add(-ackOverdueAfter)
	row, none, never := &arrivals{first: overdue, last: time.Now()}, &arrivals{}, &arrivals{first: overdue, last: time.Now()}
	row.acked.Store(true)
	none.acked.Store(true)
	for name, tc := range map[string]struct {
		session    *Session
		unreadable *arrivals
		want       bool
	}{
		"lost":               {&Session{askedAt: overdue, heard: row, MessageCounter: tagWindowMin}, none, true},
		"lost both ways":     {&Session{askedAt: overdue, heard: none, MessageCounter: tagWindowMin}, row, true},
		"nothing arrives":    {&Session{askedAt: overdue, heard: none, MessageCounter: 1000}, none, false},
		"never acknowledged": {&Session{askedAt: overdue, heard: never, MessageCounter: 1000}, row, false},
		"not asked":          {&Session{heard: row, MessageCounter: 1000}, row, false},
		"may still answer":   {&Session{askedAt: time.Now(), heard: row, MessageCounter: 1000}, row, false},
		"few messages":       {&Session{askedAt: overdue, heard: row, MessageCounter: tagWindowMin - 1}, row, false},
		"peer looks further ahead": {
			&Session{askedAt: overdue, heard: row, ackedCounter: 400, MessageCounter: 400 + 4*tagWindowMin}, row, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.session.peerMissesMessages(tc.unreadable))
		})
	}
}
