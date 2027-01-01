package ratchet

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// windowPair is a linked session of which bob is the receiver.
type windowPair struct {
	t          testing.TB
	alice, bob *SessionManager
	dest       [32]byte
	session    *Session // bob's side
}

func newWindowPair(t testing.TB, received int) *windowPair {
	t.Helper()
	alice, bob := createLinkedManagers(t)
	p := &windowPair{t: t, alice: alice, bob: bob, dest: mustBootstrapSession(t, alice, bob)}
	p.session = firstSession(t, bob)
	for range received {
		p.read(p.send([]byte("message")))
	}
	return p
}

func (p *windowPair) send(payload []byte) []byte {
	p.t.Helper()
	enc, err := p.alice.EncryptGarlicMessage(p.dest, p.bob.ourPublicKey, payload)
	require.NoError(p.t, err)
	return enc
}

func (p *windowPair) read(enc []byte) {
	p.t.Helper()
	_, _, _, err := p.bob.DecryptGarlicMessage(enc)
	require.NoError(p.t, err)
}

// jump loses n messages and delivers the next one.
func (p *windowPair) jump(n int) {
	p.t.Helper()
	for range n {
		p.send([]byte("lost"))
	}
	p.read(p.send([]byte("message")))
}

// rekey delivers a message that starts a new inbound tag set.
func (p *windowPair) rekey() {
	p.t.Helper()
	pub := [32]byte{9}
	block := NewNextKeyBlock(0, &pub, false, true)
	payload := make([]byte, block.SerializeSize())
	_, err := block.Serialize(payload)
	require.NoError(p.t, err)
	p.read(p.send(payload))
	require.Len(p.t, p.session.retiredRecv, 1)
}

// TestReceiveWindow_SlowTunnel verifies that everything is read when every fourth
// message goes through a tunnel that is 300 messages slower than the others.
func TestReceiveWindow_SlowTunnel(t *testing.T) {
	p := newWindowPair(t, 200)
	slow := make(map[int][]byte)
	for i := range 2000 {
		if enc := p.send([]byte("message")); i%4 == 0 {
			slow[i] = enc
		} else {
			p.read(enc)
		}
		if enc, ok := slow[i-300]; ok {
			p.read(enc)
		}
	}
}

// TestReceiveWindow_ParallelReaders verifies that no message number is skipped when
// several goroutines read messages of the same session and generate tags for it.
func TestReceiveWindow_ParallelReaders(t *testing.T) {
	p := newWindowPair(t, 400)
	messages := make(chan []byte, 1000)
	for range cap(messages) {
		messages <- p.send([]byte("message"))
		if len(messages) < 50 {
			continue
		}
		var readers sync.WaitGroup
		for range 8 {
			readers.Add(1)
			go func() {
				defer readers.Done()
				for {
					select {
					case enc := <-messages:
						_, _, _, err := p.bob.DecryptGarlicMessage(enc)
						assert.NoError(t, err)
					default:
						return
					}
				}
			}()
		}
		readers.Wait()
	}

	assert.Zero(t, firstPendingFrom(p.session, p.session.newestRecvCounter))
	for i, tag := range p.session.pendingTags[1:] {
		require.Equal(t, p.session.recvTagCounter[p.session.pendingTags[i]]+1, p.session.recvTagCounter[tag], "no gap, and in order")
	}
}

// TestReceiveWindow_NothingKeptForReadMessages verifies that the wide window costs
// only its tags: no keys ahead, and nothing for messages that were read.
func TestReceiveWindow_NothingKeptForReadMessages(t *testing.T) {
	p := newWindowPair(t, 1000)
	assert.Empty(t, p.session.recvKeyCache)
	assert.Len(t, p.session.pendingTags, tagWindowMax)
	assert.Len(t, p.session.recvTagCounter, tagWindowMax)
	assert.Len(t, p.bob.tagIndex, tagWindowMax)
}

// TestReceiveWindow_JumpsCostLittle verifies that one message makes us generate at
// most tagWindowStep tags, and that the full window is back a few messages later.
func TestReceiveWindow_JumpsCostLittle(t *testing.T) {
	p := newWindowPair(t, 400)
	before := p.session.nextRecvTagCounter
	p.jump(tagWindowMax - 1)
	assert.LessOrEqual(t, p.session.nextRecvTagCounter-before, uint32(tagWindowStep))
	p.jump(0)
	p.jump(0)
	p.jump(tagWindowMax - 1)
}

// TestReceiveWindow_ReplacedTagsetStaysSmall verifies that a peer that stays on a
// replaced tag set can't make it grow without end, and that its tags leave the
// index with the session.
func TestReceiveWindow_ReplacedTagsetStaysSmall(t *testing.T) {
	p := newWindowPair(t, 10)
	p.rekey()
	p.jump(0)
	for range 12 {
		p.jump(300)
	}
	retired := p.session.retiredRecv[0]
	most := recvWindowSize + tagWindowMax + 1
	assert.LessOrEqual(t, len(retired.keyCache), most)
	assert.LessOrEqual(t, len(retired.tagCounter), most)
	assert.LessOrEqual(t, len(retired.tags), most)
	assert.Len(t, p.bob.tagIndex, len(retired.tagCounter)+len(p.session.pendingTags))

	p.bob.trimRecvWindowByPN(p.session, uint16(retired.windowBase+100))
	require.NotEmpty(t, retired.tagCounter)
	assert.Len(t, p.bob.tagIndex, len(retired.tagCounter)+len(p.session.pendingTags))

	p.bob.removeSessionByPointer(p.session)
	assert.Empty(t, p.bob.tagIndex)
	assert.Empty(t, p.bob.tagCounterIndex)
}
