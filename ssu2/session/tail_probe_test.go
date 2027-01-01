package session

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probeFixture returns a conn with an RTT sample that has sent two packets, 0 and 1.
// Its retransmit loop isn't running, so only a probe sends them again.
func probeFixture(t *testing.T, port int) (*SSU2Conn, *mockPacketConn) {
	t.Helper()
	conn, underlying := initiatorFixture(t, port, port+1, time.Minute)
	conn.migration = newMigrationTracker()
	conn.rttEstimator.Update(20 * time.Millisecond)
	for i := byte(0); i < 2; i++ {
		sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeI2NPMessage, []byte{i, 1, 2, 3, 4, 5, 6, 7, 8}))
	}
	return conn, underlying
}

// pendingOf returns the pending packet with this number, or nil.
func pendingOf(conn *SSU2Conn, number uint32) *PendingPacket {
	conn.pendingMutex.RLock()
	defer conn.pendingMutex.RUnlock()
	return conn.pendingPackets[number]
}

// agePending makes the ACKs of all pending packets overdue.
func agePending(conn *SSU2Conn) {
	conn.pendingMutex.Lock()
	defer conn.pendingMutex.Unlock()
	for _, entry := range conn.pendingPackets {
		entry.SentTime = entry.SentTime.Add(-2 * minProbeTimeout)
	}
}

// TestTailProbe_ResendsLastPacket verifies that the last packet of a burst is sent
// again although no later packet makes the peer report a gap.
func TestTailProbe_ResendsLastPacket(t *testing.T) {
	conn, underlying := probeFixture(t, 9140)
	last := *pendingOf(conn, 1)

	requireWritten(t, underlying)
	require.Eventually(t, func() bool { return pendingOf(conn, 1) == nil }, 5*time.Second, time.Millisecond)
	probe := pendingOf(conn, 2)
	require.NotNil(t, probe, "the probe has a new packet number")
	assert.Equal(t, last.PlaintextPayload, probe.PlaintextPayload)
	assert.Equal(t, last.Retries, probe.Retries, "a probe uses up no retry")
	assert.False(t, probe.NextRetry.Before(last.NextRetry), "the RTO must not come sooner")
	assert.NotNil(t, pendingOf(conn, 0))
	assert.Equal(t, pendingOf(conn, 0).WireSize+probe.WireSize, conn.congestionController.GetBytesInFlight())
}

// TestTailProbe_OnlyOneUntilAnswered verifies that a silent peer gets one probe, and
// that an ACK allows the next one.
func TestTailProbe_OnlyOneUntilAnswered(t *testing.T) {
	conn, underlying := probeFixture(t, 9142)
	requireWritten(t, underlying)
	require.Eventually(t, func() bool { return pendingOf(conn, 1) == nil }, 5*time.Second, time.Millisecond)

	sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeI2NPMessage, make([]byte, 50))) // 3
	agePending(conn)
	packet, _ := conn.nextProbe()
	require.Nil(t, packet, "no second probe without an answer")

	conn.retireAckedPackets([]uint32{2})
	requireWritten(t, underlying)
	require.Eventually(t, func() bool { return pendingOf(conn, 3) == nil }, 5*time.Second, time.Millisecond)
}

// TestTailProbe_NeedlessProbe verifies that a late ACK of the first packet also
// confirms its probe: no loss, no further resend, and an RTT sample of the whole wait.
func TestTailProbe_NeedlessProbe(t *testing.T) {
	conn, underlying := probeFixture(t, 9144)
	requireWritten(t, underlying)
	require.Eventually(t, func() bool { return pendingOf(conn, 1) == nil }, 5*time.Second, time.Millisecond)
	cwnd, rtt := conn.congestionController.GetCWND(), conn.rttEstimator.GetSmoothedRTT()

	conn.retireAckedPackets([]uint32{1, 0})
	conn.notePacketLosses([]uint32{2})

	assert.Nil(t, pendingOf(conn, 2))
	assert.Zero(t, conn.congestionController.GetBytesInFlight())
	assert.GreaterOrEqual(t, conn.congestionController.GetCWND(), cwnd)
	assert.Zero(t, conn.migration.pendingCount())
	assert.GreaterOrEqual(t, conn.rttEstimator.GetSmoothedRTT(), rtt+(minProbeTimeout-rtt)/8)
}

// TestTailProbe_AckWhileProbing verifies that a packet acknowledged while its probe
// is on its way leaves nothing behind.
func TestTailProbe_AckWhileProbing(t *testing.T) {
	conn, _ := probeFixture(t, 9146)
	conn.pendingMutex.Lock()
	conn.probe.timer.Stop()
	conn.pendingMutex.Unlock()
	agePending(conn)

	packet, from := conn.nextProbe()
	require.NotNil(t, packet)
	require.Equal(t, uint32(1), from)
	conn.retireAckedPackets([]uint32{1, 0})
	require.NoError(t, conn.sendPacketDirect(packet))

	assert.False(t, conn.replaceProbed(from, packet.PacketNumber))
	assert.Nil(t, pendingOf(conn, packet.PacketNumber))
	assert.Zero(t, conn.congestionController.GetBytesInFlight())
}

// TestTailProbe_BacksOff verifies that each probe that wasn't clearly needed doubles
// the wait for the next one, until one was needed or some time has passed.
func TestTailProbe_BacksOff(t *testing.T) {
	conn, _ := initiatorFixture(t, 9152, 9153, time.Minute)
	conn.rttEstimator.Update(20 * time.Millisecond)
	conn.pendingMutex.Lock()
	defer conn.pendingMutex.Unlock()
	answer := func(numbers ...uint32) time.Duration {
		conn.probe.from, conn.probe.to, conn.probe.fromSent = 10, 11, time.Now()
		conn.withProbed(numbers)
		return conn.probeTimeout()
	}

	assert.Equal(t, minProbeTimeout, conn.probeTimeout())
	assert.Equal(t, 2*minProbeTimeout, answer(10))
	assert.Equal(t, 4*minProbeTimeout, answer(10, 11))
	assert.Equal(t, 4*minProbeTimeout, answer(10, 11), "the wait must stay limited")
	assert.Equal(t, minProbeTimeout, answer(11), "the first packet was lost")

	assert.Equal(t, 2*minProbeTimeout, answer(10))
	conn.probe.backoffUntil = time.Now()
	assert.Equal(t, minProbeTimeout, conn.probeTimeout())
}

// TestTailProbe_OnlyI2NP verifies that no probe repeats a packet without I2NP data.
func TestTailProbe_OnlyI2NP(t *testing.T) {
	conn, underlying := initiatorFixture(t, 9150, 9151, time.Minute)
	conn.rttEstimator.Update(20 * time.Millisecond)
	sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeNewToken, make([]byte, 12)))
	require.NotNil(t, pendingOf(conn, 0))
	assert.Nil(t, conn.probe.timer)
}

// TestTailProbe_NeedsRTT verifies that the first packets wait for the RTO.
func TestTailProbe_NeedsRTT(t *testing.T) {
	conn, underlying := initiatorFixture(t, 9148, 9149, time.Minute)
	sendDataPacket(t, conn, underlying, NewSSU2Block(BlockTypeI2NPMessage, make([]byte, 50)))
	assert.Nil(t, conn.probe.timer)
}
