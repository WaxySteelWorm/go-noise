package session

import (
	"slices"
	"time"

	"github.com/go-i2p/go-noise/ssu2/reliability"
	"github.com/go-i2p/go-noise/ssu2/wire"
)

// minProbeTimeout is the shortest wait for an ACK before a tail probe.
const minProbeTimeout = 200 * time.Millisecond

// A probe that wasn't clearly needed doubles the wait for the next one, at most
// maxProbeBackoff times and for probeBackoffTime. ACKs come late if a router is
// short of CPU, and probes would only add to its load.
const (
	maxProbeBackoff  = 2
	probeBackoffTime = 30 * time.Second
)

// tailProbe sends the newest unacknowledged I2NP packet again when its ACK is overdue
// (RFC 8985 §7). The peer reports a lost packet only once a later one arrives, so
// the last packet of a burst would otherwise wait for the RTO of at least a second.
//
// There is one probe until the peer answers; after that only the RTO resends.
// Guarded by pendingMutex.
type tailProbe struct {
	timer *time.Timer
	armed bool

	// sentAt is the time of the unanswered probe, zero without one.
	sentAt time.Time

	// from is the packet number the contents had before the probe, sent at
	// fromSent, and to is the number of the probe. An ACK for either confirms them.
	from, to uint32
	fromSent time.Time

	// backoff is how often the wait is doubled until backoffUntil.
	backoff      int
	backoffUntil time.Time
}

// probeTimeout returns how long the ACK of a packet can take if nothing was lost,
// or 0 without an RTT sample.
func (h *SSU2Conn) probeTimeout() time.Duration {
	rtt := h.rttEstimator.GetSmoothedRTT()
	if rtt == 0 {
		return 0
	}
	deviation := reliability.RTTKMultiplier * h.rttEstimator.GetRTTVariance()
	timeout := max(rtt+deviation+ackDelay(rtt), minProbeTimeout)
	if time.Now().Before(h.probe.backoffUntil) {
		timeout <<= h.probe.backoff
	}
	return timeout
}

// armProbe starts the probe timer if packets are pending and it isn't running.
func (h *SSU2Conn) armProbe() {
	h.pendingMutex.Lock()
	defer h.pendingMutex.Unlock()

	timeout := h.probeTimeout()
	if timeout == 0 || h.probe.armed || !h.probe.sentAt.IsZero() {
		return
	}
	if _, newest := h.newestPending(); newest != nil {
		h.startProbeTimer(time.Until(newest.SentTime.Add(timeout)))
	}
}

// startProbeTimer must be called with pendingMutex held.
func (h *SSU2Conn) startProbeTimer(wait time.Duration) {
	h.probe.armed = true
	if h.probe.timer != nil {
		h.probe.timer.Reset(wait)
		return
	}
	h.probe.timer = time.AfterFunc(wait, func() {
		select {
		case <-h.closeChan:
		default:
			recoverTick("tailProbe", h.sendProbe)
		}
	})
}

// newestPending returns the pending packet with I2NP data that was sent last. Some
// routers don't acknowledge packets without (i2pd: New Token, RouterInfo, Relay Tag).
// Caller holds pendingMutex.
func (h *SSU2Conn) newestPending() (number uint32, newest *PendingPacket) {
	for pn, pp := range h.pendingPackets {
		if (newest == nil || pp.SentTime.After(newest.SentTime)) && wire.ContainsI2NPBlocks(pp.PlaintextPayload) {
			number, newest = pn, pp
		}
	}
	return number, newest
}

// sendProbe runs when the probe timer fires.
func (h *SSU2Conn) sendProbe() {
	packet, from := h.nextProbe()
	if packet == nil {
		return
	}
	h.migrationMutex.Lock()
	migration := h.migration
	h.migrationMutex.Unlock()
	to := packet.PacketNumber
	migration.rekey(from, to)
	if err := h.sendPacketDirect(packet); err != nil {
		migration.rekey(to, from)
		h.writeErrors.Add(1)
		return
	}
	if !h.replaceProbed(from, to) {
		migration.retire([]uint32{to})
	}
}

// nextProbe returns the newest pending packet under a new number, and its old
// number. It returns nil if no probe is due, and restarts the timer if one may be.
func (h *SSU2Conn) nextProbe() (packet *SSU2Packet, from uint32) {
	h.pendingMutex.Lock()
	defer h.pendingMutex.Unlock()

	h.probe.armed = false
	timeout := h.probeTimeout()
	from, newest := h.newestPending()
	if newest == nil || timeout == 0 || !h.probe.sentAt.IsZero() {
		return nil, 0
	}
	now := time.Now()
	if wait := newest.SentTime.Add(timeout).Sub(now); wait > 0 {
		h.startProbeTimer(wait)
		return nil, 0
	}
	if !now.Before(newest.NextRetry) {
		return nil, 0 // the RTO resends it
	}

	packet = h.newDataPacket()
	packet.ResendCount = newest.Retries + 1 // a resend is no activity
	packet.Payload = slices.Clone(newest.PlaintextPayload)
	h.probe.sentAt, h.probe.fromSent = now, newest.SentTime
	h.probe.from, h.probe.to = from, packet.PacketNumber
	return packet, from
}

// replaceProbed leaves only the probe pending, with the retries and at least the
// RTO of the packet it repeats. It returns false if that packet is no longer
// pending, which makes the probe needless.
func (h *SSU2Conn) replaceProbed(from, to uint32) bool {
	h.pendingMutex.Lock()
	defer h.pendingMutex.Unlock()

	probe, old := h.pendingPackets[to], h.pendingPackets[from]
	if old == nil || probe == nil {
		delete(h.pendingPackets, to)
		h.releaseInFlight(probe)
		return false
	}
	delete(h.pendingPackets, from)
	h.releaseInFlight(old)
	probe.Retries, probe.LossReported = old.Retries, old.LossReported
	probe.NextRetry = probe.SentTime.Add(h.probeTimeout())
	if probe.NextRetry.Before(old.NextRetry) {
		probe.NextRetry = old.NextRetry
	}
	return true
}

// withProbed adds the other number of the probed contents if the peer acknowledged
// one of them. Caller holds pendingMutex.
func (h *SSU2Conn) withProbed(numbers []uint32) []uint32 {
	p := &h.probe
	if p.fromSent.IsZero() {
		return numbers
	}
	acked, probeAcked := slices.Contains(numbers, p.from), slices.Contains(numbers, p.to)
	if !acked && !probeAcked {
		return numbers
	}
	if entry := h.pendingPackets[p.to]; entry != nil && !probeAcked {
		entry.SentTime = p.fromSent // the ACK is for the first packet, only late
	}
	if acked { // late, or only its ACK was lost
		p.backoff = min(p.backoff+1, maxProbeBackoff)
		p.backoffUntil = time.Now().Add(probeBackoffTime)
	} else {
		p.backoff = 0
	}
	p.sentAt, p.fromSent = time.Time{}, time.Time{}
	return append(slices.Clone(numbers), p.from, p.to)
}
