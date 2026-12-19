// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"maps"
	"net"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// Reconnect for the live MQTT session.
//
// A socket drop redials with backoff, resubscribes the stored filters,
// and replays unacked samples: QoS 1 republishes with DUP set, QoS 2
// replays PUBLISH or PUBREL per handshake phase. The receive queue
// survives across redials, so takes keep blocking across the outage
// unless the context ends. Every successful redial bumps the
// reconnect counter for observability. QoS 0 samples in flight during
// the drop are lost by protocol design; callers that need them use
// QoS 1.

// reconnect redials until success, close, or context end.
//
// It reports true after a live session resumes and false when Close
// or the lifetime context ends the loop. Only the read loop calls
// it, so attempts never overlap.
func (c *netConn) reconnect(ctx context.Context) bool {
	c.reconMu.Lock()
	defer c.reconMu.Unlock()

	if c.snapshotClosed() {
		return false
	}

	delay := reconnectInitialDelay

	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}

		if c.snapshotClosed() {
			return false
		}

		if c.tryReconnect(ctx) {
			return true
		}

		delay = backoffNext(delay)
		// Jitter the next wait so a fleet of dropped clients does not
		// redial the restarted broker in lockstep and thundering-herd
		// it: half the computed backoff plus up to half again random.
		delay = delay/2 + backoffJitter(delay/2+1)
	}
}

// tryReconnect performs one redial plus handshake plus resume round.
//
// Handshake failures log loudly: unlike dial failures they usually
// mean a config problem such as bad credentials or a version the
// broker refuses, not a transient outage.
func (c *netConn) tryReconnect(ctx context.Context) bool {
	raw, err := c.dialOnce(ctx)
	if err != nil {
		return false
	}

	err = c.handshake(ctx, raw)
	if err != nil {
		log.Printf("mqtt: handshake retry: %v", err)
		c.closeQuietly(raw, "handshake conn")

		return false
	}

	err = c.resume(ctx, raw)
	if err != nil {
		c.closeQuietly(raw, "resume conn")

		return false
	}

	return true
}

// closeQuietly closes one socket, logging failures.
func (c *netConn) closeQuietly(raw net.Conn, what string) {
	err := raw.Close()
	if err != nil {
		log.Printf("mqtt: close failed %s: %v", what, err)
	}
}

// backoffJitter draws a uniform random bound in [0, bound] from crypto
// randomness for reconnect jitter. A short read falls back to no
// jitter; exact distribution does not matter, only decorrelation.
func backoffJitter(bound time.Duration) time.Duration {
	if bound <= 0 {
		return 0
	}
	var raw [8]byte

	_, err := rand.Read(raw[:])
	if err != nil {
		return 0
	}
	// The modulo result is below bound+1 nanos, far inside int64 range.
	return time.Duration(binary.BigEndian.Uint64(raw[:]) % (uint64(bound) + 1)) //nolint:gosec // bounded by a few seconds in nanos
}

// backoffNext doubles one delay up to the reconnect cap.
func backoffNext(delay time.Duration) time.Duration {
	doubled := delay * 2
	if doubled > reconnectMaxDelay {
		return reconnectMaxDelay
	}

	return doubled
}

// resume swaps in one live socket and restores the session.
//
// It resubscribes every stored filter, replays every unacked sample,
// then swaps the socket so the read loop resumes on the live
// connection. QoS 1 samples replay with DUP set; QoS 2 samples replay
// per phase, PUBLISH with payload while PUBREC is awaited and bare
// PUBREL while PUBCOMP is awaited. PUBLISH packets arriving mid
// resubscribe are buffered and dispatched after the swap so retained
// or in-flight samples are never dropped. Inbound QoS 2 ids survive
// resume so redelivery still dedups under clean start. Writers gate
// on the resume flag for the whole resume (see waitResume), and the
// inflight plus filter sets are re-snapshotted before the swap so
// anything registered just before the gate closed still replays on
// the fresh socket. Any failure leaves the old state for the next
// backoff round.
func (c *netConn) resume(life context.Context, raw net.Conn) error {
	// Gate writers first: from here until the swap, publishes and
	// subscribes block on waitResume instead of registering inflight
	// state or writing to the stale socket. The defer opens the
	// gate on every exit path, success or failure.
	c.setResuming(true)
	defer c.setResuming(false)

	c.mu.Lock()
	filters := make(map[string]byte, len(c.filters))
	maps.Copy(filters, c.filters)

	pending := make(map[uint16]pendingPublish, len(c.inflight))
	maps.Copy(pending, c.inflight)
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(life, 10*time.Second)
	defer cancel()

	deadline, ok := ctx.Deadline()
	if ok {
		err := raw.SetDeadline(deadline)
		if err != nil {
			return fmt.Errorf("mqtt: resume deadline: %w", err)
		}

		defer resetDeadline(raw)
	}

	old := c.currentConn()

	// One cumulative buffer bounds mid-resume publishes across the
	// initial resubscribe and any late resubscribes by count and
	// bytes (see resumeBuffer).
	buf := &resumeBuffer{}

	err := c.resubscribeAll(ctx, raw, filters, buf)
	if err != nil {
		c.absorbResumeLeftovers(life, buf.held, buf.dropped)

		return err
	}

	c.absorbResumeLeftovers(life, nil, buf.dropped)
	countedOverrun := buf.dropped

	err = republishPending(c.version, raw, pending)
	if err != nil {
		c.absorbResumeLeftovers(life, buf.held, 0)

		return err
	}

	err = c.replayLateRegistrations(ctx, life, raw, filters, pending, buf, countedOverrun)
	if err != nil {
		return err
	}

	// The closed check and the socket swap run under writeMu while the
	// whole resume holds reconMu, which Close also holds across its
	// goodbye plus socket close. So a concurrent Close either closes
	// the swapped socket here or this path discards the fresh socket.
	// No live socket survives Close.
	c.writeMu.Lock()
	c.mu.Lock()
	closed := c.closed
	if !closed {
		c.conn = raw
	}
	c.mu.Unlock()

	if closed {
		c.writeMu.Unlock()
		c.closeQuietly(raw, "resume after close")

		return fmt.Errorf("mqtt: resume after close: %w", dataplane.ErrBackendClosed)
	}

	c.writeMu.Unlock()

	if old != nil {
		cerr := old.Close()
		if cerr != nil {
			log.Printf("mqtt: close replaced conn: %v", cerr)
		}
	}

	c.mu.Lock()
	c.reconnects++
	c.readErr = nil
	c.mu.Unlock()

	for _, held := range buf.held {
		c.dispatchPacket(life, held)
	}

	c.noteRecv()
	c.broadcast()

	return nil
}

// replayLateRegistrations re-snapshots inflight and filters before
// the swap: a publish or subscribe that registered just before the
// gate closed (after the first snapshot) must still replay on the
// fresh socket instead of stranding on the stale one. Writers are
// gated now, so this settles within a pass or two. The filters map
// is updated in place with filters replayed here. On error the
// buffered packets plus overrun are absorbed before returning.
func (c *netConn) replayLateRegistrations(
	ctx context.Context,
	life context.Context,
	raw net.Conn,
	filters map[string]byte,
	pending map[uint16]pendingPublish,
	buf *resumeBuffer,
	countedOverrun int,
) error {
	replayed := make(map[uint16]struct{}, len(pending))

	for id := range pending {
		replayed[id] = struct{}{}
	}

	for {
		extraPending, extraFilters := c.snapshotLateRegistrations(replayed, filters)

		if len(extraPending) == 0 && len(extraFilters) == 0 {
			break
		}

		subErr := c.subscribeLateFilters(ctx, life, raw, filters, extraFilters, buf, countedOverrun)
		if subErr != nil {
			return subErr
		}

		if len(extraPending) > 0 {
			replayErr := republishPending(c.version, raw, extraPending)
			if replayErr != nil {
				c.absorbResumeLeftovers(life, buf.held, buf.dropped-countedOverrun)

				return replayErr
			}

			for id := range extraPending {
				replayed[id] = struct{}{}
			}
		}
	}

	c.absorbResumeLeftovers(life, nil, buf.dropped-countedOverrun)

	return nil
}

// snapshotLateRegistrations snapshots current inflight and filters
// and diffs them against what resume already replayed and
// resubscribed. The caller holds no lock.
func (c *netConn) snapshotLateRegistrations(replayed map[uint16]struct{}, filters map[string]byte) (map[uint16]pendingPublish, map[string]byte) {
	c.mu.Lock()
	currentPending := make(map[uint16]pendingPublish, len(c.inflight))
	maps.Copy(currentPending, c.inflight)

	currentFilters := make(map[string]byte, len(c.filters))
	maps.Copy(currentFilters, c.filters)
	c.mu.Unlock()

	extraPending := make(map[uint16]pendingPublish)

	for id, sample := range currentPending {
		_, done := replayed[id]
		if !done {
			extraPending[id] = sample
		}
	}

	extraFilters := make(map[string]byte)

	for filter, qos := range currentFilters {
		oldQos, seen := filters[filter]
		if !seen || oldQos != qos {
			extraFilters[filter] = qos
		}
	}

	return extraPending, extraFilters
}

// subscribeLateFilters resubscribes late filters on the fresh
// socket, absorbing buffered packets plus overrun on failure. The
// filters map is updated in place with filters replayed here.
func (c *netConn) subscribeLateFilters(
	ctx context.Context,
	life context.Context,
	raw net.Conn,
	filters map[string]byte,
	extraFilters map[string]byte,
	buf *resumeBuffer,
	countedOverrun int,
) error {
	for filter, qos := range extraFilters {
		subErr := c.subscribeOn(ctx, raw, filter, qos, buf)
		if subErr != nil {
			c.absorbResumeLeftovers(life, buf.held, buf.dropped-countedOverrun)

			return fmt.Errorf("mqtt: resume subscribe %q: %w", filter, subErr)
		}

		filters[filter] = qos
	}

	return nil
}

// absorbResumeLeftovers counts dropped mid-resume samples and queues
// the buffered ones for dispatch, even on the resume error path where
// the fresh socket is discarded. Queued samples are never silently
// lost: the broker redelivers unacked QoS 1 and QoS 2, and QoS 0 loss
// stays by design.
func (c *netConn) absorbResumeLeftovers(ctx context.Context, buffered [][]byte, overrun int) {
	if overrun > 0 {
		c.mu.Lock()
		c.dropped += uint64(overrun)
		c.mu.Unlock()

		logResumeDropped(overrun)
	}

	for _, held := range buffered {
		// Only PUBLISH is ever buffered, so this cannot reach the
		// DISCONNECT path and its reconnect, which would deadlock on
		// the reconMu this resume already holds. The guard keeps that
		// true if buffering ever widens.
		if len(held) > 0 && held[0]>>4 == packetPublish {
			c.dispatchPacket(ctx, held)
		}
	}
}

// resubscribeAll restores every stored filter on the fresh socket,
// buffering PUBLISH packets that arrive mid resubscribe in buf for
// dispatch after the socket swap. The buffer bound is cumulative
// across every filter (see resumeBuffer): a flooding broker cannot
// hold maxNetQueue packets per filter unbounded.
func (c *netConn) resubscribeAll(ctx context.Context, raw net.Conn, filters map[string]byte, buf *resumeBuffer) error {
	for filter, qos := range filters {
		err := c.subscribeOn(ctx, raw, filter, qos, buf)
		if err != nil {
			return fmt.Errorf("mqtt: resume subscribe %q: %w", filter, err)
		}
	}

	return nil
}

// republishPending replays every unacked sample: QoS 1 PUBLISH with
// DUP set, QoS 2 PUBLISH with DUP while PUBREC is awaited, and bare
// PUBREL while PUBCOMP is awaited.
func republishPending(version Version, raw net.Conn, pending map[uint16]pendingPublish) error {
	for id, sample := range pending {
		if sample.qos == 2 && sample.phase == phasePubRelSent {
			err := republishPubRel(raw, id)
			if err != nil {
				return err
			}

			continue
		}

		packet, err := EncodePublishDup(version, sample.topic, id, sample.qos, sample.retained, true, sample.props, sample.payload)
		if err != nil {
			return err
		}

		err = writePacket(raw, packet)
		if err != nil {
			return fmt.Errorf("mqtt: resume republish: %w", err)
		}
	}

	return nil
}

// republishPubRel replays one bare PUBREL for a QoS 2 sample awaiting
// PUBCOMP. PUBREL carries no DUP flag, so the replay is byte identical.
func republishPubRel(raw net.Conn, id uint16) error {
	packet, err := EncodePubRel(id)
	if err != nil {
		return err
	}

	err = writePacket(raw, packet)
	if err != nil {
		return fmt.Errorf("mqtt: resume republish pubrel: %w", err)
	}

	return nil
}

// currentConn returns the live socket under writeMu.
//
// It briefly blocks writers holding writeMu; that is the price of
// reading the socket the swap mutates. Callers on the read path
// accept the wait because writes are deadline-bounded.
func (c *netConn) currentConn() net.Conn {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	return c.conn
}

// resumeBuffer holds PUBLISH packets arriving mid resubscribe for
// dispatch after the socket swap, bounded cumulatively across every
// resubscribe of one resume by count and by bytes in buf.
//
// A per-SUBACK bound alone lets a flooding broker hold
// maxNetQueue max-size packets per stored filter, so the count cap
// and the maxQueuedBytes byte cap apply to the whole resume: packets
// past either cap drop and count in dropped for the loud summary.
type resumeBuffer struct {
	// held packets awaiting dispatch after the swap.
	held [][]byte
	// bytes sums held packet lengths against maxQueuedBytes.
	bytes uint64
	// dropped counts packets dropped past the cumulative bound.
	dropped int
}

// admitPacket holds one packet within the cumulative bound,
// counting drops past it. Only the resume goroutine touches the
// buffer, so no lock guards it.
func (b *resumeBuffer) admitPacket(packet []byte) {
	if len(b.held) >= maxNetQueue || b.bytes+uint64(len(packet)) > maxQueuedBytes {
		b.dropped++

		return
	}

	b.held = append(b.held, packet)
	b.bytes += uint64(len(packet))
}

// subscribeOn sends one SUBSCRIBE over an explicit socket, buffering
// PUBLISH packets that arrive while awaiting its SUBACK in buf.
func (c *netConn) subscribeOn(ctx context.Context, raw net.Conn, filter string, qos byte, buf *resumeBuffer) error {
	id, err := c.nextPacketID()
	if err != nil {
		return err
	}

	packet, err := EncodeSubscribe(c.version, id, filter, qos)
	if err != nil {
		return err
	}

	err = writePacket(raw, packet)
	if err != nil {
		return fmt.Errorf("mqtt: resume subscribe write: %w", err)
	}

	rawPacket, err := readSubscribeAck(ctx, raw, c.version, id, buf)
	if err != nil {
		return err
	}

	if rawPacket != id {
		return fmt.Errorf("mqtt: resume suback id %d mismatches %d", rawPacket, id)
	}

	return nil
}

// readSubscribeAck reads packets until the matching SUBACK arrives,
// buffering PUBLISH packets for dispatch after the socket swap.
//
// The caller context bounds the wait through a socket deadline.
// PUBLISH packets arriving mid resubscribe accumulate in buf under
// its cumulative count and byte bound: clean start sessions may
// deliver retained samples here, and dropping a QoS 2 sample
// without answering PUBREC would stall the broker. Beyond the
// bound samples drop loudly (counted in buf) and senders replay
// unacked QoS 1 and QoS 2; QoS 0 mid-resume loss is by design.
// Other packet types are still ignored; broker retries cover those.
func readSubscribeAck(ctx context.Context, raw net.Conn, version Version, id uint16, buf *resumeBuffer) (uint16, error) {
	err := ctx.Err()
	if err != nil {
		return 0, fmt.Errorf("mqtt: resume subscribe context: %w", err)
	}

	deadline, ok := ctx.Deadline()
	if ok {
		err := raw.SetDeadline(deadline)
		if err != nil {
			return 0, fmt.Errorf("mqtt: resume subscribe deadline: %w", err)
		}

		// No reset here: the deadline belongs to the outer resume
		// envelope, which clears it when the whole resume (resubscribe
		// plus replay plus swap) finishes. Resetting per SUBACK would
		// leave later subscribe writes and all replay writes with no
		// deadline, hanging Close on reconMu against a stuck broker.
	}

	for {
		err := ctx.Err()
		if err != nil {
			return 0, fmt.Errorf("mqtt: resume subscribe context: %w", err)
		}

		got, matched, held, err := awaitSubAck(raw, version, id)
		if err != nil {
			return 0, err
		}

		for _, packet := range held {
			buf.admitPacket(packet)
		}

		if matched {
			return got, nil
		}
	}
}

// logResumeDropped reports one resume buffer overrun loudly.
func logResumeDropped(dropped int) {
	if dropped > 0 {
		log.Printf("mqtt: resume dropped %d mid-resubscribe publishes over buffer bound", dropped)
	}
}

// awaitSubAck reads one packet, reporting the SUBACK match plus any
// PUBLISH packet to hold for dispatch after the socket swap.
func awaitSubAck(raw net.Conn, version Version, id uint16) (uint16, bool, [][]byte, error) {
	packet, err := readPacket(raw)
	if err != nil {
		return 0, false, nil, err
	}

	if len(packet) == 0 {
		return 0, false, nil, nil
	}

	if packet[0]>>4 == packetPublish {
		return 0, false, [][]byte{packet}, nil
	}

	if packet[0]>>4 != packetSubAck {
		return 0, false, nil, nil
	}

	got, err := decodeAckID(packet, packetSubAck)
	if err != nil {
		return 0, false, nil, err
	}

	if got != id {
		return 0, false, nil, nil
	}

	err = checkAckResult(version, packet)
	if err != nil {
		return 0, false, nil, err
	}

	return got, true, nil, nil
}

// resetDeadline clears one socket deadline, logging failures.
func resetDeadline(raw net.Conn) {
	err := raw.SetDeadline(time.Time{})
	if err != nil {
		log.Printf("mqtt: reset deadline: %v", err)
	}
}
