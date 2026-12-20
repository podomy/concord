// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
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

	if c.snapshotClosed() || c.fatalError() != nil {
		return false
	}

	delay := reconnectInitialDelay

	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}

		if c.snapshotClosed() || c.fatalError() != nil {
			return false
		}

		if c.tryReconnect(ctx) {
			return true
		}

		// A fatal broker DISCONNECT latched during the failed
		// resume ends the loop without redialing: the session
		// must not reconnect (see markFatal).
		if c.fatalError() != nil {
			return false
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

	// One sent counter spans the initial replay and any late
	// registrations, so the ReceiveMaximum budget counts the whole
	// resume round instead of resetting per republishPending call.
	replaySent := 0

	err = c.republishPending(raw, pending, &replaySent)
	if err != nil {
		c.absorbResumeLeftovers(life, buf.held, 0)

		return err
	}

	err = c.replayLateRegistrations(ctx, life, raw, filters, pending, buf, countedOverrun, &replaySent)
	if err != nil {
		return err
	}

	err = c.swapResumeConn(raw)
	if err != nil {
		// The fresh socket is discarded (fatal latched at the
		// swap, or Close raced the resume): buffered mid-resume
		// publishes will never dispatch after a swap that did
		// not happen, so count them dropped and fail any
		// remaining waiters with the terminal error instead of
		// discarding them silently.
		c.discardResumeBufferOnTerminal(buf, err)

		return err
	}

	if old != nil {
		cerr := old.Close()
		if cerr != nil {
			log.Printf("mqtt: close replaced conn: %v", cerr)
		}
	}

	c.mu.Lock()
	c.reconnects++
	// A fatal error latched after the swap check keeps readErr: it
	// is the error receivers must keep failing with, and clearing
	// it here would resurrect a terminal session as a plain drop.
	if c.fatalErr == nil {
		c.readErr = nil
	}
	c.mu.Unlock()

	for _, held := range buf.held {
		c.dispatchPacket(life, held)
	}

	c.noteRecv()
	c.broadcast()

	// Open the writer gate explicitly (the deferred opener at
	// return re-broadcasts harmlessly) and flush deferred replays:
	// a slot freed by an abandon while the resume ran would
	// otherwise have no later trigger on this connection, because
	// no sent entry remains to be acked.
	c.setResuming(false)
	c.flushDeferredReplays()

	return nil
}

// swapResumeConn installs the resume socket if the session is
// still live, or discards it closed and reports why not.
//
// The closed and fatal checks and the swap run under writeMu while
// the whole resume holds reconMu, which Close also holds across
// its goodbye plus socket close. So a concurrent Close either
// closes the swapped socket here or this path discards the fresh
// socket: no live socket survives Close. A fatal broker DISCONNECT
// latched during the resume (the subscribe wait is the arrival
// path) likewise discards the fresh socket instead of swapping a
// live session in behind a terminal error.
func (c *netConn) swapResumeConn(raw net.Conn) error {
	c.writeMu.Lock()
	c.mu.Lock()
	closed := c.closed
	fatal := c.fatalErr
	if !closed && fatal == nil {
		c.conn = raw
	}
	c.mu.Unlock()

	if closed {
		c.writeMu.Unlock()
		c.closeQuietly(raw, "resume after close")

		return fmt.Errorf("mqtt: resume after close: %w", dataplane.ErrBackendClosed)
	}

	c.writeMu.Unlock()

	if fatal != nil {
		c.closeQuietly(raw, "resume after broker disconnect")

		return fmt.Errorf("mqtt: resume after broker disconnect: %w", fatal)
	}

	return nil
}

// replayLateRegistrations re-snapshots inflight and filters before
// the swap: a publish or subscribe that registered just before the
// gate closed (after the first snapshot) must still replay on the
// fresh socket instead of stranding on the stale one. Writers are
// gated now, so this settles within a pass or two. The filters map
// is updated in place with filters replayed here. On error the
// buffered packets plus overrun are absorbed before returning.
// replaySent is the resume-wide replay budget counter shared with
// the initial republishPending call (see resume), so entries
// deferred there stay deferred here and late entries only send
// while budget remains.
func (c *netConn) replayLateRegistrations(
	ctx context.Context,
	life context.Context,
	raw net.Conn,
	filters map[string]byte,
	pending map[uint16]pendingPublish,
	buf *resumeBuffer,
	countedOverrun int,
	replaySent *int,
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
			replayErr := c.republishPending(raw, extraPending, replaySent)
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
		granted, subErr := c.subscribeOn(ctx, raw, filter, qos, buf)
		if errors.Is(subErr, errSubAckGrantAboveRequested) || errors.Is(subErr, errPacketTooLarge) {
			// Per-filter refusal (grant above request, or the
			// encoded SUBSCRIBE exceeds the shrunken broker
			// MaximumPacketSize): subscribeOn already dropped
			// the stored filter, so resume continues without it
			// instead of redial-looping on an unsendable packet.
			delete(filters, filter)

			continue
		}

		if subErr != nil {
			c.absorbResumeLeftovers(life, buf.held, buf.dropped-countedOverrun)

			return fmt.Errorf("mqtt: resume subscribe %q: %w", filter, subErr)
		}

		filters[filter] = granted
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

// discardResumeBufferOnTerminal accounts for buffered mid-resume
// publishes when the resume socket swap fails terminally (fatal
// broker DISCONNECT latched at the swap, or Close): the held
// packets never reach dispatch, so each counts one drop and any
// waiter still registered fails with err instead of parking until
// its ack bound. Unlike absorbResumeLeftovers this never queues
// the held samples: the session is terminal, so receivers must
// surface err, not a sample queued ahead of it. The overrun count
// was already absorbed by the caller paths, so only the held
// packets themselves are counted here.
func (c *netConn) discardResumeBufferOnTerminal(buf *resumeBuffer, err error) {
	c.mu.Lock()
	c.dropped += uint64(len(buf.held))
	c.failWaitersLocked(err)
	c.mu.Unlock()

	if len(buf.held) > 0 {
		log.Printf("mqtt: resume discarded %d buffered publishes after terminal swap failure: %v", len(buf.held), err)
	}
}

// resubscribeAll restores every stored filter on the fresh socket,
// buffering PUBLISH packets that arrive mid resubscribe in buf for
// dispatch after the socket swap. The buffer bound is cumulative
// across every filter (see resumeBuffer): a flooding broker cannot
// hold maxNetQueue packets per filter unbounded.
func (c *netConn) resubscribeAll(ctx context.Context, raw net.Conn, filters map[string]byte, buf *resumeBuffer) error {
	for filter, qos := range filters {
		granted, err := c.subscribeOn(ctx, raw, filter, qos, buf)
		if errors.Is(err, errSubAckGrantAboveRequested) || errors.Is(err, errPacketTooLarge) {
			// Refusal for this filter only: subscribeOn already
			// dropped it from the stored set, so resume continues
			// with the remaining filters instead of aborting the
			// whole session over one bad grant (or looping the
			// redial forever on a SUBSCRIBE the shrunken broker
			// MaximumPacketSize can never accept).
			delete(filters, filter)

			continue
		}

		if err != nil {
			return fmt.Errorf("mqtt: resume subscribe %q: %w", filter, err)
		}

		filters[filter] = granted
	}

	return nil
}

// encodeReplayPacket renders the replay packet for one unacked
// sample: bare PUBREL for a QoS 2 sample awaiting PUBCOMP (PUBREL
// carries no DUP flag, so the replay is byte identical), otherwise
// PUBLISH with DUP set.
func encodeReplayPacket(version Version, id uint16, sample pendingPublish) ([]byte, error) {
	if sample.qos == 2 && sample.phase == phasePubRelSent {
		return EncodePubRel(id)
	}

	return EncodePublishDup(version, sample.topic, id, sample.qos, sample.retained, true, sample.props, sample.payload)
}

// republishPending replays unacked samples on the fresh socket:
// QoS 1 PUBLISH with DUP set, QoS 2 PUBLISH with DUP while PUBREC is
// awaited, and bare PUBREL while PUBCOMP is awaited.
//
// Two broker limits from the new CONNACK bound the replay. A packet
// above the current MaximumPacketSize can never be sent on this
// session, so its entry drops (counted in dropped, waiter failed)
// and replay continues with the others. The ReceiveMaximum budget
// (replaySent, shared across the initial and late-registration
// replays of one resume) sends at most the effective cap of
// handshake legs this round, counting every replayed QoS 1/2 leg
// (PUBLISH replay or PUBREL replay) toward the cap, mirroring the
// local inflight accounting that counts retained entries rather
// than only PUBLISH legs. When a redial shrinks ReceiveMaximum
// below the retained count, excess entries stay inflight marked
// deferredReplay instead of dropping: the broker must never see
// more unacked publishes than its cap, and an ack freeing a slot
// on the live socket flushes the next deferred entry (see
// flushDeferredReplays). Map iteration order picks which entries
// send first; that choice is deliberately not pinned.
func (c *netConn) republishPending(raw net.Conn, pending map[uint16]pendingPublish, replaySent *int) error {
	c.mu.Lock()
	capacity := c.inflightCapLocked()
	maximum := c.maximumPacketSize
	c.mu.Unlock()

	for id, sample := range pending {
		packet, err := encodeReplayPacket(c.version, id, sample)
		if err != nil {
			return err
		}

		if maximum > 0 && uint64(len(packet)) > uint64(maximum) {
			c.dropInflightUndeliverable(id, oversizeReplayError(len(packet), maximum))

			continue
		}

		if *replaySent >= capacity {
			c.markDeferredReplay(id)

			continue
		}

		err = writePacket(raw, packet)
		if err != nil {
			return fmt.Errorf("mqtt: resume republish: %w", err)
		}

		*replaySent++
		c.clearDeferredReplay(id)
	}

	return nil
}

// oversizeReplayError builds the refusal for one replay packet above
// the broker MaximumPacketSize.
func oversizeReplayError(packetLen int, maximum uint32) error {
	return fmt.Errorf("mqtt: replay packet %d bytes above broker maximum %d: %w", packetLen, maximum, errPacketTooLarge)
}

// markDeferredReplay flags one inflight entry as held back by the
// replay ReceiveMaximum budget on the current connection.
func (c *netConn) markDeferredReplay(id uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()

	sample, ok := c.inflight[id]
	if !ok {
		return
	}

	sample.deferredReplay = true
	c.inflight[id] = sample
}

// clearDeferredReplay unflags one inflight entry replayed (or
// flushed) on the current connection.
func (c *netConn) clearDeferredReplay(id uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()

	sample, ok := c.inflight[id]
	if !ok {
		return
	}

	sample.deferredReplay = false
	c.inflight[id] = sample
}

// dropInflightUndeliverable drops one inflight entry that can never
// be sent on this session (replay packet above the broker
// MaximumPacketSize, or unencodable on flush): the entry leaves
// inflight, the loss counts in dropped with a log line (the
// resume-overrun pattern in absorbResumeLeftovers), and the waiting
// publisher fails with err instead of parking until its ack bound.
func (c *netConn) dropInflightUndeliverable(id uint16, err error) {
	c.mu.Lock()
	delete(c.inflight, id)
	c.signalInflightLocked()
	c.dropped++
	c.mu.Unlock()

	log.Printf("mqtt: dropped inflight %d: %v", id, err)
	c.completeWaiter(id, err)
}

// flushDeferredReplays sends deferred replay entries while
// sent-on-this-connection slots remain under the effective cap.
//
// Triggered whenever a slot frees on the live socket (PUBACK,
// PUBCOMP, refused PUBREC, QoS 1 abandon) and once at the end of a
// resume, so an entry held back by a shrunken ReceiveMaximum still
// converges on this connection: replay the first entry, its ack
// frees the sent count, the flush sends the next. Entries beyond
// the budget stay deferred for the next trigger. Which deferred
// entries go first follows map iteration order and is not pinned;
// only the count is.
//
// The remaining budget is recomputed every iteration instead of
// precomputing one send count: an entry dropped mid-pass as
// undeliverable (oversize or unencodable) never consumed a sent
// slot, so its budget hands to the next deferred entry in the same
// pass. The budget gate runs before encoding: once no sent budget
// remains, entries stay deferred untouched (no encode, no socket
// write, no drop), and undeliverable pruning waits for a later
// pass with budget, which the next ack-triggered flush provides.
// Each entry is attempted at most once per pass, and the pass ends
// when no unattempted deferred entry remains (a resume-restored
// entry stays deferred for the next trigger rather than being
// spin-retried here).
func (c *netConn) flushDeferredReplays() {
	attempted := make(map[uint16]struct{})

	for {
		next, maximum, maySend, ok := c.nextDeferredReplay(attempted)
		if !ok {
			return
		}

		attempted[next] = struct{}{}
		c.flushDeferredReplay(next, maximum, maySend)
	}
}

// nextDeferredReplay snapshots the next unattempted deferred entry
// plus the snapshotted broker maximum and whether any sent budget
// remains. It reports false when the session is closed or fatal,
// or when no unattempted deferred entry remains.
func (c *netConn) nextDeferredReplay(attempted map[uint16]struct{}) (uint16, uint32, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.fatalErr != nil {
		return 0, 0, false, false
	}

	capacity := c.inflightCapLocked()
	maximum := c.maximumPacketSize

	sentOnConn := 0
	next := uint16(0)
	found := false

	for id, sample := range c.inflight {
		if sample.deferredReplay {
			_, tried := attempted[id]
			if !tried && !found {
				next = id
				found = true
			}
		} else {
			sentOnConn++
		}
	}

	if !found {
		return 0, 0, false, false
	}

	return next, maximum, capacity-sentOnConn > 0, true
}

// flushDeferredReplay sends one claimed deferred entry on the live
// socket. The picker computed maySend (sent budget remains) before
// any encoding: with no budget the entry returns untouched, still
// deferred, without encode or socket write, so a full-budget flush
// pass never spends encode work on entries it cannot send and
// undeliverable pruning waits for a pass with budget. With budget,
// claim (clear the flag under mu) first so concurrent triggers
// cannot double-send, then encode and size-check against the
// snapshotted broker maximum (dropping undeliverable entries) and
// write through the central writePacketLocked gate. A resume that
// started mid-flush restores the claim; other write failures close
// the socket and the next resume re-evaluates the entry afresh.
func (c *netConn) flushDeferredReplay(id uint16, maximum uint32, maySend bool) {
	if !maySend {
		return
	}

	c.mu.Lock()
	sample, ok := c.inflight[id]
	if !ok || !sample.deferredReplay {
		c.mu.Unlock()

		return
	}

	sample.deferredReplay = false
	c.inflight[id] = sample
	c.mu.Unlock()

	packet, err := encodeReplayPacket(c.version, id, sample)
	if err != nil {
		c.dropInflightUndeliverable(id, fmt.Errorf("mqtt: replay encode inflight %d: %w", id, err))

		return
	}

	if maximum > 0 && uint64(len(packet)) > uint64(maximum) {
		c.dropInflightUndeliverable(id, oversizeReplayError(len(packet), maximum))

		return
	}

	err = c.writePacketLocked(packet, "publish")
	if err == nil {
		return
	}

	if errors.Is(err, errPacketTooLarge) {
		c.dropInflightUndeliverable(id, err)

		return
	}

	if errors.Is(err, errResumeInProgress) {
		c.markDeferredReplay(id)

		return
	}

	log.Printf("mqtt: deferred replay flush %d: %v", id, err)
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
//
// The SUBACK grant is recorded exactly like subscribeOnce: the
// granted QoS (not the requested one) lands in filters, so a later
// reconnect resubscribes at the level the broker will actually
// deliver. A grant above the request violates the SUBACK contract
// and is treated as a refusal for this filter only: the filter is
// dropped from the stored set, the requested level is not stored,
// and errSubAckGrantAboveRequested tells the caller to resume
// without it. A SUBSCRIBE above the broker MaximumPacketSize from
// the new CONNACK gets the same per-filter refusal (wrapped
// errPacketTooLarge): retrying the resume on the next redial would
// loop forever on a packet the broker can never accept. A fatal
// broker DISCONNECT arriving during the wait latches the terminal
// error via markFatal and aborts the resume before any socket swap.
func (c *netConn) subscribeOn(ctx context.Context, raw net.Conn, filter string, qos byte, buf *resumeBuffer) (byte, error) {
	id, err := c.nextPacketID()
	if err != nil {
		return 0, err
	}

	packet, err := EncodeSubscribe(c.version, id, filter, qos)
	if err != nil {
		return 0, err
	}

	err = c.checkOutboundSize(packet)
	if err != nil {
		c.mu.Lock()
		delete(c.filters, filter)
		c.mu.Unlock()

		log.Printf("mqtt: resume subscribe %q packet %d bytes above broker maximum, dropping filter", filter, len(packet))

		return 0, err
	}

	err = writePacket(raw, packet)
	if err != nil {
		return 0, fmt.Errorf("mqtt: resume subscribe write: %w", err)
	}

	got, granted, err := readSubscribeAck(ctx, raw, c.version, id, buf)
	if err != nil {
		if errors.Is(err, errBrokerDisconnect) {
			c.markFatal(err)
		}

		return 0, err
	}

	if got != id {
		return 0, fmt.Errorf("mqtt: resume suback id %d mismatches %d", got, id)
	}

	if granted > qos {
		c.mu.Lock()
		delete(c.filters, filter)
		c.mu.Unlock()

		log.Printf("mqtt: resume subscribe %q granted qos %d above requested %d, dropping filter", filter, granted, qos)

		return granted, fmt.Errorf("mqtt: suback granted qos %d above requested %d: %w", granted, qos, errSubAckGrantAboveRequested)
	}

	c.mu.Lock()
	if c.filters == nil {
		c.filters = make(map[string]byte)
	}
	c.filters[filter] = granted
	c.mu.Unlock()

	return granted, nil
}

// readSubscribeAck reads packets until the matching SUBACK arrives,
// buffering PUBLISH packets for dispatch after the socket swap.
//
// It reports the matched packet id plus the first granted QoS code
// of the SUBACK. The caller context bounds the wait through a
// socket deadline. PUBLISH packets arriving mid resubscribe
// accumulate in buf under its cumulative count and byte bound:
// clean start sessions may deliver retained samples here, and
// dropping a QoS 2 sample without answering PUBREC would stall
// the broker. Beyond the bound samples drop loudly (counted in
// buf) and senders replay unacked QoS 1 and QoS 2; QoS 0
// mid-resume loss is by design. Other packet types are still
// ignored; broker retries cover those. A fatal broker DISCONNECT
// (v5 reason at or above 0x80) aborts the wait with
// errBrokerDisconnect wrapped in the reason; a non-fatal or
// malformed DISCONNECT keeps the ignore-and-keep-waiting
// behavior.
func readSubscribeAck(ctx context.Context, raw net.Conn, version Version, id uint16, buf *resumeBuffer) (uint16, byte, error) {
	err := ctx.Err()
	if err != nil {
		return 0, 0, fmt.Errorf("mqtt: resume subscribe context: %w", err)
	}

	deadline, ok := ctx.Deadline()
	if ok {
		err := raw.SetDeadline(deadline)
		if err != nil {
			return 0, 0, fmt.Errorf("mqtt: resume subscribe deadline: %w", err)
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
			return 0, 0, fmt.Errorf("mqtt: resume subscribe context: %w", err)
		}

		got, granted, matched, held, err := awaitSubAck(raw, version, id)
		if err != nil {
			return 0, 0, err
		}

		for _, packet := range held {
			buf.admitPacket(packet)
		}

		if matched {
			return got, granted, nil
		}
	}
}

// logResumeDropped reports one resume buffer overrun loudly.
func logResumeDropped(dropped int) {
	if dropped > 0 {
		log.Printf("mqtt: resume dropped %d mid-resubscribe publishes over buffer bound", dropped)
	}
}

// disconnectFatalErr reports the terminal error of a fatal broker
// DISCONNECT, or nil for every non-fatal arrival: 3.1.1 carrying
// no reason, a v5 reason below 0x80, and malformed bodies all
// return nil so the caller keeps waiting as it always has.
func disconnectFatalErr(version Version, packet []byte) error {
	if version != Version5 {
		return nil
	}

	reason, err := decodeDisconnectReason(version, packet)
	if err == nil && reason >= 0x80 {
		return fmt.Errorf("mqtt: broker disconnect reason %#02x: %w", reason, errBrokerDisconnect)
	}

	return nil
}

// awaitSubAck reads one packet, reporting the SUBACK match (packet
// id plus first granted QoS) plus any PUBLISH packet to hold for
// dispatch after the socket swap. A fatal broker DISCONNECT
// aborts with errBrokerDisconnect wrapped in the reason.
func awaitSubAck(raw net.Conn, version Version, id uint16) (uint16, byte, bool, [][]byte, error) {
	packet, err := readPacket(raw)
	if err != nil {
		return 0, 0, false, nil, err
	}

	if len(packet) == 0 {
		return 0, 0, false, nil, nil
	}

	if packet[0]>>4 == packetPublish {
		return 0, 0, false, [][]byte{packet}, nil
	}

	if packet[0]>>4 == packetDisconnect {
		fatal := disconnectFatalErr(version, packet)
		if fatal != nil {
			return 0, 0, false, nil, fatal
		}

		return 0, 0, false, nil, nil
	}

	if packet[0]>>4 != packetSubAck {
		return 0, 0, false, nil, nil
	}

	got, err := decodeAckID(packet, packetSubAck)
	if err != nil {
		return 0, 0, false, nil, err
	}

	if got != id {
		return 0, 0, false, nil, nil
	}

	err = checkAckResult(version, packet)
	if err != nil {
		return 0, 0, false, nil, err
	}

	grants, err := subAckGrantedCodes(version, packet)
	if err != nil {
		return 0, 0, false, nil, err
	}

	if len(grants) == 0 {
		return 0, 0, false, nil, errors.New("mqtt: suback carries no granted code") //nolint:wrapcheck // new error, nothing to wrap
	}

	return got, grants[0], true, nil, nil
}

// resetDeadline clears one socket deadline, logging failures.
func resetDeadline(raw net.Conn) {
	err := raw.SetDeadline(time.Time{})
	if err != nil {
		log.Printf("mqtt: reset deadline: %v", err)
	}
}
