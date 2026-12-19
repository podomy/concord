// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

// Socket IO for the live MQTT v5 session.
//
// writePacket writes one whole packet. readPacket reads one whole
// packet framed by the fixed header plus remaining length. The read
// loop demultiplexes PUBLISH into the receive queue, PUBACK plus
// SUBACK plus PUBREC plus PUBCOMP into their waiters, inbound PUBREL
// into PUBCOMP answers, and PINGRESP into the keepalive path. QoS 2
// inbound PUBLISH answers PUBREC and enqueues exactly once. A socket
// error triggers reconnect; takes keep blocking across the outage and
// resume on the live socket, and receivers fail loudly only after
// Close.

// writePacket writes one packet without retaining it.
//
// It continues from the byte offset after short writes, never
// restarting the packet: a partial write followed by an error
// reports the error with the prefix already on the wire.
func writePacket(conn net.Conn, packet []byte) error {
	_, err := writePacketPartial(conn, packet)
	if err != nil {
		return err
	}

	return nil
}

// writePacketPartial writes one packet and reports bytes written.
//
// On error the count says how much of the packet may already be on
// the wire: callers must never resend the whole packet on the same
// socket when the count is nonzero, because the broker would see a
// duplicated prefix and a corrupt frame. The only safe retry is a
// fresh socket (reconnect replay) or a zero-count retry.
func writePacketPartial(conn net.Conn, packet []byte) (int, error) {
	total := 0

	for total < len(packet) {
		n, err := conn.Write(packet[total:])

		total += n

		if err != nil {
			return total, fmt.Errorf("mqtt: write packet: %w", err)
		}

		if n == 0 {
			return total, fmt.Errorf("mqtt: write packet: %w", io.ErrShortWrite)
		}
	}

	return total, nil
}

// maxInboundPacket caps one framed packet from the wire.
//
// The remaining length field is attacker controlled up to 256 MiB,
// so an uncapped read allocates that much before the first body byte
// arrives. The cap covers the largest sample concord itself can send: a
// 32 MiB payload plus a 64 KiB topic plus 32 max-size user properties
// (about 38 MiB all told), with headroom. Anything larger is a
// corrupt or hostile peer and fails loudly here.
//
// This is a Concord-local inbound limit, not a negotiated one.
// The CONNACK MaximumPacketSize property caps only what the client
// sends to the broker (MQTT-5 section 3.2.2.3, enforced outbound
// in checkOutboundSize); the inbound direction is whatever the
// client advertises in CONNECT (section 3.1.2.11), and concord
// advertises none, which per spec means no limit. The local
// 40 MiB cap therefore stands in as concord's own inbound bound:
// an oversize frame header fails the read, the read loop drops
// the socket and reconnects (pinned black-box in
// conformance/session).
const maxInboundPacket = 40 << 20

// readPacket reads one framed packet from the socket.
func readPacket(conn net.Conn) ([]byte, error) {
	header := make([]byte, 1)
	_, err := io.ReadFull(conn, header)
	if err != nil {
		return nil, fmt.Errorf("mqtt: read fixed header: %w", err)
	}

	length, err := readVarint(conn)
	if err != nil {
		return nil, err
	}

	if length.value > maxInboundPacket {
		return nil, fmt.Errorf("mqtt: remaining length %d above maximum %d", length.value, maxInboundPacket)
	}

	out := make([]byte, 0, 1+len(length.prefix)+int(length.value))
	out = append(out, header[0])
	out = append(out, length.prefix...)

	body := make([]byte, length.value)
	_, err = io.ReadFull(conn, body)
	if err != nil {
		return nil, fmt.Errorf("mqtt: read body: %w", err)
	}

	return append(out, body...), nil
}

// varintRead carries one decoded length plus its wire bytes.
type varintRead struct {
	value  uint32
	prefix []byte
}

// readVarint reads one variable byte integer from the socket.
func readVarint(conn net.Conn) (varintRead, error) {
	var out varintRead
	var shift uint

	for range 4 {
		one := make([]byte, 1)
		_, err := io.ReadFull(conn, one)
		if err != nil {
			return out, fmt.Errorf("mqtt: read varint byte: %w", err)
		}

		out.prefix = append(out.prefix, one[0])
		out.value |= uint32(one[0]&0x7F) << shift

		if one[0]&0x80 == 0 {
			return out, nil
		}

		shift += 7
	}

	return out, errors.New("mqtt: varint exceeds 4 bytes") //nolint:wrapcheck // new error, nothing to wrap
}

// decodeAckID parses one PUBACK or SUBACK packet id plus reason.
func decodeAckID(packet []byte, wantType byte) (uint16, error) {
	if len(packet) < 2 {
		return 0, errors.New("mqtt: ack shorter than header") //nolint:wrapcheck // new error, nothing to wrap
	}

	if packet[0]>>4 != wantType {
		return 0, fmt.Errorf("mqtt: ack type %d is not %d", packet[0]>>4, wantType)
	}

	length, used, err := decodeVarint(packet[1:])
	if err != nil {
		return 0, err
	}

	body := packet[1+used:]

	if len(body) != int(length) {
		return 0, fmt.Errorf("mqtt: ack length %d mismatches %d", length, len(body))
	}

	if len(body) < 2 {
		return 0, errors.New("mqtt: ack body shorter than packet id") //nolint:wrapcheck // new error, nothing to wrap
	}

	id := uint16(body[0])<<8 | uint16(body[1])

	if id == 0 {
		return 0, errors.New("mqtt: ack carries zero packet id") //nolint:wrapcheck // new error, nothing to wrap
	}

	return id, nil
}

// completeWaiter delivers one ack result to its waiter without blocking.
func (c *netConn) completeWaiter(id uint16, err error) {
	c.mu.Lock()
	waiter, ok := c.waiters[id]
	delete(c.waiters, id)
	c.mu.Unlock()

	if !ok {
		return
	}

	select {
	case waiter <- err:
	default:
	}
}

// maxNetQueue bounds received PUBLISH samples waiting for Receive.
//
// The backend inbox behind this queue is bounded with evict-oldest, so
// an unbounded front queue would let a fast broker grow memory without
// bound. A full queue evicts the oldest sample and counts one drop.
const maxNetQueue = 1024

// maxQueuedBytes caps queued PUBLISH bytes per connection at 256 MiB.
// The 1024-sample count cap alone allows gigabytes from max-size
// samples; the byte cap evicts oldest-first so memory stays bounded
// while loss stays counted.
const maxQueuedBytes = 256 << 20

// queuedSize estimates one queued sample in bytes for the byte cap:
// topic plus payload plus a fixed overhead for props and headers.
func queuedSize(topic string, payload []byte) uint64 {
	return uint64(len(topic) + len(payload) + 256)
}

// pushPublish queues one decoded publish and acks QoS 1.
func (c *netConn) pushPublish(packet PublishPacket) {
	if packet.QoS == 1 {
		c.ackPublishPacket(packet.PacketID)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return
	}

	incoming := queuedSize(packet.Topic, packet.Payload)
	if incoming > maxQueuedBytes {
		c.dropped++
		c.wake.Broadcast()

		return
	}

	for len(c.queue) > 0 && (len(c.queue) >= maxNetQueue || c.queuedBytes+incoming > maxQueuedBytes) {
		c.queuedBytes -= queuedSize(c.queue[0].Topic, c.queue[0].Payload)
		copy(c.queue, c.queue[1:])
		c.queue = c.queue[:len(c.queue)-1]
		c.dropped++
		c.wake.Broadcast()
	}
	if len(c.queue) >= maxNetQueue || c.queuedBytes+incoming > maxQueuedBytes {
		// Single sample larger than the whole budget: count and drop
		// it instead of evicting everything for one giant.
		c.dropped++
		c.wake.Broadcast()
		return
	}

	c.queue = append(c.queue, ConnMessage{
		Topic:    packet.Topic,
		Payload:  packet.Payload,
		QoS:      packet.QoS,
		Retained: packet.Retained,
		Props:    packet.Props,
	})
	c.queuedBytes += incoming
	c.wake.Broadcast()
}

// Dropped returns the count of evicted receive samples plus best-effort
// ack write failures after the first per connection (see noteAckDrop)
// plus outbound samples dropped at replay as undeliverable under the
// current broker MaximumPacketSize (see dropInflightUndeliverable).
func (c *netConn) Dropped() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.dropped
}

// ackPublishPacket encodes and sends one PUBACK best effort.
func (c *netConn) ackPublishPacket(id uint16) {
	ack, err := EncodePubAck(id)
	if err != nil {
		log.Printf("mqtt: puback encode: %v", err)

		return
	}

	c.sendAckBestEffort(ack, "puback")
}

// sendPubRec encodes and sends one PUBREC best effort for inbound QoS 2.
func (c *netConn) sendPubRec(id uint16) {
	rec, err := EncodePubRec(id)
	if err != nil {
		log.Printf("mqtt: pubrec encode: %v", err)

		return
	}

	c.sendAckBestEffort(rec, "pubrec")
}

// sendPubRel encodes and sends one outbound PUBREL best effort.
//
// PUBREL carries no DUP flag, so every replay sends identical bytes.
func (c *netConn) sendPubRel(id uint16) {
	rel, err := EncodePubRel(id)
	if err != nil {
		log.Printf("mqtt: pubrel encode: %v", err)

		return
	}

	c.sendAckBestEffort(rel, "pubrel")
}

// sendPubComp encodes and sends one PUBCOMP best effort for inbound QoS 2.
func (c *netConn) sendPubComp(id uint16) {
	comp, err := EncodePubComp(id)
	if err != nil {
		log.Printf("mqtt: pubcomp encode: %v", err)

		return
	}

	c.sendAckBestEffort(comp, "pubcomp")
}

// sendAckBestEffort writes one ack packet without failing the read loop.
func (c *netConn) sendAckBestEffort(packet []byte, op string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.conn == nil {
		return
	}

	err := c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if err != nil {
		c.noteAckDrop(op, err)

		return
	}

	defer func() {
		err := c.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			c.noteAckDrop("clear "+op, err)
		}
	}()

	err = writePacket(c.conn, packet)
	if err != nil {
		c.noteAckDrop(op, err)
	}
}

// noteMalformedDrop counts one malformed inbound packet and logs only
// the first per connection. A hostile broker controls inbound rate, so
// logging every failure would hand it a log-fill dial; counting the
// rest in dropped (exposed via Dropped) keeps the signal without the
// spam.
func (c *netConn) noteMalformedDrop(op string, err error) {
	c.mu.Lock()
	first := !c.malformedLogged
	c.malformedLogged = true
	c.dropped++
	c.mu.Unlock()

	if first {
		log.Printf("mqtt: malformed %s dropped, further drops counted not logged: %v", op, err)
	}
}

// noteAckDrop counts one best-effort ack failure and logs only the
// first per connection. Lock order follows writeMu then mu.
func (c *netConn) noteAckDrop(op string, err error) {
	c.mu.Lock()
	first := !c.ackDropLogged
	c.ackDropLogged = true
	c.dropped++
	c.mu.Unlock()

	if first {
		log.Printf("mqtt: %s ack drop, further drops counted not logged: %v", op, err)
	}
}

// readLoop demultiplexes broker packets until close or context end.
//
// A socket drop triggers reconnect; takes keep blocking across the
// outage and resume on the live socket. Identity checks keep a stale
// reader from redialing after another path already resumed.
func (c *netConn) readLoop(ctx context.Context) {
	for {
		if !c.readOne(ctx) {
			return
		}
	}
}

// readOne reads and dispatches one packet, reporting whether to continue.
func (c *netConn) readOne(ctx context.Context) bool {
	failed := c.currentConn()

	packet, err := readPacket(failed)
	if err != nil {
		return c.handleReadError(ctx, failed)
	}

	c.noteRecv()

	if len(packet) == 0 {
		return true
	}

	c.dispatchPacket(ctx, packet)

	// A fatal broker DISCONNECT ends the session: handleDisconnect
	// marked it fatal and closed the socket, so the read loop exits
	// here instead of reading (or reconnecting) again.
	return c.fatalError() == nil
}

// handleReadError reconnects after a socket drop.
//
// Stale readers yield when another path already resumed, and a closed
// connection ends the loop.
func (c *netConn) handleReadError(ctx context.Context, failed net.Conn) bool {
	if c.fatalError() != nil {
		return false
	}

	if c.snapshotClosed() {
		return false
	}

	if c.currentConn() != failed {
		return true
	}

	c.broadcast()

	return c.reconnect(ctx)
}

// dispatchPacket routes one decoded packet to its handler.
//
// Only broker-to-client packets arrive here (PUBLISH, the ack family,
// PINGRESP, DISCONNECT). Wrong-direction packets (CONNECT, SUBSCRIBE,
// PINGREQ, AUTH) fall into the default branch and are ignored without
// effect: concord is the client and never acts on them, and a stray
// one mid-session must not disturb the live session. Unknown types
// are ignored the same way.
func (c *netConn) dispatchPacket(ctx context.Context, packet []byte) {
	switch packet[0] >> 4 {
	case packetPublish:
		c.dispatchPublish(packet)
	case packetPubAck, packetSubAck, packetPubRec, packetPubComp, packetUnsubAck:
		c.dispatchAck(packet)
	case packetPubRel:
		c.dispatchPubRel(packet)
	case packetPingResp:
		// No-op: noteRecv already stamped this packet before dispatch,
		// which is all the keepalive needs.
	case packetDisconnect:
		c.handleDisconnect(ctx, packet)
	default:
	}
}

// dispatchPublish decodes and queues one PUBLISH, dropping malformed input.
//
// QoS 2 takes the receiver path: the first sighting of an id enqueues
// exactly once, and every sighting answers PUBREC.
func (c *netConn) dispatchPublish(packet []byte) {
	decoded, _, err := DecodePublish(c.version, packet)
	if err != nil {
		c.noteMalformedDrop("publish", err)
		return
	}

	if decoded.QoS == 2 {
		c.receiveQoS2(decoded)

		return
	}

	c.pushPublish(decoded)
}

// maxQoS2Recv caps tracked inbound QoS 2 ids. A broker that publishes
// forever without PUBREL would otherwise grow the set without bound;
// over-cap ids are still acked (at-least-once is preserved) but not
// tracked for dedup, so a redelivery may enqueue twice.
const maxQoS2Recv = 1024

// receiveQoS2 records one inbound QoS 2 sample and answers PUBREC.
//
// An unseen id is stored, acked, then enqueued once through the same
// pushPublish path that counts loss. A redelivered id resends PUBREC
// without a second enqueue. Inbound PUBREL later releases the id.
func (c *netConn) receiveQoS2(packet PublishPacket) {
	c.mu.Lock()

	_, seen := c.qos2recv[packet.PacketID]
	if seen {
		c.mu.Unlock()
		c.sendPubRec(packet.PacketID)

		return
	}

	if len(c.qos2recv) < maxQoS2Recv {
		c.qos2recv[packet.PacketID] = struct{}{}
	}
	c.mu.Unlock()

	c.sendPubRec(packet.PacketID)
	c.pushPublish(packet)
}

// dispatchPubRel answers one inbound PUBREL with PUBCOMP.
//
// Framing is validated first: a malformed PUBREL is dropped without
// answering, since PUBCOMP to garbage would confirm nothing. A
// well-formed PUBREL always gets PUBCOMP, whatever its reason code,
// which is informational on this path; the sender side must converge.
// A stored id is released; an unknown id still gets PUBCOMP so a lost
// PUBCOMP converges without a second enqueue. PUBREL never enqueues.
func (c *netConn) dispatchPubRel(packet []byte) {
	_, err := decodeAckBody(packet)
	if err != nil {
		c.noteMalformedDrop("pubrel", err)
		return
	}

	id, err := decodeAckID(packet, packetPubRel)
	if err != nil {
		c.noteMalformedDrop("pubrel", err)
		return
	}

	c.mu.Lock()
	delete(c.qos2recv, id)
	c.mu.Unlock()

	c.sendPubComp(id)
}

// dispatchAck completes one PUBACK, SUBACK, PUBREC, or PUBCOMP waiter.
func (c *netConn) dispatchAck(packet []byte) {
	id, err := decodeAckID(packet, packet[0]>>4)
	if err != nil {
		c.noteMalformedDrop("ack", err)
		return
	}

	result := checkAckResult(c.version, packet)

	switch packet[0] >> 4 {
	case packetPubAck:
		c.ackPublish(id, result)
	case packetPubComp:
		c.ackPubComp(id, result)
	case packetPubRec:
		c.handlePubRec(id, result)
	case packetSubAck:
		// Record the granted QoS before completing the waiter so
		// the waiting subscribe stores the grant, not the request.
		c.recordSubAckGrant(id, result, packet)
		c.completeWaiter(id, result)
	default:
		c.completeWaiter(id, result)
	}
}

// recordSubAckGrant stores the first granted code of one accepted
// SUBACK for its waiting subscribe.
//
// Concord only ever sends single-filter subscribes, so the first
// code is the grant. A refused or malformed SUBACK records nothing:
// its waiter fails from the validation result instead.
func (c *netConn) recordSubAckGrant(id uint16, result error, packet []byte) {
	if result != nil {
		return
	}

	grants, err := subAckGrantedCodes(c.version, packet)
	if err != nil || len(grants) == 0 {
		return
	}

	c.recordSubGrant(id, grants[0])
}

// handleDisconnect acts on one broker sent DISCONNECT.
//
// A v5 reason at or above 0x80 is fatal: the broker is ending the
// session on purpose (not authorized, session taken over, server
// shutting down), so the client closes the network connection, fails
// every waiter and receiver with the reason, and never reconnects.
// Any lower reason, and every 3.1.1 DISCONNECT (which carries no
// reason), keeps the socket-drop behavior: redial and resume. A
// malformed DISCONNECT is dropped and counted without touching the
// session, matching the other malformed inbound paths.
func (c *netConn) handleDisconnect(ctx context.Context, packet []byte) {
	if c.snapshotClosed() {
		return
	}

	reason, err := decodeDisconnectReason(c.version, packet)
	if err != nil {
		c.noteMalformedDrop("disconnect", err)

		return
	}

	if c.version == Version5 && reason >= 0x80 {
		c.markFatal(fmt.Errorf("mqtt: broker disconnect reason %#02x: %w", reason, errBrokerDisconnect))

		return
	}

	c.broadcast()
	c.reconnect(ctx)
}

// markFatal terminates the session on a fatal broker DISCONNECT.
//
// It records the terminal error for receivers and writers, fails
// every blocked waiter, wakes resume- and slot-gated writers and
// the ping loop so they recheck the fatal flag, then closes the
// socket: the broker sees
// the client hang up, and the read loop exits on the fatal check
// instead of redialing. Only the first fatal error sticks; the
// session is already terminal after that.
func (c *netConn) markFatal(err error) {
	c.mu.Lock()
	if c.fatalErr == nil {
		c.fatalErr = err
		c.readErr = err
	}
	c.failWaitersLocked(c.fatalErr)
	// Wake a ping loop parked on the keepalive broadcast (the
	// disabled-keepalive park selects only on that channel and
	// pingStop): it rechecks the fatal flag at the loop top and
	// exits instead of parking until Close.
	c.signalKeepAliveLocked()
	c.mu.Unlock()

	c.setResuming(false)
	c.broadcast()

	raw := c.currentConn()
	if raw == nil {
		return
	}

	cerr := raw.Close()
	if cerr != nil {
		log.Printf("mqtt: close socket after broker disconnect: %v", cerr)
	}
}

// ackPublish completes one PUBACK waiter and clears its inflight sample.
//
// Only a tracked QoS 1 sample is completed: a PUBACK for any other id
// (a subscribe waiter, a QoS 2 sample, or a stale id) is ignored
// instead of completing the wrong waiter, matching the spec's
// consume-without-effect branch. A refused publish fails the waiter
// instead of resending, since it would fail the same way on resend.
func (c *netConn) ackPublish(id uint16, result error) {
	c.mu.Lock()
	sample, ok := c.inflight[id]

	if !ok || sample.qos != 1 {
		c.mu.Unlock()

		return
	}

	delete(c.inflight, id)
	c.signalInflightLocked()
	c.mu.Unlock()

	c.completeWaiter(id, result)
	// The freed slot may release a replay deferred by a shrunken
	// ReceiveMaximum (see flushDeferredReplays).
	c.flushDeferredReplays()
}

// ackPubComp completes one QoS 2 sample on its PUBCOMP.
//
// A PUBCOMP for an id that is not awaiting PUBCOMP is bogus or
// duplicated past completion and is ignored instead of completing
// a stale waiter, matching the spec's consume-without-effect branch.
func (c *netConn) ackPubComp(id uint16, result error) {
	c.mu.Lock()
	sample, ok := c.inflight[id]

	if !ok || sample.qos != 2 || sample.phase != phasePubRelSent {
		c.mu.Unlock()

		return
	}

	delete(c.inflight, id)
	c.signalInflightLocked()
	c.mu.Unlock()

	c.completeWaiter(id, result)
	c.flushDeferredReplays()
}

// handlePubRec advances one QoS 2 sample past its PUBREC.
//
// On success it sends PUBREL best effort, marks the phase, and frees
// the stored payload plus props while keeping the topic and id for
// resume replay; the waiter stays until PUBCOMP. On a refused reason
// it clears the entry and fails the waiter like a refused PUBACK.
// PUBREC for an unknown or QoS 1 id is ignored.
func (c *netConn) handlePubRec(id uint16, result error) {
	c.mu.Lock()
	sample, ok := c.inflight[id]

	if !ok || sample.qos != 2 {
		c.mu.Unlock()

		return
	}

	if result != nil {
		delete(c.inflight, id)
		c.signalInflightLocked()
		c.mu.Unlock()
		c.completeWaiter(id, result)
		c.flushDeferredReplays()

		return
	}

	sample.phase = phasePubRelSent
	sample.payload = nil
	sample.props = Properties{}
	c.inflight[id] = sample
	c.mu.Unlock()

	c.sendPubRel(id)
}

// pingLoop sends keepalive probes and watches for half-open links.
//
// A silent link trips the watchdog: with no inbound packet for half
// again the keepalive interval, the socket is closed so the read loop
// redials instead of stalling forever on a dead peer. A failed ping
// write never ends the loop; the watchdog or the read loop owns
// recovery so a transient write error cannot permanently disable
// keepalive after a successful redial.
//
// A CONNACK ServerKeepAlive of zero disables keepalive for the
// session: the loop then parks on the keepalive-change broadcast
// (re-armed by the next handshake apply) instead of probing or
// watching, until a redial CONNACK re-enables an interval or Close
// stops the loop.
func (c *netConn) pingLoop() {
	for {
		if c.fatalError() != nil {
			return
		}

		wait := c.waitPingInterval()
		if wait == pingWaitStop {
			return
		}

		if wait == pingWaitRearm {
			continue
		}

		if c.fatalError() != nil {
			return
		}

		_, disabled := c.effectiveKeepAlive()
		if disabled {
			continue
		}

		if c.watchdogFired() {
			continue
		}

		err := c.writePacketLocked(EncodePingReq(), "ping")
		if err != nil {
			log.Printf("mqtt: ping write: %v", err)
		}
	}
}

// pingWait reports how one ping-loop park ended.
type pingWait int

const (
	// pingWaitDue means the half-interval timer fired: probe now.
	pingWaitDue pingWait = iota
	// pingWaitRearm means the effective keepalive changed: loop
	// back and re-park on the new cadence (or the disabled park)
	// instead of probing early. A CONNACK rewrite landing mid-
	// resume must not turn into an immediate PINGREQ on the fresh
	// socket ahead of the resume replay and flush writes.
	pingWaitRearm
	// pingWaitStop means Close stopped the loop.
	pingWaitStop
)

// signalPingParked records one ping-loop park entry for tests.
//
// The send is non-blocking on a buffered-one channel: if a signal
// is already pending, or the channel is nil (hand-built connections
// that never install it), signalling is a no-op and never stalls
// the ping loop.
func (c *netConn) signalPingParked() {
	select {
	case c.pingParkedCh <- struct{}{}:
	default:
	}
}

// waitPingInterval parks the ping loop until the next probe is due,
// the effective keepalive changes, or the loop is stopped.
//
// Disabled keepalive parks on the keepalive-change broadcast
// instead of a timer; enabled keepalive races the half-interval
// timer against the same broadcast so a CONNACK rewrite re-paces
// the loop promptly (by re-arming, never by probing early).
func (c *netConn) waitPingInterval() pingWait {
	// Snapshot the effective keepalive and the broadcast channel
	// under one mu hold (keepAliveSnapshot): separate reads let a
	// disabled-to-enabled CONNACK rewrite land between them, so
	// this park would select on the fresh channel and miss the
	// enable until the next handshake.
	keepAlive, disabled, changed := c.keepAliveSnapshot()

	// Signal after the snapshot but before either park select:
	// a test that wakes on this signal and then rewrites the
	// keepalive (or latches fatal) closes the already-snapshotted
	// changed channel, so the park below still observes the wake
	// instead of missing it on a fresh channel.
	c.signalPingParked()

	if disabled {
		select {
		case <-c.pingStop:
			return pingWaitStop
		case <-changed:
			return pingWaitRearm
		}
	}

	timer := time.NewTimer(pingIntervalFor(keepAlive, disabled))

	select {
	case <-c.pingStop:
		timer.Stop()

		return pingWaitStop
	case <-changed:
		timer.Stop()

		return pingWaitRearm
	case <-timer.C:
		return pingWaitDue
	}
}

// pingInterval returns half the live keepalive, or zero when a
// CONNACK ServerKeepAlive disabled keepalive for the session.
//
// The value is re-read every round because a CONNACK ServerKeepAlive
// replaces the client interval for the session, and the watchdog
// check rides this cadence: a frozen client interval would leave a
// server-shortened watchdog unchecked until the client interval
// elapsed. The zero-to-default fallback for hand-built connections
// lives in effectiveKeepAlive and applies only to the
// client-proposed value, never to a present server zero.
func (c *netConn) pingInterval() time.Duration {
	keepAlive, disabled := c.effectiveKeepAlive()

	return pingIntervalFor(keepAlive, disabled)
}

// pingIntervalFor converts one effective keepalive snapshot to the
// ping cadence: half the server-shortened interval, or zero when
// keepalive is disabled for the session.
func pingIntervalFor(keepAlive uint16, disabled bool) time.Duration {
	if disabled {
		return 0
	}

	interval := time.Duration(keepAlive) * time.Second / 2
	if interval <= 0 {
		interval = time.Second / 2
	}

	return interval
}

// watchdogFired closes a silent socket and reports whether it did.
//
// A session whose CONNACK ServerKeepAlive disabled keepalive never
// trips the watchdog: silence is the broker's explicit choice then,
// and only a real socket failure (read loop) recovers the session.
func (c *netConn) watchdogFired() bool {
	if c.fatalError() != nil {
		return false
	}

	keepAlive, disabled := c.effectiveKeepAlive()
	if disabled {
		return false
	}

	threshold := time.Duration(keepAlive) * 3 * time.Second / 2
	if threshold <= 0 {
		return false
	}

	if time.Since(time.Unix(0, c.lastRecv.Load())) < threshold {
		return false
	}

	failed := c.currentConn()
	if c.snapshotClosed() || c.currentConn() != failed || failed == nil {
		return false
	}

	log.Printf("mqtt: watchdog closed silent connection")

	err := failed.Close()
	if err != nil {
		log.Printf("mqtt: watchdog close: %v", err)
	}

	return true
}
