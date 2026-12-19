// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package retained_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestRetainedFlagOnPublish captures the PUBLISH wire bytes from a
// Backend publish under retained true and false configurations.
//
// SPEC: MQTT-5 section 3.3.1.1 (RETAIN flag is bit 0 of the
// PUBLISH fixed header; a retained publish replaces the stored
// message for its topic).
func TestRetainedFlagOnPublish(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		retained bool
		clientID string
	}{
		{name: "retained true", retained: true, clientID: "conf-retained-on"},
		{name: "retained false", retained: false, clientID: "conf-retained-off"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runRetainedFlagCase(t, tc.retained, tc.clientID)
		})
	}
}

// runRetainedFlagCase joins a Backend over a scripted broker,
// publishes one sample, and asserts the retained flag bit.
func runRetainedFlagCase(t *testing.T, retained bool, clientID string) {
	t.Helper()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan pubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureBackendPublish(rb, pubs)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      clientID,
		Version:       mqtt.Version5,
		QoS:           0,
		Retained:      retained,
		KeepAliveSecs: 30,
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := mqtt.NewWithConn(cfg, conn)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	err = backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte("hello"),
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	got := awaitPub(t, ctx, pubs, "backend publish")

	if got.retained != retained {
		t.Fatalf("retained flag = %v, want %v (header %#02x)", got.retained, retained, got.header)
	}

	if got.topic != "concord/0/rt/chatter" {
		t.Fatalf("topic = %q, want concord/0/rt/chatter", got.topic)
	}

	if got.qos != 0 {
		t.Fatalf("qos = %d, want 0", got.qos)
	}

	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "retained flag script")
}

// scriptCaptureBackendPublish answers the four Backend join
// subscribes, captures one QoS 0 publish, and holds the session.
func scriptCaptureBackendPublish(rb *broker, pubs chan<- pubCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc); err != nil {
		return err
	}

	for range 4 {
		frame, ferr := bc.readFrame()
		if ferr != nil {
			return ferr
		}

		got, perr := parseSubscribe(frame)
		if perr != nil {
			return perr
		}

		if err := bc.writeFrame(subAckBytes(got.packetID, 0x00)); err != nil {
			return err
		}
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	got, err := parsePublish(frame)
	if err != nil {
		return err
	}

	pubs <- got

	bc.discardUntilEnd()

	return nil
}

// TestRetainedDeliveryToLateSubscriber sends a retained PUBLISH
// after subscribe and a live PUBLISH after that, pinning both
// retained flag observations at the Conn surface.
//
// SPEC: MQTT-5 section 3.3.1.1: a new subscription triggers
// delivery of the stored message with RETAIN set; a live forward
// on an established subscription carries RETAIN clear.
func TestRetainedDeliveryToLateSubscriber(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	done := make(chan error, 1)

	go func() {
		done <- scriptRetainedThenLive(rb)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-retained-late")

	err := conn.Subscribe(ctx, "concord/0/rt/#", 0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	first, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive retained: %v", err)
	}

	if !first.Retained {
		t.Fatalf("retained delivery Retained = false, want true (header was retained)")
	}

	if first.Topic != "concord/0/rt/chatter" || string(first.Payload) != "stored" {
		t.Fatalf("retained delivery = %q %q, want concord/0/rt/chatter stored", first.Topic, string(first.Payload))
	}

	second, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive live: %v", err)
	}

	if second.Retained {
		t.Fatalf("live delivery Retained = true, want false")
	}

	if string(second.Payload) != "live" {
		t.Fatalf("live payload = %q, want live", string(second.Payload))
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "retained delivery script")
}

// scriptRetainedThenLive grants one subscribe, then sends a
// retained-flagged publish followed by a live publish.
func scriptRetainedThenLive(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc); err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	got, err := parseSubscribe(frame)
	if err != nil {
		return err
	}

	if err := bc.writeFrame(subAckBytes(got.packetID, 0x00)); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes("concord/0/rt/chatter", true, nil, []byte("stored"))); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes("concord/0/rt/chatter", false, nil, []byte("live"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestRetainHandlingAbsent captures a SUBSCRIBE options byte and
// pins Retain Handling 0 (send retained messages on subscribe).
//
// [PIN] concord always uses plain subscriptions (see also
// subscribe.TestSubscribeOptionsByte): the Retain Handling bits are
// 0 as part of the all-zero upper bits. Spec: MQTT-5 section
// 3.8.1 (Subscription Options bits 5-4 are Retain Handling; 0 means
// send retained messages matching the subscription).
func TestRetainHandlingAbsent(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureSubscribe(rb, subs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-retain-handling")

	err := conn.Subscribe(ctx, "concord/0/rt/#", 1)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	got := awaitSub(t, ctx, subs, "subscribe")

	if bits := (got.options >> 4) & 0x03; bits != 0 {
		t.Fatalf("retain handling bits = %d, want 0 (options %#02x)", bits, got.options)
	}

	if got.options != 0x01 {
		t.Fatalf("options = %#02x, want QoS 1 only with upper bits zero", got.options)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "retain handling script")
}

// scriptCaptureSubscribe captures one SUBSCRIBE, grants QoS 1, and
// holds the session until DISCONNECT.
func scriptCaptureSubscribe(rb *broker, subs chan<- subCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc); err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	got, err := parseSubscribe(frame)
	if err != nil {
		return err
	}

	subs <- got

	if err := bc.writeFrame(subAckBytes(got.packetID, 0x01)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// fwdPub is one publish observed or delivered by the forwarding
// broker.
type fwdPub struct {
	topic    string
	payload  []byte
	retained bool
}

// fwdConn is one client connection handled by forwardBroker.
type fwdConn struct {
	conn    net.Conn
	mu      sync.Mutex
	filters []string
}

// writeFrame writes one whole packet under the connection lock.
func (c *fwdConn) writeFrame(frame []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("forward broker write deadline: %w", err)
	}

	total := 0

	for total < len(frame) {
		n, err := c.conn.Write(frame[total:])
		total += n

		if err != nil {
			return fmt.Errorf("forward broker write: %w", err)
		}

		if n == 0 {
			return fmt.Errorf("forward broker write: %w", io.ErrShortWrite)
		}
	}

	return nil
}

// forwardBroker is a minimal multi client MQTT v5 broker with a
// retained store: subscribes register filters and trigger retained
// delivery, publishes are stored when retained and forwarded live
// (RETAIN cleared) to other matching subscribers.
type forwardBroker struct {
	ln net.Listener

	mu        sync.Mutex
	conns     []*fwdConn
	retained  map[string]fwdPub
	propsBy   map[string][]byte
	published chan fwdPub
	delivered chan fwdPub
}

// startForwardBroker starts a forwarding broker on loopback.
func startForwardBroker(t *testing.T) *forwardBroker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &forwardBroker{
		ln:        ln,
		retained:  make(map[string]fwdPub),
		propsBy:   make(map[string][]byte),
		published: make(chan fwdPub, 64),
		delivered: make(chan fwdPub, 64),
	}

	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Logf("forward broker listener close: %v", err)
		}

		b.mu.Lock()
		defer b.mu.Unlock()

		for _, c := range b.conns {
			if err := c.conn.Close(); err != nil {
				t.Logf("forward broker conn close: %v", err)
			}
		}
	})

	go b.acceptLoop()

	return b
}

// addr returns the loopback broker URL for mqtt.Dial.
func (b *forwardBroker) addr() string {
	return "tcp://" + b.ln.Addr().String()
}

// acceptLoop accepts clients and serves each on its own goroutine.
func (b *forwardBroker) acceptLoop() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}

		fc := &fwdConn{conn: conn}

		b.mu.Lock()
		b.conns = append(b.conns, fc)
		b.mu.Unlock()

		go b.serve(fc)
	}
}

// serve runs one client session until disconnect or error.
func (b *forwardBroker) serve(fc *fwdConn) {
	defer b.unregister(fc)

	reader := &bconn{conn: fc.conn}

	if err := handshake(reader); err != nil {
		return
	}

	for {
		frame, err := reader.readFrame()
		if err != nil {
			return
		}

		if !b.dispatch(fc, frame) {
			return
		}
	}
}

// unregister drops one client connection from the broker set.
func (b *forwardBroker) unregister(fc *fwdConn) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, c := range b.conns {
		if c == fc {
			b.conns = append(b.conns[:i], b.conns[i+1:]...)

			break
		}
	}
}

// dispatch handles one client frame; false ends the session.
func (b *forwardBroker) dispatch(fc *fwdConn, frame []byte) bool {
	if len(frame) == 0 {
		return true
	}

	switch frame[0] >> 4 {
	case typeSubscribe:
		return b.onSubscribe(fc, frame)
	case typePublish:
		return b.onPublish(fc, frame)
	case 0xA: // UNSUBSCRIBE
		return b.onUnsubscribe(fc, frame)
	case 0xC: // PINGREQ
		return fc.writeFrame([]byte{0xD0, 0x00}) == nil
	case typeDisconnect:
		return false
	default:
		return true
	}
}

// onSubscribe registers the filter, grants QoS 0, and delivers
// retained messages matching the new subscription with RETAIN set.
func (b *forwardBroker) onSubscribe(fc *fwdConn, frame []byte) bool {
	got, err := parseSubscribe(frame)
	if err != nil {
		return false
	}

	fc.mu.Lock()
	fc.filters = append(fc.filters, got.topicFilter)
	fc.mu.Unlock()

	if err := fc.writeFrame(subAckBytes(got.packetID, 0x00)); err != nil {
		return false
	}

	b.mu.Lock()
	stored := make([]fwdPub, 0, len(b.retained))

	propsOf := make(map[string][]byte, len(b.propsBy))
	maps.Copy(propsOf, b.propsBy)

	for _, msg := range b.retained {
		if topicMatches(got.topicFilter, msg.topic) {
			stored = append(stored, msg)
		}
	}
	b.mu.Unlock()

	for _, msg := range stored {
		frame := publishBytes(msg.topic, true, propsOf[msg.topic], msg.payload)
		if err := fc.writeFrame(frame); err != nil {
			return false
		}

		select {
		case b.delivered <- msg:
		default:
		}
	}

	return true
}

// onPublish stores retained messages, reports the publish, and
// forwards it live (RETAIN cleared) to other matching subscribers.
func (b *forwardBroker) onPublish(fc *fwdConn, frame []byte) bool {
	got, err := parsePublishFull(frame)
	if err != nil {
		return false
	}

	msg := fwdPub{topic: got.topic, payload: got.payload, retained: got.retained}

	select {
	case b.published <- msg:
	default:
	}

	if got.qos == 1 {
		if err := fc.writeFrame(ackBytes(typePubAck, 0, got.packetID)); err != nil {
			return false
		}
	}

	b.storeRetained(got, msg)

	live := publishBytes(got.topic, false, got.propsField, got.payload)

	for _, peer := range b.matchingPeers(fc, got.topic) {
		if err := peer.writeFrame(live); err != nil {
			continue
		}
	}

	return true
}

// storeRetained replaces the retained message for one topic, or
// deletes it for an empty retained payload (spec zero length
// retained publish clears stored state).
func (b *forwardBroker) storeRetained(got parsedPubFull, msg fwdPub) {
	if !got.retained {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if len(got.payload) == 0 {
		delete(b.retained, got.topic)
		delete(b.propsBy, got.topic)

		return
	}

	b.retained[got.topic] = msg
	b.propsBy[got.topic] = got.propsField
}

// matchingPeers returns every other connection subscribed to a
// topic, in broker registration order.
func (b *forwardBroker) matchingPeers(sender *fwdConn, topic string) []*fwdConn {
	b.mu.Lock()
	defer b.mu.Unlock()

	targets := make([]*fwdConn, 0, len(b.conns))

	for _, peer := range b.conns {
		if peer == sender {
			continue
		}

		peer.mu.Lock()

		for _, filter := range peer.filters {
			if topicMatches(filter, topic) {
				targets = append(targets, peer)

				break
			}
		}

		peer.mu.Unlock()
	}

	return targets
}

// onUnsubscribe removes the filter and answers UNSUBACK 0x00.
func (b *forwardBroker) onUnsubscribe(fc *fwdConn, frame []byte) bool {
	body, err := frameBody(frame)
	if err != nil || len(body) < 2 {
		return false
	}

	fc.mu.Lock()
	defer fc.mu.Unlock()

	ue := packetBytes(0xB, 0, []byte{body[0], body[1], 0x00, 0x00})

	return fc.writeFrameLocked(ue) == nil
}

// writeFrameLocked writes without taking the connection lock; the
// caller already holds it (used by the unsubscribe path).
func (c *fwdConn) writeFrameLocked(frame []byte) error {
	total := 0

	for total < len(frame) {
		n, err := c.conn.Write(frame[total:])
		total += n

		if err != nil {
			return fmt.Errorf("forward broker write: %w", err)
		}

		if n == 0 {
			return fmt.Errorf("forward broker write: %w", io.ErrShortWrite)
		}
	}

	return nil
}

// topicMatches reports whether a subscription filter matches a
// topic name, supporting the trailing hash wildcard and single
// level plus wildcards the Backend filters use.
func topicMatches(filter, topic string) bool {
	if filter == topic {
		return true
	}

	filterParts := strings.Split(filter, "/")
	topicParts := strings.Split(topic, "/")

	for i, part := range filterParts {
		if part == "#" {
			return true
		}

		if i >= len(topicParts) {
			return false
		}

		if part != "+" && part != topicParts[i] {
			return false
		}
	}

	return len(filterParts) == len(topicParts)
}

// parsedPubFull is one forwarded publish with its raw v5 property
// section content preserved.
type parsedPubFull struct {
	pubCap

	propsField []byte
}

// parsePublishFull decodes one client PUBLISH keeping the property
// section content bytes for verbatim forwarding.
func parsePublishFull(frame []byte) (parsedPubFull, error) {
	var out parsedPubFull

	got, err := parsePublish(frame)
	if err != nil {
		return out, err
	}

	out.pubCap = got

	body, err := frameBody(frame)
	if err != nil {
		return out, err
	}

	_, rest, terr := takeLPString(body)
	if terr != nil {
		return out, terr
	}

	body = rest

	if got.qos > 0 {
		body = body[2:]
	}

	section, _, serr := takeSection(body)
	if serr != nil {
		return out, serr
	}

	out.propsField = section

	return out, nil
}

// recordJSON is the discovery tombstone shape the test asserts on.
type recordJSON struct {
	Alive      bool   `json:"alive"`
	Generation uint64 `json:"generation"`
}

// dialForwardBackend dials one Backend through the forwarding
// broker and joins discovery.
func dialForwardBackend(t *testing.T, b *forwardBroker, clientID string) *mqtt.Backend {
	t.Helper()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     b.addr(),
		ClientID:      clientID,
		Version:       mqtt.Version5,
		QoS:           0,
		KeepAliveSecs: 30,
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial %s: %v", clientID, err)
	}

	backend, err := mqtt.NewWithConn(cfg, conn)
	if err != nil {
		t.Fatalf("backend %s: %v", clientID, err)
	}

	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Logf("backend %s close: %v", clientID, err)
		}
	})

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: clientID})
	if err != nil {
		t.Fatalf("join %s: %v", clientID, err)
	}

	return backend
}

// waitFor polls cond until it holds or the test context ends.
func waitFor(t *testing.T, ctx context.Context, what string, cond func() bool) {
	t.Helper()

	for !cond() {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s: %v", what, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestDiscoveryRetractTombstone drives two Backends through the
// forwarding broker: announce an endpoint, retract it, and confirm
// the peer cache loses the endpoint while a late joiner receives
// the retained tombstone with alive:false.
//
// [CUSTOM] the alive:false tombstone JSON and generation ordering
// are concord discovery semantics on top of retained publishes
// (MQTT retained mechanics per section 3.3.1.1); the tombstone
// generation must exceed the announce generation.
func TestDiscoveryRetractTombstone(t *testing.T) {
	t.Parallel()

	broker := startForwardBroker(t)
	ctx := testCtx(t)

	announcer := dialForwardBackend(t, broker, "conf-retained-a")
	observer := dialForwardBackend(t, broker, "conf-retained-b")

	err := announcer.AnnounceEndpoint(ctx, "p1", mqtt.KindData, "/chatter", "std_msgs__msg__String", "")
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	waitFor(t, ctx, "observer sees announce", func() bool {
		return observer.HasRemoteEndpoint("/chatter")
	})

	announceRec := awaitRecord(t, ctx, broker.published, true)
	if !announceRec.Alive {
		t.Fatalf("announce record alive = %v, want true", announceRec.Alive)
	}

	err = announcer.RetractEndpoint(ctx, "p1", mqtt.KindData, "/chatter")
	if err != nil {
		t.Fatalf("retract: %v", err)
	}

	waitFor(t, ctx, "observer loses endpoint after retract", func() bool {
		return !observer.HasRemoteEndpoint("/chatter")
	})

	tomb := awaitRecord(t, ctx, broker.published, false)
	if tomb.Alive {
		t.Fatalf("tombstone record alive = true, want false")
	}

	if tomb.Generation <= announceRec.Generation {
		t.Fatalf("tombstone generation %d not after announce %d", tomb.Generation, announceRec.Generation)
	}

	// Late joiner: retained store hands the tombstone (RETAIN set)
	// to the new sdp subscription.
	late := dialForwardBackend(t, broker, "conf-retained-c")

	if late.HasRemoteEndpoint("/chatter") {
		t.Fatalf("late joiner sees retracted endpoint live, want tombstone only")
	}

	delivered := awaitDeliveredTombstone(t, ctx, broker.delivered)
	if !delivered.retained {
		t.Fatalf("retained tombstone delivery flag = false, want true")
	}

	var deliveredRec recordJSON

	err = json.Unmarshal(delivered.payload, &deliveredRec)
	if err != nil {
		t.Fatalf("delivered tombstone json: %v", err)
	}

	if deliveredRec.Alive {
		t.Fatalf("delivered tombstone alive = true, want false")
	}
}

// awaitRecord reads broker-observed publishes until one parses as a
// discovery record with the wanted alive flag.
func awaitRecord(t *testing.T, ctx context.Context, ch <-chan fwdPub, wantAlive bool) recordJSON {
	t.Helper()

	for {
		select {
		case msg := <-ch:
			if !strings.Contains(msg.topic, "/sdp/") {
				continue
			}

			var rec recordJSON

			err := json.Unmarshal(msg.payload, &rec)
			if err != nil {
				continue
			}

			if rec.Alive == wantAlive {
				return rec
			}
		case <-ctx.Done():
			t.Fatalf("broker saw no discovery record alive=%v: %v", wantAlive, ctx.Err())

			return recordJSON{}
		}
	}
}

// awaitDeliveredTombstone reads retained deliveries until the sdp
// tombstone for the chatter endpoint arrives.
func awaitDeliveredTombstone(t *testing.T, ctx context.Context, ch <-chan fwdPub) fwdPub {
	t.Helper()

	for {
		select {
		case msg := <-ch:
			if strings.Contains(msg.topic, "/sdp/p1/rt/chatter") {
				return msg
			}
		case <-ctx.Done():
			t.Fatalf("broker delivered no retained tombstone: %v", ctx.Err())

			return fwdPub{}
		}
	}
}
