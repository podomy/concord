// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// scriptConnectWire records the CONNECT, accepts the session, then
// reports client publishes until DISCONNECT.
func scriptConnectWire(bc *brokerConn, connects chan<- connectInfo, pubs chan<- publishInfo) error {
	info, err := bc.readConnect(mqtt.Version5)
	if err != nil {
		return err
	}

	connects <- info

	if err := bc.writePacket(connAck(mqtt.Version5, 0x00, nil)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// TestConnectWireFields pins the CONNECT head the client puts on
// the wire: protocol name and level, CleanStart set, the configured
// keepalive, and the configured client identifier.
//
// Spec: MQTT-5 §3.1.2 (CONNECT variable header: Clean Start flag,
// Keep Alive field), §3.1.3.1 (Client Identifier).
func TestConnectWireFields(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	connects := make(chan connectInfo, 1)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptConnectWire(bc, connects, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-connect",
		KeepAliveSecs: 7,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	info := awaitConnect(t, ctx, connects, "connect")

	if info.proto != "MQTT" || info.level != 0x05 {
		t.Fatalf("protocol = %q level %#02x, want MQTT 0x05", info.proto, info.level)
	}

	if !info.cleanStart {
		t.Fatalf("clean start bit clear, want set (flags %#02x)", info.flags)
	}

	if info.keepAlive != 7 {
		t.Fatalf("keepalive = %d, want 7 from config", info.keepAlive)
	}

	if info.clientID != "conf-connect" {
		t.Fatalf("client id = %q, want conf-connect", info.clientID)
	}

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("x"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "connect script")
}

// scriptServerKeepAlive runs the silent first session (Server
// KeepAlive=1, no PINGRESP ever) and then the watchdog redial.
func scriptServerKeepAlive(rb *broker, connects chan<- connectInfo, pubs chan<- publishInfo) error {
	// Session one: answer the handshake with ServerKeepAlive=1,
	// then stay silent (PINGREQ goes unanswered) until the client
	// watchdog hangs up.
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	info, err := handshake(first, mqtt.Version5, propTwo(0x13, 1))
	if err != nil {
		return err
	}

	connects <- info
	first.discardUntilEnd()

	// Session two: the watchdog redial. Record its CONNECT and
	// hold the session until the test closes the client.
	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	info, err = handshake(second, mqtt.Version5, nil)
	if err != nil {
		return err
	}

	connects <- info

	return servePublishLoop(second, mqtt.Version5, pubs)
}

// TestServerKeepAliveOverridesWatchdog pins CONNACK ServerKeepAlive:
// the server value replaces the client keepalive for the watchdog
// and ping cadence, so a silent broker trips a reconnect on the
// server interval even when the client proposed a huge one. The
// reconnect CONNECT still proposes the client's own keepalive.
//
// Spec: MQTT-5 §3.2.2.3 (CONNACK properties, ServerKeepAlive).
func TestServerKeepAliveOverridesWatchdog(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	connects := make(chan connectInfo, 4)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptServerKeepAlive(rb, connects, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-ska",
		KeepAliveSecs: 3600,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	first := awaitConnect(t, ctx, connects, "first connect")

	if first.keepAlive != 3600 {
		t.Fatalf("first keepalive = %d, want 3600 from config", first.keepAlive)
	}

	// The 1.5s watchdog (1s server keepalive) must redial long
	// before any 3600s client interval could fire; the await uses
	// the 20s test budget, so reaching here at all proves the
	// override took effect.
	second := awaitConnect(t, ctx, connects, "watchdog reconnect connect")

	if second.keepAlive != 3600 {
		t.Fatalf("reconnect keepalive = %d, want client's own 3600 proposed again", second.keepAlive)
	}

	if second.clientID != "conf-ska" {
		t.Fatalf("reconnect client id = %q, want conf-ska", second.clientID)
	}

	// The reconnect counter moves only after the resume swap, and
	// a publish round trip after it proves the live socket before
	// Close races the still-resuming session.
	waitReconnects(t, ctx, conn)

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("back"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish after watchdog reconnect: %v", err)
	}

	awaitPublish(t, ctx, pubs, "publish after watchdog reconnect")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "server keepalive script")
}

// scriptServerKeepAliveZero handshakes with ServerKeepAlive=0 and
// then serves publishes while staying silent on keepalives.
func scriptServerKeepAliveZero(bc *brokerConn, pubs chan<- publishInfo) error {
	if _, err := handshake(bc, mqtt.Version5, propTwo(0x13, 0)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// TestServerKeepAliveZeroDisablesWatchdog pins a present CONNACK
// ServerKeepAlive of zero: the server override disables keepalive
// for the session, so a silent broker neither receives pings that
// matter nor falls to the client's 1s watchdog, and the session
// stays up for a later publish on the same socket.
//
// Spec: MQTT-5 section 3.2.2.3 (ServerKeepAlive: zero disables the
// keepalive mechanism for the session).
func TestServerKeepAliveZeroDisablesWatchdog(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptServerKeepAliveZero(bc, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-ska0",
		KeepAliveSecs: 1,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	// At the client-proposed 1s keepalive the watchdog would fire
	// at 1.5s and redial; past 2.5s with no redial the present-zero
	// server override is what kept the session alive.
	if !rb.noReconnectWithin(2500 * time.Millisecond) {
		t.Fatalf("client redialed under ServerKeepAlive=0, want keepalive disabled")
	}

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("still-here"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish after silent window: %v", err)
	}

	seen := awaitPublish(t, ctx, pubs, "publish after silent window")

	if string(seen.payload) != "still-here" {
		t.Fatalf("publish payload = %q, want still-here", seen.payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "server keepalive zero script")
}

// scriptReceiveMaximum reports the first publish, holds its PUBACK
// behind the gate, then reports and acks the second publish.
func scriptReceiveMaximum(bc *brokerConn, pubs chan<- publishInfo, gate <-chan struct{}) error {
	if _, err := handshake(bc, mqtt.Version5, propTwo(0x21, 1)); err != nil {
		return err
	}

	// First publish: report it, then hold its PUBACK behind the
	// gate so the inflight slot stays occupied.
	first, err := bc.readPublish()
	if err != nil {
		return err
	}

	pubs <- first
	<-gate

	if err := bc.writePacket(pubAckPacket(first.packetID)); err != nil {
		return err
	}

	// Second publish: only now may it appear.
	second, err := bc.readPublish()
	if err != nil {
		return err
	}

	pubs <- second

	if err := bc.writePacket(pubAckPacket(second.packetID)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestReceiveMaximumCapsInflight pins CONNACK ReceiveMaximum: with a
// grant of one, a second QoS 1 publish must not reach the wire until
// the first PUBACK frees the slot.
//
// Spec: MQTT-5 §3.2.2.3 (CONNACK properties, ReceiveMaximum): the
// client MUST NOT send more unacked QoS 1 or QoS 2 publishes than
// the granted count.
func TestReceiveMaximumCapsInflight(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)
	gate := make(chan struct{})

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptReceiveMaximum(bc, pubs, gate)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-recvmax", QoS: 1})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	firstErr := make(chan error, 1)
	secondErr := make(chan error, 1)

	go func() {
		firstErr <- conn.Publish(ctx, "conf/rt/a", 1, false, []byte("one"), mqtt.Properties{})
	}()

	first := awaitPublish(t, ctx, pubs, "first publish")

	if string(first.payload) != "one" || first.packetID == 0 {
		t.Fatalf("first publish = %+v, want payload one with an id", first)
	}

	go func() {
		secondErr <- conn.Publish(ctx, "conf/rt/a", 1, false, []byte("two"), mqtt.Properties{})
	}()

	// The slot is still held: no second publish may arrive.
	select {
	case seen := <-pubs:
		t.Fatalf("second publish payload %q arrived before first PUBACK, ReceiveMaximum=1 violated", seen.payload)
	case <-time.After(400 * time.Millisecond):
	}

	close(gate)

	second := awaitPublish(t, ctx, pubs, "second publish after PUBACK")

	if string(second.payload) != "two" {
		t.Fatalf("second publish payload = %q, want two", second.payload)
	}

	for name, ch := range map[string]chan error{"first": firstErr, "second": secondErr} {
		select {
		case perr := <-ch:
			if perr != nil {
				t.Fatalf("%s publish: %v", name, perr)
			}
		case <-ctx.Done():
			t.Fatalf("%s publish never returned", name)
		}
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "receive maximum script")
}

// scriptReplayCapShrink runs the two-session replay script: two
// QoS 1 publishes go unacked on session one, the socket drops, and
// the redial CONNACK shrinks ReceiveMaximum to one. Session two
// reports the first replay, waits for the test gate, acks it, then
// reports and acks the flushed second replay.
func scriptReplayCapShrink(rb *broker, firstPubs, replayPubs chan<- publishInfo, gate <-chan struct{}) error {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(first, mqtt.Version5, nil); err != nil {
		return err
	}

	for range 2 {
		pub, err := first.readPublish()
		if err != nil {
			return err
		}

		firstPubs <- pub
	}

	if err := first.conn.Close(); err != nil {
		return fmt.Errorf("session conformance broker close first session: %w", err)
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(second, mqtt.Version5, propTwo(0x21, 1)); err != nil {
		return err
	}

	replay, err := second.readPublish()
	if err != nil {
		return err
	}

	replayPubs <- replay

	<-gate

	if err := second.writePacket(pubAckPacket(replay.packetID)); err != nil {
		return err
	}

	flushed, err := second.readPublishAfterPings()
	if err != nil {
		return err
	}

	replayPubs <- flushed

	if err := second.writePacket(pubAckPacket(flushed.packetID)); err != nil {
		return err
	}

	second.discardUntilEnd()

	return nil
}

// awaitFirstSessionPayloads collects the two fresh first-session
// publishes (both must arrive without DUP) into a payload set.
func awaitFirstSessionPayloads(t *testing.T, ctx context.Context, ch <-chan publishInfo) map[string]bool {
	t.Helper()

	payloads := map[string]bool{}

	for range 2 {
		pub := awaitPublish(t, ctx, ch, "first session publish")

		if pub.dup {
			t.Fatalf("first session publish %q carried DUP, want fresh", pub.payload)
		}

		payloads[string(pub.payload)] = true
	}

	return payloads
}

// expectPublishErrs fails unless count publish results arrive and
// every one is nil.
func expectPublishErrs(t *testing.T, ctx context.Context, ch <-chan error, count int) {
	t.Helper()

	for range count {
		select {
		case perr := <-ch:
			if perr != nil {
				t.Fatalf("publish across replay-cap shrink: %v", perr)
			}
		case <-ctx.Done():
			t.Fatalf("publish never returned: %v", ctx.Err())
		}
	}
}

// TestReplayRespectsShrunkenReceiveMaximum pins resume replay
// under a shrunk ReceiveMaximum: with two unacked QoS 1 samples
// retained and a redial grant of one, exactly one replay reaches
// the wire; the second stays inflight (not dropped) until the
// first replay's PUBACK frees the slot, then flushes on the same
// socket and both original publishes complete.
//
// Spec: MQTT-5 section 3.2.2.3 (ReceiveMaximum): the client MUST
// NOT send more unacked QoS 1 or QoS 2 publishes than the granted
// count, on replays exactly as on fresh publishes.
func TestReplayRespectsShrunkenReceiveMaximum(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	firstPubs := make(chan publishInfo, 4)
	replayPubs := make(chan publishInfo, 4)
	gate := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- scriptReplayCapShrink(rb, firstPubs, replayPubs, gate)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-replaycap", QoS: 1})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	pubErrs := make(chan error, 2)

	for _, payload := range []string{"one", "two"} {
		go func(payload string) {
			pubErrs <- conn.Publish(ctx, "conf/rt/a", 1, false, []byte(payload), mqtt.Properties{})
		}(payload)
	}

	firstPayloads := awaitFirstSessionPayloads(t, ctx, firstPubs)

	if !firstPayloads["one"] || !firstPayloads["two"] {
		t.Fatalf("first session payloads = %v, want one and two", firstPayloads)
	}

	replay := awaitPublish(t, ctx, replayPubs, "first replay after shrink")

	if !replay.dup {
		t.Fatalf("replay payload %q without DUP, want retransmission flag", replay.payload)
	}

	// The cap is one: the second retained sample must not replay
	// until the first replay is acked.
	select {
	case extra := <-replayPubs:
		t.Fatalf("second replay payload %q arrived before first PUBACK, ReceiveMaximum=1 violated", extra.payload)
	case <-time.After(400 * time.Millisecond):
	}

	close(gate)

	flushed := awaitPublish(t, ctx, replayPubs, "flushed replay after PUBACK")

	if !flushed.dup {
		t.Fatalf("flushed replay payload %q without DUP, want retransmission flag", flushed.payload)
	}

	replayPayloads := map[string]bool{
		string(replay.payload):  true,
		string(flushed.payload): true,
	}

	if !replayPayloads["one"] || !replayPayloads["two"] {
		t.Fatalf("replay payloads = %v, want one and two (deferred entry kept, not dropped)", replayPayloads)
	}

	expectPublishErrs(t, ctx, pubErrs, 2)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "replay cap shrink script")
}

// scriptMaxPacketSize handshakes with a 64 byte MaximumPacketSize,
// then reports client publishes (acking QoS 1 ones).
func scriptMaxPacketSize(bc *brokerConn, pubs chan<- publishInfo) error {
	if _, err := handshake(bc, mqtt.Version5, propFour(0x27, 64)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// expectOversizeRefused fails unless one publish is refused locally
// for exceeding the broker MaximumPacketSize.
func expectOversizeRefused(t *testing.T, ctx context.Context, conn mqtt.Conn, qos byte, payload []byte) {
	t.Helper()

	err := conn.Publish(ctx, "conf/rt/a", qos, false, payload, mqtt.Properties{})
	if err == nil || !strings.Contains(err.Error(), "broker maximum") {
		t.Fatalf("oversize qos%d publish err = %v, want broker maximum refusal", qos, err)
	}
}

// TestMaximumPacketSizeRejectsOversize pins CONNACK
// MaximumPacketSize: an outbound publish whose encoded packet
// exceeds the broker limit fails at publish time before any bytes
// reach the wire, on the QoS 0, QoS 1, and QoS 2 paths, while a
// small publish still flows.
//
// Spec: MQTT-5 §3.2.2.3 (CONNACK properties, MaximumPacketSize):
// the client MUST NOT send a packet larger than the limit.
func TestMaximumPacketSizeRejectsOversize(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptMaxPacketSize(bc, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-maxpkt", QoS: 1})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	big := make([]byte, 100)
	expectOversizeRefused(t, ctx, conn, 0, big)
	expectOversizeRefused(t, ctx, conn, 1, big)
	expectOversizeRefused(t, ctx, conn, 2, big)

	select {
	case seen := <-pubs:
		t.Fatalf("oversize publish payload %d bytes reached the wire", len(seen.payload))
	case <-time.After(250 * time.Millisecond):
	}

	if err := conn.Publish(ctx, "conf/rt/a", 1, false, []byte("ok"), mqtt.Properties{}); err != nil {
		t.Fatalf("small publish: %v", err)
	}

	seen := awaitPublish(t, ctx, pubs, "small publish")

	if string(seen.payload) != "ok" {
		t.Fatalf("small publish payload = %q, want ok", seen.payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "maximum packet size script")
}

// TestSubscribeOversizeRefusedLocally pins MaximumPacketSize on
// the SUBSCRIBE path: a filter encoding a SUBSCRIBE above the
// broker limit fails at subscribe time with the broker maximum
// refusal instead of putting oversize bytes on the wire or storing
// the filter.
func TestSubscribeOversizeRefusedLocally(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptMaxPacketSize(bc, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-submax", QoS: 1})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	longFilter := "conf/rt/" + strings.Repeat("a", 80)

	err = conn.Subscribe(ctx, longFilter, 0)
	if err == nil || !strings.Contains(err.Error(), "broker maximum") {
		t.Fatalf("oversize subscribe err = %v, want broker maximum refusal", err)
	}

	if err := conn.Publish(ctx, "conf/rt/a", 1, false, []byte("ok"), mqtt.Properties{}); err != nil {
		t.Fatalf("small publish after refused subscribe: %v", err)
	}

	seen := awaitPublish(t, ctx, pubs, "small publish after refused subscribe")

	if string(seen.payload) != "ok" {
		t.Fatalf("small publish payload = %q, want ok", seen.payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "subscribe oversize script")
}

// scriptOversizeInbound handshakes, sends one publish frame
// header whose remaining length (268435455) exceeds concord's
// local 40 MiB inbound cap, then serves the reconnected session.
func scriptOversizeInbound(rb *broker, pubs chan<- publishInfo) error {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(first, mqtt.Version5, nil); err != nil {
		return err
	}

	// PUBLISH type with the maximum 4-byte remaining length and
	// no body: the client must reject on the header alone.
	header := []byte{typePublish << 4, 0xFF, 0xFF, 0xFF, 0x7F}

	if err := first.writePacket(header); err != nil {
		return err
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(second, mqtt.Version5, nil); err != nil {
		return err
	}

	return servePublishLoop(second, mqtt.Version5, pubs)
}

// TestInboundOversizeFrameDropsAndReconnects pins concord's local
// inbound packet cap: a broker frame header announcing more than
// 40 MiB fails the read, the socket drops, and the client
// redials and serves publishes on the fresh session.
//
// Spec: MQTT-5 §3.2.2.3 (CONNACK MaximumPacketSize) caps only
// what the client sends to the broker. The inbound bound is
// what the client advertises in CONNECT (§3.1.2.11); concord
// advertises none, meaning no negotiated limit, so the 40 MiB
// cap in readPacket is concord's own local limit [PIN local
// cap]: exceeding it is a read failure (drop plus reconnect),
// not a negotiated refusal.
func TestInboundOversizeFrameDropsAndReconnects(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptOversizeInbound(rb, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-inbound-cap"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	waitReconnects(t, ctx, conn)

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("back"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish after oversize reconnect: %v", err)
	}

	seen := awaitPublish(t, ctx, pubs, "publish after oversize reconnect")

	if string(seen.payload) != "back" {
		t.Fatalf("publish payload = %q, want back", seen.payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "oversize inbound script")
}

// scriptTopicAliasMaximum handshakes with TopicAliasMaximum and
// MaximumQoS properties, then reports client publishes.
func scriptTopicAliasMaximum(bc *brokerConn, pubs chan<- publishInfo) error {
	props := append(propTwo(0x22, 10), propByte(0x24, 1)...)

	if _, err := handshake(bc, mqtt.Version5, props); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// TestTopicAliasMaximumIgnored pins CONNACK TopicAliasMaximum as
// record-only: the client sends full topic names with an empty
// property section and no topic alias, whatever the grant.
//
// Spec: MQTT-5 §3.2.2.3 (CONNACK properties, TopicAliasMaximum);
// aliases are optional sender-side state [PIN ignore].
func TestTopicAliasMaximumIgnored(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptTopicAliasMaximum(bc, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-alias"})
	if err != nil {
		t.Fatalf("dial with topic alias maximum: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Publish(ctx, "conf/rt/full-name", 0, false, []byte("v"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	seen := awaitPublish(t, ctx, pubs, "full topic publish")

	if seen.topic != "conf/rt/full-name" {
		t.Fatalf("publish topic = %q, want the full topic name", seen.topic)
	}

	if len(seen.propsRaw) != 0 {
		t.Fatalf("publish properties = % x, want empty (no topic alias sent)", seen.propsRaw)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "topic alias script")
}

// scriptSessionExpiryConnAck handshakes with a CONNACK carrying
// Session Expiry Interval 3600, then reports client publishes.
func scriptSessionExpiryConnAck(bc *brokerConn, pubs chan<- publishInfo) error {
	if _, err := handshake(bc, mqtt.Version5, propFour(0x11, 3600)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// TestSessionExpiryConnAckIgnored pins CONNACK Session Expiry
// Interval as accepted and ignored: the client proposes no session
// expiry in CONNECT (its property section is empty), the server
// reports the expiry it applied in CONNACK, and Dial succeeds with
// the server value recorded nowhere.
//
// Spec: MQTT-5 §3.2.2.3.2 (Session Expiry Interval in CONNACK: the
// server informs the client of the session expiry it applied) and
// Table 2-4 (Session Expiry Interval usage includes CONNACK as well
// as CONNECT) [PIN accepted, value ignored].
func TestSessionExpiryConnAckIgnored(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptSessionExpiryConnAck(bc, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-session-expiry"})
	if err != nil {
		t.Fatalf("dial with session expiry connack: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "session expiry script")
}

// malformedConnAckCases lists the malformed CONNACK shapes the
// handshake must refuse.
func malformedConnAckCases() []struct {
	name string
	raw  []byte
} {
	return []struct {
		name string
		raw  []byte
	}{
		{name: "truncated receive maximum", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x02, 0x21, 0x00})},
		{name: "zero receive maximum", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x03, 0x21, 0x00, 0x00})},
		{name: "zero maximum packet size", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x05, 0x27, 0x00, 0x00, 0x00, 0x00})},
		{name: "duplicate receive maximum", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x06, 0x21, 0x00, 0x01, 0x21, 0x00, 0x01})},
		{name: "duplicate maximum qos", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x04, 0x24, 0x01, 0x24, 0x01})},
		{name: "unknown property", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x02, 0x7F, 0x00})},
		{name: "wrong packet subscription id property", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x02, 0x0B, 0x01})},
		{name: "wrong packet topic alias property", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x03, 0x23, 0x00, 0x01})},
		{name: "wrong packet message expiry property", raw: packet(typeConnAck, 0, []byte{0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x3C})},
		{name: "property length overrun", raw: []byte{typeConnAck << 4, 0x03, 0x00, 0x00, 0x05}},
	}
}

// scriptMalformedConnAck reads CONNECT, writes the raw malformed
// CONNACK, and holds the socket until the client hangs up.
func scriptMalformedConnAck(bc *brokerConn, raw []byte) error {
	if _, err := bc.readConnect(mqtt.Version5); err != nil {
		return err
	}

	if err := bc.writePacket(raw); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestMalformedConnAckPropsFailDial pins that malformed CONNACK
// property sections fail the handshake instead of being skipped:
// truncated values, zero ReceiveMaximum or MaximumPacketSize,
// duplicate session properties, unknown identifiers, properties
// valid only on other packets (Subscription Identifier, Topic
// Alias, Message Expiry), and a property length overrun each
// refuse the session.
//
// Spec: MQTT-5 §2.2.2 (property rules) and §3.2.2.3 (CONNACK
// properties: ReceiveMaximum and MaximumPacketSize MUST NOT be
// zero); malformed packets are protocol errors (§4.13).
func TestMalformedConnAckPropsFailDial(t *testing.T) {
	t.Parallel()

	for _, tc := range malformedConnAckCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rb := newBroker(t, mqtt.Version5)
			serveScript(rb, func(bc *brokerConn) error {
				return scriptMalformedConnAck(bc, tc.raw)
			})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-malformed"})
			if err == nil {
				if cerr := conn.Close(); cerr != nil {
					t.Logf("conn close: %v", cerr)
				}

				t.Fatalf("dial with malformed connack succeeded, want error")
			}
		})
	}
}

// scriptEmptyClientID records the CONNECT, answers with an
// AssignedClientID property, then reports client publishes.
func scriptEmptyClientID(bc *brokerConn, connects chan<- connectInfo, pubs chan<- publishInfo) error {
	info, err := bc.readConnect(mqtt.Version5)
	if err != nil {
		return err
	}

	connects <- info

	props := propString(0x12, "broker-assigned-42")

	if err := bc.writePacket(connAck(mqtt.Version5, 0x00, props)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version5, pubs)
}

// TestEmptyClientIDServerAssigned pins the zero-length client
// identifier flow: the client sends an empty ClientID on the wire,
// the broker assigns one and reports it back in CONNACK
// AssignedClientID, and the handshake succeeds with the assignment
// ignored (the client keeps using the empty form on redials).
//
// Spec: MQTT-5 §3.1.3.1 (Client Identifier: zero length is accepted
// and the server assigns) and §3.2.2.3 (AssignedClientID in
// CONNACK) [PIN sends empty, ignores the assignment].
func TestEmptyClientIDServerAssigned(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	connects := make(chan connectInfo, 1)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptEmptyClientID(bc, connects, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: ""})
	if err != nil {
		t.Fatalf("dial with assigned client id: %v", err)
	}
	defer closeConn(t, conn)

	info := awaitConnect(t, ctx, connects, "connect")

	if info.clientID != "" {
		t.Fatalf("wire client id = %q, want empty (server assigns)", info.clientID)
	}

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("x"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	awaitPublish(t, ctx, pubs, "publish after assignment")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "empty client id script")
}

// closeConn closes one dialed session in test cleanup, logging
// failures instead of masking the test result.
func closeConn(t *testing.T, conn interface{ Close() error }) {
	t.Helper()

	if err := conn.Close(); err != nil {
		t.Logf("conn close: %v", err)
	}
}
