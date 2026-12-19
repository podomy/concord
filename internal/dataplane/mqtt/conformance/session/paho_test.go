// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Session-level cases mined from the Eclipse Paho interoperability
// client tests (interoperability/client_test.py for 3.1.1 and
// client_test5.py for v5). Each test cites its Paho source test.
// Where the Paho expectation is server behavior (matching, queueing,
// expiry), only the client-receipt slice is asserted here and the
// broker half is named as excluded in the test comment; intentional
// Concord absences are pinned with [PIN] instead of asserting the
// Paho expectation.

// scriptZeroClientIDV311 records the CONNECT, answers a 3.1.1
// CONNACK, then reports client publishes.
func scriptZeroClientIDV311(bc *brokerConn, connects chan<- connectInfo, pubs chan<- publishInfo) error {
	packet, err := bc.readPacket()
	if err != nil {
		return err
	}

	info, err := parseConnect(mqtt.Version311, packet)
	if err != nil {
		return err
	}

	connects <- info

	if err := bc.writePacket(connAck(mqtt.Version311, nil)); err != nil {
		return err
	}

	return servePublishLoop(bc, mqtt.Version311, pubs)
}

// TestPahoZeroLengthClientIDV311 is the 3.1.1 slice of Paho
// client_test.py test_zero_length_clientid: a zero-length client
// identifier with a clean session connects. Paho also expects the
// broker to reject zero-length with cleanSession=false; that
// rejection is server behavior and unreachable from Concord, which
// always sends CleanStart=1 [PIN concord always clean-starts], so
// the wire assertion pins the empty identifier plus the clean bit
// instead. The v5 analogue is TestEmptyClientIDServerAssigned in
// connack_test.go.
//
// Spec: MQTT 3.1.1 section 3.1.3.1 (zero-length ClientId accepted
// when CleanSession is 1). Paho source: client_test.py
// test_zero_length_clientid.
func TestPahoZeroLengthClientIDV311(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version311)
	connects := make(chan connectInfo, 1)
	pubs := make(chan publishInfo, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptZeroClientIDV311(bc, connects, pubs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: rb.addr(),
		ClientID:  "",
		Version:   mqtt.Version311,
	})
	if err != nil {
		t.Fatalf("dial v311 empty client id: %v", err)
	}
	defer closeConn(t, conn)

	info := awaitConnect(t, ctx, connects, "connect")

	if info.proto != "MQTT" || info.level != 0x04 {
		t.Fatalf("protocol = %q level %#02x, want MQTT 0x04 for 3.1.1", info.proto, info.level)
	}

	if info.clientID != "" {
		t.Fatalf("wire client id = %q, want empty", info.clientID)
	}

	if !info.cleanStart {
		t.Fatalf("clean session bit clear, want set [PIN concord always clean-starts] (flags %#02x)", info.flags)
	}

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("x"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	awaitPublish(t, ctx, pubs, "publish after empty id connect")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "zero length client id v311 script")
}

// pahoPropsLen walks one raw v5 CONNECT packet and returns the
// CONNECT property section length.
func pahoPropsLen(packet []byte) (uint32, error) {
	body, err := packetBody(packet)
	if err != nil {
		return 0, err
	}

	_, body, err = takeUTF8(body)
	if err != nil {
		return 0, err
	}

	if len(body) < 4 {
		return 0, fmt.Errorf("%w: connect head truncated", errBrokerScript)
	}

	body = body[4:]

	propsLen, _, err := takeVarint(body)

	return propsLen, err
}

// scriptFlowControlNoReceiveMaximum records the CONNECT property
// length, answers CONNACK, pushes three QoS 1 publishes without
// waiting for acks, then captures the client PUBACKs.
func scriptFlowControlNoReceiveMaximum(bc *brokerConn, propsLens chan<- uint32, acks chan<- uint16) error {
	connectPacket, err := bc.readPacket()
	if err != nil {
		return err
	}

	propsLen, err := pahoPropsLen(connectPacket)
	if err != nil {
		return err
	}

	propsLens <- propsLen

	if err := bc.writePacket(connAck(mqtt.Version5, nil)); err != nil {
		return err
	}

	for _, id := range []uint16{11, 12, 13} {
		frame := publishPacket("conf/rt/flow", id, 1, []byte(fmt.Sprintf("flow-%d", id)))

		if err := bc.writePacket(frame); err != nil {
			return err
		}
	}

	return pahoCaptureAcks(bc, acks)
}

// pahoCaptureAcks reads client packets, reporting PUBACK ids, until
// DISCONNECT or a read error (a clean session end for a script).
func pahoCaptureAcks(bc *brokerConn, acks chan<- uint16) error {
	for {
		frame, err := bc.readPacket()
		if err == nil {
			if len(frame) == 0 {
				continue
			}

			done, serr := pahoCaptureAckStep(bc, frame, acks)
			if serr != nil {
				return serr
			}

			if done {
				return nil
			}

			continue
		}

		// A read failure is a clean session end for a script: the
		// client hung up or the test cleanup closed the socket.
		return nil
	}
}

// pahoCaptureAckStep handles one client packet for pahoCaptureAcks
// and reports whether the session is over.
func pahoCaptureAckStep(bc *brokerConn, frame []byte, acks chan<- uint16) (bool, error) {
	switch frame[0] >> 4 {
	case typePubAck:
		body, err := packetBody(frame)
		if err != nil {
			return false, err
		}

		if len(body) >= 2 {
			acks <- binary.BigEndian.Uint16(body[:2])
		}

		return false, nil
	case typePingReq:
		err := bc.writePacket(packet(typePingResp, 0, nil))

		return false, err
	case typeDisconnect:
		return true, nil
	default:
		return false, nil
	}
}

// TestPahoFlowControlNoClientReceiveMaximum is the adapted
// client slice of Paho client_test5.py test_flow_control1. Paho
// advertises ReceiveMaximum=2 in CONNECT and expects the server to
// hold the third QoS 1 publish until the client acks the first.
// Concord advertises no ReceiveMaximum at all (its CONNECT property
// section is empty) [PIN no client receive window advertised], which
// per spec leaves the default window of 65535 in force, and it acks
// inbound QoS 1 publishes immediately in the read loop. So a broker
// sending three QoS 1 publishes back to back is inside the window:
// all three deliver in order and all three are PUBACKed without the
// test acking anything from the client side first.
//
// Spec: MQTT-5 section 3.1.2.11 (Receive Maximum in CONNECT; absent
// means the default) and section 3.3.4 (QoS 1 receiver acks).
// Paho source: client_test5.py test_flow_control1.
func TestPahoFlowControlNoClientReceiveMaximum(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	propsLens := make(chan uint32, 1)
	acks := make(chan uint16, 8)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptFlowControlNoReceiveMaximum(bc, propsLens, acks)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-flow-control",
		KeepAliveSecs: 30,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	select {
	case propsLen := <-propsLens:
		if propsLen != 0 {
			t.Fatalf("connect property length = %d, want 0 [PIN no ReceiveMaximum advertised]", propsLen)
		}
	case <-ctx.Done():
		t.Fatalf("broker never saw connect: %v", ctx.Err())
	}

	for _, id := range []uint16{11, 12, 13} {
		msg, err := conn.Receive(ctx)
		if err != nil {
			t.Fatalf("receive %d: %v", id, err)
		}

		want := fmt.Sprintf("flow-%d", id)

		if string(msg.Payload) != want || msg.QoS != 1 {
			t.Fatalf("receive %d = payload %q qos %d, want %q at QoS 1", id, msg.Payload, msg.QoS, want)
		}
	}

	awaitPahoFlowAcks(t, ctx, acks)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "flow control script")
}

// awaitPahoFlowAcks fails unless PUBACKs for 11, 12, and 13 all
// arrive, proving the client acked every publish without holding
// any back for a flow window.
func awaitPahoFlowAcks(t *testing.T, ctx context.Context, acks <-chan uint16) {
	t.Helper()

	seen := make(map[uint16]bool)

	for range 3 {
		select {
		case id := <-acks:
			seen[id] = true
		case <-ctx.Done():
			t.Fatalf("client pubacks incomplete %v: %v", seen, ctx.Err())
		}
	}

	for _, id := range []uint16{11, 12, 13} {
		if !seen[id] {
			t.Fatalf("client acks %v, want 11 12 13 all acked without flow gating", seen)
		}
	}
}

// scriptDollarTopic handshakes, grants the subscribe, pushes one
// publish on a $-prefixed topic, then holds the session.
func scriptDollarTopic(bc *brokerConn, subs chan<- subscribeInfo) error {
	if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
		return err
	}

	sub, err := bc.readSubscribe()
	if err != nil {
		return err
	}

	subs <- sub

	if err := bc.writePacket(subAck(sub.packetID, sub.options&0x03)); err != nil {
		return err
	}

	frame := publishPacket("$SYS/broker/uptime", 0, 0, []byte("up"))

	if err := bc.writePacket(frame); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestPahoDollarTopicDeliveredPIN is the client-receipt slice of
// Paho client_test.py test_dollar_topics and client_test5.py
// test_dollar_topics. Paho asserts the server does not deliver a
// $-topic publish to a "#" subscription; that matching rule is
// server behavior (MQTT-5 section 4.7.2: a wildcard-first filter
// must not match topics beginning with $) and is excluded here. On
// the client side Concord performs no topic matching and no
// $-filtering: subscribing "#" puts the plain filter on the wire,
// and a $-topic publish the server chooses to send is delivered to
// Receive untouched [PIN no client-side topic filtering].
//
// Spec: MQTT-5 section 4.7.2 (server matching rule, background).
// Paho source: client_test.py + client_test5.py test_dollar_topics.
func TestPahoDollarTopicDeliveredPIN(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subscribeInfo, 1)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptDollarTopic(bc, subs)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-dollar"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "#", 0); err != nil {
		t.Fatalf("subscribe #: %v", err)
	}

	select {
	case sub := <-subs:
		if sub.filter != "#" {
			t.Fatalf("wire filter = %q, want #", sub.filter)
		}
	case <-ctx.Done():
		t.Fatalf("broker never saw subscribe: %v", ctx.Err())
	}

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive $-topic: %v", err)
	}

	if msg.Topic != "$SYS/broker/uptime" || string(msg.Payload) != "up" {
		t.Fatalf("receive = topic %q payload %q [PIN no client $-filtering]", msg.Topic, msg.Payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "dollar topic script")
}

// scriptKeepalivePing answers PINGREQs and reports each one, holding
// the session until DISCONNECT.
func scriptKeepalivePing(bc *brokerConn, pings chan<- struct{}) error {
	if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
		return err
	}

	for {
		frame, err := bc.readPacket()
		if err == nil {
			if len(frame) == 0 {
				continue
			}

			done, serr := pahoPingStep(bc, frame, pings)
			if serr != nil {
				return serr
			}

			if done {
				return nil
			}

			continue
		}

		// A read failure is a clean session end for a script: the
		// client hung up or the test cleanup closed the socket.
		return nil
	}
}

// pahoPingStep handles one client packet for scriptKeepalivePing and
// reports whether the session is over.
func pahoPingStep(bc *brokerConn, frame []byte, pings chan<- struct{}) (bool, error) {
	switch frame[0] >> 4 {
	case typePingReq:
		select {
		case pings <- struct{}{}:
		default:
		}

		err := bc.writePacket(packet(typePingResp, 0, nil))

		return false, err
	case typeDisconnect:
		return true, nil
	default:
		return false, nil
	}
}

// TestPahoKeepalivePingReqSent pins the client obligation inside
// Paho client_test.py test_keepalive and client_test5.py
// test_keepalive: Paho's client library must send PINGREQ within
// the keepalive window or the server drops it (the drop and will
// delivery halves are server behavior and excluded). Concord's
// client sends PINGREQ on an otherwise idle session at half the
// negotiated keepalive, and a PINGRESP answers it.
//
// Spec: MQTT-5 section 3.1.2.10 (Keep Alive: the client MUST send
// PINGREQ when no packet has been sent within the interval).
// Paho source: client_test.py + client_test5.py test_keepalive.
func TestPahoKeepalivePingReqSent(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pings := make(chan struct{}, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptKeepalivePing(bc, pings)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-keepalive-ping",
		KeepAliveSecs: 2,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	select {
	case <-pings:
	case <-ctx.Done():
		t.Fatalf("client never sent PINGREQ on idle session: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "keepalive ping script")
}
