// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package qos_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestQoS2SenderHandshakeV5 pins the v5 QoS 2 sender flow against a
// scripted broker: PUBLISH (QoS 2), PUBREC answered with PUBREL
// (flags 0010), PUBCOMP completes the publish. The broker acks are
// the bare four-byte forms, legal on v5 when no reason or property
// section is carried.
//
// Spec: MQTT-5 §4.3.3 Method B (QoS 2 sender), §3.5 (PUBREC),
// §3.6 (PUBREL, flags 0010 per MQTT-3.6.1-1), §3.7 (PUBCOMP).
func TestQoS2SenderHandshakeV5(t *testing.T) {
	t.Parallel()

	qos2SenderHappy(t, mqtt.Version5, 0x05)
}

// TestQoS2SenderHandshakeV311 pins the 3.1.1 QoS 2 sender flow: the
// PUBLISH carries no property section and every ack leg is the
// four-byte packet-id form the version defines.
//
// Spec: MQTT 3.1.1 §4.3 Method B (QoS 2), §3.8 (PUBREC), §3.7
// (PUBREL), §3.6 (PUBCOMP) in 3.1.1 numbering.
func TestQoS2SenderHandshakeV311(t *testing.T) {
	t.Parallel()

	qos2SenderHappy(t, mqtt.Version311, 0x04)
}

// scriptQoS2Sender runs one broker side QoS 2 sender exchange for
// one wire version: handshake, read the publish, PUBREC, read and
// pin the PUBREL wire shape, PUBCOMP, then hold the session.
func scriptQoS2Sender(bc *brokerConn, version mqtt.Version, wantLevel byte, seen chan<- publishInfo) error {
	level, err := handshake(bc, version)
	if err != nil {
		return err
	}

	if level != wantLevel {
		return errBrokerScript
	}

	pub, err := bc.readPublish(version)
	if err != nil {
		return err
	}

	seen <- pub

	if pub.qos != 2 || pub.dup || pub.packetID == 0 {
		return errBrokerScript
	}

	// PUBREC: bare four-byte form on both versions.
	if err := bc.writePacket(ackPacket(typePubRec, 0, pub.packetID)); err != nil {
		return err
	}

	rel, err := bc.readPacket()
	if err != nil {
		return err
	}

	return answerPubRel(bc, pub, rel)
}

// answerPubRel pins the client PUBREL wire shape (type 6, flags
// 0010, remaining length 2, the publish identifier) and completes
// the exchange with PUBCOMP.
func answerPubRel(bc *brokerConn, pub publishInfo, rel []byte) error {
	relAck, err := parseAck(rel)
	if err != nil {
		return err
	}

	wantRel := []byte{typePubRel<<4 | 0x02, 0x02, byte(pub.packetID >> 8), byte(pub.packetID)} //nolint:gosec // G115: packet id halves always fit in one byte

	if relAck.ptype != typePubRel || relAck.id != pub.packetID || !bytes.Equal(rel, wantRel) {
		return errBrokerScript
	}

	if err := bc.writePacket(ackPacket(typePubComp, 0, pub.packetID)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// qos2SenderHappy runs one QoS 2 sender exchange for one wire
// version and wants the exact four-step wire shape.
func qos2SenderHappy(t *testing.T, version mqtt.Version, wantLevel byte) {
	t.Helper()

	rb := newBroker(t)
	seen := make(chan publishInfo, 1)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptQoS2Sender(bc, version, wantLevel, seen)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: rb.addr(),
		ClientID:  "conf-qos2-sender",
		QoS:       2,
		Version:   version,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	err = conn.Publish(ctx, "conf/rt/a", 2, false, []byte{0x05}, mqtt.Properties{TypeHash: "RIHS01_qos2conf"})
	if err != nil {
		t.Fatalf("qos2 publish: %v", err)
	}

	assertSenderPublish(t, ctx, version, seen)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "qos2 sender script")
}

// assertSenderPublish fails unless the broker saw the QoS 2
// publish with the right topic, payload, and properties shape for
// the wire version.
func assertSenderPublish(t *testing.T, ctx context.Context, version mqtt.Version, seen <-chan publishInfo) {
	t.Helper()

	select {
	case pub := <-seen:
		if pub.topic != "conf/rt/a" || string(pub.payload) != "\x05" {
			t.Fatalf("broker publish = %+v, want conf/rt/a payload 0x05", pub)
		}

		if version == mqtt.Version5 && !strings.Contains(string(pub.propsRaw), "RIHS01_qos2conf") {
			t.Fatalf("v5 publish properties = % x, want the type hash carried", pub.propsRaw)
		}

		if version == mqtt.Version311 && pub.propsRaw != nil {
			t.Fatalf("v3 publish carried properties % x, want none on the wire", pub.propsRaw)
		}
	case <-ctx.Done():
		t.Fatalf("broker saw no publish: %v", ctx.Err())
	}
}

// qos2Step is one broker send plus the ack type it expects back.
type qos2Step struct {
	send []byte
	want byte
}

// qos2ReceiverSteps lists the receiver script: publish, duplicate
// publish, duplicate PUBREL pair, then identifier reuse.
func qos2ReceiverSteps() []qos2Step {
	return []qos2Step{
		{send: publishPacket(mqtt.Version5, "conf/rt/a", 7, 2, false, []byte("first")), want: typePubRec},
		{send: publishPacket(mqtt.Version5, "conf/rt/a", 7, 2, true, []byte("first")), want: typePubRec},
		{send: pubRelPacket(7), want: typePubComp},
		{send: pubRelPacket(7), want: typePubComp},
		{send: publishPacket(mqtt.Version5, "conf/rt/a", 7, 2, false, []byte("second")), want: typePubRec},
	}
}

// scriptQoS2Receiver runs the receiver dedup script, reporting each
// ack the client sends back.
func scriptQoS2Receiver(bc *brokerConn, acks chan<- ackInfo) error {
	if _, err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	for _, step := range qos2ReceiverSteps() {
		ack, err := runReceiverStep(bc, step)
		if err != nil {
			return err
		}

		acks <- ack
	}

	bc.discardUntilEnd()

	return nil
}

// runReceiverStep sends one scripted packet and returns the ack
// the client answers with, failing on any other shape.
func runReceiverStep(bc *brokerConn, step qos2Step) (ackInfo, error) {
	if err := bc.writePacket(step.send); err != nil {
		return ackInfo{}, err
	}

	raw, err := bc.readPacket()
	if err != nil {
		return ackInfo{}, err
	}

	ack, err := parseAck(raw)
	if err != nil {
		return ackInfo{}, err
	}

	if ack.ptype != step.want || ack.id != 7 {
		return ackInfo{}, errBrokerScript
	}

	return ack, nil
}

// TestQoS2ReceiverDedupAndRelease pins the v5 QoS 2 receiver flow
// at the Conn surface: a redelivered PUBLISH (same identifier)
// answers PUBREC again but enqueues once, a redelivered PUBREL
// answers PUBCOMP again without enqueueing, and the identifier is
// reusable for a fresh sample after PUBREL releases it.
//
// Spec: MQTT-5 §4.3.3 Method B (QoS 2 receiver): store once per
// identifier, answer every PUBREC and PUBREL leg, release on
// PUBREL.
func TestQoS2ReceiverDedupAndRelease(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	acks := make(chan ackInfo, 8)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptQoS2Receiver(bc, acks)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-qos2-recv", QoS: 2})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	assertReceiverPayload(t, ctx, conn, "first")

	// The duplicate PUBLISH must not surface here: the next
	// delivery is the fresh sample reusing identifier 7 after the
	// PUBREL release, which also proves the duplicate PUBREL did
	// not enqueue anything.
	assertReceiverPayload(t, ctx, conn, "second")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "qos2 receiver script")
	assertReceiverAckSequence(t, ctx, acks)
}

// assertReceiverPayload fails unless one Receive returns the
// expected QoS 2 sample.
func assertReceiverPayload(t *testing.T, ctx context.Context, conn mqtt.Conn, want string) {
	t.Helper()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive %s: %v", want, err)
	}

	if msg.Topic != "conf/rt/a" || msg.QoS != 2 || string(msg.Payload) != want {
		t.Fatalf("receive = %+v, want QoS 2 payload %q", msg, want)
	}
}

// assertReceiverAckSequence fails unless the broker saw PUBREC,
// PUBREC, PUBCOMP, PUBCOMP, PUBREC for identifier 7 in order.
func assertReceiverAckSequence(t *testing.T, ctx context.Context, acks <-chan ackInfo) {
	t.Helper()

	wantTypes := []byte{typePubRec, typePubRec, typePubComp, typePubComp, typePubRec}

	for i, want := range wantTypes {
		select {
		case ack := <-acks:
			if ack.ptype != want || ack.id != 7 {
				t.Fatalf("ack %d = type %d id %d, want type %d id 7", i, ack.ptype, ack.id, want)
			}
		case <-ctx.Done():
			t.Fatalf("broker ack %d never reported", i)
		}
	}
}

// scriptRefusedPubRec reads one publish and refuses it with PUBREC
// reason 0x87, then holds the session.
func scriptRefusedPubRec(bc *brokerConn) error {
	if _, err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	pub, err := bc.readPublish(mqtt.Version5)
	if err != nil {
		return err
	}

	refused := packet(typePubRec, 0, []byte{byte(pub.packetID >> 8), byte(pub.packetID), 0x87}) //nolint:gosec // G115: packet id halves always fit in one byte

	if err := bc.writePacket(refused); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestQoS2RefusedPubRecFailsPublish pins a refused PUBREC (v5
// reason 0x87): the publish fails with the refusal surfaced and no
// PUBREL follows.
//
// Spec: MQTT-5 §3.5.2 (PUBREC reason codes at or above 0x80 refuse
// the publish); current checkAckResult semantics fail the waiter.
func TestQoS2RefusedPubRecFailsPublish(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)

	done := serveScript(rb, scriptRefusedPubRec)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-qos2-refused", QoS: 2})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	err = conn.Publish(ctx, "conf/rt/a", 2, false, []byte{0x01}, mqtt.Properties{})
	if err == nil || !strings.Contains(err.Error(), "0x87") {
		t.Fatalf("refused pubrec publish err = %v, want 0x87 refusal", err)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "refused pubrec script")
}

// closeConn closes one dialed session in test cleanup, logging
// failures instead of masking the test result.
func closeConn(t *testing.T, conn interface{ Close() error }) {
	t.Helper()

	if err := conn.Close(); err != nil {
		t.Logf("conn close: %v", err)
	}
}
