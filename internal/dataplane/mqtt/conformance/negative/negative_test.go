// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package negative_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestMalformedFixedHeaderFlags drives four malformed-flag cases:
// wrong PUBACK flags, wrong PUBREL flags, reserved CONNACK bits,
// and wrong UNSUBACK flags. Each case pins the current client
// reaction and, where a session exists, that a later valid publish
// still works.
//
// SPEC background: MQTT-5 section 2.2.1 (fixed header flags MUST be
// 0 except PUBLISH, SUBSCRIBE, UNSUBSCRIBE, and PUBREL 0010 per
// MQTT-3.6.1-1) and section 3.2.2.1 (CONNACK session present
// reserved bits MUST be 0). [PIN] mid-session flag errors fail the
// waiting operation or drop and count without closing the session;
// a strict protocol-error reading (MQTT-5 section 4.13.0) would
// close the connection instead, so the drop-and-continue behavior
// is a reported divergence candidate, pinned here as recovery.
func TestMalformedFixedHeaderFlags(t *testing.T) {
	t.Parallel()

	t.Run("puback wrong flags", func(t *testing.T) {
		t.Parallel()

		testPubAckWrongFlags(t)
	})

	t.Run("pubrel wrong flags", func(t *testing.T) {
		t.Parallel()

		testPubRelWrongFlags(t)
	})

	t.Run("connack reserved bits", func(t *testing.T) {
		t.Parallel()

		testConnAckReservedBits(t)
	})

	t.Run("unsuback wrong flags", func(t *testing.T) {
		t.Parallel()

		testUnsubAckWrongFlags(t)
	})
}

// testPubAckWrongFlags sends a PUBACK with flags 0001 for a live
// QoS 1 publish: the publish fails with a flags error and the next
// publish succeeds on the same session.
func testPubAckWrongFlags(t *testing.T) {
	t.Helper()

	rb := newBroker(t, mqtt.Version5)
	done := make(chan error, 1)

	go func() {
		done <- scriptBadPubAckThenGood(rb)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-bad-puback")

	err := conn.Publish(ctx, "conf/rt/x", 1, false, []byte("one"), mqtt.Properties{})
	if err == nil || !strings.Contains(err.Error(), "flags") {
		t.Fatalf("publish err = %v, want fixed header flags rejection", err)
	}

	err = conn.Publish(ctx, "conf/rt/x", 1, false, []byte("two"), mqtt.Properties{})
	if err != nil {
		t.Fatalf("second publish after bad puback: %v", err)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 (bad ack failed its waiter, not the queue)", dropped)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "bad puback script")
}

// scriptBadPubAckThenGood answers the first QoS 1 publish with a
// flags-0001 PUBACK and the second with a clean PUBACK.
func scriptBadPubAckThenGood(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	for _, flags := range []byte{0x01, 0x00} {
		frame, ferr := bc.readFrame()
		if ferr != nil {
			return ferr
		}

		pub, perr := parsePublish(mqtt.Version5, frame)
		if perr != nil {
			return perr
		}

		if err := bc.writeFrame(ackBytes(typePubAck, flags, pub.packetID)); err != nil {
			return err
		}
	}

	bc.discardUntilEnd()

	return nil
}

// testPubRelWrongFlags sends a PUBREL with flags 0000 (must be
// 0010): the packet drops and counts, no PUBCOMP is owed, and a
// following valid publish delivers.
func testPubRelWrongFlags(t *testing.T) {
	t.Helper()

	runReceiveAfterScript(t, mqtt.Version5, "conf-bad-pubrel", scriptBadPubRelThenPublish, "alive", 1, "bad pubrel script")
}

// scriptBadPubRelThenPublish sends a flags-0000 PUBREL, then one
// valid QoS 0 publish.
func scriptBadPubRelThenPublish(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	if err := bc.writeFrame(ackBytes(typePubRel, 0x00, 42)); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes(mqtt.Version5, "conf/rt/x", []byte("alive"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// testConnAckReservedBits dials against CONNACKs with nonzero
// fixed header flags and with reserved session-present bits set:
// every dial must fail before any session exists.
//
// SPEC: MQTT-5 section 2.2.1 (CONNACK flags MUST be 0) and section
// 3.2.2.1 (session present byte bits 7-1 MUST be 0); MQTT 3.1.1
// section 3.2.2.1 carries the same reserved bit rule.
func testConnAckReservedBits(t *testing.T) {
	t.Helper()

	cases := []struct {
		name    string
		version mqtt.Version
		connAck []byte
	}{
		{name: "v5 header flags", version: mqtt.Version5, connAck: []byte{0x21, 0x03, 0x00, 0x00, 0x00}},
		{name: "v5 session present reserved", version: mqtt.Version5, connAck: packetBytes(typeConnAck, 0, []byte{0x02, 0x00, 0x00})},
		{name: "v3 session present reserved", version: mqtt.Version311, connAck: packetBytes(typeConnAck, 0, []byte{0x80, 0x00})},
		{name: "v3 header flags", version: mqtt.Version311, connAck: []byte{0x21, 0x02, 0x00, 0x00}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rb := newBroker(t, tc.version)
			done := make(chan error, 1)

			go func() {
				done <- scriptBadConnAck(rb, tc.connAck)
			}()

			ctx := testCtx(t)

			cfg := mqtt.MqttConfig{
				BrokerURL:     rb.addr(),
				ClientID:      "conf-bad-connack",
				Version:       tc.version,
				KeepAliveSecs: 30,
			}

			_, err := mqtt.Dial(ctx, cfg)
			if err == nil || !strings.Contains(err.Error(), "flags") {
				t.Fatalf("dial err = %v, want reserved flags rejection", err)
			}

			awaitScript(t, ctx, done, "bad connack script")
		})
	}
}

// scriptBadConnAck reads one CONNECT and answers with the scripted
// malformed CONNACK bytes.
func scriptBadConnAck(rb *broker, badConnAck []byte) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	if len(frame) < 1 || frame[0]>>4 != typeConnect {
		return fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	return bc.writeFrame(badConnAck)
}

// testUnsubAckWrongFlags sends a flags-0001 UNSUBACK for a live
// unsubscribe: the call fails, and a later publish still works.
func testUnsubAckWrongFlags(t *testing.T) {
	t.Helper()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan pubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptBadUnsubAckThenPublish(rb, pubs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-bad-unsuback")

	err := conn.Subscribe(ctx, "conf/rt/x", 0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	err = conn.Unsubscribe(ctx, "conf/rt/x")
	if err == nil || !strings.Contains(err.Error(), "flags") {
		t.Fatalf("unsubscribe err = %v, want fixed header flags rejection", err)
	}

	err = conn.Publish(ctx, "conf/rt/x", 0, false, []byte("still-alive"), mqtt.Properties{})
	if err != nil {
		t.Fatalf("publish after bad unsuback: %v", err)
	}

	got := awaitPub(t, ctx, pubs, "publish after bad unsuback")
	if string(got.payload) != "still-alive" {
		t.Fatalf("publish payload = %q, want still-alive", string(got.payload))
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "bad unsuback script")
}

// scriptBadUnsubAckThenPublish grants one subscribe, answers the
// unsubscribe with flags-0001 UNSUBACK bytes, then captures one
// publish.
func scriptBadUnsubAckThenPublish(rb *broker, pubs chan<- pubCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	sub, err := parseSubscribe(mqtt.Version5, frame)
	if err != nil {
		return err
	}

	if err := bc.writeFrame(subAckBytes(mqtt.Version5, sub.packetID, 0x00)); err != nil {
		return err
	}

	frame, err = bc.readFrame()
	if err != nil {
		return err
	}

	unsub, err := parseUnsubscribe(mqtt.Version5, frame)
	if err != nil {
		return err
	}

	body := []byte{byte(unsub.packetID >> 8), byte(unsub.packetID), 0x00, 0x00} //nolint:gosec // G115: packet id halves always fit in one byte

	if err := bc.writeFrame(packetBytes(typeUnsubAck, 0x01, body)); err != nil {
		return err
	}

	frame, err = bc.readFrame()
	if err != nil {
		return err
	}

	pub, err := parsePublish(mqtt.Version5, frame)
	if err != nil {
		return err
	}

	pubs <- pub

	bc.discardUntilEnd()

	return nil
}

// TestQoS3PublishFromBrokerDropped sends a PUBLISH with QoS bits
// 11 (reserved) from the broker: it drops and counts, and the next
// valid publish delivers.
//
// SPEC: MQTT-5 section 3.3.1.2 / MQTT-3.3.1-4 (QoS 3 is reserved
// and MUST NOT appear). [PIN] concord drops and counts it and
// keeps the session (strict protocol-error handling would close).
func TestQoS3PublishFromBrokerDropped(t *testing.T) {
	t.Parallel()

	body := lpString("conf/rt/x")
	body = append(body, 0x00)
	body = append(body, []byte("bad-qos")...)

	runBadPublishDropped(t, "conf-bad-qos3", packetBytes(typePublish, 0x06, body))
}

// TestZeroPacketIDPublishDropped sends a QoS 1 PUBLISH with packet
// identifier zero from the broker: it drops and counts, and the
// next valid publish delivers.
//
// SPEC: MQTT-5 section 2.3.1 / MQTT-3.3.2.1-1 (packet identifier
// MUST NOT be zero). [PIN] concord drops and counts it and keeps
// the session.
func TestZeroPacketIDPublishDropped(t *testing.T) {
	t.Parallel()

	body := lpString("conf/rt/x")
	body = append(body, 0x00, 0x00, 0x00)
	body = append(body, []byte("bad-id")...)

	runBadPublishDropped(t, "conf-bad-id", packetBytes(typePublish, 0x02, body))
}

// TestBadUTF8TopicDropped sends a PUBLISH whose topic bytes are
// not valid UTF-8: it drops and counts, and the next valid
// publish delivers.
//
// SPEC: MQTT-5 section 1.5.3 / MQTT-3.1.3-2 (UTF-8 encoded strings
// MUST be well formed). [PIN] concord drops and counts it and
// keeps the session.
func TestBadUTF8TopicDropped(t *testing.T) {
	t.Parallel()

	body := lpBytes([]byte{0xFF, 0xFE})
	body = append(body, 0x00)
	body = append(body, []byte("bad-topic")...)

	runBadPublishDropped(t, "conf-bad-utf8", packetBytes(typePublish, 0x00, body))
}

// runBadPublishDropped sends one malformed broker PUBLISH then one
// valid publish; the valid one must deliver with exactly one drop
// counted.
func runBadPublishDropped(t *testing.T, clientID string, badFrame []byte) {
	t.Helper()

	script := func(rb *broker) error {
		return scriptBadThenGoodPublish(rb, badFrame)
	}

	runReceiveAfterScript(t, mqtt.Version5, clientID, script, "good", 1, "bad publish script")
}

// runReceiveAfterScript runs one broker script, dials, and requires
// the next received payload and drop count to match exactly.
func runReceiveAfterScript(t *testing.T, version mqtt.Version, clientID string, script func(*broker) error, wantPayload string, wantDropped uint64, what string) {
	t.Helper()

	rb := newBroker(t, version)
	done := make(chan error, 1)

	go func() {
		done <- script(rb)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, clientID)

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive after %s: %v", what, err)
	}

	if string(msg.Payload) != wantPayload {
		t.Fatalf("payload = %q, want %q", string(msg.Payload), wantPayload)
	}

	if dropped := conn.Dropped(); dropped != wantDropped {
		t.Fatalf("dropped = %d, want %d", dropped, wantDropped)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, what)
}

// scriptBadThenGoodPublish sends the scripted bad frame followed
// by one valid QoS 0 publish on the same connection.
func scriptBadThenGoodPublish(rb *broker, badFrame []byte) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	if err := bc.writeFrame(badFrame); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes(mqtt.Version5, "conf/rt/x", []byte("good"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestTruncatedStreamThenReconnect sends half a PUBLISH body and
// closes the socket: the client redials, resubscribes, and a later
// publish lands on the fresh session.
//
// [PIN] socket loss mid-frame is treated like any drop: backoff,
// redial, resubscribe, and the reconnect counter bumps. Spec
// background: MQTT-5 section 4.1 (clean start sessions resubscribe
// after reconnect).
func TestTruncatedStreamThenReconnect(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan pubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptTruncatedThenResubscribe(rb, pubs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-truncated")

	err := conn.Subscribe(ctx, "conf/rt/x", 0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	waitReconnects(t, ctx, conn, 1)

	err = conn.Publish(ctx, "conf/rt/x", 0, false, []byte("recovered"), mqtt.Properties{})
	if err != nil {
		t.Fatalf("publish after reconnect: %v", err)
	}

	got := awaitPub(t, ctx, pubs, "publish on reconnected session")
	if string(got.payload) != "recovered" {
		t.Fatalf("payload = %q, want recovered", string(got.payload))
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "truncated stream script")
}

// scriptTruncatedThenResubscribe truncates one frame on the first
// session and closes it, then handshakes the reconnect, answers
// the resubscribe, and captures one publish.
func scriptTruncatedThenResubscribe(rb *broker, pubs chan<- pubCap) error {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(first, mqtt.Version5); err != nil {
		return err
	}

	if _, err := readGrantedSubscribe(first); err != nil {
		return err
	}

	// Remaining length claims 10 body bytes; only 3 arrive before
	// the socket closes mid frame.
	partial := []byte{0x30, 0x0A, 0x00, 0x05, 'c'}

	if err := first.writeFrame(partial); err != nil {
		return err
	}

	if err := first.conn.Close(); err != nil {
		return fmt.Errorf("broker close truncated session: %w", err)
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(second, mqtt.Version5); err != nil {
		return err
	}

	resub, err := readGrantedSubscribe(second)
	if err != nil {
		return err
	}

	if resub.topicFilter != "conf/rt/x" {
		return fmt.Errorf("%w: resubscribe filter %q, want conf/rt/x", errBrokerScript, resub.topicFilter)
	}

	frame, err := second.readFrame()
	if err != nil {
		return err
	}

	pub, err := parsePublish(mqtt.Version5, frame)
	if err != nil {
		return err
	}

	pubs <- pub

	second.discardUntilEnd()

	return nil
}

// readGrantedSubscribe reads one SUBSCRIBE and grants QoS 0.
func readGrantedSubscribe(bc *bconn) (subCap, error) {
	frame, err := bc.readFrame()
	if err != nil {
		return subCap{}, err
	}

	sub, err := parseSubscribe(mqtt.Version5, frame)
	if err != nil {
		return subCap{}, err
	}

	err = bc.writeFrame(subAckBytes(mqtt.Version5, sub.packetID, 0x00))
	if err != nil {
		return subCap{}, err
	}

	return sub, nil
}

// TestGarbageThenValidPublishRecovers sends one framed reserved
// packet type (0xF0) on a 3.1.1 session, then a valid PUBLISH on
// the same connection.
//
// [PIN] concord ignores unknown and wrong direction packet types
// in its dispatcher (no parse, no drop count) and the valid
// publish still delivers. Divergence candidate: on 3.1.1 packet
// type 15 is reserved (MQTT 3.1.1 section 2.2.1) and a protocol
// error reading would close the connection; concord merely
// ignores it. The v5 AUTH type shares nibble 0xF, where ignoring
// is concord's pinned AUTH behavior.
func TestGarbageThenValidPublishRecovers(t *testing.T) {
	t.Parallel()

	runReceiveAfterScript(t, mqtt.Version311, "conf-garbage", scriptGarbageThenPublish, "after-garbage", 0, "garbage script")
}

// scriptGarbageThenPublish sends one empty reserved-type frame
// then one valid 3.1.1 publish on the same connection.
func scriptGarbageThenPublish(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version311); err != nil {
		return err
	}

	if err := bc.writeFrame([]byte{0xF0, 0x00}); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes(mqtt.Version311, "conf/rt/x", []byte("after-garbage"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}
