// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package negative_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Packet-format edges mined from the Eclipse Paho format tests
// (interoperability/mqtt/formats/MQTTV5/test.py: testVBIs,
// testProperties) and the Paho specifications packet builders
// (interoperability/specifications/MQTTV311.py and MQTTV5.py, whose
// model actions only ever emit well-formed packets, so the malformed
// vectors come from the format layer). Each test cites its Paho
// source.

// scriptFiveByteRemainingLength writes one PUBLISH header whose
// Remaining Length varint continues past four bytes, then serves the
// reconnected session: resubscribe grant plus one captured publish.
func scriptFiveByteRemainingLength(rb *broker, pubs chan<- pubCap) error {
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

	// Remaining Length encoded in five bytes (0xFF 0xFF 0xFF 0xFF
	// 0x01): the fourth byte still carries the continuation bit, so
	// the varint exceeds the four-byte ceiling.
	bad := []byte{0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}

	if err := first.writeFrame(bad); err != nil {
		return err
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

	pub, err := parsePublish(frame)
	if err != nil {
		return err
	}

	pubs <- pub

	second.discardUntilEnd()

	return nil
}

// TestPahoFiveByteRemainingLengthReconnects pins the overlong
// Remaining Length vector from Paho mqtt/formats/MQTTV5/test.py
// testVBIs (decoding 268435456-equivalent encodings must fail: a
// Variable Byte Integer is at most four bytes). The read fails on
// the header alone, the socket drops, and the client redials,
// resubscribes, and serves publishes on the fresh session.
//
// Spec: MQTT-5 section 2.1.3 (Remaining Length is a Variable Byte
// Integer, maximum four bytes). Paho source: MQTTV5/test.py
// testVBIs overflow case; the codec-level five-byte rejection is
// also pinned by TestVarintZeroAndMaxViaPublicPackets in the codec
// package, this test covers the session reaction.
func TestPahoFiveByteRemainingLengthReconnects(t *testing.T) {
	t.Parallel()

	runPahoDropReconnect(t, "conf-overlong-rl", scriptFiveByteRemainingLength, "five byte remaining length script")
}

// runPahoDropReconnect runs one drop-and-reconnect script: subscribe
// on the first session, wait for the redial and resubscribe, then
// require one publish named "recovered" on the fresh session.
func runPahoDropReconnect(t *testing.T, clientID string, script func(*broker, chan<- pubCap) error, what string) {
	t.Helper()

	rb := newBroker(t, mqtt.Version5)
	pubs := make(chan pubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- script(rb, pubs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, clientID)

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

	awaitScript(t, ctx, done, what)
}

// scriptPingRespWithBody sends one PINGRESP carrying a two-byte body
// (property-shaped bytes) then one valid publish on the same
// connection.
func scriptPingRespWithBody(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	if err := bc.writeFrame([]byte{0xD0, 0x02, 0x00, 0x00}); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes(mqtt.Version5, []byte("after-pingresp-body"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestPahoPingRespWithBodyIgnoredPIN pins the PINGRESP property
// vector from Paho mqtt/formats/MQTTV5/test.py testProperties (User
// Property on PINGREQ/PINGRESP is not a legal packet shape): a
// broker PINGRESP whose Remaining Length is not zero is ignored by
// the dispatcher (it only stamps the keepalive receive time), the
// drop counter does not move, and the next valid publish delivers
// on the same connection [PIN lenient PINGRESP body].
//
// Spec: MQTT-5 section 3.13 (PINGRESP Remaining Length MUST be 0).
// Paho source: MQTTV5/test.py testProperties (properties are not
// allowed on PINGREQ or PINGRESP).
func TestPahoPingRespWithBodyIgnoredPIN(t *testing.T) {
	t.Parallel()

	runReceiveAfterScript(t, mqtt.Version5, "conf-pingresp-body", scriptPingRespWithBody, "after-pingresp-body", 0, "pingresp body script")
}
