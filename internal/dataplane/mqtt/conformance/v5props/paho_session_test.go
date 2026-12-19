// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package v5props_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Session-level cases mined from the Eclipse Paho interoperability
// client tests (interoperability/client_test5.py) and the Paho
// MQTTV5 format tests (mqtt/formats/MQTTV5/test.py). Each test cites
// its Paho source. Tests reuse the scriptedBroker from
// session_test.go with capture enabled (startPahoSession below), so
// client PUBACKs and client publishes are observable. Packet
// framing and property encodings are hand-rolled here
// (publishWithProps and friends in v5props_test.go).

const pahoBrokerSecs = 5

// startPahoSession starts a capturing scripted broker and dials one
// client session against it, returning the broker plus the capture
// channels for client publishes and client PUBACK ids.
func startPahoSession(t *testing.T) (*scriptedBroker, sessionConn, chan mqtt.PublishPacket, chan uint16) {
	t.Helper()

	pubs := make(chan mqtt.PublishPacket, 16)
	acks := make(chan uint16, 16)
	broker := startScriptedBrokerWithCapture(t, false, pubs, acks)
	conn := dialSession(t, broker)

	return broker, conn, pubs, acks
}

// pahoCtx returns one bounded test context.
func pahoCtx(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), pahoBrokerSecs*time.Second)
	t.Cleanup(cancel)

	return ctx
}

// awaitPahoAck fails unless the next captured PUBACK carries wantID.
func awaitPahoAck(t *testing.T, ctx context.Context, acks <-chan uint16, wantID uint16) {
	t.Helper()

	select {
	case got := <-acks:
		if got != wantID {
			t.Fatalf("client puback id = %d, want %d", got, wantID)
		}
	case <-ctx.Done():
		t.Fatalf("client never pubacked %d: %v", wantID, ctx.Err())
	}
}

// awaitPahoReceive fails unless one publish arrives with the wanted
// payload.
func awaitPahoReceive(t *testing.T, ctx context.Context, conn sessionConn, wantPayload string) mqtt.ConnMessage {
	t.Helper()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}

	if string(msg.Payload) != wantPayload {
		t.Fatalf("payload = %q, want %q", msg.Payload, wantPayload)
	}

	return msg
}

// pushAndReceive pushes one QoS 1 publish and checks the client
// receives it and PUBACKs the packet identifier.
func pushAndReceive(t *testing.T, ctx context.Context, broker *scriptedBroker, conn sessionConn, acks <-chan uint16, packet []byte, packetID uint16, wantPayload string) mqtt.ConnMessage {
	t.Helper()

	err := broker.pushRaw(packet)
	if err != nil {
		t.Fatalf("push: %v", err)
	}

	msg := awaitPahoReceive(t, ctx, conn, wantPayload)
	awaitPahoAck(t, ctx, acks, packetID)

	return msg
}

// TestPahoSubscriptionIdentifiersDelivered is the client-receipt slice
// of Paho client_test5.py test_subscribe_identifiers: a publish
// matching overlapping subscriptions carries every matching
// Subscription Identifier property (2 and 3, plus the single 456789
// shape). Concord holds no subscription identifiers of its own (it
// sends none on SUBSCRIBE; see TestSharedAndSubIDAbsent in the
// subscribe package) so the values are parsed and skipped, but the
// publish must deliver and be acked, never drop as a duplicated
// singleton. Regression: decodeProperties once rejected the second
// Subscription Identifier.
//
// Spec: MQTT-5 section 2.2.2 (Subscription Identifier MAY appear
// multiple times on PUBLISH) and section 3.3.2.3.8. Paho source:
// client_test5.py test_subscribe_identifiers (expects the received
// SubscriptionIdentifier list [2, 3] for the overlapping client).
func TestPahoSubscriptionIdentifiersDelivered(t *testing.T) {
	t.Parallel()

	broker, conn, _, acks := startPahoSession(t)
	ctx := pahoCtx(t)

	err := conn.Subscribe(ctx, "concord/0/rt/#", 1)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	single := concatProps([]byte{propIDSubscriptionID}, varintBytes(456789))
	pushAndReceive(t, ctx, broker, conn, acks, publishWithProps(1, 42, single, []byte("single-subid")), 42, "single-subid")

	multiple := concatProps(
		[]byte{propIDSubscriptionID}, varintBytes(2),
		userProperty("frame", "map"),
		[]byte{propIDSubscriptionID}, varintBytes(3),
	)
	msg := pushAndReceive(t, ctx, broker, conn, acks, publishWithProps(1, 43, multiple, []byte("multi-subid")), 43, "multi-subid")

	if msg.Props.Extra["frame"] != "map" {
		t.Fatalf("extra = %v, want frame map preserved between identifiers", msg.Props.Extra)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 (repeated Subscription Identifier is legal)", dropped)
	}
}

// pahoUserProps renders the Paho user property pair set ("a","2")
// and ("c","3") as wire bytes.
func pahoUserProps() []byte {
	return concatProps(
		userProperty("a", "2"),
		userProperty("c", "3"),
	)
}

// checkPahoUserProps fails unless props carries exactly a=2 and c=3.
func checkPahoUserProps(t *testing.T, props mqtt.Properties) {
	t.Helper()

	if len(props.Extra) != 2 || props.Extra["a"] != "2" || props.Extra["c"] != "3" {
		t.Fatalf("extra = %v, want a=2 and c=3", props.Extra)
	}
}

// TestPahoUserPropertiesDelivered is the receive slice of Paho
// client_test5.py test_user_properties (and the user-property slice
// of test_retained_message): publishes at QoS 0, 1, and 2 carrying
// user properties ("a","2") and ("c","3") deliver with both pairs
// intact, and the QoS 1 publish is PUBACKed.
//
// Spec: MQTT-5 section 2.2.2 (User Property 0x26, repeatable).
// Paho source: client_test5.py test_user_properties.
func TestPahoUserPropertiesDelivered(t *testing.T) {
	t.Parallel()

	broker, conn, _, acks := startPahoSession(t)
	ctx := pahoCtx(t)

	for _, tc := range []struct {
		qos      byte
		packetID uint16
		payload  string
	}{
		{qos: 0, packetID: 0, payload: "user-qos0"},
		{qos: 1, packetID: 51, payload: "user-qos1"},
		{qos: 2, packetID: 52, payload: "user-qos2"},
	} {
		err := broker.pushRaw(publishWithProps(tc.qos, tc.packetID, pahoUserProps(), []byte(tc.payload)))
		if err != nil {
			t.Fatalf("push qos %d: %v", tc.qos, err)
		}

		msg := awaitPahoReceive(t, ctx, conn, tc.payload)

		if msg.QoS != tc.qos {
			t.Fatalf("qos %d receive = QoS %d", tc.qos, msg.QoS)
		}

		checkPahoUserProps(t, msg.Props)

		if tc.qos == 1 {
			awaitPahoAck(t, ctx, acks, tc.packetID)
		}
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestPahoUserPropertiesSent is the send slice of Paho
// client_test5.py test_user_properties: publishes the client sends
// at QoS 0, 1, and 2 carry both user property pairs on the wire and
// each publish completes against the scripted broker acks.
//
// Spec: MQTT-5 section 2.2.2 (User Property 0x26, repeatable).
// Paho source: client_test5.py test_user_properties.
func TestPahoUserPropertiesSent(t *testing.T) {
	t.Parallel()

	_, conn, pubs, _ := startPahoSession(t)
	ctx := pahoCtx(t)

	outProps := mqtt.Properties{Extra: map[string]string{"a": "2", "c": "3"}}

	for _, qos := range []byte{0, 1, 2} {
		payload := fmt.Sprintf("out-qos%d", qos)

		err := conn.Publish(ctx, testTopic, qos, false, []byte(payload), outProps)
		if err != nil {
			t.Fatalf("publish qos %d: %v", qos, err)
		}

		select {
		case got := <-pubs:
			if string(got.Payload) != payload || got.QoS != qos {
				t.Fatalf("broker publish qos %d = payload %q qos %d", qos, got.Payload, got.QoS)
			}

			checkPahoUserProps(t, got.Props)
		case <-ctx.Done():
			t.Fatalf("broker never saw client publish qos %d: %v", qos, ctx.Err())
		}
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestPahoPayloadFormatDelivered is the client-receipt slice of Paho
// client_test5.py test_payload_format: publishes carrying Payload
// Format Indicator 1 and a Content Type deliver intact at QoS 0, 1,
// and 2. Concord surfaces user properties only, so both values are
// parsed, validated, and skipped [PIN skip-not-surface]. Paho
// source asserts the receiver sees PayloadFormatIndicator 1 and
// ContentType "My name"; Concord has no fields for them.
//
// Spec: MQTT-5 section 3.3.2.3.1 (Payload Format Indicator) and
// section 3.3.2.3.3 (Content Type).
func TestPahoPayloadFormatDelivered(t *testing.T) {
	t.Parallel()

	broker, conn, _, acks := startPahoSession(t)
	ctx := pahoCtx(t)

	props := concatProps(
		[]byte{propIDPayloadFormat, 0x01},
		concatProps([]byte{propIDContentType}, lpString("My name")),
	)

	for _, tc := range []struct {
		qos      byte
		packetID uint16
		payload  string
	}{
		{qos: 0, packetID: 0, payload: "format-qos0"},
		{qos: 1, packetID: 61, payload: "format-qos1"},
		{qos: 2, packetID: 62, payload: "format-qos2"},
	} {
		err := broker.pushRaw(publishWithProps(tc.qos, tc.packetID, props, []byte(tc.payload)))
		if err != nil {
			t.Fatalf("push qos %d: %v", tc.qos, err)
		}

		msg := awaitPahoReceive(t, ctx, conn, tc.payload)

		if msg.Props.TypeHash != "" || len(msg.Props.Extra) != 0 {
			t.Fatalf("qos %d props = %+v, want empty [PIN foreign props skipped]", tc.qos, msg.Props)
		}

		if tc.qos == 1 {
			awaitPahoAck(t, ctx, acks, tc.packetID)
		}
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestPahoRequestResponseDelivered is the client-receipt slice of
// Paho client_test5.py test_request_response: a request publish
// carrying Response Topic and Correlation Data "334" delivers and is
// acked. Concord cannot originate either property (its Properties
// surface carries user properties only) and does not surface received
// values [PIN skip-not-surface]; routing a response back is caller
// work on the payload, not a Concord property path.
//
// Spec: MQTT-5 section 3.3.2.3.4 (Response Topic) and section
// 3.3.2.3.5 (Correlation Data).
func TestPahoRequestResponseDelivered(t *testing.T) {
	t.Parallel()

	broker, conn, _, acks := startPahoSession(t)
	ctx := pahoCtx(t)

	props := concatProps(
		concatProps([]byte{propIDResponseTopic}, lpString(testTopic)),
		concatProps([]byte{propIDCorrelationData}, lpBytes([]byte("334"))),
	)

	err := broker.pushRaw(publishWithProps(1, 71, props, []byte("request")))
	if err != nil {
		t.Fatalf("push: %v", err)
	}

	msg := awaitPahoReceive(t, ctx, conn, "request")
	awaitPahoAck(t, ctx, acks, 71)

	if msg.Props.TypeHash != "" || len(msg.Props.Extra) != 0 {
		t.Fatalf("props = %+v, want empty [PIN response properties skipped]", msg.Props)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestPahoMessageExpiryReceiptDelivered is the client-receipt slice
// of Paho client_test5.py test_publication_expiry: a QoS 1 publish
// carrying Message Expiry Interval 1 delivers and is acked without
// dropping. Expiring the stored copy and decrementing the interval
// on delivery are server duties, so the offline half of the Paho
// test is broker-only and excluded; Concord skips the value on
// receipt [PIN skip-not-surface].
//
// Spec: MQTT-5 section 3.3.2.3.2 (Message Expiry Interval).
func TestPahoMessageExpiryReceiptDelivered(t *testing.T) {
	t.Parallel()

	broker, conn, _, acks := startPahoSession(t)
	ctx := pahoCtx(t)

	props := []byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x01}

	err := broker.pushRaw(publishWithProps(1, 81, props, []byte("expire-soon")))
	if err != nil {
		t.Fatalf("push: %v", err)
	}

	awaitPahoReceive(t, ctx, conn, "expire-soon")
	awaitPahoAck(t, ctx, acks, 81)

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestPahoPropertyTypeValuesDecode pins the Paho format-level vector
// from mqtt/formats/MQTTV5/test.py testPropertyTypes: one publish
// carrying every property value shape (byte, four-byte integer,
// variable byte integer, binary data, UTF-8 string, string pair)
// with the exact Paho values decodes with the payload and the user
// property intact. Two Paho packer values diverge by spec and stay
// pinned elsewhere: Payload Format Indicator 56 is rejected here
// (only 0 or 1 are legal, covered by TestBadPublishPropValuesDropped)
// and a Topic Alias drops (covered by TestTopicAliasPublishDropped).
//
// Spec: MQTT-5 section 2.2.2 property table (value shapes).
func TestPahoPropertyTypeValuesDecode(t *testing.T) {
	t.Parallel()

	props := concatProps(
		[]byte{propIDPayloadFormat, 0x01},
		// Paho value 108927 as a four byte integer.
		[]byte{propIDMessageExpiry, 0x00, 0x01, 0xA9, 0x8F},
		concatProps([]byte{propIDContentType}, lpString("Content type test")),
		concatProps([]byte{propIDResponseTopic}, lpString(testTopic)),
		concatProps([]byte{propIDCorrelationData}, lpBytes([]byte{4, 6, 6})),
		// Paho value 45678988 as a variable byte integer.
		concatProps([]byte{propIDSubscriptionID}, varintBytes(45678988)),
		userProperty("a property name", "a property value"),
	)

	payload := []byte("typed-payload")
	packet := publishWithProps(1, 7, props, payload)

	decoded, consumed, err := mqtt.DecodePublish(mqtt.Version5, packet)
	if err != nil {
		t.Fatalf("decode paho property types: %v", err)
	}

	if consumed != len(packet) {
		t.Fatalf("consumed = %d, want %d", consumed, len(packet))
	}

	if string(decoded.Payload) != string(payload) {
		t.Fatalf("payload = %q, want %q", decoded.Payload, payload)
	}

	if len(decoded.Props.Extra) != 1 || decoded.Props.Extra["a property name"] != "a property value" {
		t.Fatalf("extra = %v, want the one user property", decoded.Props.Extra)
	}
}
