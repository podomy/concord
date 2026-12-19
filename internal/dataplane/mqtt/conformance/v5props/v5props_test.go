// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package v5props_test

import (
	"bytes"
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// MQTT v5 PUBLISH property conformance, black-box through the
// exported DecodePublish. The decision under test comes from the
// MQTT v5 section 2.2.2 property table: brokers and proxies may add
// the PUBLISH properties below without concord acting on their
// values, so decode must parse and skip them by their defined value
// shapes instead of dropping the sample. Only the value structure is
// checked (lengths, UTF-8 strings, varint bounds); malformed sections
// and identifiers outside the PUBLISH set remain protocol errors.
// The singleton rules of section 2.2.2 are strict on top of that:
// every PUBLISH property except User Property and Subscription
// Identifier may appear only once, a Subscription Identifier of
// zero is forbidden, and a Payload Format Indicator must be 0 or 1.
// Topic Alias is the exception
// pinned here: concord advertises no Topic Alias Maximum in CONNECT
// (its property section is empty), so it holds no alias mapping and
// an aliased publish drops.

const (
	propIDPayloadFormat     = 0x01
	propIDMessageExpiry     = 0x02
	propIDContentType       = 0x03
	propIDResponseTopic     = 0x08
	propIDCorrelationData   = 0x09
	propIDSubscriptionID    = 0x0B
	propIDSessionExpiry     = 0x11
	propIDReasonString      = 0x1F
	propIDReceiveMaximum    = 0x21
	propIDTopicAlias        = 0x23
	propIDUserProperty      = 0x26
	propIDUnknown           = 0x7F
	testTopic               = "concord/0/rt/chatter"
	conformanceTypeHash     = "RIHS01_conformance"
	conformanceTypeHashLong = "RIHS01_conformance_payload"
)

// lpBytes renders one length prefixed blob (MQTT v5 section 1.5.2).
func lpBytes(raw []byte) []byte {
	out := make([]byte, 2+len(raw))
	out[0] = byte(len(raw) >> 8) //nolint:gosec // G115: test fixtures stay far below the 65535 string ceiling
	out[1] = byte(len(raw))      //nolint:gosec // G115: test fixtures stay far below the 65535 string ceiling
	copy(out[2:], raw)

	return out
}

// lpString renders one length prefixed UTF-8 string.
func lpString(value string) []byte {
	return lpBytes([]byte(value))
}

// varintBytes renders one variable byte integer (MQTT v5 section 1.5.5).
func varintBytes(value uint32) []byte {
	var out []byte

	for {
		enc := byte(value % 128)
		value /= 128

		if value > 0 {
			enc |= 0x80
		}

		out = append(out, enc)

		if value == 0 {
			return out
		}
	}
}

// userProperty renders one user property pair.
func userProperty(key, value string) []byte {
	out := []byte{propIDUserProperty}
	out = append(out, lpString(key)...)
	out = append(out, lpString(value)...)

	return out
}

// concatProps joins property encodings in wire order.
func concatProps(parts ...[]byte) []byte {
	var out []byte

	for _, part := range parts {
		out = append(out, part...)
	}

	return out
}

// buildPublish renders one raw PUBLISH on testTopic around a ready
// property field (leading length varint plus body), for
// malformed-section cases.
func buildPublish(qos byte, packetID uint16, propsField, payload []byte) []byte {
	body := lpString(testTopic)

	if qos != 0 {
		body = append(body, byte(packetID>>8), byte(packetID)) //nolint:gosec // G115: packet id halves always fit in one byte
	}

	body = append(body, propsField...)
	body = append(body, payload...)

	out := []byte{0x30 | (qos << 1)}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling

	return append(out, body...)
}

// publishWithProps renders one raw PUBLISH on testTopic with a well
// formed property section holding props.
func publishWithProps(qos byte, packetID uint16, props, payload []byte) []byte {
	field := varintBytes(uint32(len(props))) //nolint:gosec // G115: test sections stay far below the varint ceiling
	field = append(field, props...)

	return buildPublish(qos, packetID, field, payload)
}

// checkForeignDecoded decodes packet and checks the topic and payload
// survived with no carried properties.
func checkForeignDecoded(t *testing.T, packet, payload []byte) {
	t.Helper()

	decoded, consumed, err := mqtt.DecodePublish(mqtt.Version5, packet)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if consumed != len(packet) {
		t.Fatalf("consumed = %d, want %d", consumed, len(packet))
	}

	if decoded.Topic != testTopic {
		t.Fatalf("topic = %q, want %q", decoded.Topic, testTopic)
	}

	if !bytes.Equal(decoded.Payload, payload) {
		t.Fatalf("payload = %q, want %q", decoded.Payload, payload)
	}

	if decoded.Props.TypeHash != "" || len(decoded.Props.Extra) != 0 {
		t.Fatalf("foreign props carried = %+v, want empty", decoded.Props)
	}
}

// foreignProps returns the tolerated foreign encodings, each keyed by
// the spec clause that defines its value shape.
func foreignProps() map[string][]byte {
	return map[string][]byte{
		// MQTT-5 section 3.3.2.3.1: Byte, 0 unspecified or 1 UTF-8.
		"payload format indicator":          {propIDPayloadFormat, 0x01},
		"payload format indicator zero":     {propIDPayloadFormat, 0x00},
		"message expiry interval":           {propIDMessageExpiry, 0x00, 0x00, 0x00, 0x3C},
		"content type":                      concatProps([]byte{propIDContentType}, lpString("application/json")),
		"response topic":                    concatProps([]byte{propIDResponseTopic}, lpString("concord/0/rt/reply")),
		"correlation data binary":           {propIDCorrelationData, 0x00, 0x03, 0xDE, 0xAD, 0x00},
		"subscription identifier":           concatProps([]byte{propIDSubscriptionID}, varintBytes(42)),
		"subscription identifier multibyte": concatProps([]byte{propIDSubscriptionID}, varintBytes(300)),
		// Paho client_test5.py test_subscribe_identifiers: overlapping
		// subscriptions make the server repeat the Subscription
		// Identifier property (2 and 3); MQTT-5 section 2.2.2 allows
		// it multiple times alongside User Property.
		"subscription identifiers multiple": concatProps(
			[]byte{propIDSubscriptionID}, varintBytes(2),
			[]byte{propIDSubscriptionID}, varintBytes(3),
		),
	}
}

// TestForeignPublishPropsTolerated checks each PUBLISH-valid foreign
// property decodes with the payload intact and no carried metadata.
func TestForeignPublishPropsTolerated(t *testing.T) {
	t.Parallel()

	payload := []byte("hello-conformance")

	for name, props := range foreignProps() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, payload)

			checkForeignDecoded(t, packet, payload)
		})
	}
}

// TestDuplicateSingletonPublishPropsDropped pins the section 2.2.2
// singleton rule: every PUBLISH property except User Property and
// Subscription Identifier may appear only once per packet, so a
// second Content Type (or Payload Format or Message Expiry) is a
// protocol error and the publish drops. Repeated Subscription
// Identifiers stay legal: see the multiple-identifier case in
// TestForeignPublishPropsTolerated.
func TestDuplicateSingletonPublishPropsDropped(t *testing.T) {
	t.Parallel()

	contentType := concatProps([]byte{propIDContentType}, lpString("application/json"))
	payloadFormat := []byte{propIDPayloadFormat, 0x01}
	messageExpiry := []byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x3C}

	cases := map[string][]byte{
		"duplicate content type": concatProps(contentType, contentType),
		"duplicate payload format": concatProps(
			payloadFormat,
			[]byte{propIDPayloadFormat, 0x00},
		),
		"duplicate message expiry": concatProps(messageExpiry, messageExpiry),
		"duplicate after user property": concatProps(
			userProperty("frame", "map"),
			contentType,
			contentType,
		),
	}

	for name, props := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, []byte("data"))

			if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
				t.Fatalf("decode duplicate singleton props succeeded, want drop")
			}
		})
	}
}

// TestBadPublishPropValuesDropped pins the two singleton value
// rules: a Subscription Identifier of zero is forbidden (MQTT-5
// section 3.3.2.3.8) and a Payload Format Indicator must be 0 or 1
// (section 3.3.2.3.1), so both publishes drop.
func TestBadPublishPropValuesDropped(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"subscription identifier zero": concatProps([]byte{propIDSubscriptionID}, varintBytes(0)),
		"payload format two":           {propIDPayloadFormat, 0x02},
		"payload format 0xff":          {propIDPayloadFormat, 0xFF},
	}

	for name, props := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, []byte("data"))

			if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
				t.Fatalf("decode bad prop value succeeded, want drop")
			}
		})
	}
}

// TestDuplicateUserPropertyStillOK pins the repeatable exception to
// the singleton rule: User Property pairs may repeat freely
// (including repeated keys, where the first type-hash wins as
// documented on the decoder) without dropping the publish.
func TestDuplicateUserPropertyStillOK(t *testing.T) {
	t.Parallel()

	props := concatProps(
		userProperty("type-hash", conformanceTypeHash),
		userProperty("frame", "map"),
		userProperty("type-hash", conformanceTypeHashLong),
		userProperty("frame", "map"),
		userProperty("other", "value"),
	)

	packet := publishWithProps(0, 0, props, []byte("data"))

	decoded, consumed, err := mqtt.DecodePublish(mqtt.Version5, packet)
	if err != nil {
		t.Fatalf("decode repeated user properties: %v", err)
	}

	if consumed != len(packet) {
		t.Fatalf("consumed = %d, want %d", consumed, len(packet))
	}

	if decoded.Props.TypeHash != conformanceTypeHash {
		t.Fatalf("type hash = %q, want first %q kept", decoded.Props.TypeHash, conformanceTypeHash)
	}

	if len(decoded.Props.Extra) != 2 || decoded.Props.Extra["frame"] != "map" || decoded.Props.Extra["other"] != "value" {
		t.Fatalf("extra = %v, want frame map plus other value", decoded.Props.Extra)
	}
}

// TestForeignPublishPropsWithUserProps checks foreign properties
// interleaved with user properties: skipping is length accurate in
// both directions and the type hash plus extras survive untouched.
func TestForeignPublishPropsWithUserProps(t *testing.T) {
	t.Parallel()

	props := concatProps(
		[]byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x3C},
		userProperty("type-hash", conformanceTypeHash),
		concatProps([]byte{propIDSubscriptionID}, varintBytes(300)),
		userProperty("frame", "map"),
		concatProps([]byte{propIDContentType}, lpString("application/json")),
		[]byte{propIDPayloadFormat, 0x01},
		[]byte{propIDCorrelationData, 0x00, 0x02, 0xBE, 0xEF},
		concatProps([]byte{propIDResponseTopic}, lpString("concord/0/rt/reply")),
	)

	payload := []byte("interleaved-payload")

	for _, qos := range []byte{1, 2} {
		packet := publishWithProps(qos, 7, props, payload)

		decoded, consumed, err := mqtt.DecodePublish(mqtt.Version5, packet)
		if err != nil {
			t.Fatalf("qos %d decode: %v", qos, err)
		}

		if consumed != len(packet) {
			t.Fatalf("qos %d consumed = %d, want %d", qos, consumed, len(packet))
		}

		if decoded.PacketID != 7 || decoded.QoS != qos {
			t.Fatalf("qos %d id = %d qos = %d, want 7 and %d", qos, decoded.PacketID, decoded.QoS, qos)
		}

		if !bytes.Equal(decoded.Payload, payload) {
			t.Fatalf("qos %d payload = %q, want %q", qos, decoded.Payload, payload)
		}

		if decoded.Props.TypeHash != conformanceTypeHash {
			t.Fatalf("qos %d type hash = %q, want %q", qos, decoded.Props.TypeHash, conformanceTypeHash)
		}

		if len(decoded.Props.Extra) != 1 || decoded.Props.Extra["frame"] != "map" {
			t.Fatalf("qos %d extra = %v, want frame map only", qos, decoded.Props.Extra)
		}
	}
}

// TestTopicAliasPublishDropped pins the alias exception: a two byte
// Topic Alias (MQTT-5 section 3.3.2.3.7) may only be sent by a server
// when the client advertised Topic Alias Maximum in CONNECT. Concord
// advertises none and holds no mapping, so the publish drops even
// though the topic name field is present.
func TestTopicAliasPublishDropped(t *testing.T) {
	t.Parallel()

	alias := []byte{propIDTopicAlias, 0x00, 0x07}

	cases := map[string][]byte{
		"alias alone":        alias,
		"alias after user":   concatProps(userProperty("type-hash", conformanceTypeHashLong), alias),
		"alias before user":  concatProps(alias, userProperty("frame", "map")),
		"alias after expiry": concatProps([]byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x01}, alias),
	}

	for name, props := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, []byte("data"))

			if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
				t.Fatalf("decode alias publish succeeded, want drop")
			}
		})
	}
}

// TestNonPublishPropsDropped pins identifiers outside the PUBLISH
// property set: undefined identifiers have no knowable value length,
// and identifiers defined for other packets MUST NOT appear on
// PUBLISH (MQTT v5 section 2.2.2 table).
func TestNonPublishPropsDropped(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"unknown identifier 0x7f":      {propIDUnknown, 0x00},
		"reserved identifier 0x00":     {0x00},
		"reason string on publish":     concatProps([]byte{propIDReasonString}, lpString("nope")),
		"session expiry on publish":    {propIDSessionExpiry, 0x00, 0x00, 0x00, 0x00},
		"receive maximum on publish":   {propIDReceiveMaximum, 0x00, 0x04},
		"unknown after toleratedprops": concatProps([]byte{propIDPayloadFormat, 0x01}, []byte{propIDUnknown, 0x00}),
		"unknown after user property":  concatProps(userProperty("frame", "map"), []byte{propIDUnknown, 0x00}),
	}

	for name, props := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, []byte("data"))

			if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
				t.Fatalf("decode non-publish props succeeded, want drop")
			}
		})
	}
}

// TestMalformedPublishPropsDropped pins structural failures: the
// property section must stay length accurate, string values must be
// valid UTF-8 without NUL (MQTT v5 section 1.5.3), and variable byte
// integers must fit four bytes (section 1.5.5).
func TestMalformedPublishPropsDropped(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"truncated message expiry":       {propIDMessageExpiry, 0x00, 0x01},
		"truncated payload format":       {propIDPayloadFormat},
		"truncated content type":         {propIDContentType, 0x00, 0x0A, 'a', 'b'},
		"truncated correlation data":     {propIDCorrelationData, 0x00, 0x05, 0x01},
		"truncated response topic":       {propIDResponseTopic, 0x00},
		"bad utf8 content type":          {propIDContentType, 0x00, 0x02, 0xFF, 0xFE},
		"nul in content type":            {propIDContentType, 0x00, 0x02, 'a', 0x00},
		"bad utf8 response topic":        {propIDResponseTopic, 0x00, 0x01, 0xFF},
		"truncated subscription varint":  {propIDSubscriptionID, 0x80},
		"overlong subscription varint":   {propIDSubscriptionID, 0xFF, 0xFF, 0xFF, 0xFF, 0x01},
		"overlong property id varint":    {0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00},
		"truncated user property value":  concatProps([]byte{propIDUserProperty}, lpString("k")),
		"bad utf8 user property key":     concatProps([]byte{propIDUserProperty, 0x00, 0x01, 0xFF}, lpString("v")),
		"truncated after tolerated prop": concatProps([]byte{propIDPayloadFormat, 0x01}, []byte{propIDMessageExpiry, 0x00}),
		"bad utf8 after tolerated prop":  concatProps([]byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x01}, []byte{propIDContentType, 0x00, 0x01, 0xFF}),
	}

	for name, props := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			packet := publishWithProps(0, 0, props, []byte("data"))

			if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
				t.Fatalf("decode malformed props succeeded, want drop")
			}
		})
	}

	// The section length itself overruns the packet: the declared
	// length covers bytes that are not there.
	field := varintBytes(50)
	field = append(field, propIDPayloadFormat, 0x01)

	packet := buildPublish(0, 0, field, []byte("data"))

	if _, _, err := mqtt.DecodePublish(mqtt.Version5, packet); err == nil {
		t.Fatalf("decode overlong section succeeded, want drop")
	}
}

// TestPublish311HasNoProperties pins that 3.1.1 framing is unchanged:
// no property section exists, so nothing foreign can arrive or drop.
func TestPublish311HasNoProperties(t *testing.T) {
	t.Parallel()

	packet, err := mqtt.EncodePublish(mqtt.Version311, testTopic, 0, 0, false, mqtt.Properties{}, []byte("data"))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	decoded, consumed, err := mqtt.DecodePublish(mqtt.Version311, packet)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if consumed != len(packet) {
		t.Fatalf("consumed = %d, want %d", consumed, len(packet))
	}

	if string(decoded.Payload) != "data" {
		t.Fatalf("payload = %q, want data", decoded.Payload)
	}

	if decoded.Props.TypeHash != "" || len(decoded.Props.Extra) != 0 {
		t.Fatalf("v3 props = %+v, want empty", decoded.Props)
	}
}
