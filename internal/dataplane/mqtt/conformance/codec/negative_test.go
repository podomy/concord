// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestPublishRejectsQoS3Golden pins reserved QoS value 3.
//
// Section 3.3.1 reserves QoS bits 11; both encoder and decoder
// must fail. Decode packets are hand-built: fixed 0x36 (type 3 +
// QoS 3 shifted), topic "a"; v5 body is topic 3 + props 1 +
// payload 1 = 5, v3 body is topic 3 + payload 1 = 4.
func TestPublishRejectsQoS3Golden(t *testing.T) {
	t.Parallel()

	for _, version := range []mqtt.Version{mqtt.Version5, mqtt.Version311} {
		_, err := mqtt.EncodePublish(version, "a", 1, 3, false, mqtt.Properties{}, []byte{0x01})
		requireErr(t, "encode qos3", err)
	}

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "decode v5", version: mqtt.Version5, packet: []byte{0x36, 0x05, 0x00, 0x01, 'a', 0x00, 0x01}},
		{name: "decode v3", version: mqtt.Version311, packet: []byte{0x36, 0x04, 0x00, 0x01, 'a', 0x01}},
	}

	for _, tc := range cases {
		_, _, err := mqtt.DecodePublish(tc.version, tc.packet)
		requireErr(t, tc.name, err)
	}
}

// TestPublishRejectsDupQoS0Golden pins DUP at QoS 0.
//
// Statement MQTT-3.3.1-2 requires the DUP flag to be 0 for every
// QoS 0 PUBLISH. Fixed byte 0x38 is type 3 + DUP (0x08) with QoS
// 0; hand-built bodies mirror the QoS 3 case sizes.
func TestPublishRejectsDupQoS0Golden(t *testing.T) {
	t.Parallel()

	_, err := mqtt.EncodePublishDup(mqtt.Version5, "a", 0, 0, false, true, mqtt.Properties{}, []byte{0x01})
	requireErr(t, "encode dup qos0", err)

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "decode v5", version: mqtt.Version5, packet: []byte{0x38, 0x05, 0x00, 0x01, 'a', 0x00, 0x01}},
		{name: "decode v3", version: mqtt.Version311, packet: []byte{0x38, 0x04, 0x00, 0x01, 'a', 0x01}},
	}

	for _, tc := range cases {
		_, _, err := mqtt.DecodePublish(tc.version, tc.packet)
		requireErr(t, tc.name, err)
	}
}

// TestPublishRejectsZeroPacketIDGolden pins section 2.3.1: a
// Packet Identifier must not be 0 whenever one is present.
//
// Hand-built decodes: v5 QoS 1 fixed 0x32, body topic 3 + id 2 +
// props 1 + payload 1 = 7 with id bytes 00 00; v3 QoS 2 fixed
// 0x34, body topic 3 + id 2 + payload 1 = 6 with id 00 00.
func TestPublishRejectsZeroPacketIDGolden(t *testing.T) {
	t.Parallel()

	for _, qos := range []byte{1, 2} {
		_, err := mqtt.EncodePublish(mqtt.Version5, "a", 0, qos, false, mqtt.Properties{}, []byte{0x01})
		requireErr(t, "encode zero id", err)
	}

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "decode v5 qos1", version: mqtt.Version5, packet: []byte{0x32, 0x07, 0x00, 0x01, 'a', 0x00, 0x00, 0x00, 0x01}},
		{name: "decode v3 qos2", version: mqtt.Version311, packet: []byte{0x34, 0x06, 0x00, 0x01, 'a', 0x00, 0x00, 0x01}},
	}

	for _, tc := range cases {
		_, _, err := mqtt.DecodePublish(tc.version, tc.packet)
		requireErr(t, tc.name, err)
	}
}

// TestPublishRejectsEmptyTopicGolden pins section 4.7.3 topic
// rules: a Topic Name must contain at least one character.
//
// Encode rejects the empty string; hand-built decodes carry the
// zero length topic field (v5 body 2 + props 1 = 3, v3 body 2).
func TestPublishRejectsEmptyTopicGolden(t *testing.T) {
	t.Parallel()

	for _, version := range []mqtt.Version{mqtt.Version5, mqtt.Version311} {
		_, err := mqtt.EncodePublish(version, "", 0, 0, false, mqtt.Properties{}, []byte{0x01})
		requireErr(t, "encode empty topic", err)
	}

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "decode v5", version: mqtt.Version5, packet: []byte{0x30, 0x03, 0x00, 0x00, 0x00}},
		{name: "decode v3", version: mqtt.Version311, packet: []byte{0x30, 0x02, 0x00, 0x00}},
	}

	for _, tc := range cases {
		_, _, err := mqtt.DecodePublish(tc.version, tc.packet)
		requireErr(t, tc.name, err)
	}
}

// TestTrailingBytesRejectedViaExportedDecoders pins trailing
// byte rejection where an exported decoder exists.
//
// A v3 CONNACK body is exactly 2 bytes (section 3.2.2), so the
// three byte body fails; UNSUBSCRIBE decoders reject bytes after
// the single filter (v5 body id 2 + props 1 + filter 3 + stray
// 1 = 7, v3 body 6). PUBACK family trailing rejection lives in
// an unexported checker and is not reachable through the
// exported API, so it is covered by the internal suite only.
func TestTrailingBytesRejectedViaExportedDecoders(t *testing.T) {
	t.Parallel()

	_, err := mqtt.DecodeConnAck(mqtt.Version311, []byte{0x20, 0x03, 0x00, 0x00, 0x00})
	requireErr(t, "v3 connack trailing byte", err)

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "unsubscribe v5", version: mqtt.Version5, packet: []byte{0xA2, 0x07, 0x00, 0x09, 0x00, 0x00, 0x01, 'a', 0xFF}},
		{name: "unsubscribe v3", version: mqtt.Version311, packet: []byte{0xA2, 0x06, 0x00, 0x09, 0x00, 0x01, 'a', 0xFF}},
	}

	for _, tc := range cases {
		_, _, err := mqtt.DecodeUnsubscribe(tc.version, tc.packet)
		requireErr(t, tc.name, err)
	}
}

// TestEncodeRejectsZeroPacketIDGolden pins section 2.3.1 on the
// remaining id carrying encoders: ack plus subscribe packets
// with id 0 must fail at encode.
func TestEncodeRejectsZeroPacketIDGolden(t *testing.T) {
	t.Parallel()

	_, err := mqtt.EncodePubAck(0)
	requireErr(t, "puback", err)

	_, err = mqtt.EncodePubRec(0)
	requireErr(t, "pubrec", err)

	_, err = mqtt.EncodePubRel(0)
	requireErr(t, "pubrel", err)

	_, err = mqtt.EncodePubComp(0)
	requireErr(t, "pubcomp", err)

	_, err = mqtt.EncodeUnsubAck(mqtt.Version5, 0, 0x00)
	requireErr(t, "unsuback", err)

	_, err = mqtt.EncodeSubscribe(mqtt.Version5, 0, "a/b/#", 0)
	requireErr(t, "subscribe", err)

	_, err = mqtt.EncodeUnsubscribe(mqtt.Version5, 0, "a/b/#")
	requireErr(t, "unsubscribe", err)
}

// TestAuthRejectsV311Golden pins section 4.12 scope: AUTH is a v5
// packet, so both encode and decode fail loudly on 3.1.1.
func TestAuthRejectsV311Golden(t *testing.T) {
	t.Parallel()

	_, err := mqtt.EncodeAuth(mqtt.Version311, 0x00)
	requireErr(t, "encode auth v3", err)

	_, err = mqtt.DecodeAuth(mqtt.Version311, []byte{0xF0, 0x02, 0x00, 0x00})
	requireErr(t, "decode auth v3", err)
}
