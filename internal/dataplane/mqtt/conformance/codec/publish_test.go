// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"bytes"
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestPublishQoSGoldenV5 pins MQTT v5 section 3.3 PUBLISH bytes.
//
// Fixed header is type 3 with DUP bit 3, QoS bits 2-1, RETAIN bit 0
// (section 3.3.1). Topic Name (section 3.3.2.1) is a section 1.5.3
// string; the Packet Identifier (section 3.3.2.2) sits between the
// topic and the v5 Property Length and exists only for QoS above 0;
// the empty property section is the single byte 0x00.
func TestPublishQoSGoldenV5(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		packetID uint16
		qos      byte
		retained bool
		payload  []byte
		want     []byte
		wantQoS  byte
		wantID   uint16
		wantRet  bool
	}{
		{
			// Fixed 0x30. Body: topic 5 + props 1 + payload 2 = 8.
			name:    "qos0",
			payload: []byte{0x01, 0x02},
			want:    []byte{0x30, 0x08, 0x00, 0x03, 'a', '/', 'b', 0x00, 0x01, 0x02},
			wantQoS: 0,
			wantID:  0,
			wantRet: false,
		},
		{
			// Fixed 0x33 = QoS 1 (0x02) + RETAIN (0x01). Body:
			// topic 5 + packet id 2 + props 1 + payload 1 = 9.
			name:     "qos1 retained",
			packetID: 0x1234,
			qos:      1,
			retained: true,
			payload:  []byte{0x09},
			want:     []byte{0x33, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x00, 0x09},
			wantQoS:  1,
			wantID:   0x1234,
			wantRet:  true,
		},
		{
			// Fixed 0x35 = QoS 2 (0x04) + RETAIN (0x01). Body 9.
			name:     "qos2 retained",
			packetID: 0x1234,
			qos:      2,
			retained: true,
			payload:  []byte{0x01},
			want:     []byte{0x35, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x00, 0x01},
			wantQoS:  2,
			wantID:   0x1234,
			wantRet:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodePublish(mqtt.Version5, "a/b", tc.packetID, tc.qos, tc.retained, mqtt.Properties{}, tc.payload)
			requireNoErr(t, "encode publish", err)
			assertPacketEqual(t, tc.name, got, tc.want)

			decoded, used, err := mqtt.DecodePublish(mqtt.Version5, tc.want)
			requireNoErr(t, "decode literal", err)

			if used != len(tc.want) || decoded.Topic != "a/b" || decoded.QoS != tc.wantQoS ||
				decoded.PacketID != tc.wantID || decoded.Retained != tc.wantRet || decoded.Dup ||
				!bytes.Equal(decoded.Payload, tc.payload) {
				t.Errorf("%s decode = %+v used %d, want topic a/b qos %d id %#04x retained %v payload %x",
					tc.name, decoded, used, tc.wantQoS, tc.wantID, tc.wantRet, tc.payload)
			}
		})
	}
}

// TestPublishQoSGoldenV311 pins MQTT 3.1.1 section 3.3 PUBLISH bytes.
//
// Same fixed header layout as v5 (section 3.3.1) but there is no
// property section: the payload follows the topic and the packet
// identifier directly.
func TestPublishQoSGoldenV311(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		packetID uint16
		qos      byte
		retained bool
		payload  []byte
		want     []byte
	}{
		{
			// Fixed 0x30. Body: topic 5 + payload 2 = 7.
			name:    "qos0",
			payload: []byte{0x01, 0x02},
			want:    []byte{0x30, 0x07, 0x00, 0x03, 'a', '/', 'b', 0x01, 0x02},
		},
		{
			// Fixed 0x33. Body: topic 5 + packet id 2 + payload 1 = 8.
			name:     "qos1 retained",
			packetID: 0x1234,
			qos:      1,
			retained: true,
			payload:  []byte{0x09},
			want:     []byte{0x33, 0x08, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x09},
		},
		{
			// Fixed 0x34 = QoS 2 only. Body 8.
			name:     "qos2",
			packetID: 0x1234,
			qos:      2,
			payload:  []byte{0x01},
			want:     []byte{0x34, 0x08, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x01},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodePublish(mqtt.Version311, "a/b", tc.packetID, tc.qos, tc.retained, mqtt.Properties{}, tc.payload)
			requireNoErr(t, "encode publish", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestPublishDupGolden pins the DUP bit (section 3.3.1 bit 3).
//
// QoS 1 DUP fixed byte is 0x3A (DUP 0x08 + QoS 1 0x02); QoS 2 DUP
// with RETAIN is 0x3D (0x08 + 0x04 + 0x01). Bodies match the plain
// QoS 1 and QoS 2 v5 vectors: topic 5 + id 2 + props 1 + payload 1.
func TestPublishDupGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		qos      byte
		retained bool
		payload  []byte
		want     []byte
	}{
		{
			name:    "qos1 dup",
			qos:     1,
			payload: []byte{0x09},
			want:    []byte{0x3A, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x00, 0x09},
		},
		{
			name:     "qos2 dup retained",
			qos:      2,
			retained: true,
			payload:  []byte{0x01},
			want:     []byte{0x3D, 0x09, 0x00, 0x03, 'a', '/', 'b', 0x12, 0x34, 0x00, 0x01},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodePublishDup(mqtt.Version5, "a/b", 0x1234, tc.qos, tc.retained, true, mqtt.Properties{}, tc.payload)
			requireNoErr(t, "encode dup publish", err)
			assertPacketEqual(t, tc.name, got, tc.want)

			decoded, _, err := mqtt.DecodePublish(mqtt.Version5, tc.want)
			requireNoErr(t, "decode literal", err)

			if !decoded.Dup || decoded.QoS != tc.qos {
				t.Errorf("%s decode dup/qos = %+v, want dup qos %d", tc.name, decoded, tc.qos)
			}
		})
	}
}

// TestPublishV5UserPropertiesGolden pins v5 user property encoding.
//
// Production mapping (backend PublishBytes) builds
// Properties{TypeHash: hash} and the codec emits it as a User
// Property (identifier 0x26, section 2.2.2) with key "type-hash"
// plus value, followed by each Extra pair. One Extra entry keeps
// the byte order deterministic here. Property pair sizes: the
// type-hash pair is 1 + (2+9) + (2+2) = 16 bytes; the k/v pair is
// 1 + (2+1) + (2+1) = 7 bytes; section total 23 (0x17). Body:
// topic 5 + property section (1 + 23) + payload 1 = 30 (0x1E).
func TestPublishV5UserPropertiesGolden(t *testing.T) {
	t.Parallel()

	props := mqtt.Properties{TypeHash: "H1", Extra: map[string]string{"k": "v"}}

	want := []byte{
		0x30, 0x1E,
		0x00, 0x03, 'a', '/', 'b',
		0x17,
		0x26, 0x00, 0x09, 't', 'y', 'p', 'e', '-', 'h', 'a', 's', 'h', 0x00, 0x02, 'H', '1',
		0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v',
		0xFF,
	}

	got, err := mqtt.EncodePublish(mqtt.Version5, "a/b", 0, 0, false, props, []byte{0xFF})
	requireNoErr(t, "encode publish", err)
	assertPacketEqual(t, "v5 user properties", got, want)

	decoded, used, err := mqtt.DecodePublish(mqtt.Version5, want)
	requireNoErr(t, "decode literal", err)

	if used != len(want) || decoded.Props.TypeHash != "H1" || decoded.Props.Extra["k"] != "v" ||
		len(decoded.Props.Extra) != 1 || !bytes.Equal(decoded.Payload, []byte{0xFF}) {
		t.Errorf("decode = %+v used %d, want type hash H1 extra k=v payload ff", decoded, used)
	}
}

// TestPublishV311TypeHashDroppedGolden pins the 3.1.1 hash drop.
//
// Section 3.3 in 3.1.1 has no property section, so a TypeHash-only
// Properties value encodes to the bare v3 bytes [PIN: the codec
// comments document this silent drop; Extra pairs instead fail,
// see TestPublishV311ExtraPropsRejected]. Body: topic 5 + payload
// 1 = 6 (0x06).
func TestPublishV311TypeHashDroppedGolden(t *testing.T) {
	t.Parallel()

	want := []byte{0x30, 0x06, 0x00, 0x03, 'a', '/', 'b', 0xFF}

	got, err := mqtt.EncodePublish(mqtt.Version311, "a/b", 0, 0, false,
		mqtt.Properties{TypeHash: "H1"}, []byte{0xFF})
	requireNoErr(t, "encode publish", err)
	assertPacketEqual(t, "v3 type hash dropped", got, want)
}

// TestPublishV311ExtraPropsRejected pins the v3 Extra rejection: a
// caller property that cannot ride 3.1.1 fails loudly instead of
// being dropped silently (section 3.3 has no property section).
func TestPublishV311ExtraPropsRejected(t *testing.T) {
	t.Parallel()

	_, err := mqtt.EncodePublish(mqtt.Version311, "a/b", 0, 0, false,
		mqtt.Properties{Extra: map[string]string{"k": "v"}}, []byte{0xFF})
	requireErr(t, "v3 extra props", err)
}

// TestPublishRemainingLengthBoundaries pins the Remaining Length
// variable byte integer at each width change.
//
// MQTT v5 section 2.1.3 and 3.1.1 section 2.2.2: seven bits per
// byte, least significant group first, high bit set on all but the
// last byte. Topic "t" contributes a 3 byte string field, so
// Remaining Length = 3 + payload length in every case. The 2 MiB
// cases assert the header prefix and total size only.
func TestPublishRemainingLengthBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		payloadLen int
		header     []byte
		remaining  int
	}{
		{
			// 3 + 124 = 127, largest one byte value: 0x7F.
			name:       "127",
			payloadLen: 124,
			header:     []byte{0x30, 0x7F},
			remaining:  127,
		},
		{
			// 3 + 125 = 128: low 7 bits 0 with continuation
			// (0x80), then 1 (0x01): 0 + 1*128.
			name:       "128",
			payloadLen: 125,
			header:     []byte{0x30, 0x80, 0x01},
			remaining:  128,
		},
		{
			// 3 + 16380 = 16383: 127 + 127*128 = 16383.
			name:       "16383",
			payloadLen: 16380,
			header:     []byte{0x30, 0xFF, 0x7F},
			remaining:  16383,
		},
		{
			// 3 + 16381 = 16384: 0 + 0*128 + 1*16384.
			name:       "16384",
			payloadLen: 16381,
			header:     []byte{0x30, 0x80, 0x80, 0x01},
			remaining:  16384,
		},
		{
			// 3 + 2097148 = 2097151: 127 + 127*128
			// + 127*16384 = 2097151, largest three byte value.
			name:       "2097151",
			payloadLen: 2097148,
			header:     []byte{0x30, 0xFF, 0xFF, 0x7F},
			remaining:  2097151,
		},
		{
			// 3 + 2097149 = 2097152: first four byte value,
			// 1 * 2097152 (2^21).
			name:       "2097152",
			payloadLen: 2097149,
			header:     []byte{0x30, 0x80, 0x80, 0x80, 0x01},
			remaining:  2097152,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			checkRemainingLengthCase(t, tc.name, tc.payloadLen, tc.header, tc.remaining)
		})
	}
}

// checkRemainingLengthCase encodes one boundary publish and checks
// its header prefix, total size, and small-case decode round trip.
func checkRemainingLengthCase(t *testing.T, name string, payloadLen int, header []byte, remaining int) {
	t.Helper()

	payload := bytes.Repeat([]byte{0xAB}, payloadLen)

	got, err := mqtt.EncodePublish(mqtt.Version311, "t", 0, 0, false, mqtt.Properties{}, payload)
	requireNoErr(t, "encode publish", err)

	wantLen := len(header) + remaining

	if len(got) != wantLen || !bytes.Equal(got[:len(header)], header) {
		t.Fatalf("%s: len %d prefix %x, want len %d prefix %x",
			name, len(got), got[:len(header)], wantLen, header)
	}

	if got[len(header)+2] != 't' || got[len(got)-1] != 0xAB {
		t.Errorf("%s: topic or trailing payload byte wrong: %x", name,
			[]byte{got[len(header)+2], got[len(got)-1]})
	}

	if remaining > 16384 {
		return
	}

	decoded, used, err := mqtt.DecodePublish(mqtt.Version311, got)
	requireNoErr(t, "decode publish", err)

	if used != len(got) || len(decoded.Payload) != payloadLen {
		t.Errorf("%s: used %d payload %d, want %d/%d",
			name, used, len(decoded.Payload), len(got), payloadLen)
	}
}

// TestVarintZeroAndMaxViaPublicPackets pins the ends of the
// variable byte integer range through public packet headers.
//
// Zero is the single byte 0x00, observed on PINGREQ and the v3
// DISCONNECT (see acks_test.go). The maximum 268435455 encodes as
// FF FF FF 7F (127 + 127*128 + 127*16384 + 127*2097152); a body of
// that size is not allocated, so this asserts the decoder parses
// the four byte maximum and then reports the length mismatch
// against the short body. A five byte encoding exceeds the four
// byte cap of sections 2.1.3 and 2.2.2 and must fail.
func TestVarintZeroAndMaxViaPublicPackets(t *testing.T) {
	t.Parallel()

	// Header claims remaining 268435455, body holds only "t".
	maxPacket := []byte{0x30, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x01, 't'}

	_, used, err := mqtt.DecodePublish(mqtt.Version311, maxPacket)
	requireErr(t, "max varint truncated body", err)

	if used != 0 {
		t.Errorf("max varint used = %d, want 0 on error", used)
	}

	overPacket := []byte{0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00}

	_, _, err = mqtt.DecodePublish(mqtt.Version311, overPacket)
	requireErr(t, "five byte varint", err)
}

// TestPublishNonMinimalRemainingLengthPIN pins decoder leniency.
//
// MQTT v5 section 2.1.3 requires senders to use the minimum number
// of bytes for a Variable Byte Integer. The concord decoder
// accepts longer encodings [PIN: 0x84 0x00 is value 4 in two bytes
// and 0x85 0x00 is value 5; values verified by the decoded topic,
// payload, and consumed count]. Flagged for the session fix round
// if strict receiver rejection is required by section 2.1.3.
func TestPublishNonMinimalRemainingLengthPIN(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
		wantLen int
	}{
		{
			// v3 body: topic 3 + payload 1 = 4, encoded 84 00.
			name:    "v3 two byte four",
			version: mqtt.Version311,
			packet:  []byte{0x30, 0x84, 0x00, 0x00, 0x01, 't', 0x01},
			wantLen: 7,
		},
		{
			// v3 body 4 in four bytes: 84 80 80 00.
			name:    "v3 four byte four",
			version: mqtt.Version311,
			packet:  []byte{0x30, 0x84, 0x80, 0x80, 0x00, 0x00, 0x01, 't', 0x01},
			wantLen: 9,
		},
		{
			// v5 body: topic 3 + props 1 + payload 1 = 5,
			// encoded 85 00.
			name:    "v5 two byte five",
			version: mqtt.Version5,
			packet:  []byte{0x30, 0x85, 0x00, 0x00, 0x01, 't', 0x00, 0x01},
			wantLen: 8,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			decoded, used, err := mqtt.DecodePublish(tc.version, tc.packet)
			requireNoErr(t, "decode non-minimal", err)

			if used != tc.wantLen || decoded.Topic != "t" || !bytes.Equal(decoded.Payload, []byte{0x01}) {
				t.Errorf("%s: decode = %+v used %d, want topic t payload 01 used %d",
					tc.name, decoded, used, tc.wantLen)
			}
		})
	}
}
