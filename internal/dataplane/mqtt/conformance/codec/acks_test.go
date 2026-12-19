// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestSubscribeGolden pins MQTT section 3.8 SUBSCRIBE bytes.
//
// Fixed header is type 8 with flags 0010 (0x82). The variable
// header carries the Packet Identifier; v5 adds a one byte 0x00
// Property Length (section 3.8.2) that 3.1.1 omits. Each payload
// item is the filter string plus one subscription options byte:
// [PIN: QoS in bits 1-0 and every upper bit zero, so the byte is
// exactly the QoS value]. Body sizes: v5 with filter "a/b/#" is
// id 2 + props 1 + filter 7 + options 1 = 11 (0x0B); v3 omits the
// props byte for 10 (0x0A).
func TestSubscribeGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		qos     byte
		want    []byte
	}{
		{
			name:    "v5 qos0",
			version: mqtt.Version5,
			qos:     0,
			want:    []byte{0x82, 0x0B, 0x00, 0x09, 0x00, 0x00, 0x05, 'a', '/', 'b', '/', '#', 0x00},
		},
		{
			name:    "v5 qos1",
			version: mqtt.Version5,
			qos:     1,
			want:    []byte{0x82, 0x0B, 0x00, 0x09, 0x00, 0x00, 0x05, 'a', '/', 'b', '/', '#', 0x01},
		},
		{
			name:    "v5 qos2",
			version: mqtt.Version5,
			qos:     2,
			want:    []byte{0x82, 0x0B, 0x00, 0x09, 0x00, 0x00, 0x05, 'a', '/', 'b', '/', '#', 0x02},
		},
		{
			name:    "v3 qos1",
			version: mqtt.Version311,
			qos:     1,
			want:    []byte{0x82, 0x0A, 0x00, 0x09, 0x00, 0x05, 'a', '/', 'b', '/', '#', 0x01},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeSubscribe(tc.version, 9, "a/b/#", tc.qos)
			requireNoErr(t, "encode subscribe", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestUnsubscribeGolden pins MQTT section 3.10 UNSUBSCRIBE bytes.
//
// Fixed header is type 10 with flags 0010 (0xA2); payload is the
// filter string with no options byte. v5 inserts the 0x00 Property
// Length after the Packet Identifier (section 3.10.2). Packet id
// 33 is 0x0021. Bodies: v5 id 2 + props 1 + filter 7 = 10 (0x0A);
// v3 id 2 + filter 7 = 9 (0x09). Both hand-built literals also
// feed DecodeUnsubscribe directly.
func TestUnsubscribeGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		want    []byte
	}{
		{
			name:    "v5",
			version: mqtt.Version5,
			want:    []byte{0xA2, 0x0A, 0x00, 0x21, 0x00, 0x00, 0x05, 'a', '/', 'b', '/', '#'},
		},
		{
			name:    "v3",
			version: mqtt.Version311,
			want:    []byte{0xA2, 0x09, 0x00, 0x21, 0x00, 0x05, 'a', '/', 'b', '/', '#'},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeUnsubscribe(tc.version, 33, "a/b/#")
			requireNoErr(t, "encode unsubscribe", err)
			assertPacketEqual(t, tc.name, got, tc.want)

			id, filter, err := mqtt.DecodeUnsubscribe(tc.version, tc.want)
			requireNoErr(t, "decode literal", err)

			if id != 33 || filter != "a/b/#" {
				t.Errorf("%s: decode = %d %q, want 33 a/b/#", tc.name, id, filter)
			}
		})
	}
}

// TestPubAckFamilyGolden pins PUBACK, PUBREC, PUBREL, PUBCOMP.
//
// Sections 3.4 through 3.7: fixed header types 4, 5, 6, 7 with
// flags 0000 except PUBREL at 0010 (statement MQTT-3.6.1-1). The
// exported encoders take no version and emit the bare two byte
// Packet Identifier body, which is the complete 3.1.1 form and
// the minimal v5 form (implicit success reason, no properties).
// Packet id 0x1234 pins big endian order in every packet.
func TestPubAckFamilyGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		encode func(uint16) ([]byte, error)
		want   []byte
	}{
		{name: "puback", encode: mqtt.EncodePubAck, want: []byte{0x40, 0x02, 0x12, 0x34}},
		{name: "pubrec", encode: mqtt.EncodePubRec, want: []byte{0x50, 0x02, 0x12, 0x34}},
		{name: "pubrel", encode: mqtt.EncodePubRel, want: []byte{0x62, 0x02, 0x12, 0x34}},
		{name: "pubcomp", encode: mqtt.EncodePubComp, want: []byte{0x70, 0x02, 0x12, 0x34}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.encode(0x1234)
			requireNoErr(t, "encode ack", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestUnsubAckGolden pins MQTT section 3.11 UNSUBACK bytes.
//
// v5 (section 3.11.2): Packet Identifier + Property Length 0x00 +
// one Reason Code, so body is 2 + 1 + 1 = 4 (0x04) under fixed
// header 0xB0. Reason 0x11 means no subscription existed.
// 3.1.1 (section 3.11.2.1): the Packet Identifier is the only
// variable header field, so the spec body is 2 bytes (0x02) with
// no reason code at all. The v3 case expects those spec bytes.
func TestUnsubAckGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		reason  byte
		want    []byte
	}{
		{
			name:    "v5 success",
			version: mqtt.Version5,
			reason:  0x00,
			want:    []byte{0xB0, 0x04, 0x12, 0x34, 0x00, 0x00},
		},
		{
			name:    "v5 no subscription",
			version: mqtt.Version5,
			reason:  0x11,
			want:    []byte{0xB0, 0x04, 0x12, 0x34, 0x00, 0x11},
		},
		{
			name:    "v3 spec bare id",
			version: mqtt.Version311,
			reason:  0x00,
			want:    []byte{0xB0, 0x02, 0x12, 0x34},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeUnsubAck(tc.version, 0x1234, tc.reason)
			requireNoErr(t, "encode unsuback", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestPingReqGolden pins PINGREQ (3.1.1 section 3.12, v5
// section 3.12): fixed header 0xC0 with zero Remaining Length,
// which is also the variable byte integer zero vector. The
// encoder is versionless because the packet is identical in both.
func TestPingReqGolden(t *testing.T) {
	t.Parallel()

	assertPacketEqual(t, "pingreq", mqtt.EncodePingReq(), []byte{0xC0, 0x00})
}

// TestDisconnectGolden pins DISCONNECT (section 3.14 both).
//
// 3.1.1 emits the two byte form with zero Remaining Length. v5
// emits Remaining Length 1 with Reason Code 0x00 (Normal
// disconnection) and no property section.
func TestDisconnectGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		want    []byte
	}{
		{name: "v3", version: mqtt.Version311, want: []byte{0xE0, 0x00}},
		{name: "v5", version: mqtt.Version5, want: []byte{0xE0, 0x01, 0x00}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assertPacketEqual(t, tc.name, mqtt.EncodeDisconnect(tc.version), tc.want)
		})
	}
}

// TestAuthGolden pins the v5 AUTH codec (section 4.12).
//
// Body is Reason Code + Property Length 0x00, so reason 0x18
// (Re-authenticate) encodes as F0 02 18 00 and decodes back. The
// one byte body form F0 01 18 (reason only) also decodes to 0x18.
// [PIN codec-only: no session state is driven by these bytes here;
// AUTH exists only on v5 and 3.1.1 fails loudly, see negative.]
func TestAuthGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		reason byte
		want   []byte
	}{
		{name: "continue", reason: 0x00, want: []byte{0xF0, 0x02, 0x00, 0x00}},
		{name: "reauthenticate", reason: 0x18, want: []byte{0xF0, 0x02, 0x18, 0x00}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeAuth(mqtt.Version5, tc.reason)
			requireNoErr(t, "encode auth", err)
			assertPacketEqual(t, tc.name, got, tc.want)

			reason, err := mqtt.DecodeAuth(mqtt.Version5, tc.want)
			requireNoErr(t, "decode literal", err)

			if reason != tc.reason {
				t.Errorf("%s: reason = %#02x, want %#02x", tc.name, reason, tc.reason)
			}
		})
	}

	bare := []byte{0xF0, 0x01, 0x18}

	reason, err := mqtt.DecodeAuth(mqtt.Version5, bare)
	requireNoErr(t, "decode bare auth", err)

	if reason != 0x18 {
		t.Errorf("bare auth reason = %#02x, want 0x18", reason)
	}
}
