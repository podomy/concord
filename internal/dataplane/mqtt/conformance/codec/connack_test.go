// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestConnAckValidGolden pins accepted CONNACK decodes.
//
// Section 3.2 in both versions: fixed header 0x20, flags byte,
// return or reason code 0x00 for success. The v5 body adds the
// 0x00 Property Length (3 bytes total); 3.1.1 stops at 2 bytes.
// [PIN: the session present byte is validated as 0 or 1 but never
// returned by the exported API, so 0 and 1 decode identically.]
func TestConnAckValidGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
	}{
		{name: "v5 no session", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x00, 0x00, 0x00}},
		{name: "v5 session present", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x01, 0x00, 0x00}},
		{name: "v3 no session", version: mqtt.Version311, packet: []byte{0x20, 0x02, 0x00, 0x00}},
		{name: "v3 session present", version: mqtt.Version311, packet: []byte{0x20, 0x02, 0x01, 0x00}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reason, err := mqtt.DecodeConnAck(tc.version, tc.packet)
			requireNoErr(t, "decode connack", err)

			if reason != 0x00 {
				t.Errorf("%s: reason = %#02x, want 0x00", tc.name, reason)
			}
		})
	}
}

// TestConnAckRefusalReasonsPIN pins refusal decoding.
//
// v5 reasons at or above 0x80 are the refusal class of section
// 3.2.2.2 (samples: 0x80 unspecified error, 0x84 unsupported
// protocol version, 0x87 server busy, 0x98 bad user name or
// password); 3.1.1 codes 0x04 and 0x05 come from section 3.2.2.2
// there. [PIN: the exported decoder returns the reason code with
// a nil error by design ("reports the reason code"); the dial
// caller in the session layer converts any nonzero reason into
// an error, so refusal fails the dial there, not in the codec.]
func TestConnAckRefusalReasonsPIN(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		packet  []byte
		reason  byte
	}{
		{name: "v5 0x80", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x00, 0x80, 0x00}, reason: 0x80},
		{name: "v5 0x84", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x00, 0x84, 0x00}, reason: 0x84},
		{name: "v5 0x87", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x00, 0x87, 0x00}, reason: 0x87},
		{name: "v5 0x98", version: mqtt.Version5, packet: []byte{0x20, 0x03, 0x00, 0x98, 0x00}, reason: 0x98},
		{name: "v3 0x04", version: mqtt.Version311, packet: []byte{0x20, 0x02, 0x00, 0x04}, reason: 0x04},
		{name: "v3 0x05", version: mqtt.Version311, packet: []byte{0x20, 0x02, 0x00, 0x05}, reason: 0x05},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reason, err := mqtt.DecodeConnAck(tc.version, tc.packet)
			requireNoErr(t, "decode refusal connack", err)

			if reason != tc.reason {
				t.Errorf("%s: reason = %#02x, want %#02x", tc.name, reason, tc.reason)
			}
		})
	}
}

// TestConnAckV5PropertiesIgnoredPIN pins v5 CONNACK properties.
//
// Hand-built per section 2.2.2 property types and section
// 3.2.2.3: Server Keep Alive 0x13 (two byte, 60), Receive Maximum
// 0x21 (two byte, 10), Maximum Packet Size 0x27 (four byte, 1024),
// Topic Alias Maximum 0x22 (two byte, 5), Assigned Client ID 0x12
// (string "assigned-1", 10 bytes). Sizes 3+3+5+3+13 = 27 (0x1B);
// body is flags 1 + reason 1 + length 1 + 27 = 30 (0x1E).
// [PIN: decode via the exported API succeeds and returns only
// the reason; no property value is returned by DecodeConnAck.
// The session layer may still apply them through its fuller
// internal decode path per section 3.2.2.3.]
func TestConnAckV5PropertiesIgnoredPIN(t *testing.T) {
	t.Parallel()

	packet := []byte{
		0x20, 0x1E, 0x00, 0x00, 0x1B,
		0x13, 0x00, 0x3C,
		0x21, 0x00, 0x0A,
		0x27, 0x00, 0x00, 0x04, 0x00,
		0x22, 0x00, 0x05,
		0x12, 0x00, 0x0A, 'a', 's', 's', 'i', 'g', 'n', 'e', 'd', '-', '1',
	}

	reason, err := mqtt.DecodeConnAck(mqtt.Version5, packet)
	requireNoErr(t, "decode connack with properties", err)

	if reason != 0x00 {
		t.Errorf("reason = %#02x, want 0x00", reason)
	}
}
