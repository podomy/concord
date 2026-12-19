// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestConnectV5MinimalGolden pins MQTT v5 section 3.1 CONNECT bytes.
//
// Fixed header type 1 (0x10); protocol name "MQTT" (section 3.1.2.1)
// and level 5; flags byte 0x02 is Clean Start only and that bit is
// always set [PIN: concord keeps no persistent session]; Keep Alive
// is two byte big endian (section 3.1.2.10); the v5 Property Length
// is the single byte 0x00 [PIN: exactly one zero byte, before the
// Client Identifier]; Client Identifier is a section 1.5.3 string.
func TestConnectV5MinimalGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		opts mqtt.ConnectOptions
		want []byte
	}{
		{
			// Body: proto name 6 + level 1 + flags 1 + keepalive 2
			// + props 1 + client id field 4 = 15 (0x0F).
			name: "minimal",
			opts: mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "c1", KeepAlive: 60},
			want: []byte{0x10, 0x0F, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x02, 0x00, 0x3C, 0x00, 0x00, 0x02, 'c', '1'},
		},
		{
			// Same 15 byte body; keepalive 0xFFFF is two FF bytes.
			name: "keepalive max",
			opts: mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "c1", KeepAlive: 0xFFFF},
			want: []byte{0x10, 0x0F, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x02, 0xFF, 0xFF, 0x00, 0x00, 0x02, 'c', '1'},
		},
		{
			// Flags 0x82 = User Name (0x80) + Clean Start (0x02).
			// Body: 6+1+1+2+1 props +3 client id +3 user name = 17.
			name: "username only",
			opts: mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "c", KeepAlive: 10, Username: "u"},
			want: []byte{0x10, 0x11, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x82, 0x00, 0x0A, 0x00, 0x00, 0x01, 'c', 0x00, 0x01, 'u'},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeConnect(tc.opts)
			requireNoErr(t, "encode connect", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestConnectV5WillAuthGolden pins the full v5 CONNECT payload order.
//
// MQTT v5 section 3.1.3 payload order: Client Identifier, Will
// Properties, Will Topic, Will Message, User Name, Password. Flags
// 0xEE = User Name 0x80 + Password 0x40 + Will Retain 0x20 + Will QoS
// 1 shifted (0x08) + Will Flag 0x04 + Clean Start 0x02, per section
// 3.1.2 Connect Flags. Both property lengths are one 0x00 byte.
func TestConnectV5WillAuthGolden(t *testing.T) {
	t.Parallel()

	opts := mqtt.ConnectOptions{
		Version:      mqtt.Version5,
		ClientID:     "c",
		KeepAlive:    30,
		Username:     "u",
		Password:     []byte("p"),
		WillTopic:    "w/t",
		WillPayload:  []byte{0x01, 0x02},
		WillQoS:      1,
		WillRetained: true,
	}

	// Body: proto 6 + level 1 + flags 1 + keepalive 2 + props 1
	// + client id 3 + will props 1 + will topic 5 + will payload 4
	// + user name 3 + password 3 = 30 (0x1E).
	want := []byte{
		0x10, 0x1E,
		0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0xEE, 0x00, 0x1E, 0x00,
		0x00, 0x01, 'c',
		0x00,
		0x00, 0x03, 'w', '/', 't',
		0x00, 0x02, 0x01, 0x02,
		0x00, 0x01, 'u',
		0x00, 0x01, 'p',
	}

	got, err := mqtt.EncodeConnect(opts)
	requireNoErr(t, "encode connect", err)
	assertPacketEqual(t, "v5 will auth", got, want)
}

// TestConnectV311Golden pins MQTT 3.1.1 section 3.1 CONNECT bytes.
//
// Level 4 (section 3.1.2.2), flags per section 3.1.2.3, Keep Alive
// per section 3.1.2.10, and no property sections anywhere: 3.1.1
// CONNECT has no Property Length fields, so no 0x00 bytes sit
// between Keep Alive and Client Identifier or before Will Topic.
func TestConnectV311Golden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		opts mqtt.ConnectOptions
		want []byte
	}{
		{
			// Body: proto 6 + level 1 + flags 1 + keepalive 2
			// + client id 4 = 14 (0x0E); no props byte.
			name: "minimal",
			opts: mqtt.ConnectOptions{Version: mqtt.Version311, ClientID: "c1", KeepAlive: 60},
			want: []byte{0x10, 0x0E, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3C, 0x00, 0x02, 'c', '1'},
		},
		{
			// Flags 0xEE as in the v5 case. Body: 6+1+1+2
			// + client id 3 + will topic 5 + will payload 4
			// + user name 3 + password 3 = 28 (0x1C).
			name: "will auth",
			opts: mqtt.ConnectOptions{
				Version:      mqtt.Version311,
				ClientID:     "c",
				KeepAlive:    30,
				Username:     "u",
				Password:     []byte("p"),
				WillTopic:    "w/t",
				WillPayload:  []byte{0x01, 0x02},
				WillQoS:      1,
				WillRetained: true,
			},
			want: []byte{
				0x10, 0x1C,
				0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0xEE, 0x00, 0x1E,
				0x00, 0x01, 'c',
				0x00, 0x03, 'w', '/', 't',
				0x00, 0x02, 0x01, 0x02,
				0x00, 0x01, 'u',
				0x00, 0x01, 'p',
			},
		},
		{
			// Flags 0x06 = Will Flag 0x04 + Clean Start 0x02.
			// Empty will message is a zero length binary field
			// (section 1.5.4): trailing 0x00 0x00. Body:
			// 6+1+1+2 + client id 3 + will topic 3 + will
			// payload 2 = 18 (0x12).
			name: "empty will payload",
			opts: mqtt.ConnectOptions{
				Version:     mqtt.Version311,
				ClientID:    "c",
				KeepAlive:   30,
				WillTopic:   "w",
				WillPayload: nil,
			},
			want: []byte{
				0x10, 0x12,
				0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x06, 0x00, 0x1E,
				0x00, 0x01, 'c',
				0x00, 0x01, 'w',
				0x00, 0x00,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := mqtt.EncodeConnect(tc.opts)
			requireNoErr(t, "encode connect", err)
			assertPacketEqual(t, tc.name, got, tc.want)
		})
	}
}

// TestConnectRejectsPasswordWithoutUsername pins MQTT 3.1.1
// section 3.1.2.3 (statement MQTT-3.1.2-22 in the codec comment)
// and the matching v5 section 3.1.2 Connect Flags rule: the
// Password Flag must be 0 when the User Name Flag is 0.
func TestConnectRejectsPasswordWithoutUsername(t *testing.T) {
	t.Parallel()

	for _, version := range []mqtt.Version{mqtt.Version5, mqtt.Version311} {
		_, err := mqtt.EncodeConnect(mqtt.ConnectOptions{
			Version:  version,
			ClientID: "c",
			Password: []byte("p"),
		})
		requireErr(t, "password without username", err)
	}
}

// TestConnectRejectsWillQoS3 pins the reserved Will QoS value 3:
// section 3.1.2.6 (3.1.1) defines only QoS 0, 1, and 2 for the will.
func TestConnectRejectsWillQoS3(t *testing.T) {
	t.Parallel()

	_, err := mqtt.EncodeConnect(mqtt.ConnectOptions{
		Version:   mqtt.Version5,
		ClientID:  "c",
		WillTopic: "w/t",
		WillQoS:   3,
	})
	requireErr(t, "will qos 3", err)
}
