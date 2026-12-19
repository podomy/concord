// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestStringEmptyAndASCIIGolden pins section 1.5.3 strings via
// CONNECT Client Identifier (v5 section 3.1.3.1).
//
// Empty is the zero length field 0x00 0x00: body is proto 6 +
// level 1 + flags 1 + keepalive 2 + props 1 + client id 2 = 13
// (0x0D). ASCII "abc" is 0x00 0x03 plus the three bytes: body
// 6+1+1+2+1+5 = 16 (0x10). Length prefixes are big endian counts
// of UTF-8 bytes, not runes.
func TestStringEmptyAndASCIIGolden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		opts mqtt.ConnectOptions
		want []byte
	}{
		{
			name: "empty",
			opts: mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "", KeepAlive: 60},
			want: []byte{0x10, 0x0D, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x02, 0x00, 0x3C, 0x00, 0x00, 0x00},
		},
		{
			name: "ascii",
			opts: mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "abc", KeepAlive: 30},
			want: []byte{0x10, 0x10, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x02, 0x00, 0x1E, 0x00, 0x00, 0x03, 'a', 'b', 'c'},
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

// TestStringMultibyteUTF8Golden pins multibyte UTF-8 in a topic.
//
// Topic "t/\u00e9/\U0001f600" is 1+1+2+1+4 = 9 UTF-8 bytes:
// 't', '/', C3 A9 (U+00E9 e acute), '/', F0 9F 98 80 (U+1F600).
// String field is 0x00 0x09 plus those 9 bytes (11 total); body
// is 11 + props 1 + payload 1 = 13 (0x0D) under fixed byte 0x30.
// The literal also decodes back to the exact topic string.
func TestStringMultibyteUTF8Golden(t *testing.T) {
	t.Parallel()

	want := []byte{
		0x30, 0x0D,
		0x00, 0x09, 't', '/', 0xC3, 0xA9, '/', 0xF0, 0x9F, 0x98, 0x80,
		0x00, 0x01,
	}

	got, err := mqtt.EncodePublish(mqtt.Version5, "t/\u00e9/\U0001f600", 0, 0, false, mqtt.Properties{}, []byte{0x01})
	requireNoErr(t, "encode publish", err)
	assertPacketEqual(t, "multibyte topic", got, want)

	decoded, _, err := mqtt.DecodePublish(mqtt.Version5, want)
	requireNoErr(t, "decode literal", err)

	if decoded.Topic != "t/\u00e9/\U0001f600" {
		t.Errorf("topic = %q, want t/é/😀 in UTF-8", decoded.Topic)
	}
}

// TestStringMaxLengthGolden pins the section 1.5.3 length cap.
//
// The two byte length caps a string at 65535 bytes. A 65535 byte
// Client Identifier encodes: body is proto 6 + level 1 + flags 1
// + keepalive 2 + props 1 + string field (2 + 65535) = 65548,
// whose Remaining Length varint is 8C 80 04 (12 + 0*128 +
// 4*16384 = 65548) under fixed byte 0x10, for 65552 bytes total;
// the FF FF length sits at offset 15 after the 4 byte header
// and 11 variable header bytes. 65536 bytes must fail at encode.
func TestStringMaxLengthGolden(t *testing.T) {
	t.Parallel()

	got, err := mqtt.EncodeConnect(mqtt.ConnectOptions{
		Version:   mqtt.Version5,
		ClientID:  strings.Repeat("a", 65535),
		KeepAlive: 30,
	})
	requireNoErr(t, "encode max client id", err)

	if len(got) != 65552 || !bytes.Equal(got[:4], []byte{0x10, 0x8C, 0x80, 0x04}) ||
		!bytes.Equal(got[15:17], []byte{0xFF, 0xFF}) || got[17] != 'a' || got[65551] != 'a' {
		t.Errorf("max client id: len %d header %x length field %x first %x last %x, want 65552/108c8004/ffff/61/61",
			len(got), got[:4], got[15:17], got[17], got[65551])
	}

	_, err = mqtt.EncodeConnect(mqtt.ConnectOptions{
		Version:   mqtt.Version5,
		ClientID:  strings.Repeat("a", 65536),
		KeepAlive: 30,
	})
	requireErr(t, "oversize client id", err)
}

// TestStringRejectsInvalidUTF8AndNUL pins section 1.5.3 content
// rules at encode: strings must be valid UTF-8 and must not carry
// the U+0000 null character.
func TestStringRejectsInvalidUTF8AndNUL(t *testing.T) {
	t.Parallel()

	invalid := string([]byte{0xFF, 0xFE})

	_, err := mqtt.EncodeConnect(mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: invalid})
	requireErr(t, "invalid utf-8 client id", err)

	_, err = mqtt.EncodeConnect(mqtt.ConnectOptions{Version: mqtt.Version5, ClientID: "a\x00b"})
	requireErr(t, "nul client id", err)
}
