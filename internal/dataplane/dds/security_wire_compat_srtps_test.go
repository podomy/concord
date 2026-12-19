// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"testing"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// TestSecSRTPSMessageRoundtrip pins whole-message SRTPS seal plus open.
//
// GMAC keeps the inner region verbatim under a tag and GCM encrypts
// it into one SEC_BODY; both must roundtrip byte-identical under the
// same origin-bound AAD and fail closed under tamper and wrong origin.
func TestSecSRTPSMessageRoundtrip(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	var origin [16]byte
	origin[0] = 0xA1
	copy(origin[12:16], participantEntityID[:])

	dataSub, err := rtps.Data{
		WriterID:       rtps.EntityID{0x00, 0x00, 0x02, 0x03},
		SequenceNumber: 3,
		Payload:        []byte("srtps-region-payload"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}

	inner, err := secFrameSubmessage(dataSub)
	if err != nil {
		t.Fatalf("frame inner: %v", err)
	}

	for _, kind := range []uint32{secKindAES256GMAC, secKindAES256GCM} {
		srtpsRoundtripKind(t, kind, key, salt, origin, inner)
	}
}

// srtpsRoundtripKind drives one wire kind through wrap, open, tamper, and wrong-origin checks.
func srtpsRoundtripKind(t *testing.T, kind uint32, key, salt []byte, origin [16]byte, inner []byte) {
	t.Helper()

	lookup := func(transformID, session uint32) ([]byte, []byte, error) {
		return key, salt, nil
	}

	sessionKey := mustSECSessionKey(t, key, salt, 5)

	wrapped, wrapErr := secWrapSRTPSMessage(kind, 1, 5, 11, sessionKey, origin, inner)
	if wrapErr != nil {
		t.Fatalf("wrap kind %d: %v", kind, wrapErr)
	}

	if !bytes.HasPrefix(wrapped, []byte{SecuredSubmessageSRTPSPrefix}) {
		t.Fatalf("kind %d wrapped region lacks SRTPS_PREFIX", kind)
	}

	hdr := rtps.DefaultHeader([12]byte{}).Encode()
	datagram := append(append([]byte(nil), hdr[:]...), wrapped...)

	_, subs, decErr := rtps.DecodeMessage(datagram, nil)
	if decErr != nil {
		t.Fatalf("decode wrapped kind %d: %v", kind, decErr)
	}

	if !secIsSRTPSWrapped(subs) {
		t.Fatalf("kind %d subs not detected as SRTPS-wrapped", kind)
	}

	prefixFramed, frameErr := secFrameSubmessage(subs[0])
	if frameErr != nil {
		t.Fatalf("frame prefix kind %d: %v", kind, frameErr)
	}

	postfixFramed, frameErr := secFrameSubmessage(subs[len(subs)-1])
	if frameErr != nil {
		t.Fatalf("frame postfix kind %d: %v", kind, frameErr)
	}

	bodyRaw, concatErr := secConcatFramedSubs(subs[1 : len(subs)-1])
	if concatErr != nil {
		t.Fatalf("concat body kind %d: %v", kind, concatErr)
	}

	opened, err := secUnwrapSRTPSMessage(prefixFramed, bodyRaw, postfixFramed, origin, lookup)
	if err != nil {
		t.Fatalf("unwrap kind %d: %v", kind, err)
	}

	if !bytes.Equal(opened, inner) {
		t.Fatalf("kind %d roundtrip mismatch", kind)
	}

	srtpsUnwrapMustFail(t, kind, prefixFramed, bodyRaw, postfixFramed, origin, lookup)
}

// srtpsUnwrapMustFail pins tamper and wrong-origin rejection for one wrapped kind.
func srtpsUnwrapMustFail(t *testing.T, kind uint32, prefixFramed, bodyRaw, postfixFramed []byte, origin [16]byte, lookup func(transformID, session uint32) ([]byte, []byte, error)) {
	t.Helper()

	tampered := append([]byte(nil), bodyRaw...)
	tampered[len(tampered)-1] ^= 0xFF

	if _, err := secUnwrapSRTPSMessage(prefixFramed, tampered, postfixFramed, origin, lookup); err == nil {
		t.Fatalf("kind %d tampered unwrap passed, want fail", kind)
	}

	var wrong [16]byte
	wrong[0] = 0xFF
	copy(wrong[12:16], participantEntityID[:])

	if _, err := secUnwrapSRTPSMessage(prefixFramed, bodyRaw, postfixFramed, wrong, lookup); err == nil {
		t.Fatalf("kind %d wrong-origin unwrap passed, want fail", kind)
	}
}
