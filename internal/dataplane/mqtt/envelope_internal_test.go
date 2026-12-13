// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func encodeTestEnvelope(typeName string, payload []byte) []byte {
	out := make([]byte, 0, 4+len(typeName)+len(payload))
	var name [4]byte
	binary.BigEndian.PutUint32(name[:], uint32(len(typeName))) //nolint:gosec // test fixture names are tiny
	out = append(out, name[:]...)
	out = append(out, typeName...)
	return append(out, payload...)
}

// Oversized envelopes fail closed on decode, mirroring the publish-side
// bounds: a malicious broker cannot make TakeBytes allocate past the
// envelope caps.
func TestDecodeEnvelopeRejectsOversize(t *testing.T) {
	t.Parallel()

	if _, _, err := decodeEnvelope(encodeTestEnvelope(strings.Repeat("t", maxEnvelopeTypeLen+1), []byte{0x01})); err == nil {
		t.Fatal("oversize type name accepted")
	}
	if _, _, err := decodeEnvelope(encodeTestEnvelope("t", bytes.Repeat([]byte{0x01}, maxEnvelopePayload+1))); err == nil {
		t.Fatal("oversize payload accepted")
	}
}

// Well-formed envelopes round-trip, including the empty-payload form
// that decodes to nil.
func TestDecodeEnvelopeRoundTrip(t *testing.T) {
	t.Parallel()

	typ, payload, err := decodeEnvelope(encodeTestEnvelope("std_msgs__msg__String", []byte{0x05}))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if typ != "std_msgs__msg__String" || len(payload) != 1 || payload[0] != 0x05 {
		t.Fatalf("round trip = %q %x", typ, payload)
	}
	if _, payload, err := decodeEnvelope(encodeTestEnvelope("t", nil)); err != nil || payload != nil {
		t.Fatalf("empty = %v %v, want nil payload", payload, err)
	}
}

// Full in-memory queues evict oldest first and count every eviction, so
// Backend.Dropped observes memory pressure instead of silent loss.
func TestMemoryConnEvictionsCounted(t *testing.T) {
	t.Parallel()

	conn := newMemoryConn()
	ctx := context.Background()
	for i := range maxNetQueue + 7 {
		if err := conn.Publish(ctx, "concord/0/rt/a", 0, false, []byte{0x01}, Properties{}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if got := conn.Dropped(); got != 7 {
		t.Fatalf("Dropped() = %d, want 7", got)
	}
}

// ackWaitCtx bounds only deadline-less waits: callers with their own
// deadline keep it, Background gets the ack timeout.
func TestAckWaitCtxBoundsOnlyDeadlineless(t *testing.T) {
	t.Parallel()

	ctx, cancel := ackWaitCtx(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("expected deadline on Background-derived context")
	}
	if time.Until(deadline) <= 0 || time.Until(deadline) > ackWaitTimeout {
		t.Fatalf("deadline = %v, want within %v", deadline, ackWaitTimeout)
	}

	inner, innerCancel := context.WithTimeout(context.Background(), time.Minute)
	defer innerCancel()
	kept, cancelKept := ackWaitCtx(inner)
	defer cancelKept()
	if kept != inner {
		t.Fatal("context with deadline must pass through unchanged")
	}
}

// Close counts queued samples as dropped so close-after-publish never
// loses bytes silently.
func TestMemoryConnCloseCountsQueued(t *testing.T) {
	t.Parallel()

	conn := newMemoryConn()
	ctx := context.Background()
	for i := range 5 {
		if err := conn.Publish(ctx, "concord/0/rt/a", 0, false, []byte{0x01}, Properties{}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got := conn.Dropped(); got != 5 {
		t.Fatalf("Dropped() = %d, want 5", got)
	}
}
