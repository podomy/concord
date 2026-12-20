// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"errors"
	"testing"
)

// replayPair captures one encoded payload for out-of-order decode.
type replayPair struct {
	header     []byte
	ciphertext []byte
}

// mustEncodePair encodes one payload or fails the test.
func mustEncodePair(t *testing.T, transform *Transform, sender [16]byte, revision uint32, plaintext string) replayPair {
	t.Helper()

	header, ciphertext, err := transform.Encode(sender, 1, revision, []byte(plaintext), nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	return replayPair{header: header, ciphertext: ciphertext}
}

// mustDecodePair decodes one pair expecting success.
func mustDecodePair(t *testing.T, transform *Transform, sender [16]byte, revision uint32, pair replayPair) {
	t.Helper()

	_, err := transform.Decode(sender, 1, revision, pair.header, pair.ciphertext, nil)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
}

// mustRefuseReplayPair decodes one pair expecting ErrReplay.
func mustRefuseReplayPair(t *testing.T, transform *Transform, sender [16]byte, revision uint32, pair replayPair) {
	t.Helper()

	_, err := transform.Decode(sender, 1, revision, pair.header, pair.ciphertext, nil)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("decode replay: err = %v, want ErrReplay", err)
	}
}

// TestTransformReplayWindowSliding pins MED-4 on the Transform
// path: suffixes at or below high minus the window refuse even
// after their seen entry is gone, unseen in-window suffixes accept
// out of order, and exact replays refuse on the window bit.
func TestTransformReplayWindowSliding(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()
	sender := auditSender(0x61)

	err := store.Store(auditMaster(sender, 1, 1))
	if err != nil {
		t.Fatalf("store master: %v", err)
	}

	transform, err := NewTransform(store)
	if err != nil {
		t.Fatalf("new transform: %v", err)
	}

	pairs := make([]replayPair, 5000)
	for i := range pairs {
		pairs[i] = mustEncodePair(t, transform, sender, 1, "window probe")
	}

	// Suffixes allocate sequentially from session 1: index equals
	// suffix for every pair in this test.
	mustDecodePair(t, transform, sender, 1, pairs[0])
	mustDecodePair(t, transform, sender, 1, pairs[4999])
	mustDecodePair(t, transform, sender, 1, pairs[4900])
	mustRefuseReplayPair(t, transform, sender, 1, pairs[4900])

	// Simulate seen-map eviction of suffix 0 (the FIFO bound
	// would drop it under load): the window floor must still
	// refuse it, and the boundary suffix high-4096 refuses even
	// though it was never delivered.
	transform.mu.Lock()
	delete(transform.seen, seenKey(sender, 1, 1, 1, 0))
	transform.mu.Unlock()

	mustRefuseReplayPair(t, transform, sender, 1, pairs[0])
	mustRefuseReplayPair(t, transform, sender, 1, pairs[903])

	// Just inside the window, unseen accepts out of order.
	mustDecodePair(t, transform, sender, 1, pairs[904])
}

// TestTransformReplayReleaseRollback pins failed-open release on
// the window: a tampered ciphertext releases its claim so the
// valid retry of the same suffix still delivers, then replays
// refuse again.
func TestTransformReplayReleaseRollback(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()
	sender := auditSender(0x62)

	err := store.Store(auditMaster(sender, 1, 1))
	if err != nil {
		t.Fatalf("store master: %v", err)
	}

	transform, err := NewTransform(store)
	if err != nil {
		t.Fatalf("new transform: %v", err)
	}

	first := mustEncodePair(t, transform, sender, 1, "first")
	second := mustEncodePair(t, transform, sender, 1, "second")

	mustDecodePair(t, transform, sender, 1, first)

	tampered := append([]byte(nil), second.ciphertext...)
	tampered[0] ^= 0xff

	_, err = transform.Decode(sender, 1, 1, second.header, tampered, nil)
	if err == nil {
		t.Fatalf("tampered decode accepted, want GCM failure")
	}

	if errors.Is(err, ErrReplay) {
		t.Fatalf("tampered decode reported replay, want tag failure: %v", err)
	}

	// The failed claim released: the valid retry delivers.
	mustDecodePair(t, transform, sender, 1, second)
	mustRefuseReplayPair(t, transform, sender, 1, second)
}

// TestTransformReplayWindowIsolation pins cross-stream isolation:
// the same suffix under another sender or revision is a separate
// window and delivers.
func TestTransformReplayWindowIsolation(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()
	sender := auditSender(0x63)
	other := auditSender(0x64)

	err := store.Store(auditMaster(sender, 1, 1))
	if err != nil {
		t.Fatalf("store sender: %v", err)
	}

	err = store.Store(auditMaster(other, 1, 1))
	if err != nil {
		t.Fatalf("store other: %v", err)
	}

	err = store.Store(auditMaster(sender, 1, 2))
	if err != nil {
		t.Fatalf("store revision: %v", err)
	}

	transform, err := NewTransform(store)
	if err != nil {
		t.Fatalf("new transform: %v", err)
	}

	mine := mustEncodePair(t, transform, sender, 1, "mine")
	theirs := mustEncodePair(t, transform, other, 1, "theirs")
	revised := mustEncodePair(t, transform, sender, 2, "revised")

	mustDecodePair(t, transform, sender, 1, mine)
	mustDecodePair(t, transform, other, 1, theirs)
	mustDecodePair(t, transform, sender, 2, revised)

	mustRefuseReplayPair(t, transform, sender, 1, mine)
	mustRefuseReplayPair(t, transform, other, 1, theirs)
	mustRefuseReplayPair(t, transform, sender, 2, revised)
}
