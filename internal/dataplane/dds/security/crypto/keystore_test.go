// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
)

// Restoring the same master never moves the session epoch backward:
// suffixes already emitted under the old epoch must not repeat. The
// lower-session re-store carries the suffix high-water forward, so
// allocation resumes where the old epoch left off instead of
// rewinding to suffix zero under the same (key, session) nonce space.
func TestKeyStoreReStoreKeepsSessionMonotonic(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()
	sender := [16]byte{9}
	mk := func(session uint32) MasterRecord {
		return MasterRecord{
			Sender: sender, KeyID: 7, Revision: 3,
			Kind:      TransformAES256GCM,
			Salt:      bytes.Repeat([]byte{0x01}, 32),
			SenderKey: bytes.Repeat([]byte{0x02}, 32),
			Session:   session,
		}
	}
	if err := store.Store(mk(5)); err != nil {
		t.Fatalf("store: %v", err)
	}
	for i := range 41 {
		_, suffix, err := store.AllocateSuffix(sender, 7, 3)
		if err != nil {
			t.Fatalf("allocate %d: %v", i, err)
		}
		if suffix != uint64(i) {
			t.Fatalf("allocate %d suffix = %d, want %d", i, suffix, i)
		}
	}
	if err := store.Store(mk(1)); err != nil {
		t.Fatalf("re-store: %v", err)
	}
	session, suffix, err := store.AllocateSuffix(sender, 7, 3)
	if err != nil {
		t.Fatalf("allocate after re-store: %v", err)
	}
	if session != 5 {
		t.Fatalf("session = %d, want 5 carried forward", session)
	}
	if suffix != 41 {
		t.Fatalf("suffix = %d, want 41 (high-water carried forward, no rewind)", suffix)
	}
}

// Equal-session re-store never rewinds the suffix: suffixes already
// handed out must not repeat under the same nonce space.
func TestKeyStoreReStoreEqualSessionKeepsSuffix(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()
	sender := [16]byte{9}
	mk := func(session uint32, suffix uint64) MasterRecord {
		return MasterRecord{
			Sender: sender, KeyID: 7, Revision: 3,
			Kind:       TransformAES256GCM,
			Salt:       bytes.Repeat([]byte{0x01}, 32),
			SenderKey:  bytes.Repeat([]byte{0x02}, 32),
			Session:    session,
			NextSuffix: suffix,
		}
	}
	if err := store.Store(mk(5, 41)); err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := store.Store(mk(5, 0)); err != nil {
		t.Fatalf("re-store: %v", err)
	}
	_, suffix, err := store.AllocateSuffix(sender, 7, 3)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if suffix != 41 {
		t.Fatalf("suffix = %d, want 41 (no rewind)", suffix)
	}
}
