// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
)

// pinEvent builds a peer.keypinned event for tests.
func pinEvent(nodeID uuid.UUID, pub []byte, generation uint64) journal.Event {
	payload, err := json.Marshal(KeyPin{NodeID: nodeID, PublicKey: pub, Generation: generation})
	if err != nil {
		panic(err)
	}
	return journal.Event{ID: uuid.New(), Type: EventTypePeerKeyPinned, NodeID: uuid.New(), Payload: payload}
}

func TestPinnedKeysFirstPinSticks(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()
	id := uuid.New()
	pub := bytes.Repeat([]byte{0x07}, 32)

	if err := view.Apply(ctx, pinEvent(id, pub, 0)); err != nil {
		t.Fatalf("apply pin: %v", err)
	}

	got, err := view.Get(ctx, id)
	if err != nil {
		t.Fatalf("get pin: %v", err)
	}
	if got == nil {
		t.Fatal("expected pin, got none")
	}
	if !bytes.Equal(got.PublicKey, pub) || got.Generation != 0 {
		t.Fatalf("pin = %+v, want gen 0 test key", got)
	}
}

func TestPinnedKeysHigherGenerationReplaces(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()
	id := uuid.New()

	if err := view.Apply(ctx, pinEvent(id, bytes.Repeat([]byte{0x07}, 32), 0)); err != nil {
		t.Fatalf("apply gen 0: %v", err)
	}
	if err := view.Apply(ctx, pinEvent(id, bytes.Repeat([]byte{0x08}, 32), 1)); err != nil {
		t.Fatalf("apply gen 1: %v", err)
	}

	got, err := view.Get(ctx, id)
	if err != nil {
		t.Fatalf("get pin: %v", err)
	}
	if got.Generation != 1 || !bytes.Equal(got.PublicKey, bytes.Repeat([]byte{0x08}, 32)) {
		t.Fatalf("pin = %+v, want gen 1 key", got)
	}
}

func TestPinnedKeysSameGenerationKeepsExisting(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()
	id := uuid.New()
	first := bytes.Repeat([]byte{0x07}, 32)

	if err := view.Apply(ctx, pinEvent(id, first, 0)); err != nil {
		t.Fatalf("apply first: %v", err)
	}
	if err := view.Apply(ctx, pinEvent(id, bytes.Repeat([]byte{0x08}, 32), 0)); err != nil {
		t.Fatalf("apply second: %v", err)
	}

	got, err := view.Get(ctx, id)
	if err != nil {
		t.Fatalf("get pin: %v", err)
	}
	if !bytes.Equal(got.PublicKey, first) {
		t.Fatal("same-generation pin replaced the first pin")
	}
}

func TestPinnedKeysLowerGenerationIgnored(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()
	id := uuid.New()

	if err := view.Apply(ctx, pinEvent(id, bytes.Repeat([]byte{0x08}, 32), 1)); err != nil {
		t.Fatalf("apply gen 1: %v", err)
	}
	if err := view.Apply(ctx, pinEvent(id, bytes.Repeat([]byte{0x07}, 32), 0)); err != nil {
		t.Fatalf("apply gen 0: %v", err)
	}

	got, err := view.Get(ctx, id)
	if err != nil {
		t.Fatalf("get pin: %v", err)
	}
	if got.Generation != 1 {
		t.Fatalf("generation = %d, want 1", got.Generation)
	}
}

func TestPinnedKeysIgnoresOtherTypes(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()

	event := journal.Event{ID: uuid.New(), Type: EventTypeWorkloadSpec, NodeID: uuid.New()}
	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply other type: %v", err)
	}

	got, err := view.Get(ctx, uuid.New())
	if err != nil {
		t.Fatalf("get pin: %v", err)
	}
	if got != nil {
		t.Fatalf("expected no pin, got %+v", got)
	}
}

func TestPinnedKeysRejectsShortKey(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))

	id := uuid.New()
	if err := view.Apply(context.Background(), pinEvent(id, []byte("short"), 0)); err == nil {
		t.Fatal("short key apply succeeded, want error")
	}
	if got, err := view.Get(context.Background(), id); err != nil || got != nil {
		t.Fatalf("get = %+v, %v after short key, want nothing stored", got, err)
	}
}

// A generation past the cap fails at apply and at payload validation, so
// no path records or replays it as a stuck pin.
func TestPinnedKeysRejectsOverMaxGeneration(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	id := uuid.New()
	pub := bytes.Repeat([]byte{0x07}, 32)
	over := uint64(MaxPinGeneration) + 1

	event := pinEvent(id, pub, over)
	if err := view.Apply(context.Background(), event); err == nil {
		t.Fatal("over-max generation apply succeeded, want error")
	}
	if got, err := view.Get(context.Background(), id); err != nil || got != nil {
		t.Fatalf("get = %+v, %v after over-max pin, want nothing stored", got, err)
	}
	if err := ValidatePayload(EventTypePeerKeyPinned, event.Payload); err == nil {
		t.Fatal("over-max generation ValidatePayload succeeded, want error")
	}
}

// fakePinReader serves a fixed event slice as a journal reader for
// rebuild tests.
type fakePinReader struct {
	events []journal.Event
	idx    int
}

// Read returns the next queued event, or io.EOF at the end.
func (r *fakePinReader) Read(_ context.Context) (*journal.Event, error) {
	if r.idx >= len(r.events) {
		return nil, io.EOF
	}
	ev := r.events[r.idx]
	r.idx++
	return &ev, nil
}

// Close is a no-op for the fake reader.
func (r *fakePinReader) Close() error { return nil }

// Regression: a pre-validation journal line carrying an over-max
// generation (or another shape-invalid pin) must not fail Rebuild.
// Replay skips it, stores nothing for that node, and still replays the
// valid pins around it; live Apply stays strict (covered above).
func TestPinnedKeysRebuildSkipsInvalidPins(t *testing.T) {
	t.Parallel()

	view := NewPinnedKeys(testKVStore(t))
	ctx := context.Background()

	goodA := uuid.New()
	overMax := uuid.New()
	shortKey := uuid.New()
	goodD := uuid.New()
	pub := bytes.Repeat([]byte{0x07}, 32)

	reader := &fakePinReader{events: []journal.Event{
		pinEvent(goodA, pub, 0),
		pinEvent(overMax, pub, uint64(MaxPinGeneration)+1),
		pinEvent(shortKey, []byte("short"), 0),
		pinEvent(uuid.Nil, pub, 0),
		pinEvent(goodD, pub, 1),
	}}
	if err := view.Rebuild(ctx, reader); err != nil {
		t.Fatalf("rebuild with invalid pins: %v", err)
	}

	for _, tc := range []struct {
		id   uuid.UUID
		want bool
	}{
		{goodA, true},
		{overMax, false},
		{shortKey, false},
		{goodD, true},
	} {
		got, err := view.Get(ctx, tc.id)
		if err != nil {
			t.Fatalf("get %s: %v", tc.id, err)
		}
		if tc.want && got == nil {
			t.Fatalf("node %s: want pin after rebuild, got none", tc.id)
		}
		if !tc.want && got != nil {
			t.Fatalf("node %s: invalid pin stored after rebuild: %+v", tc.id, got)
		}
	}
}
