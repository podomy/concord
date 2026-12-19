// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/transport"
)

// testCursorStore opens an isolated bbolt cursor store for store unit tests.
func testCursorStore(t *testing.T) CursorStore {
	t.Helper()
	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "bbolt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Errorf("close kv: %v", err)
		}
	})
	return NewCursorStore(kv)
}

// Loading from a fresh database yields an empty set, not an error.
func TestCursorStoreLoadEmpty(t *testing.T) {
	t.Parallel()

	cursorStore := testCursorStore(t)
	got, err := cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("len = %d, want 0", len(got))
	}
}

// Saved cursors survive through a new store instance on the same database:
// the restart path.
func TestCursorStoreSaveLoadRoundtrip(t *testing.T) {
	t.Parallel()

	cursorStore := testCursorStore(t)
	a, b := uuid.New(), uuid.New()
	markA, markB := uuid.NewString(), uuid.NewString()
	if err := cursorStore.save(a, markA); err != nil {
		t.Fatal(err)
	}
	if err := cursorStore.save(b, markB); err != nil {
		t.Fatal(err)
	}

	got, err := cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.lookup(a) != markA || got.lookup(b) != markB {
		t.Fatalf("loaded = %v", got)
	}
}

// Overwrite replaces, remove drops; removing a missing peer is not an error.
func TestCursorStoreOverwriteAndRemove(t *testing.T) {
	t.Parallel()

	cursorStore := testCursorStore(t)
	peer := uuid.New()
	oldMark, newMark := uuid.NewString(), uuid.NewString()
	if err := cursorStore.save(peer, oldMark); err != nil {
		t.Fatal(err)
	}
	if err := cursorStore.save(peer, newMark); err != nil {
		t.Fatal(err)
	}
	got, err := cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.lookup(peer) != newMark {
		t.Fatalf("cursor = %q, want %q", got.lookup(peer), newMark)
	}
	if err := cursorStore.remove(peer); err != nil {
		t.Fatal(err)
	}
	if err := cursorStore.remove(uuid.New()); err != nil {
		t.Fatal(err)
	}
	got, err = cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[peer]; ok {
		t.Fatal("removed peer still present")
	}
}

// Advance and save accept only UUID-shaped cursors (the transport
// contract): garbage, empty, and nil-UUID values never overwrite a
// good cursor, and valid non-canonical forms store canonicalized.
func TestCursorValidationRejectsMalformed(t *testing.T) {
	t.Parallel()

	peer := uuid.New()
	set := newCursorSet()
	good := uuid.New()
	if !set.advance(peer, good.String()) {
		t.Fatal("advance valid cursor refused")
	}
	for _, bad := range []string{"", "mark-a", uuid.Nil.String(), "not-a-uuid-at-all", good.String() + "x"} {
		if set.advance(peer, bad) {
			t.Fatalf("advance(%q) accepted, want rejection", bad)
		}
		if set.lookup(peer) != good.String() {
			t.Fatalf("cursor after advance(%q) = %q, want unchanged %q", bad, set.lookup(peer), good.String())
		}
	}
	// Non-canonical valid UUID forms canonicalize on store.
	other := uuid.New()
	if !set.advance(peer, "{"+other.String()+"}") {
		t.Fatal("advance braced UUID refused")
	}
	if set.lookup(peer) != other.String() {
		t.Fatalf("canonical cursor = %q, want %q", set.lookup(peer), other.String())
	}

	store := testCursorStore(t)
	for _, bad := range []string{"", "mark-a", uuid.Nil.String()} {
		if err := store.save(peer, bad); err == nil {
			t.Fatalf("save(%q) succeeded, want error", bad)
		}
	}
}

// Concurrent lookup and advance on one shared cursor set (one
// goroutine per peer in a tick) must not race the map: each peer's
// final cursor is its own last advance. Run under -race this is the
// cursorMu regression test.
func TestCursorSetConcurrentAdvanceLookup(t *testing.T) {
	t.Parallel()

	const workers = 8
	const rounds = 100
	set := newCursorSet()
	peers := make([]uuid.UUID, workers)
	lasts := make([]string, workers)
	for i := range peers {
		peers[i] = uuid.New()
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for range rounds {
				next := uuid.NewString()
				if !set.advance(peers[w], next) {
					t.Errorf("advance(%q) refused", next)
					return
				}
				lasts[w] = next
				// A racing lookup on another peer must be safe even
				// while it may still observe an empty cursor.
				_ = set.lookup(peers[(w+1)%workers])
			}
		}(w)
	}
	wg.Wait()
	for w := range workers {
		if got := set.lookup(peers[w]); got != lasts[w] {
			t.Fatalf("peer %d cursor = %q, want own last advance %q", w, got, lasts[w])
		}
	}
}

// memoryCursorStore is an in-memory CursorStore for pull-loop tests: no
// database, no disk, hermetic by construction.
type memoryCursorStore struct {
	mu      sync.Mutex
	cursors cursorSet
}

// newMemoryCursorStore creates an empty in-memory cursor store.
func newMemoryCursorStore() *memoryCursorStore {
	return &memoryCursorStore{cursors: newCursorSet()}
}

// load returns a copy of the stored cursors.
func (m *memoryCursorStore) load() (cursorSet, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := newCursorSet()
	maps.Copy(out, m.cursors)
	return out, nil
}

// save stores peer's cursor.
func (m *memoryCursorStore) save(peer uuid.UUID, cursor string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.cursors[peer] = cursor
	return nil
}

// remove drops peer's cursor. A missing entry is not an error.
func (m *memoryCursorStore) remove(peer uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.cursors, peer)
	return nil
}

// A successful syncOne persists the advanced cursor through the store.
func TestSyncOnePersistsCursor(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.10:7946")
	ev := mustEvent()
	fake := &fakeSyncer{
		resp: transport.SyncResponse{
			NextCursor: ev.ID.String(),
			Events:     []journal.Event{ev},
		},
	}
	cursorStore := newMemoryCursorStore()
	j := &memJournal{}
	state := pullState{
		syncer:      fake,
		journal:     j,
		byID:        &journalIndex{j: j},
		port:        8443,
		cursors:     newCursorSet(),
		cursorStore: cursorStore,
	}

	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success")
	}
	got, err := cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.lookup(peerID) != ev.ID.String() {
		t.Fatalf("persisted = %q, want %q", got.lookup(peerID), ev.ID.String())
	}
}

// A failed apply advances neither the memory cursor nor the store.
func TestSyncOneFailedApplyPersistsNothing(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.10:7946")
	cursorStore := newMemoryCursorStore()
	j := &memJournal{}
	state := pullState{
		syncer:      &fakeSyncer{resp: transport.SyncResponse{NextCursor: "w", Events: []journal.Event{mustEvent()}}},
		journal:     j,
		byID:        &brokenIndex{},
		port:        8443,
		cursors:     newCursorSet(),
		cursorStore: cursorStore,
	}

	if syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected failure")
	}
	got, err := cursorStore.load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("store = %v, want empty", got)
	}
}

// brokenIndex fails every lookup, forcing ApplyEvents to fail.
type brokenIndex struct{}

// Get always returns an error.
func (brokenIndex) Get(_ context.Context, _ uuid.UUID) (*journal.Event, error) {
	return nil, errors.New("broken index") //nolint:wrapcheck // plain error, no wrap target
}
