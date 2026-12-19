// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"fmt"
	"sync"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"github.com/podomy/concord/internal/kvstore"
)

// cursorSet holds one sync cursor per peer: the id of the last journal
// event already pulled from that peer. A missing key means nothing has
// been pulled yet, so the next pull starts from the peer's first event.
//
// The set lives in process memory only. A restart starts from empty
// cursors and re-pulls from event zero; idempotent apply by event id
// discards the overlap. See docs/cursors.md for the full mechanics.
type cursorSet map[uuid.UUID]string

// cursorMu guards every cursorSet map. Tick pulls run one goroutine
// per peer, so concurrent lookups and advances (even for distinct
// peers updating a shared map) must not race the map. The startup
// load builds its map locally before the loop starts, and bbolt
// save/remove touch the database (serialized by bbolt) rather than
// the map, so neither needs cursorMu.
var cursorMu sync.Mutex

// newCursorSet creates an empty per-peer cursor set.
func newCursorSet() cursorSet {
	return cursorSet{}
}

// lookup returns the stored cursor for peer, or "" when nothing has been
// pulled from them yet (first contact).
func (c cursorSet) lookup(peer uuid.UUID) string {
	cursorMu.Lock()
	defer cursorMu.Unlock()
	return c[peer]
}

// validCursor reports the canonical form of a sync cursor. The
// production contract is a UUID string: the transport client
// validates every NextCursor parses as a UUID and, when events are
// present, binds it to the last event ID (see
// transport.validateSyncResponse), and the server binds its
// NextCursor the same way. Empty and nil-UUID cursors name no
// position. Anything else is malformed and never stored.
func validCursor(next string) (string, bool) {
	if next == "" {
		return "", false
	}
	id, err := uuid.Parse(next)
	if err != nil || id == uuid.Nil {
		return "", false
	}
	return id.String(), true
}

// advance moves peer's cursor to next, unless next is empty or not
// a valid cursor. An empty NextCursor means the peer had nothing
// new, so the stored cursor must be kept, never cleared; a
// malformed cursor likewise never overwrites a good one. It reports
// whether the cursor moved. It is intentionally not monotonic:
// cursors are opaque UUIDs with no order, so a backward check is
// impossible here. Safety comes from the server binding NextCursor
// to the last event ID plus the replay break in applyPage and the
// maxPagesPerTick cap, which bound any replay to already-seen pages.
func (c cursorSet) advance(peer uuid.UUID, next string) bool {
	canonical, ok := validCursor(next)
	if !ok {
		return false
	}
	cursorMu.Lock()
	defer cursorMu.Unlock()
	c[peer] = canonical
	return true
}

// bucketNameCursors is the bbolt bucket holding persisted sync cursors.
const bucketNameCursors = "synccursors"

// CursorStore persists per-peer sync cursors so a restart resumes
// mid-history instead of re-pulling from event zero. The bbolt
// implementation below is the production one; tests and future
// segment-scoped stores supply their own. A nil store (not an
// implementation) keeps RAM-only behavior.
type CursorStore interface {
	// load reads all persisted cursors.
	load() (cursorSet, error)
	// save persists peer's cursor.
	save(peer uuid.UUID, cursor string) error
	// remove drops peer's persisted cursor. A missing entry is not
	// an error.
	remove(peer uuid.UUID) error
}

// cursorStore persists per-peer sync cursors in bbolt so a restart
// resumes mid-history instead of re-pulling every peer journal from
// event zero. The store is local progress only: cursors never enter
// the journal because no other node can use them.
type cursorStore struct {
	kvStore *kvstore.KVStore
}

// NewCursorStore creates a cursor store backed by the given KVStore.
func NewCursorStore(kv *kvstore.KVStore) CursorStore {
	return &cursorStore{kvStore: kv}
}

// load reads all persisted cursors. A missing bucket means nothing was
// stored yet and yields an empty set, not an error.
func (s *cursorStore) load() (cursorSet, error) {
	cursors := newCursorSet()
	err := s.kvStore.DB().View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketNameCursors))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			id, err := uuid.FromBytes(k)
			if err != nil {
				return fmt.Errorf("parse peer id: %w", err)
			}
			// Malformed persisted cursors drop silently: a
			// corrupt or pre-validation entry must not wedge
			// restart (first contact re-pulls from empty and
			// idempotent apply absorbs the overlap).
			canonical, ok := validCursor(string(v))
			if ok {
				cursors[id] = canonical
			}
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("load cursors: %w", err)
	}
	return cursors, nil
}

// save persists peer's cursor. Callers save only after the in-memory
// cursor advanced on successful apply, so the persisted cursor never
// runs ahead of applied state. A failed save costs only a future
// re-pull; idempotent apply absorbs the overlap.
func (s *cursorStore) save(peer uuid.UUID, cursor string) error {
	canonical, ok := validCursor(cursor)
	if !ok {
		return fmt.Errorf("save invalid sync cursor %q", cursor)
	}
	key, err := peer.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}
	err = s.kvStore.DB().Update(func(tx *bolt.Tx) error {
		b, berr := tx.CreateBucketIfNotExists([]byte(bucketNameCursors))
		if berr != nil {
			return fmt.Errorf("kv bucket creation: %w", berr)
		}
		perr := b.Put(key, []byte(canonical))
		if perr != nil {
			return fmt.Errorf("kv put: %w", perr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save cursor: %w", err)
	}
	return nil
}

// remove drops peer's persisted cursor, e.g. after explicit departure.
// A missing entry is not an error.
func (s *cursorStore) remove(peer uuid.UUID) error {
	key, err := peer.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}
	err = s.kvStore.DB().Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketNameCursors))
		if b == nil {
			return nil
		}
		derr := b.Delete(key)
		if derr != nil {
			return fmt.Errorf("kv delete: %w", derr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("remove cursor: %w", err)
	}
	return nil
}
