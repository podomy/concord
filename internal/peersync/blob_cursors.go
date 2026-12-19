// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/transport"
)

// cursorValueLen is the legacy persisted cursor size: one
// big-endian next-chunk counter with no manifest binding.
const cursorValueLen = 8

// parseCursorValue decodes a persisted cursor value. Bound values
// are the counter followed by the manifest digest (dm) whose chunk
// list the counter indexes; legacy 8-byte values carry no binding
// and report an empty dm. Anything else is corrupt.
func parseCursorValue(raw []byte) (next uint64, dm string, ok bool) {
	if len(raw) == cursorValueLen {
		return binary.BigEndian.Uint64(raw), "", true
	}
	if len(raw) > cursorValueLen {
		candidate := string(raw[cursorValueLen:])
		if transport.ValidBlobDigest(candidate) {
			return binary.BigEndian.Uint64(raw[:cursorValueLen]), candidate, true
		}
	}
	return 0, "", false
}

// encodeCursorValue encodes next, bound to dm when dm is non-empty.
func encodeCursorValue(next uint64, dm string) []byte {
	raw := make([]byte, cursorValueLen, cursorValueLen+len(dm))
	binary.BigEndian.PutUint64(raw, next)
	return append(raw, dm...)
}

// bucketBlobCursors is the bbolt bucket holding blob fetch cursors: one
// next chunk index per peer and root digest. Journal cursors live in
// synccursors; blob progress is separate because it resumes byte
// assembly, not event order.
const bucketBlobCursors = "blobcursors"

// blobCursorStore persists per peer blob cursors so a restart or a
// partition resumes mid blob instead of refetching from chunk zero.
// Cursors are monotonic within one manifest digest: saves only
// advance, never retreat, so a stale write cannot rewind completed
// work. Each cursor is bound to the manifest digest (dm) whose
// chunk list it indexes; a different dm resets progress to zero
// because the offsets no longer describe the same chunks. A nil
// KVStore keeps RAM-only behavior for tests.
type blobCursorStore struct {
	mu sync.Mutex
	kv *kvstore.KVStore
	// mem mirrors persisted cursors for fast resume and backs
	// RAM-only mode when kv is nil.
	mem map[string]uint64
	// memDM mirrors the dm binding per cursor key ("" = unbound
	// legacy cursor).
	memDM map[string]string
}

// newBlobCursorStore creates a cursor store. A nil kv keeps cursors in
// memory only; production passes the shared KVStore for persistence.
func newBlobCursorStore(kv *kvstore.KVStore) *blobCursorStore {
	return &blobCursorStore{kv: kv, mem: make(map[string]uint64), memDM: make(map[string]string)}
}

// blobCursorKey encodes the cursor key for peer and root. Roots are
// validated digests before use, so the key cannot carry path or
// separator tricks beyond the single split delimiter.
func blobCursorKey(peer uuid.UUID, root string) string {
	return peer.String() + "|" + root
}

// load returns the next chunk index to fetch from peer for root. A
// missing bucket or entry yields zero, not an error. A corrupt value
// self heals: the key is deleted from the database and memory and
// zero is returned so the next save can proceed. Delete failure
// returns an error so the caller logs and restarts that blob from
// zero. On memory miss the database is consulted, so a stale zero
// never hides a larger persisted cursor.
func (s *blobCursorStore) load(peer uuid.UUID, root string) (uint64, error) {
	key := blobCursorKey(peer, root)
	cached, ok := s.lookupCached(key)
	if ok {
		return cached, nil
	}
	if s.kv == nil {
		return 0, nil
	}
	stored, err := s.fetchStored(key)
	if err != nil {
		return 0, fmt.Errorf("load blob cursor: %w", err)
	}
	if len(stored) == 0 {
		return 0, nil
	}
	next, dm, ok := parseCursorValue(stored)
	if !ok {
		cerr := s.clearPersisted(key)
		if cerr != nil {
			return 0, fmt.Errorf("clear corrupt blob cursor: %w", cerr)
		}
		s.dropCached(key)
		return 0, nil
	}
	s.storeCached(key, next, dm)
	return next, nil
}

// loadBound returns the saved next-chunk index for peer and root
// only when the saved binding matches dm: bound reports whether
// the cursor describes this exact manifest's chunk list. A fresh
// key, a legacy unbound cursor, or a different dm yields (0,
// false) so the caller restarts at chunk zero. Corrupt values
// self-heal like load.
func (s *blobCursorStore) loadBound(peer uuid.UUID, root, dm string) (next uint64, bound bool, err error) {
	key := blobCursorKey(peer, root)
	cached, cachedDM, ok := s.lookupCachedBound(key)
	if ok {
		if dm != "" && cachedDM == dm {
			return cached, true, nil
		}
		return 0, false, nil
	}
	if s.kv == nil {
		return 0, false, nil
	}
	stored, err := s.fetchStored(key)
	if err != nil {
		return 0, false, fmt.Errorf("load blob cursor: %w", err)
	}
	if len(stored) == 0 {
		return 0, false, nil
	}
	storedNext, storedDM, ok := parseCursorValue(stored)
	if !ok {
		cerr := s.clearPersisted(key)
		if cerr != nil {
			return 0, false, fmt.Errorf("clear corrupt blob cursor: %w", cerr)
		}
		s.dropCached(key)
		return 0, false, nil
	}
	s.storeCached(key, storedNext, storedDM)
	if dm != "" && storedDM == dm {
		return storedNext, true, nil
	}
	return 0, false, nil
}

// lookupCached returns the memory cached cursor for key.
func (s *blobCursorStore) lookupCached(key string) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, ok := s.mem[key]
	return next, ok
}

// lookupCachedBound returns the memory cached cursor and its dm
// binding for key.
func (s *blobCursorStore) lookupCachedBound(key string) (uint64, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, ok := s.mem[key]
	if !ok {
		return 0, "", false
	}
	return next, s.memDM[key], true
}

// storeCached records next and its dm binding in memory.
func (s *blobCursorStore) storeCached(key string, next uint64, dm string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mem == nil {
		s.mem = make(map[string]uint64)
	}
	if s.memDM == nil {
		s.memDM = make(map[string]string)
	}
	s.mem[key] = next
	s.memDM[key] = dm
}

// dropCached removes key from memory.
func (s *blobCursorStore) dropCached(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mem, key)
	delete(s.memDM, key)
}

// fetchStored reads the persisted cursor bytes for key. A missing
// bucket or entry yields nil, not an error.
func (s *blobCursorStore) fetchStored(key string) ([]byte, error) {
	var stored []byte
	err := s.kv.DB().View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBlobCursors))
		if b == nil {
			return nil
		}
		v := b.Get([]byte(key))
		if len(v) == 0 {
			return nil
		}
		stored = append([]byte(nil), v...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("view blob cursor: %w", err)
	}
	return stored, nil
}

// clearPersisted deletes the persisted cursor for key.
func (s *blobCursorStore) clearPersisted(key string) error {
	err := s.kv.DB().Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBlobCursors))
		if b == nil {
			return nil
		}
		derr := b.Delete([]byte(key))
		if derr != nil {
			return fmt.Errorf("kv delete: %w", derr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear blob cursor: %w", err)
	}
	return nil
}

// writePersisted stores next as the persisted cursor for key,
// bound to dm when dm is non-empty.
func (s *blobCursorStore) writePersisted(key string, next uint64, dm string) error {
	raw := encodeCursorValue(next, dm)
	err := s.kv.DB().Update(func(tx *bolt.Tx) error {
		b, berr := tx.CreateBucketIfNotExists([]byte(bucketBlobCursors))
		if berr != nil {
			return fmt.Errorf("kv bucket creation: %w", berr)
		}
		perr := b.Put([]byte(key), raw)
		if perr != nil {
			return fmt.Errorf("kv put: %w", perr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("write blob cursor: %w", err)
	}
	return nil
}

// snapshotMem copies the cached cursor, its dm binding, and the
// KV handle for key. The handle never changes after construction,
// so reading it here keeps the fast path lock free after the
// snapshot.
func (s *blobCursorStore) snapshotMem(key string) (uint64, string, *kvstore.KVStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mem[key], s.memDM[key], s.kv
}

// mergeMem sets the cached cursor to the larger of the cached and
// next values, keeping memory monotonic across concurrent saves
// for the same dm binding. A different dm replaces the cached
// value outright: offsets for another chunk list are meaningless.
func (s *blobCursorStore) mergeMem(key string, next uint64, dm string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mem == nil {
		s.mem = make(map[string]uint64)
	}
	if s.memDM == nil {
		s.memDM = make(map[string]string)
	}
	if s.memDM[key] != dm {
		s.mem[key] = next
		s.memDM[key] = dm
		return
	}
	if next > s.mem[key] {
		s.mem[key] = next
	}
}

// save persists next as the cursor for peer and root, advancing only.
// It snapshots memory under lock, performs bbolt reads and writes
// outside the mutex, then compare-and-swaps memory. Concurrent saves
// for one key stay memory monotonic; a stale database write only
// reflows bytes because HasRaw skips stored chunks and the final
// verify hashes content. A next at or behind the snapshot skips
// all I/O, which keeps retries idempotent. The dm binding already
// saved for the key (if any) is preserved: production saves bound
// (saveBound), and a legacy save after a cold restart must fetch
// the persisted dm first instead of demoting the stored bound
// cursor to an unbound one (which would also defeat monotonicity
// against the stored counter). A corrupt stored value keeps the
// cached dm; saveBound self-heals it.
func (s *blobCursorStore) save(peer uuid.UUID, root string, next uint64) error {
	if !transport.ValidBlobDigest(root) {
		return fmt.Errorf("invalid root digest %q", root)
	}
	key := blobCursorKey(peer, root)
	_, dm, memOK := s.lookupCachedBound(key)
	if !memOK && s.kv != nil {
		storedDM, err := s.storedDM(key)
		if err != nil {
			return fmt.Errorf("load blob cursor: %w", err)
		}
		dm = storedDM
	}
	return s.saveBound(peer, root, dm, next)
}

// storedDM returns the persisted dm binding for key, or "" when
// nothing valid is stored. A corrupt value reports "" so the
// caller saves with its cached binding and saveBound self-heals.
func (s *blobCursorStore) storedDM(key string) (string, error) {
	stored, err := s.fetchStored(key)
	if err != nil {
		return "", err
	}
	if len(stored) == 0 {
		return "", nil
	}
	_, dm, ok := parseCursorValue(stored)
	if !ok {
		return "", nil
	}
	return dm, nil
}

// storedCursorState reports the persisted counter for key and
// whether it already covers next under the same dm binding.
// Corrupt values self-heal (deleted) and report not-ahead.
func (s *blobCursorStore) storedCursorState(key string, stored []byte, dm string, next uint64) (uint64, bool, error) {
	if len(stored) == 0 {
		return 0, false, nil
	}
	dbNext, dbDM, ok := parseCursorValue(stored)
	if !ok {
		cerr := s.clearPersisted(key)
		if cerr != nil {
			return 0, false, fmt.Errorf("clear corrupt blob cursor: %w", cerr)
		}
		s.dropCached(key)
		return 0, false, nil
	}
	return dbNext, dbDM == dm && dbNext >= next, nil
}

// saveBound persists next as the cursor for peer and root, bound
// to manifest dm. Monotonicity applies within one dm: a save for a
// different dm overwrites regardless of the stored counter,
// because the counters index different chunk lists. An empty dm
// saves an unbound (legacy-shaped) cursor.
func (s *blobCursorStore) saveBound(peer uuid.UUID, root, dm string, next uint64) error {
	if !transport.ValidBlobDigest(root) {
		return fmt.Errorf("invalid root digest %q", root)
	}
	if dm != "" && !transport.ValidBlobDigest(dm) {
		return fmt.Errorf("invalid manifest digest %q", dm)
	}
	key := blobCursorKey(peer, root)
	cur, curDM, kv := s.snapshotMem(key)
	if curDM == dm && next <= cur {
		return nil
	}
	if kv == nil {
		s.mergeMem(key, next, dm)
		return nil
	}
	stored, err := s.fetchStored(key)
	if err != nil {
		return fmt.Errorf("load blob cursor: %w", err)
	}
	dbNext, ahead, err := s.storedCursorState(key, stored, dm, next)
	if err != nil {
		return err
	}
	if ahead {
		s.mergeMem(key, dbNext, dm)
		return nil
	}
	err = s.writePersisted(key, next, dm)
	if err != nil {
		return fmt.Errorf("save blob cursor: %w", err)
	}
	s.mergeMem(key, next, dm)
	return nil
}

// Delete removes the cursor for key from memory and the database.
// A missing key is not an error. Completed roots call this so the
// bucket stays bounded; a stale entry is otherwise harmless because
// HasRaw skips present chunks and the final verify hashes content.
func (s *blobCursorStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kv != nil {
		err := s.kv.DB().Update(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte(bucketBlobCursors))
			if b == nil {
				return nil
			}
			derr := b.Delete([]byte(key))
			if derr != nil {
				return fmt.Errorf("kv delete: %w", derr)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("delete blob cursor: %w", err)
		}
	}
	delete(s.mem, key)
	delete(s.memDM, key)
	return nil
}

// cursorPeerPart splits a cursor key into peer text and root.
// It reports false when the delimiter is missing.
func cursorPeerPart(key string) (string, bool) {
	peerText, _, ok := strings.Cut(key, "|")
	if !ok {
		return "", false
	}
	return peerText, true
}

// collectMemPeers adds peers seen in memory to the set. The caller
// holds no lock across database I/O; this snapshot stays under lock.
func (s *blobCursorStore) collectMemPeers(set map[uuid.UUID]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.mem {
		peerText, ok := cursorPeerPart(key)
		if !ok {
			continue
		}
		peer, err := uuid.Parse(peerText)
		if err != nil {
			continue
		}
		set[peer] = struct{}{}
	}
}

// collectStoredPeers adds peers seen in the bucket to the set.
// Unparsable keys are skipped; cursors never block on them.
func (s *blobCursorStore) collectStoredPeers(set map[uuid.UUID]struct{}) error {
	if s.kv == nil {
		return nil
	}
	err := s.kv.DB().View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBlobCursors))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			peerText, ok := cursorPeerPart(string(k))
			if !ok {
				continue
			}
			peer, perr := uuid.Parse(peerText)
			if perr != nil {
				continue
			}
			set[peer] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("list blob cursors: %w", err)
	}
	return nil
}

// listCursorPeers returns distinct peers with cursor state in memory
// or in the database. Memory is snapshotted under lock and the bucket
// is read outside the lock so a large bucket never holds the mutex.
func (s *blobCursorStore) listCursorPeers() ([]uuid.UUID, error) {
	set := make(map[uuid.UUID]struct{})
	s.collectMemPeers(set)
	err := s.collectStoredPeers(set)
	if err != nil {
		return nil, err
	}
	out := make([]uuid.UUID, 0, len(set))
	for peer := range set {
		out = append(out, peer)
	}
	return out, nil
}

// storedPeerKeys collects database keys for prefix inside one update.
// Keys are copied because cursor bytes are only valid for the tx.
func storedPeerKeys(b *bolt.Bucket, prefix string) [][]byte {
	c := b.Cursor()
	var doomed [][]byte
	for k, _ := c.Seek([]byte(prefix)); k != nil; k, _ = c.Next() {
		if !strings.HasPrefix(string(k), prefix) {
			break
		}
		doomed = append(doomed, append([]byte(nil), k...))
	}
	return doomed
}

// deleteStoredPeer removes database cursors for prefix.
func (s *blobCursorStore) deleteStoredPeer(prefix string) error {
	err := s.kv.DB().Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBlobCursors))
		if b == nil {
			return nil
		}
		for _, k := range storedPeerKeys(b, prefix) {
			derr := b.Delete(k)
			if derr != nil {
				return fmt.Errorf("kv delete: %w", derr)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("delete peer cursors: %w", err)
	}
	return nil
}

// deleteMemPeer removes memory cursors for prefix under lock.
func (s *blobCursorStore) deleteMemPeer(prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.mem {
		if strings.HasPrefix(key, prefix) {
			delete(s.mem, key)
			delete(s.memDM, key)
		}
	}
}

// DeletePeer removes every cursor for peer from memory and the
// database. Departed peers call this after missing membership for
// blobCursorDepartedTicks ticks so the bucket stays bounded. A missing
// peer is not an error. Database work runs outside the mutex; memory
// is swept under lock after.
func (s *blobCursorStore) DeletePeer(peer uuid.UUID) error {
	prefix := peer.String() + "|"
	if s.kv != nil {
		err := s.deleteStoredPeer(prefix)
		if err != nil {
			return fmt.Errorf("delete stored peer %s: %w", prefix, err)
		}
	}
	s.deleteMemPeer(prefix)
	return nil
}
