// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/transport"
	"github.com/podomy/concord/internal/workload"
)

// testBlobData returns deterministic bytes of size n.
func testBlobData(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + 7) % 251)
	}
	return out
}

// testBlobStore opens an isolated blob store for sync tests.
func testBlobStore(t *testing.T) *blob.Store {
	t.Helper()
	store, err := blob.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// blobTestRegistry serves a blob.Store over the sync repo HTTP shape:
// blobs by digest, manifests by tag, and the tag list. It mirrors the
// registry contract the syncer relies on.
type blobTestRegistry struct {
	store *blob.Store
}

// testBlobRest validates the method and strips the sync repo prefix.
// It writes 404 on mismatch so callers return directly.
func testBlobRest(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusNotFound)
		return "", false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v2/"+transport.BlobRepo+"/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return "", false
	}
	return rest, true
}

// dispatchTestServe routes a stripped test path to blob, manifest, or
// tags handlers. Shared by the sync and flaky registries so routing
// stays identical without duplicating branches.
func dispatchTestServe(w http.ResponseWriter, rest string, serveBlob, serveManifest func(string), serveTags func()) {
	if digest, ok := strings.CutPrefix(rest, "blobs/"); ok {
		serveBlob(digest)
		return
	}
	if tag, ok := strings.CutPrefix(rest, "manifests/"); ok {
		serveManifest(tag)
		return
	}
	if rest == "tags/list" {
		serveTags()
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// ServeHTTP routes one registry request to its handler.
func (s *blobTestRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := testBlobRest(w, r)
	if !ok {
		return
	}
	dispatchTestServe(w, rest,
		func(digest string) { s.serveTestBlob(w, digest) },
		func(tag string) { s.serveTestManifest(w, tag) },
		func() { s.serveTestTags(w) },
	)
}

// serveTestBlob answers one blob GET by digest.
func (s *blobTestRegistry) serveTestBlob(w http.ResponseWriter, digest string) {
	if strings.Contains(digest, "/") || !transport.ValidBlobDigest(digest) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	data, err := s.store.GetRaw(digest)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // best-effort test body, no XSS sink
}

// serveTestManifest answers one manifest GET by resolving the tag.
func (s *blobTestRegistry) serveTestManifest(w http.ResponseWriter, tag string) {
	dm, ok := s.store.ResolveTag(transport.BlobRepo, tag)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	raw, err := s.store.GetRaw(dm)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:errcheck,gosec // best-effort test body, no XSS sink
}

// serveTestTags answers the tag listing for the sync repo.
func (s *blobTestRegistry) serveTestTags(w http.ResponseWriter) {
	body, err := json.Marshal(map[string]any{"name": transport.BlobRepo, "tags": s.store.ListTags(transport.BlobRepo)})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:errcheck // best-effort test body
}

// publishChunked splits data and publishes the manifest under the root
// hex tag, returning the root digest.
func publishChunked(t *testing.T, store *blob.Store, data []byte) string {
	t.Helper()
	ctx := context.Background()
	chunks, m := blob.Split(data)
	for i, chunk := range chunks {
		if err := store.PutRaw(ctx, m.Chunks[i], chunk); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(m) //nolint:errchkjson // struct encoding never fails, fallible path covered elsewhere
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	dm := "sha256:" + hex.EncodeToString(sum[:])
	if err := store.PutRaw(ctx, dm, raw); err != nil {
		t.Fatal(err)
	}
	if err := store.PutTag(transport.BlobRepo, strings.TrimPrefix(m.Root, "sha256:"), dm); err != nil {
		t.Fatal(err)
	}
	return m.Root
}

// testPeer wraps a registry server as a sync peer.
func testPeer(t *testing.T, store *blob.Store) blobPeer {
	t.Helper()
	srv := httptest.NewServer(&blobTestRegistry{store: store})
	t.Cleanup(srv.Close)
	return blobPeer{id: uuid.New(), base: srv.URL + "/v2"}
}

// A published chunked root replicates manifest plus chunks, clears the
// cursor on completion, and refetches idempotently.
func TestBlobSyncChunkedRoot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, storeA, data)
	peer := testPeer(t, storeA)

	syncer := New(storeB, nil, nil)
	if !syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatalf("fetchOneRoot %s failed", root)
	}
	assertBlobComplete(t, syncer, ctx, root)
	assertCursorCleared(t, syncer, peer, root)
	m := assertStoredManifest(t, storeB, root)
	assertReassembled(t, storeB, m, data)
	if !syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatalf("refetch %s failed", root)
	}
}

// assertBlobComplete fails when root is not complete.
func assertBlobComplete(t *testing.T, syncer *BlobSyncer, ctx context.Context, root string) {
	t.Helper()
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatalf("isComplete %s false after fetch", root)
	}
}

// assertCursorCleared fails when the cursor for root is not deleted.
func assertCursorCleared(t *testing.T, syncer *BlobSyncer, peer blobPeer, root string) {
	t.Helper()
	next, err := syncer.cursors.load(peer.id, root)
	if err != nil {
		t.Fatal(err)
	}
	if next != 0 {
		t.Fatalf("cursor = %d, want 0 (deleted on complete)", next)
	}
}

// assertStoredManifest returns the stored manifest for root.
func assertStoredManifest(t *testing.T, store *blob.Store, root string) blob.Manifest {
	t.Helper()
	dm, ok := store.ResolveTag(transport.BlobRepo, strings.TrimPrefix(root, "sha256:"))
	if !ok {
		t.Fatalf("no manifest tag for %s", root)
	}
	raw, err := store.GetRaw(dm)
	if err != nil {
		t.Fatal(err)
	}
	var m blob.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Root != root || len(m.Chunks) != 3 {
		t.Fatalf("manifest = %+v", m)
	}
	return m
}

// assertReassembled fails when stored chunks do not join to data.
func assertReassembled(t *testing.T, store *blob.Store, m blob.Manifest, data []byte) {
	t.Helper()
	var assembled []byte
	for _, chunk := range m.Chunks {
		buf, err := store.GetRaw(chunk)
		if err != nil {
			t.Fatal(err)
		}
		assembled = append(assembled, buf...)
	}
	if string(assembled) != string(data) {
		t.Fatalf("reassembled %d bytes, want %d", len(assembled), len(data))
	}
}

// A corrupt cursor restarts the blob instead of wedging: it clamps to
// zero and HasRaw skips the chunks already stored.
func TestBlobSyncCursorClamp(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	root := publishChunked(t, storeA, testBlobData(600*1024+123))
	peer := testPeer(t, storeA)

	syncer := New(storeB, nil, nil)
	if err := syncer.cursors.save(peer.id, root, 999); err != nil {
		t.Fatal(err)
	}
	if !syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatalf("fetchOneRoot %s failed with clamped cursor", root)
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatalf("isComplete %s false after clamp", root)
	}
}

// Untagged raw content converts to the chunked shape on fetch and
// forwards through the alias tag: a third node syncs from the second
// without ever seeing the monolith.
func TestBlobSyncRawConvertAndForward(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	storeC := testBlobStore(t)
	data := testBlobData(600 * 1024)
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if err := storeA.PutRaw(ctx, digest, data); err != nil {
		t.Fatal(err)
	}

	peerA := testPeer(t, storeA)
	syncerB := New(storeB, nil, nil)
	if !syncerB.fetchOneRoot(ctx, digest, []blobPeer{peerA}) {
		t.Fatalf("fetchOneRoot %s failed", digest)
	}
	complete, err := syncerB.isComplete(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatalf("isComplete %s false after convert", digest)
	}
	if storeB.HasRaw(digest) {
		t.Fatalf("converted node keeps monolith %s", digest)
	}

	peerB := testPeer(t, storeB)
	syncerC := New(storeC, nil, nil)
	if !syncerC.fetchOneRoot(ctx, digest, []blobPeer{peerB}) {
		t.Fatalf("forward fetch %s failed", digest)
	}
	complete, err = syncerC.isComplete(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatalf("isComplete %s false after forward", digest)
	}
}

// The empty blob syncs as a chunkless manifest with no chunk fetches.
func TestBlobSyncEmptyBlob(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	root := publishChunked(t, storeA, nil)
	peer := testPeer(t, storeA)

	syncer := New(storeB, nil, nil)
	if !syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatalf("fetchOneRoot %s failed", root)
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if !complete {
		t.Fatalf("isComplete %s false", root)
	}
}

// WantedFromSpecs collects file digests in order, dedups, and skips
// malformed entries.
func TestWantedFromSpecs(t *testing.T) {
	t.Parallel()

	good := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	specs := []workload.Spec{
		{Files: []workload.FileRef{{Path: "/a", Digest: good}, {Path: "/b", Digest: "bogus"}}},
		{Files: []workload.FileRef{{Path: "/c", Digest: good}, {Path: "/d", Digest: other}}},
	}
	got := WantedFromSpecs(specs)
	if len(got) != 2 || got[0] != good || got[1] != other {
		t.Fatalf("WantedFromSpecs = %v", got)
	}
}

// Cursor saves only advance: a stale write never rewinds progress, and
// malformed roots fail loudly.
func TestBlobCursorMonotonic(t *testing.T) {
	t.Parallel()

	store := newBlobCursorStore(nil)
	peer := uuid.New()
	if err := store.save(peer, "sha256:"+strings.Repeat("c", 64), 3); err != nil {
		t.Fatal(err)
	}
	if err := store.save(peer, "sha256:"+strings.Repeat("c", 64), 2); err != nil {
		t.Fatal(err)
	}
	next, err := store.load(peer, "sha256:"+strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	if next != 3 {
		t.Fatalf("cursor = %d, want 3", next)
	}
	if err := store.save(peer, "bogus", 1); err == nil {
		t.Fatalf("save bogus digest succeeded")
	}
}

// A verified-cache hit must not survive deletion of a chunk: the
// tagged manifest is still present, but one chunk is gone, so
// isComplete reports incomplete (and drops the cache entry)
// instead of serving the stale verification.
func TestBlobVerifiedCacheMissesDeletedChunk(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := testBlobStore(t)
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, store, data)
	_, m := blob.Split(data)
	// Simulate post-verification chunk deletion: rebuild the store
	// state without chunks[1] in a second store, tag included.
	partial := testBlobStore(t)
	for i, chunk := range m.Chunks {
		if i == 1 {
			continue
		}
		buf, err := store.GetRaw(chunk)
		if err != nil {
			t.Fatalf("GetRaw chunk %s: %v", chunk, err)
		}
		if err := partial.PutRaw(ctx, chunk, buf); err != nil {
			t.Fatalf("PutRaw chunk %s: %v", chunk, err)
		}
	}
	dm, ok := store.ResolveTag(transport.BlobRepo, strings.TrimPrefix(root, "sha256:"))
	if !ok {
		t.Fatal("no manifest tag")
	}
	rawManifest, err := store.GetRaw(dm)
	if err != nil {
		t.Fatalf("GetRaw manifest: %v", err)
	}
	if err := partial.PutRaw(ctx, dm, rawManifest); err != nil {
		t.Fatalf("PutRaw manifest: %v", err)
	}
	if err := partial.PutTag(blobSyncRepo, strings.TrimPrefix(root, "sha256:"), dm); err != nil {
		t.Fatalf("PutTag: %v", err)
	}

	syncer := New(partial, nil, nil)
	syncer.mu.Lock()
	syncer.verified[root] = verifiedEntry{at: time.Now()}
	syncer.mu.Unlock()

	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if complete {
		t.Fatal("isComplete true with a deleted chunk (stale verified cache)")
	}
	syncer.mu.Lock()
	_, cached := syncer.verified[root]
	syncer.mu.Unlock()
	if cached {
		t.Fatal("verified cache entry kept after missing chunk")
	}
}

// A cancelled context fails isComplete even on a fresh verified
// cache hit: cancelled callers must never report success.
func TestBlobIsCompleteCancelledContext(t *testing.T) {
	t.Parallel()

	store := testBlobStore(t)
	root := publishChunked(t, store, testBlobData(1024))
	syncer := New(store, nil, nil)
	syncer.mu.Lock()
	syncer.verified[root] = verifiedEntry{at: time.Now()}
	syncer.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	complete, err := syncer.isComplete(ctx, root)
	if err == nil {
		t.Fatal("isComplete with cancelled context succeeded")
	}
	if complete {
		t.Fatal("isComplete true on cancelled context")
	}
}

// Expired verified entries sweep only on insert past the cache
// cap: a cache hit leaves expired entries in place, and inserting
// a newly verified root past maxVerifiedEntries sweeps them.
func TestBlobVerifiedCacheSweepsExpiredOnInsertPastCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := testBlobStore(t)
	root := publishChunked(t, store, testBlobData(1024))
	root2 := publishChunked(t, store, testBlobData(2048))
	syncer := New(store, nil, nil)

	syncer.mu.Lock()
	syncer.verified[root] = verifiedEntry{at: time.Now()}
	for i := range maxVerifiedEntries + 1 {
		key := fmt.Sprintf("sha256:bogus-%d", i)
		syncer.verified[key] = verifiedEntry{at: time.Now().Add(-2 * verifiedRootTTL)}
	}
	syncer.mu.Unlock()

	// Cache hit: no sweep runs on the hit path.
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete cached root: %v", err)
	}
	if !complete {
		t.Fatal("isComplete false for cached complete root")
	}
	syncer.mu.Lock()
	_, hitStale := syncer.verified["sha256:bogus-0"]
	syncer.mu.Unlock()
	if !hitStale {
		t.Fatal("expired entry swept on a cache hit; sweep must be insert-only past cap")
	}

	// Inserting a newly verified root past the cap sweeps expired.
	complete, err = syncer.isComplete(ctx, root2)
	if err != nil {
		t.Fatalf("isComplete root2: %v", err)
	}
	if !complete {
		t.Fatal("isComplete false for complete root2")
	}
	syncer.mu.Lock()
	_, stale := syncer.verified["sha256:bogus-0"]
	_, rootKept := syncer.verified[root]
	_, root2Kept := syncer.verified[root2]
	syncer.mu.Unlock()
	if stale {
		t.Fatal("expired verified entry not swept on insert past cap")
	}
	if !rootKept || !root2Kept {
		t.Fatal("fresh verified entries swept past cap")
	}
}

// Inserting past the verified-cache cap evicts oldest-verified
// live entries (not just expired ones) until the cache is back at
// the cap, and the just-inserted newest entry is retained.
func TestBlobVerifiedCacheCapEvictsOldestLive(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := testBlobStore(t)
	root := publishChunked(t, store, testBlobData(1024))
	syncer := New(store, nil, nil)

	base := time.Now().Add(-time.Minute)
	syncer.mu.Lock()
	for i := range maxVerifiedEntries {
		key := fmt.Sprintf("sha256:bogus-%d", i)
		syncer.verified[key] = verifiedEntry{at: base.Add(time.Duration(i) * 10 * time.Millisecond)}
	}
	syncer.mu.Unlock()

	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatal("isComplete false for complete root")
	}

	syncer.mu.Lock()
	size := len(syncer.verified)
	_, oldestKept := syncer.verified["sha256:bogus-0"]
	_, newestSeedKept := syncer.verified[fmt.Sprintf("sha256:bogus-%d", maxVerifiedEntries-1)]
	_, insertedKept := syncer.verified[root]
	syncer.mu.Unlock()
	if size != maxVerifiedEntries {
		t.Fatalf("verified size = %d, want cap %d after insert past cap", size, maxVerifiedEntries)
	}
	if oldestKept {
		t.Fatal("oldest live verified entry kept past cap")
	}
	if !newestSeedKept {
		t.Fatal("newest seeded verified entry evicted past cap")
	}
	if !insertedKept {
		t.Fatal("just-inserted verified entry evicted past cap")
	}
}

// assertCursorBound fails unless loadBound(peer, root, dm)
// returns (wantNext, wantBound, nil).
func assertCursorBound(t *testing.T, store *blobCursorStore, peer uuid.UUID, root, dm string, wantNext uint64, wantBound bool) {
	t.Helper()
	next, bound, err := store.loadBound(peer, root, dm)
	if err != nil || bound != wantBound || next != wantNext {
		t.Fatalf("loadBound(%s) = (%d, %v, %v), want (%d, %v, nil)", dm, next, bound, err, wantNext, wantBound)
	}
}

// Cursor saves bind to the manifest digest: the same dm resumes,
// a different dm resets to zero, and a legacy save preserves the
// bound dm.
func TestBlobCursorBoundToManifest(t *testing.T) {
	t.Parallel()

	store := newBlobCursorStore(nil)
	peer := uuid.New()
	root := "sha256:" + strings.Repeat("a", 64)
	dm1 := "sha256:" + strings.Repeat("b", 64)
	dm2 := "sha256:" + strings.Repeat("c", 64)

	if err := store.saveBound(peer, root, dm1, 4); err != nil {
		t.Fatalf("saveBound dm1: %v", err)
	}
	assertCursorBound(t, store, peer, root, dm1, 4, true)
	assertCursorBound(t, store, peer, root, dm2, 0, false)

	// Legacy save preserves the dm1 binding and stays monotonic.
	if err := store.save(peer, root, 7); err != nil {
		t.Fatalf("legacy save: %v", err)
	}
	assertCursorBound(t, store, peer, root, dm1, 7, true)

	// A save for a new dm overwrites regardless of the old counter.
	if err := store.saveBound(peer, root, dm2, 2); err != nil {
		t.Fatalf("saveBound dm2: %v", err)
	}
	assertCursorBound(t, store, peer, root, dm2, 2, true)
	assertCursorBound(t, store, peer, root, dm1, 0, false)
}

// garbageRegistry serves fixed garbage bytes for every blob GET
// (manifests 404) and counts blob requests.
type garbageRegistry struct {
	payload  []byte
	blobGets atomic.Int64
}

// ServeHTTP routes one garbage registry request.
func (g *garbageRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := testBlobRest(w, r)
	if !ok {
		return
	}
	dispatchTestServe(w, rest,
		func(string) {
			g.blobGets.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(g.payload) //nolint:errcheck // fixed garbage test body
		},
		func(string) { w.WriteHeader(http.StatusNotFound) },
		func() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"concord-blobs","tags":[]}`)) //nolint:errcheck // fixed test body
		},
	)
}

// Garbage served for a wanted digest fails the whole-stream hash:
// staged pieces are discarded (nothing promoted), no tag
// publishes, and the (peer, root) raw fallback backs off so the
// next attempt does not re-stream the garbage.
func TestBlobRawGarbageNotPromotedAndBacksOff(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeB := testBlobStore(t)
	garbage := testBlobData(2*blob.ChunkSize + 100)
	for i := range garbage {
		garbage[i] ^= 0x5a
	}
	realSum := sha256.Sum256(testBlobData(12345))
	root := "sha256:" + hex.EncodeToString(realSum[:])
	registry := &garbageRegistry{payload: garbage}
	srv := httptest.NewServer(registry)
	t.Cleanup(srv.Close)
	peer := blobPeer{id: uuid.New(), base: srv.URL + "/v2"}

	syncer := New(storeB, nil, nil)
	if syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatal("fetchOneRoot succeeded on garbage raw bytes")
	}
	// No staged piece may be promoted: the store must not hold
	// any chunk of the garbage stream.
	for off := 0; off < len(garbage); off += blob.ChunkSize {
		end := min(off+blob.ChunkSize, len(garbage))
		sum := sha256.Sum256(garbage[off:end])
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if storeB.HasRaw(digest) {
			t.Fatalf("garbage piece %s promoted into store", digest)
		}
	}
	if _, ok := storeB.ResolveTag(blobSyncRepo, strings.TrimPrefix(root, "sha256:")); ok {
		t.Fatal("manifest tag published for garbage stream")
	}
	if !syncer.rawBackoffActive(peer, root) {
		t.Fatal("raw fallback not backing off after garbage failure")
	}

	// Backoff: an immediate retry must not stream the blob again.
	before := registry.blobGets.Load()
	if syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatal("fetchOneRoot succeeded on backed-off retry")
	}
	if got := registry.blobGets.Load(); got != before {
		t.Fatalf("blob GETs during backoff: %d -> %d, want no new stream", before, got)
	}
}

// A raw fallback under a small cap (the discovered-root policy)
// fails and promotes nothing; the same bytes under the full cap
// convert and publish.
func TestBlobRawDiscoveredCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(200 * 1024)
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if err := storeA.PutRaw(ctx, digest, data); err != nil {
		t.Fatalf("PutRaw raw: %v", err)
	}
	peer := testPeer(t, storeA)

	capped := New(storeB, nil, nil)
	if capped.fetchOneRootMode(ctx, digest, []blobPeer{peer}, 64*1024, nil) {
		t.Fatal("fetch under discovered cap succeeded for 200KiB raw blob")
	}
	_, splitManifest := blob.Split(data)
	for _, chunk := range splitManifest.Chunks {
		if storeB.HasRaw(chunk) {
			t.Fatalf("chunk %s promoted under capped raw fetch", chunk)
		}
	}
	if _, ok := storeB.ResolveTag(blobSyncRepo, strings.TrimPrefix(digest, "sha256:")); ok {
		t.Fatal("tag published under capped raw fetch")
	}

	full := New(storeB, nil, nil)
	if !full.fetchOneRootMode(ctx, digest, []blobPeer{peer}, maxBlobRawBytes, nil) {
		t.Fatal("fetch under full cap failed for valid raw blob")
	}
	complete, err := full.isComplete(ctx, digest)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatal("incomplete after full-cap raw conversion")
	}
}

// A saved cursor claiming a complete chunk set does not publish the tag
// when the bytes are gone: disk loss, GC, or operator action between
// fetch and publish must fail the fetch instead of tagging air.
func TestBlobStaleCursorMissingChunksFails(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, storeA, data)
	peer := testPeer(t, storeA)

	syncer := New(storeB, nil, nil)
	m := assertStoredManifest(t, storeA, root)
	dm, ok := storeA.ResolveTag(blobSyncRepo, strings.TrimPrefix(root, "sha256:"))
	if !ok {
		t.Fatal("no manifest tag in storeA")
	}
	cursor := syncer.cursorStore()
	// Bound to this manifest (dm): the cursor claims completion
	// for exactly the chunk list being fetched, so no chunk is
	// re-fetched and publish must catch the missing bytes. (An
	// unbound legacy cursor instead resets and refetches.)
	if err := cursor.saveBound(peer.id, root, dm, uint64(len(m.Chunks))); err != nil {
		t.Fatalf("seed cursor: %v", err)
	}
	if syncer.fetchOneRoot(ctx, root, []blobPeer{peer}) {
		t.Fatal("fetchOneRoot succeeded with missing chunks and a stale complete cursor")
	}
	if _, ok := storeB.ResolveTag(blobSyncRepo, strings.TrimPrefix(root, "sha256:")); ok {
		t.Fatal("tag published for missing chunks")
	}
}

// Timeout classification drives both the raw-fallback skip and the
// dead-peer marking, so pin which error shapes count.
func TestIsTimeoutError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped deadline", err: fmt.Errorf("get: %w", context.DeadlineExceeded), want: true},
		{name: "net timeout", err: fmt.Errorf("dial: %w", &net.DNSError{IsTimeout: true}), want: true},
		{name: "cancelled", err: fmt.Errorf("get: %w", context.Canceled), want: false},
		{name: "plain failure", err: errors.New("boom"), want: false},
		{name: "nil", err: nil, want: false},
	}
	for _, tc := range cases {
		if got := isTimeoutError(tc.err); got != tc.want {
			t.Errorf("%s: isTimeoutError = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// hangingBlobPeer serves manifest requests that never answer until
// the client goes away, counting manifest and raw requests apart.
func hangingBlobPeer(t *testing.T, manifestHits, rawHits *atomic.Int32) blobPeer {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/concord-blobs/manifests/", func(w http.ResponseWriter, r *http.Request) {
		manifestHits.Add(1)
		<-r.Context().Done()
	})
	mux.HandleFunc("/v2/concord-blobs/blobs/", func(w http.ResponseWriter, r *http.Request) {
		rawHits.Add(1)
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return blobPeer{id: uuid.New(), base: srv.URL + "/v2"}
}

// A manifest timeout must not fall through to the raw fetch against
// the same silent peer: that only doubles the stall.
func TestFetchRootFromPeerTimeoutSkipsRawFallback(t *testing.T) {
	t.Parallel()

	var manifestHits atomic.Int32
	var rawHits atomic.Int32
	peer := hangingBlobPeer(t, &manifestHits, &rawHits)
	syncer := New(testBlobStore(t), nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	root := "sha256:" + strings.Repeat("a", 64)
	err := syncer.fetchRootFromPeerMode(ctx, peer, root, maxBlobRawBytes)
	if err == nil {
		t.Fatal("fetchRootFromPeerMode against a hanging peer succeeded")
	}
	if !isTimeoutError(err) {
		t.Fatalf("error = %v, want timeout class", err)
	}
	if got := rawHits.Load(); got != 0 {
		t.Fatalf("raw fallback hits = %d, want 0 on manifest timeout", got)
	}
}

// A peer that times out joins the dispatch dead set, and later roots
// in the same dispatch skip it without any new request.
func TestFetchOneRootTimeoutMarksDeadPeer(t *testing.T) {
	t.Parallel()

	var manifestHits atomic.Int32
	var rawHits atomic.Int32
	peer := hangingBlobPeer(t, &manifestHits, &rawHits)
	syncer := New(testBlobStore(t), nil, nil)
	dead := newDeadPeerSet()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	root := "sha256:" + strings.Repeat("b", 64)
	if syncer.fetchOneRootMode(ctx, root, []blobPeer{peer}, maxBlobRawBytes, dead) {
		t.Fatal("fetch against a hanging peer succeeded")
	}
	if !dead.has(peer.id) {
		t.Fatal("timed-out peer was not remembered as dead for the dispatch")
	}

	// Same dispatch, fresh context: the dead peer is skipped
	// outright, so no manifest request reaches the hanging handler
	// again.
	hitsBefore := manifestHits.Load()
	if hitsBefore == 0 {
		t.Fatal("first fetch never reached the hanging manifest handler")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if syncer.fetchOneRootMode(ctx2, root, []blobPeer{peer}, maxBlobRawBytes, dead) {
		t.Fatal("fetch against a dead-marked peer succeeded")
	}
	if got := manifestHits.Load(); got != hitsBefore {
		t.Fatalf("manifest hits moved %d -> %d, want the dead peer skipped entirely", hitsBefore, got)
	}
}

// hangingBodyPeer serves empty tag lists but stalls manifest bodies
// after sending headers: the client sees a 200, then silence until it
// goes away. Raw blob hits are counted apart.
func hangingBodyPeer(t *testing.T, rawHits *atomic.Int32) blobPeer {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/concord-blobs/tags/list", func(w http.ResponseWriter, _ *http.Request) {
		body, err := json.Marshal(map[string]any{"name": transport.BlobRepo, "tags": []string{}})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body) //nolint:errcheck // best-effort test body, no XSS sink
	})
	mux.HandleFunc("/v2/concord-blobs/manifests/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{partial")) //nolint:errcheck // best-effort test body, no XSS sink
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("/v2/concord-blobs/blobs/", func(w http.ResponseWriter, r *http.Request) {
		rawHits.Add(1)
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return blobPeer{id: uuid.New(), base: srv.URL + "/v2"}
}

// A peer that stalls mid-body must not wedge the blob tick: the
// per-tick deadline aborts the manifest read (and the tick returns)
// instead of holding a worker on the daemon-lifetime context. The
// timeout-class manifest failure also skips the raw fallback against
// the same silent peer. Not parallel: it shrinks blobTickBudget.
func TestBlobTickHangingBodyTimesOut(t *testing.T) {
	old := blobTickBudget
	blobTickBudget = 300 * time.Millisecond
	t.Cleanup(func() { blobTickBudget = old })

	var rawHits atomic.Int32
	peer := hangingBodyPeer(t, &rawHits)
	syncer := New(testBlobStore(t), nil, nil)
	root := "sha256:" + strings.Repeat("a", 64)
	syncer.rememberWanted([]string{root})

	started := time.Now()
	syncer.tickBlobsPeers(context.Background(), []blobPeer{peer})
	elapsed := time.Since(started)
	if elapsed > 5*time.Second {
		t.Fatalf("tickBlobsPeers took %v with a hanging body, want it bounded near the 300ms tick budget", elapsed)
	}
	if got := rawHits.Load(); got != 0 {
		t.Fatalf("raw fallback hits = %d, want 0 on manifest body timeout", got)
	}
}

// A cancelled dispatch reports every unproven root as failed instead of
// returning success with missing blobs.
func TestBlobCancelledDispatchFailsUnproven(t *testing.T) {
	t.Parallel()

	storeB := testBlobStore(t)
	storeA := testBlobStore(t)
	data := testBlobData(1024)
	root := publishChunked(t, storeA, data)
	peer := testPeer(t, storeA)

	syncer := New(storeB, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	failed := syncer.fetchWantedRoots(ctx, []string{root}, []blobPeer{peer})
	if err, ok := failed[root]; !ok || err == nil {
		t.Fatalf("failed = %v, want root marked failed on cancel", failed)
	}
}

// The raw-failure map is capped on insert even when every entry
// is still backing off: the soonest-expiring entry evicts and the
// just-recorded failure stays.
func TestBlobRawFailCapEvictsSoonestExpiring(t *testing.T) {
	t.Parallel()

	syncer := New(testBlobStore(t), nil, nil)
	now := time.Now()
	syncer.mu.Lock()
	syncer.rawFail = make(map[string]*rawFailure, maxRawFailEntries)
	for i := range maxRawFailEntries {
		key := fmt.Sprintf("peer-%d|root", i)
		syncer.rawFail[key] = &rawFailure{failures: 1, nextOK: now.Add(time.Duration(i+1) * time.Second)}
	}
	syncer.mu.Unlock()

	peer := blobPeer{id: uuid.New()}
	syncer.noteRawFailure(peer, "sha256:newroot")

	syncer.mu.Lock()
	size := len(syncer.rawFail)
	_, oldestKept := syncer.rawFail["peer-0|root"]
	_, newestKept := syncer.rawFail["peer-1023|root"]
	_, freshKept := syncer.rawFail[rawFailKey(peer, "sha256:newroot")]
	syncer.mu.Unlock()
	if size != maxRawFailEntries {
		t.Fatalf("rawFail size = %d, want cap %d", size, maxRawFailEntries)
	}
	if oldestKept {
		t.Fatal("soonest-expiring raw failure kept past cap")
	}
	if !newestKept {
		t.Fatal("latest raw failure evicted past cap")
	}
	if !freshKept {
		t.Fatal("just-recorded raw failure evicted past cap")
	}
}

// A tag root's verified entry caches the parsed chunk list: the
// entry holds the manifest chunks, and deleting a chunk file
// still misses the cache because presence stats the cached list.
func TestBlobVerifiedCacheStoresChunkList(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	store, err := blob.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	data := testBlobData(600 * 1024)
	root := publishChunked(t, store, data)
	syncer := New(store, nil, nil)

	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatal("isComplete false for complete root")
	}
	syncer.mu.Lock()
	entry := syncer.verified[root]
	syncer.mu.Unlock()
	if len(entry.chunks) == 0 {
		t.Fatal("verified entry holds no chunk list for a tag root")
	}
	if entry.dm == "" {
		t.Fatal("verified entry holds no manifest digest for a tag root")
	}

	// Delete one chunk file: the cached chunk list drives the
	// presence check to a miss, and the entry drops.
	victim := entry.chunks[0]
	hexPart := strings.TrimPrefix(victim, "sha256:")
	if err := os.Remove(filepath.Join(dir, "chunks", hexPart[:2], hexPart[2:])); err != nil {
		t.Fatal(err)
	}
	complete, err = syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete after chunk delete: %v", err)
	}
	if complete {
		t.Fatal("isComplete true with a deleted chunk (cached chunk list not statted)")
	}
	syncer.mu.Lock()
	_, cached := syncer.verified[root]
	syncer.mu.Unlock()
	if cached {
		t.Fatal("verified entry kept after chunk deletion")
	}
}

// Raw staging lives under the blob store filesystem, not the OS
// temp dir: the split writer's stage dir is a child of the pinned
// stage root, and finish removes every staged piece (per-piece
// after promotion) leaving no staging dirs behind.
func TestBlobStagingUnderStoreFilesystem(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	root := t.TempDir()
	store, err := blob.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	syncer := New(store, nil, nil)
	syncer.SetStageDir(root)
	if got := syncer.stageRoot(); got != root {
		t.Fatalf("stageRoot = %q, want pinned store root %q", got, root)
	}

	sw, err := newSplitWriter(ctx, store, syncer.stageRoot())
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(sw.stageDir) != root {
		t.Fatalf("stage dir = %q, want direct child of store root %q", sw.stageDir, root)
	}
	if !strings.HasPrefix(filepath.Base(sw.stageDir), blobStagePrefix) {
		t.Fatalf("stage dir base = %q, want %s prefix", filepath.Base(sw.stageDir), blobStagePrefix)
	}
	data := testBlobData(300 * 1024)
	writeAndFinishStage(t, sw, ctx, data)
	assertNoStageDirsRemain(t, root)
}

// writeAndFinishStage writes data through sw and finishes it,
// failing the test on any error or a wrong total.
func writeAndFinishStage(t *testing.T, sw *splitWriter, ctx context.Context, data []byte) {
	t.Helper()
	if _, err := sw.Write(data); err != nil { //nolint:contextcheck // splitWriter.Write takes no ctx; ctx binds via newSplitWriter
		t.Fatal(err)
	}
	chunks, total, err := sw.finish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(data)) || len(chunks) == 0 {
		t.Fatalf("finish chunks=%d total=%d, want chunks>0 total=%d", len(chunks), total, len(data))
	}
}

// assertNoStageDirsRemain fails when any staging dir remains
// under root after finish.
func assertNoStageDirsRemain(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), blobStagePrefix) {
			t.Fatalf("staging dir %q left behind after finish", e.Name())
		}
	}
}

// The startup orphan sweep removes only old concord-blob-stage-*
// dirs: fresh staging dirs, unrelated dirs, and files stay.
func TestBlobStageOrphanSweep(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	now := time.Now()
	oldDir := filepath.Join(root, blobStagePrefix+"old123")
	freshDir := filepath.Join(root, blobStagePrefix+"fresh123")
	otherDir := filepath.Join(root, "unrelated-old")
	oldFile := filepath.Join(root, blobStagePrefix+"afile")
	for _, d := range []string{oldDir, freshDir, otherDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(oldFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-2 * blobStageMaxAge)
	for _, p := range []string{oldDir, otherDir, oldFile} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	if removed := sweepStaleStageDirs(root, now, blobStageMaxAge); removed != 1 {
		t.Fatalf("sweep removed = %d, want 1", removed)
	}
	for _, gone := range []string{oldDir} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("old staging dir %q still present (stat err %v)", gone, err)
		}
	}
	for _, kept := range []string{freshDir, otherDir, oldFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("kept path %q missing: %v", kept, err)
		}
	}
}

// Run (syncer startup) sweeps orphans before its first tick.
func TestBlobStageOrphanSweepAtStartup(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	now := time.Now()
	old := now.Add(-2 * blobStageMaxAge)
	syncer := New(testBlobStore(t), nil, nil)
	syncer.SetStageDir(root)
	orphan := filepath.Join(root, blobStagePrefix+"orphan456")
	if err := os.MkdirAll(orphan, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(orphan, old, old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	syncer.Run(ctx)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("startup sweep left orphan %q (stat err %v)", orphan, err)
	}
}

// coalesceRegistry wraps the chunked test registry, counting manifest
// and blob requests apart and holding manifest answers at a gate so
// tests can pile concurrent callers onto one in-flight dispatch
// before releasing it. A closed gate never blocks later requests.
type coalesceRegistry struct {
	inner        *blobTestRegistry
	gate         chan struct{}
	started      chan struct{}
	manifestHits atomic.Int32
	blobHits     atomic.Int32
}

// ServeHTTP counts and gates manifest requests, counts blob
// requests, and delegates everything to the inner registry.
func (c *coalesceRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/manifests/") {
		c.manifestHits.Add(1)
		select {
		case c.started <- struct{}{}:
		default:
		}
		if c.gate != nil {
			select {
			case <-c.gate:
			case <-r.Context().Done():
				return
			}
		}
	}
	if strings.Contains(r.URL.Path, "/blobs/") {
		c.blobHits.Add(1)
	}
	c.inner.ServeHTTP(w, r)
}

// coalescePeer serves store through a gated counting registry as one
// sync peer.
func coalescePeer(t *testing.T, store *blob.Store, gate chan struct{}) (blobPeer, *coalesceRegistry) {
	t.Helper()
	registry := &coalesceRegistry{
		inner:   &blobTestRegistry{store: store},
		gate:    gate,
		started: make(chan struct{}, 16),
	}
	srv := httptest.NewServer(registry)
	t.Cleanup(srv.Close)
	return blobPeer{id: uuid.New(), base: srv.URL + "/v2"}, registry
}

// awaitManifestStart waits for the first manifest request to reach
// the gated registry, which proves the leader is inside its dispatch.
func awaitManifestStart(t *testing.T, registry *coalesceRegistry) {
	t.Helper()
	select {
	case <-registry.started:
	case <-time.After(10 * time.Second):
		t.Fatal("leader never reached the manifest handler")
	}
}

// countGoroutinesInFrame returns how many goroutines have frame in
// their stack. It backs the parked-waiter waits below: ensure
// waiters have no registry-visible signal, so a parked waiter is
// observable only as a goroutine blocked in waitEnsureResult.
func countGoroutinesInFrame(frame string) int {
	size := 64 << 10
	for {
		buf := make([]byte, size)
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), frame)
		}
		size *= 2
	}
}

// awaitEnsuresParked polls goroutine stacks until at least want
// goroutines are blocked waiting on an in-flight ensure call. While
// the manifest gate is closed a waiter in waitEnsureResult cannot
// leave that frame, so reaching want proves every waiter claimed
// the leader's call before the gate opens - no sleep-establishment.
// The stack count is process-global, so callers must not run with
// t.Parallel: a concurrent coalesce test's waiters would inflate it.
func awaitEnsuresParked(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if got := countGoroutinesInFrame("waitEnsureResult"); got >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ensure waiters parked in waitEnsureResult = %d, want at least %d", countGoroutinesInFrame("waitEnsureResult"), want)
}

// waitManifestHits polls until the manifest count reaches want or the
// deadline passes. The gate holds every manifest answer, so counts
// only move when a dispatch actually starts.
func waitManifestHits(t *testing.T, registry *coalesceRegistry, want int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if registry.manifestHits.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("manifest hits = %d, want at least %d", registry.manifestHits.Load(), want)
}

// ensureOutcome carries one ensureCoalesced result across a goroutine.
type ensureOutcome struct {
	failed map[string]error
	err    error
}

// ensureAsync runs ensureCoalesced in a goroutine and reports its
// result on the returned channel. Tests drive ensureCoalesced (the
// peer-taking core of Ensure, mirroring tickBlobsPeers) because
// Ensure collects peers through the concrete member service.
func ensureAsync(syncer *BlobSyncer, ctx context.Context, roots []string, peers []blobPeer) <-chan ensureOutcome {
	out := make(chan ensureOutcome, 1)
	go func() {
		failed, err := syncer.ensureCoalesced(ctx, roots, peers, nil)
		out <- ensureOutcome{failed: failed, err: err}
	}()
	return out
}

// sharedRootErr fails the test unless got carries a per-root failure
// for root with no outer error, and returns that shared error.
func sharedRootErr(t *testing.T, got ensureOutcome, root, what string) error {
	t.Helper()
	if got.err != nil {
		t.Fatalf("%s err = %v, want nil with a per-root failure", what, got.err)
	}
	rootErr, ok := got.failed[root]
	if !ok || rootErr == nil {
		t.Fatalf("%s failed = %v, want root %s present with an error", what, got.failed, root)
	}
	return rootErr
}

// awaitEnsure collects one ensure outcome or fails on timeout.
func awaitEnsure(t *testing.T, out <-chan ensureOutcome, what string) ensureOutcome {
	t.Helper()
	select {
	case got := <-out:
		return got
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return", what)
		return ensureOutcome{}
	}
}

// Concurrent Ensures for one root share a single dispatch: the
// leader fetches manifest plus chunks once and every waiter reports
// the root complete from that one fetch.
func TestBlobEnsureCoalescesConcurrentSameRoot(t *testing.T) {
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, storeA, data)
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)

	leader := ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer})
	awaitManifestStart(t, registry)
	waiters := make([]<-chan ensureOutcome, 0, 3)
	for range 3 {
		waiters = append(waiters, ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer}))
	}
	// Wait until every waiter is parked on the in-flight call
	// before the gate opens; the handler blocks either way.
	awaitEnsuresParked(t, 3)
	close(gate)

	first := awaitEnsure(t, leader, "leader")
	if first.err != nil || len(first.failed) != 0 {
		t.Fatalf("leader = %+v, want success", first)
	}
	for i, waiter := range waiters {
		got := awaitEnsure(t, waiter, fmt.Sprintf("waiter %d", i))
		if got.err != nil || len(got.failed) != 0 {
			t.Fatalf("waiter %d = %+v, want success", i, got)
		}
	}
	if got := registry.manifestHits.Load(); got != 1 {
		t.Fatalf("manifest hits = %d, want 1 shared dispatch", got)
	}
	if got := registry.blobHits.Load(); got != 3 {
		t.Fatalf("blob hits = %d, want 3 chunks fetched once", got)
	}
	assertBlobComplete(t, syncer, ctx, root)
}

// A failing leader shares its per-root error with every waiter, the
// in-flight registry clears, and the next call retries as a fresh
// dispatch instead of replaying the cached failure.
func TestBlobEnsureLeaderFailureSharedAndRetry(t *testing.T) {
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	sum := sha256.Sum256(testBlobData(12345))
	root := "sha256:" + hex.EncodeToString(sum[:])
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)

	leader := ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer})
	awaitManifestStart(t, registry)
	waiters := make([]<-chan ensureOutcome, 0, 3)
	for range 3 {
		waiters = append(waiters, ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer}))
	}
	awaitEnsuresParked(t, 3)
	close(gate)

	first := awaitEnsure(t, leader, "leader")
	leaderErr := sharedRootErr(t, first, root, "leader")
	for i, waiter := range waiters {
		got := awaitEnsure(t, waiter, fmt.Sprintf("waiter %d", i))
		waiterErr := sharedRootErr(t, got, root, fmt.Sprintf("waiter %d", i))
		if waiterErr.Error() != leaderErr.Error() {
			t.Fatalf("waiter %d err = %v, want the leader's %v shared verbatim", i, waiterErr, leaderErr)
		}
	}
	if got := registry.manifestHits.Load(); got != 1 {
		t.Fatalf("manifest hits = %d, want 1 shared dispatch", got)
	}
	syncer.inflightMu.Lock()
	inflight := len(syncer.inflight)
	syncer.inflightMu.Unlock()
	if inflight != 0 {
		t.Fatalf("inflight = %d entries after failure, want cleared", inflight)
	}

	// Not poisoned: a later call dispatches again and fails on its
	// own merits against the same empty peer.
	retry := awaitEnsure(t, ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer}), "retry")
	if retry.err != nil {
		t.Fatalf("retry err = %v, want a fresh dispatch failure", retry.err)
	}
	if _, ok := retry.failed[root]; !ok {
		t.Fatalf("retry failed = %v, want the root failed again", retry.failed)
	}
	if got := registry.manifestHits.Load(); got != 2 {
		t.Fatalf("manifest hits after retry = %d, want 2 (one fresh dispatch)", got)
	}
}

// A waiter whose context ends returns its own context error while
// the leader keeps fetching for the remaining callers.
func TestBlobEnsureWaiterCtxCancel(t *testing.T) {
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	root := publishChunked(t, storeA, testBlobData(600*1024+123))
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)

	leader := ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer})
	awaitManifestStart(t, registry)

	waiterCtx, cancel := context.WithCancel(ctx)
	waiter := ensureAsync(syncer, waiterCtx, []string{root}, []blobPeer{peer})
	awaitEnsuresParked(t, 1)
	cancel()

	gotWaiter := awaitEnsure(t, waiter, "cancelled waiter")
	if !errors.Is(gotWaiter.err, context.Canceled) {
		t.Fatalf("waiter err = %v, want context.Canceled", gotWaiter.err)
	}
	select {
	case got := <-leader:
		t.Fatalf("leader returned %+v while still gated behind the cancelled waiter", got)
	default:
	}
	close(gate)

	first := awaitEnsure(t, leader, "leader")
	if first.err != nil || len(first.failed) != 0 {
		t.Fatalf("leader = %+v, want success after the waiter bailed", first)
	}
	if got := registry.manifestHits.Load(); got != 1 {
		t.Fatalf("manifest hits = %d, want 1 shared dispatch", got)
	}
	assertBlobComplete(t, syncer, ctx, root)
}

// A leader dying with its own context must not fail a still-live
// waiter: the waiter loops back, becomes the leader, and its
// dispatch succeeds. The leader sees its own context error.
func TestBlobEnsureLeaderCtxCancelWaiterReleads(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	root := publishChunked(t, storeA, testBlobData(600*1024+123))
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)

	leaderCtx, cancel := context.WithCancel(ctx)
	leader := ensureAsync(syncer, leaderCtx, []string{root}, []blobPeer{peer})
	awaitManifestStart(t, registry)
	waiter := ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer})
	awaitEnsuresParked(t, 1)
	cancel()
	close(gate)

	first := awaitEnsure(t, leader, "cancelled leader")
	leaderErr := sharedRootErr(t, first, root, "leader")
	if !errors.Is(leaderErr, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", leaderErr)
	}

	gotWaiter := awaitEnsure(t, waiter, "waiter")
	if gotWaiter.err != nil || len(gotWaiter.failed) != 0 {
		t.Fatalf("waiter = %+v, want success by re-leading after leader ctx failure", gotWaiter)
	}
	if got := registry.manifestHits.Load(); got != 2 {
		t.Fatalf("manifest hits = %d, want 2 (leader attempt plus waiter-led retry)", got)
	}
	assertBlobComplete(t, syncer, ctx, root)
}

// A blob tick overlapping an in-flight Ensure for the same root
// coalesces onto the single dispatch instead of fetching twice:
// one manifest hit serves both callers.
func TestBlobTickCoalescesWithEnsureSameRoot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	root := publishChunked(t, storeA, testBlobData(600*1024+123))
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)
	syncer.rememberWanted([]string{root})

	ensure := ensureAsync(syncer, ctx, []string{root}, []blobPeer{peer})
	awaitManifestStart(t, registry)

	tickDone := make(chan struct{})
	go func() {
		syncer.tickBlobsPeers(ctx, []blobPeer{peer})
		close(tickDone)
	}()
	// Let the tick discover tags and park on the in-flight root.
	awaitEnsuresParked(t, 1)
	close(gate)

	gotEnsure := awaitEnsure(t, ensure, "ensure")
	if gotEnsure.err != nil || len(gotEnsure.failed) != 0 {
		t.Fatalf("ensure = %+v, want success", gotEnsure)
	}
	select {
	case <-tickDone:
	case <-time.After(10 * time.Second):
		t.Fatal("tick did not return after the shared dispatch completed")
	}
	if got := registry.manifestHits.Load(); got != 1 {
		t.Fatalf("manifest hits = %d, want 1 shared dispatch for tick plus Ensure", got)
	}
	assertBlobComplete(t, syncer, ctx, root)
}

// An EnsureRepoDigests pass overlapping a single-root Ensure leads
// only the roots nobody is fetching: the shared root dispatches
// once, the extra root dispatches once, and both callers succeed
// with a complete store.
func TestBlobEnsureRepoDigestsCoalescesOverlap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	rootA := publishChunked(t, storeA, testBlobData(600*1024+123))
	rootB := publishChunked(t, storeA, testBlobData(300*1024+7))
	gate := make(chan struct{})
	peer, registry := coalescePeer(t, storeA, gate)
	syncer := New(storeB, nil, nil)

	single := ensureAsync(syncer, ctx, []string{rootA}, []blobPeer{peer})
	awaitManifestStart(t, registry)

	repoOut := make(chan map[string]error, 1)
	go func() {
		repoOut <- syncer.EnsureRepoDigests(ctx, []blobPeer{peer})
	}()
	// One manifest hit for the single-root leader, one for the repo
	// pass leading the second root. The shared root must not appear
	// twice. Reaching two hits proves the repo pass already claimed
	// the shared root as a wait (the claim precedes its dispatch of
	// the second root), so opening the gate cannot turn the shared
	// root into a second dispatch for that root.
	waitManifestHits(t, registry, 2)
	close(gate)

	first := awaitEnsure(t, single, "single root ensure")
	if first.err != nil || len(first.failed) != 0 {
		t.Fatalf("single = %+v, want success", first)
	}
	select {
	case failed := <-repoOut:
		if len(failed) != 0 {
			t.Fatalf("repo digests failed = %v, want none", failed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("repo digests did not return")
	}
	if got := registry.manifestHits.Load(); got != 2 {
		t.Fatalf("manifest hits = %d, want 2 (one per distinct root)", got)
	}
	assertBlobComplete(t, syncer, ctx, rootA)
	assertBlobComplete(t, syncer, ctx, rootB)
}
