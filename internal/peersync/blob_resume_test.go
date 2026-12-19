// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/transport"
)

// resumeFlakyRegistry serves a manifest plus chunks but fails every
// chunk at or after failFrom with 500.
type resumeFlakyRegistry struct {
	store    *blob.Store
	chunks   []string
	failFrom int
	// calls counts failed chunk requests. Windowed chunk fetch hits
	// the registry concurrently, so handlers increment it atomically.
	calls *atomic.Int64
}

// ServeHTTP routes one flaky registry request.
func (s *resumeFlakyRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := testBlobRest(w, r)
	if !ok {
		return
	}
	dispatchTestServe(w, rest,
		func(digest string) { s.serveResumeBlob(w, digest) },
		func(tag string) { s.serveResumeManifest(w, tag) },
		func() { s.serveResumeTags(w) },
	)
}

// shouldFailChunk reports whether chunk digest must fail with 500.
func (s *resumeFlakyRegistry) shouldFailChunk(digest string) bool {
	for i, c := range s.chunks {
		if c == digest && i >= s.failFrom {
			if s.calls != nil {
				s.calls.Add(1)
			}
			return true
		}
	}
	return false
}

// serveResumeBlob answers one flaky blob GET.
func (s *resumeFlakyRegistry) serveResumeBlob(w http.ResponseWriter, digest string) {
	if s.shouldFailChunk(digest) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	data, err := s.store.GetRaw(digest)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // test writes store bytes, no XSS sink
}

// serveResumeManifest answers one flaky manifest GET.
func (s *resumeFlakyRegistry) serveResumeManifest(w http.ResponseWriter, tag string) {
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
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:errcheck,gosec // test writes store bytes, no XSS sink
}

// serveResumeTags answers the flaky tag listing.
func (s *resumeFlakyRegistry) serveResumeTags(w http.ResponseWriter) {
	body, err := json.Marshal(map[string]any{"name": transport.BlobRepo, "tags": s.store.ListTags(transport.BlobRepo)})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:errcheck // test stub
}

// resumePeer serves store over HTTP with flaky chunk failures.
func resumePeer(t *testing.T, store *blob.Store, chunks []string, failFrom int, calls *atomic.Int64) blobPeer {
	t.Helper()
	srv := httptest.NewServer(&resumeFlakyRegistry{store: store, chunks: chunks, failFrom: failFrom, calls: calls})
	t.Cleanup(srv.Close)
	return blobPeer{id: uuid.New(), base: srv.URL + "/v2"}
}

// Partition resume: bad peer stores one chunk then 500s, good peer
// finishes. HasRaw skips the prefix so the retry converges.
func TestBlobResumePartitionFailover(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, storeA, data)
	_, m := blob.Split(data)
	var badCalls atomic.Int64
	bad := resumePeer(t, storeA, m.Chunks, 1, &badCalls)
	good := testPeer(t, storeA)
	syncer := New(storeB, nil, nil)
	ok := syncer.fetchOneRoot(ctx, root, []blobPeer{bad, good})
	if !ok {
		t.Fatalf("fetchOneRoot failed with failover peers")
	}
	if badCalls.Load() == 0 {
		t.Fatalf("bad peer never hit, failover untested")
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatalf("incomplete after failover")
	}
	next, err := syncer.cursors.load(bad.id, root)
	if err != nil {
		t.Fatalf("cursor load: %v", err)
	}
	if next != 0 {
		t.Fatalf("cursor = %d want 0 after clear", next)
	}
	var assembled []byte
	for _, c := range m.Chunks {
		buf, err := storeB.GetRaw(c)
		if err != nil {
			t.Fatalf("GetRaw: %v", err)
		}
		assembled = append(assembled, buf...)
	}
	if string(assembled) != string(data) {
		t.Fatalf("bytes differ after resume")
	}
}

// Crash between PutRaw and cursor save: chunk stored, cursor still
// zero, reopen keeps bytes, fetch skips the stored prefix.
func TestBlobCrashBetweenPutRawAndCursorSave(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeA := testBlobStore(t)
	dir := t.TempDir()
	storeB1, err := blob.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	data := testBlobData(600*1024 + 123)
	root := publishChunked(t, storeA, data)
	_, m := blob.Split(data)
	err = storeB1.PutRaw(ctx, m.Chunks[0], data[:blob.ChunkSize])
	if err != nil {
		t.Fatalf("PutRaw first chunk: %v", err)
	}
	if !storeB1.HasRaw(m.Chunks[0]) {
		t.Fatalf("HasRaw false after crash store")
	}
	storeB2, err := blob.Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !storeB2.HasRaw(m.Chunks[0]) {
		t.Fatalf("HasRaw false after reopen")
	}
	good := testPeer(t, storeA)
	syncer := New(storeB2, nil, nil)
	next, err := syncer.cursors.load(good.id, root)
	if err != nil {
		t.Fatalf("cursor load: %v", err)
	}
	if next != 0 {
		t.Fatalf("cursor = %d want 0 unsaved", next)
	}
	ok := syncer.fetchOneRoot(ctx, root, []blobPeer{good})
	if !ok {
		t.Fatalf("fetchOneRoot failed after crash resume")
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatalf("incomplete after crash resume")
	}
}

// Corrupt 3 byte cursor value self heals to zero and save proceeds.
func TestBlobCorruptCursorSelfHeals(t *testing.T) {
	t.Parallel()
	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "bbolt.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		_ = kv.Close() //nolint:errcheck // test cleanup
	})
	store := newBlobCursorStore(kv)
	peer := uuid.New()
	root := "sha256:" + strings.Repeat("a", 64)
	key := blobCursorKey(peer, root)
	writeCorruptCursor(t, kv, key)
	assertCursorValue(t, store, peer, root, 0)
	assertCorruptDeleted(t, kv, key)
	if err := store.save(peer, root, 2); err != nil {
		t.Fatalf("save after heal: %v", err)
	}
	assertCursorValue(t, store, peer, root, 2)
}

// writeCorruptCursor stores 3 garbage bytes under key.
func writeCorruptCursor(t *testing.T, kv *kvstore.KVStore, key string) {
	t.Helper()
	err := kv.DB().Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketBlobCursors))
		if err != nil {
			return fmt.Errorf("create cursor bucket: %w", err)
		}
		if err := b.Put([]byte(key), []byte{1, 2, 3}); err != nil {
			return fmt.Errorf("put corrupt cursor: %w", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("write corrupt cursor: %v", err)
	}
}

// assertCursorValue fails when load does not return want.
func assertCursorValue(t *testing.T, store *blobCursorStore, peer uuid.UUID, root string, want uint64) {
	t.Helper()
	next, err := store.load(peer, root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if next != want {
		t.Fatalf("next = %d want %d", next, want)
	}
}

// assertCorruptDeleted fails when key still exists in the bucket.
func assertCorruptDeleted(t *testing.T, kv *kvstore.KVStore, key string) {
	t.Helper()
	err := kv.DB().View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBlobCursors))
		if b == nil {
			return nil
		}
		if v := b.Get([]byte(key)); v != nil {
			t.Errorf("corrupt value not deleted")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("view: %v", err)
	}
}

// 404 failover: empty peer 404s, full peer serves the root.
func TestBlobFailover404(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	storeEmpty := testBlobStore(t)
	data := testBlobData(300*1024 + 7)
	root := publishChunked(t, storeA, data)
	missing := testPeer(t, storeEmpty)
	good := testPeer(t, storeA)
	syncer := New(storeB, nil, nil)
	ok := syncer.fetchOneRoot(ctx, root, []blobPeer{missing, good})
	if !ok {
		t.Fatalf("fetchOneRoot failed on 404 failover")
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatalf("incomplete after 404 failover")
	}
}

// forgedRegistry serves the first chunk with forged bytes.
type forgedRegistry struct {
	store   *blob.Store
	forged  string
	payload []byte
}

// ServeHTTP routes one forged registry request.
func (s *forgedRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := testBlobRest(w, r)
	if !ok {
		return
	}
	if digest, ok := strings.CutPrefix(rest, "blobs/"); ok {
		s.serveForgedBlob(w, digest)
		return
	}
	if tag, ok := strings.CutPrefix(rest, "manifests/"); ok {
		serveRegistryManifest(w, s.store, tag)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// serveForgedBlob answers one blob GET, forging the first chunk.
func (s *forgedRegistry) serveForgedBlob(w http.ResponseWriter, digest string) {
	if digest == s.forged {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(s.payload) //nolint:errcheck // fixed test payload
		return
	}
	raw, err := s.store.GetRaw(digest)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:errcheck,gosec // test writes store bytes, no XSS sink
}

// serveRegistryManifest answers one manifest GET by resolving the tag.
func serveRegistryManifest(w http.ResponseWriter, store *blob.Store, tag string) {
	dm, ok := store.ResolveTag(transport.BlobRepo, tag)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	raw, err := store.GetRaw(dm)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:errcheck,gosec // test writes store bytes, no XSS sink
}

// Forged chunk bytes fail the fetch and publish nothing.
func TestBlobDigestMismatchNoPublish(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(300*1024 + 9)
	root := publishChunked(t, storeA, data)
	_, m := blob.Split(data)
	srv := httptest.NewServer(&forgedRegistry{
		store:   storeA,
		forged:  m.Chunks[0],
		payload: []byte("forged-chunk-bytes"),
	})
	t.Cleanup(srv.Close)
	bad := blobPeer{id: uuid.New(), base: srv.URL + "/v2"}
	assertFetchFails(t, ctx, storeB, root, bad)
}

// Windowed fetch: the cursor saves once per completed window of
// chunkFetchWindow chunks. A failure inside the second window leaves
// the cursor at the first window boundary even though later chunks
// of the failed window landed; resume skips them by existence.
func TestBlobFetchMissingChunksWindowedResume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(8*blob.ChunkSize + 123)
	root := publishChunked(t, storeA, data)
	_, m := blob.Split(data)
	if len(m.Chunks) != 9 {
		t.Fatalf("chunks = %d, want 9", len(m.Chunks))
	}
	bad := resumePeer(t, storeA, m.Chunks, 6, nil)
	syncer := New(storeB, nil, nil)
	dm := mustManifestDigest(t, storeA, root)

	err := syncer.fetchMissingChunks(ctx, bad, m.Chunks, 0, root, dm)
	if err == nil {
		t.Fatal("expected fetch error from flaky peer at chunk 6")
	}
	next, err := syncer.cursors.load(bad.id, root)
	if err != nil {
		t.Fatalf("cursor load: %v", err)
	}
	if next != uint64(chunkFetchWindow) {
		t.Fatalf("cursor = %d, want %d (one completed window)", next, chunkFetchWindow)
	}
	if !storeB.HasRaw(m.Chunks[4]) {
		t.Fatal("chunk 4 should be stored despite sibling failure in its window")
	}
	if storeB.HasRaw(m.Chunks[6]) {
		t.Fatal("chunk 6 stored despite peer failure")
	}

	good := testPeer(t, storeA)
	ferr := syncer.fetchMissingChunks(ctx, good, m.Chunks[next:], next, root, dm)
	if ferr != nil {
		t.Fatalf("resume fetch: %v", ferr)
	}
	next, err = syncer.cursors.load(good.id, root)
	if err != nil {
		t.Fatalf("cursor load after resume: %v", err)
	}
	if next != uint64(len(m.Chunks)) {
		t.Fatalf("cursor = %d, want %d after resume", next, len(m.Chunks))
	}
	for _, c := range m.Chunks {
		if !storeB.HasRaw(c) {
			t.Fatalf("chunk %s missing after resume", c)
		}
	}
}

// mustManifestDigest resolves the manifest digest published
// under root's tag in store, failing the test when absent.
func mustManifestDigest(t *testing.T, store *blob.Store, root string) string {
	t.Helper()
	dm, ok := store.ResolveTag(transport.BlobRepo, strings.TrimPrefix(root, "sha256:"))
	if !ok {
		t.Fatalf("no manifest tag for %s", root)
	}
	return dm
}

// publishAliasManifest stores data's chunks and true-root
// manifest in store, publishes the manifest under the alias
// (content-digest) tag, and returns the alias, the manifest
// digest, and the split manifest.
func publishAliasManifest(t *testing.T, store *blob.Store, data []byte) (string, string, blob.Manifest) {
	t.Helper()
	ctx := context.Background()
	chunks, m := blob.Split(data)
	dataSum := sha256.Sum256(data)
	alias := "sha256:" + hex.EncodeToString(dataSum[:])
	rawManifest, err := json.Marshal(m) //nolint:errchkjson // fixed struct shape
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manifestSum := sha256.Sum256(rawManifest)
	dm := "sha256:" + hex.EncodeToString(manifestSum[:])
	for i, piece := range chunks {
		if err := store.PutRaw(ctx, m.Chunks[i], piece); err != nil {
			t.Fatalf("PutRaw chunk %d: %v", i, err)
		}
	}
	if err := store.PutRaw(ctx, dm, rawManifest); err != nil {
		t.Fatalf("PutRaw manifest: %v", err)
	}
	if err := store.PutTag(blobSyncRepo, strings.TrimPrefix(alias, "sha256:"), dm); err != nil {
		t.Fatalf("PutTag alias: %v", err)
	}
	return alias, dm, m
}

// seedLocalChunks copies the listed chunk indexes from src to dst.
func seedLocalChunks(t *testing.T, src, dst *blob.Store, m blob.Manifest, indexes []int) {
	t.Helper()
	ctx := context.Background()
	for _, idx := range indexes {
		digest := m.Chunks[idx]
		buf, err := src.GetRaw(digest)
		if err != nil {
			t.Fatalf("GetRaw chunk %d: %v", idx, err)
		}
		if err := dst.PutRaw(ctx, digest, buf); err != nil {
			t.Fatalf("PutRaw chunk %d: %v", idx, err)
		}
	}
}

// chunkCountingRegistry serves a store like blobTestRegistry but
// counts blob GETs per digest so resume tests can prove which
// chunks were (not) fetched.
type chunkCountingRegistry struct {
	store *blob.Store
	mu    sync.Mutex
	gets  map[string]int
}

// ServeHTTP routes one counting registry request.
func (s *chunkCountingRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := testBlobRest(w, r)
	if !ok {
		return
	}
	dispatchTestServe(w, rest,
		func(digest string) { s.serveCountingBlob(w, digest) },
		func(tag string) { serveRegistryManifest(w, s.store, tag) },
		func() { serveResumeTagsFor(w, s.store) },
	)
}

// serveCountingBlob answers one blob GET and counts it.
func (s *chunkCountingRegistry) serveCountingBlob(w http.ResponseWriter, digest string) {
	s.mu.Lock()
	if s.gets == nil {
		s.gets = make(map[string]int)
	}
	s.gets[digest]++
	s.mu.Unlock()
	data, err := s.store.GetRaw(digest)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // test writes store bytes, no XSS sink
}

// getsFor returns how many blob GETs digest received.
func (s *chunkCountingRegistry) getsFor(digest string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gets[digest]
}

// serveResumeTagsFor answers the tag listing for store.
func serveResumeTagsFor(w http.ResponseWriter, store *blob.Store) {
	body, err := json.Marshal(map[string]any{"name": transport.BlobRepo, "tags": store.ListTags(transport.BlobRepo)})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:errcheck // test stub
}

// Alias-manifest resume: the cursor is bound to the manifest
// digest (dm), so a resume for an alias tag (manifest root != tag
// root) keeps its offset instead of resetting to chunk zero every
// tick. Proven by a deliberately missing prefix chunk: with the
// cursor retained at chunk 4, the missing chunk 2 is never
// re-fetched and the fetch fails missing-chunk instead of
// silently rewinding; once chunk 2 is restored locally, the same
// cursor finishes and publishes the alias tag.
func TestBlobAliasResumeCursorBoundToManifest(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storeA := testBlobStore(t)
	storeB := testBlobStore(t)
	data := testBlobData(8*blob.ChunkSize + 123)
	// Publish the true-root manifest under the alias (content)
	// tag, the shape raw conversion produces.
	alias, dm, m := publishAliasManifest(t, storeA, data)
	if m.Root == alias {
		t.Fatal("test setup: alias equals true root, not an alias case")
	}

	registry := &chunkCountingRegistry{store: storeA}
	srv := httptest.NewServer(registry)
	t.Cleanup(srv.Close)
	peer := blobPeer{id: uuid.New(), base: srv.URL + "/v2"}

	// Local prefix: chunks 0,1,3 present, chunk 2 deliberately
	// missing, cursor bound to dm at offset 4.
	seedLocalChunks(t, storeA, storeB, m, []int{0, 1, 3})
	syncer := New(storeB, nil, nil)
	if err := syncer.cursors.saveBound(peer.id, alias, dm, 4); err != nil {
		t.Fatalf("seed bound cursor: %v", err)
	}

	if syncer.fetchOneRoot(ctx, alias, []blobPeer{peer}) {
		t.Fatal("fetch succeeded with prefix chunk 2 missing (cursor must have rewound)")
	}
	if got := registry.getsFor(m.Chunks[2]); got != 0 {
		t.Fatalf("chunk 2 fetched %d times, want 0 (cursor retained at 4)", got)
	}
	if got := registry.getsFor(m.Chunks[4]); got == 0 {
		t.Fatal("chunk 4 never fetched, resume did not progress from cursor")
	}

	// Restore chunk 2 locally; the retained cursor now finishes.
	buf, err := storeA.GetRaw(m.Chunks[2])
	if err != nil {
		t.Fatalf("GetRaw chunk 2: %v", err)
	}
	if err := storeB.PutRaw(ctx, m.Chunks[2], buf); err != nil {
		t.Fatalf("PutRaw chunk 2: %v", err)
	}
	if !syncer.fetchOneRoot(ctx, alias, []blobPeer{peer}) {
		t.Fatal("fetch failed after chunk 2 restored")
	}
	complete, err := syncer.isComplete(ctx, alias)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if !complete {
		t.Fatal("alias root incomplete after resume finish")
	}
}

// assertFetchFails fails when a forged fetch succeeds or publishes.
func assertFetchFails(t *testing.T, ctx context.Context, store *blob.Store, root string, bad blobPeer) {
	t.Helper()
	syncer := New(store, nil, nil)
	if syncer.fetchOneRoot(ctx, root, []blobPeer{bad}) {
		t.Fatalf("fetchOneRoot succeeded with forged chunk")
	}
	complete, err := syncer.isComplete(ctx, root)
	if err != nil {
		t.Fatalf("isComplete: %v", err)
	}
	if complete {
		t.Fatalf("complete true after forgery")
	}
	if _, ok := store.ResolveTag(transport.BlobRepo, strings.TrimPrefix(root, "sha256:")); ok {
		t.Fatalf("manifest tag published after mismatch")
	}
}

// A legacy (unbound) save on a cold store must preserve the
// persisted dm binding and monotonic counter instead of demoting
// the bound cursor written before the restart.
func TestBlobLegacySavePreservesBoundCursorColdKV(t *testing.T) {
	t.Parallel()
	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "bbolt.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		_ = kv.Close() //nolint:errcheck // test cleanup
	})
	peer := uuid.New()
	root := "sha256:" + strings.Repeat("a", 64)
	dm := "sha256:" + strings.Repeat("b", 64)

	warm := newBlobCursorStore(kv)
	if err := warm.saveBound(peer, root, dm, 4); err != nil {
		t.Fatalf("saveBound: %v", err)
	}

	// Cold store: nothing cached in memory, same KV underneath.
	cold := newBlobCursorStore(kv)
	if err := cold.save(peer, root, 2); err != nil {
		t.Fatalf("legacy save on cold store: %v", err)
	}

	restarted := newBlobCursorStore(kv)
	next, bound, err := restarted.loadBound(peer, root, dm)
	if err != nil {
		t.Fatalf("loadBound after restart: %v", err)
	}
	if !bound {
		t.Fatal("bound cursor demoted to unbound by legacy cold save")
	}
	if next != 4 {
		t.Fatalf("cursor after legacy save = %d, want 4 (monotonic bound value preserved)", next)
	}

	// A legacy save past the stored counter advances but stays bound.
	if err := cold.save(peer, root, 6); err != nil {
		t.Fatalf("legacy save advancing: %v", err)
	}
	restarted2 := newBlobCursorStore(kv)
	next, bound, err = restarted2.loadBound(peer, root, dm)
	if err != nil {
		t.Fatalf("loadBound after advancing save: %v", err)
	}
	if !bound || next != 6 {
		t.Fatalf("after advancing legacy save: next=%d bound=%v, want 6/true", next, bound)
	}
}
