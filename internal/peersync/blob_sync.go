// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package peersync replicates blobs peer to peer with want/have anti-entropy.
// Wanted digests come from specs; peer tag listings show what each peer has.
// Missing roots fetch as manifest plus chunks or as raw bytes converted to chunks.
// Cursors track next chunk per peer and root so restarts resume. Workers stagger
// starts and cap concurrency so ticks stay flat. AP by design: progress on
// contact, block on absence, resume without rework.
package peersync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/registry"
	"github.com/podomy/concord/internal/transport"
	"github.com/podomy/concord/internal/workload"
)

// BlobManifest is one content-addressed blob as an ordered chunk list.
// It aliases the blob package contract so the wire format has exactly
// one definition.
type BlobManifest = blob.Manifest

// blobIface is the local blob store the syncer replicates into. It
// lists exactly the *blob.Store methods the syncer needs, so the
// registry store satisfies it with no adapter: the compile-time
// assertion below proves the runtime wiring. Chunks ride PutRaw (each
// at most the fixed chunk size, so memory stays flat); manifests ride
// PutRaw plus PutTag under the sync repo, which doubles as the
// completion record and the publish index peers discover.
type blobIface interface {
	HasBlob(digest string) bool
	HasRaw(digest string) bool
	OpenBlob(digest string) (io.ReadCloser, int64, error)
	PutRaw(ctx context.Context, digest string, data []byte) error
	GetRaw(digest string) ([]byte, error)
	GetRawSize(digest string) (int64, bool)
	PutTag(repo, tag, digest string) error
	ResolveTag(repo, tag string) (string, bool)
	ListTags(repo string) []string
}

// blobStoreConformance proves *blob.Store satisfies blobIface, so the
// runtime passes the registry store straight into New.
var _ blobIface = (*blob.Store)(nil)

// BlobSyncer replicates blobs peer to peer to replace the blob sync
// extension. The journal stays pointers-only: specs carry digests, and
// this loop fetches the bytes from peer registries over plain HTTP to
// the registry port. Verification is by digest, so the mesh needs no
// extra trust beyond the prior sync. It blocks instead of
// half-provisioning: Ensure reports an error until every wanted digest
// is complete, and the reconciler must not start a workload before
// Ensure returns nil.
//
// Two shapes replicate. Chunked roots arrive as manifest plus chunks
// and resume per chunk from persisted cursors. Raw content digests
// (file bytes, image layers) arrive as one stream, split locally into
// fixed pieces, and publish as an alias manifest so later ticks and
// peers use the resumable chunked path. Anti-entropy runs every
// blobPullInterval, mirroring the journal pull loop cadence. Each tick
// tries wanted digests first, then peer-published tags, against alive
// peers in a rotated order with staggered worker starts and at most
// four concurrent fetches. One failure soft-fails and retries next
// tick; partitions resume monotonically because cursors never retreat.
// There is no all to all exchange: each digest comes from the first
// peer that serves it.
type BlobSyncer struct {
	store   blobIface
	members *peerdiscovery.MemberService
	logger  *logs.Logger
	client  *transport.BlobClient
	mu      sync.Mutex
	// inflightMu guards inflight, the per-root ensure singleflight
	// registry. Lock ordering: inflightMu and mu are never held at
	// the same time. Claim and publish take inflightMu alone, the
	// verified cleanup takes mu alone, and neither lock is held
	// during a fetch dispatch, so a slow peer cannot block
	// registration for other roots.
	inflightMu sync.Mutex
	inflight   map[string]*ensureCall
	// verified caches roots proven complete by a full content
	// verification in this process, keyed by digest. Entries expire
	// after verifiedRootTTL, so same-size corruption after caching
	// is re-verified within minutes instead of latching, and
	// deletion heals immediately via the presence check. Tag roots
	// also cache their parsed chunk list (and manifest digest), so
	// a cache hit checks chunk presence against the cached list
	// instead of re-reading and re-parsing the manifest every call.
	verified map[string]verifiedEntry
	// rawFail tracks consecutive raw-fallback failures per
	// (peer, root) so a garbage-serving peer backs off instead of
	// being re-streamed every tick. Guarded by mu.
	rawFail map[string]*rawFailure
	// chunkSem bounds concurrent chunk fetches across all roots and
	// windows in this syncer. Without it, four root workers times a
	// four-chunk window offer sixteen simultaneous GETs at one peer
	// registry whose download semaphore admits eight and fail-fasts
	// the rest with 503 - self-inflicted churn on every converge.
	// Nil disables the bound (struct-literal syncers in tests).
	chunkSem chan struct{}
	wanted   map[string]struct{}
	cursors  *blobCursorStore
	ticks    uint64
	absent   map[uuid.UUID]int
	live     func() []workload.Spec
	// stageDir, when set, is the parent for raw-fallback staging
	// directories. Empty derives it from the store (see stageRoot).
	stageDir string
}

// Blob pull cadence mirrors the journal loop defaultPullInterval so blob
// and journal convergence share one beat.
const blobPullInterval = 5 * time.Second

// blobMaxConcurrent caps concurrent root fetches per tick. Memory stays
// flat because each fetch streams at most one chunk into memory.
const blobMaxConcurrent = 4

// blobWorkerStagger spaces worker starts so concurrent roots do not
// open connections in the same instant. Each worker adds 0-200ms of
// random jitter on top of its stagger slot, so restarts do not burst
// in lockstep. Workers stay at 4 and roots at 8 per tick.
const blobWorkerStagger = 100 * time.Millisecond

// blobWorkerJitterMax bounds the per worker start jitter.
const blobWorkerJitterMax = 200 * time.Millisecond

// blobMaxRootsPerTick bounds per-tick fetch work so one far-behind
// peer cannot starve the loop, mirroring the journal loop page cap.
// Wanted digests go first; discovered tags fill the remainder with a
// rotating start for fairness.
const blobMaxRootsPerTick = 8

// blobPeerOrPortDefault is the registry port fallback. The live value
// comes from registry.Port; this constant only covers a zero or garbage value.
const blobPeerOrPortDefault = 8444

// blobSyncRepo is the registry repository holding sync metadata: one
// tag per replicated root pointing at its manifest JSON. Blob bytes
// themselves are repo-independent on the wire.
const blobSyncRepo = transport.BlobRepo

// maxDiscoveredRawBytes caps the raw fallback for roots that were
// merely discovered from peer tags (not wanted by any local spec).
// Discovered pre-positioning of large artifacts can wait for a
// wanted fetch at the full maxBlobRawBytes cap; the lower cap
// bounds what one garbage-serving peer can force this node to
// stream and stage per attempt for content nobody asked for.
const maxDiscoveredRawBytes = 64 << 20

// rawBackoffBase and rawBackoffMax bound the raw-fallback failure
// backoff per (peer, root): 5s doubling to 5m, mirroring the
// memberlist join backoff cadence.
const (
	rawBackoffBase = 5 * time.Second
	rawBackoffMax  = 5 * time.Minute
)

// maxRawFailEntries caps tracked raw-failure keys; past the cap the
// soonest-expiring entries evict on insert (see pruneRawFailLocked).
const maxRawFailEntries = 1024

// rawFailure tracks consecutive raw-fallback failures for one
// (peer, root) key.
type rawFailure struct {
	failures int
	nextOK   time.Time
}

// verifiedEntry is one verified-cache record: when the root was
// proven complete, plus (for tag roots) the manifest digest and
// chunk list parsed at verification time. Chunk presence on a
// cache hit is checked against this list; the manifest digest
// guards against a republished tag moving to another manifest.
type verifiedEntry struct {
	at     time.Time
	chunks []string
	dm     string
}

// maxVerifiedEntries bounds the verified cache. Past it, an insert
// first sweeps expired entries, then evicts oldest-verified live
// entries until the cache is back at the cap, so a long-lived
// process verifying many distinct roots cannot grow it without
// bound inside the TTL window.
const maxVerifiedEntries = 1024

// blobRawDelay returns the wait before the next raw attempt after
// failures consecutive failures: base doubling capped at the max.
func blobRawDelay(failures int) time.Duration {
	d := rawBackoffBase
	for i := 1; i < failures && d < rawBackoffMax; i++ {
		d *= 2
	}
	if d > rawBackoffMax {
		d = rawBackoffMax
	}
	return d
}

// rawFailKey encodes the backoff key for one peer and root.
func rawFailKey(peer blobPeer, root string) string {
	return peer.id.String() + "|" + root
}

// rawBackoffActive reports whether the raw fallback for
// (peer, root) is still backing off from earlier failures.
func (b *BlobSyncer) rawBackoffActive(peer blobPeer, root string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	fail, ok := b.rawFail[rawFailKey(peer, root)]
	return ok && time.Now().Before(fail.nextOK)
}

// pruneRawFailLocked enforces maxRawFailEntries, evicting the
// soonest-expiring entries first (expired entries expire soonest
// by construction) in one sort. The caller must hold b.mu.
func (b *BlobSyncer) pruneRawFailLocked() {
	excess := len(b.rawFail) - maxRawFailEntries
	if excess <= 0 {
		return
	}
	keys := make([]string, 0, len(b.rawFail))
	for key := range b.rawFail {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, c string) int {
		return b.rawFail[a].nextOK.Compare(b.rawFail[c].nextOK)
	})
	for _, key := range keys[:excess] {
		delete(b.rawFail, key)
	}
}

// noteRawFailure records one raw-fallback failure for
// (peer, root), pushing its next attempt out by blobRawDelay. The
// map is capped on insert: past maxRawFailEntries the
// soonest-expiring entries evict even when every entry is still
// backing off, so garbage-peer churn cannot grow it without bound.
func (b *BlobSyncer) noteRawFailure(peer blobPeer, root string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rawFail == nil {
		b.rawFail = make(map[string]*rawFailure)
	}
	key := rawFailKey(peer, root)
	fail := b.rawFail[key]
	if fail == nil {
		fail = &rawFailure{}
		b.rawFail[key] = fail
	}
	fail.failures++
	fail.nextOK = time.Now().Add(blobRawDelay(fail.failures))
	b.pruneRawFailLocked()
}

// noteRawSuccess clears the raw-fallback failure state for
// (peer, root) after a verified raw fetch.
func (b *BlobSyncer) noteRawSuccess(peer blobPeer, root string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.rawFail, rawFailKey(peer, root))
}

// blobFileRepo is the file artifact repo holding workload file bytes.
// Blobs are repo-independent on the wire, so fetching via either repo
// reaches the same bytes. Discovery lists tags from both repos so file
// and image artifacts converge even when only one repo publishes.
const blobFileRepo = "concord-files"

// maxBlobRawBytes caps one raw content fetch. It matches the manifest
// total size cap so no single blob can exhaust disk.
const maxBlobRawBytes = 32 << 30

// maxManifestStored caps manifest JSON read back from the local store.
// Manifests are small by construction; anything larger is corrupt.
const maxManifestStored = 16 << 20

// blobCursorDepartedTicks counts consecutive ticks a peer may stay absent
// from membership before its cursors are deleted. Completed roots are
// still deleted promptly on completion; this sweep only reclaims cursors
// for peers that left and never returned. Twelve ticks is one minute at
// the 5s cadence, long enough to ride out a flapping member.
const blobCursorDepartedTicks = 12

// blobMaxTagsPerRepo caps tracked tags per repo during discovery. A peer
// listing beyond the cap is truncated and the excess is skipped with a
// debug log, so a malicious or corrupt peer cannot grow memory or fetch
// work without bound. Blob bytes are never deleted here; chunk and raw
// garbage collection stays operator owned, matching docs/files.md.
const blobMaxTagsPerRepo = 1024

// New creates a blob syncer. Cursors start memory only; call
// AttachCursorStore before Run for bbolt persistence across restarts.
// A nil logger becomes a no-op logger.
func New(store blobIface, members *peerdiscovery.MemberService, logger *logs.Logger) *BlobSyncer {
	if logger == nil {
		logger = logs.NewNop()
	}
	return &BlobSyncer{
		store:    store,
		members:  members,
		logger:   logger,
		client:   transport.NewBlobClient(),
		wanted:   make(map[string]struct{}),
		cursors:  newBlobCursorStore(nil),
		absent:   make(map[uuid.UUID]int),
		verified: make(map[string]verifiedEntry),
		rawFail:  make(map[string]*rawFailure),
		inflight: make(map[string]*ensureCall),
		chunkSem: make(chan struct{}, maxConcurrentChunkFetches),
	}
}

// SetAuthToken sets the registry credential presented to peers.
// Empty leaves requests unauthenticated (loopback-only tests).
func (b *BlobSyncer) SetAuthToken(token []byte) {
	if b != nil && b.client != nil {
		b.client.SetAuthToken(token)
	}
}

// AttachCursorStore wires bbolt persistence for fetch cursors. Call once
// before Run with the shared KVStore; a nil argument keeps RAM-only
// cursors for tests. Entries saved between New and Attach carry over
// into the new store instead of being discarded. It holds b.mu so a
// concurrent tick cannot race the pointer swap. Loads consult the
// database on memory miss, so a stale zero never hides a larger
// persisted cursor.
func (b *BlobSyncer) AttachCursorStore(kv *kvstore.KVStore) {
	if kv == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	next := newBlobCursorStore(kv)
	b.cursors.mu.Lock()
	cloned := make(map[string]uint64, len(b.cursors.mem))
	maps.Copy(cloned, b.cursors.mem)
	clonedDM := make(map[string]string, len(b.cursors.memDM))
	maps.Copy(clonedDM, b.cursors.memDM)
	b.cursors.mu.Unlock()
	next.mem = cloned
	next.memDM = clonedDM
	b.cursors = next
}

// cursorStore returns the active cursor store under b.mu so Attach
// cannot race tick fetches on the pointer itself. The store keeps its
// own lock for entry access.
func (b *BlobSyncer) cursorStore() *blobCursorStore {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cursors
}

// WantedFromSpecs returns the deduped file digests a set of workload
// specs needs, first seen order. The reconciler must call Ensure with
// these file digests before start. Image config and layer digests are
// not in Spec: the caller resolves the image reference against the
// local registry manifest (like the CR puller does) and merges those
// digests via WantedWithImages before Ensure. Image tags stay local:
// tag mappings are mutable and only the bytes replicate, so workloads
// should pin image digests.
func WantedFromSpecs(specs []workload.Spec) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, spec := range specs {
		if spec.Removed {
			continue
		}
		for _, file := range spec.Files {
			norm, ok := normalizeBlobDigest(file.Digest)
			if !ok {
				continue
			}
			_, ok = seen[norm]
			if ok {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

// WantedWithImages merges file digests from specs with known image
// config and layer digests, deduped first seen order. Files come
// first so file misses report first. Invalid image entries are
// skipped, same as WantedFromSpecs skips bad file entries.
func WantedWithImages(specs []workload.Spec, imageDigests []string) []string {
	files := WantedFromSpecs(specs)
	seen := make(map[string]struct{}, len(files)+len(imageDigests))
	var out []string
	for _, digest := range files {
		_, ok := seen[digest]
		if ok {
			continue
		}
		seen[digest] = struct{}{}
		out = append(out, digest)
	}
	for _, digest := range imageDigests {
		norm, ok := normalizeBlobDigest(digest)
		if !ok {
			continue
		}
		_, ok = seen[norm]
		if ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// Run starts the anti-entropy loop and blocks until ctx is cancelled.
// Every tick lists members for tag discovery; fetch work is skipped
// when there is nothing wanted or published.
func (b *BlobSyncer) Run(ctx context.Context) {
	// Reclaim staging dirs orphaned by a crashed previous process
	// before the first tick stages anything new.
	sweepStaleStageDirs(b.stageRoot(), time.Now(), blobStageMaxAge)
	ticker := time.NewTicker(blobPullInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.tickBlobs(ctx)
		}
	}
}

// ensureCall is one in-flight per-root ensure dispatch. The leader
// (first caller for the root) fills err and closes done under
// inflightMu; waiters read err only after done closes, so the
// channel close orders the write. err is the leader's per-root
// failure (nil on success), shared verbatim with every waiter.
type ensureCall struct {
	done chan struct{}
	err  error
}

// Ensure records digests as wanted and fetches them now from alive
// peers. It returns nil only when every digest is locally complete, so
// the reconciler path gates process start on it: a missing blob fails
// the start and the next tick retries, never a half-staged binary.
// Blobs are repo-independent on the wire, so one fetch via the sync
// repo reaches bytes pushed to either concord-blobs or concord-files.
// Call with file digests from WantedFromSpecs plus image config and
// layers via WantedWithImages when known. Concurrent Ensures for the
// same root coalesce onto one dispatch (see ensureCoalesced): the
// first caller leads, later callers wait for its result instead of
// dispatching duplicate fetches against the same peers.
func (b *BlobSyncer) Ensure(ctx context.Context, digests []string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}
	if b.store == nil {
		return fmt.Errorf("blob syncer has no store") //nolint:perfsprint // plain error, no wrap target
	}
	clean, err := cleanDigests(digests)
	if err != nil {
		return fmt.Errorf("clean blob digests: %w", err)
	}
	b.rememberWanted(clean)
	if len(clean) == 0 {
		return nil
	}
	peers, err := b.collectBlobPeers()
	if err != nil {
		return err
	}
	failed, waitErr := b.ensureCoalesced(ctx, clean, peers, nil)
	if len(failed) > 0 {
		b.mu.Lock()
		for digest := range failed {
			delete(b.verified, digest)
		}
		b.mu.Unlock()
	}
	if waitErr != nil {
		return waitErr
	}
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("blob sync: %d of %d digests still missing: %s", len(failed), len(clean), missingSummary(failed))
}

// EnsureRepoDigests lists tags from peers for both sync repos and
// fetches missing roots. It covers concord-blobs and concord-files so
// file and image artifacts converge even when only one repo publishes.
// Fetch uses the repo-independent blob namespace, so one fetch path
// serves both. It returns the roots still incomplete with last errors.
// Roots already in flight coalesce onto the running dispatch (see
// ensureCoalesced), so a repo pass overlapping an Ensure for the same
// root does not fetch it twice.
func (b *BlobSyncer) EnsureRepoDigests(ctx context.Context, peers []blobPeer) map[string]error {
	failed := make(map[string]error)
	err := ctx.Err()
	if err != nil {
		return failed
	}
	if b.store == nil {
		return failed
	}
	tags := b.collectRepoTags(ctx, peers)
	clean := filterValidDigests(tags)
	if len(clean) == 0 {
		return failed
	}
	// Repo-tagged roots are discovered, not wanted: raw fallback
	// stays under the discovered cap (see maxDiscoveredRawBytes).
	rawCaps := make(map[string]int64, len(clean))
	for _, root := range clean {
		rawCaps[root] = maxDiscoveredRawBytes
	}
	failed, waitErr := b.ensureCoalesced(ctx, clean, peers, rawCaps)
	if waitErr != nil {
		// ensureCoalesced already recorded a per-root context error
		// in failed for every unproven root; the map is this entry
		// point's whole error contract.
		b.logger.Debug("blob repo ensure cancelled while waiting", logs.Error(waitErr))
	}
	return failed
}

// ensureCoalesced fetches roots with per-root singleflight so
// concurrent Ensure and EnsureRepoDigests callers for overlapping
// roots share one dispatch per root instead of each spawning its own
// fetch pool. Registration is atomic for the whole root set: roots
// with no in-flight call become this caller's led roots (registered
// before any dispatch), roots already in flight become waits. The
// caller first dispatches its led roots once via
// fetchWantedRootsMode, then waits for the rest, so a caller that
// both leads and waits never delays its own lead behind another
// caller's fetch and no wait cycle can form (only the first
// registrant for a root leads it). The leader's context, peer list,
// and rawCaps govern the shared dispatch; a waiter whose own context
// ends while waiting returns that context error (and per-root
// context errors in the failed map), while the leader keeps running
// for the remaining waiters. A non-context leader failure is shared
// verbatim with every waiter. A leader failure caused by the
// leader's own context ending (Canceled or DeadlineExceeded) is not
// shared with a waiter whose context is still alive: that waiter
// loops back through registration to re-lead or re-wait, since the
// failure says nothing about the root. Nothing is cached in the
// registry, so the next call retries as a fresh leader. A waiter
// that hears success
// re-checks local completeness before trusting it (mirroring the
// transport session singleflight): a root deleted in between loops
// back through registration instead of being reported present. A
// nil rawCaps map allows the full raw cap per root, matching
// fetchWantedRootsMode. Lock ordering: inflightMu and mu are never
// held together (see the inflightMu field comment), and no lock is
// held during dispatch or waits.
func (b *BlobSyncer) ensureCoalesced(ctx context.Context, roots []string, peers []blobPeer, rawCaps map[string]int64) (map[string]error, error) {
	failed := make(map[string]error)
	pending := dedupeRoots(roots)
	for len(pending) > 0 {
		err := ctx.Err()
		if err != nil {
			markPendingCancelled(failed, pending, nil, err)
			return failed, fmt.Errorf("context cancelled: %w", err)
		}
		led, wait := b.claimEnsureCalls(pending)
		proven := make(map[string]struct{})
		if len(led) > 0 {
			b.dispatchEnsureLed(ctx, pending, led, peers, rawCaps, failed, proven)
		}
		retry, waitErr := b.waitEnsureCalls(ctx, pending, wait, failed, proven)
		if waitErr != nil {
			markPendingCancelled(failed, pending, proven, ctx.Err())
			return failed, waitErr
		}
		if len(retry) == 0 {
			break
		}
		pending = retry
	}
	return failed, nil
}

// dedupeRoots drops duplicate roots preserving first-seen order.
// Callers dedupe already (cleanDigests, tag compaction), but a
// duplicate here would register the same root twice in one claim.
func dedupeRoots(roots []string) []string {
	seen := make(map[string]struct{}, len(roots))
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		_, ok := seen[root]
		if ok {
			continue
		}
		seen[root] = struct{}{}
		out = append(out, root)
	}
	return out
}

// claimEnsureCalls splits roots into this caller's led roots (newly
// registered in-flight calls) and waits (calls a concurrent caller
// is already leading). The whole set registers under one inflightMu
// hold so overlapping callers cannot both lead the same root.
func (b *BlobSyncer) claimEnsureCalls(roots []string) (map[string]*ensureCall, map[string]*ensureCall) {
	led := make(map[string]*ensureCall)
	wait := make(map[string]*ensureCall)
	b.inflightMu.Lock()
	defer b.inflightMu.Unlock()
	if b.inflight == nil {
		b.inflight = make(map[string]*ensureCall)
	}
	for _, root := range roots {
		call, ok := b.inflight[root]
		if ok {
			wait[root] = call
			continue
		}
		call = &ensureCall{done: make(chan struct{})}
		b.inflight[root] = call
		led[root] = call
	}
	return led, wait
}

// publishEnsureCalls settles led calls with their per-root errors
// (a root absent from errs succeeded). Each call leaves the registry
// and its done channel closes under the same inflightMu hold, so a
// new claim for the root cannot race the close.
func (b *BlobSyncer) publishEnsureCalls(led map[string]*ensureCall, errs map[string]error) {
	b.inflightMu.Lock()
	defer b.inflightMu.Unlock()
	for root, call := range led {
		current, ok := b.inflight[root]
		if ok && current == call {
			delete(b.inflight, root)
		}
		call.err = errs[root]
		close(call.done)
	}
}

// dispatchEnsureLed runs the one dispatch for this caller's led
// roots and publishes every led call, updating failed and proven.
// Failed roots lose any verified entry before waiters wake, so a
// waiter never re-checks a stale success for a root the leader
// could not fetch.
func (b *BlobSyncer) dispatchEnsureLed(ctx context.Context, pending []string, led map[string]*ensureCall, peers []blobPeer, rawCaps map[string]int64, failed map[string]error, proven map[string]struct{}) {
	ledRoots := make([]string, 0, len(led))
	for _, root := range pending {
		_, ok := led[root]
		if ok {
			ledRoots = append(ledRoots, root)
		}
	}
	dispatchFailed := b.fetchWantedRootsMode(ctx, ledRoots, peers, rawCaps)
	b.mu.Lock()
	for root := range dispatchFailed {
		delete(b.verified, root)
	}
	b.mu.Unlock()
	b.publishEnsureCalls(led, dispatchFailed)
	for _, root := range ledRoots {
		ferr, ok := dispatchFailed[root]
		if ok {
			failed[root] = ferr
			continue
		}
		delete(failed, root)
		proven[root] = struct{}{}
	}
}

// waitEnsureCalls waits for every waited root in pending order,
// recording shared leader failures in failed, proven successes in
// proven, and roots whose success did not survive the completeness
// re-check in the returned retry list. A leader failure caused by
// the leader's own context ending also lands in the retry list when
// this caller's context is still alive, so the caller loops back to
// re-lead or re-wait instead of inheriting a foreign cancellation.
// A context end while waiting stops the waits and returns the
// context error; the caller marks the still-unproven roots
// cancelled.
func (b *BlobSyncer) waitEnsureCalls(ctx context.Context, pending []string, wait map[string]*ensureCall, failed map[string]error, proven map[string]struct{}) ([]string, error) {
	var retry []string
	for _, root := range pending {
		call, ok := wait[root]
		if !ok {
			continue
		}
		complete, rootErr, ctxErr := b.waitEnsureResult(ctx, root, call)
		if ctxErr != nil {
			return retry, ctxErr
		}
		if rootErr != nil {
			// A leader-context failure (the leader's ctx ended
			// mid-dispatch) must not fail a still-live waiter:
			// loop back through registration so this caller can
			// re-lead or wait on the next leader. Non-context
			// leader failures stay shared verbatim.
			err := ctx.Err()
			if err == nil && isContextError(rootErr) {
				delete(failed, root)
				retry = append(retry, root)
				continue
			}
			failed[root] = rootErr
			continue
		}
		if complete {
			delete(failed, root)
			proven[root] = struct{}{}
			continue
		}
		retry = append(retry, root)
	}
	return retry, nil
}

// waitEnsureResult waits for one led call or the caller's context.
// It returns the post-success completeness verdict, the leader's
// shared per-root error, or a context error when the caller's own
// context ends first (the leader keeps running for other waiters).
// The leader error is reported verbatim for the caller to share or,
// for a leader-context error, to retry on (see waitEnsureCalls).
// Success does not itself prove the root is still present, hence
// the isComplete re-check on the caller's context.
func (b *BlobSyncer) waitEnsureResult(ctx context.Context, root string, call *ensureCall) (bool, error, error) {
	err := ctx.Err()
	if err != nil {
		return false, nil, fmt.Errorf("context cancelled: %w", err)
	}
	select {
	case <-ctx.Done():
		return false, nil, fmt.Errorf("context cancelled: %w", ctx.Err())
	case <-call.done:
	}
	if call.err != nil {
		return false, call.err, nil
	}
	complete, err := b.isComplete(ctx, root)
	if err != nil {
		cerr := ctx.Err()
		if cerr != nil {
			return false, nil, fmt.Errorf("context cancelled: %w", cerr)
		}
		return false, err, nil
	}
	return complete, nil, nil
}

// markPendingCancelled records a context failure for every pending
// root that is neither proven nor already failed this call, mirroring
// markCancelledMissing for a cancelled dispatch. A nil proven map
// reads as empty.
func markPendingCancelled(failed map[string]error, pending []string, proven map[string]struct{}, ctxErr error) {
	for _, root := range pending {
		_, ok := proven[root]
		if ok {
			continue
		}
		_, ok = failed[root]
		if !ok {
			failed[root] = fmt.Errorf("blob %s: %w", root, ctxErr)
		}
	}
}

// collectRepoTags lists tags from both sync repos across peers. Each
// repo total is capped at blobMaxTagsPerRepo; excess is skipped with a
// debug log so tag spam cannot grow fetch work without bound.
func (b *BlobSyncer) collectRepoTags(ctx context.Context, peers []blobPeer) []string {
	var tags []string
	for _, repo := range []string{blobSyncRepo, blobFileRepo} {
		var repoTags []string
		for _, peer := range peers {
			if ctx.Err() != nil {
				tags = append(tags, b.capRepoTotal(repoTags, repo)...)
				slices.Sort(tags)
				return slices.Compact(tags)
			}
			repoTags = append(repoTags, b.peerRepoTags(ctx, peer, repo)...)
		}
		tags = append(tags, b.capRepoTotal(repoTags, repo)...)
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}

// peerRepoTags fetches one peer and repo tag list as digests.
// Failures log at debug and yield nothing; the next peer or tick retries.
// Listings beyond blobMaxTagsPerRepo are truncated with a debug log.
func (b *BlobSyncer) peerRepoTags(ctx context.Context, peer blobPeer, repo string) []string {
	listed, err := b.client.FetchTags(ctx, peer.base, repo)
	if err != nil {
		b.logger.Debug("blob tag discovery failed",
			logs.String("peer_id", peer.id.String()),
			logs.String("repo", repo),
			logs.Error(err),
		)
		return nil
	}
	listed = b.capTagList(listed, repo, peer.id)
	out := make([]string, 0, len(listed))
	for _, tag := range listed {
		out = append(out, "sha256:"+tag)
	}
	return out
}

// normalizeBlobDigest lowercases a user-supplied digest to canonical form.
// Canonical sync shape is strict lowercase (transport.ValidBlobDigest has
// no case folding); user input in any hex case is accepted here so every
// entry point agrees on one key, while byte verification stays exact
// downstream.
func normalizeBlobDigest(s string) (string, bool) {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok {
		return "", false
	}
	lower := "sha256:" + strings.ToLower(hexPart)
	if !transport.ValidBlobDigest(lower) {
		return "", false
	}
	return lower, true
}

// filterValidDigests keeps well formed digests in order, lowercasing any
// hex case to canonical form. Unshaped entries are skipped: peer listings
// are untrusted input, not caller bugs.
func filterValidDigests(tags []string) []string {
	clean := make([]string, 0, len(tags))
	for _, digest := range tags {
		norm, ok := normalizeBlobDigest(digest)
		if !ok {
			continue
		}
		clean = append(clean, norm)
	}
	return clean
}

// cleanDigests dedups digests preserving first seen order, lowercasing any
// hex case to canonical form. Any malformed entry fails the whole call:
// digests come from the journal, and a bad one is a caller bug to fix,
// not to skip silently.
func cleanDigests(digests []string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, digest := range digests {
		norm, ok := normalizeBlobDigest(digest)
		if !ok {
			return nil, fmt.Errorf("invalid blob digest %q", digest)
		}
		_, ok = seen[norm]
		if ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// rememberWanted adds roots to the wanted set the tick loop
// converges. The set grows and lives in memory: Ensure re-registers
// on every call, so a restart resumes fetching as soon as the
// reconciler asks again. PruneWanted drops tombstoned or gone specs
// each tick when a live view is set. Blob bytes are never deleted
// here; chunk and raw garbage collection stays operator owned,
// matching docs/files.md.
func (b *BlobSyncer) rememberWanted(digests []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, digest := range digests {
		b.wanted[digest] = struct{}{}
	}
}

// snapshotWanted copies the wanted set for one tick so Ensure can grow
// the set concurrently without locking the fetch path.
func (b *BlobSyncer) snapshotWanted() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.wanted))
	for digest := range b.wanted {
		out = append(out, digest)
	}
	slices.Sort(out)
	return out
}

// SetLiveView installs the workload snapshot source for per-tick
// wanted pruning. A nil argument disables auto-pruning. The function
// must return live specs without holding syncer locks; tickBlobs calls
// it outside b.mu and prunes tombstoned or gone entries after.
func (b *BlobSyncer) SetLiveView(fn func() []workload.Spec) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.live = fn
}

// liveViewSnapshot returns the installed live view source under lock.
func (b *BlobSyncer) liveViewSnapshot() func() []workload.Spec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live
}

// liveDigests builds the keep set from live non-removed specs. Invalid
// digests are skipped; image digests resolved via WantedWithImages stay
// discoverable through peer tags when the caller merges them into keep.
func liveDigests(specs []workload.Spec) map[string]struct{} {
	live := make(map[string]struct{})
	for _, spec := range specs {
		if spec.Removed {
			continue
		}
		for _, file := range spec.Files {
			norm, ok := normalizeBlobDigest(file.Digest)
			if !ok {
				continue
			}
			live[norm] = struct{}{}
		}
	}
	return live
}

// pruneWantedLive drops wanted entries not in live. Bytes stay on
// disk; only the memory set shrinks. Tombstoned or gone specs stop
// fetching on the next tick after this runs.
func (b *BlobSyncer) pruneWantedLive(live map[string]struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for digest := range b.wanted {
		_, ok := live[digest]
		if !ok {
			delete(b.wanted, digest)
		}
	}
}

// PruneWanted drops wanted digests whose spec is tombstoned or gone.
// Live means present in specs with Removed false and a file digest.
// Call when the workload view changes; tickBlobs also calls it each
// tick when SetLiveView is set. Blob bytes are never deleted here.
func (b *BlobSyncer) PruneWanted(specs []workload.Spec) {
	b.pruneWantedLive(liveDigests(specs))
}

// pruneTickWanted prunes the wanted set against the live view when one
// is installed. The view runs outside b.mu so a slow view never blocks
// Ensure; pruning itself holds b.mu only for the map sweep.
func (b *BlobSyncer) pruneTickWanted() {
	fn := b.liveViewSnapshot()
	if fn == nil {
		return
	}
	b.PruneWanted(fn())
}

// currentPeerSet builds the alive peer set for departed tracking.
func currentPeerSet(peers []blobPeer) map[uuid.UUID]struct{} {
	current := make(map[uuid.UUID]struct{}, len(peers))
	for _, peer := range peers {
		current[peer.id] = struct{}{}
	}
	return current
}

// noteCursorPeers starts absent tracking for cursor peers missing from
// the current set and clears tracking for peers back in view.
func (b *BlobSyncer) noteCursorPeers(cursorPeers []uuid.UUID, current map[uuid.UUID]struct{}) {
	for _, peer := range cursorPeers {
		_, ok := current[peer]
		if ok {
			delete(b.absent, peer)
			continue
		}
		_, ok = b.absent[peer]
		if !ok {
			b.absent[peer] = 0
		}
	}
}

// advanceAbsent ages absent peers and drops ones back in view.
func (b *BlobSyncer) advanceAbsent(current map[uuid.UUID]struct{}) {
	for peer := range b.absent {
		_, ok := current[peer]
		if ok {
			delete(b.absent, peer)
			continue
		}
		b.absent[peer]++
	}
}

// takeDoomed collects peers past the departed threshold and clears
// their counts so one sweep deletes each peer once.
func (b *BlobSyncer) takeDoomed() []uuid.UUID {
	doomed := make([]uuid.UUID, 0)
	for peer, count := range b.absent {
		if count >= blobCursorDepartedTicks {
			doomed = append(doomed, peer)
		}
	}
	for _, peer := range doomed {
		delete(b.absent, peer)
	}
	return doomed
}

// deleteDoomedPeers deletes cursors for departed peers outside b.mu.
// Failures log at debug; the next tick retries the sweep.
func (b *BlobSyncer) deleteDoomedPeers(store *blobCursorStore, doomed []uuid.UUID) {
	for _, peer := range doomed {
		derr := store.DeletePeer(peer)
		if derr != nil {
			b.logger.Debug("blob cursor peer sweep failed",
				logs.String("peer_id", peer.String()),
				logs.Error(derr),
			)
			continue
		}
	}
}

// sweepDepartedCursors deletes per-peer cursors after the peer misses
// membership for blobCursorDepartedTicks consecutive ticks. Completed
// roots keep their existing prompt deletion; this sweep only reclaims
// departed peers. Database work runs outside b.mu; absent counts update
// under lock.
func (b *BlobSyncer) sweepDepartedCursors(peers []blobPeer) {
	current := currentPeerSet(peers)
	store := b.cursorStore()
	cursorPeers, err := store.listCursorPeers()
	if err != nil {
		b.logger.Debug("blob cursor list failed", logs.Error(err))
		cursorPeers = nil
	}
	b.mu.Lock()
	b.noteCursorPeers(cursorPeers, current)
	b.advanceAbsent(current)
	doomed := b.takeDoomed()
	b.mu.Unlock()
	b.deleteDoomedPeers(store, doomed)
}

// capTagList truncates one peer and repo listing to the per-repo cap.
// Excess is skipped with a debug log so tag spam cannot grow memory
// or fetch work without bound.
func (b *BlobSyncer) capTagList(tags []string, repo string, peer uuid.UUID) []string {
	if len(tags) <= blobMaxTagsPerRepo {
		return tags
	}
	b.logger.Debug("blob tag list truncated",
		logs.String("peer_id", peer.String()),
		logs.String("repo", repo),
		logs.Int("listed", len(tags)),
		logs.Int("kept", blobMaxTagsPerRepo),
	)
	return tags[:blobMaxTagsPerRepo]
}

// capRepoTotal truncates one repo total to the per-repo cap after
// merging across peers. Excess is skipped with a debug log.
func (b *BlobSyncer) capRepoTotal(tags []string, repo string) []string {
	if len(tags) <= blobMaxTagsPerRepo {
		return tags
	}
	b.logger.Debug("blob repo tags truncated",
		logs.String("repo", repo),
		logs.Int("listed", len(tags)),
		logs.Int("kept", blobMaxTagsPerRepo),
	)
	return tags[:blobMaxTagsPerRepo]
}

// checkChunkSize stats one chunk before load and rejects an oversize
// file without reading it. Absent or malformed entries return nil so
// GetRaw reports the stable missing error after.
func checkChunkSize(store blobIface, chunk string) error {
	size, ok := store.GetRawSize(chunk)
	if !ok {
		return nil
	}
	if size > int64(blob.ChunkSize) {
		return fmt.Errorf("oversize chunk %s: %d", chunk, size)
	}
	return nil
}

// blobTickBudget bounds one anti-entropy tick. The tick runs on the
// daemon-lifetime context, so without a derived deadline a peer that
// stalls mid-body (headers sent, body never arriving) would hold its
// worker and the tick's WaitGroup indefinitely. Every fetch in the
// tick is created with the tick context (manifest, tags, blob
// bodies), so expiry aborts the reads and the next tick retries. It
// is a variable so tests can shrink it instead of sleeping through
// the production value.
var blobTickBudget = 30 * time.Second

// tickBlobs runs one anti-entropy pass: wanted digests first, then
// peer-published tags, capped per tick. It prunes tombstoned or gone
// wanted entries when a live view is set and sweeps departed peer
// cursors before fetching. Failures log and retry next tick.
func (b *BlobSyncer) tickBlobs(ctx context.Context) {
	if b.store == nil {
		return
	}
	peers, err := b.collectBlobPeers()
	if err != nil {
		b.logger.Warn("blob peers unavailable", logs.Error(err))
		return
	}
	b.tickBlobsPeers(ctx, peers)
}

// tickBlobsPeers runs one pass against an already-collected peer set
// under a per-tick deadline derived from the caller context. It
// prunes tombstoned or gone wanted entries when a live view is set
// and sweeps departed cursors (both after peer collection, so an
// empty peer set still prunes and sweeps), then discovers and
// fetches under the tick deadline, so a stalled body aborts the tick
// instead of wedging a worker. Discovery skips when every wanted
// root is already complete locally (the allWantedComplete fast path).
func (b *BlobSyncer) tickBlobsPeers(ctx context.Context, peers []blobPeer) {
	tickCtx, cancel := context.WithTimeout(ctx, blobTickBudget)
	defer cancel()
	b.pruneTickWanted()
	wanted := b.snapshotWanted()
	b.sweepDepartedCursors(peers)
	var discovered []string
	if !b.allWantedComplete(tickCtx, wanted) {
		discovered = b.discoverRoots(tickCtx, peers)
	}
	wantedWork, discoveredWork := b.selectTickWork(wanted, discovered)
	work := append(slices.Clone(wantedWork), discoveredWork...)
	if len(work) == 0 {
		return
	}
	b.bumpTicks()
	// Wanted roots may raw-fallback at the full cap; merely
	// discovered roots raw-fallback only under the much lower
	// discovered cap (see maxDiscoveredRawBytes).
	rawCaps := make(map[string]int64, len(work))
	for _, root := range wantedWork {
		rawCaps[root] = maxBlobRawBytes
	}
	for _, root := range discoveredWork {
		rawCaps[root] = maxDiscoveredRawBytes
	}
	// Dispatch through ensureCoalesced so a tick root already in
	// flight under an Ensure caller (or vice versa) shares one
	// fetch instead of duplicating it. The tick context governs a
	// tick-led dispatch; a still-live Ensure waiter loops to
	// re-lead when the tick-led dispatch dies with its context, and
	// a tick waiting on an Ensure-led root reports its own context
	// error when the tick budget ends. The dead-peer set is per
	// dispatch, so a coalesced dispatch shares the leader's set.
	failed, waitErr := b.ensureCoalesced(tickCtx, work, peers, rawCaps)
	if len(failed) > 0 || waitErr != nil {
		fields := []logs.Attr{
			logs.Int("missing", len(failed)),
			logs.Int("wanted", len(work)),
			logs.String("sample", missingSummary(failed)),
		}
		if waitErr != nil {
			fields = append(fields, logs.Error(waitErr))
		}
		b.logger.Warn("blob tick incomplete", fields...)
		return
	}
	b.logger.Info("blob tick ok", logs.Int("roots", len(work)))
}

// tickOffset returns the rotating start offset for this tick.
func (b *BlobSyncer) tickOffset() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ticks
}

// allWantedComplete reports whether every wanted root is already
// complete locally. With the verified cache this is presence checks
// in steady state, so tag discovery (a full peer scan) can skip
// ticks where anti-entropy has nothing left to find.
func (b *BlobSyncer) allWantedComplete(ctx context.Context, wanted []string) bool {
	if len(wanted) == 0 {
		return false
	}
	for _, root := range wanted {
		complete, err := b.isComplete(ctx, root)
		if err != nil || !complete {
			return false
		}
	}
	return true
}

// selectTickWork picks this tick's fetch list, split by origin:
// wanted digests first (caller-demanded, never starved), then
// discovered tags up to the per-tick cap with a rotating start for
// fairness. An oversized wanted set rotates on its own so every
// entry converges. The split matters for raw-fallback policy:
// wanted roots may fall back at the full cap, merely discovered
// roots only under maxDiscoveredRawBytes.
func (b *BlobSyncer) selectTickWork(wanted, discovered []string) (wantedWork, discoveredWork []string) {
	offset := b.tickOffset()
	if len(wanted) >= blobMaxRootsPerTick {
		return rotateStrings(wanted, offset)[:blobMaxRootsPerTick], nil
	}
	wantedWork = slices.Clone(wanted)
	rest := difference(discovered, wanted)
	rest = rotateStrings(rest, offset)
	discoveredWork = rest[:min(len(rest), blobMaxRootsPerTick-len(wantedWork))]
	return wantedWork, discoveredWork
}

// difference returns discovered entries not already wanted, in order.
func difference(discovered, wanted []string) []string {
	inWanted := make(map[string]struct{}, len(wanted))
	for _, digest := range wanted {
		inWanted[digest] = struct{}{}
	}
	var out []string
	for _, digest := range discovered {
		_, ok := inWanted[digest]
		if ok {
			continue
		}
		out = append(out, digest)
	}
	return out
}

// bumpTicks advances the tick counter for rotation fairness.
func (b *BlobSyncer) bumpTicks() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ticks++
}

// rotateStrings rotates the start offset so successive capped ticks
// cover different roots instead of reconverging on the first page.
func rotateStrings(in []string, n uint64) []string {
	if len(in) == 0 {
		return in
	}
	//nolint:gosec // modulo by len bounds the value below len, so it fits int
	shift := int(n % uint64(len(in)))
	if shift == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	out = append(out, in[shift:]...)
	out = append(out, in[:shift]...)
	return out
}

// discoverRoots lists peer-published tags from both sync repos and
// returns the ones shaped like digests. Each repo holds one tag per
// replicated root, so the union across repos and alive peers is the
// fleet publish index. Each repo total is capped at blobMaxTagsPerRepo
// with excess skipped at debug level. Blobs stay repo-independent on
// fetch, so one fetch path serves tags found in either repo.
func (b *BlobSyncer) discoverRoots(ctx context.Context, peers []blobPeer) []string {
	repoOut := make(map[string][]string, 2)
	for _, peer := range peers {
		cerr := ctx.Err()
		if cerr != nil {
			break
		}
		for _, repo := range []string{blobSyncRepo, blobFileRepo} {
			tags, ferr := b.client.FetchTags(ctx, peer.base, repo)
			if ferr != nil {
				b.logger.Debug("blob tag discovery failed",
					logs.String("peer_id", peer.id.String()),
					logs.String("repo", repo),
					logs.Error(ferr),
				)
				continue
			}
			tags = b.capTagList(tags, repo, peer.id)
			for _, tag := range tags {
				repoOut[repo] = append(repoOut[repo], "sha256:"+tag)
			}
		}
	}
	var out []string
	for _, repo := range []string{blobSyncRepo, blobFileRepo} {
		out = append(out, b.capRepoTotal(repoOut[repo], repo)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// blobPeer pairs a member ID with its registry base URL.
type blobPeer struct {
	id   uuid.UUID
	base string
}

// deadPeerSet remembers peers that timed out during one dispatch, so
// later roots in the same dispatch skip them instead of each burning
// a fresh set of transport timeouts. One set lives for one
// fetchWantedRootsMode dispatch; the next tick (or Ensure call)
// starts empty and retries every peer. A nil set disables tracking,
// which is how the direct fetchOneRoot callers (tests) run.
type deadPeerSet struct {
	mu   sync.Mutex
	dead map[uuid.UUID]struct{}
}

// newDeadPeerSet creates an empty per-dispatch dead peer set.
func newDeadPeerSet() *deadPeerSet {
	return &deadPeerSet{dead: make(map[uuid.UUID]struct{})}
}

// has reports whether id timed out earlier this dispatch.
func (s *deadPeerSet) has(id uuid.UUID) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.dead[id]
	return ok
}

// add remembers id as timed out for the rest of the dispatch.
func (s *deadPeerSet) add(id uuid.UUID) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dead[id] = struct{}{}
}

// collectBlobPeers lists alive members and maps them to registry base
// URLs. The IP comes from member.Address.Addr with the registry port,
// never member.Address itself: that port is memberlist gossip, and
// dialing it was the prior anomaly this syncer replaces.
func (b *BlobSyncer) collectBlobPeers() ([]blobPeer, error) {
	if b.members == nil {
		return nil, fmt.Errorf("blob syncer has no member service") //nolint:perfsprint // plain error, no wrap target
	}
	members, err := b.members.Members()
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	port := blobRegistryPort()
	var peers []blobPeer
	for _, member := range members {
		if member.State != peerdiscovery.NodeStateAlive {
			continue
		}
		base := transport.PeerRegistryBase(member.Address.Addr(), port)
		if base == "" {
			continue
		}
		peers = append(peers, blobPeer{id: member.ID, base: base})
	}
	slices.SortFunc(peers, func(a, c blobPeer) int {
		return strings.Compare(a.id.String(), c.id.String())
	})
	return peers, nil
}

// blobRegistryPort returns the live registry port, falling back to the
// default on garbage. It reads registry.Port per call so tests that override
// the variable observe the override.
func blobRegistryPort() int {
	port := registry.Port
	if port <= 0 || port > 65535 {
		return blobPeerOrPortDefault
	}
	return port
}

// blobJob is one queued root fetch with its raw-fallback cap
// (zero means manifest-only for that root).
type blobJob struct {
	root   string
	rawCap int64
}

// fetchWantedRoots fetches roots with a four worker pool at the
// full raw-fallback cap. See fetchWantedRootsMode for per-root caps.
func (b *BlobSyncer) fetchWantedRoots(ctx context.Context, wanted []string, peers []blobPeer) map[string]error {
	return b.fetchWantedRootsMode(ctx, wanted, peers, nil)
}

// fetchWantedRootsMode fetches roots with a four worker pool.
// Workers start staggered, and each root tries peers in an order
// rotated by the job index so load spreads across peers instead of
// converging on the sorted first peer. rawCaps bounds each root's
// raw fallback (zero = manifest-only); a nil map allows the full
// maxBlobRawBytes cap for every root. It returns the roots still
// incomplete with their last errors.
func (b *BlobSyncer) fetchWantedRootsMode(ctx context.Context, wanted []string, peers []blobPeer, rawCaps map[string]int64) map[string]error {
	if len(wanted) == 0 || len(peers) == 0 {
		return b.missingWithoutPeers(ctx, wanted)
	}
	jobs := make(chan blobJob)
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := make(map[string]error)
	done := make(map[string]struct{})
	dead := newDeadPeerSet()
	workers := min(blobMaxConcurrent, len(wanted))
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			b.blobWorker(ctx, worker, peers, jobs, &mu, failed, done, dead)
		}(w)
	}
	go func() {
		defer close(jobs)
		for _, root := range wanted {
			var rawCap int64 = maxBlobRawBytes
			if rawCaps != nil {
				rawCap = rawCaps[root]
			}
			select {
			case <-ctx.Done():
				return
			case jobs <- blobJob{root: root, rawCap: rawCap}:
			}
		}
	}()
	wg.Wait()
	if ctx.Err() != nil {
		markCancelledMissing(ctx, &mu, failed, done, wanted)
	}
	return failed
}

// missingWithoutPeers marks wanted roots incomplete when no peers can
// serve them. Local completeness still counts, so a node with the bytes
// reports no failure.
func (b *BlobSyncer) missingWithoutPeers(ctx context.Context, wanted []string) map[string]error {
	failed := make(map[string]error)
	for _, root := range wanted {
		complete, err := b.isComplete(ctx, root)
		if err != nil {
			b.logger.Warn("blob completeness check failed", logs.String("digest", root), logs.Error(err))
		}
		if !complete {
			failed[root] = fmt.Errorf("no peers available for %s", root)
		}
	}
	return failed
}

// blobWorker fetches queued roots, trying peers in an order rotated by
// the job index so load spreads across peers instead of converging on
// the sorted first peer. Start staggers by worker slot plus 0-200ms
// jitter so restarts do not burst in lockstep.
func (b *BlobSyncer) blobWorker(ctx context.Context, worker int, peers []blobPeer, jobs <-chan blobJob, mu *sync.Mutex, failed map[string]error, done map[string]struct{}, dead *deadPeerSet) {
	slept := false
	index := 0
	for job := range jobs {
		root := job.root
		err := ctx.Err()
		if err != nil {
			recordWorkerFailure(mu, failed, root, err)
			return
		}
		if !slept {
			err := awaitWorkerStagger(ctx, worker)
			if err != nil {
				recordWorkerFailure(mu, failed, root, err)
				return
			}
			slept = true
		}
		ordered := rotateBlobPeers(peers, index)
		index++
		if b.fetchOneRootMode(ctx, root, ordered, job.rawCap, dead) {
			mu.Lock()
			done[root] = struct{}{}
			mu.Unlock()
			continue
		}
		b.markRootIncomplete(ctx, root, ordered, mu, failed)
	}
}

// awaitWorkerStagger delays one worker start by its slot plus jitter.
// A cancelled context aborts the delay with the context error.
func awaitWorkerStagger(ctx context.Context, worker int) error {
	base := time.Duration(worker) * blobWorkerStagger
	//nolint:gosec // start jitter only, not security randomness
	jitterNanos := rand.Int64N(int64(blobWorkerJitterMax))
	timer := time.NewTimer(base + time.Duration(jitterNanos))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("context cancelled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// markCancelledMissing records every wanted root that no worker proved
// complete before cancellation. Without it a cancelled dispatch returns
// success for roots that never arrived, and the caller starts workloads
// missing blobs. The context error overwrites any generic missing
// error a worker recorded after its fetch was cut short, so coalesced
// waiters can tell a leader-context failure (retryable for a still-live
// waiter) from a genuine per-root failure.
func markCancelledMissing(ctx context.Context, mu *sync.Mutex, failed map[string]error, done map[string]struct{}, wanted []string) {
	mu.Lock()
	defer mu.Unlock()
	for _, root := range wanted {
		_, ok := done[root]
		if ok {
			continue
		}
		failed[root] = fmt.Errorf("blob %s: %w", root, ctx.Err())
	}
}

// recordWorkerFailure records a context cancellation for root.
func recordWorkerFailure(mu *sync.Mutex, failed map[string]error, root string, err error) {
	mu.Lock()
	defer mu.Unlock()
	failed[root] = fmt.Errorf("context cancelled: %w", err)
}

// markRootIncomplete checks completeness after a failed fetch and
// records roots still missing.
func (b *BlobSyncer) markRootIncomplete(ctx context.Context, root string, ordered []blobPeer, mu *sync.Mutex, failed map[string]error) {
	complete, err := b.isComplete(ctx, root)
	if err != nil {
		b.logger.Warn("blob completeness check failed", logs.String("digest", root), logs.Error(err))
	}
	if complete {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	_, ok := failed[root]
	if !ok {
		failed[root] = fmt.Errorf("blob %s still missing after %d peers", root, len(ordered))
	}
}

// rotateBlobPeers rotates the peer order by n so successive roots start
// at different peers. Rotation is deterministic per tick, which spreads
// load without coordination or extra control traffic.
func rotateBlobPeers(peers []blobPeer, n int) []blobPeer {
	if len(peers) == 0 {
		return peers
	}
	shift := n % len(peers)
	if shift == 0 {
		return peers
	}
	out := make([]blobPeer, 0, len(peers))
	out = append(out, peers[shift:]...)
	out = append(out, peers[:shift]...)
	return out
}

// fetchOneRoot tries the local store first, then peers in order until
// root is complete, allowing the raw fallback at the full cap. Per
// peer failures stay debug level because the next peer or tick
// retries them.
func (b *BlobSyncer) fetchOneRoot(ctx context.Context, root string, peers []blobPeer) bool {
	return b.fetchOneRootMode(ctx, root, peers, maxBlobRawBytes, nil)
}

// fetchOneRootMode is fetchOneRoot with an explicit raw-fallback
// cap (zero = manifest-only) and the dispatch dead-peer set.
// Discovered roots pass maxDiscoveredRawBytes; wanted roots pass
// maxBlobRawBytes. Peers that timed out earlier in the same dispatch
// are skipped, and a peer whose fetch times out here joins the set
// for the remaining roots. A nil dead set disables tracking, which
// is how the direct fetchOneRoot callers (tests) run.
func (b *BlobSyncer) fetchOneRootMode(ctx context.Context, root string, peers []blobPeer, rawCap int64, dead *deadPeerSet) bool {
	complete, err := b.isComplete(ctx, root)
	if err != nil {
		b.logger.Warn("blob completeness check failed", logs.String("digest", root), logs.Error(err))
	}
	if complete {
		b.clearRootCursors(peers, root)
		return true
	}
	for _, peer := range peers {
		err := ctx.Err()
		if err != nil {
			return false
		}
		if dead.has(peer.id) {
			continue
		}
		fetchErr := b.fetchRootFromPeerMode(ctx, peer, root, rawCap)
		if fetchErr == nil {
			b.clearRootCursors(peers, root)
			return true
		}
		if isTimeoutError(fetchErr) {
			dead.add(peer.id)
		}
		b.logger.Debug("blob fetch failed, trying next peer",
			logs.String("digest", root),
			logs.String("peer_id", peer.id.String()),
			logs.Error(fetchErr),
		)
	}
	complete, err = b.isComplete(ctx, root)
	if err != nil {
		b.logger.Warn("blob completeness check failed", logs.String("digest", root), logs.Error(err))
		return false
	}
	if complete {
		b.clearRootCursors(peers, root)
	}
	return complete
}

// clearRootCursors drops persisted offsets for root across peers once
// the root is complete. Stale offsets are harmless because HasRaw
// skips present chunks, but removal keeps the bucket bounded. Delete
// failure only logs at debug; the next complete tick retries it.
func (b *BlobSyncer) clearRootCursors(peers []blobPeer, root string) {
	store := b.cursorStore()
	for _, peer := range peers {
		key := blobCursorKey(peer.id, root)
		err := store.Delete(key)
		if err != nil {
			b.logger.Debug("blob cursor clear failed",
				logs.String("digest", root),
				logs.String("peer_id", peer.id.String()),
				logs.Error(err),
			)
		}
	}
}

// fetchRootFromPeerMode serves root from one peer, preferring the
// published manifest tag and falling back to the raw blob for
// untagged content under rawCap (zero disables the fallback). Raw
// failures back off per (peer, root): while backing off, the
// fallback fails fast without streaming bytes from that peer
// again. Both errors join when neither serves. A timeout-class
// manifest failure skips the raw fallback entirely: the peer just
// proved it cannot answer in time, and a second full-timeout request
// to the same peer only doubles the stall (and records no raw
// failure, because no raw fetch was attempted). The next peer or
// tick retries.
func (b *BlobSyncer) fetchRootFromPeerMode(ctx context.Context, peer blobPeer, root string, rawCap int64) error {
	tag := strings.TrimPrefix(root, "sha256:")
	raw, dm, err := b.client.FetchManifestTag(ctx, peer.base, blobSyncRepo, tag)
	if err == nil {
		return b.fetchManifestRoot(ctx, peer, root, raw, dm)
	}
	manifestErr := err
	if isTimeoutError(manifestErr) {
		return fmt.Errorf("fetch root %s: %w", root, manifestErr)
	}
	if rawCap <= 0 {
		return fmt.Errorf("fetch root %s: %w", root, manifestErr)
	}
	if b.rawBackoffActive(peer, root) {
		return fmt.Errorf("fetch root %s: raw fallback backing off: %w", root, manifestErr)
	}
	err = b.fetchRawDigest(ctx, peer, root, rawCap)
	if err == nil {
		b.noteRawSuccess(peer, root)
		return nil
	}
	if ctx.Err() == nil {
		b.noteRawFailure(peer, root)
	}
	return fmt.Errorf("fetch root %s: %w", root, errors.Join(manifestErr, err))
}

// isContextError reports whether err carries a context cancellation
// or deadline expiry. ensureCoalesced uses it to tell a leader who
// died with its own context apart from a genuine per-root failure:
// the former must not be shared with still-live waiters.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// isTimeoutError reports whether err is a deadline expiry or a
// network timeout: the classes where retrying the same peer right
// away only burns another full timeout.
func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	netErr, ok := errors.AsType[net.Error](err)
	if ok {
		return netErr.Timeout()
	}
	return false
}

// fetchManifestRoot fetches the published manifest's missing chunks,
// resuming from the persisted cursor. The manifest tag stores last, so
// its presence means the root is complete and later ticks skip the
// peer. Alias tags (manifest root differs from the tag) prove by
// content hash instead of root binding.
func (b *BlobSyncer) fetchManifestRoot(ctx context.Context, peer blobPeer, root string, raw []byte, dm string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}
	m, err := transport.ParseBlobManifest(raw)
	if err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	store := b.cursorStore()
	start, bound, serr := store.loadBound(peer.id, root, dm)
	if serr != nil {
		b.logger.Warn("blob cursor load failed, restarting blob",
			logs.String("digest", root),
			logs.String("peer_id", peer.id.String()),
			logs.Error(serr),
		)
		start = 0
		bound = false
	}
	// Cursor offsets bind to one manifest digest (dm), the exact
	// chunk list they index. The same dm resumes mid-blob for true
	// roots and alias tags alike (alias manifests previously reset
	// every tick because their root differs from the tag). A
	// different dm, a legacy unbound cursor, or no cursor restarts
	// at zero; HasRaw skips chunks already stored regardless. An
	// offset past the current chunk count also resets. Restarts log
	// at Warn so a flapping cursor is visible.
	if !bound {
		start = 0
	} else if start > uint64(len(m.Chunks)) {
		b.logger.Warn("blob cursor past chunk count, restarting blob",
			logs.String("digest", root),
			logs.String("peer_id", peer.id.String()),
		)
		start = 0
	}
	ferr := b.fetchMissingChunks(ctx, peer, m.Chunks[start:], start, root, dm)
	if ferr != nil {
		return ferr
	}
	return b.publishFetchedManifest(ctx, peer, root, raw, dm, m.Chunks, m.Root)
}

// publishFetchedManifest verifies and publishes a fetched manifest:
// presence first (a saved cursor can claim chunks that disk loss has
// since removed), then the root binding (proof by content hash for
// alias tags, manifest self-description for true roots), then the
// manifest bytes and the tag. A missing chunk or a mismatched root
// fails instead of publishing a false binding.
func (b *BlobSyncer) publishFetchedManifest(ctx context.Context, peer blobPeer, root string, raw []byte, dm string, chunks []string, manifestRoot string) error {
	if !b.haveAllChunks(chunks) {
		return fmt.Errorf("blob %s missing chunks after fetch from %s", root, peer.id)
	}
	if manifestRoot != root {
		verr := verifyBlobContent(ctx, b.store, chunks, root)
		if verr != nil {
			return verr
		}
	} else {
		// True roots verify by chunk: a cursor that claims complete
		// chunks whose bytes were corrupted in place must not
		// publish. verifyTrueChunks re-reads every chunk (digest
		// checked by the store) before the tag goes out.
		verr := b.verifyTrueChunks(ctx, chunks)
		if verr != nil {
			return verr
		}
	}
	perr := b.store.PutRaw(ctx, dm, raw)
	if perr != nil {
		return fmt.Errorf("store manifest %s: %w", dm, perr)
	}
	terr := b.store.PutTag(blobSyncRepo, strings.TrimPrefix(root, "sha256:"), dm)
	if terr != nil {
		return fmt.Errorf("publish manifest tag %s: %w", root, terr)
	}
	return nil
}

// chunkFetchWindow bounds concurrent chunk fetches within one root.
// A window is the unit of cursor progress: the cursor saves once per
// completed window, never per chunk.
const chunkFetchWindow = 4

// maxConcurrentChunkFetches bounds chunk fetches across all roots in
// one syncer. It matches the registry download semaphore capacity so
// a single client converging on one peer does not spend its window
// on fail-fast 503s.
const maxConcurrentChunkFetches = 8

// fetchMissingChunks stores every chunk from chunks that is not already
// local, in windows of chunkFetchWindow concurrent fetches. The
// persisted cursor advances only after a whole window is stored, so a
// crash or failure resumes at the first uncertain window and HasRaw
// skips the chunks that window already landed. HasRaw skips are
// existence only for the already stored prefix; the caller still hash
// verifies alias content before publishing, and isComplete hash
// verifies all roots before reporting complete. Cursor access goes
// through cursorStore so Attach cannot race the pointer swap.
func (b *BlobSyncer) fetchMissingChunks(ctx context.Context, peer blobPeer, chunks []string, start uint64, root, dm string) error {
	store := b.cursorStore()
	for base := 0; base < len(chunks); base += chunkFetchWindow {
		cerr := ctx.Err()
		if cerr != nil {
			return fmt.Errorf("context cancelled: %w", cerr)
		}
		end := min(base+chunkFetchWindow, len(chunks))
		ferr := b.fetchChunkWindow(ctx, peer, chunks[base:end])
		if ferr != nil {
			return ferr
		}
		serr := store.saveBound(peer.id, root, dm, start+uint64(end))
		if serr != nil {
			return serr
		}
	}
	return nil
}

// fetchChunkWindow ensures every chunk in one window, concurrently.
// It returns the first failure in window order; chunks that landed
// despite a sibling failure stay stored for the resume skip.
func (b *BlobSyncer) fetchChunkWindow(ctx context.Context, peer blobPeer, window []string) error {
	errs := make([]error, len(window))
	var wg sync.WaitGroup
	for i, chunk := range window {
		wg.Add(1)
		go func(slot int, digest string) {
			defer wg.Done()
			errs[slot] = b.ensureOneChunkBounded(ctx, peer, digest)
		}(i, chunk)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// ensureOneChunkBounded ensures one chunk under the syncer-wide
// concurrency bound. A nil semaphore (struct-literal syncers) skips
// the bound. Context cancellation while queued reports the context
// error instead of fetching.
func (b *BlobSyncer) ensureOneChunkBounded(ctx context.Context, peer blobPeer, chunk string) error {
	if b.chunkSem == nil {
		return b.ensureOneChunk(ctx, peer, chunk)
	}
	select {
	case b.chunkSem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("context cancelled: %w", ctx.Err())
	}
	defer func() { <-b.chunkSem }()
	return b.ensureOneChunk(ctx, peer, chunk)
}

// ensureOneChunk guarantees chunk exists and verifies: a present chunk
// with a bad hash refetches instead of advancing past corruption.
func (b *BlobSyncer) ensureOneChunk(ctx context.Context, peer blobPeer, chunk string) error {
	if b.store.HasRaw(chunk) {
		_, err := b.store.GetRaw(chunk)
		if err == nil {
			return nil
		}
	}
	err := b.storeOneChunk(ctx, peer, chunk)
	if err != nil {
		return err
	}
	return nil
}

// storeOneChunk fetches one chunk into a bounded buffer, verifies its
// digest in transit, and stores it. The buffer never exceeds one chunk
// plus one byte, so memory stays flat no matter the blob size.
func (b *BlobSyncer) storeOneChunk(ctx context.Context, peer blobPeer, chunk string) error {
	var buf bytes.Buffer
	_, err := b.client.FetchBlob(ctx, peer.base, blobSyncRepo, chunk, &buf, int64(blob.ChunkSize)+1)
	if err != nil {
		return fmt.Errorf("fetch chunk %s: %w", chunk, err)
	}
	err = b.store.PutRaw(ctx, chunk, buf.Bytes())
	if err != nil {
		return fmt.Errorf("store chunk %s: %w", chunk, err)
	}
	return nil
}

// fetchRawDigest converts untagged raw content into the chunked shape:
// stream the bytes once, split into fixed pieces staged on disk,
// verify the whole stream (FetchBlob hashes it against root), and
// only then promote the pieces into the store and publish the
// alias manifest under the content tag plus the true root tag.
// Staging matters: a peer serving garbage for a wanted digest
// fails the whole-stream hash at the end, and staging-then-
// discarding means no garbage pieces ever reach the store, so a
// retry cannot accumulate dead chunks on disk. A failure during
// promotion (after verification) can leave a prefix of correct
// pieces stored; they are content addressed, resume-idempotent,
// and never look complete without the manifest. maxBytes caps the
// stream (full cap for wanted roots, discovered cap otherwise).
func (b *BlobSyncer) fetchRawDigest(ctx context.Context, peer blobPeer, root string, maxBytes int64) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}
	sw, err := newSplitWriter(ctx, b.store, b.stageRoot())
	if err != nil {
		return fmt.Errorf("stage raw %s: %w", root, err)
	}
	defer sw.discard()
	_, err = b.client.FetchBlob(ctx, peer.base, blobSyncRepo, root, sw, maxBytes)
	if err != nil {
		return fmt.Errorf("fetch raw %s: %w", root, err)
	}
	chunks, total, err := sw.finish(ctx)
	if err != nil {
		return err
	}
	trueRoot, err := transport.BlobRoot(chunks)
	if err != nil {
		return fmt.Errorf("bind raw %s: %w", root, err)
	}
	m := transport.BlobManifest{
		Version:   1,
		ChunkSize: blob.ChunkSize,
		TotalSize: total,
		Chunks:    chunks,
		Root:      trueRoot,
	}
	raw, dm, err := transport.ManifestBytes(m)
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	_, err = transport.ParseBlobManifest(raw)
	if err != nil {
		return fmt.Errorf("validate manifest: %w", err)
	}
	serr := b.store.PutRaw(ctx, dm, raw)
	if serr != nil {
		return fmt.Errorf("store manifest %s: %w", dm, serr)
	}
	terr := b.publishTag(root, dm)
	if terr != nil {
		return terr
	}
	if trueRoot != root {
		terr = b.publishTag(trueRoot, dm)
		if terr != nil {
			return terr
		}
	}
	return nil
}

// publishTag records the manifest digest under the root hex tag in the
// local store, which both marks completion and publishes for peers.
// A republish that moves a tag to a different digest logs at Warn with
// repo, tag, old, and new, mirroring the registry audit contract.
func (b *BlobSyncer) publishTag(root, dm string) error {
	tag := strings.TrimPrefix(root, "sha256:")
	old, ok := b.store.ResolveTag(blobSyncRepo, tag)
	err := b.store.PutTag(blobSyncRepo, tag, dm)
	if err != nil {
		return fmt.Errorf("publish manifest tag %s: %w", root, err)
	}
	if ok && old != dm {
		b.logger.Warn("blob tag overwrite",
			logs.String("repo", blobSyncRepo),
			logs.String("tag", tag),
			logs.String("old_digest", old),
			logs.String("new_digest", dm),
		)
	}
	return nil
}

// verifyBlobContent proves alias tag content by hashing the stored
// chunks in order. Total cap is enforced before the loop; per chunk
// size is stat checked before load so a malicious 32MB chunk is
// rejected without a full read, then rechecked after load against
// swap. Each chunk loads bounded (one fixed chunk at a time) with a
// running hash, so memory stays flat and a multi gigabyte blob never
// sits in RAM. True roots use verifyTrueChunks instead: their binding
// is structural, not a content hash over bytes.
func verifyBlobContent(ctx context.Context, store blobIface, chunks []string, want string) error {
	if int64(len(chunks)) > maxBlobRawBytes/int64(blob.ChunkSize)+1 {
		return fmt.Errorf("blob verify lists %d chunks, over cap", len(chunks))
	}
	hasher := sha256.New()
	for _, chunk := range chunks {
		cerr := ctx.Err()
		if cerr != nil {
			return fmt.Errorf("context cancelled: %w", cerr)
		}
		err := checkChunkSize(store, chunk)
		if err != nil {
			return err
		}
		buf, gerr := store.GetRaw(chunk)
		if gerr != nil {
			return fmt.Errorf("read chunk %s: %w", chunk, gerr)
		}
		if len(buf) > blob.ChunkSize {
			return fmt.Errorf("oversize chunk %s: %d", chunk, len(buf))
		}
		_, herr := hasher.Write(buf)
		if herr != nil {
			return fmt.Errorf("hash chunk %s: %w", chunk, herr)
		}
	}
	sum := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if sum != want {
		return fmt.Errorf("content digest mismatch for %s", want)
	}
	return nil
}

// verifyTrueChunks proves a true root by verifying every chunk hash.
// Total cap is enforced before the loop; per chunk size is stat checked
// before load so a malicious 32MB chunk is rejected without a full
// read, then rechecked after load against swap. GetRaw verifies each
// chunk digest, so a corrupt same size file fails here even though
// HasRaw passes. One chunk loads at a time, so memory stays flat.
func (b *BlobSyncer) verifyTrueChunks(ctx context.Context, chunks []string) error {
	if int64(len(chunks)) > maxBlobRawBytes/int64(blob.ChunkSize)+1 {
		return fmt.Errorf("blob verify lists %d chunks, over cap", len(chunks))
	}
	for _, chunk := range chunks {
		cerr := ctx.Err()
		if cerr != nil {
			return fmt.Errorf("context cancelled: %w", cerr)
		}
		err := checkChunkSize(b.store, chunk)
		if err != nil {
			return err
		}
		buf, gerr := b.store.GetRaw(chunk)
		if gerr != nil {
			return fmt.Errorf("read chunk %s: %w", chunk, gerr)
		}
		if len(buf) > blob.ChunkSize {
			return fmt.Errorf("oversize chunk %s: %d", chunk, len(buf))
		}
	}
	return nil
}

// verifyTrueBlob proves a HasBlob hit by streaming verified bytes.
// OpenBlob checks every chunk hash before serving bytes, so a corrupt
// same size file fails here even though HasBlob passes. Copy to discard
// keeps memory flat.
func (b *BlobSyncer) verifyTrueBlob(ctx context.Context, digest string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}
	rc, _, oerr := b.store.OpenBlob(digest)
	if oerr != nil {
		return fmt.Errorf("open blob %s: %w", digest, oerr)
	}
	_, cerr := io.Copy(io.Discard, rc)
	clerr := rc.Close()
	if cerr != nil {
		return fmt.Errorf("verify blob %s: %w", digest, cerr)
	}
	if clerr != nil {
		return fmt.Errorf("close verified blob %s: %w", digest, clerr)
	}
	return nil
}

// stagedPiece is one split piece held in the staging directory
// until the whole stream verifies.
type stagedPiece struct {
	digest string
	path   string
}

// splitWriter splits one raw stream into fixed pieces staged in a
// temp directory. Nothing reaches the store until finish promotes
// the pieces, which fetchRawDigest calls only after FetchBlob has
// verified the whole-stream digest; discard deletes the staging
// directory so a garbage stream leaves nothing behind.
type splitWriter struct {
	getCtx   func() context.Context
	store    blobIface
	buf      []byte
	stageDir string
	pieces   []stagedPiece
	seq      int
	total    int64
	failed   error
}

// blobStagePrefix names raw-fallback staging directories. The
// orphan sweep only ever removes directories with this prefix.
const blobStagePrefix = "concord-blob-stage-"

// blobStageMaxAge bounds a staging directory's plausible life. A
// raw fetch streams at most the 32 GiB raw cap; 24h is far beyond
// any fetch, so older dirs are crash orphans, safe to sweep at
// syncer startup.
const blobStageMaxAge = 24 * time.Hour

// SetStageDir pins the parent directory for raw-fallback staging.
// Empty (the default) derives it from the store via stageRoot.
func (b *BlobSyncer) SetStageDir(dir string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stageDir = dir
}

// stageRoot returns the parent directory for staging dirs, on the
// same filesystem as the blob store so promotion never crosses
// devices (and a full-/tmp staging copy never doubles peak disk
// on a different volume than the store). Resolution order: an
// explicit SetStageDir, then a store exposing Dir() string, then
// the production registry store path
// (configdir/zot/blobs, mirroring registry.New; the
// blob.Store type exposes no dir accessor, so peersync mirrors
// the known production layout). Empty means the OS temp dir.
func (b *BlobSyncer) stageRoot() string {
	b.mu.Lock()
	explicit := b.stageDir
	b.mu.Unlock()
	if explicit != "" {
		return explicit
	}
	directoryStore, ok := b.store.(interface{ Dir() string })
	if ok {
		dir := directoryStore.Dir()
		if dir != "" {
			return dir
		}
	}
	root, err := configdir.Dir()
	if err != nil || root == "" {
		return ""
	}
	return filepath.Join(root, "zot", "blobs")
}

// sweepStaleStageDirs removes concord-blob-stage-* directories
// under root older than maxAge and returns how many it removed.
// Only the syncer's own prefix is touched; a missing root, unreadable
// entries, and fresh dirs are left alone. It runs at syncer startup
// (Run) to reclaim orphans from a crashed previous process; a fetch
// in flight is far younger than maxAge, so live staging is safe.
func sweepStaleStageDirs(root string, now time.Time, maxAge time.Duration) int {
	if root == "" {
		return 0
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	removed := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(entry.Name(), blobStagePrefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) <= maxAge {
			continue
		}
		err = os.RemoveAll(filepath.Join(root, entry.Name()))
		if err == nil {
			removed++
		}
	}
	return removed
}

// newSplitWriter creates a splitter staging pieces in a fresh temp
// directory under stageRoot (the blob store filesystem), or the OS
// temp dir when stageRoot is empty. The caller must discard or
// finish it to clean up.
func newSplitWriter(ctx context.Context, store blobIface, stageRoot string) (*splitWriter, error) {
	var dir string
	var err error
	if stageRoot != "" {
		err = os.MkdirAll(stageRoot, 0o700)
		if err != nil {
			return nil, fmt.Errorf("create blob staging parent: %w", err)
		}
		dir, err = os.MkdirTemp(stageRoot, blobStagePrefix+"*")
	} else {
		dir, err = os.MkdirTemp("", blobStagePrefix+"*")
	}
	if err != nil {
		return nil, fmt.Errorf("create blob staging dir: %w", err)
	}
	return &splitWriter{
		getCtx:   func() context.Context { return ctx },
		store:    store,
		stageDir: dir,
	}, nil
}

// discard removes the staging directory and every staged piece.
// It is idempotent: finishing already cleaned up.
func (w *splitWriter) discard() {
	if w.stageDir == "" {
		return
	}
	_ = os.RemoveAll(w.stageDir) //nolint:errcheck // best-effort staging cleanup
	w.stageDir = ""
}

// Write buffers p and stores every filled piece. Store errors stick:
// later writes and finish report the first failure.
func (w *splitWriter) Write(p []byte) (int, error) {
	if w.failed != nil {
		return 0, w.failed
	}
	ctx := w.getCtx()
	err := ctx.Err()
	if err != nil {
		w.failed = fmt.Errorf("context cancelled: %w", err)
		return 0, w.failed
	}
	w.buf = append(w.buf, p...)
	for len(w.buf) >= blob.ChunkSize {
		err := w.flushPiece(ctx, w.buf[:blob.ChunkSize])
		if err != nil {
			w.failed = err
			return 0, err
		}
		w.buf = append([]byte(nil), w.buf[blob.ChunkSize:]...)
	}
	return len(p), nil
}

// flushPiece stages one full piece in the staging directory
// under its content digest. Promotion to the store happens in
// finish, after whole-stream verification.
func (w *splitWriter) flushPiece(ctx context.Context, piece []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}
	sum := sha256.Sum256(piece)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	path := filepath.Join(w.stageDir, fmt.Sprintf("%06d", w.seq))
	w.seq++
	err = os.WriteFile(path, piece, 0o600)
	if err != nil {
		return fmt.Errorf("stage piece %s: %w", digest, err)
	}
	w.pieces = append(w.pieces, stagedPiece{digest: digest, path: path})
	w.total += int64(len(piece))
	return nil
}

// finish stages the final partial piece, promotes every staged
// piece into the store, cleans the staging directory, and reports
// the chunk list and total size. Empty input yields no chunks and
// total zero, which the manifest validation accepts as the empty
// blob. A promotion failure mid-way leaves earlier pieces stored
// (correct bytes, content addressed); the manifest never
// published, so nothing looks complete.
func (w *splitWriter) finish(ctx context.Context) ([]string, int64, error) {
	if w.failed != nil {
		w.discard()
		return nil, 0, w.failed
	}
	if len(w.buf) > 0 {
		err := w.flushPiece(ctx, w.buf)
		if err != nil {
			w.failed = err
			w.discard()
			return nil, 0, err
		}
		w.buf = nil
	}
	chunks := make([]string, 0, len(w.pieces))
	for _, piece := range w.pieces {
		err := ctx.Err()
		if err != nil {
			w.discard()
			return nil, 0, fmt.Errorf("context cancelled: %w", err)
		}
		data, err := os.ReadFile(piece.path)
		if err != nil {
			w.discard()
			return nil, 0, fmt.Errorf("read staged piece %s: %w", piece.digest, err)
		}
		err = w.store.PutRaw(ctx, piece.digest, data)
		if err != nil {
			w.discard()
			return nil, 0, fmt.Errorf("store piece %s: %w", piece.digest, err)
		}
		// Free the staged copy as soon as its piece lands in the
		// store: peak staging shrinks to the not-yet-promoted
		// remainder instead of holding a full second copy of the
		// whole blob beside the store until the end.
		_ = os.Remove(piece.path) //nolint:errcheck // best-effort per-piece freed space; discard cleans the rest
		chunks = append(chunks, piece.digest)
	}
	w.discard()
	return chunks, w.total, nil
}

// isComplete reports whether digest needs no fetch, serving
// process-cached verifications while the store still holds the blob.
// A cancelled context fails before the cache is consulted, so a
// cancelled caller never reports a cached success. Expired entries
// sweep only on insert, and only once the cache passes
// maxVerifiedEntries, so a cache hit never pays an O(n) map walk;
// entries still expire individually on lookup by TTL.
func (b *BlobSyncer) isComplete(ctx context.Context, digest string) (bool, error) {
	err := ctx.Err()
	if err != nil {
		return false, fmt.Errorf("context cancelled: %w", err)
	}
	now := time.Now()
	b.mu.Lock()
	entry, cached := b.verified[digest]
	b.mu.Unlock()
	if cached && now.Sub(entry.at) < verifiedRootTTL && b.hasVerifiedPresence(digest, entry) {
		return true, nil
	}
	complete, chunks, dm, err := b.isCompleteUncached(ctx, digest)
	b.mu.Lock()
	if complete && err == nil {
		if b.verified == nil {
			b.verified = make(map[string]verifiedEntry)
		}
		if len(b.verified) > maxVerifiedEntries {
			b.sweepVerifiedLocked(time.Now())
		}
		b.verified[digest] = verifiedEntry{at: time.Now(), chunks: chunks, dm: dm}
		b.enforceVerifiedCapLocked(digest)
	} else {
		delete(b.verified, digest)
	}
	b.mu.Unlock()
	return complete, err
}

// sweepVerifiedLocked deletes expired verified-cache entries. The
// caller must hold b.mu. It runs only on insert past the cache cap.
func (b *BlobSyncer) sweepVerifiedLocked(now time.Time) {
	for digest, entry := range b.verified {
		if now.Sub(entry.at) >= verifiedRootTTL {
			delete(b.verified, digest)
		}
	}
}

// enforceVerifiedCapLocked evicts oldest-verified entries until the
// cache is back at maxVerifiedEntries. The just-inserted entry
// (keep) is never evicted, even when timestamps tie. The caller
// must hold b.mu.
func (b *BlobSyncer) enforceVerifiedCapLocked(keep string) {
	excess := len(b.verified) - maxVerifiedEntries
	if excess <= 0 {
		return
	}
	keys := make([]string, 0, len(b.verified))
	for digest := range b.verified {
		keys = append(keys, digest)
	}
	slices.SortFunc(keys, func(a, c string) int {
		cmp := b.verified[a].at.Compare(b.verified[c].at)
		if cmp != 0 {
			return cmp
		}
		return strings.Compare(a, c)
	})
	for _, digest := range keys {
		if excess <= 0 {
			break
		}
		if digest == keep {
			continue
		}
		delete(b.verified, digest)
		excess--
	}
}

// hasVerifiedPresence reports whether the store still holds a
// cached-verified root in any representation: chunked manifest,
// raw blob, or a tag resolving to a stored manifest whose chunks
// are all present. Peer-fetched chunked roots live only in the
// last form, so HasBlob on the root alone would miss every cache
// hit for them; checking only the manifest's presence would miss
// a chunk deleted after verification, so the chunk list is
// checked too (content re-verification still happens at TTL
// expiry via isCompleteUncached).
func (b *BlobSyncer) hasVerifiedPresence(digest string, entry verifiedEntry) bool {
	if b.store.HasBlob(digest) || b.store.HasRaw(digest) {
		return true
	}
	dm, ok := b.store.ResolveTag(blobSyncRepo, strings.TrimPrefix(digest, "sha256:"))
	if !ok || !b.store.HasRaw(dm) {
		return false
	}
	// Cached chunk list: reuse it when the tag still resolves to
	// the manifest verified earlier, skipping the GetRaw manifest
	// read and reparse per call. Chunk presence is still statted
	// per call, so a deleted chunk misses here. A moved tag falls
	// through to the manifest load below.
	if len(entry.chunks) > 0 && entry.dm == dm {
		return b.haveAllChunks(entry.chunks)
	}
	m, present, err := b.loadTagManifest(dm)
	if err != nil || !present {
		return false
	}
	return b.haveAllChunks(m.Chunks)
}

// verifiedRootTTL bounds how long a cached verification is trusted
// before the next isComplete re-verifies content in full.
const verifiedRootTTL = 5 * time.Minute

// isComplete reports whether digest needs no fetch. HasBlob and HasRaw
// are existence only, so each hit hash verifies before returning true:
// OpenBlob streams true blobs and GetRaw verifies raw bytes. A corrupt
// same size file therefore reports false plus an error instead of true.
// A tag resolves to a manifest whose chunks must all be present; alias
// tags hash verify content while true roots verify each chunk hash.
// An oversize or corrupt stored manifest reports an error so the caller
// surfaces it instead of retrying as silent incomplete; tick callers log
// warn once per tick and retry next tick. Error text for corrupt
// manifests changed from silent incomplete to surfaced decode failure.
func (b *BlobSyncer) isCompleteUncached(ctx context.Context, digest string) (bool, []string, string, error) {
	err := ctx.Err()
	if err != nil {
		return false, nil, "", fmt.Errorf("context cancelled: %w", err)
	}
	if b.store.HasBlob(digest) {
		err := b.verifyTrueBlob(ctx, digest)
		if err != nil {
			return false, nil, "", err
		}
		return true, nil, "", nil
	}
	if b.store.HasRaw(digest) {
		_, err := b.store.GetRaw(digest)
		if err != nil {
			return false, nil, "", fmt.Errorf("verify raw %s: %w", digest, err)
		}
		return true, nil, "", nil
	}
	dm, ok := b.store.ResolveTag(blobSyncRepo, strings.TrimPrefix(digest, "sha256:"))
	if !ok {
		return false, nil, "", nil
	}
	complete, chunks, err := b.isTagComplete(ctx, digest, dm)
	if err != nil {
		return false, nil, "", err
	}
	if !complete {
		return false, nil, "", nil
	}
	return true, chunks, dm, nil
}

// isTagComplete verifies a tag resolved manifest for digest and
// returns its chunk list on success, for the verified cache.
func (b *BlobSyncer) isTagComplete(ctx context.Context, digest, dm string) (bool, []string, error) {
	m, ok, err := b.loadTagManifest(dm)
	if err != nil {
		return false, nil, err
	}
	if !ok {
		return false, nil, nil
	}
	if !b.haveAllChunks(m.Chunks) {
		return false, nil, nil
	}
	complete, err := b.verifyTagContent(ctx, digest, m)
	if err != nil {
		return false, nil, err
	}
	if !complete {
		return false, nil, nil
	}
	return true, m.Chunks, nil
}

// loadTagManifest reads and validates the stored manifest dm. It
// reports ok false only when the manifest is missing, which the caller
// treats as incomplete without an error. Oversize and corrupt manifests
// return an error like oversize, so callers surface the failure instead
// of retrying as silent incomplete.
func (b *BlobSyncer) loadTagManifest(dm string) (BlobManifest, bool, error) {
	raw, err := b.store.GetRaw(dm)
	if err != nil {
		return BlobManifest{}, false, fmt.Errorf("read manifest %s: %w", dm, err)
	}
	if len(raw) > maxManifestStored {
		return BlobManifest{}, false, fmt.Errorf("blob manifest %s oversize: %d bytes", dm, len(raw))
	}
	m, err := transport.ParseBlobManifest(raw)
	if err != nil {
		return BlobManifest{}, false, fmt.Errorf("decode manifest %s: %w", dm, err)
	}
	return m, true, nil
}

// haveAllChunks reports whether every chunk is present locally.
func (b *BlobSyncer) haveAllChunks(chunks []string) bool {
	for _, chunk := range chunks {
		if !b.store.HasRaw(chunk) {
			return false
		}
	}
	return true
}

// verifyTagContent hash verifies alias tags by content and true roots
// by chunk hash.
func (b *BlobSyncer) verifyTagContent(ctx context.Context, digest string, m BlobManifest) (bool, error) {
	if m.Root != digest {
		err := verifyBlobContent(ctx, b.store, m.Chunks, digest)
		if err != nil {
			return false, err
		}
		return true, nil
	}
	err := b.verifyTrueChunks(ctx, m.Chunks)
	if err != nil {
		return false, err
	}
	return true, nil
}

// missingSummary names up to three missing digests for log and error
// lines. Full lists would grow with the wanted set; three identify the
// stall while staying bounded.
func missingSummary(failed map[string]error) string {
	keys := make([]string, 0, len(failed))
	for root := range failed {
		keys = append(keys, root)
	}
	slices.Sort(keys)
	if len(keys) > 3 {
		keys = keys[:3]
	}
	return strings.Join(keys, ", ")
}
