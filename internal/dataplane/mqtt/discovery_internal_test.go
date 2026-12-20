// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// installRecord installs one record under test without a broker.
func installRecord(cache *endpointCache, generation uint64, alive bool) {
	cache.install(endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}, endpointRecord{Type: "t", Alive: alive, Generation: generation})
}

// hasTestEndpoint reports the cached alive bit for the test endpoint.
func hasTestEndpoint(cache *endpointCache) bool {
	return cache.hasLive("/chatter")
}

// TestInstallDropsStaleRetract checks a delayed retract never hides a
// newer announce.
func TestInstallDropsStaleRetract(t *testing.T) {
	t.Parallel()

	cache := newEndpointCache()
	installRecord(cache, 5, true)

	if !hasTestEndpoint(cache) {
		t.Fatalf("endpoint missing after announce")
	}

	installRecord(cache, 3, false)

	if !hasTestEndpoint(cache) {
		t.Fatalf("stale retract hid newer announce")
	}

	if got := cache.installCount(); got != 1 {
		t.Fatalf("installs = %d, want 1 counting the dropped retract", got)
	}
}

// TestInstallAppliesFreshRetract checks a newer tombstone wins.
func TestInstallAppliesFreshRetract(t *testing.T) {
	t.Parallel()

	cache := newEndpointCache()
	installRecord(cache, 5, true)
	installRecord(cache, 7, false)

	if hasTestEndpoint(cache) {
		t.Fatalf("endpoint present after fresh retract")
	}

	if got := cache.installCount(); got != 2 {
		t.Fatalf("installs = %d, want 2", got)
	}
}

// TestInstallLegacyFirstWins documents mixed-version behavior: records
// without generations order by arrival, so legacy peers must upgrade
// together with the fleet.
func TestInstallLegacyFirstWins(t *testing.T) {
	t.Parallel()

	cache := newEndpointCache()
	installRecord(cache, 0, true)
	installRecord(cache, 0, false)

	if !hasTestEndpoint(cache) {
		t.Fatalf("legacy retract overwrote legacy announce; first writer must win")
	}
}

// newDiscoveryBackend returns a joined in-memory backend for tests.
func newDiscoveryBackend(t *testing.T) *Backend {
	t.Helper()

	return newDiscoveryBackendWithConn(t, newMemoryConn())
}

// newDiscoveryBackendWithConn returns a joined backend over conn.
func newDiscoveryBackendWithConn(t *testing.T, conn Conn) *Backend {
	t.Helper()

	backend := &Backend{
		joined:    true,
		prefix:    "concord",
		conn:      conn,
		version:   Version5,
		lastGen:   make(map[string]uint64),
		lastAlive: make(map[string]bool),
		discovery: newEndpointCache(),
		inbox:     make(chan ConnMessage, inboxCap),
		done:      make(chan struct{}),
	}

	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Logf("backend close: %v", err)
		}
	})

	return backend
}

// gatedAnnounceConn delays its first publish until released and
// records publish generations in completion order.
type gatedAnnounceConn struct {
	// mu guards calls and gens.
	mu sync.Mutex
	// calls counts Publish entries.
	calls int
	// gens records generations in the order publishes land.
	gens []uint64
	// entered signals the first publish entered and is gated.
	entered chan struct{}
	// gate releases the first publish.
	gate chan struct{}
}

// Publish records one generation, gating the first call.
func (c *gatedAnnounceConn) Publish(_ context.Context, _ string, _ byte, _ bool, payload []byte, _ Properties) error {
	c.mu.Lock()
	c.calls++
	first := c.calls == 1
	c.mu.Unlock()

	if first {
		c.entered <- struct{}{}
		<-c.gate
	}

	var record endpointRecord

	err := json.Unmarshal(payload, &record)
	if err != nil {
		return fmt.Errorf("gated announce conn: %w", err)
	}

	c.mu.Lock()
	c.gens = append(c.gens, record.Generation)
	c.mu.Unlock()

	return nil
}

// Receive blocks until ctx ends; these tests never pump.
func (c *gatedAnnounceConn) Receive(ctx context.Context) (ConnMessage, error) {
	<-ctx.Done()

	err := ctx.Err()

	return ConnMessage{}, fmt.Errorf("gated announce conn receive: %w", err)
}

// Dropped reports no conn-level drops.
func (c *gatedAnnounceConn) Dropped() uint64 { return 0 }

// Close is a no-op success.
func (c *gatedAnnounceConn) Close() error { return nil }

// landedGenerations returns generations in publish completion order.
func (c *gatedAnnounceConn) landedGenerations() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]uint64, len(c.gens))
	copy(out, c.gens)

	return out
}

// TestConcurrentAnnounceRetainedOrder proves concurrent announces
// publish retained records in generation order: a delayed first
// publish cannot let a second announce overtake it on the broker.
func TestConcurrentAnnounceRetainedOrder(t *testing.T) {
	t.Parallel()

	conn := &gatedAnnounceConn{entered: make(chan struct{}, 1), gate: make(chan struct{})}
	backend := newDiscoveryBackendWithConn(t, conn)
	ctx := context.Background()

	firstErr := make(chan error, 1)

	go func() {
		firstErr <- backend.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "v1", "")
	}()

	select {
	case <-conn.entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("first announce never entered publish")
	}

	secondErr := make(chan error, 1)

	go func() {
		secondErr <- backend.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "v2", "")
	}()

	// Give the second announce every chance to overtake the gated
	// first publish. With announce serialization it cannot enter
	// publish at all, so nothing lands yet.
	time.Sleep(100 * time.Millisecond)

	if got := conn.landedGenerations(); len(got) != 0 {
		t.Fatalf("second announce overtook gated first publish, landed %v", got)
	}

	close(conn.gate)

	for name, result := range map[string]chan error{"first": firstErr, "second": secondErr} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("%s announce: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s announce never returned", name)
		}
	}

	gens := conn.landedGenerations()
	if len(gens) != 2 || gens[0] >= gens[1] {
		t.Fatalf("landed generations = %v, want strictly increasing publish order", gens)
	}

	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	if got := cachedRecord(t, backend.discovery, key).Type; got != "v2" {
		t.Fatalf("cached type = %q, want final publish v2", got)
	}
}

// staleRetractFeed delivers one crafted tombstone through the real
// noteDiscoveryMessage path.
func staleRetractFeed(t *testing.T, backend *Backend, topic string, generation uint64) {
	t.Helper()

	body, err := json.Marshal(endpointRecord{Alive: false, Generation: generation}) //nolint:errchkjson // test record holds a bool plus a counter, encoding never fails
	if err != nil {
		t.Fatalf("marshal tombstone: %v", err)
	}

	if !backend.noteDiscoveryMessage(ConnMessage{Topic: topic, Payload: body}) {
		t.Fatalf("tombstone topic not routed to discovery")
	}
}

// TestDelayedRetractNeverHidesAnnounce wires a stale tombstone through
// the receive path after a fresh announce.
func TestDelayedRetractNeverHidesAnnounce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend := newDiscoveryBackend(t)

	topic, err := EncodeDiscoveryTopic("concord", 0, "talker", KindData, "/chatter")
	if err != nil {
		t.Fatalf("discovery topic: %v", err)
	}

	if err := backend.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "t", ""); err != nil {
		t.Fatalf("announce: %v", err)
	}

	staleRetractFeed(t, backend, topic, 0)

	if !backend.HasRemoteEndpoint("/chatter") {
		t.Fatalf("stale wire retract hid fresh announce")
	}

	// A fresh tombstone carries a plausible time-seeded generation
	// just ahead of the announce. Absurd generations far beyond the
	// watermark clamp instead (TestInstallClampsPoisonGeneration).
	fresh, err := json.Marshal(endpointRecord{Alive: false, Generation: uint64(time.Now().UnixNano()) + 1000000}) //nolint:errchkjson // test record holds a bool plus a counter, encoding never fails
	if err != nil {
		t.Fatalf("marshal fresh tombstone: %v", err)
	}

	backend.noteDiscoveryMessage(ConnMessage{Topic: topic, Payload: fresh})

	if backend.HasRemoteEndpoint("/chatter") {
		t.Fatalf("fresh retract did not clear announce")
	}
}

// TestRejectedAnnounceKeepsDiscSeq proves a rejected announce or retract
// does not advance the per-writer discovery sequence: the bump happens
// only after the closed/joined gate passes.
func TestRejectedAnnounceKeepsDiscSeq(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	backend := &Backend{
		prefix:    "concord",
		conn:      newMemoryConn(),
		version:   Version5,
		lastGen:   make(map[string]uint64),
		lastAlive: make(map[string]bool),
		discovery: newEndpointCache(),
		inbox:     make(chan ConnMessage, inboxCap),
		done:      make(chan struct{}),
	}

	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Logf("backend close: %v", err)
		}
	})

	if err := backend.AnnounceEndpoint(ctx, "p", KindData, "/chatter", "t", ""); err == nil {
		t.Fatalf("announce before join succeeded, want error")
	}

	backend.mu.Lock()
	seq := backend.discSeq
	backend.mu.Unlock()

	if seq != 0 {
		t.Fatalf("discSeq = %d after rejected announce, want 0", seq)
	}

	if err := backend.RetractEndpoint(ctx, "p", KindData, "/chatter"); err == nil {
		t.Fatalf("retract before join succeeded, want error")
	}

	backend.mu.Lock()
	seq = backend.discSeq
	backend.mu.Unlock()

	if seq != 0 {
		t.Fatalf("discSeq = %d after rejected retract, want 0", seq)
	}
}

// TestMalformedDiscoveryLegSkipsInbox proves a discovery-leg topic that
// fails discovery decode never reaches the take inbox: it is skipped
// like malformed JSON, not surfaced as data, and counted in Dropped.
func TestMalformedDiscoveryLegSkipsInbox(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)

	if backend.noteDiscoveryMessage(ConnMessage{Topic: "concord/0/sdp", Payload: []byte("{}")}) != true {
		t.Fatalf("bare sdp topic not skipped")
	}

	select {
	case wire := <-backend.inbox:
		t.Fatalf("bare sdp reached inbox: %+v", wire)
	default:
	}

	if got := backend.Dropped(); got != 1 {
		t.Fatalf("Dropped() = %d, want 1 counting malformed discovery topic", got)
	}
}

// TestTakeDecodeErrorCountsDrop proves a corrupt inbox sample returns
// an error and counts one drop instead of vanishing silently.
func TestTakeDecodeErrorCountsDrop(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	ctx := context.Background()

	backend.stageWire(ConnMessage{Topic: "concord/0/rt/chatter", Payload: []byte{0x01}})

	if _, err := backend.TakeBytes(ctx); err == nil {
		t.Fatalf("take of corrupt envelope succeeded, want error")
	}

	backend.mu.Lock()
	dropped := backend.dropped
	backend.mu.Unlock()

	if dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
}

// cachedRecord reads one cached record for assertions.
func cachedRecord(t *testing.T, cache *endpointCache, key endpointKey) endpointRecord {
	t.Helper()

	cache.mu.Lock()
	defer cache.mu.Unlock()

	record, ok := cache.records[key]
	if !ok {
		t.Fatalf("no cached record for %+v", key)
	}

	return record
}

// TestRestartGenerationBeatsPriorIncarnation proves a restarted
// backend (fresh object, counter carried at the prior level) still
// announces with a strictly greater generation than the previous
// incarnation reached, so its fed announcement replaces the old one
// instead of being dropped as stale or duplicate.
func TestRestartGenerationBeatsPriorIncarnation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	first := newDiscoveryBackend(t)

	if err := first.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "v1", ""); err != nil {
		t.Fatalf("first announce: %v", err)
	}

	gen1 := cachedRecord(t, first.discovery, key).Generation

	second := newDiscoveryBackend(t)

	second.mu.Lock()
	second.discSeq = gen1
	second.mu.Unlock()

	if err := second.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "v2", ""); err != nil {
		t.Fatalf("second announce: %v", err)
	}

	gen2 := cachedRecord(t, second.discovery, key).Generation

	if gen2 <= gen1 {
		t.Fatalf("restart generation = %d, want > prior incarnation %d", gen2, gen1)
	}

	wire, err := second.conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive second announce wire: %v", err)
	}

	if !first.noteDiscoveryMessage(wire) {
		t.Fatalf("second announce not routed to discovery")
	}

	if got := cachedRecord(t, first.discovery, key).Type; got != "v2" {
		t.Fatalf("fed record type = %q, want v2 replacing v1", got)
	}
}

// TestInstallClampsPoisonGeneration proves a MaxUint64 generation
// installs clamped to now plus the future skew instead of as an
// unbounded watermark: a synced legitimate generation stays stale
// only until receiver time passes the clamped watermark, where it
// installs again.
func TestInstallClampsPoisonGeneration(t *testing.T) {
	t.Parallel()

	now := uint64(1700000000000000000)
	cache := newEndpointCache()
	cache.now = func() uint64 { return now }

	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	installed, clamped := cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
	if !installed || !clamped {
		t.Fatalf("poison install = installed %v clamped %v, want clamped install", installed, clamped)
	}

	wantGen := now + maxGenerationFutureSkewNanos

	if got := cachedRecord(t, cache, key).Generation; got != wantGen {
		t.Fatalf("poison stored generation = %d, want clamp %d, not unbounded", got, wantGen)
	}

	if got := cache.installCount(); got != 1 {
		t.Fatalf("installs = %d, want 1 clamped install", got)
	}

	if got := cache.clampedCount(); got != 1 {
		t.Fatalf("clamped = %d, want 1", got)
	}

	if got := cache.droppedCount(); got != 1 {
		t.Fatalf("dropped = %d, want 1 counting the clamped record", got)
	}

	// A synced generation at receiver now is below the clamped
	// watermark, so it stays stale only for the skew window.
	cache.install(key, endpointRecord{Type: "synced", Alive: true, Generation: now})

	if got := cachedRecord(t, cache, key).Type; got != "poison" {
		t.Fatalf("synced generation inside skew window overwrote clamped poison, type = %q", got)
	}

	// Once receiver time passes the watermark, the synced writer
	// generation is greater and installs again: bounded poison.
	now += maxGenerationFutureSkewNanos + uint64(time.Second)
	cache.install(key, endpointRecord{Type: "synced", Alive: true, Generation: now})

	if got := cachedRecord(t, cache, key).Type; got != "synced" {
		t.Fatalf("synced generation after skew window not installed, type = %q", got)
	}
}

// assertSkewedStepsRejectedWithinAnchor advances both clocks one
// hour per step inside the anchor window and proves each legit
// update clamps to the anchor, equals the stored generation, and
// neither installs nor counts. It returns the advanced clocks.
func assertSkewedStepsRejectedWithinAnchor(t *testing.T, cache *endpointCache, key endpointKey, receiverNow, syncedNow, anchorCeiling uint64) (uint64, uint64) {
	t.Helper()

	for step := 1; step <= 2; step++ {
		receiverNow += uint64(time.Hour)
		syncedNow += uint64(time.Hour)

		installed, clamped := cache.install(key, endpointRecord{Type: fmt.Sprintf("v%d", step), Alive: true, Generation: syncedNow})
		if installed {
			t.Fatalf("step %d inside anchor installed, want stale-rejected at anchor", step)
		}

		if !clamped {
			t.Fatalf("step %d inside anchor clamped = %v, want clamped to anchor", step, clamped)
		}

		got := cachedRecord(t, cache, key)

		if got.Type != "v0" || got.Generation != anchorCeiling || got.clampCeiling != anchorCeiling {
			t.Fatalf("step %d stored = %+v, want untouched v0 at anchor %d", step, got, anchorCeiling)
		}
	}

	if dropped := cache.droppedCount(); dropped != 1 {
		t.Fatalf("dropped = %d inside anchor, want 1 (only the installing clamp counts)", dropped)
	}

	return receiverNow, syncedNow
}

// TestInstallClampsSkewedReceiverAnchored proves a receiver two
// days behind a synced writer anchors the clamp ceiling at the
// first clamped install: hourly legit updates inside the anchor
// window clamp to the stored generation and are stale-rejected
// (the documented tradeoff), and only after receiver time passes
// the anchored ceiling does the next legit record re-anchor and
// install clamped at the new watermark.
func TestInstallClampsSkewedReceiverAnchored(t *testing.T) {
	t.Parallel()

	syncedNow := uint64(1700000000000000000)
	receiverNow := syncedNow - uint64(48*time.Hour)
	cache := newEndpointCache()
	cache.now = func() uint64 { return receiverNow }

	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	installed, clamped := cache.install(key, endpointRecord{Type: "v0", Alive: true, Generation: syncedNow})
	if !installed || !clamped {
		t.Fatalf("first install = installed %v clamped %v, want clamped install", installed, clamped)
	}

	anchorCeiling := receiverNow + maxGenerationFutureSkewNanos

	if got := cachedRecord(t, cache, key); got.Generation != anchorCeiling || got.clampCeiling != anchorCeiling {
		t.Fatalf("stored gen/ceiling = %d/%d, want anchored %d", got.Generation, got.clampCeiling, anchorCeiling)
	}

	receiverNow, syncedNow = assertSkewedStepsRejectedWithinAnchor(t, cache, key, receiverNow, syncedNow, anchorCeiling)

	// Advance both clocks past the anchored ceiling: the anchor
	// expires and the still-skewed legit generation re-anchors at
	// the new watermark and installs clamped.
	receiverNow += maxGenerationFutureSkewNanos
	syncedNow += maxGenerationFutureSkewNanos

	installed, clamped = cache.install(key, endpointRecord{Type: "v3", Alive: true, Generation: syncedNow})
	if !installed || !clamped {
		t.Fatalf("re-anchored install = installed %v clamped %v, want clamped install", installed, clamped)
	}

	wantGen := receiverNow + maxGenerationFutureSkewNanos

	if got := cachedRecord(t, cache, key); got.Generation != wantGen || got.clampCeiling != wantGen || got.Type != "v3" {
		t.Fatalf("re-anchored stored = %+v, want v3 at %d", got, wantGen)
	}

	if !hasTestEndpoint(cache) {
		t.Fatalf("endpoint missing after re-anchored install")
	}
}

// TestInstallStaleFutureFloodDoesNotInflateDropped proves clamped
// counters tick only on installing clamps: flooding the slot with
// future generations that clamp to the stored watermark installs
// nothing and inflates neither dropped nor clamped.
func TestInstallStaleFutureFloodDoesNotInflateDropped(t *testing.T) {
	t.Parallel()

	now := uint64(1700000000000000000)
	cache := newEndpointCache()
	cache.now = func() uint64 { return now }

	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	installed, clamped := cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
	if !installed || !clamped {
		t.Fatalf("poison install = installed %v clamped %v, want clamped install", installed, clamped)
	}

	ceiling := now + maxGenerationFutureSkewNanos

	for range 5 {
		cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
		cache.install(key, endpointRecord{Type: "flood", Alive: true, Generation: now + uint64(100*time.Hour)})
	}

	if got := cache.droppedCount(); got != 1 {
		t.Fatalf("dropped = %d after stale future flood, want 1", got)
	}

	if got := cache.clampedCount(); got != 1 {
		t.Fatalf("clamped = %d after stale future flood, want 1", got)
	}

	if got := cache.installCount(); got != 1 {
		t.Fatalf("installs = %d after stale future flood, want 1", got)
	}

	if got := cachedRecord(t, cache, key); got.Generation != ceiling || got.clampCeiling != ceiling {
		t.Fatalf("stored gen/ceiling = %d/%d after flood, want %d", got.Generation, got.clampCeiling, ceiling)
	}
}

// TestInstallPoisonRepublishDoesNotExtendCeiling proves the anchor:
// republishing poison at a later receiver time inside the anchor
// window leaves generation, ceiling, and counters untouched, and
// only a republish after the anchor expires re-anchors higher.
func TestInstallPoisonRepublishDoesNotExtendCeiling(t *testing.T) {
	t.Parallel()

	now := uint64(1700000000000000000)
	cache := newEndpointCache()
	cache.now = func() uint64 { return now }

	key := endpointKey{participant: "talker", kind: KindData, rosTopic: "/chatter"}

	installed, clamped := cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
	if !installed || !clamped {
		t.Fatalf("poison install = installed %v clamped %v, want clamped install", installed, clamped)
	}

	ceiling := now + maxGenerationFutureSkewNanos

	now += uint64(12 * time.Hour)

	// The identical republish reports present (already stored) but
	// must not install again or move the ceiling.
	cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
	if installs := cache.installCount(); installs != 1 {
		t.Fatalf("installs = %d after in-anchor republish, want 1 (no new install)", installs)
	}

	if got := cachedRecord(t, cache, key); got.Generation != ceiling || got.clampCeiling != ceiling {
		t.Fatalf("stored gen/ceiling after republish = %d/%d, want unextended %d", got.Generation, got.clampCeiling, ceiling)
	}

	if dropped := cache.droppedCount(); dropped != 1 {
		t.Fatalf("dropped = %d after in-anchor republish, want 1", dropped)
	}

	// Past the anchored ceiling the anchor expires: the next
	// poison republish re-anchors at the new watermark.
	now = ceiling + uint64(time.Second)

	installed, clamped = cache.install(key, endpointRecord{Type: "poison", Alive: true, Generation: ^uint64(0)})
	if !installed || !clamped {
		t.Fatalf("poison republish after expiry = installed %v clamped %v, want re-anchored install", installed, clamped)
	}

	wantCeiling := now + maxGenerationFutureSkewNanos

	if got := cachedRecord(t, cache, key); got.Generation != wantCeiling || got.clampCeiling != wantCeiling {
		t.Fatalf("stored gen/ceiling after re-anchor = %d/%d, want %d", got.Generation, got.clampCeiling, wantCeiling)
	}

	if dropped := cache.droppedCount(); dropped != 2 {
		t.Fatalf("dropped = %d after re-anchor, want 2 installing clamps", dropped)
	}
}

// TestOwnInstallClampedReturned proves AnnounceEndpoint reports a
// clamped local install as an error and counts it, even though the
// retained publish landed.
func TestOwnInstallClampedReturned(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend := newDiscoveryBackend(t)

	backend.mu.Lock()
	backend.discSeq = ^uint64(0)
	backend.mu.Unlock()

	err := backend.AnnounceEndpoint(ctx, "talker", KindData, "/chatter", "t", "")
	if err == nil {
		t.Fatalf("announce with clamped own install succeeded, want visible error")
	}

	clamped := backend.discovery.clampedCount()
	dropped := backend.discovery.droppedCount()

	if clamped != 1 {
		t.Fatalf("discovery clamped = %d, want 1 counted", clamped)
	}

	if dropped != 1 {
		t.Fatalf("discovery dropped = %d, want 1 counted", dropped)
	}

	if !backend.HasRemoteEndpoint("/chatter") {
		t.Fatalf("clamped own record missing from cache")
	}
}

// TestDiscoveryCacheBounded proves a full cache of live records
// drops incoming new keys with counting instead of evicting live
// records or growing without bound.
func TestDiscoveryCacheBounded(t *testing.T) {
	t.Parallel()

	cache := newEndpointCache()

	for i := range maxDiscoveryRecords + 10 {
		key := endpointKey{participant: "wt", kind: KindData, rosTopic: fmt.Sprintf("/t%d", i)}
		cache.install(key, endpointRecord{Type: "t", Alive: true, Generation: uint64(i + 1)})
	}

	if got := cache.recordCount(); got != maxDiscoveryRecords {
		t.Fatalf("records = %d, want bounded %d", got, maxDiscoveryRecords)
	}

	if got := cache.droppedCount(); got != 10 {
		t.Fatalf("dropped = %d, want 10 counted incoming drops", got)
	}

	if !cache.hasLive("/t0") {
		t.Fatalf("live oldest record evicted for incoming key, want kept")
	}

	if cache.hasLive(fmt.Sprintf("/t%d", maxDiscoveryRecords+9)) {
		t.Fatalf("incoming key installed into full live cache, want dropped")
	}
}

// TestDiscoveryCacheReplaceMovesToTail proves replacing a record
// moves its key to the tail of the eviction order, so the replaced
// endpoint survives tombstone eviction churn ahead of older
// tombstones.
func TestDiscoveryCacheReplaceMovesToTail(t *testing.T) {
	t.Parallel()

	cache := newEndpointCache()

	for i := range maxDiscoveryRecords {
		key := endpointKey{participant: "wt", kind: KindData, rosTopic: fmt.Sprintf("/t%d", i)}
		cache.install(key, endpointRecord{Type: "t", Alive: true, Generation: uint64(i + 1)})
	}

	firstKey := endpointKey{participant: "wt", kind: KindData, rosTopic: "/t0"}
	secondKey := endpointKey{participant: "wt", kind: KindData, rosTopic: "/t1"}

	// Tombstone both (/t0 replaced first, then /t1), then replace
	// /t0 again with a newer tombstone. The latest replace moves
	// /t0 behind /t1 in tombstone order.
	cache.install(firstKey, endpointRecord{Alive: false, Generation: maxDiscoveryRecords + 1})
	cache.install(secondKey, endpointRecord{Alive: false, Generation: maxDiscoveryRecords + 2})
	cache.install(firstKey, endpointRecord{Alive: false, Generation: maxDiscoveryRecords + 3})

	cache.mu.Lock()
	tail := cache.order[len(cache.order)-1]
	cache.mu.Unlock()

	if tail != firstKey {
		t.Fatalf("eviction order tail = %+v, want last replaced %+v", tail, firstKey)
	}

	// A new key evicts the oldest tombstone (/t1 after the moves),
	// not the most recently replaced /t0.
	newKey := endpointKey{participant: "wt", kind: KindData, rosTopic: "/new"}
	cache.install(newKey, endpointRecord{Type: "t", Alive: true, Generation: maxDiscoveryRecords + 4})

	_ = cachedRecord(t, cache, firstKey)

	cache.mu.Lock()
	_, secondKept := cache.records[secondKey]
	cache.mu.Unlock()

	if secondKept {
		t.Fatalf("oldest tombstone survived eviction churn, want evicted first")
	}

	if !cache.hasLive("/new") {
		t.Fatalf("incoming key missing after tombstone eviction")
	}
}

// TestMalformedDiscoveryJSONCountsDrop proves a malformed JSON
// discovery body ticks Backend.Dropped instead of vanishing.
func TestMalformedDiscoveryJSONCountsDrop(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	topic, err := EncodeDiscoveryTopic("concord", 0, "talker", KindData, "/chatter")
	if err != nil {
		t.Fatalf("discovery topic: %v", err)
	}

	if !backend.noteDiscoveryMessage(ConnMessage{Topic: topic, Payload: []byte("{nope")}) {
		t.Fatalf("malformed discovery not routed to discovery")
	}

	if got := backend.Dropped(); got != 1 {
		t.Fatalf("Dropped() = %d, want 1 counting malformed JSON", got)
	}
}

// TestStageWireByteCap proves many large staged samples with no
// consumer keep inbox bytes at or under the cap, evicting oldest
// with counting on both the inbox and the cross-leg buffers.
func TestStageWireByteCap(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	big := make([]byte, 32<<20)

	for range 12 {
		backend.stageWire(ConnMessage{Topic: "concord/0/rt/chatter", Payload: big})
	}

	backend.mu.Lock()
	inboxBytes := backend.inboxBytes
	backend.mu.Unlock()

	if inboxBytes > maxQueuedBytes {
		t.Fatalf("inboxBytes = %d, want <= cap %d", inboxBytes, maxQueuedBytes)
	}

	if got := len(backend.inbox); got >= 12 {
		t.Fatalf("inbox len = %d, want byte-cap evictions below staged 12", got)
	}

	assertLegBuffersByteCap(t, big)
	assertMemoryConnByteCap(t)
}

// TestStageWireConsumerTakeThenPumpAdmits proves a consumer take
// frees room the next staged sample fits into without a drop, and
// inbox byte accounting returns to the exact queued total.
func TestStageWireConsumerTakeThenPumpAdmits(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	wire := ConnMessage{Topic: "concord/0/rt/chatter", Payload: []byte{0x01}}

	for range inboxCap {
		backend.stageWire(wire)
	}

	backend.mu.Lock()
	fullBytes := backend.inboxBytes
	droppedBefore := backend.dropped
	backend.mu.Unlock()

	if len(backend.inbox) != inboxCap {
		t.Fatalf("inbox len = %d, want full %d", len(backend.inbox), inboxCap)
	}

	// Consumer take with the same accounting TakeBytes performs:
	// receive, then subtract the sample size under mu.
	taken := <-backend.inbox

	backend.mu.Lock()
	backend.inboxBytes -= queuedSize(taken.Topic, taken.Payload)
	backend.mu.Unlock()

	backend.stageWire(wire)

	backend.mu.Lock()
	inboxBytes := backend.inboxBytes
	droppedAfter := backend.dropped
	backend.mu.Unlock()

	if len(backend.inbox) != inboxCap {
		t.Fatalf("inbox len after refill = %d, want full %d", len(backend.inbox), inboxCap)
	}

	if inboxBytes != fullBytes {
		t.Fatalf("inboxBytes after take+refill = %d, want exact full total %d", inboxBytes, fullBytes)
	}

	if droppedAfter != droppedBefore {
		t.Fatalf("dropped = %d after refill, want unchanged %d", droppedAfter, droppedBefore)
	}
}

// TestStageWireConcurrentAccountingInvariant proves concurrent
// staging and consuming keeps inboxBytes exact: every staged
// sample is either consumed, evicted, dropped on admission, or
// still queued, and the byte total drains to zero with no
// transient undercount from a take racing the send.
func TestStageWireConcurrentAccountingInvariant(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	const staged = 5000

	stop := make(chan struct{})
	consumerDone := make(chan int, 1)

	go func() {
		consumed := 0

		for {
			select {
			case <-stop:
				consumerDone <- consumed

				return
			case wire := <-backend.inbox:
				backend.mu.Lock()
				backend.inboxBytes -= queuedSize(wire.Topic, wire.Payload)
				backend.mu.Unlock()
				consumed++
			}
		}
	}()

	wire := ConnMessage{Topic: "concord/0/rt/chatter", Payload: []byte{0x01}}

	for range staged {
		backend.stageWire(wire)
	}

	close(stop)

	var consumed int

	select {
	case consumed = <-consumerDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("consumer never stopped")
	}

	remaining := 0

	for len(backend.inbox) > 0 {
		wire := <-backend.inbox

		backend.mu.Lock()
		backend.inboxBytes -= queuedSize(wire.Topic, wire.Payload)
		backend.mu.Unlock()
		remaining++
	}

	backend.mu.Lock()
	inboxBytes := backend.inboxBytes
	dropped := backend.dropped
	backend.mu.Unlock()

	if inboxBytes != 0 {
		t.Fatalf("inboxBytes = %d after drain, want 0", inboxBytes)
	}

	if total := consumed + remaining + int(dropped); total != staged { //nolint:gosec // G115: dropped counts at most the staged samples, so it fits int
		t.Fatalf("consumed %d + remaining %d + dropped %d = %d, want staged %d", consumed, remaining, dropped, total, staged)
	}
}

// assertLegBuffersByteCap pins both cross-leg buffers under the cap.
func assertLegBuffersByteCap(t *testing.T, big []byte) {
	t.Helper()

	leg := &Backend{}

	for range 12 {
		leg.stageLegSample(dataplane.IncomingMessage{TopicName: "/a", Payload: big})
		leg.stageSvcSample(serviceSample{rosTopic: "/s", payload: big})
	}

	if leg.dataPendingBytes > maxQueuedBytes || leg.svcPendingBytes > maxQueuedBytes {
		t.Fatalf("leg bytes data=%d svc=%d, want both <= cap %d", leg.dataPendingBytes, leg.svcPendingBytes, maxQueuedBytes)
	}

	if leg.dropped == 0 {
		t.Fatalf("leg buffer evictions uncounted, want dropped > 0")
	}
}

// assertMemoryConnByteCap pins the in-memory double under the cap.
func assertMemoryConnByteCap(t *testing.T) {
	t.Helper()

	conn := newMemoryConn()

	for range 4 {
		err := conn.Publish(context.Background(), "concord/0/rt/a", 0, false, []byte{0x01}, Properties{})
		if err != nil {
			t.Fatalf("memory publish: %v", err)
		}
	}

	conn.mu.Lock()
	conn.queuedBytes = maxQueuedBytes
	conn.mu.Unlock()

	err := conn.Publish(context.Background(), "concord/0/rt/a", 0, false, make([]byte, 1<<20), Properties{})
	if err != nil {
		t.Fatalf("memory publish over byte cap: %v", err)
	}

	conn.mu.Lock()
	queuedBytes := conn.queuedBytes
	dropped := conn.dropped
	conn.mu.Unlock()

	if queuedBytes > maxQueuedBytes {
		t.Fatalf("memory queuedBytes = %d, want <= cap %d", queuedBytes, maxQueuedBytes)
	}

	if dropped == 0 {
		t.Fatalf("memory byte-cap evictions uncounted, want dropped > 0")
	}
}

// TestTakeSecondCallerHonorsContext proves a second take queued
// behind a blocked first take returns its own context error promptly
// instead of waiting on the take lock past cancellation.
func TestTakeSecondCallerHonorsContext(t *testing.T) {
	t.Parallel()

	backend := newDiscoveryBackend(t)
	backend.takeSem = make(chan struct{}, 1)

	firstErr := make(chan error, 1)

	go func() {
		_, err := backend.TakeBytes(context.Background())
		firstErr <- err
	}()

	deadline := time.Now().Add(5 * time.Second)

	for len(backend.takeSem) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("first take never acquired the take semaphore")
		}

		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := backend.TakeBytes(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second take err = %v, want deadline exceeded", err)
	}

	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("second take blocked %v past its deadline, want prompt ctx return", elapsed)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()

	_, err = backend.TakeService(ctx2, ServiceRoleServer)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second service take err = %v, want deadline exceeded", err)
	}

	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	select {
	case err := <-firstErr:
		if err == nil {
			t.Fatalf("first take succeeded across close, want error")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("first take never returned after close")
	}
}

// errPumpErrorConn is the always-error fake connection failure.
var errPumpErrorConn = errors.New("pump test: receive always fails")

// pumpErrorConn is a Conn whose Receive always errors instantly,
// counting calls so the pump retry cadence is observable.
type pumpErrorConn struct {
	calls atomic.Int32
}

// Publish is a no-op success; pump tests never publish.
func (c *pumpErrorConn) Publish(_ context.Context, _ string, _ byte, _ bool, _ []byte, _ Properties) error {
	return nil
}

// Receive counts the call and always fails.
func (c *pumpErrorConn) Receive(_ context.Context) (ConnMessage, error) {
	c.calls.Add(1)

	return ConnMessage{}, fmt.Errorf("pump error conn receive: %w", errPumpErrorConn)
}

// Dropped reports no conn-level drops.
func (c *pumpErrorConn) Dropped() uint64 { return 0 }

// Close is a no-op success.
func (c *pumpErrorConn) Close() error { return nil }

// TestPumpReceiveErrorBackoffBoundsSpin proves the pump retry loop
// backs off exponentially on persistent Receive errors: over a
// 1.2 s window an always-erroring conn sees only a handful of
// calls, where the old fixed 10 ms cadence would exceed 100.
func TestPumpReceiveErrorBackoffBoundsSpin(t *testing.T) {
	t.Parallel()

	conn := &pumpErrorConn{}
	backend := newDiscoveryBackendWithConn(t, conn)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})

	go func() {
		defer close(done)
		backend.pump(ctx)
	}()

	time.Sleep(1200 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("pump never stopped on context cancel")
	}

	calls := conn.calls.Load()

	if calls == 0 {
		t.Fatalf("pump never called Receive, want retrying pump")
	}

	if calls > 20 {
		t.Fatalf("Receive calls = %d over 1.2s, want <= 20 with exponential backoff (fixed 10ms cadence exceeds 100)", calls)
	}
}
