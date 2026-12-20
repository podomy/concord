// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// Retained discovery for the MQTT backend.
//
// Every endpoint announcement is a retained message on its own topic,
// so a late joiner learns the full index from the broker without any
// multicast: prefix/domain/sdp/<participant>/<kind>/<stripped> with a
// JSON body naming the type and hash. Disposals publish a retained
// tombstone in the same place. The local cache feeds HasRemoteEndpoint
// for CLI parity with the DDS backend. Discovery never touches the
// TakeBytes path; the receive loops route sdp topics here.

// endpointRecord is one retained announcement body.
type endpointRecord struct {
	// Type is the ROS IDL name such as std_msgs__msg__String.
	Type string `json:"type"`
	// TypeHash is the RIHS01 hash, empty when unknown.
	TypeHash string `json:"type_hash,omitempty"`
	// Alive is false for a dispose tombstone.
	Alive bool `json:"alive"`
	// Generation orders announcements from one writer: a greater
	// generation replaces, anything else is dropped as stale or
	// duplicate. Missing (zero) means a legacy writer without
	// generations; zero only wins an empty slot.
	Generation uint64 `json:"generation,omitempty"`
	// clampCeiling is the receiver-local anchored clamp watermark
	// for this record (see clampGenerationAnchored). It is set only
	// on clamped installs, never serialized on the wire, and zero
	// means this record carries no anchor.
	clampCeiling uint64 `json:"-"`
}

// endpointKey names one announced endpoint.
type endpointKey struct {
	// participant is the announcing participant.
	participant string
	// kind is the rt, rq, or rr leg served.
	kind Kind
	// rosTopic is the fully qualified ROS name.
	rosTopic string
}

// maxDiscoveryRecords bounds retained endpoint records kept in memory.
//
// A hostile or buggy peer announcing forever must not grow the cache
// without bound. Overflow evicts tombstones first; when every record
// is live the incoming new key is dropped instead of evicting a live
// record, and every loss ticks dropped so it stays visible.
const maxDiscoveryRecords = 4096

// maxGenerationFutureSkewNanos is how far ahead of the wall clock a
// discovery generation may plausibly sit. Generations are seeded from
// UnixNano (see nextDiscoveryGenerationLocked), so a record claiming a
// generation far beyond now plus this skew is absurd. Such records are
// clamped on install (see clampGenerationAnchored) instead of
// rejected outright: rejecting them forever would lock out a synced
// writer whenever the receiver clock lags more than the skew behind
// the writer clock, because the gap never closes while both clocks
// advance in step. Clamping accepts the clamped watermark and bounds
// even a MaxUint64 poison generation to anchor plus skew instead of
// infinity.
//
// The clamp ceiling is anchored per record at the first clamp:
// republishing poison (or a legitimately skewed writer) later cannot
// extend the lockout beyond the first anchor plus skew, because
// subsequent clamps reuse min(anchor ceiling, now plus skew). The
// tradeoff is that legitimately skewed writer updates are also
// capped at the anchor: while the anchor is live they clamp to the
// stored generation and are stale-rejected instead of installing
// progressively. Once the anchor ages past the skew (receiver time
// passes the stored ceiling), the next record re-anchors to its own
// now plus skew, so a still-skewed legit writer installs again from
// there, one anchor window at a time.
const maxGenerationFutureSkewNanos = uint64(24 * time.Hour)

// clampLimit returns now plus the future skew, saturating at MaxUint64.
func clampLimit(nowNanos uint64) uint64 {
	limit := nowNanos + maxGenerationFutureSkewNanos
	if limit < nowNanos {
		return ^uint64(0)
	}

	return limit
}

// clampGenerationAnchored bounds one generation for install against
// the stored record, returning the effective generation, whether
// clamping happened, and the clamp ceiling to store with the record
// when it installs.
//
// With no live anchor the bound is now plus the future skew and a
// clamped install anchors its ceiling at that bound. With a live
// anchor (stored clampCeiling not yet past, i.e. receiver now has not
// passed it) the bound reuses min(anchor ceiling, now plus skew), so
// republication cannot extend the ceiling; a generation at or below
// that bound passes unclamped and keeps the anchor. An anchor whose
// ceiling receiver time has passed is expired: the record re-anchors
// fresh at now plus skew. Zero is a legacy writer without generations
// and passes through unchanged with no anchor, as does any generation
// at or below the bound, including small pre-seed generations far in
// the past.
func clampGenerationAnchored(gen, nowNanos uint64, stored endpointRecord, hasStored bool) (uint64, bool, uint64) {
	if gen == 0 {
		return gen, false, 0
	}

	if hasStored && stored.clampCeiling != 0 && nowNanos <= stored.clampCeiling {
		limit := stored.clampCeiling
		fresh := clampLimit(nowNanos)
		if fresh < limit {
			limit = fresh
		}

		if gen > limit {
			return limit, true, limit
		}

		return gen, false, stored.clampCeiling
	}

	limit := clampLimit(nowNanos)
	if gen <= limit {
		return gen, false, 0
	}

	return limit, true, limit
}

// endpointCache stores the newest record per endpoint.
type endpointCache struct {
	// mu guards records.
	mu sync.Mutex
	// records maps endpoint keys to their newest record.
	records map[endpointKey]endpointRecord
	// order holds keys in first-install order for bounded eviction.
	order []endpointKey
	// installs counts effective installs for observability. Dropped
	// stale or duplicate records do not tick it.
	installs uint64
	// clamped counts records whose generation was clamped to the
	// future-skew watermark and actually installed. Stale clamped
	// records that lose to the stored generation do not tick it.
	clamped uint64
	// dropped counts clamped installs, bounded-cache evictions,
	// and incoming keys dropped against a full cache of live
	// records.
	dropped uint64
	// now supplies receiver wall time in nanos for clamping. Tests
	// substitute a skewed fake clock; nil means the wall clock.
	now func() uint64
}

// newEndpointCache returns an empty discovery cache.
func newEndpointCache() *endpointCache {
	return &endpointCache{records: make(map[endpointKey]endpointRecord)}
}

// receiverNowNanos returns receiver wall nanos for clamping. The
// caller holds mu; a nil clock falls back to the wall clock so
// hand-built caches stay total.
func (c *endpointCache) receiverNowNanos() uint64 {
	if c.now != nil {
		return c.now()
	}

	return uint64(time.Now().UnixNano())
}

// install stores one record when it is newer than the stored one.
//
// The first sighting always stores (subject to the bound below).
// Otherwise only a greater generation replaces: a delayed duplicate
// or stale retract carries an older or equal generation and is
// dropped, so it can never hide a newer announce. This is the
// greater-wins rule proven in proof/liveliness.tla
// (Announce/Retract). Generations beyond the anchored future-skew
// watermark are clamped to it (see clampGenerationAnchored) and
// counted in clamped and dropped only when the clamped record
// actually installs (its clamped generation beats the stored one),
// so a stale future-generation flood cannot inflate either counter.
// Replacing a key moves it to the tail of the eviction order
// (least-recently-replaced last). The cache is bounded: installing a
// new key past maxDiscoveryRecords evicts a tombstone first, counted
// in dropped; when every record is live the incoming key is dropped
// instead of evicting a live record.
//
// The results report whether the effective record is present after
// the call (newly stored, or an identical duplicate already stored,
// which a pump racing our own publish may have installed first) and
// whether clamping happened. Callers that publish their own record
// check both results so a clamped or rejected own install is
// visible instead of silently ignored.
func (c *endpointCache) install(key endpointKey, record endpointRecord) (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	stored, ok := c.records[key]

	now := c.receiverNowNanos()

	var wasClamped bool

	record.Generation, wasClamped, record.clampCeiling = clampGenerationAnchored(record.Generation, now, stored, ok)

	if ok {
		present, replaced := c.considerExistingLocked(key, record, stored)
		if !replaced {
			return present, wasClamped
		}
	} else if !c.admitNewKeyLocked(key) {
		return false, wasClamped
	}

	c.records[key] = record
	c.installs++

	if wasClamped {
		c.clamped++
		c.dropped++
	}

	return true, wasClamped
}

// admitNewKeyLocked makes room for a new key, counting the drop
// when the cache is full of live records. The caller holds mu.
func (c *endpointCache) admitNewKeyLocked(key endpointKey) bool {
	if !c.evictForRoomLocked() {
		c.dropped++

		return false
	}

	c.order = append(c.order, key)

	return true
}

// considerExistingLocked decides one install against a stored
// record. It reports whether the effective record is already
// present and whether the caller should store the replacement;
// replacement counts as recent use, so it moves the key to the
// tail. The caller holds mu.
func (c *endpointCache) considerExistingLocked(key endpointKey, record, stored endpointRecord) (bool, bool) {
	if record.Generation < stored.Generation {
		return false, false
	}

	if record.Generation == stored.Generation {
		return record == stored, false
	}

	c.moveToTailLocked(key)

	return true, true
}

// moveToTailLocked moves key to the end of the eviction order. The
// caller holds mu and the key is present.
func (c *endpointCache) moveToTailLocked(key endpointKey) {
	for i, candidate := range c.order {
		if candidate == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			c.order = append(c.order, key)

			return
		}
	}
}

// evictForRoomLocked makes room for one new key at the bound by
// evicting tombstones oldest first. It reports false, without
// evicting any live record, when the cache is full of live records:
// the caller then drops the incoming key. The caller holds mu.
func (c *endpointCache) evictForRoomLocked() bool {
	for len(c.records) >= maxDiscoveryRecords {
		victim := c.oldestTombstoneLocked()
		if victim == nil {
			return false
		}

		key := *victim
		delete(c.records, key)
		c.dropped++

		for i, candidate := range c.order {
			if candidate == key {
				c.order = append(c.order[:i], c.order[i+1:]...)

				break
			}
		}
	}

	return true
}

// oldestTombstoneLocked returns the oldest disposed key, or nil when
// every record is live. The caller holds mu.
func (c *endpointCache) oldestTombstoneLocked() *endpointKey {
	for i := range c.order {
		record, ok := c.records[c.order[i]]
		if ok && !record.Alive {
			return &c.order[i]
		}
	}

	return nil
}

// clampedCount returns clamped generations that actually installed.
func (c *endpointCache) clampedCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.clamped
}

// droppedCount returns clamped installs plus bounded evictions
// and incoming keys dropped against a full cache of live records.
func (c *endpointCache) droppedCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.dropped
}

// recordCount returns the number of cached records.
func (c *endpointCache) recordCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.records)
}

// hasLive reports whether a live data-leg announcement names one topic.
func (c *endpointCache) hasLive(rosTopic string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key, record := range c.records {
		if record.Alive && key.rosTopic == rosTopic && key.kind == KindData {
			return true
		}
	}

	return false
}

// installCount returns the effective install count.
func (c *endpointCache) installCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.installs
}

// noteDiscoveryMessage routes one connection sample to the cache.
//
// It reports true when the topic parses as a discovery announcement,
// in which case the caller must skip the data path. Announcements for
// foreign domains are acknowledged and skipped. Malformed bodies and
// malformed discovery-leg topics are skipped without poisoning the
// cache and counted in Backend dropped.
func (b *Backend) noteDiscoveryMessage(wire ConnMessage) bool {
	b.mu.Lock()
	prefix := b.prefix
	domain := b.domain
	b.mu.Unlock()

	wireDomain, participant, kind, rosTopic, err := DecodeDiscoveryTopic(prefix, wire.Topic)
	if err != nil {
		// A discovery-leg topic that fails discovery decode is
		// malformed discovery, not data: skip it instead of feeding
		// the inbox, where TakeBytes would surface it as a data
		// sample and TakeService would park it where no role can
		// ever match it. Non-discovery topics still return false.
		_, wireKind, _, kindErr := DecodeTopic(prefix, wire.Topic)
		if kindErr == nil && wireKind == KindDiscovery {
			b.mu.Lock()
			b.dropped++
			b.mu.Unlock()

			return true
		}

		return false
	}

	if wireDomain != domain {
		return true
	}

	var record endpointRecord
	err = json.Unmarshal(wire.Payload, &record)
	if err != nil {
		b.mu.Lock()
		b.dropped++
		b.mu.Unlock()

		return true
	}

	b.discovery.install(endpointKey{participant: participant, kind: kind, rosTopic: rosTopic}, record)

	return true
}

// nextDiscoveryGenerationLocked returns the next local generation.
//
// Generations are seeded from the wall clock (UnixNano) so a briefly
// lived writer's generations stay far above any previous incarnation
// after a restart, instead of resetting to a small counter that
// loses against records the earlier incarnation installed. Each bump
// takes max(now, last+1) so rapid successive announces stay strictly
// increasing even within one clock tick. The caller holds mu.
func (b *Backend) nextDiscoveryGenerationLocked() uint64 {
	now := uint64(time.Now().UnixNano())
	if now > b.discSeq {
		b.discSeq = now
	} else if b.discSeq < ^uint64(0) {
		b.discSeq++
	}

	return b.discSeq
}

// AnnounceEndpoint publishes one retained endpoint announcement.
//
// kind selects the rt, rq, or rr leg the endpoint serves. typeName and
// typeHash name the IDL type; empty hash means unknown. The payload is
// retained so late joiners observe it on subscribe without any query.
// The record carries the next discovery sequence number so delayed
// duplicates can never overwrite newer records. Requires a prior
// JoinDiscovery; after Close it reports ErrBackendClosed. Concurrent
// announces and retracts serialize on announceMu across generation
// assignment, publish, and local install, so retained publishes land
// in generation order. The local install result is visible: when the
// retained publish succeeded but the local install was clamped to
// the future-skew watermark or rejected as stale, AnnounceEndpoint
// reports an error (and the clamp counted in Dropped) even though
// the retained publish already landed on the broker.
func (b *Backend) AnnounceEndpoint(ctx context.Context, participant string, kind Kind, rosTopic, typeName, typeHash string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("mqtt: announce context: %w", err)
	}

	err = b.checkReady()
	if err != nil {
		return err
	}

	b.announceMu.Lock()
	defer b.announceMu.Unlock()

	b.mu.Lock()
	closed := b.closed
	joined := b.joined
	b.mu.Unlock()

	if closed {
		return fmt.Errorf("mqtt: announce after close: %w", dataplane.ErrBackendClosed)
	}

	if !joined {
		return fmt.Errorf("mqtt: announce before join: %w", dataplane.ErrNotJoined)
	}

	b.mu.Lock()
	prefix := b.prefix
	domain := b.domain
	qos := b.qos
	generation := b.nextDiscoveryGenerationLocked()
	b.mu.Unlock()

	topic, err := EncodeDiscoveryTopic(prefix, domain, participant, kind, rosTopic)
	if err != nil {
		return err
	}

	body, err := json.Marshal(endpointRecord{Type: typeName, TypeHash: typeHash, Alive: true, Generation: generation}) //nolint:errchkjson // record holds only strings, a bool, and a counter; encoding never fails
	if err != nil {
		return fmt.Errorf("mqtt: announce marshal: %w", err)
	}

	err = b.conn.Publish(ctx, topic, qos, true, body, Properties{})
	if err != nil {
		return fmt.Errorf("mqtt: announce publish: %w", err)
	}

	installed, clamped := b.discovery.install(endpointKey{participant: participant, kind: kind, rosTopic: rosTopic}, endpointRecord{Type: typeName, TypeHash: typeHash, Alive: true, Generation: generation})
	if clamped {
		return fmt.Errorf("mqtt: announce generation %d clamped on local install", generation)
	}

	if !installed {
		return fmt.Errorf("mqtt: announce generation %d rejected on local install", generation)
	}

	return nil
}

// RetractEndpoint publishes one retained dispose tombstone.
//
// Requires a prior JoinDiscovery; after Close it reports ErrBackendClosed.
// It serializes with concurrent announces on announceMu and reports
// a clamped or rejected local install like AnnounceEndpoint.
func (b *Backend) RetractEndpoint(ctx context.Context, participant string, kind Kind, rosTopic string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("mqtt: retract context: %w", err)
	}

	err = b.checkReady()
	if err != nil {
		return err
	}

	b.announceMu.Lock()
	defer b.announceMu.Unlock()

	b.mu.Lock()
	closed := b.closed
	joined := b.joined
	b.mu.Unlock()

	if closed {
		return fmt.Errorf("mqtt: retract after close: %w", dataplane.ErrBackendClosed)
	}

	if !joined {
		return fmt.Errorf("mqtt: retract before join: %w", dataplane.ErrNotJoined)
	}

	b.mu.Lock()
	prefix := b.prefix
	domain := b.domain
	qos := b.qos
	generation := b.nextDiscoveryGenerationLocked()
	b.mu.Unlock()

	topic, err := EncodeDiscoveryTopic(prefix, domain, participant, kind, rosTopic)
	if err != nil {
		return err
	}

	body, err := json.Marshal(endpointRecord{Alive: false, Generation: generation}) //nolint:errchkjson // tombstone holds a bool plus a counter; encoding never fails
	if err != nil {
		return fmt.Errorf("mqtt: retract marshal: %w", err)
	}

	err = b.conn.Publish(ctx, topic, qos, true, body, Properties{})
	if err != nil {
		return fmt.Errorf("mqtt: retract publish: %w", err)
	}

	installed, clamped := b.discovery.install(endpointKey{participant: participant, kind: kind, rosTopic: rosTopic}, endpointRecord{Alive: false, Generation: generation})
	if clamped {
		return fmt.Errorf("mqtt: retract generation %d clamped on local install", generation)
	}

	if !installed {
		return fmt.Errorf("mqtt: retract generation %d rejected on local install", generation)
	}

	return nil
}

// HasRemoteEndpoint reports whether a live announcement names the topic.
//
// Only the data leg is consulted; service legs announce separately
// and are invisible here. (The DDS backend matches any leg, so this
// is a documented single-leg limitation of the MQTT backend.)
func (b *Backend) HasRemoteEndpoint(rosTopic string) bool {
	if b == nil || b.discovery == nil {
		return false
	}

	return b.discovery.hasLive(rosTopic)
}

// DiscoveryGeneration returns the local effective-install count.
func (b *Backend) DiscoveryGeneration() uint64 {
	if b == nil || b.discovery == nil {
		return 0
	}

	return b.discovery.installCount()
}

// Reconnects returns the count of successful redials after drops.
//
// In-memory connections never redial and report zero. Live sessions
// bump the count on every resume, so gates assert at least one after
// a broker restart.
func (b *Backend) Reconnects() uint64 {
	if b == nil {
		return 0
	}

	type redialer interface {
		Reconnects() uint64
	}

	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()

	redialing, ok := conn.(redialer)
	if ok {
		return redialing.Reconnects()
	}

	return 0
}
