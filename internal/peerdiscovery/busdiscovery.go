// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/logs"
	nodepackage "github.com/podomy/concord/internal/node"
)

// DiscoveryTopic carries dataplane presence announcements. It is separate
// from the hints topic: hints name journal tips for connected peers,
// while announcements name memberlist endpoints for not-yet peers.
const DiscoveryTopic = "/concord/discovery"

// DiscoveryType names the announcement payload type on the bus.
const DiscoveryType = "concord__msg__Discovery"

// busAnnounceInterval is the default period between self announcements.
// Every interval reasserts this node's memberlist endpoint so a changed
// address propagates without a restart.
const busAnnounceInterval = 5 * time.Second

// busEntryTTL is the default age after which an unrefreshed peer entry
// stops being a join candidate. Three missed announcements mark the peer
// gone; memberlist join tolerates the rest, and the next announcement
// resurrects a flapping peer.
const busEntryTTL = 30 * time.Second

// busPublishTimeout bounds one announcement publish. A stuck backend must
// not stall the announce loop past the next tick.
const busPublishTimeout = 2 * time.Second

// busRelayBackoff caps the pause after a persistent TakeBytes failure so
// a broken backend cannot hot spin or flood logs. The wait still exits
// promptly when ctx ends.
const busRelayBackoff = 50 * time.Millisecond

// maxAnnouncementBytes caps one decoded discovery payload. Honest
// announcements are a UUID, an address, and a counter; anything larger
// is a malformed or hostile blast and never reaches the peer table.
const maxAnnouncementBytes = 4096

// maxBusPeers caps the remembered peer table. Announcements are
// unauthenticated bus traffic, so the table cannot grow without bound:
// at cap a new UUID evicts the entry seen longest ago (the TTL already
// drops unrefreshed peers, so the stalest entry is the best victim) and
// updates to known UUIDs never evict.
const maxBusPeers = 1024

// busTombstoneTTL bounds how long a removed peer's generation is
// remembered so a replayed captured announcement cannot re-insert
// the peer after expiry or eviction. Honest re-announcements carry
// a higher generation and pass regardless; after the TTL the
// tombstone prunes and the bound lapses.
const busTombstoneTTL = 10 * time.Minute

// maxBusTombstones caps remembered generation tombstones at the
// same bound as the peer table, so replay memory cannot grow
// without bound on unauthenticated bus traffic. At cap the
// soonest-expiring tombstone drops, mirroring peer eviction.
const maxBusTombstones = maxBusPeers

// busGenerationMaxFutureSkew bounds how far ahead of this node's
// clock a generation may lie and still be plausible. Generations
// are sender wall-clock nanos at startup plus a small counter, so
// an honest generation sits near the receiver's now (within clock
// skew); anything far in the future is a poisoning attempt (for
// example MaxUint64, which would pin the victim ID forever because
// every honest announcement then looks stale).
const busGenerationMaxFutureSkew = time.Hour

// busAnnouncement is the wire shape of one presence announcement. Addr is
// the node's memberlist endpoint as text; Generation orders repeat
// announcements from one node so a delayed duplicate never moves the
// address backward. Mac is the hex HMAC-SHA256 of
// "node|addr|generation" under the bus discovery token derived
// from the cluster gossip key; empty on pre-HMAC senders.
type busAnnouncement struct {
	NodeID     string `json:"node_id"`
	Addr       string `json:"addr"`
	Generation uint64 `json:"generation"`
	Mac        string `json:"mac,omitempty"`
}

// deriveBusDiscoveryToken binds bus announcements to the cluster
// gossip key without exposing the key itself, mirroring
// deriveRegistryToken with a distinct domain string so tokens
// cannot cross protocols.
func deriveBusDiscoveryToken(gossipKey []byte) []byte {
	mac := hmac.New(sha256.New, gossipKey)
	_, err := mac.Write([]byte("concord-bus-discovery-v1"))
	if err != nil {
		return nil
	}
	return mac.Sum(nil)
}

// busAnnouncementMAC computes the raw HMAC over one announcement's
// identity fields under token. A write failure (unreachable for a
// hash) yields nil, which never verifies and signs as empty.
func busAnnouncementMAC(token []byte, id uuid.UUID, addr netip.AddrPort, generation uint64) []byte {
	mac := hmac.New(sha256.New, token)
	_, err := fmt.Fprintf(mac, "%s|%s|%d", id.String(), addr.String(), generation)
	if err != nil {
		return nil
	}
	return mac.Sum(nil)
}

// plausibleGeneration reports whether gen could be an honest
// sender generation seen by a receiver whose clock is now: nonzero
// and at most skew ahead of now. Past generations pass (ordering
// handles staleness); absurd futures like MaxUint64 fail.
func plausibleGeneration(gen uint64, now time.Time) bool {
	if gen == 0 {
		return false
	}
	limit := now.Add(busGenerationMaxFutureSkew).UnixNano()
	if limit < 0 {
		return true
	}
	return gen <= uint64(limit)
}

// clampGeneration bounds one generation to now plus the future
// skew, mirroring the MQTT discovery cache: a generation beyond
// the watermark stores as the watermark instead of being rejected,
// so a legitimately clock-skewed signed sender is not locked out
// forever while a poison value stays bounded. The second result
// reports whether clamping happened. Zero passes through unchanged
// (callers reject it before clamping).
func clampGeneration(gen uint64, now time.Time) (uint64, bool) {
	if gen == 0 {
		return gen, false
	}
	limit := now.Add(busGenerationMaxFutureSkew).UnixNano()
	if limit < 0 {
		return gen, false
	}
	if gen <= uint64(limit) {
		return gen, false
	}
	return uint64(limit), true
}

// busPeer is one remembered remote announcement with its freshness.
type busPeer struct {
	addr       netip.AddrPort
	generation uint64
	lastSeen   time.Time
}

// generationTombstone remembers the last generation of a removed
// peer until expiresAt, so a replay of a captured announcement at
// or below that generation cannot re-insert the peer.
type generationTombstone struct {
	generation uint64
	expiresAt  time.Time
}

// BusDiscovery is a peer discovery source over the dataplane bus. It
// announces this node's memberlist endpoint and collects remote
// announcements, so nodes that share a DDS domain or an MQTT broker learn
// each other's join addresses without LAN multicast or provisioned
// anchors. It implements Resolver, so discoverAndJoin treats it like the
// mDNS and anchor sources: one failing source never stops the others.
//
// The backend is owned by the BusDiscovery: OpenDDSBusDiscovery and
// OpenMQTTBusDiscovery open it and start the loops, Close stops them.
// Resolve snapshots the collected peers and performs no I/O, so a slow
// backend cannot stall a discovery round.
type BusDiscovery struct {
	backend bus.Backend
	selfID  uuid.UUID
	logger  *logs.Logger

	// AnnounceInterval overrides busAnnounceInterval between self
	// announcements. Zero means the default. Set before Go.
	AnnounceInterval time.Duration
	// EntryTTL overrides busEntryTTL for peer expiry. Zero means the
	// default. Set before Go.
	EntryTTL time.Duration

	// authKey is the bus discovery HMAC token derived from the
	// cluster gossip key (see deriveBusDiscoveryToken). Nil means
	// announcements are unsigned (tests, or no gossip key file):
	// receivers then rely on the generation plausibility cap and
	// TTL alone. Set before Go.
	authKey []byte

	mu         sync.Mutex
	selfAddr   netip.AddrPort
	peers      map[uuid.UUID]busPeer
	tombstones map[uuid.UUID]generationTombstone
	cancel     context.CancelFunc

	generation atomic.Uint64
	closed     atomic.Bool
	wg         sync.WaitGroup
}

// NewBusDiscovery builds a discovery source over an already open
// backend. Tests use it with in-memory MQTT backends; production uses
// OpenDDSBusDiscovery and OpenMQTTBusDiscovery, which open real
// backends. Call Go to start the announce and collect loops.
func NewBusDiscovery(backend bus.Backend, selfID uuid.UUID, selfAddr netip.AddrPort, logger *logs.Logger) *BusDiscovery {
	bd := &BusDiscovery{
		backend:    backend,
		selfID:     selfID,
		logger:     logger,
		selfAddr:   selfAddr,
		peers:      map[uuid.UUID]busPeer{},
		tombstones: map[uuid.UUID]generationTombstone{},
	}
	bd.generation.Store(uint64(time.Now().UnixNano()))
	bd.installAuthKey()
	return bd
}

// OpenDDSBusDiscovery opens a DDS backend scoped like the hint bus
// (localhost, plus anchor unicast when anchors exist) and starts
// discovery over it with the discovery plane's security config. A
// backend failure degrades to no DDS candidates: the caller logs
// and continues with the remaining sources, unless Secure DDS is
// configured, in which case the caller fails startup instead (see
// runtime attachBusDiscovery).
func OpenDDSBusDiscovery(ctx context.Context, logger *logs.Logger, selfID uuid.UUID, selfAddr netip.AddrPort, anchors []nodepackage.AnchorEntry, security bus.DDSSecurityConfig) (*BusDiscovery, error) {
	backend, err := OpenDDSBackend(ctx, "concord-discover-"+selfID.String(), anchors, security)
	if err != nil {
		return nil, fmt.Errorf("open dds discovery backend: %w", err)
	}
	bd := NewBusDiscovery(backend, selfID, selfAddr, logger)
	bd.Go(ctx)
	return bd, nil
}

// installAuthKey derives the bus HMAC token from the provisioned
// cluster gossip key when the key file is readable. A missing or
// unreadable key degrades to unsigned announcements (the
// generation cap and TTL still bound poisoning) instead of
// failing discovery outright: bus discovery is one source among
// several and must not take the node down with it. The failure is
// logged at Error, not Warn: a keyed fleet silently downgrading to
// unsigned announcements is a security-relevant misconfiguration
// operators must notice. Called by NewBusDiscovery so every
// construction path (production Open* and direct callers) is keyed.
func (bd *BusDiscovery) installAuthKey() {
	key, err := loadGossipKey()
	if err != nil {
		if bd.logger != nil {
			bd.logger.Error("bus discovery gossip key unavailable, announcements unsigned", logs.Error(err))
		}
		return
	}
	bd.authKey = deriveBusDiscoveryToken(key)
}

// OpenMQTTBusDiscovery opens an MQTT backend and starts discovery over
// it. An empty brokerURL selects in-memory mode, which discovers nothing
// off-process but keeps the wiring identical for tests. A backend
// failure degrades to no MQTT candidates.
func OpenMQTTBusDiscovery(ctx context.Context, logger *logs.Logger, selfID uuid.UUID, selfAddr netip.AddrPort, brokerURL string) (*BusDiscovery, error) {
	backend, err := OpenMQTTBackend(ctx, "concord-discover-"+selfID.String(), brokerURL)
	if err != nil {
		return nil, fmt.Errorf("open mqtt discovery backend: %w", err)
	}
	bd := NewBusDiscovery(backend, selfID, selfAddr, logger)
	bd.Go(ctx)
	return bd, nil
}

// Go starts the announce and collect loops. It returns immediately; the
// loops run until ctx ends or Close runs. Call it once.
func (bd *BusDiscovery) Go(ctx context.Context) {
	interval := bd.AnnounceInterval
	if interval <= 0 {
		interval = busAnnounceInterval
	}
	live, cancel := context.WithCancel(ctx)
	bd.mu.Lock()
	bd.cancel = cancel
	bd.mu.Unlock()
	bd.wg.Add(2)
	go func() {
		defer bd.wg.Done()
		bd.runAnnouncer(live, interval)
	}()
	go func() {
		defer bd.wg.Done()
		bd.runCollector(live)
	}()
}

// UpdateSelfAddr records the current memberlist endpoint for the next
// announcement. The runtime calls it every discovery round; a changed
// address propagates on the next tick without a restart.
func (bd *BusDiscovery) UpdateSelfAddr(addr netip.AddrPort) {
	bd.mu.Lock()
	defer bd.mu.Unlock()
	bd.selfAddr = addr
}

// Resolve returns the collected remote memberlist endpoints. It serves
// the snapshot: expired entries drop (leaving a generation tombstone
// so a replay cannot re-insert them), our own announcements never
// appear, and invalid addresses skip. Output is sorted so rounds and
// tests observe a stable order. It never touches the backend, so a down
// data plane resolves the last known peers instead of failing the round.
func (bd *BusDiscovery) Resolve(ctx context.Context) ([]netip.AddrPort, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("context cancellation: %w", err)
	}
	ttl := bd.EntryTTL
	if ttl <= 0 {
		ttl = busEntryTTL
	}
	now := time.Now()
	bd.mu.Lock()
	defer bd.mu.Unlock()
	var out []netip.AddrPort
	for id, p := range bd.peers {
		if id == bd.selfID {
			continue
		}
		if now.Sub(p.lastSeen) > ttl {
			delete(bd.peers, id)
			bd.rememberTombstoneLocked(id, p.generation, now)
			continue
		}
		if !dialableAnnounced(p.addr, bd.selfAddr) {
			delete(bd.peers, id)
			bd.rememberTombstoneLocked(id, p.generation, now)
			continue
		}
		out = append(out, p.addr)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].String() < out[j].String()
	})
	return out, nil
}

// Close stops the loops, waits for them to drain, and closes the
// backend. It is idempotent; the first call tears down and later calls
// return nil.
func (bd *BusDiscovery) Close() error {
	if bd.closed.Swap(true) {
		return nil
	}
	bd.mu.Lock()
	cancel := bd.cancel
	bd.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	bd.wg.Wait()
	err := bd.backend.Close()
	if err != nil {
		return fmt.Errorf("close discovery backend: %w", err)
	}
	return nil
}

// SecureGUIDPrefix returns the secure GUID prefix of the wrapped
// backend when it is a secure DDS backend.
//
// The second result is false for tolerance DDS backends, MQTT
// backends, and nil receivers. The daemon startup collision check
// compares the discovery plane's prefix against the hint plane's:
// two secure planes sharing one identity certificate derive the
// same prefix and collide on the wire.
func (bd *BusDiscovery) SecureGUIDPrefix() ([12]byte, bool) {
	if bd == nil {
		return [12]byte{}, false
	}

	prefixer, ok := bd.backend.(interface{ SecureGUIDPrefix() ([12]byte, bool) })
	if !ok {
		return [12]byte{}, false
	}

	return prefixer.SecureGUIDPrefix()
}

// runAnnouncer asserts our endpoint every interval plus once
// immediately, so a fresh source is useful before the first tick.
func (bd *BusDiscovery) runAnnouncer(ctx context.Context, interval time.Duration) {
	bd.announce(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			bd.announce(ctx)
		}
	}
}

// announce publishes one presence assertion for this node. An invalid
// self address skips the round: announcing it would only poison peers
// with an undialable candidate.
func (bd *BusDiscovery) announce(ctx context.Context) {
	bd.mu.Lock()
	addr := bd.selfAddr
	bd.mu.Unlock()
	if !addr.IsValid() {
		return
	}
	gen := bd.generation.Add(1)
	announcement := busAnnouncement{
		NodeID:     bd.selfID.String(),
		Addr:       addr.String(),
		Generation: gen,
	}
	if len(bd.authKey) > 0 {
		announcement.Mac = hex.EncodeToString(busAnnouncementMAC(bd.authKey, bd.selfID, addr, gen))
	}
	wire, err := json.Marshal(announcement) //nolint:errchkjson // fixed struct shape, encoding cannot fail
	if err != nil {
		return
	}
	pubCtx, cancel := context.WithTimeout(ctx, busPublishTimeout)
	defer cancel()
	msg := bus.OutgoingMessage{
		TopicName: DiscoveryTopic,
		TypeName:  DiscoveryType,
		Payload:   wire,
		Leg:       bus.LegData,
	}
	err = bd.backend.PublishBytes(pubCtx, msg)
	if err != nil {
		if bd.logger != nil {
			bd.logger.Debug("discovery announce failed", logs.Error(err))
		}
	}
}

// runCollector takes bus messages and records remote announcements. It
// blocks until ctx ends or Close runs. Take failures other than
// cancellation log and retry after a short backoff so a broken backend
// cannot spin or flood logs. Malformed or off topic messages skip
// quietly.
func (bd *BusDiscovery) runCollector(ctx context.Context) {
	for {
		err := ctx.Err()
		if err != nil {
			return
		}
		in, err := bd.backend.TakeBytes(ctx)
		if err != nil {
			err2 := ctx.Err()
			if err2 != nil {
				return
			}
			if bd.logger != nil {
				bd.logger.Debug("discovery take failed", logs.Error(err))
			}
			timer := time.NewTimer(busRelayBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		bd.record(in.TopicName, in.Payload)
	}
}

// evictOldestPeerLocked drops the least recently seen peer and
// tombstones its generation, so a replay of its captured
// announcement cannot re-insert it. The caller must hold bd.mu and
// only calls this at capacity for a new ID.
func (bd *BusDiscovery) evictOldestPeerLocked(now time.Time) {
	var (
		oldestID   uuid.UUID
		oldestSeen time.Time
		haveOldest bool
	)
	for peerID, peer := range bd.peers {
		if !haveOldest || peer.lastSeen.Before(oldestSeen) {
			oldestID = peerID
			oldestSeen = peer.lastSeen
			haveOldest = true
		}
	}
	if haveOldest {
		evicted := bd.peers[oldestID]
		delete(bd.peers, oldestID)
		bd.rememberTombstoneLocked(oldestID, evicted.generation, now)
	}
}

// rememberTombstoneLocked records generation for id until the
// tombstone TTL lapses. Expired tombstones prune first; at cap a
// new tombstone evicts the soonest-expiring one. The caller must
// hold bd.mu.
func (bd *BusDiscovery) rememberTombstoneLocked(id uuid.UUID, generation uint64, now time.Time) {
	if bd.tombstones == nil {
		bd.tombstones = map[uuid.UUID]generationTombstone{}
	}
	bd.pruneExpiredTombstonesLocked(now)
	_, exists := bd.tombstones[id]
	if !exists && len(bd.tombstones) >= maxBusTombstones {
		bd.evictOldestTombstoneLocked()
	}
	bd.tombstones[id] = generationTombstone{generation: generation, expiresAt: now.Add(busTombstoneTTL)}
}

// rejectedByTombstoneLocked reports whether a fresh tombstone for
// id bars generation: at or below the tombstoned generation while
// the tombstone lives. An expired tombstone prunes and bars
// nothing. The caller must hold bd.mu.
func (bd *BusDiscovery) rejectedByTombstoneLocked(id uuid.UUID, generation uint64, now time.Time) bool {
	tombstone, ok := bd.tombstones[id]
	if !ok {
		return false
	}
	if !now.Before(tombstone.expiresAt) {
		delete(bd.tombstones, id)
		return false
	}
	return generation <= tombstone.generation
}

// pruneExpiredTombstonesLocked drops every tombstone whose TTL has
// lapsed at now. The caller must hold bd.mu.
func (bd *BusDiscovery) pruneExpiredTombstonesLocked(now time.Time) {
	for id, tombstone := range bd.tombstones {
		if !now.Before(tombstone.expiresAt) {
			delete(bd.tombstones, id)
		}
	}
}

// evictOldestTombstoneLocked drops the soonest-expiring tombstone.
// The caller must hold bd.mu and only calls this at capacity for a
// new ID.
func (bd *BusDiscovery) evictOldestTombstoneLocked() {
	var (
		oldestID   uuid.UUID
		oldestExp  time.Time
		haveOldest bool
	)
	for tombID, tombstone := range bd.tombstones {
		if !haveOldest || tombstone.expiresAt.Before(oldestExp) {
			oldestID = tombID
			oldestExp = tombstone.expiresAt
			haveOldest = true
		}
	}
	if haveOldest {
		delete(bd.tombstones, oldestID)
	}
}

// record files one announcement payload. It reports nothing: anything
// off topic, malformed, self owned, stale, undialable, implausibly
// future-dated, or wrongly signed skips quietly. Only a strictly
// newer generation moves a known peer; a same-generation replay
// (signed or not) never refreshes freshness, so a captured
// announcement cannot extend a peer's TTL. After expiry or
// eviction a generation tombstone bars the same replay until it
// prunes; an honest higher generation passes. Honest announcers
// increment the generation on every announce, so no refresh is
// needed for liveness.
func (bd *BusDiscovery) record(topic string, payload []byte) {
	if topic != DiscoveryTopic {
		return
	}
	if len(payload) > maxAnnouncementBytes {
		return
	}
	wire, id, addr, ok := bd.parseAnnouncement(payload)
	if !ok {
		return
	}
	// Undialable announcements never enter the table: no link-local,
	// unspecified, multicast, overlay, zero-port, or self endpoints, so
	// a hostile bus cannot plant join targets. Loopback stays allowed
	// for a remote node ID only when this node is itself on loopback
	// (same-host deployment); see dialableAnnounced.
	bd.mu.Lock()
	selfAddr := bd.selfAddr
	bd.mu.Unlock()
	if !dialableAnnounced(addr, selfAddr) {
		return
	}
	now := time.Now()
	generation, trusted := bd.announcementTrusted(id, addr, wire.Generation, wire.Mac, now)
	if !trusted {
		return
	}
	bd.mu.Lock()
	defer bd.mu.Unlock()
	cur, known := bd.peers[id]
	if known && generation <= cur.generation {
		return
	}
	if !known {
		if bd.rejectedByTombstoneLocked(id, generation, now) {
			return
		}
		if len(bd.peers) >= maxBusPeers {
			bd.evictOldestPeerLocked(now)
		}
		delete(bd.tombstones, id)
	}
	bd.peers[id] = busPeer{addr: addr, generation: generation, lastSeen: now}
}

// parseAnnouncement decodes and shape-checks one announcement
// payload: JSON, node UUID, not self, and a parseable endpoint.
// It reports ok false for anything failing those checks.
func (bd *BusDiscovery) parseAnnouncement(payload []byte) (busAnnouncement, uuid.UUID, netip.AddrPort, bool) {
	var wire busAnnouncement
	err := json.Unmarshal(payload, &wire)
	if err != nil {
		return wire, uuid.Nil, netip.AddrPort{}, false
	}
	id, err := uuid.Parse(wire.NodeID)
	if err != nil || id == bd.selfID {
		return wire, uuid.Nil, netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddrPort(wire.Addr)
	if err != nil {
		return wire, uuid.Nil, netip.AddrPort{}, false
	}
	return wire, id, addr, true
}

// announcementTrusted applies the generation-poisoning bound and
// the MAC check, returning the generation to store. Generation 0
// never trusts. With an auth key configured the MAC verifies
// first: a valid MAC accepts even a far-future generation, clamped
// to now plus the future skew (see clampGeneration), because the
// signer holds the gossip key and a skewed honest clock must not
// lock the ID out forever. Residual, documented: an honest
// follow-up generation below the clamped watermark stays blocked
// while the clamped entry lives, and after the entry expires the
// tombstone carries the clamped value for busTombstoneTTL, so the
// honest announcement can be blocked for that bounded window. A
// backward receiver clock against a fresh tombstone behaves the
// same way and is left as-is. Without an auth key there is no MAC
// to verify, so the plausibility cap rejects far-future
// generations outright: an absurd future value (MaxUint64) must
// not pin this ID for an unauthenticated sender. Within the skew
// bound an attacker without the gossip key can still pin an ID
// until its entry expires (TTL) after they stop; signed
// announcements close that residual for key-holding fleets.
func (bd *BusDiscovery) announcementTrusted(id uuid.UUID, addr netip.AddrPort, generation uint64, mac string, now time.Time) (uint64, bool) {
	if generation == 0 {
		return 0, false
	}
	if len(bd.authKey) > 0 {
		if !bd.verifyAnnouncementMAC(id, addr, generation, mac) {
			return 0, false
		}
		clamped, _ := clampGeneration(generation, now)
		return clamped, true
	}
	if !plausibleGeneration(generation, now) {
		return 0, false
	}
	return generation, true
}

// verifyAnnouncementMAC checks a signed announcement when this
// receiver holds the bus token. Security over compat: when a token
// is configured an absent MAC drops, exactly like a bad one. Honest
// keyed senders always sign, so an unsigned announcement against a
// keyed receiver is either a pre-HMAC sender or an attacker
// downgrading. Fleet-upgrade note: upgrade senders to a signing
// build before keying receivers (or key the whole fleet in one
// release); a keyed receiver rejects pre-HMAC senders outright,
// with no compat window. With no token configured every
// announcement passes (cap still applies).
func (bd *BusDiscovery) verifyAnnouncementMAC(id uuid.UUID, addr netip.AddrPort, generation uint64, mac string) bool {
	if len(bd.authKey) == 0 {
		return true
	}
	if mac == "" {
		return false
	}
	got, err := hex.DecodeString(mac)
	if err != nil {
		return false
	}
	return hmac.Equal(got, busAnnouncementMAC(bd.authKey, id, addr, generation))
}
