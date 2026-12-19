// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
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

// busAnnouncement is the wire shape of one presence announcement. Addr is
// the node's memberlist endpoint as text; Generation orders repeat
// announcements from one node so a delayed duplicate never moves the
// address backward.
type busAnnouncement struct {
	NodeID     string `json:"node_id"`
	Addr       string `json:"addr"`
	Generation uint64 `json:"generation"`
}

// busPeer is one remembered remote announcement with its freshness.
type busPeer struct {
	addr       netip.AddrPort
	generation uint64
	lastSeen   time.Time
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

	mu       sync.Mutex
	selfAddr netip.AddrPort
	peers    map[uuid.UUID]busPeer
	cancel   context.CancelFunc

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
		backend:  backend,
		selfID:   selfID,
		logger:   logger,
		selfAddr: selfAddr,
		peers:    map[uuid.UUID]busPeer{},
	}
	bd.generation.Store(uint64(time.Now().UnixNano()))
	return bd
}

// OpenDDSBusDiscovery opens a DDS backend scoped like the hint bus
// (localhost, plus anchor unicast when anchors exist) and starts
// discovery over it. A backend failure degrades to no DDS candidates:
// the caller logs and continues with the remaining sources.
func OpenDDSBusDiscovery(ctx context.Context, logger *logs.Logger, selfID uuid.UUID, selfAddr netip.AddrPort, anchors []nodepackage.AnchorEntry) (*BusDiscovery, error) {
	backend, err := OpenDDSBackend(ctx, "concord-discover-"+selfID.String(), anchors)
	if err != nil {
		return nil, fmt.Errorf("open dds discovery backend: %w", err)
	}
	bd := NewBusDiscovery(backend, selfID, selfAddr, logger)
	bd.Go(ctx)
	return bd, nil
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
// the snapshot: expired entries drop, our own announcements never
// appear, and invalid addresses skip. Output is sorted so rounds and
// tests observe a stable order. It never touches the backend, so a down
// data plane resolves the last known peers instead of failing the round.
func (bd *BusDiscovery) Resolve(ctx context.Context) ([]netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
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
			continue
		}
		if !dialableAnnounced(p.addr, bd.selfAddr) {
			delete(bd.peers, id)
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
	wire, err := json.Marshal(busAnnouncement{ //nolint:errchkjson // fixed struct shape, encoding cannot fail
		NodeID:     bd.selfID.String(),
		Addr:       addr.String(),
		Generation: gen,
	})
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

// evictOldestPeerLocked drops the least recently seen peer. The
// caller must hold bd.mu and only calls this at capacity for a new ID.
func (bd *BusDiscovery) evictOldestPeerLocked() {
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
		delete(bd.peers, oldestID)
	}
}

// record files one announcement payload. It reports nothing: anything
// off topic, malformed, self owned, stale, or undialable skips quietly,
// and only a strictly newer generation moves a known peer.
func (bd *BusDiscovery) record(topic string, payload []byte) {
	if topic != DiscoveryTopic {
		return
	}
	if len(payload) > maxAnnouncementBytes {
		return
	}
	var wire busAnnouncement
	err := json.Unmarshal(payload, &wire)
	if err != nil {
		return
	}
	id, err := uuid.Parse(wire.NodeID)
	if err != nil {
		return
	}
	if id == bd.selfID {
		return
	}
	addr, err := netip.ParseAddrPort(wire.Addr)
	if err != nil {
		return
	}
	// Undialable announcements never enter the table: no link-local,
	// unspecified, multicast, overlay, zero-port, or self endpoints, so
	// a hostile bus cannot plant join targets. Loopback stays allowed
	// for a remote node ID so two nodes may share one host.
	bd.mu.Lock()
	selfAddr := bd.selfAddr
	bd.mu.Unlock()
	if !dialableAnnounced(addr, selfAddr) {
		return
	}
	bd.mu.Lock()
	defer bd.mu.Unlock()
	if cur, ok := bd.peers[id]; ok && wire.Generation <= cur.generation {
		return
	}
	if _, ok := bd.peers[id]; !ok && len(bd.peers) >= maxBusPeers {
		bd.evictOldestPeerLocked()
	}
	bd.peers[id] = busPeer{addr: addr, generation: wire.Generation, lastSeen: time.Now()}
}
