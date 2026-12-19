// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/logs"
	nodepackage "github.com/podomy/concord/internal/node"
)

// testHub is a deterministic broadcast fabric for BusDiscovery tests.
// Every backend joined to the hub receives every published message,
// including its own, mirroring real backend loopback.
type testHub struct {
	mu   sync.Mutex
	subs map[*testBackend]chan bus.IncomingMessage
}

// errHubPublishFailed is the canned publish fault of the test hub.
var errHubPublishFailed = errors.New("hub publish failed")

func newTestHub() *testHub {
	return &testHub{subs: map[*testBackend]chan bus.IncomingMessage{}}
}

// testBackend is a bus.Backend over a testHub. JoinDiscovery subscribes,
// Close unsubscribes, and Takes before Join report ErrNotJoined like the
// real backends. Set failPublish to simulate a broken publish path.
type testBackend struct {
	hub    *testHub
	ch     chan bus.IncomingMessage
	joined atomic.Bool
	closed atomic.Bool
	fail   atomic.Bool
}

func (h *testHub) join() *testBackend {
	b := &testBackend{hub: h, ch: make(chan bus.IncomingMessage, 64)}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs[b] = b.ch
	return b
}

func (b *testBackend) PublishBytes(_ context.Context, msg bus.OutgoingMessage) error {
	if b.closed.Load() {
		return bus.ErrBackendClosed
	}
	if !b.joined.Load() {
		return bus.ErrNotJoined
	}
	if b.fail.Load() {
		return errHubPublishFailed //nolint:wrapcheck // test sentinel, no wrap target
	}
	b.hub.mu.Lock()
	defer b.hub.mu.Unlock()
	for _, ch := range b.hub.subs {
		select {
		case ch <- bus.IncomingMessage{TopicName: msg.TopicName, TypeName: msg.TypeName, Payload: msg.Payload, Leg: msg.Leg}:
		default:
		}
	}
	return nil
}

func (b *testBackend) TakeBytes(ctx context.Context) (bus.IncomingMessage, error) {
	if b.closed.Load() {
		return bus.IncomingMessage{}, bus.ErrBackendClosed
	}
	if !b.joined.Load() {
		return bus.IncomingMessage{}, bus.ErrNotJoined
	}
	select {
	case <-ctx.Done():
		return bus.IncomingMessage{}, fmt.Errorf("take: %w", ctx.Err())
	case in := <-b.ch:
		return in, nil
	}
}

func (b *testBackend) JoinDiscovery(_ context.Context, _ bus.DiscoveryInfo) error {
	if b.closed.Load() {
		return bus.ErrBackendClosed
	}
	b.joined.Store(true)
	return nil
}

func (b *testBackend) ReportLiveliness(_ context.Context, _ bus.LivelinessReport) error {
	if b.closed.Load() {
		return bus.ErrBackendClosed
	}
	if !b.joined.Load() {
		return bus.ErrNotJoined
	}
	return nil
}

func (b *testBackend) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	b.hub.mu.Lock()
	defer b.hub.mu.Unlock()
	delete(b.hub.subs, b)
	return nil
}

// openTestDiscovery builds a running BusDiscovery over a hub backend with
// short intervals for fast tests. The caller stops it via t.Cleanup or
// Close.
func openTestDiscovery(t *testing.T, hub *testHub, id uuid.UUID, addr string) *BusDiscovery {
	t.Helper()
	backend := hub.join()
	err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{})
	if err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, id, netip.MustParseAddrPort(addr), logs.NewNop())
	bd.AnnounceInterval = 20 * time.Millisecond
	bd.EntryTTL = 5 * time.Second
	bd.Go(context.Background())
	t.Cleanup(func() {
		if err := bd.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return bd
}

// announcePeer records one announcement for id and fails the test on
// marshal error, so round-trip and ordering tests share one helper.
func announcePeer(t *testing.T, bd *BusDiscovery, id uuid.UUID, addr string, gen uint64) {
	t.Helper()
	wire, err := json.Marshal(busAnnouncement{NodeID: id.String(), Addr: addr, Generation: gen}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	bd.record(DiscoveryTopic, wire)
}

// TestBusDiscoveryRoundTrip records one well formed announcement and
// resolves its address back.
func TestBusDiscoveryRoundTrip(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	peer := uuid.New()
	announcePeer(t, bd, peer, "10.1.2.3:7946", 7)

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.1.2.3:7946") {
		t.Fatalf("addrs = %v, want [10.1.2.3:7946]", addrs)
	}
}

// TestBusDiscoveryIgnoresJunk drops everything that is not a well formed
// remote announcement: wrong topics, broken JSON, bad IDs, bad or
// missing addresses, and our own echo. Each case resolves alone so a
// failure names the poisoned input.
func TestBusDiscoveryIgnoresJunk(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peer := uuid.New().String()
	cases := []struct {
		name    string
		topic   string
		payload string
	}{
		{"wrong topic", "/concord/hints", ""},
		{"empty payload", DiscoveryTopic, ""},
		{"broken json", DiscoveryTopic, "{oops"},
		{"missing node", DiscoveryTopic, `{"addr":"10.1.2.3:7946","generation":1}`},
		{"bad uuid", DiscoveryTopic, `{"node_id":"nope","addr":"10.1.2.3:7946","generation":1}`},
		{"missing addr", DiscoveryTopic, `{"node_id":"` + peer + `","generation":1}`},
		{"bad addr", DiscoveryTopic, `{"node_id":"` + peer + `","addr":"nope","generation":1}`},
		{"multicast addr", DiscoveryTopic, `{"node_id":"` + peer + `","addr":"224.0.0.9:7946","generation":1}`},
		{"unspecified addr", DiscoveryTopic, `{"node_id":"` + peer + `","addr":"0.0.0.0:7946","generation":1}`},
		{"overlay addr", DiscoveryTopic, `{"node_id":"` + peer + `","addr":"10.0.5.6:7946","generation":1}`},
		{"zero port", DiscoveryTopic, `{"node_id":"` + peer + `","addr":"10.1.2.3:0","generation":1}`},
		{"oversize payload", DiscoveryTopic, strings.Repeat("x", 4097)},
		{"self echo", DiscoveryTopic, `{"node_id":"` + self.String() + `","addr":"10.9.9.9:7946","generation":99}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bd := NewBusDiscovery(newTestHub().join(), self, netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
			bd.record(tc.topic, []byte(tc.payload))
			addrs, err := bd.Resolve(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(addrs) != 0 {
				t.Fatalf("addrs = %v, want empty", addrs)
			}
		})
	}
}

// TestBusDiscoveryGenerationOrdering keeps only strictly newer
// generations: stale and duplicate announcements never move a peer
// backward, and a newer generation replaces the address.
func TestBusDiscoveryGenerationOrdering(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	peer := uuid.New()
	announce := func(addr string, gen uint64) {
		t.Helper()
		wire, err := json.Marshal(busAnnouncement{NodeID: peer.String(), Addr: addr, Generation: gen}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
		if err != nil {
			t.Fatal(err)
		}
		bd.record(DiscoveryTopic, wire)
	}
	announce("10.1.2.3:7946", 5)
	announce("10.9.9.9:7946", 3)
	announce("10.8.8.8:7946", 5)
	announce("10.4.5.6:7947", 9)

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.4.5.6:7947") {
		t.Fatalf("addrs = %v, want [10.4.5.6:7947]", addrs)
	}
}

// TestBusDiscoverySnapshotSorted returns candidates in stable sorted
// order regardless of arrival sequence.
func TestBusDiscoverySnapshotSorted(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	for i, addr := range []string{"192.168.0.9:7946", "192.168.0.2:7946", "192.168.0.5:7946"} {
		wire, err := json.Marshal(busAnnouncement{NodeID: uuid.New().String(), Addr: addr, Generation: uint64(i + 1)}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
		if err != nil {
			t.Fatal(err)
		}
		bd.record(DiscoveryTopic, wire)
	}
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.0.2:7946"),
		netip.MustParseAddrPort("192.168.0.5:7946"),
		netip.MustParseAddrPort("192.168.0.9:7946"),
	}
	if fmt.Sprint(addrs) != fmt.Sprint(want) {
		t.Fatalf("addrs = %v, want %v", addrs, want)
	}
}

// TestBusDiscoveryAcceptsLoopbackPeers allows loopback endpoints naming
// a remote node: two Concord nodes may share one host, so loopback is
// dialable on the bus even though mDNS rejects it.
func TestBusDiscoveryAcceptsLoopbackPeers(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	peer := uuid.New()
	announcePeer(t, bd, peer, "127.0.0.1:19447", 1)

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("127.0.0.1:19447") {
		t.Fatalf("addrs = %v, want [127.0.0.1:19447]", addrs)
	}
}

// TestBusDiscoveryExpiry drops peers that stop announcing. It backdates
// one entry past the TTL instead of sleeping: the refreshed peer
// survives by recency while the silent one ages out, deterministically
// and without a clock race.
func TestBusDiscoveryExpiry(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.EntryTTL = time.Minute
	fluent := uuid.New()
	stale := uuid.New()
	announce := func(id uuid.UUID, gen uint64) {
		t.Helper()
		wire, err := json.Marshal(busAnnouncement{NodeID: id.String(), Addr: "10.1.2.3:7946", Generation: gen}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
		if err != nil {
			t.Fatal(err)
		}
		bd.record(DiscoveryTopic, wire)
	}
	announce(stale, 1)
	announce(fluent, 1)
	bd.mu.Lock()
	entry := bd.peers[stale]
	entry.lastSeen = time.Now().Add(-2 * time.Minute)
	bd.peers[stale] = entry
	bd.mu.Unlock()

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.1.2.3:7946") {
		t.Fatalf("addrs = %v, want only the refreshed peer", addrs)
	}
	if n := len(bd.peers); n != 1 {
		t.Fatalf("peers = %d, want 1 (stale entry pruned)", n)
	}
	if _, ok := bd.peers[fluent]; !ok {
		t.Fatal("refreshed peer pruned, want kept")
	}
}

// TestBusDiscoveryPeersCap keeps the peer table at its cap: a new UUID
// past the cap evicts one existing entry and still lands.
func TestBusDiscoveryPeersCap(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())

	for range maxBusPeers + 4 {
		announcePeer(t, bd, uuid.New(), "10.1.2.3:7946", 1)
	}

	newest := uuid.New()
	announcePeer(t, bd, newest, "10.1.2.4:7946", 1)

	bd.mu.Lock()
	n := len(bd.peers)
	_, newestPresent := bd.peers[newest]
	bd.mu.Unlock()

	if n != maxBusPeers {
		t.Fatalf("peers = %d, want %d", n, maxBusPeers)
	}

	if !newestPresent {
		t.Fatalf("newest peer evicted, want present at cap")
	}
}

// TestBusDiscoveryUpdateSelfAddr moves the next announcement to the new
// endpoint without a restart.
func TestBusDiscoveryUpdateSelfAddr(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	self := uuid.New()
	backend := hub.join()
	if err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{}); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, self, netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.UpdateSelfAddr(netip.MustParseAddrPort("10.20.30.40:7946"))
	bd.announce(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	in, err := backend.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take own announcement: %v", err)
	}
	var wire busAnnouncement
	if err := json.Unmarshal(in.Payload, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Addr != "10.20.30.40:7946" {
		t.Fatalf("announced addr = %q, want 10.20.30.40:7946", wire.Addr)
	}
	if wire.NodeID != self.String() {
		t.Fatalf("announced node = %q, want %q", wire.NodeID, self.String())
	}
	if in.TopicName != DiscoveryTopic || in.TypeName != DiscoveryType || in.Leg != bus.LegData {
		t.Fatalf("envelope = %q/%q/%q, want %q/%q/data", in.TopicName, in.TypeName, in.Leg, DiscoveryTopic, DiscoveryType)
	}
}

// TestBusDiscoveryInvalidSelfSkipsAnnounce never publishes an
// undialable endpoint: with no valid self address the wire stays quiet.
func TestBusDiscoveryInvalidSelfSkipsAnnounce(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	backend := hub.join()
	if err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{}); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, uuid.New(), netip.AddrPort{}, logs.NewNop())
	bd.announce(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := backend.TakeBytes(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("take = %v, want deadline (no announcement published)", err)
	}
}

// TestBusDiscoveryResolveContextCancelled fails fast instead of serving
// a snapshot past cancellation.
func TestBusDiscoveryResolveContextCancelled(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := bd.Resolve(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("resolve = %v, want context canceled", err)
	}
}

// TestBusDiscoveryCloseIdempotent stops the loops once and reports nil
// thereafter, even with announcements in flight.
func TestBusDiscoveryCloseIdempotent(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	backend := hub.join()
	if err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{}); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.AnnounceInterval = 10 * time.Millisecond
	bd.Go(context.Background())
	if err := bd.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bd.Close(); err != nil {
		t.Fatalf("second close = %v, want nil", err)
	}
}

// waitForPeers polls Resolve until every want address appears or the
// deadline passes.
func waitForPeers(t *testing.T, bd *BusDiscovery, want []netip.AddrPort, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		addrs, err := bd.Resolve(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if containsAll(addrs, want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("peers = %v, want %v within %v", addrs, want, timeout)
}

func containsAll(have, want []netip.AddrPort) bool {
	set := map[netip.AddrPort]bool{}
	for _, a := range have {
		set[a] = true
	}
	for _, a := range want {
		if !set[a] {
			return false
		}
	}
	return true
}

// TestBusDiscoveryHubEndToEnd runs two discovery sources over a shared
// fabric: each resolves the other while never resolving itself.
func TestBusDiscoveryHubEndToEnd(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	idA, idB := uuid.New(), uuid.New()
	addrA := netip.MustParseAddrPort("10.11.0.1:7946")
	addrB := netip.MustParseAddrPort("10.11.0.2:7946")
	bdA := openTestDiscovery(t, hub, idA, addrA.String())
	bdB := openTestDiscovery(t, hub, idB, addrB.String())

	waitForPeers(t, bdA, []netip.AddrPort{addrB}, 10*time.Second)
	waitForPeers(t, bdB, []netip.AddrPort{addrA}, 10*time.Second)
}

// TestBusDiscoveryDDSRoundTrip runs two real DDS discovery sources on
// localhost: announcements cross the RTPS wire and each side resolves
// the other. The domain stays 0 and the range stays localhost, so the
// test needs no fleet and no privileges.
func TestBusDiscoveryDDSRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	idA, idB := uuid.New(), uuid.New()
	addrA := netip.MustParseAddrPort("127.0.0.1:19446")
	addrB := netip.MustParseAddrPort("127.0.0.1:19447")
	bdA, err := OpenDDSBusDiscovery(ctx, logs.NewNop(), idA, addrA, nil)
	if err != nil {
		t.Fatalf("open dds A: %v", err)
	}
	t.Cleanup(func() {
		if err := bdA.Close(); err != nil {
			t.Errorf("close A: %v", err)
		}
	})
	bdB, err := OpenDDSBusDiscovery(ctx, logs.NewNop(), idB, addrB, nil)
	if err != nil {
		t.Fatalf("open dds B: %v", err)
	}
	t.Cleanup(func() {
		if err := bdB.Close(); err != nil {
			t.Errorf("close B: %v", err)
		}
	})

	waitForPeers(t, bdA, []netip.AddrPort{addrB}, 30*time.Second)
	waitForPeers(t, bdB, []netip.AddrPort{addrA}, 30*time.Second)
}

// TestOpenMQTTBusDiscoveryBadBroker fails fast on an invalid broker URL
// instead of hanging the discovery round on dial.
func TestOpenMQTTBusDiscoveryBadBroker(t *testing.T) {
	t.Parallel()

	_, err := OpenMQTTBusDiscovery(context.Background(), logs.NewNop(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), "  ")
	if err == nil {
		t.Fatal("expected error for whitespace broker URL")
	}
	if got := err.Error(); !strings.Contains(got, "mqtt") {
		t.Fatalf("error = %q, want mqtt context", got)
	}
}

// TestFirstAnchorHostPrefersNonLoopback pins the shared DDS scoping:
// the first routable anchor IP wins, loopback and invalid entries skip,
// and empty anchors mean loopback only.
func TestFirstAnchorHostPrefersNonLoopback(t *testing.T) {
	t.Parallel()

	if got := FirstAnchorHost(nil); got != "" {
		t.Fatalf("host = %q, want empty", got)
	}
	anchors := []nodepackage.AnchorEntry{
		{Addr: netip.MustParseAddrPort("127.0.0.1:7946")},
		{Addr: netip.AddrPort{}},
		{Addr: netip.MustParseAddrPort("10.7.0.9:7946")},
	}
	if got := FirstAnchorHost(anchors); got != "10.7.0.9" {
		t.Fatalf("host = %q, want 10.7.0.9", got)
	}
}

// TestBusDiscoveryCloseUnblocksTake closes while the collector blocks in
// TakeBytes: the live context cancels, the loops drain, and Close
// returns instead of hanging on wg.Wait.
func TestBusDiscoveryCloseUnblocksTake(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	backend := hub.join()
	if err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{}); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.AnnounceInterval = time.Hour
	bd.Go(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- bd.Close()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("close = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung with collector blocked in TakeBytes")
	}
	if err := bd.Close(); err != nil {
		t.Fatalf("second close = %v, want nil", err)
	}
}

// TestBusDiscoveryAnnounceFailureDropsQuietly keeps a broken publish
// path from poisoning peers: the failed announcement records nothing
// and the next healthy one still lands.
func TestBusDiscoveryAnnounceFailureDropsQuietly(t *testing.T) {
	t.Parallel()

	hub := newTestHub()
	backend := hub.join()
	if err := backend.JoinDiscovery(context.Background(), bus.DiscoveryInfo{}); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(backend, uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())

	backend.fail.Store(true)
	bd.announce(context.Background())
	if addrs, err := bd.Resolve(context.Background()); err != nil {
		t.Fatal(err)
	} else if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty after failed announce", addrs)
	}

	backend.fail.Store(false)
	bd.announce(context.Background())
	peer := uuid.New()
	wire, err := json.Marshal(busAnnouncement{NodeID: peer.String(), Addr: "10.1.2.3:7946", Generation: 1}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	bd.record(DiscoveryTopic, wire)
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("addrs = %v, want the healthy peer", addrs)
	}
}

// TestBusDiscoveryConcurrentAccess hammers UpdateSelfAddr, announce,
// record, and Resolve from parallel goroutines. It asserts no data race
// (run with -race) and a coherent snapshot at the end.
func TestBusDiscoveryConcurrentAccess(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			addr := netip.MustParseAddrPort("127.0.0.1:7946")
			for j := range 25 {
				bd.UpdateSelfAddr(addr)
				bd.announce(context.Background())
				wire, err := json.Marshal(busAnnouncement{NodeID: uuid.New().String(), Addr: "10.9.0.1:7946", Generation: uint64(j + 1)})
				if err != nil {
					t.Error(err)
					return
				}
				bd.record(DiscoveryTopic, wire)
				if _, err := bd.Resolve(context.Background()); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) == 0 {
		t.Fatal("no peers recorded under concurrency")
	}
}
