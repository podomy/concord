// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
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

// announcementWireForTest marshals one announcement, signing it
// with bd's auth key when bd holds one (NewBusDiscovery installs
// the test gossip key, so unsigned fixtures would now drop).
func announcementWireForTest(t *testing.T, bd *BusDiscovery, id uuid.UUID, addr string, gen uint64) []byte {
	t.Helper()
	ann := busAnnouncement{NodeID: id.String(), Addr: addr, Generation: gen}
	if len(bd.authKey) > 0 {
		parsed := netip.MustParseAddrPort(addr)
		ann.Mac = hex.EncodeToString(busAnnouncementMAC(bd.authKey, id, parsed, gen))
	}
	wire, err := json.Marshal(ann) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// announcePeer records one announcement for id and fails the test on
// marshal error, so round-trip and ordering tests share one helper.
func announcePeer(t *testing.T, bd *BusDiscovery, id uuid.UUID, addr string, gen uint64) {
	t.Helper()
	bd.record(DiscoveryTopic, announcementWireForTest(t, bd, id, addr, gen))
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
		bd.record(DiscoveryTopic, announcementWireForTest(t, bd, peer, addr, gen))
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
		bd.record(DiscoveryTopic, announcementWireForTest(t, bd, uuid.New(), addr, uint64(i+1)))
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
		bd.record(DiscoveryTopic, announcementWireForTest(t, bd, id, "10.1.2.3:7946", gen))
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
	bdA, err := OpenDDSBusDiscovery(ctx, logs.NewNop(), idA, addrA, nil, bus.DDSSecurityConfig{})
	if err != nil {
		t.Fatalf("open dds A: %v", err)
	}
	t.Cleanup(func() {
		if err := bdA.Close(); err != nil {
			t.Errorf("close A: %v", err)
		}
	})
	bdB, err := OpenDDSBusDiscovery(ctx, logs.NewNop(), idB, addrB, nil, bus.DDSSecurityConfig{})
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

// TestAnchorHostsCollectsAllRoutable pins the multi-anchor seeding:
// every valid non-loopback anchor host in config order, loopback,
// invalid, and duplicate entries skipped.
func TestAnchorHostsCollectsAllRoutable(t *testing.T) {
	t.Parallel()

	if got := AnchorHosts(nil); len(got) != 0 {
		t.Fatalf("hosts = %v, want empty", got)
	}
	anchors := []nodepackage.AnchorEntry{
		{Addr: netip.MustParseAddrPort("10.7.0.9:7946")},
		{Addr: netip.MustParseAddrPort("127.0.0.1:7946")},
		{Addr: netip.AddrPort{}},
		{Addr: netip.MustParseAddrPort("10.7.0.10:7946")},
		{Addr: netip.MustParseAddrPort("10.7.0.9:7947")},
	}
	got := AnchorHosts(anchors)
	want := []string{"10.7.0.9", "10.7.0.10"}
	if len(got) != len(want) {
		t.Fatalf("hosts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hosts = %v, want %v", got, want)
		}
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
	bd.record(DiscoveryTopic, announcementWireForTest(t, bd, peer, "10.1.2.3:7946", 1))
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
				bd.record(DiscoveryTopic, announcementWireForTest(t, bd, uuid.New(), "10.9.0.1:7946", uint64(j+1)))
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

// TestBusDiscoveryRejectsFutureGeneration pins the poisoning
// bound on the unkeyed path: with no auth key there is no MAC to
// verify, so a MaxUint64 (or otherwise absurdly future) generation
// never enters the table and cannot pin a victim ID against every
// honest announcement. A plausible now-generation lands. Signed
// far-future generations on a keyed receiver clamp instead (see
// TestBusDiscoverySignedFutureGenerationClamped).
func TestBusDiscoveryRejectsFutureGeneration(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.authKey = nil
	peer := uuid.New()
	announcePeer(t, bd, peer, "10.1.2.3:7946", math.MaxUint64)
	farFuture := uint64(time.Now().Add(2 * time.Hour).UnixNano())
	announcePeer(t, bd, peer, "10.1.2.3:7946", farFuture)
	announcePeer(t, bd, peer, "10.1.2.3:7946", 0)

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty (future/zero generations rejected)", addrs)
	}
	bd.mu.Lock()
	n := len(bd.peers)
	bd.mu.Unlock()
	if n != 0 {
		t.Fatalf("peers = %d, want 0 (poisoned generations not pinned)", n)
	}

	// The honest announcement still lands afterwards (not pinned).
	announcePeer(t, bd, peer, "10.4.5.6:7947", uint64(time.Now().UnixNano()))
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.4.5.6:7947") {
		t.Fatalf("addrs = %v, want the honest peer", addrs)
	}
}

// TestBusDiscoverySignedFutureGenerationClamped: on a keyed
// receiver a validly signed far-future generation (now+24h, and
// MaxUint64) is accepted but stored clamped to now plus the skew,
// so it cannot pin the ID forever. An unsigned far-future
// announcement against the keyed receiver still drops, and an
// honest now-generation stays blocked behind the clamped
// watermark until the entry and its tombstone expire (documented
// residual in announcementTrusted).
func TestBusDiscoverySignedFutureGenerationClamped(t *testing.T) {
	t.Parallel()

	token := deriveBusDiscoveryToken([]byte("0123456789abcdef0123456789abcdef"))
	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.authKey = token

	// Signed now+24h: accepted, stored clamped to about now+1h.
	skewed := uuid.New()
	skewedAddr := netip.MustParseAddrPort("10.1.2.3:7946")
	before := time.Now()
	futureGen := uint64(before.Add(24 * time.Hour).UnixNano())
	mac := hex.EncodeToString(busAnnouncementMAC(token, skewed, skewedAddr, futureGen))
	wire, err := json.Marshal(busAnnouncement{NodeID: skewed.String(), Addr: skewedAddr.String(), Generation: futureGen, Mac: mac}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	bd.record(DiscoveryTopic, wire)
	after := time.Now()
	bd.mu.Lock()
	stored, present := bd.peers[skewed]
	bd.mu.Unlock()
	if !present {
		t.Fatal("signed future announcement dropped, want accepted clamped")
	}
	lo := uint64(before.Add(busGenerationMaxFutureSkew).UnixNano())
	hi := uint64(after.Add(busGenerationMaxFutureSkew).UnixNano())
	if stored.generation < lo || stored.generation > hi {
		t.Fatalf("stored generation = %d, want clamped to [%d, %d]", stored.generation, lo, hi)
	}
	if stored.generation == futureGen {
		t.Fatal("stored generation kept the far-future value, want clamped")
	}

	// Signed MaxUint64 on a second peer: clamped, not pinned forever.
	poisoned := uuid.New()
	before = time.Now()
	announcePeer(t, bd, poisoned, "10.4.5.6:7947", math.MaxUint64)
	after = time.Now()
	bd.mu.Lock()
	stored, present = bd.peers[poisoned]
	bd.mu.Unlock()
	if !present {
		t.Fatal("signed MaxUint64 announcement dropped, want accepted clamped")
	}
	lo = uint64(before.Add(busGenerationMaxFutureSkew).UnixNano())
	hi = uint64(after.Add(busGenerationMaxFutureSkew).UnixNano())
	if stored.generation < lo || stored.generation > hi {
		t.Fatalf("MaxUint64 stored generation = %d, want clamped to [%d, %d]", stored.generation, lo, hi)
	}

	// Unsigned far-future against the keyed receiver: dropped.
	unsigned := uuid.New()
	unsignedGen := uint64(time.Now().Add(24 * time.Hour).UnixNano())
	unsignedWire, err := json.Marshal(busAnnouncement{NodeID: unsigned.String(), Addr: "10.9.9.9:7946", Generation: unsignedGen}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	bd.record(DiscoveryTopic, unsignedWire)
	bd.mu.Lock()
	_, present = bd.peers[unsigned]
	bd.mu.Unlock()
	if present {
		t.Fatal("unsigned future announcement accepted by keyed receiver")
	}

	// Documented residual: an honest now-generation signed for the
	// MaxUint64-clamped peer is at or below the watermark, so the
	// stored address does not move yet.
	announcePeer(t, bd, poisoned, "10.8.8.8:7946", uint64(time.Now().UnixNano()))
	bd.mu.Lock()
	stored = bd.peers[poisoned]
	bd.mu.Unlock()
	if stored.addr != netip.MustParseAddrPort("10.4.5.6:7947") {
		t.Fatalf("addr = %v, want clamped peer address (honest gen blocked by watermark)", stored.addr)
	}
}

// TestBusDiscoverySameGenerationDoesNotRefresh: a same-generation
// repeat never refreshes freshness or moves the entry, whether the
// address matches or not. Honest announcers increment generation
// every announce; a replay must not extend TTL.
func TestBusDiscoverySameGenerationDoesNotRefresh(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.EntryTTL = time.Minute
	peer := uuid.New()
	announcePeer(t, bd, peer, "10.1.2.3:7946", 5)

	bd.mu.Lock()
	entry := bd.peers[peer]
	entry.lastSeen = time.Now().Add(-50 * time.Second)
	bd.peers[peer] = entry
	bd.mu.Unlock()

	announcePeer(t, bd, peer, "10.9.9.9:7946", 5)
	announcePeer(t, bd, peer, "10.1.2.3:7946", 5)
	bd.mu.Lock()
	entry = bd.peers[peer]
	bd.mu.Unlock()
	if entry.addr != netip.MustParseAddrPort("10.1.2.3:7946") {
		t.Fatalf("addr moved on same-gen announcement: %v", entry.addr)
	}
	if time.Since(entry.lastSeen) < 40*time.Second {
		t.Fatal("lastSeen refreshed by same-gen replay")
	}
}

// TestBusDiscoveryLoopbackRequiresLoopbackSelf: on a non-loopback
// deployment a loopback announcement for a remote ID is rejected;
// same-host (loopback self) deployments still accept it (covered
// by TestBusDiscoveryAcceptsLoopbackPeers).
func TestBusDiscoveryLoopbackRequiresLoopbackSelf(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("192.0.2.1:7946"), logs.NewNop())
	peer := uuid.New()
	announcePeer(t, bd, peer, "127.0.0.1:19447", uint64(time.Now().UnixNano()))

	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty (loopback announcement on LAN self)", addrs)
	}
}

// TestBusDiscoveryMACVerification: with a bus token configured, a
// correctly signed announcement lands, and a tampered, malformed,
// or absent MAC drops (security over compat: honest keyed senders
// always sign).
func TestBusDiscoveryMACVerification(t *testing.T) {
	t.Parallel()

	token := deriveBusDiscoveryToken([]byte("0123456789abcdef0123456789abcdef"))
	peer := uuid.New()
	addr := netip.MustParseAddrPort("10.1.2.3:7946")
	gen := uint64(time.Now().UnixNano())
	validMAC := hex.EncodeToString(busAnnouncementMAC(token, peer, addr, gen))
	// MAC over a different address: well-formed hex, wrong MAC.
	tamperedMAC := hex.EncodeToString(busAnnouncementMAC(token, peer, netip.MustParseAddrPort("10.9.9.9:7946"), gen))

	cases := []struct {
		name    string
		mac     string
		wantHit bool
	}{
		{"valid mac", validMAC, true},
		{"tampered mac", tamperedMAC, false},
		{"garbage hex mac", "not-hex!", false},
		{"unsigned with key present", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
			bd.authKey = token
			wire, err := json.Marshal(busAnnouncement{NodeID: peer.String(), Addr: addr.String(), Generation: gen, Mac: tc.mac})
			if err != nil {
				t.Fatal(err)
			}
			bd.record(DiscoveryTopic, wire)
			addrs, err := bd.Resolve(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantHit && len(addrs) != 1 {
				t.Fatalf("addrs = %v, want the signed peer", addrs)
			}
			if !tc.wantHit && len(addrs) != 0 {
				t.Fatalf("addrs = %v, want empty (bad MAC dropped)", addrs)
			}
		})
	}
}

// TestBusDiscoverySameGenerationReplayDoesNotExtendTTL: replaying a
// captured announcement at the same generation must not refresh the
// peer's freshness, signed or not. Honest announcers increment the
// generation each announce; a replay that extended TTL would let one
// captured packet pin a peer forever.
func TestBusDiscoverySameGenerationReplayDoesNotExtendTTL(t *testing.T) {
	t.Parallel()

	token := deriveBusDiscoveryToken([]byte("0123456789abcdef0123456789abcdef"))
	peer := uuid.New()
	addr := netip.MustParseAddrPort("10.1.2.3:7946")
	gen := uint64(time.Now().UnixNano())
	mac := hex.EncodeToString(busAnnouncementMAC(token, peer, addr, gen))

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.authKey = token
	bd.EntryTTL = 5 * time.Second
	wire, err := json.Marshal(busAnnouncement{NodeID: peer.String(), Addr: addr.String(), Generation: gen, Mac: mac}) //nolint:errchkjson // fixed wire shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	bd.record(DiscoveryTopic, wire)
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("signed announce = %v, want the peer", addrs)
	}

	// Backdate the entry past TTL, then replay the identical signed
	// announcement. Resolve must drop the peer: the replay did not
	// extend freshness.
	bd.mu.Lock()
	cur := bd.peers[peer]
	cur.lastSeen = time.Now().Add(-10 * time.Second)
	bd.peers[peer] = cur
	bd.mu.Unlock()
	bd.record(DiscoveryTopic, wire)
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("after same-gen replay addrs = %v, want empty (replay extended TTL)", addrs)
	}
}

// TestNewBusDiscoveryInstallsAuthKey: construction directly through
// NewBusDiscovery (not only the Open* wrappers) derives the bus
// token from the provisioned gossip key file.
func TestNewBusDiscoveryInstallsAuthKey(t *testing.T) {
	// Not parallel: t.Setenv mutates process-global config lookup.
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	keyDir := dir + "/concord/memberservice"
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(keyDir+"/secret.key", key, 0o600); err != nil {
		t.Fatal(err)
	}
	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	want := deriveBusDiscoveryToken(key)
	if len(bd.authKey) == 0 {
		t.Fatal("NewBusDiscovery left authKey empty with a readable gossip key")
	}
	if hex.EncodeToString(bd.authKey) != hex.EncodeToString(want) {
		t.Fatal("NewBusDiscovery authKey does not match the gossip-key-derived token")
	}
}

// TestBusDiscoveryTombstoneRejectsReplayAfterExpiry: a captured
// announcement replayed after its peer expired must not re-insert
// the peer (the tombstone bars generations at or below the expired
// one), while an honest higher-generation announcement lands. Uses
// the existing seams: EntryTTL plus directly backdated lastSeen.
func TestBusDiscoveryTombstoneRejectsReplayAfterExpiry(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.EntryTTL = time.Minute
	peer := uuid.New()
	captured := announcementWireForTest(t, bd, peer, "10.1.2.3:7946", 5)
	bd.record(DiscoveryTopic, captured)
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("addrs = %v, want the announced peer", addrs)
	}

	bd.mu.Lock()
	entry := bd.peers[peer]
	entry.lastSeen = time.Now().Add(-2 * time.Minute)
	bd.peers[peer] = entry
	bd.mu.Unlock()

	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty after expiry", addrs)
	}
	bd.mu.Lock()
	tombstone, tombstoned := bd.tombstones[peer]
	bd.mu.Unlock()
	if !tombstoned || tombstone.generation != 5 {
		t.Fatalf("tombstone = %+v present=%v, want generation 5", tombstone, tombstoned)
	}

	// Replay the identical captured announcement: rejected.
	bd.record(DiscoveryTopic, captured)
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty (replay after expiry re-inserted)", addrs)
	}

	// Honest re-announce at a higher generation is accepted.
	announcePeer(t, bd, peer, "10.4.5.6:7947", 6)
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.4.5.6:7947") {
		t.Fatalf("addrs = %v, want the honest higher-generation peer", addrs)
	}
}

// TestBusDiscoveryTombstonePrunesAfterTTL: once a tombstone's TTL
// lapses it prunes on access and no longer bars the old generation.
func TestBusDiscoveryTombstonePrunesAfterTTL(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	bd.EntryTTL = time.Minute
	peer := uuid.New()
	captured := announcementWireForTest(t, bd, peer, "10.1.2.3:7946", 5)
	bd.record(DiscoveryTopic, captured)

	bd.mu.Lock()
	entry := bd.peers[peer]
	entry.lastSeen = time.Now().Add(-2 * time.Minute)
	bd.peers[peer] = entry
	bd.mu.Unlock()
	addrs, err := bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty after expiry", addrs)
	}

	bd.record(DiscoveryTopic, captured)
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Fatalf("addrs = %v, want empty while tombstone fresh", addrs)
	}

	bd.mu.Lock()
	tombstone := bd.tombstones[peer]
	tombstone.expiresAt = time.Now().Add(-time.Second)
	bd.tombstones[peer] = tombstone
	bd.mu.Unlock()

	bd.record(DiscoveryTopic, captured)
	addrs, err = bd.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("10.1.2.3:7946") {
		t.Fatalf("addrs = %v, want peer accepted after tombstone pruned", addrs)
	}
}

// TestBusDiscoveryTombstoneRejectsReplayAfterEviction: cap
// eviction tombstones the victim, so replaying its captured
// announcement cannot re-insert it (nor evict anyone else), while
// an honest higher generation lands.
func TestBusDiscoveryTombstoneRejectsReplayAfterEviction(t *testing.T) {
	t.Parallel()

	bd := NewBusDiscovery(newTestHub().join(), uuid.New(), netip.MustParseAddrPort("127.0.0.1:7946"), logs.NewNop())
	victim := uuid.New()
	captured := announcementWireForTest(t, bd, victim, "10.1.2.3:7946", 5)
	bd.record(DiscoveryTopic, captured)
	for range maxBusPeers - 1 {
		announcePeer(t, bd, uuid.New(), "10.2.0.1:7946", 1)
	}

	// Make the victim deterministically the oldest entry, then a
	// newcomer at cap evicts it.
	bd.mu.Lock()
	entry := bd.peers[victim]
	entry.lastSeen = time.Now().Add(-time.Hour)
	bd.peers[victim] = entry
	bd.mu.Unlock()
	newcomer := uuid.New()
	announcePeer(t, bd, newcomer, "10.9.9.9:7946", 1)

	bd.mu.Lock()
	_, victimPresent := bd.peers[victim]
	_, newcomerPresent := bd.peers[newcomer]
	nPeers := len(bd.peers)
	tombstone, tombstoned := bd.tombstones[victim]
	bd.mu.Unlock()
	if victimPresent || !newcomerPresent {
		t.Fatalf("after eviction victim present=%v newcomer present=%v, want evicted/inserted", victimPresent, newcomerPresent)
	}
	if nPeers != maxBusPeers {
		t.Fatalf("peers = %d, want %d", nPeers, maxBusPeers)
	}
	if !tombstoned || tombstone.generation != 5 {
		t.Fatalf("tombstone = %+v present=%v, want generation 5", tombstone, tombstoned)
	}

	bd.record(DiscoveryTopic, captured)
	bd.mu.Lock()
	_, victimPresent = bd.peers[victim]
	_, newcomerPresent = bd.peers[newcomer]
	nPeers = len(bd.peers)
	bd.mu.Unlock()
	if victimPresent {
		t.Fatal("replay after eviction re-inserted the victim")
	}
	if !newcomerPresent || nPeers != maxBusPeers {
		t.Fatalf("replay disturbed table: newcomer present=%v peers=%d, want present/%d", newcomerPresent, nPeers, maxBusPeers)
	}

	announcePeer(t, bd, victim, "10.4.5.6:7947", 6)
	bd.mu.Lock()
	_, victimPresent = bd.peers[victim]
	bd.mu.Unlock()
	if !victimPresent {
		t.Fatal("honest higher-generation announcement rejected after eviction")
	}
}
