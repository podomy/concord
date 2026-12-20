// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// TestNormalizePeerHostCases pins host validation for unicast fanout.
func TestNormalizePeerHostCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty", raw: "", want: ""},
		{name: "spaces", raw: "   ", want: ""},
		{name: "loopback", raw: "127.0.0.1", want: ""},
		{name: "loopback padded", raw: "  127.0.0.1  ", want: ""},
		{name: "localhost", raw: "localhost", want: ""},
		{name: "ipv6 loopback", raw: "::1", want: ""},
		{name: "remote", raw: "192.168.1.10", want: "192.168.1.10"},
		{name: "remote padded", raw: "  192.168.1.10  ", want: "192.168.1.10"},
		{name: "test net", raw: "192.0.2.1", want: "192.0.2.1"},
		{name: "hostname", raw: "peer.local", want: ""},
		{name: "host port", raw: "192.168.1.10:7411", want: "192.168.1.10"},
		{name: "loopback port", raw: "127.0.0.1:7411", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := normalizePeerHost(tc.raw)
			if got != tc.want {
				t.Fatalf("normalizePeerHost(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestInitialPeerHostSeeded pins that a configured remote peer seeds fanout.
func TestInitialPeerHostSeeded(t *testing.T) {
	t.Parallel()

	plain := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	if hosts := plain.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("default hosts = %v, want empty", hosts)
	}

	remote := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: "192.0.2.1"})
	hosts := remote.snapshotPeerHosts()
	if !slices.Contains(hosts, "192.0.2.1") {
		t.Fatalf("remote hosts = %v, want 192.0.2.1", hosts)
	}
}

// TestAdditionalPeerHostsSeeded pins that PeerAddresses entries seed
// the global fanout set beside the primary peer, with loopback and
// duplicates dropped. Guided per-prefix fanout excludes configured
// hosts for a prefix carrying no hint or discovery endpoint; the
// scoping test below pins the hint-prefix inclusion.
func TestAdditionalPeerHostsSeeded(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{
		DomainID:      0,
		PeerAddress:   "192.0.2.1",
		PeerAddresses: []string{"192.0.2.2", " 192.0.2.2 ", "127.0.0.1", "192.0.2.3"},
	})
	hosts := backend.snapshotPeerHosts()
	for _, want := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if !slices.Contains(hosts, want) {
			t.Fatalf("global hosts = %v, want %q included", hosts, want)
		}
	}
	if len(hosts) != 3 {
		t.Fatalf("global hosts = %v, want exactly the three configured hosts", hosts)
	}

	var zeroPrefix GUIDPrefix
	guided := backend.unicastSendHostsForPrefix(zeroPrefix)
	for _, unwanted := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if slices.Contains(guided, unwanted) {
			t.Fatalf("guided hosts = %v, want configured %q excluded for non-hint prefix", guided, unwanted)
		}
	}
	if !slices.Contains(guided, loopbackHost) {
		t.Fatalf("guided hosts = %v, want loopback retained", guided)
	}
}

// assertHostsInclude fails when any want host is missing from hosts.
func assertHostsInclude(t *testing.T, label string, hosts []string, want ...string) {
	t.Helper()
	for _, host := range want {
		if !slices.Contains(hosts, host) {
			t.Fatalf("%s hosts = %v, want %q included", label, hosts, host)
		}
	}
}

// assertHostsExclude fails when any unwanted host is present in hosts.
func assertHostsExclude(t *testing.T, label string, hosts []string, unwanted ...string) {
	t.Helper()
	for _, host := range unwanted {
		if slices.Contains(hosts, host) {
			t.Fatalf("%s hosts = %v, want %q excluded", label, hosts, host)
		}
	}
}

// countHost returns how many times host appears in hosts.
func countHost(hosts []string, host string) int {
	n := 0
	for _, h := range hosts {
		if h == host {
			n++
		}
	}
	return n
}

// declareRemotePrefix declares a writer on topic in a fresh remote
// SEDP index, upserts it into idx, and returns its GUID prefix.
func declareRemotePrefix(t *testing.T, idx *SEDPIndex, topic string, first byte) GUIDPrefix {
	t.Helper()
	var prefix SEDPGUIDPrefix
	prefix[0] = first
	remoteIdx, err := NewSEDPIndex(prefix, 0)
	if err != nil {
		t.Fatalf("remote sedp index: %v", err)
	}
	ep, err := remoteIdx.DeclareWriter(topic, "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare remote writer: %v", err)
	}
	err = idx.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert remote: %v", err)
	}
	return GUIDPrefix(ep.ID.Prefix)
}

// TestUnicastSendHostsForPrefixScopesConfiguredHosts pins the
// configured-fanout scoping: a hint or discovery prefix receives
// configured hosts (minus self, deduplicated against bound hosts),
// while a data prefix and an unknown prefix get loopback plus
// prefix-bound hosts only.
func TestUnicastSendHostsForPrefixScopesConfiguredHosts(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{
		DomainID:      0,
		PeerAddress:   "192.0.2.1",
		PeerAddresses: []string{"192.0.2.2", "192.0.2.9"},
	})
	backend.ownHost = "192.0.2.9"

	var localPrefix SEDPGUIDPrefix
	localPrefix[0] = 0xA1
	idx, err := NewSEDPIndex(localPrefix, 0)
	if err != nil {
		t.Fatalf("sedp index: %v", err)
	}
	hintEp, err := idx.DeclareWriter(ConcordHintsTopic, "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare hint writer: %v", err)
	}
	backend.sedp = idx

	hintPrefix := GUIDPrefix(hintEp.ID.Prefix)
	backend.notePeerHostForPrefix(hintPrefix, "192.0.2.2")
	backend.notePeerHostForPrefix(hintPrefix, "198.51.100.8")

	hosts := backend.unicastSendHostsForPrefix(hintPrefix)
	assertHostsInclude(t, "hint", hosts, loopbackHost, "192.0.2.1", "192.0.2.2", "198.51.100.8")
	assertHostsExclude(t, "hint", hosts, "192.0.2.9")
	if count := countHost(hosts, "192.0.2.2"); count != 1 {
		t.Fatalf("hint hosts = %v, want 192.0.2.2 exactly once", hosts)
	}

	discoveryPrefix := declareRemotePrefix(t, idx, ConcordDiscoveryTopic, 0xB1)
	backend.notePeerHostForPrefix(discoveryPrefix, "198.51.100.10")
	hosts = backend.unicastSendHostsForPrefix(discoveryPrefix)
	assertHostsInclude(t, "discovery", hosts, "192.0.2.1", "192.0.2.2", "198.51.100.10")

	dataPrefix := declareRemotePrefix(t, idx, "/bench/topic", 0xB2)
	backend.notePeerHostForPrefix(dataPrefix, "198.51.100.9")
	hosts = backend.unicastSendHostsForPrefix(dataPrefix)
	assertHostsInclude(t, "data", hosts, loopbackHost, "198.51.100.9")
	assertHostsExclude(t, "data", hosts, "192.0.2.1", "192.0.2.2")

	var unknownPrefix GUIDPrefix
	unknownPrefix[0] = 0xEE
	hosts = backend.unicastSendHostsForPrefix(unknownPrefix)
	if len(hosts) != 1 || hosts[0] != loopbackHost {
		t.Fatalf("unknown hosts = %v, want loopback only", hosts)
	}
}

// TestConfiguredPeerHostsSurviveTTLPruneAndEviction pins the
// merge of multi-anchor seeding with TTL expiry: every configured
// host (PeerAddress plus PeerAddresses) is seeded at construction
// and exempt from both TTL pruning and cap eviction, while a
// learned host past its TTL is pruned. Regression for the
// single-host legacy exemption silently expiring the additional
// anchored peers.
func TestConfiguredPeerHostsSurviveTTLPruneAndEviction(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{
		DomainID:      0,
		PeerAddress:   "192.0.2.1",
		PeerAddresses: []string{"192.0.2.2", "192.0.2.3"},
	})
	for _, host := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if !backend.isConfiguredPeerHost(host) {
			t.Fatalf("configured hosts = %v, want %q included", backend.legacyPeerHosts, host)
		}
	}

	backend.notePeerHost("198.51.100.99")
	expiredAt := backend.backendNow().Add(-peerHostTTL - time.Minute)
	backend.mu.Lock()
	backend.peerHosts["198.51.100.99"] = expiredAt
	for _, host := range backend.legacyPeerHosts {
		backend.peerHosts[host] = expiredAt
	}
	backend.mu.Unlock()

	hosts := backend.snapshotPeerHosts()
	assertHostsInclude(t, "configured", hosts, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	assertHostsExclude(t, "configured", hosts, "198.51.100.99")

	for i := 1; i <= maxPeerHosts; i++ {
		backend.notePeerHost(fmt.Sprintf("198.51.100.%d", i))
	}
	hosts = backend.snapshotPeerHosts()
	assertHostsInclude(t, "configured", hosts, "192.0.2.1", "192.0.2.2", "192.0.2.3")
}

// TestConfiguredPeerHostsTruncationCaps pins the configured-host
// cap: entries past maxPeerHosts drop (the constructor call logs
// one Warn naming the dropped count).
func TestConfiguredPeerHostsTruncationCaps(t *testing.T) {
	t.Parallel()

	cfg := PeerConfig{DomainID: 0, PeerAddress: "192.0.2.1"}
	for i := 2; i <= maxPeerHosts+10; i++ {
		cfg.PeerAddresses = append(cfg.PeerAddresses, fmt.Sprintf("192.0.2.%d", i))
	}
	hosts := configuredPeerHosts(cfg)
	if len(hosts) != maxPeerHosts {
		t.Fatalf("configured hosts = %d, want cap %d", len(hosts), maxPeerHosts)
	}
}

// TestNotePeerHostFiltersAndCaps pins loopback filtering and the host cap.
func TestNotePeerHostFiltersAndCaps(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	backend.notePeerHost("127.0.0.1")
	backend.notePeerHost("")
	backend.notePeerHost("not-a-host")
	if hosts := backend.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("filtered hosts = %v, want empty", hosts)
	}

	backend.notePeerHost("192.0.2.1")
	backend.notePeerHost("192.0.2.1")
	if hosts := backend.snapshotPeerHosts(); len(hosts) != 1 {
		t.Fatalf("dup hosts = %v, want one entry", hosts)
	}

	for i := 1; i <= maxPeerHosts+10; i++ {
		backend.notePeerHost(fmt.Sprintf("198.51.100.%d", i))
	}
	if hosts := backend.snapshotPeerHosts(); len(hosts) != maxPeerHosts {
		t.Fatalf("capped hosts = %d, want %d", len(hosts), maxPeerHosts)
	}
}

// TestAnnouncementHostsCarryAdvertiseIP pins SPDP locator host parsing.
func TestAnnouncementHostsCarryAdvertiseIP(t *testing.T) {
	t.Parallel()

	clearBackendEnv(t)

	local, err := NewLocalParticipant(0, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	data, err := MarshalAlivePacket(local.GUID(), 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	ann, err := ParseAnnouncement(data)
	if err != nil {
		t.Fatalf("parse announcement: %v", err)
	}

	if len(ann.Ports) == 0 {
		t.Fatal("announcement carries no ports")
	}

	if len(ann.Hosts) == 0 {
		t.Fatal("announcement carries no hosts")
	}

	want := rtps.AdvertiseIPv4().String()
	for _, host := range ann.Hosts {
		if host != want {
			t.Fatalf("ann host = %q, want %q", host, want)
		}
	}
}

// TestDeniedAnnouncementDoesNotAddHost pins accepted-only host
// recording: a secured-mode announcement refused at admission adds
// no fanout host, while an accepted tolerance announcement binds its
// advertised host to its own participant prefix only.
func TestDeniedAnnouncementDoesNotAddHost(t *testing.T) {
	t.Parallel()

	mkAnn := func(t *testing.T) Announcement {
		t.Helper()

		local, err := NewLocalParticipant(0, DefaultLeaseDuration)
		if err != nil {
			t.Fatalf("local: %v", err)
		}

		data, err := MarshalAlivePacket(local.GUID(), 0, 1, DefaultLeaseDuration)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}

		ann, err := ParseAnnouncement(data)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}

		ann.Hosts = []string{"192.0.2.55"}

		return ann
	}

	denied := &Backend{secSuite: enabledTestSuite(t), remotes: NewRemoteTable(nil)}
	ann := mkAnn(t)

	ports, _ := filterAnnouncementPorts(ann)
	if denied.storeAnnouncementWithTableAdvancewir10(ann, ports, time.Now()) {
		denied.noteAnnouncementHosts(ann)
	}

	if hosts := denied.snapshotPeerHostsForPrefix(ann.GUID.Prefix); len(hosts) != 0 {
		t.Fatalf("denied announcement hosts = %v, want none", hosts)
	}
	if hosts := denied.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("denied legacy hosts = %v, want none", hosts)
	}

	accepted := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	accepted.remotes = NewRemoteTable(nil)
	ann = mkAnn(t)
	ports, _ = filterAnnouncementPorts(ann)

	if !accepted.storeAnnouncementWithTableAdvancewir10(ann, ports, time.Now()) {
		t.Fatalf("tolerance announcement refused, want accepted")
	}
	accepted.noteAnnouncementHosts(ann)

	if hosts := accepted.snapshotPeerHostsForPrefix(ann.GUID.Prefix); !slices.Contains(hosts, "192.0.2.55") {
		t.Fatalf("accepted prefix hosts = %v, want 192.0.2.55", hosts)
	}

	var other GUIDPrefix
	other[0] = 0xEE
	if hosts := accepted.snapshotPeerHostsForPrefix(other); len(hosts) != 0 {
		t.Fatalf("other prefix hosts = %v, want none", hosts)
	}
}

// TestNonBearingDatagramsDoNotBindPeerHost pins that header-only,
// INFO_TS-only, PAD-only, HEARTBEAT_FRAG-only, and
// undecodable-bearing datagrams claiming a victim prefix bind no
// source host through the dispatch path.
func TestNonBearingDatagramsDoNotBindPeerHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		subs []rtps.RawSubmessage
	}{
		{name: "header only", subs: nil},
		{name: "info_ts only", subs: []rtps.RawSubmessage{{ID: rtps.SubmessageInfoTS, Flags: 0x01, Body: make([]byte, 8)}}},
		{name: "pad only", subs: []rtps.RawSubmessage{{ID: rtps.SubmessagePad, Flags: 0x01, Body: make([]byte, 4)}}},
		{name: "heartbeat_frag only", subs: []rtps.RawSubmessage{{ID: rtps.SubmessageHeartbeatFrag, Flags: 0x01, Body: make([]byte, 4)}}},
		{name: "undecodable data", subs: []rtps.RawSubmessage{{ID: rtps.SubmessageData, Flags: 0x01, Body: []byte{0x00}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})

			var prefix [12]byte
			prefix[0] = 0x9B
			prefix[1] = 0x42

			header := rtps.DefaultHeader(prefix)
			msg, err := rtps.EncodeMessage(header, tc.subs)
			if err != nil {
				t.Fatalf("encode datagram: %v", err)
			}

			spdpCh := make(chan []byte, 4)
			sedpCh := make(chan []byte, 4)
			dataCh := make(chan dataItem, 4)
			backend.handleDemuxDatagram(context.Background(), msg, "192.0.2.99", spdpCh, sedpCh, dataCh)

			var victim GUIDPrefix
			copy(victim[:], prefix[:])

			if hosts := backend.snapshotPeerHostsForPrefix(victim); len(hosts) != 0 {
				t.Fatalf("non-bearing datagram bound prefix hosts %v, want none", hosts)
			}
			if hosts := backend.snapshotPeerHosts(); slices.Contains(hosts, "192.0.2.99") {
				t.Fatalf("non-bearing datagram polluted global hosts %v", hosts)
			}
		})
	}
}

// TestBearingDatagramBindsPeerHost pins that a legit decodable DATA
// datagram through the dispatch path binds its source host to its
// own header prefix only.
func TestBearingDatagramBindsPeerHost(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})

	var prefix [12]byte
	prefix[0] = 0x9B
	prefix[1] = 0x43

	dataSub, err := rtps.Data{
		WriterID:       rtps.EntityID{0x00, 0x00, 0x02, 0x03},
		SequenceNumber: 1,
		Payload:        []byte("legit-bearing"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("bearing data sub: %v", err)
	}

	header := rtps.DefaultHeader(prefix)
	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{dataSub})
	if err != nil {
		t.Fatalf("encode bearing datagram: %v", err)
	}

	spdpCh := make(chan []byte, 4)
	sedpCh := make(chan []byte, 4)
	dataCh := make(chan dataItem, 4)
	backend.handleDemuxDatagram(context.Background(), msg, "192.0.2.100", spdpCh, sedpCh, dataCh)

	var victim GUIDPrefix
	copy(victim[:], prefix[:])

	hosts := backend.snapshotPeerHostsForPrefix(victim)
	if !slices.Contains(hosts, "192.0.2.100") {
		t.Fatalf("bearing datagram prefix hosts = %v, want 192.0.2.100 bound", hosts)
	}
	if hosts := backend.snapshotPeerHosts(); slices.Contains(hosts, "192.0.2.100") {
		t.Fatalf("bearing datagram polluted global hosts %v, want per-prefix only", hosts)
	}
}

// TestSecureAuthenticatedDatagramBindsPeerHost pins the authenticated
// alternative in peerHostBindable: a secure-enabled datagram whose
// sender authenticated for the claimed prefix binds even without a
// bearing sub, while an unauthenticated secure-mode INFO_TS datagram
// claiming an arbitrary prefix binds nothing.
func TestSecureAuthenticatedDatagramBindsPeerHost(t *testing.T) {
	t.Parallel()

	suite, prefix := r3AuthenticatedSuite(t)
	secure, _ := r3SecureBackend(t, suite, prefix)
	secure.domainID = 0

	header := rtps.DefaultHeader(prefix)
	infoTS := rtps.RawSubmessage{ID: rtps.SubmessageInfoTS, Flags: 0x01, Body: make([]byte, 8)}
	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{infoTS})
	if err != nil {
		t.Fatalf("encode secure info_ts: %v", err)
	}

	secure.handleDemuxDatagram(context.Background(), msg, "192.0.2.101", make(chan []byte, 4), make(chan []byte, 4), make(chan dataItem, 4))

	var victim GUIDPrefix
	copy(victim[:], prefix[:])

	if hosts := secure.snapshotPeerHostsForPrefix(victim); !slices.Contains(hosts, "192.0.2.101") {
		t.Fatalf("authenticated datagram prefix hosts = %v, want 192.0.2.101 bound", hosts)
	}

	unauthenticated := &Backend{secSuite: enabledTestSuite(t), domainID: 0}

	var otherPrefix [12]byte
	otherPrefix[0] = 0xAB

	otherHeader := rtps.DefaultHeader(otherPrefix)
	otherMsg, err := rtps.EncodeMessage(otherHeader, []rtps.RawSubmessage{infoTS})
	if err != nil {
		t.Fatalf("encode unauthenticated info_ts: %v", err)
	}

	unauthenticated.handleDemuxDatagram(context.Background(), otherMsg, "192.0.2.102", make(chan []byte, 4), make(chan []byte, 4), make(chan dataItem, 4))

	var other GUIDPrefix
	copy(other[:], otherPrefix[:])

	if hosts := unauthenticated.snapshotPeerHostsForPrefix(other); len(hosts) != 0 {
		t.Fatalf("unauthenticated info_ts bound prefix hosts %v, want none", hosts)
	}
}

// TestLegacyGarbageDoesNotBindGlobalPeerHost pins that SPDP/SEDP
// magic-prefixed garbage binds no global host, including when the
// destination queue is full, while routing enqueue is preserved.
func TestLegacyGarbageDoesNotBindGlobalPeerHost(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	spdpCh := make(chan []byte, 4)
	sedpCh := make(chan []byte, 4)
	dataCh := make(chan dataItem, 4)

	backend.handleDemuxDatagram(context.Background(), []byte("SPDPgarbage-garbage"), "192.0.2.97", spdpCh, sedpCh, dataCh)
	backend.handleDemuxDatagram(context.Background(), []byte("SEDPgarbage-garbage"), "192.0.2.96", spdpCh, sedpCh, dataCh)

	if hosts := backend.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("legacy garbage global hosts = %v, want none", hosts)
	}
	if len(spdpCh) != 1 || len(sedpCh) != 1 {
		t.Fatalf("legacy queues spdp=%d sedp=%d, want 1 each (routing preserved)", len(spdpCh), len(sedpCh))
	}

	full := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	fullSPDP := make(chan []byte, 1)
	fullSPDP <- []byte("SPDPqueued")
	fullSEDP := make(chan []byte, 1)
	fullSEDP <- []byte("SEDPqueued")

	full.handleDemuxDatagram(context.Background(), []byte("SPDPgarbage-garbage"), "192.0.2.95", fullSPDP, fullSEDP, make(chan dataItem, 4))
	full.handleDemuxDatagram(context.Background(), []byte("SEDPgarbage-garbage"), "192.0.2.94", fullSPDP, fullSEDP, make(chan dataItem, 4))

	if hosts := full.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("queue-full legacy global hosts = %v, want none", hosts)
	}
}

// TestUnroutablePeerPreservesLoopbackDiscovery pins that an unreachable
// configured peer does not break same host discovery.
func TestUnroutablePeerPreservesLoopbackDiscovery(t *testing.T) {
	t.Parallel()

	a := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: "192.0.2.1"})
	b := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := a.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "peer-a"})
	if err != nil {
		t.Fatalf("a join: %v", err)
	}
	defer func() {
		err := a.Close()
		if err != nil {
			t.Errorf("close a: %v", err)
		}
	}()

	err = b.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "peer-b"})
	if err != nil {
		t.Fatalf("b join: %v", err)
	}
	defer func() {
		err := b.Close()
		if err != nil {
			t.Errorf("close b: %v", err)
		}
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if len(a.snapshotRoutes()) != 0 && len(b.snapshotRoutes()) != 0 {
			return
		}

		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("routes a=%v b=%v, want both non-empty", a.snapshotRoutes(), b.snapshotRoutes())
}
