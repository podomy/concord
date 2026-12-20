// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/geo"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/workload"
)

// errFakeSource is the canned failure of the failing test resolver.
var errFakeSource = errors.New("fake source failed")

// collectBusCandidates is covered below: each source fails independently,
// self-tracking sources observe the round address, and cancellation
// propagates.

// A failing source never blocks the healthy ones: the error logs at
// debug and the round keeps the remaining candidates.
func TestCollectBusCandidatesIndependent(t *testing.T) {
	t.Parallel()

	logger := logs.NewNop()
	good := peerdiscovery.ResolverFunc(func(_ context.Context) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:7946")}, nil
	})
	bad := peerdiscovery.ResolverFunc(func(_ context.Context) ([]netip.AddrPort, error) {
		return nil, fmt.Errorf("resolve fake: %w", errFakeSource)
	})
	got := collectBusCandidates(context.Background(), logger, netip.MustParseAddrPort("10.9.0.1:7946"), []peerdiscovery.Resolver{bad, good})
	if len(got) != 1 || got[0] != netip.MustParseAddrPort("10.9.0.2:7946") {
		t.Fatalf("candidates = %v, want [10.9.0.2:7946]", got)
	}
}

// Sources tracking our endpoint observe the round's local address before
// resolving, so a changed bind propagates without a restart.
func TestCollectBusCandidatesUpdatesSelfAddr(t *testing.T) {
	t.Parallel()

	recorder := &fakeSelfTracker{}
	local := netip.MustParseAddrPort("10.9.0.7:7946")
	_ = collectBusCandidates(context.Background(), logs.NewNop(), local, []peerdiscovery.Resolver{recorder})
	if recorder.seen != local {
		t.Fatalf("self addr = %v, want %v", recorder.seen, local)
	}
}

// Cancellation propagates: a source reporting the caller error yields no
// candidates from that source and no failure for the round.
func TestCollectBusCandidatesContextCancelled(t *testing.T) {
	t.Parallel()

	cancelled := peerdiscovery.ResolverFunc(func(ctx context.Context) ([]netip.AddrPort, error) {
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := collectBusCandidates(ctx, logs.NewNop(), netip.MustParseAddrPort("10.9.0.1:7946"), []peerdiscovery.Resolver{cancelled})
	if len(got) != 0 {
		t.Fatalf("candidates = %v, want empty", got)
	}
}

// Candidates concatenate in source order with duplicates kept: dedupe
// belongs to the funnel, not the collector, so a repeated address
// surfaces twice here and once after dedupeAddrs.
func TestCollectBusCandidatesOrderAndDuplicates(t *testing.T) {
	t.Parallel()

	first := peerdiscovery.ResolverFunc(func(_ context.Context) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:7946")}, nil
	})
	second := peerdiscovery.ResolverFunc(func(_ context.Context) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:7946"), netip.MustParseAddrPort("10.9.0.3:7946")}, nil
	})
	got := collectBusCandidates(context.Background(), logs.NewNop(), netip.MustParseAddrPort("10.9.0.1:7946"), []peerdiscovery.Resolver{first, second})
	want := []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:7946"), netip.MustParseAddrPort("10.9.0.2:7946"), netip.MustParseAddrPort("10.9.0.3:7946")}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	if deduped := dedupeAddrs(got); len(deduped) != 2 {
		t.Fatalf("deduped = %v, want 2", deduped)
	}
}

// A source returning addresses alongside an error contributes nothing:
// partial results never enter the round.
func TestCollectBusCandidatesDropsPartialResults(t *testing.T) {
	t.Parallel()

	partial := peerdiscovery.ResolverFunc(func(_ context.Context) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("10.9.0.9:7946")}, errFakeSource //nolint:wrapcheck // test sentinel, no wrap target
	})
	got := collectBusCandidates(context.Background(), logs.NewNop(), netip.MustParseAddrPort("10.9.0.1:7946"), []peerdiscovery.Resolver{partial})
	if len(got) != 0 {
		t.Fatalf("candidates = %v, want empty", got)
	}
}

// No sources means no candidates, not an error.
func TestCollectBusCandidatesEmpty(t *testing.T) {
	t.Parallel()

	if got := collectBusCandidates(context.Background(), logs.NewNop(), netip.MustParseAddrPort("10.9.0.1:7946"), nil); len(got) != 0 {
		t.Fatalf("candidates = %v, want empty", got)
	}
}

// missingSecureConfig returns an enabled Secure DDS config whose
// files do not exist, so backend construction fails before any join.
func missingSecureConfig(t *testing.T) *node.DDSSecurityConfig {
	t.Helper()

	dir := t.TempDir()
	missing := func(name string) string {
		return filepath.Join(dir, name)
	}
	return &node.DDSSecurityConfig{
		Enabled:                 true,
		CertPath:                missing("discovery-cert.pem"),
		KeyPath:                 missing("discovery-key.pem"),
		HintCertPath:            missing("hint-cert.pem"),
		HintKeyPath:             missing("hint-key.pem"),
		IdentityCAPath:          missing("ca.pem"),
		GovernancePath:          missing("governance.xml"),
		PermissionsDocumentPath: missing("permissions.xml"),
	}
}

// With Secure DDS configured, a DDS construction failure fails
// startup instead of degrading to no DDS candidates.
func TestAttachBusDiscoverySecureFailureIsFatal(t *testing.T) {
	t.Parallel()

	sources, _, err := attachBusDiscovery(
		context.Background(),
		logs.NewNop(),
		uuid.New(),
		nil,
		"",
		missingSecureConfig(t),
		netip.MustParseAddrPort("127.0.0.1:7946"),
	)
	if err == nil {
		t.Fatal("expected fatal error for secure discovery with missing files")
	}
	if len(sources) != 0 {
		t.Fatalf("sources = %d, want none on fatal secure failure", len(sources))
	}
}

// attachBusDiscovery with no broker attaches the DDS source only; an
// invalid broker degrades the MQTT source without failing the round.
// Both use the loopback DDS backend, so the test needs no fleet.
func TestAttachBusDiscoveryBrokerHandling(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	self := uuid.New()
	selfAddr := netip.MustParseAddrPort("127.0.0.1:7946")

	sources, cleanup, err := attachBusDiscovery(ctx, logs.NewNop(), self, nil, "", nil, selfAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if len(sources) != 1 {
		t.Fatalf("sources = %d, want 1 (DDS only)", len(sources))
	}

	sources, cleanup, err = attachBusDiscovery(ctx, logs.NewNop(), self, nil, "  ", nil, selfAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if len(sources) != 1 {
		t.Fatalf("sources = %d, want 1 (bad broker degrades MQTT)", len(sources))
	}

	bd, ok := sources[0].(*peerdiscovery.BusDiscovery)
	if !ok {
		t.Fatalf("source = %T, want *BusDiscovery", sources[0])
	}
	if err := bd.Close(); err != nil {
		t.Fatalf("close = %v, want nil", err)
	}
	if err := bd.Close(); err != nil {
		t.Fatalf("second close = %v, want nil", err)
	}
}

// fakeSelfTracker is a Resolver that also tracks our endpoint.
type fakeSelfTracker struct {
	seen netip.AddrPort
}

func (f *fakeSelfTracker) UpdateSelfAddr(addr netip.AddrPort) {
	f.seen = addr
}

func (f *fakeSelfTracker) Resolve(_ context.Context) ([]netip.AddrPort, error) {
	return nil, nil
}

// Boot publishes the persisted config position without any live fix:
// the file seeds the first gossip, IPC moves it after.
func TestBootPositionPublished(t *testing.T) {
	svc, sampler := startPositionedService(t, 47.6, 8.9)

	members, err := svc.Members()
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(members[0].Metadata.Lat-47.6) > 1e-6 || math.Abs(members[0].Metadata.Lon-8.9) > 1e-6 {
		t.Fatalf("position = %v/%v", members[0].Metadata.Lat, members[0].Metadata.Lon)
	}
	if trail := sampler.Trail(); len(trail) != 1 || trail[0].Pos.Lat != 47.6 {
		t.Fatalf("boot trail = %+v", trail)
	}
}

// Rewriting anchors in config shows up on the next refresh: the
// discovery round never uses a boot snapshot past its fallback.
func TestRefreshAnchorsFollowsRewrites(t *testing.T) {
	startPositionedService(t, 47.6, 8.9)

	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.Anchors = []node.AnchorEntry{
		{Name: "rim", Addr: netip.MustParseAddrPort("192.168.100.11:7946"), Lat: 47.0, Lon: 8.0},
	}
	if _, err := node.UpdateNodeConfig(config); err != nil {
		t.Fatal(err)
	}

	live := refreshAnchors(logs.NewNop(), nil)
	if len(live) != 1 || live[0].Name != "rim" {
		t.Fatalf("anchors = %+v", live)
	}
}

// startPositionedService provisions temp config with a gossip key,
// writes the given position, and starts one loopback member with the
// boot position published and the trail seeded.
func startPositionedService(t *testing.T, lat, lon float64) (*peerdiscovery.MemberService, *node.Sampler) {
	t.Helper()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	keyDir := filepath.Join(dir, "concord", "memberservice")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), bytes.Repeat([]byte{0x07}, 32), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.Position = &geo.Point{Lat: lat, Lon: lon}
	nodeConfig, err := node.UpdateNodeConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	svc, err := peerdiscovery.Start(logs.NewNop(), peerdiscovery.Node{
		ID:      uuid.New(),
		Address: netip.MustParseAddrPort("127.0.0.1:0"),
	}, nil, netip.Addr{}, peerdiscovery.NoiseIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Shutdown(); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	sampler := node.NewSampler()
	publishPosition(nodeConfig, svc, sampler)
	if err := svc.Publish(); err != nil {
		t.Fatal(err)
	}
	members, err := svc.Members()
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 {
		t.Fatalf("members = %d, want 1", len(members))
	}
	return svc, sampler
}

// fakeLiveSyncer is a syncerIface stub capturing SetLiveView calls
// so the runtime wiring test can assert the live view is installed
// during setup without a mesh.
type fakeLiveSyncer struct {
	liveFunc func() []workload.Spec
	setCalls int
}

// Ensure is a no-op stub.
func (f *fakeLiveSyncer) Ensure(_ context.Context, _ []string) error { return nil }

// Run is a no-op stub.
func (f *fakeLiveSyncer) Run(_ context.Context) {}

// AttachCursorStore is a no-op stub.
func (f *fakeLiveSyncer) AttachCursorStore(_ *kvstore.KVStore) {}

// SetLiveView captures the installed live view func.
func (f *fakeLiveSyncer) SetLiveView(fn func() []workload.Spec) {
	f.liveFunc = fn
	f.setCalls++
}

// applyLiveView installs a live snapshot func backed by the
// workloads view, so the blob syncer prunes tombstoned or gone
// wanted digests each tick in production. A nil view installs a
// nil func (pruning disabled) and a nil syncer is a no-op.
func TestApplyLiveViewWiresWorkloads(t *testing.T) {
	t.Parallel()

	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db path: %v", err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Fatalf("close db: %v", err)
		}
	})
	workloads := journalview.NewWorkloads(kv)

	fake := &fakeLiveSyncer{}
	applyLiveView(context.Background(), fake, workloads)
	if fake.setCalls != 1 {
		t.Fatalf("SetLiveView calls = %d, want 1", fake.setCalls)
	}
	if fake.liveFunc == nil {
		t.Fatal("SetLiveView installed a nil func for a live workloads view")
	}
	if specs := fake.liveFunc(); len(specs) != 0 {
		t.Fatalf("live specs = %v, want empty for a fresh workloads view", specs)
	}

	// Nil view disables pruning through the setter.
	applyLiveView(context.Background(), fake, nil)
	if fake.setCalls != 2 || fake.liveFunc != nil {
		t.Fatalf("nil view: calls = %d func nil = %v, want 2 calls and nil func", fake.setCalls, fake.liveFunc == nil)
	}

	// Nil syncer is a no-op, not a panic.
	applyLiveView(context.Background(), nil, workloads)
}
