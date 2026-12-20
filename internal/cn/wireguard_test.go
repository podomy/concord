// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/peerdiscovery"
)

func TestEnsureWGKeys(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	key, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("unexpected error generating wireguard keys: %v", err)
	}

	if key.Private == "" || key.Public == "" {
		t.Fatalf("expected non-empty private and public keys, got %+v", key)
	}

	privKey, err := wgtypes.ParseKey(key.Private)
	if err != nil {
		t.Fatalf("failed to parse private key: %v", err)
	}

	if privKey.PublicKey().String() != key.Public {
		t.Fatalf("public key mismatch: expected %s, got %s", privKey.PublicKey().String(), key.Public)
	}

	// Calling again should load the existing key from disk.
	secondKey, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("unexpected error re-loading wireguard keys: %v", err)
	}

	if secondKey.Private != key.Private || secondKey.Public != key.Public {
		t.Fatalf("expected cached keys to match: %+v vs %+v", key, secondKey)
	}

	// Verify file permissions are 0600.
	keyPath := filepath.Join(tmpDir, "concord", "wireguard", "wg.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file mode, got %o", info.Mode().Perm())
	}
}

func TestWGInterfaceName(t *testing.T) {
	nodeID := uuid.MustParse("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	name := WGInterfaceName(nodeID)

	if !strings.HasPrefix(name, "wg-") {
		t.Fatalf("expected wg- prefix, got %s", name)
	}

	// Linux IFNAMSIZ is 16 bytes (including null terminator), so max length is 15.
	if len(name) > 15 {
		t.Fatalf("interface name %s exceeds IFNAMSIZ length limit of 15 chars", name)
	}

	if name != "wg-a1b2c3d4e5f6" {
		t.Fatalf("expected wg-a1b2c3d4e5f6, got %s", name)
	}
}

func TestSetNodeSubnetAndAllocateIP(t *testing.T) {
	SetNodeSubnet(3)
	ip1, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip1 != "10.0.3.2/24" {
		t.Fatalf("expected 10.0.3.2/24, got %s", ip1)
	}

	ip2, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip2 != "10.0.3.3/24" {
		t.Fatalf("expected 10.0.3.3/24, got %s", ip2)
	}

	SetNodeSubnet(0)
	ip0, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip0 != "10.0.0.2/24" {
		t.Fatalf("expected 10.0.0.2/24, got %s", ip0)
	}
}

// AllocateIP fails closed at the /24 edge instead of spilling Next() into
// the next node's subnet: overlapping container IPs across nodes must be
// an explicit error, never a silent reuse.
func TestAllocateIPExhaustionFailsClosed(t *testing.T) {
	SetNodeSubnet(9)
	t.Cleanup(func() { SetNodeSubnet(0) })
	// Pool is .2 through .254: 253 addresses (.0 network, .1 gateway,
	// and .255 broadcast are reserved).
	for i := range 253 {
		if _, err := AllocateIP(); err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
	}
	if _, err := AllocateIP(); err == nil {
		t.Fatal("expected exhaustion error after 253 allocations, got nil")
	} else if !strings.Contains(err.Error(), "10.0.9.0/24") {
		t.Fatalf("exhaustion error names no subnet: %v", err)
	}
	// Still exhausted on the next call: the cursor never advances past the edge.
	if _, err := AllocateIP(); err == nil {
		t.Fatal("expected sticky exhaustion error, got nil")
	}
}

// After a subnet-index shift the device still carries the peer's old
// /24: the planner deletes exactly the stale masked-/24 overlay
// routes, keeps the desired one, and never touches host routes,
// supernets/subnets, or routes outside the overlay. Duplicate stale
// destinations plan a single deletion.
func TestStaleWGRoutesAfterShift(t *testing.T) {
	desired := netip.MustParsePrefix("10.0.5.0/24")
	existing := []netip.Prefix{
		netip.MustParsePrefix("10.0.3.0/24"),    // stale: peer's pre-shift subnet
		netip.MustParsePrefix("10.0.5.0/24"),    // desired
		netip.MustParsePrefix("10.0.9.0/24"),    // crossed: another peer's subnet
		netip.MustParsePrefix("10.0.3.0/24"),    // duplicate stale: deduped
		netip.MustParsePrefix("192.168.1.0/24"), // foreign: keep
		netip.MustParsePrefix("10.1.0.0/24"),    // outside /16: keep
		netip.MustParsePrefix("10.0.5.7/32"),    // host route in overlay: keep
		netip.MustParsePrefix("10.0.0.0/16"),    // overlay supernet: keep
		netip.MustParsePrefix("10.0.7.0/25"),    // subnet of a /24: keep
		netip.MustParsePrefix("10.0.9.0/24"),    // duplicate crossed: deduped
	}
	stale := staleWGRoutes(desired, existing)
	want := []string{"10.0.3.0/24", "10.0.9.0/24"}
	if len(stale) != len(want) {
		t.Fatalf("stale = %v, want %v", stale, want)
	}
	for i, w := range want {
		if stale[i].String() != w {
			t.Fatalf("stale[%d] = %s, want %s (close: %v)", i, stale[i], w, stale)
		}
	}
	if got := staleWGRoutes(desired, []netip.Prefix{desired}); len(got) != 0 {
		t.Fatalf("desired-only routes planned deletions: %v", got)
	}
}

// wgLinkStub builds a real *netlink.Wireguard link value with the
// given name for teardown/cleanup stub tests.
func wgLinkStub(name string) netlink.Link {
	return &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name}}
}

// A stale-link delete failure is returned (joined) and the loop
// continues: the next stale link is still attempted, desired and
// foreign links are left alone.
func TestCleanupStaleLinksReturnsDeleteErrorAndContinues(t *testing.T) {
	boom := errors.New("delete boom")
	attempted := []string{}
	listLinks := func() ([]netlink.Link, error) {
		return []netlink.Link{
			wgLinkStub("wg-aaaaaaaaaaaa"),
			wgLinkStub("wg-bbbbbbbbbbbb"),
			wgLinkStub("wg-cccccccccccc"), // desired: kept
			wgLinkStub("eth0"),            // foreign name: kept
		}, nil
	}
	deleteLink := func(link netlink.Link) error {
		attempted = append(attempted, link.Attrs().Name)
		if link.Attrs().Name == "wg-aaaaaaaaaaaa" {
			return boom //nolint:wrapcheck // test sentinel, no wrap target
		}
		return nil
	}
	desired := map[string]peerdiscovery.Node{"wg-cccccccccccc": {}}
	err := cleanupStaleLinksWith(desired, logs.NewNop(), listLinks, deleteLink)
	if err == nil {
		t.Fatal("expected joined delete error, got nil")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("expected wrapped boom, got %v", err)
	}
	if !strings.Contains(err.Error(), "wg-aaaaaaaaaaaa") {
		t.Fatalf("error does not name failing link: %v", err)
	}
	want := []string{"wg-aaaaaaaaaaaa", "wg-bbbbbbbbbbbb"}
	if strings.Join(attempted, ",") != strings.Join(want, ",") {
		t.Fatalf("attempted = %v, want %v (continue past failure, skip desired/foreign)", attempted, want)
	}
}

// A stale-link cleanup failure must not abort the tunnel sync:
// desired tunnels still provision this round, and the cleanup
// failure is joined into the result (alongside any sync failure)
// instead of replacing it.
func TestSyncTunnelsContinuesPastCleanupFailure(t *testing.T) {
	boom := errors.New("delete boom")
	cleanup := func(desired map[string]peerdiscovery.Node, logger *logs.Logger) error {
		return cleanupStaleLinksWith(desired, logger,
			func() ([]netlink.Link, error) {
				return []netlink.Link{wgLinkStub("wg-aaaaaaaaaaaa")}, nil
			},
			func(netlink.Link) error { return boom }, //nolint:wrapcheck // test sentinel, no wrap target
		)
	}
	desired := map[string]peerdiscovery.Node{"wg-cccccccccccc": {}}
	provisioned := false
	syncOK := func(_ context.Context, _ *logs.Logger, got map[string]peerdiscovery.Node, _ map[string]int, _ Key, _ int) error {
		provisioned = true
		if _, ok := got["wg-cccccccccccc"]; !ok {
			t.Errorf("desired tunnels = %v, want the desired peer provisioned", got)
		}
		return nil
	}

	err := syncTunnelsWithCleanup(context.Background(), logs.NewNop(), desired, map[string]int{}, Key{}, DefaultWGPort, cleanup, syncOK)
	if !provisioned {
		t.Fatal("desired tunnels not provisioned after cleanup failure")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("sync error = %v, want joined cleanup failure", err)
	}

	// A provisioning failure joins with the cleanup failure: neither
	// failure is dropped.
	syncBoom := errors.New("sync boom")
	syncFail := func(_ context.Context, _ *logs.Logger, _ map[string]peerdiscovery.Node, _ map[string]int, _ Key, _ int) error {
		return syncBoom //nolint:wrapcheck // test sentinel, no wrap target
	}
	err = syncTunnelsWithCleanup(context.Background(), logs.NewNop(), desired, map[string]int{}, Key{}, DefaultWGPort, cleanup, syncFail)
	if !errors.Is(err, boom) || !errors.Is(err, syncBoom) {
		t.Fatalf("sync error = %v, want both failures joined", err)
	}

	// With no desired tunnels a cleanup failure is the whole result
	// and provisioning never runs.
	provisioned = false
	err = syncTunnelsWithCleanup(context.Background(), logs.NewNop(), map[string]peerdiscovery.Node{}, map[string]int{}, Key{}, DefaultWGPort, cleanup, syncOK)
	if provisioned {
		t.Fatal("provisioning ran with no desired tunnels")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("sync error = %v, want cleanup failure", err)
	}
}

// TeardownAllTunnels likewise surfaces delete failures while still
// attempting every remaining Concord link.
func TestTeardownAllTunnelsReturnsDeleteErrorAndContinues(t *testing.T) {
	boom := errors.New("teardown boom")
	attempted := []string{}
	listLinks := func() ([]netlink.Link, error) {
		return []netlink.Link{
			wgLinkStub("wg-111111111111"),
			wgLinkStub("wg-222222222222"),
			wgLinkStub("wg-nothexshort"),  // not Concord-shaped: kept
			wgLinkStub("wg-333333333333"), // attempted after failure
		}, nil
	}
	deleteLink := func(link netlink.Link) error {
		attempted = append(attempted, link.Attrs().Name)
		if link.Attrs().Name == "wg-111111111111" {
			return boom //nolint:wrapcheck // test sentinel, no wrap target
		}
		return nil
	}
	err := teardownAllTunnelsWith(logs.NewNop(), listLinks, deleteLink)
	if err == nil {
		t.Fatal("expected joined teardown error, got nil")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("expected wrapped boom, got %v", err)
	}
	want := []string{"wg-111111111111", "wg-222222222222", "wg-333333333333"}
	if strings.Join(attempted, ",") != strings.Join(want, ",") {
		t.Fatalf("attempted = %v, want %v", attempted, want)
	}
}

// Two racing creators converge on one key: O_EXCL losers read the
// winner file instead of hard-erroring, and every caller returns the
// same key.
func TestEnsureWGKeysConcurrentCreatorsConverge(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	const racers = 8
	keys := make([]Key, racers)
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			keys[slot], errs[slot] = EnsureWGKeys()
		}(i)
	}
	wg.Wait()
	for i := range racers {
		if errs[i] != nil {
			t.Fatalf("racer %d: %v", i, errs[i])
		}
		if keys[i].Private != keys[0].Private || keys[i].Public != keys[0].Public {
			t.Fatalf("racer %d key = %+v, want winner %+v", i, keys[i], keys[0])
		}
	}
}

// An oversized existing key file is refused by the capped read even
// when its padding would trim away to a parseable key.
func TestEnsureWGKeysRejectsOversizedKeyFile(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	key, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("generate keys: %v", err)
	}
	keyPath := filepath.Join(tmpDir, "concord", "wireguard", "wg.key")
	padded := key.Private + strings.Repeat(" ", maxWGKeyFileBytes) + "\n"
	err = os.WriteFile(keyPath, []byte(padded), 0o600)
	if err != nil {
		t.Fatalf("write oversized key: %v", err)
	}
	_, err = EnsureWGKeys()
	if err == nil {
		t.Fatal("expected oversized key file rejection, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size-cap error, got %v", err)
	}
}
