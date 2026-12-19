// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/google/uuid"
	"github.com/vishvananda/netlink"

	"github.com/podomy/concord/internal/peerdiscovery"
)

const (
	bridgeName = "cn0"
)

var (
	// nextWorkloadIP starts at the first allocatable address (.2):
	// .0 (network), .1 (bridge gateway), and .255 (broadcast) are
	// reserved and must never be handed out, including before the
	// first SetNodeSubnet call.
	nextWorkloadIP = netip.MustParseAddr("10.0.0.2")
	// nodeSubnet is the /24 this node may allocate from, set by
	// SetNodeSubnet from the deterministic memberlist index. AllocateIP
	// fails closed outside it so one node can never spill into another
	// node's subnet and overlap workload IPs.
	nodeSubnet = netip.MustParsePrefix("10.0.0.0/24")
	// nodeSubnetIndex is the deterministic memberlist index SetNodeSubnet
	// derived nodeSubnet from. The reconciler compares it against the
	// live membership order every tick to detect subnet index drift.
	nodeSubnetIndex int
	ipMu            sync.Mutex
	// freeIPs holds released workload IPs ready for reuse. AllocateIP
	// prefers them over advancing the cursor so attach and release
	// cycles reuse addresses instead of marching toward exhaustion.
	freeIPs []netip.Addr
	// usedIPs tracks live workload IPs: sequential allocations plus
	// previously learned ones. The cursor skips them so a daemon restart that
	// resets the cursor never hands out a live IP twice.
	usedIPs = map[netip.Addr]struct{}{}
)

// Invariants
// 1. One bridge per node. cn0 exists as long as concord is running.
// It has to be idempotent (create-if-not exists).
// 2. One veth pair per attachment. Created on attach, destroyed on release.
// Bridge attachment though needs a manual cleanup.
// 3. IP assignment is deterministic per workload. An
// attachment gets 10.0.{index}.x from this node's /24.
// Rely on the veth's host-side MAC as a persistent
// identifier since workloads persist by identity.
// 4. Port mapping is a one shot add/remove. A DNAT rule in iptables for each
// HOSTPORT -> TARGETIP:TARGETPORT. Removed atomically on release.

// CreateBridge ensures the cn0 bridge exists, is up, and
// has 10.0.{nodeIndex}.1/24 assigned. It is idempotent,
// safe to call on every startup. Stale 10.0.x.1/24 addrs from a previous
// index reconcile away here, so an index change never leaves two gateway
// IPs on the bridge; EEXIST stays tolerated for the current addr.
func CreateBridge(ctx context.Context, nodeIndex int) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}
	if nodeIndex < 0 || nodeIndex > 255 {
		return fmt.Errorf("node subnet index %d out of range 0-255 (fleet exceeds /24 capacity)", nodeIndex)
	}

	ip := fmt.Sprintf("10.0.%d.1", nodeIndex)
	mask := "/24"

	// Create the bridge.
	bridge := &netlink.Bridge{
		LinkAttrs: netlink.LinkAttrs{
			Name: bridgeName,
		},
	}

	// Idempotently create the link device for the bridge.
	linkDevice, err := findOrCreateBridgeLinkDevice(ctx, bridge)
	if err != nil {
		return fmt.Errorf("find or create link device: %w", err)
	}

	// Enable the link device.
	err = netlink.LinkSetUp(linkDevice)
	if err != nil {
		return fmt.Errorf("netlink link set up: %w", err)
	}

	// Add an address to the link device.
	linkAddress, err := netlink.ParseAddr(ip + mask)
	if err != nil {
		return fmt.Errorf("netlink parseaddr: %w", err)
	}

	err = netlink.AddrAdd(linkDevice, linkAddress)
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("netlink addr add: %w", err)
	}

	// Drop stale gateway addrs from a previous index. A failure
	// returns from CreateBridge (fail closed) rather than proceeding
	// with two gateway addresses on the bridge.
	err = reconcileBridgeAddrs(linkDevice, ip+mask)
	if err != nil {
		return fmt.Errorf("reconcile bridge addrs: %w", err)
	}

	// NAT setup. Setup of the masquerade to rewrite source ip
	// of the outgoing bridge packets to the ip of the host.
	err = SetupMasquerade(ctx)
	if err != nil {
		return fmt.Errorf("setup masquerade: %w", err)
	}

	return nil
}

// reconcileBridgeAddrs removes stale 10.0.x.1/24 gateway addrs that do not
// match the current subnet. Called on every CreateBridge so an index
// change converges without a reboot; every-N-ticks callers get the same
// effect by re-invoking CreateBridge.
func reconcileBridgeAddrs(link netlink.Link, current string) error {
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("netlink addr list: %w", err)
	}
	stale := staleBridgeAddrs(addrStrings(addrs), current)
	for _, s := range stale {
		addr, err := netlink.ParseAddr(s)
		if err != nil {
			continue
		}
		err = netlink.AddrDel(link, addr)
		if err != nil {
			return fmt.Errorf("netlink addr del %s: %w", s, err)
		}
	}
	return nil
}

// addrStrings renders netlink addrs for pure stale filtering.
func addrStrings(addrs []netlink.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IPNet != nil {
			out = append(out, a.IPNet.String())
		}
	}
	return out
}

// staleBridgeAddrs returns 10.0.x.1/24 entries that are not current. Other
// families, masks, and hosts never match: only the /24 gateway pattern
// reconciles, so unrelated addrs stay untouched.
func staleBridgeAddrs(have []string, current string) []string {
	var out []string
	for _, h := range have {
		if h == current {
			continue
		}
		ip, prefix, ok := splitAddrPrefix(h)
		if !ok {
			continue
		}
		if !isBridgeGateway(ip, prefix) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// splitAddrPrefix cuts "10.0.1.1/24" into IP and mask bits.
func splitAddrPrefix(s string) (string, int, bool) {
	for i := range len(s) {
		if s[i] == '/' {
			n := 0
			for j := i + 1; j < len(s); j++ {
				c := s[j]
				if c < '0' || c > '9' {
					return "", 0, false
				}
				n = n*10 + int(c-'0')
			}
			return s[:i], n, true
		}
	}
	return "", 0, false
}

// isBridgeGateway reports the 10.0.x.1/24 gateway pattern.
func isBridgeGateway(ip string, mask int) bool {
	if mask != 24 {
		return false
	}
	var a, b, c, d int
	_, err := fmt.Sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d)
	if err != nil {
		return false
	}
	return a == 10 && b == 0 && c >= 0 && c <= 255 && d == 1
}

// findOrCreateTypedLink returns the existing device with link's name
// when matches accepts its netlink type, or creates link via
// netlink. A same-named device whose type does not match is refused,
// never adopted: name-only ownership would let a foreign device be
// configured and deleted as if it were ours.
func findOrCreateTypedLink(ctx context.Context, link netlink.Link, wantType string, matches func(netlink.Link) bool) (netlink.Link, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("context cancellation: %w", err)
	}
	name := link.Attrs().Name

	// Search for the interface first, if it exists do not add it.
	linkDevice, errLinkByName := netlink.LinkByName(name)
	if errLinkByName != nil {
		err = netlink.LinkAdd(link)
		if err != nil {
			return nil, fmt.Errorf("link add %s: %w", name, err)
		}
		return link, nil
	}
	if !matches(linkDevice) {
		return nil, fmt.Errorf("link %s has type %T, want %s", name, linkDevice, wantType)
	}
	return linkDevice, nil
}

// findOrCreateBridgeLinkDevice returns the existing cn0 link device or
// creates it via netlink if it does not already exist.
func findOrCreateBridgeLinkDevice(ctx context.Context, bridge *netlink.Bridge) (netlink.Link, error) {
	return findOrCreateTypedLink(ctx, bridge, "bridge", func(link netlink.Link) bool {
		_, isBridge := link.(*netlink.Bridge)
		return isBridge
	})
}

// BridgeExists reports whether the cn0 bridge device is present.
// Host processes share host networking and never consult it; the tunnel
// manager owns bridge lifecycle.
func BridgeExists() bool {
	link, err := netlink.LinkByName(bridgeName)
	if err != nil || link == nil {
		return false
	}
	_, isBridge := link.(*netlink.Bridge)
	return isBridge
}

// DeleteBridge removes the cn0 bridge on daemon shutdown. A missing
// bridge is success; a same-named non-bridge device is refused, never
// deleted. Other failures are wrapped for the caller to log.
func DeleteBridge() error {
	link, err := netlink.LinkByName(bridgeName)
	if err != nil {
		return nil //nolint:nilerr // a missing bridge is success on shutdown
	}
	_, isBridge := link.(*netlink.Bridge)
	if !isBridge {
		return fmt.Errorf("delete bridge %s: link has type %T, want bridge", bridgeName, link)
	}
	err = netlink.LinkDel(link)
	if err != nil {
		return fmt.Errorf("delete bridge %s: %w", bridgeName, err)
	}
	return nil
}

// SetNodeSubnet configures the base workload IP allocation pool for this node
// using its deterministic cluster-wide subnet index (10.0.<index>.2 onwards).
// It also records the index for drift detection and resets the free and
// used sets: a new index owns a disjoint /24, so previous-pool state must
// not carry over.
func SetNodeSubnet(index int) {
	ipMu.Lock()
	defer ipMu.Unlock()
	nodeSubnetIndex = index
	if index < 0 || index > 255 {
		// Record the index for drift detection but leave the pool
		// invalid instead of panicking in MustParsePrefix:
		// CreateBridge refuses out-of-range indexes at boot, and
		// AllocateIP finds no valid prefix to allocate from.
		nodeSubnet = netip.Prefix{}
		nextWorkloadIP = netip.Addr{}
		freeIPs = nil
		usedIPs = map[netip.Addr]struct{}{}
		return
	}
	nodeSubnet = netip.MustParsePrefix(fmt.Sprintf("10.0.%d.0/24", index))
	nextWorkloadIP = netip.MustParseAddr(fmt.Sprintf("10.0.%d.2", index))
	freeIPs = nil
	usedIPs = map[netip.Addr]struct{}{}
}

// NodeSubnetIndex returns the deterministic memberlist index the node's
// /24 was derived from at boot. The reconciler compares it against the
// live order every tick; a mismatch is drift, never a re-pick.
func NodeSubnetIndex() int {
	ipMu.Lock()
	defer ipMu.Unlock()
	return nodeSubnetIndex
}

// SubnetIndexFor sorts members by ID string and returns nodeID's position.
// It mirrors runtime's boot-time index so the reconciler can detect drift
// without importing runtime (which would cycle: runtime imports cn).
// Absence is an error, never a silent 0: two nodes on 10.0.0.0/24 would
// hand out overlapping workload IPs.
func SubnetIndexFor(members []peerdiscovery.Node, nodeID uuid.UUID) (int, error) {
	ordered := make([]peerdiscovery.Node, len(members))
	copy(ordered, members)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].ID.String() < ordered[j].ID.String()
	})
	for i, m := range ordered {
		if m.ID == nodeID {
			if i > 255 {
				return 0, fmt.Errorf("node %s subnet index %d exceeds 255-node /24 capacity (%d members)", nodeID, i, len(members))
			}
			return i, nil
		}
	}
	return 0, fmt.Errorf("node %s not in member list (%d members)", nodeID, len(members))
}

// isAllocatableIP reports whether ip may be handed to a workload
// from subnet: inside the prefix and in the usable host range
// .2 through .254. The network address (.0), bridge gateway (.1),
// and broadcast (.255) are reserved. An invalid prefix (before any
// SetNodeSubnet, or after an out-of-range index) allocates nothing.
func isAllocatableIP(subnet netip.Prefix, ip netip.Addr) bool {
	if !subnet.IsValid() || !ip.Is4() {
		return false
	}
	if !subnet.Contains(ip) {
		return false
	}
	last := ip.As4()[3]
	return last >= 2 && last <= 254
}

// AllocateIP allocates an available IP address and returns that as a string of IP + CIDR.
// Freed IPs reuse first, then the cursor advances past used (adopted)
// addresses. Reserved addresses (.0, .1, .255) are never returned.
// It fails closed with an exhaustion error once the node's /24
// usable range (.2-.254) is spent, instead of spilling Next() into
// the next node's subnet and overlapping workload IPs across the
// cluster.
func AllocateIP() (string, error) {
	ipMu.Lock()
	defer ipMu.Unlock()
	for len(freeIPs) > 0 {
		ip := freeIPs[len(freeIPs)-1]
		freeIPs = freeIPs[:len(freeIPs)-1]
		if !isAllocatableIP(nodeSubnet, ip) {
			continue
		}
		_, dup := usedIPs[ip]
		if dup {
			continue
		}
		usedIPs[ip] = struct{}{}
		return ip.String() + "/24", nil
	}
	for nodeSubnet.Contains(nextWorkloadIP) {
		if !isAllocatableIP(nodeSubnet, nextWorkloadIP) {
			nextWorkloadIP = nextWorkloadIP.Next()
			continue
		}
		_, dup := usedIPs[nextWorkloadIP]
		if dup {
			nextWorkloadIP = nextWorkloadIP.Next()
			continue
		}
		ip := nextWorkloadIP
		nextWorkloadIP = nextWorkloadIP.Next()
		usedIPs[ip] = struct{}{}
		return ip.String() + "/24", nil
	}
	return "", fmt.Errorf("node subnet %s exhausted, no free address left (cursor at %s): remove unused workloads or restart the node to reclaim addresses", nodeSubnet, nextWorkloadIP)
}

// ReleaseIP returns a workload CIDR to the free pool for reuse. Unknown,
// unparsable, out-of-subnet, or reserved CIDRs are ignored: cleanup
// paths call this best-effort and must never fail teardown on an IP
// parse, and a reserved address must never enter the reusable pool.
func ReleaseIP(cidr string) {
	ip, ok := parsePoolAddr(cidr)
	if !ok {
		return
	}
	ipMu.Lock()
	defer ipMu.Unlock()
	if !isAllocatableIP(nodeSubnet, ip) {
		return
	}
	delete(usedIPs, ip)
	if !slices.Contains(freeIPs, ip) {
		freeIPs = append(freeIPs, ip)
	}
}

// AdoptIP records a known-live CIDR as used so the cursor skips
// it instead of handing it out twice. Unknown, out-of-subnet, or
// reserved CIDRs are ignored; callers already warn those paths may
// leak on cleanup.
func AdoptIP(cidr string) {
	ip, ok := parsePoolAddr(cidr)
	if !ok {
		return
	}
	ipMu.Lock()
	defer ipMu.Unlock()
	if !isAllocatableIP(nodeSubnet, ip) {
		return
	}
	usedIPs[ip] = struct{}{}
}

// parsePoolAddr cuts the IP half off an IP/CIDR string for pool accounting.
func parsePoolAddr(cidr string) (netip.Addr, bool) {
	ipStr, _, ok := strings.Cut(cidr, "/")
	if !ok {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip, true
}
