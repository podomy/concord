// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// Invariants
// 1. One veth pair per attachment. Created on attach, cleaned up on release.
// 2. The host end attached to cn0. The peer end moves into the workload's
// network namespace.
// 3. Veth names are deterministic and short. veth-<first-8-of-workload-id>a
// and veth-<first-8-of-workload-id>b fit the kernel's 15-character
// IFNAMSIZ limit. a is the host side, b is the peer side.
// 4. IP assignment and the default route happen inside the
// target namespace after veth is moved there: state added
// before the move does not survive it.
// 5. Cleanup removes both ends. The kernel deletes the peer end when its
// namespace dies, but the host end must be explicitly removed.

// CreateVethPair creates a veth pair for a workload, moves the peer
// end into the workload's network namespace, attaches the host end to cn0,
// and brings the host end up. Returns a CIDR of the workload network and an error.
func CreateVethPair(ctx context.Context, containerID string, namespacePID int) (string, error) {
	err := ctx.Err()
	if err != nil {
		return "", fmt.Errorf("context cancellation: %w", err)
	}

	vethA := VethHostName(containerID, VethA)
	vethB := VethHostName(containerID, VethB)

	vethALink, ipAndCIDRstring, err := setupVethLink(ctx, vethA, vethB, namespacePID)
	if err != nil {
		return "", fmt.Errorf("setup veth link: %w", err)
	}

	// Get the bridge.
	bridgeLink, err := netlink.LinkByName(bridgeName)
	if err != nil {
		return "", failCreateVeth("link by name", err, vethA, ipAndCIDRstring)
	}

	// Attach vethA to the bridge.
	err = netlink.LinkSetMaster(vethALink, bridgeLink)
	if err != nil {
		return "", failCreateVeth("link set master", err, vethA, ipAndCIDRstring)
	}

	// Bring the vethA link up.
	err = netlink.LinkSetUp(vethALink)
	if err != nil {
		return "", failCreateVeth("link set up", err, vethA, ipAndCIDRstring)
	}

	return ipAndCIDRstring, nil
}

// failCreateVeth cleans up after a post-setup CreateVethPair
// failure: the allocated IP is released (deleting the host end
// removes the pair) and the host end is removed best-effort, so
// neither leaks into the unattended retry tick.
func failCreateVeth(op string, err error, vethA, ipAndCIDR string) error {
	ReleaseIP(ipAndCIDR)
	delErr := DeleteLink(vethA)
	if delErr != nil {
		return fmt.Errorf("%s: %w (cleanup %s: %w)", op, err, vethA, delErr)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// findOrCreateVethLinkDevice returns the existing veth link or creates it
// via netlink if it does not already exist.
func findOrCreateVethLinkDevice(ctx context.Context, veth *netlink.Veth) (netlink.Link, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("context cancellation: %w", err)
	}

	// Search for the interface first, if it exists do not add it.
	linkDevice, errLinkByName := netlink.LinkByName(veth.Name)
	if errLinkByName != nil {
		// Add the interface to the system.
		errLinkAdd := netlink.LinkAdd(veth)
		if errLinkAdd != nil {
			return nil, fmt.Errorf("link add: %w", errLinkAdd)
		}
		linkDevice = veth
	}

	return linkDevice, nil
}

// DeleteLink removes the host end of a veth pair from the system. The
// peer end is cleaned up by the kernel when the network namespace dies.
func DeleteLink(linkName string) error {
	linkDevice, err := netlink.LinkByName(linkName)
	if err != nil {
		return fmt.Errorf("link by name: %w", err)
	}

	err = netlink.LinkDel(linkDevice)
	if err != nil {
		return fmt.Errorf("link del: %w", err)
	}

	return nil
}

// setupVethLink create the veth pairs. It returns end A, and an error.
// The end A goes to the host, the end B goes to the other namespace.
// Returns the interface, ipAndCIDR as string, and an error.
// Interior failures delete vethA best-effort, mirroring the port-mapping
// failure path, so no host end leaks when addressing or netns moves fail.
func setupVethLink(ctx context.Context, vethA, vethB string, namespacePID int) (netlink.Link, string, error) {
	err := ctx.Err()
	if err != nil {
		return nil, "", fmt.Errorf("context cancellation: %w", err)
	}

	link := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name: vethA, // host side.
		},
		PeerName: vethB, // peer side.
	}

	vethALink, err := findOrCreateVethLinkDevice(ctx, link)
	if err != nil {
		return nil, "", fmt.Errorf("find or create veth link device: %w", err)
	}

	// Changing the namespace of the b end to the target namespace.
	// The link becomes unavailable after this change on host.
	vethBLink, err := netlink.LinkByName(vethB)
	if err != nil {
		return nil, "", failVeth("link by name", vethA, err)
	}

	ipAndCIDRString, err := AllocateIP()
	if err != nil {
		return nil, "", failVeth("allocate ip", vethA, err)
	}
	addr, err := netlink.ParseAddr(ipAndCIDRString)
	if err != nil {
		// The IP is allocated but unusable: return it before the veth
		// cleanup so a failed setup does not burn one address per tick.
		ReleaseIP(ipAndCIDRString)
		return nil, "", failVeth("netlink parse addr", vethA, err)
	}
	err = netlink.LinkSetNsPid(vethBLink, namespacePID)
	if err != nil {
		ReleaseIP(ipAndCIDRString)
		return nil, "", failVeth("link set ns pid", vethA, err)
	}

	// Address and routes must be configured after the move, inside
	// the target namespace: an address added to the link in this
	// namespace does not survive the move (the kernel flushes
	// inetdev state with the link), leaving the peer with no
	// address and no route at all. Configuring after the move also
	// installs the default route via the bridge gateway, the only
	// exit off the connected /24 and the path the masquerade for
	// outbound traffic already assumes.
	err = configureContainerLink(namespacePID, vethB, addr, ipAndCIDRString)
	if err != nil {
		ReleaseIP(ipAndCIDRString)
		return nil, "", failVeth("configure container link", vethA, err)
	}

	return vethALink, ipAndCIDRString, nil
}

// configureContainerLink brings dev up inside the namespace of
// pid, assigns addr, and adds a default route via the bridge
// gateway (the .1 address of the container /24, the address
// CreateBridge assigns). The netlink handle is bound to that
// namespace at creation, so the configuration lands there without
// entering it on this thread.
func configureContainerLink(pid int, dev string, addr *netlink.Addr, ipCIDR string) error {
	gateway, err := bridgeGateway(ipCIDR)
	if err != nil {
		return err
	}
	nsHandle, err := netns.GetFromPid(pid)
	if err != nil {
		return fmt.Errorf("open container netns: %w", err)
	}
	defer func() {
		_ = nsHandle.Close() //nolint:errcheck // best-effort ns handle close
	}()
	handle, err := netlink.NewHandleAt(nsHandle)
	if err != nil {
		return fmt.Errorf("netlink handle at container netns: %w", err)
	}
	defer func() { handle.Close() }()
	link, err := handle.LinkByName(dev)
	if err != nil {
		return fmt.Errorf("link %s in container netns: %w", dev, err)
	}
	err = handle.LinkSetUp(link)
	if err != nil {
		return fmt.Errorf("link set up %s in container netns: %w", dev, err)
	}
	err = handle.AddrAdd(link, addr)
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("addr add %s dev %s in container netns: %w", addr, dev, err)
	}
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Gw:        gateway,
	}
	err = handle.RouteAdd(route)
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("route add default via %s dev %s: %w", gateway, dev, err)
	}
	return nil
}

// bridgeGateway derives the bridge gateway address from a
// container CIDR: the .1 address of its /24 (see CreateBridge).
func bridgeGateway(ipCIDR string) (net.IP, error) {
	addr, ok := parsePoolAddr(ipCIDR)
	if !ok {
		return nil, fmt.Errorf("parse container ip %q", ipCIDR)
	}
	b := addr.As4()
	b[3] = 1
	gateway, ok := netip.AddrFromSlice(b[:])
	if !ok {
		return nil, fmt.Errorf("bridge gateway from %q", ipCIDR)
	}
	return net.IP(gateway.AsSlice()), nil
}

// failVeth wraps an interior veth failure with best-effort vethA cleanup.
// A failed cleanup appends its error like the port-mapping path; success
// returns the plain wrapped cause.
func failVeth(op, vethA string, err error) error {
	delErr := DeleteLink(vethA)
	if delErr != nil {
		return fmt.Errorf("%s: %w (cleanup %s: %w)", op, err, vethA, delErr)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// VethEnd selects one end of a veth pair.
type VethEnd string

const (
	// VethA is the host-side end of a veth pair.
	VethA VethEnd = "a"
	// VethB is the container-side end of a veth pair.
	VethB VethEnd = "b"
)

// VethHostName derives the deterministic interface name for one end of a
// workload's veth pair. Names stay within the kernel's 15-character
// IFNAMSIZ limit: "veth-" plus the first 8 characters of the workload ID
// plus the end letter (14 chars for UUID IDs). Short IDs are used whole
// so test and debug names never panic the slice.
func VethHostName(containerID string, whichEnd VethEnd) string {
	short := containerID
	if len(short) > 8 {
		short = short[:8]
	}
	return "veth-" + short + string(whichEnd)
}
