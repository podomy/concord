// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/peerdiscovery"
)

const (
	// DefaultWGPort is the default UDP port for WireGuard overlay mesh tunnels.
	DefaultWGPort = 51820

	// wgInterfacePrefix is the prefix used for dynamic WireGuard interface names.
	wgInterfacePrefix = "wg-"
)

// Key holds a WireGuard base64-encoded private and public key pair.
type Key struct {
	Private string
	Public  string
}

// WGInterfaceName computes a deterministic interface name for a peer UUID
// that conforms to Linux's 15-character IFNAMSIZ limit (e.g., "wg-a1b2c3d4e5f6").
// Twelve hex digits (48 bits) keep collisions negligible at fleet scale.
func WGInterfaceName(id uuid.UUID) string {
	hexID := strings.ReplaceAll(id.String(), "-", "")
	return fmt.Sprintf("%s%s", wgInterfacePrefix, hexID[:12])
}

// isConcordWGName reports whether name matches a Concord-managed
// WireGuard interface: the wg- prefix plus 8 (legacy) or 12 (current)
// hex digits. Teardown only ever deletes interfaces matching this
// pattern, never foreign wg-* devices.
func isConcordWGName(name string) bool {
	rest, ok := strings.CutPrefix(name, wgInterfacePrefix)
	if !ok || (len(rest) != 8 && len(rest) != 12) {
		return false
	}
	for _, c := range rest {
		isHex := c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
		if !isHex {
			return false
		}
	}
	return true
}

// EnsureWGKeys reads or generates persistent WireGuard keys under the config root wireguard/wg.key.
//
// A present key file must be mode 0600 or stricter: fail closed on group or
// other access, matching gossip key and ca.key handling. A corrupt file
// fails closed and is left in place, never regenerated: overwriting would
// silently break pins and the WG mesh. Only a missing file generates a key.
func EnsureWGKeys() (Key, error) {
	root, err := configdir.Dir()
	if err != nil {
		return Key{}, fmt.Errorf("get user config dir: %w", err)
	}

	wgDir := filepath.Join(root, "wireguard")
	err = os.MkdirAll(wgDir, 0o700)
	if err != nil {
		return Key{}, fmt.Errorf("create wireguard dir: %w", err)
	}
	err = ensurePrivateDir(wgDir)
	if err != nil {
		return Key{}, err
	}

	keyPath := filepath.Join(wgDir, "wg.key")
	// O_NOFOLLOW: a symlink planted at the key path must fail closed
	// (ELOOP) instead of redirecting the read or the create outside
	// the wireguard directory.
	keyFile, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // keyPath is within controlled user config dir
	if err == nil {
		return readOpenedWGKey(keyFile, keyPath)
	}
	if !os.IsNotExist(err) {
		return Key{}, fmt.Errorf("open wireguard key %s: %w", keyPath, err)
	}

	privKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return Key{}, fmt.Errorf("generate private key: %w", err)
	}

	// O_EXCL with 0600: never overwrite a key that appeared (or was
	// planted) after the existence check; a racing creator's key
	// wins and this caller reads the winner's file instead of
	// failing (two daemons racing at first boot must converge on
	// one key, not error the loser out).
	newFile, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // keyPath is within controlled user config dir
	if err != nil {
		if os.IsExist(err) {
			return readWGKeyWithRetry(keyPath)
		}
		return Key{}, fmt.Errorf("create wireguard key %s: %w", keyPath, err)
	}
	_, writeErr := newFile.WriteString(privKey.String() + "\n")
	closeErr := newFile.Close()
	if writeErr != nil {
		return Key{}, fmt.Errorf("write wireguard key %s: %w", keyPath, writeErr)
	}
	if closeErr != nil {
		return Key{}, fmt.Errorf("close wireguard key %s: %w", keyPath, closeErr)
	}

	return Key{
		Private: privKey.String(),
		Public:  privKey.PublicKey().String(),
	}, nil
}

// ensurePrivateDir verifies dir is a directory with mode exactly
// 0700, tightening a pre-existing loose mode (MkdirAll does not
// change an existing directory) and re-verifying after the chmod,
// so the key never sits in a group-traversable directory.
func ensurePrivateDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat wireguard dir %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("wireguard dir %s is not a directory", dir)
	}
	if info.Mode().Perm() == 0o700 {
		return nil
	}
	err = os.Chmod(dir, 0o700) //nolint:gosec // directory must be owner-only 0700
	if err != nil {
		return fmt.Errorf("chmod wireguard dir %s: %w", dir, err)
	}
	info, err = os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat wireguard dir %s after chmod: %w", dir, err)
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("wireguard dir %s has mode %04o after chmod: want 0700", dir, info.Mode().Perm())
	}
	return nil
}

// maxWGKeyFileBytes caps an existing key file read: a WireGuard
// private key is 44 base64 characters, so anything past this bound
// is corrupt by construction and never worth loading unbounded into
// memory.
const maxWGKeyFileBytes = 4096

// errWGKeyUnparseable marks key contents that do not parse as a
// private key. An empty or partial file from a racing creator hits
// the same marker, so only this failure retries briefly; a file that
// stays unparseable fails closed through the same marker.
var errWGKeyUnparseable = errors.New("unparseable contents")

// readOpenedWGKey reads the initially opened key file and closes
// it. A racing creator may sit between O_EXCL create and write, so
// an empty or partial file here is the winner gap, not necessarily
// corruption: an unparseable read retries through the bounded read,
// which still fails closed if the file stays corrupt. Definitive
// failures (mode, size, type) do not retry.
func readOpenedWGKey(keyFile *os.File, keyPath string) (Key, error) {
	key, readErr := readExistingWGKey(keyFile, keyPath)
	_ = keyFile.Close() //nolint:errcheck // read-only key descriptor
	if readErr == nil {
		return key, nil
	}
	if !errors.Is(readErr, errWGKeyUnparseable) {
		return Key{}, readErr
	}
	return readWGKeyWithRetry(keyPath)
}

// readWGKeyWithRetry reads an existing key file a racing creator
// may still be writing: the initial-open path can catch it between
// create and write, and the O_EXCL loser path catches the winner in
// the same gap. A parse failure retries briefly before surfacing;
// a genuinely corrupt file still fails closed with its error.
func readWGKeyWithRetry(keyPath string) (Key, error) {
	var lastErr error
	for range 50 {
		keyFile, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // keyPath is within controlled user config dir
		if err != nil {
			if os.IsNotExist(err) {
				lastErr = fmt.Errorf("open wireguard key %s: %w", keyPath, err)
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return Key{}, fmt.Errorf("open wireguard key %s: %w", keyPath, err)
		}
		key, readErr := readExistingWGKey(keyFile, keyPath)
		_ = keyFile.Close() //nolint:errcheck // read-only key descriptor
		if readErr == nil {
			return key, nil
		}
		lastErr = readErr
		time.Sleep(10 * time.Millisecond)
	}
	return Key{}, lastErr
}

// readExistingWGKey validates and parses an opened key file: regular
// file, mode 0600 or stricter, parseable private key, capped size.
// Every failure is returned and the file left untouched.
func readExistingWGKey(keyFile *os.File, keyPath string) (Key, error) {
	info, err := keyFile.Stat()
	if err != nil {
		return Key{}, fmt.Errorf("stat wireguard key %s: %w", keyPath, err)
	}
	if !info.Mode().IsRegular() {
		return Key{}, fmt.Errorf("wireguard key %s is not a regular file", keyPath)
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return Key{}, fmt.Errorf(
			"refusing wireguard key %s with mode %04o: want 0600 (group and others must have no access)",
			keyPath,
			perm,
		)
	}
	data, err := io.ReadAll(io.LimitReader(keyFile, maxWGKeyFileBytes+1))
	if err != nil {
		return Key{}, fmt.Errorf("read wireguard key %s: %w", keyPath, err)
	}
	if len(data) > maxWGKeyFileBytes {
		return Key{}, fmt.Errorf("wireguard key %s exceeds %d bytes: corrupt", keyPath, maxWGKeyFileBytes)
	}
	privKey, err := wgtypes.ParseKey(strings.TrimSpace(string(data)))
	if err != nil {
		return Key{}, fmt.Errorf("wireguard key %s is corrupt: %w: %w", keyPath, errWGKeyUnparseable, err)
	}
	return Key{
		Private: privKey.String(),
		Public:  privKey.PublicKey().String(),
	}, nil
}

// RunTunnelManager continuously reconciles WireGuard overlay tunnels with cluster membership.
func RunTunnelManager(
	ctx context.Context,
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
	nodeID uuid.UUID,
	myKey Key,
	listenPort int,
) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	// Initial sync upon startup.
	err := SyncTunnels(ctx, logger, peerService, nodeID, myKey, listenPort)
	if err != nil {
		logger.Warn("initial wireguard tunnel sync failed", logs.Error(err))
	}

	for {
		select {
		case <-ctx.Done():
			// Clean up all tunnel interfaces on context cancellation / shutdown.
			err := TeardownAllTunnels(logger)
			if err != nil {
				logger.Warn("teardown tunnels failed", logs.Error(err))
			}
			return
		case <-ticker.C:
			// Periodically synchronize local tunnels with current cluster membership.
			err := SyncTunnels(ctx, logger, peerService, nodeID, myKey, listenPort)
			if err != nil {
				logger.Warn("wireguard tunnel sync failed", logs.Error(err))
			}
		}
	}
}

// SyncTunnels discovers active cluster peers from memberlist, provisions point-to-point
// WireGuard links for each alive peer, configures routing into their assigned /24 subnets,
// and removes tunnels for departed peers.
func SyncTunnels(
	ctx context.Context,
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
	nodeID uuid.UUID,
	myKey Key,
	listenPort int,
) error {
	if peerService == nil {
		return nil
	}

	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}

	members, err := peerService.Members()
	if err != nil {
		return fmt.Errorf("peer service members: %w", err)
	}

	// 1. Calculate the active peers and their deterministic subnet allocations.
	desired, desiredSubnets := findDesiredPeers(members, nodeID)

	// 2. Delete stale interfaces that belong to departed or failed nodes.
	// 3. Provision or update point-to-point WireGuard links for all desired peers.
	return syncTunnelsWithCleanup(ctx, logger, desired, desiredSubnets, myKey, listenPort, cleanupStaleLinks, syncDesiredTunnels)
}

// syncTunnelsWithCleanup runs stale-link cleanup, then desired-tunnel
// provisioning. A cleanup failure is logged and joined into the
// result instead of aborting the sync: desired tunnels still get
// provisioned this round, and the caller sees the cleanup failure
// alongside any provisioning failure rather than mistaking a
// partially converged mesh for a clean one. With no desired tunnels
// the cleanup failure is the whole result.
func syncTunnelsWithCleanup(
	ctx context.Context,
	logger *logs.Logger,
	desired map[string]peerdiscovery.Node,
	desiredSubnets map[string]int,
	myKey Key,
	listenPort int,
	cleanup func(map[string]peerdiscovery.Node, *logs.Logger) error,
	syncFn func(context.Context, *logs.Logger, map[string]peerdiscovery.Node, map[string]int, Key, int) error,
) error {
	cleanupErr := cleanup(desired, logger)
	if cleanupErr != nil {
		logger.Warn("cleanup stale wireguard links failed, continuing to sync desired tunnels", logs.Error(cleanupErr))
	}
	if len(desired) == 0 {
		return cleanupErr
	}
	syncErr := syncFn(ctx, logger, desired, desiredSubnets, myKey, listenPort)
	return errors.Join(cleanupErr, syncErr) //nolint:wrapcheck // Join preserves each wrapped cause by construction
}

// findDesiredPeers evaluates cluster members, sorts them deterministically by node UUID,
// and filters for alive remote peers that have published a WireGuard public key.
// It returns a mapping of interface names to peer nodes and their corresponding /24 subnet indices
// which is just an integer which gets used later.
func findDesiredPeers(members []peerdiscovery.Node, nodeID uuid.UUID) (map[string]peerdiscovery.Node, map[string]int) {
	// Sort in ascending order.
	sort.Slice(members, func(i, j int) bool {
		return members[i].ID.String() < members[j].ID.String()
	})

	desired := make(map[string]peerdiscovery.Node)
	desiredSubnets := make(map[string]int)

	for idx, m := range members {
		// Ignore self, nodes without a WireGuard public key, or non-alive nodes.
		if m.ID == nodeID || m.Metadata.WireGuardPublicKey == "" || m.State != peerdiscovery.NodeStateAlive {
			continue
		}
		ifName := WGInterfaceName(m.ID)
		desired[ifName] = m
		desiredSubnets[ifName] = idx
	}

	return desired, desiredSubnets
}

// cleanupStaleLinks enumerates all host network interfaces with the "wg-" prefix and deletes
// any links that do not correspond to an active desired cluster peer.
// Deletion failures are collected (joined) and returned so a partially
// stale cleanup is visible to the sync caller, mirroring
// syncDesiredTunnels; the loop continues past each failure so every
// other stale link is still attempted.
func cleanupStaleLinks(desired map[string]peerdiscovery.Node, logger *logs.Logger) error {
	return cleanupStaleLinksWith(desired, logger, netlink.LinkList, netlink.LinkDel)
}

// cleanupStaleLinksWith is cleanupStaleLinks with injectable link
// enumeration/deletion for tests.
func cleanupStaleLinksWith(desired map[string]peerdiscovery.Node, logger *logs.Logger, listLinks func() ([]netlink.Link, error), deleteLink func(netlink.Link) error) error {
	links, err := listLinks()
	if err != nil {
		return fmt.Errorf("list network links: %w", err)
	}

	var errs []error
	for _, link := range links {
		name := link.Attrs().Name
		if !isConcordWGName(name) {
			continue
		}
		// Name-only ownership is not enough: a foreign device squatting
		// on a Concord-shaped name is left alone, never deleted.
		_, isWG := link.(*netlink.Wireguard)
		if !isWG {
			logger.Warn("wireguard-named link is not a wireguard device, skipping", logs.String("link", name), logs.String("type", fmt.Sprintf("%T", link)))
			continue
		}
		// If the link is not in the desired set, remove it from the system.
		_, isDesired := desired[name]
		if !isDesired {
			delErr := deleteLink(link)
			if delErr != nil {
				logger.Warn("failed to delete stale wireguard link", logs.String("link", name), logs.Error(delErr))
				errs = append(errs, fmt.Errorf("delete stale wireguard link %s: %w", name, delErr))
			} else {
				logger.Info("removed wireguard link", logs.String("link", name))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) //nolint:wrapcheck // Join preserves each wrapped cause by construction
	}
	return nil
}

// syncDesiredTunnels provisions, binds, and configures kernel WireGuard devices and routes
// for all desired cluster peers.
func syncDesiredTunnels(
	ctx context.Context,
	logger *logs.Logger,
	desired map[string]peerdiscovery.Node,
	desiredSubnets map[string]int,
	myKey Key,
	listenPort int,
) error {
	wgClient, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl new: %w", err)
	}
	defer wgClient.Close() //nolint:errcheck // best-effort client close

	privKey, err := wgtypes.ParseKey(myKey.Private)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	if listenPort <= 0 {
		listenPort = DefaultWGPort
	}

	// Reconcile each individual peer tunnel. Failures are collected
	// and returned (joined) so the caller logs a failed sync instead
	// of mistaking a partially converged mesh for a clean one.
	var errs []error
	for ifName, peer := range desired {
		peerIdx := desiredSubnets[ifName]
		tunnelErr := syncSingleTunnel(ctx, wgClient, ifName, peer, peerIdx, privKey, listenPort)
		if tunnelErr != nil {
			logger.Error("failed to sync wireguard tunnel", logs.String("link", ifName), logs.String("peer_id", peer.ID.String()), logs.Error(tunnelErr))
			errs = append(errs, fmt.Errorf("sync tunnel %s for peer %s: %w", ifName, peer.ID, tunnelErr))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) //nolint:wrapcheck // Join preserves each wrapped cause by construction
	}
	return nil
}

// syncSingleTunnel provisions and configures a single WireGuard point-to-point interface.
func syncSingleTunnel(
	ctx context.Context,
	wgClient *wgctrl.Client,
	ifName string,
	peer peerdiscovery.Node,
	peerIdx int,
	privKey wgtypes.Key,
	listenPort int,
) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}

	peerPubKey, err := wgtypes.ParseKey(peer.Metadata.WireGuardPublicKey)
	if err != nil {
		return fmt.Errorf("parse peer public key %q: %w", peer.Metadata.WireGuardPublicKey, err)
	}

	// Idempotently retrieve or create the WireGuard netlink interface device.
	link, err := getOrCreateWGLink(ifName)
	if err != nil {
		return err
	}

	// Bring the interface up.
	err = netlink.LinkSetUp(link)
	if err != nil {
		return fmt.Errorf("link set up %s: %w", ifName, err)
	}

	// Configure WireGuard device crypto keys, remote UDP endpoint, keepalives, and kernel routes.
	return configureWGTunnelDevice(wgClient, ifName, link, privKey, peerPubKey, peer.Address.Addr(), listenPort, peerIdx)
}

// getOrCreateWGLink searches for an existing interface by name or creates a new WireGuard link.
// An existing same-named device of another type is refused, never
// reconfigured as WireGuard.
func getOrCreateWGLink(ifName string) (netlink.Link, error) {
	link, err := netlink.LinkByName(ifName)
	if err == nil {
		_, isWG := link.(*netlink.Wireguard)
		if !isWG {
			return nil, fmt.Errorf("link %s has type %T, want wireguard", ifName, link)
		}
		return link, nil
	}

	wgLink := &netlink.Wireguard{
		LinkAttrs: netlink.LinkAttrs{Name: ifName},
	}
	err = netlink.LinkAdd(wgLink)
	if err != nil {
		return nil, fmt.Errorf("link add %s: %w", ifName, err)
	}
	// Re-fetch by name: a just-created link struct carries no kernel
	// index, and route installation needs the real one.
	link, err = netlink.LinkByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("link by name %s after add: %w", ifName, err)
	}
	_, isWG := link.(*netlink.Wireguard)
	if !isWG {
		return nil, fmt.Errorf("link %s has type %T, want wireguard", ifName, link)
	}
	return link, nil
}

// configureWGTunnelDevice configures cryptographic keys, peer endpoint, allowed IPs,
// and installs the destination subnet route into the host routing table.
func configureWGTunnelDevice(
	wgClient *wgctrl.Client,
	ifName string,
	link netlink.Link,
	privKey wgtypes.Key,
	peerPubKey wgtypes.Key,
	peerAddr netip.Addr,
	listenPort int,
	peerIdx int,
) error {
	peerUDPAddr := &net.UDPAddr{
		IP:   peerAddr.AsSlice(),
		Port: listenPort,
	}

	// Remote node's assigned /24 workload subnet.
	_, peerSubnetNet, err := net.ParseCIDR(fmt.Sprintf("10.0.%d.0/24", peerIdx))
	if err != nil {
		return fmt.Errorf("parse peer cidr: %w", err)
	}

	cfg := wgtypes.Config{
		PrivateKey:   &privKey,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:         peerPubKey,
				Endpoint:          peerUDPAddr,
				AllowedIPs:        []net.IPNet{*peerSubnetNet},
				ReplaceAllowedIPs: true,
				PersistentKeepaliveInterval: func() *time.Duration {
					d := 25 * time.Second
					return &d
				}(),
			},
		},
	}

	// Apply configuration to the WireGuard device in the kernel.
	err = wgClient.ConfigureDevice(ifName, cfg)
	if err != nil {
		return fmt.Errorf("configure device %s: %w", ifName, err)
	}

	// Install a route directing traffic for the remote subnet into this
	// WireGuard interface, replacing any route the device previously
	// held for a shifted peer subnet and deleting stale overlay
	// routes, so a subnet-index shift never leaves traffic aimed at
	// the peer's old /24. Failures are returned, not logged away.
	err = reconcileWGRoute(link, peerSubnetNet)
	if err != nil {
		return fmt.Errorf("reconcile route on %s: %w", ifName, err)
	}

	return nil
}

// staleWGRoutes returns the existing overlay routes on one device that
// are not the desired route: the device must carry exactly the peer's
// current /24, so any other masked /24 destination inside
// 10.0.0.0/16 (a stale shift target, crossed with another device's
// subnet) is deleted. Host routes (/32), supernets and subnets
// (/25, /16, ...), and routes outside the overlay are never touched:
// only the /24 overlay prefixes this reconciler owns are stale.
// Duplicate destinations collapse to one planned deletion.
func staleWGRoutes(desired netip.Prefix, existing []netip.Prefix) []netip.Prefix {
	desiredMasked := desired.Masked()
	var stale []netip.Prefix
	seen := make(map[netip.Prefix]bool, len(existing))
	for _, dst := range existing {
		if !dst.IsValid() {
			continue
		}
		masked := dst.Masked()
		if masked.Bits() != 24 || !overlayPrefix.Contains(masked.Addr()) {
			continue
		}
		if masked == desiredMasked || seen[masked] {
			continue
		}
		seen[masked] = true
		stale = append(stale, masked)
	}
	return stale
}

// ipNetToPrefix converts a netlink route destination to a masked
// netip prefix. ok is false for nil or non-IPv4 destinations.
func ipNetToPrefix(dst *net.IPNet) (netip.Prefix, bool) {
	if dst == nil || dst.IP == nil {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(dst.IP)
	if !ok || !addr.Is4() {
		return netip.Prefix{}, false
	}
	ones, bits := dst.Mask.Size()
	if bits != 32 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones).Masked(), true
}

// prefixToIPNet converts a masked IPv4 prefix back to a netlink route
// destination.
func prefixToIPNet(prefix netip.Prefix) *net.IPNet {
	addr := prefix.Masked().Addr()
	return &net.IPNet{
		IP:   net.IP(addr.AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), 32),
	}
}

// reconcileWGRoute replaces the desired overlay route on link and
// deletes stale overlay routes the link still carries. Every failure
// is returned wrapped so a partially converged routing table is
// visible to the sync caller, except ESRCH on a stale delete: the
// route is already gone, which is the desired end state.
func reconcileWGRoute(link netlink.Link, desired *net.IPNet) error {
	desiredPrefix, ok := ipNetToPrefix(desired)
	if !ok {
		return fmt.Errorf("desired route %s is not an IPv4 prefix", desired)
	}
	ifName := link.Attrs().Name

	err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       desired,
	})
	if err != nil {
		return fmt.Errorf("route replace %s on %s: %w", desiredPrefix, ifName, err)
	}

	routes, err := netlink.RouteList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list routes on %s: %w", ifName, err)
	}
	var existing []netip.Prefix
	for i := range routes {
		prefix, ok := ipNetToPrefix(routes[i].Dst)
		if ok {
			existing = append(existing, prefix)
		}
	}
	for _, stale := range staleWGRoutes(desiredPrefix, existing) {
		err = netlink.RouteDel(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       prefixToIPNet(stale),
		})
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("delete stale route %s on %s: %w", stale, ifName, err)
		}
	}
	return nil
}

// TeardownAllTunnels removes all Concord-managed WireGuard interfaces.
// Deletion failures are collected (joined) and returned so shutdown
// logs a partial teardown instead of mistaking it for clean; the loop
// continues past each failure so every other link is still attempted.
func TeardownAllTunnels(logger *logs.Logger) error {
	return teardownAllTunnelsWith(logger, netlink.LinkList, netlink.LinkDel)
}

// teardownAllTunnelsWith is TeardownAllTunnels with injectable link
// enumeration/deletion for tests.
func teardownAllTunnelsWith(logger *logs.Logger, listLinks func() ([]netlink.Link, error), deleteLink func(netlink.Link) error) error {
	links, err := listLinks()
	if err != nil {
		return fmt.Errorf("list network links: %w", err)
	}

	var errs []error
	for _, link := range links {
		name := link.Attrs().Name
		_, isWG := link.(*netlink.Wireguard)
		if isConcordWGName(name) && isWG {
			delErr := deleteLink(link)
			if delErr != nil {
				if logger != nil {
					logger.Warn("failed to delete wireguard link during teardown", logs.String("link", name), logs.Error(delErr))
				}
				errs = append(errs, fmt.Errorf("delete wireguard link %s: %w", name, delErr))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) //nolint:wrapcheck // Join preserves each wrapped cause by construction
	}
	return nil
}
