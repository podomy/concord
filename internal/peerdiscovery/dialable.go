// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"net"
	"net/netip"
)

// dialableAddr normalizes a discovered IP and reports whether peers may
// dial it as addr:port. Unmap turns IPv4-mapped IPv6 (::ffff:a.b.c.d)
// into plain IPv4 so the result compares equal with underlay addresses
// elsewhere. Loopback, link-local, unspecified, multicast, zoned IPv6,
// and our overlay range never become Join candidates: mDNS must carry
// underlay addresses, and an overlay address leaks a local bridge. Port
// zero never dials. A valid self drops too so a node never joins
// itself. All three discovery channels (mDNS, bus, future resolvers)
// share this gate so a filtered address cannot re-enter through
// another channel.
func dialableAddr(ip net.IP, port int, self netip.AddrPort) (netip.AddrPort, bool) {
	if port <= 0 || port > 65535 {
		return netip.AddrPort{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, false
	}
	if OverlayPrefix.Contains(addr) {
		return netip.AddrPort{}, false
	}
	out := netip.AddrPortFrom(addr, uint16(port))
	if self.IsValid() && out == self {
		return netip.AddrPort{}, false
	}
	return out, true
}

// dialableAnnounced validates a bus-announced endpoint. It shares the
// mDNS predicate except for loopback: two Concord nodes may share one
// host (and do in every loopback test), so a loopback address naming a
// *remote* node ID is dialable here while mDNS still rejects it.
// Loopback is only plausible when this node itself runs on loopback
// (the same-host deployment signal): on a LAN deployment a bus peer
// announcing 127.0.0.1 for a remote ID would point every node's
// memberlist join at its own loopback services, so it is rejected
// unless self is loopback too. Link-local, unspecified, multicast,
// overlay, zero-port, and self endpoints never enter the table, so a
// hostile bus cannot plant join targets.
func dialableAnnounced(addr, self netip.AddrPort) bool {
	if !addr.IsValid() {
		return false
	}
	ip := addr.Addr().Unmap()
	if !ip.IsValid() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.IsLoopback() {
		if !self.IsValid() || !self.Addr().Unmap().IsLoopback() {
			return false
		}
	}
	if OverlayPrefix.Contains(ip) {
		return false
	}
	if addr.Port() == 0 {
		return false
	}
	return !self.IsValid() || addr != self
}
