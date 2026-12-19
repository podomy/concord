// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package dds holds the opt-in live DDS gates: two-process self-interop
// and a best-effort CycloneDDS foreign-peer probe.
//
// In-process tests (internal/dataplane/dds) share one address space,
// one clock, and one socket table, so they cannot prove that wire
// bytes survive a real process boundary or that a second operating
// system participant discovers this backend from fresh sockets. These
// gates close that gap:
//
//   - Self-interop (plain and secure): the test spawns the helper
//     binary built from ./cmd/peer as a separate process and pairs it
//     with an in-process concord backend on loopback. The peer must
//     receive the framed payload intact, publish a reply back, and
//     (secure mode) authenticate: SEDP endpoints install only behind
//     the DDS Security handshake, and data protection is SIGN, so a
//     delivered sample proves the crypto path engaged. The backend
//     exports no IsAuthenticated accessor, so delivery plus the peer
//     endpoint check is the authentication evidence available here.
//   - Cyclone foreign peer: a probe that this backend's SPDP alive
//     reaches a real CycloneDDS participant and that the peer's
//     announcement parses back with sane GUID, domain, and lease. The
//     optional data round trip is asymmetric by necessity: concord
//     publishes a framed envelope, not raw CDR, so a python Cyclone
//     reader on a byte-sequence topic asserts the framed marker bytes
//     arrive intact. Type-name cooperation between a raw python type
//     and the ROS type name concord announces is part of what the
//     gate asks, not something it assumes.
//
// Every test skips cleanly unless CONCORD_TESTBED_DDS=1, so plain
// go test ./... never binds the fixed DDS ports or spawns helpers.
// The self-interop gates need no external peer, only loopback UDP
// (multicast receive is best effort in the backend and unicast
// bootstrap carries discovery on one host). Fixed domains keep runs
// apart from other suites: 91 plain, 92 secure, 93 cyclone. The
// tests force CONCORD_DOMAIN_ID empty so an ambient value cannot
// silently move a gate to another domain.
//
// Run the self-interop gates with:
//
//	CONCORD_TESTBED_DDS=1 go test -count=1 -timeout 10m ./testbed/live/dds/
//
// Cyclone peer options, probed in this order:
//
//  1. CONCORD_CYCLONE_PEER=host:port names a unicast SPDP target. The
//     gate multicasts its alive packet and unicasts copies there, then
//     waits for a foreign SPDP announcement on domain 93. The peer
//     process must already be running on that host.
//  2. A running container named concord-cyclone (docker inspect),
//     expected to share the host network so multicast SPDP flows.
//  3. python3 with the cyclonedds module importable. The gate then
//     spawns cyclone_peer.py itself (spdp and data modes).
//
// With none of the three the cyclone tests skip with these
// instructions. There is no maintained eclipse-cyclonedds docker
// image (a pull attempt returns repository-does-not-exist), so the
// committed compose file reuses the ROS Jazzy image weld's testbed
// uses and installs the python module inside it:
//
//	docker compose -f testbed/live/dds/docker-compose.yml --profile cyclone up -d
//	CONCORD_TESTBED_DDS=1 go test -count=1 -timeout 10m ./testbed/live/dds/
//
// That compose path is best effort and unverified end to end: the
// ROS images present locally (testbed-ros-jazzy, osrf/ros jazzy)
// ship without the python cyclonedds module, so the container
// pip-installs it on start and needs network access. The weld ROS
// fleet (rmw_cyclonedds_cpp talkers on allocated domains) remains
// the deeper foreign-peer source; this package deliberately does
// not port weld's domain pool or fleet helpers.
package dds
