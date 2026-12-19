// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

// Opener seams for attach tests: production attaches the real
// openers, tests stub them to prove the secure plane never opens
// the plain MQTT plane.
var (
	openDDSBusDiscoveryFn  = peerdiscovery.OpenDDSBusDiscovery
	openMQTTBusDiscoveryFn = peerdiscovery.OpenMQTTBusDiscovery
)

// attachBusDiscovery opens the dataplane discovery sources: DDS always
// (with the discovery plane's Secure DDS identity when configured),
// MQTT when a broker URL is provisioned. A backend that fails to open
// degrades to no candidates from that source instead of failing the
// round. Without a broker the MQTT source stays off: in-memory mode only
// meets in-process peers, which never need memberlist joins. The caller
// defers cleanup: it closes the sources after the run context ends.
//
// One exception: when Secure DDS is configured, a DDS construction
// failure (missing files, bad certs) is fatal and returned as an
// error for the caller to fail startup on, so a secure
// misconfiguration never silently downgrades the node to insecure
// discovery sources.
//
// A second secure rule: while Secure DDS is active the plain MQTT
// source never opens, even with a broker provisioned, because
// discovery candidates over plain MQTT would leak the plane the
// secure DDS source exists to protect. The DDS source alone
// resolves candidates then.
func attachBusDiscovery(
	runCtx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	anchors []node.AnchorEntry,
	brokerURL string,
	ddsSecurity *node.DDSSecurityConfig,
	selfAddr netip.AddrPort,
) ([]peerdiscovery.Resolver, func(), error) {
	var sources []peerdiscovery.Resolver
	var discovered []*peerdiscovery.BusDiscovery

	security := peerdiscovery.SecurityForPlane(ddsSecurity, peerdiscovery.DDSPlaneDiscovery)
	dds, err := openDDSBusDiscoveryFn(runCtx, logger, nodeID, selfAddr, anchors, security)
	if err != nil {
		if ddsSecurity.Active() {
			logger.Error("secure dds discovery unavailable; failing startup", logs.Error(err))
			return nil, func() {}, fmt.Errorf("attach secure dds discovery: %w", err)
		}
		logger.Warn("dds discovery unavailable", logs.Error(err))
	} else {
		sources = append(sources, dds)
		discovered = append(discovered, dds)
	}

	switch {
	case brokerURL == "":
		logger.Debug("mqtt discovery off, no broker provisioned")
	case ddsSecurity.Active():
		logger.Info("secure DDS active; MQTT plain plane disabled")
	default:
		mqtt, err := openMQTTBusDiscoveryFn(runCtx, logger, nodeID, selfAddr, brokerURL)
		if err != nil {
			logger.Warn("mqtt discovery unavailable", logs.Error(err))
		} else {
			sources = append(sources, mqtt)
			discovered = append(discovered, mqtt)
		}
	}

	return sources, func() {
		for _, bd := range discovered {
			err := bd.Close()
			if err != nil {
				logger.Warn("close discovery source", logs.Error(err))
			}
		}
	}, nil
}

// discoverySecureGUIDPrefix returns the secure GUID prefix of the
// first discovery source that carries one.
//
// Sources without a secure DDS backend (tolerance DDS, MQTT) report
// no prefix and the scan continues. False means no discovery plane
// is secure, so no plane collision is possible.
func discoverySecureGUIDPrefix(sources []peerdiscovery.Resolver) ([12]byte, bool) {
	for _, src := range sources {
		prefixer, ok := src.(interface{ SecureGUIDPrefix() ([12]byte, bool) })
		if !ok {
			continue
		}

		prefix, secure := prefixer.SecureGUIDPrefix()
		if secure {
			return prefix, true
		}
	}

	return [12]byte{}, false
}

// selfEndpointTracker is implemented by discovery sources that track our
// endpoint across rounds. The discovery loop pushes the current
// memberlist address before resolving so a changed address propagates
// without a restart.
type selfEndpointTracker interface {
	UpdateSelfAddr(netip.AddrPort)
}

// collectBusCandidates collects join candidates from the dataplane
// sources. Each source fails independently with a debug note, exactly
// like mDNS: a down data plane must never stall anchor-based joins.
// Sources tracking our endpoint observe the round's local address first.
func collectBusCandidates(
	ctx context.Context,
	logger *logs.Logger,
	localAddress netip.AddrPort,
	discoverySources []peerdiscovery.Resolver,
) []netip.AddrPort {
	var out []netip.AddrPort
	for _, src := range discoverySources {
		updater, ok := src.(selfEndpointTracker)
		if ok {
			updater.UpdateSelfAddr(localAddress)
		}
		addrs, err := src.Resolve(ctx)
		if err != nil {
			logger.Debug("bus discovery resolve failed", logs.Error(err))
			continue
		}
		out = append(out, addrs...)
	}
	return out
}
