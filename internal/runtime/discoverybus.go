// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"net/netip"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

// attachBusDiscovery opens the dataplane discovery sources: DDS always,
// MQTT when a broker URL is provisioned. A backend that fails to open
// degrades to no candidates from that source instead of failing the
// round. Without a broker the MQTT source stays off: in-memory mode only
// meets in-process peers, which never need memberlist joins. The caller
// defers cleanup: it closes the sources after the run context ends.
func attachBusDiscovery(
	runCtx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	anchors []node.AnchorEntry,
	brokerURL string,
	selfAddr netip.AddrPort,
) ([]peerdiscovery.Resolver, func()) {
	var sources []peerdiscovery.Resolver
	var discovered []*peerdiscovery.BusDiscovery

	dds, err := peerdiscovery.OpenDDSBusDiscovery(runCtx, logger, nodeID, selfAddr, anchors)
	if err != nil {
		logger.Warn("dds discovery unavailable", logs.Error(err))
	} else {
		sources = append(sources, dds)
		discovered = append(discovered, dds)
	}

	if brokerURL == "" {
		logger.Debug("mqtt discovery off, no broker provisioned")
	} else {
		mqtt, err := peerdiscovery.OpenMQTTBusDiscovery(runCtx, logger, nodeID, selfAddr, brokerURL)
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
	}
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
