// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"fmt"

	"github.com/podomy/concord/internal/dataplane/bus"
	nodepackage "github.com/podomy/concord/internal/node"
)

// FirstAnchorHost returns the first valid non-loopback anchor IP for DDS
// unicast, or empty when no anchors exist and the backend stays loopback
// only. Hints and discovery share it so both planes meet the same peers.
func FirstAnchorHost(anchors []nodepackage.AnchorEntry) string {
	for _, a := range anchors {
		if !a.Addr.IsValid() {
			continue
		}
		ip := a.Addr.Addr()
		if !ip.IsValid() {
			continue
		}
		if ip.IsLoopback() {
			continue
		}
		return ip.String()
	}
	return ""
}

// AnchorHosts returns every valid non-loopback anchor IP in config
// order, deduplicated. Empty means no anchors exist and backends stay
// loopback only. Hints and discovery share it so both planes seed the
// same initial peer set.
func AnchorHosts(anchors []nodepackage.AnchorEntry) []string {
	seen := make(map[string]struct{}, len(anchors))
	var out []string
	for _, entry := range anchors {
		if !entry.Addr.IsValid() {
			continue
		}
		ip := entry.Addr.Addr()
		if !ip.IsValid() {
			continue
		}
		if ip.IsLoopback() {
			continue
		}
		host := ip.String()
		_, dup := seen[host]
		if dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// DDSPlane names one of the daemon's two DDS backends. The planes
// are separate backends, so each needs its own identity cert: two
// PeerConfigs sharing one cert derive the same GUID prefix and
// collide.
type DDSPlane int

// DDS planes, one per daemon backend.
const (
	// DDSPlaneDiscovery is the dataplane discovery backend.
	DDSPlaneDiscovery DDSPlane = iota
	// DDSPlaneHint is the pull-hint backend.
	DDSPlaneHint
)

// SecurityForPlane maps the daemon Secure DDS config to one plane's
// DDS security config. A nil or disabled config yields the zero
// config (tolerance, byte-identical to today). Otherwise the plane
// gets its own cert/key pair and the shared CA, governance,
// permissions, and CRL paths; the single shared CA fills both the
// identity-CA and permissions-CA slots.
func SecurityForPlane(config *nodepackage.DDSSecurityConfig, plane DDSPlane) bus.DDSSecurityConfig {
	if !config.Active() {
		return bus.DDSSecurityConfig{}
	}
	crt, key := config.CertPath, config.KeyPath
	if plane == DDSPlaneHint {
		crt, key = config.HintCertPath, config.HintKeyPath
	}
	return bus.DDSSecurityConfig{
		Enabled:                 true,
		IdentityCertificatePath: crt,
		IdentityPrivateKeyPath:  key,
		IdentityCAPath:          config.IdentityCAPath,
		PermissionsCAPath:       config.IdentityCAPath,
		GovernancePath:          config.GovernancePath,
		PermissionsDocumentPath: config.PermissionsDocumentPath,
		CRLPath:                 config.CRLPath,
	}
}

// buildDDSOpenConfig builds the PeerConfig every daemon DDS backend
// opens with: localhost scope, anchor unicast when anchors exist,
// and the caller's per-plane security config. The first anchor host
// rides PeerAddress and the remaining anchor hosts ride
// PeerAddresses, so bootstrap probes and guided fanout reach every
// configured anchor instead of only the first.
func buildDDSOpenConfig(anchors []nodepackage.AnchorEntry, security bus.DDSSecurityConfig) bus.DDSConfig {
	cfg := bus.DefaultDDSConfig()
	cfg.Range = bus.DiscoveryRangeLocalhost
	cfg.Security = security
	hosts := AnchorHosts(anchors)
	if len(hosts) > 0 {
		cfg.PeerAddress = hosts[0]
		cfg.PeerAddresses = hosts[1:]
	}
	return cfg
}

// OpenDDSBackend opens one DDS backend scoped to localhost, plus anchor
// unicast when anchors exist. Discovery is scoped the same way for every
// caller so all planes meet the same peers. Security is the caller's
// per-plane config (see SecurityForPlane); zero keeps tolerance mode.
func OpenDDSBackend(ctx context.Context, participant string, anchors []nodepackage.AnchorEntry, security bus.DDSSecurityConfig) (bus.Backend, error) {
	cfg := buildDDSOpenConfig(anchors, security)
	info := bus.DiscoveryInfo{
		ParticipantName: participant,
		DomainID:        cfg.DomainID,
		Range:           cfg.Range,
	}
	backend, err := bus.OpenDDS(ctx, cfg, info)
	if err != nil {
		return nil, fmt.Errorf("open dds backend: %w", err)
	}
	return backend, nil
}

// OpenMQTTBackend opens one MQTT backend for the given broker URL. An
// empty URL selects in-memory mode; callers skip MQTT when they need
// off-process peers and no broker is provisioned.
func OpenMQTTBackend(ctx context.Context, participant, brokerURL string) (bus.Backend, error) {
	cfg := bus.DefaultMQTTConfig()
	cfg.BrokerURL = brokerURL
	info := bus.DiscoveryInfo{
		ParticipantName: participant,
		DomainID:        0,
		Range:           bus.DiscoveryRangeLocalhost,
	}
	backend, err := bus.OpenMQTT(ctx, cfg, info)
	if err != nil {
		return nil, fmt.Errorf("open mqtt backend: %w", err)
	}
	return backend, nil
}
