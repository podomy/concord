// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/dataplane/dds"
	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

// hintPublishQueue caps queued outgoing hints. A full queue drops,
// the ticker still converges.
const hintPublishQueue = 64

// hintPublishTimeout bounds one hint publish on the bus.
const hintPublishTimeout = 2 * time.Second

// openHintBackend joins the DDS bus for pull hints with the hint
// plane's identity. It reports an error when discovery cannot join,
// and the caller falls back to the ticker alone - or fails startup
// when Secure DDS is configured, so a secure misconfiguration never
// silently downgrades to ticker-only hints. Scoping mirrors the
// discovery plane so both meet the same peers; see
// peerdiscovery.OpenDDSBackend.
func openHintBackend(ctx context.Context, participant string, anchors []node.AnchorEntry, ddsSecurity *node.DDSSecurityConfig) (bus.Backend, error) {
	security := peerdiscovery.SecurityForPlane(ddsSecurity, peerdiscovery.DDSPlaneHint)
	backend, err := peerdiscovery.OpenDDSBackend(ctx, participant, anchors, security)
	if err != nil {
		return nil, fmt.Errorf("open hint backend: %w", err)
	}
	return backend, nil
}

// openHintMQTTBackend joins the MQTT bus for pull hints. An empty
// broker URL selects in-memory mode, which the caller never asks for:
// attachHintBus only opens MQTT when a broker is provisioned.
func openHintMQTTBackend(ctx context.Context, participant, brokerURL string) (bus.Backend, error) {
	backend, err := peerdiscovery.OpenMQTTBackend(ctx, participant, brokerURL)
	if err != nil {
		return nil, fmt.Errorf("open hint mqtt backend: %w", err)
	}
	return backend, nil
}

// Opener seams for attach tests: production attaches the real
// openers, tests stub them to prove the secure plane never opens
// the plain MQTT plane.
var (
	openHintBackendFn     = openHintBackend
	openHintMQTTBackendFn = openHintMQTTBackend
)

// startHintBus publishes local journal events as hints and relays bus
// hints into hintCh for the pull loop. An empty backend list disables
// hints and returns nil. The observer is set before background loops
// start and cleared by the caller after they drain.
func startHintBus(
	runCtx context.Context,
	logger *logs.Logger,
	backends []bus.Backend,
	bg *sync.WaitGroup,
) <-chan hints.Hint {
	if len(backends) == 0 {
		return nil
	}
	publishCh := make(chan hints.Hint, hintPublishQueue)
	hintCh := hints.NewChannel()
	journalview.SetHintObserver(func(event journal.Event) {
		h := hints.Hint{Origin: event.NodeID, Tip: event.ID}
		select {
		case publishCh <- h:
		default:
		}
	})
	goBackground(bg, func() {
		runHintPublisher(runCtx, logger, backends, publishCh)
	})
	for _, backend := range backends {
		goBackground(bg, func() {
			hints.RunRelay(runCtx, logger, backend, hintCh)
		})
	}
	return hintCh
}

// attachHintBus opens the hint backends and starts the hint loops: DDS
// always, MQTT when a broker is provisioned. Every attached backend
// failure degrades independently; total failure degrades to ticker only
// with a warn, returning nil channel and a no-op cleanup. The caller
// defers cleanup: it runs after the background loops drain, closing
// the backends while nothing uses them and clearing the observer.
//
// One exception: when Secure DDS is configured, a DDS construction
// failure (missing files, bad certs) is fatal and returned as an
// error for the caller to fail startup on. Silently degrading a
// node the operator configured as secure to ticker-only hints would
// hide the misconfiguration, so no fallback runs in that case.
//
// A second secure rule: while Secure DDS is active the plain MQTT
// plane never opens, even with a broker provisioned, because hints
// over plain MQTT would leak the plane the secure DDS backend
// exists to protect. The DDS backend alone carries hints then.
//
// The returned DDS backend is the hint plane's own backend (nil
// when it never opened): attachDaemonBuses reads its secure GUID
// prefix for the per-plane collision check. Ownership stays with
// the returned cleanup, which closes every attached backend.
func attachHintBus(
	runCtx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	anchors []node.AnchorEntry,
	brokerURL string,
	ddsSecurity *node.DDSSecurityConfig,
	bg *sync.WaitGroup,
) (<-chan hints.Hint, func(), bus.Backend, error) {
	participant := "concord-" + nodeID.String()
	var backends []bus.Backend
	dds, err := openHintBackendFn(runCtx, participant, anchors, ddsSecurity)
	if err != nil {
		if ddsSecurity.Active() {
			logger.Error("secure dds hint bus unavailable; failing startup", logs.Error(err))
			return nil, func() {}, nil, fmt.Errorf("attach secure dds hint bus: %w", err)
		}
		logger.Warn("dds hint bus unavailable", logs.Error(err))
	} else {
		backends = append(backends, dds)
	}
	switch {
	case brokerURL == "":
		logger.Debug("mqtt hint bus off, no broker provisioned")
	case ddsSecurity.Active():
		logger.Info("secure DDS active; MQTT plain plane disabled")
	default:
		mqtt, err := openHintMQTTBackendFn(runCtx, participant, brokerURL)
		if err != nil {
			logger.Warn("mqtt hint bus unavailable", logs.Error(err))
		} else {
			backends = append(backends, mqtt)
		}
	}
	if len(backends) == 0 {
		logger.Warn("hint bus unavailable, ticker only")
		return nil, func() {}, dds, nil
	}
	hintCh := startHintBus(runCtx, logger, backends, bg)
	return hintCh, func() {
		journalview.ClearHintObserver()
		for _, backend := range backends {
			err := backend.Close()
			if err != nil {
				logger.Warn("close hint backend", logs.Error(err))
			}
		}
	}, dds, nil
}

// attachDaemonBuses attaches both DDS planes (hints and discovery)
// with their per-plane Secure DDS identities. On error the returned
// cleanups are still valid - a no-op where nothing opened - so the
// caller defers both, drains via abort, and fails startup.
//
// When both planes are secure and their certificate-derived GUID
// prefixes are equal, the planes would collide on the wire under
// one participant identity, so startup fails here on the same fatal
// path as a secure construction failure.
func attachDaemonBuses(
	runCtx context.Context,
	logger *logs.Logger,
	nodeConfig *node.NodeConfig,
	localAddr netip.AddrPort,
	bg *sync.WaitGroup,
) (<-chan hints.Hint, func(), []peerdiscovery.Resolver, func(), error) {
	hintCh, cleanupHints, hintDDS, err := attachHintBus(runCtx, logger, nodeConfig.ID, nodeConfig.Anchors, nodeConfig.MQTTBroker, nodeConfig.DDSSecurity, bg)
	if err != nil {
		return nil, cleanupHints, nil, func() {}, fmt.Errorf("attach hint bus: %w", err)
	}
	busSources, cleanupDiscovery, err := attachBusDiscovery(runCtx, logger, nodeConfig.ID, nodeConfig.Anchors, nodeConfig.MQTTBroker, nodeConfig.DDSSecurity, localAddr)
	if err != nil {
		return hintCh, cleanupHints, nil, cleanupDiscovery, fmt.Errorf("attach bus discovery: %w", err)
	}
	hintPrefix, hintSecure := secureGUIDPrefixOf(hintDDS)
	discoveryPrefix, discoverySecure := discoverySecureGUIDPrefix(busSources)
	err = checkSecurePrefixCollision(hintPrefix, hintSecure, discoveryPrefix, discoverySecure)
	if err != nil {
		logger.Error("secure dds plane GUID prefix collision; failing startup", logs.Error(err))
		return hintCh, cleanupHints, busSources, cleanupDiscovery, fmt.Errorf("attach daemon buses: %w", err)
	}
	return hintCh, cleanupHints, busSources, cleanupDiscovery, nil
}

// errSecureGUIDPrefixCollision marks two secure planes sharing one
// certificate-derived GUID prefix.
var errSecureGUIDPrefixCollision = errors.New("secure dds planes share one GUID prefix")

// secureGUIDPrefixOf returns the certificate-derived GUID prefix of
// one bus backend when it is a secure DDS backend.
//
// Nil, tolerance, and non-DDS backends report false: no secure
// identity is installed on them, so they cannot collide.
func secureGUIDPrefixOf(backend bus.Backend) ([12]byte, bool) {
	if backend == nil {
		return [12]byte{}, false
	}

	secure, ok := backend.(*dds.Backend)
	if !ok || secure == nil {
		return [12]byte{}, false
	}

	return secure.SecureGUIDPrefix()
}

// checkSecurePrefixCollision refuses startup when both DDS planes
// are secure under the same certificate-derived GUID prefix.
//
// Two backends sharing one identity certificate derive the same
// prefix and would announce as one participant on the wire, so
// equality under both-secure is fatal. Either plane unset, or two
// distinct prefixes, passes.
func checkSecurePrefixCollision(hintPrefix [12]byte, hintSecure bool, discoveryPrefix [12]byte, discoverySecure bool) error {
	if !hintSecure || !discoverySecure {
		return nil
	}

	if hintPrefix == discoveryPrefix {
		return fmt.Errorf("hint and discovery planes both derive GUID prefix %x from one identity certificate: %w", hintPrefix, errSecureGUIDPrefixCollision)
	}

	return nil
}

// runHintPublisher forwards queued hints onto every bus. It blocks until
// ctx ends. A failed publish on one backend never blocks the others and
// drops quietly, the ticker still converges. Each publish is bounded by
// hintPublishTimeout and derived from ctx so cancel aborts the wait
// promptly instead of overrunning the drain.
func runHintPublisher(
	ctx context.Context,
	logger *logs.Logger,
	backends []bus.Backend,
	publishCh <-chan hints.Hint,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case h := <-publishCh:
			for _, backend := range backends {
				pubCtx, cancel := context.WithTimeout(ctx, hintPublishTimeout)
				err := hints.Publish(pubCtx, backend, h)
				cancel()
				if err != nil {
					logger.Debug("hint publish failed", logs.Error(err))
				}
			}
		}
	}
}
