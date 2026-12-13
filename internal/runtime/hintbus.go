// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
)

// hintPublishQueue caps queued outgoing hints. A full queue drops,
// the ticker still converges.
const hintPublishQueue = 64

// hintPublishTimeout bounds one hint publish on the bus.
const hintPublishTimeout = 2 * time.Second

// openHintBackend joins the Concord bus for pull hints. It reports an
// error when discovery cannot join, and the caller falls back to the
// ticker alone. Discovery is scoped to localhost when no anchors exist.
// With anchors the first anchor IP becomes the DDS unicast peer so SPDP
// plus later traffic fan out to that host in addition to loopback.
func openHintBackend(ctx context.Context, participant string, anchors []node.AnchorEntry) (bus.Backend, error) {
	cfg := bus.DefaultDDSConfig()
	cfg.Range = bus.DiscoveryRangeLocalhost
	if host := hintPeerHost(anchors); host != "" {
		cfg.PeerAddress = host
	}
	info := bus.DiscoveryInfo{
		ParticipantName: participant,
		DomainID:        cfg.DomainID,
		Range:           cfg.Range,
	}
	backend, err := bus.OpenDDS(ctx, cfg, info)
	if err != nil {
		return nil, fmt.Errorf("open hint backend: %w", err)
	}
	return backend, nil
}

// openHintMQTTBackend joins the MQTT bus for pull hints. An empty
// broker URL selects in-memory mode, which the caller never asks for:
// attachHintBus only opens MQTT when a broker is provisioned.
func openHintMQTTBackend(ctx context.Context, participant, brokerURL string) (bus.Backend, error) {
	cfg := bus.DefaultMQTTConfig()
	cfg.BrokerURL = brokerURL
	info := bus.DiscoveryInfo{
		ParticipantName: participant,
		DomainID:        0,
		Range:           bus.DiscoveryRangeLocalhost,
	}
	backend, err := bus.OpenMQTT(ctx, cfg, info)
	if err != nil {
		return nil, fmt.Errorf("open hint mqtt backend: %w", err)
	}
	return backend, nil
}

// hintPeerHost returns the first valid anchor IP for DDS unicast.
//
// It returns empty when no anchors exist so the backend stays
// loopback only.
func hintPeerHost(anchors []node.AnchorEntry) string {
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
	journalview.SetNotify(func(event journal.Event) {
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
func attachHintBus(
	runCtx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	anchors []node.AnchorEntry,
	brokerURL string,
	bg *sync.WaitGroup,
) (<-chan hints.Hint, func()) {
	participant := "concord-" + nodeID.String()
	var backends []bus.Backend
	dds, err := openHintBackend(runCtx, participant, anchors)
	if err != nil {
		logger.Warn("dds hint bus unavailable", logs.Error(err))
	} else {
		backends = append(backends, dds)
	}
	if brokerURL == "" {
		logger.Debug("mqtt hint bus off, no broker provisioned")
	} else if mqtt, err := openHintMQTTBackend(runCtx, participant, brokerURL); err != nil {
		logger.Warn("mqtt hint bus unavailable", logs.Error(err))
	} else {
		backends = append(backends, mqtt)
	}
	if len(backends) == 0 {
		logger.Warn("hint bus unavailable, ticker only")
		return nil, func() {}
	}
	hintCh := startHintBus(runCtx, logger, backends, bg)
	return hintCh, func() {
		journalview.ClearNotify()
		for _, backend := range backends {
			err := backend.Close()
			if err != nil {
				logger.Warn("close hint backend", logs.Error(err))
			}
		}
	}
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
