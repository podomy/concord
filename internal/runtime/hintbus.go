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

// hintPublishBackoffInitial and hintPublishBackoffMax bound the
// retry pause after a failed hint publish: retries start here and
// double up to the cap. Variables so tests can shrink them instead
// of sleeping through the production values.
var (
	hintPublishBackoffInitial = 50 * time.Millisecond
	hintPublishBackoffMax     = time.Second
)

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

// runHintPublisher forwards queued hints onto every bus. It blocks
// until ctx ends. A failed publish retries with backoff (see
// publishHintWithRetry) instead of dropping: a transient NoRoute or
// timeout at publish time used to lose the hint and leave its
// origin waiting for the ticker. Each publish is bounded by
// hintPublishTimeout and derived from ctx so cancel aborts the wait
// promptly instead of overrunning the drain.
//
// pending is the publisher-local queue of hints pulled from
// publishCh but not yet published (stashed while another hint
// retries). It coalesces to the latest hint per origin and is
// capped at hintPublishQueue distinct origins, so memory stays
// bounded under a retry storm.
func runHintPublisher(
	ctx context.Context,
	logger *logs.Logger,
	backends []bus.Backend,
	publishCh <-chan hints.Hint,
) {
	var pending []hints.Hint
	for {
		if len(pending) == 0 {
			select {
			case <-ctx.Done():
				return
			case h := <-publishCh:
				pending = append(pending, h)
			}
		}
		// Coalesce any burst already queued behind the head hint
		// before publishing, so a newer hint for the head's
		// origin supersedes it without a publish attempt.
		pending = drainHintPublishCh(publishCh, pending, logger)
		h := pending[0]
		pending = pending[1:]
		h, pending = supersedeHint(h, pending)
		if !publishHintWithRetry(ctx, logger, backends, publishCh, &pending, h) {
			return
		}
	}
}

// drainHintPublishCh moves every hint already queued on publishCh
// into pending without blocking, latest per origin. pending is owned
// by the publisher goroutine.
func drainHintPublishCh(publishCh <-chan hints.Hint, pending []hints.Hint, logger *logs.Logger) []hints.Hint {
	for {
		select {
		case h := <-publishCh:
			pending = coalesceHintPending(pending, h, logger)
		default:
			return pending
		}
	}
}

// coalesceHintPending queues h in pending, replacing any queued hint
// for the same origin in place (keeping its queue position), else
// appending while under the cap. A full queue drops h at Debug: the
// newest hint for a distinct origin beyond the cap waits for the
// ticker, like a full publish channel did before.
func coalesceHintPending(pending []hints.Hint, h hints.Hint, logger *logs.Logger) []hints.Hint {
	for i, queued := range pending {
		if queued.Origin == h.Origin {
			pending[i] = h
			return pending
		}
	}
	if len(pending) >= hintPublishQueue {
		logger.Debug("hint publish queue full, dropping hint",
			logs.String("origin", h.Origin.String()),
			logs.String("tip", h.Tip.String()),
		)
		return pending
	}
	return append(pending, h)
}

// supersedeHint replaces h with a newer queued hint for the same
// origin from pending when one exists, dropping h unpublished. A
// superseded hint is not a failure: no log line records it.
func supersedeHint(h hints.Hint, pending []hints.Hint) (hints.Hint, []hints.Hint) {
	for i, queued := range pending {
		if queued.Origin == h.Origin {
			pending = append(pending[:i], pending[i+1:]...)
			return queued, pending
		}
	}
	return h, pending
}

// publishHintWithRetry publishes h on every backend, retrying
// failures with backoff starting at hintPublishBackoffInitial and
// doubling to hintPublishBackoffMax. Backends that already accepted
// h are not republished on retry. While waiting out a backoff, a
// newer hint for h's origin supersedes h silently (the stale hint
// is dropped unpublished, the newer one publishes fresh on all
// backends); hints for other origins stash into *pending,
// latest per origin, for the publisher loop after h. It reports
// false only when ctx ended with h still unpublished (logged at
// Warn as the final drop), telling the caller to stop.
func publishHintWithRetry(
	ctx context.Context,
	logger *logs.Logger,
	backends []bus.Backend,
	publishCh <-chan hints.Hint,
	pending *[]hints.Hint,
	h hints.Hint,
) bool {
	succeeded := make([]bool, len(backends))
	backoff := hintPublishBackoffInitial
	for {
		err := ctx.Err()
		if err != nil {
			warnHintPublishDropped(logger, h, err)
			return false
		}
		if publishHintAttempt(ctx, logger, backends, h, succeeded) {
			return true
		}
		err = ctx.Err()
		if err != nil {
			warnHintPublishDropped(logger, h, err)
			return false
		}
		next, outcome := waitHintRetryBackoff(ctx, logger, publishCh, pending, h, backoff)
		switch outcome {
		case hintWaitEnded:
			return false
		case hintWaitSuperseded:
			h = next
			succeeded = make([]bool, len(backends))
			backoff = hintPublishBackoffInitial
		case hintWaitRetry:
			backoff = min(backoff*2, hintPublishBackoffMax)
		default:
			backoff = min(backoff*2, hintPublishBackoffMax)
		}
	}
}

// warnHintPublishDropped logs the final drop of h at Warn: the only
// drop publishHintWithRetry reports loudly, on context end.
func warnHintPublishDropped(logger *logs.Logger, h hints.Hint, err error) {
	logger.Warn("hint publish dropped, context ended",
		logs.String("origin", h.Origin.String()),
		logs.String("tip", h.Tip.String()),
		logs.Error(err),
	)
}

// publishHintAttempt publishes h once on every backend not yet in
// succeeded, marking successes in place. It reports whether every
// backend has now accepted h. Failures log at Debug: the caller
// retries them with backoff.
func publishHintAttempt(
	ctx context.Context,
	logger *logs.Logger,
	backends []bus.Backend,
	h hints.Hint,
	succeeded []bool,
) bool {
	allOK := true
	for i, backend := range backends {
		if succeeded[i] {
			continue
		}
		pubCtx, cancel := context.WithTimeout(ctx, hintPublishTimeout)
		err := hints.Publish(pubCtx, backend, h)
		cancel()
		if err != nil {
			allOK = false
			logger.Debug("hint publish failed, retrying unless superseded or context ends",
				logs.String("origin", h.Origin.String()),
				logs.String("tip", h.Tip.String()),
				logs.Error(err),
			)
		} else {
			succeeded[i] = true
		}
	}
	return allOK
}

// hintWaitOutcome names how waitHintRetryBackoff ended.
type hintWaitOutcome int

// hintWait outcomes for one backoff wait.
const (
	// hintWaitRetry means the timer fired: retry h.
	hintWaitRetry hintWaitOutcome = iota
	// hintWaitSuperseded means a newer hint for h's origin arrived.
	hintWaitSuperseded
	// hintWaitEnded means ctx ended with h unpublished.
	hintWaitEnded
)

// waitHintRetryBackoff waits out one retry backoff for h. Hints for
// other origins stash into *pending without shortening the wait; a
// hint for h's origin supersedes h at once and returns as the next
// hint. Context end logs the final drop at Warn and reports
// hintWaitEnded.
func waitHintRetryBackoff(
	ctx context.Context,
	logger *logs.Logger,
	publishCh <-chan hints.Hint,
	pending *[]hints.Hint,
	h hints.Hint,
	backoff time.Duration,
) (hints.Hint, hintWaitOutcome) {
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			warnHintPublishDropped(logger, h, err)
			return hints.Hint{}, hintWaitEnded
		case next := <-publishCh:
			if next.Origin == h.Origin {
				return next, hintWaitSuperseded
			}
			*pending = coalesceHintPending(*pending, next, logger)
		case <-timer.C:
			return h, hintWaitRetry
		}
	}
}
