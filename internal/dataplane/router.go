// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"
)

// Route maps a topic prefix to a named backend.
type Route struct {
	// Prefix is the topic prefix matched with strings.HasPrefix.
	// Empty matches all topics. On equal-length matches the first
	// route in RouterConfig.Routes wins.
	Prefix string
	// BackendName names the backend receiving matching topics.
	BackendName string
}

// RouterConfig selects a backend per topic by longest prefix match.
type RouterConfig struct {
	// Default names the backend used when no route matches.
	Default string
	// Routes holds prefix to backend mappings.
	Routes []Route
}

// Validate checks structural config without backend existence.
func (c RouterConfig) Validate() error {
	if c.Default == "" {
		return errors.New("dataplane: router default backend name is empty") //nolint:wrapcheck // new error, nothing to wrap
	}

	for i, route := range c.Routes {
		if route.BackendName == "" {
			return fmt.Errorf("dataplane: router route %d has empty backend name", i)
		}
	}

	return nil
}

// Router routes requests across named backends by topic prefix.
//
// TakeBytes races all backends concurrently and returns the first
// available message. Extra messages that win the race together are
// buffered in order for later takes so no sample is dropped.
// Use NewRouter to build one; the zero value is not usable.
type Router struct {
	mu       sync.Mutex
	takeSem  chan struct{}
	joinSem  chan struct{}
	backends map[string]Backend
	order    []string
	cfg      RouterConfig
	// pending buffers simultaneous race winners ahead of later takes.
	// It carries no cap or drop counter by design: every entry is a
	// consumed sample that NoDrops (proof/router.tla) requires be
	// delivered, and takes drain it first. Growth is bounded in
	// practice by simultaneous-win rate: each race adds at most
	// len(order)-1 while each take removes one.
	pending []IncomingMessage
	closed  bool
	joined  bool
	// joinedBackends tracks per-backend join success so a retry
	// after a partial join only calls backends that have not joined
	// yet instead of re-joining the whole fan-out.
	joinedBackends map[string]bool
	// drainDone is closed when the current race generation's late
	// drain finishes. The next take waits on it (under its own ctx)
	// so a delayed simultaneous winner from the prior race is
	// buffered ahead of any sample a fresh race could produce,
	// preserving delivery order. Nil means no drain is running.
	drainDone chan struct{}
	// closeAttempt is non-nil while a Close attempt is in flight.
	// Concurrent closers hold the attempt pointer they waited on
	// and read its err slot directly after done closes, so every
	// waiter reports the outcome of the attempt it actually waited
	// on even if a retry attempt starts and finishes first.
	closeAttempt *routerCloseAttempt
	// joinInfo is the first DiscoveryInfo under which a backend
	// joined successfully, and joinInfoSet marks it stored. Later
	// joins must match its DomainID and Range (see JoinDiscovery).
	joinInfo    DiscoveryInfo
	joinInfoSet bool
	// backendClosed tracks per-backend close success so a retry
	// after a failed backend close only retries the failures.
	backendClosed map[string]bool
}

// routerCloseAttempt carries one Close attempt's outcome to the
// closers waiting on that exact attempt.
type routerCloseAttempt struct {
	// done closes when the attempt finishes.
	done chan struct{}
	// err is the attempt outcome, written before done closes.
	err error
}

// routerTakeResult carries one backend take outcome.
type routerTakeResult struct {
	msg  IncomingMessage
	err  error
	name string
}

// _ asserts Router implements Backend.
var _ Backend = (*Router)(nil)

// checkReady reports whether the router was built by NewRouter.
//
// The zero value is not usable: NewRouter wires the backend map,
// order, and config. Failing loudly here beats silently joining
// nothing and marking a zero router joined.
func (r *Router) checkReady() error {
	if r == nil || r.backends == nil {
		return errors.New("dataplane: router not initialized, use NewRouter") //nolint:wrapcheck // new error, nothing to wrap
	}

	return nil
}

// takeSemaphore returns the take semaphore, creating it lazily.
//
// The zero value has no semaphore; checkReady rejects it before any
// take proceeds, but creating here keeps the helper total.
func (r *Router) takeSemaphore() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.takeSem == nil {
		r.takeSem = make(chan struct{}, 1)
	}

	return r.takeSem
}

// joinSemaphore returns the join semaphore, creating it lazily.
func (r *Router) joinSemaphore() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.joinSem == nil {
		r.joinSem = make(chan struct{}, 1)
	}

	return r.joinSem
}

// acquireRouterSem takes one buffered-1 semaphore or reports ctx.Err.
//
// A caller queued behind an in-flight take or join still honors its
// own context promptly instead of blocking on a mutex past cancel.
func acquireRouterSem(ctx context.Context, sem chan struct{}, op string) (func(), error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("dataplane: router %s context done: %w", op, err)
	}

	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		err := ctx.Err()

		return nil, fmt.Errorf("dataplane: router %s context done: %w", op, err)
	}
}

// NewRouter builds a Router over explicit backends and config.
func NewRouter(backends map[string]Backend, cfg RouterConfig) (*Router, error) {
	err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("dataplane: router invalid config: %w", err)
	}

	if len(backends) == 0 {
		return nil, errors.New("dataplane: router needs at least one backend") //nolint:wrapcheck // new error, nothing to wrap
	}

	_, ok := backends[cfg.Default]
	if !ok {
		return nil, fmt.Errorf("dataplane: router unknown default backend %q", cfg.Default)
	}

	for i, route := range cfg.Routes {
		_, ok := backends[route.BackendName]
		if !ok {
			return nil, fmt.Errorf("dataplane: router route %d unknown backend %q", i, route.BackendName)
		}
	}

	for name, backend := range backends {
		if backend == nil {
			return nil, fmt.Errorf("dataplane: router backend %q is nil", name)
		}
	}

	copied := make(map[string]Backend, len(backends))
	maps.Copy(copied, backends)

	routes := make([]Route, len(cfg.Routes))
	copy(routes, cfg.Routes)

	order := []string{cfg.Default}
	seen := map[string]bool{cfg.Default: true}

	for _, route := range routes {
		if !seen[route.BackendName] {
			seen[route.BackendName] = true
			order = append(order, route.BackendName)
		}
	}

	var extra []string

	for name := range copied {
		if !seen[name] {
			extra = append(extra, name)
		}
	}

	sort.Strings(extra)
	order = append(order, extra...)

	return &Router{
		backends:       copied,
		order:          order,
		cfg:            RouterConfig{Default: cfg.Default, Routes: routes},
		takeSem:        make(chan struct{}, 1),
		joinSem:        make(chan struct{}, 1),
		joinedBackends: make(map[string]bool),
		backendClosed:  make(map[string]bool),
	}, nil
}

// selectBackendName picks the backend name for a topic by longest prefix.
func selectBackendName(cfg RouterConfig, topic string) string {
	name := cfg.Default
	best := -1

	for _, route := range cfg.Routes {
		if strings.HasPrefix(topic, route.Prefix) {
			if len(route.Prefix) > best {
				best = len(route.Prefix)
				name = route.BackendName
			}
		}
	}

	return name
}

// PublishBytes publishes one message via the longest prefix match.
func (r *Router) PublishBytes(ctx context.Context, msg OutgoingMessage) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dataplane: router publish context done: %w", err)
	}

	err = r.checkReady()
	if err != nil {
		return err
	}

	r.mu.Lock()
	closed, joined := r.closed, r.joined
	cfg := r.cfg
	backends := r.backends
	r.mu.Unlock()

	if closed {
		return ErrBackendClosed
	}

	if !joined {
		return ErrNotJoined
	}

	name := selectBackendName(cfg, msg.TopicName)

	target, ok := backends[name]
	if !ok {
		return fmt.Errorf("dataplane: router missing backend %q", name)
	}

	err = target.PublishBytes(ctx, msg)
	if err != nil {
		return fmt.Errorf("dataplane: router publish via %q: %w", name, err)
	}

	return nil
}

// deliverDrained returns one buffered message unless a Close landed
// after the pre-check, in which case the message goes back to the
// head of the queue to preserve order and the take reports the close.
func (r *Router) deliverDrained(msg IncomingMessage) (IncomingMessage, error) {
	r.mu.Lock()
	closedAgain := r.closed
	r.mu.Unlock()

	if closedAgain {
		r.mu.Lock()
		r.pending = append([]IncomingMessage{msg}, r.pending...)
		r.mu.Unlock()

		return IncomingMessage{}, ErrBackendClosed
	}

	return msg, nil
}

// drainPending pops one buffered message when present.
func (r *Router) drainPending() (IncomingMessage, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.pending) == 0 {
		return IncomingMessage{}, false
	}

	msg := r.pending[0]
	r.pending = append(r.pending[:0], r.pending[1:]...)

	return msg, true
}

// bufferPending stores extra race winners for later takes.
func (r *Router) bufferPending(msgs []IncomingMessage) {
	if len(msgs) == 0 {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.pending = append(r.pending, msgs...)
}

// snapshotTakes copies the take order while holding the lock.
//
// The returned backends map is shared, not copied: it is only ever
// populated by NewRouter and never mutated after, so concurrent takes
// read it safely under no lock. Callers must not mutate it.
func (r *Router) snapshotTakes() ([]string, map[string]Backend, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return nil, nil, ErrBackendClosed
	}

	order := append([]string(nil), r.order...)

	return order, r.backends, nil
}

// raceTakes runs one TakeBytes per backend and returns first success.
//
// The caller context bounds the whole race. The first success wins
// immediately without waiting for quiet backends; later simultaneous
// successes drain in the background into pending so no sample is
// dropped. On context end every outstanding outcome is collected and
// successes are buffered before the error returns, so a popped sample
// is never stranded.
func raceTakes(ctx context.Context, r *Router, order []string, backends map[string]Backend) (IncomingMessage, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan routerTakeResult, len(order))

	for _, name := range order {
		go func(target string) {
			msg, err := backends[target].TakeBytes(child)
			if err != nil {
				err = fmt.Errorf("dataplane: router take via %q: %w", target, err)
			}

			results <- routerTakeResult{msg: msg, err: err, name: target}
		}(name)
	}

	remaining := len(order)
	var lastErr error

	for remaining > 0 {
		select {
		case <-ctx.Done():
			return IncomingMessage{}, r.abortRace(ctx, results, remaining)
		case res := <-results:
			remaining--

			if res.err != nil {
				if lastErr == nil {
					lastErr = res.err
				}

				continue
			}

			r.spawnDrainAfterRace(results, remaining)

			return res.msg, nil
		}
	}

	if lastErr != nil {
		return IncomingMessage{}, lastErr
	}

	return IncomingMessage{}, errors.New("dataplane: router has no backends to take from") //nolint:wrapcheck // new error, nothing to wrap
}

// abortRace harvests arrived outcomes, parks stragglers in the
// background, and reports the caller's context error. Successes are
// buffered for later takes so a popped sample is never stranded; the
// caller still gets its context error promptly without waiting for
// quiet backends. A backend error that arrived first does not mask a
// cancellation: the contract promises ctx.Err() on cancellation.
func (r *Router) abortRace(ctx context.Context, results <-chan routerTakeResult, remaining int) error {
	err := ctx.Err()

	for {
		select {
		case res := <-results:
			remaining--

			if res.err == nil {
				r.bufferPending([]IncomingMessage{res.msg})
			}
		default:
			r.spawnDrainAfterRace(results, remaining)

			return fmt.Errorf("dataplane: router take context done: %w", err)
		}
	}
}

// spawnDrainAfterRace starts the late-drain goroutine for a race
// that still has remaining backend outcomes outstanding.
func (r *Router) spawnDrainAfterRace(results <-chan routerTakeResult, remaining int) {
	if remaining <= 0 {
		return
	}

	done := r.beginDrain()
	// Capture the drain timeout on the spawning goroutine: the
	// drain goroutine must never read the package var itself, or a
	// test shrinking/restoring it would race the detached read.
	go r.drainRaceResults(results, remaining, done, routerDrainTimeout)
}

// beginDrain registers a new drain generation and returns its done
// channel. The winning or aborted take itself never waits on it;
// the next take does (see waitForDrain).
func (r *Router) beginDrain() chan struct{} {
	done := make(chan struct{})

	r.mu.Lock()
	r.drainDone = done
	r.mu.Unlock()

	return done
}

// waitForDrain blocks until the prior race generation's drain
// finishes buffering its late successes (or is abandoned after
// routerDrainTimeout, closing its done channel), or ctx ends. Takes
// run serially on the take semaphore and each waits here before
// racing again, so generations never overlap and a delayed
// simultaneous winner from the prior race is delivered ahead of
// anything a fresh race produces.
func (r *Router) waitForDrain(ctx context.Context) error {
	r.mu.Lock()
	done := r.drainDone
	r.mu.Unlock()

	if done == nil {
		return nil
	}

	select {
	case <-ctx.Done():
		err := ctx.Err()

		return fmt.Errorf("dataplane: router take context done: %w", err)
	case <-done:
		return nil
	}
}

// routerDrainTimeout bounds how long a late-result drain may wedge
// the next take. Backends honor ctx by contract, so a drain that
// outlives the race cancellation by this long means a backend is
// ignoring its context; 30 s is a generous bound for a drain that
// normally completes almost instantly once the race context ends.
// Tests shrink it to prove the abandon path.
var routerDrainTimeout = 30 * time.Second

// drainRaceResults buffers late simultaneous successes after the
// winner returns. Errors are ignored: the winning take already
// succeeded. It terminates after count receives or when
// routerDrainTimeout elapses, whichever comes first: on timeout the
// drain is abandoned (done closes so the waiting next take proceeds
// instead of hanging on a context-ignoring backend) and the drain
// goroutine exits. Late results then land in the race results
// channel, which is buffered to len(order), so senders never block
// after the abandon; late successes arriving after the timeout are
// dropped with the channel. On completion or abandon it clears the
// registered drain generation and closes done so the waiting next
// take proceeds. The timeout is captured by the spawner, never
// read here, so shrinking the package var in tests cannot race
// this goroutine.
func (r *Router) drainRaceResults(results <-chan routerTakeResult, count int, done chan struct{}, timeout time.Duration) {
	defer func() {
		r.mu.Lock()
		if r.drainDone == done {
			r.drainDone = nil
		}
		r.mu.Unlock()

		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for range count {
		select {
		case res := <-results:
			if res.err == nil {
				r.bufferPending([]IncomingMessage{res.msg})
			}
		case <-timer.C:
			return
		}
	}
}

// TakeBytes races backends concurrently and returns the first message.
//
// Takes serialize on a context-aware semaphore; concurrent callers
// queue behind the in-flight race but still honor their own ctx
// while waiting. The first winning backend returns immediately;
// late simultaneous successes buffer for later takes. Each take
// first waits for the prior race generation's drain to finish (see
// waitForDrain) so delayed simultaneous winners keep their place
// ahead of fresh-race samples. Cancellation reports ctx.Err and
// buffers arrived successes instead of dropping them; a closed
// router reports ErrBackendClosed even with buffered samples waiting.
func (r *Router) TakeBytes(ctx context.Context) (IncomingMessage, error) {
	// checkReady runs before takeSemaphore: a nil or zero router
	// reports not-initialized like PublishBytes instead of
	// dereferencing a nil receiver acquiring the semaphore.
	err := r.checkReady()
	if err != nil {
		return IncomingMessage{}, err
	}

	releaseTake, err := acquireRouterSem(ctx, r.takeSemaphore(), "take")
	if err != nil {
		return IncomingMessage{}, err
	}

	defer releaseTake()

	r.mu.Lock()
	closed, joined := r.closed, r.joined
	r.mu.Unlock()

	if closed {
		return IncomingMessage{}, ErrBackendClosed
	}

	if !joined {
		return IncomingMessage{}, ErrNotJoined
	}

	err = r.waitForDrain(ctx)
	if err != nil {
		return IncomingMessage{}, err
	}

	// Recheck ctx after the drain wait: cancellation landing while
	// waiting (including a wait that returned via the drain side)
	// must not deliver a pending sample to a dead context. The
	// buffered sample stays pending for a later live take.
	err = ctx.Err()
	if err != nil {
		return IncomingMessage{}, fmt.Errorf("dataplane: router take context done: %w", err)
	}

	msg, ok := r.drainPending()
	if ok {
		return r.deliverDrained(msg)
	}

	order, backends, err := r.snapshotTakes()
	if err != nil {
		return IncomingMessage{}, err
	}

	return raceTakes(ctx, r, order, backends)
}

// fanOut runs one operation on every backend in order.
//
// It reports the first backend error wrapped with the operation name,
// or nil when every backend accepts. Context cancellation and a closed
// router fail before any backend runs.
func (r *Router) fanOut(ctx context.Context, op string, call func(Backend) error) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dataplane: router %s context done: %w", op, err)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrBackendClosed
	}

	order := append([]string(nil), r.order...)
	backends := r.backends
	r.mu.Unlock()

	var firstErr error

	for _, name := range order {
		err := call(backends[name])
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("dataplane: router %s backend %q: %w", op, name, err)
		}
	}

	return firstErr
}

// JoinDiscovery joins all backends and reports the first error.
//
// The router counts as joined only when every backend accepts;
// a partial join leaves it unjoined so later takes fail loudly
// instead of running on a subset. Per-backend successes are
// remembered: a retry after a partial failure calls only the
// backends that have not joined yet, so join itself need not be
// idempotent on already-joined backends. Concurrent joins
// serialize on a context-aware semaphore. The first DiscoveryInfo
// under which any backend joins successfully is stored: a later
// join whose DomainID or Range differs from it fails loudly
// before any backend runs, because already-joined backends cannot
// switch discovery domain or range under a live fan-out. A retry
// after a partial join must therefore repeat the same DomainID
// and Range; a fully successful re-join with the same info is a
// no-op skip.
func (r *Router) JoinDiscovery(ctx context.Context, info DiscoveryInfo) error {
	err := r.checkReady()
	if err != nil {
		return err
	}

	releaseJoin, err := acquireRouterSem(ctx, r.joinSemaphore(), "join")
	if err != nil {
		return err
	}

	defer releaseJoin()

	err = ctx.Err()
	if err != nil {
		return fmt.Errorf("dataplane: router join context done: %w", err)
	}

	order, backends, err := r.snapshotJoin(info)
	if err != nil {
		return err
	}

	var firstErr error

	for _, name := range order {
		r.mu.Lock()
		already := r.joinedBackends[name]
		r.mu.Unlock()

		if already {
			continue
		}

		err := backends[name].JoinDiscovery(ctx, info)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("dataplane: router join backend %q: %w", name, err)
			}

			continue
		}

		r.noteBackendJoined(name, info)
	}

	if firstErr != nil {
		return firstErr
	}

	// Re-check under the lock: a Close that landed mid-join must win
	// over marking joined, mirroring Backend.JoinDiscovery's second
	// gate. Takes check closed first so a closed+joined router still
	// reports ErrBackendClosed everywhere.
	return r.markJoined()
}

// snapshotJoin gates one join on closed and on the stored join
// info, then snapshots the fan-out order. A stored info whose
// DomainID or Range differs from info fails loudly before any
// backend runs.
func (r *Router) snapshotJoin(info DiscoveryInfo) ([]string, map[string]Backend, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return nil, nil, ErrBackendClosed
	}

	if r.joinInfoSet && (info.DomainID != r.joinInfo.DomainID || info.Range != r.joinInfo.Range) {
		stored := r.joinInfo

		return nil, nil, fmt.Errorf("dataplane: router join domain %d range %d mismatches joined domain %d range %d", info.DomainID, int(info.Range), stored.DomainID, int(stored.Range))
	}

	order := append([]string(nil), r.order...)
	backends := r.backends

	return order, backends, nil
}

// noteBackendJoined records one backend's successful join and
// stores the join info on the first success.
func (r *Router) noteBackendJoined(name string, info DiscoveryInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.joinedBackends == nil {
		r.joinedBackends = make(map[string]bool)
	}

	r.joinedBackends[name] = true

	if !r.joinInfoSet {
		r.joinInfo = info
		r.joinInfoSet = true
	}
}

// markJoined marks the router joined unless a concurrent Close won.
func (r *Router) markJoined() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return ErrBackendClosed
	}

	r.joined = true

	return nil
}

// ReportLiveliness fans out one report to all backends.
func (r *Router) ReportLiveliness(ctx context.Context, report LivelinessReport) error {
	err := r.checkReady()
	if err != nil {
		return err
	}

	r.mu.Lock()
	closed, joined := r.closed, r.joined
	r.mu.Unlock()

	if closed {
		return ErrBackendClosed
	}

	if !joined {
		return ErrNotJoined
	}

	return r.fanOut(ctx, "report", func(backend Backend) error {
		return backend.ReportLiveliness(ctx, report)
	})
}

// Close closes all backends once and stays idempotent.
//
// Concurrent closers wait for the in-flight attempt to finish and
// report that attempt's outcome instead of returning early while
// backends are still closing. Each waiter holds the attempt struct
// it waited on and reads its error slot directly, so its result
// stays attributed to that attempt even when a retry attempt
// starts and finishes before the waiter wakes. A backend whose
// Close fails is not marked closed, so a later Close retries
// exactly the failed backends; successes are never re-closed. The
// router stays closed to new operations from the first attempt
// onward.
func (r *Router) Close() error {
	err := r.checkReady()
	if err != nil {
		return err
	}

	r.mu.Lock()

	if r.closeAttempt != nil {
		attempt := r.closeAttempt
		r.mu.Unlock()

		<-attempt.done

		return attempt.err
	}

	if r.closed && len(r.backendClosed) == len(r.order) {
		r.mu.Unlock()

		return nil
	}

	r.closed = true
	attempt := &routerCloseAttempt{done: make(chan struct{})}
	r.closeAttempt = attempt
	todo := r.closeTodoLocked()
	backends := r.backends
	r.mu.Unlock()

	firstErr := r.runCloseAttempt(todo, backends)
	r.finishCloseAttempt(attempt, firstErr)

	return firstErr
}

// closeTodoLocked returns backends not yet successfully closed. The
// caller holds mu.
func (r *Router) closeTodoLocked() []string {
	var todo []string

	for _, name := range r.order {
		if !r.backendClosed[name] {
			todo = append(todo, name)
		}
	}

	return todo
}

// runCloseAttempt closes each todo backend, marking successes so a
// retry only re-runs failures. It returns the first failure wrapped.
func (r *Router) runCloseAttempt(todo []string, backends map[string]Backend) error {
	var firstErr error

	for _, name := range todo {
		err := backends[name].Close()
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("dataplane: router close backend %q: %w", name, err)
			}

			continue
		}

		r.mu.Lock()

		if r.backendClosed == nil {
			r.backendClosed = make(map[string]bool)
		}

		r.backendClosed[name] = true
		r.mu.Unlock()
	}

	return firstErr
}

// finishCloseAttempt records an attempt outcome in its own slot
// and releases every concurrent closer waiting on that attempt.
// The error write happens before done closes, so a waiter reading
// attempt.err after done synchronizes with it.
func (r *Router) finishCloseAttempt(attempt *routerCloseAttempt, firstErr error) {
	r.mu.Lock()
	attempt.err = firstErr

	if r.closeAttempt == attempt {
		r.closeAttempt = nil
	}

	close(attempt.done)
	r.mu.Unlock()
}
