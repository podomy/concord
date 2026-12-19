// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/transport"
)

const (
	// defaultPullInterval is how often we re-read membership and pull peers.
	defaultPullInterval = 5 * time.Second
	// defaultSyncLimit is the max events per Sync page (keeps transfers small).
	defaultSyncLimit = 100
	// maxPagesPerTick caps pages pulled from one peer per tick. Steady state
	// stays one page; catch-up moves while pages come back full. The cap
	// bounds per-tick work and memory so one far-behind peer cannot starve
	// the loop.
	maxPagesPerTick = 10
)

// pullTickBudget bounds one whole tick (meet pulls plus the periodic
// pass) across all peers. A peer stalled at the transport timeout must
// not burn successive page timeouts and starve every later peer in the
// pass; the next tick retries it from the same cursor. It is a variable
// so tests can shrink it instead of sleeping through the production
// value.
var pullTickBudget = 15 * time.Second

// pullTickGrace bounds how long a tick waits past its budget for
// in-flight peer goroutines to notice the expired tick context and
// unwind. Past budget plus grace the tick logs the stragglers and
// moves on: a goroutine that ignores its context may linger, but the
// tick loop itself never wedges on it. It is a variable so tests can
// shrink it alongside pullTickBudget.
var pullTickGrace = 5 * time.Second

// slowPullThreshold is the per-peer pull duration at or past which
// the sync logs carry a duration_ms field, so a lagging peer is
// visible in the log instead of hiding behind a normal-looking line.
const slowPullThreshold = 2 * time.Second

// applyPageSem serializes journal and view applies across the
// concurrent tick pulls. Network fetches run in parallel (that is
// where the time goes); applies stay ordered so cursor advances
// and event dedup keep their per-page semantics. It is a channel
// semaphore (capacity one: send acquires, receive releases) rather
// than a mutex so acquisition can select on the tick context: a
// tick that cannot acquire within its budget skips the apply
// without advancing the cursor instead of wedging behind a
// lingering goroutine that still holds the lock (see acquireApply).
var applyPageSem = make(chan struct{}, 1)

// acquireApply takes the apply semaphore or returns the context
// error when ctx ends first. The returned release function must be
// called exactly once (it returns the semaphore token).
func acquireApply(ctx context.Context) (func(), error) {
	select {
	case applyPageSem <- struct{}{}:
		return func() { <-applyPageSem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("acquire apply lock: %w", ctx.Err())
	}
}

// MemberSource lists current membership (memberlist).
// *peerdiscovery.MemberService implements it.
type MemberSource interface {
	Members() ([]peerdiscovery.Node, error)
}

// RunPullLoop is the peer journal reconciliation loop.
//
// It does not push our events. Each tick it discovers who is alive via
// memberlist and pulls their journals over the Noise transport, up to
// maxPagesPerTick pages per peer while each page comes back full:
//
//   - On meet: peer is newly seen or has become alive again → Sync once now.
//   - Periodic: every defaultPullInterval, Sync all still-alive peers
//     (skipped if already synced this tick for a meet).
//
// After each successful Sync, events are applied idempotently (skip known ids)
// into the local journal and views. The cursor advances only if apply succeeds,
// in memory and in the store together.
//
// Cursors persist in bbolt through the store, so a restart resumes mid-history
// instead of re-pulling from event zero. A store load failure starts from empty
// cursors instead; idempotent apply discards the overlap. A nil store keeps
// RAM-only behavior and exists for unit tests.
//
// Individual Sync/apply failures are soft-fail (log and continue). The loop
// blocks until ctx is cancelled.
//
// Hints wake the loop early. A hint carries a journal tip observed on the
// hint bus and pulls only its origin peer (see handleHint). Hints are
// advisory: a nil channel disables them and the ticker still converges,
// and a closed channel disables them the same way (receiving from a
// closed channel would otherwise spin).
//
// Tick pulls (meet and periodic) fetch peers concurrently, one
// goroutine per peer, under one shared budget (pullTickBudget). The
// invariants that keep that safe: the cursor map is guarded by
// cursorMu (lookup and advance only; canonical UUID validation is
// unchanged), journal and view applies are serialized by
// applyPageSem so applies and cursor advances keep per-page order,
// and journal append stays idempotent at the record layer. A tick
// waits at most budget plus grace (pullTickGrace) for its
// goroutines, logs any stragglers by peer and phase, and continues;
// lingering goroutines stay safe against later ticks because cursor
// access is locked, apply acquisition is context-aware (a page that
// cannot acquire within its tick context is skipped with its cursor
// unadvanced and retried next tick), and the hint fast-path stays a
// single origin-only syncOne outside the tick machinery.
func RunPullLoop(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	syncer PeerSync,
	j journal.Journal,
	views []journalview.View,
	byID EventByID,
	cursorStore CursorStore,
	hintCh <-chan hints.Hint,
) {
	runPullLoop(ctx, logger, selfID, members, syncer, j, views, byID, cursorStore, hintCh, defaultPullInterval)
}

// runPullLoop is RunPullLoop with an injectable tick interval so
// tests can make the ticker deterministic instead of racing the
// real 5s cadence.
func runPullLoop(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	syncer PeerSync,
	j journal.Journal,
	views []journalview.View,
	byID EventByID,
	cursorStore CursorStore,
	hintCh <-chan hints.Hint,
	interval time.Duration,
) {
	previous := map[uuid.UUID]peerdiscovery.Node{}
	cursors := newCursorSet()
	if cursorStore != nil {
		loaded, err := cursorStore.load()
		if err != nil {
			logger.Warn("load persisted cursors, starting empty", logs.Error(err))
		} else {
			cursors = loaded
		}
	}
	if interval <= 0 {
		interval = defaultPullInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	port := parsePortOrDefault(transport.Port)
	state := pullState{
		syncer:      syncer,
		journal:     j,
		views:       views,
		byID:        byID,
		port:        port,
		cursors:     cursors,
		cursorStore: cursorStore,
	}

	for {
		select {
		case <-ctx.Done():
			return
		case h, ok := <-hintCh:
			if !ok {
				// Closed hint channel: disable the case (a nil
				// channel never fires) instead of spinning on
				// zero-value hints. The ticker still converges.
				hintCh = nil
				continue
			}
			previous = handleHint(ctx, logger, selfID, members, state, previous, h)
		case <-ticker.C:
			previous = pullTick(ctx, logger, selfID, members, state, previous)
		}
	}
}

// handleHint wakes one pull pass for a foreign hint with an unknown tip.
// Late joiners resume from the stored cursor, never from the hint. Own
// hints skip since this node already holds the event. A tip already in
// the local index skips too: a queued wakeup covers the newcomer, so
// duplicates cost one bbolt read instead of one full tick. Lookup errors
// fail open to a pull since the ticker would cover the gap anyway.
func handleHint(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
	h hints.Hint,
) map[uuid.UUID]peerdiscovery.Node {
	if h.Origin == selfID {
		return previous
	}
	// A nil byID index (tests, minimal wiring) cannot prove the tip
	// known, so the hint fails open to a pull like a lookup error.
	if h.Tip != uuid.Nil && state.byID != nil {
		known, err := state.byID.Get(ctx, h.Tip)
		if err == nil && known != nil {
			return previous
		}
	}
	logger.Info("hint wakeup, pulling early",
		logs.String("origin", h.Origin.String()),
		logs.String("tip", h.Tip.String()),
	)
	// Pull only the origin peer: the hint proves new state there,
	// and the periodic tick sweeps everyone else on cadence. A full
	// sweep per hint saturates the loop in a busy fleet.
	list, err := members.Members()
	if err != nil {
		logger.Error("list members", logs.Error(err))
		return previous
	}
	for _, member := range list {
		if member.ID == h.Origin && member.State == peerdiscovery.NodeStateAlive {
			syncOne(ctx, logger, state, member)
			break
		}
	}
	return previous
}

// pullState is the per-loop dependencies shared by meet/periodic/syncOne.
type pullState struct {
	syncer      PeerSync
	journal     journal.Journal
	views       []journalview.View
	byID        EventByID
	port        uint16
	cursors     cursorSet
	cursorStore CursorStore
}

// pullTick runs one reconciliation pass: list members, meet pulls, periodic pulls.
// Returns the new membership snapshot for the next tick's diff.
// On Members() error, returns previous unchanged and does not Sync.
func pullTick(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
) map[uuid.UUID]peerdiscovery.Node {
	list, err := members.Members()
	if err != nil {
		logger.Error("list members", logs.Error(err))
		return previous
	}

	current := membersExceptSelf(selfID, list)
	// One budget context covers the whole tick: meet pulls first,
	// then the periodic pass, both bounded by the same deadline so a
	// stalled meet peer cannot leave the periodic pass a fresh window.
	tickCtx, cancel := context.WithTimeout(ctx, pullTickBudget)
	defer cancel()
	attempted := pullMeet(tickCtx, logger, state, previous, current)
	pullPeriodic(tickCtx, logger, state, current, attempted)
	return current
}

// membersExceptSelf builds a map of peers, dropping the local node.
func membersExceptSelf(selfID uuid.UUID, members []peerdiscovery.Node) map[uuid.UUID]peerdiscovery.Node {
	current := make(map[uuid.UUID]peerdiscovery.Node, len(members))
	for _, member := range members {
		if member.ID == selfID {
			continue
		}
		current[member.ID] = member
	}
	return current
}

// pullMeet Syncs peers that became alive this tick (first sight or
// dead-to-alive). Returns every attempted ID; the periodic pass skips
// them so one tick never dials a peer twice, failed or not (the next
// tick retries). Meet pulls run concurrently under the tick budget
// context and wait bounded (see runTickSyncs): a peer that ignores its
// context delays neither the other meet pulls nor the tick itself past
// budget plus grace.
func pullMeet(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	previous, current map[uuid.UUID]peerdiscovery.Node,
) map[uuid.UUID]struct{} {
	attempted := map[uuid.UUID]struct{}{}
	var members []peerdiscovery.Node
	for id, member := range current {
		if !becameAlive(previous, id, member) {
			continue
		}
		attempted[id] = struct{}{}
		members = append(members, member)
	}
	runTickSyncs(ctx, logger, state, "meet", members)
	return attempted
}

// becameAlive reports a meet edge: member is alive now and was not alive before
// (missing from previous, or previous state was not alive).
func becameAlive(previous map[uuid.UUID]peerdiscovery.Node, id uuid.UUID, member peerdiscovery.Node) bool {
	if member.State != peerdiscovery.NodeStateAlive {
		return false
	}
	old, seen := previous[id]
	return !seen || old.State != peerdiscovery.NodeStateAlive
}

// pullPeriodic Syncs every currently alive peer that was not already
// touched this tick (avoids double Sync on the meet tick, including
// meet attempts that failed: the next tick retries them). Peers pull
// concurrently under the tick budget context: a stalled peer now
// delays only itself, and the pass as a whole stops waiting at budget
// plus grace (see runTickSyncs) instead of burning a transport timeout
// per page per peer. Pages within one peer stay sequential, and each
// peer keeps its own cursor. Called from pullTick the context already
// carries the whole-tick deadline; a direct caller without one gets a
// fresh budget derived here.
func pullPeriodic(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	current map[uuid.UUID]peerdiscovery.Node,
	attemptedThisTick map[uuid.UUID]struct{},
) {
	_, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, pullTickBudget)
		defer cancel()
	}
	var members []peerdiscovery.Node
	for id, member := range current {
		if member.State != peerdiscovery.NodeStateAlive {
			continue
		}
		_, attempted := attemptedThisTick[id]
		if attempted {
			continue
		}
		members = append(members, member)
	}
	runTickSyncs(ctx, logger, state, "periodic", members)
}

// tickPending tracks one in-flight tick goroutine so a timeout can
// name the peers that have not finished.
type tickPending struct {
	id   uuid.UUID
	done chan struct{}
}

// tickWaitDeadline is when a tick phase stops waiting: the context
// deadline (the tick budget) plus the grace window, or now plus both
// when the context carries no deadline.
func tickWaitDeadline(ctx context.Context) time.Time {
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		return deadline.Add(pullTickGrace)
	}
	return time.Now().Add(pullTickBudget).Add(pullTickGrace)
}

// runTickSyncs launches syncOne per member concurrently under ctx and
// waits bounded: until every goroutine finishes, or ctx deadline plus
// grace, whichever comes first. On timeout it logs one Warn per
// unfinished peer (peer and phase) and returns anyway; lingering
// goroutines may outlive the tick but stay safe against later ticks
// (cursorMu guards the cursor map, acquireApply is context-aware).
func runTickSyncs(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	phase string,
	members []peerdiscovery.Node,
) {
	if len(members) == 0 {
		return
	}
	pending := make([]tickPending, 0, len(members))
	var wg sync.WaitGroup
	allDone := make(chan struct{})
	for _, member := range members {
		done := make(chan struct{})
		pending = append(pending, tickPending{id: member.ID, done: done})
		wg.Add(1)
		go func(member peerdiscovery.Node, done chan struct{}) {
			defer wg.Done()
			defer close(done)
			syncOne(ctx, logger, state, member)
		}(member, done)
	}
	go func() {
		wg.Wait()
		close(allDone)
	}()

	waitFor := time.Until(tickWaitDeadline(ctx))
	if waitFor <= 0 {
		waitFor = pullTickGrace
	}
	timer := time.NewTimer(waitFor)
	defer timer.Stop()
	select {
	case <-allDone:
		return
	case <-timer.C:
	}
	for _, p := range pending {
		select {
		case <-p.done:
			continue
		default:
		}
		logger.Warn("peer pull exceeded tick budget, goroutine may linger past this tick",
			logs.String("peer_id", p.id.String()),
			logs.String("phase", phase),
		)
	}
}

// syncOne pulls up to maxPagesPerTick pages from member, applying events
// idempotently and advancing the cursor only on successful applies. A full
// page means more may wait, so it keeps pulling; a short page ends the run.
// It reports whether the first page succeeded: a later page failing still
// counts as synced this tick, since the progress so far is stored. A page
// whose apply cannot acquire applyPageSem within ctx is skipped with its
// cursor unadvanced (the next tick refetches it).
func syncOne(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
) bool {
	addr := netip.AddrPortFrom(member.Address.Addr(), state.port)

	peer, ok := noisePeer(member)
	if !ok {
		logger.Warn("peer sync skipped: no advertised noise key",
			logs.String("peer_id", member.ID.String()),
			logs.String("addr", addr.String()),
		)
		return false
	}

	started := time.Now()
	events, applied := 0, 0
	for page := range maxPagesPerTick {
		req := transport.SyncRequest{
			Cursor: state.cursors.lookup(member.ID),
			Limit:  defaultSyncLimit,
		}

		res, err := state.syncer.Sync(ctx, addr, peer, req)
		if err != nil {
			fields := []logs.Attr{
				logs.String("peer_id", member.ID.String()),
				logs.String("addr", addr.String()),
				logs.String("cursor", req.Cursor),
				logs.Error(err),
			}
			elapsed := time.Since(started)
			if elapsed >= slowPullThreshold {
				fields = append(fields, logs.Uint64("duration_ms", uint64(elapsed.Milliseconds()))) //nolint:gosec // elapsed since start is never negative, so milliseconds fit uint64
			}
			logger.Warn("peer sync failed", fields...)
			return page > 0
		}

		// Context-aware acquire: a lingering apply from an earlier
		// tick must not wedge this tick. When the budget ends without
		// the lock, this page is skipped with its cursor unadvanced
		// and the next tick refetches it.
		releaseApply, err := acquireApply(ctx)
		if err != nil {
			logger.Warn("peer sync apply deferred, lock not acquired within tick budget",
				logs.String("peer_id", member.ID.String()),
				logs.String("addr", addr.String()),
				logs.String("cursor", req.Cursor),
				logs.Error(err),
			)
			return page > 0
		}
		pageApplied, stop, err := applyPage(ctx, logger, state, member, req, res)
		releaseApply()
		if err != nil {
			return page > 0
		}
		events += len(res.Events)
		applied += pageApplied
		if stop {
			break
		}
	}

	fields := []logs.Attr{
		logs.String("peer_id", member.ID.String()),
		logs.String("addr", addr.String()),
		logs.Int("events", events),
		logs.Int("applied", applied),
		logs.String("next_cursor", state.cursors.lookup(member.ID)),
	}
	elapsed := time.Since(started)
	if elapsed >= slowPullThreshold {
		fields = append(fields, logs.Uint64("duration_ms", uint64(elapsed.Milliseconds()))) //nolint:gosec // elapsed since start is never negative, so milliseconds fit uint64
	}
	logger.Debug("peer sync ok", fields...)
	return true
}

// applyPage applies one fetched page and advances the cursor past it.
// It reports newly applied events, whether the pull should stop, and
// any apply failure. Stopping covers the short page (no more waiting)
// and the echoed cursor (a replay of already-held events): both end
// the run instead of burning the remaining page budget.
func applyPage(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
	req transport.SyncRequest,
	res transport.SyncResponse,
) (applied int, stop bool, err error) {
	newEvents, err := ApplyEvents(ctx, state.journal, state.views, state.byID, res.Events)
	if err != nil {
		logger.Warn("peer sync apply failed",
			logs.String("peer_id", member.ID.String()),
			logs.String("addr", member.Address.String()),
			logs.Error(err),
		)
		return 0, false, fmt.Errorf("apply peer page: %w", err)
	}

	moved := state.cursors.advance(member.ID, res.NextCursor)
	if moved && state.cursorStore != nil {
		serr := state.cursorStore.save(member.ID, res.NextCursor)
		if serr != nil {
			logger.Warn("persist cursor failed",
				logs.String("peer_id", member.ID.String()),
				logs.Error(serr),
			)
		}
	}

	// Echo detection compares canonical cursor forms: a peer may
	// echo the request cursor in a non-canonical UUID spelling
	// (upper case), which string equality would miss and loop on
	// the same full page until the page cap.
	nextCanon, nextOK := validCursor(res.NextCursor)
	reqCanon, reqOK := validCursor(req.Cursor)
	echoed := nextOK && reqOK && nextCanon == reqCanon
	if echoed || len(res.Events) < defaultSyncLimit {
		return newEvents, true, nil
	}
	return newEvents, false, nil
}

// noisePeer converts a member's gossiped Noise identity into the transport
// expectation. Peers that have not advertised a static key yet (empty Pub, for
// example pre-upgrade nodes) are skipped by the caller.
func noisePeer(member peerdiscovery.Node) (transport.Peer, bool) {
	if len(member.Metadata.NoisePublicKey) == 0 {
		return transport.Peer{}, false
	}

	return transport.Peer{
		ID:  member.ID,
		Pub: member.Metadata.NoisePublicKey,
	}, true
}

// fallbackTransportPort is the Noise transport port used when the
// configured value is missing or malformed.
const fallbackTransportPort = 8443

// parsePortOrDefault parses a decimal port string, falling back to
// fallbackTransportPort on garbage or zero. Zero is rejected because
// dialing port zero never reaches the transport.
func parsePortOrDefault(raw string) uint16 {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return fallbackTransportPort
	}
	return uint16(n)
}
