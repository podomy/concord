// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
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

// peerQuarantineWindow is how long a peer that burned a tick on a
// timeout-class sync failure (dial, handshake, or read deadline) is
// skipped by pull ticks before one half-open probe is allowed. A
// dead peer that memberlist still reports alive would otherwise be
// re-dialed every tick, burning the whole pull budget per tick and
// delaying pulls from healthy peers behind it. It is a variable so
// tests can shrink it instead of sleeping through the production
// value.
var peerQuarantineWindow = 30 * time.Second

// peerQuarantine tracks peers silenced after a timeout-class sync
// failure. until holds the wall-clock instant a peer may be probed
// again; probing holds the single half-open probe in flight after
// expiry so concurrent or lingering ticks cannot dial the peer more
// than once per tick while it is still presumed dead. Each probe
// claim carries a generation token: a lingering goroutine from an
// earlier, reclaimed probe must not clobber the newer probe's
// outcome when it finally records. All methods are nil-safe: a
// pullState built without a quarantine (older test literals)
// behaves exactly as before. The mutex guards both maps because tick
// goroutines record outcomes while the tick goroutine (and the hint
// path) filters peers.
type peerQuarantine struct {
	mu      sync.Mutex
	until   map[uuid.UUID]time.Time
	probing map[uuid.UUID]probeClaim
	// genSeq is the last issued probe generation. It only grows, so
	// a generation identifies one claim for the life of the process.
	genSeq uint64
}

// probeClaim is one half-open probe claim: when it started plus the
// generation token allow handed to its owner.
type probeClaim struct {
	at  time.Time
	gen uint64
}

// newPeerQuarantine creates an empty quarantine set.
func newPeerQuarantine() *peerQuarantine {
	return &peerQuarantine{
		until:   map[uuid.UUID]time.Time{},
		probing: map[uuid.UUID]probeClaim{},
	}
}

// allow reports whether peer may be dialed now, and for a claimed
// half-open probe returns its generation token. A peer inside its
// quarantine window is refused. A peer whose window has expired is
// allowed exactly one half-open probe: the first allow after expiry
// claims the probe (recording its start time and a fresh generation),
// and further allows are refused until the probe outcome is
// recorded. A peer with no quarantine entry is allowed with
// generation 0, the legacy token whose records are unconditional.
//
// Wedge fix (deviation from a boolean probing flag): a probe whose
// goroutine wedges ignoring its context never records an outcome, so
// a boolean slot would exclude the peer forever. If the probing
// entry is older than peerQuarantineWindow, allow treats it as an
// expired probe, re-claims it (refreshing the timestamp and minting
// a new generation), and returns true for the re-claimer. The
// wedged goroutine's generation no longer matches the probing entry,
// so its eventual record is a no-op instead of clobbering the new
// probe. A lingering goroutine may then overlap the new probe, but
// apply serialization and the cursor lock keep that safe; being
// excluded forever does not.
func (q *peerQuarantine) allow(id uuid.UUID) (uint64, bool) {
	if q == nil {
		return 0, true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	until, ok := q.until[id]
	if !ok {
		return 0, true
	}
	now := time.Now()
	if now.Before(until) {
		return 0, false
	}
	if q.probing == nil {
		q.probing = map[uuid.UUID]probeClaim{}
	}
	claim, probing := q.probing[id]
	if probing && now.Sub(claim.at) < peerQuarantineWindow {
		return 0, false
	}
	q.genSeq++
	gen := q.genSeq
	if probing && claim.gen >= gen {
		gen = claim.gen + 1
		q.genSeq = gen
	}
	q.probing[id] = probeClaim{at: now, gen: gen}
	return gen, true
}

// probeGenCurrentLocked reports whether a generation-tagged record
// may proceed. Generation 0 is the legacy token (direct syncOne
// callers that never claimed a probe): it records only while no
// probe owns the slot, so a stale gen0 sync landing during another
// claim's half-open probe cannot clear or release a slot it does
// not own. A nonzero generation records only while it still owns
// the probing slot: a mismatched generation is a stale lingerer
// from a reclaimed probe, and an absent probing entry means the
// slot was already recorded or cleared, so both are no-ops. The
// caller must hold q.mu.
func (q *peerQuarantine) probeGenCurrentLocked(id uuid.UUID, gen uint64) bool {
	if gen == 0 {
		_, probing := q.probing[id]
		return !probing
	}
	claim, ok := q.probing[id]
	return ok && claim.gen == gen
}

// sweepExpired deletes quarantine windows that have expired and are
// not currently being probed. A probing entry is retained even when
// its window expired: allow owns reclaiming an aged probe claim, and
// deleting the window underneath a live probe would lose the
// generation record the probe outcome is checked against. Called
// once per tick so expired windows do not accumulate forever.
func (q *peerQuarantine) sweepExpired(now time.Time) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, until := range q.until {
		if now.Before(until) {
			continue
		}
		_, probing := q.probing[id]
		if probing {
			continue
		}
		delete(q.until, id)
	}
}

// recordTimeout arms peer's quarantine window from now and releases
// its probe slot.
func (q *peerQuarantine) recordTimeout(id uuid.UUID) {
	q.recordTimeoutGen(id, 0)
}

// recordTimeoutGen is recordTimeout for the probe generation gen
// (0 for legacy records): a stale nonzero generation neither arms
// the window nor releases the current probe's slot. Generation 0
// always arms the window, but it never releases a probing slot
// owned by a nonzero claim (gen0 matches no claim), so a stale
// direct sync timing out during a half-open probe leaves that
// probe's slot intact for its owner to record.
func (q *peerQuarantine) recordTimeoutGen(id uuid.UUID, gen uint64) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if gen != 0 && !q.probeGenCurrentLocked(id, gen) {
		return
	}
	if q.until == nil {
		q.until = map[uuid.UUID]time.Time{}
	}
	q.until[id] = time.Now().Add(peerQuarantineWindow)
	if gen != 0 {
		delete(q.probing, id)
	}
}

// recordSuccess clears peer's quarantine: a completed sync proves
// the peer reachable again, probe slot included.
func (q *peerQuarantine) recordSuccess(id uuid.UUID) {
	q.recordSuccessGen(id, 0)
}

// recordSuccessGen is recordSuccess for the probe generation gen
// (0 for legacy records, which no-op while any probe owns the
// slot): a stale generation neither clears the window nor releases
// the current probe's slot.
func (q *peerQuarantine) recordSuccessGen(id uuid.UUID, gen uint64) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.probeGenCurrentLocked(id, gen) {
		return
	}
	delete(q.until, id)
	delete(q.probing, id)
}

// probeDone releases peer's probe slot without arming a window (a
// non-timeout failure): the next tick may probe again.
func (q *peerQuarantine) probeDone(id uuid.UUID) {
	q.probeDoneGen(id, 0)
}

// probeDoneGen is probeDone for the probe generation gen (0 for
// legacy records, which no-op while any probe owns the slot): a
// stale generation does not release the current probe's slot.
func (q *peerQuarantine) probeDoneGen(id uuid.UUID, gen uint64) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.probeGenCurrentLocked(id, gen) {
		return
	}
	delete(q.probing, id)
}

// isTimeoutSyncError reports timeout-class sync failures: a deadline
// expiry from the tick budget or the transport (context or os), or a
// net timeout from dial, handshake, or read. It composes
// isTimeoutError (blob_sync.go: context deadline plus net.Error
// timeout via errors.AsType) with the os deadline sentinel, which
// the transport may surface instead. Generic failures (refused,
// auth, apply errors) are not timeout-class and never quarantine a
// peer.
func isTimeoutSyncError(err error) bool {
	return isTimeoutError(err) || errors.Is(err, os.ErrDeadlineExceeded)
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
// hint bus. On wake the loop drains every queued hint and pulls each
// queued origin once (latest tip per origin, see handleHints): origins
// the hint channel coalesced while the loop was busy are not lost to
// the ticker, and unhinted peers are not swept, so the traffic saving
// of origin-only pulls stands. Hints are advisory: a nil channel
// disables them and the ticker still converges, and a closed channel
// disables them the same way (receiving from a closed channel would
// otherwise spin).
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
// unadvanced and retried next tick), and the hint fast-path runs on
// the loop goroutine through the same tick machinery under a
// per-wakeup budget context (see handleHints): the serialized loop
// can stall at most one budget plus grace per wakeup
// (pullTickBudget plus pullTickGrace) before the ticker case runs
// again, and healthy hint pulls complete in well under a second,
// so the ticker is not starved in practice.
//
// A peer whose sync fails with a timeout-class error (dial,
// handshake, or read deadline) is quarantined for
// peerQuarantineWindow: ticks and hints skip it until the window
// expires, then allow one half-open probe (per peer, claimed via
// peerQuarantine.allow) until a sync completes. A tick context that
// expires before or during a dial never arms the quarantine: the
// periodic phase is skipped for that tick and the page is skipped
// in syncOnePages, so a healthy peer is not punished for budget
// burned by an earlier phase or peer. Genuine transport timeouts
// (per-page 10s) surface while the tick context is still alive
// (15s budget) and arm correctly.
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
		quarantine:  newPeerQuarantine(),
		peerLocks:   newPeerLockSet(),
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
			// Drain every hint already queued behind the wakeup
			// one, keeping the latest tip per origin, so origins
			// coalesced while the loop was busy pulling are
			// pulled on this wakeup instead of waiting for the
			// next ticker tick.
			pendingHints, closed := drainQueuedHints(hintCh, h)
			if closed {
				hintCh = nil
			}
			previous = handleHints(ctx, logger, selfID, members, state, previous, pendingHints)
		case <-ticker.C:
			previous = pullTick(ctx, logger, selfID, members, state, previous)
		}
	}
}

// drainQueuedHints collects first plus every hint already queued on
// hintCh without blocking, latest tip per origin. The returned map
// lives only on the loop goroutine (hints arrive over the channel
// into its select), so no lock guards it. closed reports the
// channel closing mid-drain: the caller disables the hint case the
// same way as a closed wakeup receive.
func drainQueuedHints(hintCh <-chan hints.Hint, first hints.Hint) (map[uuid.UUID]hints.Hint, bool) {
	pending := map[uuid.UUID]hints.Hint{first.Origin: first}
	for {
		select {
		case extra, ok := <-hintCh:
			if !ok {
				return pending, true
			}
			pending[extra.Origin] = extra
		default:
			return pending, false
		}
	}
}

// handleHint wakes one pull pass for a foreign hint with an unknown tip.
// It is handleHints for a single hint, kept for direct callers and
// tests.
func handleHint(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
	h hints.Hint,
) map[uuid.UUID]peerdiscovery.Node {
	queued := map[uuid.UUID]hints.Hint{h.Origin: h}
	return handleHints(ctx, logger, selfID, members, state, previous, queued)
}

// handleHints pulls each queued hint origin once on one wakeup.
// queued holds the latest tip per origin drained by the loop (see
// runPullLoop); late joiners resume from the stored cursor, never
// from the hint. Own hints skip since this node already holds the
// event. A tip already in the local index skips its origin too: a
// queued wakeup covers the newcomer, so duplicates cost one bbolt
// read instead of one full tick. Lookup errors fail open to a pull
// since the ticker would cover the gap anyway.
//
// Pulls run through runTickSyncs, the tick machinery, under a
// per-wakeup budget context derived from the loop context: hinted
// origins fetch concurrently, the dead-peer quarantine gates them
// exactly like tick pulls (allow claims in runTickSyncs, outcomes
// recorded by the syncOne wrapper under the claimed generation, so
// a hint and a tick never steal or clobber each other's probe), and
// a stalled origin cannot wedge the loop past budget plus grace.
// This runs on the loop goroutine, so the ticker case waits for it;
// the budget bounds that stall and healthy pulls finish far sooner.
func handleHints(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
	queued map[uuid.UUID]hints.Hint,
) map[uuid.UUID]peerdiscovery.Node {
	want := make(map[uuid.UUID]struct{}, len(queued))
	for origin, h := range queued {
		if origin == selfID {
			continue
		}
		if hintTipKnown(ctx, state, h) {
			continue
		}
		logger.Info("hint wakeup, pulling early",
			logs.String("origin", h.Origin.String()),
			logs.String("tip", h.Tip.String()),
		)
		want[origin] = struct{}{}
	}
	if len(want) == 0 {
		return previous
	}
	// Pull only hinted origins: a hint proves new state there, and
	// the periodic tick sweeps everyone else on cadence. A full
	// sweep per hint saturates the loop in a busy fleet.
	list, err := members.Members()
	if err != nil {
		logger.Error("list members", logs.Error(err))
		return previous
	}
	var targets []peerdiscovery.Node
	for _, member := range list {
		_, wanted := want[member.ID]
		if wanted && member.State == peerdiscovery.NodeStateAlive {
			targets = append(targets, member)
		}
	}
	if len(targets) == 0 {
		return previous
	}
	hintCtx, cancel := context.WithTimeout(ctx, pullTickBudget)
	defer cancel()
	runTickSyncs(hintCtx, logger, state, "hint", targets)
	return previous
}

// hintTipKnown reports whether h's tip is already in the local
// index. A nil byID index (tests, minimal wiring) cannot prove the
// tip known, and lookup errors fail open the same way, so both
// report false and the caller pulls.
func hintTipKnown(ctx context.Context, state pullState, h hints.Hint) bool {
	if h.Tip == uuid.Nil || state.byID == nil {
		return false
	}
	known, err := state.byID.Get(ctx, h.Tip)
	if err != nil {
		return false
	}
	return known != nil
}

// peerLockSet holds one mutex per peer serializing syncOne runs for
// that peer. Overlapping runs for the same peer (a lingering tick
// goroutine versus a later tick or hint) could otherwise regress the
// cursor: both read the same starting cursor, and whichever applied
// second would overwrite the first's advance with its own page.
// syncOneWithClaim tries the peer lock and skips without recording
// when another run already holds it. The set is a pointer so the
// by-value pullState copies sharing one loop share one set. A nil
// set (older pullState literals in tests) disables serialization,
// matching the nil-quarantine behavior.
type peerLockSet struct {
	mu    sync.Mutex
	locks map[uuid.UUID]*sync.Mutex
}

// newPeerLockSet creates an empty per-peer lock set.
func newPeerLockSet() *peerLockSet {
	return &peerLockSet{locks: map[uuid.UUID]*sync.Mutex{}}
}

// lockFor returns the mutex for id, creating it lazily under the set
// lock. The caller tries or holds the returned mutex itself.
func (s *peerLockSet) lockFor(id uuid.UUID) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks == nil {
		s.locks = map[uuid.UUID]*sync.Mutex{}
	}
	lock, ok := s.locks[id]
	if !ok {
		lock = &sync.Mutex{}
		s.locks[id] = lock
	}
	return lock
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
	quarantine  *peerQuarantine
	peerLocks   *peerLockSet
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
	state.quarantine.sweepExpired(time.Now())

	current := membersExceptSelf(selfID, list)
	// One budget context covers the whole tick: meet pulls first,
	// then the periodic pass, both bounded by the same deadline so a
	// stalled meet peer cannot leave the periodic pass a fresh window.
	tickCtx, cancel := context.WithTimeout(ctx, pullTickBudget)
	defer cancel()
	attempted := pullMeet(tickCtx, logger, state, previous, current)
	// If the meet phase burned the whole tick budget, skip the
	// periodic phase this tick entirely instead of launching its
	// goroutines on the expired tick context: the transport would
	// fail them with DeadlineExceeded before any dial, and that
	// pre-dial expiry must not arm the dead-peer quarantine on
	// healthy peers. The next tick retries them with a fresh budget
	// (the stalling meet peer itself records its own outcome: a
	// transport timeout on a live context arms it, a tick expiry
	// during its sync does not).
	tickErr := tickCtx.Err()
	if tickErr != nil {
		logger.Info("peer sync periodic phase skipped: tick budget expired after meet pulls",
			logs.String("phase", "periodic"),
			logs.Int("meet_attempted", len(attempted)),
			logs.Error(tickErr),
		)
		return current
	}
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
// peer keeps its own cursor. Peers inside their dead-peer
// quarantine window are skipped here (the filter lives in
// runTickSyncs, shared with the meet pass). Called from pullTick
// the context already carries the whole-tick deadline; a direct
// caller without one gets a fresh budget derived here.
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
// Quarantined peers are filtered out here so both the meet and the
// periodic pass skip them for the quarantine window; after expiry
// allow grants one half-open probe for the tick.
func runTickSyncs(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	phase string,
	members []peerdiscovery.Node,
) {
	filtered := make([]struct {
		member peerdiscovery.Node
		gen    uint64
	}, 0, len(members))
	for _, member := range members {
		gen, ok := state.quarantine.allow(member.ID)
		if !ok {
			logger.Warn("peer sync skipped: peer quarantined after timeout failure",
				logs.String("peer_id", member.ID.String()),
				logs.String("phase", phase),
			)
			continue
		}
		filtered = append(filtered, struct {
			member peerdiscovery.Node
			gen    uint64
		}{member: member, gen: gen})
	}
	if len(filtered) == 0 {
		return
	}
	pending := make([]tickPending, 0, len(filtered))
	var wg sync.WaitGroup
	allDone := make(chan struct{})
	for _, target := range filtered {
		done := make(chan struct{})
		pending = append(pending, tickPending{id: target.member.ID, done: done})
		wg.Add(1)
		go func(member peerdiscovery.Node, gen uint64, done chan struct{}) {
			defer wg.Done()
			defer close(done)
			syncOneWithClaim(ctx, logger, state, member, gen)
		}(target.member, target.gen, done)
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
//
// It also records the outcome in the dead-peer quarantine: a
// timeout-class sync failure arms the window, a completed sync
// clears it, and any other failure just releases the half-open
// probe slot. Direct callers record with generation 0 (legacy
// records, which no-op while a probe owns the slot); callers that
// gated on quarantine.allow use syncOneWithClaim with the claimed
// generation instead. Runs for one peer are serialized by the
// per-peer lock (see syncOneWithClaim).
func syncOne(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
) bool {
	return syncOneWithClaim(ctx, logger, state, member, 0)
}

// syncOneWithClaim is syncOne recording its outcome under the probe
// generation gen claimed from quarantine.allow (0 for callers that
// never claimed). A stale generation records as a no-op, so a
// lingering goroutine from a reclaimed probe cannot clobber the
// current probe's outcome.
//
// Per-peer serialization: the run first tries the peer's lock. When
// another run for the same peer already holds it (a lingering tick
// goroutine overlapping a later tick or hint), this run returns
// false immediately without recording any outcome: the holder owns
// the probe slot this run may have claimed and records the result,
// while this run must not regress the cursor by applying a page
// fetched from the same starting cursor after the holder advanced
// it. A nil peer lock set (older test literals) skips the try-lock.
func syncOneWithClaim(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
	gen uint64,
) bool {
	if state.peerLocks != nil {
		lock := state.peerLocks.lockFor(member.ID)
		if !lock.TryLock() {
			return false
		}
		defer lock.Unlock()
	}
	synced, timeoutFailed := syncOnePages(ctx, logger, state, member)
	switch {
	case timeoutFailed:
		state.quarantine.recordTimeoutGen(member.ID, gen)
	case synced:
		state.quarantine.recordSuccessGen(member.ID, gen)
	default:
		state.quarantine.probeDoneGen(member.ID, gen)
	}
	return synced
}

// syncOnePages is syncOne without quarantine bookkeeping. It reports
// whether the first page succeeded plus whether any page failed with
// a timeout-class error.
func syncOnePages(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
) (bool, bool) {
	addr := netip.AddrPortFrom(member.Address.Addr(), state.port)

	peer, ok := noisePeer(member)
	if !ok {
		logger.Warn("peer sync skipped: no advertised noise key",
			logs.String("peer_id", member.ID.String()),
			logs.String("addr", addr.String()),
		)
		return false, false
	}

	started := time.Now()
	events, applied := 0, 0
	for page := range maxPagesPerTick {
		req := transport.SyncRequest{
			Cursor: state.cursors.lookup(member.ID),
			Limit:  defaultSyncLimit,
		}

		if expiredBeforeDial(ctx, logger, member, addr, req.Cursor) {
			return page > 0, false
		}

		res, err := state.syncer.Sync(ctx, addr, peer, req)
		if err != nil {
			fields := []logs.Attr{
				logs.String("peer_id", member.ID.String()),
				logs.String("addr", addr.String()),
				logs.String("cursor", req.Cursor),
				logs.Error(err),
			}
			fields = withSlowPullDuration(fields, started)
			logger.Warn("peer sync failed", fields...)
			// A tick context that expired during the dial or page
			// fetch says nothing about this peer: the budget was
			// burned at loop level, so never classify it as a peer
			// timeout. Genuine transport timeouts still arm: the
			// per-page transport timeout (10s) is shorter than the
			// tick budget (15s), so a genuinely slow page surfaces
			// its timeout while ctx is still alive.
			if ctx.Err() != nil {
				return page > 0, false
			}
			return page > 0, isTimeoutSyncError(err)
		}

		// Context-aware acquire: a lingering apply from an earlier
		// tick must not wedge this tick. When the budget ends without
		// the lock, this page is skipped with its cursor unadvanced
		// and the next tick refetches it.
		//
		// Quirk (vendored semantics, replicated deliberately): an
		// acquire or apply failure after progress returns
		// (page > 0, false), so the syncOne wrapper records success
		// and clears any quarantine even though this page was not
		// applied. The earlier completed page already proved the
		// peer reachable, and the skipped page is refetched next
		// tick at the unadvanced cursor; on the first page the same
		// path returns (false, false) and only releases the probe.
		releaseApply, err := acquireApply(ctx)
		if err != nil {
			logger.Warn("peer sync apply deferred, lock not acquired within tick budget",
				logs.String("peer_id", member.ID.String()),
				logs.String("addr", addr.String()),
				logs.String("cursor", req.Cursor),
				logs.Error(err),
			)
			return page > 0, false
		}
		pageApplied, stop, err := applyPage(ctx, logger, state, member, req, res)
		releaseApply()
		if err != nil {
			return page > 0, false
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
	fields = withSlowPullDuration(fields, started)
	logger.Debug("peer sync ok", fields...)
	return true, false
}

// withSlowPullDuration appends a duration_ms field to fields when
// the pull starting at started has run at or past
// slowPullThreshold, so a lagging peer is visible in the log.
func withSlowPullDuration(fields []logs.Attr, started time.Time) []logs.Attr {
	elapsed := time.Since(started)
	if elapsed >= slowPullThreshold {
		fields = append(fields, logs.Uint64("duration_ms", uint64(elapsed.Milliseconds()))) //nolint:gosec // elapsed since start is never negative, so milliseconds fit uint64
	}
	return fields
}

// expiredBeforeDial reports (and logs) a tick context that already
// expired before a dial attempt. Defence in depth against false
// quarantine: the transport would fail without dialing, so that
// expiry says nothing about this peer. The caller skips the page
// cleanly (no dial, no quarantine arming, cursor unadvanced) and
// the next tick retries with a fresh budget. A context that
// expires during Sync is treated the same way in syncOnePages:
// the tick budget expiry is a loop-level signal, not a peer
// timeout, while genuine transport timeouts (10s per page, inside
// the 15s tick budget) arrive on a live context and still arm.
func expiredBeforeDial(ctx context.Context, logger *logs.Logger, member peerdiscovery.Node, addr netip.AddrPort, cursor string) bool {
	ctxErr := ctx.Err()
	if ctxErr == nil {
		return false
	}
	logger.Debug("peer sync skipped: tick context expired before dial",
		logs.String("peer_id", member.ID.String()),
		logs.String("addr", addr.String()),
		logs.String("cursor", cursor),
		logs.Error(ctxErr),
	)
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
