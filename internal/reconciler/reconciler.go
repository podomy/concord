// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package reconciler drives host processes from journal events.
//
// It watches for workload events in the local journal and reconciles
// desired state (workload.Spec records) against actual state (running
// processes). On startup it rebuilds desired state from journal replay.
//
// This is the execution counterpart to peersync (data sync). peersync
// feeds the journal with remote events; this package consumes local
// events to create, start, stop, and restart processes.
package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord-sdk/fileart"
	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/cn"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/registry"
	"github.com/podomy/concord/internal/workload"
)

// WorkloadEntry holds one running host process: its launcher handle plus
// restart accounting. Spec is stored so the exit path and drift checks
// see port mappings and workload metadata during asynchronous teardown.
type WorkloadEntry struct {
	proc.Handle
	restartAfter time.Time
	// startedAt records when the current process began, so a fast
	// non-zero exit can warn about a likely port conflict.
	startedAt    time.Time
	ExitStatus   *proc.ExitStatus
	Spec         workload.Spec
	Stopping     bool
	restartCount int
	// exitedAt records when this run exited, so the next launch can
	// tell a crash-loop streak from a long healthy run (which resets
	// the restart count) when it inherits the count.
	exitedAt time.Time
	// unhealthyReported is edge-triggered dedup for workload.unhealthy: the
	// fast beat runs every 500ms, so without it a still-sick workload would
	// append one journal event per beat. Set on first report, cleared on
	// recovery. Memory-only: a daemon restart re-reports a still-sick
	// workload once, which is the correct edge after the state loss.
	unhealthyReported bool
	// done closes when handleExitEvent records the exit. The SIGKILL timer
	// watches it and cancels on early exit, so no dead-handle signal fires.
	// Main goroutine only: created in stopWorkloadProcess, closed in
	// handleExitEvent. Nil means pre-change entry; timer then waits out
	// the timeout.
	done chan struct{}
	// procExited is set by monitorProcessExit, the sole receiver on the
	// handle's one-value Exited channel, before it forwards the status.
	// The SIGKILL timer observes completion through this flag and never
	// receives from Exited itself, so it cannot steal the real exit
	// status. Written by the monitor goroutine, read by the timer.
	procExited atomic.Bool
	// healthStopIntent records that the fast beat SIGTERMed this entry
	// for a failed health probe. A graceful code 0 exit then still owes
	// a restart (subject to backoff): the health verdict, not the exit
	// code, caused the stop. Main goroutine only; the fresh entry from
	// launchWithConfig starts clear.
	healthStopIntent bool
	// startFailed marks a placeholder entry for a start that never
	// produced a process (stage, config, or spawn failure). The entry
	// carries the failed-start backoff streak in restartCount and
	// restartAfter so the next tick retries with exponential backoff
	// instead of hammering the stage path every tick. specKey is the
	// fingerprint of the spec that failed; a changed spec resets the
	// streak. Main goroutine only.
	startFailed bool
	specKey     string
	// probeInFlight, probeDone, and probeCooldownUntil track abandoned
	// fast-beat probes. Main-loop owned: set at launch in
	// runHealthChecks, sampled in collectProbeTargets. probeDone closes
	// when the inner checkHealth call returns, so a later beat can tell
	// a finished-but-abandoned probe from one still wedged; the
	// cooldown bounds the skip when the inner call never returns.
	probeInFlight      bool
	probeDone          <-chan struct{}
	probeCooldownUntil time.Time
	// probeDeferred marks a target skipped at a beat bound before its
	// probe started. Deferred targets launch first on the next beat so
	// a queued tail cannot starve behind hung head probes.
	probeDeferred bool
	// stoppingSince records when Stopping was set (SIGTERM sent), so
	// shutdown can arm SIGKILL escalation for the stopTimeout time
	// actually remaining, capped to the drain bound. Zero on
	// hand-built entries means unknown: callers fall back to the full
	// stop timeout. Main goroutine only.
	stoppingSince time.Time
	// pendingUnhealthyEvent is a workload.unhealthy event built once
	// and retained across signalUnhealthy retries until recording
	// fully succeeds; hasPendingUnhealthy marks it valid. Same event
	// ID on retry lets the journal dedup the re-append.
	pendingUnhealthyEvent journal.Event
	hasPendingUnhealthy   bool
}

// ExitEvent carries a process exit status paired with its workload ID to the main loop channel.
type ExitEvent struct {
	// ExitStatus contains the exit code and error outcome of the process execution.
	ExitStatus proc.ExitStatus
	// WorkloadID identifies the specific workload spec associated with the exited process.
	WorkloadID uuid.UUID
}

// BlobEnsurer is the sync fast path the reconciler nudges on a miss.
// It matches peersync.BlobSyncer.Ensure structurally so runtime can pass
// the syncer without reconciler importing peersync.
//
// Decision: package setter, not a direct peersync import or a new RunLoop
// parameter. Grep shows peersync never imports reconciler, so no cycle
// exists today, but a direct import would couple execution to sync and a
// new parameter would churn RunLoop plus every test caller. The setter
// keeps the dependency inverted, preserves all callers, and stays nil
// safe in tests where no syncer is wired.
type BlobEnsurer interface {
	Ensure(ctx context.Context, digests []string) error
}

// blobEnsurer is set by runtime after the registry store exists and
// before the reconciler starts. Nil means no syncer (tests, or nil peer
// service); miss paths then just retry next tick.
var blobEnsurer BlobEnsurer

// SetBlobEnsurer wires the blob syncer into miss handling. Call once
// before RunLoop; runtime owns the ordering.
func SetBlobEnsurer(e BlobEnsurer) {
	blobEnsurer = e
}

// ensureWantedFiles nudges the syncer with this spec's file digests after
// a pull or materialize miss. Ensure registers the digests as wanted and
// fetches now; the start still fails and the next tick retries. A nil
// ensurer or empty digest list is a no-op. Errors stay debug: a miss is
// routine until the background tick converges.
func ensureWantedFiles(ctx context.Context, logger *logs.Logger, spec workload.Spec) {
	if blobEnsurer == nil {
		return
	}
	digests := wantedFileDigests(spec)
	if len(digests) == 0 {
		return
	}
	err := blobEnsurer.Ensure(ctx, digests)
	if err != nil {
		logger.Debug("blob sync requested, retrying next tick", logs.String("id", spec.ID.String()), logs.Error(err))
	}
}

// wantedFileDigests mirrors peersync.WantedFromSpecs for one spec: the
// deduped file pointer digests, first seen order. Skips blanks and
// non-canonical prefixes; full validation lives in the syncer. Image
// layer digests are not listed: the reconciler only learns them inside
// the pull, so image misses retry on the background tick.
func wantedFileDigests(spec workload.Spec) []string {
	seen := make(map[string]struct{}, len(spec.Files))
	var out []string
	for _, file := range spec.Files {
		digest := file.Digest
		if len(digest) < 8 || digest[:7] != "sha256:" {
			continue
		}
		_, ok := seen[digest]
		if ok {
			continue
		}
		seen[digest] = struct{}{}
		out = append(out, digest)
	}
	return out
}

// shutdownDrainBound caps the post-cancel drain of in-flight exits. Exits
// already queued record stopped status and free network deterministically;
// anything later is lost with the process. No WaitGroup: monitor
// goroutines are detached and the channel is the accounting, so the bound
// is documented, not exact. A var so unit tests shrink it; production
// keeps the 5s bound.
var shutdownDrainBound = 5 * time.Second

// slowTickInterval is the reconcile tick and the fallback guarantee:
// scheduleWorkloads (leader only) and reconcileTick run on this tick
// and promptly on journalview applies (see the wakeup channel in
// RunLoop), so assignment and start quantization is normally bounded
// by apply latency, not by this interval. At 1s the fallback bound is
// 1s instead of the old 5s. Schedule and reconcile are in-memory scans
// over local views, cheap at bench scale (3 nodes, tens of workloads);
// in production with large views the fivefold tick rate costs real CPU
// (one full scan per second per node), so a larger fleet may want a
// longer interval. The eviction pacing clock advances only on ticks
// driven by this ticker, never on wakeup-driven runs.
const slowTickInterval = 1 * time.Second

// loopDoneKey carries the RunLoop lifetime channel in the loop
// context. It closes only when RunLoop returns, after the shutdown
// drain, which is strictly later than ctx cancellation: monitors
// forwarding exits select on it so a full exitEvents queue after the
// loop exits drops the send instead of leaking the goroutine, while
// forwards during the drain (channel still open) are never dropped.
// Callers without a RunLoop context (tests driving ticks directly)
// carry no channel and keep the blocking-send behavior.
type loopDoneKey struct{}

// withLoopDone returns ctx carrying done for monitorProcessExit.
func withLoopDone(ctx context.Context, done chan struct{}) context.Context {
	return context.WithValue(ctx, loopDoneKey{}, done)
}

// loopDoneFrom extracts the RunLoop lifetime channel from ctx, or nil
// when the context carries none (direct tick/monitor calls in tests).
func loopDoneFrom(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	done, ok := ctx.Value(loopDoneKey{}).(chan struct{})
	if !ok {
		return nil
	}
	return done
}

// RunLoop watches for workload events and drives host processes.
// It blocks until ctx is cancelled. Always launch as a goroutine.
func RunLoop(
	ctx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	launcher proc.Launcher,
	j journal.Journal,
	workloads *journalview.Workloads,
	views []journalview.View,
	peerService *peerdiscovery.MemberService,
	sampler *node.Sampler,
) {
	// loopDone closes when RunLoop returns (after the shutdown drain
	// on the only return path). Monitors spawned from ticks below
	// inherit it through ctx and stop forwarding instead of blocking
	// forever on a full exitEvents queue nobody reads any more.
	loopDone := make(chan struct{})
	defer close(loopDone)
	ctx = withLoopDone(ctx, loopDone)

	running := map[uuid.UUID]*WorkloadEntry{}
	// blocked tracks how long each workload has waited on same-node
	// dependencies. Crossing blockedStallThreshold reports the stall
	// loudly; the wait itself never auto-breaks.
	blocked := newBlockedTracker()
	// driftState edge-triggers the subnet drift warning so a persistent
	// mismatch warns once per index pair, not once per tick.
	driftState := &subnetDriftState{}

	ticker := time.NewTicker(slowTickInterval)
	defer ticker.Stop()

	// The fast beat checks local health; the slow beat converges the world.
	// History captures on its own slow beat so trends cost one append per
	// 5s, never per sample. All three run in this goroutine so the running
	// maps need no locking.
	fastTicker := time.NewTicker(fastTickInterval)
	defer fastTicker.Stop()
	historyTicker := time.NewTicker(historyInterval)
	defer historyTicker.Stop()

	exitEvents := make(chan ExitEvent, 100)

	// Event-driven wakeup: journalview applies (local records and
	// peersync pulls, single and batch) signal here so
	// scheduleWorkloads and reconcileTick run promptly instead of
	// waiting for the slow tick. The channel is buffered size 1 and
	// sends never block, so bursts coalesce into one wakeup;
	// reconcile is idempotent, and the observer only fires on actual
	// applies, so a wakeup tick that makes no progress cannot spin.
	// The reconciler's own records (assignments, running edges) queue
	// at most one extra run through the same channel: the extra tick
	// records nothing new on a converged view and terminates. A
	// blocked-stall edge records exactly once on success, so it queues
	// one extra wake whose tick is likewise a no-progress tick. The 1s
	// ticker stays as the fallback guarantee and the only driver of
	// the eviction pacing clock (advanceTick), so wakeup runs cannot
	// compress eviction pacing or cooldown windows.
	wake := make(chan struct{}, 1)
	installedFn := func(journal.Event) {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	journalview.SetApplyObserver(installedFn)
	defer journalview.ClearApplyObserverIf(installedFn)

	// slowTick runs one schedule plus reconcile pass. advanceTick is
	// true only for ticker-driven runs. It closes over the loopDone
	// wrapped ctx and driftState so both paths share the lifetime and
	// drift edge state.
	slowTick := func(advanceTick bool) {
		// peerService is a concrete *MemberService here: passing a
		// typed nil into isLeader's MemberSource interface would
		// defeat getLeader's nil check and panic on Members. The
		// plain pointer check catches the typed nil before the
		// interface conversion. The wakeup path reaches this on the
		// first apply, where a nil service must skip scheduling, not
		// panic.
		if peerService != nil && isLeader(nodeID, peerService) {
			scheduleWorkloads(ctx, logger, j, workloads, peerService, nodeID, views, advanceTick)
		}
		reconcileTick(ctx, logger, nodeID, launcher, j, workloads, running, blocked, exitEvents, peerService, views, sampler, driftState)
	}

	for {
		select {
		case <-ctx.Done():
			stopAllProcesses(logger, running)
			drainExitEvents(ctx, logger, j, nodeID, exitEvents, running, peerService, views)
			return

		case ev := <-exitEvents:
			handleExitEvent(ctx, logger, j, nodeID, ev.WorkloadID, ev.ExitStatus, running, peerService, views)

		case <-wake:
			slowTick(false)

		case <-ticker.C:
			slowTick(true)

		case <-fastTicker.C:
			runFastTick(ctx, logger, sampler, running, j, views, nodeID, peerService)

		case <-historyTicker.C:
			sampler.CaptureTrend()
		}
	}
}

// stopTimeoutRemaining returns the graceful-stop time left for an
// already-stopping entry at now. A zero stoppingSince (hand-built
// entries) means unknown elapsed time, so the full timeout remains;
// an overdue stop reports zero (escalation already due).
func stopTimeoutRemaining(entry *WorkloadEntry, now time.Time) time.Duration {
	timeout := stopTimeout(entry.Spec)
	if entry.stoppingSince.IsZero() {
		return timeout
	}
	remaining := timeout - now.Sub(entry.stoppingSince)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// stopAllProcesses SIGTERMs every live entry on shutdown. SIGKILL
// escalation is capped to the drain bound so it can fire before the
// daemon exits: the steady-state stopTimeout (60s default) would
// otherwise outlive drainExitEvents and never escalate. Already exited
// entries are left alone. Already-stopping entries get no second
// SIGTERM, but they do get a capped escalation timer for the stop
// timeout actually remaining: their original timer (full timeout from
// the first SIGTERM) would outlive the drain and strand a
// SIGTERM-ignoring process. The capped timer and the original timer
// both stand down via procExited/done once the exit lands, so at most
// the earlier one SIGKILLs.
func stopAllProcesses(logger *logs.Logger, running map[uuid.UUID]*WorkloadEntry) {
	for _, entry := range running {
		if entry == nil || entry.ExitStatus != nil {
			continue
		}
		if entry.Stopping {
			if entry.done == nil {
				entry.done = make(chan struct{})
			}
			timeout := min(stopTimeoutRemaining(entry, clock.Now()), shutdownDrainBound)
			armSigkill(logger, entry, timeout)
			continue
		}
		entry.Stopping = true
		entry.stoppingSince = clock.Now()
		if entry.done == nil {
			entry.done = make(chan struct{})
		}
		logger.Debug("stopping process", logs.String("id", entry.Spec.ID.String()))
		err := entry.Signal(syscall.SIGTERM)
		if err != nil {
			logger.Error("SIGTERM failed", logs.String("id", entry.Spec.ID.String()), logs.Error(err))
		}
		timeout := min(stopTimeout(entry.Spec), shutdownDrainBound)
		armSigkill(logger, entry, timeout)
	}
}

// drainExitEvents processes queued exits after cancel for at most
// shutdownDrainBound, so in-flight exits record stopped status and free
// network deterministically instead of stranding. A detached context
// carries the writes: the parent ctx is already done. The 200ms idle
// early return applies only when no live stopping entry remains: a
// SIGTERMed process whose monitor has not forwarded yet is still owed
// its exit record, so the drain waits for it (or the full bound). A
// quiet shutdown with nothing stopping pays only the idle window.
func drainExitEvents(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	nodeID uuid.UUID,
	exitEvents <-chan ExitEvent,
	running map[uuid.UUID]*WorkloadEntry,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
) {
	timeout := time.NewTimer(shutdownDrainBound)
	defer timeout.Stop()
	drainCtx := context.WithoutCancel(ctx)
	idle := time.NewTimer(200 * time.Millisecond)
	defer idle.Stop()
	for {
		select {
		case ev := <-exitEvents:
			handleExitEvent(drainCtx, logger, j, nodeID, ev.WorkloadID, ev.ExitStatus, running, peerService, views)
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(200 * time.Millisecond)
		case <-timeout.C:
			return
		case <-idle.C:
			if hasLiveStoppingEntry(running) {
				idle.Reset(200 * time.Millisecond)
				continue
			}
			return
		}
	}
}

// hasLiveStoppingEntry reports whether any entry was SIGTERMed but its
// exit has not been recorded yet. The shutdown drain consults it before
// taking the idle early return.
func hasLiveStoppingEntry(running map[uuid.UUID]*WorkloadEntry) bool {
	for _, entry := range running {
		if entry != nil && entry.Stopping && entry.ExitStatus == nil {
			return true
		}
	}
	return false
}

// subnetDriftState edge-triggers the drift warning across ticks. The
// (current, active) pair names one drift condition: the same pair warns
// once, a changed pair warns again, and a resolved pair clears the
// edge. A long suppression (subnetDriftResuppressAfter) re-warns the
// same pair so a permanently drifted node does not stay silent forever.
// Main-loop owned.
type subnetDriftState struct {
	warned  bool
	current int
	active  int
	last    time.Time
}

// subnetDriftResuppressAfter bounds how long one drift pair stays
// quiet. A var so unit tests shrink it without waiting an hour.
var subnetDriftResuppressAfter = time.Hour

// noteSubnetDrift records one (current, active) observation and reports
// whether it should warn now. Equal indexes never warn and clear the
// edge; an unchanged drifted pair warns once per suppression window.
func noteSubnetDrift(state *subnetDriftState, current, active int) bool {
	if current == active {
		if state != nil {
			state.warned = false
			state.last = time.Time{}
		}
		return false
	}
	if state == nil {
		return true
	}
	now := clock.Now()
	if state.warned && state.current == current && state.active == active && now.Sub(state.last) < subnetDriftResuppressAfter {
		return false
	}
	state.warned = true
	state.current = current
	state.active = active
	state.last = now
	return true
}

// detectSubnetDrift compares the live membership order's subnet index
// against the boot-time index and warns on mismatch, edge-triggered on
// the (current, active) pair via state. The index stays sticky: no
// auto-migration, no restart, no bridge change, so overlapping /24s can
// never flap into existence mid-tick. The operator action is a node
// restart, which re-picks the index and lets CreateBridge reconcile
// stale gateway addrs on boot. A missing or failing member list skips
// quietly: uncertainty never warns. It reports whether it warned.
func detectSubnetDrift(logger *logs.Logger, nodeID uuid.UUID, peerService *peerdiscovery.MemberService, state *subnetDriftState) bool {
	if peerService == nil {
		return false
	}
	members, err := peerService.Members()
	if err != nil {
		logger.Debug("subnet drift check skipped, members failed", logs.Error(err))
		return false
	}
	drifted, current, active, err := checkSubnetDrift(members, nodeID)
	if err != nil {
		logger.Debug("subnet drift check skipped, self absent", logs.Error(err))
		return false
	}
	if !drifted {
		noteSubnetDrift(state, current, active)
		return false
	}
	if !noteSubnetDrift(state, current, active) {
		return false
	}
	logger.Warn("subnet index drift: membership now selects index, node keeps boot index; restart the node to re-pick its /24",
		logs.Int("current_index", current),
		logs.Int("active_index", active),
		logs.String("node_id", nodeID.String()),
	)
	return true
}

// checkSubnetDrift compares the live membership order's subnet index
// against the boot-time index. It reports drift plus both indexes. Self
// absent from the list is an error, not drift: uncertainty never warns.
func checkSubnetDrift(members []peerdiscovery.Node, nodeID uuid.UUID) (bool, int, int, error) {
	active := cn.NodeSubnetIndex()
	current, err := cn.SubnetIndexFor(members, nodeID)
	if err != nil {
		return false, 0, active, fmt.Errorf("subnet index: %w", err)
	}
	return current != active, current, active, nil
}

// reconcileTick reconciles all workload specs for this node against running processes.
func reconcileTick(
	ctx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	launcher proc.Launcher,
	j journal.Journal,
	workloadsView *journalview.Workloads,
	running map[uuid.UUID]*WorkloadEntry,
	blocked *blockedTracker,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
	driftState *subnetDriftState,
) {
	// Subnet index is sticky: membership churn never re-picks it. Detect
	// drift every tick and warn once per index pair; the operator
	// restarts the node to re-pick. See detectSubnetDrift.
	detectSubnetDrift(logger, nodeID, peerService, driftState)

	workloadSpecs, err := workloadsView.List(ctx)
	if err != nil {
		logger.Error("list workloads", logs.Error(err))
		return
	}

	// Plan phase (sequential): every non-start decision runs here in
	// list order, exactly as the old interleaved loop did, except the
	// starts themselves. starting records specs already planned this
	// tick so a duplicate list entry never dispatches twice and a
	// dependent sees its dependency as running. See planWorkloadSpec.
	// byID doubles as the Phase A planned-snapshot map the launch
	// loop revalidates dependencies against (see
	// depsStillLaunchable): it freezes every listed spec as planned
	// before prefetch starts mutating the view underneath us.
	byID := specsByID(workloadSpecs)
	starting := make(map[uuid.UUID]bool)
	var toStart []workload.Spec
	for _, spec := range workloadSpecs {
		if starting[spec.ID] {
			continue
		}
		if planWorkloadSpec(ctx, logger, nodeID, j, spec, running, blocked, peerService, views, byID, starting) {
			toStart = append(toStart, spec)
			starting[spec.ID] = true
		}
	}
	pruneBlocked(blocked, workloadSpecs)

	// Stage phase (parallel): fetch and assemble every planned spec
	// before any start. This is a batch barrier: the slowest stage
	// delays every launch this tick, even though staging itself runs
	// concurrently. Shutdown bounds the barrier by
	// prefetchShutdownGrace on the ctx-done path only (see
	// prefetchStages). Failures stay per-spec: the sequential start
	// phase records the failed-start placeholder and the next tick
	// retries.
	staged := prefetchStages(ctx, logger, toStart)

	// Start phase (sequential): launches run one at a time in plan
	// order over the prefetched results. Parallel launches were
	// tried and reverted in the vendored tree: concurrent sandbox
	// starts share cgroup lease and probe machinery whose contention
	// is not proven by bench evidence, and one sandbox start is
	// mount-and-clone bound at a few tens of milliseconds, so staging
	// parallelism (the fetch and extract bulk) carries the win
	// without it.
	// failedLaunches records specs that did not launch this tick
	// (stage failure, launch failure, stale planned spec, or a
	// dependent suppressed behind one of those). A dependent planned
	// behind a failed dependency must not launch this tick: its
	// dependency gate passed on starting-set intent, not on launch
	// success. Suppressed dependents get no placeholder here; the
	// next tick's plan sees the dependency's placeholder (or live
	// entry, if it recovered) and gates normally.
	// staleSkipped records the subset skipped by
	// plannedSpecStillCurrent this tick, so a dependent whose turn
	// comes after its dependency's stale skip is suppressed on that
	// explicit signal too (see depsStillLaunchable).
	failedLaunches := make(map[uuid.UUID]bool)
	staleSkipped := make(map[uuid.UUID]bool)
	for _, one := range staged {
		if ctx.Err() != nil {
			// Cancelled mid-tick: stop launching further this tick.
			// Staged dirs stay on disk and the next tick reuses
			// them. No placeholder is recorded for specs never
			// attempted, but a placeholder may record for the
			// spec whose launchStaged was in flight when cancel
			// landed (its failure path runs after the ctx check);
			// that is harmless at shutdown.
			logger.Debug("stopping launches, tick context done", logs.String("id", one.spec.ID.String()))
			break
		}
		if !depsStillLaunchable(ctx, logger, workloadsView, nodeID, one.spec, running, starting, byID, failedLaunches, staleSkipped) {
			failedLaunches[one.spec.ID] = true
			logger.Debug("skipping launch, dependency no longer launchable this tick", logs.String("id", one.spec.ID.String()))
			continue
		}
		if !plannedSpecStillCurrent(ctx, logger, workloadsView, nodeID, one.spec) {
			// Stale plan (removed, reassigned, or drifted during
			// prefetch): launch nothing and record no placeholder.
			// The staged dir stays for the next tick to restage
			// (overwrite); removal cleanup owns dirs for removed
			// specs, and deleting here could race a next-tick
			// restage of the same spec id.
			failedLaunches[one.spec.ID] = true
			staleSkipped[one.spec.ID] = true
			continue
		}
		if !launchStaged(ctx, logger, launcher, j, nodeID, one, running, exitEvents, peerService, views, sampler) {
			failedLaunches[one.spec.ID] = true
			noteFailedStart(running, one.spec)
		}
	}

	reapDisplaced(ctx, logger, nodeID, workloadsView, running, peerService)
}

// stageStartConcurrency caps the prefetch worker pool in one tick.
// Staging is fetch and extract bound, so four workers overlap the
// waits without flooding the loopback registry.
const stageStartConcurrency = 4

// stagedWorkload is the outcome of staging one spec for a tick: the
// binary path for a file spec, or the rootfs plus image config for an
// image spec. ok false means staging failed (or the tick context was
// done before a worker could start); the start phase records the
// failed-start placeholder for a real stage failure, and the next
// tick retries from a clean stage.
type stagedWorkload struct {
	spec    workload.Spec
	binPath string
	rootfs  string
	imgCfg  blob.ImageConfig
	ok      bool
}

// prefetchShutdownGrace bounds how long prefetchStages waits for
// wedged workers after ctx is done. It applies only on the ctx-done
// path: while ctx is alive the barrier waits for every worker (see
// prefetchStages). A var so unit tests shrink it; production keeps
// the 5s bound.
var prefetchShutdownGrace = 5 * time.Second

// prefetchStages stages every spec concurrently (bounded by
// stageStartConcurrency) and returns one result per spec in input
// order. Workers write distinct preallocated result slots (under
// a mutex that only arbitrates the shutdown-abandon path below)
// and stage into per-spec directories; the blob fetch client is
// built per fetch and the sync nudge (blobEnsurer.Ensure) is mutex
// guarded in the syncer. Workers must never touch the running map,
// the blocked tracker, the journal, or any launcher: staging only,
// plus the logger. One goroutine per spec is launched even for
// huge spec lists; the goroutines beyond the cap block on the
// semaphore (or ctx.Done), so stage bodies stay bounded at
// stageStartConcurrency while blocked goroutines are not.
//
// The batch is a barrier: every launch this tick waits for the
// slowest stage, so one slow blob delays all starts behind it even
// though staging overlaps. While ctx is alive that wait is
// unbounded (a ctx-ignoring fetch wedges the tick, as in the old
// sequential path; no watchdog is interposed, see startProcess).
// Only the ctx-done path is bounded: once ctx is done, prefetch
// waits at most prefetchShutdownGrace for workers to finish, then
// returns with unfinished slots marked not-ok (their preallocated
// values) and sealed: abandoned workers finishing later drop
// their result instead of writing the returned slice. The launch
// loop's ctx check breaks before launching any of them.
func prefetchStages(ctx context.Context, logger *logs.Logger, specs []workload.Spec) []stagedWorkload {
	results := make([]stagedWorkload, len(specs))
	for i, spec := range specs {
		results[i] = stagedWorkload{spec: spec}
	}
	var mu sync.Mutex
	abandoned := false
	writeResult := func(i int, one stagedWorkload) {
		mu.Lock()
		defer mu.Unlock()
		if !abandoned {
			results[i] = one
		}
	}
	sem := make(chan struct{}, stageStartConcurrency)
	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				writeResult(i, stagedWorkload{spec: spec})
				return
			}
			defer func() { <-sem }()
			writeResult(i, stageOneSpec(ctx, logger, spec))
		})
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return results
	case <-ctx.Done():
	}
	grace := time.NewTimer(prefetchShutdownGrace)
	defer grace.Stop()
	select {
	case <-done:
	case <-grace.C:
		// Seal the results: unfinished slots keep their
		// preallocated not-ok values, and late workers drop
		// theirs. The launch loop observes ctx done and
		// launches none.
		mu.Lock()
		abandoned = true
		mu.Unlock()
	}
	return results
}

// launchStaged starts one prefetched spec: image specs launch from
// the staged rootfs and config, file specs from the staged binary.
// It reports whether a process launched so the caller can record
// failed-start backoff on failure; a failed stage reports false
// without launching.
func launchStaged(
	ctx context.Context,
	logger *logs.Logger,
	launcher proc.Launcher,
	j journal.Journal,
	nodeID uuid.UUID,
	one stagedWorkload,
	running map[uuid.UUID]*WorkloadEntry,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
) bool {
	if !one.ok {
		return false
	}
	if proc.IsImageDigest(one.spec.Image) {
		return launchStagedImage(ctx, logger, j, nodeID, one.spec, one.rootfs, one.imgCfg, running, exitEvents, peerService, views, sampler)
	}
	return launchWorkloadProcess(ctx, logger, launcher, j, nodeID, one.spec, one.binPath, running, exitEvents, peerService, views, sampler)
}

// depsStillLaunchable revalidates spec's dependencies immediately
// before its launch, against the live workloads view. The plan gate
// (depsReadyForDispatch) passed on the Phase A snapshot and on
// starting-set intent, but prefetch runs concurrently with peersync
// and journal applies: a gating dependency may have been removed,
// reassigned, or drifted since the plan, and launching the dependent
// behind it would resurrect a stale pairing. It reports false (logging
// the reason at Debug) when any gating dependency:
//
//   - failed or stale-skipped earlier in this launch loop
//     (failedLaunches / staleSkipped; the stale set covers a
//     dependency whose own plannedSpecStillCurrent check fired
//     before this dependent's turn),
//   - is stopping (the running-entry guard, as in
//     depsReadyForDispatch),
//   - reads back from the live view missing, removed, assigned
//     elsewhere, or fingerprint-drifted from its Phase A planned
//     snapshot (lookup failures also report false, mirroring
//     plannedSpecStillCurrent), or
//   - is neither running live nor in the starting set (planned
//     intent): a gating dependency that is not ready anymore.
//
// A dependency that was irrelevant at plan time (unknown, removed,
// unassigned, or elsewhere-assigned in the planned snapshot) never
// gates here either, exactly as depsReadyForDispatch ignores it; a
// self-dependency never gates. A running or starting dependency with
// a live view matching its planned snapshot is ready. A suppressed
// dependent gets no placeholder: the next tick's plan redecides
// against the then-live view. A nil view skips the live recheck
// defensively (the tick path always has one: the plan list came from
// it), leaving the failure, stopping, and readiness checks.
func depsStillLaunchable(
	ctx context.Context,
	logger *logs.Logger,
	workloadsView *journalview.Workloads,
	nodeID uuid.UUID,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
	starting map[uuid.UUID]bool,
	plannedSnapshots map[uuid.UUID]workload.Spec,
	failedLaunches map[uuid.UUID]bool,
	staleSkipped map[uuid.UUID]bool,
) bool {
	for _, dep := range spec.DependsOn {
		if !depStillLaunchable(ctx, logger, workloadsView, nodeID, spec.ID, dep, running, starting, plannedSnapshots, failedLaunches, staleSkipped) {
			return false
		}
	}
	return true
}

// depStillLaunchable is the per-dependency verdict inside
// depsStillLaunchable: true when this one dependency does not block
// spec's launch this tick (irrelevant at plan time, or gating and
// still current and ready).
func depStillLaunchable(
	ctx context.Context,
	logger *logs.Logger,
	workloadsView *journalview.Workloads,
	nodeID uuid.UUID,
	specID, dep uuid.UUID,
	running map[uuid.UUID]*WorkloadEntry,
	starting map[uuid.UUID]bool,
	plannedSnapshots map[uuid.UUID]workload.Spec,
	failedLaunches map[uuid.UUID]bool,
	staleSkipped map[uuid.UUID]bool,
) bool {
	if dep == specID {
		return true
	}
	if failedLaunches[dep] {
		logger.Debug("skipping launch, dependency failed this tick", logs.String("id", specID.String()), logs.String("dep", dep.String()))
		return false
	}
	if staleSkipped[dep] {
		logger.Debug("skipping launch, dependency stale this tick", logs.String("id", specID.String()), logs.String("dep", dep.String()))
		return false
	}
	planned, ok := plannedSnapshots[dep]
	if !ok || planned.Removed || planned.AssignedNodeID != nodeID {
		return true
	}
	if depEntryStopping(running, dep) {
		logger.Debug("skipping launch, dependency stopping", logs.String("id", specID.String()), logs.String("dep", dep.String()))
		return false
	}
	if !depLiveCurrent(ctx, logger, workloadsView, nodeID, specID, dep, planned) {
		return false
	}
	if !depReadyByRunning(running, starting, dep) {
		logger.Debug("skipping launch, dependency not ready", logs.String("id", specID.String()), logs.String("dep", dep.String()))
		return false
	}
	return true
}

// depReadyByRunning reports whether dep is ready by local launch
// state alone: planned into this tick's starting set (intent), or
// holding a live running entry. An exited predecessor that is not
// restarting this tick is not ready.
func depReadyByRunning(running map[uuid.UUID]*WorkloadEntry, starting map[uuid.UUID]bool, dep uuid.UUID) bool {
	if starting[dep] {
		return true
	}
	entry, ok := running[dep]
	return ok && entry != nil && entry.ExitStatus == nil
}

// depLiveCurrent re-reads one gating dependency from the live view
// and compares it against its Phase A planned snapshot: missing,
// removed, elsewhere-assigned, drifted, or a failed lookup all
// report false. A nil view skips the recheck defensively.
func depLiveCurrent(ctx context.Context, logger *logs.Logger, workloadsView *journalview.Workloads, nodeID, specID, dep uuid.UUID, planned workload.Spec) bool {
	if workloadsView == nil {
		return true
	}
	live, err := workloadsView.Get(ctx, dep)
	if err != nil {
		logger.Debug("skipping launch, dependency lookup failed", logs.String("id", specID.String()), logs.String("dep", dep.String()), logs.Error(err))
		return false
	}
	if live == nil || live.Removed || live.AssignedNodeID != nodeID || specFingerprint(*live) != specFingerprint(planned) {
		logger.Debug("skipping launch, dependency no longer current", logs.String("id", specID.String()), logs.String("dep", dep.String()))
		return false
	}
	return true
}

// plannedSpecStillCurrent revalidates one planned spec against the
// workloads view the tick's list came from, before its prefetched
// stage launches. Prefetch runs concurrently with peersync and
// journal applies, so the spec may have been removed, reassigned,
// or edited (drifted) since the plan snapshot. It reports false
// (logging the reason at Debug) when the current spec is missing
// or tombstoned, is assigned to another node, or its
// start-relevant fingerprint differs from the planned spec's.
// Lookup failures also report false: launching on uncertain
// freshness would resurrect a stale plan. A nil view cannot happen
// on the tick path (the list already came from it) and skips the
// check defensively.
func plannedSpecStillCurrent(ctx context.Context, logger *logs.Logger, workloadsView *journalview.Workloads, nodeID uuid.UUID, planned workload.Spec) bool {
	if workloadsView == nil {
		return true
	}
	current, err := workloadsView.Get(ctx, planned.ID)
	if err != nil {
		logger.Debug("skipping launch, planned spec lookup failed", logs.String("id", planned.ID.String()), logs.String("reason", "lookup failed"), logs.Error(err))
		return false
	}
	if current == nil {
		logger.Debug("skipping launch, planned spec no longer current", logs.String("id", planned.ID.String()), logs.String("reason", "not found"))
		return false
	}
	if current.Removed {
		logger.Debug("skipping launch, planned spec no longer current", logs.String("id", planned.ID.String()), logs.String("reason", "removed"))
		return false
	}
	if current.AssignedNodeID != nodeID {
		logger.Debug("skipping launch, planned spec no longer current", logs.String("id", planned.ID.String()), logs.String("reason", "assigned elsewhere"))
		return false
	}
	if specFingerprint(*current) != specFingerprint(planned) {
		logger.Debug("skipping launch, planned spec no longer current", logs.String("id", planned.ID.String()), logs.String("reason", "drifted"))
		return false
	}
	return true
}

// reapDisplaced stops running processes whose live spec no longer points
// here, and drops exited entries the view has moved on from. Preemption
// unassigns live specs on live nodes; without this the victim process
// would run forever with nobody owning it. Lookups that fail or miss
// leave entries alone: uncertainty never kills.
func reapDisplaced(
	ctx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	workloadsView *journalview.Workloads,
	running map[uuid.UUID]*WorkloadEntry,
	peerService *peerdiscovery.MemberService,
) {
	for id, entry := range running {
		if entry == nil {
			continue
		}
		spec, err := workloadsView.Get(ctx, id)
		if err != nil {
			logger.Debug("reap lookup failed, leaving entry", logs.String("id", id.String()), logs.Error(err))
			continue
		}
		if spec == nil {
			continue
		}
		if !spec.Removed && spec.AssignedNodeID == nodeID {
			continue
		}
		if entry.ExitStatus == nil && !entry.Stopping {
			stopWorkloadProcess(logger, entry.Spec, running)
			continue
		}
		if entry.ExitStatus != nil {
			removeStageDir(logger, entry.Spec)
			delete(running, id)
			peerService.SetWorkloadCount(countLiveEntries(running))
		}
	}
}

// specsByID indexes listed specs for dependency gates.
func specsByID(specs []workload.Spec) map[uuid.UUID]workload.Spec {
	byID := make(map[uuid.UUID]workload.Spec, len(specs))
	for _, spec := range specs {
		byID[spec.ID] = spec
	}
	return byID
}

// blockedStallThreshold is how long a workload may wait on same-node
// dependencies before the reconciler reports the stall. The wait never
// auto-breaks: placement correctness outranks liveness, and an operator
// must resolve the cycle. CheckNoCycle stays submit-path only; stored
// or remote specs bypass it, so a hand-written cycle stalls here
// forever by design, loudly. Wall time, not tick count: wakeup-driven
// reconcile runs must not shrink the 60s stall window under event load
// (the same semantics 60 ticks at the 1s tick and 12 ticks at the old
// 5s tick preserved). A var so unit tests can shrink it; production
// keeps the 60s bound. Tests in this package mostly backdate the
// tracker's since stamp instead of mutating this var, so parallel
// readers never race a writer.
var blockedStallThreshold = 60 * time.Second

// blockedTracker records when each workload started waiting on
// dependencies (since), whether the crossing warning already fired
// (warned, distinct from journal success), and which workloads already
// recorded their stall edge (reported). pending retains the built stall
// event across retries until recording fully succeeds, so a retry after
// an append-ok/apply-fail reuses the same event ID (journal dedup by ID)
// instead of minting a duplicate logical event. reported is set only
// on recording success, so a journal failure at or past the threshold
// retries on later runs instead of losing the edge forever.
// Main-loop owned.
type blockedTracker struct {
	since    map[uuid.UUID]time.Time
	warned   map[uuid.UUID]bool
	reported map[uuid.UUID]bool
	pending  map[uuid.UUID]journal.Event
}

// newBlockedTracker builds an empty stall tracker for the main loop.
func newBlockedTracker() *blockedTracker {
	return &blockedTracker{
		since:    make(map[uuid.UUID]time.Time),
		warned:   make(map[uuid.UUID]bool),
		reported: make(map[uuid.UUID]bool),
		pending:  make(map[uuid.UUID]journal.Event),
	}
}

// resetBlocked clears one workload's stall wait and edge memory after
// progress. A nil tracker is a no-op for callers without tracking.
func resetBlocked(blocked *blockedTracker, id uuid.UUID) {
	if blocked == nil {
		return
	}
	delete(blocked.since, id)
	delete(blocked.warned, id)
	delete(blocked.reported, id)
	delete(blocked.pending, id)
}

// ensureBlockedMaps lazily initializes a hand-built zero tracker's maps,
// so it behaves like one from newBlockedTracker. Callers pass a non-nil
// tracker; the nil case is noteBlockedTick's early return.
func ensureBlockedMaps(blocked *blockedTracker) {
	if blocked.since == nil {
		blocked.since = make(map[uuid.UUID]time.Time)
	}
	if blocked.warned == nil {
		blocked.warned = make(map[uuid.UUID]bool)
	}
	if blocked.reported == nil {
		blocked.reported = make(map[uuid.UUID]bool)
	}
	if blocked.pending == nil {
		blocked.pending = make(map[uuid.UUID]journal.Event)
	}
}

// noteBlockedTick records one more reconcile run finding the workload
// waiting on same-node dependencies. The first run of a wait stamps
// since from the clock; later runs measure wall time from that stamp,
// so wakeup-driven runs cannot shrink the stall window. On crossing
// the stall threshold it warns once naming the workload and its
// dependencies and records one workload.unhealthy edge so the stall is
// visible in the journal, not just logs. The edge records only on
// success: a failed journal write retries on the next run, like
// signalUnhealthy, instead of being lost past the threshold, and the
// warn stays once (warned) across those retries. The built event is
// retained in the tracker across retries, so an append-ok/apply-fail
// retry re-records the same event ID rather than a duplicate. Later
// runs stay debug-quiet until progress resets the wait.
func noteBlockedTick(ctx context.Context, logger *logs.Logger, j journal.Journal, views []journalview.View, nodeID uuid.UUID, spec workload.Spec, blocked *blockedTracker) {
	if blocked == nil {
		return
	}
	ensureBlockedMaps(blocked)
	now := clock.Now()
	since, ok := blocked.since[spec.ID]
	if !ok {
		since = now
		blocked.since[spec.ID] = since
	}
	elapsed := now.Sub(since)
	if elapsed < blockedStallThreshold || blocked.reported[spec.ID] {
		return
	}
	if !blocked.warned[spec.ID] {
		logger.Warn("dependency stall: workload waits on dependencies",
			logs.String("id", spec.ID.String()),
			logs.Strings("depends_on", workloadIDStrings(spec.DependsOn)),
			logs.Uint64("blocked_for_ms", uint64(elapsed.Milliseconds())), //nolint:gosec // elapsed reached the stall threshold here, so it is never negative
		)
		blocked.warned[spec.ID] = true
	}
	if j == nil {
		return
	}
	event, ok := blocked.pending[spec.ID]
	if !ok {
		payload, err := json.Marshal(workload.Unhealthy{WorkloadID: spec.ID})
		if err != nil {
			logger.Error("marshal unhealthy event", logs.Error(err))
			return
		}
		event = journal.NewEvent(nodeID, journalview.EventTypeWorkloadUnhealthy, payload)
		blocked.pending[spec.ID] = event
	}
	err := journalview.RecordEventAndLog(ctx, logger, j, views, event, "workload.unhealthy",
		logs.String("workload_id", spec.ID.String()),
	)
	if err != nil {
		logger.Error("record event failed", logs.Error(err))
		return
	}
	blocked.reported[spec.ID] = true
	delete(blocked.pending, spec.ID)
}

// pruneBlocked drops stall waits for specs that left the view, so a
// removed workload never carries a stale wait into a future same-ID spec.
func pruneBlocked(blocked *blockedTracker, specs []workload.Spec) {
	if blocked == nil {
		return
	}
	live := make(map[uuid.UUID]struct{}, len(specs))
	for _, spec := range specs {
		live[spec.ID] = struct{}{}
	}
	for id := range blocked.since {
		_, ok := live[id]
		if !ok {
			delete(blocked.since, id)
			delete(blocked.warned, id)
			delete(blocked.reported, id)
			delete(blocked.pending, id)
		}
	}
	for id := range blocked.pending {
		_, ok := live[id]
		if !ok {
			delete(blocked.pending, id)
		}
	}
}

// workloadIDStrings renders dependency IDs for stall logs.
func workloadIDStrings(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

// depsReady reports whether spec's same-node dependencies are running,
// with no specs starting this tick. It is the single-spec gate used by
// direct callers; the tick path uses depsReadyForDispatch.
func depsReady(running map[uuid.UUID]*WorkloadEntry, specs map[uuid.UUID]workload.Spec, nodeID uuid.UUID, spec workload.Spec) bool {
	return depsReadyForDispatch(running, specs, nodeID, spec, nil)
}

// depsReadyForDispatch reports whether spec's same-node dependencies
// are running. A dependency gates only when it is live and assigned
// to this node: unknown, removed, unassigned, or elsewhere-assigned
// IDs are ignored, never waited on, and the spec itself is skipped
// so a hand-written cycle cannot stall it forever. Health is not
// consulted: flapping health must not stall dependents in sympathy.
// The starting set adds specs planned earlier this tick: a dependency
// planned earlier in the same tick counts as running even though its
// insert into the running map lands in the sequential start phase.
// The set records intent, not launch success, so the launch loop
// re-checks outcomes: a dependent whose dependency's stage or start
// fails this tick is suppressed without a placeholder (see
// failedLaunches in reconcileTick), and the next tick's plan sees
// the dependency placeholder's exited entry and gates normally. A
// stopping dependency is going away, so it is not
// ready even when it also appears in starting: the explicit Stopping
// check on the running entry runs before the starting shortcut. (A
// stopping entry is never planned into starting, because its plan
// returns false as already running, so the shortcut alone would also
// be safe; the guard keeps the running-entry path authoritative.)
func depsReadyForDispatch(running map[uuid.UUID]*WorkloadEntry, specs map[uuid.UUID]workload.Spec, nodeID uuid.UUID, spec workload.Spec, starting map[uuid.UUID]bool) bool {
	for _, dep := range spec.DependsOn {
		if dep == spec.ID {
			continue
		}
		depSpec, ok := specs[dep]
		if !ok || depSpec.Removed || depSpec.AssignedNodeID != nodeID {
			continue
		}
		if depEntryStopping(running, dep) {
			return false
		}
		if starting[dep] {
			continue
		}
		entry, ok := running[dep]
		if !ok || entry == nil || entry.ExitStatus != nil {
			return false
		}
	}
	return true
}

// depEntryStopping reports whether running holds a stopping entry for
// dep. A missing or nil entry is not stopping; the caller's normal
// readiness check reports those.
func depEntryStopping(running map[uuid.UUID]*WorkloadEntry, dep uuid.UUID) bool {
	entry, ok := running[dep]
	return ok && entry != nil && entry.Stopping
}

// reconcileRemovedSpec handles cleanup for specs that have been marked as removed.
func reconcileRemovedSpec(
	logger *logs.Logger,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
	entry *WorkloadEntry,
	peerService *peerdiscovery.MemberService,
) {
	if entry == nil {
		delete(running, spec.ID)
		removeStageDir(logger, spec)
		return
	}
	if !entry.Stopping && entry.ExitStatus == nil {
		stopWorkloadProcess(logger, spec, running)
	}
	if entry.ExitStatus != nil {
		delete(running, spec.ID)
		removeStageDir(logger, spec)
		peerService.SetWorkloadCount(countLiveEntries(running))
	}
}

// removeStageDir removes the per-spec stage directory after a removed
// spec drops its entry, so binary trees and assembled image rootfs dirs
// (same stage scheme) do not accumulate. Failures stay debug-quiet:
// the next removed tick retries the removal.
func removeStageDir(logger *logs.Logger, spec workload.Spec) {
	dir, err := stageDirPath(spec.ID)
	if err != nil {
		logger.Debug("stage dir path for removed workload", logs.String("id", spec.ID.String()), logs.Error(err))
		return
	}
	// .new/.old siblings from an interrupted atomic publish retire
	// with the live tree, or they accumulate one pair per failure.
	for _, suffix := range []string{"", ".new", ".old"} {
		err = os.RemoveAll(dir + suffix)
		if err != nil {
			logger.Debug("stage dir remove for removed workload", logs.String("id", spec.ID.String()), logs.Error(err))
		}
	}
}

// reconcileWorkloadSpec checks a single workload spec and drives process creation, restart, or removal.
//
// It is the single-spec wrapper over the tick's three phases: plan
// the spec, then stage and launch it synchronously on this goroutine.
// The tick path (reconcileTick) plans every spec first, prefetches
// stages in parallel, and launches sequentially, recording
// failed-start backoff in the launch loop; this wrapper preserves
// the same plan, stage, launch, and backoff behavior for direct
// callers (tests, one-off reconciles).
//
//nolint:unparam // wrapper shape pinned by existing tests and direct callers; the tick path plans via planWorkloadSpec and stages in parallel.
func reconcileWorkloadSpec(
	ctx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	launcher proc.Launcher,
	j journal.Journal,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
	blocked *blockedTracker,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
	specs map[uuid.UUID]workload.Spec,
) {
	if planWorkloadSpec(ctx, logger, nodeID, j, spec, running, blocked, peerService, views, specs, nil) {
		started := startProcess(ctx, logger, launcher, j, nodeID, spec, running, exitEvents, peerService, views, sampler)
		if !started {
			noteFailedStart(running, spec)
		}
	}
}

// planWorkloadSpec runs every sequential decision for one spec:
// removal cleanup, drift stop, running and exited checks, failed-start
// backoff gating (via handleExitedEntry), and the dependency gate. It
// reports whether the spec should start this tick; staging and
// launching happen later (prefetchStages plus the launch loop in
// reconcileTick, startProcess in the single-spec wrapper above).
// starting carries specs already planned this tick for the dependency
// gate; nil means no same-tick starts.
//
// All decision logic stays sequential here, in the same order the
// old interleaved loop ran it, so plan-phase side effects (tombstone
// cleanup, drift stops, blocked-tracker updates, exited-entry
// handling) land before any launch this tick, exactly as before.
func planWorkloadSpec(
	ctx context.Context,
	logger *logs.Logger,
	nodeID uuid.UUID,
	j journal.Journal,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
	blocked *blockedTracker,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	specs map[uuid.UUID]workload.Spec,
	starting map[uuid.UUID]bool,
) bool {
	entry, exists := running[spec.ID]

	// 1. Spec was removed -> stop process if running, or purge entry if exited.
	// Checked before the assignment guard: a tombstone retains the
	// deleter's copy of AssignedNodeID, which may name another node
	// after a reassignment, and the local duplicate must still stop.
	if spec.Removed {
		resetBlocked(blocked, spec.ID)
		reconcileRemovedSpec(logger, spec, running, entry, peerService)
		return false
	}

	if spec.AssignedNodeID != nodeID {
		return false
	}

	// 2. Spec drift on a running process -> stop it; the exited
	// entry below picks up the new spec after the normal exit cleanup.
	// Checked before the running early-return so drift always stops.
	// Behavior change: image drift alone used to restart; now HostPort,
	// ContainerPort, Files, and Resources drift restart the same way, so
	// a same-image port or resource edit converges instead of sticking
	// on the old process.
	if stopOnDrift(logger, spec, entry, exists, running) {
		return false
	}

	// 3. Workload is actively running -> nothing to do.
	if exists && (entry == nil || entry.ExitStatus == nil) {
		return false
	}

	// 4. Workload previously exited -> restart, update, or wait.
	if exists && entry != nil && entry.ExitStatus != nil {
		if !handleExitedEntry(entry, spec, running, peerService) {
			return false
		}
	}

	// 5. Start new process instance, gated on same-node dependencies.
	if !depsReadyForDispatch(running, specs, nodeID, spec, starting) {
		noteBlockedTick(ctx, logger, j, views, nodeID, spec, blocked)
		logger.Debug("waiting on dependencies", logs.String("id", spec.ID.String()))
		return false
	}
	resetBlocked(blocked, spec.ID)
	return true
}

// errStartFailed marks a placeholder entry's exit status: no process
// ever ran, so the code is the transport-failure -1 and this cause.
var errStartFailed = errors.New("workload start failed")

// startFingerprintFields is the start-relevant subset of a spec used
// for failed-start keying. Placement and policy fields are excluded
// on purpose: AssignmentEpoch, AssignedNodeID, DependsOn, QoS, and
// Restart changes say nothing about whether staging/starting the
// desired process can now succeed, so they must not reset the
// failed-start backoff streak (an epoch bump on reassignment would
// otherwise retry a missing blob immediately on every move).
type startFingerprintFields struct {
	Image              string
	Command            []string
	Env                map[string]string
	Resources          workload.Resources
	ID                 uuid.UUID
	Removed            bool
	HostPort           uint16
	ContainerPort      uint16
	StopTimeoutSeconds int
	HealthAction       workload.HealthAction
	HealthPath         string
	HealthProbe        workload.HealthProbe
	HealthCommand      []string
	Files              []workload.FileRef
}

// normalizedStrings copies in into a non-nil slice so nil and empty
// fingerprint equally.
func normalizedStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// normalizedEnv copies in into a non-nil map so nil and empty
// fingerprint equally. JSON marshaling sorts map keys.
func normalizedEnv(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

// normalizedFiles copies in into a non-nil slice so nil and empty
// fingerprint equally.
func normalizedFiles(in []workload.FileRef) []workload.FileRef {
	out := make([]workload.FileRef, len(in))
	copy(out, in)
	return out
}

// specFingerprint renders the start-relevant normalized spec content
// for failed-start keying (see startFingerprintFields for the excluded
// fields). A marshal failure falls back to the Go-syntax rendering of
// the same normalized fields, still unique per distinct start-relevant
// value and still blind to excluded fields.
func specFingerprint(spec workload.Spec) string {
	fields := startFingerprintFields{
		Image:              spec.Image,
		Command:            normalizedStrings(spec.Command),
		Env:                normalizedEnv(spec.Env),
		Resources:          spec.Resources,
		ID:                 spec.ID,
		Removed:            spec.Removed,
		HostPort:           spec.HostPort,
		ContainerPort:      spec.ContainerPort,
		StopTimeoutSeconds: spec.StopTimeoutSeconds,
		HealthAction:       spec.HealthAction,
		HealthPath:         spec.HealthPath,
		HealthProbe:        spec.HealthProbe,
		HealthCommand:      normalizedStrings(spec.HealthCommand),
		Files:              normalizedFiles(spec.Files),
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return fmt.Sprintf("%#v", fields)
	}
	return string(raw)
}

// noteFailedStart records one failed start as a placeholder exited
// entry carrying the exponential backoff streak. The same spec keeps
// escalating through backOff; a changed spec resets the streak, and a
// real exited predecessor's streak carries into the placeholder.
func noteFailedStart(running map[uuid.UUID]*WorkloadEntry, spec workload.Spec) {
	key := specFingerprint(spec)
	count := 1
	old := running[spec.ID]
	if old != nil && old.ExitStatus != nil {
		if old.startFailed && old.specKey != key {
			count = 1
		} else {
			count = old.restartCount + 1
		}
	}
	now := clock.Now()
	running[spec.ID] = &WorkloadEntry{
		Spec:         spec,
		ExitStatus:   &proc.ExitStatus{Code: -1, Err: errStartFailed},
		startFailed:  true,
		specKey:      key,
		restartCount: count,
		startedAt:    now,
		exitedAt:     now,
		restartAfter: now.Add(backOff(count)),
	}
}

// stopOnDrift stops a running process whose spec differs from the
// view, reporting whether it acted. The exited entry picks up the new
// spec through the normal exit path on a later tick.
// Drift covers image, ports, files, resources, command, env, health,
// stop timeout, and QoS: any of those restarts through this same path.
func stopOnDrift(
	logger *logs.Logger,
	spec workload.Spec,
	entry *WorkloadEntry,
	exists bool,
	running map[uuid.UUID]*WorkloadEntry,
) bool {
	if !exists || entry == nil || entry.ExitStatus != nil || entry.Stopping || !specDrifted(entry.Spec, spec) {
		return false
	}
	logger.Info("spec update, stopping old process",
		logs.String("id", spec.ID.String()))
	stopWorkloadProcess(logger, entry.Spec, running)
	return true
}

// specDrifted reports whether the live spec needs a restart to converge:
// image, ports, files, resources, command, env, health, stop timeout,
// or QoS changed. Same-image edits restart through this same path.
func specDrifted(old, next workload.Spec) bool {
	return specDriftedPlacement(old, next) || specDriftedRuntime(old, next)
}

// specDriftedPlacement covers the placement-shaped fields: image, ports,
// files, and resources. Files are skipped on image-digest workloads:
// the rootfs comes from the manifest, so staged files are ignored at
// start and must not restart the process here either. Ports are also
// skipped on image-digest workloads: the payload binds its own ports
// on the shared host network, so HostPort and ContainerPort stay 0/0.
func specDriftedPlacement(old, next workload.Spec) bool {
	if old.Image != next.Image {
		return true
	}
	if proc.IsImageDigest(old.Image) {
		return old.Resources != next.Resources
	}
	if old.HostPort != next.HostPort || old.ContainerPort != next.ContainerPort {
		return true
	}
	if old.Resources != next.Resources {
		return true
	}
	if len(old.Files) != len(next.Files) {
		return true
	}
	for i := range old.Files {
		if old.Files[i] != next.Files[i] {
			return true
		}
	}
	return false
}

// specDriftedRuntime covers the in-process fields: a changed command,
// env, health check, stop timeout, or QoS needs a fresh process to
// converge, since the fast beat only reads the running spec.
func specDriftedRuntime(old, next workload.Spec) bool {
	if !slices.Equal(old.Command, next.Command) {
		return true
	}
	if !maps.Equal(old.Env, next.Env) {
		return true
	}
	if old.HealthAction != next.HealthAction ||
		old.HealthProbe != next.HealthProbe ||
		!slices.Equal(old.HealthCommand, next.HealthCommand) ||
		old.HealthPath != next.HealthPath {
		return true
	}
	if old.StopTimeoutSeconds != next.StopTimeoutSeconds {
		return true
	}
	if old.QoS != next.QoS {
		return true
	}
	return false
}

// handleExitedEntry processes an exited entry and reports whether to
// start a fresh process now. A failed-start placeholder retries on its
// backoff streak (a changed start-relevant spec resets it). An explicit
// spec update (ports, files, or resources) drops policy but keeps the
// backoff: the operator ordered a new spec, so a Never policy still
// restarts, but the normal cooldown still paces a hot crash loop.
// Otherwise the restart policy decides, with a recorded health-stop
// intent reviving a graceful exit the health verdict caused.
//
// Failed-start retries ignore the restart policy, RestartNever
// included, by design: a failed start is not a process exit. No
// process ever ran, so there is nothing to leave stopped; the desired
// spec is simply not yet converged (for example its blob has not
// synced). Honoring Never here would strand that spec forever -
// until an unrelated edit - and a missing blob arriving later would
// never start the workload. Backoff still paces the retries, and once
// a process does start and exit, the policy governs as usual.
func handleExitedEntry(entry *WorkloadEntry, spec workload.Spec, running map[uuid.UUID]*WorkloadEntry, peerService *peerdiscovery.MemberService) bool {
	if entry.startFailed {
		if entry.specKey != specFingerprint(spec) {
			return true
		}
		if entry.restartAfter.After(clock.Now()) {
			return false
		}
		return true
	}
	if specDrifted(entry.Spec, spec) {
		// Drift restarts ride the same cooldown as normal restarts.
		// Without this a crash-looping workload that also drifted
		// would bypass backoff on every tick.
		if entry.restartAfter.After(clock.Now()) {
			return false
		}
		// Keep the exited entry until launchWithConfig overwrites
		// it: the restart streak carries over through it.
		peerService.SetWorkloadCount(countLiveEntries(running))
		return true
	}
	return evaluateRestart(entry, spec, running, peerService)
}

// evaluateRestart applies the restart policy to an exited entry. It
// reports whether to start a new instance now, clearing the old entry
// when policy allows. A health-stop intent revives regardless of the
// exit code (the health verdict caused the stop), still subject to
// backoff - unless the current spec says RestartNever. The intent was
// recorded under the spec running at probe time; an operator edit to
// Never after the health stop wins over the stale intent, which is
// cleared so a later policy edit cannot resurrect it. Cooling down or
// policy refusal both mean wait.
func evaluateRestart(entry *WorkloadEntry, spec workload.Spec, running map[uuid.UUID]*WorkloadEntry, peerService *peerdiscovery.MemberService) bool {
	if spec.Restart == workload.RestartNever {
		entry.healthStopIntent = false
		return false
	}
	if entry.healthStopIntent {
		if entry.restartAfter.After(clock.Now()) {
			return false
		}
		peerService.SetWorkloadCount(countLiveEntries(running))
		return true
	}
	if !shouldRestartWorkload(spec.Restart, *entry.ExitStatus) {
		return false // Restart policy dictates no restart; retain exited status entry.
	}
	if entry.restartAfter.After(clock.Now()) {
		// We are still cooling down, can't restart now.
		return false
	}

	// Keep the exited entry until launchWithConfig overwrites it:
	// the restart streak carries over through it.
	peerService.SetWorkloadCount(countLiveEntries(running))
	return true
}

// registryAddr returns the embedded registry address for file pulls.
// Loopback only: artifacts never cross the network except through the
// registry's own peer sync.
func registryAddr() string {
	return "127.0.0.1:" + strconv.Itoa(registry.Port)
}

// stageFetch pulls one blob for staging. A var so unit tests stub the
// registry with canned bytes; production pulls from the embedded
// registry over loopback.
var stageFetch = func(ctx context.Context, digest, dest string) error {
	artifacts := fileart.NewClient(registryAddr())
	return artifacts.PullTo(ctx, digest, dest)
}

// stageWorkloadBinary stages the file tree and returns the binary path.
// An empty Files list means no binary to run, so it fails closed without
// touching the fetcher. Stage failures nudge a blob fetch and report
// not-ok so the tick retries instead of launching a half-staged tree.
func stageWorkloadBinary(ctx context.Context, logger *logs.Logger, spec workload.Spec, stageDir string) (string, bool) {
	if len(spec.Files) == 0 {
		logger.Error("no files to stage, workload has no binary", logs.String("id", spec.ID.String()))
		return "", false
	}
	binPath, err := proc.StageFiles(ctx, stageFetch, spec, stageDir)
	if err != nil {
		logger.Debug("stage files, retrying next tick", logs.String("id", spec.ID.String()), logs.Error(err))
		ensureWantedFiles(ctx, logger, spec)
		return "", false
	}
	return binPath, true
}

// launchWorkloadProcess starts the staged binary, tracks the entry, and
// records the running event. It reports whether a process launched so
// the caller can record failed-start backoff on failure.
func launchWorkloadProcess(ctx context.Context, logger *logs.Logger, launcher proc.Launcher, j journal.Journal, nodeID uuid.UUID, spec workload.Spec, binPath string, running map[uuid.UUID]*WorkloadEntry, exitEvents chan<- ExitEvent, peerService *peerdiscovery.MemberService, views []journalview.View, sampler *node.Sampler) bool {
	cfg, err := buildStartConfig(spec, binPath, sampler)
	if err != nil {
		logger.Error("start config refused", logs.Error(err), logs.String("workload_id", spec.ID.String()))
		return false
	}
	return launchWithConfig(ctx, logger, launcher, j, nodeID, spec, cfg, running, exitEvents, peerService, views)
}

// launchWithConfig starts one staged config, tracks the entry, and
// records the running event. Image and binary starts share this tail
// so tracking, monitoring, and instance events stay identical. It
// reports whether a process launched. The fresh entry starts with a
// clear health-stop intent and failed-start marker: only the restart
// streak carries over from the exited predecessor. Successful starts
// log start_ms at Debug, paired with the stage_ms line from staging,
// so per-workload stage and start costs stay separable.
func launchWithConfig(ctx context.Context, logger *logs.Logger, launcher proc.Launcher, j journal.Journal, nodeID uuid.UUID, spec workload.Spec, cfg proc.StartConfig, running map[uuid.UUID]*WorkloadEntry, exitEvents chan<- ExitEvent, peerService *peerdiscovery.MemberService, views []journalview.View) bool {
	logger.Info("start workload process", logs.String("workload_id", spec.ID.String()), logs.Strings("args", cfg.Args), logs.Int("mem_mb", int(spec.Resources.MemoryMB)))
	startedLaunch := time.Now()
	handle, err := launcher.Start(ctx, cfg)
	if err != nil {
		logger.Error("start process", logs.Error(err), logs.String("workload_id", spec.ID.String()))
		return false
	}
	logger.Debug("started workload process", logs.String("id", spec.ID.String()), logs.Uint64("start_ms", uint64(time.Since(startedLaunch).Milliseconds()))) //nolint:gosec // elapsed since launch start is never negative

	entry := WorkloadEntry{
		Handle:    handle,
		Spec:      spec,
		startedAt: clock.Now(),
		done:      make(chan struct{}),
	}
	// Carry the crash-loop streak across entry replacement: an
	// exited predecessor's count escalates backOff until a run
	// survives a minute, which resets the streak.
	old := running[spec.ID]
	if old != nil && old.ExitStatus != nil {
		entry.restartCount = old.restartCount
		if old.exitedAt.Sub(old.startedAt) > time.Minute {
			entry.restartCount = 0
		}
	}
	running[spec.ID] = &entry
	peerService.SetWorkloadCount(countLiveEntries(running))

	// Spawn background exit monitor so both natural process exits and forced shutdowns
	// forward process termination events back to the main loop via exitEvents channel.
	go monitorProcessExit(ctx, &entry, exitEvents)

	recordInstanceEvent(ctx, logger, j, views, spec, nodeID, workload.StateRunning, handle.PID())
	return true
}

// stageOneSpec stages one spec into its per-spec stage dir and
// reports the result for the start phase. Image specs assemble (or
// reuse the digest cache) a rootfs; every other spec stages files.
// A malformed sha256-prefixed image name keeps the old binary-path
// warning so the misroute stays visible. Successful stages log
// stage_ms at Debug: per-workload stage time is the evidence that
// separates fetch and extract cost from sandbox start cost. This
// runs on prefetch worker goroutines in the tick path, so it must
// only touch staging state and the logger (see prefetchStages).
func stageOneSpec(ctx context.Context, logger *logs.Logger, spec workload.Spec) stagedWorkload {
	startedStage := time.Now()
	stageDir, err := stageDirPath(spec.ID)
	if err != nil {
		logger.Error("stage dir for workload", logs.Error(err), logs.String("id", spec.ID.String()))
		return stagedWorkload{spec: spec}
	}

	if proc.IsImageDigest(spec.Image) {
		rootfs, imgCfg, cached, ok := stageImageWorkload(ctx, logger, spec, stageDir)
		if !ok {
			return stagedWorkload{spec: spec}
		}
		logger.Debug("staged workload", logs.String("id", spec.ID.String()), logs.Uint64("stage_ms", uint64(time.Since(startedStage).Milliseconds())), logs.Bool("cached", cached)) //nolint:gosec // elapsed since stage start is never negative
		return stagedWorkload{spec: spec, rootfs: rootfs, imgCfg: imgCfg, ok: true}
	}
	if strings.HasPrefix(strings.ToLower(spec.Image), "sha256:") {
		logger.Error("malformed image digest, running binary path", logs.String("id", spec.ID.String()), logs.String("image", spec.Image))
	}

	binPath, ok := stageWorkloadBinary(ctx, logger, spec, stageDir)
	if !ok {
		return stagedWorkload{spec: spec}
	}
	logger.Debug("staged workload", logs.String("id", spec.ID.String()), logs.Uint64("stage_ms", uint64(time.Since(startedStage).Milliseconds()))) //nolint:gosec // elapsed since stage start is never negative
	return stagedWorkload{spec: spec, binPath: binPath, ok: true}
}

// startProcess stages the spec and starts it on the host. Image specs
// (Image as a manifest digest) assemble a rootfs and start sandboxed;
// every other spec stages files and starts the binary bare. Files
// stage before the process exists: the process can never observe a
// half-written set, and a missing blob (sync has not arrived) fails
// the start so the next tick retries. A required blob that never
// arrives blocks this workload forever by design; it must not start
// without its files. It reports whether a process launched.
//
// The tick path does not call this directly: reconcileTick plans
// every spec, prefetches stages in parallel (prefetchStages), then
// launches sequentially via launchStaged. This helper keeps the old
// synchronous stage-then-launch shape for direct callers, staging
// via stageOneSpec on the caller's goroutine. It never records the
// failed-start placeholder itself; callers that drive ticks
// (reconcileWorkloadSpec, the reconcileTick launch loop) note the
// failure so backoff stays on the RunLoop goroutine.
//
// Residual risk, acknowledged: staging a single spec here runs
// synchronously on the caller's goroutine. In the tick path the
// prefetch pool waits for every worker before launching, so a slow
// or wedged stage fetch still delays that tick's launches (and the
// RunLoop goroutine behind them) until the fetch returns or ctx
// cancellation propagates into it, though it no longer delays the
// other specs' staging. No stage-fetch watchdog is interposed: a
// total timeout could abort a legitimate large pull, and a
// no-progress timeout cannot tell wedged from merely slow (the SDK
// pulls to a temp file and the destination appears only at the
// final rename, so a flat destination size is not evidence of no
// progress; see waitStageFetch). The failed-start backoff bounds
// retry rate, not a single wedged fetch.
func startProcess(
	ctx context.Context,
	logger *logs.Logger,
	launcher proc.Launcher,
	j journal.Journal,
	nodeID uuid.UUID,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
) bool {
	one := stageOneSpec(ctx, logger, spec)
	return launchStaged(ctx, logger, launcher, j, nodeID, one, running, exitEvents, peerService, views, sampler)
}

// monitorProcessExit is the sole receiver on the handle's one-value
// Exited channel. It sets the entry's procExited flag before
// forwarding, so the SIGKILL timer observes completion through the
// flag and never competes for the channel (a competing receive could
// steal the real status and leave this monitor forwarding the closed
// channel's zero value). The forward send is detached from ctx
// cancellation: daemon shutdown cancels ctx, and dropping the send
// there would strand the exit record the drain is waiting for.
// Instead the send selects on the loopDone channel carried in ctx
// (see loopDoneKey), which RunLoop closes only when it returns, after
// the drain: during the drain the channel is still open, so the
// no-drop guarantee holds; after the loop returns, a monitor blocked
// on a full exitEvents queue drops the send and exits instead of
// leaking. Contexts without loopDone (tests) keep the blocking send.
// A closed Exited channel (producers close after the single send)
// delivers its value at once, so a monitor starting after the exit
// still drains without blocking.
func monitorProcessExit(
	ctx context.Context,
	entry *WorkloadEntry,
	exitEvents chan<- ExitEvent,
) {
	if entry == nil || entry.Handle == nil {
		return
	}
	exitStatus := <-entry.Exited()
	entry.procExited.Store(true)
	if exitEvents != nil {
		select {
		case exitEvents <- ExitEvent{WorkloadID: entry.Spec.ID, ExitStatus: exitStatus}:
		case <-loopDoneFrom(ctx):
		}
	}
}

// stopTimeout returns the graceful shutdown timeout duration for a workload spec.
// If StopTimeoutSeconds is <= 0, it defaults to 60 seconds.
func stopTimeout(spec workload.Spec) time.Duration {
	if spec.StopTimeoutSeconds > 0 {
		return time.Duration(spec.StopTimeoutSeconds) * time.Second
	}
	return 60 * time.Second
}

// stopWorkloadProcess initiates asynchronous shutdown of a host process by sending SIGTERM.
// If SIGTERM times out after stopTimeout(spec), a SIGKILL fallback is
// sent unless the target already exited: the timer watches the entry
// done channel closed by handleExitEvent and the monitor's procExited
// flag, so an already-recorded exit never gets signaled. (A narrow
// PID-reuse window between the fire-time check and the signal itself
// remains; see armSigkill.)
func stopWorkloadProcess(
	logger *logs.Logger,
	spec workload.Spec,
	running map[uuid.UUID]*WorkloadEntry,
) {
	entry, exists := running[spec.ID]
	if !exists || entry == nil || entry.Stopping {
		return
	}

	entry.Stopping = true
	entry.stoppingSince = clock.Now()
	if entry.done == nil {
		entry.done = make(chan struct{})
	}
	logger.Debug("stopping process", logs.String("id", spec.ID.String()))
	err := entry.Signal(syscall.SIGTERM)
	if err != nil {
		logger.Error("SIGTERM failed", logs.String("id", spec.ID.String()), logs.Error(err))
	}

	armSigkill(logger, entry, stopTimeout(spec))
}

// armSigkill launches the background fallback timer for SIGKILL
// escalation if SIGTERM times out. Detached from ctx on purpose: daemon
// shutdown cancels ctx, and aborting the timer there would strand
// SIGTERM-ignoring processes as orphans with no escalation. The timer
// watches entry.done (closed by handleExitEvent) and, at fire time,
// entry.procExited (set by the monitor, the sole Exited receiver):
// either completion cancels escalation, and this timer never receives
// from Exited itself.
//
// Residual TOCTOU: between the fire-time completion check and
// Signal(SIGKILL) the process can still exit and its PID be recycled,
// so the SIGKILL can land on an unrelated reused PID. The check
// narrows the window to that gap but cannot close it with PID-based
// signaling. The proper fix lives in the proc layer: open a pidfd at
// start (pidfd_open) and signal through it (pidfd_send_signal), which
// pins the target process. That is out of scope here; flagged as a
// follow-up in the proc package, not papered over in this timer.
func armSigkill(logger *logs.Logger, entry *WorkloadEntry, timeout time.Duration) {
	if entry == nil || entry.Handle == nil {
		return
	}
	go func() {
		timer := time.NewTimer(timeout)
		defer timer.Stop()

		if !sigkillDue(entry, timer.C) {
			return
		}
		logger.Warn("process SIGTERM timed out, sending SIGKILL", logs.String("id", entry.Spec.ID.String()))
		err := entry.Signal(syscall.SIGKILL)
		if err != nil {
			logger.Error("SIGKILL failed", logs.String("id", entry.Spec.ID.String()), logs.Error(err))
		}
	}()
}

// sigkillDue waits for the escalation timer and reports whether SIGKILL
// is due: the recorded-done channel or the monitor's procExited flag
// both cancel it. It never receives from the handle's Exited channel.
func sigkillDue(entry *WorkloadEntry, timeout <-chan time.Time) bool {
	done := entry.done
	if done != nil {
		select {
		case <-done:
			return false
		case <-timeout:
		}
	} else {
		<-timeout
	}
	if entry.procExited.Load() {
		return false
	}
	if done != nil {
		select {
		case <-done:
			return false
		default:
		}
	}
	return true
}

// shouldRestartWorkload determines if a workload should be restarted based on its restart policy and exit status.
// The empty policy is the pre-field default and means RestartAlways,
// matching submit validation, which accepts "" as always.
func shouldRestartWorkload(policy workload.RestartPolicy, status proc.ExitStatus) bool {
	switch policy {
	case "", workload.RestartAlways:
		return true
	case workload.RestartOnFailure:
		return status.Code != 0 || status.Err != nil
	case workload.RestartNever:
		return false
	default:
		return false
	}
}

// logProcessExit logs process exit status at appropriate log levels.
// Both launchers set Err non-nil exactly for non-zero exits (the
// sandbox path carries an exit error like os/exec does), so
// Err-branching treats both paths alike.
func logProcessExit(logger *logs.Logger, id uuid.UUID, status proc.ExitStatus) {
	if status.Err != nil {
		logger.Error("process exit error", logs.String("id", id.String()), logs.Int("code", status.Code), logs.Error(status.Err))
	} else {
		logger.Info("process exited cleanly", logs.String("id", id.String()), logs.Int("code", status.Code))
	}
}

// handleExitEvent processes process exit events in the main event loop,
// recording the stopped instance state. It closes the entry done channel
// so a pending SIGKILL timer cancels.
func handleExitEvent(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	nodeID uuid.UUID,
	id uuid.UUID,
	status proc.ExitStatus,
	running map[uuid.UUID]*WorkloadEntry,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
) {
	entry, exists := running[id]
	if !exists || entry == nil {
		return
	}

	logProcessExit(logger, id, status)

	entry.ExitStatus = &status
	entry.restartCount++
	now := clock.Now()
	entry.exitedAt = now
	entry.restartAfter = now.Add(backOff(entry.restartCount))
	if entry.done != nil {
		select {
		case <-entry.done:
		default:
			close(entry.done)
		}
	}

	if status.Code != 0 && entry.Spec.HostPort != 0 && !proc.IsImageDigest(entry.Spec.Image) && clock.Now().Sub(entry.startedAt) < time.Second {
		logger.Warn("process exited fast, possible port conflict",
			logs.String("id", id.String()),
			logs.Int("code", status.Code),
			logs.Uint16("host_port", entry.Spec.HostPort),
		)
	}

	recordInstanceEvent(ctx, logger, j, views, entry.Spec, nodeID, workload.StateStopped, 0)
	peerService.SetWorkloadCount(countLiveEntries(running))
}

// countLiveEntries counts entries without a recorded exit. Stopping
// entries still count: they hold the port and memory until the exit
// lands, so gossip must not promise their resources early.
func countLiveEntries(running map[uuid.UUID]*WorkloadEntry) int {
	count := 0
	for _, entry := range running {
		if entry != nil && entry.ExitStatus == nil {
			count++
		}
	}
	return count
}

// appendMemLimit strips any existing CONCORD_MEM_LIMIT_MB entries and
// appends the scheduled limit when positive. Stripping first keeps a
// hand-written spec env from stacking two limits, which would leave the
// payload reading a stale value.
func appendMemLimit(env []string, memMB int64) []string {
	const prefix = "CONCORD_MEM_LIMIT_MB="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	if memMB > 0 {
		out = append(out, prefix+strconv.FormatInt(memMB, 10))
	}
	return out
}

// checkBinaryEnvEntry enforces the submit env rules on one binary spec
// env entry: a control-free key of shape and length, no loader override,
// and a bounded control-free value. It mirrors workload.validateEnvEntry,
// which stays unexported on the submit side; hand-written journal lines
// bypass submit, so the reconciler rechecks here. Failures name the key.
func checkBinaryEnvEntry(k, v string) error {
	if hasControlBytes(k) {
		return fmt.Errorf("env key carries control bytes: %q", k)
	}
	if len(k) == 0 || len(k) > 128 {
		return fmt.Errorf("env key length out of range 1-128: %q", k)
	}
	if !isBinaryEnvKey(k) {
		return fmt.Errorf("env key must match [A-Za-z_][A-Za-z0-9_]*: %q", k)
	}
	if strings.HasPrefix(k, "LD_") {
		return fmt.Errorf("env key overrides the loader, rejected: %q", k)
	}
	if hasControlBytes(v) {
		return fmt.Errorf("env value for %q carries control bytes", k)
	}
	if len(v) > 4096 {
		return fmt.Errorf("env value for %q exceeds 4096 bytes: %d", k, len(v))
	}
	return nil
}

// isBinaryEnvKey mirrors workload.isEnvKey: ASCII letters, digits (not
// first), and underscores only. Mirrored here because workload keeps
// validation submit-side while the binary start path must recheck
// hand-written specs at launch.
func isBinaryEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := range len(k) {
		c := k[i]
		letter := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if letter || i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// hasControlBytes reports NUL and C0 control bytes plus DEL in s. A
// NUL would truncate the entry at exec; other controls smuggle terminal
// or log escapes through the boundary. It mirrors the image path rule
// so binary and image starts validate one control set.
func hasControlBytes(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// buildStartConfig renders the launcher start config from the spec and
// the staged binary path. A spec command runs minus its head: argv[0] is
// always the staged binary path, so Command[1:] become the process
// arguments. An empty spec command runs the binary bare. Spec env keys
// sort for determinism and LD_ keys fail closed here too: hand-written
// journal lines bypass submit validation. Host-process output flows
// into the sampler's per-workload log rings; a nil sampler leaves
// writers unset and output discards as before.
func buildStartConfig(spec workload.Spec, binPath string, sampler *node.Sampler) (proc.StartConfig, error) {
	args := spec.Command
	if len(args) > 0 {
		args = args[1:]
	}

	env := make([]string, 0, len(spec.Env)+1)
	for _, k := range slices.Sorted(maps.Keys(spec.Env)) {
		err := checkBinaryEnvEntry(k, spec.Env[k])
		if err != nil {
			return proc.StartConfig{}, err
		}
		env = append(env, k+"="+spec.Env[k])
	}
	// CONCORD_MEM_LIMIT_MB carries the scheduled memory request into
	// the process so memory-aware binaries can consume up to their cap.
	// Additive only: binaries that ignore unknown env are unaffected.
	env = appendMemLimit(env, spec.Resources.MemoryMB)

	cfg := proc.StartConfig{
		ID:      spec.ID,
		Epoch:   spec.AssignmentEpoch,
		BinPath: binPath,
		Args:    args,
		Env:     env,
		Dir:     filepath.Dir(binPath),
	}
	if sampler != nil {
		cfg.Stdout = sampler.LogWriter(spec.ID, node.LogStdout)
		cfg.Stderr = sampler.LogWriter(spec.ID, node.LogStderr)
	}

	return cfg, nil
}

// recordInstanceEvent writes a workload instance state event to the journal
// and applies it to views, like every other recorded event. Instance
// events previously appended journal bytes without applying views, so
// live generic indexes missed them until the next rebuild.
func recordInstanceEvent(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []journalview.View,
	spec workload.Spec,
	nodeID uuid.UUID,
	state workload.State,
	pid int,
) {
	inst := workload.Instance{
		State:  state,
		ID:     uuid.New(),
		SpecID: spec.ID,
		NodeID: nodeID,
		PID:    pid,
	}

	payload, err := json.Marshal(inst)
	if err != nil {
		logger.Error("marshal instance", logs.Error(err))
		return
	}

	event := journal.NewEvent(nodeID, journalview.EventTypeWorkloadInstancePrefix+string(state), payload)
	err = journalview.RecordEvent(ctx, j, views, event)
	if err != nil {
		logger.Error("record instance event", logs.Error(err))
	}
}

// stageDirPath returns the staging directory path for a given spec ID.
func stageDirPath(specID uuid.UUID) (string, error) {
	root, err := configdir.Dir()
	if err != nil {
		return "", fmt.Errorf("get user config dir: %w", err)
	}

	return filepath.Join(root, "stages", specID.String()), nil
}

// backOff computes an exponential backoff duration based on restart
// attempts: 2s, 4s, 8s, 16s, 32s, then capped at 60s. The streak
// itself is carried across entry replacement by launchWithConfig
// and reset by a run that survives over a minute.
func backOff(restartCount int) time.Duration {
	maxBackoff := time.Second * 60
	if restartCount < 1 {
		restartCount = 1
	}
	shift := restartCount - 1
	if shift > 5 {
		return maxBackoff
	}
	duration := time.Second << (1 + shift) // 2s, 4s, 8s, 16s, 32s, 64s capped below
	if duration > maxBackoff {
		return maxBackoff
	}
	return duration
}
