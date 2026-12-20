// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// fastTickInterval is the local health beat. It runs faster than the 1s
// reconcile tick because dead processes and failed health checks need
// millisecond-to-second reactions, not convergent ones. The fast
// beat reads local state only and never schedules, places, or syncs.
const fastTickInterval = 500 * time.Millisecond

// historyInterval captures trend history. Five seconds keeps an hour of
// context in 720 points per series; anything faster belongs in memory on
// the fast beat, not in history.
const historyInterval = 5 * time.Second

// fastProbeConcurrency caps parallel health probes on the fast beat. Each
// probe holds its own 5s timeout, so 8 in flight keeps a normal fleet
// well under the 500ms cadence even when one probe hangs.
const fastProbeConcurrency = 8

// fastProbeTimeout bounds one probe's context. proc.CheckHealth already
// times out internally, but the explicit bound keeps the beat detached
// from caller cancellation semantics.
const fastProbeTimeout = 5 * time.Second

// execKillGrace bounds the post-SIGKILL wait after the probe timeout: an
// exec probe that ignores SIGKILL must not stall the beat behind it. The
// abandoned probe counts in probesAbandoned and its workload keeps its
// previous health verdict for the beat.
const execKillGrace = 5 * time.Second

// abandonedProbeAfter bounds one launched probe end to end, measured
// from its launch: the probe context plus the post-kill grace. A probe
// whose inner call is still running past this bound is abandoned for
// the beat (counted in probesAbandoned) and tracked through the
// probeDone/cooldown machinery until the inner call returns. A var so
// unit tests shrink it without waiting out two real timeouts.
var abandonedProbeAfter = fastProbeTimeout + execKillGrace

// fastBeatBound bounds one whole health beat end to end, and in
// production exceeds abandonedProbeAfter by a slack interval: a
// first-wave probe therefore hits its abandon timer before the beat
// deadline (the abandon branch is live, not dead), while semaphore
// acquisition and later-wave probes still select on the beat context
// and skip at the deadline instead of stacking wave after wave of hung
// probes behind the semaphore. Skipped targets are deferred and
// prioritized next beat, so the longer bound cannot starve the same
// tail forever. A var so unit tests shrink it without waiting out real
// probe timeouts.
var fastBeatBound = fastProbeTimeout + execKillGrace + fastTickInterval

// abandonedProbeCooldown bounds how long a workload with an abandoned
// probe is skipped: later beats skip it until the inner probe call
// returns (probeDone closes) or this cooldown expires, whichever comes
// first, so wedged probes cannot accumulate one new inner call per beat.
var abandonedProbeCooldown = 5 * time.Second

// probesAbandoned counts health probes abandoned after the kill grace.
// Monotonic: a rising count means probes hang past SIGKILL.
var probesAbandoned atomic.Int64

// probesSkipped counts probes that never started because the beat
// bound expired while they queued for a semaphore slot. Monotonic: a
// rising count means the fleet outgrew one beat; skipped targets are
// deferred and launch first on the next beat.
var probesSkipped atomic.Int64

// probeBeatSeq numbers health beats so launch order rotates per beat:
// beat N starts its non-deferred launch window at beatSeq*concurrency,
// so a fixed sorted tail cannot starve behind the same hung head every
// beat. Atomic because tests drive beats from several goroutines; in
// production only the main loop calls runHealthChecks.
var probeBeatSeq atomic.Uint64

// checkHealth runs one probe. A var so unit tests stub slow probes
// without root or network; production always uses proc.CheckHealth.
var checkHealth = proc.CheckHealth

// runFastTick checks the health of running workloads on the fast beat and
// samples pressure for the scheduler and inspection. It appends journal
// events solely on transitions (see runHealthChecks), so the fast cadence
// never floods the log: raw observations stay in memory, only their edges
// converge.
func runFastTick(ctx context.Context, logger *logs.Logger, sampler *node.Sampler, running map[uuid.UUID]*WorkloadEntry, j journal.Journal, views []journalview.View, nodeID uuid.UUID, peerService *peerdiscovery.MemberService) {
	runHealthChecks(ctx, logger, running, j, views, nodeID)
	samplePressure(logger, sampler, running, peerService)
	// Log ring backpressure surfaces here, one debug line per beat while
	// any ring has ever dropped: the fast beat is the periodic owner and
	// the handleWorkloadLogs API stays untouched.
	if sampler != nil {
		dropped := sampler.LogDropped()
		if dropped > 0 {
			logger.Debug("workload log rings dropped lines under backpressure", logs.Uint64("dropped", dropped))
		}
	}
}

// runHealthChecks probes targets in parallel then applies restart and
// signal decisions in sorted target order, preserving sequential
// semantics. Launch order differs from apply order: targets skipped at
// the previous beat bound launch first, and the rest rotate per beat
// (see probeLaunchOrder), so a hung sorted head cannot starve the same
// tail every beat. The whole beat runs under fastBeatBound: semaphore
// acquisition happens in this goroutine in launch order and selects on
// the beat context, so queued probes skip at the deadline (counted and
// deferred to the next beat's head) instead of delaying the main loop
// wave after wave.
func runHealthChecks(ctx context.Context, logger *logs.Logger, running map[uuid.UUID]*WorkloadEntry, j journal.Journal, views []journalview.View, nodeID uuid.UUID) {
	targets := collectProbeTargets(running)
	if len(targets) == 0 {
		return
	}

	beatCtx, cancel := context.WithTimeout(ctx, fastBeatBound)
	defer cancel()

	outcomes := launchHealthProbes(beatCtx, logger, targets, probeBeatSeq.Add(1)-1)
	if outcomes.skipped > 0 {
		probesSkipped.Add(int64(outcomes.skipped))
		logger.Warn("health probes skipped at beat bound, deferred to next beat",
			logs.Int("skipped", outcomes.skipped), logs.Int("targets", len(targets)))
	}
	applyProbeResults(ctx, logger, running, targets, outcomes, j, views, nodeID)
}

// probeOutcomes carries one beat's per-target verdicts in sorted
// target order, plus how many targets never started (beat-bound
// skips, deferred to the next beat).
type probeOutcomes struct {
	results   []bool
	abandoned []bool
	started   []bool
	skipped   int
}

// launchHealthProbes runs probes in parallel with bounded
// concurrency, acquiring semaphore slots in this goroutine in launch
// order (not raced for by probe goroutines), which makes the first
// wave deterministic and the rotation/deferral effective. Each probe
// gets its own 5s timeout so one hung check cannot stall the beat
// behind it. An outer abandon bound covers the post-SIGKILL wait: a
// probe that hangs past it is skipped for the beat, counted, and
// warned, so one wedged workload never wedges the tick.
// Per-workload failures stay local to that workload: abandon,
// unhealthy, and stat errors never abort the rest of the beat.
func launchHealthProbes(beatCtx context.Context, logger *logs.Logger, targets []healthTarget, beatSeq uint64) probeOutcomes {
	results := make([]bool, len(targets))
	abandoned := make([]bool, len(targets))
	started := make([]bool, len(targets))
	sem := make(chan struct{}, fastProbeConcurrency)
	var wg sync.WaitGroup
	skipped := 0
	beatExpired := false
	for _, idx := range probeLaunchOrder(targets, beatSeq) {
		if beatExpired {
			abandoned[idx] = true
			skipped++
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-beatCtx.Done():
			beatExpired = true
			abandoned[idx] = true
			skipped++
			continue
		}
		if beatCtx.Err() != nil {
			<-sem
			beatExpired = true
			abandoned[idx] = true
			skipped++
			continue
		}
		t := targets[idx]
		done := make(chan struct{})
		t.entry.probeInFlight = true
		t.entry.probeDone = done
		wg.Go(func() {
			results[idx], abandoned[idx], started[idx] = runProbeWithSlot(beatCtx, logger, t, done)
			<-sem
		})
	}
	wg.Wait()
	return probeOutcomes{results: results, abandoned: abandoned, started: started, skipped: skipped}
}

// actOnUnhealthy applies the HealthAction for one unhealthy verdict:
// restart (recording intent, unless RestartNever) or signal.
func actOnUnhealthy(ctx context.Context, logger *logs.Logger, entry *WorkloadEntry, running map[uuid.UUID]*WorkloadEntry, j journal.Journal, views []journalview.View, nodeID uuid.UUID) {
	switch entry.Spec.HealthAction {
	case workload.HealthActionRestart:
		// RestartNever means the operator wants no automated
		// restarts: a failing probe leaves the process running
		// (and still signaled if HealthAction says so) instead
		// of SIGTERMing something that will never come back.
		if entry.Spec.Restart == workload.RestartNever {
			return
		}
		// Record the health-stop intent before stopping so a
		// graceful code 0 exit still revives through
		// handleExitedEntry, subject to backoff. The intent is
		// honored only if the spec at exit time still allows
		// restarts: evaluateRestart checks the current spec
		// for RestartNever before the intent branch and clears
		// a stale intent there.
		entry.healthStopIntent = true
		logger.Warn("restarting unhealthy workload", logs.String("id", entry.Spec.ID.String()))
		stopWorkloadProcess(logger, entry.Spec, running)
	case workload.HealthActionSignal:
		signalUnhealthy(ctx, logger, entry, j, views, nodeID)
	}
}

// applyProbeResults applies one beat's verdicts in sorted target
// order, preserving sequential semantics: abandoned probes keep
// cooldown tracking, never-started probes defer to the next beat,
// healthy probes clear edges, and unhealthy probes act.
func applyProbeResults(ctx context.Context, logger *logs.Logger, running map[uuid.UUID]*WorkloadEntry, targets []healthTarget, outcomes probeOutcomes, j journal.Journal, views []journalview.View, nodeID uuid.UUID) {
	results := outcomes.results
	abandoned := outcomes.abandoned
	started := outcomes.started

	for i := range targets {
		entry := targets[i].entry
		if started[i] && abandoned[i] {
			// The inner probe may still be wedged: keep the entry
			// marked in flight and skip it on later beats until
			// the inner call returns or the cooldown expires. It
			// did start, so any deferral debt is paid.
			entry.probeDeferred = false
			entry.probeCooldownUntil = clock.Now().Add(abandonedProbeCooldown)
			continue
		}
		entry.probeInFlight = false
		entry.probeDone = nil
		entry.probeCooldownUntil = time.Time{}
		if !abandoned[i] {
			// A decided verdict (including the image-exec refusal,
			// which never starts an inner probe) pays deferral debt.
			entry.probeDeferred = false
		}
		if abandoned[i] {
			// Never started (beat bound hit while queued): launch
			// this target first on the next beat.
			entry.probeDeferred = true
			continue
		}
		healthy := results[i]
		// Check liveness.
		if healthy {
			entry.unhealthyReported = false
			clearPendingUnhealthy(entry)
			continue
		}

		actOnUnhealthy(ctx, logger, entry, running, j, views, nodeID)
	}
}

// collectProbeTargets lists running entries needing a probe, sorted by
// workload ID so beat order is deterministic across observers and runs.
// Entries with an abandoned probe still in flight are skipped until the
// inner probe returns or its cooldown expires. Collecting first keeps
// mutation single-threaded: probes run in parallel and destroy/signal
// decisions apply after.
func collectProbeTargets(running map[uuid.UUID]*WorkloadEntry) []healthTarget {
	now := clock.Now()
	var targets []healthTarget
	for id, entry := range running {
		if entry == nil || entry.Handle == nil || entry.Stopping || entry.ExitStatus != nil {
			continue
		}
		if probeStillPending(entry, now) {
			continue
		}
		targets = append(targets, healthTarget{id: id, entry: entry})
	}
	slices.SortFunc(targets, func(a, b healthTarget) int {
		return bytes.Compare(a.id[:], b.id[:])
	})
	return targets
}

// probeStillPending reports whether entry's abandoned probe is still
// being skipped at now. A finished inner probe (probeDone closed) or
// an expired cooldown clears the in-flight marker and reprobes; a
// wedged inner probe inside its cooldown stays pending.
func probeStillPending(entry *WorkloadEntry, now time.Time) bool {
	if !entry.probeInFlight {
		return false
	}
	innerDone := false
	if entry.probeDone != nil {
		select {
		case <-entry.probeDone:
			innerDone = true
		default:
		}
	}
	switch {
	case innerDone:
		entry.probeInFlight = false
		entry.probeDone = nil
		entry.probeCooldownUntil = time.Time{}
		return false
	case now.Before(entry.probeCooldownUntil):
		return true
	default:
		// Cooldown expired with the inner probe still wedged:
		// stop tracking it and reprobe.
		entry.probeInFlight = false
		entry.probeDone = nil
		entry.probeCooldownUntil = time.Time{}
		return false
	}
}

// healthTarget pairs one workload ID with its running entry for a probe.
type healthTarget struct {
	id    uuid.UUID
	entry *WorkloadEntry
}

// probeLaunchOrder returns indexes into the sorted targets in the
// order probes should claim semaphore slots on beat beatSeq. Deferred
// targets (skipped at a previous beat bound) launch first in sorted
// order; the remaining targets rotate by one concurrency window per
// beat, so successive beats start at successive windows of the sorted
// list. Apply order is unaffected: runHealthChecks still decides in
// sorted target order.
func probeLaunchOrder(targets []healthTarget, beatSeq uint64) []int {
	var deferred, rest []int
	for i, t := range targets {
		if t.entry != nil && t.entry.probeDeferred {
			deferred = append(deferred, i)
		} else {
			rest = append(rest, i)
		}
	}
	order := make([]int, 0, len(targets))
	order = append(order, deferred...)
	if len(rest) == 0 {
		return order
	}
	// Rotate by one concurrency window per beat, as one slice
	// re-index (copy the tail, then the head) instead of repeated
	// single rotations. Steps stay below len(rest) by construction
	// (modulo), so the uint64-to-int conversion back cannot overflow
	// a target list that fit in memory.
	n := uint64(len(rest))
	steps := int(((beatSeq % n) * (uint64(fastProbeConcurrency) % n)) % n) //nolint:gosec // steps < n == len(rest) by the modulo above, so it always fits int
	rotated := make([]int, 0, len(rest))
	rotated = append(rotated, rest[steps:]...)
	rotated = append(rotated, rest[:steps]...)
	order = append(order, rotated...)
	return order
}

// probeTarget runs one health probe, acquiring a semaphore slot first
// (selecting on ctx, so queued probes skip without starting once the
// beat is out of time), then delegating to runProbeWithSlot. Direct
// callers and tests use this form; runHealthChecks acquires slots
// itself in launch order and calls runProbeWithSlot directly. done
// closes when the inner checkHealth call returns (here, for the
// never-started paths), so the main loop can tell a finished abandoned
// probe from a still-wedged one. It reports the verdict, whether the
// probe was abandoned, and whether the inner call ever started.
// Per-workload failures stay local: abandon, unhealthy, and stat
// errors never abort the rest of the beat.
func probeTarget(ctx context.Context, logger *logs.Logger, sem chan struct{}, t healthTarget, done chan struct{}) (result, abandoned, started bool) {
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		close(done)
		return false, true, false
	}
	defer func() { <-sem }()
	return runProbeWithSlot(ctx, logger, t, done)
}

// runProbeWithSlot runs one health probe on an already-acquired
// semaphore slot (the caller releases it after return). An outer
// abandon bound covers the post-SIGKILL wait from launch: a probe that
// hangs past it is skipped for the beat, counted, and warned, so one
// wedged workload never wedges the tick. In production the beat bound
// exceeds the abandon bound (see fastBeatBound), so first-wave probes
// abandon here before the beat deadline; later waves and direct
// callers with a shorter ctx abandon on ctx.Done instead, with the
// same cooldown tracking for the still-running inner goroutine.
func runProbeWithSlot(ctx context.Context, logger *logs.Logger, t healthTarget, done chan struct{}) (result, abandoned, started bool) {
	if ctx.Err() != nil {
		close(done)
		return false, true, false
	}
	// Exec probes run on the host, and an image payload has no host
	// command to run. Stage refuses this combination, so reaching here
	// means a mid-flight spec change: fail closed as unhealthy without
	// running a host command.
	if proc.IsImageDigest(t.entry.Spec.Image) && t.entry.Spec.HealthProbe == workload.HealthProbeExec {
		logger.Warn("image workload with exec probe, treating as unhealthy",
			logs.String("id", t.id.String()))
		close(done)
		return false, false, false
	}
	probeCtx, cancel := context.WithTimeout(ctx, fastProbeTimeout)
	defer cancel()
	resCh := make(chan bool, 1)
	go func() {
		defer close(done)
		resCh <- checkHealth(probeCtx, logger, t.entry.Spec)
	}()
	select {
	case r := <-resCh:
		return r, false, true
	case <-time.After(abandonedProbeAfter):
		probesAbandoned.Add(1)
		logger.Warn("health probe hung past kill grace, skipping decision this beat",
			logs.String("id", t.id.String()))
		return false, true, true
	case <-ctx.Done():
		probesAbandoned.Add(1)
		logger.Warn("health probe hung past beat bound, skipping decision this beat",
			logs.String("id", t.id.String()))
		return false, true, true
	}
}

// clearPendingUnhealthy drops a retained unhealthy event that never
// recorded successfully. Recovery clears it so a later sickness is a
// fresh edge with a fresh event, not a stale retry.
func clearPendingUnhealthy(entry *WorkloadEntry) {
	if entry == nil {
		return
	}
	entry.hasPendingUnhealthy = false
	entry.pendingUnhealthyEvent = journal.Event{}
}

// The unhealthyReported flag keeps it edge-triggered: without it the 500ms
// beat would append one event per beat for the whole sickness.
// signalUnhealthy appends one workload.unhealthy edge for a sick workload.
// The event is built once and retained on the entry across retries until
// recording fully succeeds (append plus view apply): a retry after an
// append-ok/apply-fail reuses the same event ID, which the journal
// dedups by ID, instead of minting a duplicate logical event per beat.
func signalUnhealthy(ctx context.Context, logger *logs.Logger, entry *WorkloadEntry, j journal.Journal, views []journalview.View, nodeID uuid.UUID) {
	if entry.unhealthyReported {
		return
	}
	logger.Warn("signaling unhealthy workload", logs.String("id", entry.Spec.ID.String()))
	if !entry.hasPendingUnhealthy {
		payload, err := json.Marshal(workload.Unhealthy{WorkloadID: entry.Spec.ID})
		if err != nil {
			logger.Error("marshal unhealthy event", logs.Error(err))
			return
		}
		entry.pendingUnhealthyEvent = journal.NewEvent(nodeID, journalview.EventTypeWorkloadUnhealthy, payload)
		entry.hasPendingUnhealthy = true
	}
	event := entry.pendingUnhealthyEvent
	err := journalview.RecordEventAndLog(ctx, logger, j, views, event, "workload.unhealthy",
		logs.String("workload_id", entry.Spec.ID.String()),
	)
	if err != nil {
		logger.Error("record event failed", logs.Error(err))
		return
	}
	entry.unhealthyReported = true
	clearPendingUnhealthy(entry)
}

// samplePressure refreshes host and per-workload utilization and gossips the
// host trio for placement. Sampling failures keep previous readings and log
// at debug: /proc either works or is permanently broken, never flaky.
// A nil sampler disables sampling: tests drive runFastTick without one.
func samplePressure(logger *logs.Logger, sampler *node.Sampler, running map[uuid.UUID]*WorkloadEntry, peerService *peerdiscovery.MemberService) {
	if sampler == nil {
		return
	}
	pressure, err := sampler.SampleHost()
	if err != nil {
		logger.Debug("sample host pressure", logs.Error(err))
	} else {
		peerService.SetPressure(pressure.CPU, pressure.Mem, pressure.Disk)
		err = peerService.Publish()
		if err != nil {
			logger.Debug("publish metadata", logs.Error(err))
		}
	}

	for _, entry := range running {
		if entry == nil || entry.Handle == nil || entry.Stopping || entry.ExitStatus != nil {
			continue
		}
		sampleWorkloadEntry(logger, sampler, entry)
	}

	for id := range sampler.Workloads() {
		_, ok := running[id]
		if !ok {
			sampler.DropWorkload(id)
		}
	}
}

// sampleWorkloadEntry reads one process's CPU and memory counters into the
// sampler. Sandboxed image runs report PID 0 (no host pid) and skip:
// there is no /proc entry to sample. A process that vanished mid-beat
// keeps its previous sample; a dead pid only costs a debug line, never
// the beat.
// TODO: wire sandbox Stats() for image workloads so PID 0 runs report
// memory and CPU from the sandbox instead of skipping.
func sampleWorkloadEntry(logger *logs.Logger, sampler *node.Sampler, entry *WorkloadEntry) {
	if entry.Handle == nil {
		logger.Debug("sample workload without process", logs.String("id", entry.Spec.ID.String()))
		return
	}
	pid := entry.PID()
	if pid <= 0 {
		logger.Debug("sample workload without host pid, skipping", logs.String("id", entry.Spec.ID.String()))
		return
	}
	cpuTotal, memBytes, err := node.ReadProcStat(pid)
	if err != nil {
		logger.Debug("sample workload stats", logs.String("id", entry.Spec.ID.String()), logs.Error(err))
		return
	}
	// Saturate through proc.MemBytes: a hand-written spec bypasses
	// submit validation, and a raw shift wraps a huge MemoryMB into a
	// small limit.
	memLimit := proc.MemBytes(entry.Spec.Resources.MemoryMB)
	sampler.SampleWorkload(entry.Spec.ID, cpuTotal, memBytes, memLimit, clock.Now())
}
