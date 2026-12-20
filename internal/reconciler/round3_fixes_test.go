// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// killExitHandle records signals under lock and delivers a 137 exit
// the first time it receives SIGKILL, like a real killed process.
type killExitHandle struct {
	mu      sync.Mutex
	pid     int
	exited  chan proc.ExitStatus
	signals []os.Signal
	killed  bool
}

// PID reports the scripted pid.
func (h *killExitHandle) PID() int { return h.pid }

// Signal records the signal and, on the first SIGKILL, queues exit 137.
func (h *killExitHandle) Signal(sig os.Signal) error {
	h.mu.Lock()
	h.signals = append(h.signals, sig)
	kill := sig == syscall.SIGKILL && !h.killed
	if kill {
		h.killed = true
	}
	h.mu.Unlock()
	if kill {
		select {
		case h.exited <- proc.ExitStatus{Code: 137, Err: errors.New("signal: killed")}:
		default:
		}
	}
	return nil
}

// Exited reports the exit channel.
func (h *killExitHandle) Exited() <-chan proc.ExitStatus { return h.exited }

// signalSnapshot copies the recorded signals.
func (h *killExitHandle) signalSnapshot() []os.Signal {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.signals)
}

// appendRecordingJournal records every append attempt; unlike the
// real JSONL journal it does not dedup by ID, so tests assert ID
// stability across attempts instead of a single recorded line.
type appendRecordingJournal struct {
	events []journal.Event
}

// Append records the event.
func (j *appendRecordingJournal) Append(_ context.Context, event journal.Event) error {
	j.events = append(j.events, event)
	return nil
}

// Close is a no-op.
func (j *appendRecordingJournal) Close() error { return nil }

// flakyApplyView fails Apply while fail is set, then records applies.
type flakyApplyView struct {
	fail     bool
	attempts int
	applied  []journal.Event
}

// Apply fails while fail is set, else records the event.
func (v *flakyApplyView) Apply(_ context.Context, event journal.Event) error {
	v.attempts++
	if v.fail {
		return errJournalUnavailable
	}
	v.applied = append(v.applied, event)
	return nil
}

// Rebuild is a no-op for the test double.
func (v *flakyApplyView) Rebuild(_ context.Context, _ journalreader.Reader) error { return nil }

// Production bounds are coherent: the beat bound covers the
// abandon bound, so first-wave probes abandon via the abandon timer
// before the beat deadline instead of the abandon branch being dead.
func TestFastBeatBoundCoversAbandonDefault(t *testing.T) {
	if fastBeatBound < abandonedProbeAfter {
		t.Fatalf("fastBeatBound = %v, want >= abandonedProbeAfter %v", fastBeatBound, abandonedProbeAfter)
	}
}

// Launch order defers skipped targets first and rotates the rest by
// one concurrency window per beat.
func TestProbeLaunchOrderRotatesAndDefers(t *testing.T) {
	targets := make([]healthTarget, 10)
	for i := range targets {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", i))
		targets[i] = healthTarget{id: id, entry: &WorkloadEntry{Spec: workload.Spec{ID: id}}}
	}
	got := probeLaunchOrder(targets, 0)
	if !slices.Equal(got, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
		t.Fatalf("beat 0 order = %v, want sorted", got)
	}
	got = probeLaunchOrder(targets, 1)
	if !slices.Equal(got, []int{8, 9, 0, 1, 2, 3, 4, 5, 6, 7}) {
		t.Fatalf("beat 1 order = %v, want rotated by one window", got)
	}
	targets[9].entry.probeDeferred = true
	targets[3].entry.probeDeferred = true
	got = probeLaunchOrder(targets, 1)
	if got[0] != 3 || got[1] != 9 {
		t.Fatalf("deferred-first order = %v, want deferred 3,9 head", got)
	}
}

// rotationTargets builds size sorted targets, marking every
// deferredEvery-th one deferred (0 marks none).
func rotationTargets(size, deferredEvery int) []healthTarget {
	targets := make([]healthTarget, size)
	for i := range targets {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", i))
		targets[i] = healthTarget{id: id, entry: &WorkloadEntry{Spec: workload.Spec{ID: id}}}
		if deferredEvery > 0 && i%deferredEvery == 0 {
			targets[i].entry.probeDeferred = true
		}
	}
	return targets
}

// stepwiseRotationWant is the reference launch order computed the
// old way: deferred indexes first, then the rest rotated left by
// repeated single-rotations, one concurrency window per beat.
func stepwiseRotationWant(targets []healthTarget, beatSeq uint64) []int {
	var deferred, rest []int
	for i, tg := range targets {
		if tg.entry.probeDeferred {
			deferred = append(deferred, i)
		} else {
			rest = append(rest, i)
		}
	}
	want := slices.Clone(deferred)
	if len(rest) == 0 {
		return want
	}
	n := uint64(len(rest))
	steps := ((beatSeq % n) * (uint64(fastProbeConcurrency) % n)) % n
	rotated := slices.Clone(rest)
	for range steps {
		first := rotated[0]
		copy(rotated, rotated[1:])
		rotated[len(rotated)-1] = first
	}
	return append(want, rotated...)
}

// The O(n) re-index rotation in probeLaunchOrder must match the old
// repeated single-rotation semantics for every list size and beat,
// with deferred targets still leading in sorted order.
func TestProbeLaunchOrderMatchesStepwiseRotation(t *testing.T) {
	for _, size := range []int{1, 2, 3, 7, 8, 9, 10, 16, 25} {
		for _, deferredEvery := range []int{0, 3, 5} {
			targets := rotationTargets(size, deferredEvery)
			for beatSeq := range uint64(40) {
				want := stepwiseRotationWant(targets, beatSeq)
				if got := probeLaunchOrder(targets, beatSeq); !slices.Equal(got, want) {
					t.Fatalf("size %d deferredEvery %d beat %d: order = %v, want stepwise %v", size, deferredEvery, beatSeq, got, want)
				}
			}
		}
	}
}

// probeCallCounter counts checkHealth calls per workload ID.
type probeCallCounter struct {
	mu    sync.Mutex
	calls map[uuid.UUID]int
}

// count reports calls for one workload.
func (c *probeCallCounter) count(id uuid.UUID) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[id]
}

// total reports calls across all workloads.
func (c *probeCallCounter) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, n := range c.calls {
		total += n
	}
	return total
}

// hangingProbe returns a checkHealth stub whose first call per
// non-queued workload hangs until release (unless released is already
// set, for calls after the first beat), counting every call.
func (c *probeCallCounter) hangingProbe(release chan struct{}, released *atomic.Bool, queued uuid.UUID) func(context.Context, *logs.Logger, workload.Spec) bool {
	return func(_ context.Context, _ *logs.Logger, spec workload.Spec) bool {
		c.mu.Lock()
		c.calls[spec.ID]++
		n := c.calls[spec.ID]
		c.mu.Unlock()
		if spec.ID != queued && n == 1 && !released.Load() {
			<-release
			return false
		}
		return true
	}
}

// round3SortedIDs builds n deterministic IDs in ascending byte order.
func round3SortedIDs(n int) []uuid.UUID {
	ids := make([]uuid.UUID, n)
	for i := range ids {
		ids[i] = uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-00000000000%d", i))
	}
	return ids
}

// round3RunningEntries builds restart-action entries for ids.
func round3RunningEntries(ids []uuid.UUID) map[uuid.UUID]*WorkloadEntry {
	running := map[uuid.UUID]*WorkloadEntry{}
	for _, id := range ids {
		running[id] = &WorkloadEntry{
			Handle: &mockHandle{pid: 1 << 30},
			Spec:   workload.Spec{ID: id, HealthAction: workload.HealthActionRestart},
		}
	}
	return running
}

// waitForAbandonedInners polls until the inner probes for ids have
// all returned (probeDone closed), failing after a bounded wait.
func waitForAbandonedInners(t *testing.T, running map[uuid.UUID]*WorkloadEntry, ids []uuid.UUID) {
	t.Helper()
	innerDone := func() bool {
		for _, id := range ids {
			done := running[id].probeDone
			if done == nil {
				continue
			}
			select {
			case <-done:
			default:
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(2 * time.Second)
	for !innerDone() {
		if time.Now().After(deadline) {
			t.Fatal("abandoned inner probes never returned after release")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Two-beat fairness: with more than a semaphore-window of hanging
// probes, the queued tail target skipped on beat 1 is deferred and
// probed on beat 2 instead of starving behind the same sorted head.
func TestHealthBeatDeferredTargetProbedOnSecondBeat(t *testing.T) {
	oldCheck := checkHealth
	oldBound := fastBeatBound
	oldAfter := abandonedProbeAfter
	oldSeq := probeBeatSeq.Load()
	counter := &probeCallCounter{calls: make(map[uuid.UUID]int)}
	release := make(chan struct{})
	var hangReleased atomic.Bool
	ids := round3SortedIDs(10)
	queued := ids[9]
	checkHealth = counter.hangingProbe(release, &hangReleased, queued)
	fastBeatBound = 200 * time.Millisecond
	abandonedProbeAfter = 30 * time.Second
	probeBeatSeq.Store(0)
	t.Cleanup(func() {
		checkHealth = oldCheck
		fastBeatBound = oldBound
		abandonedProbeAfter = oldAfter
		probeBeatSeq.Store(oldSeq)
	})

	running := round3RunningEntries(ids)
	callCount := counter.count
	totalCalls := counter.total

	skippedBefore := probesSkipped.Load()
	runHealthChecks(context.Background(), logs.NewTest(t), running, &mockJournal{}, nil, uuid.New())
	if got := callCount(queued); got != 0 {
		t.Fatalf("queued target probed %d times on beat 1, want 0 (starved head)", got)
	}
	if got := totalCalls(); got != fastProbeConcurrency {
		t.Fatalf("beat 1 probe calls = %d, want first window %d", got, fastProbeConcurrency)
	}
	if got := probesSkipped.Load() - skippedBefore; got != 2 {
		t.Fatalf("beat 1 skipped = %d, want 2 queued targets", got)
	}
	if !running[ids[8]].probeDeferred || !running[queued].probeDeferred {
		t.Fatal("skipped targets were not deferred for the next beat")
	}

	hangReleased.Store(true)
	close(release)
	waitForAbandonedInners(t, running, ids[:fastProbeConcurrency])

	runHealthChecks(context.Background(), logs.NewTest(t), running, &mockJournal{}, nil, uuid.New())
	if got := callCount(queued); got != 1 {
		t.Fatalf("queued target probed %d times after beat 2, want 1", got)
	}
	if running[queued].probeDeferred {
		t.Fatal("queued target still deferred after being probed")
	}
}

// An already-stopping entry gets no second SIGTERM, but shutdown arms
// a capped SIGKILL escalation (remaining stop timeout bounded by the
// drain bound) that fires and whose exit records normally.
func TestStopAllProcessesAlreadyStoppingSigkillsAtDrainBound(t *testing.T) {
	oldBound := shutdownDrainBound
	shutdownDrainBound = 300 * time.Millisecond
	t.Cleanup(func() { shutdownDrainBound = oldBound })

	spec := workload.Spec{ID: uuid.New(), StopTimeoutSeconds: 60}
	handle := &killExitHandle{pid: 4242, exited: make(chan proc.ExitStatus, 1)}
	entry := &WorkloadEntry{
		Spec:          spec,
		Handle:        handle,
		Stopping:      true,
		stoppingSince: clock.Now(),
		done:          make(chan struct{}),
	}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	exitEvents := make(chan ExitEvent, 1)
	go monitorProcessExit(context.Background(), entry, exitEvents)

	start := time.Now()
	stopAllProcesses(logs.NewTest(t), running)

	deadline := time.Now().Add(3 * time.Second)
	for {
		signals := handle.signalSnapshot()
		if slices.Contains(signals, os.Signal(syscall.SIGKILL)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("signals = %v, want SIGKILL from capped escalation", signals)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Fatalf("SIGKILL fired after %v, want at the %v drain bound, not immediately", elapsed, shutdownDrainBound)
	}
	signals := handle.signalSnapshot()
	if slices.Contains(signals, os.Signal(syscall.SIGTERM)) {
		t.Fatalf("signals = %v, want no second SIGTERM for already-stopping entry", signals)
	}

	select {
	case ev := <-exitEvents:
		handleExitEvent(context.Background(), logs.NewTest(t), &mockJournal{}, uuid.New(), ev.WorkloadID, ev.ExitStatus, running, nil, nil)
	case <-time.After(2 * time.Second):
		t.Fatal("monitor never forwarded the SIGKILL exit")
	}
	if entry.ExitStatus == nil || entry.ExitStatus.Code != 137 {
		t.Fatalf("exit recorded = %+v, want code 137", entry.ExitStatus)
	}
}

// Remaining stop time: unknown start means full timeout, overdue
// means zero (escalation already due).
func TestStopTimeoutRemaining(t *testing.T) {
	now := clock.Now()
	spec := workload.Spec{ID: uuid.New(), StopTimeoutSeconds: 10}
	unknown := &WorkloadEntry{Spec: spec}
	if got := stopTimeoutRemaining(unknown, now); got != 10*time.Second {
		t.Fatalf("unknown start remaining = %v, want full timeout", got)
	}
	overdue := &WorkloadEntry{Spec: spec, stoppingSince: now.Add(-time.Hour)}
	if got := stopTimeoutRemaining(overdue, now); got != 0 {
		t.Fatalf("overdue remaining = %v, want 0", got)
	}
	fresh := &WorkloadEntry{Spec: spec, stoppingSince: now}
	if got := stopTimeoutRemaining(fresh, now); got != 10*time.Second {
		t.Fatalf("fresh remaining = %v, want 10s", got)
	}
}

// The failed-start fingerprint ignores placement/policy fields but
// reacts to start-relevant edits, and nil vs empty collections
// fingerprint equally.
func TestSpecFingerprintExcludesPlacementAndPolicyFields(t *testing.T) {
	id := uuid.New()
	base := binSpec(id)
	base.Env = map[string]string{"MODE": "fast"}

	excluded := base
	excluded.AssignmentEpoch++
	excluded.AssignedNodeID = uuid.New()
	excluded.DependsOn = []uuid.UUID{uuid.New()}
	excluded.QoS = workload.QoSGuaranteed
	excluded.Restart = workload.RestartNever
	if specFingerprint(base) != specFingerprint(excluded) {
		t.Fatal("epoch/node/deps/QoS/Restart-only change changed the failed-start fingerprint")
	}

	envChanged := base
	envChanged.Env = map[string]string{"MODE": "slow"}
	if specFingerprint(base) == specFingerprint(envChanged) {
		t.Fatal("env change did not change the fingerprint")
	}
	cmdChanged := base
	cmdChanged.Command = []string{"/app/bin", "--fast"}
	if specFingerprint(base) == specFingerprint(cmdChanged) {
		t.Fatal("command change did not change the fingerprint")
	}

	nilSpec := workload.Spec{ID: id}
	emptySpec := workload.Spec{
		ID:            id,
		Command:       []string{},
		Env:           map[string]string{},
		HealthCommand: []string{},
		Files:         []workload.FileRef{},
	}
	if specFingerprint(nilSpec) != specFingerprint(emptySpec) {
		t.Fatal("nil vs empty collections fingerprinted differently")
	}
}

// An epoch/policy-only edit does not reset the failed-start streak
// (no immediate retry inside backoff); an env edit does.
func TestFailedStartEpochOnlyChangeDoesNotResetStreak(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubStageFetch(t)
	spec := binSpec(uuid.New())
	running := map[uuid.UUID]*WorkloadEntry{}
	launcher := &proc.FakeLauncher{StartErr: errors.New("spawn failed")}
	logger := logs.NewTest(t)
	tick := func(s workload.Spec) {
		t.Helper()
		reconcileWorkloadSpec(context.Background(), logger, uuid.Nil, launcher, &mockJournal{}, s, running, nil, nil, nil, nil, nil, nil)
	}

	tick(spec)
	if launcher.Calls() != 1 {
		t.Fatalf("launcher calls = %d, want 1", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 1)

	moved := spec
	moved.AssignmentEpoch = 7
	moved.QoS = workload.QoSGuaranteed
	moved.Restart = workload.RestartNever
	moved.DependsOn = []uuid.UUID{uuid.New()}
	tick(moved)
	if launcher.Calls() != 1 {
		t.Fatalf("launcher calls = %d, want still 1 inside backoff after epoch/policy-only change", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 1)

	envChanged := moved
	envChanged.Env = map[string]string{"MODE": "fast"}
	tick(envChanged)
	if launcher.Calls() != 2 {
		t.Fatalf("launcher calls = %d, want 2 immediately on env change", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 1)
}

// Policy decision, pinned: a failed start retries regardless of
// RestartNever. A failed start is not a process exit - no process
// ran, and the desired spec (e.g. waiting on a missing blob) must
// still converge when the blob arrives.
func TestFailedStartRetriesDespiteRestartNever(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubStageFetch(t)
	spec := binSpec(uuid.New())
	spec.Restart = workload.RestartNever
	running := map[uuid.UUID]*WorkloadEntry{}
	launcher := &proc.FakeLauncher{StartErr: errors.New("spawn failed")}
	logger := logs.NewTest(t)
	tick := func() {
		t.Helper()
		reconcileWorkloadSpec(context.Background(), logger, uuid.Nil, launcher, &mockJournal{}, spec, running, nil, nil, nil, nil, nil, nil)
	}

	tick()
	if launcher.Calls() != 1 {
		t.Fatalf("launcher calls = %d, want 1", launcher.Calls())
	}
	entry := assertFailedStartEntry(t, running, spec.ID, 1)
	entry.restartAfter = clock.Now().Add(-time.Second)
	tick()
	if launcher.Calls() != 2 {
		t.Fatalf("launcher calls = %d, want retry despite RestartNever (failed start != exit restart)", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 2)
}

// A recorded health-stop intent does not revive an exit when the
// current spec says RestartNever, and the stale intent is cleared.
// The same intent under RestartOnFailure still revives a clean exit.
func TestHealthIntentDoesNotReviveWhenCurrentSpecNever(t *testing.T) {
	oldSpec := workload.Spec{ID: uuid.New(), Restart: workload.RestartOnFailure, HealthAction: workload.HealthActionRestart, HealthProbe: workload.HealthProbeTCP}
	running := map[uuid.UUID]*WorkloadEntry{}

	neverEntry := &WorkloadEntry{Spec: oldSpec, ExitStatus: &proc.ExitStatus{Code: 0}, healthStopIntent: true}
	running[oldSpec.ID] = neverEntry
	neverSpec := oldSpec
	neverSpec.Restart = workload.RestartNever
	if handleExitedEntry(neverEntry, neverSpec, running, nil) {
		t.Fatal("health intent revived an exit under current-spec RestartNever")
	}
	if neverEntry.healthStopIntent {
		t.Fatal("stale health intent was not cleared under RestartNever")
	}
	if handleExitedEntry(neverEntry, oldSpec, running, nil) {
		t.Fatal("cleared health intent resurrected after policy flip back")
	}

	reviveEntry := &WorkloadEntry{Spec: oldSpec, ExitStatus: &proc.ExitStatus{Code: 0}, healthStopIntent: true}
	running[oldSpec.ID] = reviveEntry
	if !handleExitedEntry(reviveEntry, oldSpec, running, nil) {
		t.Fatal("health intent did not revive a graceful exit under RestartOnFailure")
	}
}

// The epoch-cap refusal logs once per workload ID, however many
// ticks the scheduler repeats it; a different workload warns again.
func TestNoteEpochCapWarnsOncePerWorkload(t *testing.T) {
	id := uuid.New()
	other := uuid.New()
	if !noteEpochCap(id) {
		t.Fatal("first epoch-cap observation did not warn")
	}
	if noteEpochCap(id) {
		t.Fatal("second epoch-cap observation warned again")
	}
	if noteEpochCap(id) {
		t.Fatal("third epoch-cap observation warned again")
	}
	if !noteEpochCap(other) {
		t.Fatal("a different workload at the cap did not warn")
	}
}

// Repeated scheduler ticks over an epoch-capped orphan record no
// reassignment and settle into the warned-once state.
func TestSchedulerEpochCapRepeatedTicksWarnOnceState(t *testing.T) {
	node := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	deadOwner := uuid.New()
	spec := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: deadOwner, AssignmentEpoch: workload.MaxAssignmentEpoch}
	seedSchedulerSpec(t, view, spec)
	rec := &recordingJournal{}

	runScheduler(t, view, rec, []peerdiscovery.Node{node})
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want no reassignment at the epoch cap", len(rec.events))
	}
	if noteEpochCap(spec.ID) {
		t.Fatal("epoch-cap state not settled after repeated ticks: next observation would warn again")
	}
}

// After RunLoop returns (loopDone closed) a monitor blocked on a
// full exitEvents queue exits instead of leaking; while loopDone is
// open (the drain window) the same forward delivers without drop.
func TestMonitorForwardStopsAfterLoopDoneAndDeliversDuringDrain(t *testing.T) {
	spec := workload.Spec{ID: uuid.New()}

	// During drain: loopDone open, unbuffered queue, receiver arrives.
	{
		handle := &mockHandle{exited: make(chan proc.ExitStatus, 1), pid: 1}
		entry := &WorkloadEntry{Spec: spec, Handle: handle}
		loopDone := make(chan struct{})
		ctx := withLoopDone(context.Background(), loopDone)
		exitEvents := make(chan ExitEvent)
		done := make(chan struct{})
		go func() {
			monitorProcessExit(ctx, entry, exitEvents)
			close(done)
		}()
		handle.exited <- proc.ExitStatus{Code: 7}
		select {
		case ev := <-exitEvents:
			if ev.ExitStatus.Code != 7 {
				t.Fatalf("forwarded code = %d, want 7", ev.ExitStatus.Code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("monitor dropped the exit during the drain window")
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("monitor did not return after forwarding")
		}
		close(loopDone)
	}

	// After loop return: loopDone closed, queue full (unbuffered, no
	// receiver), monitor must exit rather than block forever.
	{
		handle := &mockHandle{exited: make(chan proc.ExitStatus, 1), pid: 1}
		entry := &WorkloadEntry{Spec: spec, Handle: handle}
		loopDone := make(chan struct{})
		ctx := withLoopDone(context.Background(), loopDone)
		exitEvents := make(chan ExitEvent)
		done := make(chan struct{})
		go func() {
			monitorProcessExit(ctx, entry, exitEvents)
			close(done)
		}()
		handle.exited <- proc.ExitStatus{Code: 9}
		// Give the monitor a moment to block on the full queue,
		// then close loopDone as RunLoop returning would.
		time.Sleep(100 * time.Millisecond)
		select {
		case <-done:
			t.Fatal("monitor exited before loopDone closed with a blocked forward")
		default:
		}
		close(loopDone)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("monitor goroutine leaked after loopDone closed")
		}
	}
}

// signalUnhealthy retains its built event across an
// append-ok/apply-fail retry: the retry reuses the same event ID, so
// the journal's by-ID dedup keeps exactly one logical edge.
func TestSignalUnhealthyRetryReusesEventAfterApplyFailure(t *testing.T) {
	spec := workload.Spec{ID: uuid.New(), HealthAction: workload.HealthActionSignal}
	entry := &WorkloadEntry{Spec: spec}
	rec := &appendRecordingJournal{}
	view := &flakyApplyView{fail: true}
	views := []journalview.View{view}
	logger := logs.NewTest(t)
	nodeID := uuid.New()
	ctx := context.Background()

	signalUnhealthy(ctx, logger, entry, rec, views, nodeID)
	if len(rec.events) != 1 {
		t.Fatalf("append attempts = %d, want 1", len(rec.events))
	}
	if entry.unhealthyReported {
		t.Fatal("edge marked reported after apply failure")
	}
	if !entry.hasPendingUnhealthy {
		t.Fatal("pending event not retained after apply failure")
	}
	firstID := rec.events[0].ID

	view.fail = false
	signalUnhealthy(ctx, logger, entry, rec, views, nodeID)
	if len(rec.events) != 2 {
		t.Fatalf("append attempts = %d, want 2 (append-ok retry)", len(rec.events))
	}
	if rec.events[1].ID != firstID {
		t.Fatalf("retry event ID = %s, want stable %s", rec.events[1].ID, firstID)
	}
	if len(view.applied) != 1 || view.applied[0].ID != firstID {
		t.Fatalf("applied = %v, want exactly one logical event %s", view.applied, firstID)
	}
	if !entry.unhealthyReported || entry.hasPendingUnhealthy {
		t.Fatal("edge state wrong after successful retry")
	}

	signalUnhealthy(ctx, logger, entry, rec, views, nodeID)
	if len(rec.events) != 2 {
		t.Fatalf("append attempts = %d, want still 2 after edge reported", len(rec.events))
	}
}

// assertBlockedPending checks whether blocked retains a pending
// stall event for id.
func assertBlockedPending(t *testing.T, blocked *blockedTracker, id uuid.UUID, want bool) {
	t.Helper()
	_, ok := blocked.pending[id]
	if ok != want {
		t.Fatalf("pending retained = %v, want %v", ok, want)
	}
}

// A dependency-stall edge retains its built event across an
// append-ok/apply-fail retry with a stable ID, like signalUnhealthy.
func TestBlockedTickRetryReusesEventAfterApplyFailure(t *testing.T) {
	spec := workload.Spec{ID: uuid.New(), DependsOn: []uuid.UUID{uuid.New()}}
	blocked := newBlockedTracker()
	rec := &appendRecordingJournal{}
	view := &flakyApplyView{fail: true}
	views := []journalview.View{view}
	logger := logs.NewTest(t)
	nodeID := uuid.New()
	ctx := context.Background()

	// First run stamps the wait; backdating since past the wall-time
	// threshold makes the next runs cross it and retry on apply failure.
	noteBlockedTick(ctx, logger, rec, views, nodeID, spec, blocked)
	blocked.since[spec.ID] = clock.Now().Add(-blockedStallThreshold - time.Second)
	for range 2 {
		noteBlockedTick(ctx, logger, rec, views, nodeID, spec, blocked)
	}
	if len(rec.events) != 2 {
		t.Fatalf("append attempts = %d, want 2 (threshold crossing + one retry)", len(rec.events))
	}
	if rec.events[0].ID != rec.events[1].ID {
		t.Fatalf("retry event IDs differ: %s vs %s", rec.events[0].ID, rec.events[1].ID)
	}
	stableID := rec.events[0].ID
	if blocked.reported[spec.ID] {
		t.Fatal("stall edge marked reported after apply failure")
	}
	assertBlockedPending(t, blocked, spec.ID, true)

	view.fail = false
	noteBlockedTick(ctx, logger, rec, views, nodeID, spec, blocked)
	if len(rec.events) != 3 || rec.events[2].ID != stableID {
		t.Fatalf("append attempts = %v, want third attempt reusing %s", rec.events, stableID)
	}
	if len(view.applied) != 1 || view.applied[0].ID != stableID {
		t.Fatalf("applied = %v, want exactly one logical event %s", view.applied, stableID)
	}
	if !blocked.reported[spec.ID] {
		t.Fatal("stall edge not marked reported after successful retry")
	}
	assertBlockedPending(t, blocked, spec.ID, false)

	noteBlockedTick(ctx, logger, rec, views, nodeID, spec, blocked)
	if len(rec.events) != 3 {
		t.Fatalf("append attempts = %d, want still 3 after edge reported", len(rec.events))
	}
}

// No stage-fetch watchdog was added (see startProcess): a slow pull
// still completes through waitStageFetch instead of being aborted by
// an invented timeout, while the size cap still applies.
func TestWaitStageFetchSlowPullStillCompletes(t *testing.T) {
	old := stageFetch
	stageFetch = func(_ context.Context, _, dest string) error {
		time.Sleep(120 * time.Millisecond)
		err := os.WriteFile(dest, []byte("ok"), 0o600)
		if err != nil {
			return fmt.Errorf("write staged pull: %w", err)
		}
		return nil
	}
	t.Cleanup(func() { stageFetch = old })

	dest := filepath.Join(t.TempDir(), "blob")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := launchStageFetch(ctx, "sha256:x", dest)
	err := waitStageFetch(ctx, cancel, "sha256:x", dest, 1<<20, done)
	if err != nil {
		t.Fatalf("slow pull failed: %v", err)
	}
	raw, err := os.ReadFile(dest) //nolint:gosec // test-owned temp path
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "ok" {
		t.Fatalf("staged bytes = %q, want ok", raw)
	}
}
