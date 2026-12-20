// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// lockedHandle is a thread-safe proc.Handle for concurrent
// monitor/timer tests.
type lockedHandle struct {
	mu      sync.Mutex
	pid     int
	exited  chan proc.ExitStatus
	signals []os.Signal
}

// PID reports the scripted pid.
func (h *lockedHandle) PID() int { return h.pid }

// Signal records the signal under lock.
func (h *lockedHandle) Signal(sig os.Signal) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.signals = append(h.signals, sig)
	return nil
}

// Exited reports the exit channel.
func (h *lockedHandle) Exited() <-chan proc.ExitStatus { return h.exited }

// signalSnapshot copies the recorded signals.
func (h *lockedHandle) signalSnapshot() []os.Signal {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.signals)
}

// The monitor is the sole Exited receiver: a concurrent SIGKILL timer
// must not steal the one-value channel and turn a real 1/137 exit into
// the closed channel's clean zero value, and no SIGKILL may fire after
// the recorded exit.
func TestMonitorAndSigkillTimerPreserveExitStatus(t *testing.T) {
	for _, code := range []int{1, 137} {
		t.Run(codeName(code), func(t *testing.T) {
			runMonitorTimerCase(t, code)
		})
	}
}

// runMonitorTimerCase runs one monitor-plus-timer race for a real exit
// code and asserts the code reaches handleExitEvent intact.
func runMonitorTimerCase(t *testing.T, code int) {
	t.Helper()
	spec := workload.Spec{ID: uuid.New(), StopTimeoutSeconds: 1}
	handle := &lockedHandle{pid: 4242, exited: make(chan proc.ExitStatus, 1)}
	entry := &WorkloadEntry{Spec: spec, Handle: handle, done: make(chan struct{})}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	exitEvents := make(chan ExitEvent, 1)
	logger := logs.NewTest(t)

	go monitorProcessExit(context.Background(), entry, exitEvents)
	armSigkill(logger, entry, 250*time.Millisecond)
	handle.exited <- proc.ExitStatus{Code: code}

	var ev ExitEvent
	select {
	case ev = <-exitEvents:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor never forwarded the exit")
	}
	if ev.ExitStatus.Code != code {
		t.Fatalf("forwarded code = %d, want real code %d", ev.ExitStatus.Code, code)
	}
	handleExitEvent(context.Background(), logger, &mockJournal{}, uuid.New(), ev.WorkloadID, ev.ExitStatus, running, nil, nil)
	if entry.ExitStatus == nil || entry.ExitStatus.Code != code {
		t.Fatalf("recorded status = %+v, want code %d", entry.ExitStatus, code)
	}

	time.Sleep(400 * time.Millisecond)
	for _, sig := range handle.signalSnapshot() {
		if sig == syscall.SIGKILL {
			t.Fatalf("signals = %v, want no SIGKILL after exit", handle.signalSnapshot())
		}
	}
}

// codeName renders an exit code for subtest names.
func codeName(code int) string {
	if code == 137 {
		return "sigkill137"
	}
	return "code1"
}

// The empty restart policy is the pre-field default and means always:
// it revives both a crash and a clean exit.
func TestShouldRestartEmptyPolicy(t *testing.T) {
	if !shouldRestartWorkload("", proc.ExitStatus{Code: 1}) {
		t.Fatal("empty policy did not restart a crash")
	}
	if !shouldRestartWorkload("", proc.ExitStatus{Code: 0}) {
		t.Fatal("empty policy did not restart a clean exit")
	}

	spec := workload.Spec{ID: uuid.New()}
	for _, code := range []int{0, 1} {
		entry := &WorkloadEntry{Spec: spec, ExitStatus: &proc.ExitStatus{Code: code}}
		running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
		if !handleExitedEntry(entry, spec, running, nil) {
			t.Fatalf("empty policy code %d did not restart through handleExitedEntry", code)
		}
	}
}

// A health SIGTERM that exits gracefully (code 0) still revives under
// RestartOnFailure because the recorded intent, not the exit code,
// caused the stop; backoff still gates it, and launch clears it.
func TestHealthStopIntentRevivesGracefulExit(t *testing.T) {
	spec := workload.Spec{ID: uuid.New(), Restart: workload.RestartOnFailure, HealthAction: workload.HealthActionRestart, HealthProbe: workload.HealthProbeTCP}
	handle := &mockHandle{exited: make(chan proc.ExitStatus, 1), pid: 1 << 30}
	entry := &WorkloadEntry{Handle: handle, Spec: spec}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}

	runHealthChecks(context.Background(), logs.NewTest(t), running, &mockJournal{}, nil, uuid.New())
	if !entry.healthStopIntent {
		t.Fatal("health restart did not record stop intent")
	}
	if !entry.Stopping {
		t.Fatal("health restart did not stop the entry")
	}

	entry.ExitStatus = &proc.ExitStatus{Code: 0}
	if !handleExitedEntry(entry, spec, running, nil) {
		t.Fatal("graceful health stop under RestartOnFailure did not revive")
	}

	entry.restartAfter = clock.Now().Add(time.Hour)
	if handleExitedEntry(entry, spec, running, nil) {
		t.Fatal("health intent revived inside its backoff cooldown")
	}
}

// Launch clears a predecessor's health-stop intent: the fresh entry
// starts with no owed restart.
func TestLaunchClearsHealthStopIntent(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	spec := binSpec(uuid.New())
	old := &WorkloadEntry{Spec: spec, ExitStatus: &proc.ExitStatus{Code: 0}, healthStopIntent: true}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: old}
	launcher := &proc.FakeLauncher{Status: proc.ExitStatus{Code: 0}}

	launched := launchWithConfig(context.Background(), logs.NewTest(t), launcher, &mockJournal{}, uuid.Nil, spec, proc.StartConfig{ID: spec.ID, BinPath: "/app/bin"}, running, make(chan ExitEvent, 1), nil, nil)
	if !launched {
		t.Fatal("launchWithConfig reported failure")
	}
	fresh := running[spec.ID]
	if fresh == nil || fresh == old {
		t.Fatalf("fresh entry = %p, want replacement of %p", fresh, old)
	}
	if fresh.healthStopIntent {
		t.Fatal("fresh entry inherited the health-stop intent")
	}
	if fresh.startFailed {
		t.Fatal("fresh entry inherited failed-start state")
	}
}

// Failed starts ride exponential backoff keyed by spec content:
// repeated ticks do not re-hit the launcher inside the cooldown, the
// streak escalates, and a spec change resets it immediately.
func TestFailedStartsBackOffAndSpecChangeResets(t *testing.T) {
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
	entry := assertFailedStartEntry(t, running, spec.ID, 1)
	if !entry.restartAfter.After(clock.Now()) {
		t.Fatal("first failure recorded no future backoff")
	}

	tick(spec)
	if launcher.Calls() != 1 {
		t.Fatalf("launcher calls = %d, want still 1 inside backoff", launcher.Calls())
	}

	entry.restartAfter = clock.Now().Add(-time.Second)
	tick(spec)
	if launcher.Calls() != 2 {
		t.Fatalf("launcher calls = %d, want 2 after backoff", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 2)

	changed := spec
	changed.Image = "raw:local2"
	tick(changed)
	if launcher.Calls() != 3 {
		t.Fatalf("launcher calls = %d, want 3 immediately on spec change", launcher.Calls())
	}
	assertFailedStartEntry(t, running, spec.ID, 1)
}

// assertFailedStartEntry checks the failed-start placeholder for id
// carries the wanted streak count and returns it for further checks.
func assertFailedStartEntry(t *testing.T, running map[uuid.UUID]*WorkloadEntry, id uuid.UUID, wantCount int) *WorkloadEntry {
	t.Helper()
	entry := running[id]
	if entry == nil || !entry.startFailed || entry.restartCount != wantCount {
		t.Fatalf("failed-start entry = %+v, want failed-start count %d", entry, wantCount)
	}
	return entry
}

// Stage failures also back off: the fetcher is not re-hit every tick
// for the same failing spec.
func TestFailedStageBacksOffAcrossTicks(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)
	spec := binSpec(uuid.New())
	writeSpecEvent(t, workloads, spec, uuid.Nil)
	var fetches atomic.Int64
	old := stageFetch
	stageFetch = func(_ context.Context, _, _ string) error {
		fetches.Add(1)
		return errors.New("blob missing")
	}
	t.Cleanup(func() { stageFetch = old })
	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	tick := func() {
		t.Helper()
		reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)
	}

	tick()
	first := fetches.Load()
	if first == 0 {
		t.Fatal("stage fetch never attempted")
	}
	tick()
	if fetches.Load() != first {
		t.Fatalf("stage fetches = %d, want still %d inside backoff", fetches.Load(), first)
	}

	entry := running[spec.ID]
	if entry == nil || !entry.startFailed {
		t.Fatalf("stage failure entry = %+v, want failed-start placeholder", entry)
	}
	entry.restartAfter = clock.Now().Add(-time.Second)
	tick()
	if fetches.Load() <= first {
		t.Fatalf("stage fetches = %d, want retry after backoff beyond %d", fetches.Load(), first)
	}
	if launcher.Calls() != 0 {
		t.Fatal("launcher started despite stage failure")
	}
}

// Image stage failures record the same failed-start backoff at the
// reconcile level.
func TestFailedImageStageBacksOff(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	old := stageFetch
	stageFetch = func(_ context.Context, _, _ string) error { return os.ErrNotExist }
	t.Cleanup(func() { stageFetch = old })
	spec := imageSpec()
	running := map[uuid.UUID]*WorkloadEntry{}
	launcher := &proc.FakeLauncher{}

	reconcileWorkloadSpec(context.Background(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, spec, running, nil, nil, nil, nil, nil, nil)

	if launcher.Calls() != 0 {
		t.Fatal("launcher started despite image stage failure")
	}
	entry := running[spec.ID]
	if entry == nil || !entry.startFailed {
		t.Fatalf("image failure entry = %+v, want failed-start placeholder", entry)
	}
}

// The shutdown drain waits for a live stopping entry whose monitor has
// not forwarded yet, instead of taking the 200ms idle return and
// stranding its exit record.
func TestDrainWaitsForLiveStoppingEntry(t *testing.T) {
	spec := workload.Spec{ID: uuid.New()}
	entry := &WorkloadEntry{Spec: spec, Stopping: true}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	exitEvents := make(chan ExitEvent, 10)
	go func() {
		time.Sleep(450 * time.Millisecond)
		exitEvents <- ExitEvent{WorkloadID: spec.ID, ExitStatus: proc.ExitStatus{Code: 3}}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	drainExitEvents(ctx, logs.NewTest(t), &mockJournal{}, uuid.New(), exitEvents, running, nil, nil)
	elapsed := time.Since(start)

	if entry.ExitStatus == nil || entry.ExitStatus.Code != 3 {
		t.Fatalf("drain recorded %+v, want code 3", entry.ExitStatus)
	}
	if elapsed < 450*time.Millisecond {
		t.Fatalf("drain returned after %v, before the stopping entry exited", elapsed)
	}
	if elapsed > shutdownDrainBound {
		t.Fatalf("drain took %v, want within %v", elapsed, shutdownDrainBound)
	}
}

// Many hanging probes cannot wedge the beat: the whole-beat bound
// skips queued probes at the deadline, so the beat returns promptly
// and no workload is stopped on an abandoned verdict.
func TestRunHealthChecksManyHangingProbesBeatBounded(t *testing.T) {
	oldCheck := checkHealth
	oldBound := fastBeatBound
	oldAfter := abandonedProbeAfter
	var calls atomic.Int64
	checkHealth = func(ctx context.Context, _ *logs.Logger, _ workload.Spec) bool {
		calls.Add(1)
		<-ctx.Done()
		return false
	}
	fastBeatBound = 200 * time.Millisecond
	abandonedProbeAfter = 30 * time.Second
	t.Cleanup(func() {
		checkHealth = oldCheck
		fastBeatBound = oldBound
		abandonedProbeAfter = oldAfter
	})

	running := map[uuid.UUID]*WorkloadEntry{}
	for range 24 {
		id := uuid.New()
		running[id] = &WorkloadEntry{
			Handle: &mockHandle{pid: 1 << 30},
			Spec:   workload.Spec{ID: id, HealthAction: workload.HealthActionRestart},
		}
	}

	start := time.Now()
	runHealthChecks(context.Background(), logs.NewTest(t), running, &mockJournal{}, nil, uuid.New())
	elapsed := time.Since(start)

	if elapsed >= 2*time.Second {
		t.Fatalf("beat took %v with 24 hanging probes, want bounded well under 2s", elapsed)
	}
	if got := calls.Load(); got > fastProbeConcurrency {
		t.Fatalf("probe calls = %d, want at most the semaphore cap %d started", got, fastProbeConcurrency)
	}
	for id, entry := range running {
		if entry.Stopping {
			t.Fatalf("workload %s stopped on an abandoned verdict", id)
		}
	}
}

// An abandoned probe is not reprobed every beat: the workload stays
// skipped until the inner call returns, so wedged probes cannot
// accumulate one inner call per beat.
func TestAbandonedProbeSkipsReprobeUntilInnerReturns(t *testing.T) {
	oldCheck := checkHealth
	oldBound := fastBeatBound
	oldAfter := abandonedProbeAfter
	oldCooldown := abandonedProbeCooldown
	var calls atomic.Int64
	release := make(chan struct{})
	checkHealth = func(_ context.Context, _ *logs.Logger, _ workload.Spec) bool {
		if calls.Add(1) == 1 {
			<-release
		}
		return true
	}
	fastBeatBound = 2 * time.Second
	abandonedProbeAfter = 50 * time.Millisecond
	abandonedProbeCooldown = 30 * time.Second
	t.Cleanup(func() {
		checkHealth = oldCheck
		fastBeatBound = oldBound
		abandonedProbeAfter = oldAfter
		abandonedProbeCooldown = oldCooldown
	})

	spec := workload.Spec{ID: uuid.New(), HealthAction: workload.HealthActionRestart}
	entry := &WorkloadEntry{Handle: &mockHandle{pid: 1 << 30}, Spec: spec}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	logger := logs.NewTest(t)

	runHealthChecks(context.Background(), logger, running, &mockJournal{}, nil, uuid.New())
	if calls.Load() != 1 {
		t.Fatalf("probe calls = %d, want 1", calls.Load())
	}
	if !entry.probeInFlight {
		t.Fatal("abandoned probe did not stay marked in flight")
	}

	runHealthChecks(context.Background(), logger, running, &mockJournal{}, nil, uuid.New())
	if calls.Load() != 1 {
		t.Fatalf("probe calls = %d, want still 1 while inner probe wedged", calls.Load())
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		runHealthChecks(context.Background(), logger, running, &mockJournal{}, nil, uuid.New())
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("probe calls = %d, want reprobe after inner returned", calls.Load())
	}
}

// Probe target collection is deterministic: sorted by workload ID, and
// a hand-built in-flight entry past its cooldown reprobes.
func TestCollectProbeTargetsSortedAndCooldown(t *testing.T) {
	ids := []uuid.UUID{
		uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		uuid.MustParse("22222222-2222-2222-2222-222222222222"),
	}
	running := map[uuid.UUID]*WorkloadEntry{}
	for _, id := range ids {
		running[id] = &WorkloadEntry{Handle: &mockHandle{pid: 1}, Spec: workload.Spec{ID: id}}
	}
	running[ids[0]].probeInFlight = true
	running[ids[0]].probeDone = make(chan struct{})
	running[ids[0]].probeCooldownUntil = clock.Now().Add(-time.Second)

	targets := collectProbeTargets(running)
	if len(targets) != 3 {
		t.Fatalf("targets = %d, want 3 (cooldown-expired entry reprobes)", len(targets))
	}
	got := make([]string, len(targets))
	for i, tg := range targets {
		got[i] = tg.id.String()
	}
	want := []string{ids[1].String(), ids[2].String(), ids[0].String()}
	if !slices.Equal(got, want) {
		t.Fatalf("target order = %v, want sorted %v", got, want)
	}
}

// The drift warning is edge-triggered on the (current, active) pair:
// repeated ticks warn once, a pair change re-warns, resolution clears,
// and the long suppression eventually re-warns the same pair.
func TestNoteSubnetDriftEdgeTriggered(t *testing.T) {
	state := &subnetDriftState{}
	if !noteSubnetDrift(state, 1, 0) {
		t.Fatal("first drift observation did not warn")
	}
	if noteSubnetDrift(state, 1, 0) {
		t.Fatal("repeated drift observation warned again")
	}
	if noteSubnetDrift(state, 1, 0) {
		t.Fatal("third drift observation warned again")
	}
	if !noteSubnetDrift(state, 2, 0) {
		t.Fatal("changed drift pair did not warn")
	}
	if noteSubnetDrift(state, 0, 0) {
		t.Fatal("resolved drift warned")
	}
	if !noteSubnetDrift(state, 2, 0) {
		t.Fatal("drift after resolution did not warn")
	}
	state.last = clock.Now().Add(-2 * subnetDriftResuppressAfter)
	if !noteSubnetDrift(state, 2, 0) {
		t.Fatal("same pair did not re-warn after the suppression window")
	}
	if noteSubnetDrift(nil, 1, 1) {
		t.Fatal("nil state with equal indexes warned")
	}
	if !noteSubnetDrift(nil, 1, 0) {
		t.Fatal("nil state with drift did not warn")
	}
}

// A stopping dependency is not ready: dependents wait for it to be
// gone or replaced instead of starting against a dying process.
func TestDepsReadyStoppingDependencyNotReady(t *testing.T) {
	nodeID := uuid.New()
	depID := uuid.New()
	depSpec := workload.Spec{ID: depID, AssignedNodeID: nodeID}
	spec := workload.Spec{ID: uuid.New(), AssignedNodeID: nodeID, DependsOn: []uuid.UUID{depID}}
	specs := map[uuid.UUID]workload.Spec{depID: depSpec, spec.ID: spec}

	stopping := &WorkloadEntry{Spec: depSpec, Stopping: true}
	running := map[uuid.UUID]*WorkloadEntry{depID: stopping}
	if depsReady(running, specs, nodeID, spec) {
		t.Fatal("stopping dependency reported ready")
	}

	running[depID] = &WorkloadEntry{Spec: depSpec}
	if !depsReady(running, specs, nodeID, spec) {
		t.Fatal("live dependency reported not ready")
	}
}

// errJournalUnavailable is the sentinel failure for journal test doubles.
var errJournalUnavailable = errors.New("journal unavailable")

// flakyJournal fails appends while fail is set, then records.
type flakyJournal struct {
	fail   bool
	events []journal.Event
}

// Append records the event unless fail is set.
func (f *flakyJournal) Append(_ context.Context, event journal.Event) error {
	if f.fail {
		return errJournalUnavailable //nolint:wrapcheck // test sentinel, no wrap target
	}
	f.events = append(f.events, event)
	return nil
}

// Close is a no-op.
func (f *flakyJournal) Close() error { return nil }

// A stall edge lost to a journal failure at the threshold retries on
// later runs until it records exactly once. The wait is aged by wall
// time: backdating since past the threshold stands in for 60s passing.
func TestNoteBlockedTickRetriesAfterJournalFailure(t *testing.T) {
	spec := workload.Spec{ID: uuid.New(), DependsOn: []uuid.UUID{uuid.New()}}
	blocked := newBlockedTracker()
	rec := &flakyJournal{fail: true}
	logger := logs.NewTest(t)
	nodeID := uuid.New()

	noteBlockedTick(t.Context(), logger, rec, nil, nodeID, spec, blocked)
	blocked.since[spec.ID] = clock.Now().Add(-blockedStallThreshold - time.Second)
	for range 3 {
		noteBlockedTick(t.Context(), logger, rec, nil, nodeID, spec, blocked)
	}
	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want 0 while journal fails", len(rec.events))
	}
	if blocked.reported[spec.ID] {
		t.Fatal("stall edge marked reported after journal failure")
	}

	rec.fail = false
	noteBlockedTick(t.Context(), logger, rec, nil, nodeID, spec, blocked)
	if len(rec.events) != 1 {
		t.Fatalf("events = %d, want 1 after journal recovers", len(rec.events))
	}
	if !blocked.reported[spec.ID] {
		t.Fatal("stall edge not marked reported after successful retry")
	}

	noteBlockedTick(t.Context(), logger, rec, nil, nodeID, spec, blocked)
	if len(rec.events) != 1 {
		t.Fatalf("events = %d, want exactly 1 after the successful edge", len(rec.events))
	}
}

// failingJournal refuses every append.
type failingJournal struct{ err error }

// Append always fails with err.
func (f failingJournal) Append(_ context.Context, _ journal.Event) error { return f.err }

// Close is a no-op.
func (f failingJournal) Close() error { return nil }

// rollbackFixture builds the shared scheduler-rollback setup: a fresh
// view, one alive node, and the always-failing journal.
func rollbackFixture(t *testing.T) (*journalview.Workloads, peerdiscovery.Node, *logs.Logger, uuid.UUID, failingJournal) {
	t.Helper()
	return newSchedulerWorkloads(t), aliveSchedulerNode(0), logs.NewTest(t), uuid.New(), failingJournal{err: errJournalUnavailable}
}

// A failed initial assignment write rolls the placement back: the spec
// stays unassigned in the view.
func TestSchedulerInitialAssignmentRollsBack(t *testing.T) {
	view, node, logger, nodeID, fail := rollbackFixture(t)
	initial := workload.Spec{ID: uuid.New(), Image: "x"}
	seedSchedulerSpec(t, view, initial)
	scheduleWorkloads(t.Context(), logger, fail, view, fakeMemberSource{members: []peerdiscovery.Node{node}}, nodeID, []journalview.View{view}, true)
	got, err := view.Get(t.Context(), initial.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != uuid.Nil {
		t.Fatalf("initial assignment survived journal failure: %+v", got)
	}
}

// A failed orphan reassignment write rolls node and epoch back.
func TestSchedulerOrphanRollsBack(t *testing.T) {
	view, node, logger, nodeID, fail := rollbackFixture(t)
	deadOwner := uuid.New()
	orphan := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: deadOwner, AssignmentEpoch: 3}
	seedSchedulerSpec(t, view, orphan)
	scheduleWorkloads(t.Context(), logger, fail, view, fakeMemberSource{members: []peerdiscovery.Node{node}}, nodeID, []journalview.View{view}, true)
	got, err := view.Get(t.Context(), orphan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != deadOwner || got.AssignmentEpoch != 3 {
		t.Fatalf("orphan reassignment survived journal failure: %+v", got)
	}
}

// A failed preemption write rolls the victim back and the arrival
// stays unassigned.
func TestSchedulerPreemptRollsBack(t *testing.T) {
	view, _, logger, nodeID, fail := rollbackFixture(t)
	full := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
	victim := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: full.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	seedSchedulerSpec(t, view, victim)
	seedSchedulerSpec(t, view, arrival)
	scheduleWorkloads(t.Context(), logger, fail, view, fakeMemberSource{members: []peerdiscovery.Node{full}}, nodeID, []journalview.View{view}, true)
	gotVictim, err := view.Get(t.Context(), victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotVictim == nil || gotVictim.AssignedNodeID != full.ID || gotVictim.AssignmentEpoch != 0 {
		t.Fatalf("preempted victim survived journal failure: %+v", gotVictim)
	}
	gotArrival, err := view.Get(t.Context(), arrival.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotArrival == nil || gotArrival.AssignedNodeID != uuid.Nil {
		t.Fatalf("arrival placed despite victim rollback: %+v", gotArrival)
	}
}

// An orphan already at the assignment epoch cap is terminal: the
// scheduler refuses the increment and records nothing.
func TestSchedulerOrphanAtEpochCapRefused(t *testing.T) {
	node := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	deadOwner := uuid.New()
	spec := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: deadOwner, AssignmentEpoch: workload.MaxAssignmentEpoch}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want no reassignment at the epoch cap", len(rec.events))
	}
	got, err := view.Get(t.Context(), spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != deadOwner || got.AssignmentEpoch != workload.MaxAssignmentEpoch {
		t.Fatalf("epoch-cap orphan moved: %+v", got)
	}
}

// A preemption victim at the epoch cap cannot be incremented, so the
// arrival waits and nothing is recorded.
func TestSchedulerPreemptVictimAtEpochCapRefused(t *testing.T) {
	node := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
	view := newSchedulerWorkloads(t)
	victim := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}, AssignmentEpoch: workload.MaxAssignmentEpoch}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	seedSchedulerSpec(t, view, victim)
	seedSchedulerSpec(t, view, arrival)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want no preemption at the epoch cap", len(rec.events))
	}
	gotVictim, err := view.Get(t.Context(), victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotVictim == nil || gotVictim.AssignedNodeID != node.ID || gotVictim.AssignmentEpoch != workload.MaxAssignmentEpoch {
		t.Fatalf("epoch-cap victim moved: %+v", gotVictim)
	}
	gotArrival, err := view.Get(t.Context(), arrival.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotArrival == nil || gotArrival.AssignedNodeID != uuid.Nil {
		t.Fatalf("arrival placed despite capped victim: %+v", gotArrival)
	}
}
