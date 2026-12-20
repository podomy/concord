// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// badFileDigest names a blob the parallel staging tests refuse to
// serve, so one spec fails staging while its neighbours succeed.
const badFileDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// stubTrackedFetch installs a stageFetch stub that sleeps per fetch,
// fails only the given digest, and reports the peak number of
// concurrent fetches through the returned snapshot func.
func stubTrackedFetch(t *testing.T, failDigest string) func() int64 {
	t.Helper()
	var mu sync.Mutex
	inFlight := 0
	maxInFlight := 0
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		if digest == failDigest {
			return errors.New("blob missing")
		}
		return os.WriteFile(dest, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	t.Cleanup(func() { stageFetch = old })
	return func() int64 {
		mu.Lock()
		defer mu.Unlock()
		return int64(maxInFlight)
	}
}

// TestPrefetchStagesParallelCompletesResults verifies the prefetch
// pool stages every planned spec, runs fetches concurrently, and
// keeps one spec's fetch failure local to that spec.
func TestPrefetchStagesParallelCompletesResults(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	maxInFlight := stubTrackedFetch(t, badFileDigest)

	var specs []workload.Spec
	for range 8 {
		specs = append(specs, binSpec(uuid.New()))
	}
	bad := binSpec(uuid.New())
	bad.Files = []workload.FileRef{{Path: "/app/bin", Digest: badFileDigest, Mode: 0o755}}
	specs = append(specs, bad)

	results := prefetchStages(t.Context(), logs.NewTest(t), specs)

	if len(results) != len(specs) {
		t.Fatalf("results = %d, want %d", len(results), len(specs))
	}
	for i, one := range results {
		wantOK := one.spec.ID != bad.ID
		if one.ok != wantOK {
			t.Errorf("results[%d] ok = %v, want %v", i, one.ok, wantOK)
		}
		if wantOK && one.binPath == "" {
			t.Errorf("results[%d] ok but no bin path", i)
		}
	}
	if got := maxInFlight(); got < 2 {
		t.Errorf("fetches never overlapped (max in flight %d), want parallel staging", got)
	}
	if got := maxInFlight(); got > stageStartConcurrency {
		t.Errorf("fetches in flight peaked at %d, want at most the pool bound %d", got, stageStartConcurrency)
	}
}

// TestImagePrefetchSharesCacheTree verifies concurrent prefetch of
// specs sharing one manifest digest: every spec stages ok, all
// return the same published cache tree, and racing misses stay
// bounded by the pool size.
func TestImagePrefetchSharesCacheTree(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	manifestJSON := imageManifestJSON(t, len(configJSON), len(layer))
	var layerFetches atomic.Int64
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		switch digest {
		case testManifestDigest:
			raw = manifestJSON
		case testConfigDigest:
			raw = configJSON
		case testLayerDigest:
			layerFetches.Add(1)
			time.Sleep(10 * time.Millisecond)
			raw = layer
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })

	var specs []workload.Spec
	for range 4 {
		specs = append(specs, imageSpec())
	}

	results := prefetchStages(t.Context(), logs.NewTest(t), specs)

	rootfs := ""
	for i, one := range results {
		if !one.ok {
			t.Fatalf("results[%d] not ok, want all specs staged", i)
		}
		if rootfs == "" {
			rootfs = one.rootfs
		} else if one.rootfs != rootfs {
			t.Errorf("results[%d] rootfs = %q, want shared cache tree %q", i, one.rootfs, rootfs)
		}
	}
	if got := layerFetches.Load(); got < 1 || got > stageStartConcurrency {
		t.Errorf("layer fetches = %d, want between 1 and pool size %d", got, stageStartConcurrency)
	}
}

// stubTickStageFetch serves image manifest, config, and layer blobs
// plus a canned executable for every other (binary file) digest, so
// one tick can stage binary and image specs through a single stub.
func stubTickStageFetch(t *testing.T, configJSON, layer, manifestJSON []byte) {
	t.Helper()
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		var mode os.FileMode
		switch digest {
		case testManifestDigest:
			raw, mode = manifestJSON, 0o600
		case testConfigDigest:
			raw, mode = configJSON, 0o600
		case testLayerDigest:
			raw, mode = layer, 0o600
		default:
			raw, mode = []byte("#!/bin/sh\n"), 0o755
		}
		return os.WriteFile(dest, raw, mode)
	}
	t.Cleanup(func() { stageFetch = old })
}

// stubFetchFailingDigest installs a stageFetch stub that fails only
// failDigest and counts those failures; every other digest stages a
// canned executable. It returns the failure counter.
func stubFetchFailingDigest(t *testing.T, failDigest string) *atomic.Int64 {
	t.Helper()
	var failures atomic.Int64
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		if digest == failDigest {
			failures.Add(1)
			return errors.New("blob missing")
		}
		return os.WriteFile(dest, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	t.Cleanup(func() { stageFetch = old })
	return &failures
}

// assertLiveRunningEntry checks running[id] holds a live entry: not
// a failed-start placeholder and not exited.
func assertLiveRunningEntry(t *testing.T, running map[uuid.UUID]*WorkloadEntry, id uuid.UUID) {
	t.Helper()
	entry, ok := running[id]
	if !ok || entry == nil || entry.ExitStatus != nil || entry.startFailed {
		t.Errorf("running[%s] = %+v, want live running entry", id, entry)
	}
}

// TestTickLaunchesEveryEntry verifies one tick launches every
// planned spec through the plan-prefetch-launch flow: binary specs
// reach the tick launcher once each and image specs reach the
// injected sandbox launcher once each, with a live running entry
// recorded for every spec.
func TestTickLaunchesEveryEntry(t *testing.T) {
	_, workloads, running := setupReconcilerTest(t)
	launcher := &proc.FakeLauncher{}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	manifestJSON := imageManifestJSON(t, len(configJSON), len(layer))
	stubTickStageFetch(t, configJSON, layer, manifestJSON)

	imageLauncher := &proc.FakeLauncher{}
	oldSandbox := newSandboxLauncher
	newSandboxLauncher = func(_ string, _ int64, _ *logs.Logger) proc.Launcher { return imageLauncher }
	t.Cleanup(func() { newSandboxLauncher = oldSandbox })

	const wantBin = 8
	const wantImage = 2
	var ids []uuid.UUID
	for range wantBin {
		id := uuid.New()
		writeSpecEvent(t, workloads, binSpec(id), uuid.Nil)
		ids = append(ids, id)
	}
	for range wantImage {
		spec := imageSpec()
		writeSpecEvent(t, workloads, spec, uuid.Nil)
		ids = append(ids, spec.ID)
	}
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)

	if got := launcher.Calls(); got != wantBin {
		t.Fatalf("binary launcher calls = %d, want %d", got, wantBin)
	}
	if got := imageLauncher.Calls(); got != wantImage {
		t.Fatalf("image launcher calls = %d, want %d", got, wantImage)
	}
	for _, id := range ids {
		assertLiveRunningEntry(t, running, id)
	}
}

// A stage failure inside prefetch is isolated to its spec: the
// launch loop records the failed-start placeholder (exited entry,
// backoff streak) for the bad spec only, the good neighbour still
// launches, and the next tick does not re-hit the fetcher for the
// bad spec inside its backoff window.
func TestTickStageFailureNotesPlaceholderAndBacksOff(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	good := binSpec(uuid.New())
	bad := binSpec(uuid.New())
	bad.Files = []workload.FileRef{{Path: "/app/bin", Digest: badFileDigest, Mode: 0o755}}
	writeSpecEvent(t, workloads, good, uuid.Nil)
	writeSpecEvent(t, workloads, bad, uuid.Nil)

	badFetches := stubFetchFailingDigest(t, badFileDigest)

	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	tick := func() {
		t.Helper()
		reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)
	}

	tick()
	if got := badFetches.Load(); got == 0 {
		t.Fatal("bad spec fetch never attempted")
	}
	if got := launcher.Calls(); got != 1 {
		t.Fatalf("launcher calls = %d, want 1 (only the good neighbour launches)", got)
	}
	entry := assertFailedStartEntry(t, running, bad.ID, 1)
	if entry.ExitStatus == nil || entry.ExitStatus.Code != -1 {
		t.Fatalf("stage failure entry = %+v, want exited failed-start placeholder", entry)
	}
	if !entry.restartAfter.After(clock.Now()) {
		t.Fatal("placeholder recorded no future backoff")
	}
	assertLiveRunningEntry(t, running, good.ID)

	// Inside the backoff window the plan phase gates the bad spec
	// out before staging, so the fetcher is not re-hit.
	before := badFetches.Load()
	tick()
	if got := badFetches.Load(); got != before {
		t.Fatalf("bad fetches = %d, want still %d inside backoff", got, before)
	}
	if got := running[bad.ID].restartCount; got != 1 {
		t.Fatalf("placeholder restartCount after gated tick = %d, want 1 (no new failure noted)", got)
	}
}

// Cancelling the tick context while prefetch workers are wedged in
// a ctx-ignoring fetch stops the launch loop before any launch:
// prefetch returns within the (shrunk) shutdown grace without the
// stub being released, the launcher sees zero starts, and no
// failed-start placeholders are recorded for work the cancelled
// tick never attempted. The stub is released in cleanup to free
// the abandoned workers. Staged dirs stay for the next tick.
func TestTickContextCancelDuringPrefetchLaunchesNothing(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	for range 8 {
		writeSpecEvent(t, workloads, binSpec(uuid.New()), uuid.Nil)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseStub := func() { releaseOnce.Do(func() { close(release) }) }
	var fetchStarted atomic.Int64
	var fetchDone atomic.Int64
	old := stageFetch
	stageFetch = func(_ context.Context, _, dest string) error {
		fetchStarted.Add(1)
		<-release
		err := os.WriteFile(dest, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // test stages an executable fixture
		fetchDone.Add(1)
		if err != nil {
			return fmt.Errorf("test stage fetch write: %w", err)
		}
		return nil
	}
	oldGrace := prefetchShutdownGrace
	prefetchShutdownGrace = 50 * time.Millisecond
	// Registered after the XDG t.TempDir above, so cleanup runs
	// before that dir's removal (LIFO): release the wedged fetches
	// and let their staging settle first, otherwise the removal
	// races the writers.
	t.Cleanup(func() {
		releaseStub()
		deadline := time.Now().Add(5 * time.Second)
		for fetchDone.Load() < fetchStarted.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		stageFetch = old
		prefetchShutdownGrace = oldGrace
	})

	cancellerDone := make(chan struct{})
	go func() {
		defer close(cancellerDone)
		deadline := time.Now().Add(5 * time.Second)
		for fetchStarted.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		// Cancel only: the fetches stay wedged on release, so
		// prefetch can return solely via the shutdown grace.
		// Cleanup releases the stub to free the goroutines.
		cancel()
	}()

	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	tickStart := time.Now()
	reconcileTick(ctx, logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)
	elapsed := time.Since(tickStart)
	<-cancellerDone

	if fetchStarted.Load() == 0 {
		t.Fatal("prefetch fetch never started, cancel test did not exercise the intended window")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("tick took %s after cancel during wedged prefetch, want return within the shrunk grace", elapsed)
	}
	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls = %d, want 0 after ctx cancel during prefetch", got)
	}
	if len(running) != 0 {
		t.Fatalf("running has %d entries after cancelled tick, want none (no launches, no placeholders)", len(running))
	}
}

// A dependency planned earlier in the same tick unblocks its
// dependent in that same tick via the starting set, even though the
// dependency's running entry does not exist until the launch phase.
// The view lists specs in ID order, so the IDs are picked with the
// dependency first to pin the plan order deterministically.
func TestStartingDependencyUnblocksDependentSameTick(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubStageFetch(t)
	launcher, workloads, running := setupReconcilerTest(t)

	dep := binSpec(uuid.New())
	sub := binSpec(uuid.New())
	sub.DependsOn = []uuid.UUID{dep.ID}
	for sub.ID.String() < dep.ID.String() {
		sub = binSpec(uuid.New())
		sub.DependsOn = []uuid.UUID{dep.ID}
	}
	writeSpecEvent(t, workloads, dep, uuid.Nil)
	writeSpecEvent(t, workloads, sub, uuid.Nil)

	blocked := newBlockedTracker()
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, blocked, exitEvents, nil, nil, nil, nil)

	if got := launcher.Calls(); got != 2 {
		t.Fatalf("launcher calls = %d, want 2 (dependency and dependent launch in one tick)", got)
	}
	for _, id := range []uuid.UUID{dep.ID, sub.ID} {
		assertLiveRunningEntry(t, running, id)
	}
	if _, ok := blocked.since[sub.ID]; ok {
		t.Fatal("dependent stall wait not reset after starting-set unblock")
	}
}

// A stopping dependency still blocks its dependent: the running
// entry's Stopping flag wins over any same-tick starting intent.
func TestStoppingDependencyBlocksDependentSameTick(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubStageFetch(t)
	launcher, workloads, running := setupReconcilerTest(t)

	dep := binSpec(uuid.New())
	sub := binSpec(uuid.New())
	sub.DependsOn = []uuid.UUID{dep.ID}
	writeSpecEvent(t, workloads, dep, uuid.Nil)
	writeSpecEvent(t, workloads, sub, uuid.Nil)
	running[dep.ID] = &WorkloadEntry{Spec: dep, Stopping: true}

	blocked := newBlockedTracker()
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, blocked, exitEvents, nil, nil, nil, nil)

	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls = %d, want 0 while dependency is stopping", got)
	}
	if entry, ok := running[sub.ID]; ok && entry != nil && entry.ExitStatus == nil {
		t.Fatal("dependent started against a stopping dependency")
	}
	if got, ok := blocked.since[sub.ID]; !ok || got.IsZero() {
		t.Fatalf("dependent wait start = %v (present %v), want one recorded wait", got, ok)
	}
}

// depsReadyForDispatch starting-set semantics: a starting
// dependency counts as ready (no entry yet, or only an exited
// predecessor awaiting its planned restart), but an explicit
// Stopping running entry blocks readiness even when the dependency
// is also in the starting set.
func TestDepsReadyForDispatchStartingSetAndStoppingGuard(t *testing.T) {
	nodeID := uuid.New()
	depID := uuid.New()
	depSpec := workload.Spec{ID: depID, AssignedNodeID: nodeID}
	spec := workload.Spec{ID: uuid.New(), AssignedNodeID: nodeID, DependsOn: []uuid.UUID{depID}}
	specs := map[uuid.UUID]workload.Spec{depID: depSpec, spec.ID: spec}
	starting := map[uuid.UUID]bool{depID: true}

	if !depsReadyForDispatch(map[uuid.UUID]*WorkloadEntry{}, specs, nodeID, spec, starting) {
		t.Fatal("starting dependency with no entry reported not ready")
	}

	exited := map[uuid.UUID]*WorkloadEntry{
		depID: {Spec: depSpec, ExitStatus: &proc.ExitStatus{Code: 1}},
	}
	if !depsReadyForDispatch(exited, specs, nodeID, spec, starting) {
		t.Fatal("starting dependency with exited predecessor reported not ready")
	}
	if depsReadyForDispatch(exited, specs, nodeID, spec, nil) {
		t.Fatal("exited dependency with no starting intent reported ready")
	}

	stopping := map[uuid.UUID]*WorkloadEntry{
		depID: {Spec: depSpec, ExitStatus: &proc.ExitStatus{Code: 1}, Stopping: true},
	}
	if depsReadyForDispatch(stopping, specs, nodeID, spec, starting) {
		t.Fatal("stopping dependency reported ready despite starting intent")
	}
}

// stubFetchMutatingOnce installs a stageFetch stub that runs mutate
// exactly once, on the first fetch of the tick (a prefetch worker,
// so the mutation lands between the plan snapshot and the launch
// loop). It returns a probe reporting whether the mutation ran and
// its error, if any. Every fetch still stages a canned executable.
func stubFetchMutatingOnce(t *testing.T, mutate func() error) func() (bool, error) {
	t.Helper()
	var mutated atomic.Bool
	var mu sync.Mutex
	var mutateErr error
	old := stageFetch
	stageFetch = func(_ context.Context, _, dest string) error {
		if mutated.CompareAndSwap(false, true) {
			err := mutate()
			if err != nil {
				mu.Lock()
				mutateErr = err
				mu.Unlock()
			}
		}
		return os.WriteFile(dest, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	t.Cleanup(func() { stageFetch = old })
	return func() (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return mutated.Load(), mutateErr
	}
}

// prefetchMutationCase is one view mutation applied during
// prefetch (via stubFetchMutatingOnce) by the stale-launch tests.
type prefetchMutationCase struct {
	name   string
	mutate func(spec workload.Spec) workload.Spec
}

// prefetchMutationCases lists the mutations shared by the
// stale-spec and stale-dependency launch tests: removal,
// reassignment away, and env drift.
func prefetchMutationCases() []prefetchMutationCase {
	return []prefetchMutationCase{
		{
			name: "removed during prefetch",
			mutate: func(spec workload.Spec) workload.Spec {
				spec.Removed = true
				return spec
			},
		},
		{
			name: "reassigned during prefetch",
			mutate: func(spec workload.Spec) workload.Spec {
				spec.AssignedNodeID = uuid.New()
				return spec
			},
		},
		{
			name: "drifted during prefetch",
			mutate: func(spec workload.Spec) workload.Spec {
				spec.Env = map[string]string{"MODE": "changed"}
				return spec
			},
		},
	}
}

// A spec removed, reassigned, or drifted during prefetch must not
// launch from the stale plan snapshot: the launch loop revalidates
// against the workloads view and skips it with no placeholder,
// while an untouched neighbour still launches.
func TestTickSkipsSpecStaleAtLaunch(t *testing.T) {
	for _, tc := range prefetchMutationCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertStaleSpecSkippedAtLaunch(t, tc.mutate)
		})
	}
}

// assertStaleSpecSkippedAtLaunch drives one tick whose view is
// mutated by mutateField during prefetch and asserts the mutated
// spec never launches (no entry, no placeholder, no launcher
// call) while its untouched neighbour launches.
func assertStaleSpecSkippedAtLaunch(t *testing.T, mutateField func(spec workload.Spec) workload.Spec) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	target := binSpec(uuid.New())
	other := binSpec(uuid.New())
	writeSpecEvent(t, workloads, target, uuid.Nil)
	writeSpecEvent(t, workloads, other, uuid.Nil)

	mutated := mutateField(target)
	probe := stubFetchMutatingOnce(t, func() error {
		payload, err := json.Marshal(mutated)
		if err != nil {
			return fmt.Errorf("marshal mutated spec: %w", err)
		}
		return workloads.Apply(context.Background(), journal.NewEvent(uuid.Nil, journalview.EventTypeWorkloadSpec, payload))
	})

	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)

	didMutate, mutateErr := probe()
	if mutateErr != nil {
		t.Fatalf("view mutation during prefetch failed: %v", mutateErr)
	}
	if !didMutate {
		t.Fatal("view mutation never ran during prefetch, stale-launch window not exercised")
	}
	if entry, ok := running[target.ID]; ok {
		t.Fatalf("stale spec recorded entry %+v, want no launch and no placeholder", entry)
	}
	assertLiveRunningEntry(t, running, other.ID)
	if got := launcher.Calls(); got != 1 {
		t.Fatalf("launcher calls = %d, want 1 (only the untouched neighbour launches)", got)
	}
	for _, cfg := range launcher.Cfgs {
		if cfg.ID == target.ID {
			t.Fatal("launcher started the stale spec")
		}
	}
}

// A dependent planned in the same tick behind a dependency whose
// stage fails must not launch this tick, and must carry no
// placeholder of its own. Next tick the dependency placeholder
// still gates it; once the fetcher heals and the placeholder
// backoff expires, both launch.
func TestTickDependentSuppressedBehindFailedDependency(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	dep := binSpec(uuid.New())
	dep.Files = []workload.FileRef{{Path: "/app/bin", Digest: badFileDigest, Mode: 0o755}}
	sub := binSpec(uuid.New())
	sub.DependsOn = []uuid.UUID{dep.ID}
	for sub.ID.String() < dep.ID.String() {
		sub = binSpec(uuid.New())
		sub.DependsOn = []uuid.UUID{dep.ID}
	}
	writeSpecEvent(t, workloads, dep, uuid.Nil)
	writeSpecEvent(t, workloads, sub, uuid.Nil)

	var failDep atomic.Bool
	failDep.Store(true)
	var depFetches atomic.Int64
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		if digest == badFileDigest {
			depFetches.Add(1)
			if failDep.Load() {
				return errors.New("blob missing")
			}
		}
		return os.WriteFile(dest, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	t.Cleanup(func() { stageFetch = old })

	launcher := &proc.FakeLauncher{}
	blocked := newBlockedTracker()
	exitEvents := make(chan ExitEvent, 100)
	tick := func() {
		t.Helper()
		reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, blocked, exitEvents, nil, nil, nil, nil)
	}

	// Tick 1: dependency stage fails; dependent was planned via the
	// starting set but must not launch behind it.
	tick()
	if got := depFetches.Load(); got == 0 {
		t.Fatal("dependency fetch never attempted")
	}
	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls = %d, want 0 (dependency failed, dependent suppressed)", got)
	}
	assertFailedStartEntry(t, running, dep.ID, 1)
	if entry, ok := running[sub.ID]; ok {
		t.Fatalf("dependent recorded entry %+v, want none (suppressed, no placeholder)", entry)
	}

	// Tick 2: the dependency placeholder is inside its backoff, so
	// the dependency is not replanned and its exited entry gates
	// the dependent through the normal running path.
	before := depFetches.Load()
	tick()
	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls after gated tick = %d, want 0", got)
	}
	if got := depFetches.Load(); got != before {
		t.Fatalf("dependency fetches = %d, want still %d inside backoff", got, before)
	}
	if entry, ok := running[sub.ID]; ok {
		t.Fatalf("dependent recorded entry %+v after gated tick, want none", entry)
	}

	// Tick 3: fetcher heals and the placeholder backoff expires;
	// both specs launch.
	failDep.Store(false)
	running[dep.ID].restartAfter = clock.Now().Add(-time.Second)
	tick()
	if got := launcher.Calls(); got != 2 {
		t.Fatalf("launcher calls after recovery = %d, want 2 (dependency and dependent)", got)
	}
	assertLiveRunningEntry(t, running, dep.ID)
	assertLiveRunningEntry(t, running, sub.ID)
}

// A dependency removed, reassigned, or drifted during prefetch must
// suppress its dependent at launch time even though the plan gate
// passed on the Phase A snapshot: the launch loop revalidates deps
// against the live view (depsStillLaunchable), so neither spec
// launches and neither carries a placeholder. The dependency is
// pinned first in list order, so its own stale skip lands before
// the dependent's turn.
func TestTickDependentSuppressedWhenDepMutatedDuringPrefetch(t *testing.T) {
	for _, tc := range prefetchMutationCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertDependentSuppressedWhenDepMutated(t, tc.mutate)
		})
	}
}

// assertDependentSuppressedWhenDepMutated drives one tick whose
// dependency spec is mutated by mutateField during prefetch and
// asserts neither the dependency nor its dependent launches (no
// entries, no placeholders, no launcher calls).
func assertDependentSuppressedWhenDepMutated(t *testing.T, mutateField func(spec workload.Spec) workload.Spec) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	dep := binSpec(uuid.New())
	sub := binSpec(uuid.New())
	sub.DependsOn = []uuid.UUID{dep.ID}
	for sub.ID.String() < dep.ID.String() {
		sub = binSpec(uuid.New())
		sub.DependsOn = []uuid.UUID{dep.ID}
	}
	writeSpecEvent(t, workloads, dep, uuid.Nil)
	writeSpecEvent(t, workloads, sub, uuid.Nil)

	mutated := mutateField(dep)
	probe := stubFetchMutatingOnce(t, func() error {
		payload, err := json.Marshal(mutated)
		if err != nil {
			return fmt.Errorf("marshal mutated dep spec: %w", err)
		}
		return workloads.Apply(context.Background(), journal.NewEvent(uuid.Nil, journalview.EventTypeWorkloadSpec, payload))
	})

	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)

	didMutate, mutateErr := probe()
	if mutateErr != nil {
		t.Fatalf("view mutation during prefetch failed: %v", mutateErr)
	}
	if !didMutate {
		t.Fatal("view mutation never ran during prefetch, dep revalidation window not exercised")
	}
	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls = %d, want 0 (mutated dep and its dependent both suppressed)", got)
	}
	if entry, ok := running[dep.ID]; ok {
		t.Fatalf("mutated dep recorded entry %+v, want no launch and no placeholder", entry)
	}
	if entry, ok := running[sub.ID]; ok {
		t.Fatalf("dependent recorded entry %+v, want suppressed with no placeholder", entry)
	}
}

// A running dependency removed during prefetch likewise suppresses
// its dependent: the running entry alone no longer implies the
// dependency is current, so the launch loop's live recheck against
// the planned snapshot gates the dependent out this tick.
func TestTickDependentSuppressedWhenRunningDepRemovedDuringPrefetch(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, workloads, running := setupReconcilerTest(t)

	dep := binSpec(uuid.New())
	sub := binSpec(uuid.New())
	sub.DependsOn = []uuid.UUID{dep.ID}
	writeSpecEvent(t, workloads, dep, uuid.Nil)
	writeSpecEvent(t, workloads, sub, uuid.Nil)
	running[dep.ID] = &WorkloadEntry{
		Spec:   dep,
		Handle: &mockHandle{pid: 4242, exited: make(chan proc.ExitStatus, 1)},
	}

	mutated := dep
	mutated.Removed = true
	probe := stubFetchMutatingOnce(t, func() error {
		payload, err := json.Marshal(mutated)
		if err != nil {
			return fmt.Errorf("marshal mutated dep spec: %w", err)
		}
		return workloads.Apply(context.Background(), journal.NewEvent(uuid.Nil, journalview.EventTypeWorkloadSpec, payload))
	})

	launcher := &proc.FakeLauncher{}
	exitEvents := make(chan ExitEvent, 100)
	reconcileTick(t.Context(), logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads, running, newBlockedTracker(), exitEvents, nil, nil, nil, nil)

	didMutate, mutateErr := probe()
	if mutateErr != nil {
		t.Fatalf("view mutation during prefetch failed: %v", mutateErr)
	}
	if !didMutate {
		t.Fatal("view mutation never ran during prefetch, running-dep revalidation window not exercised")
	}
	if got := launcher.Calls(); got != 0 {
		t.Fatalf("launcher calls = %d, want 0 (dependent suppressed behind removed running dep)", got)
	}
	if entry, ok := running[sub.ID]; ok {
		t.Fatalf("dependent recorded entry %+v, want suppressed with no placeholder", entry)
	}
}
