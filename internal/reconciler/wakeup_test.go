// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/proc"
)

// liveLauncher starts handles whose Exited channel never fires, so a
// started workload stays running for the test (unlike FakeLauncher,
// whose handles exit immediately and would churn restarts). It records
// the wall time of the first Start call only, so the wakeup test can
// prove the start came from the wake path rather than the slow ticker.
type liveLauncher struct {
	mu           sync.Mutex
	calls        int
	firstStartAt time.Time
}

// Start records the call and returns a handle that never exits.
func (l *liveLauncher) Start(context.Context, proc.StartConfig) (proc.Handle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if l.firstStartAt.IsZero() {
		l.firstStartAt = time.Now()
	}
	return &mockHandle{exited: make(chan proc.ExitStatus)}, nil
}

// Calls reports how many starts were requested.
func (l *liveLauncher) Calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

// FirstStartAt reports when the first Start call happened, or the zero
// time if Start was never called.
func (l *liveLauncher) FirstStartAt() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.firstStartAt
}

// recordSpecUntilStarted re-records the same spec event every 25ms
// until the launcher starts or 800ms passes from loopStart, then polls
// briefly for a wake already in flight from the last record. It returns
// the time of the last record attempt. Re-recording is safe because
// RecordEventSilent is idempotent by event ID and the apply observer
// fires per successful call: records made before the RunLoop installs
// its observer are lost harmlessly, and the first record after it lands
// wakes the loop. Observer installation itself cannot be polled from
// this package because journalview's loadApplyObserver is unexported.
// The final poll stops at loopStart+slowTickInterval, the earliest the
// slow ticker created inside RunLoop can fire, and records nothing.
func recordSpecUntilStarted(
	t *testing.T,
	launcher *liveLauncher,
	workloads *journalview.Workloads,
	event journal.Event,
	loopStart time.Time,
) time.Time {
	t.Helper()
	var lastRecordAt time.Time
	for launcher.Calls() == 0 && time.Since(loopStart) < 800*time.Millisecond {
		lastRecordAt = time.Now()
		err := journalview.RecordEventSilent(context.Background(), &mockJournal{},
			[]journalview.View{workloads}, event)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	for launcher.Calls() == 0 && time.Now().Before(loopStart.Add(slowTickInterval)) {
		time.Sleep(10 * time.Millisecond)
	}
	return lastRecordAt
}

// A journalview apply (the peersync pull path: RecordEventSilent into
// the workloads view) wakes the RunLoop so the new spec starts without
// waiting for a slow tick. The loop runs with a nil peerService (a
// typed nil *MemberService): the wakeup path must skip scheduling
// instead of panicking inside leader election. The wake path is proven
// by the primary bound: loopStart is captured immediately before the
// RunLoop goroutine launches, the slow ticker is created inside RunLoop
// at or after loopStart and first fires at or after
// loopStart+slowTickInterval, so a first Start before that bound can
// only come from a wakeup. If goroutine scheduling delays RunLoop
// itself, the ticker fire is even later, so the bound stays sound. A
// secondary bound checks the start followed the last record closely.
// Not parallel: RunLoop installs the package-global apply observer, and
// stubStageFetch swaps a package global.
func TestRunLoopWakesOnApplyBeforeSlowTick(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubStageFetch(t)
	_, workloads, _ := setupReconcilerTest(t)
	launcher := &liveLauncher{}

	spec := binSpec(uuid.New())
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	event := journal.NewEvent(uuid.Nil, journalview.EventTypeWorkloadSpec, payload)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	loopStart := time.Now()
	go func() {
		defer close(done)
		RunLoop(ctx, logs.NewTest(t), uuid.Nil, launcher, &mockJournal{}, workloads,
			[]journalview.View{workloads}, nil, nil)
	}()

	lastRecordAt := recordSpecUntilStarted(t, launcher, workloads, event, loopStart)

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunLoop did not return after cancel")
	}
	if launcher.Calls() == 0 {
		t.Fatal("workload did not start on apply wakeup")
	}
	firstStartAt := launcher.FirstStartAt()
	if !firstStartAt.Before(loopStart.Add(slowTickInterval)) {
		t.Fatalf("first start at %v is not before the first possible slow tick at %v (loopStart %v + %v): cannot distinguish wake path from ticker path",
			firstStartAt, loopStart.Add(slowTickInterval), loopStart, slowTickInterval)
	}
	if latency := firstStartAt.Sub(lastRecordAt); latency >= 500*time.Millisecond {
		t.Fatalf("first start %v after last record (start %v, last record %v), want < 500ms",
			latency, firstStartAt, lastRecordAt)
	}
}
