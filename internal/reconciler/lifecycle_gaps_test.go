// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// SIGKILL timer cancels when the target exits before the timeout: only
// SIGTERM fires, no dead-handle signal, no PID-reuse risk.
func TestStopWorkloadProcessCancelsSigkillOnEarlyExit(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{ID: uuid.New(), StopTimeoutSeconds: 1}
	exited := make(chan proc.ExitStatus, 1)
	handle := &mockHandle{exited: exited}
	entry := &WorkloadEntry{Spec: spec, Handle: handle}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}

	stopWorkloadProcess(logs.NewTest(t), spec, running)

	// Simulate the exit path closing done before the 1s timeout.
	handleExitEvent(context.Background(), logs.NewTest(t), &mockJournal{}, uuid.New(), spec.ID, proc.ExitStatus{Code: 0}, running, nil, nil)

	time.Sleep(1500 * time.Millisecond)

	if len(handle.signals) != 1 || handle.signals[0] != syscall.SIGTERM {
		t.Fatalf("signals = %v, want only one SIGTERM (no SIGKILL after early exit)", handle.signals)
	}
	if entry.ExitStatus == nil {
		t.Fatal("expected exit recorded")
	}
}

// Same-image port, file, and resource edits restart through the drift
// path; identical specs do not.
func TestSpecDriftedCoversFullSpec(t *testing.T) {
	t.Parallel()

	base := workload.Spec{ID: uuid.New(), Image: "app:v1", HostPort: 80, ContainerPort: 80}
	if specDrifted(base, base) {
		t.Fatal("identical specs must not drift")
	}

	file := workload.FileRef{Path: "/a", Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Mode: 0o600}
	cases := []struct {
		name   string
		mutate func(*workload.Spec)
	}{
		{"image", func(s *workload.Spec) { s.Image = "app:v2" }},
		{"host port", func(s *workload.Spec) { s.HostPort = 8080 }},
		{"container port", func(s *workload.Spec) { s.ContainerPort = 8080 }},
		{"resources", func(s *workload.Spec) { s.Resources.MemoryMB = 512 }},
		{"files", func(s *workload.Spec) { s.Files = []workload.FileRef{file} }},
		{"command", func(s *workload.Spec) { s.Command = []string{"run", "--fast"} }},
		{"env", func(s *workload.Spec) { s.Env = map[string]string{"MODE": "fast"} }},
		{"health action", func(s *workload.Spec) { s.HealthAction = workload.HealthActionSignal }},
		{"health probe", func(s *workload.Spec) { s.HealthProbe = workload.HealthProbeTCP }},
		{"stop timeout", func(s *workload.Spec) { s.StopTimeoutSeconds = 30 }},
		{"qos", func(s *workload.Spec) { s.QoS = workload.QoSGuaranteed }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			changed := base
			tc.mutate(&changed)
			if !specDrifted(base, changed) {
				t.Fatalf("%s change must drift", tc.name)
			}
		})
	}
}

// Shutdown drain processes queued exits within the documented bound so
// in-flight exits record stopped status deterministically.
func TestDrainExitEventsProcessesQueue(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{ID: uuid.New()}
	entry := &WorkloadEntry{Spec: spec}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	exitEvents := make(chan ExitEvent, 10)
	exitEvents <- ExitEvent{WorkloadID: spec.ID, ExitStatus: proc.ExitStatus{Code: 0}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	drainExitEvents(ctx, logs.NewTest(t), &mockJournal{}, uuid.New(), exitEvents, running, nil, nil)
	elapsed := time.Since(start)

	if entry.ExitStatus == nil {
		t.Fatal("drain did not record stopped status")
	}
	if elapsed > shutdownDrainBound+time.Second {
		t.Fatalf("drain took %v, want within %v bound", elapsed, shutdownDrainBound)
	}
}

// A blocked monitor forward must not SIGKILL: the monitor (sole
// Exited receiver) sets procExited before its send blocks on the
// unbuffered queue, so the timer stands down at fire time instead of
// signalling a possibly recycled PID. The forwarded status still
// arrives intact once the queue drains.
func TestStopWorkloadProcessSkipsSigkillOnLostExit(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{ID: uuid.New(), StopTimeoutSeconds: 1}
	exited := make(chan proc.ExitStatus, 1)
	exited <- proc.ExitStatus{Code: 0}
	handle := &mockHandle{exited: exited}
	entry := &WorkloadEntry{Spec: spec, Handle: handle, done: make(chan struct{})}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}
	exitEvents := make(chan ExitEvent)

	go monitorProcessExit(context.Background(), entry, exitEvents)
	stopWorkloadProcess(logs.NewTest(t), spec, running)

	time.Sleep(1500 * time.Millisecond)

	for _, sig := range handle.signals {
		if sig == syscall.SIGKILL {
			t.Fatalf("signals = %v, want no SIGKILL when the exit was already observed", handle.signals)
		}
	}

	select {
	case ev := <-exitEvents:
		if ev.ExitStatus.Code != 0 {
			t.Fatalf("forwarded code = %d, want 0", ev.ExitStatus.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("monitor forward never delivered")
	}
}

// Shutdown SIGTERMs every live entry and leaves exited ones alone, so
// no child survives the daemon by ignoring the cancel.
func TestStopAllProcessesSignalsLiveOnly(t *testing.T) {
	t.Parallel()

	liveSpec := workload.Spec{ID: uuid.New()}
	liveHandle := &mockHandle{exited: make(chan proc.ExitStatus, 1)}
	doneSpec := workload.Spec{ID: uuid.New()}
	doneHandle := &mockHandle{exited: make(chan proc.ExitStatus, 1)}
	running := map[uuid.UUID]*WorkloadEntry{
		liveSpec.ID: {Spec: liveSpec, Handle: liveHandle},
		doneSpec.ID: {
			Spec:       doneSpec,
			Handle:     doneHandle,
			ExitStatus: &proc.ExitStatus{Code: 0},
		},
	}

	stopAllProcesses(logs.NewTest(t), running)

	if len(liveHandle.signals) != 1 || liveHandle.signals[0] != syscall.SIGTERM {
		t.Fatalf("live signals = %v, want one SIGTERM", liveHandle.signals)
	}
	if len(doneHandle.signals) != 0 {
		t.Fatalf("exited signals = %v, want none", doneHandle.signals)
	}
}
