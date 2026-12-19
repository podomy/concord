// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// A drifted workload inside its cooldown waits instead of restarting:
// drift drops the restart policy but rides the same backoff as normal
// restarts, so a crash loop that also drifted cannot bypass it.
func TestDriftRestartHonorsBackoff(t *testing.T) {
	old := workload.Spec{ID: uuid.New(), Image: "app:v1"}
	updated := old
	updated.Image = "app:v2"

	entry := &WorkloadEntry{
		Spec:         old,
		ExitStatus:   &proc.ExitStatus{Code: 1},
		restartCount: 1,
		restartAfter: clock.Now().Add(time.Hour),
	}
	running := map[uuid.UUID]*WorkloadEntry{old.ID: entry}

	if handleExitedEntry(entry, updated, running, nil) {
		t.Fatal("drifted entry restarted inside its cooldown")
	}
	if _, ok := running[old.ID]; !ok {
		t.Fatal("cooling-down drifted entry dropped from running map")
	}
}

// Past the cooldown the same drifted workload restarts immediately:
// the operator ordered a new spec, so policy stays dropped.
func TestDriftRestartAfterCooldown(t *testing.T) {
	old := workload.Spec{ID: uuid.New(), Image: "app:v1"}
	updated := old
	updated.Image = "app:v2"

	entry := &WorkloadEntry{
		Spec:         old,
		ExitStatus:   &proc.ExitStatus{Code: 1},
		restartAfter: clock.Now().Add(-time.Second),
	}
	running := map[uuid.UUID]*WorkloadEntry{old.ID: entry}

	if !handleExitedEntry(entry, updated, running, nil) {
		t.Fatal("drifted entry did not restart past its cooldown")
	}
	// The exited entry stays until launchWithConfig overwrites it,
	// so the restart streak carries into the next entry.
	retained, ok := running[old.ID]
	if !ok || retained.ExitStatus == nil {
		t.Fatal("restarted drifted entry dropped before relaunch")
	}
}

// An image-label-only change still restarts: the label is opaque and
// never fetched, but the operator ordered a change, so the normal drift
// path converges conservatively.
func TestImageLabelOnlyDriftRestarts(t *testing.T) {
	old := workload.Spec{ID: uuid.New(), Image: "app:v1"}
	updated := old
	updated.Image = "app:v2"

	if !specDrifted(old, updated) {
		t.Fatal("image-label-only change must drift")
	}
	entry := &WorkloadEntry{Spec: old, ExitStatus: &proc.ExitStatus{Code: 0}}
	running := map[uuid.UUID]*WorkloadEntry{old.ID: entry}

	if !handleExitedEntry(entry, updated, running, nil) {
		t.Fatal("image-label-only drift did not restart through the normal path")
	}
}

// backOff escalates exponentially across a crash-loop streak and
// caps at 60s.
func TestBackOffExponential(t *testing.T) {
	cases := []struct {
		count int
		want  time.Duration
	}{
		{count: 0, want: 2 * time.Second},
		{count: 1, want: 2 * time.Second},
		{count: 2, want: 4 * time.Second},
		{count: 3, want: 8 * time.Second},
		{count: 4, want: 16 * time.Second},
		{count: 5, want: 32 * time.Second},
		{count: 6, want: 60 * time.Second},
		{count: 30, want: 60 * time.Second},
	}
	for _, tc := range cases {
		if got := backOff(tc.count); got != tc.want {
			t.Errorf("backOff(%d) = %v, want %v", tc.count, got, tc.want)
		}
	}
}

// A tombstone retains the deleter's AssignedNodeID copy, which may
// name another node after a reassignment. The local duplicate must
// still stop: Removed is reconciled before the assignment guard.
func TestRemovedSpecStopsLocalEntryAssignedElsewhere(t *testing.T) {
	nodeID := uuid.New()
	other := uuid.New()
	id := uuid.New()
	handle := &mockHandle{exited: make(chan proc.ExitStatus, 1)}
	entry := &WorkloadEntry{Handle: handle, Spec: workload.Spec{ID: id, AssignedNodeID: nodeID}}
	running := map[uuid.UUID]*WorkloadEntry{id: entry}
	spec := workload.Spec{ID: id, Removed: true, AssignedNodeID: other}

	reconcileWorkloadSpec(t.Context(), logs.NewTest(t), nodeID, &proc.FakeLauncher{}, &mockJournal{}, spec, running, nil, nil, nil, nil, nil, nil)

	if !entry.Stopping {
		t.Fatal("local entry not stopping after tombstone from another assignment")
	}
	found := false
	for _, sig := range handle.signals {
		if sig == syscall.SIGTERM {
			found = true
		}
	}
	if !found {
		t.Fatalf("handle signals = %v, want SIGTERM", handle.signals)
	}
}

// Identical specs never drift, so a no-op update neither bumps nor
// restarts through the drift path. RestartNever isolates the drift
// question from the empty-policy default (always).
func TestNoOpUpdateSkipsDriftRestart(t *testing.T) {
	spec := workload.Spec{ID: uuid.New(), Image: "app:v1", Restart: workload.RestartNever}
	entry := &WorkloadEntry{Spec: spec, ExitStatus: &proc.ExitStatus{Code: 0}}
	running := map[uuid.UUID]*WorkloadEntry{spec.ID: entry}

	if handleExitedEntry(entry, spec, running, nil) {
		t.Fatal("identical spec restarted through drift path")
	}
	if _, ok := running[spec.ID]; !ok {
		t.Fatal("identical-spec entry dropped from running map")
	}
}
