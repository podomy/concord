// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/workload"
)

// Wakeup-driven scheduleWorkloads calls land before gossip workload
// counts catch up. With stale gossip (both members report zero
// running workloads on every call), sequential calls must still
// spread placements across members through the persisted
// assignment ledger instead of piling every call onto the same
// tiebreak winner.
func TestScheduleWorkloadsSpreadsAcrossCallsWithStaleGossip(t *testing.T) {
	t.Parallel()

	view := newSchedulerWorkloads(t)
	rec := &recordingJournal{}
	logger := logs.NewTest(t)
	leaderID := uuid.New()

	nodeA := peerdiscovery.Node{ID: uuid.New(), State: peerdiscovery.NodeStateAlive}
	nodeB := peerdiscovery.Node{ID: uuid.New(), State: peerdiscovery.NodeStateAlive}
	low, high := nodeA, nodeB
	if high.ID.String() < low.ID.String() {
		low, high = high, low
	}
	members := []peerdiscovery.Node{high, low}

	var assigned []uuid.UUID
	for range 4 {
		spec := workload.Spec{ID: uuid.New(), Image: "x"}
		seedSchedulerSpec(t, view, spec)
		scheduleWorkloads(t.Context(), logger, rec, view, fakeMemberSource{members: members}, leaderID, []journalview.View{view}, false)
		got, err := view.Get(t.Context(), spec.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.AssignedNodeID == uuid.Nil {
			t.Fatalf("spec %s unassigned after call", spec.ID)
		}
		assigned = append(assigned, got.AssignedNodeID)
	}

	want := []uuid.UUID{low.ID, high.ID, low.ID, high.ID}
	for i, nodeID := range assigned {
		if nodeID != want[i] {
			t.Fatalf("placement %d landed on %s, want %s (all: %v)", i, nodeID, want[i], assigned)
		}
	}
}
