// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/workload"
)

// expireEvictionWall backdates the global eviction wall stamp past
// its window, modeling at least one wall second passing. Simulated
// tick advancement (advanceEvictTick) does not move wall time, so
// tests that advance many ticks in milliseconds expire the stamp
// explicitly wherever production's 1s ticker would have let the next
// eviction through.
func expireEvictionWall(t *testing.T) {
	t.Helper()
	evictTracker.Lock()
	defer evictTracker.Unlock()
	evictTracker.lastEvictionWall = clock.Now().Add(-2 * evictionWallWindow)
}

// resetEvictionWall clears the global eviction wall stamp, as at
// process start. Used by the wall-rate test to isolate itself from
// evictions earlier tests recorded.
func resetEvictionWall(t *testing.T) {
	t.Helper()
	evictTracker.Lock()
	defer evictTracker.Unlock()
	evictTracker.lastEvictionWall = time.Time{}
}

// seedEvictionWave writes two assigned best-effort occupants plus two
// unassigned guaranteed arrivals on a node too full for any of them.
func seedEvictionWave(t *testing.T, view *journalview.Workloads, node peerdiscovery.Node) (victims, arrivals [2]workload.Spec) {
	t.Helper()
	victims = [2]workload.Spec{
		{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}},
		{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}},
	}
	arrivals = [2]workload.Spec{
		{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}},
		{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}},
	}
	for _, spec := range victims {
		seedSchedulerSpec(t, view, spec)
	}
	for _, spec := range arrivals {
		seedSchedulerSpec(t, view, spec)
	}
	return victims, arrivals
}

// fullNode returns one alive node with ~100MB free of 1024MB: room for
// nothing arriving at 800MB, but one 800MB victim covers any arrival.
func fullNode() peerdiscovery.Node {
	return peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
}

// One arrival wave evicts at most one victim per tick: the second arrival
// waits even though a second victim could cover it.
func TestScheduleCapsEvictionsPerTick(t *testing.T) {
	t.Parallel()

	node := fullNode()
	view := newSchedulerWorkloads(t)
	victims, arrivals := seedEvictionWave(t, view, node)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 1 {
		t.Fatalf("events = %d, want exactly 1 eviction per tick", len(rec.events))
	}
	for _, a := range arrivals {
		got, err := view.Get(t.Context(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.AssignedNodeID != uuid.Nil {
			t.Fatalf("arrival placed despite spent budget: %+v", got)
		}
	}
	evicted := 0
	for _, v := range victims {
		got, err := view.Get(t.Context(), v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil && got.AssignedNodeID == uuid.Nil {
			evicted++
		}
	}
	if evicted != 1 {
		t.Fatalf("evicted victims = %d, want 1", evicted)
	}
}

// Tick counts preserve wall times at the 1s slow tick: the cooldown is
// 15 ticks (15s, was 3 ticks at 5s), eviction pacing is one eviction per
// victim node per 5 ticks (5s, was one per tick at 5s), and the blocked
// stall threshold is a 60s wall-time window (was 60 ticks at the 1s
// tick, 12 at 5s), so wakeup-driven runs cannot shrink it.
func TestSchedulerTickCountsPreserveWallTimes(t *testing.T) {
	t.Parallel()

	if evictCooldownTicks != 15 {
		t.Fatalf("evictCooldownTicks = %d, want 15 (15s at 1s tick)", evictCooldownTicks)
	}
	if evictionPacingTicks != 5 {
		t.Fatalf("evictionPacingTicks = %d, want 5 (5s at 1s tick)", evictionPacingTicks)
	}
	if maxEvictionsPerTick != 1 {
		t.Fatalf("maxEvictionsPerTick = %d, want 1", maxEvictionsPerTick)
	}
	if blockedStallThreshold != 60*time.Second {
		t.Fatalf("blockedStallThreshold = %v, want 60s wall time", blockedStallThreshold)
	}
}

// Evictions off one node are paced at the 1s tick: the second victim on
// the same node waits out the pacing window, then evicts for the
// still-waiting arrival. Not parallel: the tick clock is package-global,
// so a parallel test advancing it would prune the pacing stamp early.
func TestScheduleEvictionPacingPerNode(t *testing.T) {
	node := fullNode()
	view := newSchedulerWorkloads(t)
	_, arrivals := seedEvictionWave(t, view, node)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})
	if len(rec.events) != 1 {
		t.Fatalf("events = %d, want 1 eviction on first tick", len(rec.events))
	}
	for range evictionPacingTicks - 1 {
		runScheduler(t, view, rec, []peerdiscovery.Node{node})
	}
	if len(rec.events) != 1 {
		t.Fatalf("events = %d, want pacing to hold the second eviction", len(rec.events))
	}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 2 {
		t.Fatalf("events = %d, want second eviction after pacing window", len(rec.events))
	}
	for _, a := range arrivals {
		got, err := view.Get(t.Context(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.AssignedNodeID != uuid.Nil {
			t.Fatalf("arrival placed too early: %+v", got)
		}
	}
}

// Early-return ticks still age the eviction pacing clock: with no
// members, scheduleWorkloads returns before placement, but each call
// is still one wall-clock tick, so a pacing stamp must clear after
// evictionPacingTicks calls. Not parallel: the tick clock is
// package-global, so a parallel test advancing it would prune the
// pacing stamp early.
func TestScheduleEarlyReturnAgesEvictionPacing(t *testing.T) {
	victimID := uuid.New()
	nodeID := uuid.New()
	recordEviction(victimID, nodeID)
	if !evictionPaced(nodeID) {
		t.Fatal("expected node to be eviction-paced right after recording an eviction")
	}

	view := newSchedulerWorkloads(t)
	rec := &recordingJournal{}
	for range evictionPacingTicks - 1 {
		runScheduler(t, view, rec, nil)
	}
	if !evictionPaced(nodeID) {
		t.Fatal("pacing cleared before the pacing window elapsed on early-return ticks")
	}
	runScheduler(t, view, rec, nil)
	if evictionPaced(nodeID) {
		t.Fatal("pacing did not clear after evictionPacingTicks early-return ticks")
	}
	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want none on early-return ticks", len(rec.events))
	}
}

// A victim on eviction cooldown is skipped even when it is the only
// cover; past the cooldown it evicts normally again. Not parallel: the
// tick clock is package-global, so a parallel test advancing it could
// expire the cooldown between the stamp and the blocked check.
func TestTryPreemptSkipsCooldownVictim(t *testing.T) {
	node := fullNode()
	view := newSchedulerWorkloads(t)
	victim := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	specs := []workload.Spec{victim, arrival}
	views := []journalview.View{view}
	logger := logs.NewTest(t)
	nodeID := uuid.New()

	recordEviction(victim.ID, victim.AssignedNodeID)
	if !onEvictCooldown(victim.ID) {
		t.Fatal("expected victim on cooldown right after eviction")
	}
	// Expire the wall stamp (recordEviction set it) so only the
	// cooldown can block the preemption below.
	expireEvictionWall(t)
	rec := &recordingJournal{}
	if tryPreempt(t.Context(), logger, rec, views, nodeID, []peerdiscovery.Node{node}, specs, map[uuid.UUID]uint64{}, 1) {
		t.Fatal("preempted a victim on cooldown")
	}
	if len(rec.events) != 0 {
		t.Fatalf("events = %d, want none while victim cools down", len(rec.events))
	}

	for range evictCooldownTicks {
		runScheduler(t, view, rec, []peerdiscovery.Node{aliveSchedulerNode(0)})
	}
	if onEvictCooldown(victim.ID) {
		t.Fatal("cooldown did not expire after cooldown ticks")
	}
	// The direct tryPreempt bypasses runScheduler's wall expiry, and
	// the simulated cooldown ticks above ran in milliseconds of wall
	// time, so expire the stamp the way the 1s ticker would have.
	expireEvictionWall(t)
	if !tryPreempt(t.Context(), logger, rec, views, nodeID, []peerdiscovery.Node{node}, specs, map[uuid.UUID]uint64{}, 1) {
		t.Fatal("expected preemption past the cooldown")
	}
}

// Wakeup-driven runs (advanceTick=false) must not reset the eviction
// budget: however many wake bursts land inside one wall second, at
// most one eviction happens globally. Victims sit on different
// nodes so per-node pacing cannot be the blocker. Not parallel: the
// wall stamp is package-global.
func TestScheduleWakeBurstsBoundedByEvictionWall(t *testing.T) {
	resetEvictionWall(t)
	t.Cleanup(func() { expireEvictionWall(t) })

	nodeA := fullNode()
	nodeB := fullNode()
	view := newSchedulerWorkloads(t)
	victimA := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: nodeA.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	victimB := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: nodeB.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	arrivalA := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	arrivalB := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	for _, spec := range []workload.Spec{victimA, victimB, arrivalA, arrivalB} {
		seedSchedulerSpec(t, view, spec)
	}

	rec := &recordingJournal{}
	leader := uuid.New()
	wakeRun := func() {
		t.Helper()
		scheduleWorkloads(t.Context(), logs.NewTest(t), rec, view, fakeMemberSource{members: []peerdiscovery.Node{nodeA, nodeB}}, leader, []journalview.View{view}, false)
	}

	wakeRun()
	if len(rec.events) != 1 {
		t.Fatalf("events after first wake run = %d, want 1 eviction", len(rec.events))
	}
	// Same wall second: the burst's second run must not evict again,
	// even though the other victim's node is not pacing-blocked.
	wakeRun()
	if len(rec.events) != 1 {
		t.Fatalf("events after second wake run in same second = %d, want wall limiter to hold at 1", len(rec.events))
	}
	// Backdating the wall stamp (a wall second passing) re-allows
	// preemption on the next wake run.
	expireEvictionWall(t)
	wakeRun()
	if len(rec.events) != 2 {
		t.Fatalf("events after wall expiry = %d, want second eviction", len(rec.events))
	}
	for _, victim := range []workload.Spec{victimA, victimB} {
		got, err := view.Get(t.Context(), victim.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.AssignedNodeID != uuid.Nil {
			t.Fatalf("victim %s not evicted after wall expiry: %+v", victim.ID, got)
		}
	}
}
