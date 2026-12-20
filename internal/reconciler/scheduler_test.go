// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/workload"
)

// fakeMemberSource is a test MemberSource returning fixed members or an error.
type fakeMemberSource struct {
	members []peerdiscovery.Node
	err     error
}

// Members returns the fixed members or the fixed error.
func (f fakeMemberSource) Members() ([]peerdiscovery.Node, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.members, nil
}

// recordingJournal captures appended journal events for assertions.
type recordingJournal struct {
	events []journal.Event
}

// Append records the event in memory.
func (m *recordingJournal) Append(_ context.Context, event journal.Event) error {
	m.events = append(m.events, event)
	return nil
}

// newSchedulerWorkloads opens an isolated Workloads view for scheduler tests.
func newSchedulerWorkloads(t *testing.T) *journalview.Workloads {
	t.Helper()
	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "bbolt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Errorf("close kv: %v", err)
		}
	})
	return journalview.NewWorkloads(kv)
}

// seedSchedulerSpec writes one workload.spec event into the view.
func seedSchedulerSpec(t *testing.T, view *journalview.Workloads, spec workload.Spec) {
	t.Helper()
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	err = view.Apply(t.Context(), journal.NewEvent(uuid.New(), "workload.spec", payload))
	if err != nil {
		t.Fatal(err)
	}
}

// runScheduler runs scheduleWorkloads once and returns the recorded events.
// advanceTick is true: test ticks drive the eviction pacing clock the
// way ticker runs do in RunLoop (wakeup runs pass false). Each call
// also expires the global eviction wall stamp: a ticker tick is one
// wall second after the previous one in production, and the tests
// run in milliseconds, so without expiring, the wall limiter would
// block evictions the tick clock already cleared.
func runScheduler(t *testing.T, view *journalview.Workloads, rec *recordingJournal, members []peerdiscovery.Node) {
	t.Helper()
	expireEvictionWall(t)
	scheduleWorkloads(t.Context(), logs.NewTest(t), rec, view, fakeMemberSource{members: members}, uuid.New(), []journalview.View{view}, true)
}

// aliveSchedulerNode builds one alive member with the given workload count.
func aliveSchedulerNode(workloads int) peerdiscovery.Node {
	return peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads: workloads,
		},
	}
}

func TestPickNode(t *testing.T) {
	t.Parallel()

	node1 := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads: 5,
		},
	}
	node2 := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads: 2,
		},
	}
	deadNode := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateDead,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads: 0,
		},
	}

	members := []peerdiscovery.Node{node1, deadNode, node2}
	chosen, ok := pickNode(members, workload.Spec{}, nil)
	if !ok {
		t.Fatal("expected a fit")
	}

	if chosen.ID != node2.ID {
		t.Fatalf("expected alive node2 to be picked, got %v", chosen.ID)
	}
}

func TestLeaderElectionNilService(t *testing.T) {
	t.Parallel()

	leader, err := getLeader(nil)
	if err == nil || leader != uuid.Nil {
		t.Fatalf("expected error and nil UUID for nil MemberService, got %v, %v", leader, err)
	}

	if isLeader(uuid.New(), nil) {
		t.Fatal("expected isLeader to return false for nil MemberService")
	}
}

// Only alive members can lead: suspect, dead, left, and unknown members
// never win, even with the lowest UUID. A suspect-but-actually-dead
// lowest UUID therefore hands leadership over immediately instead of
// stalling scheduling for the suspicion window.
func TestLeaderElectionSkipsNonAlive(t *testing.T) {
	t.Parallel()

	// Deliberately out of order with the lowest UUID suspect, so a
	// state-blind minimum would elect the wrong node.
	aliveLow := peerdiscovery.Node{ID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), State: peerdiscovery.NodeStateAlive}
	aliveHigh := peerdiscovery.Node{ID: uuid.MustParse("99999999-9999-9999-9999-999999999999"), State: peerdiscovery.NodeStateAlive}
	suspect := peerdiscovery.Node{ID: uuid.MustParse("00000000-0000-0000-0000-000000000000"), State: peerdiscovery.NodeStateSuspect}
	dead := peerdiscovery.Node{ID: uuid.MustParse("00000000-0000-0000-0000-000000000001"), State: peerdiscovery.NodeStateDead}
	left := peerdiscovery.Node{ID: uuid.MustParse("00000000-0000-0000-0000-000000000002"), State: peerdiscovery.NodeStateLeft}
	unknown := peerdiscovery.Node{ID: uuid.MustParse("00000000-0000-0000-0000-000000000003"), State: peerdiscovery.NodeStateUnknown}

	src := fakeMemberSource{members: []peerdiscovery.Node{aliveHigh, suspect, dead, left, unknown, aliveLow}}
	leader, err := getLeader(src)
	if err != nil {
		t.Fatalf("getLeader: %v", err)
	}
	if leader != aliveLow.ID {
		t.Fatalf("leader = %v, want lowest alive %v", leader, aliveLow.ID)
	}
	if !isLeader(aliveLow.ID, src) {
		t.Fatal("expected lowest alive node to be leader")
	}
	if isLeader(suspect.ID, src) {
		t.Fatal("expected suspect node not to be leader")
	}
}

// With no alive members, election fails instead of electing from an
// all-unconfirmed view: isLeader reports false and the tick skips
// scheduling.
func TestLeaderElectionNoAliveMembers(t *testing.T) {
	t.Parallel()

	suspect := peerdiscovery.Node{ID: uuid.New(), State: peerdiscovery.NodeStateSuspect}
	dead := peerdiscovery.Node{ID: uuid.New(), State: peerdiscovery.NodeStateDead}
	src := fakeMemberSource{members: []peerdiscovery.Node{suspect, dead}}

	leader, err := getLeader(src)
	if err == nil || leader != uuid.Nil {
		t.Fatalf("expected error and nil UUID with no alive members, got %v, %v", leader, err)
	}
	if isLeader(suspect.ID, src) {
		t.Fatal("expected isLeader to return false with no alive members")
	}
}

// Lower pressure beats fewer workloads: pressure places, counts tie-break.
func TestPickNodePrefersLowerPressure(t *testing.T) {
	t.Parallel()

	loaded := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads:  0,
			CPUPercent: 80,
		},
	}
	idle := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads:  5,
			CPUPercent: 10,
		},
	}

	if chosen, ok := pickNode([]peerdiscovery.Node{loaded, idle}, workload.Spec{}, nil); !ok || chosen.ID != idle.ID {
		t.Fatalf("expected idle node, got %v", chosen.ID)
	}
}

// Equal pressure falls back to fewest workloads; the bottleneck resource
// decides, so high disk alone loses to uniformly low pressure.
func TestPickNodePressureTieAndBottleneck(t *testing.T) {
	t.Parallel()

	busy := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads:  0,
			CPUPercent: 10,
		},
	}
	idler := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			Workloads:  3,
			CPUPercent: 10,
		},
	}
	if chosen, ok := pickNode([]peerdiscovery.Node{busy, idler}, workload.Spec{}, nil); !ok || chosen.ID != busy.ID {
		t.Fatalf("expected fewer workloads on tie, got %v", chosen.ID)
	}

	diskFull := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			DiskPercent: 90,
		},
	}
	even := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			CPUPercent: 20,
			MemPercent: 20,
		},
	}
	if chosen, ok := pickNode([]peerdiscovery.Node{diskFull, even}, workload.Spec{}, nil); !ok || chosen.ID != even.ID {
		t.Fatalf("expected bottleneck to lose, got %v", chosen.ID)
	}
}

// A request bigger than every node's free memory fits nowhere: the spec
// waits for the next tick instead of landing where it cannot run.
func TestPickNodeSkipsUnfit(t *testing.T) {
	t.Parallel()

	small := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 50,
		},
	}

	hungry := workload.Spec{Resources: workload.Resources{MemoryMB: 8192}}
	if _, ok := pickNode([]peerdiscovery.Node{small}, hungry, nil); ok {
		t.Fatal("expected no fit for 8GB on 512MB free")
	}

	exact := workload.Spec{Resources: workload.Resources{MemoryMB: 512}}
	if chosen, ok := pickNode([]peerdiscovery.Node{small}, exact, nil); !ok || chosen.ID != small.ID {
		t.Fatal("expected exact fit to place")
	}
}

// Unlimited requests and unknown capacities never block: missing data
// must not strand workloads.
func TestPickNodeFitNeverBlocksUnknown(t *testing.T) {
	t.Parallel()

	unknown := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
	}

	hungry := workload.Spec{Resources: workload.Resources{MemoryMB: 1 << 20}}
	if _, ok := pickNode([]peerdiscovery.Node{unknown}, hungry, nil); !ok {
		t.Fatal("expected unknown capacity to fit")
	}
	if _, ok := pickNode([]peerdiscovery.Node{unknown}, workload.Spec{}, nil); !ok {
		t.Fatal("expected unlimited request to fit")
	}
}

func TestScheduleAssignsUnassigned(t *testing.T) {
	t.Parallel()

	nodeA := aliveSchedulerNode(0)
	nodeB := aliveSchedulerNode(5)
	view := newSchedulerWorkloads(t)
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest"}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{nodeA, nodeB})

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 assignment event, got %d", len(rec.events))
	}
	got, err := view.Get(t.Context(), spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected spec, got nil")
	}
	if got.AssignedNodeID != nodeA.ID {
		t.Fatalf("expected assignment to least-loaded node %v, got %v", nodeA.ID, got.AssignedNodeID)
	}
}

// An unassignable memory request records nothing: the spec waits
// unassigned instead of landing where it cannot run.
func TestScheduleSkipsUnfitUnassigned(t *testing.T) {
	t.Parallel()

	small := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 50,
		},
	}
	view := newSchedulerWorkloads(t)
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest", Resources: workload.Resources{MemoryMB: 8192}}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{small})

	if len(rec.events) != 0 {
		t.Fatalf("expected no assignment event, got %d", len(rec.events))
	}
}

func TestScheduleReassignsOrphan(t *testing.T) {
	t.Parallel()

	nodeA := aliveSchedulerNode(1)
	nodeB := aliveSchedulerNode(1)
	view := newSchedulerWorkloads(t)
	deadOwner := uuid.New()
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest", AssignedNodeID: deadOwner}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{nodeA, nodeB})

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 reassignment event, got %d", len(rec.events))
	}
	got, err := view.Get(t.Context(), spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected spec, got nil")
	}
	if got.AssignedNodeID == deadOwner {
		t.Fatal("expected orphan to leave dead owner")
	}
	if got.AssignedNodeID != nodeA.ID && got.AssignedNodeID != nodeB.ID {
		t.Fatalf("expected assignment to an alive node, got %v", got.AssignedNodeID)
	}
	if got.AssignmentEpoch != spec.AssignmentEpoch+1 {
		t.Fatalf("expected epoch %d, got %d", spec.AssignmentEpoch+1, got.AssignmentEpoch)
	}
}

func TestScheduleSkipsTombstone(t *testing.T) {
	t.Parallel()

	nodeA := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest", AssignedNodeID: uuid.New(), Removed: true}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{nodeA})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events for tombstone, got %d", len(rec.events))
	}
}

func TestScheduleSkipsAliveOwner(t *testing.T) {
	t.Parallel()

	nodeA := aliveSchedulerNode(0)
	nodeB := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest", AssignedNodeID: nodeA.ID}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{nodeA, nodeB})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events for alive owner, got %d", len(rec.events))
	}
	got, err := view.Get(t.Context(), spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != nodeA.ID {
		t.Fatalf("expected assignment to stay %v, got %+v", nodeA.ID, got)
	}
}

func TestScheduleSkipsWhenNoAlive(t *testing.T) {
	t.Parallel()

	dead := peerdiscovery.Node{ID: uuid.New(), State: peerdiscovery.NodeStateDead}
	view := newSchedulerWorkloads(t)
	spec := workload.Spec{ID: uuid.New(), Image: "nginx:latest"}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{dead})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events without alive nodes, got %d", len(rec.events))
	}
}

// Orphans go first, unassigned follow highest class first; view order
// decides within a class.
func TestPendingIndexesOrder(t *testing.T) {
	t.Parallel()

	owner := uuid.New()
	specs := []workload.Spec{
		{ID: uuid.New()},
		{ID: uuid.New(), AssignedNodeID: owner},
		{ID: uuid.New(), Removed: true},
		{ID: uuid.New(), AssignedNodeID: uuid.New()},
		{ID: uuid.New(), QoS: workload.QoSGuaranteed},
		{ID: uuid.New(), QoS: workload.QoSBurstable},
	}
	alive := map[uuid.UUID]struct{}{owner: {}}

	got := pendingIndexes(specs, alive)
	want := []int{3, 4, 5, 0}
	if len(got) != len(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

// A guaranteed arrival that fits nowhere displaces one best-effort
// victim: the victim unassigns with an epoch bump, the arrival waits.
func TestSchedulePreemptsLowerClass(t *testing.T) {
	t.Parallel()

	view, rec, victim, arrival := runPreemptScenario(t, workload.QoSBestEffort, workload.QoSGuaranteed)

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 preempt event, got %d", len(rec.events))
	}
	checkPreemptOutcome(t, view, victim, arrival)
}

// runPreemptScenario seeds one assigned occupant and one unassigned arrival
// on a node too full for both, then runs one scheduler tick.
func runPreemptScenario(t *testing.T, occupantQoS, arrivalQoS workload.QoS) (*journalview.Workloads, *recordingJournal, workload.Spec, workload.Spec) {
	t.Helper()

	node := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
	view := newSchedulerWorkloads(t)
	victim := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: occupantQoS, Resources: workload.Resources{MemoryMB: 800}}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: arrivalQoS, Resources: workload.Resources{MemoryMB: 800}}
	seedSchedulerSpec(t, view, victim)
	seedSchedulerSpec(t, view, arrival)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})
	return view, rec, victim, arrival
}

// checkPreemptOutcome asserts the victim unassigned with an epoch bump and
// the arrival still waiting for the next tick.
func checkPreemptOutcome(t *testing.T, view *journalview.Workloads, victim, arrival workload.Spec) {
	t.Helper()

	gotVictim, err := view.Get(t.Context(), victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotVictim == nil || gotVictim.AssignedNodeID != uuid.Nil || gotVictim.AssignmentEpoch != 1 {
		t.Fatalf("victim = %+v", gotVictim)
	}
	gotArrival, err := view.Get(t.Context(), arrival.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotArrival == nil || gotArrival.AssignedNodeID != uuid.Nil {
		t.Fatalf("arrival placed too early: %+v", gotArrival)
	}
}

// Equal classes never displace: first-come-first-served, no eviction
// loops by construction.
func TestScheduleNeverPreemptsEqualClass(t *testing.T) {
	t.Parallel()

	node := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
	view := newSchedulerWorkloads(t)
	occupant := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSBestEffort, Resources: workload.Resources{MemoryMB: 800}}
	seedSchedulerSpec(t, view, occupant)
	seedSchedulerSpec(t, view, arrival)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events, got %d", len(rec.events))
	}
}

// Two fitting requests on room for one: the first places, the second
// waits. Reservations make admission exact within a tick.
func TestScheduleReservesWithinTick(t *testing.T) {
	t.Parallel()

	node := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 40,
		},
	}
	view := newSchedulerWorkloads(t)
	first := workload.Spec{ID: uuid.New(), Image: "x", Resources: workload.Resources{MemoryMB: 500}}
	second := workload.Spec{ID: uuid.New(), Image: "x", Resources: workload.Resources{MemoryMB: 500}}
	seedSchedulerSpec(t, view, first)
	seedSchedulerSpec(t, view, second)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 assignment event, got %d", len(rec.events))
	}
}

// An orphan whose only fitting node is non-alive stays put: orphans
// reassign solely to alive nodes, and a dead pick records nothing instead
// of stranding the workload where it cannot run.
func TestScheduleOrphanIgnoresNonAlivePick(t *testing.T) {
	t.Parallel()

	full := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 100,
		},
	}
	dead := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateDead,
	}
	view := newSchedulerWorkloads(t)
	deadOwner := uuid.New()
	spec := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: deadOwner, Resources: workload.Resources{MemoryMB: 512}}
	seedSchedulerSpec(t, view, spec)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{full, dead})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events for non-alive pick, got %d", len(rec.events))
	}
	got, err := view.Get(t.Context(), spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != deadOwner {
		t.Fatalf("orphan moved to non-alive node: %+v", got)
	}
}

// Equal top classes never displace: a guaranteed arrival with nowhere to
// fit waits for the next tick instead of evicting guaranteed, so eviction
// stays strictly downward and cannot loop.
func TestScheduleGuaranteedVsGuaranteedWaits(t *testing.T) {
	t.Parallel()

	node := peerdiscovery.Node{
		ID:    uuid.New(),
		State: peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			MemoryMB:   1024,
			MemPercent: 90,
		},
	}
	view := newSchedulerWorkloads(t)
	occupant := workload.Spec{ID: uuid.New(), Image: "x", AssignedNodeID: node.ID, QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	arrival := workload.Spec{ID: uuid.New(), Image: "x", QoS: workload.QoSGuaranteed, Resources: workload.Resources{MemoryMB: 800}}
	seedSchedulerSpec(t, view, occupant)
	seedSchedulerSpec(t, view, arrival)

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{node})

	if len(rec.events) != 0 {
		t.Fatalf("expected no events, got %d", len(rec.events))
	}
	got, err := view.Get(t.Context(), occupant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignedNodeID != node.ID || got.AssignmentEpoch != 0 {
		t.Fatalf("occupant moved: %+v", got)
	}
}

// A burstable arrival fitting nowhere displaces one best-effort victim:
// the victim unassigns with an epoch bump, the arrival waits for the next
// tick, when the freed request counts.
func TestScheduleBurstableDisplacesBestEffort(t *testing.T) {
	t.Parallel()

	view, rec, victim, arrival := runPreemptScenario(t, workload.QoSBestEffort, workload.QoSBurstable)

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 preempt event, got %d", len(rec.events))
	}
	checkPreemptOutcome(t, view, victim, arrival)
}

// A zero-memory batch spreads across equal nodes within one tick:
// each assignment reserves one unit against its node, so the next
// pick sees the earlier placements instead of re-picking the same
// static tie-break winner for the whole batch.
func TestScheduleZeroMemoryBatchSpreads(t *testing.T) {
	t.Parallel()

	nodeA := aliveSchedulerNode(0)
	nodeB := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	const batch = 4
	specs := make([]workload.Spec, 0, batch)
	for range batch {
		spec := workload.Spec{ID: uuid.New(), Image: "x"}
		seedSchedulerSpec(t, view, spec)
		specs = append(specs, spec)
	}

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{nodeA, nodeB})

	if len(rec.events) != batch {
		t.Fatalf("expected %d assignment events, got %d", batch, len(rec.events))
	}
	perNode := map[uuid.UUID]int{}
	for _, spec := range specs {
		got, err := view.Get(t.Context(), spec.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			t.Fatalf("spec %s missing after scheduling", spec.ID)
		}
		perNode[got.AssignedNodeID]++
	}
	if len(perNode) != 2 {
		t.Fatalf("zero-memory batch landed on %d nodes (%v), want spread over both", len(perNode), perNode)
	}
	for _, node := range []peerdiscovery.Node{nodeA, nodeB} {
		if perNode[node.ID] != batch/2 {
			t.Fatalf("node %s got %d of %d, want an even spread (%v)", node.ID, perNode[node.ID], batch, perNode)
		}
	}
}

// A zero-memory batch still round-robins when gossip counts are
// unequal: the assignments-this-tick count is consulted before the
// gossiped workload count, so the node gossiping 5 workloads does not
// lose the whole batch to the node gossiping 0. (The first pick goes
// to the 0-gossip node on the count tie; after that the counts
// alternate the batch evenly.)
func TestScheduleZeroMemoryBatchSpreadsUnequalGossip(t *testing.T) {
	t.Parallel()

	busy := aliveSchedulerNode(5)
	idle := aliveSchedulerNode(0)
	view := newSchedulerWorkloads(t)
	const batch = 4
	specs := make([]workload.Spec, 0, batch)
	for range batch {
		spec := workload.Spec{ID: uuid.New(), Image: "x"}
		seedSchedulerSpec(t, view, spec)
		specs = append(specs, spec)
	}

	rec := &recordingJournal{}
	runScheduler(t, view, rec, []peerdiscovery.Node{busy, idle})

	if len(rec.events) != batch {
		t.Fatalf("expected %d assignment events, got %d", batch, len(rec.events))
	}
	perNode := map[uuid.UUID]int{}
	for _, spec := range specs {
		got, err := view.Get(t.Context(), spec.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			t.Fatalf("spec %s missing after scheduling", spec.ID)
		}
		perNode[got.AssignedNodeID]++
	}
	for _, node := range []peerdiscovery.Node{busy, idle} {
		if perNode[node.ID] != batch/2 {
			t.Fatalf("node gossiping %d workloads got %d of %d, want an even round-robin spread (%v)",
				node.Metadata.Workloads, perNode[node.ID], batch, perNode)
		}
	}
}
