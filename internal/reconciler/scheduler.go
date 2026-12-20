// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/clock"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/workload"
)

// MemberSource lists current membership (memberlist).
// *peerdiscovery.MemberService implements it.
//
// Assumed contract, relied on by leader election and orphan detection:
// the library excludes dead and left nodes before they arrive here, so
// only alive and suspect entries are ever seen; suspect entries are
// transient and resolve to alive or dead within the suspicion timeout.
// Election filters further to alive only. If a memberlist upgrade ever
// started returning dead nodes, a dead lowest UUID would win every
// election and stall all scheduling with no log, so that upgrade path
// must re-check this filter.
type MemberSource interface {
	Members() ([]peerdiscovery.Node, error)
}

// ErrNoMembers indicates that the cluster members list is empty.
var ErrNoMembers = errors.New("not enough members in the members list")

// getLeader determines the cluster leader by finding the alive member
// with the lowest lexicographical UUID string. Only alive members are
// eligible: suspect, dead, left, and unknown members never lead, matching
// orphan detection and placement, which likewise consult only alive
// members. A suspect-but-actually-dead lowest UUID therefore hands
// leadership over immediately instead of stalling scheduling for the
// suspicion window. No alive member is ErrNoMembers, and isLeader then
// reports false so the tick skips scheduling rather than electing from
// an all-unconfirmed view.
func getLeader(peerService MemberSource) (uuid.UUID, error) {
	if peerService == nil {
		return uuid.Nil, ErrNoMembers //nolint:wrapcheck // sentinel error
	}
	members, err := peerService.Members()
	if err != nil {
		return uuid.Nil, fmt.Errorf("member service: %w", err)
	}

	var minID string
	found := false
	for _, member := range members {
		if member.State != peerdiscovery.NodeStateAlive {
			continue
		}
		if !found || member.ID.String() < minID {
			minID = member.ID.String()
			found = true
		}
	}
	if !found {
		return uuid.Nil, ErrNoMembers //nolint:wrapcheck // sentinel error
	}

	leader, err := uuid.Parse(minID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("parse leader uuid: %w", err)
	}

	return leader, nil
}

// isLeader checks whether the given nodeID is currently the leader of the cluster.
func isLeader(myID uuid.UUID, peerService MemberSource) bool {
	leader, err := getLeader(peerService)
	if err != nil {
		return false
	}

	return leader == myID
}

// scheduleWorkloads assigns unassigned workload specs (AssignedNodeID == uuid.Nil)
// and reassigns orphaned specs whose owner is no longer alive to an alive node.
// At most maxEvictionsPerTick preemptions happen per call, and at most one
// preemption per victim node per evictionPacingTicks ticks; the rest wait
// for later ticks so one arrival wave cannot evict the whole node.
// advanceTick reports whether this call advances the eviction pacing
// clock: true only for slow-ticker runs. Wakeup-driven runs pass false
// so event bursts cannot compress the pacing and cooldown wall windows
// (their stamps prune only when ticker ticks advance the clock). The
// per-call eviction budget still applies per wakeup run; wakeups are
// coalesced by the buffered-1 wake channel in RunLoop, and the pacing
// stamp on a victim node still bars a second eviction off that node
// until ticker ticks prune it.
func scheduleWorkloads(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	workloads *journalview.Workloads,
	peerService MemberSource,
	nodeID uuid.UUID,
	views []journalview.View,
	advanceTick bool,
) {
	// Advance at entry, before any early return, so every ticker
	// observation ages eviction cooldown/pacing stamps in wall-clock
	// ticks even while members are unavailable or no node is alive.
	// Wakeup runs skip the advance: their pacing and cooldown stamps
	// age only on ticker ticks.
	if advanceTick {
		advanceEvictTick()
	}
	if peerService == nil {
		return
	}
	members, err := peerService.Members()
	if err != nil {
		logger.Error("peerservice members", logs.Error(err))
		return
	}
	if len(members) == 0 {
		return
	}

	specs, err := workloads.List(ctx)
	if err != nil {
		logger.Error("workloads list", logs.Error(err))
		return
	}

	alive := aliveNodeIDs(members)
	if len(alive) == 0 {
		return
	}

	// Orphans were running somewhere and lost their owner; they go
	// first. The unassigned follow highest class first so important
	// arrivals claim room before the best-effort crowd. Both orders are
	// stable: view order decides within a class.
	pending := pendingIndexes(specs, alive)
	// reserved and evictions are per scheduleWorkloads call. counts
	// seeds from the persisted assignment ledger (see
	// seedAssignmentCounts): wakeup-driven calls in a burst land
	// before gossip workload counts catch up, and a zero seed per
	// call piled each wakeup's placements onto the same gossip
	// winner. The ledger credits earlier calls' placements until
	// gossip reflects them or the ledger decays. The one budget
	// wake bursts cannot reset is the global eviction wall rate
	// (see evictionWallLimited): wakeup runs still evict at most
	// once per wall second across the whole scheduler, however many
	// bursts arrive inside it.
	reserved := make(map[uuid.UUID]uint64)
	counts, seededExtra := seedAssignmentCounts(members)
	evictions := 0
	for _, i := range pending {
		schedulePending(ctx, logger, j, views, nodeID, members, specs, reserved, counts, i, &evictions)
	}
	persistAssignmentCounts(members, counts, seededExtra)
}

// assignmentLedgerWindow bounds how long placements credited by the
// assignment ledger outlive the gossip counts they were seeded
// from. After the window the ledger resets to fresh gossip counts:
// gossip that never reflects a placement (workload finished before
// the next beat) must not bias placement forever. A variable so
// tests can shrink it instead of sleeping through the production
// value.
var assignmentLedgerWindow = 5 * time.Second

// assignmentLedger remembers placements made by recent
// scheduleWorkloads calls that gossip has not caught up with yet,
// per node. extra credits a node with placements beyond its seeded
// gossip count; seeded is the gossip count those credits were
// seeded from, so a later call can tell gossip catching up (gossip
// at or past seeded plus extra) from gossip still stale. stamp is
// the last call that changed the node's credit: calls placing
// nothing on a node do not extend its window. Credits expire and
// reset per node, never globally, so a call seeing fresh nodes
// cannot wipe another call's credits for nodes it does not see.
// All access holds the mutex; scheduleWorkloads runs
// single-threaded in production, and the mutex keeps parallel unit
// tests with distinct node IDs from racing the maps.
var assignmentLedger = struct {
	sync.Mutex
	extra  map[uuid.UUID]int
	seeded map[uuid.UUID]int
	stamp  map[uuid.UUID]time.Time
}{
	extra:  make(map[uuid.UUID]int),
	seeded: make(map[uuid.UUID]int),
	stamp:  make(map[uuid.UUID]time.Time),
}

// seedAssignmentCounts builds the counts ledger for one
// scheduleWorkloads call: per member, the credit from earlier calls
// whose placements gossip has not caught up with, within
// assignmentLedgerWindow of the last placement on that node.
// Gossip counts themselves stay out of counts (prefersNode consults
// them after counts, as before); the ledger only carries the
// stale-gossip gap across calls. It also returns the seeded credits
// so persistAssignmentCounts can tell this call's placements from
// earlier ones.
func seedAssignmentCounts(members []peerdiscovery.Node) (map[uuid.UUID]int, map[uuid.UUID]int) {
	assignmentLedger.Lock()
	defer assignmentLedger.Unlock()
	now := time.Now()
	counts := make(map[uuid.UUID]int, len(members))
	seededExtra := make(map[uuid.UUID]int, len(members))
	for _, member := range members {
		credit := assignmentLedger.extra[member.ID]
		if credit > 0 {
			caughtUp := member.Metadata.Workloads >= assignmentLedger.seeded[member.ID]+credit
			expired := now.Sub(assignmentLedger.stamp[member.ID]) > assignmentLedgerWindow
			if caughtUp || expired {
				credit = 0
				delete(assignmentLedger.extra, member.ID)
				delete(assignmentLedger.stamp, member.ID)
				assignmentLedger.seeded[member.ID] = member.Metadata.Workloads
			}
		}
		if credit > 0 {
			counts[member.ID] = credit
			seededExtra[member.ID] = credit
		}
	}
	return counts, seededExtra
}

// persistAssignmentCounts folds one call's placements into the
// assignment ledger for the next call, per member node. The decay
// stamp moves only when this call changed the node's credit, so
// idle ticks do not keep stale credits alive past
// assignmentLedgerWindow.
func persistAssignmentCounts(members []peerdiscovery.Node, counts, seededExtra map[uuid.UUID]int) {
	assignmentLedger.Lock()
	defer assignmentLedger.Unlock()
	for _, member := range members {
		assignmentLedger.seeded[member.ID] = member.Metadata.Workloads
		if counts[member.ID] > 0 {
			assignmentLedger.extra[member.ID] = counts[member.ID]
		} else {
			delete(assignmentLedger.extra, member.ID)
			delete(assignmentLedger.stamp, member.ID)
		}
		if counts[member.ID] != seededExtra[member.ID] && counts[member.ID] > 0 {
			assignmentLedger.stamp[member.ID] = time.Now()
		}
	}
}

// pendingIndexes returns spec indexes needing placement: orphans first,
// then unassigned highest class first. Healthy, removed, and unknown
// specs never enter.
func pendingIndexes(specs []workload.Spec, alive map[uuid.UUID]struct{}) []int {
	var orphans, unassigned []int
	for i := range specs {
		spec := &specs[i]
		if spec.Removed {
			continue
		}
		if spec.AssignedNodeID == uuid.Nil {
			unassigned = append(unassigned, i)
			continue
		}
		_, ok := alive[spec.AssignedNodeID]
		if !ok {
			orphans = append(orphans, i)
		}
	}
	sort.SliceStable(unassigned, func(a, b int) bool {
		return specs[unassigned[a]].QoS.Rank() > specs[unassigned[b]].QoS.Rank()
	})
	return append(orphans, unassigned...)
}

// schedulePending assigns one unassigned spec or reassigns one orphan at
// specs[i]. A fitting node takes it; a higher class with nowhere to fit
// displaces one lower victim while the per-tick eviction budget lasts;
// anything else waits for the next tick.
// Writes update specs in place so later candidates in the same tick see
// earlier placements.
func schedulePending(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []journalview.View,
	nodeID uuid.UUID,
	members []peerdiscovery.Node,
	specs []workload.Spec,
	reserved map[uuid.UUID]uint64,
	counts map[uuid.UUID]int,
	i int,
	evictions *int,
) {
	spec := &specs[i]
	initial := spec.AssignedNodeID == uuid.Nil

	chosenMember, ok := pickNodeCounts(members, *spec, reserved, counts)
	if !ok {
		if *evictions >= maxEvictionsPerTick {
			logger.Debug("preemption budget spent, leaving for next tick",
				logs.String("workload_id", spec.ID.String()))
			return
		}
		if tryPreempt(ctx, logger, j, views, nodeID, members, specs, reserved, i) {
			*evictions++
			return
		}
		logger.Debug("no node fits workload, leaving for next tick",
			logs.String("workload_id", spec.ID.String()))
		return
	}
	if !initial && chosenMember.State != peerdiscovery.NodeStateAlive {
		return
	}
	if !initial && epochAtCap(spec.AssignmentEpoch) {
		refuseEpochCapped(logger, spec.ID, spec.AssignmentEpoch, "assignment epoch at cap, refusing reassignment (terminal)")
		return
	}
	prevAssigned := spec.AssignedNodeID
	prevEpoch := spec.AssignmentEpoch
	spec.AssignedNodeID = chosenMember.ID
	if spec.Resources.MemoryMB > 0 {
		reserved[chosenMember.ID] += reservationBytes(spec.Resources.MemoryMB)
	}
	counts[chosenMember.ID]++
	if initial {
		err := recordAssignment(ctx, logger, j, views, nodeID, *spec, "workload.spec assigned")
		if err != nil {
			reserved[chosenMember.ID] -= reservationBytes(spec.Resources.MemoryMB)
			counts[chosenMember.ID]--
			spec.AssignedNodeID = prevAssigned
			return
		}
		return
	}
	spec.AssignmentEpoch++
	err := recordAssignment(ctx, logger, j, views, nodeID, *spec, "workload.spec reassigned")
	if err != nil {
		reserved[chosenMember.ID] -= reservationBytes(spec.Resources.MemoryMB)
		counts[chosenMember.ID]--
		spec.AssignmentEpoch = prevEpoch
		spec.AssignedNodeID = prevAssigned
		return
	}
}

// epochAtCap reports whether epoch may not be incremented again. The
// cap matches workload validation, which accepts an epoch at the cap
// as the terminal valid state and rejects anything above it, so the
// scheduler never writes a spec its own validation would skip.
func epochAtCap(epoch uint64) bool {
	return epoch >= workload.MaxAssignmentEpoch
}

// epochCapWarned remembers which workloads already logged their
// terminal epoch-cap refusal, so repeated scheduler ticks (every 1s
// tick for the life of the process) warn once per workload ID instead of
// spamming the log forever. The cap is terminal for a workload ID -
// epochs only increment - so suppression is permanent per ID, unlike
// the drift warning's timed resuppress. All access holds the mutex;
// scheduleWorkloads runs single-threaded in production.
var epochCapWarned = struct {
	sync.Mutex
	seen map[uuid.UUID]struct{}
}{seen: make(map[uuid.UUID]struct{})}

// noteEpochCap reports whether this call should log the epoch-cap
// refusal for id: true only the first time per workload ID.
func noteEpochCap(id uuid.UUID) bool {
	epochCapWarned.Lock()
	defer epochCapWarned.Unlock()
	_, ok := epochCapWarned.seen[id]
	if ok {
		return false
	}
	epochCapWarned.seen[id] = struct{}{}
	return true
}

// refuseEpochCapped logs the terminal epoch-cap refusal for id at
// most once per workload (see noteEpochCap).
func refuseEpochCapped(logger *logs.Logger, id uuid.UUID, epoch uint64, message string) {
	if !noteEpochCap(id) {
		return
	}
	logger.Error(message,
		logs.String("workload_id", id.String()),
		logs.Uint64("epoch", epoch))
}

// maxEvictionsPerTick caps preemption evictions per scheduler tick. One
// eviction frees one victim's request, which the arrival claims on the
// next tick; allowing more would let one arrival wave evict a whole node
// before any freed request counts. The rest wait for later ticks.
const maxEvictionsPerTick = 1

// evictionPacingTicks spaces evictions off the same victim node: at most
// one eviction per node per this many scheduler ticks. At the old 5s tick
// the per-tick cap alone paced evictions to one per 5s; at the 1s slow
// tick, 5 ticks preserve that wall-time pacing per node.
const evictionPacingTicks = 5

// evictCooldownTicks bars an evicted workload from re-eviction for this
// many scheduler ticks. An evicted workload is unassigned, so it cannot
// be a victim again until it is placed and running; the cooldown covers
// the flapping window where it oscillates between nodes. Fifteen ticks
// at the 1s slow tick preserve the old wall time (3 ticks at 5s, 15s).
const evictCooldownTicks = 15

// evictTracker clocks scheduler ticks and remembers recent evictions so
// the same workload is not re-evicted while it flaps, and so evictions
// off one victim node stay paced. Cooldowns are keyed by workload ID and
// pacing stamps by victim node ID, so parallel unit tests with fresh IDs
// never interfere. All access holds the mutex; scheduleWorkloads runs
// single-threaded.
// evictionWallWindow caps global evictions to one per wall second,
// across every scheduleWorkloads call. The per-call budget and the
// per-tick pacing clock both reset or stall under wakeup bursts
// (advanceTick false never advances pacing), so without a wall bound
// a burst of journal applies could evict once per wakeup. The wall
// stamp lives on the tracker and is set by every successful
// eviction; simulated tick advancement in tests does not move it.
const evictionWallWindow = time.Second

var evictTracker = struct {
	sync.Mutex
	tick             uint64
	last             map[uuid.UUID]uint64
	lastByNode       map[uuid.UUID]uint64
	lastEvictionWall time.Time
}{last: make(map[uuid.UUID]uint64), lastByNode: make(map[uuid.UUID]uint64)}

// advanceEvictTick moves the scheduler clock one tick and prunes expired
// cooldowns and pacing stamps. Called once per ticker-driven
// scheduleWorkloads run (advanceTick true).
func advanceEvictTick() {
	evictTracker.Lock()
	defer evictTracker.Unlock()
	evictTracker.tick++
	for id, at := range evictTracker.last {
		if evictTracker.tick-at >= evictCooldownTicks {
			delete(evictTracker.last, id)
		}
	}
	for nodeID, at := range evictTracker.lastByNode {
		if evictTracker.tick-at >= evictionPacingTicks {
			delete(evictTracker.lastByNode, nodeID)
		}
	}
}

// onEvictCooldown reports whether id was evicted within the cooldown.
func onEvictCooldown(id uuid.UUID) bool {
	evictTracker.Lock()
	defer evictTracker.Unlock()
	_, ok := evictTracker.last[id]
	return ok
}

// evictionPaced reports whether nodeID was evicted off within the pacing
// window, so another eviction off it must wait.
func evictionPaced(nodeID uuid.UUID) bool {
	evictTracker.Lock()
	defer evictTracker.Unlock()
	at, ok := evictTracker.lastByNode[nodeID]
	return ok && evictTracker.tick-at < evictionPacingTicks
}

// recordEviction stamps id and its victim node with the current tick.
func recordEviction(id, nodeID uuid.UUID) {
	evictTracker.Lock()
	defer evictTracker.Unlock()
	evictTracker.last[id] = evictTracker.tick
	evictTracker.lastByNode[nodeID] = evictTracker.tick
	evictTracker.lastEvictionWall = clock.Now()
}

// evictionWallLimited reports whether a successful eviction landed
// inside the global wall window, so this call must skip preemption
// entirely. A zero stamp (no eviction yet this process) never
// limits.
func evictionWallLimited() bool {
	evictTracker.Lock()
	defer evictTracker.Unlock()
	if evictTracker.lastEvictionWall.IsZero() {
		return false
	}
	return clock.Now().Sub(evictTracker.lastEvictionWall) < evictionWallWindow
}

// tryPreempt displaces one lower-class running workload to make room for
// the unplaceable spec at specs[i]. It scans live assigned specs for the
// lowest class whose freed request covers the deficit on its node, writes
// that victim's unassignment (empty node, epoch plus one), and leaves the
// arrival for the next tick, when the freed request counts. Single
// victim, strictly downward, so displacement terminates; equal classes
// keep first-come-first-served. Victims on eviction cooldown, and victims
// on a node inside its eviction pacing window, are skipped.
// Memory math is approximate: node free is real usage, requests are
// reservations, and the overlap drains as the victim stops. It reports
// whether it evicted.
func tryPreempt(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []journalview.View,
	nodeID uuid.UUID,
	members []peerdiscovery.Node,
	specs []workload.Spec,
	reserved map[uuid.UUID]uint64,
	i int,
) bool {
	arrival := &specs[i]
	if arrival.Resources.MemoryMB <= 0 {
		return false
	}

	// Global wall rate: at most one successful eviction per wall
	// second across every call, wakeup bursts included. The stamp
	// is set only on a successful recordEviction below.
	if evictionWallLimited() {
		return false
	}

	victim, cappedVictim := pickPreemptVictim(members, specs, reserved, arrival)
	if victim < 0 {
		if cappedVictim != nil {
			refuseEpochCapped(logger, cappedVictim.ID, cappedVictim.AssignmentEpoch, "preemption victim at assignment epoch cap, refusing increment (terminal)")
		}
		return false
	}

	evicted := &specs[victim]
	prevNode, prevEpoch := evicted.AssignedNodeID, evicted.AssignmentEpoch
	evicted.AssignedNodeID = uuid.Nil
	evicted.AssignmentEpoch++
	err := recordAssignment(ctx, logger, j, views, nodeID, *evicted, "workload.spec preempted")
	if err != nil {
		evicted.AssignedNodeID = prevNode
		evicted.AssignmentEpoch = prevEpoch
		return false
	}
	recordEviction(evicted.ID, prevNode)
	return true
}

// pickPreemptVictim scans specs for the best victim for arrival: the
// lowest class whose freed request covers the deficit, skipping
// cooldown victims, victims on a node inside its pacing window, and
// epoch-capped victims (remembering the first capped candidate for the
// terminal log). The capped check runs before the pacing skip so a
// capped candidate on a paced node still reaches the terminal log when
// no victim is picked. It reports the victim index (-1 when none) and
// the capped candidate, if any.
func pickPreemptVictim(members []peerdiscovery.Node, specs []workload.Spec, reserved map[uuid.UUID]uint64, arrival *workload.Spec) (int, *workload.Spec) {
	victim := -1
	var victimSpec *workload.Spec
	var cappedVictim *workload.Spec
	for j := range specs {
		candidate := &specs[j]
		if onEvictCooldown(candidate.ID) {
			continue
		}
		if !victimCovers(members, candidate, arrival, reserved) {
			continue
		}
		if epochAtCap(candidate.AssignmentEpoch) {
			if cappedVictim == nil {
				cappedVictim = candidate
			}
			continue
		}
		if evictionPaced(candidate.AssignedNodeID) {
			continue
		}
		if victim < 0 || isBetterVictim(candidate, victimSpec) {
			victim = j
			victimSpec = candidate
		}
	}
	return victim, cappedVictim
}

// isBetterVictim reports whether candidate displaces current as the
// eviction victim: strictly lower class wins; within a class the larger
// request frees more room.
func isBetterVictim(candidate, current *workload.Spec) bool {
	if candidate.QoS.Rank() != current.QoS.Rank() {
		return candidate.QoS.Rank() < current.QoS.Rank()
	}
	return candidate.Resources.MemoryMB > current.Resources.MemoryMB
}

// victimCovers reports whether a live spec assigned to an alive node may
// give way to the arrival: strictly lower class, a provable request, and
// freed memory covering the deficit.
func victimCovers(members []peerdiscovery.Node, candidate, arrival *workload.Spec, reserved map[uuid.UUID]uint64) bool {
	if candidate.Removed || candidate.AssignedNodeID == uuid.Nil {
		return false
	}
	if candidate.QoS.Rank() >= arrival.QoS.Rank() {
		return false
	}
	candidateMB := candidate.Resources.MemoryMB
	arrivalMB := arrival.Resources.MemoryMB
	if candidateMB <= 0 || arrivalMB <= 0 {
		return false
	}
	node, ok := memberByID(members, candidate.AssignedNodeID)
	if !ok || node.State != peerdiscovery.NodeStateAlive {
		return false
	}
	free := effectiveFreeMemory(node, reserved[node.ID])
	return free+uint64(candidateMB) >= uint64(arrivalMB)
}

// memberByID finds a member by ID.
func memberByID(members []peerdiscovery.Node, id uuid.UUID) (peerdiscovery.Node, bool) {
	for _, member := range members {
		if member.ID == id {
			return member, true
		}
	}
	return peerdiscovery.Node{}, false
}

// nodeFreeMemory derives free megabytes from gossip totals and percents.
// Unknown capacity reports zero free; callers treat that as unmeasurable,
// never as room.
func nodeFreeMemory(member peerdiscovery.Node) uint64 {
	total := member.Metadata.MemoryMB
	if total == 0 {
		return 0
	}
	used := total * uint64(member.Metadata.MemPercent) / 100
	if used >= total {
		return 0
	}
	return total - used
}

// aliveNodeIDs returns the set of member IDs currently observed as alive.
func aliveNodeIDs(members []peerdiscovery.Node) map[uuid.UUID]struct{} {
	alive := make(map[uuid.UUID]struct{}, len(members))
	for _, member := range members {
		if member.State == peerdiscovery.NodeStateAlive {
			alive[member.ID] = struct{}{}
		}
	}

	return alive
}

// reservationBytes converts a memory request to per-tick reserved
// megabytes for the memory ledger consulted by fitsMemory and
// victimCovers. It is purely a memory quantity: a zero-memory request
// reserves zero megabytes. Spreading zero-memory batches is the job
// of the separate assignments-this-tick count ledger (see counts in
// scheduleWorkloads and prefersNode), never of a phantom megabyte
// here. The uint64 conversion never wraps for non-positive requests.
func reservationBytes(memoryMB int64) uint64 {
	if memoryMB <= 0 {
		return 0
	}
	return uint64(memoryMB)
}

// recordAssignment writes one workload.spec copy carrying its current
// assignment. The message names the action so initial assignments and
// orphan reassignments read apart in logs. It reports write failures so
// callers never advance reservations or eviction budgets on a lost
// write.
func recordAssignment(ctx context.Context, logger *logs.Logger, j journal.Journal, views []journalview.View, nodeID uuid.UUID, spec workload.Spec, message string) error {
	payload, err := json.Marshal(spec)
	if err != nil {
		logger.Error("json marshal", logs.Error(err))
		return fmt.Errorf("marshal assignment: %w", err)
	}

	event := journal.NewEvent(nodeID, journalview.EventTypeWorkloadSpec, payload)
	err = journalview.RecordEventAndLog(ctx, logger, j, views, event, message,
		logs.String("workload_id", spec.ID.String()),
		logs.String("assigned_node", spec.AssignedNodeID.String()),
	)
	if err != nil {
		logger.Error("record workload.spec event", logs.Error(err))
		return fmt.Errorf("record assignment: %w", err)
	}
	return nil
}

// pickNode selects the alive peer with the lowest pressure that fits
// the workload's memory request minus this tick's memory reservations.
// It is pickNodeCounts without a this-tick assignment count ledger
// (every node counts zero), kept for callers and tests that place one
// spec at a time. Production placement goes through pickNodeCounts so
// the count ledger survives the tick.
//
//nolint:unparam // reserved stays in the one-spec-at-a-time shape tests pin; the tick path passes both ledgers via pickNodeCounts.
func pickNode(members []peerdiscovery.Node, spec workload.Spec, reserved map[uuid.UUID]uint64) (peerdiscovery.Node, bool) {
	return pickNodeCounts(members, spec, reserved, nil)
}

// pickNodeCounts is pickNode with the this-tick assignment counts:
// counts[id] is how many workloads this tick already placed on id.
// The count breaks pressure ties before the gossiped workload count
// (see prefersNode), which is what spreads a zero-memory batch across
// nodes with unequal gossip counts inside one tick. It selects the
// alive peer with the lowest pressure that fits the workload's memory
// request minus this tick's reservations, preferring healthy peers;
// fewest assignments this tick breaks pressure ties, then fewest
// running workloads, and the lowest node ID string breaks the rest so
// the choice is deterministic across observers regardless of member
// order. Non-alive members never place: initial assignments and
// orphan reassignments alike wait for an alive node instead of
// stranding a workload where it cannot run. It reports false when no
// member fits, and the caller leaves the spec for the next tick
// instead of placing where it cannot run.
//
// Placement policy, kept stable: a measured node is preferred at any
// load, even 95 percent, over an unknown-pressure (fresh-boot gossip
// trio all zero) node; unknown nodes deprioritize but never exclude, so
// a fleet of only unknowns still places by workload count. Unknown
// capacity (MemoryMB 0) never blocks: missing data must not strand
// workloads. There are no taints or tolerations yet: pressure steers,
// fit gates, nothing else filters.
func pickNodeCounts(members []peerdiscovery.Node, spec workload.Spec, reserved map[uuid.UUID]uint64, counts map[uuid.UUID]int) (peerdiscovery.Node, bool) {
	var best peerdiscovery.Node
	found := false

	for _, member := range members {
		// Liveness gates every placement, not just orphans: a dead or
		// suspect node cannot run the workload however empty it looks.
		if member.State != peerdiscovery.NodeStateAlive {
			continue
		}
		if !fitsMemory(member, spec.Resources.MemoryMB, reserved[member.ID]) {
			continue
		}
		if !found {
			best, found = member, true
			continue
		}
		if prefersNode(member, best, counts) {
			best = member
		}
	}

	return best, found
}

// prefersNode reports whether member beats best under the placement
// order: alive over non-alive, known pressure over unknown, lowest
// pressure, fewest assignments this tick (counts), fewest gossiped
// workloads, lowest node ID string. The this-tick count is consulted
// before the gossip count because gossip is a static snapshot for the
// whole tick: without it every placement in the tick re-picks the same
// gossip winner and a batch piles onto one node. The count ledger is
// separate from the memory reservation ledger (reserved megabytes,
// see reservationBytes): a zero-memory assignment still increments
// the count while reserving zero megabytes. An all-zero CPU/Mem/Disk triple means
// fresh-boot gossip with no samples yet: it deprioritizes below any
// measured node but never excludes, so unknown nodes still place when
// they are the only candidates. If all candidates are unknown, pressure
// ties and the counts decide among them. The final ID tiebreak
// keeps the pick identical for every observer even when memberlists
// arrive in different orders.
func prefersNode(member, best peerdiscovery.Node, counts map[uuid.UUID]int) bool {
	if member.State == peerdiscovery.NodeStateAlive && best.State != peerdiscovery.NodeStateAlive {
		return true
	}
	if member.State != best.State {
		return false
	}
	memberUnknown := isUnknownPressure(member.Metadata)
	bestUnknown := isUnknownPressure(best.Metadata)
	if memberUnknown != bestUnknown {
		return !memberUnknown
	}
	memberPressure, bestPressure := nodePressure(member), nodePressure(best)
	if memberPressure != bestPressure {
		return memberPressure < bestPressure
	}
	if counts[member.ID] != counts[best.ID] {
		return counts[member.ID] < counts[best.ID]
	}
	if member.Metadata.Workloads != best.Metadata.Workloads {
		return member.Metadata.Workloads < best.Metadata.Workloads
	}
	return member.ID.String() < best.ID.String()
}

// isUnknownPressure reports whether the gossip trio carries no samples
// yet. Fresh-boot nodes gossip zeros until the fast beat publishes its
// first reading; zeros then mean unknown, not idle.
func isUnknownPressure(m peerdiscovery.NodeMetadata) bool {
	return m.CPUPercent == 0 && m.MemPercent == 0 && m.DiskPercent == 0
}

// fitsMemory reports whether the member has the requested megabytes free
// after this tick's reservations. No request (unlimited) always fits,
// and unknown node capacity never blocks: missing data must not strand
// workloads. CPU shares are relative weights and per-workload disk is
// unreported, so neither admits a fit check; pressure already steers off
// hot nodes.
func fitsMemory(member peerdiscovery.Node, requestedMB int64, reservedMB uint64) bool {
	if requestedMB <= 0 {
		return true
	}
	if member.Metadata.MemoryMB == 0 {
		return true
	}
	free := nodeFreeMemory(member)
	if reservedMB >= free {
		return false
	}
	return uint64(requestedMB) <= free-reservedMB
}

// effectiveFreeMemory subtracts this tick's reservations from gossip
// free, floored at zero.
func effectiveFreeMemory(member peerdiscovery.Node, reservedMB uint64) uint64 {
	free := nodeFreeMemory(member)
	if reservedMB >= free {
		return 0
	}
	return free - reservedMB
}

// nodePressure reduces a member's utilization trio to one number: the max,
// so a node is as loaded as its most constrained resource.
func nodePressure(member peerdiscovery.Node) uint8 {
	return max(member.Metadata.CPUPercent, member.Metadata.MemPercent, member.Metadata.DiskPercent)
}
