// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/transport"
)

const (
	// defaultPullInterval is how often we re-read membership and pull peers.
	defaultPullInterval = 5 * time.Second
	// defaultSyncLimit is the max events per Sync page (keeps transfers small).
	defaultSyncLimit = 100
	// maxPagesPerTick caps pages pulled from one peer per tick. Steady state
	// stays one page; catch-up moves while pages come back full. The cap
	// bounds per-tick work and memory so one far-behind peer cannot starve
	// the loop.
	maxPagesPerTick = 10
)

// MemberSource lists current membership (memberlist).
// *peerdiscovery.MemberService implements it.
type MemberSource interface {
	Members() ([]peerdiscovery.Node, error)
}

// RunPullLoop is the peer journal reconciliation loop.
//
// It does not push our events. Each tick it discovers who is alive via
// memberlist and pulls their journals over the Noise transport, up to
// maxPagesPerTick pages per peer while each page comes back full:
//
//   - On meet: peer is newly seen or has become alive again → Sync once now.
//   - Periodic: every defaultPullInterval, Sync all still-alive peers
//     (skipped if already synced this tick for a meet).
//
// After each successful Sync, events are applied idempotently (skip known ids)
// into the local journal and views. The cursor advances only if apply succeeds,
// in memory and in the store together.
//
// Cursors persist in bbolt through the store, so a restart resumes mid-history
// instead of re-pulling from event zero. A store load failure starts from empty
// cursors instead; idempotent apply discards the overlap. A nil store keeps
// RAM-only behavior and exists for unit tests.
//
// Individual Sync/apply failures are soft-fail (log and continue). The loop
// blocks until ctx is cancelled.
//
// Hints wake the loop early. A hint carries a journal tip observed on the
// hint bus and triggers the same pullTick as the ticker. Hints are
// advisory: a nil channel disables them and the ticker still converges,
// and a closed channel disables them the same way (receiving from a
// closed channel would otherwise spin). The loop stays single
// threaded, so cursors need no locking.
func RunPullLoop(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	syncer PeerSync,
	j journal.Journal,
	views []journalview.View,
	byID EventByID,
	cursorStore CursorStore,
	hintCh <-chan hints.Hint,
) {
	runPullLoop(ctx, logger, selfID, members, syncer, j, views, byID, cursorStore, hintCh, defaultPullInterval)
}

// runPullLoop is RunPullLoop with an injectable tick interval so
// tests can make the ticker deterministic instead of racing the
// real 5s cadence.
func runPullLoop(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	syncer PeerSync,
	j journal.Journal,
	views []journalview.View,
	byID EventByID,
	cursorStore CursorStore,
	hintCh <-chan hints.Hint,
	interval time.Duration,
) {
	previous := map[uuid.UUID]peerdiscovery.Node{}
	cursors := newCursorSet()
	if cursorStore != nil {
		loaded, err := cursorStore.load()
		if err != nil {
			logger.Warn("load persisted cursors, starting empty", logs.Error(err))
		} else {
			cursors = loaded
		}
	}
	if interval <= 0 {
		interval = defaultPullInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	port := parsePortOrDefault(transport.Port)
	state := pullState{
		syncer:      syncer,
		journal:     j,
		views:       views,
		byID:        byID,
		port:        port,
		cursors:     cursors,
		cursorStore: cursorStore,
	}

	for {
		select {
		case <-ctx.Done():
			return
		case h, ok := <-hintCh:
			if !ok {
				// Closed hint channel: disable the case (a nil
				// channel never fires) instead of spinning on
				// zero-value hints. The ticker still converges.
				hintCh = nil
				continue
			}
			previous = handleHint(ctx, logger, selfID, members, state, previous, h)
		case <-ticker.C:
			previous = pullTick(ctx, logger, selfID, members, state, previous)
		}
	}
}

// handleHint wakes one pull pass for a foreign hint with an unknown tip.
// Late joiners resume from the stored cursor, never from the hint. Own
// hints skip since this node already holds the event. A tip already in
// the local index skips too: a queued wakeup covers the newcomer, so
// duplicates cost one bbolt read instead of one full tick. Lookup errors
// fail open to a pull since the ticker would cover the gap anyway.
func handleHint(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
	h hints.Hint,
) map[uuid.UUID]peerdiscovery.Node {
	if h.Origin == selfID {
		return previous
	}
	// A nil byID index (tests, minimal wiring) cannot prove the tip
	// known, so the hint fails open to a pull like a lookup error.
	if h.Tip != uuid.Nil && state.byID != nil {
		known, err := state.byID.Get(ctx, h.Tip)
		if err == nil && known != nil {
			return previous
		}
	}
	logger.Info("hint wakeup, pulling early",
		logs.String("origin", h.Origin.String()),
		logs.String("tip", h.Tip.String()),
	)
	// Pull only the origin peer: the hint proves new state there,
	// and the periodic tick sweeps everyone else on cadence. A full
	// sweep per hint saturates the loop in a busy fleet.
	list, err := members.Members()
	if err != nil {
		logger.Error("list members", logs.Error(err))
		return previous
	}
	for _, member := range list {
		if member.ID == h.Origin && member.State == peerdiscovery.NodeStateAlive {
			syncOne(ctx, logger, state, member)
			break
		}
	}
	return previous
}

// pullState is the per-loop dependencies shared by meet/periodic/syncOne.
type pullState struct {
	syncer      PeerSync
	journal     journal.Journal
	views       []journalview.View
	byID        EventByID
	port        uint16
	cursors     cursorSet
	cursorStore CursorStore
}

// pullTick runs one reconciliation pass: list members, meet pulls, periodic pulls.
// Returns the new membership snapshot for the next tick's diff.
// On Members() error, returns previous unchanged and does not Sync.
func pullTick(
	ctx context.Context,
	logger *logs.Logger,
	selfID uuid.UUID,
	members MemberSource,
	state pullState,
	previous map[uuid.UUID]peerdiscovery.Node,
) map[uuid.UUID]peerdiscovery.Node {
	list, err := members.Members()
	if err != nil {
		logger.Error("list members", logs.Error(err))
		return previous
	}

	current := membersExceptSelf(selfID, list)
	attempted := pullMeet(ctx, logger, state, previous, current)
	pullPeriodic(ctx, logger, state, current, attempted)
	return current
}

// membersExceptSelf builds a map of peers, dropping the local node.
func membersExceptSelf(selfID uuid.UUID, members []peerdiscovery.Node) map[uuid.UUID]peerdiscovery.Node {
	current := make(map[uuid.UUID]peerdiscovery.Node, len(members))
	for _, member := range members {
		if member.ID == selfID {
			continue
		}
		current[member.ID] = member
	}
	return current
}

// pullMeet Syncs peers that became alive this tick (first sight or dead→alive).
// Returns every attempted ID; the periodic pass skips them so one tick
// never dials a peer twice, failed or not (the next tick retries).
func pullMeet(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	previous, current map[uuid.UUID]peerdiscovery.Node,
) map[uuid.UUID]struct{} {
	attempted := map[uuid.UUID]struct{}{}
	for id, member := range current {
		if !becameAlive(previous, id, member) {
			continue
		}
		attempted[id] = struct{}{}
		syncOne(ctx, logger, state, member)
	}
	return attempted
}

// becameAlive reports a meet edge: member is alive now and was not alive before
// (missing from previous, or previous state was not alive).
func becameAlive(previous map[uuid.UUID]peerdiscovery.Node, id uuid.UUID, member peerdiscovery.Node) bool {
	if member.State != peerdiscovery.NodeStateAlive {
		return false
	}
	old, seen := previous[id]
	return !seen || old.State != peerdiscovery.NodeStateAlive
}

// pullPeriodic Syncs every currently alive peer that was not already
// touched this tick (avoids double Sync on the meet tick, including
// meet attempts that failed: the next tick retries them).
func pullPeriodic(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	current map[uuid.UUID]peerdiscovery.Node,
	attemptedThisTick map[uuid.UUID]struct{},
) {
	for id, member := range current {
		if member.State != peerdiscovery.NodeStateAlive {
			continue
		}
		_, ok := attemptedThisTick[id]
		if ok {
			continue
		}
		syncOne(ctx, logger, state, member)
	}
}

// syncOne pulls up to maxPagesPerTick pages from member, applying events
// idempotently and advancing the cursor only on successful applies. A full
// page means more may wait, so it keeps pulling; a short page ends the run.
// It reports whether the first page succeeded: a later page failing still
// counts as synced this tick, since the progress so far is stored.
func syncOne(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
) bool {
	addr := netip.AddrPortFrom(member.Address.Addr(), state.port)

	peer, ok := noisePeer(member)
	if !ok {
		logger.Warn("peer sync skipped: no advertised noise key",
			logs.String("peer_id", member.ID.String()),
			logs.String("addr", addr.String()),
		)
		return false
	}

	events, applied := 0, 0
	for page := range maxPagesPerTick {
		req := transport.SyncRequest{
			Cursor: state.cursors.lookup(member.ID),
			Limit:  defaultSyncLimit,
		}

		res, err := state.syncer.Sync(ctx, addr, peer, req)
		if err != nil {
			logger.Warn("peer sync failed",
				logs.String("peer_id", member.ID.String()),
				logs.String("addr", addr.String()),
				logs.String("cursor", req.Cursor),
				logs.Error(err),
			)
			return page > 0
		}

		pageApplied, stop, err := applyPage(ctx, logger, state, member, req, res)
		if err != nil {
			return page > 0
		}
		events += len(res.Events)
		applied += pageApplied
		if stop {
			break
		}
	}

	logger.Debug("peer sync ok",
		logs.String("peer_id", member.ID.String()),
		logs.String("addr", addr.String()),
		logs.Int("events", events),
		logs.Int("applied", applied),
		logs.String("next_cursor", state.cursors.lookup(member.ID)),
	)
	return true
}

// applyPage applies one fetched page and advances the cursor past it.
// It reports newly applied events, whether the pull should stop, and
// any apply failure. Stopping covers the short page (no more waiting)
// and the echoed cursor (a replay of already-held events): both end
// the run instead of burning the remaining page budget.
func applyPage(
	ctx context.Context,
	logger *logs.Logger,
	state pullState,
	member peerdiscovery.Node,
	req transport.SyncRequest,
	res transport.SyncResponse,
) (applied int, stop bool, err error) {
	newEvents, err := ApplyEvents(ctx, state.journal, state.views, state.byID, res.Events)
	if err != nil {
		logger.Warn("peer sync apply failed",
			logs.String("peer_id", member.ID.String()),
			logs.String("addr", member.Address.String()),
			logs.Error(err),
		)
		return 0, false, fmt.Errorf("apply peer page: %w", err)
	}

	moved := state.cursors.advance(member.ID, res.NextCursor)
	if moved && state.cursorStore != nil {
		serr := state.cursorStore.save(member.ID, res.NextCursor)
		if serr != nil {
			logger.Warn("persist cursor failed",
				logs.String("peer_id", member.ID.String()),
				logs.Error(serr),
			)
		}
	}

	// Echo detection compares canonical cursor forms: a peer may
	// echo the request cursor in a non-canonical UUID spelling
	// (upper case), which string equality would miss and loop on
	// the same full page until the page cap.
	nextCanon, nextOK := validCursor(res.NextCursor)
	reqCanon, reqOK := validCursor(req.Cursor)
	echoed := nextOK && reqOK && nextCanon == reqCanon
	if echoed || len(res.Events) < defaultSyncLimit {
		return newEvents, true, nil
	}
	return newEvents, false, nil
}

// noisePeer converts a member's gossiped Noise identity into the transport
// expectation. Peers that have not advertised a static key yet (empty Pub, for
// example pre-upgrade nodes) are skipped by the caller.
func noisePeer(member peerdiscovery.Node) (transport.Peer, bool) {
	if len(member.Metadata.NoisePublicKey) == 0 {
		return transport.Peer{}, false
	}

	return transport.Peer{
		ID:  member.ID,
		Pub: member.Metadata.NoisePublicKey,
	}, true
}

// fallbackTransportPort is the Noise transport port used when the
// configured value is missing or malformed.
const fallbackTransportPort = 8443

// parsePortOrDefault parses a decimal port string, falling back to
// fallbackTransportPort on garbage or zero. Zero is rejected because
// dialing port zero never reaches the transport.
func parsePortOrDefault(raw string) uint16 {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return fallbackTransportPort
	}
	return uint16(n)
}
