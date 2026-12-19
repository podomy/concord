// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	"github.com/podomy/concord/internal/logs"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
)

// memberLister lists current members. *MemberService implements
// it; tests substitute a fake.
type memberLister interface {
	Members() ([]Node, error)
}

// ObserveMemberlistPeers is passive. It polls the already-joined memberlist
// every 5 seconds, diffs against the previous snapshot, and records
// peer.seen, peer.updated, and peer.lost events. It does not query
// mDNS or DNS SRV and does not call Join. Active discovery is handled
// by runDiscoveryLoop in runtime. It blocks until context is cancelled.
func ObserveMemberlistPeers(
	ctx context.Context,
	logger *logs.Logger,
	localNodeID uuid.UUID,
	memberService *MemberService,
	j journal.Journal,
	views []journalview.View,
) {
	previous := map[uuid.UUID]Node{}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current, err := pollPeerChanges(ctx, logger, localNodeID, memberService, j, views, previous)
			if err != nil {
				logger.Error("poll peer changes", logs.Error(err))
				continue
			}

			previous = current
		}
	}
}

// pollPeerChanges records membership edges against previous and
// returns the next baseline. The baseline advances per peer only
// when that peer's event recorded successfully: a failed record
// leaves the peer at its previous state so the next poll retries
// the edge instead of dropping it forever. A Members() failure
// returns an error and the caller keeps the old baseline whole.
func pollPeerChanges(
	ctx context.Context,
	logger *logs.Logger,
	localNodeID uuid.UUID,
	members memberLister,
	j journal.Journal,
	views []journalview.View,
	previous map[uuid.UUID]Node,
) (map[uuid.UUID]Node, error) {
	currentMembers, err := members.Members()
	if err != nil {
		return nil, fmt.Errorf("list peer members: %w", err)
	}

	current := currentPeerMap(localNodeID, currentMembers)
	next := make(map[uuid.UUID]Node, len(previous))
	maps.Copy(next, previous)
	recordSeenOrUpdatedPeers(ctx, logger, j, views, localNodeID, previous, current, next)
	recordLostPeers(ctx, logger, j, views, localNodeID, previous, current, next)

	return next, nil
}

// currentPeerMap indexes members by ID, dropping the local node.
func currentPeerMap(localNodeID uuid.UUID, members []Node) map[uuid.UUID]Node {
	current := map[uuid.UUID]Node{}
	for _, member := range members {
		if member.ID == localNodeID {
			continue
		}

		current[member.ID] = member
	}

	return current
}

// recordSeenOrUpdatedPeers records peer.seen for new peers and
// peer.updated for changed peers, advancing each peer in next
// only on a successful record. Unchanged peers carry over.
func recordSeenOrUpdatedPeers(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []journalview.View,
	localNodeID uuid.UUID,
	previous map[uuid.UUID]Node,
	current map[uuid.UUID]Node,
	next map[uuid.UUID]Node,
) {
	for id, member := range current {
		old, exists := previous[id]
		if !exists {
			err := recordPeerEvent(ctx, logger, j, views, localNodeID, journalview.EventTypePeerSeen, member)
			if err != nil {
				logger.Error("record peer.seen", logs.Error(err))
				continue
			}
			next[id] = member
			continue
		}

		if old.Address != member.Address || old.State != member.State {
			err := recordPeerEvent(ctx, logger, j, views, localNodeID, journalview.EventTypePeerUpdated, member)
			if err != nil {
				logger.Error("record peer.updated", logs.Error(err))
				continue
			}
		}
		next[id] = member
	}
}

// recordLostPeers records peer.lost for peers that vanished from
// current, dropping each from next only on a successful record so
// the loss retries next poll.
func recordLostPeers(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []journalview.View,
	localNodeID uuid.UUID,
	previous map[uuid.UUID]Node,
	current map[uuid.UUID]Node,
	next map[uuid.UUID]Node,
) {
	for id, old := range previous {
		_, exists := current[id]
		if !exists {
			err := recordPeerEvent(ctx, logger, j, views, localNodeID, journalview.EventTypePeerLost, old)
			if err != nil {
				logger.Error("record peer.lost", logs.Error(err))
				continue
			}
			delete(next, id)
		}
	}
}

// deterministicPeerEventID derives the event ID for one membership
// edge from its identity fields: local node, event type, peer ID,
// advertised address, and state. A retry of the same edge (the
// baseline stays behind when recording fails) recomputes the same
// ID, so the journal dedups the re-append by ID instead of writing
// a duplicate line when the first attempt appended successfully
// but a view apply failed. Tradeoff: the same edge recurring later
// (seen, lost, seen again with identical fields) reuses the ID and
// its journal line dedups; views still re-apply on that retry, and
// the observer is a passive history cache, not an audit log.
func deterministicPeerEventID(localNodeID uuid.UUID, eventType string, peer Node) uuid.UUID {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
		localNodeID.String(), eventType, peer.ID.String(), peer.Address.String(), string(peer.State))))
	id := uuid.UUID(sum[:16])
	// Stamp version/variant bits so the ID reads as a name-based
	// UUID rather than an arbitrary truncation.
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

// recordPeerEvent marshals and records one peer membership edge
// event under the local node's ID.
func recordPeerEvent(ctx context.Context, logger *logs.Logger, j journal.Journal, views []journalview.View, localNodeID uuid.UUID, eventType string, peer Node) error {
	payload, err := json.Marshal(journalview.PeerEvent{
		PeerID:  peer.ID,
		Address: peer.Address.String(),
		State:   string(peer.State),
	})
	if err != nil {
		return fmt.Errorf("marshal peer event payload: %w", err)
	}

	event := journal.NewEvent(localNodeID, eventType, payload)
	event.ID = deterministicPeerEventID(localNodeID, eventType, peer)
	err = journalview.RecordEventAndLog(ctx, logger, j, views, event, eventType,
		logs.String("peer_id", peer.ID.String()),
		logs.String("peer_address", peer.Address.String()),
		logs.String("peer_state", string(peer.State)),
	)
	if err != nil {
		return fmt.Errorf("record peer event: %w", err)
	}

	return nil
}
