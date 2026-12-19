// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
)

// EventByID can check whether this node already stored an event id.
// That is all apply needs for dedup. *journalview.EventsByID implements it
// (Get returns nil, nil when the id is unknown).
type EventByID interface {
	Get(ctx context.Context, id uuid.UUID) (*journal.Event, error)
}

// ApplyEvents appends peer events into the local journal and views, skipping
// any event whose id is already present (idempotent under pull replay).
// Returns how many events were newly applied.
func ApplyEvents(
	ctx context.Context,
	j journal.Journal,
	views []journalview.View,
	byID EventByID,
	events []journal.Event,
) (applied int, err error) {
	var fresh []journal.Event
	for _, event := range events {
		existing, err := byID.Get(ctx, event.ID)
		if err != nil {
			return 0, fmt.Errorf("lookup event %s: %w", event.ID, err)
		}
		if existing != nil {
			continue
		}
		// Shape-invalid known payloads skip instead of wedging the
		// cursor: the envelope filter checks identity only, so a
		// well-formed envelope with a bad payload would otherwise abort
		// every tick on the same page without advancing.
		if err := journalview.ValidatePayload(event.Type, event.Payload); err != nil {
			continue
		}
		fresh = append(fresh, event)
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	if err := journalview.RecordEventsSilent(ctx, j, views, fresh); err != nil {
		return 0, fmt.Errorf("record events: %w", err)
	}
	return len(fresh), nil
}
