// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/journal"
)

// RecordNodeStarted creates a node.started event and persists it.
func RecordNodeStarted(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []View,
	nodeID uuid.UUID,
	memberlistAddress netip.AddrPort,
) error {
	payload, err := json.Marshal(NodeStarted{MemberlistAddress: memberlistAddress.String()}) //nolint:errchkjson // checked for symmetry with fallible producers
	if err != nil {
		return fmt.Errorf("marshal startup event: %w", err)
	}

	event := journal.NewEvent(nodeID, EventTypeNodeStarted, payload)
	err = RecordEventAndLog(ctx, logger, j, views, event, "node runtime started",
		logs.String("memberlist_address", memberlistAddress.String()),
	)
	if err != nil {
		return fmt.Errorf("append startup event: %w", err)
	}

	return nil
}

// hintObserverMu guards hintObserverFn so setting and clearing the hint
// observer races nothing with the RecordEvent fast path. Runtime sets it
// before background loops start and clears after they drain; the mutex
// only orders the rare writes against concurrent reads.
var hintObserverMu sync.RWMutex

// hintObserverFn observes locally originated journal events after they commit.
// Runtime sets it to publish a pull hint on the hint bus. It runs on the
// recording goroutine, so it must never block. ApplyEvents uses
// RecordEventSilent and never triggers it, which keeps relayed events
// from rehinting. Nil means no hints.
var hintObserverFn func(event journal.Event)

// SetHintObserver installs the hint observer for locally recorded events.
// A nil function disables hints. Call before background loops start.
func SetHintObserver(fn func(event journal.Event)) {
	hintObserverMu.Lock()
	defer hintObserverMu.Unlock()
	hintObserverFn = fn
}

// ClearHintObserver disables the hint observer. Call after background loops drain.
func ClearHintObserver() {
	hintObserverMu.Lock()
	defer hintObserverMu.Unlock()
	hintObserverFn = nil
}

// loadHintObserver returns the installed hint observer without holding the
// lock across the call. Nil means hints are disabled.
func loadHintObserver() func(event journal.Event) {
	hintObserverMu.RLock()
	defer hintObserverMu.RUnlock()
	return hintObserverFn
}

// RecordEventSilent appends an event to the journal and applies it to every configured view.
// Known-type payloads are shape-checked first so producer bugs fail loudly at
// write time instead of diverging views silently. Unknown types always
// record: the journal is a complete log regardless of reader version,
// and typed views skip what they do not know. Nil IDs and empty types
// are rejected outright: every index keys on them, and a nameless event
// can never be retrieved or deduplicated.
func RecordEventSilent(ctx context.Context, j journal.Journal, views []View, event journal.Event) error {
	if event.ID == uuid.Nil {
		return fmt.Errorf("record event with nil id") //nolint:perfsprint // plain error, no wrap target
	}
	err := ValidateEventType(event.Type)
	if err != nil {
		return err
	}
	err = ValidatePayload(event.Type, event.Payload)
	if err != nil {
		return fmt.Errorf("validate event payload: %w", err)
	}
	err = j.Append(ctx, event)
	if err != nil {
		return fmt.Errorf("append event: %w", err)
	}

	var applyErr error
	for _, view := range nonByIDViews(views) {
		err := view.Apply(ctx, event)
		if err != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("apply event to view: %w", err))
		}
	}
	if applyErr != nil {
		// The EventsByID view stays unrecorded on failure: peersync
		// dedups retries through it, so recording it here would make
		// a retry skip the batch and wedge the failed view forever.
		return fmt.Errorf("apply event to views: %w", applyErr)
	}
	for _, view := range byIDViews(views) {
		err := view.Apply(ctx, event)
		if err != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("apply event to view: %w", err))
		}
	}
	if applyErr != nil {
		return fmt.Errorf("apply event to views: %w", applyErr)
	}

	return nil
}

// byIDViews returns the EventsByID views in views, in order.
func byIDViews(views []View) []View {
	var out []View
	for _, view := range views {
		_, ok := view.(*EventsByID)
		if ok {
			out = append(out, view)
		}
	}
	return out
}

// nonByIDViews returns every view except EventsByID, in order.
func nonByIDViews(views []View) []View {
	var out []View
	for _, view := range views {
		_, ok := view.(*EventsByID)
		if !ok {
			out = append(out, view)
		}
	}
	return out
}

// batchAppender is an optional journal capability: append many
// events in one write with one fsync.
type batchAppender interface {
	AppendBatch(ctx context.Context, events []journal.Event) error
}

// batchView is an optional view capability: apply many events in
// one write transaction.
type batchView interface {
	ApplyBatch(ctx context.Context, events []journal.Event) error
}

// RecordEventsSilent appends a batch of events (one journal write
// and sync when the journal supports it) and applies them to every
// view (one transaction per view when supported). Validation matches
// RecordEventSilent per event and runs before anything is appended.
// On a view failure the journal already holds the batch, but the
// EventsByID index is only recorded once every other view succeeds,
// so a caller retry (which dedups through that index) re-applies the
// whole batch instead of skipping past the failed view. The retry's
// append is idempotent by event ID at the journal layer (see
// journal.JSONL), so re-applying never duplicates journal lines.
func RecordEventsSilent(ctx context.Context, j journal.Journal, views []View, events []journal.Event) error {
	if len(events) == 0 {
		return nil
	}
	for _, event := range events {
		err := validateRecordable(event)
		if err != nil {
			return err
		}
	}
	err := appendEvents(ctx, j, events)
	if err != nil {
		return err
	}
	err = applyEvents(ctx, views, events)
	if err != nil {
		return fmt.Errorf("apply events to views: %w", err)
	}
	return nil
}

// validateRecordable checks one event's identity and payload shape.
func validateRecordable(event journal.Event) error {
	if event.ID == uuid.Nil {
		return fmt.Errorf("record event with nil id") //nolint:perfsprint // plain error, no wrap target
	}
	err := ValidateEventType(event.Type)
	if err != nil {
		return err
	}
	err = ValidatePayload(event.Type, event.Payload)
	if err != nil {
		return fmt.Errorf("validate event payload: %w", err)
	}
	return nil
}

// appendEvents appends the batch through the journal's batch path
// when available, else one Append per event.
func appendEvents(ctx context.Context, j journal.Journal, events []journal.Event) error {
	appender, ok := j.(batchAppender)
	if ok {
		err := appender.AppendBatch(ctx, events)
		if err != nil {
			return fmt.Errorf("append events: %w", err)
		}
		return nil
	}
	for _, event := range events {
		err := j.Append(ctx, event)
		if err != nil {
			return fmt.Errorf("append event: %w", err)
		}
	}
	return nil
}

// applyEvents applies the batch to every view, batch-capable views
// first-class and the rest per event. Errors join like the
// single-event path. EventsByID applies last and only when no other
// view failed, so a failed batch re-applies whole on retry instead
// of being deduped away by the index the retry keys on.
func applyEvents(ctx context.Context, views []View, events []journal.Event) error {
	var applyErr error
	for _, view := range nonByIDViews(views) {
		err := applyBatchToView(ctx, view, events)
		if err != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("apply events to view: %w", err))
		}
	}
	if applyErr != nil {
		return fmt.Errorf("apply batches: %w", applyErr)
	}
	for _, view := range byIDViews(views) {
		err := applyBatchToView(ctx, view, events)
		if err != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("apply events to view: %w", err))
		}
	}
	if applyErr != nil {
		return fmt.Errorf("apply batches: %w", applyErr)
	}
	return nil
}

// applyBatchToView applies one batch to one view.
func applyBatchToView(ctx context.Context, view View, events []journal.Event) error {
	batcher, ok := view.(batchView)
	if ok {
		err := batcher.ApplyBatch(ctx, events)
		if err != nil {
			return fmt.Errorf("apply batch: %w", err)
		}
		return nil
	}
	var err error
	for _, event := range events {
		aerr := view.Apply(ctx, event)
		if aerr != nil {
			err = errors.Join(err, aerr)
		}
	}
	if err != nil {
		return fmt.Errorf("apply events: %w", err)
	}
	return nil
}

// RecordEvent appends an event like RecordEventSilent, then observes it
// through the hint observer for hint publication. Relay apply must use
// RecordEventSilent instead so one event hints once, at its origin.
func RecordEvent(ctx context.Context, j journal.Journal, views []View, event journal.Event) error {
	err := RecordEventSilent(ctx, j, views, event)
	if err != nil {
		return err
	}
	fn := loadHintObserver()
	if fn != nil {
		fn(event)
	}
	return nil
}

// RecordEventAndLog appends an event, applies it to views, and logs the persisted event.
func RecordEventAndLog(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	views []View,
	event journal.Event,
	message string,
	fields ...logs.Attr,
) error {
	err := RecordEvent(ctx, j, views, event)
	if err != nil {
		return fmt.Errorf("record event: %w", err)
	}

	fields = append(fields,
		logs.String("node_id", event.NodeID.String()),
		logs.String("event_id", event.ID.String()),
		logs.String("event_type", event.Type),
	)
	logger.Info(message, fields...)

	return nil
}
