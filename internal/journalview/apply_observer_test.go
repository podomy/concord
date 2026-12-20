// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/kvstore"
)

// failingView rejects every apply, to prove the observer stays quiet
// when views did not accept the event.
type failingView struct{}

// Apply always fails.
func (failingView) Apply(context.Context, journal.Event) error {
	return errors.New("apply refused") //nolint:wrapcheck // plain error, no wrap target
}

// Rebuild is a no-op: the fake holds no projected state.
func (failingView) Rebuild(context.Context, journalreader.Reader) error { return nil }

// applyObserverJournal opens a temp JSONL journal for observer tests.
func applyObserverJournal(t *testing.T) journal.Journal {
	t.Helper()
	j, err := journal.OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})
	return j
}

// assertApplyObserverCalls fails unless the observer count equals want.
func assertApplyObserverCalls(t *testing.T, seen *atomic.Int32, want int32, what string) {
	t.Helper()
	if got := seen.Load(); got != want {
		t.Fatalf("observer calls = %d, want %d (%s)", got, want, what)
	}
}

// The apply observer fires after a successful record (the path
// peersync relay applies take) and after local records, never on a
// failed apply, and stops firing after ClearApplyObserver. This tree
// also fires it once after a successful batch apply
// (RecordEventsSilent, the peersync pull path). Not parallel: the
// observer is package-global, and parallel tests in this package are
// suspended while a sequential test runs.
func TestApplyObserverFiresOnSuccessfulRecordOnly(t *testing.T) {
	ctx := context.Background()
	j := applyObserverJournal(t)

	var seen atomic.Int32
	SetApplyObserver(func(journal.Event) { seen.Add(1) })
	t.Cleanup(ClearApplyObserver)

	event := journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))
	if err := RecordEventSilent(ctx, j, nil, event); err != nil {
		t.Fatalf("record silent: %v", err)
	}
	assertApplyObserverCalls(t, &seen, 1, "after successful single apply")

	// Failed view apply: no signal.
	bad := journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))
	if err := RecordEventSilent(ctx, j, []View{failingView{}}, bad); err == nil {
		t.Fatal("expected apply error")
	}
	assertApplyObserverCalls(t, &seen, 1, "after failed single apply")

	// Batch success fires exactly once for the whole batch, not once
	// per event: peersync pulls land as batches and only need a wakeup.
	batch := []journal.Event{
		journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`)),
		journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`)),
	}
	if err := RecordEventsSilent(ctx, j, nil, batch); err != nil {
		t.Fatalf("record batch silent: %v", err)
	}
	assertApplyObserverCalls(t, &seen, 2, "after successful batch apply")

	// Failed batch apply: no signal.
	if err := RecordEventsSilent(ctx, j, []View{failingView{}}, batch); err == nil {
		t.Fatal("expected batch apply error")
	}
	assertApplyObserverCalls(t, &seen, 2, "after failed batch apply")

	// Empty batch applies nothing and fires nothing.
	if err := RecordEventsSilent(ctx, j, nil, nil); err != nil {
		t.Fatalf("record empty batch: %v", err)
	}
	assertApplyObserverCalls(t, &seen, 2, "after empty batch")

	// Cleared: no further signals on either path.
	ClearApplyObserver()
	if err := RecordEventSilent(ctx, j, nil, journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))); err != nil {
		t.Fatalf("record after clear: %v", err)
	}
	assertApplyObserverCalls(t, &seen, 2, "after clear, single record")
	if err := RecordEventsSilent(ctx, j, nil, batch); err != nil {
		t.Fatalf("batch after clear: %v", err)
	}
	assertApplyObserverCalls(t, &seen, 2, "after clear, batch record")
}

// ClearApplyObserverIf clears only the observer it is given: clearing
// with a replaced observer (A after B took over) leaves B registered and
// firing, clearing with the current observer (B) clears it, and a nil fn
// is a no-op. Not parallel: the observer is package-global.
func TestClearApplyObserverIfOnlyClearsMatchingObserver(t *testing.T) {
	ctx := context.Background()
	j := applyObserverJournal(t)

	var seenA atomic.Int32
	var seenB atomic.Int32
	fnA := func(journal.Event) { seenA.Add(1) }
	fnB := func(journal.Event) { seenB.Add(1) }
	SetApplyObserver(fnA)
	t.Cleanup(ClearApplyObserver)
	SetApplyObserver(fnB)

	ClearApplyObserverIf(nil)
	ClearApplyObserverIf(fnA)
	event := journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))
	if err := RecordEventSilent(ctx, j, nil, event); err != nil {
		t.Fatalf("record after clear-if A: %v", err)
	}
	assertApplyObserverCalls(t, &seenA, 0, "observer A after clear-if A while B registered")
	assertApplyObserverCalls(t, &seenB, 1, "observer B still registered after clear-if A")

	ClearApplyObserverIf(fnB)
	event = journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))
	if err := RecordEventSilent(ctx, j, nil, event); err != nil {
		t.Fatalf("record after clear-if B: %v", err)
	}
	assertApplyObserverCalls(t, &seenB, 1, "observer B after clear-if B")
}

// EventsByID applies last, after every other view. A failure there
// must signal nothing even though the earlier views accepted the
// event: the observer fires only after both phases succeed. The
// failure is a real EventsByID view over a closed store. Not
// parallel: the observer is package-global.
func TestApplyObserverDoesNotFireOnByIDPhaseFailure(t *testing.T) {
	ctx := context.Background()
	j := applyObserverJournal(t)

	var seen atomic.Int32
	SetApplyObserver(func(journal.Event) { seen.Add(1) })
	t.Cleanup(ClearApplyObserver)

	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Fatalf("close kv: %v", err)
		}
	})
	if err := kv.Close(); err != nil {
		t.Fatalf("close kv for byid failure: %v", err)
	}
	closedByID := NewEventsByID(kv)
	phase1 := &flakyView{}
	event := journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))
	if err := RecordEventSilent(ctx, j, []View{closedByID, phase1}, event); err == nil {
		t.Fatal("expected byid phase apply error")
	}
	if phase1.calls != 1 {
		t.Fatalf("phase-1 view calls = %d, want 1 (it ran before the byid phase failed)", phase1.calls)
	}
	assertApplyObserverCalls(t, &seen, 0, "after byid-phase failure")
}
