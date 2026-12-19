// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/kvstore"
)

func TestRecordEventUnknownType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	j, err := journal.OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err = j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Fatalf("close kv: %v", err)
		}
	})

	// Unknown types record: the journal stays complete regardless of
	// reader version. Typed views skip them; the generic indexes keep
	// their bytes.
	event := journal.NewEvent(uuid.New(), "node started", json.RawMessage(`{}`))

	eventsByID := NewEventsByID(kv)
	eventsByNode := NewEventsByNode(kv)
	eventsByType := NewEventsByType(kv)
	views := []View{eventsByID, eventsByNode, eventsByType}

	if err := RecordEvent(ctx, j, views, event); err != nil {
		t.Fatalf("record event: %v", err)
	}
	requireRecordedEvent(t, ctx, eventsByID, eventsByNode, eventsByType, event)
}

// A known type with a malformed payload fails before the journal append,
// so producer bugs surface at write time instead of diverging views.
func TestRecordEventRejectsMalformedKnownPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	j, err := journal.OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err = j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	event := journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, json.RawMessage(`[1,2]`))
	if err := RecordEvent(ctx, j, nil, event); err == nil {
		t.Fatal("expected payload validation error")
	}
}

func TestRecordEventCancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	j, err := journal.OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	if err := RecordEvent(ctx, j, nil, journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))); err == nil {
		t.Fatalf("expected record event cancellation error")
	}
}

// errFlakyView is the flaky test view's one-shot failure.
var errFlakyView = errors.New("flaky view failure")

// flakyView fails its first Apply, then succeeds.
type flakyView struct {
	calls     int
	failFirst bool
}

// Apply records the call and fails once when armed.
func (v *flakyView) Apply(_ context.Context, _ journal.Event) error {
	v.calls++
	if v.failFirst {
		v.failFirst = false
		return errFlakyView //nolint:wrapcheck // test sentinel, no wrap target
	}
	return nil
}

// Rebuild is a no-op: the fake holds no projected state.
func (v *flakyView) Rebuild(_ context.Context, _ journalreader.Reader) error {
	return nil
}

// A view failure must not record the EventsByID index: peersync
// dedups retries through that index, so recording it while another
// view failed would skip the batch on retry and wedge the failed
// view permanently. ByID applies last, after every other view.
func TestRecordEventsSilentByIDLastOnViewFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	journalPath := filepath.Join(t.TempDir(), "journal.jsonl")
	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err = j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		if err = kv.Close(); err != nil {
			t.Fatalf("close kv: %v", err)
		}
	})

	byID := NewEventsByID(kv)
	flaky := &flakyView{failFirst: true}
	// ByID first in the slice proves ordering, not slice position,
	// decides when it is recorded.
	views := []View{byID, flaky}
	event := journal.NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))

	err = RecordEventsSilent(ctx, j, views, []journal.Event{event})
	if err == nil {
		t.Fatal("expected error from failing view")
	}
	got, err := byID.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("byID get after failure: %v", err)
	}
	if got != nil {
		t.Fatal("ByID recorded despite view failure; retry would skip the batch")
	}

	if err := RecordEventsSilent(ctx, j, views, []journal.Event{event}); err != nil {
		t.Fatalf("retry record: %v", err)
	}
	if flaky.calls != 2 {
		t.Fatalf("flaky view calls = %d, want 2 (failed apply plus retry)", flaky.calls)
	}
	got, err = byID.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("byID get after retry: %v", err)
	}
	if got == nil {
		t.Fatal("ByID missing after successful retry")
	}

	// Regression: the failed first attempt appended the batch, so
	// the retry must not append it again. Exactly one journal line
	// per event after failure plus retry.
	assertJournalLinesForID(t, journalPath, event.ID, 1)
}

// assertJournalLinesForID fails unless exactly want lines in the
// journal file carry id.
func assertJournalLinesForID(t *testing.T, path string, id uuid.UUID, want int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	count := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		var probe struct {
			ID uuid.UUID `json:"id"`
		}
		if err := json.Unmarshal([]byte(line), &probe); err == nil && probe.ID == id {
			count++
		}
	}
	if count != want {
		t.Fatalf("journal lines for %s = %d, want %d", id, count, want)
	}
}

// Types carrying NUL or control characters are rejected at record
// time: the by-type index keys on type + NUL + ID, so an embedded
// NUL would let List("a") leak an "a\x00junk" event.
func TestRecordRejectsControlCharType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	journalPath := filepath.Join(t.TempDir(), "journal.jsonl")
	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})
	kv, err := kvstore.OpenDBPath(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() {
		if err := kv.Close(); err != nil {
			t.Fatalf("close kv: %v", err)
		}
	})
	byType := NewEventsByType(kv)

	for _, typ := range []string{"a\x00junk", "a\nb", "a\tb\x7f", ""} {
		event := journal.NewEvent(uuid.New(), typ, json.RawMessage(`{}`))
		if err := RecordEventSilent(ctx, j, []View{byType}, event); err == nil {
			t.Fatalf("record type %q succeeded, want rejection", typ)
		}
		if err := RecordEventsSilent(ctx, j, []View{byType}, []journal.Event{event}); err == nil {
			t.Fatalf("batch record type %q succeeded, want rejection", typ)
		}
		if err := byType.Apply(ctx, event); err == nil {
			t.Fatalf("byType apply type %q succeeded, want rejection", typ)
		}
	}

	got, err := byType.List(ctx, "a")
	if err != nil {
		t.Fatalf("list a: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("List(a) leaked %d events, want 0: %v", len(got), got)
	}
	assertJournalLinesForID(t, journalPath, uuid.Nil, 0)
}

func requireRecordedEvent(
	t *testing.T,
	ctx context.Context,
	eventsByID *EventsByID,
	eventsByNode *EventsByNode,
	eventsByType *EventsByType,
	event journal.Event,
) {
	t.Helper()

	gotByID, err := eventsByID.Get(ctx, event.ID)
	if err != nil {
		t.Fatalf("get event by id: %v", err)
	}
	if gotByID == nil {
		t.Fatalf("expected event by id got nil")
	}
	if gotByID.ID != event.ID {
		t.Fatalf("expected event ID %s, got %s", event.ID, gotByID.ID)
	}

	gotByNode, err := eventsByNode.Get(ctx, event.NodeID, event.ID)
	if err != nil {
		t.Fatalf("get event by node: %v", err)
	}
	if gotByNode == nil {
		t.Fatalf("expected event by node got nil")
	}
	if gotByNode.ID != event.ID {
		t.Fatalf("expected event ID %s, got %s", event.ID, gotByNode.ID)
	}

	gotByType, err := eventsByType.Get(ctx, event.Type, event.ID)
	if err != nil {
		t.Fatalf("get event by type: %v", err)
	}
	if gotByType == nil {
		t.Fatalf("expected event by type got nil")
	}
	if gotByType.ID != event.ID {
		t.Fatalf("expected event ID %s, got %s", event.ID, gotByType.ID)
	}
}
