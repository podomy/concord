// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//nolint:dupl // Projection tests intentionally keep view-specific setup and assertions local.
package journalview

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
)

func TestEventsByTypeGet(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	event := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply event: %v", err)
	}

	got, err := view.Get(ctx, event.Type, event.ID)
	if err != nil {
		t.Fatalf("get event: %v", err)
	}
	if got == nil {
		t.Fatalf("expected event got nil")
	}
	if got.Type != event.Type {
		t.Fatalf("expected event type %s, got %s", event.Type, got.Type)
	}
	if got.ID != event.ID {
		t.Fatalf("expected event ID %s, got %s", event.ID, got.ID)
	}
}

func TestEventsByTypeApplyCancelledContext(t *testing.T) {
	t.Parallel()

	ctx := cancelledContext()
	kv := testKVStore(t)
	view := NewEventsByType(kv)
	event := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err == nil {
		t.Fatalf("expected apply cancellation error")
	}
}

func TestEventsByTypeGetCancelledContext(t *testing.T) {
	t.Parallel()

	ctx := cancelledContext()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	if _, err := view.Get(ctx, "node.started", uuid.New()); err == nil {
		t.Fatalf("expected get cancellation error")
	}
}

func TestEventsByTypeGetMissingBucket(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	got, err := view.Get(ctx, "node.started", uuid.New())
	if err != nil {
		t.Fatalf("get event: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil event, got %v", got)
	}
}

func TestEventsByTypeGetMissingKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)
	event := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply event: %v", err)
	}

	got, err := view.Get(ctx, event.Type, uuid.New())
	if err != nil {
		t.Fatalf("get event: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil event, got %v", got)
	}
}

func TestEventsByTypeList(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	eventType := "node.started"
	event1 := journal.NewEvent(uuid.New(), eventType, json.RawMessage(`{}`))
	event2 := journal.NewEvent(uuid.New(), eventType, json.RawMessage(`{}`))
	event3 := journal.NewEvent(uuid.New(), "node.restarting", json.RawMessage(`{}`))
	sampleJournalEvents := []journal.Event{}
	sampleJournalEvents = append(sampleJournalEvents, event1)
	sampleJournalEvents = append(sampleJournalEvents, event2)
	sampleJournalEvents = append(sampleJournalEvents, event3)
	for _, sampleEvent := range sampleJournalEvents {
		err := view.Apply(ctx, sampleEvent)
		if err != nil {
			t.Fatalf("view apply: %v", err)
		}
	}

	// This is the journal list we expect after doing view.List
	// it won't contain the event3.
	expectedJournalEvents := []journal.Event{}
	expectedJournalEvents = append(expectedJournalEvents, event1)
	expectedJournalEvents = append(expectedJournalEvents, event2)

	journalEvents, err := view.List(ctx, eventType)
	if err != nil {
		t.Fatalf("view list: %v", err)
	}
	sortEventsByTimestamp := func(events []journal.Event) {
		sort.Slice(events, func(i, j int) bool { return events[i].Timestamp.After(events[j].Timestamp) })
	}
	// We compare the journals exactly, and before comparing them we sort them
	// in order, because bbolt cursor returns the events in unordered slice.
	// If we don't order both we get an error of the slices not matching.
	sortEventsByTimestamp(expectedJournalEvents)
	sortEventsByTimestamp(journalEvents)
	if !reflect.DeepEqual(expectedJournalEvents, journalEvents) {
		t.Fatalf("events mismatch: want %#v got %#v", expectedJournalEvents, journalEvents)
	}
}

func TestEventsByTypeListCancelledContext(t *testing.T) {
	t.Parallel()

	ctx := cancelledContext()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	if _, err := view.List(ctx, "node.started"); err == nil {
		t.Fatalf("expected list cancellation error")
	}
}

func TestEventsByTypeListMissingBucket(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)

	journalEvents, err := view.List(ctx, "node.started")
	if err != nil {
		t.Fatalf("view list: %v", err)
	}
	if len(journalEvents) != 0 {
		t.Fatalf("expected no events, got %d", len(journalEvents))
	}
}

func TestEventsByTypeListMissingKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewEventsByType(kv)
	event := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply event: %v", err)
	}

	journalEvents, err := view.List(ctx, "node.running")
	if err != nil {
		t.Fatalf("view list: %v", err)
	}
	if len(journalEvents) != 0 {
		t.Fatalf("expected no events, got %d", len(journalEvents))
	}
}

// A pre-validation poison row (NUL inside the type) already in the
// journal must not brick Rebuild: replay skips it, the good events
// around it land, List never returns it, and the record path
// (Apply) still rejects the same type loudly.
func TestEventsByTypeRebuildSkipsPoisonType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	good1 := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))
	poison := journal.NewEvent(uuid.New(), "node\x00startedjunk", json.RawMessage(`{}`))
	good2 := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	path := writeEventsJournal(t, []journal.Event{good1, poison, good2})
	jr, err := journalreader.OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := jr.Close(); err != nil {
			t.Fatalf("close reader: %v", err)
		}
	}()

	kv := testKVStore(t)
	view := NewEventsByType(kv)
	if err := view.Rebuild(ctx, jr); err != nil {
		t.Fatalf("rebuild with poison row: %v", err)
	}
	listed, err := view.List(ctx, "node.started")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 {
		t.Fatalf("listed good events = %d (%v), want 2", len(listed), listed)
	}
	for _, ev := range listed {
		if ev.ID == poison.ID {
			t.Fatal("poison row leaked into List")
		}
	}
	prefixListed, err := view.List(ctx, "node")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range prefixListed {
		if ev.ID == poison.ID {
			t.Fatal("poison row leaked into prefix List")
		}
	}
	// The record path still rejects the invalid type.
	if err := view.Apply(ctx, poison); err == nil {
		t.Fatal("Apply accepted a NUL type; record path must reject")
	}
}

// writeEventsJournal marshals events as JSON lines into a temp
// journal file and returns its path.
func writeEventsJournal(t *testing.T, events []journal.Event) string {
	t.Helper()
	lines := make([][]byte, 0, len(events))
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, raw)
	}
	content := bytes.Join(lines, []byte("\n"))
	content = append(content, '\n')
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
