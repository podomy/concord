// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/workload"
)

// A nil byID index fails loudly instead of panicking, and
// records nothing.
func TestApplyEventsNilByID(t *testing.T) {
	t.Parallel()

	j := &memJournal{}
	ev := journal.NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	n, err := ApplyEvents(context.Background(), j, nil, nil, []journal.Event{ev})
	if err == nil {
		t.Fatal("expected error for nil byID index")
	}
	if n != 0 || len(j.events) != 0 {
		t.Fatalf("nil byID apply: n=%d len=%d, want nothing recorded", n, len(j.events))
	}
}

// ApplyEvents skips ids already in the index and records new ones once.
func TestApplyEventsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	id := uuid.New()
	ev := journal.NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	ev.ID = id

	j := &memJournal{}
	idx := &journalIndex{j: j}
	views := []journalview.View{&countingView{}}

	n, err := ApplyEvents(ctx, j, views, idx, []journal.Event{ev})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(j.events) != 1 {
		t.Fatalf("first apply: n=%d len=%d", n, len(j.events))
	}

	n, err = ApplyEvents(ctx, j, views, idx, []journal.Event{ev})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(j.events) != 1 {
		t.Fatalf("second apply should no-op: n=%d len=%d", n, len(j.events))
	}
}

// Mix of known and new events in one page.
func TestApplyEventsSkipsKnownKeepsNew(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	knownID := uuid.New()
	newID := uuid.New()
	known := journal.NewEvent(uuid.New(), "known", json.RawMessage(`{}`))
	known.ID = knownID
	fresh := journal.NewEvent(uuid.New(), "fresh", json.RawMessage(`{}`))
	fresh.ID = newID

	j := &memJournal{events: []journal.Event{known}}
	idx := &journalIndex{j: j}

	n, err := ApplyEvents(ctx, j, nil, idx, []journal.Event{known, fresh})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(j.events) != 2 || j.events[1].ID != newID {
		t.Fatalf("n=%d events=%v", n, j.events)
	}
}

// journalIndex treats memJournal contents as the local event index.
type journalIndex struct {
	j *memJournal
}

func (m *journalIndex) Get(_ context.Context, id uuid.UUID) (*journal.Event, error) {
	for i := range m.j.events {
		if m.j.events[i].ID == id {
			return &m.j.events[i], nil
		}
	}
	return nil, nil
}

type memJournal struct {
	events []journal.Event
}

func (m *memJournal) Append(_ context.Context, event journal.Event) error {
	m.events = append(m.events, event)
	return nil
}

type countingView struct {
	n int
}

func (c *countingView) Apply(context.Context, journal.Event) error {
	c.n++
	return nil
}

func (c *countingView) Rebuild(context.Context, journalreader.Reader) error {
	return nil
}

// Shape-invalid known payloads skip instead of wedging the cursor:
// the page advances past poison instead of retrying it forever.
func TestApplyEventsSkipsPoisonShape(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	kv, err := kvstore.OpenDBPath(dir + "/test.db")
	if err != nil {
		t.Fatalf("open kv: %v", err)
	}
	t.Cleanup(func() { _ = kv.Close() }) //nolint:errcheck // best-effort test cleanup
	j, err := journal.OpenJSONLPath(dir + "/journal.jsonl")
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	t.Cleanup(func() { _ = j.Close() }) //nolint:errcheck // best-effort test cleanup
	views := []journalview.View{journalview.NewWorkloads(kv)}
	byID := journalview.NewEventsByID(kv)

	poison := journal.Event{
		ID:      uuid.New(),
		Type:    journalview.EventTypePeerKeyPinned,
		NodeID:  uuid.New(),
		Payload: json.RawMessage(`{"node_id":"00000000-0000-0000-0000-000000000000"}`),
	}
	goodSpec := workload.Spec{ID: uuid.New(), Image: "x"}
	goodBytes, err := json.Marshal(goodSpec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	good := journal.Event{
		ID:      uuid.New(),
		Type:    journalview.EventTypeWorkloadSpec,
		NodeID:  uuid.New(),
		Payload: goodBytes,
	}
	applied, err := ApplyEvents(ctx, j, views, byID, []journal.Event{poison, good})
	if err != nil {
		t.Fatalf("apply with poison: %v", err)
	}
	if applied != 1 {
		t.Fatalf("applied = %d, want 1 (poison skipped)", applied)
	}
}
