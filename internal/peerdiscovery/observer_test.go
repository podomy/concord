// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
)

// fakeMemberLister is a scripted memberLister for observer tests.
type fakeMemberLister struct {
	list []Node
	err  error
}

// Members returns the scripted list or error.
func (f *fakeMemberLister) Members() ([]Node, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.list, nil
}

// errInjectedAppend is the flaky journal's injected failure.
var errInjectedAppend = errors.New("injected append failure")

// flakyJournal fails Append while fail > 0, then delegates.
type flakyJournal struct {
	inner journal.Journal
	mu    sync.Mutex
	fail  int
}

// Append fails while armed, else delegates to the inner journal.
func (f *flakyJournal) Append(ctx context.Context, event journal.Event) error {
	f.mu.Lock()
	if f.fail > 0 {
		f.fail--
		f.mu.Unlock()
		return errInjectedAppend //nolint:wrapcheck // test sentinel, no wrap target
	}
	f.mu.Unlock()
	err := f.inner.Append(ctx, event)
	if err != nil {
		return fmt.Errorf("append via flaky journal: %w", err)
	}
	return nil
}

// countJournalLinesWithType counts journal file lines carrying
// the given event type string.
func countJournalLinesWithType(t *testing.T, path, eventType string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	count := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.Contains(line, `"type":"`+eventType+`"`) {
			count++
		}
	}
	return count
}

// openObserverJournal opens a real JSONL journal in a temp dir
// wrapped by a flakyJournal, and returns the wrapper plus the path.
func openObserverJournal(t *testing.T) (*flakyJournal, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j, err := journal.OpenJSONLPath(path)
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})
	return &flakyJournal{inner: j}, path
}

// A failed peer.seen record must not advance the baseline: the
// next poll retries the same edge and records it exactly once.
func TestPollPeerChangesRetriesFailedSeen(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fj, path := openObserverJournal(t)
	local := uuid.New()
	peer := Node{ID: uuid.New(), Address: netip.MustParseAddrPort("192.0.2.10:7946"), State: NodeStateAlive}
	lister := &fakeMemberLister{list: []Node{peer}}

	fj.mu.Lock()
	fj.fail = 1
	fj.mu.Unlock()
	next, err := pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, nil, map[uuid.UUID]Node{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; ok {
		t.Fatal("baseline advanced after failed peer.seen record")
	}

	next, err = pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, nil, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; !ok {
		t.Fatal("baseline did not advance after successful retry")
	}
	if got := countJournalLinesWithType(t, path, "peer.seen"); got != 1 {
		t.Fatalf("peer.seen lines = %d, want 1", got)
	}

	// Steady state records nothing more.
	if _, err := pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, nil, next); err != nil {
		t.Fatal(err)
	}
	if got := countJournalLinesWithType(t, path, "peer.seen"); got != 1 {
		t.Fatalf("peer.seen lines after steady poll = %d, want 1", got)
	}
}

// A failed peer.lost record keeps the vanished peer in the
// baseline so the loss retries next poll.
func TestPollPeerChangesRetriesFailedLost(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fj, path := openObserverJournal(t)
	local := uuid.New()
	peer := Node{ID: uuid.New(), Address: netip.MustParseAddrPort("192.0.2.10:7946"), State: NodeStateAlive}
	lister := &fakeMemberLister{list: nil}
	previous := map[uuid.UUID]Node{peer.ID: peer}

	fj.mu.Lock()
	fj.fail = 1
	fj.mu.Unlock()
	next, err := pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, nil, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; !ok {
		t.Fatal("baseline dropped peer after failed peer.lost record")
	}

	next, err = pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, nil, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; ok {
		t.Fatal("baseline kept peer after successful peer.lost retry")
	}
	if got := countJournalLinesWithType(t, path, "peer.lost"); got != 1 {
		t.Fatalf("peer.lost lines = %d, want 1", got)
	}
}

// failOnceView fails its first Apply, then succeeds, to model the
// append-succeeded / view-apply-failed window.
type failOnceView struct {
	mu     sync.Mutex
	failed bool
}

func (v *failOnceView) Apply(_ context.Context, _ journal.Event) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.failed {
		v.failed = true
		return errors.New("injected view apply failure") //nolint:wrapcheck // test sentinel, no wrap target
	}
	return nil
}

// Rebuild is a no-op for the observer retry test.
func (v *failOnceView) Rebuild(_ context.Context, _ journalreader.Reader) error {
	return nil
}

// When the journal append lands but a view apply fails, the retry
// must not duplicate the journal line: the deterministic edge ID
// lets the journal dedup the re-append while the view re-applies.
func TestPollPeerChangesViewFailureDoesNotDuplicateJournal(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fj, path := openObserverJournal(t)
	local := uuid.New()
	peer := Node{ID: uuid.New(), Address: netip.MustParseAddrPort("192.0.2.10:7946"), State: NodeStateAlive}
	lister := &fakeMemberLister{list: []Node{peer}}
	view := &failOnceView{}
	views := []journalview.View{view}

	next, err := pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, views, map[uuid.UUID]Node{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; ok {
		t.Fatal("baseline advanced after failed view apply")
	}
	if got := countJournalLinesWithType(t, path, "peer.seen"); got != 1 {
		t.Fatalf("peer.seen lines after first poll = %d, want 1 (append landed)", got)
	}

	next, err = pollPeerChanges(ctx, logs.NewNop(), local, lister, fj, views, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next[peer.ID]; !ok {
		t.Fatal("baseline did not advance after view retry succeeded")
	}
	if got := countJournalLinesWithType(t, path, "peer.seen"); got != 1 {
		t.Fatalf("peer.seen lines after retry = %d, want 1 (no duplicate journal line)", got)
	}
}
