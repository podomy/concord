// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestJSONLAppendCancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	j, err := OpenJSONLPath(t.TempDir() + "/journal.jsonl")
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	event := NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))
	if err := j.Append(ctx, event); err == nil {
		t.Fatalf("expected append cancellation error")
	}
}

// Oversize lines fail at write time so one giant event can never brick
// every reboot: the reader caps lines at 10 MiB, the writer at 1 MiB.
func TestJSONLAppendRejectsOversize(t *testing.T) {
	t.Parallel()

	j, err := OpenJSONLPath(t.TempDir() + "/journal.jsonl")
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close journal: %v", err)
		}
	})

	big := make([]byte, maxEventBytes+1)
	for i := range big {
		big[i] = 'x'
	}
	event := NewEvent(uuid.New(), "test.big", json.RawMessage(`"`+string(big)+`"`))
	if err := j.Append(context.Background(), event); err == nil {
		t.Fatal("expected oversize append error")
	}
}

// mustJournalOK fails the test when err is non-nil.
func mustJournalOK(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// countLinesWithID counts journal lines carrying id.
func countLinesWithID(t *testing.T, path string, id uuid.UUID) int {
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
	return count
}

// Append is idempotent by event ID: a retry (the view-failure path
// in journalview) appends nothing twice, in one call, across batch
// calls, and after reopen (seeded set).
func TestJSONLAppendIdempotentByID(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j, err := OpenJSONLPath(path)
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}

	ctx := context.Background()
	event := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	other := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	mustJournalOK(t, j.Append(ctx, event), "append")
	mustJournalOK(t, j.Append(ctx, event), "retry append")
	mustJournalOK(t, j.AppendBatch(ctx, []Event{event, other, other}), "append batch")
	mustJournalOK(t, j.AppendBatch(ctx, []Event{event, other}), "retry batch")
	if got := countLinesWithID(t, path, event.ID); got != 1 {
		t.Fatalf("lines for event = %d, want 1", got)
	}
	if got := countLinesWithID(t, path, other.ID); got != 1 {
		t.Fatalf("lines for other = %d, want 1", got)
	}
	mustJournalOK(t, j.Close(), "close")

	// Reopen: the seeded set keeps deduping across restarts.
	j2, err := OpenJSONLPath(path)
	mustJournalOK(t, err, "reopen jsonl")
	t.Cleanup(func() {
		if err := j2.Close(); err != nil {
			t.Fatalf("close reopened: %v", err)
		}
	})
	mustJournalOK(t, j2.Append(ctx, event), "append after reopen")
	if got := countLinesWithID(t, path, event.ID); got != 1 {
		t.Fatalf("lines after reopen retry = %d, want 1", got)
	}
}

// Close is idempotent and concurrent-safe; appends after close fail.
func TestJSONLCloseIdempotentConcurrent(t *testing.T) {
	t.Parallel()

	j, err := OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := j.Close(); err != nil {
				t.Errorf("concurrent close: %v", err)
			}
		})
	}
	wg.Wait()
	if err := j.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	event := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	if err := j.Append(context.Background(), event); err == nil {
		t.Fatal("expected append-after-close error")
	}
	if err := j.AppendBatch(context.Background(), []Event{event}); err == nil {
		t.Fatal("expected batch-after-close error")
	}
}

// A torn final line (crash mid-write, no newline) is truncated at
// open: appending the same event afterwards lands exactly one whole
// line, the committed prefix still dedups, and every line parses.
func TestJSONLTornTailTruncatedAtOpen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	ctx := context.Background()
	committed := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	torn := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))

	j, err := OpenJSONLPath(path)
	mustJournalOK(t, err, "open jsonl")
	mustJournalOK(t, j.Append(ctx, committed), "append committed")
	mustJournalOK(t, j.Close(), "close")

	// Simulate a crash mid-write: half of torn's line, no newline.
	raw, err := json.Marshal(torn)
	mustJournalOK(t, err, "marshal torn")
	// #nosec G304: test path is the test's own temp dir.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	mustJournalOK(t, err, "open for torn write")
	_, err = f.Write(raw[:len(raw)/2])
	mustJournalOK(t, err, "write torn tail")
	mustJournalOK(t, f.Close(), "close torn writer")

	j2, err := OpenJSONLPath(path)
	mustJournalOK(t, err, "reopen after torn tail")
	t.Cleanup(func() {
		if err := j2.Close(); err != nil {
			t.Fatalf("close reopened: %v", err)
		}
	})
	// The torn event was never committed, so retrying it appends it
	// whole, exactly once; the committed event still dedups.
	mustJournalOK(t, j2.Append(ctx, torn), "append torn event after truncate")
	mustJournalOK(t, j2.Append(ctx, committed), "retry committed after truncate")
	if got := countLinesWithID(t, path, torn.ID); got != 1 {
		t.Fatalf("lines for torn event = %d, want 1", got)
	}
	if got := countLinesWithID(t, path, committed.ID); got != 1 {
		t.Fatalf("lines for committed event = %d, want 1", got)
	}
	// Every line in the file parses (no fused torn bytes).
	data, err := os.ReadFile(filepath.Clean(path))
	mustJournalOK(t, err, "read journal")
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line does not parse after truncate: %v: %q", err, line)
		}
	}
}

// Seeding caps one line at the reader's 10 MiB: an oversize line's
// ID is skipped (it cannot be a valid writer event) without
// unbounded allocation, while neighbouring valid events still seed
// and dedup, and the journal keeps accepting appends.
func TestJSONLSeedSkipsOversizeLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	ctx := context.Background()
	before := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	after := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	rawBefore, err := json.Marshal(before)
	mustJournalOK(t, err, "marshal before")
	rawAfter, err := json.Marshal(after)
	mustJournalOK(t, err, "marshal after")
	oversize := append([]byte(nil), rawBefore...)
	oversize = append(oversize, bytes.Repeat([]byte("x"), maxSeedLineBytes)...)
	content := bytes.Join([][]byte{rawBefore, oversize, rawAfter}, []byte("\n"))
	content = append(content, '\n')
	mustJournalOK(t, os.WriteFile(path, content, 0o600), "write seeded journal")

	j, err := OpenJSONLPath(path)
	mustJournalOK(t, err, "open with oversize line")
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	})
	mustJournalOK(t, j.Append(ctx, before), "retry before")
	mustJournalOK(t, j.Append(ctx, after), "retry after")
	if got := countLinesWithID(t, path, before.ID); got != 1 {
		t.Fatalf("lines for before = %d, want 1 (seeded)", got)
	}
	if got := countLinesWithID(t, path, after.ID); got != 1 {
		t.Fatalf("lines for after = %d, want 1 (seeded past oversize)", got)
	}
	fresh := NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
	mustJournalOK(t, j.Append(ctx, fresh), "append fresh")
	if got := countLinesWithID(t, path, fresh.ID); got != 1 {
		t.Fatalf("lines for fresh = %d, want 1", got)
	}
}

// An empty batch on a closed journal is an error, like any other
// append after close; on an open journal it stays a no-op.
func TestJSONLAppendBatchEmptyOnClosed(t *testing.T) {
	t.Parallel()

	j, err := OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	mustJournalOK(t, err, "open")
	mustJournalOK(t, j.AppendBatch(context.Background(), nil), "empty batch on open journal")
	mustJournalOK(t, j.Close(), "close")
	if err := j.AppendBatch(context.Background(), nil); err == nil {
		t.Fatal("empty batch on closed journal: want error, got nil")
	}
}

// A failed Close does not mark the journal closed, so the caller
// can retry instead of the handle wedging marked-closed.
func TestJSONLCloseFailureRetryable(t *testing.T) {
	t.Parallel()

	j, err := OpenJSONLPath(filepath.Join(t.TempDir(), "journal.jsonl"))
	mustJournalOK(t, err, "open")
	// Break the underlying handle so the first Close fails.
	mustJournalOK(t, j.file.Close(), "break underlying file")
	if err := j.Close(); err == nil {
		t.Fatal("close of broken file: want error, got nil")
	}
	if j.closed {
		t.Fatal("journal marked closed after failed Close; retry would wedge")
	}
}
