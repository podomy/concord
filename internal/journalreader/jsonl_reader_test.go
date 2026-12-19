// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalreader

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestJSONLReaderReadCancelledContext(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := reader.Read(ctx); err == nil {
		t.Fatalf("expected read cancellation error")
	}
}

func TestJSONLReaderInvalidJSON(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("not-json\n"), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	if _, err := reader.Read(context.Background()); err == nil {
		t.Fatalf("expected invalid JSON error")
	}
}

// ReadWithOffset reports increasing line start offsets, and SeekTo re-reads
// from a reported offset.
func TestJSONLReaderOffsetsAndSeek(t *testing.T) {
	t.Parallel()
	runOffsetsAndSeek(t, "\n")
}

// CRLF line endings keep offsets exact: the CR counts as a consumed
// byte, so the second line starts after line1 plus CRLF, and seeking
// there re-reads the same event.
func TestJSONLReaderCRLFOffsets(t *testing.T) {
	t.Parallel()
	runOffsetsAndSeek(t, "\r\n")
}

// runOffsetsAndSeek exercises offset reporting and seek-back for one
// line ending style.
func runOffsetsAndSeek(t *testing.T, ending string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	line1, line2 := `{"a":1}`, `{"b":22}`
	if err := os.WriteFile(path, []byte(line1+ending+line2+ending), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	ctx := context.Background()
	mustReadOffset(t, reader, ctx, 0)
	off2 := mustReadOffset(t, reader, ctx, int64(len(line1)+len(ending)))
	mustReadEOF(t, reader, ctx)

	if err := reader.SeekTo(off2); err != nil {
		t.Fatalf("seek: %v", err)
	}
	if got := mustReadOffset(t, reader, ctx, off2); got != off2 {
		t.Fatalf("offset after seek = %d, want %d", got, off2)
	}
}

// mustReadOffset reads one event and checks its start offset.
func mustReadOffset(t *testing.T, reader *JSONLReader, ctx context.Context, want int64) int64 {
	t.Helper()
	event, off, err := reader.ReadWithOffset(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	if off != want {
		t.Fatalf("offset = %d, want %d", off, want)
	}
	return off
}

// mustReadEOF reads past the end and expects EOF.
func mustReadEOF(t *testing.T, reader *JSONLReader, ctx context.Context) {
	t.Helper()
	_, _, err := reader.ReadWithOffset(ctx)
	if err == nil {
		t.Fatal("expected EOF")
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

// Lines far past the 64KB scanner default still read: one oversized
// payload must not break the reader.
func TestJSONLReaderLargeLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	big := `{"data":"` + strings.Repeat("x", 200*1024) + `"}`
	if err := os.WriteFile(path, []byte(big+"\n"), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	if off := mustReadOffset(t, reader, context.Background(), 0); off != 0 {
		t.Fatalf("offset = %d, want 0", off)
	}
	mustReadEOF(t, reader, context.Background())
}

// A crash-torn tail (valid lines plus a partial line without its
// newline) reads the committed prefix and then reports EOF: at most the
// in-flight line is lost, the rebuild continues.
func TestJSONLReaderTornTailReadsPrefix(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	line := `{"id":"11111111-1111-1111-1111-111111111111","type":"t","node_id":"22222222-2222-2222-2222-222222222222","timestamp":"2026-10-09T10:00:00Z","payload":{}}`
	content := line + "\n" + `{"id":"3333`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	ctx := context.Background()
	mustReadOffset(t, reader, ctx, 0)
	mustReadEOF(t, reader, ctx)
}

// A corrupt line in the middle of the file still errors loudly: only
// the unterminated tail is dropped, history is never skipped silently.
func TestJSONLReaderMidFileCorruptionErrors(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	line := `{"a":1}`
	content := "not-json\n" + line + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	})

	if _, _, err := reader.ReadWithOffset(context.Background()); err == nil {
		t.Fatal("expected error for mid-file corruption")
	}
}

// A corrupt final line WITH its newline landed whole, so it errors
// loudly instead of being silently dropped as a torn tail. Only an
// unterminated tail may be dropped.
func TestJSONLReaderTerminatedCorruptTailErrors(t *testing.T) {
	t.Parallel()

	for _, ending := range []string{"\n", "\r\n"} {
		path := filepath.Join(t.TempDir(), "journal.jsonl")
		line := `{"a":1}`
		content := line + ending + "not-json" + ending
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write journal: %v", err)
		}

		reader, err := OpenJSONLReaderPath(path)
		if err != nil {
			t.Fatalf("open journal reader: %v", err)
		}

		ctx := context.Background()
		mustReadOffset(t, reader, ctx, 0)
		_, _, readErr := reader.ReadWithOffset(ctx)
		if readErr == nil {
			t.Fatalf("ending %q: expected error for terminated corrupt tail, got nil", ending)
		}
		if errors.Is(readErr, io.EOF) {
			t.Fatalf("ending %q: terminated corrupt tail reported EOF, want loud error: %v", ending, readErr)
		}
		if err := reader.Close(); err != nil {
			t.Fatalf("close journal reader: %v", err)
		}
	}
}

// Close is idempotent and concurrent-safe; reads and seeks after
// close fail instead of touching a closed file.
func TestJSONLReaderCloseIdempotentConcurrent(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := reader.Close(); err != nil {
				t.Errorf("concurrent close: %v", err)
			}
		})
	}
	wg.Wait()
	if err := reader.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := reader.Read(context.Background()); err == nil {
		t.Fatal("expected read-after-close error")
	}
	if err := reader.SeekTo(0); err == nil {
		t.Fatal("expected seek-after-close error")
	}
}

// A failed Close does not mark the reader closed, so the caller
// can retry instead of the handle wedging marked-closed while the
// file is actually still open. Mirrors the journal JSONL seam: no
// close-func injection needed, break the underlying handle first.
func TestJSONLReaderCloseFailureRetryable(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	reader, err := OpenJSONLReaderPath(path)
	if err != nil {
		t.Fatalf("open journal reader: %v", err)
	}
	// Break the underlying handle so the first Close fails.
	if err := reader.file.Close(); err != nil {
		t.Fatalf("break underlying file: %v", err)
	}
	if err := reader.Close(); err == nil {
		t.Fatal("close of broken file: want error, got nil")
	}
	if reader.closed {
		t.Fatal("reader marked closed after failed Close; retry would wedge")
	}
	// A retry still attempts the close (and still fails on the
	// broken handle) instead of reporting a wedged nil success.
	if err := reader.Close(); err == nil {
		t.Fatal("retry close of broken file: want error, got nil")
	}
}
