// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"
)

// JSONL is an append-only journal file with one JSON event per line.
// Append is idempotent by event ID: an event whose non-nil ID is
// already in the file (seeded at open, then tracked in memory) is
// skipped with a nil error, so a caller retry after a partial
// failure (for example a view apply that failed after the append
// landed) never duplicates journal lines.
//
// Memory bound: the seen set holds one entry per distinct event ID
// ever journalled in this file, so resident memory is O(events) in
// journal size (a 16-byte UUID per entry plus map overhead). Exact
// dedup requires remembering every ID; a probabilistic filter could
// false-positive and drop a legitimate event, so exactness stays.
// The bound is therefore the journal itself: operators rotate or
// archive journal.jsonl (see docs/trail.md), which resets the set on
// the next open to the archived file's contents.
type JSONL struct {
	file   *os.File
	mu     sync.Mutex
	seen   map[uuid.UUID]struct{}
	closed bool
}

// maxEventBytes caps one journal line. The reader accepts up to 10 MiB,
// but anything past 1 MiB is a producer bug: sync already caps payloads
// there, so the local write path stays at least as strict and one giant
// line can never brick every reboot.
const maxEventBytes = 1 << 20

// Append marshals the event and appends it as a JSON line to the journal file.
// It is idempotent by event ID: an already-journalled event
// (including one seeded at open after a restart) appends nothing
// and returns nil. It checks for context cancellation before
// acquiring the write lock.
// Each append ends with one newline and an fsync, so a crash can leave
// at most one torn final line without its newline. Readers drop that
// partial tail and report EOF, so the committed prefix always rebuilds
// and at most the in-flight line is lost.
func (j *JSONL) Append(ctx context.Context, event Event) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("append cancelled: %w", ctx.Err())
	default:
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed {
		return fmt.Errorf("append to closed journal") //nolint:perfsprint // plain error, no wrap target
	}
	if event.ID != uuid.Nil && j.hasSeenLocked(event.ID) {
		return nil
	}

	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal journal event: %w", err)
	}
	if len(data) > maxEventBytes {
		return fmt.Errorf("journal event exceeds %d bytes: %d", maxEventBytes, len(data))
	}

	_, err = j.file.Write(append(data, '\n'))
	if err != nil {
		return fmt.Errorf("write journal event: %w", err)
	}
	// The line landed; mark it before Sync so a sync failure still
	// dedups the caller's retry (the bytes are in the file).
	j.markSeenLocked(event)

	err = j.file.Sync()
	if err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}

	return nil
}

// freshEventsLocked filters events to those not yet journalled
// and not repeated within the batch. Nil-ID events always pass
// (they never dedup). The caller must hold j.mu.
func (j *JSONL) freshEventsLocked(events []Event) []Event {
	fresh := make([]Event, 0, len(events))
	inBatch := make(map[uuid.UUID]struct{}, len(events))
	for _, event := range events {
		if event.ID != uuid.Nil {
			if j.hasSeenLocked(event.ID) {
				continue
			}
			_, dup := inBatch[event.ID]
			if dup {
				continue
			}
			inBatch[event.ID] = struct{}{}
		}
		fresh = append(fresh, event)
	}
	return fresh
}

// encodeBatch marshals events as joined JSON lines for one
// write. The size cap matches Append per line.
func encodeBatch(events []Event) ([]byte, error) {
	var buf bytes.Buffer
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil {
			return nil, fmt.Errorf("marshal journal event: %w", err)
		}
		if len(data) > maxEventBytes {
			return nil, fmt.Errorf("journal event exceeds %d bytes: %d", maxEventBytes, len(data))
		}
		_, err = buf.Write(data)
		if err != nil {
			return nil, fmt.Errorf("marshal journal events: %w", err)
		}
		err = buf.WriteByte('\n')
		if err != nil {
			return nil, fmt.Errorf("marshal journal events: %w", err)
		}
	}
	return buf.Bytes(), nil
}

// hasSeenLocked reports whether id was already journalled. The
// caller must hold j.mu.
func (j *JSONL) hasSeenLocked(id uuid.UUID) bool {
	if j.seen == nil {
		return false
	}
	_, ok := j.seen[id]
	return ok
}

// markSeenLocked records event's ID as journalled. Nil IDs never
// dedup: every nil-ID append stays independent. The caller must
// hold j.mu.
func (j *JSONL) markSeenLocked(event Event) {
	if event.ID == uuid.Nil {
		return
	}
	if j.seen == nil {
		j.seen = make(map[uuid.UUID]struct{})
	}
	j.seen[event.ID] = struct{}{}
}

// AppendBatch marshals and appends every event as one joined write
// with a single fsync. A crash mid-write can still tear only the
// final line (prefix lines are complete), which readers drop.
// Idempotent by event ID like Append: already-journalled events
// (prior calls, seeded state, or earlier in this batch) are skipped.
func (j *JSONL) AppendBatch(ctx context.Context, events []Event) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("append cancelled: %w", ctx.Err())
	default:
	}
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed {
		return fmt.Errorf("append to closed journal") //nolint:perfsprint // plain error, no wrap target
	}
	if len(events) == 0 {
		return nil
	}

	// Idempotency: skip events already journalled (previous calls
	// or earlier in this batch) so a view-failure retry of the whole
	// batch appends nothing twice.
	fresh := j.freshEventsLocked(events)
	if len(fresh) == 0 {
		return nil
	}

	buf, err := encodeBatch(fresh)
	if err != nil {
		return err
	}

	_, err = j.file.Write(buf)
	if err != nil {
		return fmt.Errorf("write journal events: %w", err)
	}
	for _, event := range fresh {
		j.markSeenLocked(event)
	}
	err = j.file.Sync()
	if err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}
	return nil
}

// Close closes the underlying journal file. It is idempotent and
// safe for concurrent callers: the first successful call closes the
// file and later calls return nil. The closed flag is set only
// after the file closes successfully, so a failed first Close
// stays retryable instead of wedging the handle marked-closed.
// Appends after a successful Close fail.
func (j *JSONL) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed {
		return nil
	}
	err := j.file.Close()
	if err != nil {
		return fmt.Errorf("close journal: %w", err)
	}
	j.closed = true

	return nil
}

// maxSeedLineBytes caps one line read while seeding at open. It
// mirrors the reader's 10 MiB cap: a longer line cannot be a valid
// event (the writer caps at 1 MiB), so seeding skips its ID and
// discards its fragments instead of allocating without bound on a
// corrupt or hostile file. The rebuild reader still reports such a
// line loudly; seeding only refuses to grow memory over it.
const maxSeedLineBytes = 10 * 1024 * 1024

// lastNewlineOffset returns the offset of the last newline byte in
// the first size bytes of file, or -1 when there is none. It scans
// backwards in bounded chunks so a huge journal costs one chunk of
// memory, not the whole file.
func lastNewlineOffset(file *os.File, size int64) (int64, error) {
	buf := make([]byte, 32*1024)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		n, rerr := file.ReadAt(buf[:end-start], start)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return -1, fmt.Errorf("scan journal for torn tail: %w", rerr)
		}
		if n == 0 {
			return -1, nil
		}
		idx := bytes.LastIndexByte(buf[:n], '\n')
		if idx >= 0 {
			return start + int64(idx), nil
		}
		end = start
	}
	return -1, nil
}

// truncateTornTail drops an unterminated final line at open. A
// successful Append writes its whole line plus newline in one
// Write, so bytes past the last newline were never committed: a
// crash can leave only that partial tail, and appending after it
// would fuse the next event onto the torn bytes and brick every
// rebuild. Truncating to just after the last newline (zero when
// the file holds no newline at all) keeps exactly the committed
// prefix. The truncation is fsynced before open returns.
func truncateTornTail(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat journal: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return nil
	}
	last, err := lastNewlineOffset(file, size)
	if err != nil {
		return err
	}
	if last == size-1 {
		return nil
	}
	keep := int64(0)
	if last >= 0 {
		keep = last + 1
	}
	err = file.Truncate(keep)
	if err != nil {
		return fmt.Errorf("truncate journal file: %w", err)
	}
	err = file.Sync()
	if err != nil {
		return fmt.Errorf("sync truncated journal: %w", err)
	}
	return nil
}

// seedEventIDs reads file from the start and collects every
// parseable event ID from complete (newline-terminated, within
// the seed cap) lines, so reopened journals dedup retries of
// events appended before a restart. Unparseable or oversize lines
// are skipped: their IDs were never committed as valid events
// (the rebuild path reports such corruption loudly). An
// unterminated final line is not seeded; open truncates it before
// seeding, so this is defensive only.
func seedEventIDs(file *os.File) (map[uuid.UUID]struct{}, error) {
	seen := make(map[uuid.UUID]struct{})
	_, err := file.Seek(0, io.SeekStart)
	if err != nil {
		return nil, fmt.Errorf("seek journal for seeding: %w", err)
	}
	reader := bufio.NewReaderSize(file, 64*1024)
	var line []byte
	oversize := false
	for {
		frag, rerr := reader.ReadSlice('\n')
		line, oversize = appendSeedFragment(line, frag, oversize)
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return seen, nil
			}
			return nil, fmt.Errorf("seed journal ids: %w", rerr)
		}
		if !oversize {
			id, ok := seedLineID(line)
			if ok {
				seen[id] = struct{}{}
			}
		}
		line = line[:0]
		oversize = false
	}
}

// appendSeedFragment folds one read fragment into the line being
// seeded. Past maxSeedLineBytes the line is dropped (oversize)
// and later fragments are discarded until its newline.
func appendSeedFragment(line, frag []byte, oversize bool) ([]byte, bool) {
	if len(frag) == 0 || oversize {
		return line, oversize
	}
	if len(line)+len(frag) > maxSeedLineBytes {
		return nil, true
	}
	return append(line, frag...), false
}

// seedLineID extracts the event ID from one journal line. It
// reports false for blank, torn, or corrupt lines.
func seedLineID(line []byte) (uuid.UUID, bool) {
	var probe struct {
		ID uuid.UUID `json:"id"`
	}
	err := json.Unmarshal(line, &probe)
	if err != nil || probe.ID == uuid.Nil {
		return uuid.Nil, false
	}
	return probe.ID, true
}

// openJSONLAt opens path for append, truncating any torn tail and
// seeding the dedup set from the committed prefix.
func openJSONLAt(path string) (*JSONL, error) {
	// #nosec G304: journal paths are local runtime configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open journal file: %w", err)
	}
	err = truncateTornTail(file)
	if err != nil {
		_ = file.Close() //nolint:errcheck // secondary to the truncate error
		return nil, fmt.Errorf("truncate torn journal tail: %w", err)
	}
	seen, err := seedEventIDs(file)
	if err != nil {
		_ = file.Close() //nolint:errcheck // secondary to the seeding error
		return nil, err
	}

	return &JSONL{file: file, seen: seen}, nil
}

// getJournalPath returns the auto-determined path for the local journal file.
func getJournalPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := filepath.Join(dir, "concord")
	err = os.MkdirAll(appDir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create node config directory: %w", err)
	}

	return filepath.Join(appDir, "journal.jsonl"), nil
}

// TestGetJournalPath returns the auto-determined path for the local journal file.
func TestGetJournalPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := filepath.Join(dir, "concord")
	err = os.MkdirAll(appDir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create node config directory: %w", err)
	}

	return filepath.Join(appDir, "test_journal.jsonl"), nil
}

// OpenJSONL opens a JSONL journal file at the auto-determined path, creating it if it doesn't exist.
func OpenJSONL() (*JSONL, error) {
	path, err := getJournalPath()
	if err != nil {
		return nil, fmt.Errorf("journal path: %w", err)
	}

	return OpenJSONLPath(path)
}

// OpenJSONLPath opens a JSONL journal file at the provided path, creating it if it doesn't exist.
// An unterminated torn tail past the last newline is truncated (and
// the truncation fsynced) before seeding, so the next append never
// fuses onto partial bytes. Seeding holds one in-memory entry per
// event ID in the file: memory is O(events) in journal size, bounded
// by operator archival/rotation of journal.jsonl (see JSONL docs).
func OpenJSONLPath(path string) (*JSONL, error) {
	j, err := openJSONLAt(path)
	if err != nil {
		return nil, fmt.Errorf("open journal: %w", err)
	}
	return j, nil
}

// TestOpenJSONL opens a JSONL journal file at the auto-determined path, creating it if it doesn't exist.
func TestOpenJSONL() (*JSONL, error) {
	path, err := TestGetJournalPath()
	if err != nil {
		return nil, err
	}

	j, err := openJSONLAt(path)
	if err != nil {
		return nil, fmt.Errorf("open journal: %w", err)
	}
	return j, nil
}

// TestDeleteOpenJSONL removes the test journal file.
func TestDeleteOpenJSONL() error {
	path, err := TestGetJournalPath()
	if err != nil {
		return fmt.Errorf("get test journal path: %w", err)
	}

	err = os.Remove(path)
	if err != nil {
		return fmt.Errorf("remove test journal: %w", err)
	}

	return nil
}
