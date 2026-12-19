// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalreader

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/podomy/concord/internal/journal"
)

// JSONLReader reads journal events from a JSONL file sequentially.
// It also tracks byte offsets: every event is one line, so the start
// offset of each line stays valid as long as the file is append-only.
// A crash-torn final line is dropped with EOF: at most one line is
// ever lost, the committed prefix always reads back.
type JSONLReader struct {
	file   *os.File
	reader *bufio.Reader
	offset int64
}

// maxJournalLineBytes caps one journal line. Events are small, but a cap
// far above the 64KB scanner default means one oversized payload fails
// loudly at 10MB instead of mysteriously at 64KB.
const maxJournalLineBytes = 10 * 1024 * 1024

// newJournalReader returns a buffered reader for raw line reads.
// Raw lines (not Scanner tokens) keep CRLF journals' byte offsets
// exact: the scanner would strip the CR and drift every later offset.
func newJournalReader(file *os.File) *bufio.Reader {
	return bufio.NewReaderSize(file, 64*1024)
}

// getJournalPath returns the auto-determined path for the local journal file.
func getJournalPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := filepath.Join(dir, "concord")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}

	return filepath.Join(appDir, "journal.jsonl"), nil
}

// OpenJSONLReader opens the journal file for reading and returns a reader that
// iterates over events sequentially. Each call creates a fresh file handle starting
// at the beginning of the journal.
func OpenJSONLReader() (*JSONLReader, error) {
	path, err := getJournalPath()
	if err != nil {
		return nil, fmt.Errorf("journal path: %w", err)
	}

	return OpenJSONLReaderPath(path)
}

// OpenJSONLReaderPath opens the journal file at the provided path for reading.
func OpenJSONLReaderPath(path string) (*JSONLReader, error) {
	// #nosec G304: journal paths are local runtime configuration.
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open journal for reading: %w", err)
	}

	return &JSONLReader{file: file, reader: newJournalReader(file)}, nil
}

// Read reads the next event from the journal.
// It returns io.EOF when all events have been read.
func (r *JSONLReader) Read(ctx context.Context) (*journal.Event, error) {
	event, _, err := r.ReadWithOffset(ctx)
	if err != nil {
		return nil, err
	}
	return event, nil
}

// ReadWithOffset reads the next event and reports the byte offset where
// its line starts. The caller can Seek back to a reported offset later:
// offsets stay valid because the journal only ever appends whole lines.
//
// Crash recovery: a torn final line (crash between write and newline)
// fails to parse. When the unparsable line runs to end of file with no
// trailing newline it is the partial tail, so it is dropped and EOF is
// reported: at most the torn line is lost, the prefix rebuilds. A
// corrupt line in the middle of the file still errors loudly instead of
// silently skipping history. Blank or whitespace-only lines are skipped:
// they carry no event and arise from hand edits, so they never fail the
// read or shift offsets for later lines.
func (r *JSONLReader) ReadWithOffset(ctx context.Context) (*journal.Event, int64, error) {
	select {
	case <-ctx.Done():
		return nil, 0, fmt.Errorf("read cancelled: %w", ctx.Err())
	default:
	}

	text, start, terminated, err := r.nextLine()
	if err != nil {
		return nil, 0, err
	}
	var event journal.Event
	err = json.Unmarshal([]byte(text), &event)
	if err != nil {
		// Only an unterminated final line can be torn: a corrupt line
		// that ends with its newline landed whole, so it errors loudly
		// even at end of file instead of being dropped as a tail.
		if !terminated && isTornTail(r.file, start, int64(len(text))) {
			r.offset = start
			return nil, 0, io.EOF
		}
		return nil, 0, fmt.Errorf("unmarshal journal event at offset %d: %w (repair: remove or fix the line, then restart)", start, err)
	}
	return &event, start, nil
}

// nextLine returns the next non-blank line text (terminator stripped),
// its start offset, and whether the raw line ended with a newline.
// The offset advances by the raw bytes consumed including any CR, so
// CRLF journals keep exact offsets.
func (r *JSONLReader) nextLine() (string, int64, bool, error) {
	for {
		raw, readErr := r.readLine()
		if len(raw) == 0 {
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return "", 0, false, io.EOF
				}
				return "", 0, false, fmt.Errorf("scan journal: %w", readErr)
			}
			continue
		}
		text := strings.TrimRight(raw, "\r\n")
		start := r.offset
		r.offset += int64(len(raw))
		if strings.TrimSpace(text) == "" {
			if errors.Is(readErr, io.EOF) {
				return "", 0, false, io.EOF
			}
			continue
		}
		return text, start, strings.HasSuffix(raw, "\n"), nil
	}
}

// readLine reads one raw line including its terminator, reassembling
// fragments past the buffer size and enforcing the line cap on the
// raw byte count (terminator included).
func (r *JSONLReader) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := r.reader.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxJournalLineBytes {
				return "", fmt.Errorf("journal line exceeds %d bytes", maxJournalLineBytes)
			}
			buf = append(buf, frag...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), err
	}
}

// isTornTail reports whether the line starting at start with bodyLen
// bytes is an unterminated tail: the file holds nothing past the body,
// so no newline ever landed. A stat failure returns false, keeping the
// loud parse error instead of hiding corruption behind a guess.
func isTornTail(file *os.File, start, bodyLen int64) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Size() <= start+bodyLen
}

// SeekTo positions the reader at a byte offset previously reported by
// ReadWithOffset (or zero for the file start). The offset must be a line
// boundary; seeking mid-line reads garbage.
func (r *JSONLReader) SeekTo(offset int64) error {
	_, err := r.file.Seek(offset, io.SeekStart)
	if err != nil {
		return fmt.Errorf("seek journal: %w", err)
	}
	r.reader = newJournalReader(r.file)
	r.offset = offset
	return nil
}

// Close closes the underlying journal file.
func (r *JSONLReader) Close() error {
	if err := r.file.Close(); err != nil {
		return fmt.Errorf("close journal reader: %w", err)
	}

	return nil
}
