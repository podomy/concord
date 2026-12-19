// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// JSONL is an append-only journal file with one JSON event per line.
type JSONL struct {
	file *os.File
	mu   sync.Mutex
}

// maxEventBytes caps one journal line. The reader accepts up to 10 MiB,
// but anything past 1 MiB is a producer bug: sync already caps payloads
// there, so the local write path stays at least as strict and one giant
// line can never brick every reboot.
const maxEventBytes = 1 << 20

// Append marshals the event and appends it as a JSON line to the journal file.
// It checks for context cancellation before acquiring the write lock.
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

	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}

	return nil
}

// AppendBatch marshals and appends every event as one joined write
// with a single fsync. A crash mid-write can still tear only the
// final line (prefix lines are complete), which readers drop.
func (j *JSONL) AppendBatch(ctx context.Context, events []Event) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("append cancelled: %w", ctx.Err())
	default:
	}
	if len(events) == 0 {
		return nil
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	var buf bytes.Buffer
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil {
			return fmt.Errorf("marshal journal event: %w", err)
		}
		if len(data) > maxEventBytes {
			return fmt.Errorf("journal event exceeds %d bytes: %d", maxEventBytes, len(data))
		}
		if _, err := buf.Write(data); err != nil {
			return fmt.Errorf("marshal journal events: %w", err)
		}
		if err := buf.WriteByte('\n'); err != nil {
			return fmt.Errorf("marshal journal events: %w", err)
		}
	}

	_, err := j.file.Write(buf.Bytes())
	if err != nil {
		return fmt.Errorf("write journal events: %w", err)
	}
	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}
	return nil
}

// Close flushes and closes the underlying journal file.
func (j *JSONL) Close() error {
	if err := j.file.Close(); err != nil {
		return fmt.Errorf("close journal: %w", err)
	}

	return nil
}

// getJournalPath returns the auto-determined path for the local journal file.
func getJournalPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := filepath.Join(dir, "concord")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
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
	if err := os.MkdirAll(appDir, 0o700); err != nil {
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
func OpenJSONLPath(path string) (*JSONL, error) {
	// #nosec G304: journal paths are local runtime configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open journal: %w", err)
	}

	return &JSONL{file: file}, nil
}

// TestOpenJSONL opens a JSONL journal file at the auto-determined path, creating it if it doesn't exist.
func TestOpenJSONL() (*JSONL, error) {
	path, err := TestGetJournalPath()
	if err != nil {
		return nil, err
	}

	// #nosec G304: journal paths are local runtime configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open journal: %w", err)
	}

	return &JSONL{file: file}, nil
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
