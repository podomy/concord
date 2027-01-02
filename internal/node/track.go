// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package node

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/podomy/concord/internal/configdir"
)

// trackLine is one persisted trail point. Keys stay Go-case like every
// other local JSON-lines payload in this package's domain.
type trackLine struct {
	At  time.Time `json:"At"`
	Lat float64   `json:"Lat"`
	Lon float64   `json:"Lon"`
}

// TrackLog is the durable position trail: an append-only local file holding
// every gated trail point oldest-first. It is the full history the
// in-memory 720-point ring cannot keep: restarts and ring overwrite lose
// nothing here. Node-local only, never synced, never in the journal, in
// the same tradition as journal.jsonl: operators grep it, nothing converges
// on it. Rotation and archival are operator-owned, same as the journal.
type TrackLog struct {
	mu     sync.Mutex
	f      *os.File
	closed bool
}

// trackLogPath returns the auto-determined path for the local track log,
// next to the node config and the journal.
func trackLogPath() (string, error) {
	root, err := configdir.Dir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := root
	err = os.MkdirAll(appDir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create track log directory: %w", err)
	}

	return filepath.Join(appDir, "track.jsonl"), nil
}

// OpenTrackLog opens (creating when absent) the local track log for appends.
func OpenTrackLog() (*TrackLog, error) {
	path, err := trackLogPath()
	if err != nil {
		return nil, err
	}

	// #nosec G304: path is local runtime state, not user-controlled input.
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open track log: %w", err)
	}

	return &TrackLog{f: file}, nil
}

// Append writes one trail point as a single JSON line and fsyncs before
// return, so a crash keeps everything up to the last recorded move. One
// write per 10m move is journal-scale traffic, not a hot path.
func (t *TrackLog) Append(at time.Time, lat, lon float64) error {
	line, err := json.Marshal(trackLine{At: at, Lat: lat, Lon: lon})
	if err != nil {
		return fmt.Errorf("marshal track line: %w", err)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return fmt.Errorf("append to closed track log") //nolint:perfsprint // plain error, no wrap target
	}
	_, err = t.f.Write(append(line, '\n'))
	if err != nil {
		return fmt.Errorf("append track line: %w", err)
	}
	err = t.f.Sync()
	if err != nil {
		return fmt.Errorf("sync track log: %w", err)
	}

	return nil
}

// Close releases the track log file. It is idempotent: the first
// successful call closes the file and later calls return nil. The
// closed flag is set only after a successful close, so a failed
// Close stays retryable.
func (t *TrackLog) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return nil
	}
	err := t.f.Close()
	if err != nil {
		return fmt.Errorf("close track log: %w", err)
	}
	t.closed = true

	return nil
}
