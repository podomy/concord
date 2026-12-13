// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journal

import (
	"context"
	"encoding/json"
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
