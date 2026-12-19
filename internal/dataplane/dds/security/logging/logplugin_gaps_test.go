// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package logging

import (
	"testing"
)

// TestGapsSeqPlusTombstone pins sequences and overflow markers.
func TestGapsSeqPlusTombstone(t *testing.T) {
	t.Parallel()

	plugin := New()
	plugin.EnableLogging()

	if _, ok := plugin.Tombstone(); ok {
		t.Fatalf("tombstone must be absent before overflow")
	}

	for range MaxLogEntries + 5 {
		plugin.Log("op", "id", true, "reason")
	}

	entries := plugin.Entries()
	if len(entries) != MaxLogEntries {
		t.Fatalf("entries %d, want cap %d", len(entries), MaxLogEntries)
	}

	seen := make(map[uint64]bool)
	for _, event := range entries {
		if event.Seq == 0 {
			t.Fatalf("sequence must not be zero")
		}

		if seen[event.Seq] {
			t.Fatalf("duplicate seq %d", event.Seq)
		}

		seen[event.Seq] = true
	}

	if entries[len(entries)-1].Seq != uint64(MaxLogEntries+5) {
		t.Fatalf("last seq %d, want %d", entries[len(entries)-1].Seq, MaxLogEntries+5)
	}

	marker, ok := plugin.Tombstone()
	if !ok {
		t.Fatalf("tombstone must exist after eviction")
	}

	if marker.Op != "audit-overflow" {
		t.Fatalf("tombstone op %q, want audit-overflow", marker.Op)
	}

	if plugin.Droppedcry9() != 5 {
		t.Fatalf("dropped %d, want 5", plugin.Droppedcry9())
	}
}

// TestRingOrderAfterOverflow pins oldest-first order after wrapping,
// and TestSanitizeLogField pins control stripping for peer strings.
func TestRingOrderAfterOverflow(t *testing.T) {
	t.Parallel()

	plugin := New()
	plugin.EnableLogging()

	for range MaxLogEntries + 5 {
		plugin.Log("op", "id", true, "reason")
	}

	entries := plugin.Entries()
	for i := 1; i < len(entries); i++ {
		if entries[i].Seq != entries[i-1].Seq+1 {
			t.Fatalf("order broken at %d: seq %d after %d", i, entries[i].Seq, entries[i-1].Seq)
		}
	}
	if entries[0].Seq != 6 {
		t.Fatalf("oldest seq %d, want 6 after 5 evictions", entries[0].Seq)
	}
}

func TestSanitizeLogField(t *testing.T) {
	t.Parallel()

	got := SanitizeLogField("peer\nforged line\r\nnext\tend")
	if got != "peer?forged line??next?end" {
		t.Fatalf("sanitized = %q, want control-stripped", got)
	}

	plugin := New()
	plugin.EnableLogging()
	plugin.Log("op", "bad\nidentity", false, "bad\nreason")

	entries := plugin.Entries()
	if len(entries) != 1 {
		t.Fatalf("entries %d, want 1", len(entries))
	}
	if entries[0].Identity != "bad?identity" || entries[0].Reason != "bad?reason" {
		t.Fatalf("stored fields unsanitized: %+v", entries[0])
	}
}
