// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"os"
	"path/filepath"
	"testing"
)

// writePublishTree creates one tree dir holding one file with content.
func writePublishTree(t *testing.T, dir, content string) {
	t.Helper()
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		t.Fatalf("make tree: %v", err)
	}
	err = os.WriteFile(filepath.Join(dir, "a.txt"), []byte(content), 0o600)
	if err != nil {
		t.Fatalf("write tree file: %v", err)
	}
}

// readPublishTree returns the a.txt content under dir.
func readPublishTree(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "a.txt")) //nolint:gosec // test reads a tree it just wrote
	if err != nil {
		t.Fatalf("read tree: %v", err)
	}
	return string(data)
}

// A failed publish (staging missing) rolls the retired tree back: the
// last-good dest survives and no retired copy is left behind.
func TestPublishStagingTreePublishFailureRollsBack(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dest := filepath.Join(base, "tree")
	old := dest + ".old"
	staging := filepath.Join(base, "missing.new")
	writePublishTree(t, dest, "good")

	err := publishStagingTree("test", staging, dest, old)
	if err == nil {
		t.Fatal("publish with missing staging succeeded, want error")
	}
	if got := readPublishTree(t, dest); got != "good" {
		t.Fatalf("dest after failed publish = %q, want good", got)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatalf("retired tree left behind after rollback: stat err = %v", err)
	}
}

// When dest is missing and old holds the sole last-good copy (a crashed
// earlier publish), a failed publish must not delete old first: rollback
// restores dest from it.
func TestPublishStagingTreeKeepsSoleRetiredCopy(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dest := filepath.Join(base, "tree")
	old := dest + ".old"
	staging := filepath.Join(base, "missing.new")
	writePublishTree(t, old, "last-good")

	err := publishStagingTree("test", staging, dest, old)
	if err == nil {
		t.Fatal("publish with missing staging succeeded, want error")
	}
	if got := readPublishTree(t, dest); got != "last-good" {
		t.Fatalf("dest after rollback = %q, want last-good", got)
	}
}

// Crash recovery: dest is missing and old holds the sole last-good copy
// from a crashed earlier publish, but this time staging lands. The publish
// succeeds, dest holds the new tree, and the sole copy is now redundant
// and cleared.
func TestPublishStagingTreeCrashRecoverySucceeds(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dest := filepath.Join(base, "tree")
	old := dest + ".old"
	staging := dest + ".new"
	writePublishTree(t, old, "last-good")
	writePublishTree(t, staging, "new-good")

	err := publishStagingTree("test", staging, dest, old)
	if err != nil {
		t.Fatalf("crash-recovery publish: %v", err)
	}
	if got := readPublishTree(t, dest); got != "new-good" {
		t.Fatalf("dest after crash-recovery publish = %q, want new-good", got)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatalf("sole retired copy survived successful recovery publish: stat err = %v", err)
	}
}

// A successful publish swaps staging in and clears the retired tree.
func TestPublishStagingTreeSuccessClearsRetired(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dest := filepath.Join(base, "tree")
	old := dest + ".old"
	staging := dest + ".new"
	writePublishTree(t, dest, "old-good")
	writePublishTree(t, staging, "new-good")
	writePublishTree(t, old, "stale")

	err := publishStagingTree("test", staging, dest, old)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if got := readPublishTree(t, dest); got != "new-good" {
		t.Fatalf("dest after publish = %q, want new-good", got)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatalf("retired tree survived successful publish: stat err = %v", err)
	}
}
