// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEnsureStaticKeyRejectsWorldReadable(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	_, err := EnsureStaticKey()
	if err != nil {
		t.Fatalf("generate noise key: %v", err)
	}

	keyPath := filepath.Join(tmpDir, "concord", "noise", "secret.key")
	// #nosec G304: path is inside the test temp dir.
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}

	err = os.Chmod(keyPath, 0o644) // #nosec G302: deliberately permissive to test fail-closed key handling.
	if err != nil {
		t.Fatalf("chmod key file: %v", err)
	}

	_, err = EnsureStaticKey()
	if err == nil {
		t.Fatalf("expected error for world-readable key file")
	}
	if !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected permission error, got: %v", err)
	}

	// #nosec G304: path is inside the test temp dir.
	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("expected key file to be preserved on permission refusal")
	}
}

func TestEnsureGenerationCounterRejectsWorldReadable(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	_, err := EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("init generation: %v", err)
	}

	genPath := filepath.Join(tmpDir, "concord", "noise", "generation")
	err = os.Chmod(genPath, 0o644) // #nosec G302: deliberately permissive to test fail-closed key handling.
	if err != nil {
		t.Fatalf("chmod generation file: %v", err)
	}

	_, err = EnsureGenerationCounter()
	if err == nil {
		t.Fatalf("expected error for world-readable generation file")
	}
	if !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected permission error, got: %v", err)
	}
}

// TestEnsureStaticKeyRejectsWorldReadableDir checks the parent, not just
// the file: a group-accessible directory leaks key material through
// listing and creation regardless of 0600 files inside.
func TestEnsureStaticKeyRejectsWorldReadableDir(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	noiseDir := filepath.Join(tmpDir, "concord", "noise")
	if err := os.MkdirAll(noiseDir, 0o700); err != nil {
		t.Fatalf("make noise dir: %v", err)
	}
	if _, err := EnsureStaticKey(); err != nil {
		t.Fatalf("generate noise key: %v", err)
	}
	if err := os.Chmod(noiseDir, 0o755); err != nil { // #nosec G302: deliberately permissive to test fail-closed dir handling
		t.Fatalf("chmod noise dir: %v", err)
	}

	if _, err := EnsureStaticKey(); err == nil {
		t.Fatal("expected error for world-readable noise dir")
	} else if !strings.Contains(err.Error(), "0700") {
		t.Fatalf("expected directory permission error, got: %v", err)
	}
}

// setupNoiseIdentity points the config dir at a fresh temp dir and
// creates the static key plus generation counter. It returns the key path.
func setupNoiseIdentity(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	if _, err := EnsureStaticKey(); err != nil {
		t.Fatalf("generate noise key: %v", err)
	}
	if _, err := EnsureGenerationCounter(); err != nil {
		t.Fatalf("init generation: %v", err)
	}
	return filepath.Join(tmpDir, "concord", "noise", "secret.key")
}

// blockKeyPath replaces the key file at keyPath with a non-empty
// directory so os.Remove on it fails.
func blockKeyPath(t *testing.T, keyPath string) {
	t.Helper()
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove key file: %v", err)
	}
	if err := os.Mkdir(keyPath, 0o700); err != nil {
		t.Fatalf("replace key file with dir: %v", err)
	}
	// #nosec G304: path is inside the test temp dir.
	if err := os.WriteFile(filepath.Join(keyPath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
}

// Generation-first rotation: when deleting the old key fails, the bump
// has already landed and the key is still present. Rerunning RotateKey
// once the obstruction clears finishes the rotation.
func TestRotateKeyRemoveFailureThenRerunCompletes(t *testing.T) {
	keyPath := setupNoiseIdentity(t)
	blockKeyPath(t, keyPath)

	if _, err := RotateKey(context.Background()); err == nil {
		t.Fatal("RotateKey succeeded with blocked key removal")
	}
	gen, err := EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("read generation: %v", err)
	}
	if gen != 1 {
		t.Fatalf("generation = %d, want 1 (bump landed before failed delete)", gen)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("key path gone after failed rotation: %v", err)
	}

	if err := os.RemoveAll(keyPath); err != nil {
		t.Fatalf("clear blocker: %v", err)
	}
	gen, err = RotateKey(context.Background())
	if err != nil {
		t.Fatalf("rerun RotateKey: %v", err)
	}
	if gen != 2 {
		t.Fatalf("generation after rerun = %d, want 2", gen)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("key path still exists after rerun: %v", err)
	}
}

// Concurrent rotations serialize on the noise mutex: every rotation
// persists a distinct generation and the counter lands on the count.
func TestRotateKeyConcurrentDistinctGenerations(t *testing.T) {
	setupNoiseIdentity(t)

	const n = 8
	gens := make(chan uint64, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			gen, err := RotateKey(context.Background())
			if err != nil {
				errs <- err
				return
			}
			gens <- gen
		})
	}
	wg.Wait()
	close(gens)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent RotateKey: %v", err)
	}
	seen := make(map[uint64]bool, n)
	for gen := range gens {
		if seen[gen] {
			t.Fatalf("duplicate generation %d from concurrent rotations", gen)
		}
		seen[gen] = true
	}
	for want := uint64(1); want <= n; want++ {
		if !seen[want] {
			t.Fatalf("generation %d missing from concurrent rotations %v", want, seen)
		}
	}
	final, err := EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("read final generation: %v", err)
	}
	if final != n {
		t.Fatalf("final generation = %d, want %d", final, n)
	}
}
