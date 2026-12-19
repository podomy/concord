// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureStaticKeyGeneratesAndReloads(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	key, err := EnsureStaticKey()
	if err != nil {
		t.Fatalf("unexpected error generating noise key: %v", err)
	}

	if len(key.Private) != 32 || len(key.Public) != 32 {
		t.Fatalf("expected 32-byte key halves, got %d and %d", len(key.Private), len(key.Public))
	}

	// Calling again loads the same key from disk.
	second, err := EnsureStaticKey()
	if err != nil {
		t.Fatalf("unexpected error reloading noise key: %v", err)
	}

	if !bytes.Equal(second.Private, key.Private) ||
		!bytes.Equal(second.Public, key.Public) {
		t.Fatalf("expected reloaded key to match generated key")
	}

	// The file lives under concord/noise/secret.key with mode 0600.
	keyPath := filepath.Join(tmpDir, "concord", "noise", "secret.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat noise key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file mode, got %o", info.Mode().Perm())
	}
}

func TestEnsureStaticKeyRejectsWrongLength(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	keyPath := filepath.Join(tmpDir, "concord", "noise", "secret.key")

	err := os.MkdirAll(filepath.Dir(keyPath), 0o700)
	if err != nil {
		t.Fatalf("create noise dir: %v", err)
	}

	short := []byte("too-short")
	err = os.WriteFile(keyPath, short, 0o600)
	if err != nil {
		t.Fatalf("write short key: %v", err)
	}

	_, err = EnsureStaticKey()
	if err == nil {
		t.Fatalf("expected error for wrong-length key file")
	}

	// The bad file is left in place, never overwritten.
	// #nosec G304: path is inside the test temp dir.
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if !bytes.Equal(raw, short) {
		t.Fatalf("expected bad key file to be preserved")
	}
}

func TestEnsureGenerationCounterInitializesAndReloads(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	gen, err := EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("unexpected error initializing generation: %v", err)
	}
	if gen != 0 {
		t.Fatalf("initial generation = %d, want 0", gen)
	}

	// Reload returns the persisted value.
	gen, err = EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("unexpected error reloading generation: %v", err)
	}
	if gen != 0 {
		t.Fatalf("reloaded generation = %d, want 0", gen)
	}

	// File holds one big-endian uint64 with mode 0600.
	genPath := filepath.Join(tmpDir, "concord", "noise", "generation")
	info, err := os.Stat(genPath)
	if err != nil {
		t.Fatalf("stat generation file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file mode, got %o", info.Mode().Perm())
	}
}

func TestEnsureGenerationCounterRejectsWrongLength(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	genPath := filepath.Join(tmpDir, "concord", "noise", "generation")

	err := os.MkdirAll(filepath.Dir(genPath), 0o700)
	if err != nil {
		t.Fatalf("create noise dir: %v", err)
	}

	err = os.WriteFile(genPath, []byte("bad"), 0o600)
	if err != nil {
		t.Fatalf("write bad generation: %v", err)
	}

	_, err = EnsureGenerationCounter()
	if err == nil {
		t.Fatalf("expected error for wrong-length generation file")
	}
}

func TestRotateKeyBumpsGenerationAndDeletesKey(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	if _, err := EnsureStaticKey(); err != nil {
		t.Fatalf("ensure static key: %v", err)
	}

	gen, err := RotateKey(context.Background())
	if err != nil {
		t.Fatalf("rotate key: %v", err)
	}
	if gen != 1 {
		t.Fatalf("generation = %d, want 1", gen)
	}

	// The key file is gone; the counter persisted.
	if _, err := os.Stat(filepath.Join(tmpDir, "concord", "noise", "secret.key")); !os.IsNotExist(err) {
		t.Fatalf("expected key file to be deleted, stat err = %v", err)
	}
	stored, err := EnsureGenerationCounter()
	if err != nil {
		t.Fatalf("read generation: %v", err)
	}
	if stored != 1 {
		t.Fatalf("stored generation = %d, want 1", stored)
	}

	// Rotating again bumps to 2 even with no key present.
	gen, err = RotateKey(context.Background())
	if err != nil {
		t.Fatalf("second rotate: %v", err)
	}
	if gen != 2 {
		t.Fatalf("generation = %d, want 2", gen)
	}
}

// Rotation at the exhausted counter fails before touching the key:
// the old code deleted secret.key first, stranding a keyless node
// whose generation could never bump.
func TestRotateKeyOverflowPreservesKey(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	if _, err := EnsureStaticKey(); err != nil {
		t.Fatalf("ensure static key: %v", err)
	}
	keyPath := filepath.Join(tmpDir, "concord", "noise", "secret.key")
	before, err := os.ReadFile(keyPath) //nolint:gosec // path is inside the test temp dir
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}

	genPath := filepath.Join(tmpDir, "concord", "noise", "generation")
	full := bytes.Repeat([]byte{0xff}, 8)
	err = os.WriteFile(genPath, full, 0o600)
	if err != nil {
		t.Fatalf("write max generation: %v", err)
	}

	_, err = RotateKey(context.Background())
	if err == nil {
		t.Fatal("rotation at max generation accepted")
	}

	// Key and generation both untouched by the refused rotation.
	after, err := os.ReadFile(keyPath) //nolint:gosec // path is inside the test temp dir
	if err != nil {
		t.Fatalf("read key file after refused rotation: %v", err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("refused rotation modified or deleted the static key")
	}
	stored, err := os.ReadFile(genPath) //nolint:gosec // path is inside the test temp dir
	if err != nil {
		t.Fatalf("read generation after refused rotation: %v", err)
	}
	if !bytes.Equal(stored, full) {
		t.Fatal("refused rotation modified the generation counter")
	}
}

func TestRotateKeyRefusesExhaustedCounter(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	genPath := filepath.Join(tmpDir, "concord", "noise", "generation")

	err := os.MkdirAll(filepath.Dir(genPath), 0o700)
	if err != nil {
		t.Fatalf("create noise dir: %v", err)
	}

	full := bytes.Repeat([]byte{0xff}, 8)
	err = os.WriteFile(genPath, full, 0o600)
	if err != nil {
		t.Fatalf("write max generation: %v", err)
	}

	if _, err := RotateKey(context.Background()); err == nil {
		t.Fatal("rotation at max generation accepted")
	}
}

// writeNoiseFileAtomic fails cleanly when the temp file cannot be created:
// nothing is installed and no temp file is left behind.
func TestWriteNoiseFileAtomicReadOnlyDirFailsClean(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("read-only dir does not block root")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "key")

	err := os.WriteFile(target, []byte("old"), 0o600)
	if err != nil {
		t.Fatalf("seed target: %v", err)
	}
	err = os.Chmod(dir, 0o500) // #nosec G302: read-only dir is the fault under test
	if err != nil {
		t.Fatalf("chmod dir read-only: %v", err)
	}
	t.Cleanup(func() {
		// #nosec G302: restore traversable dir so TempDir cleanup can remove files.
		_ = os.Chmod(dir, 0o700) //nolint:errcheck // best-effort restore so TempDir cleanup can remove files
	})

	err = writeNoiseFileAtomic(target, []byte("new"))
	if err == nil {
		t.Fatal("atomic write into read-only dir accepted")
	}

	err = os.Chmod(dir, 0o700) // #nosec G302: restore traversable dir after read-only phase
	if err != nil {
		t.Fatalf("restore dir perms: %v", err)
	}
	stored, err := os.ReadFile(target) //nolint:gosec // target is inside the test temp dir
	if err != nil {
		t.Fatalf("read target after failed write: %v", err)
	}
	if string(stored) != "old" {
		t.Fatalf("target after failed write = %q, want untouched old content", stored)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}
