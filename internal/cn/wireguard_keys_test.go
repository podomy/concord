// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestEnsureWGKeysRejectsCorrupt(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	keyPath := filepath.Join(tmpDir, "concord", "wireguard", "wg.key")
	err := os.MkdirAll(filepath.Dir(keyPath), 0o700)
	if err != nil {
		t.Fatalf("create wireguard dir: %v", err)
	}

	bad := "not-a-valid-wireguard-key\n"
	err = os.WriteFile(keyPath, []byte(bad), 0o600)
	if err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}

	_, err = EnsureWGKeys()
	if err == nil {
		t.Fatalf("expected error for corrupt key file")
	}
	if !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("expected corruption error, got: %v", err)
	}

	// #nosec G304: path is inside the test temp dir.
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if string(raw) != bad {
		t.Fatalf("expected corrupt key file to be preserved, got %q", string(raw))
	}
}

func TestEnsureWGKeysRejectsWorldReadable(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	_, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("generate wireguard keys: %v", err)
	}

	keyPath := filepath.Join(tmpDir, "concord", "wireguard", "wg.key")
	// #nosec G304: path is inside the test temp dir.
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}

	err = os.Chmod(keyPath, 0o644) // #nosec G302: deliberately permissive to test fail-closed key handling.
	if err != nil {
		t.Fatalf("chmod key file: %v", err)
	}

	_, err = EnsureWGKeys()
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

// A pre-existing loose wireguard directory is tightened to 0700
// before the key is created or read inside it.
func TestEnsureWGKeysTightensDirMode(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	wgDir := filepath.Join(tmpDir, "concord", "wireguard")
	err := os.MkdirAll(wgDir, 0o755) // #nosec G301: deliberately loose to test tightening
	if err != nil {
		t.Fatalf("create wireguard dir: %v", err)
	}
	err = os.Chmod(wgDir, 0o755) // #nosec G302: deliberately loose to test tightening
	if err != nil {
		t.Fatalf("chmod wireguard dir: %v", err)
	}

	_, err = EnsureWGKeys()
	if err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	info, err := os.Stat(wgDir)
	if err != nil {
		t.Fatalf("stat wireguard dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %04o, want 0700 after tightening", info.Mode().Perm())
	}
}

// A symlink at the key path fails closed via O_NOFOLLOW: the target
// is never read as the key and never overwritten.
func TestEnsureWGKeysRejectsSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	wgDir := filepath.Join(tmpDir, "concord", "wireguard")
	err := os.MkdirAll(wgDir, 0o700)
	if err != nil {
		t.Fatalf("create wireguard dir: %v", err)
	}
	target := filepath.Join(tmpDir, "target.key")
	err = os.WriteFile(target, []byte("planted\n"), 0o600)
	if err != nil {
		t.Fatalf("write target: %v", err)
	}
	err = os.Symlink(target, filepath.Join(wgDir, "wg.key"))
	if err != nil {
		t.Fatalf("symlink key: %v", err)
	}

	_, err = EnsureWGKeys()
	if err == nil {
		t.Fatal("expected error for symlinked key file, got nil")
	}
	raw, readErr := os.ReadFile(target) // #nosec G304: target inside test temp dir
	if readErr != nil {
		t.Fatalf("read target: %v", readErr)
	}
	if string(raw) != "planted\n" {
		t.Fatalf("symlink target mutated: %q", string(raw))
	}
}

// A racing creator caught between O_EXCL create and write leaves an
// empty key file; the initial-open reader must retry briefly instead
// of failing on the empty parse, and converge on the winner key once
// the write lands. A file that stays corrupt still fails closed
// (covered by TestEnsureWGKeysRejectsCorrupt).
func TestEnsureWGKeysReadsWinnerKeyWrittenAfterCreate(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	wgDir := filepath.Join(tmpDir, "concord", "wireguard")
	err := os.MkdirAll(wgDir, 0o700)
	if err != nil {
		t.Fatalf("create wireguard dir: %v", err)
	}
	keyPath := filepath.Join(wgDir, "wg.key")
	err = os.WriteFile(keyPath, nil, 0o600)
	if err != nil {
		t.Fatalf("pre-create empty key file: %v", err)
	}

	privKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate private key: %v", err)
	}

	writeErr := make(chan error, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // keyPath is inside the test temp dir
		if err != nil {
			writeErr <- err
			return
		}
		_, werr := f.WriteString(privKey.String() + "\n")
		closeErr := f.Close()
		if werr != nil {
			writeErr <- werr
			return
		}
		writeErr <- closeErr
	}()

	key, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("ensure keys with winner write landing during retry: %v", err)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("winner write: %v", werr)
	}
	if key.Private != privKey.String() || key.Public != privKey.PublicKey().String() {
		t.Fatalf("key = %+v, want winner private %q public %q", key, privKey.String(), privKey.PublicKey().String())
	}
}

// A directory at the key path is refused as not a regular file.
func TestEnsureWGKeysRejectsDirectoryAtKeyPath(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	err := os.MkdirAll(filepath.Join(tmpDir, "concord", "wireguard", "wg.key"), 0o700)
	if err != nil {
		t.Fatalf("create key dir: %v", err)
	}
	_, err = EnsureWGKeys()
	if err == nil {
		t.Fatal("expected error for directory at key path, got nil")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected regular-file error, got: %v", err)
	}
}
