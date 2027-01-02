// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/podomy/concord/internal/configdir"
)

// noiseDirName is the config subdirectory holding Noise identity material.
const noiseDirName = "noise"

// noiseKeyFileName is the file holding this node's Noise static private key.
const noiseKeyFileName = "secret.key"

// noiseGenerationFileName is the file holding this node's Noise key rotation
// counter. Generation 0 is the first static key. Rotation means writing a new
// static key and bumping this counter, then restarting so the new parcel is
// signed and gossiped.
const noiseGenerationFileName = "generation"

// generationWidth is the byte width of the encoded rotation counter: one
// big-endian uint64. The generation file holds exactly this many bytes.
const generationWidth = 8

// noiseMu serializes every read-modify-write of the Noise identity files
// (secret.key and generation) within this process: EnsureStaticKey,
// EnsureGenerationCounter, and RotateKey. Without it two concurrent
// rotations could read the same generation and both persist generation+1,
// silently losing a bump. Internal helpers assume the caller holds it.
var noiseMu sync.Mutex

// StaticKey is this node's Noise static keypair as raw Curve25519 bytes.
type StaticKey struct {
	Private []byte
	Public  []byte
}

// EnsureStaticKey loads or generates the Noise static key under
// <config-root>/noise/secret.key.
//
// The file holds 32 raw bytes (mode 0600). A present file must be mode 0600
// or stricter: fail closed on group or other access, matching gossip key
// and ca.key handling. A file of any other length or an unparseable key is
// an error and is never overwritten: the bad file is left in place. Only a
// missing file generates a key. The private half is never logged.
func EnsureStaticKey() (StaticKey, error) {
	noiseMu.Lock()
	defer noiseMu.Unlock()
	return ensureStaticKeyLocked()
}

// ensureStaticKeyLocked is EnsureStaticKey without the mutex: the caller
// must hold noiseMu (RotateKey holds it across the whole rotation).
func ensureStaticKeyLocked() (StaticKey, error) {
	err := ensureNoiseDir()
	if err != nil {
		return StaticKey{}, err
	}
	path, err := noiseKeyPath()
	if err != nil {
		return StaticKey{}, err
	}

	info, err := os.Stat(path)
	if err == nil {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			return StaticKey{}, fmt.Errorf(
				"refusing noise key %s with mode %04o: want 0600 (group and others must have no access)",
				path,
				perm,
			)
		}
		// #nosec G304: path is local runtime configuration, not user input.
		raw, err := readNoiseFileCapped(path, 33)
		if err != nil {
			return StaticKey{}, fmt.Errorf("read noise key %s: %w", path, err)
		}
		return staticKeyFromPrivate(raw)
	}
	if !os.IsNotExist(err) {
		return StaticKey{}, fmt.Errorf("stat noise key %s: %w", path, err)
	}

	return generateStaticKey(path)
}

// ensureNoiseDir creates the Noise identity directory or verifies an
// existing one. A world- or group-accessible parent leaks key material
// through directory listing and file creation regardless of file modes,
// so a lax dir fails closed like a lax key file.
func ensureNoiseDir() error {
	dir, err := noiseDir()
	if err != nil {
		return err
	}

	info, err := os.Stat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat noise dir %s: %w", dir, err)
		}
		err = os.MkdirAll(dir, 0o700)
		if err != nil {
			return fmt.Errorf("create noise dir: %w", err)
		}
		return nil
	}
	if !info.IsDir() {
		return fmt.Errorf("noise dir %s is not a directory", dir)
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf(
			"refusing noise dir %s with mode %04o: want 0700 (group and others must have no access)",
			dir,
			perm,
		)
	}
	return nil
}

// noiseDir returns the on-disk directory for Noise identity material.
func noiseDir() (string, error) {
	root, err := configdir.Dir()
	if err != nil {
		return "", fmt.Errorf("get user config dir: %w", err)
	}

	return filepath.Join(root, noiseDirName), nil
}

// noiseKeyPath returns the on-disk location of the Noise static key.
func noiseKeyPath() (string, error) {
	dir, err := noiseDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, noiseKeyFileName), nil
}

// noiseGenerationPath returns the on-disk location of the rotation counter.
func noiseGenerationPath() (string, error) {
	dir, err := noiseDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, noiseGenerationFileName), nil
}

// EnsureGenerationCounter loads this node's Noise key rotation counter,
// creating it at 0 on first use. The file holds one big-endian uint64 (mode
// 0600). A present file must be mode 0600 or stricter: fail closed on group
// or other access, matching the static key check. A corrupt file is an
// error and is left in place, never reset. A counter without a static key
// is meaningless, so runtime always ensures the key first; a missing file
// here means first boot, not an error.
func EnsureGenerationCounter() (uint64, error) {
	noiseMu.Lock()
	defer noiseMu.Unlock()
	return ensureGenerationCounterLocked()
}

// ensureGenerationCounterLocked is EnsureGenerationCounter without the
// mutex: the caller must hold noiseMu.
func ensureGenerationCounterLocked() (uint64, error) {
	err := ensureNoiseDir()
	if err != nil {
		return 0, err
	}
	path, err := noiseGenerationPath()
	if err != nil {
		return 0, err
	}

	info, err := os.Stat(path)
	if err == nil {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			return 0, fmt.Errorf(
				"refusing noise generation %s with mode %04o: want 0600 (group and others must have no access)",
				path,
				perm,
			)
		}
		// #nosec G304: path is local runtime configuration, not user input.
		raw, err := readNoiseFileCapped(path, generationWidth+1)
		if err != nil {
			return 0, fmt.Errorf("read noise generation %s: %w", path, err)
		}
		if len(raw) != generationWidth {
			return 0, fmt.Errorf("noise generation: got %d bytes, want %d", len(raw), generationWidth)
		}
		return binary.BigEndian.Uint64(raw), nil
	}
	if !os.IsNotExist(err) {
		return 0, fmt.Errorf("stat noise generation %s: %w", path, err)
	}

	zero := make([]byte, generationWidth)
	err = writeNoiseFileAtomic(path, zero)
	if err != nil {
		return 0, fmt.Errorf("write noise generation: %w", err)
	}

	return 0, nil
}

// readNoiseFileCapped reads path through an opened handle capped at
// limit+1 bytes, so a file swapped or grown after the caller's stat
// cannot load unbounded memory. Callers validate the exact length.
func readNoiseFileCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // path is local runtime configuration, not user input
	if err != nil {
		return nil, fmt.Errorf("open noise file: %w", err)
	}
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into read error
		return nil, fmt.Errorf("read noise file: %w", err)
	}
	err = f.Close()
	if err != nil {
		return nil, fmt.Errorf("close noise file: %w", err)
	}
	return buf, nil
}

// writeNoiseFileAtomic writes data to path via a temp file in the same
// directory: chmod 0600, fsync the file, rename over path, then fsync
// the directory. A crash leaves either the old file or the new file,
// never a truncated half-write, and mode 0600 holds on every creation.
// A directory fsync failure after the rename is ignored: the install
// already succeeded, so reporting it would claim a failed write.
func writeNoiseFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return fmt.Errorf("create noise dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp noise file: %w", err)
	}
	tmpName := tmp.Name()
	err = tmp.Chmod(0o600)
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed chmod
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("chmod temp noise file: %w", err)
	}
	_, err = tmp.Write(data)
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed write
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("write noise file: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed sync
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("sync noise file: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("close noise file: %w", err)
	}
	err = os.Rename(tmpName, path)
	if err != nil {
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("rename noise file: %w", err)
	}
	_ = syncNoiseDir(dir) //nolint:errcheck // post-install dirsync is best-effort durability only
	return nil
}

// syncNoiseDir fsyncs dir so a rename inside it is durable.
func syncNoiseDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is the noise identity directory
	if err != nil {
		return fmt.Errorf("open noise dir for sync: %w", err)
	}
	err = f.Sync()
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into sync error
		return fmt.Errorf("sync noise dir: %w", err)
	}
	err = f.Close()
	if err != nil {
		return fmt.Errorf("close noise dir: %w", err)
	}
	return nil
}

// staticKeyFromPrivate validates raw private key bytes and derives the public
// half.
func staticKeyFromPrivate(raw []byte) (StaticKey, error) {
	if len(raw) != 32 {
		return StaticKey{}, fmt.Errorf("noise key: got %d bytes, want 32", len(raw))
	}

	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return StaticKey{}, fmt.Errorf("parse noise key: %w", err)
	}

	return StaticKey{Private: raw, Public: key.PublicKey().Bytes()}, nil
}

// generateStaticKey creates a new keypair and writes the private half to path.
func generateStaticKey(path string) (StaticKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return StaticKey{}, fmt.Errorf("generate noise key: %w", err)
	}

	private := key.Bytes()
	err = writeNoiseFileAtomic(path, private)
	if err != nil {
		return StaticKey{}, fmt.Errorf("write noise key: %w", err)
	}

	return StaticKey{Private: private, Public: key.PublicKey().Bytes()}, nil
}

// RotateKey bumps the generation counter and deletes the static key,
// returning the new generation. The order is generation-first: the
// overflow check runs before anything is touched, the new generation is
// persisted (temp file, fsync, rename, directory fsync), and only then
// is the key deleted. A failure deleting the key therefore still leaves
// the bump landed with the old key present (a restart would load the
// old key under the new generation). Rerun RotateKey to finish: it
// bumps once more and retries the delete. Concurrent rotations and
// ensures serialize on noiseMu, so no two rotations can persist the
// same generation. The new identity takes effect on daemon restart,
// not here: swapping the live key would mean mutex-guarded state across
// the listener, the client, and gossip while sessions are
// mid-handshake, plus races between in-flight verifies and the new
// generation. Rotation is rare and intentional, restarts take seconds,
// and the mesh re-converges through existing discovery with pins
// intact. Hot swap buys nothing for that price.
func RotateKey(ctx context.Context) (uint64, error) {
	noiseMu.Lock()
	defer noiseMu.Unlock()

	err := ctx.Err()
	if err != nil {
		return 0, fmt.Errorf("context cancellation: %w", err)
	}

	generationCounter, err := ensureGenerationCounterLocked()
	if err != nil {
		return 0, err
	}

	if generationCounter == math.MaxUint64 {
		return generationCounter, fmt.Errorf("counter overflow: reached max uint64 limit") //nolint:perfsprint // plain sentinel, no wrap target
	}
	generationCounter++

	pathNoiseGeneration, err := noiseGenerationPath()
	if err != nil {
		return 0, err
	}
	var outputBytes [generationWidth]byte
	binary.BigEndian.PutUint64(outputBytes[:], generationCounter)
	err = writeNoiseFileAtomic(pathNoiseGeneration, outputBytes[:])
	if err != nil {
		return 0, fmt.Errorf("write noise generation: %w", err)
	}

	pathNoiseKey, err := noiseKeyPath()
	if err != nil {
		return 0, err
	}
	err = os.Remove(pathNoiseKey)
	if err != nil && !os.IsNotExist(err) {
		return 0, fmt.Errorf("remove noise key: %w", err)
	}

	// Now all that needs to happen is a restart of concord, and the key
	// will get regenerated.

	return generationCounter, nil
}
