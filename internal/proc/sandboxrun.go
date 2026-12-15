// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/greatliontech/sandbox"
)

// SandboxMinTier is the weakest isolation an image workload accepts.
// Dynamic ROS binaries need the Strong row: the OS-under-Root row
// refuses non-static entrypoints, so anything weaker fails the start
// loudly and the reconciler retries next tick. No silent fallback.
const SandboxMinTier = sandbox.Strong

// IsImageDigest reports whether image names an image workload: a
// sha256: digest in strict lowercase hex form, matching the blob
// store digest rule the registry enforces at pull time. Anything else
// runs the existing binary path byte-identical.
func IsImageDigest(image string) bool {
	hexPart, ok := strings.CutPrefix(image, "sha256:")
	if !ok {
		return false
	}
	if len(hexPart) != 64 {
		return false
	}
	for i := range len(hexPart) {
		if !isDigestHexChar(hexPart[i]) {
			return false
		}
	}
	return true
}

// isDigestHexChar reports whether c is lowercase hex.
func isDigestHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// ResolveImageCommand picks the sandboxed argv: the spec command wins
// whole, else the image entrypoint plus command. Both empty fails
// closed: there is nothing to exec.
func ResolveImageCommand(specCmd, entrypoint, cmd []string) ([]string, error) {
	if len(specCmd) > 0 {
		return slices.Clone(specCmd), nil
	}
	merged := make([]string, 0, len(entrypoint)+len(cmd))
	merged = append(merged, entrypoint...)
	merged = append(merged, cmd...)
	if len(merged) == 0 {
		return nil, errors.New("image workload has no entrypoint") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return merged, nil
}

// MergeImageEnv overlays spec env over image env per key: the spec
// wins on conflict, image order is kept, spec-only keys append sorted
// so the result is deterministic. Image LD_ entries fail closed,
// exactly like spec LD_ entries do at submit.
func MergeImageEnv(imageEnv []string, specEnv map[string]string) ([]string, error) {
	vals := make(map[string]string, len(imageEnv)+len(specEnv))
	keys := make([]string, 0, len(imageEnv)+len(specEnv))
	for _, kv := range imageEnv {
		key, value := splitImageEnv(kv)
		err := rejectLoaderEnv(key)
		if err != nil {
			return nil, err
		}
		if _, ok := vals[key]; !ok {
			keys = append(keys, key)
		}
		vals[key] = value
	}
	for _, key := range slices.Sorted(maps.Keys(specEnv)) {
		if _, ok := vals[key]; !ok {
			keys = append(keys, key)
		}
		vals[key] = specEnv[key]
	}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+"="+vals[key])
	}
	return out, nil
}

// splitImageEnv cuts one KEY=value entry at the first equals sign. A
// bare KEY means an empty value; an empty key fails at the caller.
func splitImageEnv(kv string) (string, string) {
	key, value, _ := strings.Cut(kv, "=")
	return key, value
}

// rejectLoaderEnv refuses empty keys and LD_ prefixed keys. Loader
// overrides would hijack the sandboxed payload and its probes, which
// is never intended.
func rejectLoaderEnv(key string) error {
	if key == "" {
		return errors.New("image env entry has empty key") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if strings.HasPrefix(key, "LD_") {
		return fmt.Errorf("image env key overrides the loader, rejected: %q", key)
	}
	return nil
}

// ResolveImageWorkDir picks the sandboxed working directory: the image
// working directory when clean and absolute, else the root.
func ResolveImageWorkDir(dir string) string {
	if dir == "" {
		return "/"
	}
	if !filepath.IsAbs(dir) {
		return "/"
	}
	if filepath.Clean(dir) != dir {
		return "/"
	}
	return dir
}

// SandboxLauncher runs each StartConfig sandboxed under Root with the
// host network shared and MinTier Strong. Root is the assembled image
// rootfs for one workload; construct one launcher per image start.
type SandboxLauncher struct {
	// Root bounds the sandboxed world. Required, must exist.
	Root string
	// MemoryMB caps sandboxed memory. Zero means unlimited.
	MemoryMB int64
	// NewSandbox builds the sandbox. Nil means sandbox.New; tests
	// substitute a fake.
	NewSandbox func(sandbox.Spec) (sandbox.Sandbox, error)
}

// Start runs one process sandboxed under Root and reports its handle.
// A weaker host fails here with the tier refusal, never silently.
func (l SandboxLauncher) Start(ctx context.Context, cfg StartConfig) (Handle, error) {
	if l.Root == "" {
		return nil, fmt.Errorf("sandbox start %s: empty root", cfg.ID)
	}
	if cfg.BinPath == "" {
		return nil, fmt.Errorf("sandbox start %s: empty binary path", cfg.ID)
	}
	newFn := l.NewSandbox
	if newFn == nil {
		newFn = sandbox.New
	}
	spec := sandbox.Spec{
		Exec:    cfg.BinPath,
		Args:    cfg.Args,
		Env:     cfg.Env,
		WorkDir: cfg.Dir,
		Root:    l.Root,
		Network: true,           // shared with the host: ROS DDS keeps working
		MinTier: SandboxMinTier, // Strong: dynamic binaries need the Strong row
		Stdout:  cfg.Stdout,
		Stderr:  cfg.Stderr,
	}
	if l.MemoryMB > 0 {
		spec.Limits.MemoryBytes = uint64(l.MemoryMB) << 20
	}
	sb, err := newFn(spec)
	if err != nil {
		return nil, fmt.Errorf("sandbox start %s: %w", cfg.ID, err)
	}
	err = sb.Start(ctx)
	if err != nil {
		_ = sb.Destroy() //nolint:errcheck // best-effort teardown after failed start
		return nil, fmt.Errorf("sandbox start %s: %w", cfg.ID, err)
	}
	h := &sandboxHandle{sbox: sb, exited: make(chan ExitStatus, 1)}
	go waitSandbox(sb, h.exited)
	return h, nil
}

// sandboxHandle is the SandboxLauncher handle: the sandbox plus a
// waiter goroutine feeding one buffered outcome. The kernel pid stays
// behind the sandbox boundary, so PID reports 0.
type sandboxHandle struct {
	sbox   sandbox.Sandbox
	exited chan ExitStatus
}

// PID reports 0: the sandboxed pid is not visible to the host.
func (h *sandboxHandle) PID() int {
	return 0
}

// Signal delivers a signal to the sandboxed process.
func (h *sandboxHandle) Signal(sig os.Signal) error {
	err := h.sbox.Signal(sig)
	if err != nil {
		return fmt.Errorf("sandbox signal: %w", err)
	}
	return nil
}

// Exited reports the sandboxed outcome exactly once, then stays ready.
func (h *sandboxHandle) Exited() <-chan ExitStatus {
	return h.exited
}

// waitSandbox reaps one sandboxed run into the buffered channel, then
// tears the sandbox down. A wait failure reports code -1; a clean wait
// passes the payload code through, non-zero included, with a nil error.
func waitSandbox(sb sandbox.Sandbox, exited chan<- ExitStatus) {
	es, err := sb.Wait()
	_ = sb.Destroy() //nolint:errcheck // best-effort teardown after reap
	if err != nil {
		exited <- ExitStatus{Code: -1, Err: fmt.Errorf("sandbox wait: %w", err)}
		return
	}
	exited <- ExitStatus{Code: es.Code}
}
