// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/sandbox"
)

// The internal sandbox implements one Strong-equivalent row only:
// dynamic and script binaries alike need namespaces, pivot_root and
// seccomp under a rootfs, so a host that cannot provide them fails
// the start loudly and the reconciler retries next tick. No silent
// fallback.

// IsImageDigest reports whether image names an image workload: a
// sha256: digest in strict lowercase hex form, matching the blob
// store digest rule the registry enforces at pull time. Anything else
// runs the existing binary path byte-identical. It delegates to
// blob.VerifyDigest so the hex rule stays single-sourced.
func IsImageDigest(image string) bool {
	_, err := blob.VerifyDigest(image)
	return err == nil
}

// ResolveImageCommand picks the sandboxed argv: the spec command wins
// whole (unlike Docker, which would keep the image entrypoint and
// replace only the command), else the image entrypoint plus command.
// Both empty fails closed: there is nothing to exec. Every element
// must be non-empty and argv zero must be absolute: the sandbox execs
// it directly with no PATH lookup.
func ResolveImageCommand(specCmd, entrypoint, cmd []string) ([]string, error) {
	if len(specCmd) > 0 {
		merged := slices.Clone(specCmd)
		err := checkImageArgv(merged)
		if err != nil {
			return nil, err
		}
		return merged, nil
	}
	merged := make([]string, 0, len(entrypoint)+len(cmd))
	merged = append(merged, entrypoint...)
	merged = append(merged, cmd...)
	if len(merged) == 0 {
		return nil, errors.New("image workload has no entrypoint") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	err := checkImageArgv(merged)
	if err != nil {
		return nil, err
	}
	return merged, nil
}

// imageArgvMax caps merged argv count and imageArgMax caps one
// element, mirroring workload.validateCommand so image and spec
// commands share one budget.
const (
	imageArgvMax = 64
	imageArgMax  = 8192
)

// checkImageArgv rejects empty elements, a non-absolute argv zero, and
// argv over the count and size caps. A relative entrypoint would need
// a PATH lookup the sandbox never performs, so it fails here instead
// of execing obscurely.
func checkImageArgv(argv []string) error {
	if len(argv) == 0 {
		return errors.New("image argv is empty") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if len(argv) > imageArgvMax {
		return fmt.Errorf("image argv exceeds 64 args: %d", len(argv))
	}
	for i, arg := range argv {
		if arg == "" {
			return fmt.Errorf("image argv element %d is empty", i)
		}
		if len(arg) > imageArgMax {
			return fmt.Errorf("image argv element %d exceeds 8192 bytes: %d", i, len(arg))
		}
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("image entrypoint %q is not absolute", argv[0])
	}
	return nil
}

// maxImageEnvEntries and maxImageEnvBytes bound merged image env.
// Per-entry checks bound key and value size; without count and
// total caps a crafted image config (up to the 10 MiB fetch cap)
// could encode ~1M short entries rebuilt on every start attempt.
const (
	maxImageEnvEntries = 256
	maxImageEnvBytes   = 64 << 10
)

// MergeImageEnv overlays spec env over image env per key: the spec
// wins on conflict, image order is kept, spec-only keys append sorted
// so the result is deterministic. Every entry on both sides meets spec
// env rules: shape, no LD_ loader override, bounded value, and no
// control bytes. Spec entries bypass submit validation on hand-written
// lines, so they are checked here too.
func MergeImageEnv(imageEnv []string, specEnv map[string]string) ([]string, error) {
	// Capacity is capped too: preallocating for an uncapped input would
	// rebuild a million-entry map before the count check ever ran. The
	// loops below bail the moment the distinct-key count passes the cap.
	capHint := min(len(imageEnv)+len(specEnv), maxImageEnvEntries+1)
	vals := make(map[string]string, capHint)
	keys := make([]string, 0, capHint)
	for _, kv := range imageEnv {
		key, value := splitImageEnv(kv)
		err := checkImageEnvEntry(key, value)
		if err != nil {
			return nil, err
		}
		err = addImageEnvEntry(vals, &keys, key, value)
		if err != nil {
			return nil, err
		}
	}
	for _, key := range slices.Sorted(maps.Keys(specEnv)) {
		err := checkImageEnvEntry(key, specEnv[key])
		if err != nil {
			return nil, err
		}
		err = addImageEnvEntry(vals, &keys, key, specEnv[key])
		if err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(keys))
	total := 0
	for _, key := range keys {
		total += len(key) + 1 + len(vals[key])
		if total > maxImageEnvBytes {
			return nil, fmt.Errorf("image env exceeds %d bytes", maxImageEnvBytes)
		}
		out = append(out, key+"="+vals[key])
	}
	return out, nil
}

// addImageEnvEntry records one validated entry, appending unseen keys in
// first-seen order. It bails before inserting a distinct key that would
// pass the entry cap, so oversize inputs stop at the cap instead of
// building the whole map first.
func addImageEnvEntry(vals map[string]string, keys *[]string, key, value string) error {
	_, ok := vals[key]
	if !ok {
		if len(*keys) >= maxImageEnvEntries {
			return fmt.Errorf("image env exceeds %d entries", maxImageEnvEntries)
		}
		*keys = append(*keys, key)
	}
	vals[key] = value
	return nil
}

// splitImageEnv cuts one KEY=value entry at the first equals sign. A
// bare KEY means an empty value; an empty key fails at the caller.
func splitImageEnv(kv string) (string, string) {
	key, value, _ := strings.Cut(kv, "=")
	return key, value
}

// isImageEnvKey mirrors workload.isEnvKey: ASCII letters, digits (not
// first), and underscores only. Mirrored here instead of exported from
// workload because workload keeps Image opaque and proc owns image
// policy.
func isImageEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := range len(k) {
		c := k[i]
		letter := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if letter || i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// hasImageEnvControl reports NUL and C0 control bytes plus DEL in s.
// A NUL would truncate the entry at exec; other controls smuggle
// terminal or log escapes through the boundary.
func hasImageEnvControl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// checkImageEnvEntry enforces spec env rules on one image env entry:
// control-free key shape and length, no loader override, and a
// bounded control-free value. Loader overrides would hijack the
// sandboxed payload and its probes, which is never intended.
func checkImageEnvEntry(key, value string) error {
	if hasImageEnvControl(key) {
		return fmt.Errorf("image env key carries control bytes: %q", key)
	}
	if len(key) == 0 || len(key) > 128 {
		return fmt.Errorf("image env key length out of range 1-128: %q", key)
	}
	if !isImageEnvKey(key) {
		return fmt.Errorf("image env key must match [A-Za-z_][A-Za-z0-9_]*: %q", key)
	}
	if strings.HasPrefix(key, "LD_") {
		return fmt.Errorf("image env key overrides the loader, rejected: %q", key)
	}
	if hasImageEnvControl(value) {
		return fmt.Errorf("image env value for %q carries control bytes", key)
	}
	if len(value) > 4096 {
		return fmt.Errorf("image env value for %q exceeds 4096 bytes: %d", key, len(value))
	}
	return nil
}

// ResolveImageWorkDir picks the sandboxed working directory: the image
// working directory cleaned to an absolute path, else the root. Clean
// runs first so a trailing slash maps to its directory instead of the
// root; a relative result still falls back to the root.
func ResolveImageWorkDir(dir string) string {
	if dir == "" {
		return "/"
	}
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return "/"
	}
	return clean
}

// MemBytes converts MB to bytes, saturating at MaxUint64 on overflow.
// Submit validation caps MemoryMB at 1TB, but hand-written specs bypass
// submit, so the launcher never shifts an absurd value into a small one.
// Exported so the reconciler sampler shares the one saturation rule.
func MemBytes(mb int64) uint64 {
	if mb <= 0 {
		return 0
	}
	if uint64(mb) > math.MaxUint64>>20 {
		return math.MaxUint64
	}
	return uint64(mb) << 20
}

// SandboxLauncher runs each StartConfig sandboxed under Root with
// the Strong-equivalent internal sandbox. Root bounds the sandboxed
// world for workloads sharing one rootfs; a launcher may be reused
// across starts because Start holds no mutable state.
type SandboxLauncher struct {
	// Root bounds the sandboxed world. Required, must exist.
	Root string
	// MemoryMB caps sandboxed memory. Zero means unlimited.
	MemoryMB int64
	// MaxProcs caps payload tasks on the cgroup path. Zero means
	// unlimited; requesting it where only rlimits enforcement is
	// available fails the start. Production wiring leaves it zero
	// in this iteration.
	MaxProcs int
	// Network shares the host network with the sandbox. True preserves
	// current behavior for discovery-based workloads: multicast and
	// loopback discovery keep working and the loopback registry stays
	// reachable for pulls. False isolates the network namespace
	// instead; loopback pulls then fail. Set explicitly: the zero
	// value is isolated.
	Network bool
	// NewSandbox builds the sandbox. Nil means sandbox.New; tests
	// substitute a fake.
	NewSandbox func(sandbox.Spec) (sandbox.Sandbox, error)
	// Logger receives sandbox diagnostics (the one-time empty
	// identity-leaf sweep count). Nil discards those lines.
	Logger *logs.Logger
}

// Start runs one process sandboxed under Root and reports its handle.
// A host that cannot provide the isolation fails here loudly, never
// silently.
//
// Identity contract: when cfg.ID is set, the payload environment always
// carries CONCORD_WORKLOAD_ID=<cfg.ID> and
// CONCORD_ASSIGNMENT_EPOCH=<cfg.Epoch> (decimal, epoch included even
// when zero), whether or not the sandbox could create the named cgroup
// identity leaf. The leaf is best-effort (see sandbox.Spec); the
// environment is the channel that survives a host without cgroup
// delegation, and entry-side consumption of these names lives with the
// workload entrypoint. Launcher values win over any same-named entries
// in cfg.Env so the contract resolves to exactly one value each.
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
	// A nil ID carries no workload identity: the sandbox then
	// keeps its legacy leaf naming and fallbacks, and no identity
	// environment entries are added.
	workloadID := ""
	epoch := uint64(0)
	env := cfg.Env
	if cfg.ID != uuid.Nil {
		workloadID = cfg.ID.String()
		epoch = cfg.Epoch
		env = identityEnv(cfg.Env, workloadID, cfg.Epoch)
	}
	spec := sandbox.Spec{
		Exec:            cfg.BinPath,
		Args:            cfg.Args,
		Env:             env,
		WorkDir:         cfg.Dir,
		Root:            l.Root,
		Network:         l.Network, // shared with the host when true: discovery traffic and loopback pulls keep working
		MemoryBytes:     MemBytes(l.MemoryMB),
		PidsMax:         l.MaxProcs,
		WorkloadID:      workloadID,
		AssignmentEpoch: epoch,
		Logger:          l.Logger,
		Stdout:          cfg.Stdout,
		Stderr:          cfg.Stderr,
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
	h := &sandboxHandle{sbox: sb, exited: make(chan ExitStatus, 1), id: cfg.ID}
	go waitSandbox(sb, h.exited, cfg.ID)
	return h, nil
}

// identityEnv returns env with the workload identity entries appended
// last: CONCORD_WORKLOAD_ID and CONCORD_ASSIGNMENT_EPOCH (decimal, always
// present together when an ID is set). Same-named entries already in env
// drop out first so the launcher values are the only ones the payload
// sees. The input slice is never mutated.
func identityEnv(env []string, workloadID string, epoch uint64) []string {
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if key == "CONCORD_WORKLOAD_ID" || key == "CONCORD_ASSIGNMENT_EPOCH" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "CONCORD_WORKLOAD_ID="+workloadID)
	out = append(out, "CONCORD_ASSIGNMENT_EPOCH="+strconv.FormatUint(epoch, 10))
	return out
}

// sandboxHandle is the SandboxLauncher handle: the sandbox plus a
// waiter goroutine feeding one buffered outcome, then closing the
// channel so late readers stay unblocked. The kernel pid stays
// behind the sandbox boundary, so PID reports 0: no host pid exists
// for this handle.
type sandboxHandle struct {
	sbox   sandbox.Sandbox
	exited chan ExitStatus
	id     uuid.UUID
}

// PID reports 0: the sandboxed pid is not visible to the host.
func (h *sandboxHandle) PID() int {
	return 0
}

// Signal delivers a signal to the sandboxed process.
func (h *sandboxHandle) Signal(sig os.Signal) error {
	err := h.sbox.Signal(sig)
	if err != nil {
		return fmt.Errorf("sandbox signal %s: %w", h.id, err)
	}
	return nil
}

// Exited reports the sandboxed outcome on the first receive, then
// stays ready on the closed channel.
func (h *sandboxHandle) Exited() <-chan ExitStatus {
	return h.exited
}

// waitSandbox reaps one sandboxed run into the buffered channel, then
// closes it and tears the sandbox down. A wait failure reports code -1
// with the wait cause; a clean wait passes the payload code through,
// and a non-zero payload carries an exit error like os/exec does so
// both launcher paths classify restarts alike.
func waitSandbox(sb sandbox.Sandbox, exited chan<- ExitStatus, id uuid.UUID) {
	es, err := sb.Wait()
	_ = sb.Destroy() //nolint:errcheck // best-effort teardown after reap
	if err != nil {
		exited <- ExitStatus{Code: -1, Err: fmt.Errorf("sandbox wait %s: %w", id, err)}
		close(exited)
		return
	}
	status := ExitStatus{Code: es.Code}
	if es.Code != 0 {
		status.Err = fmt.Errorf("sandbox exit code %d", es.Code)
	}
	exited <- status
	close(exited)
}
