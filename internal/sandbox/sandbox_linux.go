// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Lifecycle states of one impl run.
const (
	stateNew = iota
	stateStarting
	stateRunning
	stateEnded
)

// Lifecycle sentinels returned directly by Start, Wait, and Signal.
var (
	errAlreadyStarted = errors.New("sandbox: already started")
	errNotStarted     = errors.New("sandbox: not started")
	errSignalTooEarly = errors.New("sandbox: signal before start completes")
	errStartAborted   = errors.New("sandbox: start aborted by destroy")
	errInitDied       = errors.New("sandbox: init died before composing (a package init of this binary must not act under " + markerInit + ")")
)

// impl is the Linux Sandbox implementation. One impl serves exactly
// one Start; concurrent Wait and Destroy are safe, Destroy during
// Start waits for the start to resolve before acting.
type impl struct {
	spec Spec

	mu             sync.Mutex
	state          int
	startDone      chan struct{}
	waitDone       chan struct{}
	destroyEpoch   *destroyEpoch
	cmd            *exec.Cmd
	reaped         bool
	lease          *cgroupLease
	accounting     AccountingMode
	outcome        *waitOutcome
	finalStats     Stats
	finished       bool
	destroyed      bool
	abortRequested bool
}

// destroyEpoch is one Destroy ownership epoch. The owner writes err
// before closing done; waiters read err after done closes, so the
// channel close orders the write without the impl mutex. A failed
// teardown that resets the latch installs a fresh epoch, so stale
// results can never leak across epochs.
type destroyEpoch struct {
	done chan struct{}
	err  error
}

// waitOutcome is the memoized result of the single reap.
type waitOutcome struct {
	status ExitStatus
	err    error
}

// New validates spec and returns a Sandbox ready to Start. It performs
// no syscalls beyond validation and never probes the host; call Probe
// or Start to learn whether the host can provide the isolation.
func New(spec Spec) (Sandbox, error) {
	validated, err := validateSpec(spec)
	if err != nil {
		return nil, err
	}
	return &impl{spec: validated}, nil
}

// cloneFlags returns the namespace clone flags for one launch. The
// network namespace is created only when withNet is set; production
// launches share the host network and pass false.
func cloneFlags(withNet bool) uintptr {
	flags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
	if withNet {
		flags |= syscall.CLONE_NEWNET
	}
	return flags
}

// cloneAttr builds the SysProcAttr for a namespace clone with the
// caller mapped as container root and a death signal tied to the
// creating thread.
func cloneAttr(withNet bool) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:  cloneFlags(withNet),
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
}

// probeCache holds clone probe results per flag set. Successes are
// cached for the process life; definitive refusals are cached for
// five minutes so a transient-looking refusal (for example namespace
// exhaustion surfacing as EINVAL) cannot poison every later Start.
// Transient failures are never cached at all.
type probeCache struct {
	mu   sync.Mutex
	core probeEntry
	net  probeEntry
}

// probeEntry is one cached clone probe result.
type probeEntry struct {
	err       error
	done      bool
	expiresAt time.Time
}

// valid reports whether the entry may still be reused.
func (e probeEntry) valid(now time.Time) bool {
	if !e.done {
		return false
	}
	return e.err == nil || now.Before(e.expiresAt)
}

// cachedProbes is the process-wide probe result store.
var cachedProbes probeCache

// Probe reports whether this host can provide the sandbox isolation
// for a launch with the given network choice. Definitive refusals are
// returned as *HostError; transient failures return a wrapped error
// and are not cached.
func Probe(ctx context.Context, network bool) error {
	var lacking []string
	if !seccompSupported() {
		lacking = append(lacking, "seccomp architecture "+runtime.GOARCH)
	} else if !seccompKillAvailable() {
		lacking = append(lacking, "SECCOMP_RET_KILL_PROCESS")
	}
	coreLacking, err := probeDimension(ctx, false)
	if err != nil {
		return err
	}
	lacking = append(lacking, coreLacking...)
	if !network {
		netLacking, err := probeDimension(ctx, true)
		if err != nil {
			return err
		}
		lacking = append(lacking, netLacking...)
	}
	if len(lacking) > 0 {
		return &HostError{Lacking: lacking}
	}
	return nil
}

// probeDimension runs one clone probe and folds a definitive host
// refusal into lacking labels; transient errors pass through.
func probeDimension(ctx context.Context, withNet bool) ([]string, error) {
	err := probeCloneCached(ctx, withNet)
	if err == nil {
		return nil, nil
	}
	hostErr, isHostErr := errors.AsType[*HostError](err)
	if isHostErr {
		return hostErr.Lacking, nil
	}
	return nil, err
}

// probeCloneCached runs or reuses the namespace clone probe for one
// flag set, caching only definitive refusals.
func probeCloneCached(ctx context.Context, withNet bool) error {
	now := time.Now()
	cachedProbes.mu.Lock()
	entry := cachedProbes.core
	if withNet {
		entry = cachedProbes.net
	}
	if entry.valid(now) {
		err := entry.err
		cachedProbes.mu.Unlock()
		return err
	}
	cachedProbes.mu.Unlock()

	err, definitive := probeCloneOnce(ctx, withNet)
	if definitive {
		entry := probeEntry{err: err, done: true}
		if err != nil {
			entry.expiresAt = time.Now().Add(5 * time.Minute)
		}
		cachedProbes.mu.Lock()
		if withNet {
			cachedProbes.net = entry
		} else {
			cachedProbes.core = entry
		}
		cachedProbes.mu.Unlock()
	}
	return err
}

// probeTimeout bounds every probe exec (clone probes and the
// systemctl delegation query) regardless of the caller's deadline:
// a wedged probe child must not hold a probe lock or a Start caller
// indefinitely. It always derives from the caller's context, so an
// earlier caller deadline still wins.
const probeTimeout = 5 * time.Second

// probeContext derives a short-timeout context for one probe exec.
func probeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, probeTimeout)
}

// probeCloneOnce execs a probe child under the candidate clone flags.
// The child exits 0 from the re-exec init before doing any work, so
// this tests clone, id mapping, and self-exec only.
func probeCloneOnce(ctx context.Context, withNet bool) (error, bool) {
	probeCtx, cancel := probeContext(ctx)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/proc/self/exe")
	cmd.Env = []string{markerInit + "=1", markerProbe + "=1"}
	cmd.SysProcAttr = cloneAttr(withNet)
	err := cmd.Run()
	if err == nil {
		return nil, true
	}
	exitErr, isExitErr := errors.AsType[*exec.ExitError](err)
	if isExitErr {
		return fmt.Errorf("sandbox: probe child exited with %d (init contract breach): %w", exitErr.ExitCode(), err), false
	}
	name := "namespaces"
	if withNet {
		name = "network namespace"
	}
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EACCES, syscall.EINVAL, syscall.ENOSYS} {
		if errors.Is(err, errno) {
			return &HostError{Lacking: []string{name}}, true
		}
	}
	return fmt.Errorf("sandbox: probe %s: %w", name, err), false
}

// nativeELF returns the expected ELF machine and class for this build.
func nativeELF() (uint16, byte, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 62, 2, true // EM_X86_64, ELFCLASS64
	case "arm64":
		return 183, 2, true // EM_AARCH64, ELFCLASS64
	case "arm":
		return 40, 1, true // EM_ARM, ELFCLASS32
	case "riscv64":
		return 243, 2, true // EM_RISCV, ELFCLASS64
	case "386":
		return 3, 1, true // EM_386, ELFCLASS32
	default:
		return 0, 0, false
	}
}

// checkEntryELF verifies a readable ELF entrypoint matches the native
// machine and class. Scripts and unreadable (for example
// execute-only) files pass: the kernel resolves a shebang interpreter
// inside the pivoted root, and the seccomp arch guard kills foreign
// ABI code at its first syscall. A missing entrypoint is refused.
func checkEntryELF(rootAbs, execPath string) error {
	full := filepath.Join(rootAbs, filepath.FromSlash(strings.TrimPrefix(execPath, "/")))
	info, err := os.Stat(full)
	if err != nil {
		return fmt.Errorf("%w: entrypoint %s: %w", errUndeliverable, execPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: entrypoint %s is not a regular file", errUndeliverable, execPath)
	}
	f, err := os.Open(full) //nolint:gosec // path is the root-joined entrypoint under the assembled rootfs
	if err != nil {
		return nil // unreadable entries pass; arch guard is the backstop
	}
	defer func() {
		_ = f.Close() //nolint:errcheck // read-only check descriptor
	}()
	var hdr [64]byte
	n, readErr := f.ReadAt(hdr[:], 0)
	if readErr != nil && n < 20 {
		return nil // truncated or non-ELF content passes like a script
	}
	machine, class, isELF := elfHeader(hdr[:], n)
	if !isELF {
		return nil
	}
	wantMachine, wantClass, known := nativeELF()
	if !known {
		return fmt.Errorf("%w: unknown native ABI on %s", errUndeliverable, runtime.GOARCH)
	}
	if class != wantClass || machine != wantMachine {
		return fmt.Errorf("%w: entrypoint %s is ELF class %d machine %d, native is class %d machine %d", errUndeliverable, execPath, class, machine, wantClass, wantMachine)
	}
	return nil
}

// elfHeader extracts machine and class from an ELF header prefix. It
// reports false for anything that is not a readable ELF header
// (scripts, truncated files).
func elfHeader(hdr []byte, n int) (machine uint16, class byte, isELF bool) {
	if n < 20 || hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return 0, 0, false
	}
	switch hdr[5] {
	case 1: // ELFDATA2LSB: native machine read little-endian
		return binary.LittleEndian.Uint16(hdr[18:20]), hdr[4], true
	case 2: // ELFDATA2MSB: no supported target is big-endian, so report a machine that never matches
		return 0, hdr[4], true
	default:
		return 0, 0, false
	}
}

// checkRoot validates Root contents the launch depends on and reports
// whether the init child must stage a tmpfs root (either /proc or /dev
// missing). Symlink or non-directory /proc and /dev are refused.
func checkRoot(spec Spec) (string, bool, error) {
	rootAbs := filepath.Clean(spec.Root)
	info, err := os.Stat(rootAbs)
	if err != nil {
		return "", false, fmt.Errorf("%w: root %s: %w", errUndeliverable, rootAbs, err)
	}
	if !info.IsDir() {
		return "", false, fmt.Errorf("%w: root %s is not a directory", errUndeliverable, rootAbs)
	}
	stage := false
	for _, name := range []string{"proc", "dev"} {
		li, lerr := os.Lstat(filepath.Join(rootAbs, name))
		if errors.Is(lerr, fs.ErrNotExist) {
			stage = true
			continue
		}
		if lerr != nil {
			return "", false, fmt.Errorf("sandbox: stat root %s: %w", name, lerr)
		}
		if li.Mode()&fs.ModeSymlink != 0 || !li.IsDir() {
			return "", false, fmt.Errorf("%w: root %s must be a directory", errUndeliverable, name)
		}
	}
	workFull := filepath.Join(rootAbs, filepath.FromSlash(strings.TrimPrefix(spec.WorkDir, "/")))
	winfo, err := os.Stat(workFull)
	if err != nil {
		return "", false, fmt.Errorf("%w: workdir %s: %w", errUndeliverable, spec.WorkDir, err)
	}
	if !winfo.IsDir() {
		return "", false, fmt.Errorf("%w: workdir %s is not a directory", errUndeliverable, spec.WorkDir)
	}
	return rootAbs, stage, nil
}

// Start probes the host, resolves the world, plans bounds, and launches
// the payload through the re-exec init child. It returns only after
// the payload execve has happened, so a nil error means the payload
// is running. Every failure path reaps the init and releases the
// cgroup lease before returning.
func (s *impl) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.state != stateNew {
		s.mu.Unlock()
		return errAlreadyStarted //nolint:wrapcheck // plain sentinel, no wrap target
	}
	s.state = stateStarting
	s.startDone = make(chan struct{})
	s.waitDone = make(chan struct{})
	s.destroyEpoch = &destroyEpoch{done: make(chan struct{})}
	startDone := s.startDone
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.state == stateStarting {
			s.state = stateEnded
		}
		s.mu.Unlock()
		close(startDone)
	}()

	rootAbs, stageRoot, lease, mode, err := s.prepareLaunch(ctx)
	if err != nil {
		return fmt.Errorf("sandbox start: %w", err)
	}
	cleanupLease := func() {
		if lease != nil {
			err := lease.delete()
			if err == nil {
				s.mu.Lock()
				s.lease = nil
				s.mu.Unlock()
			}
		}
	}

	cfg := s.buildInitConfig(rootAbs, stageRoot, mode, lease)
	cmd := s.newLaunchCmd(lease)

	err = s.launchInit(ctx, cmd, cfg, lease)
	if lease != nil {
		_ = lease.closeFD() //nolint:errcheck // clone already consumed the descriptor
	}
	if err != nil {
		cleanupLease()
		return fmt.Errorf("sandbox start: %w", err)
	}
	s.mu.Lock()
	if s.state == stateStarting {
		s.state = stateRunning
	}
	s.mu.Unlock()
	return nil
}

// prepareLaunch probes the host, resolves the root, checks the
// entrypoint, and plans bounds, honoring a Destroy abort requested
// during the pre-launch window.
func (s *impl) prepareLaunch(ctx context.Context) (string, bool, *cgroupLease, accountingMode, error) {
	err := Probe(ctx, s.spec.Network)
	if err != nil {
		return "", false, nil, accountingNone, err
	}
	if s.startAborted() {
		return "", false, nil, accountingNone, errStartAborted //nolint:wrapcheck // plain sentinel, no wrap target
	}
	rootAbs, stageRoot, err := checkRoot(s.spec)
	if err != nil {
		return "", false, nil, accountingNone, err
	}
	err = checkEntryELF(rootAbs, s.spec.Exec)
	if err != nil {
		return "", false, nil, accountingNone, err
	}
	lease, mode, err := planBounds(ctx, s.spec.MemoryBytes, s.spec.PidsMax, s.spec.WorkloadID, s.spec.AssignmentEpoch, s.spec.Logger)
	if err != nil {
		return "", false, nil, accountingNone, err
	}
	s.mu.Lock()
	s.lease = lease
	s.accounting = mode.toPublic()
	s.mu.Unlock()
	if s.startAborted() {
		if lease != nil {
			derr := lease.delete()
			if derr == nil {
				s.mu.Lock()
				s.lease = nil
				s.mu.Unlock()
			}
		}
		return "", false, nil, accountingNone, errStartAborted //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return rootAbs, stageRoot, lease, mode, nil
}

// buildInitConfig assembles the init child configuration from the
// resolved spec and bounds decision.
func (s *impl) buildInitConfig(rootAbs string, stageRoot bool, mode accountingMode, lease *cgroupLease) initConfig {
	cfg := initConfig{
		WorkDir:     s.spec.WorkDir,
		Cmd:         s.spec.Exec,
		Args:        s.spec.Args,
		Env:         s.spec.Env,
		Root:        rootAbs,
		StageRoot:   stageRoot,
		DenyNetwork: !s.spec.Network,
		LastCap:     probeLastCap(),
	}
	// Record this process's network namespace so the init child can
	// prove a DenyNetwork launch really left it (see
	// validateDenyNetwork). Zero on stat failure fails closed there.
	hostNetNS, inoErr := netNSInode()
	if inoErr == nil {
		cfg.HostNetNSInode = hostNetNS
	}
	if mode == accountingRlimits && s.spec.MemoryBytes > 0 {
		cfg.LateRlimits = []rlimitValue{{Resource: int(syscall.RLIMIT_AS), Cur: s.spec.MemoryBytes, Max: s.spec.MemoryBytes}}
	}
	if lease != nil && s.spec.PidsMax > 0 {
		cfg.PidsMaxFile = lease.pidsMaxFile()
		cfg.PidsMax = s.spec.PidsMax
	}
	return cfg
}

// newLaunchCmd builds the re-exec command for the init child with
// the namespace clone attributes for this spec. It deliberately
// does not use CommandContext: the caller's context governs only
// the launch exchange (see the watcher in launchInit), and must not
// kill a payload that Start has already reported as running.
func (s *impl) newLaunchCmd(lease *cgroupLease) *exec.Cmd {
	cmd := exec.Command("/proc/self/exe") //nolint:noctx // launch context is enforced by the watcher in launchInit, which detaches at Start success
	cmd.Env = []string{markerInit + "=1", markerInitFD + "=3", markerStatusFD + "=4"}
	cmd.Stdout = s.spec.Stdout
	cmd.Stderr = s.spec.Stderr
	attr := cloneAttr(!s.spec.Network)
	if lease != nil && lease.useCgroupFD() {
		attr.UseCgroupFD = true
		attr.CgroupFD = lease.fd()
	}
	cmd.SysProcAttr = attr
	return cmd
}

// toPublic converts the internal accounting mode to the public one.
func (m accountingMode) toPublic() AccountingMode {
	switch m {
	case accountingNone:
		return AccountingNone
	case accountingRlimits:
		return AccountingRlimits
	case accountingCgroups:
		return AccountingCgroups
	default:
		return AccountingNone
	}
}

// launchInit runs the re-exec pipe protocol: it starts the init child,
// publishes the command, migrates into the lease when required, streams
// the JSON config concurrently with draining the status pipe, and
// classifies the outcome by the status bytes. On failure it kills and
// reaps the init exactly once.
func (s *impl) launchInit(ctx context.Context, cmd *exec.Cmd, cfg initConfig, lease *cgroupLease) error {
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("sandbox: config pipe: %w", err)
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		closeIgnoredFile(cfgR)
		closeIgnoredFile(cfgW)
		return fmt.Errorf("sandbox: status pipe: %w", err)
	}
	cmd.ExtraFiles = []*os.File{cfgR, statusW}

	err = cmd.Start()
	closeIgnoredFile(cfgR)
	closeIgnoredFile(statusW)
	if err != nil {
		closeIgnoredFile(cfgW)
		closeIgnoredFile(statusR)
		return fmt.Errorf("sandbox: start init: %w", err)
	}
	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()

	// claim arbitrates the cancel-vs-launched race: exactly one side
	// wins the pending-to-terminal CAS. The watcher claims aborted
	// before killing; exchangeConfig claims launched the moment the
	// payload exec is proven. A plain bool load/store race let a
	// cancel that passed the load check kill a payload Start was
	// about to report as running.
	var claim launchClaim
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if !claim.claimAborted() {
				return
			}
			if cmd.Process != nil {
				_ = cmd.Process.Kill() //nolint:errcheck // aborting the in-flight start only; watcher stops at launch return
			}
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	err = s.migrateLease(cmd, lease, cfgW, statusR, &claim)
	if err != nil {
		return err
	}
	err = s.exchangeConfig(ctx, cmd, cfg, cfgW, statusR, &claim)
	return err
}

// Launch claim states: pending wins exactly one transition.
const (
	launchPending int32 = iota
	launchLaunched
	launchAborted
)

// launchClaim is the CAS state machine arbitrating the launch watcher
// against exchangeConfig.
type launchClaim struct {
	state atomic.Int32
}

// claimLaunched transitions pending to launched, reporting whether
// this caller won the claim.
func (c *launchClaim) claimLaunched() bool {
	return c.state.CompareAndSwap(launchPending, launchLaunched)
}

// claimAborted transitions pending to aborted, reporting whether
// this caller won the claim.
func (c *launchClaim) claimAborted() bool {
	return c.state.CompareAndSwap(launchPending, launchAborted)
}

// migrateLease moves the init child into its cgroup lease when the
// lease did not clone it in. On failure it claims aborted, then kills
// and reaps the init (the watcher may already have claimed aborted
// and killed; this path remains the sole reaper).
func (s *impl) migrateLease(cmd *exec.Cmd, lease *cgroupLease, cfgW, statusR *os.File, claim *launchClaim) error {
	if lease == nil || lease.useCgroupFD() {
		return nil
	}
	err := lease.migrate(cmd.Process.Pid)
	if err != nil {
		claim.claimAborted()
		s.killAndReapInit(cmd)
		closeIgnoredFile(cfgW)
		closeIgnoredFile(statusR)
		return fmt.Errorf("sandbox: enter cgroup: %w", err)
	}
	return nil
}

// exchangeConfig streams the JSON config while draining the status
// pipe, then classifies the outcome. On proven payload exec it claims
// launched before returning; losing that claim to the watcher means
// the payload was aborted under it, so it kills/reaps and returns the
// context error instead of reporting a running payload. On failure
// it claims aborted and kills/reaps through killAndReapInit.
func (s *impl) exchangeConfig(ctx context.Context, cmd *exec.Cmd, cfg initConfig, cfgW, statusR *os.File, claim *launchClaim) error {
	writeDone := make(chan error, 1)
	go func() {
		encErr := json.NewEncoder(cfgW).Encode(cfg)
		closeErr := cfgW.Close()
		if encErr == nil {
			encErr = closeErr
		}
		writeDone <- encErr
	}()
	status, readErr := io.ReadAll(statusR)
	closeIgnoredFile(statusR)
	encErr := <-writeDone

	err := classifyInitStatus(status, readErr, encErr, ctx.Err())
	if err == nil {
		if claim.claimLaunched() {
			return nil
		}
		s.killAndReapInit(cmd)
		ctxErr := ctx.Err()
		if ctxErr != nil {
			return fmt.Errorf("sandbox: init interrupted: %w", ctxErr)
		}
		return fmt.Errorf("sandbox: launch aborted: %w", context.Canceled)
	}
	claim.claimAborted()
	s.killAndReapInit(cmd)
	if errors.Is(err, errInitDied) && s.startAborted() {
		return errStartAborted //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return err
}

// classifyInitStatus maps the status pipe bytes to a typed failure,
// or nil when the sentinel proves the payload execed.
func classifyInitStatus(status []byte, readErr, encErr, ctxErr error) error {
	text := string(status)
	if text == statusExeced {
		return nil
	}
	switch {
	case strings.HasPrefix(text, "\x00E") || strings.HasPrefix(text, "E"):
		reason := strings.TrimPrefix(strings.TrimPrefix(text, "\x00"), "E")
		return fmt.Errorf("%w: %s", errUndeliverable, reason)
	case strings.HasPrefix(text, "A"):
		return fmt.Errorf("%w: %s", errApplyFailed, strings.TrimPrefix(text, "A"))
	case text == "":
		if ctxErr != nil {
			return fmt.Errorf("sandbox: init interrupted: %w", ctxErr)
		}
		if readErr != nil {
			return fmt.Errorf("sandbox: read init status: %w", readErr)
		}
		if encErr != nil {
			return fmt.Errorf("sandbox: init died before reading config: %w", encErr)
		}
		return errInitDied //nolint:wrapcheck // plain sentinel, no wrap target
	default:
		return fmt.Errorf("sandbox: unreadable init status %q", text)
	}
}

// killAndReapInit kills the init child and reaps it exactly once,
// recording the reap so Wait and Destroy never re-wait it.
func (s *impl) killAndReapInit(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill() //nolint:errcheck // already-exited init is the expected case here
	}
	_ = cmd.Wait() //nolint:errcheck // reaping a killed init; outcome is classified from status bytes
	s.markReaped()
}

// closeIgnoredFile closes f ignoring errors: pipe cleanup on failure
// paths, where the peer state matters more than the close result.
func closeIgnoredFile(f *os.File) {
	_ = f.Close() //nolint:errcheck // best-effort pipe cleanup
}

// markReaped records that launchInit already reaped the init process.
func (s *impl) markReaped() {
	s.mu.Lock()
	s.reaped = true
	s.mu.Unlock()
}

// reap waits for the payload and maps its wait status. It is called
// exactly once, by the first Wait.
func (s *impl) reap(cmd *exec.Cmd) (ExitStatus, error) {
	err := cmd.Wait()
	if err == nil {
		return ExitStatus{Code: 0}, nil
	}
	exitErr, isExitErr := errors.AsType[*exec.ExitError](err)
	if isExitErr {
		ws, ok := exitErr.Sys().(syscall.WaitStatus)
		if ok && ws.Signaled() {
			return ExitStatus{Code: 128 + int(ws.Signal()), Signaled: true, Signal: ws.Signal()}, nil
		}
		return ExitStatus{Code: exitErr.ExitCode()}, nil
	}
	return ExitStatus{Code: -1}, fmt.Errorf("sandbox: wait: %w", err)
}

// Wait blocks until the payload exits and returns its memoized
// outcome. Concurrent and later calls return the same result without
// re-waiting.
func (s *impl) Wait() (ExitStatus, error) {
	s.mu.Lock()
	if s.state == stateStarting {
		startDone := s.startDone
		s.mu.Unlock()
		<-startDone
		s.mu.Lock()
	}
	if s.outcome != nil {
		outcome := s.outcome
		done := s.waitDone
		s.mu.Unlock()
		<-done
		return outcome.status, outcome.err
	}
	if s.cmd == nil || s.reaped {
		s.mu.Unlock()
		return ExitStatus{Code: -1}, errNotStarted //nolint:wrapcheck // plain sentinel, no wrap target
	}
	outcome := &waitOutcome{}
	s.outcome = outcome
	done := s.waitDone
	cmd := s.cmd
	lease := s.lease
	accounting := s.accounting
	s.mu.Unlock()

	status, err := s.reap(cmd)

	stats := Stats{Accounting: accounting}
	if lease != nil {
		peak, kills := lease.stats()
		stats.MemoryPeakBytes = peak
		stats.MemoryKills = kills
	}
	if lease != nil {
		// The payload outcome above is never masked by lease cleanup:
		// a leaf that refuses removal (processes still draining) keeps
		// s.lease set so a later Destroy retries the delete, while
		// Wait reports the reap itself. Converting a clean exit into
		// an error here made callers retry or misreport dead payloads.
		derr := lease.delete()
		if derr == nil {
			s.mu.Lock()
			s.lease = nil
			s.mu.Unlock()
		}
	}

	outcome.status = status
	outcome.err = err
	s.mu.Lock()
	s.reaped = true
	s.finalStats = stats
	s.finished = true
	if s.state == stateStarting || s.state == stateRunning {
		s.state = stateEnded
	}
	s.mu.Unlock()
	close(done)
	return status, err
}

// Signal delivers sig to the payload leader (the namespace init). It
// does not signal the payload's children directly; if the leader
// dies, the pid namespace teardown kills them. Signalling before
// Start completes returns an error rather than racing the launch.
func (s *impl) Signal(sig os.Signal) error {
	s.mu.Lock()
	state := s.state
	cmd := s.cmd
	s.mu.Unlock()
	if state == stateStarting {
		return errSignalTooEarly //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if cmd == nil || cmd.Process == nil {
		return fmt.Errorf("sandbox: signal %s: no process", sig)
	}
	err := cmd.Process.Signal(sig)
	if err != nil {
		return fmt.Errorf("sandbox: signal %s: %w", sig, err)
	}
	return nil
}

// Destroy kills the run by its strongest tie (cgroup kill where a
// lease exists, then SIGKILL to the namespace init) and reaps it
// through Wait. Called during Start, it aborts the in-flight start
// first. Concurrent Destroy calls wait for the tearing-down owner.
// Destroy is idempotent, and a no-op before Start.
func (s *impl) Destroy() error {
	s.mu.Lock()
	if s.state == stateNew && !s.destroyed {
		s.mu.Unlock()
		return nil
	}
	if s.destroyed {
		epoch := s.destroyEpoch
		s.mu.Unlock()
		return destroyWaitResult(epoch)
	}
	starting := s.state == stateStarting
	startDone := s.startDone
	if starting {
		s.abortRequested = true
	}
	s.mu.Unlock()

	if starting {
		s.abortInFlightStart(startDone)
	}
	s.mu.Lock()
	if s.destroyed {
		epoch := s.destroyEpoch
		s.mu.Unlock()
		return destroyWaitResult(epoch)
	}
	s.destroyed = true
	epoch := s.destroyEpoch
	cmd := s.cmd
	lease := s.lease
	s.mu.Unlock()

	err := s.teardown(cmd, lease)
	epoch.err = err
	close(epoch.done)
	return err
}

// destroyWaitResult blocks until the epoch owner finishes and
// returns that epoch's outcome.
func destroyWaitResult(epoch *destroyEpoch) error {
	if epoch == nil {
		return nil
	}
	waitChan(epoch.done)
	return epoch.err
}

// startAborted reports whether Destroy requested an abort while
// this Start was still in its pre-launch phase.
func (s *impl) startAborted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.abortRequested
}

// abortInFlightStart kills the init child published by launchInit so
// the exchange unblocks, then waits for Start to resolve. The
// command is read once under lock: if Destroy arrived before
// publication, the claim path re-reads the published command after
// the abort wait and teardown still kills it.
func (s *impl) abortInFlightStart(startDone chan struct{}) {
	s.mu.Lock()
	cmd := s.cmd
	s.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill() //nolint:errcheck // aborting the in-flight start; launchInit reaps it
	}
	<-startDone
}

// waitChan blocks on done when it is non-nil.
func waitChan(done chan struct{}) {
	if done != nil {
		<-done
	}
}

// teardown executes the claimed destruction. Finished state is
// re-read under lock at entry: a Wait owner may have claimed the
// outcome without finishing the reap yet, and that case must still
// kill and join the reap rather than skip both.
func (s *impl) teardown(cmd *exec.Cmd, lease *cgroupLease) error {
	s.mu.Lock()
	finished := s.finished || s.reaped
	s.mu.Unlock()
	if cmd == nil || finished {
		return s.deleteLeaseRetaining(lease)
	}
	killErr := killByLease(lease, cmd)
	_, waitErr := s.Wait()
	s.mu.Lock()
	retained := s.lease != nil
	if retained {
		s.destroyed = false
		s.destroyEpoch = &destroyEpoch{done: make(chan struct{})}
	}
	s.mu.Unlock()
	if retained && killErr != nil && waitErr != nil {
		return errors.Join(killErr, waitErr) //nolint:wrapcheck // Join preserves both causes by construction
	}
	if retained && killErr == nil {
		return waitErr
	}
	return killErr
}

// killByLease kills by strongest tie: cgroup.kill where a lease
// exists, then SIGKILL to the namespace init. An already-finished
// process is not an error.
func killByLease(lease *cgroupLease, cmd *exec.Cmd) error {
	var killErr error
	if lease != nil {
		killErr = lease.kill()
	}
	if cmd.Process != nil {
		err := cmd.Process.Kill()
		if err != nil && killErr == nil && !errors.Is(err, os.ErrProcessDone) {
			killErr = err
		}
	}
	return killErr
}

// deleteLeaseRetaining deletes the lease on the finished path. On
// failure the lease and the destroyed latch are retained (with a
// fresh epoch) so a later Destroy retries the delete.
func (s *impl) deleteLeaseRetaining(lease *cgroupLease) error {
	if lease == nil {
		return nil
	}
	err := lease.delete()
	if err == nil {
		s.mu.Lock()
		s.lease = nil
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	s.destroyed = false
	s.destroyEpoch = &destroyEpoch{done: make(chan struct{})}
	s.mu.Unlock()
	return err
}

// Stats returns the final accounting snapshot after Wait, live cgroup
// counters while running, or the selected accounting mode with zero
// counters under rlimits.
func (s *impl) Stats() (Stats, error) {
	s.mu.Lock()
	final := s.finalStats
	finished := s.finished
	lease := s.lease
	accounting := s.accounting
	state := s.state
	s.mu.Unlock()
	if finished {
		return final, nil
	}
	stats := Stats{Accounting: accounting}
	if lease != nil && state == stateRunning {
		peak, kills := lease.stats()
		stats.MemoryPeakBytes = peak
		stats.MemoryKills = kills
	}
	return stats, nil
}
