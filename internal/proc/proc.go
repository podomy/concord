// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package proc runs workloads as host binaries.
//
// It owns host process lifecycle only: start from a materialized binary
// path, report the pid and exit, signal on request. No cgroup, no
// namespaces, no networking. Higher layers decide what to run and when
// to restart it; this package only carries out the mechanics. Image
// digests run sandboxed instead of bare on the host.
package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/google/uuid"
)

// ExitStatus is the outcome of one process run: the wait exit code plus
// the wait error. Err is nil exactly on a clean zero exit: a non-zero
// exit carries the wait error on both the host and sandbox paths, and a
// transport failure reports code -1 with the failure cause.
type ExitStatus struct {
	// Err is the wait error, nil only on a clean zero exit.
	Err error
	// Code is the process exit code, or -1 when no code is available.
	Code int
}

// Handle is one running or finished host process.
type Handle interface {
	// PID reports the host pid started for the workload, or 0 when no
	// host pid exists: sandboxed runs stay behind the boundary and
	// report 0.
	PID() int
	// Signal delivers a signal to the running process.
	Signal(os.Signal) error
	// Exited reports the process outcome on the first receive, then
	// stays ready: the channel closes after the single send, so later
	// receives return the zero value immediately instead of blocking.
	Exited() <-chan ExitStatus
}

// StartConfig carries everything Launcher.Start needs for one run.
type StartConfig struct {
	// ID names the workload being started. The sandbox launcher
	// carries it into the cgroup leaf name so the workload identity
	// stays visible inside the payload, and always into the payload
	// environment as CONCORD_WORKLOAD_ID (with CONCORD_ASSIGNMENT_EPOCH
	// beside it) when ID is set: the named leaf is best-effort on hosts
	// without cgroup delegation, and the environment is the identity
	// channel that survives there. A nil ID means no identity. Every
	// launcher also uses it for error context.
	ID uuid.UUID
	// Epoch is the workload assignment epoch. The sandbox launcher
	// carries it into the cgroup leaf name next to ID so each
	// reassignment lands on a fresh leaf path, and into
	// CONCORD_ASSIGNMENT_EPOCH in the payload environment whenever ID
	// is set. Launchers without a cgroup leaf ignore it.
	Epoch uint64
	// BinPath is the materialized executable path. It must exist and be
	// executable; Start fails otherwise without spawning anything.
	BinPath string
	// Args are the process arguments, excluding argv[0]. The launcher
	// always execs BinPath as argv[0]; empty Args runs the binary bare.
	Args []string
	// Env holds extra KEY=value entries appended to the daemon environment.
	Env []string
	// Dir is the process working directory. Empty means inherit.
	Dir string
	// Stdout and Stderr receive process output. Nil discards that stream.
	Stdout io.Writer
	// Stderr receives process error output. Nil discards that stream.
	Stderr io.Writer
}

// Launcher starts host processes. Implementations must be safe for
// concurrent use: the reconciler starts and stops many workloads.
type Launcher interface {
	// Start runs one process from cfg and reports its handle. A failure
	// to spawn (missing binary, bad directory) returns an error and no
	// handle; a spawned process reports its outcome on Exited.
	Start(ctx context.Context, cfg StartConfig) (Handle, error)
}

// osExecHandle is the production Handle: one exec.Cmd plus a waiter
// goroutine feeding one buffered outcome, then closing the channel so
// late readers stay unblocked with the zero value.
type osExecHandle struct {
	cmd    *exec.Cmd
	pid    int
	exited chan ExitStatus
}

// PID reports the host pid started for the workload.
func (h *osExecHandle) PID() int {
	return h.pid
}

// Signal delivers a signal to the running process.
func (h *osExecHandle) Signal(sig os.Signal) error {
	if h.cmd.Process == nil {
		return fmt.Errorf("signal pid %d: no process", h.pid)
	}
	err := h.cmd.Process.Signal(sig)
	if err != nil {
		return fmt.Errorf("signal pid %d: %w", h.pid, err)
	}
	return nil
}

// Exited reports the process outcome on the first receive, then stays
// ready on the closed channel.
func (h *osExecHandle) Exited() <-chan ExitStatus {
	return h.exited
}

// buildOsEnv builds the environment for one OsLauncher start: the
// daemon environment with cfg.Env appended. When cfg.ID is set, the
// shared identityEnv helper strips CONCORD_WORKLOAD_ID and
// CONCORD_ASSIGNMENT_EPOCH from both the inherited daemon env and
// cfg.Env, then appends the authoritative launcher values last, so a
// spoofed identity entry in either source never reaches the payload
// (the same contract as the sandbox launcher). Filtering covers the
// identity keys only: other daemon variables (CONCORD_CLOCK_OFFSET and
// the rest) still inherit, and broader env scrubbing is out of scope.
// A nil ID carries no identity, mirroring the sandbox launcher's
// nil-ID contract: the environment stays untouched, spoofed keys in
// cfg.Env included (that is the spec author's own env).
func buildOsEnv(cfg StartConfig) []string {
	env := append(os.Environ(), cfg.Env...)
	if cfg.ID == uuid.Nil {
		return env
	}
	return identityEnv(env, cfg.ID.String(), cfg.Epoch)
}

// OsLauncher starts real host processes with os/exec.
type OsLauncher struct{}

// Start runs one process from cfg and reports its handle.
func (OsLauncher) Start(ctx context.Context, cfg StartConfig) (Handle, error) {
	if cfg.BinPath == "" {
		return nil, fmt.Errorf("start workload %s: empty binary path", cfg.ID)
	}
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("start workload %s: %w", cfg.ID, err)
	}
	// Deliberately not CommandContext: the reconciler owns graceful
	// shutdown (SIGTERM drain with SIGKILL escalation through the
	// handle), so cancelling the loop context must not SIGKILL
	// workloads out from under the drain. The ctx check above still
	// aborts a start that was already cancelled before launch.
	cmd := exec.Command(cfg.BinPath, cfg.Args...) //nolint:gosec,noctx // BinPath is the staged workload binary from a content-addressed digest, argv from the workload spec; ctx must not kill it (see above)
	cmd.SysProcAttr = hostProcAttr()
	cmd.Dir = cfg.Dir
	cmd.Env = buildOsEnv(cfg)
	if cfg.Stdout != nil {
		cmd.Stdout = cfg.Stdout
	}
	if cfg.Stderr != nil {
		cmd.Stderr = cfg.Stderr
	}
	err = cmd.Start()
	if err != nil {
		return nil, fmt.Errorf("start workload %s: %w", cfg.ID, err)
	}
	h := &osExecHandle{
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		exited: make(chan ExitStatus, 1),
	}
	go func() {
		werr := cmd.Wait()
		code := 0
		if werr != nil {
			code = -1
			exitErr, ok := errors.AsType[*exec.ExitError](werr)
			if ok {
				code = exitErr.ExitCode()
			}
		}
		h.exited <- ExitStatus{Err: werr, Code: code}
		close(h.exited)
	}()
	return h, nil
}
