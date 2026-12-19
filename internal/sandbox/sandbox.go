// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package sandbox runs a payload from a prepared rootfs inside Linux
// namespaces with capabilities dropped and a seccomp filter installed,
// failing closed before anything runs when the host cannot provide the
// isolation. It is a Concord-internal implementation of the Strong-row
// shape Concord's image workloads require: user, mount, pid, uts and ipc
// namespaces, a pivoted read-only root, and a memory bound enforced by
// cgroup v2 where placement allows, else RLIMIT_AS. Concord is the only
// consumer; the API is deliberately narrower than a general sandbox
// library (no tiers, no grants, no non-Linux backends).
package sandbox

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/podomy/concord/internal/logs"
)

// ErrUnsupported is returned by New and Probe on non-Linux builds.
var ErrUnsupported = errors.New("sandbox: unsupported platform")

// errUndeliverable marks init refusals caused by the request itself
// (bad workdir, failed payload exec), as opposed to host mechanism
// failures the init reports with errApplyFailed.
var errUndeliverable = errors.New("sandbox: undeliverable request")

// errApplyFailed marks host mechanism failures inside the init child
// (mount, pivot, capability drop, seccomp) after a successful clone.
var errApplyFailed = errors.New("sandbox: failed to apply isolation")

// HostError reports host capabilities that Probe found missing. It is
// a definitive statement about the host configuration, not a transient
// failure: callers may treat it as "do not retry until the host or the
// daemon configuration changes".
type HostError struct {
	// Lacking lists each missing capability in plain words.
	Lacking []string
}

// Error returns the host refusal summary.
func (e *HostError) Error() string {
	return "sandbox: host cannot provide isolation (lacking: " + strings.Join(e.Lacking, ", ") + ")"
}

// Spec describes one sandboxed payload launch. Root is required: the
// payload runs pivoted into Root with a read-only remount, so Exec and
// WorkDir are paths inside that tree. The tree is never written.
type Spec struct {
	// Exec is the tree-absolute payload path (for example "/bin/app").
	Exec string
	// Args excludes argv[0]; Exec is used as argv[0].
	Args []string
	// Env is the payload environment as KEY=value entries. Nil or
	// empty means an empty environment under Root; the host
	// environment is never inherited.
	Env []string
	// WorkDir is the tree-absolute working directory. Empty means "/".
	WorkDir string
	// Root is the host path of the prepared rootfs directory.
	Root string
	// Network false clones a fresh network namespace; true shares
	// the host network namespace (required for DDS discovery).
	Network bool
	// MemoryBytes caps payload memory, 0 means unlimited. On the
	// rlimits fallback path the cap is RLIMIT_AS (virtual address
	// space, per process), so VA-heavy runtimes can fail startup
	// under small caps even when their resident set would fit.
	MemoryBytes uint64
	// PidsMax caps tasks in the payload cgroup, 0 means unlimited.
	// It is enforced only on the cgroup path: requesting it where
	// only rlimits enforcement is available fails Start.
	PidsMax int
	// WorkloadID is the workload UUID string naming the cgroup leaf
	// as <parent>/concord/<WorkloadID>-<AssignmentEpoch>-<suffix>,
	// so the workload identity stays visible in the payload cgroup
	// path across rescheduling. Empty means no identity: leaf
	// naming and accounting fallbacks are unchanged. The named leaf
	// is best-effort: when the host cannot provide one (no cgroup2
	// mount, no delegation, controllers unavailable), Start proceeds
	// on the legacy accounting an unnamed workload would get and the
	// identity travels through the environment instead. The launcher
	// sets CONCORD_WORKLOAD_ID=<WorkloadID> and
	// CONCORD_ASSIGNMENT_EPOCH=<AssignmentEpoch> in Env whenever
	// WorkloadID is set, leaf or no leaf; entry-side consumption of
	// that contract lives with the workload entrypoint. A stated
	// PidsMax bound still fails where only rlimits enforcement is
	// available.
	WorkloadID string
	// AssignmentEpoch counts reassignments of WorkloadID and rides
	// into the leaf name so a reassigned workload lands on a fresh
	// path instead of colliding with a leftover leaf from its
	// previous placement. Meaningless when WorkloadID is empty. The
	// launcher also carries it in CONCORD_ASSIGNMENT_EPOCH whenever
	// WorkloadID is set.
	AssignmentEpoch uint64
	// Logger receives sandbox diagnostics (currently the one-time
	// empty identity-leaf sweep count under the cgroup mount). Nil
	// discards those lines.
	Logger *logs.Logger
	// Stdout and Stderr receive payload output; nil discards.
	Stdout io.Writer
	// Stderr receives payload diagnostics.
	Stderr io.Writer
}

// ExitStatus is the payload outcome. A signal death reports
// Code 128+signal with Signaled set, matching shell convention.
type ExitStatus struct {
	Code     int
	Signaled bool
	Signal   syscall.Signal
}

// AccountingMode describes how a memory bound was enforced.
type AccountingMode int

const (
	// AccountingNone means no memory bound was requested.
	AccountingNone AccountingMode = iota
	// AccountingRlimits means RLIMIT_AS was applied in the init child.
	AccountingRlimits
	// AccountingCgroups means a cgroup v2 memory.max bound was applied.
	AccountingCgroups
)

// Stats is a point-in-time accounting snapshot. Peak and kill counts
// are zero under rlimits accounting, which exposes no counters.
type Stats struct {
	Accounting      AccountingMode
	MemoryPeakBytes uint64
	MemoryKills     uint64
}

// Sandbox is one launched payload. Start must be called exactly once.
// Wait is memoized: concurrent and later calls return the same outcome.
// Destroy is idempotent and safe after Wait.
type Sandbox interface {
	Start(ctx context.Context) error
	Wait() (ExitStatus, error)
	Signal(sig os.Signal) error
	Destroy() error
	Stats() (Stats, error)
}

// Validation sentinels returned directly by validateSpec.
var (
	errEmptyExec       = errors.New("sandbox: empty Exec")
	errExecNotAbs      = errors.New("sandbox: Exec must be an absolute path inside Root")
	errEmptyRoot       = errors.New("sandbox: empty Root")
	errRootNotAbs      = errors.New("sandbox: Root must be an absolute path")
	errWorkDirNotAbs   = errors.New("sandbox: WorkDir must be an absolute path inside Root")
	errNegativePidsMax = errors.New("sandbox: PidsMax cannot be negative")
)

// validateSpec checks the fields New depends on and returns a copy of
// spec with cloned slices and defaults applied.
func validateSpec(spec Spec) (Spec, error) {
	if spec.Exec == "" {
		return Spec{}, errEmptyExec //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if !filepath.IsAbs(spec.Exec) {
		return Spec{}, errExecNotAbs //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if spec.Root == "" {
		return Spec{}, errEmptyRoot //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if !filepath.IsAbs(spec.Root) {
		return Spec{}, errRootNotAbs //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if spec.WorkDir == "" {
		spec.WorkDir = "/"
	}
	if !filepath.IsAbs(spec.WorkDir) {
		return Spec{}, errWorkDirNotAbs //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if spec.PidsMax < 0 {
		return Spec{}, errNegativePidsMax //nolint:wrapcheck // plain sentinel, no wrap target
	}
	spec.Args = append([]string(nil), spec.Args...)
	if spec.Env == nil {
		spec.Env = []string{}
	} else {
		spec.Env = append([]string(nil), spec.Env...)
	}
	return spec, nil
}
