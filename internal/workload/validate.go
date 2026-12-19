// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package workload

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// MaxAssignmentEpoch bounds reassignment epochs far past any real
// fleet lifetime. It is defense in depth against forged or corrupt
// specs claiming an unbeatable epoch: legitimate epochs increment
// once per reassignment and stay orders of magnitude below this. The
// scheduler refuses to increment an epoch already at this cap, so a
// stored epoch at the cap is terminal but still valid.
const MaxAssignmentEpoch = 1 << 20

// Validate reports whether the spec is submittable. It is the single
// server-side check: the IPC submit handler rejects invalid specs with
// 400, and the journalview Apply path skips invalid synced specs so one
// bad line never fails the apply loop or displaces a tombstone. The SDK
// Builder validates client-side too, but the server never trusts it:
// raw HTTP can send anything.
//
// Image is an opaque label only: empty is allowed and no fetch happens
// anywhere. The runtime starts host processes from staged file artifacts,
// and specDrifted still compares the label so a label bump restarts.
//
// Memory: negative limits are rejected. Zero or unset means unlimited:
// enforcement is advisory through CONCORD_MEM_LIMIT_MB with no cgroup,
// and the scheduler's fitsMemory always fits a request <= 0, so 0 never
// strands a workload. Host processes run with no bundle.
//
// CPU shares are relative weights with no kernel absolute: 0 means the
// kernel default applies (no explicit shares set), any other value is
// passed through. Negative values cannot arrive typed; raw JSON
// negatives fail decoding before they get here.
func (s Spec) Validate() error {
	if s.ID == uuid.Nil {
		return fmt.Errorf("workload id is required") //nolint:perfsprint // plain error, no wrap target
	}

	err := validateRestart(s.Restart)
	if err != nil {
		return err
	}

	err = validateQuotas(s.Resources, s.Image, s.StopTimeoutSeconds, s.AssignmentEpoch)
	if err != nil {
		return err
	}

	err = validateHealth(s.HealthAction, s.HealthProbe, s.HealthCommand)
	if err != nil {
		return err
	}

	err = validateHealthPath(s.HealthPath)
	if err != nil {
		return err
	}

	err = validateCommand(s.Command)
	if err != nil {
		return fmt.Errorf("invalid command: %w", err)
	}

	err = validateEnv(s.Env)
	if err != nil {
		return fmt.Errorf("invalid env: %w", err)
	}

	err = validatePorts(s.HostPort, s.ContainerPort)
	if err != nil {
		return err
	}

	if !s.QoS.Valid() {
		return fmt.Errorf("invalid QoS class: %q", string(s.QoS))
	}

	err = validateFiles(s.Files)
	if err != nil {
		return err
	}

	err = validateDependsOn(s.ID, s.DependsOn)
	if err != nil {
		return err
	}

	return nil
}

// validateRestart accepts the three known policies plus empty, which
// means the default (always) for specs written before the field
// existed. Unknown policies fail closed: the reconciler also treats
// unknown as no-restart, so rejection and runtime agree on never
// placing a misspelled policy.
func validateRestart(r RestartPolicy) error {
	switch r {
	case "", RestartNever, RestartAlways, RestartOnFailure:
		return nil
	default:
		return fmt.Errorf("invalid restart policy %q; must be 'always', 'never', or 'on_failure'", string(r))
	}
}

// validatePorts requires host and container ports set together: both
// set maps the port, both unset means no mapping. One without the
// other cannot start, so submit rejects it, matching sdk.Builder.
func validatePorts(host, container uint16) error {
	if (host == 0) != (container == 0) {
		return fmt.Errorf("both host_port and container_port must be specified together") //nolint:perfsprint // plain error, no wrap target
	}
	return nil
}

// validateHealth accepts action 0 (restart) or 1 (signal) and probe
// "", http, tcp, or exec. Exec without a command is rejected here, at
// the edge, instead of restart-looping a workload that can never pass.
// A health command present with any probe type runs through the same
// validation as Command, so a stored command cannot smuggle unbounded
// or NUL-carrying argv past submit only to be ignored until a later
// probe-type edit activates it. Unknown probes are rejected; the
// runtime treats them as unhealthy, so both layers refuse to run a
// misconfigured check silently.
func validateHealth(action HealthAction, probe HealthProbe, command []string) error {
	switch action {
	case HealthActionRestart, HealthActionSignal:
	default:
		return fmt.Errorf("invalid health action %d; must be 0 (restart) or 1 (signal)", int(action))
	}

	switch probe {
	case "", HealthProbeHTTP, HealthProbeTCP:
	case HealthProbeExec:
		if len(command) == 0 {
			return fmt.Errorf("exec probe requires a health command") //nolint:perfsprint // plain error, no wrap target
		}
	default:
		return fmt.Errorf("invalid health probe %q; must be 'http', 'tcp', or 'exec'", string(probe))
	}

	if len(command) > 0 {
		err := validateCommand(command)
		if err != nil {
			return fmt.Errorf("invalid health command: %w", err)
		}
	}

	return nil
}

// validateQuotas bounds the numeric and label fields that size scheduler
// weight, journal bytes, and shutdown waits. Zero memory and CPU keep
// their unlimited and kernel-default meanings; only negatives, absurd
// shares, memory over 1TB, giant labels, and duration-overflowing
// timeouts fail.
func validateQuotas(res Resources, image string, stopTimeout int, assignmentEpoch uint64) error {
	if assignmentEpoch > MaxAssignmentEpoch {
		return fmt.Errorf("assignment epoch %d exceeds maximum %d", assignmentEpoch, uint64(MaxAssignmentEpoch))
	}
	if res.MemoryMB < 0 {
		return fmt.Errorf("memory limit cannot be negative: %d", res.MemoryMB)
	}
	if res.MemoryMB > 1<<20 {
		return fmt.Errorf("memory limit %d exceeds maximum %d MB", res.MemoryMB, 1<<20)
	}
	if res.CPUShares > 1<<20 {
		return fmt.Errorf("cpu shares %d exceed maximum %d", res.CPUShares, uint64(1<<20))
	}
	if len(image) > 4096 {
		return fmt.Errorf("image label exceeds 4096 bytes: %d", len(image))
	}
	if stopTimeout < 0 || stopTimeout > 86400 {
		return fmt.Errorf("stop timeout %d out of range 0-86400 seconds", stopTimeout)
	}
	return nil
}

// validateHealthPath accepts the empty default and otherwise requires a
// short absolute HTTP path. The consumer concatenates it onto
// http://127.0.0.1:port, so query strings, fragments, and control
// characters are rejected at the edge instead of smuggling into the
// request line.
func validateHealthPath(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 256 {
		return fmt.Errorf("health path exceeds 256 bytes: %d", len(path))
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("health path must start with /: %q", path)
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("health path carries control characters: %q", path)
		}
		if !isHealthPathRune(r) {
			return fmt.Errorf("health path carries bad character %q: %q", string(r), path)
		}
	}
	return nil
}

// isHealthPathRune reports whether r may appear in a health path:
// alphanumerics plus the path-safe punctuation set. Query strings,
// fragments, and exotic punctuation are rejected at the edge.
func isHealthPathRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune("/-_.~", r)
}

// validateCommand caps argv count and size and rejects empty or
// NUL-carrying elements. The entrypoint itself is unrestricted by
// design (any host binary may run), but unbounded argv journals
// forever, empty elements exec obscurely on both the host and image
// paths, and a NUL would truncate the element at exec.
func validateCommand(argv []string) error {
	if len(argv) > 64 {
		return fmt.Errorf("command exceeds 64 args: %d", len(argv))
	}
	for i, arg := range argv {
		if arg == "" {
			return fmt.Errorf("command arg %d is empty", i)
		}
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("command arg %d carries a NUL byte", i)
		}
		if len(arg) > 8192 {
			return fmt.Errorf("command arg exceeds 8192 bytes: %d", len(arg))
		}
	}
	return nil
}

// validateEnv caps the environment and rejects dynamic-loader
// overrides. PATH stays allowed (workloads legitimately extend it),
// but LD_* entries hijack the loader for the workload and its exec
// health probes, which is never intended.
func validateEnv(env map[string]string) error {
	if len(env) > 64 {
		return fmt.Errorf("env exceeds 64 entries: %d", len(env))
	}
	for k, v := range env {
		err := validateEnvEntry(k, v)
		if err != nil {
			return err
		}
	}
	return nil
}

// validateEnvEntry checks one variable: a shell-safe control-free name,
// no loader override, and a bounded control-free value.
func validateEnvEntry(k, v string) error {
	if hasEnvControl(k) {
		return fmt.Errorf("env key carries control bytes: %q", k)
	}
	if len(k) == 0 || len(k) > 128 {
		return fmt.Errorf("env key length out of range 1-128: %q", k)
	}
	if !isEnvKey(k) {
		return fmt.Errorf("env key must match [A-Za-z_][A-Za-z0-9_]*: %q", k)
	}
	if strings.HasPrefix(k, "LD_") {
		return fmt.Errorf("env key overrides the loader, rejected: %q", k)
	}
	if hasEnvControl(v) {
		return fmt.Errorf("env value for %q carries control bytes", k)
	}
	if len(v) > 4096 {
		return fmt.Errorf("env value for %q exceeds 4096 bytes: %d", k, len(v))
	}
	return nil
}

// hasEnvControl reports NUL and C0 control bytes plus DEL in s. A NUL
// would truncate the entry at exec; other controls smuggle terminal or
// log escapes through the boundary.
func hasEnvControl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isEnvKey reports whether k is a shell-safe variable name: ASCII
// letters, digits (not first), and underscores only.
func isEnvKey(k string) bool {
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

// validateFiles caps the staged file count, rejects duplicate
// destinations, and validates each pointer. Duplicates would make
// stage and binary lookup disagree (first match wins one, last wins
// the other), so submit rejects them instead of guessing.
func validateFiles(files []FileRef) error {
	if len(files) > 64 {
		return fmt.Errorf("files exceed 64 entries: %d", len(files))
	}
	seen := make(map[string]struct{}, len(files))
	for _, file := range files {
		_, dup := seen[file.Path]
		if dup {
			return fmt.Errorf("duplicate file path: %q", file.Path)
		}
		seen[file.Path] = struct{}{}
		err := file.Validate()
		if err != nil {
			return fmt.Errorf("invalid file: %w", err)
		}
	}
	return nil
}

// validateDependsOn caps the dependency list, rejects duplicates, and
// rejects self edges. Unknown IDs stay allowed: they are ignored, never
// waited on, and a hand-written line cannot stall on them.
func validateDependsOn(self uuid.UUID, deps []uuid.UUID) error {
	if len(deps) > 32 {
		return fmt.Errorf("depends_on exceeds 32 entries: %d", len(deps))
	}
	seen := make(map[uuid.UUID]struct{}, len(deps))
	for _, dep := range deps {
		if dep == self {
			return fmt.Errorf("workload cannot depend on itself: %s", self)
		}
		_, dup := seen[dep]
		if dup {
			return fmt.Errorf("duplicate dependency: %s", dep)
		}
		seen[dep] = struct{}{}
	}
	return nil
}
