// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

// Package sandbox provides cgroup v2 accounting for sandboxed workloads.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// accountingMode selects how a memory bound is enforced.
type accountingMode int

const (
	// accountingNone means no bound was requested.
	accountingNone accountingMode = iota
	// accountingRlimits means the caller applies RLIMIT_AS in the init child.
	accountingRlimits
	// accountingCgroups means the caller clones into or migrates into the lease.
	accountingCgroups
)

// cgroupLease owns one leaf cgroup directory created for a workload.
type cgroupLease struct {
	// path is the host cgroup directory for the leaf.
	path string
	// pidsMax is the requested pids bound, or zero when none was requested.
	pidsMax int
	// useFD reports whether the parent clones the child into this lease.
	useFD bool
	// fdFile is the open leaf directory, set only in clone-into mode.
	fdFile *os.File
	// mu guards fdFile against concurrent close and read.
	mu sync.Mutex
}

// cloneProbeMu guards the cached clone-into probe results.
var cloneProbeMu sync.Mutex

// cloneProbeEntry is one cached clone-into probe result. False
// results expire after five minutes so a transient refusal cannot
// poison the process for its lifetime; true results are facts
// about the kernel build and never expire.
type cloneProbeEntry struct {
	supported bool
	expiresAt time.Time
}

// cloneProbeCache holds definitive clone-into results keyed by the
// parent cgroup directory probed.
var cloneProbeCache = make(map[string]cloneProbeEntry)

// delegationCacheEntry is one cached delegation probe result.
type delegationCacheEntry struct {
	// allowed is the cached delegation decision.
	allowed bool
	// expiresAt is when the cached decision stops being reused.
	expiresAt time.Time
}

// delegationMu guards the delegation probe cache.
var delegationMu sync.Mutex

// delegationCache caches delegation decisions for five minutes.
var delegationCache = make(map[string]delegationCacheEntry)

// planBounds decides enforcement for a memory and pids request.
//
// In cgroup mode the returned lease is non-nil and the caller must either
// clone the child into it or migrate the child pid into it, then kill and
// delete it when the workload ends. In rlimits mode the lease is nil and the
// caller applies RLIMIT_AS late in init when memBytes is positive. A non-nil
// error means the caller must abort the start. A stated memory bound is never
// silently dropped: rlimits fallback is the floor.
func planBounds(ctx context.Context, memBytes uint64, pidsMax int) (*cgroupLease, accountingMode, error) {
	lease, mode := planBoundsMode(ctx, memBytes, pidsMax)
	if pidsMax > 0 && mode == accountingRlimits {
		return nil, mode, fmt.Errorf("sandbox: pids bound %d requested but only rlimits enforcement is available", pidsMax)
	}
	return lease, mode, nil
}

// planBoundsMode selects the enforcement mechanism for one request.
func planBoundsMode(ctx context.Context, memBytes uint64, pidsMax int) (*cgroupLease, accountingMode) {
	if memBytes == 0 && pidsMax == 0 {
		return nil, accountingNone
	}
	if memBytes > 0 && memBytes < 32<<20 {
		return nil, accountingRlimits
	}
	mnt, ok := findCgroup2Mount()
	if !ok {
		mnt, ok = ensureCgroup2Mount()
	}
	if !ok {
		return nil, accountingRlimits
	}
	needed := neededControllers(memBytes, pidsMax)
	if os.Geteuid() == 0 {
		lease, mode := planRoot(ctx, mnt, memBytes, pidsMax, needed)
		return lease, mode
	}
	lease, mode := planDelegated(ctx, mnt, memBytes, pidsMax, needed)
	return lease, mode
}

// useCgroupFD reports whether the parent should set UseCgroupFD with fd().
func (l *cgroupLease) useCgroupFD() bool {
	if l == nil {
		return false
	}
	return l.useFD
}

// fd returns the cgroup directory descriptor, valid only if useCgroupFD is true.
func (l *cgroupLease) fd() int {
	if l == nil {
		return -1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fdFile == nil {
		return -1
	}
	return int(l.fdFile.Fd())
}

// migrate writes pid to the leaf cgroup.procs file.
func (l *cgroupLease) migrate(pid int) error {
	if l == nil {
		return fmt.Errorf("migrate pid %d: nil cgroup lease", pid)
	}
	if pid <= 0 {
		return fmt.Errorf("migrate pid %d: invalid pid", pid)
	}
	if l.path == "" {
		return fmt.Errorf("migrate pid %d: empty cgroup directory", pid)
	}
	err := writeTextFile(filepath.Join(l.path, "cgroup.procs"), strconv.Itoa(pid))
	if err != nil {
		return fmt.Errorf("migrate pid %d to cgroup %s: %w", pid, l.path, err)
	}
	return nil
}

// pidsMaxFile returns the host path the init child writes the pids bound to,
// or an empty string when no pids bound was requested or there is no lease.
func (l *cgroupLease) pidsMaxFile() string {
	if l == nil || l.path == "" || l.pidsMax <= 0 {
		return ""
	}
	return filepath.Join(l.path, "pids.max")
}

// kill makes a best-effort attempt to kill every process in the lease via
// cgroup.kill and closes the lease descriptor if one is open. The caller
// always signals the workload leader separately.
func (l *cgroupLease) kill() error {
	if l == nil {
		return nil
	}
	defer func() {
		_ = l.closeFD() //nolint:errcheck // best-effort close after kill
	}()
	if l.path == "" {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(l.path, "cgroup.kill"), os.O_WRONLY, 0)
	if err != nil {
		return nil
	}
	_, writeErr := f.WriteString("1")
	_ = f.Close() //nolint:errcheck // close error does not change the kill result
	if writeErr != nil {
		return fmt.Errorf("write cgroup.kill in %s: %w", l.path, writeErr)
	}
	return nil
}

// delete closes the lease descriptor and removes the leaf directory, retrying
// for up to 50 attempts spaced 10 milliseconds apart while processes drain.
func (l *cgroupLease) delete() error {
	if l == nil {
		return nil
	}
	_ = l.closeFD() //nolint:errcheck // best-effort close before removal
	if l.path == "" {
		return nil
	}
	var lastErr error
	for i := range 50 {
		err := os.Remove(l.path)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		lastErr = err
		if i < 49 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	return fmt.Errorf("remove cgroup directory %s: %w", l.path, lastErr)
}

// stats reads the peak memory use and OOM kill count recorded for the lease.
func (l *cgroupLease) stats() (peakBytes, oomKills uint64) {
	if l == nil || l.path == "" {
		return 0, 0
	}
	return readUintFile(filepath.Join(l.path, "memory.peak")), readOOMKills(filepath.Join(l.path, "memory.events"))
}

// closeFD closes the lease descriptor if one is open and clears it.
func (l *cgroupLease) closeFD() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fdFile == nil {
		return nil
	}
	err := l.fdFile.Close()
	l.fdFile = nil
	if err != nil {
		return fmt.Errorf("close cgroup directory %s: %w", l.path, err)
	}
	return nil
}

// planRoot creates a leaf directly under the cgroup2 mountpoint.
// Root can do this without systemd delegation, and a leaf there is
// outside the daemon unit, so a payload OOM stays local to the leaf
// instead of triggering the unit OOM policy. Enabling controllers
// at the root is a persistent host-global side effect, normally a
// no-op under systemd which pre-enables them. Any failure cleans up
// the leaf and falls back to rlimits with no error.
func planRoot(ctx context.Context, mnt string, memBytes uint64, pidsMax int, needed []string) (*cgroupLease, accountingMode) {
	if !ensureRootControllers(mnt, needed) {
		return nil, accountingRlimits
	}
	leaf, err := createLeaf(mnt)
	if err != nil {
		return nil, accountingRlimits
	}
	err = writeMemoryLimits(leaf, memBytes)
	if err != nil {
		removeLeaf(leaf)
		return nil, accountingRlimits
	}
	lease := &cgroupLease{path: leaf, pidsMax: pidsMax}
	if !probeCloneInto(ctx, mnt) {
		return lease, accountingCgroups
	}
	f, err := openCgroupDir(leaf)
	if err != nil {
		removeLeaf(leaf)
		return nil, accountingRlimits
	}
	lease.useFD = true
	lease.fdFile = f
	return lease, accountingCgroups
}

// planDelegated creates a leaf beside the processes of a delegated unit.
// Any failure cleans up the leaf and falls back to rlimits with no error.
func planDelegated(ctx context.Context, mnt string, memBytes uint64, pidsMax int, needed []string) (*cgroupLease, accountingMode) {
	unit, unitDir, userFlag, ok := selfUnitInfo(mnt)
	if !ok {
		return nil, accountingRlimits
	}
	if !delegationAllowed(ctx, unit, userFlag, needed) {
		return nil, accountingRlimits
	}
	if !subtreeControlHas(unitDir, needed) {
		return nil, accountingRlimits
	}
	leaf, err := createLeaf(unitDir)
	if err != nil {
		return nil, accountingRlimits
	}
	err = writeMemoryLimits(leaf, memBytes)
	if err != nil {
		removeLeaf(leaf)
		return nil, accountingRlimits
	}
	if !probeCloneInto(ctx, unitDir) {
		removeLeaf(leaf)
		return nil, accountingRlimits
	}
	f, err := openCgroupDir(leaf)
	if err != nil {
		removeLeaf(leaf)
		return nil, accountingRlimits
	}
	return &cgroupLease{path: leaf, pidsMax: pidsMax, useFD: true, fdFile: f}, accountingCgroups
}

// findCgroup2Mount scans /proc/mounts for a cgroup2 mountpoint.
func findCgroup2Mount() (string, bool) {
	text, err := readTextFile("/proc/mounts")
	if err != nil {
		return "", false
	}
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[2] != "cgroup2" {
			continue
		}
		return unescapeMountPath(fields[1]), true
	}
	return "", false
}

// ensureCgroup2Mount makes the cgroup2 hierarchy visible in this
// process's mount namespace when it is not already, by mounting
// cgroup2 at the conventional path. A daemon launched under
// `ip netns exec` runs in a private mount namespace with a fresh
// sysfs over /sys, which hides the host cgroup2 mount underneath;
// without this, bounds planning can only fall back to rlimits. The
// mount is best-effort: any failure (no privilege, a v1 hierarchy
// already visible, a concurrent mount) leaves the caller to its
// existing fallback, and a hierarchy that is already mounted
// anywhere is never masked by a second mount.
func ensureCgroup2Mount() (string, bool) {
	text, err := readTextFile("/proc/self/mountinfo")
	if err == nil && mountinfoHasCgroup(text) {
		return "", false
	}
	mnt := "/sys/fs/cgroup"
	info, err := os.Stat(mnt)
	if err != nil || !info.IsDir() {
		return "", false
	}
	err = unix.Mount("cgroup2", mnt, "cgroup2", 0, "")
	if err != nil {
		return findCgroup2Mount()
	}
	return findCgroup2Mount()
}

// mountinfoHasCgroup reports whether mountinfo lists a cgroup or
// cgroup2 filesystem mount. The filesystem type is the field after
// the "-" separator in each mountinfo line.
func mountinfoHasCgroup(mountinfo string) bool {
	for line := range strings.SplitSeq(mountinfo, "\n") {
		fields := strings.Fields(line)
		for i, field := range fields {
			if field == "-" && i+1 < len(fields) {
				if fields[i+1] == "cgroup" || fields[i+1] == "cgroup2" {
					return true
				}
			}
		}
	}
	return false
}

// unescapeMountPath decodes the octal escapes used in /proc/mounts paths.
func unescapeMountPath(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
			if err == nil {
				b.WriteByte(byte(v)) //nolint:errcheck // strings.Builder writes never fail
				i += 3
				continue
			}
		}
		b.WriteByte(s[i]) //nolint:errcheck // strings.Builder writes never fail
	}
	return b.String()
}

// neededControllers lists the controllers a request requires, memory before pids.
func neededControllers(memBytes uint64, pidsMax int) []string {
	var needed []string
	if memBytes > 0 {
		needed = append(needed, "memory")
	}
	if pidsMax > 0 {
		needed = append(needed, "pids")
	}
	return needed
}

// ensureRootControllers enables any missing needed controllers at the mountpoint root.
func ensureRootControllers(mnt string, needed []string) bool {
	present := readControllerNames(filepath.Join(mnt, "cgroup.subtree_control"))
	var missing []string
	for _, name := range needed {
		if !present["+"+name] && !present[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return true
	}
	tokens := make([]string, 0, len(missing))
	for _, name := range missing {
		tokens = append(tokens, "+"+name)
	}
	err := writeTextFile(filepath.Join(mnt, "cgroup.subtree_control"), strings.Join(tokens, " "))
	return err == nil
}

// subtreeControlHas reports whether dir already enables every needed controller.
func subtreeControlHas(dir string, needed []string) bool {
	present := readControllerNames(filepath.Join(dir, "cgroup.subtree_control"))
	for _, name := range needed {
		if !present["+"+name] && !present[name] {
			return false
		}
	}
	return true
}

// readControllerNames reads a whitespace separated controller list into a set.
func readControllerNames(path string) map[string]bool {
	names := make(map[string]bool)
	text, err := readTextFile(path)
	if err != nil {
		return names
	}
	for field := range strings.FieldsSeq(text) {
		names[field] = true
	}
	return names
}

// writeMemoryLimits writes memory.max and disables swap for the leaf.
func writeMemoryLimits(dir string, memBytes uint64) error {
	if memBytes == 0 {
		return nil
	}
	err := writeTextFile(filepath.Join(dir, "memory.max"), strconv.FormatUint(memBytes, 10))
	if err != nil {
		return fmt.Errorf("write memory.max in %s: %w", dir, err)
	}
	err = writeTextFile(filepath.Join(dir, "memory.swap.max"), "0")
	if err != nil {
		if errors.Is(err, syscall.ENOENT) && !kernelCanSwap() {
			return nil
		}
		return fmt.Errorf("write memory.swap.max in %s: %w", dir, err)
	}
	return nil
}

// kernelCanSwap reports whether the kernel can hold swap at all.
func kernelCanSwap() bool {
	_, err := os.Stat("/proc/swaps")
	return err == nil
}

// createLeaf makes one concord leaf directory under parent.
func createLeaf(parent string) (string, error) {
	var raw [6]byte
	_, err := rand.Read(raw[:])
	if err != nil {
		return "", fmt.Errorf("read random bytes for cgroup leaf: %w", err)
	}
	leaf := filepath.Join(parent, "concord-"+strconv.Itoa(os.Getpid())+"-"+hex.EncodeToString(raw[:]))
	err = os.Mkdir(leaf, 0o755) //nolint:gosec // cgroup leaves use standard directory permissions
	if err != nil {
		return "", fmt.Errorf("create cgroup leaf %s: %w", leaf, err)
	}
	return leaf, nil
}

// removeLeaf best-effort removes an empty leaf directory.
func removeLeaf(dir string) {
	_ = os.Remove(dir) //nolint:errcheck // best-effort cleanup of a failed leaf
}

// openCgroupDir opens a cgroup directory for clone-into use.
func openCgroupDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0) //nolint:gosec // dir is a leaf this package created under cgroupfs
	if err != nil {
		return nil, fmt.Errorf("open cgroup directory %s: %w", dir, err)
	}
	return f, nil
}

// probeCloneInto reports clone-into support for one parent cgroup,
// caching only definitive results per parent. The cache lock is never
// held across the probe exec: check, drop, exec, re-take to store.
func probeCloneInto(ctx context.Context, parent string) bool {
	cloneProbeMu.Lock()
	entry, ok := cloneProbeCache[parent]
	cloneProbeMu.Unlock()
	if ok && (entry.supported || time.Now().Before(entry.expiresAt)) {
		return entry.supported
	}
	supported, definitive := probeCloneIntoOnce(ctx, parent)
	if definitive {
		entry := cloneProbeEntry{supported: supported}
		if !supported {
			entry.expiresAt = time.Now().Add(5 * time.Minute)
		}
		cloneProbeMu.Lock()
		cloneProbeCache[parent] = entry
		cloneProbeMu.Unlock()
	}
	return supported
}

// probeCloneIntoOnce execs a probe child cloned into a temporary leaf.
// Definitive results are success and ENOSYS, EINVAL, or EOPNOTSUPP failures.
func probeCloneIntoOnce(ctx context.Context, parent string) (bool, bool) {
	leaf, err := createLeaf(parent)
	if err != nil {
		return false, false
	}
	defer removeLeaf(leaf)
	f, err := openCgroupDir(leaf)
	if err != nil {
		return false, false
	}
	defer func() {
		_ = f.Close() //nolint:errcheck // probe descriptor closes before process exit
	}()
	probeCtx, cancel := probeContext(ctx)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/proc/self/exe")
	cmd.Env = []string{"_SANDBOX_INIT=1", "_SANDBOX_PROBE=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(f.Fd())}
	err = cmd.Run()
	if err == nil {
		return true, true
	}
	if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) {
		return false, true
	}
	return false, false
}

// selfUnitInfo derives the systemd unit enclosing this process from its own
// cgroup path, along with the unit directory and the user-manager flag.
func selfUnitInfo(mnt string) (string, string, bool, bool) {
	text, err := readTextFile("/proc/self/cgroup")
	if err != nil {
		return "", "", false, false
	}
	cgroupPath := unifiedCgroupPath(text)
	if cgroupPath == "" {
		return "", "", false, false
	}
	segments := cgroupSegments(cgroupPath)
	userFlag := hasUserServiceSegment(segments)
	for i, segment := range slices.Backward(segments) {
		if !isUnitSegment(segment) {
			continue
		}
		unitDir := filepath.Join(mnt, filepath.Join(segments[:i+1]...))
		return systemdUnescape(segment), unitDir, userFlag, true
	}
	return "", "", false, false
}

// unifiedCgroupPath extracts the cgroup2 path from /proc/self/cgroup contents.
func unifiedCgroupPath(text string) string {
	for line := range strings.SplitSeq(strings.TrimSpace(text), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[1] == "" {
			return parts[2]
		}
	}
	return ""
}

// cgroupSegments splits a cgroup path into its non-empty segments.
func cgroupSegments(cgroupPath string) []string {
	var segments []string
	for segment := range strings.SplitSeq(cgroupPath, "/") {
		if segment != "" {
			segments = append(segments, segment)
		}
	}
	return segments
}

// hasUserServiceSegment reports whether any segment is a user manager segment.
func hasUserServiceSegment(segments []string) bool {
	for _, segment := range segments {
		if strings.HasPrefix(segment, "user@") && strings.HasSuffix(segment, ".service") {
			return true
		}
	}
	return false
}

// isUnitSegment reports whether a path segment names a systemd unit.
func isUnitSegment(segment string) bool {
	return strings.HasSuffix(segment, ".slice") || strings.HasSuffix(segment, ".scope") || strings.HasSuffix(segment, ".service")
}

// systemdUnescape decodes minimal systemd hex escapes of the form \xNN.
func systemdUnescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == 'x' && i+3 < len(s) {
			v, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err == nil {
				b.WriteByte(byte(v)) //nolint:errcheck // strings.Builder writes never fail
				i += 3
				continue
			}
		}
		b.WriteByte(s[i]) //nolint:errcheck // strings.Builder writes never fail
	}
	return b.String()
}

// delegationAllowed reports whether systemd delegated the needed controllers
// to the unit. Decisions (including query failures, except caller-context
// aborts and probe timeouts) are cached for five minutes per unit and
// needed-set. The cache lock is never held across the systemctl exec,
// which runs under a short timeout derived from the caller context.
func delegationAllowed(ctx context.Context, unit string, userFlag bool, needed []string) bool {
	key := unit + "|user=" + strconv.FormatBool(userFlag) + "|need=" + strings.Join(needed, ",")
	delegationMu.Lock()
	entry, ok := delegationCache[key]
	delegationMu.Unlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return entry.allowed
	}
	args := make([]string, 0, 6)
	if userFlag {
		args = append(args, "--user")
	}
	args = append(args, "--no-ask-password", "show", "--property=Delegate,DelegateControllers,OOMPolicy", "--", unit)
	probeCtx, cancel := probeContext(ctx)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/usr/bin/systemctl", args...) //nolint:gosec // systemctl is absolute and the unit name follows --
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() == nil && probeCtx.Err() == nil {
			delegationMu.Lock()
			delegationCache[key] = delegationCacheEntry{allowed: false, expiresAt: time.Now().Add(5 * time.Minute)}
			delegationMu.Unlock()
		}
		return false
	}
	props := parseKeyValueLines(string(out))
	policyOK := props["OOMPolicy"] == "continue" || (props["OOMPolicy"] == "" && strings.HasSuffix(unit, ".scope"))
	allowed := props["Delegate"] == "yes" && policyOK && controllersCover(props["DelegateControllers"], needed)
	delegationMu.Lock()
	delegationCache[key] = delegationCacheEntry{allowed: allowed, expiresAt: time.Now().Add(5 * time.Minute)}
	delegationMu.Unlock()
	return allowed
}

// parseKeyValueLines parses key=value lines into a map.
func parseKeyValueLines(text string) map[string]string {
	props := make(map[string]string)
	for line := range strings.SplitSeq(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		props[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return props
}

// controllersCover reports whether a controller list contains every needed name.
func controllersCover(value string, needed []string) bool {
	if value == "" {
		return true
	}
	present := make(map[string]bool)
	for field := range strings.FieldsSeq(value) {
		present[field] = true
	}
	for _, name := range needed {
		if !present[name] {
			return false
		}
	}
	return true
}

// readTextFile reads a whole file from cgroupfs or procfs.
func readTextFile(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // paths are under cgroupfs or procfs and derived from the mountpoint
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return string(data), nil
}

// writeTextFile writes a whole file under cgroupfs.
func writeTextFile(path, contents string) error {
	err := os.WriteFile(path, []byte(contents), 0o644) //nolint:gosec // paths are leaves this package created under cgroupfs
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// readUintFile reads one unsigned integer file, returning zero on any failure.
func readUintFile(path string) uint64 {
	text, err := readTextFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// readOOMKills parses the oom_kill count from a memory.events file.
func readOOMKills(path string) uint64 {
	text, err := readTextFile(path)
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "oom_kill" {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return v
	}
	return 0
}
