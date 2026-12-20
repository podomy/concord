// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podomy/concord/internal/logs"
)

// testWorkloadUUID is a fixed workload id for leaf naming checks.
const testWorkloadUUID = "11111111-2222-3333-4444-555555555555"

// A named leaf lives at <parent>/concord/<uuid>-<epoch>-<6 hex> and
// the concord parent is made on first use.
func TestCreateLeafNamedPath(t *testing.T) {
	parent := t.TempDir()
	leaf, err := createLeaf(parent, testWorkloadUUID, 7, nil)
	if err != nil {
		t.Fatalf("createLeaf named: %v", err)
	}
	prefix := filepath.Join(parent, "concord", testWorkloadUUID+"-7-")
	if !strings.HasPrefix(leaf, prefix) {
		t.Fatalf("leaf = %q, want prefix %q", leaf, prefix)
	}
	suffix := strings.TrimPrefix(leaf, prefix)
	if len(suffix) != 6 {
		t.Fatalf("suffix = %q, want 6 random hex chars", suffix)
	}
	for _, c := range suffix {
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			t.Fatalf("suffix = %q, want lowercase hex", suffix)
		}
	}
	if info, err := os.Stat(leaf); err != nil || !info.IsDir() {
		t.Fatalf("leaf stat = %v, %v, want existing directory", info, err)
	}

	// A second leaf reuses the existing concord parent (EEXIST is
	// tolerated) instead of failing on it.
	if _, err := createLeaf(parent, testWorkloadUUID, 7, nil); err != nil {
		t.Fatalf("second createLeaf named: %v", err)
	}
}

// An unnamed leaf keeps the legacy random name directly under the
// parent, with no concord subdirectory segment.
func TestCreateLeafUnnamedKeepsLegacyName(t *testing.T) {
	parent := t.TempDir()
	leaf, err := createLeaf(parent, "", 0, nil)
	if err != nil {
		t.Fatalf("createLeaf unnamed: %v", err)
	}
	if filepath.Dir(leaf) != parent {
		t.Fatalf("leaf = %q, want directly under parent %q", leaf, parent)
	}
	if base := filepath.Base(leaf); !strings.HasPrefix(base, "concord-") {
		t.Fatalf("leaf base = %q, want legacy concord- prefix", base)
	}
}

// Zero bounds with a workload identity try for an identity lease at
// the named path (no limits written). Hosts that cannot create
// cgroup leaves at all (no mount, no delegation) fall back to the
// legacy no-accounting plan with NO error: the launcher carries the
// identity through the environment instead (see
// TestSandboxLauncherSpecShape in internal/proc).
func TestPlanBoundsZeroMemoryIdentityLeaf(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 0, 0, testWorkloadUUID, 3, nil)
	if err != nil {
		t.Fatalf("zero-memory identity plan failed soft requirement: err = %v, want nil (fallback, lease %v)", err, lease)
	}
	if lease == nil {
		if mode != accountingNone {
			t.Fatalf("fallback mode = %v, want none for a zero-bounds request", mode)
		}
		t.Logf("identity lease unavailable on this host, plan fell back to legacy accounting")
		return
	}
	defer func() {
		if derr := lease.delete(); derr != nil {
			t.Errorf("lease delete: %v", derr)
		}
	}()
	if mode != accountingCgroups {
		t.Fatalf("mode = %v, want cgroups for the identity lease", mode)
	}
	if want := "concord/" + testWorkloadUUID + "-3-"; !strings.Contains(lease.path, want) {
		t.Fatalf("lease path = %q, want it to contain %q", lease.path, want)
	}
}

// A named workload with a memory bound but no usable cgroup path
// falls back to rlimits enforcement instead of failing the start:
// the bound survives on the legacy path and the identity survives
// through the launcher environment.
func TestPlanBoundsNamedFallsBackWithoutError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 256<<20, 0, testWorkloadUUID, 5, nil)
	checkNamedBoundPlan(t, lease, mode, err)
}

// checkNamedBoundPlan asserts a named bounded plan never errors and
// lands on cgroups with a lease or rlimits with none.
func checkNamedBoundPlan(t *testing.T, lease *cgroupLease, mode accountingMode, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("named plan with memory bound: err = %v, want nil fallback", err)
	}
	switch mode {
	case accountingCgroups:
		if lease == nil {
			t.Fatal("cgroup mode with nil lease")
		}
		if derr := lease.delete(); derr != nil {
			t.Errorf("lease delete: %v", derr)
		}
	case accountingRlimits:
		if lease != nil {
			t.Fatalf("rlimits mode with lease %q, want nil lease", lease.path)
		}
	case accountingNone:
		t.Fatalf("mode = %v, want rlimits fallback or cgroups for a stated memory bound", mode)
	default:
		t.Fatalf("mode = %v, want rlimits fallback or cgroups for a stated memory bound", mode)
	}
}

// A named workload under the 32MiB floor still tries the cgroup
// path first (the unnamed small-bound shortcut does not apply), and
// when that path is unusable it lands on the rlimits fallback with
// no error and no lease, never on no-accounting.
func TestPlanBoundsNamedSmallBoundFallsBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 1<<20, 0, testWorkloadUUID, 4, nil)
	checkNamedBoundPlan(t, lease, mode, err)
}

// The legacy fallback mirrors what an unnamed workload gets today:
// nothing requested means no accounting, anything requested means
// rlimits, and never an error or a lease.
func TestLegacyFallbackModes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		memBytes uint64
		pidsMax  int
		wantMode accountingMode
	}{
		{name: "nothing requested", memBytes: 0, pidsMax: 0, wantMode: accountingNone},
		{name: "memory requested", memBytes: 1 << 20, pidsMax: 0, wantMode: accountingRlimits},
		{name: "pids requested", memBytes: 0, pidsMax: 8, wantMode: accountingRlimits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease, mode, err := legacyFallback(tc.memBytes, tc.pidsMax)
			if err != nil {
				t.Fatalf("legacyFallback: %v, want nil error", err)
			}
			if lease != nil || mode != tc.wantMode {
				t.Fatalf("lease = %v mode = %v, want nil lease and mode %v", lease, mode, tc.wantMode)
			}
		})
	}
}

// assertLeafGone fails unless leaf no longer exists.
func assertLeafGone(t *testing.T, leaf string) {
	t.Helper()
	if _, err := os.Stat(leaf); !os.IsNotExist(err) {
		t.Fatalf("leaf %s still present, stat err = %v", leaf, err)
	}
}

// assertLeafPresent fails unless leaf still exists as a directory.
func assertLeafPresent(t *testing.T, leaf string) {
	t.Helper()
	info, err := os.Stat(leaf)
	if err != nil || !info.IsDir() {
		t.Fatalf("leaf %s removed or damaged: %v, %v", leaf, info, err)
	}
}

// writeSweepFixtureFile writes one fixture file inside a sweep leaf.
func writeSweepFixtureFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	err := os.WriteFile(filepath.Join(dir, name), data, 0o600)
	if err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// The starter sweep removes only empty leftover leaves under
// <mount>/concord: a populated leaf and a plain file stay.
func TestSweepEmptyLeaves(t *testing.T) {
	mnt := t.TempDir()
	parent := filepath.Join(mnt, "concord")
	emptyLeaf := filepath.Join(parent, testWorkloadUUID+"-1-aaaaaa")
	populatedLeaf := filepath.Join(parent, testWorkloadUUID+"-2-bbbbbb")
	cgEmptyLeaf := filepath.Join(parent, testWorkloadUUID+"-3-cccccc")
	cgBusyLeaf := filepath.Join(parent, testWorkloadUUID+"-4-dddddd")
	for _, dir := range []string{emptyLeaf, populatedLeaf, cgEmptyLeaf, cgBusyLeaf} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeSweepFixtureFile(t, populatedLeaf, "marker", []byte("x"))
	// Cgroupfs-shaped leaves: interface files always list, so emptiness
	// is decided by cgroup.procs, not by directory emptiness.
	for _, dir := range []string{cgEmptyLeaf, cgBusyLeaf} {
		writeSweepFixtureFile(t, dir, "cgroup.kill", nil)
	}
	writeSweepFixtureFile(t, cgEmptyLeaf, "cgroup.procs", nil)
	writeSweepFixtureFile(t, cgBusyLeaf, "cgroup.procs", []byte("4242\n"))
	plainFile := filepath.Join(parent, "not-a-leaf")
	writeSweepFixtureFile(t, parent, "not-a-leaf", []byte("x"))

	if removed := sweepEmptyLeaves(mnt, logs.NewNop()); removed != 2 {
		t.Fatalf("swept %d leaves, want plain-empty and cgroupfs-empty leaves", removed)
	}
	assertLeafGone(t, emptyLeaf)
	assertLeafGone(t, cgEmptyLeaf)
	assertLeafPresent(t, cgBusyLeaf)
	assertLeafPresent(t, populatedLeaf)
	if _, err := os.Stat(plainFile); err != nil {
		t.Fatalf("plain file removed: %v", err)
	}

	// A second sweep finds nothing left to remove.
	if removed := sweepEmptyLeaves(mnt, logs.NewNop()); removed != 0 {
		t.Fatalf("second sweep removed %d, want 0", removed)
	}
}

// The delegated sweep covers <unitDir>/concord, which the
// mount-point sweep never reaches: planDelegated leaves are created
// under the unit dir, so their leftovers need their own once-per-dir
// sweep on first delegated entry.
func TestSweepDelegatedLeavesOnce(t *testing.T) {
	unitDir := t.TempDir()
	parent := filepath.Join(unitDir, "concord")
	emptyLeaf := filepath.Join(parent, testWorkloadUUID+"-1-aaaaaa")
	populatedLeaf := filepath.Join(parent, testWorkloadUUID+"-2-bbbbbb")
	for _, dir := range []string{emptyLeaf, populatedLeaf} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeSweepFixtureFile(t, populatedLeaf, "marker", []byte("x"))

	sweepDelegatedLeavesOnce(unitDir, logs.NewNop())
	assertLeafGone(t, emptyLeaf)
	assertLeafPresent(t, populatedLeaf)

	// Once per dir: a leaf left empty after the first delegated
	// entry is not swept again this process, but the plain core
	// still removes it when called directly.
	lateLeaf := filepath.Join(parent, testWorkloadUUID+"-3-cccccc")
	if err := os.MkdirAll(lateLeaf, 0o750); err != nil {
		t.Fatal(err)
	}
	sweepDelegatedLeavesOnce(unitDir, logs.NewNop())
	assertLeafPresent(t, lateLeaf)
	if removed := sweepLeavesIn(parent, logs.NewNop()); removed != 1 {
		t.Fatalf("core sweep removed %d, want the late empty leaf", removed)
	}
	assertLeafGone(t, lateLeaf)
	assertLeafPresent(t, populatedLeaf)
}

// A leaf-name collision retries with a fresh suffix up to three
// attempts; persistent collisions fail after the third.
func TestCreateNamedLeafRetriesOnCollision(t *testing.T) {
	parent := t.TempDir()
	prev := namedLeafMkdir
	t.Cleanup(func() { namedLeafMkdir = prev })

	calls := 0
	namedLeafMkdir = func(path string, perm os.FileMode) error {
		calls++
		if calls < 3 {
			return fmt.Errorf("mkdir %s: %w", path, syscall.EEXIST)
		}
		return os.Mkdir(path, perm)
	}
	leaf, err := createLeaf(parent, testWorkloadUUID, 9, nil)
	if err != nil {
		t.Fatalf("createLeaf with collisions: %v", err)
	}
	if calls != 3 {
		t.Fatalf("mkdir calls = %d, want 3 (two collisions then success)", calls)
	}
	if info, err := os.Stat(leaf); err != nil || !info.IsDir() {
		t.Fatalf("retried leaf missing: %v, %v", info, err)
	}

	calls = 0
	namedLeafMkdir = func(path string, perm os.FileMode) error {
		calls++
		return fmt.Errorf("mkdir %s: %w", path, syscall.EEXIST)
	}
	if _, err := createLeaf(parent, testWorkloadUUID, 9, nil); err == nil {
		t.Fatal("persistent collisions succeeded, want error after bounded retries")
	}
	if calls != 3 {
		t.Fatalf("mkdir calls = %d, want 3 bounded attempts", calls)
	}
}

// Zero bounds without an identity keep the legacy no-lease plan.
func TestPlanBoundsZeroMemoryNoIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 0, 0, "", 0, nil)
	if err != nil {
		t.Fatalf("planBounds: %v", err)
	}
	if lease != nil || mode != accountingNone {
		t.Fatalf("lease = %v mode = %v, want nil lease and no accounting", lease, mode)
	}
}
