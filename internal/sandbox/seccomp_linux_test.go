// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestBuildSeccompFilterShape builds the native filter and checks
// its structural invariants: bounded length, no duplicate deny
// numbers, personality dispatched separately from the deny list.
func TestBuildSeccompFilterShape(t *testing.T) {
	if !seccompSupported() {
		t.Skipf("unsupported arch %s", runtime.GOARCH)
	}
	filter, err := buildSeccompFilter()
	if err != nil {
		t.Fatalf("buildSeccompFilter: %v", err)
	}
	if len(filter) == 0 || len(filter) > 4096 {
		t.Fatalf("filter length = %d, want 1..4096", len(filter))
	}
	seen := make(map[uint32]bool, len(denySyscalls))
	for _, nr := range denySyscalls {
		if seen[nr] {
			t.Errorf("duplicate deny syscall number %d", nr)
		}
		seen[nr] = true
	}
	if seen[uint32(unix.SYS_PERSONALITY)] {
		t.Error("personality must be arg-filtered, not in the deny list")
	}
	if len(denySyscalls) < 40 {
		t.Errorf("deny list has %d entries, want at least 40", len(denySyscalls))
	}
}

// TestLockedFlagsMapping checks the statfs-to-mountflag translation.
func TestLockedFlagsMapping(t *testing.T) {
	got := lockedFlags(unix.ST_NOSUID | unix.ST_NOEXEC | unix.ST_RELATIME)
	want := uintptr(unix.MS_NOSUID | unix.MS_NOEXEC | unix.MS_RELATIME)
	if got != want {
		t.Errorf("lockedFlags = %#x, want %#x", got, want)
	}
	if got := lockedFlags(0); got != 0 {
		t.Errorf("lockedFlags(0) = %#x, want 0", got)
	}
}

// TestUnescapeMountField decodes mountinfo octal escapes.
func TestUnescapeMountField(t *testing.T) {
	cases := []struct{ in, want string }{
		{in: "/plain/path", want: "/plain/path"},
		{in: "/with\\040space", want: "/with space"},
		{in: "/back\\134slash", want: "/back\\slash"},
		{in: "/tab\\011here", want: "/tab\there"},
	}
	for _, tc := range cases {
		if got := unescapeMountField(tc.in); got != tc.want {
			t.Errorf("unescapeMountField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestPlanBoundsAccountingMode verifies a stated memory bound always
// selects an enforcement mechanism (cgroup lease or rlimit fallback)
// and never silently reports no accounting.
func TestPlanBoundsAccountingMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 256<<20, 0, "", 0, nil)
	if err != nil {
		t.Fatalf("planBounds: %v", err)
	}
	if mode != accountingRlimits && mode != accountingCgroups {
		t.Fatalf("mode = %v, want rlimits or cgroups", mode)
	}
	if mode == accountingCgroups {
		if lease == nil {
			t.Fatal("cgroup mode with nil lease")
		}
		err := lease.delete()
		if err != nil {
			t.Fatalf("lease delete: %v", err)
		}
	}
}

// TestClassifyInitStatus covers the status pipe classification table.
func TestClassifyInitStatus(t *testing.T) {
	cases := []struct {
		name     string
		status   string
		encErr   error
		ctxErr   error
		sentinel error
	}{
		{name: "execed", status: "\x00"},
		{name: "refused", status: "Ebad workdir", sentinel: errUndeliverable},
		{name: "refused after sentinel", status: "\x00Enoent", sentinel: errUndeliverable},
		{name: "apply failed", status: "Amount failed", sentinel: errApplyFailed},
		{name: "empty ctx", status: "", ctxErr: context.Canceled, sentinel: context.Canceled},
		{name: "empty enc err", status: "", encErr: errors.New("write broke"), sentinel: nil},
		{name: "garbage", status: "Zzz", sentinel: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertClassifyCase(t, tc.name, tc.status, tc.encErr, tc.ctxErr, tc.sentinel)
		})
	}
}

// assertClassifyCase checks one status classification outcome.
func assertClassifyCase(t *testing.T, name, status string, encErr, ctxErr, sentinel error) {
	t.Helper()
	err := classifyInitStatus([]byte(status), nil, encErr, ctxErr)
	switch {
	case name == "execed":
		if err != nil {
			t.Fatalf("classify = %v, want nil", err)
		}
	case sentinel != nil:
		if !errors.Is(err, sentinel) {
			t.Fatalf("classify = %v, want errors.Is %v", err, sentinel)
		}
	case name == "empty enc err":
		if err == nil || !errors.Is(err, encErr) {
			t.Fatalf("classify = %v, want wrapped encErr", err)
		}
	default:
		if err == nil {
			t.Fatalf("classify = nil, want error")
		}
	}
}

// TestPlanBoundsPidsRequiresCgroup verifies a pids bound is never
// silently dropped when only rlimits enforcement is available.
func TestPlanBoundsPidsRequiresCgroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lease, mode, err := planBounds(ctx, 0, 16, "", 0, nil)
	if mode == accountingCgroups {
		if lease == nil {
			t.Fatal("cgroup mode with nil lease")
		}
		derr := lease.delete()
		if derr != nil {
			t.Fatalf("lease delete: %v", derr)
		}
		return
	}
	if err == nil {
		t.Fatalf("pids-only request with mode %v succeeded without a lease, want error", mode)
	}
}

// TestMountinfoHasCgroup covers the cgroup visibility probe used
// before attempting an ensure-mount.
func TestMountinfoHasCgroup(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{name: "cgroup2 mount", text: "30 22 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw,seclabel\n", want: true},
		{name: "cgroup v1 mount", text: "31 22 0:27 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n", want: true},
		{name: "no cgroup", text: "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n24 22 0:23 / /proc rw - proc proc rw\n", want: false},
		{name: "empty", text: "", want: false},
		{name: "separator field in path", text: "25 22 0:24 / /sys/fs/-weird rw - tmpfs tmpfs rw\n", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mountinfoHasCgroup(tc.text); got != tc.want {
				t.Errorf("mountinfoHasCgroup = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDenySyscallsSortedOrUnique is a cheap guard against duplicate
// table entries growing the filter with dead jumps.
func TestDenySyscallsSortedOrUnique(t *testing.T) {
	sorted := slices.Clone(denySyscalls)
	slices.Sort(sorted)
	uniq := slices.Compact(sorted)
	if len(uniq) != len(denySyscalls) {
		t.Errorf("denySyscalls has %d entries, %d unique", len(denySyscalls), len(uniq))
	}
}
