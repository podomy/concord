// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestReexecMarkerExitsCleanWithoutHostWrites guards import-time
// hygiene: the sandbox library re-execs the calling binary under the
// _SANDBOX_INIT marker, and the re-exec'd child runs every package
// init and var initializer in a bare marker-only environment before
// the takeover. Concord must perform no host side effects at import
// time, or the helper child would repeat them. This test re-runs the
// test binary under the marker with closed fds and asserts the
// library's clean failure (exit 127 naming sandbox-init on stderr)
// with no host files created.
func TestReexecMarkerExitsCleanWithoutHostWrites(t *testing.T) {
	scratch := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // test re-runs its own binary under the sandbox marker, no external input
	cmd.Env = []string{
		"_SANDBOX_INIT=1",
		"TMPDIR=" + scratch,
		"HOME=" + scratch,
		"XDG_CONFIG_HOME=" + scratch,
		"XDG_CACHE_HOME=" + scratch,
	}
	// Stdin stays nil (os.DevNull): the child inherits closed fds,
	// matching the marker-only environment the library promises.
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("re-exec under marker err = %v, want clean exit failure", err)
	}
	if exitErr.ExitCode() != 127 {
		t.Fatalf("exit code = %d, want 127 (sandbox clean failure)", exitErr.ExitCode())
	}
	if !strings.Contains(stderr.String(), "sandbox-init:") {
		t.Fatalf("stderr = %q, want sandbox-init marker", stderr.String())
	}
	entries, err := os.ReadDir(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("scratch holds %q, want no host writes", names)
	}
}
