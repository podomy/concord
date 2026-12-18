// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package sandbox_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/sandbox"
)

// TestNewValidation rejects specs the launch cannot deliver.
func TestNewValidation(t *testing.T) {
	cases := []struct {
		name string
		spec sandbox.Spec
	}{
		{name: "empty exec", spec: sandbox.Spec{Root: "/rootfs"}},
		{name: "relative exec", spec: sandbox.Spec{Exec: "bin/app", Root: "/rootfs"}},
		{name: "empty root", spec: sandbox.Spec{Exec: "/bin/app"}},
		{name: "relative root", spec: sandbox.Spec{Exec: "/bin/app", Root: "rootfs"}},
		{name: "relative workdir", spec: sandbox.Spec{Exec: "/bin/app", Root: "/rootfs", WorkDir: "app"}},
		{name: "negative pids", spec: sandbox.Spec{Exec: "/bin/app", Root: "/rootfs", PidsMax: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sandbox.New(tc.spec)
			if err == nil {
				t.Fatalf("New(%+v) succeeded, want error", tc.spec)
			}
		})
	}
}

// TestNewDefaultsWorkDir verifies the empty workdir default through a
// missing-root error path that still proves validation passed spec
// mutation is not observable externally, so this only checks a valid
// spec constructs on Linux and is rejected as unsupported elsewhere
// via Start probes in the live tests.
func TestValidateSpecDefaults(t *testing.T) {
	dir := t.TempDir()
	_, err := sandbox.New(sandbox.Spec{Exec: "/bin/true", Root: dir})
	if err != nil && !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("New(valid spec) error = %v, want nil or unsupported", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "proc")); statErr == nil {
		t.Fatalf("New mutated the rootfs on disk")
	}
}
