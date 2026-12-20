// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// buildOsEnv with an ID set strips spoofed identity entries from both
// the inherited daemon env and cfg.Env, and appends the authoritative
// values exactly once, last. Not parallel: t.Setenv mutates the
// process environment buildOsEnv reads.
func TestBuildOsEnvAuthoritativeIdentityWins(t *testing.T) {
	t.Setenv("CONCORD_WORKLOAD_ID", "daemon-spoof")
	t.Setenv("CONCORD_ASSIGNMENT_EPOCH", "999")
	t.Setenv("CONCORD_PROBE_KEEP", "kept")

	id := uuid.New()
	env := buildOsEnv(StartConfig{
		ID:    id,
		Epoch: 7,
		Env: []string{
			"CONCORD_WORKLOAD_ID=spec-spoof",
			"CONCORD_ASSIGNMENT_EPOCH=42",
			"EXTRA=1",
		},
	})

	identityCount := 0
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if key == "CONCORD_WORKLOAD_ID" || key == "CONCORD_ASSIGNMENT_EPOCH" {
			identityCount++
		}
		if kv == "CONCORD_WORKLOAD_ID=daemon-spoof" || kv == "CONCORD_WORKLOAD_ID=spec-spoof" ||
			kv == "CONCORD_ASSIGNMENT_EPOCH=999" || kv == "CONCORD_ASSIGNMENT_EPOCH=42" {
			t.Fatalf("spoofed identity entry survived in env %q", kv)
		}
	}
	if identityCount != 2 {
		t.Fatalf("identity entries = %d, want exactly 2 in %q", identityCount, env)
	}
	wantTail := []string{"CONCORD_WORKLOAD_ID=" + id.String(), "CONCORD_ASSIGNMENT_EPOCH=7"}
	if got := env[len(env)-2:]; !slices.Equal(got, wantTail) {
		t.Fatalf("env tail = %q, want authoritative identity last %q", got, wantTail)
	}
	if !slices.Contains(env, "CONCORD_PROBE_KEEP=kept") || !slices.Contains(env, "EXTRA=1") {
		t.Fatalf("non-identity entries lost in env %q", env)
	}
}

// buildOsEnv with a nil ID leaves the environment untouched (sandbox
// nil-ID parity): no authoritative identity is appended and spoofed
// spec entries survive as the spec author's own env.
func TestBuildOsEnvNilIDLeavesEnvUntouched(t *testing.T) {
	t.Setenv("CONCORD_WORKLOAD_ID", "daemon-spoof")

	env := buildOsEnv(StartConfig{
		Env: []string{"CONCORD_WORKLOAD_ID=spec-spoof", "EXTRA=1"},
	})

	if !slices.Contains(env, "CONCORD_WORKLOAD_ID=daemon-spoof") {
		t.Fatalf("daemon env identity missing in %q, want untouched inheritance", env)
	}
	if !slices.Contains(env, "CONCORD_WORKLOAD_ID=spec-spoof") {
		t.Fatalf("spec env identity missing in %q, want untouched append", env)
	}
	if !slices.Contains(env, "EXTRA=1") {
		t.Fatalf("spec env missing in %q", env)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "CONCORD_ASSIGNMENT_EPOCH=") {
			t.Fatalf("nil-ID env gained authoritative epoch entry %q", kv)
		}
	}
}
