// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package workload

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Valid specs pass: defaults, zero memory as unlimited, zero CPU as
// kernel default, empty probe as HTTP, and empty image as no label.
func TestSpecValidateAcceptsDefaults(t *testing.T) {
	t.Parallel()

	spec := Spec{
		ID:    uuid.New(),
		Image: "nginx:latest",
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

// Empty and blank images are valid: the image is a label only and the
// runtime starts host processes from staged files, never from a fetch.
func TestSpecValidateAcceptsEmptyImage(t *testing.T) {
	t.Parallel()

	for _, image := range []string{"", "   "} {
		spec := Spec{ID: uuid.New(), Image: image}
		if err := spec.Validate(); err != nil {
			t.Fatalf("Validate(%q) = %v, want nil", image, err)
		}
	}
}

// Each invalid field fails on its own, so submitters learn exactly
// what the server rejected.
func TestSpecValidateRejects(t *testing.T) {
	t.Parallel()

	id := uuid.New()
	good := Spec{ID: id, Image: "nginx:latest"}
	cases := []struct {
		name   string
		mutate func(*Spec)
	}{
		{"bad restart", func(s *Spec) { s.Restart = "sometimes" }},
		{"negative memory", func(s *Spec) { s.Resources.MemoryMB = -1 }},
		{"huge memory", func(s *Spec) { s.Resources.MemoryMB = 1<<20 + 1 }},
		{"bad health action", func(s *Spec) { s.HealthAction = 7 }},
		{"bad health probe", func(s *Spec) { s.HealthProbe = "smoke-signals" }},
		{"exec without command", func(s *Spec) { s.HealthProbe = HealthProbeExec }},
		{"bad qos", func(s *Spec) { s.QoS = "ultra" }},
		{"host port without container port", func(s *Spec) { s.HostPort = 8080 }},
		{"container port without host port", func(s *Spec) { s.ContainerPort = 80 }},
		{"bad file", func(s *Spec) {
			s.Files = []FileRef{{Path: "relative", Digest: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"duplicate file", func(s *Spec) {
			f := FileRef{Path: "/bin/x", Digest: "sha256:" + strings.Repeat("a", 64)}
			s.Files = []FileRef{f, f}
		}},
		{"self dependency", func(s *Spec) { s.DependsOn = []uuid.UUID{id} }},
		{"duplicate dependency", func(s *Spec) {
			other := uuid.New()
			s.DependsOn = []uuid.UUID{other, other}
		}},
		{"nil id", func(s *Spec) { s.ID = uuid.Nil }},
		{"negative stop timeout", func(s *Spec) { s.StopTimeoutSeconds = -1 }},
		{"huge stop timeout", func(s *Spec) { s.StopTimeoutSeconds = 1 << 30 }},
		{"relative health path", func(s *Spec) { s.HealthPath = "health" }},
		{"health path query smuggle", func(s *Spec) { s.HealthPath = "/health?x=1" }},
		{"oversized command", func(s *Spec) {
			s.Command = make([]string, 65)
		}},
		{"empty command element", func(s *Spec) {
			s.Command = []string{"/bin/x", ""}
		}},
		{"nul in command element", func(s *Spec) {
			s.Command = []string{"/bin/x", "a\x00b"}
		}},
		{"long command element", func(s *Spec) {
			s.Command = []string{strings.Repeat("a", 8193)}
		}},
		{"empty health command element on http probe", func(s *Spec) {
			s.HealthProbe = HealthProbeHTTP
			s.HealthCommand = []string{"/bin/x", ""}
		}},
		{"oversized health command on empty probe", func(s *Spec) {
			s.HealthCommand = make([]string, 65)
		}},
		{"nul in health command element on tcp probe", func(s *Spec) {
			s.HealthProbe = HealthProbeTCP
			s.HealthCommand = []string{"a\x00b"}
		}},
		{"long health command element on exec probe", func(s *Spec) {
			s.HealthProbe = HealthProbeExec
			s.HealthCommand = []string{strings.Repeat("a", 8193)}
		}},
		{"oversized file path", func(s *Spec) {
			s.Files = []FileRef{{Path: "/" + strings.Repeat("a", 4096), Digest: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"assignment epoch over cap", func(s *Spec) { s.AssignmentEpoch = MaxAssignmentEpoch + 1 }},
		{"loader env override", func(s *Spec) { s.Env = map[string]string{"LD_PRELOAD": "/tmp/x.so"} }},
		{"env key control bytes", func(s *Spec) { s.Env = map[string]string{"A\x00B": "x"} }},
		{"env value control bytes", func(s *Spec) { s.Env = map[string]string{"A": "x\x7fy"} }},
		{"bad env key", func(s *Spec) { s.Env = map[string]string{"9LIVES": "x"} }},
		{"huge cpu shares", func(s *Spec) { s.Resources.CPUShares = 1<<20 + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := good
			tc.mutate(&spec)
			if err := spec.Validate(); err == nil {
				t.Fatalf("Validate(%+v) = nil, want error", spec)
			}
		})
	}
}

// Zero memory means unlimited, never negative: it passes validation and
// the scheduler always fits it.
func TestSpecValidateMemoryZeroUnlimited(t *testing.T) {
	t.Parallel()

	spec := Spec{ID: uuid.New(), Image: "x", Resources: Resources{MemoryMB: 0}}
	if err := spec.Validate(); err != nil {
		t.Fatalf("zero memory rejected: %v", err)
	}
}

// Memory at exactly 1TB passes, one MB over fails: the cap bounds the
// launcher shift so absurd hand-written values never wrap small.
func TestSpecValidateMemoryBounds(t *testing.T) {
	t.Parallel()

	fits := Spec{ID: uuid.New(), Image: "x", Resources: Resources{MemoryMB: 1 << 20}}
	if err := fits.Validate(); err != nil {
		t.Fatalf("1TB memory rejected: %v", err)
	}
	over := Spec{ID: uuid.New(), Image: "x", Resources: Resources{MemoryMB: 1<<20 + 1}}
	if err := over.Validate(); err == nil {
		t.Fatal("over-1TB memory accepted, want rejection")
	}
}

// Ports pair together or stay unset together: one without the other
// cannot start, so submit rejects it, matching sdk.Builder.
func TestSpecValidatePortsPaired(t *testing.T) {
	t.Parallel()

	id := uuid.New()
	good := Spec{ID: id, Image: "x", HostPort: 8080, ContainerPort: 80}
	if err := good.Validate(); err != nil {
		t.Fatalf("paired ports rejected: %v", err)
	}
	unset := Spec{ID: id, Image: "x"}
	if err := unset.Validate(); err != nil {
		t.Fatalf("unset ports rejected: %v", err)
	}
	half := []Spec{
		{ID: id, Image: "x", HostPort: 8080},
		{ID: id, Image: "x", ContainerPort: 80},
	}
	for _, spec := range half {
		if err := spec.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", spec)
		}
	}
}

// An epoch exactly at the cap is the terminal valid state: the
// scheduler refuses to increment past it, so the stored spec stays
// valid and readable instead of being skipped as invalid.
func TestSpecValidateAssignmentEpochAtCap(t *testing.T) {
	t.Parallel()

	spec := Spec{ID: uuid.New(), Image: "x", AssignmentEpoch: MaxAssignmentEpoch}
	if err := spec.Validate(); err != nil {
		t.Fatalf("epoch at cap rejected: %v", err)
	}
}

// A well-formed health command validates on every probe type, not
// only exec: presence alone triggers Command-shaped validation.
func TestSpecValidateAcceptsWellFormedHealthCommand(t *testing.T) {
	t.Parallel()

	for _, probe := range []HealthProbe{"", HealthProbeHTTP, HealthProbeTCP, HealthProbeExec} {
		spec := Spec{ID: uuid.New(), Image: "x", HealthProbe: probe, HealthCommand: []string{"/bin/true", "-q"}}
		if err := spec.Validate(); err != nil {
			t.Fatalf("probe %q with good health command rejected: %v", probe, err)
		}
	}
}
