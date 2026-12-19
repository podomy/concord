// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateCommand checks that an empty command is rejected instead of panicking.
func TestValidateCommand(t *testing.T) {
	tests := []struct {
		name    string
		arg     []string
		wantErr bool
	}{
		{name: "nil", arg: nil, wantErr: true},
		{name: "empty", arg: []string{}, wantErr: true},
		{name: "one word", arg: []string{"go"}},
		{name: "many words", arg: []string{"go", "test", "./..."}},
	}
	for _, tc := range tests {
		err := validateCommand(tc.arg)
		if tc.wantErr && err == nil {
			t.Errorf("%s: validateCommand(%v) = nil, want error", tc.name, tc.arg)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: validateCommand(%v) = %v, want nil", tc.name, tc.arg, err)
		}
	}
}

// TestDirtyLines checks porcelain parsing: staged-only is clean, unstaged and untracked are dirty.
func TestDirtyLines(t *testing.T) {
	tests := []struct {
		name   string
		status string
		want   int
	}{
		{name: "clean", status: "", want: 0},
		{name: "staged only", status: "M  a.go\nA  b.go\nR  c.go -> d.go\n", want: 0},
		{name: "unstaged", status: " M a.go\n", want: 1},
		{name: "untracked", status: "?? new.go\n", want: 1},
		{name: "staged and unstaged", status: "MM a.go\n", want: 1},
		{name: "mixed", status: "M  a.go\n M b.go\n?? c.go\n", want: 2},
		{name: "both unmerged", status: "UU a.go\n", want: 1},
		{name: "added then modified", status: "AM a.go\n", want: 1},
		{name: "worktree deleted", status: " D a.go\n", want: 1},
		{name: "index deleted only", status: "D  a.go\n", want: 0},
	}
	for _, tc := range tests {
		got := dirtyLines(tc.status)
		if len(got) != tc.want {
			t.Errorf("%s: dirtyLines(%q) = %v, want %d lines", tc.name, tc.status, got, tc.want)
		}
	}
}

// TestSteps checks every gate step carries a name and a runnable command.
func TestSteps(t *testing.T) {
	all := steps()
	if len(all) == 0 {
		t.Fatal("steps() is empty")
	}
	for _, st := range all {
		if st.name == "" {
			t.Error("step with empty name")
		}
		err := validateCommand(st.args)
		if err != nil {
			t.Errorf("step %q: %v", st.name, err)
		}
	}
	last := all[len(all)-1]
	if last.name != "go test" {
		t.Errorf("last step = %q, want %q", last.name, "go test")
	}
}

// writeFixture writes src to root/name, creating parent directories.
func writeFixture(t *testing.T, root, name, src string) {
	t.Helper()
	path := filepath.Join(root, name)
	err := os.MkdirAll(filepath.Dir(path), 0o750)
	if err != nil {
		t.Fatalf("mkdir for %s: %v", name, err)
	}
	err = os.WriteFile(path, []byte(src), 0o600)
	if err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// TestFindInlineIfs checks the ratchet flags inline if-init in non-test code,
// including an else-if init, and ignores explicit style, _test.go files,
// dot-prefixed directories, and vendor.
func TestFindInlineIfs(t *testing.T) {
	srcBad := `package fixture

func bad() error {
	if err := inner(); err != nil {
		return err
	}
	return nil
}

func inner() error { return nil }
`
	srcClean := `package fixture

func clean() error {
	err := inner()
	if err != nil {
		return err
	}
	return nil
}
`
	srcChain := `package sub

func chain(ready bool) int {
	if ready {
		return 1
	} else if n := next(); n > 0 {
		return n
	}
	return 0
}

func next() int { return 0 }
`
	root := t.TempDir()
	writeFixture(t, root, "bad.go", srcBad)
	writeFixture(t, root, "clean.go", srcClean)
	writeFixture(t, root, "bad_test.go", srcBad)
	writeFixture(t, root, filepath.Join("sub", "chain.go"), srcChain)
	writeFixture(t, root, filepath.Join(".hidden", "skip.go"), srcBad)
	writeFixture(t, root, filepath.Join("vendor", "skip.go"), srcBad)

	hits, err := findInlineIfs(root)
	if err != nil {
		t.Fatalf("findInlineIfs: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("findInlineIfs = %v, want 2 hits (bad.go:4 and sub/chain.go:6)", hits)
	}
	if !strings.HasSuffix(hits[0], "bad.go:4") {
		t.Errorf("hits[0] = %q, want suffix %q", hits[0], "bad.go:4")
	}
	wantChain := filepath.Join("sub", "chain.go") + ":6"
	if !strings.HasSuffix(hits[1], wantChain) {
		t.Errorf("hits[1] = %q, want suffix %q", hits[1], wantChain)
	}
}

// TestRatchetOnly checks -ratchet selects ratchet-only mode, no
// arguments select the full gate, and unknown arguments are a usage
// error.
func TestRatchetOnly(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    bool
		wantErr bool
	}{
		{name: "no args", args: nil, want: false},
		{name: "empty args", args: []string{}, want: false},
		{name: "ratchet", args: []string{"-ratchet"}, want: true},
		{name: "unknown flag", args: []string{"-bogus"}, wantErr: true},
		{name: "ratchet plus extra", args: []string{"-ratchet", "extra"}, wantErr: true},
		{name: "positional", args: []string{"extra"}, wantErr: true},
	}
	for _, tc := range tests {
		got, err := ratchetOnly(tc.args)
		if tc.wantErr && err == nil {
			t.Errorf("%s: ratchetOnly(%v) err = nil, want usage error", tc.name, tc.args)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: ratchetOnly(%v) err = %v, want nil", tc.name, tc.args, err)
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: ratchetOnly(%v) = %v, want %v", tc.name, tc.args, got, tc.want)
		}
	}
}

// TestRunRatchetCheck checks the ratchet-only report against a temp
// tree: clean code passes, one hit reports its file:line, and more
// than the report limit lists 50 hits plus the total and remainder.
func TestRunRatchetCheck(t *testing.T) {
	srcBad := `package fixture

func bad() error {
	if err := inner(); err != nil {
		return err
	}
	return nil
}

func inner() error { return nil }
`
	srcClean := `package fixture

func clean() error {
	err := inner()
	if err != nil {
		return err
	}
	return nil
}
`

	cleanRoot := t.TempDir()
	writeFixture(t, cleanRoot, "clean.go", srcClean)

	err := runRatchetCheck(cleanRoot)
	if err != nil {
		t.Fatalf("runRatchetCheck(clean) = %v, want nil", err)
	}

	badRoot := t.TempDir()
	writeFixture(t, badRoot, "bad.go", srcBad)

	err = runRatchetCheck(badRoot)
	if err == nil {
		t.Fatal("runRatchetCheck(bad) = nil, want hit report")
	}
	if !strings.Contains(err.Error(), "(1 found)") || !strings.Contains(err.Error(), "bad.go:4") {
		t.Fatalf("runRatchetCheck(bad) = %q, want 1-found report naming bad.go:4", err.Error())
	}

	manyRoot := t.TempDir()
	for i := range 55 {
		writeFixture(t, manyRoot, fmt.Sprintf("many/bad%02d.go", i), srcBad)
	}

	err = runRatchetCheck(manyRoot)
	if err == nil {
		t.Fatal("runRatchetCheck(many) = nil, want truncated report")
	}
	report := err.Error()
	if !strings.Contains(report, "(55 found)") {
		t.Fatalf("runRatchetCheck(many) missing total in %q", report)
	}
	if !strings.Contains(report, "... and 5 more") {
		t.Fatalf("runRatchetCheck(many) missing remainder in %q", report)
	}
	if lines := strings.Split(report, "\n"); len(lines) != inlineIfReportLimit+2 {
		t.Fatalf("runRatchetCheck(many) lines = %d, want header + %d hits + remainder", len(lines), inlineIfReportLimit)
	}
	if got := inlineIfReport(nil); got != "" {
		t.Fatalf("inlineIfReport(nil) = %q, want empty", got)
	}
}

// TestFindInlineIfsParseError checks that unparsable source is reported as an
// error instead of silently passing the ratchet.
func TestFindInlineIfsParseError(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "broken.go", "package fixture\n\nfunc broken( {\n")
	_, err := findInlineIfs(root)
	if err == nil {
		t.Fatal("findInlineIfs on broken source = nil error, want parse error")
	}
}
