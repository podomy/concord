// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// fakeFetch writes canned bytes for any digest.
func fakeFetch(content string) func(context.Context, string, string) error {
	return func(_ context.Context, _, dest string) error {
		return os.WriteFile(dest, []byte(content), 0o600)
	}
}

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Command naming a staged path selects the binary.
func TestBinaryPathCommandWins(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Command: []string{"/app/server"},
		Files: []workload.FileRef{
			{Path: "/app/server", Digest: testDigest},
			{Path: "/app/data", Digest: testDigest, Mode: 0o755},
		},
	}
	got, err := proc.BinaryPath(spec)
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}
	if got.Path != "/app/server" {
		t.Fatalf("binary = %q, want /app/server", got.Path)
	}
}

// Without a command, the sole exec-bit entry wins.
func TestBinaryPathSoleExecBit(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Files: []workload.FileRef{
			{Path: "/app/data", Digest: testDigest},
			{Path: "/app/run", Digest: testDigest, Mode: 0o755},
		},
	}
	got, err := proc.BinaryPath(spec)
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}
	if got.Path != "/app/run" {
		t.Fatalf("binary = %q, want /app/run", got.Path)
	}
}

// Two exec-bit entries without a command fail instead of guessing.
func TestBinaryPathAmbiguousFails(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Files: []workload.FileRef{
			{Path: "/app/a", Digest: testDigest, Mode: 0o755},
			{Path: "/app/b", Digest: testDigest, Mode: 0o755},
		},
	}
	if _, err := proc.BinaryPath(spec); err == nil {
		t.Fatal("expected ambiguous binary error, got nil")
	}
}

// A command naming no staged file fails instead of falling through to
// the exec-bit search, so the binary never differs from argv zero.
func TestBinaryPathCommandMismatchFails(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Command: []string{"/app/missing"},
		Files: []workload.FileRef{
			{Path: "/app/run", Digest: testDigest, Mode: 0o755},
		},
	}
	_, err := proc.BinaryPath(spec)
	if err == nil {
		t.Fatal("expected command mismatch error, got nil")
	}
	if got := err.Error(); !strings.Contains(got, "command names no staged file") {
		t.Fatalf("error = %q, want command names no staged file", got)
	}
}

// No command and no exec bit fails instead of running data.
func TestBinaryPathNoneFails(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Files: []workload.FileRef{{Path: "/app/data", Digest: testDigest}},
	}
	if _, err := proc.BinaryPath(spec); err == nil {
		t.Fatal("expected missing binary error, got nil")
	}
}

// StageFiles lays out files, exec-bits the binary, and runs it.
func TestStageFilesRoundTrip(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Command: []string{"/app/echoer"},
		Files: []workload.FileRef{
			{Path: "/app/echoer", Digest: testDigest},
			{Path: "/app/data/msg.txt", Digest: testDigest, Mode: 0o644},
		},
	}
	dest := filepath.Join(t.TempDir(), "stage")
	bin, err := proc.StageFiles(context.Background(), fakeFetch("#!/bin/sh\necho staged\n"), spec, dest)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	if bin != filepath.Join(dest, "app", "echoer") {
		t.Fatalf("bin = %q", bin)
	}
	info, err := os.Stat(bin)
	if err != nil {
		t.Fatalf("stat bin: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("bin mode = %o, want exec bit", info.Mode().Perm())
	}
	content, err := os.ReadFile(filepath.Join(dest, "app", "data", "msg.txt")) //nolint:gosec // test reads a file it just staged
	if err != nil {
		t.Fatalf("read staged data: %v", err)
	}
	if string(content) != "#!/bin/sh\necho staged\n" {
		t.Fatalf("data = %q", content)
	}
}

// Restaging swaps atomically: the old binary keeps serving until rename.
func TestStageFilesAtomicSwap(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Command: []string{"/app/bin"},
		Files:   []workload.FileRef{{Path: "/app/bin", Digest: testDigest, Mode: 0o755}},
	}
	dest := filepath.Join(t.TempDir(), "stage")
	v1 := func(_ context.Context, _, d string) error {
		return os.WriteFile(d, []byte("v1"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	v2 := func(_ context.Context, _, d string) error {
		return os.WriteFile(d, []byte("v2"), 0o755) //nolint:gosec // test stages an executable fixture
	}
	if _, err := proc.StageFiles(context.Background(), v1, spec, dest); err != nil {
		t.Fatalf("stage v1: %v", err)
	}
	bin, err := proc.StageFiles(context.Background(), v2, spec, dest)
	if err != nil {
		t.Fatalf("stage v2: %v", err)
	}
	content, err := os.ReadFile(bin) //nolint:gosec // test reads the path StageFiles just returned
	if err != nil {
		t.Fatalf("read swapped bin: %v", err)
	}
	if string(content) != "v2" {
		t.Fatalf("bin = %q, want v2", content)
	}
	if _, err := os.Stat(dest + ".new"); !os.IsNotExist(err) {
		t.Fatal("staging dir left behind after publish")
	}
}

// A fetch failure aborts before publish: the live stage is untouched.
func TestStageFilesFetchFailureKeepsLive(t *testing.T) {
	t.Parallel()

	spec := workload.Spec{
		Command: []string{"/app/bin"},
		Files: []workload.FileRef{
			{Path: "/app/bin", Digest: testDigest, Mode: 0o755},
			{Path: "/app/missing", Digest: "sha256:" + strings.Repeat("b", 64)},
		},
	}
	dest := filepath.Join(t.TempDir(), "stage")
	failer := func(_ context.Context, _, d string) error {
		if filepath.Base(d) == "missing" {
			return errors.New("blob gone")
		}
		return os.WriteFile(d, []byte("x"), 0o600)
	}
	if _, err := proc.StageFiles(context.Background(), failer, spec, dest); err == nil {
		t.Fatal("expected stage error, got nil")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("live stage exists after failed publish")
	}
}

// A symlink planted under the staging root cannot survive into the
// staged tree: the staging clear removes it before the fetch, and the
// write lands inside staging, never outside.
func TestStageFilesClearsPlantedSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(dir, "stage.new", "sub")
	if err := os.MkdirAll(filepath.Join(dir, "stage.new"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	fetch := func(_ context.Context, _, dest string) error {
		return os.WriteFile(dest, []byte("x"), 0o600)
	}
	spec := workload.Spec{ID: uuid.New(), Image: "x", Command: []string{"/sub/evil"}, Files: []workload.FileRef{
		{Path: "/sub/evil", Digest: "sha256:" + strings.Repeat("a", 64)},
	}}
	dest := filepath.Join(dir, "stage")
	if _, err := proc.StageFiles(context.Background(), fetch, spec, dest); err != nil {
		t.Fatalf("staging a cleaned tree failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "evil")); !os.IsNotExist(err) {
		t.Fatal("write escaped staging through a planted symlink")
	}
}

// A target swapped for a symlink at fetch time is refused after the
// fetch: the link never becomes a staged file, so a plant between the
// prefix walk and the write still fails closed.
func TestStageFilesRejectsSwappedTarget(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "planted")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "stage")
	fetch := func(_ context.Context, _, target string) error {
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("swap test setup: %w", err)
		}
		return os.Symlink(outside, target)
	}
	spec := workload.Spec{ID: uuid.New(), Image: "x", Files: []workload.FileRef{
		{Path: "/link", Digest: "sha256:" + strings.Repeat("a", 64)},
	}}
	if _, err := proc.StageFiles(context.Background(), fetch, spec, dest); err == nil {
		t.Fatal("expected swapped-target error")
	}
	if _, err := os.Lstat(filepath.Join(dest, "link")); !os.IsNotExist(err) {
		t.Fatal("swapped link published into staging")
	}
}

// Duplicate staged paths refuse before any fetch runs: two entries for
// one path would race the same destination.
func TestStageFilesRejectsDuplicatePaths(t *testing.T) {
	t.Parallel()

	calls := 0
	fetch := func(_ context.Context, _, _ string) error {
		calls++
		return nil
	}
	spec := workload.Spec{
		ID: uuid.New(), Image: "x", Command: []string{"/app/bin"},
		Files: []workload.FileRef{
			{Path: "/app/bin", Digest: testDigest},
			{Path: "/app/bin", Digest: "sha256:" + strings.Repeat("b", 64)},
		},
	}
	_, err := proc.StageFiles(context.Background(), fetch, spec, t.TempDir()+"/stage")
	if err == nil {
		t.Fatal("expected duplicate path error, got nil")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("error = %q, want duplicate path", err)
	}
	if calls != 0 {
		t.Fatalf("fetched %d files before rejecting duplicates", calls)
	}
}

// More than the cap refuses before any fetch runs.
func TestStageFilesRejectsTooMany(t *testing.T) {
	t.Parallel()

	calls := 0
	fetch := func(_ context.Context, _, _ string) error {
		calls++
		return nil
	}
	var files []workload.FileRef
	for i := range 65 {
		files = append(files, workload.FileRef{Path: fmt.Sprintf("/f%d", i), Digest: "sha256:" + strings.Repeat("a", 64)})
	}
	spec := workload.Spec{ID: uuid.New(), Image: "x", Files: files}
	if _, err := proc.StageFiles(context.Background(), fetch, spec, t.TempDir()+"/stage"); err == nil {
		t.Fatal("expected file count error")
	}
	if calls != 0 {
		t.Fatalf("fetched %d files before rejecting", calls)
	}
}

// The cap refuses before any per-file validation runs: an oversized
// spec whose first entry is also invalid still fails with the cap
// error, proving no validation loop or fetch-sized allocation ran.
func TestStageFilesCapBeforeValidation(t *testing.T) {
	t.Parallel()

	calls := 0
	fetch := func(_ context.Context, _, _ string) error {
		calls++
		return nil
	}
	files := []workload.FileRef{{Path: "relative", Digest: "not-a-digest"}}
	for i := range 64 {
		files = append(files, workload.FileRef{Path: fmt.Sprintf("/f%d", i), Digest: "sha256:" + strings.Repeat("a", 64)})
	}
	spec := workload.Spec{ID: uuid.New(), Image: "x", Files: files}
	_, err := proc.StageFiles(context.Background(), fetch, spec, t.TempDir()+"/stage")
	if err == nil {
		t.Fatal("expected file count error, got nil")
	}
	if !strings.Contains(err.Error(), "exceed cap") {
		t.Fatalf("error = %q, want cap rejection before validation", err)
	}
	if calls != 0 {
		t.Fatalf("fetched %d files before rejecting", calls)
	}
}
