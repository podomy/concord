// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/sandbox"
)

// TestIsImageDigest accepts strict sha256 digests and rejects labels.
func TestIsImageDigest(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name  string
		image string
		want  bool
	}{
		{name: "valid digest", image: good, want: true},
		{name: "label", image: "nginx:latest", want: false},
		{name: "empty", image: "", want: false},
		{name: "missing prefix", image: strings.Repeat("a", 64), want: false},
		{name: "short hex", image: "sha256:" + strings.Repeat("a", 63), want: false},
		{name: "long hex", image: "sha256:" + strings.Repeat("a", 65), want: false},
		{name: "uppercase hex", image: "sha256:" + strings.Repeat("A", 64), want: false},
		{name: "bad char", image: "sha256:" + strings.Repeat("g", 64), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := proc.IsImageDigest(tc.image); got != tc.want {
				t.Errorf("IsImageDigest(%q) = %v, want %v", tc.image, got, tc.want)
			}
		})
	}
}

// TestResolveImageCommandPrefersSpec verifies the spec command wins whole.
func TestResolveImageCommandPrefersSpec(t *testing.T) {
	got, err := proc.ResolveImageCommand([]string{"/custom", "x"}, []string{"/entry"}, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"/custom", "x"}) {
		t.Errorf("got %q, want spec command whole", got)
	}
}

// TestResolveImageCommandMergesImage verifies entrypoint plus command.
func TestResolveImageCommandMergesImage(t *testing.T) {
	got, err := proc.ResolveImageCommand(nil, []string{"/entry", "--flag"}, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"/entry", "--flag", "a"}) {
		t.Errorf("got %q, want entrypoint plus command", got)
	}
}

// TestResolveImageCommandEmptyFails verifies both empty fails closed.
func TestResolveImageCommandEmptyFails(t *testing.T) {
	if _, err := proc.ResolveImageCommand(nil, nil, nil); err == nil {
		t.Error("expected error for empty entrypoint, got nil")
	}
}

// TestMergeImageEnvOverlays verifies spec env wins per key.
func TestMergeImageEnvOverlays(t *testing.T) {
	got, err := proc.MergeImageEnv([]string{"A=1", "B=2"}, map[string]string{"B": "override", "C": "3"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"A=1", "B=override", "C=3"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestMergeImageEnvRejectsLoader verifies image LD_ entries fail closed.
func TestMergeImageEnvRejectsLoader(t *testing.T) {
	if _, err := proc.MergeImageEnv([]string{"LD_PRELOAD=/evil.so"}, nil); err == nil {
		t.Error("expected LD_ rejection, got nil")
	}
	if _, err := proc.MergeImageEnv([]string{"=novalue"}, nil); err == nil {
		t.Error("expected empty key rejection, got nil")
	}
}

// TestMergeImageEnvEntryCap verifies the 256 distinct-key cap bails
// inside the loops on both sides: 257 image keys fail, exactly 256 pass,
// and a spec-only 257th key fails.
func TestMergeImageEnvEntryCap(t *testing.T) {
	makeEnv := func(n int) []string {
		env := make([]string, 0, n)
		for i := range n {
			env = append(env, fmt.Sprintf("K%d=v", i))
		}
		return env
	}
	if _, err := proc.MergeImageEnv(makeEnv(257), nil); err == nil {
		t.Error("257 image entries accepted, want cap error")
	}
	got, err := proc.MergeImageEnv(makeEnv(256), nil)
	if err != nil {
		t.Fatalf("exactly 256 entries rejected: %v", err)
	}
	if len(got) != 256 {
		t.Errorf("256 entries merged to %d", len(got))
	}
	if _, err := proc.MergeImageEnv(makeEnv(256), map[string]string{"EXTRA": "v"}); err == nil {
		t.Error("spec-only 257th entry accepted, want cap error")
	}
	// Duplicates do not count toward the cap.
	dup := append(makeEnv(256), "K0=again")
	if _, err := proc.MergeImageEnv(dup, nil); err != nil {
		t.Errorf("duplicate key over line rejected: %v", err)
	}
}

// TestResolveImageWorkDir verifies clean absolute dirs pass, else root.
func TestResolveImageWorkDir(t *testing.T) {
	cases := []struct {
		name string
		dir  string
		want string
	}{
		{name: "clean absolute", dir: "/app", want: "/app"},
		{name: "empty", dir: "", want: "/"},
		{name: "relative", dir: "app", want: "/"},
		{name: "unclean cleaned", dir: "/app/../etc", want: "/etc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := proc.ResolveImageWorkDir(tc.dir); got != tc.want {
				t.Errorf("ResolveImageWorkDir(%q) = %q, want %q", tc.dir, got, tc.want)
			}
		})
	}
}

// fakeSandbox is a scripted sandbox.Sandbox for launcher tests.
type fakeSandbox struct {
	startErr  error
	status    sandbox.ExitStatus
	waitErr   error
	signals   []os.Signal
	destroyed int
}

func (f *fakeSandbox) Start(_ context.Context) error {
	return f.startErr
}

func (f *fakeSandbox) Wait() (sandbox.ExitStatus, error) {
	return f.status, f.waitErr
}

func (f *fakeSandbox) Signal(sig os.Signal) error {
	f.signals = append(f.signals, sig)
	return nil
}

func (f *fakeSandbox) Destroy() error {
	f.destroyed++
	return nil
}

func (f *fakeSandbox) Stats() (sandbox.Stats, error) {
	return sandbox.Stats{}, nil
}

// checkSandboxSpecShape asserts the adapter translation.
func checkSandboxSpecShape(t *testing.T, captured sandbox.Spec) {
	t.Helper()
	if captured.Exec != "/entry" {
		t.Errorf("Exec = %q, want /entry", captured.Exec)
	}
	if !slices.Equal(captured.Args, []string{"a"}) {
		t.Errorf("Args = %q, want [a]", captured.Args)
	}
	// Contains, not exact: the identity case appends workload env
	// entries after cfg env (see TestSandboxLauncherIdentityEnv).
	if !slices.Contains(captured.Env, "A=1") {
		t.Errorf("Env = %q, want it to carry A=1 (identity entries append after it)", captured.Env)
	}
	if captured.Root != "/rootfs" {
		t.Errorf("Root = %q, want /rootfs", captured.Root)
	}
	if captured.WorkDir != "/app" {
		t.Errorf("WorkDir = %q, want /app", captured.WorkDir)
	}
	if !captured.Network {
		t.Error("Network = false, want shared host network")
	}
	if captured.MemoryBytes != 256<<20 {
		t.Errorf("MemoryBytes = %d, want %d", captured.MemoryBytes, 256<<20)
	}
	if captured.PidsMax != 0 {
		t.Errorf("PidsMax = %d, want 0", captured.PidsMax)
	}
}

// waitSandboxStatus waits for one sandboxed outcome.
func waitSandboxStatus(t *testing.T, handle proc.Handle) proc.ExitStatus {
	t.Helper()
	select {
	case status := <-handle.Exited():
		return status
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for exit")
		return proc.ExitStatus{}
	}
}

// TestSandboxLauncherSpecShape verifies the adapter translation.
func TestSandboxLauncherSpecShape(t *testing.T) {
	fake := &fakeSandbox{status: sandbox.ExitStatus{Code: 3}}
	var captured sandbox.Spec
	testLogger := logs.NewNop()
	launcher := proc.SandboxLauncher{
		Root:     "/rootfs",
		MemoryMB: 256,
		Network:  true,
		Logger:   testLogger,
		NewSandbox: func(spec sandbox.Spec) (sandbox.Sandbox, error) {
			captured = spec
			return fake, nil
		},
	}
	id := uuid.New()
	cfg := proc.StartConfig{
		ID:      id,
		Epoch:   7,
		BinPath: "/entry",
		Args:    []string{"a"},
		Env:     []string{"A=1"},
		Dir:     "/app",
	}
	handle, err := launcher.Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkSandboxSpecShape(t, captured)
	if captured.WorkloadID != id.String() {
		t.Errorf("WorkloadID = %q, want %q (config ID plumbing)", captured.WorkloadID, id)
	}
	if captured.AssignmentEpoch != 7 {
		t.Errorf("AssignmentEpoch = %d, want 7 (config Epoch plumbing)", captured.AssignmentEpoch)
	}
	if captured.Logger != testLogger {
		t.Errorf("Logger = %v, want the launcher logger forwarded into the spec", captured.Logger)
	}
	// Identity contract: with an ID set the payload env always carries
	// the workload ID and epoch, leaf or no leaf on the host.
	wantEnv := []string{"A=1", "CONCORD_WORKLOAD_ID=" + id.String(), "CONCORD_ASSIGNMENT_EPOCH=7"}
	if !slices.Equal(captured.Env, wantEnv) {
		t.Errorf("Env = %q, want %q (identity env appended after cfg env)", captured.Env, wantEnv)
	}
	if handle.PID() != 0 {
		t.Errorf("PID = %d, want 0 (pid stays behind the boundary)", handle.PID())
	}
	status := waitSandboxStatus(t, handle)
	if status.Code != 3 || status.Err == nil {
		t.Errorf("exited = %+v, want code 3 with exit error", status)
	}
	if fake.destroyed != 1 {
		t.Errorf("destroyed = %d, want 1 after reap", fake.destroyed)
	}
}

// TestSandboxLauncherIdentityEnv verifies the identity environment
// contract: a nil ID adds no identity entries and leaves cfg env
// untouched, while a set ID overrides any same-named cfg entries so
// exactly one workload ID and epoch reach the payload. The epoch entry
// rides along even at zero.
func TestSandboxLauncherIdentityEnv(t *testing.T) {
	var captured sandbox.Spec
	launcher := proc.SandboxLauncher{
		Root: "/rootfs",
		NewSandbox: func(spec sandbox.Spec) (sandbox.Sandbox, error) {
			captured = spec
			return &fakeSandbox{}, nil
		},
	}

	handle, err := launcher.Start(t.Context(), proc.StartConfig{
		ID: uuid.Nil, Epoch: 9, BinPath: "/entry", Dir: "/", Env: []string{"A=1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitSandboxStatus(t, handle)
	if captured.WorkloadID != "" {
		t.Errorf("WorkloadID = %q, want empty for nil config ID", captured.WorkloadID)
	}
	// A nil ID carries no identity at all: the epoch stays zero too,
	// even when the config carries a stray one.
	if captured.AssignmentEpoch != 0 {
		t.Errorf("AssignmentEpoch = %d, want 0 for nil config ID", captured.AssignmentEpoch)
	}
	if !slices.Equal(captured.Env, []string{"A=1"}) {
		t.Errorf("Env = %q, want cfg env untouched with no identity entries", captured.Env)
	}

	id := uuid.New()
	handle, err = launcher.Start(t.Context(), proc.StartConfig{
		ID:      id,
		Epoch:   0,
		BinPath: "/entry",
		Dir:     "/",
		Env: []string{
			"CONCORD_WORKLOAD_ID=spoofed",
			"A=1",
			"CONCORD_ASSIGNMENT_EPOCH=99",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitSandboxStatus(t, handle)
	wantEnv := []string{"A=1", "CONCORD_WORKLOAD_ID=" + id.String(), "CONCORD_ASSIGNMENT_EPOCH=0"}
	if !slices.Equal(captured.Env, wantEnv) {
		t.Errorf("Env = %q, want %q (launcher identity wins, epoch present at zero)", captured.Env, wantEnv)
	}
}

// TestSandboxLauncherStartErrors verifies new and start failures.
func TestSandboxLauncherStartErrors(t *testing.T) {
	cfg := proc.StartConfig{ID: uuid.New(), BinPath: "/entry", Dir: "/"}
	if _, err := (proc.SandboxLauncher{}).Start(t.Context(), cfg); err == nil {
		t.Error("expected empty root error, got nil")
	}
	wantErr := errors.New("boom")
	launcher := proc.SandboxLauncher{
		Root: "/rootfs",
		NewSandbox: func(sandbox.Spec) (sandbox.Sandbox, error) {
			return nil, fmt.Errorf("new sandbox: %w", wantErr)
		},
	}
	if _, err := launcher.Start(t.Context(), cfg); !errors.Is(err, wantErr) {
		t.Errorf("got %v, want wrapped boom", err)
	}
	fake := &fakeSandbox{startErr: errors.New("nope")}
	launcher = proc.SandboxLauncher{
		Root:       "/rootfs",
		NewSandbox: func(sandbox.Spec) (sandbox.Sandbox, error) { return fake, nil },
	}
	if _, err := launcher.Start(t.Context(), cfg); err == nil {
		t.Error("expected start error, got nil")
	}
	if fake.destroyed != 1 {
		t.Errorf("destroyed = %d, want 1 after failed start", fake.destroyed)
	}
}

// helloMain is a minimal static-friendly program assembled into the
// live test rootfs and run sandboxed.
const helloMain = "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello-from-sandbox\") }\n"

// makeLayerTar packs one regular file into a tar layer.
func makeLayerTar(t *testing.T, name string, content []byte, mode int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: name, Mode: mode, Size: int64(len(content)), Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildStaticHello compiles the hello program without cgo so the
// binary runs in a bare rootfs with no loader or libraries.
func buildStaticHello(t *testing.T, ctx context.Context) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "hello.go")
	if err := os.WriteFile(src, []byte(helloMain), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "hello")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, src) //nolint:gosec // test compiles a static fixture, paths stay under t.TempDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build static hello: %v: %s", err, out)
	}
	content, err := os.ReadFile(out) //nolint:gosec // out is the compiled fixture under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// requireStrongSandboxHost probes the host and skips the live run
// with a reason when userns mounts are not permitted.
func requireStrongSandboxHost(t *testing.T, ctx context.Context) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("sandbox Strong row is linux-only")
	}
	err := sandbox.Probe(ctx, true)
	if err != nil {
		t.Skipf("sandbox probe failed, skipping live run: %v", err)
	}
}

// assembleHelloRootfs assembles a rootfs holding one static hello binary.
func assembleHelloRootfs(t *testing.T, ctx context.Context) string {
	t.Helper()
	layer := makeLayerTar(t, "hello", []byte(buildStaticHello(t, ctx)), 0o755)
	digest := "sha256:" + strings.Repeat("d", 64)
	layers := map[string][]byte{digest: layer}
	open := func(d string) (io.ReadCloser, error) {
		raw, ok := layers[d]
		if !ok {
			return nil, fmt.Errorf("unknown layer %s", d)
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	rootfs, err := proc.AssembleRootfs(ctx, open,
		[]proc.BundleLayer{{Digest: digest, MediaType: "application/vnd.oci.image.layer.v1.tar", Size: int64(len(layer))}},
		dest)
	if err != nil {
		t.Fatalf("assemble tiny rootfs: %v", err)
	}
	return rootfs
}

// TestSandboxLiveTinyRootfs assembles a tiny rootfs and runs it
// sandboxed. It probes userns mounts first and skips with a reason on
// restricted kernels, so the suite never fails there.
func TestSandboxLiveTinyRootfs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireStrongSandboxHost(t, ctx)
	rootfs := assembleHelloRootfs(t, ctx)
	launcher := proc.SandboxLauncher{Root: rootfs}
	var out bytes.Buffer
	// Nil ID on purpose: this live run checks sandbox mechanics only.
	// Identity leaves and their fail-soft fallback are covered by the
	// sandbox plan tests and the spec-shape test above.
	handle, err := launcher.Start(ctx, proc.StartConfig{ID: uuid.Nil, BinPath: "/hello", Dir: "/", Stdout: &out})
	if err != nil {
		if hostErr, ok := errors.AsType[*sandbox.HostError](err); ok {
			t.Skipf("host refused isolation at start, skipping live run: %v", hostErr)
		}
		t.Fatalf("sandbox start: %v", err)
	}
	status := waitSandboxStatus(t, handle)
	if status.Err != nil {
		t.Fatalf("sandbox wait: %v", status.Err)
	}
	if status.Code != 0 {
		t.Fatalf("sandbox exit code = %d, want 0", status.Code)
	}
	if !strings.Contains(out.String(), "hello-from-sandbox") {
		t.Fatalf("sandbox output = %q, want hello-from-sandbox", out.String())
	}
}

// TestSandboxLauncherMemorySaturates verifies an absurd MemoryMB
// saturates at MaxUint64 instead of shifting into a small limit.
// Hand-written specs bypass submit validation, so the launcher fails
// safe on its own.
func TestSandboxLauncherMemorySaturates(t *testing.T) {
	for _, tc := range []struct {
		name string
		mb   int64
		want uint64
	}{
		{name: "max int64 saturates", mb: math.MaxInt64, want: math.MaxUint64},
		{name: "just over the shift saturates", mb: int64(math.MaxUint64>>20) + 1, want: math.MaxUint64},
		{name: "exact shift fits", mb: int64(math.MaxUint64 >> 20), want: (math.MaxUint64 >> 20) << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var captured sandbox.Spec
			launcher := proc.SandboxLauncher{
				Root:     "/rootfs",
				MemoryMB: tc.mb,
				NewSandbox: func(spec sandbox.Spec) (sandbox.Sandbox, error) {
					captured = spec
					return &fakeSandbox{}, nil
				},
			}
			cfg := proc.StartConfig{ID: uuid.New(), BinPath: "/entry", Dir: "/"}
			handle, err := launcher.Start(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if captured.MemoryBytes != tc.want {
				t.Errorf("MemoryBytes = %d, want %d", captured.MemoryBytes, tc.want)
			}
			waitSandboxStatus(t, handle)
		})
	}
}

// TestSandboxExitedStaysReady verifies the sandboxed channel closes
// after the single send: a second receive stays unblocked.
func TestSandboxExitedStaysReady(t *testing.T) {
	fake := &fakeSandbox{status: sandbox.ExitStatus{Code: 1}}
	launcher := proc.SandboxLauncher{
		Root:       "/rootfs",
		NewSandbox: func(sandbox.Spec) (sandbox.Sandbox, error) { return fake, nil },
	}
	handle, err := launcher.Start(t.Context(), proc.StartConfig{ID: uuid.New(), BinPath: "/entry", Dir: "/"})
	if err != nil {
		t.Fatal(err)
	}
	status := waitSandboxStatus(t, handle)
	if status.Code != 1 {
		t.Fatalf("code = %d, want 1", status.Code)
	}
	if status.Err == nil {
		t.Fatal("missing exit error for non-zero sandbox code")
	}
	select {
	case <-handle.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("second receive blocked on a closed channel")
	}
}

// TestResolveImageCommandValidation verifies argv validation: empty
// elements, empty argv zero, and relative entrypoints fail closed.
func TestResolveImageCommandValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
	}{
		{name: "empty element", argv: []string{"/entry", ""}},
		{name: "empty argv0", argv: []string{""}},
		{name: "relative entrypoint", argv: []string{"entry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := proc.ResolveImageCommand(nil, tc.argv, nil); err == nil {
				t.Errorf("ResolveImageCommand(%q) = nil, want error", tc.argv)
			}
		})
	}
}

// TestResolveImageCommandSpecRelativeFails verifies spec commands skip
// no validation: a relative spec argv fails like an image one does.
func TestResolveImageCommandSpecRelativeFails(t *testing.T) {
	if _, err := proc.ResolveImageCommand([]string{"entry"}, []string{"/entry"}, nil); err == nil {
		t.Error("expected error for relative spec argv, got nil")
	}
}

// TestMergeImageEnvRejectsSpecLoader verifies spec-side LD_ entries
// fail closed too: hand-written lines bypass submit validation.
func TestMergeImageEnvRejectsSpecLoader(t *testing.T) {
	if _, err := proc.MergeImageEnv([]string{"A=1"}, map[string]string{"LD_PRELOAD": "/evil.so"}); err == nil {
		t.Error("expected LD_ rejection for spec env, got nil")
	}
}

// TestResolveImageWorkDirTrailingSlash verifies clean-first: a
// trailing slash maps to its directory instead of the root.
func TestResolveImageWorkDirTrailingSlash(t *testing.T) {
	if got := proc.ResolveImageWorkDir("/app/"); got != "/app" {
		t.Errorf("ResolveImageWorkDir(%q) = %q, want /app", "/app/", got)
	}
}

// TestMergeImageEnvRejectsControls verifies NUL and control bytes
// fail closed on both sides: a NUL would truncate the entry at exec
// and other controls smuggle terminal or log escapes.
func TestMergeImageEnvRejectsControls(t *testing.T) {
	for _, tc := range []struct {
		name  string
		image []string
		spec  map[string]string
	}{
		{name: "nul in image key", image: []string{"A\x00B=1"}},
		{name: "newline in image value", image: []string{"A=1\n2"}},
		{name: "del in image value", image: []string{"A=1\x7f"}},
		{name: "nul in spec value", spec: map[string]string{"A": "1\x002"}},
		{name: "escape in spec key", spec: map[string]string{"A\x1b": "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := proc.MergeImageEnv(tc.image, tc.spec); err == nil {
				t.Errorf("MergeImageEnv(%q, %q) = nil, want control rejection", tc.image, tc.spec)
			}
		})
	}
}

// TestMergeImageEnvRejectsShapes verifies spec env rules hold for
// image entries too: shell-safe names and bounded values.
func TestMergeImageEnvRejectsShapes(t *testing.T) {
	longKey := strings.Repeat("K", 129)
	longValue := strings.Repeat("v", 4097)
	for _, tc := range []struct {
		name  string
		image []string
		spec  map[string]string
	}{
		{name: "bad image key shape", image: []string{"9LIVES=x"}},
		{name: "image key too long", image: []string{longKey + "=x"}},
		{name: "image value too long", image: []string{"A=" + longValue}},
		{name: "bad spec key shape", spec: map[string]string{"has-dash": "x"}},
		{name: "spec value too long", spec: map[string]string{"A": longValue}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := proc.MergeImageEnv(tc.image, tc.spec); err == nil {
				t.Errorf("MergeImageEnv(%q, %q) = nil, want shape rejection", tc.image, tc.spec)
			}
		})
	}
}

// TestResolveImageCommandCaps verifies merged argv shares the spec
// command budget: 64 args, each at most 8192 bytes.
func TestResolveImageCommandCaps(t *testing.T) {
	many := make([]string, 65)
	many[0] = "/entry"
	for i := 1; i < len(many); i++ {
		many[i] = "a"
	}
	if _, err := proc.ResolveImageCommand(nil, many, nil); err == nil {
		t.Error("expected error for 65 merged args, got nil")
	}
	big := []string{"/entry", strings.Repeat("x", 8193)}
	if _, err := proc.ResolveImageCommand(nil, big, nil); err == nil {
		t.Error("expected error for oversize merged arg, got nil")
	}
}
