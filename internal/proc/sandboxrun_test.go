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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/greatliontech/sandbox"

	"github.com/podomy/concord/internal/proc"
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
		{name: "unclean", dir: "/app/../etc", want: "/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := proc.ResolveImageWorkDir(tc.dir); got != tc.want {
				t.Errorf("ResolveImageWorkDir(%q) = %q, want %q", tc.dir, got, tc.want)
			}
		})
	}
}

// TestSandboxMinTierIsStrong pins the tier contract.
func TestSandboxMinTierIsStrong(t *testing.T) {
	if proc.SandboxMinTier != sandbox.Strong {
		t.Errorf("SandboxMinTier = %s, want %s", proc.SandboxMinTier, sandbox.Strong)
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

func (f *fakeSandbox) Tier() sandbox.Isolation {
	return sandbox.Strong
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
	if !slices.Equal(captured.Env, []string{"A=1"}) {
		t.Errorf("Env = %q, want [A=1]", captured.Env)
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
	if captured.MinTier != sandbox.Strong {
		t.Errorf("MinTier = %s, want strong", captured.MinTier)
	}
	if captured.Limits.MemoryBytes != 256<<20 {
		t.Errorf("MemoryBytes = %d, want %d", captured.Limits.MemoryBytes, 256<<20)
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
	launcher := proc.SandboxLauncher{
		Root:     "/rootfs",
		MemoryMB: 256,
		NewSandbox: func(spec sandbox.Spec) (sandbox.Sandbox, error) {
			captured = spec
			return fake, nil
		},
	}
	cfg := proc.StartConfig{
		ID:      uuid.New(),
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
	if handle.PID() != 0 {
		t.Errorf("PID = %d, want 0 (pid stays behind the boundary)", handle.PID())
	}
	status := waitSandboxStatus(t, handle)
	if status.Code != 3 || status.Err != nil {
		t.Errorf("exited = %+v, want code 3 nil error", status)
	}
	if fake.destroyed != 1 {
		t.Errorf("destroyed = %d, want 1 after reap", fake.destroyed)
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
	reached, _, err := sandbox.Reach(ctx, sandbox.Spec{Exec: "/bin/true", Network: true})
	if err != nil {
		t.Skipf("sandbox probe failed, skipping live run: %v", err)
	}
	if reached < sandbox.Strong {
		t.Skipf("host reaches the %s row, Strong required for live run", reached)
	}
}

// assembleHelloRootfs assembles a rootfs holding one static hello binary.
func assembleHelloRootfs(t *testing.T, ctx context.Context) string {
	t.Helper()
	layer := makeLayerTar(t, "hello", []byte(buildStaticHello(t, ctx)), 0o755)
	digest := "sha256:" + strings.Repeat("d", 64)
	layers := map[string][]byte{digest: layer}
	open := func(d string) (io.ReadCloser, int64, error) {
		raw, ok := layers[d]
		if !ok {
			return nil, 0, fmt.Errorf("unknown layer %s", d)
		}
		return io.NopCloser(bytes.NewReader(raw)), int64(len(raw)), nil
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
	handle, err := launcher.Start(ctx, proc.StartConfig{ID: uuid.New(), BinPath: "/hello", Dir: "/", Stdout: &out})
	if err != nil {
		var tierErr *sandbox.TierError
		if errors.As(err, &tierErr) {
			t.Skipf("host refused Strong at start, skipping live run: %v", err)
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
