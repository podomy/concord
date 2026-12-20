// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/sandbox"
	"github.com/podomy/concord/internal/workload"
)

// Image test digests: strict sha256 form, distinct from file fixtures.
const (
	testManifestDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testConfigDigest   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testLayerDigest    = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// imageConfigJSON renders an image config for the host platform.
func imageConfigJSON(t *testing.T, user string, env, entrypoint, cmd []string, workdir string) []byte {
	t.Helper()
	var cfg blob.ImageConfig
	cfg.OS = runtime.GOOS
	cfg.Architecture = runtime.GOARCH
	cfg.Config.User = user
	cfg.Config.Env = env
	cfg.Config.Entrypoint = entrypoint
	cfg.Config.Cmd = cmd
	cfg.Config.WorkingDir = workdir
	raw, err := json.Marshal(cfg) //nolint:errchkjson // fixed struct shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// imageManifestJSON renders a manifest naming the config and one layer.
func imageManifestJSON(t *testing.T, configSize, layerSize int) []byte {
	t.Helper()
	manifest := blob.ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config: blob.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    testConfigDigest,
			Size:      int64(configSize),
		},
		Layers: []blob.Descriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar",
				Digest:    testLayerDigest,
				Size:      int64(layerSize),
			},
		},
	}
	raw, err := json.Marshal(manifest) //nolint:errchkjson // fixed struct shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// imageLayerTar packs one regular file into a tar layer.
func imageLayerTar(t *testing.T) []byte {
	t.Helper()
	return imageLayerTarNamed(t, "entry")
}

// imageLayerTarNamed packs one regular file under name into a tar layer.
func imageLayerTarNamed(t *testing.T, name string) []byte {
	t.Helper()
	content := []byte("#!/bin/sh\necho hi\n")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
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

// stubImageFetch serves canned manifest, config, and layer blobs.
func stubImageFetch(t *testing.T, configJSON, layer []byte) {
	t.Helper()
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		switch digest {
		case testManifestDigest:
			raw = imageManifestJSON(t, len(configJSON), len(layer))
		case testConfigDigest:
			raw = configJSON
		case testLayerDigest:
			raw = layer
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
}

// imageSpec builds an image workload spec pointing at the manifest.
func imageSpec() workload.Spec {
	return workload.Spec{
		ID:    uuid.New(),
		Image: testManifestDigest,
		Resources: workload.Resources{
			MemoryMB: 128,
		},
	}
}

// TestStageImageRootfsAssembles verifies the full stage and assemble.
func TestStageImageRootfsAssembles(t *testing.T) {
	configJSON := imageConfigJSON(t, "", []string{"A=1"}, []string{"/entry"}, []string{"a"}, "/app")
	layer := imageLayerTar(t)
	stubImageFetch(t, configJSON, layer)
	spec := imageSpec()
	stageDir := t.TempDir()

	rootfs, imgCfg, err := stageImageRootfs(t.Context(), logs.NewTest(t), spec, stageDir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(rootfs, "entry")) //nolint:gosec // entry is the assembled rootfs under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, []byte("#!/bin/sh\necho hi\n")) {
		t.Errorf("rootfs entry = %q, want staged layer content", raw)
	}
	if imgCfg.OS != runtime.GOOS {
		t.Errorf("config os = %q, want host", imgCfg.OS)
	}
}

// stubCountingImageFetch serves canned manifest, config, and layer
// blobs like stubImageFetch, counting fetches per blob kind through
// the manifest, config, and layer counters.
func stubCountingImageFetch(t *testing.T, configJSON, layer []byte, manifestFetches, configFetches, layerFetches *atomic.Int64) {
	t.Helper()
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		switch digest {
		case testManifestDigest:
			manifestFetches.Add(1)
			raw = imageManifestJSON(t, len(configJSON), len(layer))
		case testConfigDigest:
			configFetches.Add(1)
			raw = configJSON
		case testLayerDigest:
			layerFetches.Add(1)
			raw = layer
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
}

// TestStageImageRootfsCachedHitSkipsLayerFetch verifies the
// per-digest cache: the first stage assembles the rootfs and
// publishes the cache tree, the second stage for the same manifest
// digest reuses the published tree and fetches no layer again,
// while manifest and config still fetch per call.
func TestStageImageRootfsCachedHitSkipsLayerFetch(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	var manifestFetches, configFetches, layerFetches atomic.Int64
	stubCountingImageFetch(t, configJSON, layer, &manifestFetches, &configFetches, &layerFetches)

	parent := t.TempDir()
	firstDir := filepath.Join(parent, "first")
	secondDir := filepath.Join(parent, "second")

	rootfs1, _, cached1, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), firstDir)
	if err != nil {
		t.Fatal(err)
	}
	if cached1 {
		t.Error("first stage reported a cache hit, want a fresh assembly")
	}
	if got := layerFetches.Load(); got != 1 {
		t.Fatalf("layer fetches after first stage = %d, want 1", got)
	}
	rootfs2, _, cached2, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), secondDir)
	if err != nil {
		t.Fatal(err)
	}
	if !cached2 {
		t.Error("second stage did not report a cache hit")
	}
	for _, tc := range []struct {
		name string
		got  int64
		want int64
	}{
		{name: "layer fetches after cache hit", got: layerFetches.Load(), want: 1},
		{name: "manifest fetches", got: manifestFetches.Load(), want: 2},
		{name: "config fetches", got: configFetches.Load(), want: 2},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if rootfs1 != rootfs2 {
		t.Errorf("cache hit rootfs = %q, want shared tree %q", rootfs2, rootfs1)
	}
	hex := strings.TrimPrefix(testManifestDigest, "sha256:")
	wantRootfs := filepath.Join(parent, imageCacheDirName, hex, imageRootfsName)
	if rootfs2 != wantRootfs {
		t.Errorf("cache hit rootfs = %q, want %q", rootfs2, wantRootfs)
	}
	if _, err := os.Stat(filepath.Join(rootfs2, "entry")); err != nil {
		t.Errorf("cached rootfs missing entry: %v", err)
	}
}

// TestAssembleImageLayersCachedInvalidDigestFallsBack verifies an
// unusable manifest digest never fails assembly: the cache is
// skipped and layers assemble per-spec under stageDir as before.
func TestAssembleImageLayersCachedInvalidDigestFallsBack(t *testing.T) {
	for _, bad := range []string{"", "nginx:latest", "sha256:nothex", "sha256:../escape"} {
		if _, _, ok := imageCachePaths(bad, t.TempDir()); ok {
			t.Errorf("imageCachePaths(%q) ok = true, want false", bad)
		}
	}

	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	stubImageFetch(t, configJSON, layer)
	var manifest blob.ImageManifest
	if err := json.Unmarshal(imageManifestJSON(t, len(configJSON), len(layer)), &manifest); err != nil {
		t.Fatal(err)
	}
	stageDir := t.TempDir()

	rootfs, cached, err := assembleImageLayersCached(t.Context(), manifest, configJSON, stageDir, "sha256:nothex")
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("invalid digest reported a cache hit")
	}
	wantRootfs := filepath.Join(stageDir, imageRootfsName)
	if rootfs != wantRootfs {
		t.Errorf("fallback rootfs = %q, want per-spec tree %q", rootfs, wantRootfs)
	}
	if _, err := os.Stat(filepath.Join(rootfs, "entry")); err != nil {
		t.Errorf("per-spec rootfs missing entry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(stageDir), imageCacheDirName)); !os.IsNotExist(err) {
		t.Errorf("invalid digest created a cache dir, stat err = %v", err)
	}
}

// swapJSONField returns raw with one top-level field replaced.
func swapJSONField(t *testing.T, raw []byte, key, value string) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg[key] = value
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// refusalCase pairs a bad image config with the assertion name.
type refusalCase struct {
	name   string
	config []byte
}

// refusalCases builds the fail-closed table for the host platform.
func refusalCases(t *testing.T) []refusalCase {
	t.Helper()
	otherOS := "linux"
	if runtime.GOOS == "linux" {
		otherOS = "windows"
	}
	otherArch := "amd64"
	if runtime.GOARCH == "amd64" {
		otherArch = "arm64"
	}
	base := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	return []refusalCase{
		{name: "user set", config: imageConfigJSON(t, "nobody", nil, []string{"/entry"}, nil, "")},
		{name: "os mismatch", config: swapJSONField(t, base, "os", otherOS)},
		{name: "arch mismatch", config: swapJSONField(t, base, "architecture", otherArch)},
		{name: "loader env", config: imageConfigJSON(t, "", []string{"LD_PRELOAD=/evil.so"}, []string{"/entry"}, nil, "")},
		{name: "empty entrypoint", config: imageConfigJSON(t, "", nil, nil, nil, "")},
	}
}

// TestStageImageRootfsRefusals verifies fail-closed staging.
func TestStageImageRootfsRefusals(t *testing.T) {
	layer := imageLayerTar(t)
	for _, tc := range refusalCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			stubImageFetch(t, tc.config, layer)
			if _, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir()); err == nil {
				t.Error("expected refusal, got nil")
			}
		})
	}
}

// TestStageImageRootfsSpecCommandRescues verifies a spec command fills
// an empty image entrypoint instead of failing closed.
func TestStageImageRootfsSpecCommandRescues(t *testing.T) {
	config := imageConfigJSON(t, "", nil, nil, nil, "")
	stubImageFetch(t, config, imageLayerTarNamed(t, "custom"))
	spec := imageSpec()
	spec.Command = []string{"/custom"}
	if _, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), spec, t.TempDir()); err != nil {
		t.Errorf("expected rescue, got %v", err)
	}
}

// TestBuildImageStartConfigShape verifies the sandboxed start shape.
func TestBuildImageStartConfigShape(t *testing.T) {
	var imgCfg blob.ImageConfig
	imgCfg.Config.Entrypoint = []string{"/app/entry", "--flag"}
	imgCfg.Config.Cmd = []string{"a"}
	imgCfg.Config.Env = []string{"A=1", "B=2"}
	imgCfg.Config.WorkingDir = "/app"
	spec := imageSpec()
	spec.AssignmentEpoch = 5
	spec.Env = map[string]string{"B": "override", "C": "3"}

	cfg, err := buildImageStartConfig(spec, imgCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ID != spec.ID {
		t.Errorf("ID = %v, want spec ID %v", cfg.ID, spec.ID)
	}
	if cfg.Epoch != spec.AssignmentEpoch {
		t.Errorf("Epoch = %d, want spec AssignmentEpoch %d", cfg.Epoch, spec.AssignmentEpoch)
	}
	if cfg.BinPath != "/app/entry" {
		t.Errorf("BinPath = %q, want /app/entry", cfg.BinPath)
	}
	if !slices.Equal(cfg.Args, []string{"--flag", "a"}) {
		t.Errorf("Args = %q, want entrypoint rest plus command", cfg.Args)
	}
	wantEnv := []string{"A=1", "B=override", "C=3", "CONCORD_MEM_LIMIT_MB=128"}
	if !slices.Equal(cfg.Env, wantEnv) {
		t.Errorf("Env = %q, want %q", cfg.Env, wantEnv)
	}
	if cfg.Dir != "/app" {
		t.Errorf("Dir = %q, want /app", cfg.Dir)
	}
	launcher := &proc.FakeLauncher{}
	if _, err := launcher.Start(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(launcher.Cfgs) != 1 {
		t.Fatalf("launcher calls = %d, want 1", len(launcher.Cfgs))
	}
	if launcher.Cfgs[0].BinPath != "/app/entry" {
		t.Errorf("launched BinPath = %q, want /app/entry", launcher.Cfgs[0].BinPath)
	}
}

// TestBuildImageStartConfigSpecCommandWins verifies spec override.
func TestBuildImageStartConfigSpecCommandWins(t *testing.T) {
	var imgCfg blob.ImageConfig
	imgCfg.Config.Entrypoint = []string{"/entry"}
	imgCfg.Config.WorkingDir = "relative"
	spec := imageSpec()
	spec.Command = []string{"/custom", "x"}

	cfg, err := buildImageStartConfig(spec, imgCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BinPath != "/custom" || !slices.Equal(cfg.Args, []string{"x"}) {
		t.Errorf("got %q %q, want spec command whole", cfg.BinPath, cfg.Args)
	}
	if cfg.Dir != "/" {
		t.Errorf("Dir = %q, want / for non-clean workdir", cfg.Dir)
	}
	if !slices.Contains(cfg.Env, "CONCORD_MEM_LIMIT_MB=128") {
		t.Errorf("Env = %q, want memory limit carried", cfg.Env)
	}
}

// TestStartProcessImageFetchFailure verifies image staging failure
// launches nothing and records no entry.
func TestStartProcessImageFetchFailure(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	old := stageFetch
	stageFetch = func(_ context.Context, _, _ string) error {
		return os.ErrNotExist
	}
	t.Cleanup(func() { stageFetch = old })
	launcher := &proc.FakeLauncher{}
	running := map[uuid.UUID]*WorkloadEntry{}
	exitEvents := make(chan ExitEvent, 100)
	spec := imageSpec()

	startProcess(t.Context(), logs.NewTest(t), launcher, &mockJournal{}, uuid.Nil, spec, running, exitEvents, nil, nil, nil)

	if launcher.Calls() != 0 {
		t.Error("launcher started despite image stage failure")
	}
	if _, ok := running[spec.ID]; ok {
		t.Error("entry recorded despite image stage failure")
	}
}

// TestStartProcessIgnoresNonDigestImage verifies non-digest images
// keep the binary path: no files means no launch, same as before.
func TestStartProcessIgnoresNonDigestImage(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubImageFetch(t, imageConfigJSON(t, "", nil, []string{"/entry"}, nil, ""), imageLayerTar(t))
	launcher := &proc.FakeLauncher{}
	running := map[uuid.UUID]*WorkloadEntry{}
	exitEvents := make(chan ExitEvent, 100)
	spec := imageSpec()
	spec.Image = "nginx:latest"

	startProcess(t.Context(), logs.NewTest(t), launcher, &mockJournal{}, uuid.Nil, spec, running, exitEvents, nil, nil, nil)

	if launcher.Calls() != 0 {
		t.Error("launcher started a label-image spec with no files")
	}
	if !strings.Contains(spec.Image, ":") {
		t.Error("test setup lost the label image")
	}
}

// TestStartImageProcessUsesInjectedLauncher verifies the image start
// honors the injected launcher: the success path runs without the real
// sandbox library.
func TestStartImageProcessUsesInjectedLauncher(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "/app")
	stubImageFetch(t, configJSON, imageLayerTar(t))
	old := newSandboxLauncher
	fake := &proc.FakeLauncher{Status: proc.ExitStatus{Code: 0}}
	var gotRoot string
	var gotMem int64
	newSandboxLauncher = func(root string, memMB int64, _ *logs.Logger) proc.Launcher {
		gotRoot, gotMem = root, memMB
		return fake
	}
	t.Cleanup(func() { newSandboxLauncher = old })
	running := map[uuid.UUID]*WorkloadEntry{}
	exitEvents := make(chan ExitEvent, 100)
	spec := imageSpec()

	launched := startImageProcess(t.Context(), logs.NewTest(t), &mockJournal{}, uuid.Nil, spec, t.TempDir(), running, exitEvents, nil, nil, nil)
	if !launched {
		t.Error("startImageProcess reported a failed start for a staged spec")
	}

	if fake.Calls() != 1 {
		t.Fatalf("launcher calls = %d, want 1", fake.Calls())
	}
	if gotRoot == "" || gotMem != 128 {
		t.Errorf("launcher built with root %q mem %d, want staged root and 128", gotRoot, gotMem)
	}
	entry, ok := running[spec.ID]
	if !ok {
		t.Fatal("no running entry after injected start")
	}
	if entry.Spec.ID != spec.ID {
		t.Errorf("entry spec = %s, want %s", entry.Spec.ID, spec.ID)
	}
	if fake.Cfgs[0].BinPath != "/entry" || fake.Cfgs[0].Dir != "/app" {
		t.Errorf("launched %+v, want /entry in /app", fake.Cfgs[0])
	}
}

// buildImageHello compiles a static hello payload that prints its
// IMAGE_ENV value, for the real-image deploy test.
func buildImageHello(t *testing.T, ctx context.Context) []byte {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "hello.go")
	source := "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\nfunc main() {\n\tfmt.Printf(\"hello-from-sandbox env=%s\\n\", os.Getenv(\"IMAGE_ENV\"))\n}\n"
	err := os.WriteFile(src, []byte(source), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "hello")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, src) //nolint:gosec // test compiles a static fixture under t.TempDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build hello payload: %v: %s", err, output)
	}
	content, err := os.ReadFile(out) //nolint:gosec // compiled fixture under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// imageLayerTarBytes packs one file with exact content into a layer.
func imageLayerTarBytes(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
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

// requireIdentityLeaseOrSkip probes one identity launch of the
// staged payload. A named workload requires its identity cgroup
// lease, so hosts that cannot create one (no cgroup delegation)
// skip the live deploy test instead of failing it, just like the
// Probe failures in the caller.
func requireIdentityLeaseOrSkip(t *testing.T, ctx context.Context, spec workload.Spec) {
	t.Helper()
	probeRootfs, _, err := stageImageRootfs(ctx, logs.NewTest(t), spec, t.TempDir())
	if err != nil {
		t.Skipf("probe stage failed, skipping live image deploy: %v", err)
	}
	probe, err := sandbox.New(sandbox.Spec{
		Exec:            "/hello",
		Root:            probeRootfs,
		Network:         true,
		MemoryBytes:     1024 << 20,
		WorkloadID:      spec.ID.String(),
		AssignmentEpoch: spec.AssignmentEpoch,
	})
	if err != nil {
		t.Skipf("identity probe setup failed, skipping live image deploy: %v", err)
	}
	err = probe.Start(ctx)
	if err != nil {
		_ = probe.Destroy() //nolint:errcheck // best-effort teardown after failed start
		t.Skipf("host cannot create identity cgroup lease, skipping live image deploy: %v", err)
	}
	if _, waitErr := probe.Wait(); waitErr != nil {
		t.Logf("identity probe payload wait: %v", waitErr)
	}
	if destroyErr := probe.Destroy(); destroyErr != nil {
		t.Logf("identity probe destroy: %v", destroyErr)
	}
}

// TestStartImageProcessDeploysRealImage runs the full image deploy
// path with the real sandbox launcher: manifest and config fetch,
// layer assembly into a rootfs, sandbox launch, payload output
// through the sampler, and a clean exit event. It skips on hosts
// that cannot provide the isolation.
func TestStartImageProcessDeploysRealImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if runtime.GOOS != "linux" {
		t.Skip("sandbox is linux-only")
	}
	err := sandbox.Probe(ctx, true)
	if err != nil {
		t.Skipf("host cannot provide sandbox isolation, skipping live image deploy: %v", err)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	payload := buildImageHello(t, ctx)
	layer := imageLayerTarBytes(t, "hello", payload)
	configJSON := imageConfigJSON(t, "", []string{"IMAGE_ENV=present"}, []string{"/hello"}, nil, "/")
	stubImageFetch(t, configJSON, layer)

	spec := imageSpec()
	spec.Resources.MemoryMB = 1024

	requireIdentityLeaseOrSkip(t, ctx, spec)

	sampler := node.NewSampler()
	running := map[uuid.UUID]*WorkloadEntry{}
	exitEvents := make(chan ExitEvent, 100)

	startImageProcess(ctx, logs.NewTest(t), &mockJournal{}, uuid.Nil, spec, t.TempDir(), running, exitEvents, nil, nil, sampler)

	entry, ok := running[spec.ID]
	if !ok {
		t.Fatal("no running entry after real image start")
	}
	if entry.PID() != 0 {
		t.Errorf("sandboxed entry PID = %d, want 0", entry.PID())
	}
	select {
	case ev := <-exitEvents:
		if ev.WorkloadID != spec.ID {
			t.Fatalf("exit event for %s, want %s", ev.WorkloadID, spec.ID)
		}
		if ev.ExitStatus.Err != nil || ev.ExitStatus.Code != 0 {
			t.Fatalf("exit status = %+v, want clean 0", ev.ExitStatus)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no exit event from deployed image payload")
	}
	assertPayloadOutput(t, sampler, spec.ID)
}

// assertPayloadOutput verifies the deployed payload's stdout reached
// the sampler log rings.
func assertPayloadOutput(t *testing.T, sampler *node.Sampler, id uuid.UUID) {
	t.Helper()
	for _, line := range sampler.LogLines(id) {
		if strings.Contains(line.Text, "hello-from-sandbox env=present") {
			return
		}
	}
	t.Fatalf("payload output not in sampler lines: %+v", sampler.LogLines(id))
}

// TestStageImageRootfsRefusalsClassify verifies permanent refusals
// classify as errors while fetch misses stay retryable.
func TestStageImageRootfsRefusalsClassify(t *testing.T) {
	layer := imageLayerTar(t)
	for _, tc := range refusalCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			stubImageFetch(t, tc.config, layer)
			_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
			if err == nil {
				t.Fatal("expected refusal, got nil")
			}
			if !isImageRefusal(err) {
				t.Errorf("refusal %v does not classify as a permanent error", err)
			}
		})
	}
}

// TestStageImageRootfsFetchMissRetries verifies a fetch miss is not a
// permanent refusal: it stays Debug-retryable for the next tick.
func TestStageImageRootfsFetchMissRetries(t *testing.T) {
	old := stageFetch
	stageFetch = func(_ context.Context, _, _ string) error {
		return os.ErrNotExist
	}
	t.Cleanup(func() { stageFetch = old })
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected fetch miss, got nil")
	}
	if isImageRefusal(err) {
		t.Errorf("fetch miss %v classifies as permanent, want retryable", err)
	}
}

// TestStageImageRootfsNonJSONManifestHint verifies a non-JSON manifest
// blob names the likely cause: the digest names a file blob.
func TestStageImageRootfsNonJSONManifestHint(t *testing.T) {
	old := stageFetch
	stageFetch = func(_ context.Context, _, dest string) error {
		return os.WriteFile(dest, []byte("#!/bin/sh\necho hi\n"), 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected manifest refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Errorf("non-JSON manifest %v does not classify as permanent", err)
	}
	if !strings.Contains(err.Error(), "file digest?") {
		t.Errorf("error %q missing the file-digest hint", err.Error())
	}
}

// TestStageImageRootfsBundleInvalidRefuses verifies a permanent assembly
// failure (a symlink entry) classifies as a refusal, never a retry.
func TestStageImageRootfsBundleInvalidRefuses(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: "link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	stubImageFetch(t, configJSON, buf.Bytes())
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected assembly refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Errorf("assembly failure %v does not classify as permanent", err)
	}
}

// TestStageImageRootfsLayerMissRetries verifies a layer fetch miss stays
// retryable: IO failures never mark the permanent refusal.
func TestStageImageRootfsLayerMissRetries(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		if digest == testLayerDigest {
			return os.ErrNotExist
		}
		var raw []byte
		switch digest {
		case testManifestDigest:
			raw = imageManifestJSON(t, len(configJSON), 100)
		case testConfigDigest:
			raw = configJSON
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected layer miss, got nil")
	}
	if isImageRefusal(err) {
		t.Errorf("layer miss %v classifies as permanent, want retryable", err)
	}
}

// TestStageImageRootfsFileArtifactRefuses verifies a manifest naming
// file-artifact binary layers refuses with the file-digest hint: the
// digest names a staged file blob, not an image.
func TestStageImageRootfsFileArtifactRefuses(t *testing.T) {
	layer := imageLayerTar(t)
	manifest := blob.ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config: blob.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    testConfigDigest,
			Size:      100,
		},
		Layers: []blob.Descriptor{
			{
				MediaType: "application/vnd.concord.file.v1+binary",
				Digest:    testLayerDigest,
				Size:      int64(len(layer)),
			},
		},
	}
	raw, err := json.Marshal(manifest) //nolint:errchkjson // fixed struct shape, encoding cannot fail
	if err != nil {
		t.Fatal(err)
	}
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	lyingImageFetch(t, raw, configJSON, layer)
	_, _, err = stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected file-artifact refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Fatalf("file-artifact manifest %v does not classify as permanent", err)
	}
	if !strings.Contains(err.Error(), "file digest, not image manifest") {
		t.Fatalf("error %q missing the file-digest hint", err.Error())
	}
}

// TestStageImageRootfsMissingEntrypointRefuses verifies a merged
// entrypoint absent from the assembled rootfs fails closed, naming the
// resolved path.
func TestStageImageRootfsMissingEntrypointRefuses(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/missing"}, nil, "")
	stubImageFetch(t, configJSON, imageLayerTar(t))
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected missing entrypoint refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Fatalf("missing entrypoint %v does not classify as permanent", err)
	}
	if !strings.Contains(err.Error(), "missing") {
		t.Fatalf("error %q missing the missing marker", err.Error())
	}
}

// TestStageImageRootfsDirEntrypointRefuses verifies a merged entrypoint
// resolving to a directory fails closed: only regular files exec.
func TestStageImageRootfsDirEntrypointRefuses(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: "appdir/", Mode: 0o755, Typeflag: tar.TypeDir}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	configJSON := imageConfigJSON(t, "", nil, []string{"/appdir"}, nil, "")
	stubImageFetch(t, configJSON, buf.Bytes())
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err == nil {
		t.Fatal("expected directory entrypoint refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Fatalf("directory entrypoint %v does not classify as permanent", err)
	}
}

// TestCheckImageEntrypointRejectsTraversal verifies dot-dot entries fail
// closed with the escape marker: /../etc/passwd and /app/../../etc/passwd
// refuse before any stat, so the missing-file path never sees them.
func TestCheckImageEntrypointRejectsTraversal(t *testing.T) {
	rootfs := t.TempDir()
	for _, entry := range []string{"/../etc/passwd", "/app/../../etc/passwd"} {
		err := checkImageEntrypointExists(rootfs, []string{entry})
		if err == nil {
			t.Fatalf("entrypoint %q accepted, want rootfs escape refusal", entry)
		}
		if !strings.Contains(err.Error(), "escapes") {
			t.Fatalf("error %q missing the escape marker", err.Error())
		}
	}
}

// TestCheckImageEntrypointRejectsLiveEscape verifies the traversal refusal
// precedes the stat: ../victim names an existing executable outside the
// rootfs and still fails closed instead of Lstat-ing it.
func TestCheckImageEntrypointRejectsLiveEscape(t *testing.T) {
	parent := t.TempDir()
	victim := filepath.Join(parent, "victim")
	err := os.WriteFile(victim, []byte("#!/bin/sh\n"), 0o755) //nolint:gosec // executable escape target outside the rootfs
	if err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(parent, "rootfs")
	err = os.Mkdir(rootfs, 0o750)
	if err != nil {
		t.Fatal(err)
	}
	err = checkImageEntrypointExists(rootfs, []string{"/../victim"})
	if err == nil {
		t.Fatal("escape to a live file accepted, want refusal")
	}
	if !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("error %q missing the escape marker", err.Error())
	}
}

// TestCheckImageEntrypointRefusesNonExecutable verifies a regular but
// non-executable payload file fails closed, while an executable one
// passes the choke point.
func TestCheckImageEntrypointRefusesNonExecutable(t *testing.T) {
	rootfs := t.TempDir()
	err := os.WriteFile(filepath.Join(rootfs, "plain"), []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(rootfs, "run"), []byte("x"), 0o755) //nolint:gosec // executable entrypoint fixture
	if err != nil {
		t.Fatal(err)
	}
	err = checkImageEntrypointExists(rootfs, []string{"/plain"})
	if err == nil {
		t.Fatal("non-executable entrypoint accepted, want refusal")
	}
	if !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("error %q missing the executable marker", err.Error())
	}
	err = checkImageEntrypointExists(rootfs, []string{"/run"})
	if err != nil {
		t.Fatalf("executable entrypoint refused: %v", err)
	}
}

// TestStageImageRootfsMakesWorkDir verifies the resolved workdir exists
// inside the rootfs even when no layer creates it.
func TestStageImageRootfsMakesWorkDir(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "/app")
	stubImageFetch(t, configJSON, imageLayerTar(t))
	rootfs, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(rootfs, "app")) // assembled rootfs under t.TempDir
	if err != nil {
		t.Fatalf("workdir missing from rootfs: %v", err)
	}
	if !fi.IsDir() {
		t.Fatal("workdir in rootfs is not a directory")
	}
}

// TestNormalizeImageArchAliases verifies the alias table folds to Go
// names case-insensitively.
func TestNormalizeImageArchAliases(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"x86_64", "amd64"},
		{"x86-64", "amd64"},
		{"X86_64", "amd64"},
		{"aarch64", "arm64"},
		{"AARCH64", "arm64"},
		{"i386", "386"},
		{"i686", "386"},
		{"armhf", "arm"},
		{"armv7l", "arm"},
		{"armv6l", "arm"},
		{"amd64", "amd64"},
		{"arm64", "arm64"},
	}
	for _, tc := range cases {
		if got := normalizeImageArch(tc.in); got != tc.want {
			t.Errorf("normalizeImageArch(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestStageImageRootfsRefusesExecProbe verifies HealthProbeExec for
// image-digest specs fails closed at stage time: probes run on the
// host, and an image payload has no host command to run.
func TestStageImageRootfsRefusesExecProbe(t *testing.T) {
	spec := imageSpec()
	spec.HealthProbe = workload.HealthProbeExec
	spec.HealthCommand = []string{"/bin/true"}
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), spec, t.TempDir())
	if err == nil {
		t.Fatal("expected exec probe refusal, got nil")
	}
	if !isImageRefusal(err) {
		t.Fatalf("refusal = %v, want permanent image refusal", err)
	}
	if !strings.Contains(err.Error(), "exec probe") {
		t.Fatalf("refusal = %q, want exec probe named", err.Error())
	}
}

// lyingImageFetch stubs one fetch where the manifest declares sizes
// that differ from the staged bytes.
func lyingImageFetch(t *testing.T, manifest, config, layer []byte) {
	t.Helper()
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		switch digest {
		case testManifestDigest:
			raw = manifest
		case testConfigDigest:
			raw = config
		case testLayerDigest:
			raw = layer
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
}

// TestStageImageRootfsRefusesSizeLies verifies declared sizes that
// differ from staged bytes fail closed: a lying layer, a zero-size
// layer over real bytes, and a lying config.
func TestStageImageRootfsRefusesSizeLies(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	cases := []struct {
		name     string
		manifest []byte
	}{
		{name: "layer lie", manifest: imageManifestJSON(t, len(configJSON), len(layer)+1)},
		{name: "zero-size layer", manifest: imageManifestJSON(t, len(configJSON), 0)},
		{name: "config lie", manifest: imageManifestJSON(t, len(configJSON)+1, len(layer))},
		{name: "zero-size config", manifest: imageManifestJSON(t, 0, len(layer))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lyingImageFetch(t, tc.manifest, configJSON, layer)
			_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), t.TempDir())
			if err == nil {
				t.Fatal("expected size lie refusal, got nil")
			}
			if !strings.Contains(err.Error(), "mismatch") {
				t.Fatalf("refusal = %q, want size mismatch named", err.Error())
			}
		})
	}
}

// TestCheckTempCappedSizeRefusesOverCap verifies the pre-read gate:
// temps over the cap refuse before any read.
func TestCheckTempCappedSizeRefusesOverCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkTempCappedSize(path, "sha256:x", 4); err == nil {
		t.Error("expected over-cap refusal, got nil")
	}
	if err := checkTempCappedSize(path, "sha256:x", 5); err != nil {
		t.Errorf("at-cap temp refused: %v", err)
	}
}

// TestProbeTargetRefusesImageExecProbe verifies image specs with exec
// probes report unhealthy on the fast beat without running a host
// command.
func TestProbeTargetRefusesImageExecProbe(t *testing.T) {
	old := checkHealth
	checkHealth = func(context.Context, *logs.Logger, workload.Spec) bool {
		t.Error("checkHealth ran for image exec probe")
		return true
	}
	t.Cleanup(func() { checkHealth = old })
	entry := &WorkloadEntry{Spec: workload.Spec{ID: uuid.New(), Image: testManifestDigest, HealthProbe: workload.HealthProbeExec}}
	done := make(chan struct{})
	result, abandoned, started := probeTarget(t.Context(), logs.NewTest(t), make(chan struct{}, 1), healthTarget{id: entry.Spec.ID, entry: entry}, done)
	if started {
		t.Error("started = true, want no inner probe for image exec refusal")
	}
	select {
	case <-done:
	default:
		t.Error("done not closed after refused probe")
	}
	if result {
		t.Error("result = true, want unhealthy without running the probe")
	}
	if abandoned {
		t.Error("abandoned = true, want a decided unhealthy verdict")
	}
}

// TestStageImageRootfsCachedCorruptedEntryEvictsAndHeals verifies a
// cache hit whose tree lost its entrypoint file fails once, evicts
// the cache entry, and heals on the next stage via a fresh
// assembly (layer fetched again).
func TestStageImageRootfsCachedCorruptedEntryEvictsAndHeals(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	var manifestFetches, configFetches, layerFetches atomic.Int64
	stubCountingImageFetch(t, configJSON, layer, &manifestFetches, &configFetches, &layerFetches)

	parent := t.TempDir()
	firstDir := filepath.Join(parent, "first")
	_, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), firstDir)
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("first stage reported a cache hit, want a fresh assembly")
	}
	cacheDir, cachedRootfs, cacheOK := imageCachePaths(testManifestDigest, firstDir)
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}
	err = os.Remove(filepath.Join(cachedRootfs, "entry"))
	if err != nil {
		t.Fatal(err)
	}

	_, _, _, err = stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), filepath.Join(parent, "second"))
	if err == nil {
		t.Fatal("stage against corrupted cache hit succeeded, want entrypoint refusal")
	}
	if got := layerFetches.Load(); got != 1 {
		t.Fatalf("layer fetches after corrupted hit = %d, want 1 (served from cache)", got)
	}
	if _, statErr := os.Stat(cacheDir); !os.IsNotExist(statErr) {
		t.Fatalf("corrupted cache dir stat err = %v, want evicted", statErr)
	}

	rootfs, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), filepath.Join(parent, "third"))
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("healing stage reported a cache hit, want a fresh assembly")
	}
	if got := layerFetches.Load(); got != 2 {
		t.Fatalf("layer fetches after healing stage = %d, want 2 (fresh assembly refetched)", got)
	}
	if _, err := os.Stat(filepath.Join(rootfs, "entry")); err != nil {
		t.Errorf("healed rootfs missing entry: %v", err)
	}
}

// A spec command override naming a missing path against a healthy
// cached tree is a spec error, not cache corruption: the stage
// fails, the shared cache entry survives, and a sibling spec for
// the same digest still stages from it with no refetch.
func TestStageImageRootfsCachedSpecCommandMissKeepsCache(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	var manifestFetches, configFetches, layerFetches atomic.Int64
	stubCountingImageFetch(t, configJSON, layer, &manifestFetches, &configFetches, &layerFetches)

	parent := t.TempDir()
	firstDir := filepath.Join(parent, "first")
	_, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), firstDir)
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("first stage reported a cache hit, want a fresh assembly")
	}
	cacheDir, _, cacheOK := imageCachePaths(testManifestDigest, firstDir)
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}

	bogus := imageSpec()
	bogus.Command = []string{"/bogus"}
	_, _, _, err = stageImageRootfsCached(t.Context(), logs.NewTest(t), bogus, filepath.Join(parent, "second"))
	if err == nil {
		t.Fatal("stage with bogus spec command succeeded, want entrypoint refusal")
	}
	if _, statErr := os.Stat(cacheDir); statErr != nil {
		t.Fatalf("cache dir stat err = %v, want shared tree kept after spec error", statErr)
	}

	rootfs, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), filepath.Join(parent, "third"))
	if err != nil {
		t.Fatal(err)
	}
	if !cached {
		t.Error("sibling stage after bogus spec did not report a cache hit")
	}
	if got := layerFetches.Load(); got != 1 {
		t.Fatalf("layer fetches = %d, want 1 (cache kept, no reassembly)", got)
	}
	if _, err := os.Stat(filepath.Join(rootfs, "entry")); err != nil {
		t.Errorf("sibling rootfs missing entry: %v", err)
	}
}

// stubConcurrentImageFetch serves canned manifest, config, and
// layer blobs from precomputed bytes, safe for concurrent staging
// racers sharing one cache parent.
func stubConcurrentImageFetch(t *testing.T, configJSON, layer, manifestJSON []byte) {
	t.Helper()
	old := stageFetch
	stageFetch = func(_ context.Context, digest, dest string) error {
		var raw []byte
		switch digest {
		case testManifestDigest:
			raw = manifestJSON
		case testConfigDigest:
			raw = configJSON
		case testLayerDigest:
			raw = layer
		default:
			return os.ErrNotExist
		}
		return os.WriteFile(dest, raw, 0o600)
	}
	t.Cleanup(func() { stageFetch = old })
}

// raceImageStages stages racers specs for one digest under parent,
// odd slots with a bogus spec command, and returns the per-slot
// stage errors in slot order.
func raceImageStages(parent string, racers int) []error {
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			spec := imageSpec()
			if slot%2 == 1 {
				spec.Command = []string{"/bogus"}
			}
			stageDir := filepath.Join(parent, fmt.Sprintf("spec-%d", slot))
			_, _, _, err := stageImageRootfsCached(context.Background(), logs.NewNop(), spec, stageDir)
			errs[slot] = err
		}(i)
	}
	wg.Wait()
	return errs
}

// Concurrent stages for one digest, half with a bogus spec command
// and half healthy: every healthy spec stages, every bogus spec
// refuses, and the shared cache survives the race intact for
// sequential reuse afterwards.
func TestStageImageRootfsCachedConcurrentBogusAndHealthy(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	manifestJSON := imageManifestJSON(t, len(configJSON), len(layer))
	stubConcurrentImageFetch(t, configJSON, layer, manifestJSON)

	parent := t.TempDir()
	errs := raceImageStages(parent, 8)

	for i, err := range errs {
		if i%2 == 1 {
			if err == nil {
				t.Errorf("bogus racer %d staged, want entrypoint refusal", i)
			}
			continue
		}
		if err != nil {
			t.Errorf("healthy racer %d failed: %v, want staged from shared tree", i, err)
		}
	}

	cacheDir, _, cacheOK := imageCachePaths(testManifestDigest, filepath.Join(parent, "after"))
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}
	if _, err := os.Stat(cacheDir); err != nil {
		t.Fatalf("cache dir stat err = %v, want shared tree intact after concurrent bogus specs", err)
	}
	rootfs, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), filepath.Join(parent, "after"))
	if err != nil {
		t.Fatal(err)
	}
	if !cached {
		t.Error("stage after concurrent racers did not report a cache hit")
	}
	if _, err := os.Stat(filepath.Join(rootfs, "entry")); err != nil {
		t.Errorf("post-race rootfs missing entry: %v", err)
	}
}

// The cache-hit finish path holds the per-digest lock across
// finishImageStage. If the peeked hit vanished before the lock was
// taken (racing eviction, operator reclaim), finish takes the
// assemble miss path under the held lock and must publish without
// re-taking it: re-taking would self-deadlock the tick goroutine.
func TestFinishImageStageOnCacheHitVanishedHitReassembles(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	stubImageFetch(t, configJSON, layer)

	parent := t.TempDir()
	firstDir := filepath.Join(parent, "first")
	_, _, err := stageImageRootfs(t.Context(), logs.NewTest(t), imageSpec(), firstDir)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir, _, cacheOK := imageCachePaths(testManifestDigest, firstDir)
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}
	// Simulate the vanishing hit: the published tree is gone by the
	// time the locked finish re-checks.
	err = os.RemoveAll(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	var manifest blob.ImageManifest
	err = json.Unmarshal(imageManifestJSON(t, len(configJSON), len(layer)), &manifest)
	if err != nil {
		t.Fatal(err)
	}
	imgCfg, err := blob.ParseImageConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, _, ferr := finishImageStageOnCacheHit(context.Background(), logs.NewNop(), imageSpec(), manifest, imgCfg, configJSON, filepath.Join(parent, "second"), cacheDir)
		done <- ferr
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("vanished-hit finish failed: %v, want fresh assembly under held lock", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("vanished-hit finish deadlocked re-taking the per-digest lock at publish")
	}
	if _, err := os.Stat(cacheDir); err != nil {
		t.Fatalf("cache dir stat err = %v, want republished tree", err)
	}
}

// TestStageImageRootfsCachedMarkerDirPublishEvictsAndRetries
// verifies a cache dir occupied by a corrupted entry (marker as a
// directory over a non-empty tree, so the publish rename fails and
// the hit recheck fails) is evicted and the rename retried once.
func TestStageImageRootfsCachedMarkerDirPublishEvictsAndRetries(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	var manifestFetches, configFetches, layerFetches atomic.Int64
	stubCountingImageFetch(t, configJSON, layer, &manifestFetches, &configFetches, &layerFetches)

	parent := t.TempDir()
	stageDir := filepath.Join(parent, "stage")
	cacheDir, cachedRootfs, cacheOK := imageCachePaths(testManifestDigest, stageDir)
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}
	err := os.MkdirAll(filepath.Join(cacheDir, imageCacheCompleteName), 0o750)
	if err != nil {
		t.Fatal(err)
	}
	err = os.MkdirAll(cachedRootfs, 0o750)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(cachedRootfs, "junk"), []byte("junk"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	rootfs, _, cached, err := stageImageRootfsCached(t.Context(), logs.NewTest(t), imageSpec(), stageDir)
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("stage reported a cache hit, want evict-and-republish assembly")
	}
	if _, err := os.Stat(filepath.Join(rootfs, "entry")); err != nil {
		t.Errorf("republished rootfs missing entry: %v", err)
	}
	markerInfo, err := os.Stat(filepath.Join(cacheDir, imageCacheCompleteName))
	if err != nil {
		t.Fatal(err)
	}
	if markerInfo.IsDir() {
		t.Error("cache marker still a directory after republish, want regular file")
	}
	if got := layerFetches.Load(); got != 1 {
		t.Fatalf("layer fetches = %d, want 1", got)
	}
}

// makePartialTempDir creates dir holding one partial file, the
// shape a crashed cache assembly leaves behind.
func makePartialTempDir(t *testing.T, dir string) {
	t.Helper()
	err := os.MkdirAll(dir, 0o750)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, "partial"), []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// TestAssembleImageLayersCachedSweepsStaleTemps verifies the
// stale-temp sweep: a "<hex>.tmp-*" dir older than the bound is
// removed at assemble start, a fresh one is untouched.
func TestAssembleImageLayersCachedSweepsStaleTemps(t *testing.T) {
	configJSON := imageConfigJSON(t, "", nil, []string{"/entry"}, nil, "")
	layer := imageLayerTar(t)
	stubImageFetch(t, configJSON, layer)
	var manifest blob.ImageManifest
	err := json.Unmarshal(imageManifestJSON(t, len(configJSON), len(layer)), &manifest)
	if err != nil {
		t.Fatal(err)
	}

	parent := t.TempDir()
	stageDir := filepath.Join(parent, "stage")
	cacheDir, _, cacheOK := imageCachePaths(testManifestDigest, stageDir)
	if !cacheOK {
		t.Fatal("test manifest digest does not resolve to a cache path")
	}
	cacheParent := filepath.Dir(cacheDir)
	err = os.MkdirAll(cacheParent, 0o750)
	if err != nil {
		t.Fatal(err)
	}
	hex := strings.TrimPrefix(testManifestDigest, "sha256:")
	staleDir := filepath.Join(cacheParent, hex+".tmp-stale")
	otherStaleDir := filepath.Join(cacheParent, "0000000000000000000000000000000000000000000000000000000000000000.tmp-stale")
	freshDir := filepath.Join(cacheParent, hex+".tmp-fresh")
	for _, dir := range []string{staleDir, otherStaleDir, freshDir} {
		makePartialTempDir(t, dir)
	}
	staleAge := time.Now().Add(-20 * time.Minute)
	for _, dir := range []string{staleDir, otherStaleDir} {
		err = os.Chtimes(dir, staleAge, staleAge)
		if err != nil {
			t.Fatal(err)
		}
	}

	_, _, err = assembleImageLayersCached(t.Context(), manifest, configJSON, stageDir, testManifestDigest)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{staleDir, otherStaleDir} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("stale temp dir %s stat err = %v, want swept", dir, err)
		}
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Errorf("fresh temp dir was swept: %v", err)
	}
}
