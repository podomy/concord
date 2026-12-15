// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/proc"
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
	content := []byte("#!/bin/sh\necho hi\n")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: "entry", Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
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

	rootfs, imgCfg, err := stageImageRootfs(t.Context(), spec, stageDir)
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
			if _, _, err := stageImageRootfs(t.Context(), imageSpec(), t.TempDir()); err == nil {
				t.Error("expected refusal, got nil")
			}
		})
	}
}

// TestStageImageRootfsSpecCommandRescues verifies a spec command fills
// an empty image entrypoint instead of failing closed.
func TestStageImageRootfsSpecCommandRescues(t *testing.T) {
	config := imageConfigJSON(t, "", nil, nil, nil, "")
	stubImageFetch(t, config, imageLayerTar(t))
	spec := imageSpec()
	spec.Command = []string{"/custom"}
	if _, _, err := stageImageRootfs(t.Context(), spec, t.TempDir()); err != nil {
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
	spec.Env = map[string]string{"B": "override", "C": "3"}

	cfg, err := buildImageStartConfig(spec, imgCfg, nil)
	if err != nil {
		t.Fatal(err)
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
