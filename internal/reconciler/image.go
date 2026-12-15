// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/workload"
)

// imageTotalCapBytes caps the summed manifest config plus layer sizes
// at validation. It matches the 32GB blob budget, so a malicious
// manifest cannot pass a total the store could never hold.
const imageTotalCapBytes = 32 << 30

// imageRootfsName is the assembled rootfs directory under the stage dir.
const imageRootfsName = "rootfs"

// startImageProcess stages an image workload rootfs and starts it
// sandboxed. Any stage or config failure fails the start so the next
// tick retries; nothing launches half-staged.
func startImageProcess(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	nodeID uuid.UUID,
	spec workload.Spec,
	stageDir string,
	running map[uuid.UUID]*WorkloadEntry,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
) {
	rootfs, imgCfg, err := stageImageRootfs(ctx, spec, stageDir)
	if err != nil {
		logger.Debug("stage image, retrying next tick", logs.String("id", spec.ID.String()), logs.Error(err))
		return
	}
	cfg, err := buildImageStartConfig(spec, imgCfg, sampler)
	if err != nil {
		logger.Error("image entrypoint", logs.Error(err), logs.String("id", spec.ID.String()))
		return
	}
	launcher := proc.SandboxLauncher{Root: rootfs, MemoryMB: spec.Resources.MemoryMB}
	launchWithConfig(ctx, logger, launcher, j, nodeID, spec, cfg, running, exitEvents, peerService, views)
}

// stageImageRootfs fetches the manifest, config, and layers for an
// image workload and assembles the rootfs under stageDir. It fails
// closed on a bad manifest, a refused config, an empty merged
// entrypoint, or a failed assembly.
func stageImageRootfs(ctx context.Context, spec workload.Spec, stageDir string) (string, blob.ImageConfig, error) {
	err := os.MkdirAll(stageDir, 0o700)
	if err != nil {
		return "", blob.ImageConfig{}, fmt.Errorf("image stage dir: %w", err)
	}
	manifest, err := fetchImageManifest(ctx, spec, stageDir)
	if err != nil {
		return "", blob.ImageConfig{}, err
	}
	imgCfg, err := fetchImageConfig(ctx, manifest, stageDir)
	if err != nil {
		return "", blob.ImageConfig{}, err
	}
	err = checkImageConfig(imgCfg)
	if err != nil {
		return "", blob.ImageConfig{}, err
	}
	_, err = proc.ResolveImageCommand(spec.Command, imgCfg.Config.Entrypoint, imgCfg.Config.Cmd)
	if err != nil {
		return "", blob.ImageConfig{}, fmt.Errorf("image entrypoint: %w", err)
	}
	rootfs, err := assembleImageLayers(ctx, manifest, stageDir)
	if err != nil {
		return "", blob.ImageConfig{}, err
	}
	return rootfs, imgCfg, nil
}

// fetchImageManifest pulls the manifest blob to a temp file and
// validates it. The temp file is removed before returning.
func fetchImageManifest(ctx context.Context, spec workload.Spec, stageDir string) (blob.ImageManifest, error) {
	raw, err := readTempBlob(ctx, spec.Image, stageDir)
	if err != nil {
		return blob.ImageManifest{}, err
	}
	manifest, err := blob.ValidateImageManifest(raw, imageTotalCapBytes)
	if err != nil {
		return blob.ImageManifest{}, fmt.Errorf("image manifest: %w", err)
	}
	return manifest, nil
}

// fetchImageConfig pulls the config blob named by the manifest and
// parses it. The temp file is removed before returning.
func fetchImageConfig(ctx context.Context, manifest blob.ImageManifest, stageDir string) (blob.ImageConfig, error) {
	raw, err := readTempBlob(ctx, manifest.Config.Digest, stageDir)
	if err != nil {
		return blob.ImageConfig{}, err
	}
	imgCfg, err := blob.ParseImageConfig(raw)
	if err != nil {
		return blob.ImageConfig{}, fmt.Errorf("image config: %w", err)
	}
	return imgCfg, nil
}

// readTempBlob fetches one digest into a temp file under dir, reads it
// back, and removes the temp. Small blobs only: manifests and configs.
func readTempBlob(ctx context.Context, digest, dir string) ([]byte, error) {
	tmp, err := os.CreateTemp(dir, "image-*.part")
	if err != nil {
		return nil, fmt.Errorf("image temp: %w", err)
	}
	name := tmp.Name()
	err = tmp.Close()
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed close
		return nil, fmt.Errorf("image temp close: %w", err)
	}
	err = stageFetch(ctx, digest, name)
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed fetch
		return nil, fmt.Errorf("image fetch %s: %w", digest, err)
	}
	raw, err := os.ReadFile(name) //nolint:gosec // name is a temp file created above, not user input
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed read
		return nil, fmt.Errorf("image read %s: %w", digest, err)
	}
	_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup after read
	return raw, nil
}

// checkImageConfig fails closed on a config the sandbox cannot run:
// a set User, a foreign OS or architecture, or loader overrides.
func checkImageConfig(imgCfg blob.ImageConfig) error {
	if imgCfg.Config.User != "" {
		return fmt.Errorf("image sets User %q, refused", imgCfg.Config.User)
	}
	err := checkImagePlatform(imgCfg)
	if err != nil {
		return err
	}
	err = checkImageEnv(imgCfg.Config.Env)
	if err != nil {
		return err
	}
	return nil
}

// checkImagePlatform requires the image OS and architecture to match
// the host. Architecture folds the common aliases case-insensitively,
// so x86_64 matches amd64 and aarch64 matches arm64.
func checkImagePlatform(imgCfg blob.ImageConfig) error {
	if !strings.EqualFold(imgCfg.OS, runtime.GOOS) {
		return fmt.Errorf("image os %q does not match host %q", imgCfg.OS, runtime.GOOS)
	}
	if normalizeImageArch(imgCfg.Architecture) != normalizeImageArch(runtime.GOARCH) {
		return fmt.Errorf("image architecture %q does not match host %q", imgCfg.Architecture, runtime.GOARCH)
	}
	return nil
}

// normalizeImageArch lowercases an architecture name and folds the
// registry aliases to Go names.
func normalizeImageArch(arch string) string {
	switch strings.ToLower(arch) {
	case "x86_64":
		return "amd64"
	case "aarch64":
		return "arm64"
	default:
		return strings.ToLower(arch)
	}
}

// checkImageEnv refuses image env entries with loader override keys,
// exactly like submit refuses spec LD_ entries.
func checkImageEnv(env []string) error {
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if key == "" {
			return errors.New("image env entry has empty key") //nolint:wrapcheck // plain sentinel, no wrap target
		}
		if strings.HasPrefix(key, "LD_") {
			return fmt.Errorf("image env key overrides the loader, rejected: %q", key)
		}
	}
	return nil
}

// stageImageLayers pulls each manifest layer into stageDir and reports
// the digest to temp path map. Temps are removed by the caller after
// assembly.
func stageImageLayers(ctx context.Context, manifest blob.ImageManifest, stageDir string) (map[string]string, error) {
	paths := make(map[string]string, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		name, err := stageOneLayer(ctx, layer.Digest, stageDir)
		if err != nil {
			removeImageTemps(paths)
			return nil, err
		}
		paths[layer.Digest] = name
	}
	return paths, nil
}

// stageOneLayer fetches one layer digest into a temp file and reports
// its path. A failed fetch removes the temp.
func stageOneLayer(ctx context.Context, digest, stageDir string) (string, error) {
	tmp, err := os.CreateTemp(stageDir, "layer-*.part")
	if err != nil {
		return "", fmt.Errorf("image layer temp: %w", err)
	}
	name := tmp.Name()
	err = tmp.Close()
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed close
		return "", fmt.Errorf("image layer temp close: %w", err)
	}
	err = stageFetch(ctx, digest, name)
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed fetch
		return "", fmt.Errorf("image layer fetch %s: %w", digest, err)
	}
	return name, nil
}

// removeImageTemps deletes staged layer temps best-effort.
func removeImageTemps(paths map[string]string) {
	for _, name := range paths {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup
	}
}

// assembleImageLayers stages every manifest layer and extracts them
// into the rootfs under stageDir. Layer temps are removed after the
// assembly either way.
func assembleImageLayers(ctx context.Context, manifest blob.ImageManifest, stageDir string) (string, error) {
	paths, err := stageImageLayers(ctx, manifest, stageDir)
	if err != nil {
		return "", err
	}
	defer removeImageTemps(paths)
	layers := imageBundleLayers(manifest)
	open := func(digest string) (io.ReadCloser, int64, error) {
		return openImageLayer(paths, digest)
	}
	rootfs := filepath.Join(stageDir, imageRootfsName)
	out, err := proc.AssembleRootfs(ctx, open, layers, rootfs)
	if err != nil {
		return "", fmt.Errorf("assemble image rootfs: %w", err)
	}
	return out, nil
}

// imageBundleLayers converts manifest descriptors to bundle layers.
func imageBundleLayers(manifest blob.ImageManifest) []proc.BundleLayer {
	layers := make([]proc.BundleLayer, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		layers = append(layers, proc.BundleLayer{
			Digest:    layer.Digest,
			MediaType: layer.MediaType,
			Size:      layer.Size,
		})
	}
	return layers
}

// openImageLayer opens one staged layer file for the assembler. The
// size is advisory only; the assembler caps bytes itself.
func openImageLayer(paths map[string]string, digest string) (io.ReadCloser, int64, error) {
	name, ok := paths[digest]
	if !ok {
		return nil, 0, fmt.Errorf("image layer not staged: %s", digest)
	}
	f, err := os.Open(name) //nolint:gosec // name comes from the staged layer map, not user input
	if err != nil {
		return nil, 0, fmt.Errorf("image layer open %s: %w", digest, err)
	}
	return f, 0, nil
}

// buildImageStartConfig renders the sandboxed start config: the merged
// entrypoint as BinPath plus args, the merged env plus the memory
// limit, and the image working directory. Host-process output flows
// into the sampler log rings when wired.
func buildImageStartConfig(spec workload.Spec, imgCfg blob.ImageConfig, sampler *node.Sampler) (proc.StartConfig, error) {
	argv, err := proc.ResolveImageCommand(spec.Command, imgCfg.Config.Entrypoint, imgCfg.Config.Cmd)
	if err != nil {
		return proc.StartConfig{}, fmt.Errorf("image entrypoint: %w", err)
	}
	env, err := proc.MergeImageEnv(imgCfg.Config.Env, spec.Env)
	if err != nil {
		return proc.StartConfig{}, fmt.Errorf("image env: %w", err)
	}
	if spec.Resources.MemoryMB > 0 {
		env = append(env, "CONCORD_MEM_LIMIT_MB="+strconv.FormatInt(spec.Resources.MemoryMB, 10))
	}
	cfg := proc.StartConfig{
		ID:      spec.ID,
		BinPath: argv[0],
		Args:    argv[1:],
		Env:     env,
		Dir:     proc.ResolveImageWorkDir(imgCfg.Config.WorkingDir),
	}
	if sampler != nil {
		cfg.Stdout = sampler.LogWriter(spec.ID, node.LogStdout)
		cfg.Stderr = sampler.LogWriter(spec.ID, node.LogStderr)
	}
	return cfg, nil
}
