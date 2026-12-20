// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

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
// at validation. It aliases blob.MaxImageBytes, the 32GB budget in
// docs/blob.md, so a malicious manifest cannot pass a total the store
// could never hold.
const imageTotalCapBytes = blob.MaxImageBytes

// imageRootfsName is the assembled rootfs directory under the stage dir.
const imageRootfsName = "rootfs"

// fileArtifactLayerMedia names the SDK file artifact binary layer kept
// as the compat exception in the manifest allowlist. A manifest using it
// names staged file blobs, not image layers, so the stage path refuses
// it with the file-digest hint instead of assembling tar that never comes.
const fileArtifactLayerMedia = "application/vnd.concord.file.v1+binary"

// isFileArtifactManifest reports whether m names file blobs instead of
// image layers: any file-artifact binary layer. The manifest allowlist
// keeps that one custom type for SDK file pushes, so the stage path
// catches it here and refuses with the file-digest hint. No empty-layers
// arm: ValidateImageManifest rejects layerless manifests first, so the
// stage path never sees one.
func isFileArtifactManifest(m blob.ImageManifest) bool {
	for _, l := range m.Layers {
		if l.MediaType == fileArtifactLayerMedia {
			return true
		}
	}
	return false
}

// imageSmallBlobCapBytes caps one fetched manifest or config blob.
// Manifests and configs are small JSON; anything larger is not one,
// so the temp is refused before the read.
const imageSmallBlobCapBytes = 10 << 20

// newSandboxLauncher builds the launcher for one image start. A var so
// tests stub the sandbox boundary; production returns the host-sharing
// SandboxLauncher for the assembled rootfs.
var newSandboxLauncher = func(root string, memMB int64, logger *logs.Logger) proc.Launcher {
	return proc.SandboxLauncher{Root: root, MemoryMB: memMB, Network: true, Logger: logger}
}

// startImageProcess stages an image workload rootfs and starts it
// sandboxed. Any stage or config failure fails the start so the next
// tick retries; nothing launches half-staged. Files on an image spec
// are ignored with a warning: the rootfs comes from the manifest, so
// staged files would never be observed. It reports whether a process
// launched, for failed-start backoff.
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
) bool {
	// The ignored-files warning lives in stageImageWorkload (the
	// single choke point both this wrapper and the tick prefetch
	// path call), so it emits exactly once here.
	rootfs, imgCfg, _, ok := stageImageWorkload(ctx, logger, spec, stageDir)
	if !ok {
		return false
	}
	return launchStagedImage(ctx, logger, j, nodeID, spec, rootfs, imgCfg, running, exitEvents, peerService, views, sampler)
}

// stageImageWorkload stages one image spec into stageDir (or reuses
// the per-digest cache) and reports the rootfs, the image config,
// and whether the rootfs came from cache. Stage failures log exactly
// as the old inline path did: refusals as errors, fetch and assemble
// misses at Debug so the next tick retries. The bool reports ok.
func stageImageWorkload(ctx context.Context, logger *logs.Logger, spec workload.Spec, stageDir string) (string, blob.ImageConfig, bool, bool) {
	if len(spec.Files) > 0 {
		logger.Warn("image workload ignores staged files", logs.String("id", spec.ID.String()), logs.Int("file_count", len(spec.Files)))
	}
	rootfs, imgCfg, cached, err := stageImageRootfsCached(ctx, logger, spec, stageDir)
	if err != nil {
		if isImageRefusal(err) {
			logger.Error("image config refused", logs.String("id", spec.ID.String()), logs.Error(err))
		} else {
			logger.Debug("stage image, retrying next tick", logs.String("id", spec.ID.String()), logs.Error(err))
		}
		return "", blob.ImageConfig{}, false, false
	}
	return rootfs, imgCfg, cached, true
}

// launchStagedImage builds the sandboxed start config from a staged
// rootfs and image config, then launches through the shared tail. It
// reports whether a process launched, for failed-start backoff.
func launchStagedImage(
	ctx context.Context,
	logger *logs.Logger,
	j journal.Journal,
	nodeID uuid.UUID,
	spec workload.Spec,
	rootfs string,
	imgCfg blob.ImageConfig,
	running map[uuid.UUID]*WorkloadEntry,
	exitEvents chan<- ExitEvent,
	peerService *peerdiscovery.MemberService,
	views []journalview.View,
	sampler *node.Sampler,
) bool {
	cfg, err := buildImageStartConfig(spec, imgCfg, sampler)
	if err != nil {
		logger.Error("image start config", logs.Error(err), logs.String("id", spec.ID.String()))
		return false
	}
	if cfg.Dir == "/" && imgCfg.Config.WorkingDir != "" && imgCfg.Config.WorkingDir != "/" {
		logger.Warn("image workdir falls back to /", logs.String("id", spec.ID.String()), logs.String("workdir", imgCfg.Config.WorkingDir))
	}
	launcher := newSandboxLauncher(rootfs, spec.Resources.MemoryMB, logger)
	return launchWithConfig(ctx, logger, launcher, j, nodeID, spec, cfg, running, exitEvents, peerService, views)
}

// imageRefusalError marks permanent image config refusals: a set User,
// a foreign OS or architecture, loader overrides, an empty entrypoint,
// or a manifest or config parse failure. The caller logs these as
// errors with the spec ID instead of Debug-retrying them. Fetch and
// assemble IO misses stay retryable and unwrapped.
type imageRefusalError struct {
	err error
}

// Error reports the refusal cause.
func (e *imageRefusalError) Error() string { return e.err.Error() }

// Unwrap returns the refusal cause.
func (e *imageRefusalError) Unwrap() error { return e.err }

// refuseImage wraps err as a permanent image refusal.
func refuseImage(err error) error {
	return &imageRefusalError{err: err}
}

// isImageRefusal reports whether err is a permanent image refusal.
func isImageRefusal(err error) bool {
	var refusal *imageRefusalError
	return errors.As(err, &refusal)
}

// ensureWantedImageBlobs nudges the syncer with image blob digests after
// a fetch or assemble miss. Ensure registers the digests as wanted and
// fetches now; the start still fails and the next tick retries. A nil
// ensurer or empty digest list is a no-op. Errors stay debug: a miss is
// routine until the background tick converges.
func ensureWantedImageBlobs(ctx context.Context, logger *logs.Logger, id uuid.UUID, digests []string) {
	if blobEnsurer == nil || len(digests) == 0 {
		return
	}
	err := blobEnsurer.Ensure(ctx, digests)
	if err != nil {
		logger.Debug("blob sync requested, retrying next tick", logs.String("id", id.String()), logs.Error(err))
	}
}

// imageMissDigests lists the manifest, config, and layer digests for a
// sync nudge: everything a retry needs after an assemble miss.
func imageMissDigests(spec workload.Spec, manifest blob.ImageManifest) []string {
	digests := make([]string, 0, len(manifest.Layers)+2)
	digests = append(digests, spec.Image, manifest.Config.Digest)
	for _, layer := range manifest.Layers {
		digests = append(digests, layer.Digest)
	}
	return digests
}

// checkImageEntrypointExists stats the merged entrypoint inside the
// assembled rootfs and fails closed when it is missing, escapes the
// rootfs, or is not an executable regular file. The resolved path
// names every failure so a missing payload file is attributable. It is
// the single choke point for entrypoint shape: callers pass the raw
// argv[0] and this func cleans, confines, and stats it.
func checkImageEntrypointExists(rootfs string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("image entrypoint argv is empty") //nolint:perfsprint // plain sentinel, no wrap target
	}
	cleaned, err := cleanImageEntrypoint(argv[0])
	if err != nil {
		return err
	}
	base := filepath.Clean(rootfs)
	target := filepath.Join(base, cleaned)
	if target != base && !strings.HasPrefix(target, base+string(filepath.Separator)) {
		return fmt.Errorf("image entrypoint %q escapes the rootfs", argv[0])
	}
	fi, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("image entrypoint %q missing from rootfs at %s: %w", argv[0], target, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("image entrypoint %q at %s is not a regular file", argv[0], target)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("image entrypoint %q at %s is not executable", argv[0], target)
	}
	return nil
}

// cleanImageEntrypoint cleans argv[0] and rejects rootfs escapes: an
// empty entry, a non-absolute path, a bare dot, or any dot or dot-dot
// element. The dot-dot scan runs on the raw entry because Clean
// lexically drops a leading .. above root (/x/../../etc becomes /etc),
// which would hide the traversal from a post-Clean check; the Join-site
// prefix check stays as the second bar for anything normalization
// still moves.
func cleanImageEntrypoint(entry string) (string, error) {
	if entry == "" {
		return "", fmt.Errorf("image entrypoint is empty") //nolint:perfsprint // plain sentinel, no wrap target
	}
	slashed := filepath.FromSlash(entry)
	if !filepath.IsAbs(slashed) {
		return "", fmt.Errorf("image entrypoint %q is not absolute", entry)
	}
	for el := range strings.SplitSeq(slashed, string(filepath.Separator)) {
		if el == ".." || el == "." {
			return "", fmt.Errorf("image entrypoint %q escapes the rootfs", entry)
		}
	}
	cleaned := filepath.Clean(slashed)
	if cleaned == "." {
		return "", fmt.Errorf("image entrypoint %q escapes the rootfs", entry)
	}
	return cleaned, nil
}

// ensureImageWorkDir creates the resolved workdir inside the assembled
// rootfs so a missing directory never wedges the tick. The root itself
// is a no-op: MkdirAll leaves an existing directory alone.
func ensureImageWorkDir(rootfs, workdir string) error {
	wd := proc.ResolveImageWorkDir(workdir)
	err := os.MkdirAll(filepath.Join(rootfs, wd), 0o750)
	if err != nil {
		return fmt.Errorf("image workdir %s: %w", wd, err)
	}
	return nil
}

// stageImageRootfs fetches the manifest, config, and layers for an
// image workload and assembles the rootfs under stageDir. It fails
// closed on a bad manifest, a file-artifact manifest, a refused config,
// an empty merged entrypoint, a missing entrypoint file, or a failed
// assembly. Permanent assembly failures (proc.ErrBundleInvalid) are
// marked as refusals; a fetch or assemble miss nudges the blob syncer
// with the digests known so far.
func stageImageRootfs(ctx context.Context, logger *logs.Logger, spec workload.Spec, stageDir string) (string, blob.ImageConfig, error) {
	rootfs, imgCfg, _, err := stageImageRootfsCached(ctx, logger, spec, stageDir)
	return rootfs, imgCfg, err
}

// stageImageRootfsCached is stageImageRootfs plus a report of whether
// the returned rootfs came from the per-digest cache instead of a
// fresh assembly under stageDir. Manifest and config still fetch and
// validate on every call; only the layer fetch and extract are
// skipped on a cache hit. See assembleImageLayersCached for why
// sharing one assembled tree across specs is safe.
func stageImageRootfsCached(ctx context.Context, logger *logs.Logger, spec workload.Spec, stageDir string) (string, blob.ImageConfig, bool, error) {
	err := refuseImageExecProbe(spec)
	if err != nil {
		return "", blob.ImageConfig{}, false, refuseImage(err)
	}
	err = os.MkdirAll(stageDir, 0o700)
	if err != nil {
		return "", blob.ImageConfig{}, false, fmt.Errorf("image stage dir: %w", err)
	}
	// A failed stage must not leave a half-built tree: the next tick
	// retries from a clean stage dir, and stale content would pile up
	// one set per failed attempt.
	failed := true
	defer func() {
		if failed {
			_ = os.RemoveAll(stageDir) //nolint:errcheck // best-effort stage cleanup on failed stage
		}
	}()
	manifest, imgCfg, configRaw, err := fetchImageManifestAndConfig(ctx, logger, spec, stageDir)
	if err != nil {
		return "", blob.ImageConfig{}, false, err
	}
	// Cache-hit path: hold the per-digest lock across
	// finishImageStage and any eviction, so a concurrent publisher
	// or evictor for the same digest cannot pull the shared tree
	// out from under the post-assembly checks. On a hit finish does
	// no network fetch (assemble reuses the published tree), so the
	// lock never spans a fetch here. The peek that selects this
	// path is advisory: finish re-checks the hit under the lock via
	// assembleImageLayersCached, and if the hit vanished in between
	// (racing eviction, operator reclaim) finish assembles and
	// publishes under the already-held lock instead (see
	// finishImageStageOnCacheHit).
	cacheDir, cachedRootfs, cacheOK := imageCachePaths(spec.Image, stageDir)
	if cacheOK && imageCacheHit(cacheDir, cachedRootfs) {
		rootfs, cached, err := finishImageStageOnCacheHit(ctx, logger, spec, manifest, imgCfg, configRaw, stageDir, cacheDir)
		if err != nil {
			return "", blob.ImageConfig{}, false, err
		}
		failed = false
		return rootfs, imgCfg, cached, nil
	}
	rootfs, cached, err := finishImageStage(ctx, logger, spec, manifest, imgCfg, configRaw, stageDir, false)
	if err != nil {
		evictImageCacheIfCorrupt(logger, spec, stageDir, cacheDir, cacheOK, cached, err)
		return "", blob.ImageConfig{}, false, err
	}
	failed = false
	return rootfs, imgCfg, cached, nil
}

// fetchImageManifestAndConfig fetches and validates the manifest
// and config blobs for one stage. A file-artifact manifest refuses;
// fetch misses nudge the blob syncer with the digests known so far
// (manifest only, then manifest plus config).
func fetchImageManifestAndConfig(ctx context.Context, logger *logs.Logger, spec workload.Spec, stageDir string) (blob.ImageManifest, blob.ImageConfig, []byte, error) {
	manifest, err := fetchImageManifest(ctx, spec, stageDir)
	if err != nil {
		if !isImageRefusal(err) {
			ensureWantedImageBlobs(ctx, logger, spec.ID, []string{spec.Image})
		}
		return blob.ImageManifest{}, blob.ImageConfig{}, nil, err
	}
	if isFileArtifactManifest(manifest) {
		return blob.ImageManifest{}, blob.ImageConfig{}, nil, refuseImage(fmt.Errorf("image manifest %s: file digest, not image manifest", spec.Image))
	}
	imgCfg, configRaw, err := fetchImageConfig(ctx, manifest, stageDir)
	if err != nil {
		if !isImageRefusal(err) {
			ensureWantedImageBlobs(ctx, logger, spec.ID, []string{spec.Image, manifest.Config.Digest})
		}
		return blob.ImageManifest{}, blob.ImageConfig{}, nil, err
	}
	return manifest, imgCfg, configRaw, nil
}

// finishImageStageOnCacheHit runs finishImageStage on a cache hit
// under the per-digest lock, evicting the shared tree afterwards
// (still under the lock) only when the failure classifies as
// structural corruption. On a hit finish does no network fetch
// (assemble reuses the published tree), so the lock never spans a
// fetch here.
func finishImageStageOnCacheHit(ctx context.Context, logger *logs.Logger, spec workload.Spec, manifest blob.ImageManifest, imgCfg blob.ImageConfig, configRaw []byte, stageDir, cacheDir string) (string, bool, error) {
	lock := imageCacheLock(cacheDir)
	lock.Lock()
	defer lock.Unlock()
	// lockHeld=true: the publish section inside assemble must not
	// re-take this lock. That matters when the peeked hit vanished
	// (a racing eviction, an operator reclaiming the stages dir)
	// and finish takes the assemble miss path under the held lock:
	// the fetch then runs under the lock (rare, correctness over
	// parallelism) but publish cannot self-deadlock.
	rootfs, cached, err := finishImageStage(ctx, logger, spec, manifest, imgCfg, configRaw, stageDir, true)
	if err != nil {
		if cached && isImageCacheCorruption(err) {
			evictCorruptedImageCache(logger, spec, stageDir)
		}
		return "", cached, err
	}
	return rootfs, cached, nil
}

// evictImageCacheIfCorrupt evicts the shared cache tree under its
// per-digest lock when a miss-path finish failure classifies as
// structural corruption (see isImageCacheCorruption). Anything else
// (a spec command naming a missing path, a workdir failure) leaves
// the tree for sibling specs staging from it.
func evictImageCacheIfCorrupt(logger *logs.Logger, spec workload.Spec, stageDir, cacheDir string, cacheOK, cached bool, err error) {
	if !cached || !cacheOK || !isImageCacheCorruption(err) {
		return
	}
	lock := imageCacheLock(cacheDir)
	lock.Lock()
	defer lock.Unlock()
	evictCorruptedImageCache(logger, spec, stageDir)
}

// errImageCacheCorrupt marks structural corruption of a published
// per-digest cache tree: the rootfs directory is gone, or the entry
// the image config itself names (spec.Command empty, so the argv
// came from the image default) is missing from the tree. Only this
// classification evicts the shared cache entry.
var errImageCacheCorrupt = errors.New("image cache tree corrupted")

// isImageCacheCorruption reports whether err from finishImageStage
// classifies as structural cache corruption (see
// errImageCacheCorrupt) rather than a spec error (a spec.Command
// override naming a missing path) or an ambiguous failure (workdir
// creation, which can be a transient permission problem and never
// evicts).
func isImageCacheCorruption(err error) bool {
	return errors.Is(err, errImageCacheCorrupt)
}

// imageCacheLocks holds one mutex per cache dir (per digest, under
// its stage parent). The map grows one entry per digest ever
// staged, like the retained cache trees themselves. Lock ordering:
// this is the only cache lock; it is never held across a network
// fetch (layer fetches happen outside it in the assemble miss path;
// the hit path that holds it across finishImageStage fetches no
// layers), and a holder never takes another digest's lock.
var imageCacheLocks = struct {
	sync.Mutex
	locks map[string]*sync.Mutex
}{locks: make(map[string]*sync.Mutex)}

// imageCacheLock returns the per-cache-dir mutex, creating it on
// first use.
func imageCacheLock(cacheDir string) *sync.Mutex {
	imageCacheLocks.Lock()
	defer imageCacheLocks.Unlock()
	lock, ok := imageCacheLocks.locks[cacheDir]
	if !ok {
		lock = &sync.Mutex{}
		imageCacheLocks.locks[cacheDir] = lock
	}
	return lock
}

// evictCorruptedImageCache removes the published cache entry for
// spec's digest. Callers invoke it only for structural corruption
// (isImageCacheCorruption) and hold the per-digest lock: evicting
// makes the next retry reassemble fresh instead of refusing the
// same broken tree forever. Best-effort: a failed eviction only
// delays the heal to a later tick.
func evictCorruptedImageCache(logger *logs.Logger, spec workload.Spec, stageDir string) {
	cacheDir, _, cacheOK := imageCachePaths(spec.Image, stageDir)
	if !cacheOK {
		return
	}
	removeErr := os.RemoveAll(cacheDir)
	if removeErr != nil {
		logger.Debug("evict corrupted image cache", logs.String("id", spec.ID.String()), logs.Error(removeErr))
	}
}

// finishImageStage checks runtime policy, resolves the entrypoint,
// assembles layers (or reuses the digest cache), and verifies the
// staged entrypoint exists. Layer misses nudge the blob syncer;
// refusals are marked permanent. The bool reports a cache hit and
// is preserved on post-assembly failures so the caller can evict a
// corrupted cache tree (see stageImageRootfsCached). Only
// structural corruption is marked with errImageCacheCorrupt: a
// missing rootfs dir on a hit, or a missing entrypoint when the
// argv came from the image config default (spec.Command empty). A
// spec command override naming a missing path is a spec error, and
// a workdir creation failure is ambiguous (it can be a transient
// permission problem rather than tree damage), so neither carries
// the marker and neither evicts the shared tree. lockHeld reports
// the caller already holds this digest's cache lock (hit path), so
// assemble's publish section must not take it again.
func finishImageStage(ctx context.Context, logger *logs.Logger, spec workload.Spec, manifest blob.ImageManifest, imgCfg blob.ImageConfig, configRaw []byte, stageDir string, lockHeld bool) (string, bool, error) {
	err := checkImageRuntimePolicy(imgCfg)
	if err != nil {
		return "", false, refuseImage(err)
	}
	argv, err := proc.ResolveImageCommand(spec.Command, imgCfg.Config.Entrypoint, imgCfg.Config.Cmd)
	if err != nil {
		return "", false, refuseImage(fmt.Errorf("image entrypoint: %w", err))
	}
	rootfs, cached, err := assembleImageLayersCachedHeld(ctx, manifest, configRaw, stageDir, spec.Image, lockHeld)
	if err != nil {
		if errors.Is(err, proc.ErrBundleInvalid) {
			return "", false, refuseImage(err)
		}
		ensureWantedImageBlobs(ctx, logger, spec.ID, imageMissDigests(spec, manifest))
		return "", false, err
	}
	if cached {
		// Before ensureImageWorkDir, which would recreate the dir
		// and hide the missing tree.
		err = checkCachedRootfsDir(rootfs)
		if err != nil {
			return "", cached, err
		}
	}
	err = ensureImageWorkDir(rootfs, imgCfg.Config.WorkingDir)
	if err != nil {
		// Workdir failures never evict: MkdirAll failing is as
		// likely a transient permission problem as tree damage.
		return "", cached, refuseImage(err)
	}
	err = checkImageEntrypointExists(rootfs, argv)
	if err != nil {
		if cached && len(spec.Command) == 0 && errors.Is(err, os.ErrNotExist) {
			// The image config's own entrypoint is missing from
			// a published shared tree: structural corruption.
			// A spec command override missing the same way is
			// the spec author's error and leaves the tree.
			return "", cached, refuseImage(fmt.Errorf("%w: %w", errImageCacheCorrupt, err))
		}
		return "", cached, refuseImage(err)
	}
	return rootfs, cached, nil
}

// checkCachedRootfsDir reports structural corruption when a cache
// hit's rootfs dir is missing or not a directory. The refusal
// carries errImageCacheCorrupt so the caller evicts the entry.
func checkCachedRootfsDir(rootfs string) error {
	info, statErr := os.Stat(rootfs)
	if statErr != nil {
		return refuseImage(fmt.Errorf("%w: rootfs %s: %w", errImageCacheCorrupt, rootfs, statErr))
	}
	if !info.IsDir() {
		return refuseImage(fmt.Errorf("%w: rootfs %s is not a directory", errImageCacheCorrupt, rootfs))
	}
	return nil
}

// refuseImageExecProbe fails closed on exec probes for image workloads.
// Probes run on the host against workload ports and commands, and an
// image payload has no host command to run. See docs/files.md.
func refuseImageExecProbe(spec workload.Spec) error {
	if !proc.IsImageDigest(spec.Image) {
		return nil
	}
	if spec.HealthProbe == workload.HealthProbeExec {
		return fmt.Errorf("image workload refuses exec probe: probes run on the host, the image has no host command") //nolint:perfsprint // plain sentinel, no wrap target
	}
	return nil
}

// fetchImageManifest pulls the manifest blob to a temp file and
// validates it. A fetch miss stays retryable; a parse failure is a
// permanent refusal. Non-JSON content names the likely cause: the
// digest names a file blob, not an image manifest.
func fetchImageManifest(ctx context.Context, spec workload.Spec, stageDir string) (blob.ImageManifest, error) {
	raw, err := readTempBlob(ctx, spec.Image, stageDir)
	if err != nil {
		return blob.ImageManifest{}, err
	}
	manifest, err := blob.ValidateImageManifest(raw, imageTotalCapBytes)
	if err != nil {
		if !json.Valid(raw) {
			return blob.ImageManifest{}, refuseImage(fmt.Errorf("image manifest %s: not an image manifest (file digest?): %w", spec.Image, err))
		}
		return blob.ImageManifest{}, refuseImage(fmt.Errorf("image manifest: %w", err))
	}
	return manifest, nil
}

// fetchImageConfig pulls the config blob named by the manifest and
// parses it. A fetch miss stays retryable; a parse failure is a
// permanent refusal.
func fetchImageConfig(ctx context.Context, manifest blob.ImageManifest, stageDir string) (blob.ImageConfig, []byte, error) {
	raw, err := readTempBlob(ctx, manifest.Config.Digest, stageDir)
	if err != nil {
		return blob.ImageConfig{}, nil, err
	}
	err = checkActualImageSize(manifest.Config.Digest, manifest.Config.Size, int64(len(raw)))
	if err != nil {
		return blob.ImageConfig{}, nil, refuseImage(err)
	}
	imgCfg, err := blob.ParseImageConfig(raw)
	if err != nil {
		return blob.ImageConfig{}, nil, refuseImage(fmt.Errorf("image config: %w", err))
	}
	return imgCfg, raw, nil
}

// createFetchTemp creates a temp file for one fetch and reports its
// name plus a cleanup func removing it. A failed close removes the temp
// before returning.
func createFetchTemp(dir, pattern string) (string, func(), error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", nil, fmt.Errorf("create fetch temp: %w", err)
	}
	name := tmp.Name()
	err = tmp.Close()
	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on failed close
		return "", nil, fmt.Errorf("close fetch temp: %w", err)
	}
	cleanup := func() {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup
	}
	return name, cleanup, nil
}

// readTempBlob fetches one digest into a temp file under dir, refuses
// it over the small-blob cap, reads it back, and removes the temp.
// Small blobs only: manifests and configs. The digest names every
// error so a refused blob is attributable.
func readTempBlob(ctx context.Context, digest, dir string) ([]byte, error) {
	name, cleanup, err := createFetchTemp(dir, "image-*.part")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	err = stageFetchCapped(ctx, digest, name, imageSmallBlobCapBytes)
	if err != nil {
		return nil, err
	}
	err = checkTempCappedSize(name, digest, imageSmallBlobCapBytes)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(name) //nolint:gosec // name is a temp file created above, not user input
	if err != nil {
		return nil, fmt.Errorf("image read %s: %w", digest, err)
	}
	return raw, nil
}

// stageFetchCapped fetches one digest to dest, aborting past capBytes.
// It runs stageFetch in a goroutine with a cancellable context and
// polls the temp size, cancelling when the cap is exceeded. The
// caller still stat-gates before reading. The SDK client is untouched:
// cancellation flows through the fetch context it already accepts.
func stageFetchCapped(ctx context.Context, digest, dest string, capBytes int64) error {
	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := launchStageFetch(fetchCtx, digest, dest)
	err := waitStageFetch(ctx, cancel, digest, dest, capBytes, done)
	if err != nil {
		return err
	}
	return nil
}

// launchStageFetch starts one stageFetch in a goroutine and reports
// its result on a buffered channel.
func launchStageFetch(ctx context.Context, digest, dest string) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := stageFetch(ctx, digest, dest)
		done <- err
	}()
	return done
}

// waitStageFetch polls dest until the fetch completes, cancelling past
// the cap or on parent cancellation. Deliberately no total or
// no-progress watchdog here: stageFetch (the SDK PullTo) streams to a
// temp file beside dest and dest appears only at the final rename, so
// dest size stays flat/missing for an entire legitimate pull and
// cannot prove no progress; a total timeout could abort a large pull
// that would have converged. The synchronous-staging block this
// leaves on the RunLoop is acknowledged at startProcess, with an async
// staging worker as the tracked follow-up.
func waitStageFetch(ctx context.Context, cancel context.CancelFunc, digest, dest string, capBytes int64, done <-chan error) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case ferr := <-done:
			if ferr != nil {
				return fmt.Errorf("image fetch %s: %w", digest, ferr)
			}
			return nil
		case <-ticker.C:
			size, over := tempOverCap(dest, capBytes)
			if over {
				cancel()
				<-done
				return fmt.Errorf("image blob %s size %d over cap %d", digest, size, capBytes)
			}
		case <-ctx.Done():
			return cancelStageFetch(ctx, cancel, digest, done)
		}
	}
}

// cancelStageFetch cancels an in-flight fetch after parent cancellation
// and reports the fetch error when present, else the context error.
func cancelStageFetch(ctx context.Context, cancel context.CancelFunc, digest string, done <-chan error) error {
	cancel()
	ferr := <-done
	if ferr != nil {
		return fmt.Errorf("image fetch %s: %w", digest, ferr)
	}
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("image fetch %s: %w", digest, err)
	}
	return fmt.Errorf("image fetch %s cancelled", digest)
}

// tempOverCap reports whether dest already exceeds capBytes with its
// current size. A missing temp is not over, so polling continues.
func tempOverCap(dest string, capBytes int64) (int64, bool) {
	size, ok := tempFileSize(dest)
	if !ok {
		return 0, false
	}
	return size, size > capBytes
}

// tempFileSize stats dest and reports its size. It reports false when
// the temp does not exist yet or cannot be stated, so the poll loop
// keeps waiting for the fetch to materialize it.
func tempFileSize(dest string) (int64, bool) {
	info, err := os.Stat(dest)
	if err != nil {
		return 0, false
	}
	return info.Size(), true
}

// checkTempCappedSize stats a staged temp and refuses it over the cap
// before any read, so the bytes are never loaded.
func checkTempCappedSize(path, digest string, capBytes int64) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("image temp stat %s: %w", digest, err)
	}
	if info.Size() > capBytes {
		return fmt.Errorf("image blob %s size %d over cap %d", digest, info.Size(), capBytes)
	}
	return nil
}

// checkImageRuntimePolicy fails closed on a config the sandbox cannot run:
// a set User, a foreign OS or architecture, or loader overrides.
func checkImageRuntimePolicy(imgCfg blob.ImageConfig) error {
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
// so x86_64 matches amd64 and aarch64 matches arm64. The config
// variant is parsed and carried on ImageConfig but never enforced:
// pure Go reports no host variant, so there is nothing sound to
// compare against.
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
// registry aliases to Go names. The table covers the common
// spellings: x86_64 and the hyphen form x86-64, aarch64, the 386
// family i386 and i686, and the 32-bit arm spellings armhf, armv7l,
// and armv6l.
func normalizeImageArch(arch string) string {
	switch strings.ToLower(arch) {
	case "x86_64", "x86-64":
		return "amd64"
	case "aarch64":
		return "arm64"
	case "i386", "i686":
		return "386"
	case "armhf", "armv7l", "armv6l":
		return "arm"
	default:
		return strings.ToLower(arch)
	}
}

// checkImageEnv refuses image env entries that break spec env rules,
// exactly like submit refuses bad spec env. It reuses MergeImageEnv so
// stage and start validate one rule set.
func checkImageEnv(env []string) error {
	_, err := proc.MergeImageEnv(env, nil)
	if err != nil {
		return fmt.Errorf("image env: %w", err)
	}
	return nil
}

// stageImageLayers pulls each manifest layer into stageDir and reports
// the digest to temp path map. After each temp lands it stats the
// bytes, fails closed on declared mismatch, and adds to a running
// total from the config size, failing closed past the image cap. All
// checks run before assembly trusts any declaration. Temps are removed
// by the caller after assembly, and on every failure path here.
func stageImageLayers(ctx context.Context, manifest blob.ImageManifest, configRaw []byte, stageDir string) (map[string]string, error) {
	paths := make(map[string]string, len(manifest.Layers))
	total := int64(len(configRaw))
	for _, layer := range manifest.Layers {
		name, err := stageOneLayer(ctx, layer.Digest, stageDir)
		if err != nil {
			removeImageTemps(paths)
			return nil, err
		}
		size, err := stagedLayerSize(name, layer.Digest)
		if err != nil {
			_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on refused layer
			removeImageTemps(paths)
			return nil, err
		}
		err = checkStagedLayerCap(layer.Digest, size)
		if err != nil {
			_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on refused layer
			removeImageTemps(paths)
			return nil, err
		}
		err = checkActualImageSize(layer.Digest, layer.Size, size)
		if err != nil {
			_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on refused layer
			removeImageTemps(paths)
			return nil, err
		}
		err = checkImageRunningTotal(layer.Digest, total, size)
		if err != nil {
			_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup on refused layer
			removeImageTemps(paths)
			return nil, err
		}
		total += size
		paths[layer.Digest] = name
	}
	return paths, nil
}

// stagedLayerSize stats one staged layer temp and reports its size.
func stagedLayerSize(path, digest string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("image layer stat %s: %w", digest, err)
	}
	return info.Size(), nil
}

// checkStagedLayerCap refuses one staged layer over the image cap
// before any other layer is trusted.
func checkStagedLayerCap(digest string, size int64) error {
	if size > imageTotalCapBytes {
		return fmt.Errorf("image layer %s size %d over cap %d", digest, size, imageTotalCapBytes)
	}
	return nil
}

// checkImageRunningTotal fails closed when the running staged total
// plus the next layer exceeds the image cap. The digest names the
// layer that would push the total over.
func checkImageRunningTotal(digest string, total, size int64) error {
	if total > imageTotalCapBytes-size {
		return fmt.Errorf("image layers total too large for %s %d over cap %d", digest, total+size, imageTotalCapBytes)
	}
	return nil
}

// stageOneLayer fetches one layer digest into a temp file and reports
// its path. A failed fetch removes the temp. The fetch runs through
// stageFetchCapped at the image total cap: the poll aborts a runaway
// layer before the post-fetch stat gates. That relies on PullTo
// streaming bytes to dest as it goes; a client that buffers elsewhere
// and renames at the end would only trip the stat gates after the
// fetch lands.
func stageOneLayer(ctx context.Context, digest, stageDir string) (string, error) {
	name, cleanup, err := createFetchTemp(stageDir, "layer-*.part")
	if err != nil {
		return "", err
	}
	err = stageFetchCapped(ctx, digest, name, imageTotalCapBytes)
	if err != nil {
		cleanup()
		return "", err
	}
	return name, nil
}

// removeImageTemps deletes staged layer temps best-effort.
func removeImageTemps(paths map[string]string) {
	for _, name := range paths {
		_ = os.Remove(name) //nolint:errcheck // best-effort temp cleanup
	}
}

// checkActualImageSize verifies one staged layer size matches its manifest
// declaration, failing closed on a manifest lie.
func checkActualImageSize(digest string, declared, actual int64) error {
	if declared != actual {
		return fmt.Errorf("image layer size mismatch for %s: manifest %d, staged %d", digest, declared, actual)
	}
	return nil
}

// verifyImageActualSizes checks every layer descriptor's declared size
// against its staged bytes and recomputes the total from actuals
// against the image cap. The config was checked at fetch; layers are
// checked here, before assembly trusts any declaration. Stage already
// fails fast per layer; this rechecks before extraction so a swapped
// temp still fails closed.
func verifyImageActualSizes(manifest blob.ImageManifest, configRaw []byte, paths map[string]string) error {
	total := int64(len(configRaw))
	for _, layer := range manifest.Layers {
		name, ok := paths[layer.Digest]
		if !ok {
			return fmt.Errorf("image layer not staged: %s", layer.Digest)
		}
		size, err := stagedLayerSize(name, layer.Digest)
		if err != nil {
			return err
		}
		err = checkActualImageSize(layer.Digest, layer.Size, size)
		if err != nil {
			return err
		}
		err = checkImageRunningTotal(layer.Digest, total, size)
		if err != nil {
			return err
		}
		total += size
	}
	return nil
}

// assembleImageLayers stages every manifest layer, verifies staged
// sizes against the manifest, and extracts them into the rootfs under
// stageDir. Layer temps are removed after the assembly either way.
func assembleImageLayers(ctx context.Context, manifest blob.ImageManifest, configRaw []byte, stageDir string) (string, error) {
	paths, err := stageImageLayers(ctx, manifest, configRaw, stageDir)
	if err != nil {
		return "", err
	}
	defer removeImageTemps(paths)
	err = verifyImageActualSizes(manifest, configRaw, paths)
	if err != nil {
		return "", err
	}
	layers := toBundleLayers(manifest)
	open := func(digest string) (io.ReadCloser, error) {
		return openImageLayer(paths, digest)
	}
	rootfs := filepath.Join(stageDir, imageRootfsName)
	out, err := proc.AssembleRootfs(ctx, open, layers, rootfs)
	if err != nil {
		return "", fmt.Errorf("assemble image rootfs: %w", err)
	}
	return out, nil
}

// imageCacheDirName holds assembled rootfs trees keyed by manifest
// digest under the stages parent dir. imageCacheCompleteName marks a
// fully published cache entry: the marker lands in the temp dir
// before the rename that publishes the entry, so a hit never serves
// a half-assembled tree.
//
// Entries are retained per digest for the node lifetime, and the
// operator reclaims space by cleaning the stages dir. Hit
// detection is presence-only (marker plus rootfs dir), so
// corruption inside a published tree surfaces only at the
// post-assembly checks, where structural corruption alone (see
// isImageCacheCorruption) evicts the entry for a fresh reassembly;
// spec errors against a healthy tree leave it shared.
const (
	imageCacheDirName      = "image-cache"
	imageCacheCompleteName = ".complete"
)

// imageCachePaths returns the cache dir and cached rootfs path for
// one manifest digest, or ok false when the digest does not validate
// (callers then stage per-spec exactly as before). The cache parent
// is the stage dir's parent, which in production is the shared
// stages dir and in tests the per-test temp root.
func imageCachePaths(specImage, stageDir string) (string, string, bool) {
	hex, err := blob.VerifyDigest(specImage)
	if err != nil {
		return "", "", false
	}
	cacheDir := filepath.Join(filepath.Dir(stageDir), imageCacheDirName, hex)
	return cacheDir, filepath.Join(cacheDir, imageRootfsName), true
}

// imageCacheHit reports whether the cache entry at cacheDir is
// complete: marker file present and the rootfs dir in place. Both
// arrive together through the publish rename, so any other state
// (crash mid-assembly, losing publish race) reads as a miss.
func imageCacheHit(cacheDir, rootfs string) bool {
	fi, err := os.Stat(filepath.Join(cacheDir, imageCacheCompleteName))
	if err != nil || fi.IsDir() {
		return false
	}
	fi, err = os.Stat(rootfs)
	return err == nil && fi.IsDir()
}

// imageCacheTempMaxAge bounds how long a "<hex>.tmp-*" assembly
// temp may sit in the cache parent before a later assemble sweeps
// it. A crash mid-assembly leaks the temp (the deferred cleanup
// never runs); ten minutes is far past any legitimate publish,
// while concurrent publishers younger than the bound stay
// untouched. A var so tests can shrink it without Chtimes tricks
// where needed; production keeps the 10m bound.
var imageCacheTempMaxAge = 10 * time.Minute

// sweepStaleImageCacheTemps removes stale "<hex>.tmp-*" assembly
// temps (any digest's temp names) from cacheParent, best-effort.
// Fresh temps are untouched, so a concurrent publisher still
// assembling is never swept. Every failure (unreadable parent,
// vanished entry, failed removal) is ignored: the sweep is
// hygiene, never a reason to fail a stage.
func sweepStaleImageCacheTemps(cacheParent string) {
	entries, err := os.ReadDir(cacheParent)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-imageCacheTempMaxAge)
	for _, entry := range entries {
		if !strings.Contains(entry.Name(), ".tmp-") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(cacheParent, entry.Name())) //nolint:errcheck // best-effort stale temp sweep
	}
}

// assembleImageLayersCached assembles manifest layers into the
// per-digest cache on first use and reuses the published tree after
// that. Sharing one tree across specs is safe because the sandbox
// never writes it: the init child overmounts the root with a tmpfs
// when staging is needed and remounts every bind read-only after
// the pivot (see internal/sandbox compose), so payload writes land
// nowhere on the host tree. Host-side, the reconciler only stats the
// tree and ensures the workdir exists, both idempotent. The bool
// reports a cache hit.
//
// Cache trouble never fails a start: an unusable cache parent falls
// back to the per-spec assembly under stageDir. Concurrent misses
// for one digest assemble into distinct temp dirs (fetch outside any
// lock) and publish by rename under the per-digest lock (see
// publishImageCacheTemp); the loser discards its temp and reuses
// the winner tree.
// Entries are retained for the node lifetime (one per digest), so a
// resubmitted digest hits even after its specs are removed.
func assembleImageLayersCached(ctx context.Context, manifest blob.ImageManifest, configRaw []byte, stageDir, specImage string) (string, bool, error) {
	return assembleImageLayersCachedHeld(ctx, manifest, configRaw, stageDir, specImage, false)
}

// assembleImageLayersCachedHeld is assembleImageLayersCached with
// the caller's lock state made explicit: lockHeld reports the
// caller already holds this digest's lock (the cache-hit finish
// path), so the publish section must not take it again.
func assembleImageLayersCachedHeld(ctx context.Context, manifest blob.ImageManifest, configRaw []byte, stageDir, specImage string, lockHeld bool) (string, bool, error) {
	cacheDir, cachedRootfs, cacheOK := imageCachePaths(specImage, stageDir)
	if !cacheOK {
		rootfs, err := assembleImageLayers(ctx, manifest, configRaw, stageDir)
		return rootfs, false, err
	}
	cacheParent := filepath.Dir(cacheDir)
	if imageCacheHit(cacheDir, cachedRootfs) {
		sweepStaleImageCacheTemps(cacheParent)
		return cachedRootfs, true, nil
	}
	err := os.MkdirAll(cacheParent, 0o700)
	if err != nil {
		rootfs, aerr := assembleImageLayers(ctx, manifest, configRaw, stageDir)
		return rootfs, false, aerr
	}
	sweepStaleImageCacheTemps(cacheParent)
	tmpDir, err := os.MkdirTemp(cacheParent, filepath.Base(cacheDir)+".tmp-*")
	if err != nil {
		rootfs, aerr := assembleImageLayers(ctx, manifest, configRaw, stageDir)
		return rootfs, false, aerr
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort cleanup of a losing or failed cache temp
		}
	}()
	_, err = assembleImageLayers(ctx, manifest, configRaw, tmpDir)
	if err != nil {
		return "", false, err
	}
	marker := filepath.Join(tmpDir, imageCacheCompleteName)
	err = os.WriteFile(marker, []byte("ok\n"), 0o600)
	if err != nil {
		return "", false, fmt.Errorf("image cache marker: %w", err)
	}
	publishedNow, hit, publishErr := publishImageCacheTemp(tmpDir, cacheDir, cachedRootfs, lockHeld)
	if publishErr != nil {
		return "", false, publishErr
	}
	if publishedNow {
		published = true
		return cachedRootfs, false, nil
	}
	if hit {
		return cachedRootfs, true, nil
	}
	// Unreachable: publishImageCacheTemp reports an error whenever
	// it neither publishes nor finds a usable winner tree.
	return "", false, fmt.Errorf("image cache publish for %s lost without a usable tree", cacheDir)
}

// publishImageCacheTemp publishes one assembled temp tree as the
// cache entry under the per-digest lock (unless lockHeld: the
// caller already holds it and must not re-take it). Racing publishers,
// hit-path finishers, and evictors for this digest serialize here,
// so the hit recheck, the rename, and the evict-and-retry never
// interleave with an eviction of the tree being published or
// reused. The layer fetch that built tmpDir ran outside the lock;
// only this local section holds it. It reports whether this call
// published, whether a usable winner tree already stands (the
// caller then reuses it as a hit), or the publish failure.
func publishImageCacheTemp(tmpDir, cacheDir, cachedRootfs string, lockHeld bool) (bool, bool, error) {
	if !lockHeld {
		lock := imageCacheLock(cacheDir)
		lock.Lock()
		defer lock.Unlock()
	}
	err := os.Rename(tmpDir, cacheDir)
	if err == nil {
		return true, false, nil
	}
	if imageCacheHit(cacheDir, cachedRootfs) {
		return false, true, nil
	}
	// Something occupies cacheDir but it is not a usable hit (a
	// marker corrupted into a directory, a partial tree from a
	// crashed publish): evict it and retry the rename once. A
	// second failure is the publish error.
	removeErr := os.RemoveAll(cacheDir)
	if removeErr != nil {
		return false, false, fmt.Errorf("image cache publish: %w", err)
	}
	err = os.Rename(tmpDir, cacheDir)
	if err != nil {
		return false, false, fmt.Errorf("image cache publish: %w", err)
	}
	return true, false, nil
}

// toBundleLayers converts manifest descriptors to bundle layers.
func toBundleLayers(manifest blob.ImageManifest) []proc.BundleLayer {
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

// openImageLayer opens one staged layer file for the assembler.
func openImageLayer(paths map[string]string, digest string) (io.ReadCloser, error) {
	name, ok := paths[digest]
	if !ok {
		return nil, fmt.Errorf("image layer not staged: %s", digest)
	}
	f, err := os.Open(name) //nolint:gosec // name comes from the staged layer map, not user input
	if err != nil {
		return nil, fmt.Errorf("image layer open %s: %w", digest, err)
	}
	return f, nil
}

// buildImageStartConfig renders the sandboxed start config: the merged
// entrypoint as BinPath plus args, the merged env plus the memory
// limit, and the image working directory. BinPath holds the sandboxed
// argv[0], not a host path. Host-process output flows into the sampler
// log rings when wired.
func buildImageStartConfig(spec workload.Spec, imgCfg blob.ImageConfig, sampler *node.Sampler) (proc.StartConfig, error) {
	argv, err := proc.ResolveImageCommand(spec.Command, imgCfg.Config.Entrypoint, imgCfg.Config.Cmd)
	if err != nil {
		return proc.StartConfig{}, fmt.Errorf("image entrypoint: %w", err)
	}
	env, err := proc.MergeImageEnv(imgCfg.Config.Env, spec.Env)
	if err != nil {
		return proc.StartConfig{}, fmt.Errorf("image env: %w", err)
	}
	env = appendMemLimit(env, spec.Resources.MemoryMB)
	cfg := proc.StartConfig{
		ID:      spec.ID,
		Epoch:   spec.AssignmentEpoch,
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
