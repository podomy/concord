// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/podomy/concord/internal/blob"
)

// BundleLayer describes one OCI layer to assemble into a rootfs.
// Digest is the content address of the layer blob. MediaType names the
// OCI or docker layer media type. Size is the advisory upper bound from
// the manifest and is never trusted for allocation.
type BundleLayer struct {
	Digest    string
	MediaType string
	Size      int64
}

// ErrBundleInvalid marks permanent assembly failures: malformed layer
// metadata and tar content no retry will fix. Callers map it to a
// refusal instead of a retry. IO failures stay unwrapped and retryable.
var ErrBundleInvalid = errors.New("bundle invalid")

// maxRootfsBytes caps total extracted file bytes across all layers.
// It aliases blob.MaxImageBytes, the 32GB budget in docs/blob.md, so a
// malicious layer cannot fill the disk beyond the blob budget.
const maxRootfsBytes int64 = blob.MaxImageBytes

// maxBundleEntries caps total tar entries (files, dirs, whiteouts)
// across all layers of one bundle. Zero-size entries cost no bytes
// against maxRootfsBytes, so without an entry cap a crafted layer
// of millions of empty files exhausts inodes and stalls assembly
// inside the byte budget.
const maxBundleEntries = 100_000

// bundleGzipMagic0 and bundleGzipMagic1 are the two gzip magic bytes.
// Decoding is chosen by peeking for these bytes, never by MediaType.
const (
	bundleGzipMagic0 = 0x1f
	bundleGzipMagic1 = 0x8b
)

// bundleOpaqueName marks an opaque directory in OCI whiteout format.
// A file with this basename in a dir clears that dir before later
// entries in the same layer apply.
const bundleOpaqueName = ".wh..wh..opq"

// bundleWhiteoutPrefix marks whiteout files. A file named .wh.<name>
// removes <name> from the same directory.
const bundleWhiteoutPrefix = ".wh."

// AssembleRootfs fetches each layer in order, extracts it into dest.new,
// and atomically publishes dest.new as dest. It returns dest on success.
// Layers apply in order so later layers overwrite earlier files. Whiteouts
// remove prior entries. Symlinks, hardlinks, devices, and setuid bits are
// refused fail closed. Total extracted bytes are capped at maxRootfsBytes.
func AssembleRootfs(ctx context.Context, open func(digest string) (io.ReadCloser, error), layers []BundleLayer, dest string) (string, error) {
	return assembleRootfsWithCap(ctx, open, layers, dest, maxRootfsBytes)
}

// assembleRootfsWithCap is the inner assembly flow with an explicit byte
// cap. Production passes maxRootfsBytes. The cap parameter exists so the
// cap path can be exercised with crafted streams without moving 32GB.
func assembleRootfsWithCap(ctx context.Context, open func(digest string) (io.ReadCloser, error), layers []BundleLayer, dest string, capBytes int64) (string, error) {
	err := validateBundleLayers(layers)
	if err != nil {
		return "", err
	}
	staging, old, err := prepareBundleStaging(dest)
	if err != nil {
		return "", err
	}
	// A failed extract or publish must not leave staging or retired
	// trees behind: the caller retries a whole stage, and stale dirs
	// would pile up one pair per failed attempt.
	staged := false
	defer func() {
		if staged {
			return
		}
		_ = os.RemoveAll(staging) //nolint:errcheck // best-effort cleanup of the failed stage
		_ = os.RemoveAll(old)     //nolint:errcheck // best-effort cleanup of the retired tree
	}()
	err = extractBundleLayers(ctx, open, layers, staging, capBytes)
	if err != nil {
		return "", err
	}
	err = publishBundleStaging(staging, dest, old)
	if err != nil {
		return "", err
	}
	staged = true
	return dest, nil
}

// validateBundleLayers requires at least one layer and validates every
// digest and media type up front, so no fetch runs on a bad list.
func validateBundleLayers(layers []BundleLayer) error {
	if len(layers) == 0 {
		return fmt.Errorf("bundle requires at least one layer: %w", ErrBundleInvalid)
	}
	for _, l := range layers {
		err := validateBundleDigest(l.Digest)
		if err != nil {
			return err
		}
		err = checkBundleMediaType(l.MediaType, l.Digest)
		if err != nil {
			return err
		}
	}
	return nil
}

// validateBundleDigest checks sha256 form before any open, so malformed
// digests never reach the blob store. It delegates to blob.VerifyDigest
// and wraps failures with the bundle prefix.
func validateBundleDigest(digest string) error {
	_, err := blob.VerifyDigest(digest)
	if err != nil {
		return fmt.Errorf("bundle bad digest %q: %w: %w", digest, err, ErrBundleInvalid)
	}
	return nil
}

// checkBundleMediaType rejects unknown media types up front and fails
// closed on zstd, which is allowed by family but not implemented. Both
// errors name the digest so the failing layer is identified.
func checkBundleMediaType(mediaType, digest string) error {
	if !isBundleMediaAllowed(mediaType) {
		return fmt.Errorf("bundle unknown media type %q for layer %s: %w", mediaType, digest, ErrBundleInvalid)
	}
	if isBundleZstdMedia(mediaType) {
		return fmt.Errorf("bundle zstd layer not supported for layer %s with media type %q: %w", digest, mediaType, ErrBundleInvalid)
	}
	return nil
}

// isBundleMediaAllowed allows the OCI and docker tar, tar+gzip, and
// tar+zstd families. Decoding never trusts this value; it only gates
// which layers are accepted.
func isBundleMediaAllowed(mt string) bool {
	if isBundleOciMedia(mt) {
		return true
	}
	return isBundleDockerMedia(mt)
}

// isBundleOciMedia reports whether mt is in the OCI layer family: tar,
// tar+gzip, or tar+zstd with the plus separator. Decoding is chosen by
// magic bytes, never by this gate.
func isBundleOciMedia(mt string) bool {
	return mt == "application/vnd.oci.image.layer.v1.tar" ||
		mt == "application/vnd.oci.image.layer.v1.tar+gzip" ||
		mt == "application/vnd.oci.image.layer.v1.tar+zstd"
}

// isBundleDockerMedia reports whether mt is in the docker layer family:
// tar, tar+gzip, tar.gzip, tar+zstd, or tar.zstd. Both separators are
// accepted because the manifest allowlist uses dot and the wire uses
// plus; anything else is rejected.
func isBundleDockerMedia(mt string) bool {
	return mt == "application/vnd.docker.image.rootfs.diff.tar" ||
		mt == "application/vnd.docker.image.rootfs.diff.tar+gzip" ||
		mt == "application/vnd.docker.image.rootfs.diff.tar.gzip" ||
		mt == "application/vnd.docker.image.rootfs.diff.tar+zstd" ||
		mt == "application/vnd.docker.image.rootfs.diff.tar.zstd"
}

// isBundleZstdMedia reports whether mt names zstd compression.
func isBundleZstdMedia(mt string) bool {
	return strings.Contains(mt, "zstd")
}

// prepareBundleStaging clears dest.new and creates it fresh.
func prepareBundleStaging(dest string) (string, string, error) {
	staging := dest + ".new"
	old := dest + ".old"
	err := os.RemoveAll(staging)
	if err != nil {
		return "", "", fmt.Errorf("bundle clear staging: %w", err)
	}
	err = os.MkdirAll(staging, 0o700)
	if err != nil {
		return "", "", fmt.Errorf("bundle make staging: %w", err)
	}
	return staging, old, nil
}

// publishBundleStaging retires dest to dest.old and renames dest.new to
// dest. On publish failure it rolls dest.old back so callers retry a
// whole stage and dest never stays missing.
func publishBundleStaging(staging, dest, old string) error {
	err := os.RemoveAll(old)
	if err != nil {
		return fmt.Errorf("bundle clear retired: %w", err)
	}
	_, err = os.Lstat(dest)
	if err == nil {
		err = os.Rename(dest, old)
		if err != nil {
			return fmt.Errorf("bundle retire live: %w", err)
		}
	}
	err = os.Rename(staging, dest)
	if err != nil {
		_ = os.Rename(old, dest) //nolint:errcheck // best-effort restore on failed publish
		return fmt.Errorf("bundle publish: %w", err)
	}
	_ = os.RemoveAll(old) //nolint:errcheck // best-effort cleanup of the retired tree
	return nil
}

// extractBundleLayers extracts each layer in order into staging, sharing
// one running byte total across layers.
func extractBundleLayers(ctx context.Context, open func(digest string) (io.ReadCloser, error), layers []BundleLayer, staging string, capBytes int64) error {
	entries := 0
	var total int64
	for _, l := range layers {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("bundle layers context: %w", err)
		}
		err = extractOneBundleLayer(ctx, open, l, staging, &total, capBytes, &entries)
		if err != nil {
			return err
		}
	}
	return nil
}

// extractOneBundleLayer opens one layer stream and pumps its tar entries
// into staging. The manifest Size field is advisory only and never used
// for allocation.
func extractOneBundleLayer(ctx context.Context, open func(digest string) (io.ReadCloser, error), layer BundleLayer, staging string, total *int64, capBytes int64, entries *int) error {
	rc, err := open(layer.Digest)
	if err != nil {
		return fmt.Errorf("bundle open layer %s: %w", layer.Digest, err)
	}
	ungzipped, gz, err := wrapBundleStream(rc)
	if err != nil {
		_ = rc.Close() //nolint:errcheck // close after failed stream setup
		return err
	}
	if gz != nil {
		defer func() {
			_ = gz.Close() //nolint:errcheck // close gzip after extract
		}()
	}
	defer func() {
		_ = rc.Close() //nolint:errcheck // close layer stream after extract
	}()
	tr := tar.NewReader(ungzipped)
	err = pumpBundleEntries(ctx, tr, staging, total, capBytes, entries)
	if err != nil {
		return err
	}
	return nil
}

// wrapBundleStream peeks the first two bytes and returns a gzip reader
// when they match the gzip magic, else the buffered plain stream. The
// gzip reader does not close the underlying stream, so the caller closes
// the gzip reader when non-nil plus the original ReadCloser in both
// plain and gzip paths.
func wrapBundleStream(rc io.ReadCloser) (io.Reader, *gzip.Reader, error) {
	br := bufio.NewReader(rc)
	head, err := br.Peek(2)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle peek layer stream: %w", err)
	}
	if head[0] == bundleGzipMagic0 && head[1] == bundleGzipMagic1 {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("bundle open gzip: %w", err)
		}
		return gz, gz, nil
	}
	return br, nil, nil
}

// pumpBundleEntries iterates tar headers, honoring ctx cancellation
// between entries. Streaming keeps memory flat at one entry.
func pumpBundleEntries(ctx context.Context, tr *tar.Reader, staging string, total *int64, capBytes int64, entries *int) error {
	for {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("bundle entries context: %w", err)
		}
		hdr, err := tr.Next()
		if err == nil {
			*entries++
			if *entries > maxBundleEntries {
				return fmt.Errorf("bundle exceeds %d entries: %w", maxBundleEntries, ErrBundleInvalid)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("bundle next entry: %w", err)
		}
		err = handleBundleHeader(ctx, tr, hdr, staging, total, capBytes)
		if err != nil {
			return err
		}
	}
}

// handleBundleHeader screens one tar header and dispatches to handleBundleRoot,
// whiteout, opaque, directory, or file handling.
func handleBundleHeader(ctx context.Context, tr *tar.Reader, hdr *tar.Header, staging string, total *int64, capBytes int64) error {
	err := checkBundleType(hdr)
	if err != nil {
		return err
	}
	err = checkBundleMode(hdr)
	if err != nil {
		return err
	}
	target, clean, err := resolveBundleTarget(hdr.Name, staging)
	if err != nil {
		return err
	}
	if clean == "." {
		return handleBundleRoot(hdr)
	}
	base := path.Base(clean)
	dirSlash := path.Dir(clean)
	if base == bundleOpaqueName {
		return applyBundleOpaque(staging, dirSlash)
	}
	whiteName, ok := strings.CutPrefix(base, bundleWhiteoutPrefix)
	if ok {
		return applyBundleWhiteout(staging, dirSlash, whiteName, hdr.Name)
	}
	if hdr.Typeflag == tar.TypeDir {
		return ensureBundleDir(target, staging, hdr)
	}
	if hdr.FileInfo().IsDir() {
		return ensureBundleDir(target, staging, hdr)
	}
	return writeBundleFile(ctx, tr, target, staging, hdr, total, capBytes)
}

// handleBundleRoot handles a tar entry for the root itself. A directory
// entry for the root is a no-op. A file entry for the root is refused.
func handleBundleRoot(hdr *tar.Header) error {
	if hdr.Typeflag == tar.TypeDir {
		return nil
	}
	if hdr.FileInfo().IsDir() {
		return nil
	}
	return fmt.Errorf("bundle root entry is not a directory: %q: %w", hdr.Name, ErrBundleInvalid)
}

// checkBundleType refuses symlinks, hardlinks, devices, fifos, and any
// other non-regular non-directory type fail closed. A zero typeflag is
// the historic regular file alias and is accepted as regular.
func checkBundleType(hdr *tar.Header) error {
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeDir, 0:
		return nil
	case tar.TypeSymlink:
		return fmt.Errorf("bundle symlink refused: %q: %w", hdr.Name, ErrBundleInvalid)
	case tar.TypeLink:
		return fmt.Errorf("bundle hardlink refused: %q: %w", hdr.Name, ErrBundleInvalid)
	case tar.TypeChar, tar.TypeBlock:
		return fmt.Errorf("bundle device refused: %q: %w", hdr.Name, ErrBundleInvalid)
	case tar.TypeFifo:
		return fmt.Errorf("bundle fifo refused: %q: %w", hdr.Name, ErrBundleInvalid)
	default:
		return fmt.Errorf("bundle unsupported entry type for %q: %w", hdr.Name, ErrBundleInvalid)
	}
}

// checkBundleMode refuses setuid, setgid, and special mode bits.
func checkBundleMode(hdr *tar.Header) error {
	mode := hdr.FileInfo().Mode()
	if mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("bundle setuid/setgid refused: %q: %w", hdr.Name, ErrBundleInvalid)
	}
	if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeSocket|os.ModeNamedPipe|os.ModeSymlink) != 0 {
		return fmt.Errorf("bundle special mode refused: %q: %w", hdr.Name, ErrBundleInvalid)
	}
	return nil
}

// resolveBundleTarget validates a tar name and maps it under staging.
// Names must be relative, clean, free of .. elements, and must not
// escape staging after joining.
func resolveBundleTarget(name, staging string) (target, clean string, err error) {
	if name == "" {
		return "", "", fmt.Errorf("bundle empty entry name: %w", ErrBundleInvalid)
	}
	if path.IsAbs(name) {
		return "", "", fmt.Errorf("bundle absolute path refused: %q: %w", name, ErrBundleInvalid)
	}
	clean = path.Clean(name)
	if path.IsAbs(clean) {
		return "", "", fmt.Errorf("bundle absolute path refused: %q: %w", name, ErrBundleInvalid)
	}
	if clean == "." {
		return staging, ".", nil
	}
	if slices.Contains(strings.Split(clean, "/"), "..") {
		return "", "", fmt.Errorf("bundle parent escape refused: %q: %w", name, ErrBundleInvalid)
	}
	target = filepath.Join(staging, filepath.FromSlash(clean))
	if target != staging && !strings.HasPrefix(target, staging+string(filepath.Separator)) {
		return "", "", fmt.Errorf("bundle escape refused: %q: %w", name, ErrBundleInvalid)
	}
	return target, clean, nil
}

// applyBundleWhiteout removes the whiteout victim from the tree. The
// whiteout file itself is never created.
func applyBundleWhiteout(staging, dirSlash, whiteName, display string) error {
	if whiteName == "" || whiteName == "." || whiteName == ".." {
		return fmt.Errorf("bundle bad whiteout name: %q: %w", display, ErrBundleInvalid)
	}
	if strings.Contains(whiteName, "/") {
		return fmt.Errorf("bundle bad whiteout name: %q: %w", display, ErrBundleInvalid)
	}
	victimSlash := whiteName
	if dirSlash != "." {
		victimSlash = path.Join(dirSlash, whiteName)
	}
	victim := filepath.Join(staging, filepath.FromSlash(victimSlash))
	if victim != staging && !strings.HasPrefix(victim, staging+string(filepath.Separator)) {
		return fmt.Errorf("bundle whiteout escape refused: %q: %w", display, ErrBundleInvalid)
	}
	err := rejectBundleSymlinkPrefix(filepath.Dir(victim), staging)
	if err != nil {
		return err
	}
	err = os.RemoveAll(victim)
	if err != nil {
		return fmt.Errorf("bundle remove whiteout victim %q: %w", display, err)
	}
	return nil
}

// applyBundleOpaque clears all entries inside a directory when an opaque
// marker is seen. The marker itself is never created.
func applyBundleOpaque(staging, dirSlash string) error {
	dirTarget := staging
	if dirSlash != "." {
		dirTarget = filepath.Join(staging, filepath.FromSlash(dirSlash))
	}
	if dirTarget != staging && !strings.HasPrefix(dirTarget, staging+string(filepath.Separator)) {
		return fmt.Errorf("bundle opaque escape refused: %q: %w", dirSlash, ErrBundleInvalid)
	}
	err := rejectBundleSymlinkPrefix(filepath.Dir(dirTarget), staging)
	if err != nil {
		return err
	}
	err = os.MkdirAll(dirTarget, 0o750)
	if err != nil {
		return fmt.Errorf("bundle make opaque dir: %w", err)
	}
	err = rejectBundleSymlinkPrefix(dirTarget, staging)
	if err != nil {
		return err
	}
	err = checkBundleOpaqueDir(dirTarget, dirSlash)
	if err != nil {
		return err
	}
	err = clearBundleDirEntries(dirTarget)
	if err != nil {
		return err
	}
	return nil
}

// checkBundleOpaqueDir verifies an opaque target is a real directory.
func checkBundleOpaqueDir(dirTarget, dirSlash string) error {
	fi, err := os.Lstat(dirTarget)
	if err != nil {
		return fmt.Errorf("bundle stat opaque dir: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("bundle opaque dir is a symlink, refusing: %q: %w", dirSlash, ErrBundleInvalid)
	}
	if !fi.IsDir() {
		return fmt.Errorf("bundle opaque target not a directory: %q: %w", dirSlash, ErrBundleInvalid)
	}
	return nil
}

// clearBundleDirEntries removes every entry inside a directory.
func clearBundleDirEntries(dirTarget string) error {
	entries, err := os.ReadDir(dirTarget)
	if err != nil {
		return fmt.Errorf("bundle list opaque dir: %w", err)
	}
	for _, e := range entries {
		p := filepath.Join(dirTarget, e.Name())
		err = os.RemoveAll(p)
		if err != nil {
			return fmt.Errorf("bundle clear opaque dir: %w", err)
		}
	}
	return nil
}

// ensureBundleDir creates a directory entry with symlink defense and
// applies the header mode without special bits.
func ensureBundleDir(target, staging string, hdr *tar.Header) error {
	parent := filepath.Dir(target)
	err := rejectBundleSymlinkPrefix(parent, staging)
	if err != nil {
		return err
	}
	err = os.MkdirAll(parent, 0o750)
	if err != nil {
		return fmt.Errorf("bundle make parent dir: %w", err)
	}
	err = rejectBundleSymlinkPrefix(parent, staging)
	if err != nil {
		return err
	}
	err = checkBundleDirTarget(target, hdr.Name)
	if err != nil {
		return err
	}
	err = os.MkdirAll(target, 0o750)
	if err != nil {
		return fmt.Errorf("bundle make dir %q: %w", hdr.Name, err)
	}
	perm := hdr.FileInfo().Mode().Perm()
	if perm == 0 {
		perm = 0o755
	}
	err = os.Chmod(target, perm)
	if err != nil {
		return fmt.Errorf("bundle chmod dir %q: %w", hdr.Name, err)
	}
	return nil
}

// checkBundleDirTarget verifies a directory destination is free of
// symlinks and not an existing non-directory.
func checkBundleDirTarget(target, display string) error {
	fi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("bundle stat dir target %q: %w", display, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("bundle dir target is a symlink, refusing: %q: %w", display, ErrBundleInvalid)
	}
	if !fi.IsDir() {
		return fmt.Errorf("bundle dir target not a directory: %q: %w", display, ErrBundleInvalid)
	}
	return nil
}

// writeBundleFile extracts one regular file with bounded streaming,
// fsync, and header mode applied after the write.
func writeBundleFile(ctx context.Context, tr *tar.Reader, target, staging string, hdr *tar.Header, total *int64, capBytes int64) error {
	err := checkBundleFileSize(total, hdr.Size, capBytes, hdr.Name)
	if err != nil {
		return err
	}
	err = ensureBundleParent(target, staging)
	if err != nil {
		return err
	}
	err = checkBundleFileTarget(target, hdr.Name)
	if err != nil {
		return err
	}
	perm := hdr.FileInfo().Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	err = createBundleFile(ctx, tr, target, hdr, perm, total, capBytes)
	if err != nil {
		return err
	}
	return nil
}

// checkBundleFileSize enforces the per-entry and running total caps from
// the same budget, using header size for the pre-check so a huge declared
// size fails without reading huge data.
func checkBundleFileSize(total *int64, size, capBytes int64, display string) error {
	if size < 0 {
		return fmt.Errorf("bundle negative file size for %q: %w", display, ErrBundleInvalid)
	}
	if size > capBytes {
		return fmt.Errorf("bundle file size %d exceeds cap %d for %q: %w", size, capBytes, display, ErrBundleInvalid)
	}
	if *total > capBytes-size {
		return fmt.Errorf("bundle total bytes exceed cap %d for %q: %w", capBytes, display, ErrBundleInvalid)
	}
	return nil
}

// ensureBundleParent creates the parent directory with symlink defense
// before any file write.
func ensureBundleParent(target, staging string) error {
	parent := filepath.Dir(target)
	err := rejectBundleSymlinkPrefix(parent, staging)
	if err != nil {
		return err
	}
	err = os.MkdirAll(parent, 0o750)
	if err != nil {
		return fmt.Errorf("bundle make parent: %w", err)
	}
	err = rejectBundleSymlinkPrefix(parent, staging)
	if err != nil {
		return err
	}
	return nil
}

// checkBundleFileTarget verifies a file destination is not a symlink and
// not an existing directory.
func checkBundleFileTarget(target, display string) error {
	fi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("bundle stat file target %q: %w", display, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("bundle file target is a symlink, refusing: %q: %w", display, ErrBundleInvalid)
	}
	if fi.IsDir() {
		return fmt.Errorf("bundle file target is a directory: %q: %w", display, ErrBundleInvalid)
	}
	return nil
}

// createBundleFile streams one file entry to disk, fsyncs it, and applies
// the header permission bits.
func createBundleFile(ctx context.Context, tr *tar.Reader, target string, hdr *tar.Header, perm os.FileMode, total *int64, capBytes int64) error {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // target is validated under staging
	if err != nil {
		return fmt.Errorf("bundle create file %q: %w", hdr.Name, err)
	}
	written, err := copyBundleContent(ctx, f, tr, total, capBytes)
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into copy error
		return err
	}
	if written != hdr.Size {
		_ = f.Close() //nolint:errcheck // close before reporting short file
		return fmt.Errorf("bundle short file %q: got %d want %d: %w", hdr.Name, written, hdr.Size, ErrBundleInvalid)
	}
	err = f.Sync()
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into sync error
		return fmt.Errorf("bundle sync file %q: %w", hdr.Name, err)
	}
	err = f.Close()
	if err != nil {
		return fmt.Errorf("bundle close file %q: %w", hdr.Name, err)
	}
	err = os.Chmod(target, perm)
	if err != nil {
		return fmt.Errorf("bundle chmod file %q: %w", hdr.Name, err)
	}
	return nil
}

// accountCopyBytes enforces the running total cap and writes one chunk.
func accountCopyBytes(dst *os.File, buf []byte, total *int64, capBytes, written int64) (int64, error) {
	if *total > capBytes-int64(len(buf)) {
		return written, fmt.Errorf("bundle total bytes exceed cap %d: %w", capBytes, ErrBundleInvalid)
	}
	err := writeBundleFull(dst, buf)
	if err != nil {
		return written, err
	}
	*total += int64(len(buf))
	return written + int64(len(buf)), nil
}

// copyRead performs one blocking Read after a ctx pre-check.
// Cancellation is honored between entries and chunks, which is
// sufficient since no entry exceeds the total cap and callers check
// ctx. EOF passes through for the caller, context cancels map to the
// copy context cause, and other failures wrap as copy failures.
func copyRead(ctx context.Context, src io.Reader, buf []byte) (int, error) {
	err := ctx.Err()
	if err != nil {
		return 0, fmt.Errorf("bundle copy file context: %w", err)
	}
	n, rerr := src.Read(buf)
	if rerr == nil {
		return n, nil
	}
	if errors.Is(rerr, io.EOF) {
		return n, io.EOF
	}
	if errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded) {
		return n, fmt.Errorf("bundle copy file context: %w", rerr)
	}
	return n, fmt.Errorf("bundle copy file: %w", rerr)
}

// copyBundleContent copies file bytes with a running total cap. The buffer
// stays small so memory never grows with layer size. The ctx pre-check in
// copyRead stops the copy between chunks instead of wedging the tick.
func copyBundleContent(ctx context.Context, dst *os.File, src io.Reader, total *int64, capBytes int64) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := copyRead(ctx, src, buf)
		if n > 0 {
			var err error
			written, err = accountCopyBytes(dst, buf[:n], total, capBytes, written)
			if err != nil {
				return written, err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return written, nil
			}
			return written, rerr
		}
	}
}

// writeBundleFull writes the full buffer to the file.
func writeBundleFull(f *os.File, data []byte) error {
	off := 0
	for off < len(data) {
		n, err := f.Write(data[off:])
		if err != nil {
			return fmt.Errorf("bundle write file: %w", err)
		}
		off += n
	}
	return nil
}

// rejectBundleSymlinkPrefix walks dir upward to stop, refusing if any
// component is a symlink. Lstat never follows the final component, so a
// link planted between the walk and the write still fails the target
// check in the caller.
func rejectBundleSymlinkPrefix(dir, stop string) error {
	for d := dir; ; d = filepath.Dir(d) {
		done, err := checkBundlePathComponent(d, stop)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// checkBundlePathComponent stats one path element for the symlink walk.
// It reports whether the walk reached the staging root or a missing
// element below an existing tree.
func checkBundlePathComponent(d, stop string) (bool, error) {
	fi, err := os.Lstat(d)
	if err != nil {
		if os.IsNotExist(err) {
			return d == stop || d == "." || d == "/", nil
		}
		return false, fmt.Errorf("bundle path stat %q: %w", d, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("bundle path escapes through symlink: %q: %w", d, ErrBundleInvalid)
	}
	return d == stop || d == filepath.Dir(d), nil
}
