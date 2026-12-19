// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/podomy/concord/internal/workload"
)

// BinaryPath selects the executable entry from spec file refs. When the
// spec names a command, the first word must match a staged path; a
// mismatch is a submit error surfaced here, so the binary never differs
// from argv zero. When the command is empty, a single exec-bit entry
// wins. Anything else is a submit error surfaced here: guessing between
// several binaries would start the wrong one.
func BinaryPath(spec workload.Spec) (workload.FileRef, error) {
	if len(spec.Command) > 0 {
		for _, f := range spec.Files {
			if f.Path == spec.Command[0] {
				return f, nil
			}
		}
		return workload.FileRef{}, fmt.Errorf("command names no staged file: %q", spec.Command[0])
	}
	var found *workload.FileRef
	for i := range spec.Files {
		if spec.Files[i].Mode&0o111 == 0 {
			continue
		}
		if found != nil {
			return workload.FileRef{}, fmt.Errorf("binary ambiguous: %q and %q both executable, set command to choose", found.Path, spec.Files[i].Path)
		}
		ref := spec.Files[i]
		found = &ref
	}
	if found == nil {
		return workload.FileRef{}, errors.New("no binary: command names no staged file and no entry has an exec bit") //nolint:wrapcheck // plain error, no wrap target
	}
	return *found, nil
}

// StageFiles materializes spec file artifacts via fetch into dest and
// reports the host path of the binary. Fetch writes one digest to one
// destination path; the registry file client has that exact shape.
//
// The swap is atomic: files land in dest.new, then dest moves aside to
// dest.old and dest.new takes its place, so a crash never leaves a half
// binary behind. Duplicate staged paths are rejected before any fetch.
// A zero mode means 0600, except on the binary itself,
// which means 0700: the CLI default flow stages `--file` entries without
// a mode and must still produce a runnable binary.
func StageFiles(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, spec workload.Spec, dest string) (string, error) {
	// The cap is checked before any per-file validation or map
	// allocation sized by the spec, so an oversized spec costs one
	// comparison instead of work proportional to its length.
	if len(spec.Files) > maxStageFiles {
		return "", fmt.Errorf("stage files: %d files exceed cap %d", len(spec.Files), maxStageFiles)
	}
	hint := min(len(spec.Files), maxStageFiles)
	seenPaths := make(map[string]struct{}, hint)
	for _, f := range spec.Files {
		err := f.Validate()
		if err != nil {
			return "", fmt.Errorf("stage files: %w", err)
		}
		_, dup := seenPaths[f.Path]
		if dup {
			return "", fmt.Errorf("stage files: duplicate path %q", f.Path)
		}
		seenPaths[f.Path] = struct{}{}
	}
	bin, err := BinaryPath(spec)
	if err != nil {
		return "", fmt.Errorf("stage files binary: %w", err)
	}
	staging := dest + ".new"
	old := dest + ".old"
	err = os.RemoveAll(staging)
	if err != nil {
		return "", fmt.Errorf("stage files clear staging: %w", err)
	}
	err = os.MkdirAll(staging, 0o700)
	if err != nil {
		return "", fmt.Errorf("stage files make staging: %w", err)
	}
	err = stageAllFiles(ctx, fetch, spec, bin, staging)
	if err != nil {
		_ = os.RemoveAll(staging) //nolint:errcheck // best-effort cleanup of the failed stage
		return "", err
	}
	err = publishStagingTree("stage files", staging, dest, old)
	if err != nil {
		return "", err
	}
	binRel := strings.TrimPrefix(filepath.Clean(bin.Path), string(filepath.Separator))
	return filepath.Join(dest, binRel), nil
}

// publishStagingTree swaps staging into dest: dest retires to old, staging
// takes its place, and old is removed. On publish failure the retired
// tree rolls back to dest. The retired tree is deleted only once dest
// holds a tree (published or rolled back): when rollback also fails, old
// stays as the sole last-good copy for the caller's retry instead of
// being deleted out from under it. Errors carry the caller's prefix.
func publishStagingTree(prefix, staging, dest, old string) error {
	_, statErr := os.Lstat(dest)
	destExists := statErr == nil
	if destExists {
		// A retired tree beside a live dest is redundant: clear it.
		// When dest is missing, old may be the sole last-good copy
		// from a crashed publish, so it survives until staging lands.
		err := os.RemoveAll(old)
		if err != nil {
			return fmt.Errorf("%s clear retired: %w", prefix, err)
		}
		err = os.Rename(dest, old)
		if err != nil {
			return fmt.Errorf("%s retire live: %w", prefix, err)
		}
	}
	err := os.Rename(staging, dest)
	if err != nil {
		// Roll the retired tree back: callers retry the whole stage,
		// and without this dest stays missing while old still holds
		// the last good tree. A failed rollback leaves old in place
		// (see the doc comment); cleanup must not delete it.
		_ = os.Rename(old, dest) //nolint:errcheck // best-effort restore on failed publish
		return fmt.Errorf("%s publish: %w", prefix, err)
	}
	_ = os.RemoveAll(old) //nolint:errcheck // best-effort cleanup of the retired stage
	return nil
}

// maxStageFiles caps staged files per workload. Validate enforces the
// same cap at submit, so this is defense in depth for direct callers:
// unbounded staging fills the disk one fetch at a time.
const maxStageFiles = 64

// maxStageBytes caps total staged bytes per workload, counting
// every written copy (dedup saves fetches, not disk). It aligns
// with the blob/image byte budget (32 GiB) so file staging cannot
// amplify one stored blob past the bound the image path enforces.
const maxStageBytes int64 = 32 << 30

// stageTargetPath maps one file ref to its path under staging with
// the symlink-prefix and escape checks applied. It creates parent
// directories and rechecks the prefix after MkdirAll, which follows
// links a planted entry could hide behind.
func stageTargetPath(f workload.FileRef, staging string) (string, error) {
	rel := strings.TrimPrefix(filepath.Clean(f.Path), string(filepath.Separator))
	target := filepath.Join(staging, rel)
	if target != staging && !strings.HasPrefix(target, staging+string(filepath.Separator)) {
		return "", fmt.Errorf("stage file escapes staging: %q", f.Path)
	}
	err := rejectSymlinkPrefix(filepath.Dir(target), staging)
	if err != nil {
		return "", err
	}
	err = os.MkdirAll(filepath.Dir(target), 0o700)
	if err != nil {
		return "", fmt.Errorf("stage file make parent: %w", err)
	}
	err = rejectSymlinkPrefix(filepath.Dir(target), staging)
	if err != nil {
		return "", err
	}
	err = checkTargetClear(target, f.Path)
	if err != nil {
		return "", err
	}
	return target, nil
}

// stageMode picks the staged file mode: a zero mode means 0600,
// except on the binary itself, which means 0700.
func stageMode(f workload.FileRef, isBin bool) os.FileMode {
	mode := os.FileMode(f.Mode)
	if f.Mode == 0 {
		mode = 0o600
		if isBin {
			mode = 0o700
		}
	}
	return mode
}

// stageOne fetches one file ref into the staging root, sets its
// mode, and returns the staged byte count.
func stageOne(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, f workload.FileRef, staging string, isBin bool) (int64, error) {
	target, err := stageTargetPath(f, staging)
	if err != nil {
		return 0, err
	}
	err = fetch(ctx, f.Digest, target)
	if err != nil {
		return 0, fmt.Errorf("stage file fetch %q: %w", f.Path, err)
	}
	size, err := verifyStagedFile(target, f.Path)
	if err != nil {
		return 0, err
	}
	err = os.Chmod(target, stageMode(f, isBin))
	if err != nil {
		return 0, fmt.Errorf("stage file chmod %q: %w", f.Path, err)
	}
	return size, nil
}

// copyStagedFile copies an already-staged digest to another target
// in staging, so one stored blob referenced by many paths is fetched
// once and copied locally instead of amplified by repeated fetches.
func copyStagedFile(src string, f workload.FileRef, staging string, isBin bool) error {
	target, err := stageTargetPath(f, staging)
	if err != nil {
		return err
	}
	in, err := os.Open(src) //nolint:gosec // src is a path this stage created under staging
	if err != nil {
		return fmt.Errorf("stage file copy source %q: %w", f.Path, err)
	}
	defer func() {
		_ = in.Close() //nolint:errcheck // read source; copy result already decided
	}()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_CLOEXEC, 0o600) //nolint:gosec // target passed symlink-prefix and clear checks under staging
	if err != nil {
		return fmt.Errorf("stage file copy create %q: %w", f.Path, err)
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("stage file copy %q: %w", f.Path, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("stage file copy close %q: %w", f.Path, closeErr)
	}
	_, err = verifyStagedFile(target, f.Path)
	if err != nil {
		return err
	}
	err = os.Chmod(target, stageMode(f, isBin))
	if err != nil {
		return fmt.Errorf("stage file chmod %q: %w", f.Path, err)
	}
	return nil
}

// stagedDigest remembers where one digest was first staged and how
// many bytes it occupies, for within-spec dedup copies.
type stagedDigest struct {
	path string
	size int64
}

// stageAllFiles stages every file ref. Separated so StageFiles stays a
// linear setup/publish flow while the per-file loop lives on its own.
func stageAllFiles(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, spec workload.Spec, bin workload.FileRef, staging string) error {
	seen := make(map[string]stagedDigest, len(spec.Files))
	var total int64
	for _, f := range spec.Files {
		first, ok := seen[f.Digest]
		if ok {
			// Copies count toward the budget too: it bounds
			// staged disk bytes, not fetches.
			if total+first.size > maxStageBytes {
				return fmt.Errorf("stage files exceed %d bytes", maxStageBytes)
			}
			total += first.size
			err := copyStagedFile(first.path, f, staging, f == bin)
			if err != nil {
				return err
			}
			continue
		}
		size, err := stageOne(ctx, fetch, f, staging, f == bin)
		if err != nil {
			return err
		}
		total += size
		if total > maxStageBytes {
			return fmt.Errorf("stage files exceed %d bytes", maxStageBytes)
		}
		rel := strings.TrimPrefix(filepath.Clean(f.Path), string(filepath.Separator))
		seen[f.Digest] = stagedDigest{path: filepath.Join(staging, rel), size: size}
	}
	return nil
}

// checkTargetClear verifies the fetch destination is free of symlinks
// before the write: an existing link would redirect the fetch outside
// staging, and MkdirAll follows links.
func checkTargetClear(target, display string) error {
	fi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stage target stat %q: %w", display, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("stage target is a symlink, refusing: %q", display)
	}
	return nil
}

// verifyStagedFile verifies the fetched result is a plain regular file.
// A swapped-in symlink, device, or directory fails here instead of
// being chmodded and published into the live tree.
func verifyStagedFile(target, display string) (int64, error) {
	fi, err := os.Lstat(target)
	if err != nil {
		return 0, fmt.Errorf("stage target missing after fetch %q: %w", display, err)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("stage target not a regular file: %q", display)
	}
	return fi.Size(), nil
}

// rejectSymlinkPrefix walks dir upward to stop, refusing if any
// component is a symlink. Lstat never follows the final component, so
// a link planted between the prefix walk and the write still fails the
// target check in stageOne.
func rejectSymlinkPrefix(dir, stop string) error {
	for d := dir; ; d = filepath.Dir(d) {
		done, err := checkOneComponent(d, stop)
		if err != nil || done {
			return err
		}
	}
}

// checkOneComponent stats one path element for the symlink walk. It
// reports whether the walk reached the staging root (or the filesystem
// root, or a missing element below an existing tree).
func checkOneComponent(d, stop string) (bool, error) {
	fi, err := os.Lstat(d)
	if err != nil {
		if os.IsNotExist(err) {
			return d == stop || d == "." || d == "/", nil
		}
		return false, fmt.Errorf("stage path stat %q: %w", d, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("stage path escapes through symlink: %q", d)
	}
	return d == stop || d == filepath.Dir(d), nil
}
