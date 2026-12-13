// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
// binary behind. A zero mode means 0600, except on the binary itself,
// which means 0700: the CLI default flow stages `--file` entries without
// a mode and must still produce a runnable binary.
func StageFiles(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, spec workload.Spec, dest string) (string, error) {
	for _, f := range spec.Files {
		err := f.Validate()
		if err != nil {
			return "", fmt.Errorf("stage files: %w", err)
		}
	}
	if len(spec.Files) > maxStageFiles {
		return "", fmt.Errorf("stage files: %d files exceed cap %d", len(spec.Files), maxStageFiles)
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
	if err := stageAllFiles(ctx, fetch, spec, bin, staging); err != nil {
		return "", err
	}
	err = os.RemoveAll(old)
	if err != nil {
		return "", fmt.Errorf("stage files clear retired: %w", err)
	}
	if _, err := os.Lstat(dest); err == nil {
		err = os.Rename(dest, old)
		if err != nil {
			return "", fmt.Errorf("stage files retire live: %w", err)
		}
	}
	err = os.Rename(staging, dest)
	if err != nil {
		// Roll the retired tree back: callers retry the whole stage,
		// and without this dest stays missing while old still holds
		// the last good tree.
		_ = os.Rename(old, dest) //nolint:errcheck // best-effort restore on failed publish
		return "", fmt.Errorf("stage files publish: %w", err)
	}
	_ = os.RemoveAll(old) //nolint:errcheck // best-effort cleanup of the retired stage
	binRel := strings.TrimPrefix(filepath.Clean(bin.Path), string(filepath.Separator))
	return filepath.Join(dest, binRel), nil
}

// maxStageFiles caps staged files per workload. Validate enforces the
// same cap at submit, so this is defense in depth for direct callers:
// unbounded staging fills the disk one fetch at a time.
const maxStageFiles = 64

// stageOne fetches one file ref into the staging root and sets its mode.
// A zero mode means 0600, except on the binary itself, which means 0700
// so the default CLI flow stages a runnable binary without a mode flag.
// Every path component from the staging root down is symlink-checked
// before writing and the target itself must not be a symlink after the
// fetch: MkdirAll follows links, so a planted link would otherwise
// redirect the write outside staging.
func stageOne(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, f workload.FileRef, staging string, isBin bool) error {
	rel := strings.TrimPrefix(filepath.Clean(f.Path), string(filepath.Separator))
	target := filepath.Join(staging, rel)
	if target != staging && !strings.HasPrefix(target, staging+string(filepath.Separator)) {
		return fmt.Errorf("stage file escapes staging: %q", f.Path)
	}
	if err := rejectSymlinkPrefix(filepath.Dir(target), staging); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("stage file make parent: %w", err)
	}
	// Re-check after MkdirAll: it follows links, so a link planted
	// between the prefix walk and the write would otherwise redirect the
	// fetch outside staging.
	if err := rejectSymlinkPrefix(filepath.Dir(target), staging); err != nil {
		return err
	}
	if err := checkTargetClear(target, f.Path); err != nil {
		return err
	}
	err := fetch(ctx, f.Digest, target)
	if err != nil {
		return fmt.Errorf("stage file fetch %q: %w", f.Path, err)
	}
	if err := verifyStagedFile(target, f.Path); err != nil {
		return err
	}
	mode := os.FileMode(f.Mode)
	if f.Mode == 0 {
		mode = 0o600
		if isBin {
			mode = 0o700
		}
	}
	err = os.Chmod(target, mode)
	if err != nil {
		return fmt.Errorf("stage file chmod %q: %w", f.Path, err)
	}
	return nil
}

// stageAllFiles stages every file ref. Separated so StageFiles stays a
// linear setup/publish flow while the per-file loop lives on its own.
func stageAllFiles(ctx context.Context, fetch func(ctx context.Context, digest, dest string) error, spec workload.Spec, bin workload.FileRef, staging string) error {
	for _, f := range spec.Files {
		if err := stageOne(ctx, fetch, f, staging, f == bin); err != nil {
			return err
		}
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
func verifyStagedFile(target, display string) error {
	fi, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("stage target missing after fetch %q: %w", display, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("stage target not a regular file: %q", display)
	}
	return nil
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
