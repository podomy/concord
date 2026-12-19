// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// composeInit builds the sandbox world inside the re-exec child and
// leaves the calling thread ready to exec the payload: mounts
// privatized, substrate staged, root pivoted and read-only, workdir
// entered, capabilities dropped, seccomp installed, late limits
// applied. The caller holds the OS thread lock. Failures caused by
// the request are returned as *composeRefusalError; host mechanism
// failures are plain errors.
func composeInit(cfg initConfig) error {
	err := checkDenyNetwork(cfg)
	if err != nil {
		return err
	}
	pidsFile, err := openPidsFile(cfg.PidsMaxFile)
	if err != nil {
		return err
	}
	if pidsFile != nil {
		defer func() {
			_ = pidsFile.Close() //nolint:errcheck // late write already attempted or not applicable
		}()
	}
	err = mountAndPivot(cfg)
	if err != nil {
		return err
	}
	err = dropAllCapabilities(cfg.LastCap)
	if err != nil {
		return err
	}
	filter, err := buildSeccompFilter()
	if err != nil {
		return err
	}
	err = installSeccompFilter(filter)
	if err != nil {
		return err
	}
	return applyLateLimits(cfg, pidsFile)
}

// netNSInode returns the inode of the calling process network
// namespace via /proc/self/ns/net.
func netNSInode() (uint64, error) {
	info, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return 0, fmt.Errorf("stat network namespace: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("stat network namespace: unexpected stat type %T", info.Sys())
	}
	return st.Ino, nil
}

// checkDenyNetwork enforces the DenyNetwork contract at the top of
// composition, before any mount work: when denial was requested, the
// init child must provably sit in a different network namespace
// than the parent recorded. Unknown parent namespace fails closed.
func checkDenyNetwork(cfg initConfig) error {
	if !cfg.DenyNetwork {
		return nil
	}
	current, err := netNSInode()
	if err != nil {
		return fmt.Errorf("sandbox: verify network namespace denial: %w", err)
	}
	return validateDenyNetwork(cfg.HostNetNSInode, current)
}

// DenyNetwork refusal sentinels.
var (
	errDenyNetworkUnknownHost = errors.New("sandbox: deny network requested but host network namespace is unknown, refusing")
	errDenyNetworkSharedHost  = errors.New("sandbox: deny network requested but payload shares the host network namespace")
)

// validateDenyNetwork compares the parent-recorded host namespace
// inode against the init child's current one.
func validateDenyNetwork(hostInode, currentInode uint64) error {
	if hostInode == 0 {
		return errDenyNetworkUnknownHost //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if hostInode == currentInode {
		return errDenyNetworkSharedHost //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return nil
}

// openPidsFile opens the cgroup pids.max file before the pivot, while
// host paths still resolve, when a pids bound applies.
func openPidsFile(path string) (*os.File, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_CLOEXEC, 0) //nolint:gosec // parent-computed cgroup lease file path
	if err != nil {
		return nil, fmt.Errorf("sandbox: open pids.max: %w", err)
	}
	return f, nil
}

// mountAndPivot privatizes mounts, stages the substrate, pivots into
// the root read-only, enters the workdir, and rechecks the entrypoint
// inside the pivoted tree.
func mountAndPivot(cfg initConfig) error {
	err := privatizeMounts()
	if err != nil {
		return err
	}
	if cfg.StageRoot {
		err = stageRoot(cfg.Root)
		if err != nil {
			return err
		}
	}
	err = mountSubstrate(cfg.Root)
	if err != nil {
		return err
	}
	err = pivotRoot(cfg.Root)
	if err != nil {
		return err
	}
	err = remountAllReadOnly()
	if err != nil {
		return err
	}
	err = os.Chdir(cfg.WorkDir)
	if err != nil {
		return &composeRefusalError{err: fmt.Errorf("chdir %s: %w", cfg.WorkDir, err)}
	}
	err = checkEntryELF("/", cfg.Cmd)
	if err != nil {
		return &composeRefusalError{err: err}
	}
	return nil
}

// applyLateLimits writes the pids bound and applies late rlimits as
// the last steps before exec, when nothing forks anymore.
func applyLateLimits(cfg initConfig, pidsFile *os.File) error {
	if pidsFile != nil {
		_, err := pidsFile.WriteString(strconv.Itoa(cfg.PidsMax))
		if err != nil {
			return fmt.Errorf("sandbox: write pids.max: %w", err)
		}
	}
	for _, rl := range cfg.LateRlimits {
		err := unix.Setrlimit(rl.Resource, &unix.Rlimit{Cur: rl.Cur, Max: rl.Max})
		if err != nil {
			return fmt.Errorf("sandbox: setrlimit %d: %w", rl.Resource, err)
		}
	}
	return nil
}

// privatizeMounts marks the cloned mount tree private recursively so
// nothing done inside propagates to the host peer group.
func privatizeMounts() error {
	err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, "")
	if err != nil {
		return fmt.Errorf("sandbox: privatize mounts: %w", err)
	}
	return nil
}

// stageRoot overmounts Root with a tmpfs and binds the original
// top-level entries back read-write (the post-pivot recursive RO
// remount makes them read-only), except proc and dev, which are
// recreated empty for the substrate mounts. Nothing is written to
// the on-disk tree. Special files (devices, fifos, sockets) are
// refused: the substrate provides the only device nodes.
func stageRoot(root string) error {
	rootFd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("sandbox: stage root open: %w", err)
	}
	dirFile := os.NewFile(uintptr(rootFd), "sandbox-root")
	defer func() {
		_ = dirFile.Close() //nolint:errcheck // root fd closes when staging returns
	}()
	entries, err := dirFile.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("sandbox: stage root list: %w", err)
	}
	err = unix.Mount("tmpfs", root, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=4m,mode=0755")
	if err != nil {
		return fmt.Errorf("sandbox: stage root tmpfs: %w", err)
	}
	for _, name := range entries {
		if name == "proc" || name == "dev" {
			continue
		}
		err = stageEntry(rootFd, root, name)
		if err != nil {
			return err
		}
	}
	err = os.Mkdir(filepath.Join(root, "proc"), 0o755) //nolint:gosec // staging dir inside the pivoted rootfs, mounted over next
	if err != nil {
		return fmt.Errorf("sandbox: stage root proc dir: %w", err)
	}
	err = os.Mkdir(filepath.Join(root, "dev"), 0o755) //nolint:gosec // staging dir inside the pivoted rootfs, tmpfs mounted over next
	if err != nil {
		return fmt.Errorf("sandbox: stage root dev dir: %w", err)
	}
	return nil
}

// stageEntry binds one staged top-level entry back onto the tmpfs
// root at the same name.
func stageEntry(rootFd int, root, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(rootFd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return fmt.Errorf("sandbox: stage entry %s stat: %w", name, err)
	}
	src := fmt.Sprintf("/proc/self/fd/%d/%s", rootFd, name)
	dst := filepath.Join(root, name)
	mode := st.Mode & syscall.S_IFMT
	switch mode {
	case syscall.S_IFLNK:
		var buf [4096]byte
		n, err := unix.Readlinkat(rootFd, name, buf[:])
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s readlink: %w", name, err)
		}
		err = os.Symlink(string(buf[:n]), dst)
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s symlink: %w", name, err)
		}
		return nil
	case syscall.S_IFDIR:
		err := os.Mkdir(dst, 0o755) //nolint:gosec // bind target dir on the staging tmpfs inside the rootfs
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s mkdir: %w", name, err)
		}
		err = unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, "")
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s bind: %w", name, err)
		}
		return nil
	case syscall.S_IFREG:
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|syscall.O_CLOEXEC, 0o444) //nolint:gosec // bind placeholder on the staging tmpfs inside the rootfs
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s create: %w", name, err)
		}
		_ = f.Close() //nolint:errcheck // placeholder creation is done; bind mount follows
		err = unix.Mount(src, dst, "", unix.MS_BIND, "")
		if err != nil {
			return fmt.Errorf("sandbox: stage entry %s bind: %w", name, err)
		}
		return nil
	default:
		return fmt.Errorf("sandbox: stage entry %s: special file in rootfs refused", name)
	}
}

// linuxDevices are the host device nodes bound into the substrate.
var linuxDevices = []string{"null", "zero", "full", "random", "urandom"}

// mountSubstrate stages /dev and /proc inside the root before the
// pivot: a tmpfs /dev with a sized /dev/shm and the five standard
// devices bound read-only with locked flags, then a fresh read-only
// procfs scoped to the new pid namespace.
func mountSubstrate(root string) error {
	devPath := filepath.Join(root, "dev")
	procPath := filepath.Join(root, "proc")

	err := unix.Mount("tmpfs", devPath, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "size=64k,mode=0755")
	if err != nil {
		return fmt.Errorf("sandbox: substrate dev tmpfs: %w", err)
	}
	shmPath := filepath.Join(devPath, "shm")
	err = os.Mkdir(shmPath, 0o1777) //nolint:gosec // /dev/shm mountpoint inside the sandbox dev tmpfs
	if err != nil {
		return fmt.Errorf("sandbox: substrate shm dir: %w", err)
	}
	err = unix.Mount("tmpfs", shmPath, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=32m,mode=1777")
	if err != nil {
		return fmt.Errorf("sandbox: substrate shm tmpfs: %w", err)
	}
	for _, name := range linuxDevices {
		dst := filepath.Join(devPath, name)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|syscall.O_CLOEXEC, 0o444) //nolint:gosec // device placeholder on the substrate tmpfs
		if err != nil {
			return fmt.Errorf("sandbox: substrate device %s create: %w", name, err)
		}
		_ = f.Close() //nolint:errcheck // placeholder creation is done; bind mount follows
		err = unix.Mount("/dev/"+name, dst, "", unix.MS_BIND, "")
		if err != nil {
			return fmt.Errorf("sandbox: substrate device %s bind: %w", name, err)
		}
		err = remountReadOnly(dst, unix.MS_NOSUID|unix.MS_NOEXEC)
		if err != nil {
			return err
		}
	}
	err = remountReadOnly(devPath, 0)
	if err != nil {
		return err
	}
	err = unix.Mount("proc", procPath, "proc", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("sandbox: substrate proc: %w", err)
	}
	return nil
}

// remountReadOnly remounts one mount read-only, repeating the locked
// flag subset its statfs already carries plus extra.
func remountReadOnly(path string, extra uintptr) error {
	locked, err := lockedMountFlags(path)
	if err != nil {
		return err
	}
	err = unix.Mount("", path, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|locked|extra, "")
	if err != nil {
		return fmt.Errorf("sandbox: remount read-only %s: %w", path, err)
	}
	return nil
}

// pivotRoot pivots the calling thread into root, isolating and
// detaching the old host root so no path or inherited mount reaches
// back to it.
func pivotRoot(root string) error {
	err := unix.Mount(root, root, "", unix.MS_BIND|unix.MS_REC, "")
	if err != nil {
		return fmt.Errorf("sandbox: pivot self-bind: %w", err)
	}
	oldFd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("sandbox: pivot open old root: %w", err)
	}
	defer func() {
		_ = unix.Close(oldFd) //nolint:errcheck // pivot finished or failed; fd must not reach payload
	}()
	err = unix.Chdir(root)
	if err != nil {
		return fmt.Errorf("sandbox: pivot chdir: %w", err)
	}
	err = unix.PivotRoot(".", ".")
	if err != nil {
		return fmt.Errorf("sandbox: pivot_root: %w", err)
	}
	err = unix.Fchdir(oldFd)
	if err != nil {
		return fmt.Errorf("sandbox: pivot fchdir old: %w", err)
	}
	err = unix.Mount("", ".", "", unix.MS_SLAVE|unix.MS_REC, "")
	if err != nil {
		return fmt.Errorf("sandbox: pivot slave old root: %w", err)
	}
	err = unix.Unmount(".", unix.MNT_DETACH)
	if err != nil {
		return fmt.Errorf("sandbox: pivot detach old root: %w", err)
	}
	err = unix.Chdir("/")
	if err != nil {
		return fmt.Errorf("sandbox: pivot chdir new root: %w", err)
	}
	return nil
}

// remountAllReadOnly remounts every mount in the pivoted namespace
// read-only, repeating locked flags per mount. The /proc mount and
// everything under /dev/ (substrate tmpfs contents and /dev/shm)
// are excluded: both are already read-only or intentionally not.
func remountAllReadOnly() error {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("sandbox: read mountinfo: %w", err)
	}
	var mounts []string
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mounts = append(mounts, unescapeMountField(fields[4]))
	}
	slices.SortFunc(mounts, func(a, b string) int {
		return len(b) - len(a)
	})
	for _, mp := range mounts {
		if mp == "/proc" || mp == "/dev" || strings.HasPrefix(mp, "/dev/") {
			continue
		}
		err = remountReadOnly(mp, 0)
		if err != nil {
			return err
		}
	}
	return nil
}

// unescapeMountField decodes the octal escapes mountinfo uses for
// space, tab, newline and backslash in path fields.
func unescapeMountField(field string) string {
	out := make([]byte, 0, len(field))
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+3 < len(field) {
			v, err := strconv.ParseUint(field[i+1:i+4], 8, 16)
			if err == nil && v <= 255 {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, field[i])
	}
	return string(out)
}

// lockedMountFlags returns the mount flags a read-only remount of
// path must repeat inside a user namespace so locked attributes the
// kernel froze at namespace creation are preserved.
func lockedMountFlags(path string) (uintptr, error) {
	var sfs unix.Statfs_t
	err := unix.Statfs(path, &sfs)
	if err != nil {
		return 0, fmt.Errorf("sandbox: statfs %s: %w", path, err)
	}
	return lockedFlags(int64(sfs.Flags)), nil //nolint:unconvert // Statfs_t.Flags is int32 on 32-bit architectures
}

// lockedFlags maps a statfs flag word to mount flags to repeat:
// the locked-relevant subset only (nosuid, nodev, noexec, atime modes).
func lockedFlags(statfsFlags int64) uintptr {
	var flags uintptr
	if statfsFlags&unix.ST_NOSUID != 0 {
		flags |= unix.MS_NOSUID
	}
	if statfsFlags&unix.ST_NODEV != 0 {
		flags |= unix.MS_NODEV
	}
	if statfsFlags&unix.ST_NOEXEC != 0 {
		flags |= unix.MS_NOEXEC
	}
	if statfsFlags&unix.ST_NOATIME != 0 {
		flags |= unix.MS_NOATIME
	}
	if statfsFlags&unix.ST_NODIRATIME != 0 {
		flags |= unix.MS_NODIRATIME
	}
	if statfsFlags&unix.ST_RELATIME != 0 {
		flags |= unix.MS_RELATIME
	}
	return flags
}
