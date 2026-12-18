// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux && arm64

package sandbox

import "golang.org/x/sys/unix"

// denySyscalls lists the syscall numbers denied with EPERM on linux/arm64.
// The riscv64 numbers are identical for every name below, but the _arm64
// filename suffix restricts this file to arm64 regardless of build tags;
// the riscv64 list therefore lives in deny_linux_other.go. personality
// is deliberately absent: it is handled by an argument filter in
// seccomp_linux.go. umount is omitted because SYS_UMOUNT does not exist on
// these architectures (SYS_UMOUNT2 is the supported entry point). iopl and
// ioperm have no numbers here and are omitted. The literals 404 and 405
// are the asm-generic clock_settime64 and clock_adjtime64 numbers: x/sys
// defines no SYS_CLOCK_SETTIME64 on these 64-bit architectures, and denying
// them closes an alternate-number bypass of clock_settime/clock_adjtime
// (the elastic aarch64 table lists them as well).
var denySyscalls = []uint32{
	uint32(unix.SYS_MOUNT),
	uint32(unix.SYS_UMOUNT2),
	uint32(unix.SYS_MOUNT_SETATTR),
	uint32(unix.SYS_OPEN_TREE),
	uint32(unix.SYS_OPEN_TREE_ATTR),
	uint32(unix.SYS_MOVE_MOUNT),
	uint32(unix.SYS_FSOPEN),
	uint32(unix.SYS_FSCONFIG),
	uint32(unix.SYS_FSMOUNT),
	uint32(unix.SYS_FSPICK),
	uint32(unix.SYS_PIVOT_ROOT),
	uint32(unix.SYS_CHROOT),
	uint32(unix.SYS_UNSHARE),
	uint32(unix.SYS_SETNS),
	uint32(unix.SYS_SETHOSTNAME),
	uint32(unix.SYS_SETDOMAINNAME),
	uint32(unix.SYS_INIT_MODULE),
	uint32(unix.SYS_FINIT_MODULE),
	uint32(unix.SYS_DELETE_MODULE),
	uint32(unix.SYS_KEXEC_LOAD),
	uint32(unix.SYS_KEXEC_FILE_LOAD),
	uint32(unix.SYS_REBOOT),
	uint32(unix.SYS_SWAPON),
	uint32(unix.SYS_SWAPOFF),
	uint32(unix.SYS_CLOCK_SETTIME),
	uint32(unix.SYS_CLOCK_ADJTIME),
	404, // clock_settime64 (asm-generic number, no x/sys constant here)
	405, // clock_adjtime64 (asm-generic number, no x/sys constant here)
	uint32(unix.SYS_ACCT),
	uint32(unix.SYS_QUOTACTL),
	uint32(unix.SYS_ADD_KEY),
	uint32(unix.SYS_KEYCTL),
	uint32(unix.SYS_REQUEST_KEY),
	uint32(unix.SYS_PTRACE),
	uint32(unix.SYS_PIDFD_GETFD),
	uint32(unix.SYS_PERF_EVENT_OPEN),
	uint32(unix.SYS_BPF),
	uint32(unix.SYS_USERFAULTFD),
	uint32(unix.SYS_IO_URING_SETUP),
	uint32(unix.SYS_IO_URING_ENTER),
	uint32(unix.SYS_IO_URING_REGISTER),
	uint32(unix.SYS_PROCESS_VM_READV),
	uint32(unix.SYS_PROCESS_VM_WRITEV),
	uint32(unix.SYS_OPEN_BY_HANDLE_AT),
	uint32(unix.SYS_FANOTIFY_INIT),
	uint32(unix.SYS_FANOTIFY_MARK),
	uint32(unix.SYS_SYSLOG),
	uint32(unix.SYS_KCMP),
	uint32(unix.SYS_PROCESS_MADVISE),
	uint32(unix.SYS_PROCESS_MRELEASE),
	uint32(unix.SYS_LOOKUP_DCOOKIE),
	uint32(unix.SYS_SETTIMEOFDAY),
	uint32(unix.SYS_ADJTIMEX),
	uint32(unix.SYS_QUOTACTL_FD),
	uint32(unix.SYS_VHANGUP),
}
