// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux && !amd64 && !arm64 && !arm

package sandbox

import "runtime"

// denySyscalls holds the denied syscall numbers for riscv64 and is nil on
// every other architecture covered by this file. riscv64 is grouped here
// because the _arm64 filename suffix restricts deny_linux_arm64.go to
// arm64 even under a wider build tag, so no file could define the riscv64
// list alongside the arm64 constants. The riscv64 numbers below are the
// generic numbers, identical to the arm64 constants in
// deny_linux_arm64.go; literals are used so this file still compiles on
// architectures lacking some SYS_* constants (for example SYS_KEXEC_FILE_LOAD
// on 386 and mips). seccompSupported reports false on the non-riscv64
// architectures here and buildSeccompFilter returns an error there.
var denySyscalls = riscv64DenySyscalls()

// riscv64DenySyscalls returns the denied numbers on riscv64 (including the
// asm-generic 404 clock_settime64 and 405 clock_adjtime64, which have no
// x/sys constants on 64-bit architectures) and nil elsewhere.
func riscv64DenySyscalls() []uint32 {
	if runtime.GOARCH != "riscv64" {
		return nil
	}
	return []uint32{
		40,  // SYS_MOUNT
		39,  // SYS_UMOUNT2
		442, // SYS_MOUNT_SETATTR
		428, // SYS_OPEN_TREE
		467, // SYS_OPEN_TREE_ATTR
		429, // SYS_MOVE_MOUNT
		430, // SYS_FSOPEN
		431, // SYS_FSCONFIG
		432, // SYS_FSMOUNT
		433, // SYS_FSPICK
		41,  // SYS_PIVOT_ROOT
		51,  // SYS_CHROOT
		97,  // SYS_UNSHARE
		268, // SYS_SETNS
		161, // SYS_SETHOSTNAME
		162, // SYS_SETDOMAINNAME
		105, // SYS_INIT_MODULE
		273, // SYS_FINIT_MODULE
		106, // SYS_DELETE_MODULE
		104, // SYS_KEXEC_LOAD
		294, // SYS_KEXEC_FILE_LOAD
		142, // SYS_REBOOT
		224, // SYS_SWAPON
		225, // SYS_SWAPOFF
		112, // SYS_CLOCK_SETTIME
		266, // SYS_CLOCK_ADJTIME
		404, // clock_settime64 (asm-generic number, no x/sys constant here)
		405, // clock_adjtime64 (asm-generic number, no x/sys constant here)
		89,  // SYS_ACCT
		60,  // SYS_QUOTACTL
		217, // SYS_ADD_KEY
		219, // SYS_KEYCTL
		218, // SYS_REQUEST_KEY
		117, // SYS_PTRACE
		438, // SYS_PIDFD_GETFD
		241, // SYS_PERF_EVENT_OPEN
		280, // SYS_BPF
		282, // SYS_USERFAULTFD
		425, // SYS_IO_URING_SETUP
		426, // SYS_IO_URING_ENTER
		427, // SYS_IO_URING_REGISTER
		270, // SYS_PROCESS_VM_READV
		271, // SYS_PROCESS_VM_WRITEV
		265, // SYS_OPEN_BY_HANDLE_AT
		262, // SYS_FANOTIFY_INIT
		263, // SYS_FANOTIFY_MARK
		116, // SYS_SYSLOG
		272, // SYS_KCMP
		440, // SYS_PROCESS_MADVISE
		448, // SYS_PROCESS_MRELEASE
		18,  // SYS_LOOKUP_DCOOKIE
		170, // SYS_SETTIMEOFDAY
		171, // SYS_ADJTIMEX
		443, // SYS_QUOTACTL_FD
		58,  // SYS_VHANGUP
	}
}
