// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Offsets of fields in struct seccomp_data passed to the filter program.
const (
	seccompDataNrOffset    uint32 = 0
	seccompDataArchOffset  uint32 = 4
	seccompDataArgs0Offset uint32 = 16
)

// x32ABIbit is the __X32_SYSCALL_BIT flag (0x40000000). On amd64 a syscall
// number with this bit set selects the x32 compatibility table, whose
// numbers alias the native table after masking. Such calls are killed
// before any number comparison so they cannot bypass the deny list.
const x32ABIbit uint32 = 0x40000000

// personalityQueryValue is the personality(2) "get current personality"
// argument (all bits set, 0xffffffff). A query changes nothing, so it is
// allowed before the dangerous-mask check in the filter.
const personalityQueryValue uint32 = 0xffffffff

// personalityDangerMask collects the personality(2) argument bits that
// must be denied: READ_IMPLIES_EXEC (0x0400000, makes unreadable allocations
// executable), ADDR_NO_RANDOMIZE (0x0040000, disables ASLR),
// ADDR_COMPAT_LAYOUT (0x0200000, compat address layout weakening ASLR)
// and PER_LINUX32 (0x8, selects the 32-bit execution domain).
const personalityDangerMask uint32 = 0x0400000 | 0x0040000 | 0x0200000 | 0x8

// Classic BPF jump opcodes used by the filter.
const (
	bpfJumpEq  uint16 = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bpfJumpSet uint16 = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
)

// seccompSupported reports whether this build architecture has a known
// native audit architecture. It is true on amd64, arm64, arm and riscv64.
func seccompSupported() bool {
	return auditArchNative() != 0
}

// auditArchNative returns the AUDIT_ARCH_* value for the native architecture
// of this build, or 0 when the architecture is unsupported.
func auditArchNative() uint32 {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64
	case "arm":
		return unix.AUDIT_ARCH_ARM
	case "riscv64":
		return unix.AUDIT_ARCH_RISCV64
	default:
		return 0
	}
}

// seccompLabel identifies a jump target inside the filter program.
type seccompLabel int

const (
	labelArchOK seccompLabel = iota
	labelPersonality
	labelKill
	labelEPerm
	labelAllow
)

// seccompFixup records a jump instruction whose true-branch offset must be
// patched once its target label is known.
type seccompFixup struct {
	insn  int
	label seccompLabel
}

// seccompBuilder accumulates classic BPF instructions and patches forward
// jump offsets by label. Every jump in the program targets a label placed
// later in the program, with the false branch falling through (offset 0).
type seccompBuilder struct {
	filter []unix.SockFilter
	labels map[seccompLabel]int
	fixups []seccompFixup
	err    error
}

// newSeccompBuilder returns an empty filter builder.
func newSeccompBuilder() *seccompBuilder {
	return &seccompBuilder{labels: make(map[seccompLabel]int)}
}

// emit appends one instruction to the program under construction.
func (b *seccompBuilder) emit(insn unix.SockFilter) {
	b.filter = append(b.filter, insn)
}

// mark binds label to the index of the next instruction emitted. A duplicate
// mark is recorded and reported by patch.
func (b *seccompBuilder) mark(label seccompLabel) {
	if b.err != nil {
		return
	}
	_, exists := b.labels[label]
	if exists {
		b.err = fmt.Errorf("duplicate label %d", int(label))
		return
	}
	b.labels[label] = len(b.filter)
}

// jump emits a conditional jump on the accumulator that branches to label
// when the condition holds and falls through otherwise. The true-branch
// offset is patched by patch.
func (b *seccompBuilder) jump(code uint16, k uint32, label seccompLabel) {
	idx := len(b.filter)
	b.emit(unix.SockFilter{Code: code, K: k})
	b.fixups = append(b.fixups, seccompFixup{insn: idx, label: label})
}

// patch resolves every recorded jump offset. It returns an error when a
// label is missing, duplicated, or more than 255 instructions ahead, since
// classic BPF jump offsets are unsigned bytes.
func (b *seccompBuilder) patch() error {
	if b.err != nil {
		return b.err
	}
	for _, fixup := range b.fixups {
		target, ok := b.labels[fixup.label]
		if !ok {
			return fmt.Errorf("undefined label %d", int(fixup.label))
		}
		offset := target - fixup.insn - 1
		if offset < 0 || offset > 255 {
			return fmt.Errorf("jump offset %d for label %d out of range 0..255", offset, int(fixup.label))
		}
		b.filter[fixup.insn].Jt = uint8(offset)
	}
	return nil
}

// sockLoadAbs builds an instruction loading a 32-bit word from offset in
// seccomp_data into the accumulator.
func sockLoadAbs(offset uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
}

// sockRet builds an instruction returning value from the filter.
func sockRet(value uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: value}
}

// buildSeccompFilter assembles the sandbox seccomp program as one classic
// BPF filter. The program flow is: verify the audit architecture (kill the
// process on mismatch), reject x32 numbers on amd64 (kill), dispatch
// personality to an argument check (query allowed, dangerous bits denied
// with EPERM), deny each number in denySyscalls with EPERM, and allow
// everything else. It returns an error on an unsupported architecture or
// when any jump offset exceeds 255.
func buildSeccompFilter() ([]unix.SockFilter, error) {
	if !seccompSupported() {
		return nil, fmt.Errorf("sandbox: seccomp: unsupported architecture %q", runtime.GOARCH)
	}
	b := newSeccompBuilder()
	b.emit(sockLoadAbs(seccompDataArchOffset))
	b.jump(bpfJumpEq, auditArchNative(), labelArchOK)
	b.emit(sockRet(uint32(unix.SECCOMP_RET_KILL_PROCESS)))
	b.mark(labelArchOK)
	if runtime.GOARCH == "amd64" {
		b.emit(sockLoadAbs(seccompDataNrOffset))
		b.jump(bpfJumpSet, x32ABIbit, labelKill)
	}
	b.emit(sockLoadAbs(seccompDataNrOffset))
	b.jump(bpfJumpEq, uint32(unix.SYS_PERSONALITY), labelPersonality)
	for _, nr := range denySyscalls {
		b.jump(bpfJumpEq, nr, labelEPerm)
	}
	b.emit(sockRet(uint32(unix.SECCOMP_RET_ALLOW)))
	b.mark(labelPersonality)
	b.emit(sockLoadAbs(seccompDataArgs0Offset))
	b.jump(bpfJumpEq, personalityQueryValue, labelAllow)
	b.jump(bpfJumpSet, personalityDangerMask, labelEPerm)
	b.mark(labelAllow)
	b.emit(sockRet(uint32(unix.SECCOMP_RET_ALLOW)))
	b.mark(labelKill)
	b.emit(sockRet(uint32(unix.SECCOMP_RET_KILL_PROCESS)))
	b.mark(labelEPerm)
	b.emit(sockRet(uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)))
	err := b.patch()
	if err != nil {
		return nil, fmt.Errorf("sandbox: seccomp: build filter: %w", err)
	}
	return b.filter, nil
}

// installSeccompFilter installs filter for the whole process with TSYNC so
// every thread is filtered atomically. The calling thread is locked to the
// OS thread for the duration. A TSYNC partial-synchronisation return (a
// thread ID with no errno) is treated as failure.
func installSeccompFilter(filter []unix.SockFilter) error {
	if len(filter) == 0 {
		return errors.New("sandbox: seccomp: install filter: empty filter") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if len(filter) > 65535 {
		return fmt.Errorf("sandbox: seccomp: install filter: filter too long (%d instructions)", len(filter))
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("sandbox: seccomp: install filter: prctl PR_SET_NO_NEW_PRIVS: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}                                                                          //nolint:gosec // length checked above against the uint16 bound
	ret, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))) //nolint:gosec // seccomp installs by pointer to the kernel program struct
	if errno != 0 {
		return fmt.Errorf("sandbox: seccomp: install filter: %w", errno)
	}
	if ret != 0 {
		return fmt.Errorf("sandbox: seccomp: install filter: TSYNC partial sync, returned %d", ret)
	}
	return nil
}

// seccompKillAvailable reports whether the kernel supports the
// SECCOMP_RET_KILL_PROCESS action. Note that unix.SECCOMP_GET_ACTION_AVAIL
// is 0x2 in golang.org/x/sys v0.48.0; 0x3 is SECCOMP_GET_NOTIF_SIZES.
func seccompKillAvailable() bool {
	action := uint32(unix.SECCOMP_RET_KILL_PROCESS)
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action))) //nolint:gosec // action probe passes a pointer to one vetted word
	return errno == 0
}
