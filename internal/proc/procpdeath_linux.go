// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package proc

import "syscall"

// hostProcAttr ties host workload lifetime to the daemon process:
// if the daemon dies, the kernel kills the workload instead of
// orphaning it for a restarted daemon to duplicate.
func hostProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
