// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package proc

import "syscall"

// hostProcAttr has no parent-death signal to set on this platform.
func hostProcAttr() *syscall.SysProcAttr {
	return nil
}
