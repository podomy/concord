// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
)

// lastCapCache holds the one-time capability probe result.
var lastCapCache struct {
	sync.Once
	value int
	err   error
}

// probeLastCap returns the highest supported capability bit,
// probing the kernel once per process by reading the bounding set
// upward until EINVAL. The result travels in the init config so the
// init child does not re-probe on every launch.
func probeLastCap() int {
	lastCapCache.Do(func() {
		lastCapCache.value, lastCapCache.err = probeLastCapOnce()
	})
	if lastCapCache.err != nil {
		return 63
	}
	return lastCapCache.value
}

// probeLastCapOnce performs the single bounding-set probe.
func probeLastCapOnce() (int, error) {
	for c := range 64 {
		_, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			if c > 0 && errors.Is(err, unix.EINVAL) {
				return c - 1, nil
			}
			return 0, fmt.Errorf("sandbox: probe last cap: %w", err)
		}
	}
	return 63, nil
}

// dropAllCapabilities empties every capability set of the calling
// thread: each bounding bit up to lastCap, then permitted, effective
// and inheritable via a zeroed capset, then the ambient set. The
// caller must already hold the OS thread lock; capability state is
// per-thread and only the execing thread's state reaches the payload.
func dropAllCapabilities(lastCap int) error {
	if lastCap < 0 {
		lastCap = 63
	}
	if lastCap > 63 {
		lastCap = 63
	}
	for v := 0; v <= lastCap; v++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(v), 0, 0, 0)
		if err != nil {
			return fmt.Errorf("sandbox: cap drop bounding %d: %w", v, err)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	err := unix.Capset(&hdr, &data[0])
	if err != nil {
		return fmt.Errorf("sandbox: cap drop capset: %w", err)
	}
	err = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("sandbox: cap drop ambient: %w", err)
	}
	return nil
}
