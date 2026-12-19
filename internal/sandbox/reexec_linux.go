// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Re-exec wire protocol markers. The parent replaces the child
// environment with exactly these variables; the payload environment
// travels inside the JSON config, never through the process env, so
// nothing of the host environment reaches the init child.
const (
	markerInit     = "_SANDBOX_INIT"
	markerProbe    = "_SANDBOX_PROBE"
	markerInitFD   = "_SANDBOX_INITFD"
	markerStatusFD = "_SANDBOX_STATUSFD"
)

// Status pipe bytes. The parent reads the status pipe to EOF: the
// EOF happens when the sentinel plus close-on-exec fire at payload
// execve, or when the init reports a failure and exits.
const (
	statusExeced = "\x00"
)

// statusRefusedText and statusFailedText are the one-byte prefixes.
const (
	statusRefusedText = "E"
	statusFailedText  = "A"
)

// rlimitValue is one late rlimit applied by the init child just
// before exec. Resource is a per-arch RLIMIT_* number from this
// binary, so the values are only meaningful within one build.
type rlimitValue struct {
	Resource int    `json:"resource"`
	Cur      uint64 `json:"cur"`
	Max      uint64 `json:"max"`
}

// initConfig is the JSON document streamed to the init child on the
// config pipe. Field set is the whole launch contract.
type initConfig struct {
	WorkDir     string   `json:"workdir"`
	Cmd         string   `json:"cmd"`
	Args        []string `json:"args"`
	Env         []string `json:"env"`
	Root        string   `json:"root"`
	StageRoot   bool     `json:"stage_root"`
	DenyNetwork bool     `json:"deny_network"`
	// HostNetNSInode is the parent process network namespace inode
	// from /proc/self/ns/net, so the init child can fail closed when
	// a DenyNetwork launch still shares the host namespace.
	HostNetNSInode uint64        `json:"host_netns_inode,omitempty"`
	LateRlimits    []rlimitValue `json:"late_rlimits,omitempty"`
	PidsMaxFile    string        `json:"pids_max_file,omitempty"`
	PidsMax        int           `json:"pids_max,omitempty"`
	LastCap        int           `json:"last_cap"`
}

// init is the re-exec takeover. When the marker env is present this
// process is the post-clone init child: runInit composes the sandbox
// world and execs the payload, and never returns. Package init order
// means other packages' initializers may run before this one in the
// child; every initializer in this binary is side-effect free, and
// the hygiene contract is that none may act on host state here.
func init() {
	if os.Getenv(markerInit) == "" {
		return
	}
	runInit()
}

// runInit is the init child entry point. It never returns on the
// marker path: success execs the payload, failure reports on the
// status pipe and exits 127.
func runInit() {
	if os.Getenv(markerProbe) != "" {
		os.Exit(0)
	}
	statusFD, statusOK := fdFromEnv(markerStatusFD)
	cfg, err := readInitConfig()
	if err != nil {
		reportInitFailure(statusFD, statusOK, statusFailedText, err)
	}
	runtime.LockOSThread()
	err = composeInit(cfg)
	if err != nil {
		class := statusFailedText
		refusal, isRefusal := errors.AsType[*composeRefusalError](err)
		if isRefusal && refusal != nil {
			class = statusRefusedText
		}
		reportInitFailure(statusFD, statusOK, class, err)
	}
	execPayload(cfg, statusFD, statusOK)
}

// composeRefusalError marks a compose failure caused by the request
// itself (bad workdir, missing entrypoint) rather than a host
// mechanism failure.
type composeRefusalError struct{ err error }

// Error returns the wrapped refusal reason.
func (e *composeRefusalError) Error() string { return e.err.Error() }

// Unwrap returns the wrapped refusal reason.
func (e *composeRefusalError) Unwrap() error { return e.err }

// fdFromEnv parses a pipe fd number from the marker environment.
func fdFromEnv(name string) (int, bool) {
	text := os.Getenv(name)
	if text == "" {
		return -1, false
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 {
		return -1, false
	}
	return n, true
}

// readInitConfig decodes the JSON config from the config pipe and
// closes the pipe read end before returning, so no config fd can
// reach the payload.
func readInitConfig() (initConfig, error) {
	fd, ok := fdFromEnv(markerInitFD)
	if !ok {
		return initConfig{}, fmt.Errorf("missing %s", markerInitFD)
	}
	f := os.NewFile(uintptr(fd), "sandbox-config")
	defer func() {
		_ = f.Close() //nolint:errcheck // pipe ends here; nothing may inherit it
	}()
	dec := json.NewDecoder(io.LimitReader(f, 16<<20))
	dec.DisallowUnknownFields()
	var cfg initConfig
	err := dec.Decode(&cfg)
	if err != nil {
		return initConfig{}, fmt.Errorf("sandbox: read init config: %w", err)
	}
	return cfg, nil
}

// reportInitFailure tells the parent why composition failed, then
// exits 127. Without a valid status pipe it falls back to stderr in
// the sandbox-init form the hygiene test pins.
func reportInitFailure(fd int, ok bool, class string, err error) {
	if ok {
		msg := class + err.Error()
		_, _ = unix.Write(fd, []byte(msg)) //nolint:errcheck // reporting path; the following exit is the signal
	} else {
		_, _ = fmt.Fprintf(os.Stderr, "sandbox-init: %s\n", err.Error()) //nolint:errcheck // reporting path; exit follows
	}
	os.Exit(127)
}

// execPayload marks the status fd close-on-exec, writes the execed
// sentinel, sweeps stray fds, and execs the payload by path. It
// never returns on success; on exec failure it reports the reason
// after the sentinel and exits 127.
func execPayload(cfg initConfig, statusFD int, statusOK bool) {
	if statusOK {
		_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(statusFD), unix.F_SETFD, uintptr(unix.FD_CLOEXEC))
		if errno != 0 {
			reportInitFailure(statusFD, true, statusFailedText, fmt.Errorf("sandbox: set status cloexec: %w", errno))
		}
	}
	sweepStrayFDs(statusFD)
	if statusOK {
		_, err := unix.Write(statusFD, []byte(statusExeced))
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "sandbox-init: write status: %s\n", err.Error()) //nolint:errcheck // reporting path; exit follows
			os.Exit(127)
		}
	}
	argv := append([]string{cfg.Cmd}, cfg.Args...)
	err := syscall.Exec(cfg.Cmd, argv, cfg.Env) //nolint:gosec // execing the configured payload is the purpose of the init child
	if statusOK {
		_, _ = unix.Write(statusFD, []byte(statusRefusedText+err.Error())) //nolint:errcheck // reporting path; exit follows
	} else {
		_, _ = fmt.Fprintf(os.Stderr, "sandbox-init: %s\n", err.Error()) //nolint:errcheck // reporting path; exit follows
	}
	os.Exit(127)
}

// sweepStrayFDs closes descriptors that lack FD_CLOEXEC so no
// daemon fd with close-on-exec cleared can reach the payload. Fds
// 0, 1, 2 (payload stdio) and the status fd are preserved. Runtime
// fds (epoll, eventfd) are all close-on-exec and are deliberately
// left alone: the Go runtime still needs them alive until execve,
// and execve closes them itself. Closing them here instead crashes
// the init child on the next GC (netpoll EBADF) before exec.
func sweepStrayFDs(statusFD int) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, entry := range entries {
		n, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || n <= 2 || n == statusFD {
			continue
		}
		flags, err := unix.FcntlInt(uintptr(n), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			continue
		}
		_ = unix.Close(n) //nolint:errcheck // best-effort fd sweep; enumeration is the mechanism
	}
}
