// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/podomy/concord/internal/configdir"
)

// timeoutProbeError is a net timeout error that is neither a context
// error nor ECONNREFUSED: the probe proved nothing about the far end.
type timeoutProbeError struct{}

// Error returns the fake timeout message.
func (timeoutProbeError) Error() string { return "dial unix: i/o timeout" }

// Timeout reports this error as a timeout.
func (timeoutProbeError) Timeout() bool { return true }

// Temporary reports this error as temporary.
func (timeoutProbeError) Temporary() bool { return true }

// Only ECONNREFUSED (and a vanished file) prove a socket stale; timeouts
// and permission errors do not, so they must never unlink.
func TestIsStaleSocketProbeErrorClassification(t *testing.T) {
	t.Parallel()

	refused := fmt.Errorf("dial unix socket: %w", syscall.ECONNREFUSED)
	if !isStaleSocketProbeError(refused) {
		t.Fatal("ECONNREFUSED probe error not classified stale")
	}
	missing := fmt.Errorf("dial unix socket: %w", syscall.ENOENT)
	if !isStaleSocketProbeError(missing) {
		t.Fatal("ENOENT probe error not classified stale")
	}
	if isStaleSocketProbeError(timeoutProbeError{}) {
		t.Fatal("timeout probe error classified stale, want fail without unlink")
	}
	denied := fmt.Errorf("dial unix socket: %w", syscall.EACCES)
	if isStaleSocketProbeError(denied) {
		t.Fatal("permission probe error classified stale, want fail without unlink")
	}
	if isStaleSocketProbeError(context.Canceled) {
		t.Fatal("context probe error classified stale, want fail without unlink")
	}
}

// A cancelled context returns its error at once and preserves a live
// socket file and its listener.
func TestCheckStaleSocketCancelledPreservesLive(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "live.sock")
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatalf("listen live socket: %v", err)
	}
	defer func() {
		_ = ln.Close() //nolint:errcheck // test cleanup
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = checkStaleSocket(ctx, socketPath)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("checkStaleSocket cancelled = %v, want context.Canceled", err)
	}
	_, err = os.Stat(socketPath)
	if err != nil {
		t.Fatalf("live socket file removed by cancelled check: %v", err)
	}

	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatalf("live socket no longer connectable after cancelled check: %v", err)
	}
	_ = conn.Close() //nolint:errcheck // probe connection, nothing sent
}

// The default socket path follows the configdir override tier
// (CONCORD_CONFIG_DIR), matching configdir.SocketPath exactly:
// daemon and CLI share that helper, so they cannot disagree.
func TestResolveSocketPathUsesConfigDirOverride(t *testing.T) {
	configdir.Clear()
	t.Cleanup(configdir.Clear)
	root := t.TempDir()
	t.Setenv(configdir.EnvVar, root)

	want, err := configdir.SocketPath()
	if err != nil {
		t.Fatalf("SocketPath: %v", err)
	}
	got, err := resolveSocketPath("")
	if err != nil {
		t.Fatalf("resolveSocketPath: %v", err)
	}
	if got != want {
		t.Fatalf("resolveSocketPath(\"\") = %q, want SocketPath %q", got, want)
	}
}

// A socket file left by a dead listener is refused, classified stale,
// and removed.
func TestCheckStaleSocketRemovesRefused(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "stale.sock")
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatalf("listen stale socket: %v", err)
	}
	err = ln.Close()
	if err != nil {
		t.Fatalf("close stale listener: %v", err)
	}

	err = checkStaleSocket(context.Background(), socketPath)
	if err != nil {
		t.Fatalf("checkStaleSocket over refused socket: %v", err)
	}
	_, err = os.Stat(socketPath)
	if !os.IsNotExist(err) {
		t.Fatalf("stale socket file still present, stat err = %v", err)
	}
}
