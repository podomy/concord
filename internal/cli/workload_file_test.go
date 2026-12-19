// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podomy/concord/internal/registry"
)

// An oversize local file is rejected by stat before any read: the
// sparse fixture exceeds the blob cap in metadata alone, and the nil
// artifact client proves no push (or read-to-push) was attempted.
func TestPushFileFlagRejectsOversizeByStat(t *testing.T) {
	t.Parallel()

	local := filepath.Join(t.TempDir(), "big.bin")
	f, err := os.Create(local) //nolint:gosec // test creates a sparse fixture under TempDir
	if err != nil {
		t.Fatalf("create sparse fixture: %v", err)
	}
	err = f.Truncate(int64(registry.MaxBlobBytes) + 1)
	if err != nil {
		t.Fatalf("truncate sparse fixture: %v", err)
	}
	err = f.Close()
	if err != nil {
		t.Fatalf("close sparse fixture: %v", err)
	}

	_, err = pushFileFlag(context.Background(), nil, "/big.bin="+local)
	if err == nil {
		t.Fatal("oversize --file accepted, want cap rejection")
	}
	if !strings.Contains(err.Error(), "blob cap") {
		t.Fatalf("error = %q, want blob cap rejection", err)
	}
}

// pushFileFlagWithin runs one push and fails the test if it does not
// return within the bound, so a FIFO or infinite-device regression
// hangs the assertion instead of the whole suite.
func pushFileFlagWithin(t *testing.T, flag string) error {
	t.Helper()

	done := make(chan error, 1)
	go func() {
		_, err := pushFileFlag(context.Background(), nil, flag)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("pushFileFlag(%q) did not return within 5s", flag)
		return nil
	}
}

// /dev/zero is an infinite device: its stat size is zero, so a size
// check alone passes it and the read never ends. Only a regular file
// may be pushed, and the nil client proves no push was attempted.
func TestPushFileFlagRejectsDevZero(t *testing.T) {
	t.Parallel()

	err := pushFileFlagWithin(t, "/zero=/dev/zero")
	if err == nil {
		t.Fatal("pushFileFlag accepted /dev/zero, want not-a-regular-file rejection")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("error = %q, want not a regular file rejection", err)
	}
}

// A FIFO with no writer blocks a plain open forever. The pre-open stat
// (plus a non-blocking open) rejects it as not a regular file instead.
func TestPushFileFlagRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	local := filepath.Join(t.TempDir(), "pipe")
	err := syscall.Mkfifo(local, 0o600)
	if err != nil {
		t.Fatalf("mkfifo fixture: %v", err)
	}

	err = pushFileFlagWithin(t, "/pipe="+local)
	if err == nil {
		t.Fatal("pushFileFlag accepted a FIFO, want not-a-regular-file rejection")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("error = %q, want not a regular file rejection", err)
	}
}

// A directory stats cleanly and reads as empty on some paths; it is
// not a regular file and must be rejected like any other non-file.
func TestPushFileFlagRejectsDirectory(t *testing.T) {
	t.Parallel()

	err := pushFileFlagWithin(t, "/dir="+t.TempDir())
	if err == nil {
		t.Fatal("pushFileFlag accepted a directory, want not-a-regular-file rejection")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("error = %q, want not a regular file rejection", err)
	}
}

// Flag shapes split without network: modes parse as octal, bad shapes
// fail before any push.
func TestParseFileFlag(t *testing.T) {
	t.Parallel()

	staged, local, mode, err := parseFileFlag("/etc/app/c.yaml=/tmp/c.yaml:0644")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if staged != "/etc/app/c.yaml" || local != "/tmp/c.yaml" || mode != 0o644 {
		t.Fatalf("got %q %q %o", staged, local, mode)
	}

	if _, _, mode, err := parseFileFlag("/x=/y"); err != nil || mode != 0 {
		t.Fatalf("default mode = %o, %v", mode, err)
	}

	for _, flag := range []string{"noequals", "=nonempty", "staged=", "/x=/y:9999", "/x=/y:notoctal", "/x=/y:07777"} {
		if _, _, _, err := parseFileFlag(flag); err == nil {
			t.Errorf("parseFileFlag(%q) = nil, want error", flag)
		}
	}
}
