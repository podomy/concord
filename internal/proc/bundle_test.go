// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package proc_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/proc"
)

// bundleFixture describes one tar entry for test layers.
type bundleFixture struct {
	name string
	flag byte
	link string
	mode int64
	data []byte
}

// bundleDigest returns a valid digest filled with one hex char.
func bundleDigest(ch string) string {
	return "sha256:" + strings.Repeat(ch, 64)
}

// bundleFlagFor returns the tar type flag, defaulting to regular file.
func bundleFlagFor(f bundleFixture) byte {
	if f.flag == 0 {
		return tar.TypeReg
	}
	return f.flag
}

// bundleModeFor returns the tar mode, defaulting by entry type.
func bundleModeFor(f bundleFixture, flag byte) int64 {
	if f.mode != 0 {
		return f.mode
	}
	if flag == tar.TypeDir {
		return 0o755
	}
	return 0o644
}

// writeBundleFixture writes one fixture entry to the tar writer.
func writeBundleFixture(t *testing.T, tw *tar.Writer, f bundleFixture) {
	t.Helper()
	flag := bundleFlagFor(f)
	hdr := &tar.Header{
		Name:     f.name,
		Mode:     bundleModeFor(f, flag),
		Size:     int64(len(f.data)),
		Typeflag: flag,
		Linkname: f.link,
	}
	err := tw.WriteHeader(hdr)
	if err != nil {
		t.Fatalf("write header: %v", err)
	}
	if len(f.data) == 0 {
		return
	}
	_, err = tw.Write(f.data)
	if err != nil {
		t.Fatalf("write data: %v", err)
	}
}

// buildBundleTar builds a plain tar archive from fixtures.
func buildBundleTar(t *testing.T, fixtures []bundleFixture) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range fixtures {
		writeBundleFixture(t, tw, f)
	}
	err := tw.Close()
	if err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

// buildBundleHugeTar builds a tar whose single file header declares a
// huge size but carries only a small body. The writer close error is
// ignored because the header alone triggers the cap pre-check.
func buildBundleHugeTar(t *testing.T, name string, declared int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{
		Name:     name,
		Mode:     0o644,
		Size:     declared,
		Typeflag: tar.TypeReg,
	}
	err := tw.WriteHeader(hdr)
	if err != nil {
		t.Fatalf("write huge header: %v", err)
	}
	_, _ = tw.Write([]byte("hi")) //nolint:errcheck // short body is intentional for cap test
	return buf.Bytes()
}

// gzipBundleBytes compresses data with gzip.
func gzipBundleBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, err := gz.Write(data)
	if err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	err = gz.Close()
	if err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// bundleOpen returns an open func serving blobs from memory.
func bundleOpen(blobs map[string][]byte) func(string) (io.ReadCloser, int64, error) {
	return func(digest string) (io.ReadCloser, int64, error) {
		data, ok := blobs[digest]
		if !ok {
			return nil, 0, errors.New("blob not found")
		}
		return io.NopCloser(bytes.NewReader(data)), int64(len(data)), nil
	}
}

// assembleSingleFails builds one tar layer from fixtures and runs
// AssembleRootfs, returning the resulting error for fail-closed checks.
func assembleSingleFails(t *testing.T, fixtures []bundleFixture) error {
	t.Helper()
	d1 := bundleDigest("a")
	l1 := buildBundleTar(t, fixtures)
	open := bundleOpen(map[string][]byte{d1: l1})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	return err //nolint:wrapcheck // test helper passes through assemble error for assertions
}

// readBundleFile reads a staged file for assertions.
func readBundleFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test reads a file it just staged
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	return string(data)
}

// TestAssembleRootfsOverwriteOrder checks later layers overwrite earlier files.
func TestAssembleRootfsOverwriteOrder(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	d2 := bundleDigest("b")
	l1 := buildBundleTar(t, []bundleFixture{{name: "a.txt", data: []byte("v1")}})
	l2 := buildBundleTar(t, []bundleFixture{{name: "a.txt", data: []byte("v2")}})
	open := bundleOpen(map[string][]byte{d1: l1, d2: l2})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
		{Digest: d2, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	got := readBundleFile(t, filepath.Join(dest, "a.txt"))
	if got != "v2" {
		t.Fatalf("a.txt = %q, want v2", got)
	}
}

// TestAssembleRootfsGzip checks gzip magic detection extracts gzipped layers.
func TestAssembleRootfsGzip(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("c")
	plain := buildBundleTar(t, []bundleFixture{{name: "a.txt", data: []byte("gzipped")}})
	open := bundleOpen(map[string][]byte{d1: gzipBundleBytes(t, plain)})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err != nil {
		t.Fatalf("assemble gzip: %v", err)
	}
	got := readBundleFile(t, filepath.Join(dest, "a.txt"))
	if got != "gzipped" {
		t.Fatalf("a.txt = %q, want gzipped", got)
	}
}

// TestAssembleRootfsWhiteout checks .wh files remove prior entries.
func TestAssembleRootfsWhiteout(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	d2 := bundleDigest("b")
	l1 := buildBundleTar(t, []bundleFixture{
		{name: "keep.txt", data: []byte("keep")},
		{name: "gone.txt", data: []byte("gone")},
	})
	l2 := buildBundleTar(t, []bundleFixture{
		{name: ".wh.gone.txt", data: []byte{}},
	})
	open := bundleOpen(map[string][]byte{d1: l1, d2: l2})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
		{Digest: d2, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	_, err = os.Stat(filepath.Join(dest, "gone.txt"))
	if err == nil {
		t.Fatal("whiteout victim still present")
	}
	if !os.IsNotExist(err) {
		t.Fatalf("stat victim: %v", err)
	}
	got := readBundleFile(t, filepath.Join(dest, "keep.txt"))
	if got != "keep" {
		t.Fatalf("keep.txt = %q, want keep", got)
	}
}

// TestAssembleRootfsOpaque checks opaque markers clear the directory first.
func TestAssembleRootfsOpaque(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	d2 := bundleDigest("b")
	l1 := buildBundleTar(t, []bundleFixture{
		{name: "dir/", flag: tar.TypeDir},
		{name: "dir/old.txt", data: []byte("old")},
	})
	l2 := buildBundleTar(t, []bundleFixture{
		{name: "dir/.wh..wh..opq", data: []byte{}},
		{name: "dir/new.txt", data: []byte("new")},
	})
	open := bundleOpen(map[string][]byte{d1: l1, d2: l2})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
		{Digest: d2, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	_, err = os.Stat(filepath.Join(dest, "dir", "old.txt"))
	if err == nil {
		t.Fatal("opaque dir still holds old entry")
	}
	if !os.IsNotExist(err) {
		t.Fatalf("stat old: %v", err)
	}
	got := readBundleFile(t, filepath.Join(dest, "dir", "new.txt"))
	if got != "new" {
		t.Fatalf("new.txt = %q, want new", got)
	}
}

// TestAssembleRootfsRejectsAbsolute checks absolute tar names fail closed.
func TestAssembleRootfsRejectsAbsolute(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	l1 := buildBundleTar(t, []bundleFixture{{name: "/evil.txt", data: []byte("x")}})
	open := bundleOpen(map[string][]byte{d1: l1})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err == nil {
		t.Fatal("expected absolute path error, got nil")
	}
	_, statErr := os.Stat(dest)
	if statErr == nil {
		t.Fatal("dest exists after failed publish")
	}
}

// TestAssembleRootfsRejectsDotDot checks parent escapes fail closed.
func TestAssembleRootfsRejectsDotDot(t *testing.T) {
	t.Parallel()
	err := assembleSingleFails(t, []bundleFixture{{name: "../evil.txt", data: []byte("x")}})
	if err == nil {
		t.Fatal("expected parent escape error, got nil")
	}
}

// TestAssembleRootfsRejectsSymlink checks symlinks are refused.
func TestAssembleRootfsRejectsSymlink(t *testing.T) {
	t.Parallel()
	err := assembleSingleFails(t, []bundleFixture{{name: "link", flag: tar.TypeSymlink, link: "/etc/passwd"}})
	if err == nil {
		t.Fatal("expected symlink error, got nil")
	}
}

// TestAssembleRootfsRejectsHardlink checks hardlinks are refused.
func TestAssembleRootfsRejectsHardlink(t *testing.T) {
	t.Parallel()
	err := assembleSingleFails(t, []bundleFixture{
		{name: "orig.txt", data: []byte("x")},
		{name: "hard.txt", flag: tar.TypeLink, link: "orig.txt"},
	})
	if err == nil {
		t.Fatal("expected hardlink error, got nil")
	}
}

// TestAssembleRootfsRejectsCharDevice checks device nodes are refused.
func TestAssembleRootfsRejectsCharDevice(t *testing.T) {
	t.Parallel()
	err := assembleSingleFails(t, []bundleFixture{{name: "devnode", flag: tar.TypeChar, mode: 0o666}})
	if err == nil {
		t.Fatal("expected device error, got nil")
	}
}

// TestAssembleRootfsRejectsSetuid checks setuid bits are refused.
func TestAssembleRootfsRejectsSetuid(t *testing.T) {
	t.Parallel()
	err := assembleSingleFails(t, []bundleFixture{{name: "runbin", mode: 0o4755, data: []byte("x")}})
	if err == nil {
		t.Fatal("expected setuid error, got nil")
	}
}

// TestAssembleRootfsRejectsBadDigest checks digest format is validated.
func TestAssembleRootfsRejectsBadDigest(t *testing.T) {
	t.Parallel()
	open := bundleOpen(map[string][]byte{})
	layers := []proc.BundleLayer{
		{Digest: "not-a-digest", MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err == nil {
		t.Fatal("expected digest error, got nil")
	}
}

// TestAssembleRootfsRejectsZstd checks zstd layers fail closed naming the digest.
func TestAssembleRootfsRejectsZstd(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	open := bundleOpen(map[string][]byte{d1: []byte("x")})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar+zstd"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err == nil {
		t.Fatal("expected zstd error, got nil")
	}
	if !strings.Contains(err.Error(), d1) {
		t.Fatalf("zstd error %q does not name digest %s", err.Error(), d1)
	}
}

// TestAssembleRootfsRejectsUnknownMedia checks unknown types are refused.
func TestAssembleRootfsRejectsUnknownMedia(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	open := bundleOpen(map[string][]byte{d1: []byte("x")})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/json"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err == nil {
		t.Fatal("expected unknown media error, got nil")
	}
}

// TestAssembleRootfsEnforcesCap checks a huge declared size fails on the shared cap.
func TestAssembleRootfsEnforcesCap(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	huge := buildBundleHugeTar(t, "big.bin", (32<<30)+1)
	open := bundleOpen(map[string][]byte{d1: huge})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), open, layers, dest)
	if err == nil {
		t.Fatal("expected cap error, got nil")
	}
	if !strings.Contains(err.Error(), "cap") {
		t.Fatalf("cap error %q missing cap marker", err.Error())
	}
}

// TestAssembleRootfsAtomic checks a failed second publish keeps the live tree.
func TestAssembleRootfsAtomic(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	d2 := bundleDigest("b")
	good := buildBundleTar(t, []bundleFixture{{name: "a.txt", data: []byte("good")}})
	bad := buildBundleTar(t, []bundleFixture{{name: "/evil.txt", data: []byte("x")}})
	openGood := bundleOpen(map[string][]byte{d1: good})
	openBad := bundleOpen(map[string][]byte{d2: bad})
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(context.Background(), openGood, []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}, dest)
	if err != nil {
		t.Fatalf("first assemble: %v", err)
	}
	_, err = proc.AssembleRootfs(context.Background(), openBad, []proc.BundleLayer{
		{Digest: d2, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}, dest)
	if err == nil {
		t.Fatal("expected second assemble error, got nil")
	}
	got := readBundleFile(t, filepath.Join(dest, "a.txt"))
	if got != "good" {
		t.Fatalf("a.txt = %q, want good after failed publish", got)
	}
}

// TestAssembleRootfsCtxCancel checks cancellation aborts between entries.
func TestAssembleRootfsCtxCancel(t *testing.T) {
	t.Parallel()
	d1 := bundleDigest("a")
	l1 := buildBundleTar(t, []bundleFixture{
		{name: "a.txt", data: []byte("a")},
		{name: "b.txt", data: []byte("b")},
	})
	open := bundleOpen(map[string][]byte{d1: l1})
	layers := []proc.BundleLayer{
		{Digest: d1, MediaType: "application/vnd.oci.image.layer.v1.tar"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dest := filepath.Join(t.TempDir(), "rootfs")
	_, err := proc.AssembleRootfs(ctx, open, layers, dest)
	if err == nil {
		t.Fatal("expected cancel error, got nil")
	}
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context") {
		t.Fatalf("cancel error %q missing context marker", err.Error())
	}
}
