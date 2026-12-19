// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package blob

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A corrupt TotalSize that still passes the count bounds (the root
// binds only chunk digests, not TotalSize) must fail OpenBlob early,
// before any bytes are served, by summing the chunk file sizes.
func TestOpenBlobRejectsCorruptTotalSizeEarly(t *testing.T) {
	t.Parallel()
	s, _ := mustOpen(t)
	ctx := context.Background()
	data := makeData(100)
	digest := mustPutBlob(t, s, ctx, data)

	m, err := s.loadManifest(digest)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	// 200 still fits one chunk's bounds, so only the early sum check
	// against the 100-byte chunk file can catch it.
	m.TotalSize = 200
	buf, err := json.Marshal(m) //nolint:errchkjson // Manifest holds only strings and ints
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mp, err := s.manifestPath(digest)
	if err != nil {
		t.Fatalf("manifest path: %v", err)
	}
	writeTestFile(t, mp, buf)

	_, _, err = s.OpenBlob(digest)
	if err == nil {
		t.Fatal("OpenBlob accepted corrupt TotalSize")
	}
	if !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("error = %v, want size mismatch", err)
	}
}

// GetBlobSize runs the same total check as OpenBlob, so a corrupt
// TotalSize reports false instead of a size a later GET would reject.
func TestGetBlobSizeRejectsCorruptTotalSize(t *testing.T) {
	t.Parallel()
	s, _ := mustOpen(t)
	ctx := context.Background()
	data := makeData(100)
	digest := mustPutBlob(t, s, ctx, data)

	if size, ok := s.GetBlobSize(digest); !ok || size != 100 {
		t.Fatalf("GetBlobSize = %d, %v before corruption, want 100, true", size, ok)
	}

	m, err := s.loadManifest(digest)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	// 200 still fits one chunk's bounds, so only the summed chunk
	// sizes (100 on disk) can catch it.
	m.TotalSize = 200
	buf, err := json.Marshal(m) //nolint:errchkjson // Manifest holds only strings and ints
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mp, err := s.manifestPath(digest)
	if err != nil {
		t.Fatalf("manifest path: %v", err)
	}
	writeTestFile(t, mp, buf)

	if size, ok := s.GetBlobSize(digest); ok {
		t.Fatalf("GetBlobSize = %d, true with corrupt TotalSize, want false", size)
	}
	if _, _, err := s.OpenBlob(digest); err == nil {
		t.Fatal("OpenBlob accepted corrupt TotalSize")
	}
}

// A grown tag file resolves to false under the capped read instead of
// loading unbounded bytes.
func TestResolveTagOversizeRejected(t *testing.T) {
	t.Parallel()
	s, _ := mustOpen(t)
	ctx := context.Background()
	digest := mustPutBlob(t, s, ctx, makeData(10))
	if err := s.PutTag("app", "v1", digest); err != nil {
		t.Fatalf("PutTag: %v", err)
	}

	p, err := s.tagPath("app", "v1")
	if err != nil {
		t.Fatalf("tag path: %v", err)
	}
	big := make([]byte, maxTagFileBytes+4096)
	for i := range big {
		big[i] = 'x'
	}
	err = os.WriteFile(p, big, 0o600)
	if err != nil {
		t.Fatalf("overwrite tag: %v", err)
	}
	if _, ok := s.ResolveTag("app", "v1"); ok {
		t.Fatal("oversize tag file resolved to a digest")
	}
}
