// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/blob"
)

// The blob client transport bounds connection stalls (dial, TLS
// handshake, response headers) so a silent peer fails in seconds,
// while the client itself carries no overall timeout that would
// abort a healthy large-blob stream mid-body. Concord's
// cross-host auth-strip redirect guard stays wired. Field asserts
// only: a slow-header timing test would burn 11s of suite time to
// re-prove the stdlib honors ResponseHeaderTimeout.
func TestNewBlobClientBoundedTransport(t *testing.T) {
	t.Parallel()

	client := NewBlobClient()
	if client.http.Timeout != 0 {
		t.Fatalf("client timeout = %v, want 0 (no overall cap on streamed blobs)", client.http.Timeout)
	}
	if client.http.CheckRedirect == nil {
		t.Fatal("check redirect is nil, want the auth-strip guard")
	}
	tr, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.http.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("transport proxy is nil, want ProxyFromEnvironment")
	}
	if tr.DialContext == nil {
		t.Fatal("transport dial context is nil, want the 5s dialer")
	}
	if tr.TLSHandshakeTimeout != 5*time.Second {
		t.Fatalf("TLS handshake timeout = %v, want 5s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != 10*time.Second {
		t.Fatalf("response header timeout = %v, want 10s", tr.ResponseHeaderTimeout)
	}
	if tr.MaxIdleConns != 100 {
		t.Fatalf("max idle conns = %d, want 100", tr.MaxIdleConns)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Fatalf("idle conn timeout = %v, want 90s", tr.IdleConnTimeout)
	}
	if tr.ExpectContinueTimeout != 1*time.Second {
		t.Fatalf("expect continue timeout = %v, want 1s", tr.ExpectContinueTimeout)
	}
}

// blobFetchContext keeps the 30s cap for small fetches. Whole-blob
// fetches get the 10m internal ceiling only when the caller's
// context carries no deadline; a caller deadline (a 30s tick) stays
// authoritative and is inherited unchanged.
func TestBlobFetchContextLargeDeadline(t *testing.T) {
	t.Parallel()

	largeCtx, largeCancel := blobFetchContext(context.Background(), maxBlobFetchBytes)
	defer largeCancel()
	deadline, ok := largeCtx.Deadline()
	if !ok {
		t.Fatal("large fetch on a deadline-free context has no deadline, want the 10m ceiling")
	}
	until := time.Until(deadline)
	if until <= 9*time.Minute || until > blobLargeFetchTimeout {
		t.Fatalf("large fetch deadline in %v, want about 10m", until)
	}

	parentDeadline := time.Now().Add(30 * time.Second)
	parent, parentCancel := context.WithDeadline(context.Background(), parentDeadline)
	defer parentCancel()
	tickedCtx, tickedCancel := blobFetchContext(parent, maxBlobFetchBytes)
	defer tickedCancel()
	deadline, ok = tickedCtx.Deadline()
	if !ok {
		t.Fatal("large fetch under a tick context has no deadline, want the caller's deadline")
	}
	if !deadline.Equal(parentDeadline) {
		t.Fatalf("large fetch deadline = %v, want the caller deadline %v (earliest wins)", deadline, parentDeadline)
	}

	smallCtx, smallCancel := blobFetchContext(context.Background(), 1<<20)
	defer smallCancel()
	deadline, ok = smallCtx.Deadline()
	if !ok {
		t.Fatal("small fetch has no deadline, want the 30s cap")
	}
	until = time.Until(deadline)
	if until <= 25*time.Second || until > 30*time.Second {
		t.Fatalf("small fetch deadline in %v, want about 30s", until)
	}
}

// Digests outside strict sha256 hex form never reach a URL or store.
func TestValidBlobDigest(t *testing.T) {
	t.Parallel()

	good := "sha256:" + strings.Repeat("a", 64)
	bad := []string{
		"",
		"sha256:short",
		"sha256:" + strings.Repeat("z", 64),
		"sha256:" + strings.Repeat("A", 64),
		"md5:" + strings.Repeat("a", 32),
		"sha256:" + strings.Repeat("a", 63) + " ",
		"../sha256:" + strings.Repeat("a", 64),
	}
	if !ValidBlobDigest(good) {
		t.Fatalf("ValidBlobDigest(%q) false", good)
	}
	for _, digest := range bad {
		if ValidBlobDigest(digest) {
			t.Fatalf("ValidBlobDigest(%q) true", digest)
		}
	}
}

// The peer base URL pins the registry port to the underlay IP: the
// gossip port must never appear here.
func TestPeerRegistryBase(t *testing.T) {
	t.Parallel()

	addr := netip.MustParseAddr("192.168.1.20")
	if got := PeerRegistryBase(addr, 8444); got != "http://192.168.1.20:8444/v2" {
		t.Fatalf("base = %q", got)
	}
	if got := PeerRegistryBase(netip.Addr{}, 8444); got != "" {
		t.Fatalf("invalid addr base = %q", got)
	}
	for _, port := range []int{0, -1, 65536} {
		if got := PeerRegistryBase(addr, port); got != "" {
			t.Fatalf("port %d base = %q", port, got)
		}
	}
}

// Manifests validate version, chunk size, digest shape, and root
// binding against the blob contract.
func TestParseBlobManifest(t *testing.T) {
	t.Parallel()

	chunks, m := blob.Split([]byte("manifest-test-payload"))
	raw, dm, err := ManifestBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBlobManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Root != m.Root || len(parsed.Chunks) != len(chunks) {
		t.Fatalf("parsed = %+v", parsed)
	}
	if dm == "" {
		t.Fatalf("empty manifest digest")
	}

	mutants := []func(*BlobManifest){
		func(m *BlobManifest) { m.Version = 2 },
		func(m *BlobManifest) { m.ChunkSize++ },
		func(m *BlobManifest) { m.Root = "sha256:" + strings.Repeat("0", 64) },
		func(m *BlobManifest) { m.Chunks = append(m.Chunks, "sha256:"+strings.Repeat("0", 64)) },
		func(m *BlobManifest) { m.TotalSize = -1 },
	}
	for i, mutate := range mutants {
		dup := m
		mutate(&dup)
		mutRaw, err := json.Marshal(dup) //nolint:errchkjson // struct encoding never fails, fallible path covered elsewhere
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseBlobManifest(mutRaw); err == nil {
			t.Fatalf("mutant %d accepted", i)
		}
	}
	if _, err := ParseBlobManifest([]byte("{invalid")); err == nil {
		t.Fatalf("garbage manifest accepted")
	}
}

// BlobRoot recomputes the same root the blob package binds.
func TestBlobRootMatchesSplit(t *testing.T) {
	t.Parallel()

	chunks, m := blob.Split(make([]byte, 3*blob.ChunkSize+10))
	if len(chunks) != 4 {
		t.Fatalf("chunks = %d, want 4", len(chunks))
	}
	root, err := BlobRoot(m.Chunks)
	if err != nil {
		t.Fatal(err)
	}
	if root != m.Root {
		t.Fatalf("root = %s, want %s", root, m.Root)
	}
	if _, err := BlobRoot([]string{"bogus"}); err == nil {
		t.Fatalf("bogus chunk accepted")
	}
}
