// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package registry

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/blob"
)

// buildRegistryManifest encodes an image manifest for registry tests.
func buildRegistryManifest(t *testing.T, config blob.Descriptor, layers []blob.Descriptor) []byte {
	t.Helper()
	m := blob.ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config:        config,
		Layers:        layers,
	}
	raw, err := json.Marshal(m) //nolint:errchkjson // ImageManifest holds only strings and ints
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

// TestImageManifestMissingBlobsFails covers PUT with unknown references.
func TestImageManifestMissingBlobsFails(t *testing.T) {
	reg := newTestRegistry(t)
	repo := "testrepo/oci-missing"
	missingConfig := "sha256:" + strings.Repeat("1", 64)
	missingLayer := "sha256:" + strings.Repeat("2", 64)
	raw := buildRegistryManifest(t, blob.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    missingConfig,
		Size:      2,
	}, []blob.Descriptor{
		{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    missingLayer,
			Size:      10,
		},
	})
	rec := serve(t, reg, http.MethodPut, "/v2/"+repo+"/manifests/latest", raw)
	requireCode(t, rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "MANIFEST_INVALID") {
		t.Fatalf("body = %s, want MANIFEST_INVALID", rec.Body.String())
	}
}

// TestImageManifestWithStoredBlobsSucceeds covers PUT with present blobs.
func TestImageManifestWithStoredBlobsSucceeds(t *testing.T) {
	reg := newTestRegistry(t)
	repo := "testrepo/oci-present"
	ctx := t.Context()
	configBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	configDigest := digestOf(configBytes)
	err := reg.store.PutRaw(ctx, configDigest, configBytes)
	if err != nil {
		t.Fatalf("put config: %v", err)
	}
	layerBytes := []byte("test layer bytes for oci manifest")
	layerDigest, err := reg.store.PutBlob(ctx, layerBytes)
	if err != nil {
		t.Fatalf("put layer: %v", err)
	}
	layerSize, ok := reg.store.GetBlobSize(layerDigest)
	if !ok {
		t.Fatalf("missing layer size for %s", layerDigest)
	}
	raw := buildRegistryManifest(t, blob.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    configDigest,
		Size:      int64(len(configBytes)),
	}, []blob.Descriptor{
		{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    layerDigest,
			Size:      layerSize,
		},
	})
	rec := serve(t, reg, http.MethodPut, "/v2/"+repo+"/manifests/latest", raw)
	requireCode(t, rec, http.StatusCreated)
	rec = serve(t, reg, http.MethodGet, "/v2/"+repo+"/manifests/latest", nil)
	requireCode(t, rec, http.StatusOK)
}

// storeImageBlobs stores a config and one layer and reports their digests.
func storeImageBlobs(t *testing.T, reg *Registry, configBytes, layerBytes []byte) (string, string) {
	t.Helper()
	configDigest := digestOf(configBytes)
	err := reg.store.PutRaw(t.Context(), configDigest, configBytes)
	if err != nil {
		t.Fatalf("put config: %v", err)
	}
	layerDigest, err := reg.store.PutBlob(t.Context(), layerBytes)
	if err != nil {
		t.Fatalf("put layer: %v", err)
	}
	return configDigest, layerDigest
}

// TestImageManifestLyingSizesFail covers PUT with declared sizes that
// differ from stored bytes: a lying layer and a zero-size layer over
// real bytes both fail closed 400.
func TestImageManifestLyingSizesFail(t *testing.T) {
	configBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	layerBytes := []byte("real layer bytes")
	for _, tc := range []struct {
		name       string
		configSize int
		layerSize  int
	}{
		{name: "layer lie", configSize: len(configBytes), layerSize: len(layerBytes) + 10},
		{name: "zero-size layer", configSize: len(configBytes), layerSize: 0},
		{name: "config lie", configSize: len(configBytes) + 1, layerSize: len(layerBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newTestRegistry(t)
			configDigest, layerDigest := storeImageBlobs(t, reg, configBytes, layerBytes)
			raw := buildRegistryManifest(t, blob.Descriptor{
				MediaType: "application/vnd.oci.image.config.v1+json",
				Digest:    configDigest,
				Size:      int64(tc.configSize),
			}, []blob.Descriptor{
				{
					MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
					Digest:    layerDigest,
					Size:      int64(tc.layerSize),
				},
			})
			rec := serve(t, reg, http.MethodPut, "/v2/testrepo/oci-lie/manifests/latest", raw)
			requireCode(t, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), "MANIFEST_INVALID") {
				t.Fatalf("body = %s, want MANIFEST_INVALID", rec.Body.String())
			}
		})
	}
}

// TestImageManifestCorruptConfigFails covers PUT with a config whose
// stored bytes no longer hash to the digest: the bounded verified
// read fails closed 400 even though the size still matches.
func TestImageManifestCorruptConfigFails(t *testing.T) {
	reg := newTestRegistry(t)
	configBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	layerBytes := []byte("real layer bytes")
	configDigest, layerDigest := storeImageBlobs(t, reg, configBytes, layerBytes)
	dest, ok := rawBlobPath(reg.storeDirFor(), configDigest)
	if !ok {
		t.Fatal("no raw path for stored config")
	}
	corrupt := append([]byte(nil), configBytes...)
	corrupt[len(corrupt)-2] ^= 0xff
	if err := os.WriteFile(dest, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	layerSize, ok := reg.store.GetBlobSize(layerDigest)
	if !ok {
		t.Fatal("missing layer size")
	}
	raw := buildRegistryManifest(t, blob.Descriptor{
		MediaType: "application/vnd.oci.image.config.v1+json",
		Digest:    configDigest,
		Size:      int64(len(configBytes)),
	}, []blob.Descriptor{
		{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    layerDigest,
			Size:      layerSize,
		},
	})
	rec := serve(t, reg, http.MethodPut, "/v2/testrepo/oci-corrupt/manifests/latest", raw)
	requireCode(t, rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "MANIFEST_INVALID") {
		t.Fatalf("body = %s, want MANIFEST_INVALID", rec.Body.String())
	}
}
