// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package registry

import (
	"encoding/json"
	"net/http"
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
