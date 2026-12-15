// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package blob

import (
	"encoding/json"
	"strings"
	"testing"
)

// fixedDigests returns distinct valid digests for tests.
func fixedDigests(t *testing.T) (string, string) {
	t.Helper()
	cfg := "sha256:" + strings.Repeat("a", 64)
	l1 := "sha256:" + strings.Repeat("b", 64)
	return cfg, l1
}

// validOCIManifest returns a minimal valid OCI image manifest.
func validOCIManifest(t *testing.T) ImageManifest {
	t.Helper()
	cfg, l1 := fixedDigests(t)
	return ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config: Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cfg,
			Size:      2,
		},
		Layers: []Descriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
				Digest:    l1,
				Size:      100,
			},
		},
	}
}

// validDockerManifest returns a minimal valid docker image manifest.
func validDockerManifest(t *testing.T) ImageManifest {
	t.Helper()
	cfg, l1 := fixedDigests(t)
	return ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.docker.distribution.manifest.v2+json",
		Config: Descriptor{
			MediaType: "application/vnd.docker.container.image.v1+json",
			Digest:    cfg,
			Size:      2,
		},
		Layers: []Descriptor{
			{
				MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip",
				Digest:    l1,
				Size:      100,
			},
		},
	}
}

// mustMarshalManifest encodes a manifest or fails the test.
func mustMarshalManifest(t *testing.T, m ImageManifest) []byte {
	t.Helper()
	raw, err := json.Marshal(m) //nolint:errchkjson // ImageManifest holds only strings and ints
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

// checkValidateOK fails when raw does not validate.
func checkValidateOK(t *testing.T, raw []byte) ImageManifest {
	t.Helper()
	m, err := ValidateImageManifest(raw, MaxImageBytes)
	if err != nil {
		t.Fatalf("ValidateImageManifest: %v", err)
	}
	return m
}

// checkValidateFails fails when raw validates.
func checkValidateFails(t *testing.T, raw []byte) {
	t.Helper()
	_, err := ValidateImageManifest(raw, MaxImageBytes)
	if err == nil {
		t.Fatalf("expected validation error for %s", string(raw))
	}
}

// TestIsImageManifestJSON covers true and false detection cases.
func TestIsImageManifestJSON(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"schema only", `{"schemaVersion":2}`, false},
		{"manifest media only", `{"mediaType":"application/vnd.oci.image.manifest.v1+json"}`, false},
		{"both", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`, true},
		{"docker manifest", `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}`, true},
		{"index media", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}`, false},
		{"config media with version", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.config.v1+json"}`, false},
		{"wrong version with manifest media", `{"schemaVersion":1,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`, false},
		{"chunked shape", `{"version":1,"chunkSize":262144,"totalSize":10,"chunks":[],"root":"sha256:abc"}`, false},
		{"plain object", `{"hello":"world"}`, false},
		{"config media", `{"mediaType":"application/vnd.oci.image.config.v1+json"}`, false},
		{"invalid json", `{bad`, false},
		{"array", `[]`, false},
		{"null", `null`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IsImageManifestJSON([]byte(tc.raw))
			if got != tc.want {
				t.Fatalf("IsImageManifestJSON(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

// TestValidateImageManifestValid covers OCI and docker variants.
func TestValidateImageManifestValid(t *testing.T) {
	oci := mustMarshalManifest(t, validOCIManifest(t))
	checkValidateOK(t, oci)
	docker := mustMarshalManifest(t, validDockerManifest(t))
	checkValidateOK(t, docker)
}

// TestValidateImageManifestBadVersion rejects wrong schema versions.
func TestValidateImageManifestBadVersion(t *testing.T) {
	m := validOCIManifest(t)
	m.SchemaVersion = 1
	checkValidateFails(t, mustMarshalManifest(t, m))
	m.SchemaVersion = 3
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestBadMedia rejects unknown manifest media.
func TestValidateImageManifestBadMedia(t *testing.T) {
	m := validOCIManifest(t)
	m.MediaType = "application/vnd.oci.image.index.v1+json"
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestEmptyMediaFails rejects a missing manifest
// media type. The SDK fileart client always sets the OCI manifest type,
// so an empty type is a foreign shape, never a default.
func TestValidateImageManifestEmptyMediaFails(t *testing.T) {
	m := validOCIManifest(t)
	m.MediaType = ""
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestConfigInLayersFails rejects a config digest
// reused as a layer.
func TestValidateImageManifestConfigInLayersFails(t *testing.T) {
	cfg, _ := fixedDigests(t)
	m := validOCIManifest(t)
	m.Layers[0].Digest = cfg
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestBadDigest rejects malformed digests.
func TestValidateImageManifestBadDigest(t *testing.T) {
	m := validOCIManifest(t)
	m.Config.Digest = "sha256:xyz"
	checkValidateFails(t, mustMarshalManifest(t, m))
	m = validOCIManifest(t)
	m.Layers[0].Digest = "not-a-digest"
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestBadSize rejects negative sizes.
func TestValidateImageManifestBadSize(t *testing.T) {
	m := validOCIManifest(t)
	m.Config.Size = -1
	checkValidateFails(t, mustMarshalManifest(t, m))
	m = validOCIManifest(t)
	m.Layers[0].Size = -5
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestBadConfigMedia rejects unknown config types.
func TestValidateImageManifestBadConfigMedia(t *testing.T) {
	m := validOCIManifest(t)
	m.Config.MediaType = "application/vnd.foo+json"
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestBadLayerMedia rejects unknown layer types.
func TestValidateImageManifestBadLayerMedia(t *testing.T) {
	m := validOCIManifest(t)
	m.Layers[0].MediaType = "application/vnd.foo+json"
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestDockerPlusVariants accepts the plus-form
// docker layer media types alongside the dotted forms.
func TestValidateImageManifestDockerPlusVariants(t *testing.T) {
	for _, mt := range []string{
		"application/vnd.docker.image.rootfs.diff.tar+gzip",
		"application/vnd.docker.image.rootfs.diff.tar+zstd",
		"application/vnd.docker.image.rootfs.diff.tar.gzip",
		"application/vnd.docker.image.rootfs.diff.tar.zstd",
	} {
		m := validOCIManifest(t)
		m.Layers[0].MediaType = mt
		checkValidateOK(t, mustMarshalManifest(t, m))
	}
}

// TestValidateImageManifestDuplicateLayers rejects repeated digests.
func TestValidateImageManifestDuplicateLayers(t *testing.T) {
	cfg, l1 := fixedDigests(t)
	m := ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config: Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cfg,
			Size:      2,
		},
		Layers: []Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: l1, Size: 10},
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: l1, Size: 10},
		},
	}
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestValidateImageManifestTotalOverCap rejects sums over the cap.
func TestValidateImageManifestTotalOverCap(t *testing.T) {
	m := validOCIManifest(t)
	raw := mustMarshalManifest(t, m)
	_, err := ValidateImageManifest(raw, 10)
	if err == nil {
		t.Fatalf("expected over cap error")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("over cap error = %q, want too large", err.Error())
	}
}

// TestValidateImageManifestEmptyLayers rejects missing layers.
func TestValidateImageManifestEmptyLayers(t *testing.T) {
	m := validOCIManifest(t)
	m.Layers = nil
	checkValidateFails(t, mustMarshalManifest(t, m))
	m = validOCIManifest(t)
	m.Layers = []Descriptor{}
	checkValidateFails(t, mustMarshalManifest(t, m))
}

// TestParseImageConfigHappy parses a full config.
func TestParseImageConfigHappy(t *testing.T) {
	raw := []byte(`{"architecture":"amd64","os":"linux","config":{"Env":["A=1"],"Entrypoint":["/bin"],"Cmd":["run"],"WorkingDir":"/app","User":"root"}}`)
	c, err := ParseImageConfig(raw)
	if err != nil {
		t.Fatalf("ParseImageConfig: %v", err)
	}
	if c.Architecture != "amd64" {
		t.Fatalf("architecture = %q", c.Architecture)
	}
	if c.OS != "linux" {
		t.Fatalf("os = %q", c.OS)
	}
	if len(c.Config.Env) != 1 || c.Config.Env[0] != "A=1" {
		t.Fatalf("env = %v", c.Config.Env)
	}
}

// TestParseImageConfigSad rejects missing fields and bad JSON.
func TestParseImageConfigSad(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"missing arch", `{"os":"linux"}`},
		{"missing os", `{"architecture":"amd64"}`},
		{"empty", `{}`},
		{"bad json", `{bad`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseImageConfig([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %q", tc.raw)
			}
		})
	}
}
