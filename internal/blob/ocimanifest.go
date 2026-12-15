// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package blob

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Descriptor binds a media type to content by digest and size.
type Descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// ImageManifest is the OCI image manifest subset the registry validates.
type ImageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
}

// ImageConfig is the image config subset the registry reads.
type ImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
		User       string   `json:"User"`
	} `json:"config"`
}

// IsImageManifestJSON reports whether raw looks like an OCI image manifest.
// It returns true when the JSON object has a schemaVersion field or a
// mediaType containing manifest. Chunked manifests have neither, so they
// pass through untouched.
func IsImageManifestJSON(raw []byte) bool {
	var obj map[string]json.RawMessage
	err := json.Unmarshal(raw, &obj)
	if err != nil {
		return false
	}
	if obj == nil {
		return false
	}
	if _, ok := obj["schemaVersion"]; ok {
		return true
	}
	mtRaw, ok := obj["mediaType"]
	if !ok {
		return false
	}
	var mt string
	err = json.Unmarshal(mtRaw, &mt)
	if err != nil {
		return false
	}
	return strings.Contains(mt, "manifest")
}

// isManifestMediaType reports whether mt is a known image manifest type.
func isManifestMediaType(mt string) bool {
	return mt == "application/vnd.oci.image.manifest.v1+json" ||
		mt == "application/vnd.docker.distribution.manifest.v2+json"
}

// isConfigMediaType reports whether mt is a known image config type.
func isConfigMediaType(mt string) bool {
	return mt == "application/vnd.oci.image.config.v1+json" ||
		mt == "application/vnd.docker.container.image.v1+json"
}

// isLayerMediaType reports whether mt is a known layer type in the tar
// family plus the file artifact binary layer kept for compat.
func isLayerMediaType(mt string) bool {
	if mt == "application/vnd.oci.image.layer.v1.tar" {
		return true
	}
	if mt == "application/vnd.oci.image.layer.v1.tar+gzip" {
		return true
	}
	if mt == "application/vnd.oci.image.layer.v1.tar+zstd" {
		return true
	}
	if mt == "application/vnd.docker.image.rootfs.diff.tar" {
		return true
	}
	if mt == "application/vnd.docker.image.rootfs.diff.tar.gzip" {
		return true
	}
	if mt == "application/vnd.docker.image.rootfs.diff.tar.zstd" {
		return true
	}
	return mt == "application/vnd.concord.file.v1+binary"
}

// checkImageVersion validates the manifest schema version.
func checkImageVersion(v int) error {
	if v != 2 {
		return fmt.Errorf("blob: unsupported image schema version %d", v)
	}
	return nil
}

// checkImageMediaType validates the manifest media type.
func checkImageMediaType(mt string) error {
	if mt == "" {
		return nil
	}
	if isManifestMediaType(mt) {
		return nil
	}
	return fmt.Errorf("blob: unsupported image manifest media type %q", mt)
}

// checkImageConfig validates the config descriptor form.
func checkImageConfig(c Descriptor) error {
	_, err := verifyDigest(c.Digest)
	if err != nil {
		return fmt.Errorf("blob: bad config digest %q: %w", c.Digest, err)
	}
	if !isConfigMediaType(c.MediaType) {
		return fmt.Errorf("blob: unsupported config media type %q", c.MediaType)
	}
	if c.Size < 0 {
		return fmt.Errorf("blob: negative config size %d", c.Size)
	}
	return nil
}

// checkImageLayer validates one layer descriptor form.
func checkImageLayer(l Descriptor) error {
	_, err := verifyDigest(l.Digest)
	if err != nil {
		return fmt.Errorf("blob: bad layer digest %q: %w", l.Digest, err)
	}
	if !isLayerMediaType(l.MediaType) {
		return fmt.Errorf("blob: unsupported layer media type %q", l.MediaType)
	}
	if l.Size < 0 {
		return fmt.Errorf("blob: negative layer size %d", l.Size)
	}
	return nil
}

// checkImageLayers validates presence, form, and uniqueness of layers.
func checkImageLayers(layers []Descriptor) error {
	if len(layers) == 0 {
		return fmt.Errorf("blob: image manifest has no layers") //nolint:perfsprint // plain sentinel, no wrap target
	}
	seen := make(map[string]struct{}, len(layers))
	for _, l := range layers {
		err := checkImageLayer(l)
		if err != nil {
			return err
		}
		if _, ok := seen[l.Digest]; ok {
			return fmt.Errorf("blob: duplicate layer digest %q", l.Digest)
		}
		seen[l.Digest] = struct{}{}
	}
	return nil
}

// checkImageTotal validates the summed config plus layer sizes fit the cap.
func checkImageTotal(m ImageManifest, maxTotalBytes int64) error {
	if m.Config.Size < 0 {
		return fmt.Errorf("blob: negative config size %d", m.Config.Size)
	}
	total := m.Config.Size
	for _, l := range m.Layers {
		if l.Size < 0 {
			return fmt.Errorf("blob: negative layer size %d", l.Size)
		}
		if total > maxTotalBytes-l.Size {
			return fmt.Errorf("blob: manifest total too large %d over cap %d", total+l.Size, maxTotalBytes)
		}
		total += l.Size
	}
	if total > maxTotalBytes {
		return fmt.Errorf("blob: manifest total too large %d over cap %d", total, maxTotalBytes)
	}
	return nil
}

// ValidateImageManifest parses and validates an OCI image manifest.
// Schema version must be 2, media types must be known, digests must be
// valid sha256, at least one layer is required, layer digests must be
// unique, and summed sizes must fit maxTotalBytes.
func ValidateImageManifest(raw []byte, maxTotalBytes int64) (ImageManifest, error) {
	var m ImageManifest
	err := json.Unmarshal(raw, &m)
	if err != nil {
		return ImageManifest{}, fmt.Errorf("blob: decode image manifest: %w", err)
	}
	err = checkImageVersion(m.SchemaVersion)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageMediaType(m.MediaType)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageConfig(m.Config)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageLayers(m.Layers)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageTotal(m, maxTotalBytes)
	if err != nil {
		return ImageManifest{}, err
	}
	return m, nil
}

// ParseImageConfig parses an image config and requires os and architecture.
func ParseImageConfig(raw []byte) (ImageConfig, error) {
	var c ImageConfig
	err := json.Unmarshal(raw, &c)
	if err != nil {
		return ImageConfig{}, fmt.Errorf("blob: decode image config: %w", err)
	}
	if c.Architecture == "" {
		return ImageConfig{}, fmt.Errorf("blob: image config missing architecture") //nolint:perfsprint // plain sentinel, no wrap target
	}
	if c.OS == "" {
		return ImageConfig{}, fmt.Errorf("blob: image config missing os") //nolint:perfsprint // plain sentinel, no wrap target
	}
	return c, nil
}
