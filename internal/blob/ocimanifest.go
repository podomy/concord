// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package blob

import (
	"encoding/json"
	"fmt"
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

// ImageConfig is the image config subset the registry reads. Variant
// is parsed and carried but never enforced: pure Go reports no host
// variant, so there is nothing sound to compare against.
type ImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant"`
	Config       struct {
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
		User       string   `json:"User"`
	} `json:"config"`
}

// IsImageManifestJSON reports whether raw is an OCI image manifest.
// It requires schemaVersion 2 and a manifest media type from the
// allowlist. OCI indexes and odd JSON fail here and stay opaque
// passthrough: stored but never routable, since stageImageRootfs
// always validates through ValidateImageManifest before assembling.
func IsImageManifestJSON(raw []byte) bool {
	var doc struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
	}
	err := json.Unmarshal(raw, &doc)
	if err != nil {
		return false
	}
	if doc.SchemaVersion != 2 {
		return false
	}
	return isManifestMediaType(doc.MediaType)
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
// family plus the file artifact binary layer kept as the compat
// exception: the SDK fileart client pushes schema-valid manifests with
// this one custom layer, pinned by TestFileartPushAgainstRealRegistry,
// so the allowlist keeps it while every other unknown layer media type
// fails closed.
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
	if mt == "application/vnd.docker.image.rootfs.diff.tar+zstd" {
		return true
	}
	if mt == "application/vnd.docker.image.rootfs.diff.tar+gzip" {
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

// checkImageMediaType requires an explicit manifest media type from the
// allowlist. The SDK fileart client always sets the OCI manifest type,
// so an empty type is a foreign shape and fails closed here.
func checkImageMediaType(mt string) error {
	if isManifestMediaType(mt) {
		return nil
	}
	return fmt.Errorf("blob: unsupported image manifest media type %q", mt)
}

// checkImageConfigDescriptor validates the config descriptor form.
func checkImageConfigDescriptor(c Descriptor) error {
	_, err := VerifyDigest(c.Digest)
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
	_, err := VerifyDigest(l.Digest)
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
		_, ok := seen[l.Digest]
		if ok {
			return fmt.Errorf("blob: duplicate layer digest %q", l.Digest)
		}
		seen[l.Digest] = struct{}{}
	}
	return nil
}

// checkImageConfigLayered rejects a config digest reused as a layer.
// One blob cannot be both config and layer content; overlap signals a
// confused or malicious manifest.
func checkImageConfigLayered(m ImageManifest) error {
	for _, l := range m.Layers {
		if l.Digest == m.Config.Digest {
			return fmt.Errorf("blob: config digest reused as layer %q", l.Digest)
		}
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
// Schema version must be 2, the manifest media type must be explicit
// and known, config and layer media types must be known, digests must
// be valid sha256, at least one layer is required, layer digests must
// be unique and must not repeat the config digest, and summed sizes
// must fit maxTotalBytes.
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
	err = checkImageConfigDescriptor(m.Config)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageLayers(m.Layers)
	if err != nil {
		return ImageManifest{}, err
	}
	err = checkImageConfigLayered(m)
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
