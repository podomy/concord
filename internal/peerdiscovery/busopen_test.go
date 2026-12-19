// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/podomy/concord/internal/dataplane/bus"
	nodepackage "github.com/podomy/concord/internal/node"
)

// completeNodeDDSSecurity returns an enabled daemon security config
// with distinct per-plane certs.
func completeNodeDDSSecurity() *nodepackage.DDSSecurityConfig {
	return &nodepackage.DDSSecurityConfig{
		Enabled:                 true,
		CertPath:                "/pki/discovery-cert.pem",
		KeyPath:                 "/pki/discovery-key.pem",
		HintCertPath:            "/pki/hint-cert.pem",
		HintKeyPath:             "/pki/hint-key.pem",
		IdentityCAPath:          "/pki/ca.pem",
		GovernancePath:          "/pki/governance.xml",
		PermissionsDocumentPath: "/pki/permissions.xml",
		CRLPath:                 "/pki/crl.pem",
	}
}

// Each plane gets its own cert/key pair (sharing one cert collides
// the GUID prefix) plus the shared CA, governance, permissions, and
// CRL paths; the shared CA fills both CA slots.
func TestSecurityForPlane(t *testing.T) {
	t.Parallel()

	config := completeNodeDDSSecurity()

	discovery := SecurityForPlane(config, DDSPlaneDiscovery)
	if !discovery.Enabled {
		t.Fatal("discovery plane should be enabled")
	}
	if discovery.IdentityCertificatePath != "/pki/discovery-cert.pem" ||
		discovery.IdentityPrivateKeyPath != "/pki/discovery-key.pem" {
		t.Fatalf("discovery identity = %q/%q, want discovery pair", discovery.IdentityCertificatePath, discovery.IdentityPrivateKeyPath)
	}

	hint := SecurityForPlane(config, DDSPlaneHint)
	if hint.IdentityCertificatePath != "/pki/hint-cert.pem" ||
		hint.IdentityPrivateKeyPath != "/pki/hint-key.pem" {
		t.Fatalf("hint identity = %q/%q, want hint pair", hint.IdentityCertificatePath, hint.IdentityPrivateKeyPath)
	}

	for plane, sec := range map[string]bus.DDSSecurityConfig{"discovery": discovery, "hint": hint} {
		if sec.IdentityCAPath != "/pki/ca.pem" || sec.PermissionsCAPath != "/pki/ca.pem" {
			t.Fatalf("%s CA slots = %q/%q, want shared ca in both", plane, sec.IdentityCAPath, sec.PermissionsCAPath)
		}
		if sec.GovernancePath != "/pki/governance.xml" ||
			sec.PermissionsDocumentPath != "/pki/permissions.xml" || sec.CRLPath != "/pki/crl.pem" {
			t.Fatalf("%s shared paths = %+v, want shared governance/permissions/crl", plane, sec)
		}
	}
}

// Nil and disabled configs map to the zero security config, so
// tolerance mode stays byte-identical to today.
func TestSecurityForPlaneDisabledIsZero(t *testing.T) {
	t.Parallel()

	if got := SecurityForPlane(nil, DDSPlaneDiscovery); got != (bus.DDSSecurityConfig{}) {
		t.Fatalf("nil config discovery = %+v, want zero", got)
	}
	if got := SecurityForPlane(nil, DDSPlaneHint); got != (bus.DDSSecurityConfig{}) {
		t.Fatalf("nil config hint = %+v, want zero", got)
	}
	disabled := completeNodeDDSSecurity()
	disabled.Enabled = false
	if got := SecurityForPlane(disabled, DDSPlaneHint); got != (bus.DDSSecurityConfig{}) {
		t.Fatalf("disabled config hint = %+v, want zero", got)
	}
}

// buildDDSOpenConfig scopes localhost, prefers the first anchor host,
// and passes the plane security config through untouched.
func TestBuildDDSOpenConfig(t *testing.T) {
	t.Parallel()

	security := SecurityForPlane(completeNodeDDSSecurity(), DDSPlaneHint)
	anchors := []nodepackage.AnchorEntry{
		{Addr: netip.MustParseAddrPort("10.7.0.9:7946")},
	}
	cfg := buildDDSOpenConfig(anchors, security)
	if cfg.Range != bus.DiscoveryRangeLocalhost {
		t.Fatalf("range = %v, want localhost", cfg.Range)
	}
	if cfg.PeerAddress != "10.7.0.9" {
		t.Fatalf("peer = %q, want anchor host", cfg.PeerAddress)
	}
	if cfg.Security != security {
		t.Fatalf("security = %+v, want %+v", cfg.Security, security)
	}

	cfg = buildDDSOpenConfig(nil, bus.DDSSecurityConfig{})
	if cfg.Security.Enabled {
		t.Fatal("zero security should stay disabled")
	}
}

// Secure construction with nonexistent material files fails before
// any join, so the daemon startup error path sees it immediately.
func TestOpenDDSBackendSecureMissingFilesFails(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := func(name string) string {
		return filepath.Join(dir, name)
	}
	config := &nodepackage.DDSSecurityConfig{
		Enabled:                 true,
		CertPath:                missing("discovery-cert.pem"),
		KeyPath:                 missing("discovery-key.pem"),
		HintCertPath:            missing("hint-cert.pem"),
		HintKeyPath:             missing("hint-key.pem"),
		IdentityCAPath:          missing("ca.pem"),
		GovernancePath:          missing("governance.xml"),
		PermissionsDocumentPath: missing("permissions.xml"),
		CRLPath:                 missing("crl.pem"),
	}

	backend, err := OpenDDSBackend(context.Background(), "concord-test", nil, SecurityForPlane(config, DDSPlaneDiscovery))
	if err == nil {
		if backend != nil {
			_ = backend.Close() //nolint:errcheck // cleanup after unexpected success; failure already reported below
		}
		t.Fatal("expected error for missing secure material files")
	}
	if backend != nil {
		t.Fatal("failed construction returned a backend")
	}

	backend, err = OpenDDSBackend(context.Background(), "concord-test", nil, SecurityForPlane(config, DDSPlaneHint))
	if err == nil {
		if backend != nil {
			_ = backend.Close() //nolint:errcheck // cleanup after unexpected success; failure already reported below
		}
		t.Fatal("expected error for missing hint secure material files")
	}
	if backend != nil {
		t.Fatal("failed hint construction returned a backend")
	}
}
