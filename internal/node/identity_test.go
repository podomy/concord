// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/geo"
)

// Configs decode anchors and position; old configs without them stay valid
// with nil position and no anchors.
func TestDecodeNodeConfigAnchors(t *testing.T) {
	t.Parallel()

	cfg, err := decodeNodeConfig(strings.NewReader(`{
		"memberlist_address": "0.0.0.0:7946",
		"id": "3a2fb4cf-e9d0-4b80-bc1b-c6448c938a77",
		"position": {"lat": 47.6, "lon": 8.9},
		"anchors": [
			{"name": "depot", "address": "192.168.100.10:7946", "lat": 47.61, "lon": 8.91},
			{"name": "mast", "address": "192.168.100.11:7946", "lat": 47.0, "lon": 8.0}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Position == nil || cfg.Position.Lat != 47.6 || cfg.Position.Lon != 8.9 {
		t.Fatalf("position = %+v", cfg.Position)
	}
	if len(cfg.Anchors) != 2 || cfg.Anchors[0].Name != "depot" {
		t.Fatalf("anchors = %+v", cfg.Anchors)
	}
	if p, ok := cfg.Anchors[0].AnchorPoint(); !ok || p.Lat != 47.61 {
		t.Fatalf("anchor point = %+v, %v", p, ok)
	}
}

// Old configs without position or anchors decode empty and non-anchor.
func TestDecodeNodeConfigBackwardCompatible(t *testing.T) {
	t.Parallel()

	old, err := decodeNodeConfig(strings.NewReader(`{
		"memberlist_address": "0.0.0.0:7946",
		"id": "3a2fb4cf-e9d0-4b80-bc1b-c6448c938a77"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if old.Position != nil || len(old.Anchors) != 0 {
		t.Fatalf("old config should decode empty: %+v", old)
	}
	if old.Anchor {
		t.Fatal("old config should not anchor")
	}
}

// The anchor role decodes from config separately: one role, one test.
func TestDecodeNodeConfigAnchor(t *testing.T) {
	t.Parallel()

	cfg, err := decodeNodeConfig(strings.NewReader(`{
		"memberlist_address": "0.0.0.0:7946",
		"id": "3a2fb4cf-e9d0-4b80-bc1b-c6448c938a77",
		"anchor": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Anchor {
		t.Fatal("expected anchor flag")
	}
}

// Out-of-planet anchor coordinates never order anything.
func TestAnchorEntryInvalidPoint(t *testing.T) {
	t.Parallel()

	a := AnchorEntry{Addr: netip.MustParseAddrPort("192.168.100.10:7946"), Lat: 91, Lon: 0}
	if _, ok := a.AnchorPoint(); ok {
		t.Fatal("invalid coordinates should not order")
	}
}

// writeRawNodeConfig plants a raw config file under a fresh XDG home and
// returns its path.
func writeRawNodeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "concord", "config.json")
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(path, []byte(content), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// A pre-existing empty, corrupt, or identity-less file errors loudly and
// is left untouched: a torn write must never mint a new identity.
func TestLoadOrCreateRejectsPreExistingBadFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{name: "empty", content: ""},
		{name: "whitespace", content: " \n"},
		{name: "corrupt", content: `{"id":`},
		{name: "no identity", content: `{"memberlist_address":"0.0.0.0:7946"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeRawNodeConfig(t, tc.content)

			if _, err := LoadOrCreateNodeConfig(); err == nil {
				t.Fatal("expected error for pre-existing bad config, got nil")
			}
			got, err := os.ReadFile(path) //nolint:gosec // test reads the fixture it just wrote
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.content {
				t.Fatalf("bad config was overwritten: %q, want untouched %q", got, tc.content)
			}
		})
	}
}

// LoadNodeConfig never creates: a missing file errors, an existing valid
// file loads.
func TestLoadNodeConfigDoesNotCreate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	if _, err := LoadNodeConfig(); err == nil {
		t.Fatal("expected error for missing config, got nil")
	}
	path := filepath.Join(dir, "concord", "config.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("load-only path created a config file: stat err = %v", err)
	}

	created, err := LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != created.ID {
		t.Fatalf("loaded ID = %s, want %s", got.ID, created.ID)
	}
}

// Concurrent persists serialize: every call succeeds, identity survives,
// and the file stays valid JSON holding one of the fixes.
func TestPersistPositionConcurrent(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	orig, err := LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			lat := 40.0 + float64(i)
			if err := PersistPosition(lat, 8.9); err != nil {
				t.Errorf("persist %d: %v", i, err)
			}
		})
	}
	wg.Wait()

	got, err := LoadNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != orig.ID {
		t.Fatalf("ID changed under concurrent persist: %s, want %s", got.ID, orig.ID)
	}
	if got.Position == nil {
		t.Fatal("position missing after concurrent persist")
	}
}

// UpdateNodeConfig refuses an identity-less config instead of writing the
// next boot a file LoadOrCreate would reject. No config file may exist
// afterwards: the rejection happens before any file is created.
func TestUpdateNodeConfigRejectsNilID(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	_, err := UpdateNodeConfig(&NodeConfig{})
	if err == nil {
		t.Fatal("expected error for nil ID, got nil")
	}
	configPath := filepath.Join(dir, "concord", "config.json")
	_, err = os.Stat(configPath)
	if !os.IsNotExist(err) {
		t.Fatalf("rejected write left a config file behind: stat err = %v", err)
	}
}

// A directory-sync failure after a successful install is not an
// install failure: the config landed and loads, only its crash
// durability is weakened. Callers such as PersistPosition must not
// report 500 for a write that actually happened.
func TestInstallNodeConfigDirSyncFailureStillInstalls(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	configPath := filepath.Join(dir, "concord", "config.json")
	err := os.MkdirAll(filepath.Dir(configPath), 0o700)
	if err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("dir sync unavailable")
	config := &NodeConfig{ID: uuid.New()}
	err = installNodeConfigFileSyncing(configPath, config, false, func(string) error {
		return fmt.Errorf("sync dir fixture: %w", syncErr)
	})
	if err != nil {
		t.Fatalf("install reported failure after dir-sync error: %v", err)
	}

	got, err := readNodeConfigFile(configPath)
	if err != nil {
		t.Fatalf("installed config does not load: %v", err)
	}
	if got == nil || got.ID != config.ID {
		t.Fatalf("installed config = %+v, want ID %s", got, config.ID)
	}

	// The link-only mint path tolerates the same failure.
	mintPath := filepath.Join(dir, "concord", "mint.json")
	err = installNodeConfigFileSyncing(mintPath, config, true, func(string) error {
		return fmt.Errorf("sync dir fixture: %w", syncErr)
	})
	if err != nil {
		t.Fatalf("link-only install reported failure after dir-sync error: %v", err)
	}
}

// completeDDSSecurity returns a complete Secure DDS config fixture.
func completeDDSSecurity() *DDSSecurityConfig {
	return &DDSSecurityConfig{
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

// DDSSecurity round-trips through JSON with every field intact, and
// an old config without it decodes nil (tolerance preserved).
func TestDDSSecurityRoundTrip(t *testing.T) {
	t.Parallel()

	config := &NodeConfig{ID: uuid.New(), DDSSecurity: completeDDSSecurity()}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeNodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got.DDSSecurity == nil || *got.DDSSecurity != *config.DDSSecurity {
		t.Fatalf("round trip = %+v, want %+v", got.DDSSecurity, config.DDSSecurity)
	}
	if !got.DDSSecurity.Active() {
		t.Fatal("complete enabled config should be active")
	}

	old, err := decodeNodeConfig(strings.NewReader(`{
		"memberlist_address": "0.0.0.0:7946",
		"id": "3a2fb4cf-e9d0-4b80-bc1b-c6448c938a77"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if old.DDSSecurity != nil {
		t.Fatalf("old config DDSSecurity = %+v, want nil", old.DDSSecurity)
	}
}

// A partial Secure DDS config is rejected at decode and at persist:
// enabling without the hint pair (or any required shared path), or
// setting any path while disabled, fails closed instead of minting a
// half-secure node. Nil and all-zero configs stay valid.
func TestDDSSecurityValidation(t *testing.T) {
	t.Parallel()

	accepted := []struct {
		name string
		sec  *DDSSecurityConfig
	}{
		{name: "nil", sec: nil},
		{name: "all zero", sec: &DDSSecurityConfig{}},
		{name: "complete", sec: completeDDSSecurity()},
		{name: "complete without crl", sec: func() *DDSSecurityConfig {
			sec := completeDDSSecurity()
			sec.CRLPath = ""
			return sec
		}()},
	}
	for _, tc := range accepted {
		if err := validateNodeConfig(&NodeConfig{ID: uuid.New(), DDSSecurity: tc.sec}); err != nil {
			t.Fatalf("%s: expected accept, got %v", tc.name, err)
		}
	}

	rejected := []struct {
		name   string
		mutate func(*DDSSecurityConfig)
	}{
		{name: "enabled cert only", mutate: func(sec *DDSSecurityConfig) {
			*sec = DDSSecurityConfig{Enabled: true, CertPath: "/pki/c.pem"}
		}},
		{name: "complete paths but disabled", mutate: func(sec *DDSSecurityConfig) {
			sec.Enabled = false
		}},
		{name: "missing hint pair", mutate: func(sec *DDSSecurityConfig) {
			sec.HintCertPath = ""
			sec.HintKeyPath = ""
		}},
		{name: "missing governance", mutate: func(sec *DDSSecurityConfig) {
			sec.GovernancePath = ""
		}},
		{name: "partial path while disabled", mutate: func(sec *DDSSecurityConfig) {
			*sec = DDSSecurityConfig{CertPath: "/pki/c.pem"}
		}},
		{name: "enabled with no paths", mutate: func(sec *DDSSecurityConfig) {
			*sec = DDSSecurityConfig{Enabled: true}
		}},
	}
	for _, tc := range rejected {
		sec := completeDDSSecurity()
		tc.mutate(sec)
		if err := validateNodeConfig(&NodeConfig{ID: uuid.New(), DDSSecurity: sec}); err == nil {
			t.Fatalf("%s: expected reject, got nil", tc.name)
		}
	}

	// Decode enforces the same rule: a hand-edited partial file
	// never loads.
	partial, err := decodeNodeConfig(strings.NewReader(`{
		"memberlist_address": "0.0.0.0:7946",
		"id": "3a2fb4cf-e9d0-4b80-bc1b-c6448c938a77",
		"dds_security": {"enabled": true, "cert_path": "/pki/c.pem"}
	}`))
	if err == nil {
		t.Fatalf("partial dds_security decoded to %+v, want error", partial)
	}
}

// PersistPosition stores the fix for the next boot and preserves the
// rest of the config: anchors and identity survive the rewrite.
func TestPersistPosition(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	old, err := LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	old.Anchors = []AnchorEntry{{Name: "depot", Addr: netip.MustParseAddrPort("192.168.100.10:7946")}}
	old.DDSSecurity = completeDDSSecurity()
	if _, err := UpdateNodeConfig(old); err != nil {
		t.Fatal(err)
	}

	if err := PersistPosition(47.6, 8.9); err != nil {
		t.Fatal(err)
	}

	got, err := LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.Position == nil || *got.Position != (geo.Point{Lat: 47.6, Lon: 8.9}) {
		t.Fatalf("position = %+v", got.Position)
	}
	if len(got.Anchors) != 1 || got.ID != old.ID {
		t.Fatalf("config not preserved: %+v", got)
	}
	if got.DDSSecurity == nil || *got.DDSSecurity != *old.DDSSecurity {
		t.Fatalf("dds security not preserved: %+v", got.DDSSecurity)
	}
}
