// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"github.com/podomy/concord/internal/node"
)

// Bare invocation means a plain daemon start at info level.
func TestParseDaemonFlagsEmpty(t *testing.T) {
	t.Parallel()

	got, err := parseDaemonFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.anchor {
		t.Fatal("expected no anchor flag")
	}
	if got.logLevel != "info" {
		t.Fatalf("expected default info level, got %q", got.logLevel)
	}
}

// --anchor marks the node for anchor provisioning.
func TestParseDaemonFlagsAnchor(t *testing.T) {
	t.Parallel()

	got, err := parseDaemonFlags([]string{"--anchor"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.anchor {
		t.Fatal("expected anchor flag")
	}
}

// --log-level selects verbosity; unknown levels fail.
func TestParseDaemonFlagsLogLevel(t *testing.T) {
	t.Parallel()

	got, err := parseDaemonFlags([]string{"--log-level", "debug"})
	if err != nil {
		t.Fatal(err)
	}
	if got.logLevel != "debug" {
		t.Fatalf("expected debug level, got %q", got.logLevel)
	}
}

// Unknown flags and positional args fail.
func TestParseDaemonFlagsInvalid(t *testing.T) {
	t.Parallel()

	if _, err := parseDaemonFlags([]string{"--nope"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if _, err := parseDaemonFlags([]string{"workload"}); err == nil {
		t.Fatal("expected error for positional args")
	}
	if _, err := parseDaemonFlags([]string{"--log-level", "verbose"}); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

// Equals form and combined flags parse the same as space form.
func TestParseDaemonFlagsForms(t *testing.T) {
	t.Parallel()

	got, err := parseDaemonFlags([]string{"--log-level=warn"})
	if err != nil {
		t.Fatal(err)
	}
	if got.logLevel != "warn" {
		t.Fatalf("expected warn level, got %q", got.logLevel)
	}

	got, err = parseDaemonFlags([]string{"--anchor", "--log-level", "error"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.anchor || got.logLevel != "error" {
		t.Fatalf("expected anchor plus error level, got %+v", got)
	}
}

// --config-dir (space and equals forms) records its value and the
// set bit; absent leaves both unset, explicit empty is set-but-empty
// (force the default root, ignoring env/.env at startup).
func TestParseDaemonFlagsConfigDir(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		args    []string
		want    string
		wantSet bool
	}{
		{nil, "", false},
		{[]string{"--config-dir", "/demo/concord"}, "/demo/concord", true},
		{[]string{"--config-dir=/demo/concord"}, "/demo/concord", true},
		{[]string{"--config-dir", ""}, "", true},
		{[]string{"--config-dir="}, "", true},
	} {
		got := mustParseDaemonFlags(t, tc.args)
		if got.configDir != tc.want || got.configDirSet != tc.wantSet {
			t.Fatalf("args %v = dir %q set %v, want dir %q set %v", tc.args, got.configDir, got.configDirSet, tc.want, tc.wantSet)
		}
	}
}

// --mqtt-broker provisions the MQTT broker URL and defaults to empty,
// which leaves the MQTT discovery source off. Explicitly given (even
// empty) is tracked separately so --mqtt-broker "" can clear a
// previously provisioned broker.
func TestParseDaemonFlagsMQTTBroker(t *testing.T) {
	t.Parallel()

	got, err := parseDaemonFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.mqttBroker != "" {
		t.Fatalf("expected empty broker default, got %q", got.mqttBroker)
	}
	if got.mqttBrokerSet {
		t.Fatal("absent --mqtt-broker marked as set")
	}

	got, err = parseDaemonFlags([]string{"--mqtt-broker", "mqtt://broker:1883"})
	if err != nil {
		t.Fatal(err)
	}
	if got.mqttBroker != "mqtt://broker:1883" {
		t.Fatalf("expected broker URL, got %q", got.mqttBroker)
	}
	if !got.mqttBrokerSet {
		t.Fatal("explicit --mqtt-broker not marked set")
	}

	got, err = parseDaemonFlags([]string{"--mqtt-broker=mqtt://broker:1883"})
	if err != nil {
		t.Fatal(err)
	}
	if got.mqttBroker != "mqtt://broker:1883" {
		t.Fatalf("expected broker URL in equals form, got %q", got.mqttBroker)
	}
}

// An explicitly empty --mqtt-broker (either form) is set-but-empty, so
// startup provisions the clear instead of skipping the flag.
func TestParseDaemonFlagsMQTTBrokerExplicitEmpty(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"--mqtt-broker", ""}, {"--mqtt-broker="}} {
		got, err := parseDaemonFlags(args)
		if err != nil {
			t.Fatal(err)
		}
		if got.mqttBroker != "" || !got.mqttBrokerSet {
			t.Fatalf("explicit empty broker = %+v, want empty and set", got)
		}
	}
}

// completeDDSValues returns a complete --dds-security-* value set.
func completeDDSFlags() (node.DDSSecurityConfig, ddsSecuritySet) {
	cfg := node.DDSSecurityConfig{
		CertPath:                "/pki/discovery-cert.pem",
		KeyPath:                 "/pki/discovery-key.pem",
		HintCertPath:            "/pki/hint-cert.pem",
		HintKeyPath:             "/pki/hint-key.pem",
		IdentityCAPath:          "/pki/ca.pem",
		GovernancePath:          "/pki/governance.xml",
		PermissionsDocumentPath: "/pki/permissions.xml",
		CRLPath:                 "/pki/crl.pem",
	}
	set := ddsSecuritySet{
		cert: true, key: true, hintCert: true, hintKey: true,
		identityCA: true, governance: true, permissions: true, crl: true,
	}

	return cfg, set
}

// mustParseDaemonFlags parses daemon flags and fails on error.
func mustParseDaemonFlags(t *testing.T, args []string) daemonFlags {
	t.Helper()

	flags, err := parseDaemonFlags(args)
	if err != nil {
		t.Fatal(err)
	}
	return flags
}

// --dds-security-* flags parse into values with per-flag set tracking;
// absent flags are unset, and an explicit empty value is set-but-empty
// (the clear form) without enabling anything.
func TestParseDaemonFlagsDDSSecurity(t *testing.T) {
	t.Parallel()

	got := mustParseDaemonFlags(t, nil)
	if got.ddsSecuritySet.any() {
		t.Fatalf("absent dds security flags marked set: %+v", got.ddsSecuritySet)
	}
	if got.ddsSecurity != (node.DDSSecurityConfig{}) {
		t.Fatalf("expected zero dds security default, got %+v", got.ddsSecurity)
	}

	got = mustParseDaemonFlags(t, []string{
		"--dds-security-cert", "/pki/discovery-cert.pem",
		"--dds-security-key=/pki/discovery-key.pem",
		"--dds-security-hint-cert", "/pki/hint-cert.pem",
		"--dds-security-hint-key=/pki/hint-key.pem",
		"--dds-security-ca", "/pki/ca.pem",
		"--dds-security-governance", "/pki/governance.xml",
		"--dds-security-permissions", "/pki/permissions.xml",
		"--dds-security-crl", "/pki/crl.pem",
	})
	want, wantSet := completeDDSFlags()
	if got.ddsSecurity != want {
		t.Fatalf("dds security = %+v, want %+v", got.ddsSecurity, want)
	}
	if got.ddsSecuritySet != wantSet {
		t.Fatalf("dds security set = %+v, want %+v", got.ddsSecuritySet, wantSet)
	}
	if got.ddsSecurity.Enabled {
		t.Fatal("parse must not enable: Enabled is derived at provisioning")
	}
}

// An explicitly empty --dds-security-cert (either form) is
// set-but-empty and never enables: startup provisions the clear of
// that one field instead of skipping the flag.
func TestParseDaemonFlagsDDSSecurityExplicitEmpty(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"--dds-security-cert", ""}, {"--dds-security-cert="}} {
		got := mustParseDaemonFlags(t, args)
		if !got.ddsSecuritySet.cert || got.ddsSecurity.CertPath != "" || got.ddsSecurity.Enabled {
			t.Fatalf("explicit empty cert = %+v set %+v, want set-but-empty and disabled", got.ddsSecurity, got.ddsSecuritySet)
		}
		if got.ddsSecuritySet.key || got.ddsSecuritySet.hintCert {
			t.Fatalf("explicit empty cert leaked into other set bits: %+v", got.ddsSecuritySet)
		}
	}
}

// mustProvisionDDSSecurity provisions and fails the test on error,
// returning whether anything changed.
func mustProvisionDDSSecurity(t *testing.T, values node.DDSSecurityConfig, set ddsSecuritySet) bool {
	t.Helper()

	changed, err := provisionDDSSecurity(values, set)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

// mustChangeDDSSecurity provisions and fails unless something changed.
func mustChangeDDSSecurity(t *testing.T, values node.DDSSecurityConfig, set ddsSecuritySet) {
	t.Helper()

	if !mustProvisionDDSSecurity(t, values, set) {
		t.Fatal("expected change")
	}
}

// mustNotChangeDDSSecurity provisions and fails if anything changed.
func mustNotChangeDDSSecurity(t *testing.T, values node.DDSSecurityConfig, set ddsSecuritySet) {
	t.Helper()

	if mustProvisionDDSSecurity(t, values, set) {
		t.Fatal("expected no change")
	}
}

// loadDDSSecurity loads the stored node config and returns its
// Secure DDS config (possibly nil).
func loadDDSSecurity(t *testing.T) *node.DDSSecurityConfig {
	t.Helper()

	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	return config.DDSSecurity
}

// provisionCompleteDDSSecurity stores the complete fixture set in
// a fresh config home and returns the provisioned values.
func provisionCompleteDDSSecurity(t *testing.T) node.DDSSecurityConfig {
	t.Helper()

	values, set := completeDDSFlags()
	if !mustProvisionDDSSecurity(t, values, set) {
		t.Fatal("expected change on first provision")
	}
	return values
}

// provisionDDSSecurity persists the complete set with Enabled
// derived, and re-provisioning the same values is a no-op. Not
// parallel: it repoints the config home.
func TestProvisionDDSSecurity(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	values := provisionCompleteDDSSecurity(t)
	sec := loadDDSSecurity(t)
	if sec == nil || !sec.Enabled {
		t.Fatalf("expected enabled dds security, got %+v", sec)
	}
	if sec.CertPath != values.CertPath || sec.HintKeyPath != values.HintKeyPath ||
		sec.IdentityCAPath != values.IdentityCAPath || sec.CRLPath != values.CRLPath {
		t.Fatalf("stored dds security = %+v, want fields from %+v", sec, values)
	}

	_, set := completeDDSFlags()
	mustNotChangeDDSSecurity(t, values, set)
}

// Single-field edits keep the rest of a complete config: rotating
// one cert changes only that field, clearing the optional CRL keeps
// security on, and clearing one required field alone is rejected
// without storing anything. Not parallel: it repoints the config home.
func TestProvisionDDSSecurityEdits(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	values := provisionCompleteDDSSecurity(t)

	// Rotate the hint cert.
	rotated := values
	rotated.HintCertPath = "/pki/hint-cert-2.pem"
	mustChangeDDSSecurity(t, rotated, ddsSecuritySet{hintCert: true})
	sec := loadDDSSecurity(t)
	if sec.HintCertPath != "/pki/hint-cert-2.pem" || sec.CertPath != values.CertPath {
		t.Fatalf("after rotation = %+v, want only hint cert changed", sec)
	}

	// Clearing the optional CRL keeps security enabled.
	mustChangeDDSSecurity(t, node.DDSSecurityConfig{}, ddsSecuritySet{crl: true})
	sec = loadDDSSecurity(t)
	if sec == nil || sec.CRLPath != "" || !sec.Enabled {
		t.Fatalf("after crl clear = %+v, want enabled without crl", sec)
	}

	// Clearing one required field alone is rejected and stores nothing.
	_, err := provisionDDSSecurity(node.DDSSecurityConfig{}, ddsSecuritySet{cert: true})
	if err == nil {
		t.Fatal("expected error clearing one required field from a complete config")
	}
	sec = loadDDSSecurity(t)
	if sec == nil || sec.CertPath != values.CertPath {
		t.Fatalf("rejected clear changed stored config: %+v", sec)
	}
}

// Clearing every path together disables back to nil, and clearing
// again on the empty config is a no-op. Not parallel: it repoints
// the config home.
func TestProvisionDDSSecurityClearAll(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	provisionCompleteDDSSecurity(t)
	_, allSet := completeDDSFlags()

	mustChangeDDSSecurity(t, node.DDSSecurityConfig{}, allSet)
	if sec := loadDDSSecurity(t); sec != nil {
		t.Fatalf("after clear-all = %+v, want nil", sec)
	}

	mustNotChangeDDSSecurity(t, node.DDSSecurityConfig{}, allSet)
}

// A first provisioning with only part of the required set fails and
// stores no partial config. Not parallel: it repoints the config home.
func TestProvisionDDSSecurityPartialRejected(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	_, err := provisionDDSSecurity(
		node.DDSSecurityConfig{CertPath: "/pki/discovery-cert.pem"},
		ddsSecuritySet{cert: true},
	)
	if err == nil {
		t.Fatal("expected error for partial first provisioning")
	}
	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.DDSSecurity != nil {
		t.Fatalf("partial provisioning stored %+v, want nil", config.DDSSecurity)
	}
}

// provisionMQTTBroker persists the broker URL, reports no change when
// it already matches, and clears the field on empty. Not parallel: it
// repoints the config home like the runtime service tests.
func TestProvisionMQTTBroker(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	changed, err := provisionMQTTBroker("mqtt://broker:1883")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected change on first provision")
	}
	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.MQTTBroker != "mqtt://broker:1883" {
		t.Fatalf("broker = %q, want mqtt://broker:1883", config.MQTTBroker)
	}

	changed, err = provisionMQTTBroker("mqtt://broker:1883")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("expected no change when the broker already matches")
	}

	changed, err = provisionMQTTBroker("")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected change when clearing the broker")
	}
	config, err = node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.MQTTBroker != "" {
		t.Fatalf("broker = %q, want empty", config.MQTTBroker)
	}
}
