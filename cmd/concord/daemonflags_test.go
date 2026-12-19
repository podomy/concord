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
