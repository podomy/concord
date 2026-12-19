// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/podomy/concord/internal/node"
)

// daemonFlags holds daemon-only startup options.
type daemonFlags struct {
	// anchor marks this node as a rendezvous anchor in node config.
	anchor bool
	// logLevel selects the daemon log verbosity.
	logLevel string
	// mqttBroker provisions the MQTT broker URL for dataplane
	// discovery in node config. Empty leaves the MQTT source off.
	mqttBroker string
	// mqttBrokerSet marks --mqtt-broker explicitly given, so an
	// explicit empty value clears a previously provisioned broker
	// instead of looking like the flag was absent.
	mqttBrokerSet bool
}

// parseDaemonFlags parses daemon-only flags. Unknown flags fail;
// --help is handled by the caller routing to the CLI instead.
func parseDaemonFlags(args []string) (daemonFlags, error) {
	var flags daemonFlags
	fs := flag.NewFlagSet("concord", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&flags.anchor, "anchor", false, "Serve as a rendezvous anchor")
	fs.StringVar(&flags.logLevel, "log-level", "info", "Log verbosity: debug, info, warn, or error")
	fs.StringVar(&flags.mqttBroker, "mqtt-broker", "", "MQTT broker URL for dataplane discovery (empty leaves the MQTT source off)")
	err := fs.Parse(args)
	if err != nil {
		return daemonFlags{}, fmt.Errorf("parse daemon flags: %w", err)
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mqtt-broker" {
			flags.mqttBrokerSet = true
		}
	})
	if fs.NArg() > 0 {
		return daemonFlags{}, fmt.Errorf("unexpected daemon arguments: %v", fs.Args())
	}
	switch flags.logLevel {
	case "debug", "info", "warn", "error":
	default:
		return daemonFlags{}, fmt.Errorf("unknown log level %q: want debug, info, warn, or error", flags.logLevel)
	}
	return flags, nil
}

// provisionNodeConfig persists one node config edit. mutate applies the
// edit and reports whether anything changed; false skips the write so a
// repeated flag is a no-op instead of a rewrite.
func provisionNodeConfig(mut func(*node.NodeConfig) bool) (bool, error) {
	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		return false, fmt.Errorf("load node config: %w", err)
	}
	if !mut(config) {
		return false, nil
	}
	_, err = node.UpdateNodeConfig(config)
	if err != nil {
		return false, fmt.Errorf("persist node config: %w", err)
	}
	return true, nil
}

// provisionAnchor marks this node as a rendezvous anchor in node config
// and persists the result. It reports whether the flag changed anything.
func provisionAnchor() (bool, error) {
	return provisionNodeConfig(func(config *node.NodeConfig) bool {
		if config.Anchor {
			return false
		}
		config.Anchor = true
		return true
	})
}

// provisionMQTTBroker stores the MQTT broker URL for dataplane discovery
// in node config and persists the result. An empty URL clears the field
// and turns the MQTT source off. It reports whether the flag changed
// anything.
func provisionMQTTBroker(brokerURL string) (bool, error) {
	return provisionNodeConfig(func(config *node.NodeConfig) bool {
		if config.MQTTBroker == brokerURL {
			return false
		}
		config.MQTTBroker = brokerURL
		return true
	})
}
