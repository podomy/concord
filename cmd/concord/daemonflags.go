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
	// configDir overrides the config root directory resolution
	// (see internal/configdir). Explicit empty forces the default root, ignoring env and .env.
	configDir string
	// configDirSet marks --config-dir explicitly given.
	configDirSet bool
	// mqttBroker provisions the MQTT broker URL for dataplane
	// discovery in node config. Empty leaves the MQTT source off.
	mqttBroker string
	// mqttBrokerSet marks --mqtt-broker explicitly given, so an
	// explicit empty value clears a previously provisioned broker
	// instead of looking like the flag was absent.
	mqttBrokerSet bool
	// ddsSecurity holds the --dds-security-* path values. They are
	// stored in node config as paths only; the CLI never reads the
	// files, the DDS backend construction does.
	ddsSecurity node.DDSSecurityConfig
	// ddsSecuritySet tracks which --dds-security-* flags were given,
	// so an explicit empty value clears that one stored field
	// instead of looking like the flag was absent.
	ddsSecuritySet ddsSecuritySet
}

// ddsSecuritySet tracks which --dds-security-* flags were explicitly
// given on the command line, one bit per flag.
type ddsSecuritySet struct {
	cert        bool
	key         bool
	hintCert    bool
	hintKey     bool
	identityCA  bool
	governance  bool
	permissions bool
	crl         bool
}

// any reports whether any --dds-security-* flag was given.
func (s ddsSecuritySet) any() bool {
	return s.cert || s.key || s.hintCert || s.hintKey ||
		s.identityCA || s.governance || s.permissions || s.crl
}

// parseDaemonFlags parses daemon-only flags. Unknown flags fail;
// --help is handled by the caller routing to the CLI instead.
func parseDaemonFlags(args []string) (daemonFlags, error) {
	var flags daemonFlags
	fs := flag.NewFlagSet("concord", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&flags.anchor, "anchor", false, "Serve as a rendezvous anchor")
	fs.StringVar(&flags.logLevel, "log-level", "info", "Log verbosity: debug, info, warn, or error")
	fs.StringVar(&flags.configDir, "config-dir", "", "Config root directory (certs, gossip secret, socket, state); overrides CONCORD_CONFIG_DIR, cwd .env, and the default user config dir; explicit empty forces the default")
	fs.StringVar(&flags.mqttBroker, "mqtt-broker", "", "MQTT broker URL for dataplane discovery (empty leaves the MQTT source off)")
	fs.StringVar(&flags.ddsSecurity.CertPath, "dds-security-cert", "", "Secure DDS discovery-plane identity certificate path (provision all --dds-security-* paths together)")
	fs.StringVar(&flags.ddsSecurity.KeyPath, "dds-security-key", "", "Secure DDS discovery-plane identity private key path")
	fs.StringVar(&flags.ddsSecurity.HintCertPath, "dds-security-hint-cert", "", "Secure DDS hint-plane identity certificate path (its own identity, distinct from the discovery cert)")
	fs.StringVar(&flags.ddsSecurity.HintKeyPath, "dds-security-hint-key", "", "Secure DDS hint-plane identity private key path")
	fs.StringVar(&flags.ddsSecurity.IdentityCAPath, "dds-security-ca", "", "Secure DDS shared CA certificate path")
	fs.StringVar(&flags.ddsSecurity.GovernancePath, "dds-security-governance", "", "Secure DDS signed governance document path")
	fs.StringVar(&flags.ddsSecurity.PermissionsDocumentPath, "dds-security-permissions", "", "Secure DDS signed permissions document path")
	fs.StringVar(&flags.ddsSecurity.CRLPath, "dds-security-crl", "", "Secure DDS revocation list path (optional)")
	err := fs.Parse(args)
	if err != nil {
		return daemonFlags{}, fmt.Errorf("parse daemon flags: %w", err)
	}
	fs.Visit(func(f *flag.Flag) {
		markDaemonFlagVisited(&flags, f.Name)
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

// markDaemonFlagVisited records one explicitly given flag in flags,
// so startup can tell a given empty value (clear this field) from an
// absent flag (leave the stored field alone).
func markDaemonFlagVisited(flags *daemonFlags, name string) {
	switch name {
	case "config-dir":
		flags.configDirSet = true
	case "mqtt-broker":
		flags.mqttBrokerSet = true
	case "dds-security-cert":
		flags.ddsSecuritySet.cert = true
	case "dds-security-key":
		flags.ddsSecuritySet.key = true
	case "dds-security-hint-cert":
		flags.ddsSecuritySet.hintCert = true
	case "dds-security-hint-key":
		flags.ddsSecuritySet.hintKey = true
	case "dds-security-ca":
		flags.ddsSecuritySet.identityCA = true
	case "dds-security-governance":
		flags.ddsSecuritySet.governance = true
	case "dds-security-permissions":
		flags.ddsSecuritySet.permissions = true
	case "dds-security-crl":
		flags.ddsSecuritySet.crl = true
	}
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

// provisionDDSSecurity stores the explicitly given --dds-security-*
// paths in node config and persists the result. Only visited fields
// are touched; an explicit empty value clears that one field.
// Enabled is derived here: it is set exactly when both cert/key
// pairs (discovery and hint) are present after the edit, and the
// stored config collapses to nil when every path is cleared. The
// first provisioning must therefore pass every required path in one
// invocation - a partial result is rejected by node config
// validation and nothing is stored - while later single-field
// updates edit the already-complete stored config. Clearing back to
// disabled likewise passes every path empty together. File contents
// are never read here; DDS backend construction reads them at
// startup. It reports whether the edit changed anything.
func provisionDDSSecurity(values node.DDSSecurityConfig, set ddsSecuritySet) (bool, error) {
	return provisionNodeConfig(func(config *node.NodeConfig) bool {
		var current node.DDSSecurityConfig
		if config.DDSSecurity != nil {
			current = *config.DDSSecurity
		}
		next := applyDDSSecurityFlags(current, values, set)
		if next == (node.DDSSecurityConfig{}) {
			if config.DDSSecurity == nil {
				return false
			}
			config.DDSSecurity = nil
			return true
		}
		if next == current {
			return false
		}
		config.DDSSecurity = &next
		return true
	})
}

// applyDDSSecurityFlags applies the visited --dds-security-* values
// onto current and derives Enabled: set exactly when both cert/key
// pairs are present in the result.
func applyDDSSecurityFlags(current, values node.DDSSecurityConfig, set ddsSecuritySet) node.DDSSecurityConfig {
	next := current
	if set.cert {
		next.CertPath = values.CertPath
	}
	if set.key {
		next.KeyPath = values.KeyPath
	}
	if set.hintCert {
		next.HintCertPath = values.HintCertPath
	}
	if set.hintKey {
		next.HintKeyPath = values.HintKeyPath
	}
	if set.identityCA {
		next.IdentityCAPath = values.IdentityCAPath
	}
	if set.governance {
		next.GovernancePath = values.GovernancePath
	}
	if set.permissions {
		next.PermissionsDocumentPath = values.PermissionsDocumentPath
	}
	if set.crl {
		next.CRLPath = values.CRLPath
	}
	next.Enabled = next.CertPath != "" && next.KeyPath != "" &&
		next.HintCertPath != "" && next.HintKeyPath != ""
	return next
}
