// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	// Blank import: the internal sandbox package init owns the re-exec
	// takeover for image and sandbox wiring on Linux, so it must stay
	// linked into this binary even where no direct reference names it and
	// no CLI flag gates it. The re-exec child runs every package init in
	// a bare marker-only environment before the takeover, so consumer
	// inits must stay free of host-state side effects.
	_ "github.com/podomy/concord/internal/sandbox"

	"github.com/podomy/concord/internal/cli"
	"github.com/podomy/concord/internal/logs"
	concordruntime "github.com/podomy/concord/internal/runtime"
)

// startDaemon inits logging and runs the node runtime until ctx ends.
func startDaemon(ctx context.Context, level logs.Level) error {
	logger, syncLogs, err := logs.Init(level)
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}
	defer func() {
		err := syncLogs()
		if err != nil {
			logger.Warn("log sync failed", logs.Error(err))
		}
	}()

	err = concordruntime.Run(ctx, logger)
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}

	return nil
}

// run routes leading daemon flags to the daemon and the rest to the CLI.
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Leading flags belong to the daemon (--anchor marks this node as a
	// rendezvous anchor, --mqtt-broker provisions the MQTT broker for
	// dataplane discovery). Anything else goes
	// to the CLI, including -h, -help, and --help in any position:
	// a help flag anywhere routes to the CLI so combined forms such
	// as --anchor --help show help instead of failing as undefined.
	if len(os.Args) == 1 || (strings.HasPrefix(os.Args[1], "-") && !hasHelpFlag(os.Args[1:])) {
		return runDaemon(ctx, os.Args[1:])
	}

	err := cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		return fmt.Errorf("cli: %w", err)
	}

	return nil
}

// hasHelpFlag reports whether any arg requests help.
func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

// runDaemon provisions anchor mode when flagged, provisions an
// explicitly given MQTT broker (an explicit empty value clears a
// previously provisioned broker), then starts the node.
func runDaemon(ctx context.Context, args []string) error {
	flags, err := parseDaemonFlags(args)
	if err != nil {
		return err
	}
	level, err := logs.ParseLevel(flags.logLevel)
	if err != nil {
		return fmt.Errorf("parse log level: %w", err)
	}
	if flags.anchor {
		changed, err := provisionAnchor()
		if err != nil {
			return err
		}
		if changed {
			_, _ = fmt.Fprintln(os.Stdout, "provisioned as rendezvous anchor") //nolint:errcheck // startup output
		}
	}
	if flags.mqttBrokerSet {
		changed, err := provisionMQTTBroker(flags.mqttBroker)
		if err != nil {
			return err
		}
		if changed {
			_, _ = fmt.Fprintln(os.Stdout, brokerProvisionMessage(flags.mqttBroker)) //nolint:errcheck // startup output
		}
	}

	return startDaemon(ctx, level)
}

// brokerProvisionMessage words a changed broker provision: an empty
// broker value cleared a previously provisioned one, any other value
// provisioned it.
func brokerProvisionMessage(broker string) string {
	if broker == "" {
		return "cleared mqtt broker for dataplane discovery"
	}
	return "provisioned mqtt broker for dataplane discovery"
}

// main is the single place that prints a fatal error line: dispatch
// helpers print help only, so an unknown command shows one Error.
func main() {
	err := run()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err) //nolint:errcheck // CLI fatal output
		os.Exit(1)
	}
}
