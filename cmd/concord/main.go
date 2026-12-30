// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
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
	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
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

	// A cwd .env may supply CONCORD_CONFIG_DIR for the CLI path
	// (see internal/configdir); real env wins, and --help never
	// loads it. The daemon path loads it in runDaemon unless an
	// explicit --config-dir flag bypasses it.
	if shouldLoadDotEnv(os.Args[1:]) {
		err := configdir.LoadDotEnv()
		if err != nil {
			return fmt.Errorf("load .env: %w", err)
		}
	}
	err := cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		return fmt.Errorf("cli: %w", err)
	}

	return nil
}

// shouldLoadDotEnv reports whether the CLI route should load a
// cwd .env before dispatch. Help requests (any -h/--help form the
// CLI accepts, plus the bare `help` command) never load it, so a
// broken .env cannot block showing help.
func isHelpFlagToken(a string) bool {
	return a == "-h" || a == "-help" || a == "--help"
}

// isFlagsetHelpToken recognizes the additional spellings Go's
// flag package treats as ErrHelp in flagset leaves: h/help with
// one or two leading dashes and an optional =value suffix.
// Bare words and 3+ dash forms are positional data / bad flag
// syntax in the CLI, never help.
func isFlagsetHelpToken(a string) bool {
	dashes := 0
	for dashes < len(a) && a[dashes] == '-' {
		dashes++
	}
	if dashes == 0 || dashes > 2 {
		return false
	}
	name, _, _ := strings.Cut(a[dashes:], "=")
	return name == "h" || name == "help"
}

// workloadRunValueFlags are the `workload run` flags that
// consume the next token as their value (mirrors
// workloadRunTakesValue in internal/cli). A help token consumed
// as a flag value is data, not a help request.
var workloadRunValueFlags = map[string]bool{
	"port": true, "p": true, "env": true, "e": true,
	"restart": true, "cpu": true, "memory": true,
	"health-path": true, "health-action": true, "health-probe": true, "health-cmd": true,
	"depends-on": true, "qos": true, "file": true,
}

// leafValueFlagSets maps CLI leaf prefixes to their takes-value
// flag sets, mirroring the per-leaf splitArgs maps in
// internal/cli. Leaves not listed consume no following token.
var leafValueFlagSets = []struct {
	prefix []string
	flags  map[string]bool
}{
	{[]string{"workload", "run"}, workloadRunValueFlags},
	{[]string{"workload", "logs"}, map[string]bool{"tail": true}},
	{[]string{"workload", "update"}, map[string]bool{"image": true}},
	{[]string{"node", "position", "set"}, map[string]bool{"lat": true, "lon": true}},
}

func leafValueFlags(args []string) map[string]bool {
	for _, set := range leafValueFlagSets {
		if hasArgPrefix(args, set.prefix) {
			return set.flags
		}
	}
	return nil
}

func hasArgPrefix(args, prefix []string) bool {
	return len(args) >= len(prefix) && slices.Equal(args[:len(prefix)], prefix)
}

// valueFlagTier reports how a token consumes the next token
// as its value: tier 1 is splitArgs-level consumption (exact
// long flag without `=`, or exact single-char short flag),
// where the next token is skipped entirely as data. Tier 2 is
// Go-flag-layer-only consumption (single-dash long flag such
// as -image or -health-path): splitArgs rewrites those as
// attached forms and does not consume, but fs.Parse does, so
// only flagset-spelling help tokens are skipped as values
// while exact help tokens still trigger help at splitArgs.
// Attached forms (-p8080:80, --env=x) consume nothing.
func valueFlagTier(a string, takesValue map[string]bool) int {
	if strings.HasPrefix(a, "--") {
		name := a[2:]
		if strings.Contains(name, "=") {
			return 0
		}
		if takesValue[name] {
			return 1
		}
		return 0
	}
	if !strings.HasPrefix(a, "-") {
		return 0
	}
	body := a[1:]
	if body == "" || strings.Contains(body, "=") {
		return 0
	}
	if len(body) == 1 {
		if takesValue[body] {
			return 1
		}
		return 0
	}
	// Single-dash long whose first letter is itself a takes-value
	// short flag (-port, -env) is rewritten by splitShortFlag as
	// an attached short form (-p=ort), so the next token is never
	// consumed at either layer.
	if takesValue[body[:1]] {
		return 0
	}
	if takesValue[body] {
		return 2
	}
	return 0
}

func isNounHelpForm(args []string) bool {
	if len(args) > 0 && args[0] == "help" {
		return true
	}
	if len(args) > 1 && args[1] == "help" && (args[0] == "workload" || args[0] == "node") {
		return true
	}
	return len(args) > 2 && args[0] == "node" && args[1] == "position" && args[2] == "help"
}

func shouldLoadDotEnv(args []string) bool {
	// Mirror the CLI's own help recognition: standalone help
	// flags anywhere before `--` (tokens after -- are positional
	// data, never help, and a help token consumed as a flag
	// value is data too), a leading `help` command, a
	// `<noun> help` command, and the depth-3 `node position
	// help` form.
	takesValue := leafValueFlags(args)
	splitConsumed, flagArg := splitConsumedIndexes(args, takesValue)
	fsConsumed, fsStopIndex := fsConsumedAndStop(args, flagArg, takesValue)
	for i, a := range args {
		if a == "--" && !splitConsumed[i] {
			break
		}
		if isHelpAt(i, a, takesValue, splitConsumed, fsConsumed, fsStopIndex) {
			return false
		}
	}
	return !isNounHelpForm(args)
}

// isHelpAt reports whether token a (at original index i) is a
// help request at either parsing layer: an exact help token
// splitArgs did not consume as a value, or a flagset ErrHelp
// spelling fs.Parse reaches (before its stop index) without
// consuming it as a value.
func isHelpAt(i int, a string, takesValue map[string]bool, splitConsumed, fsConsumed map[int]bool, fsStopIndex int) bool {
	if !splitConsumed[i] && isHelpFlagToken(a) {
		return true
	}
	return takesValue != nil && i < fsStopIndex && !fsConsumed[i] && isFlagsetHelpToken(a)
}

// splitConsumedIndexes simulates the splitArgs layer: tier-1
// consumption only (exact long/short value flags consume the
// next original token). It returns the consumed set and the
// flagArgs membership set (flag tokens plus tier-1 values, in
// original order, stopping at an unconsumed `--`).
func splitConsumedIndexes(args []string, takesValue map[string]bool) (map[int]bool, map[int]bool) {
	consumed := make(map[int]bool)
	flagArg := make(map[int]bool)
	tier1Next := false
	for i, a := range args {
		if tier1Next {
			consumed[i] = true
			flagArg[i] = true
			tier1Next = false
			continue
		}
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArg[i] = true
		}
		if valueFlagTier(a, takesValue) == 1 {
			tier1Next = true
		}
	}
	return consumed, flagArg
}

// fsConsumedAndStop simulates fs.Parse over the extracted
// flag tokens (flagArg membership): it returns the set fs
// consumes as flag values and the original index where fs
// stops (the `--` terminator when fs reaches one in flagArgs,
// the first stray non-flag token among flagArgs, or len(args)
// when it never stops). Later flag spellings past the stop
// are trailing args fs never evaluates.
func fsConsumedAndStop(args []string, flagArg map[int]bool, takesValue map[string]bool) (map[int]bool, int) {
	idxs := make([]int, 0, len(args))
	for i := range args {
		if flagArg[i] {
			idxs = append(idxs, i)
		}
	}
	consumed := make(map[int]bool)
	for k := 0; k < len(idxs); k++ {
		i := idxs[k]
		a := args[i]
		if a == "--" || a == "-" || !strings.HasPrefix(a, "-") {
			return consumed, i
		}
		name, hasEq := fsFlagName(a, takesValue)
		if !hasEq && takesValue[name] && k+1 < len(idxs) {
			consumed[idxs[k+1]] = true
			k++
		}
	}
	return consumed, len(args)
}

// fsFlagName extracts the flag name fs.Parse would see for a
// token, mirroring splitArgs rewrites for attached single-dash
// forms: -p8080:80 and -port arrive at fs as -p=... (name "p",
// value attached), so they never consume the next token.
func fsFlagName(a string, takesValue map[string]bool) (string, bool) {
	if strings.HasPrefix(a, "--") {
		name, _, found := strings.Cut(a[2:], "=")
		return name, found
	}
	body := a[1:]
	before, _, found := strings.Cut(body, "=")
	if found {
		return before, true
	}
	if len(body) > 1 && takesValue[body[:1]] {
		return body[:1], true
	}
	return body, false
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

// loadConfigDir applies the config-root selection for daemon
// startup: an explicit --config-dir wins and .env is never
// read (escape hatch from a bad .env); otherwise a cwd .env
// may supply CONCORD_CONFIG_DIR. Must run before provisioning,
// which reads node config through configdir paths.
func loadConfigDir(flags daemonFlags) error {
	if flags.configDirSet {
		configdir.Set(flags.configDir)
		return nil
	}
	err := configdir.LoadDotEnv()
	if err != nil {
		return fmt.Errorf("load .env: %w", err)
	}
	return nil
}

// runDaemon provisions anchor mode when flagged, provisions an
// explicitly given MQTT broker (an explicit empty value clears a
// previously provisioned broker), provisions explicitly given
// --dds-security-* paths, then starts the node.
func runDaemon(ctx context.Context, args []string) error {
	flags, err := parseDaemonFlags(args)
	if err != nil {
		return err
	}
	err = loadConfigDir(flags)
	if err != nil {
		return err
	}
	root, err := configdir.Dir()
	if err != nil {
		return fmt.Errorf("get concord config dir: %w", err)
	}
	_, _ = fmt.Fprintln(os.Stderr, "concord config dir:", root) //nolint:errcheck // startup output
	level, err := logs.ParseLevel(flags.logLevel)
	if err != nil {
		return fmt.Errorf("parse log level: %w", err)
	}
	err = provisionDaemonFlags(flags)
	if err != nil {
		return err
	}

	return startDaemon(ctx, level)
}

// provisionDaemonFlags persists every explicitly given provisioning
// flag (anchor, MQTT broker, Secure DDS paths) into node config.
func provisionDaemonFlags(flags daemonFlags) error {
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
	if flags.ddsSecuritySet.any() {
		changed, err := provisionDDSSecurity(flags.ddsSecurity, flags.ddsSecuritySet)
		if err != nil {
			return err
		}
		if changed {
			_, _ = fmt.Fprintln(os.Stdout, ddsSecurityProvisionMessage(flags.ddsSecurity)) //nolint:errcheck // startup output
		}
	}
	return nil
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

// ddsSecurityProvisionMessage words a changed Secure DDS provision:
// every given path empty cleared the stored config, any given path
// provisioned (or updated) it.
func ddsSecurityProvisionMessage(values node.DDSSecurityConfig) string {
	if values.CertPath == "" && values.KeyPath == "" &&
		values.HintCertPath == "" && values.HintKeyPath == "" &&
		values.IdentityCAPath == "" && values.GovernancePath == "" &&
		values.PermissionsDocumentPath == "" && values.CRLPath == "" {
		return "cleared secure dds"
	}
	return "provisioned secure dds"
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
