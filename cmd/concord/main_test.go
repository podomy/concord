// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/podomy/concord/internal/configdir"
)

func TestShouldLoadDotEnv(t *testing.T) {
	t.Parallel()
	cases := []struct {
		args []string
		want bool
	}{
		{nil, true},
		{[]string{"workload", "list"}, true},
		{[]string{"node", "list"}, true},
		{[]string{"--help"}, false},
		{[]string{"-h"}, false},
		{[]string{"-help"}, false},
		{[]string{"workload", "--help"}, false},
		// The CLI only accepts standalone help forms; --help= is
		// not one, so .env loading still happens for it.
		{[]string{"workload", "--help=true"}, true},
		{[]string{"help"}, false},
		{[]string{"help", "workload"}, false},
		// `<noun> help` is also a help form: never load .env for it.
		{[]string{"workload", "help"}, false},
		{[]string{"node", "help"}, false},
		{[]string{"node", "position", "help"}, false},
		// metrics is a leaf command: `metrics help` is a rejected
		// positional, not a help form, so .env still loads.
		{[]string{"metrics", "help"}, true},
		// Leaf-aware value consumption: only the invoked leaf's
		// value flags consume the next token.
		{[]string{"workload", "inspect", "--env", "--help"}, false},
		{[]string{"workload", "run", "env", "--help"}, false},
		{[]string{"workload", "run", "-port", "--help"}, false},
		{[]string{"workload", "run", "--env", "--", "--help"}, false},
		{[]string{"workload", "update", "x", "--image", "--help"}, true},
		// Flagset leaves also recognize Go flag ErrHelp spellings
		// (--help=..., --h); nil-flagset leaves do not.
		{[]string{"workload", "run", "--help=true"}, false},
		{[]string{"workload", "logs", "x", "--h"}, false},
		{[]string{"node", "position", "set", "--help=false"}, false},
		// Single-dash -port/-env rewrite as attached shorts and
		// never consume the next token: --h still helps.
		{[]string{"workload", "run", "-port", "--h"}, false},
		{[]string{"workload", "run", "-env", "--h"}, false},
		// Tier-2 consumption persists across plain positionals:
		// fs.Parse sees extracted flag tokens only.
		{[]string{"workload", "run", "-health-path", "/h", "--h"}, true},
		{[]string{"workload", "run", "-health-path", "--help"}, false},
		// Bare help/h words and 3+ dash forms are data, never help.
		{[]string{"workload", "run", "help"}, true},
		{[]string{"workload", "run", "h"}, true},
		{[]string{"workload", "run", "---help"}, true},
		// Single-dash long flags consume at the flag layer only:
		// flagset spellings are values, exact spellings still help.
		{[]string{"workload", "update", "x", "-image", "--h"}, true},
		{[]string{"workload", "update", "x", "-image", "--help"}, false},
		// Standalone "-" is positional data, never a flag.
		{[]string{"workload", "run", "-"}, true},
		// Tier-2 pending consumes the next flag token as its
		// value even when that token is itself a value flag.
		{[]string{"workload", "run", "-health-path", "--cpu", "--h"}, false},
		{[]string{"workload", "update", "x", "-image", "--image", "--h"}, false},
		// fs.Parse stops at the first extracted positional, so a
		// later --h is never evaluated as help.
		{[]string{"workload", "run", "img", "-health-path", "--cpu", "5", "--h"}, true},
		// Extracted positionals never reach fs: --cpu 5 img --h
		// still evaluates --h in fs.
		{[]string{"workload", "run", "--cpu", "5", "img", "--h"}, false},
		{[]string{"workload", "run", "-health-path", "--h"}, true},
		{[]string{"workload", "logs", "-tail", "--h"}, true},
		{[]string{"workload", "inspect", "--help=true"}, true},
		{[]string{"workload", "logs", "--tail", "--help"}, true},
		{[]string{"node", "position", "set", "--lat", "--help"}, true},
		// A help token consumed as a flag value is data, not help.
		{[]string{"workload", "run", "--env", "--help"}, true},
		// Tokens after -- are positional data, never help flags.
		{[]string{"workload", "run", "--", "-h"}, true},
		// A `--` fs reaches inside flagArgs terminates flag
		// parsing there: later spellings are trailing data.
		// (In -health-path --env -- --h, fs takes --env as the
		// health-path value, then stops at --.)
		{[]string{"workload", "run", "-health-path", "--env", "--", "--h", "img"}, true},
		// Control: fs consumes the `--` as --env's value, so
		// --h is still evaluated by fs.
		{[]string{"workload", "run", "--env", "--", "--h"}, false},
	}
	for _, tc := range cases {
		if got := shouldLoadDotEnv(tc.args); got != tc.want {
			t.Errorf("shouldLoadDotEnv(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

// loadConfigDir: an explicit --config-dir bypasses .env loading
// entirely (even a broken one); without it a bad .env fails.
func TestLoadConfigDirEscapeHatch(t *testing.T) {
	configdir.Clear()
	t.Cleanup(configdir.Clear)
	t.Setenv(configdir.EnvVar, "")
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	dir := t.TempDir()
	// A directory named .env makes LoadDotEnv fail.
	if err := os.Mkdir(filepath.Join(dir, ".env"), 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	t.Chdir(dir)

	flags := daemonFlags{configDir: "/safe/root", configDirSet: true}
	mustLoadConfigDir(t, flags)
	assertConfigDir(t, "/safe/root")

	configdir.Clear()
	if err := loadConfigDir(daemonFlags{}); err == nil {
		t.Fatal("loadConfigDir without flag accepted bad .env, want load failure")
	}

	// Explicit empty --config-dir also bypasses .env loading and
	// forces the default root (XDG tier), ignoring the bad .env.
	mustLoadConfigDir(t, daemonFlags{configDir: "", configDirSet: true})
	assertConfigDir(t, filepath.Join(xdgDir, "concord"))
}

func mustLoadConfigDir(t *testing.T, flags daemonFlags) {
	t.Helper()
	err := loadConfigDir(flags)
	if err != nil {
		t.Fatalf("loadConfigDir(%+v): %v", flags, err)
	}
}

func assertConfigDir(t *testing.T, want string) {
	t.Helper()
	got, err := configdir.Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != want {
		t.Fatalf("Dir = %q, want %q", got, want)
	}
}
