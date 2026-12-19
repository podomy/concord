// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildPortRulespec(t *testing.T) {
	tests := []struct {
		name          string
		cidr          string
		hostPort      uint16
		containerPort uint16
		want          []string
		wantErr       bool
	}{
		{
			name:          "basic mapping",
			cidr:          "10.0.0.5/24",
			hostPort:      8080,
			containerPort: 80,
			want:          []string{"-p", "tcp", "--dport", "8080", "-j", "DNAT", "--to-destination", "10.0.0.5:80"},
		},
		{
			name:          "max ports",
			cidr:          "10.0.0.1/16",
			hostPort:      65535,
			containerPort: 65535,
			want:          []string{"-p", "tcp", "--dport", "65535", "-j", "DNAT", "--to-destination", "10.0.0.1:65535"},
		},
		{
			name:          "zero host port",
			cidr:          "10.0.0.5/24",
			hostPort:      0,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "zero target port",
			cidr:          "10.0.0.5/24",
			hostPort:      8080,
			containerPort: 0,
			wantErr:       true,
		},
		{
			name:          "outside overlay",
			cidr:          "192.168.1.5/24",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "loopback target",
			cidr:          "127.0.0.1/8",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "link-local target",
			cidr:          "169.254.1.5/16",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "multicast target",
			cidr:          "224.0.0.5/32",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "unspecified target",
			cidr:          "0.0.0.0/32",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "trailing garbage",
			cidr:          "10.0.0.5/24junk",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "double slash garbage",
			cidr:          "10.0.0.5/24/8",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "ipv6 target",
			cidr:          "[2001:db8::5]/64",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "missing slash",
			cidr:          "10.0.0.5",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
		{
			name:          "empty cidr",
			cidr:          "",
			hostPort:      8080,
			containerPort: 80,
			wantErr:       true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildPortRulespec(tt.cidr, tt.hostPort, tt.containerPort)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for CIDR %q, got nil", tt.cidr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

// installIptablesStub writes stub as an executable iptables on PATH and
// prepares env-based control and log files. It returns the log path.
func installIptablesStub(t *testing.T, stub, logFile, envLog, envFail, envPresent string) string {
	t.Helper()
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "iptables")
	err := os.WriteFile(stubPath, []byte(stub), 0o755) //nolint:gosec // test stub must be executable to run via PATH
	if err != nil {
		t.Fatalf("write fake iptables: %v", err)
	}
	logPath := filepath.Join(dir, logFile)
	t.Setenv(envLog, logPath)
	t.Setenv(envFail, "")
	t.Setenv(envPresent, "")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldBin := iptablesBin
	iptablesBin = stubPath
	t.Cleanup(func() { iptablesBin = oldBin })
	return logPath
}

// fakeIptables installs a stub iptables on PATH. The stub appends each
// argv line to a log file and answers -C probes from a per-rulespec
// count file: the rulespec (argv after the chain) keys the count, so
// seeding one spec never makes another spec look present. Seed a spec
// with seedFakeIptablesRule (FAKE_IPTABLES_SEED_SPEC/COUNT; each -D
// decrements that spec's count, each -A increments it). Setting
// FAKE_IPTABLES_FAIL to 1 makes every call exit 2. It returns the log
// path.
func fakeIptables(t *testing.T) string {
	t.Helper()
	stub := `#!/bin/sh
if [ "$FAKE_IPTABLES_FAIL" = "1" ]; then
	echo "iptables: Something broke." >&2
	exit 2
fi
echo "$@" >> "$FAKE_IPTABLES_LOG"
op=""
state=0
spec=""
for a in "$@"; do
	if [ "$state" = "0" ]; then
		case "$a" in
		-C|-D|-A) op="$a"; state=1 ;;
		esac
	elif [ "$state" = "1" ]; then
		state=2
	else
		if [ -z "$spec" ]; then spec="$a"; else spec="$spec $a"; fi
	fi
done
key=$(printf %s "$spec" | tr -c 'A-Za-z0-9._-' '_')
COUNT="$FAKE_IPTABLES_LOG.$key.count"
if [ "$FAKE_IPTABLES_SEED_SPEC" != "" ] && [ "$spec" = "$FAKE_IPTABLES_SEED_SPEC" ] && [ ! -f "$COUNT" ]; then
	echo "$FAKE_IPTABLES_SEED_COUNT" > "$COUNT"
fi
if [ "$op" = "-D" ] && [ -f "$COUNT" ]; then
	n=$(cat "$COUNT")
	n=$((n - 1))
	if [ "$n" -lt 0 ]; then n=0; fi
	echo "$n" > "$COUNT"
fi
if [ "$op" = "-A" ]; then
	n=0
	if [ -f "$COUNT" ]; then n=$(cat "$COUNT"); fi
	n=$((n + 1))
	echo "$n" > "$COUNT"
fi
if [ "$op" = "-C" ]; then
	if [ -f "$COUNT" ] && [ "$(cat "$COUNT")" -gt 0 ]; then
		exit 0
	fi
	echo "iptables: Bad rule (does a matching rule exist in that chain?)." >&2
	exit 1
fi
exit 0
`
	logPath := installIptablesStub(t, stub, "argv.log", "FAKE_IPTABLES_LOG", "FAKE_IPTABLES_FAIL", "FAKE_IPTABLES_RULE_PRESENT")
	t.Setenv("FAKE_IPTABLES_SEED_SPEC", "")
	t.Setenv("FAKE_IPTABLES_SEED_COUNT", "")
	return logPath
}

// seedFakeIptablesRule seeds count copies of one exact rulespec
// (space-joined argv tokens) in the fakeIptables stub. Other specs
// stay absent, so a test proves the seeded spec itself was probed
// and deleted, not merely that some count drained.
func seedFakeIptablesRule(t *testing.T, count, spec string) {
	t.Helper()
	t.Setenv("FAKE_IPTABLES_SEED_COUNT", count)
	t.Setenv("FAKE_IPTABLES_SEED_SPEC", spec)
}

// loggedLines reads stub argv lines, returning nil when nothing ran.
func loggedLines(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath) //nolint:gosec // logPath is a temp dir file created by the test
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read iptables log: %v", err)
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// assertWaitFlag fails when any logged invocation lacks the -w flag.
func assertWaitFlag(t *testing.T, lines []string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains(" "+line+" ", " -w ") {
			t.Fatalf("expected -w wait flag in %q", line)
		}
	}
}

func TestSetupMasqueradeRuleBytes(t *testing.T) {
	logPath := fakeIptables(t)
	err := SetupMasquerade(context.Background())
	if err != nil {
		t.Fatalf("setup masquerade: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 3 {
		t.Fatalf("expected -C probe plus -A append plus legacy -C probe, got %v", lines)
	}
	want := "-w -t nat -A POSTROUTING -s 10.0.0.0/16 ! -d 10.0.0.0/16 ! -o cn0 -j MASQUERADE"
	if lines[1] != want {
		t.Fatalf("expected %q, got %q", want, lines[1])
	}
	assertWaitFlag(t, lines)
}

func TestTeardownMasqueradeDeletesPresent(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "1", strings.Join(masqueradeRulespec(), " "))
	err := TeardownMasquerade()
	if err != nil {
		t.Fatalf("teardown masquerade: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 4 {
		t.Fatalf("expected new-rule probe/delete/probe plus legacy probe, got %v", lines)
	}
	want := "-w -t nat -D POSTROUTING -s 10.0.0.0/16 ! -d 10.0.0.0/16 ! -o cn0 -j MASQUERADE"
	if lines[1] != want {
		t.Fatalf("expected %q, got %q", want, lines[1])
	}
	assertWaitFlag(t, lines)
}

func TestAddPortMappingRuleBytes(t *testing.T) {
	logPath := fakeIptables(t)
	err := AddPortMapping(context.Background(), 8080, "10.0.0.5/24", 80)
	if err != nil {
		t.Fatalf("add port mapping: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 2 {
		t.Fatalf("expected -C probe plus -A append, got %v", lines)
	}
	want := "-w -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:80"
	if lines[1] != want {
		t.Fatalf("expected %q, got %q", want, lines[1])
	}
	assertWaitFlag(t, lines)
}

func TestAppendUniqueSkipsExisting(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "1", strings.Join(legacyMasqueradeRulespec(), " "))
	err := appendUnique(context.Background(), "nat", "POSTROUTING",
		"-s", "10.0.0.0/16", "!", "-o", "cn0", "-j", "MASQUERADE")
	if err != nil {
		t.Fatalf("append unique: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 1 {
		t.Fatalf("expected only the -C probe, got %v", lines)
	}
	if !strings.Contains(lines[0], "-C") {
		t.Fatalf("expected a -C probe, got %q", lines[0])
	}
	if strings.Contains(lines[0], "-A") {
		t.Fatalf("must not append an existing rule, got %q", lines[0])
	}
	assertWaitFlag(t, lines)
}

func TestAppendUniqueAddsMissing(t *testing.T) {
	logPath := fakeIptables(t)
	err := appendUnique(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err != nil {
		t.Fatalf("append unique: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 2 {
		t.Fatalf("expected -C probe plus -A append, got %v", lines)
	}
	if !strings.Contains(lines[1], "-A") {
		t.Fatalf("expected an -A append, got %q", lines[1])
	}
	assertWaitFlag(t, lines)
}

func TestDeleteIfExistsSkipsMissing(t *testing.T) {
	logPath := fakeIptables(t)
	err := deleteIfExists(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err != nil {
		t.Fatalf("delete if exists: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 1 {
		t.Fatalf("expected only the -C probe, got %v", lines)
	}
	if !strings.Contains(lines[0], "-C") {
		t.Fatalf("expected a -C probe, got %q", lines[0])
	}
	if strings.Contains(lines[0], "-D") {
		t.Fatalf("must not delete a missing rule, got %q", lines[0])
	}
	assertWaitFlag(t, lines)
}

func TestDeleteIfExistsDeletesPresent(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "1", "-j MASQUERADE")
	err := deleteIfExists(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err != nil {
		t.Fatalf("delete if exists: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 3 {
		t.Fatalf("expected -C probe plus -D delete plus final -C probe, got %v", lines)
	}
	if !strings.Contains(lines[1], "-D") {
		t.Fatalf("expected a -D delete, got %q", lines[1])
	}
	assertWaitFlag(t, lines)
}

func TestRemovePortMappingSkipsMissing(t *testing.T) {
	logPath := fakeIptables(t)
	err := RemovePortMapping(context.Background(), 8080, "10.0.0.5/24", 80)
	if err != nil {
		t.Fatalf("remove port mapping: %v", err)
	}
	lines := loggedLines(t, logPath)
	if len(lines) != 1 {
		t.Fatalf("expected only the -C probe, got %v", lines)
	}
	assertWaitFlag(t, lines)
}

func TestIptablesProbeFailureSurfaced(t *testing.T) {
	fakeIptables(t)
	t.Setenv("FAKE_IPTABLES_FAIL", "1")
	err := appendUnique(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err == nil {
		t.Fatal("expected error when iptables fails")
	}
	if !strings.Contains(err.Error(), "Something broke") {
		t.Fatalf("expected stderr in error, got %v", err)
	}
	err = deleteIfExists(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err == nil {
		t.Fatal("expected error when iptables fails")
	}
}

// parsePortMappingTarget recovers the container IP behind a host port from
// an iptables -S dump: the rediscovery path for adopted containers whose
// in-memory CIDR died with the last daemon.
func TestParsePortMappingTarget(t *testing.T) {
	dump := "-P PREROUTING ACCEPT\n" +
		"-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:80\n" +
		"-A PREROUTING -p tcp -m tcp --dport 8443 -j DNAT --to-destination 10.0.0.9:443\n"
	got, err := parsePortMappingTarget(dump, 8080)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	if got != "10.0.0.5/24" {
		t.Fatalf("expected 10.0.0.5/24, got %s", got)
	}
	got, err = parsePortMappingTarget(dump, 8443)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	if got != "10.0.0.9/24" {
		t.Fatalf("expected 10.0.0.9/24, got %s", got)
	}
}

// No rule for the port is an error, never a guess: the caller keeps the
// mapping missing and warns on every tick instead of removing a wrong rule.
func TestParsePortMappingTargetMissing(t *testing.T) {
	_, err := parsePortMappingTarget("-P PREROUTING ACCEPT\n", 8080)
	if err == nil {
		t.Fatal("expected error for missing rule, got nil")
	}
}

// Two rules sharing one host port are ambiguous: adopting either IP could
// remove the wrong rule on cleanup, so both are rejected.
func TestParsePortMappingTargetAmbiguous(t *testing.T) {
	dump := "-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:80\n" +
		"-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.6:80\n"
	_, err := parsePortMappingTarget(dump, 8080)
	if err == nil {
		t.Fatal("expected error for ambiguous rules, got nil")
	}
}

// A cancelled context fails before any exec: rediscovery never blocks shutdown.
func TestPortMappingTargetCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := PortMappingTarget(ctx, 8080)
	if err == nil {
		t.Fatal("expected context error, got nil")
	}
}

// Setup deletes a legacy rule left by a previous build: without
// ! -d it would still masquerade WireGuard-overlay traffic. The stub
// is keyed by rulespec and only the legacy spec is seeded present, so
// this proves setup appends the new spec (absent) and deletes the
// legacy spec (present) by its exact argv.
func TestSetupMasqueradeDeletesLegacy(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "1", strings.Join(legacyMasqueradeRulespec(), " "))
	err := SetupMasquerade(context.Background())
	if err != nil {
		t.Fatalf("setup masquerade: %v", err)
	}
	want := []string{
		"-w -t nat -C POSTROUTING -s 10.0.0.0/16 ! -d 10.0.0.0/16 ! -o cn0 -j MASQUERADE",
		"-w -t nat -A POSTROUTING -s 10.0.0.0/16 ! -d 10.0.0.0/16 ! -o cn0 -j MASQUERADE",
		"-w -t nat -C POSTROUTING -s 10.0.0.0/16 ! -o cn0 -j MASQUERADE",
		"-w -t nat -D POSTROUTING -s 10.0.0.0/16 ! -o cn0 -j MASQUERADE",
		"-w -t nat -C POSTROUTING -s 10.0.0.0/16 ! -o cn0 -j MASQUERADE",
	}
	lines := loggedLines(t, logPath)
	if len(lines) != len(want) {
		t.Fatalf("expected %v, got %v", want, lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d: expected %q, got %q (all: %v)", i, want[i], lines[i], lines)
		}
	}
}

// A duplicated masquerade rule drains fully: three seeded copies take
// three -D deletes interleaved with probes, ending on an absent probe.
func TestDeleteIfExistsDrainsDuplicates(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "3", strings.Join(masqueradeRulespec(), " "))
	err := deleteIfExists(context.Background(), "nat", "POSTROUTING", masqueradeRulespec()...)
	if err != nil {
		t.Fatalf("delete duplicates: %v", err)
	}
	lines := loggedLines(t, logPath)
	deletes := 0
	for _, line := range lines {
		if strings.Contains(" "+line+" ", " -D ") {
			deletes++
		}
	}
	if deletes != 3 {
		t.Fatalf("expected 3 -D deletes, got %d in %v", deletes, lines)
	}
	if len(lines) != 7 {
		t.Fatalf("expected probe/delete x3 plus final probe, got %v", lines)
	}
	if !strings.Contains(lines[len(lines)-1], "-C") {
		t.Fatalf("expected final absent probe, got %q", lines[len(lines)-1])
	}
}

// A rule that never drains fails closed at the bound instead of
// looping forever or reporting success with a live duplicate.
func TestDeleteIfExistsBounded(t *testing.T) {
	logPath := fakeIptables(t)
	seedFakeIptablesRule(t, "1000", "-j MASQUERADE")
	err := deleteIfExists(context.Background(), "nat", "POSTROUTING", "-j", "MASQUERADE")
	if err == nil {
		t.Fatal("expected still-exists error at the deletion bound, got nil")
	}
	if !strings.Contains(err.Error(), "still exists after") {
		t.Fatalf("expected bound error, got %v", err)
	}
	deletes := 0
	for _, line := range loggedLines(t, logPath) {
		if strings.Contains(" "+line+" ", " -D ") {
			deletes++
		}
	}
	if deletes != maxRuleDeletions {
		t.Fatalf("expected %d -D deletes, got %d", maxRuleDeletions, deletes)
	}
}

// The resolved iptables binary is an absolute system path or absent:
// a bare PATH name would let a writable PATH entry hijack the daemon.
func TestResolveIptablesBinNeverBare(t *testing.T) {
	got := resolveIptablesBin()
	if got == "iptables" {
		t.Fatal("resolveIptablesBin returned the bare PATH name")
	}
	if got != "" && !filepath.IsAbs(got) {
		t.Fatalf("resolveIptablesBin = %q, want absolute path or empty", got)
	}
}

// Port zero is refused at the inspection entry point too.
func TestPortMappingTargetZeroPort(t *testing.T) {
	_, err := PortMappingTarget(context.Background(), 0)
	if err == nil {
		t.Fatal("expected error for host port 0, got nil")
	}
}
