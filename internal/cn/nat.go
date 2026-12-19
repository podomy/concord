// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// iptablesBin is the iptables binary the root daemon executes. It
// is resolved from absolute system paths only, never the inherited
// PATH, so a writable PATH entry cannot hijack masquerade setup.
var iptablesBin = resolveIptablesBin()

// resolveIptablesBin picks the first executable iptables among the
// standard absolute locations. It returns "" when none exists so
// callers fail closed instead of resolving a bare name through the
// inherited PATH, where a writable entry could hijack the daemon.
func resolveIptablesBin() string {
	for _, candidate := range []string{"/usr/sbin/iptables", "/usr/bin/iptables", "/sbin/iptables"} {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return ""
}

// iptablesWaitTimeout bounds TeardownMasquerade when no caller context
// exists. It is a var so tests can shrink it.
var iptablesWaitTimeout = 15 * time.Second

// errIptablesNotFound fails closed when no iptables binary exists in
// the standard system paths (never a bare PATH lookup).
var errIptablesNotFound = errors.New("iptables: binary not found in standard system paths")

// execIptables runs iptables with args and returns trimmed stderr on
// failure. It prepends -w so concurrent callers wait on the xtables
// lock instead of failing, matching the earlier helper
// of passing --wait. Global -w parses on legacy getopt and nf_tables.
func execIptables(ctx context.Context, args []string) (string, error) {
	if iptablesBin == "" {
		return "", errIptablesNotFound //nolint:wrapcheck // plain sentinel, no wrap target
	}
	withWait := append([]string{"-w"}, args...)
	cmd := exec.CommandContext(ctx, iptablesBin, withWait...) //nolint:gosec // iptablesBin resolves from absolute system paths only
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		out := strings.TrimSpace(stderr.String())
		if out == "" {
			return "", fmt.Errorf("iptables %s: %w", strings.Join(withWait, " "), err)
		}
		return out, fmt.Errorf("iptables %s: %w: %s", strings.Join(withWait, " "), err, out)
	}
	return "", nil
}

// runIptables executes iptables with args. Stderr is included in
// failures to aid diagnosis. See execIptables for -w handling.
func runIptables(ctx context.Context, args []string) error {
	_, err := execIptables(ctx, args)
	if err != nil {
		return err
	}
	return nil
}

// isAbsentRuleStderr reports whether iptables stderr means the -C probe
// found no matching rule rather than a real failure.
func isAbsentRuleStderr(stderr string) bool {
	return strings.Contains(stderr, "Bad rule") || strings.Contains(stderr, "matching rule")
}

// ruleExists probes for rulespec with iptables -C. Exit status 1 means
// the rule is absent only when stderr reports a missing rule, such as
// Bad rule (does a matching rule exist in that chain?). Exit 1 with
// any other stderr, such as No chain or unknown option, is a real
// failure and is returned so callers fail closed.
func ruleExists(ctx context.Context, table, chain string, rulespec []string) (bool, error) {
	args := append([]string{"-t", table, "-C", chain}, rulespec...)
	stderr, err := execIptables(ctx, args)
	if err == nil {
		return true, nil
	}
	exitErr, isExitErr := errors.AsType[*exec.ExitError](err)
	if isExitErr && exitErr.ExitCode() == 1 {
		if isAbsentRuleStderr(stderr) {
			return false, nil
		}
		return false, err
	}
	return false, err
}

// appendUnique appends rulespec to table/chain unless it already exists.
//
// This is check-then-act with plain -A. Ticks from the single-goroutine
// reconciler cannot interleave, so tick-vs-tick is safe. A separate
// process can still append a duplicate between the -C probe and -A.
//
//nolint:unparam // table is always nat to keep the iptables -t flag explicit.
func appendUnique(ctx context.Context, table, chain string, rulespec ...string) error {
	exists, err := ruleExists(ctx, table, chain, rulespec)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	err = runIptables(ctx, append([]string{"-t", table, "-A", chain}, rulespec...))
	if err != nil {
		return err
	}
	return nil
}

// maxRuleDeletions bounds deleteIfExists: a duplicated rule (double
// append from a raced reconciler or a past buggy build) must fully
// drain, but a rule that keeps reappearing must not loop forever.
const maxRuleDeletions = 64

// deleteIfExists deletes every copy of rulespec from table/chain.
// One -D removes one copy, so it probes-deletes until the rule is
// absent, bounded by maxRuleDeletions. If the rule still exists at
// the bound it returns an error instead of claiming teardown done
// with a live duplicate behind it.
//
//nolint:unparam // table is always nat to keep the iptables -t flag explicit.
func deleteIfExists(ctx context.Context, table, chain string, rulespec ...string) error {
	for range maxRuleDeletions {
		exists, err := ruleExists(ctx, table, chain, rulespec)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		err = runIptables(ctx, append([]string{"-t", table, "-D", chain}, rulespec...))
		if err != nil {
			return err
		}
	}
	exists, err := ruleExists(ctx, table, chain, rulespec)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return fmt.Errorf("iptables rule %s in %s/%s still exists after %d deletions", strings.Join(rulespec, " "), table, chain, maxRuleDeletions)
}

// masqueradeRulespec returns the host MASQUERADE rule for overlay
// traffic: source in the workload overlay, not destined back into
// it, and not leaving through cn0. The ! -d 10.0.0.0/16 exclusion
// covers WireGuard peer subnets (10.0.x.0/24 routed via wg-*
// devices): masquerading those would rewrite the source to the
// host IP and break the peer's return path. ! -o cn0 also covers
// bridge-internal traffic whose destination check alone would miss
// a misrouted packet leaving cn0 toward the overlay.
func masqueradeRulespec() []string {
	return []string{
		"-s", "10.0.0.0/16",
		"!", "-d", "10.0.0.0/16",
		"!", "-o", "cn0",
		"-j", "MASQUERADE",
	}
}

// legacyMasqueradeRulespec is the pre-! -d rule previous builds
// installed. Setup and teardown delete it: on an upgraded host the
// old rule would still match WireGuard-bound overlay packets the
// new rule deliberately passes over.
func legacyMasqueradeRulespec() []string {
	return []string{
		"-s", "10.0.0.0/16",
		"!", "-o", "cn0",
		"-j", "MASQUERADE",
	}
}

// SetupMasquerade adds an iptables SNAT rule on the host so the bridge
// subnet can reach the internet. Outbound packets from
// 10.0.0.0/16 get their source address rewritten to the host's external
// IP. Overlay-internal traffic is excluded: destinations in
// 10.0.0.0/16 (bridge-local and WireGuard peers alike) and traffic
// leaving through cn0 skip the rule. Idempotent, safe to call on
// every startup.
func SetupMasquerade(ctx context.Context) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}

	// Append a masquerade rule to the host's NAT POSTROUTING chain;
	// see masqueradeRulespec for the full match rationale.
	err = appendUnique(ctx, "nat", "POSTROUTING", masqueradeRulespec()...)
	if err != nil {
		return fmt.Errorf("append to iptable: %w", err)
	}

	// Delete the legacy rule without ! -d if a previous build left
	// it: it would still masquerade WireGuard-overlay traffic the
	// new rule passes over.
	err = deleteIfExists(ctx, "nat", "POSTROUTING", legacyMasqueradeRulespec()...)
	if err != nil {
		return fmt.Errorf("delete legacy masquerade rule: %w", err)
	}

	return nil
}

// TeardownMasquerade removes every copy of the masquerade SNAT rule
// added by SetupMasquerade (see deleteIfExists for duplicate
// draining). A missing rule is a no-op, but a missing chain or other
// probe failure is returned. It uses an internal timeout so a stuck
// xtables lock cannot block shutdown forever. Call on shutdown.
func TeardownMasquerade() error {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesWaitTimeout)
	defer cancel()
	err := deleteIfExists(ctx, "nat", "POSTROUTING", masqueradeRulespec()...)
	if err != nil {
		return fmt.Errorf("delete from iptable: %w", err)
	}
	// Also drain the legacy rule a previous build may have left.
	err = deleteIfExists(ctx, "nat", "POSTROUTING", legacyMasqueradeRulespec()...)
	if err != nil {
		return fmt.Errorf("delete legacy masquerade rule: %w", err)
	}

	return nil
}

// AddPortMapping adds an iptables DNAT rule that forwards traffic
// arriving on the host's hostPort to the target at
// targetIP:targetPort. Idempotent and safe to repeat.
// targetIPAndCIDR assumes the following format "10.0.0.0/16".
func AddPortMapping(ctx context.Context, hostPort uint16, targetIPAndCIDR string, targetPort uint16) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}

	ruleSpec, err := buildPortRulespec(targetIPAndCIDR, hostPort, targetPort)
	if err != nil {
		return fmt.Errorf("build port rulespec: %w", err)
	}

	err = appendUnique(ctx, "nat", "PREROUTING", ruleSpec...)
	if err != nil {
		return fmt.Errorf("append to iptable: %w", err)
	}

	return nil
}

// RemovePortMapping removes the DNAT rule for hostPort. Safe to call
// even if the rule does not exist.
// targetIPAndCIDR assumes the following format "10.0.0.0/16".
//
// Migration note: port mappings installed by builds before overlay
// pre-validation existed may target non-overlay addresses. This
// validated path refuses such targets, so those legacy rules cannot
// be removed here; delete them manually with
// `iptables -t nat -S PREROUTING` to inspect and
// `iptables -t nat -D PREROUTING <rulespec>` to remove.
func RemovePortMapping(ctx context.Context, hostPort uint16, targetIPAndCIDR string, targetPort uint16) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("context cancellation: %w", err)
	}

	ruleSpec, err := buildPortRulespec(targetIPAndCIDR, hostPort, targetPort)
	if err != nil {
		return fmt.Errorf("build port rulespec: %w", err)
	}

	err = deleteIfExists(ctx, "nat", "PREROUTING", ruleSpec...)
	if err != nil {
		return fmt.Errorf("delete from iptable: %w", err)
	}

	return nil
}

// overlayPrefix is the workload overlay every port-mapping target
// must live in: DNAT to anywhere else would forward host traffic at
// a loopback, link-local, or LAN address the caller never owned.
var overlayPrefix = netip.MustParsePrefix("10.0.0.0/16")

// Port-zero sentinels for port-mapping validation.
var (
	errInvalidHostPort   = errors.New("invalid host port 0")
	errInvalidTargetPort = errors.New("invalid target port 0")
)

// buildPortRulespec renders the DNAT rule for one host to target
// port mapping. Ports must be nonzero. The target must parse as a
// whole prefix (trailing garbage rejected) holding an IPv4 address
// inside the workload overlay, never loopback, link-local,
// multicast, or unspecified.
func buildPortRulespec(targetIPAndCIDR string, hostPort, targetPort uint16) ([]string, error) {
	if hostPort == 0 {
		return nil, errInvalidHostPort //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if targetPort == 0 {
		return nil, errInvalidTargetPort //nolint:wrapcheck // plain sentinel, no wrap target
	}
	prefix, err := netip.ParsePrefix(targetIPAndCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid target prefix %q: %w", targetIPAndCIDR, err)
	}
	addr := prefix.Addr()
	if !addr.Is4() {
		return nil, fmt.Errorf("invalid target IP %q: not IPv4", targetIPAndCIDR)
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return nil, fmt.Errorf("invalid target IP %q: loopback, link-local, multicast, and unspecified targets are refused", targetIPAndCIDR)
	}
	if !overlayPrefix.Contains(addr) {
		return nil, fmt.Errorf("invalid target IP %q: outside overlay %s", targetIPAndCIDR, overlayPrefix)
	}
	hostPortStr := strconv.FormatUint(uint64(hostPort), 10)
	targetPortStr := strconv.FormatUint(uint64(targetPort), 10)
	return []string{
		"-p", "tcp",
		"--dport", hostPortStr,
		"-j", "DNAT",
		"--to-destination", addr.String() + ":" + targetPortStr,
	}, nil
}

// PortMappingTarget scans the NAT PREROUTING chain for the DNAT rule
// forwarding hostPort and returns its target IP as CIDR. The mask is
// always /24, the only mask AllocateIP ever issues.
//
// It serves operator inspection of surviving DNAT rules. The reconciler
// no longer programs port mappings: host processes bind host ports
// directly, so no caller tracks these rules. No matching rule, or more
// than one sharing the host port, is an error rather than a guess.
func PortMappingTarget(ctx context.Context, hostPort uint16) (string, error) {
	err := ctx.Err()
	if err != nil {
		return "", fmt.Errorf("context cancellation: %w", err)
	}
	if hostPort == 0 {
		return "", errInvalidHostPort //nolint:wrapcheck // plain sentinel, no wrap target
	}

	out, err := listPREROUTING(ctx)
	if err != nil {
		return "", err
	}
	return parsePortMappingTarget(out, hostPort)
}

// listPREROUTING dumps the NAT PREROUTING chain rules, one per line.
func listPREROUTING(ctx context.Context) (string, error) {
	if iptablesBin == "" {
		return "", errIptablesNotFound //nolint:wrapcheck // plain sentinel, no wrap target
	}
	cmd := exec.CommandContext(ctx, iptablesBin, "-w", "-t", "nat", "-S", "PREROUTING")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		out := strings.TrimSpace(stderr.String())
		if out == "" {
			return "", fmt.Errorf("iptables list prerouting: %w", err)
		}
		return "", fmt.Errorf("iptables list prerouting: %w: %s", err, out)
	}
	return stdout.String(), nil
}

// parsePortMappingTarget extracts the target IP for hostPort from an
// iptables -S dump. Exactly one DNAT rule must reference the port.
func parsePortMappingTarget(dump string, hostPort uint16) (string, error) {
	want := strconv.FormatUint(uint64(hostPort), 10)
	var found []string
	for line := range strings.SplitSeq(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dport := ""
		target := ""
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "--dport":
				dport = fields[i+1]
			case "--to-destination":
				target = fields[i+1]
			}
		}
		if dport != want || target == "" {
			continue
		}
		ip, _, _ := strings.Cut(target, ":")
		if ip == "" {
			continue
		}
		found = append(found, ip)
	}
	if len(found) == 0 {
		return "", fmt.Errorf("no DNAT rule for host port %d", hostPort)
	}
	if len(found) > 1 {
		return "", fmt.Errorf("ambiguous DNAT rules for host port %d: %v", hostPort, found)
	}
	return found[0] + "/24", nil
}
