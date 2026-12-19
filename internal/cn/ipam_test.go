// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"net/netip"
	"strings"
	"testing"
)

// Released IPs reuse before the cursor advances: destroy and recreate
// cycles converge instead of marching toward exhaustion.
func TestAllocateReleaseReallocatesSameIP(t *testing.T) {
	SetNodeSubnet(5)
	t.Cleanup(func() { SetNodeSubnet(0) })

	first, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if first != "10.0.5.2/24" {
		t.Fatalf("first = %s, want 10.0.5.2/24", first)
	}
	second, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if second != "10.0.5.3/24" {
		t.Fatalf("second = %s, want 10.0.5.3/24", second)
	}

	ReleaseIP(first)
	got, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate after release: %v", err)
	}
	if got != first {
		t.Fatalf("reallocated = %s, want freed %s", got, first)
	}
}

// A marked-used IP is skipped by the cursor, never handed out
// twice. Unknown and out-of-subnet CIDRs are ignored.
func TestAdoptedIPNotReallocated(t *testing.T) {
	SetNodeSubnet(6)
	t.Cleanup(func() { SetNodeSubnet(0) })

	AdoptIP("10.0.6.2/24")
	got, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if got != "10.0.6.3/24" {
		t.Fatalf("allocated = %s, want 10.0.6.3/24 (adopted .2 skipped)", got)
	}

	AdoptIP("not-a-cidr")
	AdoptIP("10.0.99.2/24")
	if _, err := AllocateIP(); err != nil {
		t.Fatalf("allocate after bad adopts: %v", err)
	}
}

// The exhaustion error names the subnet and tells the operator how to
// recover: remove workloads or restart to reclaim addresses.
func TestExhaustionMessageMentionsRemediation(t *testing.T) {
	SetNodeSubnet(9)
	t.Cleanup(func() { SetNodeSubnet(0) })
	for range 253 {
		if _, err := AllocateIP(); err != nil {
			t.Fatalf("allocation: %v", err)
		}
	}
	_, err := AllocateIP()
	if err == nil {
		t.Fatal("expected exhaustion error, got nil")
	}
	if !strings.Contains(err.Error(), "10.0.9.0/24") {
		t.Fatalf("exhaustion error names no subnet: %v", err)
	}
	if !strings.Contains(err.Error(), "reclaim") {
		t.Fatalf("exhaustion error names no remediation: %v", err)
	}
}

// The allocatable predicate is the single gate for every pool path:
// usable .2-.254 inside a valid prefix only.
func TestIsAllocatableIP(t *testing.T) {
	subnet := netip.MustParsePrefix("10.0.7.0/24")
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.7.0", false},
		{"10.0.7.1", false},
		{"10.0.7.2", true},
		{"10.0.7.254", true},
		{"10.0.7.255", false},
		{"10.0.8.2", false},
	}
	for _, tc := range cases {
		if got := isAllocatableIP(subnet, netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Fatalf("isAllocatableIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if isAllocatableIP(netip.Prefix{}, netip.MustParseAddr("10.0.7.2")) {
		t.Fatal("invalid prefix must allocate nothing")
	}
}

// Reserved addresses never come out of the pool, and adopting or
// releasing them cannot resurrect one after exhaustion. Usable
// release still recycles a real address.
func TestReservedAddrsNeverAllocatedOrRecycled(t *testing.T) {
	SetNodeSubnet(7)
	t.Cleanup(func() { SetNodeSubnet(0) })

	AdoptIP("10.0.7.0/24")
	AdoptIP("10.0.7.1/24")
	AdoptIP("10.0.7.255/24")
	ReleaseIP("10.0.7.0/24")
	ReleaseIP("10.0.7.1/24")
	ReleaseIP("10.0.7.255/24")

	seen := map[string]bool{}
	var last string
	for range 253 {
		got, err := AllocateIP()
		if err != nil {
			t.Fatalf("allocate: %v", err)
		}
		if got == "10.0.7.0/24" || got == "10.0.7.1/24" || got == "10.0.7.255/24" {
			t.Fatalf("allocated reserved address %s", got)
		}
		if seen[got] {
			t.Fatalf("allocated %s twice", got)
		}
		seen[got] = true
		last = got
	}
	if last != "10.0.7.254/24" {
		t.Fatalf("last allocatable = %s, want 10.0.7.254/24", last)
	}
	if _, err := AllocateIP(); err == nil {
		t.Fatal("expected exhaustion after .2-.254, got an address")
	}

	// Releasing reserved addresses after exhaustion changes nothing.
	ReleaseIP("10.0.7.255/24")
	ReleaseIP("10.0.7.1/24")
	if _, err := AllocateIP(); err == nil {
		t.Fatal("reserved release resurrected an address")
	}

	// Releasing a usable address recycles exactly that address.
	ReleaseIP("10.0.7.200/24")
	got, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate after usable release: %v", err)
	}
	if got != "10.0.7.200/24" {
		t.Fatalf("recycled = %s, want 10.0.7.200/24", got)
	}
}
