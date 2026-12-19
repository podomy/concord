// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"errors"
	"strings"
	"testing"
)

func TestVethHostNameFitsIFNAMSIZ(t *testing.T) {
	id := "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	for _, end := range []VethEnd{VethA, VethB} {
		name := VethHostName(id, end)
		// Linux IFNAMSIZ is 16 bytes (including null terminator), so max length is 15.
		if len(name) > 15 {
			t.Fatalf("interface name %s exceeds IFNAMSIZ length limit of 15 chars", name)
		}
	}
	if got := VethHostName(id, VethA); got != "veth-a1b2c3d4a" {
		t.Fatalf("expected veth-a1b2c3d4a, got %s", got)
	}
	if got := VethHostName(id, VethB); got != "veth-a1b2c3d4b" {
		t.Fatalf("expected veth-a1b2c3d4b, got %s", got)
	}
}

func TestVethHostNameEndsDiffer(t *testing.T) {
	id := "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	if VethHostName(id, VethA) == VethHostName(id, VethB) {
		t.Fatal("host and container ends must differ")
	}
}

// The default-route gateway is the .1 address of the container
// /24, matching the bridge address CreateBridge assigns.
func TestBridgeGateway(t *testing.T) {
	t.Parallel()

	gateway, err := bridgeGateway("10.0.7.42/24")
	if err != nil {
		t.Fatalf("bridgeGateway: %v", err)
	}
	if got := gateway.String(); got != "10.0.7.1" {
		t.Fatalf("gateway = %s, want 10.0.7.1", got)
	}
	if _, err := bridgeGateway("not-a-cidr"); err == nil {
		t.Fatal("bridgeGateway accepted garbage input")
	}
}

// A failed host-end delete must retain the allocated IP: releasing
// it would hand an address still held by a live link to another
// workload. Both cleanup paths (post-setup and interior) share the
// rule, exercised here with stub deleters.
func TestFailVethRetainsIPOnDeleteFailure(t *testing.T) {
	cause := errors.New("boom")
	delErr := errors.New("link delete failed")
	failing := func(string) error { return delErr } //nolint:wrapcheck // test sentinel, no wrap target

	SetNodeSubnet(7)
	ip1, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip1: %v", err)
	}
	wrapped := failCreateVethWith("link set master", cause, "veth-deadbeefaa", ip1, failing)
	if wrapped == nil || !strings.Contains(wrapped.Error(), "cleanup") {
		t.Fatalf("expected cleanup error, got %v", wrapped)
	}
	next, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate next: %v", err)
	}
	if next == ip1 {
		t.Fatalf("failed delete released %s back to the pool for reuse", ip1)
	}

	// Interior path: same retention rule.
	wrapped = failVethReleaseIPWith("link set ns pid", "veth-deadbeefaa", next, cause, failing)
	if wrapped == nil || !strings.Contains(wrapped.Error(), "cleanup") {
		t.Fatalf("expected cleanup error, got %v", wrapped)
	}
	after, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate after: %v", err)
	}
	if after == next {
		t.Fatalf("failed interior delete released %s back to the pool for reuse", next)
	}
	SetNodeSubnet(0)
}

// A successful delete releases the IP for reuse on both paths.
func TestFailVethReleasesIPOnDeleteSuccess(t *testing.T) {
	cause := errors.New("boom")
	succeeding := func(string) error { return nil }

	SetNodeSubnet(8)
	ip1, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip1: %v", err)
	}
	wrapped := failCreateVethWith("link set master", cause, "veth-deadbeefaa", ip1, succeeding)
	if wrapped == nil || strings.Contains(wrapped.Error(), "cleanup") {
		t.Fatalf("expected plain wrapped cause, got %v", wrapped)
	}
	reused, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate reused: %v", err)
	}
	if reused != ip1 {
		t.Fatalf("successful delete did not release %s for reuse, got %s", ip1, reused)
	}

	wrapped = failVethReleaseIPWith("link set ns pid", "veth-deadbeefaa", reused, cause, succeeding)
	if wrapped == nil || strings.Contains(wrapped.Error(), "cleanup") {
		t.Fatalf("expected plain wrapped cause, got %v", wrapped)
	}
	reused2, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate reused2: %v", err)
	}
	if reused2 != reused {
		t.Fatalf("successful interior delete did not release %s, got %s", reused, reused2)
	}
	SetNodeSubnet(0)
}

func TestVethHostNameShortID(t *testing.T) {
	name := VethHostName("test-veth", VethA)
	if !strings.HasPrefix(name, "veth-") {
		t.Fatalf("expected veth- prefix, got %s", name)
	}
	if len(name) > 15 {
		t.Fatalf("interface name %s exceeds IFNAMSIZ length limit of 15 chars", name)
	}
}
