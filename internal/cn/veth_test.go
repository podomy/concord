// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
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

func TestVethHostNameShortID(t *testing.T) {
	name := VethHostName("test-veth", VethA)
	if !strings.HasPrefix(name, "veth-") {
		t.Fatalf("expected veth- prefix, got %s", name)
	}
	if len(name) > 15 {
		t.Fatalf("interface name %s exceeds IFNAMSIZ length limit of 15 chars", name)
	}
}
