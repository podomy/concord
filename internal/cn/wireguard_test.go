// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestEnsureWGKeys(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	key, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("unexpected error generating wireguard keys: %v", err)
	}

	if key.Private == "" || key.Public == "" {
		t.Fatalf("expected non-empty private and public keys, got %+v", key)
	}

	privKey, err := wgtypes.ParseKey(key.Private)
	if err != nil {
		t.Fatalf("failed to parse private key: %v", err)
	}

	if privKey.PublicKey().String() != key.Public {
		t.Fatalf("public key mismatch: expected %s, got %s", privKey.PublicKey().String(), key.Public)
	}

	// Calling again should load the existing key from disk.
	secondKey, err := EnsureWGKeys()
	if err != nil {
		t.Fatalf("unexpected error re-loading wireguard keys: %v", err)
	}

	if secondKey.Private != key.Private || secondKey.Public != key.Public {
		t.Fatalf("expected cached keys to match: %+v vs %+v", key, secondKey)
	}

	// Verify file permissions are 0600.
	keyPath := filepath.Join(tmpDir, "concord", "wireguard", "wg.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file mode, got %o", info.Mode().Perm())
	}
}

func TestWGInterfaceName(t *testing.T) {
	nodeID := uuid.MustParse("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	name := WGInterfaceName(nodeID)

	if !strings.HasPrefix(name, "wg-") {
		t.Fatalf("expected wg- prefix, got %s", name)
	}

	// Linux IFNAMSIZ is 16 bytes (including null terminator), so max length is 15.
	if len(name) > 15 {
		t.Fatalf("interface name %s exceeds IFNAMSIZ length limit of 15 chars", name)
	}

	if name != "wg-a1b2c3d4e5f6" {
		t.Fatalf("expected wg-a1b2c3d4e5f6, got %s", name)
	}
}

func TestSetNodeSubnetAndAllocateIP(t *testing.T) {
	SetNodeSubnet(3)
	ip1, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip1 != "10.0.3.2/24" {
		t.Fatalf("expected 10.0.3.2/24, got %s", ip1)
	}

	ip2, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip2 != "10.0.3.3/24" {
		t.Fatalf("expected 10.0.3.3/24, got %s", ip2)
	}

	SetNodeSubnet(0)
	ip0, err := AllocateIP()
	if err != nil {
		t.Fatalf("allocate ip: %v", err)
	}
	if ip0 != "10.0.0.2/24" {
		t.Fatalf("expected 10.0.0.2/24, got %s", ip0)
	}
}

// AllocateIP fails closed at the /24 edge instead of spilling Next() into
// the next node's subnet: overlapping container IPs across nodes must be
// an explicit error, never a silent reuse.
func TestAllocateIPExhaustionFailsClosed(t *testing.T) {
	SetNodeSubnet(9)
	t.Cleanup(func() { SetNodeSubnet(0) })
	// Pool is .2 through .255: 254 addresses.
	for i := range 254 {
		if _, err := AllocateIP(); err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
	}
	if _, err := AllocateIP(); err == nil {
		t.Fatal("expected exhaustion error after 254 allocations, got nil")
	} else if !strings.Contains(err.Error(), "10.0.9.0/24") {
		t.Fatalf("exhaustion error names no subnet: %v", err)
	}
	// Still exhausted on the next call: the cursor never advances past the edge.
	if _, err := AllocateIP(); err == nil {
		t.Fatal("expected sticky exhaustion error, got nil")
	}
}
