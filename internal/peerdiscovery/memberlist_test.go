// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"encoding/json"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/memberlist"
)

// TestBaseMemberlistConfigFastFailover pins the fast-failover probe
// profile: at N=3 memberlist's suspicionTimeout is
// SuspicionMult * max(1, log10(N)) * ProbeInterval, so mult 2 with a
// 600ms interval floors suspicion at 1.2s instead of the old 3s
// (mult 3, 1s default; also faster than the 200ms-interval attempt,
// whose 400ms floor neutered the fallbacks, see the invariant
// below). Timing itself is bench-verified; this asserts the profile
// values and the derived floor without a flaky live timing test.
func TestBaseMemberlistConfigFastFailover(t *testing.T) {
	t.Parallel()

	node := Node{
		ID:      uuid.New(),
		Address: netip.MustParseAddrPort("127.0.0.1:0"),
	}
	config, err := baseMemberlistConfig(nil, node, netip.Addr{}, make([]byte, 32))
	if err != nil {
		t.Fatalf("baseMemberlistConfig: %v", err)
	}
	if config.ProbeInterval != 600*time.Millisecond {
		t.Fatalf("ProbeInterval = %v, want 600ms", config.ProbeInterval)
	}
	if config.SuspicionMult != 2 {
		t.Fatalf("SuspicionMult = %d, want 2", config.SuspicionMult)
	}
	if config.ProbeTimeout != 500*time.Millisecond {
		t.Fatalf("ProbeTimeout = %v, want 500ms", config.ProbeTimeout)
	}
	// Invariant: ProbeInterval must exceed ProbeTimeout. In
	// memberlist v0.5.4 state.go, probeNode registers the ack
	// handler with a timeout of awareness.ScaleTimeout(
	// ProbeInterval) (setProbeChannels) and gives the TCP fallback
	// the deadline sent+probeInterval (sendPingAndWaitForAck). When
	// the handler expires it deletes the ackHandlers entry, so
	// late indirect acks are dropped by invokeAckHandler, and the
	// TCP fallback starts with its deadline already passed. A
	// ProbeInterval at or under ProbeTimeout therefore neuters
	// both fallbacks; above it, the direct timeout fires first
	// while the handler window still covers the fallbacks.
	if config.ProbeInterval <= config.ProbeTimeout {
		t.Fatalf("ProbeInterval = %v must exceed ProbeTimeout = %v (ack-handler expiry would neuter indirect/TCP fallbacks)",
			config.ProbeInterval, config.ProbeTimeout)
	}
	if config.IndirectChecks != 3 {
		t.Fatalf("IndirectChecks = %d, want 3", config.IndirectChecks)
	}
	if config.RetransmitMult != 4 {
		t.Fatalf("RetransmitMult = %d, want 4", config.RetransmitMult)
	}
	if config.GossipInterval != 200*time.Millisecond {
		t.Fatalf("GossipInterval = %v, want 200ms", config.GossipInterval)
	}
	if config.PushPullInterval != 15*time.Second {
		t.Fatalf("PushPullInterval = %v, want 15s unchanged", config.PushPullInterval)
	}

	// Derived suspicion floor at N=3, mirroring memberlist util.go:
	// nodeScale = max(1, log10(N)).
	nodeScale := math.Max(1.0, math.Log10(3))
	floor := time.Duration(float64(config.SuspicionMult) * nodeScale * float64(config.ProbeInterval))
	if floor >= 2*time.Second {
		t.Fatalf("suspicion floor at N=3 = %v, want < 2s (fast failover)", floor)
	}
}

func TestMemberState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   memberlist.NodeStateType
		want NodeState
	}{
		{memberlist.StateAlive, NodeStateAlive},
		{memberlist.StateSuspect, NodeStateSuspect},
		{memberlist.StateDead, NodeStateDead},
		{memberlist.StateLeft, NodeStateLeft},
		{memberlist.NodeStateType(99), NodeStateUnknown},
	}
	for _, tc := range cases {
		if got := memberState(tc.in); got != tc.want {
			t.Fatalf("memberState(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSetWorkloadCount(t *testing.T) {
	t.Parallel()

	delegate := &nodeMetadataDelegate{}
	delegate.meta = func() NodeMetadata {
		return NodeMetadata{
			CPUMHz:    2400.0,
			MemoryMB:  8192,
			Workloads: int(delegate.workloads.Load()),
		}
	}

	ms := &MemberService{delegate: delegate}

	ms.SetWorkloadCount(5)
	metaBytes := delegate.NodeMeta(512)

	if got := delegate.workloads.Load(); got != 5 {
		t.Fatalf("expected workload count 5, got %d", got)
	}

	if !testing.Short() {
		metaStr := string(metaBytes)
		if metaStr == "" {
			t.Fatal("expected non-empty NodeMeta JSON bytes")
		}
	}

	// Test nil MemberService does not panic.
	var nilService *MemberService
	nilService.SetWorkloadCount(10)
}

// SetPressure lands in gossiped metadata next to the workload count.
func TestSetPressure(t *testing.T) {
	t.Parallel()

	delegate := &nodeMetadataDelegate{}
	delegate.meta = func() NodeMetadata {
		return NodeMetadata{
			Workloads:   int(delegate.workloads.Load()),
			CPUPercent:  clampPressure(delegate.cpu.Load()),
			MemPercent:  clampPressure(delegate.mem.Load()),
			DiskPercent: clampPressure(delegate.disk.Load()),
		}
	}

	ms := &MemberService{delegate: delegate}

	ms.SetPressure(30, 40, 50)
	metaBytes := delegate.NodeMeta(512)

	var meta NodeMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.CPUPercent != 30 || meta.MemPercent != 40 || meta.DiskPercent != 50 {
		t.Fatalf("pressure = %d/%d/%d", meta.CPUPercent, meta.MemPercent, meta.DiskPercent)
	}
	if len(metaBytes) > 512 {
		t.Fatalf("metadata %d bytes exceeds gossip cap", len(metaBytes))
	}

	// Test nil MemberService does not panic.
	var nilService *MemberService
	nilService.SetPressure(1, 2, 3)
}
