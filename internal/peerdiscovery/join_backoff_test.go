// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peerdiscovery

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The first failure waits about the base: 5s plus up to 25 percent
// jitter, never less than the base.
func TestJoinDelayBase(t *testing.T) {
	t.Parallel()

	for range 50 {
		if got := joinDelay(1); got < joinBackoffBase || got > joinBackoffBase+joinBackoffBase/4+time.Second {
			t.Fatalf("delay(1) = %v, want within 5s..~6.25s", got)
		}
	}
}

// Failures double the wait and the ceiling holds at 5m plus jitter.
func TestJoinDelayCaps(t *testing.T) {
	t.Parallel()

	base := joinBackoffBase
	for f := 1; f <= 20; f++ {
		if base > joinBackoffMax {
			base = joinBackoffMax
		}
		got := joinDelay(f)
		if got < base || got > base+base/4+time.Second {
			t.Fatalf("delay(%d) = %v, want within %v..%v", f, got, base, base+base/4)
		}
		base *= 2
	}
}

// A failed round gates the address until its window expires; success
// clears it. Skipped addresses keep their window.
func TestJoinFilterAndRecord(t *testing.T) {
	t.Parallel()

	m := &MemberService{}
	dead := netip.MustParseAddrPort("10.0.0.9:7946")
	other := netip.MustParseAddrPort("10.0.0.10:7946")

	sentinel := errors.New("dial refused")
	m.joinRecord([]netip.AddrPort{dead}, sentinel)
	if got := m.joinFilter([]netip.AddrPort{dead, other}); len(got) != 1 || got[0] != other {
		t.Fatalf("filter = %v, want only %v", got, other)
	}

	m.joinRecord([]netip.AddrPort{other}, nil)
	if got := m.joinFilter([]netip.AddrPort{dead, other}); len(got) != 1 || got[0] != other {
		t.Fatalf("filter after unrelated success = %v, want only %v", got, other)
	}

	m.joinRecord([]netip.AddrPort{dead}, nil)
	if got := m.joinFilter([]netip.AddrPort{dead}); len(got) != 1 {
		t.Fatalf("filter after success = %v, want attemptable", got)
	}
}

// Backoff entries prune by age and cap size in joinFilter: stale
// entries (not attempted within joinMissMaxAge) drop, and past
// maxJoinMisses the least recently attempted entries evict first.
func TestJoinFilterPrunesStaleAndExcess(t *testing.T) {
	t.Parallel()

	now := time.Now()
	stale := netip.MustParseAddrPort("10.0.0.9:7946")
	fresh := netip.MustParseAddrPort("10.0.0.10:7946")
	m := &MemberService{joinMisses: map[string]*joinMiss{
		stale.String(): {failures: 3, nextOK: now.Add(-time.Hour), last: now.Add(-2 * joinMissMaxAge)},
		fresh.String(): {failures: 1, nextOK: now.Add(time.Minute), last: now},
	}}

	got := m.joinFilter([]netip.AddrPort{fresh})
	if len(got) != 0 {
		t.Fatalf("filter = %v, want fresh still backing off", got)
	}
	m.joinMu.Lock()
	_, staleKept := m.joinMisses[stale.String()]
	_, freshKept := m.joinMisses[fresh.String()]
	m.joinMu.Unlock()
	if staleKept {
		t.Fatal("stale join miss not pruned")
	}
	if !freshKept {
		t.Fatal("fresh join miss pruned")
	}

	// Cap: overfill with staggered last attempts; the oldest evict.
	capped := &MemberService{joinMisses: make(map[string]*joinMiss, maxJoinMisses+4)}
	var oldestKey, newestKey string
	for i := range maxJoinMisses + 4 {
		addr := netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.1.%d.%d", i/64, i%64)), 7946)
		key := addr.String()
		if i == 0 {
			oldestKey = key
		}
		newestKey = key
		capped.joinMisses[key] = &joinMiss{
			failures: 1,
			nextOK:   now.Add(time.Minute),
			last:     now.Add(-time.Duration(maxJoinMisses-i) * time.Second),
		}
	}
	capped.joinFilter(nil)
	capped.joinMu.Lock()
	size := len(capped.joinMisses)
	_, oldestKept := capped.joinMisses[oldestKey]
	_, newestKept := capped.joinMisses[newestKey]
	capped.joinMu.Unlock()
	if size != maxJoinMisses {
		t.Fatalf("joinMisses size = %d, want cap %d", size, maxJoinMisses)
	}
	if oldestKept {
		t.Fatal("oldest join miss kept past cap")
	}
	if !newestKept {
		t.Fatal("newest join miss evicted past cap")
	}
}

// The join error carries the local fingerprint and the mismatch hint;
// without a fingerprint the legacy prefix stays byte-identical.
func TestJoinErrFingerprint(t *testing.T) {
	t.Parallel()

	base := errors.New("no route to host")
	withFP := joinErr(base, "abc123")
	if !errors.Is(withFP, base) {
		t.Fatal("join error must wrap the memberlist error")
	}
	msg := withFP.Error()
	if !strings.Contains(msg, "abc123") || !strings.Contains(msg, "secret.key") {
		t.Fatalf("join error = %q, want fingerprint and hint", msg)
	}
	if !strings.HasPrefix(msg, "list join") {
		t.Fatalf("join error = %q, want stable prefix", msg)
	}

	plain := joinErr(base, "")
	if plain.Error() != "list join: no route to host" {
		t.Fatalf("join error = %q, want legacy text", plain.Error())
	}
}

// joinRecord prunes too: stale entries drop and the cap holds on
// the record path alone, without a following joinFilter pass.
func TestJoinRecordPrunesStaleAndExcess(t *testing.T) {
	t.Parallel()

	now := time.Now()
	m := &MemberService{joinMisses: make(map[string]*joinMiss, maxJoinMisses+4)}
	stale := netip.MustParseAddrPort("10.0.0.9:7946")
	m.joinMisses[stale.String()] = &joinMiss{failures: 1, nextOK: now, last: now.Add(-2 * joinMissMaxAge)}
	var oldestKey string
	for i := range maxJoinMisses + 4 {
		addr := netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.2.%d.%d", i/64, i%64)), 7946)
		key := addr.String()
		if i == 0 {
			oldestKey = key
		}
		m.joinMisses[key] = &joinMiss{
			failures: 1,
			nextOK:   now.Add(time.Minute),
			last:     now.Add(-time.Duration(maxJoinMisses-i) * time.Second),
		}
	}

	fresh := netip.MustParseAddrPort("10.3.0.1:7946")
	m.joinRecord([]netip.AddrPort{fresh}, errors.New("dial refused"))

	m.joinMu.Lock()
	size := len(m.joinMisses)
	_, staleKept := m.joinMisses[stale.String()]
	_, oldestKept := m.joinMisses[oldestKey]
	_, freshKept := m.joinMisses[fresh.String()]
	m.joinMu.Unlock()
	if staleKept {
		t.Fatal("stale join miss kept after joinRecord")
	}
	if size > maxJoinMisses {
		t.Fatalf("joinMisses size = %d past cap %d after joinRecord", size, maxJoinMisses)
	}
	if oldestKept {
		t.Fatal("oldest join miss kept past cap after joinRecord")
	}
	if !freshKept {
		t.Fatal("just-recorded join miss evicted by joinRecord prune")
	}
}

// memberAddrDialable gates gossiped member endpoints: loopback
// (same-host clusters) and ordinary underlay pass; unspecified,
// multicast, link-local, overlay, zero-port, and invalid skip.
// Self is not special here (see memberAddrDialable docs): a
// loopback self address passes the gate and consumers drop self.
func TestMemberAddrDialable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		addr string
		port uint16
		want bool
	}{
		{"loopback v4", "127.0.0.1", 7946, true},
		{"loopback v6", "::1", 7946, true},
		{"underlay v4", "192.0.2.10", 7946, true},
		{"underlay v6", "2001:db8::1", 7946, true},
		{"unspecified v4", "0.0.0.0", 7946, false},
		{"unspecified v6", "::", 7946, false},
		{"multicast v4", "224.0.0.9", 7946, false},
		{"multicast v6", "ff02::1", 7946, false},
		{"link-local v4", "169.254.1.2", 7946, false},
		{"link-local v6", "fe80::1", 7946, false},
		{"overlay", "10.0.5.6", 7946, false},
		{"zero port", "192.0.2.10", 0, false},
		{"invalid addr", "", 7946, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr := netip.Addr{}
			if tc.addr != "" {
				addr = netip.MustParseAddr(tc.addr)
			}
			if got := memberAddrDialable(addr, tc.port); got != tc.want {
				t.Fatalf("memberAddrDialable(%q, %d) = %v, want %v", tc.addr, tc.port, got, tc.want)
			}
		})
	}
}
