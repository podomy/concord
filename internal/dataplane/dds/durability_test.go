// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/dataplane/core"
)

// TestDurabilityServiceGolden pins the exact wire bytes for Cyclone defaults.
func TestDurabilityServiceGolden(t *testing.T) {
	t.Parallel()

	value, err := EncodeDurabilityService(DefaultDurabilityServiceQoS())
	if err != nil {
		t.Fatalf("encode defaults: %v", err)
	}

	want := []byte{
		0x00, 0x00, 0x00, 0x00, // cleanup delay seconds 0
		0x00, 0x00, 0x00, 0x00, // cleanup delay fraction 0
		0x00, 0x00, 0x00, 0x00, // history kind keep last
		0x01, 0x00, 0x00, 0x00, // history depth 1
		0xFF, 0xFF, 0xFF, 0xFF, // max samples unlimited
		0xFF, 0xFF, 0xFF, 0xFF, // max instances unlimited
		0xFF, 0xFF, 0xFF, 0xFF, // max samples per instance unlimited
	}

	if !bytes.Equal(value, want) {
		t.Fatalf("golden bytes = %x, want %x", value, want)
	}

	decoded, err := DecodeDurabilityService(value, true)
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}

	if decoded != DefaultDurabilityServiceQoS() {
		t.Fatalf("decoded = %+v, want %+v", decoded, DefaultDurabilityServiceQoS())
	}
}

// TestDurabilityServiceGoldenConcord pins the facade depth 100 wire bytes.
func TestDurabilityServiceGoldenConcord(t *testing.T) {
	t.Parallel()

	value, err := EncodeDurabilityService(ConcordDurabilityServiceQoS())
	if err != nil {
		t.Fatalf("encode concord offer: %v", err)
	}

	if len(value) != durabilityServiceValueLen {
		t.Fatalf("length = %d, want %d", len(value), durabilityServiceValueLen)
	}

	decoded, err := DecodeDurabilityService(value, true)
	if err != nil {
		t.Fatalf("decode concord offer: %v", err)
	}

	if decoded.HistoryDepth != 100 {
		t.Fatalf("history depth = %d, want 100", decoded.HistoryDepth)
	}

	if decoded.MaxSamples != durabilityServiceUnlimited {
		t.Fatalf("max samples = %d, want unlimited", decoded.MaxSamples)
	}
}

// TestDurabilityServiceRoundTrip covers non-default values both endians.
//
//nolint:gocognit // test pins endian, depth, and caps breadth in one round trip, splitting would obscure intent
func TestDurabilityServiceRoundTrip(t *testing.T) {
	t.Parallel()

	cases := []DurabilityServiceQoS{
		DefaultDurabilityServiceQoS(),
		ConcordDurabilityServiceQoS(),
		{
			CleanupDelaySec:       5,
			CleanupDelayFrac:      100,
			HistoryKind:           durabilityServiceHistoryKeepAll,
			HistoryDepth:          7,
			MaxSamples:            100,
			MaxInstances:          10,
			MaxSamplesPerInstance: 5,
		},
	}

	for _, littleEndian := range []bool{true, false} {
		for _, q := range cases {
			value, err := EncodeDurabilityService(q)
			if err != nil {
				t.Fatalf("encode %+v: %v", q, err)
			}

			if littleEndian {
				decoded, err := DecodeDurabilityService(value, true)
				if err != nil {
					t.Fatalf("decode %+v: %v", q, err)
				}

				if decoded != q {
					t.Fatalf("round trip = %+v, want %+v", decoded, q)
				}

				continue
			}

			be := convertToBigEndian(t, value)
			decoded, err := DecodeDurabilityService(be, false)
			if err != nil {
				t.Fatalf("decode big endian %+v: %v", q, err)
			}

			if decoded != q {
				t.Fatalf("big endian round trip = %+v, want %+v", decoded, q)
			}
		}
	}
}

// convertToBigEndian swaps each 4 byte word for the endian test path.
func convertToBigEndian(t *testing.T, value []byte) []byte {
	t.Helper()

	if len(value)%4 != 0 {
		t.Fatalf("value length %d is not word aligned", len(value))
	}

	out := make([]byte, len(value))
	for off := 0; off < len(value); off += 4 {
		out[off] = value[off+3]
		out[off+1] = value[off+2]
		out[off+2] = value[off+1]
		out[off+3] = value[off]
	}

	return out
}

// TestDurabilityServiceDecodeRejects pins strict length checks.
func TestDurabilityServiceDecodeRejects(t *testing.T) {
	t.Parallel()

	for _, length := range []int{0, 4, 27, 29, 56} {
		_, err := DecodeDurabilityService(make([]byte, length), true)
		if err == nil {
			t.Fatalf("length %d decoded without error", length)
		}
	}
}

// TestDurabilityServiceValidate pins offer validation.
func TestDurabilityServiceValidate(t *testing.T) {
	t.Parallel()

	err := DefaultDurabilityServiceQoS().Validate()
	if err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}

	err = ConcordDurabilityServiceQoS().Validate()
	if err != nil {
		t.Fatalf("concord offer invalid: %v", err)
	}

	badKind := DefaultDurabilityServiceQoS()
	badKind.HistoryKind = 2
	err = badKind.Validate()
	if err == nil {
		t.Fatalf("history kind 2 validated without error")
	}

	zeroDepth := DefaultDurabilityServiceQoS()
	zeroDepth.HistoryDepth = 0
	err = zeroDepth.Validate()
	if err == nil {
		t.Fatalf("keep last depth 0 validated without error")
	}

	negativeDelay := DefaultDurabilityServiceQoS()
	negativeDelay.CleanupDelaySec = -1
	err = negativeDelay.Validate()
	if err == nil {
		t.Fatalf("negative cleanup delay validated without error")
	}

	negativeKeepAllDepth := DefaultDurabilityServiceQoS()
	negativeKeepAllDepth.HistoryKind = durabilityServiceHistoryKeepAll
	negativeKeepAllDepth.HistoryDepth = -1
	err = negativeKeepAllDepth.Validate()
	if err == nil {
		t.Fatalf("keep-all negative depth validated without error")
	}

	badLimit := DefaultDurabilityServiceQoS()
	badLimit.MaxSamples = -2
	err = badLimit.Validate()
	if err == nil {
		t.Fatalf("max samples -2 validated without error")
	}

	_, err = EncodeDurabilityService(badKind)
	if err == nil {
		t.Fatalf("encode of bad kind succeeded without error")
	}
}

// TestDepthNormMatrix pins unset plus set depths across all vendors.
func TestDepthNormMatrix(t *testing.T) {
	t.Parallel()

	cases := []struct {
		vendor    PeerVendor
		wantUnset uint64
	}{
		{VendorCyclone, 1},
		{VendorConcordCore, 10},
		{VendorConcordFacade, 100},
		{VendorUnknown, 10},
	}

	for _, c := range cases {
		if got := NormalizeDepthForVendor(0, c.vendor); got != c.wantUnset {
			t.Fatalf("vendor %s unset = %d, want %d", c.vendor, got, c.wantUnset)
		}

		for _, requested := range []uint64{1, 5, 42, 100, 1000} {
			if got := NormalizeDepthForVendor(requested, c.vendor); got != requested {
				t.Fatalf("vendor %s requested %d = %d, want passthrough", c.vendor, requested, got)
			}
		}
	}
}

// TestDepthNormUnsetEdges pins the zero vendor and zero depth edges.
func TestDepthNormUnsetEdges(t *testing.T) {
	t.Parallel()

	if got := NormalizeDepthForVendor(0, PeerVendor(99)); got != UnknownVendorUnsetDepth {
		t.Fatalf("out of range vendor unset = %d, want %d", got, UnknownVendorUnsetDepth)
	}

	if UnknownVendorUnsetDepth != ConcordCoreUnsetDepth {
		t.Fatalf("unknown default %d diverges from core %d", UnknownVendorUnsetDepth, ConcordCoreUnsetDepth)
	}

	report := NegotiateDepth(0, 0, VendorCyclone)
	if report.ResolvedRequested != ConcordCoreUnsetDepth {
		t.Fatalf("resolved requested = %d, want core %d", report.ResolvedRequested, ConcordCoreUnsetDepth)
	}

	if report.ResolvedPeer != CycloneUnsetDepth {
		t.Fatalf("resolved peer = %d, want cyclone %d", report.ResolvedPeer, CycloneUnsetDepth)
	}

	if report.EffectiveDepth != CycloneUnsetDepth {
		t.Fatalf("effective = %d, want %d", report.EffectiveDepth, CycloneUnsetDepth)
	}

	if report.Reduced {
		t.Fatalf("unset request must not report reduced")
	}
}

// TestDepthNormNegotiate pins the never-silently-reduce rule.
func TestDepthNormNegotiate(t *testing.T) {
	t.Parallel()

	cycloneShort := NegotiateDepth(100, 1, VendorCyclone)
	if cycloneShort.EffectiveDepth != 1 {
		t.Fatalf("effective = %d, want 1", cycloneShort.EffectiveDepth)
	}

	if !cycloneShort.Reduced {
		t.Fatalf("request 100 against peer 1 must report reduced")
	}

	generous := NegotiateDepth(1, 100, VendorConcordFacade)
	if generous.EffectiveDepth != 1 {
		t.Fatalf("effective = %d, want 1", generous.EffectiveDepth)
	}

	if generous.Reduced {
		t.Fatalf("request 1 against peer 100 must not report reduced")
	}

	unsetLocal := NegotiateDepth(0, 5, VendorCyclone)
	if unsetLocal.EffectiveDepth != 5 {
		t.Fatalf("effective = %d, want 5", unsetLocal.EffectiveDepth)
	}

	if unsetLocal.Reduced {
		t.Fatalf("unset request must not report reduced")
	}

	unsetPeer := NegotiateDepth(5, 0, VendorCyclone)
	if unsetPeer.ResolvedPeer != CycloneUnsetDepth {
		t.Fatalf("resolved peer = %d, want cyclone %d", unsetPeer.ResolvedPeer, CycloneUnsetDepth)
	}

	if unsetPeer.EffectiveDepth != 1 {
		t.Fatalf("effective = %d, want 1", unsetPeer.EffectiveDepth)
	}

	if !unsetPeer.Reduced {
		t.Fatalf("request 5 against unset cyclone peer must report reduced")
	}
}

// TestReplayBoundVolatile pins volatile keeps nothing.
func TestReplayBoundVolatile(t *testing.T) {
	t.Parallel()

	caps := ConcordDurabilityServiceQoS()
	for _, published := range []uint64{0, 1, 50, 1000} {
		if got := ReplayBound(published, 100, sedpDurabilityVolatile, caps); got != 0 {
			t.Fatalf("volatile published %d = %d, want 0", published, got)
		}
	}
}

// TestReplayBoundWriterDepth pins transient-local writer depth bounds.
func TestReplayBoundWriterDepth(t *testing.T) {
	t.Parallel()

	caps := DurabilityServiceQoS{}

	cases := []struct {
		published uint64
		depth     uint64
		want      uint64
	}{
		{8, 5, 5},
		{3, 5, 3},
		{150, 100, 100},
		{10, 0, 1},
		{0, 100, 0},
	}

	for _, c := range cases {
		got := ReplayBound(c.published, c.depth, sedpDurabilityTransientLocal, caps)
		if got != c.want {
			t.Fatalf("published %d depth %d = %d, want %d", c.published, c.depth, got, c.want)
		}
	}
}

// TestReplayBoundCaps pins caps constrain transient only, never transient-local.
func TestReplayBoundCaps(t *testing.T) {
	t.Parallel()

	cycloneCaps := DefaultDurabilityServiceQoS()

	// Transient-local replay ignores durability-service caps per spec.
	if got := ReplayBound(50, 100, sedpDurabilityTransientLocal, cycloneCaps); got != 50 {
		t.Fatalf("transient-local with cyclone caps = %d, want 50", got)
	}

	// Transient durability applies the caps history depth of 1.
	if got := ReplayBound(50, 100, 2, cycloneCaps); got != 1 {
		t.Fatalf("transient with cyclone caps = %d, want 1", got)
	}

	limited := DurabilityServiceQoS{
		HistoryKind:           durabilityServiceHistoryKeepLast,
		HistoryDepth:          20,
		MaxSamples:            3,
		MaxInstances:          durabilityServiceUnlimited,
		MaxSamplesPerInstance: durabilityServiceUnlimited,
	}

	if got := ReplayBound(50, 100, 2, limited); got != 3 {
		t.Fatalf("transient with max samples 3 = %d, want 3", got)
	}

	keepAll := DurabilityServiceQoS{
		HistoryKind:           durabilityServiceHistoryKeepAll,
		MaxSamples:            7,
		MaxInstances:          durabilityServiceUnlimited,
		MaxSamplesPerInstance: durabilityServiceUnlimited,
	}

	if got := ReplayBound(20, 100, 2, keepAll); got != 7 {
		t.Fatalf("transient keep-all with max samples 7 = %d, want 7", got)
	}

	if got := ReplayBound(50, 100, 99, cycloneCaps); got != 0 {
		t.Fatalf("unknown durability kind = %d, want fail-closed 0", got)
	}
}

// TestDurabilityServiceCompatMatch pins compatible pairs stay silent.
func TestDurabilityServiceCompatMatch(t *testing.T) {
	t.Parallel()

	equal := CheckDurabilityServiceCompat(DefaultDurabilityServiceQoS(), DefaultDurabilityServiceQoS())
	if !equal.Compatible {
		t.Fatalf("equal pair incompatible: %s", equal.Reason)
	}

	if equal.Reason != "" {
		t.Fatalf("compatible reason = %q, want empty", equal.Reason)
	}

	offer := ConcordDurabilityServiceQoS()
	request := DefaultDurabilityServiceQoS()
	smaller := CheckDurabilityServiceCompat(offer, request)
	if !smaller.Compatible {
		t.Fatalf("smaller request incompatible: %s", smaller.Reason)
	}

	unstated := DurabilityServiceQoS{}
	unstatedCaps := CheckDurabilityServiceCompat(unstated, DefaultDurabilityServiceQoS())
	if !unstatedCaps.Compatible {
		t.Fatalf("unstated offer incompatible: %s", unstatedCaps.Reason)
	}
}

// TestDurabilityServiceCompatMismatch pins distinct mismatch reasons.
func TestDurabilityServiceCompatMismatch(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		offered   DurabilityServiceQoS
		requested DurabilityServiceQoS
		wantFrag  string
	}{
		{
			name:      "cleanup delay",
			offered:   DefaultDurabilityServiceQoS(),
			requested: DurabilityServiceQoS{CleanupDelaySec: 5, HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 1, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: -1},
			wantFrag:  "service_cleanup_delay",
		},
		{
			name:      "history kind",
			offered:   DefaultDurabilityServiceQoS(),
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepAll, HistoryDepth: 1, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: -1},
			wantFrag:  "keep_all history",
		},
		{
			name:      "history depth",
			offered:   DefaultDurabilityServiceQoS(),
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 10, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: -1},
			wantFrag:  "history depth",
		},
		{
			name:      "max samples",
			offered:   DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: 10, MaxInstances: -1, MaxSamplesPerInstance: -1},
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: 20, MaxInstances: -1, MaxSamplesPerInstance: -1},
			wantFrag:  "max_samples",
		},
		{
			name:      "max samples unlimited",
			offered:   DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: 10, MaxInstances: -1, MaxSamplesPerInstance: -1},
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: -1},
			wantFrag:  "max_samples unlimited",
		},
		{
			name:      "max instances",
			offered:   DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: -1, MaxInstances: 2, MaxSamplesPerInstance: -1},
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: -1, MaxInstances: 4, MaxSamplesPerInstance: -1},
			wantFrag:  "max_instances",
		},
		{
			name:      "max samples per instance",
			offered:   DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: 2},
			requested: DurabilityServiceQoS{HistoryKind: durabilityServiceHistoryKeepLast, HistoryDepth: 5, MaxSamples: -1, MaxInstances: -1, MaxSamplesPerInstance: 9},
			wantFrag:  "max_samples_per_instance",
		},
	}

	for _, c := range cases {
		result := CheckDurabilityServiceCompat(c.offered, c.requested)
		if result.Compatible {
			t.Fatalf("%s: compatible, want mismatch", c.name)
		}

		if !strings.Contains(result.Reason, c.wantFrag) {
			t.Fatalf("%s: reason %q misses %q", c.name, result.Reason, c.wantFrag)
		}
	}
}

// TestDurabilityServiceParam pins the SEDP parameter wrapper.
func TestDurabilityServiceParam(t *testing.T) {
	t.Parallel()

	param, err := DurabilityServiceParam(ConcordDurabilityServiceQoS())
	if err != nil {
		t.Fatalf("param: %v", err)
	}

	if param.ID != PIDDurabilityService {
		t.Fatalf("param id = %#04x, want %#04x", param.ID, PIDDurabilityService)
	}

	if PIDDurabilityService != 0x001e {
		t.Fatalf("param id = %#04x, want spec 0x001e", PIDDurabilityService)
	}

	decoded, err := DecodeDurabilityService(param.Value, true)
	if err != nil {
		t.Fatalf("decode param value: %v", err)
	}

	if decoded != ConcordDurabilityServiceQoS() {
		t.Fatalf("param round trip = %+v, want %+v", decoded, ConcordDurabilityServiceQoS())
	}
}

// TestDurabilityServiceCompatRejectsUnknownKind pins fail-closed unknown history kinds.
func TestDurabilityServiceCompatRejectsUnknownKind(t *testing.T) {
	t.Parallel()

	offered := DefaultDurabilityServiceQoS()
	requested := DefaultDurabilityServiceQoS()
	requested.HistoryKind = 99
	result := CheckDurabilityServiceCompat(offered, requested)
	if result.Compatible {
		t.Fatalf("requested kind 99 compatible, want mismatch")
	}
	if !strings.Contains(result.Reason, "history kind") {
		t.Fatalf("reason %q misses history kind", result.Reason)
	}

	swapped := CheckDurabilityServiceCompat(requested, offered)
	if swapped.Compatible {
		t.Fatalf("offered kind 99 compatible, want mismatch")
	}
	if !strings.Contains(swapped.Reason, "history kind") {
		t.Fatalf("swapped reason %q misses history kind", swapped.Reason)
	}
}

// TestDurabilityServiceCompatRejectsNegativeDepth pins negative depth as mismatch.
func TestDurabilityServiceCompatRejectsNegativeDepth(t *testing.T) {
	t.Parallel()

	offered := DefaultDurabilityServiceQoS()
	requested := DefaultDurabilityServiceQoS()
	requested.HistoryDepth = -5
	result := CheckDurabilityServiceCompat(offered, requested)
	if result.Compatible {
		t.Fatalf("requested depth -5 compatible, want mismatch")
	}
	if !strings.Contains(result.Reason, "history depth") {
		t.Fatalf("reason %q misses history depth", result.Reason)
	}

	offeredBad := DefaultDurabilityServiceQoS()
	offeredBad.HistoryDepth = -1
	requestGood := DefaultDurabilityServiceQoS()
	swapped := CheckDurabilityServiceCompat(offeredBad, requestGood)
	if swapped.Compatible {
		t.Fatalf("offered depth -1 compatible, want mismatch")
	}
	if !strings.Contains(swapped.Reason, "history depth") {
		t.Fatalf("swapped reason %q misses history depth", swapped.Reason)
	}
}

// TestDurabilityServiceCompatRejectsMalformedLimits pins limits below -1 as mismatch.
func TestDurabilityServiceCompatRejectsMalformedLimits(t *testing.T) {
	t.Parallel()

	offered := DefaultDurabilityServiceQoS()
	offered.MaxSamples = 10
	requested := DefaultDurabilityServiceQoS()
	requested.MaxSamples = -5
	result := CheckDurabilityServiceCompat(offered, requested)
	if result.Compatible {
		t.Fatalf("requested max_samples -5 vs offered 10 compatible, want mismatch")
	}
	if !strings.Contains(result.Reason, "max_samples") {
		t.Fatalf("reason %q misses max_samples", result.Reason)
	}

	bothBadOffered := DefaultDurabilityServiceQoS()
	bothBadOffered.MaxSamples = -5
	bothBadRequested := DefaultDurabilityServiceQoS()
	bothBadRequested.MaxSamples = -5
	both := CheckDurabilityServiceCompat(bothBadOffered, bothBadRequested)
	if both.Compatible {
		t.Fatalf("requested -5 vs offered -5 compatible, want mismatch")
	}
	if !strings.Contains(both.Reason, "max_samples") {
		t.Fatalf("both reason %q misses max_samples", both.Reason)
	}
}

// TestDurabilityServiceCompatRejectsNegativeCleanupDelay pins negative delay as mismatch.
func TestDurabilityServiceCompatRejectsNegativeCleanupDelay(t *testing.T) {
	t.Parallel()

	infinite := DefaultDurabilityServiceQoS()
	infinite.CleanupDelaySec = int32(durabilityServiceInfiniteSec)
	infinite.CleanupDelayFrac = durabilityServiceInfiniteFrac
	negative := DefaultDurabilityServiceQoS()
	negative.CleanupDelaySec = -5
	result := CheckDurabilityServiceCompat(infinite, negative)
	if result.Compatible {
		t.Fatalf("infinite offer vs requested delay -5 compatible, want mismatch")
	}
	if !strings.Contains(result.Reason, "service_cleanup_delay") {
		t.Fatalf("reason %q misses service_cleanup_delay", result.Reason)
	}

	bothNegativeOffered := DefaultDurabilityServiceQoS()
	bothNegativeOffered.CleanupDelaySec = -5
	bothNegativeRequested := DefaultDurabilityServiceQoS()
	bothNegativeRequested.CleanupDelaySec = -5
	both := CheckDurabilityServiceCompat(bothNegativeOffered, bothNegativeRequested)
	if both.Compatible {
		t.Fatalf("equal negative delays compatible, want mismatch")
	}
	if !strings.Contains(both.Reason, "service_cleanup_delay") {
		t.Fatalf("both reason %q misses service_cleanup_delay", both.Reason)
	}
}

// TestDurabilityReplayMalformedCapsFailClosed pins fail-closed replay bounds.
func TestDurabilityReplayMalformedCapsFailClosed(t *testing.T) {
	t.Parallel()

	good := DefaultDurabilityServiceQoS()
	good.HistoryKind = durabilityServiceHistoryKeepLast
	good.HistoryDepth = 10
	if got := ReplayBound(100, 10, durabilityKindTransient, good); got == 0 {
		t.Fatalf("sane caps replay = 0, want positive")
	}

	bad := good
	bad.MaxSamples = -5
	if got := ReplayBound(100, 10, durabilityKindTransient, bad); got != 0 {
		t.Fatalf("malformed max samples replay = %d, want 0 fail-closed", got)
	}

	badDepth := good
	badDepth.HistoryDepth = -5
	if got := ReplayBound(100, 10, durabilityKindTransient, badDepth); got != 0 {
		t.Fatalf("malformed depth replay = %d, want 0 fail-closed", got)
	}

	badMulti := good
	badMulti.MaxSamplesPerInstance = -5
	if got := ReplayBoundWithInstances(100, 10, durabilityKindTransient, badMulti, 3); got != 0 {
		t.Fatalf("malformed per-instance replay = %d, want 0 fail-closed", got)
	}

	unlimited := good
	unlimited.MaxSamples = -1
	if got := ReplayBound(100, 10, durabilityKindTransient, unlimited); got == 0 {
		t.Fatalf("unlimited -1 replay = 0, want positive (unlimited is not malformed)")
	}
}

// coreDefaultQoSForqos4Test returns a resolved core default profile for service tests.
func coreDefaultQoSForqos4Test() core.QoSProfile {
	return core.ResolveSystemDefaults(core.DefaultQoS())
}

// TestCheckqos4CompatibilityVolatileTransientLocalIdentical pins byte-identical paths.
func TestCheckqos4CompatibilityVolatileTransientLocalIdentical(t *testing.T) {
	t.Parallel()
	caps := DefaultDurabilityServiceQoS()
	badCaps := DurabilityServiceQoS{HistoryKind: 99}
	offered := coreDefaultQoSForqos4Test()
	requested := coreDefaultQoSForqos4Test()
	requested.Durability = core.DurabilityTransientLocal
	report := Checkqos4CompatibilityWithDurabilityService(offered, requested, caps, caps)
	if report.Compatible {
		t.Fatalf("volatile versus transient local must stay incompatible")
	}
	offered.Durability = core.DurabilityTransientLocal
	requested.Durability = core.DurabilityVolatile
	report = Checkqos4CompatibilityWithDurabilityService(offered, requested, badCaps, badCaps)
	if !report.Compatible {
		t.Fatalf("transient local versus volatile must ignore caps, got %q", report.Reason())
	}
}

// TestCheckqos4CompatibilityTransientEnforcesService pins transient kinds enforce caps.
func TestCheckqos4CompatibilityTransientEnforcesService(t *testing.T) {
	t.Parallel()
	offered := coreDefaultQoSForqos4Test()
	requested := coreDefaultQoSForqos4Test()
	offered.Durability = core.Durabilityqos4Transient
	requested.Durability = core.Durabilityqos4Transient
	offerCaps := DefaultDurabilityServiceQoS()
	requestCaps := DefaultDurabilityServiceQoS()
	requestCaps.HistoryDepth = 10
	report := Checkqos4CompatibilityWithDurabilityService(offered, requested, offerCaps, requestCaps)
	if report.Compatible {
		t.Fatalf("transient depth 1 versus 10 must mismatch on service")
	}
	if len(report.Errors) == 0 {
		t.Fatalf("service mismatch must error")
	}
	// Matching caps stay compatible.
	requestCaps.HistoryDepth = 1
	report = Checkqos4CompatibilityWithDurabilityService(offered, requested, offerCaps, requestCaps)
	if !report.Compatible {
		t.Fatalf("matching transient caps must stay compatible, got %q", report.Reason())
	}
}

// TestCheckqos4CompatibilityPersistentEnforcesService pins persistent kinds enforce caps.
func TestCheckqos4CompatibilityPersistentEnforcesService(t *testing.T) {
	t.Parallel()
	offered := coreDefaultQoSForqos4Test()
	requested := coreDefaultQoSForqos4Test()
	offered.Durability = core.Durabilityqos4Persistent
	requested.Durability = core.Durabilityqos4Persistent
	offerCaps := DefaultDurabilityServiceQoS()
	requestCaps := DefaultDurabilityServiceQoS()
	requestCaps.HistoryDepth = 10
	report := Checkqos4CompatibilityWithDurabilityService(offered, requested, offerCaps, requestCaps)
	if report.Compatible {
		t.Fatalf("persistent depth 1 versus 10 must mismatch on service")
	}
}

// lifespanSample carries one source timestamp for sweep tests.
type lifespanSample struct {
	sourceNanos int64
	payload     int
}

// lifespanTimestamp extracts the source timestamp of one sample.
func lifespanTimestamp(s lifespanSample) int64 {
	return s.sourceNanos
}

// TestExpiredByLifespan pins the per sample expiry predicate.
func TestExpiredByLifespan(t *testing.T) {
	t.Parallel()
	lifespan := core.NewDuration(10, 0)
	const lifespanNanos = int64(10000000000)
	if ExpiredByLifespan(lifespanNanos, 0, core.UnspecifiedDuration()) {
		t.Fatal("unspecified lifespan must never expire")
	}
	if ExpiredByLifespan(lifespanNanos, 0, core.InfiniteDuration()) {
		t.Fatal("infinite lifespan must never expire")
	}
	if ExpiredByLifespan(lifespanNanos, lifespanNanos, lifespan) {
		t.Fatal("fresh sample at exactly now must not expire")
	}
	if !ExpiredByLifespan(2*lifespanNanos+1, 0, lifespan) {
		t.Fatal("sample older than lifespan must expire")
	}
	if ExpiredByLifespan(lifespanNanos, lifespanNanos+1, lifespan) {
		t.Fatal("future source timestamp must never expire")
	}
	if !ExpiredByLifespan(0, 0, core.Duration{Seconds: -1}) {
		t.Fatal("negative lifespan must expire fail-closed")
	}
	if !ExpiredByLifespan(0, 0, core.Duration{Seconds: 1, Nanoseconds: 1000000000}) {
		t.Fatal("oversized lifespan must expire fail-closed")
	}
	if !ExpiredByLifespan(0, 0, core.BestAvailableDuration()) {
		t.Fatal("sentinel lifespan must expire fail-closed")
	}
}

// TestSweepLifespan pins filtering keeps order and counts expired.
func TestSweepLifespan(t *testing.T) {
	t.Parallel()
	lifespan := core.NewDuration(10, 0)
	samples := []lifespanSample{
		{sourceNanos: 0, payload: 1},
		{sourceNanos: 5000000000, payload: 2},
		{sourceNanos: 95000000000, payload: 3},
	}
	kept, expired := SweepLifespan(100000000000, lifespan, samples, lifespanTimestamp)
	if expired != 2 {
		t.Fatalf("expired = %d, want 2", expired)
	}
	if len(kept) != 1 || kept[0].payload != 3 {
		t.Fatalf("kept = %+v, want only payload 3", kept)
	}
	kept, expired = SweepLifespan(100000000000, core.UnspecifiedDuration(), samples, lifespanTimestamp)
	if expired != 0 || len(kept) != 3 {
		t.Fatalf("unspecified lifespan must keep all: kept=%+v expired=%d", kept, expired)
	}
	kept, expired = SweepLifespan(100000000000, core.InfiniteDuration(), samples, lifespanTimestamp)
	if expired != 0 || len(kept) != 3 {
		t.Fatalf("infinite lifespan must keep all: kept=%+v expired=%d", kept, expired)
	}
	if kept, expired := SweepLifespan(0, lifespan, nil, lifespanTimestamp); expired != 0 || len(kept) != 0 {
		t.Fatalf("empty input must stay empty: kept=%+v expired=%d", kept, expired)
	}
	malformed := []lifespanSample{{sourceNanos: 0, payload: 1}}
	if _, expired := SweepLifespan(0, core.Duration{Seconds: -1}, malformed, lifespanTimestamp); expired != 1 {
		t.Fatalf("malformed lifespan must drop every sample fail-closed, expired=%d", expired)
	}
}
