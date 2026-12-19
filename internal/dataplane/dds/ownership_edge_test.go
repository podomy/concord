// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"testing"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// TestOwnershipSharedOwnerDeterministic pins the shared owner rule.
//
// Shared delivery still flows to every writer, but the owner query
// reports the lowest GUID so repeated queries agree regardless of map
// iteration order.
func TestOwnershipSharedOwnerDeterministic(t *testing.T) {
	t.Parallel()

	recv := NewDataReceiver()
	first, second := ownershipWriters()
	var handle [16]byte
	handle[0] = 0x09

	err := recv.SetOwnershipKind(handle, OwnershipShared)
	if err != nil {
		t.Fatalf("set kind: %v", err)
	}

	_, _ = recv.OfferOwnership(handle, second)
	_, _ = recv.OfferOwnership(handle, first)

	want := first
	if bytes.Compare(second[:], first[:]) < 0 {
		want = second
	}

	for range 20 {
		got, ok := recv.OwnershipOwner(handle)
		if !ok {
			t.Fatalf("no shared owner recorded")
		}

		if got != want {
			t.Fatalf("shared owner = %x, want lowest %x", got, want)
		}
	}
}

// ownershipqos4Writers returns two ordered writer GUIDs for arbitration tests.
func ownershipqos4Writers() (WriterGUID, WriterGUID) {
	first := testWriterGUID()
	second := testWriterGUID()
	second[0]++
	return first, second
}

// TestOwnershipqos4AliveFilters pins dead writers lose arbitration.
func TestOwnershipqos4AliveFilters(t *testing.T) {
	t.Parallel()
	recv := NewDataReceiver()
	first, second := ownershipqos4Writers()
	var handle [16]byte
	handle[0] = 0xA1
	err := recv.SetOwnershipKind(handle, OwnershipExclusive)
	if err != nil {
		t.Fatalf("set kind: %v", err)
	}
	recv.SetOwnershipStrength(first, 10)
	recv.SetOwnershipStrength(second, 1)
	if _, ok := recv.OfferOwnership(handle, first); !ok {
		t.Fatalf("first offer must deliver when alone")
	}
	recv.SetOwnershipqos4Alive(first, false)
	owner, ok := recv.OfferOwnership(handle, second)
	if !ok {
		t.Fatalf("alive second must deliver when first is dead")
	}
	if owner != second {
		t.Fatalf("owner = %x, want second", owner)
	}
	if stored, ok := recv.OwnershipOwner(handle); !ok || stored != second {
		t.Fatalf("stored owner = %x, want second", stored)
	}
}

// TestOwnershipqos4DeadlineFilters pins deadline-missed writers lose arbitration.
func TestOwnershipqos4DeadlineFilters(t *testing.T) {
	t.Parallel()
	recv := NewDataReceiver()
	first, second := ownershipqos4Writers()
	var handle [16]byte
	handle[0] = 0xA2
	err := recv.SetOwnershipKind(handle, OwnershipExclusive)
	if err != nil {
		t.Fatalf("set kind: %v", err)
	}
	recv.SetOwnershipStrength(first, 20)
	recv.SetOwnershipStrength(second, 5)
	if _, ok := recv.OfferOwnership(handle, first); !ok {
		t.Fatalf("stronger first must deliver when alone")
	}
	recv.SetOwnershipqos4DeadlineMissed(first, true)
	owner, ok := recv.OfferOwnership(handle, second)
	if !ok {
		t.Fatalf("clean second must deliver when first missed deadline")
	}
	if owner != second {
		t.Fatalf("owner = %x, want second", owner)
	}
}

// TestOwnershipqos4NoEligibleReportsFalse pins no alive clean writer reports false.
func TestOwnershipqos4NoEligibleReportsFalse(t *testing.T) {
	t.Parallel()
	recv := NewDataReceiver()
	first, second := ownershipqos4Writers()
	var handle [16]byte
	handle[0] = 0xA3
	err := recv.SetOwnershipKind(handle, OwnershipExclusive)
	if err != nil {
		t.Fatalf("set kind: %v", err)
	}
	recv.SetOwnershipStrength(first, 10)
	recv.SetOwnershipStrength(second, 20)
	_, _ = recv.OfferOwnership(handle, first)
	_, _ = recv.OfferOwnership(handle, second)
	recv.SetOwnershipqos4Alive(first, false)
	recv.SetOwnershipqos4Alive(second, false)
	if _, ok := recv.OwnershipOwner(handle); ok {
		t.Fatalf("no eligible writer must report false")
	}
	if _, ok := recv.OfferOwnership(handle, first); ok {
		t.Fatalf("dead writer offer must not deliver")
	}
}

// TestOwnershipWireDecodeAndFeed pins PID 0x0011/0x0012 decode plus
// SEDP-fed arbitration: wire kind and strength reach the receiver and
// decide OfferOwnership without manual strength calls.
//
//nolint:cyclop // decode, fields, and arbitration asserts share one wire-to-owner flow by design
func TestOwnershipWireDecodeAndFeed(t *testing.T) {
	t.Parallel()

	params := []rtps.Param{
		{ID: writerQoSPIDOwnership, Value: EncodeOwnership(writerQoSOwnershipExclusive)},
		{ID: writerQoSPIDOwnershipStrength, Value: EncodeOwnershipStrength(-7)},
	}

	parsed, err := ParseWireQoSsedp3WithDefaults(params, true)
	if err != nil {
		t.Fatalf("parse wire qos: %v", err)
	}
	if parsed.OwnershipKind != writerQoSOwnershipExclusive {
		t.Fatalf("kind = %d, want exclusive", parsed.OwnershipKind)
	}
	if parsed.OwnershipStrength != -7 {
		t.Fatalf("strength = %d, want -7", parsed.OwnershipStrength)
	}

	guidBytes := make([]byte, 16)
	guidBytes[0] = 0xE3
	guidBytes[15] = 0x03

	fields, err := sedpEndpointFields(append(params,
		rtps.Param{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		rtps.Param{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		rtps.Param{ID: rtps.PIDEndpointGUID, Value: guidBytes},
	), true)
	if err != nil {
		t.Fatalf("endpoint fields: %v", err)
	}
	if !fields.hasOwnershipStrength || fields.ownershipStrength != -7 {
		t.Fatalf("fields strength = %d present=%v, want -7/true", fields.ownershipStrength, fields.hasOwnershipStrength)
	}

	// Feed two wire-strength writers through the backend path and
	// arbitrate with OfferOwnership alone.
	recv := NewDataReceiver()
	backend := &Backend{receiver: recv}

	idx := mustSEDPIndexWithPrefix(t, 0xE3)
	backend.sedp = idx

	peer := mustSEDPIndexWithPrefix(t, 0xE4)

	wireOffer := func(strength int32) *WireQoS {
		return &WireQoS{OwnershipKind: writerQoSOwnershipExclusive, OwnershipStrength: strength}
	}

	weak := mustSEDPWriter(t, peer, "/owned", "RIHS01_own")
	weak.IsReader = false
	weak.RxOWire = wireOffer(10)
	weak.OwnershipStrength = 10
	weak.HasOwnershipStrength = true
	if err := idx.UpsertRemote(weak); err != nil {
		t.Fatalf("upsert weak: %v", err)
	}

	strong := mustSEDPWriter(t, peer, "/owned", "RIHS01_own")
	strong.RxOWire = wireOffer(99)
	strong.OwnershipStrength = 99
	strong.HasOwnershipStrength = true
	if err := idx.UpsertRemote(strong); err != nil {
		t.Fatalf("upsert strong: %v", err)
	}

	var weakGUID, strongGUID WriterGUID
	copy(weakGUID[:12], weak.ID.Prefix[:])
	copy(weakGUID[12:16], weak.ID.Entity[:])
	copy(strongGUID[:12], strong.ID.Prefix[:])
	copy(strongGUID[12:16], strong.ID.Entity[:])

	// mustSEDPWriter declares locals on idx; force distinct entities so
	// the two remotes are separable.
	if weakGUID == strongGUID {
		t.Fatalf("test writers share GUID, want distinct")
	}

	backend.feedOwnershipForWriter(weakGUID)
	backend.feedOwnershipForWriter(strongGUID)

	var handle [16]byte
	handle[0] = 0x42

	if err := recv.SetOwnershipKind(handle, OwnershipExclusive); err != nil {
		t.Fatalf("set kind: %v", err)
	}

	owner, deliverable := recv.OfferOwnership(handle, strongGUID)
	if !deliverable || owner != strongGUID {
		t.Fatalf("strong offer owner=%x deliverable=%v, want strong deliver", owner, deliverable)
	}
	if _, deliverable := recv.OfferOwnership(handle, weakGUID); deliverable {
		t.Fatalf("weaker wire writer deliverable, want strength arbitration")
	}
}
