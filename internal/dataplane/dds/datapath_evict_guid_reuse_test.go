// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"errors"
	"testing"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/core"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// TestEvictWriterClearsDeliveredForGuidReuse checks GUID reuse restarts clean.
//
// EvictWriter must drop the delivered set alongside sequence tracking so a
// later writer reusing the GUID accepts old sequences as fresh instead of
// reporting stale duplicates.
func TestEvictWriterClearsDeliveredForGuidReuse(t *testing.T) {
	t.Parallel()

	recv := NewDataReceiver()
	guid := testWriterGUID()
	sink := &recordingWriter{}
	pub := mustNewPublisher(t, guid, sink)
	mustPublish(t, pub, dataplane.OutgoingMessage{TopicName: "/evict", TypeName: "std_msgs__msg__String", Payload: encodeTestString(t, "a")})
	mustPublish(t, pub, dataplane.OutgoingMessage{TopicName: "/evict", TypeName: "std_msgs__msg__String", Payload: encodeTestString(t, "b")})

	first := sink.frameAt(t, 0)
	second := sink.frameAt(t, 1)
	mustTake(t, recv, first)
	mustTake(t, recv, second)

	if _, err := recv.Take(first); !errors.Is(err, ErrStaleSequence) {
		t.Fatalf("duplicate before evict = %v, want ErrStaleSequence", err)
	}

	recv.EvictWriter(guid)

	if _, err := recv.Take(first); err != nil {
		t.Fatalf("reused guid take = %v, want accept after evict", err)
	}

	if got := recv.LostCount(); got != 0 {
		t.Fatalf("lost = %d, want 0 with no gaps", got)
	}

	if _, err := recv.Take(second); err != nil {
		t.Fatalf("second take after reuse = %v, want accept", err)
	}
}

// TestEvictWriterClearsFragAndRouteKey pins GUID-reuse cleanup for
// inbound fragment reassembly and partition route keys.
func TestEvictWriterClearsFragAndRouteKey(t *testing.T) {
	t.Parallel()

	guid := testWriterGUID()
	reasm := newFragReassembler(nil)

	_, done, err := reasm.add(guid, mustPartialFrag(t, guid))
	if err != nil {
		t.Fatalf("add partial frag: %v", err)
	}
	if done {
		t.Fatalf("partial frag completed, want incomplete")
	}

	backend := &Backend{
		fragReasm:          reasm,
		partitionRouteKeys: map[WriterGUID]string{guid: "rt/chatter|"},
	}

	backend.evictWriter(guid)

	reasm.mu.Lock()
	entries := len(reasm.entries)
	reasm.mu.Unlock()
	if entries != 0 {
		t.Fatalf("frag entries after evict = %d, want 0", entries)
	}

	backend.mu.RLock()
	_, kept := backend.partitionRouteKeys[guid]
	backend.mu.RUnlock()
	if kept {
		t.Fatalf("partition route key retained after evict, want deleted")
	}
}

// mustPartialFrag builds one non-completing DATA_FRAG for guid.
func mustPartialFrag(t *testing.T, guid WriterGUID) rtps.DataFrag {
	t.Helper()

	var writerID rtps.EntityID
	copy(writerID[:], guid[12:16])

	return rtps.DataFrag{
		WriterID:              writerID,
		SequenceNumber:        1,
		FragmentStartingNum:   1,
		FragmentsInSubmessage: 1,
		FragmentSize:          2,
		SampleSize:            4,
		Payload:               []byte{0x01, 0x02},
	}
}

// TestPartitionRouteKeysCapped pins the remembered-key bound.
func TestPartitionRouteKeysCapped(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xE1)
	writer := mustSEDPWriter(t, peer, "/capped", "RIHS01_cap")

	idx := mustSEDPIndexWithPrefix(t, 0xE2)
	if err := idx.UpsertRemote(writer); err != nil {
		t.Fatalf("upsert writer: %v", err)
	}

	backend := &Backend{sedp: idx, partitionRouteKeys: make(map[WriterGUID]string)}
	for i := range maxPartitionRouteKeys {
		var filler WriterGUID
		filler[0] = byte(i >> 8)
		filler[1] = byte(i)
		filler[15] = 0xFF
		backend.partitionRouteKeys[filler] = "filler"
	}

	var guid WriterGUID
	copy(guid[:12], writer.ID.Prefix[:])
	copy(guid[12:16], writer.ID.Entity[:])

	backend.rekeyBackendRetention(guid)

	backend.mu.RLock()
	count := len(backend.partitionRouteKeys)
	backend.mu.RUnlock()
	if count > maxPartitionRouteKeys {
		t.Fatalf("partition route keys = %d, want at most %d", count, maxPartitionRouteKeys)
	}
}

// TestInstallFirstSequenceClearsVictimWriterState pins unified
// eviction: a capacity victim loses writerLively and writerRouteKeys
// alongside its sequence tracking.
func TestInstallFirstSequenceClearsVictimWriterState(t *testing.T) {
	t.Parallel()

	recv := NewDataReceiver()

	victim := testWriterGUID()

	recv.mu.Lock()
	if recv.delivered == nil {
		recv.delivered = make(map[WriterGUID]map[uint64]struct{})
	}
	if recv.plainNack == nil {
		recv.plainNack = make(map[WriterGUID]*plainNackState)
	}
	if recv.writerLively == nil {
		recv.writerLively = make(map[WriterGUID]*core.LivelinessTracker)
	}
	if recv.writerRouteKeys == nil {
		recv.writerRouteKeys = make(map[WriterGUID]string)
	}
	for i := range maxTrackedWriters - 1 {
		var filler WriterGUID
		filler[0] = byte(i >> 8)
		filler[1] = byte(i)
		filler[15] = 0xEE
		recv.last[filler] = 1
		recv.writerLively[filler] = nil
		recv.writerRouteKeys[filler] = "rt/x|"
	}
	recv.last[victim] = 1
	recv.writerLively[victim] = nil
	recv.writerRouteKeys[victim] = "rt/x|"
	recv.mu.Unlock()

	var fresh WriterGUID
	fresh[0] = 0x77

	recv.mu.Lock()
	evicted, evictedOK, err := recv.installFirstSequenceLocked(fresh, 1)
	recv.mu.Unlock()
	if err != nil {
		t.Fatalf("install first: %v", err)
	}
	if !evictedOK {
		t.Fatalf("no victim evicted at cap, want one")
	}

	recv.mu.RLock()
	_, livelyKept := recv.writerLively[evicted]
	_, routeKept := recv.writerRouteKeys[evicted]
	recv.mu.RUnlock()

	if livelyKept {
		t.Fatalf("victim %x writerLively retained, want cleared", evicted)
	}
	if routeKept {
		t.Fatalf("victim %x writerRouteKeys retained, want cleared", evicted)
	}
}
