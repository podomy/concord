// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package peersync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/transport"
)

func mustEvent() journal.Event {
	return journal.NewEvent(uuid.New(), "test.event", json.RawMessage(`{}`))
}

// Fixed valid-UUID fake cursors: advance stores only UUID-shaped
// cursors (the transport contract), so scripted NextCursors use
// these constants instead of readable marks.
const (
	cursorMark2     = "22222222-2222-4222-8222-222222222222"
	cursorFirst     = "33333333-3333-4333-8333-333333333333"
	cursorW1        = "44444444-4444-4444-8444-444444444444"
	cursorPage1     = "55555555-5555-4555-8555-555555555555"
	cursorPage2     = "66666666-6666-4666-8666-666666666666"
	cursorPage3     = "77777777-7777-4777-8777-777777777777"
	cursorWA        = "88888888-8888-4888-8888-888888888888"
	cursorWB        = "99999999-9999-4999-8999-999999999999"
	cursorHere      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	cursorRecover   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	cursorProgress  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	cursorProgress2 = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
)

func dummyNode(id uuid.UUID) peerdiscovery.Node {
	return keyedNode(id, "192.0.2.10:7946")
}

// testNoiseKey is a fixed 32-byte public key so loop unit tests exercise the
// sync path. Signature checking happens in transport, not here.
var testNoiseKey = bytes.Repeat([]byte{0x07}, 32)

// keyedNode builds an alive peer advertising a Noise static key.
func keyedNode(id uuid.UUID, addr string) peerdiscovery.Node {
	return peerdiscovery.Node{
		ID:      id,
		Address: mustAddrPort(addr),
		State:   peerdiscovery.NodeStateAlive,
		Metadata: peerdiscovery.NodeMetadata{
			NoisePublicKey: testNoiseKey,
		},
	}
}

// testPullState builds pullState with in-memory journal/index for loop unit tests.
func testPullState(syncer PeerSync, cursors map[uuid.UUID]string) pullState {
	j := &memJournal{}
	return pullState{
		syncer:     syncer,
		journal:    j,
		views:      nil,
		byID:       &journalIndex{j: j},
		port:       8443,
		cursors:    cursors,
		quarantine: newPeerQuarantine(),
		peerLocks:  newPeerLockSet(),
	}
}

func TestParsePortOrDefault(t *testing.T) {
	t.Parallel()

	if got := parsePortOrDefault("8443"); got != 8443 {
		t.Fatalf("got %d, want 8443", got)
	}
	if got := parsePortOrDefault("not-a-port"); got != 8443 {
		t.Fatalf("invalid port fallback: got %d", got)
	}
	if got := parsePortOrDefault("0"); got != 8443 {
		t.Fatalf("zero port fallback: got %d", got)
	}
	if got := parsePortOrDefault("9000"); got != 9000 {
		t.Fatalf("got %d, want 9000", got)
	}
}

// membersExceptSelf must never Sync the local node.
func TestMembersExceptSelf(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	other := uuid.New()
	members := []peerdiscovery.Node{
		{ID: self, Address: mustAddrPort("10.0.0.1:7946"), State: peerdiscovery.NodeStateAlive},
		{ID: other, Address: mustAddrPort("10.0.0.2:7946"), State: peerdiscovery.NodeStateAlive},
	}

	got := membersExceptSelf(self, members)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if _, ok := got[other]; !ok {
		t.Fatal("missing other peer")
	}
	if _, ok := got[self]; ok {
		t.Fatal("self should be excluded")
	}
}

// becameAlive is the meet edge used by strategy C.
func TestBecameAlive(t *testing.T) {
	t.Parallel()

	id := uuid.New()
	alive := peerdiscovery.Node{ID: id, State: peerdiscovery.NodeStateAlive}
	dead := peerdiscovery.Node{ID: id, State: peerdiscovery.NodeStateDead}
	suspect := peerdiscovery.Node{ID: id, State: peerdiscovery.NodeStateSuspect}

	if !becameAlive(nil, id, alive) {
		t.Fatal("first sighting alive should be meet")
	}
	if becameAlive(nil, id, dead) {
		t.Fatal("first sighting dead is not meet")
	}
	if !becameAlive(map[uuid.UUID]peerdiscovery.Node{id: dead}, id, alive) {
		t.Fatal("dead → alive should be meet")
	}
	if !becameAlive(map[uuid.UUID]peerdiscovery.Node{id: suspect}, id, alive) {
		t.Fatal("suspect → alive should be meet")
	}
	if becameAlive(map[uuid.UUID]peerdiscovery.Node{id: alive}, id, alive) {
		t.Fatal("still alive is not a new meet")
	}
	if becameAlive(map[uuid.UUID]peerdiscovery.Node{id: alive}, id, dead) {
		t.Fatal("alive → dead is not meet")
	}
}

// syncOne: port, cursor, failure.

// Gossip memberlist port must not be used for Sync; transport port is.
func TestSyncOneUsesTransportPortAndCursor(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	cursors := map[uuid.UUID]string{peerID: "mark-1"}
	fake := &fakeSyncer{
		resp: transport.SyncResponse{NextCursor: cursorMark2, Events: nil},
	}

	if !syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member) {
		t.Fatal("expected success")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.peer.String() != "192.0.2.10:8443" {
		t.Fatalf("peer addr = %s, want 192.0.2.10:8443 (transport port, not gossip)", call.peer)
	}
	if call.req.Cursor != "mark-1" {
		t.Fatalf("cursor = %q, want mark-1", call.req.Cursor)
	}
	if call.req.Limit != defaultSyncLimit {
		t.Fatalf("limit = %d, want %d", call.req.Limit, defaultSyncLimit)
	}
	if cursors[peerID] != cursorMark2 {
		t.Fatalf("cursor after = %q, want mark-2", cursors[peerID])
	}
}

// Empty next cursor must not wipe an existing bookmark.
func TestSyncOneEmptyNextCursorDoesNotClear(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	cursors := map[uuid.UUID]string{peerID: "keep-me"}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: ""}}

	if !syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member) {
		t.Fatal("expected success")
	}
	if cursors[peerID] != "keep-me" {
		t.Fatalf("cursor = %q, want keep-me", cursors[peerID])
	}
}

// Peers without an advertised Noise key are skipped, never dialed.
func TestSyncOneSkipsPeerWithoutNoiseKey(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := peerdiscovery.Node{
		ID:      peerID,
		Address: mustAddrPort("192.0.2.10:7946"),
		State:   peerdiscovery.NodeStateAlive,
	}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: "w"}}

	if syncOne(context.Background(), logs.NewNop(), testPullState(fake, map[uuid.UUID]string{}), member) {
		t.Fatal("expected skip, got success")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("calls = %d, want 0 (no dial without key)", len(fake.calls))
	}
}

// Failed Sync leaves the cursor so the next attempt retries the same page.
func TestSyncOneFailureDoesNotAdvanceCursor(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	cursors := map[uuid.UUID]string{peerID: "old"}
	fake := &fakeSyncer{err: errors.New("dial failed")}

	if syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member) {
		t.Fatal("expected failure")
	}
	if cursors[peerID] != "old" {
		t.Fatalf("cursor = %q, want old", cursors[peerID])
	}
}

// First contact: missing map key → cursor "" (from start of peer journal).
func TestSyncOneMissingCursorSendsEmpty(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	cursors := map[uuid.UUID]string{}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: cursorFirst}}

	syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member)
	if fake.calls[0].req.Cursor != "" {
		t.Fatalf("first pull cursor = %q, want empty", fake.calls[0].req.Cursor)
	}
	if cursors[peerID] != cursorFirst {
		t.Fatalf("stored = %q, want first", cursors[peerID])
	}
}

// A full page means more may wait: keep pulling until a short page ends it.
func TestSyncOnePullsFullPagesUntilShort(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	full := make([]journal.Event, 0, defaultSyncLimit)
	for range defaultSyncLimit {
		full = append(full, mustEvent())
	}
	last := full[len(full)-1].ID.String()
	tail := []journal.Event{mustEvent(), mustEvent()}
	fake := &fakeSyncer{responses: []transport.SyncResponse{
		{NextCursor: last, Events: full},
		{NextCursor: tail[1].ID.String(), Events: tail},
	}}
	cursors := map[uuid.UUID]string{}
	j := &memJournal{}
	state := pullState{
		syncer:  fake,
		journal: j,
		byID:    &journalIndex{j: j},
		port:    8443,
		cursors: cursors,
	}

	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(fake.calls))
	}
	if fake.calls[1].req.Cursor != last {
		t.Fatalf("second page cursor = %q, want %q", fake.calls[1].req.Cursor, last)
	}
	if len(j.events) != defaultSyncLimit+2 {
		t.Fatalf("applied = %d, want %d", len(j.events), defaultSyncLimit+2)
	}
	if cursors[peerID] != tail[1].ID.String() {
		t.Fatalf("cursor = %q", cursors[peerID])
	}
}

// A peer echoing the request cursor in non-canonical (upper-case)
// form still breaks pagination after one page: the echo compare
// canonicalizes both sides instead of string equality.
func TestSyncOneNonCanonicalCursorEchoStops(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	full := make([]journal.Event, 0, defaultSyncLimit)
	for range defaultSyncLimit {
		full = append(full, mustEvent())
	}
	fake := &fakeSyncer{resp: transport.SyncResponse{
		NextCursor: strings.ToUpper(cursorHere),
		Events:     full,
	}}
	cursors := map[uuid.UUID]string{peerID: cursorHere}
	syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member)
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (non-canonical echo must stop pagination)", len(fake.calls))
	}
	if cursors[peerID] != cursorHere {
		t.Fatalf("cursor = %q, want canonical %q", cursors[peerID], cursorHere)
	}
}

// Catch-up never exceeds the per-tick page cap, no matter how full pages stay.
func TestSyncOneStopsAtPageCap(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	fake := &fakeSyncer{}
	for range maxPagesPerTick + 1 {
		page := make([]journal.Event, 0, defaultSyncLimit)
		for range defaultSyncLimit {
			page = append(page, mustEvent())
		}
		fake.responses = append(fake.responses, transport.SyncResponse{NextCursor: page[len(page)-1].ID.String(), Events: page})
	}
	cursors := map[uuid.UUID]string{}

	syncOne(context.Background(), logs.NewNop(), testPullState(fake, cursors), member)
	if len(fake.calls) != maxPagesPerTick {
		t.Fatalf("calls = %d, want %d", len(fake.calls), maxPagesPerTick)
	}
	if len(fake.responses) != 1 {
		t.Fatalf("unconsumed responses = %d, want 1", len(fake.responses))
	}
}

// A later page failing still counts as synced: progress so far is stored.
func TestSyncOneLaterPageFailureKeepsProgress(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := dummyNode(peerID)
	full := make([]journal.Event, 0, defaultSyncLimit)
	for range defaultSyncLimit {
		full = append(full, mustEvent())
	}
	last := full[len(full)-1].ID.String()
	fake := &fakeSyncer{
		responses: []transport.SyncResponse{{NextCursor: last, Events: full}},
		err:       errors.New("dial failed"),
		errOnCall: 2,
	}
	cursors := map[uuid.UUID]string{}
	j := &memJournal{}
	state := pullState{
		syncer:  fake,
		journal: j,
		byID:    &journalIndex{j: j},
		port:    8443,
		cursors: cursors,
	}

	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success with stored progress")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(fake.calls))
	}
	if len(j.events) != defaultSyncLimit {
		t.Fatalf("applied = %d, want %d", len(j.events), defaultSyncLimit)
	}
	if cursors[peerID] != last {
		t.Fatalf("cursor = %q, want %q", cursors[peerID], last)
	}
}

// Meet tick must Sync once only (not meet + periodic double pull).
func TestPullTickMeetThenPeriodicNoDoubleSync(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	peer := keyedNode(peerID, "198.51.100.1:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{
		{ID: self, Address: mustAddrPort("127.0.0.1:7946"), State: peerdiscovery.NodeStateAlive},
		peer,
	}}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: cursorW1}}
	cursors := map[uuid.UUID]string{}

	previous := pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), nil)
	if len(fake.calls) != 1 {
		t.Fatalf("meet tick calls = %d, want 1 (no double sync)", len(fake.calls))
	}

	// Still alive: periodic only.
	fake.calls = nil
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), previous)
	if len(fake.calls) != 1 {
		t.Fatalf("periodic tick calls = %d, want 1", len(fake.calls))
	}
	if cursors[peerID] != cursorW1 {
		t.Fatalf("cursor = %q", cursors[peerID])
	}
}

func TestPullTickSkipsDeadAndSelf(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	deadID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		{ID: self, Address: mustAddrPort("10.0.0.1:7946"), State: peerdiscovery.NodeStateAlive},
		{ID: deadID, Address: mustAddrPort("10.0.0.2:7946"), State: peerdiscovery.NodeStateDead},
	}}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: "x"}}

	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, map[uuid.UUID]string{}), nil)
	if len(fake.calls) != 0 {
		t.Fatalf("calls = %d, want 0", len(fake.calls))
	}
}

// Peer returns to alive: meet pull, keep cursor from before they died.
func TestPullTickDeadToAliveIsMeet(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	addr := mustAddrPort("203.0.113.5:7946")
	previous := map[uuid.UUID]peerdiscovery.Node{
		peerID: {ID: peerID, Address: addr, State: peerdiscovery.NodeStateDead},
	}
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerID, "203.0.113.5:7946"),
	}}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: "back"}}
	cursors := map[uuid.UUID]string{peerID: "before-death"}

	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), previous)
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %d, want 1 meet pull", len(fake.calls))
	}
	if fake.calls[0].req.Cursor != "before-death" {
		t.Fatalf("should resume cursor after rejoin, got %q", fake.calls[0].req.Cursor)
	}
}

func TestPullTickMembersErrorKeepsPrevious(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	previous := map[uuid.UUID]peerdiscovery.Node{
		peerID: {ID: peerID, State: peerdiscovery.NodeStateAlive},
	}
	src := &fakeMembers{err: errors.New("memberlist down")}
	fake := &fakeSyncer{}

	got := pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, map[uuid.UUID]string{}), previous)
	if len(fake.calls) != 0 {
		t.Fatal("should not sync on members error")
	}
	if len(got) != 1 || got[peerID].ID != peerID {
		t.Fatalf("should keep previous snapshot, got %#v", got)
	}
}

// Each successful page advances the cursor; next tick sends the prior NextCursor.
func TestPullTickPagingCursorsAcrossTicks(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerID, "192.0.2.1:7946"),
	}}
	fake := &fakeSyncer{responses: []transport.SyncResponse{
		{NextCursor: cursorPage1},
		{NextCursor: cursorPage2},
		{NextCursor: cursorPage3},
	}}
	cursors := map[uuid.UUID]string{}

	prev := pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), nil)
	if cursors[peerID] != cursorPage1 {
		t.Fatalf("after tick1: %q", cursors[peerID])
	}
	prev = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), prev)
	if fake.calls[1].req.Cursor != cursorPage1 {
		t.Fatalf("tick2 sent cursor %q, want page1", fake.calls[1].req.Cursor)
	}
	if cursors[peerID] != cursorPage2 {
		t.Fatalf("after tick2: %q", cursors[peerID])
	}
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), prev)
	if fake.calls[2].req.Cursor != cursorPage2 {
		t.Fatalf("tick3 sent cursor %q, want page2", fake.calls[2].req.Cursor)
	}
	if cursors[peerID] != cursorPage3 {
		t.Fatalf("after tick3: %q", cursors[peerID])
	}
}

// Each peer has its own cursor; they must not share.
func TestPullTickPerPeerCursorsIndependent(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	a := uuid.New()
	b := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(a, "10.0.0.1:7946"),
		keyedNode(b, "10.0.0.2:7946"),
	}}
	fake := &fakeSyncer{
		byPeer: map[string]transport.SyncResponse{
			"10.0.0.1:8443": {NextCursor: cursorWA},
			"10.0.0.2:8443": {NextCursor: cursorWB},
		},
	}
	cursors := map[uuid.UUID]string{}

	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), nil)
	if cursors[a] != cursorWA || cursors[b] != cursorWB {
		t.Fatalf("cursors = %v", cursors)
	}
}

// Peer unreachable mid-sync: cursor stays; when peer returns, resume same cursor
// (no skip ahead, no forced full reset while the process stays up).
func TestPullTickPeerDownThenUpResumesCursor(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerID, "192.0.2.50:7946"),
	}}
	fake := &fakeSyncer{responses: []transport.SyncResponse{
		{NextCursor: cursorHere},
	}}
	cursors := map[uuid.UUID]string{}

	// Successful page while peer is up.
	prev := pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), nil)
	if cursors[peerID] != cursorHere {
		t.Fatalf("cursor after success: %q", cursors[peerID])
	}

	// Peer/server down: Sync fails, cursor must not move.
	fake.err = errors.New("connection refused")
	fake.calls = nil
	prev = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), prev)
	if len(fake.calls) != 1 {
		t.Fatalf("expected a failed sync attempt, calls=%d", len(fake.calls))
	}
	if cursors[peerID] != cursorHere {
		t.Fatalf("cursor after failure: %q, want got-to-here", cursors[peerID])
	}

	// Peer back: next pull must send the same cursor (resume, not from scratch).
	fake.err = nil
	fake.resp = transport.SyncResponse{NextCursor: cursorRecover}
	fake.calls = nil
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), prev)
	if len(fake.calls) != 1 {
		t.Fatalf("calls after recovery = %d", len(fake.calls))
	}
	if fake.calls[0].req.Cursor != cursorHere {
		t.Fatalf("resume cursor = %q, want got-to-here", fake.calls[0].req.Cursor)
	}
	if cursors[peerID] != cursorRecover {
		t.Fatalf("cursor after recovery: %q", cursors[peerID])
	}
}

// Process restart: cursors are in-memory only. A new empty set means the
// next pull sends cursor "" (full resync from peer start). Preventing
// duplicate journal rows is the apply layer's job (event id idempotency),
// not the pull loop's.
func TestPullTickProcessRestartResyncsFromEmptyCursor(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerID, "192.0.2.60:7946"),
	}}
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: cursorProgress}}

	// "Old process" had advanced the cursor.
	oldCursors := map[uuid.UUID]string{}
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, oldCursors), nil)
	if oldCursors[peerID] != cursorProgress {
		t.Fatalf("old process cursor: %q", oldCursors[peerID])
	}

	// "New process" after restart: fresh cursor set (RunPullLoop starts empty).
	fake.calls = nil
	fake.resp = transport.SyncResponse{NextCursor: cursorProgress2}
	newCursors := map[uuid.UUID]string{}
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, newCursors), nil)

	if len(fake.calls) != 1 {
		t.Fatalf("calls = %d", len(fake.calls))
	}
	if fake.calls[0].req.Cursor != "" {
		t.Fatalf("after restart sent cursor %q, want empty (full resync)", fake.calls[0].req.Cursor)
	}
	if newCursors[peerID] != cursorProgress2 {
		t.Fatalf("new process cursor: %q", newCursors[peerID])
	}
}

// After Sync, events are applied; cursor advances only if apply succeeds.
func TestSyncOneAppliesEventsBeforeCursor(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.10:7946")
	ev := mustEvent()
	fake := &fakeSyncer{
		resp: transport.SyncResponse{
			NextCursor: ev.ID.String(),
			Events:     []journal.Event{ev},
		},
	}
	cursors := map[uuid.UUID]string{}
	j := &memJournal{}
	state := pullState{
		syncer:  fake,
		journal: j,
		byID:    &journalIndex{j: j},
		port:    8443,
		cursors: cursors,
	}

	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success")
	}
	if len(j.events) != 1 || j.events[0].ID != ev.ID {
		t.Fatalf("applied events = %v", j.events)
	}
	if cursors[peerID] != ev.ID.String() {
		t.Fatalf("cursor = %q", cursors[peerID])
	}

	// Replay same page: idempotent, still one row.
	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success on replay")
	}
	if len(j.events) != 1 {
		t.Fatalf("idempotent apply failed, len=%d", len(j.events))
	}
}

// fakeNetTimeoutError is a net.Error with Timeout true.
type fakeNetTimeoutError struct{}

// Error returns the fake timeout message.
func (fakeNetTimeoutError) Error() string { return "i/o timeout" }

// Timeout reports this fake as a timeout.
func (fakeNetTimeoutError) Timeout() bool { return true }

// Temporary reports this fake as temporary.
func (fakeNetTimeoutError) Temporary() bool { return true }

// Timeout classification: deadline expiries and net timeouts quarantine,
// everything else does not.
func TestIsTimeoutSyncError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"generic", errors.New("connection refused"), false},
		{"deadline", context.DeadlineExceeded, true},
		{"wrapped deadline", fmt.Errorf("dial peer: %w", context.DeadlineExceeded), true},
		{"os deadline", os.ErrDeadlineExceeded, true},
		{"wrapped os deadline", fmt.Errorf("read page: %w", os.ErrDeadlineExceeded), true},
		{"net timeout", fakeNetTimeoutError{}, true},
		{"wrapped net timeout", fmt.Errorf("read page: %w", fakeNetTimeoutError{}), true},
		{"canceled", context.Canceled, false},
	}
	for _, tc := range cases {
		if got := isTimeoutSyncError(tc.err); got != tc.want {
			t.Fatalf("%s: isTimeoutSyncError = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// flakyPeerSyncer fails one configured peer address with a configured
// error and answers every other peer at once, counting calls per peer.
// Successful replies carry a valid-UUID cursor (cursorWA) because
// cursor advance rejects malformed cursors.
type flakyPeerSyncer struct {
	mu       sync.Mutex
	calls    map[string]int
	failAddr string
	err      error
}

// Sync counts the call, fails the configured address, else succeeds.
func (f *flakyPeerSyncer) Sync(_ context.Context, peer netip.AddrPort, _ transport.Peer, _ transport.SyncRequest) (transport.SyncResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[peer.String()]++
	if f.err != nil && peer.String() == f.failAddr {
		return transport.SyncResponse{}, f.err
	}
	return transport.SyncResponse{NextCursor: cursorWA}, nil
}

// callsFor returns the recorded call count for addr.
func (f *flakyPeerSyncer) callsFor(addr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[addr]
}

// setFailure makes Sync fail addr with err.
func (f *flakyPeerSyncer) setFailure(addr string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAddr = addr
	f.err = err
}

// clearFailure restores success for every peer.
func (f *flakyPeerSyncer) clearFailure() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAddr = ""
	f.err = nil
}

// expireQuarantineForTest moves peer's quarantine window into the
// past so the next tick may run its one half-open probe.
func expireQuarantineForTest(state pullState, id uuid.UUID) {
	state.quarantine.mu.Lock()
	defer state.quarantine.mu.Unlock()
	if state.quarantine.until == nil {
		state.quarantine.until = map[uuid.UUID]time.Time{}
	}
	state.quarantine.until[id] = time.Now().Add(-time.Second)
	delete(state.quarantine.probing, id)
}

// quarantineArmedForTest reports whether quarantine currently holds
// a window for id.
func quarantineArmedForTest(state pullState, id uuid.UUID) bool {
	state.quarantine.mu.Lock()
	defer state.quarantine.mu.Unlock()
	_, ok := state.quarantine.until[id]
	return ok
}

// A peer burning its tick on a timeout is quarantined: later ticks
// skip it outright while healthy peers keep syncing every tick.
// After the window expires exactly one probe runs per tick; a
// failing probe re-arms the window, a succeeding probe clears it.
func TestPullTickTimeoutQuarantinesDeadPeer(t *testing.T) {
	t.Parallel()
	self := uuid.New()
	deadID := uuid.New()
	fastID := uuid.New()
	dead := keyedNode(deadID, "192.0.2.1:7946")
	fast := keyedNode(fastID, "192.0.2.2:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{dead, fast}}
	fake := &flakyPeerSyncer{calls: map[string]int{}}
	fake.setFailure("192.0.2.1:8443", fmt.Errorf("dial peer: %w", context.DeadlineExceeded))
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)

	prev := pullTick(context.Background(), logs.NewNop(), self, src, state, nil)
	if got := fake.callsFor("192.0.2.1:8443"); got != 1 {
		t.Fatalf("tick1 dead calls = %d, want 1", got)
	}
	if got := fake.callsFor("192.0.2.2:8443"); got != 1 {
		t.Fatalf("tick1 fast calls = %d, want 1", got)
	}

	// Quarantined: the dead peer is not dialed, the fast peer still is.
	prev = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.1:8443"); got != 1 {
		t.Fatalf("tick2 quarantined dead calls = %d, want 1 (skipped)", got)
	}
	if got := fake.callsFor("192.0.2.2:8443"); got != 2 {
		t.Fatalf("tick2 fast calls = %d, want 2 (not blocked by dead peer)", got)
	}
	if cursors[fastID] == "" {
		t.Fatal("fast peer cursor never advanced while dead peer quarantined")
	}
	if cursors[deadID] != "" {
		t.Fatalf("dead cursor = %q, want unadvanced", cursors[deadID])
	}

	// Half-open probe after expiry: one dial, failing re-arms.
	expireQuarantineForTest(state, deadID)
	prev = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.1:8443"); got != 2 {
		t.Fatalf("tick3 probe dead calls = %d, want 2 (one half-open probe)", got)
	}
	prev = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.1:8443"); got != 2 {
		t.Fatalf("tick4 re-quarantined dead calls = %d, want 2 (skipped again)", got)
	}

	// Probe succeeds once the peer is back: quarantine clears and
	// normal per-tick pulls resume.
	expireQuarantineForTest(state, deadID)
	fake.clearFailure()
	prev = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.1:8443"); got != 3 {
		t.Fatalf("tick5 recovery probe dead calls = %d, want 3", got)
	}
	if cursors[deadID] == "" {
		t.Fatal("dead peer cursor never advanced after recovery probe")
	}
	_ = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.1:8443"); got != 4 {
		t.Fatalf("tick6 recovered dead calls = %d, want 4 (quarantine cleared)", got)
	}
}

// A non-timeout failure never quarantines: the next tick retries.
func TestPullTickNonTimeoutFailureNotQuarantined(t *testing.T) {
	t.Parallel()
	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{keyedNode(peerID, "192.0.2.7:7946")}}
	fake := &flakyPeerSyncer{calls: map[string]int{}}
	fake.setFailure("192.0.2.7:8443", errors.New("connection refused"))
	state := testPullState(fake, map[uuid.UUID]string{})

	prev := pullTick(context.Background(), logs.NewNop(), self, src, state, nil)
	_ = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.7:8443"); got != 2 {
		t.Fatalf("calls after non-timeout failure = %d, want 2 (retried next tick)", got)
	}
	if quarantineArmedForTest(state, peerID) {
		t.Fatal("non-timeout failure armed the quarantine")
	}
}

// ctxRespectingStallSyncer mirrors the transport entry check in
// client.Sync: an expired context fails before any dial. The
// configured block address instead stalls until its context ends,
// like a dialed peer burning the tick budget. Every entry is
// counted per address. Success replies carry cursorWB, a valid
// UUID cursor advance accepts; the vendored original's
// "done-<addr>" form would be rejected here.
type ctxRespectingStallSyncer struct {
	mu        sync.Mutex
	calls     map[string]int
	blockAddr string
}

// Sync counts the call, fails on an expired context, stalls the
// configured address until ctx ends, else succeeds.
func (f *ctxRespectingStallSyncer) Sync(ctx context.Context, peer netip.AddrPort, _ transport.Peer, _ transport.SyncRequest) (transport.SyncResponse, error) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[peer.String()]++
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return transport.SyncResponse{}, fmt.Errorf("context cancelled: %w", err)
	}
	if peer.String() == f.blockAddr {
		<-ctx.Done()
		return transport.SyncResponse{}, fmt.Errorf("stalled sync: %w", ctx.Err())
	}
	return transport.SyncResponse{NextCursor: cursorWB}, nil
}

// callsFor returns the recorded call count for addr.
func (f *ctxRespectingStallSyncer) callsFor(addr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[addr]
}

// A meet peer that burns the whole tick budget must not cause the
// periodic phase to launch healthy peers on the expired tick
// context: their pre-dial DeadlineExceeded would falsely arm the
// dead-peer quarantine on them. Tick 1 skips the healthy periodic
// peer cleanly (zero Sync calls for it); the stalling meet peer,
// whose sync only failed because the tick context expired during
// it, is not quarantined either. Tick 2 retries both peers with a
// fresh budget and the healthy cursor advances. Not parallel: it
// shrinks the package tick budget and grace.
func TestPullTickStalledMeetDoesNotQuarantineHealthyPeer(t *testing.T) {
	oldBudget, oldGrace := pullTickBudget, pullTickGrace
	pullTickBudget = 200 * time.Millisecond
	pullTickGrace = 200 * time.Millisecond
	t.Cleanup(func() {
		pullTickBudget = oldBudget
		pullTickGrace = oldGrace
	})

	self := uuid.New()
	stallID := uuid.New()
	healthyID := uuid.New()
	stall := keyedNode(stallID, "192.0.2.1:7946")
	healthy := keyedNode(healthyID, "192.0.2.2:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{
		{ID: self, Address: mustAddrPort("127.0.0.1:7946"), State: peerdiscovery.NodeStateAlive},
		stall,
		healthy,
	}}
	fake := &ctxRespectingStallSyncer{calls: map[string]int{}, blockAddr: "192.0.2.1:8443"}
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)
	// The healthy peer was already alive last tick, so tick 1 pulls
	// it only in the periodic phase; the stalling peer is a meet.
	previous := map[uuid.UUID]peerdiscovery.Node{healthyID: healthy}

	prev := pullTick(context.Background(), logs.NewNop(), self, src, state, previous)
	if got := fake.callsFor("192.0.2.2:8443"); got != 0 {
		t.Fatalf("tick1 healthy calls = %d, want 0 (periodic phase skipped cleanly on expired tick context)", got)
	}
	if got := fake.callsFor("192.0.2.1:8443"); got != 1 {
		t.Fatalf("tick1 stalling meet calls = %d, want 1", got)
	}
	if cursors[healthyID] != "" {
		t.Fatalf("tick1 healthy cursor = %q, want unadvanced", cursors[healthyID])
	}
	if quarantineArmedForTest(state, healthyID) {
		t.Fatal("healthy peer quarantined by a pre-dial tick expiry that was not its failure")
	}
	if quarantineArmedForTest(state, stallID) {
		t.Fatal("stalling meet peer quarantined by the tick-budget expiry during its sync, which is not a peer failure")
	}

	// Fresh budget next tick: the healthy peer syncs and advances;
	// the stalling peer is retried and stalls again on the new
	// tick context, still without being quarantined for it.
	_ = pullTick(context.Background(), logs.NewNop(), self, src, state, prev)
	if got := fake.callsFor("192.0.2.2:8443"); got != 1 {
		t.Fatalf("tick2 healthy calls = %d, want 1 (retried with fresh budget)", got)
	}
	if got := fake.callsFor("192.0.2.1:8443"); got != 2 {
		t.Fatalf("tick2 stalling calls = %d, want 2 (tick expiry during sync does not quarantine, so it is retried)", got)
	}
	if cursors[healthyID] != cursorWB {
		t.Fatalf("tick2 healthy cursor = %q, want %q", cursors[healthyID], cursorWB)
	}
}

// Defence in depth at the syncOne level: a context already expired
// before the dial is skipped without a Sync call and without
// arming the quarantine; the same peer syncs on a live context.
func TestSyncOneExpiredContextBeforeDialDoesNotQuarantine(t *testing.T) {
	t.Parallel()
	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.3:7946")
	fake := &ctxRespectingStallSyncer{calls: map[string]int{}}
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if syncOne(ctx, logs.NewNop(), state, member) {
		t.Fatal("expected failure on an already-expired context")
	}
	if got := fake.callsFor("192.0.2.3:8443"); got != 0 {
		t.Fatalf("calls = %d, want 0 (no dial on expired context)", got)
	}
	if quarantineArmedForTest(state, peerID) {
		t.Fatal("peer quarantined by a pre-dial tick expiry")
	}
	if cursors[peerID] != "" {
		t.Fatalf("cursor = %q, want unadvanced", cursors[peerID])
	}

	if !syncOne(context.Background(), logs.NewNop(), state, member) {
		t.Fatal("expected success on a live context after the expired-context skip")
	}
	if cursors[peerID] != cursorWB {
		t.Fatalf("cursor = %q, want %q", cursors[peerID], cursorWB)
	}
}

// A tick context expiring during Sync (dial or page fetch already
// under way on a live context) must not arm the quarantine either:
// the budget expiry is a loop-level signal, not a peer failure. The
// stall syncer waits for ctx.Done and returns its DeadlineExceeded,
// like a page fetch cut short by the tick budget. A genuine
// transport timeout on a still-live context (the per-page 10s
// timeout inside the 15s tick budget) still arms, as the contrast
// at the end shows.
func TestSyncOneTickExpiryDuringSyncDoesNotQuarantine(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.3:7946")
	fake := &ctxRespectingStallSyncer{calls: map[string]int{}, blockAddr: "192.0.2.3:8443"}
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if syncOne(ctx, logs.NewNop(), state, member) {
		t.Fatal("expected failure when the tick context expires during sync")
	}
	if got := fake.callsFor("192.0.2.3:8443"); got != 1 {
		t.Fatalf("calls = %d, want 1 (dialed on a live context, then tick expired)", got)
	}
	if quarantineArmedForTest(state, peerID) {
		t.Fatal("peer quarantined by a tick-budget expiry during sync")
	}
	if _, ok := state.quarantine.allow(peerID); !ok {
		t.Fatal("allow must still be true next tick after a tick expiry during sync")
	}
	if cursors[peerID] != "" {
		t.Fatalf("cursor = %q, want unadvanced", cursors[peerID])
	}

	// Contrast: the same timeout-class error while the context is
	// still alive is a genuine transport timeout and arms.
	timeoutPeerID := uuid.New()
	timeoutMember := keyedNode(timeoutPeerID, "192.0.2.4:7946")
	timeoutFake := &flakyPeerSyncer{calls: map[string]int{}}
	timeoutFake.setFailure("192.0.2.4:8443", fmt.Errorf("read page: %w", context.DeadlineExceeded))
	timeoutState := testPullState(timeoutFake, map[uuid.UUID]string{})
	if syncOne(context.Background(), logs.NewNop(), timeoutState, timeoutMember) {
		t.Fatal("expected timeout failure on a live context")
	}
	if !quarantineArmedForTest(timeoutState, timeoutPeerID) {
		t.Fatal("genuine transport timeout on a live context must arm the quarantine")
	}
}

// The hint path shares the tick quarantine: a hint for a
// quarantined peer does not dial, a hint after expiry claims the
// half-open probe (a failing probe re-arms), and a succeeding hint
// probe clears the quarantine so later hints pull normally.
func TestHandleHintQuarantinedPeerSkippedAndProbeClears(t *testing.T) {
	t.Parallel()
	self := uuid.New()
	peerID := uuid.New()
	peer := keyedNode(peerID, "192.0.2.20:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{peer}}
	fake := &flakyPeerSyncer{calls: map[string]int{}}
	fake.setFailure("192.0.2.20:8443", fmt.Errorf("dial peer: %w", context.DeadlineExceeded))
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)
	previous := map[uuid.UUID]peerdiscovery.Node{}
	hint := hints.Hint{Origin: peerID, Tip: uuid.New()}

	// Arm the quarantine through a timeout-class sync failure.
	if syncOne(context.Background(), logs.NewNop(), state, peer) {
		t.Fatal("expected timeout failure to arm quarantine")
	}
	if got := fake.callsFor("192.0.2.20:8443"); got != 1 {
		t.Fatalf("calls after arming sync = %d, want 1", got)
	}
	if !quarantineArmedForTest(state, peerID) {
		t.Fatal("quarantine not armed after timeout failure")
	}

	// Quarantined: the hint must not dial.
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, previous, hint)
	if got := fake.callsFor("192.0.2.20:8443"); got != 1 {
		t.Fatalf("calls after quarantined hint = %d, want 1 (hint skipped, no dial)", got)
	}

	// Expired: the hint claims the probe; it still fails, so the
	// window re-arms and the next hint is skipped again.
	expireQuarantineForTest(state, peerID)
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, previous, hint)
	if got := fake.callsFor("192.0.2.20:8443"); got != 2 {
		t.Fatalf("calls after failing hint probe = %d, want 2 (one probe)", got)
	}
	if !quarantineArmedForTest(state, peerID) {
		t.Fatal("failing hint probe did not re-arm the quarantine")
	}
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, previous, hint)
	if got := fake.callsFor("192.0.2.20:8443"); got != 2 {
		t.Fatalf("calls after re-armed hint = %d, want 2 (hint skipped again)", got)
	}

	// Expired again and the peer is back: the hint probe succeeds,
	// clears the quarantine, and later hints pull normally.
	expireQuarantineForTest(state, peerID)
	fake.clearFailure()
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, previous, hint)
	if got := fake.callsFor("192.0.2.20:8443"); got != 3 {
		t.Fatalf("calls after succeeding hint probe = %d, want 3", got)
	}
	if cursors[peerID] != cursorWA {
		t.Fatalf("cursor = %q, want %q", cursors[peerID], cursorWA)
	}
	if quarantineArmedForTest(state, peerID) {
		t.Fatal("succeeding hint probe did not clear the quarantine")
	}
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, previous, hint)
	if got := fake.callsFor("192.0.2.20:8443"); got != 4 {
		t.Fatalf("calls after cleared hint = %d, want 4 (normal pulls resume)", got)
	}
}

// A probe slot left behind by a wedged, context-ignoring sync
// goroutine must not exclude the peer forever: once the probing
// timestamp ages past the quarantine window, allow re-claims it.
func TestPeerQuarantineAllowReclaimsStaleProbe(t *testing.T) {
	t.Parallel()

	// Nil quarantine behaves as no quarantine and never panics, so
	// pullState literals without the field keep working.
	var nilQ *peerQuarantine
	nilID := uuid.New()
	if _, ok := nilQ.allow(nilID); !ok {
		t.Fatal("nil quarantine must allow")
	}
	nilQ.recordTimeout(nilID)
	nilQ.recordSuccess(nilID)
	nilQ.probeDone(nilID)

	q := newPeerQuarantine()
	id := uuid.New()
	if _, ok := q.allow(id); !ok {
		t.Fatal("peer without quarantine entry must be allowed")
	}
	q.recordTimeout(id)
	if _, ok := q.allow(id); ok {
		t.Fatal("peer inside quarantine window must be refused")
	}

	// Window expired but the probe goroutine wedged: its probing
	// timestamp is older than the window, so allow re-claims.
	now := time.Now()
	q.mu.Lock()
	q.until[id] = now.Add(-time.Second)
	q.probing[id] = probeClaim{at: now.Add(-peerQuarantineWindow - time.Second), gen: 1}
	q.genSeq = 1
	q.mu.Unlock()
	reclaimedGen, ok := q.allow(id)
	if !ok {
		t.Fatal("stale (wedged) probe was not reclaimed")
	}
	// The re-claim refreshed the timestamp: a duplicate allow is
	// refused while the new probe is in flight.
	if _, ok := q.allow(id); ok {
		t.Fatal("fresh probe re-claim must refuse a duplicate allow")
	}
	// probeDoneGen under the claimed generation releases only the
	// slot; the expired window still lets the next caller probe.
	q.probeDoneGen(id, reclaimedGen)
	nextGen, ok := q.allow(id)
	if !ok {
		t.Fatal("allow after probeDone must succeed")
	}
	// Success under the claimed generation clears both maps:
	// afterwards allows are unconditional.
	q.recordSuccessGen(id, nextGen)
	if _, ok := q.allow(id); !ok {
		t.Fatal("cleared quarantine must allow (first allow)")
	}
	if _, ok := q.allow(id); !ok {
		t.Fatal("cleared quarantine must allow (second allow)")
	}
}

// Probe generation tokens keep a lingering goroutine from a
// reclaimed probe from clobbering the current probe's outcome:
// after gen1's claim ages out and allow re-claims gen2, every
// gen1 record is a no-op.
func TestPeerQuarantineGenerationTokensStaleRecordsNoOp(t *testing.T) {
	t.Parallel()

	q := newPeerQuarantine()
	id := uuid.New()
	q.recordTimeoutGen(id, 0)
	q.mu.Lock()
	q.until[id] = time.Now().Add(-time.Second)
	q.mu.Unlock()

	gen1, ok := q.allow(id)
	if !ok || gen1 == 0 {
		t.Fatalf("first probe claim = (%d, %v), want a nonzero generation and true", gen1, ok)
	}
	if _, ok := q.allow(id); ok {
		t.Fatal("fresh gen1 probe must refuse a duplicate allow")
	}

	// Gen1's goroutine wedges: age its claim past the window and
	// let allow reclaim the slot for gen2.
	q.mu.Lock()
	q.probing[id] = probeClaim{at: time.Now().Add(-peerQuarantineWindow - time.Second), gen: gen1}
	q.mu.Unlock()
	gen2, ok := q.allow(id)
	if !ok {
		t.Fatal("stale gen1 probe was not reclaimed")
	}
	if gen2 == gen1 {
		t.Fatalf("reclaim generation = %d, want a fresh generation != gen1 %d", gen2, gen1)
	}

	// The gen1 lingerer finally records all three outcomes: none
	// may arm, clear, or release gen2's probe.
	q.probeDoneGen(id, gen1)
	q.recordTimeoutGen(id, gen1)
	q.recordSuccessGen(id, gen1)
	q.mu.Lock()
	until, armed := q.until[id]
	claim, probing := q.probing[id]
	q.mu.Unlock()
	if !armed {
		t.Fatal("stale gen1 records must not clear the quarantine entry")
	}
	if until.After(time.Now()) {
		t.Fatal("stale gen1 recordTimeout armed a fresh quarantine window")
	}
	if !probing || claim.gen != gen2 {
		t.Fatalf("probing = %+v (present %v), want gen2 %d still owning the slot", claim, probing, gen2)
	}
	if _, ok := q.allow(id); ok {
		t.Fatal("gen2 probe slot must still refuse duplicates after stale gen1 records")
	}
}

// A matching generation records normally, a generation whose
// probing entry is already gone records as a no-op (it must not
// re-arm a just-cleared peer), and generation 0 stays the legacy
// unconditional token direct syncOne callers use.
func TestPeerQuarantineGenerationTokensAbsentAndLegacy(t *testing.T) {
	t.Parallel()

	q := newPeerQuarantine()
	id := uuid.New()
	q.recordTimeoutGen(id, 0)
	q.mu.Lock()
	q.until[id] = time.Now().Add(-time.Second)
	q.mu.Unlock()

	gen, ok := q.allow(id)
	if !ok || gen == 0 {
		t.Fatalf("probe claim = (%d, %v), want a nonzero generation and true", gen, ok)
	}

	// The current probe's success clears the quarantine.
	q.recordSuccessGen(id, gen)
	if _, ok := q.allow(id); !ok {
		t.Fatal("matching recordSuccessGen must clear the quarantine")
	}

	// With the probing entry gone, a late record under the same
	// generation is a no-op: it must not re-arm the cleared peer.
	q.recordTimeoutGen(id, gen)
	if _, ok := q.allow(id); !ok {
		t.Fatal("record with an absent probing entry must be a no-op, peer must stay allowed")
	}

	// Legacy generation 0 records unconditionally, as direct
	// syncOne callers (which never claim) rely on.
	legacyID := uuid.New()
	q.recordTimeoutGen(legacyID, 0)
	if _, ok := q.allow(legacyID); ok {
		t.Fatal("legacy gen0 recordTimeout must arm the quarantine")
	}
	q.recordSuccessGen(legacyID, 0)
	if _, ok := q.allow(legacyID); !ok {
		t.Fatal("legacy gen0 recordSuccess must clear the quarantine")
	}
}

// Generation-0 records must not clobber a probe owned by a nonzero
// claim: a stale direct (gen0) success during gen1's half-open
// probe leaves both the window and the slot intact, a gen0 timeout
// arms the window but leaves the slot for its owner, and only the
// owning generation clears both.
func TestPeerQuarantineGen0DoesNotClobberProbe(t *testing.T) {
	t.Parallel()

	q := newPeerQuarantine()
	id := uuid.New()
	gen := claimExpiredProbeForTest(t, q, id)
	q.mu.Lock()
	untilBefore := q.until[id]
	q.mu.Unlock()

	// Gen0 success and probeDone during the live probe: fully no-op.
	q.recordSuccessGen(id, 0)
	q.probeDoneGen(id, 0)
	assertProbeAndUntil(t, q, id, gen, untilBefore, true)

	// Gen0 timeout: arms a fresh window but does not delete the slot.
	q.recordTimeoutGen(id, 0)
	assertProbeArmed(t, q, id, gen)

	// The owning generation records normally and clears both.
	q.recordSuccessGen(id, gen)
	assertProbeAndUntil(t, q, id, 0, time.Time{}, false)
}

// claimExpiredProbeForTest arms quarantine for id, backdates the
// window, and claims the half-open probe through allow.
func claimExpiredProbeForTest(t *testing.T, q *peerQuarantine, id uuid.UUID) uint64 {
	t.Helper()
	q.recordTimeoutGen(id, 0)
	q.mu.Lock()
	q.until[id] = time.Now().Add(-time.Second)
	q.mu.Unlock()
	gen, ok := q.allow(id)
	if !ok || gen == 0 {
		t.Fatalf("probe claim = (%d, %v), want a nonzero generation and true", gen, ok)
	}
	return gen
}

// assertProbeAndUntil fails unless id's quarantine window matches
// wantArmed/wantUntil and its probing slot is owned by wantGen
// (wantGen 0 means no probe owns the slot).
func assertProbeAndUntil(t *testing.T, q *peerQuarantine, id uuid.UUID, wantGen uint64, wantUntil time.Time, wantArmed bool) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	until, armed := q.until[id]
	claim, probing := q.probing[id]
	if armed != wantArmed {
		t.Fatalf("quarantine armed = %v (until %v), want armed %v", armed, until, wantArmed)
	}
	if wantArmed && !until.Equal(wantUntil) {
		t.Fatalf("quarantine until = %v, want %v", until, wantUntil)
	}
	if wantGen == 0 {
		if probing {
			t.Fatalf("probing = %+v, want no probe owning the slot", claim)
		}
		return
	}
	if !probing || claim.gen != wantGen {
		t.Fatalf("probing = %+v (present %v), want gen %d owning the slot", claim, probing, wantGen)
	}
}

// assertProbeArmed fails unless id has a fresh future quarantine
// window and its probing slot is still owned by wantGen.
func assertProbeArmed(t *testing.T, q *peerQuarantine, id uuid.UUID, wantGen uint64) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	until, armed := q.until[id]
	claim, probing := q.probing[id]
	if !armed || !until.After(time.Now()) {
		t.Fatalf("quarantine armed = %v until %v, want a fresh future window", armed, until)
	}
	if !probing || claim.gen != wantGen {
		t.Fatalf("probing = %+v (present %v), want gen %d owning the slot", claim, probing, wantGen)
	}
}

// sweepExpired removes expired quarantine windows only when no
// probe owns the peer; a probing entry keeps its (expired) window
// for the reclaim path in allow.
func TestPeerQuarantineSweepExpired(t *testing.T) {
	t.Parallel()

	var nilQ *peerQuarantine
	nilQ.sweepExpired(time.Now()) // must not panic

	now := time.Now()
	q := newPeerQuarantine()
	expiredID := uuid.New()
	boundaryID := uuid.New()
	probingID := uuid.New()
	futureID := uuid.New()
	q.until[expiredID] = now.Add(-time.Minute)
	q.until[boundaryID] = now
	q.until[probingID] = now.Add(-time.Minute)
	q.until[futureID] = now.Add(time.Minute)
	q.probing[probingID] = probeClaim{at: now, gen: 7}

	q.sweepExpired(now)

	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.until[expiredID]; ok {
		t.Fatal("expired unprobed quarantine entry kept after sweep")
	}
	if _, ok := q.until[boundaryID]; ok {
		t.Fatal("boundary-expired quarantine entry kept after sweep")
	}
	if _, ok := q.until[probingID]; !ok {
		t.Fatal("probing quarantine entry swept; reclaim needs its window")
	}
	if _, ok := q.until[futureID]; !ok {
		t.Fatal("unexpired quarantine entry swept")
	}
}

// gatedFirstSyncer blocks its first Sync call until released and
// answers every later call at once.
type gatedFirstSyncer struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
	resp    transport.SyncResponse
}

// Sync blocks the first call on the gate (or ctx), then answers.
func (f *gatedFirstSyncer) Sync(ctx context.Context, _ netip.AddrPort, _ transport.Peer, _ transport.SyncRequest) (transport.SyncResponse, error) {
	f.mu.Lock()
	f.calls++
	first := f.calls == 1
	f.mu.Unlock()
	if first {
		close(f.entered)
		select {
		case <-f.release:
		case <-ctx.Done():
			return transport.SyncResponse{}, fmt.Errorf("gated sync: %w", ctx.Err())
		}
	}
	return f.resp, nil
}

// callCount returns the recorded Sync calls.
func (f *gatedFirstSyncer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// Overlapping syncOne runs for the same peer serialize on the
// per-peer lock: the second returns immediately without dialing,
// advancing the cursor, or recording a probe outcome, and the
// holder's single advance stands when it completes.
func TestSyncOneOverlappingSamePeerTryLock(t *testing.T) {
	t.Parallel()

	peerID := uuid.New()
	member := keyedNode(peerID, "192.0.2.40:7946")
	fake := &gatedFirstSyncer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		resp:    transport.SyncResponse{NextCursor: cursorWA},
	}
	cursors := map[uuid.UUID]string{}
	state := testPullState(fake, cursors)

	// Claim a probe generation so the holder's record is checkable.
	gen := claimExpiredProbeForTest(t, state.quarantine, peerID)
	state.quarantine.mu.Lock()
	untilBefore := state.quarantine.until[peerID]
	state.quarantine.mu.Unlock()

	done := make(chan bool, 1)
	go func() {
		done <- syncOneWithClaim(context.Background(), logs.NewNop(), state, member, gen)
	}()
	select {
	case <-fake.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first syncOne never reached Sync")
	}

	started := time.Now()
	if syncOneWithClaim(context.Background(), logs.NewNop(), state, member, gen) {
		t.Fatal("overlapping syncOne reported success")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("overlapping syncOne took %v, want immediate TryLock return", elapsed)
	}
	if got := fake.callCount(); got != 1 {
		t.Fatalf("calls = %d, want 1 (second run must not dial)", got)
	}
	if cursors[peerID] != "" {
		t.Fatalf("cursor = %q, want unadvanced while holder still gated", cursors[peerID])
	}
	assertProbeAndUntil(t, state.quarantine, peerID, gen, untilBefore, true)

	close(fake.release)
	select {
	case synced := <-done:
		if !synced {
			t.Fatal("holder syncOne reported failure after release")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("holder syncOne did not return after release")
	}
	if cursors[peerID] != cursorWA {
		t.Fatalf("cursor = %q, want %q (holder advance exactly once)", cursors[peerID], cursorWA)
	}
	assertProbeAndUntil(t, state.quarantine, peerID, 0, time.Time{}, false)
}

// A hint pull wedged behind a context-respecting stalled peer must
// return within the tick budget instead of wedging the pull loop:
// the next hint is processed right after. Not parallel: it shrinks
// the package tick budget.
func TestHandleHintWedgedSyncBoundedLoopContinues(t *testing.T) {
	oldBudget := pullTickBudget
	pullTickBudget = 300 * time.Millisecond
	t.Cleanup(func() { pullTickBudget = oldBudget })

	self := uuid.New()
	stallID := uuid.New()
	fastID := uuid.New()
	stall := keyedNode(stallID, "192.0.2.31:7946")
	fast := keyedNode(fastID, "192.0.2.32:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{stall, fast}}
	fake := &ctxRespectingStallSyncer{calls: map[string]int{}, blockAddr: "192.0.2.31:8443"}
	j := &memJournal{}
	state := testPullState(fake, map[uuid.UUID]string{})
	state.journal = j
	state.byID = &journalIndex{j: j}
	hintCh := make(chan hints.Hint, 2)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runPullLoop(ctx, logs.NewNop(), self, src, fake, j, nil, &journalIndex{j: j}, nil, hintCh, time.Hour)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("RunPullLoop did not stop")
		}
	})

	// Direct handleHint timing: the wedged sync returns near budget.
	started := time.Now()
	_ = handleHint(ctx, logs.NewNop(), self, src, state, map[uuid.UUID]peerdiscovery.Node{},
		hints.Hint{Origin: stallID, Tip: uuid.New()})
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("handleHint took %v with a wedged peer, want it bounded near the %v budget", elapsed, pullTickBudget)
	}
	if got := fake.callsFor("192.0.2.31:8443"); got != 1 {
		t.Fatalf("wedged hint calls = %d, want 1", got)
	}

	// The loop goroutine itself is not wedged: a healthy hint sent
	// to the loop is processed promptly.
	hintCh <- hints.Hint{Origin: stallID, Tip: uuid.New()}
	hintCh <- hints.Hint{Origin: fastID, Tip: uuid.New()}
	deadline := time.Now().Add(5 * time.Second)
	for fake.callsFor("192.0.2.32:8443") < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("healthy hint never processed after wedged hint; fast calls = %d", fake.callsFor("192.0.2.32:8443"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// blockingSyncer stalls one peer until its context ends and answers
// every other peer at once, recording when each side returned.
type blockingSyncer struct {
	mu         sync.Mutex
	blockAddr  string
	nextCursor string
	fastAt     time.Time
	slowAt     time.Time
}

// Sync stalls the blocked address until ctx ends and answers every
// other peer at once with a valid (canonical UUID) next cursor.
func (f *blockingSyncer) Sync(ctx context.Context, peer netip.AddrPort, _ transport.Peer, _ transport.SyncRequest) (transport.SyncResponse, error) {
	if peer.String() == f.blockAddr {
		<-ctx.Done()
		f.mu.Lock()
		f.slowAt = time.Now()
		f.mu.Unlock()
		return transport.SyncResponse{}, fmt.Errorf("stalled sync: %w", ctx.Err())
	}
	f.mu.Lock()
	f.fastAt = time.Now()
	f.mu.Unlock()
	return transport.SyncResponse{NextCursor: f.nextCursor}, nil
}

// A peer stalled at the transport timeout waits out only the tick
// budget, and the fast peer still syncs inside that window instead
// of queued behind the stall. Not parallel: it shrinks the package
// tick budget for the duration of the test.
func TestPullPeriodicSlowPeerDoesNotBlockFastPeer(t *testing.T) {
	old := pullTickBudget
	pullTickBudget = time.Second
	t.Cleanup(func() { pullTickBudget = old })

	slowID := uuid.New()
	fastID := uuid.New()
	slow := keyedNode(slowID, "192.0.2.1:7946")
	fast := keyedNode(fastID, "192.0.2.2:7946")
	// The blocked address uses the transport port syncOne dials, and
	// the fast reply cursor must be a valid UUID or advance rejects it.
	fake := &blockingSyncer{blockAddr: "192.0.2.1:8443", nextCursor: cursorWB}
	cursors := map[uuid.UUID]string{}

	started := time.Now()
	pullPeriodic(context.Background(), logs.NewNop(), testPullState(fake, cursors),
		map[uuid.UUID]peerdiscovery.Node{slowID: slow, fastID: fast},
		map[uuid.UUID]struct{}{})
	elapsed := time.Since(started)
	if elapsed > 5*time.Second {
		t.Fatalf("pullPeriodic took %v, want it bounded near the 1s tick budget", elapsed)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.fastAt.IsZero() {
		t.Fatal("fast peer never synced")
	}
	if !fake.slowAt.IsZero() && fake.fastAt.After(fake.slowAt) {
		t.Fatalf("fast peer synced after the slow peer returned (%v > %v); pulls were not concurrent", fake.fastAt, fake.slowAt)
	}
	if cursors[fastID] != cursorWB {
		t.Fatalf("fast peer cursor = %q, want %q", cursors[fastID], cursorWB)
	}
	if cursors[slowID] != "" {
		t.Fatalf("slow peer cursor = %q, want unadvanced", cursors[slowID])
	}
}

// ctxIgnoringStalledSyncer blocks until released, ignoring its
// context the way a wedged transport call would: only the tick
// budget-plus-grace wait can bound it.
type ctxIgnoringStalledSyncer struct {
	release chan struct{}
	mu      sync.Mutex
	calls   int
}

// Sync blocks on the release channel regardless of ctx, then fails.
func (f *ctxIgnoringStalledSyncer) Sync(_ context.Context, _ netip.AddrPort, _ transport.Peer, _ transport.SyncRequest) (transport.SyncResponse, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	<-f.release
	return transport.SyncResponse{}, errors.New("stalled peer released") //nolint:wrapcheck // test fake error
}

// callCount returns the recorded Sync calls.
func (f *ctxIgnoringStalledSyncer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// A meet peer that ignores its context must not block the tick past
// budget plus grace: the tick logs it, skips it in the periodic pass
// (already attempted), and moves on with its cursor unadvanced. Not
// parallel: it shrinks the package tick budget and grace.
func TestPullTickStalledMeetDoesNotBlockTick(t *testing.T) {
	oldBudget, oldGrace := pullTickBudget, pullTickGrace
	pullTickBudget = 200 * time.Millisecond
	pullTickGrace = 200 * time.Millisecond
	t.Cleanup(func() {
		pullTickBudget = oldBudget
		pullTickGrace = oldGrace
	})

	self := uuid.New()
	peerID := uuid.New()
	peer := keyedNode(peerID, "192.0.2.9:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{
		{ID: self, Address: mustAddrPort("127.0.0.1:7946"), State: peerdiscovery.NodeStateAlive},
		peer,
	}}
	fake := &ctxIgnoringStalledSyncer{release: make(chan struct{})}
	cursors := map[uuid.UUID]string{}

	startedAt := time.Now()
	_ = pullTick(context.Background(), logs.NewNop(), self, src, testPullState(fake, cursors), nil)
	elapsed := time.Since(startedAt)
	if elapsed > 3*time.Second {
		t.Fatalf("pullTick took %v with a stalled meet peer, want it bounded near budget plus grace", elapsed)
	}

	// Release the lingering goroutine so it unwinds (its tick context
	// is already expired, and its Sync now fails, so it never
	// reaches the apply lock or the cursor).
	close(fake.release)
	time.Sleep(300 * time.Millisecond)
	if got := fake.callCount(); got != 1 {
		t.Fatalf("calls = %d, want 1 (meet only, periodic skips the attempted peer)", got)
	}
	if cursors[peerID] != "" {
		t.Fatalf("cursor = %q, want unadvanced after a stalled meet", cursors[peerID])
	}
}

// When the apply lock cannot be acquired within the tick context, the
// page is skipped this tick: no apply, no cursor advance, so the next
// tick refetches it. Not parallel: it holds the shared apply
// semaphore.
func TestSyncOneApplyLockTimeoutLeavesCursor(t *testing.T) {
	peerID := uuid.New()
	member := dummyNode(peerID)
	cursors := map[uuid.UUID]string{peerID: cursorProgress}
	ev := mustEvent()
	fake := &fakeSyncer{resp: transport.SyncResponse{NextCursor: ev.ID.String(), Events: []journal.Event{ev}}}
	j := &memJournal{}
	state := pullState{
		syncer:  fake,
		journal: j,
		byID:    &journalIndex{j: j},
		port:    8443,
		cursors: cursors,
	}

	applyPageSem <- struct{}{}
	defer func() { <-applyPageSem }()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	startedAt := time.Now()
	if syncOne(ctx, logs.NewNop(), state, member) {
		t.Fatal("expected failure when the apply lock times out")
	}
	if elapsed := time.Since(startedAt); elapsed > 2*time.Second {
		t.Fatalf("syncOne took %v, want it bounded by the lock timeout", elapsed)
	}
	if cursors[peerID] != cursorProgress {
		t.Fatalf("cursor = %q, want unadvanced %q when apply was skipped", cursors[peerID], cursorProgress)
	}
	if len(j.events) != 0 {
		t.Fatalf("applied = %d events, want 0 when apply was skipped", len(j.events))
	}
}

func TestRunPullLoopStopsOnCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	src := &fakeMembers{list: nil}
	fake := &fakeSyncer{}

	done := make(chan struct{})
	go func() {
		j := &memJournal{}
		RunPullLoop(ctx, logs.NewNop(), uuid.New(), src, fake, j, nil, &journalIndex{j: j}, nil, nil)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunPullLoop did not stop")
	}
}

// hintSyncCalls returns the number of recorded Sync calls.
func hintSyncCalls(f *fakeSyncer) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// waitSyncCalls waits until at least want Sync calls exist or fails.
func waitSyncCalls(t *testing.T, f *fakeSyncer, want int, what string) {
	t.Helper()
	for range 200 {
		if hintSyncCalls(f) >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: calls = %d, want at least %d", what, hintSyncCalls(f), want)
}

// assertSyncQuiet fails if any new Sync call appears within d. It polls
// so a stuck loop cannot pass vacuously by sleeping without consuming.
func assertSyncQuiet(t *testing.T, f *fakeSyncer, before int, d time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if got := hintSyncCalls(f); got != before {
			t.Fatalf("%s: calls = %d, want %d (no new pull)", what, got, before)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := hintSyncCalls(f); got != before {
		t.Fatalf("%s: calls = %d, want %d", what, got, before)
	}
}

// switchableIndex delegates to a memJournal but can inject a lookup
// error to exercise the fail open path.
type switchableIndex struct {
	mu   sync.Mutex
	j    *memJournal
	fail bool
}

// Get returns the event for id, or an injected error when failing.
func (s *switchableIndex) Get(_ context.Context, id uuid.UUID) (*journal.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, errors.New("index unavailable") //nolint:wrapcheck // test sentinel, no wrap target
	}
	for i := range s.j.events {
		if s.j.events[i].ID == id {
			return &s.j.events[i], nil
		}
	}
	return nil, nil
}

// setFail toggles lookup error injection.
func (s *switchableIndex) setFail(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = fail
}

// A hint for an already stored tip skips the pull; an unknown tip pulls.
// Self origin skips, nil tip pulls, and byID errors fail open to a pull.
func TestHintKnownTipSkipsPull(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{keyedNode(peerID, "192.0.2.10:7946")}}
	fake := &fakeSyncer{}
	j := &memJournal{}
	known := mustEvent()
	j.events = append(j.events, known)
	byID := &switchableIndex{j: j}
	hintCh := make(chan hints.Hint, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		// Hour interval: the ticker must never fire during this
		// hint-only test, so quiet-window assertions cannot race
		// the real 5s cadence.
		runPullLoop(ctx, logs.NewNop(), self, src, fake, j, nil, byID, nil, hintCh, time.Hour)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("RunPullLoop did not stop")
		}
	}()

	// Unknown tip pulls within the bound.
	hintCh <- hints.Hint{Origin: peerID, Tip: uuid.New()}
	waitSyncCalls(t, fake, 1, "unknown tip hint did not pull")

	// Known tip skips: poll up to 2s asserting no new Sync call.
	before := hintSyncCalls(fake)
	hintCh <- hints.Hint{Origin: peerID, Tip: known.ID}
	assertSyncQuiet(t, fake, before, 2*time.Second, "known tip hint pulled")

	// Probe proves the loop consumed the known hint: the next unknown
	// tip must still pull exactly once more.
	hintCh <- hints.Hint{Origin: peerID, Tip: uuid.New()}
	waitSyncCalls(t, fake, before+1, "probe after known tip did not pull")
	afterProbe := hintSyncCalls(fake)
	if afterProbe != before+1 {
		t.Fatalf("probe calls = %d, want %d", afterProbe, before+1)
	}

	// Self origin skips even for an unknown tip.
	before = hintSyncCalls(fake)
	hintCh <- hints.Hint{Origin: self, Tip: uuid.New()}
	assertSyncQuiet(t, fake, before, 500*time.Millisecond, "self origin hint pulled")

	// Nil tip pulls: no index check, just an early tick.
	before = hintSyncCalls(fake)
	hintCh <- hints.Hint{Origin: peerID, Tip: uuid.Nil}
	waitSyncCalls(t, fake, before+1, "nil tip hint did not pull")

	// ByID error fails open to a pull for an otherwise known tip.
	byID.setFail(true)
	before = hintSyncCalls(fake)
	hintCh <- hints.Hint{Origin: peerID, Tip: known.ID}
	waitSyncCalls(t, fake, before+1, "byID error hint did not fail open")
	byID.setFail(false)
}

// A closed hint channel disables hints instead of spinning on
// zero-value hints: no pulls happen from it, the ticker (hour here)
// stays silent, and cancellation still stops the loop promptly.
func TestRunPullLoopClosedHintChannel(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{keyedNode(peerID, "192.0.2.10:7946")}}
	fake := &fakeSyncer{}
	hintCh := make(chan hints.Hint, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runPullLoop(ctx, logs.NewNop(), self, src, fake, &memJournal{}, nil, nil, nil, hintCh, time.Hour)
		close(done)
	}()

	close(hintCh)
	// Give a spinning loop ample time to (wrongly) pull.
	assertSyncQuiet(t, fake, 0, 300*time.Millisecond, "closed hint channel pulled")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunPullLoop did not stop after hint channel close + cancel")
	}
}

// A nil byID index must not panic the hint path: the hint fails
// open to a pull of the origin peer.
func TestHandleHintNilByIDPulls(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerID := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{keyedNode(peerID, "192.0.2.10:7946")}}
	fake := &fakeSyncer{}
	state := pullState{
		syncer:  fake,
		journal: &memJournal{},
		port:    8443,
		cursors: newCursorSet(),
	}
	previous := handleHint(context.Background(), logs.NewNop(), self, src, state, map[uuid.UUID]peerdiscovery.Node{},
		hints.Hint{Origin: peerID, Tip: uuid.New()})
	if previous == nil {
		t.Fatal("handleHint returned nil previous map")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.calls) != 1 {
		t.Fatalf("nil-byID hint calls = %d, want 1 (fail open pull)", len(fake.calls))
	}
}

// One wakeup carrying hints for several origins pulls each hinted
// origin exactly once and never sweeps unhinted peers: coalescing
// hints per origin is lossless, and no ticker wait is needed for an
// origin whose hint landed while the loop was busy.
func TestHandleHintsPullsEachQueuedOriginOnce(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerA := uuid.New()
	peerB := uuid.New()
	unhinted := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerA, "192.0.2.30:7946"),
		keyedNode(peerB, "192.0.2.31:7946"),
		keyedNode(unhinted, "192.0.2.32:7946"),
	}}
	fake := &fakeSyncer{}
	state := testPullState(fake, map[uuid.UUID]string{})
	queued := map[uuid.UUID]hints.Hint{
		peerA: {Origin: peerA, Tip: uuid.New()},
		peerB: {Origin: peerB, Tip: uuid.New()},
		self:  {Origin: self, Tip: uuid.New()},
	}
	previous := handleHints(context.Background(), logs.NewNop(), self, src, state, map[uuid.UUID]peerdiscovery.Node{}, queued)
	if previous == nil {
		t.Fatal("handleHints returned nil previous map")
	}
	calls := map[string]int{}
	fake.mu.Lock()
	for _, call := range fake.calls {
		calls[call.peer.String()]++
	}
	fake.mu.Unlock()
	if calls["192.0.2.30:8443"] != 1 {
		t.Fatalf("peer A calls = %d, want 1", calls["192.0.2.30:8443"])
	}
	if calls["192.0.2.31:8443"] != 1 {
		t.Fatalf("peer B calls = %d, want 1", calls["192.0.2.31:8443"])
	}
	if calls["192.0.2.32:8443"] != 0 {
		t.Fatalf("unhinted peer calls = %d, want 0 (no sweep on hint wakeup)", calls["192.0.2.32:8443"])
	}
}

// A quarantined origin in the queued set must not block the
// healthy origins drained on the same wakeup: runTickSyncs gates
// per peer, so the healthy origin still pulls exactly once while
// the quarantined one is not dialed. Regression for the
// multi-origin hint drain meeting dead-peer quarantine.
func TestHandleHintsQuarantinedOriginSkippedOthersPull(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerA := uuid.New()
	peerB := uuid.New()
	nodeA := keyedNode(peerA, "192.0.2.40:7946")
	nodeB := keyedNode(peerB, "192.0.2.41:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{nodeA, nodeB}}
	fake := &flakyPeerSyncer{calls: map[string]int{}}
	fake.setFailure("192.0.2.40:8443", fmt.Errorf("dial peer: %w", context.DeadlineExceeded))
	state := testPullState(fake, map[uuid.UUID]string{})

	if syncOne(context.Background(), logs.NewNop(), state, nodeA) {
		t.Fatal("expected timeout failure to arm quarantine")
	}
	if !quarantineArmedForTest(state, peerA) {
		t.Fatal("quarantine not armed after timeout failure")
	}

	queued := map[uuid.UUID]hints.Hint{
		peerA: {Origin: peerA, Tip: uuid.New()},
		peerB: {Origin: peerB, Tip: uuid.New()},
	}
	handleHints(context.Background(), logs.NewNop(), self, src, state, map[uuid.UUID]peerdiscovery.Node{}, queued)

	if got := fake.callsFor("192.0.2.40:8443"); got != 1 {
		t.Fatalf("quarantined peer calls = %d, want 1 (arming only, hint must not dial)", got)
	}
	if got := fake.callsFor("192.0.2.41:8443"); got != 1 {
		t.Fatalf("healthy peer calls = %d, want 1 (same wakeup still pulls)", got)
	}
}

// Hints queued behind the first wakeup are drained on that same
// wakeup: pre-fill the channel with two hints per origin before the
// loop starts, and each origin still pulls exactly once.
func TestRunPullLoopDrainsQueuedHintsPerOrigin(t *testing.T) {
	t.Parallel()

	self := uuid.New()
	peerA := uuid.New()
	peerB := uuid.New()
	src := &fakeMembers{list: []peerdiscovery.Node{
		keyedNode(peerA, "192.0.2.33:7946"),
		keyedNode(peerB, "192.0.2.34:7946"),
	}}
	fake := &fakeSyncer{}
	hintCh := make(chan hints.Hint, 8)
	for range 2 {
		hintCh <- hints.Hint{Origin: peerA, Tip: uuid.New()}
		hintCh <- hints.Hint{Origin: peerB, Tip: uuid.New()}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runPullLoop(ctx, logs.NewNop(), self, src, fake, &memJournal{}, nil, nil, nil, hintCh, time.Hour)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("RunPullLoop did not stop")
		}
	}()

	waitSyncCalls(t, fake, 2, "drained hints did not pull each origin once")
	// A quiet window proves no origin pulled twice from the
	// duplicate queued hints.
	assertSyncQuiet(t, fake, 2, 300*time.Millisecond, "drained duplicate hints pulled again")
}

// A hint pull against a peer stalled until its context ends is
// bounded by the tick budget: handleHint returns instead of
// blocking the loop on the unbounded loop context, and the budget
// expiry does not quarantine the peer. Not parallel: it shrinks the
// package tick budget and grace.
func TestHandleHintStalledPeerBoundedByBudget(t *testing.T) {
	oldBudget, oldGrace := pullTickBudget, pullTickGrace
	pullTickBudget = 200 * time.Millisecond
	pullTickGrace = 200 * time.Millisecond
	t.Cleanup(func() {
		pullTickBudget = oldBudget
		pullTickGrace = oldGrace
	})

	self := uuid.New()
	peerID := uuid.New()
	peer := keyedNode(peerID, "192.0.2.35:7946")
	src := &fakeMembers{list: []peerdiscovery.Node{peer}}
	fake := &ctxRespectingStallSyncer{calls: map[string]int{}, blockAddr: "192.0.2.35:8443"}
	state := testPullState(fake, map[uuid.UUID]string{})

	started := time.Now()
	_ = handleHint(context.Background(), logs.NewNop(), self, src, state, map[uuid.UUID]peerdiscovery.Node{},
		hints.Hint{Origin: peerID, Tip: uuid.New()})
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("hint pull against stalled peer took %v, want bounded by the tick budget", elapsed)
	}
	if got := fake.callsFor("192.0.2.35:8443"); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
	if quarantineArmedForTest(state, peerID) {
		t.Fatal("peer quarantined by a hint budget expiry, which is not a peer failure")
	}
}

type syncCall struct {
	peer   netip.AddrPort
	expect transport.Peer
	req    transport.SyncRequest
}

// fakeSyncer records Sync calls and returns scripted responses.
type fakeSyncer struct {
	err       error
	calls     []syncCall
	responses []transport.SyncResponse
	byPeer    map[string]transport.SyncResponse
	resp      transport.SyncResponse
	mu        sync.Mutex
	// errOnCall fails exactly that 1-based call number with err; 0 disables,
	// so err alone still fails every call.
	errOnCall int
}

func (f *fakeSyncer) Sync(_ context.Context, peer netip.AddrPort, expect transport.Peer, req transport.SyncRequest) (transport.SyncResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, syncCall{peer: peer, expect: expect, req: req})
	if f.err != nil && (f.errOnCall <= 0 || len(f.calls) == f.errOnCall) {
		return transport.SyncResponse{}, f.err
	}
	if f.byPeer != nil {
		if r, ok := f.byPeer[peer.String()]; ok {
			return r, nil
		}
	}
	if len(f.responses) > 0 {
		r := f.responses[0]
		f.responses = f.responses[1:]
		return r, nil
	}
	return f.resp, nil
}

type fakeMembers struct {
	err  error
	list []peerdiscovery.Node
}

func (f *fakeMembers) Members() ([]peerdiscovery.Node, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]peerdiscovery.Node, len(f.list))
	copy(out, f.list)
	return out, nil
}

func mustAddrPort(s string) netip.AddrPort {
	return netip.MustParseAddrPort(s)
}
