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
		syncer:  syncer,
		journal: j,
		views:   nil,
		byID:    &journalIndex{j: j},
		port:    8443,
		cursors: cursors,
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
