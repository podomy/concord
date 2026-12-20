// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// TestVolatileAckClearsPendingOnly pins HIGH-1 at driver level: a
// local send success records the pending entry and does not clear
// it, an ack for a sequence newer than anything sent drops, and a
// valid ack (earlier or latest sequence) clears pending.
func TestVolatileAckClearsPendingOnly(t *testing.T) {
	t.Parallel()

	backend := &Backend{domainID: 0}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	driver := &secureHandshakeDriver{
		backend: backend,
		peers:   make(map[string]*securePeerSession),
	}

	var prefixB GUIDPrefix

	prefixB[0] = 0x77
	hexB := hex.EncodeToString(prefixB[:])

	driver.mu.Lock()
	driver.peers[hexB] = &securePeerSession{
		prefix:       prefixB,
		remote:       hexB,
		volatileSeq:  make(map[[16]byte]int64),
		remoteOwners: make(map[[16]byte]bool),
	}
	driver.mu.Unlock()

	// The acked owner is a LOCAL owner of the original volatile
	// sender (this driver), under the local {0x01} prefix: the
	// ack sender (prefixB) installed our envelope and acks it.
	localPrefix := GUIDPrefix{0x01}

	var owner [16]byte
	copy(owner[:12], localPrefix[:])
	owner[15] = 0x03

	ackFor := func(acked int64) tokens.GenericMessage {
		return tokens.GenericMessage{
			SourceGUID:         genericWriterGUID16(prefixB),
			SourceSeq:          4242,
			RelatedSourceGUID:  genericWriterGUID16(GUIDPrefix{0x01}),
			RelatedSeq:         acked,
			SourceEndpointGUID: owner,
			ClassID:            tokens.ClassVolatileAck,
			Data:               []tokens.DataHolder{{ClassID: tokens.TokenCrypto}},
		}
	}

	pending := func() bool {
		driver.mu.Lock()
		defer driver.mu.Unlock()

		return driver.pendingVolatile[owner][hexB]
	}

	sentMark := func() int64 {
		driver.mu.Lock()
		defer driver.mu.Unlock()

		return driver.volatileSentSeq[owner][hexB]
	}

	// Seal failure before any attempt record (no inner maps yet):
	// the outcome call must seed pending without panicking.
	var failOwner [16]byte
	copy(failOwner[:12], localPrefix[:])
	failOwner[15] = 0x04

	driver.noteVolatileResult(failOwner, hexB, 0, errors.New("seal failed"))

	driver.mu.Lock()
	failPending := driver.pendingVolatile[failOwner][hexB]
	driver.mu.Unlock()

	if !failPending {
		t.Fatalf("seal failure did not seed pending")
	}

	// Send attempt plus success outcome: pending must survive.
	driver.recordVolatileSendAttempt(owner, hexB, 777)
	driver.noteVolatileResult(owner, hexB, 777, nil)

	if !pending() {
		t.Fatalf("send success cleared pending without an ack")
	}

	// Ack from the future (newer than anything sent) drops.
	driver.handleVolatileAck(prefixB, ackFor(778))

	if !pending() {
		t.Fatalf("future ack cleared pending")
	}

	// Valid ack for the sent sequence clears pending and the mark.
	driver.handleVolatileAck(prefixB, ackFor(777))

	if pending() {
		t.Fatalf("valid ack did not clear pending")
	}

	if got := sentMark(); got != 0 {
		t.Fatalf("ack of latest sequence left sent mark %d, want cleared", got)
	}

	// A resend gets a fresh sequence; an ack for the earlier
	// sequence still proves delivery of identical material and
	// clears pending, leaving the newer sent mark for its own ack.
	driver.recordVolatileSendAttempt(owner, hexB, 778)
	driver.noteVolatileResult(owner, hexB, 778, nil)

	driver.handleVolatileAck(prefixB, ackFor(777))

	if pending() {
		t.Fatalf("earlier-sequence ack did not clear pending after resend")
	}

	if got := sentMark(); got != 778 {
		t.Fatalf("earlier ack cleared newer sent mark, got %d want 778", got)
	}

	driver.handleVolatileAck(prefixB, ackFor(778))

	if got := sentMark(); got != 0 {
		t.Fatalf("latest ack left sent mark %d, want cleared", got)
	}
}

// TestSecureParseFailureCreatesNoDriverSession pins MED-3b:
// malformed auth tokens from a fresh remote create no driver
// session, while a structurally valid token does.
func TestSecureParseFailureCreatesNoDriverSession(t *testing.T) {
	t.Parallel()

	backend := &Backend{domainID: 0}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	ca, caKey, _ := secureConstructionCA(t, "hs-parsefail-ca", 103)

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	manager, replierHex, _ := auditManager(t, "parsefail-replier", "alpha", ca, caKey, pool, 10301)
	backend.handshake = manager

	driver := &secureHandshakeDriver{
		backend: backend,
		peers:   make(map[string]*securePeerSession),
	}
	backend.secureHS = driver

	var prefix GUIDPrefix

	prefix[0] = 0x77

	malformed := []tokens.DataHolder{
		{ClassID: tokens.TokenReq},
		{ClassID: tokens.TokenReply},
		{ClassID: tokens.TokenFinal},
		{ClassID: "bogus-token-class"},
	}

	for _, holder := range malformed {
		msg := tokens.GenericMessage{
			SourceGUID: genericWriterGUID16(prefix),
			SourceSeq:  42,
			ClassID:    tokens.ClassAuthMsg,
			Data:       []tokens.DataHolder{holder},
		}

		driver.handleAuthMessage(prefix, msg)

		driver.mu.Lock()
		count := len(driver.peers)
		driver.mu.Unlock()

		if count != 0 {
			t.Fatalf("malformed token class %q created %d driver sessions, want 0", holder.ClassID, count)
		}
	}

	// Positive control: a structurally valid request token from
	// a real initiator manager creates the driver session and
	// lands as replier (reply send finds no ports and logs, but
	// the session and cached reply persist).
	peerManager, peerHex, peerPrefix := auditManager(t, "parsefail-peer", "beta", ca, caKey, pool, 10302)

	reqToken, reqID, err := peerManager.StartInitiator(replierHex, time.Now())
	if err != nil {
		t.Fatalf("peer start initiator: %v", err)
	}

	reqHolder, err := tokens.BuildHandshakeRequest(reqToken)
	if err != nil {
		t.Fatalf("build request holder: %v", err)
	}

	validMsg := tokens.GenericMessage{
		SourceGUID: genericWriterGUID16(peerPrefix),
		SourceSeq:  int64(reqID), //nolint:gosec // G115: Manager ids stay far below int64 max
		ClassID:    tokens.ClassAuthMsg,
		Data:       []tokens.DataHolder{reqHolder},
	}

	driver.handleAuthMessage(peerPrefix, validMsg)

	driver.mu.Lock()
	_, present := driver.peers[peerHex]
	driver.mu.Unlock()

	if !present {
		t.Fatalf("valid request token created no driver session")
	}
}

// auditBareSecureDriver builds a bare secure backend plus driver
// over one store for cascade tests.
func auditBareSecureDriver(t *testing.T, name string) (*secureHandshakeDriver, *auth.Manager, *crypto.KeyStore) {
	t.Helper()

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}

	manager, err := auth.NewManager(name, authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	manager.SetAllowUnauthenticated(true)

	store := crypto.NewKeyStore()

	backend := &Backend{
		domainID:    0,
		handshake:   manager,
		cryptoStore: store,
	}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	driver := newSecureHandshakeDriver(backend, store)
	if driver == nil {
		t.Fatalf("driver missing in secure mode")
	}

	backend.secureHS = driver

	return driver, manager, store
}

// TestSecureCapEvictionCascades pins MED-3a at the cap: evicting
// the oldest incomplete session resets the Manager session, zeroes
// the retained secret, and removes key-store records, instead of a
// bare driver delete stranding the Manager in ReqSent.
func TestSecureCapEvictionCascades(t *testing.T) {
	t.Parallel()

	driver, manager, store := auditBareSecureDriver(t, "cap-cascade-test")
	driver.maxPeers = 2
	now := time.Now()

	var victimPrefix, otherPrefix, freshPrefix GUIDPrefix

	victimPrefix[0] = 0x77
	otherPrefix[0] = 0x78
	freshPrefix[0] = 0x79

	victimHex := hex.EncodeToString(victimPrefix[:])
	otherHex := hex.EncodeToString(otherPrefix[:])
	freshHex := hex.EncodeToString(freshPrefix[:])

	// Manager session for the victim in ReqSent.
	_, _, err := manager.StartInitiator(victimHex, now)
	if err != nil {
		t.Fatalf("start victim initiator: %v", err)
	}

	victimOwner := participantGUID16(victimPrefix)

	err = store.Store(crypto.MasterRecord{
		Sender:    victimOwner,
		KeyID:     1,
		Revision:  1,
		Kind:      crypto.TransformAES256GCM,
		Salt:      make([]byte, 32),
		SenderKey: make([]byte, 32),
		Session:   1,
	})
	if err != nil {
		t.Fatalf("store victim record: %v", err)
	}

	driver.mu.Lock()
	victim := driver.sessionLocked(victimPrefix, victimHex)
	victim.lastSeen = now.Add(-time.Hour)
	victim.secret = []byte{1, 2, 3}
	victim.remoteOwners[victimOwner] = true

	other := driver.sessionLocked(otherPrefix, otherHex)
	other.lastSeen = now
	driver.mu.Unlock()

	// Creating a third session at cap 2 evicts the victim.
	driver.mu.Lock()
	driver.sessionLocked(freshPrefix, freshHex)
	driver.mu.Unlock()

	driver.mu.Lock()
	_, victimPresent := driver.peers[victimHex]
	_, otherPresent := driver.peers[otherHex]
	_, freshPresent := driver.peers[freshHex]
	driver.mu.Unlock()

	if victimPresent {
		t.Fatalf("cap eviction left victim driver session")
	}

	if !otherPresent || !freshPresent {
		t.Fatalf("cap eviction dropped wrong session: other=%v fresh=%v", otherPresent, freshPresent)
	}

	if _, ok := manager.SessionState(victimHex); ok {
		t.Fatalf("cap eviction left Manager session for victim, want cascaded reset")
	}

	if _, err := store.Lookup(victimOwner, 1, 1); err == nil {
		t.Fatalf("cap eviction left key-store record for victim owner")
	}

	for _, b := range victim.secret {
		if b != 0 {
			t.Fatalf("cap eviction left retained secret byte %d, want zeroed", b)
		}
	}
}

// TestSecureTickFailedSessionCascades pins MED-3a on the tick
// path: an expired failed session resets through
// resetPeerSession, clearing the Manager session too.
func TestSecureTickFailedSessionCascades(t *testing.T) {
	t.Parallel()

	driver, manager, _ := auditBareSecureDriver(t, "tick-cascade-test")
	now := time.Now()

	var prefix GUIDPrefix

	prefix[0] = 0x77
	remote := hex.EncodeToString(prefix[:])

	_, _, err := manager.StartInitiator(remote, now)
	if err != nil {
		t.Fatalf("start initiator: %v", err)
	}

	driver.mu.Lock()
	sess := driver.sessionLocked(prefix, remote)
	sess.failed = true
	sess.lastSeen = now.Add(-time.Hour)
	driver.mu.Unlock()

	driver.tick()

	driver.mu.Lock()
	_, present := driver.peers[remote]
	driver.mu.Unlock()

	if present {
		t.Fatalf("tick left expired failed driver session")
	}

	if _, ok := manager.SessionState(remote); ok {
		t.Fatalf("tick failed-session expiry left Manager session, want cascaded reset")
	}
}

// TestSecureOrphanedManagerSessionReinitiates pins MED-3c: a
// Manager ReqSent session with no driver cache (driver session
// deleted) wedges ticks forever before the fix; the tick must
// reset both layers, re-initiate with a fresh request id, and
// complete with the peer.
//
//nolint:gocognit,cyclop // bare-manager orphan setup plus capture/reply completion asserts share one deterministic flow by design
func TestSecureOrphanedManagerSessionReinitiates(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-orphan-ca", 99)

	cfgSuite, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 9951)

	suite, err := cfgSuite.BuildSuite()
	if err != nil {
		t.Fatalf("build suite: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	managerA, hexA, _ := auditManager(t, "orphan-a", "alpha", ca, caKey, pool, 9952)
	managerB, hexB, prefixB := auditManager(t, "orphan-b", "beta", ca, caKey, pool, 9953)

	localPrefix := GUIDPrefix{0x01}

	backend := &Backend{
		domainID:    0,
		secSuite:    suite,
		handshake:   managerA,
		cryptoStore: crypto.NewKeyStore(),
	}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, localPrefix)
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	driver := newSecureHandshakeDriver(backend, backend.cryptoStore)
	if driver == nil {
		t.Fatalf("driver missing in secure mode")
	}

	backend.secureHS = driver

	now := time.Now()

	// Orphan precondition: Manager session in ReqSent, started
	// outside the driver, so the driver caches nothing for it.
	_, staleID, err := managerA.StartInitiator(hexB, now)
	if err != nil {
		t.Fatalf("start orphan initiator: %v", err)
	}

	capture, capturePort := sgateCaptureListener(t)

	uni, err := rtps.DialUnicast(context.Background(), 0)
	if err != nil {
		t.Fatalf("dial unicast: %v", err)
	}

	defer func() {
		err := uni.Close()
		if err != nil {
			t.Errorf("close unicast: %v", err)
		}
	}()

	backend.mu.Lock()
	backend.uni = uni
	backend.mu.Unlock()

	// A recreated driver session: due initiator, no payloads.
	// Locators carry the recorded stamp a real announcement
	// would have set, so tick locator expiry keeps them.
	driver.mu.Lock()
	sess := driver.sessionLocked(prefixB, hexB)
	sess.ports = []int{capturePort}
	sess.locatorsRecorded = true
	sess.locatorsRecordedAt = now
	sess.initiatorPending = true
	sess.initiatorDue = now.Add(-time.Second)
	driver.mu.Unlock()

	driver.tick()

	got := sgateReadDatagram(t, capture)
	captured := auditCapturedGeneric(t, got)

	if captured.ClassID != tokens.ClassAuthMsg {
		t.Fatalf("orphan tick sent class %q, want auth request", captured.ClassID)
	}

	if uint64(captured.SourceSeq) == staleID { //nolint:gosec // G115: Manager ids stay far below int64 max
		t.Fatalf("orphan tick reused stale request id %d, want fresh initiation", staleID)
	}

	driver.mu.Lock()
	cur := driver.peers[hexB]
	cached := cur != nil && cur.requestPayload != nil
	driver.mu.Unlock()

	if !cached {
		t.Fatalf("orphan re-initiation left no cached request payload on the fresh session")
	}

	if cur == sess {
		t.Fatalf("orphan recovery kept the orphaned driver session pointer")
	}

	// Simulate the next SPDP re-announce restoring locators on
	// the fresh session, then complete with the real peer.
	driver.mu.Lock()
	cur.ports = []int{capturePort}
	driver.mu.Unlock()

	request, err := tokens.ParseHandshakeRequest(captured.Data[0])
	if err != nil {
		t.Fatalf("parse captured request: %v", err)
	}

	reply, replyID, err := managerB.HandleRequest(hexA, request, uint64(captured.SourceSeq), now) //nolint:gosec // G115: Manager ids are non-negative by construction
	if err != nil {
		t.Fatalf("peer handle request: %v", err)
	}

	replyHolder, err := tokens.BuildHandshakeReply(reply)
	if err != nil {
		t.Fatalf("build reply holder: %v", err)
	}

	parsedReply, err := tokens.ParseHandshakeReply(replyHolder)
	if err != nil {
		t.Fatalf("parse reply holder: %v", err)
	}

	replyMsg := tokens.GenericMessage{
		SourceGUID: genericWriterGUID16(prefixB),
		SourceSeq:  int64(replyID), //nolint:gosec // G115: Manager ids stay far below int64 max
	}

	driver.handleHandshakeReply(cur, managerA, parsedReply, replyID, now, replyMsg)

	driver.mu.Lock()
	completed := cur.completed
	driver.mu.Unlock()

	if !completed {
		t.Fatalf("orphan recovery handshake did not complete with peer")
	}

	// The final and the volatile distribution both reached the
	// capture socket (final first, then participant volatile).
	finalDatagram := sgateReadDatagram(t, capture)
	volatileDatagram := sgateReadDatagram(t, capture)

	if len(finalDatagram) == 0 || len(volatileDatagram) == 0 {
		t.Fatalf("completion datagrams missing: final=%d volatile=%d", len(finalDatagram), len(volatileDatagram))
	}
}

// TestWireKindPinCapabilityNotSize pins LOW-5: the negotiated pin
// gates on capability (no upgrade past a GMAC pin), not key-size
// equality, so a 128-bit GCM peer under a 256-bit GCM pin passes
// governance while a GCM wire under a GMAC pin still drops.
func TestWireKindPinCapabilityNotSize(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		wire   uint32
		pin    uint32
		wantOK bool
	}{
		{name: "gcm128 under gcm256 pin", wire: secKindAES128GCM, pin: secKindAES256GCM, wantOK: true},
		{name: "gcm256 under gcm128 pin", wire: secKindAES256GCM, pin: secKindAES128GCM, wantOK: true},
		{name: "gmac128 under gcm256 pin", wire: secKindAES128GMAC, pin: secKindAES256GCM, wantOK: true},
		{name: "gcm256 under gcm256 pin", wire: secKindAES256GCM, pin: secKindAES256GCM, wantOK: true},
		{name: "gcm128 under gmac128 pin drops", wire: secKindAES128GCM, pin: secKindAES128GMAC, wantOK: false},
		{name: "gcm256 under gmac256 pin drops", wire: secKindAES256GCM, pin: secKindAES256GMAC, wantOK: false},
		{name: "gcm256 under gmac128 pin drops", wire: secKindAES256GCM, pin: secKindAES128GMAC, wantOK: false},
		{name: "gmac256 under gmac128 pin", wire: secKindAES256GMAC, pin: secKindAES128GMAC, wantOK: true},
		{name: "zero pin allows", wire: secKindAES128GCM, pin: 0, wantOK: true},
		{name: "unknown wire drops", wire: 99, pin: secKindAES256GCM, wantOK: false},
		{name: "unknown pin drops", wire: secKindAES128GCM, pin: 99, wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := wireKindWithinNegotiatedPin(tc.wire, tc.pin); got != tc.wantOK {
				t.Fatalf("wireKindWithinNegotiatedPin(wire=%d, pin=%d) = %v, want %v", tc.wire, tc.pin, got, tc.wantOK)
			}
		})
	}

	// Governance integration: SIGN accepts the 128-bit GCM wire
	// under a 256-bit GCM pin, and a GMAC pin still refuses GCM.
	suite := enabledTestSuite(t)
	backend := &Backend{secSuite: suite, domainID: 0}

	suite.SetNegotiatedTransformKind(secKindAES256GCM)

	err := backend.checkWireKindAllowed(secKindAES128GCM, access.ProtectionSign)
	if err != nil {
		t.Fatalf("128-bit GCM under SIGN with 256 pin refused: %v", err)
	}

	err = backend.checkWireKindAllowed(secKindAES128GCM, access.ProtectionEncrypt)
	if err != nil {
		t.Fatalf("128-bit GCM under ENCRYPT with 256 pin refused: %v", err)
	}

	suite.SetNegotiatedTransformKind(secKindAES128GMAC)

	err = backend.checkWireKindAllowed(secKindAES256GCM, access.ProtectionSign)
	if err == nil {
		t.Fatalf("GCM wire under GMAC pin allowed, want drop")
	}
}

// TestLegacyPeerHostSecureSkipAndExpiry pins LOW-6: secure mode
// never binds the learned global host table, and in tolerance
// mode expired hosts prune on snapshot while a full table evicts
// the least recently seen host for a newcomer.
func TestLegacyPeerHostSecureSkipAndExpiry(t *testing.T) {
	t.Parallel()

	secure := &Backend{secSuite: enabledTestSuite(t), domainID: 0}
	secure.notePeerHost("192.0.2.77")

	if hosts := secure.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("secure mode bound global hosts %v via notePeerHost, want none", hosts)
	}

	spdpCh := make(chan []byte, 4)
	secure.handleDemuxDatagram(context.Background(), []byte("SPDPgarbage-garbage"), "192.0.2.78", spdpCh, make(chan []byte, 4), make(chan dataItem, 4))

	if hosts := secure.snapshotPeerHosts(); len(hosts) != 0 {
		t.Fatalf("secure legacy demux bound global hosts %v, want none", hosts)
	}

	if len(spdpCh) != 1 {
		t.Fatalf("secure legacy demux queued %d, want routing preserved at 1", len(spdpCh))
	}

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	backend.notePeerHost("192.0.2.10")

	if hosts := backend.snapshotPeerHosts(); !slices.Contains(hosts, "192.0.2.10") {
		t.Fatalf("tolerance hosts = %v, want 192.0.2.10 bound", hosts)
	}

	// Expire the bound host: snapshot prunes it without any insert.
	expiredAt := backend.backendNow().Add(-peerHostTTL - time.Minute)

	backend.mu.Lock()
	backend.peerHosts["192.0.2.10"] = expiredAt
	backend.mu.Unlock()

	if hosts := backend.snapshotPeerHosts(); slices.Contains(hosts, "192.0.2.10") {
		t.Fatalf("expired host survived snapshot: %v", hosts)
	}

	// Fill the table, age the first host (still inside TTL but
	// least recently seen), and a newcomer evicts it.
	for i := 1; i <= maxPeerHosts; i++ {
		backend.notePeerHost(fmt.Sprintf("198.51.100.%d", i))
	}

	agedAt := backend.backendNow().Add(-time.Minute)

	backend.mu.Lock()
	backend.peerHosts["198.51.100.1"] = agedAt
	backend.mu.Unlock()

	backend.notePeerHost("198.51.100.250")

	hosts := backend.snapshotPeerHosts()

	if len(hosts) != maxPeerHosts {
		t.Fatalf("hosts after eviction = %d, want cap %d", len(hosts), maxPeerHosts)
	}

	if slices.Contains(hosts, "198.51.100.1") {
		t.Fatalf("least recently seen host survived eviction: %v", hosts)
	}

	if !slices.Contains(hosts, "198.51.100.250") {
		t.Fatalf("newcomer host missing after eviction: %v", hosts)
	}
}

// TestDriverStopOnStoreSwap pins LOW-7: replacing the key store
// stops the old driver tick goroutine instead of leaking it until
// backend teardown.
func TestDriverStopOnStoreSwap(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-stop-ca", 101)

	cfg, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 10101)

	backend := hsNewBackend(t, cfg)

	backend.mu.Lock()
	done := make(chan struct{})
	backend.done = done
	backend.mu.Unlock()

	defer func() {
		close(done)

		waitCh := make(chan struct{})

		go func() {
			backend.runWG.Wait()
			close(waitCh)
		}()

		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
			t.Errorf("driver loops did not exit after done close")
		}
	}()

	first := backend.ensureSecureHandshake()
	if first == nil {
		t.Fatalf("first driver missing")
	}

	if !first.started {
		t.Fatalf("first driver loop did not start")
	}

	backend.mu.Lock()
	backend.cryptoStore = crypto.NewKeyStore()
	backend.mu.Unlock()

	second := backend.ensureSecureHandshake()
	if second == nil {
		t.Fatalf("second driver missing after store swap")
	}

	if second == first {
		t.Fatalf("store swap kept the old driver")
	}

	select {
	case <-first.exited:
	case <-time.After(2 * time.Second):
		t.Fatalf("replaced driver loop did not exit on store swap")
	}

	select {
	case <-second.exited:
		t.Fatalf("replacement driver exited unexpectedly")
	default:
	}
}

// TestBackendReplayWindowSliding pins MED-4 on the backend claim
// path: aged-out suffixes reject after seen eviction, unseen
// in-window suffixes accept out of order, release rolls the
// high-water back, and session/revision streams stay isolated.
func TestBackendReplayWindowSliding(t *testing.T) {
	t.Parallel()

	var origin [16]byte

	origin[0] = 0x44

	keyFor := func(session, revision uint32, suffix uint64) secReplayKey {
		return secReplayKey{origin: origin, transformID: 7, revision: revision, session: session, suffix: suffix}
	}

	mustClaim := func(backend *Backend, key secReplayKey) {
		t.Helper()

		err := backend.claimSecNonce(key)
		if err != nil {
			t.Fatalf("claim session %d rev %d suffix %d: %v", key.session, key.revision, key.suffix, err)
		}
	}

	mustRefuseClaim := func(backend *Backend, key secReplayKey) {
		t.Helper()

		err := backend.claimSecNonce(key)
		if err == nil {
			t.Fatalf("claim session %d rev %d suffix %d accepted, want replay refusal", key.session, key.revision, key.suffix)
		}
	}

	// Aged-out rejection survives FIFO seen eviction: 5000
	// sequential claims evict the oldest from the 4096 seen set,
	// yet suffix 0 still refuses via the window floor.
	aged := &Backend{}
	for i := range 5000 {
		mustClaim(aged, keyFor(1, 1, uint64(i)))
	}
	mustRefuseClaim(aged, keyFor(1, 1, 0))
	mustRefuseClaim(aged, keyFor(1, 1, 4999))
	mustRefuseClaim(aged, keyFor(1, 1, 903))

	// Out-of-order acceptance inside the window, boundary refusal
	// at exactly high minus the window size.
	windowed := &Backend{}
	mustClaim(windowed, keyFor(1, 1, 5000))
	mustClaim(windowed, keyFor(1, 1, 4900))
	mustRefuseClaim(windowed, keyFor(1, 1, 4900))
	mustRefuseClaim(windowed, keyFor(1, 1, 904))
	mustClaim(windowed, keyFor(1, 1, 905))

	// Release of the high-water claim rolls the window back to
	// the remaining seen claims.
	rolled := &Backend{}
	mustClaim(rolled, keyFor(1, 1, 10))
	mustClaim(rolled, keyFor(1, 1, 11))
	mustClaim(rolled, keyFor(1, 1, 12))
	mustClaim(rolled, keyFor(1, 1, 10000))
	rolled.releaseSecNonce(keyFor(1, 1, 10000))
	mustClaim(rolled, keyFor(1, 1, 13))
	mustClaim(rolled, keyFor(1, 1, 5))
	mustRefuseClaim(rolled, keyFor(1, 1, 11))

	// Session and revision isolation: same suffix under a new
	// session or revision is a different window.
	mustClaim(rolled, keyFor(2, 1, 11))
	mustClaim(rolled, keyFor(1, 2, 11))

	// Sender eviction clears window state with the replay claims.
	evicted := &Backend{}
	mustClaim(evicted, keyFor(1, 1, 5))
	evicted.evictCryptoKeysForSender(origin)
	mustClaim(evicted, keyFor(1, 1, 5))
}
