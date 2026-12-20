// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// auditDriverPorts snapshots one driver session's recorded ports.
func auditDriverPorts(t *testing.T, driver *secureHandshakeDriver, remote string) []int {
	t.Helper()

	driver.mu.Lock()
	defer driver.mu.Unlock()

	sess, ok := driver.peers[remote]
	if !ok {
		t.Fatalf("driver session for %s missing", remote)
	}

	return append([]int(nil), sess.ports...)
}

// TestSecureResetPeerSessionFullEviction pins M1: resetPeerSession is
// a full eviction, not a driver-only clear. After a completed
// handshake, resetting alpha's session for beta must drop the suite
// binding, the Manager authentication, the Kx sessions, and the
// key-store records for beta's participant and writer GUIDs, so no
// stale layer can become live again before volatile reinstall.
//
//nolint:cyclop,gocognit // two-backend completion plus per-layer eviction asserts share one live flow by design
func TestSecureResetPeerSessionFullEviction(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-m1reset-ca", 97)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 9701)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 9702)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m1-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m1-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(prefixB)
	pubB := hsPubGUID16(backendB)
	partB := participantGUID16(prefixB)
	pubA := hsPubGUID16(backendA)

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	keysDeadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(keysDeadline) {
		if hsLookupOK(backendA, pubB) && hsLookupOK(backendA, partB) {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !hsLookupOK(backendA, pubB) || !hsLookupOK(backendA, partB) {
		t.Fatalf("beta keys missing before reset: writer=%v participant=%v",
			hsLookupOK(backendA, pubB), hsLookupOK(backendA, partB))
	}

	if !backendA.secSuite.IsAuthenticated(hexB) || !backendA.handshake.Authenticated(hexB) {
		t.Fatalf("beta not authenticated before reset: suite=%v manager=%v",
			backendA.secSuite.IsAuthenticated(hexB), backendA.handshake.Authenticated(hexB))
	}

	driverA := backendA.snapshotSecureHandshakeDriver()
	if driverA == nil {
		t.Fatalf("driver A missing after completion")
	}

	if !driverA.exch.HasKx(partB) {
		t.Fatalf("precondition: no Kx session for beta participant before reset")
	}

	// Close beta so no fresh announcement re-kicks the handshake on
	// alpha mid-assert, then land any in-flight traffic.
	err = backendB.Close()
	if err != nil {
		t.Fatalf("close B: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	driverA.mu.Lock()
	sess := driverA.peers[hexB]
	driverA.mu.Unlock()

	if sess == nil {
		t.Fatalf("no driver session for beta before reset")
	}

	driverA.resetPeerSession(sess)

	driverA.mu.Lock()
	_, present := driverA.peers[hexB]
	driverA.mu.Unlock()

	if present {
		t.Fatalf("resetPeerSession left driver session for %s", hexB)
	}

	for _, b := range sess.secret {
		if b != 0 {
			t.Fatalf("resetPeerSession left retained secret byte %d, want zeroed", b)
		}
	}

	if backendA.handshake.Authenticated(hexB) {
		t.Fatalf("Manager authentication for %s survived resetPeerSession", hexB)
	}

	if backendA.secSuite.IsAuthenticated(hexB) {
		t.Fatalf("suite authentication for %s survived resetPeerSession", hexB)
	}

	if hsLookupOK(backendA, partB) {
		t.Fatalf("participant key survived resetPeerSession")
	}

	if hsLookupOK(backendA, pubB) {
		t.Fatalf("writer key survived resetPeerSession")
	}

	if driverA.exch.HasKx(partB) {
		t.Fatalf("Kx session for beta participant survived resetPeerSession")
	}

	if driverA.exch.HasKx(pubB) {
		t.Fatalf("Kx session for beta writer survived resetPeerSession")
	}

	_, err = driverA.exch.CreateLocalTokens(pubA, partB, secureHandshakeKeyID, secureHandshakeRevision)
	if !errors.Is(err, crypto.ErrUnauthenticatedPeer) {
		t.Fatalf("seal preparation after reset err = %v, want unauthenticated-peer gate", err)
	}

	if !backendB.handshake.Authenticated(hexA) || !backendB.secSuite.IsAuthenticated(hexA) {
		t.Fatalf("reset on alpha disturbed beta's authentication of alpha")
	}
}

// TestSecureRenotifyGatedOnNewerSeq pins M2: the post-auth driver
// renotify fires only when the RemoteTable installs or updates at a
// strictly newer sequence. A crafted token-shaped alive for the
// authenticated beta GUID at the same or an older sequence must not
// move driver locators, while a legitimate newer-sequence alive
// renotifies and overwrites them.
//
//nolint:cyclop,gocognit // two-backend completion plus same/older/newer crafted announces share one live flow by design
func TestSecureRenotifyGatedOnNewerSeq(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-m2-ca", 98)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 9801)
	cfgB, certB := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 9802)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m2-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m2-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(prefixB)

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	driverA := backendA.snapshotSecureHandshakeDriver()
	if driverA == nil {
		t.Fatalf("driver A missing after completion")
	}

	backendA.mu.RLock()
	remotes := backendA.remotes
	backendA.mu.RUnlock()

	if remotes == nil {
		t.Fatalf("backend A has no remote table")
	}

	// Wait for a post-auth beta alive to install the table entry
	// (and renotify the driver) before closing beta.
	tableDeadline := time.Now().Add(10 * time.Second)

	for time.Now().Before(tableDeadline) {
		if _, ok := remotes.Get(prefixB); ok {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if _, ok := remotes.Get(prefixB); !ok {
		t.Fatalf("remote table never installed beta entry after handshake")
	}

	// Close beta so its announce loop stops advancing the table
	// sequence mid-test; crafted announces then fully control seq.
	err = backendB.Close()
	if err != nil {
		t.Fatalf("close B: %v", err)
	}

	time.Sleep(150 * time.Millisecond)

	baseSeq := uint64(0)

	if info, ok := remotes.Get(prefixB); ok {
		baseSeq = info.LastSeq
	}

	if tombSeq, tombed := remotes.TombstoneSeq(prefixB); tombed && tombSeq > baseSeq {
		baseSeq = tombSeq
	}

	if baseSeq < 2 {
		t.Fatalf("precondition: table seq for beta = %d, want at least 2", baseSeq)
	}

	wantPorts := auditDriverPorts(t, driverA, hexB)

	if len(wantPorts) == 0 {
		t.Fatalf("precondition: driver has no recorded ports for beta")
	}

	var guidB GUID

	copy(guidB.Prefix[:], prefixB[:])
	guidB.EntityID = participantEntityID

	mkAnn := func(seq uint64, port uint16, host string) Announcement {
		t.Helper()

		packet, err := MarshalAlivePacketSecure(guidB, 0, seq, DefaultLeaseDuration,
			[]string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256"}, certB, certB.Issuer.String())
		if err != nil {
			t.Fatalf("marshal crafted alive: %v", err)
		}

		ann, err := ParseAnnouncement(packet)
		if err != nil {
			t.Fatalf("parse crafted alive: %v", err)
		}

		ann.Ports = []uint16{port}
		ann.Hosts = []string{host}

		return ann
	}

	now := time.Now()

	sameAnn := mkAnn(baseSeq, 9999, "198.51.100.9")
	backendA.storeAnnouncementWithTableAdvancewir10(sameAnn, []int{9999}, now)

	if got := auditDriverPorts(t, driverA, hexB); !slices.Equal(got, wantPorts) {
		t.Fatalf("same-seq crafted alive moved driver ports to %v, want unchanged %v", got, wantPorts)
	}

	olderAnn := mkAnn(baseSeq-1, 8888, "198.51.100.8")
	backendA.storeAnnouncementWithTableAdvancewir10(olderAnn, []int{8888}, now)

	if got := auditDriverPorts(t, driverA, hexB); !slices.Equal(got, wantPorts) {
		t.Fatalf("older-seq crafted alive moved driver ports to %v, want unchanged %v", got, wantPorts)
	}

	newerAnn := mkAnn(baseSeq+1, 7777, "192.0.2.77")

	if !backendA.storeAnnouncementWithTableAdvancewir10(newerAnn, []int{7777}, now) {
		t.Fatalf("newer-seq alive refused, want accepted install")
	}

	if got := auditDriverPorts(t, driverA, hexB); !slices.Equal(got, []int{7777}) {
		t.Fatalf("newer-seq alive ports = %v, want renotified [7777]", got)
	}

	driverA.mu.Lock()
	gotHosts := append([]string(nil), driverA.peers[hexB].hosts...)
	driverA.mu.Unlock()

	if !slices.Equal(gotHosts, []string{"192.0.2.77"}) {
		t.Fatalf("newer-seq alive hosts = %v, want [192.0.2.77]", gotHosts)
	}
}

// TestSecureLocatorTTLExpiry pins M4: first-pre-auth locators for a
// session that never authenticates expire after secureLocatorTTL so a
// forged first announcement cannot pin handshake generics forever.
// Fresh locators survive a tick, aged locators clear, and the next
// legitimate announcement re-records its ports.
//
//nolint:cyclop // fresh/aged/re-recorded locator asserts share one deterministic flow by design
func TestSecureLocatorTTLExpiry(t *testing.T) {
	t.Parallel()

	backend := &Backend{domainID: 0}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}

	manager, err := auth.NewManager("hs-m4", authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	backend.handshake = manager

	driver := &secureHandshakeDriver{
		backend:         backend,
		peers:           make(map[string]*securePeerSession),
		pendingVolatile: make(map[[16]byte]map[string]bool),
	}
	backend.secureHS = driver

	annFor := func(first byte, port uint16, host string) Announcement {
		var ann Announcement

		ann.Alive = true
		ann.GUID.Prefix[0] = first
		ann.GUID.EntityID = participantEntityID
		ann.Ports = []uint16{port}
		ann.Hosts = []string{host}

		return ann
	}

	var prefix GUIDPrefix

	prefix[0] = 0x77
	remote := hex.EncodeToString(prefix[:])

	driver.noteAnnouncement(annFor(0x77, 1111, "192.0.2.66"))

	driver.mu.Lock()
	sess := driver.peers[remote]

	if sess == nil {
		t.Fatalf("driver session missing after note")
	}
	// Keep the tick deterministic: no initiator start side effects.
	sess.initiatorPending = false
	recordedAt := sess.locatorsRecordedAt
	driver.mu.Unlock()

	if recordedAt.IsZero() {
		t.Fatalf("first recording did not stamp locatorsRecordedAt")
	}

	if got := auditDriverPorts(t, driver, remote); !slices.Equal(got, []int{1111}) {
		t.Fatalf("driver ports = %v, want [1111]", got)
	}

	driver.tick()

	if got := auditDriverPorts(t, driver, remote); !slices.Equal(got, []int{1111}) {
		t.Fatalf("fresh locators expired on tick: ports = %v, want [1111]", got)
	}

	driver.mu.Lock()
	sess.locatorsRecordedAt = time.Now().Add(-secureLocatorTTL - time.Second)
	driver.mu.Unlock()

	driver.tick()

	driver.mu.Lock()
	cleared := len(sess.ports) == 0 && len(sess.hosts) == 0 && !sess.locatorsRecorded && sess.locatorsRecordedAt.IsZero()
	driver.mu.Unlock()

	if !cleared {
		t.Fatalf("aged pre-auth locators survived tick")
	}

	driver.noteAnnouncement(annFor(0x77, 2222, "192.0.2.67"))

	if got := auditDriverPorts(t, driver, remote); !slices.Equal(got, []int{2222}) {
		t.Fatalf("legit announcement after expiry ports = %v, want re-recorded [2222]", got)
	}
}

// auditManager builds one Manager with identity material for cn.
func auditManager(t *testing.T, name, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, pool *x509.CertPool, serial int64) (*auth.Manager, string, GUIDPrefix) {
	t.Helper()

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator %s: %v", name, err)
	}

	manager, err := auth.NewManager(name, authenticator)
	if err != nil {
		t.Fatalf("manager %s: %v", name, err)
	}

	cert, _, keyPEM := hsLeaf(t, ca, caKey, cn, serial)

	prefix, err := auth.AdjustedGUIDPrefix(cert)
	if err != nil {
		t.Fatalf("adjusted prefix %s: %v", name, err)
	}

	err = manager.SetIdentityMaterial(cert.Raw, []byte("perms-"+name), tokens.EncodeParticipantData(prefix), keyPEM)
	if err != nil {
		t.Fatalf("identity %s: %v", name, err)
	}

	manager.SetTrustPool(pool)

	return manager, hex.EncodeToString(prefix[:]), prefix
}

// TestSecureCompletionVolatileFailureSeedsPending pins the volatile
// seeding leftover: when completion-time distribution cannot send,
// the failure records pending volatile for owner and remote, and a
// later tick (sender healed) retries completion and flushes.
//
//nolint:cyclop,gocognit // bare-manager completion plus failing/healed sender asserts share one deterministic flow by design
func TestSecureCompletionVolatileFailureSeedsPending(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-seed-ca", 99)

	cfgSuite, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 9901)

	suite, err := cfgSuite.BuildSuite()
	if err != nil {
		t.Fatalf("build suite: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	managerA, hexA, _ := auditManager(t, "seed-a", "alpha", ca, caKey, pool, 9902)
	managerB, hexB, prefixB := auditManager(t, "seed-b", "beta", ca, caKey, pool, 9903)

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

	req, reqID, err := managerA.StartInitiator(hexB, now)
	if err != nil {
		t.Fatalf("start initiator: %v", err)
	}

	driver.mu.Lock()
	sess := driver.sessionLocked(prefixB, hexB)
	driver.mu.Unlock()

	// Drive a real reply through the initiator-side handler. The
	// bare backend has no unicast transport, so the final send and
	// the completion volatile send both fail; completion must seed
	// pending volatile instead of dropping the distribution.
	reply, replyID, err := managerB.HandleRequest(hexA, req, reqID, now)
	if err != nil {
		t.Fatalf("handle request: %v", err)
	}

	holder, err := tokens.BuildHandshakeReply(reply)
	if err != nil {
		t.Fatalf("build reply holder: %v", err)
	}

	parsedReply, err := tokens.ParseHandshakeReply(holder)
	if err != nil {
		t.Fatalf("parse reply holder: %v", err)
	}

	msg := tokens.GenericMessage{
		SourceGUID: genericWriterGUID16(prefixB),
		SourceSeq:  int64(replyID), //nolint:gosec // G115: Manager ids stay far below int64 max
	}

	driver.handleHandshakeReply(sess, managerA, parsedReply, replyID, now, msg)

	owner := participantGUID16(localPrefix)

	driver.mu.Lock()
	pending := driver.pendingVolatile[owner][hexB]
	completed := sess.completed
	driver.mu.Unlock()

	if completed {
		t.Fatalf("completion succeeded despite failing sender, want incomplete pending retry")
	}

	if !pending {
		t.Fatalf("completion volatile failure did not seed pending for owner %x remote %s", owner, hexB)
	}

	if !hsLookupOK(backend, owner) {
		t.Fatalf("local participant key missing after failed completion distribution")
	}

	// Heal the sender: a real loopback unicast plus a capture socket
	// as the peer port. The next tick must flush the seeded pending
	// by retrying completion.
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

	driver.mu.Lock()
	sess.ports = []int{capturePort}
	driver.mu.Unlock()

	driver.tick()

	driver.mu.Lock()
	pendingAfter := driver.pendingVolatile[owner][hexB]
	completedAfter := sess.completed
	driver.mu.Unlock()

	// Acked-volatile semantics: the tick flush completing and
	// writing the datagram locally does NOT clear pending. Only
	// the receiver ack does, and the capture socket never acks.
	if !pendingAfter {
		t.Fatalf("tick cleared pending volatile on local send success without an ack, owner %x remote %s", owner, hexB)
	}

	if !completedAfter {
		t.Fatalf("tick flush did not complete the handshake after sender healed")
	}

	got := sgateReadDatagram(t, capture)

	if len(got) == 0 {
		t.Fatalf("tick flush sent no datagram to healed sender")
	}

	// Decode the flushed volatile generic and answer it with the
	// ack a real receiver sends after install: pending must clear
	// exactly then.
	captured := auditCapturedGeneric(t, got)

	if captured.SourceEndpointGUID != owner {
		t.Fatalf("captured volatile owner = %x, want %x", captured.SourceEndpointGUID, owner)
	}

	ackMsg := tokens.GenericMessage{
		SourceGUID:         genericWriterGUID16(prefixB),
		SourceSeq:          9001,
		RelatedSourceGUID:  captured.SourceGUID,
		RelatedSeq:         captured.SourceSeq,
		SourceEndpointGUID: captured.SourceEndpointGUID,
		ClassID:            tokens.ClassVolatileAck,
		Data:               []tokens.DataHolder{{ClassID: tokens.TokenCrypto}},
	}

	driver.handleVolatileAck(prefixB, ackMsg)

	driver.mu.Lock()
	pendingAcked := driver.pendingVolatile[owner][hexB]
	driver.mu.Unlock()

	if pendingAcked {
		t.Fatalf("volatile ack did not clear pending for owner %x remote %s", owner, hexB)
	}
}

// auditCapturedGeneric decodes the first ParticipantGenericMessage
// DATA payload out of one captured RTPS datagram.
func auditCapturedGeneric(t *testing.T, raw []byte) tokens.GenericMessage {
	t.Helper()

	var drops rtps.Counter

	_, raws, err := rtps.DecodeMessage(raw, &drops)
	if err != nil {
		t.Fatalf("decode captured datagram: %v", err)
	}

	for _, subRaw := range raws {
		sub, err := rtps.DecodeSubmessage(subRaw, &drops)
		if err != nil {
			continue
		}

		if sub.Data == nil {
			continue
		}

		generic, err := tokens.DecodeGenericPayload(sub.Data.Payload)
		if err != nil {
			t.Fatalf("decode captured generic: %v", err)
		}

		return generic
	}

	t.Fatalf("captured datagram held no DATA generic")

	return tokens.GenericMessage{}
}
