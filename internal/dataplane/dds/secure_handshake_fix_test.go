// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// hsWaitBothCompleted polls until both drivers complete a handshake.
func hsWaitBothCompleted(t *testing.T, backendA *Backend, hexB string, backendB *Backend, hexA string) {
	t.Helper()

	deadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(deadline) {
		if hsCompleted(backendA, hexB) && hsCompleted(backendB, hexA) {
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatalf("handshakes incomplete: A=%v B=%v", hsCompleted(backendA, hexB), hsCompleted(backendB, hexA))
}

// hsLookupRecord returns one stored master record from a backend.
func hsLookupRecord(t *testing.T, backend *Backend, owner [16]byte) crypto.MasterRecord {
	t.Helper()

	backend.mu.RLock()
	store := backend.cryptoStore
	backend.mu.RUnlock()

	if store == nil {
		t.Fatalf("backend has no key store")
	}

	record, err := store.Lookup(owner, secureHandshakeKeyID, secureHandshakeRevision)
	if err != nil {
		t.Fatalf("lookup %x: %v", owner, err)
	}

	return record
}

// hsAttackerMaterial mints deterministic attacker key material.
func hsAttackerMaterial(fill byte) tokens.KeyMaterial {
	return tokens.KeyMaterial{
		TransformationKind: crypto.TransformAES256GCM,
		MasterSalt:         bytes.Repeat([]byte{fill}, 32),
		SenderKeyID:        secureHandshakeKeyID,
		MasterSenderKey:    bytes.Repeat([]byte{fill + 1}, 32),
	}
}

// hsSealEnvelope seals one volatile envelope from a standalone
// attacker exchange sharing the A-B Kx inputs.
func hsSealEnvelope(t *testing.T, owner, destPart [16]byte, material tokens.KeyMaterial, challenge1, challenge2 [32]byte, secret []byte) []byte {
	t.Helper()

	store := crypto.NewKeyStore()

	factory, err := crypto.NewKeyFactory(store)
	if err != nil {
		t.Fatalf("attacker factory: %v", err)
	}

	err = factory.RegisterLocalDatawriter(owner, material, secureHandshakeRevision)
	if err != nil {
		t.Fatalf("attacker register: %v", err)
	}

	exch, err := crypto.NewKeyExchange(store, func([16]byte) bool { return true })
	if err != nil {
		t.Fatalf("attacker exchange: %v", err)
	}

	err = exch.EstablishKx(destPart, challenge1[:], challenge2[:], secret)
	if err != nil {
		t.Fatalf("attacker establish kx: %v", err)
	}

	sealed, err := exch.CreateSealedLocalTokens(owner, destPart, secureHandshakeKeyID, secureHandshakeRevision)
	if err != nil {
		t.Fatalf("attacker seal: %v", err)
	}

	return sealed
}

// hsVolatileGeneric renders one inbound volatile generic for direct
// driver delivery in tests.
func hsVolatileGeneric(sourcePrefix, destPrefix GUIDPrefix, owner [16]byte, seq int64, sealed []byte) tokens.GenericMessage {
	return tokens.GenericMessage{
		SourceGUID:                 genericWriterGUID16(sourcePrefix),
		SourceSeq:                  seq,
		DestinationParticipantGUID: participantGUID16(destPrefix),
		SourceEndpointGUID:         owner,
		ClassID:                    tokens.ClassWriterTokens,
		Data: []tokens.DataHolder{
			{
				ClassID: tokens.TokenCrypto,
				BinaryProperties: []tokens.BinaryProperty{
					{Name: sealedKeymatProperty, Value: sealed},
				},
			},
		},
	}
}

// TestSecureVolatileOwnerBindingAndReplay pins H1: an authenticated
// peer sealing an envelope that names another participant's writer
// GUID as owner installs nothing at the receiver, a replayed sequence
// never reinstalls different material, and fresh sequences still
// deliver identical material.
//
//nolint:gocognit,cyclop // forged-owner plus replay plus positive-control deliveries share one live pair by design
func TestSecureVolatileOwnerBindingAndReplay(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-h1-ca", 82)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 3010)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 3011)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()
	defer func() {
		err := backendB.Close()
		if err != nil {
			t.Errorf("close B: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-h1-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-h1-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixA := hsLocalPrefix(t, backendA)
	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(prefixA)
	hexB := hsHexPrefix(prefixB)
	pubA := hsPubGUID16(backendA)
	partB := participantGUID16(prefixB)

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	// Receiver-side volatile install trails completion: poll until B
	// holds A's publisher record before snapshotting originals.
	keysDeadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(keysDeadline) && !hsLookupOK(backendB, pubA) {
		time.Sleep(25 * time.Millisecond)
	}

	if !hsLookupOK(backendB, pubA) {
		t.Fatalf("receiver B never installed publisher record")
	}

	driverA := backendA.snapshotSecureHandshakeDriver()
	driverB := backendB.snapshotSecureHandshakeDriver()

	if driverA == nil || driverB == nil {
		t.Fatalf("drivers missing after completion")
	}

	driverA.mu.Lock()
	sessA := driverA.peers[hexB]
	secretAB := append([]byte(nil), sessA.secret...)
	challenge1 := sessA.challenge1
	challenge2 := sessA.challenge2
	driverA.mu.Unlock()

	if len(secretAB) == 0 {
		t.Fatalf("no retained A-B secret for attacker exchange")
	}

	// Forged owner: B-prefix writer GUID claimed by authenticated A.
	var forged [16]byte
	copy(forged[:12], prefixB[:])
	forged[14] = 0x02
	forged[15] = 0x99

	forgedSealed := hsSealEnvelope(t, forged, partB, hsAttackerMaterial(0xA0), challenge1, challenge2, secretAB)
	driverB.handleVolatileMessage(prefixA, hsVolatileGeneric(prefixA, prefixB, forged, 777001, forgedSealed))

	backendB.mu.RLock()
	storeB := backendB.cryptoStore
	backendB.mu.RUnlock()

	if _, err := storeB.Lookup(forged, secureHandshakeKeyID, secureHandshakeRevision); err == nil {
		t.Fatalf("forged-owner volatile installed a key record under %x", forged)
	}

	// Positive control plus replay: the genuine A publisher material
	// installs at a fresh sequence, different material at the same
	// sequence drops, and the next sequence advances the mark.
	origA := hsLookupRecord(t, backendA, pubA)
	origB := hsLookupRecord(t, backendB, pubA)

	if !bytes.Equal(origA.SenderKey, origB.SenderKey) {
		t.Fatalf("precondition: handshake did not install identical publisher material")
	}

	genuine := tokens.KeyMaterial{
		TransformationKind: origA.Kind,
		MasterSalt:         append([]byte(nil), origA.Salt...),
		SenderKeyID:        secureHandshakeKeyID,
		MasterSenderKey:    append([]byte(nil), origA.SenderKey...),
	}

	genuineSealed := hsSealEnvelope(t, pubA, partB, genuine, challenge1, challenge2, secretAB)
	driverB.handleVolatileMessage(prefixA, hsVolatileGeneric(prefixA, prefixB, pubA, 777001, genuineSealed))

	driverB.mu.Lock()
	mark1 := driverB.peers[hexA].volatileSeq[pubA]
	driverB.mu.Unlock()

	if mark1 != 777001 {
		t.Fatalf("volatile seq mark = %d, want 777001 after genuine install", mark1)
	}

	diffSealed := hsSealEnvelope(t, pubA, partB, hsAttackerMaterial(0xB0), challenge1, challenge2, secretAB)
	driverB.handleVolatileMessage(prefixA, hsVolatileGeneric(prefixA, prefixB, pubA, 777001, diffSealed))

	afterReplay := hsLookupRecord(t, backendB, pubA)

	if !bytes.Equal(afterReplay.SenderKey, origB.SenderKey) || !bytes.Equal(afterReplay.Salt, origB.Salt) {
		t.Fatalf("replayed volatile sequence replaced installed publisher material")
	}

	driverB.handleVolatileMessage(prefixA, hsVolatileGeneric(prefixA, prefixB, pubA, 777002, genuineSealed))

	driverB.mu.Lock()
	mark2 := driverB.peers[hexA].volatileSeq[pubA]
	driverB.mu.Unlock()

	if mark2 != 777002 {
		t.Fatalf("volatile seq mark = %d, want 777002 after fresh-sequence delivery", mark2)
	}
}

// TestSecureHandshakeBadReplyResets pins driver-side fixation
// recovery: a forged reply failing Manager verification resets both
// the driver session and the Manager session, and a fresh initiator
// start succeeds immediately.
func TestSecureHandshakeBadReplyResets(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-badreply-ca", 83)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "alpha", 3012)

	backend := hsNewBackend(t, cfgA)

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	err := backend.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "hs-badreply"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	driver := backend.ensureSecureHandshake()
	if driver == nil {
		t.Fatalf("driver missing in secure mode")
	}

	prefix := GUIDPrefix{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
	remote := hex.EncodeToString(prefix[:])

	driver.mu.Lock()
	sess := driver.sessionLocked(prefix, remote)
	sess.secret = []byte{9, 9, 9}
	driver.mu.Unlock()

	manager := backend.handshake
	now := time.Now()

	req, _, err := manager.StartInitiator(remote, now)
	if err != nil {
		t.Fatalf("start initiator: %v", err)
	}

	badChallenge := req.Challenge1
	badChallenge[0] ^= 0xff

	bad := tokens.HandshakeReplyToken{
		Challenge1Echo:  badChallenge,
		Challenge2:      req.Challenge1,
		DH2:             []byte{0x04, 0x01, 0x02},
		KeyAgreeAlgo:    tokens.KAgreeECDH,
		SignAlgo:        tokens.DSignAlgoECDSA,
		IdentityCert:    []byte("bogus-cert"),
		Permissions:     []byte("perms"),
		ParticipantData: []byte("pdata"),
		Signature:       []byte("sig"),
	}

	msg := tokens.GenericMessage{
		SourceGUID: genericWriterGUID16(prefix),
		SourceSeq:  777,
	}

	driver.handleHandshakeReply(sess, manager, bad, 777, now, msg)

	driver.mu.Lock()
	_, present := driver.peers[remote]
	driver.mu.Unlock()

	if present {
		t.Fatalf("bad reply left driver session for %s", remote)
	}

	for _, b := range sess.secret {
		if b != 0 {
			t.Fatalf("bad reply left retained secret byte %d, want zeroed", b)
		}
	}

	if manager.Authenticated(remote) {
		t.Fatalf("bad reply left manager authentication for %s", remote)
	}

	if _, err := manager.PeerCertificate(remote); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("bad reply left manager session residue, got %v", err)
	}

	if _, _, err := manager.StartInitiator(remote, time.Now()); err != nil {
		t.Fatalf("fresh start after bad-reply reset must proceed, got %v", err)
	}
}

// TestSecurePerWriterDistinctMaterial pins M9 on the handshake path:
// participant and publisher records hold different master bytes on
// both the owner and the receiver, and the receiver copies match the
// owner's per-owner bytes exactly.
func TestSecurePerWriterDistinctMaterial(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-m9-ca", 84)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 3013)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 3014)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()
	defer func() {
		err := backendB.Close()
		if err != nil {
			t.Errorf("close B: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m9-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-m9-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixA := hsLocalPrefix(t, backendA)
	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(prefixA)
	hexB := hsHexPrefix(prefixB)
	pubA := hsPubGUID16(backendA)
	partA := participantGUID16(prefixA)

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	aPart := hsLookupRecord(t, backendA, partA)
	aPub := hsLookupRecord(t, backendA, pubA)
	bPart := hsLookupRecord(t, backendB, partA)
	bPub := hsLookupRecord(t, backendB, pubA)

	if bytes.Equal(aPart.SenderKey, aPub.SenderKey) || bytes.Equal(aPart.Salt, aPub.Salt) {
		t.Fatalf("owner A shares master bytes between participant and publisher records")
	}

	if bytes.Equal(bPart.SenderKey, bPub.SenderKey) || bytes.Equal(bPart.Salt, bPub.Salt) {
		t.Fatalf("receiver B shares master bytes between participant and publisher records")
	}

	if !bytes.Equal(aPub.SenderKey, bPub.SenderKey) || !bytes.Equal(aPart.SenderKey, bPart.SenderKey) {
		t.Fatalf("receiver copies do not match owner per-writer material")
	}
}

// TestSecureEvictParticipantRejoin pins H3 end to end: evicting B on
// A drops suite and Manager authentication at once, B's periodic
// re-announce re-kicks a fresh handshake (B resets its completed
// session on the rejoin request), and data delivers again after
// re-authentication.
//
//nolint:gocognit,cyclop // pair setup plus evict plus poll plus publish loops share one live flow by design
func TestSecureEvictParticipantRejoin(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-rejoin-ca", 85)

	cfgA, _ := hsSecurityConfigDocs(t, ca, caKey, caPEM, "local", 3015, hsLateGovernance(), hsLatePermissions())
	cfgB, _ := hsSecurityConfigDocs(t, ca, caKey, caPEM, "peer", 3016, hsLateGovernance(), hsLatePermissions())

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()
	defer func() {
		err := backendB.Close()
		if err != nil {
			t.Errorf("close B: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-rejoin-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-rejoin-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(prefixB)

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	backendA.mu.RLock()
	sedpA := backendA.sedp
	backendA.mu.RUnlock()

	if sedpA == nil {
		t.Fatalf("backend A has no SEDP index")
	}

	_, err = sedpA.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare writer: %v", err)
	}

	err = backendB.Subscribe(ctx, "/chatter", "std_msgs__msg__String", StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe B: %v", err)
	}

	deliver := func(payload []byte, budget time.Duration) bool {
		msg := dataplane.OutgoingMessage{
			TopicName: "/chatter",
			TypeName:  "std_msgs__msg__String",
			Payload:   payload,
		}

		deadline := time.Now().Add(budget)

		for time.Now().Before(deadline) {
			err := backendA.PublishBytes(ctx, msg)
			if err != nil {
				time.Sleep(100 * time.Millisecond)

				continue
			}

			takeCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)

			got, terr := backendB.TakeBytes(takeCtx)
			cancel()

			if terr == nil && got.TopicName == "/chatter" && string(got.Payload) == string(payload) {
				return true
			}

			time.Sleep(100 * time.Millisecond)
		}

		return false
	}

	if !deliver([]byte("before-evict"), 15*time.Second) {
		t.Fatalf("pre-eviction delivery failed")
	}

	backendA.evictParticipant(prefixB)

	if backendA.secSuite.IsAuthenticated(hexB) {
		t.Fatalf("suite still authenticates evicted peer %s", hexB)
	}

	if backendA.handshake.Authenticated(hexB) {
		t.Fatalf("manager still authenticates evicted peer %s", hexB)
	}

	if !backendB.handshake.Authenticated(hexA) {
		t.Fatalf("precondition: one-sided eviction must leave B authenticated")
	}

	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		if backendA.secSuite.IsAuthenticated(hexB) && backendA.handshake.Authenticated(hexB) {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !backendA.secSuite.IsAuthenticated(hexB) || !backendA.handshake.Authenticated(hexB) {
		t.Fatalf("evicted peer did not re-authenticate: suite=%v manager=%v",
			backendA.secSuite.IsAuthenticated(hexB), backendA.handshake.Authenticated(hexB))
	}

	if !deliver([]byte("after-rejoin"), 20*time.Second) {
		t.Fatalf("post-rejoin delivery failed")
	}
}

// hsGUIDManagerPair builds two Managers whose session keys are the
// GUID-form hex prefixes of their CA-chained certificates.
func hsGUIDManagerPair(t *testing.T, cn string) (*auth.Manager, string, *auth.Manager, string) {
	t.Helper()

	ca, caKey, _ := secureConstructionCA(t, cn+"-ca", 93)

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	build := func(name, leafCN string, serial int64) (*auth.Manager, string) {
		t.Helper()

		authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
		if err != nil {
			t.Fatalf("authenticator %s: %v", name, err)
		}

		manager, err := auth.NewManager(name, authenticator)
		if err != nil {
			t.Fatalf("manager %s: %v", name, err)
		}

		cert, _, keyPEM := hsLeaf(t, ca, caKey, leafCN, serial)

		prefix, err := auth.AdjustedGUIDPrefix(cert)
		if err != nil {
			t.Fatalf("adjusted prefix %s: %v", name, err)
		}

		err = manager.SetIdentityMaterial(cert.Raw, []byte("perms-"+name), tokens.EncodeParticipantData(prefix), keyPEM)
		if err != nil {
			t.Fatalf("identity %s: %v", name, err)
		}

		manager.SetTrustPool(pool)

		return manager, hex.EncodeToString(prefix[:])
	}

	first, firstHex := build("first", cn+"-first", 9301)
	second, secondHex := build("second", cn+"-second", 9302)

	return first, firstHex, second, secondHex
}

// hsGUIDPrefixFromHex decodes one GUID-form hex session key.
func hsGUIDPrefixFromHex(t *testing.T, remote string) GUIDPrefix {
	t.Helper()

	raw, err := hex.DecodeString(remote)
	if err != nil {
		t.Fatalf("decode GUID hex %q: %v", remote, err)
	}

	var prefix GUIDPrefix
	copy(prefix[:], raw)

	return prefix
}

// TestSecureHandshakeSimultaneousOpenYield pins the both-ReqSent
// deadlock fix at driver level: with both Managers in ReqSent, the
// cross request delivered to the yielding side (remote prefix above
// the local prefix) resets its session, retries as replier, and the
// pair completes with the peer as initiator.
//
//nolint:gocognit,cyclop // both-ReqSent setup plus yield plus completion asserts share one deterministic flow by design
func TestSecureHandshakeSimultaneousOpenYield(t *testing.T) {
	t.Parallel()

	managerA, hexA, managerB, hexB := hsGUIDManagerPair(t, "hs-yield")

	backend := &Backend{domainID: 0}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local
	backend.handshake = managerA

	driver := &secureHandshakeDriver{backend: backend, peers: make(map[string]*securePeerSession)}
	backend.secureHS = driver

	now := time.Now()

	// Both sides land in ReqSent: cross requests are refused.
	reqA, reqAID, err := managerA.StartInitiator(hexB, now)
	if err != nil {
		t.Fatalf("start A: %v", err)
	}

	reqB, reqBID, err := managerB.StartInitiator(hexA, now)
	if err != nil {
		t.Fatalf("start B: %v", err)
	}

	if len(reqA.DH1) == 0 || len(reqB.DH1) == 0 {
		t.Fatalf("both-ReqSent precondition needs DH1 on both requests")
	}

	if _, _, err := managerB.HandleRequest(hexA, reqA, reqAID, now); !errors.Is(err, auth.ErrWrongState) {
		t.Fatalf("cross request in ReqSent must refuse wrong-state, got %v", err)
	}

	stateA, okA := managerA.SessionState(hexB)
	stateB, okB := managerB.SessionState(hexA)

	if !okA || stateA != auth.StateReqSent || !okB || stateB != auth.StateReqSent {
		t.Fatalf("precondition both ReqSent: A=%v/%v B=%v/%v", stateA, okA, stateB, okB)
	}

	// Deliver B's cross request to A's driver. The local test prefix
	// {0x01} sits below every adjusted remote prefix, so A is the
	// yielding side and must reset and retry as replier.
	prefixB := hsGUIDPrefixFromHex(t, hexB)

	driver.mu.Lock()
	sess := driver.sessionLocked(prefixB, hexB)
	sess.started = true
	driver.mu.Unlock()

	holder, err := tokens.BuildHandshakeRequest(reqB)
	if err != nil {
		t.Fatalf("build request holder: %v", err)
	}

	parsedReqB, err := tokens.ParseHandshakeRequest(holder)
	if err != nil {
		t.Fatalf("parse request holder: %v", err)
	}

	msg := tokens.GenericMessage{
		SourceGUID: genericWriterGUID16(prefixB),
		SourceSeq:  int64(reqBID), //nolint:gosec // G115: Manager ids stay far below int64 max
	}

	driver.handleHandshakeRequest(sess, managerA, parsedReqB, reqBID, now, msg)

	driver.mu.Lock()
	yielded, present := driver.peers[hexB]
	driver.mu.Unlock()

	if !present {
		t.Fatalf("yield left no driver session for %s", hexB)
	}

	if yielded == sess {
		t.Fatalf("yield must reset the driver session, got the ReqSent session back")
	}

	if !yielded.peerInitiated || len(yielded.replyPayload) == 0 {
		t.Fatalf("yield must retry as replier: peerInitiated=%v reply=%d bytes",
			yielded.peerInitiated, len(yielded.replyPayload))
	}

	stateA, _ = managerA.SessionState(hexB)

	if stateA != auth.StateRepSent {
		t.Fatalf("yielded manager state = %d, want RepSent", stateA)
	}

	// The peer completes as initiator from the yielded reply and the
	// yielded side completes as replier on the final.
	replyMsg, err := tokens.DecodeGenericPayload(yielded.replyPayload)
	if err != nil {
		t.Fatalf("decode yielded reply: %v", err)
	}

	reply, err := tokens.ParseHandshakeReply(replyMsg.Data[0])
	if err != nil {
		t.Fatalf("parse yielded reply: %v", err)
	}

	final, finalID, err := managerB.HandleReply(hexA, reply, uint64(replyMsg.SourceSeq), now) //nolint:gosec // G115: Manager ids are non-negative by construction
	if err != nil {
		t.Fatalf("peer reply after yield: %v", err)
	}

	err = managerA.HandleFinal(hexB, final, finalID)
	if err != nil {
		t.Fatalf("final after yield: %v", err)
	}

	if !managerA.Authenticated(hexB) || !managerB.Authenticated(hexA) {
		t.Fatalf("yielded handshake must authenticate both sides")
	}
}

// TestSecureHandshakeAuthenticatePeerFailureResets pins the
// completion defense in depth: when Suite.AuthenticatePeer refuses
// the Manager-authenticated certificate, completion drops both the
// driver session and the Manager session instead of retrying the
// same refusal on every duplicate token.
func TestSecureHandshakeAuthenticatePeerFailureResets(t *testing.T) {
	t.Parallel()

	managerA, hexA, managerB, hexB := hsGUIDManagerPair(t, "hs-authreset")

	now := time.Now()

	req, reqID, err := managerA.StartInitiator(hexB, now)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	reply, replyID, err := managerB.HandleRequest(hexA, req, reqID, now)
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	final, finalID, err := managerA.HandleReply(hexB, reply, replyID, now)
	if err != nil {
		t.Fatalf("reply: %v", err)
	}

	err = managerB.HandleFinal(hexA, final, finalID)
	if err != nil {
		t.Fatalf("final: %v", err)
	}

	if !managerA.Authenticated(hexB) {
		t.Fatalf("precondition: manager A must authenticate B")
	}

	// A suite trusting a different CA refuses B's certificate at
	// AuthenticatePeer even though the Manager authenticated it.
	caAlt, caAltKey, caAltPEM := secureConstructionCA(t, "hs-authreset-alt", 94)

	cfgAlt, _ := hsSecurityConfig(t, caAlt, caAltKey, caAltPEM, "alt-signer", 9401)

	suite, err := cfgAlt.BuildSuite()
	if err != nil {
		t.Fatalf("build alt suite: %v", err)
	}

	backend := &Backend{domainID: 0, secSuite: suite, handshake: managerA}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	driver := &secureHandshakeDriver{backend: backend, peers: make(map[string]*securePeerSession)}
	backend.secureHS = driver

	driver.mu.Lock()
	sess := driver.sessionLocked(hsGUIDPrefixFromHex(t, hexB), hexB)
	driver.mu.Unlock()

	driver.completeHandshake(sess)

	driver.mu.Lock()
	_, present := driver.peers[hexB]
	driver.mu.Unlock()

	if present {
		t.Fatalf("AuthenticatePeer failure left driver session for %s", hexB)
	}

	if managerA.Authenticated(hexB) {
		t.Fatalf("AuthenticatePeer failure left manager authentication for %s", hexB)
	}

	if _, err := managerA.PeerCertificate(hexB); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("AuthenticatePeer failure left manager session residue, got %v", err)
	}
}

// TestSecureHandshakeTickFlushesPendingVolatile pins the background
// pending flush: a lazy volatile delivery recorded pending after a
// failed send retries on the next driver tick without any further
// egress seal for that owner.
func TestSecureHandshakeTickFlushesPendingVolatile(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-tickflush-ca", 95)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 9501)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 9502)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()
	defer func() {
		err := backendB.Close()
		if err != nil {
			t.Errorf("close B: %v", err)
		}
	}()

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-tick-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-tick-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(hsLocalPrefix(t, backendB))

	hsWaitBothCompleted(t, backendA, hexB, backendB, hexA)

	driverA := backendA.snapshotSecureHandshakeDriver()
	if driverA == nil {
		t.Fatalf("driver A missing after completion")
	}

	owner := hsPubGUID16(backendA)

	driverA.mu.Lock()

	if driverA.pendingVolatile == nil {
		driverA.pendingVolatile = make(map[[16]byte]map[string]bool)
	}

	remotes, ok := driverA.pendingVolatile[owner]
	if !ok {
		remotes = make(map[string]bool)
		driverA.pendingVolatile[owner] = remotes
	}

	remotes[hexB] = true
	driverA.mu.Unlock()

	driverA.tick()

	// Acked delivery: the tick resend alone must not clear the
	// pending entry. Beta receives the fresh-sequence volatile,
	// installs the identical material, and acks; only that ack
	// (processed on A's dispatch loop) clears pending. Poll for
	// the ack-driven clear instead of expecting the local write
	// to settle it.
	deadline := time.Now().Add(10 * time.Second)

	for {
		driverA.mu.Lock()
		_, still := driverA.pendingVolatile[owner][hexB]
		driverA.mu.Unlock()

		if !still {
			break
		}

		if time.Now().After(deadline) {
			t.Fatalf("tick resend was never acked: pending volatile for owner %x to %s survived", owner, hexB)
		}

		time.Sleep(25 * time.Millisecond)
	}
}
