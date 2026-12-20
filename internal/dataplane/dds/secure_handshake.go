// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// Secure DDS handshake driver per 9.3.2 (stateless channel) plus 9.5.1.9
// (volatile key distribution).
//
// Bootstrap invariant: plain SPDP alive datagrams pass the plain-ingress gate
// on token contents alone so discovery can start, but authorizeRemoteParticipant
// refuses route and table installation until the handshake completes and
// Suite.CheckRemoteParticipant passes. Plain user DATA and plain SEDP still
// fail the existing authenticateSender gates pre-auth.
//
// Handshake transport invariant: auth tokens ride ParticipantGenericMessage
// DATA on the participant generic writer entity (see backend.go), plain on
// the wire pre-auth. Volatile key tokens ride the same writer after
// authentication, Kx-sealed inside endpoint-routed GenericMessage envelopes
// (class dds.sec.participant_crypto_tokens or dds.sec.datawriter_crypto_tokens,
// SourceEndpointGUID naming the record owner). Auth-class generics are the
// only plain generics admitted pre-auth; volatile generics require an
// authenticated sender; every other generic class drops. Generic DATA never
// reaches the user take path in secure mode.
//
// Simultaneous-open invariant: both peers see SPDP at about the same time.
// The participant with the lexicographically lower GUID prefix initiates
// after a short grace period; the higher side waits as replier and only
// falls back to initiating after a longer delay when no request arrives.
// This keeps auth.Manager (which requires the replier session to be in the
// discovered state) out of the both-initiators deadlock for peers that
// initiate immediately as well as for Concord pairs. If both sides still
// land in ReqSent (first cross requests lost past the fallback delay),
// the side whose remote prefix is bytewise above its local prefix
// yields on the cross request: it resets its session and retries as
// replier, while the peer completes as initiator from the reply.
//
// Resend invariant: auth.Manager.NeedsResend reports the last outbound
// message id once the resend timeout passes while a session is in the
// request-sent or reply-sent state; the driver resends the cached encoded
// GenericMessage payload with that same id and touches the send time.
// Duplicate inbound tokens (replay ids per Manager) resend the cached reply
// or final from the driver cache, which covers a lost reply or final where
// the Manager itself refuses the duplicate id. Volatile delivery is
// acked: the receiver sends a dds.sec.volatile_ack generic after a
// successful install, keyed by owner and the volatile SourceSeq it
// acked, and the sender clears a pending volatile only on that ack.
// A local socket write proves nothing about the peer, so pending
// entries survive send success and the tick resends with a fresh
// sequence until the ack arrives. This also covers a volatile that
// overtakes the handshake final and drops at the receiver's
// authenticateSender gate: by the next tick the receiver is bound
// and the resend installs. An ack lost in flight costs one duplicate
// resend, which reinstalls byte-identical material harmlessly.

const (
	// secureHandshakeTickInterval paces initiator-start and resend checks.
	secureHandshakeTickInterval = 100 * time.Millisecond
	// secureHandshakeResendTimeout is the Manager.NeedsResend timeout.
	secureHandshakeResendTimeout = 500 * time.Millisecond
	// secureInitiatorGrace delays the lower-GUID initiator start so an
	// always-initiate peer's request can land as replier first.
	secureInitiatorGrace = 250 * time.Millisecond
	// secureInitiatorFallbackDelay delays the higher-GUID fallback start
	// for peers that wait to be initiated against.
	secureInitiatorFallbackDelay = 2 * time.Second
	// secureGenericSendTimeout bounds one generic unicast fanout.
	secureGenericSendTimeout = 2 * time.Second
	// secureHandshakeKeyID is the single SenderKeyID minted per backend.
	secureHandshakeKeyID uint32 = 1
	// secureHandshakeRevision is the first key revision per record.
	secureHandshakeRevision uint32 = 1
	// sealedKeymatProperty carries Kx-sealed volatile bytes inside crypto
	// token holders on the generic writer. It is a Concord driver-local
	// property name; spec interop for volatile framing is deferred.
	sealedKeymatProperty = "dds.sec.sealed_keymat"
	// volatileAckSeqProperty carries the acked volatile SourceSeq
	// inside the ack holder, mirroring GenericMessage.RelatedSeq so
	// receivers can cross-check the echo.
	volatileAckSeqProperty = "dds.sec.volatile_ack_seq"
	// secureHandshakeMaxPeers caps driver sessions mirroring the Manager cap.
	secureHandshakeMaxPeers = 512
	// secureLocatorTTL bounds how long first-pre-auth locators may pin
	// handshake generics for a session that never authenticates. A
	// forged first announcement therefore delays the legitimate peer
	// by at most one TTL window: after expiry the next legit alive
	// re-records its ports. Legit peers re-announce on every SPDP
	// announce tick, so re-recording after expiry is harmless.
	secureLocatorTTL = 30 * time.Second
)

// securePeerSession tracks one remote handshake plus its cached payloads.
//
// Payloads hold complete encoded GenericMessage bodies so resends reuse the
// exact Manager message identity. Challenge and secret retention lets the
// driver re-derive per-endpoint Kx keys (EstablishKx is keyed by the record
// owner GUID while sealing keys by the destination participant GUID) until
// dropRemoteHandshake clears the session.
type securePeerSession struct {
	// prefix is the remote participant GUID prefix.
	prefix GUIDPrefix
	// remote is the lowercase hex prefix, the Manager session key.
	remote string
	// ports holds the announced unicast ports: the first pre-auth
	// announcement wins, authenticated announcements overwrite.
	ports []int
	// hosts holds the announced locator hosts, under the same
	// first-pre-auth-wins rule as ports.
	hosts []string
	// locatorsRecorded reports an announcement already populated
	// ports or hosts. Later pre-auth announcements must not
	// overwrite them: SPDP token contents are forgeable string
	// properties, so last-writer-wins would let a spoofed SPDP
	// redirect handshake generics to an attacker host and port.
	locatorsRecorded bool
	// locatorsRecordedAt is when the currently pinned locators were
	// first recorded, on backend time. The tick expires pre-auth
	// locators older than secureLocatorTTL so a forged first
	// announcement cannot pin handshake generics forever.
	locatorsRecordedAt time.Time
	// authenticated reports phase ii admission or handshake
	// completion validated this peer. It no longer grants locator
	// overwrite on the plain announcement path: only the explicit
	// authenticated note path may overwrite recorded locators.
	authenticated bool
	// lastSeen is the last SPDP or generic activity on backend time.
	lastSeen time.Time
	// roleDecided reports the initiator tie-break ran.
	roleDecided bool
	// peerInitiated reports the remote sent the handshake request.
	peerInitiated bool
	// initiatorPending reports initiation is scheduled, not yet started.
	initiatorPending bool
	// initiatorDue is when the scheduled initiation may start.
	initiatorDue time.Time
	// started reports StartInitiator ran (or the peer initiated).
	started bool
	// requestPayload caches the encoded handshake request generic.
	requestPayload []byte
	// requestSeq is the Manager id carried by requestPayload.
	requestSeq uint64
	// replyPayload caches the encoded handshake reply generic.
	replyPayload []byte
	// replySeq is the Manager id carried by replyPayload.
	replySeq uint64
	// finalPayload caches the encoded handshake final generic.
	finalPayload []byte
	// finalSeq is the Manager id carried by finalPayload.
	finalSeq uint64
	// challenge1 is the initiator nonce (ours if we initiated, else peer).
	challenge1 [32]byte
	// hasChallenge1 reports challenge1 is populated.
	hasChallenge1 bool
	// challenge2 is the replier nonce (ours if we replied, else peer).
	challenge2 [32]byte
	// hasChallenge2 reports challenge2 is populated.
	hasChallenge2 bool
	// secret is the shared ECDHE secret captured at completion.
	secret []byte
	// completed reports the completion hook finished successfully.
	completed bool
	// completing guards concurrent completion attempts.
	completing bool
	// failed reports a terminal handshake failure for this peer.
	failed bool
	// volatileSeq tracks the highest accepted volatile SourceSeq per
	// owner GUID16 for this remote. Sender sequences are a driver-global
	// counter, so per-owner streams only ever move forward; a replayed
	// or reordered envelope at or below the mark drops before any Kx
	// work. Marks advance only after a successful install.
	volatileSeq map[[16]byte]int64
	// remoteOwners tracks remote owner GUID16s whose volatile envelopes
	// installed key records into the store for this session (the remote
	// participant plus each remote writer). Session reset and drop
	// evict exactly these records so no installed key outlives the
	// reset that cleared the driver session.
	remoteOwners map[[16]byte]bool
}

// secureHandshakeDriver drives handshakes for one backend.
type secureHandshakeDriver struct {
	// backend is the owning backend.
	backend *Backend
	// mu guards peers plus material minting state.
	mu sync.Mutex
	// peers maps lowercase hex prefix to session state.
	peers map[string]*securePeerSession
	// exch seals and opens volatile envelopes over store.
	exch *crypto.KeyExchange
	// factory registers local key records over store.
	factory *crypto.KeyFactory
	// store is the key store the exchange and factory share.
	store *crypto.KeyStore
	// started reports the resend goroutine launched.
	started bool
	// rtpsSeq allocates RTPS DATA sequences for the generic writer.
	rtpsSeq atomic.Uint64
	// volatileSeq allocates GenericMessage source sequences for volatile.
	volatileSeq atomic.Uint64
	// ackSeq allocates GenericMessage source sequences for volatile acks.
	ackSeq atomic.Uint64
	// stopCh closes when this driver is replaced (key-store swap);
	// the tick loop selects on it so a replaced driver goroutine
	// exits instead of running until backend teardown.
	stopCh chan struct{}
	// stopOnce guards closing stopCh exactly once.
	stopOnce sync.Once
	// exited closes when the tick loop returns.
	exited chan struct{}
	// maxPeers caps driver sessions, mirroring the Manager cap.
	// Zero means secureHandshakeMaxPeers; tests shrink it per
	// driver instead of mutating shared package state.
	maxPeers int
	// materials holds distinct retained key material per local owner
	// GUID16, minted on first completion or lazy registration and
	// reused byte-identically for every re-exchange to that owner.
	// Distinct owners never share master bytes.
	materials map[[16]byte]tokens.KeyMaterial
	// registerMu serializes lazy local-key registration and pending
	// volatile redistribution. It is only ever taken with TryLock:
	// volatile sends run inside the lock and their SRTPS wrap can
	// re-enter the egress lookup for the participant origin, so a
	// blocking take would self-deadlock. A failed try leaves the
	// registration or redistribution to the next seal.
	registerMu sync.Mutex
	// pendingVolatile maps one owner GUID16 to the remote hex keys
	// whose volatile envelope for that owner still needs delivery.
	// An entry is recorded before each send attempt and cleared
	// only by the receiver's volatile ack (or session reset), never
	// by a local socket-write success: bytes written locally say
	// nothing about delivery or install on the peer.
	pendingVolatile map[[16]byte]map[string]bool
	// volatileSentSeq maps owner to remote to the last volatile
	// SourceSeq recorded for send. Acks validate against it: an
	// acked sequence must be positive and no newer than the last
	// sent sequence for that pair. Entries clear on ack of the
	// latest sequence, on session reset, and on send failure.
	volatileSentSeq map[[16]byte]map[string]int64
	// kindOnce pins the negotiated transform kind suite-wide exactly once.
	kindOnce sync.Once
}

// participantGUID16 renders the participant GUID for one prefix.
//
// The entity suffix is the participant entity id, matching LocalParticipant
// GUIDs, so exchange addressing keys line up with wire GUIDs.
func participantGUID16(prefix GUIDPrefix) [16]byte {
	var out [16]byte

	copy(out[:12], prefix[:])
	copy(out[12:16], participantEntityID[:])

	return out
}

// genericWriterGUID16 renders the generic writer GUID for one prefix.
func genericWriterGUID16(prefix GUIDPrefix) [16]byte {
	var out [16]byte

	copy(out[:12], prefix[:])
	writerID := participantGenericWriter()
	copy(out[12:16], writerID[:])

	return out
}

// localParticipantPrefix snapshots the local participant prefix.
func (b *Backend) localParticipantPrefix() (GUIDPrefix, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.local == nil {
		return GUIDPrefix{}, false
	}

	lg := b.local.GUID()

	return lg.Prefix, true
}

// snapshotHandshakeManager returns the installed handshake manager, if any.
func (b *Backend) snapshotHandshakeManager() *auth.Manager {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.handshake
}

// ensureSecureHandshake returns the backend handshake driver, creating it on
// first secure bootstrap.
//
// It returns nil in tolerance mode and whenever the suite, manager, or key
// store is not installed, so bare test backends never grow a goroutine. The
// resend goroutine starts here, under b.mu, only when the backend has a done
// channel and is not closed: Close sets closed under the same lock before
// waiting on runWG, so the Add either lands before that wait or not at all.
func (b *Backend) ensureSecureHandshake() *secureHandshakeDriver {
	b.mu.Lock()
	defer b.mu.Unlock()

	suite := b.secSuite
	manager := b.handshake
	store := b.cryptoStore

	if suite == nil || !suite.Enabled() || manager == nil || store == nil {
		return nil
	}

	if b.secureHS != nil && b.secureHS.store == store {
		if !b.secureHS.started {
			b.startSecureHandshakeLoopLocked(b.secureHS)
		}

		return b.secureHS
	}

	driver := newSecureHandshakeDriver(b, store)
	if driver == nil {
		return nil
	}

	// A replaced driver (key-store swap) must not leak its tick
	// goroutine until backend teardown: stop the old loop now.
	// The replacement was built successfully first, so a failed
	// build leaves the old driver running untouched.
	if b.secureHS != nil {
		b.secureHS.stop()
	}

	b.secureHS = driver
	b.startSecureHandshakeLoopLocked(driver)

	return driver
}

// newSecureHandshakeDriver builds one driver over store.
//
// The exchange authenticated adapter resolves the suite at call time so a
// suite installed after driver creation still gates correctly, and maps
// GUID16 addressing to the canonical lowercase hex prefix identity. It
// returns nil with a loud log when the exchange or factory cannot build.
func newSecureHandshakeDriver(b *Backend, store *crypto.KeyStore) *secureHandshakeDriver {
	authenticated := func(remote [16]byte) bool {
		current := b.plainEgressSuite()
		if current == nil || !current.Enabled() {
			return false
		}

		return current.IsAuthenticated(hex.EncodeToString(remote[:12]))
	}

	exch, err := crypto.NewKeyExchange(store, authenticated)
	if err != nil {
		log.Printf("dds: secure handshake exchange: %v", err)

		return nil
	}

	factory, err := crypto.NewKeyFactory(store)
	if err != nil {
		log.Printf("dds: secure handshake factory: %v", err)

		return nil
	}

	return &secureHandshakeDriver{
		backend:         b,
		peers:           make(map[string]*securePeerSession),
		exch:            exch,
		factory:         factory,
		store:           store,
		materials:       make(map[[16]byte]tokens.KeyMaterial),
		pendingVolatile: make(map[[16]byte]map[string]bool),
		volatileSentSeq: make(map[[16]byte]map[string]int64),
		stopCh:          make(chan struct{}),
		exited:          make(chan struct{}),
	}
}

// stop signals the tick loop to exit.
//
// It is idempotent: a manual driver without a stop channel tolerates
// the call, and a second stop on a replaced driver is a no-op. The
// caller holds no driver lock; ensureSecureHandshake calls it on
// store swap while holding b.mu, and the loop never takes b.mu in a
// way that waits on a locked-out sender.
func (d *secureHandshakeDriver) stop() {
	if d == nil || d.stopCh == nil {
		return
	}

	d.stopOnce.Do(func() { close(d.stopCh) })
}

// startSecureHandshakeLoopLocked launches the resend goroutine when possible.
//
// The caller holds b.mu and the backend is open with a done channel: the
// WaitGroup Add then lands before Close can wait, per the locking contract
// in ensureSecureHandshake.
func (b *Backend) startSecureHandshakeLoopLocked(driver *secureHandshakeDriver) {
	if b.done == nil || b.closed {
		return
	}

	b.runWG.Add(1)
	driver.started = true
	go driver.loop(b.done)
}

// loop runs resend ticks until the backend done channel closes or
// this driver is stopped on replacement.
func (d *secureHandshakeDriver) loop(done chan struct{}) {
	defer d.backend.runWG.Done()

	if d.exited != nil {
		defer close(d.exited)
	}

	ticker := time.NewTicker(secureHandshakeTickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-d.stopCh:
			return
		case <-ticker.C:
			d.tick()
		}
	}
}

// kickSecureHandshake notes one token-valid SPDP announcement and arms the
// handshake for its sender.
//
// The caller (authorizeRemoteParticipant) already validated token presence
// and contents. Kicks never install routes: they only create driver session
// state and, when due, start or resend handshake generics. Self packets and
// tolerance backends are no-ops.
func (b *Backend) kickSecureHandshake(ann Announcement) {
	driver := b.ensureSecureHandshake()
	if driver == nil {
		return
	}

	driver.noteAnnouncement(ann)
}

// dropRemoteHandshake removes all handshake state for one remote.
//
// The remote key is the Manager session string (lowercase hex prefix).
// evictParticipant invokes it on final participant removal. It
// delegates to resetPeerSession so a drop and a verification-failure
// reset evict identically: driver caches including the retained
// shared secret, the auth Manager session, the Suite authenticated
// binding, the Kx sessions, and the key-store records for the remote
// participant and writers. evictParticipant already evicted the same
// crypto keys through evictCryptoKeysForSender before this call; the
// duplicate removes are idempotent no-ops. A rejoining peer therefore
// re-handshakes from a discovered state; the next token-valid SPDP
// alive re-kicks the handshake through the bootstrap exemption.
// Manager and suite resets still run when no driver exists yet, so
// bare secure backends evict cleanly too.
func (b *Backend) dropRemoteHandshake(remote string) {
	driver := b.snapshotSecureHandshakeDriver()
	if driver == nil {
		manager := b.snapshotHandshakeManager()
		if manager != nil {
			manager.ResetSession(remote)
		}

		suite := b.plainEgressSuite()
		if suite != nil {
			suite.EvictAuthenticated(remote)
		}

		return
	}

	driver.mu.Lock()
	sess, ok := driver.peers[remote]
	driver.mu.Unlock()

	if ok {
		driver.resetPeerSession(sess)

		return
	}

	raw, err := hex.DecodeString(remote)
	if err != nil || len(raw) != 12 {
		manager := b.snapshotHandshakeManager()
		if manager != nil {
			manager.ResetSession(remote)
		}

		suite := b.plainEgressSuite()
		if suite != nil {
			suite.EvictAuthenticated(remote)
		}

		return
	}

	var prefix GUIDPrefix

	copy(prefix[:], raw)
	driver.evictRemoteState(prefix, remote, nil)
}

// resetPeerSession drops one peer session with full eviction.
//
// Driver-side counterpart to dropRemoteHandshake for handshake
// verification failures: a bad reply or final must not wedge the peer
// in a permanently failed session, or one forged token blocks the
// legitimate peer forever. Clearing every layer lets the next request
// or re-initiation start fresh, and prevents stale state from the
// failed attempt becoming live again after a re-authentication before
// volatile reinstall: the Suite binding is evicted, the Kx sessions
// are deleted, and the key-store records for the remote participant
// and tracked writers are removed. Mid-handshake failures before any
// keys exist evict as harmless no-ops. It is idempotent and only
// deletes and evicts for the exact session pointer it was handed, so
// a racing rejoin session replaces it safely.
func (d *secureHandshakeDriver) resetPeerSession(sess *securePeerSession) {
	if sess == nil {
		return
	}

	d.mu.Lock()

	// Only evict when this call owns the current driver session (or
	// none exists): a stale pointer must never clear a racing
	// replacement session's Manager, suite, Kx, or key-store state.
	current, ok := d.peers[sess.remote]
	owns := !ok || current == sess

	var tracked [][16]byte

	if owns {
		for owner := range sess.remoteOwners {
			tracked = append(tracked, owner)
		}

		if ok && current == sess {
			for i := range sess.secret {
				sess.secret[i] = 0
			}

			delete(d.peers, sess.remote)
			d.dropPendingRemoteLocked(sess.remote)
		}
	}
	d.mu.Unlock()

	if owns {
		d.evictRemoteState(sess.prefix, sess.remote, tracked)
	}
}

// evictRemoteState drops every authentication layer for one remote.
//
// The caller holds no driver lock. It resets the auth Manager session,
// evicts the Suite authenticated binding, deletes the Kx sessions for
// the remote participant and every tracked owner, and removes the
// key-store records for the remote participant GUID16 and every known
// remote writer GUID16. Backend-known writers come from the same
// collection evictParticipant uses, so records installed before this
// session tracked them evict too. Every step is idempotent and
// no-op-safe before any handshake state exists.
func (d *secureHandshakeDriver) evictRemoteState(prefix GUIDPrefix, remote string, tracked [][16]byte) {
	b := d.backend
	if b == nil {
		return
	}

	manager := b.snapshotHandshakeManager()
	if manager != nil {
		manager.ResetSession(remote)
	}

	suite := b.plainEgressSuite()
	if suite != nil {
		suite.EvictAuthenticated(remote)
	}

	d.evictRemoteCrypto(prefix, tracked)
}

// collectRemoteEvictionOwners deduplicates the owner GUID16s to evict.
//
// The set always carries the remote participant GUID16, then the
// session-tracked owners, then every backend-known remote writer.
func (d *secureHandshakeDriver) collectRemoteEvictionOwners(prefix GUIDPrefix, tracked [][16]byte) [][16]byte {
	seen := make(map[[16]byte]bool)
	var owners [][16]byte

	addOwner := func(owner [16]byte) {
		if !seen[owner] {
			seen[owner] = true
			owners = append(owners, owner)
		}
	}

	addOwner(participantGUID16(prefix))

	for _, owner := range tracked {
		addOwner(owner)
	}

	for _, owner := range d.backend.remoteOwnerGUIDsForPrefix(prefix) {
		addOwner(owner)
	}

	return owners
}

// evictRemoteCrypto deletes Kx sessions and key-store records for one remote.
//
// A self-prefix owner set names local keys, never remote records:
// delete only Kx sessions there and leave the store untouched.
func (d *secureHandshakeDriver) evictRemoteCrypto(prefix GUIDPrefix, tracked [][16]byte) {
	b := d.backend
	owners := d.collectRemoteEvictionOwners(prefix, tracked)

	localPrefix, hasLocal := b.localParticipantPrefix()
	self := hasLocal && localPrefix == prefix

	for _, owner := range owners {
		if d.exch != nil {
			d.exch.Delete(owner)
		}

		if self {
			continue
		}

		if d.store != nil {
			for _, keyID := range []uint32{1, 2, 3, 4} {
				d.store.RemoveAllRevisions(owner, keyID)
			}
		}

		b.evictCryptoKeysForSender(owner)
	}
}

// remoteOwnerGUIDsForPrefix collects known remote writer GUID16s for one prefix.
//
// It mirrors the evictParticipant collection (backend track maps,
// repair history, prompt NACK counts) and adds remote SEDP endpoint
// GUIDs, so key eviction covers writers discovery knows even when no
// volatile envelope installed their records during this session.
func (b *Backend) remoteOwnerGUIDsForPrefix(prefix GUIDPrefix) [][16]byte {
	guids, history, sedpIdx := b.collectBackendEvictGuids(prefix)
	guids = appendHistoryEvictGuids(guids, history, prefix)
	guids = b.appendPromptEvictGuids(guids, prefix)

	var owners [][16]byte

	for _, guid := range guids {
		var owner [16]byte

		copy(owner[:], guid[:])
		owners = append(owners, owner)
	}

	if sedpIdx != nil {
		for _, ep := range sedpIdx.RemoteEndpoints() {
			var epPrefix GUIDPrefix

			copy(epPrefix[:], ep.ID.Prefix[:])

			if epPrefix != prefix {
				continue
			}

			var owner [16]byte

			copy(owner[:12], ep.ID.Prefix[:])
			copy(owner[12:16], ep.ID.Entity[:])
			owners = append(owners, owner)
		}
	}

	return owners
}

// peerCompleted reports whether one driver session completed its hook.
func (d *secureHandshakeDriver) peerCompleted(sess *securePeerSession) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	return sess.completed
}

// shouldYieldSimultaneousOpen reports whether this side must yield
// a both-ReqSent simultaneous open.
//
// The caller reaches here after HandleRequest refused with
// ErrWrongState. Yielding is only for a live ReqSent initiator
// session on the side whose local prefix is bytewise below the
// remote prefix: resetting it lets the retry land as replier, while
// the peer keeps waiting as initiator and completes from the reply.
// The bytewise-higher local side never yields, so exactly one side
// resets. Identical GUID prefixes (the same certificate or subject
// provisioned on two planes or nodes) never reach this tie-break:
// equal prefixes are indistinguishable from self and duplicate
// participant traffic by design, so such a peer stays silently
// invisible. Provisioning must use distinct subjects per participant.
func (d *secureHandshakeDriver) shouldYieldSimultaneousOpen(sess *securePeerSession, manager *auth.Manager) bool {
	state, ok := manager.SessionState(sess.remote)
	if !ok || state != auth.StateReqSent {
		return false
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return false
	}

	var localArr [12]byte
	copy(localArr[:], localPrefix[:])

	var remoteArr [12]byte
	copy(remoteArr[:], sess.prefix[:])

	return bytes.Compare(remoteArr[:], localArr[:]) > 0
}

// shouldRetryWrongStateRequest reports whether a wrong-state
// request refusal earns one reset-plus-retry.
//
// Rejoin: the peer evicted us (or restarted) and now presents a
// fresh request against our completed session. Simultaneous open:
// both sides are in ReqSent (the first cross requests were lost
// past the fallback delay) and this side yields per
// shouldYieldSimultaneousOpen, so its reset session becomes the
// replier while the peer completes as initiator.
func (d *secureHandshakeDriver) shouldRetryWrongStateRequest(sess *securePeerSession, manager *auth.Manager) bool {
	if d.peerCompleted(sess) {
		log.Printf("dds: secure handshake rejoin request from %s, resetting completed session", sess.remote)

		return true
	}

	if d.shouldYieldSimultaneousOpen(sess, manager) {
		log.Printf("dds: secure handshake simultaneous-open yield for %s, resetting ReqSent session", sess.remote)

		return true
	}

	return false
}

// resetAndRetryRequest resets both layers for sess and retries the
// request once against the fresh session.
//
// The retry re-runs full Manager verification; completion still
// requires the peer final signature over its certificate key. The
// fresh session also clears the seen-id the refused attempt
// recorded, so the same inbound id may land again.
func (d *secureHandshakeDriver) resetAndRetryRequest(sess *securePeerSession, manager *auth.Manager, request tokens.HandshakeRequestToken, inboundID uint64, now time.Time) (tokens.HandshakeReplyToken, uint64, *securePeerSession, error) {
	d.resetPeerSession(sess)

	d.mu.Lock()
	sess = d.sessionLocked(sess.prefix, sess.remote)
	d.mu.Unlock()

	reply, replyID, err := manager.HandleRequest(sess.remote, request, inboundID, now)
	if err != nil {
		return reply, replyID, sess, fmt.Errorf("dds: secure handshake request retry: %w", err)
	}

	return reply, replyID, sess, nil
}

// snapshotSecureHandshakeDriver returns the installed handshake
// driver, if any, without creating one.
//
// Bare and tolerance backends report nil so lazy key registration on
// the egress path stays a no-op there.
func (b *Backend) snapshotSecureHandshakeDriver() *secureHandshakeDriver {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.secureHS
}

// dropPendingRemoteLocked removes pending lazy volatile deliveries
// for one dropped remote.
//
// The caller holds d.mu.
func (d *secureHandshakeDriver) dropPendingRemoteLocked(remote string) {
	for owner, remotes := range d.pendingVolatile {
		delete(remotes, remote)

		if len(remotes) == 0 {
			delete(d.pendingVolatile, owner)
		}
	}

	for owner, remotes := range d.volatileSentSeq {
		delete(remotes, remote)

		if len(remotes) == 0 {
			delete(d.volatileSentSeq, owner)
		}
	}
}

// noteAnnouncement records ports, hosts, and initiator scheduling for one
// token-valid pre-auth alive announcement. The resend loop starts due
// initiations.
//
// Pre-auth locators are first-writer-wins: the first announcement to
// populate ports or hosts sets them (bootstrap necessity, the initiator
// request must go somewhere) and later pre-auth announcements for the
// same remote ignore their ports and hosts fields while still refreshing
// lastSeen and initiator scheduling. Token contents are forgeable, so
// overwriting here would let a spoofed SPDP redirect handshake generics.
func (d *secureHandshakeDriver) noteAnnouncement(ann Announcement) {
	d.noteAnnouncementWithTrust(ann, false)
}

// noteAnnouncementAuthenticated is noteAnnouncement for an announcement
// that already passed authorizeRemoteParticipant phase ii.
//
// Authenticated locators overwrite any pre-auth bootstrap values and mark
// the session authenticated. Plain notes never overwrite recorded
// locators, so post-auth port changes arrive only through this path.
func (d *secureHandshakeDriver) noteAnnouncementAuthenticated(ann Announcement) {
	d.noteAnnouncementWithTrust(ann, true)
}

// noteAnnouncementWithTrust records one alive announcement.
//
// Locator overwrite is allowed only when the caller authenticated the
// announcement through the explicit authenticated note path. Session
// authenticated or completed flags do not add trust here: once
// locators are recorded, plain notes never overwrite them regardless
// of session state. Otherwise the first populated locators win and
// later plain ports and hosts are ignored.
func (d *secureHandshakeDriver) noteAnnouncementWithTrust(ann Announcement, authenticated bool) {
	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return
	}

	// Equal prefixes drop as self here and never reach the driver:
	// identical GUID prefixes (same certificate or subject on two
	// planes or nodes) are indistinguishable from self by design and
	// stay silently invisible. Provision distinct subjects.
	if ann.GUID.Prefix == localPrefix {
		return
	}

	now := d.backend.backendNow()
	remote := hex.EncodeToString(ann.GUID.Prefix[:])

	d.mu.Lock()
	sess := d.sessionLocked(ann.GUID.Prefix, remote)
	sess.lastSeen = now

	if authenticated {
		sess.authenticated = true
	}

	d.recordAnnouncementLocatorsLocked(sess, ann, authenticated, now)

	if !sess.roleDecided && !sess.completed && !sess.failed && !sess.peerInitiated {
		sess.roleDecided = true
		sess.initiatorPending = true

		if bytes.Compare(localPrefix[:], ann.GUID.Prefix[:]) < 0 {
			sess.initiatorDue = now.Add(secureInitiatorGrace)
		} else {
			sess.initiatorDue = now.Add(secureInitiatorFallbackDelay)
		}
	}
	d.mu.Unlock()
}

// recordAnnouncementLocatorsLocked applies one announcement's ports
// and hosts to sess under the first-pre-auth-wins rule.
//
// The caller holds d.mu. Overwrite is allowed only when the caller
// authenticated the announcement through the explicit authenticated
// note path; the session authenticated and completed flags grant no
// plain-path overwrite. Otherwise only the first populated locators
// are recorded; existing non-empty locators also count as recorded
// so a preset session stays protected. Recording stamps
// locatorsRecordedAt with now so the tick can expire stale pre-auth
// locators; later plain announcements never refresh the stamp.
func (d *secureHandshakeDriver) recordAnnouncementLocatorsLocked(sess *securePeerSession, ann Announcement, authenticated bool, now time.Time) {
	ports, _ := filterAnnouncementPorts(ann)

	trusted := authenticated
	recorded := sess.locatorsRecorded || len(sess.ports) != 0 || len(sess.hosts) != 0

	if trusted || !recorded {
		if len(ports) != 0 {
			sess.ports = ports
		}

		if len(ann.Hosts) != 0 {
			sess.hosts = append([]string(nil), ann.Hosts...)
		}

		if len(ports) != 0 || len(ann.Hosts) != 0 {
			sess.locatorsRecorded = true
			sess.locatorsRecordedAt = now
		}
	}
}

// peerCap returns the driver session cap for this driver.
func (d *secureHandshakeDriver) peerCap() int {
	if d.maxPeers > 0 {
		return d.maxPeers
	}

	return secureHandshakeMaxPeers
}

// sessionLocked returns the session for one remote, creating it when missing.
//
// The caller holds d.mu. Creation past the peer cap evicts the
// oldest incomplete session with the full reset cascade (Manager,
// suite, Kx, and key-store records), never a bare driver delete:
// a bare delete strands the Manager session in ReqSent with no
// cached payload to resend, wedging the pair. The cascade runs
// unlocked between victim selection and creation; the caller lock
// is reacquired before returning so the locked contract holds at
// every return.
func (d *secureHandshakeDriver) sessionLocked(prefix GUIDPrefix, remote string) *securePeerSession {
	sess, ok := d.peers[remote]
	if ok {
		return sess
	}

	if len(d.peers) >= d.peerCap() {
		victim := d.oldestIncompleteLocked()

		if victim != nil {
			d.mu.Unlock()
			d.resetPeerSession(victim)
			d.mu.Lock()

			existing, exists := d.peers[remote]
			if exists {
				return existing
			}
		}
	}

	sess = &securePeerSession{
		prefix:       prefix,
		remote:       remote,
		volatileSeq:  make(map[[16]byte]int64),
		remoteOwners: make(map[[16]byte]bool),
	}
	d.peers[remote] = sess

	return sess
}

// oldestIncompleteLocked picks the oldest incomplete session.
//
// The caller holds d.mu. Completed sessions keep their caches for
// duplicate handling and volatile re-derivation and only evict when
// nothing else goes. The victim is returned, not deleted: the
// caller cascades through resetPeerSession without d.mu held, which
// deletes the driver entry only when it still names this pointer.
func (d *secureHandshakeDriver) oldestIncompleteLocked() *securePeerSession {
	var victim *securePeerSession

	var victimAt time.Time

	found := false

	for _, sess := range d.peers {
		if sess.completed {
			continue
		}

		if !found || sess.lastSeen.Before(victimAt) {
			victim = sess
			victimAt = sess.lastSeen
			found = true
		}
	}

	if !found {
		for _, sess := range d.peers {
			if !found || sess.lastSeen.Before(victimAt) {
				victim = sess
				victimAt = sess.lastSeen
				found = true
			}
		}
	}

	return victim
}

// secureTickWork is one due handshake action collected under d.mu.
type secureTickWork struct {
	// sess is the peer session to act on.
	sess *securePeerSession
	// start reports this work starts the initiator handshake.
	start bool
	// resendPayload is the cached payload to resend, when not starting.
	resendPayload []byte
	// resendID is the Manager message id carried by resendPayload.
	resendID uint64
}

// tick starts due initiations, resends due handshake payloads, and
// flushes pending lazy volatile envelopes.
//
// Manager state reads (NeedsResend, TouchSend) run outside d.mu; sends run
// outside every driver lock. Failed sessions idle past twice the lease drop.
func (d *secureHandshakeDriver) tick() {
	b := d.backend

	if b.isClosed() {
		return
	}

	d.flushPendingVolatile()

	manager := b.snapshotHandshakeManager()
	if manager == nil {
		return
	}

	now := b.backendNow()

	d.mu.Lock()
	works, victims := d.collectTickWorkLocked(manager, now)
	d.mu.Unlock()

	// Failed-session expiry cascades through resetPeerSession
	// (Manager, suite, Kx, key-store records) instead of a bare
	// driver delete, which would strand the Manager session.
	for _, victim := range victims {
		d.resetPeerSession(victim)
	}

	for i := range works {
		work := works[i]

		if work.start {
			d.startInitiator(work.sess)

			continue
		}

		manager.TouchSend(work.sess.remote, now)

		err := d.sendToPeer(work.sess, work.resendPayload)
		if err != nil {
			log.Printf("dds: secure handshake resend %d to %s: %v", work.resendID, work.sess.remote, err)
		}
	}
}

// flushPendingVolatile redistributes every pending lazy volatile
// envelope, one owner at a time.
//
// The egress lookup flushes a single owner on seal; owners with no
// further egress would otherwise never retry after a transient send
// failure. Each owner flush keeps the registerMu TryLock contract
// inside flushPendingLocalKey, so a contended tick simply skips that
// owner until the next tick.
func (d *secureHandshakeDriver) flushPendingVolatile() {
	if d.exch == nil {
		return
	}

	d.mu.Lock()
	owners := make([][16]byte, 0, len(d.pendingVolatile))

	for owner, remotes := range d.pendingVolatile {
		if len(remotes) != 0 {
			owners = append(owners, owner)
		}
	}
	d.mu.Unlock()

	for _, owner := range owners {
		d.flushPendingLocalKey(owner)
	}
}

// collectTickWorkLocked builds due actions for every peer session.
//
// The caller holds d.mu. Expired failed sessions come back as
// victims for the caller to cascade-reset after unlocking; nothing
// is deleted here under the lock.
func (d *secureHandshakeDriver) collectTickWorkLocked(manager *auth.Manager, now time.Time) ([]secureTickWork, []*securePeerSession) {
	var works []secureTickWork

	var victims []*securePeerSession

	for _, sess := range d.peers {
		work, hasWork, victim := d.tickWorkForSessionLocked(sess, manager, now)
		if hasWork {
			works = append(works, work)
		}

		if victim != nil {
			victims = append(victims, victim)
		}
	}

	return works, victims
}

// expireStaleLocatorsLocked clears pre-auth locators past their TTL.
//
// The caller holds d.mu. A forged first announcement must not pin
// handshake generics forever for a session that never authenticates,
// so unauthenticated, incomplete sessions lose recorded locators once
// they age past secureLocatorTTL. Authenticated and completed
// sessions keep theirs. Legit peers re-announce every SPDP tick, so
// the next alive after expiry re-records the true ports.
func (d *secureHandshakeDriver) expireStaleLocatorsLocked(sess *securePeerSession, now time.Time) {
	if sess.authenticated || sess.completed {
		return
	}

	if !sess.locatorsRecorded && len(sess.ports) == 0 && len(sess.hosts) == 0 {
		return
	}

	if now.Sub(sess.locatorsRecordedAt) > secureLocatorTTL {
		sess.ports = nil
		sess.hosts = nil
		sess.locatorsRecorded = false
		sess.locatorsRecordedAt = time.Time{}
	}
}

// tickWorkForSessionLocked decides one session's due action, if any.
//
// The caller holds d.mu. Starting marks the session started here so
// concurrent ticks never double-start; failed sessions idle past
// twice the lease come back as the victim return for cascade reset
// by the caller. The key parameter is gone: victim identity is the
// session pointer itself, and resetPeerSession deletes the driver
// entry only when it still names that pointer.
func (d *secureHandshakeDriver) tickWorkForSessionLocked(sess *securePeerSession, manager *auth.Manager, now time.Time) (secureTickWork, bool, *securePeerSession) {
	if sess.failed {
		if now.Sub(sess.lastSeen) > 2*DefaultLeaseDuration {
			return secureTickWork{}, false, sess
		}

		return secureTickWork{}, false, nil
	}

	if sess.completed {
		return secureTickWork{}, false, nil
	}

	d.expireStaleLocatorsLocked(sess, now)

	if sess.initiatorPending && !sess.started && !sess.peerInitiated && !now.Before(sess.initiatorDue) {
		sess.started = true

		return secureTickWork{sess: sess, start: true}, true, nil
	}

	if !sess.started {
		return secureTickWork{}, false, nil
	}

	id, needs := manager.NeedsResend(sess.remote, now, secureHandshakeResendTimeout)
	if !needs {
		return secureTickWork{}, false, nil
	}

	payload := sess.payloadForIDLocked(id)
	if payload == nil {
		// Orphaned Manager session: the Manager holds a
		// ReqSent/RepSent session this driver session has no
		// cached payload for (the driver session was recreated
		// after the Manager session started). Resending is
		// impossible; route through startInitiator instead,
		// which detects the orphan and restarts cleanly.
		if managerHoldsOutboundState(manager, sess.remote) {
			return secureTickWork{sess: sess, start: true}, true, nil
		}

		return secureTickWork{}, false, nil
	}

	return secureTickWork{sess: sess, resendPayload: payload, resendID: id}, true, nil
}

// payloadForIDLocked returns the cached payload for one Manager message id.
//
// The caller holds d.mu. Final payloads are never resent through NeedsResend
// (authenticated sessions never resend per Manager semantics) but duplicate
// handling reads them directly.
func (s *securePeerSession) payloadForIDLocked(id uint64) []byte {
	if id == s.requestSeq && s.requestPayload != nil {
		return s.requestPayload
	}

	if id == s.replySeq && s.replyPayload != nil {
		return s.replyPayload
	}

	return nil
}

// isOrphanedManagerSession reports whether the Manager holds a live
// outbound session this driver session cannot serve.
//
// The test is a Manager session in ReqSent or RepSent while the
// driver session caches no payload for its last outbound id
// (payloadForIDLocked nil for both request and reply ids, and no
// final payload): the driver session was recreated after the
// Manager session began, so resends have nothing to send and
// completion has no cached challenges. Authenticated sessions are
// never orphans here: their completion path runs off Manager state
// and duplicate tokens, not the initiator start.
func (d *secureHandshakeDriver) isOrphanedManagerSession(sess *securePeerSession, manager *auth.Manager) bool {
	d.mu.Lock()
	cached := sess.payloadForIDLocked(sess.requestSeq) != nil ||
		sess.payloadForIDLocked(sess.replySeq) != nil ||
		sess.finalPayload != nil
	d.mu.Unlock()

	if cached {
		return false
	}

	return managerHoldsOutboundState(manager, sess.remote)
}

// managerHoldsOutboundState reports whether the Manager session for
// remote is in ReqSent or RepSent (a live outbound handshake waits
// on the peer).
func managerHoldsOutboundState(manager *auth.Manager, remote string) bool {
	state, ok := manager.SessionState(remote)

	return ok && (state == auth.StateReqSent || state == auth.StateRepSent)
}

// startInitiator runs Manager.StartInitiator for one session and sends the
// request generic.
//
// Failures mark the session failed so ticks stop retrying a peer the Manager
// refused. A wrong-state error means initiation already happened elsewhere
// and is not a failure.
func (d *secureHandshakeDriver) startInitiator(sess *securePeerSession) {
	b := d.backend
	manager := b.snapshotHandshakeManager()

	if manager == nil {
		return
	}

	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return
	}

	now := b.backendNow()

	token, msgID, err := manager.StartInitiator(sess.remote, now)
	if err != nil && errors.Is(err, auth.ErrHandshakeInProgress) && d.isOrphanedManagerSession(sess, manager) {
		// Orphaned Manager session: the Manager holds a live
		// ReqSent/RepSent session but this driver session has
		// no cached payload for it, so neither resending nor
		// completion can ever proceed from here. Reset both
		// layers and retry the initiator start once against a
		// fresh driver session with the started latch clear.
		log.Printf("dds: secure handshake orphaned manager session for %s, resetting and re-initiating", sess.remote)

		orphanPrefix := sess.prefix
		orphanRemote := sess.remote

		// The recreated session's locators came from the
		// token-valid announcement that recreated it moments
		// ago, so carry them across the reset: discarding them
		// would strand the fresh request with nowhere to send
		// until the next SPDP alive re-records.
		d.mu.Lock()
		orphanPorts := append([]int(nil), sess.ports...)
		orphanHosts := append([]string(nil), sess.hosts...)
		orphanRecorded := sess.locatorsRecorded
		orphanRecordedAt := sess.locatorsRecordedAt
		orphanLastSeen := sess.lastSeen
		d.mu.Unlock()

		d.resetPeerSession(sess)

		d.mu.Lock()
		sess = d.sessionLocked(orphanPrefix, orphanRemote)
		sess.started = false
		sess.initiatorPending = true
		sess.ports = orphanPorts
		sess.hosts = orphanHosts
		sess.locatorsRecorded = orphanRecorded
		sess.locatorsRecordedAt = orphanRecordedAt
		sess.lastSeen = orphanLastSeen
		d.mu.Unlock()

		token, msgID, err = manager.StartInitiator(sess.remote, now)
	}
	if err != nil {
		// ErrHandshakeInProgress means a live handshake already owns
		// the session (simultaneous open: we replied and await the
		// final, or we already initiated) with payloads this driver
		// session can resend or complete from. Stop initiating and
		// let completion arrive through the reply/final path; never
		// clobber the in-flight session.
		if errors.Is(err, auth.ErrHandshakeInProgress) || errors.Is(err, auth.ErrWrongState) {
			return
		}

		log.Printf("dds: secure handshake start for %s: %v", sess.remote, err)

		d.mu.Lock()
		sess.failed = true
		sess.initiatorPending = false
		d.mu.Unlock()

		return
	}

	holder, err := tokens.BuildHandshakeRequest(token)
	if err != nil {
		log.Printf("dds: secure handshake request build for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	payload, err := encodeSecureGeneric(
		genericWriterGUID16(localPrefix),
		participantGUID16(sess.prefix),
		[16]byte{},
		msgID,
		0,
		tokens.ClassAuthMsg,
		holder,
	)
	if err != nil {
		log.Printf("dds: secure handshake request encode for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	d.mu.Lock()
	sess.requestPayload = payload
	sess.requestSeq = msgID
	sess.challenge1 = token.Challenge1
	sess.hasChallenge1 = true
	sess.initiatorPending = false
	sess.started = true
	d.mu.Unlock()

	err = d.sendToPeer(sess, payload)
	if err != nil {
		log.Printf("dds: secure handshake request send for %s: %v", sess.remote, err)
	}
}

// markFailed flags one session terminally failed.
func (d *secureHandshakeDriver) markFailed(sess *securePeerSession) {
	d.mu.Lock()
	defer d.mu.Unlock()

	sess.failed = true
	sess.initiatorPending = false
}

// encodeSecureGeneric renders one driver GenericMessage payload.
//
// Sequences are Manager message ids for handshake tokens and driver volatile
// counters for key tokens; both fit int64 by construction.
func encodeSecureGeneric(sourceGUID, destParticipantGUID, relatedSourceGUID [16]byte, seq uint64, relatedSeq int64, classID string, holder tokens.DataHolder) ([]byte, error) {
	msg := tokens.GenericMessage{
		SourceGUID:                 sourceGUID,
		SourceSeq:                  int64(seq), //nolint:gosec // G115: Manager ids and driver counters stay far below int64 max
		RelatedSourceGUID:          relatedSourceGUID,
		RelatedSeq:                 relatedSeq,
		DestinationParticipantGUID: destParticipantGUID,
		ClassID:                    classID,
		Data:                       []tokens.DataHolder{holder},
	}

	payload, err := tokens.EncodeGenericPayload(msg)
	if err != nil {
		return nil, fmt.Errorf("dds: secure generic encode: %w", err)
	}

	return payload, nil
}

// handleSecureGenericData routes one inbound generic DATA sample to the driver.
//
// Callers reach here only in secure mode from the builtin routing pre-check;
// tolerance mode keeps the legacy user path byte-identical. Every failure
// drops the sample: malformed generics never fall through to user delivery.
func (b *Backend) handleSecureGenericData(header rtps.Header, decoded *rtps.Data) {
	driver := b.ensureSecureHandshake()
	if driver == nil {
		sampleDropLog("dds: secure generic data without handshake driver dropped")

		return
	}

	msg, err := tokens.DecodeGenericPayload(decoded.Payload)
	if err != nil {
		sampleDropLog("dds: secure generic payload decode: %v", err)

		return
	}

	var srcPrefix [12]byte
	copy(srcPrefix[:], msg.SourceGUID[:12])

	var hdrPrefix [12]byte
	copy(hdrPrefix[:], header.Prefix[:12])

	if srcPrefix != hdrPrefix {
		sampleDropLog("dds: secure generic source prefix %x mismatches header %x, dropped", srcPrefix, hdrPrefix)

		return
	}

	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return
	}

	var localArr [12]byte
	copy(localArr[:], localPrefix[:])

	// Equal prefixes drop as self here: identical GUID prefixes (same
	// certificate or subject on two planes or nodes) are
	// indistinguishable from self by design and stay silently
	// invisible. Provision distinct subjects per participant.
	if srcPrefix == localArr {
		return
	}

	if msg.DestinationParticipantGUID != ([16]byte{}) {
		want := participantGUID16(localPrefix)
		if msg.DestinationParticipantGUID != want {
			sampleDropLog("dds: secure generic destination mismatch dropped")

			return
		}
	}

	if msg.ClassID == tokens.ClassAuthMsg {
		driver.handleAuthMessage(GUIDPrefix(srcPrefix), msg)

		return
	}

	if msg.ClassID == tokens.ClassVolatileAck {
		driver.handleVolatileAck(GUIDPrefix(srcPrefix), msg)

		return
	}

	if isVolatileGenericClass(msg.ClassID) {
		driver.handleVolatileMessage(GUIDPrefix(srcPrefix), msg)

		return
	}

	sampleDropLog("dds: secure generic class %q dropped", msg.ClassID)
}

// isVolatileGenericClass reports whether class names a crypto token exchange.
func isVolatileGenericClass(classID string) bool {
	return classID == tokens.ClassParticipantTokens || classID == tokens.ClassWriterTokens || classID == tokens.ClassReaderTokens
}

// handleAuthMessage processes one handshake generic token.
//
// Duplicate ids resend the cached reply or final: the Manager refuses
// replays with ErrStaleHandshake, and a lost reply or final would otherwise
// stall the peer until its resend timer fires the same duplicate back.
//
// The holder token parses by kind BEFORE any driver session is
// created: a malformed or unknown-class token from a fresh remote
// must not mint driver session state (which would diverge from the
// Manager, pollute the peer cap, and could wedge a later legitimate
// initiation). The session is created only once the token struct
// exists; stale and resend handling still runs against it after.
func (d *secureHandshakeDriver) handleAuthMessage(prefix GUIDPrefix, msg tokens.GenericMessage) {
	b := d.backend
	manager := b.snapshotHandshakeManager()

	if manager == nil {
		return
	}

	if len(msg.Data) == 0 {
		sampleDropLog("dds: secure auth generic without token dropped")

		return
	}

	if msg.SourceSeq < 0 {
		sampleDropLog("dds: secure auth generic negative sequence dropped")

		return
	}

	remote := hex.EncodeToString(prefix[:])
	inboundID := uint64(msg.SourceSeq)
	now := b.backendNow()
	holder := msg.Data[0]

	switch holder.ClassID {
	case tokens.TokenReq:
		request, err := tokens.ParseHandshakeRequest(holder)
		if err != nil {
			sampleDropLog("dds: secure handshake request parse: %v", err)

			return
		}

		d.mu.Lock()
		sess := d.sessionLocked(prefix, remote)
		sess.lastSeen = now
		d.mu.Unlock()

		d.handleHandshakeRequest(sess, manager, request, inboundID, now, msg)
	case tokens.TokenReply:
		reply, err := tokens.ParseHandshakeReply(holder)
		if err != nil {
			sampleDropLog("dds: secure handshake reply parse: %v", err)

			return
		}

		d.mu.Lock()
		sess := d.sessionLocked(prefix, remote)
		sess.lastSeen = now
		d.mu.Unlock()

		d.handleHandshakeReply(sess, manager, reply, inboundID, now, msg)
	case tokens.TokenFinal:
		final, err := tokens.ParseHandshakeFinal(holder)
		if err != nil {
			sampleDropLog("dds: secure handshake final parse: %v", err)

			return
		}

		d.mu.Lock()
		sess := d.sessionLocked(prefix, remote)
		sess.lastSeen = now
		d.mu.Unlock()

		d.handleHandshakeFinal(sess, manager, final, inboundID)
	default:
		sampleDropLog("dds: secure auth generic token class %q dropped", holder.ClassID)
	}
}

// handleHandshakeRequest processes one initiator request on the replier side.
//
// The caller parsed the request token before creating the driver
// session (see handleAuthMessage).
func (d *secureHandshakeDriver) handleHandshakeRequest(sess *securePeerSession, manager *auth.Manager, request tokens.HandshakeRequestToken, inboundID uint64, now time.Time, msg tokens.GenericMessage) {
	reply, replyID, err := manager.HandleRequest(sess.remote, request, inboundID, now)

	retry := false

	if err != nil && errors.Is(err, auth.ErrWrongState) {
		retry = d.shouldRetryWrongStateRequest(sess, manager)
	}

	if retry {
		reply, replyID, sess, err = d.resetAndRetryRequest(sess, manager, request, inboundID, now)
	}
	if err != nil {
		if errors.Is(err, auth.ErrStaleHandshake) {
			d.resendCached(sess, true)

			return
		}

		if errors.Is(err, auth.ErrWrongState) {
			sampleDropLog("dds: secure handshake request wrong state from %s dropped", sess.remote)

			return
		}

		// Verification failure: the Manager deleted its session
		// residue; mirror that here so the legitimate peer's next
		// request starts fresh instead of a driver failed wedge.
		log.Printf("dds: secure handshake request from %s: %v", sess.remote, err)
		d.resetPeerSession(sess)

		return
	}

	replyHolder, err := tokens.BuildHandshakeReply(reply)
	if err != nil {
		log.Printf("dds: secure handshake reply build for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return
	}

	payload, err := encodeSecureGeneric(
		genericWriterGUID16(localPrefix),
		participantGUID16(sess.prefix),
		msg.SourceGUID,
		replyID,
		msg.SourceSeq,
		tokens.ClassAuthMsg,
		replyHolder,
	)
	if err != nil {
		log.Printf("dds: secure handshake reply encode for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	d.mu.Lock()
	sess.replyPayload = payload
	sess.replySeq = replyID
	sess.challenge1 = request.Challenge1
	sess.hasChallenge1 = true
	sess.challenge2 = reply.Challenge2
	sess.hasChallenge2 = true
	sess.peerInitiated = true
	sess.initiatorPending = false
	sess.started = true
	d.mu.Unlock()

	err = d.sendToPeer(sess, payload)
	if err != nil {
		log.Printf("dds: secure handshake reply send for %s: %v", sess.remote, err)
	}
}

// handleHandshakeReply processes one replier reply on the initiator side and
// runs the completion hook after sending the final.
//
// The caller parsed the reply token before creating the driver
// session (see handleAuthMessage).
func (d *secureHandshakeDriver) handleHandshakeReply(sess *securePeerSession, manager *auth.Manager, reply tokens.HandshakeReplyToken, inboundID uint64, now time.Time, msg tokens.GenericMessage) {
	final, finalID, err := manager.HandleReply(sess.remote, reply, inboundID, now)
	if err != nil {
		if errors.Is(err, auth.ErrStaleHandshake) || errors.Is(err, auth.ErrWrongState) {
			d.resendCached(sess, false)
			d.retryCompletion(sess, manager)

			return
		}

		// Verification failure (challenge echo, signature, binding):
		// reset both layers so a legitimate retry starts fresh
		// instead of wedging in StateFailed forever. One forged reply
		// must not permanently block the real peer.
		log.Printf("dds: secure handshake reply from %s: %v", sess.remote, err)
		d.resetPeerSession(sess)

		return
	}

	finalHolder, err := tokens.BuildHandshakeFinal(final)
	if err != nil {
		log.Printf("dds: secure handshake final build for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return
	}

	payload, err := encodeSecureGeneric(
		genericWriterGUID16(localPrefix),
		participantGUID16(sess.prefix),
		msg.SourceGUID,
		finalID,
		msg.SourceSeq,
		tokens.ClassAuthMsg,
		finalHolder,
	)
	if err != nil {
		log.Printf("dds: secure handshake final encode for %s: %v", sess.remote, err)
		d.markFailed(sess)

		return
	}

	d.mu.Lock()
	sess.finalPayload = payload
	sess.finalSeq = finalID
	sess.challenge2 = reply.Challenge2
	sess.hasChallenge2 = true

	if !sess.hasChallenge1 {
		sess.challenge1 = reply.Challenge1Echo
		sess.hasChallenge1 = true
	}
	d.mu.Unlock()

	err = d.sendToPeer(sess, payload)
	if err != nil {
		log.Printf("dds: secure handshake final send for %s: %v", sess.remote, err)
	}

	d.completeHandshake(sess)
}

// handleHandshakeFinal processes one initiator final on the replier side and
// runs the completion hook.
//
// The caller parsed the final token before creating the driver
// session (see handleAuthMessage).
func (d *secureHandshakeDriver) handleHandshakeFinal(sess *securePeerSession, manager *auth.Manager, final tokens.HandshakeFinalToken, inboundID uint64) {
	err := manager.HandleFinal(sess.remote, final, inboundID)
	if err != nil {
		if errors.Is(err, auth.ErrStaleHandshake) || errors.Is(err, auth.ErrWrongState) {
			d.retryCompletion(sess, manager)

			return
		}

		// Verification failure: reset both layers (as on the reply
		// side) so the legitimate initiator's retransmitted request
		// re-handshakes fresh instead of hitting a failed wedge.
		log.Printf("dds: secure handshake final from %s: %v", sess.remote, err)
		d.resetPeerSession(sess)

		return
	}

	d.completeHandshake(sess)
}

// retryCompletion reruns the completion hook when a duplicate token arrives
// after an earlier completion attempt failed.
//
// Duplicate final or reply tokens are the only retransmission signal the
// Manager accepts (replay ids refuse), so they double as completion retries:
// volatile distribution lost to a failed attempt resends from here.
func (d *secureHandshakeDriver) retryCompletion(sess *securePeerSession, manager *auth.Manager) {
	d.mu.Lock()
	completed := sess.completed
	d.mu.Unlock()

	if completed {
		return
	}

	if !manager.Authenticated(sess.remote) {
		return
	}

	d.completeHandshake(sess)
}

// resendCached resends the cached reply (isReply true) or final payload.
func (d *secureHandshakeDriver) resendCached(sess *securePeerSession, isReply bool) {
	d.mu.Lock()
	var payload []byte

	if isReply {
		payload = sess.replyPayload
	} else {
		payload = sess.finalPayload
	}
	d.mu.Unlock()

	if payload == nil {
		return
	}

	err := d.sendToPeer(sess, payload)
	if err != nil {
		log.Printf("dds: secure handshake cached resend for %s: %v", sess.remote, err)
	}
}

// completeHandshake binds the peer, establishes Kx, registers local keys, and
// distributes volatile tokens. It is idempotent per remote and retried on
// later duplicate tokens until it succeeds.
//
// Destination semantics (read from crypto/exchange.go): EstablishKx keys the
// seal session by destination participant GUID16, SealVolatile looks up the
// envelope destination, OpenVolatile looks up the expected source GUID16
// with source-plus-destination as AAD, and SetRemoteTokens installs records
// under envelope.SourceGUID. The hook therefore establishes Kx under the
// remote participant GUID16 for sealing, registers local material under the
// participant GUID16 plus every local writer GUID16, and sends one sealed
// envelope per record owner with the owner as envelope source (routed in the
// outer generic SourceEndpointGUID). Receivers re-derive Kx per owner GUID
// from the retained challenges and secret before opening.
func (d *secureHandshakeDriver) completeHandshake(sess *securePeerSession) {
	d.mu.Lock()

	if sess.completed || sess.completing {
		d.mu.Unlock()

		return
	}

	sess.completing = true
	d.mu.Unlock()

	done := d.runCompletion(sess)

	d.mu.Lock()
	sess.completing = false

	if done {
		sess.completed = true
		sess.authenticated = true
	}
	d.mu.Unlock()

	if !done {
		log.Printf("dds: secure handshake completion incomplete for %s, will retry on duplicate tokens", sess.remote)
	}
}

// runCompletion executes the completion steps once and reports success.
func (d *secureHandshakeDriver) runCompletion(sess *securePeerSession) bool {
	b := d.backend
	manager := b.snapshotHandshakeManager()
	suite := b.plainEgressSuite()

	if manager == nil || suite == nil {
		return false
	}

	secret, localPrefix, ok := d.authenticateCompletion(sess, manager, suite)
	if !ok {
		return false
	}

	remoteParticipant := participantGUID16(sess.prefix)

	d.mu.Lock()
	challenge1 := sess.challenge1
	challenge2 := sess.challenge2
	d.mu.Unlock()

	err := d.exch.EstablishKx(remoteParticipant, challenge1[:], challenge2[:], secret)
	if err != nil {
		log.Printf("dds: secure handshake establish kx for %s: %v", sess.remote, err)

		return false
	}

	owners := b.localKeyOwnerGUIDs()
	if len(owners) == 0 {
		log.Printf("dds: secure handshake completion without local key owners for %s", sess.remote)

		return false
	}

	material, ok := d.registerLocalKeys(sess, owners, participantGUID16(localPrefix))
	if !ok {
		return false
	}

	d.pinNegotiatedKind(material)

	return d.distributeVolatile(sess, owners, remoteParticipant)
}

// authenticateCompletion binds the peer certificate and captures the secret.
//
// It returns the shared secret and local prefix on success. Challenges must
// already be captured on the session; the secret copy lands there for later
// per-owner Kx derivation.
func (d *secureHandshakeDriver) authenticateCompletion(sess *securePeerSession, manager *auth.Manager, suite *ddssecurity.Suite) ([]byte, GUIDPrefix, bool) {
	if !manager.Authenticated(sess.remote) {
		log.Printf("dds: secure handshake completion before authentication for %s", sess.remote)

		return nil, GUIDPrefix{}, false
	}

	certDER, err := manager.PeerCertificate(sess.remote)
	if err != nil {
		log.Printf("dds: secure handshake peer certificate for %s: %v", sess.remote, err)

		return nil, GUIDPrefix{}, false
	}

	err = suite.AuthenticatePeer(sess.remote, certDER)
	if err != nil {
		// Defense in depth: a binding or chain refusal here means the
		// Manager-authenticated certificate cannot be trusted under
		// this remote identity, so drop both layers instead of
		// retrying the same completion forever on duplicate tokens.
		log.Printf("dds: secure handshake authenticate peer %s: %v", sess.remote, err)
		d.resetPeerSession(sess)

		return nil, GUIDPrefix{}, false
	}

	secret, err := manager.SharedSecret(sess.remote)
	if err != nil {
		log.Printf("dds: secure handshake shared secret for %s: %v", sess.remote, err)

		return nil, GUIDPrefix{}, false
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return nil, GUIDPrefix{}, false
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if !sess.hasChallenge1 || !sess.hasChallenge2 {
		log.Printf("dds: secure handshake completion without challenges for %s", sess.remote)

		return nil, GUIDPrefix{}, false
	}

	sess.secret = append([]byte(nil), secret...)

	return secret, localPrefix, true
}

// registerLocalKeys installs distinct per-owner material under every
// owner GUID and returns the first owner's material for kind pinning.
//
// Each owner (participant plus every local writer) gets its own
// minted master salt and sender key, retained in the driver map so
// re-exchanges resend byte-identical material per owner while owners
// never share bytes with each other.
func (d *secureHandshakeDriver) registerLocalKeys(sess *securePeerSession, owners [][16]byte, participantOwner [16]byte) (tokens.KeyMaterial, bool) {
	var first tokens.KeyMaterial

	for i, owner := range owners {
		material, err := d.localKeyMaterialFor(owner)
		if err != nil {
			log.Printf("dds: secure handshake key material for %x: %v", owner, err)

			return tokens.KeyMaterial{}, false
		}

		if i == 0 {
			first = material
		}

		if owner == participantOwner {
			err = d.factory.RegisterLocalParticipant(owner, material, secureHandshakeRevision)
		} else {
			err = d.factory.RegisterLocalDatawriter(owner, material, secureHandshakeRevision)
		}

		if err != nil {
			log.Printf("dds: secure handshake register local key %x for %s: %v", owner, sess.remote, err)

			return tokens.KeyMaterial{}, false
		}
	}

	return first, true
}

// distributeVolatile sends one sealed envelope per local owner to the peer.
//
// Every send records pending volatile for that owner and remote
// before the attempt and the entry clears only on the receiver's
// ack, so a lost datagram (or one dropped pre-binding at the
// receiver) retries from the tick flush with a fresh sequence
// instead of waiting for a duplicate handshake token that may
// never arrive. A local send success still reports completion
// success here: the tick flush owns the ack wait, and completion
// state (suite binding, local keys) is already sound.
func (d *secureHandshakeDriver) distributeVolatile(sess *securePeerSession, owners [][16]byte, remoteParticipant [16]byte) bool {
	for _, owner := range owners {
		seq, err := d.sendVolatileForOwner(sess, owner, remoteParticipant)
		d.noteVolatileResult(owner, sess.remote, seq, err)

		if err != nil {
			log.Printf("dds: secure handshake volatile for %x to %s: %v", owner, sess.remote, err)

			return false
		}
	}

	return true
}

// pinNegotiatedTransformKindOnce pins the suite transform kind from the first
// completed handshake.
//
// The pin is global to the suite, so later handshakes never move it. Wire
// kind mapping follows tokens.CryptoKindToWire: local AES-256 keys become
// wire kind 4 (AES256_GCM) and 128-bit keys become wire kind 2.
func (d *secureHandshakeDriver) pinNegotiatedKind(material tokens.KeyMaterial) {
	d.kindOnce.Do(func() {
		wireKind, err := tokens.CryptoKindToWire(material.TransformationKind)
		if err != nil {
			log.Printf("dds: secure handshake negotiated kind map: %v", err)

			return
		}

		d.backend.SetNegotiatedTransformKind(wireKind)
	})
}

// localKeyMaterialFor returns the retained distinct material for one
// owner, minting it on first use.
//
// The per-owner map keeps bytes stable across completion retries,
// lazy late-writer registration, and rejoin re-exchanges for that
// owner, while different owners always hold different master keys.
func (d *secureHandshakeDriver) localKeyMaterialFor(owner [16]byte) (tokens.KeyMaterial, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.materials == nil {
		d.materials = make(map[[16]byte]tokens.KeyMaterial)
	}

	material, ok := d.materials[owner]
	if ok {
		return material, nil
	}

	material, err := mintLocalMaterial()
	if err != nil {
		return tokens.KeyMaterial{}, err
	}

	d.materials[owner] = material

	return material, nil
}

// mintLocalMaterial mints one fresh AES-256-GCM local key material.
func mintLocalMaterial() (tokens.KeyMaterial, error) {
	salt := make([]byte, 32)

	_, err := rand.Read(salt)
	if err != nil {
		return tokens.KeyMaterial{}, fmt.Errorf("dds: secure handshake salt: %w", err)
	}

	key := make([]byte, 32)

	_, err = rand.Read(key)
	if err != nil {
		return tokens.KeyMaterial{}, fmt.Errorf("dds: secure handshake key: %w", err)
	}

	return tokens.KeyMaterial{
		TransformationKind: crypto.TransformAES256GCM,
		MasterSalt:         salt,
		SenderKeyID:        secureHandshakeKeyID,
		MasterSenderKey:    key,
	}, nil
}

// ensureLocalEgressKey lazily registers one local key owner after an
// egress lookup miss and re-exchanges its volatile envelope.
//
// Writers declared after handshake completion have no local record
// and no record on the remote, so the first seal for one would fail
// closed forever without this hook. Only owners the completion path
// would register qualify (participant, default publisher writer,
// and declared local SEDP writers, per localKeyOwnerGUIDs): remote
// origins and undeclared GUIDs keep the original miss. Registration
// uses the driver-retained per-owner material, so the remote installs
// byte-identical material under the new writer GUID on every retry.
func (b *Backend) ensureLocalEgressKey(origin [16]byte) bool {
	driver := b.snapshotSecureHandshakeDriver()
	if driver == nil {
		return false
	}

	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return false
	}

	if !slices.Contains(b.localKeyOwnerGUIDs(), origin) {
		return false
	}

	return driver.ensureLocalKey(origin, participantGUID16(localPrefix))
}

// flushPendingLocalKey redistributes lazy volatile envelopes for one
// owner whose earlier delivery failed, when any remain pending.
func (b *Backend) flushPendingLocalKey(origin [16]byte) {
	driver := b.snapshotSecureHandshakeDriver()
	if driver == nil {
		return
	}

	driver.flushPendingLocalKey(origin)
}

// ensureLocalKey registers one late local owner from its retained
// per-owner material and sends its sealed volatile envelope to every
// completed peer.
//
// It reports false when no handshake has completed yet (the original
// material-ready gate: lazy registration only follows a completion)
// or registration lost the registerMu try to a concurrent lazy path.
// Volatile delivery failures are recorded pending for the next seal
// instead of failing registration: the local record lets sealing
// proceed while the flush path retries distribution. The late owner
// mints its own distinct material on first use; later completion
// passes reuse the same retained bytes.
func (d *secureHandshakeDriver) ensureLocalKey(owner, participantOwner [16]byte) bool {
	if !d.registerMu.TryLock() {
		return false
	}
	defer d.registerMu.Unlock()

	if !d.hasCompletedPeer() {
		return false
	}

	_, err := d.store.Lookup(owner, secureHandshakeKeyID, secureHandshakeRevision)
	if err != nil {
		material, merr := d.localKeyMaterialFor(owner)
		if merr != nil {
			log.Printf("dds: secure handshake lazy key material %x: %v", owner, merr)

			return false
		}

		err = d.registerLazyLocalKey(owner, participantOwner, material)
		if err != nil {
			log.Printf("dds: secure handshake lazy register local key %x: %v", owner, err)

			return false
		}
	}

	d.distributeOwnerVolatile(owner, nil)

	return true
}

// hasCompletedPeer reports whether any driver session completed.
//
// The caller does not hold d.mu; it self-locks.
func (d *secureHandshakeDriver) hasCompletedPeer() bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, sess := range d.peers {
		if sess.completed {
			return true
		}
	}

	return false
}

// registerLazyLocalKey installs one owner's material under that owner.
func (d *secureHandshakeDriver) registerLazyLocalKey(owner, participantOwner [16]byte, material tokens.KeyMaterial) error {
	var err error

	if owner == participantOwner {
		err = d.factory.RegisterLocalParticipant(owner, material, secureHandshakeRevision)
	} else {
		err = d.factory.RegisterLocalDatawriter(owner, material, secureHandshakeRevision)
	}

	if err != nil {
		return fmt.Errorf("dds: secure handshake register lazy local key %x: %w", owner, err)
	}

	return nil
}

// flushPendingLocalKey redistributes one owner envelope to the
// peers whose lazy delivery previously failed.
//
// It is a no-op when nothing pends for the owner. A pending remote
// whose session never completed failed during completion-time
// distribution, so the flush retries the whole completion hook for
// that session first (which redistributes every owner and re-seeds
// or clears pending as appropriate); only then does it flush any
// still-pending completed remotes for this owner.
func (d *secureHandshakeDriver) flushPendingLocalKey(owner [16]byte) {
	if !d.registerMu.TryLock() {
		return
	}
	defer d.registerMu.Unlock()

	d.mu.Lock()
	remotes := make(map[string]bool, len(d.pendingVolatile[owner]))

	for remote := range d.pendingVolatile[owner] {
		remotes[remote] = true
	}
	d.mu.Unlock()

	if len(remotes) == 0 {
		return
	}

	for remote := range remotes {
		d.mu.Lock()
		sess, ok := d.peers[remote]
		incomplete := ok && !sess.completed
		d.mu.Unlock()

		if incomplete {
			d.completeHandshake(sess)
		}
	}

	d.mu.Lock()

	completedRemotes := make(map[string]bool)

	for remote := range d.pendingVolatile[owner] {
		sess, ok := d.peers[remote]
		if ok && sess.completed {
			completedRemotes[remote] = true
		}
	}
	d.mu.Unlock()

	if len(completedRemotes) == 0 {
		return
	}

	d.distributeOwnerVolatile(owner, completedRemotes)
}

// distributeOwnerVolatile sends one owner envelope to completed peers.
//
// A nil only set targets every completed peer; a non-nil set targets
// only the listed remotes and prunes pending entries whose remote no
// longer has a live session. Entries for live but incomplete sessions
// survive pruning so the flush completion retry keeps its marker.
func (d *secureHandshakeDriver) distributeOwnerVolatile(owner [16]byte, only map[string]bool) {
	targets := d.completedSessionTargets(owner, only)

	for _, sess := range targets {
		seq, err := d.sendVolatileForOwner(sess, owner, participantGUID16(sess.prefix))
		d.noteVolatileResult(owner, sess.remote, seq, err)

		if err != nil {
			log.Printf("dds: secure handshake lazy volatile for %x to %s: %v", owner, sess.remote, err)
		}
	}
}

// completedSessionTargets snapshots the completed sessions targeted
// for one owner distribution, pruning stale pending entries.
func (d *secureHandshakeDriver) completedSessionTargets(owner [16]byte, only map[string]bool) []*securePeerSession {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.pendingVolatile == nil {
		d.pendingVolatile = make(map[[16]byte]map[string]bool)
	}

	var targets []*securePeerSession

	for remote, sess := range d.peers {
		if !sess.completed {
			continue
		}

		if only != nil && !only[remote] {
			continue
		}

		targets = append(targets, sess)
	}

	if only != nil {
		d.pruneStaleVolatileLocked(owner)
	}

	return targets
}

// pruneStaleVolatileLocked drops pending and sent-mark entries for
// remotes with no live driver session.
//
// The caller holds d.mu.
func (d *secureHandshakeDriver) pruneStaleVolatileLocked(owner [16]byte) {
	for remote := range d.pendingVolatile[owner] {
		_, liveSess := d.peers[remote]
		if !liveSess {
			delete(d.pendingVolatile[owner], remote)
		}
	}

	if len(d.pendingVolatile[owner]) == 0 {
		delete(d.pendingVolatile, owner)
	}

	if d.volatileSentSeq == nil {
		return
	}

	for remote := range d.volatileSentSeq[owner] {
		_, liveSess := d.peers[remote]
		if !liveSess {
			delete(d.volatileSentSeq[owner], remote)
		}
	}

	if len(d.volatileSentSeq[owner]) == 0 {
		delete(d.volatileSentSeq, owner)
	}
}

// noteVolatileResult records one volatile delivery outcome.
//
// Pending volatile clears only on the receiver's ack, never here:
// a socket-write success proves bytes left this host, not that the
// peer received or installed them (the datagram can drop in flight
// or at the receiver's pre-binding authenticateSender gate). The
// send path records the attempt (pending entry plus sent sequence)
// before writing, so a fast ack racing this call still finds its
// entry. On success this call therefore ensures the pending entry
// only while this sequence is still the latest unacked send; an
// ack already processed cleared both maps and must not resurrect
// the entry. On failure the pending entry stays for the tick flush
// and the undelivered sequence is forgotten so no ack can validate
// against a send that never left the host.
func (d *secureHandshakeDriver) noteVolatileResult(owner [16]byte, remote string, seq int64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.ensureVolatileTrackLocked()

	if d.pendingVolatile[owner] == nil {
		d.pendingVolatile[owner] = make(map[string]bool)
	}

	if d.volatileSentSeq[owner] == nil {
		d.volatileSentSeq[owner] = make(map[string]int64)
	}

	if err != nil {
		d.pendingVolatile[owner][remote] = true

		if d.volatileSentSeq[owner][remote] == seq {
			delete(d.volatileSentSeq[owner], remote)

			if len(d.volatileSentSeq[owner]) == 0 {
				delete(d.volatileSentSeq, owner)
			}
		}

		return
	}

	if d.volatileSentSeq[owner][remote] == seq {
		d.pendingVolatile[owner][remote] = true
	}
}

// ensureVolatileTrackLocked initializes the volatile tracking maps.
//
// The caller holds d.mu.
func (d *secureHandshakeDriver) ensureVolatileTrackLocked() {
	if d.pendingVolatile == nil {
		d.pendingVolatile = make(map[[16]byte]map[string]bool)
	}

	if d.volatileSentSeq == nil {
		d.volatileSentSeq = make(map[[16]byte]map[string]int64)
	}
}

// recordVolatileSendAttempt marks one volatile send in flight.
//
// It records the pending entry and sent sequence BEFORE the socket
// write so a receiver ack racing the write still validates (the
// ack handler clears both). The caller holds no lock.
func (d *secureHandshakeDriver) recordVolatileSendAttempt(owner [16]byte, remote string, seq int64) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.ensureVolatileTrackLocked()

	if d.pendingVolatile[owner] == nil {
		d.pendingVolatile[owner] = make(map[string]bool)
	}

	if d.volatileSentSeq[owner] == nil {
		d.volatileSentSeq[owner] = make(map[string]int64)
	}

	d.pendingVolatile[owner][remote] = true
	d.volatileSentSeq[owner][remote] = seq
}

// localKeyOwnerGUIDs enumerates GUID16s that need local key records.
//
// It covers the participant GUID, the default publisher writer GUID, and
// every SEDP local writer endpoint known at completion time, deduplicated.
// Writers declared after completion join this set when declared and are
// registered lazily on their first seal (see ensureLocalEgressKey).
func (b *Backend) localKeyOwnerGUIDs() [][16]byte {
	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return nil
	}

	seen := make(map[[16]byte]bool)
	var owners [][16]byte

	add := func(guid [16]byte) {
		if seen[guid] {
			return
		}

		seen[guid] = true
		owners = append(owners, guid)
	}

	add(participantGUID16(localPrefix))

	b.mu.RLock()
	pubGUID := b.pubGUID
	sedpIdx := b.sedp
	b.mu.RUnlock()

	var zeroPub WriterGUID

	if pubGUID != zeroPub {
		var pub16 [16]byte
		copy(pub16[:], pubGUID[:])
		add(pub16)
	}

	if sedpIdx != nil {
		for _, ep := range sedpIdx.LocalEndpoints() {
			if ep.IsReader {
				continue
			}

			var guid16 [16]byte
			copy(guid16[:12], ep.ID.Prefix[:])
			copy(guid16[12:16], ep.ID.Entity[:])
			add(guid16)
		}
	}

	return owners
}

// sendVolatileForOwner seals and sends one volatile envelope for one owner.
//
// It returns the allocated SourceSeq (zero when sealing failed
// before allocation) so the caller can record the outcome against
// the exact sequence. Every attempt allocates a fresh sequence
// from the driver counter, including tick resends: the receiver's
// replay marks drop only at-or-below sequences, so a resend must
// never reuse one. The pending entry and sent mark are recorded
// before the socket write (see recordVolatileSendAttempt).
func (d *secureHandshakeDriver) sendVolatileForOwner(sess *securePeerSession, owner, remoteParticipant [16]byte) (int64, error) {
	b := d.backend

	sealed, err := d.exch.CreateSealedLocalTokens(owner, remoteParticipant, secureHandshakeKeyID, secureHandshakeRevision)
	if err != nil {
		return 0, fmt.Errorf("dds: secure volatile seal: %w", err)
	}

	classID := tokens.ClassWriterTokens

	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return 0, fmt.Errorf("dds: secure volatile without local participant: %w", ErrDataPathNotWired)
	}

	if owner == participantGUID16(localPrefix) {
		classID = tokens.ClassParticipantTokens
	}

	holder := tokens.DataHolder{
		ClassID: tokens.TokenCrypto,
		BinaryProperties: []tokens.BinaryProperty{
			{Name: sealedKeymatProperty, Value: sealed},
		},
	}

	seq := d.volatileSeq.Add(1)

	msg := tokens.GenericMessage{
		SourceGUID:                 genericWriterGUID16(localPrefix),
		SourceSeq:                  int64(seq), //nolint:gosec // G115: driver counter stays far below int64 max
		DestinationParticipantGUID: remoteParticipant,
		SourceEndpointGUID:         owner,
		ClassID:                    classID,
		Data:                       []tokens.DataHolder{holder},
	}

	payload, err := tokens.EncodeGenericPayload(msg)
	if err != nil {
		return 0, fmt.Errorf("dds: secure volatile encode: %w", err)
	}

	// Record pending plus the sent mark before the write: the
	// receiver ack can race the caller-side outcome recording,
	// and the ack must find its entry. The pending entry clears
	// only on that ack (see noteVolatileResult).
	d.recordVolatileSendAttempt(owner, sess.remote, int64(seq)) //nolint:gosec // G115: driver counter stays far below int64 max

	err = d.sendToPeer(sess, payload)
	if err != nil {
		return int64(seq), fmt.Errorf("dds: secure volatile send: %w", err) //nolint:gosec // G115: driver counter stays far below int64 max
	}

	return int64(seq), nil //nolint:gosec // G115: driver counter stays far below int64 max
}

// handleVolatileMessage opens one sealed volatile envelope and installs keys.
//
// Owner binding: the outer generic SourceEndpointGUID is an unverified
// claim (any authenticated peer can seal an envelope naming another
// participant's writer GUID), so the owner prefix must equal the
// header-verified authenticated session remote prefix before any Kx
// derivation or install. The seal AAD additionally binds the owner
// inside the envelope, and SetRemoteTokens keeps its own
// authenticated(source) gate. Replay binding: per (remote, owner)
// SourceSeq marks drop any sequence at or below the highest installed
// mark, so a replayed envelope never reinstalls; marks advance only
// after a successful install, and re-sends always carry fresh
// sequences from the sender counter. A successful install is
// acked (see sendVolatileAck) so the sender clears its pending
// entry on proof of delivery; a lost ack costs one fresh-sequence
// resend, which reinstalls byte-identical material and acks
// again. Exact-sequence replays drop before install and earn no
// ack: the sender's pending entry for that sequence only clears
// via the fresh-sequence resend path.
func (d *secureHandshakeDriver) handleVolatileMessage(prefix GUIDPrefix, msg tokens.GenericMessage) {
	remote := hex.EncodeToString(prefix[:])

	sealed, sourceEndpoint, ok := volatileSealedPayload(msg)
	if !ok {
		return
	}

	if hex.EncodeToString(sourceEndpoint[:12]) != remote {
		sampleDropLog("dds: secure volatile owner %x prefix mismatches authenticated remote %s, dropped", sourceEndpoint[:12], remote)

		return
	}

	if msg.SourceSeq <= 0 {
		sampleDropLog("dds: secure volatile non-positive sequence %d from %s dropped", msg.SourceSeq, remote)

		return
	}

	if !d.checkVolatileSeq(remote, sourceEndpoint, msg.SourceSeq) {
		return
	}

	localParticipant, ok := d.volatileLocalParticipant(msg)
	if !ok {
		return
	}

	challenge1, challenge2, secret, ok := d.volatileSessionKeys(remote)
	if !ok {
		return
	}

	err := d.exch.EstablishKx(sourceEndpoint, challenge1[:], challenge2[:], secret)
	if err != nil {
		log.Printf("dds: secure volatile establish kx for %x: %v", sourceEndpoint, err)

		return
	}

	envelope, err := d.exch.OpenVolatile(sealed, sourceEndpoint, localParticipant)
	if err != nil {
		sampleDropLog("dds: secure volatile open from %s: %v", remote, err)

		return
	}

	err = d.exch.SetRemoteTokens(envelope, localParticipant)
	if err != nil {
		log.Printf("dds: secure volatile install from %s: %v", remote, err)

		return
	}

	d.noteVolatileSeq(remote, sourceEndpoint, msg.SourceSeq)

	d.sendVolatileAck(remote, sourceEndpoint, msg)
}

// sendVolatileAck confirms one volatile install to its sender.
//
// The ack rides the generic channel with class dds.sec.volatile_ack,
// the owner as SourceEndpointGUID, and the acked volatile sequence
// echoed in RelatedSeq (plus the holder property). Routing needs
// the sender's driver session for its announced ports; a missing
// session skips the ack (the sender resends and re-acks later). A
// failed ack send is logged only: the sender's tick resend with a
// fresh sequence reinstalls identical material and re-acks.
func (d *secureHandshakeDriver) sendVolatileAck(remote string, owner [16]byte, volatileMsg tokens.GenericMessage) {
	d.mu.Lock()
	sess, ok := d.peers[remote]
	d.mu.Unlock()

	if !ok {
		return
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return
	}

	var ackedRaw [8]byte

	acked := uint64(volatileMsg.SourceSeq) //nolint:gosec // G115: handler rejected non-positive sequences above

	binary.BigEndian.PutUint64(ackedRaw[:], acked)

	holder := tokens.DataHolder{
		ClassID: tokens.TokenCrypto,
		BinaryProperties: []tokens.BinaryProperty{
			{Name: volatileAckSeqProperty, Value: ackedRaw[:]},
		},
	}

	seq := d.ackSeq.Add(1)

	msg := tokens.GenericMessage{
		SourceGUID:                 genericWriterGUID16(localPrefix),
		SourceSeq:                  int64(seq), //nolint:gosec // G115: driver counter stays far below int64 max
		RelatedSourceGUID:          volatileMsg.SourceGUID,
		RelatedSeq:                 volatileMsg.SourceSeq,
		DestinationParticipantGUID: participantGUID16(sess.prefix),
		SourceEndpointGUID:         owner,
		ClassID:                    tokens.ClassVolatileAck,
		Data:                       []tokens.DataHolder{holder},
	}

	payload, err := tokens.EncodeGenericPayload(msg)
	if err != nil {
		log.Printf("dds: secure volatile ack encode for %x to %s: %v", owner, remote, err)

		return
	}

	err = d.sendToPeer(sess, payload)
	if err != nil {
		sampleDropLog("dds: secure volatile ack send for %x to %s: %v", owner, remote, err)
	}
}

// handleVolatileAck clears pending volatile on proof of install.
//
// Ingress already required an authenticated sender (see
// plainGenericIngressAllowed). The ack must name an owner under
// the LOCAL prefix (the ack sender installed a volatile this
// driver sent for a local owner, so the owner is ours, unlike
// the volatile direction where the owner belongs to the sender),
// echo a volatile this driver sent (RelatedSourceGUID is our
// generic writer and RelatedSeq is no newer than the last sent
// mark for the pair), and carry a holder sequence agreeing with
// RelatedSeq when present. A valid ack clears the pending entry;
// the sent mark clears too when the acked sequence is the latest
// send.
func (d *secureHandshakeDriver) handleVolatileAck(prefix GUIDPrefix, msg tokens.GenericMessage) {
	owner, remote, ok := d.validateVolatileAck(prefix, msg)
	if !ok {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	sent, known := d.volatileSentSeq[owner][remote]
	if !known || msg.RelatedSeq > sent {
		sampleDropLog("dds: secure volatile ack seq %d beyond sent mark %d for owner %x from %s dropped", msg.RelatedSeq, sent, owner, remote)

		return
	}

	sess, sessExists := d.peers[remote]
	if sessExists {
		sess.lastSeen = d.backend.backendNow()
	}

	// Clear under the same lock hold that validated the sent
	// mark: pending always clears on a valid ack, and the sent
	// mark clears too when this ack names the latest send.
	remotes, pendingExists := d.pendingVolatile[owner]
	if pendingExists {
		delete(remotes, remote)

		if len(remotes) == 0 {
			delete(d.pendingVolatile, owner)
		}
	}

	sentRemotes, sentExists := d.volatileSentSeq[owner]
	if sentExists && sentRemotes[remote] == msg.RelatedSeq {
		delete(sentRemotes, remote)

		if len(sentRemotes) == 0 {
			delete(d.volatileSentSeq, owner)
		}
	}
}

// validateVolatileAck checks one ack's owner, sequence echoes, and
// related source against local identity.
//
// It returns the owner GUID16 and sender remote hex on success.
// Every rejection logs a sampled drop and reports false.
func (d *secureHandshakeDriver) validateVolatileAck(prefix GUIDPrefix, msg tokens.GenericMessage) ([16]byte, string, bool) {
	remote := hex.EncodeToString(prefix[:])
	owner := msg.SourceEndpointGUID

	var zeroGUID [16]byte

	if owner == zeroGUID {
		sampleDropLog("dds: secure volatile ack without owner from %s dropped", remote)

		return owner, remote, false
	}

	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return owner, remote, false
	}

	var ownerPrefixArr [12]byte
	copy(ownerPrefixArr[:], owner[:12])

	var localPrefixArr [12]byte
	copy(localPrefixArr[:], localPrefix[:])

	if ownerPrefixArr != localPrefixArr {
		sampleDropLog("dds: secure volatile ack owner %x prefix mismatches local %x, dropped", ownerPrefixArr, localPrefixArr)

		return owner, remote, false
	}

	if msg.RelatedSeq <= 0 {
		sampleDropLog("dds: secure volatile ack non-positive related sequence %d from %s dropped", msg.RelatedSeq, remote)

		return owner, remote, false
	}

	if !ackHolderSeqAgrees(msg, remote) {
		return owner, remote, false
	}

	var relatedArr [12]byte
	copy(relatedArr[:], msg.RelatedSourceGUID[:12])

	if relatedArr != localPrefixArr {
		sampleDropLog("dds: secure volatile ack related source %x mismatches local %x, dropped", relatedArr, localPrefixArr)

		return owner, remote, false
	}

	return owner, remote, true
}

// ackHolderSeqAgrees reports whether the ack holder sequence, when
// present, agrees with RelatedSeq.
func ackHolderSeqAgrees(msg tokens.GenericMessage, remote string) bool {
	if len(msg.Data) == 0 {
		return true
	}

	raw, ok := tokens.FindBinaryProperty(msg.Data[0], volatileAckSeqProperty)
	if !ok {
		return true
	}

	if len(raw) != 8 {
		sampleDropLog("dds: secure volatile ack sequence property need 8 have %d from %s dropped", len(raw), remote)

		return false
	}

	fromHolder := binary.BigEndian.Uint64(raw)

	// RelatedSeq validated positive by the caller before this
	// helper runs, so the conversion cannot wrap negative.
	if fromHolder != uint64(msg.RelatedSeq) { //nolint:gosec // G115: RelatedSeq validated positive by caller
		sampleDropLog("dds: secure volatile ack sequence mismatch holder %d related %d from %s dropped", fromHolder, msg.RelatedSeq, remote)

		return false
	}

	return true
}

// checkVolatileSeq reports whether one volatile sequence is fresh for
// its (remote, owner) stream.
//
// A missing driver session defers to volatileSessionKeys, which drops
// and logs with session context. The check runs before any Kx work so
// replays cost nothing beyond the prefix comparison.
func (d *secureHandshakeDriver) checkVolatileSeq(remote string, owner [16]byte, seq int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	sess, ok := d.peers[remote]
	if !ok {
		return true
	}

	last, seen := sess.volatileSeq[owner]
	if seen && seq <= last {
		sampleDropLog("dds: secure volatile replay seq %d at/below mark %d for owner %x from %s dropped", seq, last, owner, remote)

		return false
	}

	return true
}

// noteVolatileSeq advances the accepted-sequence mark for one owner
// stream after a successful install and tracks the owner for reset
// eviction: the install just stored key records under owner, so a
// later session reset must remove exactly those records.
func (d *secureHandshakeDriver) noteVolatileSeq(remote string, owner [16]byte, seq int64) {
	d.mu.Lock()
	defer d.mu.Unlock()

	sess, ok := d.peers[remote]
	if !ok {
		return
	}

	if sess.volatileSeq == nil {
		sess.volatileSeq = make(map[[16]byte]int64)
	}

	if seq > sess.volatileSeq[owner] {
		sess.volatileSeq[owner] = seq
	}

	if sess.remoteOwners == nil {
		sess.remoteOwners = make(map[[16]byte]bool)
	}

	sess.remoteOwners[owner] = true
}

// volatileSealedPayload extracts sealed bytes and the owner endpoint.
//
// It reports false (after a sampled drop log) for token-less, unsealed, or
// endpoint-less generics.
func volatileSealedPayload(msg tokens.GenericMessage) ([]byte, [16]byte, bool) {
	if len(msg.Data) == 0 {
		sampleDropLog("dds: secure volatile generic without token dropped")

		return nil, [16]byte{}, false
	}

	sealed, ok := tokens.FindBinaryProperty(msg.Data[0], sealedKeymatProperty)
	if !ok || len(sealed) == 0 {
		sampleDropLog("dds: secure volatile generic without sealed keymat dropped")

		return nil, [16]byte{}, false
	}

	var zeroGUID [16]byte

	if msg.SourceEndpointGUID == zeroGUID {
		sampleDropLog("dds: secure volatile generic without source endpoint dropped")

		return nil, [16]byte{}, false
	}

	return sealed, msg.SourceEndpointGUID, true
}

// volatileLocalParticipant resolves and checks the local participant GUID.
func (d *secureHandshakeDriver) volatileLocalParticipant(msg tokens.GenericMessage) ([16]byte, bool) {
	localPrefix, ok := d.backend.localParticipantPrefix()
	if !ok {
		return [16]byte{}, false
	}

	localParticipant := participantGUID16(localPrefix)

	var zeroGUID [16]byte

	if msg.DestinationParticipantGUID != zeroGUID && msg.DestinationParticipantGUID != localParticipant {
		sampleDropLog("dds: secure volatile destination mismatch dropped")

		return [16]byte{}, false
	}

	return localParticipant, true
}

// volatileSessionKeys snapshots Kx inputs for one completed peer session.
func (d *secureHandshakeDriver) volatileSessionKeys(remote string) ([32]byte, [32]byte, []byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	sess, exists := d.peers[remote]
	if !exists {
		// Volatile from a peer with no driver session cannot be Kx-derived.
		sampleDropLog("dds: secure volatile without session from %s dropped", remote)

		return [32]byte{}, [32]byte{}, nil, false
	}

	sess.lastSeen = d.backend.backendNow()

	secret := append([]byte(nil), sess.secret...)

	if !sess.hasChallenge1 || !sess.hasChallenge2 || len(secret) == 0 {
		sampleDropLog("dds: secure volatile before handshake completion from %s dropped", remote)

		return [32]byte{}, [32]byte{}, nil, false
	}

	return sess.challenge1, sess.challenge2, secret, true
}

// sendToPeer fans one generic payload to a peer's announced ports and hosts.
//
// Ports prefer the driver session cache from SPDP announcements and fall
// back to installed routes. Hosts always include loopback plus prefix-bound
// hosts, extended with announcer locator hosts.
func (d *secureHandshakeDriver) sendToPeer(sess *securePeerSession, payload []byte) error {
	b := d.backend

	uni := b.snapshotUnicast()
	if uni == nil {
		return fmt.Errorf("dds: secure generic send without transport: %w", ErrDataPathNotWired)
	}

	localPrefix, ok := b.localParticipantPrefix()
	if !ok {
		return fmt.Errorf("dds: secure generic send without local participant: %w", ErrDataPathNotWired)
	}

	d.mu.Lock()
	ports := append([]int(nil), sess.ports...)
	annHosts := append([]string(nil), sess.hosts...)
	d.mu.Unlock()

	ports = dedupSecurePorts(ports)

	if len(ports) == 0 {
		ports = dedupSecurePorts(b.snapshotRoutePorts(sess.prefix))
	}

	if len(ports) == 0 {
		return fmt.Errorf("dds: secure generic send without peer ports: %w", ErrNoRoute)
	}

	hosts := b.unicastSendHostsForPrefix(sess.prefix)

	for _, host := range annHosts {
		normalized := normalizePeerHost(host)
		if normalized == "" {
			continue
		}

		if !slices.Contains(hosts, normalized) {
			hosts = append(hosts, normalized)
		}
	}

	var headerPrefix [12]byte
	copy(headerPrefix[:], localPrefix[:])

	header := rtps.DefaultHeader(headerPrefix)

	seq := d.rtpsSeq.Add(1)

	dataSub, err := rtps.Data{
		ReaderID:       participantGenericReaderID,
		WriterID:       participantGenericWriter(),
		SequenceNumber: seq,
		Payload:        payload,
	}.Submessage(true)
	if err != nil {
		return fmt.Errorf("dds: secure generic data submessage: %w", err)
	}

	var dstPrefix [12]byte
	copy(dstPrefix[:], sess.prefix[:])

	dst := rtps.RawSubmessage{
		ID:    rtps.SubmessageInfoDst,
		Flags: rtps.FlagLittleEndian,
		Body:  append([]byte(nil), dstPrefix[:]...),
	}

	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{dst, dataSub})
	if err != nil {
		return fmt.Errorf("dds: secure generic encode message: %w", err)
	}

	sendCtx, cancel := context.WithTimeout(context.Background(), secureGenericSendTimeout)
	defer cancel()

	sent, last := b.sendToPortsHosts(sendCtx, uni, hosts, ports, msg)
	if sent == 0 {
		if last != nil {
			return fmt.Errorf("dds: secure generic send: %w", last)
		}

		return fmt.Errorf("dds: secure generic send without route: %w", ErrNoRoute)
	}

	return nil
}

// dedupSecurePorts drops zero and duplicate ports keeping wire order.
func dedupSecurePorts(ports []int) []int {
	seen := make(map[int]bool, len(ports))

	var out []int

	for _, port := range ports {
		if port <= 0 || port > maxUDPPort || seen[port] {
			continue
		}

		seen[port] = true
		out = append(out, port)
	}

	return out
}
