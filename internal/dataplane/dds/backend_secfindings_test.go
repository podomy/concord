// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
)

// TestSecTripleAuthBeforeDecrypt pins 9.4.2.4: unauthenticated senders drop
// before any trial-open decrypt side effects.
func TestSecTripleAuthBeforeDecrypt(t *testing.T) {
	t.Parallel()
	secured := &Backend{secSuite: enabledTestSuite(t)}
	var prefix [12]byte
	prefix[0] = 0x9A
	header := rtps.DefaultHeader(prefix)
	if secured.authenticateSender(header) {
		t.Fatalf("unauthenticated sender allowed, want deny")
	}
	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)
	inner := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: rtps.FlagLittleEndian, Body: []byte{0x01, 0x02}}
	framed, err := secFrameSubmessage(inner)
	if err != nil {
		t.Fatalf("frame submessage: %v", err)
	}
	sessionKey := mustSECSessionKey(t, key, salt, 1)
	var origin [16]byte
	copy(origin[:12], prefix[:])
	wrapped, err := secWrapSubmessageWithOrigin(secKindAES256GMAC, 1, 1, 1, sessionKey, origin, framed)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	first, second, third, err := secSplitTriple(wrapped)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	toRaw := func(framed []byte) rtps.RawSubmessage {
		raw, err := framedBytesToRaw(framed)
		if err != nil {
			t.Fatalf("framed to raw: %v", err)
		}
		return raw
	}
	subs := []rtps.RawSubmessage{toRaw(first), toRaw(second), toRaw(third)}
	before := secured.demuxErrorCount()
	ch := make(chan dataItem, 4)
	secured.enqueueUserSubs(context.Background(), header, subs, ch)
	if len(ch) != 0 {
		t.Fatalf("unauthenticated triple queued, want drop before decrypt")
	}
	if secured.demuxErrorCount() <= before {
		t.Fatalf("unauthenticated triple did not count demux error")
	}
}

// TestHeartbeatDiscoveryEgressDeny pins 10.5.3.1 for heartbeat plus SEDP plus SPDP.
func TestHeartbeatDiscoveryEgressDeny(t *testing.T) {
	t.Parallel()
	plain := &Backend{}
	if err := plain.checkDiscoveryEgressAllowed(0); err != nil {
		t.Fatalf("tolerance discovery denied: %v", err)
	}
	if err := plain.checkHeartbeatEgressAllowed(0); err != nil {
		t.Fatalf("tolerance heartbeat denied: %v", err)
	}
	secured := &Backend{secSuite: enabledTestSuite(t)}
	if err := secured.checkDiscoveryEgressAllowed(0); err == nil {
		t.Fatalf("secured discovery without governance allowed, want deny")
	}
	if err := secured.checkHeartbeatEgressAllowed(0); err == nil {
		t.Fatalf("secured heartbeat without governance allowed, want deny")
	} else if !errors.Is(err, ErrSecuredTransformUnavailable) && !errors.Is(err, ddssecurity.ErrNotAllowedBySecurity) {
		t.Fatalf("secured heartbeat err = %v, want secured-transform denial", err)
	}
	sender := &sedpSender{backend: secured}
	if err := sender.SendSEDP(context.Background(), []byte{0x01}); err == nil {
		t.Fatalf("secured SEDP plain allowed, want deny")
	}
	spdp := &spdpSender{backend: secured}
	if err := spdp.Send(context.Background(), []byte{0x01}); err == nil {
		t.Fatalf("secured SPDP plain allowed, want deny")
	}
}

// TestAuthorizeRemotePresenceUsesValidator pins 7.4 presence gating.
func TestAuthorizeRemotePresenceUsesValidator(t *testing.T) {
	t.Parallel()
	if err := ddssecurity.ValidateDiscoveryTokens(true, true); err != nil {
		t.Fatalf("both tokens denied: %v", err)
	}
	if err := ddssecurity.ValidateDiscoveryTokens(true, false); err == nil {
		t.Fatalf("identity-only allowed, want deny")
	}
	secured := &Backend{secSuite: enabledTestSuite(t)}
	ann := Announcement{
		GUID:     GUID{Prefix: GUIDPrefix{0x03}},
		DomainID: 0,
		Alive:    true,
		Lease:    DefaultLeaseDuration,
		Security: SecurityInfo{IdentityTokenPresent: true, PermissionsTokenPresent: false},
	}
	if err := secured.authorizeRemoteParticipant(ann); err == nil {
		t.Fatalf("identity-only admission allowed, want deny")
	}
}

// TestSetNegotiatedTransformKindWiring pins the suite setter path per 9.5.3.
func TestSetNegotiatedTransformKindWiring(t *testing.T) {
	t.Parallel()
	plain := &Backend{}
	plain.SetNegotiatedTransformKind(2)
	secured := &Backend{secSuite: enabledTestSuite(t)}
	secured.SetNegotiatedTransformKind(2)
	secured.SetNegotiatedTransformKind(0)
}

// TestRekeyOnEnableKeyRevisionTrigger pins the publish-path trigger per 9.5.1.9.
func TestRekeyOnEnableKeyRevisionTrigger(t *testing.T) {
	t.Parallel()
	gov := &access.GovernanceDoc{Rules: []access.DomainRule{{Domains: access.Domains{IDs: []uint32{0}}, EnableKeyRevision: true}}}
	if !rekeyRequiredForDomain(gov, 0, "") {
		t.Fatalf("rekey flag not observed, want true")
	}
	if rekeyRequiredForDomain(nil, 0, "") {
		t.Fatalf("nil governance rekey allowed, want false")
	}
	plain := &access.GovernanceDoc{}
	if rekeyRequiredForDomain(plain, 0, "") {
		t.Fatalf("flag-off rekey required, want false")
	}
}

// TestLookupEgressExactFirst pins exact-match-first resolution per 9.5.3.
func TestLookupEgressExactFirst(t *testing.T) {
	t.Parallel()
	store := crypto.NewKeyStore()
	var origin [16]byte
	origin[0] = 0x41
	salt := bytes.Repeat([]byte{0x0d}, 32)
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	if err := store.Store(crypto.MasterRecord{Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: k1, Session: 1}); err != nil {
		t.Fatalf("store k1: %v", err)
	}
	if err := store.Store(crypto.MasterRecord{Sender: origin, KeyID: 2, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: k2, Session: 1}); err != nil {
		t.Fatalf("store k2: %v", err)
	}
	backend := &Backend{cryptoStore: store}
	if _, err := backend.lookupEgressMasterExact(origin, 2, 1); err != nil {
		t.Fatalf("exact lookup denied: %v", err)
	}
	if _, _, _, err := backend.lookupEgressMaster(origin); err == nil {
		t.Fatalf("ambiguous keys first-hit allowed, want fail")
	}
	single := crypto.NewKeyStore()
	if err := single.Store(crypto.MasterRecord{Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: k1, Session: 1}); err != nil {
		t.Fatalf("store single: %v", err)
	}
	if err := single.Store(crypto.MasterRecord{Sender: origin, KeyID: 1, Revision: 2, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: k2, Session: 1}); err != nil {
		t.Fatalf("store rev2: %v", err)
	}
	singleBackend := &Backend{cryptoStore: single}
	rec, keyID, rev, err := singleBackend.lookupEgressMaster(origin)
	if err != nil {
		t.Fatalf("single-key lookup denied: %v", err)
	}
	if keyID != 1 || rev != 2 {
		t.Fatalf("single-key lookup = %d/%d, want 1/2", keyID, rev)
	}
	_ = rec
}

// TestIngressRevisionSweepOpensOld pins wire revision sweep per 9.5.3.
func TestIngressRevisionSweepOpensOld(t *testing.T) {
	t.Parallel()
	store := crypto.NewKeyStore()
	var origin [16]byte
	origin[0] = 0x43
	salt := bytes.Repeat([]byte{0x0d}, 32)
	oldKey := bytes.Repeat([]byte{0x31}, 32)
	newKey := bytes.Repeat([]byte{0x32}, 32)
	if err := store.Store(crypto.MasterRecord{Sender: origin, KeyID: 7, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: oldKey, Session: 1}); err != nil {
		t.Fatalf("store rev1: %v", err)
	}
	if err := store.Store(crypto.MasterRecord{Sender: origin, KeyID: 7, Revision: 2, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: newKey, Session: 1}); err != nil {
		t.Fatalf("store rev2: %v", err)
	}
	backend := &Backend{cryptoStore: store}
	inner := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: rtps.FlagLittleEndian, Body: []byte{0x09, 0x08}}
	framed, err := secFrameSubmessage(inner)
	if err != nil {
		t.Fatalf("frame submessage: %v", err)
	}
	oldSession := mustSECSessionKey(t, oldKey, salt, 1)
	wrapped, err := secWrapSubmessageWithOrigin(secKindAES256GCM, 7, 1, 3, oldSession, origin, framed)
	if err != nil {
		t.Fatalf("wrap old: %v", err)
	}
	first, second, third, err := secSplitTriple(wrapped)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	opened, err := backend.openSecureTripleWithOrigin(first, second, third, origin)
	if err != nil {
		t.Fatalf("old revision open denied with latest stored: %v", err)
	}
	if !bytes.Equal(opened, framed) {
		t.Fatalf("old revision roundtrip mismatch")
	}
}

// TestAnnounceInitialSendsTopics pins TopicsSnapshot wiring per 8.5.4.
func TestAnnounceInitialSendsTopics(t *testing.T) {
	t.Parallel()
	idx := mustSEDPIndexWithPrefix(t, 0x61)
	ep, err := idx.DeclareWriter("/topics_wired", "std_msgs__msg__String", "RIHS01_wired", nil)
	if err != nil {
		t.Fatalf("declare writer: %v", err)
	}
	_ = ep
	topics := idx.TopicsSnapshot()
	if len(topics) == 0 {
		t.Fatalf("topics snapshot empty, want one")
	}
	backend := newTestBackend(t, DefaultPeerConfig())
	recorder := &recordingSEDPSender{}
	if err := backend.announceInitial(context.Background(), recorder, idx, idx.LocalEndpoints(), topics, []int{1234}); err != nil {
		t.Fatalf("announce initial: %v", err)
	}
	if recorder.calls == 0 {
		t.Fatalf("no SEDP sends recorded")
	}
	if recorder.calls < 2 {
		t.Fatalf("topics snapshot not sent: calls=%d, want >=2 (endpoints plus topics)", recorder.calls)
	}
}

// recordingSEDPSender counts SEDP sends for announce tests.
type recordingSEDPSender struct {
	calls int
}

// SendSEDP records one send.
func (r *recordingSEDPSender) SendSEDP(_ context.Context, _ []byte) error {
	r.calls++
	return nil
}

// TestMarshalAliveSecureEmitsTokens pins 7.4 secure announce per 9.3.2.
//
//nolint:cyclop // secure plus tolerance plus unnegotiated branches are each asserted
func TestMarshalAliveSecureEmitsTokens(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "secure-peer"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	allowed := []string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256"}
	var guid GUID
	guid.Prefix[0] = 0x77
	secure, err := MarshalAlivePacketSecure(guid, 0, 1, time.Second, allowed, cert, "TestCA")
	if err != nil {
		t.Fatalf("secure announce: %v", err)
	}
	ann, err := ParseAnnouncement(secure)
	if err != nil {
		t.Fatalf("parse secure announce: %v", err)
	}
	if !ann.Security.IdentityTokenPresent || !ann.Security.PermissionsTokenPresent {
		t.Fatalf("secure announce tokens present=%v/%v, want both", ann.Security.IdentityTokenPresent, ann.Security.PermissionsTokenPresent)
	}
	plain, err := MarshalAlivePacket(guid, 0, 1, time.Second)
	if err != nil {
		t.Fatalf("plain announce: %v", err)
	}
	plainAnn, err := ParseAnnouncement(plain)
	if err != nil {
		t.Fatalf("parse plain announce: %v", err)
	}
	if plainAnn.Security.IdentityTokenPresent || plainAnn.Security.PermissionsTokenPresent {
		t.Fatalf("tolerance path emits tokens, want byte-identical plain")
	}
	if _, _, err := Spdp2NegotiatedSecureAlgos(nil, cert); err == nil {
		t.Fatalf("empty allow-list negotiated, want fail")
	}
}

// mustGMACDispatchBackend builds a backend holding the sender master key.
//
// The store record kind is the internal keystore kind; the wire GMAC
// kind drives the triple unwrap, matching live openSecureTripleWithOrigin.
func mustGMACDispatchBackend(t *testing.T, prefix [12]byte, writer rtps.EntityID) *Backend {
	t.Helper()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	var origin [16]byte
	copy(origin[:12], prefix[:])
	copy(origin[12:16], writer[:])

	store := crypto.NewKeyStore()
	err := store.Store(crypto.MasterRecord{
		Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM,
		Salt: salt, SenderKey: key, Session: 1,
	})
	if err != nil {
		t.Fatalf("store master: %v", err)
	}

	return &Backend{cryptoStore: store}
}

// gmacWrappedDataDatagram wraps one DATA submessage in a GMAC triple.
//
// It returns the full RTPS datagram bytes plus a tamper hook the caller
// applies to the plaintext DATA body bytes before framing when set.
func gmacWrappedDataDatagram(t *testing.T, prefix [12]byte, writer rtps.EntityID, payload string, tamper bool) []byte {
	t.Helper()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	var origin [16]byte
	copy(origin[:12], prefix[:])
	copy(origin[12:16], writer[:])

	dataSub, err := rtps.Data{
		WriterID:       writer,
		SequenceNumber: 7,
		Payload:        []byte(payload),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}

	sessionKey := mustSECSessionKey(t, key, salt, 1)
	framed, err := secFrameSubmessage(dataSub)
	if err != nil {
		t.Fatalf("frame submessage: %v", err)
	}

	wrapped, err := secWrapSubmessageWithOrigin(secKindAES256GMAC, 1, 1, 1, sessionKey, origin, framed)
	if err != nil {
		t.Fatalf("wrap gmac: %v", err)
	}

	first, second, third, err := secSplitTriple(wrapped)
	if err != nil {
		t.Fatalf("split triple: %v", err)
	}

	toRaw := func(part []byte) rtps.RawSubmessage {
		raw, rawErr := framedBytesToRaw(part)
		if rawErr != nil {
			t.Fatalf("framed to raw: %v", rawErr)
		}
		return raw
	}

	body := toRaw(second)
	if tamper {
		body.Body[len(body.Body)-1] ^= 0xFF
	}

	header := rtps.DefaultHeader(prefix)

	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{toRaw(first), body, toRaw(third)})
	if err != nil {
		t.Fatalf("encode datagram: %v", err)
	}

	return msg
}

// TestDispatchTamperedGMACDropped pins that dispatchRTPS never delivers a
// GMAC-signed plaintext DATA body with its framing stripped: a tampered
// payload fails the tag check and the whole datagram drops, while the
// identical legit triple delivers.
func TestDispatchTamperedGMACDropped(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0x9A
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	legitBackend := mustGMACDispatchBackend(t, prefix, writer)
	legitCh := make(chan dataItem, 4)
	legitMsg := gmacWrappedDataDatagram(t, prefix, writer, "legit-gmac", false)
	legitBackend.dispatchRTPS(context.Background(), legitMsg, legitBackend.spdpCh, legitBackend.sedpCh, legitCh)
	if len(legitCh) != 1 {
		t.Fatalf("legit GMAC triple queued %d, want 1", len(legitCh))
	}
	item := <-legitCh
	if string(item.payload) != "legit-gmac" {
		t.Fatalf("legit payload = %q, want legit-gmac", item.payload)
	}

	tamperedBackend := mustGMACDispatchBackend(t, prefix, writer)
	tamperedCh := make(chan dataItem, 4)
	tamperedMsg := gmacWrappedDataDatagram(t, prefix, writer, "legit-gmac", true)
	tamperedBackend.dispatchRTPS(context.Background(), tamperedMsg, tamperedBackend.spdpCh, tamperedBackend.sedpCh, tamperedCh)
	if len(tamperedCh) != 0 {
		t.Fatalf("tampered GMAC triple queued %d, want drop whole datagram", len(tamperedCh))
	}
}

// TestDispatchGMACDiscoveryPath pins the discovery equivalent of the
// GMAC gate: a legit signed SPDP alive reaches the SPDP channel as a
// reconstructed plain datagram, while a tampered signed alive never
// reaches discovery at all.
//
//nolint:cyclop,gocognit // legit plus tampered dispatch drives share one builder by design
func TestDispatchGMACDiscoveryPath(t *testing.T) {
	t.Parallel()

	var guid GUID
	guid.Prefix[0] = 0x9C
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacket(guid, 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	_, subs, err := rtps.DecodeMessage(alive, nil)
	if err != nil {
		t.Fatalf("decode alive: %v", err)
	}
	if len(subs) != 1 {
		t.Fatalf("alive subs = %d, want 1", len(subs))
	}

	build := func(tamper bool) {
		t.Helper()

		var hdrPrefix [12]byte
		copy(hdrPrefix[:], guid.Prefix[:])

		inner := subs[0]

		var origin [16]byte
		copy(origin[:12], hdrPrefix[:])
		// SPDP writer entity from the live DATA body.
		copy(origin[12:16], inner.Body[8:12])

		key := bytes.Repeat([]byte{0x0c}, 32)
		salt := bytes.Repeat([]byte{0x0d}, 32)
		store := crypto.NewKeyStore()
		storeErr := store.Store(crypto.MasterRecord{
			Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM,
			Salt: salt, SenderKey: key, Session: 1,
		})
		if storeErr != nil {
			t.Fatalf("store master: %v", storeErr)
		}

		backend := &Backend{cryptoStore: store}
		sessionKey := mustSECSessionKey(t, key, salt, 1)

		innerFramed, frameErr := secFrameSubmessage(inner)
		if frameErr != nil {
			t.Fatalf("frame alive: %v", frameErr)
		}

		wrapped, wrapErr := secWrapSubmessageWithOrigin(secKindAES256GMAC, 1, 1, 1, sessionKey, origin, innerFramed)
		if wrapErr != nil {
			t.Fatalf("wrap alive: %v", wrapErr)
		}

		first, second, third, splitErr := secSplitTriple(wrapped)
		if splitErr != nil {
			t.Fatalf("split triple: %v", splitErr)
		}

		toRaw := func(part []byte) rtps.RawSubmessage {
			raw, rawErr := framedBytesToRaw(part)
			if rawErr != nil {
				t.Fatalf("framed to raw: %v", rawErr)
			}
			return raw
		}

		body := toRaw(second)
		if tamper {
			body.Body[len(body.Body)-1] ^= 0xFF
		}

		msg, encErr := rtps.EncodeMessage(rtps.DefaultHeader(hdrPrefix), []rtps.RawSubmessage{toRaw(first), body, toRaw(third)})
		if encErr != nil {
			t.Fatalf("encode datagram: %v", encErr)
		}

		spdpCh := make(chan []byte, 1)
		sedpCh := make(chan []byte, 1)
		dataCh := make(chan dataItem, 1)
		backend.dispatchRTPS(context.Background(), msg, spdpCh, sedpCh, dataCh)

		select {
		case got := <-spdpCh:
			if tamper {
				t.Fatalf("tampered signed alive reached discovery, want drop")
			}
			ann, parseErr := ParseAnnouncement(got)
			if parseErr != nil {
				t.Fatalf("reconstructed alive parse: %v", parseErr)
			}
			if ann.GUID.Prefix != guid.Prefix {
				t.Fatalf("reconstructed prefix = %x, want %x", ann.GUID.Prefix, guid.Prefix)
			}
		default:
			if !tamper {
				t.Fatalf("legit signed alive never reached discovery")
			}
		}
	}

	build(false)
	build(true)
}

// TestDispatchSRTPSWrappedDropped pins fail-closed SRTPS handling: inner
// submessages never deliver unverified when SRTPS framing is present.
func TestDispatchSRTPSWrappedDropped(t *testing.T) {
	t.Parallel()

	backend := &Backend{}
	var prefix [12]byte
	prefix[0] = 0x9B

	dataSub, err := rtps.Data{
		WriterID:       rtps.EntityID{0x00, 0x00, 0x02, 0x03},
		SequenceNumber: 1,
		Payload:        []byte("srtps-plain"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}

	header := rtps.DefaultHeader(prefix)
	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{
		{ID: SecuredSubmessageSRTPSPrefix, Flags: rtps.FlagLittleEndian, Body: make([]byte, 20)},
		dataSub,
		{ID: SecuredSubmessageSRTPSPostfix, Flags: rtps.FlagLittleEndian, Body: make([]byte, 20)},
	})
	if err != nil {
		t.Fatalf("encode datagram: %v", err)
	}

	dataCh := make(chan dataItem, 4)
	backend.dispatchRTPS(context.Background(), msg, backend.spdpCh, backend.sedpCh, dataCh)
	if len(dataCh) != 0 {
		t.Fatalf("SRTPS-wrapped DATA queued %d, want drop whole datagram", len(dataCh))
	}
}

// TestClosePurgesGlobalAckTables pins that Close drops this backend's
// entries from the process-wide ACKNACK/NACKFRAG replay tables so a
// closed backend is never retained by them.
func TestClosePurgesGlobalAckTables(t *testing.T) {
	t.Parallel()

	backend := &Backend{}

	var reader WriterGUID
	reader[0] = 0xC7
	writerEntity := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	ackKey := ackRtps1Key{backend: backend, reader: reader, writer: writerEntity}
	fragKey := nackFragRtps1Key{backend: backend, reader: reader, writer: writerEntity}

	ackRtps1Mu.Lock()
	ackRtps1Last[ackKey] = 7
	ackRtps1Mu.Unlock()

	nackFragRtps1Mu.Lock()
	nackFragRtps1Last[fragKey] = 9
	nackFragRtps1Mu.Unlock()

	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	ackRtps1Mu.Lock()
	_, ackKept := ackRtps1Last[ackKey]
	ackRtps1Mu.Unlock()
	if ackKept {
		t.Fatalf("ack replay table retained closed backend")
	}

	nackFragRtps1Mu.Lock()
	_, fragKept := nackFragRtps1Last[fragKey]
	nackFragRtps1Mu.Unlock()
	if fragKept {
		t.Fatalf("nackfrag replay table retained closed backend")
	}
}

// TestSecReplaySecondOpenDropped pins live-open replay protection: the
// same verified triple opens once and refuses on second delivery.
func TestSecReplaySecondOpenDropped(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0x9D
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	backend := mustGMACDispatchBackend(t, prefix, writer)
	msg := gmacWrappedDataDatagram(t, prefix, writer, "replay-me", false)

	_, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		t.Fatalf("decode datagram: %v", err)
	}
	if len(subs) != 3 {
		t.Fatalf("triple subs = %d, want 3", len(subs))
	}

	var origin [16]byte
	copy(origin[:12], prefix[:])
	copy(origin[12:16], writer[:])

	first, err := secFrameSubmessage(subs[0])
	if err != nil {
		t.Fatalf("frame prefix: %v", err)
	}
	second, err := secFrameSubmessage(subs[1])
	if err != nil {
		t.Fatalf("frame body: %v", err)
	}
	third, err := secFrameSubmessage(subs[2])
	if err != nil {
		t.Fatalf("frame postfix: %v", err)
	}

	if _, err := backend.openSecureTripleWithOrigin(first, second, third, origin); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := backend.openSecureTripleWithOrigin(first, second, third, origin); err == nil {
		t.Fatalf("second open succeeded, want replay refuse")
	}
}

// TestSecureAnnounceTokenContentsThreaded pins token-content threading:
// a secure announce parses into holders plus algorithm names, and a
// presence-only announcement (no decodable holders) denies admission.
func TestSecureAnnounceTokenContentsThreaded(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "secure-peer"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	allowed := []string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256"}
	var guid GUID
	guid.Prefix[0] = 0x77

	secure, err := MarshalAlivePacketSecure(guid, 0, 1, time.Second, allowed, cert, "TestCA")
	if err != nil {
		t.Fatalf("secure announce: %v", err)
	}

	ann, err := ParseAnnouncement(secure)
	if err != nil {
		t.Fatalf("parse secure announce: %v", err)
	}
	if !ann.Security.IdentityTokenParsed || !ann.Security.PermissionsTokenParsed {
		t.Fatalf("holders parsed id=%v perm=%v, want both", ann.Security.IdentityTokenParsed, ann.Security.PermissionsTokenParsed)
	}
	if ann.Security.IdentityCAAlgo == "" {
		t.Fatalf("identity CA algo empty, want threaded token contents")
	}

	backend := &Backend{secSuite: enabledTestSuite(t)}

	presenceOnly := Announcement{
		GUID:     guid,
		DomainID: 0,
		Alive:    true,
		Lease:    DefaultLeaseDuration,
		Security: SecurityInfo{IdentityTokenPresent: true, PermissionsTokenPresent: true},
	}
	if err := backend.authorizeRemoteParticipant(presenceOnly); err == nil {
		t.Fatalf("presence-only announcement admitted, want contents denial")
	}

	// The real secure announce passes token admission stages and
	// reaches the suite participant check (which still denies without
	// verified governance/authentication in this fixture, by design).
	if err := backend.authorizeRemoteParticipant(ann); err == nil {
		t.Fatalf("unverified secure announce admitted, want suite denial")
	} else if !errors.Is(err, ddssecurity.ErrNotAllowedBySecurity) {
		t.Fatalf("secure announce err = %v, want suite not-allowed (not token denial)", err)
	}
}

// TestInstallSecureIdentityRecordsGUIDPrefix pins cert-derived prefix
// recording for Join-time participant creation.
//
//nolint:cyclop // cert, key, manager, and prefix asserts share one install flow by design
func TestInstallSecureIdentityRecordsGUIDPrefix(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(8),
		Subject:      pkix.Name{CommonName: "install-peer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal priv: %v", err)
	}

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	manager, err := auth.NewManager("install-peer", authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	backend := &Backend{handshake: manager}

	err = backend.InstallSecureIdentity(der, []byte("perms"), privDER, "TestCA")
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	want, err := auth.AdjustedGUIDPrefix(cert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	backend.mu.RLock()
	gotSet := backend.secureGUIDSet
	got := backend.secureGUIDPrefix
	backend.mu.RUnlock()

	if !gotSet || got != want {
		t.Fatalf("recorded prefix set=%v got=%x, want %x", gotSet, got, want)
	}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix(want))
	if err != nil {
		t.Fatalf("local with prefix: %v", err)
	}
	if local.GUID().Prefix != GUIDPrefix(want) {
		t.Fatalf("local prefix = %x, want %x", local.GUID().Prefix, want)
	}
}
