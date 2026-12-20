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
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/core"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
)

// r3CA generates one self-signed CA for authenticated-suite fixtures.
func r3CA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return cert, key, pemBytes
}

// r3Leaf generates one leaf certificate signed by ca.
func r3Leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, serial int64) (*x509.Certificate, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return cert, pemBytes
}

// r3Governance returns signed-testing governance where domain zero
// discovery/liveliness/rtps are SIGN and rt/chatter data is ENCRYPT.
func r3Governance() []byte {
	return []byte(`<dds><domain_access_rules><domain_rule>` +
		`<domains><id>0</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>SIGN</discovery_protection_kind>` +
		`<liveliness_protection_kind>SIGN</liveliness_protection_kind>` +
		`<rtps_protection_kind>SIGN</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>rt/chatter</topic_expression>` +
		`<enable_discovery_protection>true</enable_discovery_protection>` +
		`<enable_liveliness_protection>true</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>SIGN</metadata_protection_kind>` +
		`<data_protection_kind>ENCRYPT</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>`)
}

// r3Permissions returns grants for the local and peer subjects.
func r3Permissions() []byte {
	return r3PermissionsForTopic("rt/chatter")
}

// r3PermissionsForTopic returns grants for the local and peer
// subjects over one topic expression.
func r3PermissionsForTopic(topic string) []byte {
	before := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	after := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	grant := func(name, subject string) string {
		return `<grant name="` + name + `"><subject_name>` + subject + `</subject_name>` +
			`<validity><not_before>` + before + `</not_before><not_after>` + after + `</not_after></validity>` +
			`<allow_rule><domains><id>0</id></domains><topics><topic>` + topic + `</topic></topics></allow_rule>` +
			`</grant>`
	}

	return []byte(`<permissions>` + grant("local", "CN=local") + grant("peer", "CN=peer") + `</permissions>`)
}

// r3WriteFile writes one fixture file under dir.
func r3WriteFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)

	err := os.WriteFile(path, content, 0o600)
	if err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	return path
}

// r3AuthenticatedSuite builds an enabled suite with a peer bound by
// its certificate-derived GUID prefix.
func r3AuthenticatedSuite(t *testing.T) (*ddssecurity.Suite, [12]byte) {
	t.Helper()

	ca, caKey, caPEM := r3CA(t, "r3-ca")
	_, localPEM := r3Leaf(t, ca, caKey, "local", 10)
	peerCert, peerPEM := r3Leaf(t, ca, caKey, "peer", 11)

	govSigned, err := access.SignEnvelope(r3Governance(), ca, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(r3Permissions(), ca, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	dir := t.TempDir()
	suite, err := ddssecurity.NewSuite(ddssecurity.SuiteConfig{
		Enabled:                 true,
		IdentityCertificatePath: r3WriteFile(t, dir, "cert.pem", localPEM),
		IdentityPrivateKeyPath:  r3WriteFile(t, dir, "key.pem", localPEM),
		PermissionsCAPath:       r3WriteFile(t, dir, "ca.pem", caPEM),
		GovernancePath:          r3WriteFile(t, dir, "governance.xml", govSigned),
		PermissionsDocumentPath: r3WriteFile(t, dir, "permissions.xml", permsSigned),
	})
	if err != nil {
		t.Fatalf("new suite: %v", err)
	}

	prefix, err := auth.AdjustedGUIDPrefix(peerCert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	err = suite.AuthenticatePeer(hex.EncodeToString(prefix[:]), peerPEM)
	if err != nil {
		t.Fatalf("authenticate peer: %v", err)
	}

	return suite, prefix
}

// r3PeerWriter builds a confirmed remote writer endpoint under prefix.
func r3PeerWriter(t *testing.T, localIdx *SEDPIndex, prefix [12]byte) SEDPEndpoint {
	t.Helper()

	var sedpPrefix SEDPGUIDPrefix
	copy(sedpPrefix[:], prefix[:])

	producer, err := NewSEDPIndex(sedpPrefix, 0)
	if err != nil {
		t.Fatalf("producer index: %v", err)
	}

	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_r3")

	err = localIdx.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert peer writer: %v", err)
	}

	return ep
}

// r3SecureBackend assembles a secure-mode backend claiming the
// authenticated prefix, with the SEDP writer confirmed.
func r3SecureBackend(t *testing.T, suite *ddssecurity.Suite, prefix [12]byte) (*Backend, SEDPEndpoint) {
	t.Helper()

	idx := mustSEDPIndexWithPrefix(t, 0x51)
	ep := r3PeerWriter(t, idx, prefix)

	backend := &Backend{secSuite: suite, sedp: idx}

	header := rtps.DefaultHeader(prefix)
	if !backend.authenticateSender(header) {
		t.Fatalf("fixture sender does not authenticate, want bound peer")
	}

	return backend, ep
}

// TestRound3PlainSpoofDroppedInSecureMode pins item 1: plain DATA,
// SPDP, SEDP, and ParticipantMessage subs claiming an authenticated
// prefix drop whole-datagram in a secure-enabled backend, while
// tolerance mode still passes them and signed legit traffic passes.
//
//nolint:cyclop,gocognit // each channel (DATA, SPDP, SEDP, ParticipantMessage, signed) asserts secure-drop plus tolerance-pass in one flow
func TestRound3PlainSpoofDroppedInSecureMode(t *testing.T) {
	t.Parallel()

	suite, prefix := r3AuthenticatedSuite(t)
	header := rtps.DefaultHeader(prefix)

	secure, ep := r3SecureBackend(t, suite, prefix)
	secure.domainID = 0

	writerEntity := rtps.EntityID(ep.ID.Entity[:])

	// Plain user DATA claiming the authenticated prefix must drop:
	// rt/chatter data protection is ENCRYPT, so plain downgrade
	// refuses even though authenticateSender passes for the claim.
	plainDataSub, err := rtps.Data{
		WriterID:       writerEntity,
		SequenceNumber: 1,
		Payload:        []byte("spoofed-plain"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("plain data sub: %v", err)
	}

	plainMsg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{plainDataSub})
	if err != nil {
		t.Fatalf("encode plain data: %v", err)
	}

	dataCh := make(chan dataItem, 4)
	secure.dispatchRTPS(context.Background(), plainMsg, make(chan []byte, 1), make(chan []byte, 1), dataCh)
	if len(dataCh) != 0 {
		t.Fatalf("secure plain DATA queued %d, want 0 (downgrade refused)", len(dataCh))
	}

	// Tolerance mode passes the identical plain datagram.
	tolerant := &Backend{}
	tolerantDataCh := make(chan dataItem, 4)
	tolerant.dispatchRTPS(context.Background(), plainMsg, make(chan []byte, 1), make(chan []byte, 1), tolerantDataCh)
	if len(tolerantDataCh) != 1 {
		t.Fatalf("tolerance plain DATA queued %d, want 1", len(tolerantDataCh))
	}

	// Plain SPDP alive claiming the prefix drops in secure mode
	// (discovery SIGN) and passes in tolerance mode.
	var guid GUID
	copy(guid.Prefix[:], prefix[:])
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacket(guid, 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	spdpCh := make(chan []byte, 1)
	secure.dispatchRTPS(context.Background(), alive, spdpCh, make(chan []byte, 1), make(chan dataItem, 1))
	if len(spdpCh) != 0 {
		t.Fatalf("secure plain SPDP queued %d, want 0", len(spdpCh))
	}

	tolerantSpdpCh := make(chan []byte, 1)
	tolerant.dispatchRTPS(context.Background(), alive, tolerantSpdpCh, make(chan []byte, 1), make(chan dataItem, 1))
	if len(tolerantSpdpCh) != 1 {
		t.Fatalf("tolerance plain SPDP queued %d, want 1", len(tolerantSpdpCh))
	}

	// Plain SEDP endpoint DATA claiming the prefix drops before the
	// SEDP queue in secure mode.
	sedpRaw := mustEndpointDatagram(t, ep)

	sedpCh := make(chan []byte, 1)
	secure.dispatchRTPS(context.Background(), sedpRaw, make(chan []byte, 1), sedpCh, make(chan dataItem, 1))
	if len(sedpCh) != 0 {
		t.Fatalf("secure plain SEDP queued %d, want 0", len(sedpCh))
	}

	tolerantSedpCh := make(chan []byte, 1)
	tolerant.dispatchRTPS(context.Background(), sedpRaw, make(chan []byte, 1), tolerantSedpCh, make(chan dataItem, 1))
	if len(tolerantSedpCh) != 1 {
		t.Fatalf("tolerance plain SEDP queued %d, want 1", len(tolerantSedpCh))
	}

	// Plain ParticipantMessage claiming the prefix must not assert
	// liveliness in secure mode; tolerance mode still asserts.
	pmBackend := &Backend{secSuite: suite, domainID: 0, receiver: NewDataReceiver()}
	pmName := participantNameForWriter(writerGUIDFromPrefix(GUIDPrefix(prefix), participantMessageWriter()))
	pmBackend.receiver.SetParticipantLease(pmName, core.NewDuration(60, 0))

	pmSub, err := rtps.Data{
		WriterID:       participantMessageWriter(),
		SequenceNumber: 3,
		Payload:        []byte{0x01, 0x02},
	}.Submessage(true)
	if err != nil {
		t.Fatalf("participant sub: %v", err)
	}

	pmMsg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{pmSub})
	if err != nil {
		t.Fatalf("encode participant: %v", err)
	}

	pmBackend.dispatchRTPS(context.Background(), pmMsg, make(chan []byte, 1), make(chan []byte, 1), make(chan dataItem, 1))
	future := time.Now().Add(time.Hour).UnixNano()
	if state := pmBackend.receiver.ParticipantState(pmName, future); state == core.LivelinessExpired {
		t.Fatalf("secure plain ParticipantMessage asserted liveliness, want no assert")
	}

	pmTolerant := &Backend{receiver: NewDataReceiver()}
	pmTolerant.receiver.SetParticipantLease(pmName, core.NewDuration(60, 0))
	pmTolerant.dispatchRTPS(context.Background(), pmMsg, make(chan []byte, 1), make(chan []byte, 1), make(chan dataItem, 1))
	if state := pmTolerant.receiver.ParticipantState(pmName, future); state != core.LivelinessExpired {
		t.Fatalf("tolerance ParticipantMessage state = %v, want expired-noted assert seen", state)
	}

	// Legit sealed DATA under the same secure backend passes: the
	// SEC-opened sub is exempt from plain governance. The topic
	// governance is ENCRYPT, so the legit seal uses a GCM wire
	// kind; a GMAC seal under ENCRYPT drops at the wire-kind gate.
	signed := mustGMACDispatchBackend(t, prefix, writerEntity)
	signed.secSuite = suite
	signed.domainID = 0
	signed.sedp = secure.sedp

	signedDataSub, err := rtps.Data{
		WriterID:       writerEntity,
		SequenceNumber: 7,
		Payload:        []byte("legit-signed"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("signed data sub: %v", err)
	}
	signedFramed, err := secFrameSubmessage(signedDataSub)
	if err != nil {
		t.Fatalf("frame signed data: %v", err)
	}
	var signedOrigin [16]byte
	copy(signedOrigin[:12], prefix[:])
	copy(signedOrigin[12:16], writerEntity[:])
	signedKey := mustSECSessionKey(t, bytes.Repeat([]byte{0x0c}, 32), bytes.Repeat([]byte{0x0d}, 32), 1)
	signedWrapped, err := secWrapSubmessageWithOrigin(secKindAES256GCM, 1, 1, 1, signedKey, signedOrigin, signedFramed)
	if err != nil {
		t.Fatalf("wrap signed data: %v", err)
	}
	sFirst, sSecond, sThird, err := secSplitTriple(signedWrapped)
	if err != nil {
		t.Fatalf("split signed triple: %v", err)
	}
	signedRaws := make([]rtps.RawSubmessage, 0, 3)
	for _, part := range [][]byte{sFirst, sSecond, sThird} {
		raw, err := framedBytesToRaw(part)
		if err != nil {
			t.Fatalf("signed triple raw: %v", err)
		}
		signedRaws = append(signedRaws, raw)
	}
	signedMsg, err := rtps.EncodeMessage(header, signedRaws)
	if err != nil {
		t.Fatalf("encode signed data: %v", err)
	}
	signedCh := make(chan dataItem, 4)
	signed.dispatchRTPS(context.Background(), signedMsg, make(chan []byte, 1), make(chan []byte, 1), signedCh)
	if len(signedCh) != 1 {
		t.Fatalf("secure signed DATA queued %d, want 1", len(signedCh))
	}
	item := <-signedCh
	if string(item.payload) != "legit-signed" {
		t.Fatalf("signed payload = %q, want legit-signed", item.payload)
	}
}

// r3HeartbeatDatagram builds one SEDP HEARTBEAT datagram.
func r3HeartbeatDatagram(t *testing.T, prefix [12]byte, writer rtps.EntityID, last uint64, count int32) []byte {
	t.Helper()

	beat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writer,
		FirstSequence: 1,
		LastSequence:  last,
		Count:         count,
	}
	sub := rtps.RawSubmessage{ID: rtps.SubmessageHeartbeat, Flags: rtps.FlagLittleEndian, Body: beat.Encode(true)}

	msg, err := rtps.EncodeMessage(rtps.DefaultHeader(prefix), []rtps.RawSubmessage{sub})
	if err != nil {
		t.Fatalf("encode heartbeat: %v", err)
	}

	return msg
}

// r3GapDatagram builds one SEDP GAP datagram skipping gapStart only.
func r3GapDatagram(t *testing.T, prefix [12]byte, writer rtps.EntityID, gapStart uint64) []byte {
	t.Helper()

	body := make([]byte, 28)
	copy(body[4:8], writer[:])
	// Sequence numbers ride high word first, each word in the
	// submessage endianness (see rtps seqNumberValue).
	putSeq := func(off int, seq uint64) {
		binary.LittleEndian.PutUint32(body[off:off+4], uint32(seq>>32))
		binary.LittleEndian.PutUint32(body[off+4:off+8], uint32(seq)) //nolint:gosec // G115: low word truncation is the layout
	}
	putSeq(8, gapStart)
	putSeq(16, gapStart)

	sub := rtps.RawSubmessage{ID: rtps.SubmessageGap, Flags: rtps.FlagLittleEndian, Body: body}

	msg, err := rtps.EncodeMessage(rtps.DefaultHeader(prefix), []rtps.RawSubmessage{sub})
	if err != nil {
		t.Fatalf("encode gap: %v", err)
	}

	return msg
}

// TestRound3BuiltinHeartbeatGapPoisonClamped pins item 2: spoofed
// builtin HEARTBEAT and GAP jumps clamp to the known writer high
// plus a window, so a legitimate heartbeat after the spoof is still
// accepted instead of stall-rejected as a replay.
func TestRound3BuiltinHeartbeatGapPoisonClamped(t *testing.T) {
	t.Parallel()

	local, err := NewLocalParticipant(0, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend := &Backend{local: local}

	var prefix [12]byte
	for i := range prefix {
		prefix[i] = 0xA1 + byte(i)
	}

	writer := rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Cyclone, 0xC2}

	var remote WriterGUID
	copy(remote[:12], prefix[:])
	copy(remote[12:16], writer[:])

	dispatch := func(msg []byte) {
		backend.dispatchRTPS(context.Background(), msg, make(chan []byte, 1), make(chan []byte, 1), make(chan dataItem, 1))
	}

	readBounds := func() (int32, uint64) {
		backend.mu.RLock()
		defer backend.mu.RUnlock()

		return backend.sedpHeartbeatCount[remote], backend.sedpHeartbeatLast[remote]
	}

	// Legit heartbeat seeds the known bounds.
	dispatch(r3HeartbeatDatagram(t, prefix, writer, 5, 1))

	count, last := readBounds()
	if count != 1 || last != 5 {
		t.Fatalf("seed bounds count=%d last=%d, want 1/5", count, last)
	}

	// Spoofed heartbeat claiming astronomical count and last clamps.
	dispatch(r3HeartbeatDatagram(t, prefix, writer, uint64(1)<<40, 1_000_000))

	count, last = readBounds()
	if count != 2 {
		t.Fatalf("spoof count bound = %d, want clamped 2", count)
	}
	if last != 5+sedpHeartbeatJumpWindow {
		t.Fatalf("spoof last bound = %d, want clamped %d", last, 5+sedpHeartbeatJumpWindow)
	}

	// Legit heartbeats recover: count 3 passes the replay gate (the
	// stored count advanced past it) instead of stalling forever.
	dispatch(r3HeartbeatDatagram(t, prefix, writer, 6, 2))
	dispatch(r3HeartbeatDatagram(t, prefix, writer, 7, 3))

	count, _ = readBounds()
	if count != 3 {
		t.Fatalf("legit recovery count bound = %d, want 3 (legit heartbeat accepted)", count)
	}

	// Spoofed GAP with no heartbeat bound caps at high plus the
	// no-bound repair window instead of teleporting tracking.
	gapWriter := rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Alt, 0xC2}

	var gapRemote WriterGUID
	copy(gapRemote[:12], prefix[:])
	copy(gapRemote[12:16], gapWriter[:])

	dispatch(r3GapDatagram(t, prefix, gapWriter, 4))
	backend.mu.RLock()
	high := backend.sedpHighSeq[gapRemote]
	backend.mu.RUnlock()
	if high != 4 {
		t.Fatalf("seed gap high = %d, want 4", high)
	}

	dispatch(r3GapDatagram(t, prefix, gapWriter, uint64(1)<<40))
	backend.mu.RLock()
	high = backend.sedpHighSeq[gapRemote]
	backend.mu.RUnlock()
	if high != 4+sedpGapNoBoundCap {
		t.Fatalf("spoof gap high = %d, want clamped %d", high, 4+sedpGapNoBoundCap)
	}

	// A legitimately-next GAP still advances.
	dispatch(r3GapDatagram(t, prefix, gapWriter, 4+sedpGapNoBoundCap+1))
	backend.mu.RLock()
	high = backend.sedpHighSeq[gapRemote]
	backend.mu.RUnlock()
	if high != 4+sedpGapNoBoundCap+1 {
		t.Fatalf("legit gap high = %d, want %d", high, 4+sedpGapNoBoundCap+1)
	}
}

// TestRound3SEDPIndexHeartbeatClamped pins the index mirror of
// item 2: after a legit heartbeat seeds the bound, a spoofed jumped
// heartbeat clamps in the standalone index too, and the next legit
// heartbeat still processes.
func TestRound3SEDPIndexHeartbeatClamped(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA1)

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xA1 + byte(i)
	}

	key := sedpWriterKey{prefix: prefix, writer: sedpPublicationsWriter}
	writer := rtps.EntityID(sedpPublicationsWriter[:])

	var rawPrefix [12]byte
	copy(rawPrefix[:], prefix[:])

	if err := idx.ingestSample(r3HeartbeatDatagram(t, rawPrefix, writer, 5, 1)); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}

	if err := idx.ingestSample(r3HeartbeatDatagram(t, rawPrefix, writer, uint64(1)<<40, 1_000_000)); err != nil {
		t.Fatalf("spoof ingest: %v", err)
	}

	idx.mu.Lock()
	count := idx.hbCount[key]
	last := idx.hbLast[key]
	idx.mu.Unlock()

	if count != 2 || last != 5+sedpHeartbeatJumpWindow {
		t.Fatalf("index spoof bounds count=%d last=%d, want clamped 2/%d", count, last, 5+sedpHeartbeatJumpWindow)
	}

	if err := idx.ingestSample(r3HeartbeatDatagram(t, rawPrefix, writer, 7, 3)); err != nil {
		t.Fatalf("legit ingest: %v", err)
	}

	idx.mu.Lock()
	count = idx.hbCount[key]
	idx.mu.Unlock()

	if count != 3 {
		t.Fatalf("index legit recovery count = %d, want 3 accepted", count)
	}
}

// TestRound3TamperedDatagramDoesNotBindHost pins item 3: a tampered
// or undecodable datagram claiming a victim prefix binds no source
// host, garbage pollutes neither table, and a legit datagram binds.
func TestRound3TamperedDatagramDoesNotBindHost(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0x9A
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	backend := mustGMACDispatchBackend(t, prefix, writer)
	spdpCh := make(chan []byte, 4)
	sedpCh := make(chan []byte, 4)
	dataCh := make(chan dataItem, 4)

	var victim GUIDPrefix
	copy(victim[:], prefix[:])

	// Tampered GMAC datagram claiming the victim prefix.
	tampered := gmacWrappedDataDatagram(t, prefix, writer, "legit-gmac", true)
	backend.handleDemuxDatagram(context.Background(), tampered, "192.0.2.99", spdpCh, sedpCh, dataCh)

	if hosts := backend.snapshotPeerHostsForPrefix(victim); len(hosts) != 0 {
		t.Fatalf("tampered datagram bound hosts %v, want none", hosts)
	}
	if hosts := backend.snapshotPeerHosts(); slices.Contains(hosts, "192.0.2.99") {
		t.Fatalf("tampered datagram polluted global hosts %v", hosts)
	}

	// Undecodable RTPS-looking garbage binds nothing either.
	garbage := append([]byte("RTPS"), make([]byte, 30)...)
	backend.handleDemuxDatagram(context.Background(), garbage, "192.0.2.98", spdpCh, sedpCh, dataCh)

	if hosts := backend.snapshotPeerHostsForPrefix(victim); len(hosts) != 0 {
		t.Fatalf("garbage bound hosts %v, want none", hosts)
	}
	if hosts := backend.snapshotPeerHosts(); slices.Contains(hosts, "192.0.2.98") {
		t.Fatalf("garbage polluted global hosts %v", hosts)
	}

	// Legit datagram binds its source host to its own prefix only.
	legit := gmacWrappedDataDatagram(t, prefix, writer, "legit-gmac", false)
	backend.handleDemuxDatagram(context.Background(), legit, "192.0.2.100", spdpCh, sedpCh, dataCh)

	hosts := backend.snapshotPeerHostsForPrefix(victim)
	if !slices.Contains(hosts, "192.0.2.100") {
		t.Fatalf("legit datagram hosts = %v, want 192.0.2.100 bound", hosts)
	}
}

// TestRound3GlobalHostsExcludedFromPrefixFanout pins that learned
// global hosts stay out of per-prefix fanout, and that the
// config-seeded legacy host stays out too for a prefix carrying no
// hint or discovery endpoint.
func TestRound3GlobalHostsExcludedFromPrefixFanout(t *testing.T) {
	t.Parallel()

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: "192.0.2.1"})

	backend.notePeerHost("198.51.100.7")

	var prefix GUIDPrefix
	prefix[0] = 0x77

	backend.notePeerHostForPrefix(prefix, "198.51.100.8")

	hosts := backend.unicastSendHostsForPrefix(prefix)
	if slices.Contains(hosts, "192.0.2.1") {
		t.Fatalf("prefix hosts = %v, config legacy 192.0.2.1 must stay out for a non-hint prefix", hosts)
	}
	if !slices.Contains(hosts, "198.51.100.8") {
		t.Fatalf("prefix hosts = %v, want bound 198.51.100.8", hosts)
	}
	if slices.Contains(hosts, "198.51.100.7") {
		t.Fatalf("prefix hosts = %v, learned-global host must be excluded", hosts)
	}

	// The global fanout still sees the learned host.
	if global := backend.unicastSendHosts(); !slices.Contains(global, "198.51.100.7") {
		t.Fatalf("global hosts = %v, want learned host retained", global)
	}
}

// TestRound3SecReplayFloodBoundedAndRekeyReuse pins item 4: a
// failed-open flood leaves the replay order bounded, and post-rekey
// revision-two packets reusing revision-one session/suffix open.
func TestRound3SecReplayFloodBoundedAndRekeyReuse(t *testing.T) {
	t.Parallel()

	var origin [16]byte
	origin[0] = 0x44

	r3ReplayFloodBounded(t, origin)
	r3RekeySameSuffixOpens(t, origin)
}

// r3ReplayFloodBounded checks a claim/release flood leaves no stale
// order entries behind.
func r3ReplayFloodBounded(t *testing.T, origin [16]byte) {
	t.Helper()

	backend := &Backend{}

	// Three live claims stay; a flood of claim/release pairs must
	// not accumulate stale order entries.
	keyFor := func(suffix uint64) secReplayKey {
		return secReplayKey{origin: origin, transformID: 7, revision: 1, session: 1, suffix: suffix}
	}

	for suffix := uint64(1); suffix <= 3; suffix++ {
		err := backend.claimSecNonce(keyFor(suffix))
		if err != nil {
			t.Fatalf("claim live %d: %v", suffix, err)
		}
	}

	for i := range 5000 {
		key := keyFor(uint64(1000 + i))
		err := backend.claimSecNonce(key)
		if err != nil {
			t.Fatalf("flood claim %d: %v", i, err)
		}
		backend.releaseSecNonce(key)
	}

	backend.secReplayMu.Lock()
	orderLen := len(backend.secReplayOrder)
	seenLen := len(backend.secReplaySeen)
	backend.secReplayMu.Unlock()

	if orderLen != 3 || seenLen != 3 {
		t.Fatalf("after flood order=%d seen=%d, want 3/3 bounded", orderLen, seenLen)
	}
}

// r3RekeySameSuffixOpens checks revision-two packets reuse
// revision-one session and suffix values after a rekey.
func r3RekeySameSuffixOpens(t *testing.T, origin [16]byte) {
	t.Helper()

	// Post-rekey reuse: rev1 packet session1/suffix3 opens, then a
	// rev2 packet with the same session and suffix opens too, and
	// its replay refuses.
	store := crypto.NewKeyStore()
	salt := bytes.Repeat([]byte{0x0d}, 32)
	oldKey := bytes.Repeat([]byte{0x31}, 32)
	newKey := bytes.Repeat([]byte{0x32}, 32)

	err := store.Store(crypto.MasterRecord{Sender: origin, KeyID: 7, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: oldKey, Session: 1})
	if err != nil {
		t.Fatalf("store rev1: %v", err)
	}
	err = store.Store(crypto.MasterRecord{Sender: origin, KeyID: 7, Revision: 2, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: newKey, Session: 1})
	if err != nil {
		t.Fatalf("store rev2: %v", err)
	}

	secBackend := &Backend{cryptoStore: store}
	inner := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: rtps.FlagLittleEndian, Body: []byte{0x09, 0x08}}
	framed, err := secFrameSubmessage(inner)
	if err != nil {
		t.Fatalf("frame submessage: %v", err)
	}

	openWith := func(master []byte) error {
		sessionKey := mustSECSessionKey(t, master, salt, 1)
		wrapped, wrapErr := secWrapSubmessageWithOrigin(secKindAES256GCM, 7, 1, 3, sessionKey, origin, framed)
		if wrapErr != nil {
			t.Fatalf("wrap: %v", wrapErr)
		}
		first, second, third, splitErr := secSplitTriple(wrapped)
		if splitErr != nil {
			t.Fatalf("split: %v", splitErr)
		}
		_, openErr := secBackend.openSecureTripleWithOrigin(first, second, third, origin)

		return openErr
	}

	if err := openWith(oldKey); err != nil {
		t.Fatalf("rev1 open: %v", err)
	}
	if err := openWith(newKey); err != nil {
		t.Fatalf("rev2 same-suffix open refused, want accepted post-rekey: %v", err)
	}
	if err := openWith(newKey); err == nil {
		t.Fatalf("rev2 replay second open succeeded, want refuse")
	}
}

// TestRound3SEDPDisposeWriterWindow pins item 5: a legit dispose
// after more than a window of interleaved sibling announces passes
// against the writer high, while a huge jump still refuses.
func TestRound3SEDPDisposeWriterWindow(t *testing.T) {
	t.Parallel()

	producer := mustSEDPIndexWithPrefix(t, 0xD5)
	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_r3win")
	body, flag := disposeBodyFor(t, ep)

	seed := func(t *testing.T) *SEDPIndex {
		t.Helper()

		idx := mustSEDPIndexWithPrefix(t, 0xD6)
		if err := idx.UpsertRemote(ep); err != nil {
			t.Fatalf("upsert victim: %v", err)
		}
		idx.sedpStoreSeq(ep.ID, 10)
		// Sibling announces pushed the shared writer stream to 2000.
		idx.sedpNoteWriterHigh(ep.ID.Prefix, body, flag, 2000)

		return idx
	}

	legit := seed(t)
	installed, _, err := legit.ingestDispose(ep.ID.Prefix, body, flag, 2001, 0, 1)
	if err != nil {
		t.Fatalf("legit dispose at writer high: %v", err)
	}
	if !installed || len(legit.RemoteEndpoints()) != 0 {
		t.Fatalf("legit dispose installed=%v remotes=%d, want removed", installed, len(legit.RemoteEndpoints()))
	}

	poisoned := seed(t)
	huge := uint64(2000) + sedpDisposeSeqWindow + 1000
	_, _, err = poisoned.ingestDispose(ep.ID.Prefix, body, flag, huge, 0, 1)
	if err == nil {
		t.Fatalf("huge dispose succeeded, want window refuse")
	}
	if len(poisoned.RemoteEndpoints()) != 1 {
		t.Fatalf("huge dispose removed victim, want retained")
	}
}

// TestRound3SPDPFarDisposeRefused pins the SPDP mirror of item 5: a
// far-jump dispose plants no tombstone and the next legit alive and
// dispose still work.
func TestRound3SPDPFarDisposeRefused(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	guid := testGUID(0x69)
	base := time.Unix(24000, 0).UTC()

	alive, err := MarshalAlivePacket(guid, 0, 10, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}
	if err := table.HandlePacket(alive, base); err != nil {
		t.Fatalf("handle alive: %v", err)
	}

	farDispose, err := MarshalDisposePacket(guid, 0, 10+spdpDisposeSeqWindow+1000)
	if err != nil {
		t.Fatalf("marshal far dispose: %v", err)
	}
	if err := table.HandlePacket(farDispose, base); err == nil {
		t.Fatalf("far dispose accepted, want refuse")
	}
	if table.Len() != 1 {
		t.Fatalf("far dispose removed entry, want retained")
	}
	if _, seen := table.TombstoneSeq(guid.Prefix); seen {
		t.Fatalf("far dispose planted tombstone, want none")
	}

	nextAlive, err := MarshalAlivePacket(guid, 0, 11, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal next alive: %v", err)
	}
	if err := table.HandlePacket(nextAlive, base); err != nil {
		t.Fatalf("legit next alive after far dispose: %v", err)
	}

	legitDispose, err := MarshalDisposePacket(guid, 0, 12)
	if err != nil {
		t.Fatalf("marshal legit dispose: %v", err)
	}
	if err := table.HandlePacket(legitDispose, base); err != nil {
		t.Fatalf("legit dispose: %v", err)
	}
	if table.Len() != 0 {
		t.Fatalf("legit dispose kept entry, want removed")
	}
}

// TestRound3FragCompletionParity pins item 6 frag parity: completing
// a DATA_FRAG feeds ownership and records the partition route key,
// like plain DATA.
func TestRound3FragCompletionParity(t *testing.T) {
	t.Parallel()

	producer := mustSEDPIndexWithPrefix(t, 0x52)
	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_fragown")
	ep.Partitions = []string{"A"}
	ep.OwnershipStrength = 99
	ep.HasOwnershipStrength = true
	ep.RxOWire = &WireQoS{OwnershipKind: writerQoSOwnershipExclusive, OwnershipStrength: 99}

	idx := mustSEDPIndexWithPrefix(t, 0x53)
	if err := idx.UpsertRemote(ep); err != nil {
		t.Fatalf("upsert writer: %v", err)
	}

	var guid WriterGUID
	copy(guid[:12], ep.ID.Prefix[:])
	copy(guid[12:16], ep.ID.Entity[:])

	// buildFragMessage stamps the builder local prefix into the
	// header, so the builder local must carry the endpoint prefix.
	builderLocal, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix(ep.ID.Prefix[:]))
	if err != nil {
		t.Fatalf("builder local: %v", err)
	}
	builder := &Backend{local: builderLocal}
	payload := []byte("frag-owned-payload")
	msg, err := builder.buildFragMessage(guid, 3, 1, 1, uint16(len(payload)), uint32(len(payload)), payload) //nolint:gosec // G115: test sizes fit
	if err != nil {
		t.Fatalf("build frag: %v", err)
	}

	header, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		t.Fatalf("decode frag: %v", err)
	}

	var fragSub rtps.RawSubmessage
	for _, sub := range subs {
		if sub.ID == rtps.SubmessageDataFrag {
			fragSub = sub
		}
	}

	backend := &Backend{
		fragReasm: newFragReassembler(nil),
		receiver:  NewDataReceiver(),
		sedp:      idx,
	}
	dataCh := make(chan dataItem, 4)

	handled := backend.handleDataFrag(context.Background(), header, fragSub, dataCh)
	if !handled {
		t.Fatalf("frag handled=false, want true")
	}
	if len(dataCh) != 1 {
		t.Fatalf("frag queued %d, want 1", len(dataCh))
	}

	st := backend.receiver.readerStateFor().ownership
	st.mu.Lock()
	strength := st.strength[guid]
	kind := st.writerKinds[guid]
	st.mu.Unlock()

	if strength != 99 {
		t.Fatalf("frag completion ownership strength = %d, want 99 fed", strength)
	}
	if kind != OwnershipExclusive {
		t.Fatalf("frag completion ownership kind = %v, want exclusive fed", kind)
	}

	backend.mu.RLock()
	_, routed := backend.partitionRouteKeys[guid]
	backend.mu.RUnlock()
	if !routed {
		t.Fatalf("frag completion recorded no partition route key, want rekey parity")
	}
}

// TestRound3SEDPTopicsSecureGate pins item 6 topics parity: in
// secure mode Topics install and removal refuse for an
// unauthenticated announcer, while tolerance mode installs/removes.
func TestRound3SEDPTopicsSecureGate(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0x5A + byte(i)
	}

	topic := SEDPTopic{DDSTopic: "rt/chatter", TypeDDS: "std_msgs::msg::dds_::String_"}

	raw, err := SerializeSEDPTopicsDATA(prefix, topic)
	if err != nil {
		t.Fatalf("serialize topics: %v", err)
	}

	// Secure install refuses.
	secured := mustSEDPIndexWithPrefix(t, 0x5B)
	secured.SetSecuritySuite(enabledTestSuite(t))
	if err := secured.ingestSample(raw); err != nil {
		t.Fatalf("secure topics ingest: %v", err)
	}
	if got := len(secured.RemoteTopics()); got != 0 {
		t.Fatalf("secure topics installed %d, want 0", got)
	}

	// Tolerance install passes.
	tolerant := mustSEDPIndexWithPrefix(t, 0x5C)
	if err := tolerant.ingestSample(raw); err != nil {
		t.Fatalf("tolerance topics ingest: %v", err)
	}
	if got := len(tolerant.RemoteTopics()); got != 1 {
		t.Fatalf("tolerance topics = %d, want 1", got)
	}

	// Removal: key-flagged topics datagram removes in tolerance
	// mode but not under the secure gate.
	removeRaw := append([]byte(nil), raw...)
	removeRaw[sedpRTPSHeaderLen+1] |= sedpFlagKeyPresent

	secured.installRemoteTopic(topic)
	if err := secured.ingestSample(removeRaw); err != nil {
		t.Fatalf("secure topics removal ingest: %v", err)
	}
	if got := len(secured.RemoteTopics()); got != 1 {
		t.Fatalf("secure topics removal left %d, want 1 retained", got)
	}

	if err := tolerant.ingestSample(removeRaw); err != nil {
		t.Fatalf("tolerance topics removal ingest: %v", err)
	}
	if got := len(tolerant.RemoteTopics()); got != 0 {
		t.Fatalf("tolerance topics removal left %d, want 0", got)
	}
}

// r3IdentityMaterial generates a cert/key/manager triple for install tests.
func r3IdentityMaterial(t *testing.T) ([]byte, []byte, *auth.Manager, [12]byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(8),
		Subject:      pkix.Name{CommonName: "install-peer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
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

	prefix, err := auth.AdjustedGUIDPrefix(cert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	return der, privDER, manager, prefix
}

// r3AssertSecureAnnounce announces from local and checks tokens.
func r3AssertSecureAnnounce(t *testing.T, local *LocalParticipant) {
	t.Helper()

	sender := &fakeSender{}
	err := local.Announce(context.Background(), sender)
	if err != nil {
		t.Fatalf("secure announce: %v", err)
	}
	if sender.count() != 1 {
		t.Fatalf("announce payloads = %d, want 1", sender.count())
	}

	ann, err := ParseAnnouncement(sender.payloads[0])
	if err != nil {
		t.Fatalf("parse secure announce: %v", err)
	}
	if !ann.Security.IdentityTokenPresent || !ann.Security.PermissionsTokenPresent {
		t.Fatalf("announce tokens id=%v perm=%v, want both present", ann.Security.IdentityTokenPresent, ann.Security.PermissionsTokenPresent)
	}
}

// TestRound3InstallThenJoinArmsAnnounce pins item 7: identity
// installed before Join arms the local participant created at Join,
// and identity installed after Join with a matching prefix arms the
// live local participant.
func TestRound3InstallThenJoinArmsAnnounce(t *testing.T) {
	t.Parallel()

	der, privDER, manager, prefix := r3IdentityMaterial(t)

	backend := &Backend{handshake: manager}

	err := backend.InstallSecureIdentity(der, []byte("perms"), privDER, "TestCA")
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix(prefix))
	if err != nil {
		t.Fatalf("local with prefix: %v", err)
	}

	// This is the Join step installLiveLocked performs under b.mu.
	backend.mu.Lock()
	backend.applySecureIdentityToLocalLocked(local)
	backend.mu.Unlock()

	r3AssertSecureAnnounce(t, local)

	// Install after the local participant exists (matching prefix)
	// arms it directly.
	der2, privDER2, manager2, prefix2 := r3IdentityMaterial(t)

	backend2 := &Backend{handshake: manager2}
	local2, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix(prefix2))
	if err != nil {
		t.Fatalf("local2 with prefix: %v", err)
	}

	backend2.mu.Lock()
	backend2.local = local2
	backend2.mu.Unlock()

	err = backend2.InstallSecureIdentity(der2, []byte("perms"), privDER2, "TestCA")
	if err != nil {
		t.Fatalf("install after local: %v", err)
	}

	r3AssertSecureAnnounce(t, local2)
}

// TestRound3InstallThenRealJoinArmsAnnounce pins item 7 end to end
// over a real JoinDiscovery: the joined local participant announces
// with secure tokens present.
func TestRound3InstallThenRealJoinArmsAnnounce(t *testing.T) {
	der, privDER, manager, _ := r3IdentityMaterial(t)

	backend := newTestBackend(t, PeerConfig{DomainID: 0, PeerAddress: DefaultPeerAddress})
	backend.handshake = manager

	err := backend.InstallSecureIdentity(der, []byte("perms"), privDER, "TestCA")
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "r3-join"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	backend.mu.RLock()
	local := backend.local
	backend.mu.RUnlock()

	if local == nil {
		t.Fatalf("joined local is nil, want participant")
	}

	r3AssertSecureAnnounce(t, local)
}
