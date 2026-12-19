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
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
)

// srtpsStore installs a participant master key for one prefix.
//
// The wire kind drives seal and open; the store record kind only
// passes keystore validation, matching mustGMACDispatchBackend.
func srtpsStore(t *testing.T, prefix [12]byte) *crypto.KeyStore {
	t.Helper()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	header := rtps.DefaultHeader(prefix)
	origin := participantOriginForHeader(header)

	store := crypto.NewKeyStore()
	err := store.Store(crypto.MasterRecord{
		Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM,
		Salt: salt, SenderKey: key, Session: 1,
	})
	if err != nil {
		t.Fatalf("store participant master: %v", err)
	}

	return store
}

// srtpsDataDatagram builds one plain DATA datagram for plus wrap tests.
func srtpsDataDatagram(t *testing.T, prefix [12]byte, writer rtps.EntityID, payload string) []byte {
	t.Helper()

	dataSub, err := rtps.Data{
		WriterID:       writer,
		SequenceNumber: 7,
		Payload:        []byte(payload),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}

	msg, err := rtps.EncodeMessage(rtps.DefaultHeader(prefix), []rtps.RawSubmessage{dataSub})
	if err != nil {
		t.Fatalf("encode datagram: %v", err)
	}

	return msg
}

// srtpsWrapDatagram seals a plain datagram region under SRTPS for dispatch tests.
//
// It mirrors the egress choke output: plain header plus the SRTPS
// region from secWrapSRTPSMessage under the participant origin.
func srtpsWrapDatagram(t *testing.T, plain []byte, kind uint32, suffix uint64, tamper bool) []byte {
	t.Helper()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	header, _, err := rtps.DecodeMessage(plain, nil)
	if err != nil {
		t.Fatalf("decode plain: %v", err)
	}

	origin := participantOriginForHeader(header)
	sessionKey := mustSECSessionKey(t, key, salt, 1)

	region, err := secWrapSRTPSMessage(kind, 1, 1, suffix, sessionKey, origin, plain[rtps.HeaderSize:])
	if err != nil {
		t.Fatalf("wrap srtps: %v", err)
	}

	hdr := header.Encode()
	out := append(append([]byte(nil), hdr[:]...), region...)

	if tamper {
		out[len(out)-5] ^= 0xFF
	}

	return out
}

// TestDispatchSRTPSRoundtrip pins SRTPS dispatch delivery plus tamper and replay drops.
//
// A legitimately wrapped DATA datagram delivers its payload through
// dispatchRTPS; a tampered wrap drops whole, and a second delivery
// of the same wrap refuses as a replay without queueing again.
func TestDispatchSRTPSRoundtrip(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0xA1
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	plain := srtpsDataDatagram(t, prefix, writer, "srtps-legit")

	for _, kind := range []uint32{secKindAES256GMAC, secKindAES256GCM} {
		backend := &Backend{cryptoStore: srtpsStore(t, prefix)}
		dataCh := make(chan dataItem, 4)

		msg := srtpsWrapDatagram(t, plain, kind, 1, false)
		backend.dispatchRTPS(context.Background(), msg, backend.spdpCh, backend.sedpCh, dataCh)

		if len(dataCh) != 1 {
			t.Fatalf("kind %d legit SRTPS queued %d, want 1", kind, len(dataCh))
		}

		item := <-dataCh
		if string(item.payload) != "srtps-legit" {
			t.Fatalf("kind %d payload = %q, want srtps-legit", kind, item.payload)
		}

		backend.dispatchRTPS(context.Background(), msg, backend.spdpCh, backend.sedpCh, dataCh)
		if len(dataCh) != 0 {
			t.Fatalf("kind %d replay SRTPS queued %d, want drop", kind, len(dataCh))
		}

		tamperedBackend := &Backend{cryptoStore: srtpsStore(t, prefix)}
		tamperedCh := make(chan dataItem, 4)
		tamperedMsg := srtpsWrapDatagram(t, plain, kind, 2, true)
		tamperedBackend.dispatchRTPS(context.Background(), tamperedMsg, tamperedBackend.spdpCh, tamperedBackend.sedpCh, tamperedCh)
		if len(tamperedCh) != 0 {
			t.Fatalf("kind %d tampered SRTPS queued %d, want drop whole datagram", kind, len(tamperedCh))
		}
	}
}

// TestDispatchSRTPSDoubleProtection pins SRTPS around a per-submessage SEC triple.
//
// The receiver unwraps SRTPS first, then resolves the inner GMAC
// triple, so a datagram sealed at both scopes still delivers.
func TestDispatchSRTPSDoubleProtection(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0xA2
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	var writerOrigin [16]byte
	copy(writerOrigin[:12], prefix[:])
	copy(writerOrigin[12:16], writer[:])

	store := srtpsStore(t, prefix)
	err := store.Store(crypto.MasterRecord{
		Sender: writerOrigin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM,
		Salt: salt, SenderKey: key, Session: 1,
	})
	if err != nil {
		t.Fatalf("store writer master: %v", err)
	}

	backend := &Backend{cryptoStore: store}

	plain := srtpsDataDatagram(t, prefix, writer, "double-sealed")
	_, subs, err := rtps.DecodeMessage(plain, nil)
	if err != nil {
		t.Fatalf("decode plain: %v", err)
	}

	framed, err := secFrameSubmessage(subs[0])
	if err != nil {
		t.Fatalf("frame inner: %v", err)
	}

	sessionKey := mustSECSessionKey(t, key, salt, 1)

	tripleRegion, err := secWrapSubmessageWithOrigin(secKindAES256GMAC, 1, 1, 1, sessionKey, writerOrigin, framed)
	if err != nil {
		t.Fatalf("wrap triple: %v", err)
	}

	header := rtps.DefaultHeader(prefix)
	origin := participantOriginForHeader(header)

	srtpsRegion, err := secWrapSRTPSMessage(secKindAES256GMAC, 1, 1, 1, sessionKey, origin, tripleRegion)
	if err != nil {
		t.Fatalf("wrap srtps: %v", err)
	}

	hdr := header.Encode()
	msg := append(append([]byte(nil), hdr[:]...), srtpsRegion...)

	dataCh := make(chan dataItem, 4)
	backend.dispatchRTPS(context.Background(), msg, backend.spdpCh, backend.sedpCh, dataCh)

	if len(dataCh) != 1 {
		t.Fatalf("double-protected SRTPS queued %d, want 1", len(dataCh))
	}

	item := <-dataCh
	if string(item.payload) != "double-sealed" {
		t.Fatalf("payload = %q, want double-sealed", item.payload)
	}
}

// srtpsCA generates one self-signed ECDSA CA for egress suite fixtures.
func srtpsCA(t *testing.T, cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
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

	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// srtpsLeaf generates one leaf chained to ca, returning cert and key PEM.
func srtpsLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, serial int64) ([]byte, []byte) {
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

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// srtpsWrite writes one fixture file and returns its path.
func srtpsWrite(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)

	err := os.WriteFile(path, content, 0o600)
	if err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}

	return path
}

// srtpsPermissions returns grants for local plus peer.
func srtpsPermissions() []byte {
	before := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	after := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	grant := func(name, subject string) string {
		return `<grant name="` + name + `"><subject_name>` + subject + `</subject_name>` +
			`<validity><not_before>` + before + `</not_before><not_after>` + after + `</not_after></validity>` +
			`<allow_rule><domains><id>0</id></domains><topics><topic>rt/chatter</topic></topics></allow_rule>` +
			`</grant>`
	}

	return []byte(`<permissions>` + grant("local", "CN=local") + grant("peer", "CN=peer") + `</permissions>`)
}

// srtpsEgressSuite builds a verified suite whose domain rule carries rtpsKind.
//
// One CA signs governance and permissions; the local leaf chains to it.
func srtpsEgressSuite(t *testing.T, rtpsKind string) *ddssecurity.Suite {
	t.Helper()

	suite, _ := srtpsEgressSuiteWithPeer(t, rtpsKind)

	return suite
}

// srtpsEgressSuiteWithPeer is srtpsEgressSuite plus the peer leaf PEM
// chained to the same CA, for tests that authenticate a peer prefix
// against the suite before exercising per-peer egress.
func srtpsEgressSuiteWithPeer(t *testing.T, rtpsKind string) (*ddssecurity.Suite, []byte) {
	t.Helper()

	ca, caKey, caPEM := srtpsCA(t, "srtps-ca", 41)
	localPEM, localKeyPEM := srtpsLeaf(t, ca, caKey, "local", 4101)
	peerPEM, _ := srtpsLeaf(t, ca, caKey, "peer", 4102)

	rule := `<domain_rule><domains><id>0</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>` + rtpsKind + `</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>rt/chatter</topic_expression>` +
		`<enable_discovery_protection>true</enable_discovery_protection>` +
		`<enable_liveliness_protection>true</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>NONE</metadata_protection_kind>` +
		`<data_protection_kind>NONE</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule>`

	governance := []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)

	govSigned, err := access.SignEnvelope(governance, ca, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(srtpsPermissions(), ca, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	dir := t.TempDir()
	caPath := srtpsWrite(t, dir, "ca.pem", caPEM)

	suite, err := ddssecurity.NewSuite(ddssecurity.SuiteConfig{
		Enabled:                 true,
		IdentityCertificatePath: srtpsWrite(t, dir, "cert.pem", localPEM),
		IdentityPrivateKeyPath:  srtpsWrite(t, dir, "key.pem", localKeyPEM),
		IdentityCAPath:          caPath,
		PermissionsCAPath:       caPath,
		GovernancePath:          srtpsWrite(t, dir, "governance.xml", govSigned),
		PermissionsDocumentPath: srtpsWrite(t, dir, "permissions.xml", permsSigned),
	})
	if err != nil {
		t.Fatalf("new srtps suite: %v", err)
	}

	return suite, peerPEM
}

// TestWrapSRTPSForEgress pins the egress choke decision per RTPS protection.
//
// ENCRYPT and SIGN_WITH_ORIGIN seal at the choke and deliver through
// a fresh receiver, and an already wrapped datagram never
// double-wraps.
func TestWrapSRTPSForEgress(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0xA3
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	plain := srtpsDataDatagram(t, prefix, writer, "egress-secret")

	for _, rtpsKind := range []string{access.ProtectionEncrypt, access.ProtectionSignWithOrigin} {
		srtpsEgressRoundtripKind(t, prefix, plain, rtpsKind)
	}
}

// srtpsEgressRoundtripKind seals one plain datagram under one RTPS kind and delivers it.
func srtpsEgressRoundtripKind(t *testing.T, prefix [12]byte, plain []byte, rtpsKind string) {
	t.Helper()

	backend := &Backend{
		secSuite:    srtpsEgressSuite(t, rtpsKind),
		cryptoStore: srtpsStore(t, prefix),
	}

	wrapped, err := backend.wrapSRTPSForEgress(plain)
	if err != nil {
		t.Fatalf("%s wrap: %v", rtpsKind, err)
	}

	if bytes.Equal(wrapped, plain) {
		t.Fatalf("%s egress left datagram plain, want SRTPS wrap", rtpsKind)
	}

	_, subs, decErr := rtps.DecodeMessage(wrapped, nil)
	if decErr != nil {
		t.Fatalf("%s decode wrapped: %v", rtpsKind, decErr)
	}

	if !secIsSRTPSWrapped(subs) {
		t.Fatalf("%s wrapped subs lack SRTPS framing", rtpsKind)
	}

	if rtpsKind == access.ProtectionEncrypt && bytes.Contains(wrapped, []byte("egress-secret")) {
		t.Fatalf("ENCRYPT egress leaked payload plaintext")
	}

	again, err := backend.wrapSRTPSForEgress(wrapped)
	if err != nil {
		t.Fatalf("%s rew wrap: %v", rtpsKind, err)
	}

	if !bytes.Equal(again, wrapped) {
		t.Fatalf("%s double-wrapped at choke, want idempotent skip", rtpsKind)
	}

	receiver := &Backend{cryptoStore: srtpsStore(t, prefix)}
	dataCh := make(chan dataItem, 4)
	receiver.dispatchRTPS(context.Background(), wrapped, receiver.spdpCh, receiver.sedpCh, dataCh)

	if len(dataCh) != 1 {
		t.Fatalf("%s receiver queued %d, want 1", rtpsKind, len(dataCh))
	}

	item := <-dataCh
	if string(item.payload) != "egress-secret" {
		t.Fatalf("%s payload = %q, want egress-secret", rtpsKind, item.payload)
	}
}

// TestWrapSRTPSForEgressExemptions pins NONE, keyless, and bootstrap choke outcomes.
//
// NONE stays byte-identical, ENCRYPT without keys fails closed, and
// a bootstrap SPDP alive stays plain.
func TestWrapSRTPSForEgressExemptions(t *testing.T) {
	t.Parallel()

	var prefix [12]byte
	prefix[0] = 0xA3
	writer := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	plain := srtpsDataDatagram(t, prefix, writer, "egress-secret")

	noneBackend := &Backend{
		secSuite:    srtpsEgressSuite(t, access.ProtectionNone),
		cryptoStore: srtpsStore(t, prefix),
	}

	unchanged, err := noneBackend.wrapSRTPSForEgress(plain)
	if err != nil {
		t.Fatalf("NONE wrap: %v", err)
	}

	if !bytes.Equal(unchanged, plain) {
		t.Fatalf("NONE egress altered datagram, want byte-identical plain")
	}

	keyless := &Backend{
		secSuite:    srtpsEgressSuite(t, access.ProtectionEncrypt),
		cryptoStore: crypto.NewKeyStore(),
	}

	if _, err := keyless.wrapSRTPSForEgress(plain); err == nil {
		t.Fatalf("ENCRYPT egress without keys passed, want fail-closed error")
	}

	var guid GUID
	copy(guid.Prefix[:], prefix[:])
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacket(guid, 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	encryptBackend := &Backend{
		secSuite:    srtpsEgressSuite(t, access.ProtectionEncrypt),
		cryptoStore: srtpsStore(t, prefix),
	}

	exempt, err := encryptBackend.wrapSRTPSForEgress(alive)
	if err != nil {
		t.Fatalf("bootstrap alive wrap: %v", err)
	}

	if !bytes.Equal(exempt, alive) {
		t.Fatalf("bootstrap SPDP alive wrapped at choke, want plain exemption")
	}
}

// TestEvictParticipantRemovesCryptoKeys pins key eviction on writer and participant removal.
//
// Writer eviction drops only that writer GUID16 entry; participant
// eviction drops every revision of the participant key; another
// peer stays untouched, and replay claims reset with the keys.
func TestEvictParticipantRemovesCryptoKeys(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x0c}, 32)
	salt := bytes.Repeat([]byte{0x0d}, 32)

	var prefix [12]byte
	prefix[0] = 0xB1

	writerEntity := rtps.EntityID{0x00, 0x00, 0x02, 0x03}

	var writerGUID WriterGUID
	copy(writerGUID[:12], prefix[:])
	copy(writerGUID[12:16], writerEntity[:])

	var writerOrigin [16]byte
	copy(writerOrigin[:], writerGUID[:])

	header := rtps.DefaultHeader(prefix)
	participantOrigin := participantOriginForHeader(header)

	var otherPrefix [12]byte
	otherPrefix[0] = 0xB2

	var otherOrigin [16]byte
	copy(otherOrigin[:12], otherPrefix[:])
	copy(otherOrigin[12:16], writerEntity[:])

	store := crypto.NewKeyStore()

	for _, rec := range []crypto.MasterRecord{
		{Sender: participantOrigin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: key, Session: 1},
		{Sender: participantOrigin, KeyID: 1, Revision: 2, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: key, Session: 1},
		{Sender: writerOrigin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: key, Session: 1},
		{Sender: otherOrigin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM, Salt: salt, SenderKey: key, Session: 1},
	} {
		if err := store.Store(rec); err != nil {
			t.Fatalf("store master: %v", err)
		}
	}

	backend := &Backend{cryptoStore: store}

	replayKey := secReplayKey{origin: writerOrigin, transformID: 1, revision: 1, session: 1, suffix: 9}
	if err := backend.claimSecNonce(replayKey); err != nil {
		t.Fatalf("claim nonce: %v", err)
	}

	backend.evictWriter(writerGUID)

	if _, err := store.Lookup(writerOrigin, 1, 1); err == nil {
		t.Fatalf("writer key survived evictWriter")
	}

	if _, err := store.Lookup(participantOrigin, 1, 1); err != nil {
		t.Fatalf("participant key dropped by writer evict: %v", err)
	}

	if err := backend.claimSecNonce(replayKey); err != nil {
		t.Fatalf("replay claim after writer evict: %v, want reset", err)
	}

	backend.evictParticipant(GUIDPrefix(prefix))

	if _, err := store.Lookup(participantOrigin, 1, 1); err == nil {
		t.Fatalf("participant revision 1 survived evictParticipant")
	}

	if _, err := store.Lookup(participantOrigin, 1, 2); err == nil {
		t.Fatalf("participant revision 2 survived evictParticipant")
	}

	if _, err := store.Lookup(otherOrigin, 1, 1); err != nil {
		t.Fatalf("other peer key dropped by eviction: %v", err)
	}
}

// TestSPDPRouteCopiesSRTPSWrapped pins per-recipient SPDP egress:
// under RTPS SIGN governance the unicast route copy to an
// authenticated peer arrives SRTPS-wrapped, the route copy to an
// unauthenticated peer stays plain bootstrap, and an authenticated
// copy without local keys skips fail-closed instead of going plain.
//
//nolint:gocognit,cyclop // socket setup plus auth state plus wire asserts share one live flow by design
func TestSPDPRouteCopiesSRTPSWrapped(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips live UDP SPDP send")
	}

	clearBackendEnv(t)

	suite, peerPEM := srtpsEgressSuiteWithPeer(t, access.ProtectionSign)

	backend, err := NewBackendWithClock(PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
	}, SystemClock())
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	// Park the announce loops so only the explicit Send below talks.
	backend.spdpInterval = time.Hour
	backend.sedpInterval = time.Hour

	err = backend.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "spdp-srtps"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	localPrefix := hsLocalPrefix(t, backend)

	var localArr [12]byte
	copy(localArr[:], localPrefix[:])

	backend.SetSecuritySuite(suite, nil, srtpsStore(t, localArr))

	// GUID-form identities must equal the certificate prefix, so the
	// authenticated route prefix derives from the peer leaf.
	peerCert, err := auth.ParseCertificatePEM(peerPEM)
	if err != nil {
		t.Fatalf("parse peer cert: %v", err)
	}

	peerPrefix, err := auth.AdjustedGUIDPrefix(peerCert)
	if err != nil {
		t.Fatalf("peer adjusted prefix: %v", err)
	}

	var authPrefix GUIDPrefix
	copy(authPrefix[:], peerPrefix[:])

	unauthPrefix := GUIDPrefix{0xC2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B}

	err = suite.AuthenticatePeer(hex.EncodeToString(authPrefix[:]), peerPEM)
	if err != nil {
		t.Fatalf("authenticate route peer: %v", err)
	}

	authConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen auth socket: %v", err)
	}

	defer func() {
		err := authConn.Close()
		if err != nil {
			t.Errorf("close auth socket: %v", err)
		}
	}()

	unauthConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen unauth socket: %v", err)
	}

	defer func() {
		err := unauthConn.Close()
		if err != nil {
			t.Errorf("close unauth socket: %v", err)
		}
	}()

	authAddr, ok := authConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("auth socket local addr has type %T, want *net.UDPAddr", authConn.LocalAddr())
	}

	unauthAddr, ok := unauthConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unauth socket local addr has type %T, want *net.UDPAddr", unauthConn.LocalAddr())
	}

	authPort := authAddr.Port
	unauthPort := unauthAddr.Port

	backend.mu.Lock()
	backend.routes[authPrefix] = []int{authPort}
	backend.routes[unauthPrefix] = []int{unauthPort}
	backend.mu.Unlock()

	var guid GUID
	copy(guid.Prefix[:], localArr[:])
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacket(guid, 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	sender := &spdpSender{backend: backend}

	err = sender.Send(context.Background(), alive)
	if err != nil {
		t.Fatalf("spdp send: %v", err)
	}

	readDatagram := func(conn *net.UDPConn, name string) []byte {
		t.Helper()

		err := conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatalf("%s set deadline: %v", name, err)
		}

		buf := make([]byte, 65536)

		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("%s read route copy: %v", name, err)
		}

		return append([]byte(nil), buf[:n]...)
	}

	authBytes := readDatagram(authConn, "auth")

	_, authSubs, err := rtps.DecodeMessage(authBytes, nil)
	if err != nil {
		t.Fatalf("decode auth route copy: %v", err)
	}

	if !secIsSRTPSWrapped(authSubs) {
		t.Fatalf("authenticated route copy not SRTPS-wrapped")
	}

	unauthBytes := readDatagram(unauthConn, "unauth")

	_, unauthSubs, err := rtps.DecodeMessage(unauthBytes, nil)
	if err != nil {
		t.Fatalf("decode unauth route copy: %v", err)
	}

	if secIsSRTPSWrapped(unauthSubs) {
		t.Fatalf("unauthenticated route copy SRTPS-wrapped, want plain bootstrap")
	}

	if !isBootstrapSPDPDatagram(unauthSubs) {
		t.Fatalf("unauthenticated route copy is not a plain SPDP alive")
	}

	// Keyless authenticated copies skip fail-closed, never plain.
	backend.mu.Lock()
	backend.cryptoStore = crypto.NewKeyStore()
	backend.mu.Unlock()

	_, skip := backend.spdpRoutePayload(authPrefix, alive, access.ProtectionSign)
	if !skip {
		t.Fatalf("keyless authenticated route copy not skipped, want fail-closed skip")
	}
}
