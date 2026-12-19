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
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
)

// s6Governance returns signed-testing governance for one domain:
// participant protections per arguments, topic "*" data protection SIGN.
func s6Governance(domainID uint32, livelinessProt, rtpsProt string) []byte {
	return []byte(`<dds><domain_access_rules><domain_rule>` +
		`<domains><id>` + itoaDomain(domainID) + `</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>` + livelinessProt + `</liveliness_protection_kind>` +
		`<rtps_protection_kind>` + rtpsProt + `</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>*</topic_expression>` +
		`<enable_discovery_protection>true</enable_discovery_protection>` +
		`<enable_liveliness_protection>true</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>NONE</metadata_protection_kind>` +
		`<data_protection_kind>SIGN</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>`)
}

// itoaDomain renders a domain id for governance and permissions XML.
func itoaDomain(domainID uint32) string {
	if domainID == 0 {
		return "0"
	}

	digits := ""
	for domainID > 0 {
		digits = string(rune('0'+domainID%10)) + digits
		domainID /= 10
	}

	return digits
}

// s6Permissions returns grants for the local subject in one domain.
func s6Permissions(domainID uint32) []byte {
	before := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	after := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	domain := itoaDomain(domainID)

	grant := func(name, subject string) string {
		return `<grant name="` + name + `"><subject_name>` + subject + `</subject_name>` +
			`<validity><not_before>` + before + `</not_before><not_after>` + after + `</not_after></validity>` +
			`<allow_rule><domains><id>` + domain + `</id></domains><topics><topic>*</topic></topics></allow_rule>` +
			`</grant>`
	}

	return []byte(`<permissions>` + grant("local", "CN=local") + grant("sender", "CN=sender") + `</permissions>`)
}

// s6Fixture bundles verified SIGN governance suites plus hand-installed
// key records for one sender writer, no handshake involved.
type s6Fixture struct {
	senderSuite   *ddssecurity.Suite
	receiverSuite *ddssecurity.Suite
	senderPrefix  [12]byte
	senderCertDER []byte
	senderCertPEM []byte
	senderPrivDER []byte
	writerGUID    WriterGUID
	endpoint      SEDPEndpoint
	senderLocal   *LocalParticipant
	receiverLocal *LocalParticipant
	senderIndex   *SEDPIndex
	receiverIndex *SEDPIndex
}

// s6SenderLeaf builds a CA-signed sender certificate plus private key DER.
func s6SenderLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) ([]byte, []byte, []byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(21),
		Subject:               pkix.Name{CommonName: "sender"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create sender cert: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal sender key: %v", err)
	}

	return der, certPEM, privDER
}

// s6Store returns a key store holding one master record for origin.
func s6Store(t *testing.T, origin [16]byte) *crypto.KeyStore {
	t.Helper()

	store := crypto.NewKeyStore()
	err := store.Store(crypto.MasterRecord{
		Sender:    origin,
		KeyID:     1,
		Revision:  1,
		Kind:      crypto.TransformAES256GCM,
		Salt:      bytes.Repeat([]byte{0x43}, 32),
		SenderKey: bytes.Repeat([]byte{0x42}, 32),
		Session:   1,
	})
	if err != nil {
		t.Fatalf("store master: %v", err)
	}

	return store
}

// s6NewFixture builds sender plus receiver suites with verified
// governance, pre-binds the receiver to the sender certificate, declares
// the sender writer, and installs the remote writer on the receiver.
func s6NewFixture(t *testing.T, domainID uint32, livelinessProt, rtpsProt string) *s6Fixture {
	t.Helper()

	ca, caKey, caPEM := r3CA(t, "s6-ca")
	_, localPEM := r3Leaf(t, ca, caKey, "local", 20)
	senderDER, senderPEM, senderPrivDER := s6SenderLeaf(t, ca, caKey)

	senderCert, err := x509.ParseCertificate(senderDER)
	if err != nil {
		t.Fatalf("parse sender cert: %v", err)
	}

	prefix, err := auth.AdjustedGUIDPrefix(senderCert)
	if err != nil {
		t.Fatalf("sender adjusted prefix: %v", err)
	}

	govSigned, err := access.SignEnvelope(s6Governance(domainID, livelinessProt, rtpsProt), ca, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(s6Permissions(domainID), ca, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	dir := t.TempDir()
	cfg := ddssecurity.SuiteConfig{
		Enabled:                 true,
		IdentityCertificatePath: r3WriteFile(t, dir, "cert.pem", localPEM),
		IdentityPrivateKeyPath:  r3WriteFile(t, dir, "key.pem", localPEM),
		PermissionsCAPath:       r3WriteFile(t, dir, "ca.pem", caPEM),
		GovernancePath:          r3WriteFile(t, dir, "governance.xml", govSigned),
		PermissionsDocumentPath: r3WriteFile(t, dir, "permissions.xml", permsSigned),
	}

	newSuite := func() *ddssecurity.Suite {
		suite, err := ddssecurity.NewSuite(cfg)
		if err != nil {
			t.Fatalf("new suite: %v", err)
		}

		return suite
	}

	receiverSuite := newSuite()

	err = receiverSuite.AuthenticatePeer(hex.EncodeToString(prefix[:]), senderPEM)
	if err != nil {
		t.Fatalf("authenticate sender peer: %v", err)
	}

	var senderPrefixSED SEDPGUIDPrefix
	copy(senderPrefixSED[:], prefix[:])

	senderIndex, err := NewSEDPIndex(senderPrefixSED, domainID)
	if err != nil {
		t.Fatalf("sender index: %v", err)
	}

	ep, err := senderIndex.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare sender writer: %v", err)
	}

	senderLocal, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix(prefix))
	if err != nil {
		t.Fatalf("sender local: %v", err)
	}

	receiverIndex := mustSEDPIndexWithPrefix(t, 0x5A)

	err = receiverIndex.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert remote writer: %v", err)
	}

	receiverLocal, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x5A, 0x5B})
	if err != nil {
		t.Fatalf("receiver local: %v", err)
	}

	return &s6Fixture{
		senderSuite:   newSuite(),
		receiverSuite: receiverSuite,
		senderPrefix:  prefix,
		senderCertDER: senderDER,
		senderCertPEM: senderPEM,
		senderPrivDER: senderPrivDER,
		writerGUID:    writerGUIDFromEndpoint(ep.ID),
		endpoint:      ep,
		senderLocal:   senderLocal,
		receiverLocal: receiverLocal,
		senderIndex:   senderIndex,
		receiverIndex: receiverIndex,
	}
}

// s6SenderBackend assembles the manual sender backend for builder tests.
func (f *s6Fixture) s6SenderBackend(t *testing.T) *Backend {
	t.Helper()

	var origin [16]byte
	copy(origin[:], f.writerGUID[:])

	return &Backend{
		secSuite:      f.senderSuite,
		cryptoStore:   s6Store(t, origin),
		sedp:          f.senderIndex,
		local:         f.senderLocal,
		domainID:      0,
		repairHistory: newUserHistory(),
	}
}

// s6ReceiverBackend assembles the manual receiver backend with the
// sender bound and its writer confirmed.
func (f *s6Fixture) s6ReceiverBackend(t *testing.T) *Backend {
	t.Helper()

	var origin [16]byte
	copy(origin[:], f.writerGUID[:])

	return &Backend{
		secSuite:      f.receiverSuite,
		cryptoStore:   s6Store(t, origin),
		sedp:          f.receiverIndex,
		local:         f.receiverLocal,
		domainID:      0,
		fragReasm:     newFragReassembler(nil),
		receiver:      NewDataReceiver(),
		repairHistory: newUserHistory(),
	}
}

// s6SubIDs returns the submessage ids of one datagram.
func s6SubIDs(t *testing.T, msg []byte) []byte {
	t.Helper()

	_, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		t.Fatalf("decode datagram: %v", err)
	}

	ids := make([]byte, 0, len(subs))
	for _, sub := range subs {
		ids = append(ids, sub.ID)
	}

	return ids
}

// TestSecFrameSubmessageOversizeErrors pins the uint16 framing guard:
// bodies above MaxUint16 error instead of truncating the length field.
func TestSecFrameSubmessageOversizeErrors(t *testing.T) {
	t.Parallel()

	ok := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: rtps.FlagLittleEndian, Body: make([]byte, 65535)}
	framed, err := secFrameSubmessage(ok)
	if err != nil {
		t.Fatalf("max-size body denied: %v", err)
	}
	if len(framed) != 65539 {
		t.Fatalf("framed len = %d, want 65539", len(framed))
	}

	big := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: rtps.FlagLittleEndian, Body: make([]byte, 65536)}
	if _, err := secFrameSubmessage(big); err == nil {
		t.Fatalf("oversize body framed without error, want uint16 guard")
	} else if !errors.Is(err, ErrSecuredTransformUnavailable) {
		t.Fatalf("oversize err = %v, want secured-transform-unavailable", err)
	}
}

// TestRepairMessageResealsUnderSign pins repair resealing: history holds
// the plain payload, the repair datagram carries DATA and HEARTBEAT in
// separate SEC triples (no plain trailing heartbeat), and the protected
// receiver delivers the payload intact.
func TestRepairMessageResealsUnderSign(t *testing.T) {
	t.Parallel()

	fx := s6NewFixture(t, 0, "NONE", "NONE")
	sender := fx.s6SenderBackend(t)
	receiver := fx.s6ReceiverBackend(t)

	payload := []byte("repair-me-sealed")
	msg, err := sender.buildRepairMessage(fx.writerGUID, payload, 7, 1, 7)
	if err != nil {
		t.Fatalf("build repair: %v", err)
	}

	ids := s6SubIDs(t, msg)
	want := []byte{secPrefixID, rtps.SubmessageData, secPostfixID, secPrefixID, rtps.SubmessageHeartbeat, secPostfixID}
	if !bytes.Equal(ids, want) {
		t.Fatalf("repair subs = %v, want sealed DATA plus sealed HEARTBEAT %v", ids, want)
	}

	dataCh := make(chan dataItem, 4)
	receiver.dispatchRTPS(context.Background(), msg, make(chan []byte, 1), make(chan []byte, 1), dataCh)
	if len(dataCh) != 1 {
		t.Fatalf("sealed repair queued %d, want 1", len(dataCh))
	}
	item := <-dataCh
	if !bytes.Equal(item.payload, payload) {
		t.Fatalf("repair payload = %q, want %q", item.payload, payload)
	}
	if item.seq != 7 {
		t.Fatalf("repair seq = %d, want 7", item.seq)
	}
}

// TestRepairFragMessageResealsUnderSign pins fragmented repair resealing:
// every DATA_FRAG rides in its own SEC triple and the receiver
// reassembles the full payload from verified fragments.
func TestRepairFragMessageResealsUnderSign(t *testing.T) {
	t.Parallel()

	fx := s6NewFixture(t, 0, "NONE", "NONE")
	sender := fx.s6SenderBackend(t)
	receiver := fx.s6ReceiverBackend(t)

	payload := make([]byte, 70000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	sampleSize := uint32(len(payload)) //nolint:gosec // G115: fixed 70000-byte fixture
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		t.Fatalf("plan frags: %v", err)
	}

	dataCh := make(chan dataItem, 4)
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		msg, err := sender.buildRepairFragMessage(fx.writerGUID, 3, fragNum, total, fragmentSize, sampleSize, fragData)
		if err != nil {
			t.Fatalf("build repair frag %d: %v", fragNum, err)
		}
		ids := s6SubIDs(t, msg)
		want := []byte{secPrefixID, rtps.SubmessageDataFrag, secPostfixID}
		if !bytes.Equal(ids, want) {
			t.Fatalf("frag %d subs = %v, want sealed DATA_FRAG %v", fragNum, ids, want)
		}
		receiver.dispatchRTPS(context.Background(), msg, make(chan []byte, 1), make(chan []byte, 1), dataCh)
	}

	if len(dataCh) != 1 {
		t.Fatalf("reassembled queued %d, want 1", len(dataCh))
	}
	item := <-dataCh
	if !bytes.Equal(item.payload, payload) {
		t.Fatalf("reassembled payload mismatch len %d, want %d", len(item.payload), len(payload))
	}
}

// TestHistoryHeartbeatSealsUnderSign pins the history heartbeat gate:
// protected governance seals the heartbeat (never plain), missing keys
// refuse loudly, and tolerance mode stays plain.
func TestHistoryHeartbeatSealsUnderSign(t *testing.T) {
	t.Parallel()

	fx := s6NewFixture(t, 0, "NONE", "NONE")
	sender := fx.s6SenderBackend(t)

	msg, err := sender.buildHistoryHeartbeatMessage(fx.writerGUID, 1, 5)
	if err != nil {
		t.Fatalf("build history heartbeat: %v", err)
	}
	ids := s6SubIDs(t, msg)
	want := []byte{secPrefixID, rtps.SubmessageHeartbeat, secPostfixID}
	if !bytes.Equal(ids, want) {
		t.Fatalf("history heartbeat subs = %v, want sealed HEARTBEAT %v", ids, want)
	}

	sender.cryptoStore = nil
	if _, err := sender.buildHistoryHeartbeatMessage(fx.writerGUID, 1, 5); err == nil {
		t.Fatalf("history heartbeat without keys built, want loud refuse")
	}

	plain := &Backend{local: fx.senderLocal}
	plainMsg, err := plain.buildHistoryHeartbeatMessage(fx.writerGUID, 1, 5)
	if err != nil {
		t.Fatalf("tolerance history heartbeat: %v", err)
	}
	if got := s6SubIDs(t, plainMsg); !bytes.Equal(got, []byte{rtps.SubmessageHeartbeat}) {
		t.Fatalf("tolerance heartbeat subs = %v, want plain HEARTBEAT", got)
	}
}

// TestUserControlGatePins pins sendUserControl egress gating: plain
// control denies under liveliness protection, sealed control passes,
// and plain control passes under RTPS protection where the SRTPS
// choke owns sealing.
func TestUserControlGatePins(t *testing.T) {
	t.Parallel()

	lively := s6NewFixture(t, 0, "SIGN", "NONE")
	livelySender := lively.s6SenderBackend(t)

	plain := &Backend{local: lively.senderLocal, sedp: lively.senderIndex}
	plainHB, err := plain.buildHeartbeatMessage(lively.writerGUID, 1)
	if err != nil {
		t.Fatalf("build plain heartbeat: %v", err)
	}
	if err := livelySender.checkUserControlEgressAllowed(plainHB); err == nil {
		t.Fatalf("plain control allowed under liveliness SIGN, want deny")
	}

	sealedHB, err := livelySender.buildHeartbeatMessage(lively.writerGUID, 1)
	if err != nil {
		t.Fatalf("build sealed heartbeat: %v", err)
	}
	if err := livelySender.checkUserControlEgressAllowed(sealedHB); err != nil {
		t.Fatalf("sealed control denied: %v", err)
	}

	rtpsFx := s6NewFixture(t, 0, "NONE", "SIGN")
	rtpsSender := rtpsFx.s6SenderBackend(t)
	if err := rtpsSender.checkUserControlEgressAllowed(plainHB); err != nil {
		t.Fatalf("plain control denied under RTPS SIGN, want SRTPS choke ownership: %v", err)
	}
}

// TestPublishPlainWithPortsDeniesUnderSign pins the intentional plain
// deny: plain interop samples (the service path shares this function)
// refuse under protected governance instead of sending plain.
func TestPublishPlainWithPortsDeniesUnderSign(t *testing.T) {
	t.Parallel()

	fx := s6NewFixture(t, 0, "NONE", "NONE")
	sender := fx.s6SenderBackend(t)

	err := sender.publishPlainWithPorts(context.Background(), dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte("plain-cdr"),
	}, publishSnapshot{domain: 0}, fx.writerGUID, []int{9999})
	if err == nil {
		t.Fatalf("plain publish allowed under SIGN, want deny")
	}
	if !errors.Is(err, ErrSecuredTransformUnavailable) {
		t.Fatalf("plain publish err = %v, want secured-transform-unavailable", err)
	}
}

// TestSecureFramedPublishTakeRoundTrip pins end-to-end sealed framed
// delivery: keys pre-installed by hand (no handshake), SIGN data
// governance, framed PublishBytes to TakeBytes intact. Before the
// trailing-heartbeat fix the receiver plain-ingress gate dropped the
// whole datagram over the wire-plain HEARTBEAT.
//
//nolint:gocognit,cyclop // join plus install plus publish plus take share one live flow by design
func TestSecureFramedPublishTakeRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips live UDP discovery")
	}

	const domain = 79

	fx := s6NewFixture(t, domain, "NONE", "NONE")

	sender, err := NewBackend(PeerConfig{
		DomainID:    domain,
		PeerAddress: DefaultPeerAddress,
		Range:       dataplane.DiscoveryRangeSystemDefault,
	})
	if err != nil {
		t.Fatalf("new sender: %v", err)
	}
	sender.spdpInterval = 10 * time.Millisecond
	sender.sedpInterval = 10 * time.Millisecond

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	manager, err := auth.NewManager("s6-sender", authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	sender.handshake = manager

	err = sender.InstallSecureIdentity(fx.senderCertDER, []byte("perms"), fx.senderPrivDER, "TestCA")
	if err != nil {
		t.Fatalf("install sender identity: %v", err)
	}

	err = sender.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "s6-sender"})
	if err != nil {
		t.Fatalf("join sender: %v", err)
	}
	defer func() {
		err := sender.Close()
		if err != nil {
			t.Errorf("close sender: %v", err)
		}
	}()

	receiver := newLiveBackend(t, domain, "s6-receiver")
	defer func() {
		err := receiver.Close()
		if err != nil {
			t.Errorf("close receiver: %v", err)
		}
	}()

	waitForRoutes(t, sender, receiver)

	ep, err := sender.sedp.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare sender writer: %v", err)
	}

	err = receiver.sedp.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert receiver remote writer: %v", err)
	}

	sender.mu.RLock()
	senderLocal := sender.local
	sender.mu.RUnlock()
	if senderLocal == nil {
		t.Fatalf("joined sender local is nil")
	}
	senderGUID := senderLocal.GUID()
	var senderLocalPrefix [12]byte
	copy(senderLocalPrefix[:], senderGUID.Prefix[:])
	if senderLocalPrefix != fx.senderPrefix {
		t.Fatalf("sender local prefix = %x, want cert-derived %x", senderLocalPrefix, fx.senderPrefix)
	}

	liveWriter := writerGUIDFromEndpoint(ep.ID)
	var origin [16]byte
	copy(origin[:], liveWriter[:])

	sender.SetSecuritySuite(fx.senderSuite, nil, s6Store(t, origin))
	receiver.SetSecuritySuite(fx.receiverSuite, nil, s6Store(t, origin))

	payload := []byte("hello-sealed")
	err = sender.PublishBytes(context.Background(), dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   payload,
	})
	if err != nil {
		t.Fatalf("sealed publish: %v", err)
	}

	takeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	msg, err := receiver.TakeBytes(takeCtx)
	if err != nil {
		t.Fatalf("take sealed: %v", err)
	}
	if msg.TopicName != "/chatter" {
		t.Fatalf("topic = %q, want /chatter", msg.TopicName)
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload = %q, want %q", msg.Payload, payload)
	}
}
