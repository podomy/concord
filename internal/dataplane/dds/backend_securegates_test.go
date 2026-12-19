// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
)

// sgateGovernance returns signed-testing governance with parameterized
// participant discovery and RTPS kinds, NONE liveliness and metadata,
// and one wildcard topic data kind.
func sgateGovernance(dataKind, discoveryKind, rtpsKind string) []byte {
	return []byte(`<dds><domain_access_rules><domain_rule>` +
		`<domains><id>0</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>` + discoveryKind + `</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>` + rtpsKind + `</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>*</topic_expression>` +
		`<enable_discovery_protection>true</enable_discovery_protection>` +
		`<enable_liveliness_protection>true</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>NONE</metadata_protection_kind>` +
		`<data_protection_kind>` + dataKind + `</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule></domain_access_rules></dds>`)
}

// sgateSuiteAndCA builds one verified suite plus its signing CA.
func sgateSuiteAndCA(t *testing.T, dataKind, discoveryKind, rtpsKind string) (*ddssecurity.Suite, *x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	ca, caKey, caPEM := r3CA(t, "sgate-ca")
	_, localPEM := r3Leaf(t, ca, caKey, "local", 20)

	govSigned, err := access.SignEnvelope(sgateGovernance(dataKind, discoveryKind, rtpsKind), ca, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}
	permsSigned, err := access.SignEnvelope(s6Permissions(0), ca, caKey)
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

	return suite, ca, caKey, caPEM
}

// sgateFixture bundles a receiver backend with verified governance,
// one authenticated sender writer, and hand-installed keys under
// both the writer and participant origins.
type sgateFixture struct {
	suite        *ddssecurity.Suite
	senderPrefix [12]byte
	writerGUID   WriterGUID
	writerEntity rtps.EntityID
	masterKey    []byte
	salt         []byte
	receiver     *Backend
}

// sgateNewFixture builds the receiver side for wire-kind tests.
func sgateNewFixture(t *testing.T, dataKind, discoveryKind, rtpsKind string) *sgateFixture {
	t.Helper()

	suite, ca, caKey, _ := sgateSuiteAndCA(t, dataKind, discoveryKind, rtpsKind)

	senderCert, senderPEM := r3Leaf(t, ca, caKey, "sender", 21)
	prefix, err := auth.AdjustedGUIDPrefix(senderCert)
	if err != nil {
		t.Fatalf("sender adjusted prefix: %v", err)
	}
	err = suite.AuthenticatePeer(hex.EncodeToString(prefix[:]), senderPEM)
	if err != nil {
		t.Fatalf("authenticate sender peer: %v", err)
	}

	var senderPrefixSED SEDPGUIDPrefix
	copy(senderPrefixSED[:], prefix[:])
	senderIndex, err := NewSEDPIndex(senderPrefixSED, 0)
	if err != nil {
		t.Fatalf("sender index: %v", err)
	}
	ep, err := senderIndex.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare sender writer: %v", err)
	}
	writerGUID := writerGUIDFromEndpoint(ep.ID)

	receiverIndex := mustSEDPIndexWithPrefix(t, 0x5A)
	err = receiverIndex.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert remote writer: %v", err)
	}
	receiverLocal, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x5A, 0x5B})
	if err != nil {
		t.Fatalf("receiver local: %v", err)
	}

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	salt := bytes.Repeat([]byte{0x43}, 32)
	store := crypto.NewKeyStore()
	var writerOrigin [16]byte
	copy(writerOrigin[:], writerGUID[:])
	for _, origin := range [][16]byte{writerOrigin, participantOriginForHeader(rtps.DefaultHeader(prefix))} {
		err := store.Store(crypto.MasterRecord{
			Sender: origin, KeyID: 1, Revision: 1, Kind: crypto.TransformAES256GCM,
			Salt: salt, SenderKey: masterKey, Session: 1,
		})
		if err != nil {
			t.Fatalf("store master: %v", err)
		}
	}

	var writerEntity rtps.EntityID
	copy(writerEntity[:], writerGUID[12:16])

	receiver := &Backend{
		secSuite:      suite,
		cryptoStore:   store,
		sedp:          receiverIndex,
		local:         receiverLocal,
		domainID:      0,
		fragReasm:     newFragReassembler(nil),
		receiver:      NewDataReceiver(),
		repairHistory: newUserHistory(),
	}

	return &sgateFixture{
		suite:        suite,
		senderPrefix: prefix,
		writerGUID:   writerGUID,
		writerEntity: writerEntity,
		masterKey:    masterKey,
		salt:         salt,
		receiver:     receiver,
	}
}

// sgateSealDataDatagram hand-wraps one DATA submessage under the
// writer origin with the given wire kind.
func (f *sgateFixture) sgateSealDataDatagram(t *testing.T, wireKind uint32, payload string, suffix uint64) []byte {
	t.Helper()

	dataSub, err := rtps.Data{
		WriterID:       f.writerEntity,
		SequenceNumber: 7,
		Payload:        []byte(payload),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}
	framed, err := secFrameSubmessage(dataSub)
	if err != nil {
		t.Fatalf("frame data: %v", err)
	}
	var origin [16]byte
	copy(origin[:], f.writerGUID[:])
	sessionKey := mustSECSessionKey(t, f.masterKey, f.salt, 1)
	wrapped, err := secWrapSubmessageWithOrigin(wireKind, 1, 1, suffix, sessionKey, origin, framed)
	if err != nil {
		t.Fatalf("wrap data kind %d: %v", wireKind, err)
	}
	first, second, third, err := secSplitTriple(wrapped)
	if err != nil {
		t.Fatalf("split triple: %v", err)
	}
	raws := make([]rtps.RawSubmessage, 0, 3)
	for _, part := range [][]byte{first, second, third} {
		raw, err := framedBytesToRaw(part)
		if err != nil {
			t.Fatalf("triple part raw: %v", err)
		}
		raws = append(raws, raw)
	}
	msg, err := rtps.EncodeMessage(rtps.DefaultHeader(f.senderPrefix), raws)
	if err != nil {
		t.Fatalf("encode datagram: %v", err)
	}

	return msg
}

// sgateWrapSRTPS wraps one plain datagram region under the
// participant origin with the given wire kind.
func (f *sgateFixture) sgateWrapSRTPS(t *testing.T, plain []byte, kind uint32, suffix uint64) []byte {
	t.Helper()

	header, _, err := rtps.DecodeMessage(plain, nil)
	if err != nil {
		t.Fatalf("decode plain: %v", err)
	}
	origin := participantOriginForHeader(header)
	sessionKey := mustSECSessionKey(t, f.masterKey, f.salt, 1)
	region, err := secWrapSRTPSMessage(kind, 1, 1, suffix, sessionKey, origin, plain[rtps.HeaderSize:])
	if err != nil {
		t.Fatalf("wrap srtps kind %d: %v", kind, err)
	}
	hdr := header.Encode()
	out := append([]byte(nil), hdr[:]...)
	out = append(out, region...)

	return out
}

// sgateDispatch delivers one datagram and returns queued data items.
func (f *sgateFixture) sgateDispatch(t *testing.T, msg []byte) []dataItem {
	t.Helper()

	dataCh := make(chan dataItem, 4)
	f.receiver.dispatchRTPS(context.Background(), msg, make(chan []byte, 1), make(chan []byte, 1), dataCh)
	items := make([]dataItem, 0, len(dataCh))
	for len(dataCh) > 0 {
		items = append(items, <-dataCh)
	}

	return items
}

// TestSecureWireKindGovernanceGate pins M3 governance enforcement on
// SEC triples: ENCRYPT topics drop GMAC-sealed DATA, SIGN topics
// deliver GCM-sealed DATA, and a pinned-kind mismatch drops.
func TestSecureWireKindGovernanceGate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		dataKind string
		wireKind uint32
		pin      uint32
		want     int
	}{
		{name: "encrypt topic drops GMAC", dataKind: access.ProtectionEncrypt, wireKind: secKindAES256GMAC, want: 0},
		{name: "encrypt topic delivers GCM", dataKind: access.ProtectionEncrypt, wireKind: secKindAES256GCM, want: 1},
		{name: "sign topic delivers GCM", dataKind: access.ProtectionSign, wireKind: secKindAES256GCM, want: 1},
		{name: "sign topic delivers GMAC", dataKind: access.ProtectionSign, wireKind: secKindAES256GMAC, want: 1},
		{name: "pinned 128 GMAC drops GCM256", dataKind: access.ProtectionSign, wireKind: secKindAES256GCM, pin: secKindAES128GMAC, want: 0},
		{name: "pinned GMAC256 drops GCM256", dataKind: access.ProtectionSign, wireKind: secKindAES256GCM, pin: secKindAES256GMAC, want: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fx := sgateNewFixture(t, tc.dataKind, "NONE", "NONE")
			if tc.pin != 0 {
				fx.suite.SetNegotiatedTransformKind(tc.pin)
			}
			msg := fx.sgateSealDataDatagram(t, tc.wireKind, "wire-kind-probe", 1)
			items := fx.sgateDispatch(t, msg)
			if len(items) != tc.want {
				t.Fatalf("queued %d, want %d", len(items), tc.want)
			}
			if tc.want == 1 && string(items[0].payload) != "wire-kind-probe" {
				t.Fatalf("payload = %q, want wire-kind-probe", items[0].payload)
			}
		})
	}
}

// TestSecureWireKindSRTPSGate pins M3 enforcement on SRTPS unwraps:
// the RTPS protection governs the whole-message kind.
func TestSecureWireKindSRTPSGate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		rtpsKind string
		wireKind uint32
		want     int
	}{
		{name: "rtps encrypt drops GMAC", rtpsKind: access.ProtectionEncrypt, wireKind: secKindAES256GMAC, want: 0},
		{name: "rtps encrypt delivers GCM", rtpsKind: access.ProtectionEncrypt, wireKind: secKindAES256GCM, want: 1},
		{name: "rtps sign delivers GCM", rtpsKind: access.ProtectionSign, wireKind: secKindAES256GCM, want: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fx := sgateNewFixture(t, "NONE", "NONE", tc.rtpsKind)
			dataSub, err := rtps.Data{
				WriterID:       fx.writerEntity,
				SequenceNumber: 7,
				Payload:        []byte("srtps-kind-probe"),
			}.Submessage(true)
			if err != nil {
				t.Fatalf("data submessage: %v", err)
			}
			plain, err := rtps.EncodeMessage(rtps.DefaultHeader(fx.senderPrefix), []rtps.RawSubmessage{dataSub})
			if err != nil {
				t.Fatalf("encode plain: %v", err)
			}
			msg := fx.sgateWrapSRTPS(t, plain, tc.wireKind, 1)
			items := fx.sgateDispatch(t, msg)
			if len(items) != tc.want {
				t.Fatalf("queued %d, want %d", len(items), tc.want)
			}
			if tc.want == 1 && string(items[0].payload) != "srtps-kind-probe" {
				t.Fatalf("payload = %q, want srtps-kind-probe", items[0].payload)
			}
		})
	}
}

// TestSecurePreAuthSPDPSourceHostDoesNotBind pins M1a: a
// token-shaped plain SPDP alive from an attacker host binds no
// source host to the claimed victim prefix pre-auth in secure
// mode, while tolerance mode still binds the plain bearing sub.
func TestSecurePreAuthSPDPSourceHostDoesNotBind(t *testing.T) {
	t.Parallel()

	ca, caKey, _ := r3CA(t, "sgate-m1-ca")
	cert, _ := r3Leaf(t, ca, caKey, "attacker", 31)

	var victim GUIDPrefix
	victim[0] = 0xAA
	victim[1] = 0x77

	var guid GUID
	copy(guid.Prefix[:], victim[:])
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacketSecure(guid, 0, 1, DefaultLeaseDuration, []string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256"}, cert, "CN=sgate-m1-ca")
	if err != nil {
		t.Fatalf("marshal secure alive: %v", err)
	}

	secure := &Backend{secSuite: enabledTestSuite(t), domainID: 0}
	spdpCh := make(chan []byte, 1)
	secure.dispatchRTPSWithHost(context.Background(), alive, spdpCh, make(chan []byte, 1), make(chan dataItem, 1), "192.0.2.200")

	if len(spdpCh) != 1 {
		t.Fatalf("token-bearing SPDP queued %d, want 1 (bootstrap exemption preserved)", len(spdpCh))
	}
	if hosts := secure.snapshotPeerHostsForPrefix(victim); len(hosts) != 0 {
		t.Fatalf("pre-auth SPDP bound prefix hosts %v, want none", hosts)
	}

	tolerant := &Backend{domainID: 0}
	tolerant.dispatchRTPSWithHost(context.Background(), alive, make(chan []byte, 1), make(chan []byte, 1), make(chan dataItem, 1), "192.0.2.201")

	hosts := tolerant.snapshotPeerHostsForPrefix(victim)
	if !slices.Contains(hosts, "192.0.2.201") {
		t.Fatalf("tolerance SPDP prefix hosts = %v, want 192.0.2.201 bound", hosts)
	}
}

// TestRenotifySecureHandshakeAfterAuthOverwritesBootstrapPorts pins
// the M1b backend hook: post-auth re-notify overwrites driver
// session ports and hosts recorded from the pre-auth bootstrap
// announcement.
func TestRenotifySecureHandshakeAfterAuthOverwritesBootstrapPorts(t *testing.T) {
	t.Parallel()

	backend := &Backend{domainID: 0}
	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}
	backend.local = local
	driver := &secureHandshakeDriver{backend: backend, peers: make(map[string]*securePeerSession)}
	backend.secureHS = driver

	var victim GUIDPrefix
	victim[0] = 0x77

	ann := Announcement{Alive: true, Ports: []uint16{1111}, Hosts: []string{"192.0.2.66"}}
	copy(ann.GUID.Prefix[:], victim[:])
	ann.GUID.EntityID = participantEntityID
	driver.noteAnnouncement(ann)

	remote := hex.EncodeToString(victim[:])
	sess := driver.peers[remote]
	if sess == nil {
		t.Fatalf("driver session for %s missing after bootstrap note", remote)
	}
	if !slices.Equal(sess.ports, []int{1111}) {
		t.Fatalf("bootstrap ports = %v, want [1111]", sess.ports)
	}

	ann.Ports = []uint16{2222}
	ann.Hosts = []string{"192.0.2.67"}
	backend.renotifySecureHandshakeAfterAuth(ann)

	if !slices.Equal(sess.ports, []int{2222}) {
		t.Fatalf("post-auth ports = %v, want [2222]", sess.ports)
	}
	if !slices.Equal(sess.hosts, []string{"192.0.2.67"}) {
		t.Fatalf("post-auth hosts = %v, want [192.0.2.67]", sess.hosts)
	}
}

// sgateCaptureListener opens one loopback UDP capture socket.
func sgateCaptureListener(t *testing.T) (*net.UDPConn, int) {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen capture: %v", err)
	}
	t.Cleanup(func() {
		err := conn.Close()
		if err != nil {
			t.Errorf("close capture: %v", err)
		}
	})
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("capture addr type %T, want *net.UDPAddr", conn.LocalAddr())
	}

	return conn, addr.Port
}

// sgateAssertNoDatagram fails when any datagram arrives in window.
func sgateAssertNoDatagram(t *testing.T, conn *net.UDPConn) {
	t.Helper()

	err := conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 65536)
	n, _, err := conn.ReadFromUDP(buf)
	if err == nil {
		t.Fatalf("unexpected datagram %d bytes: %x", n, buf[:min(n, 32)])
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("capture read err = %v, want timeout", err)
	}
}

// sgateReadDatagram reads one captured datagram.
func sgateReadDatagram(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()

	err := conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 65536)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read capture: %v", err)
	}

	return append([]byte(nil), buf[:n]...)
}

// sgateJoinedBackend builds one joined backend with parked announce
// loops so only explicit sends reach the capture socket.
func sgateJoinedBackend(t *testing.T, name string, suite *ddssecurity.Suite) *Backend {
	t.Helper()

	clearBackendEnv(t)

	backend, err := NewBackendWithClock(PeerConfig{DomainID: 0, PeerAddress: "127.0.0.1"}, SystemClock())
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	backend.spdpInterval = time.Hour
	backend.sedpInterval = time.Hour

	err = backend.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: name})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	t.Cleanup(func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close backend: %v", err)
		}
	})
	if suite != nil {
		backend.SetSecuritySuite(suite, nil, nil)
	}

	return backend
}

// TestSedpAnnounceAndAckDiscoveryGateCapture pins M2: under
// discovery=SIGN governance neither announceWriterOnce nor
// sendSedpAck emits plain SEDP bytes, while tolerance (NONE)
// governance sends unchanged.
func TestSedpAnnounceAndAckDiscoveryGateCapture(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips live UDP capture")
	}

	denySuite, _, _, _ := sgateSuiteAndCA(t, "SIGN", "SIGN", "NONE")
	deny := sgateJoinedBackend(t, "sgate-deny", denySuite)
	capture, port := sgateCaptureListener(t)

	var routePrefix GUIDPrefix
	routePrefix[0] = 0x5C
	deny.mu.Lock()
	deny.routes[routePrefix] = []int{port}
	deny.mu.Unlock()

	ep, err := deny.sedp.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare writer: %v", err)
	}
	err = deny.announceWriterOnce(context.Background(), ep)
	if err != nil {
		t.Fatalf("announceWriterOnce under discovery SIGN = %v, want nil (publish continues)", err)
	}
	sgateAssertNoDatagram(t, capture)

	ack := rtps.RawSubmessage{ID: rtps.SubmessageAckNack, Flags: rtps.FlagLittleEndian, Body: make([]byte, 24)}
	deny.sendSedpAck(context.Background(), routePrefix, ack)
	sgateAssertNoDatagram(t, capture)

	// Tolerance control: no suite sends both datagrams plain.
	tolerant := sgateJoinedBackend(t, "sgate-tolerant", nil)
	tolCapture, tolPort := sgateCaptureListener(t)
	tolerant.mu.Lock()
	tolerant.routes[routePrefix] = []int{tolPort}
	tolerant.mu.Unlock()

	ep2, err := tolerant.sedp.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare tolerance writer: %v", err)
	}
	err = tolerant.announceWriterOnce(context.Background(), ep2)
	if err != nil {
		t.Fatalf("tolerance announceWriterOnce: %v", err)
	}
	got := sgateReadDatagram(t, tolCapture)
	if !bytes.HasPrefix(got, []byte("RTPS")) {
		t.Fatalf("tolerance announce bytes = %x, want RTPS datagram", got[:min(len(got), 16)])
	}

	tolerant.sendSedpAck(context.Background(), routePrefix, ack)
	got = sgateReadDatagram(t, tolCapture)
	if !bytes.HasPrefix(got, []byte("RTPS")) {
		t.Fatalf("tolerance ack bytes = %x, want RTPS datagram", got[:min(len(got), 16)])
	}
}

// TestSecureFragmentedPublishOversizeSentinelAndCap pins the M6
// single-seal oversize signal (sequences rolled back) and the
// fragmented path payload cap.
func TestSecureFragmentedPublishOversizeSentinelAndCap(t *testing.T) {
	t.Parallel()

	fx := s6NewFixture(t, 0, "NONE", "NONE")
	sender := fx.s6SenderBackend(t)
	pub := mustNewPublisher(t, fx.writerGUID, discardWriter{})
	snap := publishSnapshot{publisher: pub, domain: 0}

	var origin [16]byte
	copy(origin[:], fx.writerGUID[:])

	msg := dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   make([]byte, 70000),
	}
	_, _, _, _, err := sender.sealSecureEgressForPublish(msg, snap, fx.writerGUID, origin)
	if !errors.Is(err, errSecureEgressNeedsFrags) {
		t.Fatalf("oversize seal err = %v, want needs-frags sentinel", err)
	}
	if got := pub.NextSequence(); got != 1 {
		t.Fatalf("publisher next = %d after oversize rollback, want 1", got)
	}

	big := msg
	big.Payload = make([]byte, maxPayloadLen+1)
	err = sender.sendSecureFragmentedPublish(context.Background(), big, snap, fx.writerGUID, []int{9999})
	if err == nil {
		t.Fatalf("over-cap fragmented publish succeeded, want cap error")
	}
	if got := pub.NextSequence(); got != 1 {
		t.Fatalf("publisher next = %d after cap rollback, want 1", got)
	}
}

// TestSecureFragmentedPublishLargeRoundTrip pins M6 end to end: a
// 70KiB framed publish under SIGN governance (keys pre-installed,
// no handshake) fragments into sealed DATA_FRAG, reassembles at
// the protected receiver, and delivers byte-equal.
//
//nolint:gocognit,cyclop // join plus install plus publish plus take share one live flow by design
func TestSecureFragmentedPublishLargeRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips live UDP discovery")
	}

	const domain = 83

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
	manager, err := auth.NewManager("sgate-sender", authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	sender.handshake = manager

	err = sender.InstallSecureIdentity(fx.senderCertDER, []byte("perms"), fx.senderPrivDER, "TestCA")
	if err != nil {
		t.Fatalf("install sender identity: %v", err)
	}
	err = sender.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "sgate-sender"})
	if err != nil {
		t.Fatalf("join sender: %v", err)
	}
	defer func() {
		err := sender.Close()
		if err != nil {
			t.Errorf("close sender: %v", err)
		}
	}()

	receiver := newLiveBackend(t, domain, "sgate-receiver")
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

	liveWriter := writerGUIDFromEndpoint(ep.ID)
	var liveOrigin [16]byte
	copy(liveOrigin[:], liveWriter[:])
	sender.SetSecuritySuite(fx.senderSuite, nil, s6Store(t, liveOrigin))
	receiver.SetSecuritySuite(fx.receiverSuite, nil, s6Store(t, liveOrigin))

	payload := make([]byte, 70000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	err = sender.PublishBytes(context.Background(), dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   payload,
	})
	if err != nil {
		t.Fatalf("sealed fragmented publish: %v", err)
	}

	takeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	msg, err := receiver.TakeBytes(takeCtx)
	if err != nil {
		t.Fatalf("take sealed fragmented: %v", err)
	}
	if msg.TopicName != "/chatter" {
		t.Fatalf("topic = %q, want /chatter", msg.TopicName)
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload len = %d, want %d byte-equal", len(msg.Payload), len(payload))
	}
}
