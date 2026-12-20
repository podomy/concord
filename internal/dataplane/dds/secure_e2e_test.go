// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// e2eMaterial carries CA material plus per-backend configs for one
// secure pair variant.
type e2eMaterial struct {
	// caCert is the shared test CA certificate.
	caCert *x509.Certificate
	// caKey is the shared test CA private key.
	caKey *ecdsa.PrivateKey
	// certBSerial is the peer (beta) leaf serial for CRL rotation.
	certBSerial int64
	// cfgA is alpha's enabled security config.
	cfgA SecurityConfig
	// cfgB is beta's enabled security config.
	cfgB SecurityConfig
	// crlPathA is alpha's CRL file, rotated by the revoke phase.
	crlPathA string
}

// e2ePair carries one joined secure pair under test.
type e2ePair struct {
	// a is the alpha backend.
	a *Backend
	// b is the beta backend.
	b *Backend
	// mat is the pair material.
	mat *e2eMaterial
	// domain is the DDS domain the pair joined.
	domain uint32
	// prefixA is alpha's participant prefix.
	prefixA GUIDPrefix
	// prefixB is beta's participant prefix.
	prefixB GUIDPrefix
	// hexA is alpha's prefix as the manager identity string.
	hexA string
	// hexB is beta's prefix as the manager identity string.
	hexB string
	// suiteA is alpha's suite snapshot.
	suiteA *ddssecurity.Suite
	// suiteB is beta's suite snapshot.
	suiteB *ddssecurity.Suite
	// portA is alpha's bound unicast port.
	portA int
	// portB is beta's bound unicast port.
	portB int
}

// e2eGovernance returns signed-testing governance for one domain
// where discovery and liveliness are NONE and data plus RTPS carry
// the caller kinds.
func e2eGovernance(domain uint32, dataKind, rtpsKind string) []byte {
	rule := fmt.Sprintf(`<domain_rule><domains><id>%d</id></domains>`, domain) +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>` + rtpsKind + `</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDSA+P256+SHA256</algorithm><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>*</topic_expression>` +
		`<enable_discovery_protection>false</enable_discovery_protection>` +
		`<enable_liveliness_protection>false</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>NONE</metadata_protection_kind>` +
		`<data_protection_kind>` + dataKind + `</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule>`

	return []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)
}

// e2ePermissions returns wildcard-topic grants for alpha plus beta
// in one domain.
func e2ePermissions(domain uint32) []byte {
	before := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	after := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	grant := func(name, subject string) string {
		return `<grant name="` + name + `"><subject_name>` + subject + `</subject_name>` +
			`<validity><not_before>` + before + `</not_before><not_after>` + after + `</not_after></validity>` +
			fmt.Sprintf(`<allow_rule><domains><id>%d</id></domains><topics><topic>*</topic></topics></allow_rule>`, domain) +
			`</grant>`
	}

	return []byte(`<permissions>` + grant("alpha", "CN=alpha") + grant("beta", "CN=beta") + `</permissions>`)
}

// e2eWriteCRL writes one CA-signed CRL revoking the given serials
// to path.
func e2eWriteCRL(t *testing.T, path string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, number int64, revoked []int64) {
	t.Helper()

	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, serial := range revoked {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   big.NewInt(serial),
			RevocationTime: time.Now(),
		})
	}

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                time.Now().Add(-time.Hour),
		NextUpdate:                time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, caCert, caKey)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}

	err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600)
	if err != nil {
		t.Fatalf("write CRL: %v", err)
	}
}

// e2eMaterialFor builds CA material plus both backend configs for
// one governance variant. Reuses the secure-construction CA and the
// handshake leaf helpers from sibling test files in this package.
func e2eMaterialFor(t *testing.T, domain uint32, dataKind, rtpsKind string) *e2eMaterial {
	t.Helper()

	caCert, caKey, caPEM := secureConstructionCA(t, "e2e-ca", 991)

	govSigned, err := access.SignEnvelope(e2eGovernance(domain, dataKind, rtpsKind), caCert, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(e2ePermissions(domain), caCert, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	build := func(cn string, serial int64) (SecurityConfig, *x509.Certificate) {
		t.Helper()

		cert, certPEM, keyPEM := hsLeaf(t, caCert, caKey, cn, serial)

		dir := t.TempDir()
		caPath := hsWriteFile(t, dir, "ca.pem", caPEM)
		crlPath := filepath.Join(dir, "crl.pem")
		e2eWriteCRL(t, crlPath, caCert, caKey, 1, nil)

		cfg := SecurityConfig{
			Enabled:                 true,
			IdentityCertificatePath: hsWriteFile(t, dir, "cert.pem", certPEM),
			IdentityPrivateKeyPath:  hsWriteFile(t, dir, "key.pem", keyPEM),
			IdentityCAPath:          caPath,
			PermissionsCAPath:       caPath,
			GovernancePath:          hsWriteFile(t, dir, "governance.xml", govSigned),
			PermissionsDocumentPath: hsWriteFile(t, dir, "permissions.xml", permsSigned),
			CRLPath:                 crlPath,
		}

		return cfg, cert
	}

	cfgA, _ := build("alpha", 5101)
	cfgB, certB := build("beta", 5102)

	mat := &e2eMaterial{
		caCert:      caCert,
		caKey:       caKey,
		certBSerial: certB.SerialNumber.Int64(),
		cfgA:        cfgA,
		cfgB:        cfgB,
		crlPathA:    cfgA.CRLPath,
	}

	return mat
}

// e2eNewBackend builds one secure backend from cfg on domain.
func e2eNewBackend(t *testing.T, cfg SecurityConfig, domain uint32, spdpInterval time.Duration) *Backend {
	t.Helper()

	clearBackendEnv(t)

	backend, err := NewBackendWithClock(PeerConfig{
		DomainID:    domain,
		PeerAddress: "127.0.0.1",
		Range:       dataplane.DiscoveryRangeSystemDefault,
		Security:    cfg,
	}, SystemClock())
	if err != nil {
		t.Fatalf("secure e2e backend: %v", err)
	}

	backend.spdpInterval = spdpInterval
	backend.sedpInterval = 10 * time.Millisecond

	return backend
}

// e2eSetupPair builds, joins, and snapshots one secure pair.
func e2eSetupPair(t *testing.T, mat *e2eMaterial, domain uint32, spdpInterval time.Duration) *e2ePair {
	t.Helper()

	backendA := e2eNewBackend(t, mat.cfgA, domain, spdpInterval)
	backendB := e2eNewBackend(t, mat.cfgB, domain, spdpInterval)

	t.Cleanup(func() {
		err := backendB.Close()
		if err != nil {
			t.Errorf("close B: %v", err)
		}
	})
	t.Cleanup(func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	})

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "e2e-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "e2e-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	backendA.mu.RLock()
	suiteA := backendA.secSuite
	uniA := backendA.uni
	backendA.mu.RUnlock()
	backendB.mu.RLock()
	suiteB := backendB.secSuite
	uniB := backendB.uni
	backendB.mu.RUnlock()

	if suiteA == nil || suiteB == nil || uniA == nil || uniB == nil {
		t.Fatalf("secure pair missing suite or transport")
	}

	prefixA := hsLocalPrefix(t, backendA)
	prefixB := hsLocalPrefix(t, backendB)

	return &e2ePair{
		a:       backendA,
		b:       backendB,
		mat:     mat,
		domain:  domain,
		prefixA: prefixA,
		prefixB: prefixB,
		hexA:    hsHexPrefix(prefixA),
		hexB:    hsHexPrefix(prefixB),
		suiteA:  suiteA,
		suiteB:  suiteB,
		portA:   uniA.LocalPort(),
		portB:   uniB.LocalPort(),
	}
}

// e2eWaitAuthenticated polls until both suites plus managers and
// handshake drivers complete and SPDP routes exist both ways.
func e2eWaitAuthenticated(t *testing.T, pair *e2ePair) {
	t.Helper()

	deadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(deadline) {
		if pair.suiteA.IsAuthenticated(pair.hexB) &&
			pair.suiteB.IsAuthenticated(pair.hexA) &&
			pair.a.handshake.Authenticated(pair.hexB) &&
			pair.b.handshake.Authenticated(pair.hexA) &&
			hsCompleted(pair.a, pair.hexB) &&
			hsCompleted(pair.b, pair.hexA) &&
			len(pair.a.snapshotRoutes()) != 0 &&
			len(pair.b.snapshotRoutes()) != 0 {
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatalf("pair not mutually authenticated: A suite=%v manager=%v completed=%v, B suite=%v manager=%v completed=%v",
		pair.suiteA.IsAuthenticated(pair.hexB), pair.a.handshake.Authenticated(pair.hexB), hsCompleted(pair.a, pair.hexB),
		pair.suiteB.IsAuthenticated(pair.hexA), pair.b.handshake.Authenticated(pair.hexA), hsCompleted(pair.b, pair.hexA))
}

// e2eAssertKeys checks participant plus publisher keystore records
// in both stores after authentication. Peer records land via the
// volatile distribution tick, which can lag the completion hook by
// a tick, so the check polls until every record appears (mirroring
// the handshake test's keysBoth loop) instead of asserting once.
func e2eAssertKeys(t *testing.T, pair *e2ePair) {
	t.Helper()

	pubA := hsPubGUID16(pair.a)
	pubB := hsPubGUID16(pair.b)
	partA := participantGUID16(pair.prefixA)
	partB := participantGUID16(pair.prefixB)

	allKeys := func() []string {
		checks := []struct {
			name string
			ok   bool
		}{
			{"A has B publisher key", hsLookupOK(pair.a, pubB)},
			{"A has B participant key", hsLookupOK(pair.a, partB)},
			{"A has own publisher key", hsLookupOK(pair.a, pubA)},
			{"A has own participant key", hsLookupOK(pair.a, partA)},
			{"B has A publisher key", hsLookupOK(pair.b, pubA)},
			{"B has A participant key", hsLookupOK(pair.b, partA)},
			{"B has own publisher key", hsLookupOK(pair.b, pubB)},
			{"B has own participant key", hsLookupOK(pair.b, partB)},
		}

		var missing []string

		for _, check := range checks {
			if !check.ok {
				missing = append(missing, check.name)
			}
		}

		return missing
	}

	deadline := time.Now().Add(10 * time.Second)

	for time.Now().Before(deadline) {
		if len(allKeys()) == 0 {
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatalf("keystore records missing after auth: %v", allKeys())
}

// e2eHasPeerEndpoint reports whether backend installed one endpoint
// from peerPrefix for the chatter topic.
func e2eHasPeerEndpoint(backend *Backend, peerPrefix GUIDPrefix) bool {
	backend.mu.RLock()
	idx := backend.sedp
	backend.mu.RUnlock()

	if idx == nil {
		return false
	}

	var want SEDPGUIDPrefix
	copy(want[:], peerPrefix[:])

	for _, ep := range idx.RemoteEndpoints() {
		if ep.ID.Prefix == want && (ep.ROSTopic == "/chatter" || ep.DDSTopic == "rt/chatter") {
			return true
		}
	}

	return false
}

// e2eWaitEndpoints polls until both SEDP tables hold a peer
// endpoint for the chatter topic.
func e2eWaitEndpoints(t *testing.T, pair *e2ePair) {
	t.Helper()

	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		if e2eHasPeerEndpoint(pair.a, pair.prefixB) && e2eHasPeerEndpoint(pair.b, pair.prefixA) {
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatalf("SEDP endpoints not installed: A sees B=%v, B sees A=%v",
		e2eHasPeerEndpoint(pair.a, pair.prefixB), e2eHasPeerEndpoint(pair.b, pair.prefixA))
}

// e2eSubscribePair declares the chatter reader on both backends.
func e2eSubscribePair(t *testing.T, pair *e2ePair) {
	t.Helper()

	ctx := context.Background()

	err := pair.a.Subscribe(ctx, "/chatter", "std_msgs__msg__String", StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe A: %v", err)
	}

	err = pair.b.Subscribe(ctx, "/chatter", "std_msgs__msg__String", StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe B: %v", err)
	}
}

// e2ePublishOnce publishes one framed sample, retrying publish
// errors briefly, without taking.
func e2ePublishOnce(t *testing.T, from *Backend, payload string) {
	t.Helper()

	msg := dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte(payload),
	}

	deadline := time.Now().Add(10 * time.Second)

	var lastErr error

	for time.Now().Before(deadline) {
		lastErr = from.PublishBytes(context.Background(), msg)
		if lastErr == nil {
			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("publish %q: %v", payload, lastErr)
}

// e2eTakeWithTimeout takes one sample under a bounded context.
func e2eTakeWithTimeout(backend *Backend, timeout time.Duration) (dataplane.IncomingMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	msg, err := backend.TakeBytes(ctx)
	if err != nil {
		return dataplane.IncomingMessage{}, err
	}

	return msg, nil
}

// e2eTakeUntil takes samples until one payload matches want or the
// deadline passes, discarding stale samples from earlier phases.
func e2eTakeUntil(t *testing.T, backend *Backend, want string, timeout time.Duration) bool {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		got, err := e2eTakeWithTimeout(backend, 500*time.Millisecond)
		if err != nil {
			continue
		}

		if string(got.Payload) == want {
			if got.TopicName != "/chatter" {
				t.Fatalf("topic = %q, want /chatter", got.TopicName)
			}

			return true
		}
	}

	return false
}

// e2ePublishUntilTaken republishes until the peer takes the payload.
func e2ePublishUntilTaken(t *testing.T, from, to *Backend, payload string) {
	t.Helper()

	deadline := time.Now().Add(15 * time.Second)
	lastErr := error(nil)

	for time.Now().Before(deadline) {
		err := from.PublishBytes(context.Background(), dataplane.OutgoingMessage{
			TopicName: "/chatter",
			TypeName:  "std_msgs__msg__String",
			Payload:   []byte(payload),
		})
		if err != nil {
			lastErr = err

			time.Sleep(100 * time.Millisecond)

			continue
		}

		if e2eTakeUntil(t, to, payload, 700*time.Millisecond) {
			return
		}
	}

	t.Fatalf("payload %q never delivered: last publish err %v", payload, lastErr)
}

// e2eDrain empties queued samples so later timeout asserts start
// from a quiet queue.
func e2eDrain(t *testing.T, backend *Backend) {
	t.Helper()

	for range 25 {
		_, err := e2eTakeWithTimeout(backend, 200*time.Millisecond)
		if err != nil {
			return
		}
	}
}

// e2eExpectTimeout asserts the forbidden payload never arrives
// within timeout. Stale repaired samples from earlier phases may
// still arrive and are discarded: only the forbidden payload
// proves the phase acted on the wire.
func e2eExpectTimeout(t *testing.T, backend *Backend, forbidden string, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		got, err := e2eTakeWithTimeout(backend, 300*time.Millisecond)
		if err == nil && string(got.Payload) == forbidden {
			t.Fatalf("forbidden payload %q delivered topic %q, want timeout", got.Payload, got.TopicName)
		}
	}
}

// e2eProxyMode selects MITM behavior for one proxy phase.
type e2eProxyMode int

// Proxy modes for e2e phases.
const (
	e2eProxyOff e2eProxyMode = iota
	e2eProxyTamper
	e2eProxyDropFirst
	e2eProxyCapture
)

// e2eProxy is a loopback UDP MITM between the pair: routes are
// pinned to its port and it forwards by RTPS header prefix.
type e2eProxy struct {
	// conn is the proxy UDP socket.
	conn *net.UDPConn
	// destByPrefix maps a sender prefix to the other backend port.
	destByPrefix map[[12]byte]int
	// mu guards the phase fields below.
	mu sync.Mutex
	// mode is the active phase mode.
	mode e2eProxyMode
	// marker matches datagrams containing the payload bytes.
	marker []byte
	// minLen matches datagrams at least this long when set.
	minLen int
	// requireSec requires a SEC or SRTPS submessage for minLen hits.
	requireSec bool
	// captured holds the first captured datagram.
	captured []byte
	// droppedHash is the content hash of the dropped datagram.
	droppedHash [32]byte
	// tampered counts flipped datagrams in the active phase.
	tampered int
	// dropped counts dropped unique datagrams in the active phase.
	dropped int
	// done stops the pincher goroutine owned by the caller helper.
	done chan struct{}
	// wg tracks the forward loop.
	wg sync.WaitGroup
}

// e2eNewProxy binds the MITM socket and starts forwarding.
func e2eNewProxy(t *testing.T, pair *e2ePair) *e2eProxy {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}

	var prefixA, prefixB [12]byte
	copy(prefixA[:], pair.prefixA[:])
	copy(prefixB[:], pair.prefixB[:])

	proxy := &e2eProxy{
		conn:         conn,
		destByPrefix: map[[12]byte]int{prefixA: pair.portB, prefixB: pair.portA},
		done:         make(chan struct{}),
	}

	proxy.wg.Add(1)

	go proxy.loop()

	return proxy
}

// e2eProxyPort returns the proxy listen port.
func (p *e2eProxy) e2eProxyPort() int {
	addr, ok := p.conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0
	}

	return addr.Port
}

// loop forwards datagrams until the socket closes.
func (p *e2eProxy) loop() {
	defer p.wg.Done()

	buf := make([]byte, 65536)

	for {
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		data := append([]byte(nil), buf[:n]...)
		p.handle(data)
	}
}

// matches reports whether data hits the active phase predicate.
func (p *e2eProxy) matches(data []byte) bool {
	if p.marker != nil && bytes.Contains(data, p.marker) {
		return true
	}

	if p.minLen > 0 && len(data) >= p.minLen {
		if !p.requireSec {
			return true
		}

		_, subs, err := rtps.DecodeMessage(data, nil)
		if err != nil {
			return false
		}

		for _, sub := range subs {
			if sub.ID == secPrefixID || sub.ID == SecuredSubmessageSRTPSPrefix {
				return true
			}
		}
	}

	return false
}

// handle applies the active phase action then forwards.
func (p *e2eProxy) handle(data []byte) {
	if len(data) < rtps.HeaderSize {
		return
	}

	var sender [12]byte
	copy(sender[:], data[8:20])

	destPort, ok := p.destByPrefix[sender]
	if !ok {
		return
	}

	p.mu.Lock()
	forward := p.applyPhaseLocked(data)
	p.mu.Unlock()

	if !forward {
		return
	}

	_, err := p.conn.WriteToUDP(data, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: destPort})
	if err != nil {
		sampleDropLog("dds e2e proxy forward: %v", err)
	}
}

// applyPhaseLocked applies the active phase action to data under
// p.mu and reports whether the datagram should be forwarded.
func (p *e2eProxy) applyPhaseLocked(data []byte) bool {
	switch p.mode {
	case e2eProxyOff:
		return true
	case e2eProxyTamper:
		if p.matches(data) {
			offset := max(len(data)/2, rtps.HeaderSize)
			data[offset] ^= 0xFF
			p.tampered++
		}

		return true
	case e2eProxyDropFirst:
		return p.applyDropLocked(data)
	case e2eProxyCapture:
		if p.matches(data) && p.captured == nil {
			p.captured = append([]byte(nil), data...)
		}

		return true
	default:
		return false
	}
}

// applyDropLocked drops the first matching datagram plus its
// identical duplicate sends under p.mu.
func (p *e2eProxy) applyDropLocked(data []byte) bool {
	if !p.matches(data) {
		return true
	}

	hash := sha256.Sum256(data)
	if p.droppedHash == [32]byte{} {
		p.droppedHash = hash
		p.dropped++

		return false
	}

	return hash != p.droppedHash
}

// arm installs one proxy phase and resets phase counters.
func (p *e2eProxy) arm(mode e2eProxyMode, marker []byte, minLen int, requireSec bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.mode = mode
	p.marker = marker
	p.minLen = minLen
	p.requireSec = requireSec
	p.captured = nil
	p.droppedHash = [32]byte{}
	p.tampered = 0
	p.dropped = 0
}

// disarm returns the proxy to clean forwarding.
func (p *e2eProxy) disarm() {
	p.arm(e2eProxyOff, nil, 0, false)
}

// droppedCount returns the active-phase drop count.
func (p *e2eProxy) droppedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.dropped
}

// capturedDatagram returns a copy of the captured datagram.
func (p *e2eProxy) capturedDatagram() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()

	return append([]byte(nil), p.captured...)
}

// inject sends raw bytes to one backend port through the proxy.
func (p *e2eProxy) inject(data []byte, port int) {
	_, err := p.conn.WriteToUDP(data, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		sampleDropLog("dds e2e proxy inject: %v", err)
	}
}

// stop closes the proxy socket and waits for the forward loop.
func (p *e2eProxy) stop() {
	err := p.conn.Close()
	if err != nil {
		return
	}

	p.wg.Wait()
}

// e2ePinRoute points one backend route at one port and extends
// its lease so the route sweeper keeps it.
func e2ePinRoute(backend *Backend, peer GUIDPrefix, port int) {
	backend.mu.Lock()
	defer backend.mu.Unlock()

	if backend.routes == nil {
		return
	}

	backend.routes[peer] = []int{port}

	if backend.routeExpiry != nil {
		backend.routeExpiry[peer] = time.Now().Add(time.Hour)
	}
}

// e2eStartPincher re-pins both routes to the proxy port until the
// returned stop func runs, countering periodic SPDP route refresh.
func e2eStartPincher(pair *e2ePair, proxyPort int) func() {
	stop := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)

		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				e2ePinRoute(pair.a, pair.prefixB, proxyPort)
				e2ePinRoute(pair.b, pair.prefixA, proxyPort)
			}
		}
	}()

	return func() {
		close(stop)
		<-done
	}
}

// e2eProxySpec carries per-variant proxy phase payloads and the
// match predicate.
type e2eProxySpec struct {
	// marker is the visible payload marker, nil for length mode.
	marker []byte
	// minLen is the length predicate floor in length mode.
	minLen int
	// requireSec requires SEC framing in length mode.
	requireSec bool
	// tamperPayload is published under tamper mode.
	tamperPayload string
	// cleanPayload is published after disarm.
	cleanPayload string
	// replayPayload is published under capture mode.
	replayPayload string
	// dropPayload is published under drop-first mode.
	dropPayload string
}

// e2eRunTamper captures one valid sealed datagram, flips a byte
// in a copy, injects it, and asserts nothing is delivered.
//
// Injection is route-independent by design: the older MITM-tamper
// shape published through the proxy and relied on the port pincher
// winning a race against SPDP route refresh every tick, which
// intermittently let the publish slip out on the direct route
// untampered and fail spuriously. Capturing first proves the
// phase predicate engaged (the capture publish is delivered
// normally through whichever route wins), and the flipped copy
// is then delivered straight to the receiver port.
func e2eRunTamper(t *testing.T, pair *e2ePair, proxy *e2eProxy, spec e2eProxySpec) {
	t.Helper()

	e2eDrain(t, pair.b)
	proxy.arm(e2eProxyCapture, spec.marker, spec.minLen, spec.requireSec)

	var captured []byte

	deadline := time.Now().Add(15 * time.Second)
	for captured == nil && time.Now().Before(deadline) {
		e2ePublishOnce(t, pair.a, spec.tamperPayload)
		if !e2eTakeUntil(t, pair.b, spec.tamperPayload, 2*time.Second) {
			t.Fatalf("capture publish %q never delivered", spec.tamperPayload)
		}
		captured = proxy.capturedDatagram()
	}

	if len(captured) == 0 {
		t.Fatalf("proxy captured 0 datagrams, route bypass or predicate miss")
	}

	proxy.disarm()
	e2eDrain(t, pair.b)

	offset := max(len(captured)/2, rtps.HeaderSize)
	tampered := append([]byte(nil), captured...)
	tampered[offset] ^= 0xFF
	proxy.inject(tampered, pair.portB)

	got, err := e2eTakeWithTimeout(pair.b, 900*time.Millisecond)
	if err == nil {
		t.Fatalf("tampered datagram delivered payload %q topic %q, want no delivery", got.Payload, got.TopicName)
	}

	e2ePublishOnce(t, pair.a, spec.cleanPayload)

	if !e2eTakeUntil(t, pair.b, spec.cleanPayload, 15*time.Second) {
		t.Fatalf("clean payload after tamper phase never delivered")
	}
}

// e2eRunReplay captures one valid datagram, delivers it, then
// re-injects the identical bytes and asserts no second delivery.
//
// The no-second-delivery assert is delivery-level only: identical
// bytes carry the identical DATA sequence number, so per-writer
// reliability dedup alone would suppress the duplicate even if SEC
// replay protection regressed. Crypto replay in isolation is pinned
// at open level by TestSecReplaySecondOpenDropped
// (backend_secfindings_test.go) and by r3RekeySameSuffixOpens within
// TestRound3SecReplayFloodBoundedAndRekeyReuse (dds_round3_test.go),
// which re-open identical sealed triples directly.
func e2eRunReplay(t *testing.T, pair *e2ePair, proxy *e2eProxy, spec e2eProxySpec) {
	t.Helper()

	e2eDrain(t, pair.b)
	proxy.arm(e2eProxyCapture, spec.marker, spec.minLen, spec.requireSec)
	e2ePublishUntilTaken(t, pair.a, pair.b, spec.replayPayload)

	captured := proxy.capturedDatagram()
	proxy.disarm()

	if len(captured) == 0 {
		t.Fatalf("proxy captured no datagram for replay payload")
	}

	e2eDrain(t, pair.b)
	proxy.inject(captured, pair.portB)
	e2eExpectTimeout(t, pair.b, spec.replayPayload, 900*time.Millisecond)
}

// e2eRunDropRepair drops the first matching datagram once and
// asserts repair-after-loss delivers the single published sample.
func e2eRunDropRepair(t *testing.T, pair *e2ePair, proxy *e2eProxy, spec e2eProxySpec) {
	t.Helper()

	e2eDrain(t, pair.b)
	proxy.arm(e2eProxyDropFirst, spec.marker, spec.minLen, spec.requireSec)
	e2ePublishOnce(t, pair.a, spec.dropPayload)

	if !e2eTakeUntil(t, pair.b, spec.dropPayload, 15*time.Second) {
		t.Fatalf("dropped sample never repaired: proxy dropped %d", proxy.droppedCount())
	}

	dropped := proxy.droppedCount()
	if dropped == 0 {
		t.Fatalf("proxy dropped 0 datagrams, drop predicate never hit")
	}

	proxy.disarm()
}

// e2eRunRevoke rotates alpha's CRL to revoke beta, then asserts
// the mtime-triggered suite reload drops beta authentication and
// beta data no longer delivers to alpha.
func e2eRunRevoke(t *testing.T, pair *e2ePair) {
	t.Helper()

	time.Sleep(20 * time.Millisecond)
	e2eWriteCRL(t, pair.mat.crlPathA, pair.mat.caCert, pair.mat.caKey, 2, []int64{pair.mat.certBSerial})

	deadline := time.Now().Add(5 * time.Second)
	revoked := false

	for time.Now().Before(deadline) {
		if !pair.suiteA.IsAuthenticated(pair.hexB) {
			revoked = true

			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !revoked {
		t.Fatalf("beta still authenticated after CRL rotation (mtime reload never landed)")
	}

	if !pair.suiteB.IsAuthenticated(pair.hexA) {
		t.Fatalf("alpha lost beta authentication, revoke must be asymmetric")
	}

	var headerPrefix [12]byte
	copy(headerPrefix[:], pair.prefixB[:])

	// authenticateSender takes rtps.Header; rebuild via DefaultHeader.
	if pair.a.authenticateSender(rtps.DefaultHeader(headerPrefix)) {
		t.Fatalf("revoked beta sender still authenticates at alpha")
	}

	e2eDrain(t, pair.a)
	e2ePublishOnce(t, pair.b, "e2e-after-revoke-must-not-deliver")
	e2eExpectTimeout(t, pair.a, "e2e-after-revoke-must-not-deliver", 900*time.Millisecond)
}

// e2eLongPayload returns one long distinct payload for length-mode
// proxy matching.
func e2eLongPayload(seed string) string {
	return strings.Repeat(seed, 60)
}

// TestSecureE2E proves two real secure backends end to end per
// governance variant: mutual authentication, SEDP install, framed
// roundtrips both ways, MITM tamper/replay, repair-after-loss on
// the SIGN variant, and CRL revocation via suite reload.
func TestSecureE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips live UDP secure pair")
	}

	variants := []struct {
		name        string
		domain      uint32
		dataKind    string
		rtpsKind    string
		spdpEvery   time.Duration
		withProxy   bool
		withDrop    bool
		withRevoke  bool
		proxyMarker bool
	}{
		{name: "sign", domain: 76, dataKind: access.ProtectionSign, rtpsKind: access.ProtectionNone, spdpEvery: time.Second, withProxy: true, withDrop: true, withRevoke: true, proxyMarker: true},
		{name: "encrypt", domain: 77, dataKind: access.ProtectionEncrypt, rtpsKind: access.ProtectionNone, spdpEvery: time.Second, withProxy: true, proxyMarker: false},
		{name: "sign_srtps", domain: 78, dataKind: access.ProtectionSign, rtpsKind: access.ProtectionSign, spdpEvery: time.Second, withProxy: true, proxyMarker: true},
		{name: "sign_with_origin", domain: 79, dataKind: access.ProtectionSignWithOrigin, rtpsKind: access.ProtectionNone, spdpEvery: 10 * time.Millisecond},
		{name: "rtps_only_sign", domain: 80, dataKind: access.ProtectionNone, rtpsKind: access.ProtectionSign, spdpEvery: time.Second, withProxy: true, proxyMarker: true},
		{name: "rtps_only_encrypt", domain: 81, dataKind: access.ProtectionNone, rtpsKind: access.ProtectionEncrypt, spdpEvery: time.Second, withProxy: true},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			mat := e2eMaterialFor(t, variant.domain, variant.dataKind, variant.rtpsKind)
			pair := e2eSetupPair(t, mat, variant.domain, variant.spdpEvery)

			e2eWaitAuthenticated(t, pair)
			e2eAssertKeys(t, pair)

			e2eSubscribePair(t, pair)
			e2eWaitEndpoints(t, pair)

			e2ePublishUntilTaken(t, pair.a, pair.b, "e2e-"+variant.name+"-alpha-to-beta")
			e2ePublishUntilTaken(t, pair.b, pair.a, "e2e-"+variant.name+"-beta-to-alpha")
			e2eAssertWireSRTPSWrapped(t, pair, variant.dataKind, variant.rtpsKind)

			if variant.withProxy {
				spec := e2eProxySpec{
					tamperPayload: "e2e-" + variant.name + "-tamper-target",
					cleanPayload:  "e2e-" + variant.name + "-clean-after-tamper",
					replayPayload: "e2e-" + variant.name + "-replay-once",
					dropPayload:   "e2e-" + variant.name + "-drop-then-repair",
				}

				if variant.proxyMarker {
					spec.marker = []byte(spec.tamperPayload)
				} else {
					spec.tamperPayload = e2eLongPayload("e2e-" + variant.name + "-tamper-")
					spec.cleanPayload = e2eLongPayload("e2e-" + variant.name + "-clean-")
					spec.replayPayload = e2eLongPayload("e2e-" + variant.name + "-replay-")
					spec.dropPayload = e2eLongPayload("e2e-" + variant.name + "-drop-")
					spec.minLen = 500
					spec.requireSec = true
				}

				e2eRunProxyPhasesCustom(t, pair, spec, variant.withDrop)
			}

			if variant.withRevoke {
				e2eRunRevoke(t, pair)
			}
		})
	}
}

// e2eRunProxyPhasesCustom runs proxy phases with per-phase markers.
//
// Marker-mode phases each need their own marker (the phase
// payload), so this wrapper re-arms per phase via spec markers
// derived inside each run helper call site: tamper uses the tamper
// payload, replay the replay payload, drop the drop payload. For
// length mode the predicate is uniform across phases.
func e2eRunProxyPhasesCustom(t *testing.T, pair *e2ePair, spec e2eProxySpec, withDrop bool) {
	t.Helper()

	proxy := e2eNewProxy(t, pair)
	stopPincher := e2eStartPincher(pair, proxy.e2eProxyPort())

	defer func() {
		stopPincher()
		proxy.stop()
		e2ePinRoute(pair.a, pair.prefixB, pair.portB)
		e2ePinRoute(pair.b, pair.prefixA, pair.portA)
	}()

	time.Sleep(50 * time.Millisecond)

	tamperSpec := spec
	replaySpec := spec
	dropSpec := spec

	if spec.marker != nil {
		tamperSpec.marker = []byte(spec.tamperPayload)
		replaySpec.marker = []byte(spec.replayPayload)
		dropSpec.marker = []byte(spec.dropPayload)
	}

	e2eRunTamper(t, pair, proxy, tamperSpec)
	e2eRunReplay(t, pair, proxy, replaySpec)

	if withDrop {
		e2eRunDropRepair(t, pair, proxy, dropSpec)
	}
}

// e2eWireWrapApplies reports whether the wire-wrap assert runs for
// one governance variant: RTPS-only variants plus sign_srtps.
func e2eWireWrapApplies(dataKind, rtpsKind string) bool {
	if rtpsKind == access.ProtectionNone {
		return false
	}

	if dataKind == access.ProtectionNone {
		return true
	}

	return dataKind == access.ProtectionSign && rtpsKind == access.ProtectionSign
}

// e2eAssertWireSRTPSWrapped captures one framed publish through
// the proxy and asserts the DATA-bearing wire datagram is
// SRTPS-wrapped.
//
// It runs for RTPS-only governance variants (data NONE, RTPS
// protection set) and for sign_srtps (data SIGN, RTPS SIGN), and
// returns immediately for every other variant. The sign_srtps run
// matters because the tamper phase alone cannot prove SRTPS engaged
// on DATA: flipping a byte refuses delivery through the inner SEC
// triple either way. SIGN (GMAC) seals integrity only, so the assert
// is the outer SRTPS framing itself on the captured datagram that
// bears the publish payload. ENCRYPT (GCM) additionally hides the
// payload, so the long-payload capture also asserts no payload
// plaintext bytes are visible on the wire. The publish must still
// deliver intact through the same proxy route.
func e2eAssertWireSRTPSWrapped(t *testing.T, pair *e2ePair, dataKind, rtpsKind string) {
	t.Helper()

	if !e2eWireWrapApplies(dataKind, rtpsKind) {
		return
	}

	proxy := e2eNewProxy(t, pair)
	stopPincher := e2eStartPincher(pair, proxy.e2eProxyPort())

	defer func() {
		stopPincher()
		proxy.stop()
		e2ePinRoute(pair.a, pair.prefixB, pair.portB)
		e2ePinRoute(pair.b, pair.prefixA, pair.portA)
	}()

	time.Sleep(50 * time.Millisecond)

	payload := "e2e-rtps-only-sign-wire-wrap"

	if rtpsKind == access.ProtectionEncrypt {
		payload = e2eLongPayload("e2e-rtps-only-encrypt-")
		proxy.arm(e2eProxyCapture, nil, 500, true)
	} else {
		proxy.arm(e2eProxyCapture, []byte(payload), 0, false)
	}

	e2ePublishUntilTaken(t, pair.a, pair.b, payload)

	captured := proxy.capturedDatagram()
	proxy.disarm()

	if len(captured) == 0 {
		t.Fatalf("proxy captured no datagram for wire-wrap assert")
	}

	// SIGN (GMAC) leaves the payload readable, so the captured
	// datagram must bear the published payload: that is what makes
	// it the DATA datagram whose outer SRTPS framing is asserted
	// below, not some other wrapped control datagram. ENCRYPT hides
	// the payload by design and is asserted the other way round.
	if rtpsKind != access.ProtectionEncrypt && !bytes.Contains(captured, []byte(payload)) {
		t.Fatalf("captured wire-wrap datagram does not bear the publish payload")
	}

	_, subs, err := rtps.DecodeMessage(captured, nil)
	if err != nil {
		t.Fatalf("decode captured wire-wrap datagram: %v", err)
	}

	if !secIsSRTPSWrapped(subs) {
		t.Fatalf("captured DATA datagram is not SRTPS-wrapped, subs = %v", s6SubIDs(t, captured))
	}

	if rtpsKind == access.ProtectionEncrypt && bytes.Contains(captured, []byte("e2e-rtps-only-encrypt-")) {
		t.Fatalf("ENCRYPT wire-wrap datagram leaked payload plaintext")
	}
}

// rtpsOnlyDispatchFixture builds the authenticated RTPS-only receiver
// fixture for TestRTPSOnlyPlainIngressDispatch: the sender peer is
// authenticated against the suite, its writer is declared and
// upserted as a confirmed remote, and the participant SRTPS key for
// the sender prefix is installed by the per-case receiver builder in
// the test (each case gets a fresh store so replay claims never leak
// between cases).
func rtpsOnlyDispatchFixture(t *testing.T) (*ddssecurity.Suite, *SEDPIndex, *LocalParticipant, SEDPEndpoint, [12]byte) {
	t.Helper()

	suite, peerPEM := srtpsEgressSuiteWithPeer(t, access.ProtectionSign)

	peerCert, err := auth.ParseCertificatePEM(peerPEM)
	if err != nil {
		t.Fatalf("parse peer cert: %v", err)
	}

	peerPrefix, err := auth.AdjustedGUIDPrefix(peerCert)
	if err != nil {
		t.Fatalf("peer adjusted prefix: %v", err)
	}

	var prefixArr [12]byte
	copy(prefixArr[:], peerPrefix[:])

	err = suite.AuthenticatePeer(hex.EncodeToString(peerPrefix[:]), peerPEM)
	if err != nil {
		t.Fatalf("authenticate sender peer: %v", err)
	}

	var senderPrefixSED SEDPGUIDPrefix
	copy(senderPrefixSED[:], peerPrefix[:])

	senderIndex, err := NewSEDPIndex(senderPrefixSED, 0)
	if err != nil {
		t.Fatalf("sender index: %v", err)
	}

	ep, err := senderIndex.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare sender writer: %v", err)
	}

	receiverIndex := mustSEDPIndexWithPrefix(t, 0x5A)

	err = receiverIndex.UpsertRemote(ep)
	if err != nil {
		t.Fatalf("upsert remote writer: %v", err)
	}

	receiverLocal, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x7A})
	if err != nil {
		t.Fatalf("receiver local: %v", err)
	}

	return suite, receiverIndex, receiverLocal, ep, prefixArr
}

// TestRTPSOnlyPlainIngressDispatch pins the RTPS-only ingress split at
// dispatch level: under DataProtection NONE plus RTPSProtection SIGN
// governance, a wire-plain DATA datagram from an authenticated,
// SEDP-confirmed writer still drops (no SRTPS wrap, strict gate),
// while the identical datagram inside a verified SRTPS wrap delivers
// intact, and a tampered wrap drops whole. The egress mirror allows
// RTPS-only plain because the sendToPortsHosts choke seals it.
func TestRTPSOnlyPlainIngressDispatch(t *testing.T) {
	t.Parallel()

	suite, receiverIndex, receiverLocal, ep, prefixArr := rtpsOnlyDispatchFixture(t)

	// Egress mirror: RTPS-only governance allows the pre-send gate;
	// sendToPortsHosts owns the actual SRTPS seal or fail-closed deny.
	probe := &Backend{secSuite: suite}
	if err := probe.checkPlainEgressAllowed(ep.DDSTopic, 0); err != nil {
		t.Fatalf("RTPS-only egress gate denied: %v", err)
	}

	newReceiver := func() *Backend {
		return &Backend{
			secSuite:    suite,
			cryptoStore: srtpsStore(t, prefixArr),
			sedp:        receiverIndex,
			local:       receiverLocal,
			domainID:    0,
			fragReasm:   newFragReassembler(nil),
		}
	}

	writerEntity := rtps.EntityID(ep.ID.Entity)
	plain := srtpsDataDatagram(t, prefixArr, writerEntity, "rtps-only-plain")

	// Wire-plain DATA under RTPS governance drops whole, even from an
	// authenticated sender with a confirmed writer.
	plainReceiver := newReceiver()
	plainCh := make(chan dataItem, 4)
	plainReceiver.dispatchRTPS(context.Background(), plain, plainReceiver.spdpCh, plainReceiver.sedpCh, plainCh)

	if len(plainCh) != 0 {
		t.Fatalf("wire-plain DATA under RTPS-only governance queued %d, want drop", len(plainCh))
	}

	// The same DATA inside a verified SRTPS wrap delivers intact:
	// message-level protection satisfies the RTPS kind.
	wrappedReceiver := newReceiver()
	wrappedCh := make(chan dataItem, 4)
	wrapped := srtpsWrapDatagram(t, plain, secKindAES256GMAC, 1, false)
	wrappedReceiver.dispatchRTPS(context.Background(), wrapped, wrappedReceiver.spdpCh, wrappedReceiver.sedpCh, wrappedCh)

	if len(wrappedCh) != 1 {
		t.Fatalf("SRTPS-wrapped plain DATA under RTPS-only governance queued %d, want 1", len(wrappedCh))
	}

	item := <-wrappedCh
	if string(item.payload) != "rtps-only-plain" {
		t.Fatalf("SRTPS-wrapped payload = %q, want rtps-only-plain", item.payload)
	}

	// A tampered wrap still drops whole instead of leaking the inner
	// plain submessage unverified.
	tamperedReceiver := newReceiver()
	tamperedCh := make(chan dataItem, 4)
	tampered := srtpsWrapDatagram(t, plain, secKindAES256GMAC, 2, true)
	tamperedReceiver.dispatchRTPS(context.Background(), tampered, tamperedReceiver.spdpCh, tamperedReceiver.sedpCh, tamperedCh)

	if len(tamperedCh) != 0 {
		t.Fatalf("tampered SRTPS wrap queued %d, want drop whole datagram", len(tamperedCh))
	}
}
