// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
)

// hsGovernance returns domain-zero governance for handshake tests.
//
// Discovery, liveliness, and RTPS protections are NONE so plain SPDP and
// plain handshake generics may bootstrap; topic data and metadata are SIGN.
// The allow-list carries both names secure announce negotiation requires
// (ECDSA plus ECDHE) plus AES256+GCM.
func hsGovernance() []byte {
	rule := `<domain_rule><domains><id>0</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>NONE</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDSA+P256+SHA256</algorithm><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>rt/chatter</topic_expression>` +
		`<enable_discovery_protection>false</enable_discovery_protection>` +
		`<enable_liveliness_protection>false</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>SIGN</metadata_protection_kind>` +
		`<data_protection_kind>SIGN</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule>`

	return []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)
}

// hsLateGovernance returns wildcard-topic governance for the late
// writer test: discovery, liveliness, and RTPS protections are NONE
// so plain SPDP and plain handshake generics may bootstrap, while
// every topic's data and metadata are SIGN.
func hsLateGovernance() []byte {
	rule := `<domain_rule><domains><id>0</id></domains>` +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>NONE</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDSA+P256+SHA256</algorithm><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>*</topic_expression>` +
		`<enable_discovery_protection>false</enable_discovery_protection>` +
		`<enable_liveliness_protection>false</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>SIGN</metadata_protection_kind>` +
		`<data_protection_kind>SIGN</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule>`

	return []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)
}

// hsLatePermissions returns wildcard-topic grants for local plus peer.
func hsLatePermissions() []byte {
	return r3PermissionsForTopic("*")
}

// hsLeaf generates one P-256 leaf chained to ca.
func hsLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, serial int64) (*x509.Certificate, []byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return cert, certPEM, keyPEM
}

// hsWriteFile writes one fixture file under dir.
func hsWriteFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)

	err := os.WriteFile(path, content, 0o600)
	if err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}

	return path
}

// hsSecurityConfig builds one enabled SecurityConfig for cn under ca.
func hsSecurityConfig(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, caPEM []byte, cn string, serial int64) (SecurityConfig, *x509.Certificate) {
	t.Helper()

	return hsSecurityConfigDocs(t, ca, caKey, caPEM, cn, serial, hsGovernance(), r3Permissions())
}

// hsSecurityConfigDocs builds one enabled SecurityConfig over caller
// governance plus permissions documents.
func hsSecurityConfigDocs(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, caPEM []byte, cn string, serial int64, gov, perms []byte) (SecurityConfig, *x509.Certificate) {
	t.Helper()

	cert, certPEM, keyPEM := hsLeaf(t, ca, caKey, cn, serial)

	govSigned, err := access.SignEnvelope(gov, ca, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(perms, ca, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	dir := t.TempDir()

	cfg := SecurityConfig{
		Enabled:                 true,
		IdentityCertificatePath: hsWriteFile(t, dir, "cert.pem", certPEM),
		IdentityPrivateKeyPath:  hsWriteFile(t, dir, "key.pem", keyPEM),
		IdentityCAPath:          hsWriteFile(t, dir, "identity-ca.pem", caPEM),
		PermissionsCAPath:       hsWriteFile(t, dir, "ca.pem", caPEM),
		GovernancePath:          hsWriteFile(t, dir, "governance.xml", govSigned),
		PermissionsDocumentPath: hsWriteFile(t, dir, "permissions.xml", permsSigned),
	}

	return cfg, cert
}

// hsNewBackend builds one secure backend from cfg.
func hsNewBackend(t *testing.T, cfg SecurityConfig) *Backend {
	t.Helper()

	clearBackendEnv(t)

	backend, err := NewBackendWithClock(PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security:    cfg,
	}, SystemClock())
	if err != nil {
		t.Fatalf("secure backend: %v", err)
	}

	backend.spdpInterval = 10 * time.Millisecond
	backend.sedpInterval = 10 * time.Millisecond

	return backend
}

// hsLocalPrefix returns the joined local participant prefix.
func hsLocalPrefix(t *testing.T, backend *Backend) GUIDPrefix {
	t.Helper()

	backend.mu.RLock()
	defer backend.mu.RUnlock()

	if backend.local == nil {
		t.Fatalf("backend has no local participant")
	}

	return backend.local.GUID().Prefix
}

// hsHexPrefix renders one prefix as the Manager identity string.
func hsHexPrefix(prefix GUIDPrefix) string {
	return hex.EncodeToString(prefix[:])
}

// hsCompleted reports driver completion for one remote.
func hsCompleted(backend *Backend, remote string) bool {
	backend.mu.RLock()
	driver := backend.secureHS
	backend.mu.RUnlock()

	if driver == nil {
		return false
	}

	driver.mu.Lock()
	defer driver.mu.Unlock()

	sess, ok := driver.peers[remote]

	return ok && sess.completed
}

// hsLookupOK reports a key store hit for one owner at revision one.
func hsLookupOK(backend *Backend, owner [16]byte) bool {
	backend.mu.RLock()
	store := backend.cryptoStore
	backend.mu.RUnlock()

	if store == nil {
		return false
	}

	_, err := store.Lookup(owner, secureHandshakeKeyID, secureHandshakeRevision)

	return err == nil
}

// hsPubGUID16 returns the default publisher writer GUID16.
func hsPubGUID16(backend *Backend) [16]byte {
	backend.mu.RLock()
	defer backend.mu.RUnlock()

	var out [16]byte
	copy(out[:], backend.pubGUID[:])

	return out
}

// TestSecureHandshakeTwoBackends pins the full bootstrap: plain SPDP with
// tokens kicks the handshake, both sides authenticate and complete volatile
// key exchange, routes install only post-auth, and handshake generics never
// reach the user data queue.
//
// DATA delivery over the negotiated keys depends on the data sealing fixes
// (trailing heartbeat reseal) owned by another agent, so this test asserts
// authentication plus keystore records instead of sample delivery.
//
//nolint:gocognit,cyclop // join plus poll plus keystore asserts share one live flow by design
func TestSecureHandshakeTwoBackends(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-ca", 77)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "local", 3001)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "peer", 3002)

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

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixA := hsLocalPrefix(t, backendA)
	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(prefixA)
	hexB := hsHexPrefix(prefixB)

	pubA := hsPubGUID16(backendA)
	pubB := hsPubGUID16(backendB)
	partA := participantGUID16(prefixA)
	partB := participantGUID16(prefixB)

	authBoth := func() bool {
		return backendA.secSuite.IsAuthenticated(hexB) &&
			backendB.secSuite.IsAuthenticated(hexA) &&
			backendA.handshake.Authenticated(hexB) &&
			backendB.handshake.Authenticated(hexA)
	}

	keysBoth := func() bool {
		return hsLookupOK(backendA, pubB) &&
			hsLookupOK(backendB, pubA) &&
			hsLookupOK(backendA, partB) &&
			hsLookupOK(backendB, partA) &&
			hsLookupOK(backendA, pubA) &&
			hsLookupOK(backendB, pubB)
	}

	routesBoth := func() bool {
		return len(backendA.snapshotRoutes()) != 0 && len(backendB.snapshotRoutes()) != 0
	}

	deadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(deadline) {
		if authBoth() && keysBoth() && routesBoth() && hsCompleted(backendA, hexB) && hsCompleted(backendB, hexA) {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !authBoth() {
		t.Fatalf("not mutually authenticated: A suite=%v manager=%v, B suite=%v manager=%v",
			backendA.secSuite.IsAuthenticated(hexB), backendA.handshake.Authenticated(hexB),
			backendB.secSuite.IsAuthenticated(hexA), backendB.handshake.Authenticated(hexA))
	}

	if !hsCompleted(backendA, hexB) || !hsCompleted(backendB, hexA) {
		t.Fatalf("completion hooks incomplete: A=%v B=%v", hsCompleted(backendA, hexB), hsCompleted(backendB, hexA))
	}

	if !keysBoth() {
		t.Fatalf("keystore records missing: A pubB=%v partB=%v pubA=%v, B pubA=%v partA=%v pubB=%v",
			hsLookupOK(backendA, pubB), hsLookupOK(backendA, partB), hsLookupOK(backendA, pubA),
			hsLookupOK(backendB, pubA), hsLookupOK(backendB, partA), hsLookupOK(backendB, pubB))
	}

	if !routesBoth() {
		t.Fatalf("SPDP routes not installed post-auth: A=%v B=%v", backendA.snapshotRoutes(), backendB.snapshotRoutes())
	}

	backendA.mu.RLock()
	remotesA := backendA.remotes
	backendA.mu.RUnlock()
	backendB.mu.RLock()
	remotesB := backendB.remotes
	backendB.mu.RUnlock()

	if remotesA == nil || remotesA.Len() != 1 {
		t.Fatalf("A remote table = %v, want 1 entry", remotesA)
	}

	if remotesB == nil || remotesB.Len() != 1 {
		t.Fatalf("B remote table = %v, want 1 entry", remotesB)
	}

	for name, backend := range map[string]*Backend{"A": backendA, "B": backendB} {
		backend.mu.RLock()
		dataCh := backend.dataCh
		backend.mu.RUnlock()

		if len(dataCh) != 0 {
			t.Fatalf("backend %s queued %d handshake samples to user path, want 0", name, len(dataCh))
		}
	}
}

// TestSecureHandshakePlainIngressGates pins the bootstrap gates on bare
// backends: plain user DATA and token-less SPDP drop pre-auth in secure
// mode, while token-bearing SPDP alive passes the gate (install refused
// later by the SPDP handler until authentication completes).
func TestSecureHandshakePlainIngressGates(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-gate-ca", 78)

	cfgB, certB := hsSecurityConfig(t, ca, caKey, caPEM, "beta", 3003)

	suite, err := cfgB.BuildSuite()
	if err != nil {
		t.Fatalf("build suite: %v", err)
	}

	backend := &Backend{secSuite: suite, domainID: 0}

	// Plain user DATA from an unauthenticated spoofed prefix drops.
	var spoofPrefix [12]byte
	spoofPrefix[0] = 0xAA
	spoofHeader := rtps.DefaultHeader(spoofPrefix)

	plainSub, err := rtps.Data{
		WriterID:       rtps.EntityID{0x00, 0x00, 0x02, 0x03},
		SequenceNumber: 1,
		Payload:        []byte("spoofed-plain"),
	}.Submessage(true)
	if err != nil {
		t.Fatalf("plain data sub: %v", err)
	}

	plainMsg, err := rtps.EncodeMessage(spoofHeader, []rtps.RawSubmessage{plainSub})
	if err != nil {
		t.Fatalf("encode plain data: %v", err)
	}

	dataCh := make(chan dataItem, 4)
	backend.dispatchRTPS(context.Background(), plainMsg, make(chan []byte, 1), make(chan []byte, 1), dataCh)

	if len(dataCh) != 0 {
		t.Fatalf("plain DATA pre-auth queued %d, want 0", len(dataCh))
	}

	// Token-less plain SPDP alive drops at the gate in secure mode.
	var guid GUID
	copy(guid.Prefix[:], spoofPrefix[:])
	guid.EntityID = participantEntityID

	alive, err := MarshalAlivePacket(guid, 0, 1, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	spdpCh := make(chan []byte, 1)
	backend.dispatchRTPS(context.Background(), alive, spdpCh, make(chan []byte, 1), make(chan dataItem, 1))

	if len(spdpCh) != 0 {
		t.Fatalf("token-less SPDP queued %d, want 0", len(spdpCh))
	}

	// Token-bearing plain SPDP alive passes the bootstrap gate and queues
	// for the SPDP handler, which refuses installation pre-auth.
	secureAlive, err := MarshalAlivePacketSecure(guid, 0, 1, DefaultLeaseDuration, []string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256"}, certB, "CN=hs-gate-ca")
	if err != nil {
		t.Fatalf("marshal secure alive: %v", err)
	}

	secureCh := make(chan []byte, 1)
	backend.dispatchRTPS(context.Background(), secureAlive, secureCh, make(chan []byte, 1), make(chan dataItem, 1))

	if len(secureCh) != 1 {
		t.Fatalf("token-bearing SPDP queued %d, want 1 (bootstrap exemption)", len(secureCh))
	}

	// Tolerance mode keeps the legacy passes byte-identical.
	tolerant := &Backend{domainID: 0}
	tolerantDataCh := make(chan dataItem, 4)
	tolerant.dispatchRTPS(context.Background(), plainMsg, make(chan []byte, 1), make(chan []byte, 1), tolerantDataCh)

	if len(tolerantDataCh) != 1 {
		t.Fatalf("tolerance plain DATA queued %d, want 1", len(tolerantDataCh))
	}
}

// TestSecureHandshakePreAuthAnnouncementFirstPortsWin pins the M1b
// residual fix at driver level: the first pre-auth announcement sets
// session ports and hosts, a later spoofed pre-auth announcement for
// the same remote does not overwrite them, the post-auth renotify
// overwrites them, and neither an authenticated nor a completed
// session overwrites through the plain note path; only the explicit
// authenticated renotify may move recorded locators.
func TestSecureHandshakePreAuthAnnouncementFirstPortsWin(t *testing.T) {
	t.Parallel()

	backend := &Backend{domainID: 0}

	local, err := NewLocalParticipantWithPrefix(0, DefaultLeaseDuration, GUIDPrefix{0x01})
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	backend.local = local

	driver := &secureHandshakeDriver{backend: backend, peers: make(map[string]*securePeerSession)}
	backend.secureHS = driver

	annFor := func(first byte, port uint16, host string) Announcement {
		var ann Announcement

		ann.Alive = true
		ann.GUID.Prefix[0] = first
		ann.GUID.EntityID = participantEntityID

		if port != 0 {
			ann.Ports = []uint16{port}
		}

		if host != "" {
			ann.Hosts = []string{host}
		}

		return ann
	}

	sessionFor := func(first byte) *securePeerSession {
		var prefix GUIDPrefix

		prefix[0] = first

		driver.mu.Lock()
		defer driver.mu.Unlock()

		sess := driver.peers[hex.EncodeToString(prefix[:])]
		if sess == nil {
			t.Fatalf("driver session for %x missing", first)
		}

		return sess
	}

	assertLocators := func(sess *securePeerSession, wantPorts []int, wantHosts []string, what string) {
		t.Helper()

		driver.mu.Lock()
		defer driver.mu.Unlock()

		if !slices.Equal(sess.ports, wantPorts) {
			t.Fatalf("%s ports = %v, want %v", what, sess.ports, wantPorts)
		}

		if !slices.Equal(sess.hosts, wantHosts) {
			t.Fatalf("%s hosts = %v, want %v", what, sess.hosts, wantHosts)
		}
	}

	// First pre-auth announcement wins and still arms initiation.
	driver.noteAnnouncement(annFor(0x77, 1111, "192.0.2.66"))

	sess := sessionFor(0x77)
	assertLocators(sess, []int{1111}, []string{"192.0.2.66"}, "first pre-auth")

	driver.mu.Lock()
	authenticated := sess.authenticated
	initiatorPending := sess.initiatorPending
	driver.mu.Unlock()

	if authenticated {
		t.Fatalf("first pre-auth announcement marked session authenticated")
	}

	if !initiatorPending {
		t.Fatalf("first pre-auth announcement did not arm initiator scheduling")
	}

	// A spoofed second pre-auth announcement must not redirect.
	spoof := annFor(0x77, 9999, "198.51.100.99")
	driver.noteAnnouncement(spoof)
	assertLocators(sess, []int{1111}, []string{"192.0.2.66"}, "spoofed second pre-auth")

	// Post-auth renotify overwrites with authenticated values.
	backend.renotifySecureHandshakeAfterAuth(spoof)
	assertLocators(sess, []int{9999}, []string{"198.51.100.99"}, "post-auth renotify")

	driver.mu.Lock()
	authenticated = sess.authenticated
	driver.mu.Unlock()

	if !authenticated {
		t.Fatalf("post-auth renotify did not mark session authenticated")
	}

	// Once authenticated, plain announcements still do not overwrite:
	// only the explicit authenticated renotify path may move recorded
	// locators.
	driver.noteAnnouncement(annFor(0x77, 3333, "192.0.2.68"))
	assertLocators(sess, []int{9999}, []string{"198.51.100.99"}, "authenticated session plain note")

	backend.renotifySecureHandshakeAfterAuth(annFor(0x77, 3333, "192.0.2.68"))
	assertLocators(sess, []int{3333}, []string{"192.0.2.68"}, "authenticated session renotify")

	// A completed session does not overwrite through the plain path
	// either, even before any authenticated flag is present.
	driver.noteAnnouncement(annFor(0x78, 4444, "192.0.2.69"))

	completedSess := sessionFor(0x78)

	driver.mu.Lock()
	completedSess.completed = true
	driver.mu.Unlock()

	driver.noteAnnouncement(annFor(0x78, 5555, "192.0.2.70"))
	assertLocators(completedSess, []int{4444}, []string{"192.0.2.69"}, "completed session plain note")

	backend.renotifySecureHandshakeAfterAuth(annFor(0x78, 5555, "192.0.2.70"))
	assertLocators(completedSess, []int{5555}, []string{"192.0.2.70"}, "completed session renotify")

	// An empty first announcement records nothing, so the next
	// pre-auth announcement may still populate the locators.
	driver.noteAnnouncement(annFor(0x79, 0, ""))
	driver.noteAnnouncement(annFor(0x79, 6666, "192.0.2.71"))
	assertLocators(sessionFor(0x79), []int{6666}, []string{"192.0.2.71"}, "empty first then populated")
}

// TestSecureHandshakeDriverDropRemote pins driver cleanup semantics.
func TestSecureHandshakeDriverDropRemote(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-drop-ca", 79)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "alpha", 3004)

	backend := hsNewBackend(t, cfgA)

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	err := backend.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "hs-drop"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	driver := backend.ensureSecureHandshake()
	if driver == nil {
		t.Fatalf("driver missing in secure mode")
	}

	remote := "00112233445566778899aabb"

	driver.mu.Lock()
	sess := driver.sessionLocked(GUIDPrefix{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}, remote)
	sess.secret = []byte{1, 2, 3}
	driver.mu.Unlock()

	backend.dropRemoteHandshake(remote)

	driver.mu.Lock()
	_, present := driver.peers[remote]
	driver.mu.Unlock()

	if present {
		t.Fatalf("dropRemoteHandshake left session for %s", remote)
	}

	// Dropping an unknown remote is a no-op and never panics.
	backend.dropRemoteHandshake("ffffffffffffffffffffffff")

	if backend.secSuite.IsAuthenticated(remote) {
		t.Fatalf("unknown remote authenticated, want false")
	}
}

// TestSecureHandshakeEvictParticipantDropsDriverSession pins eviction
// wiring on a real handshake: two backends authenticate mutually,
// then final participant eviction on alpha drops the handshake
// driver session (zeroing its retained secret), the keystore records
// for beta, and beta's authentication on both the Manager and the
// suite, so the evicted peer authorizes nothing afterward. Beta's
// own view of alpha is untouched: eviction is local state only.
//
//nolint:gocognit,cyclop // two-backend handshake plus eviction asserts share one live flow by design
func TestSecureHandshakeEvictParticipantDropsDriverSession(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-evict-ca", 82)

	cfgA, _ := hsSecurityConfig(t, ca, caKey, caPEM, "alpha", 3010)
	cfgB, _ := hsSecurityConfig(t, ca, caKey, caPEM, "beta", 3011)

	backendA := hsNewBackend(t, cfgA)
	backendB := hsNewBackend(t, cfgB)

	defer func() {
		err := backendA.Close()
		if err != nil {
			t.Errorf("close A: %v", err)
		}
	}()

	// Beta is closed explicitly before eviction below so no fresh
	// announcement re-kicks the handshake on alpha mid-assert.

	ctx := context.Background()

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-evict-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-evict-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	prefixB := hsLocalPrefix(t, backendB)
	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(prefixB)
	pubB := hsPubGUID16(backendB)
	partB := participantGUID16(prefixB)

	authenticated := func() bool {
		return backendA.secSuite.IsAuthenticated(hexB) &&
			backendA.handshake.Authenticated(hexB) &&
			backendB.secSuite.IsAuthenticated(hexA) &&
			backendB.handshake.Authenticated(hexA)
	}

	keysInstalled := func() bool {
		return hsLookupOK(backendA, pubB) && hsLookupOK(backendA, partB)
	}

	deadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(deadline) {
		if authenticated() && keysInstalled() && hsCompleted(backendA, hexB) && hsCompleted(backendB, hexA) {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !authenticated() {
		t.Fatalf("not mutually authenticated before evict: A suite=%v manager=%v, B suite=%v manager=%v",
			backendA.secSuite.IsAuthenticated(hexB), backendA.handshake.Authenticated(hexB),
			backendB.secSuite.IsAuthenticated(hexA), backendB.handshake.Authenticated(hexA))
	}

	if !keysInstalled() {
		t.Fatalf("beta keys missing before evict: writer=%v participant=%v",
			hsLookupOK(backendA, pubB), hsLookupOK(backendA, partB))
	}

	// Track beta's writer like a discovered remote so participant
	// eviction collects it for per-writer key cleanup.
	var writerGUID WriterGUID
	copy(writerGUID[:], pubB[:])

	backendA.mu.Lock()
	backendA.sedpHighSeq[writerGUID] = 1
	backendA.mu.Unlock()

	// Plant a sentinel secret in the live driver session; eviction
	// must zero it as it drops the session.
	driver := backendA.ensureSecureHandshake()
	if driver == nil {
		t.Fatalf("driver missing in secure mode")
	}

	driver.mu.Lock()
	sess := driver.peers[hexB]
	if sess == nil {
		driver.mu.Unlock()
		t.Fatalf("no driver session for beta before evict")
	}

	sess.secret = []byte{1, 2, 3}
	driver.mu.Unlock()

	err = backendB.Close()
	if err != nil {
		t.Fatalf("close B: %v", err)
	}

	// Let any in-flight beta announcement land before evicting so
	// the post-eviction driver assert observes a quiet alpha.
	time.Sleep(100 * time.Millisecond)

	backendA.evictParticipant(prefixB)

	driver.mu.Lock()
	_, present := driver.peers[hexB]
	driver.mu.Unlock()

	if present {
		t.Fatalf("evictParticipant left driver session for %s", hexB)
	}

	for _, b := range sess.secret {
		if b != 0 {
			t.Fatalf("evictParticipant left retained secret byte %d, want zeroed", b)
		}
	}

	if backendA.handshake.Authenticated(hexB) {
		t.Fatalf("Manager authentication for %s survived evictParticipant", hexB)
	}

	if backendA.secSuite.IsAuthenticated(hexB) {
		t.Fatalf("suite authentication for %s survived evictParticipant", hexB)
	}

	if hsLookupOK(backendA, pubB) {
		t.Fatalf("writer key survived evictParticipant")
	}

	if hsLookupOK(backendA, partB) {
		t.Fatalf("participant key survived evictParticipant")
	}

	if !backendB.handshake.Authenticated(hexA) || !backendB.secSuite.IsAuthenticated(hexA) {
		t.Fatalf("eviction on alpha disturbed beta's authentication of alpha")
	}
}

// TestSecureHandshakeLateWriterDelivery pins lazy registration for
// writers declared after handshake completion: a new writer declared
// and published after both sides completed must seal under freshly
// registered local material, re-exchange that material over the
// volatile channel, and deliver to the peer. Before the lazy hook
// the first seal missed the keystore forever and publish failed.
//
//nolint:gocognit,cyclop // pair setup plus publish loop share one live flow by design
func TestSecureHandshakeLateWriterDelivery(t *testing.T) {
	ca, caKey, caPEM := secureConstructionCA(t, "hs-late-ca", 81)

	cfgA, _ := hsSecurityConfigDocs(t, ca, caKey, caPEM, "local", 3008, hsLateGovernance(), hsLatePermissions())
	cfgB, _ := hsSecurityConfigDocs(t, ca, caKey, caPEM, "peer", 3009, hsLateGovernance(), hsLatePermissions())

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

	err := backendA.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-late-alpha"})
	if err != nil {
		t.Fatalf("join A: %v", err)
	}

	err = backendB.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "hs-late-beta"})
	if err != nil {
		t.Fatalf("join B: %v", err)
	}

	hexA := hsHexPrefix(hsLocalPrefix(t, backendA))
	hexB := hsHexPrefix(hsLocalPrefix(t, backendB))

	deadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(deadline) {
		if hsCompleted(backendA, hexB) && hsCompleted(backendB, hexA) {
			break
		}

		time.Sleep(25 * time.Millisecond)
	}

	if !hsCompleted(backendA, hexB) || !hsCompleted(backendB, hexA) {
		t.Fatalf("handshakes incomplete before late declare: A=%v B=%v", hsCompleted(backendA, hexB), hsCompleted(backendB, hexA))
	}

	// Capture the default publisher GUID before the first publish: the
	// publish path aligns the static publisher onto the SEDP writer
	// entity, after which hsPubGUID16 would name the late writer.
	defaultPubA := hsPubGUID16(backendA)

	// Declare the late writer only now, after completion on both
	// sides, so it cannot have been registered at handshake time.
	backendA.mu.RLock()
	sedpA := backendA.sedp
	backendA.mu.RUnlock()

	if sedpA == nil {
		t.Fatalf("backend A has no SEDP index")
	}

	ep, err := sedpA.DeclareWriter("/late", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare late writer: %v", err)
	}

	lateGUID := writerGUIDFromEndpoint(ep.ID)

	var late16 [16]byte
	copy(late16[:], lateGUID[:])

	if late16 == hsPubGUID16(backendA) {
		t.Fatalf("late writer %x collides with default publisher GUID", late16)
	}

	if hsLookupOK(backendA, late16) || hsLookupOK(backendB, late16) {
		t.Fatalf("late writer %x registered before first publish, want unregistered", late16)
	}

	err = backendB.Subscribe(ctx, "/late", "std_msgs__msg__String", StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe B late: %v", err)
	}

	payload := []byte("late-sealed")
	msg := dataplane.OutgoingMessage{
		TopicName: "/late",
		TypeName:  "std_msgs__msg__String",
		Payload:   payload,
	}

	delivered := false

	var lastErr error

	lateDeadline := time.Now().Add(20 * time.Second)

	for time.Now().Before(lateDeadline) && !delivered {
		pubErr := backendA.PublishBytes(ctx, msg)
		if pubErr != nil {
			lastErr = pubErr

			time.Sleep(100 * time.Millisecond)

			continue
		}

		takeCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)

		got, terr := backendB.TakeBytes(takeCtx)
		cancel()

		if terr != nil {
			lastErr = terr

			time.Sleep(100 * time.Millisecond)

			continue
		}

		if got.TopicName != "/late" {
			t.Fatalf("late topic = %q, want /late", got.TopicName)
		}

		if string(got.Payload) != string(payload) {
			t.Fatalf("late payload = %q, want %q", got.Payload, payload)
		}

		delivered = true
	}

	if !delivered {
		t.Fatalf("late writer delivery failed: last err %v", lastErr)
	}

	if !hsLookupOK(backendA, late16) {
		t.Fatalf("late writer %x missing from sender keystore after publish", late16)
	}

	if !hsLookupOK(backendB, late16) {
		t.Fatalf("late writer %x missing from receiver keystore after delivery", late16)
	}

	// Per-writer distinct material (M9): the late writer owns its own
	// master bytes on both sides, never a copy of another record's.
	for name, backend := range map[string]*Backend{"A": backendA, "B": backendB} {
		backend.mu.RLock()
		store := backend.cryptoStore
		backend.mu.RUnlock()

		lateRec, err := store.Lookup(late16, secureHandshakeKeyID, secureHandshakeRevision)
		if err != nil {
			t.Fatalf("backend %s late lookup: %v", name, err)
		}

		pubRec, err := store.Lookup(defaultPubA, secureHandshakeKeyID, secureHandshakeRevision)
		if err != nil {
			t.Fatalf("backend %s pub lookup: %v", name, err)
		}

		if string(lateRec.SenderKey) == string(pubRec.SenderKey) {
			t.Fatalf("backend %s late writer shares master sender key with default publisher", name)
		}

		if string(lateRec.Salt) == string(pubRec.Salt) {
			t.Fatalf("backend %s late writer shares master salt with default publisher", name)
		}
	}
}
