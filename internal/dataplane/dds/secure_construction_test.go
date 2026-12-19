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
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// secureConstructionMaterial carries one generated CA fixture set.
type secureConstructionMaterial struct {
	// cfg is an enabled SecurityConfig over the generated files.
	cfg SecurityConfig
	// peerPEM is the PEM peer certificate chained to the identity CA.
	peerPEM []byte
}

// secureConstructionCA generates one self-signed ECDSA CA.
func secureConstructionCA(t *testing.T, cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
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

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return cert, key, pemBytes
}

// secureConstructionLeaf generates one leaf chained to ca and returns
// its certificate and private key PEM encodings.
func secureConstructionLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, serial int64) ([]byte, []byte) {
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

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM
}

// secureConstructionGovernance returns a domain-zero governance payload.
func secureConstructionGovernance() []byte {
	rule := `<domain_rule><domains><id>0</id></domains>` +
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
		`</topic_rule></topic_access_rules></domain_rule>`

	return []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)
}

// secureConstructionWrite writes one fixture file and returns its path.
func secureConstructionWrite(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)

	err := os.WriteFile(path, content, 0o600)
	if err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}

	return path
}

// secureConstructionMaterialFor builds CA material for construction tests.
//
// With split true the identity and permissions CAs differ and the
// documents are signed by the permissions CA; otherwise one CA fills
// both roles. With revokePeer true the CRL file revokes the peer leaf.
func secureConstructionMaterialFor(t *testing.T, split, revokePeer bool) *secureConstructionMaterial {
	t.Helper()

	identityCA, identityKey, identityCAPEM := secureConstructionCA(t, "secure-identity-ca", 1)

	permsCert, permsKey, permsCAPEM := identityCA, identityKey, identityCAPEM
	if split {
		permsCert, permsKey, permsCAPEM = secureConstructionCA(t, "secure-permissions-ca", 2)
	}

	localPEM, localKeyPEM := secureConstructionLeaf(t, identityCA, identityKey, "local", 1001)
	peerPEM, _ := secureConstructionLeaf(t, identityCA, identityKey, "peer", 1002)

	govSigned, err := access.SignEnvelope(secureConstructionGovernance(), permsCert, permsKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permsSigned, err := access.SignEnvelope(r3Permissions(), permsCert, permsKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	dir := t.TempDir()

	cfg := SecurityConfig{
		Enabled:                 true,
		IdentityCertificatePath: secureConstructionWrite(t, dir, "cert.pem", localPEM),
		IdentityPrivateKeyPath:  secureConstructionWrite(t, dir, "key.pem", localKeyPEM),
		IdentityCAPath:          secureConstructionWrite(t, dir, "identity-ca.pem", identityCAPEM),
		PermissionsCAPath:       secureConstructionWrite(t, dir, "permissions-ca.pem", permsCAPEM),
		GovernancePath:          secureConstructionWrite(t, dir, "governance.xml", govSigned),
		PermissionsDocumentPath: secureConstructionWrite(t, dir, "permissions.xml", permsSigned),
	}

	if revokePeer {
		crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: time.Now().Add(-time.Hour),
			NextUpdate: time.Now().Add(24 * time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{
				{SerialNumber: big.NewInt(1002), RevocationTime: time.Now()},
			},
		}, identityCA, identityKey)
		if err != nil {
			t.Fatalf("create CRL: %v", err)
		}

		cfg.CRLPath = secureConstructionWrite(t, dir, "crl.pem", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}))
	}

	return &secureConstructionMaterial{cfg: cfg, peerPEM: peerPEM}
}

// TestPeerConfigZeroSecurityTolerance pins zero Security as tolerance.
//
// The zero value constructs exactly as before with no suite and no
// secure GUID, while an enabled config missing identity paths fails
// validation closed through PeerConfig.Validate and normalization.
func TestPeerConfigZeroSecurityTolerance(t *testing.T) {
	clearBackendEnv(t)

	cfg := DefaultPeerConfig()

	err := cfg.Validate()
	if err != nil {
		t.Fatalf("default peer config: %v", err)
	}

	normed, err := NormalizePeerConfig(cfg)
	if err != nil {
		t.Fatalf("normalize default: %v", err)
	}

	if normed.Security.Enabled {
		t.Fatalf("zero security must stay disabled")
	}

	backend, err := NewBackendWithClock(cfg, SystemClock())
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	if backend.secSuite != nil {
		t.Fatalf("tolerance backend must carry no suite")
	}

	if backend.secureGUIDSet {
		t.Fatalf("tolerance backend must not set a secure GUID")
	}

	err = backend.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}

	bad := PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security:    SecurityConfig{Enabled: true},
	}

	err = bad.Validate()
	if !errors.Is(err, ErrSecurityConfigInvalid) {
		t.Fatalf("enabled without paths validate = %v, want ErrSecurityConfigInvalid", err)
	}

	_, err = NormalizePeerConfig(bad)
	if !errors.Is(err, ErrSecurityConfigInvalid) {
		t.Fatalf("normalize enabled without paths = %v, want ErrSecurityConfigInvalid", err)
	}

	backend, err = NewBackendWithClock(bad, SystemClock())
	if err == nil {
		t.Fatalf("enabled without paths constructed, want refusal")
	}

	if backend != nil {
		t.Fatalf("refused construction returned a backend")
	}
}

// TestSecureConstructionMissingFilesFailsClosed pins fail-closed wiring.
//
// An enabled config naming files that do not exist must refuse
// construction with a wrapped error instead of returning a backend.
func TestSecureConstructionMissingFilesFailsClosed(t *testing.T) {
	clearBackendEnv(t)

	dir := t.TempDir()
	missing := func(name string) string {
		return filepath.Join(dir, name)
	}

	cfg := PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security: SecurityConfig{
			Enabled:                 true,
			IdentityCertificatePath: missing("cert.pem"),
			IdentityPrivateKeyPath:  missing("key.pem"),
			IdentityCAPath:          missing("identity-ca.pem"),
			PermissionsCAPath:       missing("permissions-ca.pem"),
			GovernancePath:          missing("governance.xml"),
			PermissionsDocumentPath: missing("permissions.xml"),
			CRLPath:                 missing("crl.pem"),
		},
	}

	backend, err := NewBackendWithClock(cfg, SystemClock())
	if err == nil {
		t.Fatalf("missing identity files constructed, want refusal")
	}

	if backend != nil {
		t.Fatalf("refused construction returned a backend")
	}

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing files error = %v, want wrapped not-exist", err)
	}
}

// TestSecureConstructionInstallsIdentity pins the enabled bootstrap.
//
// Real CA material constructs a backend whose suite, handshake
// manager, and key store are installed and whose certificate-derived
// GUID prefix is recorded before any Join.
func TestSecureConstructionInstallsIdentity(t *testing.T) {
	clearBackendEnv(t)

	material := secureConstructionMaterialFor(t, false, false)

	cfg := PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security:    material.cfg,
	}

	backend, err := NewBackendWithClock(cfg, SystemClock())
	if err != nil {
		t.Fatalf("secure construction: %v", err)
	}

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	if backend.secSuite == nil || !backend.secSuite.Enabled() {
		t.Fatalf("secure construction must install an enabled suite")
	}

	if backend.handshake == nil {
		t.Fatalf("secure construction must install a handshake manager")
	}

	if backend.cryptoStore == nil {
		t.Fatalf("secure construction must install a key store")
	}

	if !backend.secureGUIDSet {
		t.Fatalf("secure construction must record the certificate GUID prefix")
	}

	if backend.secureIdentity == nil {
		t.Fatalf("secure construction must store the identity material")
	}

	wantPrefix, err := auth.AdjustedGUIDPrefix(backend.secureIdentity.cert)
	if err != nil {
		t.Fatalf("adjusted GUID prefix for installed cert: %v", err)
	}

	if backend.secureGUIDPrefix != wantPrefix {
		t.Fatalf("secure GUID prefix = %x, want certificate-derived %x",
			backend.secureGUIDPrefix, wantPrefix)
	}

	if got := backend.Config().Security.IdentityCAPath; got != material.cfg.IdentityCAPath {
		t.Fatalf("stored identity CA path = %q, want %q", got, material.cfg.IdentityCAPath)
	}
}

// TestSecureGUIDPrefixAccessor pins the SecureGUIDPrefix accessor:
// a constructed secure backend reports the certificate-derived prefix
// with ok true, while tolerance and nil backends report ok false. The
// daemon plane-collision check reads exactly this pair.
func TestSecureGUIDPrefixAccessor(t *testing.T) {
	clearBackendEnv(t)

	material := secureConstructionMaterialFor(t, false, false)

	backend, err := NewBackendWithClock(PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security:    material.cfg,
	}, SystemClock())
	if err != nil {
		t.Fatalf("secure construction: %v", err)
	}

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	prefix, ok := backend.SecureGUIDPrefix()
	if !ok {
		t.Fatalf("constructed secure backend reports no GUID prefix")
	}

	wantPrefix, err := auth.AdjustedGUIDPrefix(backend.secureIdentity.cert)
	if err != nil {
		t.Fatalf("adjusted GUID prefix: %v", err)
	}

	if prefix != wantPrefix {
		t.Fatalf("SecureGUIDPrefix = %x, want certificate-derived %x", prefix, wantPrefix)
	}

	tolerance := &Backend{}

	if _, ok := tolerance.SecureGUIDPrefix(); ok {
		t.Fatalf("tolerance backend reports a secure GUID prefix")
	}

	var nilBackend *Backend

	if _, ok := nilBackend.SecureGUIDPrefix(); ok {
		t.Fatalf("nil backend reports a secure GUID prefix")
	}
}

// TestSecureConstructionPreJoinSuiteGatesSEDP pins Step 0 ordering.
//
// A suite installed before Join (through the constructor path) is
// re-applied to the fresh SEDP and SPDP tables inside installLiveLocked,
// so an unauthenticated SEDP sample refuses at the table after a live
// loopback Join instead of installing silently.
func TestSecureConstructionPreJoinSuiteGatesSEDP(t *testing.T) {
	clearBackendEnv(t)

	material := secureConstructionMaterialFor(t, false, false)

	cfg := PeerConfig{
		DomainID:    0,
		PeerAddress: "127.0.0.1",
		Security:    material.cfg,
	}

	backend, err := NewBackendWithClock(cfg, SystemClock())
	if err != nil {
		t.Fatalf("secure construction: %v", err)
	}

	defer func() {
		err := backend.Close()
		if err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	backend.spdpInterval = 5 * time.Millisecond
	backend.sedpInterval = 5 * time.Millisecond

	err = backend.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "secure-construction"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	backend.mu.RLock()
	sedpIdx := backend.sedp
	remotes := backend.remotes
	suite := backend.secSuite
	backend.mu.RUnlock()

	if sedpIdx == nil || remotes == nil {
		t.Fatalf("live join must create sedp plus remotes tables")
	}

	remotes.mu.Lock()
	remotesSuite := remotes.sec
	remotes.mu.Unlock()

	if remotesSuite != suite {
		t.Fatalf("pre-join suite not re-applied to remotes table")
	}

	sedpIdx.mu.Lock()
	sedpSuite := sedpIdx.sec
	sedpIdx.mu.Unlock()

	if sedpSuite != suite {
		t.Fatalf("pre-join suite not re-applied to sedp table")
	}

	producer := mustSEDPIndexWithPrefix(t, 0xD8)
	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_abc")

	raw, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize endpoint: %v", err)
	}

	err = sedpIdx.ingestSample(raw)
	if err == nil {
		t.Fatalf("enabled suite ingested unauthenticated sample after join, want refuse")
	}

	if got := len(sedpIdx.RemoteEndpoints()); got != 0 {
		t.Fatalf("remotes = %d, want 0 after refuse", got)
	}
}

// TestSecureBuildSuiteMapsIdentityCAAndCRL pins SuiteConfig mapping.
//
// BuildSuite must pass IdentityCAPath and CRLPath through: a split-CA
// peer authenticates only with the identity CA mapped, and a peer
// revoked by the mapped CRL refuses while the same peer without CRL
// data authenticates.
func TestSecureBuildSuiteMapsIdentityCAAndCRL(t *testing.T) {
	clearBackendEnv(t)

	split := secureConstructionMaterialFor(t, true, false)

	suite, err := split.cfg.BuildSuite()
	if err != nil {
		t.Fatalf("build split suite: %v", err)
	}

	err = suite.AuthenticatePeer("secure-construction-peer", split.peerPEM)
	if err != nil {
		t.Fatalf("split identity CA peer must authenticate: %v", err)
	}

	fallbackCfg := split.cfg
	fallbackCfg.IdentityCAPath = ""

	fallback, err := fallbackCfg.BuildSuite()
	if err != nil {
		t.Fatalf("build fallback suite: %v", err)
	}

	err = fallback.AuthenticatePeer("secure-construction-peer", split.peerPEM)
	if !errors.Is(err, ddssecurity.ErrNotAllowedBySecurity) {
		t.Fatalf("peer chaining to the wrong CA must refuse, got %v", err)
	}

	revoked := secureConstructionMaterialFor(t, false, true)

	revokedSuite, err := revoked.cfg.BuildSuite()
	if err != nil {
		t.Fatalf("build revoked suite: %v", err)
	}

	err = revokedSuite.AuthenticatePeer("secure-construction-peer", revoked.peerPEM)
	if !errors.Is(err, ddssecurity.ErrNotAllowedBySecurity) {
		t.Fatalf("revoked peer must refuse through mapped CRLPath, got %v", err)
	}

	clean := secureConstructionMaterialFor(t, false, false)

	cleanSuite, err := clean.cfg.BuildSuite()
	if err != nil {
		t.Fatalf("build clean suite: %v", err)
	}

	err = cleanSuite.AuthenticatePeer("secure-construction-peer", clean.peerPEM)
	if err != nil {
		t.Fatalf("peer without revocation data must authenticate: %v", err)
	}
}
