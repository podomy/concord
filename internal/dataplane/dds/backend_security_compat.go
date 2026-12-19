// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"time"

	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// secureIdentityMaterial holds local identity for secure announcements.
//
// Restored for live-gate compatibility; full SPDP param wiring follows in
// the security audit. The manager uses the material to sign handshake
// replies and finals; the SPDP provider advertises identity plus
// permissions tokens whenever the suite is enabled.
type secureIdentityMaterial struct {
	// cert is the local identity certificate.
	cert *x509.Certificate
	// certDER holds the DER identity certificate for c.id.
	certDER []byte
	// caSubject names the identity CA for the identity token.
	caSubject string
	// permDoc holds the permissions document bytes for c.perm.
	permDoc []byte
	// pdata holds the serialized participant data for c.pdata.
	pdata []byte
}

// SetSecuritySuite installs the Phase 1 decision suite plus handshake state.
//
// A nil suite keeps tolerance mode. An enabled suite denies handshake
// completion until signatures verify, so flag-on full-auth networks
// cannot complete authentication. It forwards to the SPDP plus SEDP
// tables when they exist and stores the suite for demux. When both suite
// and manager are present the suite consults Manager.Authenticated for
// decisions per 9.3.2, and the manager validates remote c.id plus c.perm
// plus c.pdata chains against the suite identity pool per 9.4.2.8.
// The receiver provisional gate closes here as well as on Join plus
// subscribeReader plus publish, so enabled suites fail closed on unknown
// writers from the moment the suite installs.
func (b *Backend) SetSecuritySuite(suite *ddssecurity.Suite, manager *auth.Manager, store *crypto.KeyStore) {
	b.mu.Lock()

	b.secSuite = suite
	b.handshake = manager
	b.cryptoStore = store

	if suite != nil && manager != nil {
		suite.SetHandshakeManager(manager)

		pool := suite.IdentityTrustPool()
		if pool != nil {
			manager.SetTrustPool(pool)
		}
		// Populate revocation alongside trust: without this the
		// manager-side checks run on an empty set and a revoked peer
		// still completes the handshake.
		manager.SetRevoked(suite.RevokedSet())
	}

	if store != nil {
		transform, err := crypto.NewTransform(store)
		if err == nil {
			b.cryptoTransform = transform
		}
	}

	if b.remotes != nil {
		b.remotes.SetSecuritySuite(suite)
	}

	if b.sedp != nil {
		b.sedp.SetSecuritySuite(suite)
	}

	receiver := b.receiver
	enabled := suite != nil && suite.Enabled()
	b.mu.Unlock()

	if receiver != nil {
		receiver.SetSecureProvisionalGate(enabled)
	}
}

// InstallSecureIdentity installs local identity for handshakes and announces.
//
// certDER carries the DER identity certificate, permDoc the permissions
// document bytes, and privPEM the EC identity private key. caSubject
// names the identity CA for the SPDP identity token. The manager uses
// the material to sign handshake replies and finals; the SPDP provider
// advertises identity plus permissions tokens whenever the suite is
// enabled. Errors fail closed without touching existing material.
//
// The certificate-derived GUID prefix (AdjustedGUIDPrefix) is recorded
// so Join creates the local participant with that prefix instead of a
// random one, binding the wire GUID to this certificate. Install
// before Join: installing after Join with a different prefix refuses
// loudly because the SEDP index and publisher GUIDs already derived
// from the joined prefix cannot be rebound safely.
//
// Stored material arms announces in two places: Join (installLiveLocked)
// applies it to the freshly created local participant, and an install
// that lands after Join with a matching prefix applies it to the live
// local participant at once. Both go through
// applySecureIdentityToLocalLocked. Arming the announce does not by
// itself enable secure mode end to end: egress and ingress gates
// still fail closed without verified governance and negotiated keys,
// and a stub Join creates no local participant to arm.
func (b *Backend) InstallSecureIdentity(certDER, permDoc, privPEM []byte, caSubject string) error {
	if len(certDER) == 0 {
		return fmt.Errorf("dds: secure identity without certificate: %w", ErrSecuredTransformUnavailable)
	}

	if len(privPEM) == 0 {
		return fmt.Errorf("dds: secure identity without private key: %w", ErrSecuredTransformUnavailable)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("dds: secure identity certificate: %w", err)
	}

	err = checkSecureIdentityMaterial(cert, privPEM)
	if err != nil {
		return err
	}

	// Chain the local certificate when a trust pool is installed: an
	// expired check plus key match is not enough, since a self-signed or
	// foreign-CA certificate would otherwise sign handshake replies that
	// the data path later refuses. No suite yet means no pool, so the
	// handshake-time verification remains the gate.
	b.mu.RLock()
	suite := b.secSuite
	b.mu.RUnlock()
	if suite != nil {
		pool := suite.IdentityTrustPool()
		if pool != nil {
			err := auth.ValidateIdentity(cert, pool, time.Now(), "")
			if err != nil {
				return fmt.Errorf("dds: secure identity chain: %w", err)
			}
		}
	}

	prefix, err := auth.AdjustedGUIDPrefix(cert)
	if err != nil {
		return fmt.Errorf("dds: secure identity adjusted guid: %w", err)
	}

	b.mu.RLock()
	manager := b.handshake
	b.mu.RUnlock()

	if manager == nil {
		return fmt.Errorf("dds: secure identity without handshake: %w", ErrDataPathNotWired)
	}

	pdata := tokens.EncodeParticipantData(prefix)

	err = manager.SetIdentityMaterial(certDER, permDoc, pdata, privPEM)
	if err != nil {
		return fmt.Errorf("dds: secure identity material: %w", err)
	}

	identity := &secureIdentityMaterial{
		cert:      cert,
		certDER:   append([]byte(nil), certDER...),
		caSubject: caSubject,
		permDoc:   append([]byte(nil), permDoc...),
		pdata:     append([]byte(nil), pdata...),
	}

	b.mu.Lock()
	if b.securePrefixConflictsLocked(prefix) {
		b.mu.Unlock()

		return fmt.Errorf("dds: secure identity installed after join with mismatched prefix, install before join: %w", ErrSecuredTransformUnavailable)
	}
	b.secureIdentity = identity
	b.secureGUIDPrefix = prefix
	b.secureGUIDSet = true
	b.applySecureIdentityToLocalLocked(b.local)
	b.mu.Unlock()

	return nil
}

// applySecureIdentityToLocalLocked arms secure SPDP announces on one
// local participant from the stored identity material.
//
// The caller must hold b.mu. A nil local or no stored identity is a
// no-op (stub joins create no participant). The allow-list comes from
// verified governance when an enabled suite supplies one; an enabled
// suite without verified governance yields no list so negotiation
// fails closed. With no enabled suite (handshake-only wiring) the
// list derives from the certificate curve capability. The setter
// itself only snapshots material under the participant lock; whether
// announces actually leave still passes the backend egress gates.
func (b *Backend) applySecureIdentityToLocalLocked(local *LocalParticipant) {
	if local == nil || b.secureIdentity == nil {
		return
	}

	local.SetSpdp2SecurityMaterial(b.secureAnnounceAllowedLocked(), b.secureIdentity.cert, b.secureIdentity.caSubject)
}

// secureAnnounceAllowedLocked selects the governance allow-list for
// secure announces from the stored identity.
//
// The caller must hold b.mu (read or write). Enabled suites use
// verified governance only; suite-less installs derive the P-256
// capability names from the certificate.
func (b *Backend) secureAnnounceAllowedLocked() []string {
	suite := b.secSuite
	if suite != nil && suite.Enabled() {
		allowed, err := suite.AllowedAlgorithmsInDomain(b.domainID)
		if err != nil {
			return nil
		}

		return allowed
	}

	return spdp2GovernanceNamesForCert(b.secureIdentity.cert)
}

// securePrefixConflictsLocked reports whether prefix mismatches a joined local.
//
// Caller holds b.mu. No local yet means no conflict: Join applies the
// recorded prefix when it creates the participant.
func (b *Backend) securePrefixConflictsLocked(prefix [12]byte) bool {
	if b.local == nil {
		return false
	}

	localGUID := b.local.GUID()

	var localPrefix [12]byte
	copy(localPrefix[:], localGUID.Prefix[:])

	return localPrefix != prefix
}

// checkSecureIdentityMaterial validates the local identity before it
// touches stored material: the certificate must be live now and the
// private key must match it. Chain trust is verified later against the
// configured pool; here an expired or mismatched identity fails closed
// instead of signing handshakes with bad material.
func checkSecureIdentityMaterial(cert *x509.Certificate, privPEM []byte) error {
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("dds: secure identity certificate not yet valid: %w", ErrSecuredTransformUnavailable)
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("dds: secure identity certificate expired: %w", ErrSecuredTransformUnavailable)
	}

	priv, err := auth.ParseECPrivateKey(privPEM)
	if err != nil {
		return fmt.Errorf("dds: secure identity private key: %w", err)
	}
	pub, ok := cert.PublicKey.(ecdsa.PublicKey)
	if !ok {
		ptr, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if ok {
			pub = *ptr
		} else {
			return fmt.Errorf("dds: secure identity certificate has no ECDSA public key: %w", ErrSecuredTransformUnavailable)
		}
	}
	if !pub.Equal(priv.Public()) {
		return fmt.Errorf("dds: secure identity key does not match certificate: %w", ErrSecuredTransformUnavailable)
	}
	return nil
}

// checkPlainEgressAllowed fails closed when governance protects the topic.
//
// Per 10.5.3.1, SIGN/ENCRYPT protection kinds must drive transform, never
// plain DATA. Full SRTPS/SUBMESSAGE egress is an interface request (no
// session keys are negotiated on the plain publish path), so protected
// topics deny plain egress loudly with ErrSecuredTransformUnavailable
// instead of sending plain. Open topics with NONE/NONE allow plain.
// Unverified governance also denies plain: unknown protection must not
// downgrade to plaintext. Discovery, liveliness, and RTPS protections
// also deny plain DATA: an RTPS message carrying plain DATA leaks even
// when topic data plus metadata are NONE, so the DATA path checks the
// participant domain rule as well as the topic rule by design.
func (b *Backend) checkPlainEgressAllowed(topic string, domain uint32) error {
	if b == nil {
		return nil
	}

	suite := b.plainEgressSuite()
	if suite == nil || !suite.Enabled() {
		return nil
	}

	cfg, err := suite.GetTopicSecurityConfigInDomain(topic, domain)
	if err != nil {
		return fmt.Errorf("dds: plain egress without verified governance for %q: %w", topic, err)
	}
	err = checkTopicProtection(topic, cfg)
	if err != nil {
		return err
	}

	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return fmt.Errorf("dds: plain egress without verified participant governance for %q: %w", topic, err)
	}
	return checkParticipantProtection(topic, pcfg)
}

// plainEgressSuite returns the security suite for egress checks.
func (b *Backend) plainEgressSuite() *ddssecurity.Suite {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.secSuite
}

// checkTopicProtection denies plain when topic data or metadata need transform.
func checkTopicProtection(topic string, cfg access.TopicSecurityConfig) error {
	if protectionRequiresTransform(cfg.DataProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, data %s needs transform: %w", topic, cfg.DataProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(cfg.MetadataProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, metadata %s needs transform: %w", topic, cfg.MetadataProtection, ErrSecuredTransformUnavailable)
	}
	return nil
}

// checkParticipantProtection denies plain when discovery, liveliness, or RTPS need transform.
func checkParticipantProtection(topic string, pcfg access.ParticipantSecurityConfig) error {
	if protectionRequiresTransform(pcfg.DiscoveryProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, discovery %s needs transform: %w", topic, pcfg.DiscoveryProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(pcfg.LivelinessProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, liveliness %s needs transform: %w", topic, pcfg.LivelinessProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(pcfg.RTPSProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, rtps %s needs transform: %w", topic, pcfg.RTPSProtection, ErrSecuredTransformUnavailable)
	}
	return nil
}

// protectionRequiresTransform reports whether a protection kind denies plain.
func protectionRequiresTransform(kind string) bool {
	return kind != "" && kind != access.ProtectionNone
}

// checkDiscoveryEgressAllowed fails closed when discovery, liveliness, or
// RTPS protection requires a transform per 10.5.3.1 and 9.4.2.4.
//
// Heartbeat, SEDP announce, and SPDP announce paths call this before
// sending plain: protected discovery denies plain with
// ErrSecuredTransformUnavailable instead of leaking. Open participant
// governance allows plain so tolerance flow stays byte-identical.
func (b *Backend) checkDiscoveryEgressAllowed(domain uint32) error {
	if b == nil {
		return nil
	}
	suite := b.plainEgressSuite()
	if suite == nil || !suite.Enabled() {
		return nil
	}
	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return fmt.Errorf("dds: discovery egress without verified governance: %w", err)
	}
	if protectionRequiresTransform(pcfg.DiscoveryProtection) {
		return fmt.Errorf("dds: plain discovery egress refused, discovery %s needs transform: %w", pcfg.DiscoveryProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(pcfg.LivelinessProtection) {
		return fmt.Errorf("dds: plain discovery egress refused, liveliness %s needs transform: %w", pcfg.LivelinessProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(pcfg.RTPSProtection) {
		return fmt.Errorf("dds: plain discovery egress refused, rtps %s needs transform: %w", pcfg.RTPSProtection, ErrSecuredTransformUnavailable)
	}
	return nil
}

// checkHeartbeatEgressAllowed gates plain HEARTBEAT per 10.5.3.1.
//
// Liveliness plus RTPS protection kinds drive the decision: protected
// liveliness denies plain heartbeat fail-closed.
func (b *Backend) checkHeartbeatEgressAllowed(domain uint32) error {
	return b.checkDiscoveryEgressAllowed(domain)
}

// rekeyRequiredForDomain reports whether governance demands a staged rekey.
//
// It wraps ddssecurity.RekeyOnEnableKeyRevision per 9.5.1.9: when the
// domain rule carries EnableKeyRevision the caller must stage fresh
// material via crypto factory Revise, distribute via the volatile
// rollover signal, then Activate on ack. The factory Revise plus Activate
// pair lives in security/crypto (foreign to this file); this helper owns
// the publish-path trigger decision. Nil governance needs no rekey.
func rekeyRequiredForDomain(gov *access.GovernanceDoc, domain uint32, tag string) bool {
	return ddssecurity.RekeyOnEnableKeyRevision(gov, domain, tag)
}

// SetNegotiatedTransformKind pins the negotiated crypto kind into the suite.
//
// Per 9.5.3 the handshake completion selects one CryptoTransformKind and
// the data path seals with it. The stateless handshake manager lives in
// security/auth (foreign); backend handshake completion paths you own
// should call this when they observe a completed handshake. Until the
// foreign manager calls back, this setter plus unit test pins the wiring.
// TODO(handshake-owner): call Backend.SetNegotiatedTransformKind from the
// auth.Manager completion callback with the negotiated kind.
func (b *Backend) SetNegotiatedTransformKind(kind uint32) {
	b.mu.RLock()
	suite := b.secSuite
	b.mu.RUnlock()
	if suite == nil {
		return
	}
	suite.SetNegotiatedTransformKind(kind)
}
