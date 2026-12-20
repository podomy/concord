// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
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

// SecureGUIDPrefix returns the certificate-derived GUID prefix
// recorded by InstallSecureIdentity.
//
// The second result reports whether a secure identity was installed
// (secureGUIDSet): tolerance backends and nil receivers return false
// with the zero prefix. Callers embedding two secure backends (the
// daemon hint and discovery planes) compare these prefixes at
// startup, because two backends sharing one identity certificate
// derive the same prefix and collide on the wire.
func (b *Backend) SecureGUIDPrefix() ([12]byte, bool) {
	if b == nil {
		return [12]byte{}, false
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.secureGUIDPrefix, b.secureGUIDSet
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

// checkPlainEgressAllowed fails closed when governance protects the topic
// at the submessage or discovery scope.
//
// Per 10.5.3.1, SIGN/ENCRYPT data, metadata, discovery, and liveliness
// kinds must drive a per-submessage (or discovery) transform, never plain
// DATA on the wire, so those kinds deny plain egress loudly with
// ErrSecuredTransformUnavailable instead of sending plain. Open topics
// with NONE/NONE allow plain. Unverified governance also denies plain:
// unknown protection must not downgrade to plaintext.
//
// RTPS protection alone does not deny here (rtpsSatisfied=true): every
// publishPlainWithPorts route - sendData for a single DATA and the
// DATA_FRAG run plus terminal heartbeat for a fragmented sample - fans
// out through sendToPortsHosts, whose wrapSRTPSForEgress choke seals the
// whole datagram under SRTPS before any host receives bytes and fails
// closed when session keys are missing, ambiguous, or governance is
// unverified. Allowing the pre-send gate therefore never leaks plain
// bytes: the choke is the enforcement point, mirroring
// checkDiscoveryEgressAllowed and checkUserControlEgressAllowed. The
// ingress mirror is checkPlainIngressAllowed, which satisfies the RTPS
// kind only for submessages that actually arrived inside a verified
// SRTPS wrap.
func (b *Backend) checkPlainEgressAllowed(topic string, domain uint32) error {
	return b.checkPlainAllowed(topic, domain, true)
}

// checkPlainIngressAllowed mirrors checkPlainEgressAllowed on ingress.
//
// rtpsSatisfied reports that the submessage arrived inside a whole
// message SRTPS wrap that resolveProtectedSubs already authenticated
// and opened (sender authenticated, frame verified under the
// participant key, replay-claimed): the message-level protection then
// satisfies the RTPS kind. Without that signal the RTPS kind denies
// plain exactly as the strict pre-SRTPS gate did, so an authenticated
// sender cannot downgrade RTPS governance to wire-plain submessages.
// Data, metadata, discovery, and liveliness kinds deny plain in both
// modes: SRTPS proves the sender and the whole frame, but it is not a
// per-submessage transform for those kinds.
func (b *Backend) checkPlainIngressAllowed(topic string, domain uint32, rtpsSatisfied bool) error {
	return b.checkPlainAllowed(topic, domain, rtpsSatisfied)
}

// checkPlainAllowed is the shared plain topic gate behind the egress
// and ingress mirrors.
//
// rtpsSatisfied=true skips only the participant RTPS term (egress: the
// sendToPortsHosts SRTPS choke will seal the datagram or fail closed;
// ingress: the datagram already arrived verified under SRTPS). Every
// other requiring kind denies plain in both modes.
func (b *Backend) checkPlainAllowed(topic string, domain uint32, rtpsSatisfied bool) error {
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
	return checkParticipantProtectionMode(topic, pcfg, !rtpsSatisfied)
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
//
// This strict form treats the RTPS kind as requiring a transform even
// at the message scope; callers whose datagram is (egress) or was
// (ingress) already covered by an SRTPS wrap use
// checkParticipantProtectionMode with includeRTPS=false instead.
func checkParticipantProtection(topic string, pcfg access.ParticipantSecurityConfig) error {
	return checkParticipantProtectionMode(topic, pcfg, true)
}

// checkParticipantProtectionMode denies plain when discovery or
// liveliness need transform, plus RTPS when includeRTPS holds.
func checkParticipantProtectionMode(topic string, pcfg access.ParticipantSecurityConfig, includeRTPS bool) error {
	if protectionRequiresTransform(pcfg.DiscoveryProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, discovery %s needs transform: %w", topic, pcfg.DiscoveryProtection, ErrSecuredTransformUnavailable)
	}
	if protectionRequiresTransform(pcfg.LivelinessProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, liveliness %s needs transform: %w", topic, pcfg.LivelinessProtection, ErrSecuredTransformUnavailable)
	}
	if includeRTPS && protectionRequiresTransform(pcfg.RTPSProtection) {
		return fmt.Errorf("dds: plain egress refused for %q, rtps %s needs transform: %w", topic, pcfg.RTPSProtection, ErrSecuredTransformUnavailable)
	}
	return nil
}

// protectionRequiresTransform reports whether a protection kind denies plain.
func protectionRequiresTransform(kind string) bool {
	return kind != "" && kind != access.ProtectionNone
}

// checkDiscoveryEgressAllowed fails closed when discovery or
// liveliness protection requires a transform per 10.5.3.1 and 9.4.2.4.
//
// Heartbeat, SEDP announce, and SPDP announce paths call this before
// sending plain: protected discovery or liveliness denies plain with
// ErrSecuredTransformUnavailable instead of leaking, because no
// discovery-scoped SEC wrap exists for SEDP to satisfy those kinds.
// RTPS protection alone does not deny here: the sendToPortsHosts
// choke wraps the whole datagram under SRTPS exactly once when the
// RTPS kind demands a transform (SPDP route copies wrap per
// recipient in spdpSender, SEDP rides the choke), so the
// message-level protection satisfies the gate and denying would
// strand endpoint discovery under SRTPS governance. The ingress
// mirror (plainDiscoveryIngressAllowed) shares this decision, so
// an SRTPS-unwrapped inner SEDP submessage passes the same way;
// plain builtin subs from an authenticated sender are still gated
// by sender authentication there. Open participant governance
// allows plain so tolerance flow stays byte-identical.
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
	return nil
}

// wireKindSatisfies reports whether one wire transform kind satisfies
// one governance protection kind.
//
// NONE (and unset) allows any valid wire kind: the sender chose to
// protect, and accepting the stronger transform is harmless under
// open governance. SIGN kinds accept the sign-capable kinds (GMAC
// 1/3 and GCM 2/4). ENCRYPT kinds require a GCM kind (2/4) so a
// GMAC-sealed sample can never satisfy encrypted governance by
// accident. Unknown protection kinds deny fail-closed.
func wireKindSatisfies(wireKind uint32, protectionKind string) bool {
	switch protectionKind {
	case "", access.ProtectionNone:
		_, err := secKindKeySize(wireKind)
		return err == nil
	case access.ProtectionSign, access.ProtectionSignWithOrigin:
		_, err := secKindKeySize(wireKind)
		return err == nil
	case access.ProtectionEncrypt, access.ProtectionEncryptWithOrigin:
		return secKindEncrypts(wireKind)
	default:
		return false
	}
}

// wireKindWithinNegotiatedPin reports whether one wire transform kind
// stays within the capability of the pinned negotiated kind.
//
// The handshake driver pins the negotiated key material kind (wire
// AES256_GCM for the 32-byte material it mints), while per-channel
// sealing still picks GMAC for SIGN governance and GCM for ENCRYPT
// governance from that same material. Exact kind equality would
// therefore reject every legitimate SIGN seal, and a key-size
// equality rule would lock out legitimate peers that negotiated
// (or sealed with) the other key size, so the pin gates on
// capability only: both kinds must be known wire kinds, and the
// wire kind may encrypt only when the pinned kind itself encrypts
// (a GMAC pin never upgrades to a GCM wire kind). Governance
// satisfaction stays the exact check in wireKindSatisfies. A zero
// pin imposes no constraint.
func wireKindWithinNegotiatedPin(wireKind, pinned uint32) bool {
	if pinned == 0 {
		return true
	}
	_, werr := secKindKeySize(wireKind)
	if werr != nil {
		return false
	}
	_, perr := secKindKeySize(pinned)
	if perr != nil {
		return false
	}
	if secKindEncrypts(wireKind) && !secKindEncrypts(pinned) {
		return false
	}
	return true
}

// checkWireKindAllowed enforces the negotiated pin plus governance
// for one opened wire kind.
//
// Tolerance mode (nil or disabled suite) allows every kind so the
// plain path stays byte-identical. An enabled suite drops kinds
// outside the pinned capability and kinds that do not satisfy the
// governing protection kind.
func (b *Backend) checkWireKindAllowed(wireKind uint32, protectionKind string) error {
	if b == nil {
		return nil
	}
	suite := b.plainEgressSuite()
	if suite == nil || !suite.Enabled() {
		return nil
	}
	pinned := suite.NegotiatedTransformKind()
	if !wireKindWithinNegotiatedPin(wireKind, pinned) {
		return fmt.Errorf("dds: secure ingress wire kind %d outside negotiated pin %d: %w", wireKind, pinned, ErrSecuredTransformUnavailable)
	}
	if !wireKindSatisfies(wireKind, protectionKind) {
		return fmt.Errorf("dds: secure ingress wire kind %d does not satisfy protection %q: %w", wireKind, protectionKind, ErrSecuredTransformUnavailable)
	}
	return nil
}

// wireKindProtectionForOrigin resolves the governance protection kind
// governing one SEC triple origin.
//
// A known remote writer origin resolves through its topic: the first
// requiring kind in the same data, metadata, RTPS, liveliness,
// discovery order the egress seal path picks (see
// protectionKindForBearingSub), so ingress requires exactly what
// egress would have sealed with. Builtin and unknown origins fall
// back to the participant discovery, liveliness, then RTPS kinds.
// Tolerance mode resolves to no protection. Unverified governance
// in secure mode denies fail-closed with an error.
func (b *Backend) wireKindProtectionForOrigin(origin [16]byte) (string, error) {
	if b == nil {
		return "", nil
	}
	b.mu.RLock()
	suite := b.secSuite
	domain := b.domainID
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return "", nil
	}
	var guid WriterGUID
	copy(guid[:], origin[:])
	topic, ok := b.topicForWriterGUID(guid)
	if ok {
		cfg, err := suite.GetTopicSecurityConfigInDomain(topic, domain)
		if err != nil {
			return "", fmt.Errorf("dds: secure ingress without verified governance for %q: %w", topic, err)
		}
		pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
		if err != nil {
			return "", fmt.Errorf("dds: secure ingress without verified participant governance for %q: %w", topic, err)
		}
		return protectionKindForBearingSub(cfg, pcfg), nil
	}
	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return "", fmt.Errorf("dds: secure ingress without verified participant governance: %w", err)
	}
	for _, kind := range []string{pcfg.DiscoveryProtection, pcfg.LivelinessProtection, pcfg.RTPSProtection} {
		if protectionRequiresTransform(kind) {
			return kind, nil
		}
	}
	return "", nil
}

// checkSecTripleWireKind enforces pin plus governance for one opened
// SEC triple under its origin.
func (b *Backend) checkSecTripleWireKind(wireKind uint32, origin [16]byte) error {
	protection, err := b.wireKindProtectionForOrigin(origin)
	if err != nil {
		return err
	}
	return b.checkWireKindAllowed(wireKind, protection)
}

// rtpsWireKindProtection resolves the participant RTPS protection
// kind governing one SRTPS unwrap.
//
// Tolerance mode resolves to no protection. Unverified governance
// in secure mode denies fail-closed with an error, mirroring the
// egress choke.
func (b *Backend) rtpsWireKindProtection() (string, error) {
	if b == nil {
		return "", nil
	}
	b.mu.RLock()
	suite := b.secSuite
	domain := b.domainID
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return "", nil
	}
	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return "", fmt.Errorf("dds: secure ingress without verified participant governance: %w", err)
	}
	return pcfg.RTPSProtection, nil
}

// checkSRTPSWireKind enforces pin plus RTPS governance for one
// opened SRTPS wrap.
func (b *Backend) checkSRTPSWireKind(wireKind uint32) error {
	protection, err := b.rtpsWireKindProtection()
	if err != nil {
		return err
	}
	return b.checkWireKindAllowed(wireKind, protection)
}

// checkHeartbeatEgressAllowed gates plain HEARTBEAT per 10.5.3.1.
//
// Discovery plus liveliness protection kinds drive the decision via
// checkDiscoveryEgressAllowed: protected liveliness denies plain
// heartbeat fail-closed, while RTPS-only protection is satisfied by
// the SRTPS choke wrap at send.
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

// secureIdentityFileCap bounds one identity material file read at
// construction. Identity certificates, keys, and permissions documents
// are small; anything past the cap is a wiring mistake, not material
// to parse.
const secureIdentityFileCap = 1 << 20

// loadSecureIdentityFiles reads the local identity material named by
// an enabled SecurityConfig for InstallSecureIdentity.
//
// It returns the identity certificate in DER (cert.Raw from the parsed
// PEM), the permissions document bytes, the private key PEM bytes, and
// the certificate issuer subject string for the identity token. Each
// file is read through a capped reader so an oversized path fails
// closed instead of loading unbounded bytes. Key matching and chain
// trust are deliberately not duplicated here: InstallSecureIdentity
// owns those checks, so a mismatched key still fails there with its
// own error. Any missing, oversized, or unparsable file fails closed:
// empty paths and oversized files wrap ErrSecurityConfigInvalid, and
// IO or parse failures wrap the underlying error.
func loadSecureIdentityFiles(cfg SecurityConfig) (certDER, permDoc, privPEM []byte, caSubject string, err error) {
	if strings.TrimSpace(cfg.IdentityCertificatePath) == "" {
		return nil, nil, nil, "", fmt.Errorf("dds: secure identity certificate path is empty: %w", ErrSecurityConfigInvalid)
	}

	if strings.TrimSpace(cfg.IdentityPrivateKeyPath) == "" {
		return nil, nil, nil, "", fmt.Errorf("dds: secure identity private key path is empty: %w", ErrSecurityConfigInvalid)
	}

	if strings.TrimSpace(cfg.PermissionsDocumentPath) == "" {
		return nil, nil, nil, "", fmt.Errorf("dds: secure permissions document path is empty: %w", ErrSecurityConfigInvalid)
	}

	certPEM, err := readSecureIdentityFile(cfg.IdentityCertificatePath)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("dds: secure identity certificate file: %w", err)
	}

	cert, err := auth.ParseCertificatePEM(certPEM)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("dds: secure identity certificate parse: %w", err)
	}

	permDoc, err = readSecureIdentityFile(cfg.PermissionsDocumentPath)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("dds: secure permissions document file: %w", err)
	}

	privPEM, err = readSecureIdentityFile(cfg.IdentityPrivateKeyPath)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("dds: secure identity private key file: %w", err)
	}

	return cert.Raw, permDoc, privPEM, cert.Issuer.String(), nil
}

// readSecureIdentityFile reads one identity material file up to the
// construction cap.
//
// The cap-plus-one probe distinguishes an exactly-at-cap file (valid)
// from an oversized one (refused) without trusting file metadata.
func readSecureIdentityFile(path string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // G304: operator-owned SecurityConfig path, same trust as sibling material reads.
	if err != nil {
		return nil, fmt.Errorf("dds: open secure identity file %q: %w", path, err)
	}

	data, err := io.ReadAll(io.LimitReader(file, secureIdentityFileCap+1))
	if err != nil {
		cerr := file.Close()
		if cerr != nil {
			err = cerr
		}

		return nil, fmt.Errorf("dds: read secure identity file %q: %w", path, err)
	}

	err = file.Close()
	if err != nil {
		return nil, fmt.Errorf("dds: close secure identity file %q: %w", path, err)
	}

	if len(data) > secureIdentityFileCap {
		return nil, fmt.Errorf("dds: secure identity file %q above %d bytes: %w", path, secureIdentityFileCap, ErrSecurityConfigInvalid)
	}

	return data, nil
}
