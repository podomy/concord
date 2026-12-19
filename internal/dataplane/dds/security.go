// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package dds implements the DDS/RTPS wire transport.
//
// SECURITY POSTURE: with SecurityConfig enabled through
// PeerConfig.Security, backend construction builds the decision
// suite, handshake manager, and key store and installs the local
// identity before Join (see installSecureConstruction). Discovery
// then drives the handshake, volatile key exchange installs derived
// secrets into the key store, framed user DATA seals per submessage,
// and whole datagrams seal under SRTPS at the send choke (plus
// per-recipient SPDP route copies to authenticated peers). Two
// plain paths remain by design: first-contact SPDP bootstrap stays
// plain on multicast and probe copies (token-bearing plain SPDP
// alive datagrams pass the ingress gate pre-authentication and
// install nothing until authentication completes), and plain CDR
// samples on protected topics deny fail-closed instead of sealing,
// because the plain interop wire format belongs to unprotected
// subscribers; the service path shares that deny. Protected
// discovery governance still denies plain SPDP outright; see
// ErrSecuredDiscoveryRequiresCrypto.
//
// What this file does: parse and tolerate every DDS Security
// discovery PID so secured peers never break unsecured discovery,
// classify peers from their dds.sec.* properties, drop protected
// RTPS submessages loudly with a distinct reason when no crypto
// context exists, and carry SecurityConfig for backend
// construction. Tolerance mode (no enabled suite) grants zero
// access and decrypts nothing.
package dds

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// DDS Security discovery parameter ids.
//
// Values follow the OMG DDS Security specification parameter id table as
// observed in CycloneDDS peers. PIDPropertyList is the generic
// key-value carrier (PropertyQosPolicy) that transports dds.sec.* entries
// on both SPDP and SEDP announcements.
const (
	// PIDIdentityToken carries the opaque authentication identity token.
	PIDIdentityToken uint16 = 0x1001
	// PIDPermissionsToken carries the opaque permissions token.
	PIDPermissionsToken uint16 = 0x1002
	// PIDDataTags carries opaque data tagging information.
	PIDDataTags uint16 = 0x1003
	// PIDEndpointSecurityInfo carries endpoint security attributes.
	PIDEndpointSecurityInfo uint16 = 0x1004
	// PIDParticipantSecurityInfo carries participant security attributes.
	PIDParticipantSecurityInfo uint16 = 0x1005
	// PIDIdentityStatusToken carries the opaque identity status token.
	PIDIdentityStatusToken uint16 = 0x1006
	// PIDPropertyList carries generic key-value properties including dds.sec.*.
	PIDPropertyList uint16 = 0x0059
)

// Protected RTPS submessage kinds.
//
// Values follow the OMG DDS Security specification: SEC_BODY, SEC_PREFIX,
// and SEC_POSTFIX wrap a single protected submessage, while SRTPS_PREFIX
// and SRTPS_POSTFIX wrap a whole protected RTPS message. With an
// established crypto context, dispatch opens both shapes with
// origin-bound AAD (SEC triples per submessage, SRTPS around the
// whole post-header region); without one, arrival of any of these is
// a loud drop, never a decode attempt.
const (
	// SecuredSubmessageSecBody wraps one protected submessage body.
	SecuredSubmessageSecBody byte = 0x30
	// SecuredSubmessageSecPrefix opens one protected submessage.
	SecuredSubmessageSecPrefix byte = 0x31
	// SecuredSubmessageSecPostfix closes one protected submessage.
	SecuredSubmessageSecPostfix byte = 0x32
	// SecuredSubmessageSRTPSPrefix opens one protected RTPS message.
	SecuredSubmessageSRTPSPrefix byte = 0x33
	// SecuredSubmessageSRTPSPostfix closes one protected RTPS message.
	SecuredSubmessageSRTPSPostfix byte = 0x34
)

// Sentinel errors for explicit security boundary failures.
var (
	// ErrSecuredTransformUnavailable reports a protected submessage with no crypto context.
	ErrSecuredTransformUnavailable = errors.New("dds: secured transform unavailable")
	// ErrSecuredDiscoveryRequiresCrypto reports a peer demanding protected discovery.
	ErrSecuredDiscoveryRequiresCrypto = errors.New("dds: secured discovery requires crypto")
	// ErrSecurityPropertyInvalid reports a malformed security property value.
	//
	// It is the warn-and-continue sentinel for ExtractSecurityInfo: malformed
	// values warn with this error while discovery of sibling params keeps
	// flowing. It never authorizes a must-reject decision; use
	// ErrSecuredDiscoveryRequiresCrypto for protected-discovery rejects and
	// ErrSecuredTransformUnavailable for protected-submessage drops so
	// errors.Is distinguishes warnings from rejects.
	ErrSecurityPropertyInvalid = errors.New("dds: invalid security property")
	// ErrSecurityConfigInvalid reports an invalid security configuration.
	ErrSecurityConfigInvalid = errors.New("dds: invalid security config")
)

// DropReasonSecuredTransformUnavailable counts protected submessages dropped with no crypto.
//
// It extends the datapath DropReason codes in datapath.go with a distinct
// machine readable cause so dashboards tell crypto-boundary drops apart
// from unknown-writer and decode-fail drops.
const DropReasonSecuredTransformUnavailable DropReason = "secured-transform-unavailable"

// SecurityClassification names the crypto posture of one remote peer.
type SecurityClassification string

// Peer security classifications.
const (
	// SecurityUnsecured marks a peer with no security markers at all.
	SecurityUnsecured SecurityClassification = "unsecured"
	// SecurityCompatibleUnknown marks a security-aware peer that does not demand crypto.
	SecurityCompatibleUnknown SecurityClassification = "secured-compatible-unknown"
	// SecurityRequiresCrypto marks a peer whose properties demand crypto transforms.
	SecurityRequiresCrypto SecurityClassification = "secured-requiring-crypto"
)

// Security property prefixes and hard-require keys.
const (
	// securityPropertyPrefix selects DDS Security QoS properties.
	securityPropertyPrefix = "dds.sec."
	// securityMaxProperties caps one property list for bounded work.
	securityMaxProperties = 64
	// securityMaxPropertyStringLen caps one property name or value.
	securityMaxPropertyStringLen = 1024
)

// securityHardRequireKeys demand crypto transforms when present in properties.
var securityHardRequireKeys = map[string]bool{
	"dds.sec.auth.identity_certificate": true,
	"dds.sec.auth.private_key":          true,
	"dds.sec.access.governance":         true,
	"dds.sec.access.permissions":        true,
	"dds.sec.access.permissions_ca":     true,
}

// SecurityInfo is the typed record for one peer's security posture.
//
// Masks are raw wire values read little endian, matching CycloneDDS wire
// order; exact bit semantics are out of scope and undocumented here on
// purpose. Classification is the only decision input. Presence flags record
// PID sightings even when the value is malformed so classification stays
// fail-closed instead of treating a malformed secured peer as unsecured.
// Presence of this record grants nothing and decrypts nothing.
type SecurityInfo struct {
	// Present reports any security PID or dds.sec.* property was seen.
	Present bool
	// HasParticipantSecurityInfo reports PID 0x1005 was seen.
	HasParticipantSecurityInfo bool
	// ParticipantSecurityAttributes holds the raw participant mask, zero when absent.
	ParticipantSecurityAttributes uint32
	// HasEndpointSecurityInfo reports PID 0x1004 was seen.
	HasEndpointSecurityInfo bool
	// EndpointSecurityAttributes holds the raw endpoint mask, zero when absent.
	EndpointSecurityAttributes uint32
	// IdentityTokenPresent reports PID 0x1001 was seen.
	IdentityTokenPresent bool
	// PermissionsTokenPresent reports PID 0x1002 was seen.
	PermissionsTokenPresent bool
	// DataTagsPresent reports PID 0x1003 was seen.
	DataTagsPresent bool
	// IdentityStatusPresent reports PID 0x1006 was seen.
	IdentityStatusPresent bool
	// PropertyListPresent reports PID 0x0059 was seen, even when malformed.
	PropertyListPresent bool
	// Properties holds decoded key-value properties, including dds.sec.* entries.
	Properties map[string]string
	// Classification is the peer posture derived from markers and properties.
	Classification SecurityClassification
	// IdentityTokenHolder is the decoded PID 0x1001 DataHolder, zero
	// when absent or undecodable.
	IdentityTokenHolder tokens.DataHolder
	// PermissionsTokenHolder is the decoded PID 0x1002 DataHolder.
	PermissionsTokenHolder tokens.DataHolder
	// IdentityTokenParsed reports the identity holder decoded.
	IdentityTokenParsed bool
	// PermissionsTokenParsed reports the permissions holder decoded.
	PermissionsTokenParsed bool
	// IdentityCertAlgo is the identity token cert algorithm, empty
	// when the token did not parse as an identity token.
	IdentityCertAlgo string
	// IdentityCAAlgo is the identity token CA (key-exchange)
	// algorithm, empty when unparsed.
	IdentityCAAlgo string
}

// SecurityConfig carries DDS Security material for later SDK and CLI wiring.
//
// INTEGRATION: construct this from flags or files, call Validate,
// and pass it as PeerConfig.Security. Backend construction then
// builds the suite, handshake manager, and key store and installs
// the identity before Join; the handshake driver completes
// authentication from discovery and installs derived secrets.
// Governance and permissions documents are never read for access
// decisions while disabled: presence of paths here grants nothing
// and enforces no topic allow or deny rules. A PeerConfig is
// per-backend, so two backends built from configs that share one
// identity certificate derive the same GUID prefix and collide: that
// is a daemon wiring concern (each backend needs its own identity),
// not something the library detects here.
type SecurityConfig struct {
	// Enabled selects secured operation once crypto exists. False means tolerate mode.
	Enabled bool
	// IdentityCertificatePath is the PEM identity certificate file.
	IdentityCertificatePath string
	// IdentityPrivateKeyPath is the PEM identity private key file.
	IdentityPrivateKeyPath string
	// IdentityCAPath is the identity authority certificate file. Empty
	// falls back to PermissionsCAPath in the built suite, so single-CA
	// deployments keep working while split-CA deployments separate
	// identity trust from permissions trust.
	IdentityCAPath string
	// PermissionsCAPath is the permissions authority certificate file.
	PermissionsCAPath string
	// GovernancePath is the signed governance file.
	GovernancePath string
	// PermissionsDocumentPath is the signed permissions file.
	PermissionsDocumentPath string
	// CRLPath is the optional revocation list file in PEM or DER form.
	// When set, every listed identity certificate refuses, and a CRL
	// that verifies against no configured identity CA fails the load
	// closed. Empty means no revocation data is enforced.
	CRLPath string
}

// Validate checks path presence for secured operation.
//
// Disabled config always passes: tolerate mode needs no material. Enabled
// config requires the four historical paths to be non-empty; the
// permissions document path is enforced separately by SuiteConfig.Validate
// at BuildSuite time so this contract stays identical to the pinned
// tolerance matrix. IdentityCAPath and CRLPath stay optional here:
// the identity CA falls back to PermissionsCAPath and empty CRLPath
// enforces no revocation, matching SuiteConfig.Validate. File contents
// are never parsed here because crypto is out of scope. Each missing
// field joins a distinct error so errors.Is still reports
// ErrSecurityConfigInvalid.
func (c SecurityConfig) Validate() error {
	if !c.Enabled {
		return nil
	}

	var errs []error

	if strings.TrimSpace(c.IdentityCertificatePath) == "" {
		errs = append(errs, fmt.Errorf("dds: security identity certificate path is empty: %w", ErrSecurityConfigInvalid))
	}

	if strings.TrimSpace(c.IdentityPrivateKeyPath) == "" {
		errs = append(errs, fmt.Errorf("dds: security identity private key path is empty: %w", ErrSecurityConfigInvalid))
	}

	if strings.TrimSpace(c.PermissionsCAPath) == "" {
		errs = append(errs, fmt.Errorf("dds: security permissions CA path is empty: %w", ErrSecurityConfigInvalid))
	}

	if strings.TrimSpace(c.GovernancePath) == "" {
		errs = append(errs, fmt.Errorf("dds: security governance path is empty: %w", ErrSecurityConfigInvalid))
	}

	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("dds: security config: %w", errors.Join(errs...))
}

// BuildSuite constructs the Phase 1 decision suite from this config.
//
// A disabled config yields a silent allow-all suite, preserving
// tolerance behavior. An enabled config yields a deny-default suite
// that refuses every remote match and local create until later phases
// add the handshake and signature verification. Enabled builds require
// the permissions document path on top of Validate, failing loudly
// through the suite constructor when it is empty.
func (c SecurityConfig) BuildSuite() (*ddssecurity.Suite, error) {
	cfg := ddssecurity.SuiteConfig{
		Enabled:                 c.Enabled,
		IdentityCertificatePath: c.IdentityCertificatePath,
		IdentityPrivateKeyPath:  c.IdentityPrivateKeyPath,
		IdentityCAPath:          c.IdentityCAPath,
		PermissionsCAPath:       c.PermissionsCAPath,
		GovernancePath:          c.GovernancePath,
		PermissionsDocumentPath: c.PermissionsDocumentPath,
		CRLPath:                 c.CRLPath,
	}

	suite, err := ddssecurity.NewSuite(cfg)
	if err != nil {
		return nil, fmt.Errorf("dds: build security suite: %w", err)
	}

	return suite, nil
}

// IsProtectedSubmessageID reports whether id names a crypto-wrapped submessage.
func IsProtectedSubmessageID(id byte) bool {
	switch id {
	case SecuredSubmessageSecBody,
		SecuredSubmessageSecPrefix,
		SecuredSubmessageSecPostfix,
		SecuredSubmessageSRTPSPrefix,
		SecuredSubmessageSRTPSPostfix:
		return true
	default:
		return false
	}
}

// SecuredTransformName names one submessage kind for loud drop errors.
func SecuredTransformName(id byte) string {
	switch id {
	case SecuredSubmessageSecBody:
		return "SEC_BODY"
	case SecuredSubmessageSecPrefix:
		return "SEC_PREFIX"
	case SecuredSubmessageSecPostfix:
		return "SEC_POSTFIX"
	case SecuredSubmessageSRTPSPrefix:
		return "SRTPS_PREFIX"
	case SecuredSubmessageSRTPSPostfix:
		return "SRTPS_POSTFIX"
	default:
		return "UNKNOWN"
	}
}

// ClassifySecurity maps properties plus info-PID sightings to a posture.
//
// It is pure: the same inputs always yield the same class. No markers at
// all means unsecured. Any dds.sec.* property or any security info PID
// means secured-compatible-unknown unless a hard-require property (identity
// certificate or key, governance, permissions, or any dds.sec.crypto.*
// entry) demands crypto transforms.
func ClassifySecurity(properties map[string]string, securityInfoSeen bool) SecurityClassification {
	seen := securityInfoSeen

	for key := range properties {
		if !strings.HasPrefix(key, securityPropertyPrefix) {
			continue
		}

		seen = true

		if securityHardRequireKeys[key] || strings.HasPrefix(key, "dds.sec.crypto.") {
			return SecurityRequiresCrypto
		}
	}

	if seen {
		return SecurityCompatibleUnknown
	}

	return SecurityUnsecured
}

// ExtractSecurityInfo parses every security PID in params into a record.
//
// It never fails the parse loop: each malformed security value appends one
// loud warning and parsing continues with the next param, so secured peers
// can never kill discovery of unsecured peers. The returned warnings are
// empty when every security value parsed cleanly. It assumes little endian
// wire order, matching CycloneDDS; big-endian peers must use
// ExtractSecurityInfoEndian so the same endianness threads to durability,
// partition, and security decoders consistently instead of mis-decoding.
func ExtractSecurityInfo(params []rtps.Param) (SecurityInfo, []error) {
	info := SecurityInfo{Properties: make(map[string]string)}

	var warnings []error

	for _, p := range params {
		err := applySecurityParam(&info, p)
		if err != nil {
			warnings = append(warnings, err)
		}
	}

	finalizeSecurityInfo(&info)

	return info, warnings
}

// ExtractSecurityInfoEndian parses security PIDs with explicit endianness.
//
// Little endian decodes through the same path as ExtractSecurityInfo.
// Big-endian values decode in big-endian order for masks and property
// lists instead of mis-decoding as little endian, so SEDP call sites thread
// one endianness flag to durability, partition, and security decoders
// consistently. Presence flags are still recorded before any malformed
// value fails, keeping classification fail-closed. It never fails the loop;
// malformed values warn and continue.
func ExtractSecurityInfoEndian(params []rtps.Param, littleEndian bool) (SecurityInfo, []error) {
	info := SecurityInfo{Properties: make(map[string]string)}

	var warnings []error

	for _, p := range params {
		err := applySecurityParamEndian(&info, p, littleEndian)
		if err != nil {
			warnings = append(warnings, err)
		}
	}

	finalizeSecurityInfo(&info)

	return info, warnings
}

// applySecurityParam folds one param into the record, returning a loud
// warning for malformed security values and nil for clean or ignored params.
//
// PID presence is recorded even when the value is malformed so
// classification stays fail-closed: a malformed secured peer never reads
// as unsecured. Malformed masks keep zero attributes but keep the presence
// flag; malformed property lists keep the list flag with no properties
// unless the raw bytes carry a hard-require governance, permissions, or
// crypto marker, in which case a fail-closed marker is planted so the
// peer classifies as RequiresCrypto instead of CompatibleUnknown.
// applySecurityMask folds one security attributes mask into the record.
//
// Presence is recorded before the value parses so a malformed mask keeps
// the fail-closed presence flag with zero attributes.
func applySecurityMask(present *bool, attrs *uint32, value []byte, parse func([]byte) (uint32, error), label string) error {
	*present = true
	mask, err := parse(value)
	if err != nil {
		return fmt.Errorf("dds: security %s: %w", label, err)
	}
	*attrs = mask
	return nil
}

// applySecurityPropertyFold folds one property list into the record.
//
// The list flag is recorded before parsing; a malformed list carrying a
// hard-require marker plants a fail-closed marker so classification stays
// RequiresCrypto.
func applySecurityPropertyFold(info *SecurityInfo, value []byte, parse func([]byte) (map[string]string, error)) error {
	info.PropertyListPresent = true
	props, err := parse(value)
	if err != nil {
		hint, ok := securityRawCryptoHint(value)
		if ok {
			info.Properties[hint] = "malformed-fail-closed"
		}
		return fmt.Errorf("dds: security property list: %w", err)
	}
	mergeSecurityProperties(info.Properties, props)
	return nil
}

// applySecurityParam folds one security param into info in little
// endian order: masks, identity and permissions tokens, data-tags
// and identity-status presence, and the property list. Unknown ids
// are ignored.
func applySecurityParam(info *SecurityInfo, p rtps.Param) error {
	switch p.ID {
	case PIDParticipantSecurityInfo:
		return applySecurityMask(&info.HasParticipantSecurityInfo, &info.ParticipantSecurityAttributes, p.Value, parseSecurityAttributes, "participant info")
	case PIDEndpointSecurityInfo:
		return applySecurityMask(&info.HasEndpointSecurityInfo, &info.EndpointSecurityAttributes, p.Value, parseSecurityAttributes, "endpoint info")
	case PIDIdentityToken:
		return applyIdentityTokenParam(info, p.Value, true)
	case PIDPermissionsToken:
		return applyPermissionsTokenParam(info, p.Value, true)
	case PIDDataTags:
		info.DataTagsPresent = true
	case PIDIdentityStatusToken:
		info.IdentityStatusPresent = true
	case PIDPropertyList:
		return applySecurityPropertyFold(info, p.Value, ParseSecurityPropertyList)
	default:
		return nil
	}
	return nil
}

// applySecurityParamEndian folds one param with explicit endianness.
//
// Presence is recorded before any malformed value fails, keeping the peer
// fail-closed even when the value cannot decode. Masks and property lists
// decode in the given byte order so SEDP threads one endianness flag
// consistently across durability, partition, and security decoders.
// A malformed property list carrying a hard-require marker plants a
// fail-closed marker so classification stays RequiresCrypto.
func applySecurityParamEndian(info *SecurityInfo, p rtps.Param, littleEndian bool) error {
	switch p.ID {
	case PIDParticipantSecurityInfo:
		return applySecurityMaskEndian(&info.HasParticipantSecurityInfo, &info.ParticipantSecurityAttributes, p.Value, littleEndian, parseSecurityAttributesEndian, "participant info")
	case PIDEndpointSecurityInfo:
		return applySecurityMaskEndian(&info.HasEndpointSecurityInfo, &info.EndpointSecurityAttributes, p.Value, littleEndian, parseSecurityAttributesEndian, "endpoint info")
	case PIDIdentityToken:
		return applyIdentityTokenParam(info, p.Value, littleEndian)
	case PIDPermissionsToken:
		return applyPermissionsTokenParam(info, p.Value, littleEndian)
	case PIDDataTags:
		info.DataTagsPresent = true
	case PIDIdentityStatusToken:
		info.IdentityStatusPresent = true
	case PIDPropertyList:
		return applySecurityPropertyFoldEndian(info, p.Value, littleEndian)
	default:
		return nil
	}
	return nil
}

// decodeTokenHolder decodes one DataHolder trying the param endianness first.
//
// Token bodies ride inside param values whose endianness is the
// submessage endianness, while our own encoder emits big-endian
// holders; trying the opposite order second accepts both spellings
// without guessing silently on garbage (both must still decode).
func decodeTokenHolder(value []byte, littleEndian bool) (tokens.DataHolder, error) {
	holder, err := tokens.DecodeDataHolder(value, littleEndian)
	if err == nil {
		return holder, nil
	}

	other, otherErr := tokens.DecodeDataHolder(value, !littleEndian)
	if otherErr == nil {
		return other, nil
	}

	return tokens.DataHolder{}, fmt.Errorf("dds: token holder: %w", err)
}

// applyIdentityTokenParam decodes one PID 0x1001 token into the record.
//
// Presence records before decoding so malformed token bytes keep the
// fail-closed presence flag with no holder. A decoded holder that
// does not parse as an identity token warns loudly and leaves the
// algorithm fields empty, which the admission gate treats as denied.
func applyIdentityTokenParam(info *SecurityInfo, value []byte, littleEndian bool) error {
	info.IdentityTokenPresent = true

	holder, err := decodeTokenHolder(value, littleEndian)
	if err != nil {
		return fmt.Errorf("dds: security identity token: %w", errors.Join(err, ErrSecurityPropertyInvalid))
	}

	info.IdentityTokenHolder = holder
	info.IdentityTokenParsed = true

	parsed, err := tokens.ParseIdentityToken(holder)
	if err != nil {
		return fmt.Errorf("dds: security identity token contents: %w", errors.Join(err, ErrSecurityPropertyInvalid))
	}

	info.IdentityCertAlgo = parsed.CertAlgo
	info.IdentityCAAlgo = parsed.CaAlgo

	return nil
}

// applyPermissionsTokenParam decodes one PID 0x1002 token into the record.
func applyPermissionsTokenParam(info *SecurityInfo, value []byte, littleEndian bool) error {
	info.PermissionsTokenPresent = true

	holder, err := decodeTokenHolder(value, littleEndian)
	if err != nil {
		return fmt.Errorf("dds: security permissions token: %w", errors.Join(err, ErrSecurityPropertyInvalid))
	}

	info.PermissionsTokenHolder = holder
	info.PermissionsTokenParsed = true

	return nil
}

// applySecurityMaskEndian folds one mask with explicit endianness into the record.
func applySecurityMaskEndian(present *bool, attrs *uint32, value []byte, littleEndian bool, parse func([]byte, bool) (uint32, error), label string) error {
	*present = true
	mask, err := parse(value, littleEndian)
	if err != nil {
		return fmt.Errorf("dds: security %s: %w", label, err)
	}
	*attrs = mask
	return nil
}

// applySecurityPropertyFoldEndian folds one property list with explicit endianness.
func applySecurityPropertyFoldEndian(info *SecurityInfo, value []byte, littleEndian bool) error {
	info.PropertyListPresent = true
	props, err := ParseSecurityPropertyListEndian(value, littleEndian)
	if err != nil {
		hint, ok := securityRawCryptoHintEndian(value, littleEndian)
		if ok {
			info.Properties[hint] = "malformed-fail-closed"
		}
		return fmt.Errorf("dds: security property list: %w", err)
	}
	mergeSecurityProperties(info.Properties, props)
	return nil
}

// mergeSecurityProperties keeps first-wins values like the SEDP endpoint parser.
func mergeSecurityProperties(dst, src map[string]string) {
	for key, value := range src {
		_, seen := dst[key]
		if !seen {
			dst[key] = value
		}
	}
}

// securityRawCryptoHint scans raw property-list bytes for a hard-require marker.
//
// A malformed list cannot decode, so the parsed map stays empty and the
// peer would otherwise read as CompatibleUnknown. When the raw bytes
// still carry a governance, permissions, or crypto key as a whole property
// name, the list must fail closed as RequiresCrypto instead of downgrading.
// It returns the matched key for a fail-closed marker, or false when no
// hard-require marker is present.
//
// Only whole property names count: names are parsed best-effort in CDR
// order and compared by full equality (crypto by prefix), so a
// hard-require substring inside a benign value or a longer key with a
// hard-require prefix like governance_extra never misclassifies as
// RequiresCrypto.
func securityRawCryptoHint(value []byte) (string, bool) {
	hint, ok := securityRawCryptoHintEndian(value, true)
	if ok {
		return hint, true
	}

	hint, ok = securityRawCryptoHintEndian(value, false)
	if ok {
		return hint, true
	}

	return "", false
}

// securityRawCryptoHintEndian checks best-effort decoded names for a hard-require marker.
func securityRawCryptoHintEndian(value []byte, littleEndian bool) (string, bool) {
	names := securityPropertyNamesBestEffort(value, littleEndian)

	for _, name := range names {
		if securityHardRequireKeys[name] {
			return name, true
		}
	}

	for _, name := range names {
		if strings.HasPrefix(name, "dds.sec.crypto.") {
			return "dds.sec.crypto.malformed-fail-closed", true
		}
	}

	return "", false
}

// securityPropertyNamesBestEffort extracts property names in CDR order until first failure.
func securityPropertyNamesBestEffort(value []byte, littleEndian bool) []string {
	if len(value) < 4 {
		return nil
	}

	count := min(securityUint32(value[:4], littleEndian), securityMaxProperties)

	var names []string

	off := 4

	for range count {
		name, next, err := securityReadString(value, off, littleEndian)
		if err != nil {
			break
		}

		names = append(names, name)

		_, next, err = securityReadString(value, next, littleEndian)
		if err != nil {
			break
		}

		next = securitySkipPropagateOptional(value, next, littleEndian)
		off = next

		if off >= len(value) {
			break
		}
	}

	return names
}

// securityMarkersSeen reports whether any info PID was sighted.
func securityMarkersSeen(info *SecurityInfo) bool {
	return info.HasParticipantSecurityInfo ||
		info.HasEndpointSecurityInfo ||
		info.IdentityTokenPresent ||
		info.PermissionsTokenPresent ||
		info.DataTagsPresent ||
		info.IdentityStatusPresent ||
		info.PropertyListPresent
}

// finalizeSecurityInfo derives presence and posture from markers and properties.
func finalizeSecurityInfo(info *SecurityInfo) {
	seen := securityMarkersSeen(info)
	info.Present = seen || hasSecurityProperty(info.Properties)
	info.Classification = ClassifySecurity(info.Properties, seen)
}

// hasSecurityProperty reports whether any stored key carries the dds.sec. prefix.
func hasSecurityProperty(properties map[string]string) bool {
	for key := range properties {
		if strings.HasPrefix(key, securityPropertyPrefix) {
			return true
		}
	}

	return false
}

// parseSecurityAttributes reads the leading attribute mask from one info value.
//
// The value holds a little endian uint32 attributes mask, optionally
// followed by a plugin mask that is ignored for posture decisions.
// Shorter values fail loudly with the warning sentinel so the caller can
// warn without killing the loop.
func parseSecurityAttributes(value []byte) (uint32, error) {
	return parseSecurityAttributesEndian(value, true)
}

// parseSecurityAttributesEndian reads the mask in the given byte order.
//
// Presence is recorded by the caller before this runs, so a short value
// fails closed with the warning sentinel while the presence flag stays set.
// Threading the SEDP endianness flag here keeps security consistent with
// the durability decoder instead of mis-decoding big-endian peers as
// little endian.
func parseSecurityAttributesEndian(value []byte, littleEndian bool) (uint32, error) {
	if len(value) < 4 {
		return 0, fmt.Errorf("dds: security attributes need 4 have %d: %w", len(value), ErrSecurityPropertyInvalid)
	}

	var mask uint32
	if littleEndian {
		mask = binary.LittleEndian.Uint32(value[:4])
	} else {
		mask = binary.BigEndian.Uint32(value[:4])
	}

	return mask, nil
}

// ParseSecurityPropertyList decodes a PropertyQosPolicy value into key-value pairs.
//
// The value is a CDR sequence of Property entries: a uint32 count then,
// per entry, two CDR strings (name, value) plus one boolean propagate
// byte. Only little endian decodes, matching CycloneDDS wire order;
// big-endian values fail loudly with the warning sentinel instead of a
// silent LE-then-BE fallback. Malformed input fails loudly; callers warn
// and continue the discovery loop. Duplicate names keep the first value,
// matching the SEDP first-wins convention. Trailing bytes past the declared
// entries fail loudly instead of decoding silently.
func ParseSecurityPropertyList(value []byte) (map[string]string, error) {
	props, err := parseSecurityPropertyListEndian(value, true)
	if err != nil {
		return nil, fmt.Errorf("dds: security property list malformed: %w", errors.Join(ErrSecurityPropertyInvalid, err))
	}

	return props, nil
}

// ParseSecurityPropertyListEndian decodes a property list with explicit endianness.
//
// It threads the SEDP endianness flag like DecodeDurabilityService so
// durability, partition, and security decoders stay consistent instead of
// mixing little-endian property decoding with big-endian durability
// decoding. Presence is recorded by the caller before this runs, so a
// malformed value still keeps the list flag and fails closed. Trailing
// bytes past the declared entries fail loudly.
func ParseSecurityPropertyListEndian(value []byte, littleEndian bool) (map[string]string, error) {
	props, err := parseSecurityPropertyListEndian(value, littleEndian)
	if err != nil {
		return nil, fmt.Errorf("dds: security property list malformed: %w", errors.Join(ErrSecurityPropertyInvalid, err))
	}

	return props, nil
}

// parseSecurityPropertyListEndian decodes a property list in one byte order.
//
// The wire layout is a count followed by (name, value) string pairs with
// NO propagate boolean: CycloneDDS serializes PID 0x0059 as
// bare name/value pairs, proven by live captures. Some encoders append a
// single propagate byte plus pad after each value; the parser accepts
// that shape too by falling back to a propagate skip when the next bytes
// do not validate as a string header. Genuinely malformed entries still
// fail loudly. Trailing bytes past the declared entries fail loudly
// instead of decoding silently.
func parseSecurityPropertyListEndian(value []byte, littleEndian bool) (map[string]string, error) {
	if len(value) < 4 {
		return nil, fmt.Errorf("dds: security property count need 4 have %d: %w", len(value), ErrSecurityPropertyInvalid)
	}

	count := securityUint32(value[:4], littleEndian)
	if count > securityMaxProperties {
		return nil, fmt.Errorf("dds: security property count %d above %d: %w", count, securityMaxProperties, ErrSecurityPropertyInvalid)
	}

	props := make(map[string]string)

	off := 4

	for range count {
		name, next, err := securityReadString(value, off, littleEndian)
		if err != nil {
			return nil, fmt.Errorf("dds: security property name: %w", err)
		}

		val, next, err := securityReadString(value, next, littleEndian)
		if err != nil {
			return nil, fmt.Errorf("dds: security property value: %w", err)
		}

		next = securitySkipPropagateOptional(value, next, littleEndian)

		_, seen := props[name]
		if !seen {
			props[name] = val
		}

		off = next
	}

	if off != len(value) {
		return nil, fmt.Errorf("dds: security property list has %d trailing bytes: %w", len(value)-off, ErrSecurityPropertyInvalid)
	}

	return props, nil
}

// securityUint32 reads one uint32 in the given order.
func securityUint32(raw []byte, littleEndian bool) uint32 {
	if littleEndian {
		return binary.LittleEndian.Uint32(raw)
	}

	return binary.BigEndian.Uint32(raw)
}

// securityReadString reads one CDR string (length with NUL plus bytes) at off.
func securityReadString(value []byte, off int, littleEndian bool) (string, int, error) {
	if len(value)-off < 4 {
		return "", 0, fmt.Errorf("dds: security string header need 4 have %d: %w", len(value)-off, ErrSecurityPropertyInvalid)
	}

	length := int(securityUint32(value[off:off+4], littleEndian))

	if length < 1 || length > securityMaxPropertyStringLen+1 {
		return "", 0, fmt.Errorf("dds: security string length %d: %w", length, ErrSecurityPropertyInvalid)
	}

	if len(value)-(off+4) < length {
		return "", 0, fmt.Errorf("dds: security string need %d have %d: %w", length, len(value)-(off+4), ErrSecurityPropertyInvalid)
	}

	raw := value[off+4 : off+4+length]
	if raw[length-1] != 0x00 {
		return "", 0, fmt.Errorf("dds: security string misses NUL terminator: %w", ErrSecurityPropertyInvalid)
	}

	out := string(raw[:length-1])
	if len(out) > securityMaxPropertyStringLen {
		return "", 0, fmt.Errorf("dds: security string length %d above cap: %w", len(out), ErrSecurityPropertyInvalid)
	}

	next := off + 4 + length
	next += (4 - next%4) % 4

	if next > len(value) {
		return "", 0, fmt.Errorf("dds: security string pad overruns input: %w", ErrSecurityPropertyInvalid)
	}

	return out, next, nil
}

// securitySkipPropagateOptional advances past an optional CDR boolean.
//
// The standard wire layout has no propagate byte, so when the next bytes
// already validate as a string header the offset passes through
// unchanged. Otherwise one boolean byte plus alignment pad is skipped,
// accepting encoders that append propagate. When neither shape validates,
// the offset passes through unchanged and the next read fails loudly at
// the true error site.
func securitySkipPropagateOptional(value []byte, off int, littleEndian bool) int {
	if off == len(value) {
		return off
	}

	if securityValidStringHeader(value, off, littleEndian) {
		return off
	}

	next := off + 1
	next += (4 - next%4) % 4

	if next > len(value) {
		return off
	}

	if next == len(value) || securityValidStringHeader(value, next, littleEndian) {
		return next
	}

	return off
}

// securityValidStringHeader reports whether a CDR string header at off is
// well formed: four length bytes available, length in range, the full
// NUL-terminated body present. It never fails, only probes.
func securityValidStringHeader(value []byte, off int, littleEndian bool) bool {
	_, _, err := securityReadString(value, off, littleEndian)

	return err == nil
}

// CheckProtectedDiscovery rejects peers that demand protected discovery.
//
// Unsecured and compatible-unknown peers pass with nil so their paths keep
// flowing. Peers classified as requiring crypto fail loudly with an error
// that errors.Is reports as ErrSecuredDiscoveryRequiresCrypto.
func CheckProtectedDiscovery(info SecurityInfo) error {
	if info.Classification != SecurityRequiresCrypto {
		return nil
	}

	return fmt.Errorf("dds: peer demands protected discovery (class %s): %w", info.Classification, ErrSecuredDiscoveryRequiresCrypto)
}

// DropProtectedSubmessage drops one protected submessage with no crypto context.
//
// It counts the drop under DropReasonSecuredTransformUnavailable on the
// receiver so dashboards see the exact cause, then returns a loud error
// naming the transform kind that errors.Is reports as
// ErrSecuredTransformUnavailable. It never attempts decryption. A nil
// receiver is an explicit error, not a silent skip.
func DropProtectedSubmessage(r *DataReceiver, id byte) error {
	if r == nil {
		return fmt.Errorf("dds: drop protected %s nil receiver: %w", SecuredTransformName(id), ErrNilReceiver)
	}

	r.countDropReason(DropReasonSecuredTransformUnavailable)

	return fmt.Errorf("dds: submessage %s requires crypto, dropping without decode: %w", SecuredTransformName(id), ErrSecuredTransformUnavailable)
}

// HandleProtectedSubmessage drops one raw submessage when it is crypto-wrapped.
//
// It returns handled false with nil error for ordinary submessages so the
// normal path keeps flowing untouched. Protected kinds count one
// secured-transform-unavailable drop and return a loud error. This is the
// one-line hook for the datapath demux.
//
// INTEGRATION state: tolerance helpers plus datapath wiring are done.
// spdp.go announcementFromData calls ExtractSecurityInfo and carries
// SecurityInfo on the participant record, logging loudly and keeping the
// unsecured path on CheckProtectedDiscovery errors; RemoteTable consults
// the suite through SetSecuritySuite, admitting only authenticated,
// grant-covered peers while enabled and staying byte-identical while
// unset. sedp.go sedpEndpointFields calls ExtractSecurityInfoEndian on
// inline plus payload params with endianness threaded; SEDPIndex
// consults the same suite through SetSecuritySuite, admitting only
// authenticated, grant-covered remote installs and local declares
// while enabled. backend.go dispatchRTPS resolves SEC triples and
// SRTPS wraps before routing (authenticateSender plus origin-bound
// open, whole datagram dropped on failure) and never strips framing
// ahead of delivery; this helper remains the drop-loudly hook for
// direct callers that have no crypto context. PeerConfig.Security
// builds the suite, manager, and key store in the backend
// constructor, the announce loops advertise security tokens, the
// handshake driver runs from discovery, and volatile exchange
// installs derived secrets into the keystore, so secured mode is
// reachable end to end. Remaining exceptions are explicit: plain
// SPDP bootstrap copies stay unprotected until authentication
// (multicast and probes plain, route copies to authenticated peers
// SRTPS-wrapped), discovery-protection governance still denies
// plain SPDP outright, and plain CDR samples on protected topics
// deny by design.
func HandleProtectedSubmessage(r *DataReceiver, sub rtps.RawSubmessage) (bool, error) {
	if !IsProtectedSubmessageID(sub.ID) {
		return false, nil
	}

	return true, DropProtectedSubmessage(r, sub.ID)
}
