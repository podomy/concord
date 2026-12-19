// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"errors"
	"strings"
	"testing"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// secTestTokenBytes encodes valid identity plus permissions holders for tests.
func secTestTokenBytes(t *testing.T) (identity, permissions []byte) {
	t.Helper()

	holder, err := tokens.BuildIdentityToken(tokens.IdentityToken{
		Class:    tokens.TokenIdentity,
		CertSN:   "CN=test",
		CertAlgo: tokens.DSignAlgoECDSA,
		CaSN:     "CN=ca",
		CaAlgo:   tokens.KAgreeECDH,
	})
	if err != nil {
		t.Fatalf("build identity token: %v", err)
	}

	identity, err = tokens.EncodeDataHolder(holder)
	if err != nil {
		t.Fatalf("encode identity token: %v", err)
	}

	permissions, err = tokens.EncodeDataHolder(tokens.BuildPermissionsToken())
	if err != nil {
		t.Fatalf("encode permissions token: %v", err)
	}

	return identity, permissions
}

// secTestIdentityBytes returns one valid encoded identity holder.
func secTestIdentityBytes(t *testing.T) []byte {
	t.Helper()

	identity, _ := secTestTokenBytes(t)

	return identity
}

// secTestPermissionsBytes returns one valid encoded permissions holder.
func secTestPermissionsBytes(t *testing.T) []byte {
	t.Helper()

	_, permissions := secTestTokenBytes(t)

	return permissions
}

// secTestPropList encodes a CDR little endian property list for tests.
//
// Pairs hold alternating keys and values. Each entry is two CDR strings
// plus one false propagate byte with CDR alignment, matching
// securityReadString expectations.
func secTestPropList(t *testing.T, pairs ...string) []byte {
	t.Helper()

	if len(pairs)%2 != 0 {
		t.Fatalf("pairs need even count have %d", len(pairs))
	}

	out := appendUint32LE(nil, uint32(len(pairs)/2)) //nolint:gosec // G115: test pair count is tiny

	for i := 0; i < len(pairs); i += 2 {
		out = appendCDRStringLE(out, pairs[i])
		out = appendCDRStringLE(out, pairs[i+1]) //nolint:gosec // G602: pairs length is even and checked above, i+1 stays in bounds
		out = append(out, 0x00)

		for len(out)%4 != 0 {
			out = append(out, 0x00)
		}
	}

	return out
}

// appendUint32LE appends one little endian uint32.
func appendUint32LE(out []byte, v uint32) []byte {
	return append(out, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) //nolint:gosec // G115: intentional truncation for little endian encoding
}

// appendCDRStringLE appends one CDR string with NUL plus pad.
func appendCDRStringLE(out []byte, s string) []byte {
	out = appendUint32LE(out, uint32(len(s)+1)) //nolint:gosec // G115: test strings are tiny
	out = append(out, s...)
	out = append(out, 0x00)

	for len(out)%4 != 0 {
		out = append(out, 0x00)
	}

	return out
}

// TestSecurityParseTolerateMatrix checks every security PID parses and tolerates.
//
//nolint:gocognit // test pins all security PID shapes and classes in one matrix, splitting would obscure intent
func TestSecurityParseTolerateMatrix(t *testing.T) {
	cases := []struct {
		name       string
		params     []rtps.Param
		wantClass  SecurityClassification
		wantTokens bool
	}{
		{
			name:      "empty is unsecured",
			params:    nil,
			wantClass: SecurityUnsecured,
		},
		{
			name:      "unknown vendor pid is ignored",
			params:    []rtps.Param{{ID: rtps.PIDVendorAdlinkWriterDataLifecycle, Value: []byte{0x01}}},
			wantClass: SecurityUnsecured,
		},
		{
			name: "participant info eight bytes",
			params: []rtps.Param{
				{ID: PIDParticipantSecurityInfo, Value: []byte{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			},
			wantClass: SecurityCompatibleUnknown,
		},
		{
			name: "endpoint info four bytes",
			params: []rtps.Param{
				{ID: PIDEndpointSecurityInfo, Value: []byte{0x01, 0x00, 0x00, 0x00}},
			},
			wantClass: SecurityCompatibleUnknown,
		},
		{
			name: "identity and permissions tokens",
			params: []rtps.Param{
				{ID: PIDIdentityToken, Value: secTestIdentityBytes(t)},
				{ID: PIDPermissionsToken, Value: secTestPermissionsBytes(t)},
			},
			wantClass:  SecurityCompatibleUnknown,
			wantTokens: true,
		},
		{
			name: "identity ca alone stays compatible",
			params: []rtps.Param{
				{ID: PIDPropertyList, Value: secTestPropList(t, "dds.sec.auth.identity_ca", "file:ca.pem")},
			},
			wantClass: SecurityCompatibleUnknown,
		},
		{
			name: "governance demands crypto",
			params: []rtps.Param{
				{ID: PIDPropertyList, Value: secTestPropList(t, "dds.sec.access.governance", "file:gov.p7s")},
			},
			wantClass: SecurityRequiresCrypto,
		},
		{
			name: "crypto property demands crypto",
			params: []rtps.Param{
				{ID: PIDPropertyList, Value: secTestPropList(t, "dds.sec.crypto.key_exchange_algorithm", "ECDH")},
			},
			wantClass: SecurityRequiresCrypto,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, warnings := ExtractSecurityInfo(tc.params)
			if len(warnings) != 0 {
				t.Fatalf("warnings %v, want none", warnings)
			}

			if info.Classification != tc.wantClass {
				t.Fatalf("class %q, want %q", info.Classification, tc.wantClass)
			}

			if tc.wantClass == SecurityUnsecured && info.Present {
				t.Fatalf("unsecured peer must not mark present")
			}

			if tc.wantClass != SecurityUnsecured && !info.Present {
				t.Fatalf("secured peer must mark present")
			}

			if tc.wantTokens && (!info.IdentityTokenPresent || !info.PermissionsTokenPresent) {
				t.Fatalf("tokens not recorded: %+v", info)
			}
		})
	}
}

// TestSecurityMalformedLoudWithoutKillingLoop checks bad values warn but never stop the loop.
//
//nolint:gocognit // test pins warning sentinel distinction plus presence and classification in one run, splitting would obscure intent
func TestSecurityMalformedLoudWithoutKillingLoop(t *testing.T) {
	goodEndpoint := rtps.Param{ID: PIDEndpointSecurityInfo, Value: []byte{0x01, 0x00, 0x00, 0x00}}
	goodToken := rtps.Param{ID: PIDIdentityToken, Value: secTestIdentityBytes(t)}

	cases := []struct {
		name   string
		params []rtps.Param
	}{
		{
			name: "short participant info beside good endpoint",
			params: []rtps.Param{
				{ID: PIDParticipantSecurityInfo, Value: []byte{0x01, 0x02}},
				goodEndpoint,
				goodToken,
			},
		},
		{
			name: "truncated property list beside good token",
			params: []rtps.Param{
				{ID: PIDPropertyList, Value: []byte{0x01}},
				goodToken,
			},
		},
		{
			name: "property list with overrun string beside good endpoint",
			params: []rtps.Param{
				{ID: PIDPropertyList, Value: []byte{0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 'a', 0x00}},
				goodEndpoint,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, warnings := ExtractSecurityInfo(tc.params)
			if len(warnings) == 0 {
				t.Fatalf("malformed security value must warn loudly")
			}

			for _, w := range warnings {
				if !errors.Is(w, ErrSecurityPropertyInvalid) {
					t.Fatalf("warning %v misses ErrSecurityPropertyInvalid", w)
				}

				if errors.Is(w, ErrSecuredDiscoveryRequiresCrypto) {
					t.Fatalf("warning %v must not carry must-reject sentinel", w)
				}
			}

			if !info.Present {
				t.Fatalf("good sibling params must still record presence: %+v", info)
			}

			if info.Classification == SecurityUnsecured {
				t.Fatalf("good sibling markers must still classify secured: %+v", info)
			}
		})
	}
}

// TestSecurityClassifyMatrix pins the pure posture function.
func TestSecurityClassifyMatrix(t *testing.T) {
	cases := []struct {
		name       string
		properties map[string]string
		seen       bool
		want       SecurityClassification
	}{
		{name: "nil means unsecured", properties: nil, seen: false, want: SecurityUnsecured},
		{name: "empty means unsecured", properties: map[string]string{}, seen: false, want: SecurityUnsecured},
		{name: "non sec keys alone mean unsecured", properties: map[string]string{"foo": "bar"}, seen: false, want: SecurityUnsecured},
		{name: "info pid alone means compatible", properties: nil, seen: true, want: SecurityCompatibleUnknown},
		{name: "identity ca means compatible", properties: map[string]string{"dds.sec.auth.identity_ca": "x"}, seen: false, want: SecurityCompatibleUnknown},
		{name: "identity cert demands crypto", properties: map[string]string{"dds.sec.auth.identity_certificate": "x"}, seen: false, want: SecurityRequiresCrypto},
		{name: "private key demands crypto", properties: map[string]string{"dds.sec.auth.private_key": "x"}, seen: false, want: SecurityRequiresCrypto},
		{name: "governance demands crypto", properties: map[string]string{"dds.sec.access.governance": "x"}, seen: false, want: SecurityRequiresCrypto},
		{name: "permissions demand crypto", properties: map[string]string{"dds.sec.access.permissions": "x"}, seen: false, want: SecurityRequiresCrypto},
		{name: "permissions ca demands crypto", properties: map[string]string{"dds.sec.access.permissions_ca": "x"}, seen: false, want: SecurityRequiresCrypto},
		{name: "crypto prefix demands crypto", properties: map[string]string{"dds.sec.crypto.foo": "x"}, seen: false, want: SecurityRequiresCrypto},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifySecurity(tc.properties, tc.seen)
			if got != tc.want {
				t.Fatalf("class %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSecuredTransformDropExactReason checks every protected kind drops with the exact reason.
func TestSecuredTransformDropExactReason(t *testing.T) {
	ids := []struct {
		id   byte
		name string
	}{
		{SecuredSubmessageSecBody, "SEC_BODY"},
		{SecuredSubmessageSecPrefix, "SEC_PREFIX"},
		{SecuredSubmessageSecPostfix, "SEC_POSTFIX"},
		{SecuredSubmessageSRTPSPrefix, "SRTPS_PREFIX"},
		{SecuredSubmessageSRTPSPostfix, "SRTPS_POSTFIX"},
	}

	recv := NewDataReceiver()

	for _, kind := range ids {
		handled, err := HandleProtectedSubmessage(recv, rtps.RawSubmessage{ID: kind.id, Flags: 0x01, Body: []byte{0x00}})
		if !handled {
			t.Fatalf("protected id %#02x must report handled", kind.id)
		}

		if !errors.Is(err, ErrSecuredTransformUnavailable) {
			t.Fatalf("id %#02x error %v must wrap secured-transform-unavailable", kind.id, err)
		}

		if !strings.Contains(err.Error(), kind.name) {
			t.Fatalf("id %#02x error %q must name transform %s", kind.id, err, kind.name)
		}
	}

	if got := recv.DropReasonCount(DropReasonSecuredTransformUnavailable); got != uint64(len(ids)) {
		t.Fatalf("secured-transform-unavailable count %d, want %d", got, len(ids))
	}

	if got := recv.DroppedCount(); got != uint64(len(ids)) {
		t.Fatalf("total drops %d, want %d", got, len(ids))
	}

	handled, err := HandleProtectedSubmessage(recv, rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: 0x01, Body: []byte{0x00}})
	if handled || err != nil {
		t.Fatalf("plain DATA must pass through untouched: handled=%v err=%v", handled, err)
	}

	if got := recv.DropReasonCount(DropReasonSecuredTransformUnavailable); got != uint64(len(ids)) {
		t.Fatalf("plain DATA must not count secured drops, have %d", got)
	}

	err = DropProtectedSubmessage(nil, SecuredSubmessageSecBody)
	if !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil receiver must fail loudly, got %v", err)
	}
}

// TestSecuredDiscoveryLoud checks crypto-demanding peers fail while others flow.
func TestSecuredDiscoveryLoud(t *testing.T) {
	crypto := SecurityInfo{Present: true, Classification: SecurityRequiresCrypto}
	err := CheckProtectedDiscovery(crypto)
	if !errors.Is(err, ErrSecuredDiscoveryRequiresCrypto) {
		t.Fatalf("crypto peer must fail loudly, got %v", err)
	}

	for _, info := range []SecurityInfo{
		{Classification: SecurityUnsecured},
		{Present: true, Classification: SecurityCompatibleUnknown},
	} {
		err = CheckProtectedDiscovery(info)
		if err != nil {
			t.Fatalf("class %s must keep flowing, got %v", info.Classification, err)
		}
	}
}

// TestSecurityConfigMatrix pins validation of path presence.
func TestSecurityConfigMatrix(t *testing.T) {
	full := SecurityConfig{
		Enabled:                 true,
		IdentityCertificatePath: "cert.pem",
		IdentityPrivateKeyPath:  "key.pem",
		PermissionsCAPath:       "ca.pem",
		GovernancePath:          "gov.p7s",
	}

	err := (SecurityConfig{}).Validate()
	if err != nil {
		t.Fatalf("disabled empty config must pass, got %v", err)
	}

	err = full.Validate()
	if err != nil {
		t.Fatalf("enabled full config must pass, got %v", err)
	}

	missing := []struct {
		name   string
		modify func(*SecurityConfig)
	}{
		{name: "cert", modify: func(c *SecurityConfig) { c.IdentityCertificatePath = "" }},
		{name: "key", modify: func(c *SecurityConfig) { c.IdentityPrivateKeyPath = " " }},
		{name: "ca", modify: func(c *SecurityConfig) { c.PermissionsCAPath = "" }},
		{name: "governance", modify: func(c *SecurityConfig) { c.GovernancePath = "" }},
	}

	for _, tc := range missing {
		t.Run(tc.name, func(t *testing.T) {
			cfg := full
			tc.modify(&cfg)

			err := cfg.Validate()
			if !errors.Is(err, ErrSecurityConfigInvalid) {
				t.Fatalf("missing %s must fail validation, got %v", tc.name, err)
			}
		})
	}
}

// TestSecuredReceiverStaysHealthy checks drops never stall plain samples.
func TestSecuredReceiverStaysHealthy(t *testing.T) {
	sink := &recordingWriter{}
	pub := mustNewPublisher(t, testWriterGUID(), sink)
	mustPublish(t, pub, dataplane.OutgoingMessage{TopicName: "/sec_health", TypeName: "std_msgs__msg__String", Payload: []byte("ok")})

	recv := NewDataReceiver()

	_, err := HandleProtectedSubmessage(recv, rtps.RawSubmessage{ID: SecuredSubmessageSRTPSPrefix, Body: []byte{0x01}})
	if err == nil {
		t.Fatalf("protected submessage must drop loudly")
	}

	msg := mustTake(t, recv, sink.lastFrame(t))
	if string(msg.Payload) != "ok" {
		t.Fatalf("payload %q, want %q", msg.Payload, "ok")
	}

	if msg.TopicName != "/sec_health" {
		t.Fatalf("topic %q, want %q", msg.TopicName, "/sec_health")
	}
}

// checkSecurityMalformedHardRequire pins one hard-require key fail-closed.
func checkSecurityMalformedHardRequire(t *testing.T, key string) {
	t.Helper()
	good := secTestPropList(t, key, "file:material")
	malformed := append(append([]byte(nil), good...), 0xFF)
	params := []rtps.Param{{ID: PIDPropertyList, Value: malformed}}

	info, warnings := ExtractSecurityInfo(params)
	if len(warnings) == 0 {
		t.Fatalf("key %s malformed list must warn", key)
	}

	foundInvalid := false
	for _, w := range warnings {
		if errors.Is(w, ErrSecurityPropertyInvalid) {
			foundInvalid = true
		}
	}
	if !foundInvalid {
		t.Fatalf("key %s warnings miss invalid sentinel: %v", key, warnings)
	}

	if info.Classification != SecurityRequiresCrypto {
		t.Fatalf("key %s class %q, want RequiresCrypto", key, info.Classification)
	}

	err := CheckProtectedDiscovery(info)
	if !errors.Is(err, ErrSecuredDiscoveryRequiresCrypto) {
		t.Fatalf("key %s discovery err %v, want RequiresCrypto reject", key, err)
	}

	endianInfo, endianWarnings := ExtractSecurityInfoEndian(params, true)
	if len(endianWarnings) == 0 {
		t.Fatalf("key %s endian malformed list must warn", key)
	}
	if endianInfo.Classification != SecurityRequiresCrypto {
		t.Fatalf("key %s endian class %q, want RequiresCrypto", key, endianInfo.Classification)
	}
	err = CheckProtectedDiscovery(endianInfo)
	if !errors.Is(err, ErrSecuredDiscoveryRequiresCrypto) {
		t.Fatalf("key %s endian discovery err %v, want RequiresCrypto reject", key, err)
	}
}

// TestSecurityMalformedHardRequireFailClosed pins malformed governance,
// permissions, and crypto property lists as RequiresCrypto.
func TestSecurityMalformedHardRequireFailClosed(t *testing.T) {
	t.Parallel()

	hardKeys := []string{
		"dds.sec.access.governance",
		"dds.sec.access.permissions",
		"dds.sec.access.permissions_ca",
		"dds.sec.auth.identity_certificate",
		"dds.sec.auth.private_key",
		"dds.sec.crypto.key_exchange_algorithm",
	}

	for _, key := range hardKeys {
		checkSecurityMalformedHardRequire(t, key)
	}
}

// TestSecurityMalformedBenignStaysCompatible pins a malformed list without
// hard-require markers as CompatibleUnknown instead of RequiresCrypto.
func TestSecurityMalformedBenignStaysCompatible(t *testing.T) {
	t.Parallel()

	good := secTestPropList(t, "dds.sec.auth.identity_ca", "file:ca.pem")
	malformed := append(append([]byte(nil), good...), 0xFF)
	params := []rtps.Param{{ID: PIDPropertyList, Value: malformed}}

	info, warnings := ExtractSecurityInfo(params)
	if len(warnings) == 0 {
		t.Fatalf("benign malformed list must warn")
	}

	if info.Classification != SecurityCompatibleUnknown {
		t.Fatalf("benign class %q, want CompatibleUnknown", info.Classification)
	}

	err := CheckProtectedDiscovery(info)
	if err != nil {
		t.Fatalf("benign discovery must pass, got %v", err)
	}
}

// TestSecurityMalformedValueSubstringStaysCompatible pins whole-name matching.
func TestSecurityMalformedValueSubstringStaysCompatible(t *testing.T) {
	t.Parallel()

	good := secTestPropList(t, "dds.sec.auth.identity_ca", "see dds.sec.access.governance here")
	malformed := append(append([]byte(nil), good...), 0xFF)
	params := []rtps.Param{{ID: PIDPropertyList, Value: malformed}}

	info, warnings := ExtractSecurityInfo(params)
	if len(warnings) == 0 {
		t.Fatalf("value-substring malformed list must warn")
	}

	if info.Classification != SecurityCompatibleUnknown {
		t.Fatalf("value-substring class %q, want CompatibleUnknown", info.Classification)
	}

	err := CheckProtectedDiscovery(info)
	if err != nil {
		t.Fatalf("value-substring discovery must pass, got %v", err)
	}

	longKey := secTestPropList(t, "dds.sec.access.governance_extra", "file:material")
	longMalformed := append(append([]byte(nil), longKey...), 0xFF)
	longParams := []rtps.Param{{ID: PIDPropertyList, Value: longMalformed}}

	longInfo, longWarnings := ExtractSecurityInfo(longParams)
	if len(longWarnings) == 0 {
		t.Fatalf("long-key malformed list must warn")
	}

	if longInfo.Classification != SecurityCompatibleUnknown {
		t.Fatalf("long-key class %q, want CompatibleUnknown", longInfo.Classification)
	}

	realList := secTestPropList(t, "dds.sec.access.governance", "file:gov.p7s")
	realMalformed := append(append([]byte(nil), realList...), 0xFF)
	realParams := []rtps.Param{{ID: PIDPropertyList, Value: realMalformed}}

	realInfo, realWarnings := ExtractSecurityInfo(realParams)
	if len(realWarnings) == 0 {
		t.Fatalf("real hard-require malformed list must warn")
	}

	if realInfo.Classification != SecurityRequiresCrypto {
		t.Fatalf("real class %q, want RequiresCrypto", realInfo.Classification)
	}
}
