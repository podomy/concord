// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package security

import (
	"testing"

	"github.com/podomy/concord/internal/dataplane/dds/security/access"
)

// TestOriginAuthTransformSatisfies pins origin-variant governance alignment.
//
// Backend seals are always origin-bound, so the transform checks map
// SIGN_WITH_ORIGIN_AUTHENTICATION to sign needs and
// ENCRYPT_WITH_ORIGIN_AUTHENTICATION to encrypt needs: GMAC satisfies
// the sign variant, only GCM satisfies the encrypt variant, and the
// allow-list proxy allows either only with a listed AES-GCM transform.
// Unknown kinds deny everywhere, even with GCM listed or pinned.
func TestOriginAuthTransformSatisfies(t *testing.T) {
	t.Parallel()

	gcmListed := []string{"AES256+GCM"}

	cases := []struct {
		name       string
		rule       *access.DomainRule
		topicRule  *access.TopicRule
		kind       uint32
		wantPinned bool
	}{
		{
			name:       "data sign-with-origin pinned gmac",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: access.ProtectionSignWithOrigin},
			kind:       transformKindGMAC256,
			wantPinned: true,
		},
		{
			name:       "data sign-with-origin pinned gcm",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: access.ProtectionSignWithOrigin},
			kind:       transformKindGCM256,
			wantPinned: true,
		},
		{
			name:       "data encrypt-with-origin pinned gmac denies",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: access.ProtectionEncryptWithOrigin},
			kind:       transformKindGMAC256,
			wantPinned: false,
		},
		{
			name:       "data encrypt-with-origin pinned gcm",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: access.ProtectionEncryptWithOrigin},
			kind:       transformKindGCM256,
			wantPinned: true,
		},
		{
			name:       "metadata sign-with-origin pinned gmac",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{MetadataProtection: access.ProtectionSignWithOrigin},
			kind:       transformKindGMAC128,
			wantPinned: true,
		},
		{
			name:       "rtps encrypt-with-origin pinned gcm",
			rule:       &access.DomainRule{RTPSProtection: access.ProtectionEncryptWithOrigin, AllowedAlgorithms: gcmListed},
			topicRule:  nil,
			kind:       transformKindGCM128,
			wantPinned: true,
		},
		{
			name:       "rtps sign-with-origin pinned gmac needs listing",
			rule:       &access.DomainRule{RTPSProtection: access.ProtectionSignWithOrigin},
			topicRule:  nil,
			kind:       transformKindGMAC256,
			wantPinned: false,
		},
		{
			name:       "unknown data kind pinned gcm denies",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: "BOGUS"},
			kind:       transformKindGCM256,
			wantPinned: false,
		},
		{
			name:       "unknown data kind pinned gmac denies",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: "BOGUS"},
			kind:       transformKindGMAC256,
			wantPinned: false,
		},
		{
			name:       "plain sign pinned gmac unchanged",
			rule:       &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule:  &access.TopicRule{DataProtection: access.ProtectionSign},
			kind:       transformKindGMAC256,
			wantPinned: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := transformKindSatisfiesGovernanceWithKindacc8(tc.rule, tc.topicRule, tc.kind); got != tc.wantPinned {
				t.Fatalf("pinned kind %d satisfies = %v, want %v", tc.kind, got, tc.wantPinned)
			}
		})
	}

	proxyCases := []struct {
		name      string
		rule      *access.DomainRule
		topicRule *access.TopicRule
		want      bool
	}{
		{
			name:      "data sign-with-origin proxy listed",
			rule:      &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule: &access.TopicRule{DataProtection: access.ProtectionSignWithOrigin},
			want:      true,
		},
		{
			name:      "data encrypt-with-origin proxy listed",
			rule:      &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule: &access.TopicRule{DataProtection: access.ProtectionEncryptWithOrigin},
			want:      true,
		},
		{
			name:      "data encrypt-with-origin proxy unlisted denies",
			rule:      &access.DomainRule{},
			topicRule: &access.TopicRule{DataProtection: access.ProtectionEncryptWithOrigin},
			want:      false,
		},
		{
			name:      "metadata sign-with-origin proxy listed",
			rule:      &access.DomainRule{AllowedAlgorithms: []string{"AES128+GCM"}},
			topicRule: &access.TopicRule{MetadataProtection: access.ProtectionSignWithOrigin},
			want:      true,
		},
		{
			name:      "unknown kind proxy listed denies",
			rule:      &access.DomainRule{AllowedAlgorithms: gcmListed},
			topicRule: &access.TopicRule{DataProtection: "BOGUS"},
			want:      false,
		},
		{
			name:      "all none proxy allows",
			rule:      &access.DomainRule{DiscoveryProtection: access.ProtectionNone, AllowedAlgorithms: nil},
			topicRule: &access.TopicRule{DataProtection: access.ProtectionNone},
			want:      true,
		},
	}

	for _, tc := range proxyCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := transformKindSatisfiesGovernanceacc8(tc.rule, tc.topicRule); got != tc.want {
				t.Fatalf("proxy satisfies = %v, want %v", got, tc.want)
			}
		})
	}

	// Suite-level path with no pinned kind follows the proxy.
	suite := &Suite{}

	if !suite.transformSatisfies(proxyCases[0].rule, proxyCases[0].topicRule) {
		t.Fatalf("suite proxy must allow listed sign-with-origin")
	}

	suite.SetNegotiatedTransformKind(transformKindGMAC256)

	if suite.transformSatisfies(proxyCases[1].rule, proxyCases[1].topicRule) {
		t.Fatalf("suite pinned GMAC must deny encrypt-with-origin")
	}
}
