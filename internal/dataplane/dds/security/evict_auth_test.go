// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package security

import (
	"encoding/hex"
	"testing"

	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// TestEvictAuthenticated pins suite-side eviction: the authenticated
// binding plus both pinning maps drop, re-authentication works again,
// and a rotated certificate may bind after eviction where it was
// refused before.
func TestEvictAuthenticated(t *testing.T) {
	t.Parallel()

	ca, caKey, caPEM := auditCA(t, "evict-ca")
	_, _, localPEM := auditLeaf(t, ca, caKey, "local", 10)
	peerCert, _, peerPEM := auditLeaf(t, ca, caKey, "peer", 11)
	_, _, otherPEM := auditLeaf(t, ca, caKey, "other", 12)
	_, _, thirdPEM := auditLeaf(t, ca, caKey, "third", 13)

	suite := auditSuite(t, ca, caKey, localPEM, &auditSuiteOptions{permissionsCA: caPEM})

	prefix, err := auth.AdjustedGUIDPrefix(peerCert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	guidHex := hex.EncodeToString(prefix[:])

	err = suite.AuthenticatePeer(guidHex, peerPEM)
	if err != nil {
		t.Fatalf("GUID identity must authenticate: %v", err)
	}

	if !suite.IsAuthenticated(guidHex) {
		t.Fatalf("peer must report authenticated before eviction")
	}

	suite.EvictAuthenticated(guidHex)

	if suite.IsAuthenticated(guidHex) {
		t.Fatalf("evicted peer must not report authenticated")
	}

	// Binding maps cleared: the same certificate rebinds cleanly.
	err = suite.AuthenticatePeer(guidHex, peerPEM)
	if err != nil {
		t.Fatalf("re-auth after eviction must succeed: %v", err)
	}

	// Rotated-certificate path under an opaque label: displacement
	// refuses while bound and succeeds after eviction.
	err = suite.AuthenticatePeer("evict-opaque", otherPEM)
	if err != nil {
		t.Fatalf("opaque first bind must authenticate: %v", err)
	}

	if err := suite.AuthenticatePeer("evict-opaque", peerPEM); err == nil {
		t.Fatalf("different certificate must refuse displacement while bound")
	}

	suite.EvictAuthenticated("evict-opaque")

	if suite.IsAuthenticated("evict-opaque") {
		t.Fatalf("evicted opaque peer must not report authenticated")
	}

	err = suite.AuthenticatePeer("evict-opaque", thirdPEM)
	if err != nil {
		t.Fatalf("rotated certificate after eviction must bind: %v", err)
	}

	if !suite.IsAuthenticated("evict-opaque") {
		t.Fatalf("rotated peer must report authenticated after re-bind")
	}

	// Unknown identities and nil suites tolerate eviction.
	suite.EvictAuthenticated("never-seen")

	var nilSuite *Suite
	nilSuite.EvictAuthenticated(guidHex)
}
