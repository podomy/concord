// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package security

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// TestIsAuthenticatedUnverifiedDenies pins the isAuthenticated
// ok-flag gate: an enabled suite whose verified material is not
// OK denies even a peer with a live bound certificate.
func TestIsAuthenticatedUnverifiedDenies(t *testing.T) {
	t.Parallel()

	ca, caKey, caPEM := auditCA(t, "okflag-ca")
	_, _, localPEM := auditLeaf(t, ca, caKey, "local", 10)
	peerCert, _, peerPEM := auditLeaf(t, ca, caKey, "peer", 11)

	suite := auditSuite(t, ca, caKey, localPEM, &auditSuiteOptions{permissionsCA: caPEM})

	prefix, err := auth.AdjustedGUIDPrefix(peerCert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	guidHex := hex.EncodeToString(prefix[:])

	err = suite.AuthenticatePeer(guidHex, peerPEM)
	if err != nil {
		t.Fatalf("authenticate peer: %v", err)
	}

	if !suite.IsAuthenticated(guidHex) {
		t.Fatalf("peer must authenticate with verified material OK")
	}

	// Force the cached verified state to a not-OK result (as a
	// failed reload after file rotation would leave it): the
	// bound certificate alone must no longer authorize.
	suite.mu.Lock()
	suite.verifiedOK = false
	suite.verifiedLoaded = true
	suite.verifiedAt = time.Now()
	suite.mu.Unlock()

	if suite.IsAuthenticated(guidHex) {
		t.Fatalf("unverified suite authenticated bound peer, want deny on !ok")
	}
}
