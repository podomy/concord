// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// testIdentity mints a self-signed EC identity with the given validity
// window plus its SEC1 DER private key.
func testIdentity(t *testing.T, notBefore, notAfter time.Time) (certDER, keyDER []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-identity"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der, raw
}

// TestInstallSecureIdentityValidates accepts a live matching identity
// and fails closed on expired certs and mismatched keys, before
// touching any stored material.
func TestInstallSecureIdentityValidates(t *testing.T) {
	t.Parallel()

	now := time.Now()
	goodCert, goodKey := testIdentity(t, now.Add(-time.Hour), now.Add(time.Hour))
	oldCert, _ := testIdentity(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	_, otherKey := testIdentity(t, now.Add(-time.Hour), now.Add(time.Hour))

	cases := []struct {
		name string
		cert []byte
		key  []byte
		want bool
	}{
		{"valid", goodCert, goodKey, true},
		{"expired", oldCert, goodKey, false},
		{"mismatched key", goodCert, otherKey, false},
		{"empty", nil, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			backend := newSecureTestBackend(t)
			err := backend.InstallSecureIdentity(tc.cert, []byte("perms"), tc.key, "ca")
			if tc.want && err != nil {
				t.Fatalf("valid identity rejected: %v", err)
			}
			if !tc.want && err == nil {
				t.Fatalf("invalid identity accepted: %s", tc.name)
			}
		})
	}
}

// newSecureTestBackend returns a backend with a wired handshake manager
// for identity install tests.
func newSecureTestBackend(t *testing.T) *Backend {
	t.Helper()
	backend, err := NewBackend(PeerConfig{PeerAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Errorf("close backend: %v", err)
		}
	})
	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	manager, err := auth.NewManager("test-participant", authenticator)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	backend.handshake = manager
	return backend
}
