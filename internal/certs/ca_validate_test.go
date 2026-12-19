// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package certs_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/certs"
)

// makeCACert builds a self-signed cert with the given key size and
// template tweaks applied by mutate.
func makeCACert(t *testing.T, bits int, mutate func(*x509.Certificate)) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "Concord CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return key, der
}

// installCA overwrites the provisioned ca.crt/ca.key with key and der.
func installCA(t *testing.T, key *rsa.PrivateKey, der []byte) {
	t.Helper()
	paths, err := certs.Ensure()
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	writePEMFile(t, paths.CA, "CERTIFICATE", der, 0o644)
	writePEMFile(t, paths.CAKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), 0o600)
}

// A non-CA leaf wearing the ca.crt/ca.key filenames fails Ensure.
func TestEnsureRejectsNonCA(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 2048, func(c *x509.Certificate) { c.IsCA = false })
	installCA(t, key, der)

	_, err := certs.Ensure()
	if err == nil {
		t.Fatal("expected error with non-CA ca.crt")
	}
	if !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("error = %v, want not-a-CA complaint", err)
	}
}

// A 1024-bit CA key is too weak to anchor the fleet.
func TestEnsureRejectsWeakKey(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 1024, nil)
	installCA(t, key, der)

	_, err := certs.Ensure()
	if err == nil {
		t.Fatal("expected error with 1024-bit ca key")
	}
	if !strings.Contains(err.Error(), "2048") {
		t.Fatalf("error = %v, want bit-size complaint", err)
	}
}

// A CA without the cert-sign usage cannot sign bindings.
func TestEnsureRejectsMissingCertSign(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 2048, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})
	installCA(t, key, der)

	_, err := certs.Ensure()
	if err == nil {
		t.Fatal("expected error without cert-sign usage")
	}
	if !strings.Contains(err.Error(), "cert-sign") {
		t.Fatalf("error = %v, want cert-sign complaint", err)
	}
}

// Signing re-validates the CA: an expired anchor mints nothing.
func TestSignRejectsExpiredCA(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 2048, func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(-2 * time.Hour)
		c.NotAfter = time.Now().Add(-time.Hour)
	})
	installCA(t, key, der)

	_, err := certs.SignNodeKey(uuid.New(), 0, make([]byte, 32))
	if err == nil {
		t.Fatal("expected sign error with expired ca")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error = %v, want expired complaint", err)
	}
}

// Signing re-validates the CA: a non-CA anchor mints nothing either.
func TestSignRejectsNonCA(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 2048, func(c *x509.Certificate) { c.IsCA = false })
	installCA(t, key, der)

	_, err := certs.SignNodeKey(uuid.New(), 0, make([]byte, 32))
	if err == nil {
		t.Fatal("expected sign error with non-CA ca")
	}
	if !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("error = %v, want not-a-CA complaint", err)
	}
}

// Signing re-validates the CA: a weak 1024-bit anchor mints nothing.
func TestSignRejectsWeakCA(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 1024, nil)
	installCA(t, key, der)

	_, err := certs.SignNodeKey(uuid.New(), 0, make([]byte, 32))
	if err == nil {
		t.Fatal("expected sign error with 1024-bit ca")
	}
	if !strings.Contains(err.Error(), "2048") {
		t.Fatalf("error = %v, want bit-size complaint", err)
	}
}

// Signing re-validates the CA: without cert-sign usage it mints nothing.
func TestSignRejectsMissingCertSign(t *testing.T) {
	setupCA(t)
	key, der := makeCACert(t, 2048, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})
	installCA(t, key, der)

	_, err := certs.SignNodeKey(uuid.New(), 0, make([]byte, 32))
	if err == nil {
		t.Fatal("expected sign error without cert-sign usage")
	}
	if !strings.Contains(err.Error(), "cert-sign") {
		t.Fatalf("error = %v, want cert-sign complaint", err)
	}
}

// WriteCA leaves 0600 files and no temp-file litter behind.
func TestWriteCAAtomicModesAndNoTmp(t *testing.T) {
	setupCA(t)

	paths, err := certs.Ensure()
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	for _, p := range []string{paths.CA, paths.CAKey} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", p, perm)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(paths.CA))
	if err != nil {
		t.Fatalf("read certs dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// readCAFileForTest reads a whole file inside the test temp dirs.
func readCAFileForTest(t *testing.T, path string) string {
	t.Helper()
	// #nosec G304: test reads files inside its own temp dirs.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// assertNoTmpFiles fails when dir holds atomic-write temp litter.
func assertNoTmpFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// WriteCA into a read-only certs dir fails before touching either live
// file: both originals stay byte-identical and no temp file is left
// behind (both files are staged before either rename).
func TestWriteCAReadOnlyDirKeepsOriginals(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("read-only dir does not block root")
	}
	setupCA(t)

	paths, err := certs.Ensure()
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	origCert := readCAFileForTest(t, paths.CA)
	origKey := readCAFileForTest(t, paths.CAKey)

	dir := filepath.Dir(paths.CA)
	err = os.Chmod(dir, 0o500) // #nosec G302: read-only dir is the fault under test
	if err != nil {
		t.Fatalf("chmod dir read-only: %v", err)
	}
	t.Cleanup(func() {
		// #nosec G302: restore traversable dir so TempDir cleanup can remove files.
		_ = os.Chmod(dir, 0o700) //nolint:errcheck // best-effort restore so TempDir cleanup can remove files
	})

	err = certs.WriteCA()
	if err == nil {
		t.Fatal("WriteCA into read-only dir accepted")
	}

	err = os.Chmod(dir, 0o700) // #nosec G302: restore traversable dir after read-only phase
	if err != nil {
		t.Fatalf("restore dir perms: %v", err)
	}
	if storedCert := readCAFileForTest(t, paths.CA); storedCert != origCert {
		t.Fatal("ca.crt changed after failed WriteCA")
	}
	if storedKey := readCAFileForTest(t, paths.CAKey); storedKey != origKey {
		t.Fatal("ca.key changed after failed WriteCA")
	}
	assertNoTmpFiles(t, dir)
}
