// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCAFileForLoadTest writes one PEM cert to a temp ca.crt file.
func writeCAFileForLoadTest(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	return path
}

// makeLoadCACert builds a self-signed 2048-bit cert with tweaks applied.
func makeLoadCACert(t *testing.T, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	return makeLoadCACertBits(t, 2048, mutate)
}

// makeLoadCACertBits builds a self-signed cert with the given RSA size
// and tweaks applied.
func makeLoadCACertBits(t *testing.T, bits int, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Concord CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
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
	return der
}

// LoadCACert rejects a non-CA leaf at load time.
func TestLoadCACertRejectsNonCA(t *testing.T) {
	der := makeLoadCACert(t, func(c *x509.Certificate) { c.IsCA = false })
	_, err := LoadCACert(writeCAFileForLoadTest(t, der))
	if err == nil {
		t.Fatal("non-CA cert accepted by LoadCACert")
	}
	if !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("error = %v, want not-a-CA complaint", err)
	}
}

// LoadCACert rejects a weak 1024-bit CA key at load time.
func TestLoadCACertRejectsWeakRSA(t *testing.T) {
	der := makeLoadCACertBits(t, 1024, nil)
	_, err := LoadCACert(writeCAFileForLoadTest(t, der))
	if err == nil {
		t.Fatal("1024-bit cert accepted by LoadCACert")
	}
	if !strings.Contains(err.Error(), "2048") {
		t.Fatalf("error = %v, want bit-size complaint", err)
	}
}

// LoadCACert rejects a CA without the cert-sign usage at load time.
func TestLoadCACertRejectsMissingCertSign(t *testing.T) {
	der := makeLoadCACert(t, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})
	_, err := LoadCACert(writeCAFileForLoadTest(t, der))
	if err == nil {
		t.Fatal("cert without cert-sign accepted by LoadCACert")
	}
	if !strings.Contains(err.Error(), "cert-sign") {
		t.Fatalf("error = %v, want cert-sign complaint", err)
	}
}

// LoadCACert rejects a not-yet-valid CA at load time.
func TestLoadCACertRejectsNotYetValid(t *testing.T) {
	der := makeLoadCACert(t, func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(time.Hour)
		c.NotAfter = time.Now().Add(2 * time.Hour)
	})
	_, err := LoadCACert(writeCAFileForLoadTest(t, der))
	if err == nil {
		t.Fatal("not-yet-valid cert accepted by LoadCACert")
	}
	if !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("error = %v, want not-yet-valid complaint", err)
	}
}

// LoadCACert rejects an expired CA at load time.
func TestLoadCACertRejectsExpired(t *testing.T) {
	der := makeLoadCACert(t, func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(-2 * time.Hour)
		c.NotAfter = time.Now().Add(-time.Hour)
	})
	_, err := LoadCACert(writeCAFileForLoadTest(t, der))
	if err == nil {
		t.Fatal("expired cert accepted by LoadCACert")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error = %v, want expired complaint", err)
	}
}
