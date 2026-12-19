// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package certs

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// VerifyNodeKey rejects a weak RSA carrier even when the signature
// over the binding is mathematically valid.
func TestVerifyNodeKeyRejectsWeakCarrier(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // deliberately weak carrier under test
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	id := uuid.New()
	pub := bytes.Repeat([]byte{9}, 32)

	msg := buildNodeKeyBinding(id, 0, pub)
	sum := sha256.Sum256(msg)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	carrier := &x509.Certificate{PublicKey: &key.PublicKey}
	err = VerifyNodeKey(carrier, id, 0, pub, sig)
	if err == nil {
		t.Fatal("weak 1024-bit carrier accepted")
	}
	if !strings.Contains(err.Error(), "2048") {
		t.Fatalf("error = %v, want bit-size complaint", err)
	}
}
