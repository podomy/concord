// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
)

// TestKeyExchangeDelete pins the eviction counterpart to EstablishKx:
// Delete drops one destination session, leaves other destinations
// intact, tolerates unknown destinations and a nil exchange, and a
// later EstablishKx re-creates the session cleanly.
func TestKeyExchangeDelete(t *testing.T) {
	t.Parallel()

	store := NewKeyStore()

	exch, err := NewKeyExchange(store, func([16]byte) bool { return true })
	if err != nil {
		t.Fatalf("new exchange: %v", err)
	}

	var dest, other [16]byte

	dest[0] = 0x42
	other[0] = 0x43

	challenge1 := bytes.Repeat([]byte{0x11}, 32)
	challenge2 := bytes.Repeat([]byte{0x22}, 32)
	secret := bytes.Repeat([]byte{0x33}, 32)

	// Deleting before any session exists is a no-op.
	exch.Delete(dest)

	if exch.HasKx(dest) {
		t.Fatalf("Kx exists before EstablishKx")
	}

	err = exch.EstablishKx(dest, challenge1, challenge2, secret)
	if err != nil {
		t.Fatalf("establish kx: %v", err)
	}

	err = exch.EstablishKx(other, challenge1, challenge2, secret)
	if err != nil {
		t.Fatalf("establish kx other: %v", err)
	}

	if !exch.HasKx(dest) || !exch.HasKx(other) {
		t.Fatalf("Kx missing after EstablishKx: dest=%v other=%v", exch.HasKx(dest), exch.HasKx(other))
	}

	exch.Delete(dest)

	if exch.HasKx(dest) {
		t.Fatalf("Kx survived Delete")
	}

	if !exch.HasKx(other) {
		t.Fatalf("Delete dropped another destination's Kx session")
	}

	// Re-establishing after a delete overwrites cleanly.
	err = exch.EstablishKx(dest, challenge1, challenge2, secret)
	if err != nil {
		t.Fatalf("re-establish kx: %v", err)
	}

	if !exch.HasKx(dest) {
		t.Fatalf("Kx missing after re-establish")
	}

	var nilExch *KeyExchange

	nilExch.Delete(dest)
}
