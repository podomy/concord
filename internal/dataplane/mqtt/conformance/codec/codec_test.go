// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package codec_test

import (
	"bytes"
	"testing"
)

// assertPacketEqual fails when got differs from the hand-built want vector.
func assertPacketEqual(t *testing.T, name string, got, want []byte) {
	t.Helper()

	if bytes.Equal(got, want) {
		return
	}

	t.Errorf("%s: got %x (%d bytes), want %x (%d bytes), first diff at %d",
		name, got, len(got), want, len(want), firstMismatch(got, want))
}

// firstMismatch returns the first index where got and want differ.
func firstMismatch(got, want []byte) int {
	n := min(len(got), len(want))

	for i := range n {
		if got[i] != want[i] {
			return i
		}
	}

	return n
}

// requireNoErr fails the test when err is not nil.
func requireNoErr(t *testing.T, name string, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// requireErr fails the test when err is nil.
func requireErr(t *testing.T, name string, err error) {
	t.Helper()

	if err == nil {
		t.Errorf("%s: succeeded, want error", name)
	}
}
