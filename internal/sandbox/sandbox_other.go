// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package sandbox

import (
	"context"
	"fmt"
)

// New validates spec and returns ErrUnsupported: the sandbox is a
// Linux-only implementation in Concord.
func New(spec Spec) (Sandbox, error) {
	_, err := validateSpec(spec)
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: linux only", ErrUnsupported)
}

// Probe always fails with ErrUnsupported on non-Linux builds.
func Probe(ctx context.Context, network bool) error {
	return fmt.Errorf("%w: linux only", ErrUnsupported)
}
