// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"fmt"

	"github.com/podomy/concord/internal/journalreader"
)

// RebuildViews reconstructs each view from the journal using a fresh reader per view.
func RebuildViews(ctx context.Context, views []View) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("context cancellation: %w", ctx.Err())
	default:
	}

	for _, view := range views {
		err := rebuildView(ctx, view)
		if err != nil {
			return err
		}
	}

	return nil
}

// rebuildView reconstructs one view from a fresh journal reader.
func rebuildView(ctx context.Context, view View) error {
	jr, err := journalreader.OpenJSONLReader()
	if err != nil {
		return fmt.Errorf("open journal reader: %w", err)
	}

	err = view.Rebuild(ctx, jr)
	if err != nil {
		closeErr := jr.Close()
		if closeErr != nil {
			return fmt.Errorf("view rebuild: %w; close journal reader: %w", err, closeErr)
		}

		return fmt.Errorf("view rebuild: %w", err)
	}

	err = jr.Close()
	if err != nil {
		return fmt.Errorf("close journal reader: %w", err)
	}

	return nil
}
