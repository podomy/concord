// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package bus

import (
	"context"
	"fmt"

	"github.com/podomy/concord/internal/dataplane"
)

// ForwardOnce takes one message from src and publishes it to dst.
//
// The topic, type name, and payload carry over unchanged. Request legs
// stay requests and replies stay replies, so services bridge without a
// second path. The returned message is the sample that was forwarded.
// Context cancellation aborts either leg and reports ctx.Err.
func ForwardOnce(ctx context.Context, src, dst Backend) (IncomingMessage, error) {
	msg, err := dataplane.ForwardOnce(ctx, src, dst)
	if err != nil {
		return IncomingMessage{}, fmt.Errorf("bus: forward once: %w", err)
	}

	return msg, nil
}

// ForwardLoop relays every message from src to dst until ctx ends.
//
// It calls ForwardOnce in a loop. The loop never returns nil: it ends
// only on context cancellation, a nil backend, or a take/publish
// failure, each reported as an error naming the failed leg.
func ForwardLoop(ctx context.Context, src, dst Backend) error {
	// The inner loop never returns nil (see its contract above), so its
	// error is always wrapped; there is no nil case to guard.
	err := dataplane.ForwardLoop(ctx, src, dst)
	return fmt.Errorf("bus: forward loop: %w", err)
}
