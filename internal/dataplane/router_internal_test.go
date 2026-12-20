// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// errDrainFakeEmpty marks a drain-test fake with no queued message.
var errDrainFakeEmpty = errors.New("drain fake: no message")

// drainTimeoutFakeBackend is a minimal Backend for drain timeout
// tests. Its first take with a block channel set pops its message
// then blocks ignoring ctx until the channel closes, modeling a
// context-ignoring backend holding a popped sample.
type drainTimeoutFakeBackend struct {
	mu      sync.Mutex
	msgs    []IncomingMessage
	block   chan struct{}
	blocked bool
	joined  bool
	closed  bool
}

// PublishBytes is a no-op success after join.
func (f *drainTimeoutFakeBackend) PublishBytes(ctx context.Context, _ OutgoingMessage) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("drain fake publish: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return ErrBackendClosed
	}

	if !f.joined {
		return ErrNotJoined
	}

	return nil
}

// TakeBytes pops one queued message, blocking on the gate first when
// set and ignoring ctx while blocked.
func (f *drainTimeoutFakeBackend) TakeBytes(ctx context.Context) (IncomingMessage, error) {
	f.mu.Lock()

	var gate chan struct{}
	if f.block != nil && !f.blocked {
		f.blocked = true
		gate = f.block
	}

	var msg IncomingMessage

	popped := len(f.msgs) > 0
	if popped {
		msg = f.msgs[0]
		f.msgs = f.msgs[1:]
	}
	f.mu.Unlock()

	if gate != nil {
		<-gate
	}

	if !popped {
		err := ctx.Err()
		if err != nil {
			return IncomingMessage{}, fmt.Errorf("drain fake take: %w", err)
		}

		return IncomingMessage{}, fmt.Errorf("drain fake take: %w", errDrainFakeEmpty)
	}

	return msg, nil
}

// JoinDiscovery marks the fake joined.
func (f *drainTimeoutFakeBackend) JoinDiscovery(ctx context.Context, _ DiscoveryInfo) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("drain fake join: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.joined = true

	return nil
}

// ReportLiveliness is a no-op success after join.
func (f *drainTimeoutFakeBackend) ReportLiveliness(ctx context.Context, _ LivelinessReport) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("drain fake report: %w", err)
	}

	return nil
}

// Close marks the fake closed.
func (f *drainTimeoutFakeBackend) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true

	return nil
}

// TestRouterDrainTimeoutAbandonsStuckBackend proves a race drain
// wedged by a context-ignoring backend abandons after
// routerDrainTimeout: the second take proceeds to a fresh race and
// returns the fresh winner instead of hanging behind the stuck
// drain forever. The stuck sender goroutine is released by test
// cleanup; its late result lands in the buffered race channel and
// is dropped.
func TestRouterDrainTimeoutAbandonsStuckBackend(t *testing.T) {
	oldTimeout := routerDrainTimeout

	routerDrainTimeout = 200 * time.Millisecond

	t.Cleanup(func() {
		routerDrainTimeout = oldTimeout
	})

	release := make(chan struct{})

	t.Cleanup(func() {
		close(release)
	})

	stuck := &drainTimeoutFakeBackend{
		block: release,
		msgs:  []IncomingMessage{{TopicName: "/stuck-late"}},
	}
	quick := &drainTimeoutFakeBackend{
		msgs: []IncomingMessage{{TopicName: "/first"}, {TopicName: "/second"}},
	}

	backends := map[string]Backend{"quick": quick, "stuck": stuck}

	router, err := NewRouter(backends, RouterConfig{
		Default: "quick",
		Routes:  []Route{{Prefix: "/s", BackendName: "stuck"}},
	})
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	t.Cleanup(func() {
		if cerr := router.Close(); cerr != nil {
			t.Logf("router close: %v", cerr)
		}
	})

	err = router.JoinDiscovery(context.Background(), DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	first, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("first take: %v", err)
	}

	if first.TopicName != "/first" {
		t.Fatalf("first take = %q, want quick winner /first", first.TopicName)
	}

	start := time.Now()

	second, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("second take behind wedged drain: %v", err)
	}

	elapsed := time.Since(start)

	if elapsed < 150*time.Millisecond {
		t.Fatalf("second take returned in %v, want it to wait out the drain timeout abandon", elapsed)
	}

	if elapsed > 5*time.Second {
		t.Fatalf("second take blocked %v, want drain timeout abandon well under 5s", elapsed)
	}

	if second.TopicName != "/second" {
		t.Fatalf("second take = %q, want fresh winner /second after drain abandon", second.TopicName)
	}
}
