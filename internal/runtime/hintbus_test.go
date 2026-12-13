// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/hints"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/logs"
)

// stubBackend is a scripted bus.Backend. publish records or fails by
// script, take serves scripted takes, and Close is idempotent.
type stubBackend struct {
	mu        sync.Mutex
	published []bus.OutgoingMessage
	publish   func(bus.OutgoingMessage) error
	take      func(context.Context) (bus.IncomingMessage, error)
	closed    atomic.Bool
}

func (s *stubBackend) PublishBytes(_ context.Context, msg bus.OutgoingMessage) error {
	if s.closed.Load() {
		return bus.ErrBackendClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.publish != nil {
		return s.publish(msg)
	}
	s.published = append(s.published, msg)
	return nil
}

func (s *stubBackend) TakeBytes(ctx context.Context) (bus.IncomingMessage, error) {
	if s.closed.Load() {
		return bus.IncomingMessage{}, bus.ErrBackendClosed
	}
	s.mu.Lock()
	take := s.take
	s.mu.Unlock()
	if take != nil {
		return take(ctx)
	}
	<-ctx.Done()
	return bus.IncomingMessage{}, fmt.Errorf("take: %w", ctx.Err())
}

func (s *stubBackend) JoinDiscovery(_ context.Context, _ bus.DiscoveryInfo) error {
	return nil
}

func (s *stubBackend) ReportLiveliness(_ context.Context, _ bus.LivelinessReport) error {
	return nil
}

func (s *stubBackend) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	return nil
}

func (s *stubBackend) received() []bus.OutgoingMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bus.OutgoingMessage(nil), s.published...)
}

// hintPayload publishes want through a blackhole backend and returns
// the wire payload, so relay takes can carry a real hint.
func hintPayload(t *testing.T, want hints.Hint) []byte {
	t.Helper()
	blackhole := &stubBackend{}
	err := hints.Publish(context.Background(), blackhole, want)
	if err != nil {
		t.Fatal(err)
	}
	got := blackhole.received()
	if len(got) != 1 {
		t.Fatalf("published = %d, want 1", len(got))
	}
	return got[0].Payload
}

// waitPublished polls until want appears on the stub or the deadline
// passes.
func waitPublished(t *testing.T, s *stubBackend, want hints.Hint) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, msg := range s.received() {
			got, ok := hints.Decode(bus.IncomingMessage{TopicName: msg.TopicName, TypeName: msg.TypeName, Payload: msg.Payload})
			if ok && got == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("hint %+v never published", want)
}

// TestRunHintPublisherFansOut publishes every hint on every backend: a
// failing backend neither blocks nor silences the healthy ones.
func TestRunHintPublisherFansOut(t *testing.T) {
	t.Parallel()

	goodA, goodB := &stubBackend{}, &stubBackend{}
	bad := &stubBackend{publish: func(_ bus.OutgoingMessage) error {
		return errors.New("bus down")
	}}
	publishCh := make(chan hints.Hint, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runHintPublisher(ctx, logs.NewNop(), []bus.Backend{goodA, bad, goodB}, publishCh)
	}()

	want := hints.Hint{Origin: uuid.New(), Tip: uuid.New()}
	publishCh <- want
	waitPublished(t, goodA, want)
	waitPublished(t, goodB, want)
	cancel()
	<-done
}

// TestStartHintBusRelaysBothBackends merges takes from every backend
// into one hint channel: a hint arriving on either plane wakes the
// pull loop.
func TestStartHintBusRelaysBothBackends(t *testing.T) {
	t.Parallel()

	wantA := hints.Hint{Origin: uuid.New(), Tip: uuid.New()}
	wantB := hints.Hint{Origin: uuid.New(), Tip: uuid.New()}
	msgA := bus.IncomingMessage{TopicName: hints.TopicName, TypeName: hints.TypeName, Payload: hintPayload(t, wantA), Leg: bus.LegData}
	msgB := bus.IncomingMessage{TopicName: hints.TopicName, TypeName: hints.TypeName, Payload: hintPayload(t, wantB), Leg: bus.LegData}

	releaseB := make(chan struct{})
	var servedA atomic.Bool
	stubA := &stubBackend{take: func(ctx context.Context) (bus.IncomingMessage, error) {
		if servedA.Swap(true) {
			<-ctx.Done()
			return bus.IncomingMessage{}, ctx.Err()
		}
		return msgA, nil
	}}
	var servedB atomic.Bool
	stubB := &stubBackend{take: func(ctx context.Context) (bus.IncomingMessage, error) {
		if servedB.Swap(true) {
			<-ctx.Done()
			return bus.IncomingMessage{}, ctx.Err()
		}
		select {
		case <-ctx.Done():
			return bus.IncomingMessage{}, ctx.Err()
		case <-releaseB:
			return msgB, nil
		}
	}}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var bg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		bg.Wait()
		journalview.ClearHintObserver()
	})
	hintCh := startHintBus(runCtx, logs.NewNop(), []bus.Backend{stubA, stubB}, &bg)
	if hintCh == nil {
		t.Fatal("expected hint channel for two backends")
	}

	ctx, cancelTake := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelTake()
	select {
	case got := <-hintCh:
		if got != wantA {
			t.Fatalf("first hint = %+v, want %+v", got, wantA)
		}
	case <-ctx.Done():
		t.Fatal("first hint never arrived")
	}
	close(releaseB)
	select {
	case got := <-hintCh:
		if got != wantB {
			t.Fatalf("second hint = %+v, want %+v", got, wantB)
		}
	case <-ctx.Done():
		t.Fatal("second hint never arrived")
	}
}

// TestStartHintBusEmptyDisables returns nil with no backends: the pull
// loop runs on the ticker alone.
func TestStartHintBusEmptyDisables(t *testing.T) {
	t.Parallel()

	var bg sync.WaitGroup
	if got := startHintBus(context.Background(), logs.NewNop(), nil, &bg); got != nil {
		t.Fatalf("expected nil channel, got %v", got)
	}
	bg.Wait()
	journalview.ClearHintObserver()
}

// TestOpenHintMQTTBackendBadBroker fails fast on an invalid broker URL
// instead of hanging the daemon on dial.
func TestOpenHintMQTTBackendBadBroker(t *testing.T) {
	t.Parallel()

	_, err := openHintMQTTBackend(context.Background(), "concord-test", "  ")
	if err == nil {
		t.Fatal("expected error for whitespace broker URL")
	}
	if got := err.Error(); !strings.Contains(got, "mqtt") {
		t.Fatalf("error = %q, want mqtt context", got)
	}
}
