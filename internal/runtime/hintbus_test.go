// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

// shrinkHintPublishBackoff speeds publisher retries for one test.
// Not parallel: it mutates package backoff vars, restored on cleanup.
func shrinkHintPublishBackoff(t *testing.T) {
	t.Helper()
	oldInitial, oldMax := hintPublishBackoffInitial, hintPublishBackoffMax
	hintPublishBackoffInitial = 5 * time.Millisecond
	hintPublishBackoffMax = 10 * time.Millisecond
	t.Cleanup(func() {
		hintPublishBackoffInitial = oldInitial
		hintPublishBackoffMax = oldMax
	})
}

// scriptedPublish records publish attempts and successes under a
// fail switch: failCount failures precede success while failFirst is
// set, or every attempt fails while down is set.
type scriptedPublish struct {
	mu        sync.Mutex
	attempts  []hints.Hint
	succeeded []hints.Hint
	failFirst int
	down      bool
}

// errStubPublishDown is the scripted publish failure.
var errStubPublishDown = errors.New("stub publish down")

// publish is the stub publish func: it records the decoded hint,
// fails by script, and records successes.
func (s *scriptedPublish) publish(msg bus.OutgoingMessage) error {
	got, ok := hints.Decode(bus.IncomingMessage{TopicName: msg.TopicName, TypeName: msg.TypeName, Payload: msg.Payload})
	if !ok {
		return errStubPublishDown //nolint:wrapcheck // test sentinel, no wrap target
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts = append(s.attempts, got)
	if s.down {
		return errStubPublishDown //nolint:wrapcheck // test sentinel, no wrap target
	}
	if s.failFirst > 0 {
		s.failFirst--
		return errStubPublishDown //nolint:wrapcheck // test sentinel, no wrap target
	}
	s.succeeded = append(s.succeeded, got)
	return nil
}

// sawAttempt reports whether any attempt carried tip.
func (s *scriptedPublish) sawAttempt(tip uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.attempts {
		if h.Tip == tip {
			return true
		}
	}
	return false
}

// successesFor returns the successful tips recorded so far.
func (s *scriptedPublish) successesFor() []uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tips []uuid.UUID
	for _, h := range s.succeeded {
		tips = append(tips, h.Tip)
	}
	return tips
}

// waitSuccess polls until tip succeeds or the deadline passes.
func waitSuccess(t *testing.T, s *scriptedPublish, tip uuid.UUID) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if slices.Contains(s.successesFor(), tip) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("hint tip %s never published successfully", tip)
}

// waitAttempt polls until tip is attempted or the deadline passes.
func waitAttempt(t *testing.T, s *scriptedPublish, tip uuid.UUID) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.sawAttempt(tip) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("hint tip %s never attempted", tip)
}

// A backend failing the first publishes then succeeding still
// receives the hint: retries replace the old drop-on-failure.
func TestRunHintPublisherRetriesUntilSuccess(t *testing.T) {
	shrinkHintPublishBackoff(t)

	script := &scriptedPublish{failFirst: 3}
	backend := &stubBackend{publish: script.publish}
	publishCh := make(chan hints.Hint, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runHintPublisher(ctx, logs.NewNop(), []bus.Backend{backend}, publishCh)
	}()

	want := hints.Hint{Origin: uuid.New(), Tip: uuid.New()}
	publishCh <- want
	waitSuccess(t, script, want.Tip)
	cancel()
	<-done
}

// A newer hint for the same origin supersedes one still retrying:
// the stale tip is never published successfully, the newer tip is.
func TestRunHintPublisherSupersedeDropsStale(t *testing.T) {
	shrinkHintPublishBackoff(t)

	script := &scriptedPublish{down: true}
	backend := &stubBackend{publish: script.publish}
	publishCh := make(chan hints.Hint, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runHintPublisher(ctx, logs.NewNop(), []bus.Backend{backend}, publishCh)
	}()

	origin := uuid.New()
	stale := hints.Hint{Origin: origin, Tip: uuid.New()}
	publishCh <- stale
	waitAttempt(t, script, stale.Tip)

	fresh := hints.Hint{Origin: origin, Tip: uuid.New()}
	publishCh <- fresh
	waitAttempt(t, script, fresh.Tip)

	script.mu.Lock()
	script.down = false
	script.mu.Unlock()
	waitSuccess(t, script, fresh.Tip)
	for _, tip := range script.successesFor() {
		if tip == stale.Tip {
			t.Fatalf("stale tip %s published after supersede", stale.Tip)
		}
	}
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

// With Secure DDS configured, a DDS construction failure fails
// startup instead of degrading to ticker-only hints.
func TestAttachHintBusSecureFailureIsFatal(t *testing.T) {
	t.Parallel()

	var bg sync.WaitGroup
	hintCh, _, _, err := attachHintBus(
		context.Background(),
		logs.NewNop(),
		uuid.New(),
		nil,
		"",
		missingSecureConfig(t),
		&bg,
	)
	if err == nil {
		t.Fatal("expected fatal error for secure hint bus with missing files")
	}
	if hintCh != nil {
		t.Fatal("fatal secure failure returned a hint channel")
	}
	bg.Wait()
	journalview.ClearHintObserver()
}

// TestCheckSecurePrefixCollision pins the per-plane GUID collision
// rule: only two secure planes deriving the same prefix collide.
// Distinct prefixes, or either plane not secure, pass startup.
func TestCheckSecurePrefixCollision(t *testing.T) {
	t.Parallel()

	var prefixA, prefixB [12]byte

	prefixA[0] = 0xA1
	prefixB[0] = 0xB2

	cases := []struct {
		name            string
		hintPrefix      [12]byte
		hintSecure      bool
		discoveryPrefix [12]byte
		discoverySecure bool
		wantCollision   bool
	}{
		{name: "both secure same prefix", hintPrefix: prefixA, hintSecure: true, discoveryPrefix: prefixA, discoverySecure: true, wantCollision: true},
		{name: "both secure different prefixes", hintPrefix: prefixA, hintSecure: true, discoveryPrefix: prefixB, discoverySecure: true},
		{name: "hint secure only", hintPrefix: prefixA, hintSecure: true, discoveryPrefix: prefixA},
		{name: "discovery secure only", hintPrefix: prefixA, discoveryPrefix: prefixA, discoverySecure: true},
		{name: "neither secure", hintPrefix: prefixA, discoveryPrefix: prefixA},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := checkSecurePrefixCollision(tc.hintPrefix, tc.hintSecure, tc.discoveryPrefix, tc.discoverySecure)
			if tc.wantCollision {
				if !errors.Is(err, errSecureGUIDPrefixCollision) {
					t.Fatalf("collision error = %v, want wrapped errSecureGUIDPrefixCollision", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected collision error: %v", err)
			}
		})
	}
}

// TestSecureGUIDPrefixOfNonSecureBackends pins the unset side of the
// prefix reader: nil and non-DDS backends carry no secure prefix, so
// they can never collide. The secure side is pinned in the dds
// package by TestSecureGUIDPrefixAccessor.
func TestSecureGUIDPrefixOfNonSecureBackends(t *testing.T) {
	t.Parallel()

	if _, ok := secureGUIDPrefixOf(nil); ok {
		t.Fatalf("nil backend reported a secure prefix")
	}

	if _, ok := secureGUIDPrefixOf(&stubBackend{}); ok {
		t.Fatalf("non-DDS backend reported a secure prefix")
	}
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
