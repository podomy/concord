// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dataplane_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// errRouterTakeEmpty marks a fake with no queued message.
var errRouterTakeEmpty = errors.New("router test: no message")

// routerFakeBackend is a tracking Backend for router tests.
type routerFakeBackend struct {
	mu          sync.Mutex
	published   []dataplane.OutgoingMessage
	takeMsgs    []dataplane.IncomingMessage
	takeErr     error
	joinCalls   int
	joinErr     error
	reportCalls int
	publishErr  error
	joined      bool
	closed      bool
	closeCalls  int
	// closeErr, when set, fails Close attempts without marking the
	// fake closed so router close retries remain observable.
	closeErr error
	// closeGate, when non-nil, blocks Close until closed.
	closeGate chan struct{}
	// closeEntered signals each Close attempt (buffered by tests).
	closeEntered chan struct{}
	// blockUntil, when non-nil, gates TakeBytes until closed,
	// simulating a quiet backend that ignores cancellation while
	// holding a popped sample.
	blockUntil chan struct{}
	// gated counts entries into the blockUntil gate.
	gated int
}

// PublishBytes records the message for later inspection.
func (f *routerFakeBackend) PublishBytes(ctx context.Context, msg dataplane.OutgoingMessage) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("router test: context done: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return dataplane.ErrBackendClosed
	}

	if !f.joined {
		return dataplane.ErrNotJoined
	}

	if f.publishErr != nil {
		return f.publishErr
	}

	cp := msg
	if msg.Payload != nil {
		cp.Payload = append([]byte(nil), msg.Payload...)
	}

	f.published = append(f.published, cp)

	return nil
}

// TakeBytes returns the queued message or the canned error.
func (f *routerFakeBackend) TakeBytes(ctx context.Context) (dataplane.IncomingMessage, error) {
	err := ctx.Err()
	if err != nil {
		return dataplane.IncomingMessage{}, fmt.Errorf("router test: context done: %w", err)
	}

	if f.blockUntil != nil {
		f.mu.Lock()
		f.gated++
		f.mu.Unlock()

		<-f.blockUntil
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return dataplane.IncomingMessage{}, dataplane.ErrBackendClosed
	}

	if !f.joined {
		return dataplane.IncomingMessage{}, dataplane.ErrNotJoined
	}

	if f.takeErr != nil {
		return dataplane.IncomingMessage{}, f.takeErr
	}

	if len(f.takeMsgs) == 0 {
		return dataplane.IncomingMessage{}, fmt.Errorf("router take: %w", errRouterTakeEmpty)
	}

	out := f.takeMsgs[0]
	if out.Payload != nil {
		out.Payload = append([]byte(nil), out.Payload...)
	}

	return out, nil
}

// JoinDiscovery marks the fake joined and counts the call.
// A failing join leaves the fake unjoined, mirroring real backends.
func (f *routerFakeBackend) JoinDiscovery(ctx context.Context, _ dataplane.DiscoveryInfo) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("router test: context done: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return dataplane.ErrBackendClosed
	}

	f.joinCalls++

	if f.joinErr != nil {
		return f.joinErr
	}

	f.joined = true

	return nil
}

// ReportLiveliness counts the call without contacting a bus.
func (f *routerFakeBackend) ReportLiveliness(ctx context.Context, _ dataplane.LivelinessReport) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("router test: context done: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return dataplane.ErrBackendClosed
	}

	if !f.joined {
		return dataplane.ErrNotJoined
	}

	f.reportCalls++

	return nil
}

// Close marks the fake closed and counts the call.
//
// A configured closeErr fails the attempt without marking closed
// (retryable); a configured closeGate blocks the caller until the
// test closes it, signalling entry on closeEntered first.
func (f *routerFakeBackend) Close() error {
	f.mu.Lock()

	if f.closed {
		f.mu.Unlock()

		return nil
	}

	f.closeCalls++
	entered := f.closeEntered
	gate := f.closeGate
	cerr := f.closeErr
	f.mu.Unlock()

	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}

	if gate != nil {
		<-gate
	}

	if cerr != nil {
		return cerr
	}

	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()

	return nil
}

// publishedCount returns the number of recorded publishes.
func (f *routerFakeBackend) publishedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.published)
}

// newJoinedRouter builds a two backend router that already joined.
func newJoinedRouter(t *testing.T, backends map[string]dataplane.Backend, cfg dataplane.RouterConfig) *dataplane.Router {
	t.Helper()

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	err = router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	return router
}

// newTwoBackendRouter builds a joined router over fresh dds plus mqtt fakes.
func newTwoBackendRouter(t *testing.T, cfg dataplane.RouterConfig) (*routerFakeBackend, *routerFakeBackend, *dataplane.Router) {
	t.Helper()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}
	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}

	return dds, mqtt, newJoinedRouter(t, backends, cfg)
}

// publishOne publishes one topic through the router or fails the test.
func publishOne(t *testing.T, router *dataplane.Router, topic, what string) {
	t.Helper()

	err := router.PublishBytes(context.Background(), dataplane.OutgoingMessage{TopicName: topic})
	if err != nil {
		t.Fatalf("publish %s: %v", what, err)
	}
}

// assertPublishedCounts fails unless the backends saw want counts.
func assertPublishedCounts(t *testing.T, dds, mqtt *routerFakeBackend, wantDDS, wantMQTT int, what string) {
	t.Helper()

	if got := dds.publishedCount(); got != wantDDS {
		t.Fatalf("%s dds publishes = %d, want %d", what, got, wantDDS)
	}

	if got := mqtt.publishedCount(); got != wantMQTT {
		t.Fatalf("%s mqtt publishes = %d, want %d", what, got, wantMQTT)
	}
}

// TestRouterDefaultRouting checks unmatched topics use Default.
func TestRouterDefaultRouting(t *testing.T) {
	t.Parallel()

	dds, mqtt, router := newTwoBackendRouter(t, dataplane.RouterConfig{
		Default: "dds",
		Routes:  []dataplane.Route{{Prefix: "/mqtt", BackendName: "mqtt"}},
	})

	publishOne(t, router, "/dds/topic", "default")
	assertPublishedCounts(t, dds, mqtt, 1, 0, "default")
}

// TestRouterLongestPrefixWins checks the longest matching prefix routes.
func TestRouterLongestPrefixWins(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{
		Default: "dds",
		Routes: []dataplane.Route{
			{Prefix: "/a", BackendName: "dds"},
			{Prefix: "/a/b", BackendName: "mqtt"},
		},
	}

	router := newJoinedRouter(t, backends, cfg)

	publishOne(t, router, "/a/b/c", "deep")
	publishOne(t, router, "/a/d", "shallow")
	assertPublishedCounts(t, dds, mqtt, 1, 1, "prefix")
}

// TestRouterEmptyPrefixMatchesAll checks empty prefix catches every topic.
func TestRouterEmptyPrefixMatchesAll(t *testing.T) {
	t.Parallel()

	dds, mqtt, router := newTwoBackendRouter(t, dataplane.RouterConfig{
		Default: "dds",
		Routes:  []dataplane.Route{{Prefix: "", BackendName: "mqtt"}},
	})

	publishOne(t, router, "/anything", "empty")
	assertPublishedCounts(t, dds, mqtt, 0, 1, "empty")
}

// TestRouterUnknownBackendRejected checks bad names fail construction.
func TestRouterUnknownBackendRejected(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	backends := map[string]dataplane.Backend{"dds": dds}

	_, err := dataplane.NewRouter(backends, dataplane.RouterConfig{Default: "missing"})
	if err == nil {
		t.Fatalf("unknown default succeeded, want error")
	}

	_, err = dataplane.NewRouter(backends, dataplane.RouterConfig{
		Default: "dds",
		Routes:  []dataplane.Route{{Prefix: "/x", BackendName: "missing"}},
	})
	if err == nil {
		t.Fatalf("unknown route backend succeeded, want error")
	}

	_, err = dataplane.NewRouter(backends, dataplane.RouterConfig{})
	if err == nil {
		t.Fatalf("empty default succeeded, want error")
	}
}

// TestRouterJoinFansOut checks JoinDiscovery reaches every backend.
func TestRouterJoinFansOut(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{Default: "dds"}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	err = router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	if dds.joinCalls != 1 {
		t.Fatalf("dds joins = %d, want 1", dds.joinCalls)
	}

	if mqtt.joinCalls != 1 {
		t.Fatalf("mqtt joins = %d, want 1", mqtt.joinCalls)
	}

	failing := &routerFakeBackend{joinErr: errors.New("boom")}
	ok := &routerFakeBackend{}

	bad, err := dataplane.NewRouter(
		map[string]dataplane.Backend{"bad": failing, "ok": ok},
		dataplane.RouterConfig{Default: "ok", Routes: []dataplane.Route{{Prefix: "/b", BackendName: "bad"}}},
	)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	err = bad.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err == nil {
		t.Fatalf("failing join succeeded, want error")
	}
}

// TestRouterTakePollsInOrder checks Take tries backends in order.
func TestRouterTakePollsInOrder(t *testing.T) {
	t.Parallel()

	first := &routerFakeBackend{takeErr: errRouterTakeEmpty}
	second := &routerFakeBackend{
		takeMsgs: []dataplane.IncomingMessage{{TopicName: "/b", Payload: []byte{1}}},
	}

	backends := map[string]dataplane.Backend{"dds": first, "mqtt": second}
	cfg := dataplane.RouterConfig{
		Default: "dds",
		Routes:  []dataplane.Route{{Prefix: "/m", BackendName: "mqtt"}},
	}

	router := newJoinedRouter(t, backends, cfg)

	msg, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	if msg.TopicName != "/b" {
		t.Fatalf("topic = %q, want %q", msg.TopicName, "/b")
	}
}

// TestRouterReportFansOut checks liveliness reaches every backend.
func TestRouterReportFansOut(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{Default: "dds"}

	router := newJoinedRouter(t, backends, cfg)

	err := router.ReportLiveliness(context.Background(), dataplane.LivelinessReport{ParticipantName: "p", Alive: true})
	if err != nil {
		t.Fatalf("report: %v", err)
	}

	if dds.reportCalls != 1 {
		t.Fatalf("dds reports = %d, want 1", dds.reportCalls)
	}

	if mqtt.reportCalls != 1 {
		t.Fatalf("mqtt reports = %d, want 1", mqtt.reportCalls)
	}
}

// TestRouterCloseIdempotent checks double Close closes backends once.
func TestRouterCloseIdempotent(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{Default: "dds"}

	router := newJoinedRouter(t, backends, cfg)

	err := router.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}

	err = router.Close()
	if err != nil {
		t.Fatalf("second close: %v", err)
	}

	if dds.closeCalls != 1 {
		t.Fatalf("dds closes = %d, want 1", dds.closeCalls)
	}

	if mqtt.closeCalls != 1 {
		t.Fatalf("mqtt closes = %d, want 1", mqtt.closeCalls)
	}

	err = router.PublishBytes(context.Background(), dataplane.OutgoingMessage{TopicName: "/a"})
	if !errors.Is(err, dataplane.ErrBackendClosed) {
		t.Fatalf("publish after close = %v, want ErrBackendClosed", err)
	}
}

// TestRouterContextCancel checks canceled context returns context error.
func TestRouterContextCancel(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{Default: "dds"}

	router := newJoinedRouter(t, backends, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := router.PublishBytes(ctx, dataplane.OutgoingMessage{TopicName: "/a"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("publish canceled = %v, want context.Canceled", err)
	}

	_, err = router.TakeBytes(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("take canceled = %v, want context.Canceled", err)
	}

	err = router.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "p"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("join canceled = %v, want context.Canceled", err)
	}

	err = router.ReportLiveliness(ctx, dataplane.LivelinessReport{ParticipantName: "p"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("report canceled = %v, want context.Canceled", err)
	}
}

// waitRouterGated fails unless the fake entered its take gate.
func waitRouterGated(t *testing.T, f *routerFakeBackend, what string) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)

	for {
		f.mu.Lock()
		gated := f.gated
		f.mu.Unlock()

		if gated > 0 {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s never entered take gate", what)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// TestRouterTakeDoesNotWaitForQuietBackend proves one productive
// backend wins immediately while another blocks until cancel.
func TestRouterTakeDoesNotWaitForQuietBackend(t *testing.T) {
	t.Parallel()

	quiet := &routerFakeBackend{blockUntil: make(chan struct{})}

	t.Cleanup(func() {
		close(quiet.blockUntil)
	})

	quick := &routerFakeBackend{
		takeMsgs: []dataplane.IncomingMessage{{TopicName: "/q", Payload: []byte{0x07}}},
	}

	backends := map[string]dataplane.Backend{"quiet": quiet, "quick": quick}
	cfg := dataplane.RouterConfig{Default: "quiet"}

	router := newJoinedRouter(t, backends, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	msg, err := router.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take with quiet backend: %v", err)
	}

	if msg.TopicName != "/q" {
		t.Fatalf("topic = %q, want %q", msg.TopicName, "/q")
	}
}

// TestRouterAbortBuffersArrivedSamples proves a sample popped before
// cancellation is buffered instead of dropped.
func TestRouterAbortBuffersArrivedSamples(t *testing.T) {
	t.Parallel()

	slow := &routerFakeBackend{
		takeMsgs:   []dataplane.IncomingMessage{{TopicName: "/s", Payload: []byte{0x09}}},
		blockUntil: make(chan struct{}),
	}

	backends := map[string]dataplane.Backend{"slow": slow}
	cfg := dataplane.RouterConfig{Default: "slow"}

	router := newJoinedRouter(t, backends, cfg)

	ctx, cancel := context.WithCancel(context.Background())

	type takeResult struct {
		msg dataplane.IncomingMessage
		err error
	}

	first := make(chan takeResult, 1)

	go func() {
		msg, err := router.TakeBytes(ctx)
		first <- takeResult{msg: msg, err: err}
	}()

	waitRouterGated(t, slow, "slow backend")
	cancel()

	select {
	case res := <-first:
		if res.err == nil {
			t.Fatalf("aborted take succeeded, want context error")
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("aborted take never returned")
	}

	close(slow.blockUntil)

	takeCtx, takeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer takeCancel()

	msg, err := router.TakeBytes(takeCtx)
	if err != nil {
		t.Fatalf("take after abort: %v", err)
	}

	if msg.TopicName != "/s" {
		t.Fatalf("topic = %q, want buffered %q", msg.TopicName, "/s")
	}
}

// TestRouterAbortReportsContextError proves cancellation wins over a
// backend error that arrived first.
func TestRouterAbortReportsContextError(t *testing.T) {
	t.Parallel()

	failing := &routerFakeBackend{takeErr: errRouterTakeEmpty}
	blocked := &routerFakeBackend{blockUntil: make(chan struct{})}

	t.Cleanup(func() {
		close(blocked.blockUntil)
	})

	backends := map[string]dataplane.Backend{"failing": failing, "blocked": blocked}
	cfg := dataplane.RouterConfig{Default: "failing"}

	router := newJoinedRouter(t, backends, cfg)

	ctx, cancel := context.WithCancel(context.Background())

	type takeResult struct {
		msg dataplane.IncomingMessage
		err error
	}

	first := make(chan takeResult, 1)

	go func() {
		msg, err := router.TakeBytes(ctx)
		first <- takeResult{msg: msg, err: err}
	}()

	waitRouterGated(t, blocked, "blocked backend")
	cancel()

	select {
	case res := <-first:
		if res.err == nil {
			t.Fatalf("aborted take succeeded, want context error")
		}

		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("aborted take err = %v, want context canceled", res.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("aborted take never returned")
	}
}

// TestRouterJoinAfterCloseFails proves a closed router stays closed.
func TestRouterJoinAfterCloseFails(t *testing.T) {
	t.Parallel()

	backends := map[string]dataplane.Backend{"a": &routerFakeBackend{}}
	cfg := dataplane.RouterConfig{Default: "a"}

	router := newJoinedRouter(t, backends, cfg)

	if err := router.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	err := router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if !errors.Is(err, dataplane.ErrBackendClosed) {
		t.Fatalf("join after close err = %v, want %v", err, dataplane.ErrBackendClosed)
	}

	if _, err := router.TakeBytes(context.Background()); !errors.Is(err, dataplane.ErrBackendClosed) {
		t.Fatalf("take after close err = %v, want %v", err, dataplane.ErrBackendClosed)
	}
}

// TestRouterPartialJoinStaysUnjoined proves a failed fan-out join does
// not mark the router joined: later takes fail loudly instead of
// running on a subset of backends.
func TestRouterPartialJoinStaysUnjoined(t *testing.T) {
	t.Parallel()

	ok := &routerFakeBackend{}
	failing := &routerFakeBackend{joinErr: errors.New("boom")}

	backends := map[string]dataplane.Backend{"ok": ok, "failing": failing}
	cfg := dataplane.RouterConfig{Default: "ok"}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	err = router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err == nil {
		t.Fatalf("partial join succeeded, want error")
	}

	if _, err := router.TakeBytes(context.Background()); !errors.Is(err, dataplane.ErrNotJoined) {
		t.Fatalf("take after failed join err = %v, want %v", err, dataplane.ErrNotJoined)
	}
}

// TestRouterUnjoinedTakeFails proves takes need a successful join first.
func TestRouterUnjoinedTakeFails(t *testing.T) {
	t.Parallel()

	backends := map[string]dataplane.Backend{"a": &routerFakeBackend{}}
	cfg := dataplane.RouterConfig{Default: "a"}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	if _, err := router.TakeBytes(context.Background()); !errors.Is(err, dataplane.ErrNotJoined) {
		t.Fatalf("take before join err = %v, want %v", err, dataplane.ErrNotJoined)
	}
}

// TestRouterZeroValueFails proves the zero value is unusable: Join,
// takes, publish, report, and Close all fail loudly instead of
// silently succeeding on nothing.
func TestRouterZeroValueFails(t *testing.T) {
	t.Parallel()

	var router dataplane.Router

	if err := router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{}); err == nil {
		t.Fatalf("zero router join succeeded, want error")
	}

	if _, err := router.TakeBytes(context.Background()); err == nil {
		t.Fatalf("zero router take succeeded, want error")
	}

	msg := dataplane.OutgoingMessage{TopicName: "/a", TypeName: "t", Payload: []byte{0x01}}
	if err := router.PublishBytes(context.Background(), msg); err == nil {
		t.Fatalf("zero router publish succeeded, want error")
	}

	if err := router.ReportLiveliness(context.Background(), dataplane.LivelinessReport{}); err == nil {
		t.Fatalf("zero router report succeeded, want error")
	}

	if err := router.Close(); err == nil {
		t.Fatalf("zero router close succeeded, want error")
	}
}

// TestRouterSecondTakeHonorsContext proves a second caller queued
// behind a blocked first take returns its own context error promptly
// instead of waiting on the take lock past cancellation.
func TestRouterSecondTakeHonorsContext(t *testing.T) {
	t.Parallel()

	quiet := &routerFakeBackend{blockUntil: make(chan struct{})}
	backends := map[string]dataplane.Backend{"quiet": quiet}
	cfg := dataplane.RouterConfig{Default: "quiet"}
	router := newJoinedRouter(t, backends, cfg)

	firstErr := make(chan error, 1)

	go func() {
		_, err := router.TakeBytes(context.Background())
		firstErr <- err
	}()

	waitRouterGated(t, quiet, "quiet backend")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := router.TakeBytes(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second take err = %v, want deadline exceeded", err)
	}

	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("second take blocked %v past deadline, want prompt ctx return", elapsed)
	}

	close(quiet.blockUntil)

	select {
	case <-firstErr:
	case <-time.After(5 * time.Second):
		t.Fatalf("first take never returned after gate opened")
	}
}

// scriptedTakeBackend pops queued messages and gates its first take.
type scriptedTakeBackend struct {
	mu       sync.Mutex
	queue    []dataplane.IncomingMessage
	gate     chan struct{}
	gateUsed bool
	joined   bool
	closed   bool
}

// PublishBytes is a no-op success after join.
func (s *scriptedTakeBackend) PublishBytes(ctx context.Context, _ dataplane.OutgoingMessage) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("scripted take: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return dataplane.ErrBackendClosed
	}

	if !s.joined {
		return dataplane.ErrNotJoined
	}

	return nil
}

// TakeBytes pops one queued message, blocking on the gate first when set.
//
// The pop happens before the gate wait: the gate models a backend that
// already popped a sample but is slow to deliver the result, so a context
// cancellation landing while delivery is gated must not un-pop the sample
// (the router's drain exists precisely for that simultaneous winner).
// Checking ctx before the pop instead would make the outcome depend on
// goroutine scheduling under load.
func (s *scriptedTakeBackend) TakeBytes(ctx context.Context) (dataplane.IncomingMessage, error) {
	s.mu.Lock()
	var gate chan struct{}
	if !s.gateUsed {
		gate = s.gate
		s.gateUsed = true
	}

	var msg dataplane.IncomingMessage

	popped := len(s.queue) > 0
	if popped {
		msg = s.queue[0]
		s.queue = s.queue[1:]
	}
	s.mu.Unlock()

	if gate != nil {
		<-gate
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return dataplane.IncomingMessage{}, dataplane.ErrBackendClosed
	}

	if !s.joined {
		return dataplane.IncomingMessage{}, dataplane.ErrNotJoined
	}

	if !popped {
		err := ctx.Err()
		if err != nil {
			return dataplane.IncomingMessage{}, fmt.Errorf("scripted take: %w", err)
		}
		return dataplane.IncomingMessage{}, fmt.Errorf("router take: %w", errRouterTakeEmpty)
	}

	return msg, nil
}

// JoinDiscovery marks the scripted backend joined.
func (s *scriptedTakeBackend) JoinDiscovery(ctx context.Context, _ dataplane.DiscoveryInfo) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("scripted take: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.joined = true

	return nil
}

// ReportLiveliness is a no-op success after join.
func (s *scriptedTakeBackend) ReportLiveliness(ctx context.Context, _ dataplane.LivelinessReport) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("scripted take: %w", err)
	}

	return nil
}

// Close marks the scripted backend closed.
func (s *scriptedTakeBackend) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true

	return nil
}

// TestRouterDelayedSimultaneousWinnerOrder proves the next take
// waits for the prior race drain: a delayed backend that pops in
// race one is delivered second, ahead of a fresh race's winner.
func TestRouterDelayedSimultaneousWinnerOrder(t *testing.T) {
	t.Parallel()

	delayed := &scriptedTakeBackend{
		queue: []dataplane.IncomingMessage{{TopicName: "/delayed"}},
		gate:  make(chan struct{}),
	}
	quick := &scriptedTakeBackend{
		queue: []dataplane.IncomingMessage{{TopicName: "/first"}, {TopicName: "/later"}},
	}

	backends := map[string]dataplane.Backend{"quick": quick, "delayed": delayed}
	cfg := dataplane.RouterConfig{
		Default: "quick",
		Routes:  []dataplane.Route{{Prefix: "/d", BackendName: "delayed"}},
	}

	router := newJoinedRouter(t, backends, cfg)
	defer func() {
		if err := router.Close(); err != nil {
			t.Logf("router close: %v", err)
		}
	}()

	first, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("first take: %v", err)
	}

	if first.TopicName != "/first" {
		t.Fatalf("first take = %q, want quick winner /first", first.TopicName)
	}

	type takeOutcome struct {
		msg dataplane.IncomingMessage
		err error
	}

	second := make(chan takeOutcome, 1)

	go func() {
		msg, err := router.TakeBytes(context.Background())
		second <- takeOutcome{msg: msg, err: err}
	}()

	close(delayed.gate)

	select {
	case out := <-second:
		if out.err != nil {
			t.Fatalf("second take: %v", out.err)
		}

		if out.msg.TopicName != "/delayed" {
			t.Fatalf("second take = %q, want delayed simultaneous winner /delayed ahead of fresh race", out.msg.TopicName)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("second take never returned")
	}

	third, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("third take: %v", err)
	}

	if third.TopicName != "/later" {
		t.Fatalf("third take = %q, want remaining /later", third.TopicName)
	}
}

// TestRouterConcurrentCloseWaits proves a second concurrent closer
// waits for the in-flight attempt instead of returning early.
func TestRouterConcurrentCloseWaits(t *testing.T) {
	t.Parallel()

	gated := &routerFakeBackend{
		closeGate:    make(chan struct{}),
		closeEntered: make(chan struct{}, 4),
	}
	plain := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"gated": gated, "plain": plain}
	cfg := dataplane.RouterConfig{Default: "gated"}
	router := newJoinedRouter(t, backends, cfg)

	first := make(chan error, 1)
	second := make(chan error, 1)

	go func() { first <- router.Close() }()

	select {
	case <-gated.closeEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("first close never entered backend close")
	}

	go func() { second <- router.Close() }()

	deadline := time.Now().Add(200 * time.Millisecond)

	for time.Now().Before(deadline) {
		select {
		case err := <-first:
			t.Fatalf("first close returned %v while backend close gated", err)
		case err := <-second:
			t.Fatalf("second close returned %v while first close still in flight", err)
		default:
			time.Sleep(time.Millisecond)
		}
	}

	close(gated.closeGate)

	for _, result := range []chan error{first, second} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("concurrent close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("concurrent close never returned after gate opened")
		}
	}

	gated.mu.Lock()
	calls := gated.closeCalls
	gated.mu.Unlock()

	if calls != 1 {
		t.Fatalf("gated backend closes = %d, want 1", calls)
	}
}

// TestRouterCloseRetryAfterFailure proves a failed backend close is
// retried by a later Close while successes are never re-closed.
func TestRouterCloseRetryAfterFailure(t *testing.T) {
	t.Parallel()

	bad := &routerFakeBackend{closeErr: errors.New("boom close")}
	ok := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"ok": ok, "bad": bad}
	cfg := dataplane.RouterConfig{
		Default: "ok",
		Routes:  []dataplane.Route{{Prefix: "/b", BackendName: "bad"}},
	}

	router := newJoinedRouter(t, backends, cfg)

	err := router.Close()
	if err == nil {
		t.Fatalf("close with failing backend succeeded, want error")
	}

	bad.mu.Lock()
	bad.closeErr = nil
	bad.mu.Unlock()

	if err := router.Close(); err != nil {
		t.Fatalf("retry close: %v", err)
	}

	if bad.closeCalls != 2 {
		t.Fatalf("bad closes = %d, want 2 attempts", bad.closeCalls)
	}

	if ok.closeCalls != 1 {
		t.Fatalf("ok closes = %d, want 1 (success never re-closed)", ok.closeCalls)
	}

	if err := router.Close(); err != nil {
		t.Fatalf("third close: %v", err)
	}

	if bad.closeCalls != 2 || ok.closeCalls != 1 {
		t.Fatalf("idempotent close re-ran backends: bad=%d ok=%d", bad.closeCalls, ok.closeCalls)
	}
}

// TestRouterJoinRetrySkipsJoined proves a retry after a partial join
// only calls backends that have not joined yet.
func TestRouterJoinRetrySkipsJoined(t *testing.T) {
	t.Parallel()

	ok := &routerFakeBackend{}
	failing := &routerFakeBackend{joinErr: errors.New("boom join")}

	backends := map[string]dataplane.Backend{"ok": ok, "failing": failing}
	cfg := dataplane.RouterConfig{
		Default: "ok",
		Routes:  []dataplane.Route{{Prefix: "/f", BackendName: "failing"}},
	}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	err = router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err == nil {
		t.Fatalf("partial join succeeded, want error")
	}

	failing.mu.Lock()
	failing.joinErr = nil
	failing.mu.Unlock()

	if err := router.JoinDiscovery(context.Background(), dataplane.DiscoveryInfo{ParticipantName: "p"}); err != nil {
		t.Fatalf("join retry: %v", err)
	}

	if ok.joinCalls != 1 {
		t.Fatalf("ok joins = %d, want 1 (retry skips joined)", ok.joinCalls)
	}

	if failing.joinCalls != 2 {
		t.Fatalf("failing joins = %d, want 2 attempts", failing.joinCalls)
	}

	if _, err := router.TakeBytes(context.Background()); errors.Is(err, dataplane.ErrNotJoined) {
		t.Fatalf("take after successful retry err = %v, want joined router", err)
	}
}

// TestRouterJoinDomainMismatch proves a second join with a
// differing DomainID or Range fails loudly before any backend
// runs, while the same info skips already-joined backends.
func TestRouterJoinDomainMismatch(t *testing.T) {
	t.Parallel()

	dds := &routerFakeBackend{}
	mqtt := &routerFakeBackend{}
	backends := map[string]dataplane.Backend{"dds": dds, "mqtt": mqtt}
	cfg := dataplane.RouterConfig{Default: "dds"}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	info := dataplane.DiscoveryInfo{ParticipantName: "p", DomainID: 7, Range: dataplane.DiscoveryRangeSubnet}

	if err := router.JoinDiscovery(context.Background(), info); err != nil {
		t.Fatalf("join: %v", err)
	}

	differingDomain := info
	differingDomain.DomainID = 8

	if err := router.JoinDiscovery(context.Background(), differingDomain); err == nil || !strings.Contains(err.Error(), "mismatches joined") {
		t.Fatalf("join differing domain err = %v, want loud mismatch", err)
	}

	differingRange := info
	differingRange.Range = dataplane.DiscoveryRangeLocalhost

	if err := router.JoinDiscovery(context.Background(), differingRange); err == nil {
		t.Fatalf("join differing range succeeded, want loud mismatch")
	}

	if err := router.JoinDiscovery(context.Background(), info); err != nil {
		t.Fatalf("rejoin same info: %v", err)
	}

	if dds.joinCalls != 1 || mqtt.joinCalls != 1 {
		t.Fatalf("join calls dds=%d mqtt=%d, want 1 each (mismatch and same-info rejoin call no backend)", dds.joinCalls, mqtt.joinCalls)
	}
}

// TestRouterPartialJoinRetrySameInfo proves the stored join info
// from a partial join gates the retry: a differing domain errors
// before the unjoined backend runs, and the same info completes.
func TestRouterPartialJoinRetrySameInfo(t *testing.T) {
	t.Parallel()

	ok := &routerFakeBackend{}
	failing := &routerFakeBackend{joinErr: errors.New("boom join")}

	backends := map[string]dataplane.Backend{"ok": ok, "failing": failing}
	cfg := dataplane.RouterConfig{Default: "ok"}

	router, err := dataplane.NewRouter(backends, cfg)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}

	info := dataplane.DiscoveryInfo{ParticipantName: "p", DomainID: 3, Range: dataplane.DiscoveryRangeSubnet}

	if err := router.JoinDiscovery(context.Background(), info); err == nil {
		t.Fatalf("partial join succeeded, want error")
	}

	differing := info
	differing.DomainID = 9

	if err := router.JoinDiscovery(context.Background(), differing); err == nil {
		t.Fatalf("retry differing domain succeeded, want loud mismatch")
	}

	failing.mu.Lock()
	failingCalls := failing.joinCalls
	failing.mu.Unlock()

	if failingCalls != 1 {
		t.Fatalf("failing joins = %d after differing retry, want 1 (no backend ran)", failingCalls)
	}

	failing.mu.Lock()
	failing.joinErr = nil
	failing.mu.Unlock()

	if err := router.JoinDiscovery(context.Background(), info); err != nil {
		t.Fatalf("retry same info: %v", err)
	}

	if ok.joinCalls != 1 {
		t.Fatalf("ok joins = %d, want 1 (retry skips joined)", ok.joinCalls)
	}

	failing.mu.Lock()
	failingCalls = failing.joinCalls
	failing.mu.Unlock()

	if failingCalls != 2 {
		t.Fatalf("failing joins = %d, want 2 attempts", failingCalls)
	}
}

// TestRouterNilTakeFails proves a nil router reports
// not-initialized from TakeBytes instead of panicking on the take
// semaphore.
func TestRouterNilTakeFails(t *testing.T) {
	t.Parallel()

	var router *dataplane.Router

	_, err := router.TakeBytes(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("nil router take err = %v, want not initialized", err)
	}
}

// TestRouterCancelledTakeKeepsPending proves a ctx cancelled while
// a take waits for the prior race drain does not deliver the
// pending simultaneous winner to the dead context: the error
// returns and a later live take still receives the sample.
func TestRouterCancelledTakeKeepsPending(t *testing.T) {
	t.Parallel()

	delayed := &scriptedTakeBackend{
		queue: []dataplane.IncomingMessage{{TopicName: "/delayed"}},
		gate:  make(chan struct{}),
	}
	quick := &scriptedTakeBackend{
		queue: []dataplane.IncomingMessage{{TopicName: "/first"}, {TopicName: "/later"}},
	}

	backends := map[string]dataplane.Backend{"quick": quick, "delayed": delayed}
	cfg := dataplane.RouterConfig{
		Default: "quick",
		Routes:  []dataplane.Route{{Prefix: "/d", BackendName: "delayed"}},
	}

	router := newJoinedRouter(t, backends, cfg)
	defer func() {
		if err := router.Close(); err != nil {
			t.Logf("router close: %v", err)
		}
	}()

	first, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("first take: %v", err)
	}

	if first.TopicName != "/first" {
		t.Fatalf("first take = %q, want /first", first.TopicName)
	}

	ctx, cancel := context.WithCancel(context.Background())

	type takeOutcome struct {
		msg dataplane.IncomingMessage
		err error
	}

	second := make(chan takeOutcome, 1)

	go func() {
		msg, terr := router.TakeBytes(ctx)
		second <- takeOutcome{msg: msg, err: terr}
	}()

	// Let the second take park in the drain wait, then cancel and
	// release the delayed simultaneous winner.
	time.Sleep(100 * time.Millisecond)
	cancel()
	close(delayed.gate)

	select {
	case out := <-second:
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("cancelled take err = %v, want context canceled (msg %+v)", out.err, out.msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("cancelled take never returned")
	}

	msg, err := router.TakeBytes(context.Background())
	if err != nil {
		t.Fatalf("take after cancel: %v", err)
	}

	if msg.TopicName != "/delayed" {
		t.Fatalf("take after cancel = %q, want preserved pending /delayed", msg.TopicName)
	}
}

// assertRouterClosersGated polls for a short window, failing if
// either closer returns while backend close stays gated.
func assertRouterClosersGated(t *testing.T, leader, waiter <-chan error) {
	t.Helper()

	deadline := time.Now().Add(200 * time.Millisecond)

	for time.Now().Before(deadline) {
		select {
		case err := <-leader:
			t.Fatalf("leader close returned %v while gated", err)
		case err := <-waiter:
			t.Fatalf("waiter close returned %v while leader gated", err)
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

// awaitRouterCloseResult returns one closer result or fails.
func awaitRouterCloseResult(t *testing.T, result <-chan error, what string) error {
	t.Helper()

	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s close never returned", what)

		return nil
	}
}

// TestRouterConcurrentCloseAttribution proves a waiter on a failed
// close attempt returns that attempt's error even after a retry
// close succeeds first.
func TestRouterConcurrentCloseAttribution(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("boom close attribution")
	gated := &routerFakeBackend{
		closeErr:     sentinel,
		closeGate:    make(chan struct{}),
		closeEntered: make(chan struct{}, 4),
	}
	plain := &routerFakeBackend{}

	backends := map[string]dataplane.Backend{"gated": gated, "plain": plain}
	cfg := dataplane.RouterConfig{Default: "gated"}
	router := newJoinedRouter(t, backends, cfg)

	leader := make(chan error, 1)

	go func() { leader <- router.Close() }()

	select {
	case <-gated.closeEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("leader close never entered backend close")
	}

	waiter := make(chan error, 1)

	go func() { waiter <- router.Close() }()

	assertRouterClosersGated(t, leader, waiter)

	gated.mu.Lock()
	gated.closeErr = nil
	gated.mu.Unlock()

	close(gated.closeGate)

	if err := awaitRouterCloseResult(t, leader, "leader"); !errors.Is(err, sentinel) {
		t.Fatalf("leader close err = %v, want attempt sentinel", err)
	}

	// Retry succeeds before the waiter reads its outcome; the
	// waiter must still report the attempt it waited on.
	if err := router.Close(); err != nil {
		t.Fatalf("retry close: %v", err)
	}

	if err := awaitRouterCloseResult(t, waiter, "waiter"); !errors.Is(err, sentinel) {
		t.Fatalf("waiter close err = %v, want its attempt's sentinel, not retry success", err)
	}

	gated.mu.Lock()
	calls := gated.closeCalls
	gated.mu.Unlock()

	if calls != 2 {
		t.Fatalf("gated closes = %d, want 2 (failed attempt plus retry)", calls)
	}
}
