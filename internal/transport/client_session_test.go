// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"
)

// pooledTestServer starts a one-peer sync server for client pool tests
// and returns the client-facing address, accept counter, and expect.
func pooledTestServer(t *testing.T, fx handshakeFixture) (netip.AddrPort, *atomic.Int32, Peer, *Client) {
	t.Helper()
	caCert, err := LoadCACert(fx.caFile)
	if err != nil {
		t.Fatalf("load ca: %v", err)
	}
	serverVerify := CAVerifier(caCert)
	clientVerify := CAVerifier(caCert)

	raw := testListen(t)
	var accepts atomic.Int32
	listener := &noiseListener{
		Listener: &countListener{Listener: raw, accepts: &accepts},
		static:   fx.staticB,
		parcel:   fx.parcelB,
		verify:   serverVerify,
		logger:   logs.NewNop(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+SyncPath, func(w http.ResponseWriter, r *http.Request) {
		serveSyncPage(w, r, nil, logs.NewNop())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(listener) //nolint:errcheck // test server ends with test
	}()
	t.Cleanup(func() {
		_ = srv.Close() //nolint:errcheck // test cleanup
	})

	addr, err := netip.ParseAddrPort(raw.Addr().String())
	if err != nil {
		t.Fatalf("parse addr: %v", err)
	}
	client := NewClient(fx.staticA, fx.parcelA, clientVerify)
	expect := Peer{ID: fx.idB, Pub: fx.staticB.Public}
	return addr, &accepts, expect, client
}

// pooledSessionOf returns the currently pooled session for expect.
func pooledSessionOf(t *testing.T, client *Client, expect Peer) *pooledSession {
	t.Helper()
	client.sessMu.Lock()
	defer client.sessMu.Unlock()
	sess, ok := client.sessions[expect.ID.String()]
	if !ok {
		t.Fatal("no pooled session")
	}
	return sess
}

// A broken pooled conn must evict and redial on the next Sync, well
// inside the 60s age window, instead of being reused until expiry.
func TestClientSyncRedialsAfterBrokenPooledConn(t *testing.T) {
	fx := newHandshakeFixture(t)
	addr, accepts, expect, client := pooledTestServer(t, fx)

	_, err := client.Sync(context.Background(), addr, expect, SyncRequest{Limit: 10})
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("accepted %d, want 1", got)
	}

	sess := pooledSessionOf(t, client, expect)
	if err := sess.conn.Close(); err != nil {
		t.Fatalf("break pooled conn: %v", err)
	}

	// One Sync call: first attempt hits the broken conn, eviction must
	// make the in-call retry dial fresh and succeed.
	_, err = client.Sync(context.Background(), addr, expect, SyncRequest{Limit: 10})
	if err != nil {
		t.Fatalf("sync after break: %v", err)
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("accepted %d, want 2 (redial after break)", got)
	}
	if fresh := pooledSessionOf(t, client, expect); fresh == sess {
		t.Fatal("broken session still pooled after redial")
	}
}

// Evicting an in-flight session marks it broken without closing it;
// the next session() dials fresh, and the last release closes the old
// one. A replacement must never close a session with refs above zero.
func TestEvictInflightBrokenAndReleaseCloses(t *testing.T) {
	fx := newHandshakeFixture(t)
	addr, _, expect, client := pooledTestServer(t, fx)

	_, err := client.Sync(context.Background(), addr, expect, SyncRequest{Limit: 10})
	if err != nil {
		t.Fatalf("seed sync: %v", err)
	}

	old, err := client.session(context.Background(), addr, expect)
	if err != nil {
		t.Fatalf("acquire session: %v", err)
	}
	client.evict(old)
	if !old.broken {
		t.Fatal("in-flight evict did not mark session broken")
	}
	if old.conn.closed.Load() {
		t.Fatal("in-flight session closed by evict underfoot")
	}

	fresh, err := client.session(context.Background(), addr, expect)
	if err != nil {
		t.Fatalf("session after evict: %v", err)
	}
	if fresh == old {
		t.Fatal("broken session reused instead of redialing fresh")
	}
	if old.conn.closed.Load() {
		t.Fatal("replacement closed the in-flight old session")
	}

	client.release(old)
	if !old.conn.closed.Load() {
		t.Fatal("last release did not close broken session")
	}
	client.release(fresh)
}

// A stalling handshake to one peer runs outside sessMu, so a Sync to a
// healthy peer completes promptly instead of queueing behind the stall.
func TestStallingDialDoesNotBlockOtherPeer(t *testing.T) {
	fx := newHandshakeFixture(t)
	addr, _, expect, client := pooledTestServer(t, fx)

	stallLn := testListen(t)
	t.Cleanup(func() { _ = stallLn.Close() }) //nolint:errcheck // test cleanup
	// handshakeStarted replaces a sleep: the stall server signals once the
	// dial is genuinely in flight (frame header consumed), so the honest
	// Sync below starts against a certainly-stalled peer.
	handshakeStarted := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()       //nolint:errcheck // stall holder
				_, _ = io.ReadFull(c, make([]byte, 4)) //nolint:errcheck // consume length, then stall
				select {
				case handshakeStarted <- struct{}{}:
				default:
				}
				_, _ = io.Copy(io.Discard, c) //nolint:errcheck // hold until client hangs up
			}(conn)
		}
	}()
	stallAddr, err := netip.ParseAddrPort(stallLn.Addr().String())
	if err != nil {
		t.Fatalf("parse stall addr: %v", err)
	}
	stranger, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("stall key: %v", err)
	}
	stallExpect := Peer{ID: uuid.New(), Pub: stranger.PublicKey().Bytes()}

	stallCtx, cancelStall := context.WithCancel(context.Background())
	stallDone := make(chan error, 1)
	go func() {
		_, serr := client.Sync(stallCtx, stallAddr, stallExpect, SyncRequest{Limit: 10})
		stallDone <- serr
	}()
	// Wait until the stall handshake is genuinely in-flight before
	// syncing honest, instead of sleeping a fixed interval.
	select {
	case <-handshakeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("stall handshake never started")
	}

	start := time.Now()
	goodCtx, cancelGood := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelGood()
	_, err = client.Sync(goodCtx, addr, expect, SyncRequest{Limit: 10})
	if err != nil {
		t.Fatalf("honest sync blocked behind stall: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("honest sync took %s behind stall, want under 3s", elapsed)
	}

	cancelStall()
	if serr := <-stallDone; serr == nil {
		t.Fatal("stalled sync accepted after cancel")
	}
}

// A release at zero refs is a double release: it must be ignored so the
// counter never goes negative and corrupts the pool invariant.
func TestReleaseAtZeroRefsIgnored(t *testing.T) {
	fx := newHandshakeFixture(t)
	addr, _, expect, client := pooledTestServer(t, fx)

	// Seed sync acquires and releases once, leaving refs at zero.
	_, err := client.Sync(context.Background(), addr, expect, SyncRequest{Limit: 10})
	if err != nil {
		t.Fatalf("seed sync: %v", err)
	}

	sess := pooledSessionOf(t, client, expect)
	client.release(sess)
	client.release(sess)

	client.sessMu.Lock()
	refs := sess.refs
	client.sessMu.Unlock()
	if refs != 0 {
		t.Fatalf("refs = %d after releases at zero, want 0", refs)
	}
}

// An oversize sync response body is rejected explicitly (one byte past
// the cap distinguishes truncation from a full body) instead of being
// silently truncated into a decode failure.
func TestRoundTripRejectsOversizeBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxSyncResponseBytes+1)) //nolint:errcheck // test server body
	}))
	defer srv.Close()

	sess := &pooledSession{transport: &http.Transport{}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	client := &Client{}
	_, _, err = client.roundTrip(sess, req)
	if err == nil {
		t.Fatal("roundTrip accepted oversize body")
	}
	if !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("error = %v, want exceeds-max complaint", err)
	}
}

// fakeSessionDial is a scripted dialFn: it counts dials, signals the
// first entry, blocks until release closes (or its context ends), then
// hands out pre-built initiator connections from the queue so a dial
// that should never happen still completes and fails the count assert
// instead of hanging the test.
type fakeSessionDial struct {
	dials   atomic.Int32
	started chan struct{}
	once    sync.Once
	release chan struct{}
	conns   chan *noiseConn
}

// dial blocks on the release gate, then returns one queued connection
// with a parcel naming the expected peer.
func (f *fakeSessionDial) dial(ctx context.Context, _ netip.AddrPort, expect Peer) (*noiseConn, []byte, error) {
	f.dials.Add(1)
	f.once.Do(func() { close(f.started) })
	select {
	case <-f.release:
	case <-ctx.Done():
		return nil, nil, ctx.Err() //nolint:wrapcheck // fake dial reports ctx directly
	}
	select {
	case conn := <-f.conns:
		return conn, EncodeParcel(expect.ID, 1, []byte("sig")), nil
	case <-ctx.Done():
		return nil, nil, ctx.Err() //nolint:wrapcheck // fake dial reports ctx directly
	}
}

// newFakeSessionDial builds a dial fake with n queued connections.
func newFakeSessionDial(t *testing.T, n int) *fakeSessionDial {
	t.Helper()
	f := &fakeSessionDial{
		started: make(chan struct{}),
		release: make(chan struct{}),
		conns:   make(chan *noiseConn, n),
	}
	for range n {
		init, _ := handshakePair(t)
		f.conns <- init
	}
	return f
}

// fakeDialClient builds a Client whose dials route to the fake and
// whose verifier admits every parcel: verifyResponder still checks
// the parcel names the expected peer, which the fake honors.
func fakeDialClient(fake *fakeSessionDial) *Client {
	c := NewClient(StaticKey{}, nil, func(uuid.UUID, uint64, []byte, []byte) error { return nil })
	c.dialFn = fake.dial
	return c
}

// sessionOutcome carries one session() result across goroutines.
type sessionOutcome struct {
	sess *pooledSession
	err  error
}

// acquireAsync runs one session acquisition in a goroutine.
func acquireAsync(c *Client, ctx context.Context, peer netip.AddrPort, expect Peer) <-chan sessionOutcome {
	out := make(chan sessionOutcome, 1)
	go func() {
		sess, err := c.session(ctx, peer, expect)
		out <- sessionOutcome{sess: sess, err: err}
	}()
	return out
}

// awaitSession collects one outcome or fails the test on timeout.
func awaitSession(t *testing.T, out <-chan sessionOutcome, what string) sessionOutcome {
	t.Helper()
	select {
	case got := <-out:
		return got
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return", what)
		return sessionOutcome{}
	}
}

// testPeerExpect builds one expected peer with a fixed public key.
func testPeerExpect(id uuid.UUID) Peer {
	return Peer{ID: id, Pub: bytes.Repeat([]byte{0x09}, 32)}
}

// Concurrent acquirers for one peer share a single dial: the leader
// dials once while waiters park on the in-flight call, then every
// caller holds a reference to the same pooled session.
func TestSessionSingleflightSamePeerDialsOnce(t *testing.T) {
	fake := newFakeSessionDial(t, 4)
	client := fakeDialClient(fake)
	expect := testPeerExpect(uuid.New())
	addr := netip.MustParseAddrPort("192.0.2.1:8443")

	const callers = 4
	leader := acquireAsync(client, context.Background(), addr, expect)
	<-fake.started
	waiters := make([]<-chan sessionOutcome, 0, callers-1)
	for range callers - 1 {
		waiters = append(waiters, acquireAsync(client, context.Background(), addr, expect))
	}
	// Give the waiters time to park on the in-flight call before the
	// dial completes; the fake blocks on release either way.
	time.Sleep(250 * time.Millisecond)
	close(fake.release)

	first := awaitSession(t, leader, "leader")
	if first.err != nil || first.sess == nil {
		t.Fatalf("leader = %+v, want a session", first)
	}
	for i, w := range waiters {
		got := awaitSession(t, w, "waiter")
		if got.err != nil {
			t.Fatalf("waiter %d: %v", i, got.err)
		}
		if got.sess != first.sess {
			t.Fatalf("waiter %d got a different session, want the shared one", i)
		}
	}
	if got := fake.dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1 shared dial", got)
	}

	client.sessMu.Lock()
	refs := first.sess.refs
	client.sessMu.Unlock()
	if refs != callers {
		t.Fatalf("refs = %d, want %d (one per caller)", refs, callers)
	}
	for range callers {
		client.release(first.sess)
	}
}

// A waiter whose context ends returns its own context error promptly
// while the leader keeps dialing and still pools its session.
func TestSessionSingleflightWaiterCtxCancel(t *testing.T) {
	fake := newFakeSessionDial(t, 1)
	client := fakeDialClient(fake)
	expect := testPeerExpect(uuid.New())
	addr := netip.MustParseAddrPort("192.0.2.1:8443")

	leader := acquireAsync(client, context.Background(), addr, expect)
	<-fake.started

	waiterCtx, cancel := context.WithCancel(context.Background())
	waiter := acquireAsync(client, waiterCtx, addr, expect)
	time.Sleep(150 * time.Millisecond)
	cancel()

	gotWaiter := awaitSession(t, waiter, "cancelled waiter")
	if !errors.Is(gotWaiter.err, context.Canceled) {
		t.Fatalf("waiter err = %v, want context.Canceled", gotWaiter.err)
	}
	if gotWaiter.sess != nil {
		t.Fatal("cancelled waiter holds a session")
	}

	close(fake.release)
	gotLeader := awaitSession(t, leader, "leader")
	if gotLeader.err != nil || gotLeader.sess == nil {
		t.Fatalf("leader = %+v, want a session after release", gotLeader)
	}
	if got := fake.dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
	client.release(gotLeader.sess)
}

// A failed leader dial reports the same error to every waiter (deps
// semantics, chosen deliberately): one dial, one shared error, and
// nothing pooled or left in flight for the next caller.
func TestSessionSingleflightLeaderErrorShared(t *testing.T) {
	sentinel := errors.New("dial boom")
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	var dials atomic.Int32
	client := NewClient(StaticKey{}, nil, func(uuid.UUID, uint64, []byte, []byte) error { return nil })
	client.dialFn = func(ctx context.Context, _ netip.AddrPort, _ Peer) (*noiseConn, []byte, error) {
		dials.Add(1)
		once.Do(func() { close(started) })
		select {
		case <-release:
			return nil, nil, sentinel //nolint:wrapcheck // fake dial reports the sentinel directly
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	expect := testPeerExpect(uuid.New())
	addr := netip.MustParseAddrPort("192.0.2.1:8443")

	leader := acquireAsync(client, context.Background(), addr, expect)
	<-started
	waiter := acquireAsync(client, context.Background(), addr, expect)
	time.Sleep(150 * time.Millisecond)
	close(release)

	gotLeader := awaitSession(t, leader, "leader")
	if !errors.Is(gotLeader.err, sentinel) || gotLeader.sess != nil {
		t.Fatalf("leader = %+v, want the sentinel error and no session", gotLeader)
	}
	gotWaiter := awaitSession(t, waiter, "waiter")
	if !errors.Is(gotWaiter.err, sentinel) || gotWaiter.sess != nil {
		t.Fatalf("waiter = %+v, want the shared sentinel error and no session", gotWaiter)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1 shared dial", got)
	}

	client.sessMu.Lock()
	pooled := len(client.sessions)
	inflight := len(client.inflight)
	client.sessMu.Unlock()
	if pooled != 0 || inflight != 0 {
		t.Fatalf("pooled = %d inflight = %d, want both empty after a failed dial", pooled, inflight)
	}
}

// mustAcquire acquires one session or fails the test.
func mustAcquire(t *testing.T, client *Client, addr netip.AddrPort, expect Peer, what string) *pooledSession {
	t.Helper()
	sess, err := client.session(context.Background(), addr, expect)
	if err != nil || sess == nil {
		t.Fatalf("%s session = %+v err %v, want a session", what, sess, err)
	}
	return sess
}

// assertSessionClosed checks one session conn closed state.
func assertSessionClosed(t *testing.T, sess *pooledSession, want bool, what string) {
	t.Helper()
	if sess.conn.closed.Load() != want {
		t.Fatalf("%s closed = %v, want %v", what, !want, want)
	}
}

// A new dial replacing a pooled session must not close the old
// session while a caller still holds it: Concord's
// retireReplacedLocked marks the held session broken (its
// replacement marker), it stays open under its holder, and closes
// only when the last reference releases. The replacement session
// is pooled and usable throughout.
func TestReplacementDoesNotCloseHeldSession(t *testing.T) {
	fake := newFakeSessionDial(t, 2)
	close(fake.release)
	client := fakeDialClient(fake)
	id := uuid.New()
	expectA := testPeerExpect(id)
	expectB := Peer{ID: id, Pub: bytes.Repeat([]byte{0x0a}, 32)}
	addr := netip.MustParseAddrPort("192.0.2.1:8443")

	first := mustAcquire(t, client, addr, expectA, "first")
	second := mustAcquire(t, client, addr, expectB, "second")
	if second == first {
		t.Fatal("replacement reused the held session, want a fresh dial")
	}
	if got := fake.dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 after replacement", got)
	}

	client.sessMu.Lock()
	broken := first.broken
	pooled := client.sessions[id.String()]
	client.sessMu.Unlock()
	if !broken {
		t.Fatal("replaced held session not marked broken")
	}
	if pooled != second {
		t.Fatal("pool entry is not the replacement session")
	}
	assertSessionClosed(t, first, false, "held session on replacement")
	assertSessionClosed(t, second, false, "replacement session")

	client.release(first)
	assertSessionClosed(t, first, true, "replaced session after release")
	assertSessionClosed(t, second, false, "replacement after old release")
	client.release(second)
	assertSessionClosed(t, second, false, "healthy pooled session on release")
}

// The leader re-check after pooling (sessionStillPooled) must
// reject a session replaced meanwhile and accept the current
// pool entry, so the leader loops back instead of returning
// the stale session.
func TestSessionStillPooledAfterReplacement(t *testing.T) {
	fake := newFakeSessionDial(t, 2)
	close(fake.release)
	client := fakeDialClient(fake)
	id := uuid.New()
	expectA := testPeerExpect(id)
	expectB := Peer{ID: id, Pub: bytes.Repeat([]byte{0x0a}, 32)}
	addr := netip.MustParseAddrPort("192.0.2.1:8443")
	key := id.String()
	var pubA, pubB [32]byte
	copy(pubA[:], expectA.Pub)
	copy(pubB[:], expectB.Pub)

	first := mustAcquire(t, client, addr, expectA, "first")
	if !client.sessionStillPooled(key, pubA, first) {
		t.Fatal("freshly pooled session not still pooled")
	}

	second := mustAcquire(t, client, addr, expectB, "second")
	if client.sessionStillPooled(key, pubA, first) {
		t.Fatal("replaced session still pooled, want leader to loop back")
	}
	if !client.sessionStillPooled(key, pubB, second) {
		t.Fatal("replacement session not still pooled")
	}
	client.release(first)
	client.release(second)
}
