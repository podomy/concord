// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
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
