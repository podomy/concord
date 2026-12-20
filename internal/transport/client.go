// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/logs"
)

// SyncPath is the node-to-node unary sync endpoint.
const SyncPath = "/v1/sync"

// Client is a Noise IK client for Concord peer transport.
// It presents this node's static key and parcel, dials peers whose static
// key arrives via gossip, and verifies each responder's parcel before syncing.
//
// Sessions to a peer are pooled and reused across Sync calls: one TCP+IK
// handshake serves many pages until the session ages out, errors, or the
// peer's key changes. Verification runs once per session establishment,
// not per page; the 60s age cap bounds how long a stale trust decision
// survives rotation.
//
// Client is safe for concurrent Sync. Pool state (sessions and
// in-flight dials) lives behind sessMu, which is held only for brief
// map operations: the handshake itself runs lock-free, and concurrent
// acquirers for the same peer wait on one shared in-flight call
// instead of dialing again or blocking every other peer. Timeout and
// the adaptive page budget (curLimit) are guarded by mu; timeout is
// otherwise set once at construction (tests may assign it before
// first use).
type Client struct {
	static  StaticKey
	parcel  []byte
	verify  Verifier
	timeout time.Duration
	logger  *logs.Logger

	mu       sync.RWMutex
	curLimit int

	sessMu   sync.Mutex
	sessions map[string]*pooledSession
	inflight map[string]*sessionCall
	// dialFn replaces the real network dial when set (tests only).
	// Nil means the production dialHandshake path in dial.
	dialFn func(ctx context.Context, peer netip.AddrPort, expect Peer) (*noiseConn, []byte, error)
	// afterPoolHook runs in dialAndPool right after a fresh session is
	// installed in the pool, before the leader's still-pooled re-check.
	// Nil in production. Tests use it to deterministically replace the
	// just-pooled session (the re-check window is otherwise too small
	// for an external goroutine to hit reliably).
	afterPoolHook func(sess *pooledSession)
}

// sessionCall is one in-flight dial for a peer. The leader fills sess
// or err and closes done under sessMu; waiters read the result after
// done closes, so the close orders the writes. A waiter whose own
// context ends first returns its context error and never touches the
// call again.
type sessionCall struct {
	done chan struct{}
	sess *pooledSession
	err  error
}

// pooledSession is one verified Noise session to a peer, reused across
// Sync pages. refs counts in-flight requests. broken marks a session
// that must not be reused again (transport failure, 503, expiry, or
// replacement): session treats it as a miss and dials fresh, and the
// last releaser closes it once refs reaches zero, so a sweep never
// yanks a live request.
type pooledSession struct {
	key         string
	conn        *noiseConn
	transport   *http.Transport
	pub         [32]byte
	established time.Time
	refs        int
	broken      bool
}

// maxSessionAge bounds reuse of one Noise session. Rotation propagates
// through gossip in seconds; sixty seconds caps how long a stale
// verification survives a key or generation change. Age is checked on
// every Sync, so a quiet peer's session expires before its next page.
const maxSessionAge = 60 * time.Second

// maxSessionReplaceAttempts bounds how many times session() may dial a
// fresh session only to find it replaced (or broken) before its
// still-pooled re-check. Each mismatch loops back through sessionStep;
// without this bound a peer whose pooled entry keeps flipping pub (key
// rotation storm, concurrent acquirers with different keys) could spin
// the leader forever on a live context. The bound is per session()
// call: a later Sync starts counting again.
const maxSessionReplaceAttempts = 4

// sessionIdleTimeout closes a pooled transport idle past this bound,
// below the server's 120s idle timeout so the client always hangs up
// first instead of writing into a server-closed connection.
const sessionIdleTimeout = 90 * time.Second

// minSyncLimit floors the adaptive page budget: decode failures halve the
// requested limit down to here, never below, so progress continues on
// constrained links.
const minSyncLimit = 10

// NewClient builds a Client using this node's static key and encoded parcel.
// verify checks each responder before syncing; see KeyPinner in runtime.
// The page budget starts at the default page; see limitFor.
func NewClient(static StaticKey, parcel []byte, verify Verifier) *Client {
	return &Client{
		static:   static,
		parcel:   parcel,
		verify:   verify,
		timeout:  10 * time.Second,
		curLimit: defaultSyncLimit,
		sessions: make(map[string]*pooledSession),
		inflight: make(map[string]*sessionCall),
	}
}

// getTimeout reads the request timeout under the mutex.
func (c *Client) getTimeout() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.timeout
}

// limitFor bounds the requested page to the adaptive budget: the smaller
// of want and the current budget, or the budget itself when want asks for
// the server default. The budget starts at the default page, halves per
// decode failure to minSyncLimit, and resets on success. peersync always
// asks for the default page, so the wire sees 100 normally and less while
// failures persist.
//
// TLA drift note (no model edits): adaptive paging is unmodeled transport
// hardening; it only narrows requested pages, never the wire format.
func (c *Client) limitFor(want int) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if want <= 0 || want > c.curLimit {
		return c.curLimit
	}
	return want
}

// noteDecodeFailure halves the page budget to minSyncLimit after a page
// failed to decode, so the next request asks for a smaller page.
func (c *Client) noteDecodeFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.curLimit /= 2
	if c.curLimit < minSyncLimit {
		c.curLimit = minSyncLimit
	}
}

// noteDecodeSuccess resets the page budget after a page decoded and
// validated, so the next request asks for the full default page again.
func (c *Client) noteDecodeSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.curLimit = defaultSyncLimit
}

// Sync pulls one page of events from peer (unary HTTP POST to /v1/sync over a
// pooled Noise session, dialed on first use).
//
// peer is the peer's transport address (advertise IP + Port, usually 8443),
// not the memberlist gossip port. expect is the peer's gossiped Noise
// identity; the responder must prove that exact node ID with a CA-signed
// parcel before any sync bytes flow, otherwise the cursor cannot
// trust whose journal it reads.
//
// req.Cursor is the cursor for "events we already have from this peer"
// (often the last applied event id / mark). Empty means from the start.
// req.Limit caps how many events to return so the transfer fits a short link.
//
// This call does not push our journal to the peer; it only asks for theirs.
// The peer responds with Events (after the cursor, up to limit) and
// NextCursor to store for the next Sync.
//
// Sessions are pooled per peer and reused across pages until they age
// out, error, or the peer's key changes; a transport failure evicts the
// session and retries the page once over a fresh handshake.
func (c *Client) Sync(ctx context.Context, peer netip.AddrPort, expect Peer, req SyncRequest) (SyncResponse, error) {
	err := ctx.Err()
	if err != nil {
		return SyncResponse{}, fmt.Errorf("context cancelled: %w", err)
	}
	if !peer.IsValid() {
		return SyncResponse{}, fmt.Errorf("invalid peer address") //nolint:perfsprint // plain error
	}
	if len(expect.Pub) != 32 {
		return SyncResponse{}, fmt.Errorf("peer public key must be 32 bytes, got %d", len(expect.Pub))
	}

	resp, evicted, err := c.doSync(ctx, peer, expect, req)
	if err == nil || !evicted {
		return resp, err
	}
	resp, _, err = c.doSync(ctx, peer, expect, req)
	return resp, err
}

// doSync runs one page over the pooled session. It reports whether the
// session was evicted: transport failures plus 503 transient evict and
// merit one immediate retry over a fresh handshake. Other validation
// failures leave a healthy session pooled and never retry, since the
// same page would fail identically.
func (c *Client) doSync(ctx context.Context, peer netip.AddrPort, expect Peer, req SyncRequest) (SyncResponse, bool, error) {
	sess, err := c.session(ctx, peer, expect)
	if err != nil {
		return SyncResponse{}, false, err
	}
	defer c.release(sess)

	httpReq, err := c.newSyncRequest(ctx, peer, req)
	if err != nil {
		return SyncResponse{}, false, err
	}

	status, body, err := c.roundTrip(sess, httpReq)
	if err != nil {
		c.evict(sess)
		return SyncResponse{}, true, fmt.Errorf("sync %s: %w", peer, err)
	}
	if status == http.StatusServiceUnavailable {
		c.evict(sess)
		return SyncResponse{}, true, fmt.Errorf("sync %s: transient %d: %s", peer, status, bytes.TrimSpace(body))
	}
	resp, err := c.decodeResponse(peer, status, body, req.Cursor)
	if err != nil {
		return SyncResponse{}, false, err
	}
	return resp, false, nil
}

// newSyncRequest encodes one sync page request. Encoding touches no
// session state, so a retry rebuilds the request from the same SyncRequest.
func (c *Client) newSyncRequest(ctx context.Context, peer netip.AddrPort, req SyncRequest) (*http.Request, error) {
	var buf bytes.Buffer
	req.Limit = c.limitFor(req.Limit)
	err := json.NewEncoder(&buf).Encode(req)
	if err != nil {
		return nil, fmt.Errorf("marshal sync request: %w", err)
	}

	hostport := net.JoinHostPort(peer.Addr().String(), strconv.FormatUint(uint64(peer.Port()), 10))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+hostport+SyncPath, &buf)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	return httpReq, nil
}

// session returns the pooled session for a peer, dialing and verifying
// a fresh one when none is cached, the cached key differs, the cached
// session is broken, or the cached session aged out. Idle expired
// sessions are swept on the way through.
//
// Acquisition is singleflight per peer: the first caller for a peer
// becomes the leader and dials with sessMu released, so a slow
// handshake (bounded by the dial timeout) never blocks cached-session
// lookups or dials to other peers. Concurrent callers for the same
// peer wait on the leader's call (or their own context) and share its
// result: one dial serves them all, and a failed dial reports the same
// error to every waiter. The one exception is a leader failure caused
// by the leader's own context ending (Canceled or DeadlineExceeded):
// a waiter whose context is still live loops back instead of taking
// that foreign cancellation, becoming the next leader or waiting on a
// fresh call. Non-context leader errors stay shared verbatim. On
// success waiters loop back and take a normal pooled reference,
// re-checking key and age via sessionUsable, so a session that was
// evicted or aged out the moment it pooled is never resurrected. The
// leader re-checks the same way after pooling (sessionStillPooled)
// and loops back instead of returning a session that was replaced or
// broken meanwhile, releasing its reference first; those replace
// loops are bounded by maxSessionReplaceAttempts per call so a peer
// flipping keys forever cannot spin a live-context caller. A replaced
// session with in-flight refs is marked broken by
// retireReplacedLocked and closed by its last releaser, never
// underfoot; only an idle replacement closes immediately.
func (c *Client) session(ctx context.Context, peer netip.AddrPort, expect Peer) (*pooledSession, error) {
	key := expect.ID.String()
	var pub [32]byte
	copy(pub[:], expect.Pub)
	replaces := 0
	for {
		sess, call, leader := c.sessionStep(key, pub)
		if sess != nil {
			return sess, nil
		}
		if !leader {
			err := waitAsFollower(ctx, peer, call)
			if err != nil {
				return nil, err
			}
			continue
		}
		sess, err := c.dialAndPool(ctx, peer, expect, key, pub)
		c.finishSessionCall(key, call, sess, err)
		if err != nil {
			return nil, err
		}
		// Re-check under lock: a concurrent acquirer with a
		// different key may have replaced this session the
		// moment it pooled. Never hand back a stale session;
		// release the leader reference and loop through
		// sessionStep, bounded by maxSessionReplaceAttempts
		// and the caller context.
		if c.sessionStillPooled(key, pub, sess) {
			return sess, nil
		}
		var rerr error
		replaces, rerr = c.noteReplaced(ctx, peer, sess, replaces)
		if rerr != nil {
			return nil, rerr
		}
		continue
	}
}

// noteReplaced releases the leader reference to a just-pooled session
// that the still-pooled re-check rejected, counts the replacement,
// and reports whether the caller may loop again: the replace bound
// and the caller context both stop the loop (each returning an error
// instead of looping).
func (c *Client) noteReplaced(ctx context.Context, peer netip.AddrPort, sess *pooledSession, replaces int) (int, error) {
	c.release(sess)
	replaces++
	if replaces >= maxSessionReplaceAttempts {
		return replaces, fmt.Errorf("session repeatedly replaced for peer %s after %d attempts", peer, replaces)
	}
	err := ctx.Err()
	if err != nil {
		return replaces, fmt.Errorf("session %s: %w", peer, err)
	}
	return replaces, nil
}

// sessionStillPooled reports whether sess is still the pooled,
// usable session for key: the pool entry itself and usable for pub.
// Concord marks a replaced held session broken (retireReplacedLocked),
// so sessionUsable's not-broken check covers replaced sessions too.
func (c *Client) sessionStillPooled(key string, pub [32]byte, sess *pooledSession) bool {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	current, ok := c.sessions[key]
	return ok && current == sess && sessionUsable(sess, pub)
}

// sessionStep takes sessMu once and decides this caller's role: a
// pooled hit (sess non-nil, reference already counted), a waiter on
// an existing in-flight call, or the leader with a freshly registered
// call. The caller holds no lock on return.
func (c *Client) sessionStep(key string, pub [32]byte) (sess *pooledSession, call *sessionCall, leader bool) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	if c.sessions == nil {
		c.sessions = make(map[string]*pooledSession)
	}
	if c.inflight == nil {
		c.inflight = make(map[string]*sessionCall)
	}
	c.sweepSessionsLocked()
	pooled, pooledOK := c.sessions[key]
	if pooledOK && sessionUsable(pooled, pub) {
		pooled.refs++
		return pooled, nil, false
	}
	existing, inflightOK := c.inflight[key]
	if inflightOK {
		return nil, existing, false
	}
	call = &sessionCall{done: make(chan struct{})}
	c.inflight[key] = call
	return nil, call, true
}

// waitAsFollower waits on one leader call as a follower. Success and
// a leader failure rooted in the leader's own context (while this
// caller's context is still live) both return nil so the caller loops
// back through sessionStep to take a pooled reference or its own turn
// leading; the loop stays bounded by the caller's context, which
// waitSessionCall and the leader dial re-check. Any other leader
// error is returned verbatim, shared with every waiter.
func waitAsFollower(ctx context.Context, peer netip.AddrPort, call *sessionCall) error {
	err := waitSessionCall(ctx, peer, call)
	if err == nil {
		return nil
	}
	if (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && ctx.Err() == nil {
		return nil
	}
	return err
}

// waitSessionCall blocks until the leader finishes or ctx ends. A
// finished call with an error reports it (the leader's error is
// shared verbatim with every waiter, except that session() retries
// context-caused leader errors for waiters whose own context is
// still live); success returns nil so the waiter loops back for a
// pooled reference.
func waitSessionCall(ctx context.Context, peer netip.AddrPort, call *sessionCall) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("session %s: %w", peer, ctx.Err())
	case <-call.done:
	}
	return call.err
}

// finishSessionCall publishes the leader's result: deregisters the
// in-flight call and closes done under sessMu so waiters observe sess
// and err only after pooling is settled.
func (c *Client) finishSessionCall(key string, call *sessionCall, sess *pooledSession, err error) {
	c.sessMu.Lock()
	current, currentOK := c.inflight[key]
	if currentOK && current == call {
		delete(c.inflight, key)
	}
	call.sess = sess
	call.err = err
	close(call.done)
	c.sessMu.Unlock()
}

// dialAndPool handshakes a fresh session and pools it, replacing any
// older session for the peer. The dial and verify run without sessMu
// so one peer's stalling dial cannot block Syncs to other peers; only
// the pool swap takes it. The new session pools with one reference
// held for the leader; waiters take theirs through the normal pooled
// path after the leader publishes the result. The install double-check
// (a usable entry wins, the loser closes its duplicate conn) is kept
// from the pre-singleflight pool as a defensive guard.
func (c *Client) dialAndPool(ctx context.Context, peer netip.AddrPort, expect Peer, key string, pub [32]byte) (*pooledSession, error) {
	conn, parcel, err := c.dial(ctx, peer, expect)
	if err != nil {
		return nil, err
	}
	err = c.verifyResponder(expect, parcel)
	if err != nil {
		_ = conn.Close() //nolint:errcheck // best-effort close on failed verify
		return nil, fmt.Errorf("verify responder %s: %w", peer, err)
	}

	sess := &pooledSession{
		key:         key,
		conn:        conn,
		pub:         pub,
		established: time.Now(),
		refs:        1,
	}
	// MaxConnsPerHost must stay 1: DialContext returns the same single
	// Noise conn for every dial, so an unbounded transport would let a
	// second concurrent request dial immediately and wrap the same conn
	// in a second persistConn, splitting one decrypted stream between
	// two requests. At 1 the transport queues the second request until
	// the first response completes and the conn goes idle, serializing
	// round trips per session (correct for a single-conn session). The
	// evict-and-retry path in Sync is unaffected: the failed attempt
	// releases its reference before the retry dials a fresh session
	// with its own transport.
	sess.transport = &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     sessionIdleTimeout,
	}

	c.sessMu.Lock()
	if c.sessions == nil {
		c.sessions = make(map[string]*pooledSession)
	}
	current, ok := c.sessions[key]
	if ok && sessionUsable(current, pub) {
		current.refs++
		c.sessMu.Unlock()
		_ = conn.Close() //nolint:errcheck // lost install race, best-effort close of duplicate dial
		return current, nil
	}
	old, ok := c.sessions[key]
	if ok {
		delete(c.sessions, key)
		retireReplacedLocked(old)
	}
	c.sessions[key] = sess
	c.sessMu.Unlock()
	if c.afterPoolHook != nil {
		c.afterPoolHook(sess)
	}
	return sess, nil
}

// sessionUsable reports whether sess may serve a new request for pub:
// same peer key, not broken, and inside the age cap. The caller holds
// sessMu.
func sessionUsable(sess *pooledSession, pub [32]byte) bool {
	return sess.pub == pub && !sess.broken && time.Since(sess.established) < maxSessionAge
}

// retireReplacedLocked disposes of a session just replaced in the pool.
// An idle session closes now; an in-flight one is marked broken so its
// last releaser closes it. The caller holds sessMu.
func retireReplacedLocked(old *pooledSession) {
	if old.refs == 0 {
		_ = old.conn.Close() //nolint:errcheck // replaced idle session, best-effort close
		old.transport.CloseIdleConnections()
		return
	}
	old.broken = true
}

// release drops one in-flight reference. A broken session whose last
// reference just dropped is removed from the pool and closed here, so
// eviction during a request takes effect as soon as the request ends
// instead of waiting for the age cap. Healthy sessions stay pooled
// until eviction, expiry, or key change. A release at zero refs (double
// release) is ignored so the counter can never go negative.
func (c *Client) release(sess *pooledSession) {
	c.sessMu.Lock()
	if sess.refs == 0 {
		c.sessMu.Unlock()
		return
	}
	sess.refs--
	closeIt := false
	if sess.refs == 0 && sess.broken {
		current, ok := c.sessions[sess.key]
		if ok && current == sess {
			delete(c.sessions, sess.key)
		}
		closeIt = true
	}
	c.sessMu.Unlock()
	if closeIt {
		_ = sess.conn.Close() //nolint:errcheck // broken session at zero refs, best-effort close
		sess.transport.CloseIdleConnections()
	}
}

// evict retires a session: while requests are in flight it only marks
// the session broken (the last releaser closes it); an idle session is
// removed from the pool and closed at once. Only the still-pooled
// session is affected: a concurrent Sync may already have replaced it,
// and the replacement must survive.
func (c *Client) evict(sess *pooledSession) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	c.evictLocked(sess)
}

// evictLocked drops and closes sess when pooled and idle. The caller holds sessMu.
// An in-flight session is marked broken instead: session treats it as a
// miss and dials fresh, and its last releaser closes it, so a concurrent
// Sync is never closed underfoot and a failed session is never reused
// until the age cap. The idle close deliberately runs under sessMu:
// refs==0 proves no request is in flight, the close itself is brief,
// and holding the lock keeps a concurrent acquire from observing a
// half-removed entry.
func (c *Client) evictLocked(sess *pooledSession) {
	current, ok := c.sessions[sess.key]
	if !ok || current != sess {
		return
	}
	if sess.refs > 0 {
		sess.broken = true
		return
	}
	delete(c.sessions, sess.key)
	_ = sess.conn.Close() //nolint:errcheck // evicted session, best-effort close
	sess.transport.CloseIdleConnections()
}

// sweepSessionsLocked closes idle sessions past the age cap and marks
// in-flight expired sessions broken so their last releaser closes them
// and no new Sync reuses them.
func (c *Client) sweepSessionsLocked() {
	for _, sess := range c.sessions {
		if time.Since(sess.established) >= maxSessionAge {
			c.evictLocked(sess)
		}
	}
}

// roundTrip runs one HTTP request over a pooled session and returns the
// capped body. The transport stays open for the next page; eviction owns
// every close. Reading the body here keeps ownership local: nothing
// unclosed crosses function boundaries.
func (c *Client) roundTrip(sess *pooledSession, httpReq *http.Request) (int, []byte, error) {
	client := &http.Client{Timeout: c.getTimeout(), Transport: sess.transport}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return 0, nil, fmt.Errorf("do sync request: %w", err)
	}
	defer func() {
		_ = httpResp.Body.Close() //nolint:errcheck // body fully read below
	}()

	// Read one byte past the cap (the getCapped sentinel pattern) so an
	// oversize body is rejected explicitly instead of silently truncated
	// into a decode failure that looks like peer corruption.
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxSyncResponseBytes+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read sync response: %w", err)
	}
	if int64(len(body)) > maxSyncResponseBytes {
		return 0, nil, fmt.Errorf("sync response exceeds max %d bytes", maxSyncResponseBytes)
	}
	return httpResp.StatusCode, body, nil
}

// decodeResponse validates one capped sync page body.
// expectedCursor is the request cursor the empty page must echo; see
// validateSyncResponse. A regressive NextCursor keeps the current cursor
// with a warn instead of failing; see noteRegressiveCursor.
func (c *Client) decodeResponse(peer netip.AddrPort, status int, body []byte, expectedCursor string) (SyncResponse, error) {
	if status != http.StatusOK {
		return SyncResponse{}, fmt.Errorf("sync %s: status %d: %s", peer, status, bytes.TrimSpace(body))
	}

	var resp SyncResponse
	err := json.Unmarshal(body, &resp)
	if err != nil {
		c.noteDecodeFailure()
		return SyncResponse{}, fmt.Errorf("decode sync response: %w", err)
	}
	err = validateSyncResponse(peer, resp, expectedCursor)
	if err != nil {
		return SyncResponse{}, fmt.Errorf("sync %s: %w", peer, err)
	}
	resp.Events, _ = filterSyncEvents(peer, c.logger, resp.Events)
	noteRegressiveCursor(expectedCursor, resp, c.logger)
	c.noteDecodeSuccess()
	return resp, nil
}

// maxSyncResponseBytes caps one sync response body at 1 MiB.
const maxSyncResponseBytes = 1 << 20

// maxSyncEventPayload caps one event payload in a sync page at 1 MiB.
// The response body is already capped at 1 MiB, and the per-event cap
// stops one giant event plus empty rest from squeezing through while a
// second event overflows the total.
const maxSyncEventPayload = 1 << 20

// syncMaxClockSkew bounds how far an event timestamp may lie in the future.
// Zero timestamps are invalid (never set by journal appends); future
// timestamps beyond one hour of skew are invalid (clock lie or forgery).
// Past timestamps carry no bound: old history must keep syncing.
const syncMaxClockSkew = time.Hour

// validateSyncResponse fails closed on an oversized or malformed page.
// The event cap is twice maxSyncLimit so a buggy or hostile peer cannot
// push an unbounded decode into the caller. NextCursor must be empty or a
// UUID, and when events are present a non-empty cursor must bind to the
// last event id so a peer cannot redirect the caller's stored cursor.
// When expectedCursor is given, an empty page must echo the request cursor
// (or carry an empty cursor); any other id is a foreign injection and is
// rejected. Without it the legacy rule applies: any UUID echo passes, kept
// for callers that bind the cursor elsewhere. Per-event validity is not
// checked here: filterSyncEvents drops invalid events with a count so one
// bad line stalls neither the page nor the peer (mirroring the outbound
// drop-and-rebind rule); only page-shape violations fail the round.
//
// peersync advances on echo, so the echo rule keeps honest servers working:
// their empty pages carry exactly the requested cursor.
func validateSyncResponse(peer netip.AddrPort, resp SyncResponse, expectedCursor ...string) error {
	if len(resp.Events) > 2*maxSyncLimit {
		return fmt.Errorf("sync %s: too many events %d", peer, len(resp.Events))
	}
	if len(resp.Events) == 0 && len(expectedCursor) > 0 {
		return checkEmptyEcho(peer, resp, expectedCursor[0])
	}
	if resp.NextCursor != "" {
		_, err := uuid.Parse(resp.NextCursor)
		if err != nil {
			return fmt.Errorf("sync %s: bad next cursor: %w", peer, err)
		}
		if len(resp.Events) > 0 && resp.NextCursor != resp.Events[len(resp.Events)-1].ID.String() {
			return fmt.Errorf("sync %s: next cursor %q does not match last event %s", peer, resp.NextCursor, resp.Events[len(resp.Events)-1].ID)
		}
	}
	return nil
}

// filterSyncEvents drops page events that fail validateSyncEvent and
// returns the survivors plus the drop count. Dropped lines log once at
// debug with the first reason: a poison line must never wedge a peer's
// cursor, and the caller advances past it exactly like the outbound
// path drops and rebinds.
func filterSyncEvents(peer netip.AddrPort, logger *logs.Logger, events []journal.Event) ([]journal.Event, int) {
	seen := make(map[uuid.UUID]struct{}, len(events))
	kept := events[:0]
	var first error
	for i := range events {
		err := validateSyncEvent(peer, &events[i], i, seen)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		kept = append(kept, events[i])
	}
	dropped := len(events) - len(kept)
	if dropped > 0 {
		logger.Debug("sync dropped invalid events",
			logs.String("peer", peer.String()),
			logs.Int("dropped", dropped),
			logs.Error(first),
		)
	}
	return kept, len(events) - len(kept)
}

// checkEmptyEcho rejects a non-empty NextCursor on an empty page that does
// not echo the request cursor. An empty cursor always passes: it names
// nothing-new, which advance ignores either way.
func checkEmptyEcho(peer netip.AddrPort, resp SyncResponse, expected string) error {
	if resp.NextCursor == "" {
		return nil
	}
	if resp.NextCursor != normalizeCursor(expected) {
		return fmt.Errorf("sync %s: next cursor %q does not echo request", peer, resp.NextCursor)
	}
	return nil
}

// noteRegressiveCursor logs a replayed cursor for observability. UUIDs
// carry no order, so backward is only observable in two shapes: a foreign
// id on an empty page is rejected by validation, and an echo of the
// request cursor on a non-empty page is a replay of already-held events.
// It mutates nothing: the replay break in applyPage stops the pull, and
// the cursor advance is idempotent, so a replayed page advances to the
// same value it already held. The bool reports whether a replay was seen.
func noteRegressiveCursor(expected string, resp SyncResponse, logger *logs.Logger) bool {
	if len(resp.Events) == 0 {
		return false
	}
	want := normalizeCursor(expected)
	if want == "" || resp.NextCursor != want {
		return false
	}
	logger.Warn("sync regressive cursor, keeping current",
		logs.String("cursor", want),
		logs.Int("events", len(resp.Events)),
	)
	return true
}

// validateSyncEvent checks one page event: identity, clock, payload, dup.
func validateSyncEvent(peer netip.AddrPort, ev *journal.Event, i int, seen map[uuid.UUID]struct{}) error {
	if ev.ID == uuid.Nil {
		return fmt.Errorf("sync %s: event %d has nil id", peer, i)
	}
	_, dup := seen[ev.ID]
	if dup {
		return fmt.Errorf("sync %s: event %s duplicated", peer, ev.ID)
	}
	seen[ev.ID] = struct{}{}
	if ev.Type == "" {
		return fmt.Errorf("sync %s: event %s has empty type", peer, ev.ID)
	}
	if ev.NodeID == uuid.Nil {
		return fmt.Errorf("sync %s: event %s has nil node", peer, ev.ID)
	}
	if ev.Timestamp.IsZero() {
		return fmt.Errorf("sync %s: event %s has zero timestamp", peer, ev.ID)
	}
	if ev.Timestamp.After(time.Now().Add(syncMaxClockSkew)) {
		return fmt.Errorf("sync %s: event %s timestamp %s is beyond skew", peer, ev.ID, ev.Timestamp.Format(time.RFC3339))
	}
	if ev.Payload == nil {
		return fmt.Errorf("sync %s: event %s has nil payload", peer, ev.ID)
	}
	if len(ev.Payload) > maxSyncEventPayload {
		return fmt.Errorf("sync %s: event %s payload %d bytes over max %d", peer, ev.ID, len(ev.Payload), maxSyncEventPayload)
	}
	return nil
}

// verifyResponder checks the responder's in-session parcel: it must claim the
// expected node ID and carry a valid CA signature over the dialed key.
// A nil verifier fails closed: no parcel is ever trusted without one.
func (c *Client) verifyResponder(expect Peer, raw []byte) error {
	if c.verify == nil {
		return fmt.Errorf("peer %s has no verifier configured", expect.ID)
	}
	id, generation, sig, err := decodeParcel(raw)
	if err != nil {
		return fmt.Errorf("decode responder parcel: %w", err)
	}

	if id != expect.ID {
		return fmt.Errorf("peer claims %s, want %s", id, expect.ID)
	}

	err = c.verify(id, generation, expect.Pub, sig)
	if err != nil {
		return fmt.Errorf("verify responder %s: %w", expect.ID, err)
	}

	return nil
}

// dial opens the TCP connection with the caller's context and runs the IK
// initiator handshake. DialContext carries cancellation; the timeout read
// under the mutex stays as the fallback when the caller sets no deadline.
// Handshake deadlines and cancel-abort live in dialHandshake. The dialFn
// test seam, when set, replaces the whole network dial.
func (c *Client) dial(ctx context.Context, peer netip.AddrPort, expect Peer) (*noiseConn, []byte, error) {
	if c.dialFn != nil {
		return c.dialFn(ctx, peer, expect)
	}
	dialer := &net.Dialer{Timeout: c.getTimeout()}

	addr := net.JoinHostPort(peer.Addr().String(), strconv.FormatUint(uint64(peer.Port()), 10))
	conn, parcel, err := dialHandshake(ctx, dialer, addr, c.static, c.parcel, expect.Pub)
	if err != nil {
		return nil, nil, fmt.Errorf("sync %s: %w", peer, err)
	}

	return conn, parcel, nil
}
