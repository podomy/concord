// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// Real MQTT v5 broker connection over TCP with TLS and reconnect.
//
// netConn implements Conn against a live broker such as mosquitto. It
// owns one net.Conn plus a read loop: incoming PUBLISH packets land in
// a queue for Receive, PUBACK and SUBACK complete their waiters, and
// PINGRESP answers keepalive. A dropped session redials with backoff,
// resubscribes its filters, republishes unacked QoS 1 samples with
// DUP set, and replays QoS 2 handshakes per phase, so a broker restart
// surfaces as a reconnect counter bump instead of a silent state loss.
// TLS uses the host trust store plus an optional CA bundle and client
// pair from config.

// defaultBrokerPort is the plain TCP port when the URL names none.
const defaultBrokerPort = "1883"

// defaultTLSPort is the TLS port when the URL names none.
const defaultTLSPort = "8883"

// reconnectInitialDelay is the first redial wait after a drop.
const reconnectInitialDelay = 100 * time.Millisecond

// reconnectMaxDelay caps the redial backoff.
const reconnectMaxDelay = 5 * time.Second

// errResumeInProgress reports a registration attempted while a
// reconnect resume gates writers. Registration checks run under the
// same mu as the resume snapshots and the resuming flag flip, so a
// registration either lands before the final snapshot (and replays)
// or observes this error and waits for the resume to end instead of
// stranding state the finished resume will never replay.
var errResumeInProgress = errors.New("mqtt: reconnect resume in progress")

// errInflightFull reports the effective unacked publish cap reached:
// the local bound, or the broker ReceiveMaximum when it is smaller.
// Publishers wait for a slot instead of failing (see
// registerInflightWithResumeWait).
var errInflightFull = errors.New("mqtt: too many unacked publishes")

// errPacketTooLarge marks one encoded packet refused before any
// bytes reach the wire because it exceeds the broker
// MaximumPacketSize from CONNACK. Zero bytes on the wire is the
// load-bearing part: callers treat it unlike a write failure (no
// socket close, no QoS 2 keep-for-replay), and the resume replay
// drops the entry instead of resending it into the same refusal.
var errPacketTooLarge = errors.New("mqtt: packet above broker maximum packet size")

// errBrokerDisconnect marks a fatal broker DISCONNECT (v5 reason at
// or above 0x80): the session must not reconnect, and every later
// operation fails with this error wrapped in the reason code.
var errBrokerDisconnect = errors.New("mqtt: broker disconnect")

// errSubAckGrantAboveRequested marks a SUBACK granting more QoS
// than the SUBSCRIBE requested, which the SUBACK contract forbids
// (MQTT-5 section 3.9). subscribeOnce surfaces it as a refusal;
// the reconnect resubscribe path drops the offending filter and
// resumes without it instead of storing the requested level.
var errSubAckGrantAboveRequested = errors.New("mqtt: suback granted qos above requested")

// brokerEndpoint splits one broker URL into address plus TLS selection.
type brokerEndpoint struct {
	// addr is the host plus port dial target.
	addr string
	// useTLS selects a TLS session.
	useTLS bool
	// serverName is the TLS server name from config or host.
	serverName string
}

// pendingPublish is one unacked sample awaiting its ack: PUBACK for
// QoS 1, PUBREC plus PUBCOMP for QoS 2.
type pendingPublish struct {
	// topic is the publish topic.
	topic string
	// qos is the publish quality of service.
	qos byte
	// retained echoes the publish retained flag.
	retained bool
	// payload holds the envelope bytes.
	payload []byte
	// props carries the user properties.
	props Properties
	// phase tracks the QoS 2 handshake: PUBLISH sent or PUBREL sent.
	// QoS 1 entries stay in phasePublishSent until their PUBACK.
	phase byte
	// deferredReplay marks an entry a resume replay held back
	// because the broker ReceiveMaximum shrank below the retained
	// inflight count (see republishPending). The entry stays
	// inflight but was not sent on the current connection; an ack
	// freeing a slot flushes it (see flushDeferredReplays). Fresh
	// publishes and entries replayed on the current connection
	// carry false.
	deferredReplay bool
}

// QoS 2 sender phases for pendingPublish.
const (
	// phasePublishSent means PUBLISH is written and PUBREC is awaited.
	phasePublishSent byte = iota
	// phasePubRelSent means PUBREC arrived, PUBREL is written, and
	// PUBCOMP is awaited. Payload and props are freed in this phase.
	phasePubRelSent
)

// netConn is a live MQTT v5 session over one TCP connection.
type netConn struct {
	// conn carries the MQTT byte stream. Reconnect swaps it.
	conn net.Conn
	// mu guards the queue, waiters, filters, inflight, and closed flag.
	mu sync.Mutex
	// writeMu serializes packet writes and connection swaps.
	writeMu sync.Mutex
	// reconMu serializes reconnect attempts.
	reconMu sync.Mutex
	// queue holds received PUBLISH samples in arrival order.
	queue []ConnMessage
	// queuedBytes tracks queued payload bytes so a hostile broker
	// sending max-size samples cannot grow memory without bound: the
	// count cap alone allows 1024 * 40MiB. Eviction is oldest-first
	// with every loss counted in dropped.
	queuedBytes uint64
	// dropped counts receive queue evictions when takes fall behind.
	// Best-effort ack write failures after the first per connection
	// count here too (see noteAckDrop) instead of logging every one.
	dropped uint64
	// ackDropLogged marks the first best-effort ack failure already
	// logged for this connection; later ones only bump dropped.
	ackDropLogged bool
	// malformedLogged marks the first malformed inbound packet already
	// logged for this connection; later ones only bump dropped.
	malformedLogged bool
	// waiters maps packet ids to ack channels for QoS 1, QoS 2, and subscribe.
	waiters map[uint16]chan error
	// inflight maps packet ids to unacked QoS 1 and QoS 2 samples for republish.
	inflight map[uint16]pendingPublish
	// qos2recv tracks inbound QoS 2 packet ids awaiting PUBREL so a
	// redelivered PUBLISH resends PUBREC without a second enqueue.
	// Bounded below: a broker that publishes forever without PUBREL
	// cannot grow it without bound.
	qos2recv map[uint16]struct{}
	// lastRecv holds the last inbound packet time as unix nanos for
	// the half-open watchdog.
	lastRecv atomic.Int64
	// filters maps subscribed topic filters to their QoS for resubscribe.
	filters map[string]byte
	// version selects the packet framing. Zero means Version5.
	version Version
	// nextID sources packet identifiers, never zero on the wire.
	nextID atomic.Uint32
	// closed marks teardown.
	closed bool
	// resuming marks a reconnect resume in progress on a fresh
	// socket. Writers gate on it so publishes and subscribes never
	// register inflight state or write to the stale socket while
	// resubscribe plus replay run against the new socket.
	resuming bool
	// resumeChanged broadcasts resuming flips: it is closed and
	// replaced on every flip, and gated writers select on the
	// snapshot they grabbed under mu. Lazily created for hand-built
	// connections.
	resumeChanged chan struct{}
	// readErr records the latest read loop failure for receivers.
	readErr error
	// reconnects counts successful redials after drops.
	reconnects uint64
	// wake signals receivers on queue, error, or close.
	wake *sync.Cond
	// stop ends the lifetime context on Close.
	stop context.CancelFunc
	// pingStop ends the keepalive loop.
	pingStop chan struct{}
	// pingParkedCh signals (buffered one, non-blocking send) that
	// the ping loop is about to park in waitPingInterval. It is a
	// test synchronization seam only; production code never reads
	// it. Nil on hand-built connections that bypass Dial and the
	// ping test constructor, where signalling is a no-op.
	pingParkedCh chan struct{}
	// pingOnce guards keepalive shutdown.
	pingOnce sync.Once
	// endpoint is the redial target.
	endpoint brokerEndpoint
	// tlsConfig secures TLS sessions. Nil means plain TCP.
	tlsConfig *tls.Config
	// connect carries the CONNECT parameters for redial.
	connect ConnectOptions
	// keepAlive paces keepalive in seconds from the client side:
	// the CONNECT value (keepAliveOf applied), used when the session
	// carries no ServerKeepAlive override. Dial always sets it
	// nonzero; hand-built connections may leave it zero, which the
	// effective-keepalive fallback maps to the default.
	keepAlive uint16
	// appliedKeepAlive is the CONNACK ServerKeepAlive override for
	// the live session, valid only when appliedKeepAliveSet holds.
	// A present zero disables keepalive entirely (no ping cadence,
	// no watchdog); without the set bit the client keepAlive above
	// applies instead. Guarded by mu like keepAlive.
	appliedKeepAlive uint16
	// appliedKeepAliveSet reports whether the current session's
	// CONNACK carried ServerKeepAlive at all, including zero.
	appliedKeepAliveSet bool
	// keepAliveChanged broadcasts effective-keepalive rewrites: it
	// is closed and replaced on every CONNACK apply, and the ping
	// loop selects on the snapshot it grabbed under mu so a
	// disabled-to-enabled flip after a redial wakes it promptly
	// instead of sleeping out a disabled interval.
	keepAliveChanged chan struct{}
	// ackTimeout bounds ack waits and inflight-slot waits for
	// caller contexts without a deadline. Zero means the
	// ackWaitTimeout default (hand-built connections); Dial sets
	// the default explicitly.
	ackTimeout time.Duration
	// receiveMaximum is the broker CONNACK ReceiveMaximum. Zero
	// means absent (the spec default, far above the local cap).
	receiveMaximum uint16
	// maximumPacketSize is the broker CONNACK MaximumPacketSize in
	// bytes. Zero means absent (unbounded by the broker).
	maximumPacketSize uint32
	// inflightChanged broadcasts unacked-publish removals: it is
	// closed and replaced on every removal, and slot waiters select
	// on the snapshot they grabbed under mu. Lazily created for
	// hand-built connections.
	inflightChanged chan struct{}
	// subGrants records SUBACK granted QoS by packet id between the
	// ack dispatcher and the waiting subscribe, so the granted level
	// (not the requested one) lands in filters. Lazily created.
	subGrants map[uint16]byte
	// fatalErr holds the terminal broker DISCONNECT error once a v5
	// DISCONNECT with reason at or above 0x80 arrives. Non-nil means
	// closed for business: no reconnect, and Receive plus every
	// writer fail with it.
	fatalErr error
	// closeDone closes when the first Close teardown completes.
	// Concurrent later Close calls wait on it instead of returning
	// nil mid-teardown. Lazily created under mu for hand-built
	// connections; Dial creates it eagerly.
	closeDone chan struct{}
	// closeErr is the first Close teardown outcome, written under mu
	// before closeDone closes so every waiter reports the same
	// outcome as the closer that ran the teardown.
	closeErr error
}

// keepAliveOf returns the effective keepalive, defaulting when zero.
//
// A zero keepalive, which would disable the mechanism per spec, maps
// to the default instead: concord always runs the keepalive watchdog.
func keepAliveOf(cfg MqttConfig) uint16 {
	if cfg.KeepAliveSecs == 0 {
		return DefaultKeepAliveSecs
	}

	return cfg.KeepAliveSecs
}

// parseBrokerAddr validates one broker URL into address plus TLS use.
func parseBrokerAddr(raw string) (brokerEndpoint, error) {
	var out brokerEndpoint

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out, errors.New("mqtt: broker url is empty") //nolint:wrapcheck // new error, nothing to wrap
	}

	if !strings.Contains(trimmed, "://") {
		trimmed = "tcp://" + trimmed
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return out, fmt.Errorf("mqtt: parse broker url: %w", err)
	}

	if parsed.User != nil {
		return out, errors.New("mqtt: broker url carries userinfo; set username plus password in config") //nolint:wrapcheck // new error, nothing to wrap
	}

	port := defaultBrokerPort

	switch parsed.Scheme {
	case "tcp", "mqtt":
	case "tls", "mqtts", "ssl":
		out.useTLS = true
		port = defaultTLSPort
	default:
		return out, fmt.Errorf("mqtt: broker scheme %q unsupported, want tcp, mqtt, tls, mqtts, or ssl", parsed.Scheme)
	}

	// Path, query, and fragment are ignored: the broker address is
	// host plus port only. A URL carrying them is almost certainly a
	// copy-paste error, but rejecting it would break no-scheme
	// shorthand handling above, so the extra parts are dropped.
	host := parsed.Host
	if host == "" {
		return out, fmt.Errorf("mqtt: broker url %q misses host", raw)
	}

	_, _, err = net.SplitHostPort(host)
	if err != nil {
		host = net.JoinHostPort(host, port)
	}

	out.addr = host

	hostname, _, err := net.SplitHostPort(host)
	if err == nil {
		out.serverName = hostname
	} else {
		out.serverName = host
	}

	return out, nil
}

// tlsConfigOf builds one TLS config from the backend config.
//
// A lone cert or key file is rejected. File contents never appear in
// errors. A nil result means plain TCP.
func tlsConfigOf(endpoint brokerEndpoint, cfg MqttTLS) (*tls.Config, error) {
	if !endpoint.useTLS {
		return nil, nil
	}

	out := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if cfg.ServerName != "" {
		out.ServerName = cfg.ServerName
	} else {
		out.ServerName = endpoint.serverName
	}

	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mqtt: read tls ca file: %w", err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("mqtt: tls ca file carries no certificates") //nolint:wrapcheck // new error, nothing to wrap
		}

		out.RootCAs = pool
	}

	if cfg.CertFile != "" || cfg.KeyFile != "" {
		pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("mqtt: load tls client pair: %w", err)
		}

		out.Certificates = []tls.Certificate{pair}
	}

	return out, nil
}

// Dial opens one MQTT v5 session against a broker.
//
// The context bounds dial plus the CONNECT plus CONNACK handshake;
// without a caller deadline Dial applies a 30 s bound so a silent
// broker fails loudly instead of hanging forever. Empty ClientID
// means the broker assigns one. A nonzero CONNACK reason fails with
// the reason code. TLS, username, password, and the last will come
// from cfg. The caller owns the handle and must Close it. Drops
// after Dial redial automatically; see reconnect.
//
// The return type is unexported on purpose: use type inference
// (conn, err := Dial(...)) and keep the handle opaque. The handle
// implements transports-independent Publish, Subscribe, Unsubscribe,
// Receive, and Close for live sessions; most callers should prefer
// Backend New or NewWithConn over driving Dial directly.
func Dial(ctx context.Context, cfg MqttConfig) (*netConn, error) {
	_, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}

	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("mqtt: dial context: %w", err)
	}

	err = cfg.Validate()
	if err != nil {
		return nil, err
	}

	endpoint, err := parseBrokerAddr(cfg.BrokerURL)
	if err != nil {
		return nil, err
	}

	tlsConfig, err := tlsConfigOf(endpoint, cfg.TLS)
	if err != nil {
		return nil, err
	}

	keepAlive := keepAliveOf(cfg)

	conn := &netConn{
		waiters:          make(map[uint16]chan error),
		inflight:         make(map[uint16]pendingPublish),
		qos2recv:         make(map[uint16]struct{}),
		filters:          make(map[string]byte),
		resumeChanged:    make(chan struct{}),
		keepAliveChanged: make(chan struct{}),
		ackTimeout:       ackWaitTimeout,
		pingStop:         make(chan struct{}),
		closeDone:        make(chan struct{}),
		pingParkedCh:     make(chan struct{}, 1),
		endpoint:         endpoint,
		tlsConfig:        tlsConfig,
		keepAlive:        keepAlive,
		version:          cfg.Version,
		connect: ConnectOptions{
			Version:      cfg.Version,
			ClientID:     cfg.ClientID,
			KeepAlive:    keepAlive,
			Username:     cfg.Username,
			Password:     []byte(cfg.Password),
			WillTopic:    cfg.Will.Topic,
			WillPayload:  append([]byte(nil), cfg.Will.Payload...),
			WillQoS:      cfg.Will.QoS,
			WillRetained: cfg.Will.Retained,
		},
	}
	conn.wake = sync.NewCond(&conn.mu)

	// The lifetime detaches cancel from the dial context but keeps its
	// values, so the session outlives the handshake bound. Close ends it.
	life, stop := context.WithCancel(context.WithoutCancel(ctx))
	conn.stop = stop

	raw, err := conn.dialOnce(ctx)
	if err != nil {
		stop()

		return nil, err
	}

	conn.conn = raw
	conn.noteRecv()

	err = conn.handshake(ctx, raw)
	if err != nil {
		stop()

		cerr := raw.Close()
		if cerr != nil {
			return nil, fmt.Errorf("mqtt: handshake: %w", errors.Join(err, cerr))
		}

		return nil, err
	}

	go conn.readLoop(life)
	go conn.pingLoop()

	return conn, nil
}

// dialTimeout bounds one redial attempt when the caller sets no deadline.
//
// The initial Dial carries the caller deadline (or a 30 s default), but
// the reconnect loop runs on the detached lifetime context which has no
// deadline. Without this bound a silent SYN would hang the reconnect
// loop forever instead of backing off to the next round.
const dialTimeout = 10 * time.Second

// dialOnce opens one TCP or TLS socket bounded by ctx.
func (c *netConn) dialOnce(ctx context.Context) (net.Conn, error) {
	_, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialTimeout)
		defer cancel()

		return c.dialOnce(ctx)
	}

	dialer := net.Dialer{}

	if c.tlsConfig == nil {
		raw, err := dialer.DialContext(ctx, "tcp", c.endpoint.addr)
		if err != nil {
			return nil, fmt.Errorf("mqtt: dial broker %q: %w", c.endpoint.addr, err)
		}

		return raw, nil
	}

	tlsDialer := tls.Dialer{NetDialer: &dialer, Config: c.tlsConfig}

	raw, err := tlsDialer.DialContext(ctx, "tcp", c.endpoint.addr)
	if err != nil {
		return nil, fmt.Errorf("mqtt: dial tls broker %q: %w", c.endpoint.addr, err)
	}

	return raw, nil
}

// handshake sends CONNECT and validates CONNACK.
//
// The caller context bounds the exchange through a socket deadline:
// without it a silent broker would hang Dial forever. When the caller
// sets no deadline a 10 s bound applies so redials fail loudly into
// the backoff loop.
func (c *netConn) handshake(ctx context.Context, raw net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(dialTimeout)
	}

	err := raw.SetDeadline(deadline)
	if err != nil {
		return fmt.Errorf("mqtt: handshake deadline: %w", err)
	}

	defer func() {
		err := raw.SetDeadline(time.Time{})
		if err != nil {
			log.Printf("mqtt: reset handshake deadline: %v", err)
		}
	}()

	hello, err := EncodeConnect(c.connect)
	if err != nil {
		return err
	}

	err = writePacket(raw, hello)
	if err != nil {
		return fmt.Errorf("mqtt: send connect: %w", err)
	}

	rawPacket, err := readPacket(raw)
	if err != nil {
		return fmt.Errorf("mqtt: read connack: %w", err)
	}

	reason, props, err := decodeConnAckFull(c.version, rawPacket)
	if err != nil {
		return err
	}

	if reason != connackAccepted {
		return fmt.Errorf("mqtt: broker refused session with reason %d", reason)
	}

	c.applyConnAckProps(props)

	return nil
}

// applyConnAckProps folds one accepted CONNACK property set into the
// live session limits.
//
// A present ServerKeepAlive replaces the client keepalive for the
// watchdog and ping cadence, including a present zero, which
// disables keepalive for the session; its absence on a redial
// restores the CONNECT value. ReceiveMaximum and MaximumPacketSize
// replace the previous session values wholesale (zero means absent,
// the unbounded default), so a redial CONNACK without them clears
// the old session limits. TopicAliasMaximum is not recorded: the
// client sends full topic names and keeps no alias state.
//
// Changing ReceiveMaximum wakes inflight slot waiters so they
// re-evaluate the cap instead of sleeping until the next ack (or
// their slot-wait bound) now that the cap moved. Changing the
// effective keepalive wakes the ping loop the same way.
func (c *netConn) applyConnAckProps(props connackProps) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.appliedKeepAlive = props.serverKeepAlive
	c.appliedKeepAliveSet = props.serverKeepAliveSet

	c.receiveMaximum = props.receiveMaximum
	c.maximumPacketSize = props.maximumPacketSize

	c.signalInflightLocked()
	c.signalKeepAliveLocked()
}

// nextPacketID returns the next nonzero packet identifier not currently
// in use by a waiter or an unacked publish. IDs wrap the 16 bit space;
// skipping live IDs prevents a new SUBSCRIBE or PUBLISH from completing
// a stale waiter with the wrong ack type.
func (c *netConn) nextPacketID() (uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for range 65535 {
		id := uint16(c.nextID.Add(1) % 65536)
		if id == 0 {
			continue
		}

		_, ok := c.waiters[id]
		if ok {
			continue
		}

		_, ok = c.inflight[id]
		if ok {
			continue
		}

		return id, nil
	}

	return 0, errors.New("mqtt: packet id space exhausted") //nolint:wrapcheck // new error, no wrap target
}

// failWaitersLocked completes every waiter with a close error so no
// blocked publish or subscribe waits forever after teardown. Channels
// are buffered size one, so delivery here never blocks while holding mu.
// The caller holds mu.
func (c *netConn) failWaitersLocked(err error) {
	for id, waiter := range c.waiters {
		delete(c.waiters, id)

		select {
		case waiter <- err:
		default:
		}
	}

	// Slot waiters are not in waiters; the broadcast wakes them to
	// recheck the closed or fatal state.
	c.signalInflightLocked()
}

// effectiveKeepAlive returns the live keepalive in seconds plus
// whether keepalive is disabled for the session.
//
// A present CONNACK ServerKeepAlive wins wholesale: any nonzero
// value replaces the client interval, and a present zero disables
// keepalive (disabled=true, seconds=0) so neither the ping loop nor
// the watchdog acts. Only with no server override does the
// client-proposed value apply, and only there does the zero-to-
// default fallback fire: a zero client value (hand-built conns that
// bypass Dial) maps to DefaultKeepAliveSecs instead of disabling
// death detection. The handshake rewrites the applied fields on
// every CONNECT, so readers take mu instead of racing the swap.
func (c *netConn) effectiveKeepAlive() (uint16, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.effectiveKeepAliveLocked()
}

// effectiveKeepAliveLocked returns the live keepalive like
// effectiveKeepAlive but for a caller already holding mu.
func (c *netConn) effectiveKeepAliveLocked() (uint16, bool) {
	if c.appliedKeepAliveSet {
		return c.appliedKeepAlive, c.appliedKeepAlive == 0
	}

	keepAlive := c.keepAlive
	if keepAlive == 0 {
		// Hand-built connections may carry the client value only in
		// the CONNECT options; Dial sets both fields alike.
		keepAlive = c.connect.KeepAlive
	}

	if keepAlive == 0 {
		keepAlive = DefaultKeepAliveSecs
	}

	return keepAlive, false
}

// keepAliveSnapshot returns the effective keepalive, its disabled
// bit, and the current keepalive-change broadcast channel under one
// mu hold.
//
// The value and the channel it selects on must come from the same
// hold: reading them under separate acquisitions lets a CONNACK
// rewrite (a disabled-to-enabled flip on redial) land between the
// reads, so the waiter parks on the fresh channel and misses the
// wakeup that already fired on the old one. This mirrors the
// waitResume and waitInflightSlot snapshot pattern.
func (c *netConn) keepAliveSnapshot() (uint16, bool, chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.keepAliveChanged == nil {
		c.keepAliveChanged = make(chan struct{})
	}

	keepAlive, disabled := c.effectiveKeepAliveLocked()

	return keepAlive, disabled, c.keepAliveChanged
}

// signalKeepAliveLocked broadcasts one effective-keepalive rewrite
// so the ping loop re-evaluates its cadence. The caller holds mu.
func (c *netConn) signalKeepAliveLocked() {
	if c.keepAliveChanged == nil {
		c.keepAliveChanged = make(chan struct{})
	}

	close(c.keepAliveChanged)
	c.keepAliveChanged = make(chan struct{})
}

// fatalError returns the terminal broker DISCONNECT error, if any.
func (c *netConn) fatalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.fatalErr
}

// snapshotClosed reports teardown without blocking writers.
func (c *netConn) snapshotClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.closed
}

// setResuming flips the resume gate and wakes every gated writer.
// It always broadcasts, even on a same-value flip, so a waiter that
// grabbed the channel an instant before a Close-side wake still
// rechecks state instead of sleeping through it.
func (c *netConn) setResuming(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.resuming = on

	if c.resumeChanged == nil {
		c.resumeChanged = make(chan struct{})
	}

	close(c.resumeChanged)
	c.resumeChanged = make(chan struct{})
}

// isResuming reports whether a reconnect resume is in progress.
func (c *netConn) isResuming() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.resuming
}

// waitResume blocks while a reconnect resume is in progress.
//
// Writers call it before registering inflight state or writing, so
// nothing lands on the stale socket mid-resubscribe. Cancellation
// fails fast before any registration, and a closed connection
// reports ErrBackendClosed instead of waiting for a resume that
// will never swap.
func (c *netConn) waitResume(ctx context.Context, op string) error {
	for {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("mqtt: %s context: %w", op, err)
		}

		c.mu.Lock()
		if c.fatalErr != nil {
			fatal := c.fatalErr
			c.mu.Unlock()

			return fmt.Errorf("mqtt: %s after broker disconnect: %w", op, fatal)
		}

		if c.closed {
			c.mu.Unlock()

			return fmt.Errorf("mqtt: %s after close: %w", op, dataplane.ErrBackendClosed)
		}

		if !c.resuming {
			c.mu.Unlock()

			return nil
		}

		if c.resumeChanged == nil {
			c.resumeChanged = make(chan struct{})
		}

		changed := c.resumeChanged
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			err := ctx.Err()

			return fmt.Errorf("mqtt: %s context: %w", op, err)
		case <-changed:
		}
	}
}

// broadcast wakes blocked receivers while holding the cond mutex so a
// check-then-wait in Receive cannot miss the signal.
func (c *netConn) broadcast() {
	c.mu.Lock()
	c.wake.Broadcast()
	c.mu.Unlock()
}

// noteRecv stamps one inbound packet for the half-open watchdog.
func (c *netConn) noteRecv() {
	c.lastRecv.Store(time.Now().UnixNano())
}

// writeTimeout bounds one socket write, scaling with packet size.
//
// The floor covers handshakes and keepalives on slow links; bulk
// samples earn about 64 KiB per second so a 32 MiB publish can still
// drain instead of failing loudly on a slow radio.
func writeTimeoutFor(n int) time.Duration {
	const perByte = int64(time.Second) / 65536

	timeout := 15*time.Second + time.Duration(int64(n)*perByte)
	if timeout < 15*time.Second {
		return 15 * time.Second
	}

	return timeout
}

// Publish sends one sample, waiting for PUBACK on QoS 1 and for
// PUBREC plus PUBCOMP on QoS 2.
func (c *netConn) Publish(ctx context.Context, topic string, qos byte, retained bool, payload []byte, props Properties) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("mqtt: publish context: %w", err)
	}

	if c.snapshotClosed() {
		return fmt.Errorf("mqtt: publish after close: %w", dataplane.ErrBackendClosed)
	}

	if qos > maxQoS {
		return fmt.Errorf("mqtt: publish qos %d above supported %d", qos, maxQoS)
	}

	err = c.waitResume(ctx, "publish")
	if err != nil {
		return err
	}

	if qos == 0 {
		return c.publishQoS0(ctx, topic, retained, payload, props)
	}

	if qos == 2 {
		return c.publishQoS2(ctx, topic, qos, retained, payload, props)
	}

	return c.publishQoS1(ctx, topic, qos, retained, payload, props)
}

// ackWaitTimeout bounds one ack wait when the caller sets no deadline.
// A malicious or wedged broker that never answers would otherwise pin
// the inflight entry (and its waiter) forever on a Background context.
const ackWaitTimeout = 30 * time.Second

// ackWaitCtx returns ctx unchanged when it already carries a deadline,
// else a derived context that times out after ackWaitTimeout.
func ackWaitCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return ackWaitCtxWithTimeout(ctx, ackWaitTimeout)
}

// ackWaitCtx returns the session-bounded variant of ackWaitCtx.
//
// The per-connection ackTimeout (Dial sets ackWaitTimeout; zero on
// hand-built connections falls back to it) is the injectable seam
// tests shorten, and the inflight-slot wait derives its bound from
// the same value so a deadline-less publish cannot park forever
// behind a full ReceiveMaximum cap either. A caller deadline
// always wins unchanged.
func (c *netConn) ackWaitCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := c.ackTimeout
	if timeout <= 0 {
		timeout = ackWaitTimeout
	}

	return ackWaitCtxWithTimeout(ctx, timeout)
}

// ackWaitCtxWithTimeout returns ctx unchanged when it already
// carries a deadline, else a derived context that times out after
// timeout.
func ackWaitCtxWithTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	_, ok := ctx.Deadline()
	if ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// checkOutboundSize rejects one encoded packet above the broker
// MaximumPacketSize from CONNACK.
//
// The sender must never put a packet larger than the broker limit on
// the wire, so the refusal happens here with the packet still in
// memory and wraps errPacketTooLarge. Zero means the broker set no
// limit. Publish paths call this before inflight registration so a
// fresh oversize sample fails before occupying a slot; the central
// recheck in writePacketLocked closes the gap for every other write
// path and for a limit that shrank between the early check and the
// write.
func (c *netConn) checkOutboundSize(packet []byte) error {
	c.mu.Lock()
	maximum := c.maximumPacketSize
	c.mu.Unlock()

	if maximum > 0 && uint64(len(packet)) > uint64(maximum) {
		return fmt.Errorf("mqtt: packet %d bytes above broker maximum %d: %w", len(packet), maximum, errPacketTooLarge)
	}

	return nil
}

// publishQoS0 sends one fire-and-forget sample, waiting out a
// resume that starts between the caller's check and the write.
func (c *netConn) publishQoS0(ctx context.Context, topic string, retained bool, payload []byte, props Properties) error {
	packet, err := EncodePublish(c.version, topic, 0, 0, retained, props, payload)
	if err != nil {
		return err
	}

	err = c.checkOutboundSize(packet)
	if err != nil {
		return err
	}

	for {
		err = c.writePacketLocked(packet, "publish")
		if err == nil {
			return nil
		}

		if !errors.Is(err, errResumeInProgress) {
			return err
		}

		err = c.waitResume(ctx, "publish")
		if err != nil {
			return err
		}
	}
}

// publishQoS2 sends one sample through the exactly-once handshake and
// waits for its PUBCOMP.
//
// A caller context cancel drops only the waiter: the inflight entry
// plus its phase stay for resume replay so the sample still converges.
// A failed write keeps the entry for the same reason: the write may
// have reached the broker before the error surfaced, so dropping it
// would strand the broker half-state while the app retries with a new
// id (at-least-once instead of exactly-once). This diverges from
// publishQoS1, where abandonInflight drops the entry because the
// caller owns the retry. The deferred registerInflight cleanup removes
// the waiter identity checked.
func (c *netConn) publishQoS2(ctx context.Context, topic string, qos byte, retained bool, payload []byte, props Properties) error {
	err := c.waitResume(ctx, "publish")
	if err != nil {
		return err
	}

	packetID, err := c.nextPacketID()
	if err != nil {
		return err
	}

	packet, err := EncodePublish(c.version, topic, packetID, qos, retained, props, payload)
	if err != nil {
		return err
	}

	err = c.checkOutboundSize(packet)
	if err != nil {
		return err
	}

	ack, cleanup, err := c.registerInflightWithResumeWait(ctx, packetID, topic, qos, retained, payload, props)
	if err != nil {
		return err
	}

	defer cleanup()

	// No abandon on write failure: the entry stays for resume replay
	// (see above). The waiter is already removed by the deferred
	// cleanup; the phase stays phasePublishSent so the next resume
	// replays PUBLISH with DUP set. The one exception is the central
	// MaximumPacketSize refusal: zero bytes reached the wire, so the
	// may-have-reached-the-broker rationale evaporates and the entry
	// is abandoned like QoS 1 instead of stranding until a resume
	// replay drops it.
	err = c.writePacketLocked(packet, "publish")
	if err != nil {
		if errors.Is(err, errPacketTooLarge) {
			c.abandonInflight(packetID, ack)
		}

		return err
	}

	waitCtx, cancel := c.ackWaitCtx(ctx)
	defer cancel()
	select {
	case <-waitCtx.Done():
		err := waitCtx.Err()

		return fmt.Errorf("mqtt: publish ack context: %w", err)
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("mqtt: publish refused: %w", err)
		}

		return nil
	}
}

// publishQoS1 sends one sample and waits for its PUBACK.
func (c *netConn) publishQoS1(ctx context.Context, topic string, qos byte, retained bool, payload []byte, props Properties) error {
	err := c.waitResume(ctx, "publish")
	if err != nil {
		return err
	}

	packetID, err := c.nextPacketID()
	if err != nil {
		return err
	}

	packet, err := EncodePublish(c.version, topic, packetID, qos, retained, props, payload)
	if err != nil {
		return err
	}

	err = c.checkOutboundSize(packet)
	if err != nil {
		return err
	}

	ack, cleanup, err := c.registerInflightWithResumeWait(ctx, packetID, topic, qos, retained, payload, props)
	if err != nil {
		return err
	}

	defer cleanup()

	err = c.writePacketLocked(packet, "publish")
	if err != nil {
		c.abandonInflight(packetID, ack)

		return err
	}

	waitCtx, cancel := c.ackWaitCtx(ctx)
	defer cancel()
	select {
	case <-waitCtx.Done():
		err := waitCtx.Err()
		c.abandonInflight(packetID, ack)

		return fmt.Errorf("mqtt: publish ack context: %w", err)
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("mqtt: publish refused: %w", err)
		}

		return nil
	}
}

// maxInflight bounds unacked QoS 1 plus QoS 2 samples per connection.
//
// The cap keeps the resend set bounded. Packet id reuse while unacked
// is prevented by nextPacketID skipping live waiter and inflight ids
// plus registerInflight rejecting collisions.
const maxInflight = 1024

// registerInflight tracks one unacked QoS 1 or QoS 2 sample and its waiter.
//
// The resuming check runs under mu, the same lock as the resume
// snapshots (snapshotLateRegistrations) and the resuming flag flip
// (setResuming): a registration either lands before the final
// snapshot and replays on the fresh socket, or sees errResumeInProgress
// and registers nothing, so no inflight entry strands behind a
// finished resume.
func (c *netConn) registerInflight(id uint16, topic string, qos byte, retained bool, payload []byte, props Properties) (chan error, func(), error) {
	ack := make(chan error, 1)

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.fatalErr != nil {
		return nil, nil, fmt.Errorf("mqtt: publish after broker disconnect: %w", c.fatalErr)
	}

	if c.closed {
		return nil, nil, fmt.Errorf("mqtt: publish after close: %w", dataplane.ErrBackendClosed)
	}

	if c.resuming {
		return nil, nil, fmt.Errorf("mqtt: publish while reconnect resume in progress: %w", errResumeInProgress)
	}

	if len(c.inflight) >= c.inflightCapLocked() {
		return nil, nil, fmt.Errorf("mqtt: too many unacked publishes: %w", errInflightFull)
	}

	_, ok := c.waiters[id]
	if ok {
		return nil, nil, fmt.Errorf("mqtt: packet id %d already in use", id)
	}

	_, ok = c.inflight[id]
	if ok {
		return nil, nil, fmt.Errorf("mqtt: packet id %d already in use", id)
	}

	copied := props
	if props.Extra != nil {
		copied.Extra = make(map[string]string, len(props.Extra))
		maps.Copy(copied.Extra, props.Extra)
	}

	c.waiters[id] = ack
	c.inflight[id] = pendingPublish{topic: topic, qos: qos, retained: retained, payload: append([]byte(nil), payload...), props: copied, phase: phasePublishSent}

	return ack, func() {
		c.mu.Lock()
		defer c.mu.Unlock()

		current, ok := c.waiters[id]
		if ok && current == ack {
			delete(c.waiters, id)
		}
	}, nil
}

// inflightCapLocked returns the effective unacked publish cap.
//
// The broker ReceiveMaximum from CONNACK bounds concurrent unacked
// QoS 1 and QoS 2 publishes; the local maxInflight bound stays as a
// ceiling, so the effective cap is the smaller of the two. The
// caller holds mu.
func (c *netConn) inflightCapLocked() int {
	capacity := maxInflight
	if c.receiveMaximum > 0 && int(c.receiveMaximum) < capacity {
		capacity = int(c.receiveMaximum)
	}

	return capacity
}

// signalInflightLocked broadcasts one unacked-publish removal so slot
// waiters recheck the cap. The caller holds mu.
func (c *netConn) signalInflightLocked() {
	if c.inflightChanged == nil {
		c.inflightChanged = make(chan struct{})
	}

	close(c.inflightChanged)
	c.inflightChanged = make(chan struct{})
}

// waitInflightSlot blocks until an unacked-publish slot frees.
//
// The broker ReceiveMaximum forbids exceeding its count of unacked
// QoS 1 and QoS 2 samples, so a publish at the cap waits for an ack
// (or a removal) instead of putting bytes on the wire. The wait is
// bounded per call like an ack wait: a caller context without a
// deadline gets the session ack timeout, so a broker that never
// acks fails this wait loudly instead of parking it forever, and a
// caller deadline that is already shorter wins unchanged. The
// bound covers this one call only; registerInflightWithResumeWait
// retries registration (and this wait) in a loop, and each retry
// derives a fresh bound, so the loop total is owned by the caller
// context, not by any per-iteration timeout. Context
// cancellation (including that derived bound), Close, and a fatal
// broker DISCONNECT all end the wait before any registration
// happens. A ReceiveMaximum change on (re)handshake broadcasts on
// inflightChanged (see applyConnAckProps), so waiters re-evaluate
// the cap promptly instead of only on the next ack removal.
func (c *netConn) waitInflightSlot(ctx context.Context) error {
	waitCtx, cancel := c.ackWaitCtx(ctx)
	defer cancel()

	for {
		err := waitCtx.Err()
		if err != nil {
			return fmt.Errorf("mqtt: publish context: %w", err)
		}

		c.mu.Lock()
		if c.fatalErr != nil {
			fatal := c.fatalErr
			c.mu.Unlock()

			return fmt.Errorf("mqtt: publish after broker disconnect: %w", fatal)
		}

		if c.closed {
			c.mu.Unlock()

			return fmt.Errorf("mqtt: publish after close: %w", dataplane.ErrBackendClosed)
		}

		if len(c.inflight) < c.inflightCapLocked() {
			c.mu.Unlock()

			return nil
		}

		if c.inflightChanged == nil {
			c.inflightChanged = make(chan struct{})
		}

		changed := c.inflightChanged
		c.mu.Unlock()

		select {
		case <-waitCtx.Done():
			err := waitCtx.Err()

			return fmt.Errorf("mqtt: publish context: %w", err)
		case <-changed:
		}
	}
}

// registerInflightWithResumeWait registers one sample, waiting out
// a resume that started between the caller's waitResume check and
// registration and retrying once the resume ends. A full inflight
// cap (the broker ReceiveMaximum or the local bound) waits for a
// slot instead of failing, because the caller asked to publish and
// the cap only forbids sending early. Other errors return
// unchanged; ctx cancellation while waiting fails before any
// registration. Each waitResume or slot-wait iteration is bounded
// on its own (the slot wait by a freshly derived ack timeout, the
// resume wait by ctx), but the retry loop as a whole has no total
// bound of its own: the caller ctx owns the total, so a caller
// context without a deadline can still park across many freed-but-
// regrabbed slots until ctx ends.
func (c *netConn) registerInflightWithResumeWait(ctx context.Context, id uint16, topic string, qos byte, retained bool, payload []byte, props Properties) (chan error, func(), error) {
	for {
		ack, cleanup, err := c.registerInflight(id, topic, qos, retained, payload, props)
		if err == nil {
			return ack, cleanup, nil
		}

		if errors.Is(err, errInflightFull) {
			err = c.waitInflightSlot(ctx)
			if err != nil {
				return nil, nil, err
			}

			continue
		}

		if !errors.Is(err, errResumeInProgress) {
			return nil, nil, err
		}

		err = c.waitResume(ctx, "publish")
		if err != nil {
			return nil, nil, err
		}
	}
}

// abandonInflight drops one unacked sample that will never be
// awaited again, such as after a caller context cancel or a failed
// write where the caller owns the retry. QoS 2 otherwise never
// abandons: its entry stays for resume replay on both cancel and
// write failure (the one exception is the pre-write
// MaximumPacketSize refusal in publishQoS2, which reaches this
// helper exactly because zero bytes hit the wire). The drop is
// identity checked: if the id was already reused by a newer
// publish, the newer sample is left alone. The waiter cleanup runs
// through the registered closer. A real removal frees a
// sent-on-this-connection slot, so deferred replays flush after
// the drop (see flushDeferredReplays).
func (c *netConn) abandonInflight(id uint16, ack chan error) {
	c.mu.Lock()

	current, ok := c.waiters[id]
	if !ok || current != ack {
		c.mu.Unlock()

		return
	}

	delete(c.inflight, id)
	c.signalInflightLocked()
	c.mu.Unlock()

	c.flushDeferredReplays()
}

// writePacketLocked writes one packet with an operation label.
//
// Three refusals run before any bytes move, in order: fatal, then
// closed, then size. A latched fatal broker
// DISCONNECT fails here so no write path (publish, ping, flush)
// puts bytes on a session the broker already ended. The closed
// check refuses writes racing session teardown (a QoS 0 publish
// that passed waitResume before Close marked the session must not
// write to the dying socket and report success). The broker
// MaximumPacketSize check is the central outbound bound: it covers
// every writePacketLocked caller (publish, subscribe, discovery and
// service publishes, deferred-replay flush) with the latest applied
// limit, closing the window between a caller's early size check and
// the write if the limit shrank on a redial in between. Both
// refusals wrap their sentinel (the fatal error, errPacketTooLarge)
// and touch no socket state.
//
// A failed write that may have put bytes on the wire is fatal for
// the socket: the whole packet is never resent on the same socket,
// because the broker would see a duplicated prefix inside one
// frame. Instead the socket is closed so the read loop reconnects
// and QoS replay republishes cleanly on the fresh socket. Only a
// zero-byte failure (nothing reached the wire) earns one same-socket
// retry for transient errors. QoS 2 keeps the sample inflight either
// way so reconnect republishes it with DUP; QoS 1 abandons on
// failure and leaves the retry to the caller (see publishQoS2 vs
// publishQoS1).
func (c *netConn) writePacketLocked(packet []byte, op string) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	fatal := c.fatalError()
	if fatal != nil {
		return fmt.Errorf("mqtt: %s after broker disconnect: %w", op, fatal)
	}

	if c.snapshotClosed() {
		return fmt.Errorf("mqtt: %s after close: %w", op, dataplane.ErrBackendClosed)
	}

	err := c.checkOutboundSize(packet)
	if err != nil {
		return fmt.Errorf("mqtt: %s: %w", op, err)
	}

	if c.isResuming() {
		return fmt.Errorf("mqtt: %s while reconnect resume in progress: %w", op, errResumeInProgress)
	}

	written, err := c.writeBounded(packet)
	if err == nil {
		return nil
	}

	if c.snapshotClosed() {
		return fmt.Errorf("mqtt: %s after close: %w", op, dataplane.ErrBackendClosed)
	}

	if written == 0 {
		written, err = c.writeBounded(packet)
		if err == nil {
			return nil
		}

		if c.snapshotClosed() {
			return fmt.Errorf("mqtt: %s after close: %w", op, dataplane.ErrBackendClosed)
		}
	}

	if written > 0 {
		c.closeSocketLocked()

		return fmt.Errorf("mqtt: %s write partial %d of %d bytes: %w", op, written, len(packet), err)
	}

	c.closeSocketLocked()

	return fmt.Errorf("mqtt: %s write: %w", op, err)
}

// closeSocketLocked closes the live socket for reconnect. The caller
// holds writeMu. Closing wakes the read loop, which redials and
// replays inflight samples on the fresh socket.
func (c *netConn) closeSocketLocked() {
	if c.conn == nil {
		return
	}

	err := c.conn.Close()
	if err != nil {
		log.Printf("mqtt: close socket after write failure: %v", err)
	}
}

// writeBounded writes one packet with a size scaled deadline and
// reports how many bytes reached the wire before any error.
func (c *netConn) writeBounded(packet []byte) (int, error) {
	err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeoutFor(len(packet))))
	if err != nil {
		return 0, fmt.Errorf("mqtt: write deadline: %w", err)
	}

	defer func() {
		err := c.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			log.Printf("mqtt: clear write deadline: %v", err)
		}
	}()

	written, err := writePacketPartial(c.conn, packet)
	if err != nil {
		return written, err
	}

	return written, nil
}

// Subscribe registers one topic filter with the broker.
//
// The filter joins the resubscribe set only after the SUBACK accepts
// it, so a refused or failed subscribe is never retried on reconnect.
func (c *netConn) Subscribe(ctx context.Context, filter string, qos byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("mqtt: subscribe context: %w", err)
	}

	if c.snapshotClosed() {
		return fmt.Errorf("mqtt: subscribe after close: %w", dataplane.ErrBackendClosed)
	}

	if qos > maxQoS {
		return fmt.Errorf("mqtt: subscribe qos %d above supported %d", qos, maxQoS)
	}

	err = c.waitResume(ctx, "subscribe")
	if err != nil {
		return err
	}

	// A resume that starts between waitResume and waiter
	// registration surfaces as errResumeInProgress from
	// subscribeOnce: wait it out and retry instead of stranding
	// the waiter behind a finished resume.
	for {
		err = c.subscribeOnce(ctx, filter, qos)
		if err == nil {
			break
		}

		if !errors.Is(err, errResumeInProgress) {
			return err
		}

		err = c.waitResume(ctx, "subscribe")
		if err != nil {
			return err
		}
	}

	return nil
}

// recordSubGrant stores one SUBACK granted QoS for its waiter.
//
// A grant recorded after the waiter already left (a cancelled
// subscribe) is dropped instead of leaking: the dispatcher checks
// waiter presence under the same mu before recording.
func (c *netConn) recordSubGrant(id uint16, granted byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	_, waiting := c.waiters[id]
	if !waiting {
		return
	}

	if c.subGrants == nil {
		c.subGrants = make(map[uint16]byte)
	}

	c.subGrants[id] = granted
}

// takeSubGrant returns and clears one recorded granted QoS.
func (c *netConn) takeSubGrant(id uint16) (byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	granted, ok := c.subGrants[id]
	if ok {
		delete(c.subGrants, id)
	}

	return granted, ok
}

// dropSubGrant clears one recorded granted QoS without returning it.
func (c *netConn) dropSubGrant(id uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.subGrants, id)
}

// registerWaiter registers one ack waiter under mu.
//
// The resuming check runs under the same mu as the resume filter
// snapshots (see registerInflight): a registration racing the
// final snapshot either lands in it or returns a wrapped
// errResumeInProgress without registering a waiter.
func (c *netConn) registerWaiter(id uint16, ack chan error, op string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.fatalErr != nil {
		return fmt.Errorf("mqtt: %s after broker disconnect: %w", op, c.fatalErr)
	}

	if c.closed {
		return fmt.Errorf("mqtt: %s after close: %w", op, dataplane.ErrBackendClosed)
	}

	if c.resuming {
		return fmt.Errorf("mqtt: %s while reconnect resume in progress: %w", op, errResumeInProgress)
	}

	_, ok := c.waiters[id]
	if ok {
		return fmt.Errorf("mqtt: packet id %d already in use", id)
	}

	_, ok = c.inflight[id]
	if ok {
		return fmt.Errorf("mqtt: packet id %d already in use", id)
	}

	c.waiters[id] = ack

	return nil
}

// subscribeOnce sends one SUBSCRIBE and waits for its SUBACK.
//
// Waiter registration checks resuming under mu, the same lock as
// the resume filter snapshots, so a subscribe racing the final
// snapshot either lands in it or returns errResumeInProgress
// without registering a waiter.
func (c *netConn) subscribeOnce(ctx context.Context, filter string, qos byte) error {
	id, err := c.nextPacketID()
	if err != nil {
		return err
	}

	packet, err := EncodeSubscribe(c.version, id, filter, qos)
	if err != nil {
		return err
	}

	// Size refusal before registration: no waiter is left behind
	// and the filter is not stored, mirroring the refused path.
	err = c.checkOutboundSize(packet)
	if err != nil {
		return err
	}

	ack := make(chan error, 1)

	err = c.registerWaiter(id, ack, "subscribe")
	if err != nil {
		return err
	}

	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()

		current, ok := c.waiters[id]
		if ok && current == ack {
			delete(c.waiters, id)
		}
	}()

	defer c.dropSubGrant(id)

	err = c.writePacketLocked(packet, "subscribe")
	if err != nil {
		return err
	}

	waitCtx, cancel := c.ackWaitCtx(ctx)
	defer cancel()
	select {
	case <-waitCtx.Done():
		err := waitCtx.Err()

		return fmt.Errorf("mqtt: subscribe ack context: %w", err)
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("mqtt: subscribe refused: %w", err)
		}
	}

	return c.recordGrantedFilter(id, filter, qos)
}

// recordGrantedFilter stores the SUBACK granted QoS for one filter.
//
// The granted QoS is what the broker will deliver at (and what a
// reconnect resubscribes), so it replaces the requested level. A
// grant above the request violates the SUBACK contract and fails
// without storing the filter. A missing grant record (the ack path
// always records before completing the waiter) falls back to the
// requested level.
func (c *netConn) recordGrantedFilter(id uint16, filter string, qos byte) error {
	granted, ok := c.takeSubGrant(id)
	if !ok {
		granted = qos
	}

	if granted > qos {
		return fmt.Errorf("mqtt: suback granted qos %d above requested %d", granted, qos)
	}

	c.mu.Lock()
	if c.filters == nil {
		c.filters = make(map[string]byte)
	}
	c.filters[filter] = granted
	c.mu.Unlock()

	return nil
}

// Unsubscribe removes one topic filter from the broker.
//
// The filter is dropped from the resubscribe set first, so a
// reconnect racing the UNSUBACK cannot resurrect it. The UNSUBACK
// result is validated like SUBACK: a refused code fails loudly.
func (c *netConn) Unsubscribe(ctx context.Context, filter string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("mqtt: unsubscribe context: %w", err)
	}

	if c.snapshotClosed() {
		return fmt.Errorf("mqtt: unsubscribe after close: %w", dataplane.ErrBackendClosed)
	}

	err = c.waitResume(ctx, "unsubscribe")
	if err != nil {
		return err
	}

	c.mu.Lock()
	delete(c.filters, filter)
	c.mu.Unlock()

	for {
		err = c.unsubscribeOnce(ctx, filter)
		if err == nil {
			return nil
		}

		if !errors.Is(err, errResumeInProgress) {
			return err
		}

		err = c.waitResume(ctx, "unsubscribe")
		if err != nil {
			return err
		}
	}
}

// unsubscribeOnce sends one UNSUBSCRIBE and waits for its UNSUBACK.
//
// Waiter registration checks resuming under mu like subscribeOnce,
// so a resume starting mid-registration returns
// errResumeInProgress without registering a waiter.
func (c *netConn) unsubscribeOnce(ctx context.Context, filter string) error {
	id, err := c.nextPacketID()
	if err != nil {
		return err
	}

	packet, err := EncodeUnsubscribe(c.version, id, filter)
	if err != nil {
		return err
	}

	// Size refusal before registration, mirroring subscribeOnce.
	err = c.checkOutboundSize(packet)
	if err != nil {
		return err
	}

	ack := make(chan error, 1)

	err = c.registerWaiter(id, ack, "unsubscribe")
	if err != nil {
		return err
	}

	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()

		current, ok := c.waiters[id]
		if ok && current == ack {
			delete(c.waiters, id)
		}
	}()

	err = c.writePacketLocked(packet, "unsubscribe")
	if err != nil {
		return err
	}

	waitCtx, cancel := c.ackWaitCtx(ctx)
	defer cancel()
	select {
	case <-waitCtx.Done():
		err := waitCtx.Err()

		return fmt.Errorf("mqtt: unsubscribe ack context: %w", err)
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("mqtt: unsubscribe refused: %w", err)
		}

		return nil
	}
}

// Receive returns the next broker sample in arrival order.
func (c *netConn) Receive(ctx context.Context) (ConnMessage, error) {
	err := ctx.Err()
	if err != nil {
		return ConnMessage{}, fmt.Errorf("mqtt: receive context: %w", err)
	}

	stop := context.AfterFunc(ctx, func() {
		c.broadcast()
	})
	defer stop()

	c.mu.Lock()
	defer c.mu.Unlock()

	for {
		err = ctx.Err()
		if err != nil {
			return ConnMessage{}, fmt.Errorf("mqtt: receive context: %w", err)
		}

		if len(c.queue) > 0 {
			msg := c.queue[0]
			c.queuedBytes -= queuedSize(msg.Topic, msg.Payload)
			c.queue = append(c.queue[:0], c.queue[1:]...)

			return msg, nil
		}

		if c.closed {
			return ConnMessage{}, fmt.Errorf("mqtt: receive after close: %w", dataplane.ErrBackendClosed)
		}

		if c.readErr != nil {
			return ConnMessage{}, fmt.Errorf("mqtt: receive: %w", c.readErr)
		}

		c.wake.Wait()
	}
}

// clearBytes zeroes b in place. It limits how long secrets linger in
// heap memory after Close; copies handed out earlier are the caller's
// responsibility.
func clearBytes(b []byte) {
	clear(b)
}

// Close ends the session with DISCONNECT and releases the socket.
//
// Ordering matters: first mark closed, fail waiters, stop the
// lifetime context, and wake resume-gated writers; then take
// reconMu so any in-progress redial either finishes its swap before
// the close (and gets closed here) or sees the closed flag and
// discards its fresh socket instead of leaking it. Secrets are
// cleared only after reconMu is held: a reconnect handshake reads
// the connect password and will payload to replay CONNECT, so
// clearing them before reconMu would race the redial and corrupt
// the replay. Swap-vs-close exclusion is via reconMu: resume holds
// reconMu across check-then-swap while Close holds reconMu across
// the secret wipe plus goodbye plus socket close (the swap itself
// additionally takes writeMu, but the socket close here does not,
// so writeMu is not the exclusion lock).
//
// Concurrent and later Close calls wait on closeDone until the
// first closer's teardown completes, then report that teardown's
// outcome, instead of returning nil while the goodbye and socket
// close are still in flight. The wait is bounded by the teardown
// itself: the reconMu acquisition waits out at most one redial
// attempt (dial-timeout bounded) and the goodbye write carries its
// own short deadline.
func (c *netConn) Close() error {
	c.mu.Lock()
	if c.closeDone == nil {
		c.closeDone = make(chan struct{})
	}

	done := c.closeDone

	if c.closed {
		c.mu.Unlock()

		<-done

		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()

		return err
	}

	c.closed = true
	c.failWaitersLocked(fmt.Errorf("mqtt: close: %w", dataplane.ErrBackendClosed))
	c.mu.Unlock()

	err := c.runCloseTeardown()

	c.mu.Lock()
	c.closeErr = err
	close(done)
	c.mu.Unlock()

	return err
}

// runCloseTeardown performs the Close teardown after the caller has
// marked the session closed and failed its waiters: stop the
// lifetime and ping loops, wake resume-gated writers, then under
// reconMu wipe secrets, send the goodbye unless fatal latched, and
// close the socket.
func (c *netConn) runCloseTeardown() error {
	if c.stop != nil {
		c.stop()
	}

	c.setResuming(false)

	c.pingOnce.Do(func() {
		if c.pingStop != nil {
			close(c.pingStop)
		}
	})

	c.reconMu.Lock()
	defer c.reconMu.Unlock()

	c.mu.Lock()
	clearBytes(c.connect.Password)
	clearBytes(c.connect.WillPayload)
	// Wipe queued payloads and in-flight publish bytes so session
	// secrets do not linger in heap memory after teardown.
	for i := range c.queue {
		clearBytes(c.queue[i].Payload)
		c.queue[i].Topic = ""
	}
	c.queue = nil
	c.queuedBytes = 0
	for _, p := range c.inflight {
		clearBytes(p.payload)
	}
	c.mu.Unlock()

	// A latched fatal broker DISCONNECT already ended the session
	// from the broker side (and markFatal closed the socket): a
	// goodbye DISCONNECT would be meaningless bytes on a dead
	// session, so Close skips it and just releases the socket.
	if c.fatalError() == nil {
		c.sendGoodbye()
	}

	if c.conn == nil {
		c.broadcast()

		return nil
	}

	err := c.conn.Close()
	if err != nil {
		c.broadcast()

		// A fatal broker DISCONNECT already closed the socket;
		// the second close failing is expected, not a Close error.
		if c.fatalError() != nil {
			return nil
		}

		return fmt.Errorf("mqtt: close conn: %w", err)
	}

	c.broadcast()

	return nil
}

// sendGoodbye writes DISCONNECT under the write lock with a short bound.
func (c *netConn) sendGoodbye() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.conn == nil {
		return
	}

	err := c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		return
	}

	err = writePacket(c.conn, EncodeDisconnect(c.version))
	if err != nil {
		log.Printf("mqtt: goodbye write: %v", err)
	}

	err = c.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		log.Printf("mqtt: clear goodbye deadline: %v", err)
	}
}

// Reconnects returns the count of successful redials after drops.
func (c *netConn) Reconnects() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.reconnects
}
