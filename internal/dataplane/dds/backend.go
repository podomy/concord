// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/core"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
	"github.com/podomy/concord/internal/dataplane/dds/security/crypto"
	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// Default announcement intervals for discovery loops.
const (
	// defaultSPDPInterval is the period between SPDP announcements.
	// One second leaves a 10x margin inside the 10s SPDP lease; the
	// first announce still fires immediately at join.
	defaultSPDPInterval = 1 * time.Second
	// defaultSEDPInterval is the period between SEDP announcements.
	defaultSEDPInterval = 50 * time.Millisecond
)

// Demux and transport constants shared by the backend loops.
const (
	// demuxQueueDepth bounds each demux channel without blocking senders.
	demuxQueueDepth = 128
	// loopbackHost is the unicast bootstrap host for same host discovery.
	// DATA and SEDP fanout send to discovered ports via loopback; SPDP
	// locators advertise the LAN address for future remote routes.
	loopbackHost = "127.0.0.1"
	// maxUDPPort is the largest valid UDP port, equal to MaxUint16.
	maxUDPPort = 0xFFFF
	// legacySPDPrefix routes legacy custom SPDP datagrams in the demux.
	legacySPDPrefix = "SPDP"
	// legacySEDPrefix routes legacy custom SEDP datagrams in the demux.
	legacySEDPrefix = "SEDP"
	// maxRoutesPerPrefix caps stored unicast ports per SPDP prefix.
	maxRoutesPerPrefix = 16
	// maxPeerHosts caps learned unicast hosts for cross host fanout.
	maxPeerHosts = 32
	// peerHostTTL expires learned global hosts not seen again
	// within the window; expired entries prune on snapshot and on
	// insert, and a full table evicts the least recently seen host
	// instead of refusing newcomers forever.
	peerHostTTL = 5 * time.Minute
	// fallbackAckInterval is the minimum gap between fallback broadcasts.
	fallbackAckInterval = 100 * time.Millisecond
	// demuxDropLogEvery samples high-volume drop logs every Nth drop.
	demuxDropLogEvery = 128
)

// Writer entity bytes for user DATA on the wire.
const (
	// writerEntityUserB12 is the user writer entity first byte.
	writerEntityUserB12 = 0x00
	// writerEntityUserB13 is the user writer entity second byte.
	writerEntityUserB13 = 0x00
	// writerEntityUserB14 is the user writer entity third byte.
	writerEntityUserB14 = 0x02
	// writerEntityUserB15 is the user writer entity fourth byte.
	writerEntityUserB15 = 0x03
	// sedpWriterEntityB14 is the SEDP builtin third byte for publications.
	sedpWriterEntityB14 = 0x02
	// sedpWriterEntityB14Cyclone is the SEDP builtin third byte CycloneDDS uses for publications.
	sedpWriterEntityB14Cyclone = 0x03
	// sedpWriterEntityB14Alt is the SEDP builtin third byte for subscriptions.
	sedpWriterEntityB14Alt = 0x04
)

// ErrDataPathNotWired reports that the publish and take path is not yet wired.
var ErrDataPathNotWired = errors.New("dds: data path not wired, see datapath.go")

// ErrNoRoute reports that publish has no discovered peer for the topic.
var ErrNoRoute = errors.New("dds: no route to peers")

// ErrRepairBackpressure reports that the repair queue is full.
//
// It is distinct from ErrNoRoute so demux can tell backpressure apart from
// a missing route: backpressure counts loudly, while a missing route on the
// prompt-NACK path stays best-effort quiet.
var ErrRepairBackpressure = errors.New("dds: repair queue full")

// ErrSequenceOverflow reports that a per-writer sequence reached MaxUint64.
//
// Claiming past MaxUint64 would wrap to 1 and reuse a sequence, so callers
// fail loudly instead of wrapping silently.
var ErrSequenceOverflow = errors.New("dds: sequence overflow")

// Clock abstracts time for discovery leases and announcement ticks.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// After waits for the given duration and reports the wake time.
	After(d time.Duration) <-chan time.Time
}

// systemClock is the standard library Clock implementation.
type systemClock struct{}

// SystemClock returns the standard library Clock.
func SystemClock() Clock {
	return systemClock{}
}

// Now returns the current wall clock time.
func (systemClock) Now() time.Time {
	return time.Now()
}

// After waits for the given duration using the standard library.
//
// It uses time.After for simplicity because discovery ticks use short
// intervals and each tick consumes its timer. When the run context ends
// before the timer fires, the timer lingers until it fires one interval
// later, which bounds the leak to one short timer per loop. Loops that
// need early timer release should use time.NewTimer plus Stop directly
// instead of this Clock method.
func (systemClock) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}

// backendNow returns the backend clock time, defaulting to wall-clock.
//
// It reads b.clock without taking b.mu; callers that already hold b.mu
// must read b.clock directly to avoid re-locking. A nil clock means the
// backend was built without live state in tests, so wall-clock stays
// intentional there. Pacing timers with time.NewTimer keep wall-clock
// intentionally because they pace sends, not leases; only lease, sweep,
// FirstSeen, and announce resend times use this source.
func (b *Backend) backendNow() time.Time {
	b.mu.RLock()
	clock := b.clock
	b.mu.RUnlock()

	if clock != nil {
		return clock.Now()
	}

	return time.Now()
}

// UDPPeer abstracts a wildcard UDP peer for discovery transport.
type UDPPeer interface {
	// Write sends bytes to the peer.
	Write(b []byte) (int, error)
	// Close releases the peer handle.
	Close() error
}

// transportPeer wraps live unicast plus multicast sender.
type transportPeer struct {
	uni    *rtps.UnicastConn
	sender *rtps.MulticastSender
}

// Write sends bytes over the multicast discovery path.
func (p *transportPeer) Write(b []byte) (int, error) {
	if p.sender == nil {
		return 0, fmt.Errorf("dds: peer write without multicast: %w", ErrDataPathNotWired)
	}

	err := p.sender.Send(b)
	if err != nil {
		return 0, fmt.Errorf("dds: peer write: %w", err)
	}

	return len(b), nil
}

// Close releases both live sockets.
func (p *transportPeer) Close() error {
	var errs []error

	if p.uni != nil {
		err := p.uni.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}

	if p.sender != nil {
		err := p.sender.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("dds: peer close: %w", errors.Join(errs...))
	}

	return nil
}

// makeDial returns a dial func bound to the resolved domain.
//
// The peer binds wildcard unicast plus a send-only multicast sender.
func makeDial(domain uint32) func(context.Context, string) (UDPPeer, error) {
	return func(ctx context.Context, addr string) (UDPPeer, error) {
		err := ctx.Err()
		if err != nil {
			return nil, fmt.Errorf("dds: dial peer %s: %w", addr, err)
		}

		uni, err := rtps.DialUnicast(ctx, domain)
		if err != nil {
			return nil, fmt.Errorf("dds: dial discovery peer: %w", err)
		}

		sender, err := rtps.DialMulticastSender(domain)
		if err != nil {
			cerr := uni.Close()
			if cerr != nil {
				err = errors.Join(err, cerr)
			}

			return nil, fmt.Errorf("dds: dial discovery peer: %w", err)
		}

		return &transportPeer{uni: uni, sender: sender}, nil
	}
}

// discardWriter satisfies NewPublisher without carrying traffic.
type discardWriter struct{}

// WriteFrame discards one frame and reports success.
func (discardWriter) WriteFrame(_ []byte) error {
	return nil
}

// dataItem carries one RTPS DATA payload with its writer GUID.
type dataItem struct {
	guid    WriterGUID
	seq     uint64
	payload []byte
}

// Backend is the DDS lifecycle and discovery plumbing.
//
// Lifecycle order follows the Backend contract: JoinDiscovery dials
// unicast plus a send-only
// multicast sender on the resolved domain, so no receive bind exists and
// EADDRINUSE is impossible. Reception runs over unicast only: directed
// SPDP from peers such as CycloneDDS arrives on the advertised unicast
// metatraffic locator, and a unicast demultiplexer splits RTPS DATA by
// writer entity into SPDP builtin, SEDP builtin, and user paths. Close cancels the run context, shuts sockets, and waits.
// PublishBytes and TakeBytes use datapath Publisher per writer GUID with
// MarshalRTPSPayload embedded in rtps DATA sent to discovered unicast
// locators, and TakeFrom over a FrameSource fed by the demultiplexer.
// The struct is safe for concurrent use. The mutex must not be copied
// after first use; all exported getters self-lock with RLock while
// writers hold Lock.
type Backend struct {
	mu sync.RWMutex
	// cfg is the normalized peer configuration.
	cfg PeerConfig
	// domainID is the resolved domain from DomainConfig.
	domainID uint32
	// joined is true after a successful JoinDiscovery.
	joined bool
	// closed is true after the first Close.
	closed bool
	// lastGen holds the liveliness watermark per participant.
	lastGen map[string]uint64
	// lastAlive holds the last aliveness per participant.
	lastAlive map[string]bool
	// leases holds the last report time per participant.
	leases map[string]time.Time
	// discoveryGen counts local SPDP announcements and remote changes.
	discoveryGen uint64
	// spdpCount counts SPDP loop ticks and sends.
	spdpCount uint64
	// sedpCount counts SEDP loop ticks and sends.
	sedpCount uint64
	// demuxErrors counts demux receive and decode failures for observability.
	demuxErrors uint64
	// typeHashMisses counts publishes with no known type hash for observability.
	typeHashMisses uint64
	// clock supplies time for leases and ticks.
	clock Clock
	// dial opens the loopback UDP peer plus multicast sender for discovery.
	dial func(ctx context.Context, addr string) (UDPPeer, error)
	// peer is the dialed discovery peer.
	peer UDPPeer
	// runCancel stops the announcement loops.
	runCancel context.CancelFunc
	// done closes on Close to unblock takes.
	done chan struct{}
	// runWG waits for the announcement loops.
	runWG sync.WaitGroup
	// spdpInterval is the SPDP tick period.
	spdpInterval time.Duration
	// sedpInterval is the SEDP tick period.
	sedpInterval time.Duration
	// uni carries SPDP plus SEDP plus DATA unicast.
	uni *rtps.UnicastConn
	// mcast carries send-only SPDP multicast.
	mcast *rtps.MulticastSender
	// mcastRx carries receive-only SPDP multicast.
	// It joins the standard group with reuse so vendor coexistence keeps
	// working and Close releases it alongside the unicast path.
	mcastRx *rtps.MulticastConn
	// mcastUserRx carries receive-only user-traffic multicast.
	// CycloneDDS multicasts user DATA and heartbeats on the domain user
	// port; without this join a participant depends entirely on
	// per-reader unicast, and a second local participant starves while
	// the first receives everything. Close releases it with mcastRx.
	mcastUserRx *rtps.MulticastConn
	// local is the local SPDP identity.
	local *LocalParticipant
	// remotes tracks remote SPDP participants.
	remotes *RemoteTable
	// sedp tracks local plus remote endpoints.
	sedp *SEDPIndex
	// receiver strips DATA envelopes on take.
	receiver *DataReceiver
	// publisher emits one DATA frame per publish.
	publisher *Publisher
	// pubGUID is the single writer GUID for publishes.
	pubGUID WriterGUID
	// rtpsSeq counts total publishes for observability and unit-test compat.
	// Actual DATA sequence numbers are per writer in rtpsSeqByWriter.
	rtpsSeq uint64
	// rtpsSeqByWriter is the next RTPS DATA sequence per writer GUID.
	rtpsSeqByWriter map[WriterGUID]uint64
	// routes maps remote prefix to unicast ports from SPDP.
	//
	// Per-prefix sharing is intentional, not a violation: routes are unicast
	// ports per participant and partitions share participants by design, so
	// the same prefix correctly serves every partition on that participant.
	// Isolation lives one layer up in partitionRouteKeys plus demux/take
	// gates keyed by PartitionRouteKeyForEndpoint, never in this table.
	// Scoping routes by partition would duplicate one participant's ports per
	// partition and break wire compat with peers that announce no partition.
	routes map[GUIDPrefix][]int
	// peerHosts holds extra unicast hosts learned from incoming datagrams
	// plus the configured initial peers, each with its last-seen time
	// for TTL expiry. Empty means loopback only.
	peerHosts map[string]time.Time
	// legacyPeerHosts holds the operator-configured peer hosts seeded
	// at construction (PeerAddress plus PeerAddresses), sorted unique.
	// Per-prefix fanout includes these hosts only for hint and
	// discovery prefixes (see isConfiguredFanoutPrefix); other guided
	// sends use loopback plus prefix-bound hosts. Learned-global
	// hosts never fan out to a specific participant, so one sender
	// cannot pollute another participant's send set through the global
	// table. Configured hosts are configuration, not learned state, so
	// TTL pruning and oldest-eviction never drop them.
	legacyPeerHosts []string
	// ownHost is this node's advertised unicast IP, learned at join
	// from the bound socket. Configured hosts seeding every anchor
	// include this node's own address, so guided fanout filters it
	// out instead of sending datagrams to itself. Empty before join
	// or on loopback-only setups. Guarded by mu.
	ownHost string
	// peerHostsByPrefix binds learned unicast hosts to the participant
	// prefix that announced or sourced them. Guided sends fan out only
	// to the target participant's hosts (plus loopback and the
	// operator-configured legacy peer), so one participant cannot
	// redirect another participant's traffic by advertising its host.
	peerHostsByPrefix map[GUIDPrefix]map[string]struct{}
	// spdpCh carries demultiplexed SPDP bytes.
	spdpCh chan []byte
	// sedpCh carries demultiplexed SEDP bytes.
	sedpCh chan []byte
	// dataCh carries demultiplexed DATA frames.
	dataCh chan dataItem
	// repairHistory keeps sent user payloads for ACKNACK repair.
	repairHistory *userHistory
	// remoteTrack holds per-writer contiguity state for NACK base.
	// The base must be the first missing sequence, not highest seen
	// plus one: a cumulative ACK advances the peer past everything
	// below it, so an overshooting base abandons the gap forever.
	remoteTrack map[WriterGUID]*remoteTracker
	// sedpHighSeq tracks the highest SEDP DATA seq per remote builtin writer.
	sedpHighSeq map[WriterGUID]uint64
	// sedpHeartbeatLast tracks the last SEDP heartbeat LastSequence per writer.
	sedpHeartbeatLast map[WriterGUID]uint64
	// sedpHeartbeatCount tracks the last SEDP heartbeat Count per writer.
	sedpHeartbeatCount map[WriterGUID]int32
	// fragReasm reassembles DATA_FRAG samples.
	fragReasm *fragReassembler
	// fragSend accumulates outbound framed fragments for repair history.
	fragSend map[fragKey]*fragSendEntry
	// partitionRouteKeys scopes backend retention by partition route key so a
	// GUID reused across partitions restarts repair plus remote plus frag
	// state instead of inheriting another partition's sequences. The same
	// DDS topic on different partitions never shares retention; routes stay
	// keyed by GUIDPrefix for wire compat while demux plus retention key by
	// PartitionRouteKeyForEndpoint. Unknown writers with no index stay
	// tolerant pre-discovery; post-discovery the take plus demux gates
	// enforce strict partition matching.
	partitionRouteKeys map[WriterGUID]string
	// publishMu serializes framed publishes from find through PublishTo.
	publishMu sync.Mutex
	// plainPauseDone records whether the SEDP-ahead-of-DATA pause already
	// ran for one plain publish. The first publish pauses so a freshly
	// matched peer finishes connecting before DATA arrives; steady-state
	// publishers skip the pause. It needs no mutex: CompareAndSwap settles
	// exactly one pauser.
	plainPauseDone atomic.Bool
	// repairQueue holds pending per-backend repair tasks.
	repairQueue chan repairTask
	// repairDone closes when the backend closes so the repair worker exits
	// without the queue ever being closed: concurrent non-blocking sends
	// on an open channel cannot panic, and Close never races demux.
	repairDone chan struct{}
	// repairGen is the backend generation for repair tasks; Close bumps it.
	repairGen uint64
	// routeExpiry tracks lease expiry per route prefix for sweep.
	routeExpiry map[GUIDPrefix]time.Time
	// secSuite holds the Phase 1 decision suite, nil for tolerance mode.
	secSuite *ddssecurity.Suite
	// handshake drives the stateless ECDHE exchange, nil when disabled.
	handshake *auth.Manager
	// cryptoStore holds master keys for volatile plus DATA decode.
	cryptoStore *crypto.KeyStore
	// cryptoTransform decrypts protected payloads when contexts exist.
	cryptoTransform *crypto.Transform
	// secureIdentity holds local identity material for secure announce.
	secureIdentity *secureIdentityMaterial
	// secureGUIDPrefix is the certificate-derived participant prefix
	// installed by InstallSecureIdentity, applied when Join creates
	// the local participant so the wire GUID binds to the identity
	// certificate. Zero with secureGUIDSet false means random.
	secureGUIDPrefix [12]byte
	// secureGUIDSet reports secureGUIDPrefix was installed.
	secureGUIDSet bool
	// secReplayMu guards the live-open replay window below.
	secReplayMu sync.Mutex
	// secReplaySeen records claimed nonces (origin, key, session, suffix).
	// It stays FIFO-bounded for reporting and as a redundant set;
	// replay authority inside the window is secReplayWindows,
	// which survives seen eviction.
	secReplaySeen map[secReplayKey]struct{}
	// secReplayWindows holds the sliding replay window per
	// (origin, transform, revision, session) stream.
	secReplayWindows map[secReplayWindowStateKey]*secReplayWindowState
	// secReplayOrder FIFO-tracks claims for bounded eviction.
	secReplayOrder []secReplayKey
	// secReplayFloor records the highest opened session per stream;
	// older sessions replay a rolled-over epoch and refuse.
	secReplayFloor map[secReplayStream]uint32
	// secureHS drives the stateless handshake bootstrap plus volatile key
	// exchange, nil until the first secure bootstrap (see
	// secure_handshake.go). Guarded by mu.
	secureHS *secureHandshakeDriver
}

// secReplayKey names one claimed SEC nonce.
//
// Revision joins the key because a rekey resets the session counter
// (see security/crypto factory Revise/Activate): a post-rekey packet
// under revision two legitimately reuses session and suffix values
// that revision one already claimed. Keying by revision mirrors
// security/crypto Transform seenKey, so the two epochs never collide.
type secReplayKey struct {
	origin      [16]byte
	transformID uint32
	revision    uint32
	session     uint32
	suffix      uint64
}

// secReplayStream names one sender key stream for the session floor.
//
// The floor is per revision for the same reset reason as
// secReplayKey: a revision-two session one must not refuse against a
// revision-one floor, mirroring Transform streamKey.
type secReplayStream struct {
	origin      [16]byte
	transformID uint32
	revision    uint32
}

// secReplayWindow bounds remembered seen nonces per backend (the
// FIFO seen set). Replay protection proper is the per-stream
// sliding window below, which survives seen eviction.
const secReplayWindow = 4096

// secReplayWindowBits is the per-stream suffixes remembered by the
// sliding replay window, mirroring security/crypto Transform.
const secReplayWindowBits = 4096

// secReplayWindowStateKey names one (origin, transform, revision,
// session) stream for sliding-window replay tracking. The session
// joins the key because suffix counters restart per session.
type secReplayWindowStateKey struct {
	origin      [16]byte
	transformID uint32
	revision    uint32
	session     uint32
}

// secReplayWindowState is one stream's sliding replay window,
// mirroring crypto replayWindowState: high is the highest claimed
// suffix, bits holds one bit per suffix modulo
// secReplayWindowBits, and advancing high clears bits for suffixes
// entering the window (or all bits on a full-window jump).
type secReplayWindowState struct {
	// high is the highest claimed suffix in this stream.
	high uint64
	// hasHigh reports high is meaningful (at least one claim).
	hasHigh bool
	// bits is the circular suffix bitmap.
	bits [secReplayWindowBits / 64]uint64
}

// secWindowBitIndex splits one suffix into bitmap word plus bit.
func secWindowBitIndex(suffix uint64) (int, uint) {
	pos := suffix % secReplayWindowBits

	return int(pos / 64), uint(pos % 64)
}

// hasSecSuffix reports whether suffix's window bit is set.
func (w *secReplayWindowState) hasSecSuffix(suffix uint64) bool {
	word, bit := secWindowBitIndex(suffix)

	return w.bits[word]&(1<<bit) != 0
}

// setSecSuffix marks suffix claimed in the bitmap.
func (w *secReplayWindowState) setSecSuffix(suffix uint64) {
	word, bit := secWindowBitIndex(suffix)
	w.bits[word] |= 1 << bit
}

// clearSecSuffix unmarks suffix in the bitmap.
func (w *secReplayWindowState) clearSecSuffix(suffix uint64) {
	word, bit := secWindowBitIndex(suffix)
	w.bits[word] &^= 1 << bit
}

// claimSecSuffix records suffix, advancing the high-water mark.
//
// Callers checked replay already.
func (w *secReplayWindowState) claimSecSuffix(suffix uint64) {
	if !w.hasHigh {
		w.bits = [secReplayWindowBits / 64]uint64{}
		w.high = suffix
		w.hasHigh = true
		w.setSecSuffix(suffix)

		return
	}

	if suffix > w.high {
		delta := suffix - w.high
		if delta >= secReplayWindowBits {
			w.bits = [secReplayWindowBits / 64]uint64{}
		} else {
			for entered := w.high + 1; entered <= suffix; entered++ {
				w.clearSecSuffix(entered)
			}
		}

		w.high = suffix
	}

	w.setSecSuffix(suffix)
}

// belowSecWindow reports whether suffix aged out of the window.
func (w *secReplayWindowState) belowSecWindow(suffix uint64) bool {
	return w.hasHigh && w.high >= secReplayWindowBits && suffix <= w.high-secReplayWindowBits
}

// publishSnapshot carries publisher state for one publish without holding mu.
//
// It replaces the prior 5-tuple return so callers pass one value and the
// locking contract stays inside snapshotPublish.
type publishSnapshot struct {
	publisher  *Publisher
	sedp       *SEDPIndex
	domain     uint32
	live       bool
	routeCount int
}

// NewBackend validates the config and returns a lifecycle Backend.
func NewBackend(cfg PeerConfig) (*Backend, error) {
	backend, err := NewBackendWithClock(cfg, SystemClock())
	if err != nil {
		return nil, err
	}

	return backend, nil
}

// NewBackendWithClock validates the config and returns a Backend with a clock.
//
// When cfg.Security is enabled, construction also builds the security
// suite, creates the handshake manager and key store, installs them
// through SetSecuritySuite, and installs the local identity from the
// configured files, all before any Join can run. Every step fails
// closed with a wrapped error: no half-secured backend escapes.
// Disabled security keeps the plain tolerance construction exactly.
func NewBackendWithClock(cfg PeerConfig, clock Clock) (*Backend, error) {
	if clock == nil {
		return nil, errors.New("dds: clock is nil") //nolint:wrapcheck // new error, nothing to wrap
	}

	domainCfg := dataplane.DomainConfig{DomainID: cfg.DomainID}

	_, err := domainCfg.Resolve()
	if err != nil {
		return nil, fmt.Errorf("dds: resolve domain: %w", err)
	}

	normed, err := NormalizePeerConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("dds: invalid backend config: %w", err)
	}

	hosts := make(map[string]time.Time)
	configuredHosts := configuredPeerHosts(normed)
	for _, host := range configuredHosts {
		hosts[host] = clock.Now()
	}

	backend := &Backend{
		cfg:             normed,
		domainID:        normed.DomainID,
		lastGen:         make(map[string]uint64),
		lastAlive:       make(map[string]bool),
		leases:          make(map[string]time.Time),
		clock:           clock,
		dial:            makeDial(normed.DomainID),
		spdpInterval:    defaultSPDPInterval,
		sedpInterval:    defaultSEDPInterval,
		routes:          make(map[GUIDPrefix][]int),
		peerHosts:       hosts,
		legacyPeerHosts: configuredHosts,
		rtpsSeq:         FirstSequenceNumber,
		rtpsSeqByWriter: make(map[WriterGUID]uint64),
	}

	if normed.Security.Enabled {
		err = installSecureConstruction(backend, normed)
		if err != nil {
			return nil, fmt.Errorf("dds: secure construction: %w", err)
		}
	}

	return backend, nil
}

// installSecureConstruction wires enabled security into a fresh backend.
//
// The caller holds no lock and the backend has not joined: the suite,
// handshake manager, and key store are installed first, then the
// identity files are loaded and installed, so Join always sees the
// finished secure state. The manager localID is an inert label today
// (only its LocalID accessor reads it; the certificate binds the wire
// GUID), so a stable domain-derived string is used for observability
// rather than pretending it is a security identity. Any step fails
// closed and the caller discards the backend.
func installSecureConstruction(backend *Backend, cfg PeerConfig) error {
	suite, err := cfg.Security.BuildSuite()
	if err != nil {
		return fmt.Errorf("dds: build security suite: %w", err)
	}

	authenticator, err := auth.NewAuthenticator(auth.KAgreeP256)
	if err != nil {
		return fmt.Errorf("dds: secure authenticator: %w", err)
	}

	localID := fmt.Sprintf("concord-dds-domain-%d", cfg.DomainID)

	manager, err := auth.NewManager(localID, authenticator)
	if err != nil {
		return fmt.Errorf("dds: secure handshake manager: %w", err)
	}

	store := crypto.NewKeyStore()

	backend.SetSecuritySuite(suite, manager, store)

	certDER, permDoc, privPEM, caSubject, err := loadSecureIdentityFiles(cfg.Security)
	if err != nil {
		return fmt.Errorf("dds: load secure identity files: %w", err)
	}

	err = backend.InstallSecureIdentity(certDER, permDoc, privPEM, caSubject)
	if err != nil {
		return fmt.Errorf("dds: install secure identity: %w", err)
	}

	return nil
}

// Config returns a copy of the normalized peer configuration.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) Config() PeerConfig {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.cfg
}

// DomainID returns the resolved domain id.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) DomainID() uint32 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.domainID
}

// Joined reports whether JoinDiscovery has succeeded.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) Joined() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.joined
}

// Closed reports whether Close has been called.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) Closed() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.closed
}

// DiscoveryGeneration returns the local SPDP announcement generation.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) DiscoveryGeneration() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.discoveryGen
}

// demuxErrorCount returns the demux failure count for observability.
//
// It self-locks with RLock and is safe for concurrent use. It stays
// unexported so the Backend contract keeps zero API change.
func (b *Backend) demuxErrorCount() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.demuxErrors
}

// checkJoinLocked reports whether join may proceed.
//
// The caller must hold b.mu (read or write). It checks the closed flag
// without locking. All other join and closed checks self-lock with RLock;
// this is the only helper that requires the caller to hold the lock, and
// its Locked suffix marks that contract.
func (b *Backend) checkJoinLocked() error {
	if b.closed {
		return fmt.Errorf("dds: join discovery after close: %w", dataplane.ErrBackendClosed)
	}

	return nil
}

// bumpDiscovery adds one to the discovery generation.
func (b *Backend) bumpDiscovery() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.discoveryGen++
}

// bumpSPDP counts one SPDP send plus one discovery tick.
func (b *Backend) bumpSPDP() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.spdpCount++
	b.discoveryGen++
}

// bumpSEDP counts one SEDP send.
func (b *Backend) bumpSEDP() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.sedpCount++
}

// bumpDemuxError counts one demux failure for observability.
func (b *Backend) bumpDemuxError() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.demuxErrors++
}

// demuxDropLogCount counts sampled drop logs process wide.
var demuxDropLogCount atomic.Uint64

// shouldLogDemuxDrop reports whether one high-volume drop should log.
func shouldLogDemuxDrop() (bool, uint64) {
	n := demuxDropLogCount.Add(1)
	if n%uint64(demuxDropLogEvery) != 0 {
		return false, n
	}

	return true, n
}

// sampleDropLog logs one high-volume drop every demuxDropLogEvery occurrence.
func sampleDropLog(format string, args ...any) {
	ok, n := shouldLogDemuxDrop()
	if !ok {
		return
	}

	args = append(args, n)
	log.Printf(format+" (drop %d)", args...)
}

// bumpTypeHashMiss counts one publish with no known type hash.
func (b *Backend) bumpTypeHashMiss() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.typeHashMisses++
}

// typeHashMissCount returns the unknown type hash count for observability.
func (b *Backend) typeHashMissCount() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.typeHashMisses
}

// isClosed reports whether Close has run.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) isClosed() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.closed
}

// startStubLoopsLocked starts stub loops with the caller holding mu.
//
// It reads clock and intervals directly without locking and adds one
// WaitGroup count immediately before each go statement. The caller must
// hold mu so Close blocks until Adds complete. The sweep loop rides along
// so provisional placeholders and scheduled dispose evictions expire even
// though stubs run no heartbeat loop. See startLiveLoopsLocked for the
// live counterpart.
func (b *Backend) startStubLoopsLocked(runCtx context.Context) {
	clock := b.clock
	spdpInterval := b.spdpInterval
	sedpInterval := b.sedpInterval

	b.runWG.Add(1)
	go b.spdpLoop(runCtx, clock, spdpInterval)
	b.runWG.Add(1)
	go b.sedpLoop(runCtx, clock, sedpInterval)
	b.runWG.Add(1)
	go b.sweepLoop(runCtx)
}

// snapshotIntervals returns SPDP and SEDP intervals under lock.
//
// It self-locks with RLock and is safe for concurrent use. The two
// intervals are independent so tests can tune SEDP without moving SPDP.
func (b *Backend) snapshotIntervals() (time.Duration, time.Duration) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.spdpInterval, b.sedpInterval
}

// startLiveLoopsLocked starts live loops with the caller holding mu.
//
// It adds one WaitGroup count immediately before each go statement so
// Close cannot Wait until all Adds complete.
func (b *Backend) startLiveLoopsLocked(runCtx context.Context) {
	b.runWG.Add(1)
	go b.spdpAnnounceLoop(runCtx)
	b.runWG.Add(1)
	go b.spdpListenLoop(runCtx)
	b.runWG.Add(1)
	go b.sedpAnnounceLoop(runCtx)
	b.runWG.Add(1)
	go b.sedpListenLoop(runCtx)
	b.runWG.Add(1)
	go b.demuxLoop(runCtx)
	b.runWG.Add(1)
	go b.userHeartbeatLoop(runCtx)
}

// userHeartbeatInterval spaces silent-writer availability heartbeats.
//
// A writer that published and went silent emits no DATA, so late joiners
// never learn its retained history without a heartbeat trigger. The loop
// advertises every local writer's [first-kept, last] range once per
// interval; matched readers NACK the gap and repair serves from history.
// The interval matches the SEDP resend cadence: prompt enough for tests,
// quiet enough for the fleet.
const userHeartbeatInterval = 1 * time.Second

// sweepInterval spaces SEDP expiry sweeps on backends without heartbeats.
//
// Provisional placeholders and scheduled dispose evictions must expire
// even on backends that never join discovery; stub backends run no
// userHeartbeatLoop, so tying expiry there would leak both maps. Live
// backends sweep the same state on every heartbeat tick through
// advertiseWriterHistory.
const sweepInterval = 1 * time.Second

// sweepLoop expires SEDP provisional placeholders plus scheduled dispose
// evictions until the context ends.
//
// It runs on stub backends, which have no userHeartbeatLoop; live
// backends sweep the same state on every heartbeat tick through
// advertiseWriterHistory. Each tick snapshots the index without holding
// backend locks across the SEDP index lock, matching the
// advertiseWriterHistory discipline. Ticks are best effort and idempotent:
// with nothing due they change nothing and bump no generation.
func (b *Backend) sweepLoop(ctx context.Context) {
	defer b.runWG.Done()

	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.sweepOnce()
		}
	}
}

// sweepOnce expires one round of SEDP provisional plus pending evictions.
//
// It snapshots the index and clock without holding locks across the SEDP
// index lock, then runs both sweeps. Reader autopurge also sweeps here via
// SweepAgedInstances so silent not-alive instances purge without waiting
// for the next read or take. A nil index still sweeps reader instances.
func (b *Backend) sweepOnce() {
	b.mu.RLock()
	sedpIdx := b.sedp
	clock := b.clock
	receiver := b.receiver
	b.mu.RUnlock()

	var now time.Time
	if clock != nil {
		now = clock.Now()
	} else {
		now = time.Now()
	}

	if sedpIdx != nil {
		sedpIdx.ExpireProvisional(now)
		sedpIdx.ExpirePendingEvictions(now)
	}
	if receiver != nil {
		receiver.SweepAgedInstances(now.UnixNano())
	}
}

// userHeartbeatLoop advertises retained writer history until context ends.
//
// It shares the run WaitGroup with the other live loops so Close waits
// for it. Each tick is best effort: a send failure logs and the next tick
// retries, so a transient send error never kills availability.
func (b *Backend) userHeartbeatLoop(ctx context.Context) {
	defer b.runWG.Done()

	ticker := time.NewTicker(userHeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.advertiseWriterHistory(ctx)
		}
	}
}

// heartbeatSnapshot captures the index and clock for one heartbeat tick.
type heartbeatSnapshot struct {
	idx    *SEDPIndex
	joined bool
	closed bool
	now    time.Time
}

// heartbeatSnapshotLocked snapshots index state without holding the lock.
func (b *Backend) heartbeatSnapshotLocked() heartbeatSnapshot {
	b.mu.RLock()
	sedpIdx := b.sedp
	joined := b.joined
	closed := b.closed
	clock := b.clock
	b.mu.RUnlock()

	var now time.Time
	if clock != nil {
		now = clock.Now()
	} else {
		now = time.Now()
	}

	return heartbeatSnapshot{idx: sedpIdx, joined: joined, closed: closed, now: now}
}

// advertiseOneWriterHistory heartbeats one writer retained range.
func (b *Backend) advertiseOneWriterHistory(ctx context.Context, ep SEDPEndpoint, remotes []SEDPEndpoint) {
	if ep.IsReader {
		return
	}

	if !hasPartitionedRemoteReaderwir10(ep, remotes) {
		return
	}

	guid := writerGUIDFromEndpoint(ep.ID)
	first := b.repairHistoryFirst(guid)
	last := b.repairHistoryLast(guid)

	if last == 0 {
		return
	}

	msg, err := b.buildHistoryHeartbeatMessage(guid, first, last) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		log.Printf("dds: user heartbeat build %x: %v", guid[:], err)
		return
	}

	err = b.sendUserControl(ctx, msg)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: user heartbeat send %x: %v", guid[:], err)
	}
}

// advertiseWriterHistory heartbeats every local writer's retained range.
//
// Writers with no retained samples are skipped: First 1 Last 0 is an
// invalid range and there is nothing to repair. Writers with no remote
// reader sharing a common partition are skipped using read-only
// PartitionsMatch, so heartbeats never pull NACKs from incompatible
// partitions. Failures log loudly and skip the writer; the next tick
// retries.
func (b *Backend) advertiseWriterHistory(ctx context.Context) {
	err := ctx.Err()
	if err != nil {
		return
	}

	snap := b.heartbeatSnapshotLocked()

	if snap.idx == nil || !snap.joined || snap.closed {
		return
	}

	b.sweepExpiredRoutes(snap.now)
	snap.idx.ExpireProvisional(snap.now)
	snap.idx.ExpirePendingEvictions(snap.now)
	b.mu.RLock()
	receiver := b.receiver
	b.mu.RUnlock()
	if receiver != nil {
		receiver.SweepAgedInstances(snap.now.UnixNano())
	}

	remotes := snap.idx.RemoteEndpoints()
	for _, ep := range snap.idx.LocalEndpoints() {
		b.advertiseOneWriterHistory(ctx, ep, remotes)
	}
}

// hasPartitionedRemoteReaderwir10 reports whether any remote reader shares a partition with ep.
//
// It checks DDSTopic equality plus read-only PartitionsMatch without
// taking backend locks: the caller passes snapshots. Empty lists meet on
// the default partition per PartitionsMatch.
func hasPartitionedRemoteReaderwir10(ep SEDPEndpoint, remotes []SEDPEndpoint) bool {
	for _, remote := range remotes {
		if !remote.IsReader {
			continue
		}
		if remote.DDSTopic != ep.DDSTopic {
			continue
		}
		if PartitionsMatch(remote.Partitions, ep.Partitions) {
			return true
		}
	}

	return false
}

// buildHistoryHeartbeatMessage wraps one HEARTBEAT naming a retained range.
//
// First names the earliest kept seq so a late reader NACKing from 1 gets
// GAP for the evicted prefix plus repair for retained samples. Last names
// the newest seq so the reader learns everything available without
// waiting for the next DATA sample. Under an enabled suite the
// heartbeat seals via sealSubsForWriter when topic or participant
// governance requires a transform (the receiver plain-topic gate would
// drop a plain HEARTBEAT for a protected topic even when liveliness
// alone is unprotected); sealing failures return an error so the
// caller skips this tick instead of leaking a plain HEARTBEAT.
func (b *Backend) buildHistoryHeartbeatMessage(guid WriterGUID, first, last uint64) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf("dds: history heartbeat without transport: %w", ErrDataPathNotWired)
	}

	var prefix [12]byte
	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	var writerID rtps.EntityID
	copy(writerID[:], guid[12:16])

	heartbeat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writerID,
		FirstSequence: first,
		LastSequence:  last,
		Count:         nextHeartbeatCount(),
	}

	hbRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageHeartbeat,
		Flags: rtps.FlagLittleEndian,
		Body:  heartbeat.Encode(true),
	}

	subs, err := b.sealSubsForWriter(guid, []rtps.RawSubmessage{hbRaw})
	if err != nil {
		return nil, fmt.Errorf("dds: history heartbeat seal: %w", err)
	}

	msg, err := rtps.EncodeMessage(header, subs)
	if err != nil {
		return nil, fmt.Errorf("dds: history heartbeat encode: %w", err)
	}

	return msg, nil
}

// closePeerBestEffort closes a dialed peer and logs failures.
//
// Join paths already fail for another reason, so peer close stays best
// effort with a log instead of a silent drop.
func (b *Backend) closePeerBestEffort(peer UDPPeer, reason string) {
	err := peer.Close()
	if err != nil {
		log.Printf("dds: join peer close after %s: %v", reason, err)
	}
}

// JoinDiscovery joins discovery and starts SPDP and SEDP announcement loops.
//
// JoinDiscovery dials unicast plus a send-only multicast sender on the
// resolved domain, then the data path, then Close. No multicast receive
// bind exists, so EADDRINUSE is impossible and reception runs over
// unicast only. The announcement plus listen loops outlive the
// JoinDiscovery call, so the run context detaches cancel from ctx but
// keeps its values. Close cancels the loops and shuts sockets.
// PublishBytes sends to discovered unicast locators and TakeBytes receives
// over the demultiplexer.
func (b *Backend) JoinDiscovery(ctx context.Context, _ dataplane.DiscoveryInfo) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: join discovery: %w", err)
	}

	b.mu.Lock()

	err = b.checkJoinLocked()
	if err != nil {
		b.mu.Unlock()

		return err
	}

	if b.joined {
		b.mu.Unlock()

		return nil
	}

	dial := b.dial
	addr := b.cfg.PeerAddress

	b.mu.Unlock()

	peer, err := dial(ctx, addr)
	if err != nil {
		return fmt.Errorf("dds: dial discovery peer: %w", err)
	}

	err = ctx.Err()
	if err != nil {
		b.closePeerBestEffort(peer, "cancel")

		return fmt.Errorf("dds: join discovery: %w", err)
	}

	return b.completeJoin(ctx, peer)
}

// completeJoin wires a dialed peer with the caller holding no lock.
//
// It locks to check closed and joined, installs stub or live state, adds
// WaitGroup counts next to goroutine starts under the same lock that
// Close uses, then unlocks. Wire bytes stay unchanged.
func (b *Backend) completeJoin(ctx context.Context, peer UDPPeer) error {
	b.mu.Lock()

	if b.closed {
		b.mu.Unlock()
		b.closePeerBestEffort(peer, "close")

		return fmt.Errorf("dds: join discovery after close: %w", dataplane.ErrBackendClosed)
	}

	if b.joined {
		b.mu.Unlock()
		b.closePeerBestEffort(peer, "duplicate join")

		return nil
	}

	live, ok := peer.(*transportPeer)
	if !ok {
		runCtx := b.installStubLocked(peer, ctx)
		b.startStubLoopsLocked(runCtx)
		b.mu.Unlock()

		return nil
	}

	runCtx, summary, err := b.installLiveLocked(peer, live, ctx)
	if err != nil {
		b.mu.Unlock()
		b.closePeerBestEffort(peer, "install failure")

		return err
	}

	b.startStubLoopsLocked(runCtx)
	b.startLiveLoopsLocked(runCtx)
	b.startMcastIngressLocked(runCtx)
	b.mu.Unlock()

	logJoin(summary)
	b.propagateSecureGate()

	return nil
}

// installStubLocked wires a fake peer and returns the run context.
//
// The caller must hold b.mu and must call startStubLoopsLocked before
// unlocking so WaitGroup Adds happen under the same lock that Close uses.
func (b *Backend) installStubLocked(peer UDPPeer, ctx context.Context) context.Context {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	b.peer = peer
	b.joined = true
	b.done = make(chan struct{})
	b.runCancel = cancel

	return runCtx
}

// liveJoinSummary reports how multicast receive joined, for logging after unlock.
type liveJoinSummary struct {
	domain      uint32
	joined      bool
	groupPort   int
	userPort    int
	unicastPort int
}

// logJoin reports the multicast join outcome. Call without holding b.mu.
func logJoin(summary liveJoinSummary) {
	if summary.joined {
		log.Printf(
			"dds: multicast receive joined on domain %d group port %d user port %d unicast port %d",
			summary.domain,
			summary.groupPort,
			summary.userPort,
			summary.unicastPort,
		)
		return
	}
	log.Printf(
		"dds: multicast receive unavailable, running in send-only unicast-bootstrap mode on domain %d unicast port %d",
		summary.domain,
		summary.unicastPort,
	)
}

// installLiveLocked wires live sockets plus tables and returns run context.
//
// The caller must hold b.mu and must call startStubLoopsLocked plus
// startLiveLoopsLocked before unlocking so WaitGroup Adds happen under
// the same lock that Close uses. Wire bytes are unchanged: the user
// writer entity suffix stays 00 00 02 03 and channels stay bounded.
func (b *Backend) installLiveLocked(
	peer UDPPeer,
	live *transportPeer,
	ctx context.Context,
) (context.Context, liveJoinSummary, error) {
	domain := b.domainID

	var local *LocalParticipant

	var localErr error

	if b.secureGUIDSet {
		var fixed GUIDPrefix
		copy(fixed[:], b.secureGUIDPrefix[:])
		local, localErr = NewLocalParticipantWithPrefix(domain, DefaultLeaseDuration, fixed)
	} else {
		local, localErr = NewLocalParticipant(domain, DefaultLeaseDuration)
	}
	if localErr != nil {
		return nil, liveJoinSummary{}, fmt.Errorf("dds: join local participant: %w", localErr)
	}

	// Announce the actually bound unicast ports, not participant-zero
	// ports: a second participant on one host binds a later slot, and
	// advertising slot zero would divert its metatraffic and user DATA
	// to the first participant's socket while this one starves.
	local.SetAnnouncePorts(live.uni.LocalPort(), live.uni.LocalPort())

	// Arm secure announces from identity installed before Join; the
	// caller holds b.mu, matching applySecureIdentityToLocalLocked.
	b.applySecureIdentityToLocalLocked(local)

	var sedpPrefix SEDPGUIDPrefix

	lguid := local.GUID()
	copy(sedpPrefix[:], lguid.Prefix[:])

	sedpIdx, err := NewSEDPIndex(sedpPrefix, domain)
	if err != nil {
		return nil, liveJoinSummary{}, fmt.Errorf("dds: join sedp index: %w", err)
	}

	remotes := NewRemoteTable(nil)
	onChange := func(uint64) {
		b.bumpDiscovery()
	}
	remotes.SetOnChange(onChange)
	sedpIdx.SetOnChange(onChange)

	// Re-apply a suite installed before Join: SetSecuritySuite ran
	// when these tables did not exist yet, so the fresh tables would
	// otherwise gate nothing. The caller holds b.mu.
	if b.secSuite != nil {
		remotes.SetSecuritySuite(b.secSuite)
		sedpIdx.SetSecuritySuite(b.secSuite)
	}
	sedpIdx.SetOnRemove(func(id SEDPGUID) {
		var guid WriterGUID
		copy(guid[:12], id.Prefix[:])
		copy(guid[12:16], id.Entity[:])
		b.evictWriter(guid)
	})

	var pubGUID WriterGUID

	guid := local.GUID()
	copy(pubGUID[:12], guid.Prefix[:])
	pubGUID[12] = writerEntityUserB12
	pubGUID[13] = writerEntityUserB13
	pubGUID[14] = writerEntityUserB14
	pubGUID[15] = writerEntityUserB15

	publisher, err := NewPublisher(pubGUID, discardWriter{})
	if err != nil {
		return nil, liveJoinSummary{}, fmt.Errorf("dds: join publisher: %w", err)
	}

	err = ctx.Err()
	if err != nil {
		return nil, liveJoinSummary{}, fmt.Errorf("dds: join discovery: %w", err)
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	mcastRx := joinMulticastBestEffort(ctx, domain)
	mcastUserRx := joinUserMulticastBestEffort(ctx, domain)

	b.peer = peer
	b.uni = live.uni
	b.ownHost = normalizePeerHost(live.uni.LocalAddr().IP.String())
	b.mcast = live.sender
	b.mcastRx = mcastRx
	b.mcastUserRx = mcastUserRx
	b.local = local
	b.remotes = remotes
	b.sedp = sedpIdx
	b.receiver = NewDataReceiver()
	b.receiver.SetSEDPIndex(sedpIdx)
	b.receiver.SetNackSender(b.sendPlainNack)
	if b.clock != nil {
		b.receiver.now = b.clock.Now
	}
	b.publisher = publisher
	b.pubGUID = pubGUID
	b.spdpCh = make(chan []byte, demuxQueueDepth)
	b.sedpCh = make(chan []byte, demuxQueueDepth)
	b.dataCh = make(chan dataItem, demuxQueueDepth)
	b.repairHistory = newUserHistory()
	b.remoteTrack = make(map[WriterGUID]*remoteTracker)
	b.sedpHighSeq = make(map[WriterGUID]uint64)
	b.sedpHeartbeatLast = make(map[WriterGUID]uint64)
	b.sedpHeartbeatCount = make(map[WriterGUID]int32)
	b.fragSend = make(map[fragKey]*fragSendEntry)
	b.routeExpiry = make(map[GUIDPrefix]time.Time)
	b.ensureRepairWorkerLocked()
	if b.rtpsSeqByWriter == nil {
		b.rtpsSeqByWriter = make(map[WriterGUID]uint64)
	}
	b.fragReasm = newFragReassembler(b.clock.Now)
	b.joined = true
	b.done = make(chan struct{})
	b.runCancel = cancel

	if b.routes == nil {
		b.routes = make(map[GUIDPrefix][]int)
	}

	if b.rtpsSeq == 0 {
		b.rtpsSeq = FirstSequenceNumber
	}

	if mcastRx != nil {
		return runCtx, liveJoinSummary{
			domain:      domain,
			joined:      true,
			groupPort:   mcastRx.Port(),
			userPort:    userMulticastPortOrZero(mcastUserRx),
			unicastPort: live.uni.LocalPort(),
		}, nil
	}

	return runCtx, liveJoinSummary{
		domain:      domain,
		joined:      false,
		unicastPort: live.uni.LocalPort(),
	}, nil
}

// counterLoop runs one discovery counter until the run context ends.
//
// It shares the select plus closed check used by spdpLoop and sedpLoop so
// the two loops cannot drift. The onTick callback runs under mu and
// returns false to exit when closed. Production clocks use a single stopped
// timer with Reset so canceling the context releases the timer immediately
// instead of lingering one interval like time.After per tick. Test clocks
// keep the Clock.After path so fake time stays controllable.
func (b *Backend) counterLoop(ctx context.Context, clock Clock, interval time.Duration, onTick func() bool) {
	defer b.runWG.Done()

	_, ok := clock.(systemClock)
	if !ok {
		b.counterLoopWithClock(ctx, clock, interval, onTick)
		return
	}

	b.counterLoopWithTimer(ctx, interval, onTick)
}

// counterLoopWithClock runs one counter with the Clock.After path.
//
// It serves test clocks where fake time stays controllable and no timer
// resource needs release.
func (b *Backend) counterLoopWithClock(ctx context.Context, clock Clock, interval time.Duration, onTick func() bool) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-clock.After(interval):
			if !b.runCounterTick(onTick) {
				return
			}
		}
	}
}

// counterLoopWithTimer runs one counter with a single stopped timer.
//
// It serves production clocks so canceling the context releases the timer
// immediately instead of lingering one interval.
func (b *Backend) counterLoopWithTimer(ctx context.Context, interval time.Duration, onTick func() bool) {
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !b.runCounterTick(onTick) {
				return
			}

			timer.Reset(interval)
		}
	}
}

// runCounterTick runs one tick under mu and reports whether to continue.
func (b *Backend) runCounterTick(onTick func() bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	return onTick()
}

// spdpLoop announces the local participant until the run context ends.
func (b *Backend) spdpLoop(ctx context.Context, clock Clock, interval time.Duration) {
	b.counterLoop(ctx, clock, interval, func() bool {
		if b.closed {
			return false
		}

		b.discoveryGen++
		b.spdpCount++

		return true
	})
}

// sedpLoop asserts local endpoints until the run context ends.
func (b *Backend) sedpLoop(ctx context.Context, clock Clock, interval time.Duration) {
	b.counterLoop(ctx, clock, interval, func() bool {
		if b.closed {
			return false
		}

		b.sedpCount++

		return true
	})
}

// spdpBootstrapParticipants caps participant slots probed per SPDP announce.
// spdpBootstrapProbes caps total unicast bootstrap targets per SPDP announce.
// Each announce probes both metatraffic and user unicast for the first
// participant slots for the domain so two send-only peers discover each
// other without any multicast receive, and Concord reaches Cyclone whether it
// listens SPDP on meta or user unicast.
const spdpBootstrapProbes = 32

// spdpBootstrapParticipants is the participant range probed for bootstrap.
const spdpBootstrapParticipants = 16

// spdpSender sends SPDP packets over multicast plus unicast bootstrap.
type spdpSender struct {
	backend *Backend
}

// Send transmits one SPDP payload over multicast and unicast bootstrap.
//
// The multicast copy and the unicast bootstrap probes stay plain:
// they are the first-contact discovery bootstrap every peer,
// authenticated or not, must be able to receive before any handshake
// installs keys, matching the plain SPDP bootstrap ingress exemption.
// Unicast route copies are different: a route only exists for a peer
// the secure handshake already authenticated, so when RTPS
// protection demands a transform those copies seal per recipient
// under SRTPS (see sendSPDPRoutes). Tolerance mode sends every copy
// plain, byte-identical to before. Discovery or liveliness
// protection still denies plain SPDP fail-closed through
// spdpEgressRTPSProtection: protecting the discovery channel itself
// has no bootstrap carve-out here and stays an explicit deviation.
//
// Bootstrap exception deviation, stated precisely: the periodic
// multicast alive remains plain by design forever, because
// multicast has no group key and no per-recipient handshake exists
// for anonymous listeners; sealing it is impossible without a
// group key scheme this codebase does not have. The unicast
// bootstrap probes likewise stay plain so a cold peer with no
// route yet can still be found. Only unicast route copies to
// already-authenticated peers wrap under SRTPS when RTPS
// protection demands it; every other copy is intentional plain
// bootstrap, not a missed gate.
func (s *spdpSender) Send(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: spdp send context: %w", err)
	}

	s.backend.mu.RLock()
	domain := s.backend.domainID
	s.backend.mu.RUnlock()

	rtpsProtection, err := s.backend.spdpEgressRTPSProtection(domain)
	if err != nil {
		return err
	}

	sender, uni, domain := s.backend.snapshotSPDPSend()

	if sender == nil || uni == nil {
		return fmt.Errorf("dds: spdp send without transport: %w", ErrDataPathNotWired)
	}

	patched := patchSPDPPort(data, uni.LocalPort())

	multicastOK, last := sendSPDPMulticast(ctx, sender, patched)
	routesByPrefix := s.backend.snapshotRoutesByPrefix()

	routeSent, routeErr := s.backend.sendSPDPRoutes(ctx, uni, patched, routesByPrefix, rtpsProtection)
	if routeErr != nil {
		return routeErr
	}

	probeErr := s.backend.sendSPDPProbe(ctx, uni, patched, domain, flattenRoutes(routesByPrefix))
	if probeErr != nil {
		return probeErr
	}

	sent := routeSent
	if multicastOK {
		sent++
	}

	if sent == 0 && last != nil {
		return fmt.Errorf("dds: spdp send: %w", last)
	}

	s.backend.bumpSPDP()

	return nil
}

// spdpEgressRTPSProtection resolves the RTPS protection kind for
// SPDP route copies, failing closed on unverified governance and on
// discovery or liveliness protection.
//
// It returns an empty kind in tolerance mode so every SPDP copy
// stays plain. Discovery and liveliness kinds keep the
// checkDiscoveryEgressAllowed denial: only the RTPS kind is carved
// out, because the SRTPS route wrap can satisfy it per recipient
// while plain multicast bootstrap stays exempt.
func (b *Backend) spdpEgressRTPSProtection(domain uint32) (string, error) {
	suite := b.plainEgressSuite()
	if suite == nil || !suite.Enabled() {
		return "", nil
	}

	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return "", fmt.Errorf("dds: spdp egress without verified participant governance: %w", err)
	}

	if protectionRequiresTransform(pcfg.DiscoveryProtection) {
		return "", fmt.Errorf("dds: plain discovery egress refused, discovery %s needs transform: %w", pcfg.DiscoveryProtection, ErrSecuredTransformUnavailable)
	}

	if protectionRequiresTransform(pcfg.LivelinessProtection) {
		return "", fmt.Errorf("dds: plain discovery egress refused, liveliness %s needs transform: %w", pcfg.LivelinessProtection, ErrSecuredTransformUnavailable)
	}

	return pcfg.RTPSProtection, nil
}

// sendSPDPMulticast sends one patched packet over multicast.
//
// This copy stays plain by design (see the bootstrap exception
// deviation on spdpSender.Send): multicast has no group key, so
// the periodic alive announcing us to anonymous listeners can
// never wrap. It takes ctx so contextcheck sees the caller context
// propagate, even though the multicast sender is not context
// aware. Cancellation is checked before sending so a canceled
// announce does not block.
func sendSPDPMulticast(
	ctx context.Context,
	sender *rtps.MulticastSender,
	patched []byte,
) (bool, error) {
	err := ctx.Err()
	if err != nil {
		return false, fmt.Errorf("dds: spdp send context: %w", err)
	}

	err = sender.Send(patched) //nolint:contextcheck // multicast sender is fire-and-forget without context
	if err != nil {
		return false, fmt.Errorf("dds: spdp send multicast: %w", err)
	}

	return true, nil
}

// sendOneUnicastToHost sends one datagram to one host and maps context cancel.
//
// It returns true when the datagram was sent. Context cancellation
// returns an error; other send failures return false plus nil so the
// caller continues best effort to remaining targets.
func (b *Backend) sendOneUnicastToHost(
	ctx context.Context,
	uni *rtps.UnicastConn,
	host string,
	port int,
	data []byte,
) (bool, error) {
	err := uni.SendTo(ctx, host, port, data)
	if err != nil {
		cerr := ctx.Err()
		if cerr != nil {
			return false, fmt.Errorf("dds: spdp send context: %w", cerr)
		}
		return false, nil
	}
	return true, nil
}

// sendSPDPRoutes unicasts one packet to each known route on every host.
//
// Copies are picked per recipient prefix: when RTPS protection
// demands a transform and the prefix is authenticated, the packet
// seals under SRTPS for that recipient (one fresh wrap per peer, so
// its session suffix never repeats across peers); otherwise the
// plain patched packet goes out as bootstrap traffic. A failed wrap
// for an authenticated peer skips that copy fail-closed (see
// spdpRoutePayload) instead of leaking plain SPDP to a known route.
func (b *Backend) sendSPDPRoutes(
	ctx context.Context,
	uni *rtps.UnicastConn,
	patched []byte,
	routesByPrefix map[GUIDPrefix][]int,
	rtpsProtection string,
) (int, error) {
	hosts := b.unicastSendHosts()
	sent := 0

	for prefix, ports := range routesByPrefix {
		payload, skip := b.spdpRoutePayload(prefix, patched, rtpsProtection) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
		if skip {
			continue
		}

		copySent, err := b.sendSPDPRouteCopy(ctx, uni, hosts, ports, payload)
		sent += copySent

		if err != nil {
			return sent, err
		}
	}

	return sent, nil
}

// sendSPDPRouteCopy unicasts one picked payload to every port of
// one recipient prefix on every host.
func (b *Backend) sendSPDPRouteCopy(
	ctx context.Context,
	uni *rtps.UnicastConn,
	hosts []string,
	ports []int,
	payload []byte,
) (int, error) {
	sent := 0

	for _, port := range ports {
		err := ctx.Err()
		if err != nil {
			return sent, fmt.Errorf("dds: spdp send context: %w", err)
		}

		for _, host := range hosts {
			err := ctx.Err()
			if err != nil {
				return sent, fmt.Errorf("dds: spdp send context: %w", err)
			}

			ok, err := b.sendOneUnicastToHost(ctx, uni, host, port, payload)
			if err != nil {
				return sent, err
			}

			if ok {
				sent++
			}
		}
	}

	return sent, nil
}

// spdpRoutePayload picks the bytes for one unicast SPDP route copy.
//
// Plain patched bytes pass through when RTPS protection needs no
// transform or the peer is not authenticated (bootstrap semantics:
// the copy announces us to a peer that cannot open a wrap yet). For
// an authenticated peer under RTPS protection the copy seals via
// wrapSRTPSForEgressMode with the bootstrap exemption disabled; a
// wrap failure skips the copy instead of sending plain.
func (b *Backend) spdpRoutePayload(prefix GUIDPrefix, patched []byte, rtpsProtection string) ([]byte, bool) {
	if !protectionRequiresTransform(rtpsProtection) {
		return patched, false
	}

	if !b.isPeerAuthenticated(prefix) {
		return patched, false
	}

	wrapped, err := b.wrapSRTPSForEgressMode(patched, false)
	if err != nil {
		sampleDropLog("dds: spdp route wrap for %x failed, skipping copy: %v", prefix[:], err)

		return nil, true
	}

	return wrapped, false
}

// isPeerAuthenticated reports whether the suite authenticated one
// participant prefix.
//
// Tolerance backends report false so their route copies stay plain.
func (b *Backend) isPeerAuthenticated(prefix GUIDPrefix) bool {
	suite := b.plainEgressSuite()
	if suite == nil || !suite.Enabled() {
		return false
	}

	return suite.IsAuthenticated(hex.EncodeToString(prefix[:]))
}

// sendSPDPProbe unicasts one packet to bootstrap ports on every host.
//
// These probe copies stay plain by design (see the bootstrap
// exception deviation on spdpSender.Send): they reach cold peers
// that hold no route and no handshake yet, so no per-recipient
// SRTPS wrap can exist for them. Authenticated unicast routes
// wrap separately in sendSPDPRoutes.
func (b *Backend) sendSPDPProbe(
	ctx context.Context,
	uni *rtps.UnicastConn,
	patched []byte,
	domain uint32,
	known []int,
) error {
	hosts := b.unicastSendHosts()
	for _, port := range spdpBootstrapPorts(domain, uni.LocalPort()) {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("dds: spdp send context: %w", err)
		}
		if slices.Contains(known, port) {
			continue
		}
		for _, host := range hosts {
			err := ctx.Err()
			if err != nil {
				return fmt.Errorf("dds: spdp send context: %w", err)
			}
			_, err = b.sendOneUnicastToHost(ctx, uni, host, port, patched)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// snapshotSPDPSend returns sender, unicast, and domain under lock.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotSPDPSend() (*rtps.MulticastSender, *rtps.UnicastConn, uint32) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.mcast, b.uni, b.domainID
}

// spdpBootstrapPorts returns metatraffic plus user unicast ports to probe.
func spdpBootstrapPorts(domain uint32, selfPort int) []int {
	out := make([]int, 0, spdpBootstrapProbes)

	appendProbe := func(port int) {
		if port == selfPort {
			return
		}

		if slices.Contains(out, port) {
			return
		}

		out = append(out, port)
	}

	for i := range spdpBootstrapParticipants {
		meta, err := rtps.MetatrafficUnicastPort(domain, uint32(i))
		if err == nil {
			appendProbe(meta)
		}

		user, err := rtps.UsertrafficUnicastPort(domain, uint32(i))
		if err == nil {
			appendProbe(user)
		}
	}

	return out
}

// patchSPDPPort rewrites the locator ports to the live unicast port.
//
// SPDP templates carry participant zero ports; the backend patches them
// with the bound unicast port before each send so peers route back to
// the live socket. Out of range ports leave the packet unchanged.
func patchSPDPPort(packet []byte, uniPort int) []byte {
	if uniPort < 0 || uniPort > maxUDPPort {
		return append([]byte(nil), packet...)
	}

	return patchSPDPLocatorPorts(packet, uint16(uniPort))
}

// spdpReceiver receives SPDP packets over unicast and records routes.
type spdpReceiver struct {
	backend *Backend
}

// Receive blocks until one SPDP payload arrives or ctx ends.
//
// It parses once via snoopAnnouncement for route snooping; the remote
// table update reuses the same parsed result in the single-parse listen
// loop so the packet is not parsed twice.
func (r *spdpReceiver) Receive(ctx context.Context) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("dds: spdp receive context: %w", err)
	}

	ch, domain, local := r.backend.snapshotSPDP()

	if ch == nil {
		return nil, fmt.Errorf("dds: spdp receive without transport: %w", ErrDataPathNotWired)
	}

	for {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			return nil, fmt.Errorf("dds: spdp receive context: %w", err)
		case data := <-ch:
			parsed, keep := r.backend.snoopAnnouncement(data, domain, local) //nolint:contextcheck // secure handshake bootstrap sends are timeout-bounded fire-and-forget without caller context
			if !keep {
				continue
			}

			if parsed == nil {
				return append([]byte(nil), data...), nil
			}

			return append([]byte(nil), data...), nil
		}
	}
}

// snapshotSPDP returns the SPDP unicast queue, domain, and local under lock.
//
// It self-locks with RLock and is safe for concurrent use. The returned
// channel is shared with the demux; callers must not close it.
func (b *Backend) snapshotSPDP() (chan []byte, uint32, *LocalParticipant) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.spdpCh, b.domainID, b.local
}

// snoopAnnouncement records the unicast routes from one SPDP packet.
//
// It parses once and installs routes via storeAnnouncementWithTableAdvancewir10; the
// listen path parses independently and advances the RemoteTable through
// handleSpdpBytesOnce. Parse failures return nil plus true so the table
// can ignore them. Domain mismatches and self packets return nil plus
// false so the receiver keeps waiting. Disposals delete the route. The
// RemoteTable sequence is the single gate: stale sequences at or below
// the table LastSeq are ignored without bumping state. Expiry is tracked
// from the announced lease and swept by lease.
func (b *Backend) snoopAnnouncement(
	data []byte,
	domain uint32,
	local *LocalParticipant,
) (*Announcement, bool) {
	ann, err := ParseAnnouncement(data)
	if err != nil {
		b.bumpDemuxError()
		return nil, true
	}

	if ann.DomainID != domain {
		return nil, false
	}

	if local != nil && ann.GUID.Prefix == local.GUID().Prefix {
		return nil, false
	}

	ports, truncated := filterAnnouncementPorts(ann)

	if b.storeAnnouncementWithTableAdvancewir10(ann, ports, b.backendNow()) {
		b.noteAnnouncementHosts(ann)
	}

	if truncated {
		b.bumpDemuxError()
		log.Printf("dds: spdp routes truncated to %d for %x", maxRoutesPerPrefix, ann.GUID.Prefix)
	}

	out := ann

	return &out, true
}

// ensureRouteMapsLocked inits route maps with b.mu held.
func (b *Backend) ensureRouteMapsLocked() {
	if b.routes == nil {
		b.routes = make(map[GUIDPrefix][]int)
	}
	if b.routeExpiry == nil {
		b.routeExpiry = make(map[GUIDPrefix]time.Time)
	}
}

// authorizeRemoteParticipant authorizes one SPDP announcement when security is enabled.
//
// A nil or disabled suite keeps tolerance mode: every announcement passes
// and route installation stays byte-identical. When the suite is enabled
// the peer must carry both token identities (parsed identity plus
// permissions tokens) and pass Suite.CheckRemoteParticipant with the
// transport GUID plus domain scoping; identity-only peers without
// permissions deny fail-closed because CheckRemoteParticipant validates
// c.perm content via the suite, not just presence. The canonical identity
// is the unmangled 24-hex GUID prefix: Suite AuthenticatePeer binds the
// certificate to the unmangled hex, and Suite.IsAuthenticated looks up
// the same key, so this path never mangles with LocalID (mangled forms
// are logging-only and would miss the authenticated map). Missing tokens
// or a refused check deny route installation fail-closed so
// unauthenticated peers never gain routes, retention, or repair state.
//
// Bootstrap split: token presence and contents validate first (phase i).
// A token-valid alive announcement kicks the handshake driver (see
// secure_handshake.go kickSecureHandshake) even when phase ii refuses
// installation, because a plain SPDP alive is the only pre-auth bootstrap
// signal and the handshake cannot start without it. Phase ii is the
// unchanged post-auth Suite.CheckRemoteParticipant gate, so kicks never
// install routes, tables, or endpoints by themselves.
func (b *Backend) authorizeRemoteParticipant(ann Announcement) error {
	b.mu.RLock()
	suite := b.secSuite
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return nil
	}
	err := validateDiscoveryTokens(ann)
	if err != nil {
		return err
	}

	if ann.Alive {
		b.kickSecureHandshake(ann)
	}

	identity := canonicalBackendIdentity(hex.EncodeToString(ann.GUID.Prefix[:]))

	properties := make(map[string]string, len(ann.Security.Properties)+1)
	maps.Copy(properties, ann.Security.Properties)
	if ann.Security.IdentityCAAlgo != "" {
		_, seen := properties[ddssecurity.PropKeyExchangeAlgorithm]
		if !seen {
			properties[ddssecurity.PropKeyExchangeAlgorithm] = governanceKAgreeName(ann.Security.IdentityCAAlgo)
		}
	}

	peer := ddssecurity.PeerDescriptor{
		Identity:   identity,
		Class:      ddssecurity.PeerRequiresCrypto,
		Properties: properties,
		DomainID:   ann.DomainID,
		Tag:        ann.DomainTag,
	}
	err = suite.CheckRemoteParticipant(peer)
	if err != nil {
		return fmt.Errorf("dds: spdp admission refused for %x: %w", ann.GUID.Prefix, err)
	}
	return nil
}

// validateDiscoveryTokens checks token presence, parse state, and contents
// for one announcement (bootstrap phase i).
//
// Error wraps match the admission path exactly so callers keep their pinned
// refusal classes. The plain-ingress bootstrap peek shares this helper so a
// plain SPDP alive only reaches the driver when its tokens would also pass
// admission token validation.
func validateDiscoveryTokens(ann Announcement) error {
	err := ddssecurity.ValidateDiscoveryTokens(ann.Security.IdentityTokenPresent, ann.Security.PermissionsTokenPresent)
	if err != nil {
		return fmt.Errorf("dds: spdp admission token presence for %x: %w", ann.GUID.Prefix, err)
	}

	if !ann.Security.IdentityTokenParsed || !ann.Security.PermissionsTokenParsed {
		return fmt.Errorf("dds: spdp admission token undecodable for %x: %w", ann.GUID.Prefix, ErrSecuredTransformUnavailable)
	}

	err = ddssecurity.ValidateDiscoveryTokenContents(ann.Security.IdentityTokenHolder, ann.Security.PermissionsTokenHolder)
	if err != nil {
		return fmt.Errorf("dds: spdp admission token contents for %x: %w", ann.GUID.Prefix, err)
	}

	return nil
}

// governanceKAgreeName maps a handshake token key-agreement spelling to
// the governance algorithm spelling.
//
// Identity tokens name ECDH+prime256v1-CEUM while governance allow-lists
// name ECDHE-CEUM+P256 (and likewise for P-384). Security property parsing
// treats the token spelling as an unknown algorithm, which would refuse
// every Concord secure peer at admission, so descriptors present the
// governance spelling. Unknown spellings pass through unchanged and still
// fail closed in the suite.
func governanceKAgreeName(tokenName string) string {
	switch tokenName {
	case tokens.KAgreeECDH:
		return auth.KAgreeP256
	case "ECDH+secp384r1-CEUM":
		return auth.KAgreeP384
	default:
		return tokenName
	}
}

// canonicalBackendIdentity strips backend mangling per 9.3.2.
//
// The suite binds certificates to the unmangled 24-hex GUID prefix
// and Suite.IsAuthenticated looks up the same key, so this path
// never mangles with LocalID (mangled forms are logging-only and
// would miss the authenticated map). It mirrors the private
// canonicalIdentity in security/plugin.go: the suffix after the
// last ">" is the canonical form, or the identity itself when no
// ">" is present. Both authorizeRemoteParticipant and
// authenticateSender use it so lookups stay consistent.
func canonicalBackendIdentity(identity string) string {
	idx := strings.LastIndex(identity, ">")
	if idx >= 0 {
		return identity[idx+1:]
	}

	return identity
}

// isAnnouncementStale reports whether one announcement loses the table gate.
//
// It reads the RemoteTable LastSeq plus the tombstone high-water without
// holding the backend lock across the table lock beyond a snapshot. A
// strictly older alive, or a dispose at or below either, never reinstalls
// routes the table would reject. A same-sequence alive is a periodic
// re-announcement and refreshes the route lease, so it is not stale; the
// tombstone gate still holds for removed prefixes.
func (b *Backend) isAnnouncementStale(ann Announcement) bool {
	b.mu.RLock()
	remotes := b.remotes
	b.mu.RUnlock()
	if remotes == nil {
		return false
	}
	info, ok := remotes.Get(ann.GUID.Prefix)
	if ok {
		if ann.Sequence < info.LastSeq {
			return true
		}
		if ann.Sequence == info.LastSeq && !ann.Alive {
			return true
		}
	}
	tombSeq, tombed := remotes.TombstoneSeq(ann.GUID.Prefix)
	if tombed && ann.Sequence <= tombSeq {
		return true
	}
	return false
}

// sweepExpiredRoutes removes routes whose lease expired and evicts state.
//
// It self-locks and is safe for concurrent use. Expired prefixes are
// removed under one lock, then participants are evicted without holding
// the lock across receiver locks. The RemoteTable sequence stays the single
// gate; expiry only drops routes, never the table LastSeq.
func (b *Backend) sweepExpiredRoutes(now time.Time) int {
	b.mu.Lock()
	var expired []GUIDPrefix
	for prefix, expiry := range b.routeExpiry {
		if !now.Before(expiry) {
			expired = append(expired, prefix)
		}
	}
	for _, prefix := range expired {
		delete(b.routes, prefix)
		delete(b.routeExpiry, prefix)
	}
	b.mu.Unlock()

	for _, prefix := range expired {
		b.evictParticipant(prefix)
	}

	return len(expired)
}

// filterAnnouncementPorts drops zero ports and caps per-prefix storage.
func filterAnnouncementPorts(ann Announcement) ([]int, bool) {
	if !ann.Alive || len(ann.Ports) == 0 {
		return nil, false
	}

	filtered := make([]int, 0, len(ann.Ports))
	for _, port := range ann.Ports {
		if port == 0 {
			continue
		}

		filtered = append(filtered, int(port))
	}

	if len(filtered) > maxRoutesPerPrefix {
		return filtered[:maxRoutesPerPrefix], true
	}

	return filtered, false
}

// sedpSender sends SEDP DATA bytes over unicast to discovered peers.
type sedpSender struct {
	backend *Backend
}

// SendSEDP sends one serialized DATA sample to all discovered peers.
//
// Per 10.5.3.1, protected discovery or liveliness denies plain SEDP
// fail-closed via checkDiscoveryEgressAllowed. RTPS protection alone
// passes that gate because sendToPorts wraps the datagram under
// SRTPS at the choke before it leaves, satisfying the message-level
// protection; a wrap failure drops the send fail-closed there.
func (s *sedpSender) SendSEDP(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: sedp send context: %w", err)
	}

	s.backend.mu.RLock()
	domain := s.backend.domainID
	s.backend.mu.RUnlock()
	err = s.backend.checkDiscoveryEgressAllowed(domain)
	if err != nil {
		return err
	}

	ports, uni := s.backend.snapshotRoutesAndUnicast()

	if len(ports) == 0 {
		return fmt.Errorf("dds: sedp send without route: %w", ErrNoRoute)
	}

	if uni == nil {
		return fmt.Errorf("dds: sedp send without transport: %w", ErrDataPathNotWired)
	}

	cp := append([]byte(nil), data...)

	sent, last := s.backend.sendToPorts(ctx, uni, ports, cp)
	if sent == 0 && last != nil {
		return fmt.Errorf("dds: sedp send: %w", last)
	}

	if sent == 0 {
		return fmt.Errorf("dds: sedp send without route: %w", ErrNoRoute)
	}

	s.backend.bumpSEDP()

	return nil
}

// sedpReceiver receives SEDP DATA bytes from the demultiplexer.
type sedpReceiver struct {
	backend *Backend
}

// ReceiveSEDP blocks until one serialized DATA sample arrives.
func (r *sedpReceiver) ReceiveSEDP(ctx context.Context) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("dds: sedp receive context: %w", err)
	}

	r.backend.mu.RLock()
	ch := r.backend.sedpCh
	domain := r.backend.domainID
	r.backend.mu.RUnlock()

	if ch == nil {
		return nil, fmt.Errorf("dds: sedp receive without transport: %w", ErrDataPathNotWired)
	}

	for {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			return nil, fmt.Errorf("dds: sedp receive context: %w", err)
		case data := <-ch:
			sedpTracef("receiver recv wire len=%d local-domain=%d", len(data), domain)
			eps, err := ParseSEDPDATAs(data)
			if err != nil {
				if sedpHasTopicsDATA(data) {
					sedpTracef("receiver topics-only skip len=%d", len(data))
					continue
				}
				r.backend.bumpDemuxError()
				sedpTracef("receiver parse reject len=%d err=%v", len(data), err)
				continue
			}

			forward, firstGUID, firstROS := sedpReceiveForward(eps, domain)
			if !forward {
				continue
			}

			sedpTracef("receiver forward guid=%s ros=%q count=%d len=%d", firstGUID, firstROS, len(eps), len(data))
			return append([]byte(nil), data...), nil
		}
	}
}

// sedpReceiveForward filters parsed endpoints by domain and names the first.
func sedpReceiveForward(eps []SEDPEndpoint, domain uint32) (bool, string, string) {
	forward := false
	var firstGUID string
	var firstROS string
	for _, ep := range eps {
		sedpTracef("receiver parse accept guid=%s ros=%q dds=%q typeDDS=%q hash=%q domain=%d reader=%v", ep.ID.String(), ep.ROSTopic, ep.DDSTopic, ep.TypeDDS, ep.TypeHash, ep.DomainID, ep.IsReader)
		if firstGUID == "" {
			firstGUID = ep.ID.String()
			firstROS = ep.ROSTopic
		}
		if ep.DomainID == 0 || ep.DomainID == domain {
			forward = true
		} else {
			sedpTracef("receiver domain skip guid=%s ep-domain=%d local-domain=%d", ep.ID.String(), ep.DomainID, domain)
		}
	}
	return forward, firstGUID, firstROS
}

// frameSink embeds RTPS payloads in DATA submessages addressed to peers.
type frameSink struct {
	backend *Backend
	// routes is the route snapshot for this publish, empty to snapshot live.
	routes []int
	// hasRoutes reports whether routes carries a publish snapshot.
	hasRoutes bool
}

// WriteFrame accepts one RTPS payload for the given writer GUID.
//
// When the sink carries a publish route snapshot it sends to that snapshot
// so route existence derives from the same snapshot used for the publish
// check; otherwise it snapshots live. Empty routes map to ErrNoRoute loudly
// instead of silently dropping when routes vanish mid-call.
func (s *frameSink) WriteFrame(ctx context.Context, guid WriterGUID, payload []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: frame sink context: %w", err)
	}

	if guid != s.backend.publisherGUID() {
		return fmt.Errorf("dds: frame sink unknown writer: %w", ErrInvalidFrame)
	}

	ports := s.routes
	if !s.hasRoutes {
		ports = s.backend.snapshotRoutes()
	}

	if len(ports) == 0 {
		return fmt.Errorf("dds: frame sink without route: %w", ErrNoRoute)
	}

	err = s.backend.sendData(ctx, guid, payload, ports)
	if err != nil {
		return err
	}

	return nil
}

// WriteFrag accepts one fragment and forwards to the Backend.
func (s *frameSink) WriteFrag(ctx context.Context, guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: frame sink context: %w", err)
	}

	if guid != s.backend.publisherGUID() {
		return fmt.Errorf("dds: frame sink unknown writer: %w", ErrInvalidFrame)
	}

	err = s.backend.WriteFrag(ctx, guid, seq, fragNum, total, fragmentSize, sampleSize, data)
	if err != nil {
		return err
	}

	return nil
}

// frameSource supplies RTPS DATA payloads from the demultiplexer.
type frameSource struct {
	backend *Backend
}

// ReadFrame returns the next RTPS payload for its writer GUID.
//
// The sequence is the RTPS DATA submessage number, zero when the queue
// predates sequence tracking. Plain vendor samples need it for gap
// NACKs; framed takes ignore it in favor of the frame header.
func (s *frameSource) ReadFrame(ctx context.Context) (WriterGUID, uint64, []byte, error) {
	var empty WriterGUID

	err := ctx.Err()
	if err != nil {
		return empty, 0, nil, fmt.Errorf("dds: frame source context: %w", err)
	}

	s.backend.mu.RLock()
	ch := s.backend.dataCh
	done := s.backend.done
	s.backend.mu.RUnlock()

	if ch == nil {
		return empty, 0, nil, fmt.Errorf("dds: frame source without transport: %w", ErrDataPathNotWired)
	}

	if done == nil {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			return empty, 0, nil, fmt.Errorf("dds: frame source context: %w", err)
		case item := <-ch:
			return item.guid, item.seq, item.payload, nil
		}
	}

	select {
	case <-ctx.Done():
		err := ctx.Err()
		return empty, 0, nil, fmt.Errorf("dds: frame source context: %w", err)
	case <-done:
		return empty, 0, nil, fmt.Errorf("dds: frame source stopped: %w", dataplane.ErrBackendClosed)
	case item := <-ch:
		return item.guid, item.seq, item.payload, nil
	}
}

// publisherGUID returns the writer GUID under lock.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) publisherGUID() WriterGUID {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.pubGUID
}

// snapshotRoutes returns a copy of discovered unicast ports.
//
// It self-locks with RLock and returns a fresh slice on each call. The
// copy protects the internal routes map, matching the VisiblePeers copy
// rule: callers own the returned slice and must not retain internal
// storage. Ports from all peers flatten into one deduped slice so SEDP
// and DATA fan out to both metatraffic and default unicast.
func (b *Backend) snapshotRoutes() []int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return flattenRoutes(b.routes)
}

// snapshotRoutesByPrefix returns a copy of the routes map keyed by
// participant prefix.
//
// It self-locks with RLock and copies every port list, so callers
// own the result outright. The SPDP sender needs the prefix each
// port belongs to: route copies seal per recipient only toward
// authenticated peers.
func (b *Backend) snapshotRoutesByPrefix() map[GUIDPrefix][]int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	out := make(map[GUIDPrefix][]int, len(b.routes))

	for prefix, ports := range b.routes {
		out[prefix] = append([]int(nil), ports...)
	}

	return out
}

// snapshotRoutesAndUnicast returns routes plus unicast under one lock.
//
// It self-locks with RLock and is safe for concurrent use. Returning
// both together avoids a TOCTOU gap between separate snapshots.
func (b *Backend) snapshotRoutesAndUnicast() ([]int, *rtps.UnicastConn) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return flattenRoutes(b.routes), b.uni
}

// flattenRoutes flattens per peer port lists into one deduped slice.
//
// It is a pure helper with no locking; callers pass the routes map while
// holding b.mu. First sight order wins and duplicates collapse so each UDP
// port is probed once.
func flattenRoutes(routes map[GUIDPrefix][]int) []int {
	seen := make(map[int]struct{})
	ports := make([]int, 0, len(routes)*2)

	for _, list := range routes {
		for _, port := range list {
			_, ok := seen[port]
			if ok {
				continue
			}

			seen[port] = struct{}{}
			ports = append(ports, port)
		}
	}

	return ports
}

// snapshotUnicast returns the unicast connection under lock.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotUnicast() *rtps.UnicastConn {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.uni
}

// isLoopbackHost reports whether host names loopback.
func isLoopbackHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return true
	}
	if trimmed == "localhost" {
		return true
	}
	parsed := net.ParseIP(trimmed)
	if parsed != nil {
		return parsed.IsLoopback()
	}
	return false
}

// normalizePeerHost trims and validates one unicast host.
//
// It returns empty for loopback, empty, or non-IP input so the backend
// stays loopback only unless a remote IP is configured or observed.
func normalizePeerHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if isLoopbackHost(trimmed) {
		return ""
	}
	parsed := net.ParseIP(trimmed)
	if parsed != nil {
		return trimmed
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ""
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if isLoopbackHost(host) {
		return ""
	}
	if net.ParseIP(host) == nil {
		return ""
	}
	return host
}

// configuredPeerHosts returns the sorted unique operator-configured
// unicast hosts from cfg: the primary peer plus every additional
// PeerAddresses entry, each normalized so loopback and invalid hosts
// drop out. The list caps at maxPeerHosts in primary-first order so
// construction seeding matches the learned-host cap. Hosts past the
// cap drop with one Warn naming the dropped count instead of
// silently truncating.
// isConfiguredPeerHost reports whether host is an
// operator-configured initial peer (see legacyPeerHosts).
// Configured hosts are exempt from TTL expiry and oldest-host
// eviction because they are configuration, not learned state.
func (b *Backend) isConfiguredPeerHost(host string) bool {
	return slices.Contains(b.legacyPeerHosts, host)
}

func configuredPeerHosts(cfg PeerConfig) []string {
	raw := make([]string, 0, len(cfg.PeerAddresses)+1)
	raw = append(raw, cfg.PeerAddress)
	raw = append(raw, cfg.PeerAddresses...)
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	dropped := 0
	for _, entry := range raw {
		host := normalizePeerHost(entry)
		if host == "" {
			continue
		}
		_, dup := seen[host]
		if dup {
			continue
		}
		seen[host] = struct{}{}
		if len(out) >= maxPeerHosts {
			dropped++
			continue
		}
		out = append(out, host)
	}
	if dropped > 0 {
		log.Printf("dds: warn: configured peer hosts truncated at %d, dropped %d host(s)", maxPeerHosts, dropped)
	}
	slices.Sort(out)
	return out
}

// notePeerHost records one remote unicast host for fanout.
//
// It self-locks and is safe for concurrent use. Loopback and invalid
// hosts stay untracked so the default path sends loopback only.
//
// This is the legacy global binding (legacy SPDP/SEDP demux,
// parse-only acceptance), so secure mode skips it entirely: an
// unauthenticated parseable datagram must never plant a fanout
// host when a suite is enabled. Authenticated RTPS traffic binds
// per prefix through notePeerHostForPrefix instead. In tolerance
// mode entries carry a last-seen time: re-noting refreshes,
// expired entries prune, and a full table evicts the least
// recently seen host (never the operator-configured legacy host)
// rather than refusing newcomers forever.
func (b *Backend) notePeerHost(host string) {
	trimmed := normalizePeerHost(host)
	if trimmed == "" {
		return
	}
	if b.secureEnabled() {
		return
	}

	now := b.backendNow()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peerHosts == nil {
		b.peerHosts = make(map[string]time.Time)
	}
	_, exists := b.peerHosts[trimmed]
	if exists {
		b.peerHosts[trimmed] = now

		return
	}
	b.pruneExpiredPeerHostsLocked(now)
	if len(b.peerHosts) >= maxPeerHosts {
		b.evictOldestPeerHostLocked()
	}
	b.peerHosts[trimmed] = now
}

// pruneExpiredPeerHostsLocked drops learned hosts unseen past the
// TTL. The caller holds b.mu (write) and passes now so no clock
// read happens under the lock.
func (b *Backend) pruneExpiredPeerHostsLocked(now time.Time) {
	for host, lastSeen := range b.peerHosts {
		if b.isConfiguredPeerHost(host) {
			continue
		}

		if now.Sub(lastSeen) > peerHostTTL {
			delete(b.peerHosts, host)
		}
	}
}

// evictOldestPeerHostLocked drops the least recently seen learned
// host. The caller holds b.mu (write). Operator-configured hosts
// are exempt: they are configuration, not learned state.
func (b *Backend) evictOldestPeerHostLocked() {
	var oldest string

	var oldestAt time.Time

	found := false

	for host, lastSeen := range b.peerHosts {
		if b.isConfiguredPeerHost(host) {
			continue
		}

		if !found || lastSeen.Before(oldestAt) {
			oldest = host
			oldestAt = lastSeen
			found = true
		}
	}

	if found {
		delete(b.peerHosts, oldest)
	}
}

// snapshotPeerHosts returns extra unicast hosts for fanout.
//
// It self-locks and is safe for concurrent use. Expired learned
// hosts prune here so fanout never sends to a host unseen past
// the TTL even if no insert ever sweeps it.
func (b *Backend) snapshotPeerHosts() []string {
	now := b.backendNow()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpiredPeerHostsLocked(now)
	if len(b.peerHosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(b.peerHosts))
	for host := range b.peerHosts {
		out = append(out, host)
	}
	slices.Sort(out)
	return out
}

// notePeerHostForPrefix records one host bound to a participant prefix.
//
// It self-locks and is safe for concurrent use. Loopback and invalid
// hosts stay untracked, matching notePeerHost. Per-prefix entries cap
// at maxPeerHosts so one participant cannot grow the table alone.
func (b *Backend) notePeerHostForPrefix(prefix GUIDPrefix, host string) {
	trimmed := normalizePeerHost(host)
	if trimmed == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peerHostsByPrefix == nil {
		b.peerHostsByPrefix = make(map[GUIDPrefix]map[string]struct{})
	}
	bound := b.peerHostsByPrefix[prefix]
	if bound == nil {
		bound = make(map[string]struct{})
		b.peerHostsByPrefix[prefix] = bound
	}
	_, ok := bound[trimmed]
	if ok {
		return
	}
	if len(bound) >= maxPeerHosts {
		return
	}
	bound[trimmed] = struct{}{}
}

// snapshotPeerHostsForPrefix returns hosts bound to one participant prefix.
func (b *Backend) snapshotPeerHostsForPrefix(prefix GUIDPrefix) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	bound := b.peerHostsByPrefix[prefix]
	if len(bound) == 0 {
		return nil
	}
	out := make([]string, 0, len(bound))
	for host := range bound {
		out = append(out, host)
	}
	slices.Sort(out)
	return out
}

// noteAnnouncementHosts records hosts advertised in one accepted SPDP announcement.
//
// It lets multicast discovery teach unicast fanout: the announcement
// carries the peer LAN address, so later sends reach that host in
// addition to loopback. Hosts bind to the announcing participant
// prefix, and callers invoke this only for accepted alive
// announcements, so a denied announcement cannot poison fanout.
func (b *Backend) noteAnnouncementHosts(ann Announcement) {
	if !ann.Alive {
		return
	}
	for _, host := range ann.Hosts {
		b.notePeerHostForPrefix(ann.GUID.Prefix, host)
	}
}

// unicastSendHosts returns loopback plus learned hosts.
//
// It snapshots without holding the lock across sends.
func (b *Backend) unicastSendHosts() []string {
	extra := b.snapshotPeerHosts()
	out := make([]string, 0, len(extra)+1)
	out = append(out, loopbackHost)
	out = append(out, extra...)
	return out
}

// unicastSendHostsForPrefix returns loopback plus prefix-bound
// hosts for one participant, plus the operator-configured peer
// hosts only when that participant carries a hint or discovery
// endpoint (see isConfiguredFanoutPrefix).
//
// Guided sends use this so DATA, heartbeat, fragment, and SEDP
// traffic for ordinary participants fans out only to hosts that
// participant announced or sourced, plus loopback. Configured
// anchors exist so hint and discovery planes can bootstrap across
// netns without multicast; spraying them at every participant
// would send each guided datagram to the whole fleet. This node's
// own advertised host never appears: anchor seeds list every node
// including self. Learned-global hosts are deliberately excluded:
// they stay available to the unscoped fanout in unicastSendHosts,
// but one sender polluting the global table must never redirect
// another participant's guided traffic.
func (b *Backend) unicastSendHostsForPrefix(prefix GUIDPrefix) []string {
	b.mu.RLock()
	configured := b.legacyPeerHosts
	ownHost := b.ownHost
	b.mu.RUnlock()

	includeConfigured := len(configured) > 0 && b.isConfiguredFanoutPrefix(prefix)

	bound := b.snapshotPeerHostsForPrefix(prefix)
	out := make([]string, 0, len(bound)+len(configured)+1)
	out = append(out, loopbackHost)
	add := func(host string) {
		if host == "" {
			return
		}
		if ownHost != "" && host == ownHost {
			return
		}
		if slices.Contains(out, host) {
			return
		}
		out = append(out, host)
	}
	if includeConfigured {
		for _, host := range configured {
			add(host)
		}
	}
	for _, host := range bound {
		add(host)
	}
	return out
}

// isConfiguredFanoutPrefix reports whether participant prefix owns a
// local or remote endpoint on the hint or discovery topic.
//
// Local endpoints cover guided sends keyed by a local writer GUID
// (DATA, heartbeats, fragments); remote endpoints cover replies
// keyed by the remote participant. The SEDP snapshots clone and
// sort endpoints, so callers gate on a non-empty configured set
// first: data-plane backends carry no configured peers and skip
// the scan entirely.
func (b *Backend) isConfiguredFanoutPrefix(prefix GUIDPrefix) bool {
	b.mu.RLock()
	idx := b.sedp
	b.mu.RUnlock()
	if idx == nil {
		return false
	}
	for _, ep := range idx.LocalEndpoints() {
		if GUIDPrefix(ep.ID.Prefix) == prefix && isConfiguredFanoutTopic(ep.ROSTopic) {
			return true
		}
	}
	for _, ep := range idx.RemoteEndpoints() {
		if GUIDPrefix(ep.ID.Prefix) == prefix && isConfiguredFanoutTopic(ep.ROSTopic) {
			return true
		}
	}
	return false
}

// isConfiguredFanoutTopic reports whether one ROS topic is a daemon
// hint or discovery plane topic.
func isConfiguredFanoutTopic(topic string) bool {
	return topic == ConcordHintsTopic || topic == ConcordDiscoveryTopic
}

// sendToPorts unicasts bytes to each port on loopback plus peers.
//
// It is the single shared helper for SEDP and DATA unicast fanout.
// Context cancellation aborts with an error; other send failures are
// recorded as last and skipped so remaining targets still receive.
func (b *Backend) sendToPorts(ctx context.Context, uni *rtps.UnicastConn, ports []int, data []byte) (int, error) {
	return b.sendToPortsHosts(ctx, uni, b.unicastSendHosts(), ports, data)
}

// sendToPortsForPrefix unicasts bytes to one participant's bound hosts.
//
// Ports still come from the caller's route snapshot; hosts are the
// prefix-bound set so one participant's advertised host never receives
// another participant's traffic.
func (b *Backend) sendToPortsForPrefix(
	ctx context.Context,
	uni *rtps.UnicastConn,
	prefix GUIDPrefix,
	ports []int,
	data []byte,
) (int, error) {
	return b.sendToPortsHosts(ctx, uni, b.unicastSendHostsForPrefix(prefix), ports, data)
}

// wrapSRTPSForEgress seals one outbound datagram under SRTPS when RTPS protection demands it.
//
// This helper is the single egress decision point, called once per
// datagram at sendToPortsHosts, the funnel every unicast fanout
// (DATA, SEDP, fragments, heartbeats, ACKNACK repair, sealed SEC
// triples) passes through. Tolerance mode and RTPSProtection NONE
// return the datagram byte-identical, so the plain path is unchanged
// whenever whole-message protection is off. When RTPS protection is
// on (SIGN, ENCRYPT, or either origin variant), the datagram seals
// via secWrapSRTPSMessage under the local participant key with
// origin-bound AAD; missing keys, ambiguous keys, or unverified
// governance fail closed with an error instead of leaking plain, so
// callers drop the send loudly.
//
// Three exemptions stay plain by design. A datagram already carrying
// an SRTPS wrap returns unchanged, so a second choke pass can never
// double-wrap. A bootstrap SPDP alive (a datagram carrying SPDP
// writer DATA) also returns unchanged at this choke: first-contact
// discovery must stay plain until the handshake installs keys. The
// spdpSender owns the exception-aware split instead: its multicast
// and unicast probe copies stay plain bootstrap, while its unicast
// route copies to authenticated peers seal through
// wrapSRTPSForEgressMode with the bootstrap exemption disabled. A
// ParticipantGenericMessage datagram likewise stays plain: auth
// generics are the handshake bootstrap and must leave before any
// session key exists (mirroring plainGenericIngressAllowed), and
// volatile generics carry Kx-sealed payloads whose authentication
// is the protection while their sender must authenticate at ingress.
//
// Per-submessage SEC triples already inside the datagram stay sealed
// inside the SRTPS wrap when both protections are on: the receiver
// unwraps SRTPS first, then resolves the triples. Double protection
// is therefore safe and never skipped by the already-wrapped guard,
// which only recognizes an outermost SRTPS wrap.
func (b *Backend) wrapSRTPSForEgress(data []byte) ([]byte, error) {
	return b.wrapSRTPSForEgressMode(data, true)
}

// wrapSRTPSForEgressMode is wrapSRTPSForEgress with an explicit
// bootstrap SPDP exemption switch.
//
// The choke passes true. The spdpSender route branch passes false
// for copies addressed to authenticated peers, so a post-handshake
// SPDP refresh seals under SRTPS while first-contact copies stay
// plain.
func (b *Backend) wrapSRTPSForEgressMode(data []byte, bootstrapExempt bool) ([]byte, error) {
	b.mu.RLock()
	suite := b.secSuite
	store := b.cryptoStore
	local := b.local
	domain := b.domainID
	b.mu.RUnlock()

	if suite == nil || !suite.Enabled() {
		return data, nil
	}

	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return nil, fmt.Errorf("dds: srtps egress without verified participant governance: %w", err)
	}

	if pcfg.RTPSProtection == "" || pcfg.RTPSProtection == access.ProtectionNone {
		return data, nil
	}

	header, subs, err := rtps.DecodeMessage(data, nil)
	if err != nil {
		return nil, fmt.Errorf("dds: srtps egress undecodable datagram: %w", err)
	}

	if secIsSRTPSWrapped(subs) {
		return data, nil
	}

	if bootstrapExempt && (isBootstrapSPDPDatagram(subs) || isBootstrapGenericDatagram(subs)) {
		return data, nil
	}

	if store == nil {
		return nil, fmt.Errorf("dds: srtps egress without key store: %w", ErrSecuredTransformUnavailable)
	}

	return b.sealSRTPSDatagram(pcfg.RTPSProtection, header, local, store, data)
}

// sealSRTPSDatagram resolves the local participant key and seals one datagram.
//
// The wire kind follows secureKindForDataProtection over the RTPS
// protection kind and master key length, so SIGN variants seal GMAC
// and ENCRYPT variants seal GCM, origin variants included. Missing
// or ambiguous keys fail closed through lookupEgressMaster.
func (b *Backend) sealSRTPSDatagram(rtpsProtection string, header rtps.Header, local *LocalParticipant, store *crypto.KeyStore, data []byte) ([]byte, error) {
	origin := srtpsEgressOrigin(header, local)

	rec, keyID, rev, err := b.lookupEgressMaster(origin)
	if err != nil {
		return nil, err
	}

	err = noteRolloverHold(store, origin, keyID, rev)
	if err != nil {
		return nil, err
	}

	kind, err := secureKindForDataProtection(rtpsProtection, len(rec.SenderKey))
	if err != nil {
		return nil, err
	}

	session, suffix, err := store.AllocateSuffix(origin, keyID, rev)
	if err != nil {
		return nil, fmt.Errorf("dds: srtps egress allocate: %w", err)
	}

	keySize, err := secKindKeySize(kind)
	if err != nil {
		return nil, err
	}

	sessionKey, err := crypto.DeriveSessionKey(rec.SenderKey, rec.Salt, session, "SessionKey")
	if err != nil {
		return nil, fmt.Errorf("dds: srtps egress session key: %w", err)
	}

	if len(sessionKey) > keySize {
		sessionKey = sessionKey[:keySize]
	}

	if len(data) < rtps.HeaderSize {
		return nil, fmt.Errorf("dds: srtps egress short datagram: %w", ErrSecuredTransformUnavailable)
	}

	region, err := secWrapSRTPSMessage(kind, keyID, session, suffix, sessionKey, origin, data[rtps.HeaderSize:])
	if err != nil {
		return nil, err
	}

	out := append([]byte(nil), data[:rtps.HeaderSize]...)
	out = append(out, region...)

	return out, nil
}

// srtpsEgressOrigin returns the local participant GUID16 for SRTPS egress.
//
// A live local participant wins; without one (tests and topics bound
// before join) the header prefix plus the participant entity stands in.
func srtpsEgressOrigin(header rtps.Header, local *LocalParticipant) [16]byte {
	if local == nil {
		return participantOriginForHeader(header)
	}

	lg := local.GUID()

	var origin [16]byte
	copy(origin[:12], lg.Prefix[:])
	copy(origin[12:16], lg.EntityID[:])

	return origin
}

// isBootstrapSPDPDatagram reports whether subs carry SPDP writer DATA.
//
// It marks the first-contact discovery datagram that must stay plain
// at the SRTPS choke (see wrapSRTPSForEgress). Undecodable DATA subs
// do not count: only a decodable SPDP writer DATA exempts.
func isBootstrapSPDPDatagram(subs []rtps.RawSubmessage) bool {
	for _, sub := range subs {
		if sub.ID != rtps.SubmessageData {
			continue
		}

		decoded, ok := decodeDataOnce(sub)
		if ok && decoded.WriterID == rtps.EntitySPDPWriter {
			return true
		}
	}

	return false
}

// isBootstrapGenericDatagram reports whether subs carry
// ParticipantGenericMessage writer DATA.
//
// Auth-class generics are the handshake bootstrap: they must leave
// before any session key exists, so sealing them at the SRTPS choke
// would deadlock authentication under RTPS protection (mirroring
// the plainGenericIngressAllowed ingress exemption). Volatile
// generics carry Kx-sealed payloads and ride the same exemption;
// ingress still requires an authenticated sender for them.
// Undecodable DATA subs do not count: only a decodable generic
// writer DATA exempts.
func isBootstrapGenericDatagram(subs []rtps.RawSubmessage) bool {
	for _, sub := range subs {
		if sub.ID != rtps.SubmessageData {
			continue
		}

		decoded, ok := decodeDataOnce(sub)
		if ok && isParticipantGenericWriter(decoded.WriterID) {
			return true
		}
	}

	return false
}

// sendToPortsHosts unicasts bytes to each port on the given hosts.
//
// It is the single unicast fanout choke: every datagram passes
// wrapSRTPSForEgress here exactly once, so SRTPS engages uniformly
// for DATA, SEDP, fragment, heartbeat, and repair traffic when RTPS
// protection is on, and a wrap failure drops the send fail-closed
// instead of leaking plain bytes to any host.
func (b *Backend) sendToPortsHosts(
	ctx context.Context,
	uni *rtps.UnicastConn,
	hosts []string,
	ports []int,
	data []byte,
) (int, error) {
	wrapped, err := b.wrapSRTPSForEgress(data) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		return 0, err
	}
	data = wrapped

	sent := 0
	var last error
	for _, port := range ports {
		for _, host := range hosts {
			err := uni.SendTo(ctx, host, port, data)
			if err != nil {
				cerr := ctx.Err()
				if cerr != nil {
					return sent, fmt.Errorf("dds: send ports context: %w", cerr)
				}
				last = err
				continue
			}
			sent++
		}
	}
	return sent, last
}

// buildDataMessage wraps payload in one RTPS DATA datagram.
//
// The datagram carries one DATA submessage plus one HEARTBEAT so reliable
// readers such as CycloneDDS learn the sequence bounds and can deliver
// the sample. Without a heartbeat a single best-effort send from a
// reliable writer arrives as out-of-sync with no readers and is dropped.
// First comes from history when available, else 1, so evicted prefix is
// not claimed. Sequence encoding stays high word then low word per RTPS.
func (b *Backend) buildDataMessage(
	guid WriterGUID,
	payload []byte,
	seq uint64,
) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf("dds: send data without transport: %w", ErrDataPathNotWired)
	}

	first := b.repairHistoryFirst(guid)
	if first == 0 {
		first = FirstSequenceNumber
	}

	var prefix [12]byte

	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	var writerID rtps.EntityID

	copy(writerID[:], guid[12:16])

	data := rtps.Data{
		ReaderID:       rtps.EntityUnknown,
		WriterID:       writerID,
		SequenceNumber: seq,
		Payload:        payload,
	}

	raw, err := data.Submessage(true)
	if err != nil {
		return nil, fmt.Errorf("dds: send data submessage: %w", err)
	}

	heartbeat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writerID,
		FirstSequence: first,
		LastSequence:  seq,
		Count:         nextHeartbeatCount(),
	}

	hbBody := heartbeat.Encode(true)

	hbRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageHeartbeat,
		Flags: rtps.FlagLittleEndian,
		Body:  hbBody,
	}

	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{raw, hbRaw})
	if err != nil {
		return nil, fmt.Errorf("dds: send data encode: %w", err)
	}

	return msg, nil
}

// buildHeartbeatMessage wraps one HEARTBEAT in an RTPS datagram.
//
// It mirrors the trailing heartbeat that buildDataMessage appends after
// DATA so reliable readers complete samples instead of waiting for a
// heartbeat that never comes. First and Last both name seq: the heartbeat
// advertises exactly the sample just sent as available. Per 10.5.3.1,
// protected liveliness seals the heartbeat via sealSubsForWriter
// instead of sending it plain; sealing failures (no keys, unverified
// governance, unknown writer topic) deny fail-closed so liveliness
// never leaks plain.
func (b *Backend) buildHeartbeatMessage(guid WriterGUID, seq uint64) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf("dds: send heartbeat without transport: %w", ErrDataPathNotWired)
	}

	var prefix [12]byte
	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	var writerID rtps.EntityID
	copy(writerID[:], guid[12:16])

	heartbeat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writerID,
		FirstSequence: seq,
		LastSequence:  seq,
		Count:         nextHeartbeatCount(),
	}

	hbBody := heartbeat.Encode(true)

	hbRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageHeartbeat,
		Flags: rtps.FlagLittleEndian,
		Body:  hbBody,
	}

	subs, err := b.sealSubsForWriter(guid, []rtps.RawSubmessage{hbRaw})
	if err != nil {
		return nil, fmt.Errorf("dds: send heartbeat seal: %w", err)
	}

	msg, err := rtps.EncodeMessage(header, subs)
	if err != nil {
		return nil, fmt.Errorf("dds: send heartbeat encode: %w", err)
	}

	return msg, nil
}

// buildFragMessage wraps one fragment in one RTPS DATA_FRAG datagram.
//
//nolint:unparam // total documents the fragment run for callers though the wire derives from sample size
func (b *Backend) buildFragMessage(guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, fragData []byte) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf("dds: send frag without transport: %w", ErrDataPathNotWired)
	}

	var prefix [12]byte
	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	var writerID rtps.EntityID
	copy(writerID[:], guid[12:16])

	body := encodeFragBody(rtps.EntityUnknown, writerID, seq, fragNum, fragmentSize, sampleSize, fragData)

	raw := rtps.RawSubmessage{
		ID:    rtps.SubmessageDataFrag,
		Flags: rtps.FlagLittleEndian,
		Body:  body,
	}

	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{raw})
	if err != nil {
		return nil, fmt.Errorf("dds: send frag encode: %w", err)
	}

	return msg, nil
}

// claimSeqLocked claims the next sequence for one writer under lock.
//
// The caller must hold b.mu for write. It returns the sequence to use and
// advances tracking past it, failing with ErrSequenceOverflow instead of
// wrapping to 1. The op names the caller for error prefixes.
func (b *Backend) claimSeqLocked(guid WriterGUID, op string) (uint64, error) {
	if b.rtpsSeqByWriter == nil {
		b.rtpsSeqByWriter = make(map[WriterGUID]uint64)
	}
	seq, ok := b.rtpsSeqByWriter[guid]
	if !ok {
		seq = FirstSequenceNumber
	} else if seq == 0 {
		return 0, fmt.Errorf("dds: %s sequence overflow: %w", op, ErrSequenceOverflow)
	}
	if seq == ^uint64(0) {
		b.rtpsSeqByWriter[guid] = 0
		if b.rtpsSeq != ^uint64(0) && b.rtpsSeq != 0 {
			b.rtpsSeq++
		}
		return seq, nil
	}
	if b.rtpsSeq == ^uint64(0) || b.rtpsSeq == 0 {
		return 0, fmt.Errorf("dds: %s global sequence overflow: %w", op, ErrSequenceOverflow)
	}
	b.rtpsSeqByWriter[guid] = seq + 1
	b.rtpsSeq++
	return seq, nil
}

// nextRTPSSeqFor claims the next RTPS DATA sequence for one writer.
//
// Each DDS writer needs its own contiguous sequence starting at 1.
// Sharing one global counter across writers leaves per-writer gaps that
// reliable ROS readers NACK while waiting, so mixed service callers
// stall. The map keeps contiguity per writer; rtpsSeq still counts
// total publishes for observability and unit-test compat. Claiming past
// MaxUint64 fails with ErrSequenceOverflow instead of wrapping to 1.
func (b *Backend) nextRTPSSeqFor(guid WriterGUID) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	seq, err := b.claimSeqLocked(guid, "rtps")
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// rollbackSeqFor releases one claimed sequence after a failed send.
//
// It restores the per-writer next and the global count only when no other
// publish has advanced past the failed seq, so a failed send may be retried
// with the same sequence and the only-on-success contract holds for the
// single-flight case. Concurrent successes keep their gaps instead of
// corrupting the counter. Claiming at MaxUint64 leaves the global at Max
// because nothing advances past the ceiling, so rollback restores the
// per-writer next without decrementing the global.
func (b *Backend) rollbackSeqFor(guid WriterGUID, seq uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if seq == ^uint64(0) {
		if b.rtpsSeqByWriter[guid] == 0 {
			b.rtpsSeqByWriter[guid] = seq
		}

		return
	}

	if b.rtpsSeqByWriter[guid] == seq+1 {
		b.rtpsSeqByWriter[guid] = seq
		if b.rtpsSeq != 0 && b.rtpsSeq != FirstSequenceNumber {
			b.rtpsSeq--
		}
	}
}

// sendData embeds payload in RTPS DATA and unicasts to each port.
//
// It stores the payload in history only after at least one route accepts
// the datagram, so failed sends consume no history and may be retried with
// the same sequence via rollbackSeqFor.
func (b *Backend) sendData(
	ctx context.Context,
	guid WriterGUID,
	payload []byte,
	ports []int,
) error {
	uni := b.snapshotUnicast()

	if uni == nil {
		return fmt.Errorf("dds: send data without transport: %w", ErrDataPathNotWired)
	}

	seq, err := b.nextRTPSSeqFor(guid)
	if err != nil {
		return err
	}

	msg, err := b.buildDataMessage(guid, payload, seq)
	if err != nil {
		b.rollbackSeqFor(guid, seq)

		return err
	}

	sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(guid), ports, msg)
	if sent > 0 {
		b.mu.RLock()
		history := b.repairHistory
		b.mu.RUnlock()

		if history != nil {
			history.store(guid, seq, payload)
		}

		return nil
	}

	b.rollbackSeqFor(guid, seq)

	if last != nil {
		closed := b.isClosed()
		if errors.Is(last, rtps.ErrClosed) || closed {
			return fmt.Errorf("dds: send data after close: %w", dataplane.ErrBackendClosed)
		}

		return fmt.Errorf("dds: send data: %w", last)
	}

	return fmt.Errorf("dds: send data without route: %w", ErrNoRoute)
}

// WriteFrag accepts one fragment for the given writer GUID and seq.
//
// It uses the Publisher seq as the single sequence domain: the seq names
// the DATA_FRAG sample, the reassembled repair history, and the terminal
// heartbeat under one value. It records the Publisher seq in the per-writer
// RTPS tracking so later plain sends stay contiguous, stores the reassembled
// sample in repair history when the last fragment completes, and sends the
// terminal heartbeat matching sendData and sendPlainFrags. Fragments send
// immediately in emission order; history and heartbeat happen once the
// sample is complete. Claiming past MaxUint64 fails with ErrSequenceOverflow.
func (b *Backend) WriteFrag(ctx context.Context, guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: frag sink context: %w", err)
	}

	ports, uni, msg, err := b.prepareFragMessage(ctx, guid, seq, fragNum, total, fragmentSize, sampleSize, data)
	if err != nil {
		return err
	}

	err = reportFragSend(ctx, b, uni, writerPrefixOf(guid), ports, msg)
	if err != nil {
		if fragNum == 1 {
			b.rollbackFragSeqUse(guid, seq)
		}

		return err
	}

	b.accumulateFragSend(guid, seq, fragNum, total, fragmentSize, sampleSize, data)

	if fragNum == total {
		return b.sendFragTerminalHeartbeat(ctx, uni, ports, guid, seq)
	}

	return nil
}

// prepareFragMessage validates one fragment and builds its wire message.
//
// It claims the Publisher seq on first fragments and rolls back on route,
// transport, or build failures so failed sends may be retried with the same
// sequence. It returns routes, unicast, and the encoded message for sending.
func (b *Backend) prepareFragMessage(ctx context.Context, guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) ([]int, *rtps.UnicastConn, []byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dds: frag sink context: %w", err)
	}

	err = b.validateWriteFrag(guid, seq, fragNum, total, fragmentSize, sampleSize, data)
	if err != nil {
		return nil, nil, nil, err
	}

	if fragNum == 1 {
		err = b.recordFragSeqUse(guid, seq)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	ports := b.snapshotRoutes()
	if len(ports) == 0 {
		if fragNum == 1 {
			b.rollbackFragSeqUse(guid, seq)
		}

		return nil, nil, nil, fmt.Errorf("dds: frag sink without route: %w", ErrNoRoute)
	}

	uni := b.snapshotUnicast()
	if uni == nil {
		if fragNum == 1 {
			b.rollbackFragSeqUse(guid, seq)
		}

		return nil, nil, nil, fmt.Errorf("dds: frag sink without transport: %w", ErrDataPathNotWired)
	}

	msg, err := b.buildFragMessage(guid, seq, fragNum, total, fragmentSize, sampleSize, data)
	if err != nil {
		if fragNum == 1 {
			b.rollbackFragSeqUse(guid, seq)
		}

		return nil, nil, nil, err
	}

	return ports, uni, msg, nil
}

// recordFragSeqUse records one Publisher seq as the single RTPS seq.
//
// It advances the per-writer tracking past seq and bumps the global count
// so later plain sends stay contiguous with fragmented samples. A seq of
// MaxUint64 marks overflow for the next claim; a stored overflow marker
// fails with ErrSequenceOverflow instead of wrapping to 1.
func (b *Backend) recordFragSeqUse(guid WriterGUID, seq uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rtpsSeqByWriter == nil {
		b.rtpsSeqByWriter = make(map[WriterGUID]uint64)
	}
	stored, ok := b.rtpsSeqByWriter[guid]
	if ok && stored == 0 {
		return fmt.Errorf("dds: frag seq overflow: %w", ErrSequenceOverflow)
	}
	if b.rtpsSeq == 0 {
		return fmt.Errorf("dds: frag global sequence overflow: %w", ErrSequenceOverflow)
	}
	if seq == ^uint64(0) {
		b.rtpsSeqByWriter[guid] = 0
		if b.rtpsSeq == ^uint64(0) {
			b.rtpsSeq = 0
		} else {
			b.rtpsSeq++
		}
		return nil
	}
	if b.rtpsSeq == ^uint64(0) {
		return fmt.Errorf("dds: frag global sequence overflow: %w", ErrSequenceOverflow)
	}
	want := seq + 1
	if !ok || stored < want {
		b.rtpsSeqByWriter[guid] = want
	}
	b.rtpsSeq++
	return nil
}

// rollbackFragSeqUse releases one recorded Publisher seq after a failed first fragment.
//
// It shares rollbackSeqFor so the two paths stay identical; a failed first
// fragment may be retried with the same sequence.
func (b *Backend) rollbackFragSeqUse(guid WriterGUID, seq uint64) {
	b.rollbackSeqFor(guid, seq)
}

// sendFragTerminalHeartbeat stores the completed frag run in repair history
// and sends its terminal heartbeat. It returns nil only when at least one
// route accepted the heartbeat.
func (b *Backend) sendFragTerminalHeartbeat(ctx context.Context, uni *rtps.UnicastConn, ports []int, guid WriterGUID, seq uint64) error {
	b.storeFragSendHistory(guid, seq)
	hb, herr := b.buildHeartbeatMessage(guid, seq) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if herr != nil {
		return herr
	}
	sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(guid), ports, hb)
	if sent > 0 {
		return nil
	}
	if last != nil {
		closed := b.isClosed()
		if errors.Is(last, rtps.ErrClosed) || closed {
			return fmt.Errorf("dds: send frag heartbeat after close: %w", dataplane.ErrBackendClosed)
		}
		return fmt.Errorf("dds: send frag heartbeat: %w", last)
	}
	return fmt.Errorf("dds: send frag heartbeat without route: %w", ErrNoRoute)
}

// accumulateFragSend buffers one outbound fragment for later history store.
//
// It copies the fragment bytes so the caller may reuse the input. The
// caller must hold no lock; this self-locks. The table is bounded by
// fragSendMaxEntries plus fragMaxBytes with a fragSendTimeout sweep
// mirroring the inbound reassembler: expired entries drop loudly and a full
// table evicts the oldest entry loudly instead of growing without limit.
// The entry timestamp comes from the backend clock so fake-clock tests
// control sweep; pacing timers elsewhere keep wall-clock intentionally.
func (b *Backend) accumulateFragSend(guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) {
	b.accumulateFragSendAt(guid, seq, fragNum, total, fragmentSize, sampleSize, data, b.backendNow())
}

// accumulateFragSendAt buffers one fragment with an explicit now.
//
// It shares the bounded-table rules used by accumulateFragSend so tests
// pin timeout sweep with a fake clock without touching wall-clock.
func (b *Backend) accumulateFragSendAt(guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte, now time.Time) {
	b.mu.Lock()

	if b.fragSend == nil {
		b.fragSend = make(map[fragKey]*fragSendEntry)
	}
	expired := b.sweepFragSendLocked(now)
	key := fragKey{guid: guid, seq: seq}
	entry, ok := b.fragSend[key]
	var evictedOldest fragKey
	evictedOldestOk := false
	var evictedBytes []fragKey
	if !ok {
		evictedOldest, evictedOldestOk, evictedBytes = b.makeRoomForFragSendLocked(sampleSize)
		entry = &fragSendEntry{
			sampleSize:   sampleSize,
			fragmentSize: fragmentSize,
			total:        total,
			buf:          make([]byte, sampleSize),
			received:     make([]bool, total),
			firstSeen:    now,
		}
		b.fragSend[key] = entry
	}
	bufferFragSendEntry(entry, fragNum, total, fragmentSize, sampleSize, data)
	b.mu.Unlock()

	logFragSendEvictions(expired, evictedOldest, evictedOldestOk)
	for _, evicted := range evictedBytes {
		log.Printf("dds: frag send bytes evict guid=%x seq=%d", evicted.guid, evicted.seq)
	}
}

// makeRoomForFragSendLocked evicts entries to fit one new sample.
//
// The caller must hold b.mu for write. It first evicts for entry count,
// then for byte budget, returning evicted keys for loud logging after unlock.
func (b *Backend) makeRoomForFragSendLocked(sampleSize uint32) (fragKey, bool, []fragKey) {
	var evictedOldest fragKey
	evictedOldestOk := false
	if len(b.fragSend) >= fragSendMaxEntries {
		evictedOldest, evictedOldestOk = b.evictOldestFragSendLocked()
	}
	var evictedBytes []fragKey
	for b.fragSendBytesLocked()+uint64(sampleSize) > fragMaxBytes && len(b.fragSend) > 0 {
		oldest, hasOldest := b.evictOldestFragSendLocked()
		if !hasOldest {
			break
		}
		evictedBytes = append(evictedBytes, oldest)
	}

	return evictedOldest, evictedOldestOk, evictedBytes
}

// bufferFragSendEntry copies one fragment into its entry when geometry matches.
//
// It checks total, sizes, bounds, and duplicates without growing the table,
// so mismatched or duplicate fragments drop silently while valid ones buffer.
func bufferFragSendEntry(entry *fragSendEntry, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) {
	if entry.total != total || entry.sampleSize != sampleSize || entry.fragmentSize != fragmentSize {
		return
	}
	idx := fragNum - 1
	if uint64(idx) >= uint64(len(entry.received)) || entry.received[idx] {
		return
	}
	off := uint64(fragNum-1) * uint64(fragmentSize)
	want := uint64(fragmentSize)
	if fragNum == total {
		rem := uint64(sampleSize) - uint64(total-1)*uint64(fragmentSize)
		want = rem
	}
	if off+want > uint64(len(entry.buf)) || want != uint64(len(data)) {
		return
	}
	copy(entry.buf[off:off+want], data)
	entry.received[idx] = true
	entry.count++
}

// logFragSendEvictions logs expired plus full-table evictions after unlock.
//
// It runs without the backend lock so high-volume eviction logging never
// blocks discovery or the data path.
func logFragSendEvictions(expired []fragKey, oldest fragKey, hasOldest bool) {
	for _, evicted := range expired {
		log.Printf("dds: frag send timeout evict guid=%x seq=%d", evicted.guid, evicted.seq)
	}
	if hasOldest {
		log.Printf("dds: frag send table full evict guid=%x seq=%d", oldest.guid, oldest.seq)
	}
}

// sweepFragSendLocked deletes expired outbound entries and counts loudly.
//
// The caller must hold b.mu for write. It returns timed-out keys for the
// caller to log after unlock so logging never holds the backend lock.
// Expired entries bump demuxErrors under lock; logging happens after unlock.
func (b *Backend) sweepFragSendLocked(now time.Time) []fragKey {
	var expired []fragKey
	for key, entry := range b.fragSend {
		if entry == nil {
			delete(b.fragSend, key)
			continue
		}
		if now.Sub(entry.firstSeen) < fragSendTimeout {
			continue
		}
		delete(b.fragSend, key)
		b.demuxErrors++
		expired = append(expired, key)
	}
	return expired
}

// fragSendBytesLocked returns total buffered outbound fragment bytes.
//
// The caller must hold b.mu.
func (b *Backend) fragSendBytesLocked() uint64 {
	var total uint64
	for _, entry := range b.fragSend {
		if entry != nil {
			total += uint64(entry.sampleSize)
		}
	}

	return total
}

// evictOldestFragSendLocked drops the oldest outbound entry loudly.
//
// The caller must hold b.mu for write and must have swept timeouts first.
// It bounds the table at fragSendMaxEntries when many writers interleave.
// It returns the evicted key for the caller to log after unlock so logging
// never holds the backend lock.
func (b *Backend) evictOldestFragSendLocked() (fragKey, bool) {
	var (
		oldestKey fragKey
		oldest    time.Time
		first     = true
	)
	for key, entry := range b.fragSend {
		var t time.Time
		if entry != nil {
			t = entry.firstSeen
		}
		if first || t.Before(oldest) {
			oldestKey, oldest, first = key, t, false
		}
	}
	if first {
		return fragKey{}, false
	}
	delete(b.fragSend, oldestKey)
	b.demuxErrors++
	return oldestKey, true
}

// storeFragSendHistory stores one completed outbound sample in history.
//
// It self-locks and is safe for concurrent use. Incomplete samples store
// nothing; complete samples store an owned copy and drop the buffer entry.
func (b *Backend) storeFragSendHistory(guid WriterGUID, seq uint64) {
	b.mu.Lock()
	entry, ok := b.fragSend[fragKey{guid: guid, seq: seq}]
	if ok && entry != nil && entry.count == entry.total {
		cp := append([]byte(nil), entry.buf...)
		history := b.repairHistory
		delete(b.fragSend, fragKey{guid: guid, seq: seq})
		b.mu.Unlock()
		if history != nil {
			history.store(guid, seq, cp)
		}
		return
	}
	b.mu.Unlock()
}

// validateWriteFrag checks one fragment request without sending.
func (b *Backend) validateWriteFrag(guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) error {
	if seq == 0 {
		return fmt.Errorf("dds: frag sink sequence 0: %w", ErrInvalidFrame)
	}
	if guid != b.publisherGUID() {
		return fmt.Errorf("dds: frag sink unknown writer: %w", ErrInvalidFrame)
	}
	wantTotal, err := checkFragBounds(sampleSize, fragmentSize)
	if err != nil {
		return err
	}
	if wantTotal != total {
		return fmt.Errorf("dds: frag sink total %d mismatch want %d: %w", total, wantTotal, ErrInvalidFrame)
	}
	if fragNum == 0 || fragNum > total {
		return fmt.Errorf("dds: frag sink frag %d out of %d: %w", fragNum, total, ErrInvalidFrame)
	}
	if len(data) == 0 {
		return fmt.Errorf("dds: frag sink empty data: %w", ErrInvalidFrame)
	}
	wantLen := uint64(fragmentSize)
	if fragNum == total {
		rem := uint64(sampleSize) - uint64(total-1)*uint64(fragmentSize)
		wantLen = rem
	}
	if uint64(len(data)) != wantLen {
		return fmt.Errorf("dds: frag sink data %d want %d: %w", len(data), wantLen, ErrInvalidFrame)
	}
	return nil
}

// reportFragSend sends one fragment message and maps send failures.
func reportFragSend(ctx context.Context, b *Backend, uni *rtps.UnicastConn, prefix GUIDPrefix, ports []int, msg []byte) error {
	sent, last := b.sendToPortsForPrefix(ctx, uni, prefix, ports, msg)
	if sent > 0 {
		return nil
	}
	if last != nil {
		closed := b.isClosed()
		if errors.Is(last, rtps.ErrClosed) || closed {
			return fmt.Errorf("dds: send frag after close: %w", dataplane.ErrBackendClosed)
		}
		return fmt.Errorf("dds: send frag: %w", last)
	}
	return fmt.Errorf("dds: send frag without route: %w", ErrNoRoute)
}

// sendPlainFrags emits one large plain sample as ordered DATA_FRAG.
func (b *Backend) sendPlainFrags(ctx context.Context, guid WriterGUID, sample []byte, sampleSize uint32, fragmentSize uint16, total uint32, ports []int) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: send frag context: %w", err)
	}

	if len(ports) == 0 {
		return fmt.Errorf("dds: send frag without route: %w", ErrNoRoute)
	}

	uni := b.snapshotUnicast()
	if uni == nil {
		return fmt.Errorf("dds: send frag without transport: %w", ErrDataPathNotWired)
	}

	seq, err := b.claimPlainFragSeq(guid)
	if err != nil {
		return err
	}

	err = b.sendPlainFragRun(ctx, uni, ports, guid, seq, sample, sampleSize, fragmentSize, total)
	if err != nil {
		b.rollbackSeqFor(guid, seq)

		return err
	}

	b.commitPlainFragSeq(guid, seq)

	err = b.sendPlainFragHeartbeat(ctx, uni, ports, guid, seq)
	if err != nil {
		b.rollbackSeqFor(guid, seq)

		return err
	}

	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	if history != nil {
		history.store(guid, seq, sample)
	}

	return nil
}

// claimPlainFragSeq claims the next DATA sequence for one writer.
//
// It mirrors nextRTPSSeqFor for the plain frag path and fails with
// ErrSequenceOverflow instead of wrapping to 1.
func (b *Backend) claimPlainFragSeq(guid WriterGUID) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	seq, err := b.claimSeqLocked(guid, "plain frag")
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// commitPlainFragSeq keeps compatibility after a successful run.
func (b *Backend) commitPlainFragSeq(_ WriterGUID, _ uint64) {
}

// fragSendPace spaces DATA_FRAG datagrams within one sample run so a
// large sample does not hit the peer as one back-to-back burst. Bursts
// overflow the peer socket buffer under scheduling jitter and every
// dropped fragment stalls its sample until repair; pacing costs a fraction
// of a millisecond per fragment against millisecond-scale samples.
const fragSendPace = 200 * time.Microsecond

// paceFragSend waits one frag pace unless the context ends.
func paceFragSend(timer *time.Timer, ctx context.Context) bool {
	timer.Reset(fragSendPace)
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// sendPlainFragRun emits each DATA_FRAG in order.
func (b *Backend) sendPlainFragRun(ctx context.Context, uni *rtps.UnicastConn, ports []int, guid WriterGUID, seq uint64, sample []byte, sampleSize uint32, fragmentSize uint16, total uint32) error {
	timer := time.NewTimer(fragSendPace)
	defer timer.Stop()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("dds: send frag context: %w", err)
		}
		fragData := fragSlice(sample, fragNum, total, fragmentSize)
		msg, err := b.buildFragMessage(guid, seq, fragNum, total, fragmentSize, sampleSize, fragData)
		if err != nil {
			return err
		}
		err = reportFragSend(ctx, b, uni, writerPrefixOf(guid), ports, msg)
		if err != nil {
			return err
		}
		if fragNum < total && !paceFragSend(timer, ctx) {
			return fmt.Errorf("dds: send frag pacing ended: %w", ctx.Err())
		}
	}
	return nil
}

// sendPlainFragHeartbeat emits the terminal heartbeat for one sample.
func (b *Backend) sendPlainFragHeartbeat(ctx context.Context, uni *rtps.UnicastConn, ports []int, guid WriterGUID, seq uint64) error {
	hb, err := b.buildHeartbeatMessage(guid, seq) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		return err
	}
	sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(guid), ports, hb)
	if sent > 0 {
		return nil
	}
	if last != nil {
		closed := b.isClosed()
		if errors.Is(last, rtps.ErrClosed) || closed {
			return fmt.Errorf("dds: send frag heartbeat after close: %w", dataplane.ErrBackendClosed)
		}
		return fmt.Errorf("dds: send frag heartbeat: %w", last)
	}
	return fmt.Errorf("dds: send frag heartbeat without route: %w", ErrNoRoute)
}

// logLoopError logs a loop exit unless it was caused by context cancel or Close.
//
// It shares the error mapping used by all announce and listen loops so
// silent drops become visible logs without changing wire behavior.
func (b *Backend) logLoopError(ctx context.Context, err error, name string) {
	if err == nil {
		return
	}

	cerr := ctx.Err()
	if cerr != nil && errors.Is(err, cerr) {
		return
	}

	if b.isClosed() {
		return
	}

	log.Printf("dds: %s loop ended: %v", name, err)
}

// snapshotLocalInterval returns the local participant plus SPDP interval.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotLocalInterval() (*LocalParticipant, time.Duration) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.local, b.spdpInterval
}

// snapshotRemotesInterval returns the remote table plus SPDP interval.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotRemotesInterval() (*RemoteTable, time.Duration) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.remotes, b.spdpInterval
}

// snapshotSEDPIndex returns the SEDP index under lock.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotSEDPIndex() *SEDPIndex {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.sedp
}

// runSEDPLoop runs one SEDP listen loop with shared snapshot plus logging.
func (b *Backend) runSEDPLoop(ctx context.Context, name string, fn func(idx *SEDPIndex) error) {
	defer b.runWG.Done()

	idx := b.snapshotSEDPIndex()
	if idx == nil {
		return
	}

	err := fn(idx)
	b.logLoopError(ctx, err, name)
}

// spdpAnnounceLoop sends SPDP announces until the run context ends.
func (b *Backend) spdpAnnounceLoop(ctx context.Context) {
	defer b.runWG.Done()

	local, interval := b.snapshotLocalInterval()

	if local == nil {
		return
	}

	err := local.AnnounceLoop(ctx, &spdpSender{backend: b}, interval)
	b.logLoopError(ctx, err, "spdp announce")
}

// spdpListenLoop receives SPDP packets until the run context ends.
//
// It parses once per packet and reuses the result for route snooping plus
// the remote table so the packet is not parsed twice. Domain mismatches
// and self packets drop without updating either. Stale sequences are
// ignored via the single table gate. Expired table entries sweep on the
// announce interval.
func (b *Backend) spdpListenLoop(ctx context.Context) {
	defer b.runWG.Done()

	remotes, interval := b.snapshotRemotesInterval()
	if remotes == nil {
		return
	}
	if interval <= 0 {
		b.logLoopError(ctx, fmt.Errorf("dds: spdp listen sweep must be positive: %w", ErrInvalidFrame), "spdp listen")
		return
	}

	b.spdpSingleParseLoop(ctx, remotes, interval)
}

// spdpSingleParseLoop feeds one parsed announcement to routes plus table.
//
// The caller holds no lock; this snapshots the SPDP queue plus domain and
// local per iteration so Close teardown stays consistent. Each datagram
// parses once via ParseAnnouncement and the result updates both routes and
// the table without a second parse. Malformed packets count loudly and are
// ignored. Table sweep runs when the interval elapses sharing one clock
// reading for update plus sweep.
func (b *Backend) spdpSingleParseLoop(ctx context.Context, remotes *RemoteTable, sweep time.Duration) {
	lastSweep := b.backendNow()

	for {
		err := ctx.Err()
		if err != nil {
			b.logLoopError(ctx, err, "spdp listen")
			return
		}

		ch, domain, local := b.snapshotSPDP()
		if ch == nil {
			return
		}

		child, cancel := context.WithTimeout(ctx, sweep)
		data, err := b.receiveSpdpBytes(child, ch)
		cancel()

		now := b.backendNow()

		if err == nil {
			b.handleSpdpBytesOnce(data, domain, local, now) //nolint:contextcheck // secure handshake bootstrap sends are timeout-bounded fire-and-forget without caller context
		} else if ctx.Err() != nil {
			b.logLoopError(ctx, ctx.Err(), "spdp listen")
			return
		}

		if now.Sub(lastSweep) >= sweep {
			remotes.Sweep(now)
			lastSweep = now
		}
	}
}

// receiveSpdpBytes blocks until one SPDP payload arrives or ctx ends.
func (b *Backend) receiveSpdpBytes(ctx context.Context, ch chan []byte) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("dds: spdp receive context: %w", ctx.Err())
	case data := <-ch:
		return data, nil
	}
}

// handleSpdpBytesOnce parses once and updates routes plus table atomically.
//
// Domain mismatches and self packets drop without updating either. Parse
// failures count loudly. Route install and RemoteTable sequence advance
// hold b.mu plus the table lock together: the stale check, the route
// write, and the table advance happen under one critical section so a
// reordered announce cannot reinstall a route the table rejected. Stale
// sequences never install routes. A same-sequence alive refreshes only
// the route lease, keeping its narrow lease-only window explicitly.
func (b *Backend) handleSpdpBytesOnce(data []byte, domain uint32, local *LocalParticipant, now time.Time) {
	ann, err := ParseAnnouncement(data)
	if err != nil {
		b.bumpDemuxError()
		return
	}

	if ann.DomainID != domain {
		return
	}

	if local != nil && ann.GUID.Prefix == local.GUID().Prefix {
		return
	}

	if now.IsZero() {
		return
	}

	ports, truncated := filterAnnouncementPorts(ann)

	if b.storeAnnouncementWithTableAdvancewir10(ann, ports, now) {
		b.noteAnnouncementHosts(ann)
	}

	if truncated {
		b.bumpDemuxError()
		log.Printf("dds: spdp routes truncated to %d for %x", maxRoutesPerPrefix, ann.GUID.Prefix)
	}
}

// storeAdvanceNoTableLocked installs routes without advancing a table.
//
// Caller holds b.mu; this helper never unlocks. It reports the evict
// prefix and whether the caller must evict after unlock.
func (b *Backend) storeAdvanceNoTableLocked(ann Announcement, ports []int, expiry time.Time) (GUIDPrefix, bool) {
	if !ann.Alive {
		delete(b.routes, ann.GUID.Prefix)
		delete(b.routeExpiry, ann.GUID.Prefix)
		return ann.GUID.Prefix, true
	}
	if len(ann.Ports) != 0 && len(ports) != 0 {
		b.routes[ann.GUID.Prefix] = ports
		b.routeExpiry[ann.GUID.Prefix] = expiry
	}
	return GUIDPrefix{}, false
}

// storeAdvanceDisposeLocked disposes one announcement and reports notify args.
//
// Caller holds b.mu plus the table lock; this helper releases both on
// every path. It reports whether the dispose advanced the table.
func (b *Backend) storeAdvanceDisposeLocked(remotes *RemoteTable, ann Announcement, now time.Time) (GUIDPrefix, bool) {
	changed, gen, hook, herr := remotes.handleDisposeLocked(ann, now)
	if herr != nil {
		remotes.mu.Unlock()
		b.mu.Unlock()
		return GUIDPrefix{}, false
	}
	delete(b.routes, ann.GUID.Prefix)
	delete(b.routeExpiry, ann.GUID.Prefix)
	prefix := ann.GUID.Prefix
	remotes.mu.Unlock()
	b.mu.Unlock()
	notifyChange(changed, gen, hook)
	return prefix, true
}

// storeAdvanceAliveLocked advances one alive announcement and writes routes.
//
// Caller holds b.mu plus the table lock; this helper releases both and
// notifies. Stale sequences install nothing beyond the table decision. A
// cap-dropped new install also reports unchanged but holds no entry, so it
// must not masquerade as a same-sequence refresh: no route or route expiry
// is written for it. It reports acceptance plus whether the table
// installed or updated the entry at a strictly newer sequence (the
// handleAliveLocked changed result with no error): same-sequence lease
// refreshes and stale rejects report installed false, and callers gate
// the secure handshake renotify on installed so replayed or crafted
// same-or-older-sequence announces never move driver locators.
func (b *Backend) storeAdvanceAliveLocked(remotes *RemoteTable, ann Announcement, ports []int, expiry time.Time) (bool, bool) {
	changed, gen, hook, herr := remotes.handleAliveLocked(ann, expiry)
	if herr != nil {
		remotes.mu.Unlock()
		b.mu.Unlock()

		return false, false
	}
	if !changed {
		_, present := remotes.entries[ann.GUID.Prefix]
		if !present {
			remotes.mu.Unlock()
			b.mu.Unlock()
			notifyChange(changed, gen, hook)

			return false, false
		}
	}
	sameSeq := !changed
	if len(ann.Ports) == 0 || len(ports) == 0 {
		remotes.mu.Unlock()
		b.mu.Unlock()
		notifyChange(changed, gen, hook)

		return true, changed
	}
	if sameSeq {
		b.routeExpiry[ann.GUID.Prefix] = expiry
	} else {
		b.routes[ann.GUID.Prefix] = ports
		b.routeExpiry[ann.GUID.Prefix] = expiry
	}
	remotes.mu.Unlock()
	b.mu.Unlock()
	notifyChange(changed, gen, hook)

	return true, changed
}

// renotifySecureHandshakeAfterAuth re-notifies the handshake driver
// with one authenticated announcement.
//
// The pre-auth kick in authorizeRemoteParticipant phase i records
// bootstrap ports and hosts so the handshake can start, but those
// values came from an unauthenticated announcement and could be
// poisoned by a forged token-shaped SPDP. Once phase ii admission
// passes and the RemoteTable installs or updates the entry at a
// strictly newer sequence, the announcement is authenticated and
// table-accepted, so this re-notify overwrites the driver session
// ports and hosts with the authoritative values before any post-auth
// traffic uses them. Callers gate on that table result (see
// storeAnnouncementWithTableAdvancewir10): same-sequence refreshes
// and stale rejects never renotify. It never creates a driver: with
// no pre-auth kick there is no session to correct, and tolerance mode
// stays a no-op through the snapshot.
func (b *Backend) renotifySecureHandshakeAfterAuth(ann Announcement) {
	if !ann.Alive {
		return
	}
	driver := b.snapshotSecureHandshakeDriver()
	if driver == nil {
		return
	}
	driver.noteAnnouncementAuthenticated(ann)
}

// storeAnnouncementWithTableAdvancewir10 installs routes and advances the table together.
//
// It holds b.mu plus the remote table lock across the stale check, the
// route write, and the table advance. Stale sequences install nothing.
// Same-sequence alive refreshes only the route lease. Disposals delete
// routes and evict outside the locks. Table notifications run after unlock.
// Lease uses the passed now with DefaultLeaseDuration fallback so route
// and table expiries align on one instant. It reports whether an alive
// announcement was accepted (authorized and installed or refreshed) so
// callers record advertised hosts only for accepted announcements.
func (b *Backend) storeAnnouncementWithTableAdvancewir10(ann Announcement, ports []int, now time.Time) bool {
	lease := ann.Lease
	if lease <= 0 {
		lease = DefaultLeaseDuration
	}
	expiry := now.Add(lease)

	err := b.authorizeRemoteParticipant(ann)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: spdp admission refused: %v", err)

		return false
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()

		return false
	}
	b.ensureRouteMapsLocked()
	remotes := b.remotes
	if remotes == nil {
		prefix, evict := b.storeAdvanceNoTableLocked(ann, ports, expiry)
		b.mu.Unlock()
		if evict {
			b.evictParticipantRoutes(prefix)
			b.scheduleSedpEvict(prefix)

			return false
		}

		// No table gate exists on this path: an accepted alive
		// installed its routes unconditionally, so acceptance is
		// the install gate for the renotify below.
		if ann.Alive {
			b.renotifySecureHandshakeAfterAuth(ann)
		}

		return ann.Alive
	}
	remotes.mu.Lock()
	if !ann.Alive {
		prefix, advanced := b.storeAdvanceDisposeLocked(remotes, ann, now)
		if !advanced {
			return false
		}
		b.evictParticipantRoutes(prefix)
		b.scheduleSedpEvict(prefix)

		return false
	}

	accepted, installed := b.storeAdvanceAliveLocked(remotes, ann, ports, expiry)

	// Gate the renotify on a newer-sequence table install or update.
	// Phase ii admission alone is not enough: SPDP token contents are
	// parse-only and grant keys on the identity string, so a replayed
	// or crafted alive for an authenticated GUID with bogus ports
	// would otherwise overwrite driver locators while routes quite
	// correctly stay put. Same-sequence lease refreshes never
	// renotify either: a legitimate port cannot change at the same
	// sequence because the announce loop increments the sequence on
	// every send, so port changes always arrive newer. A restarted
	// peer whose sequence resets is already stale-rejected by the
	// table (pre-existing behavior); gating the renotify aligns
	// driver locators with routes in that case too. The helper
	// released both locks, so the renotify may re-take them.
	if installed {
		b.renotifySecureHandshakeAfterAuth(ann)
	}

	return accepted
}

// sedpAnnounceLoop publishes local endpoints until the run context ends.
func (b *Backend) sedpAnnounceLoop(ctx context.Context) {
	defer b.runWG.Done()

	idx := b.snapshotSEDPIndex()
	if idx == nil {
		return
	}

	err := b.announceWithRoutes(ctx, idx)
	b.logLoopError(ctx, err, "sedp announce")
}

// sortedRoutesSnapshot returns sorted discovered unicast ports for change detection.
func (b *Backend) sortedRoutesSnapshot() []int {
	ports := b.snapshotRoutes()
	slices.Sort(ports)

	return ports
}

// announceWithRoutes re-announces locals when locals or routes change.
//
// It snapshots locals plus topics plus sorted routes, sends the initial
// locals plus topics when a route exists, then polls every
// sedpAnnouncePollInterval and re-sends when any snapshot differs. It
// also resends every second with fresh DATA sequences and HEARTBEATs so
// reliable peers that dropped the first sample still match. Route
// tracking matters because sedpSender drops announcements while no SPDP
// route exists: endpoints declared before discovery would otherwise never
// reach late peers. Sends run outside the index lock. Skipping sends
// while routes are empty preserves per-writer SEDP DATA sequence
// continuity: SerializeSEDPDATA consumes one sequence per sample from the
// writer stream, and CycloneDDS holds seq 2 until seq 1 arrives, so a
// seq 1 dropped for no route would stall matching until expiry. Resend
// timing uses the backend clock so fake-clock tests control it; the poll
// ticker itself keeps wall-clock intentionally because it paces sends,
// not leases. TopicsSnapshot rides along per 8.5.4 so TopicBuiltinTopicData
// reaches spec peers.
func (b *Backend) announceWithRoutes(ctx context.Context, idx *SEDPIndex) error {
	if idx == nil {
		return fmt.Errorf("dds: sedp announce nil index: %w", ErrSEDPInvalidEndpoint)
	}

	if ctx == nil {
		return fmt.Errorf("dds: sedp announce nil context: %w", ErrSEDPInvalidEndpoint)
	}

	err := ctx.Err()
	if err != nil {
		return err //nolint:wrapcheck // cancel semantics require unwrapped ctx.Err
	}

	sender := &sedpSender{backend: b}

	lastLocals := idx.LocalEndpoints()
	lastTopics := idx.TopicsSnapshot()
	lastRoutes := b.sortedRoutesSnapshot()

	err = b.announceInitial(ctx, sender, idx, lastLocals, lastTopics, lastRoutes)
	if err != nil {
		return err
	}

	lastSend := b.backendNow()

	ticker := time.NewTicker(sedpAnnouncePollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err() //nolint:wrapcheck // cancel semantics require unwrapped ctx.Err
		case <-ticker.C:
			var err error
			lastLocals, lastTopics, lastRoutes, lastSend, err = b.announceTick(ctx, sender, idx, lastLocals, lastTopics, lastRoutes, lastSend)
			if err != nil {
				return err
			}
		}
	}
}

// announceInitial sends one endpoint plus topics snapshot when routes exist, tolerating no-route races.
func (b *Backend) announceInitial(ctx context.Context, sender SEDPSender, idx *SEDPIndex, locals []SEDPEndpoint, topics []SEDPTopic, routes []int) error {
	if len(routes) == 0 {
		return nil
	}

	err := sedpAnnounceSnapshot(ctx, sender, locals)
	if err != nil && !errors.Is(err, ErrNoRoute) {
		return sedpMapLoopError(ctx, fmt.Errorf("dds: sedp announce snapshot: %w", err))
	}
	if idx != nil && len(topics) != 0 {
		terr := sedpAnnounceTopicsSnapshot(ctx, sender, idx.snapshotPrefix(), topics)
		if terr != nil && !errors.Is(terr, ErrNoRoute) {
			return sedpMapLoopError(ctx, fmt.Errorf("dds: sedp announce topics snapshot: %w", terr))
		}
	}

	return nil
}

// announceTick checks routes and announces when endpoints, topics, or routes change.
//
// Resend timing uses the backend clock via backendNow so fake-clock tests
// control it; the caller passes lastSend from the same source.
func (b *Backend) announceTick(ctx context.Context, sender SEDPSender, idx *SEDPIndex, lastLocals []SEDPEndpoint, lastTopics []SEDPTopic, lastRoutes []int, lastSend time.Time) ([]SEDPEndpoint, []SEDPTopic, []int, time.Time, error) {
	currentLocals := idx.LocalEndpoints()
	currentTopics := idx.TopicsSnapshot()
	currentRoutes := b.sortedRoutesSnapshot()
	if len(currentRoutes) == 0 {
		return currentLocals, currentTopics, currentRoutes, lastSend, nil
	}
	now := b.backendNow()
	if sedpShouldSkipResendAt(lastLocals, currentLocals, lastRoutes, currentRoutes, lastSend, now) && sedpTopicsSlicesEqual(lastTopics, currentTopics) {
		return lastLocals, lastTopics, lastRoutes, lastSend, nil
	}
	err := sedpAnnounceSnapshot(ctx, sender, currentLocals)
	if err != nil {
		if errors.Is(err, ErrNoRoute) {
			return currentLocals, currentTopics, currentRoutes, lastSend, nil
		}

		return lastLocals, lastTopics, lastRoutes, lastSend, sedpMapLoopError(ctx, fmt.Errorf("dds: sedp announce snapshot: %w", err))
	}
	if len(currentTopics) != 0 {
		terr := sedpAnnounceTopicsSnapshot(ctx, sender, idx.snapshotPrefix(), currentTopics)
		if terr != nil {
			if errors.Is(terr, ErrNoRoute) {
				return currentLocals, currentTopics, currentRoutes, lastSend, nil
			}
			return lastLocals, lastTopics, lastRoutes, lastSend, sedpMapLoopError(ctx, fmt.Errorf("dds: sedp announce topics snapshot: %w", terr))
		}
	}
	return currentLocals, currentTopics, currentRoutes, now, nil
}

// sedpShouldSkipResendAt reports whether the periodic resend can be skipped at now.
//
// It shares the equality checks for resend timing so fake-clock tests pin
// resend exactly without touching wall-clock. Production passes now from
// the backend clock; pacing timers elsewhere keep wall-clock intentionally.
func sedpShouldSkipResendAt(lastLocals, currentLocals []SEDPEndpoint, lastRoutes, currentRoutes []int, lastSend, now time.Time) bool {
	return sedpEndpointsSlicesEqual(lastLocals, currentLocals) && slices.Equal(lastRoutes, currentRoutes) && now.Sub(lastSend) < sedpAnnounceResendInterval
}

// sedpListenLoop receives SEDP samples until the run context ends.
func (b *Backend) sedpListenLoop(ctx context.Context) {
	b.runSEDPLoop(ctx, "sedp listen", func(idx *SEDPIndex) error {
		return idx.ListenLoop(ctx, &sedpReceiver{backend: b})
	})
}

// demuxLoop splits unicast datagrams into SPDP versus SEDP versus DATA queues.
//
// Legacy custom SPDP and SEDP prefixes route directly for compatibility
// with the current wire. RTPS DATA routes by writer entity: the SPDP
// builtin writer 0x000100c2 goes to the SPDP path, the SEDP builtin
// writers 0x000002c2, 0x000003c2, and 0x000004c2 go to the SEDP path,
// and all other writers go to the user data path.
func (b *Backend) demuxLoop(ctx context.Context) {
	defer b.runWG.Done()

	for {
		err := ctx.Err()
		if err != nil {
			return
		}

		uni, spdpCh, sedpCh, dataCh, ok := b.snapshotDemux()
		if !ok {
			return
		}

		sourceHost, data, ok := b.receiveDemux(ctx, uni)
		if !ok {
			return
		}

		if data == nil {
			continue
		}

		b.handleDemuxDatagram(ctx, data, sourceHost, spdpCh, sedpCh, dataCh)
	}
}

// handleDemuxDatagram routes one unicast datagram to its queue.
//
// INFO_DST mismatches drop loudly on the unicast path only: when the
// datagram addresses another participant prefix it is not for this node,
// so it counts a demux error instead of entering dispatch. Multicast
// ingress leaves INFO_DST untouched and always dispatches. The source
// host binds only on acceptance: legacy datagrams bind the global
// table only when they parse under the downstream receiver parser and
// enqueue succeeds, RTPS datagrams bind per prefix inside dispatch
// only on a bearing-passed or sender-authenticated datagram (see
// peerHostBindable), and dropped garbage binds nothing.
func (b *Backend) handleDemuxDatagram(
	ctx context.Context,
	data []byte,
	sourceHost string,
	spdpCh chan []byte,
	sedpCh chan []byte,
	dataCh chan dataItem,
) {
	if bytes.HasPrefix(data, []byte(legacySEDPrefix)) {
		queued := b.enqueueSEDP(ctx, sedpCh, data)
		if queued && legacySEDPDatagramAccepted(data) {
			b.notePeerHost(sourceHost)
		}

		return
	}

	if bytes.HasPrefix(data, []byte(legacySPDPrefix)) {
		queued := b.enqueueSPDP(ctx, spdpCh, data)
		if queued && legacySPDPDatagramAccepted(data) {
			b.notePeerHost(sourceHost)
		}

		return
	}

	if !bytes.HasPrefix(data, []byte(rtps.Magic)) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux dropped %d non-RTPS bytes", len(data))

		return
	}

	if b.shouldDropUnicastForInfoDst(data) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux unicast INFO_DST mismatch dropped %d bytes", len(data))

		return
	}

	b.dispatchRTPSWithHost(ctx, data, spdpCh, sedpCh, dataCh, sourceHost)
}

// shouldDropUnicastForInfoDst reports whether one unicast datagram names
// another participant in INFO_DST.
//
// It shares the walk with the SPDP and SEDP unicast helpers through
// rtps.ClassifyUnicastInfoDst: undecodable datagrams return false and
// flow to dispatch, which counts the decode failure; absent, zero-length,
// or all-zero INFO_DST processes normally; a non-zero foreign prefix or
// a short non-empty body reports true. Multicast callers never call this
// helper.
func (b *Backend) shouldDropUnicastForInfoDst(data []byte) bool {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return false
	}

	var want GUIDPrefix
	lg := local.GUID()
	copy(want[:], lg.Prefix[:])

	var arr [12]byte
	copy(arr[:], want[:])

	return rtps.ClassifyUnicastInfoDst(data, arr) != rtps.InfoDstAbsent
}

// snapshotDemux returns unicast plus queues under lock.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotDemux() (*rtps.UnicastConn, chan []byte, chan []byte, chan dataItem, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.uni == nil || b.spdpCh == nil || b.sedpCh == nil || b.dataCh == nil {
		return nil, nil, nil, nil, false
	}

	return b.uni, b.spdpCh, b.sedpCh, b.dataCh, true
}

// receiveDemux reads one unicast datagram. False means exit the loop.
//
// It returns the source host alongside the bytes without binding
// anything: binding a claimed header prefix to the source host before
// the datagram decodes would let a tampered or undecodable packet
// poison fanout for a victim participant. Callers bind only after
// acceptance (see handleDemuxDatagram and dispatchRTPSWithHost).
func (b *Backend) receiveDemux(ctx context.Context, uni *rtps.UnicastConn) (string, []byte, bool) {
	host, _, data, err := uni.Receive(ctx)
	if err != nil {
		cerr := ctx.Err()
		if cerr != nil {
			return "", nil, false
		}
		if b.isClosed() {
			return "", nil, false
		}
		b.bumpDemuxError()
		sampleDropLog("dds: demux receive failed: %v", err)
		return "", nil, true
	}
	if len(data) < 4 {
		b.bumpDemuxError()
		sampleDropLog("dds: demux dropped short %d byte datagram", len(data))
		return "", nil, true
	}
	return host, data, true
}

// enqueueBestEffort queues one value without blocking the demux.
//
// It copies bytes before queueing so the caller may reuse the input.
// It reports whether the value was queued; drops on full queue are counted
// by the caller when needed.
func enqueueBestEffort[T any](ctx context.Context, ch chan T, v T) bool {
	select {
	case <-ctx.Done():
		return false
	case ch <- v:
		return true
	default:
		return false
	}
}

// enqueueSEDP queues SEDP bytes best effort.
//
// A full queue counts a demux error loudly instead of dropping silently.
// It reports whether the datagram queued so legacy host binding can
// require enqueue acceptance alongside parse acceptance.
func (b *Backend) enqueueSEDP(ctx context.Context, sedpCh chan []byte, data []byte) bool {
	cp := append([]byte(nil), data...)
	if !enqueueBestEffort(ctx, sedpCh, cp) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp queue full dropped %d bytes", len(cp))

		return false
	}

	return true
}

// enqueueSPDP queues SPDP bytes best effort.
//
// A full queue counts a demux error loudly instead of dropping silently.
// It reports whether the datagram queued so legacy host binding can
// require enqueue acceptance alongside parse acceptance.
func (b *Backend) enqueueSPDP(ctx context.Context, spdpCh chan []byte, data []byte) bool {
	cp := append([]byte(nil), data...)
	if !enqueueBestEffort(ctx, spdpCh, cp) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux spdp queue full dropped %d bytes", len(cp))

		return false
	}

	return true
}

// legacySPDPDatagramAccepted reports whether one legacy SPDP datagram
// passes the parse acceptance its downstream SPDP receiver applies.
//
// The SPDP listen path accepts only ParseAnnouncement successes (see
// handleSpdpBytesOnce and snoopAnnouncement), so binding the global
// host table to anything else would let magic-prefixed garbage plant
// a fanout host. SPDP-prefixed junk that is not a decodable RTPS SPDP
// message therefore binds nothing; legit RTPS SPDP binds per prefix
// through dispatch bearing checks and noteAnnouncementHosts instead.
func legacySPDPDatagramAccepted(data []byte) bool {
	_, err := ParseAnnouncement(data)

	return err == nil
}

// legacySEDPDatagramAccepted reports whether one legacy SEDP datagram
// passes the parse acceptance its downstream SEDP receiver applies.
//
// The SEDP receiver accepts only ParseSEDPDATAs successes with at
// least one decodable endpoint DATA (see sedpReceiver.ReceiveSEDP),
// so binding the global host table to anything else would let
// magic-prefixed garbage plant a fanout host. SEDP-prefixed junk that
// is not a decodable RTPS SEDP message therefore binds nothing; legit
// RTPS SEDP binds per prefix through dispatch bearing checks instead.
func legacySEDPDatagramAccepted(data []byte) bool {
	_, err := ParseSEDPDATAs(data)

	return err == nil
}

// sedpBuiltinWriter reports whether id is a SEDP builtin writer entity.
func sedpBuiltinWriter(id rtps.EntityID) bool {
	first := rtps.EntityID{0x00, 0x00, sedpWriterEntityB14, 0xC2}
	cyclone := rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Cyclone, 0xC2}
	second := rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Alt, 0xC2}

	return id == first || id == cyclone || id == second
}

// dispatchRTPS routes one RTPS datagram by writer entity and queues DATA payloads.
//
// Batched datagrams may carry builtin discovery plus user DATA in one
// message. Builtin DATA enqueues the whole datagram for the SPDP and SEDP
// listen loops, which scan for their own writer, while user DATA payloads
// still enqueue to the data path. Cancellation aborts before queueing
// users.
//
// Protected framing is resolved BEFORE any routing: SEC triples are
// authenticated and opened via resolveProtectedSubs, and any failure
// drops the whole datagram. The plaintext body of a GMAC-signed triple
// is never delivered with its SEC_PREFIX/SEC_POSTFIX framing stripped.
// Whole-message SRTPS wraps (SRTPS_PREFIX first, SRTPS_POSTFIX last)
// open first in resolveProtectedSubs: the sender authenticates, the
// message verifies under the participant key with origin-bound AAD,
// and only then do inner SEC triples resolve, so double protection
// (SRTPS plus per-submessage triples) composes. Any other SRTPS
// placement or an unverifiable wrap drops whole instead of leaking
// inner submessages unverified. When protection opened, discovery
// receives the reconstructed datagram carrying only the verified
// inner submessages, so SPDP/SEDP loops never re-scan the unverified
// wire bytes.
//
// Plain (wire-unprotected) submessages then pass plainIngressAllowed
// before routing when the suite is enabled: an authenticated sender
// (or a claimed authenticated prefix) cannot downgrade protected
// builtin or topic traffic to plain. Submessages opened from SEC
// triples are exempt because resolveProtectedSubs already
// authenticated and opened them (verified). SRTPS-unwrapped inner
// submessages are NOT verified on that basis - SRTPS proves the
// sender and the whole frame, not a per-submessage transform - but
// resolveProtectedSubs marks them srtpsOpened, so plainIngressAllowed
// satisfies the RTPS protection kind for them (message-level
// protection covers inner plain DATA when governance requires only
// RTPS protection) while data, metadata, discovery, and liveliness
// kinds still gate them. Inner SEC triples opened after the SRTPS
// unwrap earn the verified exemption. Tolerance mode is unchanged.
func (b *Backend) dispatchRTPS(
	ctx context.Context,
	data []byte,
	spdpCh chan []byte,
	sedpCh chan []byte,
	dataCh chan dataItem,
) {
	b.dispatchRTPSWithHost(ctx, data, spdpCh, sedpCh, dataCh, "")
}

// dispatchRTPSWithHost is dispatchRTPS with a unicast source host to
// bind on acceptance.
//
// The host binds to the header prefix only after the datagram decodes,
// every SEC triple opens, and plain-ingress governance passes, and
// only when the datagram is peer-host bindable (peerHostBindable): a
// tampered, undecodable, empty, or non-bearing datagram claiming a
// victim prefix never binds the attacker host to that victim. An
// empty host (multicast ingress and direct test calls) binds nothing.
func (b *Backend) dispatchRTPSWithHost(
	ctx context.Context,
	data []byte,
	spdpCh chan []byte,
	sedpCh chan []byte,
	dataCh chan dataItem,
	sourceHost string,
) {
	header, subs, err := rtps.DecodeMessage(data, nil)
	if err != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux decode failed: %v", err)

		return
	}

	resolved, verified, srtpsOpened, changed, ok := b.resolveProtectedSubs(header, subs)
	if !ok {
		b.bumpDemuxError()
		sampleDropLog("dds: demux protected submessages unresolved, datagram dropped")

		return
	}
	subs = resolved

	if !b.plainIngressAllowed(header, subs, verified, srtpsOpened) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux plain ingress refused, datagram dropped")

		return
	}

	b.noteAcceptedPeerHost(header, sourceHost, subs)

	effective := data
	if changed {
		encoded, encErr := rtps.EncodeMessage(header, subs)
		if encErr != nil {
			b.bumpDemuxError()
			sampleDropLog("dds: demux protected rebuild failed: %v", encErr)

			return
		}
		effective = encoded
	}

	if b.routeBuiltinDiscovery(ctx, header, effective, subs, spdpCh, sedpCh) {
		return
	}

	b.enqueueUserSubs(ctx, header, subs, dataCh)
}

// secureEnabled reports whether a security suite is installed and on.
//
// It is the ingress predicate behind authenticateSender and the
// plain-ingress gate: nil or disabled suites keep tolerance mode
// byte-identical, while an enabled suite fails closed on plain
// protected traffic.
func (b *Backend) secureEnabled() bool {
	b.mu.RLock()
	suite := b.secSuite
	b.mu.RUnlock()

	return suite != nil && suite.Enabled()
}

// noteAcceptedPeerHost binds a unicast source host to the header
// prefix after acceptance.
//
// Dispatch calls this only after decode, SEC resolution, and
// plain-ingress governance pass, so undecodable or refused datagrams
// never bind the source host to a claimed victim prefix. It binds
// only when peerHostBindable reports proof beyond the header claim.
// An empty host binds nothing.
func (b *Backend) noteAcceptedPeerHost(header rtps.Header, host string, subs []rtps.RawSubmessage) {
	if host == "" {
		return
	}
	if !b.peerHostBindable(header, subs) {
		return
	}
	b.notePeerHostForPrefix(attributionPrefixForDispatch(header), host)
}

// peerHostBindable reports whether one accepted datagram may bind its
// source host to the header prefix it claims.
//
// The caller must have passed plain-ingress governance first: dispatch
// calls this only after plainIngressAllowed passes the whole datagram,
// so a plain bearing sub reaching here has passed that gate, and a
// verified SEC-opened bearing sub (already resolved into subs by
// resolveProtectedSubs, exempt from the plain gate because SEC
// authentication plus open authenticated it) counts as bearing-passed
// on its inner submessage. With at least one decodable bearing sub
// (DATA, DATA_FRAG, HEARTBEAT, or GAP per plainSubWriter) the datagram
// binds. A secure-enabled sender-authenticated datagram also binds on
// authentication alone, because the suite identity proof pins the
// header prefix independent of payload. Empty datagrams,
// non-bearing-only datagrams (INFO_TS, PAD, HEARTBEAT_FRAG, and
// similar), and undecodable-bearing-only datagrams bind nothing in
// tolerance or unauthenticated mode, where plainIngressAllowed lets
// them through with no identity proof.
//
// Secure mode exception: SPDP bearing subs never bind on their own.
// A token-shaped plain SPDP alive passes plain ingress pre-auth by
// design (the bootstrap exemption), so counting it as bearing proof
// would let any unauthenticated sender plant its source host against
// a victim prefix before any handshake. Pre-auth SPDP therefore
// binds nothing here; the accepted-announcement path
// (noteAnnouncementHosts after the post-auth admission gate) stays
// the only place SPDP hosts bind in secure mode. Non-SPDP bearing
// subs (DATA, DATA_FRAG, and friends) already require an
// authenticated sender in secure mode before dispatch reaches this
// point, so they keep binding as before. Tolerance mode has no
// authentication concept and keeps binding plain bearing subs,
// SPDP included, exactly as before.
func (b *Backend) peerHostBindable(header rtps.Header, subs []rtps.RawSubmessage) bool {
	secure := b.secureEnabled()
	if secure && b.authenticateSender(header) {
		return true
	}
	for _, sub := range subs {
		writer, bearing := plainSubWriter(sub)
		if !bearing {
			continue
		}
		if secure && writer == rtps.EntitySPDPWriter {
			continue
		}
		return true
	}

	return false
}

// plainIngressAllowed reports whether wire-plain subs may route.
//
// Tolerance mode allows everything. When the suite is enabled each
// sub that arrived wire-plain (not opened from a SEC triple) must
// pass authentication plus the ingress mirror of the egress checks:
// discovery protections for builtin and ParticipantMessage traffic,
// topic plus participant protections for user traffic. A sender
// claiming an authenticated prefix still fails here when it sends
// plain, which is the downgrade this gate exists to stop.
//
// srtpsOpened is the parallel slice from resolveProtectedSubs marking
// subs that arrived inside a successfully unwrapped SRTPS wrap.
// Verified (SEC-triple-opened) subs skip the gate entirely and stay
// exempt regardless of the SRTPS mark; plain subs with the mark keep
// verified=false but satisfy the RTPS kind in the topic mirror (see
// plainTopicIngressAllowed).
func (b *Backend) plainIngressAllowed(header rtps.Header, subs []rtps.RawSubmessage, verified, srtpsOpened []bool) bool {
	if !b.secureEnabled() {
		return true
	}

	for i, sub := range subs {
		isVerified := i < len(verified) && verified[i]
		if isVerified {
			continue
		}
		srtpsWasOpened := i < len(srtpsOpened) && srtpsOpened[i]
		if !b.plainSubIngressAllowed(header, sub, srtpsWasOpened) {
			sampleDropLog("dds: demux plain submessage %#02x refused by ingress governance", sub.ID)

			return false
		}
	}

	return true
}

// plainSubIngressAllowed reports whether one wire-plain submessage
// may route under the enabled suite.
//
// Undecodable subs pass through so the existing decode-failure paths
// keep their drop-rest accounting. ACKNACK and NACKFRAG carry no
// payload: they take the discovery (whole-message) protection check
// here and keep their downstream authentication plus known-reader
// gates in the reliability handlers.
//
// Two bootstrap exemptions bypass authenticateSender, because each is
// plain by design before any handshake can exist: token-valid SPDP alive
// DATA (installs nothing; the SPDP handler still refuses routes pre-auth)
// and auth-class ParticipantGenericMessage DATA. Volatile generics still
// require an authenticated sender. See plainSpdpBootstrapIngressAllowed
// and plainGenericIngressAllowed.
//
// srtpsOpened reports that this sub arrived inside a verified SRTPS
// wrap (resolveProtectedSubs already authenticated the sender and
// verified the whole frame). It is consumed only by the user-topic
// branch below: discovery and control subs take
// plainDiscoveryIngressAllowed either way, because
// checkDiscoveryEgressAllowed already gives the RTPS kind its
// message-scope pass-through and still requires an authenticated
// sender plus unprotected discovery and liveliness.
func (b *Backend) plainSubIngressAllowed(header rtps.Header, sub rtps.RawSubmessage, srtpsOpened bool) bool {
	writer, bearing := plainSubWriter(sub)
	if !bearing {
		if sub.ID == rtps.SubmessageAckNack || sub.ID == rtps.SubmessageNackFrag {
			return b.plainDiscoveryIngressAllowed(header)
		}

		return true
	}

	if writer == rtps.EntitySPDPWriter && b.plainSpdpBootstrapIngressAllowed(header, sub) {
		return true
	}

	if isParticipantGenericWriter(writer) {
		return b.plainGenericIngressAllowed(header, sub)
	}

	if plainBuiltinWriter(writer) {
		return b.plainDiscoveryIngressAllowed(header)
	}

	return b.plainTopicIngressAllowed(header, writerGUIDFromPrefix(attributionPrefixForDispatch(header), writer), srtpsOpened)
}

// plainBuiltinWriter reports whether writer is a discovery-plane
// writer (SPDP, SEDP builtin, or ParticipantMessage).
func plainBuiltinWriter(writer rtps.EntityID) bool {
	return writer == rtps.EntitySPDPWriter || sedpBuiltinWriter(writer) || isParticipantMessageWriter(writer)
}

// plainSubWriter extracts the writer entity from one data-bearing
// plain submessage.
//
// It reports false for non-bearing kinds and for undecodable bodies,
// so callers keep the existing decode-failure accounting downstream.
func plainSubWriter(sub rtps.RawSubmessage) (rtps.EntityID, bool) {
	switch sub.ID {
	case rtps.SubmessageData:
		decoded, ok := decodeDataOnce(sub)
		if !ok {
			return rtps.EntityID{}, false
		}

		return decoded.WriterID, true
	case rtps.SubmessageDataFrag:
		frag, err := rtps.DecodeDataFrag(sub.Body, sub.Flags, nil)
		if err != nil {
			return rtps.EntityID{}, false
		}

		return frag.WriterID, true
	case rtps.SubmessageHeartbeat:
		var drops rtps.Counter
		beat, err := rtps.DecodeHeartbeat(sub.Body, sub.Flags, &drops)
		if err != nil {
			return rtps.EntityID{}, false
		}

		return beat.WriterID, true
	case rtps.SubmessageGap:
		var drops rtps.Counter
		gap, err := rtps.DecodeGap(sub.Body, sub.Flags, &drops)
		if err != nil {
			return rtps.EntityID{}, false
		}

		return gap.WriterID, true
	default:
		return rtps.EntityID{}, false
	}
}

// plainDiscoveryIngressAllowed mirrors checkDiscoveryEgressAllowed on
// ingress for one plain builtin datagram sender.
//
// The mirror is exact for SRTPS-unwrapped inner discovery and control
// subs too: checkDiscoveryEgressAllowed already ignores the RTPS kind
// (the sendToPortsHosts choke satisfies it on egress; a verified
// SRTPS unwrap satisfied it on ingress), so no separate SRTPS signal
// changes this branch. An authenticated sender plus unprotected
// discovery and liveliness are still required here; for an
// SRTPS-unwrapped sub the unwrap already authenticated the sender,
// and this recheck keeps the gate self-contained.
func (b *Backend) plainDiscoveryIngressAllowed(header rtps.Header) bool {
	if !b.authenticateSender(header) {
		return false
	}
	err := b.checkDiscoveryEgressAllowed(b.domainID)

	return err == nil
}

// plainSpdpBootstrapIngressAllowed reports whether one plain SPDP submessage
// may reach the SPDP handler pre-authentication.
//
// Only alive DATA passes, and only with matching header and announcement
// prefixes, the local domain, and discovery tokens that pass the same
// presence, parse, and contents validation as admission (phase i). Passing
// installs nothing: handleSpdpBytesOnce still refuses routes and table
// entries until the handshake completes (phase ii). Disposals, heartbeats,
// and token-invalid alives fall through to plainDiscoveryIngressAllowed.
func (b *Backend) plainSpdpBootstrapIngressAllowed(header rtps.Header, sub rtps.RawSubmessage) bool {
	if sub.ID != rtps.SubmessageData {
		return false
	}

	decoded, ok := decodeDataOnce(sub)
	if !ok || decoded.WriterID != rtps.EntitySPDPWriter {
		return false
	}

	ann, err := announcementFromData(decoded)
	if err != nil {
		return false
	}

	if !ann.Alive {
		return false
	}

	var hdrPrefix [12]byte
	copy(hdrPrefix[:], header.Prefix[:])

	var annPrefix [12]byte
	copy(annPrefix[:], ann.GUID.Prefix[:])

	if annPrefix != hdrPrefix {
		return false
	}

	if ann.DomainID != b.domainID {
		return false
	}

	err = validateDiscoveryTokens(ann)

	return err == nil
}

// plainGenericIngressAllowed reports whether one plain ParticipantGenericMessage
// submessage may route in secure mode.
//
// Auth-class generics are the handshake bootstrap and pass plain pre-auth;
// the driver validates every token at the Manager layer and installs
// nothing on failure. Volatile crypto-token generics and volatile
// acks pass only from an authenticated sender: volatile payloads
// are Kx-sealed, and an ack is proof only from the authenticated
// installer itself, so the discovery egress mirror does not apply
// to this channel. Every other class, and undecodable generic
// payloads, drop fail-closed.
func (b *Backend) plainGenericIngressAllowed(header rtps.Header, sub rtps.RawSubmessage) bool {
	if sub.ID != rtps.SubmessageData {
		return false
	}

	decoded, ok := decodeDataOnce(sub)
	if !ok {
		return false
	}

	msg, err := tokens.DecodeGenericPayload(decoded.Payload)
	if err != nil {
		return false
	}

	if msg.ClassID == tokens.ClassAuthMsg {
		return true
	}

	if isVolatileGenericClass(msg.ClassID) {
		return b.authenticateSender(header)
	}

	if msg.ClassID == tokens.ClassVolatileAck {
		return b.authenticateSender(header)
	}

	return false
}

// plainTopicIngressAllowed mirrors the plain topic gate on ingress
// for one plain user writer.
//
// The topic resolves from the confirmed SEDP remote writer; an
// unknown writer has no verified topic governance and refuses plain
// in secure mode (the unknown-writer gate would drop it downstream
// regardless).
//
// srtpsOpened is the resolveProtectedSubs mark for a sub that arrived
// inside a verified SRTPS wrap. With the mark, the RTPS kind is
// satisfied by that message-level protection and only data, metadata,
// discovery, and liveliness kinds can still refuse plain (so
// RTPS-only governance delivers inner plain DATA). Without the mark
// the RTPS kind refuses plain as before: wire-plain bearing subs keep
// the strict gate even from an authenticated sender, closing the
// downgrade where a peer skips the SRTPS wrap the egress choke would
// have applied.
func (b *Backend) plainTopicIngressAllowed(header rtps.Header, guid WriterGUID, srtpsOpened bool) bool {
	if !b.authenticateSender(header) {
		return false
	}
	topic, ok := b.topicForWriterGUID(guid)
	if !ok {
		return false
	}
	err := b.checkPlainIngressAllowed(topic, b.domainID, srtpsOpened)

	return err == nil
}

// topicForWriterGUID returns the DDS topic of one confirmed remote
// writer, or false when the writer is unknown.
func (b *Backend) topicForWriterGUID(guid WriterGUID) (string, bool) {
	return b.topicForWriterGUIDFrom(guid, false)
}

// topicForWriterGUIDFrom returns the DDS topic of one writer from the
// local SEDP table when local is true, else from the remote table,
// skipping readers, or false when the writer is unknown.
func (b *Backend) topicForWriterGUIDFrom(guid WriterGUID, local bool) (string, bool) {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()
	if sedpIdx == nil {
		return "", false
	}

	var endpoints []SEDPEndpoint
	if local {
		endpoints = sedpIdx.LocalEndpoints()
	} else {
		endpoints = sedpIdx.RemoteEndpoints()
	}

	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])
	for _, ep := range endpoints {
		if ep.IsReader {
			continue
		}
		if ep.ID == want {
			return ep.DDSTopic, true
		}
	}

	return "", false
}

// resolveProtectedSubs opens every SEC triple in one datagram before routing.
//
// A whole-message SRTPS wrap (SRTPS_PREFIX first, SRTPS_POSTFIX last)
// opens before anything else: the sender must authenticate, then
// openSRTPSMessage verifies the whole frame under the participant
// key with origin-bound AAD and hands back the inner submessages,
// which the walk below then resolves like wire-plain subs (inner
// SEC triples still open and earn verified=true; inner plain subs
// stay verified=false, because SRTPS authentication is message-scoped
// and not a per-submessage transform). Nested SRTPS never opens: an
// inner SRTPS_PREFIX falls into the lone-protected drop below,
// fail-closed.
//
// The walk then handles subs once: a complete SEC_PREFIX plus body
// plus SEC_POSTFIX triple authenticates the sender
// (authenticateSender, fail-closed in secured mode) and opens via
// tryOpenSecTriple with origin-bound AAD; the verified inner
// submessage replaces the triple. Any other protected framing (lone
// SEC_PREFIX/SEC_BODY/SEC_POSTFIX, misplaced or unverifiable SRTPS
// framing) reports not-ok so the caller drops the whole datagram:
// delivering the body with framing stripped would hand an
// unauthenticated plaintext DATA sample to the user and discovery
// paths. It reports whether any protection opened so the caller
// rebuilds the datagram for the discovery loops, plus two parallel
// slices: verified marks output submessages from an opened triple
// (plain-ingress governance in dispatchRTPS exempts only those), and
// srtpsOpened marks every output submessage that arrived inside the
// successfully unwrapped SRTPS wrap, so the topic ingress mirror can
// satisfy the RTPS kind for inner plain subs without ever marking
// them verified.
func (b *Backend) resolveProtectedSubs(
	header rtps.Header,
	subs []rtps.RawSubmessage,
) ([]rtps.RawSubmessage, []bool, []bool, bool, bool) {
	changed := false

	inner, handled, srtpsOK := b.tryUnwrapSRTPS(header, subs)
	if handled && !srtpsOK {
		return nil, nil, nil, changed, false
	}

	srtpsWasOpened := handled
	if handled {
		subs = inner
		changed = true
	}

	out := make([]rtps.RawSubmessage, 0, len(subs))
	verified := make([]bool, 0, len(subs))
	srtpsOpened := make([]bool, 0, len(subs))

	for i := 0; i < len(subs); i++ {
		sub := subs[i]
		if b.isSecTripleAt(subs, i) {
			if !b.authenticateSender(header) {
				sampleDropLog("dds: demux unauthenticated sender drops secure triple datagram")

				return nil, nil, nil, changed, false
			}
			inner, tripleOK := b.tryOpenSecTriple(header, subs[i], subs[i+1], subs[i+2])
			if !tripleOK {
				sampleDropLog("dds: demux secure triple open failed, datagram dropped")

				return nil, nil, nil, changed, false
			}
			out = append(out, inner)
			verified = append(verified, true)
			srtpsOpened = append(srtpsOpened, srtpsWasOpened)
			changed = true
			i += 2

			continue
		}
		if IsProtectedSubmessageID(sub.ID) {
			sampleDropLog("dds: demux lone protected submessage %#02x, datagram dropped", sub.ID)

			return nil, nil, nil, changed, false
		}
		out = append(out, sub)
		verified = append(verified, false)
		srtpsOpened = append(srtpsOpened, srtpsWasOpened)
	}

	return out, verified, srtpsOpened, changed, true
}

// tryUnwrapSRTPS opens one whole-message SRTPS wrap at the head of subs.
//
// It reports handled=false when subs carries no whole-message wrap so
// the caller walks subs unchanged. When handled, ok=false means the
// caller must drop the whole datagram: the sender did not
// authenticate, or the wrap did not verify under any stored key.
func (b *Backend) tryUnwrapSRTPS(header rtps.Header, subs []rtps.RawSubmessage) ([]rtps.RawSubmessage, bool, bool) {
	if !secIsSRTPSWrapped(subs) {
		return subs, false, true
	}

	if !b.authenticateSender(header) {
		sampleDropLog("dds: demux unauthenticated sender drops srtps datagram")

		return nil, true, false
	}

	inner, ok := b.openSRTPSMessage(header, subs)
	if !ok {
		sampleDropLog("dds: demux srtps open failed, datagram dropped")

		return nil, true, false
	}

	return inner, true, true
}

// secSRTPSReplayTransformFlag namespaces SRTPS replay claims away from
// SEC-triple claims sharing the same store key, session, and suffix
// space, so one kind never burns the other's nonces. Wire transform
// ids stay small, so the top bit cannot collide with a real key id.
const secSRTPSReplayTransformFlag uint32 = 1 << 31

// participantOriginForHeader returns the participant GUID16 for one header prefix.
//
// SRTPS keys live under the participant GUID (header prefix plus the
// participant entity), matching the local participant GUID egress
// looks up. Writer-keyed records under the same prefix are tried as
// candidates after it, mirroring encrypted-triple candidate opens.
func participantOriginForHeader(header rtps.Header) [16]byte {
	var origin [16]byte

	copy(origin[:12], header.Prefix[:])
	copy(origin[12:16], participantEntityID[:])

	return origin
}

// openSRTPSMessage verifies and opens one whole-message SRTPS wrap.
//
// It mirrors openSecureTripleWithOrigin: candidate origins (the
// participant GUID first, then known writer GUIDs under the header
// prefix) try each stored revision of the wire transform id until
// the origin-bound AAD verifies, claiming the nonce (origin, SRTPS
// namespace, revision, session, suffix) before any open attempt via
// claimSecNonce and releasing it on failure so no failed attempt
// burns the nonce. The opened region is re-parsed as a full RTPS
// message under the same header; malformed inner framing after a
// successful verify still drops fail-closed. Callers gate on
// authenticateSender first.
//
// Wire-kind enforcement runs per candidate origin on the
// cryptographic success path (see checkSRTPSWireKind): the
// SRTPS_PREFIX kind must stay within the negotiated pin capability
// and satisfy the participant RTPS protection, else the claim
// releases and the wrap drops fail-closed.
func (b *Backend) openSRTPSMessage(header rtps.Header, subs []rtps.RawSubmessage) ([]rtps.RawSubmessage, bool) {
	b.mu.RLock()
	store := b.cryptoStore
	b.mu.RUnlock()

	if store == nil {
		return nil, false
	}

	prefixSub := subs[0]
	postfixSub := subs[len(subs)-1]
	middle := subs[1 : len(subs)-1]

	prefixFramed, err := secFrameSubmessage(prefixSub)
	if err != nil {
		return nil, false
	}

	postfixFramed, err := secFrameSubmessage(postfixSub)
	if err != nil {
		return nil, false
	}

	bodyRaw, err := secConcatFramedSubs(middle)
	if err != nil {
		return nil, false
	}

	prefixBody, err := secSubmessageBody(prefixFramed)
	if err != nil {
		return nil, false
	}

	prefix, err := secParsePrefix(prefixBody)
	if err != nil {
		return nil, false
	}

	baseKey := secReplayKey{
		origin:      participantOriginForHeader(header),
		transformID: prefix.transformID | secSRTPSReplayTransformFlag,
		session:     prefix.session,
		suffix:      binary.BigEndian.Uint64(prefix.iv[4:12]),
	}

	candidates := b.srtpsCandidateOrigins(header)

	for _, origin := range candidates {
		inner, ok := b.openSRTPSForOrigin(store, origin, baseKey, prefix, prefixFramed, bodyRaw, postfixFramed)
		if ok {
			hdr := header.Encode()
			rebuilt := append([]byte(nil), hdr[:]...)
			rebuilt = append(rebuilt, inner...)

			_, innerSubs, decErr := rtps.DecodeMessage(rebuilt, nil)
			if decErr != nil {
				return nil, false
			}

			return innerSubs, true
		}
	}

	return nil, false
}

// srtpsCandidateOrigins lists trial origins for one SRTPS wrap.
//
// The participant GUID leads because participant keys install under
// it; known writer GUIDs under the same prefix follow so writer-keyed
// records still open. Duplicates drop, preserving first-seen order.
func (b *Backend) srtpsCandidateOrigins(header rtps.Header) [][16]byte {
	out := [][16]byte{participantOriginForHeader(header)}

	for _, origin := range b.secureCandidateOrigins(header) {
		if !slices.Contains(out, origin) {
			out = append(out, origin)
		}
	}

	return out
}

// openSRTPSForOrigin tries every revision of one origin key for an SRTPS wrap.
//
// It claims the replay nonce per candidate revision before opening
// and releases it on crypto failure, mirroring
// openSecureTripleWithOrigin exactly.
func (b *Backend) openSRTPSForOrigin(
	store *crypto.KeyStore,
	origin [16]byte,
	baseKey secReplayKey,
	prefix secPrefix,
	prefixFramed, bodyRaw, postfixFramed []byte,
) ([]byte, bool) {
	latest, ok := store.LatestRevision(origin, prefix.transformID)
	if !ok {
		return nil, false
	}

	for rev := uint32(1); rev <= latest; rev++ {
		rec, err := store.Lookup(origin, prefix.transformID, rev)
		if err != nil {
			continue
		}

		replayKey := baseKey
		replayKey.origin = origin
		replayKey.revision = rev

		claimErr := b.claimSecNonce(replayKey)
		if claimErr != nil {
			continue
		}

		lookup := func(transformID, session uint32) ([]byte, []byte, error) {
			if transformID != prefix.transformID {
				return nil, nil, fmt.Errorf("dds: srtps key mismatch: %w", ErrSecuredTransformUnavailable)
			}
			return rec.SenderKey, rec.Salt, nil
		}

		opened, err := secUnwrapSRTPSMessage(prefixFramed, bodyRaw, postfixFramed, origin, lookup)
		if err == nil {
			kerr := b.checkSRTPSWireKind(prefix.kind)
			if kerr != nil {
				b.releaseSecNonce(replayKey)

				return nil, false
			}
			b.advanceSecSessionFloor(replayKey)

			return opened, true
		}

		b.releaseSecNonce(replayKey)
	}

	return nil, false
}

// knownInvalidSubmessage reports whether sub is a known invalid submessage.
// It validates via DecodeSubmessage; unknown ids never fail. A true result
// means the rest of the datagram must be dropped per 8.3.4.1 rule 6.
func knownInvalidSubmessage(sub rtps.RawSubmessage) bool {
	_, err := rtps.DecodeSubmessage(sub, nil)
	return err != nil
}

// handleInfoSrc validates one INFO_SRC submessage for dispatch.
//
// It decodes via rtps.DecodeInfoSrc and reports handled for a valid
// minimal-form INFO_SRC to skip, or invalid for a malformed INFO_SRC so
// the caller drops the rest of the datagram per 8.3.4.1 rule 6
// (fail-closed). The minimal 5 byte form carries version plus vendor
// only and no GUID prefix, so attribution stays with the RTPS header
// prefix; see attributionPrefixForDispatch. Verified against rtps.InfoSrc:
// the struct holds Major/Minor/Vendor only with no prefix bytes, so there
// is no identity to thread on this form. There is no identity
// override to thread on this form.
func handleInfoSrc(sub rtps.RawSubmessage) (handled, invalid bool) {
	if sub.ID != rtps.SubmessageInfoSrc {
		return false, false
	}
	src, err := rtps.DecodeInfoSrc(sub.Body, sub.Flags, nil)
	if err != nil {
		return false, true
	}
	sampleDropLog("dds: demux info_src version %d.%d vendor %#02x", src.Major, src.Minor, src.Vendor)
	return true, false
}

// attributionPrefixForDispatch returns the attribution prefix for one datagram.
//
// INFO_SRC on the minimal 5 byte form (reserved plus major plus minor plus
// vendor[2] per DDSI-RTPS 2.5 section 8.3.8.10, see rtps.InfoSrc) carries no
// GUID identity, so the RTPS header prefix remains the attribution source
// after handleInfoSrc validation. Verified: rtps.InfoSrc has only
// Major/Minor/Vendor fields with no prefix bytes, and DecodeInfoSrc accepts
// only that minimal form. Malformed INFO_SRC never reaches here: the caller
// drops the rest fail-closed on invalid. When a future full-form INFO_SRC
// carries a validated GUID prefix, demux must thread that identity as the
// routing key instead of the header; this helper stays the single
// attribution point so that override lands in one place. Minimal wiring
// today uses the header prefix as the demux routing key after handleInfoSrc
// skips valid INFO_SRC. Callers must use this helper instead of reading
// header.Prefix directly so attribution stays centralized.
func attributionPrefixForDispatch(header rtps.Header) GUIDPrefix {
	return GUIDPrefix(header.Prefix)
}

// routeBuiltinDiscovery enqueues SPDP and SEDP datagrams and reports cancellation.
//
// It scans all subs and enqueues the whole datagram once to SPDP when an
// SPDP builtin writer is present and once to SEDP when an SEDP builtin
// writer is present. HEARTBEAT from an SEDP builtin writer is answered
// with an ACKNACK requesting from its first sequence so reliable peers
// such as CycloneDDS send their endpoint DATA to this participant;
// without the ACK the peer heartbeats forever and its endpoints stay
// unknown. ACKNACK for SEDP writers is answered here and never reaches
// the user path, as are SPDP HEARTBEATs, which need no reply because
// periodic announces already drive matching. SEDP GAP advances tracking
// so gapped seq is not NACKed forever. User subs are left for
// enqueueUserSubs, so batched discovery plus user DATA in one datagram
// no longer drops the user sample. A known invalid submessage drops the
// rest of the datagram per 8.3.4.1 rule 6. It returns true only when ctx is
// cancelled.
func (b *Backend) routeBuiltinDiscovery(
	ctx context.Context,
	header rtps.Header,
	data []byte,
	subs []rtps.RawSubmessage,
	spdpCh chan []byte,
	sedpCh chan []byte,
) bool {
	spdpFound := false
	sedpFound := false

	for _, sub := range subs {
		if ctx.Err() != nil {
			return true
		}
		if knownInvalidSubmessage(sub) {
			b.bumpDemuxError()
			sampleDropLog("dds: demux builtin invalid submessage %#02x drops rest", sub.ID)
			break
		}
		handled, invalid := handleInfoSrc(sub)
		if invalid {
			b.bumpDemuxError()
			sampleDropLog("dds: demux builtin info_src invalid drops rest")
			break
		} else if handled {
			continue
		}
		if b.routeBuiltinSub(ctx, header, sub) {
			continue
		}
		if sub.ID != rtps.SubmessageData {
			continue
		}
		spdpFound, sedpFound = b.routeDiscoveryData(ctx, header, sub, data, spdpCh, sedpCh, spdpFound, sedpFound)
	}

	return false
}

// sendPlainNack queues one ACKNACK for a plain-path sequence gap.
//
// It answers late-join and loss gaps on vendor samples that bypass framed
// sequencing. It routes through the per-backend worker so the take path
// never blocks on the socket. Failures return loudly so the receiver counts
// them under a distinct reason instead of failing silently.
func (b *Backend) sendPlainNack(ctx context.Context, guid WriterGUID, base uint64) error {
	if base == 0 {
		return nil
	}

	err := b.queueUserAck(guid, b.readerEntityForWriter(guid), base, 0, nil)
	if err != nil {
		return fmt.Errorf("dds: plain nack queue: %w", err)
	}

	return nil
}

// routeBuiltinSub routes one discovery control submessage.
//
// It reports true when the submessage was fully handled and the caller
// must continue to the next submessage. When the security suite is
// enabled the sender must authenticate before a HEARTBEAT can move
// SEDP bounds or a GAP can advance tracking; unauthenticated senders
// are dropped here even on direct calls that bypass the dispatchRTPS
// plain-ingress gate. Tolerance mode keeps the legacy path.
func (b *Backend) routeBuiltinSub(ctx context.Context, header rtps.Header, sub rtps.RawSubmessage) bool {
	if sub.ID == rtps.SubmessageHeartbeat {
		if !b.authenticateSender(header) {
			b.bumpDemuxError()
			sampleDropLog("dds: demux unauthenticated builtin heartbeat dropped")

			return true
		}
		b.ackSedpHeartbeat(ctx, header, sub)
		return true
	}
	if skipDiscoveryControl(sub) {
		return true
	}
	if sub.ID == rtps.SubmessageGap {
		if !b.authenticateSender(header) {
			b.bumpDemuxError()
			sampleDropLog("dds: demux unauthenticated builtin gap dropped")

			return true
		}
		b.handleDiscoveryGap(header, sub)
		return true
	}
	return false
}

// handleDiscoveryGap advances SEDP tracking for one GAP submessage.
func (b *Backend) handleDiscoveryGap(header rtps.Header, sub rtps.RawSubmessage) {
	gap, ok := b.decodeDiscoveryGap(sub)
	if !ok {
		return
	}
	if !sedpBuiltinWriter(gap.WriterID) {
		return
	}
	var guid WriterGUID
	copy(guid[:12], header.Prefix[:])
	copy(guid[12:16], gap.WriterID[:])
	b.applySedpGaps(guid, gap.SkippedSequences())
}

// decodeDiscoveryGap decodes one SEDP GAP and reports decode failures.
func (b *Backend) decodeDiscoveryGap(sub rtps.RawSubmessage) (rtps.Gap, bool) {
	var drops rtps.Counter
	gap, err := rtps.DecodeGap(sub.Body, sub.Flags, &drops)
	if err != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp gap: %v", err)
		return rtps.Gap{}, false
	}
	return gap, true
}

// skipDiscoveryControl reports whether a submessage is ignorable discovery control.
//
// ACKNACK never routes to SPDP or SEDP data queues. SEDP HEARTBEAT is
// answered with an ACKNACK in routeBuiltinDiscovery before this check, so
// reaching here means a non-HEARTBEAT control submessage.
func skipDiscoveryControl(sub rtps.RawSubmessage) bool {
	return sub.ID == rtps.SubmessageHeartbeat || sub.ID == rtps.SubmessageAckNack
}

// snapshotRoutePorts returns a copy of unicast ports for one participant.
//
// It self-locks with RLock and is safe for concurrent use.
func (b *Backend) snapshotRoutePorts(prefix GUIDPrefix) []int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return append([]int(nil), b.routes[prefix]...)
}

// sendSedpAck unicasts one INFO_DST plus ACKNACK to the heartbeat sender.
//
// INFO_DST names the sender participant so the peer resolves the target
// writer; without it CycloneDDS logs not a connection and never sends
// endpoint DATA. The receipt fans out to every known route port because the
// route table stores bare ports and the peer may listen on metatraffic.
// A missing route counts a demux error loudly instead of silently dropping.
// Failures count a demux error and log without failing the loop.
// Discovery governance gates the plain send exactly like
// sedpSender.SendSEDP: protected discovery or liveliness drops the
// ack silently (the peer re-announces on its periodic loop, and
// under RTPS protection the send choke wraps the ack instead).
func (b *Backend) sendSedpAck(ctx context.Context, sender GUIDPrefix, ack rtps.RawSubmessage) {
	if ctx.Err() != nil {
		return
	}
	b.mu.RLock()
	domain := b.domainID
	b.mu.RUnlock()
	err := b.checkDiscoveryEgressAllowed(domain)
	if err != nil {
		sampleDropLog("dds: demux sedp ack dropped by discovery governance: %v", err)

		return
	}
	ports := b.snapshotRoutePorts(sender)
	if len(ports) == 0 {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp ack without route for %x", sender)
		return
	}
	uni := b.snapshotUnicast()
	if uni == nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp ack without transport")
		return
	}
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()
	if local == nil {
		return
	}
	var prefix [12]byte
	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])
	header := rtps.DefaultHeader(prefix)
	dst := rtps.RawSubmessage{
		ID:    rtps.SubmessageInfoDst,
		Flags: rtps.FlagLittleEndian,
		Body:  append([]byte(nil), sender[:]...),
	}
	msg, err := rtps.EncodeMessage(header, []rtps.RawSubmessage{dst, ack})
	if err != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp ack encode: %v", err)
		return
	}
	sent, last := b.sendToPortsForPrefix(ctx, uni, sender, ports, msg)
	if sent == 0 && last != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp ack send: %v", last)
	}
}

// ackSedpHeartbeat answers one SEDP or ParticipantMessage HEARTBEAT with an ACKNACK.
//
// It decodes the heartbeat and ignores non-builtin writers, self packets,
// and empty ranges. The ACK sets every bit from the next wanted sequence
// through last so the peer sends only missing endpoint DATA; once caught
// up the ACK is pure with the Final flag and the peer slows to keepalive
// pace. Without it a reliable peer heartbeats forever and its endpoints
// stay unknown. The ACK carries the matching builtin reader entity and
// fans out to every known route port with an INFO_DST naming the sender
// participant. Failures count a demux error and log without failing the loop.
// Heartbeat Counts gate replays and Last bounds never regress.
func (b *Backend) ackSedpHeartbeat(ctx context.Context, header rtps.Header, sub rtps.RawSubmessage) {
	var drops rtps.Counter
	beat, err := rtps.DecodeHeartbeat(sub.Body, sub.Flags, &drops)
	if err != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp heartbeat: %v", err)
		return
	}
	reader, ok := sedpBuiltinReaderForWriter(beat.WriterID)
	if !ok {
		if !isParticipantMessageWriter(beat.WriterID) {
			return
		}
		reader = participantMessageReader()
	}
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()
	if local == nil {
		return
	}
	sender := GUIDPrefix(header.Prefix)
	if sender == local.GUID().Prefix {
		return
	}
	if beat.FirstSequence == 0 || beat.LastSequence < beat.FirstSequence {
		return
	}
	var remote WriterGUID
	copy(remote[:12], header.Prefix[:])
	copy(remote[12:16], beat.WriterID[:])
	if !b.noteSedpHeartbeatBound(remote, beat) {
		return
	}
	base := b.sedpBase(remote, beat.FirstSequence)
	bitmap, numBits, _ := planSedpNack(base, beat.LastSequence)
	ack, err := b.buildAckSubmessage(remote, reader, base, numBits, bitmap, numBits == 0)
	if err != nil {
		b.bumpDemuxError()
		sampleDropLog("dds: demux sedp ack build: %v", err)
		return
	}
	b.sendSedpAck(ctx, sender, ack)
}

// sedpHeartbeatJumpWindow bounds how far one heartbeat may move the
// stored Last bound past the known writer high.
//
// The known high is the greater of the stored heartbeat Last and the
// highest SEDP DATA sequence noted for the writer. A spoofed heartbeat
// claiming a Last far past that high clamps to high plus this window
// instead of teleporting the bound, so the next legitimate heartbeat
// still passes the replay gate once its Count passes the stored
// count. Participant eviction deletes the bounds (see evictWriter),
// so a returning participant restarts from its own first heartbeat.
const sedpHeartbeatJumpWindow uint64 = 1024

// noteSedpHeartbeatBound records one SEDP heartbeat bound under lock.
//
// It reports false for replays (nonzero count at or below the last count
// with no new last sequence) so replayed heartbeats draw no ACK. Last and
// Count only move forward, so delayed heartbeats never reopen old ranges.
// Stored values clamp against the known writer high: Last advances at
// most sedpHeartbeatJumpWindow past it, and Count advances at most one
// past the stored count, so a crafted heartbeat cannot poison the
// bounds far enough to stall legitimate heartbeats. Table eviction logs
// after unlock so logging never holds the backend lock.
func (b *Backend) noteSedpHeartbeatBound(remote WriterGUID, beat rtps.Heartbeat) bool {
	b.mu.Lock()
	evicted, haveEvicted := b.prepareSedpHeartbeatTableLocked(remote)
	lastCount := b.sedpHeartbeatCount[remote]
	lastLast := b.sedpHeartbeatLast[remote]
	if isSedpHeartbeatReplay(beat, lastCount, lastLast) {
		b.mu.Unlock()
		logSedpHeartbeatEvict(evicted, haveEvicted)

		return false
	}

	clampedLast := clampSedpHeartbeatLastLocked(b, remote, beat, lastLast)
	if clampedLast > lastLast {
		b.sedpHeartbeatLast[remote] = clampedLast
	}
	if beat.Count != 0 && beat.Count > lastCount {
		b.sedpHeartbeatCount[remote] = clampSedpHeartbeatCount(beat.Count, lastCount)
	}

	b.mu.Unlock()
	logSedpHeartbeatEvict(evicted, haveEvicted)

	return true
}

// clampSedpHeartbeatLastLocked bounds one heartbeat LastSequence.
//
// The caller must hold b.mu. With a known writer high (stored
// heartbeat Last or noted DATA high) the result caps at that high plus
// sedpHeartbeatJumpWindow. On first sight it caps at the announced
// FirstSequence plus the same window, mirroring the GAP no-bound cap
// in sedpClampGapSeq.
func clampSedpHeartbeatLastLocked(b *Backend, remote WriterGUID, beat rtps.Heartbeat, lastLast uint64) uint64 {
	known := lastLast
	high, seen := b.sedpHighSeq[remote]
	if seen && high > known {
		known = high
	}

	base := known
	if base == 0 {
		base = beat.FirstSequence
	}

	limit := base + sedpHeartbeatJumpWindow
	if limit < base {
		limit = ^uint64(0)
	}

	if beat.LastSequence > limit {
		return limit
	}

	return beat.LastSequence
}

// clampSedpHeartbeatCount bounds one heartbeat Count advance.
//
// Counts increment by one per heartbeat, so the stored count advances
// at most one step per accepted heartbeat: a crafted huge count stores
// last plus one (or one on first sight), leaving the next legitimate
// counts ahead of the stored value instead of replay-suppressed.
func clampSedpHeartbeatCount(count, lastCount int32) int32 {
	if lastCount > 0 {
		if count > lastCount+1 {
			return lastCount + 1
		}
		return count
	}

	if count > 1 {
		return 1
	}

	return count
}

// prepareSedpHeartbeatTableLocked ensures heartbeat tables exist and caps them.
//
// The caller must hold b.mu for write. It returns the evicted guid for the
// caller to log after unlock.
func (b *Backend) prepareSedpHeartbeatTableLocked(remote WriterGUID) (WriterGUID, bool) {
	if b.sedpHeartbeatLast == nil {
		b.sedpHeartbeatLast = make(map[WriterGUID]uint64)
	}
	if b.sedpHeartbeatCount == nil {
		b.sedpHeartbeatCount = make(map[WriterGUID]int32)
	}

	_, seen := b.sedpHeartbeatLast[remote]
	if !seen {
		_, seenCount := b.sedpHeartbeatCount[remote]
		if !seenCount {
			evicted, haveEvicted := b.capSedpHeartbeatLocked(remote)

			return evicted, haveEvicted
		}
	}

	return WriterGUID{}, false
}

// isSedpHeartbeatReplay reports whether a heartbeat replays known state.
func isSedpHeartbeatReplay(beat rtps.Heartbeat, lastCount int32, lastLast uint64) bool {
	return beat.Count != 0 && lastCount != 0 && beat.Count <= lastCount && beat.LastSequence <= lastLast
}

// logSedpHeartbeatEvict logs one table eviction after unlock.
func logSedpHeartbeatEvict(evicted WriterGUID, haveEvicted bool) {
	if haveEvicted {
		log.Printf("dds: sedp heartbeat table full evict guid=%x", evicted)
	}
}

// routeDiscoveryData enqueues one DATA submessage to SPDP or SEDP when builtin.
//
// It returns updated found flags so the whole datagram enqueues at most
// once per path. Non-builtin DATA is left for the user path. In secure
// mode ParticipantGenericMessage DATA goes to the handshake driver and
// never to the user path (tolerance mode keeps the legacy path). The DATA
// decodes once via decodeDataOnce and the result is shared with sequence
// tracking so the same sub is not decoded twice.
func (b *Backend) routeDiscoveryData(
	ctx context.Context,
	header rtps.Header,
	sub rtps.RawSubmessage,
	data []byte,
	spdpCh chan []byte,
	sedpCh chan []byte,
	spdpFound bool,
	sedpFound bool,
) (bool, bool) {
	dataDecoded, ok := decodeDataOnce(sub)
	if !ok {
		if sub.ID == rtps.SubmessageData {
			sedpTracef("demux data non-builtin sub-id=%#02x len=%d", sub.ID, len(data))
		}
		return spdpFound, sedpFound
	}
	writer := dataDecoded.WriterID

	if writer == rtps.EntitySPDPWriter {
		sedpTracef("demux spdp-data writer=%02x%02x%02x%02x len=%d", writer[0], writer[1], writer[2], writer[3], len(data))
		if !spdpFound {
			b.enqueueSPDP(ctx, spdpCh, data)
			spdpFound = true
		}

		return spdpFound, sedpFound
	}

	if isParticipantGenericWriter(writer) && b.secureEnabled() {
		b.handleSecureGenericData(header, dataDecoded) //nolint:contextcheck // secure handshake sends are timeout-bounded fire-and-forget without caller context

		return spdpFound, sedpFound
	}

	if sedpBuiltinWriter(writer) {
		sedpTracef("demux sedp-data writer=%02x%02x%02x%02x len=%d", writer[0], writer[1], writer[2], writer[3], len(data))
		b.noteSedpDataWithSeq(header, writer, dataDecoded.SequenceNumber)
		if !sedpFound {
			b.enqueueSEDP(ctx, sedpCh, data)
			sedpFound = true
		}
	} else if sub.ID == rtps.SubmessageData {
		sedpTracef("demux user-data writer=%02x%02x%02x%02x len=%d", writer[0], writer[1], writer[2], writer[3], len(data))
	}

	return spdpFound, sedpFound
}

// noteSedpDataWithSeq records one pre-decoded DATA sequence for an SEDP writer.
//
// The caller decodes once via decodeDataOnce and shares the sequence so
// the same sub is not decoded twice.
func (b *Backend) noteSedpDataWithSeq(header rtps.Header, writer rtps.EntityID, seq uint64) {
	var guid WriterGUID
	copy(guid[:12], header.Prefix[:])
	copy(guid[12:16], writer[:])
	b.noteSedpSeq(guid, seq)
}

// sedpNackBitmap returns an all-ones bitmap for n samples.
//
// Bits run from the most significant bit per the RTPS sequence number set
// layout, so CycloneDDS reads the first samples as requested; LSB packing
// reads as all zero and never triggers a retransmit. Bits are capped at
// userAckBitsMax to bound work; SEDP sets stay far below the cap. The
// returned count fits the bitmap words exactly so the encoder accepts it.
func sedpNackBitmap(n uint64) ([]uint32, uint32) {
	if n > userAckBitsMax {
		n = userAckBitsMax
	}
	bits := uint32(n)
	words := (bits + 31) / 32
	out := make([]uint32, words)
	for i := range out {
		out[i] = 0xFFFFFFFF
	}
	rem := bits % 32
	if rem != 0 {
		out[len(out)-1] = ^uint32(0) << (32 - rem)
	}
	return out, bits
}

// participantMessageWriterID is the BuiltinParticipantMessage writer per 8.4.13.5.
//
// Participant-level builtins use the second entity byte like the SPDP
// participant writer (0x00,0x01,0x00,0xC2): P2M uses 0x02 there, mirroring
// the SEDP publications/subscriptions pattern with its own reader below.
// It is distinct from the SEDP Topics writer (0x00,0x00,0x02,0xC2) parsed
// by sedpBuiltinWriter.
var participantMessageWriterID = rtps.EntityID{0x00, 0x02, 0x00, 0xC2}

// participantMessageReaderID is the BuiltinParticipantMessage reader per 8.4.13.5.
var participantMessageReaderID = rtps.EntityID{0x00, 0x02, 0x00, 0xC7}

// isParticipantMessageWriter reports whether id is the liveliness writer.
func isParticipantMessageWriter(id rtps.EntityID) bool {
	return id == participantMessageWriterID
}

// isParticipantMessageReader reports whether id is the liveliness reader.
func isParticipantMessageReader(id rtps.EntityID) bool {
	return id == participantMessageReaderID
}

// participantMessageWriter returns the liveliness writer endpoint id.
func participantMessageWriter() rtps.EntityID {
	return participantMessageWriterID
}

// participantMessageReader returns the liveliness reader endpoint id.
func participantMessageReader() rtps.EntityID {
	return participantMessageReaderID
}

// participantGenericWriterID is the ParticipantGenericMessage writer for the
// DDS Security stateless plus volatile channels per 7.4 and 9.3.2.
//
// Participant-level builtins use the second entity byte: SPDP takes 0x01,
// BuiltinParticipantMessage (liveliness) takes 0x02, so the generic channel
// takes the next free value 0x03 with the usual builtin kind bytes 0xC2
// (writer) and 0xC7 (reader). It collides with neither the liveliness pair
// above nor the SEDP writers, which use second byte 0x00. No hand-wrapped
// fixture in this repo pins a generic entity id, so the allocation is free
// here; Cyclone interop naming for this entity is a deferred item.
var participantGenericWriterID = rtps.EntityID{0x00, 0x03, 0x00, 0xC2}

// participantGenericReaderID is the ParticipantGenericMessage reader.
var participantGenericReaderID = rtps.EntityID{0x00, 0x03, 0x00, 0xC7}

// isParticipantGenericWriter reports whether id is the generic writer.
func isParticipantGenericWriter(id rtps.EntityID) bool {
	return id == participantGenericWriterID
}

// participantGenericWriter returns the generic writer endpoint id.
func participantGenericWriter() rtps.EntityID {
	return participantGenericWriterID
}

// noteParticipantMessageData asserts manual liveliness for one incoming
// ParticipantMessage DATA sample.
//
// The writer prefix names the asserting participant. It asserts the
// receiver participant lease plus the changed monitor so manual writers
// stay alive without touching user DATA flow. A nil receiver is a no-op.
func (b *Backend) noteParticipantMessageData(header rtps.Header, dataDecoded *rtps.Data) {
	if dataDecoded == nil {
		return
	}
	b.mu.RLock()
	receiver := b.receiver
	b.mu.RUnlock()
	if receiver == nil {
		return
	}
	var prefix GUIDPrefix
	copy(prefix[:], header.Prefix[:])
	receiver.AssertParticipant(participantNameForWriter(writerGUIDFromPrefix(prefix, dataDecoded.WriterID)))
}

// writerGUIDFromPrefix joins a header prefix with a writer entity id.
func writerGUIDFromPrefix(prefix GUIDPrefix, entity rtps.EntityID) WriterGUID {
	var guid WriterGUID
	copy(guid[:12], prefix[:])
	copy(guid[12:16], entity[:])
	return guid
}

// sedpBuiltinReaderForWriter returns the builtin reader pairing with a writer.
//
// Publications writers pair with 0x000002c7, the Cyclone publications
// writer pairs with 0x000003c7, and the subscriptions writer
// pairs with 0x000004c7. It reports false for non SEDP writers so callers
// keep one validation point with sedpBuiltinWriter.
func sedpBuiltinReaderForWriter(writer rtps.EntityID) (rtps.EntityID, bool) {
	if !sedpBuiltinWriter(writer) {
		return rtps.EntityID{}, false
	}
	if writer[2] == sedpWriterEntityB14 {
		return rtps.EntityID{0x00, 0x00, sedpWriterEntityB14, 0xC7}, true
	}
	if writer[2] == sedpWriterEntityB14Alt {
		return rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Alt, 0xC7}, true
	}
	return rtps.EntityID{0x00, 0x00, sedpWriterEntityB14Cyclone, 0xC7}, true
}

// decodeDataOnce decodes one DATA submessage once and shares the result.
//
// It returns the decoded DATA for builtin checks plus sequence tracking so
// routeDiscoveryData and enqueueUserSubs do not decode the same sub twice.
// Non-DATA subs and decode failures report false.
func decodeDataOnce(sub rtps.RawSubmessage) (*rtps.Data, bool) {
	if sub.ID != rtps.SubmessageData {
		return nil, false
	}
	decoded, err := rtps.DecodeSubmessage(sub, nil)
	if err != nil || decoded.Data == nil {
		return nil, false
	}

	return decoded.Data, true
}

// preHandleUserSub checks invalidation and INFO_SRC before user handling.
// It reports handled for a valid INFO_SRC to skip, and invalid for a
// malformed INFO_SRC or other known invalid submessage to drop the rest
// per 8.3.4.1 rule 6 (fail-closed).
func preHandleUserSub(sub rtps.RawSubmessage) (handled, invalid bool) {
	if sub.ID == rtps.SubmessageInfoSrc {
		return handleInfoSrc(sub)
	}
	if knownInvalidSubmessage(sub) {
		return false, true
	}
	return false, false
}

// enqueueUserDataSub queues one user DATA sub and reports drop-rest.
// It decodes once and skips builtin writers. ParticipantMessage DATA
// authenticates the sender before asserting liveliness, so a spoofed
// prefix cannot keep a victim participant alive in secure mode.
// Decode failures drop the rest per 8.3.4.1 rule 6.
func (b *Backend) enqueueUserDataSub(ctx context.Context, header rtps.Header, sub rtps.RawSubmessage, dataCh chan dataItem) bool {
	dataDecoded, ok := decodeDataOnce(sub)
	if !ok {
		b.bumpDemuxError()
		sampleDropLog("dds: demux submessage decode failed")
		return true
	}
	writer := dataDecoded.WriterID
	if isParticipantMessageWriter(writer) {
		if !b.authenticateSender(header) {
			b.bumpDemuxError()
			sampleDropLog("dds: demux unauthenticated participant message dropped")

			return false
		}
		b.noteParticipantMessageData(header, dataDecoded)
		return false
	}
	if isParticipantGenericWriter(writer) && b.secureEnabled() {
		// Generic auth and volatile DATA belongs to the handshake driver
		// (routeDiscoveryData already fed it on the dispatch path) and must
		// never reach user TakeBytes. Direct callers that bypass dispatch
		// drop fail-closed here.
		sampleDropLog("dds: demux participant generic data dropped at user path")

		return false
	}
	if writer == rtps.EntitySPDPWriter || sedpBuiltinWriter(writer) {
		return false
	}
	b.enqueueDataWithDecoded(ctx, dataCh, header, dataDecoded)
	return false
}

// invalidUserControl reports whether one user control submessage fails
// its reliability decoder and must drop the rest of the datagram.
//
// It mirrors handleUserControl decoders in reliability.go (owned by the
// reliability agent) without touching that file: ACKNACK uses
// decodeUserAckNack, NACKFRAG uses decodeUserNackFrag, HEARTBEAT and GAP
// use rtps decoders, and DATA_FRAG uses rtps.DecodeDataFrag so a malformed
// fragment drops the rest fail-closed per 8.3.4.1 rule 6 instead of
// continuing to a trailing DATA. DecodeSubmessage in preHandleUserSub
// already covers the common malformed shapes, but the reliability decoders
// enforce stricter bounds (for example ack bits caps), so an invalid control
// that passes the generic decode still fails closed here per 8.3.4.1
// rule 6. Unknown ids never fail.
func invalidUserControl(sub rtps.RawSubmessage) bool {
	switch sub.ID {
	case rtps.SubmessageAckNack:
		_, err := decodeUserAckNack(sub.Body, sub.Flags)
		return err != nil
	case rtps.SubmessageNackFrag:
		_, err := decodeUserNackFrag(sub.Body, sub.Flags)
		return err != nil
	case rtps.SubmessageHeartbeat:
		var drops rtps.Counter
		_, err := rtps.DecodeHeartbeat(sub.Body, sub.Flags, &drops)
		return err != nil
	case rtps.SubmessageGap:
		var drops rtps.Counter
		_, err := rtps.DecodeGap(sub.Body, sub.Flags, &drops)
		return err != nil
	case rtps.SubmessageDataFrag:
		_, err := rtps.DecodeDataFrag(sub.Body, sub.Flags, nil)
		return err != nil
	default:
		return false
	}
}

// enqueueUserSubs queues each user DATA payload from decoded subs.
//
// Builtin SPDP and SEDP writers are skipped here because routeBuiltinDiscovery
// already enqueued the whole datagram for those paths. This keeps batched
// discovery plus user DATA from delivering builtin samples to TakeFrom.
// User control (ACKNACK, HEARTBEAT, GAP) routes to the reliability
// handler, not to dataCh, before DATA queueing. DATA_FRAG reassembles to
// one payload and queues to dataCh when complete. DATA decodes once via
// decodeDataOnce and the result is shared with enqueueData so the same sub
// is not decoded twice. A known invalid submessage drops the rest of the
// datagram per 8.3.4.1 rule 6. SEC triples (SEC_PREFIX plus body plus
// SEC_POSTFIX per 9.5.3) authenticate the sender per 9.4.2.4 before any
// trial-open: unauthenticated senders drop the rest fail-closed without
// decrypt side effects, then open with origin-bound AAD via
// openSecureTripleWithOrigin; failures drop the rest fail-closed.
func (b *Backend) enqueueUserSubs(
	ctx context.Context,
	header rtps.Header,
	subs []rtps.RawSubmessage,
	dataCh chan dataItem,
) {
	for i := 0; i < len(subs); i++ {
		err := ctx.Err()
		if err != nil {
			return
		}
		sub := subs[i]
		if b.isSecTripleAt(subs, i) {
			if !b.authenticateSender(header) {
				b.bumpDemuxError()
				sampleDropLog("dds: demux unauthenticated sender drops secure triple rest")
				break
			}
			inner, consumed, ok := b.openSecTripleAt(header, subs, i)
			if !ok {
				b.bumpDemuxError()
				sampleDropLog("dds: demux secure triple open failed drops rest")
				break
			}
			i += consumed
			sub = inner
		}
		if b.processOneUserSub(ctx, header, sub, dataCh) {
			break
		}
	}
}

// processOneUserSub handles one non-SEC user submessage.
//
// It reports true when the rest of the datagram must drop per 8.3.4.1
// rule 6 (invalid submessage, invalid control, or DATA decode failure
// that drops rest). Handled controls and non-DATA subs report false
// to continue.
func (b *Backend) processOneUserSub(ctx context.Context, header rtps.Header, sub rtps.RawSubmessage, dataCh chan dataItem) bool {
	handled, invalid := preHandleUserSub(sub)
	if invalid {
		b.bumpDemuxError()
		sampleDropLog("dds: demux user invalid submessage %#02x drops rest", sub.ID)
		return true
	}
	if handled {
		return false
	}
	if invalidUserControl(sub) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux user control invalid %#02x drops rest", sub.ID)
		return true
	}
	if b.handleUserControl(ctx, header, sub, dataCh) {
		return false
	}
	if sub.ID != rtps.SubmessageData {
		return false
	}
	return b.enqueueUserDataSub(ctx, header, sub, dataCh)
}

// openSecTripleAt opens the SEC triple starting at i when present.
//
// It returns the inner submessage, the extra subs consumed (2 for a
// triple), and whether the open succeeded. Bounds failures report
// not-ok so the caller drops rest fail-closed.
func (b *Backend) openSecTripleAt(header rtps.Header, subs []rtps.RawSubmessage, i int) (rtps.RawSubmessage, int, bool) {
	if i+2 >= len(subs) {
		return rtps.RawSubmessage{}, 0, false
	}
	inner, ok := b.tryOpenSecTriple(header, subs[i], subs[i+1], subs[i+2])
	if !ok {
		return rtps.RawSubmessage{}, 0, false
	}
	return inner, 2, true
}

// isSecTripleAt reports whether subs at i starts a SEC triple per 9.5.3.
func (b *Backend) isSecTripleAt(subs []rtps.RawSubmessage, i int) bool {
	if i+2 >= len(subs) {
		return false
	}
	if subs[i].ID != secPrefixID {
		return false
	}
	if subs[i+2].ID != secPostfixID {
		return false
	}
	return true
}

// tryOpenSecTriple opens one SEC triple with origin-bound AAD.
//
// It reconstructs framed bytes for each sub, derives the origin as
// the 16 byte sender GUID, and opens via openSecureTripleWithOrigin
// per 10.5.3.3. Signed bodies (plaintext bearing submessages) derive
// the origin from the header prefix plus the inner writer id; encrypted bodies
// (SEC_BODY) try each known writer with a matching prefix and
// return the first success. Failures deny fail-closed.
func (b *Backend) tryOpenSecTriple(header rtps.Header, prefixSub, bodySub, postfixSub rtps.RawSubmessage) (rtps.RawSubmessage, bool) {
	prefixFramed, err := secFrameSubmessage(prefixSub)
	if err != nil {
		return rtps.RawSubmessage{}, false
	}
	bodyFramed, err := secFrameSubmessage(bodySub)
	if err != nil {
		return rtps.RawSubmessage{}, false
	}
	postfixFramed, err := secFrameSubmessage(postfixSub)
	if err != nil {
		return rtps.RawSubmessage{}, false
	}
	if bodySub.ID != secBodyID {
		inner, ok := b.openSignedTriple(header, bodySub, prefixFramed, bodyFramed, postfixFramed)
		if ok {
			return inner, true
		}
		return b.openWithCandidates(header, prefixFramed, bodyFramed, postfixFramed)
	}
	return b.openWithCandidates(header, prefixFramed, bodyFramed, postfixFramed)
}

// openSignedTriple opens a signed triple via the inner writer id.
//
// Any bearing submessage kind (DATA, DATA_FRAG, HEARTBEAT, GAP) derives
// the origin the same way: header prefix plus the writer entity named
// in the plaintext signed body. Sealed repairs and heartbeats rely on
// this for DATA_FRAG and HEARTBEAT bodies, which are not DATA and so
// cannot use decodeDataOnce. Non-bearing bodies fall back to the
// candidate trial-open in the caller and fail closed there.
func (b *Backend) openSignedTriple(header rtps.Header, bodySub rtps.RawSubmessage, prefixFramed, bodyFramed, postfixFramed []byte) (rtps.RawSubmessage, bool) {
	writerID, ok := plainSubWriter(bodySub)
	if !ok {
		return rtps.RawSubmessage{}, false
	}
	var origin [16]byte
	copy(origin[:12], header.Prefix[:])
	copy(origin[12:16], writerID[:])
	opened, err := b.openSecureTripleWithOrigin(prefixFramed, bodyFramed, postfixFramed, origin)
	if err != nil {
		return rtps.RawSubmessage{}, false
	}
	raw, err := framedBytesToRaw(opened)
	if err != nil {
		return rtps.RawSubmessage{}, false
	}
	return raw, true
}

// openWithCandidates trial-opens with each candidate origin.
func (b *Backend) openWithCandidates(header rtps.Header, prefixFramed, bodyFramed, postfixFramed []byte) (rtps.RawSubmessage, bool) {
	for _, origin := range b.secureCandidateOrigins(header) {
		opened, err := b.openSecureTripleWithOrigin(prefixFramed, bodyFramed, postfixFramed, origin)
		if err != nil {
			continue
		}
		raw, err := framedBytesToRaw(opened)
		if err != nil {
			continue
		}
		return raw, true
	}
	return rtps.RawSubmessage{}, false
}

// secureCandidateOrigins lists candidate 16 byte origins for one header.
//
// It returns known writer GUIDs with a matching participant prefix
// so encrypted SEC bodies (which hide the writer id) trial-open
// against each. Unknown prefixes yield the header prefix plus zero
// entity so the open still fails closed instead of skipping.
func (b *Backend) secureCandidateOrigins(header rtps.Header) [][16]byte {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()
	var out [][16]byte
	if sedpIdx != nil {
		for _, ep := range sedpIdx.RemoteEndpoints() {
			if ep.IsReader {
				continue
			}
			var epPrefix [12]byte
			copy(epPrefix[:], ep.ID.Prefix[:])
			var hdrPrefix [12]byte
			copy(hdrPrefix[:], header.Prefix[:])
			if epPrefix != hdrPrefix {
				continue
			}
			var origin [16]byte
			copy(origin[:12], ep.ID.Prefix[:])
			copy(origin[12:16], ep.ID.Entity[:])
			out = append(out, origin)
		}
	}
	if len(out) == 0 {
		var zero [16]byte
		copy(zero[:12], header.Prefix[:])
		out = append(out, zero)
	}
	return out
}

// enqueueData decodes one submessage and queues its DATA payload.
//
// It records the outer RTPS seq for ACK base so later HEARTBEATs can be
// answered without changing best effort Take ordering. Tracking advances
// only after successful enqueue; on queue-full drop the sample stays
// unmarked as received so a later NACK can repair it, and the drop counts
// a demux error loudly instead of silently vanishing. The sub decodes once
// and empty payloads count loudly instead of dropping silently.
func (b *Backend) enqueueData(
	ctx context.Context,
	dataCh chan dataItem,
	header rtps.Header,
	sub rtps.RawSubmessage,
) {
	decoded, ok := decodeDataOnce(sub)
	if !ok {
		b.bumpDemuxError()
		sampleDropLog("dds: demux submessage decode failed")
		return
	}

	b.enqueueDataWithDecoded(ctx, dataCh, header, decoded)
}

// authenticateSender reports whether one datagram sender passes authentication.
//
// A nil or disabled suite keeps tolerance mode: every sender passes and
// dispatch stays byte-identical. When the suite is enabled the sender
// prefix must authenticate through the suite identity check, which
// already requires both a validated certificate and a verified handshake
// when a manager is wired (see Suite.isAuthenticated). A handshake-only
// pass without Suite.IsAuthenticated never authorizes, so a
// handshake-complete-but-unverified peer stays denied fail-closed.
// Unauthenticated senders fail-closed here before self-sample suppression
// runs, so a spoofed local prefix cannot reach the self path without
// authentication.
func (b *Backend) authenticateSender(header rtps.Header) bool {
	b.mu.RLock()
	suite := b.secSuite
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return true
	}
	prefix := attributionPrefixForDispatch(header)
	identity := canonicalBackendIdentity(hex.EncodeToString(prefix[:]))
	return suite.IsAuthenticated(identity)
}

// unknownWriterAllowed reports whether DATA from one writer may queue
// without a confirmed SEDP remote.
//
// Tolerance mode (nil or disabled suite) keeps the provisional fast-path:
// unknown writers queue and the take path installs a provisional record.
// When the suite is enabled the fast-path closes: unknown writers drop
// fail-closed until SEDP confirms them.
func (b *Backend) unknownWriterAllowed(guid WriterGUID) bool {
	b.mu.RLock()
	suite := b.secSuite
	sedpIdx := b.sedp
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return true
	}
	if sedpIdx == nil {
		return false
	}
	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])
	for _, ep := range sedpIdx.RemoteEndpoints() {
		if ep.IsReader {
			continue
		}
		if ep.ID == want {
			return true
		}
	}
	return false
}

// knownRemoteReaderAllowed reports whether ACKNACK/NACKFRAG from one
// remote reader may trigger repair.
//
// Tolerance mode (nil or disabled suite) allows every reader, keeping
// the plain flow byte-identical. When the suite is enabled the reader
// endpoint must be a confirmed SEDP remote: ACKNACK and NACKFRAG name
// the local writer plus this remote reader, so the writer-side
// unknownWriterAllowed gate (which matches writer endpoints) cannot
// approve them; the confirmed-reader check is their counterpart, on
// top of the sender authentication gate in handleUserControl.
func (b *Backend) knownRemoteReaderAllowed(guid WriterGUID) bool {
	b.mu.RLock()
	suite := b.secSuite
	sedpIdx := b.sedp
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return true
	}
	if sedpIdx == nil {
		return false
	}
	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])
	for _, ep := range sedpIdx.RemoteEndpoints() {
		if !ep.IsReader {
			continue
		}
		if ep.ID == want {
			return true
		}
	}
	return false
}

// feedOwnershipForWriter records wire ownership for one confirmed writer.
//
// SEDP match populates the endpoint ownership kind (PID 0x0011 via
// RxOWire) and strength (PID 0x0012); this forwards both to the
// receiver so OfferOwnership arbitration at take time uses wire
// values instead of defaults. Unknown writers and reader endpoints
// record nothing, keeping tolerance flow unchanged.
func (b *Backend) feedOwnershipForWriter(guid WriterGUID) {
	b.mu.RLock()
	receiver := b.receiver
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if receiver == nil || sedpIdx == nil {
		return
	}

	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])

	for _, ep := range sedpIdx.RemoteEndpoints() {
		if ep.IsReader || ep.ID != want {
			continue
		}

		if ep.HasOwnershipStrength {
			receiver.SetOwnershipStrength(guid, ep.OwnershipStrength)
		}

		kind := OwnershipShared
		if ep.RxOWire != nil && ep.RxOWire.OwnershipKind == writerQoSOwnershipExclusive {
			kind = OwnershipExclusive
		}

		err := receiver.SetOwnershipWriterKind(guid, kind)
		if err != nil {
			sampleDropLog("dds: ownership writer kind record failed guid=%x: %v", guid, err)
		}

		return
	}
}

// partitionAllowsDelivery reports whether one writer may deliver by partition.
//
// It resolves the writer endpoint and allows delivery when a local reader
// shares the DDS topic plus a common partition via SEDPEndpointsMatch,
// which gates partitions alongside type, hash, and QoS. Unknown writers,
// a nil index, or topics with no local endpoints allow here so tolerance
// dispatch stays byte-identical; the take path re-checks with its own
// provisional gate. Post-discovery (writer known plus local readers for
// the topic) the gate is strict: same topic on different partitions never
// delivers. Unknown writers with no index must still pass the topic
// default-partition check once discovery exists; pre-discovery they pass
// so flow never starves. Partition isolation therefore scopes retention
// and demux by the discovery route key (PartitionRouteKeyForEndpoint)
// without starving pre-discovery flow.
func (b *Backend) partitionAllowsDelivery(guid WriterGUID) bool {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()
	if sedpIdx == nil {
		return true
	}
	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])
	var writer *SEDPEndpoint
	for _, ep := range sedpIdx.RemoteEndpoints() {
		if ep.IsReader {
			continue
		}
		if ep.ID == want {
			found := ep
			writer = &found
			break
		}
	}
	if writer == nil {
		return true
	}
	locals := sedpIdx.LocalEndpoints()
	anyForTopic := false
	for _, local := range locals {
		if !local.IsReader {
			continue
		}
		if local.DDSTopic != writer.DDSTopic {
			continue
		}
		anyForTopic = true
		if SEDPEndpointsMatch(local, *writer) {
			return true
		}
	}
	return !anyForTopic
}

// backendRouteKeyForWriter resolves the partition route key for one writer.
//
// It returns the PartitionRouteKeyForEndpoint for the confirmed SEDP remote,
// or false when the writer is unknown so callers keep tolerance flow.
func (b *Backend) backendRouteKeyForWriter(guid WriterGUID) (string, bool) {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()
	if sedpIdx == nil {
		return "", false
	}
	var want SEDPGUID
	copy(want.Prefix[:], guid[:12])
	copy(want.Entity[:], guid[12:16])
	for _, ep := range sedpIdx.RemoteEndpoints() {
		if ep.IsReader {
			continue
		}
		if ep.ID == want {
			key, err := PartitionRouteKeyForEndpoint(ep.DDSTopic, ep.Partitions)
			if err != nil {
				return "", false
			}
			return key, true
		}
	}
	return "", false
}

// maxPartitionRouteKeys bounds remembered per-writer partition keys.
//
// Writers churn GUIDs; without a bound the map grows for the backend
// lifetime. At the cap one older entry evicts loudly (its writer
// simply re-derives the key on its next DATA).
const maxPartitionRouteKeys = 4096

// rekeyBackendRetention evicts backend retention when the partition route changes.
//
// Retention (repair history, remote contiguity, frag send, SEDP high seq)
// scopes by PartitionRouteKeyForEndpoint so a GUID reused across partitions
// never inherits another partition's sequences. Unchanged keys and unknown
// writers are no-ops, keeping tolerance flow byte-identical.
func (b *Backend) rekeyBackendRetention(guid WriterGUID) {
	key, ok := b.backendRouteKeyForWriter(guid)
	if !ok {
		return
	}
	b.mu.Lock()
	if b.partitionRouteKeys == nil {
		b.partitionRouteKeys = make(map[WriterGUID]string)
	}
	prev, seen := b.partitionRouteKeys[guid]
	if seen && prev == key {
		b.mu.Unlock()
		return
	}
	evictedVictim, haveVictim := b.evictPartitionRouteVictimLocked(seen)
	b.partitionRouteKeys[guid] = key
	history := b.repairHistory
	fragReasm := b.fragReasm
	delete(b.remoteTrack, guid)
	delete(b.sedpHighSeq, guid)
	delete(b.sedpHeartbeatLast, guid)
	delete(b.sedpHeartbeatCount, guid)
	for k := range b.fragSend {
		if k.guid == guid {
			delete(b.fragSend, k)
		}
	}
	b.mu.Unlock()
	if haveVictim {
		sampleDropLog("dds: partition route key table full evict guid=%x", evictedVictim)
	}
	if history != nil {
		history.evict(guid)
	}
	if fragReasm != nil {
		fragReasm.evictGuid(guid)
	}
}

// evictPartitionRouteVictimLocked drops one arbitrary route-key entry
// at the cap so a new writer can record its key.
//
// The caller must hold b.mu and calls this only for unseen writers.
// It reports false when the writer was seen or the table is below
// maxPartitionRouteKeys. The evicted writer simply re-derives its
// key on its next DATA.
func (b *Backend) evictPartitionRouteVictimLocked(seen bool) (WriterGUID, bool) {
	if seen || len(b.partitionRouteKeys) < maxPartitionRouteKeys {
		return WriterGUID{}, false
	}

	for victim := range b.partitionRouteKeys {
		delete(b.partitionRouteKeys, victim)

		return victim, true
	}

	return WriterGUID{}, false
}

// enqueueDataWithDecoded queues one pre-decoded DATA payload.
//
// The caller decodes once via decodeDataOnce and shares the result so the
// same sub is not decoded twice. Authentication runs before self-sample
// suppression when the suite is enabled so spoofed prefixes fail-closed
// instead of reaching the self path; tolerance mode keeps the legacy
// order byte-identically. Unknown writers queue on the provisional
// fast-path in tolerance mode and drop fail-closed when the suite is
// enabled. Partition matching scopes demux by route key after the writer
// resolves. Self loopback with the local prefix drops before Take so a
// publisher never takes its own sample.
func (b *Backend) enqueueDataWithDecoded(
	ctx context.Context,
	dataCh chan dataItem,
	header rtps.Header,
	dataDecoded *rtps.Data,
) {
	if dataDecoded == nil || len(dataDecoded.Payload) == 0 {
		b.bumpDemuxError()
		sampleDropLog("dds: demux data empty payload")
		return
	}

	if dataDecoded.SequenceNumber == 0 {
		b.bumpDemuxError()
		sampleDropLog("dds: demux data sequence 0")

		return
	}

	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if !b.authenticateSender(header) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux unauthenticated sender dropped seq=%d", dataDecoded.SequenceNumber)

		return
	}

	if local != nil && attributionPrefixForDispatch(header) == local.GUID().Prefix {
		b.bumpDemuxError()
		sampleDropLog("dds: demux self data loopback dropped seq=%d", dataDecoded.SequenceNumber)

		return
	}

	var guid WriterGUID

	attr := attributionPrefixForDispatch(header)
	copy(guid[:12], attr[:])
	copy(guid[12:16], dataDecoded.WriterID[:])

	b.rekeyBackendRetention(guid)

	if !b.unknownWriterAllowed(guid) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux unknown writer dropped seq=%d guid=%x", dataDecoded.SequenceNumber, guid)

		return
	}

	if !b.partitionAllowsDelivery(guid) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux partition mismatch dropped seq=%d guid=%x", dataDecoded.SequenceNumber, guid)

		return
	}

	b.feedOwnershipForWriter(guid)

	if b.isRemoteDataDuplicate(guid, dataDecoded.SequenceNumber) {
		sampleDropLog("dds: demux data duplicate guid=%x seq=%d", guid, dataDecoded.SequenceNumber)

		return
	}

	payload := append([]byte(nil), dataDecoded.Payload...)

	queued := enqueueBestEffort(ctx, dataCh, dataItem{guid: guid, seq: dataDecoded.SequenceNumber, payload: payload})
	if !queued {
		b.bumpDemuxError()
		sampleDropLog("dds: demux data queue full guid=%x seq=%d", guid, dataDecoded.SequenceNumber)

		return
	}

	b.maybePromptNackOnData(guid, dataDecoded.SequenceNumber)
	b.noteRemoteData(guid, dataDecoded.SequenceNumber)
}

// ReportLiveliness reports local endpoint liveliness on the SEDP path.
func (b *Backend) ReportLiveliness(ctx context.Context, report dataplane.LivelinessReport) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: report liveliness: %w", err)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return fmt.Errorf("dds: report liveliness after close: %w", dataplane.ErrBackendClosed)
	}

	if !b.joined {
		return fmt.Errorf("dds: report liveliness before join: %w", dataplane.ErrNotJoined)
	}

	if b.lastGen == nil {
		b.lastGen = make(map[string]uint64)
	}
	if b.lastAlive == nil {
		b.lastAlive = make(map[string]bool)
	}
	if b.leases == nil {
		b.leases = make(map[string]time.Time)
	}

	var now time.Time
	if b.clock != nil {
		now = b.clock.Now()
	} else {
		now = time.Now()
	}

	last, seen := b.lastGen[report.ParticipantName]
	if !seen {
		b.lastGen[report.ParticipantName] = report.Generation
		b.lastAlive[report.ParticipantName] = report.Alive
		b.leases[report.ParticipantName] = now

		return nil
	}

	if report.Generation > last {
		b.lastGen[report.ParticipantName] = report.Generation
		b.lastAlive[report.ParticipantName] = report.Alive
		b.leases[report.ParticipantName] = now

		return nil
	}

	if report.Generation == last && report.Alive == b.lastAlive[report.ParticipantName] {
		return nil
	}

	return fmt.Errorf(
		"dds: stale generation %d for %q: %w",
		report.Generation,
		report.ParticipantName,
		dataplane.ErrStaleGeneration,
	)
}

// snapshotPublish returns publisher state under lock as one struct.
//
// It self-locks with RLock and is safe for concurrent use. SEDPEndpoint
// values from the index are clones; callers must treat them as must-not-
// copy snapshots and never retain internal storage.
func (b *Backend) snapshotPublish() publishSnapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return publishSnapshot{
		publisher:  b.publisher,
		sedp:       b.sedp,
		domain:     b.domainID,
		live:       b.uni != nil && b.mcast != nil && b.local != nil,
		routeCount: len(b.routes),
	}
}

// sedpTypeHashStatic maps IDL names to known Jazzy type hashes.
//
// The table backs sedpTypeHashForIDL so the lookup stays a map fetch
// instead of a wide switch.
var sedpTypeHashStatic = map[string]string{
	"std_msgs__msg__Int32":                                  "RIHS01_b6578ded3c58c626cfe8d1a6fb6e04f706f97e9f03d2727c9ff4e74b1cef0deb",
	"std_msgs__msg__Float64":                                "RIHS01_705ba9c3d1a09df43737eb67095534de36fd426c0587779bda2bc51fe790182a",
	"std_msgs__msg__Bool":                                   "RIHS01_feb91e995ff9ebd09c0cb3d2aed18b11077585839fb5db80193b62d74528f6c9",
	"std_msgs__msg__Int16":                                  "RIHS01_1dcc3464e47c288a55f943a389d337cdb06804de3f5cd7a266b0de718eee17e5",
	"std_msgs__msg__Int64":                                  "RIHS01_8cd1048c2f186b6bd9a92472dc1ce51723c0833a221e2b7aecfff111774f4b49",
	"std_msgs__msg__UInt8":                                  "RIHS01_6138bd83d8c3569cb80a667db03cfc1629f529fee79d944c39c34e352e72f010",
	"std_msgs__msg__Int8":                                   "RIHS01_26525065a403d972cb672f0777e333f0c799ad444ae5fcd79e43d1e73bd0f440",
	"std_msgs__msg__UInt16":                                 "RIHS01_08a406e4b022bc22e907f985d6a9e9dd1d4fbecae573549cf49350113e7757b1",
	"std_msgs__msg__UInt32":                                 "RIHS01_a5c874829b752bc5fa190024b0ad76f578cc278271e855c7d02a818b3516fb4a",
	"std_msgs__msg__UInt64":                                 "RIHS01_fbdc52018fc13755dce18024d1a671c856aa8b4aaf63adfb095b608f98e8c943",
	"std_msgs__msg__Float32":                                "RIHS01_7170d3d8f841f7be3172ce5f4f59f3a4d7f63b0447e8b33327601ad64d83d6e2",
	"std_msgs__msg__Char":                                   "RIHS01_3ad2d04dd29ba19d04b16659afa3ccaedd691914b02a64e82e252f2fa6a586a9",
	"std_msgs__msg__Byte":                                   "RIHS01_41e1a3345f73fe93ede006da826a6ee274af23dd4653976ff249b0f44e3e798f",
	"std_msgs__msg__Empty":                                  "RIHS01_20b625256f32d5dbc0d04fee44f43c41e51c70d3502f84b4a08e7a9c26a96312",
	"std_msgs__msg__Header":                                 "RIHS01_f49fb3ae2cf070f793645ff749683ac6b06203e41c891e17701b1cb597ce6a01",
	"std_msgs__msg__ColorRGBA":                              "RIHS01_77a7a5b9ae477306097665106e0413ba74440245b1f3d0c6d6405fe5c7813fe8",
	"std_msgs__msg__MultiArrayDimension":                    "RIHS01_5e773a60a4c7fc8a54985f307c7837aa2994252a126c301957a24e31282c9cbe",
	"std_msgs__msg__MultiArrayLayout":                       "RIHS01_4c66e6f78e740ac103a94cf63259f968e48c617e7699e829b63c21a5cb50dac6",
	"std_msgs__msg__ByteMultiArray":                         "RIHS01_972fec7f50ab3c1d06783c228e79e8a9a509021708c511c059926261ada901d4",
	"std_msgs__msg__Float32MultiArray":                      "RIHS01_0599f6f85b4bfca379873a0b4375a0aca022156bd2d7021275d116ed1fa8bfe0",
	"std_msgs__msg__Float64MultiArray":                      "RIHS01_1025ddc6b9552d191f89ef1a8d2f60f3d373e28b283d8891ddcc974e8c55397f",
	"std_msgs__msg__Int16MultiArray":                        "RIHS01_b58810e8e5b90fb19a5062469eb8409f5ab11a446d60de7157a1457e52a076ce",
	"std_msgs__msg__Int32MultiArray":                        "RIHS01_84a7346323525d1b4dfca899df3820f245e54009dac5a6b69217d14fdefd1701",
	"std_msgs__msg__Int64MultiArray":                        "RIHS01_e60f9fe34d697f0939ad49d33158693c1277fbac0e2f04b7c2995dc21c89b422",
	"std_msgs__msg__Int8MultiArray":                         "RIHS01_f21998d4b492abd63330765d75d5831238d400740386f651f13a872a4d2188db",
	"std_msgs__msg__UInt16MultiArray":                       "RIHS01_94fe73428ec63baecc774f8fb82406123e9291cf728f1b7c91caf5335129492b",
	"std_msgs__msg__UInt32MultiArray":                       "RIHS01_6c2577c7ad3cbdcc2164a41c12f1d5ad314ea320f3fb1ee47e78019fe16bb5b0",
	"std_msgs__msg__UInt64MultiArray":                       "RIHS01_fc1c685c2f76bdc6983da025cb25d2db5fb5157b059e300f6d957d86f981b366",
	"std_msgs__msg__UInt8MultiArray":                        "RIHS01_5687e861b8d307a5e48b7515467ae7a5fc2daf805bd0ce6d8e9e604bade9f385",
	"builtin_interfaces__msg__Time":                         "RIHS01_b106235e25a4c5ed35098aa0a61a3ee9c9b18d197f398b0e4206cea9acf9c197",
	"builtin_interfaces__msg__Duration":                     "RIHS01_e8d009f659816f758b75334ee1a9ca5b5c0b859843261f14c7f937349599d93b",
	"geometry_msgs__msg__Vector3":                           "RIHS01_cc12fe83e4c02719f1ce8070bfd14aecd40f75a96696a67a2a1f37f7dbb0765d",
	"geometry_msgs__msg__PointStamped":                      "RIHS01_4c0296af86e01e562e9e0405d138a01537247580076c58ea38d7923ac1045897",
	"geometry_msgs__msg__Point":                             "RIHS01_6963084842a9b04494d6b2941d11444708d892da2f4b09843b9c43f42a7f6881",
	"geometry_msgs__msg__Point32":                           "RIHS01_2fc4db7cae16a4582c79a56b66173a8d48d52c7dc520ddc55a0d4bcf2a4bfdbc",
	"geometry_msgs__msg__Accel":                             "RIHS01_dc448243ded9b1fcbcca24aba0c22f013dae06c354ba2d849571c0a2a3f57ca0",
	"geometry_msgs__msg__Inertia":                           "RIHS01_2ddd5dab5c347825ba2e56c895ddccfd0b8efe53ae931bf67f905529930b4bd7",
	"geometry_msgs__msg__Polygon":                           "RIHS01_3782f9f0bf044964d692d6c017d705e37611afb1f0bf6a9dee248a7dda0f784a",
	"geometry_msgs__msg__Transform":                         "RIHS01_beb83fbe698636351461f6f35d1abb20010c43d55374d81bd041f1ba2581fddc",
	"geometry_msgs__msg__Wrench":                            "RIHS01_018e8519d57c16adbe97c9fe1460ef21fec7e31bc541de3d653a35895677ce52",
	"geometry_msgs__msg__AccelWithCovariance":               "RIHS01_230d51bd53bc36f260574e73b42941cefe44684753480b6fc330c032c5db5997",
	"geometry_msgs__msg__PoseWithCovariance":                "RIHS01_9a7c0fd234b7f45c6098745ecccd773ca1085670e64107135397aee31c02e1bb",
	"geometry_msgs__msg__TwistWithCovariance":               "RIHS01_49f574f033f095d8b6cd1beaca5ca7925e296e84af1716d16c89d38b059c8c18",
	"geometry_msgs__msg__AccelStamped":                      "RIHS01_ef1df9eabae0a708cc049a061ebcddc4e2a5f745730100ba680e086a9698b165",
	"geometry_msgs__msg__AccelWithCovarianceStamped":        "RIHS01_61c9ad8928e71dd95ce791b2f02809ee2a0bbcc42cd0e4047fd00a822a08e444",
	"geometry_msgs__msg__InertiaStamped":                    "RIHS01_766be45976252babf7f9d8ac4ae7c912a7ceccf71035622529f27518b695aa09",
	"geometry_msgs__msg__PolygonStamped":                    "RIHS01_b7cf07932f1523d4b4088075945c1a0141f7cd21da87cc940fc61652e9138b46",
	"geometry_msgs__msg__PoseArray":                         "RIHS01_af0cc36d190e104d546d168d6b39df04fa4b4ccecf59cb4c9ed328d3d5004aa0",
	"geometry_msgs__msg__PoseStamped":                       "RIHS01_10f3786d7d40fd2b54367835614bff85d4ad3b5dab62bf8bca0cc232d73b4cd8",
	"geometry_msgs__msg__PoseWithCovarianceStamped":         "RIHS01_26432f9803e43727d3c8f668d1fdb3c630f548af631e2f4e31382371bfea3b6e",
	"geometry_msgs__msg__QuaternionStamped":                 "RIHS01_381add86c6c3160644d228ca342182c7fd6c7fab11c7a85ad817a9cc22dbac6e",
	"geometry_msgs__msg__TransformStamped":                  "RIHS01_0a241f87d04668d94099cbb5ba11691d5ad32c2f29682e4eb5653424bd275206",
	"geometry_msgs__msg__TwistStamped":                      "RIHS01_5f0fcd4f81d5d06ad9b4c4c63e3ea51b82d6ae4d0558f1d475229b1121db6f64",
	"geometry_msgs__msg__TwistWithCovarianceStamped":        "RIHS01_77b67434531e6529b7a0091357b186b6ebdb17fd9ffd3e0c7ce9d3fb11a44563",
	"geometry_msgs__msg__Vector3Stamped":                    "RIHS01_d4829622288cbb443886e7ea94ea5671a3b1be6bab4ad04224432a65f7d7887a",
	"geometry_msgs__msg__WrenchStamped":                     "RIHS01_8dc3deaf06b2ab281f9f9a742a8961c328ca7cec16e3fd6586d3a5c83fa78f77",
	"geometry_msgs__msg__Pose":                              "RIHS01_d501954e9476cea2996984e812054b68026ae0bfae789d9a10b23daf35cc90fa",
	"geometry_msgs__msg__Quaternion":                        "RIHS01_8a765f66778c8ff7c8ab94afcc590a2ed5325a1d9a076ffff38fbce36f458684",
	"geometry_msgs__msg__Twist":                             "RIHS01_9c45bf16fe0983d80e3cfe750d6835843d265a9a6c46bd2e609fcddde6fb8d2a",
	"sensor_msgs__msg__Temperature":                         "RIHS01_72514a14126ab9f8a9abec974c78e5610a367b59db5da355ff1fb982d5bad4b8",
	"sensor_msgs__msg__FluidPressure":                       "RIHS01_22dfb2b145a0bd5a31a1ac3882a1b32148b51d9b2f3bab250290d66f3595bc32",
	"sensor_msgs__msg__CameraInfo":                          "RIHS01_b3dfd68ff46c9d56c80fd3bd4ed22c7a4ddce8c8348f2f59c299e73118e7e275",
	"sensor_msgs__msg__CompressedImage":                     "RIHS01_15640771531571185e2efc8a100baf923961a4d15d5569652e6cb6691e8e371a",
	"sensor_msgs__msg__PointCloud":                          "RIHS01_614593df71d3c2b9bd4604a71b750fd218f0d65c045ea988b713719455a65b3b",
	"sensor_msgs__msg__PointField":                          "RIHS01_5c6a4750728c2bcfbbf7037225b20b02d4429634732146b742dee1726637ef01",
	"sensor_msgs__msg__Range":                               "RIHS01_b42b62562e93cbfe9d42b82fe5994dfa3d63d7d5c90a317981703f7388adff3a",
	"sensor_msgs__msg__RegionOfInterest":                    "RIHS01_ad16bcba5f9131dcdba6fbded19f726f5440e3c513b4fb586dd3027eeed8abb1",
	"sensor_msgs__msg__RelativeHumidity":                    "RIHS01_8687c99b4fb393cb2e545e407b5ea7fd0b5d8960bcd849a0f86c544740138839",
	"sensor_msgs__msg__TimeReference":                       "RIHS01_dd66e84cf40bbb5d5a40472e6ecf2675a031334d4c426abdb2ad41801a8efc99",
	"sensor_msgs__msg__MagneticField":                       "RIHS01_e80f32f56a20486c9923008fc1a1db07bbb273cbbf6a5b3bfa00835ee00e4dff",
	"sensor_msgs__msg__Joy":                                 "RIHS01_0d356c79cad3401e35ffeb75a96a96e08be3ef896b8b83841d73e890989372c5",
	"sensor_msgs__msg__JointState":                          "RIHS01_a13ee3a330e346c9d87b5aa18d24e11690752bd33a0350f11c5882bc9179260e",
	"sensor_msgs__msg__BatteryState":                        "RIHS01_4bee5dfce981c98faa6828b868307a0a73f992ed0789f374ee96c8f840e69741",
	"sensor_msgs__msg__Illuminance":                         "RIHS01_b954b25f452fcf81a91c9c2a7e3b3fd85c4c873d452aecb3cfd8fd1da732a22d",
	"sensor_msgs__msg__MultiEchoLaserScan":                  "RIHS01_ba5eac341cd5bbb2701527aa4568e8baec172b69cadb9a1945d6f149d087ee48",
	"sensor_msgs__msg__LaserEcho":                           "RIHS01_0fbc05a0db7d37fe52c0f0375356db55da0046f7ef5bd27ca6b34bd0582bc952",
	"sensor_msgs__msg__NavSatStatus":                        "RIHS01_d1ed3befa628e09571bd273b888ba1c1fd187c9a5e0006b385d7e5e9095a3204",
	"sensor_msgs__msg__JoyFeedback":                         "RIHS01_231dd362f71d6fc08272770d07120ad5fe5874ce2dbac70109b28986834290cd",
	"sensor_msgs__msg__PointCloud2":                         "RIHS01_9198cabf7da3796ae6fe19c4cb3bdd3525492988c70522628af5daa124bae2b5",
	"sensor_msgs__msg__Imu":                                 "RIHS01_7d9a00ff131080897a5ec7e26e315954b8eae3353c3f995c55faf71574000b5b",
	"sensor_msgs__msg__LaserScan":                           "RIHS01_64c191398013af96509d518dac71d5164f9382553fce5c1f8cca5be7924bd828",
	"sensor_msgs__msg__NavSatFix":                           "RIHS01_62223ab3fe210a15976021da7afddc9e200dc9ec75231c1b6a557fc598a65404",
	"sensor_msgs__msg__Image":                               "RIHS01_d31d41a9a4c4bc8eae9be757b0beed306564f7526c88ea6a4588fb9582527d47",
	"nav_msgs__msg__Odometry":                               "RIHS01_3cc97dc7fb7502f8714462c526d369e35b603cfc34d946e3f2eda2766dfec6e0",
	"nav_msgs__msg__Path":                                   "RIHS01_1957a5bb3cee5da65c4e52e52b65a93df227efce4c20f8458b36e73066ca334b",
	"nav_msgs__msg__OccupancyGrid":                          "RIHS01_8d348150c12913a31ee0ec170fbf25089e4745d17035792a1ba94d6f0bc0cfc7",
	"nav_msgs__msg__MapMetaData":                            "RIHS01_2772d4b2000ef2b35dbaeb80fd3946c1369f817fb4f75677d916d27c17d763c8",
	"nav_msgs__msg__GridCells":                              "RIHS01_bb99c2f5d0a04750745a81ec6a8147aa373cce5bd17c8cd6507f2413354a6933",
	"visualization_msgs__msg__Marker":                       "RIHS01_45b13ccf791f225962bf74e746f9644518855d783a6f42ba0cc14fde2b4f3ce0",
	"visualization_msgs__msg__MarkerArray":                  "RIHS01_86cb8800b6fb05b5eff1abd7a56f62a5641d3ae9a1c29e78e67e704f1d067dcf",
	"visualization_msgs__msg__MenuEntry":                    "RIHS01_22170c387c70fd4236232ec902de8604e72ff027342c7c0f28ad9f68c64c51d6",
	"visualization_msgs__msg__ImageMarker":                  "RIHS01_603152491ef2331c200a5305230d31f6e8704875944b388da0f547c415d11836",
	"visualization_msgs__msg__InteractiveMarkerControl":     "RIHS01_60e2fa36344f5f4791b24a809542a18bffd555f563550d4b22b3bbfc31ec0ed5",
	"visualization_msgs__msg__InteractiveMarker":            "RIHS01_3d5b51448b51d73b0f395b94d259edd3a5d269ae9f7d9fd5cceb9ae4b72be346",
	"visualization_msgs__msg__InteractiveMarkerPose":        "RIHS01_c60e9a4407d5f709a63e0fe9caea324aee08fe717cd090209ebe35012ce7cb66",
	"visualization_msgs__msg__InteractiveMarkerFeedback":    "RIHS01_6cc48741df9f05d19ba7d9ea3101e9fcd1309c9d6bda3c55668ba607492f725e",
	"visualization_msgs__msg__InteractiveMarkerInit":        "RIHS01_23fda1b3373b154d9d6408dd7b9f8129b2a2b76b905ee421e8c4109d8bf71f78",
	"visualization_msgs__msg__InteractiveMarkerUpdate":      "RIHS01_0a8b000c4fd4d50876ac716a7de018911599a2f015795388e956a2ca8b0c54f0",
	"diagnostic_msgs__msg__KeyValue":                        "RIHS01_d68081eaa540288c5440753baecef0c4e16e81a5f78ad68902ded5100413bb42",
	"diagnostic_msgs__msg__DiagnosticStatus":                "RIHS01_b0e3e692ea2d54a8af2f4ef1930e81556a2db55216b771f8a7d2724ed47bf0e4",
	"diagnostic_msgs__msg__DiagnosticArray":                 "RIHS01_5a8a36efb05fb25070fa0fb3810290c0e6cd4862b54a8fb975a1ee8dc55a333e",
	"stereo_msgs__msg__DisparityImage":                      "RIHS01_1ec1ff6b5bace919e4544a37f2d96ead9f81783701b7b7a4d97a09325ecf2711",
	"trajectory_msgs__msg__JointTrajectoryPoint":            "RIHS01_de8907036d8bd45aac6f30cc9044a3d4a329c42cbf719aff7d95a584cfa532d7",
	"trajectory_msgs__msg__JointTrajectory":                 "RIHS01_179b33eba59d676f6d967ac71fe35e7ca2f64b2f3928f4a018cec115e213796e",
	"trajectory_msgs__msg__MultiDOFJointTrajectory":         "RIHS01_3a18fd095292a65cfde8833c72985a30af981f3ec44494655c6267262b443a4a",
	"trajectory_msgs__msg__MultiDOFJointTrajectoryPoint":    "RIHS01_6ada1085b5ee64eaa069b074968e69f0e27c8c5e6f5bb0586dd1c834ef0e32b8",
	"shape_msgs__msg__Plane":                                "RIHS01_dfbfe8314689c850615d4a727af017e9aa86c10e369a606c8c851ef8f16c58c8",
	"shape_msgs__msg__MeshTriangle":                         "RIHS01_618e5c073eeb729e433ef6226e72c01d995c459fb7d76348c9700409a5020bd0",
	"shape_msgs__msg__Mesh":                                 "RIHS01_f2150b82d8ee7e8bc3f396a2b158aefb4b9a5510a474be271ba1268aebb55289",
	"shape_msgs__msg__SolidPrimitive":                       "RIHS01_2802a15190aadc3f496584df4b0b4c5824d8a0b31aaef839faa75bc34dda38ac",
	"std_srvs__srv__Trigger_Request":                        "RIHS01_d010825374ce8918e72bfd826c82603e60f45419e932ea976f807b74a863a199",
	"std_srvs__srv__Trigger_Response":                       "RIHS01_2d946c21e2fc3f1e9ca6986a8191d85fcc70097a8bb7771a053564bc47009cdf",
	"rcl_interfaces__srv__GetParameters_Request":            "RIHS01_135a9e1c3d7cebef792f6687d7ddf99949b21a0bd9a320d863a9110a3f5cf4d6",
	"rcl_interfaces__srv__GetParameters_Response":           "RIHS01_9fa773b46e39cc5d02db6224d8fd520bb9caeeffc2b27c96c1e59431baba9f2a",
	"rcl_interfaces__srv__GetParameterTypes_Request":        "RIHS01_87d7ec5ef545d4daa289d500025d31fb2437bc8b8365ca367161c4dac4be33fd",
	"rcl_interfaces__srv__GetParameterTypes_Response":       "RIHS01_ac1335dce67c478e669434f6ac2fbff34fcd529580f272d3006785ba8b54e47f",
	"rcl_interfaces__srv__SetParameters_Request":            "RIHS01_130d46386b7e84ea9ecf60608a4d83cbe5e5cb7c6cc5b712b7a4e3a6c254e932",
	"rcl_interfaces__srv__SetParameters_Response":           "RIHS01_7a0e8140a0b8d98308fa81a5403a766e610af29a239caf54b7553227906fc266",
	"rcl_interfaces__srv__SetParametersAtomically_Request":  "RIHS01_db0bd950ed5ed867a0e90b225e44dea382d762c0762ff3e0ee842190042a59e5",
	"rcl_interfaces__srv__SetParametersAtomically_Response": "RIHS01_31b1a38c5b0b9d893ee24da45f69638f4561c78461d82d52750f429b534502b8",
	"rcl_interfaces__srv__DescribeParameters_Request":       "RIHS01_05dd1c2bc87dec2627105c8070d6f9725c781a4f2ab852975bf105462b82b644",
	"rcl_interfaces__srv__DescribeParameters_Response":      "RIHS01_ad6747319613c6131589e062e095b469a46cc764f7d0f12a001a49e6cd893995",
	"rcl_interfaces__srv__ListParameters_Request":           "RIHS01_a1b0b5d6b967a5b8ac5bc8563c3ea678f349e312a6a4967227c5a96bc5ce38df",
	"rcl_interfaces__srv__ListParameters_Response":          "RIHS01_31b937b82de3612426be79f231e386259f97e8dc843e3f2845288b4bd296bdd",
}

// sedpTypeHashForIDL returns the given hash or the known static hash.
//
// The live hash from ros2 topic info -v wins when present so distro
// changes are picked up on the Subscribe and Publish paths. The static
// fallback covers probes that fail on older CLIs and callers that pass
// empty TypeHash in OutgoingMessage. Values match ros-jazzy Jazzy.
func sedpTypeHashForIDL(idlName, given string) string {
	if given != "" {
		return given
	}
	if idlName == "std_msgs__msg__String" {
		return StringTypeHash
	}
	hash, ok := sedpTypeHashStatic[idlName]
	if ok {
		return hash
	}
	return ""
}

// declarePublishWriter asserts the SEDP writer for a publish.
//
// It reuses a matching local writer when one exists so repeated publishes
// to the same topic keep one stable writer GUID. The returned endpoint
// names the GUID that DATA must use so CycloneDDS can match DATA to the
// SEDP announcement. An empty type name declares nothing and returns a
// zero endpoint for callers to fall back to the static publisher GUID.
// The caller hash in OutgoingMessage wins when present; the static table
// covers callers that pass empty. A final empty hash keeps legacy behavior
// for truly unknown types and counts a loud miss metric.
func (b *Backend) declarePublishWriter(sedpIdx *SEDPIndex, msg dataplane.OutgoingMessage) (SEDPEndpoint, error) {
	if msg.TypeName == "" {
		return SEDPEndpoint{}, nil
	}

	hash := sedpTypeHashForIDL(msg.TypeName, msg.TypeHash)

	if hash == "" {
		b.bumpTypeHashMiss()
		log.Printf("dds: publish type %q topic %q has no known type hash, announcing with empty hash", msg.TypeName, msg.TopicName)
	}

	ep, ok := sedpIdx.FindLocalWriter(msg.TopicName, msg.TypeName, hash)
	if ok {
		return ep, nil
	}

	ep, err := sedpIdx.DeclareWriter(msg.TopicName, msg.TypeName, hash, nil)
	if err != nil {
		return SEDPEndpoint{}, fmt.Errorf("dds: publish declare writer: %w", err)
	}

	return ep, nil
}

// writerGUIDFromEndpoint maps one SEDP endpoint ID to a DATA writer GUID.
//
// The 12 byte participant prefix plus the 4 byte user entity name the
// writer on the user DATA path. It lets plain and framed DATA use the
// announced entity such as 00 10 00 03 instead of the legacy static
// 00 00 02 03.
func writerGUIDFromEndpoint(id SEDPGUID) WriterGUID {
	var guid WriterGUID

	copy(guid[:12], id.Prefix[:])
	copy(guid[12:16], id.Entity[:])

	return guid
}

// announceWriterOnce sends one SEDP announcement for ep before DATA.
//
// Single shot publishers exit right after PublishBytes, so waiting for the
// periodic announce loop would leave CycloneDDS with DATA from an unknown
// writer. Sending once synchronously here keeps SEDP ahead of the first
// DATA sample on the same route set. Empty routes report ErrNoRoute so the
// CLI route wait retries instead of sending DATA unmatched.
//
// Discovery governance gates the plain send exactly like
// sedpSender.SendSEDP: protected discovery or liveliness denies the
// announce instead of leaking plain SEDP bytes. A denied announce
// is an optimization loss only (the periodic loop re-announces, and
// under RTPS protection the send choke wraps it), so denial logs
// sampled and returns nil to let the data path proceed under its
// own gates instead of failing the publish solely on the announce.
func (b *Backend) announceWriterOnce(ctx context.Context, ep SEDPEndpoint) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: sedp announce context: %w", err)
	}

	b.mu.RLock()
	domain := b.domainID
	b.mu.RUnlock()
	err = b.checkDiscoveryEgressAllowed(domain)
	if err != nil {
		sampleDropLog("dds: sedp announce once denied by discovery governance, skipping announce: %v", err)

		return nil
	}

	ports := b.snapshotRoutes()
	if len(ports) == 0 {
		return fmt.Errorf("dds: sedp announce without route: %w", ErrNoRoute)
	}

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		return fmt.Errorf("dds: sedp announce serialize: %w", err)
	}

	uni := b.snapshotUnicast()
	if uni == nil {
		return fmt.Errorf("dds: sedp announce without transport: %w", ErrDataPathNotWired)
	}

	sent, last := b.sendToPorts(ctx, uni, ports, data)
	if sent == 0 && last != nil {
		return fmt.Errorf("dds: sedp announce send: %w", last)
	}

	if sent == 0 {
		return fmt.Errorf("dds: sedp announce without route: %w", ErrNoRoute)
	}

	return nil
}

// HasRemoteEndpointStrict reports whether a remote reader fully matches topic plus type.
//
// It finds local writers for the topic, type, and hash, then checks each
// through SEDPEndpointsMatch so type, hash, domain, partitions, and QoS
// all gate the result. It returns false with no local writer or no full
// match. Use it where type identity matters; HasRemoteEndpoint stays
// topic-only for discovery probes by design.
func (b *Backend) HasRemoteEndpointStrict(topic, typeName, typeHash string) bool {
	return b.hasStrictRemoteReaderwir10(topic, typeName, typeHash)
}

// hasMatchingRemoteReader reports whether a remote reader matches ep.
//
// It scans remote endpoints for a reader with equal ROS topic, DDS topic,
// kind, DDS type, hash, and domain. A match means CycloneDDS already
// announced its echo reader, so user DATA sent now has readers and will
// not arrive as no readers out-of-sync.
//
// DATA send paths must go through this helper, never through
// HasRemoteEndpoint alone: the topic-only probe ignores type, hash,
// partitions, and QoS and would send to incompatible peers.
func (b *Backend) hasMatchingRemoteReader(ep SEDPEndpoint) bool {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return false
	}

	for _, remote := range sedpIdx.RemoteEndpoints() {
		if SEDPEndpointsMatch(remote, ep) {
			return true
		}
	}

	return false
}

// hasIncompatibleRemoteReaders reports whether remote readers for the topic exist but none match.
//
// It returns true only when at least one remote reader shares the ROS
// topic yet none match via SEDPEndpointsMatch, so framed sends fail
// closed to incompatible peers per 8.3.4.1. When no remote readers
// for the topic exist it returns false so pre-discovery flow (live
// pairs that take without an explicit subscribe) stays byte-identical.
func (b *Backend) hasIncompatibleRemoteReaders(ep SEDPEndpoint) bool {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return false
	}

	anyForTopic := false
	for _, remote := range sedpIdx.RemoteEndpoints() {
		if !remote.IsReader {
			continue
		}
		if remote.ROSTopic != ep.ROSTopic {
			continue
		}
		anyForTopic = true
		if SEDPEndpointsMatch(remote, ep) {
			return false
		}
	}

	return anyForTopic
}

// hasStrictRemoteReaderwir10 reports whether a remote reader fully matches topic plus type.
//
// It finds local writers for the topic, type, and hash, then checks each
// through SEDPEndpointsMatch so type, hash, domain, partitions, and QoS
// all gate the result. It returns false with no local writer or no full
// match. The FFI fast path must consult this helper where type info is
// available instead of the topic-only HasRemoteEndpoint probe.
func (b *Backend) hasStrictRemoteReaderwir10(topic, typeName, typeHash string) bool {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return false
	}

	hash := sedpTypeHashForIDL(typeName, typeHash)
	for _, local := range sedpIdx.LocalEndpoints() {
		if local.IsReader {
			continue
		}
		if local.ROSTopic != topic {
			continue
		}
		if typeName != "" && local.TypeIDL != typeName {
			continue
		}
		if hash != "" && local.TypeHash != "" && local.TypeHash != hash {
			continue
		}
		if b.hasMatchingRemoteReader(local) {
			return true
		}
	}

	return false
}

// LocalEndpoints returns a sorted copy of local SEDP endpoints.
//
// It mirrors RemoteEndpoints: callers decide topic versus service use
// by Kind. A nil SEDP index reports nil so callers before JoinDiscovery
// see an empty view without a nil panic. It self-locks with RLock
// through the SEDP snapshot and is safe for concurrent use.
func (b *Backend) LocalEndpoints() []SEDPEndpoint {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return nil
	}

	return sedpIdx.LocalEndpoints()
}

// RemoteEndpoints returns a sorted copy of remote SEDP endpoints.
//
// It merges nothing and filters nothing: callers decide topic versus
// service use by Kind. A nil SEDP index reports nil so callers before
// JoinDiscovery see an empty view without a nil panic. It self-locks
// with RLock through the SEDP snapshot and is safe for concurrent use.
func (b *Backend) RemoteEndpoints() []SEDPEndpoint {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return nil
	}

	return sedpIdx.RemoteEndpoints()
}

// HasRemoteEndpoint reports whether a remote endpoint for topic exists.
//
// It scans remote SEDP endpoints for equal ROS topic and returns true on
// the first match. It self-locks with RLock through the SEDP snapshot and
// is safe for concurrent use. A nil SEDP index reports false so callers
// before JoinDiscovery see no endpoint without a nil panic.
//
// Scope is deliberately topic-only: this probe serves discovery and FFI
// liveness checks (rmw bridge, live helpers) that only need topic
// presence. It ignores type, hash, partitions, and QoS by design. DATA
// send paths never use this probe; they go through hasMatchingRemoteReader
// or hasStrictRemoteReaderwir10 so incompatible peers never receive
// samples. Use HasRemoteEndpointStrict where type identity matters.
func (b *Backend) HasRemoteEndpoint(topic string) bool {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		sedpTracef("hasRemote topic=%q result=false reason=nil-index", topic)
		return false
	}

	remotes := sedpIdx.RemoteEndpoints()
	for _, remote := range remotes {
		if remote.ROSTopic == topic {
			sedpTracef("hasRemote topic=%q result=true remotes=%d match-guid=%s match-type=%q match-hash=%q match-domain=%d", topic, len(remotes), remote.ID.String(), remote.TypeDDS, remote.TypeHash, remote.DomainID)
			return true
		}
	}

	sedpTracef("hasRemote topic=%q result=false remotes=%d", topic, len(remotes))
	for _, remote := range remotes {
		sedpTracef("hasRemote topic=%q remote guid=%s ros=%q dds=%q typeDDS=%q hash=%q domain=%d reader=%v", topic, remote.ID.String(), remote.ROSTopic, remote.DDSTopic, remote.TypeDDS, remote.TypeHash, remote.DomainID, remote.IsReader)
	}

	return false
}

// waitForMatchingReader polls for a remote reader matching ep.
//
// CycloneDDS drops user DATA that arrives before its reader matches as
// no readers out-of-sync. Waiting here keeps SEDP ahead of DATA: after
// the synchronous announce above, the peer still needs one announce
// interval to process SEDP and match. It polls every 20ms up to 1s. On
// timeout it still returns so the caller can fail loudly with no route
// instead of blind-sending a sample the peer would drop. Context
// cancellation aborts early.
// A single stopped timer with Reset paces polls instead of a fresh timer
// per tick. Deadline timing uses the backend clock so fake-clock tests
// control it; the 20ms poll ticker keeps wall-clock intentionally because
// it paces polls, not leases.
func (b *Backend) waitForMatchingReader(ctx context.Context, ep SEDPEndpoint) {
	b.waitForMatchingReaderAt(ctx, ep, b.backendNow())
}

// waitForMatchingReaderAt polls with an explicit start time for tests.
//
// It shares the matching and poll rules used by waitForMatchingReader so
// fake-clock tests pin timeout without touching wall-clock.
func (b *Backend) waitForMatchingReaderAt(ctx context.Context, ep SEDPEndpoint, now time.Time) {
	if b.hasMatchingRemoteReader(ep) {
		return
	}

	timer := newStoppedTimer()
	defer timer.Stop()

	deadline := now.Add(1 * time.Second)
	for b.backendNow().Before(deadline) {
		if ctx.Err() != nil {
			return
		}

		if !waitForTimerOrCancel(ctx, timer, 20*time.Millisecond) {
			return
		}

		if b.hasMatchingRemoteReader(ep) {
			return
		}
	}
}

// newStoppedTimer returns a timer stopped and drained for Reset reuse.
func newStoppedTimer() *time.Timer {
	timer := time.NewTimer(0)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	return timer
}

// waitForTimerOrCancel waits one interval or context cancel.
//
// It resets the stopped timer and reports false on cancel so the caller
// exits early. It drains the timer on cancel to keep Reset safe.
func waitForTimerOrCancel(ctx context.Context, timer *time.Timer, interval time.Duration) bool {
	timer.Reset(interval)
	select {
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return false
	case <-timer.C:
		return true
	}
}

// pauseForPeerProcessing pauses briefly so the peer processes our SEDP.
//
// CycloneDDS creates its proxy writer and matches readers asynchronously
// after receiving SEDP DATA. Sending user DATA immediately arrives as no
// readers out-of-sync and is dropped. This fixed 200ms pause keeps SEDP
// ahead of DATA for single shot publishers; use waitForMatchingReader when
// polling for a reader match is needed. Callers with an observed match
// skip this pause since the matching reader proves the peer processed
// SEDP. Context cancellation aborts early.
func (b *Backend) pauseForPeerProcessing(ctx context.Context) error {
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("dds: publish: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// Subscribe declares a local SEDP reader so remote writers send DATA.
func (b *Backend) Subscribe(ctx context.Context, topic, typeName, typeHash string) error {
	return b.SubscribeWithDurability(ctx, topic, typeName, typeHash, true)
}

// SubscribeWithDurability declares a local SEDP reader with explicit durability.
//
// A volatile reader matches ros2 topic echo and flows against any offer.
// A transient local reader refuses volatile writers through peer side RxO
// matching, which is how QoS gates prove silence for incompatible pairs.
func (b *Backend) SubscribeWithDurability(ctx context.Context, topic, typeName, typeHash string, volatile bool) error {
	return b.subscribeReader(ctx, topic, typeName, typeHash, volatile, nil)
}

// SubscribeWithQoS declares a local SEDP reader announcing the translated
// per-profile wire QoS instead of the facade default.
//
// System defaults resolve exactly like the core matcher, so a zero
// profile behaves like Subscribe. Refusal to translate is loud and aborts
// the subscribe. The reader also records liveliness and deadline
// trackers so the take path enforces the requested lease and deadline.
func (b *Backend) SubscribeWithQoS(ctx context.Context, topic, typeName, typeHash string, profile core.QoSProfile) error {
	return b.subscribeReader(ctx, topic, typeName, typeHash, false, &profile)
}

// SubscribeWithPartitions declares a local SEDP reader joining explicit
// DDS partitions, empty for the default partition.
//
// Partition names validate loudly at declare. Matching requires a common
// partition with writers, otherwise the pair stays silent without an RxO
// error per the DDS rule.
func (b *Backend) SubscribeWithPartitions(ctx context.Context, topic, typeName, typeHash string, partitions []string) error {
	err := ValidatePartitionList(partitions)
	if err != nil {
		return fmt.Errorf("dds: subscribe partitions: %w", err)
	}

	err = b.Subscribe(ctx, topic, typeName, typeHash)
	if err != nil {
		return err
	}

	return b.stampLocalPartitions(topic, typeName, partitions)
}

// stampLocalPartitions records partitions on matching local readers.
//
// SEDP declare stores no partitions by default; this backfills the field
// on locals for one topic and type so matching and announce carry the
// requested set. Local partition stamps bump generation once when any
// record actually changes.
func (b *Backend) stampLocalPartitions(topic, typeName string, partitions []string) error {
	b.mu.RLock()
	sedpIdx := b.sedp
	b.mu.RUnlock()

	if sedpIdx == nil {
		return fmt.Errorf("dds: stamp partitions data path not wired yet: %w", ErrDataPathNotWired)
	}

	sedpIdx.StampLocalPartitions(topic, typeName, partitions)

	return nil
}

// SubscribeWithContentFilter declares a local SEDP reader and attaches a
// compiled content filter evaluated on every take.
//
// The expression compiles now and parses loudly on error; nothing
// subscribes when compilation fails. Matching samples flow; misses and
// eval errors drop under distinct reasons countable via DropReasonCount.
func (b *Backend) SubscribeWithContentFilter(ctx context.Context, topic, typeName, typeHash, filterExpr string) error {
	filter, err := CompileContentFilter(filterExpr)
	if err != nil {
		return fmt.Errorf("dds: subscribe content filter: %w", err)
	}

	desc, err := lookupDescriptorForIDL(typeName)
	if err != nil {
		return fmt.Errorf("dds: subscribe content filter descriptor: %w", err)
	}

	err = b.Subscribe(ctx, topic, typeName, typeHash)
	if err != nil {
		return err
	}

	b.mu.RLock()
	receiver := b.receiver
	b.mu.RUnlock()

	if receiver == nil {
		return fmt.Errorf("dds: subscribe content filter data path not wired yet: %w", ErrDataPathNotWired)
	}

	receiver.SetContentFilter(topic, filter, desc)

	return nil
}

// DropReasonCount forwards the per-reason drop tally for dashboards.
func (b *Backend) DropReasonCount(reason DropReason) uint64 {
	b.mu.RLock()
	receiver := b.receiver
	b.mu.RUnlock()

	if receiver == nil {
		return 0
	}

	return receiver.DropReasonCount(reason)
}

// propagateSecureGate closes the receiver provisional fast-path when security is enabled.
//
// Tolerance mode (nil or disabled suite) leaves the fast-path open and
// delivery stays byte-identical. An enabled suite fails closed: unknown
// writers drop until SEDP confirms them.
func (b *Backend) propagateSecureGate() {
	b.mu.RLock()
	suite := b.secSuite
	receiver := b.receiver
	b.mu.RUnlock()
	if receiver == nil {
		return
	}
	if suite != nil && suite.Enabled() {
		receiver.SetSecureProvisionalGate(true)
	} else {
		receiver.SetSecureProvisionalGate(false)
	}
}

// subscribeReader declares a local SEDP reader, optionally with a profile.
//
// A nil profile keeps the facade path with the volatile default. A
// non-nil profile resolves system defaults, derives the volatile flag
// from requested durability, and announces translated wire QoS loudly
// refusing untranslatable settings. Liveliness and deadline trackers
// record from the resolved profile so takes enforce them.
func (b *Backend) subscribeReader(ctx context.Context, topic, typeName, typeHash string, volatile bool, profile *core.QoSProfile) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: subscribe: %w", err)
	}

	b.mu.RLock()
	closed := b.closed
	joined := b.joined
	sedpIdx := b.sedp
	receiver := b.receiver
	b.mu.RUnlock()

	if closed {
		return fmt.Errorf("dds: subscribe after close: %w", dataplane.ErrBackendClosed)
	}

	if !joined {
		return fmt.Errorf("dds: subscribe before join: %w", dataplane.ErrNotJoined)
	}

	if sedpIdx == nil {
		return fmt.Errorf("dds: subscribe data path not wired yet: %w", ErrDataPathNotWired)
	}

	hash := sedpTypeHashForIDL(typeName, typeHash)

	if profile == nil {
		_, err = sedpIdx.DeclareReaderWithDurability(topic, typeName, hash, nil, volatile)
		if err != nil {
			return fmt.Errorf("dds: subscribe declare reader: %w", err)
		}

		b.propagateSecureGate()

		return nil
	}

	resolved := core.ResolveSystemDefaults(*profile)
	readerVolatile := resolved.Durability == core.DurabilityVolatile
	local, err := sedpIdx.DeclareReaderWithQoS(topic, typeName, hash, nil, readerVolatile, &resolved)
	if err != nil {
		return fmt.Errorf("dds: subscribe declare reader with qos: %w", err)
	}

	b.propagateSecureGate()

	if receiver != nil {
		return installSubscribeTrackers(sedpIdx, local, receiver, topic, resolved)
	}

	return nil
}

// installSubscribeTrackers records liveliness plus deadline trackers for one
// subscribed topic across currently matched writers.
//
// Writers discovered later get trackers lazily on first take. An
// inconsistent deadline fails loudly instead of storing silently.
func installSubscribeTrackers(sedpIdx *SEDPIndex, local SEDPEndpoint, receiver *DataReceiver, topic string, resolved core.QoSProfile) error {
	var writers []WriterGUID
	matched, merr := sedpIdx.MatchingWriters(local.ID)
	if merr == nil {
		for _, writer := range matched {
			writers = append(writers, writerGUIDFromEndpoint(writer.ID))
		}
	}

	receiver.SetLivelinessTrackerForTopic(topic, resolved.Liveliness, resolved.LeaseDuration, writers)

	err := receiver.SetDeadlineTrackerForTopic(topic, resolved.Deadline)
	if err != nil {
		return fmt.Errorf("dds: subscribe deadline tracker: %w", err)
	}
	receiver.SetOfferedDeadlineTrackerForTopic(topic, resolved.Deadline)
	lifespan := resolved.Lifespan
	if !lifespan.IsUnspecified() && !lifespan.IsInfinite() {
		receiver.SetLifespanForTopic(topic, lifespan)
	}

	return nil
}

// routeError formats the unknown route error with topic and domain.
func routeError(topic string, domain uint32, err error) error {
	return fmt.Errorf("dds: publish %q domain %d: no route to peers: %w", topic, domain, err)
}

// publishPlainWithPorts sends one XCDR1 sample as plain RTPS DATA.
//
// It bypasses Concord framing and sends msg.Payload directly via sendData,
// so CycloneDDS accepts the sample as XCDR1 for any ROS type. Only the RTPS
// sequence advances. The writer GUID must be the SEDP announced entity
// for the topic, otherwise CycloneDDS drops DATA from an unknown writer.
// SEDP declaration stays with the caller. The ports snapshot comes from the
// publish dispatch so route existence derives from the same snapshot used
// for the pre-send check; empty routes map to ErrNoRoute loudly instead of
// silently dropping when routes vanish mid-call. Payloads above
// fragSingleMax fragment via planFragSend into ordered DATA_FRAG with one
// sequence.
//
// RTPS-only governance passes the pre-send gate below: both sub-paths
// (sendData for a single DATA, sendPlainFrags for the fragment run plus
// its terminal heartbeat) fan out exclusively through
// sendToPortsForPrefix into the sendToPortsHosts SRTPS choke, which
// seals the whole datagram before any host receives bytes or fails the
// send closed when keys are missing. The ports are a unicast route
// snapshot; no multicast DATA route exists here (the multicast sender
// carries SPDP discovery only), so no branch bypasses the choke.
func (b *Backend) publishPlainWithPorts(
	ctx context.Context,
	msg dataplane.OutgoingMessage,
	snap publishSnapshot,
	writer WriterGUID,
	ports []int,
) error {
	if len(msg.Payload) > maxPayloadLen {
		return fmt.Errorf(
			"dds: publish payload length %d above cap %d: %w",
			len(msg.Payload),
			maxPayloadLen,
			ErrInvalidFrame,
		)
	}

	err := b.checkPlainEgressAllowed(msg.TopicName, snap.domain)
	if err != nil {
		return err
	}

	guid := writer

	if len(ports) == 0 {
		return routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}

	cp := append([]byte(nil), msg.Payload...)

	if !fragNeedsSplit(uint32(len(cp))) { //nolint:gosec // G115: cp length capped by maxPayloadLen above, fits uint32
		err := b.sendData(ctx, guid, cp, ports)
		if err != nil {
			if errors.Is(err, ErrNoRoute) {
				return routeError(msg.TopicName, snap.domain, err)
			}

			return fmt.Errorf("dds: publish: %w", err)
		}

		return nil
	}

	sampleSize := uint32(len(cp)) //nolint:gosec // G115: cp length capped by maxPayloadLen above, fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		return fmt.Errorf("dds: publish fragment: %w", err)
	}

	err = b.sendPlainFrags(ctx, guid, cp, sampleSize, fragmentSize, total, ports)
	if err != nil {
		if errors.Is(err, ErrNoRoute) {
			return routeError(msg.TopicName, snap.domain, err)
		}

		return fmt.Errorf("dds: publish: %w", err)
	}

	return nil
}

// publishPlain sends one XCDR1 sample as plain RTPS DATA.
//
// It snapshots routes live and delegates to publishPlainWithPorts so
// existing callers keep one wiring check. New publish paths pass the
// dispatch snapshot to derive route existence from the same snapshot used
// for the pre-send check.
func (b *Backend) publishPlain(
	ctx context.Context,
	msg dataplane.OutgoingMessage,
	snap publishSnapshot,
	writer WriterGUID,
) error {
	ports := b.snapshotRoutes()

	return b.publishPlainWithPorts(ctx, msg, snap, writer, ports)
}

// loadPublishSnapshot validates context and lifecycle for one publish.
//
// It checks context cancellation plus closed and joined flags, then
// snapshots publisher state without holding the lock. A missing live
// path maps to ErrDataPathNotWired so callers keep one wiring check.
func (b *Backend) loadPublishSnapshot(ctx context.Context) (publishSnapshot, error) {
	err := ctx.Err()
	if err != nil {
		return publishSnapshot{}, fmt.Errorf("dds: publish: %w", err)
	}

	b.mu.RLock()

	closed := b.closed
	joined := b.joined

	b.mu.RUnlock()

	if closed {
		return publishSnapshot{}, fmt.Errorf("dds: publish after close: %w", dataplane.ErrBackendClosed)
	}

	if !joined {
		return publishSnapshot{}, fmt.Errorf("dds: publish before join: %w", dataplane.ErrNotJoined)
	}

	snap := b.snapshotPublish()

	if !snap.live || snap.publisher == nil || snap.sedp == nil {
		return publishSnapshot{}, fmt.Errorf("dds: publish data path not wired yet: %w", ErrDataPathNotWired)
	}

	return snap, nil
}

// alignPublisherGUID moves the static publisher to the SEDP writer entity.
//
// DATA must carry the announced user entity such as 00 10 00 03. The first
// publish declares that entity while the publisher still holds the legacy
// 00 00 02 03, so without alignment CycloneDDS sees DATA from an unknown
// writer. Reusing one writer per topic keeps the GUID stable after the
// first alignment and preserves sequence continuity. Lock order is
// publisher then backend, matching PublishTo through frameSink, so
// concurrent publishes cannot deadlock.
func (b *Backend) alignPublisherGUID(snapPublisher *Publisher, writer WriterGUID) {
	if snapPublisher == nil {
		return
	}

	if snapPublisher.GUID() == writer {
		b.mu.Lock()
		needsBackend := b.pubGUID != writer
		if needsBackend {
			b.pubGUID = writer
		}
		b.mu.Unlock()

		return
	}

	snapPublisher.setGUID(writer)

	b.mu.Lock()
	b.pubGUID = writer
	b.mu.Unlock()
}

// originAAD binds the sender origin GUID into the GCM additional data.
//
// It follows the transform.go fullAAD pattern: origin bytes plus the
// framed SEC_PREFIX header bytes. A ciphertext cut from one origin
// never verifies under another because GCM open fails closed on AAD
// mismatch. The origin comes from the sender key lookup (header prefix
// plus writer GUID), never from the body.
func originAAD(origin [16]byte, headerBytes []byte) []byte {
	out := make([]byte, 0, len(origin)+len(headerBytes))
	out = append(out, origin[:]...)
	out = append(out, headerBytes...)
	return out
}

// secWrapSubmessageWithOrigin wraps one inner submessage in a SEC triple
// with origin-bound AAD.
//
// It mirrors secWrapSubmessage framing (SEC_PREFIX plus body plus
// SEC_POSTFIX) but seals and tags with originAAD instead of the bare
// prefix header, so the origin GUID binds into authentication per
// 10.5.3.3. GMAC kinds tag over origin-bound AAD; GCM kinds encrypt with
// it. Use it for all keyed SRTPS/submessage egress; callers without
// session keys must deny plain instead of sending (see authorizeEgress).
//
//nolint:dupl // framing mirrors secWrapSubmessage in security_wire_compat.go by design: same triple layout, origin-bound AAD.
func secWrapSubmessageWithOrigin(kind, transformID, session uint32, suffix uint64, sessionKey []byte, origin [16]byte, inner []byte) ([]byte, error) {
	keySize, err := secKindKeySize(kind)
	if err != nil {
		return nil, err
	}
	if len(sessionKey) != keySize {
		return nil, fmt.Errorf("dds: submessage session key need %d have %d: %w", keySize, len(sessionKey), ErrSecuredTransformUnavailable)
	}
	var iv [secIVLen]byte
	binary.BigEndian.PutUint32(iv[0:4], session)
	binary.BigEndian.PutUint64(iv[4:12], suffix)
	prefix := secEncodePrefix(secPrefix{kind: kind, transformID: transformID, session: session, iv: iv})
	prefixAAD, err := secFrameSubmessage(prefix)
	if err != nil {
		return nil, err
	}
	aad := originAAD(origin, prefixAAD)
	var body rtps.RawSubmessage
	if secKindEncrypts(kind) {
		block, err := newAESCipher(sessionKey)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("dds: submessage gcm: %w", err)
		}
		ciphertext := gcm.Seal(nil, iv[:], inner, aad)
		overhead := gcm.Overhead()
		tag := append([]byte(nil), ciphertext[len(ciphertext)-overhead:]...)
		ciphertext = ciphertext[:len(ciphertext)-overhead]
		body = secEncodeBody(ciphertext)
		postfix, err := secEncodePostfix(tag)
		if err != nil {
			return nil, err
		}
		return secJoinTriple(prefix, body, postfix)
	}
	tag, err := secGMACTag(sessionKey, iv[:], inner, aad)
	if err != nil {
		return nil, err
	}
	if len(inner) < 4 {
		return nil, fmt.Errorf("dds: submessage inner truncated: %w", ErrSecuredTransformUnavailable)
	}
	body = rtps.RawSubmessage{ID: inner[0], Flags: inner[1], Body: append([]byte(nil), inner[4:]...)}
	postfix, err := secEncodePostfix(tag)
	if err != nil {
		return nil, err
	}
	return secJoinTriple(prefix, body, postfix)
}

// authorizeEgress denies plaintext egress for protected topics fail-closed.
//
// Tolerance mode (nil or disabled suite) allows and dispatch stays
// byte-identical. When the suite is enabled governance decides via
// checkPlainEgressAllowed: SIGN/ENCRYPT data, metadata, discovery, or
// liveliness kinds deny plain with ErrSecuredTransformUnavailable
// instead of sending (framed publishes then seal per-submessage via
// sealSecureEgressForPublish in dispatchPublish). The RTPS kind alone
// does not deny: the sendToPortsHosts SRTPS choke seals the whole
// datagram at send time or fails closed without keys, so a framed or
// plain sample under RTPS-only governance leaves only SRTPS-wrapped.
// Keyed per-submessage egress seals with secWrapSubmessageWithOrigin;
// with no negotiated session keys on that path denial is the honest
// posture (see trySecureEgressWrap for the keyed path when keys exist).
func (b *Backend) authorizeEgress(topic string, domain uint32) error {
	err := b.checkPlainEgressAllowed(topic, domain)
	if err != nil {
		return err
	}
	return nil
}

// trySecureEgressWrap validates that protected egress for one topic is
// sealable with origin-bound keys, without sealing anything.
//
// Tolerance mode (nil or disabled suite) reports not-required so the plain
// framed path stays byte-identical. When the suite is enabled and
// checkPlainEgressAllowed denies plain, this dry-runs the sealability
// checks only: a master record must resolve for origin and governance
// must map to a wire kind. It deliberately does NOT call AllocateSuffix
// or sealFramedWithOrigin: the previous form sealed and discarded the
// result, burning a session suffix per probe. Callers that actually
// send seal for real via sealSecureEgress or sealSubsForWriter. With
// no negotiated keys it returns the plain-denial error so callers fail
// closed instead of sending plaintext. The inner argument is accepted
// for call-site compatibility and ignored: validation needs no payload.
func (b *Backend) trySecureEgressWrap(topic string, domain uint32, origin [16]byte, inner []byte) error {
	_ = inner

	b.mu.RLock()
	suite := b.secSuite
	store := b.cryptoStore
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return nil
	}
	err := b.checkPlainEgressAllowed(topic, domain)
	if err == nil {
		return nil
	}
	if store == nil {
		return fmt.Errorf("dds: secure egress without session keys for %q: %w", topic, ErrSecuredTransformUnavailable)
	}
	cfg, err := suite.GetTopicSecurityConfigInDomain(topic, domain)
	if err != nil {
		return fmt.Errorf("dds: secure egress without verified governance for %q: %w", topic, err)
	}
	rec, _, _, err := b.lookupEgressMaster(origin)
	if err != nil {
		return err
	}
	_, err = secureKindForDataProtection(cfg.DataProtection, len(rec.SenderKey))
	if err != nil {
		return err
	}
	return nil
}

// secureKindForDataProtection maps governance data protection plus key size to a wire kind.
//
// ENCRYPT kinds select GCM while SIGN kinds select GMAC, per 9.5.3.
// _WITH_ORIGIN variants use the same wire kinds with origin-bound
// AAD. Unknown or NONE protection reports an error so callers fail
// closed instead of guessing.
func secureKindForDataProtection(dataProt string, keyLen int) (uint32, error) {
	encrypt := dataProt == access.ProtectionEncrypt || dataProt == access.ProtectionEncryptWithOrigin
	sign := dataProt == access.ProtectionSign || dataProt == access.ProtectionSignWithOrigin
	if !encrypt && !sign {
		return 0, fmt.Errorf("dds: secure egress unprotected data %q: %w", dataProt, ErrSecuredTransformUnavailable)
	}
	if keyLen == 16 {
		if encrypt {
			return secKindAES128GCM, nil
		}
		return secKindAES128GMAC, nil
	}
	if keyLen == 32 {
		if encrypt {
			return secKindAES256GCM, nil
		}
		return secKindAES256GMAC, nil
	}
	return 0, fmt.Errorf("dds: secure egress key need 16 or 32 have %d: %w", keyLen, ErrSecuredTransformUnavailable)
}

// lookupEgressMasterExact returns the exact master record for origin plus key id plus revision.
//
// Exact matches win per 9.5.3: callers with negotiated key state pass the
// wire key id plus revision and get that record or fail closed. It never
// sweeps across key ids.
func (b *Backend) lookupEgressMasterExact(origin [16]byte, keyID, revision uint32) (crypto.MasterRecord, error) {
	b.mu.RLock()
	store := b.cryptoStore
	b.mu.RUnlock()
	if store == nil {
		return crypto.MasterRecord{}, fmt.Errorf("dds: secure egress without store: %w", ErrSecuredTransformUnavailable)
	}
	rec, err := store.Lookup(origin, keyID, revision)
	if err != nil {
		return crypto.MasterRecord{}, fmt.Errorf("dds: secure egress unknown key %d revision %d: %w", keyID, revision, err)
	}
	return rec, nil
}

// lookupEgressMaster finds one master record for origin across key ids.
//
// Single-key stores resolve to the latest revision of that key. Stores
// holding keys under more than one key id fail closed as ambiguous instead
// of first-hit sweeping: egress must select the negotiated key id via
// lookupEgressMasterExact. Missing keys fail closed with
// ErrSecuredTransformUnavailable so callers deny plain instead of sending,
// with one exception: a missing record for a LOCAL writer or participant
// origin that an authenticated handshake already minted material for is
// registered lazily (see ensureLocalEgressKey) and the scan retries once,
// so writers declared after handshake completion seal like the rest.
func (b *Backend) lookupEgressMaster(origin [16]byte) (crypto.MasterRecord, uint32, uint32, error) {
	b.mu.RLock()
	store := b.cryptoStore
	b.mu.RUnlock()
	if store == nil {
		return crypto.MasterRecord{}, 0, 0, fmt.Errorf("dds: secure egress without store: %w", ErrSecuredTransformUnavailable)
	}

	found, foundKeyID, foundRev, hits := scanEgressMaster(origin, store)

	if hits == 0 && b.ensureLocalEgressKey(origin) {
		found, foundKeyID, foundRev, hits = scanEgressMaster(origin, store)
	}

	if hits == 1 {
		b.flushPendingLocalKey(origin)
	}

	if hits == 0 {
		return crypto.MasterRecord{}, 0, 0, fmt.Errorf("dds: secure egress without session keys: %w", ErrSecuredTransformUnavailable)
	}
	if hits > 1 {
		return crypto.MasterRecord{}, 0, 0, fmt.Errorf("dds: secure egress ambiguous keys, select exact key id: %w", ErrSecuredTransformUnavailable)
	}
	return found, foundKeyID, foundRev, nil
}

// scanEgressMaster resolves the single egress record for origin in
// store across the key id scan set, reporting the hit count so the
// caller can distinguish missing from ambiguous keys.
func scanEgressMaster(origin [16]byte, store *crypto.KeyStore) (crypto.MasterRecord, uint32, uint32, int) {
	var found crypto.MasterRecord

	var foundKeyID, foundRev uint32

	hits := 0

	for _, keyID := range []uint32{1, 2, 3, 4} {
		rev, ok := store.LatestRevision(origin, keyID)
		if !ok {
			continue
		}

		rec, err := store.Lookup(origin, keyID, rev)
		if err != nil {
			continue
		}

		hits++

		if hits == 1 {
			found, foundKeyID, foundRev = rec, keyID, rev
		}
	}

	return found, foundKeyID, foundRev, hits
}

// noteRolloverHold observes hold-before-use per 9.5.1.9.
//
// When the session bound is reached the sender must distribute the
// rollover signal on the volatile channel and hold the new session until
// peer ack or RolloverHoldTimeoutcry9. The volatile distribution lives
// with the handshake manager in security/auth (foreign); here we build
// the signal envelope so the hold is observable and fail closed on
// signal errors instead of encoding under an unannounced session.
//
//nolint:nilerr // missing keys report no hold here; AllocateSuffix fails closed next
func noteRolloverHold(store *crypto.KeyStore, origin [16]byte, keyID, rev uint32) error {
	if store == nil {
		return nil
	}
	pending, err := store.RolloverPendingcry9(origin, keyID, rev)
	if err != nil || !pending {
		return nil
	}
	exch, err := crypto.NewKeyExchange(store, func([16]byte) bool { return true })
	if err != nil {
		return fmt.Errorf("dds: secure egress rollover exchange: %w", err)
	}
	held, _, err := exch.RolloverHoldSignal(origin, origin, keyID, rev)
	if err != nil {
		return fmt.Errorf("dds: secure egress rollover signal: %w", err)
	}
	_ = held
	return nil
}

// sealSecureEgress seals one inner framed submessage with origin-bound AAD.
//
// It maps governance data protection to a wire kind, resolves the
// master record for origin, observes rollover hold, allocates a fresh
// session plus suffix, derives the session key, and seals via
// sealFramedWithOrigin per 10.5.3.3. Tolerance mode (nil or disabled
// suite) reports not-required; protected topics without keys deny
// fail-closed.
func (b *Backend) sealSecureEgress(topic string, domain uint32, origin [16]byte, inner []byte) ([]byte, error) {
	return b.sealSecureEgressProt(topic, domain, origin, inner, "")
}

// sealSecureEgressProt seals one inner framed submessage using one explicit
// protection kind.
//
// An empty protection selects the topic data protection kind, matching
// sealSecureEgress. Control submessages (HEARTBEAT, GAP) sealed under
// metadata or liveliness governance pass that kind explicitly, because
// data protection may be NONE there while the control still requires a
// transform. The wire kind mapping is identical either way.
func (b *Backend) sealSecureEgressProt(topic string, domain uint32, origin [16]byte, inner []byte, protection string) ([]byte, error) {
	b.mu.RLock()
	suite := b.secSuite
	store := b.cryptoStore
	b.mu.RUnlock()
	if suite == nil || !suite.Enabled() {
		return nil, fmt.Errorf("dds: secure egress tolerance: %w", ErrSecuredTransformUnavailable)
	}
	if len(inner) < 4 {
		return nil, fmt.Errorf("dds: secure egress inner truncated: %w", ErrSecuredTransformUnavailable)
	}
	kind, keyID, session, suffix, sessionKey, err := b.sealEgressMaterials(topic, domain, origin, protection, suite, store)
	if err != nil {
		return nil, err
	}
	return sealFramedWithOrigin(kind, keyID, session, suffix, sessionKey, origin, inner)
}

// sealEgressMaterials resolves governance, master key, and a fresh
// session key for one seal.
//
// It owns the branch-heavy resolution half of sealSecureEgressProt so
// the caller stays a thin guard plus seal call. An empty protection
// selects the topic data protection kind.
func (b *Backend) sealEgressMaterials(topic string, domain uint32, origin [16]byte, protection string, suite *ddssecurity.Suite, store *crypto.KeyStore) (uint32, uint32, uint32, uint64, []byte, error) {
	cfg, err := suite.GetTopicSecurityConfigInDomain(topic, domain)
	if err != nil {
		return 0, 0, 0, 0, nil, fmt.Errorf("dds: secure egress without verified governance for %q: %w", topic, err)
	}
	if protection == "" {
		protection = cfg.DataProtection
	}
	rec, keyID, rev, err := b.lookupEgressMaster(origin)
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	err = noteRolloverHold(store, origin, keyID, rev)
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	kind, err := secureKindForDataProtection(protection, len(rec.SenderKey))
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	session, suffix, err := store.AllocateSuffix(origin, keyID, rev)
	if err != nil {
		return 0, 0, 0, 0, nil, fmt.Errorf("dds: secure egress allocate: %w", err)
	}
	keySize, err := secKindKeySize(kind)
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	sessionKey, err := crypto.DeriveSessionKey(rec.SenderKey, rec.Salt, session, "SessionKey")
	if err != nil {
		return 0, 0, 0, 0, nil, fmt.Errorf("dds: secure egress session key: %w", err)
	}
	if len(sessionKey) > keySize {
		sessionKey = sessionKey[:keySize]
	}
	return kind, keyID, session, suffix, sessionKey, nil
}

// topicForLocalWriterGUID returns the DDS topic of one local writer, or
// false when the writer is not a declared local endpoint.
//
// Repair and heartbeat egress name the writer GUID directly, so its
// topic must resolve from the local SEDP table: sealing without a
// verified topic would guess governance and could send plain.
func (b *Backend) topicForLocalWriterGUID(guid WriterGUID) (string, bool) {
	return b.topicForWriterGUIDFrom(guid, true)
}

// protectionKindForBearingSub picks the governance protection kind that
// forces one bearing submessage to seal, or "" when it may go plain.
//
// The receiver plain-topic ingress gate denies a plain bearing
// submessage when ANY of topic data, topic metadata, discovery, or
// liveliness requires a transform, plus RTPS protection for a sub
// that did not arrive inside a verified SRTPS wrap
// (checkPlainIngressAllowed), so sealing triggers on this any-of set
// regardless: a sealed bearing sub stays verified on every path,
// wrapped or not. The first requiring kind in data, metadata, RTPS,
// liveliness, discovery order drives the wire kind; every kind maps
// through secureKindForDataProtection identically.
func protectionKindForBearingSub(cfg access.TopicSecurityConfig, pcfg access.ParticipantSecurityConfig) string {
	for _, kind := range []string{
		cfg.DataProtection,
		cfg.MetadataProtection,
		pcfg.RTPSProtection,
		pcfg.LivelinessProtection,
		pcfg.DiscoveryProtection,
	} {
		if protectionRequiresTransform(kind) {
			return kind
		}
	}

	return ""
}

// sealSubsForWriter seals each bearing submessage for one local writer
// when governance requires a transform, else returns them plain.
//
// DATA, DATA_FRAG, HEARTBEAT, and GAP each seal in their own SEC triple
// (one inner submessage per triple is what resolveProtectedSubs opens),
// so a sealed DATA plus its heartbeat is two triples in one datagram,
// never one multi-inner triple and never a sealed DATA followed by a
// plain HEARTBEAT: a plain trailing heartbeat makes the receiver drop
// the whole datagram under plain-ingress governance. Non-bearing subs
// (ACKNACK, NACKFRAG, INFO_DST) pass through plain here; the
// sendUserControl egress gate and the SRTPS send choke own them.
// Tolerance
// mode returns subs unchanged byte-identical. Under an enabled suite
// an unknown local writer topic, unverified governance, missing keys,
// or an oversize framed body fails closed with an error and no plain
// fallback. Origin is the writer GUID itself, matching the publish
// seal path.
func (b *Backend) sealSubsForWriter(guid WriterGUID, subs []rtps.RawSubmessage) ([]rtps.RawSubmessage, error) {
	if !b.secureEnabled() {
		return subs, nil
	}

	topic, ok := b.topicForLocalWriterGUID(guid)
	if !ok {
		return nil, fmt.Errorf("dds: secure egress without topic for writer %x: %w", guid[:], ErrSecuredTransformUnavailable)
	}

	b.mu.RLock()
	suite := b.secSuite
	domain := b.domainID
	b.mu.RUnlock()

	cfg, err := suite.GetTopicSecurityConfigInDomain(topic, domain)
	if err != nil {
		return nil, fmt.Errorf("dds: secure egress without verified governance for %q: %w", topic, err)
	}
	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		return nil, fmt.Errorf("dds: secure egress without verified participant governance for %q: %w", topic, err)
	}

	protection := protectionKindForBearingSub(cfg, pcfg)
	if protection == "" {
		return subs, nil
	}

	var origin [16]byte
	copy(origin[:], guid[:])

	out := make([]rtps.RawSubmessage, 0, len(subs)*3)
	for _, sub := range subs {
		wire, err := b.sealOneSubForWriter(topic, domain, origin, protection, sub)
		if err != nil {
			return nil, err
		}
		out = append(out, wire...)
	}

	return out, nil
}

// sealOneSubForWriter seals one bearing submessage into its SEC triple,
// or returns it plain when the kind carries no topic payload.
//
// DATA, DATA_FRAG, HEARTBEAT, and GAP seal; every other kind passes
// through for the sendUserControl gate to own.
func (b *Backend) sealOneSubForWriter(topic string, domain uint32, origin [16]byte, protection string, sub rtps.RawSubmessage) ([]rtps.RawSubmessage, error) {
	switch sub.ID {
	case rtps.SubmessageData, rtps.SubmessageDataFrag, rtps.SubmessageHeartbeat, rtps.SubmessageGap:
	default:
		return []rtps.RawSubmessage{sub}, nil
	}
	inner, err := secFrameSubmessage(sub)
	if err != nil {
		return nil, err
	}
	sealed, err := b.sealSecureEgressProt(topic, domain, origin, inner, protection)
	if err != nil {
		return nil, err
	}
	first, second, third, err := secSplitTriple(sealed)
	if err != nil {
		return nil, fmt.Errorf("dds: secure egress split: %w", err)
	}

	out := make([]rtps.RawSubmessage, 0, 3)
	for _, framed := range [][]byte{first, second, third} {
		raw, err := framedBytesToRaw(framed)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}

	return out, nil
}

// sealFramedWithOrigin seals one inner submessage with origin-bound AAD.
//
// It is the keyed SRTPS/submessage egress call site for
// trySecureEgressWrap and dispatchPublish: kind plus transformID plus
// session plus suffix select the session key, origin binds the sender GUID
// into the AAD. Prefix-only seals must use secWrapSubmessage; cross-verify
// fails closed.
func sealFramedWithOrigin(kind, transformID, session uint32, suffix uint64, sessionKey []byte, origin [16]byte, inner []byte) ([]byte, error) {
	return secWrapSubmessageWithOrigin(kind, transformID, session, suffix, sessionKey, origin, inner)
}

// openSecureTripleWithOrigin opens one SEC triple with origin-bound AAD.
//
// It mirrors sealSecureEgress: lookup resolves the master key and salt
// for the wire transform id across all stored revisions for that key id,
// trying each revision until GCM/GMAC verifies per 9.5.3 and 10.5.3.3.
// The first cryptographic success wins (exact revision match); all
// failures deny fail-closed. Prefix-only triples open only in
// secUnwrapTriple, so cross-verify fails closed. Missing keys deny
// fail-closed.
//
// Replay protection claims the nonce (revision plus session plus
// suffix) before any decryption for the candidate revision, mirroring
// security/crypto Transform: a second delivery of the same triple
// refuses, sessions below the highest opened session for the revision
// stream refuse, and a failed open releases the claim so no
// plaintext-free attempt burns the nonce. Claiming per candidate
// revision lets a post-rekey revision-two packet reuse session and
// suffix values revision one already claimed, because a rekey resets
// the session counter. The per-stream sliding window hands
// out-of-order delivery within secReplayWindowBits suffixes of the
// stream high-water mark, matching that transform's reorder
// allowance, and keeps aged-out suffixes refused after seen-map
// eviction.
//
// Wire-kind enforcement runs on the cryptographic success path
// before the session floor advances: the SEC_PREFIX kind must stay
// within the negotiated pin capability and satisfy the governing
// topic or builtin protection for this origin (see
// checkSecTripleWireKind). A mismatch releases the replay claim
// and denies fail-closed, so a sender cannot downgrade ENCRYPT
// governance to a GMAC seal the key size alone would open.
func (b *Backend) openSecureTripleWithOrigin(prefixRaw, bodyRaw, postfixRaw []byte, origin [16]byte) ([]byte, error) {
	b.mu.RLock()
	store := b.cryptoStore
	b.mu.RUnlock()
	if store == nil {
		return nil, fmt.Errorf("dds: secure ingress without store: %w", ErrSecuredTransformUnavailable)
	}
	prefixBody, err := secSubmessageBody(prefixRaw)
	if err != nil {
		return nil, err
	}
	prefix, err := secParsePrefix(prefixBody)
	if err != nil {
		return nil, err
	}

	baseKey := secReplayKey{
		origin:      origin,
		transformID: prefix.transformID,
		session:     prefix.session,
		suffix:      binary.BigEndian.Uint64(prefix.iv[4:12]),
	}

	latest, ok := store.LatestRevision(origin, prefix.transformID)
	if !ok {
		return nil, fmt.Errorf("dds: secure ingress unknown key %d: %w", prefix.transformID, ErrSecuredTransformUnavailable)
	}
	var lastErr error
	for rev := uint32(1); rev <= latest; rev++ {
		opened, rerr, abort := b.tryOpenTripleRevision(store, origin, baseKey, rev, prefix, prefixRaw, bodyRaw, postfixRaw)
		if abort {
			return nil, rerr
		}
		if rerr != nil {
			lastErr = rerr
		}
		if opened != nil {
			return opened, nil
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("dds: secure ingress unknown key %d: %w", prefix.transformID, ErrSecuredTransformUnavailable)
	}
	return nil, lastErr
}

// tryOpenTripleRevision attempts one stored revision of one SEC
// triple under one origin.
//
// It reports the opened inner bytes on cryptographic success plus
// wire-kind pass, a retryable error for lookup, claim, and crypto
// failures (the caller records it and tries the next revision),
// and abort=true with
// the kind error when the opened wire kind violates the negotiated
// pin or governing protection (the caller stops trying revisions
// for this origin; its candidate loop may still try other origins).
// Failed attempts release their replay claim so no nonce burns.
func (b *Backend) tryOpenTripleRevision(store *crypto.KeyStore, origin [16]byte, baseKey secReplayKey, rev uint32, prefix secPrefix, prefixRaw, bodyRaw, postfixRaw []byte) ([]byte, error, bool) {
	rec, err := store.Lookup(origin, prefix.transformID, rev)
	if err != nil {
		return nil, fmt.Errorf("dds: secure ingress revision lookup: %w", err), false
	}
	replayKey := baseKey
	replayKey.revision = rev
	claimErr := b.claimSecNonce(replayKey)
	if claimErr != nil {
		return nil, claimErr, false
	}
	lookup := func(transformID, session uint32) ([]byte, []byte, error) {
		if transformID != prefix.transformID {
			return nil, nil, fmt.Errorf("dds: secure ingress key mismatch: %w", ErrSecuredTransformUnavailable)
		}
		return rec.SenderKey, rec.Salt, nil
	}
	opened, err := secUnwrapTripleWithOrigin(prefixRaw, bodyRaw, postfixRaw, origin, lookup)
	if err != nil {
		b.releaseSecNonce(replayKey)

		return nil, err, false
	}
	kerr := b.checkSecTripleWireKind(prefix.kind, origin)
	if kerr != nil {
		b.releaseSecNonce(replayKey)

		return nil, kerr, true
	}
	b.advanceSecSessionFloor(replayKey)

	return opened, nil, false
}

// secReplayWindowForClaimLocked runs the floor, window, and seen
// replay checks for one claim and returns its stream window.
//
// The caller holds secReplayMu. The window is created when missing
// so the caller can claim into it directly after a nil error.
func (b *Backend) secReplayWindowForClaimLocked(key secReplayKey) (*secReplayWindowState, error) {
	stream := secReplayStream{origin: key.origin, transformID: key.transformID, revision: key.revision}
	floor, hasFloor := b.secReplayFloor[stream]
	if hasFloor && key.session < floor {
		return nil, fmt.Errorf("dds: secure replay session %d below floor %d: %w", key.session, floor, ErrSecuredTransformUnavailable)
	}
	if b.secReplaySeen == nil {
		b.secReplaySeen = make(map[secReplayKey]struct{})
	}
	if b.secReplayWindows == nil {
		b.secReplayWindows = make(map[secReplayWindowStateKey]*secReplayWindowState)
	}

	wkey := secReplayWindowStateKey{origin: key.origin, transformID: key.transformID, revision: key.revision, session: key.session}

	win, hasWin := b.secReplayWindows[wkey]
	if hasWin {
		err := checkSecReplayWindow(win, key)
		if err != nil {
			return nil, err
		}
	}

	_, seen := b.secReplaySeen[key]
	if seen {
		return nil, fmt.Errorf("dds: secure replay session %d suffix %d: %w", key.session, key.suffix, ErrSecuredTransformUnavailable)
	}

	if !hasWin {
		win = &secReplayWindowState{}
		b.secReplayWindows[wkey] = win
	}

	return win, nil
}

// checkSecReplayWindow reports whether key replays inside win.
func checkSecReplayWindow(win *secReplayWindowState, key secReplayKey) error {
	if win.belowSecWindow(key.suffix) {
		return fmt.Errorf("dds: secure replay session %d suffix %d below window: %w", key.session, key.suffix, ErrSecuredTransformUnavailable)
	}

	if win.hasHigh && key.suffix <= win.high && win.hasSecSuffix(key.suffix) {
		return fmt.Errorf("dds: secure replay session %d suffix %d: %w", key.session, key.suffix, ErrSecuredTransformUnavailable)
	}

	return nil
}

// claimSecNonce records one nonce before decryption and reports replay.
//
// It self-locks and is safe for concurrent use. Sessions below the
// stream floor refuse as rolled-over replays, mirroring the Transform
// floor in security/crypto. Replay authority inside a session is
// the per-stream sliding window: a suffix at or below high minus
// secReplayWindowBits refuses even after its seen entry evicted
// from the bounded FIFO set, an in-window suffix refuses on its
// window bit (also eviction-proof), and an unseen in-window suffix
// accepts out of order.
func (b *Backend) claimSecNonce(key secReplayKey) error {
	b.secReplayMu.Lock()
	defer b.secReplayMu.Unlock()

	win, err := b.secReplayWindowForClaimLocked(key)
	if err != nil {
		return err
	}

	win.claimSecSuffix(key.suffix)

	b.secReplaySeen[key] = struct{}{}
	b.secReplayOrder = append(b.secReplayOrder, key)

	// Evict on order length, not only seen size: released claims blank
	// their order entries, so seen alone would let a failed-open flood
	// grow the order slice without bound. Compaction drops the blanks
	// first, then the oldest live claims trim to the window.
	b.compactSecReplayOrderLocked()
	for len(b.secReplayOrder) > secReplayWindow {
		oldest := b.secReplayOrder[0]
		copy(b.secReplayOrder, b.secReplayOrder[1:])
		b.secReplayOrder[len(b.secReplayOrder)-1] = secReplayKey{}
		b.secReplayOrder = b.secReplayOrder[:len(b.secReplayOrder)-1]
		delete(b.secReplaySeen, oldest)
	}

	return nil
}

// releaseSecNonce drops one failed-open claim so a retry can succeed.
//
// It blanks the claim's order entry and compacts the order slice,
// mirroring Transform releaseClaim plus compactOrderLocked in
// security/crypto, so failed opens leave no stale entries behind.
// The window bit clears for an in-window suffix; releasing the
// high-water suffix rebuilds the window from the stream's
// remaining seen claims (or drops it when none remain) so a forged
// far-future claim cannot wedge the stream past legitimate
// suffixes after its open fails.
func (b *Backend) releaseSecNonce(key secReplayKey) {
	b.secReplayMu.Lock()
	defer b.secReplayMu.Unlock()
	delete(b.secReplaySeen, key)
	for i := range b.secReplayOrder {
		if b.secReplayOrder[i] == key {
			b.secReplayOrder[i] = secReplayKey{}
		}
	}
	b.compactSecReplayOrderLocked()

	b.releaseSecWindowLocked(key)
}

// releaseSecWindowLocked rolls one released claim back out of its
// stream window.
//
// The caller holds secReplayMu and already dropped the seen entry.
// Releasing the high-water suffix rebuilds the window from the
// stream's remaining seen claims, or drops the window when none
// remain.
func (b *Backend) releaseSecWindowLocked(key secReplayKey) {
	wkey := secReplayWindowStateKey{origin: key.origin, transformID: key.transformID, revision: key.revision, session: key.session}

	win, ok := b.secReplayWindows[wkey]
	if !ok || !win.hasHigh {
		return
	}

	if key.suffix <= win.high && !win.belowSecWindow(key.suffix) {
		win.clearSecSuffix(key.suffix)
	}

	if key.suffix != win.high {
		return
	}

	members, maxSuffix, found := b.secWindowMembersLocked(key)
	if !found {
		delete(b.secReplayWindows, wkey)

		return
	}

	win.bits = [secReplayWindowBits / 64]uint64{}
	win.high = maxSuffix

	for _, memberSuffix := range members {
		if maxSuffix >= secReplayWindowBits && memberSuffix <= maxSuffix-secReplayWindowBits {
			continue
		}

		win.setSecSuffix(memberSuffix)
	}
}

// secWindowMembersLocked collects the remaining seen suffixes for
// one stream-session plus their maximum.
//
// The caller holds secReplayMu.
func (b *Backend) secWindowMembersLocked(key secReplayKey) ([]uint64, uint64, bool) {
	var maxSuffix uint64

	var members []uint64

	found := false

	for member := range b.secReplaySeen {
		if member.origin != key.origin || member.transformID != key.transformID ||
			member.revision != key.revision || member.session != key.session {
			continue
		}

		members = append(members, member.suffix)

		if !found || member.suffix > maxSuffix {
			maxSuffix = member.suffix
			found = true
		}
	}

	return members, maxSuffix, found
}

// compactSecReplayOrderLocked drops order entries that are no longer
// seen, blanking the tail first. The caller must hold secReplayMu.
func (b *Backend) compactSecReplayOrderLocked() {
	kept := b.secReplayOrder[:0]
	for _, k := range b.secReplayOrder {
		_, ok := b.secReplaySeen[k]
		if ok {
			kept = append(kept, k)
		}
	}
	for i := len(kept); i < len(b.secReplayOrder); i++ {
		b.secReplayOrder[i] = secReplayKey{}
	}
	b.secReplayOrder = kept
}

// advanceSecSessionFloor records one opened session as the stream floor.
func (b *Backend) advanceSecSessionFloor(key secReplayKey) {
	b.secReplayMu.Lock()
	defer b.secReplayMu.Unlock()
	if b.secReplayFloor == nil {
		b.secReplayFloor = make(map[secReplayStream]uint32)
	}
	stream := secReplayStream{origin: key.origin, transformID: key.transformID, revision: key.revision}
	if key.session > b.secReplayFloor[stream] {
		b.secReplayFloor[stream] = key.session
	}

	// Superseded-session windows are dead state: the floor above
	// rejects those sessions outright, so drop their windows.
	for wk := range b.secReplayWindows {
		if wk.origin == key.origin && wk.transformID == key.transformID &&
			wk.revision == key.revision && wk.session < key.session {
			delete(b.secReplayWindows, wk)
		}
	}
}

// dispatchPublish declares the writer and sends through the selected path.
//
// It holds publishMu from find through announce and align so concurrent
// topics cannot interleave find plus align plus PublishTo and emit A under
// writer B. Without this guard the shared Publisher GUID plus sequence
// would race: one topic aligns to its writer while another publishes,
// producing a sample with the wrong GUID and a false per-writer sequence
// gap. The lock releases during waitForMatchingReader plus
// pauseForPeerProcessing, then re-snapshots routes and re-checks plus
// re-aligns before sending so waits never block concurrent topics while
// sends stay ordered. Plain DATA also serializes here so route checks and
// per-writer claims stay ordered. The SEDP writer is announced
// synchronously before DATA so single shot publishers do not exit before
// the periodic loop sends it. Route misses map to routeError so the CLI can
// retry with backoff.
//
// Submessage-protected topics with a plain CDR sample deny
// fail-closed here: the plain interop wire format is defined for
// unprotected subscribers, so sealing it would change the bytes a
// foreign plain reader expects. Framed samples seal via
// sealSecureEgressForPublish instead. RTPS-only protection does not
// deny here: the sample leaves plain at this layer and the
// sendToPortsHosts SRTPS choke seals the whole datagram at send.
func (b *Backend) dispatchPublish(
	ctx context.Context,
	msg dataplane.OutgoingMessage,
	snap publishSnapshot,
) error {
	b.propagateSecureGate()
	b.publishMu.Lock()

	ep, writer, ports, isPlain, err := b.preparePublishLocked(ctx, msg, snap)
	if err != nil {
		b.publishMu.Unlock()

		return err
	}

	err = b.authorizeEgress(msg.TopicName, snap.domain)
	if err != nil {
		if !isPlain {
			serr := b.sendSealedOrFragmentedPublish(ctx, msg, snap, writer, ports)
			b.publishMu.Unlock()
			if errors.Is(serr, errSecureSealUnavailable) {
				return err
			}

			return serr
		}
		b.publishMu.Unlock()

		return err
	}

	if !isPlain {
		return b.dispatchFramedPublish(ctx, msg, snap, ep, ports)
	}

	b.publishMu.Unlock()

	return b.publishPlainAfterWait(ctx, msg, snap, ep, writer)
}

// errSecureEgressNeedsFrags reports that one framed payload exceeds
// the single DATA submessage cap and must ride sealed DATA_FRAG
// fragments instead (see sendSecureFragmentedPublish). Sequences
// claimed before the check already rolled back when this surfaces,
// so the fragmented fallback reclaims the same sequences.
var errSecureEgressNeedsFrags = errors.New("dds: secure egress framed payload exceeds single submessage cap")

// errSecureSealUnavailable reports that the single-DATA seal path
// failed for a non-size reason, so dispatchPublish returns the
// original authorization denial instead of the seal error.
var errSecureSealUnavailable = errors.New("dds: secure egress seal unavailable")

// sealSecureEgressForPublish builds and seals one framed DATA submessage.
//
// It claims the publisher sequence for the Concord frame, marshals the
// frame, claims the RTPS sequence for the DATA submessage, and seals
// the framed DATA with origin-bound AAD per 10.5.3.3. The returned
// triple is three framed submessages ready for sendSecureTriple.
// Failures roll back both sequences so a retry reuses the same
// sequences. A framed DATA body above the uint16 submessage cap fails
// here with errSecureEgressNeedsFrags (sequences rolled back) so
// dispatchPublish falls back to the sealed fragment run instead of
// truncating the length.
// Tolerance mode (nil suite) never reaches here because
// dispatchPublish only calls it when authorizeEgress denies.
func (b *Backend) sealSecureEgressForPublish(msg dataplane.OutgoingMessage, snap publishSnapshot, writer WriterGUID, origin [16]byte) ([]byte, uint64, uint64, []byte, error) {
	if snap.publisher == nil {
		return nil, 0, 0, nil, fmt.Errorf("dds: secure egress without publisher: %w", ErrDataPathNotWired)
	}
	snap.publisher.mu.Lock()
	pubSeq := snap.publisher.next
	if pubSeq == 0 {
		snap.publisher.mu.Unlock()
		return nil, 0, 0, nil, fmt.Errorf("dds: secure egress sequence overflow: %w", ErrInvalidFrame)
	}
	if pubSeq == ^uint64(0) {
		snap.publisher.next = 0
	} else {
		snap.publisher.next = pubSeq + 1
	}
	snap.publisher.mu.Unlock()
	frame, err := encodeNextFrame(writer, pubSeq, msg, "publish to")
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		return nil, 0, 0, nil, err
	}
	payload, err := MarshalRTPSPayload(frame)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		return nil, 0, 0, nil, fmt.Errorf("dds: secure egress validate: %w", err)
	}
	// The single-DATA cap is fragSingleMax for the plain DATA body,
	// but the sealed SEC_BODY submessage additionally carries its
	// 4-byte length prefix, the framed inner header, and the
	// 16-byte GCM tag, so payloads within that overhead of the cap
	// would fail submessage framing at encode time. Fragment from
	// fragSingleMax-48 up so every single-sealed send fits.
	if uint64(len(payload)) > uint64(fragSingleMax-48) {
		snap.publisher.rollbackPublishTo(pubSeq)

		return nil, 0, 0, nil, fmt.Errorf("dds: secure egress payload %d above single %d: %w", len(payload), fragSingleMax-48, errSecureEgressNeedsFrags)
	}
	rtpsSeq, err := b.nextRTPSSeqFor(writer)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		return nil, 0, 0, nil, err
	}
	var writerID rtps.EntityID
	copy(writerID[:], writer[12:16])
	data := rtps.Data{
		ReaderID:       rtps.EntityUnknown,
		WriterID:       writerID,
		SequenceNumber: rtpsSeq,
		Payload:        payload,
	}
	raw, err := data.Submessage(true)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		b.rollbackSeqFor(writer, rtpsSeq)
		return nil, 0, 0, nil, fmt.Errorf("dds: secure egress submessage: %w", err)
	}
	inner, err := secFrameSubmessage(raw)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		b.rollbackSeqFor(writer, rtpsSeq)
		return nil, 0, 0, nil, err
	}
	sealed, err := b.sealSecureEgress(msg.TopicName, snap.domain, origin, inner)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
		b.rollbackSeqFor(writer, rtpsSeq)
		return nil, 0, 0, nil, err
	}
	return sealed, pubSeq, rtpsSeq, payload, nil
}

// sendSecureTriple sends one sealed SEC triple.
//
// The triple comes from sealSecureEgressForPublish and already binds
// origin per 10.5.3.3. It splits the triple into three submessages,
// encodes one RTPS message carrying only the triple, and unicasts to
// each route. No trailing heartbeat rides along: resolveProtectedSubs
// opens one inner submessage per triple and the receiver plain-ingress
// gate drops the whole datagram when a plain HEARTBEAT follows a
// triple for a protected topic. Liveliness travels separately and
// sealed via buildHeartbeatMessage / buildHistoryHeartbeatMessage.
// History stores the plain payload so repairs reseal fresh.
// Failures roll back both publisher and RTPS sequences.
func (b *Backend) sendSecureTriple(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot, writer WriterGUID, ports []int, sealedTriple []byte, pubSeq, rtpsSeq uint64, plainPayload []byte) error {
	uni, local, history, err := b.secureSendTransport(snap, writer, pubSeq, rtpsSeq, ports, msg.TopicName, snap.domain)
	if err != nil {
		return err
	}
	triple, err := b.splitSecureTriple(snap, writer, pubSeq, rtpsSeq, sealedTriple)
	if err != nil {
		return err
	}
	encoded, err := b.encodeSecureTriple(local, triple)
	if err != nil {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
		return err
	}
	sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(writer), ports, encoded)
	if sent == 0 {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
		if last != nil {
			return fmt.Errorf("dds: secure egress send: %w", last)
		}
		return routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}
	if history != nil {
		history.store(writer, rtpsSeq, plainPayload)
	}
	return nil
}

// sendSealedOrFragmentedPublish seals one framed publish through
// the single-DATA path, falling back to the sealed fragment run
// when the framed payload exceeds the single submessage cap.
//
// The caller holds publishMu. A non-size seal failure returns
// errSecureSealUnavailable so dispatchPublish can surface the
// original authorization denial, matching the pre-fragment
// behavior. Send failures from either path return their own error.
func (b *Backend) sendSealedOrFragmentedPublish(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot, writer WriterGUID, ports []int) error {
	var origin [16]byte
	copy(origin[:], writer[:])
	sealed, pubSeq, rtpsSeq, plainPayload, serr := b.sealSecureEgressForPublish(msg, snap, writer, origin) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if serr != nil {
		if errors.Is(serr, errSecureEgressNeedsFrags) {
			return b.sendSecureFragmentedPublish(ctx, msg, snap, writer, ports)
		}

		return fmt.Errorf("dds: secure egress seal: %w", errSecureSealUnavailable)
	}

	return b.sendSecureTriple(ctx, msg, snap, writer, ports, sealed, pubSeq, rtpsSeq, plainPayload)
}

// prepareSecureFragPayload claims the publisher sequence and builds
// the framed payload plus fragment geometry for one fragmented
// sealed publish.
//
// The claimed sequence rolls back on every failure after the
// claim, so callers retry with the same sequence. The framed
// payload stays bounded by maxPayloadLen, matching the plain
// fragment path cap.
func (b *Backend) prepareSecureFragPayload(msg dataplane.OutgoingMessage, snap publishSnapshot, writer WriterGUID) (uint64, []byte, uint32, uint16, uint32, error) {
	if snap.publisher == nil {
		return 0, nil, 0, 0, 0, fmt.Errorf("dds: secure egress without publisher: %w", ErrDataPathNotWired)
	}
	snap.publisher.mu.Lock()
	pubSeq := snap.publisher.next
	if pubSeq == 0 {
		snap.publisher.mu.Unlock()

		return 0, nil, 0, 0, 0, fmt.Errorf("dds: secure egress sequence overflow: %w", ErrInvalidFrame)
	}
	if pubSeq == ^uint64(0) {
		snap.publisher.next = 0
	} else {
		snap.publisher.next = pubSeq + 1
	}
	snap.publisher.mu.Unlock()
	frame, err := encodeNextFrame(writer, pubSeq, msg, "publish to")
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)

		return 0, nil, 0, 0, 0, err
	}
	payload, err := MarshalRTPSPayload(frame)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)

		return 0, nil, 0, 0, 0, fmt.Errorf("dds: secure egress frag validate: %w", err)
	}
	if uint64(len(payload)) > uint64(maxPayloadLen) {
		snap.publisher.rollbackPublishTo(pubSeq)

		return 0, nil, 0, 0, 0, fmt.Errorf("dds: secure egress frag payload %d above cap %d: %w", len(payload), maxPayloadLen, ErrInvalidFrame)
	}
	sampleSize := uint32(len(payload)) //nolint:gosec // G115: framed payload capped at maxPayloadLen above, fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)

		return 0, nil, 0, 0, 0, fmt.Errorf("dds: secure egress frag plan: %w", err)
	}

	return pubSeq, payload, sampleSize, fragmentSize, total, nil
}

// sendSecureFragRun emits the sealed DATA_FRAG run plus its
// terminal heartbeat for one fragmented publish.
//
// Any failure rolls back both claimed sequences so a retry reuses
// them. Fragments pace exactly like the plain and repair runs.
func (b *Backend) sendSecureFragRun(ctx context.Context, uni *rtps.UnicastConn, snap publishSnapshot, writer WriterGUID, ports []int, pubSeq, rtpsSeq uint64, payload []byte, sampleSize uint32, fragmentSize uint16, total uint32) error {
	timer := time.NewTimer(fragSendPace)
	defer timer.Stop()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		err := ctx.Err()
		if err != nil {
			b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

			return fmt.Errorf("dds: secure egress frag context: %w", err)
		}
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		fragMsg, ferr := b.buildRepairFragMessage(writer, rtpsSeq, fragNum, total, fragmentSize, sampleSize, fragData) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
		if ferr != nil {
			b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

			return ferr
		}
		sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(writer), ports, fragMsg)
		if sent == 0 {
			b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

			return secureFragSendError(last, "frag")
		}
		if fragNum < total && !paceFragSend(timer, ctx) {
			b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

			return fmt.Errorf("dds: secure egress frag pacing: %w", ctx.Err())
		}
	}
	hb, err := b.buildHeartbeatMessage(writer, rtpsSeq) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

		return err
	}
	sent, last := b.sendToPortsForPrefix(ctx, uni, writerPrefixOf(writer), ports, hb)
	if sent == 0 {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)

		return secureFragSendError(last, "frag heartbeat")
	}

	return nil
}

// secureFragSendError maps one zero-send fragment failure without a
// route snapshot (the caller rolls sequences back before calling).
func secureFragSendError(last error, what string) error {
	if last != nil {
		return fmt.Errorf("dds: secure egress %s send: %w", what, last)
	}

	return fmt.Errorf("dds: secure egress %s without route: %w", what, ErrNoRoute)
}

// sendSecureFragmentedPublish sends one oversize framed sample as
// a sealed DATA_FRAG run.
//
// The caller (dispatchPublish) holds publishMu and owns the unlock;
// this helper never unlocks. Choice of level: fragment the framed
// payload itself (the exact bytes MarshalRTPSPayload produced for
// the single-DATA seal path) as the payload of the plain fragment
// geometry, then seal each DATA_FRAG submessage separately, reusing
// buildRepairFragMessage so initial fragments seal exactly like
// repair fragments. Receiver reassembly therefore yields the framed
// bytes unchanged and payload integrity holds end to end: every
// fragment arrives verified behind authenticateSender plus the
// open triple, and handleDataFrag reassembles only verified subs.
// Geometry (fragment size, totals, pacing, terminal heartbeat)
// mirrors sendPlainFragRun and sendRepairFrags via planFragSend and
// fragSlice, and the framed payload stays bounded by the same
// maxPayloadLen cap the plain path enforces. Sequences claimed
// here (publisher frame sequence plus RTPS sequence) roll back on
// any failure so a retry reuses them, matching the single seal.
func (b *Backend) sendSecureFragmentedPublish(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot, writer WriterGUID, ports []int) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: secure egress frag context: %w", err)
	}
	pubSeq, payload, sampleSize, fragmentSize, total, err := b.prepareSecureFragPayload(msg, snap, writer)
	if err != nil {
		return err
	}
	rtpsSeq, err := b.nextRTPSSeqFor(writer)
	if err != nil {
		snap.publisher.rollbackPublishTo(pubSeq)

		return err
	}
	uni, _, history, err := b.secureSendTransport(snap, writer, pubSeq, rtpsSeq, ports, msg.TopicName, snap.domain)
	if err != nil {
		return err
	}
	err = b.sendSecureFragRun(ctx, uni, snap, writer, ports, pubSeq, rtpsSeq, payload, sampleSize, fragmentSize, total)
	if err != nil {
		return err
	}
	if history != nil {
		history.store(writer, rtpsSeq, payload)
	}

	return nil
}

// secureSendTransport snapshots transport and checks routes.
func (b *Backend) secureSendTransport(snap publishSnapshot, writer WriterGUID, pubSeq, rtpsSeq uint64, ports []int, topic string, domain uint32) (*rtps.UnicastConn, *LocalParticipant, *userHistory, error) {
	b.mu.RLock()
	local := b.local
	uni := b.uni
	history := b.repairHistory
	b.mu.RUnlock()
	if local == nil || uni == nil {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
		return nil, nil, nil, fmt.Errorf("dds: secure egress without transport: %w", ErrDataPathNotWired)
	}
	if len(ports) == 0 {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
		return nil, nil, nil, routeError(topic, domain, ErrNoRoute)
	}
	return uni, local, history, nil
}

// splitSecureTriple splits one sealed triple into three submessages.
func (b *Backend) splitSecureTriple(snap publishSnapshot, writer WriterGUID, pubSeq, rtpsSeq uint64, sealedTriple []byte) ([]rtps.RawSubmessage, error) {
	first, second, third, err := secSplitTriple(sealedTriple)
	if err != nil {
		b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
		return nil, fmt.Errorf("dds: secure egress split: %w", err)
	}
	out := make([]rtps.RawSubmessage, 0, 3)
	for _, framed := range [][]byte{first, second, third} {
		raw, err := framedBytesToRaw(framed)
		if err != nil {
			b.rollbackSecureSend(snap, writer, pubSeq, rtpsSeq)
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

// encodeSecureTriple encodes one RTPS message carrying only the triple.
//
// No heartbeat is appended: the receiver opens exactly one inner
// submessage per SEC triple and its plain-ingress gate drops the whole
// datagram when a wire-plain HEARTBEAT trails the triple for a topic
// whose governance requires sealing. Periodic liveliness is sent
// separately (and sealed) by the heartbeat builders.
func (b *Backend) encodeSecureTriple(local *LocalParticipant, triple []rtps.RawSubmessage) ([]byte, error) {
	var prefix [12]byte
	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])
	header := rtps.DefaultHeader(prefix)
	encoded, err := rtps.EncodeMessage(header, triple)
	if err != nil {
		return nil, fmt.Errorf("dds: secure egress encode: %w", err)
	}
	return encoded, nil
}

// rollbackSecureSend releases publisher plus RTPS sequences.
func (b *Backend) rollbackSecureSend(snap publishSnapshot, writer WriterGUID, pubSeq, rtpsSeq uint64) {
	if snap.publisher != nil {
		snap.publisher.rollbackPublishTo(pubSeq)
	}
	b.rollbackSeqFor(writer, rtpsSeq)
}

// framedBytesToRaw converts one framed submessage to a RawSubmessage.
func framedBytesToRaw(framed []byte) (rtps.RawSubmessage, error) {
	if len(framed) < 4 {
		return rtps.RawSubmessage{}, fmt.Errorf("dds: secure egress framed need header: %w", ErrSecuredTransformUnavailable)
	}
	var length int
	if framed[1]&rtps.FlagLittleEndian != 0 {
		length = int(binary.LittleEndian.Uint16(framed[2:4]))
	} else {
		length = int(binary.BigEndian.Uint16(framed[2:4]))
	}
	if len(framed)-4 < length {
		return rtps.RawSubmessage{}, fmt.Errorf("dds: secure egress framed truncated: %w", ErrSecuredTransformUnavailable)
	}
	return rtps.RawSubmessage{ID: framed[0], Flags: framed[1], Body: append([]byte(nil), framed[4:4+length]...)}, nil
}

// dispatchFramedPublish sends one framed sample with route checks.
//
// Framed DATA requires a matching remote reader when remote readers for
// the topic exist: it sends only when hasMatchingRemoteReader observes
// a compatible reader, failing with ErrNoRoute otherwise so the CLI
// retry covers cold discovery instead of blind-sending to incompatible
// peers. When no remote readers for the topic exist it still sends on
// route-exists so pre-discovery flow (live pairs that take without an
// explicit subscribe) stays byte-identical.
func (b *Backend) dispatchFramedPublish(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot, ep SEDPEndpoint, ports []int) error {
	if ep.ID != (SEDPGUID{}) && b.hasIncompatibleRemoteReaders(ep) {
		b.publishMu.Unlock()
		return routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}
	sink := &frameSink{backend: b, routes: ports, hasRoutes: true}

	err := snap.publisher.PublishTo(ctx, sink, msg)
	b.publishMu.Unlock()
	if err != nil {
		if errors.Is(err, ErrNoRoute) {
			return routeError(msg.TopicName, snap.domain, err)
		}

		return fmt.Errorf("dds: publish: %w", err)
	}

	return nil
}

// preparePublishLocked declares one writer and snapshots its route.
//
// The caller must hold publishMu for write on entry and must keep it held
// across the framed send in dispatchPublish; dispatchPublish unlocks after
// PublishTo returns. Holding the lock across prepare plus send keeps
// single-flight ordering for the shared Publisher GUID plus sequence so
// concurrent topics cannot interleave find plus align plus PublishTo and
// emit A under writer B. The plain path is the exception: dispatchPublish
// unlocks before waitForMatchingReader plus pauseForPeerProcessing, then
// re-locks and re-snapshots routes plus re-aligns before sending so waits
// never block concurrent topics. It declares the SEDP writer, snapshots
// routes, resolves the DATA writer, announces once, and aligns the
// publisher. It returns the endpoint, writer, ports, and whether the sample
// needs plain interop waits.
func (b *Backend) preparePublishLocked(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot) (SEDPEndpoint, WriterGUID, []int, bool, error) {
	ep, err := b.declarePublishWriter(snap.sedp, msg)
	if err != nil {
		return SEDPEndpoint{}, WriterGUID{}, nil, false, err
	}

	ports := b.snapshotRoutes()
	if len(ports) == 0 {
		return SEDPEndpoint{}, WriterGUID{}, nil, false, routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}

	writer := b.writerForPublish(snap, ep)

	if ep.ID != (SEDPGUID{}) {
		err = b.announceWriterOnce(ctx, ep)
		if err != nil {
			if errors.Is(err, ErrNoRoute) {
				return SEDPEndpoint{}, WriterGUID{}, nil, false, routeError(msg.TopicName, snap.domain, err)
			}

			return SEDPEndpoint{}, WriterGUID{}, nil, false, err
		}

		b.alignPublisherGUID(snap.publisher, writer)
	}

	return ep, writer, ports, isPlainCDRSample(msg.Payload, msg.TypeName), nil
}

// publishPlainAfterWait waits for peer matching then sends plain DATA.
//
// It runs without publishMu across waits, then re-locks to re-snapshot
// routes and re-align before sending so concurrent publishes cannot flap
// the shared GUID while waits never block them. The first plain publish
// per backend pauses 200ms after the wait so a freshly matched peer
// finishes connecting before DATA arrives; steady-state publishers skip
// the pause. If no matching reader is observed it fails loudly with
// ErrNoRoute instead of blind-sending a sample the peer would drop, so the
// CLI retry loop covers cold discovery.
func (b *Backend) publishPlainAfterWait(ctx context.Context, msg dataplane.OutgoingMessage, snap publishSnapshot, ep SEDPEndpoint, writer WriterGUID) error {
	b.waitForMatchingReader(ctx, ep)

	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: publish: %w", err)
	}
	if !b.hasMatchingRemoteReader(ep) {
		return routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}
	if b.plainPauseDone.CompareAndSwap(false, true) {
		err := b.pauseForPeerProcessing(ctx)
		if err != nil {
			return err
		}
		if !b.hasMatchingRemoteReader(ep) {
			return routeError(msg.TopicName, snap.domain, ErrNoRoute)
		}
	}

	b.publishMu.Lock()
	ports := b.snapshotRoutes()
	if len(ports) == 0 {
		b.publishMu.Unlock()

		return routeError(msg.TopicName, snap.domain, ErrNoRoute)
	}

	if ep.ID != (SEDPGUID{}) {
		b.alignPublisherGUID(snap.publisher, writer)
	}

	err = b.publishPlainWithPorts(ctx, msg, snap, writer, ports)
	b.publishMu.Unlock()
	if err != nil {
		return err
	}

	return nil
}

// writerForPublish returns the writer GUID for one publish.
func (b *Backend) writerForPublish(snap publishSnapshot, ep SEDPEndpoint) WriterGUID {
	if ep.ID != (SEDPGUID{}) {
		return writerGUIDFromEndpoint(ep.ID)
	}

	return snap.publisher.GUID()
}

// PublishBytes publishes one serialized message through the data path.
func (b *Backend) PublishBytes(ctx context.Context, msg dataplane.OutgoingMessage) error {
	snap, err := b.loadPublishSnapshot(ctx)
	if err != nil {
		return err
	}

	err = b.dispatchPublish(ctx, msg, snap)
	if err != nil {
		return err
	}

	return nil
}

// TakeBytes receives one serialized message through the data path.
func (b *Backend) TakeBytes(ctx context.Context) (dataplane.IncomingMessage, error) {
	err := ctx.Err()
	if err != nil {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take: %w", err)
	}

	b.mu.RLock()

	closed := b.closed
	joined := b.joined
	receiver := b.receiver
	live := b.uni != nil && b.mcast != nil && b.local != nil

	b.mu.RUnlock()

	if closed {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take after close: %w", dataplane.ErrBackendClosed)
	}

	if !joined {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take before join: %w", dataplane.ErrNotJoined)
	}

	if !live || receiver == nil {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take data path not wired yet: %w", ErrDataPathNotWired)
	}

	source := &frameSource{backend: b}

	msg, err := receiver.TakeFrom(ctx, source)
	if err != nil {
		return b.mapTakeError(ctx, err)
	}

	return msg, nil
}

// mapTakeError converts take failures to closed or wrapped errors.
func (b *Backend) mapTakeError(
	ctx context.Context,
	err error,
) (dataplane.IncomingMessage, error) {
	cerr := ctx.Err()
	if cerr != nil {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take: %w", cerr)
	}

	if b.isClosed() {
		return dataplane.IncomingMessage{}, fmt.Errorf("dds: take after close: %w", dataplane.ErrBackendClosed)
	}

	return dataplane.IncomingMessage{}, fmt.Errorf("dds: take: %w", err)
}

// sendGoodbyeBestEffort sends one SPDP dispose before teardown.
func (b *Backend) sendGoodbyeBestEffort(local *LocalParticipant) {
	if local == nil {
		return
	}
	b.mu.RLock()
	live := b.uni != nil && b.mcast != nil
	b.mu.RUnlock()
	if !live {
		return
	}
	goodbyeCtx, goodbyeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer goodbyeCancel()
	sender := &spdpSender{backend: b}
	err := local.Goodbye(goodbyeCtx, sender)
	if err != nil {
		log.Printf("dds: goodbye send failed: %v", err)
	}
}

// Close releases the backend handle and stops discovery loops.
func (b *Backend) Close() error {
	b.mu.Lock()

	if b.closed {
		b.mu.Unlock()

		return nil
	}

	b.closed = true
	b.repairGen++
	repairDone := b.repairDone
	b.repairQueue = nil
	b.repairDone = nil
	local := b.local
	b.mu.Unlock()

	if repairDone != nil {
		close(repairDone)
	}

	b.sendGoodbyeBestEffort(local)

	b.mu.Lock()
	cancel := b.runCancel
	peer := b.peer
	done := b.done
	mcastRx := b.mcastRx
	mcastUserRx := b.mcastUserRx
	b.peer = nil
	b.runCancel = nil
	b.uni = nil
	b.mcast = nil
	b.mcastRx = nil
	b.mcastUserRx = nil
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if done != nil {
		close(done)
	}

	firstErr := closeTeardown(peer, mcastRx, mcastUserRx)

	b.evictBackendCaches(local)

	b.runWG.Wait()

	return firstErr
}

// closeTeardown closes discovery sockets and returns the first error.
func closeTeardown(peer UDPPeer, mcastRx, mcastUserRx *rtps.MulticastConn) error {
	var firstErr error

	if peer != nil {
		err := peer.Close()
		if err != nil {
			log.Printf("dds: peer close failed: %v", err)
			firstErr = fmt.Errorf("dds: peer close: %w", err)
		}
	}

	if mcastRx != nil {
		err := mcastRx.Close()
		if err != nil {
			log.Printf("dds: multicast receive close failed: %v", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("dds: multicast receive close: %w", err)
			}
		}
	}

	if mcastUserRx != nil {
		err := mcastUserRx.Close()
		if err != nil {
			log.Printf("dds: user multicast receive close failed: %v", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("dds: user multicast receive close: %w", err)
			}
		}
	}

	return firstErr
}

// evictWriter drops per-writer reliability state for one removed writer.
//
// It deletes remote contiguity tracking, SEDP high sequences and heartbeat
// bounds, repair history, outbound fragment state, inbound fragment
// reassembly entries, partition route keys, and receiver take state
// so a later writer reusing the GUID restarts clean. It also drops the
// prompt NACK count so the global table never retains the Backend pointer.
// It drops crypto master keys and replay claims for the writer GUID16
// (see evictCryptoKeysForSender) so a departed writer can no longer
// decrypt or pass ingress, while other peers stay untouched.
// It self-locks and is safe for concurrent use.
func (b *Backend) evictWriter(guid WriterGUID) {
	b.mu.Lock()
	delete(b.remoteTrack, guid)
	delete(b.sedpHighSeq, guid)
	delete(b.sedpHeartbeatLast, guid)
	delete(b.sedpHeartbeatCount, guid)
	delete(b.partitionRouteKeys, guid)
	for key := range b.fragSend {
		if key.guid == guid {
			delete(b.fragSend, key)
		}
	}
	history := b.repairHistory
	receiver := b.receiver
	fragReasm := b.fragReasm
	b.mu.Unlock()

	if fragReasm != nil {
		fragReasm.evictGuid(guid)
	}

	promptNackMu.Lock()
	delete(promptNackCounts, promptNackKey{backend: b, guid: guid})
	promptNackMu.Unlock()

	if history != nil {
		history.evict(guid)
	}

	if receiver != nil {
		receiver.EvictWriter(guid)
	}

	var sender [16]byte
	copy(sender[:], guid[:])

	b.evictCryptoKeysForSender(sender)
}

// evictCryptoKeysForSender drops master keys and replay claims for one sender GUID16.
//
// It removes every revision of each key id in the egress scan set
// (the same 1 to 4 set lookupEgressMaster resolves) via
// KeyStore.RemoveAllRevisions, which zeroizes stored material, and
// clears secReplay claims plus session floors for the origin so a
// rejoining peer with reused session and suffix values is not
// refused as a stale replay. Local participant keys are never
// evicted here: eviction only runs for remote writers and remote
// participant prefixes, but the local GUID guard keeps a misrouted
// call from wiping our own key material. Nil stores tolerate.
// Handshake driver session state is dropped separately by
// evictParticipant through dropRemoteHandshake: per-writer eviction
// must not drop the participant session, and auth.Manager.Fail is
// deliberately not called there because it would poison rejoin
// state (the Manager session cap eviction handles the rest).
func (b *Backend) evictCryptoKeysForSender(sender [16]byte) {
	b.mu.RLock()
	store := b.cryptoStore
	local := b.local
	b.mu.RUnlock()

	if local != nil {
		lg := local.GUID()

		var localSender [16]byte
		copy(localSender[:12], lg.Prefix[:])
		copy(localSender[12:16], lg.EntityID[:])

		if sender == localSender {
			return
		}
	}

	if store != nil {
		for _, keyID := range []uint32{1, 2, 3, 4} {
			store.RemoveAllRevisions(sender, keyID)
		}
	}

	b.secReplayMu.Lock()
	for key := range b.secReplaySeen {
		if key.origin == sender {
			delete(b.secReplaySeen, key)
		}
	}
	for stream := range b.secReplayFloor {
		if stream.origin == sender {
			delete(b.secReplayFloor, stream)
		}
	}
	for wk := range b.secReplayWindows {
		if wk.origin == sender {
			delete(b.secReplayWindows, wk)
		}
	}
	b.compactSecReplayOrderLocked()
	b.secReplayMu.Unlock()
}

// writerPrefixOf returns the participant prefix of one writer GUID.
func writerPrefixOf(guid WriterGUID) GUIDPrefix {
	var p GUIDPrefix
	copy(p[:], guid[:12])

	return p
}

// evictParticipant drops per-writer state for all writers on one prefix.
//
// It snapshots matching GUIDs under lock, then evicts each without holding
// the backend lock across receiver locks. It also removes matching SEDP
// remotes so discovery state never outlives the participant route; the
// remove hook re-evicts reliability state idempotently. It is used when
// a route lease expires after ten seconds of silence, where no in-flight
// user DATA can still take. SPDP dispose uses evictParticipantRoutes plus
// scheduleSedpEvict instead so single-shot DATA still takes. Eviction
// deletes SEDP heartbeat bounds and DATA highs (via evictWriter), so a
// returning participant restarts from its own first heartbeat. It also
// drops every handshake layer for the prefix: the driver session
// (cached payloads, challenges, and shared secret), the auth Manager
// session (reset, not failed, so rejoin verification starts clean),
// and the suite authenticated binding, so neither Manager.Authenticated
// nor the suite decision authorizes the evicted peer afterward.
func (b *Backend) evictParticipant(prefix GUIDPrefix) {
	b.mu.Lock()
	delete(b.peerHostsByPrefix, prefix)
	b.mu.Unlock()

	guids, history, sedpIdx := b.collectBackendEvictGuids(prefix)
	guids = appendHistoryEvictGuids(guids, history, prefix)
	guids = b.appendPromptEvictGuids(guids, prefix)
	evictSedpRemotesForPrefix(sedpIdx, prefix)

	for _, guid := range guids {
		b.evictWriter(guid)
	}

	// Participant-level keys (the SRTPS sender key under the
	// participant GUID16) evict here, on final participant removal;
	// evictParticipantRoutes on SPDP dispose deliberately leaves
	// them until the SEDP grace period ends in evictParticipant.
	var header rtps.Header
	copy(header.Prefix[:], prefix[:])

	b.evictCryptoKeysForSender(participantOriginForHeader(header))

	// Handshake state drops with the final participant removal:
	// dropRemoteHandshake clears the driver session caches and
	// retained secret, resets the auth Manager session, and evicts
	// the suite authenticated binding in one call. Reset (not Fail)
	// keeps a rejoining peer unpoisoned: its next token-valid SPDP
	// alive re-kicks a fresh verified handshake.
	remote := hex.EncodeToString(prefix[:])

	b.dropRemoteHandshake(remote)
}

// evictParticipantRoutes drops routes plus per-writer reliability state
// for one prefix without touching SEDP remotes.
//
// SPDP dispose calls this so sends stop at once while endpoint records
// survive their grace period for in-flight takes. Pair it with
// scheduleSedpEvict.
func (b *Backend) evictParticipantRoutes(prefix GUIDPrefix) {
	b.mu.Lock()
	delete(b.peerHostsByPrefix, prefix)
	b.mu.Unlock()

	guids, history, _ := b.collectBackendEvictGuids(prefix)
	guids = appendHistoryEvictGuids(guids, history, prefix)
	guids = b.appendPromptEvictGuids(guids, prefix)

	for _, guid := range guids {
		b.evictWriter(guid)
	}
}

// scheduleSedpEvict defers SEDP remote removal for one prefix past the
// dispose grace period so in-flight user DATA still resolves.
func (b *Backend) scheduleSedpEvict(prefix GUIDPrefix) {
	b.mu.RLock()
	sedpIdx := b.sedp
	clock := b.clock
	b.mu.RUnlock()

	if sedpIdx == nil {
		return
	}

	var now time.Time
	if clock != nil {
		now = clock.Now()
	} else {
		now = time.Now()
	}

	var sedpPrefix SEDPGUIDPrefix
	copy(sedpPrefix[:], prefix[:])
	sedpIdx.SchedulePrefixEvict(sedpPrefix, now)
}

// collectBackendEvictGuids snapshots backend per-writer GUIDs for one prefix.
//
// It returns matching GUIDs plus history and SEDP pointers for later steps
// without holding the backend lock across receiver locks.
func (b *Backend) collectBackendEvictGuids(prefix GUIDPrefix) ([]WriterGUID, *userHistory, *SEDPIndex) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var guids []WriterGUID
	guids = b.collectRemoteTrackGuids(prefix, guids)
	guids = b.collectSedpHighSeqGuids(prefix, guids)
	guids = b.collectSedpHeartbeatGuids(prefix, guids)
	guids = b.collectFragSendGuids(prefix, guids)

	return guids, b.repairHistory, b.sedp
}

// collectRemoteTrackGuids appends remote track writers for one prefix.
//
// The caller must hold b.mu for read.
func (b *Backend) collectRemoteTrackGuids(prefix GUIDPrefix, guids []WriterGUID) []WriterGUID {
	for guid := range b.remoteTrack {
		if writerPrefixOf(guid) == prefix {
			guids = append(guids, guid)
		}
	}

	return guids
}

// collectSedpHighSeqGuids appends SEDP high seq writers for one prefix.
//
// The caller must hold b.mu for read.
func (b *Backend) collectSedpHighSeqGuids(prefix GUIDPrefix, guids []WriterGUID) []WriterGUID {
	for guid := range b.sedpHighSeq {
		if writerPrefixOf(guid) == prefix && !slices.Contains(guids, guid) {
			guids = append(guids, guid)
		}
	}

	return guids
}

// collectSedpHeartbeatGuids appends heartbeat bound writers for one prefix.
//
// The caller must hold b.mu for read.
func (b *Backend) collectSedpHeartbeatGuids(prefix GUIDPrefix, guids []WriterGUID) []WriterGUID {
	for guid := range b.sedpHeartbeatLast {
		if writerPrefixOf(guid) == prefix && !slices.Contains(guids, guid) {
			guids = append(guids, guid)
		}
	}
	for guid := range b.sedpHeartbeatCount {
		if writerPrefixOf(guid) == prefix && !slices.Contains(guids, guid) {
			guids = append(guids, guid)
		}
	}

	return guids
}

// collectFragSendGuids appends outbound fragment writers for one prefix.
//
// The caller must hold b.mu for read.
func (b *Backend) collectFragSendGuids(prefix GUIDPrefix, guids []WriterGUID) []WriterGUID {
	for key := range b.fragSend {
		if writerPrefixOf(key.guid) == prefix && !slices.Contains(guids, key.guid) {
			guids = append(guids, key.guid)
		}
	}

	return guids
}

// appendHistoryEvictGuids adds history writers for one prefix.
//
// It keeps deterministic cleanup for repair state that has no backend map
// entry, such as history-only writers.
func appendHistoryEvictGuids(guids []WriterGUID, history *userHistory, prefix GUIDPrefix) []WriterGUID {
	if history == nil {
		return guids
	}

	for _, guid := range history.writers() {
		if writerPrefixOf(guid) == prefix && !slices.Contains(guids, guid) {
			guids = append(guids, guid)
		}
	}

	return guids
}

// appendPromptEvictGuids adds prompt NACK writers for one prefix.
//
// It keeps deterministic cleanup for prompt-only writers so the global
// table never retains the Backend pointer after the participant leaves.
func (b *Backend) appendPromptEvictGuids(guids []WriterGUID, prefix GUIDPrefix) []WriterGUID {
	promptNackMu.Lock()
	defer promptNackMu.Unlock()

	for key := range promptNackCounts {
		if key.backend == b && writerPrefixOf(key.guid) == prefix && !slices.Contains(guids, key.guid) {
			guids = append(guids, key.guid)
		}
	}

	return guids
}

// evictSedpRemotesForPrefix removes SEDP remotes for one participant prefix.
//
// It runs without the backend lock; the remove hook re-evicts reliability
// state idempotently so discovery never outlives the route.
func evictSedpRemotesForPrefix(sedpIdx *SEDPIndex, prefix GUIDPrefix) {
	if sedpIdx == nil {
		return
	}

	var sedpPrefix SEDPGUIDPrefix
	copy(sedpPrefix[:], prefix[:])
	for _, ep := range sedpIdx.RemoteEndpoints() {
		if ep.ID.Prefix == sedpPrefix {
			sedpIdx.RemoveRemote(ep.ID)
		}
	}
}

// evictBackendCaches drops per-backend entries for prompt NACK and SEDP seq.
//
// The process-wide ACKNACK and NACKFRAG replay tables key by backend
// pointer, so Close must purge them too or every closed backend leaks
// a pointer (and its entries) for the process lifetime.
func (b *Backend) evictBackendCaches(local *LocalParticipant) {
	promptNackMu.Lock()
	for key := range promptNackCounts {
		if key.backend == b {
			delete(promptNackCounts, key)
		}
	}
	promptNackMu.Unlock()

	ackRtps1Mu.Lock()
	for key := range ackRtps1Last {
		if key.backend == b {
			delete(ackRtps1Last, key)
		}
	}
	ackRtps1Mu.Unlock()

	nackFragRtps1Mu.Lock()
	for key := range nackFragRtps1Last {
		if key.backend == b {
			delete(nackFragRtps1Last, key)
		}
	}
	nackFragRtps1Mu.Unlock()

	if local == nil {
		return
	}

	lg := local.GUID()

	var prefix SEDPGUIDPrefix
	copy(prefix[:], lg.Prefix[:])

	sedpWriterSeq.Lock()
	for key := range sedpWriterSeqLast {
		if key.prefix == prefix {
			delete(sedpWriterSeqLast, key)
		}
	}
	sedpWriterSeq.Unlock()
}

// Compile time check that Backend exposes the Backend contract.
var _ dataplane.Backend = (*Backend)(nil)

// Compile time checks for live adapters.
var (
	_ Sender       = (*spdpSender)(nil)
	_ Receiver     = (*spdpReceiver)(nil)
	_ SEDPSender   = (*sedpSender)(nil)
	_ SEDPReceiver = (*sedpReceiver)(nil)
	_ FrameSink    = (*frameSink)(nil)
	_ FragSink     = (*frameSink)(nil)
	_ FragSink     = (*Backend)(nil)
	_ FrameSource  = (*frameSource)(nil)
)
