// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package dnsserver implements an embedded DNS server that serves Concord's
// peer membership via SRV and A records. Other Concord nodes query this
// server to discover the full memberlist, enabling cross-subnet discovery.
package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/peerdiscovery"
)

// tldConcord is a fake TLD used inside the DNS server to form per-node
// hostnames. Each member gets a name like <UUID>.concord.local. These names
// are never resolved on the public internet.
const tldConcord = ".concord.local."

// maxUDPResponse caps DNS/UDP answers at the classic 512-byte ceiling
// when the request advertises no EDNS. Anything past the cap truncates
// with the TC bit set (see truncateToFitLimit) instead of fragmenting,
// and the client completes it over TCP on the same port (Start binds
// both transports). A request EDNS UDP size larger than the cap raises
// the truncation limit for that answer instead.
const maxUDPResponse = 512

// maxTCPResponse bounds TCP answers by the 16-bit DNS message length
// limit. Replies are truncated to this cap (with TC set) when they
// would exceed it; the bound is an encoding limit, not a promise that
// arbitrary TCP answers survive whole, so an oversized membership
// answer can still lose records past 64KiB.
const maxTCPResponse = 65535

// dnsTTL is the TTL in seconds on every SRV, A, and AAAA answer. Ten
// seconds tracks the 5s membership churn: a dead member lingers at most two
// beats in caches instead of a minute. The tradeoff is more queries.
const dnsTTL = 10

// handler implements dns.Handler to serve Concord peer discovery records.
type handler struct {
	memberService *peerdiscovery.MemberService
	// membersFn overrides memberService when set. Production always
	// uses memberService; the seam lets socket tests serve a fixed
	// memberlist larger than any real MemberService fake could hold.
	membersFn func() ([]peerdiscovery.Node, error)

	mu       sync.Mutex
	cached   []peerdiscovery.Node
	cachedAt time.Time
}

// membersCacheTTL bounds how long one memberlist snapshot serves DNS
// queries. Membership churns on a 5s beat while floods arrive in
// milliseconds; without this each UDP query would take the memberlist
// lock. Staleness is capped at one second, far below the 10s record
// TTL clients already cache.
const membersCacheTTL = time.Second

// members returns the cached snapshot when fresh, refreshing under the
// mutex otherwise. Only successful snapshots cache; errors always
// reach the caller so a transient failure never pins stale data.
func (h *handler) members() ([]peerdiscovery.Node, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cached != nil && time.Since(h.cachedAt) < membersCacheTTL {
		return h.cached, nil
	}
	var nodes []peerdiscovery.Node
	var err error
	if h.membersFn != nil {
		nodes, err = h.membersFn()
	} else {
		nodes, err = h.memberService.Members()
	}
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	h.cached = nodes
	h.cachedAt = time.Now()
	return nodes, nil
}

// ServeDNS responds to DNS queries for Concord's peer mesh. It handles three
// query types:
//
//   - SRV: returns all known members with targets of the form
//     <UUID>.concord.local. A or AAAA records for each target are included
//     in the response's additional section so clients can resolve addresses
//     in a single round trip.
//   - A: returns the IPv4 address for a specific <UUID>.concord.local.
//     target.
//   - AAAA: returns the IPv6 address for a specific <UUID>.concord.local.
//     target.
//
// Unknown names return NXDOMAIN for every type this server answers: a name
// under our suffix with no member, and any other name, are both outside the
// served zone. A known name with no record of the asked type returns empty
// NOERROR (NODATA), per DNS convention. Other query types return an empty
// response.
//
// Names compare case-insensitively after Fqdn normalization. Oversized
// UDP answers truncate with TC set (see maxUDPResponse); the same server
// on TCP (same port) answers them whole, and an EDNS request raises the
// UDP limit to its advertised size.
func (h *handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := dns.Msg{}
	msg.SetReply(r)

	if len(r.Question) != 1 {
		// Construct the error response.
		msg.SetRcodeFormatError(r)

		_ = w.WriteMsg(&msg) //nolint:errcheck // best-effort write
		return
	}

	if h == nil || (h.memberService == nil && h.membersFn == nil) {
		msg.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(&msg) //nolint:errcheck // best-effort write
		return
	}

	nodes, err := h.members()
	if err != nil {
		msg.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(&msg) //nolint:errcheck // best-effort write
		return
	}

	switch r.Question[0].Qtype {
	case dns.TypeSRV:
		h.populateSRV(&msg, nodes, r.Question[0].Name)
	case dns.TypeA:
		h.populateA(&msg, nodes, r.Question[0].Name)
	case dns.TypeAAAA:
		h.populateAAAA(&msg, nodes, r.Question[0].Name)
	}

	limit, edns := responseLimit(w, r)
	if edns != nil {
		// Reserve room for the OPT record appended below so the
		// final message still fits the advertised UDP size.
		truncateToFitLimit(&msg, max(limit-optRecordSize, 0))
		msg.SetEdns0(uint16(limit), false) //nolint:gosec // limit is a uint16 EDNS size or the 512 cap by construction
	} else {
		truncateToFitLimit(&msg, limit)
	}

	_ = w.WriteMsg(&msg) //nolint:errcheck // best-effort write
}

// optRecordSize is the wire size of an empty EDNS OPT record: root
// name (1) + type (2) + class/UDP size (2) + TTL (4) + rdlen (2).
const optRecordSize = 11

// responseLimit picks the truncation limit for one answer: the TCP
// message cap over TCP, the request's advertised EDNS UDP size when
// larger than the classic cap, else the 512-byte cap. It also returns
// the request EDNS record when present so the reply can carry OPT on
// either transport: ServeDNS reserves optRecordSize and calls
// SetEdns0 with the limit before writing.
func responseLimit(w dns.ResponseWriter, r *dns.Msg) (int, *dns.OPT) {
	edns := r.IsEdns0()
	addr := w.RemoteAddr()
	if addr != nil && addr.Network() == "tcp" {
		return maxTCPResponse, edns
	}
	if edns != nil {
		size := int(edns.UDPSize())
		if size > maxUDPResponse {
			return size, edns
		}
		return maxUDPResponse, edns
	}
	return maxUDPResponse, nil
}

// populateSRV fills msg with SRV records for alive members only and
// their corresponding address records in the additional section: A for
// IPv4 members, AAAA for IPv6 members. A member address that is neither
// (should not happen) contributes no additional record.
//
// Only alive members serve: suspect may already be partitioned, and
// dead, left, or unknown members cannot answer. A newcomer learns them
// on the next round after they go alive. By-name A and AAAA lookups
// below stay state-independent: an explicit name query answers from the
// last known address, while SRV (the discovery path) never points at a
// member that cannot answer.
func (h *handler) populateSRV(msg *dns.Msg, nodes []peerdiscovery.Node, name string) {
	service := dns.Fqdn(peerdiscovery.DNSService)
	if !strings.HasPrefix(strings.ToLower(dns.Fqdn(name)), strings.ToLower(service)) {
		msg.Rcode = dns.RcodeNameError
		return
	}

	for _, node := range nodes {
		if node.State != peerdiscovery.NodeStateAlive {
			continue
		}
		msg.Answer = append(msg.Answer, &dns.SRV{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: dnsTTL},
			Target: node.ID.String() + tldConcord,
			Port:   node.Address.Port(),
		})
		addr := node.Address.Addr().Unmap()
		if addr.IsValid() && (addr.Is4() || addr.Is6()) {
			msg.Extra = append(
				msg.Extra,
				addrRecord(dns.Fqdn(node.ID.String()+tldConcord), addr, addr.Is6()),
			)
		}
	}
}

// populateA fills msg with A records for members matching the queried
// hostname. Comparison is case-insensitive after Fqdn normalization. A
// known name on an IPv6-only member returns empty NOERROR (NODATA); an
// unknown name returns NXDOMAIN, matching populateSRV.
func (h *handler) populateA(msg *dns.Msg, nodes []peerdiscovery.Node, name string) {
	h.populateAddr(msg, nodes, name, false)
}

// populateAAAA fills msg with AAAA records for members matching the queried
// hostname. Comparison is case-insensitive after Fqdn normalization. A
// known name on an IPv4-only member returns empty NOERROR (NODATA); an
// unknown name returns NXDOMAIN, matching populateSRV.
func (h *handler) populateAAAA(msg *dns.Msg, nodes []peerdiscovery.Node, name string) {
	h.populateAddr(msg, nodes, name, true)
}

// populateAddr fills msg with A (wantV6 false) or AAAA (wantV6 true) records
// for the member matching name. A known name without a record of the asked
// type returns empty NOERROR (NODATA); an unknown name returns NXDOMAIN.
//
// A position of (0, 0) is unknown, not a filter: it is Valid per geo, so a
// member with no fix still gets records here. By-name answers stay
// state-independent; only SRV filters on liveness.
func (h *handler) populateAddr(msg *dns.Msg, nodes []peerdiscovery.Node, name string, wantV6 bool) {
	for _, node := range nodes {
		target := node.ID.String() + tldConcord
		if !strings.EqualFold(dns.Fqdn(name), target) {
			continue
		}
		addr := node.Address.Addr().Unmap()
		if addr.IsValid() && addr.Is6() == wantV6 {
			msg.Answer = append(msg.Answer, addrRecord(name, addr, wantV6))
		}
		return
	}
	msg.Rcode = dns.RcodeNameError
}

// addrRecord builds the A or AAAA answer for a normalized member address.
// Owner name, class, and TTL match the SRV answers; only the type follows
// the address family.
func addrRecord(name string, addr netip.Addr, wantV6 bool) dns.RR {
	if wantV6 {
		return &dns.AAAA{
			Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: dnsTTL},
			AAAA: addr.AsSlice(),
		}
	}
	return &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: dnsTTL},
		A:   addr.AsSlice(),
	}
}

// truncateToFit drops additional then answer records until msg fits
// maxUDPResponse, setting the TC bit when anything was dropped.
func truncateToFit(msg *dns.Msg) {
	truncateToFitLimit(msg, maxUDPResponse)
}

// truncateToFitLimit drops additional then answer records until msg
// fits limit, setting TC when anything was dropped. Sizes are tracked
// in one pass: the packed length is measured once, then each dropped
// record subtracts its own encoded size, instead of repacking the
// whole shrinking message after every drop (quadratic on large SRV
// answers). A final length check guards the rare case where tracked
// sizes disagree with the packed length (name-use differences), so
// the fitted invariant always holds on return.
func truncateToFitLimit(msg *dns.Msg, limit int) {
	if limit <= 0 {
		limit = maxUDPResponse
	}
	total := msg.Len()
	if total <= limit {
		return
	}
	for total > limit && len(msg.Extra) > 0 {
		total -= rrWireLen(msg.Extra[len(msg.Extra)-1])
		msg.Extra = msg.Extra[:len(msg.Extra)-1]
		msg.Truncated = true
	}
	for total > limit && len(msg.Answer) > 0 {
		total -= rrWireLen(msg.Answer[len(msg.Answer)-1])
		msg.Answer = msg.Answer[:len(msg.Answer)-1]
		msg.Truncated = true
	}
	for msg.Len() > limit && (len(msg.Answer) > 0 || len(msg.Extra) > 0) {
		if len(msg.Extra) > 0 {
			msg.Extra = msg.Extra[:len(msg.Extra)-1]
		} else {
			msg.Answer = msg.Answer[:len(msg.Answer)-1]
		}
		msg.Truncated = true
	}
}

// rrWireLen returns the encoded size of one record measured once from
// a single-record message (minus the 12-byte header it also carries).
// With compression off (the server default) this is exact.
func rrWireLen(rr dns.RR) int {
	single := &dns.Msg{Answer: []dns.RR{rr}}
	return single.Len() - (&dns.Msg{}).Len()
}

// dnsServers is the UDP+TCP pair Start binds on one port: UDP for
// ordinary queries, TCP as the truncation fallback for answers past
// the UDP cap. done is closed when shutdownBoth runs so the context
// watcher goroutine can exit instead of leaking on a Stop-first exit.
type dnsServers struct {
	udp      *dns.Server
	tcp      *dns.Server
	done     chan struct{}
	doneOnce sync.Once
}

// dnsStartTimeout bounds how long Start waits for both transports to
// signal NotifyStartedFunc. dnsShutdownTimeout bounds each transport's
// ShutdownContext wait. Both are vars so tests can shrink them.
var (
	dnsStartTimeout    = 5 * time.Second
	dnsShutdownTimeout = 5 * time.Second
)

// closeDone closes done exactly once.
func (s *dnsServers) closeDone() {
	s.doneOnce.Do(func() { close(s.done) })
}

// failedCleanup closes the underlying listeners directly. It covers
// the not-started window Start's failure path can hit, where miekg
// Shutdown is a no-op ("server not started") and would otherwise
// leave ActivateAndServe goroutines blocked on live sockets.
func (s *dnsServers) failedCleanup() {
	if s.udp.PacketConn != nil {
		_ = s.udp.PacketConn.Close() //nolint:errcheck // best-effort failure cleanup
	}
	if s.tcp.Listener != nil {
		_ = s.tcp.Listener.Close() //nolint:errcheck // best-effort failure cleanup
	}
}

// shutdownBoth shuts down both transports concurrently via
// ShutdownContext bounded by dnsShutdownTimeout, joining any errors,
// and closes done so the ctx watcher exits. The timeout derives from
// WithoutCancel(parent): the watcher fires precisely because its ctx
// is already done, and shutdown still needs its full grace window.
func (s *dnsServers) shutdownBoth(parent context.Context) error {
	defer s.closeDone()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), dnsShutdownTimeout)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- shutdownOne(ctx, "udp", s.udp) }()
	go func() { errs <- shutdownOne(ctx, "tcp", s.tcp) }()
	udpErr := <-errs
	tcpErr := <-errs
	// Channels deliver in completion order, not udp-then-tcp; the
	// wrapped labels in shutdownOne already name the transport, so
	// joining both preserves attribution either way.
	if udpErr != nil && tcpErr != nil {
		return errors.Join(udpErr, tcpErr) //nolint:wrapcheck // Join preserves both wrapped causes by construction
	}
	if udpErr != nil {
		return udpErr
	}
	return tcpErr
}

// shutdownOne shuts down one transport with ctx, falling back to
// closing the listener when the server never started (miekg Shutdown
// is a no-op then and the serve goroutine is still blocked).
func shutdownOne(ctx context.Context, name string, srv *dns.Server) error {
	err := srv.ShutdownContext(ctx)
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "not started") {
		if srv.PacketConn != nil {
			_ = srv.PacketConn.Close() //nolint:errcheck // not-started fallback cleanup
		}
		if srv.Listener != nil {
			_ = srv.Listener.Close() //nolint:errcheck // not-started fallback cleanup
		}
		return nil
	}
	return fmt.Errorf("shutdown %s dns server: %w", name, err)
}

// dnsMu guards dnsSrv: Start registers the servers, Stop and the ctx
// goroutine each take them at most once, so shutdown runs exactly once.
var (
	dnsMu  sync.Mutex
	dnsSrv *dnsServers
)

// DNSPort is the embedded DNS server port, owned here next to the
// listeners that bind it (UDP and TCP on the same port).
const DNSPort = "8053"

// Stop shuts down the servers started by Start. It is idempotent and safe
// when Start never ran: with no server registered it is a no-op, and a
// second call after shutdown (or after context cancel) shuts down
// nothing. Runtime teardown ordering relies on this: Stop runs even on
// paths where Start failed or the context already fired.
func Stop() {
	srv := takeDNSServer()
	if srv == nil {
		return
	}
	_ = srv.shutdownBoth(context.Background()) //nolint:errcheck // second shutdown after ctx cancel only reports already-stopped; nothing to do
}

// takeDNSServer removes and returns the registered servers, or nil when
// none are registered.
func takeDNSServer() *dnsServers {
	dnsMu.Lock()
	defer dnsMu.Unlock()

	srv := dnsSrv
	dnsSrv = nil
	return srv
}

// Start launches an embedded DNS server that serves Concord peer membership.
// Empty addr binds to loopback on DNSPort: workloads run on this host
// and query it locally, so the fleet topology never answers LAN
// senders. Bind is checked before return so a second
// instance fails fast if the port is taken. Start waits for both
// transports to signal started before returning (failing with cleanup
// on ctx/timeout), so a Stop immediately after Start always shuts
// down started servers. The server runs until ctx is done or Stop.
//
// Serves UDP and TCP on the same port: UDP answers past the cap (or
// the request's EDNS size) truncate with TC set, and clients retry
// over TCP, which answers whole up to maxTCPResponse; see
// maxUDPResponse.
func Start(ctx context.Context, memberService *peerdiscovery.MemberService, logger *logs.Logger, addr string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dns start: %w", err)
	}
	if addr == "" {
		addr = "127.0.0.1:" + DNSPort
	}

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return fmt.Errorf("dns listen %s: %w", addr, err)
	}
	// Bind TCP to the port UDP actually got (matters when addr asked
	// for port 0): one port, both transports, TC fallback usable.
	tc, err := lc.Listen(ctx, "tcp", pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close() //nolint:errcheck // Start fails; release the UDP bind
		return fmt.Errorf("dns listen tcp %s: %w", pc.LocalAddr(), err)
	}

	h := &handler{memberService: memberService}
	udpStarted := make(chan struct{})
	tcpStarted := make(chan struct{})
	servers := &dnsServers{
		udp: &dns.Server{
			PacketConn:        pc,
			Handler:           h,
			NotifyStartedFunc: func() { close(udpStarted) },
		},
		tcp: &dns.Server{
			Listener:          tc,
			Handler:           h,
			NotifyStartedFunc: func() { close(tcpStarted) },
		},
		done: make(chan struct{}),
	}

	dnsMu.Lock()
	if dnsSrv != nil {
		dnsMu.Unlock()
		_ = pc.Close()                                   //nolint:errcheck // listener owned by the running server; Start fails here
		_ = tc.Close()                                   //nolint:errcheck // listener owned by the running server; Start fails here
		return errors.New("dns: server already started") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	dnsSrv = servers
	dnsMu.Unlock()

	err = launchAndWait(ctx, servers, logger, udpStarted, tcpStarted)
	if err != nil {
		return fmt.Errorf("dns start: %w", err)
	}
	return nil
}

// launchAndWait starts the ctx watcher and both serve goroutines,
// then waits for both transports to signal started. On failure it
// unregisters, closes the listeners directly, and closes done so the
// watcher exits. Waiting for started matters because miekg Shutdown
// before ActivateAndServe marks a server started is a
// "server not started" no-op, so an immediate Stop would otherwise
// leak the serve goroutines on live sockets forever.
func launchAndWait(ctx context.Context, servers *dnsServers, logger *logs.Logger, udpStarted, tcpStarted <-chan struct{}) error {
	// Context watcher: exits on ctx cancel (shutting down) or on done
	// (Stop/failure cleanup already shut down), so it never leaks.
	go func() {
		select {
		case <-ctx.Done():
			doneSrv := takeDNSServer()
			if doneSrv == nil {
				return
			}
			err := doneSrv.shutdownBoth(ctx)
			if err != nil {
				logger.Error("dns server shutdown", logs.Error(err))
			}
		case <-servers.done:
		}
	}()

	serveErr := make(chan error, 2)
	go func() { serveErr <- serveLogged(servers.udp, logger) }()
	go func() { serveErr <- serveLogged(servers.tcp, logger) }()

	waitErr := waitBothStarted(ctx, udpStarted, tcpStarted, serveErr)
	if waitErr != nil {
		registered := takeDNSServer()
		if registered != nil {
			registered.failedCleanup()
			registered.closeDone()
		} else {
			servers.failedCleanup()
			servers.closeDone()
		}
		return waitErr
	}
	return nil
}

// waitBothStarted blocks until both transports signal started, one
// serve fails, or ctx/timeout fires. After both started signals it
// drains serveErr non-blocking and re-checks ctx: miekg fires
// NotifyStartedFunc before ActivateAndServe blocks, so a shutdown
// closing the listeners in that window makes a serve goroutine fail
// immediately after started, and consuming both started signals must
// not mask that pending failure as a successful Start.
func waitBothStarted(ctx context.Context, udpStarted, tcpStarted <-chan struct{}, serveErr <-chan error) error {
	waitCtx, cancel := context.WithTimeout(ctx, dnsStartTimeout)
	defer cancel()
	pendingUDP := udpStarted
	pendingTCP := tcpStarted
	started := 0
	for started < 2 {
		select {
		case <-pendingUDP:
			pendingUDP = nil
			started++
		case <-pendingTCP:
			pendingTCP = nil
			started++
		case err := <-serveErr:
			if err != nil {
				return fmt.Errorf("dns serve failed before start: %w", err)
			}
			return errors.New("dns serve exited before start") //nolint:wrapcheck // plain sentinel, no wrap target
		case <-waitCtx.Done():
			err := waitCtx.Err()
			return fmt.Errorf("dns start wait: %w", err)
		}
	}
	select {
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("dns serve failed before start: %w", err)
		}
		return errors.New("dns serve exited before start") //nolint:wrapcheck // plain sentinel, no wrap target
	default:
	}
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dns start wait: %w", err)
	}
	return nil
}

// serveLogged runs one transport until shutdown, logging only real
// failures (a clean shutdown closes the listener and stays quiet) and
// returning the serve error so Start can fail before both transports
// signal started.
func serveLogged(srv *dns.Server, logger *logs.Logger) error {
	err := srv.ActivateAndServe()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		logger.Error("dns server", logs.Error(err))
	}
	if err != nil {
		return fmt.Errorf("dns serve: %w", err)
	}
	return nil
}
