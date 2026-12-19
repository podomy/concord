// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/miekg/dns"

	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/peerdiscovery"
)

func TestPopulateSRV(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	nodes := []peerdiscovery.Node{
		{
			ID:      id,
			Address: netip.MustParseAddrPort("10.0.0.5:7946"),
			State:   peerdiscovery.NodeStateAlive,
		},
	}

	msg := &dns.Msg{}
	name := peerdiscovery.DNSService + "."
	(&handler{}).populateSRV(msg, nodes, name)

	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != 0 {
		t.Fatalf("rcode = %d", msg.Rcode)
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(msg.Answer))
	}
	srv, ok := msg.Answer[0].(*dns.SRV)
	if !ok {
		t.Fatalf("answer type %T", msg.Answer[0])
	}
	wantTarget := id.String() + tldConcord
	if srv.Target != wantTarget {
		t.Fatalf("target = %q, want %q", srv.Target, wantTarget)
	}
	if srv.Port != 7946 {
		t.Fatalf("port = %d, want 7946", srv.Port)
	}
	if len(msg.Extra) != 1 {
		t.Fatalf("extra = %d, want 1", len(msg.Extra))
	}
	a, ok := msg.Extra[0].(*dns.A)
	if !ok {
		t.Fatalf("extra type %T", msg.Extra[0])
	}
	if !a.A.Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("A = %v, want 10.0.0.5", a.A)
	}
}

func TestPopulateSRVNonConcordName(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	(&handler{}).populateSRV(msg, nil, "something.else.")
	if msg.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", msg.Rcode)
	}
}

func TestPopulateA(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	other := uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	nodes := []peerdiscovery.Node{
		{ID: other, Address: netip.MustParseAddrPort("10.0.0.9:7946")},
		{ID: id, Address: netip.MustParseAddrPort("10.0.0.5:7946")},
	}

	msg := &dns.Msg{}
	name := id.String() + tldConcord
	(&handler{}).populateA(msg, nodes, name)

	if len(msg.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(msg.Answer))
	}
	a, ok := msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type %T", msg.Answer[0])
	}
	if !a.A.Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("A = %v, want 10.0.0.5", a.A)
	}
}

func TestPopulateANoMatch(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	nodes := []peerdiscovery.Node{
		{ID: id, Address: netip.MustParseAddrPort("10.0.0.5:7946")},
	}

	msg := &dns.Msg{}
	(&handler{}).populateA(msg, nodes, "unknown.concord.local.")
	if msg.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", msg.Rcode)
	}
	if len(msg.Answer) != 0 {
		t.Fatalf("answers = %d, want 0", len(msg.Answer))
	}
}

// A query for a name outside our suffix is also NXDOMAIN: this server is
// authoritative only for our zone.
func TestPopulateAOutsideSuffix(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	(&handler{}).populateA(msg, nil, "example.com.")
	if msg.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", msg.Rcode)
	}
}

// AAAA answers serve IPv6 members; A answers never carry IPv6 addresses.
func TestPopulateAAAA(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	v4 := uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	nodes := []peerdiscovery.Node{
		{ID: id, Address: netip.MustParseAddrPort("[2001:db8::5]:7946")},
		{ID: v4, Address: netip.MustParseAddrPort("10.0.0.5:7946")},
	}

	msg := &dns.Msg{}
	name := id.String() + tldConcord
	(&handler{}).populateAAAA(msg, nodes, name)
	if len(msg.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(msg.Answer))
	}
	aaaa, ok := msg.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("answer type %T", msg.Answer[0])
	}
	if !aaaa.AAAA.Equal(net.ParseIP("2001:db8::5")) {
		t.Fatalf("AAAA = %v, want 2001:db8::5", aaaa.AAAA)
	}

	v4msg := &dns.Msg{}
	(&handler{}).populateAAAA(v4msg, nodes, v4.String()+tldConcord)
	if len(v4msg.Answer) != 0 {
		t.Fatalf("answers = %d, want 0 (NODATA for v4-only member)", len(v4msg.Answer))
	}
	if v4msg.Rcode == dns.RcodeNameError {
		t.Fatal("known name must not return NXDOMAIN")
	}
}

// AAAA for an unknown name is NXDOMAIN, matching A and SRV.
func TestPopulateAAAANoMatch(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	(&handler{}).populateAAAA(msg, nil, "unknown.concord.local.")
	if msg.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", msg.Rcode)
	}
}

// Name matching is case-insensitive after Fqdn normalization.
func TestPopulateACaseInsensitive(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	nodes := []peerdiscovery.Node{
		{ID: id, Address: netip.MustParseAddrPort("10.0.0.5:7946")},
	}

	msg := &dns.Msg{}
	(&handler{}).populateA(msg, nodes, strings.ToUpper(id.String())+".CONCORD.LOCAL")
	if len(msg.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(msg.Answer))
	}
}

// SRV extras use AAAA for IPv6 members instead of a malformed A record.
func TestPopulateSRVIPv6Extra(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	nodes := []peerdiscovery.Node{
		{ID: id, Address: netip.MustParseAddrPort("[2001:db8::5]:7946"), State: peerdiscovery.NodeStateAlive},
	}

	msg := &dns.Msg{}
	(&handler{}).populateSRV(msg, nodes, peerdiscovery.DNSService+".")
	if len(msg.Extra) != 1 {
		t.Fatalf("extra = %d, want 1", len(msg.Extra))
	}
	aaaa, ok := msg.Extra[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("extra type %T", msg.Extra[0])
	}
	if !aaaa.AAAA.Equal(net.ParseIP("2001:db8::5")) {
		t.Fatalf("AAAA = %v, want 2001:db8::5", aaaa.AAAA)
	}
}

// SRV serves alive members only: suspect may be partitioned, the rest
// cannot answer. A newcomer learns them on the next round after they go
// alive. By-name A lookups stay state-independent (see TestPopulateA).
func TestPopulateSRVSkipsNonAlive(t *testing.T) {
	t.Parallel()

	alive := uuid.MustParse("f7daefa1-a223-4480-a1ca-3b8b07e7472e")
	others := []peerdiscovery.NodeState{
		peerdiscovery.NodeStateSuspect,
		peerdiscovery.NodeStateDead,
		peerdiscovery.NodeStateLeft,
		peerdiscovery.NodeStateUnknown,
		"",
	}
	nodes := []peerdiscovery.Node{
		{ID: alive, Address: netip.MustParseAddrPort("10.0.0.5:7946"), State: peerdiscovery.NodeStateAlive},
	}
	for _, state := range others {
		nodes = append(nodes, peerdiscovery.Node{
			ID:      uuid.New(),
			Address: netip.MustParseAddrPort("10.0.0.6:7946"),
			State:   state,
		})
	}

	msg := &dns.Msg{}
	(&handler{}).populateSRV(msg, nodes, peerdiscovery.DNSService+".")
	if len(msg.Answer) != 1 {
		t.Fatalf("answers = %d, want 1 (alive only)", len(msg.Answer))
	}
	srv, ok := msg.Answer[0].(*dns.SRV)
	if !ok {
		t.Fatalf("answer type %T", msg.Answer[0])
	}
	if srv.Target != alive.String()+tldConcord {
		t.Fatalf("target = %q, want alive member", srv.Target)
	}
}

// Stop with no server registered is a no-op, and repeat calls after one
// shutdown stop nothing.
func TestStopWithoutStart(t *testing.T) {
	Stop()
	Stop()
}

// Start then Stop then Stop leaves no server behind and never fails.
func TestStopAfterStart(t *testing.T) {
	ctx := t.Context()

	if err := Start(ctx, nil, logs.NewNop(), "127.0.0.1:0"); err != nil {
		t.Fatalf("start: %v", err)
	}
	Stop()
	Stop()
}

// freePortAddr reserves then releases a port, returning its addr for
// rebinding tests.
func freePortAddr(t *testing.T) string {
	t.Helper()
	var listenCfg net.ListenConfig
	probe, err := listenCfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	portAddr := probe.Addr().String()
	err = probe.Close()
	if err != nil {
		t.Fatalf("probe close: %v", err)
	}
	return portAddr
}

// startStopLoopRebinds runs Start then immediate Stop on the same
// port, asserting every iteration rebinds. Before Start waited for
// NotifyStartedFunc, a Stop before ActivateAndServe marked started
// was a miekg no-op and leaked the serve goroutines on the port.
func startStopLoopRebinds(t *testing.T, iterations int) {
	t.Helper()
	portAddr := freePortAddr(t)
	for i := range iterations {
		ctx, cancel := context.WithCancel(context.Background())
		err := Start(ctx, nil, logs.NewNop(), portAddr)
		if err != nil {
			cancel()
			t.Fatalf("iteration %d start on %s: %v", i, portAddr, err)
		}
		Stop()
		cancel()
	}
}

func TestStartImmediateStopRebindLoop(t *testing.T) {
	startStopLoopRebinds(t, 20)
	Stop()
}

// Single-producer scheduling is the worst case for the old race: the
// serve goroutines may not run at all between Start returning and
// Stop shutting down.
func TestStartImmediateStopRebindSingleProc(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	startStopLoopRebinds(t, 20)
	Stop()
}

// TestWaitBothStartedDrainsPendingServeError proves the post-started
// drain: when both transports have signalled started but a serve
// error is already pending (miekg fires NotifyStartedFunc, then a
// shutdown-closed listener fails the serve), waitBothStarted fails
// instead of reporting a started-but-dead server. The channels are
// preloaded, so the test is deterministic and needs no scheduling
// race. A cancelled context after both started also fails, and the
// clean control case still succeeds.
func TestWaitBothStartedDrainsPendingServeError(t *testing.T) {
	t.Parallel()

	closedStarted := func() chan struct{} {
		ch := make(chan struct{})
		close(ch)
		return ch
	}

	boom := errors.New("serve boom")
	serveErr := make(chan error, 2)
	serveErr <- boom
	err := waitBothStarted(context.Background(), closedStarted(), closedStarted(), serveErr)
	if err == nil {
		t.Fatal("waitBothStarted with pending serve error after both started succeeded, want failure")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("waitBothStarted error = %v, want it to wrap %v", err, boom)
	}

	serveErr = make(chan error, 2)
	serveErr <- nil
	err = waitBothStarted(context.Background(), closedStarted(), closedStarted(), serveErr)
	if err == nil {
		t.Fatal("waitBothStarted with pending nil serve exit after both started succeeded, want failure")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = waitBothStarted(ctx, closedStarted(), closedStarted(), make(chan error, 2))
	if err == nil {
		t.Fatal("waitBothStarted with cancelled ctx after both started succeeded, want failure")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waitBothStarted error = %v, want it to wrap context.Canceled", err)
	}

	err = waitBothStarted(context.Background(), closedStarted(), closedStarted(), make(chan error, 2))
	if err != nil {
		t.Fatalf("waitBothStarted clean control: %v", err)
	}
}

// Oversize answers truncate with TC set instead of fragmenting; the
// client completes them over TCP (see TestSocketTCPFallbackComplete).
func TestTruncateToFit(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	for range 40 {
		msg.Answer = append(msg.Answer, &dns.SRV{
			Hdr:    dns.RR_Header{Name: "x.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 60},
			Target: "f7daefa1-a223-4480-a1ca-3b8b07e7472e.concord.local.",
			Port:   7946,
		})
	}
	truncateToFit(msg)
	if !msg.Truncated {
		t.Fatal("expected TC bit set")
	}
	if msg.Len() > maxUDPResponse {
		t.Fatalf("len = %d, want <= %d", msg.Len(), maxUDPResponse)
	}
}

// A fitting message never sets TC.
func TestTruncateToFitKeepsSmall(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	msg.Answer = append(msg.Answer, &dns.SRV{
		Hdr:    dns.RR_Header{Name: "x.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 60},
		Target: "f7daefa1-a223-4480-a1ca-3b8b07e7472e.concord.local.",
		Port:   7946,
	})
	truncateToFit(msg)
	if msg.Truncated {
		t.Fatal("TC set on a fitting message")
	}
}

// Nil member service fails closed with SERVFAIL instead of panicking.
func TestServeDNSNilService(t *testing.T) {
	t.Parallel()

	req := &dns.Msg{}
	req.SetQuestion("f7daefa1-a223-4480-a1ca-3b8b07e7472e.concord.local.", dns.TypeA)
	w := &stubResponseWriter{}
	(&handler{}).ServeDNS(w, req)
	if w.msg == nil {
		t.Fatal("no reply written")
	}
	if w.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", w.msg.Rcode)
	}
}

// Question counts other than one fail with FORMERR.
func TestServeDNSQuestionCount(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 2} {
		req := &dns.Msg{}
		req.Question = make([]dns.Question, n)
		for i := range req.Question {
			req.Question[i] = dns.Question{
				Name:   "x.concord.local.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}
		}
		w := &stubResponseWriter{}
		(&handler{memberService: nil}).ServeDNS(w, req)
		if w.msg == nil {
			t.Fatalf("questions=%d: no reply written", n)
		}
		if w.msg.Rcode != dns.RcodeFormatError {
			t.Fatalf("questions=%d: rcode = %d, want FORMERR", n, w.msg.Rcode)
		}
	}
}

// stubResponseWriter captures the reply for ServeDNS unit tests.
type stubResponseWriter struct {
	msg    *dns.Msg
	remote net.Addr
}

func (s *stubResponseWriter) LocalAddr() net.Addr  { return nil }
func (s *stubResponseWriter) RemoteAddr() net.Addr { return s.remote }
func (s *stubResponseWriter) WriteMsg(m *dns.Msg) error {
	s.msg = m
	return nil
}
func (s *stubResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (s *stubResponseWriter) Close() error                { return nil }
func (s *stubResponseWriter) TsigStatus() error           { return nil }
func (s *stubResponseWriter) TsigTimersOnly(bool)         {}
func (s *stubResponseWriter) Hijack()                     {}

// manyAliveNodes builds n alive members with distinct IDs and overlay
// addresses for truncation and fallback tests.
func manyAliveNodes(n int) []peerdiscovery.Node {
	nodes := make([]peerdiscovery.Node, 0, n)
	for i := range n {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", i+1))
		addr := netip.MustParseAddrPort(fmt.Sprintf("10.0.0.%d:7946", i+2))
		nodes = append(nodes, peerdiscovery.Node{ID: id, Address: addr, State: peerdiscovery.NodeStateAlive})
	}
	return nodes
}

// A higher truncation limit (EDNS-sized) keeps more answers under TC.
func TestTruncateToFitLimit(t *testing.T) {
	t.Parallel()

	msg := &dns.Msg{}
	for range 40 {
		msg.Answer = append(msg.Answer, &dns.SRV{
			Hdr:    dns.RR_Header{Name: "x.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 60},
			Target: "f7daefa1-a223-4480-a1ca-3b8b07e7472e.concord.local.",
			Port:   7946,
		})
	}
	truncateToFitLimit(msg, 4096)
	if msg.Len() > 4096 {
		t.Fatalf("len = %d, want <= 4096", msg.Len())
	}
}

// Over TCP the handler never truncates: all 50 SRV answers survive.
func TestServeDNSOverTCPNotTruncated(t *testing.T) {
	t.Parallel()

	h := &handler{membersFn: func() ([]peerdiscovery.Node, error) {
		return manyAliveNodes(50), nil
	}}
	req := &dns.Msg{}
	req.SetQuestion(peerdiscovery.DNSService+".", dns.TypeSRV)
	w := &stubResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}}
	h.ServeDNS(w, req)
	if w.msg == nil {
		t.Fatal("no reply written")
	}
	if w.msg.Truncated {
		t.Fatal("TCP reply truncated")
	}
	if len(w.msg.Answer) != 50 || len(w.msg.Extra) != 50 {
		t.Fatalf("answers=%d extra=%d, want 50/50", len(w.msg.Answer), len(w.msg.Extra))
	}
}

// EDNS requests over TCP still get an OPT record in the reply: the
// transport does not suppress EDNS negotiation.
func TestServeDNSOverTCPWithEDNSIncludesOPT(t *testing.T) {
	t.Parallel()

	h := &handler{membersFn: func() ([]peerdiscovery.Node, error) {
		return manyAliveNodes(50), nil
	}}
	req := &dns.Msg{}
	req.SetQuestion(peerdiscovery.DNSService+".", dns.TypeSRV)
	req.SetEdns0(4096, false)
	w := &stubResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}}
	h.ServeDNS(w, req)
	if w.msg == nil {
		t.Fatal("no reply written")
	}
	if w.msg.Truncated {
		t.Fatal("TCP EDNS reply truncated")
	}
	opt := w.msg.IsEdns0()
	if opt == nil {
		t.Fatalf("TCP EDNS reply missing OPT record, extra=%d", len(w.msg.Extra))
	}
	if len(w.msg.Answer) != 50 {
		t.Fatalf("answers=%d, want 50", len(w.msg.Answer))
	}
}

// Socket-level TC fallback: with 50 members the UDP SRV answer truncates
// with TC set, and the same query over TCP on the same port completes
// with every member.
func TestSocketTCPFallbackComplete(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := &handler{membersFn: func() ([]peerdiscovery.Node, error) {
		return manyAliveNodes(50), nil
	}}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	tc, err := lc.Listen(ctx, "tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: h}
	tcpSrv := &dns.Server{Listener: tc, Handler: h}
	go func() { _ = udpSrv.ActivateAndServe() }() //nolint:errcheck // test server; shutdown below reports
	go func() { _ = tcpSrv.ActivateAndServe() }() //nolint:errcheck // test server; shutdown below reports
	t.Cleanup(func() {
		_ = udpSrv.Shutdown() //nolint:errcheck // test teardown
		_ = tcpSrv.Shutdown() //nolint:errcheck // test teardown
	})

	serverAddr := pc.LocalAddr().String()

	udpClient := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	req := &dns.Msg{}
	req.SetQuestion(peerdiscovery.DNSService+".", dns.TypeSRV)
	udpReply, _, err := udpClient.Exchange(req, serverAddr)
	if err != nil {
		t.Fatalf("udp exchange: %v", err)
	}
	if !udpReply.Truncated {
		t.Fatalf("udp reply not truncated (answers=%d len=%d)", len(udpReply.Answer), udpReply.Len())
	}
	if len(udpReply.Answer) >= 50 {
		t.Fatalf("udp reply complete despite cap: %d answers", len(udpReply.Answer))
	}

	tcpClient := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	tcpReply, _, err := tcpClient.Exchange(req, serverAddr)
	if err != nil {
		t.Fatalf("tcp exchange: %v", err)
	}
	if tcpReply.Truncated {
		t.Fatal("tcp reply truncated")
	}
	if len(tcpReply.Answer) != 50 || len(tcpReply.Extra) != 50 {
		t.Fatalf("tcp answers=%d extra=%d, want 50/50 complete", len(tcpReply.Answer), len(tcpReply.Extra))
	}
}

// Start binds TCP and UDP on the same requested port: both answer
// (SERVFAIL here, nil member service) on that port.
func TestStartBindsTCPAndUDPOnSamePort(t *testing.T) {
	// Reserve then release a port so Start gets a known one.
	var listenCfg net.ListenConfig
	probe, err := listenCfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	portAddr := probe.Addr().String()
	err = probe.Close()
	if err != nil {
		t.Fatalf("probe close: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = Start(ctx, nil, logs.NewNop(), portAddr)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer Stop()

	for _, network := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: network, Timeout: 5 * time.Second}
		req := &dns.Msg{}
		req.SetQuestion(peerdiscovery.DNSService+".", dns.TypeSRV)
		reply, _, err := client.Exchange(req, portAddr)
		if err != nil {
			t.Fatalf("%s exchange on same port: %v", network, err)
		}
		if reply.Rcode != dns.RcodeServerFailure {
			t.Fatalf("%s rcode = %d, want SERVFAIL from nil-service handler", network, reply.Rcode)
		}
	}
}
