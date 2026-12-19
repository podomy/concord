// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
)

// testGUID returns a deterministic GUID with repeated fill byte.
func testGUID(fill byte) GUID {
	var prefix GUIDPrefix

	for i := range prefix {
		prefix[i] = fill
	}

	return GUID{Prefix: prefix, EntityID: participantEntityID}
}

// isolateSPDPEnv clears the domain env for deterministic tests.
func isolateSPDPEnv(t *testing.T) {
	t.Helper()

	t.Setenv(dataplane.DomainEnvVar, "")
}

// mustMarshalAlive marshals an alive packet and fails on error.
func mustMarshalAlive(t *testing.T, guid GUID, domain uint32, seq uint64, lease time.Duration) []byte {
	t.Helper()

	data, err := MarshalAlivePacket(guid, domain, seq, lease)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	return data
}

// mustMarshalDispose marshals a dispose packet and fails on error.
func mustMarshalDispose(t *testing.T, guid GUID, domain uint32, seq uint64) []byte {
	t.Helper()

	data, err := MarshalDisposePacket(guid, domain, seq)
	if err != nil {
		t.Fatalf("marshal dispose: %v", err)
	}

	return data
}

// decodeSPDPData decodes one RTPS datagram and returns the SPDP DATA.
//
// It mirrors the production scan: first DATA from writer 0x000100c2.
// Tests use it to pin wire shapes without repeating scan logic.
func decodeSPDPData(t *testing.T, data []byte) (rtps.Header, rtps.Data) {
	t.Helper()

	var drops rtps.Counter

	hdr, raws, err := rtps.DecodeMessage(data, &drops)
	if err != nil {
		t.Fatalf("decode message: %v", err)
	}

	for i := range raws {
		sub, err := rtps.DecodeSubmessage(raws[i], &drops)
		if err != nil {
			t.Fatalf("decode submessage %d: %v", i, err)
		}

		if sub.Data == nil {
			continue
		}

		if sub.Data.WriterID != rtps.EntitySPDPWriter {
			continue
		}

		return hdr, *sub.Data
	}

	t.Fatalf("no SPDP DATA")

	return rtps.Header{}, rtps.Data{}
}

// mergedSPDPParams merges inline QoS and payload params through production code.
//
// It calls collectParams so tests cover the same encap strip, big endian
// branch, and inline QoS merge as the parser instead of duplicating it.
func mergedSPDPParams(t *testing.T, d rtps.Data) []rtps.Param {
	t.Helper()

	cp := d

	params, err := collectParams(&cp)
	if err != nil {
		t.Fatalf("collect params: %v", err)
	}

	return params
}

// findTestParam returns the first value for one PID or fails.
func findTestParam(t *testing.T, params []rtps.Param, id uint16) []byte {
	t.Helper()

	for _, p := range params {
		if p.ID == id {
			return p.Value
		}
	}

	t.Fatalf("missing param %#04x", id)

	return nil
}

// checkLocatorAdvertised checks a 24 byte locator is UDPv4 with the advertised address.
func checkLocatorAdvertised(t *testing.T, value []byte, wantPort uint16) {
	t.Helper()

	kind, port, ip, err := rtps.DecodeLocator(value)
	if err != nil {
		t.Fatalf("decode locator: %v", err)
	}

	if kind != rtps.LocatorKindUDPv4 {
		t.Fatalf("locator kind = %d, want UDPv4", kind)
	}

	if !ip.Equal(rtps.AdvertiseIPv4()) {
		t.Fatalf("locator ip = %v, want %v", ip, rtps.AdvertiseIPv4())
	}

	if port != uint32(wantPort) {
		t.Fatalf("locator port = %d, want %d", port, wantPort)
	}
}

// checkMulticastLocator checks a 24 byte locator is UDPv4 multicast group.
func checkMulticastLocator(t *testing.T, value []byte, wantPort uint16) {
	t.Helper()

	kind, port, ip, err := rtps.DecodeLocator(value)
	if err != nil {
		t.Fatalf("decode locator: %v", err)
	}

	if kind != rtps.LocatorKindUDPv4 {
		t.Fatalf("locator kind = %d, want UDPv4", kind)
	}

	if !ip.Equal(net.ParseIP(rtps.SPDPMulticastGroup)) {
		t.Fatalf("locator ip = %v, want %v", ip, rtps.SPDPMulticastGroup)
	}

	if port != uint32(wantPort) {
		t.Fatalf("locator port = %d, want %d", port, wantPort)
	}
}

// mustParse parses a packet and fails on error.
func mustParse(t *testing.T, data []byte) Announcement {
	t.Helper()

	ann, err := ParseAnnouncement(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	return ann
}

// mustHandle feeds a packet to the table and fails on error.
func mustHandle(t *testing.T, table *RemoteTable, data []byte, now time.Time) {
	t.Helper()

	err := table.HandlePacket(data, now)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
}

// fakeSender records SPDP payloads for tests.
type fakeSender struct {
	mu       sync.Mutex
	payloads [][]byte
	fail     error
}

// Send records a copy of the payload.
func (f *fakeSender) Send(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("dds: fake send context: %w", err)
	}

	if f.fail != nil {
		return f.fail
	}

	cp := make([]byte, len(data))
	copy(cp, data)

	f.mu.Lock()
	defer f.mu.Unlock()

	f.payloads = append(f.payloads, cp)

	return nil
}

// count returns the number of recorded payloads.
func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.payloads)
}

// payload returns a copy of the indexed payload.
func (f *fakeSender) payload(t *testing.T, idx int) []byte {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if idx < 0 || idx >= len(f.payloads) {
		t.Fatalf("payload index %d out of %d", idx, len(f.payloads))
	}

	cp := make([]byte, len(f.payloads[idx]))
	copy(cp, f.payloads[idx])

	return cp
}

// fakeReceiver returns canned SPDP payloads for interface coverage.
type fakeReceiver struct {
	mu       sync.Mutex
	payloads [][]byte
	pos      int
}

// Receive returns the next canned payload.
func (f *fakeReceiver) Receive(ctx context.Context) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("dds: fake receive context: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.pos >= len(f.payloads) {
		return nil, context.DeadlineExceeded
	}

	cp := make([]byte, len(f.payloads[f.pos]))
	copy(cp, f.payloads[f.pos])
	f.pos++

	return cp, nil
}

// hookRecorder records generation callbacks.
type hookRecorder struct {
	mu    sync.Mutex
	calls []uint64
}

// hook records one generation.
func (h *hookRecorder) hook(gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.calls = append(h.calls, gen)
}

// generations returns a copy of recorded generations.
func (h *hookRecorder) generations() []uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()

	out := make([]uint64, len(h.calls))
	copy(out, h.calls)

	return out
}

// count returns the number of hook calls.
func (h *hookRecorder) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.calls)
}

// TestSPDPUnicastPort checks port derivation per domain.
func TestSPDPUnicastPort(t *testing.T) {
	t.Parallel()

	port, err := SPDPUnicastPort(0)
	if err != nil {
		t.Fatalf("port 0: %v", err)
	}

	if port != 7410 {
		t.Fatalf("port 0 = %d, want 7410", port)
	}

	port, err = SPDPUnicastPort(1)
	if err != nil {
		t.Fatalf("port 1: %v", err)
	}

	if port != 7660 {
		t.Fatalf("port 1 = %d, want 7660", port)
	}

	port, err = SPDPUnicastPort(101)
	if err != nil {
		t.Fatalf("port 101: %v", err)
	}

	if port != 32660 {
		t.Fatalf("port 101 = %d, want 32660", port)
	}

	_, err = SPDPUnicastPort(102)
	if err == nil {
		t.Fatalf("port 102 succeeded, want error")
	}

	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("port 102 error = %v, want ErrInvalidSPDP", err)
	}
}

// TestNewLocalParticipant checks getters and sequence start.
func TestNewLocalParticipant(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(0, 10*time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	if p.DomainID() != 0 {
		t.Fatalf("domain = %d, want 0", p.DomainID())
	}

	if p.LeaseDuration() != 10*time.Second {
		t.Fatalf("lease = %v, want 10s", p.LeaseDuration())
	}

	if p.Sequence() != 0 {
		t.Fatalf("seq = %d, want 0", p.Sequence())
	}

	if isZeroPrefix(p.GUID().Prefix) {
		t.Fatalf("prefix is zero")
	}

	if p.GUID().EntityID != participantEntityID {
		t.Fatalf("entity mismatch")
	}
}

// TestNewLocalParticipantRandomPrefix checks prefixes differ per run.
func TestNewLocalParticipantRandomPrefix(t *testing.T) {
	isolateSPDPEnv(t)

	a, err := NewLocalParticipant(0, 10*time.Second)
	if err != nil {
		t.Fatalf("new a: %v", err)
	}

	b, err := NewLocalParticipant(0, 10*time.Second)
	if err != nil {
		t.Fatalf("new b: %v", err)
	}

	if a.GUID().Prefix == b.GUID().Prefix {
		t.Fatalf("prefixes match, want random per run")
	}
}

// TestNewLocalParticipantRejectsBadLease checks lease validation.
func TestNewLocalParticipantRejectsBadLease(t *testing.T) {
	t.Parallel()

	_, err := NewLocalParticipant(0, 0)
	if err == nil {
		t.Fatalf("zero lease succeeded, want error")
	}

	if !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("zero lease error = %v, want ErrInvalidLease", err)
	}

	_, err = NewLocalParticipant(0, -time.Second)
	if err == nil {
		t.Fatalf("negative lease succeeded, want error")
	}
}

// TestNewLocalParticipantRejectsBadDomain checks domain range.
func TestNewLocalParticipantRejectsBadDomain(t *testing.T) {
	t.Parallel()

	_, err := NewLocalParticipant(999, time.Second)
	if err == nil {
		t.Fatalf("bad domain succeeded, want error")
	}
}

// TestNewLocalParticipantEnvOverride checks CONCORD_DOMAIN_ID wins.
func TestNewLocalParticipantEnvOverride(t *testing.T) {
	t.Setenv(dataplane.DomainEnvVar, "42")

	p, err := NewLocalParticipant(7, time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	if p.DomainID() != 42 {
		t.Fatalf("domain = %d, want 42", p.DomainID())
	}
}

// checkRTPSHeaderPrefix pins the RTPS magic, version, and GUID prefix.
func checkRTPSHeaderPrefix(t *testing.T, data []byte, hdr rtps.Header, guid GUID) {
	t.Helper()

	if !bytes.Equal(data[:4], []byte(rtps.Magic)) {
		t.Fatalf("bad magic %v", data[:4])
	}

	if hdr.Major != 2 {
		t.Fatalf("major = %d, want 2", hdr.Major)
	}

	if hdr.Prefix != [12]byte(guid.Prefix) {
		t.Fatalf("header prefix mismatch")
	}
}

// checkSPDPDataEndpoints pins the DATA routing fields.
func checkSPDPDataEndpoints(t *testing.T, d rtps.Data, wantReader, wantWriter rtps.EntityID, wantSeq uint64, wantKey bool) {
	t.Helper()

	if d.ReaderID != wantReader {
		t.Fatalf("reader = %v, want %v", d.ReaderID, wantReader)
	}

	if d.WriterID != wantWriter {
		t.Fatalf("writer = %v, want %v", d.WriterID, wantWriter)
	}

	if d.SequenceNumber != wantSeq {
		t.Fatalf("seq = %d, want %d", d.SequenceNumber, wantSeq)
	}

	if d.Key != wantKey {
		t.Fatalf("key = %v, want %v", d.Key, wantKey)
	}
}

// checkAliveGoldenParams pins the alive inline QoS parameter set.
func checkAliveGoldenParams(t *testing.T, params []rtps.Param, guid GUID, domain uint32) {
	t.Helper()

	gotGUID := findTestParam(t, params, rtps.PIDParticipantGUID)
	if !bytes.Equal(gotGUID, guidBytes(guid)) {
		t.Fatalf("GUID param mismatch")
	}

	if got := findTestParam(t, params, rtps.PIDProtocolVersion); len(got) != 4 || got[0] != 2 || got[1] != 5 {
		t.Fatalf("protocol param = %v, want 2.5 padded to 4", got)
	}

	if got := findTestParam(t, params, rtps.PIDVendorID); len(got) != 4 || got[0] != vendorID0 || got[1] != vendorID1 {
		t.Fatalf("vendor param = %v, want 01 10 padded to 4", got)
	}

	checkAliveGoldenDiscovery(t, params)

	metaPort, err := rtps.MetatrafficUnicastPort(domain, 0)
	if err != nil {
		t.Fatalf("meta port: %v", err)
	}

	defaultPort, err := rtps.UsertrafficUnicastPort(domain, 0)
	if err != nil {
		t.Fatalf("default port: %v", err)
	}

	metaMCPort, err := rtps.MetatrafficMulticastPort(domain)
	if err != nil {
		t.Fatalf("meta multicast port: %v", err)
	}

	defaultMCPort, err := rtps.UsertrafficMulticastPort(domain)
	if err != nil {
		t.Fatalf("default multicast port: %v", err)
	}

	checkLocatorAdvertised(t, findTestParam(t, params, rtps.PIDMetatrafficUnicastLocator), uint16(metaPort))        //nolint:gosec // G115: standard ports fit uint16.
	checkLocatorAdvertised(t, findTestParam(t, params, rtps.PIDDefaultUnicastLocatorStandard), uint16(defaultPort)) //nolint:gosec // G115: standard ports fit uint16.
	checkMulticastLocator(t, findTestParam(t, params, rtps.PIDMetatrafficMulticastLocator), uint16(metaMCPort))     //nolint:gosec // G115: standard ports fit uint16.
	checkMulticastLocator(t, findTestParam(t, params, rtps.PIDDefaultMulticastLocator), uint16(defaultMCPort))      //nolint:gosec // G115: standard ports fit uint16.
	_ = findTestParam(t, params, rtps.PIDParticipantLeaseDuration)
	_ = findTestParam(t, params, pidDomainID)
}

// checkAliveGoldenDiscovery pins the endpoint set and enclave user data.
func checkAliveGoldenDiscovery(t *testing.T, params []rtps.Param) {
	t.Helper()

	if got := findTestParam(t, params, rtps.PIDBuiltinEndpointSet); len(got) != 4 {
		t.Fatalf("builtin endpoint set len = %d, want 4", len(got))
	}

	if got := findTestParam(t, params, rtps.PIDBuiltinEndpointQos); len(got) != 4 {
		t.Fatalf("builtin endpoint QoS len = %d, want 4", len(got))
	}

	if got := findTestParam(t, params, rtps.PIDParticipantManualLivelinessCount); len(got) != 4 {
		t.Fatalf("manual liveliness len = %d, want 4", len(got))
	}

	gotUser := findTestParam(t, params, rtps.PIDUserData)
	if len(gotUser) == 0 || !bytes.Contains(gotUser, []byte(spdpUserDataEnclave)) {
		t.Fatalf("user data = %q, want enclave", gotUser)
	}
}

// TestMarshalAliveGoldenShape pins the RTPS announce wire shape.
func TestMarshalAliveGoldenShape(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x11)
	data := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	if len(data) != 264 {
		t.Fatalf("len = %d, want 264", len(data))
	}

	hdr, d := decodeSPDPData(t, data)
	checkRTPSHeaderPrefix(t, data, hdr, guid)
	checkSPDPDataEndpoints(t, d, rtps.EntityUnknown, rtps.EntitySPDPWriter, 1, false)
	checkAliveGoldenParams(t, mergedSPDPParams(t, d), guid, 0)

	ann := mustParse(t, data)
	if ann.Lease != 10*time.Second {
		t.Fatalf("lease = %v, want 10s", ann.Lease)
	}

	if ann.ManualLivelinessCount != 0 {
		t.Fatalf("manual count = %d, want 0", ann.ManualLivelinessCount)
	}

	if ann.BuiltinEndpointQos != 0 {
		t.Fatalf("builtin QoS = %d, want 0", ann.BuiltinEndpointQos)
	}
}

// TestMarshalAliveWithPortsAnnouncesBoundPorts checks explicit locator ports.
//
// A second participant on one host binds a later unicast slot; advertising
// participant-zero ports would divert its metatraffic and user DATA to the
// first participant's socket while it starves. The legacy wrapper keeps
// participant-zero ports for existing goldens.
func TestMarshalAliveWithPortsAnnouncesBoundPorts(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x33)
	data, err := MarshalAlivePacketWithPorts(guid, 47, 1, 10*time.Second, 19167, 19167)
	if err != nil {
		t.Fatalf("marshal with ports: %v", err)
	}

	ann := mustParse(t, data)
	if len(ann.Ports) != 2 {
		t.Fatalf("ports = %v, want 2 unicast locators", ann.Ports)
	}

	for _, p := range ann.Ports {
		if p != 19167 {
			t.Fatalf("port = %d, want bound 19167", p)
		}
	}

	legacy := mustMarshalAlive(t, guid, 47, 1, 10*time.Second)
	legacyAnn := mustParse(t, legacy)
	for _, p := range legacyAnn.Ports {
		if p == 19167 {
			t.Fatalf("legacy port = %d, want participant-zero ports", p)
		}
	}

	local, err := NewLocalParticipant(47, 10*time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	local.SetAnnouncePorts(19167, 19167)
	ticket, err := local.nextPacket()
	if err != nil {
		t.Fatalf("next packet: %v", err)
	}

	if ticket.metaPort != 19167 || ticket.defaultPort != 19167 {
		t.Fatalf("ticket ports = %d/%d, want 19167/19167", ticket.metaPort, ticket.defaultPort)
	}
}

// TestMarshalDisposeGoldenShape pins the RTPS dispose wire shape.
func TestMarshalDisposeGoldenShape(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x22)
	data := mustMarshalDispose(t, guid, 0, 7)

	if len(data) != 92 {
		t.Fatalf("len = %d, want 92", len(data))
	}

	_, d := decodeSPDPData(t, data)

	if !d.Key {
		t.Fatalf("dispose misses key flag")
	}

	if len(d.InlineQoS) != 1 {
		t.Fatalf("dispose inline count = %d, want 1 status info", len(d.InlineQoS))
	}

	status := d.InlineQoS[0]
	if status.ID != rtps.PIDStatusInfo {
		t.Fatalf("dispose inline id = %#04x, want status info %#04x", status.ID, rtps.PIDStatusInfo)
	}

	wantStatus := []byte{0x00, 0x00, 0x00, 0x03}
	if !bytes.Equal(status.Value, wantStatus) {
		t.Fatalf("dispose status = % X, want % X", status.Value, wantStatus)
	}

	if d.SequenceNumber != 7 {
		t.Fatalf("seq = %d, want 7", d.SequenceNumber)
	}

	ann := mustParse(t, data)
	if ann.Alive {
		t.Fatalf("dispose parsed as alive")
	}

	if ann.Sequence != 7 {
		t.Fatalf("seq = %d, want 7", ann.Sequence)
	}

	if ann.GUID != guid {
		t.Fatalf("GUID mismatch")
	}
}

// liveCycloneSPDP42Hex is a verbatim domain 42 SPDP DATA capture.
//
// Capture: bound the free domain 42 SPDP multicast port with no talker
// running, started a domain 42 Cyclone talker in ros-jazzy, and saved
// the first SPDP DATA datagram. RTPS 2.5, vendor 01 10, writer
// 0x000100c2, PL_CDR_LE payload with domain tag 42, 10s lease, and
// 192.168.0.162 unicast locators.
const liveCycloneSPDP42Hex = "525450530201011001108d197d69608b1430a12509010800bb7adf6a59a91b9c150580010000100000000000000100c20000000001000000000300002c0010000a000000656e636c6176653d2f3b000059005c00030000000e0000005f5f50726f636573734e616d6500000008000000707974686f6e3300060000005f5f5069640000000500000032373532000000000b0000005f5f486f73746e616d650000070000006665646f726100000000000015000400020100001600040001100000020008000a000000000000005000100001108d197d69608b1430a125000001c1580004003ffc00000f0004002a0000003100180001000000fd450000000000000000000000000000c0a800a24800180001000000ed450000000000000000000000000000efff00013200180001000000fc450000000000000000000000000000c0a800a23300180001000000ec450000000000000000000000000000efff000107803400000000002c0000000000000000000000000000001a0000006665646f72612f302e31302e352f4c696e75782f4c696e7578000000198004000000100001000000"

// liveCycloneSPDP42 returns the embedded live capture bytes.
func liveCycloneSPDP42(t *testing.T) []byte {
	t.Helper()

	raw, err := hex.DecodeString(liveCycloneSPDP42Hex)
	if err != nil {
		t.Fatalf("decode live capture: %v", err)
	}

	return raw
}

// checkLiveAnnFields pins the parsed live announcement fields.
func checkLiveAnnFields(t *testing.T, ann Announcement) {
	t.Helper()

	if !ann.Alive {
		t.Fatalf("live parsed as dispose")
	}

	if ann.DomainID != 42 {
		t.Fatalf("live domain = %d, want 42", ann.DomainID)
	}

	if ann.Lease != 10*time.Second {
		t.Fatalf("live lease = %v, want 10s", ann.Lease)
	}

	wantPorts := []uint16{17917, 17916}
	if len(ann.Ports) != len(wantPorts) {
		t.Fatalf("live ports = %v, want %v", ann.Ports, wantPorts)
	}

	for i := range wantPorts {
		if ann.Ports[i] != wantPorts[i] {
			t.Fatalf("live port %d = %d, want %d", i, ann.Ports[i], wantPorts[i])
		}
	}

	if isZeroPrefix(ann.GUID.Prefix) {
		t.Fatalf("live prefix is zero")
	}

	if ann.GUID.EntityID != participantEntityID {
		t.Fatalf("live entity = %v, want participant", ann.GUID.EntityID)
	}

	if ann.Sequence == 0 {
		t.Fatalf("live sequence is zero")
	}
}

// checkLiveWireParams pins the vendor PIDs on the live wire bytes.
func checkLiveWireParams(t *testing.T, raw []byte) {
	t.Helper()

	_, d := decodeSPDPData(t, raw)
	params := mergedSPDPParams(t, d)

	checkLiveBaseParams(t, params)
	checkLiveVendorParams(t, params)
}

// checkLiveBaseParams pins vendor, protocol, and GUID params.
func checkLiveBaseParams(t *testing.T, params []rtps.Param) {
	t.Helper()

	if got := findTestParam(t, params, rtps.PIDVendorID); len(got) < 2 || got[0] != 0x01 || got[1] != 0x10 {
		t.Fatalf("live vendor = %v, want 01 10 prefix", got)
	}

	if got := findTestParam(t, params, rtps.PIDProtocolVersion); len(got) < 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("live protocol = %v, want 2.1 prefix", got)
	}

	if got := findTestParam(t, params, rtps.PIDParticipantGUID); len(got) != 16 {
		t.Fatalf("live GUID len = %d, want 16", len(got))
	}
}

// checkLiveVendorParams pins Adlink vendor params 0x8007 and 0x8019.
func checkLiveVendorParams(t *testing.T, params []rtps.Param) {
	t.Helper()

	if got := findTestParam(t, params, rtps.PIDVendorAdlinkParticipantVersionInfo); len(got) != 52 {
		t.Fatalf("live 0x8007 len = %d, want 52", len(got))
	}

	if got := findTestParam(t, params, rtps.PIDVendorAdlinkParticipantVersionInfo); !bytes.Contains(got, []byte("fedora")) {
		t.Fatalf("live 0x8007 misses fedora marker")
	}

	if got := findTestParam(t, params, rtps.PIDVendorCycloneReceiveBufferSize); len(got) != 4 || got[0] != 0x00 || got[1] != 0x00 || got[2] != 0x10 || got[3] != 0x00 {
		t.Fatalf("live 0x8019 = % X, want 00 00 10 00", got)
	}
}

// TestParseAcceptsLiveCycloneAnnouncement checks interop with a real peer.
//
// The embedded packet is a live Cyclone SPDP DATA datagram with a
// PL_CDR payload, so it proves the parser accepts vendor payloads and
// non loopback locators under the same rules as local announcements.
func TestParseAcceptsLiveCycloneAnnouncement(t *testing.T) {
	t.Parallel()

	raw := liveCycloneSPDP42(t)

	if len(raw) != 420 {
		t.Fatalf("live len = %d, want 420", len(raw))
	}

	ann, err := ParseAnnouncement(raw)
	if err != nil {
		t.Fatalf("parse live: %v", err)
	}

	checkLiveAnnFields(t, ann)
	checkLiveWireParams(t, raw)
}

// TestParseRoundTripAlive checks marshal and parse agree.
func TestParseRoundTripAlive(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x33)
	data := mustMarshalAlive(t, guid, 3, 9, 1500*time.Millisecond)
	ann := mustParse(t, data)

	if ann.GUID != guid {
		t.Fatalf("guid mismatch")
	}

	if ann.DomainID != 3 {
		t.Fatalf("domain = %d, want 3", ann.DomainID)
	}

	if ann.Sequence != 9 {
		t.Fatalf("seq = %d, want 9", ann.Sequence)
	}

	if !ann.Alive {
		t.Fatalf("alive is false")
	}

	if ann.Lease != 1500*time.Millisecond {
		t.Fatalf("lease = %v, want 1.5s", ann.Lease)
	}

	wantMeta, err := rtps.MetatrafficUnicastPort(3, 0)
	if err != nil {
		t.Fatalf("want meta port: %v", err)
	}

	wantDefault, err := rtps.UsertrafficUnicastPort(3, 0)
	if err != nil {
		t.Fatalf("want default port: %v", err)
	}

	wantPorts := []uint16{uint16(wantMeta), uint16(wantDefault)} //nolint:gosec // G115: standard ports fit uint16.
	if len(ann.Ports) != len(wantPorts) {
		t.Fatalf("ports = %v, want %v", ann.Ports, wantPorts)
	}

	for i := range wantPorts {
		if ann.Ports[i] != wantPorts[i] {
			t.Fatalf("port %d = %d, want %d", i, ann.Ports[i], wantPorts[i])
		}
	}
}

// TestParseRoundTripDispose checks dispose marshal and parse agree.
func TestParseRoundTripDispose(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x44)
	data := mustMarshalDispose(t, guid, 2, 4)
	ann := mustParse(t, data)

	if ann.GUID != guid {
		t.Fatalf("guid mismatch")
	}

	if ann.DomainID != 2 {
		t.Fatalf("domain = %d, want 2", ann.DomainID)
	}

	if ann.Alive {
		t.Fatalf("alive is true")
	}

	if ann.Lease != 0 || len(ann.Ports) != 0 {
		t.Fatalf("dispose lease/ports not zero")
	}
}

// TestParseRejectsBad checks malformed packets are rejected.
func TestParseRejectsBad(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x55)
	good := mustMarshalAlive(t, guid, 0, 1, time.Second)

	infoOnly := func() []byte {
		hdr := rtps.DefaultHeader([12]byte(guid.Prefix))
		raw, err := rtps.WrapSubmessage(rtps.SubmessageInfoTS, 0x01, make([]byte, 8))
		if err != nil {
			t.Fatalf("wrap info_ts: %v", err)
		}
		msg, err := rtps.EncodeMessage(hdr, []rtps.RawSubmessage{{ID: rtps.SubmessageInfoTS, Flags: 0x01, Body: make([]byte, 8)}})
		if err != nil {
			t.Fatalf("encode info_ts: %v", err)
		}
		_ = raw

		return msg
	}()

	wrongWriter := append([]byte(nil), good...)
	wrongWriter[32] = 0x00
	wrongWriter[33] = 0x02
	wrongWriter[34] = 0x00
	wrongWriter[35] = 0xC2

	badSentinel := append([]byte(nil), good...)
	badSentinel[len(badSentinel)-4] = 0x02

	zeroSeq := append([]byte(nil), good...)
	for i := 36; i < 44; i++ {
		zeroSeq[i] = 0x00
	}

	cases := [][]byte{
		{},
		good[:10],
		append([]byte("XXXX"), good[4:]...),
		infoOnly,
		wrongWriter,
		good[:len(good)-10],
		append(good, 0x00),
		badSentinel,
		zeroSeq,
		good[:20],
	}

	for idx, data := range cases {
		_, err := ParseAnnouncement(data)
		if err == nil {
			t.Fatalf("case %d succeeded, want error", idx)
		}

		if !errors.Is(err, ErrInvalidSPDP) {
			t.Fatalf("case %d error = %v, want ErrInvalidSPDP", idx, err)
		}
	}
}

// TestPatchSPDPLocatorPortsRewritesUnicastLocators checks live port patching.
func TestPatchSPDPLocatorPortsRewritesUnicastLocators(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x5B)
	good := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	patched := patchSPDPLocatorPorts(good, 12345)
	ann := mustParse(t, patched)

	if len(ann.Ports) != 2 {
		t.Fatalf("patched ports = %v, want 2 entries", ann.Ports)
	}

	for i, port := range ann.Ports {
		if port != 12345 {
			t.Fatalf("patched port %d = %d, want 12345", i, port)
		}
	}

	_, d := decodeSPDPData(t, patched)
	params := mergedSPDPParams(t, d)
	checkLocatorAdvertised(t, findTestParam(t, params, rtps.PIDMetatrafficUnicastLocator), 12345)
	checkLocatorAdvertised(t, findTestParam(t, params, rtps.PIDDefaultUnicastLocatorStandard), 12345)

	if bytes.Equal(good, patched) {
		t.Fatalf("patch left packet unchanged")
	}

	ann2 := mustParse(t, good)
	for _, port := range ann2.Ports {
		if port == 12345 {
			t.Fatalf("original port changed by patch: %v", ann2.Ports)
		}
	}

	if len(ann2.Ports) != 2 {
		t.Fatalf("original ports = %v, want 2 entries", ann2.Ports)
	}

	bye := mustMarshalDispose(t, guid, 0, 2)
	patchedBye := patchSPDPPort(bye, 12345)
	annBye := mustParse(t, patchedBye)

	if annBye.Alive {
		t.Fatalf("patched dispose parsed as alive")
	}

	for _, garbage := range [][]byte{{}, {0x00}, good[:10], append([]byte(nil), good[:20]...)} {
		out := patchSPDPLocatorPorts(garbage, 12345)
		if !bytes.Equal(out, garbage) {
			t.Fatalf("patch changed garbage input")
		}
	}
}

// TestParseIgnoresNonSPDPData checks other writers are skipped, not stored.
func TestParseIgnoresNonSPDPData(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x5A)
	good := mustMarshalAlive(t, guid, 0, 1, time.Second)
	wrongWriter := append([]byte(nil), good...)
	wrongWriter[32] = 0x00
	wrongWriter[33] = 0x03
	wrongWriter[34] = 0x00
	wrongWriter[35] = 0xC2

	_, err := ParseAnnouncement(wrongWriter)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("non SPDP error = %v, want ErrInvalidSPDP", err)
	}
}

// TestParseRejectsZeroPrefix checks zero GUID prefix is rejected.
func TestParseRejectsZeroPrefix(t *testing.T) {
	t.Parallel()

	var zero GUID

	_, err := MarshalAlivePacket(zero, 0, 1, time.Second)
	if err == nil {
		t.Fatalf("zero prefix marshal succeeded, want error")
	}

	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("zero prefix error = %v", err)
	}
}

// TestLocalParticipantAnnounce checks announce sends parseable DATA.
func TestLocalParticipantAnnounce(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(0, 5*time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	sender := &fakeSender{}
	ctx := context.Background()

	err = p.Announce(ctx, sender)
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	if sender.count() != 1 {
		t.Fatalf("count = %d, want 1", sender.count())
	}

	if p.Sequence() != 1 {
		t.Fatalf("seq = %d, want 1", p.Sequence())
	}

	first := sender.payload(t, 0)
	ann := mustParse(t, first)

	if !ann.Alive || ann.Sequence != 1 || ann.DomainID != 0 {
		t.Fatalf("announce fields mismatch")
	}

	err = p.Announce(ctx, sender)
	if err != nil {
		t.Fatalf("second announce: %v", err)
	}

	if p.Sequence() != 2 {
		t.Fatalf("seq = %d, want 2", p.Sequence())
	}

	second := sender.payload(t, 1)
	ann2 := mustParse(t, second)

	if ann2.Sequence != 2 {
		t.Fatalf("second seq = %d, want 2", ann2.Sequence)
	}
}

// TestLocalParticipantGoodbye checks dispose removes from table.
func TestLocalParticipantGoodbye(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(1, 5*time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	sender := &fakeSender{}
	ctx := context.Background()

	err = p.Announce(ctx, sender)
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	err = p.Goodbye(ctx, sender)
	if err != nil {
		t.Fatalf("goodbye: %v", err)
	}

	if sender.count() != 2 {
		t.Fatalf("count = %d, want 2", sender.count())
	}

	table := NewRemoteTable(nil)
	now := time.Unix(1000, 0).UTC()

	first := sender.payload(t, 0)
	err = table.HandlePacket(first, now)
	if err != nil {
		t.Fatalf("handle alive: %v", err)
	}

	if table.Len() != 1 {
		t.Fatalf("len = %d, want 1", table.Len())
	}

	last := sender.payload(t, 1)
	err = table.HandlePacket(last, now)
	if err != nil {
		t.Fatalf("handle dispose: %v", err)
	}

	if table.Len() != 0 {
		t.Fatalf("len = %d, want 0", table.Len())
	}
}

// TestLocalParticipantAnnounceErrors checks explicit error paths.
func TestLocalParticipantAnnounceErrors(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(0, time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	ctx := context.Background()
	sender := &fakeSender{}

	err = p.Announce(nil, sender) //nolint:staticcheck // testing explicit nil handling.
	if !errors.Is(err, ErrNilContext) {
		t.Fatalf("nil ctx error = %v, want ErrNilContext", err)
	}

	err = p.Announce(ctx, nil)
	if !errors.Is(err, ErrNilSender) {
		t.Fatalf("nil sender error = %v, want ErrNilSender", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	err = p.Announce(canceled, sender)
	if err == nil {
		t.Fatalf("canceled announce succeeded, want error")
	}

	sender.fail = errors.New("boom")
	err = p.Announce(ctx, sender)
	if err == nil {
		t.Fatalf("failing sender succeeded, want error")
	}
}

// TestRemoteTableAddUpdate checks add and refresh.
func TestRemoteTableAddUpdate(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	now := time.Unix(2000, 0).UTC()
	guid := testGUID(0x77)

	first := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
	mustHandle(t, table, first, now)

	info, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing after add")
	}

	if info.LastSeq != 1 {
		t.Fatalf("seq = %d, want 1", info.LastSeq)
	}

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1", table.Generation())
	}

	second := mustMarshalAlive(t, guid, 0, 2, 10*time.Second)
	mustHandle(t, table, second, now.Add(time.Second))

	info, ok = table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing after update")
	}

	if info.LastSeq != 2 {
		t.Fatalf("seq = %d, want 2", info.LastSeq)
	}

	if table.Generation() != 2 {
		t.Fatalf("gen = %d, want 2", table.Generation())
	}

	if table.Len() != 1 || len(table.List()) != 1 {
		t.Fatalf("len mismatch")
	}
}

// TestRemoteTableRemove checks explicit remove bumps once.
func TestRemoteTableRemove(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	now := time.Unix(2100, 0).UTC()
	guid := testGUID(0x77)

	first := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
	mustHandle(t, table, first, now)

	removed := table.Remove(guid.Prefix)
	if !removed {
		t.Fatalf("remove returned false")
	}

	if table.Generation() != 2 {
		t.Fatalf("gen = %d, want 2", table.Generation())
	}

	removed = table.Remove(guid.Prefix)
	if removed {
		t.Fatalf("second remove returned true")
	}

	if table.Generation() != 2 {
		t.Fatalf("gen changed on missing remove")
	}
}

// seedGUIDPrefix builds the i-th seeded participant prefix.
func seedGUIDPrefix(i int) GUIDPrefix {
	var prefix GUIDPrefix

	binary.BigEndian.PutUint64(prefix[4:12], uint64(i+1)) //nolint:gosec // G115: seed indexes stay small in this test.

	return prefix
}

// fillEntriesAtCap seeds the entry table to its cap.
func fillEntriesAtCap(table *RemoteTable, now time.Time) {
	table.mu.Lock()
	defer table.mu.Unlock()
	for i := range spdpRemoteCap {
		table.entries[seedGUIDPrefix(i)] = ParticipantInfo{
			GUID:        GUID{Prefix: seedGUIDPrefix(i), EntityID: participantEntityID},
			LeaseExpiry: now.Add(time.Minute),
			LastSeq:     1,
		}
	}
}

// fillTombstonesAtCap seeds the tombstone table to its cap.
func fillTombstonesAtCap(table *RemoteTable, now time.Time) {
	table.mu.Lock()
	defer table.mu.Unlock()
	for i := range spdpRemoteCap {
		var prefix GUIDPrefix

		binary.BigEndian.PutUint64(prefix[4:12], uint64(100000+i))
		table.tombstones[prefix] = spdpTombstone{seq: 1, expiresAt: now.Add(time.Hour)}
	}
}

// TestRemoteTableCaps checks entry and tombstone caps drop new prefixes
// without evicting live entries or bumping generation on dropped installs.
func TestRemoteTableCaps(t *testing.T) {
	t.Parallel()

	now := time.Unix(7000, 0).UTC()
	table := NewRemoteTable(nil)

	fillEntriesAtCap(table, now)

	overflow := testGUID(0xEE)
	alive := mustMarshalAlive(t, overflow, 0, 1, 10*time.Second)

	err := table.HandlePacket(alive, now)
	if err != nil {
		t.Fatalf("overflow alive at cap: %v, want ignored", err)
	}

	if _, ok := table.Get(overflow.Prefix); ok {
		t.Fatalf("overflow prefix installed at cap")
	}

	if table.Len() != spdpRemoteCap {
		t.Fatalf("len = %d, want %d", table.Len(), spdpRemoteCap)
	}

	if table.Generation() != 0 {
		t.Fatalf("gen = %d, want 0 after dropped install", table.Generation())
	}

	existing := GUID{Prefix: seedGUIDPrefix(0), EntityID: participantEntityID}
	refresh := mustMarshalAlive(t, existing, 0, 2, 10*time.Second)

	err = table.HandlePacket(refresh, now.Add(time.Second))
	if err != nil {
		t.Fatalf("existing refresh at cap: %v", err)
	}

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1 after accepted refresh", table.Generation())
	}
}

// TestRemoteTableTombstoneCaps checks the tombstone cap drops new
// tombstones without blocking entry removal or generation bumps.
func TestRemoteTableTombstoneCaps(t *testing.T) {
	t.Parallel()

	now := time.Unix(7000, 0).UTC()
	table := NewRemoteTable(nil)

	fillEntriesAtCap(table, now)
	fillTombstonesAtCap(table, now)

	victim := GUID{Prefix: seedGUIDPrefix(1), EntityID: participantEntityID}
	bye := mustMarshalDispose(t, victim, 0, 2)

	err := table.HandlePacket(bye, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("dispose at tombstone cap: %v", err)
	}

	if _, ok := table.Get(victim.Prefix); ok {
		t.Fatalf("victim entry remains after dispose at tombstone cap")
	}

	if _, ok := table.TombstoneSeq(victim.Prefix); ok {
		t.Fatalf("victim tombstone installed past cap")
	}

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1 after accepted dispose removal", table.Generation())
	}

	table.mu.Lock()

	stale := table.entries[seedGUIDPrefix(2)]
	stale.LeaseExpiry = now
	table.entries[seedGUIDPrefix(2)] = stale

	table.mu.Unlock()

	removed := table.Sweep(now.Add(time.Second))
	if removed != 1 {
		t.Fatalf("sweep removed = %d, want 1", removed)
	}

	if _, ok := table.TombstoneSeq(seedGUIDPrefix(2)); ok {
		t.Fatalf("swept tombstone installed past cap")
	}

	table.mu.Lock()
	nTomb := len(table.tombstones)
	table.mu.Unlock()

	if nTomb != spdpRemoteCap {
		t.Fatalf("tombstones = %d, want %d", nTomb, spdpRemoteCap)
	}
}

// TestRemoteTableStaleIgnored checks stale sequences fail loudly without bumping.
func TestRemoteTableStaleIgnored(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	now := time.Unix(3000, 0).UTC()
	guid := testGUID(0x88)

	fifth := mustMarshalAlive(t, guid, 0, 5, 10*time.Second)
	err := table.HandlePacket(fifth, now)
	if err != nil {
		t.Fatalf("handle 5: %v", err)
	}

	dup := mustMarshalAlive(t, guid, 0, 5, 10*time.Second)
	err = table.HandlePacket(dup, now)
	if err != nil {
		t.Fatalf("handle dup = %v, want silent duplicate", err)
	}

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1 after duplicate", table.Generation())
	}

	older := mustMarshalAlive(t, guid, 0, 3, 10*time.Second)
	err = table.HandlePacket(older, now)
	if !errors.Is(err, ErrStaleSPDP) {
		t.Fatalf("handle older = %v, want ErrStaleSPDP", err)
	}

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1 after stale", table.Generation())
	}

	info, ok := table.Get(guid.Prefix)
	if !ok || info.LastSeq != 5 {
		t.Fatalf("stored seq changed on stale")
	}
}

// TestRemoteTableDisposeRemove checks dispose on receive removes.
func TestRemoteTableDisposeRemove(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	now := time.Unix(4000, 0).UTC()
	guid := testGUID(0x99)

	alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
	err := table.HandlePacket(alive, now)
	if err != nil {
		t.Fatalf("handle alive: %v", err)
	}

	bye := mustMarshalDispose(t, guid, 0, 2)
	err = table.HandlePacket(bye, now)
	if err != nil {
		t.Fatalf("handle dispose: %v", err)
	}

	if table.Len() != 0 {
		t.Fatalf("len = %d, want 0", table.Len())
	}

	if table.Generation() != 2 {
		t.Fatalf("gen = %d, want 2", table.Generation())
	}

	err = table.HandlePacket(bye, now)
	if err != nil {
		t.Fatalf("handle missing dispose: %v", err)
	}

	if table.Generation() != 2 {
		t.Fatalf("gen changed on missing dispose")
	}
}

// TestRemoteTableLeaseExpiry checks sweep removes expired entries.
func TestRemoteTableLeaseExpiry(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(5000, 0).UTC()
	guid := testGUID(0xAA)

	alive := mustMarshalAlive(t, guid, 0, 1, time.Second)
	err := table.HandlePacket(alive, base)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}

	removed := table.Sweep(base.Add(500 * time.Millisecond))
	if removed != 0 {
		t.Fatalf("removed = %d, want 0", removed)
	}

	if table.Generation() != 1 {
		t.Fatalf("gen changed without expiry")
	}

	removed = table.Sweep(base.Add(time.Second))
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}

	if table.Len() != 0 {
		t.Fatalf("len = %d, want 0", table.Len())
	}

	if table.Generation() != 2 {
		t.Fatalf("gen = %d, want 2", table.Generation())
	}

	removed = table.Sweep(base.Add(2 * time.Second))
	if removed != 0 {
		t.Fatalf("second sweep removed = %d", removed)
	}
}

// TestRemoteTableGenerationIncrements checks hook ordering.
func TestRemoteTableGenerationIncrements(t *testing.T) {
	t.Parallel()

	rec := &hookRecorder{}
	table := NewRemoteTable(rec.hook)
	base := time.Unix(6000, 0).UTC()

	if table.Generation() != 0 {
		t.Fatalf("initial gen not zero")
	}

	guidA := testGUID(0xB1)
	guidB := testGUID(0xB2)

	a1 := mustMarshalAlive(t, guidA, 0, 1, 10*time.Second)
	err := table.HandlePacket(a1, base)
	if err != nil {
		t.Fatalf("handle a1: %v", err)
	}

	b1 := mustMarshalAlive(t, guidB, 0, 1, time.Second)
	err = table.HandlePacket(b1, base)
	if err != nil {
		t.Fatalf("handle b1: %v", err)
	}

	a2 := mustMarshalAlive(t, guidA, 0, 2, 10*time.Second)
	err = table.HandlePacket(a2, base)
	if err != nil {
		t.Fatalf("handle a2: %v", err)
	}

	bye := mustMarshalDispose(t, guidA, 0, 3)
	err = table.HandlePacket(bye, base)
	if err != nil {
		t.Fatalf("handle bye: %v", err)
	}

	removed := table.Sweep(base.Add(2 * time.Second))
	if removed != 1 {
		t.Fatalf("sweep removed = %d, want 1", removed)
	}

	if table.Generation() != 5 {
		t.Fatalf("gen = %d, want 5", table.Generation())
	}

	got := rec.generations()
	if len(got) != 5 {
		t.Fatalf("hook calls = %d, want 5", len(got))
	}

	for idx, gen := range got {
		if gen != uint64(idx+1) {
			t.Fatalf("hook %d = %d, want %d", idx, gen, idx+1)
		}
	}
}

// TestRemoteTableSetOnChange checks hook replacement.
func TestRemoteTableSetOnChange(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	rec := &hookRecorder{}
	table.SetOnChange(rec.hook)

	now := time.Unix(7000, 0).UTC()
	guid := testGUID(0xC1)
	data := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	err := table.HandlePacket(data, now)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}

	if rec.count() != 1 {
		t.Fatalf("hook count = %d, want 1", rec.count())
	}
}

// TestRemoteTableListSorted checks list order is deterministic.
func TestRemoteTableListSorted(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	now := time.Unix(8000, 0).UTC()

	for _, fill := range []byte{0x03, 0x01, 0x02} {
		data := mustMarshalAlive(t, testGUID(fill), 0, 1, 10*time.Second)
		err := table.HandlePacket(data, now)
		if err != nil {
			t.Fatalf("handle %d: %v", fill, err)
		}
	}

	list := table.List()
	if len(list) != 3 {
		t.Fatalf("list len = %d", len(list))
	}

	if list[0].GUID.Prefix[0] != 0x01 || list[1].GUID.Prefix[0] != 0x02 || list[2].GUID.Prefix[0] != 0x03 {
		t.Fatalf("list not sorted")
	}
}

// TestRemoteTableHandleZeroTime checks explicit time error.
func TestRemoteTableHandleZeroTime(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	guid := testGUID(0xD1)
	data := mustMarshalAlive(t, guid, 0, 1, time.Second)

	err := table.HandlePacket(data, time.Time{})
	if !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("zero time error = %v, want ErrInvalidTime", err)
	}
}

// TestLeaseValidation checks duration helpers reject bad values.
func TestLeaseValidation(t *testing.T) {
	t.Parallel()

	_, _, err := durationToParts(0)
	if !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("zero lease error = %v, want ErrInvalidLease", err)
	}

	_, err = partsToDuration(0, 0)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("zero parts error = %v", err)
	}

	_, err = partsToDuration(1, uint32(time.Second))
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("bad nanos error = %v", err)
	}
}

// TestSPDPInterfacesCompile checks fake types satisfy contracts.
func TestSPDPInterfacesCompile(t *testing.T) {
	t.Parallel()

	var _ Sender = (*fakeSender)(nil)
	var _ Receiver = (*fakeReceiver)(nil)

	rx := &fakeReceiver{payloads: [][]byte{{1, 2, 3}}}
	got, err := rx.Receive(context.Background())
	if err != nil {
		t.Fatalf("receive: %v", err)
	}

	if len(got) != 3 {
		t.Fatalf("got len = %d", len(got))
	}
}

// spdpPair holds one alive/dispose pair for the concurrent race test.
type spdpPair struct {
	prefix GUIDPrefix
	alive  []byte
	bye    []byte
}

// spdpConcurrentPairs builds 8 distinct alive/dispose pairs for the race.
func spdpConcurrentPairs(t *testing.T) []spdpPair {
	t.Helper()
	fills := []byte{0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7}
	pairs := make([]spdpPair, 0, len(fills))

	for _, fill := range fills {
		guid := testGUID(fill)
		alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
		bye := mustMarshalDispose(t, guid, 0, 2)

		pairs = append(pairs, spdpPair{prefix: guid.Prefix, alive: alive, bye: bye})
	}

	return pairs
}

// spdpRaceAliveDispose races alive plus dispose plus reads for all pairs.
func spdpRaceAliveDispose(t *testing.T, table *RemoteTable, base time.Time, pairs []spdpPair) {
	t.Helper()
	var wg sync.WaitGroup

	for _, pair := range pairs {
		wg.Go(func() {
			err := table.HandlePacket(pair.alive, base)
			if err != nil {
				t.Errorf("handle: %v", err)
			}

			_, _ = table.Get(pair.prefix)
			_ = table.List()
			_ = table.Len()
			_ = table.Generation()
			_ = table.Sweep(base)

			err = table.HandlePacket(pair.bye, base)
			if err != nil {
				t.Errorf("handle dispose: %v", err)
			}
		})
	}

	wg.Wait()

	if got := table.Len(); got != 0 {
		t.Fatalf("len = %d, want 0 after concurrent dispose", got)
	}

	if got := table.Generation(); got != 16 {
		t.Fatalf("gen = %d, want 16 after 8 alive plus 8 dispose", got)
	}
}

// spdpCheckTombstoneDiscipline pins stale-alive reject plus dup-dispose nil.
func spdpCheckTombstoneDiscipline(t *testing.T, table *RemoteTable, base time.Time, pairs []spdpPair) {
	t.Helper()
	for _, pair := range pairs {
		if _, ok := table.Get(pair.prefix); ok {
			t.Fatalf("prefix %x present, want removed", pair.prefix)
		}

		err := table.HandlePacket(pair.alive, base)
		if !errors.Is(err, ErrStaleSPDP) {
			t.Fatalf("stale alive reinstall = %v, want ErrStaleSPDP", err)
		}

		err = table.HandlePacket(pair.bye, base)
		if err != nil {
			t.Fatalf("duplicate dispose = %v, want nil", err)
		}
	}

	if got := table.Generation(); got != 16 {
		t.Fatalf("gen = %d, want 16 after duplicate discipline", got)
	}
}

// TestRemoteTableConcurrentAccess checks thread safety under race.
func TestRemoteTableConcurrentAccess(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(9000, 0).UTC()

	pairs := spdpConcurrentPairs(t)
	spdpRaceAliveDispose(t, table, base, pairs)
	spdpCheckTombstoneDiscipline(t, table, base, pairs)
}

// spdpLoopReceiver blocks until a packet is queued or ctx ends.
type spdpLoopReceiver struct {
	ch chan []byte
}

// newSPDPLoopReceiver returns a buffered blocking receiver.
func newSPDPLoopReceiver() *spdpLoopReceiver {
	return &spdpLoopReceiver{ch: make(chan []byte, 16)}
}

// Receive blocks until a packet arrives or ctx ends.
func (r *spdpLoopReceiver) Receive(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("dds: spdp loop receive context: %w", ctx.Err())
	case data := <-r.ch:
		cp := make([]byte, len(data))
		copy(cp, data)

		return cp, nil
	}
}

// push queues a copy of data.
func (r *spdpLoopReceiver) push(data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	r.ch <- cp
}

// waitForSPDP polls cond until true or 2s expires.
func waitForSPDP(t *testing.T, cond func() bool, msg string) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	if !cond() {
		t.Fatalf("timeout waiting: %s", msg)
	}
}

// waitForSPDPLoopCancel cancels the loop and waits for context.Canceled.
func waitForSPDPLoopCancel(t *testing.T, cancel context.CancelFunc, errCh <-chan error) {
	t.Helper()

	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("loop err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("loop did not stop after cancel")
	}
}

// TestLocalParticipantAnnounceLoopEmitsAndStops checks periodic announce and stop.
func TestLocalParticipantAnnounceLoopEmitsAndStops(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(0, 5*time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	sender := &fakeSender{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- p.AnnounceLoop(ctx, sender, 10*time.Millisecond)
	}()

	// Exercise concurrent reads while the loop increments the sequence.
	go func() {
		for range 50 {
			_ = p.Sequence()
			_ = p.GUID()
		}
	}()

	waitForSPDP(t, func() bool {
		return sender.count() >= 2
	}, "announce loop emits >=2 packets")

	first := sender.payload(t, 0)
	second := sender.payload(t, 1)
	ann1 := mustParse(t, first)
	ann2 := mustParse(t, second)

	if !ann1.Alive || !ann2.Alive {
		t.Fatalf("loop packets must be alive")
	}

	if ann2.Sequence <= ann1.Sequence {
		t.Fatalf("second seq %d not after first %d", ann2.Sequence, ann1.Sequence)
	}

	waitForSPDPLoopCancel(t, cancel, done)

	// The loop goroutine has exited, so the sender count is stable
	// without a wall sleep. A second locked read proves no send after cancel.
	n := sender.count()

	if sender.count() != n {
		t.Fatalf("loop sent after cancel: %d vs %d", sender.count(), n)
	}
}

// TestLocalParticipantAnnounceLoopRejectsBadArgs checks explicit error paths.
func TestLocalParticipantAnnounceLoopRejectsBadArgs(t *testing.T) {
	isolateSPDPEnv(t)

	p, err := NewLocalParticipant(0, time.Second)
	if err != nil {
		t.Fatalf("new participant: %v", err)
	}

	ctx := context.Background()
	sender := &fakeSender{}

	err = p.AnnounceLoop(ctx, nil, 10*time.Millisecond)
	if !errors.Is(err, ErrNilSender) {
		t.Fatalf("nil sender err = %v, want ErrNilSender", err)
	}

	err = p.AnnounceLoop(ctx, sender, 0)
	if !errors.Is(err, ErrInvalidPeriod) {
		t.Fatalf("zero period err = %v, want ErrInvalidPeriod", err)
	}

	err = p.AnnounceLoop(ctx, sender, -time.Second)
	if !errors.Is(err, ErrInvalidPeriod) {
		t.Fatalf("negative period err = %v, want ErrInvalidPeriod", err)
	}

	err = p.AnnounceLoop(nil, sender, 10*time.Millisecond) //nolint:staticcheck // testing explicit nil handling.
	if !errors.Is(err, ErrNilContext) {
		t.Fatalf("nil ctx err = %v, want ErrNilContext", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	err = p.AnnounceLoop(canceled, sender, 10*time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err = %v, want context.Canceled", err)
	}
}

// TestRemoteTableListenLoopAddDispose checks queued alive then dispose.
func TestRemoteTableListenLoopAddDispose(t *testing.T) {
	table := NewRemoteTable(nil)
	guid := testGUID(0xAB)
	alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
	bye := mustMarshalDispose(t, guid, 0, 2)

	rx := newSPDPLoopReceiver()
	rx.push(alive)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- table.ListenLoop(ctx, rx, 20*time.Millisecond)
	}()

	// Exercise concurrent reads while the loop mutates the table.
	go func() {
		for range 50 {
			_ = table.List()
			_ = table.Generation()
			_ = table.Len()
		}
	}()

	waitForSPDP(t, func() bool {
		return table.Len() == 1
	}, "listen loop adds remote from queued packet")

	info, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing after listen add")
	}

	if info.LastSeq != 1 {
		t.Fatalf("seq = %d, want 1", info.LastSeq)
	}

	rx.push(bye)

	waitForSPDP(t, func() bool {
		return table.Len() == 0
	}, "listen loop removes remote on dispose")

	waitForSPDPLoopCancel(t, cancel, done)
}

// TestRemoteTableListenLoopSweepsExpired checks sweep removes expired leases.
func TestRemoteTableListenLoopSweepsExpired(t *testing.T) {
	table := NewRemoteTable(nil)
	guid := testGUID(0xAC)
	alive := mustMarshalAlive(t, guid, 0, 1, 40*time.Millisecond)

	rx := newSPDPLoopReceiver()
	rx.push(alive)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- table.ListenLoop(ctx, rx, 10*time.Millisecond)
	}()

	waitForSPDP(t, func() bool {
		return table.Len() == 1
	}, "listen loop adds remote before sweep")

	waitForSPDP(t, func() bool {
		return table.Len() == 0
	}, "listen loop sweeps expired lease")

	waitForSPDPLoopCancel(t, cancel, done)
}

// TestRemoteTableListenLoopRejectsBadArgs checks explicit error paths.
func TestRemoteTableListenLoopRejectsBadArgs(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	rx := newSPDPLoopReceiver()
	ctx := context.Background()

	err := table.ListenLoop(ctx, nil, 10*time.Millisecond)
	if !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil receiver err = %v, want ErrNilReceiver", err)
	}

	err = table.ListenLoop(ctx, rx, 0)
	if !errors.Is(err, ErrInvalidPeriod) {
		t.Fatalf("zero sweep err = %v, want ErrInvalidPeriod", err)
	}

	err = table.ListenLoop(ctx, rx, -time.Second)
	if !errors.Is(err, ErrInvalidPeriod) {
		t.Fatalf("negative sweep err = %v, want ErrInvalidPeriod", err)
	}

	err = table.ListenLoop(nil, rx, 10*time.Millisecond) //nolint:staticcheck // testing explicit nil handling.
	if !errors.Is(err, ErrNilContext) {
		t.Fatalf("nil ctx err = %v, want ErrNilContext", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	err = table.ListenLoop(canceled, rx, 10*time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err = %v, want context.Canceled", err)
	}
}

// encodeBEParams renders params with big endian headers for tests.
//
// It mirrors rtps.EncodeParams but stores id and length big endian so
// collectParams exercises the big endian branch. Values and padding use
// the same layout as the little endian codec so decoded values compare
// directly with bytes.Equal.
func encodeBEParams(params []rtps.Param) []byte {
	var out []byte

	for _, p := range params {
		var hdr [4]byte

		binary.BigEndian.PutUint16(hdr[0:2], p.ID)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(p.Value))) //nolint:gosec // G115: test values are small.

		out = append(out, hdr[:]...)
		out = append(out, p.Value...)

		pad := (4 - len(p.Value)%4) % 4
		out = append(out, make([]byte, pad)...)
	}

	var term [4]byte

	binary.BigEndian.PutUint16(term[0:2], rtps.ParamSentinel)
	binary.BigEndian.PutUint16(term[2:4], 0)

	return append(out, term[:]...)
}

// buildBEData wraps BE params with the BE encap header for tests.
func buildBEData(inline []rtps.Parameter, payload []rtps.Param) rtps.Data {
	body := encodeBEParams(payload)

	raw := append([]byte(nil), spdpEncapPLCDRBE[:]...)
	raw = append(raw, body...)

	return rtps.Data{
		ReaderID:       rtps.EntityUnknown,
		WriterID:       rtps.EntitySPDPWriter,
		SequenceNumber: 1,
		InlineQoS:      inline,
		Payload:        raw,
	}
}

// checkCollectedParams compares decoded params to want values.
func checkCollectedParams(t *testing.T, got, want []rtps.Param) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("params len = %d, want %d", len(got), len(want))
	}

	for i := range want {
		if got[i].ID != want[i].ID {
			t.Fatalf("param %d id = %#04x, want %#04x", i, got[i].ID, want[i].ID)
		}

		if !bytes.Equal(got[i].Value, want[i].Value) {
			t.Fatalf("param %d value = %v, want %v", i, got[i].Value, want[i].Value)
		}
	}
}

// TestCollectParamsBigEndianTable checks the big endian payload branch.
func TestCollectParamsBigEndianTable(t *testing.T) {
	t.Parallel()

	guid := testGUID(0xBE)
	domainRaw := domainRawBytes(7)

	cases := []struct {
		name    string
		inline  []rtps.Parameter
		payload []rtps.Param
		want    []rtps.Param
	}{
		{
			name:    "guid only",
			payload: []rtps.Param{{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)}},
			want:    []rtps.Param{{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)}},
		},
		{
			name: "guid and domain",
			payload: []rtps.Param{
				{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)},
				{ID: pidDomainID, Value: append([]byte(nil), domainRaw[:]...)},
			},
			want: []rtps.Param{
				{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)},
				{ID: pidDomainID, Value: append([]byte(nil), domainRaw[:]...)},
			},
		},
		{
			name:    "inline merges before payload",
			inline:  []rtps.Parameter{{ID: rtps.PIDUserData, Value: []byte{0x01, 0x02, 0x03}}},
			payload: []rtps.Param{{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)}},
			want: []rtps.Param{
				{ID: rtps.PIDUserData, Value: []byte{0x01, 0x02, 0x03}},
				{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)},
			},
		},
		{
			name:    "odd length pads",
			payload: []rtps.Param{{ID: rtps.PIDUserData, Value: []byte{0xAA, 0xBB, 0xCC}}},
			want:    []rtps.Param{{ID: rtps.PIDUserData, Value: []byte{0xAA, 0xBB, 0xCC}}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := buildBEData(tc.inline, tc.payload)

			params, err := collectParams(&d)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}

			checkCollectedParams(t, params, tc.want)
		})
	}
}

// TestCollectParamsRejectsBadEncap checks unknown encap fails loudly.
func TestCollectParamsRejectsBadEncap(t *testing.T) {
	t.Parallel()

	d := rtps.Data{
		ReaderID:       rtps.EntityUnknown,
		WriterID:       rtps.EntitySPDPWriter,
		SequenceNumber: 1,
		Payload:        []byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00},
	}

	_, err := collectParams(&d)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("err = %v, want ErrInvalidSPDP", err)
	}
}

// TestDurationToPartsTable checks lease splitting and overflow.
func TestDurationToPartsTable(t *testing.T) {
	t.Parallel()

	overflow := time.Duration(uint64(math.MaxUint32)+1) * time.Second
	maxValid := time.Duration(uint64(math.MaxUint32)) * time.Second

	cases := []struct {
		name      string
		dur       time.Duration
		wantSec   uint32
		wantNanos uint32
		wantErr   error
	}{
		{name: "zero", dur: 0, wantErr: ErrInvalidLease},
		{name: "negative", dur: -time.Second, wantErr: ErrInvalidLease},
		{name: "one second", dur: time.Second, wantSec: 1, wantNanos: 0},
		{name: "with nanos", dur: 1500 * time.Millisecond, wantSec: 1, wantNanos: 500000000},
		{name: "subsecond", dur: 500 * time.Millisecond, wantSec: 0, wantNanos: 500000000},
		{name: "max uint32", dur: maxValid, wantSec: math.MaxUint32, wantNanos: 0},
		{name: "overflow", dur: overflow, wantErr: ErrInvalidLease},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sec, nanos, err := durationToParts(tc.dur)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("durationToParts: %v", err)
			}

			if sec != tc.wantSec || nanos != tc.wantNanos {
				t.Fatalf("got %d/%d, want %d/%d", sec, nanos, tc.wantSec, tc.wantNanos)
			}
		})
	}
}

// TestMarshalRejectionsTable checks marshal validation without wire change.
func TestMarshalRejectionsTable(t *testing.T) {
	t.Parallel()

	var zero GUID

	goodGUID := testGUID(0xC3)
	overflowLease := time.Duration(uint64(math.MaxUint32)+1) * time.Second

	cases := []struct {
		name    string
		alive   bool
		guid    GUID
		domain  uint32
		seq     uint64
		lease   time.Duration
		wantErr error
	}{
		{name: "alive zero prefix", alive: true, guid: zero, domain: 0, seq: 1, lease: time.Second, wantErr: ErrInvalidSPDP},
		{name: "alive bad domain", alive: true, guid: goodGUID, domain: dataplane.MaxDomainID + 1, seq: 1, lease: time.Second, wantErr: ErrInvalidSPDP},
		{name: "alive zero seq", alive: true, guid: goodGUID, domain: 0, seq: 0, lease: time.Second, wantErr: ErrInvalidSPDP},
		{name: "alive zero lease", alive: true, guid: goodGUID, domain: 0, seq: 1, lease: 0, wantErr: ErrInvalidLease},
		{name: "alive negative lease", alive: true, guid: goodGUID, domain: 0, seq: 1, lease: -time.Second, wantErr: ErrInvalidLease},
		{name: "alive overflow lease", alive: true, guid: goodGUID, domain: 0, seq: 1, lease: overflowLease, wantErr: ErrInvalidLease},
		{name: "dispose zero prefix", alive: false, guid: zero, domain: 0, seq: 1, wantErr: ErrInvalidSPDP},
		{name: "dispose bad domain", alive: false, guid: goodGUID, domain: dataplane.MaxDomainID + 1, seq: 1, wantErr: ErrInvalidSPDP},
		{name: "dispose zero seq", alive: false, guid: goodGUID, domain: 0, seq: 0, wantErr: ErrInvalidSPDP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var err error

			if tc.alive {
				_, err = MarshalAlivePacket(tc.guid, tc.domain, tc.seq, tc.lease)
			} else {
				_, err = MarshalDisposePacket(tc.guid, tc.domain, tc.seq)
			}

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestRemoteTableStaleDisposeIgnored checks stale disposes fail loudly without bumping.
//
// Dispose ordering matches the alive path: a dispose at or below the stored
// LastSeq fails with ErrStaleSPDP without bumping generation. Only a newer
// dispose removes the entry.
func TestRemoteTableStaleDisposeIgnored(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(11000, 0).UTC()
	guid := testGUID(0xD2)

	alive := mustMarshalAlive(t, guid, 0, 5, 10*time.Second)
	mustHandle(t, table, alive, base)

	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1", table.Generation())
	}

	cases := []struct {
		name    string
		seq     uint64
		wantLen int
		wantGen uint64
		wantErr error
	}{
		{name: "duplicate dispose", seq: 5, wantLen: 1, wantGen: 1, wantErr: nil},
		{name: "older dispose", seq: 3, wantLen: 1, wantGen: 1, wantErr: ErrStaleSPDP},
		{name: "newer dispose removes", seq: 6, wantLen: 0, wantGen: 2, wantErr: nil},
		{name: "dispose missing stays", seq: 6, wantLen: 0, wantGen: 2, wantErr: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bye := mustMarshalDispose(t, guid, 0, tc.seq)
			err := table.HandlePacket(bye, base)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("handle dispose %d = %v, want %v", tc.seq, err, tc.wantErr)
			}

			if table.Len() != tc.wantLen {
				t.Fatalf("len = %d, want %d", table.Len(), tc.wantLen)
			}

			if table.Generation() != tc.wantGen {
				t.Fatalf("gen = %d, want %d", table.Generation(), tc.wantGen)
			}
		})
	}

	info, ok := table.Get(guid.Prefix)
	if ok {
		t.Fatalf("entry remains with seq %d", info.LastSeq)
	}
}

// TestSPDPManualLivelinessGolden pins the 0x0034 wire bytes.
func TestSPDPManualLivelinessGolden(t *testing.T) {
	t.Parallel()

	raw, err := rtps.EncodeParams([]rtps.Param{
		{ID: rtps.PIDParticipantManualLivelinessCount, Value: []byte{0x05, 0x00, 0x00, 0x00}},
	})
	if err != nil {
		t.Fatalf("encode manual: %v", err)
	}

	want := []byte{0x34, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	if !bytes.Equal(raw, want) {
		t.Fatalf("manual golden = % X, want % X", raw, want)
	}

	back, err := rtps.DecodeParams(raw)
	if err != nil {
		t.Fatalf("decode manual: %v", err)
	}

	if len(back) != 1 || back[0].ID != rtps.PIDParticipantManualLivelinessCount {
		t.Fatalf("manual decode = %+v", back)
	}

	if got := binary.LittleEndian.Uint32(back[0].Value); got != 5 {
		t.Fatalf("manual count = %d, want 5", got)
	}
}

// TestSPDPBuiltinEndpointQosGolden pins the 0x0077 wire bytes.
func TestSPDPBuiltinEndpointQosGolden(t *testing.T) {
	t.Parallel()

	raw, err := rtps.EncodeParams([]rtps.Param{
		{ID: rtps.PIDBuiltinEndpointQos, Value: []byte{0x00, 0x00, 0x00, 0x00}},
	})
	if err != nil {
		t.Fatalf("encode builtin qos: %v", err)
	}

	want := []byte{0x77, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	if !bytes.Equal(raw, want) {
		t.Fatalf("builtin qos golden = % X, want % X", raw, want)
	}

	back, err := rtps.DecodeParams(raw)
	if err != nil {
		t.Fatalf("decode builtin qos: %v", err)
	}

	if len(back) != 1 || back[0].ID != rtps.PIDBuiltinEndpointQos {
		t.Fatalf("builtin qos decode = %+v", back)
	}
}

// TestSPDPVendorPreservation checks 0x8003, 0x8007, and 0x8019 survive a round trip.
func TestSPDPVendorPreservation(t *testing.T) {
	t.Parallel()

	params := []rtps.Param{
		{ID: rtps.PIDVendorAdlinkWriterDataLifecycle, Value: []byte{0x00, 0x00, 0x00, 0x00}},
		{ID: rtps.PIDVendorAdlinkParticipantVersionInfo, Value: bytes.Repeat([]byte{0xAB}, 8)},
		{ID: rtps.PIDVendorCycloneReceiveBufferSize, Value: []byte{0x00, 0x00, 0x10, 0x00}},
	}

	raw, err := rtps.EncodeParams(params)
	if err != nil {
		t.Fatalf("encode vendor: %v", err)
	}
	back, err := rtps.DecodeParams(raw)
	if err != nil {
		t.Fatalf("decode vendor: %v", err)
	}

	if len(back) != len(params) {
		t.Fatalf("vendor params = %d, want %d", len(back), len(params))
	}

	for i := range params {
		if back[i].ID != params[i].ID || !bytes.Equal(back[i].Value, params[i].Value) {
			t.Fatalf("vendor param %d mismatch", i)
		}
	}
}

// TestSPDPPadSkipped checks PIDPad entries never surface.
func TestSPDPPadSkipped(t *testing.T) {
	t.Parallel()

	padBlob := []byte{
		0x00, 0x00, 0x00, 0x00,
		0x16, 0x00, 0x04, 0x00, 0x01, 0x10, 0x00, 0x00,
		0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
	}

	back, err := rtps.DecodeParams(padBlob)
	if err != nil {
		t.Fatalf("decode pad: %v", err)
	}

	if len(back) != 1 || back[0].ID != rtps.PIDVendorID {
		t.Fatalf("pad decode = %+v, want single vendor", back)
	}

	guid := testGUID(0xE7)
	data := mustMarshalAlive(t, guid, 0, 11, time.Second)
	ann := mustParse(t, data)
	if ann.ManualLivelinessCount != 0 {
		t.Fatalf("default manual = %d, want 0", ann.ManualLivelinessCount)
	}

	if ann.BuiltinEndpointQos != 0 {
		t.Fatalf("default builtin QoS = %d, want 0", ann.BuiltinEndpointQos)
	}
}

// TestSPDPInfoDstUnicastMismatch pins unicast INFO_DST enforcement.
//
// A datagram naming another participant in INFO_DST drops loudly through
// HandlePacketUnicast, while the transport-agnostic HandlePacket stays
// unenforced for multicast group sockets.
func TestSPDPInfoDstUnicastMismatch(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x1C)
	var local GUIDPrefix
	for i := range local {
		local[i] = 0x2C + byte(i)
	}

	alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	err := checkSPDPInfoDstUnicast(alive, local)
	if err != nil {
		t.Fatalf("no INFO_DST check = %v, want nil", err)
	}

	header, subs, err := rtps.DecodeMessage(alive, nil)
	if err != nil {
		t.Fatalf("decode alive: %v", err)
	}

	var other GUIDPrefix
	for i := range other {
		other[i] = 0x3C + byte(i)
	}

	dst := rtps.RawSubmessage{ID: rtps.SubmessageInfoDst, Flags: rtps.FlagLittleEndian, Body: append([]byte(nil), other[:]...)}
	msg, err := rtps.EncodeMessage(header, append([]rtps.RawSubmessage{dst}, subs...))
	if err != nil {
		t.Fatalf("encode INFO_DST: %v", err)
	}

	err = checkSPDPInfoDstUnicast(msg, local)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("mismatch check = %v, want ErrInvalidSPDP", err)
	}

	table := NewRemoteTable(nil)
	now := time.Unix(9000, 0).UTC()
	err = table.HandlePacketUnicast(msg, now, local)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("unicast handle = %v, want ErrInvalidSPDP", err)
	}

	if table.Len() != 0 {
		t.Fatalf("len = %d, want 0 after INFO_DST drop", table.Len())
	}

	err = table.HandlePacket(msg, now)
	if err != nil {
		t.Fatalf("multicast-path handle = %v, want nil (INFO_DST unenforced)", err)
	}

	if table.Len() != 1 {
		t.Fatalf("len = %d, want 1 after unenforced multicast install", table.Len())
	}
}

// TestSPDPInfoDstUnicastBodyShapes pins zero-length skip and short reject.
//
// A zero-length INFO_DST is a legal RTPS no-op and processes normally; a
// short non-empty body is malformed and drops loudly; an all-zero 12 byte
// prefix is unknown and processes normally. The INFO_DST trails the DATA
// because zero octetsToNextHeader extends to the tail per 9.4.5.1.3, so a
// leading zero-length entry would claim the DATA bytes instead of staying
// empty.
func TestSPDPInfoDstUnicastBodyShapes(t *testing.T) {
	t.Parallel()

	guid := testGUID(0x1D)
	var local GUIDPrefix
	for i := range local {
		local[i] = 0x2C + byte(i)
	}

	alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	header, subs, err := rtps.DecodeMessage(alive, nil)
	if err != nil {
		t.Fatalf("decode alive: %v", err)
	}

	withBody := func(body []byte) []byte {
		t.Helper()
		dst := rtps.RawSubmessage{ID: rtps.SubmessageInfoDst, Flags: rtps.FlagLittleEndian, Body: body}
		msg, err := rtps.EncodeMessage(header, append(append([]rtps.RawSubmessage(nil), subs...), dst))
		if err != nil {
			t.Fatalf("encode INFO_DST: %v", err)
		}
		return msg
	}

	if err := checkSPDPInfoDstUnicast(withBody(nil), local); err != nil {
		t.Fatalf("zero-length INFO_DST = %v, want nil", err)
	}

	if err := checkSPDPInfoDstUnicast(withBody(make([]byte, 12)), local); err != nil {
		t.Fatalf("zero-prefix INFO_DST = %v, want nil", err)
	}

	err = checkSPDPInfoDstUnicast(withBody([]byte{0x01, 0x02, 0x03, 0x04, 0x05}), local)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("short INFO_DST = %v, want ErrInvalidSPDP", err)
	}
}

// TestSPDPDisposeTombstoneUniformWindow pins the predictable distrust window.
//
// Dispose, explicit remove, and sweep all retain now plus maxSPDPLease so a
// short remaining lease never shrinks the window. A newer dispose refreshes
// the deadline instead of keeping the old short one.
func TestSPDPDisposeTombstoneUniformWindow(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Now()
	guid := testGUID(0xA0)

	first := mustMarshalAlive(t, guid, 0, 5, 10*time.Second)
	if err := table.HandlePacket(first, base); err != nil {
		t.Fatalf("handle alive: %v", err)
	}

	bye := mustMarshalDispose(t, guid, 0, 6)
	before := time.Now()
	if err := table.HandlePacket(bye, base.Add(time.Second)); err != nil {
		t.Fatalf("handle dispose: %v", err)
	}

	seq, ok := table.TombstoneSeq(guid.Prefix)
	if !ok || seq != 6 {
		t.Fatalf("tombstone seq = %d ok=%v, want 6 true", seq, ok)
	}

	if got := table.Sweep(base.Add(time.Second)); got != 0 {
		t.Fatalf("sweep reaped live tombstone, want 0")
	}

	newer := mustMarshalDispose(t, guid, 0, 7)
	if err := table.HandlePacket(newer, base.Add(2*time.Second)); err != nil {
		t.Fatalf("handle newer dispose: %v", err)
	}

	floor := before.Add(maxSPDPLease)
	if got := table.Sweep(floor.Add(-time.Second)); got != 0 {
		t.Fatalf("sweep reaped refreshed tombstone early, want 0")
	}
}

// TestParseNewestDATASelectsHighestSequence pins multi-DATA newest selection.
//
// A datagram carrying two SPDP DATA samples with sequences 5 and 9 must
// parse as sequence 9: every DATA validates, prefix mismatches drop loudly,
// and only the highest sequence wins.
func TestParseNewestDATASelectsHighestSequence(t *testing.T) {
	t.Parallel()

	guid := testGUID(0xC1)
	lease := 10 * time.Second
	pktFive := mustMarshalAlive(t, guid, 0, 5, lease)
	pktNine := mustMarshalAlive(t, guid, 0, 9, lease)

	var drops rtps.Counter
	hdr, rawsFive, err := rtps.DecodeMessage(pktFive, &drops)
	if err != nil {
		t.Fatalf("decode five: %v", err)
	}

	_, rawsNine, err := rtps.DecodeMessage(pktNine, &drops)
	if err != nil {
		t.Fatalf("decode nine: %v", err)
	}

	combined, err := rtps.EncodeMessage(hdr, append(append([]rtps.RawSubmessage(nil), rawsFive...), rawsNine...))
	if err != nil {
		t.Fatalf("encode combined: %v", err)
	}

	ann := mustParse(t, combined)
	if ann.Sequence != 9 {
		t.Fatalf("sequence = %d, want 9 newest", ann.Sequence)
	}
}

// TestPatchDualInlinePayloadLocators pins patching both sections.
//
// A DATA sample carrying unicast locators in inline QoS and in the payload
// must patch both to the new port without touching other bytes.
func TestPatchDualInlinePayloadLocators(t *testing.T) {
	t.Parallel()

	guid := testGUID(0xC2)
	domainRaw := domainRawBytes(0)
	advertise := rtps.AdvertiseIPv4()
	locatorOld := rtps.EncodeIPv4Locator(rtps.LocatorKindUDPv4, 10001, advertise)

	guidParam := rtps.Param{ID: rtps.PIDParticipantGUID, Value: guidBytes(guid)}
	domainParam := rtps.Param{ID: pidDomainID, Value: append([]byte(nil), domainRaw[:]...)}
	leaseSec, leaseNano, err := durationToParts(10 * time.Second)
	if err != nil {
		t.Fatalf("lease parts: %v", err)
	}

	var leaseRaw [8]byte
	binary.LittleEndian.PutUint32(leaseRaw[0:4], leaseSec)
	binary.LittleEndian.PutUint32(leaseRaw[4:8], leaseNano)
	leaseParam := rtps.Param{ID: rtps.PIDParticipantLeaseDuration, Value: append([]byte(nil), leaseRaw[:]...)}
	metaParam := rtps.Param{ID: rtps.PIDMetatrafficUnicastLocator, Value: locatorOld}
	inlineParams := []rtps.Param{guidParam, domainParam, leaseParam, metaParam}

	payloadParams := []rtps.Param{guidParam, domainParam, leaseParam, metaParam}
	payloadEnc, err := encodeSPDPParams(payloadParams)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}

	inlineQoS := make([]rtps.Parameter, 0, len(inlineParams))
	for _, p := range inlineParams {
		inlineQoS = append(inlineQoS, rtps.Parameter(p))
	}

	data := rtps.Data{
		ReaderID:       rtps.EntityUnknown,
		WriterID:       rtps.EntitySPDPWriter,
		SequenceNumber: 11,
		InlineQoS:      inlineQoS,
		Payload:        payloadEnc,
	}

	sub, err := data.Submessage(true)
	if err != nil {
		t.Fatalf("data submessage: %v", err)
	}

	hdr := rtps.DefaultHeader([12]byte(guid.Prefix))
	packet, err := rtps.EncodeMessage(hdr, []rtps.RawSubmessage{sub})
	if err != nil {
		t.Fatalf("encode message: %v", err)
	}

	patched := patchSPDPLocatorPorts(packet, 23456)
	ann := mustParse(t, patched)

	if len(ann.Ports) != 2 {
		t.Fatalf("patched ports = %v, want 2 dual entries", ann.Ports)
	}

	for i, port := range ann.Ports {
		if port != 23456 {
			t.Fatalf("patched port %d = %d, want 23456", i, port)
		}
	}
}

// TestCheckSPDPInfoDstShortBodyDrops pins loud short INFO_DST handling.
func TestCheckSPDPInfoDstShortBodyDrops(t *testing.T) {
	t.Parallel()

	guid := testGUID(0xC3)
	hdr := rtps.DefaultHeader([12]byte(guid.Prefix))
	shortBody := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	data, err := rtps.EncodeMessage(hdr, []rtps.RawSubmessage{{ID: rtps.SubmessageInfoDst, Flags: 0x01, Body: shortBody}})
	if err != nil {
		t.Fatalf("encode short INFO_DST: %v", err)
	}

	err = checkSPDPInfoDstUnicast(data, guid.Prefix)
	if !errors.Is(err, ErrInvalidSPDP) {
		t.Fatalf("short INFO_DST err = %v, want ErrInvalidSPDP", err)
	}
}

// TestRemoteTableSameSeqRefreshesLease pins periodic re-announcement liveness:
// a same-seq alive refreshes LeaseExpiry without bumping generation, so a
// Cyclone-style resend extends the lease instead of letting it expire.
func TestRemoteTableSameSeqRefreshesLease(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(6000, 0).UTC()
	guid := testGUID(0xD1)

	first := mustMarshalAlive(t, guid, 0, 7, 10*time.Second)
	if err := table.HandlePacket(first, base); err != nil {
		t.Fatalf("handle first: %v", err)
	}
	info, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing entry after first")
	}
	firstExpiry := info.LeaseExpiry

	later := base.Add(9 * time.Second)
	dup := mustMarshalAlive(t, guid, 0, 7, 10*time.Second)
	if err := table.HandlePacket(dup, later); err != nil {
		t.Fatalf("handle dup: %v", err)
	}
	if table.Generation() != 1 {
		t.Fatalf("gen = %d, want 1 after same-seq refresh", table.Generation())
	}
	refreshed, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing entry after dup")
	}
	if !refreshed.LeaseExpiry.After(firstExpiry) {
		t.Fatalf("lease not refreshed: first %v refreshed %v", firstExpiry, refreshed.LeaseExpiry)
	}
	if removed := table.Sweep(base.Add(10 * time.Second)); removed != 0 {
		t.Fatalf("sweep at original expiry removed %d, want 0 after refresh", removed)
	}
	if removed := table.Sweep(later.Add(10 * time.Second)); removed != 1 {
		t.Fatalf("sweep at refreshed expiry removed %d, want 1", removed)
	}
}

// TestParseInvalidDropsRest pins 8.3.4.1 rule 6 in SPDP scan.
// A poison DATA between two valid announces must drop the trailing
// announce, preserving the entry before the poison.
func TestParseInvalidDropsRest(t *testing.T) {
	t.Parallel()

	guid := testGUID(0xC3)
	lease := 10 * time.Second
	pktFive := mustMarshalAlive(t, guid, 0, 5, lease)
	pktNine := mustMarshalAlive(t, guid, 0, 9, lease)
	var drops rtps.Counter
	hdr, rawsFive, err := rtps.DecodeMessage(pktFive, &drops)
	if err != nil {
		t.Fatalf("decode five: %v", err)
	}
	_, rawsNine, err := rtps.DecodeMessage(pktNine, &drops)
	if err != nil {
		t.Fatalf("decode nine: %v", err)
	}
	poison := rtps.RawSubmessage{ID: rtps.SubmessageData, Flags: 0x05, Body: []byte{0x01}}
	combined, err := rtps.EncodeMessage(hdr, append(append(append([]rtps.RawSubmessage(nil), rawsFive...), poison), rawsNine...))
	if err != nil {
		t.Fatalf("encode combined: %v", err)
	}
	ann := mustParse(t, combined)
	if ann.Sequence != 5 {
		t.Fatalf("sequence = %d, want 5 poison drops trailing nine", ann.Sequence)
	}
}

// mustMarshalManual marshals an alive packet with a manual count and fails on error.
func mustMarshalManual(t *testing.T, guid GUID, domain uint32, seq uint64, lease time.Duration, manual uint32) []byte {
	t.Helper()

	data, err := Spdp2MarshalAliveWithManual(guid, domain, seq, lease, manual, "")
	if err != nil {
		t.Fatalf("marshal manual alive: %v", err)
	}

	return data
}

// handleSpdpPacket feeds one packet and returns the stored record.
func handleSpdpPacket(t *testing.T, table *RemoteTable, packet []byte, at time.Time, guid GUID, what string) ParticipantInfo {
	t.Helper()

	if err := table.HandlePacket(packet, at); err != nil {
		t.Fatalf("handle %s: %v", what, err)
	}

	info, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing entry after %s", what)
	}

	return info
}

// TestRemoteTableManualLivelinessDrivesExpiry pins manual lease tracking.
//
// A positive manual count engages a manual lease: same-sequence
// duplicates without a count advance renew only the automatic lease, so
// manual silence past the lease expires the entry through Sweep even
// while automatic re-announces stay fresh. A higher count renews both.
func TestRemoteTableManualLivelinessDrivesExpiry(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(22000, 0).UTC()
	guid := testGUID(0x61)
	lease := 10 * time.Second

	install := mustMarshalManual(t, guid, 0, 1, lease, 1)
	installed := handleSpdpPacket(t, table, install, base, guid, "install")

	if installed.ManualLivelinessCount != 1 {
		t.Fatalf("manual count = %d, want 1", installed.ManualLivelinessCount)
	}

	if !installed.ManualLeaseExpiry.Equal(base.Add(lease)) {
		t.Fatalf("manual expiry = %v, want %v", installed.ManualLeaseExpiry, base.Add(lease))
	}

	refreshed := handleSpdpPacket(t, table, install, base.Add(5*time.Second), guid, "duplicate")

	if !refreshed.LeaseExpiry.Equal(base.Add(15 * time.Second)) {
		t.Fatalf("automatic expiry = %v, want %v", refreshed.LeaseExpiry, base.Add(15*time.Second))
	}

	if !refreshed.ManualLeaseExpiry.Equal(base.Add(lease)) {
		t.Fatalf("manual expiry moved to %v, want %v", refreshed.ManualLeaseExpiry, base.Add(lease))
	}

	if gen := table.Generation(); gen != 1 {
		t.Fatalf("generation = %d, want 1 after quiet duplicate", gen)
	}

	if got := table.Sweep(base.Add(11 * time.Second)); got != 1 {
		t.Fatalf("sweep manual-expired = %d, want 1", got)
	}

	if table.Len() != 0 {
		t.Fatalf("entries = %d, want 0 after manual expiry", table.Len())
	}

	reassert := mustMarshalManual(t, guid, 0, 2, lease, 2)
	handleSpdpPacket(t, table, reassert, base.Add(12*time.Second), guid, "reassert")

	if got := table.Sweep(base.Add(15 * time.Second)); got != 0 {
		t.Fatalf("sweep fresh = %d, want 0", got)
	}

	if got := table.Sweep(base.Add(23 * time.Second)); got != 1 {
		t.Fatalf("sweep expired = %d, want 1", got)
	}
}

// TestRemoteTableManualLivelinessCountZeroStaysAutomatic pins the engaged gate.
//
// A zero manual count never engages the manual lease, so only the
// automatic lease expires the entry and existing tolerance behavior is
// unchanged.
func TestRemoteTableManualLivelinessCountZeroStaysAutomatic(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	base := time.Unix(22100, 0).UTC()
	guid := testGUID(0x63)
	lease := 10 * time.Second

	install := mustMarshalManual(t, guid, 0, 1, lease, 0)
	if err := table.HandlePacket(install, base); err != nil {
		t.Fatalf("handle install: %v", err)
	}

	installed, ok := table.Get(guid.Prefix)
	if !ok {
		t.Fatalf("missing entry after install")
	}

	if !installed.ManualLeaseExpiry.IsZero() {
		t.Fatalf("manual expiry = %v, want zero for count zero", installed.ManualLeaseExpiry)
	}

	if got := table.Sweep(base.Add(9 * time.Second)); got != 0 {
		t.Fatalf("sweep fresh = %d, want 0", got)
	}

	if got := table.Sweep(base.Add(10 * time.Second)); got != 1 {
		t.Fatalf("sweep expired = %d, want 1", got)
	}
}

// spdpTestEnabledSuite builds a deny-default suite for refusal tests.
func spdpTestEnabledSuite(t *testing.T) *ddssecurity.Suite {
	t.Helper()

	suite, err := ddssecurity.NewSuite(ddssecurity.SuiteConfig{
		Enabled:                 true,
		IdentityCertificatePath: "test-cert",
		IdentityPrivateKeyPath:  "test-key",
		PermissionsCAPath:       "test-ca",
		GovernancePath:          "test-gov",
		PermissionsDocumentPath: "test-perms",
	})
	if err != nil {
		t.Fatalf("new suite: %v", err)
	}

	return suite
}

// TestRemoteTableSecuritySuiteRefusesInstall pins fail-closed install gating.
//
// An enabled suite refuses peers that fail CheckRemoteParticipant before
// they enter the participant graph: the install errors, the entry never
// appears, and no tombstone is left behind.
func TestRemoteTableSecuritySuiteRefusesInstall(t *testing.T) {
	t.Parallel()

	table := NewRemoteTable(nil)
	table.SetSecuritySuite(spdpTestEnabledSuite(t))

	guid := testGUID(0x62)
	base := time.Unix(23000, 0).UTC()
	alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

	if err := table.HandlePacket(alive, base); err == nil {
		t.Fatalf("enabled suite installed peer, want refuse")
	}

	if table.Len() != 0 {
		t.Fatalf("entries = %d, want 0 after refuse", table.Len())
	}

	if _, seen := table.TombstoneSeq(guid.Prefix); seen {
		t.Fatalf("refused install left a tombstone")
	}
}

// TestRemoteTableSecuritySuiteDisabledAllowsInstall pins tolerance mode.
//
// A nil or disabled suite installs exactly as today, preserving
// byte-identical table behavior.
func TestRemoteTableSecuritySuiteDisabledAllowsInstall(t *testing.T) {
	t.Parallel()

	for _, suite := range []*ddssecurity.Suite{nil, mustSpdpTestDisabledSuite(t)} {
		table := NewRemoteTable(nil)
		table.SetSecuritySuite(suite)

		guid := testGUID(0x64)
		base := time.Unix(23100, 0).UTC()
		alive := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)

		if err := table.HandlePacket(alive, base); err != nil {
			t.Fatalf("disabled suite handle: %v", err)
		}

		if table.Len() != 1 {
			t.Fatalf("entries = %d, want 1 for disabled suite", table.Len())
		}
	}
}

// TestRemoteTableSecuritySuiteRefusesHostileRefresh pins fail-closed refresh re-check.
//
// Enabling the suite after install turns both same-sequence lease renewal
// and newer-sequence updates hostile per DDS Security 9.4.2.4: each refuses
// through CheckRemoteParticipant, evicts the entry at once, and leaves a
// tombstone so identical re-announces stay quiet duplicates instead of
// reinstalling the refused peer.
func TestRemoteTableSecuritySuiteRefusesHostileRefresh(t *testing.T) {
	t.Parallel()

	same := NewRemoteTable(nil)
	sameGUID := testGUID(0x66)
	sameBase := time.Unix(23200, 0).UTC()
	sameFirst := mustMarshalAlive(t, sameGUID, 0, 1, 10*time.Second)
	err := same.HandlePacket(sameFirst, sameBase)
	if err != nil {
		t.Fatalf("handle install: %v", err)
	}

	same.SetSecuritySuite(spdpTestEnabledSuite(t))

	sameDup := mustMarshalAlive(t, sameGUID, 0, 1, 10*time.Second)
	err = same.HandlePacket(sameDup, sameBase.Add(time.Second))
	if err == nil {
		t.Fatalf("same-seq hostile refresh admitted, want refuse")
	}

	if same.Len() != 0 {
		t.Fatalf("entries = %d, want 0 after hostile same-seq evict", same.Len())
	}

	seq, seen := same.TombstoneSeq(sameGUID.Prefix)
	if !seen {
		t.Fatalf("hostile same-seq refresh left no tombstone")
	}

	if seq != 1 {
		t.Fatalf("tombstone seq = %d, want 1", seq)
	}

	newer := NewRemoteTable(nil)
	newerGUID := testGUID(0x67)
	newerBase := time.Unix(23300, 0).UTC()
	newerFirst := mustMarshalAlive(t, newerGUID, 0, 1, 10*time.Second)
	err = newer.HandlePacket(newerFirst, newerBase)
	if err != nil {
		t.Fatalf("handle install: %v", err)
	}

	newer.SetSecuritySuite(spdpTestEnabledSuite(t))

	newerSecond := mustMarshalAlive(t, newerGUID, 0, 2, 10*time.Second)
	err = newer.HandlePacket(newerSecond, newerBase.Add(time.Second))
	if err == nil {
		t.Fatalf("newer-seq hostile refresh admitted, want refuse")
	}

	if newer.Len() != 0 {
		t.Fatalf("entries = %d, want 0 after hostile newer-seq evict", newer.Len())
	}

	seq, seen = newer.TombstoneSeq(newerGUID.Prefix)
	if !seen {
		t.Fatalf("hostile newer-seq refresh left no tombstone")
	}

	if seq != 2 {
		t.Fatalf("tombstone seq = %d, want 2", seq)
	}
}

// TestRemoteTableSecuritySuiteDisabledAllowsRefresh pins tolerance-mode refresh.
//
// A nil or disabled suite keeps the refresh path byte-identical: a
// same-sequence re-announcement renews the lease without bumping
// generation, and a newer sequence installs with one generation bump.
func TestRemoteTableSecuritySuiteDisabledAllowsRefresh(t *testing.T) {
	t.Parallel()

	suites := []*ddssecurity.Suite{nil, mustSpdpTestDisabledSuite(t)}

	for i, suite := range suites {
		table := NewRemoteTable(nil)
		fill := byte(0x68)
		if i == 1 {
			fill = 0x69
		}
		guid := testGUID(fill)
		base := time.Unix(23400, 0).UTC()

		first := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
		err := table.HandlePacket(first, base)
		if err != nil {
			t.Fatalf("handle install: %v", err)
		}

		table.SetSecuritySuite(suite)

		dup := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
		err = table.HandlePacket(dup, base.Add(time.Second))
		if err != nil {
			t.Fatalf("tolerance same-seq refresh: %v", err)
		}

		if table.Generation() != 1 {
			t.Fatalf("generation = %d, want 1 after tolerance same-seq refresh", table.Generation())
		}

		second := mustMarshalAlive(t, guid, 0, 2, 10*time.Second)
		err = table.HandlePacket(second, base.Add(2*time.Second))
		if err != nil {
			t.Fatalf("tolerance newer-seq refresh: %v", err)
		}

		if table.Len() != 1 {
			t.Fatalf("entries = %d, want 1 after tolerance refresh", table.Len())
		}

		if table.Generation() != 2 {
			t.Fatalf("generation = %d, want 2 after tolerance newer-seq refresh", table.Generation())
		}
	}
}

// mustSpdpTestDisabledSuite builds a tolerance-mode suite.
func mustSpdpTestDisabledSuite(t *testing.T) *ddssecurity.Suite {
	t.Helper()

	suite, err := ddssecurity.NewSuite(ddssecurity.SuiteConfig{})
	if err != nil {
		t.Fatalf("new disabled suite: %v", err)
	}

	return suite
}

// TestSpdp2NegotiatedSecureAlgosSelectsAllowList pins negotiated announce labels.
//
// The selector intersects local P-256 capability with the governance
// allow-list and returns token wire names. It never consults peer values:
// token-namespace labels in the allow-list select nothing and every
// gap fails closed.
func TestSpdp2NegotiatedSecureAlgosSelectsAllowList(t *testing.T) {
	t.Parallel()

	cert := &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}
	allowed := []string{"ECDSA+P256+SHA256", "ECDHE-CEUM+P256", "AES128+GCM"}

	dsign, kagree, err := Spdp2NegotiatedSecureAlgos(allowed, cert)
	if err != nil {
		t.Fatalf("negotiate P-256: %v", err)
	}

	if dsign != "ECDSA-SHA256" || kagree != "ECDH+prime256v1-CEUM" {
		t.Fatalf("negotiated = (%q, %q), want (ECDSA-SHA256, ECDH+prime256v1-CEUM)", dsign, kagree)
	}

	for name, args := range map[string]struct {
		allowed []string
		cert    *x509.Certificate
	}{
		"empty allow-list": {nil, cert},
		"partial overlap":  {[]string{"ECDSA+P256+SHA256"}, cert},
		"token namespace":  {[]string{"ECDSA-SHA256", "ECDH+prime256v1-CEUM"}, cert},
		"nil identity":     {allowed, nil},
		"p384 curve":       {[]string{"ECDSA+P384+SHA384", "ECDHE-CEUM+P384"}, &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P384()}}},
		"unknown key":      {allowed, &x509.Certificate{}},
	} {
		if _, _, err := Spdp2NegotiatedSecureAlgos(args.allowed, args.cert); !errors.Is(err, ErrSpdp2UnnegotiatedAlgo) {
			t.Fatalf("%s err = %v, want ErrSpdp2UnnegotiatedAlgo", name, err)
		}
	}
}

// TestSpdpAtomicRouteTableAgreement pins route and table agreement.
//
// The atomic ingest path holds the backend plus table locks across the
// stale check, the route write, and the table advance, so concurrent
// reordered announces never leave a route without its table entry. The
// legacy snoop plus HandlePacket sequence advances the two separately
// and still needs the backend-owned unification to this path.
func TestSpdpAtomicRouteTableAgreement(t *testing.T) {
	t.Parallel()

	backend := &Backend{remotes: NewRemoteTable(nil)}
	guid := testGUID(0x71)
	base := time.Unix(33000, 0).UTC()

	first := mustMarshalAlive(t, guid, 0, 1, 10*time.Second)
	backend.handleSpdpBytesOnce(first, 0, nil, base)

	packets := make([][]byte, 0, 8)
	for seq := uint64(2); seq <= 9; seq++ {
		packets = append(packets, mustMarshalAlive(t, guid, 0, seq, 10*time.Second))
	}

	var wg sync.WaitGroup

	for i := range packets {
		wg.Add(1)

		go func(data []byte, at time.Time) {
			defer wg.Done()
			backend.handleSpdpBytesOnce(data, 0, nil, at)
		}(packets[i], base.Add(time.Duration(i)*time.Second))
	}

	wg.Wait()

	backend.mu.Lock()
	_, routeSeen := backend.routes[guid.Prefix]
	backend.mu.Unlock()

	_, tableSeen := backend.remotes.Get(guid.Prefix)
	if routeSeen != tableSeen {
		t.Fatalf("route=%v table=%v disagree, want agreement", routeSeen, tableSeen)
	}

	if !tableSeen {
		t.Fatalf("atomic ingest lost the prefix")
	}

	dispose := mustMarshalDispose(t, guid, 0, 10)
	backend.handleSpdpBytesOnce(dispose, 0, nil, base.Add(time.Minute))

	stale := mustMarshalAlive(t, guid, 0, 5, 10*time.Second)
	backend.handleSpdpBytesOnce(stale, 0, nil, base.Add(2*time.Minute))

	backend.mu.Lock()
	_, routeAfter := backend.routes[guid.Prefix]
	backend.mu.Unlock()

	if routeAfter {
		t.Fatalf("stale alive reinstalled the route")
	}

	if _, seen := backend.remotes.Get(guid.Prefix); seen {
		t.Fatalf("stale alive reinstalled the entry")
	}

	if _, seen := backend.remotes.TombstoneSeq(guid.Prefix); !seen {
		t.Fatalf("dispose left no tombstone")
	}
}
