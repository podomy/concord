// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/rtps"
	ddssecurity "github.com/podomy/concord/internal/dataplane/dds/security"
)

// mustSEDPIndexWithPrefix returns an index with a distinct prefix for tests.
func mustSEDPIndexWithPrefix(t *testing.T, prefixByte byte) *SEDPIndex {
	t.Helper()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = prefixByte + byte(i)
	}

	idx, err := NewSEDPIndex(prefix, 0)
	if err != nil {
		t.Fatalf("new index: %v", err)
	}

	return idx
}

// mustSEDPWriter declares a String writer and fails the test on error.
func mustSEDPWriter(t *testing.T, idx *SEDPIndex, rosTopic, typeHash string) SEDPEndpoint {
	t.Helper()

	ep, err := idx.DeclareWriter(rosTopic, "std_msgs__msg__String", typeHash, nil)
	if err != nil {
		t.Fatalf("declare writer: %v", err)
	}

	return ep
}

// mustSEDPReader declares a String reader and fails the test on error.
func mustSEDPReader(t *testing.T, idx *SEDPIndex, rosTopic, typeHash string) SEDPEndpoint {
	t.Helper()

	ep, err := idx.DeclareReader(rosTopic, "std_msgs__msg__String", typeHash, nil)
	if err != nil {
		t.Fatalf("declare reader: %v", err)
	}

	return ep
}

// mustDecodeFixtureHex decodes a hex fixture and fails the test on error.
func mustDecodeFixtureHex(t *testing.T, raw string) []byte {
	t.Helper()

	data, err := hex.DecodeString(strings.Join(strings.Fields(raw), ""))
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	return data
}

// fakeSEDPSender records DATA bytes sent through the SEDP sender.
type fakeSEDPSender struct {
	mu   sync.Mutex
	sent [][]byte
}

// SendSEDP records one DATA sample with a copy.
func (f *fakeSEDPSender) SendSEDP(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("sedp_test: send context done: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.sent = append(f.sent, append([]byte(nil), data...))

	return nil
}

// count returns the number of recorded samples.
func (f *fakeSEDPSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.sent)
}

// snapshot returns copies of the recorded samples.
func (f *fakeSEDPSender) snapshot() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([][]byte, len(f.sent))
	for i, raw := range f.sent {
		out[i] = append([]byte(nil), raw...)
	}

	return out
}

// fakeSEDPReceiver replays queued DATA bytes through the receiver.
type fakeSEDPReceiver struct {
	mu    sync.Mutex
	queue [][]byte
}

// push queues one DATA sample with a copy.
func (f *fakeSEDPReceiver) push(data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.queue = append(f.queue, append([]byte(nil), data...))
}

// ReceiveSEDP returns the next queued sample or an empty slice.
func (f *fakeSEDPReceiver) ReceiveSEDP(ctx context.Context) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("sedp_test: receive context done: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.queue) == 0 {
		return []byte{}, nil
	}

	next := f.queue[0]
	f.queue = f.queue[1:]

	return append([]byte(nil), next...), nil
}

// checkSEDPWriterMapping asserts topic and type mapping agree.
func checkSEDPWriterMapping(t *testing.T, ep SEDPEndpoint) {
	t.Helper()

	if ep.DDSTopic != "rt/chatter" {
		t.Fatalf("dds topic = %q, want rt/chatter", ep.DDSTopic)
	}

	if ep.ROSTopic != "/chatter" {
		t.Fatalf("ros topic = %q, want /chatter", ep.ROSTopic)
	}

	if ep.TypeDDS != "std_msgs::msg::dds_::String_" {
		t.Fatalf("dds type = %q", ep.TypeDDS)
	}

	if ep.Kind != TopicKindTopic {
		t.Fatalf("kind = %q, want topic", ep.Kind)
	}

	ddsTopic, err := TopicName("/chatter", false)
	if err != nil {
		t.Fatalf("topic name: %v", err)
	}

	if ddsTopic != ep.DDSTopic {
		t.Fatalf("topic name = %q, want %q", ddsTopic, ep.DDSTopic)
	}

	decodedROS, kind, err := ParseTopicName(ep.DDSTopic)
	if err != nil {
		t.Fatalf("parse topic: %v", err)
	}

	if decodedROS != ep.ROSTopic || kind != TopicKindTopic {
		t.Fatalf("parse = (%q, %q)", decodedROS, kind)
	}

	decodedIDL, err := DemangleTypeName(ep.TypeDDS)
	if err != nil {
		t.Fatalf("demangle: %v", err)
	}

	if decodedIDL != "std_msgs__msg__String" {
		t.Fatalf("demangled = %q", decodedIDL)
	}
}

// checkSEDPWriterRoundTrip asserts serialize and parse agree.
func checkSEDPWriterRoundTrip(t *testing.T, ep SEDPEndpoint) {
	t.Helper()

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	if string(data[0:4]) != sedpRTPSMagic {
		t.Fatalf("magic = %q, want RTPS", data[0:4])
	}

	decoded, err := ParseSEDPDATA(data)
	if err != nil {
		t.Fatalf("parse data: %v", err)
	}

	checkSEDPParsedEndpoint(t, decoded, ep)
}

// checkSEDPParsedEndpoint asserts a parsed endpoint matches the declared one.
func checkSEDPParsedEndpoint(t *testing.T, decoded, ep SEDPEndpoint) {
	t.Helper()

	if decoded.ROSTopic != ep.ROSTopic || decoded.DDSTopic != ep.DDSTopic {
		t.Fatalf("round trip topic = (%q, %q)", decoded.ROSTopic, decoded.DDSTopic)
	}

	if decoded.TypeDDS != ep.TypeDDS || decoded.TypeIDL != ep.TypeIDL {
		t.Fatalf("round trip type = (%q, %q)", decoded.TypeDDS, decoded.TypeIDL)
	}

	if decoded.TypeHash != ep.TypeHash {
		t.Fatalf("round trip hash = %q, want %q", decoded.TypeHash, ep.TypeHash)
	}

	if decoded.IsReader != ep.IsReader {
		t.Fatalf("round trip reader flag = %v", decoded.IsReader)
	}

	if decoded.DomainID != ep.DomainID {
		t.Fatalf("round trip domain = %d", decoded.DomainID)
	}

	if !decoded.ID.Equal(ep.ID) {
		t.Fatalf("round trip guid mismatch")
	}

	if !bytes.Equal(decoded.QoS, ep.QoS) {
		t.Fatalf("round trip qos = %x, want %x", decoded.QoS, ep.QoS)
	}
}

func TestSEDPDeclareWriterMappingReuse(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0x10)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	checkSEDPWriterMapping(t, ep)
	checkSEDPWriterRoundTrip(t, ep)
}

// TestSEDPDeclareEntityNumbering checks user entities avoid builtin ids.
func TestSEDPDeclareEntityNumbering(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0x20)

	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")

	if writer.ID.Entity[3] != sedpUserWriterKind {
		t.Fatalf("writer kind = %#x, want %#x", writer.ID.Entity[3], sedpUserWriterKind)
	}

	if reader.ID.Entity[3] != sedpUserReaderKind {
		t.Fatalf("reader kind = %#x, want %#x", reader.ID.Entity[3], sedpUserReaderKind)
	}

	if writer.ID.Equal(reader.ID) {
		t.Fatalf("writer and reader share GUID %s", writer.ID.String())
	}

	counterOf := func(e SEDPEntityID) uint32 {
		return uint32(e[0])<<16 | uint32(e[1])<<8 | uint32(e[2])
	}

	if counterOf(writer.ID.Entity) < sedpUserEntityBase {
		t.Fatalf("writer counter below base")
	}

	if counterOf(reader.ID.Entity) < sedpUserEntityBase {
		t.Fatalf("reader counter below base")
	}

	if counterOf(writer.ID.Entity) == counterOf(reader.ID.Entity) {
		t.Fatalf("writer and reader share counter")
	}

	locals := idx.LocalEndpoints()
	if len(locals) != 2 {
		t.Fatalf("locals = %d, want 2", len(locals))
	}
}

// checkSEDPRemoteAdd asserts first upsert stores and bumps generation.
func checkSEDPRemoteAdd(t *testing.T, local *SEDPIndex, writer SEDPEndpoint) {
	t.Helper()

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1", got)
	}

	remotes := local.RemoteEndpoints()
	if len(remotes) != 1 {
		t.Fatalf("remotes = %d, want 1", len(remotes))
	}
}

// checkSEDPRemoteNoop asserts identical upsert changes nothing.
func checkSEDPRemoteNoop(t *testing.T, local *SEDPIndex, writer SEDPEndpoint) {
	t.Helper()

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation after no-op = %d, want 1", got)
	}
}

// checkSEDPRemoteChange asserts changed upsert bumps generation.
func checkSEDPRemoteChange(t *testing.T, local *SEDPIndex, writer SEDPEndpoint) {
	t.Helper()

	changed := writer
	changed.TypeHash = "RIHS01_other"

	err := local.UpsertRemote(changed)
	if err != nil {
		t.Fatalf("changed upsert: %v", err)
	}

	if got := local.Generation(); got != 2 {
		t.Fatalf("generation after change = %d, want 2", got)
	}
}

// checkSEDPRemoteRemove asserts remove bumps once then misses cleanly.
func checkSEDPRemoteRemove(t *testing.T, local *SEDPIndex, writer SEDPEndpoint) {
	t.Helper()

	if removed := local.RemoveRemote(writer.ID); !removed {
		t.Fatalf("remove returned false, want true")
	}

	if got := local.Generation(); got != 3 {
		t.Fatalf("generation after remove = %d, want 3", got)
	}

	if removed := local.RemoveRemote(writer.ID); removed {
		t.Fatalf("second remove returned true, want false")
	}

	if got := local.Generation(); got != 3 {
		t.Fatalf("generation after miss = %d, want 3", got)
	}

	if n := len(local.RemoteEndpoints()); n != 0 {
		t.Fatalf("remotes = %d, want 0", n)
	}
}

// TestSEDPUpsertRemoveRemote checks remote add, no-op, and delete.
func TestSEDPUpsertRemoveRemote(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0x30)
	peer := mustSEDPIndexWithPrefix(t, 0x40)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	checkSEDPRemoteAdd(t, local, writer)
	checkSEDPRemoteNoop(t, local, writer)
	checkSEDPRemoteChange(t, local, writer)
	checkSEDPRemoteRemove(t, local, writer)
}

// TestSEDPEndpointsMatchTable checks the topic type hash domain predicate.
func TestSEDPEndpointsMatchTable(t *testing.T) {
	t.Parallel()

	baseReader := SEDPEndpoint{
		ROSTopic: "/chatter",
		DDSTopic: "rt/chatter",
		Kind:     TopicKindTopic,
		TypeDDS:  "std_msgs::msg::dds_::String_",
		TypeIDL:  "std_msgs__msg__String",
		TypeHash: "RIHS01_abc",
		DomainID: 0,
		IsReader: true,
	}

	baseWriter := SEDPEndpoint{
		ROSTopic: "/chatter",
		DDSTopic: "rt/chatter",
		Kind:     TopicKindTopic,
		TypeDDS:  "std_msgs::msg::dds_::String_",
		TypeIDL:  "std_msgs__msg__String",
		TypeHash: "RIHS01_abc",
		DomainID: 0,
		IsReader: false,
	}

	cases := []struct {
		name   string
		reader SEDPEndpoint
		writer SEDPEndpoint
		want   bool
	}{
		{name: "match", reader: baseReader, writer: baseWriter, want: true},
		{name: "hash mismatch no-match", reader: baseReader, writer: sedpWithHash(baseWriter, "RIHS01_other"), want: false},
		{name: "topic mismatch no-match", reader: baseReader, writer: sedpWithROSTopic(baseWriter, "/other"), want: false},
		{name: "dds topic mismatch no-match", reader: baseReader, writer: sedpWithDDSTopic(baseWriter, "rt/other"), want: false},
		{name: "type mismatch no-match", reader: baseReader, writer: sedpWithType(baseWriter, "std_msgs::msg::dds_::Bool_"), want: false},
		{name: "domain mismatch no-match", reader: baseReader, writer: sedpWithDomain(baseWriter, 1), want: false},
		{name: "remote reader no-match", reader: baseReader, writer: sedpWithReaderFlag(baseWriter, true), want: false},
		{name: "local writer no-match", reader: sedpWithReaderFlag(baseReader, false), writer: baseWriter, want: false},
		{name: "empty hash matches empty", reader: sedpWithHash(baseReader, ""), writer: sedpWithHash(baseWriter, ""), want: true},
		// Empty hash wildcards for Humble pre-hash peers.
		{name: "empty vs set hash match", reader: sedpWithHash(baseReader, ""), writer: baseWriter, want: true},
		{name: "set vs empty hash match", reader: baseReader, writer: sedpWithHash(baseWriter, ""), want: true},
	}

	for _, tc := range cases {
		got := SEDPEndpointsMatch(tc.reader, tc.writer)
		if got != tc.want {
			t.Errorf("%s: match = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// sedpWithHash returns a copy with a replaced type hash.
func sedpWithHash(ep SEDPEndpoint, hash string) SEDPEndpoint {
	ep.TypeHash = hash

	return ep
}

// sedpWithROSTopic returns a copy with a replaced ROS topic.
func sedpWithROSTopic(ep SEDPEndpoint, topic string) SEDPEndpoint {
	ep.ROSTopic = topic

	return ep
}

// sedpWithDDSTopic returns a copy with a replaced DDS topic.
func sedpWithDDSTopic(ep SEDPEndpoint, topic string) SEDPEndpoint {
	ep.DDSTopic = topic

	return ep
}

// sedpWithType returns a copy with a replaced DDS type.
func sedpWithType(ep SEDPEndpoint, dtype string) SEDPEndpoint {
	ep.TypeDDS = dtype

	return ep
}

// sedpWithDomain returns a copy with a replaced domain.
func sedpWithDomain(ep SEDPEndpoint, domain uint32) SEDPEndpoint {
	ep.DomainID = domain

	return ep
}

// sedpWithReaderFlag returns a copy with a replaced reader flag.
func sedpWithReaderFlag(ep SEDPEndpoint, isReader bool) SEDPEndpoint {
	ep.IsReader = isReader

	return ep
}

// TestSEDPMatchingWriters checks reader to writer lookup through the index.
func TestSEDPMatchingWriters(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0x50)
	peer := mustSEDPIndexWithPrefix(t, 0x60)

	reader := mustSEDPReader(t, local, "/chatter", "RIHS01_abc")

	good := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")
	badHash := mustSEDPWriter(t, peer, "/chatter", "RIHS01_other")

	badHash.ID.Entity[2]++

	otherPeer := mustSEDPIndexWithPrefix(t, 0x70)
	otherTopic := mustSEDPWriter(t, otherPeer, "/other", "RIHS01_abc")

	for _, ep := range []SEDPEndpoint{good, badHash, otherTopic} {
		err := local.UpsertRemote(ep)
		if err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}

	matched, err := local.MatchingWriters(reader.ID)
	if err != nil {
		t.Fatalf("matching writers: %v", err)
	}

	if len(matched) != 1 {
		t.Fatalf("matched = %d, want 1", len(matched))
	}

	if !matched[0].ID.Equal(good.ID) {
		t.Fatalf("matched wrong writer")
	}

	_, err = local.MatchingWriters(good.ID)
	if err == nil {
		t.Fatalf("matching unknown reader succeeded, want error")
	}

	writerLocal := mustSEDPWriter(t, local, "/chatter", "RIHS01_abc")

	_, err = local.MatchingWriters(writerLocal.ID)
	if !errors.Is(err, ErrSEDPInvalidEndpoint) {
		t.Fatalf("matching local writer = %v, want ErrSEDPInvalidEndpoint", err)
	}
}

// TestSEDPGenerationHookFires checks the hook runs on remote mutations.
func TestSEDPGenerationHookFires(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0x80)
	peer := mustSEDPIndexWithPrefix(t, 0x90)

	var mu sync.Mutex

	var calls []uint64

	local.SetOnChange(func(gen uint64) {
		mu.Lock()
		defer mu.Unlock()

		calls = append(calls, gen)
	})

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	err = local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("no-op upsert: %v", err)
	}

	removed := local.RemoveRemote(writer.ID)
	if !removed {
		t.Fatalf("remove returned false")
	}

	removed = local.RemoveRemote(writer.ID)
	if removed {
		t.Fatalf("second remove returned true")
	}

	mu.Lock()
	defer mu.Unlock()

	if len(calls) != 2 {
		t.Fatalf("hook calls = %d, want 2", len(calls))
	}

	if calls[0] != 1 || calls[1] != 2 {
		t.Fatalf("hook calls = %v, want [1 2]", calls)
	}
}

// TestSEDPSenderReceiverInterfaces checks DATA flows through byte interfaces.
func TestSEDPSenderReceiverInterfaces(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA0)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	var sender SEDPSender = &fakeSEDPSender{}
	err = sender.SendSEDP(context.Background(), data)
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	fake, ok := sender.(*fakeSEDPSender)
	if !ok {
		t.Fatalf("sender has unexpected type")
	}

	if fake.count() != 1 {
		t.Fatalf("sent = %d, want 1", fake.count())
	}

	var receiver SEDPReceiver = &fakeSEDPReceiver{}

	rx, ok := receiver.(*fakeSEDPReceiver)
	if !ok {
		t.Fatalf("receiver has unexpected type")
	}

	rx.push(data)

	backBytes, err := receiver.ReceiveSEDP(context.Background())
	if err != nil {
		t.Fatalf("receive: %v", err)
	}

	if !bytes.Equal(backBytes, data) {
		t.Fatalf("receiver bytes differ")
	}

	decoded, err := ParseSEDPDATA(backBytes)
	if err != nil {
		t.Fatalf("parse received: %v", err)
	}

	if decoded.ROSTopic != "/chatter" {
		t.Fatalf("received topic = %q", decoded.ROSTopic)
	}
}

// mustMutateSEDP returns a copy of raw with one byte range replaced.
func mustMutateSEDP(t *testing.T, raw []byte, off int, patch []byte) []byte {
	t.Helper()

	if off < 0 || off+len(patch) > len(raw) {
		t.Fatalf("patch [%d:%d] out of %d", off, off+len(patch), len(raw))
	}

	out := append([]byte(nil), raw...)
	copy(out[off:], patch)

	return out
}

// TestSEDPParseRejectsBad checks malformed samples are rejected.
func TestSEDPParseRejectsBad(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xB0)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	good, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	badMagic := mustMutateSEDP(t, good, 0, []byte{'X', 'X', 'X', 'X'})
	badMajor := mustMutateSEDP(t, good, sedpRTPSMajorOff, []byte{0x03})
	truncatedHeader := good[:10]
	truncatedSubmessage := good[:sedpRTPSHeaderLen+2]
	overrunLength := mustMutateSEDP(t, good, sedpRTPSHeaderLen+sedpSubmessageLengthOff, []byte{0xFF, 0xFF})

	shortDATA := append([]byte(nil), good[:sedpRTPSHeaderLen]...)
	shortDATA = append(shortDATA, sedpSubmessageDATA, sedpFlagLittleEndian|sedpFlagDataPresent, 0x04, 0x00, 0x01, 0x02, 0x03, 0x04)

	nonEndpointWriter := mustMutateSEDP(t, good, sedpRTPSHeaderLen+sedpSubmessageHeaderLen+sedpDATAWriterOff, []byte{0x00, 0x01, 0x00, 0xC1})

	noInlineNoPayload := append([]byte(nil), good[:sedpRTPSHeaderLen]...)
	noInlineNoPayload = append(noInlineNoPayload, sedpSubmessageDATA, sedpFlagLittleEndian)
	noInlineNoPayload = binary.LittleEndian.AppendUint16(noInlineNoPayload, sedpDataFixedLen)
	noInlineNoPayload = append(noInlineNoPayload, make([]byte, sedpDataFixedLen)...)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "short", data: []byte{1, 2, 3}},
		{name: "bad magic", data: badMagic},
		{name: "bad major", data: badMajor},
		{name: "truncated header", data: truncatedHeader},
		{name: "truncated submessage", data: truncatedSubmessage},
		{name: "overrun length", data: overrunLength},
		{name: "short DATA", data: shortDATA},
		{name: "non endpoint writer", data: nonEndpointWriter},
		{name: "no inline no payload", data: noInlineNoPayload},
	} {
		_, err := ParseSEDPDATA(tc.data)
		if err == nil {
			t.Errorf("%s: parse succeeded, want error", tc.name)
		}
	}
}

// mustSEDPMessage wraps one DATA body in an RTPS message for tests.
func mustSEDPMessage(t *testing.T, prefix SEDPGUIDPrefix, flags byte, body []byte) []byte {
	t.Helper()

	return mustSEDPMessageOrder(t, prefix, flags, body, true)
}

// mustSEDPMessageOrder wraps one DATA body with the given byte order.
//
// The submessage length follows the requested order: big endian when the
// flags omit the little endian bit.
func mustSEDPMessageOrder(t *testing.T, prefix SEDPGUIDPrefix, flags byte, body []byte, littleEndian bool) []byte {
	t.Helper()

	if len(body) > sedpMaxBodyLen {
		t.Fatalf("body %d above %d", len(body), sedpMaxBodyLen)
	}

	out := make([]byte, 0, sedpRTPSHeaderLen+sedpSubmessageHeaderLen+len(body))
	out = append(out, sedpRTPSMagic...)
	out = append(out, sedpRTPSMajor, sedpRTPSMinor, sedpVendorID0, sedpVendorID1)
	out = append(out, prefix[:]...)
	out = append(out, sedpSubmessageDATA, flags)

	if littleEndian {
		out = binary.LittleEndian.AppendUint16(out, uint16(len(body))) //nolint:gosec // G115: length checked above
	} else {
		out = binary.BigEndian.AppendUint16(out, uint16(len(body))) //nolint:gosec // G115: length checked above
	}

	out = append(out, body...)

	return out
}

// mustSEDPDataBody builds the fixed DATA prefix plus inline params for tests.
func mustSEDPDataBody(writer SEDPEntityID, params []rtps.Param) []byte {
	return mustSEDPDataBodyOrder(writer, params, true)
}

// mustSEDPDataBodyOrder builds the DATA prefix plus params in one byte order.
//
// Params encode little endian then shift to big endian on request, so
// value bytes must already carry the requested order.
func mustSEDPDataBodyOrder(writer SEDPEntityID, params []rtps.Param, littleEndian bool) []byte {
	encoded, err := rtps.EncodeParams(params)
	if err != nil {
		panic("rtps test: encode params: " + err.Error())
	}
	if !littleEndian {
		encoded = sedpSwapParamOrder(encoded)
	}

	body := make([]byte, 0, sedpDataFixedLen+len(encoded))
	body = append(body, sedpDATAReserved, sedpDATAReserved)

	if littleEndian {
		body = binary.LittleEndian.AppendUint16(body, sedpOctetsToInlineQoS)
	} else {
		body = binary.BigEndian.AppendUint16(body, sedpOctetsToInlineQoS)
	}

	body = append(body, sedpEntityUnknown[:]...)
	body = append(body, writer[:]...)

	if littleEndian {
		body = binary.LittleEndian.AppendUint64(body, 1)
	} else {
		body = binary.BigEndian.AppendUint64(body, 1)
	}

	body = append(body, encoded...)

	return body
}

// sedpEncodeBECDRString renders a CDR string in big endian order for tests.
func sedpEncodeBECDRString(s string) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(s)+1)) //nolint:gosec // G115: test strings are short
	out = append(out, s...)

	return append(out, 0x00)
}

// sedpEncodeBEOctetSequence renders a CDR octet sequence in big endian for tests.
func sedpEncodeBEOctetSequence(raw string) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(raw))) //nolint:gosec // G115: test strings are short

	return append(out, raw...)
}

// TestSEDPParseRejectsMissingIdentity checks identity params are required.
func TestSEDPParseRejectsMissingIdentity(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xB1)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	build := func(t *testing.T, params []rtps.Param) []byte {
		t.Helper()

		body := mustSEDPDataBody(sedpPublicationsWriter, params)

		return mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, body)
	}

	full := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	})

	topicOnly := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
	})

	typeOnly := build(t, []rtps.Param{
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
	})

	badNUL := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: []byte{0x04, 0x00, 0x00, 0x00, 'r', 't', 'x', 'x'}},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	})

	zeroEntity := ep.ID
	zeroEntity.Entity = SEDPEntityID{}

	zeroGUID := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(zeroEntity)},
	})

	mismatchUserdata := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
		{ID: rtps.PIDUserData, Value: sedpEncodeOctetSequence([]byte("typehash=h;dds_topic=rt/other;domain=0"))},
	})

	badDomain := build(t, []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
		{ID: rtps.PIDUserData, Value: sedpEncodeOctetSequence([]byte("typehash=h;dds_topic=rt/chatter;domain=999"))},
	})

	decoded, err := ParseSEDPDATA(full)
	if err != nil {
		t.Fatalf("parse full: %v", err)
	}

	if decoded.DDSTopic != "rt/chatter" || decoded.TypeHash != "" {
		t.Fatalf("full = (%q, %q)", decoded.DDSTopic, decoded.TypeHash)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "topic only", data: topicOnly},
		{name: "type only", data: typeOnly},
		{name: "missing NUL", data: badNUL},
		{name: "zero entity", data: zeroGUID},
		{name: "dds topic mismatch", data: mismatchUserdata},
		{name: "bad domain", data: badDomain},
	} {
		_, err := ParseSEDPDATA(tc.data)
		if err == nil {
			t.Errorf("%s: parse succeeded, want error", tc.name)
		}
	}
}

// TestSEDPDeclareRejectsBad checks invalid declares return explicit errors.
func TestSEDPDeclareRejectsBad(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC0)

	_, err := idx.DeclareWriter("", "std_msgs__msg__String", "RIHS01_abc", nil)
	if err == nil {
		t.Fatalf("empty topic succeeded, want error")
	}

	_, err = idx.DeclareWriter("/chatter", "broken", "RIHS01_abc", nil)
	if err == nil {
		t.Fatalf("broken type succeeded, want error")
	}

	_, err = idx.DeclareWriter("/chatter", "std_msgs__msg__String", "bad;hash", nil)
	if err == nil {
		t.Fatalf("separator hash succeeded, want error")
	}

	_, err = NewSEDPIndex(SEDPGUIDPrefix{}, 999)
	if !errors.Is(err, ErrSEDPInvalidDomain) {
		t.Fatalf("bad domain = %v, want ErrSEDPInvalidDomain", err)
	}

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	badQoS := ep
	badQoS.QoS = []byte{1, 2, 3}

	data, err := SerializeSEDPDATA(badQoS)
	if err != nil {
		t.Fatalf("serialize with qos: %v", err)
	}

	decoded, err := ParseSEDPDATA(data)
	if err != nil {
		t.Fatalf("parse with qos: %v", err)
	}

	if !bytes.Equal(decoded.QoS, []byte{1, 2, 3}) {
		t.Fatalf("qos = %v", decoded.QoS)
	}

	if !strings.Contains(decoded.DDSTopic, "rt/") {
		t.Fatalf("dds topic %q misses rt prefix", decoded.DDSTopic)
	}
}

// waitForSEDP polls cond until true or the timeout expires.
func waitForSEDP(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	if !cond() {
		t.Fatalf("timeout waiting: %s", msg)
	}
}

// waitForSEDPLoopCancel cancels the loop and waits for ctx.Err.
func waitForSEDPLoopCancel(t *testing.T, cancel context.CancelFunc, errCh <-chan error) {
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

// collectSEDPGUIDs parses samples and returns GUID strings.
//
// Topics announce samples carry no endpoint GUID and are skipped: the
// announce loop sends TopicBuiltinTopicData alongside endpoint DATA, so
// callers asserting endpoint coverage must not trip on topic samples.
// Genuinely malformed samples still fail the test.
func collectSEDPGUIDs(t *testing.T, raws [][]byte) map[string]bool {
	t.Helper()

	seen := make(map[string]bool, len(raws))

	for _, raw := range raws {
		ep, err := ParseSEDPDATA(raw)
		if err != nil {
			if _, topicErr := ParseSEDPTopicsDATA(raw); topicErr == nil {
				continue
			}

			t.Fatalf("parse announced: %v", err)
		}

		seen[ep.ID.String()] = true
	}

	return seen
}

// TestSEDPAnnounceLoopEmitsLocalsThenStops checks initial publish and stop.
func TestSEDPAnnounceLoopEmitsLocalsThenStops(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xD0)

	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")

	sender := &fakeSEDPSender{}

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- idx.AnnounceLoop(ctx, sender)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return sender.count() >= 2
	}, "initial announce of 2 locals")

	waitForSEDPLoopCancel(t, cancel, errCh)

	seen := collectSEDPGUIDs(t, sender.snapshot())
	if !seen[writer.ID.String()] {
		t.Fatalf("initial announce misses writer %s", writer.ID.String())
	}

	if !seen[reader.ID.String()] {
		t.Fatalf("initial announce misses reader %s", reader.ID.String())
	}
}

// TestSEDPAnnounceLoopReannouncesOnLocalChange checks a declare triggers send.
func TestSEDPAnnounceLoopReannouncesOnLocalChange(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xD1)

	first := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	sender := &fakeSEDPSender{}

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- idx.AnnounceLoop(ctx, sender)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return sender.count() >= 1
	}, "initial announce of 1 local")

	base := sender.count()

	second := mustSEDPReader(t, idx, "/other", "RIHS01_other")

	waitForSEDP(t, 3*time.Second, func() bool {
		return sender.count() >= base+2
	}, "re-announce after local declare")

	waitForSEDPLoopCancel(t, cancel, errCh)

	seen := collectSEDPGUIDs(t, sender.snapshot())
	if !seen[first.ID.String()] {
		t.Fatalf("re-announce misses first %s", first.ID.String())
	}

	if !seen[second.ID.String()] {
		t.Fatalf("re-announce misses second %s", second.ID.String())
	}
}

// TestSEDPListenLoopUpsertsThenChangeBumpsGeneration checks receive path.
func TestSEDPListenLoopUpsertsThenChangeBumpsGeneration(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xD2)
	peer := mustSEDPIndexWithPrefix(t, 0xD3)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	data, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	rx := &fakeSEDPReceiver{}
	rx.push(data)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- local.ListenLoop(ctx, rx)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return local.Generation() == 1
	}, "listen upsert bumps generation to 1")

	remotes := local.RemoteEndpoints()
	if len(remotes) != 1 {
		t.Fatalf("remotes = %d, want 1", len(remotes))
	}

	if !remotes[0].ID.Equal(writer.ID) {
		t.Fatalf("remote GUID mismatch")
	}

	changed := writer
	changed.TypeHash = "RIHS01_other"

	changedData, err := SerializeSEDPDATA(changed)
	if err != nil {
		t.Fatalf("serialize changed: %v", err)
	}

	rx.push(changedData)

	waitForSEDP(t, 2*time.Second, func() bool {
		return local.Generation() == 2
	}, "listen change bumps generation to 2")

	waitForSEDPLoopCancel(t, cancel, errCh)
}

// TestSEDPAnnounceListenCancelSemantics checks ctx and nil handling.
func TestSEDPAnnounceListenCancelSemantics(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xD4)

	sender := &fakeSEDPSender{}
	rx := &fakeSEDPReceiver{}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	err := idx.AnnounceLoop(cancelled, sender)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("announce cancelled = %v, want context.Canceled", err)
	}

	err = idx.ListenLoop(cancelled, rx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("listen cancelled = %v, want context.Canceled", err)
	}

	err = idx.AnnounceLoop(context.Background(), nil)
	if err == nil {
		t.Fatalf("nil sender succeeded, want error")
	}

	err = idx.ListenLoop(context.Background(), nil)
	if err == nil {
		t.Fatalf("nil receiver succeeded, want error")
	}

	err = idx.AnnounceLoop(nil, sender) //nolint:staticcheck // SA1012: exercise nil context guard
	if err == nil {
		t.Fatalf("nil announce context succeeded, want error")
	}

	err = idx.ListenLoop(nil, rx) //nolint:staticcheck // SA1012: exercise nil context guard
	if err == nil {
		t.Fatalf("nil listen context succeeded, want error")
	}

	var nilIdx *SEDPIndex

	err = nilIdx.AnnounceLoop(context.Background(), sender)
	if err == nil {
		t.Fatalf("nil announce index succeeded, want error")
	}

	err = nilIdx.ListenLoop(context.Background(), rx)
	if err == nil {
		t.Fatalf("nil listen index succeeded, want error")
	}
}

// TestSEDPListenLoopSkipsMalformed checks one poison datagram cannot kill discovery.
func TestSEDPListenLoopSkipsMalformed(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xD5)

	rx := &fakeSEDPReceiver{}
	rx.push([]byte{1, 2, 3})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- local.ListenLoop(ctx, rx)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	err := <-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("loop err = %v, want context.Canceled after poison skip", err)
	}

	if got := local.Generation(); got != 0 {
		t.Fatalf("generation = %d, want 0 after malformed", got)
	}
}

// TestSEDPSerializeBuiltinEntities checks the DATA writer and reader ids.
func TestSEDPSerializeBuiltinEntities(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE0)

	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")

	writerData, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize writer: %v", err)
	}

	readerData, err := SerializeSEDPDATA(reader)
	if err != nil {
		t.Fatalf("serialize reader: %v", err)
	}

	checkSEDPDATAHeader(t, writerData, sedpPublicationsWriter)
	checkSEDPDATAHeader(t, readerData, sedpSubscriptionsWriter)
}

// checkSEDPDATAHeader asserts RTPS framing, writer ids, flags 0x07, and payload copy.
func checkSEDPDATAHeader(t *testing.T, raw []byte, wantWriter SEDPEntityID) {
	t.Helper()

	if len(raw) < sedpRTPSHeaderLen+sedpSubmessageHeaderLen+sedpDataFixedLen {
		t.Fatalf("sample too short: %d", len(raw))
	}

	if string(raw[0:4]) != sedpRTPSMagic {
		t.Fatalf("magic = %q", raw[0:4])
	}

	if raw[sedpRTPSMajorOff] != sedpRTPSMajor {
		t.Fatalf("major = %d", raw[sedpRTPSMajorOff])
	}

	if raw[sedpRTPSHeaderLen] != sedpSubmessageDATA {
		t.Fatalf("submessage = %#02x", raw[sedpRTPSHeaderLen])
	}

	if raw[sedpRTPSHeaderLen+sedpSubmessageFlagsOff] != sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent {
		t.Fatalf("flags = %#02x", raw[sedpRTPSHeaderLen+sedpSubmessageFlagsOff])
	}

	body := raw[sedpRTPSHeaderLen+sedpSubmessageHeaderLen:]
	if !bytes.Equal(body[sedpDATAReaderOff:sedpDATAReaderOff+sedpEntityLen], sedpEntityUnknown[:]) {
		t.Fatalf("reader id = %x, want unknown", body[sedpDATAReaderOff:sedpDATAReaderOff+sedpEntityLen])
	}

	if !bytes.Equal(body[sedpDATAWriterOff:sedpDATAWriterOff+sedpEntityLen], wantWriter[:]) {
		t.Fatalf("writer id = %x, want %x", body[sedpDATAWriterOff:sedpDATAWriterOff+sedpEntityLen], wantWriter[:])
	}

	dataBody, _, err := sedpFindEndpointDATA(raw)
	if err != nil {
		t.Fatalf("find endpoint DATA: %v", err)
	}

	rest := dataBody[sedpDataFixedLen:]
	_, consumed, err := sedpDecodeParams(rest, true)
	if err != nil {
		t.Fatalf("decode inline params for payload split: %v", err)
	}

	payload := rest[consumed:]
	if len(payload) < sedpEncapLen {
		t.Fatalf("payload copy too short: %d, want at least %d", len(payload), sedpEncapLen)
	}

	if !sedpIsParamListEncap(payload[:sedpEncapLen]) {
		t.Fatalf("payload encap = % X, want PL_CDR list", payload[:sedpEncapLen])
	}
}

// TestSEDPParseAcceptsPubsWriter checks the spec publications writer entity.
func TestSEDPParseAcceptsPubsWriter(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE1)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	}

	body := mustSEDPDataBody(sedpPublicationsWriter, params)

	raw := mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, body)

	decoded, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse pubs writer: %v", err)
	}

	if decoded.IsReader {
		t.Fatalf("pubs writer parsed as reader")
	}

	if !decoded.ID.Equal(ep.ID) {
		t.Fatalf("guid mismatch")
	}
}

// TestSEDPParseSkipsForeignDATA checks non endpoint DATA is skipped.
func TestSEDPParseSkipsForeignDATA(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE2)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	good, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	foreignBody := make([]byte, sedpDataFixedLen)
	foreignBody[sedpDATAWriterOff] = 0x00
	foreignBody[sedpDATAWriterOff+1] = 0x01
	foreignBody[sedpDATAWriterOff+2] = 0x00
	foreignBody[sedpDATAWriterOff+3] = 0xC1

	foreign := mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagDataPresent, foreignBody)

	combined := append(append([]byte(nil), foreign...), good[sedpRTPSHeaderLen:]...)

	decoded, err := ParseSEDPDATA(combined)
	if err != nil {
		t.Fatalf("parse combined: %v", err)
	}

	if !decoded.ID.Equal(ep.ID) {
		t.Fatalf("guid mismatch")
	}
}

// checkSEDPParamCodecOrder pins encode plus decode for one endianness.
func checkSEDPParamCodecOrder(t *testing.T, params []rtps.Param, littleEndian bool) {
	t.Helper()
	encoded, err := rtps.EncodeParams(params)
	if err != nil {
		t.Fatalf("encode le=%v: %v", littleEndian, err)
	}
	if !littleEndian {
		encoded = sedpSwapParamOrder(encoded)
	}

	decoded, consumed, err := sedpDecodeParams(encoded, littleEndian)
	if err != nil {
		t.Fatalf("decode le=%v: %v", littleEndian, err)
	}

	if consumed != len(encoded) {
		t.Fatalf("le=%v consumed = %d, want %d", littleEndian, consumed, len(encoded))
	}

	if len(decoded) != len(params) {
		t.Fatalf("le=%v params = %d, want %d", littleEndian, len(decoded), len(params))
	}

	for i := range params {
		if decoded[i].ID != params[i].ID || !bytes.Equal(decoded[i].Value, params[i].Value) {
			t.Fatalf("le=%v param %d mismatch", littleEndian, i)
		}
	}
}

// TestSEDPParamCodecRoundTrip checks the local PID codec both orders.
func TestSEDPParamCodecRoundTrip(t *testing.T) {
	t.Parallel()

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDUserData, Value: sedpEncodeOctetSequence([]byte("typehash=h;"))},
		{ID: rtps.PIDEndpointGUIDWire, Value: bytes.Repeat([]byte{0xAB}, 16)},
	}

	for _, littleEndian := range []bool{true, false} {
		checkSEDPParamCodecOrder(t, params, littleEndian)
	}
}

// sedpSwapParamOrder converts a little endian param blob to big endian.
//
// It walks the list with the little endian framing, then rewrites every
// id and length in big endian order for codec tests.
func sedpSwapParamOrder(blob []byte) []byte {
	out := append([]byte(nil), blob...)

	off := 0

	for off+4 <= len(out) {
		id := binary.LittleEndian.Uint16(out[off : off+2])
		length := int(binary.LittleEndian.Uint16(out[off+2 : off+4]))

		binary.BigEndian.PutUint16(out[off:off+2], id)
		binary.BigEndian.PutUint16(out[off+2:off+4], uint16(length)) //nolint:gosec // G115: length walked from a valid little endian blob

		off += 4 + length + (4-length%4)%4

		if id == rtps.PIDSentinel {
			break
		}
	}

	return out
}

// TestSEDPDecodeParamsToleratesInlinePad checks Cyclone style lengths.
//
// CycloneDDS includes the alignment pad in the parameter length, for
// example a 2 byte vendor id with length 4. The decoder must accept
// both padded and unpadded lengths for small fixed values.
func TestSEDPDecodeParamsToleratesInlinePad(t *testing.T) {
	t.Parallel()

	blob := []byte{
		0x16, 0x00, 0x04, 0x00, 0x01, 0x10, 0x00, 0x00,
		0x15, 0x00, 0x02, 0x00, 0x02, 0x01, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
	}

	decoded, consumed, err := sedpDecodeParams(blob, true)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if consumed != len(blob) {
		t.Fatalf("consumed = %d, want %d", consumed, len(blob))
	}

	if len(decoded) != 2 {
		t.Fatalf("params = %d, want 2", len(decoded))
	}

	if decoded[0].ID != rtps.PIDVendorID || len(decoded[0].Value) != 4 {
		t.Fatalf("vendor = (%#04x, %d)", decoded[0].ID, len(decoded[0].Value))
	}
}

// TestSEDPUserdataVariants checks hash optionality and unknown keys.
func TestSEDPUserdataVariants(t *testing.T) {
	t.Parallel()

	checkSEDPUserdataRosStyle(t)
	checkSEDPUserdataExtended(t)
	checkSEDPUserdataEmpty(t)

	if _, err := sedpParseEndpointUserdata("bare-token"); err == nil {
		t.Fatalf("bare token succeeded, want error")
	}

	if _, err := sedpEncodeEndpointUserdata("bad;hash", "rt/chatter", 0); err == nil {
		t.Fatalf("separator hash succeeded, want error")
	}
}

// checkSEDPUserdataRosStyle checks the trailing semicolon ROS 2 emits.
func checkSEDPUserdataRosStyle(t *testing.T) {
	t.Helper()

	rosStyle, err := sedpParseEndpointUserdata("typehash=RIHS01_abc;")
	if err != nil {
		t.Fatalf("parse ros style: %v", err)
	}

	if rosStyle.hash != "RIHS01_abc" {
		t.Fatalf("hash = %q", rosStyle.hash)
	}
}

// checkSEDPUserdataExtended checks unknown keys and the Concord additions.
func checkSEDPUserdataExtended(t *testing.T) {
	t.Helper()

	extended, err := sedpParseEndpointUserdata("serviceid= 1.2.3;typehash=RIHS01_abc;dds_topic=rt/chatter;domain=42")
	if err != nil {
		t.Fatalf("parse extended: %v", err)
	}

	if extended.hash != "RIHS01_abc" || !extended.hasDDSTopic || !extended.hasDomain {
		t.Fatalf("extended = %+v", extended)
	}

	if extended.ddsTopic != "rt/chatter" || extended.domain != 42 {
		t.Fatalf("extended values = (%q, %d)", extended.ddsTopic, extended.domain)
	}
}

// checkSEDPUserdataEmpty checks empty userdata parses to zero fields.
func checkSEDPUserdataEmpty(t *testing.T) {
	t.Helper()

	empty, err := sedpParseEndpointUserdata("")
	if err != nil {
		t.Fatalf("parse empty: %v", err)
	}

	if empty.hash != "" || empty.hasDDSTopic || empty.hasDomain {
		t.Fatalf("empty = %+v", empty)
	}
}

// CycloneDDS endpoint DATA fixtures.
//
// Both samples were captured on the loopback interface on domain 42
// while a CycloneDDS talker (ros2 topic pub /chatter) and listener
// (ros2 topic echo /sedpcap2) discovered a fake participant announced
// through a replayed SPDP packet. The endpoint DATA itself arrived on
// the SPDP multicast group 239.255.0.1 port 17900, which is where
// CycloneDDS multicasts SEDP announcements; directed SPDP, heartbeats,
// and ACKNACKs addressed to the fake participant unicast port were
// observed separately with INFO_DST naming the fake GUID prefix.
//
// Observed wire facts pinned by these fixtures:
//   - RTPS version 2.1 with vendor id 01:10.
//   - Publications writer entity 0x000003c2, subscriptions writer
//     entity 0x000004c2, readers 0x000003c7 and 0x000004c7, all per
//     DDSI-RTPS 2.5 section 8.5.4.3. The Topics writer 0x000002c2
//     carries TopicBuiltinTopicData, never endpoint DATA, and endpoint
//     ingest skips it quietly.
//   - DATA flags 0x05 (little endian plus data present) with the
//     unknown reader 0x00000000 and no inline QoS: endpoint params live
//     in the payload behind the PL_CDR_LE encapsulation 0x00030000.
//   - Parameter lengths include the alignment pad, for example vendor id
//     length 4 for 2 value bytes. Decoding accepts both styles.
//   - Endpoint PIDs: TOPIC_NAME 0x0005, TYPE_NAME 0x0007, HISTORY 0x0040,
//     RELIABILITY 0x001A (kind 2 with infinite blocking time on the
//     reliable writer, omitted on the best-effort reader), protocol
//     version 0x0015, vendor id 0x0016, ENDPOINT_GUID 0x005A with a 16
//     byte GUID, vendor PIDs 0x800C and 0x8003, then the sentinel.
//   - USER_DATA 0x002C carries an octet sequence with the ROS 2 style
//     "typehash=RIHS01_...;" string including the trailing semicolon.
//   - Endpoint GUID entities are small counters with kinds 0x03 for
//     writers and 0x04 for readers, matching the user entity kinds used
//     by DeclareWriter and DeclareReader.
//   - Each message bundles INFO_TS, the endpoint DATA, and heartbeats;
//     parsing skips every non DATA submessage by length.

// cycloneSubscriptionFixture is a CycloneDDS subscription DATA sample.
//
// Writer 0x000004c2 announces a reader for rt/sedpcap2 of type
// std_msgs::msg::dds_::String_ with the type hash below. The endpoint
// GUID entity is 0x00000a04 and the domain is absent, so parsing yields
// domain zero and ListenLoop stamps the receiver domain.
const cycloneSubscriptionFixture = "" +
	"525450530201011001103e68905df84386383be4090108004f89df6ae4a4d65f" +
	"1505ec000000100000000000000004c20000000003000000000300002c005800" +
	"5100000074797065686173683d5249485330315f646636363863373430343832" +
	"6262643438666233396437366137306466643462643539646231323838303231" +
	"37343335303332353965393438663662316131383b000000050010000c000000" +
	"72742f736564706361703200070024001d0000007374645f6d7367733a3a6d73" +
	"673a3a6464735f3a3a537472696e675f00000000400008000000000005000000" +
	"150004000201000016000400011000005a00100001103e68905df84386383be4" +
	"00000a040c8004000100000001000000"

// cyclonePublicationFixture is a CycloneDDS publication DATA sample.
//
// Writer 0x000003c2 announces a writer for rt/chatter of type
// std_msgs::msg::dds_::String_ with the type hash below. The reliability
// is best-effort safe to ignore here: the writer is reliable with kind 2
// and infinite blocking time. The endpoint GUID entity is 0x00000a03.
const cyclonePublicationFixture = "" +
	"52545053020101100110171e1c945c4d36c653e0090108004b89df6a4e032143" +
	"150504010000100000000000000003c20000000005000000000300002c005800" +
	"5100000074797065686173683d5249485330315f646636363863373430343832" +
	"6262643438666233396437366137306466643462643539646231323838303231" +
	"37343335303332353965393438663662316131383b000000050010000b000000" +
	"72742f636861747465720000070024001d0000007374645f6d7367733a3a6d73" +
	"673a3a6464735f3a3a537472696e675f000000001a000c0002000000ffffff7f" +
	"ffffffff40000800000000000a00000015000400020100001600040001100000" +
	"5a0010000110171e1c945c4d36c653e000000a030c8004000100000003800400" +
	"0000000001000000"

// TestSEDPParseCycloneSubscriptionFixture checks the captured reader DATA.
func TestSEDPParseCycloneSubscriptionFixture(t *testing.T) {
	t.Parallel()

	raw := mustDecodeFixtureHex(t, cycloneSubscriptionFixture)

	ep, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse cyclone subscription: %v", err)
	}

	if !ep.IsReader {
		t.Fatalf("subscription parsed as writer")
	}

	if ep.ROSTopic != "/sedpcap2" || ep.DDSTopic != "rt/sedpcap2" {
		t.Fatalf("topic = (%q, %q)", ep.ROSTopic, ep.DDSTopic)
	}

	if ep.TypeDDS != "std_msgs::msg::dds_::String_" {
		t.Fatalf("type = %q", ep.TypeDDS)
	}

	if ep.TypeIDL != "std_msgs__msg__String" {
		t.Fatalf("idl = %q", ep.TypeIDL)
	}

	if ep.TypeHash != "RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18" {
		t.Fatalf("hash = %q", ep.TypeHash)
	}

	var wantPrefix SEDPGUIDPrefix

	copy(wantPrefix[:], []byte{0x01, 0x10, 0x3e, 0x68, 0x90, 0x5d, 0xf8, 0x43, 0x86, 0x38, 0x3b, 0xe4})

	wantID := SEDPGUID{Prefix: wantPrefix, Entity: SEDPEntityID{0x00, 0x00, 0x0a, 0x04}}
	if !ep.ID.Equal(wantID) {
		t.Fatalf("guid = %s, want %s", ep.ID.String(), wantID.String())
	}

	if ep.DomainID != 0 {
		t.Fatalf("domain = %d, want 0 for missing domain", ep.DomainID)
	}

	if len(ep.QoS) == 0 {
		t.Fatalf("qos is empty, want opaque payload bytes")
	}
}

// TestSEDPParseCyclonePublicationFixture checks the captured writer DATA.
func TestSEDPParseCyclonePublicationFixture(t *testing.T) {
	t.Parallel()

	raw := mustDecodeFixtureHex(t, cyclonePublicationFixture)

	ep, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse cyclone publication: %v", err)
	}

	if ep.IsReader {
		t.Fatalf("publication parsed as reader")
	}

	if ep.ROSTopic != "/chatter" || ep.DDSTopic != "rt/chatter" {
		t.Fatalf("topic = (%q, %q)", ep.ROSTopic, ep.DDSTopic)
	}

	if ep.TypeDDS != "std_msgs::msg::dds_::String_" {
		t.Fatalf("type = %q", ep.TypeDDS)
	}

	if ep.TypeHash != "RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18" {
		t.Fatalf("hash = %q", ep.TypeHash)
	}

	var wantPrefix SEDPGUIDPrefix

	copy(wantPrefix[:], []byte{0x01, 0x10, 0x17, 0x1e, 0x1c, 0x94, 0x5c, 0x4d, 0x36, 0xc6, 0x53, 0xe0})

	wantID := SEDPGUID{Prefix: wantPrefix, Entity: SEDPEntityID{0x00, 0x00, 0x0a, 0x03}}
	if !ep.ID.Equal(wantID) {
		t.Fatalf("guid = %s, want %s", ep.ID.String(), wantID.String())
	}

	if ep.Kind != TopicKindTopic {
		t.Fatalf("kind = %q", ep.Kind)
	}
}

// TestSEDPListenLoopStampsCycloneDomain checks domain defaulting on receive.
func TestSEDPListenLoopStampsCycloneDomain(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF0 + byte(i)
	}

	local, err := NewSEDPIndex(prefix, 42)
	if err != nil {
		t.Fatalf("new index: %v", err)
	}

	reader, err := local.DeclareReader("/chatter", "std_msgs__msg__String", "RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18", nil)
	if err != nil {
		t.Fatalf("declare reader: %v", err)
	}

	rx := &fakeSEDPReceiver{}
	rx.push(mustDecodeFixtureHex(t, cyclonePublicationFixture))

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- local.ListenLoop(ctx, rx)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return local.Generation() == 1
	}, "listen upsert of cyclone writer")

	waitForSEDPLoopCancel(t, cancel, errCh)

	remotes := local.RemoteEndpoints()
	if len(remotes) != 1 {
		t.Fatalf("remotes = %d, want 1", len(remotes))
	}

	if remotes[0].DomainID != 42 {
		t.Fatalf("remote domain = %d, want 42", remotes[0].DomainID)
	}

	matched, err := local.MatchingWriters(reader.ID)
	if err != nil {
		t.Fatalf("matching writers: %v", err)
	}

	if len(matched) != 1 {
		t.Fatalf("matched = %d, want 1", len(matched))
	}
}

// mustSEDPIdentityParams returns the topic, type, and GUID params for tests.
func mustSEDPIdentityParams(t *testing.T, ep SEDPEndpoint) []rtps.Param {
	t.Helper()

	return []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	}
}

// TestSEDPParamCountCap checks the sedpMaxParams bound through EncodeParams.
func TestSEDPParamCountCap(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE9)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	identity := mustSEDPIdentityParams(t, ep)

	build := func(t *testing.T, filler int) []byte {
		t.Helper()

		params := append([]rtps.Param(nil), identity...)

		// Filler uses an unknown vendor id so identity extraction
		// ignores the values while the count still grows.
		for range filler {
			params = append(params, rtps.Param{ID: 0x8000, Value: []byte{0x01}})
		}

		body := mustSEDPDataBody(sedpPublicationsWriter, params)

		return mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, body)
	}

	fits := build(t, sedpMaxParams-len(identity))

	decoded, err := ParseSEDPDATA(fits)
	if err != nil {
		t.Fatalf("parse at cap: %v", err)
	}

	if decoded.DDSTopic != "rt/chatter" {
		t.Fatalf("topic = %q, want rt/chatter", decoded.DDSTopic)
	}

	over := build(t, sedpMaxParams-len(identity)+1)

	_, err = ParseSEDPDATA(over)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("over cap = %v, want ErrSEDPInvalidDATA", err)
	}
}

// TestSEDPOverlongLengthPrefix checks 1025 byte CDR values are rejected.
func TestSEDPOverlongLengthPrefix(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", sedpMaxNameLen+1)
	atCap := strings.Repeat("a", sedpMaxNameLen)

	cases := []struct {
		name         string
		raw          []byte
		isString     bool
		littleEndian bool
		wantErr      bool
	}{
		{name: "string overlong LE", raw: sedpEncodeCDRString(long), isString: true, littleEndian: true, wantErr: true},
		{name: "string overlong BE", raw: sedpEncodeBECDRString(long), isString: true, littleEndian: false, wantErr: true},
		{name: "string at cap", raw: sedpEncodeCDRString(atCap), isString: true, littleEndian: true, wantErr: false},
		{name: "sequence overlong LE", raw: sedpEncodeOctetSequence([]byte(long)), littleEndian: true, wantErr: true},
		{name: "sequence max uint32 LE", raw: []byte{0xff, 0xff, 0xff, 0xff}, littleEndian: true, wantErr: true},
		{name: "sequence max uint32 BE", raw: []byte{0xff, 0xff, 0xff, 0xff}, littleEndian: false, wantErr: true},
		{name: "sequence overlong BE", raw: sedpEncodeBEOctetSequence(long), littleEndian: false, wantErr: true},
		{name: "sequence at cap", raw: sedpEncodeOctetSequence([]byte(atCap)), littleEndian: true, wantErr: false},
		{name: "string short prefix", raw: []byte{0x01}, isString: true, littleEndian: true, wantErr: true},
		{name: "sequence short prefix", raw: []byte{0x01}, littleEndian: true, wantErr: true},
	}

	for _, tc := range cases {
		var err error

		if tc.isString {
			_, err = sedpDecodeCDRString(tc.raw, tc.littleEndian)
		} else {
			_, err = sedpDecodeOctetSequence(tc.raw, tc.littleEndian)
		}

		if tc.wantErr && !errors.Is(err, ErrSEDPInvalidDATA) {
			t.Errorf("%s: decode = %v, want ErrSEDPInvalidDATA", tc.name, err)
		}

		if !tc.wantErr && err != nil {
			t.Errorf("%s: decode = %v, want nil", tc.name, err)
		}
	}
}

// TestSEDPDeclareEntitySpaceExhausted checks the counter cap and boundary.
func TestSEDPDeclareEntitySpaceExhausted(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xEA)
	idx.next = sedpUserEntityMax + 1

	_, err := idx.DeclareWriter("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil)
	if !errors.Is(err, ErrSEDPInvalidEndpoint) {
		t.Fatalf("exhausted declare = %v, want ErrSEDPInvalidEndpoint", err)
	}

	boundary := mustSEDPIndexWithPrefix(t, 0xEB)
	boundary.next = sedpUserEntityMax

	_, err = boundary.DeclareWriter("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil)
	if err != nil {
		t.Fatalf("boundary declare: %v", err)
	}

	_, err = boundary.DeclareReader("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil)
	if !errors.Is(err, ErrSEDPInvalidEndpoint) {
		t.Fatalf("post boundary declare = %v, want ErrSEDPInvalidEndpoint", err)
	}
}

// TestSEDPUpsertRemoteInvalidTable checks invalid remote records fail loudly.
func TestSEDPUpsertRemoteInvalidTable(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xEC)

	valid := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	zeroEntity := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.ID.Entity = SEDPEntityID{}

		return ep
	}

	blankROS := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.ROSTopic = "   "

		return ep
	}

	blankDDS := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.DDSTopic = ""

		return ep
	}

	blankType := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.TypeDDS = ""

		return ep
	}

	badDomain := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.DomainID = sedpMaxDomainID + 1

		return ep
	}

	cases := []struct {
		name   string
		mutate func(SEDPEndpoint) SEDPEndpoint
		want   error
	}{
		{name: "zero entity", mutate: zeroEntity, want: ErrSEDPInvalidEndpoint},
		{name: "blank ros topic", mutate: blankROS, want: ErrSEDPInvalidTopic},
		{name: "blank dds topic", mutate: blankDDS, want: ErrSEDPInvalidTopic},
		{name: "blank type", mutate: blankType, want: ErrSEDPInvalidType},
		{name: "domain above max", mutate: badDomain, want: ErrSEDPInvalidDomain},
	}

	local := mustSEDPIndexWithPrefix(t, 0xED)

	for _, tc := range cases {
		err := local.UpsertRemote(tc.mutate(valid))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: upsert = %v, want %v", tc.name, err, tc.want)
		}
	}

	if got := local.Generation(); got != 0 {
		t.Fatalf("generation = %d, want 0 after invalid upserts", got)
	}
}

// TestSEDPMatchingWritersKindAndIDL checks kind mismatch and IDL passthrough.
func TestSEDPMatchingWritersKindAndIDL(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xEE)
	peer := mustSEDPIndexWithPrefix(t, 0xEF)

	reader := mustSEDPReader(t, local, "/chatter", "RIHS01_abc")
	good := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	kindMismatch := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")
	kindMismatch.Kind = TopicKind("service")

	staleIDL := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")
	staleIDL.TypeIDL = "other__msg__Other"

	for _, ep := range []SEDPEndpoint{good, kindMismatch, staleIDL} {
		err := local.UpsertRemote(ep)
		if err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}

	matched, err := local.MatchingWriters(reader.ID)
	if err != nil {
		t.Fatalf("matching writers: %v", err)
	}

	if len(matched) != 2 {
		t.Fatalf("matched = %d, want 2 (good plus stale IDL)", len(matched))
	}

	seen := make(map[string]bool, len(matched))
	for _, ep := range matched {
		seen[ep.ID.String()] = true
	}

	if !seen[good.ID.String()] {
		t.Fatalf("matched misses good writer %s", good.ID.String())
	}

	// Matching compares the DDS type name on the wire, so a stale IDL
	// label still matches when the wire type agrees.
	if !seen[staleIDL.ID.String()] {
		t.Fatalf("matched misses stale IDL writer %s", staleIDL.ID.String())
	}

	if seen[kindMismatch.ID.String()] {
		t.Fatalf("matched includes kind mismatch %s", kindMismatch.ID.String())
	}
}

// TestSEDPParseBigEndianEndToEnd checks a big endian DATA sample parses.
func TestSEDPParseBigEndianEndToEnd(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF0)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeBECDRString("rt/chatter")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeBECDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
		{ID: rtps.PIDUserData, Value: sedpEncodeBEOctetSequence("typehash=RIHS01_abc;dds_topic=rt/chatter;domain=0")},
	}

	body := mustSEDPDataBodyOrder(sedpPublicationsWriter, params, false)
	raw := mustSEDPMessageOrder(t, ep.ID.Prefix, sedpFlagInlineQoS|sedpFlagDataPresent, body, false)

	decoded, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse big endian: %v", err)
	}

	checkSEDPParsedEndpoint(t, decoded, ep)
}

// TestSEDPListenLoopSkipsEmpty checks empty samples are skipped, not stored.
func TestSEDPListenLoopSkipsEmpty(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF1)
	peer := mustSEDPIndexWithPrefix(t, 0xF2)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	data, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	rx := &fakeSEDPReceiver{}
	rx.push([]byte{})
	rx.push(data)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- local.ListenLoop(ctx, rx)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return local.Generation() == 1
	}, "listen skips empty then upserts")

	remotes := local.RemoteEndpoints()
	if len(remotes) != 1 {
		t.Fatalf("remotes = %d, want 1", len(remotes))
	}

	if !remotes[0].ID.Equal(writer.ID) {
		t.Fatalf("remote GUID mismatch after empty skip")
	}

	waitForSEDPLoopCancel(t, cancel, errCh)
}

// TestSEDPConcurrentSmoke checks concurrent declare, upsert, and remove.
func TestSEDPConcurrentSmoke(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF3)
	peer := mustSEDPIndexWithPrefix(t, 0xF4)

	remote := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	const workers = 8

	const declaresPerWorker = 25

	var wg sync.WaitGroup

	for i := range workers {
		wg.Add(1)

		go func(worker int) {
			defer wg.Done()

			for j := range declaresPerWorker {
				topic := "/smoke" + strconv.Itoa((worker+j)%4)

				_, err := idx.DeclareWriter(topic, "std_msgs__msg__String", "RIHS01_abc", nil)
				if err != nil {
					t.Errorf("declare: %v", err)
				}

				err = idx.UpsertRemote(remote)
				if err != nil {
					t.Errorf("upsert: %v", err)
				}

				_ = idx.LocalEndpoints()
				_ = idx.RemoteEndpoints()

				idx.RemoveRemote(remote.ID)
			}
		}(i)
	}

	wg.Wait()

	locals := idx.LocalEndpoints()
	if len(locals) != workers*declaresPerWorker {
		t.Fatalf("locals = %d, want %d", len(locals), workers*declaresPerWorker)
	}

	remotes := idx.RemoteEndpoints()
	if len(remotes) != 0 {
		t.Fatalf("remotes = %d, want 0 after concurrent upsert plus remove", len(remotes))
	}
}

// TestSEDPOnChangeNilSafe checks a nil hook never fires and never panics.
func TestSEDPOnChangeNilSafe(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF5)
	peer := mustSEDPIndexWithPrefix(t, 0xF6)

	local.SetOnChange(nil)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	if removed := local.RemoveRemote(writer.ID); !removed {
		t.Fatalf("remove returned false, want true")
	}

	if got := local.Generation(); got != 2 {
		t.Fatalf("generation = %d, want 2", got)
	}
}

// TestSEDPRemoteSortOrder checks remote snapshots sort by GUID.
func TestSEDPRemoteSortOrder(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0x10)
	high := mustSEDPIndexWithPrefix(t, 0x90)
	low := mustSEDPIndexWithPrefix(t, 0x20)

	highWriter := mustSEDPWriter(t, high, "/chatter", "RIHS01_abc")
	lowWriter := mustSEDPWriter(t, low, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(highWriter)
	if err != nil {
		t.Fatalf("upsert high: %v", err)
	}

	err = local.UpsertRemote(lowWriter)
	if err != nil {
		t.Fatalf("upsert low: %v", err)
	}

	remotes := local.RemoteEndpoints()
	if len(remotes) != 2 {
		t.Fatalf("remotes = %d, want 2", len(remotes))
	}

	if !remotes[0].ID.Equal(lowWriter.ID) || !remotes[1].ID.Equal(highWriter.ID) {
		t.Fatalf("remotes not sorted: %s, %s", remotes[0].ID.String(), remotes[1].ID.String())
	}
}

// TestSEDPAnnounceLoopZeroLocals checks an empty index sends nothing.
func TestSEDPAnnounceLoopZeroLocals(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE4)

	sender := &fakeSEDPSender{}

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- idx.AnnounceLoop(ctx, sender)
	}()

	// Zero locals send nothing on the initial snapshot, and the poll
	// ticker also sends nothing while locals stay empty. Check the
	// deterministic fake sender before and after cancel without a wall sleep.
	if got := sender.count(); got != 0 {
		t.Fatalf("sent = %d, want 0 with zero locals", got)
	}

	waitForSEDPLoopCancel(t, cancel, errCh)

	if got := sender.count(); got != 0 {
		t.Fatalf("sent = %d, want 0 with zero locals", got)
	}
}

// TestSEDPQoSNilEmptyEqual checks nil and empty QoS compare as no change.
func TestSEDPQoSNilEmptyEqual(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xE5)
	local := mustSEDPIndexWithPrefix(t, 0xE6)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	empty := writer
	empty.QoS = []byte{}

	err = local.UpsertRemote(empty)
	if err != nil {
		t.Fatalf("upsert empty qos: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1 after nil to empty qos", got)
	}
}

// TestSEDPGenerationIgnoresLocals checks declares leave generation alone.
func TestSEDPGenerationIgnoresLocals(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE2)
	peer := mustSEDPIndexWithPrefix(t, 0xE3)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	_, err = local.DeclareWriter("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil)
	if err != nil {
		t.Fatalf("declare writer: %v", err)
	}

	_, err = local.DeclareReader("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil)
	if err != nil {
		t.Fatalf("declare reader: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1 after local declares", got)
	}

	if n := len(local.LocalEndpoints()); n != 2 {
		t.Fatalf("locals = %d, want 2", n)
	}
}

// TestSEDPSerializeRejectsMismatch checks marshal time mapping checks.
func TestSEDPSerializeRejectsMismatch(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE7)

	valid := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	zeroEntity := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.ID.Entity = SEDPEntityID{}

		return ep
	}

	badDomain := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.DomainID = sedpMaxDomainID + 1

		return ep
	}

	rosMismatch := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.ROSTopic = "/other"

		return ep
	}

	kindMismatch := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.Kind = TopicKind("service")

		return ep
	}

	idlMismatch := func(ep SEDPEndpoint) SEDPEndpoint {
		ep.TypeIDL = "other__msg__Other"

		return ep
	}

	cases := []struct {
		name   string
		mutate func(SEDPEndpoint) SEDPEndpoint
		want   error
	}{
		{name: "zero entity", mutate: zeroEntity, want: ErrSEDPInvalidEndpoint},
		{name: "domain above max", mutate: badDomain, want: ErrSEDPInvalidDomain},
		{name: "ros topic mismatch", mutate: rosMismatch, want: ErrSEDPInvalidTopic},
		{name: "kind mismatch", mutate: kindMismatch, want: ErrSEDPInvalidTopic},
		{name: "idl mismatch", mutate: idlMismatch, want: ErrSEDPInvalidType},
	}

	for _, tc := range cases {
		_, err := SerializeSEDPDATA(tc.mutate(valid))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: serialize = %v, want %v", tc.name, err, tc.want)
		}
	}

	_, err := SerializeSEDPDATA(valid)
	if err != nil {
		t.Fatalf("serialize valid: %v", err)
	}
}

// TestSEDPFirstDuplicateWins checks the first identity param wins.
func TestSEDPFirstDuplicateWins(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE8)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/other")},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	}

	body := mustSEDPDataBody(sedpPublicationsWriter, params)
	raw := mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, body)

	decoded, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if decoded.DDSTopic != "rt/chatter" {
		t.Fatalf("topic = %q, want first rt/chatter", decoded.DDSTopic)
	}
}

// sedpTestSeqOf returns the sequence number of a serialized DATA sample.
func sedpTestSeqOf(t *testing.T, raw []byte) uint64 {
	t.Helper()

	body := raw[sedpRTPSHeaderLen+sedpSubmessageHeaderLen:]

	return binary.LittleEndian.Uint64(body[sedpDATASeqOff : sedpDATASeqOff+sedpSeqLen])
}

// TestSEDPSequenceIncreases checks sent sequence numbers grow monotonically.
func TestSEDPSequenceIncreases(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xDF)

	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	first, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize first: %v", err)
	}

	second, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize second: %v", err)
	}

	firstSeq := sedpTestSeqOf(t, first)
	secondSeq := sedpTestSeqOf(t, second)

	if firstSeq == 0 {
		t.Fatalf("first sequence is zero, want nonzero")
	}

	if secondSeq <= firstSeq {
		t.Fatalf("second sequence %d not above first %d", secondSeq, firstSeq)
	}
}

// failSEDPSender returns a fixed error from SendSEDP.
type failSEDPSender struct {
	err error
}

// SendSEDP returns the fixed error unless ctx is done.
func (f *failSEDPSender) SendSEDP(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("sedp_test: fail send context done: %w", err)
	}

	_ = data

	return f.err
}

// failSEDPReceiver returns a fixed error from ReceiveSEDP.
type failSEDPReceiver struct {
	err error
}

// ReceiveSEDP returns the fixed error unless ctx is done.
func (f *failSEDPReceiver) ReceiveSEDP(ctx context.Context) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("sedp_test: fail receive context done: %w", err)
	}

	return nil, f.err
}

// TestSEDPAnnounceLoopSendError checks send failures surface the cause.
func TestSEDPAnnounceLoopSendError(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xE1)

	mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	boom := errors.New("sedp_test: boom send")

	err := idx.AnnounceLoop(context.Background(), &failSEDPSender{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("announce = %v, want boom", err)
	}
}

// TestSEDPListenLoopReceiveError checks receive failures surface the cause.
func TestSEDPListenLoopReceiveError(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE0)

	boom := errors.New("sedp_test: boom receive")

	err := local.ListenLoop(context.Background(), &failSEDPReceiver{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("listen = %v, want boom", err)
	}
}

// TestSEDPVendorGoldenPinsCycloneParams checks vendor PIDs from live captures.
func TestSEDPVendorGoldenPinsCycloneParams(t *testing.T) {
	t.Parallel()

	checkSEDPSubVendor(t)
	checkSEDPPubVendor(t)
}

// checkSEDPSubVendor pins subscription vendor 0x800c from live capture.
func checkSEDPSubVendor(t *testing.T) {
	t.Helper()

	subRaw := mustDecodeFixtureHex(t, cycloneSubscriptionFixture)
	subBody, subFlags, err := sedpFindEndpointDATA(subRaw)
	if err != nil {
		t.Fatalf("find sub data: %v", err)
	}

	subParams, _, err := sedpCollectParams(subBody, subFlags)
	if err != nil {
		t.Fatalf("collect sub params: %v", err)
	}

	found800c := false
	for _, p := range subParams {
		if p.ID == rtps.PIDVendorAdlinkEntityFactory {
			found800c = true
			if len(p.Value) != 4 || p.Value[0] != 0x01 {
				t.Fatalf("sub 0x800c = % X, want 01 00 00 00", p.Value)
			}
		}
	}

	if !found800c {
		t.Fatalf("sub misses vendor 0x800c")
	}
}

// checkSEDPPubVendor pins publication vendor 0x8003 and 0x800c.
func checkSEDPPubVendor(t *testing.T) {
	t.Helper()

	pubRaw := mustDecodeFixtureHex(t, cyclonePublicationFixture)
	pubBody, pubFlags, err := sedpFindEndpointDATA(pubRaw)
	if err != nil {
		t.Fatalf("find pub data: %v", err)
	}

	pubParams, _, err := sedpCollectParams(pubBody, pubFlags)
	if err != nil {
		t.Fatalf("collect pub params: %v", err)
	}

	found8003 := false
	found800cPub := false
	for _, p := range pubParams {
		if p.ID == rtps.PIDVendorAdlinkWriterDataLifecycle {
			found8003 = true
			if len(p.Value) != 4 {
				t.Fatalf("pub 0x8003 len = %d, want 4", len(p.Value))
			}
		}
		if p.ID == rtps.PIDVendorAdlinkEntityFactory {
			found800cPub = true
		}
	}

	if !found8003 {
		t.Fatalf("pub misses vendor 0x8003")
	}

	if !found800cPub {
		t.Fatalf("pub misses vendor 0x800c")
	}
}

// TestSEDPBuiltinQosGolden pins the 0x0077 wire bytes.
func TestSEDPBuiltinQosGolden(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA5)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	ep.BuiltinEndpointQos = 0x3F

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	decoded, err := ParseSEDPDATA(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if decoded.BuiltinEndpointQos != 0x3F {
		t.Fatalf("builtin QoS = %#x, want 0x3F", decoded.BuiltinEndpointQos)
	}

	body, flags, err := sedpFindEndpointDATA(data)
	if err != nil {
		t.Fatalf("find data: %v", err)
	}

	params, _, err := sedpCollectParams(body, flags)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	found := false
	for _, p := range params {
		if p.ID == rtps.PIDBuiltinEndpointQos {
			found = true
			if len(p.Value) != 4 {
				t.Fatalf("builtin QoS len = %d, want 4", len(p.Value))
			}
		}
	}

	if !found {
		t.Fatalf("builtin QoS PID 0x0077 missing on wire")
	}
}

// TestSEDPTypeObjectStub checks the XTypes TypeObject passthrough.
func TestSEDPTypeObjectStub(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA6)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	ep.TypeObject = []byte{0x01, 0x02, 0x03, 0x04}

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	decoded, err := ParseSEDPDATA(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if !bytes.Equal(decoded.TypeObject, ep.TypeObject) {
		t.Fatalf("type object = % X, want % X", decoded.TypeObject, ep.TypeObject)
	}

	if decoded.DDSTopic != "rt/chatter" {
		t.Fatalf("topic = %q", decoded.DDSTopic)
	}
}

// TestSEDPTypeObjectAbsentKeepsNil checks default endpoints carry no TypeObject.
func TestSEDPTypeObjectAbsentKeepsNil(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA7)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	data, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	decoded, err := ParseSEDPDATA(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(decoded.TypeObject) != 0 {
		t.Fatalf("type object = % X, want empty", decoded.TypeObject)
	}
}

// TestSEDPPadSkipped checks PIDPad never surfaces in endpoint params.
func TestSEDPPadSkipped(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA8)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	params := []rtps.Param{
		{ID: rtps.PIDPad, Value: []byte{}},
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString("rt/chatter")},
		{ID: rtps.PIDPad, Value: []byte{0x00, 0x00}},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(ep.ID)},
	}

	body := mustSEDPDataBody(sedpPublicationsWriter, params)
	raw := mustSEDPMessage(t, ep.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, body)

	decoded, err := ParseSEDPDATA(raw)
	if err != nil {
		t.Fatalf("parse with pad: %v", err)
	}

	if decoded.DDSTopic != "rt/chatter" {
		t.Fatalf("topic = %q, want rt/chatter", decoded.DDSTopic)
	}
}

// TestSEDPAdvertisesTransientLocal checks the writer wire offer matches the facade.
//
//nolint:gocognit,cyclop // test pins durability, history, and facade match breadth in one run, splitting would obscure intent
func TestSEDPAdvertisesTransientLocal(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xA9)
	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	for _, ep := range []SEDPEndpoint{writer} {
		data, err := SerializeSEDPDATA(ep)
		if err != nil {
			t.Fatalf("serialize: %v", err)
		}

		body, flags, err := sedpFindEndpointDATA(data)
		if err != nil {
			t.Fatalf("find data: %v", err)
		}

		params, _, err := sedpCollectParams(body, flags)
		if err != nil {
			t.Fatalf("collect: %v", err)
		}

		byID := sedpFirstParams(params)

		rawDurability, ok := byID[rtps.PIDDurability]
		if !ok {
			t.Fatalf("durability PID missing on wire")
		}

		if len(rawDurability) != 4 {
			t.Fatalf("durability len = %d, want 4", len(rawDurability))
		}

		durability := binary.LittleEndian.Uint32(rawDurability)
		if durability != 1 {
			t.Fatalf("durability = %d, want 1 for transient local", durability)
		}

		if durability != sedpDurabilityTransientLocal {
			t.Fatalf("durability = %d, want constant %d", durability, sedpDurabilityTransientLocal)
		}

		rawHistory, ok := byID[rtps.PIDHistory]
		if !ok {
			t.Fatalf("history PID missing on wire")
		}

		if len(rawHistory) != 8 {
			t.Fatalf("history len = %d, want 8", len(rawHistory))
		}

		kind := binary.LittleEndian.Uint32(rawHistory[:4])
		depth := binary.LittleEndian.Uint32(rawHistory[4:])

		if kind != sedpHistoryKeepLast {
			t.Fatalf("history kind = %d, want keep last %d", kind, sedpHistoryKeepLast)
		}

		if depth != 100 {
			t.Fatalf("history depth = %d, want 100 for facade match", depth)
		}

		if depth != sedpHistoryDepth {
			t.Fatalf("history depth = %d, want constant %d", depth, sedpHistoryDepth)
		}
	}
}

// TestSEDPReaderRequestsVolatile checks user readers announce volatile
// durability like ros2 topic echo: a volatile request flows against both
// volatile talkers (ros2 topic pub default) and transient talkers
// including their backlog, while a transient request is incompatible
// with volatile talkers and would receive nothing.
func TestSEDPReaderRequestsVolatile(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xAA)
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")

	if !reader.VolatileDurability {
		t.Fatalf("reader volatile = false, want true")
	}

	data, err := SerializeSEDPDATA(reader)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	body, flags, err := sedpFindEndpointDATA(data)
	if err != nil {
		t.Fatalf("find data: %v", err)
	}

	params, _, err := sedpCollectParams(body, flags)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	byID := sedpFirstParams(params)

	rawDurability, ok := byID[rtps.PIDDurability]
	if !ok {
		t.Fatalf("durability PID missing on wire")
	}

	if len(rawDurability) != 4 {
		t.Fatalf("durability len = %d, want 4", len(rawDurability))
	}

	durability := binary.LittleEndian.Uint32(rawDurability)
	if durability != sedpDurabilityVolatile {
		t.Fatalf("reader durability = %d, want volatile %d", durability, sedpDurabilityVolatile)
	}
}

// TestSEDPBuiltinWriterCoversAllWriters checks all SEDP writers route.
func TestSEDPBuiltinWriterCoversAllWriters(t *testing.T) {
	t.Parallel()

	writers := []rtps.EntityID{
		{0x00, 0x00, sedpWriterEntityB14, 0xC2},
		{0x00, 0x00, sedpWriterEntityB14Cyclone, 0xC2},
		{0x00, 0x00, sedpWriterEntityB14Alt, 0xC2},
	}

	for _, writer := range writers {
		if !sedpBuiltinWriter(writer) {
			t.Fatalf("writer %v not builtin, want true", writer)
		}

		reader, ok := sedpBuiltinReaderForWriter(writer)
		if !ok {
			t.Fatalf("reader for %v missing, want pairing", writer)
		}

		if reader[3] != 0xC7 {
			t.Fatalf("reader %v kind = %#02x, want 0xC7", reader, reader[3])
		}

		if reader[2] != writer[2] {
			t.Fatalf("reader %v third = %#02x, want %#02x", reader, reader[2], writer[2])
		}
	}
}

// mustSEDPDataSubmessage extracts the first DATA submessage bytes from a sample.
func mustSEDPDataSubmessage(t *testing.T, sample []byte) []byte {
	t.Helper()

	if len(sample) < sedpRTPSHeaderLen+sedpSubmessageHeaderLen {
		t.Fatalf("sample too short: %d", len(sample))
	}

	flags := sample[sedpRTPSHeaderLen+sedpSubmessageFlagsOff]

	var bodyLen int

	if flags&sedpFlagLittleEndian != 0 {
		bodyLen = int(binary.LittleEndian.Uint16(sample[sedpRTPSHeaderLen+sedpSubmessageLengthOff : sedpRTPSHeaderLen+sedpSubmessageHeaderLen]))
	} else {
		bodyLen = int(binary.BigEndian.Uint16(sample[sedpRTPSHeaderLen+sedpSubmessageLengthOff : sedpRTPSHeaderLen+sedpSubmessageHeaderLen]))
	}

	end := sedpRTPSHeaderLen + sedpSubmessageHeaderLen + bodyLen
	if end > len(sample) {
		t.Fatalf("data submessage overruns sample: end %d len %d", end, len(sample))
	}

	return append([]byte(nil), sample[sedpRTPSHeaderLen:end]...)
}

// mustSEDPBatchedWithSubs combines one RTPS header with DATA submessages.
func mustSEDPBatchedWithSubs(t *testing.T, headerSample []byte, subs [][]byte) []byte {
	t.Helper()

	if len(headerSample) < sedpRTPSHeaderLen {
		t.Fatalf("header sample too short: %d", len(headerSample))
	}

	out := append([]byte(nil), headerSample[:sedpRTPSHeaderLen]...)
	for _, sub := range subs {
		out = append(out, sub...)
	}

	return out
}

// mustSEDPBatchedDatagram combines serialized samples into one batched datagram.
func mustSEDPBatchedDatagram(t *testing.T, samples [][]byte) []byte {
	t.Helper()

	if len(samples) == 0 {
		t.Fatalf("no samples for batched datagram")
	}

	subs := make([][]byte, 0, len(samples))
	for _, s := range samples {
		subs = append(subs, mustSEDPDataSubmessage(t, s))
	}

	return mustSEDPBatchedWithSubs(t, samples[0], subs)
}

// TestSEDPBatchedDatagramInstallsAll checks batched DATA installs every endpoint.
//
//nolint:gocognit,cyclop // test pins declare, serialize, parse, and ingest breadth in one run, splitting would obscure intent
func TestSEDPBatchedDatagramInstallsAll(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xB8)
	local := mustSEDPIndexWithPrefix(t, 0xC8)

	disc, err := peer.DeclareWriter("/discovery_info", "std_msgs__msg__String", "RIHS01_disc", nil)
	if err != nil {
		t.Fatalf("declare discovery: %v", err)
	}

	rosout, err := peer.DeclareWriter("/rosout", "rcl_interfaces__msg__Log", "RIHS01_log", nil)
	if err != nil {
		t.Fatalf("declare rosout: %v", err)
	}

	param, err := peer.DeclareWriter("/parameter_events", "rcl_interfaces__msg__ParameterEvent", "RIHS01_param", nil)
	if err != nil {
		t.Fatalf("declare parameter events: %v", err)
	}

	chatter, err := peer.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare chatter: %v", err)
	}

	ordered := []SEDPEndpoint{disc, rosout, param, chatter}

	samples := make([][]byte, 0, len(ordered))
	for _, ep := range ordered {
		data, err := SerializeSEDPDATA(ep)
		if err != nil {
			t.Fatalf("serialize %s: %v", ep.ROSTopic, err)
		}

		samples = append(samples, data)
	}

	batched := mustSEDPBatchedDatagram(t, samples)

	eps, err := ParseSEDPDATAs(batched)
	if err != nil {
		t.Fatalf("parse batched: %v", err)
	}

	if len(eps) != 4 {
		t.Fatalf("parsed = %d, want 4", len(eps))
	}

	if !eps[3].ID.Equal(chatter.ID) {
		t.Fatalf("last parsed guid = %s, want chatter %s", eps[3].ID.String(), chatter.ID.String())
	}

	if eps[3].ROSTopic != "/chatter" {
		t.Fatalf("last parsed topic = %q, want /chatter", eps[3].ROSTopic)
	}

	err = local.ingestSample(batched)
	if err != nil {
		t.Fatalf("ingest batched: %v", err)
	}

	remotes := local.RemoteEndpoints()
	if len(remotes) != 4 {
		t.Fatalf("remotes = %d, want 4", len(remotes))
	}

	found := make(map[string]bool, len(remotes))
	for _, ep := range remotes {
		found[ep.ID.String()] = true
	}

	for _, want := range ordered {
		if !found[want.ID.String()] {
			t.Fatalf("remotes miss %s %s", want.ROSTopic, want.ID.String())
		}
	}

	if got := local.Generation(); got != 4 {
		t.Fatalf("generation = %d, want 4", got)
	}
}

// TestSEDPBatchedDatagramIsolatesBadEntry checks one bad entry skips without dropping others.
//
//nolint:gocognit,cyclop // test pins good, bad, and ingest isolation breadth in one run, splitting would obscure intent
func TestSEDPBatchedDatagramIsolatesBadEntry(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xBA)
	local := mustSEDPIndexWithPrefix(t, 0xCA)

	disc, err := peer.DeclareWriter("/discovery_info", "std_msgs__msg__String", "RIHS01_disc", nil)
	if err != nil {
		t.Fatalf("declare discovery: %v", err)
	}

	param, err := peer.DeclareWriter("/parameter_events", "rcl_interfaces__msg__ParameterEvent", "RIHS01_param", nil)
	if err != nil {
		t.Fatalf("declare parameter events: %v", err)
	}

	chatter, err := peer.DeclareWriter("/chatter", "std_msgs__msg__String", StringTypeHash, nil)
	if err != nil {
		t.Fatalf("declare chatter: %v", err)
	}

	good := []SEDPEndpoint{disc, param, chatter}

	var subs [][]byte

	firstSample, err := SerializeSEDPDATA(disc)
	if err != nil {
		t.Fatalf("serialize discovery: %v", err)
	}

	subs = append(subs, mustSEDPDataSubmessage(t, firstSample))

	badBody := mustSEDPDataBody(sedpPublicationsWriter, []rtps.Param{
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString("std_msgs::msg::dds_::String_")},
	})
	badFlags := sedpFlagLittleEndian | sedpFlagInlineQoS | sedpFlagDataPresent
	badSub := []byte{sedpSubmessageDATA, badFlags}
	badSub = binary.LittleEndian.AppendUint16(badSub, uint16(len(badBody))) //nolint:gosec // G115: single-param SEDP body fits uint16
	badSub = append(badSub, badBody...)
	subs = append(subs, badSub)

	for _, ep := range []SEDPEndpoint{param, chatter} {
		data, err := SerializeSEDPDATA(ep)
		if err != nil {
			t.Fatalf("serialize %s: %v", ep.ROSTopic, err)
		}

		subs = append(subs, mustSEDPDataSubmessage(t, data))
	}

	batched := mustSEDPBatchedWithSubs(t, firstSample, subs)

	eps, err := ParseSEDPDATAs(batched)
	if err != nil {
		t.Fatalf("parse batched with bad: %v", err)
	}

	if len(eps) != 3 {
		t.Fatalf("parsed = %d, want 3 good entries", len(eps))
	}

	err = local.ingestSample(batched)
	if err != nil {
		t.Fatalf("ingest batched with bad: %v", err)
	}

	remotes := local.RemoteEndpoints()
	if len(remotes) != 3 {
		t.Fatalf("remotes = %d, want 3", len(remotes))
	}

	for _, want := range good {
		seen := false
		for _, got := range remotes {
			if got.ID.Equal(want.ID) {
				seen = true
				break
			}
		}

		if !seen {
			t.Fatalf("remotes miss %s %s", want.ROSTopic, want.ID.String())
		}
	}
}

// TestSEDPProvisionalPromotesOnConfirmedUpsert pins promotion adoption.
//
//nolint:cyclop // test pins provisional, promotion, and generation checks in one run, splitting would obscure intent
func TestSEDPProvisionalPromotesOnConfirmedUpsert(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xC1)
	peer := mustSEDPIndexWithPrefix(t, 0xC2)

	confirmed := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	provisional := confirmed
	provisional.TypeHash = "RIHS01_prov"
	provisional.QoS = []byte{0x09}

	err := local.ProvisionalInstall(provisional, 1)
	if err != nil {
		t.Fatalf("provisional install: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1 after provisional install", got)
	}

	snap := local.RemoteEndpoints()
	if len(snap) != 1 {
		t.Fatalf("remotes = %d, want 1", len(snap))
	}

	if !snap[0].Provisional {
		t.Fatalf("provisional flag = false, want true")
	}

	if snap[0].FirstSeen.IsZero() {
		t.Fatalf("first seen is zero, want non-zero")
	}

	err = local.UpsertRemote(confirmed)
	if err != nil {
		t.Fatalf("confirmed upsert: %v", err)
	}

	if got := local.Generation(); got != 2 {
		t.Fatalf("generation = %d, want 2 after promotion", got)
	}

	promoted := local.RemoteEndpoints()
	if len(promoted) != 1 {
		t.Fatalf("remotes = %d, want 1", len(promoted))
	}

	if promoted[0].Provisional {
		t.Fatalf("provisional flag = true after promotion, want false")
	}

	if !promoted[0].FirstSeen.IsZero() {
		t.Fatalf("first seen = %v after promotion, want zero", promoted[0].FirstSeen)
	}

	if promoted[0].TypeHash != confirmed.TypeHash {
		t.Fatalf("hash = %q, want %q", promoted[0].TypeHash, confirmed.TypeHash)
	}

	if !bytes.Equal(promoted[0].QoS, confirmed.QoS) {
		t.Fatalf("qos = %x, want %x", promoted[0].QoS, confirmed.QoS)
	}
}

// TestSEDPConfirmedImmuneToProvisional pins confirmed stability.
func TestSEDPConfirmedImmuneToProvisional(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xC3)
	peer := mustSEDPIndexWithPrefix(t, 0xC4)

	confirmed := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	err := local.UpsertRemote(confirmed)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	stale := confirmed
	stale.TypeHash = "RIHS01_stale"
	stale.QoS = []byte{0x07, 0x08}

	err = local.ProvisionalInstall(stale, 1)
	if err != nil {
		t.Fatalf("provisional install over confirmed: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1 after ignored provisional", got)
	}

	snap := local.RemoteEndpoints()
	if len(snap) != 1 {
		t.Fatalf("remotes = %d, want 1", len(snap))
	}

	if snap[0].Provisional {
		t.Fatalf("provisional flag = true, want false for confirmed")
	}

	if snap[0].TypeHash != confirmed.TypeHash {
		t.Fatalf("hash = %q, want confirmed %q", snap[0].TypeHash, confirmed.TypeHash)
	}

	if !bytes.Equal(snap[0].QoS, confirmed.QoS) {
		t.Fatalf("qos = %x, want confirmed %x", snap[0].QoS, confirmed.QoS)
	}
}

// TestSEDPProvisionalExpiryRemovesStale pins TTL sweep and generation.
func TestSEDPProvisionalExpiryRemovesStale(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xC5)
	peer := mustSEDPIndexWithPrefix(t, 0xC6)

	now := time.Now()

	stale := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")
	stale.FirstSeen = now.Add(-sedpProvisionalTTL - time.Second)

	err := local.ProvisionalInstall(stale, 1)
	if err != nil {
		t.Fatalf("provisional install stale: %v", err)
	}

	if got := local.Generation(); got != 1 {
		t.Fatalf("generation = %d, want 1 after install", got)
	}

	removed := local.ExpireProvisional(now)
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}

	if got := local.Generation(); got != 2 {
		t.Fatalf("generation = %d, want 2 after expiry", got)
	}

	if n := len(local.RemoteEndpoints()); n != 0 {
		t.Fatalf("remotes = %d, want 0 after expiry", n)
	}

	freshPeer := mustSEDPIndexWithPrefix(t, 0xC7)
	fresh := mustSEDPWriter(t, freshPeer, "/chatter", "RIHS01_abc")

	err = local.UpsertRemote(fresh)
	if err != nil {
		t.Fatalf("upsert confirmed: %v", err)
	}

	before := local.Generation()

	removed = local.Sweep(now)
	if removed != 0 {
		t.Fatalf("sweep confirmed removed = %d, want 0", removed)
	}

	if got := local.Generation(); got != before {
		t.Fatalf("generation = %d, want %d after confirmed sweep", got, before)
	}
}

// TestSEDPPrefixMismatchDrops pins header prefix binding.
//
// An endpoint GUID prefix differing from the RTPS header prefix drops
// loudly without installing or recording sequence.
func TestSEDPPrefixMismatchDrops(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF1)
	peer := mustSEDPIndexWithPrefix(t, 0xF2)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	data, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	bad := append([]byte(nil), data...)
	for i := 8; i < 20; i++ {
		bad[i] ^= 0xFF
	}

	err = local.ingestSample(bad)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("prefix mismatch ingest = %v, want ErrSEDPInvalidDATA", err)
	}

	if local.Generation() != 0 {
		t.Fatalf("gen = %d, want 0 after prefix drop", local.Generation())
	}

	if len(local.RemoteEndpoints()) != 0 {
		t.Fatalf("remotes installed after prefix mismatch")
	}
}

// TestSEDPSeqGatingAfterUpsert pins post-validation sequence recording.
//
// An invalid endpoint with sequence N must not pollute lastSeq: a later
// valid endpoint with the same sequence still installs.
func TestSEDPSeqGatingAfterUpsert(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF3)
	peer := mustSEDPIndexWithPrefix(t, 0xF4)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	validParams := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString(writer.DDSTopic)},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString(writer.TypeDDS)},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(writer.ID)},
	}

	invalidParams := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: []byte{0x04, 0x00, 0x00, 0x00, 'r', 't', 'x', 'x'}},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString(writer.TypeDDS)},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(writer.ID)},
	}

	setSeq := func(body []byte, seq uint64) {
		binary.LittleEndian.PutUint32(body[sedpDATASeqOff:sedpDATASeqOff+4], uint32(seq>>32))
		binary.LittleEndian.PutUint32(body[sedpDATASeqOff+4:sedpDATASeqOff+8], uint32(seq)) //nolint:gosec // G115: test sequences are small
	}

	badBody := mustSEDPDataBody(sedpPublicationsWriter, invalidParams)
	setSeq(badBody, 9)
	bad := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, badBody)

	err := local.ingestSample(bad)
	if err == nil {
		t.Fatalf("invalid ingest succeeded, want error")
	}

	goodBody := mustSEDPDataBody(sedpPublicationsWriter, validParams)
	setSeq(goodBody, 9)
	good := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, goodBody)

	err = local.ingestSample(good)
	if err != nil {
		t.Fatalf("valid same-seq ingest = %v, want nil (invalid must not pollute)", err)
	}

	if local.Generation() != 1 {
		t.Fatalf("gen = %d, want 1", local.Generation())
	}
}

// TestSEDPSeqZeroNeverAdvances pins seq 0 rejection behavior.
func TestSEDPSeqZeroNeverAdvances(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF5)
	peer := mustSEDPIndexWithPrefix(t, 0xF6)

	writer := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString(writer.DDSTopic)},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString(writer.TypeDDS)},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(writer.ID)},
	}

	zeroBody := mustSEDPDataBody(sedpPublicationsWriter, params)
	binary.LittleEndian.PutUint64(zeroBody[sedpDATASeqOff:sedpDATASeqOff+8], 0)
	zero := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, zeroBody)

	if local.sedpStaleCheck(writer.ID, 0) {
		t.Fatalf("seq 0 reports stale, want false")
	}

	err := local.ingestSample(zero)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("seq 0 ingest = %v, want ErrSEDPInvalidDATA", err)
	}

	if n := len(local.RemoteEndpoints()); n != 0 {
		t.Fatalf("remotes = %d, want 0 after seq 0 rejection", n)
	}

	if got := local.Generation(); got != 0 {
		t.Fatalf("gen = %d, want 0 after seq 0 rejection", got)
	}

	oneBody := mustSEDPDataBody(sedpPublicationsWriter, params)
	binary.LittleEndian.PutUint64(oneBody[sedpDATASeqOff:sedpDATASeqOff+8], 1)
	one := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, oneBody)

	err = local.ingestSample(one)
	if err != nil {
		t.Fatalf("seq 1 after seq 0 = %v, want nil (seq 0 never advances)", err)
	}
}

// TestSEDPDuplicateReannounceCancelsGraceEvict pins wire-level duplicate cancel.
//
// A scheduled dispose eviction must not fire after the same endpoint
// re-announces at the stored sequence: the duplicate proves liveness even
// though it installs nothing, mirroring the UpsertRemote cancel path.
func TestSEDPDuplicateReannounceCancelsGraceEvict(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xF8)
	peer := mustSEDPIndexWithPrefix(t, 0xF9)

	writer := mustSEDPWriter(t, peer, "/gracewire", "RIHS01_gracewire")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeCDRString(writer.DDSTopic)},
		{ID: rtps.PIDTypeName, Value: sedpEncodeCDRString(writer.TypeDDS)},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(writer.ID)},
	}

	firstBody := mustSEDPDataBody(sedpPublicationsWriter, params)
	binary.LittleEndian.PutUint64(firstBody[sedpDATASeqOff:sedpDATASeqOff+8], 1)
	first := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, firstBody)
	if err := local.ingestSample(first); err != nil {
		t.Fatalf("install: %v", err)
	}

	local.SchedulePrefixEvict(writer.ID.Prefix, time.Now())

	secondBody := mustSEDPDataBody(sedpPublicationsWriter, params)
	binary.LittleEndian.PutUint64(secondBody[sedpDATASeqOff:sedpDATASeqOff+8], 1)
	second := mustSEDPMessage(t, writer.ID.Prefix, sedpFlagLittleEndian|sedpFlagInlineQoS|sedpFlagDataPresent, secondBody)
	if err := local.ingestSample(second); err != nil {
		t.Fatalf("duplicate ingest: %v", err)
	}

	if got := local.ExpirePendingEvictions(time.Now().Add(sedpEvictGracePeriod + time.Second)); got != 0 {
		t.Fatalf("expired = %d, want 0 after duplicate cancel", got)
	}

	if n := len(local.RemoteEndpoints()); n != 1 {
		t.Fatalf("remotes = %d, want 1 after duplicate cancel", n)
	}
}

// TestSEDPHeartbeatReplay pins per-writer Count gating with Count==0 single processing.
func TestSEDPHeartbeatReplay(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF7)

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF7 + byte(i)
	}

	key := sedpWriterKey{prefix: prefix, writer: sedpPublicationsWriter}

	if !idx.sedpHeartbeatNote(key, 5, 10) {
		t.Fatalf("first heartbeat not processed")
	}

	if idx.sedpHeartbeatNote(key, 5, 10) {
		t.Fatalf("replay processed, want ignore")
	}

	if idx.sedpHeartbeatNote(key, 4, 10) {
		t.Fatalf("older count processed, want ignore")
	}

	if !idx.sedpHeartbeatNote(key, 6, 12) {
		t.Fatalf("newer heartbeat not processed")
	}

	zeroKey := sedpWriterKey{prefix: prefix, writer: sedpSubscriptionsWriter}
	if !idx.sedpHeartbeatNote(zeroKey, 0, 7) {
		t.Fatalf("first Count==0 not processed")
	}

	if idx.sedpHeartbeatNote(zeroKey, 0, 7) {
		t.Fatalf("repeat Count==0 processed, want single processing without storm")
	}

	if !idx.sedpHeartbeatNote(zeroKey, 0, 8) {
		t.Fatalf("new LastSequence Count==0 not processed")
	}
}

// TestSEDGapFullListClampAndCap pins GAP list application with bounds.
func TestSEDGapFullListClampAndCap(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF8)

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF8 + byte(i)
	}

	key := sedpWriterKey{prefix: prefix, writer: sedpPublicationsWriter}

	idx.sedpApplyGapList(key, []uint64{0, 5})
	idx.mu.Lock()
	got := idx.writerHigh[key]
	idx.mu.Unlock()
	if got != 5 {
		t.Fatalf("no-bound gap high = %d, want 5", got)
	}

	idx.sedpApplyGapList(key, []uint64{1000})
	idx.mu.Lock()
	got = idx.writerHigh[key]
	idx.mu.Unlock()
	if got != 5+sedpGapNoBoundCap {
		t.Fatalf("no-bound over-jump high = %d, want %d", got, 5+sedpGapNoBoundCap)
	}

	boundKey := sedpWriterKey{prefix: prefix, writer: sedpSubscriptionsWriter}
	if !idx.sedpHeartbeatNote(boundKey, 1, 20) {
		t.Fatalf("heartbeat bound not processed")
	}

	idx.sedpApplyGapList(boundKey, []uint64{3, 100})
	idx.mu.Lock()
	got = idx.writerHigh[boundKey]
	idx.mu.Unlock()
	if got != 21 {
		t.Fatalf("clamped gap high = %d, want 21 (bound 20 plus one)", got)
	}

	idx.sedpApplyGapList(boundKey, []uint64{4, 6, 5})
	idx.mu.Lock()
	got = idx.writerHigh[boundKey]
	idx.mu.Unlock()
	if got != 21 {
		t.Fatalf("ordered full-list high = %d, want 21 (stays clamped)", got)
	}
}

// TestSEDPInfoDstUnicast pins INFO_DST enforcement with multicast unenforced.
func TestSEDPInfoDstUnicast(t *testing.T) {
	t.Parallel()

	var local SEDPGUIDPrefix
	for i := range local {
		local[i] = 0xA0 + byte(i)
	}

	build := func(dst *SEDPGUIDPrefix) []byte {
		out := make([]byte, 0, sedpRTPSHeaderLen+sedpSubmessageHeaderLen+12)
		out = append(out, sedpRTPSMagic...)
		out = append(out, sedpRTPSMajor, sedpRTPSMinor, sedpVendorID0, sedpVendorID1)
		out = append(out, local[:]...)
		if dst == nil {
			return out
		}
		out = append(out, sedpSubmessageInfoDst, sedpFlagLittleEndian)
		out = binary.LittleEndian.AppendUint16(out, 12)
		out = append(out, (*dst)[:]...)
		return out
	}

	if err := sedpCheckInfoDstUnicast(build(nil), local); err != nil {
		t.Fatalf("no INFO_DST = %v, want nil", err)
	}

	if err := sedpCheckInfoDstUnicast(build(&local), local); err != nil {
		t.Fatalf("matching INFO_DST = %v, want nil", err)
	}

	var other SEDPGUIDPrefix
	for i := range other {
		other[i] = 0xB0 + byte(i)
	}

	err := sedpCheckInfoDstUnicast(build(&other), local)
	if !errors.Is(err, ErrSEDPInfoDst) {
		t.Fatalf("mismatch = %v, want ErrSEDPInfoDst", err)
	}

	withBody := func(body []byte) []byte {
		t.Helper()
		out := make([]byte, 0, sedpRTPSHeaderLen+sedpSubmessageHeaderLen+len(body))
		out = append(out, sedpRTPSMagic...)
		out = append(out, sedpRTPSMajor, sedpRTPSMinor, sedpVendorID0, sedpVendorID1)
		out = append(out, local[:]...)
		out = append(out, sedpSubmessageInfoDst, sedpFlagLittleEndian)
		out = binary.LittleEndian.AppendUint16(out, uint16(len(body))) //nolint:gosec // G115: test bodies are tiny
		out = append(out, body...)
		return out
	}

	if err := sedpCheckInfoDstUnicast(withBody(nil), local); err != nil {
		t.Fatalf("zero-length INFO_DST = %v, want nil", err)
	}

	if err := sedpCheckInfoDstUnicast(withBody(make([]byte, 12)), local); err != nil {
		t.Fatalf("zero-prefix INFO_DST = %v, want nil", err)
	}

	err = sedpCheckInfoDstUnicast(withBody([]byte{0x01, 0x02, 0x03, 0x04, 0x05}), local)
	if !errors.Is(err, ErrSEDPInfoDst) {
		t.Fatalf("short INFO_DST = %v, want ErrSEDPInfoDst", err)
	}
}

// TestSEDPSubmessageCountCap pins the per-datagram walk bound.
func TestSEDPSubmessageCountCap(t *testing.T) {
	t.Parallel()

	out := make([]byte, 0, sedpRTPSHeaderLen+(sedpMaxSubmessages+1)*sedpSubmessageHeaderLen)
	out = append(out, sedpRTPSMagic...)
	out = append(out, sedpRTPSMajor, sedpRTPSMinor, sedpVendorID0, sedpVendorID1)
	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = byte(i)
	}
	out = append(out, prefix[:]...)
	for range sedpMaxSubmessages + 1 {
		out = append(out, 0x01, sedpFlagLittleEndian, 0x00, 0x00)
	}

	_, _, err := sedpFindAllEndpointDATA(out)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("over-cap = %v, want ErrSEDPInvalidDATA", err)
	}
}

// TestSEDPParamPreCap pins entry counting before full decode.
func TestSEDPParamPreCap(t *testing.T) {
	t.Parallel()

	blob := make([]byte, 0, (sedpMaxParams+2)*4)
	for range sedpMaxParams + 1 {
		blob = binary.LittleEndian.AppendUint16(blob, 0x0040)
		blob = binary.LittleEndian.AppendUint16(blob, 0)
	}
	blob = binary.LittleEndian.AppendUint16(blob, rtps.ParamSentinel)
	blob = binary.LittleEndian.AppendUint16(blob, 0)

	err := sedpCountParams(blob, true)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("pre-cap count = %v, want ErrSEDPInvalidDATA", err)
	}

	_, _, err = sedpDecodeParams(blob, true)
	if !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("pre-cap decode = %v, want ErrSEDPInvalidDATA", err)
	}
}

// TestSEDPDisposeGraceKeepsRemote pins deferred endpoint removal.
//
// Scheduling eviction must leave the remote resolvable until the grace
// elapses so in-flight user DATA still takes; expiring before the
// deadline keeps it, expiring after removes it with a generation bump.
func TestSEDPDisposeGraceKeepsRemote(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE1)
	peer := mustSEDPIndexWithPrefix(t, 0xE2)
	writer := mustSEDPWriter(t, peer, "/grace", "RIHS01_grace")

	if err := local.UpsertRemote(writer); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	base := time.Now()
	local.SchedulePrefixEvict(writer.ID.Prefix, base)

	if n := len(local.RemoteEndpoints()); n != 1 {
		t.Fatalf("remotes = %d, want 1 during grace", n)
	}

	if got := local.ExpirePendingEvictions(base.Add(time.Second)); got != 0 {
		t.Fatalf("expired = %d, want 0 before deadline", got)
	}

	if n := len(local.RemoteEndpoints()); n != 1 {
		t.Fatalf("remotes = %d, want 1 before deadline", n)
	}

	gen := local.Generation()
	if got := local.ExpirePendingEvictions(base.Add(sedpEvictGracePeriod + time.Second)); got != 1 {
		t.Fatalf("expired = %d, want 1 after deadline", got)
	}

	if n := len(local.RemoteEndpoints()); n != 0 {
		t.Fatalf("remotes = %d, want 0 after deadline", n)
	}

	if local.Generation() <= gen {
		t.Fatalf("gen = %d, want above %d after evict", local.Generation(), gen)
	}
}

// TestSEDPReannounceCancelsGraceEvict pins UpsertRemote cancelling a
// scheduled dispose eviction for the same prefix.
func TestSEDPReannounceCancelsGraceEvict(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE3)
	peer := mustSEDPIndexWithPrefix(t, 0xE4)
	writer := mustSEDPWriter(t, peer, "/gracecancel", "RIHS01_gracecancel")

	if err := local.UpsertRemote(writer); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	local.SchedulePrefixEvict(writer.ID.Prefix, time.Now())

	if err := local.UpsertRemote(writer); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}

	if got := local.ExpirePendingEvictions(time.Now().Add(sedpEvictGracePeriod + time.Second)); got != 0 {
		t.Fatalf("expired = %d, want 0 after re-announce cancel", got)
	}

	if n := len(local.RemoteEndpoints()); n != 1 {
		t.Fatalf("remotes = %d, want 1 after cancel", n)
	}
}

// TestSEDPExpirePendingUpsertSurvives pins the TOCTOU hold across expiry.
//
// Scheduling eviction, re-announcing the same prefix, then expiring past
// the deadline must keep the remote: UpsertRemote cancels the pending
// entry, and ExpirePendingEvictions holds the lock across collect and
// remove so no window drops a re-announced endpoint.
func TestSEDPExpirePendingUpsertSurvives(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE5)
	peer := mustSEDPIndexWithPrefix(t, 0xE6)
	writer := mustSEDPWriter(t, peer, "/toctou", "RIHS01_toctou")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	base := time.Now()
	local.SchedulePrefixEvict(writer.ID.Prefix, base)

	err = local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("re-upsert: %v", err)
	}

	if got := local.ExpirePendingEvictions(base.Add(sedpEvictGracePeriod + time.Second)); got != 0 {
		t.Fatalf("expired = %d, want 0 after upsert cancel", got)
	}

	if n := len(local.RemoteEndpoints()); n != 1 {
		t.Fatalf("remotes = %d, want 1 after cancel", n)
	}
}

// TestSEDPDuplicateScheduleDoesNotRearm pins set-if-absent dispose grace.
//
// A duplicate dispose must not extend the deadline: scheduling twice then
// expiring once past the first deadline removes exactly once, and a second
// expiry removes nothing.
func TestSEDPDuplicateScheduleDoesNotRearm(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE7)
	peer := mustSEDPIndexWithPrefix(t, 0xE8)
	writer := mustSEDPWriter(t, peer, "/rearm", "RIHS01_rearm")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	base := time.Now()
	local.SchedulePrefixEvict(writer.ID.Prefix, base)
	local.SchedulePrefixEvict(writer.ID.Prefix, base.Add(3*time.Second))

	if got := local.ExpirePendingEvictions(base.Add(sedpEvictGracePeriod + time.Second)); got != 1 {
		t.Fatalf("expired = %d, want 1 with no re-arm", got)
	}

	if n := len(local.RemoteEndpoints()); n != 0 {
		t.Fatalf("remotes = %d, want 0 after deadline", n)
	}

	if got := local.ExpirePendingEvictions(base.Add(sedpEvictGracePeriod + 4*time.Second)); got != 0 {
		t.Fatalf("second expired = %d, want 0", got)
	}
}

// TestSEDPExpirePendingSingleBumpBatch pins one generation bump per call.
//
// Two remotes under one pending prefix expire together with a single
// generation bump, one change hook, and one remove hook per GUID,
// matching Sweep and ExpireProvisional batch accounting.
func TestSEDPExpirePendingSingleBumpBatch(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xE9)
	peer := mustSEDPIndexWithPrefix(t, 0xEA)
	writerOne := mustSEDPWriter(t, peer, "/batchone", "RIHS01_batchone")
	writerTwo := mustSEDPWriter(t, peer, "/batchtwo", "RIHS01_batchtwo")

	err := local.UpsertRemote(writerOne)
	if err != nil {
		t.Fatalf("upsert one: %v", err)
	}

	err = local.UpsertRemote(writerTwo)
	if err != nil {
		t.Fatalf("upsert two: %v", err)
	}

	var changes int
	local.SetOnChange(func(_ uint64) {
		changes++
	})

	var removed []SEDPGUID
	local.SetOnRemove(func(id SEDPGUID) {
		removed = append(removed, id)
	})

	genBefore := local.Generation()
	base := time.Now()
	local.SchedulePrefixEvict(writerOne.ID.Prefix, base)

	if got := local.ExpirePendingEvictions(base.Add(sedpEvictGracePeriod + time.Second)); got != 2 {
		t.Fatalf("expired = %d, want 2", got)
	}

	if got := local.Generation(); got != genBefore+1 {
		t.Fatalf("gen = %d, want %d single bump", got, genBefore+1)
	}

	if changes != 1 {
		t.Fatalf("change hooks = %d, want 1", changes)
	}

	if len(removed) != 2 {
		t.Fatalf("remove hooks = %d, want 2", len(removed))
	}
}

// TestSEDPStoreSeqGatesUnknownPrefix pins matched gating for lastSeq.
//
// A sequence for a never-seen prefix must not create tracking state,
// while a sequence for a known prefix after upsert must record.
func TestSEDPStoreSeqGatesUnknownPrefix(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xEB)
	peer := mustSEDPIndexWithPrefix(t, 0xEC)
	writer := mustSEDPWriter(t, peer, "/gate", "RIHS01_gate")

	err := local.UpsertRemote(writer)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	local.sedpStoreSeq(writer.ID, 7)

	local.mu.Lock()
	_, seenKnown := local.lastSeq[writer.ID]
	local.mu.Unlock()

	if !seenKnown {
		t.Fatalf("known seq not stored, want gated admit")
	}

	var unknownPrefix SEDPGUIDPrefix
	for i := range unknownPrefix {
		unknownPrefix[i] = 0xFF
	}

	unknown := SEDPGUID{Prefix: unknownPrefix, Entity: writer.ID.Entity}
	local.sedpStoreSeq(unknown, 9)

	local.mu.Lock()
	_, seenUnknown := local.lastSeq[unknown]
	local.mu.Unlock()

	if seenUnknown {
		t.Fatalf("unknown prefix stored, want gate skip")
	}
}

// TestSEDPPendingCapEvictsOldest pins bounded pendingEvict with loud eviction.
func TestSEDPPendingCapEvictsOldest(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xED)
	base := time.Now()

	for i := range sedpAuxCap {
		var prefix SEDPGUIDPrefix
		binary.BigEndian.PutUint32(prefix[0:4], uint32(i))
		local.SchedulePrefixEvict(prefix, base.Add(time.Duration(i)*time.Millisecond))
	}

	local.mu.Lock()
	n := len(local.pendingEvict)
	local.mu.Unlock()

	if n != sedpAuxCap {
		t.Fatalf("pending len = %d, want %d", n, sedpAuxCap)
	}

	var oldest SEDPGUIDPrefix
	binary.BigEndian.PutUint32(oldest[0:4], 0)
	local.SchedulePrefixEvict(oldest, base)

	var newest SEDPGUIDPrefix
	binary.BigEndian.PutUint32(newest[0:4], uint32(sedpAuxCap+99))
	local.SchedulePrefixEvict(newest, base.Add(time.Hour))

	local.mu.Lock()
	_, seenOldest := local.pendingEvict[oldest]
	_, seenNewest := local.pendingEvict[newest]
	after := len(local.pendingEvict)
	local.mu.Unlock()

	if after != sedpAuxCap {
		t.Fatalf("pending len after = %d, want %d", after, sedpAuxCap)
	}

	if seenOldest {
		t.Fatalf("oldest pending still present, want evicted")
	}

	if !seenNewest {
		t.Fatalf("newest pending missing, want cap admit")
	}
}

// TestSEDPHeartbeatCapEvicts pins bounded heartbeat tables.
func TestSEDPHeartbeatCapEvicts(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xEE)

	for i := range sedpAuxCap + 5 {
		var prefix SEDPGUIDPrefix
		binary.BigEndian.PutUint32(prefix[0:4], uint32(i))
		binary.BigEndian.PutUint32(prefix[4:8], uint32(i+1))
		key := sedpWriterKey{prefix: prefix, writer: sedpPublicationsWriter}
		idx.sedpHeartbeatNote(key, int32(i+1), uint64(i+1))
	}

	idx.mu.Lock()
	nLast := len(idx.hbLast)
	nCount := len(idx.hbCount)
	var newest SEDPGUIDPrefix
	binary.BigEndian.PutUint32(newest[0:4], uint32(sedpAuxCap+4))
	binary.BigEndian.PutUint32(newest[4:8], uint32(sedpAuxCap+5))
	_, lastSeen := idx.hbLast[sedpWriterKey{prefix: newest, writer: sedpPublicationsWriter}]
	idx.mu.Unlock()

	if nLast > sedpAuxCap {
		t.Fatalf("hbLast len = %d, want at most %d", nLast, sedpAuxCap)
	}

	if nCount > sedpAuxCap {
		t.Fatalf("hbCount len = %d, want at most %d", nCount, sedpAuxCap)
	}

	if !lastSeen {
		t.Fatalf("newest heartbeat key missing, want cap to evict old entries instead of dropping new ones")
	}
}

// TestSEDPWriterHighCapEvicts pins bounded writerHigh.
func TestSEDPWriterHighCapEvicts(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xEF)

	for i := range sedpAuxCap + 5 {
		var prefix SEDPGUIDPrefix
		binary.BigEndian.PutUint32(prefix[0:4], uint32(5000+i))
		key := sedpWriterKey{prefix: prefix, writer: sedpPublicationsWriter}
		idx.sedpApplyGapList(key, []uint64{uint64(i + 1)})
	}

	idx.mu.Lock()
	n := len(idx.writerHigh)
	var newest SEDPGUIDPrefix
	binary.BigEndian.PutUint32(newest[0:4], uint32(5000+sedpAuxCap+4))
	_, newestSeen := idx.writerHigh[sedpWriterKey{prefix: newest, writer: sedpPublicationsWriter}]
	idx.mu.Unlock()

	if n > sedpAuxCap {
		t.Fatalf("writerHigh len = %d, want at most %d", n, sedpAuxCap)
	}

	if !newestSeen {
		t.Fatalf("newest writerHigh key missing, want cap to evict old entries instead of dropping new ones")
	}
}

// TestSEDPEntityForBoundaryGuards24Bits pins the loud counter guard.
func TestSEDPEntityForBoundaryGuards24Bits(t *testing.T) {
	t.Parallel()

	id := sedpEntityFor(sedpUserEntityMax, false)
	if id == (SEDPEntityID{}) {
		t.Fatalf("max entity is zero, want valid id")
	}

	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("counter above 24 bits did not panic")
			}
		}()

		_ = sedpEntityFor(sedpUserEntityMax+1, false)
	}()
}

// TestSEDPDuplicateDeclareKeepsSequence pins check-then-increment stability.
//
// A duplicate declare must not burn an entity slot: rewinding next onto an
// existing entity then declaring again fails without advancing next,
// matching the service declare path.
func TestSEDPDuplicateDeclareKeepsSequence(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF0)

	_, err := idx.DeclareWriter("/dup", "std_msgs__msg__String", "h1", nil)
	if err != nil {
		t.Fatalf("first declare: %v", err)
	}

	idx.mu.Lock()
	rewound := idx.next - 1
	idx.next = rewound
	before := idx.next
	idx.mu.Unlock()

	_, err = idx.DeclareWriter("/dup2", "std_msgs__msg__String", "h2", nil)
	if err == nil {
		t.Fatalf("duplicate declare succeeded, want error")
	}

	idx.mu.Lock()
	after := idx.next
	idx.mu.Unlock()

	if after != before {
		t.Fatalf("next = %d, want %d no burn on duplicate", after, before)
	}
}

// TestSEDPCheckInfoDstShortBodyDrops pins loud short INFO_DST handling.
func TestSEDPCheckInfoDstShortBodyDrops(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xA1 + byte(i)
	}

	hdr := rtps.DefaultHeader([12]byte(prefix))
	shortBody := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	data, err := rtps.EncodeMessage(hdr, []rtps.RawSubmessage{{ID: sedpSubmessageInfoDst, Flags: 0x01, Body: shortBody}})
	if err != nil {
		t.Fatalf("encode short INFO_DST: %v", err)
	}

	err = sedpCheckInfoDstUnicast(data, prefix)
	if !errors.Is(err, ErrSEDPInfoDst) {
		t.Fatalf("short INFO_DST err = %v, want ErrSEDPInfoDst", err)
	}
}

// TestSEDPBigEndianPartitionRefusedLoudly pins BE partition fail-closed behavior.
func TestSEDPBigEndianPartitionRefusedLoudly(t *testing.T) {
	t.Parallel()

	local := mustSEDPIndexWithPrefix(t, 0xFA)
	peer := mustSEDPIndexWithPrefix(t, 0xFB)

	writer := mustSEDPWriter(t, peer, "/bepart", "RIHS01_bepart")

	params := []rtps.Param{
		{ID: rtps.PIDTopicName, Value: sedpEncodeBECDRString(writer.DDSTopic)},
		{ID: rtps.PIDTypeName, Value: sedpEncodeBECDRString(writer.TypeDDS)},
		{ID: rtps.PIDEndpointGUIDWire, Value: sedpEncodeEndpointGUID(writer.ID)},
		{ID: PIDPartition, Value: []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 'A', 0x00}},
	}

	body := mustSEDPDataBodyOrder(sedpPublicationsWriter, params, false)
	raw := mustSEDPMessageOrder(t, writer.ID.Prefix, sedpFlagInlineQoS|sedpFlagDataPresent, body, false)

	err := local.ingestSample(raw)
	if err == nil {
		t.Fatal("big-endian partition ingest succeeded, want loud refusal")
	}
	if len(local.RemoteEndpoints()) != 0 {
		t.Fatalf("remotes = %d, want 0 after BE partition refusal", len(local.RemoteEndpoints()))
	}
}

// TestPartitionDeclaresedp3FailClosed pins declare fail-closed on bad partitions.
//
// Malformed partition params must reject the declare loudly instead of
// degrading to the default partition, so a truncated list or a bad name
// never silently meets the wrong peers. Valid partition QoS still declares
// with the set carried.
func TestPartitionDeclaresedp3FailClosed(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF1)

	validParam, err := PartitionParam([]string{"A"})
	if err != nil {
		t.Fatalf("partition param: %v", err)
	}

	validQoS, err := rtps.EncodeParams([]rtps.Param{validParam})
	if err != nil {
		t.Fatalf("encode valid qos: %v", err)
	}

	ep, err := idx.DeclareWriter("/sedp3part", "std_msgs__msg__String", "RIHS01_sedp3", validQoS)
	if err != nil {
		t.Fatalf("valid partition declare: %v", err)
	}

	if len(ep.Partitions) != 1 || ep.Partitions[0] != "A" {
		t.Fatalf("partitions = %q, want [A]", ep.Partitions)
	}

	badValue := []byte{
		0x01, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
		'A', ',', 0x00, 0x00,
	}

	badQoS, err := rtps.EncodeParams([]rtps.Param{{ID: PIDPartition, Value: badValue}})
	if err != nil {
		t.Fatalf("encode bad qos: %v", err)
	}

	if _, err = idx.DeclareWriter("/sedp3bad", "std_msgs__msg__String", "RIHS01_sedp3", badQoS); err == nil {
		t.Fatal("comma partition declare succeeded, want loud reject")
	}

	shortValue := []byte{0x01, 0x00}

	shortQoS, err := rtps.EncodeParams([]rtps.Param{{ID: PIDPartition, Value: shortValue}})
	if err != nil {
		t.Fatalf("encode short qos: %v", err)
	}

	if _, err = idx.DeclareReader("/sedp3short", "std_msgs__msg__String", "RIHS01_sedp3", shortQoS); err == nil {
		t.Fatal("truncated partition declare succeeded, want loud reject")
	}

	if _, err = idx.DeclareWriter("/sedp3opaque", "std_msgs__msg__String", "RIHS01_sedp3", []byte{0xFF}); err == nil {
		t.Fatal("undecodable qos declare succeeded, want loud reject")
	}
}

// TestStampLocalPartitionssedp3WritersExempt documents why writers stay exempt.
//
// StampLocalPartitions backfills only readers: the subscribe path carries
// partitions while the publish path has no partition API, and stamping
// writers on a subscribe would leak subscription state into publication.
// Writers join partitions only through declare QoS, never through this
// reader-only backfill, so a writer on the same topic keeps the default
// partition while the reader moves.
// checkStampedWriterExempt pins that the writer keeps default partitions.
func checkStampedWriterExempt(t *testing.T, ep, writer SEDPEndpoint) bool {
	t.Helper()

	if !ep.ID.Equal(writer.ID) {
		return false
	}

	if len(ep.Partitions) != 0 {
		t.Fatalf("writer partitions = %q, want default (exempt)", ep.Partitions)
	}

	return true
}

// checkStampedReaderMoved pins that the reader carries partition A.
func checkStampedReaderMoved(t *testing.T, ep SEDPEndpoint) bool {
	t.Helper()

	if !ep.IsReader || ep.ROSTopic != "/sedp3stamp" {
		return false
	}

	if len(ep.Partitions) != 1 || ep.Partitions[0] != "A" {
		t.Fatalf("reader partitions = %q, want [A]", ep.Partitions)
	}

	return true
}

func TestStampLocalPartitionssedp3WritersExempt(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF2)

	writer := mustSEDPWriter(t, idx, "/sedp3stamp", "RIHS01_sedp3")
	mustSEDPReader(t, idx, "/sedp3stamp", "RIHS01_sedp3")

	idx.StampLocalPartitions("/sedp3stamp", "std_msgs__msg__String", []string{"A"})

	var foundWriter, foundReader bool

	for _, ep := range idx.LocalEndpoints() {
		if checkStampedWriterExempt(t, ep, writer) {
			foundWriter = true
		}
		if checkStampedReaderMoved(t, ep) {
			foundReader = true
		}
	}

	if !foundWriter || !foundReader {
		t.Fatalf("locals miss writer=%v reader=%v", foundWriter, foundReader)
	}
}

// TestPayloadQoSsedp3MalformedMarks pins malformed QoS fail-closed ingest.
//
// A present-but-malformed QoS value must mark RxOMalformed instead of
// silently falling back to inline-only params, so the endpoint stays
// visible for INCOMPATIBLE status but never matches. Absent QoS decodes to
// DDS spec defaults, and valid QoS parses cleanly.
func TestPayloadQoSsedp3MalformedMarks(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF3)
	ep := mustSEDPWriter(t, idx, "/sedp3qos", "RIHS01_sedp3")
	identity := mustSEDPIdentityParams(t, ep)

	malformed := append(append([]rtps.Param(nil), identity...),
		rtps.Param{ID: rtps.PIDReliability, Value: []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}})

	fields, err := sedpEndpointFields(malformed, true)
	if err != nil {
		t.Fatalf("malformed qos fields: %v", err)
	}

	if !fields.wireQoSMalformed || fields.hasWireQoS {
		t.Fatalf("malformed flags = (malformed=%v has=%v), want (true false)", fields.wireQoSMalformed, fields.hasWireQoS)
	}

	blank, err := sedpEndpointFields(identity, true)
	if err != nil {
		t.Fatalf("blank qos fields: %v", err)
	}

	if blank.wireQoSMalformed || !blank.hasWireQoS {
		t.Fatalf("blank flags = (malformed=%v has=%v), want (false true)", blank.wireQoSMalformed, blank.hasWireQoS)
	}

	if blank.wireQoS.ReliabilityKind != writerQoSReliabilityBestEffort || blank.wireQoS.DurabilityKind != sedpDurabilityVolatile || blank.wireQoS.Depth != 1 {
		t.Fatalf("blank qos = %+v, want best-effort volatile depth 1", blank.wireQoS)
	}
}

// mustSEDPHeartbeatFirst extracts the first heartbeat first and last
// sequences for one writer from a serialized sample.
func mustSEDPHeartbeatFirst(t *testing.T, raw []byte, wantWriter SEDPEntityID) (uint64, uint64) {
	t.Helper()

	off := sedpRTPSHeaderLen
	for off < len(raw) {
		if len(raw)-off < sedpSubmessageHeaderLen {
			t.Fatalf("submessage header truncated at %d", off)
		}

		id := raw[off]
		flags := raw[off+sedpSubmessageFlagsOff]

		if flags&sedpFlagLittleEndian == 0 {
			t.Fatalf("submessage %#02x flags %#02x miss LE", id, flags)
		}

		length := int(binary.LittleEndian.Uint16(raw[off+sedpSubmessageLengthOff : off+sedpSubmessageHeaderLen]))
		end := off + sedpSubmessageHeaderLen + length

		if end > len(raw) {
			t.Fatalf("submessage %#02x length %d overruns %d", id, length, len(raw)-off)
		}

		body := raw[off+sedpSubmessageHeaderLen : end]
		off = end

		if id != sedpSubmessageHeartbeat {
			continue
		}

		if len(body) != sedpHeartbeatSize {
			t.Fatalf("heartbeat body = %d, want %d", len(body), sedpHeartbeatSize)
		}

		var writer SEDPEntityID

		copy(writer[:], body[sedpHeartbeatWriterOff:sedpHeartbeatWriterOff+sedpEntityLen])

		if writer != wantWriter {
			continue
		}

		first := uint64(binary.LittleEndian.Uint32(body[8:12]))<<32 | uint64(binary.LittleEndian.Uint32(body[12:16]))
		last := uint64(binary.LittleEndian.Uint32(body[16:20]))<<32 | uint64(binary.LittleEndian.Uint32(body[20:24]))

		return first, last
	}

	t.Fatalf("no heartbeat for writer %x", wantWriter)

	return 0, 0
}

// TestSEDPHeartbeatFirstTracksLowestAvailable pins tracked heartbeat first.
//
// Heartbeats advertise the tracked lowest-available sequence per writer
// instead of a constant: streams start at 1 with no pruning, so fresh
// streams advertise 1 and repeated serializes keep the low while last
// advances. Publications, subscriptions, and topics streams track
// independently.
func TestSEDPHeartbeatFirstTracksLowestAvailable(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF7)
	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_low")
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_low")

	firstRaw, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize first: %v", err)
	}

	firstFirst, firstLast := mustSEDPHeartbeatFirst(t, firstRaw, sedpPublicationsWriter)
	if firstFirst != 1 {
		t.Fatalf("first heartbeat first = %d, want tracked low 1", firstFirst)
	}

	secondRaw, err := SerializeSEDPDATA(writer)
	if err != nil {
		t.Fatalf("serialize second: %v", err)
	}

	secondFirst, secondLast := mustSEDPHeartbeatFirst(t, secondRaw, sedpPublicationsWriter)
	if secondFirst != firstFirst {
		t.Fatalf("second heartbeat first = %d, want tracked low %d", secondFirst, firstFirst)
	}

	if secondLast <= firstLast {
		t.Fatalf("second heartbeat last = %d, want above %d", secondLast, firstLast)
	}

	if got := sedpWriterFirstAvailable(writer.ID.Prefix, sedpPublicationsWriter); got != firstFirst {
		t.Fatalf("tracked low = %d, want %d", got, firstFirst)
	}

	readerRaw, err := SerializeSEDPDATA(reader)
	if err != nil {
		t.Fatalf("serialize reader: %v", err)
	}

	readerFirst, _ := mustSEDPHeartbeatFirst(t, readerRaw, sedpSubscriptionsWriter)
	if readerFirst != 1 {
		t.Fatalf("reader heartbeat first = %d, want independent low 1", readerFirst)
	}

	if got := sedpWriterFirstAvailable(reader.ID.Prefix, sedpSubscriptionsWriter); got != 1 {
		t.Fatalf("reader tracked low = %d, want 1", got)
	}
}

// TestSEDPWriterFirstAvailableDefaultsOne pins the unseen-stream fallback.
func TestSEDPWriterFirstAvailableDefaultsOne(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF6 + byte(i)
	}

	if got := sedpWriterFirstAvailable(prefix, sedpPublicationsWriter); got != 1 {
		t.Fatalf("unseen low = %d, want 1", got)
	}
}

// mustSerializeTopics builds one topics sample and fails the test on error.
func mustSerializeTopics(t *testing.T, prefix SEDPGUIDPrefix, topic SEDPTopic) []byte {
	t.Helper()

	raw, err := SerializeSEDPTopicsDATA(prefix, topic)
	if err != nil {
		t.Fatalf("serialize topics: %v", err)
	}

	return raw
}

// mustParseTopicsSample parses one topics sample and fails the test on error.
func mustParseTopicsSample(t *testing.T, raw []byte) SEDPTopic {
	t.Helper()

	back, err := ParseSEDPTopicsDATA(raw)
	if err != nil {
		t.Fatalf("parse topics: %v", err)
	}

	return back
}

// checkTopicsWriter asserts the Topics DATA writer entity.
func checkTopicsWriter(t *testing.T, raw []byte) {
	t.Helper()

	body, _, err := sedpFindTopicsDATA(raw)
	if err != nil {
		t.Fatalf("find topics DATA: %v", err)
	}

	writer, err := sedpDATAWriter(body)
	if err != nil {
		t.Fatalf("topics writer: %v", err)
	}

	if writer != sedpTopicsWriter {
		t.Fatalf("topics writer = %x, want %x", writer, sedpTopicsWriter)
	}
}

// TestSEDPTopicsRoundTrip pins topics announce and parse mirroring.
func TestSEDPTopicsRoundTrip(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF5 + byte(i)
	}

	topic := SEDPTopic{DDSTopic: "rt/chatter", TypeDDS: "std_msgs::msg::dds_::String_", TypeIDL: "std_msgs__msg__String"}

	raw := mustSerializeTopics(t, prefix, topic)

	checkTopicsWriter(t, raw)

	if back := mustParseTopicsSample(t, raw); back != topic {
		t.Fatalf("topics round trip = %+v, want %+v", back, topic)
	}

	batch, err := ParseSEDPTopicsDATAs(raw)
	if err != nil {
		t.Fatalf("parse topics batch: %v", err)
	}

	if len(batch) != 1 || batch[0] != topic {
		t.Fatalf("topics batch = %+v, want one %+v", batch, topic)
	}

	first, last := mustSEDPHeartbeatFirst(t, raw, sedpTopicsWriter)
	if first != 1 || last == 0 {
		t.Fatalf("topics heartbeat first/last = %d/%d, want 1/positive", first, last)
	}

	if _, err := ParseSEDPDATA(raw); err == nil {
		t.Fatalf("endpoint parse of topics DATA succeeded, want reject")
	}
}

// TestSEDPTopicsValidateRejects pins fail-closed topics validation.
func TestSEDPTopicsValidateRejects(t *testing.T) {
	t.Parallel()

	var prefix SEDPGUIDPrefix
	for i := range prefix {
		prefix[i] = 0xF4 + byte(i)
	}

	for _, topic := range []SEDPTopic{
		{DDSTopic: "", TypeDDS: "std_msgs::msg::dds_::String_"},
		{DDSTopic: "rt/chatter", TypeDDS: ""},
		{DDSTopic: "rt/chatter", TypeDDS: "bogus::Type"},
		{DDSTopic: "/leading-slash", TypeDDS: "std_msgs::msg::dds_::String_"},
		{DDSTopic: "rt//empty", TypeDDS: "std_msgs::msg::dds_::String_"},
	} {
		if _, err := SerializeSEDPTopicsDATA(prefix, topic); err == nil {
			t.Fatalf("serialize topics %+v succeeded, want reject", topic)
		}
	}
}

// TestSEDPTopicsSkippedByEndpointIngest pins quiet skip of Topics DATA.
//
// A spec peer announcing TopicBuiltinTopicData sends no endpoint DATA,
// which is a known builtin, not poison: ingest skips quietly without
// installing or bumping generation. A mixed datagram still installs the
// endpoint DATA it carries.
func TestSEDPTopicsSkippedByEndpointIngest(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xF9)
	producer := mustSEDPIndexWithPrefix(t, 0xF8)
	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_topics")

	topicsRaw, err := SerializeSEDPTopicsDATA(ep.ID.Prefix, SEDPTopic{DDSTopic: "rt/chatter", TypeDDS: "std_msgs::msg::dds_::String_"})
	if err != nil {
		t.Fatalf("serialize topics: %v", err)
	}

	if err := idx.ingestSample(topicsRaw); err != nil {
		t.Fatalf("ingest topics-only: %v", err)
	}

	if idx.Generation() != 0 {
		t.Fatalf("generation = %d, want 0 for skipped topics", idx.Generation())
	}

	if got := len(idx.RemoteEndpoints()); got != 0 {
		t.Fatalf("remotes = %d, want 0 for skipped topics", got)
	}

	endpointRaw, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize endpoint: %v", err)
	}

	mixed := append(append([]byte(nil), topicsRaw...), endpointRaw[sedpRTPSHeaderLen:]...)

	if err := idx.ingestSample(mixed); err != nil {
		t.Fatalf("ingest mixed: %v", err)
	}

	remotes := idx.RemoteEndpoints()
	if len(remotes) != 1 {
		t.Fatalf("mixed remotes = %d, want 1", len(remotes))
	}

	if remotes[0].DDSTopic != "rt/chatter" {
		t.Fatalf("mixed topic = %q, want rt/chatter", remotes[0].DDSTopic)
	}
}

// sedpTestEnabledSuite builds a deny-default suite for fail-closed tests.
//
// The fake material paths never load: NewSuite defers file reads to the
// first decision, so every enabled check refuses while the config stays
// valid.
func sedpTestEnabledSuite(t *testing.T) *ddssecurity.Suite {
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
		t.Fatalf("new enabled suite: %v", err)
	}

	return suite
}

// mustSedpTestDisabledSuite builds a tolerance-mode suite.
func mustSedpTestDisabledSuite(t *testing.T) *ddssecurity.Suite {
	t.Helper()

	suite, err := ddssecurity.NewSuite(ddssecurity.SuiteConfig{})
	if err != nil {
		t.Fatalf("new disabled suite: %v", err)
	}

	return suite
}

// TestSEDPUpsertRemoteSecurityRefusesWhenEnabled pins fail-closed remote install.
//
// An enabled suite refuses the endpoint before it enters the index: the
// call errors, the remote never appears, and generation never moves.
func TestSEDPUpsertRemoteSecurityRefusesWhenEnabled(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xA0)
	guarded := mustSEDPIndexWithPrefix(t, 0xA1)
	guarded.SetSecuritySuite(sedpTestEnabledSuite(t))

	ep := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	if err := guarded.UpsertRemote(ep); err == nil {
		t.Fatalf("enabled suite installed remote, want refuse")
	}

	if got := len(guarded.RemoteEndpoints()); got != 0 {
		t.Fatalf("remotes = %d, want 0 after refuse", got)
	}

	if got := guarded.Generation(); got != 0 {
		t.Fatalf("generation = %d, want 0 after refuse", got)
	}
}

// TestSEDPUpsertRemoteSecurityDisabledAllows pins tolerance mode.
//
// A nil or disabled suite installs exactly as today with byte-identical
// behavior: the same endpoint the enabled suite refuses installs and
// bumps generation once.
func TestSEDPUpsertRemoteSecurityDisabledAllows(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xA2)

	ep := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	for _, suite := range []*ddssecurity.Suite{nil, mustSedpTestDisabledSuite(t)} {
		guarded := mustSEDPIndexWithPrefix(t, 0xA3)

		guarded.SetSecuritySuite(suite)

		if err := guarded.UpsertRemote(ep); err != nil {
			t.Fatalf("tolerance upsert: %v", err)
		}

		if got := len(guarded.RemoteEndpoints()); got != 1 {
			t.Fatalf("remotes = %d, want 1 in tolerance mode", got)
		}

		if got := guarded.Generation(); got != 1 {
			t.Fatalf("generation = %d, want 1 in tolerance mode", got)
		}
	}
}

// TestSEDPDeclareSecurityRefusesWhenEnabled pins fail-closed local declares.
//
// An enabled suite refuses the declare before the record enters the
// index. Clearing the suite recovers tolerance mode on the same index.
func TestSEDPDeclareSecurityRefusesWhenEnabled(t *testing.T) {
	t.Parallel()

	guarded := mustSEDPIndexWithPrefix(t, 0xA4)
	guarded.SetSecuritySuite(sedpTestEnabledSuite(t))

	if _, err := guarded.DeclareWriter("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil); err == nil {
		t.Fatalf("enabled suite declared writer, want refuse")
	}

	if _, err := guarded.DeclareReader("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil); err == nil {
		t.Fatalf("enabled suite declared reader, want refuse")
	}

	if got := len(guarded.LocalEndpoints()); got != 0 {
		t.Fatalf("locals = %d, want 0 after refuse", got)
	}

	guarded.SetSecuritySuite(nil)

	if _, err := guarded.DeclareWriter("/chatter", "std_msgs__msg__String", "RIHS01_abc", nil); err != nil {
		t.Fatalf("tolerance declare after clear: %v", err)
	}
}

// TestSEDPProvisionalInstallSecurityRefusesWhenEnabled pins fail-closed fast-path install.
//
// An enabled suite refuses the provisional placeholder before it enters
// the index; a nil or disabled suite installs exactly as today.
func TestSEDPProvisionalInstallSecurityRefusesWhenEnabled(t *testing.T) {
	t.Parallel()

	peer := mustSEDPIndexWithPrefix(t, 0xA5)
	ep := mustSEDPWriter(t, peer, "/chatter", "RIHS01_abc")

	guarded := mustSEDPIndexWithPrefix(t, 0xA6)
	guarded.SetSecuritySuite(sedpTestEnabledSuite(t))

	if err := guarded.ProvisionalInstall(ep, 1); err == nil {
		t.Fatalf("enabled suite installed provisional, want refuse")
	}

	if got := len(guarded.RemoteEndpoints()); got != 0 {
		t.Fatalf("remotes = %d, want 0 after refuse", got)
	}

	if got := guarded.Generation(); got != 0 {
		t.Fatalf("generation = %d, want 0 after refuse", got)
	}

	plain := mustSEDPIndexWithPrefix(t, 0xA7)

	if err := plain.ProvisionalInstall(ep, 1); err != nil {
		t.Fatalf("tolerance provisional install: %v", err)
	}
}

// TestSEDPIngestSecurityRefusesWhenEnabled pins fail-closed ingest gating.
//
// An enabled suite refuses the wire sample through the UpsertRemote gate
// before install: nothing installs, generation never moves, and no sequence
// records, so a later tolerance ingest of the same sample still installs.
// A nil suite keeps the current ingest behavior byte-identical.
func TestSEDPIngestSecurityRefusesWhenEnabled(t *testing.T) {
	t.Parallel()

	producer := mustSEDPIndexWithPrefix(t, 0xB0)
	ep := mustSEDPWriter(t, producer, "/chatter", "RIHS01_abc")

	raw, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize endpoint: %v", err)
	}

	guarded := mustSEDPIndexWithPrefix(t, 0xB1)
	guarded.SetSecuritySuite(sedpTestEnabledSuite(t))

	err = guarded.ingestSample(raw)
	if err == nil {
		t.Fatalf("enabled suite ingested remote sample, want refuse")
	}

	if got := len(guarded.RemoteEndpoints()); got != 0 {
		t.Fatalf("remotes = %d, want 0 after refuse", got)
	}

	if got := guarded.Generation(); got != 0 {
		t.Fatalf("generation = %d, want 0 after refuse", got)
	}

	guarded.SetSecuritySuite(nil)

	err = guarded.ingestSample(raw)
	if err != nil {
		t.Fatalf("tolerance ingest after clear: %v", err)
	}

	if got := len(guarded.RemoteEndpoints()); got != 1 {
		t.Fatalf("remotes = %d, want 1 after tolerance ingest", got)
	}
}

// TestSEDPTopicsSnapshotDedupesLocals pins topic derivation from locals.
//
// A writer plus reader on one DDS topic yield one topic, and a second
// topic adds a second entry sorted by DDS name.
func TestSEDPTopicsSnapshotDedupesLocals(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC0)

	mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")
	mustSEDPWriter(t, idx, "/other", "RIHS01_other")

	topics := idx.TopicsSnapshot()

	if len(topics) != 2 {
		t.Fatalf("topics = %d, want 2 deduped", len(topics))
	}

	if topics[0].DDSTopic != "rt/chatter" || topics[1].DDSTopic != "rt/other" {
		t.Fatalf("topics = %q %q, want rt/chatter rt/other", topics[0].DDSTopic, topics[1].DDSTopic)
	}

	if topics[0].TypeDDS == "" || topics[1].TypeDDS == "" {
		t.Fatalf("topics miss type names")
	}

	if got := len(mustSEDPIndexWithPrefix(t, 0xC1).TopicsSnapshot()); got != 0 {
		t.Fatalf("empty index topics = %d, want 0", got)
	}
}

// TestSEDPAnnounceTopicsSnapshotSendsTopics pins the topics send helper.
//
// Every snapshotted topic serializes from the index prefix and parses
// back as Topics DATA with the matching DDS name.
func TestSEDPAnnounceTopicsSnapshotSendsTopics(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC4)

	mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	mustSEDPWriter(t, idx, "/other", "RIHS01_other")

	topics := idx.TopicsSnapshot()
	sender := &fakeSEDPSender{}

	if err := sedpAnnounceTopicsSnapshot(context.Background(), sender, idx.snapshotPrefix(), topics); err != nil {
		t.Fatalf("announce topics: %v", err)
	}

	if got := sender.count(); got != len(topics) {
		t.Fatalf("sent = %d, want %d topics", got, len(topics))
	}

	seen := make(map[string]bool)

	for _, raw := range sender.snapshot() {
		topic, err := ParseSEDPTopicsDATA(raw)
		if err != nil {
			t.Fatalf("parse topics sample: %v", err)
		}

		seen[topic.DDSTopic] = true
	}

	if !seen["rt/chatter"] || !seen["rt/other"] {
		t.Fatalf("announced topics = %v, want rt/chatter and rt/other", seen)
	}

	empty := &fakeSEDPSender{}

	if err := sedpAnnounceTopicsSnapshot(context.Background(), empty, idx.snapshotPrefix(), nil); err != nil {
		t.Fatalf("announce zero topics: %v", err)
	}

	if got := empty.count(); got != 0 {
		t.Fatalf("sent = %d, want 0 for zero topics", got)
	}
}

// TestSEDPAnnounceLoopIncludesTopics pins endpoint plus Topics announce.
//
// The loop sends endpoint DATA for every local plus Topics DATA for the
// distinct topic, so spec peers learn TopicBuiltinTopicData alongside
// endpoint announcements.
func TestSEDPAnnounceLoopIncludesTopics(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC5)

	writer := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")
	reader := mustSEDPReader(t, idx, "/chatter", "RIHS01_abc")

	sender := &fakeSEDPSender{}

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		errCh <- idx.AnnounceLoop(ctx, sender)
	}()

	waitForSEDP(t, 2*time.Second, func() bool {
		return sender.count() >= 3
	}, "initial announce of 2 endpoints plus 1 topic")

	waitForSEDPLoopCancel(t, cancel, errCh)

	endpoints := 0
	topics := 0

	for _, raw := range sender.snapshot() {
		if _, err := ParseSEDPTopicsDATA(raw); err == nil {
			topics++

			continue
		}

		if _, err := ParseSEDPDATA(raw); err != nil {
			t.Fatalf("parse announced: %v", err)
		}

		endpoints++
	}

	if endpoints < 2 {
		t.Fatalf("endpoint samples = %d, want at least 2", endpoints)
	}

	if topics < 1 {
		t.Fatalf("topic samples = %d, want at least 1", topics)
	}

	seen := collectSEDPGUIDs(t, sender.snapshot())
	if !seen[writer.ID.String()] {
		t.Fatalf("announce misses writer %s", writer.ID.String())
	}

	if !seen[reader.ID.String()] {
		t.Fatalf("announce misses reader %s", reader.ID.String())
	}
}

// TestSEDPSharedWriterInterleavedSeqsAccepted pins per-endpoint replay gating.
//
// Two endpoints share one builtin writer stream with interleaved
// per-writer sequences. Delivering the newer sibling first advances the
// writer high past the other endpoint's newest sample; that sample must
// still install because the replay gate is per endpoint GUID, not per
// writer. A genuine same-endpoint replay stays quiet without moving
// generation, proving writerHigh never gates ingest.
func TestSEDPSharedWriterInterleavedSeqsAccepted(t *testing.T) {
	t.Parallel()

	producer := mustSEDPIndexWithPrefix(t, 0xC6)
	consumer := mustSEDPIndexWithPrefix(t, 0xC7)

	first := mustSEDPWriter(t, producer, "/chatter", "RIHS01_abc")
	second := mustSEDPWriter(t, producer, "/other", "RIHS01_other")

	rawFirst, err := SerializeSEDPDATA(first)
	if err != nil {
		t.Fatalf("serialize first: %v", err)
	}

	rawSecond, err := SerializeSEDPDATA(second)
	if err != nil {
		t.Fatalf("serialize second: %v", err)
	}

	if seqFirst, seqSecond := sedpTestSeqOf(t, rawFirst), sedpTestSeqOf(t, rawSecond); seqSecond <= seqFirst {
		t.Fatalf("writer stream sequences %d then %d, want increasing", seqFirst, seqSecond)
	}

	if err := consumer.ingestSample(rawSecond); err != nil {
		t.Fatalf("ingest newer sibling: %v", err)
	}

	if err := consumer.ingestSample(rawFirst); err != nil {
		t.Fatalf("newest-per-endpoint sample below writer high must install: %v", err)
	}

	remotes := consumer.RemoteEndpoints()
	if len(remotes) != 2 {
		t.Fatalf("remotes = %d, want 2 after interleaved delivery", len(remotes))
	}

	gen := consumer.Generation()

	if err := consumer.ingestSample(rawFirst); err != nil {
		t.Fatalf("same-endpoint replay must stay quiet, got %v", err)
	}

	if got := consumer.Generation(); got != gen {
		t.Fatalf("generation = %d, want %d after stale replay", got, gen)
	}
}

// TestSEDPTopicsDecodeRejectsEndpointData pins the fail-closed Topics discriminator.
//
// An endpoint DATA body carries an endpoint GUID param, so the Topics
// decoder must reject it instead of decoding a topic from shared params.
func TestSEDPTopicsDecodeRejectsEndpointData(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC8)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	raw, err := SerializeSEDPDATA(ep)
	if err != nil {
		t.Fatalf("serialize endpoint: %v", err)
	}

	body, flags, err := sedpFindEndpointDATA(raw)
	if err != nil {
		t.Fatalf("find endpoint data: %v", err)
	}

	if _, err := sedpDecodeTopicsBody(body, flags); !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("topics decode of endpoint data = %v, want ErrSEDPInvalidDATA", err)
	}
}

// TestSEDPEndpointDecodeRejectsTopicsData pins the reverse discriminator.
//
// A Topics DATA body carries no endpoint GUID and comes from the Topics
// writer, so the endpoint decoder must reject it instead of installing
// a topic as an endpoint.
func TestSEDPEndpointDecodeRejectsTopicsData(t *testing.T) {
	t.Parallel()

	idx := mustSEDPIndexWithPrefix(t, 0xC9)
	ep := mustSEDPWriter(t, idx, "/chatter", "RIHS01_abc")

	topic := SEDPTopic{DDSTopic: ep.DDSTopic, TypeDDS: ep.TypeDDS}

	raw, err := SerializeSEDPTopicsDATA(ep.ID.Prefix, topic)
	if err != nil {
		t.Fatalf("serialize topics: %v", err)
	}

	if _, err := ParseSEDPTopicsDATA(raw); err != nil {
		t.Fatalf("valid topics sample must still decode: %v", err)
	}

	body, flags, err := sedpFindTopicsDATA(raw)
	if err != nil {
		t.Fatalf("find topics data: %v", err)
	}

	if _, err := sedpDecodeEndpoint(body, flags); !errors.Is(err, ErrSEDPInvalidDATA) {
		t.Fatalf("endpoint decode of topics data = %v, want ErrSEDPInvalidDATA", err)
	}
}
