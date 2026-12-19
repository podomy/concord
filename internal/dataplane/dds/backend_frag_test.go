// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// TestBackendImplementsFragSink checks Backend and frameSink satisfy FragSink.
func TestBackendImplementsFragSink(t *testing.T) {
	t.Parallel()

	var _ FragSink = &Backend{}
	var _ FragSink = &frameSink{backend: &Backend{}}
}

// newFragUnitBackend returns a Backend with local identity for frag unit tests.
func newFragUnitBackend(t *testing.T) *Backend {
	t.Helper()

	local, err := NewLocalParticipant(0, DefaultLeaseDuration)
	if err != nil {
		t.Fatalf("local participant: %v", err)
	}

	var guid WriterGUID
	lg := local.GUID()
	copy(guid[:12], lg.Prefix[:])
	guid[12] = writerEntityUserB12
	guid[13] = writerEntityUserB13
	guid[14] = writerEntityUserB14
	guid[15] = writerEntityUserB15

	return &Backend{
		local:         local,
		pubGUID:       guid,
		routes:        make(map[GUIDPrefix][]int),
		rtpsSeq:       FirstSequenceNumber,
		repairHistory: newUserHistory(),
	}
}

// TestBackendBuildFragMessageRoundTrip checks one frag datagram decodes.
//
//nolint:cyclop // frag round-trip asserts build, header, body, and decode in one run
func TestBackendBuildFragMessageRoundTrip(t *testing.T) {
	t.Parallel()

	backend := newFragUnitBackend(t)
	guid := backend.pubGUID

	payload := bytes.Repeat([]byte{0x5A}, 100)
	sampleSize := uint32(len(payload))   //nolint:gosec // G115: 100-byte test payload fits uint32
	fragmentSize := uint16(len(payload)) //nolint:gosec // G115: 100-byte test payload fits uint16
	seq := uint64(7)

	msg, err := backend.buildFragMessage(guid, seq, 1, 1, fragmentSize, sampleSize, payload)
	if err != nil {
		t.Fatalf("build frag message: %v", err)
	}

	header, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		t.Fatalf("decode message: %v", err)
	}

	if len(subs) != 1 {
		t.Fatalf("subs = %d, want 1", len(subs))
	}

	if subs[0].ID != rtps.SubmessageDataFrag {
		t.Fatalf("sub id = %#02x, want DATA_FRAG", subs[0].ID)
	}

	frag, err := rtps.DecodeDataFrag(subs[0].Body, subs[0].Flags, nil)
	if err != nil {
		t.Fatalf("decode datafrag: %v", err)
	}

	if frag.SequenceNumber != seq {
		t.Fatalf("seq = %d, want %d", frag.SequenceNumber, seq)
	}

	if frag.FragmentStartingNum != 1 {
		t.Fatalf("start = %d, want 1", frag.FragmentStartingNum)
	}

	if frag.FragmentsInSubmessage != 1 {
		t.Fatalf("count = %d, want 1", frag.FragmentsInSubmessage)
	}

	if frag.FragmentSize != fragmentSize {
		t.Fatalf("frag size = %d, want %d", frag.FragmentSize, fragmentSize)
	}

	if frag.SampleSize != sampleSize {
		t.Fatalf("sample size = %d, want %d", frag.SampleSize, sampleSize)
	}

	if !bytes.Equal(frag.Payload, payload) {
		t.Fatalf("payload differs from sample")
	}

	var wantPrefix [12]byte
	lg := backend.local.GUID()
	copy(wantPrefix[:], lg.Prefix[:])
	if header.Prefix != wantPrefix {
		t.Fatalf("header prefix mismatch")
	}
}

// TestBackendFragBounds checks 32MiB cap and fragment count bounds.
//
//nolint:cyclop // test pins single, split, plan, and slice breadth in one run, splitting would obscure intent
func TestBackendFragBounds(t *testing.T) {
	t.Parallel()

	if fragNeedsSplit(uint32(fragSingleMax)) {
		t.Fatalf("needs split at single max %d returned true, want false", fragSingleMax)
	}

	if !fragNeedsSplit(uint32(fragSingleMax + 1)) {
		t.Fatalf("needs split above single max returned false, want true")
	}

	if fragSendSize == 0 {
		t.Fatalf("send size is 0, want nonzero")
	}

	sampleSize := uint32(102512)
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		t.Fatalf("plan 102512: %v", err)
	}

	if fragmentSize != fragSendSize {
		t.Fatalf("fragment size = %d, want %d", fragmentSize, fragSendSize)
	}

	if uint64(total)*uint64(fragmentSize) < uint64(sampleSize) {
		t.Fatalf("total %d times size %d below sample %d", total, fragmentSize, sampleSize)
	}

	if total > 1 && uint64(total-1)*uint64(fragmentSize) >= uint64(sampleSize) {
		t.Fatalf("total %d not minimal for sample %d with size %d", total, sampleSize, fragmentSize)
	}

	singleSize := uint32(fragSingleMax)
	singleFragSize, singleTotal, err := planFragSend(singleSize)
	if err != nil {
		t.Fatalf("plan single max %d: %v", singleSize, err)
	}

	if singleFragSize != fragSendSize {
		t.Fatalf("single max fragment size = %d, want %d", singleFragSize, fragSendSize)
	}

	if uint64(singleTotal)*uint64(singleFragSize) < uint64(singleSize) {
		t.Fatalf("single max total %d times size %d below sample %d", singleTotal, singleFragSize, singleSize)
	}

	_, _, err = planFragSend(uint32(maxPayloadLen + 1))
	if err == nil {
		t.Fatalf("oversize plan succeeded, want error")
	}
}

// TestBackendWriteFragValidation checks WriteFrag rejects bad geometry.
func TestBackendWriteFragValidation(t *testing.T) {
	t.Parallel()

	backend := newFragUnitBackend(t)
	ctx := context.Background()
	guid := backend.pubGUID

	payload := []byte{1, 2, 3, 4}
	sampleSize := uint32(len(payload))   //nolint:gosec // G115: 4-byte test payload fits uint32
	fragmentSize := uint16(len(payload)) //nolint:gosec // G115: 4-byte test payload fits uint16

	err := backend.WriteFrag(ctx, guid, 0, 1, 1, fragmentSize, sampleSize, payload)
	if err == nil {
		t.Fatalf("seq 0 succeeded, want error")
	}

	var bad WriterGUID
	err = backend.WriteFrag(ctx, bad, 1, 1, 1, fragmentSize, sampleSize, payload)
	if err == nil {
		t.Fatalf("unknown writer succeeded, want error")
	}

	err = backend.WriteFrag(ctx, guid, 1, 0, 1, fragmentSize, sampleSize, payload)
	if err == nil {
		t.Fatalf("frag 0 succeeded, want error")
	}

	err = backend.WriteFrag(ctx, guid, 1, 2, 1, fragmentSize, sampleSize, payload)
	if err == nil {
		t.Fatalf("frag above total succeeded, want error")
	}

	err = backend.WriteFrag(ctx, guid, 1, 1, 1, fragmentSize, sampleSize, nil)
	if err == nil {
		t.Fatalf("empty data succeeded, want error")
	}

	_, _, err = planFragSend(uint32(maxPayloadLen + 1))
	if err == nil {
		t.Fatalf("oversize plan succeeded, want error")
	}
}

// TestBackendPlainFragNoRouteKeepsSeq checks large plain with no route keeps seq.
func TestBackendPlainFragNoRouteKeepsSeq(t *testing.T) {
	t.Parallel()

	backend := newFragUnitBackend(t)
	backend.rtpsSeq = FirstSequenceNumber

	user := bytes.Repeat([]byte{0xAB}, 80000)
	snap := publishSnapshot{domain: 0}

	msg := dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   user,
	}
	err := backend.publishPlain(context.Background(), msg, snap, backend.pubGUID)
	if err == nil {
		t.Fatalf("large plain without route succeeded, want error")
	}

	backend.mu.RLock()
	seq := backend.rtpsSeq
	backend.mu.RUnlock()

	if seq != FirstSequenceNumber {
		t.Fatalf("seq = %d, want %d after failed frag", seq, FirstSequenceNumber)
	}
}

// TestBackendFragOrderedSameSeq checks fragments emit in order with one seq.
//
//nolint:cyclop,gocognit // ordered-emit test asserts sequence, order, and count in one run
func TestBackendFragOrderedSameSeq(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	// Domain 30 sits outside every live range (fixed 42-48, 55, ephemeral
	// 60-69, pooled 70-101) so concurrent live suites cannot squat its ports.
	uni, err := rtps.DialUnicast(ctx, 30)
	if err != nil {
		t.Fatalf("dial unicast fixed domain 30: %v", err)
	}
	defer func() {
		cerr := uni.Close()
		if cerr != nil {
			t.Errorf("close uni: %v", cerr)
		}
	}()

	backend := newFragUnitBackend(t)
	backend.uni = uni

	var prefix GUIDPrefix
	copy(prefix[:], backend.pubGUID[:12])
	backend.routes[prefix] = []int{uni.LocalPort()}
	backend.rtpsSeq = FirstSequenceNumber

	user := bytes.Repeat([]byte{0xCD}, 80000)
	frame, err := encodeNextFrame(backend.pubGUID, 1, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   user,
	}, "publish to")
	if err != nil {
		t.Fatalf("encode frame: %v", err)
	}

	payload, err := MarshalRTPSPayload(frame)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	sampleSize := uint32(len(payload)) //nolint:gosec // G115: 80KiB test payload fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	if total < 2 {
		t.Fatalf("total = %d, want at least 2", total)
	}

	seq := uint64(9)
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		err = backend.WriteFrag(ctx, backend.pubGUID, seq, fragNum, total, fragmentSize, sampleSize, fragData)
		if err != nil {
			t.Fatalf("write frag %d: %v", fragNum, err)
		}
	}

	stored, ok := backend.repairHistory.load(backend.pubGUID, seq)
	if !ok {
		t.Fatalf("repair history missing seq %d after %d frags, want stored", seq, total)
	}

	if !bytes.Equal(stored, payload) {
		t.Fatalf("repair history length %d differs from want %d", len(stored), len(payload))
	}

	reasm := newFragReassembler(nil)
	var complete []byte
	var done bool
	var writerID rtps.EntityID
	copy(writerID[:], backend.pubGUID[12:16])
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		frag := rtps.DataFrag{
			ReaderID:              rtps.EntityUnknown,
			WriterID:              writerID,
			SequenceNumber:        seq,
			FragmentStartingNum:   fragNum,
			FragmentsInSubmessage: 1,
			FragmentSize:          fragmentSize,
			SampleSize:            sampleSize,
			Payload:               fragData,
		}
		complete, done, err = reasm.add(backend.pubGUID, frag)
		if err != nil {
			t.Fatalf("reassemble %d: %v", fragNum, err)
		}
	}

	if !done {
		t.Fatalf("reassembly incomplete after %d frags", total)
	}

	if !bytes.Equal(complete, payload) {
		t.Fatalf("reassembled length %d differs from want %d", len(complete), len(payload))
	}
}

// TestBackendSendPlainFragsAdvancesOnce checks one seq advances after all frags.
func TestBackendSendPlainFragsAdvancesOnce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	// Domain 31 sits outside every live range; see the note above.
	uni, err := rtps.DialUnicast(ctx, 31)
	if err != nil {
		t.Fatalf("dial unicast fixed domain 31: %v", err)
	}
	defer func() {
		cerr := uni.Close()
		if cerr != nil {
			t.Errorf("close uni: %v", cerr)
		}
	}()

	backend := newFragUnitBackend(t)
	backend.uni = uni

	var prefix GUIDPrefix
	copy(prefix[:], backend.pubGUID[:12])
	ports := []int{uni.LocalPort()}
	backend.routes[prefix] = ports
	backend.rtpsSeq = FirstSequenceNumber

	sample := bytes.Repeat([]byte{0xEF}, 80000)
	sampleSize := uint32(len(sample)) //nolint:gosec // G115: 80KB test sample fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	err = backend.sendPlainFrags(ctx, backend.pubGUID, sample, sampleSize, fragmentSize, total, ports)
	if err != nil {
		t.Fatalf("send plain frags: %v", err)
	}

	backend.mu.RLock()
	seq := backend.rtpsSeq
	backend.mu.RUnlock()

	if seq != FirstSequenceNumber+1 {
		t.Fatalf("seq = %d, want %d after frag success", seq, FirstSequenceNumber+1)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	before := seq
	err = backend.sendPlainFrags(canceled, backend.pubGUID, sample, sampleSize, fragmentSize, total, ports)
	if err == nil {
		t.Fatalf("canceled frag send succeeded, want error")
	}

	backend.mu.RLock()
	after := backend.rtpsSeq
	backend.mu.RUnlock()

	if after != before {
		t.Fatalf("seq moved %d to %d on failed frag, want stable", before, after)
	}
}

// TestAccumulateFragSendAtUsesFakeClock checks sweep follows explicit now.
func TestAccumulateFragSendAtUsesFakeClock(t *testing.T) {
	t.Parallel()

	backend := newFragUnitBackend(t)
	backend.fragSend = make(map[fragKey]*fragSendEntry)
	guid := backend.pubGUID
	fake := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

	payload := []byte{1, 2, 3, 4}
	backend.accumulateFragSendAt(guid, 11, 1, 1, uint16(len(payload)), uint32(len(payload)), payload, fake) //nolint:gosec // G115: 4-byte test payload fits uint16 and uint32

	backend.mu.RLock()
	_, ok := backend.fragSend[fragKey{guid: guid, seq: 11}]
	backend.mu.RUnlock()

	if !ok {
		t.Fatalf("frag send entry missing at fake now, want stored")
	}

	expired := fake.Add(fragSendTimeout + time.Second)
	backend.accumulateFragSendAt(guid, 12, 1, 1, uint16(len(payload)), uint32(len(payload)), payload, expired) //nolint:gosec // G115: 4-byte test payload fits uint16 and uint32

	backend.mu.RLock()
	_, stillOld := backend.fragSend[fragKey{guid: guid, seq: 11}]
	_, haveNew := backend.fragSend[fragKey{guid: guid, seq: 12}]
	backend.mu.RUnlock()

	if stillOld {
		t.Fatalf("expired entry still present after fake sweep, want evicted")
	}

	if !haveNew {
		t.Fatalf("new entry missing after fake sweep, want stored")
	}
}

// TestSecureDataFragSpoofDropped pins the DATA_FRAG gate: in secured
// mode an unauthenticated sender stores nothing and queues nothing,
// while the tolerance path still reassembles and delivers.
func TestSecureDataFragSpoofDropped(t *testing.T) {
	t.Parallel()

	builder := newFragUnitBackend(t)
	guid := builder.pubGUID
	payload := []byte("secure-frag-payload")

	msg, err := builder.buildFragMessage(guid, 3, 1, 1, uint16(len(payload)), uint32(len(payload)), payload) //nolint:gosec // G115: test sizes fit
	if err != nil {
		t.Fatalf("build frag: %v", err)
	}

	header, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		t.Fatalf("decode frag datagram: %v", err)
	}
	if len(subs) == 0 {
		t.Fatalf("frag datagram has no subs")
	}

	var fragSub rtps.RawSubmessage
	for _, sub := range subs {
		if sub.ID == rtps.SubmessageDataFrag {
			fragSub = sub
		}
	}

	secure := &Backend{secSuite: enabledTestSuite(t), fragReasm: newFragReassembler(nil)}
	dataCh := make(chan dataItem, 4)
	handled := secure.handleDataFrag(context.Background(), header, fragSub, dataCh)
	if !handled {
		t.Fatalf("secure frag handled=false, want drop-handled true")
	}
	if len(dataCh) != 0 {
		t.Fatalf("secure spoof frag queued %d, want 0", len(dataCh))
	}

	secure.fragReasm.mu.Lock()
	entries := len(secure.fragReasm.entries)
	secure.fragReasm.mu.Unlock()
	if entries != 0 {
		t.Fatalf("secure spoof frag stored %d entries, want 0", entries)
	}

	tolerant := &Backend{fragReasm: newFragReassembler(nil)}
	okCh := make(chan dataItem, 4)
	handled = tolerant.handleDataFrag(context.Background(), header, fragSub, okCh)
	if !handled {
		t.Fatalf("tolerance frag handled=false, want true")
	}
	if len(okCh) != 1 {
		t.Fatalf("tolerance frag queued %d, want 1", len(okCh))
	}
}

// TestSecureUserControlSpoofDropped pins the handleUserControl sender
// gate: an unauthenticated ACKNACK in secured mode counts a demux
// error and never reaches repair handling.
func TestSecureUserControlSpoofDropped(t *testing.T) {
	t.Parallel()

	body := make([]byte, 24)
	readerEntity := rtps.EntityID{0x00, 0x00, 0x03, 0x03}
	writerEntity := rtps.EntityID{0x00, 0x00, 0x02, 0x03}
	copy(body[0:4], readerEntity[:])
	copy(body[4:8], writerEntity[:])
	binary.LittleEndian.PutUint32(body[8:12], 0)
	binary.LittleEndian.PutUint32(body[12:16], 1)
	binary.LittleEndian.PutUint32(body[16:20], 0)
	binary.LittleEndian.PutUint32(body[20:24], 1)

	sub := rtps.RawSubmessage{ID: rtps.SubmessageAckNack, Flags: rtps.FlagLittleEndian, Body: body}

	var prefix [12]byte
	prefix[0] = 0xAB
	header := rtps.DefaultHeader(prefix)

	secure := &Backend{secSuite: enabledTestSuite(t)}
	before := secure.demuxErrorCount()
	handled := secure.handleUserControl(context.Background(), header, sub, make(chan dataItem, 1))
	if !handled {
		t.Fatalf("secure acknack handled=false, want drop-handled true")
	}
	if secure.demuxErrorCount() <= before {
		t.Fatalf("secure acknack drop did not count demux error")
	}
}
