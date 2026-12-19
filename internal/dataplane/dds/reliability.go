// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// User DATA reliability for first contact.
//
// Scope is minimal repair to unblock DDS conformance with CycloneDDS reliable peers. The writer keeps
// a bounded history per user writer GUID and answers ACKNACK with repair DATA plus GAP for unknown
// seq. The reader tracks the highest outer RTPS seq per remote writer, answers HEARTBEAT with ACKNACK,
// and skips GAP seq without lost count. Best effort fallback stays: Take and TakeFrom ordering is
// unchanged when no HEARTBEAT was seen. DATA_FRAG reassembles with bounds in frag.go and delivers one
// payload to dataCh; small samples still fit one DATA submessage under 64 KiB, which covers /chatter
// interop.

// userHistoryDepth caps kept samples per writer for repair. Oldest evicts first.
// Depth 100 matches FacadeHistoryDepth for late joiners and covers fleet churn
// where 64 evicted the first sample before NACK; window stays 64 to bound work.
const userHistoryDepth = 100

// userHistoryMaxBytes bounds total buffered repair bytes across writers.
//
// Entries stay capped at 100 per writer, but 100 full 32MiB samples per
// writer would hold unbounded memory under churn. The byte budget evicts
// the oldest seq loudly when a new sample would push the table past 64MiB,
// mirroring fragMaxBytes discipline for the fragment tables.
const userHistoryMaxBytes = 64 << 20

// userRepairWindow caps seq scanned per ACKNACK to bound work. Larger gaps converge over later ACKs.
const userRepairWindow = 64

// userAckBitsMax caps ACKNACK bits per RTPS 8.3.5.5 (max-min below 256).
// Larger receipts are rejected as invalid to bound decode work.
const userAckBitsMax = 256

// selectiveNackBitmap builds a bitmap requesting only missing sequences for
// n sequences from base. Sequences at or below contiguity or in the
// out-of-order seen set are already received, so their bits stay clear to
// avoid duplicate retransmits that fill the demux queue and never advance
// contiguity. Bits use MSB packing matching sedpNackBitmap so CycloneDDS
// queues repair: base is the MSB of the first word. Counts bound at
// userAckBitsMax as a window, not a silent drop: larger ranges converge
// over later ACKs as the reader advances on GAP and repair. A nil tracker
// requests the full range. Zero counts request nothing.
func selectiveNackBitmap(n, base uint64, tracker *remoteTracker) ([]uint32, uint32) {
	if n == 0 {
		return nil, 0
	}

	if n > userAckBitsMax {
		n = userAckBitsMax
	}

	bits := uint32(n)
	words := (bits + 31) / 32
	out := make([]uint32, words)

	if tracker == nil {
		for i := range out {
			out[i] = 0xFFFFFFFF
		}
	} else {
		for i := range n {
			seq := base + i
			if seq <= tracker.contig {
				continue
			}

			_, ok := tracker.seen[seq]
			if ok {
				continue
			}

			word := i / 32
			bit := 31 - (i % 32)
			out[word] |= 1 << bit
		}
	}

	rem := bits % 32
	if rem != 0 {
		mask := ^uint32(0) << (32 - rem)
		out[len(out)-1] &= mask
	}

	return out, bits
}

// userPromptNackMaxAttempts caps prompt NACK sends per remote writer for an
// initial gap. Heartbeat driven ACKs continue for convergence while prompt
// sends stay capped so a late joiner cannot cause a storm.
const userPromptNackMaxAttempts = 3

// promptNackKey identifies one remote writer for prompt counting per Backend.
type promptNackKey struct {
	backend *Backend
	guid    WriterGUID
}

// promptNackMu guards promptNackCounts.
var promptNackMu sync.Mutex

// promptNackCounts tracks prompt NACK attempts per remote writer.
//
// The map is process wide and keyed by backend, so parallel tests never
// collide; entries drop when their backend closes. Counts only bound
// per-writer prompt NACK storms and carry no wire meaning, so tests must
// not assert exact values.
var promptNackCounts = make(map[promptNackKey]int)

// ErrDataFragDropped reports a DATA_FRAG sample rejected without complete reassembly.
var ErrDataFragDropped = errors.New("dds: fragmented sample dropped")

// userAckCount counts sent ACKNACKs process wide. Zero is never emitted.
var userAckCount atomic.Int32

// ackRtps1Key identifies one writer-side ACK source for duplicate suppression.
type ackRtps1Key struct {
	backend *Backend
	reader  WriterGUID
	writer  rtps.EntityID
}

// ackRtps1Mu guards ackRtps1Last.
var ackRtps1Mu sync.Mutex

// ackRtps1Last tracks last applied ACK Count per reader.
var ackRtps1Last = make(map[ackRtps1Key]int32)

// shouldSkipReplayCount records one monotonic reader count and reports replay.
//
// Zero counts never suppress. New counts record and bound the table by
// maxTrackedWriters; eviction picks one entry matching evictBackend and
// reports it for loud logging after unlock. It is the shared core of the
// ACKNACK and NACKFRAG duplicate suppressors so the two paths stay
// identical without duplicating the table discipline.
func shouldSkipReplayCount[K comparable](mu *sync.Mutex, table map[K]int32, key K, count int32, evictBackend func(K) bool) (bool, *K) {
	if count == 0 {
		return false, nil
	}
	mu.Lock()
	last, seen := table[key]
	if seen && count <= last {
		mu.Unlock()
		return true, nil
	}
	table[key] = count
	var evicted K
	haveEvicted := false
	if len(table) > maxTrackedWriters {
		for k := range table {
			if evictBackend(k) {
				evicted = k
				haveEvicted = true
				delete(table, k)
				break
			}
		}
	}
	mu.Unlock()
	if haveEvicted {
		return false, &evicted
	}
	return false, nil
}

// shouldRtps1SkipAck reports whether an ACK Count replays the last applied.
// Zero counts never suppress. New counts record and bound the table by
// maxTrackedWriters with loud eviction after unlock.
func shouldRtps1SkipAck(backend *Backend, reader WriterGUID, writer rtps.EntityID, count int32) bool {
	skip, evicted := shouldSkipReplayCount(&ackRtps1Mu, ackRtps1Last, ackRtps1Key{backend: backend, reader: reader, writer: writer}, count,
		func(k ackRtps1Key) bool { return k.backend == backend })
	if skip {
		return true
	}
	if evicted != nil {
		log.Printf("dds: ack table full evict reader=%x writer=%x", evicted.reader, evicted.writer)
	}
	return false
}

// nackFragRtps1Key identifies one NACKFRAG source for duplicate suppression.
//
// It mirrors ackRtps1Key (backend plus reader plus writer): the NACKFRAG
// reader count is per-reader monotonic like ACKNACK, so the same count
// replayed for any fragment set of the same writer suppresses. The
// fragment sequence rides inside the request but does not join the key:
// a replayed count for a different seq is still a replay, while a newer
// count for any seq passes.
type nackFragRtps1Key struct {
	backend *Backend
	reader  WriterGUID
	writer  rtps.EntityID
}

// nackFragRtps1Mu guards nackFragRtps1Last.
var nackFragRtps1Mu sync.Mutex

// nackFragRtps1Last tracks last applied NACKFRAG Count per reader.
var nackFragRtps1Last = make(map[nackFragRtps1Key]int32)

// shouldRtps1SkipNackFrag reports whether a NACKFRAG Count replays the last applied.
//
// Zero counts never suppress. New counts record and bound the table by
// maxTrackedWriters with loud eviction after unlock, mirroring
// shouldRtps1SkipAck via the shared shouldSkipReplayCount helper.
func shouldRtps1SkipNackFrag(backend *Backend, reader WriterGUID, writer rtps.EntityID, count int32) bool {
	skip, evicted := shouldSkipReplayCount(&nackFragRtps1Mu, nackFragRtps1Last, nackFragRtps1Key{backend: backend, reader: reader, writer: writer}, count,
		func(k nackFragRtps1Key) bool { return k.backend == backend })
	if skip {
		return true
	}
	if evicted != nil {
		log.Printf("dds: nackfrag table full evict reader=%x writer=%x", evicted.reader, evicted.writer)
	}
	return false
}

// userHistory stores sent RTPS payloads per writer GUID for ACKNACK repair.
//
// It is safe for concurrent use. The mutex must not be copied after first use.
type userHistory struct {
	mu sync.Mutex
	// payloads maps writer to seq to copy.
	payloads map[WriterGUID]map[uint64][]byte
	// order maps writer to FIFO seqs.
	order map[WriterGUID][]uint64
}

// newUserHistory returns an empty history.
func newUserHistory() *userHistory {
	return &userHistory{
		payloads: make(
			map[WriterGUID]map[uint64][]byte,
		),
		order: make(map[WriterGUID][]uint64),
	}
}

// store copies payload for guid and seq.
//
// It evicts oldest seqs per writer when depth is passed, and evicts from
// the largest writer first when the byte budget is passed so one writer
// cannot starve the others. It also bounds distinct writers by
// maxTrackedWriters with loud eviction so writer churn cannot grow the
// table without limit. Byte evictions log loudly after unlock so logging
// never holds the history lock, mirroring the frag byte discipline. A nil
// receiver is a no-op for tests that build Backend without live state.
func (h *userHistory) store(
	guid WriterGUID,
	seq uint64,
	payload []byte,
) {
	if h == nil {
		return
	}

	if seq == 0 {
		return
	}

	cp := append([]byte(nil), payload...)

	h.mu.Lock()

	if h.payloads == nil {
		h.payloads = make(map[WriterGUID]map[uint64][]byte)
	}
	if h.order == nil {
		h.order = make(map[WriterGUID][]uint64)
	}

	var evictedWriter WriterGUID
	haveEvictedWriter := false

	_, seen := h.payloads[guid]
	if !seen {
		if len(h.payloads) >= maxTrackedWriters {
			evictedWriter, haveEvictedWriter = h.evictOldestWriterLocked(guid)
		}
	}

	bySeq, seen := h.payloads[guid]
	if !seen {
		bySeq = make(map[uint64][]byte)
		h.payloads[guid] = bySeq
	}

	_, dup := bySeq[seq]
	if !dup {
		h.order[guid] = append(
			h.order[guid],
			seq,
		)
	}

	bySeq[seq] = cp

	for len(h.order[guid]) > userHistoryDepth {
		old := h.order[guid][0]
		h.order[guid] = h.order[guid][1:]
		delete(bySeq, old)
	}

	byteEvicted := h.makeRoomForHistoryLocked(uint64(len(cp)))

	h.mu.Unlock()

	if haveEvictedWriter {
		log.Printf("dds: repair history table full evict oldest for guid=%x evicted=%x", guid, evictedWriter)
	}

	for _, evicted := range byteEvicted {
		log.Printf("dds: repair history bytes evict guid=%x seq=%d", evicted.guid, evicted.seq)
	}
}

// load returns a copy for guid and seq.
func (h *userHistory) load(
	guid WriterGUID,
	seq uint64,
) ([]byte, bool) {
	if h == nil {
		return nil, false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	bySeq, seen := h.payloads[guid]
	if !seen {
		return nil, false
	}

	raw, ok := bySeq[seq]
	if !ok {
		return nil, false
	}

	return append([]byte(nil), raw...), true
}

// bounds returns the first and last kept seq under one lock.
//
// It snapshots both ends atomically so callers never observe a torn
// window where first advances past last between two separate locks.
func (h *userHistory) bounds(guid WriterGUID) (uint64, uint64) {
	if h == nil {
		return 0, 0
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	ord := h.order[guid]
	if len(ord) == 0 {
		return 0, 0
	}

	return ord[0], ord[len(ord)-1]
}

// first returns the first kept seq or 0.
func (h *userHistory) first(guid WriterGUID) uint64 {
	first, _ := h.bounds(guid)

	return first
}

// last returns the last kept seq or 0.
func (h *userHistory) last(guid WriterGUID) uint64 {
	_, last := h.bounds(guid)

	return last
}

// maxTrackedWriters bounds distinct writers held across per-writer tables.
//
// It mirrors provisionalCap so writer churn cannot grow remoteTrack,
// sedpHighSeq, heartbeat bounds, DataReceiver take state, or repair
// history without limit. Insert paths sweep expired leases first where a
// TTL exists, then evict the oldest writer loudly when still over cap.
const maxTrackedWriters = 1024

// evict drops all history for one writer.
//
// It self-locks and is safe for concurrent use. A nil receiver is a no-op.
func (h *userHistory) evict(guid WriterGUID) {
	if h == nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.payloads, guid)
	delete(h.order, guid)
}

// writers returns distinct writer GUIDs held in history.
//
// It self-locks and is safe for concurrent use. A nil receiver returns nil.
func (h *userHistory) writers() []WriterGUID {
	if h == nil {
		return nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	out := make([]WriterGUID, 0, len(h.payloads))
	for guid := range h.payloads {
		out = append(out, guid)
	}
	for guid := range h.order {
		if !slices.Contains(out, guid) {
			out = append(out, guid)
		}
	}

	return out
}

// evictOldestWriterLocked drops one writer when over cap.
//
// The caller must hold h.mu. It deletes the first writer found that is not
// the current guid so the new writer always fits. It returns the evicted
// guid for the caller to log after unlock so logging never holds the lock.
func (h *userHistory) evictOldestWriterLocked(except WriterGUID) (WriterGUID, bool) {
	for guid := range h.payloads {
		if guid == except {
			continue
		}
		delete(h.payloads, guid)
		delete(h.order, guid)

		return guid, true
	}
	for guid := range h.order {
		if guid == except {
			continue
		}
		delete(h.payloads, guid)
		delete(h.order, guid)

		return guid, true
	}

	return WriterGUID{}, false
}

// historyEvict names one evicted repair sample for logging after unlock.
type historyEvict struct {
	guid WriterGUID
	seq  uint64
}

// historyBytesLocked returns total buffered repair bytes under lock.
//
// The caller must hold h.mu.
func (h *userHistory) historyBytesLocked() uint64 {
	var total uint64
	for _, bySeq := range h.payloads {
		for _, payload := range bySeq {
			total += uint64(len(payload))
		}
	}

	return total
}

// historyCountLocked returns total buffered samples under lock.
//
// The caller must hold h.mu.
func (h *userHistory) historyCountLocked() int {
	count := 0
	for _, bySeq := range h.payloads {
		count += len(bySeq)
	}

	return count
}

// totalBytes returns total buffered repair bytes.
//
// It self-locks and is safe for concurrent use. A nil receiver returns 0.
func (h *userHistory) totalBytes() uint64 {
	if h == nil {
		return 0
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	return h.historyBytesLocked()
}

// evictOldestHistorySeqLocked drops the oldest seq from the largest writer.
//
// The caller must hold h.mu. It picks the writer holding the most bytes so
// a single large writer cannot starve others and a new small sample does
// not evict itself when old writers hold the budget. It returns the evicted
// sample for loud logging after unlock.
func (h *userHistory) evictOldestHistorySeqLocked() (historyEvict, bool) {
	victim, have := h.largestHistoryWriterLocked()
	if !have {
		return historyEvict{}, false
	}

	if len(h.order[victim]) == 0 {
		return h.evictUnorderedHistoryLocked(victim)
	}

	old := h.order[victim][0]
	h.order[victim] = append([]uint64(nil), h.order[victim][1:]...)
	bySeq, ok := h.payloads[victim]
	if ok {
		delete(bySeq, old)
		if len(bySeq) == 0 {
			delete(h.payloads, victim)
			delete(h.order, victim)
		}
	} else {
		delete(h.order, victim)
	}

	return historyEvict{guid: victim, seq: old}, true
}

// largestHistoryWriterLocked returns the writer holding the most bytes.
//
// The caller must hold h.mu.
func (h *userHistory) largestHistoryWriterLocked() (WriterGUID, bool) {
	var (
		victim  WriterGUID
		have    bool
		largest uint64
	)

	for guid, bySeq := range h.payloads {
		var sum uint64
		for _, payload := range bySeq {
			sum += uint64(len(payload))
		}
		if !have || sum > largest {
			victim, largest, have = guid, sum, true
		}
	}

	return victim, have
}

// evictUnorderedHistoryLocked drops one sample when order is missing.
//
// The caller must hold h.mu. It covers the defensive case where payloads
// exist without order entries.
func (h *userHistory) evictUnorderedHistoryLocked(victim WriterGUID) (historyEvict, bool) {
	bySeq := h.payloads[victim]
	for seq := range bySeq {
		delete(bySeq, seq)
		if len(bySeq) == 0 {
			delete(h.payloads, victim)
			delete(h.order, victim)
		}

		return historyEvict{guid: victim, seq: seq}, true
	}
	delete(h.payloads, victim)
	delete(h.order, victim)

	return historyEvict{guid: victim}, true
}

// makeRoomForHistoryLocked evicts oldest seqs to fit the byte budget.
//
// The caller must hold h.mu. It returns evicted samples for loud logging
// after unlock so logging never holds the history lock, mirroring the frag
// byte discipline.
func (h *userHistory) makeRoomForHistoryLocked(_ uint64) []historyEvict {
	var evicted []historyEvict
	for h.historyBytesLocked() > userHistoryMaxBytes && h.historyCountLocked() > 0 {
		oldest, ok := h.evictOldestHistorySeqLocked()
		if !ok {
			break
		}
		evicted = append(evicted, oldest)
	}

	return evicted
}

// nackFragRequest is one decoded user NACKFRAG: the requested fragment
// numbers of a single writer sequence.
type nackFragRequest struct {
	// reader names the requesting reader.
	reader rtps.EntityID
	// writer names the targeted writer.
	writer rtps.EntityID
	// seq names the writer sequence holding the fragments.
	seq uint64
	// fragNums holds the requested one based fragment numbers in order.
	fragNums []uint32
	// count is the reader counter.
	count int32
}

// decodeUserNackFrag parses one NACKFRAG body with its flags. The layout
// mirrors ACKNACK: reader, writer, writer sequence, then a fragment
// number set (base plus MSB-first bitmap exactly like a sequence set),
// then the reader count. Bodies short of the 28 byte fixed part, zero
// fragment bases, and bit counts above userAckBitsMax fail loudly with
// bounded work. A zero sequence decodes to an empty request without
// error, like an ACKNACK base 0; a zero bit count likewise decodes to an
// empty request. Callers treat both as silent no-ops.
func decodeUserNackFrag(
	body []byte,
	flags uint8,
) (nackFragRequest, error) {
	var out nackFragRequest

	little := rtps.LittleEndian(flags)

	const need = 28

	if len(body) < need {
		return out, fmt.Errorf(
			"dds: nackfrag need %d have %d: %w",
			need,
			len(body),
			ErrInvalidFrame,
		)
	}

	copy(out.reader[:], body[0:4])
	copy(out.writer[:], body[4:8])

	high := getAckUint32(body[8:12], little)
	low := getAckUint32(body[12:16], little)
	out.seq = uint64(high)<<32 | uint64(low)

	if out.seq == 0 {
		return out, nil
	}

	fragBase := getAckUint32(body[16:20], little)
	numBits := getAckUint32(body[20:24], little)

	if fragBase == 0 {
		return out, fmt.Errorf(
			"dds: nackfrag fragment base 0: %w",
			ErrInvalidFrame,
		)
	}

	if numBits > userAckBitsMax {
		return out, fmt.Errorf(
			"dds: nackfrag bits %d above %d: %w",
			numBits,
			userAckBitsMax,
			ErrInvalidFrame,
		)
	}

	words := (uint64(numBits) + 31) / 32
	needTotal := uint64(need) + words*4
	if uint64(len(body)) < needTotal {
		return out, fmt.Errorf(
			"dds: nackfrag need %d have %d: %w",
			needTotal,
			len(body),
			ErrInvalidFrame,
		)
	}

	off := 24 + 4*int(words)
	// Walk words MSB first, matching the Gap bitmap order: bit 31 of
	// word zero names fragBase, bit 30 names fragBase plus 1, and so on.
	for n := range numBits {
		word := getAckUint32(body[24+(n/32)*4:24+(n/32)*4+4], little)
		shift := 31 - (n % 32)
		if word&(1<<shift) == 0 {
			continue
		}
		out.fragNums = append(out.fragNums, fragBase+n)
	}

	out.count = int32( //nolint:gosec // G115: count wrap is layout
		getAckUint32(body[off:off+4], little),
	)

	return out, nil
}

type ackRequest struct {
	// reader names the requesting reader.
	reader rtps.EntityID
	// writer names the targeted writer.
	writer rtps.EntityID
	// base is the first wanted sequence.
	base uint64
	// numBits counts bitmap bits.
	numBits uint32
	// bitmap holds repair bits.
	bitmap []uint32
	// count is the reader counter.
	count int32
}

// getAckUint32 loads 4 bytes in order.
func getAckUint32(
	raw []byte,
	little bool,
) uint32 {
	if little {
		return binary.LittleEndian.Uint32(raw)
	}

	return binary.BigEndian.Uint32(raw)
}

// decodeUserAckNack parses one ACKNACK body with its flags. It validates length and bounds numBits for
// bounded work. Base 0 decodes without error; callers treat it as a silent no-op.
func decodeUserAckNack(
	body []byte,
	flags uint8,
) (ackRequest, error) {
	var out ackRequest

	little := rtps.LittleEndian(flags)

	const need = 24

	if len(body) < need {
		return out, fmt.Errorf(
			"dds: ack need %d have %d: %w",
			need,
			len(body),
			ErrInvalidFrame,
		)
	}

	copy(out.reader[:], body[0:4])
	copy(out.writer[:], body[4:8])

	high := getAckUint32(body[8:12], little)
	low := getAckUint32(body[12:16], little)
	out.base = uint64(high)<<32 | uint64(low)

	out.numBits = getAckUint32(body[16:20], little)

	if out.numBits > userAckBitsMax {
		return out, fmt.Errorf(
			"dds: ack bits %d above %d: %w",
			out.numBits,
			userAckBitsMax,
			ErrInvalidFrame,
		)
	}

	words := (uint64(out.numBits) + 31) / 32
	needTotal := uint64(need) + words*4
	if uint64(len(body)) < needTotal {
		return out, fmt.Errorf(
			"dds: ack need %d have %d: %w",
			needTotal,
			len(body),
			ErrInvalidFrame,
		)
	}

	out.bitmap = make([]uint32, words)
	off := 20

	for i := range out.bitmap {
		out.bitmap[i] = getAckUint32(
			body[off:off+4],
			little,
		)
		off += 4
	}

	out.count = int32( //nolint:gosec // G115: count wrap is layout
		getAckUint32(body[off:off+4], little),
	)

	return out, nil
}

// nextUserAckCount returns the next ACKNACK count, never zero. Negatives wrap to 1.
func nextUserAckCount() int32 {
	for {
		count := userAckCount.Add(1)
		if count == 0 {
			continue
		}

		if count < 0 {
			userAckCount.Store(1)

			return 1
		}

		return count
	}
}

// isUserWriterEntity reports whether id is a user writer, not SPDP or SEDP builtin.
func isUserWriterEntity(id rtps.EntityID) bool {
	if id == rtps.EntitySPDPWriter {
		return false
	}

	if sedpBuiltinWriter(id) {
		return false
	}

	return true
}

// putSeqLE stores seq as high then low in little endian. Callers guarantee 8 bytes.
func putSeqLE(buf []byte, seq uint64) {
	binary.LittleEndian.PutUint32(
		buf[0:4],
		uint32(seq>>32),
	)
	binary.LittleEndian.PutUint32(
		buf[4:8],
		uint32(seq), //nolint:gosec // G115: low word wrap is layout
	)
}

// encodeUserGapBody renders one GAP body in little endian for a single skipped seq. The gap list is
// empty with base next, so only gapStart matters.
func encodeUserGapBody(
	reader rtps.EntityID,
	writer rtps.EntityID,
	gapStart uint64,
) []byte {
	out := make([]byte, 0, 32)
	out = append(out, reader[:]...)
	out = append(out, writer[:]...)

	var start [8]byte
	putSeqLE(start[:], gapStart)
	out = append(out, start[:]...)

	next := gapStart + 1
	if next == 0 {
		next = FirstSequenceNumber
	}

	var base [8]byte
	putSeqLE(base[:], next)
	out = append(out, base[:]...)

	var bits [4]byte
	binary.LittleEndian.PutUint32(bits[:], 0)
	out = append(out, bits[:]...)

	return out
}

// ApplyGap skips gapStart without lost.
//
// The caller is the demux GAP path. Gaps mean the writer will never send the seq, so the receiver
// advances past it with no lost count, unlike best effort gaps which count missing as lost. Duplicates
// and old gaps are ignored. Gaps for unseen writers are ignored so the first sample keeps
// first-seen-no-lost instead of counting the gap prefix as lost.
func (r *DataReceiver) ApplyGap(
	guid WriterGUID,
	gapStart uint64,
) {
	if r == nil {
		return
	}

	if gapStart == 0 {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.last == nil {
		return
	}

	last, seen := r.last[guid]
	if !seen {
		return
	}

	if gapStart <= last {
		return
	}

	r.last[guid] = gapStart
}

// repairHistoryFirst returns the first kept seq or 1.
func (b *Backend) repairHistoryFirst(
	guid WriterGUID,
) uint64 {
	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	if history == nil {
		return FirstSequenceNumber
	}

	first := history.first(guid)
	if first == 0 {
		return FirstSequenceNumber
	}

	return first
}

// repairHistoryLast returns the last kept seq or 0.
func (b *Backend) repairHistoryLast(
	guid WriterGUID,
) uint64 {
	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	if history == nil {
		return 0
	}

	return history.last(guid)
}

// remoteSeenCap bounds one writer's out-of-order set.
//
// Gaps beyond the cap reset tracking to highest seen instead of growing
// without limit; the base then re-derives from the next heartbeat and
// repair converges over later NACKs, the same as a fresh join.
const remoteSeenCap = 4096

// remoteTracker holds per-writer contiguity state for NACK base.
//
// base is the first missing sequence: contig plus one, where contig is
// the highest contiguous received seq. Out-of-order samples above a gap
// sit in seen until the gap fills. A cumulative ACK advances the peer
// past everything below it, so the base must never overshoot a gap the
// way highest-seen plus one does.
type remoteTracker struct {
	// contig is the highest contiguous received seq, zero when none.
	contig uint64
	// seen holds received seqs above a gap, bounded by remoteSeenCap.
	seen map[uint64]struct{}
	// lastHeartbeatLast is the last heartbeat LastSequence bound, zero when unknown.
	lastHeartbeatLast uint64
	// lastHeartbeatCount is the last heartbeat Count, zero when unknown.
	lastHeartbeatCount int32
	// lastHeartbeatFirst is the last heartbeat FirstSequence bound.
	lastHeartbeatFirst uint64
	// lastFallback is the last fallback broadcast time for rate limiting.
	lastFallback time.Time
}

// observe records one received seq.
//
// It returns false for zero, duplicates, and already contiguous seqs.
// Otherwise it records the sample, advances contiguity through filled
// gaps, and returns true. When the out-of-order set reaches the cap,
// contiguity advances to the highest seen instead of dropping evidence,
// so the NACK base converges instead of re-requesting from an old gap.
func (t *remoteTracker) observe(seq uint64) bool {
	if seq == 0 || seq <= t.contig {
		return false
	}

	_, ok := t.seen[seq]
	if ok {
		return false
	}

	if t.seen == nil {
		t.seen = make(map[uint64]struct{})
	}

	if len(t.seen) >= remoteSeenCap {
		t.advanceToHighestSeen()
		if seq <= t.contig {
			return false
		}
		_, ok := t.seen[seq]
		if ok {
			return false
		}
	}

	t.seen[seq] = struct{}{}

	for {
		next := t.contig + 1
		if next == 0 {
			break
		}
		_, ok := t.seen[next]
		if !ok {
			break
		}

		delete(t.seen, next)
		t.contig = next
	}

	return true
}

// advanceToHighestSeen moves contiguity to the highest out-of-order seq.
//
// The caller holds no additional lock beyond the backend mu that guards
// the tracker. It clears evidence at or below the new contiguity so the
// bounded set cannot grow without limit while the NACK base still moves
// forward over the abandoned gap.
func (t *remoteTracker) advanceToHighestSeen() {
	var highest uint64
	for s := range t.seen {
		if s > highest {
			highest = s
		}
	}
	if highest > t.contig {
		t.contig = highest
	}
	for s := range t.seen {
		if s <= t.contig {
			delete(t.seen, s)
		}
	}
}

// base returns the first missing sequence, at least 1.
func (t *remoteTracker) base() uint64 {
	next := t.contig + 1
	if next == 0 {
		return FirstSequenceNumber
	}

	return next
}

// skipTo advances contiguity past a GAP range the writer will never send.
func (t *remoteTracker) skipTo(seq uint64) {
	if t == nil {
		return
	}

	if seq <= t.contig {
		return
	}

	if t.lastHeartbeatLast != 0 {
		maxAllowed := t.lastHeartbeatLast + 1
		if maxAllowed == 0 {
			maxAllowed = ^uint64(0)
		}

		if seq > maxAllowed {
			seq = maxAllowed
		}

		if seq <= t.contig {
			return
		}
	}

	t.contig = seq

	for s := range t.seen {
		if s <= t.contig {
			delete(t.seen, s)
		}
	}
}

// capRemoteTrackLocked ensures remoteTrack stays bounded.
//
// The caller must hold b.mu for write. When the table holds
// maxTrackedWriters entries and the new writer is unseen, it evicts one
// arbitrary writer and bumps demuxErrors. It returns the evicted guid for
// the caller to log after unlock so logging never holds the backend lock.
// Lease expiry via sweepExpiredRoutes runs separately; this bounds
// active writers.
func (b *Backend) capRemoteTrackLocked(except WriterGUID) (WriterGUID, bool) {
	if len(b.remoteTrack) < maxTrackedWriters {
		return WriterGUID{}, false
	}
	for guid := range b.remoteTrack {
		if guid == except {
			continue
		}
		delete(b.remoteTrack, guid)
		b.demuxErrors++

		return guid, true
	}

	return WriterGUID{}, false
}

// capSedpHighSeqLocked ensures sedpHighSeq stays bounded.
//
// The caller must hold b.mu for write. It evicts one arbitrary writer and
// bumps demuxErrors when over cap, returning the evicted guid for the
// caller to log after unlock, mirroring capRemoteTrackLocked.
func (b *Backend) capSedpHighSeqLocked(except WriterGUID) (WriterGUID, bool) {
	if len(b.sedpHighSeq) < maxTrackedWriters {
		return WriterGUID{}, false
	}
	for guid := range b.sedpHighSeq {
		if guid == except {
			continue
		}
		delete(b.sedpHighSeq, guid)
		b.demuxErrors++

		return guid, true
	}

	return WriterGUID{}, false
}

// capSedpHeartbeatLocked ensures heartbeat bound tables stay bounded.
//
// The caller must hold b.mu for write. It evicts one arbitrary writer from
// both last and count tables and bumps demuxErrors when either is over cap,
// returning the evicted guid for the caller to log after unlock.
func (b *Backend) capSedpHeartbeatLocked(except WriterGUID) (WriterGUID, bool) {
	if len(b.sedpHeartbeatLast) < maxTrackedWriters && len(b.sedpHeartbeatCount) < maxTrackedWriters {
		return WriterGUID{}, false
	}
	for guid := range b.sedpHeartbeatLast {
		if guid == except {
			continue
		}
		delete(b.sedpHeartbeatLast, guid)
		delete(b.sedpHeartbeatCount, guid)
		b.demuxErrors++

		return guid, true
	}
	for guid := range b.sedpHeartbeatCount {
		if guid == except {
			continue
		}
		delete(b.sedpHeartbeatLast, guid)
		delete(b.sedpHeartbeatCount, guid)
		b.demuxErrors++

		return guid, true
	}

	return WriterGUID{}, false
}

// isRemoteDataDuplicate reports whether one outer seq was already recorded
// for a remote writer. It mirrors tracker.observe without recording, so
// repair resends of already seen samples skip the data queue instead of
// filling it with duplicates the take path must drain. Unseen writers
// report false. It self-locks with RLock and is safe for concurrent use.
func (b *Backend) isRemoteDataDuplicate(guid WriterGUID, seq uint64) bool {
	if seq == 0 {
		return true
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	tracker, ok := b.remoteTrack[guid]
	if !ok || tracker == nil {
		return false
	}
	if seq <= tracker.contig {
		return true
	}
	_, seen := tracker.seen[seq]
	return seen
}

// noteRemoteData records one outer seq per remote writer for NACK base.
//
// It tracks contiguity, not highest seen, so the ACK base names the
// first missing sample instead of skipping silent gaps. Table eviction
// logs after unlock so logging never holds the backend lock.
func (b *Backend) noteRemoteData(
	guid WriterGUID,
	seq uint64,
) {
	if seq == 0 {
		return
	}

	b.mu.Lock()

	if b.remoteTrack == nil {
		b.remoteTrack = make(map[WriterGUID]*remoteTracker)
	}

	var evicted WriterGUID
	haveEvicted := false

	tracker, ok := b.remoteTrack[guid]
	if !ok {
		evicted, haveEvicted = b.capRemoteTrackLocked(guid)
		tracker = &remoteTracker{}
		b.remoteTrack[guid] = tracker
	}

	tracker.observe(seq)
	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: remote track table full evict guid=%x", evicted)
	}
}

// remoteBase returns next wanted seq for a remote writer: first missing,
// or first from heartbeat when never seen.
func (b *Backend) remoteBase(
	guid WriterGUID,
	first uint64,
) uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	tracker, seen := b.remoteTrack[guid]
	if !seen {
		if first == 0 {
			return FirstSequenceNumber
		}

		return first
	}

	return tracker.base()
}

// noteSedpSeq records one SEDP DATA seq per remote builtin writer.
//
// It tracks the highest sequence so heartbeats ack only missing samples
// instead of the full history. A nil map is allocated on first use under
// mu. Zero sequences are ignored. Updates are monotonic so duplicate
// retransmits keep the same high and the next heartbeat re-NACKs the same
// range instead of advancing past unseen samples. Table eviction logs after
// unlock so logging never holds the backend lock.
func (b *Backend) noteSedpSeq(guid WriterGUID, seq uint64) {
	if seq == 0 {
		return
	}

	b.mu.Lock()

	if b.sedpHighSeq == nil {
		b.sedpHighSeq = make(map[WriterGUID]uint64)
	}

	var evicted WriterGUID
	haveEvicted := false

	_, seen := b.sedpHighSeq[guid]
	if !seen {
		evicted, haveEvicted = b.capSedpHighSeqLocked(guid)
	}

	if seq > b.sedpHighSeq[guid] {
		b.sedpHighSeq[guid] = seq
	}

	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: sedp high seq table full evict guid=%x", evicted)
	}
}

// sedpBase returns next wanted seq for a remote builtin writer: highest
// plus one, or first from heartbeat when never seen.
//
// Why: a first heartbeat before any local DATA must NACK the full
// advertised range, so unseen writers start at first instead of requiring
// prior state. When seen, the base clamps up to first so a writer that
// advanced past our high through GAP or restart does not get NACKs for
// seq it will never resend. Overflow wraps to FirstSequenceNumber to keep
// the base valid. Callers treat base past last as caught up and send a
// pure ACK.
func (b *Backend) sedpBase(guid WriterGUID, first uint64) uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	last, seen := b.sedpHighSeq[guid]
	if !seen {
		if first == 0 {
			return FirstSequenceNumber
		}

		return first
	}

	next := last + 1
	if next == 0 {
		return FirstSequenceNumber
	}

	// Why clamp: first beyond next means the writer already skipped everything
	// we would request, so asking for next would NACK dead seq forever.
	if first != 0 && first > next {
		return first
	}

	return next
}

// applySedpGap advances SEDP tracking for one GAP.
func (b *Backend) applySedpGap(guid WriterGUID, gapStart uint64) {
	b.applySedpGaps(guid, []uint64{gapStart})
}

// filterNonZeroSeqs drops zero sequences and sorts the rest.
//
// It shares GAP list filtering so SEDP and user gap paths apply every
// contiguous run in increasing order without repeating zero checks.
func filterNonZeroSeqs(seqs []uint64) []uint64 {
	filtered := make([]uint64, 0, len(seqs))
	for _, seq := range seqs {
		if seq == 0 {
			continue
		}
		filtered = append(filtered, seq)
	}
	if len(filtered) == 0 {
		return nil
	}
	slices.Sort(filtered)

	return filtered
}

// applySedpGaps advances SEDP tracking for each skipped sequence.
//
// Why: a GAP means the writer will never send the seq, so the next
// heartbeat must not NACK it or the peer retransmits nothing and the NACK
// repeats forever. Updates are monotonic and zero is ignored, which keeps
// re-NACKs idempotent and bounded when GAPs repeat. Sequences apply in
// increasing order so every contiguous run from the decoded list advances.
// Each step clamps through sedpClampGapSeq, mirroring the SEDP index:
// with a heartbeat bound known a GAP cannot jump past announced history,
// and with no bound it caps at the current high plus sedpGapNoBoundCap,
// so a crafted GAP cannot teleport tracking. Table eviction logs after
// unlock so logging never holds the backend lock.
func (b *Backend) applySedpGaps(guid WriterGUID, seqs []uint64) {
	filtered := filterNonZeroSeqs(seqs)
	if len(filtered) == 0 {
		return
	}

	b.mu.Lock()

	bound, hasBound := b.sedpGapBoundLocked(guid)

	if b.sedpHighSeq == nil {
		b.sedpHighSeq = make(map[WriterGUID]uint64)
	}

	var evicted WriterGUID
	haveEvicted := false

	_, seen := b.sedpHighSeq[guid]
	if !seen {
		evicted, haveEvicted = b.capSedpHighSeqLocked(guid)
	}

	for _, gapStart := range filtered {
		gapStart = sedpClampGapSeq(gapStart, bound, hasBound, b.sedpHighSeq[guid])
		if gapStart > b.sedpHighSeq[guid] {
			b.sedpHighSeq[guid] = gapStart
		}
	}

	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: sedp high seq table full evict guid=%x", evicted)
	}
}

// sedpGapBoundLocked returns the heartbeat bound for one writer.
//
// The caller must hold b.mu. It reports the last heartbeat Last so
// sedpClampGapSeq can cap GAP advances at that bound plus one, keeping
// delayed GAPs from reopening ranges the heartbeat already closed.
func (b *Backend) sedpGapBoundLocked(guid WriterGUID) (uint64, bool) {
	last, ok := b.sedpHeartbeatLast[guid]
	if !ok || last == 0 {
		return 0, false
	}

	return last, true
}

// planSedpNack computes a bounded NACK bitmap for base through last.
//
// Why: lost NACKs must re-send the identical bounded bitmap on the next
// heartbeat with the same range instead of growing. Base 0 and base past
// last mean caught up, so the caller sends a pure ACK with the Final flag
// and the peer slows to keepalive pace. Otherwise the bitmap sets every
// bit from base through last and the caller sends a NACK without Final so
// the peer keeps repairing. Length is capped by sedpNackBitmap at
// userAckBitsMax so huge ranges stay bounded.
func planSedpNack(base, last uint64) ([]uint32, uint32, bool) {
	if base == 0 {
		return nil, 0, false
	}

	if base > last {
		return nil, 0, false
	}

	bitmap, numBits := sedpNackBitmap(last - base + 1)

	return bitmap, numBits, true
}

// applyRemoteGaps advances remote tracking plus DataReceiver skip for each
// skipped sequence in wire order.
//
// The caller decodes the full GAP list via Gap.SkippedSequences so every
// contiguous run advances contiguity, not just GapStart. Zero entries are
// ignored and sequences apply in increasing order. Table eviction logs
// after unlock so logging never holds the backend lock.
func (b *Backend) applyRemoteGaps(guid WriterGUID, seqs []uint64) {
	filtered := filterNonZeroSeqs(seqs)
	if len(filtered) == 0 {
		return
	}

	b.mu.Lock()
	if b.remoteTrack == nil {
		b.remoteTrack = make(map[WriterGUID]*remoteTracker)
	}

	var evicted WriterGUID
	haveEvicted := false

	tracker, ok := b.remoteTrack[guid]
	if !ok {
		evicted, haveEvicted = b.capRemoteTrackLocked(guid)
		tracker = &remoteTracker{}
		b.remoteTrack[guid] = tracker
	}

	for _, seq := range filtered {
		tracker.skipTo(seq)
	}

	receiver := b.receiver
	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: remote track table full evict guid=%x", evicted)
	}

	if receiver != nil {
		for _, seq := range filtered {
			receiver.ApplyGap(guid, seq)
		}
	}
}

// buildRepairMessage wraps one stored payload in DATA with its original seq plus one HEARTBEAT. First
// and last come from history so evicted prefix is not claimed. History
// stores the plain payload (see sendSecureTriple), so under an enabled
// suite both subs reseal fresh via sealSubsForWriter: each rides in its
// own SEC triple because the receiver opens one inner submessage per
// triple and would drop the whole datagram over a plain trailing
// HEARTBEAT. Sealing failures return an error instead of falling back
// to plain.
func (b *Backend) buildRepairMessage(
	guid WriterGUID,
	payload []byte,
	seq uint64,
	first uint64,
	last uint64,
) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf(
			"dds: repair without transport: %w",
			ErrDataPathNotWired,
		)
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
		return nil, fmt.Errorf(
			"dds: repair data: %w",
			err,
		)
	}

	beat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writerID,
		FirstSequence: first,
		LastSequence:  last,
		Count:         nextHeartbeatCount(),
	}

	hbRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageHeartbeat,
		Flags: rtps.FlagLittleEndian,
		Body:  beat.Encode(true),
	}

	subs, err := b.sealSubsForWriter(guid, []rtps.RawSubmessage{raw, hbRaw})
	if err != nil {
		return nil, fmt.Errorf(
			"dds: repair seal: %w",
			err,
		)
	}

	msg, err := rtps.EncodeMessage(
		header,
		subs,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: repair encode: %w",
			err,
		)
	}

	return msg, nil
}

// buildRepairFragMessage wraps one stored fragment in DATA_FRAG for
// repair, sealing it via sealSubsForWriter when governance requires a
// transform.
//
// The receiver reassembles from verified submessages only: after
// resolveProtectedSubs opens the triple, the plain DATA_FRAG inner
// routes to handleDataFrag behind its authenticateSender gate, so a
// sealed fragment repairs exactly like a verified plain one. Sealing
// failures return an error instead of falling back to plain fragments
// the protected receiver would drop whole anyway.
func (b *Backend) buildRepairFragMessage(guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, fragData []byte) ([]byte, error) {
	msg, err := b.buildFragMessage(guid, seq, fragNum, total, fragmentSize, sampleSize, fragData)
	if err != nil {
		return nil, err
	}

	header, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: repair frag decode: %w",
			err,
		)
	}

	subs, err = b.sealSubsForWriter(guid, subs)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: repair frag seal: %w",
			err,
		)
	}

	encoded, err := rtps.EncodeMessage(header, subs)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: repair frag encode: %w",
			err,
		)
	}

	return encoded, nil
}

// sendRepairFrags re-emits one stored sample larger than a single DATA as
// an ordered DATA_FRAG run plus a terminal heartbeat for that seq, each
// sealed via buildRepairFragMessage / buildHeartbeatMessage when
// governance requires it. It
// mirrors sendPlainFragRun plus the repair heartbeat so a reliable reader
// reassembles the sample and advances past it. Frags pace like the initial
// send so a repair does not recreate the burst the pacing removes.
func (b *Backend) sendRepairFrags(ctx context.Context, guid WriterGUID, seq uint64, payload []byte) error {
	sampleSize := uint32(len(payload)) //nolint:gosec // G115: repair history holds at most tens of MiB, fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		return err
	}
	timer := time.NewTimer(fragSendPace)
	defer timer.Stop()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		msg, err := b.buildRepairFragMessage(guid, seq, fragNum, total, fragmentSize, sampleSize, fragData) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
		if err != nil {
			return err
		}
		err = b.sendUserControl(ctx, msg)
		if err != nil {
			return err
		}
		if fragNum < total && !paceFragSend(timer, ctx) {
			return fmt.Errorf("dds: repair frag pacing ended: %w", ctx.Err())
		}
	}
	hb, err := b.buildHeartbeatMessage(guid, seq) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		return err
	}
	return b.sendUserControl(ctx, hb)
}

// buildGapMessage wraps one GAP plus one HEARTBEAT for a missing seq. It tells a reliable reader to
// skip seq it will never receive because history evicted it. Under an
// enabled suite both subs seal via sealSubsForWriter when governance
// requires it; the receiver plain-topic gate would otherwise drop the
// whole datagram.
func (b *Backend) buildGapMessage(
	guid WriterGUID,
	gapStart uint64,
	first uint64,
	last uint64,
) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf(
			"dds: gap without transport: %w",
			ErrDataPathNotWired,
		)
	}

	var prefix [12]byte

	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	var writerID rtps.EntityID
	copy(writerID[:], guid[12:16])

	gapBody := encodeUserGapBody(
		rtps.EntityUnknown,
		writerID,
		gapStart,
	)

	gapRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageGap,
		Flags: rtps.FlagLittleEndian,
		Body:  gapBody,
	}

	beat := rtps.Heartbeat{
		ReaderID:      rtps.EntityUnknown,
		WriterID:      writerID,
		FirstSequence: first,
		LastSequence:  last,
		Count:         nextHeartbeatCount(),
	}

	hbRaw := rtps.RawSubmessage{
		ID:    rtps.SubmessageHeartbeat,
		Flags: rtps.FlagLittleEndian,
		Body:  beat.Encode(true),
	}

	subs, err := b.sealSubsForWriter(guid, []rtps.RawSubmessage{gapRaw, hbRaw})
	if err != nil {
		return nil, fmt.Errorf(
			"dds: gap seal: %w",
			err,
		)
	}

	msg, err := rtps.EncodeMessage(
		header,
		subs,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: gap encode: %w",
			err,
		)
	}

	return msg, nil
}

// buildAckSubmessage renders one ACKNACK submessage for a remote writer.
//
// Reader names the local reader the receipt belongs to and base is next
// wanted. Set bits in bitmap request repair of base plus bit index;
// NumBits 0 with no bitmap requests nothing, sets the Final flag, and only
// advances the writer.
//
// Why Final discipline matters: pure ACKs carry Final so the writer slows
// to keepalive pace, while NACKs never carry Final so the writer keeps
// repairing. Mixing this up either stalls repair or causes ACK storms.
func (b *Backend) buildAckSubmessage(
	remote WriterGUID,
	reader rtps.EntityID,
	base uint64,
	numBits uint32,
	bitmap []uint32,
	final bool,
) (rtps.RawSubmessage, error) {
	var empty rtps.RawSubmessage

	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return empty, fmt.Errorf(
			"dds: ack without transport: %w",
			ErrDataPathNotWired,
		)
	}

	if base == 0 {
		return empty, fmt.Errorf(
			"dds: ack base 0: %w",
			ErrInvalidFrame,
		)
	}

	var writerID rtps.EntityID
	copy(writerID[:], remote[12:16])

	ack := rtps.AckNack{
		ReaderID: reader,
		WriterID: writerID,
		Base:     base,
		NumBits:  numBits,
		Bitmap:   bitmap,
		Count:    nextUserAckCount(),
	}

	body, err := ack.Encode(true)
	if err != nil {
		return empty, fmt.Errorf(
			"dds: ack encode: %w",
			err,
		)
	}

	flags := uint8(rtps.FlagLittleEndian)
	if final {
		flags |= rtps.AckNackFlagFinal
	}

	return rtps.RawSubmessage{
		ID:    rtps.SubmessageAckNack,
		Flags: flags,
		Body:  body,
	}, nil
}

// buildAckMessage wraps one ACKNACK for a remote writer. Reader names the
// local reader the receipt belongs to and base is next wanted. NumBits 0
// with no bitmap requests nothing and only advances the writer. Pure ACKs
// set Final so the writer slows to keepalive pace, while NACKs clear it so
// the writer keeps repairing, mirroring the SEDP path.
func (b *Backend) buildAckMessage(
	remote WriterGUID,
	reader rtps.EntityID,
	base uint64,
	numBits uint32,
	bitmap []uint32,
) ([]byte, error) {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return nil, fmt.Errorf(
			"dds: ack without transport: %w",
			ErrDataPathNotWired,
		)
	}

	if base == 0 {
		return nil, fmt.Errorf(
			"dds: ack base 0: %w",
			ErrInvalidFrame,
		)
	}

	var prefix [12]byte

	lg := local.GUID()
	copy(prefix[:], lg.Prefix[:])

	header := rtps.DefaultHeader(prefix)

	final := numBits == 0
	raw, err := b.buildAckSubmessage(remote, reader, base, numBits, bitmap, final)
	if err != nil {
		return nil, err
	}

	var dstPrefix GUIDPrefix
	copy(dstPrefix[:], remote[:12])
	dst := rtps.RawSubmessage{
		ID:    rtps.SubmessageInfoDst,
		Flags: rtps.FlagLittleEndian,
		Body:  append([]byte(nil), dstPrefix[:]...),
	}

	msg, err := rtps.EncodeMessage(
		header,
		[]rtps.RawSubmessage{dst, raw},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"dds: ack encode message: %w",
			err,
		)
	}

	return msg, nil
}

// sendUserAckNack targets one INFO_DST plus ACKNACK at the NACKed writer.
//
// INFO_DST names the writer participant so CycloneDDS resolves the target
// writer; without it Cyclone logs not a connection and drops the NACK
// silently. Pure ACKs set Final so the writer slows to keepalive pace,
// while NACKs clear it so the writer keeps repairing, mirroring the SEDP
// path. The send fans out to the writer
// participant's route ports and falls back to all routes when the
// participant has none yet, since NACKs during discovery must still go
// out. Fallback broadcasts are rate limited per writer to one per
// fallbackAckInterval; direct-route sends stay unlimited. Failures return
// loudly so callers count them. Plain ACKNACK egress passes the
// checkUserControlEgressAllowed gate; under RTPS protection the
// sendToPortsHosts SRTPS choke seals it instead of denying here.
func (b *Backend) sendUserAckNack(ctx context.Context, remote WriterGUID, reader rtps.EntityID, base uint64, numBits uint32, bitmap []uint32) error {
	if base == 0 {
		return fmt.Errorf("dds: user nack base 0: %w", ErrInvalidFrame)
	}

	if ctx.Err() != nil {
		return fmt.Errorf("dds: user nack context: %w", ctx.Err())
	}

	var prefix GUIDPrefix
	copy(prefix[:], remote[:12])

	ports := b.snapshotRoutePorts(prefix)
	b.mu.RLock()
	uni := b.uni
	clock := b.clock
	b.mu.RUnlock()

	fallback := false

	if len(ports) == 0 {
		ports = b.snapshotRoutes()
		fallback = true
	}

	if len(ports) == 0 {
		return fmt.Errorf("dds: user nack without route: %w", ErrNoRoute)
	}

	if fallback {
		var now time.Time
		if clock != nil {
			now = clock.Now()
		} else {
			now = time.Now()
		}

		if b.shouldRateLimitFallback(remote, now) {
			return nil
		}
	}

	if uni == nil {
		return fmt.Errorf("dds: user nack without transport: %w", ErrDataPathNotWired)
	}

	msg, err := b.buildGatedAckMessage(remote, reader, base, numBits, bitmap)
	if err != nil {
		return err
	}

	sent, last := b.sendToPortsForPrefix(ctx, uni, prefix, ports, msg)
	if sent > 0 {
		return nil
	}

	if last != nil {
		return fmt.Errorf("dds: user nack send: %w", last)
	}

	return fmt.Errorf("dds: user nack no route to writer: %w", ErrNoRoute)
}

// shouldRateLimitFallback reports whether one fallback broadcast should drop.
//
// Table eviction logs after unlock so logging never holds the backend lock.
func (b *Backend) shouldRateLimitFallback(remote WriterGUID, now time.Time) bool {
	b.mu.Lock()

	if b.remoteTrack == nil {
		b.remoteTrack = make(map[WriterGUID]*remoteTracker)
	}

	var evicted WriterGUID
	haveEvicted := false

	tracker, ok := b.remoteTrack[remote]
	if !ok {
		evicted, haveEvicted = b.capRemoteTrackLocked(remote)
		tracker = &remoteTracker{}
		b.remoteTrack[remote] = tracker
	}

	limited := !tracker.lastFallback.IsZero() && now.Sub(tracker.lastFallback) < fallbackAckInterval
	if !limited {
		tracker.lastFallback = now
	}

	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: remote track table full evict guid=%x", evicted)
	}

	return limited
}

// buildGatedAckMessage builds one ACKNACK datagram and passes the
// plain-egress gate before it may leave.
//
// Building and gating share one helper so sendUserAckNack keeps its
// route and rate-limit flow in one place.
func (b *Backend) buildGatedAckMessage(remote WriterGUID, reader rtps.EntityID, base uint64, numBits uint32, bitmap []uint32) ([]byte, error) {
	msg, err := b.buildAckMessage(remote, reader, base, numBits, bitmap)
	if err != nil {
		return nil, err
	}

	err = b.checkUserControlEgressAllowed(msg)
	if err != nil {
		return nil, err
	}

	return msg, nil
}

// checkUserControlEgressAllowed gates one plain user-control datagram
// before it leaves.
//
// Sealed datagrams (per-submessage SEC triples from the repair and
// heartbeat builders) pass. Plain datagrams pass only when discovery
// governance allows plain control traffic, mirroring the receiver
// plain-ingress gate for ACKNACK and HEARTBEAT/GAP. Whole-message RTPS
// protection is exempt here because the sendToPortsHosts choke seals
// the datagram under SRTPS exactly once (wrapSRTPSForEgress): denying
// it here would break ACKNACK under RTPS protection even with keys
// installed. Denied sends log sampled and return the governance error
// so callers count the drop instead of leaking plain control bytes the
// protected receiver would refuse anyway. Undecodable datagrams pass
// through untouched: the SRTPS choke and the receiver both fail closed
// on them downstream.
func (b *Backend) checkUserControlEgressAllowed(msg []byte) error {
	if !b.secureEnabled() {
		return nil
	}

	_, subs, err := rtps.DecodeMessage(msg, nil)
	if err != nil {
		return nil //nolint:nilerr // undecodable datagrams fail closed downstream (SRTPS choke and receiver decode), so the gate passes them through untouched
	}

	for _, sub := range subs {
		if sub.ID == secPrefixID || sub.ID == SecuredSubmessageSRTPSPrefix {
			return nil
		}
	}

	suite := b.plainEgressSuite()
	if suite == nil {
		return nil
	}

	b.mu.RLock()
	domain := b.domainID
	b.mu.RUnlock()

	pcfg, err := suite.GetParticipantSecurityConfigInDomain("", domain)
	if err != nil {
		sampleDropLog("dds: user control egress denied without verified participant governance")

		return fmt.Errorf("dds: user control egress without verified participant governance: %w", err)
	}

	if protectionRequiresTransform(pcfg.RTPSProtection) {
		return nil
	}

	err = b.checkDiscoveryEgressAllowed(domain)
	if err != nil {
		sampleDropLog("dds: user control plain egress refused by governance, datagram dropped")

		return err
	}

	return nil
}

// sendUserControl fanouts one control datagram to all routes best effort.
func (b *Backend) sendUserControl(
	ctx context.Context,
	msg []byte,
) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf(
			"dds: user control context: %w",
			err,
		)
	}

	err = b.checkUserControlEgressAllowed(msg)
	if err != nil {
		return err
	}

	ports, uni := b.snapshotRoutesAndUnicast()

	if len(ports) == 0 {
		return fmt.Errorf("dds: user control without route: %w", ErrNoRoute)
	}

	if uni == nil {
		return fmt.Errorf(
			"dds: user control without transport: %w",
			ErrDataPathNotWired,
		)
	}

	sent, last := b.sendToPorts(ctx, uni, ports, msg)
	if sent > 0 {
		return nil
	}

	if last != nil {
		return fmt.Errorf(
			"dds: user control send: %w",
			last,
		)
	}

	return fmt.Errorf("dds: user control without route: %w", ErrNoRoute)
}

// repairHistoryBounds snapshots the first and last kept seq under one lock.
//
// It holds b.mu only to load the history pointer, then uses the history
// atomic bounds so first and last come from one instant without TOCTOU.
func (b *Backend) repairHistoryBounds(guid WriterGUID) (uint64, uint64) {
	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	if history == nil {
		return 0, 0
	}

	first, last := history.bounds(guid)
	if first == 0 {
		first = FirstSequenceNumber
	}

	return first, last
}

// repairWindow bounds repair to window and returns start, first, last, end. It reports false when no
// repair is needed. Start is base even when base precedes history first so evicted prefix
// yields GAP instead of silent skip; each evicted seq keeps reasoned accounting through GAP
// while retained seq repairs from history. End caps to base plus window so per ACK work stays
// bounded and larger gaps converge over later ACKs as the reader advances on GAP.
// First and last snapshot under one lock via repairHistoryBounds.
func (b *Backend) repairWindow(
	guid WriterGUID,
	base uint64,
) (uint64, uint64, uint64, uint64, bool) {
	first, last := b.repairHistoryBounds(guid)

	if last == 0 {
		return 0, 0, 0, 0, false
	}

	if base > last {
		return 0, 0, 0, 0, false
	}

	start := base

	end := start + userRepairWindow - 1
	if end > last || end < start {
		end = last
	}

	// Cap the served range by the announced durability-service bounds so
	// a late joiner receives at most ReplayBound samples. With facade
	// caps (keep-last 100) this matches retention exactly and changes
	// nothing; smaller announced caps narrow the window instead of
	// over-serving evicted history.
	bound := ReplayBound(last, uint64(userHistoryDepth), sedpDurabilityTransientLocal, ConcordDurabilityServiceQoS())
	if bound == 0 {
		return 0, 0, 0, 0, false
	}
	if end-start+1 > bound {
		newEnd := start + bound - 1
		if newEnd < start {
			newEnd = last
		}

		end = newEnd
	}

	return start, first, last, end, true
}

// repairOneSeq resends one seq or GAPs it when history misses it. Samples
// larger than a single DATA submessage re-emit as an ordered DATA_FRAG run
// plus a terminal heartbeat, mirroring the initial send path; the single
// DATA repair cannot encode them and must not block the window.
func (b *Backend) repairOneSeq(
	ctx context.Context,
	guid WriterGUID,
	seq uint64,
	first uint64,
	last uint64,
) error {
	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	payload, ok := history.load(guid, seq)
	if ok {
		if fragNeedsSplit(uint32(len(payload))) { //nolint:gosec // G115: repair history holds at most tens of MiB, fits uint32
			return b.sendRepairFrags(ctx, guid, seq, payload)
		}
		msg, err := b.buildRepairMessage( //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
			guid,
			payload,
			seq,
			first,
			last,
		)
		if err != nil {
			return err
		}

		err = b.sendUserControl(ctx, msg)
		if err != nil {
			return err
		}

		return nil
	}

	msg, err := b.buildGapMessage( //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
		guid,
		seq,
		first,
		last,
	)
	if err != nil {
		return err
	}

	err = b.sendUserControl(ctx, msg)
	if err != nil {
		return err
	}

	return nil
}

// repairPace spaces repair datagrams so a burst does not overflow the
// peer socket buffer. A late joiner NACKs the full backlog at once;
// sending every repair back to back drops random packets on localhost
// UDP (observed live: 13-packet bursts losing 7), and a dropped repair
// is never retried once the peer advances its base. Two milliseconds
// per packet keeps a full window under a second while making bursts
// receivable.
const repairPace = 2 * time.Millisecond

// repairQueueDepth bounds the async repair FIFO.
const repairQueueDepth = 128

// repairTaskKind selects repair versus ACK work for one queued task.
type repairTaskKind int

const (
	// repairTaskRepair resends history for one queued ACKNACK.
	repairTaskRepair repairTaskKind = iota
	// repairTaskAck sends one queued ACKNACK for a heartbeat gap.
	repairTaskAck
	// repairTaskFragRepair resends the requested fragments of one stored
	// sample for one queued NACKFRAG.
	repairTaskFragRepair
)

// repairTask is one queued ACKNACK repair, ACK send, or NACKFRAG repair.
type repairTask struct {
	// gen is the backend generation; stale tasks skip work.
	gen uint64
	// kind selects repair versus ACK send versus fragment repair.
	kind repairTaskKind
	// writer names the targeted writer for repair.
	writer rtps.EntityID
	// remote names the writer for an ACK send.
	remote WriterGUID
	// reader names the local reader for an ACK send.
	reader rtps.EntityID
	// base is the first wanted sequence.
	base uint64
	// numBits counts bitmap bits for an ACK send.
	numBits uint32
	// bitmap holds repair bits for an ACK send.
	bitmap []uint32
	// seq names the sample for a fragment repair.
	seq uint64
	// fragNums holds the requested one based fragment numbers for a
	// fragment repair.
	fragNums []uint32
}

// ensureRepairWorkerLocked starts the per-backend FIFO repair worker.
//
// The caller must hold b.mu for write; it adds one WaitGroup count
// immediately before the go statement so Close cannot Wait until the Add
// completes. The worker serves queued repairs and ACK sends serially to
// preserve per-writer order. The queue is bounded; full queues report
// loudly via ErrNoRoute so demux counts instead of blocking.
func (b *Backend) ensureRepairWorkerLocked() {
	if b.repairQueue != nil {
		return
	}
	b.repairQueue = make(chan repairTask, repairQueueDepth)
	b.repairDone = make(chan struct{})
	b.repairGen++
	q := b.repairQueue
	done := b.repairDone
	b.runWG.Add(1)
	go b.repairWorkerLoop(q, done)
}

// repairWorkerLoop serves queued repairs and ACKs until Close bumps generation.
//
// It skips tasks whose generation no longer matches the backend generation
// so Close does not serve stale work after teardown starts.
func (b *Backend) repairWorkerLoop(q chan repairTask, done <-chan struct{}) {
	defer b.runWG.Done()

	for {
		select {
		case task, ok := <-q:
			if !ok {
				return
			}
			if task.gen != b.currentRepairGen() {
				continue
			}
			switch task.kind {
			case repairTaskAck:
				b.serveAckSend(task)
			case repairTaskRepair:
				b.serveRepair(task)
			case repairTaskFragRepair:
				b.serveFragRepair(task)
			default:
				b.bumpDemuxError()
				log.Printf("dds: demux repair unknown task kind %d", task.kind)
			}
		case <-done:
			return
		}
	}
}

// currentRepairGen returns the backend repair generation under lock.
func (b *Backend) currentRepairGen() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.repairGen
}

// serveAckSend sends one queued ACKNACK best effort. Teardown races skip
// quietly: a close between queue and send is not a fault.
//
// Failures count a demux error loudly instead of failing silently, except
// a missing route which stays best-effort quiet. Backpressure counts
// loudly via ErrRepairBackpressure.
func (b *Backend) serveAckSend(task repairTask) {
	if b.isClosed() {
		return
	}
	ctx := context.Background()
	err := b.sendUserAckNack(ctx, task.remote, task.reader, task.base, task.numBits, task.bitmap)
	if err != nil {
		if errors.Is(err, ErrNoRoute) {
			return
		}
		b.bumpDemuxError()
		log.Printf("dds: demux queued ack send: %v", err)
	}
}

// serveRepair resends history for one queued ACKNACK. Teardown races skip
// quietly like serveFragRepair: a close between queue and send is not a
// fault.
//
// When durability reports ReplayBound 0 the reader would stall waiting for
// samples the writer will never replay, so a GAP for the NACKed range is
// sent instead and the reader converges past the gap.
func (b *Backend) serveRepair(task repairTask) {
	ctx := context.Background()

	if b.isClosed() {
		return
	}

	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return
	}

	var guid WriterGUID

	lg := local.GUID()
	copy(guid[:12], lg.Prefix[:])
	copy(guid[12:16], task.writer[:])

	start, first, last, end, ok := b.repairWindow(guid, task.base)
	if !ok {
		b.sendBoundZeroGap(ctx, guid, task.base)
		return
	}

	serveRepairWindow(b, ctx, guid, start, first, last, end)
}

// serveFragRepair resends the requested fragments of one stored sample for
// a queued NACKFRAG. Fragment numbers name the writer's own fragmentation,
// which matches the stored sample because repairs re-emit the deterministic
// planFragSend layout of the original send. Out-of-range numbers skip
// loudly without aborting the rest; a sample no longer in history gets a
// GAP for the seq so the reader converges past it; a stored sample that
// fits one DATA takes the whole-sample path with a loud note since a
// NACKFRAG for an unfragmented sample means the peers disagree.
func (b *Backend) serveFragRepair(task repairTask) {
	ctx := context.Background()

	if b.isClosed() {
		return
	}

	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return
	}

	var guid WriterGUID

	lg := local.GUID()
	copy(guid[:12], lg.Prefix[:])
	copy(guid[12:16], task.writer[:])

	first, last := b.repairHistoryBounds(guid)

	b.mu.RLock()
	history := b.repairHistory
	b.mu.RUnlock()

	payload, ok := history.load(guid, task.seq)
	if !ok {
		log.Printf("dds: demux frag repair history miss seq=%d window=[%d..%d]", task.seq, first, last)
		b.sendFragMissGap(ctx, guid, task.seq, first, last)
		return
	}
	n := fragRepairServed.Add(1)
	if n%64 == 1 {
		log.Printf("dds: demux frag repair serve seq=%d frags=%d (sample %d)", task.seq, len(task.fragNums), n)
	}

	if !fragNeedsSplit(uint32(len(payload))) { //nolint:gosec // G115: repair history holds at most tens of MiB, fits uint32
		log.Printf("dds: demux frag repair unfragmented seq=%d, whole repair", task.seq)
		msg, err := b.buildRepairMessage(guid, payload, task.seq, first, last)
		if err != nil {
			b.bumpDemuxError()
			log.Printf("dds: demux frag repair data: %v", err)
			return
		}
		err = b.sendUserControl(ctx, msg)
		if err != nil {
			b.bumpDemuxError()
			log.Printf("dds: demux frag repair send: %v", err)
		}
		return
	}

	sampleSize := uint32(len(payload)) //nolint:gosec // G115: repair history holds at most tens of MiB, fits uint32
	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux frag repair plan: %v", err)
		return
	}
	b.sendFragList(ctx, guid, task.seq, payload, sampleSize, fragmentSize, total, task.fragNums)
}

// sendFragMissGap GAPs a NACKFRAGed seq whose sample already left history
// so the reader converges past it instead of waiting for a repair that
// will never come. Out-of-window seqs stay silent: nothing was ever kept
// for them.
func (b *Backend) sendFragMissGap(ctx context.Context, guid WriterGUID, seq, first, last uint64) {
	if last == 0 || seq == 0 || seq > last {
		return
	}
	msg, err := b.buildGapMessage(guid, seq, first, last) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux frag repair gap build: %v", err)
		return
	}
	err = b.sendUserControl(ctx, msg)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux frag repair gap send: %v", err)
	}
}

// sendFragList resends the requested fragments of one stored sample,
// paced like a repair window. Out-of-range numbers skip loudly without
// aborting the rest; each send failure logs loudly and continues.
func (b *Backend) sendFragList(ctx context.Context, guid WriterGUID, seq uint64, payload []byte, sampleSize uint32, fragmentSize uint16, total uint32, fragNums []uint32) {
	timer := time.NewTimer(repairPace)
	defer timer.Stop()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	for _, fragNum := range fragNums {
		if fragNum == 0 || fragNum > total {
			b.bumpDemuxError()
			log.Printf("dds: demux frag repair frag %d out of %d seq=%d", fragNum, total, seq)
			continue
		}
		fragData := fragSlice(payload, fragNum, total, fragmentSize)
		msg, err := b.buildFragMessage(guid, seq, fragNum, total, fragmentSize, sampleSize, fragData)
		if err != nil {
			b.bumpDemuxError()
			log.Printf("dds: demux frag repair build: %v", err)
			continue
		}
		err = b.sendUserControl(ctx, msg)
		if err != nil {
			b.bumpDemuxError()
			log.Printf("dds: demux frag repair send: %v", err)
			continue
		}
		if !paceRepair(timer, ctx) {
			return
		}
	}
}

// sendBoundZeroGap GAPs the NACKed range when durability replays nothing.
//
// It snapshots history bounds under one lock, checks that history exists,
// the base is not past last, and ReplayBound is 0, then GAPs each seq in
// the bounded window so the reader advances instead of stalling. Other
// no-repair cases (no history or caught up) return without sending.
func (b *Backend) sendBoundZeroGap(ctx context.Context, guid WriterGUID, base uint64) {
	first, last, end, ok := b.boundZeroWindow(guid, base)
	if !ok {
		return
	}
	b.sendGapRange(ctx, guid, first, last, base, end)
}

// boundZeroWindow computes the GAP window when ReplayBound is 0.
//
// It reports false when no history exists, the base is past last, or the
// bound is not 0 so the caller sends nothing.
func (b *Backend) boundZeroWindow(guid WriterGUID, base uint64) (uint64, uint64, uint64, bool) {
	first, last := b.repairHistoryBounds(guid)
	if last == 0 || base == 0 || base > last {
		return 0, 0, 0, false
	}
	bound := ReplayBound(last, uint64(userHistoryDepth), sedpDurabilityTransientLocal, ConcordDurabilityServiceQoS())
	if bound != 0 {
		return 0, 0, 0, false
	}
	end := base + userRepairWindow - 1
	if end > last || end < base {
		end = last
	}
	return first, last, end, true
}

// sendGapRange emits one GAP per seq from base through end.
func (b *Backend) sendGapRange(ctx context.Context, guid WriterGUID, first, last, base, end uint64) {
	for seq := base; ; seq++ {
		err := ctx.Err()
		if err != nil {
			return
		}
		if !b.sendOneBoundZeroGap(ctx, guid, seq, first, last) {
			return
		}
		if seq == end {
			break
		}
		if seq == ^uint64(0) {
			break
		}
	}
}

// sendOneBoundZeroGap sends one GAP and reports whether to continue.
func (b *Backend) sendOneBoundZeroGap(ctx context.Context, guid WriterGUID, seq, first, last uint64) bool {
	msg, err := b.buildGapMessage(guid, seq, first, last) //nolint:contextcheck // seal path has no caller context; lazy volatile distribution owns a bounded timeout context (see ensureLocalEgressKey)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux repair bound-zero gap build: %v", err)
		return false
	}
	err = b.sendUserControl(ctx, msg)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux repair bound-zero gap send: %v", err)
		return false
	}
	return true
}

// serveRepairWindow sends one bounded repair window with pacing. One failed
// seq logs loudly and continues: a single unrepairable sample must not
// block repair for the rest of the window.
func serveRepairWindow(b *Backend, ctx context.Context, guid WriterGUID, start, first, last, end uint64) {
	timer := time.NewTimer(repairPace)
	defer timer.Stop()

	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}

	for seq := start; ; seq++ {
		if ctx.Err() != nil {
			return
		}

		err := b.repairOneSeq(ctx, guid, seq, first, last)
		if err != nil {
			b.bumpDemuxError()
			log.Printf("dds: demux repair: %v", err)
		}

		if seq == end || seq == ^uint64(0) {
			break
		}

		if !paceRepair(timer, ctx) {
			return
		}
	}
}

// paceRepair waits one pacing interval and reports whether to continue.
func paceRepair(timer *time.Timer, ctx context.Context) bool {
	timer.Reset(repairPace)

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// repairFromAck queues history repair from base plus GAP for missing in window. It bounds work to
// userRepairWindow seq. Base 0 and unknown writers are ignored without repair.
// It queues to the per-backend worker; a full queue reports loudly via
// ErrRepairBackpressure so demux counts instead of blocking.
func (b *Backend) repairFromAck(
	ctx context.Context,
	writer rtps.EntityID,
	base uint64,
) error {
	if base == 0 {
		return nil
	}

	if !isUserWriterEntity(writer) {
		return nil
	}

	if ctx != nil {
		err := ctx.Err()
		if err != nil {
			return fmt.Errorf("dds: repair context: %w", err)
		}
	}

	b.mu.RLock()
	local := b.local
	closed := b.closed
	q := b.repairQueue
	gen := b.repairGen
	b.mu.RUnlock()

	if local == nil {
		return nil
	}

	if closed {
		return fmt.Errorf("dds: repair after close base %d: %w", base, dataplane.ErrBackendClosed)
	}

	if q == nil {
		return fmt.Errorf("dds: repair worker without queue base %d: %w", base, ErrDataPathNotWired)
	}

	task := repairTask{gen: gen, kind: repairTaskRepair, writer: writer, base: base}

	select {
	case q <- task:
		return nil
	default:
		return fmt.Errorf("dds: repair queue full base %d: %w", base, ErrRepairBackpressure)
	}
}

// queueFragRepair queues one fragment repair for a NACKFRAG: the requested
// one based fragment numbers of one writer sequence. Empty requests are a
// silent no-op like an ACKNACK base 0. A full queue reports loudly via
// ErrRepairBackpressure so demux counts instead of blocking.
func (b *Backend) queueFragRepair(writer rtps.EntityID, seq uint64, fragNums []uint32) error {
	if seq == 0 || len(fragNums) == 0 {
		return nil
	}

	if !isUserWriterEntity(writer) {
		return nil
	}

	b.mu.RLock()
	local := b.local
	closed := b.closed
	q := b.repairQueue
	gen := b.repairGen
	b.mu.RUnlock()

	if local == nil {
		return nil
	}

	if closed {
		return fmt.Errorf("dds: frag repair after close seq %d: %w", seq, dataplane.ErrBackendClosed)
	}

	if q == nil {
		return fmt.Errorf("dds: frag repair worker without queue seq %d: %w", seq, ErrDataPathNotWired)
	}

	cp := append([]uint32(nil), fragNums...)
	task := repairTask{gen: gen, kind: repairTaskFragRepair, writer: writer, seq: seq, fragNums: cp}

	select {
	case q <- task:
		return nil
	default:
		return fmt.Errorf("dds: frag repair queue full seq %d: %w", seq, ErrRepairBackpressure)
	}
}

// queueUserAck queues one ACKNACK send through the per-backend worker.
//
// It is used by the demux heartbeat path instead of inline sends so a slow
// peer cannot block demux. Checks run request-validity first (base 0 fails
// loudly), then backend state (closed stays loud as ErrBackendClosed and a
// missing queue reports ErrDataPathNotWired, matching repairFromAck and
// queueFragRepair), then endpoint relevance: a reader of EntityUnknown means
// no local reader exists for the writer's topic, so the ACK names no one and
// CycloneDDS disregards it; it drops quietly instead of filling the queue
// with self-perpetuating base-1 NACKs from reader-less participants. A full
// queue reports ErrRepairBackpressure loudly so the caller counts a demux
// error. It self-locks and is safe for concurrent use.
func (b *Backend) queueUserAck(remote WriterGUID, reader rtps.EntityID, base uint64, numBits uint32, bitmap []uint32) error {
	if base == 0 {
		return fmt.Errorf("dds: user nack base 0: %w", ErrInvalidFrame)
	}

	b.mu.RLock()
	closed := b.closed
	q := b.repairQueue
	gen := b.repairGen
	b.mu.RUnlock()

	if closed {
		return fmt.Errorf("dds: user ack after close base %d: %w", base, dataplane.ErrBackendClosed)
	}

	if q == nil {
		return fmt.Errorf("dds: user ack without queue: %w", ErrDataPathNotWired)
	}

	if reader == rtps.EntityUnknown {
		return nil
	}

	cp := append([]uint32(nil), bitmap...)
	task := repairTask{gen: gen, kind: repairTaskAck, remote: remote, reader: reader, base: base, numBits: numBits, bitmap: cp}

	select {
	case q <- task:
		return nil
	default:
		return fmt.Errorf("dds: ack queue full base %d: %w", base, ErrRepairBackpressure)
	}
}

// readerEntityForWriter resolves our local reader entity for NACKs.
//
// User ACKNACKs must name a real reader: Cyclone disregards reader-unknown
// NACKs, so the unknown fallback from v1 only ever repaired against Concord
// peers. The reader is the local reader on the remote writer's DDS topic;
// unknown writers or topics without a local reader keep EntityUnknown.
func (b *Backend) readerEntityForWriter(guid WriterGUID) rtps.EntityID {
	b.mu.RLock()
	sedpIdx := b.sedp
	receiver := b.receiver
	b.mu.RUnlock()

	if sedpIdx == nil || receiver == nil {
		return rtps.EntityUnknown
	}

	remote, ok := receiver.remoteForGUID(guid)
	if !ok {
		return rtps.EntityUnknown
	}

	for _, ep := range sedpIdx.LocalEndpoints() {
		if !ep.IsReader {
			continue
		}

		if ep.DDSTopic == remote.DDSTopic {
			var entity rtps.EntityID
			copy(entity[:], ep.ID.Entity[:])

			return entity
		}
	}

	return rtps.EntityUnknown
}

// heartbeatTrackerFor returns the contiguity tracker for a remote writer,
// allocating it under the backend lock. The caller must hold b.mu for write
// and logs any table eviction after unlock.
func (b *Backend) heartbeatTrackerFor(remote WriterGUID) (*remoteTracker, WriterGUID, bool) {
	if b.remoteTrack == nil {
		b.remoteTrack = make(map[WriterGUID]*remoteTracker)
	}

	tracker, ok := b.remoteTrack[remote]
	if !ok {
		evicted, haveEvicted := b.capRemoteTrackLocked(remote)
		tracker = &remoteTracker{}
		b.remoteTrack[remote] = tracker

		return tracker, evicted, haveEvicted
	}

	return tracker, WriterGUID{}, false
}

// heartbeatIsReplay reports whether a heartbeat is a replay of already
// processed state: a nonzero count at or below the last count with no new
// last sequence. Replays draw no ACK so spoofed duplicates stay quiet.
func heartbeatIsReplay(beat rtps.Heartbeat, tracker *remoteTracker) bool {
	return beat.Count != 0 && tracker.lastHeartbeatCount != 0 &&
		beat.Count <= tracker.lastHeartbeatCount &&
		beat.LastSequence <= tracker.lastHeartbeatLast
}

// recordHeartbeatBound advances the tracker monotonic bound from one
// heartbeat. Last only moves forward and Count only moves up, so delayed
// or replayed heartbeats never reopen old ACK ranges.
func recordHeartbeatBound(beat rtps.Heartbeat, tracker *remoteTracker) {
	if beat.LastSequence > tracker.lastHeartbeatLast {
		tracker.lastHeartbeatLast = beat.LastSequence
		tracker.lastHeartbeatFirst = beat.FirstSequence
	}
	if beat.Count != 0 && beat.Count > tracker.lastHeartbeatCount {
		tracker.lastHeartbeatCount = beat.Count
	}
}

// ackUserHeartbeat answers one user HEARTBEAT with ACKNACK. Base is next
// wanted from remote tracking. It validates First through Last like the
// SEDP path, ignores replayed heartbeats by Count, and never regresses the
// Last bound. Pure ACKs set Final and NACKs clear it through the queued
// send, mirroring SEDP. Liveliness-flag heartbeats renew the manual lease.
// ACK sends queue through the per-backend worker so demux never blocks.
func (b *Backend) ackUserHeartbeat(
	header rtps.Header,
	beat rtps.Heartbeat,
	flags uint8,
) {
	if !isUserWriterEntity(beat.WriterID) {
		return
	}

	if flags&rtps.HeartbeatFlagLiveliness != 0 {
		var remote WriterGUID
		copy(remote[:12], header.Prefix[:])
		copy(remote[12:16], beat.WriterID[:])
		b.mu.RLock()
		recv := b.receiver
		b.mu.RUnlock()
		if recv != nil {
			recv.AssertParticipant(participantNameForWriter(remote))
		}
	}

	if beat.FirstSequence == 0 {
		b.bumpDemuxError()
		log.Printf("dds: demux user heartbeat range first=%d last=%d", beat.FirstSequence, beat.LastSequence)

		return
	}

	if beat.LastSequence < beat.FirstSequence {
		if beat.FirstSequence == beat.LastSequence+1 {
			return
		}

		b.bumpDemuxError()
		log.Printf("dds: demux user heartbeat range first=%d last=%d", beat.FirstSequence, beat.LastSequence)

		return
	}

	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()

	if local == nil {
		return
	}

	var remote WriterGUID
	copy(remote[:12], header.Prefix[:])
	copy(remote[12:16], beat.WriterID[:])

	b.mu.Lock()
	tracker, evicted, haveEvicted := b.heartbeatTrackerFor(remote)
	replay := heartbeatIsReplay(beat, tracker)
	if !replay {
		recordHeartbeatBound(beat, tracker)
	}
	b.mu.Unlock()

	if haveEvicted {
		log.Printf("dds: remote track table full evict guid=%x", evicted)
	}

	if replay {
		return
	}

	b.sendSelectiveHeartbeatAck(remote, beat)
}

// selectiveBitmapForHeartbeat snapshots contiguity and builds a selective bitmap.
//
// It copies contiguity plus the out-of-order set under RLock so bitmap work
// never holds the backend lock. A missing tracker requests the full range
// through a nil tracker snapshot.
func (b *Backend) selectiveBitmapForHeartbeat(remote WriterGUID, base, last uint64) ([]uint32, uint32) {
	b.mu.RLock()
	trackerSnap, seen := b.remoteTrack[remote]
	var contig uint64
	var seenCopy map[uint64]struct{}
	if seen && trackerSnap != nil {
		contig = trackerSnap.contig
		if len(trackerSnap.seen) != 0 {
			seenCopy = make(map[uint64]struct{}, len(trackerSnap.seen))
			for s := range trackerSnap.seen {
				seenCopy[s] = struct{}{}
			}
		}
	}
	b.mu.RUnlock()

	snap := &remoteTracker{contig: contig, seen: seenCopy}
	return selectiveNackBitmap(last-base+1, base, snap)
}

// sendSelectiveHeartbeatAck computes the NACK base and sends a selective receipt.
//
// It returns early on zero base. A caught-up heartbeat stays base-only.
// Queueing failures from a closed backend stay silent for teardown; other
// failures count a demux error loudly.
func (b *Backend) sendSelectiveHeartbeatAck(remote WriterGUID, beat rtps.Heartbeat) {
	base := max(
		b.remoteBase(remote, beat.FirstSequence),
		beat.FirstSequence,
	)

	if base == 0 {
		return
	}

	// Bitmap only missing sequences: full-range requests resend already
	// received out-of-order samples as duplicates that fill the demux queue
	// and never advance contiguity. Selective bits request repairs that
	// converge. A caught-up heartbeat (Last below base) stays base-only.
	var bitmap []uint32
	var numBits uint32
	if beat.LastSequence >= base {
		bitmap, numBits = b.selectiveBitmapForHeartbeat(remote, base, beat.LastSequence)
	}

	err := b.queueUserAck(remote, b.readerEntityForWriter(remote), base, numBits, bitmap)
	if err != nil {
		if errors.Is(err, dataplane.ErrBackendClosed) {
			return
		}

		b.bumpDemuxError()
		if errors.Is(err, ErrRepairBackpressure) {
			sampleDropLog("dds: demux ack queue: %v", err)
			return
		}
		log.Printf("dds: demux ack queue: %v", err)
	}
}

// promptNackCountForTest returns prompt attempts for a remote writer.
func promptNackCountForTest(b *Backend, guid WriterGUID) int {
	promptNackMu.Lock()
	defer promptNackMu.Unlock()

	return promptNackCounts[promptNackKey{backend: b, guid: guid}]
}

// resetPromptNackForTest clears prompt attempts for a remote writer.
func resetPromptNackForTest(b *Backend, guid WriterGUID) {
	promptNackMu.Lock()
	defer promptNackMu.Unlock()

	delete(promptNackCounts, promptNackKey{backend: b, guid: guid})
}

// tryClaimPromptNack claims one prompt attempt when under cap.
func (b *Backend) tryClaimPromptNack(guid WriterGUID) bool {
	promptNackMu.Lock()
	defer promptNackMu.Unlock()

	key := promptNackKey{backend: b, guid: guid}
	if promptNackCounts[key] >= userPromptNackMaxAttempts {
		return false
	}

	promptNackCounts[key]++

	return true
}

// promptNackBase bounds a prompt request to the retention window.
func promptNackBase(seq uint64) uint64 {
	if seq <= FirstSequenceNumber {
		return FirstSequenceNumber
	}

	if seq > FirstSequenceNumber+userHistoryDepth {
		return seq - userHistoryDepth
	}

	return FirstSequenceNumber
}

// sendPromptNack queues one best effort ACKNACK for an initial gap.
//
// It routes through the per-backend worker so demux never blocks on the
// socket. Backpressure counts loudly via ErrRepairBackpressure; a missing
// route stays best-effort quiet. Other queue failures also count a demux error.
func (b *Backend) sendPromptNack(
	remote WriterGUID,
	base uint64,
) {
	if base == 0 {
		return
	}

	err := b.queueUserAck(remote, b.readerEntityForWriter(remote), base, 0, nil)
	if err != nil {
		if errors.Is(err, ErrDataPathNotWired) || errors.Is(err, dataplane.ErrBackendClosed) || errors.Is(err, ErrNoRoute) {
			return
		}
		if errors.Is(err, ErrRepairBackpressure) {
			b.bumpDemuxError()
			sampleDropLog("dds: demux prompt ack queue full: %v", err)
			return
		}

		b.bumpDemuxError()
		log.Printf("dds: demux prompt ack queue: %v", err)
	}
}

// maybePromptNackOnData emits a bounded prompt NACK when the first DATA seq
// for an unseen writer is beyond first, which means 1 through N minus 1 were
// missed. Seen writers return without send so steady state stays on the
// heartbeat cycle and cannot storm. Capped claims bound retries while the
// repair window bounds per NACK work. Failures only bump demux errors so the
// data path never blocks on repair and lost counting stays in Take.
func (b *Backend) maybePromptNackOnData(
	remote WriterGUID,
	seq uint64,
) {
	if seq <= FirstSequenceNumber {
		return
	}

	var entity rtps.EntityID
	copy(entity[:], remote[12:16])
	if !isUserWriterEntity(entity) {
		return
	}

	b.mu.RLock()
	_, seen := b.remoteTrack[remote]
	b.mu.RUnlock()

	if seen {
		return
	}

	claimed := b.tryClaimPromptNack(remote)
	if !claimed {
		return
	}

	b.sendPromptNack(remote, promptNackBase(seq))
}

// handleUserAck routes one ACKNACK for a user writer to repair, not to dataCh.
//
// The caller decodes once via decodeUserAckNack and shares the result so
// the sub is not decoded twice. Duplicate Counts per reader skip quietly
// as replays. Teardown races skip quietly: a close
// between demux and queue is not a fault.
func (b *Backend) handleUserAck(
	ctx context.Context,
	header rtps.Header,
	req ackRequest,
) {
	var reader WriterGUID
	copy(reader[:12], header.Prefix[:])
	copy(reader[12:16], req.reader[:])
	if shouldRtps1SkipAck(b, reader, req.writer, req.count) {
		return
	}
	err := b.repairFromAck(ctx, req.writer, req.base)
	if err != nil {
		if b.isClosed() {
			return
		}
		b.bumpDemuxError()
		if errors.Is(err, ErrRepairBackpressure) {
			sampleDropLog("dds: demux repair: %v", err)
			return
		}
		log.Printf("dds: demux repair: %v", err)
	}
}

// handleUserNackFragRaw decodes one NACKFRAG submessage and routes it to
// fragment repair, reporting whether the submessage was user control.
// Malformed bodies count loudly; a non-user writer returns false so the
// submessage can fall through to the DATA path like other non-user
// control. Duplicate Counts per reader skip quietly as replays, mirroring
// handleUserAck.
func (b *Backend) handleUserNackFragRaw(header rtps.Header, sub rtps.RawSubmessage) bool {
	rawReq, err := decodeUserNackFrag(
		sub.Body,
		sub.Flags,
	)
	if err != nil {
		b.bumpDemuxError()
		log.Printf(
			"dds: demux nackfrag decode: %v",
			err,
		)

		return true
	}

	if !isUserWriterEntity(rawReq.writer) {
		return false
	}

	var reader WriterGUID
	copy(reader[:12], header.Prefix[:])
	copy(reader[12:16], rawReq.reader[:])
	if !b.knownRemoteReaderAllowed(reader) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux nackfrag unknown reader dropped guid=%x", reader)

		return true
	}
	if shouldRtps1SkipNackFrag(b, reader, rawReq.writer, rawReq.count) {
		return true
	}

	b.handleUserNackFrag(rawReq)

	return true
}

// fragNackArrivals counts received NACKFRAG requests for sampled logging so
// steady-state repair stays quiet while a stuck seq still shows up.
var fragNackArrivals atomic.Uint64

// fragRepairServed counts served fragment repairs for sampled logging,
// on a separate counter so arrivals and serves sample independently.
var fragRepairServed atomic.Uint64

// handleUserNackFrag routes one NACKFRAG for a user writer to fragment
// repair, not to dataCh. Empty requests are a silent no-op like an
// ACKNACK base 0. Teardown races skip quietly like handleUserAck.
func (b *Backend) handleUserNackFrag(
	req nackFragRequest,
) {
	if len(req.fragNums) == 0 {
		return
	}
	n := fragNackArrivals.Add(1)
	if n%64 == 1 {
		log.Printf("dds: demux nackfrag seq=%d frags=%d (sample %d)", req.seq, len(req.fragNums), n)
	}
	err := b.queueFragRepair(req.writer, req.seq, req.fragNums)
	if err != nil {
		if b.isClosed() {
			return
		}
		b.bumpDemuxError()
		if errors.Is(err, ErrRepairBackpressure) {
			sampleDropLog("dds: demux frag repair: %v", err)
			return
		}
		log.Printf("dds: demux frag repair: %v", err)
	}
}

// handleUserHeartbeat routes one HEARTBEAT for a user writer to ACK, not to dataCh.
//
// The caller decodes once via DecodeHeartbeat and shares the result so the
// sub is not decoded twice. Flags carry the liveliness bit for lease renewal.
func (b *Backend) handleUserHeartbeat(
	header rtps.Header,
	beat rtps.Heartbeat,
	flags uint8,
) {
	b.ackUserHeartbeat(header, beat, flags)
}

// handleUserGapRaw decodes one GAP submessage and routes it to skip,
// reporting whether the submessage was user control. It mirrors the
// NACKFRAG case: malformed bodies count loudly, a non-user writer
// returns false.
func (b *Backend) handleUserGapRaw(header rtps.Header, sub rtps.RawSubmessage) bool {
	var drops rtps.Counter

	gap, err := rtps.DecodeGap(
		sub.Body,
		sub.Flags,
		&drops,
	)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux user gap decode: %v", err)

		return true
	}

	if !isUserWriterEntity(gap.WriterID) {
		return false
	}

	var gapGUID WriterGUID
	copy(gapGUID[:12], header.Prefix[:])
	copy(gapGUID[12:16], gap.WriterID[:])
	if !b.unknownWriterAllowed(gapGUID) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux gap unknown writer dropped guid=%x", gapGUID)

		return true
	}
	if !b.partitionAllowsDelivery(gapGUID) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux gap partition mismatch dropped guid=%x", gapGUID)

		return true
	}

	b.handleUserGap(header, gap)

	return true
}

// handleUserGap routes one GAP for a user writer to skip, not to dataCh.
// The full gap list applies in order so every contiguous run advances
// contiguity.
//
// The caller decodes once via DecodeGap and shares the result so the sub
// is not decoded twice.
func (b *Backend) handleUserGap(
	header rtps.Header,
	gap rtps.Gap,
) {
	if !isUserWriterEntity(gap.WriterID) {
		return
	}

	var remote WriterGUID
	copy(remote[:12], header.Prefix[:])
	copy(remote[12:16], gap.WriterID[:])

	b.applyRemoteGaps(remote, gap.SkippedSequences())
}

// dropSelfUserControl reports whether one user control submessage is our
// own multicast loopback. Self-sent control drops like self DATA:
// answering our own heartbeats with ACKs and our own ACKs with repairs
// is a self-storm with no peer. It never panics.
func (b *Backend) dropSelfUserControl(header rtps.Header) bool {
	b.mu.RLock()
	local := b.local
	b.mu.RUnlock()
	if local == nil || attributionPrefixForDispatch(header) != local.GUID().Prefix {
		return false
	}
	b.bumpDemuxError()
	sampleDropLog("dds: demux self user control loopback dropped")
	return true
}

// isUserControlID reports whether id names a user reliability control.
//
// DATA and unknown ids return false so the sender gate in
// handleUserControl never swallows the DATA path it precedes.
func isUserControlID(id byte) bool {
	switch id {
	case rtps.SubmessageAckNack, rtps.SubmessageNackFrag, rtps.SubmessageHeartbeat, rtps.SubmessageGap, rtps.SubmessageDataFrag:
		return true
	default:
		return false
	}
}

// handleUserAckSub decodes and gates one ACKNACK submessage.
//
// The confirmed-remote-reader gate applies because ACKNACK names a
// remote reader plus the local writer; sender authentication already
// ran in handleUserControl.
func (b *Backend) handleUserAckSub(ctx context.Context, header rtps.Header, sub rtps.RawSubmessage) bool {
	rawReq, err := decodeUserAckNack(sub.Body, sub.Flags)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux ack decode: %v", err)

		return true
	}

	if !isUserWriterEntity(rawReq.writer) {
		return false
	}

	var readerGUID WriterGUID
	copy(readerGUID[:12], header.Prefix[:])
	copy(readerGUID[12:16], rawReq.reader[:])
	if !b.knownRemoteReaderAllowed(readerGUID) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux ack unknown reader dropped guid=%x", readerGUID)

		return true
	}

	b.handleUserAck(ctx, header, rawReq)

	return true
}

// handleUserHeartbeatSub decodes and gates one HEARTBEAT submessage.
//
// The unknown-writer and partition gates apply to the remote writer
// named by the heartbeat, mirroring plain DATA.
func (b *Backend) handleUserHeartbeatSub(header rtps.Header, sub rtps.RawSubmessage) bool {
	var drops rtps.Counter

	beat, err := rtps.DecodeHeartbeat(sub.Body, sub.Flags, &drops)
	if err != nil {
		b.bumpDemuxError()
		log.Printf("dds: demux user heartbeat decode: %v", err)

		return true
	}

	if !isUserWriterEntity(beat.WriterID) {
		return false
	}

	var beatGUID WriterGUID
	copy(beatGUID[:12], header.Prefix[:])
	copy(beatGUID[12:16], beat.WriterID[:])
	if !b.unknownWriterAllowed(beatGUID) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux heartbeat unknown writer dropped guid=%x", beatGUID)

		return true
	}
	if !b.partitionAllowsDelivery(beatGUID) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux heartbeat partition mismatch dropped guid=%x", beatGUID)

		return true
	}

	b.handleUserHeartbeat(header, beat, sub.Flags)

	return true
}

// handleUserControl processes user control subs before DATA queueing. It handles ACKNACK with repair,
// NACKFRAG with fragment repair, HEARTBEAT with ACK, GAP with skip, and
// DATA_FRAG with reassembly to dataCh. It returns true when sub
// was user control and must not reach dataCh through the DATA path. Malformed
// control submessages count a demux error loudly instead of skipping silently.
// Each sub decodes once and the result is shared with the handler so the
// same bytes are not decoded twice.
//
// Sender authentication gates every recognized control kind before any
// repair or tracking side effect, mirroring the plain DATA gate: in
// secured mode an unauthenticated participant cannot trigger repairs,
// ACKs, or gap advances. HEARTBEAT and GAP additionally pass the
// unknown-writer and partition gates for their remote writer, and
// ACKNACK/NACKFRAG pass the confirmed-remote-reader gate, because
// those subs name a remote reader plus the local writer instead.
func (b *Backend) handleUserControl(
	ctx context.Context,
	header rtps.Header,
	sub rtps.RawSubmessage,
	dataCh chan dataItem,
) bool {
	if b.dropSelfUserControl(header) {
		return true
	}
	if isUserControlID(sub.ID) && !b.authenticateSender(header) {
		b.bumpDemuxError()
		sampleDropLog("dds: demux unauthenticated user control dropped %#02x", sub.ID)

		return true
	}
	switch sub.ID {
	case rtps.SubmessageAckNack:
		return b.handleUserAckSub(ctx, header, sub)
	case rtps.SubmessageNackFrag:
		return b.handleUserNackFragRaw(header, sub)
	case rtps.SubmessageHeartbeat:
		return b.handleUserHeartbeatSub(header, sub)
	case rtps.SubmessageGap:
		return b.handleUserGapRaw(header, sub)
	case rtps.SubmessageDataFrag:
		return b.handleDataFrag(ctx, header, sub, dataCh)
	default:
		return false
	}
}
