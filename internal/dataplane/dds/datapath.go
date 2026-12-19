// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/core"
	"github.com/podomy/concord/internal/dataplane/types"
)

// Data path for first contact over loopback bootstrap.
//
// Scope is loopback unicast with DiscoveryRangeLocalhost semantics: SPDP
// advertises the LAN address and binds wildcard, but DATA and SEDP fanout
// send to discovered unicast ports via loopback. The path is best effort
// with minimal repair: Take gaps count as lost, ACKNACK repairs from
// repairHistory, GAP skips without lost, and DATA_FRAG reassembles with
// bounds in frag.go with best effort fallback for incomplete samples.
// Payloads are generic bytes with no IDL codegen: the type
// name travels as an opaque string and the payload is never deserialized
// here. There is no cgo and no import of internal/dataplane/core.
//
// Wire framing is one Publish to one DATA frame in v1. A DATA frame carries
// a 16 byte writer GUID plus a uint64 sequence in little endian plus three
// uint32 little endian lengths plus DDS topic bytes plus IDL type bytes
// plus XCDR1 envelope bytes from types.MarshalMessage in little endian.
// The envelope header is validated plus length checked before parsing via
// types.UnmarshalMessage. Truncated input counts a drop and never panics.
//
// Ownership follows transports copy once. Publish copies the caller payload
// into a fresh envelope and frame, so the caller must not mutate after
// Publish returns but may reuse the slice immediately. The Writer sink must
// copy when it retains beyond the call. Take copies user bytes out and
// returns uniquely owned slices. Take never retains the input frame.
//
// Sequence numbers start at FirstSequenceNumber per writer GUID. The first
// sequence on a fresh Publisher is 1. The receiver accepts the first sample
// from each GUID with no lost count, counts later gaps as lost, and drops
// duplicates with a drop counter.
//
// RTPS bridging embeds one DATA v1 frame verbatim as the payload of one
// RTPS DATA submessage. Layering is datapath frame (GUID plus sequence
// plus lengths plus envelope) inside RTPS DATA payload inside RTPS
// message. MarshalRTPSPayload validates a frame with the same length
// checks as Take and returns an owned copy ready to embed as an RTPS
// DATA payload. ParseRTPSPayload validates a received RTPS DATA payload
// the same way and returns an owned copy ready for Take. FrameSink and
// FrameSource are minimal RTPS adapters that carry the writer GUID
// alongside the payload without importing the rtps package, so the rtps
// layer stays decoupled. PublishTo and TakeFrom reuse the exact Publish
// and Take encoding, ordering, and ownership rules and only swap the
// transport hook. Existing Publish and Take behavior is unchanged.

// FirstSequenceNumber is the first DATA sequence per writer GUID.
//
// A fresh Publisher emits 1 first, then 2, and so on. Zero is never emitted
// and is rejected on receive as invalid.
const FirstSequenceNumber uint64 = 1

// frameFixedSize is GUID plus sequence plus three lengths.
//
// Layout is 16 byte GUID plus 8 byte sequence plus 4 byte topic length plus
// 4 byte type length plus 4 byte user length, all lengths little endian.
// The GUID is opaque and never swapped. Lengths are byte counts with no NUL.
const frameFixedSize = 36

// guidSize is the 16 byte DDS writer GUID width.
//
// This 16 byte participant GUID is distinct from the 8 byte service GUID in
// types.ServiceGUIDSize. The two must not be mixed.
const guidSize = 16

// seqSize is the 8 byte sequence number width on the DATA frame.
const seqSize = 8

// lenSize is the 4 byte width of each length prefix on the DATA frame.
const lenSize = 4

// maxTopicLen caps one DDS topic name on the DATA frame.
//
// The cap keeps worst case allocation small when a corrupt prefix claims a
// huge length. ROS topic names in v1 stay far below this bound.
const maxTopicLen = 1024

// maxTypeLen caps one IDL type name on the DATA frame.
//
// Type names are capped at 255 chars by the type system. The 1024 bound
// leaves headroom while still bounding corrupt prefixes.
const maxTypeLen = 1024

// maxPayloadLen caps one user payload on the DATA frame.
//
// The 32 MiB bound matches the shared DDS RTPS sample cap used to bound one
// sample on the wire in internal/types, so a corrupt user length cannot
// force more than 32 MiB.
const maxPayloadLen = 32 << 20

// takeDebugOnce caches the CONCORD_TAKE_DEBUG lookup once.
var takeDebugOnce sync.Once

// takeDebugEnabled caches whether take debug logging is on.
var takeDebugEnabled bool

// takeDebug reports whether take debug logging is enabled.
//
// It reads CONCORD_TAKE_DEBUG once process wide so the take hot path pays no
// per-sample getenv cost.
func takeDebug() bool {
	takeDebugOnce.Do(func() {
		takeDebugEnabled = os.Getenv("CONCORD_TAKE_DEBUG") != ""
	})

	return takeDebugEnabled
}

// ErrTruncated reports a truncated DATA frame or envelope.
var ErrTruncated = errors.New("dds: truncated frame")

// ErrInvalidFrame reports a malformed DATA frame.
var ErrInvalidFrame = errors.New("dds: invalid frame")

// ErrStaleSequence reports a duplicate or reordered sample dropped under best effort.
var ErrStaleSequence = errors.New("dds: stale sequence")

// WriterGUID is the 16 byte DDS writer GUID for one DATA publisher.
//
// Bytes are opaque and never byte swapped. This 16 byte participant GUID is
// distinct from the 8 byte service GUID used in service envelopes.
type WriterGUID [16]byte

// Writer is a byte sink for encoded DATA frames.
//
// The backend wires this later to the live transport. WriteFrame must not
// retain the frame beyond the call without copying, per copy once alignment
// with dataplane.Backend. Implementations must be safe for concurrent use.
type Writer interface {
	// WriteFrame accepts one encoded DATA frame.
	WriteFrame(frame []byte) error
}

// FrameSink accepts one RTPS DATA payload alongside its writer GUID.
//
// The payload is one DATA v1 frame validated by MarshalRTPSPayload, ready
// to embed verbatim as an RTPS DATA submessage payload. The guid duplicates
// the GUID already stored inside the frame so the RTPS layer can route
// without parsing the payload. WriteFrame must not retain payload beyond
// the call without copying, matching the Writer copy once rule.
// Implementations must be safe for concurrent use.
type FrameSink interface {
	// WriteFrame accepts one RTPS payload for the given writer GUID.
	// It honors ctx cancellation and returns ctx.Err when ctx ends first.
	WriteFrame(ctx context.Context, guid WriterGUID, payload []byte) error
}

// FragSink emits ordered fragments for one large RTPS payload.
//
// Each call carries one fragment of the sample named by seq. fragNum is one
// based in emission order 1 through total. fragmentSize is the nominal size
// for all but the last fragment, sampleSize is the full reassembled size,
// and data holds exactly the fragment octets. The seq is the Publisher
// sample sequence for the fragmented sample. Implementations must preserve
// emission order on the wire and must copy data when retaining beyond the
// call. Implementations must be safe for concurrent use.
type FragSink interface {
	// WriteFrag accepts one fragment for the given writer GUID and seq.
	// It honors ctx cancellation and returns ctx.Err when ctx ends first.
	WriteFrag(ctx context.Context, guid WriterGUID, seq uint64, fragNum, total uint32, fragmentSize uint16, sampleSize uint32, data []byte) error
}

// FrameSource supplies one RTPS DATA payload alongside its writer GUID.
//
// The returned payload must be one DATA v1 frame ready for
// ParseRTPSPayload, with guid matching the GUID stored inside the frame.
// The sequence is the RTPS DATA submessage number, zero when the queue
// predates sequence tracking; plain vendor takes need it for gap NACKs
// while framed takes ignore it in favor of the frame header.
// The returned payload is newly owned by the caller; the source must not
// retain or mutate it after return, and the caller must not mutate it
// after TakeFrom returns without copying. Implementations must be safe
// for concurrent use.
type FrameSource interface {
	// ReadFrame returns the next RTPS payload for its writer GUID.
	// It blocks until a frame arrives or ctx ends and returns ctx.Err
	// on cancellation.
	ReadFrame(ctx context.Context) (guid WriterGUID, seq uint64, payload []byte, err error)
}

// Publisher emits one DATA frame per Publish with a per GUID sequence.
//
// The zero value is not usable. Use NewPublisher. Publisher is safe for
// concurrent use. Publishes serialize on an internal mutex so sequence
// order matches Publish call order. The mutex must not be copied after
// first use; getters self-lock with RLock while publishes hold Lock.
type Publisher struct {
	mu   sync.RWMutex
	guid WriterGUID
	next uint64
	sink Writer
}

// NewPublisher returns a Publisher starting at FirstSequenceNumber.
//
// It reports an error when sink is nil. The GUID is stored by value and the
// sink is retained without copying. The first Publish emits sequence 1.
func NewPublisher(guid WriterGUID, sink Writer) (*Publisher, error) {
	if sink == nil {
		return nil, fmt.Errorf("dds: new publisher nil sink: %w", ErrInvalidFrame)
	}

	return &Publisher{guid: guid, next: FirstSequenceNumber, sink: sink}, nil
}

// GUID returns the writer GUID for this publisher.
//
// It self-locks with RLock and is safe for concurrent use.
func (p *Publisher) GUID() WriterGUID {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.guid
}

// NextSequence returns the sequence the next Publish will emit.
//
// It self-locks with RLock and is safe for concurrent use.
func (p *Publisher) NextSequence() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.next
}

// setGUID moves the publisher to a new writer GUID.
//
// It self-locks with Lock and is safe for concurrent use. It is used to
// align the static publisher with the SEDP announced writer so DATA
// entities match the announcement. Callers must ensure sequence
// continuity: reusing one writer per topic keeps the counter monotonic.
func (p *Publisher) setGUID(guid WriterGUID) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.guid = guid
}

// encodeNextFrame builds one DATA frame for msg with the given guid and seq.
//
// It maps the ROS topic via TopicName, checks the payload cap, wraps the
// payload with an envelope via types.MarshalMessage, and encodes the
// frame. It shares validation and wire framing used by Publish and
// PublishTo so both paths emit identical bytes. Sequence zero and over
// cap lengths report ErrInvalidFrame. The op names the caller for error
// prefixes, either publish or publish to, so error strings stay distinct.
func encodeNextFrame(guid WriterGUID, seq uint64, msg dataplane.OutgoingMessage, op string) ([]byte, error) {
	ddsTopic, userLen, envelope, err := preparePublishPayload(msg, op)
	if err != nil {
		return nil, err
	}

	frame, err := encodeFrame(guid, seq, ddsTopic, msg.TypeName, userLen, envelope)
	if err != nil {
		return nil, fmt.Errorf("dds: %s encode seq %d: %w", op, seq, err)
	}

	return frame, nil
}

// preparePublishPayload validates one outgoing message for framing.
//
// It shares topic mapping, payload cap checks, and envelope wrapping used
// by Publish and PublishTo. The returned user length and envelope are
// ready for encodeFrame. The op names the caller for error prefixes.
func preparePublishPayload(msg dataplane.OutgoingMessage, op string) (string, uint32, []byte, error) {
	ddsTopic, err := TopicName(msg.TopicName, false)
	if err != nil {
		return "", 0, nil, fmt.Errorf("dds: %s topic %q: %w", op, msg.TopicName, err)
	}

	if len(msg.Payload) > maxPayloadLen {
		return "", 0, nil, fmt.Errorf(
			"dds: %s payload length %d above cap %d: %w",
			op,
			len(msg.Payload),
			maxPayloadLen,
			ErrInvalidFrame,
		)
	}

	userLen := uint32(len(msg.Payload)) //nolint:gosec // G115: length checked against maxPayloadLen above

	envelope := types.MarshalMessage(msg.Payload, true)

	return ddsTopic, userLen, envelope, nil
}

// Publish encodes one message into one DATA frame and emits it.
//
// It maps the ROS topic via TopicName with standard conventions, wraps the
// raw payload with a little endian envelope via types.MarshalMessage, and
// writes one DATA frame to the sink. The payload is generic bytes and is
// never deserialized. Nil payload means an empty sample and still emits a
// dummy byte on the wire per the envelope rule.
//
// Ownership is copy once. Publish copies the payload into fresh envelope
// and frame storage before WriteFrame returns, so the caller must not mutate
// msg.Payload after Publish returns but may reuse it immediately. The sink
// must copy when it retains beyond the call.
//
// Sequence starts at FirstSequenceNumber per writer GUID. The counter
// advances only on successful write, so a failed Publish may be retried with
// the same sequence. Sequence zero is never emitted. Overflow past the
// maximum uint64 reports ErrInvalidFrame instead of wrapping.
func (p *Publisher) Publish(msg dataplane.OutgoingMessage) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.next == 0 {
		return fmt.Errorf("dds: publish sequence overflow: %w", ErrInvalidFrame)
	}

	seq := p.next

	frame, err := encodeNextFrame(p.guid, seq, msg, "publish")
	if err != nil {
		return err
	}

	err = p.sink.WriteFrame(frame)
	if err != nil {
		return fmt.Errorf("dds: publish write seq %d: %w", seq, err)
	}

	p.next++

	return nil
}

// PublishTo encodes one message into one DATA frame and emits it through a FrameSink.
//
// It reuses the exact Publish encoding, sequence, and ownership rules and
// only swaps the transport hook from Writer to FrameSink. The frame is
// validated with MarshalRTPSPayload and passed as an owned RTPS DATA
// payload alongside the publisher GUID, so the RTPS layer can embed it
// without parsing. The sink must copy when it retains beyond the call.
// The counter advances only on successful write, matching Publish. A nil
// sink reports ErrInvalidFrame. Context cancellation reports ctx.Err.
//
// Large payloads above the single DATA limit fragment into ordered pieces
// using the frag bounds in frag.go. Small payloads use one WriteFrame.
// Large payloads require the sink to also implement FragSink and emit one
// WriteFrag per fragment in order 1 through total with the same seq. The
// counter advances only after all fragments succeed, so a failed publish
// may be retried with the same sequence. Samples above maxPayloadLen or
// with fragment totals above fragMaxCount report an error without advancing.
func (p *Publisher) PublishTo(ctx context.Context, s FrameSink, msg dataplane.OutgoingMessage) error {
	if s == nil {
		return fmt.Errorf("dds: publish to nil sink: %w", ErrInvalidFrame)
	}

	err := ctx.Err()
	if err != nil {
		return err //nolint:wrapcheck // ctx error passes through unchanged
	}

	p.mu.Lock()
	if p.next == 0 {
		p.mu.Unlock()

		return fmt.Errorf("dds: publish to sequence overflow: %w", ErrInvalidFrame)
	}

	seq := p.next
	guid := p.guid
	if seq == ^uint64(0) {
		p.next = 0
	} else {
		p.next = seq + 1
	}
	p.mu.Unlock()

	frame, err := encodeNextFrame(guid, seq, msg, "publish to")
	if err != nil {
		p.rollbackPublishTo(seq)

		return err
	}

	payload, err := MarshalRTPSPayload(frame)
	if err != nil {
		p.rollbackPublishTo(seq)

		return fmt.Errorf("dds: publish to validate seq %d: %w", seq, err)
	}

	if !fragNeedsSplit(uint32(len(payload))) { //nolint:gosec // G115: length checked against maxPayloadLen in preparePublishPayload
		err = s.WriteFrame(ctx, guid, payload)
		if err != nil {
			p.rollbackPublishTo(seq)

			return fmt.Errorf("dds: publish to write seq %d: %w", seq, err)
		}

		return nil
	}

	err = p.publishFrags(ctx, s, guid, seq, payload)
	if err != nil {
		p.rollbackPublishTo(seq)

		return err
	}

	return nil
}

// rollbackPublishTo releases one claimed sequence after a failed PublishTo.
//
// It restores next only when no other publish has advanced past the failed
// seq, so a failed PublishTo may be retried with the same sequence and the
// only-on-success contract holds for the single-flight case.
func (p *Publisher) rollbackPublishTo(seq uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if seq == ^uint64(0) {
		if p.next == 0 {
			p.next = seq
		}

		return
	}

	if p.next == seq+1 {
		p.next = seq
	}
}

// publishFrags emits one large payload as ordered fragments.
//
// The caller must have claimed seq and must have validated payload. It
// requires the sink to implement FragSink, splits payload with planFragSend,
// and emits fragments 1 through total in order with the same seq. A missing
// FragSink or a bounds failure reports an error. The caller advances the
// sequence only after all fragments succeed.
func (p *Publisher) publishFrags(ctx context.Context, s FrameSink, guid WriterGUID, seq uint64, payload []byte) error {
	fragSink, ok := s.(FragSink)
	if !ok {
		return fmt.Errorf("dds: publish to payload %d above single %d without fragment sink: %w", len(payload), fragSingleMax, ErrInvalidFrame)
	}

	sampleSize := uint32(len(payload)) //nolint:gosec // G115: length checked against maxPayloadLen in preparePublishPayload

	fragmentSize, total, err := planFragSend(sampleSize)
	if err != nil {
		return fmt.Errorf("dds: publish to fragment seq %d: %w", seq, err)
	}

	for fragNum := uint32(1); fragNum <= total; fragNum++ {
		err = ctx.Err()
		if err != nil {
			return err //nolint:wrapcheck // ctx error passes through unchanged
		}

		fragData := fragSlice(payload, fragNum, total, fragmentSize)

		err = fragSink.WriteFrag(ctx, guid, seq, fragNum, total, fragmentSize, sampleSize, fragData)
		if err != nil {
			return fmt.Errorf("dds: publish to fragment seq %d frag %d of %d: %w", seq, fragNum, total, err)
		}
	}

	return nil
}

// deliveredCap bounds one writer's delivered set. Redeliveries arrive
// within a few thousand seqs of the original; older duplicates are
// pathological, and the set must stay bounded under writer churn.
const deliveredCap = 8192

// DataReceiver accepts DATA frames in best effort order and strips the envelope.
//
// The zero value is not usable. Use NewDataReceiver. DataReceiver is safe for
// concurrent use. Take gaps count missing samples as lost; late repairs of
// skipped samples deliver and un-count the loss, while true redeliveries
// still drop with ErrStaleSequence. GAP via ApplyGap
// skips without lost and ACKNACK repair arrives as duplicate DATA through the
// demux. The mutex must not be copied after first use; counters self-lock with
// RLock while takes hold Lock for drops and ordering.
type DataReceiver struct {
	mu    sync.RWMutex
	last  map[WriterGUID]uint64
	lost  uint64
	drops uint64
	// delivered tracks per-writer delivered sequences so a late repair of
	// a skipped sample is delivered instead of dropped as a duplicate.
	// Only true redeliveries report ErrStaleSequence. Each set holds a
	// sliding window of recent seqs; older duplicates are pathological.
	delivered map[WriterGUID]map[uint64]struct{}
	sedp      *SEDPIndex
	// now supplies FirstSeen times for provisional endpoints, tracker start
	// times, and take-path evaluation. It defaults to time.Now and tests may
	// replace it with a fake clock. Wall-clock stays intentional for pacing
	// timers elsewhere; only provisional expiry, FirstSeen, liveliness and
	// deadline evaluation use this source.
	now func() time.Time
	// provisional holds opportunistic endpoints for unknown writers.
	//
	// Each entry is tagged Provisional true with its FirstSeen time. It never
	// overwrites a confirmed SEDP record: lookups always check SEDP remotes
	// first, so a confirmed record takes precedence immediately. Promotion is
	// owned by the sedp agent via SEDP upsert clearing Provisional; this map
	// only marks provisional and re-checks SEDP on each sample.
	provisional map[WriterGUID]ProvisionalEndpoint
	// plainNack tracks per-writer plain-path repair state for vendor
	// samples that bypass framed sequencing. Late joins NACK base 1 on
	// first sight past seq 1; later gaps NACK once per advance.
	plainNack map[WriterGUID]*plainNackState
	// nackSender transmits ACKNACKs for plain-path gaps, wired by the
	// backend at join. Nil disables gap NACKs; delivery flows unchanged.
	nackSender func(ctx context.Context, guid WriterGUID, base uint64) error
	// reasonCounts tallies drops by machine readable cause for dashboards.
	reasonCounts map[DropReason]uint64
	// contentFilters holds compiled content filters by ROS topic, set via
	// SetContentFilter and consulted on every take. Absent means unfiltered.
	contentFilters map[string]*contentFilterEntry
	// lively tracks per-writer liveliness plus per-topic deadlines, set via
	// SetLivelinessTracker and SetDeadlineTracker. Absent means untracked:
	// delivery flows exactly as before.
	lively map[WriterGUID]*core.LivelinessTracker
	// writerLively tracks writer-side liveliness for LIVELINESS_LOST
	// accounting, set via SetWriterLivelinessTracker. Absent means no
	// writer-side polling: delivery flows exactly as before and reader
	// expiry drops never count writer loss.
	writerLively map[WriterGUID]*core.LivelinessTracker
	// secureGate closes the provisional fast-path when security is
	// enabled. False keeps tolerance mode: unknown writers install a
	// provisional record and deliver. True fails closed: unknown writers
	// drop until SEDP confirms them. Set via SetSecureProvisionalGate.
	secureGate bool
	// writerRouteKeys scopes retention by partition route key. The stored
	// key comes from PartitionRouteKeyForEndpoint for the writer endpoint;
	// a change evicts per-writer sequence state so retention never leaks
	// across partitions.
	writerRouteKeys map[WriterGUID]string
	// livelyCfg holds per-topic liveliness configs for lazy tracker
	// creation. Writers discovered after subscribe still get tracked on
	// their first take, so enforcement needs no re-subscribe.
	livelyCfg map[string]livelyConfig
	// deadlines holds per-topic requested deadline trackers by ROS topic.
	// Requested and offered sides use separate tracker instances so polling
	// one never moves the other's watermark; see offeredDeadlines.
	deadlines map[string]*core.DeadlineTracker
	// offeredDeadlines holds per-topic writer-side deadline trackers by ROS
	// topic. CheckOfferedDeadline polls here while snapshotTakeHooks plus
	// CheckRequestedDeadline poll deadlines, so the two sides never share
	// state.
	offeredDeadlines map[string]*core.DeadlineTracker
	// lifespans holds per-topic lifespan contracts by ROS topic. Unset
	// means infinite: takes flow byte-identically. Set via
	// SetLifespanForTopic; take paths sweep expired samples fail-closed.
	lifespans map[string]core.Duration
	// sample holds the DDS 1.4 API-surface side channel: sample infos,
	// instances, controls, ownership, filters, statuses, and listeners.
	// Recording only appends; delivery flows exactly as before with or
	// without readers of this state.
	sample *readerState
}

// livelyConfig names the liveliness contract for one subscribed topic.
type livelyConfig struct {
	// kind selects manual versus automatic assertion.
	kind core.LivelinessPolicy
	// lease bounds the assert interval.
	lease core.Duration
}

// DropReason names one counted drop cause for dashboards.
type DropReason string

// Drop reason codes for unknown versus provisional failures.
const (
	// DropReasonUnknownWriter counts drops with no SEDP or provisional record.
	DropReasonUnknownWriter DropReason = "unknown-writer"
	// DropReasonProvisionalDecodeFail counts undecodable provisional samples.
	DropReasonProvisionalDecodeFail DropReason = "provisional-decode-fail"
	// DropReasonDeadlineMissed counts samples dropped past the topic deadline.
	DropReasonDeadlineMissed DropReason = "deadline-missed"
	// DropReasonLivelinessExpired counts samples dropped from expired writers.
	DropReasonLivelinessExpired DropReason = "liveliness-expired"
	// DropReasonNackSendFailed counts gap NACKs that failed to send.
	DropReasonNackSendFailed DropReason = "nack-send-failed"
	// DropReasonPartitionMismatch counts samples dropped with no common partition.
	DropReasonPartitionMismatch DropReason = "partition-mismatch"
)

var (
	// ErrUnknownWriter reports a drop with no SEDP or provisional record.
	ErrUnknownWriter = errors.New("dds: unknown writer")
	// ErrProvisionalDecodeFail reports an undecodable provisional sample.
	ErrProvisionalDecodeFail = errors.New("dds: provisional decode fail")
	// ErrDeadlineMissed reports a sample dropped past the topic deadline.
	ErrDeadlineMissed = errors.New("dds: deadline missed")
	// ErrLivelinessExpired reports a sample dropped from an expired writer.
	ErrLivelinessExpired = errors.New("dds: liveliness expired")
	// ErrPartitionMismatch reports a sample dropped with no common partition.
	ErrPartitionMismatch = errors.New("dds: partition mismatch")
)

// ProvisionalQoS carries DATA inline QoS for one unknown writer sample.
//
// DDSTopic and TypeDDS come from the DATA inline QoS where present. TypeHash
// rides alongside when the peer sends it, else HasHash stays false to mark
// hash-unset. Empty topic or type means the inline QoS was absent.
type ProvisionalQoS struct {
	// DDSTopic is the DDS topic from inline QoS, empty when absent.
	DDSTopic string
	// TypeDDS is the DDS type name from inline QoS, empty when absent.
	TypeDDS string
	// TypeHash is the type hash passthrough, empty when absent.
	TypeHash string
	// HasHash reports whether TypeHash was present.
	HasHash bool
}

// ProvisionalEndpoint is one opportunistic endpoint record for an unknown writer.
//
// It mirrors the shared contract: an endpoint record with a Provisional bool
// plus a FirstSeen time. Promotion clears Provisional through SEDP upsert,
// which lives in sedp.go and is owned by the sedp agent.
type ProvisionalEndpoint struct {
	// GUID is the unknown writer GUID this record was installed for.
	GUID WriterGUID
	// DDSTopic is the DDS topic from inline QoS, empty when absent.
	DDSTopic string
	// TypeDDS is the DDS type name from inline QoS, empty when absent.
	TypeDDS string
	// TypeIDL is the demangled IDL name, empty when TypeDDS is absent.
	TypeIDL string
	// TypeHash is the passthrough hash, empty when hash-unset.
	TypeHash string
	// HashSet reports whether TypeHash was present.
	HashSet bool
	// Provisional is always true for entries in the provisional map.
	Provisional bool
	// FirstSeen is the wall time of the first DATA that installed this record.
	FirstSeen time.Time
}

// qoSFrameSource optionally carries DATA inline QoS per sample.
//
// TakeFrom uses ReadFrame when the source only implements FrameSource. When
// the source also implements this interface, TakeFrom uses ReadFrameWithQoS
// so the provisional install can take topic, type, and hash from the DATA
// inline QoS where present. The backend demux strips inline QoS today, so
// live sources report hasQoS false and provisional installs hash-unset.
type qoSFrameSource interface {
	// ReadFrameWithQoS returns the next payload plus its inline QoS.
	ReadFrameWithQoS(ctx context.Context) (WriterGUID, uint64, []byte, ProvisionalQoS, bool, error)
}

// NewDataReceiver returns an empty DataReceiver with no observed writers.
func NewDataReceiver() *DataReceiver {
	return &DataReceiver{
		last:         make(map[WriterGUID]uint64),
		provisional:  make(map[WriterGUID]ProvisionalEndpoint),
		reasonCounts: make(map[DropReason]uint64),
		now:          time.Now,
		sample:       newReaderState(),
	}
}

// receiverNow returns the provisional clock, defaulting to wall-clock.
//
// It never returns nil so callers stay fake-clock controllable in tests
// while production keeps time.Now without extra branches.
func (r *DataReceiver) receiverNow() func() time.Time {
	if r != nil && r.now != nil {
		return r.now
	}

	return time.Now
}

// SetSEDPIndex installs the SEDP index for plain CDR topic resolution.
//
// It retains the index pointer without copying; the index stays safe for
// concurrent use. A nil index disables generic resolution and leaves the
// String-only fallback. It self-locks with Lock and is safe for concurrent use.
func (r *DataReceiver) SetSEDPIndex(idx *SEDPIndex) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.sedp = idx
}

// remoteForGUID resolves a writer GUID to a remote writer endpoint.
//
// It snapshots remotes once and requires an exact GUID match. The second
// result reports whether a writer was found. A nil index reports false.
// Unknown writers return false so callers count the sample as a drop
// instead of attributing it to another writer on the same participant.
func (r *DataReceiver) remoteForGUID(guid WriterGUID) (SEDPEndpoint, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.remoteForGUIDLocked(guid)
}

// remoteForGUIDLocked resolves a writer GUID without taking r.mu.
//
// The caller must hold r.mu (read or write); use remoteForGUID otherwise.
// Locking here while holding the write lock would deadlock, so take-hook
// paths that already hold it must call this variant.
func (r *DataReceiver) remoteForGUIDLocked(guid WriterGUID) (SEDPEndpoint, bool) {
	idx := r.sedp
	if idx == nil {
		return SEDPEndpoint{}, false
	}

	remotes := idx.RemoteEndpoints()

	var prefix SEDPGUIDPrefix
	copy(prefix[:], guid[:12])

	var entity SEDPEntityID
	copy(entity[:], guid[12:16])

	want := SEDPGUID{Prefix: prefix, Entity: entity}

	for _, ep := range remotes {
		if ep.IsReader {
			continue
		}

		if ep.ID == want {
			return ep, true
		}
	}

	return SEDPEndpoint{}, false
}

// LostCount returns the count of samples declared lost across gaps.
//
// It self-locks with RLock and is safe for concurrent use.
func (r *DataReceiver) LostCount() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.lost
}

// DroppedCount returns the count of dropped frames and envelopes.
//
// It self-locks with RLock and is safe for concurrent use.
func (r *DataReceiver) DroppedCount() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.drops
}

// countDrop records one dropped frame under lock.
func (r *DataReceiver) countDrop() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.drops++
}

// countDropReason records one dropped frame with a machine readable cause.
//
// It increments the total DroppedCount plus the per-reason tally so
// dashboards can tell unknown-writer drops apart from provisional decode
// failures. It self-locks and is safe for concurrent use.
func (r *DataReceiver) countDropReason(reason DropReason) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.drops++

	if r.reasonCounts == nil {
		r.reasonCounts = make(map[DropReason]uint64)
	}

	r.reasonCounts[reason]++
}

// DropReasonCount returns the count of drops for one reason code.
//
// It self-locks with RLock and is safe for concurrent use.
func (r *DataReceiver) DropReasonCount(reason DropReason) uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.reasonCounts[reason]
}

// EvictWriter drops per-writer take state for one removed writer.
//
// It deletes sequence tracking, delivered sets, plain NACK state,
// provisional records, and liveliness trackers so a later writer reusing
// the GUID restarts clean instead of inheriting stale gaps or NACK bases.
// It also forgets the liveliness-changed edge so alive counts never retain
// a removed writer. It self-locks and is safe for concurrent use.
func (r *DataReceiver) EvictWriter(guid WriterGUID) {
	if r == nil {
		return
	}
	var handle [16]byte
	copy(handle[:], guid[:])
	r.mu.Lock()
	delete(r.last, guid)
	delete(r.delivered, guid)
	delete(r.plainNack, guid)
	delete(r.provisional, guid)
	delete(r.lively, guid)
	delete(r.writerLively, guid)
	delete(r.writerRouteKeys, guid)
	r.mu.Unlock()
	r.ForgetWriter(handle)
}

// ProvisionalForGUID returns the provisional record for one writer GUID.
//
// The second result reports whether a provisional was installed. Confirmed
// SEDP records are not returned here: callers must check remoteForGUID
// first so a confirmed record always takes precedence over stale provisional
// fields. It self-locks with RLock and is safe for concurrent use.
func (r *DataReceiver) ProvisionalForGUID(guid WriterGUID) (ProvisionalEndpoint, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.provisionalForGUIDLocked(guid)
}

// provisionalForGUIDLocked reads the provisional map without taking r.mu.
//
// The caller must hold r.mu (read or write); use ProvisionalForGUID
// otherwise, and never the locking variant under a held write lock.
func (r *DataReceiver) provisionalForGUIDLocked(guid WriterGUID) (ProvisionalEndpoint, bool) {
	ep, ok := r.provisional[guid]

	return ep, ok
}

// ensureProvisional installs a provisional record for an unknown writer.
//
// It first re-checks SEDP remotes and does nothing when a confirmed record
// exists, so provisional never overwrites SEDP. When no confirmed record
// exists and no provisional exists yet, it installs one tagged provisional
// with the first-seen time and the inline QoS topic, type, and hash where
// present, else hash-unset. An existing provisional is never overwritten, so
// FirstSeen stays stable and stale fields cannot clobber newer state. It
// returns the stored record and whether a record is present after the call.
// It self-locks and is safe for concurrent use.
// provisionalCap bounds the receiver-local provisional map under writer
// churn. Insert is rare (one per unknown writer) so a lazy scan is cheap.
const provisionalCap = 1024

// evictStaleProvisionalLocked removes unconfirmed placeholders older than
// the SEDP provisional TTL and, if still over cap, the oldest first. The
// TTL matches sedpProvisionalTTL rationale: 3x the SPDP lease gives a
// confirmed announce ample time to promote while stale entries cannot
// linger. Caller must hold r.mu.
func (r *DataReceiver) evictStaleProvisionalLocked(now time.Time) {
	for id, ep := range r.provisional {
		if now.Sub(ep.FirstSeen) >= sedpProvisionalTTL {
			delete(r.provisional, id)
		}
	}

	for len(r.provisional) >= provisionalCap {
		var (
			oldest  WriterGUID
			oldestT time.Time
			first   = true
		)

		for id, ep := range r.provisional {
			if first || ep.FirstSeen.Before(oldestT) {
				oldest, oldestT, first = id, ep.FirstSeen, false
			}
		}

		delete(r.provisional, oldest)
	}
}

// ensureProvisional returns the stored provisional for an unknown writer.
//
// It uses the receiver now-source for FirstSeen and stale sweep so tests
// may inject a fake clock without changing Take or Subscribe signatures.
// Production keeps wall-clock via time.Now. Callers that hold a backend
// clock should set the receiver now-source from that clock at join.
func (r *DataReceiver) ensureProvisional(guid WriterGUID, qos ProvisionalQoS, hasQoS bool) (ProvisionalEndpoint, bool) {
	return r.ensureProvisionalAt(guid, qos, hasQoS, r.receiverNow()())
}

// ensureProvisionalAt installs a provisional record with an explicit now.
//
// It shares the SEDP precedence and never-overwrite rules used by
// ensureProvisional so fake-clock tests pin FirstSeen exactly without
// touching wall-clock.
func (r *DataReceiver) ensureProvisionalAt(guid WriterGUID, qos ProvisionalQoS, hasQoS bool, now time.Time) (ProvisionalEndpoint, bool) {
	_, ok := r.remoteForGUID(guid)
	if ok {
		r.mu.Lock()
		delete(r.provisional, guid)
		r.mu.Unlock()

		return ProvisionalEndpoint{}, false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.provisional == nil {
		r.provisional = make(map[WriterGUID]ProvisionalEndpoint)
	}

	existing, ok := r.provisional[guid]
	if ok {
		return existing, true
	}

	r.evictStaleProvisionalLocked(now)

	ep := ProvisionalEndpoint{
		GUID:        guid,
		Provisional: true,
		FirstSeen:   now,
	}

	if hasQoS {
		ep.DDSTopic = qos.DDSTopic
		ep.TypeDDS = qos.TypeDDS
		ep.TypeHash = qos.TypeHash
		ep.HashSet = qos.HasHash

		if qos.TypeDDS != "" {
			idl, err := DemangleTypeName(qos.TypeDDS)
			if err == nil {
				ep.TypeIDL = idl
			}
		}
	}

	r.provisional[guid] = ep

	return ep, true
}

// decodeCycloneChatter validates a foreign plain CDR String payload for a known writer.
//
// CycloneDDS sends user DATA as raw XCDR directly, not as a Concord DATA
// frame. When Concord frame validation fails, this resolves the writer GUID
// through SEDP remotes, maps the DDS topic with ParseTopicName, demangles
// the DDS type, and checks the payload holds exactly one XCDR1 String with
// no trailing bytes. The returned topic is the mapped ROS topic for that
// writer, such as a per-run topic, and the type is the demangled IDL, never
// a hardcoded /chatter value. The returned payload is an owned copy of the
// input XCDR bytes. It reports false when the writer is unknown, mapping
// fails, the IDL is not String, or the payload is not a valid String. It
// skips Concord sequence tracking. The String-only scope stays here and the
// generic path stays in decodePlainCDR.
func (r *DataReceiver) decodeCycloneChatter(guid WriterGUID, payload []byte) (dataplane.IncomingMessage, bool) {
	var empty dataplane.IncomingMessage

	if len(payload) == 0 {
		return empty, false
	}

	if len(payload) > maxPayloadLen+types.HeaderSize+4 {
		return empty, false
	}

	ep, ok := r.remoteForGUID(guid)
	if !ok {
		return empty, false
	}

	rosTopic, _, err := ParseTopicName(ep.DDSTopic)
	if err != nil {
		return empty, false
	}

	idl, err := DemangleTypeName(ep.TypeDDS)
	if err != nil {
		return empty, false
	}

	if idl != "std_msgs__msg__String" {
		return empty, false
	}

	dec, err := types.NewDecoder(payload)
	if err != nil {
		return empty, false
	}

	_, err = dec.ReadString()
	if err != nil {
		return empty, false
	}

	err = dec.Finish()
	if err != nil {
		return empty, false
	}

	cp := append([]byte(nil), payload...)

	return dataplane.IncomingMessage{
		TopicName: rosTopic,
		TypeName:  idl,
		Payload:   cp,
	}, true
}

// isValidPlainString reports whether payload holds exactly one XCDR1 String.
func isValidPlainString(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	_, err = dec.ReadString()
	if err != nil {
		return false
	}

	err = dec.Finish()

	return err == nil
}

// isValidPlainInt32 reports whether payload holds exactly one XCDR1 Int32.
func isValidPlainInt32(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	_, err = dec.ReadInt32()
	if err != nil {
		return false
	}

	err = dec.Finish()

	return err == nil
}

// isValidPlainFloat64 reports whether payload holds exactly one XCDR1 Float64.
func isValidPlainFloat64(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	_, err = dec.ReadFloat64()
	if err != nil {
		return false
	}

	err = dec.Finish()

	return err == nil
}

// isValidPlainBool reports whether payload holds one XCDR1 Bool.
//
// A single Bool leaves 3 zero pad bytes from Bytes, so Finish would report
// trailing bytes. The loop below accepts only zero pad here.
func isValidPlainBool(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	_, err = dec.ReadBool()
	if err != nil {
		return false
	}

	for dec.Remaining() > 0 {
		pad, err := dec.ReadUint8()
		if err != nil {
			return false
		}

		if pad != 0 {
			return false
		}
	}

	return true
}

// isValidPlainVector3 reports whether payload holds three XCDR1 Float64 values.
func isValidPlainVector3(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	for range 3 {
		_, err = dec.ReadFloat64()
		if err != nil {
			return false
		}
	}

	err = dec.Finish()

	return err == nil
}

// readPlainHeader reads Header stamp plus frame_id for validation.
func readPlainHeader(dec *types.Decoder) bool {
	_, err := dec.ReadInt32()
	if err != nil {
		return false
	}

	_, err = dec.ReadUint32()
	if err != nil {
		return false
	}

	_, err = dec.ReadString()
	return err == nil
}

// isValidPlainPointStamped reports whether payload holds PointStamped fields.
func isValidPlainPointStamped(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	if !readPlainHeader(dec) {
		return false
	}

	for range 3 {
		_, err = dec.ReadFloat64()
		if err != nil {
			return false
		}
	}

	err = dec.Finish()

	return err == nil
}

// isValidPlainHeaderPair reports whether payload holds header plus two Float64 values.
//
// Temperature and FluidPressure share the same wire shape: Header plus value
// plus variance.
func isValidPlainHeaderPair(payload []byte) bool {
	dec, err := types.NewDecoder(payload)
	if err != nil {
		return false
	}

	if !readPlainHeader(dec) {
		return false
	}

	for range 2 {
		_, err = dec.ReadFloat64()
		if err != nil {
			return false
		}
	}

	err = dec.Finish()

	return err == nil
}

// validatePlainPayload checks one plain XCDR sample for the given IDL.
//
// It uses strict per-type checks for the live matrix types. Unknown IDL
// accepts any header valid payload. It returns false on any decode failure.
func validatePlainPayload(payload []byte, idl string) bool {
	switch idl {
	case "std_msgs__msg__String":
		return isValidPlainString(payload)
	case "std_msgs__msg__Int32":
		return isValidPlainInt32(payload)
	case "std_msgs__msg__Float64":
		return isValidPlainFloat64(payload)
	case "std_msgs__msg__Bool":
		return isValidPlainBool(payload)
	case "geometry_msgs__msg__Vector3":
		return isValidPlainVector3(payload)
	case "geometry_msgs__msg__PointStamped":
		return isValidPlainPointStamped(payload)
	case "sensor_msgs__msg__Temperature":
		return isValidPlainHeaderPair(payload)
	case "sensor_msgs__msg__FluidPressure":
		return isValidPlainHeaderPair(payload)
	default:
		_, err := types.NewDecoder(payload)
		return err == nil
	}
}

// isPlainCDRSample reports whether payload is a valid plain XCDR sample for typeName.
//
// It returns false for empty type names so opaque Concord frames keep framed
// handling. Known matrix types use strict per-type checks via
// validatePlainPayload; unknown non-empty types accept any header valid
// payload. Publish uses it to select plain interop DATA for CycloneDDS.
func isPlainCDRSample(payload []byte, typeName string) bool {
	if typeName == "" {
		return false
	}

	return validatePlainPayload(payload, typeName)
}

// decodePlainCDR validates a foreign plain CDR sample using SEDP remotes.
//
// It resolves the writer GUID to a remote writer, maps the DDS topic via
// ParseTopicName, demangles the DDS type, and validates the payload for the
// IDL. When the writer is unknown it installs a provisional endpoint tagged
// provisional with the first-seen time, taking topic, type, and hash from
// the inline QoS where present else hash-unset, then decodes through the
// normal path instead of dropping. It re-checks SEDP remotes on each sample
// so a confirmed record always takes precedence over stale provisional
// fields, and provisional never overwrites SEDP. It returns false when the
// payload is empty or oversize, when mapping fails, or when the payload is
// not valid for the IDL. The returned payload is an owned copy. It skips
// Concord sequence tracking.
func (r *DataReceiver) decodePlainCDR(guid WriterGUID, payload []byte) (dataplane.IncomingMessage, bool) {
	return r.decodePlainCDRWithQoS(guid, payload, ProvisionalQoS{}, false)
}

// decodeConfirmedPlainCDR validates a plain sample against a confirmed endpoint.
func decodeConfirmedPlainCDR(ep SEDPEndpoint, payload []byte) (dataplane.IncomingMessage, bool) {
	var empty dataplane.IncomingMessage
	rosTopic, _, err := ParseTopicName(ep.DDSTopic)
	if err != nil {
		return empty, false
	}
	idl, err := DemangleTypeName(ep.TypeDDS)
	if err != nil {
		return empty, false
	}
	if !validatePlainPayload(payload, idl) {
		return empty, false
	}
	cp := append([]byte(nil), payload...)
	return dataplane.IncomingMessage{
		TopicName: rosTopic,
		TypeName:  idl,
		Payload:   cp,
	}, true
}

// decodeProvisionalPlainCDR validates a plain sample against a provisional endpoint.
func decodeProvisionalPlainCDR(prov ProvisionalEndpoint, payload []byte) (dataplane.IncomingMessage, bool) {
	var empty dataplane.IncomingMessage
	if prov.DDSTopic == "" || prov.TypeDDS == "" {
		return empty, false
	}
	rosTopic, _, err := ParseTopicName(prov.DDSTopic)
	if err != nil {
		return empty, false
	}
	idl := prov.TypeIDL
	if idl == "" {
		demangled, err := DemangleTypeName(prov.TypeDDS)
		if err != nil {
			return empty, false
		}
		idl = demangled
	}
	if !validatePlainPayload(payload, idl) {
		return empty, false
	}
	cp := append([]byte(nil), payload...)
	return dataplane.IncomingMessage{
		TopicName: rosTopic,
		TypeName:  idl,
		Payload:   cp,
	}, true
}

// decodePlainCDRWithQoS validates a foreign plain CDR sample with inline QoS.
//
// It shares the confirmed path used by decodePlainCDR: SEDP remotes are
// checked first and a confirmed endpoint always wins. When the writer is
// unknown it installs a provisional endpoint from qos when hasQoS is true,
// else hash-unset, then validates the payload against the provisional type
// through the normal validatePlainPayload path. Empty topic or type with no
// confirmed record means undecodable and returns false so the caller counts
// a provisional-decode-fail drop. It never panics.
func (r *DataReceiver) decodePlainCDRWithQoS(guid WriterGUID, payload []byte, qos ProvisionalQoS, hasQoS bool) (dataplane.IncomingMessage, bool) {
	var empty dataplane.IncomingMessage

	if len(payload) == 0 {
		return empty, false
	}

	if len(payload) > maxPayloadLen+types.HeaderSize+4 {
		return empty, false
	}

	ep, ok := r.remoteForGUID(guid)
	if ok {
		return decodeConfirmedPlainCDR(ep, payload)
	}

	if r.secureGateClosed() {
		return empty, false
	}

	prov, _ := r.ensureProvisional(guid, qos, hasQoS)
	return decodeProvisionalPlainCDR(prov, payload)
}

// takeDecoded enforces ordering and builds the message from validated parts.
//
// It shares sequence tracking and copy once ownership used by Take and
// TakeFrom so both paths handle gaps, duplicates, and payload copies
// identically. The decoded frame, payload view, and ROS topic must already
// be validated. It locks internally for ordering. The returned info carries
// the pre-take state so TakeSampled pairing is atomic with no separate
// lookup. Drops note deadline, liveness, and writer statuses for
// dashboards.
func (r *DataReceiver) takeDecoded(
	decoded decodedFrame,
	payloadView []byte,
	rosTopic string,
) (dataplane.IncomingMessage, SampleInfo, error) {
	var empty dataplane.IncomingMessage
	var emptyInfo SampleInfo

	r.rekeyRetentionForWriter(decoded.guid)
	rej := r.provisionalGateReject(decoded.guid)
	if rej != nil {
		return empty, emptyInfo, r.countTakeHookReject(rej)
	}
	rej = r.partitionGateReject(decoded.guid, rosTopic)
	if rej != nil {
		return empty, emptyInfo, r.countTakeHookReject(rej)
	}

	// Sweep expired lifespan samples before serving history so retained
	// then-expired samples never serve per DDS 1.4 section 2.2.3.16.
	r.sweepLifespanForTopic(rosTopic, r.receiverNow()().UnixNano())

	snap := r.snapshotTakeHooks(rosTopic, decoded.guid)
	r.feedOwnershipStatus(decoded.guid, snap, r.receiverNow()().UnixNano())

	r.mu.Lock()

	evicted, evictedOk, err := r.trackSequenceLocked(decoded.guid, decoded.seq)
	if err != nil {
		r.mu.Unlock()
		return empty, emptyInfo, fmt.Errorf("dds: take sequence: %w", err)
	}

	var outPayload []byte

	if decoded.userLen > 0 {
		outPayload = make([]byte, decoded.userLen)
		copy(outPayload, payloadView[:decoded.userLen])
	}

	r.mu.Unlock()

	if evictedOk {
		logTakeEvict(evicted)
	}

	now := r.receiverNow()().UnixNano()
	rej = evalTakeHooks(snap, rosTopic, decoded.typeName, payloadView[:decoded.userLen], decoded.guid, writerGUIDKeyed(decoded.guid), now)
	if rej != nil {
		r.noteTakeReject(rosTopic, decoded.typeName, decoded.guid, payloadView[:decoded.userLen], rej)

		return empty, emptyInfo, r.countTakeHookReject(rej)
	}

	msg := dataplane.IncomingMessage{
		TopicName: rosTopic,
		TypeName:  decoded.typeName,
		Payload:   outPayload,
	}

	info, err := r.observeData(rosTopic, decoded.typeName, decoded.guid, decoded.seq, payloadView[:decoded.userLen], r.receiverNow()())
	if err != nil {
		if errors.Is(err, ErrOwnershipRefused) {
			return empty, emptyInfo, fmt.Errorf("dds: take resource exhausted: %w", err)
		}

		return empty, emptyInfo, fmt.Errorf("dds: take observe: %w", err)
	}
	sourceNanos := info.ReceptionTimestamp.UnixNano()
	if !info.SourceTimestamp.IsZero() {
		sourceNanos = info.SourceTimestamp.UnixNano()
	}
	if r.lifespanExpiredForTake(rosTopic, sourceNanos, r.receiverNow()().UnixNano()) {
		r.dropUndeliverableLife5Take(info)
		r.countDropReason(DropReasonDeadlineMissed)
		return empty, emptyInfo, fmt.Errorf("dds: take lifespan expired: %w", ErrDeadlineMissed)
	}
	if !r.deliverableLife5Take(msg, info) {
		r.dropUndeliverableLife5Take(info)

		return empty, emptyInfo, fmt.Errorf("dds: take not deliverable: %w", ErrNoSample)
	}
	st := r.readerStateFor()
	st.mu.Lock()
	st.flipLife5DeliveredTakeLocked(info)
	st.mu.Unlock()
	r.noteWriterDeliveredLife5(rosTopic, decoded.guid)
	r.CheckWriterLiveliness(decoded.guid)
	r.CheckOfferedDeadline(rosTopic, r.receiverNow()().UnixNano())
	r.NotifyData(rosTopic, SampledMessage{Msg: msg, Info: info})

	return msg, info, nil
}

// noteWriterDeliveredLife5 marks one writer alive and notifies once per edge.
//
// It fans out liveliness only when the aliveness actually changed.
func (r *DataReceiver) noteWriterDeliveredLife5(topic string, guid WriterGUID) {
	var handle [16]byte
	copy(handle[:], guid[:])
	if r.NoteWriterAlive(handle, true) {
		r.NotifyLiveliness(topic, handle, true)
	}
}

// deliverableLife5Take reports whether one just-observed sample passes
// ownership plus time-filter gating with take-means-drop semantics.
//
// It shares the TakeNext verdict path so immediate takes filter exactly
// like takes from history. Ownership gates first so a suppressed sample
// never touches the time-filter watermark. The time basis is the source
// timestamp when known, else the reception time: source order reflects
// the writer cadence named by DDS 1.4 section 2.2.3.12, while v1 DATA
// frames and plain samples carry no source stamp and fall back to
// reception. Time-filtered takes count filtered and drop; ownership
// filtered takes drop without counting.
func (r *DataReceiver) deliverableLife5Take(msg dataplane.IncomingMessage, info SampleInfo) bool {
	st := r.readerStateFor()
	st.mu.Lock()
	defer st.mu.Unlock()

	sample := SampledMessage{Msg: msg, Info: info}
	if !st.ownershipDeliverableLocked(sample) {
		return false
	}

	nowNanos := info.ReceptionTimestamp.UnixNano()
	if !info.SourceTimestamp.IsZero() {
		nowNanos = info.SourceTimestamp.UnixNano()
	}

	return st.timeFilterPassLocked(info.InstanceHandle, nowNanos)
}

// dropUndeliverableLife5Take removes the just-observed history entry.
//
// Arrival never flips view, so a filtered take leaves the instance
// unviewed with no restore needed: the flip happens only after gating
// passes. The generation counters already recorded by observe stay, since
// the instance did transition.
func (r *DataReceiver) dropUndeliverableLife5Take(info SampleInfo) {
	st := r.readerStateFor()
	st.mu.Lock()
	defer st.mu.Unlock()

	if len(st.history) > 0 {
		last := st.history[len(st.history)-1]
		if last != nil && last.sample.Info.InstanceHandle == info.InstanceHandle && last.sample.Info.SampleSequence == info.SampleSequence {
			st.history[len(st.history)-1] = nil
			st.history = st.history[:len(st.history)-1]
		}
	}
}

// SetWriterLivelinessTracker registers a writer-side liveliness tracker.
//
// The tracker drives LIVELINESS_LOST accounting via CheckWriterLiveliness
// without touching reader gating: reader expiry drops never count writer
// loss. A nil tracker clears the entry. It self-locks and is safe for
// concurrent use.
func (r *DataReceiver) SetWriterLivelinessTracker(guid WriterGUID, tracker *core.LivelinessTracker) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.writerLively == nil {
		r.writerLively = make(map[WriterGUID]*core.LivelinessTracker)
	}
	if tracker == nil {
		delete(r.writerLively, guid)
		return
	}
	r.writerLively[guid] = tracker
}

// CheckWriterLiveliness polls one writer-side tracker and notes loss.
//
// It reports true when the writer reads expired at the receiver clock. On
// expiry it notes LIVELINESS_LOST plus the changed edge and fans out the
// liveliness listener once per edge. Missing trackers report false with no
// delivery change, so take paths stay byte-identical without writer contracts.
func (r *DataReceiver) CheckWriterLiveliness(guid WriterGUID) bool {
	r.mu.RLock()
	tracker := r.writerLively[guid]
	r.mu.RUnlock()
	if tracker == nil {
		return false
	}
	now := r.receiverNow()().UnixNano()
	if tracker.StateAt(now) != core.LivelinessExpired {
		return false
	}
	var handle [16]byte
	copy(handle[:], guid[:])
	if !r.NoteWriterAlive(handle, false) {
		return false
	}
	r.NoteLivelinessLost()
	r.NotifyLiveliness(tracker.Topic(), handle, false)
	return true
}

// CheckOfferedDeadline polls the topic deadline tracker and notes a writer-side miss.
//
// It polls the writer-side offered tracker only, separate from the requested
// tracker used by snapshotTakeHooks plus CheckRequestedDeadline, so the two
// sides never share watermarks. No fallback to the requested side: offered
// uses the offered tracker installed via SetOfferedDeadlineTrackerForTopic,
// and a missing offered tracker reports no alert. A missing tracker reports no alert.
func (r *DataReceiver) CheckOfferedDeadline(topic string, now int64) (core.DeadlineAlert, bool) {
	r.mu.RLock()
	tracker := r.offeredDeadlines[topic]
	r.mu.RUnlock()
	if tracker == nil {
		return core.DeadlineAlert{}, false
	}
	alert, ok := tracker.Check(now)
	if !ok {
		return core.DeadlineAlert{}, false
	}
	handle := r.instanceHandleForTopic(topic)
	r.NoteOfferedDeadlineMissed(handle)
	r.NotifyDeadline(topic)
	return alert, true
}

// SetOfferedDeadlineTrackerForTopic records the writer-side deadline contract.
//
// It installs a separate tracker instance from the requested side so the two
// never share state; polling offered never moves the requested watermark.
// A zero or unspecified deadline disables the check while keeping the entry.
func (r *DataReceiver) SetOfferedDeadlineTrackerForTopic(topic string, deadline core.Duration) {
	nowNanos := r.receiverNow()().UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.offeredDeadlines == nil {
		r.offeredDeadlines = make(map[string]*core.DeadlineTracker)
	}
	tracker := core.NewDeadlineTracker(topic, "writer", deadline, nowNanos)
	r.offeredDeadlines[topic] = &tracker
}

// SetLifespanForTopic records the lifespan contract for one topic.
//
// Unspecified or infinite lifespans keep every sample. Set via QoS profile
// lifespan; take paths sweep via ExpiredByLifespan fail-closed. It
// self-locks and is safe for concurrent use.
func (r *DataReceiver) SetLifespanForTopic(topic string, lifespan core.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lifespans == nil {
		r.lifespans = make(map[string]core.Duration)
	}
	r.lifespans[topic] = lifespan
}

// lifespanForTopic returns the lifespan contract for one topic, false when unset.
func (r *DataReceiver) lifespanForTopic(topic string) (core.Duration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	lifespan, ok := r.lifespans[topic]
	if !ok {
		return core.Duration{}, false
	}
	return lifespan, true
}

// lifespanExpiredForTake reports whether one take must drop on lifespan expiry.
//
// It calls ExpiredByLifespan in durability.go (owned by the durability
// agent) with the take now plus the sample source time. Unset, unspecified,
// or infinite lifespans never expire, keeping tolerance flow byte-identical.
// Future source times never expire. Malformed lifespans expire fail-closed.
func (r *DataReceiver) lifespanExpiredForTake(topic string, sourceNanos, nowNanos int64) bool {
	lifespan, ok := r.lifespanForTopic(topic)
	if !ok {
		return false
	}
	return ExpiredByLifespan(nowNanos, sourceNanos, lifespan)
}

// sweepLifespanForTopic removes history samples expired under the topic
// lifespan per DDS 1.4 section 2.2.3.16 before serving.
//
// It calls SweepLifespan in durability.go so the take and read paths share
// the single expiry predicate. Only samples for the named topic sweep;
// other topics stay untouched to preserve ordering. It returns the expired
// count for loud accounting via st.violations.
func (r *DataReceiver) sweepLifespanForTopic(topic string, nowNanos int64) int {
	lifespan, ok := r.lifespanForTopic(topic)
	if !ok {
		return 0
	}
	st := r.readerStateFor()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.sweepLifespanLocked(topic, nowNanos, lifespan)
}

// sweepLifespanLocked filters history through SweepLifespan for one topic.
//
// The caller must hold st.mu. Source time is the sample source timestamp
// when known else reception, matching deliverableLife5Take. Expired samples
// drop from history with violations counting each for dashboards.
func (st *readerState) sweepLifespanLocked(topic string, nowNanos int64, lifespan core.Duration) int {
	var topicSamples []*storedSample
	for _, entry := range st.history {
		if entry.sample.Msg.TopicName == topic {
			topicSamples = append(topicSamples, entry)
		}
	}
	if len(topicSamples) == 0 {
		return 0
	}
	kept, expired := SweepLifespan(nowNanos, lifespan, topicSamples, func(s *storedSample) int64 {
		if !s.sample.Info.SourceTimestamp.IsZero() {
			return s.sample.Info.SourceTimestamp.UnixNano()
		}
		return s.sample.Info.ReceptionTimestamp.UnixNano()
	})
	if expired == 0 {
		return 0
	}
	keepSet := make(map[*storedSample]struct{}, len(kept))
	for _, e := range kept {
		keepSet[e] = struct{}{}
	}
	retained := st.history[:0]
	for _, entry := range st.history {
		if entry.sample.Msg.TopicName != topic {
			retained = append(retained, entry)
			continue
		}
		_, ok := keepSet[entry]
		if ok {
			retained = append(retained, entry)
			continue
		}
		st.violations++
	}
	for i := len(retained); i < len(st.history); i++ {
		st.history[i] = nil
	}
	st.history = retained
	return expired
}

// sweepAllLifespans removes expired history across all lifespans.
//
// It snapshots the lifespan table without holding the receiver lock across
// the state lock, then sweeps each topic in one state critical section via
// SweepLifespan. Read/take-next paths call it before serving so
// retained-then-expired samples never serve.
func (r *DataReceiver) sweepAllLifespans(nowNanos int64) {
	r.mu.RLock()
	lifespans := make(map[string]core.Duration, len(r.lifespans))
	maps.Copy(lifespans, r.lifespans)
	r.mu.RUnlock()
	if len(lifespans) == 0 {
		return
	}
	st := r.readerStateFor()
	st.mu.Lock()
	defer st.mu.Unlock()
	for topic, lifespan := range lifespans {
		st.sweepLifespanLocked(topic, nowNanos, lifespan)
	}
}

// SetSecureProvisionalGate closes or opens the provisional fast-path.
//
// False keeps tolerance mode: unknown writers install a provisional record
// and deliver. True fails closed: unknown writers drop until SEDP confirms
// them. The backend sets it from the security suite on subscribe.
func (r *DataReceiver) SetSecureProvisionalGate(closed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.secureGate = closed
}

// secureGateClosed reports whether provisional delivery must fail closed.
func (r *DataReceiver) secureGateClosed() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.secureGate
}

// provisionalGateReject reports whether one take must drop on the secure gate.
//
// Tolerance mode (gate open) never rejects so pre-discovery flow stays
// byte-identical. When the suite closes the gate (SetSecureProvisionalGate
// true via Join plus SetSecuritySuite plus subscribeReader plus publish),
// unknown writers without a confirmed SEDP remote drop fail-closed until
// SEDP confirms them; confirmed writers always pass.
func (r *DataReceiver) provisionalGateReject(guid WriterGUID) *takeHookReject {
	if !r.secureGateClosed() {
		return nil
	}
	_, ok := r.remoteForGUID(guid)
	if ok {
		return nil
	}
	reason := DropReasonUnknownWriter
	return &takeHookReject{
		reason: &reason,
		err:    fmt.Errorf("dds: take unknown writer guid=%x gate closed: %w", guid, ErrUnknownWriter),
	}
}

// feedOwnershipStatus feeds exclusive arbitration liveness plus deadline state.
//
// Alive derives from the take-hooks snapshot liveliness gate outcome and
// deadlineClean from the snapshot deadline miss flag, so dead or
// deadline-missed writers drop from exclusive arbitration. It calls
// FeedOwnershipqos4Status (owned by the ownership agent) in takeDecoded
// and tryPlainFallbacks.
func (r *DataReceiver) feedOwnershipStatus(guid WriterGUID, snap takeHookSnapshot, now int64) {
	alive := true
	deadlineClean := true
	if snap.tracker != nil && snap.tracker.StateAt(now) == core.LivelinessExpired {
		alive = false
	}
	if snap.deadline != nil && snap.deadline.MissedAt(now) {
		deadlineClean = false
	}
	r.FeedOwnershipqos4Status(guid, alive, deadlineClean)
}

// writerRouteInfo resolves the partition route inputs for one writer.
//
// Confirmed SEDP remotes win; otherwise the provisional record supplies the
// DDS topic with no partitions. Unknown writers report false.
func (r *DataReceiver) writerRouteInfo(guid WriterGUID) (string, []string, bool) {
	ep, ok := r.remoteForGUID(guid)
	if ok {
		return ep.DDSTopic, ep.Partitions, true
	}
	prov, ok := r.ProvisionalForGUID(guid)
	if ok {
		return prov.DDSTopic, nil, true
	}
	return "", nil, false
}

// rekeyRetentionForWriter evicts per-writer retention when the partition route changes.
//
// Retention (sequence tracking, delivered sets, NACK state, trackers) scopes
// by PartitionRouteKeyForEndpoint so a GUID reused across partitions never
// inherits another partition's history. Unchanged keys and unknown writers
// are no-ops, keeping tolerance flow byte-identical.
func (r *DataReceiver) rekeyRetentionForWriter(guid WriterGUID) {
	ddsTopic, partitions, ok := r.writerRouteInfo(guid)
	if !ok || ddsTopic == "" {
		return
	}
	key, err := PartitionRouteKeyForEndpoint(ddsTopic, partitions)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.writerRouteKeys == nil {
		r.writerRouteKeys = make(map[WriterGUID]string)
	}
	prev, seen := r.writerRouteKeys[guid]
	if seen && prev == key {
		return
	}
	delete(r.last, guid)
	delete(r.delivered, guid)
	delete(r.plainNack, guid)
	delete(r.lively, guid)
	delete(r.writerLively, guid)
	r.writerRouteKeys[guid] = key
}

// partitionGateReject reports whether one take must drop on partition mismatch.
//
// It resolves the writer endpoint and requires a local reader sharing the
// DDS topic plus a common partition via SEDPEndpointsMatch. Unknown
// writers, a nil index, provisional writers, topics with no local readers,
// and empty endpoint topics pass so pre-discovery flow stays
// byte-identical; isolation bites only once both sides are known.
func (r *DataReceiver) partitionGateReject(guid WriterGUID, rosTopic string) *takeHookReject {
	ep, ok := r.remoteForGUID(guid)
	if !ok {
		return nil
	}
	r.mu.RLock()
	idx := r.sedp
	r.mu.RUnlock()
	if idx == nil {
		return nil
	}
	locals := idx.LocalEndpoints()
	anyForTopic := false
	for _, local := range locals {
		if !local.IsReader {
			continue
		}
		if local.ROSTopic != rosTopic {
			continue
		}
		anyForTopic = true
		if SEDPEndpointsMatch(local, ep) {
			return nil
		}
	}
	if !anyForTopic {
		return nil
	}
	reason := DropReasonPartitionMismatch
	return &takeHookReject{
		reason: &reason,
		err:    fmt.Errorf("dds: take partition mismatch writer %x topic %q: %w", guid, rosTopic, ErrPartitionMismatch),
	}
}

// noteTakeReject notes deadline and liveliness statuses for one take-path drop.
//
// Deadline drops note once as requested (reader-side) so one miss counts
// once: the offered side is polled separately on delivery via
// CheckOfferedDeadline, never doubled on a reject. Reader-side
// expired-writer drops update only change counters via
// NoteWriterAlive; the writer-side LIVELINESS_LOST count stays for writers.
func (r *DataReceiver) noteTakeReject(topic, typeIDL string, guid WriterGUID, payload []byte, rej *takeHookReject) {
	if rej == nil {
		return
	}

	if errors.Is(rej.err, ErrDeadlineMissed) {
		handle := r.instanceHandleForDrop(topic, typeIDL, guid, payload)
		r.NoteRequestedDeadlineMissed(handle)
		r.NotifyDeadline(topic)
	}

	if errors.Is(rej.err, ErrLivelinessExpired) {
		var handle [16]byte
		copy(handle[:], guid[:])
		if r.NoteWriterAlive(handle, false) {
			r.NotifyLiveliness(topic, handle, false)
		}
	}
}

// Take decodes one DATA frame and returns the user message.
//
// It validates DATA lengths before parsing, validates the envelope header
// plus length before parse via types.UnmarshalMessage, demangles the DDS
// topic via ParseTopicName, enforces best effort ordering, strips the
// envelope, and returns an IncomingMessage with the ROS topic, the opaque
// IDL type name, and exactly userLen payload bytes.
//
// Best effort tolerance works per writer GUID. The first sample from a GUID
// is always accepted with no lost count. A sequence equal to last plus one
// is accepted. A larger sequence counts the skipped samples as lost and
// accepts the current frame. A late repair of a skipped sample is accepted
// too and un-counts one loss, so reliable redelivery converges; only a
// true redelivery of an already delivered sample is dropped with
// ErrStaleSequence and a drop counter increment.
//
// Truncated or malformed input increments the drop counter and returns an
// explicit error. Take never panics on short or corrupt input. Nil user
// length returns nil Payload per the transports empty sample rule. Nonempty
// user length returns a freshly allocated copy holding exactly those bytes.
//
// Ownership is copy once. Take never retains the input frame. The returned
// Payload is uniquely owned by the caller.
func (r *DataReceiver) Take(frame []byte) (dataplane.IncomingMessage, error) {
	var empty dataplane.IncomingMessage

	decoded, err := decodeFrame(frame)
	if err != nil {
		r.countDrop()

		return empty, fmt.Errorf("dds: take decode: %w", err)
	}

	payloadView, err := validateEnvelopePayload(decoded.envelope, decoded.userLen)
	if err != nil {
		r.countDrop()

		return empty, fmt.Errorf("dds: take envelope: %w", err)
	}

	rosTopic, _, err := ParseTopicName(decoded.ddsTopic)
	if err != nil {
		r.countDrop()

		return empty, fmt.Errorf("dds: take topic %q: %w", decoded.ddsTopic, err)
	}

	msg, _, err := r.takeDecoded(decoded, payloadView, rosTopic)
	if err != nil {
		return empty, err
	}

	return msg, nil
}

// tryPlainFallbacks decodes foreign plain samples before counting a drop.
//
// It returns the hook rejection when a decoded sample is filtered, keyed
// invalid, or liveliness gated, so TakeFrom counts exactly once under the
// right reason instead of falling through to the unknown-writer path.
// Plain samples run through trackSequenceLocked for dedupe and LostCount
// matching the framed path, plus plain NACK tracking for repair. Sequence
// zero means the queue predates sequence tracking, so those samples deliver
// without tracking: they can neither dedupe nor advance NACK contiguity,
// which keeps unknown seqs from poisoning loss accounting.
func (r *DataReceiver) tryPlainFallbacks(ctx context.Context, guid WriterGUID, seq uint64, payload []byte, qos ProvisionalQoS, hasQoS bool) (dataplane.IncomingMessage, SampleInfo, *takeHookReject, bool) {
	var empty dataplane.IncomingMessage
	var emptyInfo SampleInfo

	msg, ok := r.decodePlainFallbackMessage(guid, payload, qos, hasQoS)
	if !ok {
		return empty, emptyInfo, nil, false
	}

	rej := r.trackPlainFallbackSeq(ctx, guid, seq)
	if rej != nil {
		return empty, emptyInfo, rej, false
	}
	r.rekeyRetentionForWriter(guid)
	rej = r.provisionalGateReject(guid)
	if rej != nil {
		return empty, emptyInfo, rej, false
	}
	rej = r.partitionGateReject(guid, msg.TopicName)
	if rej != nil {
		return empty, emptyInfo, rej, false
	}
	r.sweepLifespanForTopic(msg.TopicName, r.receiverNow()().UnixNano())
	snap := r.snapshotTakeHooks(msg.TopicName, guid)
	now := r.receiverNow()().UnixNano()
	r.feedOwnershipStatus(guid, snap, now)
	rej = evalTakeHooks(snap, msg.TopicName, msg.TypeName, payload, guid, writerGUIDKeyed(guid), now)
	if rej != nil {
		r.noteTakeReject(msg.TopicName, msg.TypeName, guid, payload, rej)

		return empty, emptyInfo, rej, false
	}

	info, rej, ok := r.observePlainFallback(msg, guid, seq)
	if !ok {
		return empty, emptyInfo, rej, false
	}
	rej = r.checkPlainFallbackDeliverable(msg, info)
	if rej != nil {
		return empty, emptyInfo, rej, false
	}
	r.finishPlainFallbackDelivery(msg, info, guid)

	return msg, info, nil, true
}

// decodePlainFallbackMessage tries QoS-aware CDR then Cyclone chatter.
func (r *DataReceiver) decodePlainFallbackMessage(guid WriterGUID, payload []byte, qos ProvisionalQoS, hasQoS bool) (dataplane.IncomingMessage, bool) {
	msg, ok := r.decodePlainCDRWithQoS(guid, payload, qos, hasQoS)
	if ok {
		return msg, true
	}
	msg, chatterOk := r.decodeCycloneChatter(guid, payload)
	return msg, chatterOk
}

// trackPlainFallbackSeq records plain sequence and notes the sample.
func (r *DataReceiver) trackPlainFallbackSeq(ctx context.Context, guid WriterGUID, seq uint64) *takeHookReject {
	if seq == 0 {
		return nil
	}
	err := r.trackPlainSequence(guid, seq)
	if err != nil {
		return &takeHookReject{err: err}
	}
	r.notePlainSample(ctx, guid, seq)
	return nil
}

// observePlainFallback observes data and maps errors to rejects.
func (r *DataReceiver) observePlainFallback(msg dataplane.IncomingMessage, guid WriterGUID, seq uint64) (SampleInfo, *takeHookReject, bool) {
	var emptyInfo SampleInfo
	info, err := r.observeData(msg.TopicName, msg.TypeName, guid, seq, msg.Payload, r.receiverNow()())
	if err != nil {
		if errors.Is(err, ErrOwnershipRefused) {
			return emptyInfo, &takeHookReject{err: fmt.Errorf("dds: take from resource exhausted: %w", err)}, false
		}

		return emptyInfo, &takeHookReject{err: fmt.Errorf("dds: take from observe: %w", err)}, false
	}
	return info, nil, true
}

// checkPlainFallbackDeliverable enforces lifespan and deliverability.
func (r *DataReceiver) checkPlainFallbackDeliverable(msg dataplane.IncomingMessage, info SampleInfo) *takeHookReject {
	sourceNanos := info.ReceptionTimestamp.UnixNano()
	if !info.SourceTimestamp.IsZero() {
		sourceNanos = info.SourceTimestamp.UnixNano()
	}
	if r.lifespanExpiredForTake(msg.TopicName, sourceNanos, r.receiverNow()().UnixNano()) {
		r.dropUndeliverableLife5Take(info)
		reason := DropReasonDeadlineMissed
		return &takeHookReject{reason: &reason, err: fmt.Errorf("dds: take from lifespan expired: %w", ErrDeadlineMissed)}
	}
	if !r.deliverableLife5Take(msg, info) {
		r.dropUndeliverableLife5Take(info)

		return &takeHookReject{err: fmt.Errorf("dds: take from not deliverable: %w", ErrNoSample)}
	}
	return nil
}

// finishPlainFallbackDelivery records delivery and notifies.
func (r *DataReceiver) finishPlainFallbackDelivery(msg dataplane.IncomingMessage, info SampleInfo, guid WriterGUID) {
	plainState := r.readerStateFor()
	plainState.mu.Lock()
	plainState.flipLife5DeliveredTakeLocked(info)
	plainState.mu.Unlock()
	r.noteWriterDeliveredLife5(msg.TopicName, guid)
	r.CheckWriterLiveliness(guid)
	r.CheckOfferedDeadline(msg.TopicName, r.receiverNow()().UnixNano())
	r.NotifyData(msg.TopicName, SampledMessage{Msg: msg, Info: info})
}

// trackPlainSequence records one plain-path sequence for dedupe and loss.
//
// It self-locks and runs trackSequenceLocked so plain vendor samples share
// framed-path duplicate suppression and LostCount. Stale sequences count a
// drop inside trackSequenceLocked and report ErrStaleSequence loudly.
func (r *DataReceiver) trackPlainSequence(guid WriterGUID, seq uint64) error {
	r.mu.Lock()
	evicted, evictedOk, err := r.trackSequenceLocked(guid, seq)
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("dds: take from plain sequence: %w", err)
	}
	if evictedOk {
		logTakeEvict(evicted)
	}

	return nil
}

// takeValidatedFrame finishes TakeFrom for one validated Concord frame.
func (r *DataReceiver) takeValidatedFrame(decoded decodedFrame) (dataplane.IncomingMessage, SampleInfo, error) {
	var empty dataplane.IncomingMessage
	var emptyInfo SampleInfo
	payloadView, err := validateEnvelopePayload(decoded.envelope, decoded.userLen)
	if err != nil {
		r.countDrop()
		return empty, emptyInfo, fmt.Errorf("dds: take from envelope: %w", err)
	}
	rosTopic, _, err := ParseTopicName(decoded.ddsTopic)
	if err != nil {
		r.countDrop()
		return empty, emptyInfo, fmt.Errorf("dds: take from topic %q: %w", decoded.ddsTopic, err)
	}
	return r.takeDecoded(decoded, payloadView, rosTopic)
}

// TakeFrom reads one RTPS DATA payload from a FrameSource and returns the user message.
//
// It blocks on ReadFrame until a frame arrives or ctx ends, validates the
// payload with ParseRTPSPayload, checks the outer GUID matches the GUID
// inside the frame, then reuses takeDecoded for ordering, demangling, and
// copy once ownership. A GUID mismatch counts a drop and reports
// ErrInvalidFrame. Parse failures try the generic plain CDR path via SEDP
// remotes with opportunistic provisional install, then the String-only
// fallback with SEDP topic mapping, before counting a drop. When the writer
// is unknown a provisional endpoint is installed and the payload decodes
// through the normal path instead of dropping; SEDP remotes are re-checked
// on each sample so a confirmed record takes precedence immediately and
// provisional never overwrites SEDP. Drops count only when all paths fail,
// with DropReasonProvisionalDecodeFail for undecodable provisional samples
// and DropReasonUnknownWriter otherwise. Sequence handling matches Take
// exactly. A nil source reports ErrInvalidFrame. Context cancellation
// reports ctx.Err. When the source also implements ReadFrameWithQoS the
// inline QoS supplies the provisional topic, type, and hash where present,
// else the provisional marks hash-unset.
func (r *DataReceiver) TakeFrom(ctx context.Context, s FrameSource) (dataplane.IncomingMessage, error) {
	msg, _, err := r.takeFromWithInfo(ctx, s)
	if err != nil {
		var empty dataplane.IncomingMessage

		return empty, err
	}

	return msg, nil
}

// takeFromWithInfo reads one RTPS payload and returns message plus pre-take info.
//
// It shares TakeFrom decoding and recording exactly so TakeFromSampled
// pairing is atomic with no separate lookup. Drops note statuses like
// the framed path.
func (r *DataReceiver) takeFromWithInfo(ctx context.Context, s FrameSource) (dataplane.IncomingMessage, SampleInfo, error) {
	var empty dataplane.IncomingMessage
	var emptyInfo SampleInfo

	if s == nil {
		return empty, emptyInfo, fmt.Errorf("dds: take from nil source: %w", ErrInvalidFrame)
	}

	err := ctx.Err()
	if err != nil {
		return empty, emptyInfo, err //nolint:wrapcheck // ctx error passes through unchanged
	}

	guid, seq, payload, qos, hasQoS, err := readFrameWithQoS(ctx, s)
	if err != nil {
		return empty, emptyInfo, fmt.Errorf("dds: take from read: %w", err)
	}

	if takeDebug() {
		n := min(len(payload), 32)
		_, _ = fmt.Fprintf(os.Stderr, "concord-take-debug: frame guid=%x len=%d head=% x\n", guid, len(payload), payload[:n]) //nolint:errcheck // diagnostics are best effort
	}

	frame, err := ParseRTPSPayload(payload)
	if err != nil {
		msg, info, rej, ok := r.tryPlainFallbacks(ctx, guid, seq, payload, qos, hasQoS)
		if ok {
			return msg, info, nil
		} else if rej != nil {
			return empty, emptyInfo, r.countTakeHookReject(rej)
		}
		return empty, emptyInfo, r.countPlainDrop(guid, err, "payload")
	}

	decoded, err := decodeFrame(frame)
	if err != nil {
		r.countDrop()
		return empty, emptyInfo, fmt.Errorf("dds: take from decode: %w", err)
	}

	if decoded.guid != guid {
		msg, info, rej, ok := r.tryPlainFallbacks(ctx, guid, seq, payload, qos, hasQoS)
		if ok {
			return msg, info, nil
		} else if rej != nil {
			return empty, emptyInfo, r.countTakeHookReject(rej)
		}
		return empty, emptyInfo, r.countPlainDrop(guid, ErrInvalidFrame, "guid mismatch")
	}

	return r.takeValidatedFrame(decoded)
}

// readFrameWithQoS reads one payload plus optional inline QoS.
//
// When the source implements ReadFrameWithQoS the inline QoS supplies the
// provisional topic, type, and hash where present. Otherwise it falls back
// to ReadFrame with hasQoS false so the provisional marks hash-unset.
func readFrameWithQoS(ctx context.Context, s FrameSource) (WriterGUID, uint64, []byte, ProvisionalQoS, bool, error) {
	var empty WriterGUID

	qs, ok := s.(qoSFrameSource)
	if ok {
		guid, seq, payload, qos, hasQoS, err := qs.ReadFrameWithQoS(ctx)
		if err != nil {
			return empty, 0, nil, ProvisionalQoS{}, false, fmt.Errorf("dds: read frame with qos: %w", err)
		}

		return guid, seq, payload, qos, hasQoS, nil
	}

	guid, seq, payload, err := s.ReadFrame(ctx)
	if err != nil {
		return empty, 0, nil, ProvisionalQoS{}, false, fmt.Errorf("dds: read frame: %w", err)
	}

	return guid, seq, payload, ProvisionalQoS{}, false, nil
}

// countPlainDrop counts one plain CDR drop with a distinct reason code.
//
// When a provisional record exists for guid the drop counts as
// DropReasonProvisionalDecodeFail with ErrProvisionalDecodeFail; otherwise
// it counts as DropReasonUnknownWriter with ErrUnknownWriter. The returned
// error joins the reason sentinel with the cause so errors.Is still sees
// ErrTruncated or ErrInvalidFrame from the cause for backward compat while
// dashboards tell the two reasons apart. It never panics.
func (r *DataReceiver) countPlainDrop(guid WriterGUID, cause error, op string) error {
	_, ok := r.ProvisionalForGUID(guid)
	if ok {
		r.countDropReason(DropReasonProvisionalDecodeFail)

		return fmt.Errorf("dds: take from %s provisional: %w", op, errors.Join(ErrProvisionalDecodeFail, cause))
	}

	r.countDropReason(DropReasonUnknownWriter)

	return fmt.Errorf("dds: take from %s unknown writer: %w", op, errors.Join(ErrUnknownWriter, cause))
}

// trackSequenceLocked records one sequence for best effort ordering.
//
// The caller must hold mu for write. The zero value is not usable: use
// NewDataReceiver. The nil map guards allocation so a zero value does not
// panic, but callers must still use NewDataReceiver for correct drop and
// lost accounting. The first sample from a GUID is accepted with no lost
// count. A gap adds the skipped count to lost and accepts the current frame.
// A late repair of a skipped sample is accepted too and un-counts one
// loss, so reliable redelivery converges instead of arriving stale
// forever; only a true redelivery of an already delivered sample counts a
// drop and returns ErrStaleSequence. Delivered sets stay bounded to a
// sliding window of recent seqs (see deliveredCap). Distinct writers stay
// bounded by maxTrackedWriters with loud eviction so writer churn cannot
// grow take state without limit. Eviction never logs under the lock: the
// evicted writer returns for the caller to log after unlocking.
// markDeliveredLocked records seq as delivered, reporting true for a
// redelivery. Delivered sets stay bounded: past twice the cap the set is
// rebuilt keeping only the window behind the high-water mark, so steady
// state pays one rebuild per cap inserts instead of a scan per take.
// Callers must hold mu for write.
func (r *DataReceiver) markDeliveredLocked(guid WriterGUID, seq uint64) bool {
	if r.delivered == nil {
		r.delivered = make(map[WriterGUID]map[uint64]struct{})
	}
	delivered, ok := r.delivered[guid]
	if !ok {
		delivered = make(map[uint64]struct{})
		r.delivered[guid] = delivered
	}
	_, dup := delivered[seq]
	if dup {
		return true
	}
	delivered[seq] = struct{}{}
	if len(delivered) <= 2*deliveredCap {
		return false
	}
	hi := max(r.last[guid], seq)
	var floor uint64
	if hi > deliveredCap {
		floor = hi - deliveredCap
	}
	kept := make(map[uint64]struct{}, deliveredCap)
	for s := range delivered {
		if s >= floor {
			kept[s] = struct{}{}
		}
	}
	r.delivered[guid] = kept
	return false
}

// trackOldSequenceLocked handles one sequence at or below the high-water.
//
// A duplicate below the delivered window was forgotten and drops as stale
// without re-delivering or decrementing lost. A repair inside the window
// delivers and un-counts one loss; a true redelivery drops stale. The
// caller must hold mu for write.
func (r *DataReceiver) trackOldSequenceLocked(guid WriterGUID, seq, last uint64) (WriterGUID, bool, error) {
	var none WriterGUID
	floor := uint64(0)
	if last > deliveredCap {
		floor = last - deliveredCap
	}
	if seq < floor {
		r.drops++

		return none, false, fmt.Errorf("dds: stale seq %d last %d: %w", seq, last, ErrStaleSequence)
	}
	if r.markDeliveredLocked(guid, seq) {
		r.drops++

		return none, false, fmt.Errorf("dds: stale seq %d last %d: %w", seq, last, ErrStaleSequence)
	}
	if r.lost > 0 {
		r.lost--
	}

	return none, false, nil
}

// trackSequenceLocked advances per-writer sequence tracking for one
// sample. The caller must hold mu for write.
//
// First sight installs the sequence with no lost count. Older or
// already-delivered sequences refuse as stale and count a drop. A
// forward jump past last plus one adds the gap to the lost counter.
// The returned victim reports a table eviction for the caller to log
// after unlock.
func (r *DataReceiver) trackSequenceLocked(guid WriterGUID, seq uint64) (WriterGUID, bool, error) {
	var none WriterGUID
	if r.last == nil {
		r.last = make(map[WriterGUID]uint64)
	}
	if r.delivered == nil {
		r.delivered = make(map[WriterGUID]map[uint64]struct{})
	}
	last, seen := r.last[guid]
	if !seen {
		return r.installFirstSequenceLocked(guid, seq)
	}

	if seq <= last {
		return r.trackOldSequenceLocked(guid, seq, last)
	}

	if r.markDeliveredLocked(guid, seq) {
		r.drops++

		return none, false, fmt.Errorf("dds: stale seq %d last %d: %w", seq, last, ErrStaleSequence)
	}

	if seq > last+1 {
		r.lost += seq - last - 1
	}

	r.last[guid] = seq

	return none, false, nil
}

// installFirstSequenceLocked records the first sample from a writer with
// no lost count. Eviction reports its victim for the caller to log after
// unlock. Callers must hold mu for write.
func (r *DataReceiver) installFirstSequenceLocked(guid WriterGUID, seq uint64) (WriterGUID, bool, error) {
	var none WriterGUID
	if len(r.last) >= maxTrackedWriters {
		for victim := range r.last {
			if victim == guid {
				continue
			}
			delete(r.last, victim)
			delete(r.plainNack, victim)
			delete(r.lively, victim)
			delete(r.provisional, victim)
			delete(r.delivered, victim)
			delete(r.writerLively, victim)
			delete(r.writerRouteKeys, victim)
			r.drops++
			r.last[guid] = seq
			r.delivered[guid] = map[uint64]struct{}{seq: {}}

			return victim, true, nil
		}
	}
	r.last[guid] = seq
	r.delivered[guid] = map[uint64]struct{}{seq: {}}

	return none, false, nil
}

// logTakeEvict records one table eviction after the caller unlocked.
func logTakeEvict(victim WriterGUID) {
	log.Printf("dds: take table full evict guid=%x", victim)
}

// decodedFrame holds one parsed DATA frame.
//
// The envelope aliases the input frame. The caller must copy user bytes out
// before reusing the input.
type decodedFrame struct {
	guid     WriterGUID
	seq      uint64
	ddsTopic string
	typeName string
	userLen  uint32
	envelope []byte
}

// encodeFrame builds one DATA frame from its parts.
//
// The caller supplies the DDS topic already mapped via TopicName, the opaque
// IDL type name, the original user length, and the envelope from
// types.MarshalMessage. Lengths are stored little endian. The GUID is copied
// verbatim. Sequence zero is rejected. Empty DDS topic and over cap lengths
// are rejected.
func encodeFrame(guid WriterGUID, seq uint64, ddsTopic, typeName string, userLen uint32, envelope []byte) ([]byte, error) {
	if seq == 0 {
		return nil, fmt.Errorf("dds: encode sequence 0: %w", ErrInvalidFrame)
	}

	if len(ddsTopic) == 0 || len(ddsTopic) > maxTopicLen {
		return nil, fmt.Errorf("dds: encode topic length %d: %w", len(ddsTopic), ErrInvalidFrame)
	}

	if len(typeName) > maxTypeLen {
		return nil, fmt.Errorf("dds: encode type length %d: %w", len(typeName), ErrInvalidFrame)
	}

	if uint64(userLen) > uint64(maxPayloadLen) {
		return nil, fmt.Errorf("dds: encode user length %d above cap %d: %w", userLen, maxPayloadLen, ErrInvalidFrame)
	}

	if len(envelope) < types.HeaderSize {
		return nil, fmt.Errorf("dds: encode envelope length %d below header %d: %w", len(envelope), types.HeaderSize, ErrTruncated)
	}

	total := frameFixedSize + len(ddsTopic) + len(typeName) + len(envelope)
	out := make([]byte, 0, total)
	out = append(out, guid[:]...)

	var seqBuf [seqSize]byte

	binary.LittleEndian.PutUint64(seqBuf[:], seq)
	out = append(out, seqBuf[:]...)

	var lenBuf [lenSize]byte

	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(ddsTopic))) //nolint:gosec // G115: length checked against maxTopicLen above
	out = append(out, lenBuf[:]...)

	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(typeName))) //nolint:gosec // G115: length checked against maxTypeLen above
	out = append(out, lenBuf[:]...)

	binary.LittleEndian.PutUint32(lenBuf[:], userLen)
	out = append(out, lenBuf[:]...)

	out = append(out, ddsTopic...)
	out = append(out, typeName...)
	out = append(out, envelope...)

	return out, nil
}

// decodeFrame parses one DATA frame without panicking on short input.
//
// It validates the fixed header, rejects sequence zero, bounds each length
// against its cap, and checks that topic plus type plus envelope header all
// fit before slicing. The returned envelope aliases the input frame.
func decodeFrame(frame []byte) (decodedFrame, error) {
	var empty decodedFrame

	if len(frame) < frameFixedSize {
		return empty, fmt.Errorf("dds: decode need %d have %d: %w", frameFixedSize, len(frame), ErrTruncated)
	}

	var guid WriterGUID

	copy(guid[:], frame[0:guidSize])

	seq := binary.LittleEndian.Uint64(frame[guidSize : guidSize+seqSize])
	if seq == 0 {
		return empty, fmt.Errorf("dds: decode sequence 0: %w", ErrInvalidFrame)
	}

	topicLen := binary.LittleEndian.Uint32(frame[guidSize+seqSize : guidSize+seqSize+lenSize])
	typeLen := binary.LittleEndian.Uint32(frame[guidSize+seqSize+lenSize : guidSize+seqSize+lenSize*2])
	userLen := binary.LittleEndian.Uint32(frame[guidSize+seqSize+lenSize*2 : frameFixedSize])

	if topicLen == 0 || topicLen > maxTopicLen {
		return empty, fmt.Errorf("dds: decode topic length %d: %w", topicLen, ErrInvalidFrame)
	}

	if typeLen > maxTypeLen {
		return empty, fmt.Errorf("dds: decode type length %d: %w", typeLen, ErrInvalidFrame)
	}

	if userLen > maxPayloadLen {
		return empty, fmt.Errorf("dds: decode user length %d above cap %d: %w", userLen, maxPayloadLen, ErrInvalidFrame)
	}

	need := uint64(frameFixedSize) + uint64(topicLen) + uint64(typeLen) + uint64(types.HeaderSize)
	if uint64(len(frame)) < need {
		return empty, fmt.Errorf("dds: decode truncated need %d have %d: %w", need, len(frame), ErrTruncated)
	}

	off := frameFixedSize
	topicEnd := off + int(topicLen)
	typeEnd := topicEnd + int(typeLen)

	topicBytes := frame[off:topicEnd]
	typeBytes := frame[topicEnd:typeEnd]
	envelope := frame[typeEnd:]

	if len(envelope) < types.HeaderSize {
		return empty, fmt.Errorf("dds: decode envelope need %d have %d: %w", types.HeaderSize, len(envelope), ErrTruncated)
	}

	out := decodedFrame{
		guid:     guid,
		seq:      seq,
		ddsTopic: string(topicBytes),
		typeName: string(typeBytes),
		userLen:  userLen,
		envelope: envelope,
	}

	return out, nil
}

// validateEnvelopePayload checks the envelope header plus user length.
//
// It runs types.UnmarshalMessage to validate the 4 byte header before
// parsing and returns the payload view after the header, including any zero
// pad tail. Empty user length requires at least one dummy byte starting
// with zero. Nonempty user length requires the view to hold that many bytes.
// The returned slice aliases the envelope input.
func validateEnvelopePayload(envelope []byte, userLen uint32) ([]byte, error) {
	var m types.Metrics

	payload, _, err := types.UnmarshalMessage(envelope, &m)
	if err != nil {
		return nil, fmt.Errorf("dds: envelope header: %w", err)
	}

	if userLen == 0 {
		if len(payload) < 1 {
			return nil, fmt.Errorf("dds: envelope dummy missing have %d: %w", len(payload), ErrTruncated)
		}

		if payload[0] != 0x00 {
			return nil, fmt.Errorf("dds: envelope dummy 0x%02x: %w", payload[0], ErrInvalidFrame)
		}

		return payload, nil
	}

	if uint64(len(payload)) < uint64(userLen) {
		return nil, fmt.Errorf("dds: envelope need %d have %d: %w", userLen, len(payload), ErrTruncated)
	}

	return payload, nil
}

// validateRTPSFrame runs Take path validation without sequence tracking.
//
// It reuses decodeFrame length checks, validateEnvelopePayload header plus
// length checks, and ParseTopicName demangling. Sequence values are checked
// for nonzero but ordering is left to Take. Envelope header and topic
// errors that lack a sentinel are mapped to ErrInvalidFrame so callers can
// rely on errors.Is for ErrTruncated or ErrInvalidFrame.
func validateRTPSFrame(frame []byte) error {
	decoded, err := decodeFrame(frame)
	if err != nil {
		return err
	}

	_, err = validateEnvelopePayload(decoded.envelope, decoded.userLen)
	if err != nil {
		if errors.Is(err, ErrTruncated) || errors.Is(err, ErrInvalidFrame) {
			return fmt.Errorf("dds: rtps validate envelope: %w", err)
		}

		return fmt.Errorf("dds: rtps validate envelope: %w", errors.Join(err, ErrInvalidFrame))
	}

	_, _, err = ParseTopicName(decoded.ddsTopic)
	if err != nil {
		return fmt.Errorf("dds: rtps validate topic: %w", errors.Join(err, ErrInvalidFrame))
	}

	return nil
}

// copyValidatedRTPSPayload validates one RTPS payload and returns an owned copy.
//
// It shares validateRTPSFrame checks plus copy logic used by Marshal and
// Parse paths so both directions enforce identical Take path validation
// without sequence tracking. Callers wrap errors with their marshal or
// parse operation prefix.
func copyValidatedRTPSPayload(payload []byte) ([]byte, error) {
	err := validateRTPSFrame(payload)
	if err != nil {
		return nil, err
	}

	out := make([]byte, len(payload))
	copy(out, payload)

	return out, nil
}

// MarshalRTPSPayload validates one DATA v1 frame and returns an owned copy for RTPS.
//
// The returned bytes embed verbatim as the payload of one RTPS DATA
// submessage inside one RTPS message. Validation reuses the Take path
// length checks via decodeFrame plus envelope checks plus topic parsing,
// without sequence tracking. Invalid input reports ErrTruncated or
// ErrInvalidFrame. The result is newly owned; mutating frame after return
// does not affect it and the caller may mutate the result.
func MarshalRTPSPayload(frame []byte) ([]byte, error) {
	out, err := copyValidatedRTPSPayload(frame)
	if err != nil {
		return nil, fmt.Errorf("dds: marshal rtps payload: %w", err)
	}

	return out, nil
}

// ParseRTPSPayload validates one RTPS DATA payload and returns an owned copy for Take.
//
// The input is one DATA v1 frame carried verbatim as an RTPS DATA payload.
// Validation matches MarshalRTPSPayload with the same Take path checks.
// Invalid input reports ErrTruncated or ErrInvalidFrame. The result is
// newly owned and ready for Take; mutating payload after return does not
// affect it and the caller may mutate the result.
func ParseRTPSPayload(payload []byte) ([]byte, error) {
	out, err := copyValidatedRTPSPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("dds: parse rtps payload: %w", err)
	}

	return out, nil
}
