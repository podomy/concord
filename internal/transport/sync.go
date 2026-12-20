// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/logs"
)

const (
	defaultSyncLimit = 100
	maxSyncLimit     = 1000
)

// SyncRequest asks the peer for journal events after Cursor.
type SyncRequest struct {
	// Cursor is the caller's position in the peer's journal. Empty
	// means from the start.
	Cursor string `json:"cursor"`
	Limit  int    `json:"limit"`
}

// SyncResponse returns one journal page and the next cursor.
type SyncResponse struct {
	// NextCursor is the cursor to send with the next request. Empty
	// means the peer had nothing new.
	NextCursor string          `json:"next_cursor"`
	Events     []journal.Event `json:"events"`
}

// postSync serves one journal page after the request cursor. A nil index
// serves from full scans, which is today's behavior without the offset
// fast path. It logs nothing; serveSyncPage carries the logger.
//
//nolint:unparam // the (w, r, index) shape is pinned by existing tests; production passes the live index through serveSyncPage.
func postSync(w http.ResponseWriter, r *http.Request, index *offsetIndex) {
	serveSyncPage(w, r, index, nil)
}

// writeSyncLoadError reports a loadSyncPage failure. Transient
// cancellations answer 503 so the caller retries over a fresh
// session; anything else fails 500.
func writeSyncLoadError(w http.ResponseWriter, logger *logs.Logger, cursor string, err error) {
	msg := "sync failed"
	code := http.StatusInternalServerError
	trans := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	if trans {
		msg = "sync unavailable"
		code = http.StatusServiceUnavailable
	}
	if logger == nil {
		http.Error(w, msg, code)
		return
	}
	if trans {
		logger.Warn("sync load transient", logs.Error(err), logs.String("cursor", cursor))
	} else {
		logger.Error("sync load failed", logs.Error(err), logs.String("cursor", cursor))
	}
	http.Error(w, msg, code)
}

// serveSyncPage serves one journal page after the request cursor with a
// logger for outbound validation. A bad count or an unbound cursor with no
// drops fails 500; malformed events are dropped with a warn count and the
// cursor rebinds to the surviving tail instead of failing the page. An
// all-dropped page echoes the request cursor so the client reads it as
// nothing-new.
func serveSyncPage(w http.ResponseWriter, r *http.Request, index *offsetIndex, logger *logs.Logger) {
	if logger == nil {
		logger = logs.NewNop()
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB cap.

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req SyncRequest
	derr := dec.Decode(&req)
	if derr != nil {
		http.Error(w, "sync failed", http.StatusBadRequest)
		return
	}
	// Reject trailing garbage after the first JSON value: one value per
	// body, no concatenation. A clean body decodes to EOF here; any extra
	// value or syntax error fails closed.
	var extra json.RawMessage
	terr := dec.Decode(&extra)
	if terr != io.EOF {
		http.Error(w, "sync failed", http.StatusBadRequest)
		return
	}

	// Cursor shape is rejected early: a non-UUID, non-empty cursor can
	// never name an event. Normalizing it to from-start would let a peer
	// force an unthrottled full scan per request by minting a fresh bogus
	// cursor each time, bypassing the scan gate that only sees the
	// normalized empty cursor. Fail closed with 400 instead; honest
	// clients send empty or a UUID, so nothing legitimate breaks.
	if !syncCursorShapeOK(req.Cursor) {
		http.Error(w, "bad cursor", http.StatusBadRequest)
		return
	}

	limit := req.Limit
	if limit <= 0 {
		limit = defaultSyncLimit
	}
	if limit > maxSyncLimit {
		http.Error(w, "limit is too large (>1000)", http.StatusBadRequest)
		return
	}

	events, nextCursor, err := loadSyncPageLogged(r.Context(), index, req.Cursor, limit, logger)
	if err != nil {
		writeSyncLoadError(w, logger, req.Cursor, err)
		return
	}

	filtered, dropped, firstReason, verr := checkOutboundPage(events, nextCursor)
	if verr != nil {
		logger.Error("sync page invalid", logs.Error(verr), logs.Int("events", len(events)))
		http.Error(w, "sync failed", http.StatusInternalServerError)
		return
	}
	if dropped > 0 {
		logger.Warn("sync dropped invalid events",
			logs.Int("dropped", dropped),
			logs.Error(firstReason),
			logs.Int("served", len(filtered)),
		)
	}

	out := normalizeCursor(req.Cursor)
	if len(filtered) > 0 {
		// Survivors keep order, so the tail is the resume point. When
		// nothing dropped this equals nextCursor; after drops it moves
		// past the corruption instead of sticking on it.
		out = filtered[len(filtered)-1].ID.String()
	}

	resp := SyncResponse{
		Events:     filtered,
		NextCursor: out,
	}

	w.Header().Set("Content-Type", "application/json")
	encErr := json.NewEncoder(w).Encode(resp)
	if encErr != nil {
		http.Error(w, "sync failed", http.StatusInternalServerError)
		return
	}
}

// syncCursorShapeOK reports whether cursor is empty or a UUID. A
// non-UUID, non-empty cursor can never name an event, so the HTTP
// layer rejects it before any scan-gate accounting sees it.
func syncCursorShapeOK(cursor string) bool {
	if cursor == "" {
		return true
	}
	_, err := uuid.Parse(cursor)
	return err == nil
}

// normalizeCursor maps a non-UUID cursor to from-start and canonicalizes
// a valid one to parsed.String() form (lowercase, unbraced). A cursor that
// is not a UUID can never match an event id, so serving from the start in
// one pass avoids a miss-discovery scan plus a second scan. Canonical form
// matters because index lookups and skip comparisons use event.ID.String():
// an uppercase or braced cursor that kept its raw spelling would miss the
// index and force a gated full scan (or worse, read as unknown).
func normalizeCursor(cursor string) string {
	if cursor == "" {
		return ""
	}
	parsed, err := uuid.Parse(cursor)
	if err != nil {
		return ""
	}
	return parsed.String()
}

// openJournalReader opens the local journal for serving. It is a variable
// so tests can count opens without touching the reader package: the
// unknown-cursor path must serve from one handle, never two.
var openJournalReader = journalreader.OpenJSONLReader

// minFullScanInterval is the minimum gap between full journal scans
// process-wide. Sequential pagination uses a fresh cursor per page and never
// trips; peers stuck on bogus cursors share one scan per interval
// instead of one per tick. Indexed seeks are cheap and never gated.
const minFullScanInterval = 30 * time.Second

// scanGateWarnInterval bounds denial logging process-wide: at most
// one Warn per interval when a full scan is denied, so a peer stuck
// on a bogus cursor cannot spam the log once per tick, and distinct
// bogus cursors share the same global budget as the gate itself.
const scanGateWarnInterval = time.Minute

// scanGate throttles full journal scans process-wide. Unknown
// cursors are the expensive path (a full scan to EOF), and an
// authenticated peer minting a fresh cursor per request would walk
// straight past a per-cursor gate, so the throttle is global: one
// full scan per interval regardless of cursor. It also rate-limits
// the denial Warn globally (see warnThrottled). The zero value is
// not usable; build one with newScanGate. It is safe for concurrent use.
type scanGate struct {
	mu sync.Mutex
	// lastScanAt stamps the most recently completed-start full scan.
	// It is only written by stamp, when a scan actually runs after
	// its journal open succeeded; allow only peeks at it.
	lastScanAt time.Time
	hasRun     bool
	// lastDenyLog stamps the most recent denial Warn; hasDenyLogged
	// guards the zero value. Global by design, matching lastScanAt/hasRun.
	lastDenyLog   time.Time
	hasDenyLogged bool
	interval      time.Duration
	now           func() time.Time
}

// newScanGate builds a throttle with the given minimum interval and clock.
// The clock is injectable so tests can prove throttling without sleeping.
func newScanGate(interval time.Duration, now func() time.Time) *scanGate {
	return &scanGate{interval: interval, now: now}
}

// allow reports whether a full journal scan may proceed. It is a
// peek only: it never stamps lastScanAt. The empty cursor always
// passes: from-start is the honest bootstrap path, not a miss. Other
// cursors pass once per interval process-wide; repeats are denied
// until the interval lapses, and the caller serves an empty echo
// instead. The scan itself stamps via stamp once it actually runs
// (after its journal open succeeds), so a failed open cannot burn
// the interval slot for an honest cursor.
func (g *scanGate) allow(cursor string) bool {
	if cursor == "" {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.hasRun {
		return true
	}
	return g.now().Sub(g.lastScanAt) >= g.interval
}

// stamp records that a gated full scan actually ran. Callers invoke
// it at the scan execution point, after the journal reader opened
// successfully, never at gate-check time. It is safe for concurrent
// use; concurrent gated scans that both peeked before either stamped
// each stamp in turn, so the interval still throttles from the last.
func (g *scanGate) stamp() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastScanAt = g.now()
	g.hasRun = true
}

// warnThrottled logs a scan denial at most once per
// scanGateWarnInterval process-wide. The budget is global, like
// allow itself: a flood of distinct bogus cursors shares one line
// per interval instead of one per cursor, and a denied scan (which
// serves an empty echo indistinguishable from up-to-date) stays
// observable without spamming. A nil logger stays a no-op and
// stamps nothing, matching the postSync path that logs nothing.
// The denied cursor and the gate interval ride along so throttled
// peers are distinguishable in the log.
func (g *scanGate) warnThrottled(logger *logs.Logger, cursor string) {
	if logger == nil {
		return
	}
	g.mu.Lock()
	now := g.now()
	if g.hasDenyLogged && now.Sub(g.lastDenyLog) < scanGateWarnInterval {
		g.mu.Unlock()
		return
	}
	g.lastDenyLog = now
	g.hasDenyLogged = true
	interval := g.interval
	g.mu.Unlock()
	logger.Warn("sync full scan throttled",
		logs.String("cursor", cursor),
		logs.Int("gate_interval_seconds", int(interval/time.Second)),
	)
}

// fullScanGate is the process-wide throttle for repeat full scans.
var fullScanGate = newScanGate(minFullScanInterval, time.Now)

// checkOutboundPage validates a page the server is about to encode. Count
// faults fail the page: they prove a server bug. Malformed events are
// skipped with a drop count instead: one corrupt journal line must not
// wedge every peer behind it. Survivors keep order; the caller rebinds
// NextCursor to the surviving tail, or echoes the request cursor when
// nothing survives. Binding is enforced only when nothing was dropped: a
// surviving tail legitimately moves the cursor off the dropped original,
// which is progress past corruption, not a redirect.
func checkOutboundPage(events []journal.Event, next string) (filtered []journal.Event, dropped int, firstReason, err error) {
	if len(events) > maxSyncLimit {
		return nil, 0, nil, fmt.Errorf("sync page holds %d events, over max %d", len(events), maxSyncLimit)
	}
	if next != "" {
		_, perr := uuid.Parse(next)
		if perr != nil {
			return nil, 0, nil, fmt.Errorf("sync page next cursor: %w", perr)
		}
	}
	var nobody netip.AddrPort
	seen := make(map[uuid.UUID]struct{}, len(events))
	filtered = make([]journal.Event, 0, len(events))
	for i := range events {
		verr := validateSyncEvent(nobody, &events[i], i, seen)
		if verr != nil {
			dropped++
			if firstReason == nil {
				firstReason = verr
			}
			continue
		}
		filtered = append(filtered, events[i])
	}
	if dropped == 0 && len(filtered) > 0 && next != filtered[len(filtered)-1].ID.String() {
		return nil, 0, nil, fmt.Errorf("sync page next cursor %q does not match last event %s", next, filtered[len(filtered)-1].ID)
	}
	return filtered, dropped, firstReason, nil
}

// loadSyncPage opens the journal once and returns one page after cursor.
// See loadSyncPageLogged; this wrapper drops denial logging entirely.
//
//nolint:unparam // the wrapper shape is pinned by existing tests; production passes the request limit through serveSyncPage.
func loadSyncPage(ctx context.Context, index *offsetIndex, cursor string, limit int) ([]journal.Event, string, error) {
	return loadSyncPageLogged(ctx, index, cursor, limit, nil)
}

// loadSyncPageLogged returns one page after cursor, with a logger for
// scan-gate denials. A usable index entry seeks straight to the cursor;
// any miss or mismatch falls back to a full scan on the same handle
// after rewinding, never a second open. A nil index scans directly. An
// unknown cursor falls back to a from-start page so clients cannot
// stick on a bogus or obsolete cursor.
//
// Cursor shape is validated first: a non-UUID cursor can never match an
// event id, so it serves from the start in a single pass with no
// miss-discovery scan. Repeat full scans are throttled by fullScanGate;
// a denied scan serves an empty echo in canonical (normalizeCursor)
// form, so a non-canonical valid UUID echoes its lowercase unbraced
// spelling. The gate sees the raw cursor before normalization, so a
// stream of fresh bogus cursors cannot bypass the throttle by
// collapsing to the empty cursor that always passes. The HTTP layer
// rejects such cursors with 400 outright; this gate is defense in
// depth for internal callers.
//
// The full-scan gate is consulted (peek only) before the journal
// reader opens whenever the request cannot be served by the offset
// index: a denied scan never touches the journal file. The one
// exception is an index probe miss on the indexed path, where the
// reader had to open to verify the (stale) entry; the fallback scan
// on that handle is still gated before it runs. The gate stamp lands
// inside scanPageOnReader, after a successful open, so failed opens
// and empty journals never burn the interval slot. Denials serve an
// empty echo (reading exactly like an up-to-date peer, hence the
// rate-limited Warn that keeps throttled peers distinguishable).
func loadSyncPageLogged(ctx context.Context, index *offsetIndex, cursor string, limit int, logger *logs.Logger) ([]journal.Event, string, error) {
	rawCursor := cursor
	cursor = normalizeCursor(cursor)

	// Indexed seeks are cheap and never gated: only peek whether an
	// index entry exists (no reader needed for the lookup itself).
	_, indexed := indexEntry(index, cursor)
	if !indexed {
		if !fullScanGate.allow(rawCursor) {
			fullScanGate.warnThrottled(logger, rawCursor)
			return []journal.Event{}, cursor, nil
		}
		return loadSyncPageScan(ctx, index, cursor, limit, rawCursor != "")
	}

	reader, empty, err := openSyncJournal()
	if err != nil {
		return nil, "", err
	}
	if empty {
		return []journal.Event{}, "", nil
	}
	defer func() { _ = reader.Close() }() //nolint:errcheck // best-effort

	events, next, ok, err := probeIndex(ctx, reader, index, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	if ok {
		return events, next, nil
	}

	// Index miss: the fallback full scan is gated (peek) before it
	// runs; scanPageOnReader stamps once the scan actually runs on
	// this already-open handle.
	if !fullScanGate.allow(rawCursor) {
		fullScanGate.warnThrottled(logger, rawCursor)
		return []journal.Event{}, cursor, nil
	}
	return scanPageOnReader(ctx, reader, index, cursor, limit, rawCursor != "")
}

// indexEntry peeks one offset-index entry without opening the reader.
// A nil index or an empty cursor never has an entry.
func indexEntry(index *offsetIndex, cursor string) (int64, bool) {
	if index == nil || cursor == "" {
		return 0, false
	}
	return index.lookup(cursor)
}

// loadSyncPageScan opens the journal and serves one full-scan page on
// it. The caller already passed the scan gate peek; gated scans stamp
// inside scanPageOnReader, after this open succeeds and the journal
// is non-empty, so a failed open burns no interval slot.
func loadSyncPageScan(ctx context.Context, index *offsetIndex, cursor string, limit int, gated bool) ([]journal.Event, string, error) {
	reader, empty, err := openSyncJournal()
	if err != nil {
		return nil, "", err
	}
	if empty {
		return []journal.Event{}, "", nil
	}
	defer func() { _ = reader.Close() }() //nolint:errcheck // best-effort
	return scanPageOnReader(ctx, reader, index, cursor, limit, gated)
}

// scanPageOnReader serves one full-scan page on an already open
// reader, falling back to from-start on the same handle when a
// non-empty cursor never appears. A gated scan stamps the scan gate
// here, at the execution point; from-start (non-gated) scans never
// stamp, preserving the always-allowed bootstrap path.
func scanPageOnReader(ctx context.Context, reader *journalreader.JSONLReader, index *offsetIndex, cursor string, limit int, gated bool) ([]journal.Event, string, error) {
	if gated {
		fullScanGate.stamp()
	}
	events, next, found, observed, err := readJournalPage(ctx, reader, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	recordObserved(index, observed)
	if found || cursor == "" {
		return events, next, nil
	}

	// Valid-but-unknown cursor: the first scan proved the miss, so serve
	// from the start on this same handle.
	return serveUnknownFromStart(ctx, reader, index, limit)
}

// openSyncJournal opens the journal for one page serve. A missing
// journal reports empty=true with no error: no local events yet means
// an empty page (200 with Events:[] and empty NextCursor) instead of
// a 500. Only not-exist takes that path; real open errors such as
// permissions still fail. errors.Is is used because the reader wraps
// the open error and os.IsNotExist does not traverse wrap chains.
func openSyncJournal() (reader *journalreader.JSONLReader, empty bool, err error) {
	reader, err = openJournalReader()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("open journal: %w", err)
	}
	return reader, false, nil
}

// serveUnknownFromStart pages from the start on an already open reader
// after a miss-discovery scan proved the cursor unknown. It shares the
// handle instead of opening the journal twice.
func serveUnknownFromStart(ctx context.Context, reader *journalreader.JSONLReader, index *offsetIndex, limit int) ([]journal.Event, string, error) {
	err := reader.SeekTo(0)
	if err != nil {
		return nil, "", fmt.Errorf("seek journal: %w", err)
	}

	events, next, _, observed, err := readJournalPage(ctx, reader, "", limit)
	if err != nil {
		return nil, "", err
	}
	recordObserved(index, observed)
	return events, next, nil
}

// probeIndex serves one indexed page on an already open reader and reports
// hit=true with the page. On a miss it rewinds the reader to the start so
// the caller falls back to a full scan on the same handle. A nil index or
// an empty cursor skips probing: the full scan knows how.
func probeIndex(ctx context.Context, reader *journalreader.JSONLReader, index *offsetIndex, cursor string, limit int) (events []journal.Event, next string, hit bool, err error) {
	if index == nil || cursor == "" {
		return nil, "", false, nil
	}
	events, next, ok, serr := serveIndexedPage(ctx, reader, index, cursor, limit)
	if serr != nil {
		return nil, "", false, serr
	}
	if ok {
		return events, next, true, nil
	}
	// Miss: the reader sits mid-file after the probe, so rewind for the
	// full scan below on this same handle.
	err = reader.SeekTo(0)
	if err != nil {
		return nil, "", false, fmt.Errorf("seek journal: %w", err)
	}
	return nil, "", false, nil
}

// serveIndexedPage serves one page through the offset index on an already
// open reader. It reports ok=false when the index has no usable entry, so
// the caller rewinds the same handle and falls back to a full scan. File
// content is always verified: the event at the stored offset must carry
// the cursor id, otherwise the entry is stale and gets healed with the
// true offset of whatever sits there now.
func serveIndexedPage(ctx context.Context, reader *journalreader.JSONLReader, index *offsetIndex, cursor string, limit int) (events []journal.Event, next string, ok bool, err error) {
	// No entry, corrupt value, or unloadable store: the full scan knows how.
	offset, found := index.lookup(cursor)
	if !found {
		return nil, "", false, nil
	}

	// Jump straight to the stored byte instead of scanning for it.
	serr := reader.SeekTo(offset)
	if serr != nil {
		return nil, "", false, fmt.Errorf("seek journal: %w", serr)
	}

	// The byte is only a hint until the event there proves the cursor id.
	event, start, ok, verr := verifyCursor(ctx, reader, index, cursor)
	if verr != nil {
		return nil, "", false, verr
	}
	if !ok {
		return nil, "", false, nil
	}

	// Proven: read the page forward and remember everything walked.
	observed := map[uuid.UUID]int64{event.ID: start}
	var walked map[uuid.UUID]int64
	events, walked, rerr := readPageForward(ctx, reader, limit)
	if rerr != nil {
		return nil, "", false, rerr
	}
	maps.Copy(observed, walked)
	recordObserved(index, observed)

	next = cursor
	if len(events) > 0 {
		next = events[len(events)-1].ID.String()
	}
	return events, next, true, nil
}

// verifyCursor reads the event at the reader's current position and checks
// it carries cursor. A mismatch means the index entry is stale, so it heals
// the entry with the true offset of whatever sits there now and reports
// ok=false for a full-scan fallback.
func verifyCursor(ctx context.Context, reader *journalreader.JSONLReader, index *offsetIndex, cursor string) (event *journal.Event, start int64, ok bool, err error) {
	event, start, err = reader.ReadWithOffset(ctx)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, 0, false, nil
		}
		return nil, 0, false, fmt.Errorf("read journal: %w", err)
	}
	if event.ID.String() != cursor {
		recordObserved(index, map[uuid.UUID]int64{event.ID: start})
		return nil, 0, false, nil
	}
	return event, start, true, nil
}

// maxSyncPageBytes caps the encoded size of one served page at about
// 512 KiB. Pages complete inside the fixed write timeouts instead of
// growing with the event limit; the client resumes with NextCursor. At
// least one event always ships, so a single giant event degrades to
// one-per-page instead of stalling the cursor.
//
// TLA drift note (no model edits): the model has no page-size bound;
// the budget only narrows served pages, never the wire format.
const maxSyncPageBytes = 512 << 10

// readPageForward reads up to limit events from the reader's current position
// and reports every walked offset for the index. The reader must already sit
// right after the verified cursor event. Collection also stops past the
// byte budget: the over-budget event is rewound, not skipped, so the next
// page starts with it.
func readPageForward(ctx context.Context, reader *journalreader.JSONLReader, limit int) (events []journal.Event, walked map[uuid.UUID]int64, err error) {
	events = make([]journal.Event, 0, limit)
	walked = make(map[uuid.UUID]int64)
	budget := 0
	for len(events) < limit {
		var ev *journal.Event
		var off int64
		ev, off, err = reader.ReadWithOffset(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return events, walked, nil
			}
			return nil, nil, fmt.Errorf("read journal: %w", err)
		}
		raw, merr := json.Marshal(ev)
		if merr != nil {
			return nil, nil, fmt.Errorf("marshal journal event: %w", merr)
		}
		if len(events) > 0 && budget+len(raw) > maxSyncPageBytes {
			serr := reader.SeekTo(off)
			if serr != nil {
				return nil, nil, fmt.Errorf("seek journal: %w", serr)
			}
			break
		}
		budget += len(raw)
		events = append(events, *ev)
		walked[ev.ID] = off
	}
	return events, walked, nil
}

// recordObserved stores walked offsets in the index. A nil index skips.
// Write failures are best-effort: the index is advisory, so a missed write
// only means the next request scans again.
func recordObserved(index *offsetIndex, observed map[uuid.UUID]int64) {
	if index == nil || len(observed) == 0 {
		return
	}
	_ = index.record(observed) //nolint:errcheck // advisory index, retry next request
}

// readJournalPage scans reader from the current position, skips through cursor
// (exclusive), and returns up to limit events. It also reports the byte offset
// of every event actually read, so the caller can feed the offset index.
//
// found is false only when a non-empty cursor never appears: unknown or
// obsolete. next is the last event id in the page, or the cursor itself
// when the page is empty.
func readJournalPage(
	ctx context.Context,
	reader *journalreader.JSONLReader,
	cursor string,
	limit int,
) (events []journal.Event, next string, found bool, observed map[uuid.UUID]int64, err error) {
	events = make([]journal.Event, 0, limit)
	observed = make(map[uuid.UUID]int64)
	next = cursor

	// A cursor names the last event already seen; the page starts behind it.
	// An empty cursor skips nothing: first contact starts at event zero.
	if cursor != "" {
		reached, serr := skipThroughCursor(ctx, reader, cursor, observed)
		if serr != nil {
			return nil, "", false, nil, serr
		}
		if !reached {
			return events, next, false, observed, nil
		}
	}

	// Collect the page and remember everything walked.
	var walked map[uuid.UUID]int64
	events, walked, err = readPageForward(ctx, reader, limit)
	if err != nil {
		return nil, "", false, nil, err
	}
	maps.Copy(observed, walked)

	if len(events) > 0 {
		next = events[len(events)-1].ID.String()
	}
	return events, next, true, observed, nil
}

// skipThroughCursor reads until the cursor event appears, recording every
// walked offset. It reports false when the file ends first: the cursor is
// unknown or obsolete and the caller falls back to a from-start page.
func skipThroughCursor(ctx context.Context, reader *journalreader.JSONLReader, cursor string, observed map[uuid.UUID]int64) (bool, error) {
	for {
		event, offset, err := reader.ReadWithOffset(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, fmt.Errorf("read journal: %w", err)
		}
		observed[event.ID] = offset
		if event.ID.String() == cursor {
			return true, nil
		}
	}
}
