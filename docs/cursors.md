# Journal Sync, Cursors, and the Serving Index

Every node holds the full journal, but no node is told when a peer appends. So each node polls every alive peer
every 5 seconds and pulls whatever journal events it has not seen yet, up to 100 per request.

**Warning:** the **wire cursor** (`transport.SyncRequest.Cursor` in a pull request, `SyncResponse.NextCursor` in the reply) has the same name as, but is distinct from, the local per-peer cursor defined below.

Do not conflate a **stale index** (the stale value lives in B's serving index) with an **unknown cursor** (the stale value lives in A's cursor); both end in a restart of the scan, and each mechanism is told once below.


## What a cursor is


**One string per peer.** A cursor is one string per peer: the id of
the last journal event already pulled from that peer. Nothing more.
It is a bookmark, not data.


* Node A holds cursor `evt-120` for peer B: A has everything of B’s up
  to and including `evt-120`.
* No entry for a peer means first contact: pull from B’s very first
  event.


**Persistence and fallback:** Cursors persist in bbolt (`synccursors`
bucket, `internal/peersync/cursors.go`), so a restart resumes
mid-history instead of re-pulling from event zero. A store load
failure falls back to empty cursors; idempotent apply discards the
overlap.

**Why cursors are not journaled:** Journaling them would flood the log with an event per peer per tick for state
no other node can use. They stay a plain bucket of peer id to cursor string, with no journal events.


## Pieces and where they live


| Job | What it does | Code |
| --- | --- | --- |
| Tick loop | Runs the tick loop, one pass of the polling loop. | `internal/peersync/loop.go` (`RunPullLoop`, `syncOne`) |
| Cursor store | Holds the per-peer positions and persists them in bbolt (the embedded local key-value store). | `internal/peersync/cursors.go` (`cursorSet`, `cursorStore`) |
| Page loader | Loads a page for a pull request. | `internal/transport/sync.go` (`postSync`, `loadSyncPage`, `loadIndexedPage`, `verifyCursor`) |
| Page reader | Reads a page from the journal file. | `internal/transport/sync.go` (`readPageForward`, `readJournalPage`, `skipThroughCursor`, `recordObserved`) |
| Handler setup | Wires the handler and starts the background build of the offset index. | `internal/transport/transport.go` (`buildSyncIndex`) |
| Line reader | Reports each journal line's start byte and jumps back to one by offset. | `internal/journalreader/jsonl_reader.go` (`ReadWithOffset`, `SeekTo`) |
| Index | Maps each event id to its byte offset in the journal. | `internal/transport/syncindex.go` (`offsetIndex`, `lookup`, `record`, `build`) |
| Pull and serve | The pull loop gets a `cursorStore` on the shared kv store (key-value store) and the transport gets an `offsetIndex` on the same store. | `internal/runtime/runtime.go` |


## One sync round, concretely


**One sync round, step by step:**

1. Sync Cursors (bbolt synccursors bucket) → cursor for B: evt-120 (last
   pulled event id) → Pull Loop (5s tick)

2. Pull Loop → SyncRequest{cursor, limit} POST /v1/sync {cursor: evt-120,
   limit: 100} → Transport Server (Noise :8443) on Peer B

3. Transport Server (Peer B) → offset index lookup(evt-120) in Offset Index (syncindex bucket) on Peer B, then one of two branches:
   - **Indexed branch:** exit conditions come first. A miss, a hit past EOF (discard the entry), or an id mismatch (record the true offset of the event found at the stored offset) leaves this branch and uses the fallback branch. Otherwise the lookup hit passes those checks, so Journal (journal.jsonl) on Peer B → one seek to the stored offset, verify the id there, then read forward evt-121..evt-220 → Transport Server (Peer B).
   - **Fallback branch (full scan):** Journal (journal.jsonl) on Peer B → skipThroughCursor, then readPageForward up to limit → Transport Server (Peer B)

4. Transport Server (Peer B) → SyncResponse{events, nextCursor} {events:
   [evt-121..evt-220], nextCursor: evt-220} → Pull Loop on Peer A

5. Pull Loop (Peer A) → append new events only (known ids skipped) → Local Journal
   (journal.jsonl) on Peer A and its views (local queryable state projected from journal events); advance in-memory cursor for B to evt-220

6. Pull Loop (Peer A) → persist evt-220 → Sync Cursors (bbolt synccursors bucket) on Peer A
   - Pull Loop owns the cursor store.


A later round after `evt-220` returns events 221 through 250, and the round after that returns an empty page
while A's cursor stays at `evt-250` instead of being cleared.

One page per peer per request, but a full page means more may wait, so the pull loop keeps going while pages
come back full, up to 10 pages per peer per tick. Steady state stays one page. A node 10,000 events behind
needs about 100 pages: at up to 10 pages per tick that is roughly 10 ticks, instead of 100 ticks at one page
per tick.


## The offset index (the serving index)

The offset index is the serving index. It is what lets the serving side find a cursor's position without re-reading the whole journal file. It is the `syncindex` bbolt bucket (bbolt is the embedded local key-value store). It maps each event id to the byte offset where that event's line starts in the journal:

1. `evt-118` → 0
2. `evt-119` → 312
3. `evt-120` → 627

On a hit, B seeks straight to the stored offset (627 for `evt-120`), verifies that the event there really is `evt-120`, and reads forward from there.

**Cost stays flat on a hit.** On the index-hit path, one lookup plus one seek replaces a full file scan, so a page costs at most 100 lines regardless of journal length. The fallback paths (lookup miss, id mismatch, EOF read, and the background build) may scan the whole journal.

**Advisory, never trusted blindly.** The event at the stored offset must carry the cursor id. If it does not, the serving cases below apply.

**Stale entries heal by overwrite on first use.** The concrete case is on the serving side: B (the server answering A's pull) holds the stale entry. B's journal was wiped and B was reinstalled, so B has a new, shorter file but its old index still says `evt-250` is at offset 81200, past the end of B's new 9000-byte journal. The stored offset lands past end of file and the read hits EOF with no line there. That is a hit past EOF. No stuck cursor and no operator step result.

**Two ways to fill.** A background build at startup (`buildSyncIndex` in `transport.go`) scans the whole journal once in 500-entry batches, so no single transaction grows with the journal. While the build is still running, requests simply serve through the fallback. The other way is serving itself, described under "How a page is served" below.

## How a page is served

The happy path is the steps above. This section covers only the cases where that path cannot be used. Every one of them falls back to a full scan from byte 0 (`skipThroughCursor`, then `readPageForward` up to the limit):

* **Index not usable, or cursor empty:** there is no usable offset to seek to. The same applies while the background build of the index is still running (see "The offset index (the serving index)" above).
* **Lookup miss:** B has no index entry for the cursor id, so there is nothing to seek to.
* **Hit past EOF:** B discards that entry.
* **Id mismatch:** B records the true offset of the event found at the stored offset.
* **Unknown cursor:** see "Unknown cursors fall back to the beginning" below.

Every exit that read file bytes records the offsets it walked, in one write transaction per request.


## The journal as bytes


The journal file is plain JSON lines, one event per line, append-only. The reader counts bytes as it goes, so
every line's start offset is known: `ReadWithOffset` returns each event with its line's start byte (`evt-119`
starts at 312), and `SeekTo` jumps the file handle back to any reported offset.

Offsets stay valid because lines are never rewritten or removed, only appended.


## The cursor moves only forward on success


The cursor advances only after the local append succeeds: the received events are stored in the local journal
(and its views) first, and only then does the cursor move past them. The events themselves do not fail or get
rejected; what fails is the local write, for ordinary mechanical reasons:

* the disk errors while appending to the local journal,
* a view (a local projection built from journal events) cannot parse a malformed payload,
* the node is shutting down mid-apply and the context is cancelled.

On any of these failures the cursor stays where it was, in memory and in the store together, so the next tick
retries the same page and no event is lost.

A crash between a successful apply and its store write replays from the older cursor, and idempotent apply
absorbs the overlap by skipping known ids. The persisted cursor therefore never runs ahead of applied state; it
can only lag behind it, and on replay the already-applied events are simply skipped.


## Unknown cursors fall back to the beginning


If A’s cursor names an event B does not have, B’s scan reaches the end
of the journal while still skipping and would return empty pages
forever. A is then stuck: it keeps asking after an event that will
never appear.


Concrete case: B’s disk dies and B is reinstalled with a fresh journal
starting over at new ids. A still holds `evt-250` from the old journal.
Every request after `evt-250` finds nothing.


So instead of sticking, B answers from the beginning of its journal.
A applies what it does not know and skips the rest by id. Progress is
guaranteed and the overlap is harmless, because apply skips known ids
anyway. Neither side ever fully trusts the other’s cursor, and neither
side needs to.
