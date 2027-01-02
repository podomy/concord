# Position Trail

**Terms:** A *gated* point is a position recorded only when the node
has moved at least 10m from the last recorded point. Journal events
are fleet-wide converged history records and never carry positions.
The gossip position is the single latest latitude/longitude per node
shared fleet-wide. The ring is this node's in-memory list of up to
720 gated points since boot (plus the boot seed). The track file is
this node's on-disk append-only list of every gated point.

## What the trail is not

The trail answers one question: where did this node go? Recent
history is local memory and full history is a local file, and neither
is converged state. Only the latest position converges fleet-wide,
via gossip; the history itself stays on the node that lived it, in
its ring and its track file, plus whatever external scrapers
(metrics collectors that poll `/metrics`) recorded.

Positions do not converge: workload.spec (the desired workload
spec), workload.instance.* (lifecycle events for one workload
instance: one running copy of a workload on one node),
workload.unhealthy, node.started, and peer events converge in the
journal,

but positions do not, because telemetry wants last-value semantics
and the journal wants total history, and mixing them would drown
replay in readings that never converge. The same rule already keeps
pressure samples (host CPU/memory/disk pressure readings) out of the
log.

An edge is one change itself, e.g. a workload becoming unhealthy,
not the state repeated on every beat while it lasts. Transition log
entries do log: `workload.unhealthy` logs its edge once, and
assignments (workload-to-node assignment events) log theirs.

Points do not log per move, because a 500ms fast beat (the
reconciler's 500ms health and pressure tick) or a 5s trend beat (the
5-second history tick that captures trend samples) that logged every
10m step would spam the log it is supposed to explain.

Peers see only your latest gossip position (node list LAT/LON), and
a partition heals by gossiping latest positions, never by merging
histories.

## Write path

IPC is inter-process communication (the daemon's local
HTTP-over-Unix-socket API; see docs/ipc.md).

1. **Entry and validation:** PUT /v1/nodes/self/position (CLI
   `concord node position set --lat <value> --lon <value>`; SDK
   `SetPosition` (SDK, software development kit: the client library in
   `sdk/`)) is the sole external entry point for a new fix. Invalid
   (out-of-planet) fixes are rejected at this entry; see the gate
   exceptions in step 3.
2. **Persist:** The daemon persists the fix to config.json first so
   the next boot republishes it, then applies gossip. Persist
   failure applies nothing: no gossip, trail, or track log.
   - **Never polled:** The config file is storage, never polled: no
     loop polls it after the one-time boot read in the boot seeding
     alternative entry below.
3. **10m gate:** `RecordPosition` appends a trail point only when
   the node moved at least 10m, the 10m constant (`trailMoveKM`),
   from the last recorded point. All exceptions are in this gate:
   - **First point:** The first valid point always records: with no
     prior recorded point (an empty ring at startup; at boot, the
     seeded point is recorded into that empty ring), there is no
     last point to measure 10m from.
   - **Invalid fix:** Invalid (out-of-planet) fixes never reach the
     gate: they are rejected at the endpoint in step 1 with 400.
   - **Exact 0,0:** The exact zero point (0,0), the unknown fix, is
     allowed through as unknown, is persisted like any fix
     (step 2), and skips the trail (no ring point, no track line,
     `LastPosition` unchanged) by the zeros convention, so a
     persisted 0,0 never seeds the trail at boot.
   - Sub-threshold jitter (depot idle, GPS noise) records nothing.
4. **Record:** `RecordPosition`, the sole internal recorder, then
   appends the gated point to the ring and the track file together
   and sets `LastPosition`. `LastPosition` is set for every valid,
   non-zero fix, even a sub-threshold one that adds no ring or
   track point, so it stays the freshest fix (see Anchor ordering
   under Read paths).

- **Alternative entry - boot seeding (init write):** At boot, if
  `config.json` holds a persisted `position`, the daemon calls
  `SetPosition` (gossip atomics) and `RecordPosition` with that one
  fix. This is an internal init exception to step 1, not an
  external entry, and it uses the same recorder and gate.
  - **Seeded results (real fix):** `LastPosition` is that fix, the
    ring starts with that single point, and one matching line is appended to
    `<config-root>/track.jsonl` (`<config-root>` is the resolved
    config root; see Custom Config Directory in docs/deployment.md).
  - **Unknown fix (exact 0,0):** `SetPosition` seeds gossip as
    unknown (0,0); for the trail, see the gate in step 3.
  - **No persisted position:** With no persisted position at all,
    nothing is seeded either.
  - **First broadcast:** The first discovery `Publish` (a memberlist
    gossip broadcast of changed metadata; memberlist is the gossip
    membership list) then broadcasts the seeded fix.

## Storage

The ring holds recent points in memory; the track file holds every
gated point on disk. Gated points land in both together, in the same
order, so the file always holds everything the ring does and more.

- **Ring** (`internal/node/trail.go`, owned by the Sampler (the daemon
  component that samples host/workload pressure and owns the ring and
  the last fix)):
  - **Capacity:** 720 points, overwrite-oldest when full.
  - **Format:** In-memory points; `Trail()` returns them oldest-first.
  - **Lifetime and loss:** Time span is unbounded while running;
    memory is flat. In memory only, cleared on restart: the next boot
    starts empty except for the single boot-seeded config point when
    one exists. Restart loses all pre-restart ring points (they
    remain in the track file; only the seeded config point
    reappears).
- **File** (`<config-root>/track.jsonl`, `internal/node/track.go`):
  - **Capacity:** One line per gated point, never truncated or rotated
    by the daemon.
  - **Format:** One JSON line per gated point:
    ```json
    {"At":"...","Lat":47.6,"Lon":8.9}
    ```
  - **Lifetime and loss:** Each append is fsynced (flushed to disk
    with `fsync` before the append returns), and rotation and
    archival are operator-owned, same as journal.jsonl. Nothing
    dropped from the ring, and no restart, loses anything here: this
    file is the full mission history.
  - **Keys:** Go-case keys, like every other local JSON-lines payload
    (the SDK's snake_case is the API's, not the file's).

> **Boot duplicates:** Boot seeding appends the persisted config
> point once per boot that has a real (non-0,0) position, so repeated
> restarts without moving leave duplicate lines with the same
> coordinates at different timestamps; the file is one line per gated
> move plus one boot-seeded line per such boot, with no cross-restart
> deduplication.

A node that partitions and keeps running replays its retained
recent points from memory with no journal involved. Recovering
points no longer in the ring means reading the track file instead; the
same applies to all pre-restart points after a restart,
when the ring starts empty except for the boot seed. If the disk is
lost, the track file is lost with it and no fleet copy exists,
because the trail is never replicated.

## Read paths

- **Anchor ordering:** For rendezvous anchors (the stable reachable
  members the swarm knows in advance; see Rendezvous Anchors in
  docs/deployment.md), ordering reads the freshest fix
  (`LastPosition`), not the trail and not gossip (gossip lags a
  broadcast behind): the trail skips jitter while ordering wants
  every fix, and the trail never influences placement. Anchor list
  edits still reload from config each discovery round; position
  never does.
- **Node list:** Peers see the latest gossiped position as node-list
  LAT/LON (the fleet map, latest per node). There is no fleet-trail
  endpoint because there is no fleet trail.
- **Metrics (`/metrics` exposure):** Exposes only the latest gossiped
  position as concord_node_latitude / concord_node_longitude (0 when
  unknown, matching gossip). Scrapers reconstruct trails by polling;
  gaps in scraping are gaps in history. The gauges read the memberlist
  self entry, so scraped points match node list exactly, at the cost
  of one gossip round of staleness behind SetPosition.
- **Trail endpoint and CLI (`GET /v1/nodes/self/trail`,
  `concord node trail`):** Both serve the same ring points, local node
  only: the HTTP endpoint returns JSON (`sdk.TrailPoint`) and the CLI
  prints RFC3339 (standard timestamp format) lat lon, one line per
  point, oldest-first: the roam since boot plus the single
  boot-seeded config point when one exists, up to 720 points. An
  empty trail prints nothing and succeeds.
- **Track file:** Full mission history lives in
  `<config-root>/track.jsonl`, grepped by the operator (every gated
  point) for audit and crash forensics, never paged through the CLI.


## Edge cases

- **No position ever set:** Gossip zeros, trail empty, no track file,
  anchors fall back to list order. LAN-only nodes live here; mDNS
  still discovers. The boot fix comes from the persisted config
  position when one exists.
- **Invalid fix:** Rejected at the endpoint with 400, previous fix kept,
  no trail append. Callers retry with a real fix.
- **Unknown fix (exact 0,0):** Gossip clears, the trail skips the
  unknown fix, and anchor ordering holds the last-known real fix
  instead of falling back to list order. Prior ring points and track
  lines are retained. A fix that was never known leaves ordering on
  list order.
- **Sub-10m moves:** Gossip still updates (peers see the crawl), trail
  does not append (history skips jitter). node list and node trail can
  therefore disagree on the freshest point by design.
- **Clock:** Trail timestamps are local time.Now(). No wall-clock
  agreement is needed because trails never merge; cross-node ordering of
  trails is meaningless.


## Where it lives

For implementers, where each piece lives in code:

| Side | Concern | Path |
| --- | --- | --- |
| Write | IPC setter | `internal/ipc/handlers.go:handleSetPosition` |
| Write | Persistence | `PersistPosition` in `internal/node/identity.go` |
| Write | Gossip and discovery | `SetPosition + Publish + equalVolatile` (`internal/peerdiscovery/`) |
| Write | Record and last fix | `RecordPosition + LastPosition` (`internal/node/pressure.go`) |
| Write | Ring | `internal/node/trail.go` |
| Write | Track file | `internal/node/track.go` |
| Write | Coordinates | `internal/geo/` |
| Read | IPC trail handler | `internal/ipc/handlers.go` |
| Read | Metrics gauges | `internal/ipc/metrics.go` |
| Read | CLI | `internal/cli/node.go` |
| Read | SDK | `sdk/client.go:SetPosition`, `sdk/types.go:TrailPoint` |
| Boot | Boot seeds gossip, ordering, and trail from config | `internal/runtime/runtime.go` |
| Discovery | Discovery refreshes anchors only, never position | `internal/runtime/runtime.go:discoverAndJoin` (refreshes anchors from config; ordering reads `LastPosition`) |


## Appendix: Implementers only: Concurrency

- **Shared state:** The 500ms fast beat (the reconciler's fast
  periodic tick that samples pressure and health, then calls pressure
  `Publish`), the 5s trend beat (the history tick that captures
  trend samples), the IPC setter, and IPC reads share the sampler and
  the delegate (the memberlist metadata delegate holding the gossip
  atomics for lat/lon, pressure, and similar metadata).
- **Publish serialization:** `Publish` serializes the
  read-compare-broadcast.
- **Sampler mutex:** The one sampler mutex guards pressure, samples,
  trends, logs, ring, last fix, and the track pointer.
- **Track-file mutex:** The track file has its own mutex.
- **Lock release before append:** RecordPosition releases the sampler
  lock before the file append so one slow fsync never stalls sampling
  or reads.
