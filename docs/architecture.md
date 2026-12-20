# Architecture & Data Flow

Concord is a decentralized coordination engine. State is driven by an append-only event log, projected into local views, reconciled against host processes, and synchronized across nodes over an encrypted mesh.

---

Data Flow Diagrams

1. Workload Submission Flow

  CLI / Go SDK
       │
       │ (1) POST /v1/workloads
       │     (JSON Workload Spec)
       ▼
  Unix IPC Server
  (~/.config/concord/concord.sock)
       │
       │ (2) Record "workload.spec"
       │     Event
       ▼
  Append-Only Journal
  (journal.jsonl)
       │
       │ (3) Deterministic
       │     Projection
       ▼
  bbolt KV Views
  (Workloads, EventsByID, ByNode)

2. Local Workload Reconciliation & Execution Flow

  bbolt KV Views (Desired State)
       │
       │ (4) Active Workload Specs
       ▼
  Reconciler Loop
       │
       ├──► (5) Stage Files
       │         │
       │         ▼
       │    Embedded OCI Registry
       │    (blob store :8444)
       │
       └──► (6) Lifecycle Control
                 │
                 ▼
            Host Processes
            (internal/proc)
                 │
                 └──► Health Check (/health)

3. Peer Discovery & WireGuard Mesh Flow

  Node Discovery (each source fails independently)
       │
       ├──► mDNS (LAN Multicast)
       │
       ├──► Rendezvous Anchors (configured, nearest-first)
       │
       ├──► DDS Announcements (/concord/discovery)
       │
       ├──► MQTT Announcements (/concord/discovery, broker only)
       │         │
       └──► SWIM Gossip (UDP :7946)
                 │
                 ▼
       Peer Memberlist
                 │
                 │ (7) Exchange WG Keys & IPs
                 ▼
       WireGuard Mesh (internal/cn)
       (Flat Encrypted P2P Overlay)

4. Cross-Node State & Image Replication Flow

  [ Remote Node B ]
  Transport Server & Registry
         │
         │ (8) Noise Pull Events
         │ (10) P2P Image/Blob Sync
         │ (Over peer underlay addresses: journal :8443, blobs :8444)
         ▼
  [ Local Node A ]
  Peer Sync Loop (internal/peersync)
         │
         ├──► (9) Missing Events
         │         │
         │         ▼
         │    Local Journal (journal.jsonl)
         │         │
         │         ▼
         │    Local bbolt Views
         │         │
         │         ▼
         │    Reconciler runs host processes
         │
         └──► (10) Missing Blobs
                   │
                   ▼
              Embedded OCI Registry
              (:8444)

---

Embedded registry

Each node runs a blob-backed OCI registry; local clients reach it
over loopback. Wire stays
monolithic OCI for compat: HEAD and GET blobs, POST uploads with
digest query, PUT and GET manifests, GET tags list. Store splits
blobs into 256KB chunks with per-chunk sha plus root; peersync moves
only missing chunks peer to peer with no new control plane. File
artifacts use concord-files on the wire and index sync state under
concord-blobs; serving answers by digest no matter the repo. Clients
use 127.0.0.1 loopback; the registry binds 0.0.0.0:8444 and
requires a gossip-key-derived token from non-loopback callers
(loopback stays exempt for local clients), so peers fetch over
plain HTTP to the member's underlay address on the same port.
Digest checks protect integrity; the token travels in plaintext,
so on-path observers can still sniff and replay it. Store shape, wire verbs, caps, and sync details live
in docs/blob.md.

---

Underlay vs overlay

Concord uses two disjoint IPv4 spaces.

Underlay is the host NIC. Memberlist, mDNS, and the Noise
transport use it. Join targets are underlay addresses. Peers
dial whatever ResolveAdvertise published, never cn0.

Overlay is 10.0.0.0/16. Each node has cn0 at
10.0.{index}.1/24 and runs workloads with host ports.
WireGuard carries peer /24s between nodes. Memberlist
must not advertise cn0, wg-*, or any 10.0.0.0/16
address. Joining an overlay IP on a node that also has
cn0 is a local TCP connect, not a peer.

Resonance simulator attaches a tun as the
underlay NIC. That tun must not use 10.0.0.0/16. Use a
disjoint prefix such as 192.168.100.0/24, one address per
node. Overlay stays 10.0.0.0/16 inside each netns. If the
tun is 10.0.0.1 / 10.0.0.2, Concord cannot tell underlay
from cn0, Join hits the local bridge, and membership
stays at one node.

---

Discovery

Discovery is the first-contact problem and nothing more. Once a node
reaches any single member, gossip hands it the whole mesh transitively;
memberlist already does that. Everything below exists only to produce
that first peer.

There are four ways first contact happens, and no zero-prior magic.
Either both sides share a broadcast domain and one shouts, or both
sides know one stable address in advance. Fully automatic global
discovery with zero priors is impossible: DHTs, blockchains, and
libp2p all ship bootstrap lists for this reason. The dataplane
sources obey the same law with different meeting places: DDS
multicast is the broadcast prior on a shared domain, while DDS
unicast peers and the MQTT broker URL are provisioned priors like
anchors. Concord implements all four: mDNS on the LAN, anchors
everywhere routed, DDS plus MQTT announcements everywhere the data
plane already reaches:

* mDNS on the LAN. Nodes advertise and browse _concord._udp; whoever
  hears answers. Covers the bench, the warehouse floor, any single
  broadcast domain. Dies the moment multicast does.
* Rendezvous anchors for everything routed. Rendezvous means a
  pre-agreed meeting place: two parties who cannot find each other both
  go to the spot they already know. Anchors are stable, reachable fleet
  members that signal the role: provisioned with concord --anchor,
  gossiped as anchor in memberlist metadata, visible in node list.
  A base station, a depot server, a relay mast. Newcomers join the
  nearest configured anchor, learn the mesh, gossip takes over. One
  anchor is enough functionally; two or three cover anchor downtime,
  since a dead anchor blocks new joins but never hurts the existing
  mesh. Provisioning is detailed under Rendezvous Anchors
  in docs/deployment.md.
* Dataplane announcements where the bus already reaches. Nodes assert
  their memberlist endpoint on /concord/discovery and join what they
  hear, over DDS, over MQTT, or both at once. DDS needs no
  configuration and follows the hint bus scoping (localhost, plus
  anchor unicast when anchors exist). MQTT needs a broker:
  provisioned once with concord --mqtt-broker, persisted in node
  config, empty means the MQTT source stays off. While Secure DDS is
  active the plain MQTT source does not open even with a broker
  provisioned. Announcements are
  advisory presence, not membership: every candidate still passes the
  self and joined-member filters, and one failing source never stops
  the others.

Hints are a different channel for a different problem. An
announcement names a memberlist endpoint for not-yet peers; a hint
names a journal tip for already connected peers. Hints publish over
DDS and, when a broker is provisioned and Secure DDS is not active,
over MQTT as well, with one
relay per plane into a single coalesced channel: duplicates collapse
and the pull loop stays idempotent. Publication is bounded per plane
and any failure drops quietly, because the 5s ticker still converges
without any hint at all.

Anchors carry geography, because a flat ordered list makes no sense
across distance. Each anchor entry names coordinates alongside the
address, and a node tries the nearest anchor first: a truck in the
north pit dials the north depot while its own anchor sits next door,
instead of burning a dead link toward a far anchor that happens to sit
first in the list. Without geo scoping the list order decides for the
whole planet, which is no decision at all.

An anchor holds still and keeps its backhaul: same position, same
address, same route in, for as long as it anchors. That is a role, not
hardware. A parked truck can anchor for a shift, but holding still is
operationally the hard part: the moment it drives off, every address
pointing at it goes stale and newcomers dial nothing. Prefer anchors
that cannot wander, the depot office, the rim relay mast, the site
server host, and treat a wheeled anchor as a temporary one with an
expiry, not a fixture.

Concrete shape, an open-pit mine. The rim is the pit's top edge;
a relay mast there sees the whole pit by line-of-sight:

                pit rim (fiber + power)
               ┌─────────────────────────┐
               │  depot office           │
               │  ┌─────────┐            │
               │  │ anchor  │◀── fiber ──┼── to internet / HQ
               │  └────┬────┘            │
               └───────┼─────────────────┘
                       │ wireless coverage
          ┌────────────┼────────────┐
          │            │            │
     haul truck   drill rig    haul truck
     (roams)      (roams)      (in dead zone:
                                 partitioned,
                                 keeps working
                                 local-first)

A truck rolling into coverage joins through the depot anchor, learns
the mesh, and runs. Rolling into a dead zone it partitions and keeps
working local-first; rolling back out it rejoins through the anchor or
depot-LAN mDNS, whichever answers first. If the depot anchor itself
dies, covered members keep gossiping undisturbed while new arrivals
fall through to the rim mast, the nearest entry after the dead one.
The mast covers exactly the depot's gap because geography ordered the
list, not luck.

What anchors are not: dedicated infrastructure or a special protocol.
An anchor joins a memberlist like any other member; stable and
reachable is the whole requirement. Robots sharing no routable path
need nothing at all: they are separate fleets by definition, and no
discovery mechanism fixes physics.

The embedded DNS server (:8053) serves names to workloads, not to
discovery. Nodes find each other through the ways above; nothing
queries anyone's DNS to bootstrap, and no external DNS is ever required.

---

One flat segment, no hierarchy

There is exactly one memberlist segment per fleet, and no hierarchy of
segments above it. "Segment" elsewhere in this document means a network
partition (a split half), never a hierarchy level: there are no
super-nodes, no representatives, no cross-segment sync protocol.

Keep one flat segment up to about 200 nodes. Past that, still do not
add hierarchy on speculation: the revisit trigger is sustained fleets
past ~200 with pull-tick saturation in metrics (see
docs/scaling.md). The practical ceiling is low hundreds, so 200 keeps
margin while the system keeps one topology, one merge path, and one
failure model.

Concrete example. A depot anchor serves a 40-truck pit: the anchor
holds still with backhaul, trucks join through it or over depot-LAN
mDNS, gossip costs each truck ~3 KB/s, and a pressure update is
visible to a peer in ~200ms and fleet-wide in several hundred ms
(log3(N) gossip rounds of 200ms each). A surveyor robot 50km out in
the exploration field joins the same segment through the same anchor over its long
link: it dials one address, learns the mesh, syncs the journal, and
runs. Distance changes nothing about membership. A hierarchy would
insert a representative layer between the surveyor and the pit to save
bandwidth that is not scarce, while the surveyor still needs its long
link to reach anything at all. Flat is simpler, and layering gains
nothing.

---

Scheduling

In each connected segment, the alive node with the lowest UUID string is the leader. It handles orphans first (specs whose owner is no longer alive), then assigns unassigned workloads highest class first, each to the alive peer pickNode returns: lowest pressure among members that fit the workload's memory request, breaking ties by fewest active workloads. A request nothing fits waits unassigned for the next tick instead of landing where it cannot run, unless a higher class displaces a lower one (see docs/qos.md). When segments reunite, journals sync and state converges. Pressure sampling and placement order are detailed in docs/metrics.md.

The scheduler reads pressure only from gossip, never from the local
sampler, and that indirection is intentional. The leader sees exactly
what every other node sees, no special-cased self, so each partition's
leader places from its partition's gossip under the same rule. A
sampler-direct read would be fresher for self and staler for peers,
splitting the decision input for no gain.

---

Orphan reassignment

An orphan is a live spec (Removed=false) with AssignedNodeID != Nil whose owner is absent from the alive membership set. Only NodeStateAlive counts as alive; suspect, dead, left, and unknown all mark the owner gone. This favors fast failover: a flapping node can cause temporary duplicate execution across partitions, which the merge rules converge.

Only the segment leader acts, via internal/reconciler/scheduler.go:scheduleWorkloads, invoked leader-only from RunLoop on each tick. Each tick does exactly this:

1. Read members and build the alive set. Zero alive members is a no-op; nothing is assigned or reassigned.
2. Classify specs (pendingIndexes). A spec with Removed=true is skipped - a stop wins over any spec copy at any epoch. A spec whose AssignedNodeID is in the alive set is healthy and left alone. Orphans (owner not alive) come first; unassigned specs (AssignedNodeID == Nil) follow, highest QoS class first, view order within a class.
3. Reassign orphans first. The owner is not alive, so the spec is pointed at the pickNode choice, AssignmentEpoch is incremented by one, and one new workload.spec event is recorded through RecordEventAndLog. The next tick reads the new copy from the view, so each orphan is rewritten once per epoch.
4. Assign unassigned. A spec with AssignedNodeID == Nil is assigned to the pickNode choice and recorded as one new workload.spec event. Initial assignments carry epoch zero.

pickNode only returns alive members that fit the request (lowest pressure, then fewest active workloads), so there is no separate liveness guard to apply after the choice: a spec pickNode cannot place waits for the next tick.

Convergence follows the view rules in internal/journalview/workloads.go (putEvent, keepStored): the higher epoch always supersedes the stored copy, equal epochs fall back to byte-larger serialization, and tombstones dominate both. Concurrent reassignments from opposite partitions therefore converge on the highest epoch, and stale copies never resurrect a stopped workload. Execution stays at-most-once per partition: the reconciler runs a spec only on its assigned node.

An epoch is a reassignment count. Every time the scheduler moves a workload to a new node it goes up by one, and the stored copy with the largest count wins. Without it there is no way to tell which copy is newer: a reassignment differs from the stored copy only by node ID, so byte comparison would pick the larger UUID instead of the newer assignment, and the orphan would stall whenever the dead owner's ID happened to be larger.

---

Reconciliation rhythm

Every loop in concord is a tick, not a subscription, with one wakeup
channel: journal applies (local records and peer-sync pulls) signal
the reconciler to run promptly, while its 1s ticker stays as the
fallback. Peer sync pulls every 5 seconds and the reconciler compares
desired against running every 1 second and on each apply signal,
while health checks and pressure sampling run a local
500ms beat beside them (internal/reconciler/fastpath.go). Each pass
looks at the actual state, looks at the desired state, and closes the
gap. Apart from that apply wakeup, nothing waits to be notified.

That is level-driven reconciliation, and it matches the failure model
on purpose. A missed notification, a crashed handler, a partition
healing mid-pass: the next tick picks all of it up without anyone
having to notice. Event-driven designs react faster but drift silently
when a delivery drops, which is why even Kubernetes pairs watches with
resync periods as a backstop. In a system built for partitions, event
delivery is exactly what cannot be relied on, so the tick is the
mechanism and its intervals are only the current tuning.

A faster loop does not change this, it nests inside it. Health checks
and watchdogs that need millisecond reactions run on a short local
beat over the same running state, and they stay silent: the fast loop
reads the journal never and writes it only on transitions, a workload
crossing from healthy to sick, a restart decided. Raw observations stay
in memory; only their edges converge. The slow tick keeps converging
the world, the fast loop keeps the node alive between ticks.

---

Conflict model

Concord sidesteps most conflicts by construction: every workload run mints a fresh unique ID, so concurrent submissions never disagree about the same key. Merge of distinct IDs is a union.

That union is a CvRDT (convergent replicated data type): the journal is a grow-only set of immutable events, merge is set union, and union is associative, commutative, and idempotent. Sync applies unknown IDs and skips known ones, so every segment converges to the same event set regardless of partition history or arrival order. Views are deterministic projections of that set: tombstone dominance, higher assignment epoch then byte-larger live specs, and highest-generation pins all resolve without wall-clocks.

The sidestep leaks in one place. Nodes re-record the spec (initial assignment writes its own workload.spec copy per ID, orphan reassignment writes a copy with the epoch incremented by one), so one workload ID can end up with several distinct spec events from different authors. These are conflicting same-ID writes, and the view must resolve them deterministically.

Landed rules in internal/journalview/workloads.go (putEvent):

* Tombstone dominance. A stored tombstone (Removed=true) is never replaced by a live spec copy, regardless of arrival order or epoch. A stop wins over any spec copy.
* Live-live tiebreak. Two live specs for one ID resolve by deterministic comparison: the higher AssignmentEpoch wins. Byte comparison runs only on an epoch draw, where the byte-larger serialization wins. A reassignment therefore always supersedes the stored copy it was derived from, and concurrent reassignments from opposite partitions converge on the highest epoch, regardless of arrival order.

All rules are order-independent: every node converges to the same stored copy no matter the sync arrival sequence. No wall-clock participates in these paths. The epoch is a per-workload generation counter, same family as the key-pin generation, incremented only by the scheduler on reassignment; initial assignments carry epoch zero. Causality is not preserved at equal epoch: when an image update, an orphan reassignment, and a QoS eviction all derive epoch+1 from the same base copy in different partitions, byte order picks the survivor and the losing change is silently superseded. Only the tombstone rule is absolute.

Assignment rides in workload.spec itself rather than a separate event
type, deliberately. A separate assignment stream would not remove the
conflict, it would move it: opposite partitions still write concurrent
claims for one spec id, and those still need highest-epoch-wins to
converge. What it would add is a second stream to merge, a join across
streams in the scheduler and reconciler, and a stop-wins question
spanning two orderings instead of one three-line check. Duplicate spec
copies are the cheaper wart: storage is cheap, merge stays
deterministic, and old journals need no migration.

---

Object model

Fleets are single tenant: one operator, one trust domain, every node provisioned with the same CA and gossip key. Nodes cooperate rather than distrust each other. Isolation between customers happens at fleet level, separate meshes, not inside one mesh: tenancy within a mesh would demand per-object auth, quotas, and tenant-aware scheduling, which is the CP machinery Concord rejects. Mutually distrustful workloads sharing one mesh would be a different system, not a new object kind.

The workload is the only object. There is one spec (internal/workload/workload.go:Spec), one assignment flow, and one convergence story.

One spec

New needs arrive as workload fields. Image, command, env, resources, ports, health, restart policy, and timeouts already live there. Volume mounts, network policy, and secret references belong there too.

Why not one kind per concern

In comparison, Kubernetes follows the CP model: a central API server backed by an etcd quorum arbitrates a registry of specialized kinds, each with its own controller and lifecycle.

* Deployments describe desired pods.
* PVs and PVCs separate storage provisioning from consumption, so volumes outlive their claimants.
* Services and Ingress carve networking and edge routing into independently owned objects.
* ConfigMaps and Secrets split configuration out of the pod spec.

That granularity serves multi-tenant clusters where different teams own different concerns and a quorum is always reachable to serialize them. Concord has neither pressure: single tenant, whole workloads pinned to nodes, local-first execution with no quorum to appeal to.

Each additional kind would multiply the expensive surfaces: its own view with merge rules, scheduler handling, reconciler branch, IPC and SDK endpoints, and partition coverage in Resonance. Convergence machinery is owed per kind, and the assignment epoch is what one installment of that debt looks like.

What dies with the workload

A stop reaps everything the workload owns, storage included. The tombstone (Removed=true) dominates every live copy at any epoch, and nothing attached to the workload survives it as workload-owned storage: stage directories are reaped with the workload, while blob chunks stay in the content-addressed store until operator GC (see Garbage in docs/files.md), where dedup may keep them alive for other specs. This follows from failover rather than simplicity: a workload can be reassigned to another node at any time, so node-local data that outlives it strands itself where nothing runs. Making such data useful would require replicated volumes, a consistency subsystem of its own that contradicts local-first. Durable needs already have homes: shared mission state belongs in the journal where it converges, images and models in the registry, logs streamed out. What remains is scratch space, workload-scoped by nature, provisioned with the workload and deleted with it.

When a kind splits out

A new kind splits out only when it has an independent lifecycle and different merge semantics, meaning state that must survive its workload's tombstone under rules stop-wins cannot express. No such case exists today. Until one arrives with a concrete use, bake it into the workload.

---

The journal

The journal is one file, journal.jsonl under XDG_CONFIG_HOME/concord,
created with owner-only permissions. Every event is one JSON line:
marshal, append the line plus its newline in a single write, fsync before
return. Appends serialize on a mutex and open with O_APPEND, so
concurrent writers never interleave mid-line and every recorded byte
offset stays a line boundary for the life of the file. Readers open
separate read-only handles; the serving index seeks them by offset.

At open the journal truncates any unterminated torn tail past the last newline (fsynced) before seeding its in-memory dedup set. That set holds one entry per event ID in the file, so memory is O(events) in journal size; exact dedup needs every ID, so no probabilistic filter is used. Archiving or rotating journal.jsonl is operator-owned (see docs/trail.md) and resets the set on the next open.

That encoding is more than enough and stays that way on purpose.
Coordination events are small and infrequent, so parse cost and verbosity
never matter, while grep-able text keeps failure dumps and Resonance
replays readable.

One real limit: lines cap at 10MB (maxJournalLineBytes in
internal/journalreader/jsonl_reader.go), far above the 64KB scanner
default, so a single oversized payload fails loudly instead of
mysteriously. High-rate telemetry never belongs here anyway: that
traffic wants last-value semantics on a data plane, meaning each topic
keeps only its latest reading and a newer arrival simply overwrites it.
No history, no replay, late duplicates harmless by construction. The
journal is the opposite, total history with deterministic replay, which
is exactly what coordination needs and exactly what telemetry would
drown in.

Event authorship posture. Journal events ride connections authenticated
by Noise, but events themselves carry no per-event signature: a member
holding fleet credentials can hand-write any NodeID into a line it
appends or serves. The mitigation is membership-level, not per-line:
pins plus generation keep a stolen key from forking identity silently,
and hand-written lines still converge through the same view rules.
Explicit revocation (deny lists beyond pinning) is future work; the
assumption is a single-tenant fleet where members are mutually trusted.
