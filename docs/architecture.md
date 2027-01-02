# Architecture


You submit a workload spec (the declarative record of what to run), the node that receives it writes that spec
to its local journal, and a reconciler on the assigned node runs it as a host process from that local record.

Peers then sync their journals with each other over an encrypted mesh, so every node converges on the same
projected views (local queryable state built from journal events) and can run or stop workloads without asking
a central server.

Five terms recur below. **bbolt:** a local key-value store for projected views. **memberlist:** the gossip
membership system that tracks which nodes are alive and exchanges node metadata; peers join it through a
memberlist endpoint (an address that reaches a member's gossip service). **SWIM:** the gossip membership
protocol behind memberlist. **Noise:** authentication on peer sync connections. **cn0:** a node's overlay
interface in 10.0.0.0/16.


## Data Flows


### 1. Workload Submission Flow


An operator submits a workload with the CLI or Go SDK. The daemon records the spec as one journal event first,
before anything runs, so the submission survives and can sync to peers; local views are then rebuilt from that
journal entry.

1. CLI / Go SDK → POST /v1/workloads → Unix IPC Server (concord.sock)
   - Payload: {image, command[], env{}, resources{cpu_shares,memory_mb}, restart, host_port, container_port, qos, files[{path,digest,mode}]}
2. Unix IPC Server (concord.sock) → append ONE workload.spec event line → Journal (journal.jsonl)
   - Payload: id, AssignmentEpoch, AssignedNodeID, Removed + spec fields
   - Condition: 400 invalid / 409 duplicate id rejected before append
3. Journal (journal.jsonl) → deterministic projection → bbolt Views (Workloads, EventsByID, ByNode)


### 2. Local Workload Reconciliation & Execution Flow


The assigned node wants to turn its view of a spec into a running process. Its reconciler pulls the spec's
artifacts, stages them on the host, starts and stops the process to match the spec, and probes its health.

1. bbolt Views (desired state) → active workload specs + health spec → Reconciler Loop
   - Payload: {image, command[], env{}, resources{cpu_shares,memory_mb}, files[{path,digest,mode}]} plus the health spec (the probe fields health_probe, health_path, and health_command: how to probe the workload)
2. Reconciler Loop → materialize spec artifacts by sha256 digest (sha256 is the hash of the bytes, used as the content address) from Embedded OCI (Open Container Initiative) Registry (:8444 blob store) → stage directories:
   - Image branch: digest Image → PullTo manifest/config/layers by sha256 → rootfs assembly (rootfs is the root filesystem assembled from the image layers) → stage directory rootfs
   - File branch: files[{path,digest,mode}] → PullTo digest → verify sha256 → StageFiles({path,mode}) → host stage directory
3. Reconciler Loop → lifecycle: start/stop/signal per spec (restart, health_action) → Host Processes (internal/proc)
4. Host Processes (internal/proc) → probe per health_probe {http|tcp|exec} → Health Check:
   - http: → 127.0.0.1:{host_port}{health_path or /health}
   - tcp: → dial 127.0.0.1:{host_port}
   - exec: → run health_command[] on host


### 3. Peer Discovery & WireGuard Mesh Flow


A new node knows only one way to reach the fleet at first, so it joins through that one member, learns the
rest by gossip, and then forms the encrypted WireGuard mesh with its peers.

First-contact terms: mDNS is multicast DNS used for discovery on a LAN, rendezvous anchors are pre-agreed stable fleet members a newcomer dials first, DDS is Data Distribution Service publish/subscribe middleware, and MQTT is a broker-based publish/subscribe protocol.

1. First-contact sources → memberlist endpoint (underlay, never cn0) → First Contact (join target memberlist endpoint):
   - mDNS (_concord._udp on LAN) → heard memberlist endpoint → First Contact
   - Rendezvous Anchors (--anchor; nearest-first) → nearest anchor address as memberlist endpoint → First Contact
   - DDS Announcements (topic /concord/discovery) → endpoint asserted on /concord/discovery → First Contact
   - MQTT Announcements (topic /concord/discovery via broker) → endpoint asserted on /concord/discovery (broker only) → First Contact
2. First Contact → join one member; gossip on underlay :7946 → SWIM Gossip (UDP :7946 after first contact)
3. SWIM Gossip (UDP :7946 after first contact) → memberlist metadata; anchor gossiped as anchor → Peer Memberlist (metadata incl. anchor role)
4. Peer Memberlist (metadata incl. anchor role) → exchange WG keys & IPs → WireGuard Mesh (internal/cn) (flat encrypted P2P overlay)


### 4. Cross-Node State & Image Replication Flow


Node A wants the blobs and journal events it is missing from Node B. It asks B's registry for blobs by digest
and B's sync transport for journal events after its cursor; B serves the missing pieces, and A verifies,
stores, and projects them locally.

**Node A.** Peer Sync (internal/peersync) (5s anti-entropy tick); Local Chunked Store (256 KiB chunks by sha256); Local Journal (journal.jsonl).

**Node B.** Embedded OCI Registry :8444 (token-gated non-loopback); Chunked Blob Store (256 KiB chunks, sha256+root).

The two paths below run in parallel.

**Blob path:**

1. Peer Sync (internal/peersync) → HEAD/GET manifest; GET blob by sha256 root → Embedded OCI Registry :8444
   - Payload: manifest {version, chunkSize, totalSize, chunks[], root}; blob sha256 root
   - Condition: token-gated non-loopback on :8444
2. Embedded OCI Registry → lookup by sha256 root → Chunked Blob Store (read)
   - Payload: sha256:... regardless of repo (concord-files / concord-blobs)
   - Store: 256 KiB chunks, sha256+root
3. Embedded OCI Registry / Chunked Blob Store → missing chunks → Peer Sync → verify sha256 per chunk; resume per peer/root → Local Chunked Store (256 KiB chunks by sha256)

**Journal path:**

1. Peer Sync → POST /v1/sync {cursor, limit:100} → Transport Server (Noise :8443)
   - Condition: Noise-authenticated on :8443
2. Transport Server → SyncResponse{events, nextCursor} → Peer Sync → append events → Local Journal
3. Local Journal → bbolt Views → Reconciler Loop
4. Peer Sync → persist cursor after append and projection in the same apply → Sync Cursors (bbolt synccursors bucket)


## Embedded Registry


Each node runs a blob-backed OCI registry.
Local clients use 127.0.0.1; the registry binds 0.0.0.0:8444.


**Wire protocol.** The wire stays monolithic OCI for compat, so the registry is compatible with standard OCI
clients and tools. It supports HEAD and GET blobs, POST uploads with a digest query, PUT and GET manifests,
and GET tags list.


**Chunked store and peer sync.** The store splits blobs into 256 KiB
chunks with per-chunk sha plus a root. Peersync moves only missing
chunks peer to peer, with no new control plane (CP stands for control plane: a central service that coordinates all nodes).


**File artifacts.** File artifacts use concord-files on the wire.
They index sync state under concord-blobs. Serving answers by
digest, no matter the repo.


**Access token.** The registry requires a gossip-key-derived token from non-loopback callers (the gossip key
is the fleet-wide pre-shared key encrypting memberlist gossip; for key sizes and provisioning, see
/docs/deployment/).


Loopback stays exempt for local clients. Peers therefore fetch
over plain HTTP to a member’s underlay address on the same port.


**Integrity.** Digest checks protect integrity. The token travels
in plaintext, so on-path observers can still sniff and replay it.


Store shape, wire verbs, caps, and sync details live in
/docs/blob/.


## Underlay vs Overlay


| Aspect | Underlay | Overlay |
| --- | --- | --- |
| Space | Host NIC addresses | 10.0.0.0/16 |
| Node address | Published by `ResolveAdvertise` | cn0 at 10.0.{index}.1/24 |
| Used by | Memberlist, mDNS, Noise transport | Workloads with host ports |
| Join targets | Underlay addresses, never cn0 | Must not be advertised to memberlist |

WireGuard carries peer /24s between nodes. Memberlist must not advertise cn0, `wg-*`, or any 10.0.0.0/16
address, and joining an overlay IP on a node that also has cn0 is a local TCP connect, not a peer.

*Footnote on the Resonance simulator:* Resonance (the in-repo simulator that runs whole Concord nodes for
testing) attaches a tun (a virtual network interface presented to the OS as a NIC) as the underlay NIC.
That tun must not use 10.0.0.0/16, so use a disjoint prefix such as 192.168.100.0/24, one address per node,
while the overlay stays 10.0.0.0/16 inside each netns (a netns is a Linux network namespace, an isolated
network stack with its own interfaces and routes); if the tun is 10.0.0.1 / 10.0.0.2, Concord cannot tell
underlay from cn0, join hits the local bridge, and membership stays at one node.


## Discovery


The numbered discovery flow is in Data Flows §3 above. This section explains why that flow works and what each source does.

Discovery is the first-contact problem and nothing more. Once a node reaches any single member, gossip hands it the whole mesh transitively. Memberlist already does that. Everything below exists only to produce that first peer.

Two of the four sources ride the dataplane (the publish/subscribe transports over which announcements and hints travel): DDS (Data Distribution Service, a publish/subscribe middleware) and MQTT (a broker-based publish/subscribe protocol).


There are four ways first contact happens, and no zero-prior magic.
Either both sides share a broadcast domain and one shouts, or both
sides know one stable address in advance.


Fully automatic global discovery with zero priors is impossible.
DHTs, blockchains, and libp2p all ship bootstrap lists for this
reason.


The dataplane sources obey the same law with different meeting
places. DDS multicast is the broadcast prior on a shared domain.
DDS unicast peers and the MQTT broker URL are provisioned priors,
like anchors.


Concord implements all four: mDNS on the LAN, anchors everywhere
routed, and DDS plus MQTT announcements everywhere the data plane
already reaches.


### Four First-Contact Sources


**mDNS on the LAN.** Nodes advertise and browse `_concord._udp`.
Whoever hears answers. This covers the bench, the warehouse floor,
and any single broadcast domain. It dies the moment multicast does.


**Rendezvous anchors.** Rendezvous means a pre-agreed meeting
place. Two parties who cannot find each other both go to the spot
they already know. Anchors are stable, reachable fleet members
that signal the role.


Provisioning gives anchors their role. An anchor is provisioned
with `concord --anchor`, gossiped as anchor in memberlist
metadata, and visible in node list. Examples are a base station, a
depot server, and a relay mast.


**Provisioning and downtime.** Newcomers join the nearest
configured anchor, learn the mesh, and gossip takes over. One
anchor is enough functionally. Two or three cover anchor downtime,
since a dead anchor blocks new joins but never hurts the existing
mesh.


Provisioning is detailed under Rendezvous Anchors in
/docs/deployment/.


For dataplane announcements, nodes assert their memberlist
endpoint on `/concord/discovery` and join what they hear, over
DDS, over MQTT, or both at once.


* **DDS announcements.** The hint bus is the DDS channel that carries hints between already-connected peers. DDS needs no configuration. It follows the hint bus scoping: localhost, plus
  anchor unicast when anchors exist.


* **MQTT announcements.** MQTT needs a broker. It is provisioned
  once with `concord --mqtt-broker` and persisted in node config.
  Empty means the MQTT source stays off.

A plane is a channel with one role, such as discovery or hints. Secure DDS uses a provisioned identity certificate and key pair for each plane. It also uses shared certificate authority, governance, and permissions material. That material is provisioned with the `--dds-security-*` flags. Secure DDS is active when that security config is enabled (`DDSSecurity` enabled, with both cert/key pairs set).

While Secure DDS is active, the plain MQTT source does not open even with a broker provisioned. The reason is a secured-only discovery policy in that mode. Falling back to plain MQTT would silently degrade secured discovery to insecure discovery.

An announcement names a memberlist endpoint for a node that has not joined yet. A hint names a journal tip for a peer that is already connected. Announcements are advisory presence, not membership. Every candidate still passes the self and joined-member filters. One failing source never stops the others.

Hints ride the hint bus. Hints publish over DDS. Hints also publish over MQTT when a broker is provisioned and Secure DDS is not active.

A relay is a forwarder that republishes what it receives. One relay per plane feeds a single merged channel. Duplicates collapse in that merged channel. Re-applying a hint changes nothing. The pull loop is the 5-second loop that fetches missing journal events. Keeping that loop safe to repeat is the point of the collapse. Publication is bounded per plane. Any failure drops quietly because the 5s ticker still converges without any hint at all.


Anchors are ordinary memberlist members. They are not dedicated infrastructure or a special protocol. Stable and reachable is the whole requirement. Each anchor entry names coordinates alongside its address. A node tries the nearest anchor first. It does not dial a far anchor that happens to sit first in a flat list.

For example, a truck in the north pit dials the north depot. That avoids a dead link toward a far anchor. Without geo scoping, list order would decide for the whole planet.

An anchor holds still and keeps its backhaul for as long as it anchors. It keeps the same position, address, and route in. That is a role, not hardware.

A parked truck can anchor for a shift. Holding still is operationally the hard part. The moment it drives off, every address pointing at it goes stale. Newcomers then dial nothing.

Prefer anchors that cannot wander, such as the depot office, the rim relay mast, and the site server host. Treat a wheeled anchor as temporary, with an expiry, not a fixture. If the depot anchor itself dies, covered members keep gossiping undisturbed. New arrivals fall through to the nearest entry after the dead one. The rim mast covers exactly the depot's gap because geography ordered the list, not luck.

Robots sharing no routable path need nothing at all. They are separate fleets by definition. No discovery mechanism fixes physics.

**DNS note:** The embedded DNS server (:8053) serves names to workloads, not to discovery, so nodes find each other through the ways above, nothing queries anyone's DNS to bootstrap, and no external DNS is ever required.


### Pit-Rim Anchor Links


An open-pit mine gives the concrete shape: the rim is the pit's top edge, and a relay mast there sees the whole pit by line-of-sight. The boundary is the pit rim (fiber + power): depot office, anchor, roaming haul truck and drill rig, and a haul truck in a dead zone.

The anchor on the rim reaches the internet and HQ by fiber.
The depot office covers the anchor, the roaming haul truck, and the roaming drill rig by wireless.
A truck in a dead zone has no link and keeps working local-first, partitioned from the mesh.

**Pit-rim anchor flow. Parallel links (non-sequential).**

- Anchor → fiber → Internet / HQ (fiber link) [backhaul, parallel]
- Depot office → wireless coverage → Anchor [coverage]
- Depot office → wireless coverage → Haul truck (roams) [coverage]
- Depot office → wireless coverage → Drill rig (roams) [coverage]
- Haul truck (roams) → anchor or depot-LAN mDNS → Mesh segment [join]
- Drill rig (roams) → anchor or depot-LAN mDNS → Mesh segment [join]
- No link: Depot office ✗ no coverage — Haul truck (in dead zone) (partitioned, keeps working local-first) [absent]


**Rolling in and out.** A truck rolling into coverage joins through the depot anchor. It
learns the mesh and runs. Rolling into a dead zone, it partitions
and keeps working local-first. Rolling back out, it rejoins
through the anchor or depot-LAN mDNS, whichever answers first.


## One Flat Segment, No Hierarchy


There is exactly one flat memberlist segment per fleet, with no hierarchy above it: no super-nodes, no representatives, and no cross-segment sync protocol.
“Segment” elsewhere in this document means a network partition (a split half), never a hierarchy level.

Keep one flat segment up to about 200 nodes, and past that still do not add hierarchy on speculation.
The practical ceiling is low hundreds, so 200 keeps margin and the system keeps one topology, one merge path, and one failure model.
The revisit trigger is sustained fleets past ~200 with pull-tick saturation in metrics (see /docs/scaling/).


**Concrete example.** A depot anchor serves a 40-truck pit. The anchor
holds still with backhaul. Trucks join through it or over depot-LAN
mDNS. Gossip traffic stays small per truck.


**Gossip latency at 40 nodes.** A pressure update (pressure is a node's reported load, defined under
Scheduling below) is visible to a peer in one 200ms gossip round and fleet-wide in about 700ms for that
40-node fleet (log3(40) is about 3.4 rounds, and 3.4 rounds at 200ms each is about 680ms).


**Distance changes nothing.** A surveyor robot 50km out in the exploration field joins the same
segment through the same anchor over its long link. It dials one
address, learns the mesh, syncs the journal, and runs. Distance
changes nothing about membership.


**Why not layer it.** A hierarchy would insert a representative layer between the
surveyor and the pit. It would save bandwidth that is not scarce,
while the surveyor still needs its long link to reach anything at
all. Flat is simpler, and layering gains nothing.


## Scheduling


**Placement flow:** the segment leader assigns waiting workloads to nodes, starting with orphans, and writes
each assignment back into the journal so every node sees the same decision.

1. Segment Leader (lowest UUID alive) → highest class first: orphans, then unassigned; call pickNode → candidate (the alive peer with the lowest pressure among members that fit the workload's memory request, ties broken by fewest active workloads; pressure is a node's reported load, the maximum of its CPU, memory, and disk use percentages, gossiped to peers)
2. Segment Leader → spec copy {id, epoch, AssignedNodeID: candidate, image, resources{memory_mb}} → append ONE workload.spec line → Journal (journal.jsonl) on leader
3. Journal on leader → peer sync (POST /v1/sync over Noise :8443) → Journal (journal.jsonl) on candidate → Views assign spec to AssignedNodeID → Candidate Reconciler


**Segment leader.** In each connected segment, the alive node with
the lowest UUID string is the leader.


**Orphans first, then highest class.** The leader handles orphans
first. Orphans are specs whose owner is no longer alive. The leader
then assigns unassigned workloads highest class first (QoS classes
order guaranteed first, then burstable, then besteffort; see
/docs/qos/).


**Assignment choice.** Each assignment goes to the alive peer `pickNode` returns (pickNode rule above).


**Nothing fits, wait.** A request nothing fits waits unassigned for the next tick. It does
not land where it cannot run. The exception is when a higher class
displaces a lower one (see /docs/qos/).


**Reunion.** When segments reunite, journals sync and state converges. Pressure
sampling and placement order are detailed in /docs/metrics/.


**Gossip only.** The scheduler reads pressure only from gossip, never from the local sampler, so the leader
sees exactly what every other node sees, with no special-cased self. Each partition's leader therefore places
from its partition's gossip under the same rule; a sampler-direct read would be fresher for self and staler for
peers, splitting the decision input for no gain.


**Orphan reassignment.** An orphan is a live spec (`Removed=false`) with
`AssignedNodeID` != `Nil` whose owner is absent from the alive
membership set.


**Epoch.** An epoch (the `AssignmentEpoch` on the spec) is the
per-workload spec generation counter: a number incremented by every
competing rewrite of that spec. Reassignment, image update, and QoS
eviction all derive epoch+1 from the same base copy. Initial
assignments carry epoch zero. The highest epoch wins.


Only `NodeStateAlive` counts as alive. Suspect, dead, left, and
unknown all mark the owner gone. This favors fast failover.


Only the segment leader acts, on each tick. Each tick does exactly this:


1. Read members and build the alive set. Zero alive members is a
   no-op. Nothing is assigned or reassigned.


2. Classify specs. A spec with `Removed=true` is
   skipped - a stop wins over any spec copy at any epoch. A spec
   whose `AssignedNodeID` is in the alive set is healthy and left
   alone. Orphans (owner not alive) come first. Unassigned specs
   (`AssignedNodeID` == `Nil`) follow, highest QoS class first, with
   view order within a class.


3. Reassign orphans first. The owner is not alive, so the spec is
   pointed at the `pickNode` choice. `AssignmentEpoch` is incremented
   by one. One new `workload.spec` event is recorded through
   `RecordEventAndLog`. The next tick reads the new copy from the
   view, so each orphan is rewritten once per epoch.


4. Assign unassigned. A spec with `AssignedNodeID` == `Nil` is assigned
   to the `pickNode` choice. It is recorded as one new `workload.spec`
   event. Initial assignments carry epoch zero.


There is no separate liveness guard to apply after the `pickNode` choice (pickNode rule above). A spec `pickNode`
cannot place waits for the next tick.


Convergence follows the view rules in
internal/journalview/workloads.go (putEvent, keepStored). The
higher epoch always supersedes the stored copy. Equal epochs fall
back to byte-larger serialization. Tombstones (`Removed=true` stop
copies) dominate both.

**Merge.** Concurrent reassignments from opposite partitions therefore converge on the highest epoch, and state converges to that one winning copy on every node. Duplicate execution can happen across partitions (for example, a flapping node can cause it), but it never happens intentionally within one partition, where the reconciler runs a spec only on its assigned node; when the views converge, duplicate processes running the losing copy stop, because the converged view no longer assigns the spec to their node. Stale copies never resurrect a stopped workload.


**Why the epoch exists.** Without this generation counter (see
**Epoch** above), there is no way to tell which competing rewrite is
newer. A reassignment differs from the stored copy only by node ID.
Byte comparison would pick the larger UUID instead of the newer
assignment. The orphan would stall whenever the dead owner’s ID
happened to be larger.


*Maintainer note:* the leader-only scheduling above lives in `internal/reconciler/scheduler.go`
(`scheduleWorkloads`), invoked from `RunLoop` on each tick, and classifies specs with `pendingIndexes`.

## Reconciliation Rhythm


Each tick compares the desired state in the view against what is running. Each tick then closes the gap. That comparing-and-closing is level-driven reconciliation. Peer sync pulls every 5 seconds. The reconciler compares desired against running every 1 second.

An apply signal is a notice that a journal apply changed the view. The reconciler also runs on each apply signal. That notice wakes the reconciler promptly. Journal applies from local records and peer-sync pulls are the one wakeup channel. Apart from that wakeup, nothing waits to be notified. The 1s ticker stays as the fallback.

The intervals are only the current tuning. That fits a system built for partitions, where event delivery is exactly what cannot be relied on. For example, if the apply signal for a newly recorded spec is missed, the next 1s pass still reads the desired state from the view and picks the work up. The same pass covers a handler crash or a partition healing mid-pass. No one has to notice.

Event-driven designs react faster but drift silently when a delivery drops. Even Kubernetes pairs watches with resync periods as a backstop.

A faster loop nests inside the slow tick without changing this. Health checks, watchdogs, and pressure sampling that need millisecond reactions run on a short local beat (500ms, in internal/reconciler/fastpath.go) over the same running state. The fast loop never reads the journal. It writes to the journal only when something crosses from one state to another.

That write-on-crossing rule is the edge-only rule. A crossing is a workload going from healthy to sick, or a restart being decided. Raw observations stay in memory. Only those edges converge.


## Conflict Model


Concord sidesteps most conflicts by construction. Every workload
run mints a fresh unique ID, so concurrent submissions never
disagree about the same key. Merge of distinct IDs is a union.


That union is a CvRDT (convergent replicated data type). The
journal is a grow-only set of immutable events. Merge is set
union. Union is associative, commutative, and idempotent, so
segments converge to the same set without any node coordinating
the merge.


Sync applies unknown IDs and skips known ones. Every segment
therefore converges to the same event set regardless of partition
history or arrival order.


**Pins and pin generation.** A pin is a recorded binding of a node
ID to the public key (and identity binding) first seen for that ID.
The pin generation is the counter carried in that binding: the
highest generation seen for a node wins, so a deliberate key rotation
bumps the generation and re-pins, while a different key at the same
generation is rejected.


Pins follow the same highest-wins pattern as the spec assignment Epoch above, so an identity conflict resolves
the same way a spec conflict does. Views are deterministic projections of that set. Tombstone dominance, higher
assignment epoch then byte-larger live specs, and highest-generation pins all resolve without wall-clocks.


The sidestep leaks in one place. Nodes re-record the spec.
Initial assignment writes its own `workload.spec` copy per ID.
Orphan reassignment writes a copy with the epoch incremented by
one.


One workload ID can therefore end up with several distinct spec
events from different authors. These are conflicting same-ID
writes. The view must resolve them deterministically.


Landed rules in internal/journalview/workloads.go (putEvent):


* **Tombstone dominance.** A stored tombstone (`Removed=true`) is
  never replaced by a live spec copy, regardless of arrival order
  or epoch. A stop wins over any spec copy.


* **Live-live tiebreak.** Two live specs for one ID resolve by
  deterministic comparison. The higher `AssignmentEpoch` wins. Byte
  comparison runs only on an epoch draw, where the byte-larger
  serialization wins.


**Equal epochs lose causality.** Causality is not preserved at equal epoch: when an image update, an orphan
reassignment, and a QoS eviction all derive epoch+1 from the same base copy in different partitions, byte order
picks the survivor and the losing change is silently superseded; only the tombstone rule is absolute. For
example, from an epoch-0 base copy, one partition's image update and another partition's QoS eviction both
arrive as epoch+1 copies, the byte-larger serialization wins, and the other change is lost.

A reassignment therefore always supersedes the stored copy it was
derived from. Concurrent reassignments from opposite partitions
converge on the highest epoch, regardless of arrival order.


All rules are order-independent. Every node converges to the same
stored copy, no matter the sync arrival sequence. No wall-clock
participates in these paths.


Assignment rides in `workload.spec` itself rather than a separate event type, deliberately, because a separate assignment stream would not remove the conflict. It would only move it: opposite partitions would still write concurrent claims for one spec id, and those claims would still need highest-epoch-wins to converge.

The separate stream would also add a second stream to merge, a join across streams in the scheduler and reconciler, and a stop-wins question spanning two orderings instead of one three-line check.

Duplicate spec copies are therefore the cheaper wart: storage is cheap, merge stays deterministic, and old journals need no migration.


## Object Model


Fleets are single-tenant: one operator, one trust domain, every node provisioned with the same CA (certificate authority) and gossip key, cooperating rather than distrusting each other. Isolation between customers therefore happens at fleet level, with separate meshes, not inside one mesh.

Tenancy within a mesh would demand per-object auth, quotas, and tenant-aware scheduling, which is the CP machinery Concord rejects. Mutually distrustful workloads sharing one mesh would be a different system, not a new object kind.

The workload is the only object. There is one spec (internal/workload/workload.go:Spec), one assignment flow, and one convergence story.


### One Spec


New needs arrive as workload fields rather than new kinds. Image, command, env, resources, ports, health, restart policy, and timeouts already live there, and volume mounts, network policy, and secret references belong there too.


### Why Not One Kind per Concern


Kubernetes follows the CP model by comparison. A central API server backed by an etcd quorum arbitrates a registry of specialized kinds, and each kind has its own controller and lifecycle.


| Kubernetes kind or kinds | Concern |
| --- | --- |
| Deployments | Describe desired pods |
| PVs and PVCs | Separate storage provisioning from consumption, so volumes outlive their claimants |
| Services and Ingress | Carve networking and edge routing into independently owned objects |
| ConfigMaps and Secrets | Split configuration out of the pod spec |


That granularity serves multi-tenant clusters where different teams own different concerns and a quorum is always reachable to serialize them. Concord has neither pressure: whole workloads are pinned to nodes and execution is local-first, with no quorum to appeal to.

Each additional kind would multiply the expensive surfaces. Each would need its own view with merge rules, scheduler handling, reconciler branch, IPC and SDK endpoints, and partition coverage in Resonance. Convergence machinery is owed per kind, and the assignment epoch shows what that costs for the one kind Concord has.


### What Dies with the Workload


A stop reaps everything the workload owns, storage included. The tombstone (`Removed=true`) dominates every live copy at any epoch, and nothing attached to the workload survives it as workload-owned storage. Stage directories are reaped with the workload. Blob chunks stay in the content-addressed store until operator garbage collection (GC). Garbage collection is operator-run cleanup that deletes unreferenced chunks. See Garbage in /docs/files/.

Deduplication (dedup) means storing identical bytes once and sharing them between specs. That sharing may keep those chunks alive for other specs. This follows from failover rather than simplicity, because a workload can be reassigned to another node at any time.

Node-local data that outlives it therefore strands itself where nothing runs. Making such data useful would require replicated volumes, a consistency subsystem of its own, which would contradict local-first.

Durable needs already have homes: shared mission state belongs in the journal, where it converges, images and models belong in the registry, and logs are streamed out. What remains is scratch space, workload-scoped by nature, provisioned with the workload and deleted with it.


### When a Kind Splits Out


A new kind splits out only when it has an independent lifecycle and different merge semantics, meaning state that must survive a workload's tombstone under rules stop-wins cannot express. No such case exists today, so until one arrives with a concrete use, bake it into the workload.


## The Journal


The journal is one file, `journal.jsonl` under the config root. It is created with owner-only permissions. Every event is one JSON line.

An append marshals the event to JSON. It appends the line plus its newline in a single write. It fsyncs before returning, so the bytes are on disk before the caller is told it succeeded.

A mutex is a lock that allows only one writer at a time. `O_APPEND` is an open flag that forces each write to the end of the file. Appends serialize through a mutex and `O_APPEND`. Concurrent writers therefore never interleave mid-line. Every recorded byte offset stays a line boundary for the life of the file.

The serving index is the offset index that lets a server find a cursor's position in the file. See [cursors.md](cursors.md). Readers open separate read-only handles. That index seeks by offset on those handles.

At open, the journal truncates any unterminated torn tail past the last newline. It fsyncs that truncation. Only then does it seed the in-memory dedup set, which holds one entry per event ID in the file. Memory use is O(events) in journal size.

A probabilistic filter is a compact approximate set. It can report an absent ID as present. It therefore cannot replace exact dedup. Exact dedup needs every ID. So no probabilistic filter is used.

Archiving or rotating `journal.jsonl` is operator-owned (see /docs/trail/). Rotation resets the set on the next open.

That encoding is more than enough and stays that way on purpose. Coordination events are small and infrequent, so parse cost and verbosity never matter. Grep-able text keeps failure dumps and Resonance replays readable.

The one real limit is that lines cap at 10MB (`maxJournalLineBytes` in internal/journalreader/jsonl_reader.go). That is far above the 64KB scanner default. A single oversized payload therefore fails loudly instead of mysteriously.

High-rate telemetry never belongs here. That traffic wants last-value semantics on a data plane: each topic keeps only its latest reading. A newer arrival simply overwrites it. There is no history and no replay, so late duplicates are harmless by construction. The journal is the opposite: total history with deterministic replay. That is exactly what coordination needs, and what telemetry would drown in.

That total history is only as trustworthy as who wrote each line, so the remaining question is authorship. Journal events ride connections authenticated by Noise. The events themselves carry no per-event signature. A member holding fleet credentials can therefore hand-write any `NodeID` into a line it appends or serves.

The mitigation is membership-level, not per-line: pins plus generation (see Pins and pin generation under Conflict Model) keep a stolen key from forking identity silently. Hand-written lines still converge through the same view rules.

Explicit revocation (deny lists beyond pinning) is future work. The assumption is the mutually trusted fleet described under Object Model.
