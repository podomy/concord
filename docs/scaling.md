# Scaling: How Far One Segment Goes


The question this answers: at what fleet size does a single memberlist
segment break, and do we need multi-segment hierarchy?


* **Memberlist:** the membership layer that tracks fleet members by
  probing peers, gossiping updates, and periodically exchanging full
  state.
* **Backhaul:** the connection between cells that still carries
  membership and journal sync between them; a site is backhauled when
  its cells are connected that way.
* **Segment:** one mutually reachable membership domain - a cluster of
  nodes that can probe, gossip, push/pull, and journal-sync to each
  other. Every `N` below counts nodes in one segment. A partition
  outside that reachability is a different segment until it rejoins;
  backhauled multi-cell sites whose cells still reach each other for
  membership remain one segment across cells (see docs/radio.md).
* **Journal sync:** every node pulls every alive peer on the default 5s
  sync tick, so nodes apply each other’s journal records.
* **Pressure / 500ms pressure beat:** the load reading sampled on the
  local 500ms cadence and published on change (publish-on-change; see
  docs/metrics.md).
* **Probe / suspect / dead:** a probe is a ping to one random peer; a
  peer that misses probes becomes suspect; after the suspicion timeout
  it is declared dead.
* **WireGuard:** encrypted VPN-style tunnel protocol.
* **BW:** bandwidth, in one-way send bytes per second unless stated.
* **AES-GCM:** AES in Galois/Counter Mode, authenticated encryption
  used for memberlist gossip.


## Short version


A single segment does not break at any fleet size we will run: gossip scales to thousands, but journal sync caps a single segment at a few hundred nodes, primarily from journal sync requests, secondarily from WireGuard tunnels and membership scans - not from membership gossip. Hierarchy is not needed.


Running example through this document: a 30-truck open-pit mine, one
segment, default 5s sync tick, 500ms pressure beat.


## The three membership mechanisms


Membership runs on three loops, and each loop talks to only a few
peers: probe one peer, gossip to three, push/pull with one. Only one of them grows with fleet size
in a way that matters:

1. every 600ms → probe ONE random peer → ack (ok) or no-ack → suspect → timeout → dead (O(1) per node, always: constant work independent of N, one ping out, one ack back)
2. every 200ms → gossip to 3 random peers → piggyback queued updates (metas, pressure, joins, suspects; each update is sent a few times per node, then dropped - see Appendix: derivation)
3. every 15s up to 32 nodes, scaling with N (45s at N=100, 90s at N=1000) → push/pull ONE random peer → full state both ways (the backstop: heals anything gossip lost)


Picture 30 trucks running those three cadences (one probe each tick, gossip only when broadcasts are pending in the queue - publish-on-change, so a calm fleet sends nothing in most rounds - and one push/pull partner at this size). Nobody ever broadcasts to everybody.


## Measured on this tree (loopback)


| What | Result |
| --- | --- |
| Gossip metadata per node | 292 bytes of the 512 cap (43% headroom left) |
| Pressure update visible on a peer | ~200 ms typical, ~700 ms worst case |
| 8-node join storm | full mesh in 1.6 s |
| 10-node join storm, no rejoin | one peer blind to one joiner for ~25 s, then healed, zero suspects |
| Same storm with production 5s rejoin | full mesh in 7.2 s |


Note on the pressure row: "visible" means the new trio appears in
`Members()` metadata on the peer. Timing is the 500 ms publish beat
plus a gossip round (~200 ms typical, ~700 ms worst case); placement
acts on the 1s slow tick, so a placement change may wait for the
next slow tick after visibility.


**Measured stall - result:** A single lost alive-message can hide one node from one peer for 15-30s (the peer is the viewer here, the node whose membership view missed the join). The no-rejoin test sat out the full cycle; with production rejoin (see table above), it heals sooner.

**Mechanism:** A lost alive-message heals only at push/pull cadence. The first push/pull fires after a random stagger within the interval, with a retry one interval later on failure; at the test's small size the interval is 15s. Production retries join candidates (discovered peer addresses not yet joined) every discovery round (5s).

**Implication:** No correctness impact either way: the scheduler places from a slightly stale set for a few seconds, and the journal loses nothing.


## The math (memberlist v0.5.4, our DefaultLocalConfig)

*Base note:* `log10` is the base-10 logarithm memberlist uses for retransmit and suspicion counts (decimal digits of `N`); `log3` below is base-3, used only for dissemination because gossip branching triples the informed set per round at best - different bases by a constant factor, never read one as the other.

Conclusion rows only here (N=30, N=200); the full derivation, with all rows, is in Appendix: derivation at the end of this document. The originator-only column is just a node's own updates; the relay columns add the work of forwarding every other node's updates, because at 1 update/s/node a node relays `N` distinct updates/s, not one.

| N | sends per node per update | originator-only send BW at 1 update/s/node | distinct relay volume per node (N updates/s x ~400B) | relay demand to retransmit limit (x sends) |
| --- | --- | --- | --- | --- |
| 30 | 8 | ~3.2 KB/s | ~12 KB/s | ~96 KB/s |
| 200 | 12 | ~4.8 KB/s | ~80 KB/s | ~960 KB/s |

**Wire cap:** A gossip round runs 5 times a second to 3 peers, and memberlist caps each packet at its 1400B UDP buffer minus compound and encryption overhead (~1.37KB of messages), so a saturated node sends at most ~3 x 5 x 1.37KB, about 21 KB/s (less after compression), with a similar receive rate.

**Coalescing:** Demand exceeds that cap at every row above, so under continuous change the queue coalesces: a newer update for a node replaces its queued older one, intermediate values are dropped, and actual wire load stays at or below the cap while dissemination slows.


**Dissemination:** A new update reaches the fleet in about 1.3s at N=1000: ~log3(1000) rounds (~6.3) x 200ms gossip rounds ≈ 1.3s (log3: base-3 logarithm, see the base note above).

**Failure detection:** A dead peer is declared dead in ~2s at small N (around 1.7s to 2.2s, suspicion timeout floored at 1.2s for N<10, probe timeouts added), stretching to roughly 4s to 5s at N=1000 (~5s at N=1000), so orphan failover degrades gracefully, not suddenly.

**Push/pull:** Full state is exchanged with one peer at the cadence above. One initiated round at N=1000 sends ~400B x N per 90s interval, about 4.4 KB/s send; counting the matching receive roughly doubles it (~8.8 KB/s send+receive for the exchange), and rounds peers initiate to this node add more on top. Even so, trivial.


## Where the real wall is


### Journal sync

The journal-sync ceiling above is journal sync requests (and their applies).

Every node pulls every alive peer every 5s tick (O(N^2): work grows with the square of N, `N` nodes each pulling `N-1` peers), so `N(N-1)` cluster-wide sync requests and applies land per tick.

Per-peer work elsewhere is still one unit per peer per node, including membership scans in every subsystem that reads membership.

Worked example at N=200: each node pulls every other peer once per 5s tick, so per node that is 199 pulls per tick and 199 x 200 = 39,800 sync requests per 5s tick cluster-wide [N(N-1)] (handshakes amortize over pooled 60s sessions at roughly (N-1)/12 per tick - 60s/5s = 12 ticks per session; requests do not). A cold join still pays N-1 handshakes once, when the sessions are first established.


### Per-tick request load and membership scans

For the journal-sync ceiling above, `Members()` itself serves a one-second cached snapshot (invalidated on publish and join), so repeated reads within the second share one metadata unmarshal pass instead of paying per call; the cache caps the unmarshaling those scans trigger, not the scans themselves.


### Practical single-segment ceiling

The journal-sync ceiling above: low hundreds of nodes, around 200 with margin.


## Decision log


* No multi-segment hierarchy. Fleets of tens sit comfortably below
  the journal-sync ceiling above; ambitious low-hundreds fleets sit
  at it and should watch pull-tick saturation metrics.
* If pressure ever builds, levers in order: debounce pressure
  publishing on flapping values; stagger pulls across the tick instead
  of all-peers-every-tick; scale the pull interval with N the way
  push/pull already does.
* Revisit trigger: sustained fleets past the ceiling above, or
  pull-tick saturation in metrics. A parked multi-segment sketch - segments
  sync internally, and one representative per segment exchanges
  digests across segments - stays parked until then.
* Metadata headroom: ~220 bytes left under the 512 cap. Budget new
  gossip fields against it.


## Density, not just headcount

**Decision:** Keep mutually reachable clusters in the tens and let distance do the rest. Plan density like radio capacity.

Real sites usually spread past radio range or lose links and become natural partitions, which Concord treats as first-class (per-partition leaders, reunion convergence). The full procedure, antenna catalog, link budgets, and worked cell sizings live in docs/radio.md.

**If density still grows:** Adapt cadence to observed N inside one connected segment (the pull tick can scale the way push/pull already does), not behavior modes by anchor proximity. Proximity modes add boundary flapping and partition fallbacks for a site shape (dense depot plus sparse field, all mutually reachable) that operations should not build, and stay parked unless a real deployment forces it.

Choose by partition behavior: a centrally broadcast one-to-many design stops when partitioned, while Concord's coordination survives a split, priced in headcount.


## Where it lives


| Component | File |
| --- | --- |
| Membership | internal/peerdiscovery/memberlist.go, Start |
| Gossip fields | NodeMetadata in internal/peerdiscovery/peerdiscovery.go |
| Publish-on-change | Publish in internal/peerdiscovery/memberlist.go |
| Pull loop | internal/peersync/loop.go: pullPeriodic every 5s |
| Pooled Noise sessions | transport/client.go (`maxSessionAge`, 60s reuse) |
| Tunnel manager | RunTunnelManager in internal/cn/wireguard.go |
| Placement | internal/reconciler/scheduler.go:pickNode |
| Library parameters | memberlist@v0.5.4 (config.go, util.go, state.go); RetransmitMult=4; SuspicionMult=2, ProbeInterval=600ms (suspicion timeout 2*max(1,log10(N))*600ms, floored at 1.2s for N<10) |


## Appendix: derivation

Per update, each node transmits it about 4 x ceil(log10(N+1)) times (memberlist RetransmitMult=4). BW below is one-way send bytes per second unless stated.

| N | sends per node per update | originator-only send BW at 1 update/s/node | distinct relay volume per node (N updates/s x ~400B) | relay demand to retransmit limit (x sends) |
| --- | --- | --- | --- | --- |
| 30 | 8 | ~3.2 KB/s | ~12 KB/s | ~96 KB/s |
| 100 | 12 | ~4.8 KB/s | ~40 KB/s | ~480 KB/s |
| 200 | 12 | ~4.8 KB/s | ~80 KB/s | ~960 KB/s |
| 500 | 12 | ~4.8 KB/s | ~200 KB/s | ~2.4 MB/s |
| 1000 | 16 | ~6.4 KB/s | ~400 KB/s | ~6.4 MB/s |

**Assumption:** This table is a worst-case continuously-changing load at 1 update/s/node. Publish-on-change means steady state is far less; docs/radio.md says the same.

**400-byte packet assumption:** Assumes ~400B per update message in compound packets (292B meta plus envelope, compression and AES-GCM on).

**Relay demand:** Relay demand above is what forwarding would cost if every queued update were sent to its retransmit limit; it grows with `N` times the log factor.
