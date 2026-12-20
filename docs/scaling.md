# Scaling: How Far One Segment Goes

The question this answers: at what fleet size does a single memberlist
segment break, and do we need multi-segment hierarchy?

Short version:
not at any fleet size we will run. The gossip layer stays bored into
the thousands; the practical ceiling is a few hundred nodes and it
comes from journal sync, not membership. Hierarchy is not needed.

Running example through this document: a 30-truck open-pit mine, one
segment, default 5s sync tick, 500ms pressure beat.

The three membership mechanisms

Membership runs on three loops. Only one of them grows with fleet size
in a way that matters:

  every 600ms:   probe ONE random peer ──► ack? ──► suspect? ──► dead?
                 (O(1) per node, always: one ping out, one ack back)

  every 200ms:   gossip to 3 random peers ──► piggyback queued updates
                 (metas, pressure, joins, suspects; each update sent
                 ~4 x ceil(log10(N+1)) times per node, then dropped)

  every 15s up to 32 nodes, scaling with N (45s at N=100, 90s at N=1000):
                 push/pull ONE random peer ──► full state both ways
                 (the backstop: heals anything gossip lost)

Picture 30 trucks. Each truck pings one random truck on each 600ms probe tick,
gossips to three trucks every 200ms (five times a second), and swaps
full notebooks with one truck every 15 seconds - at this size the
push/pull interval is still 15s. Nobody ever broadcasts to everybody:
that is the whole trick, and it is why this scales.

Measured on this tree (loopback)

| What | Result |
| Gossip metadata per node | 292 bytes of the 512 cap (43% headroom left) |
| Pressure update visible on a peer | ~200 ms typical, ~700 ms worst case (500 ms publish beat plus a gossip round) |
| 8-node join storm | full mesh in 1.6 s |
| 10-node join storm, no rejoin | one viewer blind to one joiner for ~25 s, then healed, zero suspects |
| Same storm with production 5s rejoin | full mesh in 7.2 s |

The 25s stall deserves one paragraph because it looks like a scaling
wall and is not. A lost alive-message heals only at push/pull cadence,
and the first push/pull fires after a random stagger within the
interval, with a retry one interval later on failure. At the test's
small size the interval is 15s (15s holds up to 32 nodes, then scales:
45s at N=100, 90s at N=1000), so a single lost message can hide one
node from one viewer for 15-30s. The scratch test never rejoined, so
it sat out the full cycle. Production re-joins candidates every
discovery round (5s), bounding the same event to ~7s as measured. No
correctness impact either way: the scheduler places from a slightly
stale set for a few seconds, the journal loses nothing.

The math (memberlist v0.5.4, our DefaultLocalConfig)

Per update, each node transmits it about 4 x ceil(log10(N+1)) times
(memberlist RetransmitMult=4):

| N | sends per node per update | gossip send BW at 1 update/s/node |
| 30 | 8 | ~3.2 KB/s |
| 100 | 12 | ~4.8 KB/s |
| 500 | 12 | ~4.8 KB/s |
| 1000 | 16 | ~6.4 KB/s |

Assumes ~400B compound packets (292B meta plus envelope, compression
and AES-GCM on). Note what is missing from the table: N. Per-node
gossip bandwidth is nearly flat with fleet size; only the log factor
moves. Dissemination takes gossip rounds of 200ms times ~log3(N):
about 1.3s at N=1000. Failure detection runs
2 x log10(N) x 600ms (SuspicionMult=2, ProbeInterval=600ms) plus
probe timeouts: a 1.2s suspicion floor at small N, declare-dead
around 1.7s to 2.2s there, stretching to roughly 4s to 5s at
N=1000, so orphan failover degrades gracefully, not
suddenly. Push/pull full-state runs every 15s up to 32 nodes, then
scales (45s at N=100, 90s at N=1000); at N=1000 each round is one
transfer of ~400B x N per 90s, about 4.4 KB/s. Trivial.

Where the real wall is

Not gossip. Journal sync: every node pulls every alive peer every 5s
tick, O(N^2) cluster-wide sync requests and applies per tick. The
handshakes are not per tick in steady state: Noise sessions are
pooled and reused per peer for up to 60s (transport/client.go
maxSessionAge), so one handshake carries about twelve ticks of pulls
and the per-tick cost is N-1 sync requests/applies over existing
sessions, not N-1 new handshakes. A cold join still pays N-1
handshakes once, when the sessions are first established:

  tick (5s) on ONE node, N=100:          tick on ONE node, N=500:
    pull peer 1 .... sync request          pull peer 1 .... sync request
    pull peer 2 .... sync request          ...
    ...                                     pull peer 499 .. sync request
    pull peer 99 ... sync request         x N nodes = 250,000 sync requests
  x N nodes = 10,000 sync requests           per 5 seconds, cluster-wide
    per 5 seconds, cluster-wide

Per node per tick that is N-1 sync requests/applies (199 at N=200);
steady-state handshakes amortize to roughly (N-1)/12 per tick per
node over the 60s reuse window. The tick wall past ~200 nodes is the
request/apply and membership-scan load in every subsystem that reads
membership. Members() itself serves a one-second cached snapshot
(invalidated on publish and join), so repeated reads within the
second share one metadata unmarshal pass instead of paying per call.

Practical single-segment ceiling: low hundreds of nodes, around 200
with margin. Behind it, those O(N) costs: one WireGuard tunnel per
peer per node, and membership scans in every subsystem that reads
membership (the one-second Members() cache caps the unmarshalling
those scans trigger, not the scans themselves).

Decision log

* No multi-segment hierarchy. Fleets of tens sit comfortably below
  the ~200-node practical ceiling; ambitious low-hundreds fleets
  sit at it and should watch pull-tick saturation metrics.
* If pressure ever builds, levers in order: debounce pressure
  publishing on flapping values; stagger pulls across the tick instead
  of all-peers-every-tick; scale the pull interval with N the way
  push/pull already does.
* Revisit trigger: sustained fleets past ~200 nodes, or pull-tick
  saturation in metrics. The TODO's "representatives only" sketch
  (segments sync internally, reps exchange digests across segments)
  stays parked until then.
* Metadata headroom: ~220 bytes left under the 512 cap. Budget new
  gossip fields against it.

Density, not just headcount

Every ceiling above assumes N nodes in one broadcast domain. Real
sites rarely do that: machines spread past radio range, links break,
and the fleet becomes natural partitions, which Concord treats as
first-class (per-partition leaders, reunion convergence). Geography
segments for free what hierarchy would segment in protocol. Plan
density like radio capacity: keep mutually reachable clusters in the
tens, let distance do the rest. The full procedure, antenna catalog,
link budgets, and worked cell sizings live in docs/radio.md.

If density still grows inside one connected segment, adapt cadence to
observed N (the pull tick can scale the way push/pull already does),
not behavior modes by anchor proximity. Proximity modes add boundary
flapping and partition fallbacks for a site shape (dense depot plus
sparse field, all mutually reachable) that operations should not
build. Parked unless a real deployment forces it.

The far end of this axis is the drone show: a thousand aircraft in one
sky, choreographed to the second. That system cannot be AP. Every
trajectory is computed centrally, time-synced, and broadcast
one-to-many from ground control with powerful antennas; a partition
stops the show by design (hover, then land). Total centralization for
total coordination. Concord sits at the opposite end: no center to
lose, coordination that survives the split, priced in headcount. Pick
by which failure you need to survive.

Where it lives

Membership (internal/peerdiscovery/memberlist.go, Start), gossip
fields (NodeMetadata in internal/peerdiscovery/peerdiscovery.go),
publish-on-change (Publish), the pull loop (internal/peersync/loop.go:
pullPeriodic every 5s), tunnel manager (internal/cn), placement
(internal/reconciler/scheduler.go:pickNode). Library parameters from
memberlist@v0.5.4 (config.go, util.go, state.go).
