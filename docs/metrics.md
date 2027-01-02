# Metrics and Pressure

Counts lie about load: two heavy workloads look lighter than five idle ones. So the scheduler places by pressure, sampled on the fast beat, with counts breaking ties.

Terms used throughout:

* **pressure:** `max(CPU, Mem, Disk)`.
* **trio:** those three 0-100 utilization percents (CPU, Memory, Disk).
* **member states:** alive, suspect (missed probes), dead (passed the suspicion timeout), left (has left), and unknown (no known state).
* **segment:** one mutually reachable membership domain (see docs/scaling.md).
* **bbolt:** the node's on-disk key-value store (see Disk in Placement, worked, below).
* **exposition:** the Prometheus text format served at `GET /metrics`.
* **segment leader:** the lowest-UUID alive member of the segment (`getLeader` in `internal/reconciler/scheduler.go`).


## The rule


**Rule:** Sample fast locally and keep raw numbers in memory, because the journal records transitions only: replay must converge on agreed events, not readings. What crosses a boundary is a summary or a transition edge, and what converges is the edge (sample routing is under Beats and routing below).

**Example:** A fast-beat health check that finds sickness writes exactly one falling-edge `workload.unhealthy {WorkloadID}` journal event; flat healthy lines write nothing, and rising edges work the same way. Every node merges that one event and agrees on it: nine hundred ninety-nine healthy checks write nothing anywhere, the thousandth finds sickness and appends exactly one event.

**Exclusions:** Per-sample journal writes, per-workload gossip, cross-node rollups, and new dependencies are excluded.


## Beats and routing


Three beats share one goroutine:

- fast (500ms): sample + health
- slow (1s, plus applies): reconcile + place
- trend (5s): capture trends

All three beats share one reconciler goroutine, so their handoff needs no lock.

Everything the sampler holds leaves through one route:

| Route | Path |
| --- | --- |
| trio | sampler (memory only) → trio → gossip → scheduler (slow tick, segment leader) |
| latest | sampler (memory only) → latest → stats endpoint → CLI, SDK |
| trends | sampler (memory only) → trends → stats averages |
| points | sampler (memory only) → points → /metrics → scrapers |
| edges | sampler (memory only) → edges → journal (transitions only) |

No door leads to another: gossip never carries samples or per-workload detail, the journal never carries readings or per-workload values, and exposition never carries history. Only the segment leader assigns placement.


## The trio


Each node samples three utilizations as 0-100 percents from:

* **CPU:** `/proc/stat`, as below.
* **Memory:** `/proc/meminfo`, used over total.
* **Disk:** Statfs (filesystem statistics, via `syscall.Statfs` in `internal/node/pressure.go`), used blocks over total on the concord data disk.

CPU is a ratio over time from `/proc/stat` deltas between beats (first sample reports 0; both deltas span the same two beats; idle counts idle plus iowait):

```text
CPU% = 100 × busy_delta / total_delta
     = 100 × (1 − idle_delta / total_delta)
```

Worked example: over one 500ms beat say the counters move from total 10,000 / idle 8,000 to total 10,500 / idle 8,300. Then total_delta is 500, idle_delta is 300, and busy_delta is 200, so CPU is 40%.

Percents normalize across heterogeneous hardware and fit the 512-byte gossip cap, with capacity beside percent where a peer derives absolute values:

| Metric | What travels | What a peer derives |
| --- | --- | --- |
| CPU | CPU percent + CPUMHz | CPU absolute |
| Memory | Memory percent + MemoryMB | Memory absolute |
| Disk | Disk percent only | No disk absolute (bytes free are not derivable from gossip) |

**Publish on change:** Full formulas live in
`internal/node/pressure.go`. The fast beat samples every beat;
`Publish` broadcasts only when values change, and `Members`
reads the last broadcast values (`SetPressure` writes the gossip
trio as atomics).


## Placement, worked

An orphan is a workload that was running and lost its owner.

**Hard gates:** Candidates first pass hard gates in `pickNodeCounts` (`internal/reconciler/scheduler.go`): pressure is the max of the trio (a node is as loaded as its most constrained resource), and alive is a gate, not a preference - only `State == Alive` members place, so the spec waits for an alive node instead of being stranded where it cannot run.

Only nodes fitting the requested memory qualify: requested MB must fit known free memory minus this tick's reservations (requested <= free - reservations).

A zero requested MB always fits; unknown node capacity (node MemoryMB == 0) also passes, so missing data must not strand workloads.


**Ordering among survivors:**

* Known pressure over unknown pressure: all-zero is the sentinel for
  unknown (fresh boot, not a measured 0%), so it is deprioritized
  below any measured node even at 95% load, but never excluded - if
  all candidates are unknown, pressure ties. A truly idle node
  reporting a measured 0/0/0 looks the same and is treated as unknown.
* Lowest pressure.
* Fewest assignments this tick: the this-tick count is consulted
  before the gossiped count, because gossip is a static snapshot for
  the whole tick.
* Fewest gossiped workloads.
* Lowest node-ID string: the deterministic tiebreak, regardless of
  member order.

**Class order** (docs/qos.md): guaranteed workloads place first and never give way, burstable workloads place next and yield to guaranteed, best-effort (`besteffort`) workloads place last and give way to everything, and orphans go before all of them.

All three candidates below are alive, measured (known pressure trio, not unknown), and fitting the requested memory, so the table exercises only the ordering below the hard gates. Three candidates:

| Candidate | CPU | Mem | Disk | Workloads | Pressure | Result |
|---|---|---|---|---|---|---|
| A | 70 | 20 | 10 | 1 | 70 | Loses |
| B | 15 | 15 | 80 | 0 | 80 | Loses |
| C | 15 | 15 | 10 | 4 | 15 | Wins |


**Result:** C wins despite four workloads because counts only break
ties. B loses
despite zero workloads because its disk is the bottleneck. Single-writer placement
makes this safe: assignments happen sequentially, so nodes do not all flee the same hot node at once.


Disk doubles as the survival signal. A full disk fails journal appends
and bbolt writes together; a node reporting near-full disk sinks in
placement, and the number warns long before the failure.


## Per-workload stats

Sampling takes, for one workload, cumulative CPU nanoseconds, memory usage bytes, and memory limit bytes as counted by the kernel per workload (cgroup, the kernel facility for grouping a workload's processes and resources).

CPU percent is differenced across beats (first sample for an ID reports 0), memory percent is usage against its limit (0 when the workload has no limit), and `MemUsageMB` always reports absolute usage. The latest sample per workload sits in memory only.

`GET /v1/workloads/{id}/stats` returns one `WorkloadStats` value - live `CPUPercent`, `MemPercent`, `MemUsageMB`, and `MemLimitMB`, the trend averages `AvgCPUPercent`/`AvgMemPercent`, and the host trio under `Node` (404 when the workload was never sampled). The SDK client returns that same value to programmatic callers.

The CLI prints workload CPU% with its average, memory as percent and MB of the limit with its average, then the node CPU/Mem/Disk percents. When the workload has no memory limit, the CLI prints a 0% placeholder with MB usage and average, and no limit denominator (for example `0% (123 MB, avg 0%)`).


## History and exposition


Latest values answer “how loaded now”; trends answer “where is it
going”.


**Trend ring:** Every 5 seconds the reconciler captures current
readings into per-workload trend rings (the `trend` round-robin series
in `internal/node/trend.go`, `trendWindow` = 720 slots each: one hour
of context per workload trend ring at the 5s capture, oldest
overwritten, memory flat forever). Workload stats shows the trend-ring
window averages beside the live reading.


**Exposition:** `GET /metrics` (plus `concord metrics`) serves
everything in Prometheus text exposition format for external collectors.
Trends hold the window and exposition serves points (routing above).

Exposition also includes the `concord_node_latitude` and `concord_node_longitude` gauges; trail behavior lives in docs/trail.md.


## Where it lives


| Component | File |
| --- | --- |
| Sampler host trio | `Sampler.SampleHost`, `Sampler.LastHost` in internal/node/pressure.go (`syscall.Statfs` for disk) |
| Per-workload sampling | `Sampler.SampleWorkload`, `Sampler.Workloads`, `Sampler.samples` in internal/node/pressure.go |
| Sampler lock | `Sampler.mu` in internal/node/pressure.go (guards shared maps and state against concurrent IPC and endpoint reads: workload stats, `/metrics`, workload lists; all beats share one reconciler goroutine, so a slow reconcile delays fast beats on it) |
| Trend ring (720 slots at 5s capture) | `trendWindow`, `trend` in internal/node/trend.go; `Sampler.CaptureTrend`, `Sampler.Trend` in internal/node/pressure.go |
| Trail ring (720 points, 10-metre moves) | `trailSize`, `trailMoveKM` (= 0.01 km) in internal/node/trail.go; `Sampler.RecordPosition`, `Sampler.Trail` in internal/node/pressure.go |
| Gossip trio fields | `NodeMetadata` in internal/peerdiscovery/peerdiscovery.go; `SetPressure`, `Publish` in internal/peerdiscovery/memberlist.go |
| Placement | `pickNode`, `pickNodeCounts`, `prefersNode` in internal/reconciler/scheduler.go |
| Segment leader | `getLeader`, `isLeader` in internal/reconciler/scheduler.go |
| IPC workload stats endpoint | `GET /v1/workloads/{id}/stats`, `handleWorkloadStats` in internal/ipc/handlers.go |
| IPC metrics endpoint | `GET /metrics`, `handleMetrics`, `renderMetrics` in internal/ipc/metrics.go |
| SDK stats and metrics | `Stats`, `Metrics` on `sdk.Client` in the concord-sdk module (github.com/podomy/concord-sdk) |
| CLI stats and metrics | `concord workload stats`, `handleWorkloadStats` in internal/cli/workload.go; `concord metrics`, `handleMetrics` in internal/cli/metrics.go |
