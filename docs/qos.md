# QoS: Who Gets the Node

Submit a workload with the class and memory flags. The `--memory` value
is in MB. Each example stages its binary with `--file`; the image
positional is a label only and is never fetched, so replace the local
path with your binary:

```sh
concord workload run --qos guaranteed --memory 2048 --file /usr/bin/perception=/path/to/perception:0755 perception:latest  # 2048 MB
concord workload run --file /usr/bin/logger=/path/to/logger:0755 logger:latest  # best-effort unless stated
```

QoS ranks workloads for two decisions: who places first, and who gives
way when nothing fits. Three classes, no more:

| Class | Placement | Preemption |
|---|---|---|
| `guaranteed` | Places first | Never gives way |
| `burstable` | After `guaranteed` | Preempts best-effort, yields to `guaranteed` |
| `besteffort` | Runs when room allows (the default) | Gives way to everything |

Note: `besteffort` is the literal token; the hyphenated form
“best-effort” is prose only.

Empty means best-effort, so every old spec behaves exactly as before.
Unknown classes are rejected at submit; a misspelling must never
schedule by surprise.

## What the name does and does not mean

DDS (Data Distribution Service) QoS governs packets: reliability, durability, deadlines, liveliness on message delivery.

Concord compute QoS ranks workloads for placement and preemption only.

Concrete bad example: you submit a workload as `--qos guaranteed` and expect its messages to arrive, but leave its DDS reliability at unreliable. The workload places first and never gives way, while its messages can still be lost - the two settings compose freely and neither substitutes for the other. A guaranteed workload still sets its DDS reliability separately, and best-effort compute says nothing about how its messages travel.

## Giving way, precisely

First, the terms used below, in plain words:

- **Leader:** the segment leader - the alive node with the lowest UUID string in its segment (a segment is a mutually reachable cluster of nodes - they can probe, gossip, push/pull, and journal-sync to each other over the network). Only the leader decides placement and displacement.
- **Tombstone:** a stored `Removed=true` spec - a stopped workload kept as a record so it is not resurrected. Tombstones still dominate.
- **Tick:** the scheduler cycle - one reconciler pass.
- **Epoch:** the per-workload spec generation counter, incremented by reassignment, eviction, image update, and tombstone rewrites. The highest epoch wins.
- **Reaper:** the tick logic that stops a displaced victim on its node: a live spec pointing elsewhere is shut down, and an exited one is dropped from tracking. Without the reaper, the victim would run forever with nobody owning it.

When a workload fits nowhere, the leader may displace exactly one
lower-class running workload to make room:

- **Strictly downward only.** Guaranteed displaces burstable and
  best-effort, burstable displaces best-effort, and equals never
  displace each other. A guaranteed workload can still wait if no lower-class victim frees enough memory to cover its deficit (see the next rule).
- **One victim.** The victim must cover the deficit: its freed request
  plus node free memory must fit the arrival. Otherwise everyone waits.
- **Unassign with an epoch bump.** The victim is unassigned through the
  normal spec envelope, the `workload.spec` event carrying the spec
  copy. No new event type and no new view are added. The epoch bump
  supersedes the old copy, because the highest epoch wins.
- **Wait one tick.** The arrival waits for the next tick, when the freed request counts.
- **Approximate memory math.** Node free is real usage and requests are
  reservations (memory promised to a workload and counted as used), and the overlap drains as the victim stops. For example, the node has 512 MB free, a guaranteed arrival needs 1024 MB, and a burstable victim requested 768 MB: 512 + 768 = 1280 MB, so the victim covers the deficit, and the arrival can start once the victim stops even though memory briefly overlaps while it drains.
- **Host memory limits are advisory.** For host workloads, memory limits are advisory via `CONCORD_MEM_LIMIT_MB` (an environment variable telling the workload its limit), with no cgroup enforcement for now. A cgroup cap is the kernel-enforced memory ceiling used for image/sandbox workloads.
- **Image/sandbox memory limits are caps.** Image/sandbox workloads instead
  map `MemoryMB` to the sandbox cap: cgroup v2 `memory.max` where
  placement allows, else an `RLIMIT_AS` cap (`RLIMIT_AS` is the per-process address-space limit used when a cgroup cap is not available).

Starvation is accepted and documented: under constant higher-class
churn, best-effort waits indefinitely. No aging, no fairness
scheduler.

## Ordering and admission, together

An **orphan** is a workload that was running and lost its owner (its node or leader is gone, so its placement is no longer tracked). Each tick the leader handles orphans first, then the unassigned highest class first.

Admission (fit-check before running) still applies to every placement: a request nothing fits waits even at guaranteed, and preemption is the only way it moves.

Within one tick, **reservations** make admission exact. A reservation is memory held for a workload already chosen in this tick, so later choices in the same tick count it as used. Numbered example, with 1024 MB free on the node:

1. Two workloads each request 768 MB. The first is placed and reserves 768 MB, leaving 256 MB.
2. The second needs 768 MB but only 256 MB is unreserved, so it queues - regardless of view order.

So room for one (1024 MB free, two 768 MB requests) places the first and queues the second, even though neither request alone knew about the other.

## Where it lives

For contributors, the pieces live in:

| Area | File |
|---|---|
| Classes and ranks | `QoS` in `internal/workload/workload.go` |
| Submit validation | `internal/ipc/handlers.go` |
| Tick ordering and victim selection | `pendingIndexes`, `tryPreempt` in `internal/reconciler/scheduler.go` |
| Reaper | `reapDisplaced` in `internal/reconciler/reconciler.go` |
| Flags | `--qos`, `--memory` in `internal/cli/workload.go` |
| SDK | `QoS` in `sdk/types.go` |
