# Startup Order


**Words used below:**

* **Reconciler:** the node's loop that converges running workloads toward their assigned specs.
* **Tick:** one pass of that loop.
* **Running map:** the record of workloads already running on this node.
* **Planned:** picked to start in this tick's starting set, before it lands in the running map.
* **Stopping:** a running entry is being torn down, so it is not ready.

**Dependency gate:** Some workloads only make sense after others are
up: a planner that consumes perception should not start until
perception runs. DependsOn, the dependency-list field, lists workload IDs that must be running
on the same node first. The reconciler starts a gated workload only
when every listed dependency runs; until then it waits quietly, one
debug line per tick.

The `--file` flag stages a local binary into the workload: it takes
`--file <staged path>=<local path>[:mode]`, where `<staged path>` is
where the binary lands in the workload, `<local path>` is your binary
on this machine, and `:mode` (such as `:0755`) is optional. The
argument after the flag, `planner:latest`, is the image name - a label
for the workload, not a file. Replace each `/path/…` local path with
your binary first:

```bash
# Start the planner only after perception runs here
concord workload run --file /usr/bin/planner=/path/to/planner:0755 planner:latest --depends-on 4b8d7a12
```


**IDs in the example:** IDs accept full Universally Unique
Identifiers (UUIDs) or short prefixes such as `4b8d7a12`, resolved
at submit like every other workload reference. Repeat the flag per
dependency.

## Rules that prevent stalls

**Cycles rejected:** Cycles are rejected at submit, for every submitter including direct-socket submitters (clients submitting straight to the daemon's Unix-socket IPC endpoint, bypassing the CLI). A waiting on B waiting on A would start nothing, ever. The daemon checks the new dependency graph against live specs and answers 400 on a loop, self-loops included.

A tombstone is a removed spec retained in the fleet-wide merged state, so the removal is known, not merely unknown.

**Ignored IDs:** Only live same-node dependencies gate. The following are ignored, never waited on: unknown IDs (never submitted), tombstoned IDs, unassigned IDs, and IDs assigned to other nodes.


**Cross-node ordering:** Cross-node ordering does not exist:
“wait for perception on another truck” hangs across partitions. There is
no cross-partition leader coordination to un-hang it, and this system
deliberately does not have any. If two workloads must order, place
them to meet: same node, listed dependency.

**Running, not healthy:** The gate checks that a dependency is running, not that it is passing health checks. A health edge is the one journal event written on a health transition (healthy to sick, or sick to healthy), not a repeated status.

How a dependency and its dependent can start in the same tick (dependency-first dispatch):

1. The tick starts.
2. A dependency is dispatched to start - it is in the planned set for this tick, but not yet in the running map.
3. Its dependent is dispatched in that same tick, because a dependency planned earlier this tick already counts as ready - except a stopping dependency blocks on the tick path (`depsReadyForDispatch`), even if it also appears in that planned set.


**No cascades:** If a dependency dies later, dependents keep running.
The gate orders starts; it does not supervise lifetimes. A sick
dependency reports through health edges, and placement may move things,
but nothing is stopped on another’s behalf except by preemption (see
docs/qos.md).


## Where it lives


| Component | File |
| --- | --- |
| Dependency field | DependsOn in internal/workload/workload.go |
| Cycle check | CheckNoCycle in internal/workload/workload.go (same package, pure and unit-tested) |
| Submit validation | internal/ipc/handlers.go |
| Start gate | depsReady in internal/reconciler/reconciler.go (single-spec gate, no specs starting this tick) |
| Start gate (tick dispatch) | depsReadyForDispatch in internal/reconciler/reconciler.go |
| Flags | --depends-on in internal/cli/workload.go |
