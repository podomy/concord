# Overview

When the network splits, a node in Concord keeps working locally from its own journal,
even with no peers reachable. Concord coordinates distributed systems over unreliable,
intermittent, or partitioned networks. Traditional systems freeze or fail when machines
lose access, because they depend on a central truth or synchronous quorums (a quorum is
a majority of replicas agreeing before a commit, as in etcd/Raft).

Concord instead works from each node's local journal (its own on-disk append-only event
log) and syncs when connections return. Syncing is deterministic, meaning the same
journal produces the same state on every node.

## Core Philosophy

1. **Local-first execution:** A node always trusts its local journal to execute workloads, even with zero peers reachable, so losing the network does not stop work that is already recorded locally.

2. **Deterministic reconciliation:** State is the append-only event log, with no central master or hidden database, so every node can rebuild the same state from the same events.

3. **Zero daemon bloat:** The node hosts processes from staged binaries (binaries already placed on the node, ready to run) with no container runtime installed or running.

4. **Autonomous mesh:** An encrypted peer-to-peer WireGuard mesh with SWIM gossip discovery (SWIM is the gossip membership protocol that learns which nodes are alive), without a central coordinator.

## Three Primitives

| Primitive | Description |
| --- | --- |
| **Journal:** | Where specs live: an append-only log of immutable events. Events include `workload.spec` and `node.started` (the event recorded when a node starts). A stop is `Removed=true` on the spec (Removed means the workload is stopped and deleted). |
| **Workloads:** | Declarative specifications (specs) defining execution parameters, environment, ports, and health checks. |
| **Mesh:** | Automatic WireGuard tunnels between nodes, with mutual Noise authentication on the sync transport (the journal-sync link between peers; Noise is the authenticated encryption protocol peers use to prove identity). |

## Next Steps

In reading order:

* [Deployment](deployment.md): running nodes and clustering.
* [Architecture](architecture.md): how Concord works under the hood.
* [CLI Reference](cli.md): command line commands and usage.
* [SDK](https://github.com/podomy/concord-sdk): programmatic workload management.
