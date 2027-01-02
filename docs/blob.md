# Blob Store and Sync


The blob store holds file bytes and image layers. Specs carry digests
only, so the journal stays pointers-only at any size. See
`docs/files.md` for use from CLI, SDK, and reconciler, and
`docs/architecture.md` for registry placement in data flow.


## Store shape

Blobs split into 256 KiB chunks. Each chunk hashes with sha256. The root is sha256 over the chunk hex digests concatenated in chunk order. In plain words, join each chunk's hex digest in chunk order, then hash the joined text with sha256. A manifest binds version, chunkSize, totalSize, ordered chunk list, and root. Readers stream one verified chunk at a time, so memory stays flat.


## Two repos, one namespace


**concord-files:** File artifacts use `concord-files` on the compat wire. Compat means monolithic OCI on the wire. That form is compatible with standard OCI clients.


**concord-blobs:** Chunk sync state uses `concord-blobs`, with one manifest
tag per replicated root as the peer publish index. For example, a node that
has replicated a new root publishes it under a manifest tag derived from that
root, and a peer later discovers the root by listing those tags.


Serving is repo-independent. The registry answers a content digest from its blob namespace no matter which repo pushed it. A canonical prefix is one standard path used for every digest, whichever repo pushed it. That same canonical prefix reaches every blob on the peer.


## Wire verbs


| Verb | Resource |
| --- | --- |
| HEAD, GET | Blobs |
| POST | Uploads with digest query |
| PUT, GET | Manifests |
| GET | Tags list |


Status codes follow distribution conventions:


| Status | Meaning |
| --- | --- |
| 200 | Hit |
| 201 | Upload or manifest put |
| 400 | Bad digest or tag |
| 404 | Unknown blob or manifest |
| 413 | Over size caps |


## Sync tick


Anti-entropy (compare-and-repair of chunk sets between peers) runs every 5s,
mirroring the journal pull cadence (`internal/peersync` `blobPullInterval`).
"Wanted" means referenced by a local spec or manifest but not yet complete
locally. Each tick tries wanted digests first, then peer-published tags,
against alive peers in rotated order, so no single peer is always first and
fairness is shared across peers over ticks.


**Skipped discovery, staggered starts.** Discovery is skipped when at least one root is wanted and every wanted root is already complete locally. Worker starts are staggered by 100ms slots plus 0-200ms
jitter (concurrency and per-tick caps: see Caps), so one far-behind
peer cannot starve the loop.


Two shapes replicate:


* **Chunked roots:** Arrive as manifest plus chunks.
* **Raw digests:** Raw content digests (file bytes, image layers)
  arrive as one stream, split locally into fixed pieces, and publish
  as an alias manifest (a manifest that binds the raw content digest
  to the chunk root) so later ticks use the resumable chunked path.


Each digest comes from the first peer that serves it; there is no all-to-all exchange.


## Blob cursors

**Per-peer, per-root progress.** Blob cursors are distinct from journal cursors; see `docs/cursors.md` for journal cursors. Blob cursors record the next chunk index per peer and root in bbolt (`blobcursors` bucket, memory mirror for tests).

A corrupt entry is treated as no entry at all. It self-heals to zero and retries from chunk zero. That first save after treating it as absent is not a retreat of a valid save. Valid saves only advance, never retreat. Restarts and partitions therefore resume mid-blob instead of refetching from chunk zero.


## Blocking rule


**Pull fails first, then the nudge.** A missing blob blocks its workload by design, in the same order every tick:
the materialize pull fails, the start aborts, then the reconciler nudges sync with `Ensure` (which registers the
wanted digests and fetches now) as a fast path over the background tick. It retries next tick until a pull
succeeds; a digest that never arrives blocks the workload indefinitely on a partition, because half-provisioned
is worse than waiting.


## Depot rollout


Rollout point: stage bulk bytes ahead over the depot LAN. Per-truck sync alone is too slow for rollout. Chunk sync moves bulk bytes correctly once a rollout starts. By itself it does not stage large models in advance. The mission needs those models staged before it starts.


* Stage large models at the depot anchor (a stable, reachable node at
  the depot, with backhaul, that other nodes join through) over the
  wire before the mission.
* Pre-warm nodes while charging so rollouts cost nothing.
* Stagger version rollouts across groups sharing one cell (a radio
  cell: radios mutually in range of one access point, contending
  for airtime).
* Measure a full-size push over the real link before changing protocol
  (see `docs/deployment.md`).


## Closed durables


There are exactly four durable things:


* **Journal**
* **kv store** (bbolt views plus sync cursors plus the `syncindex` serving index, in the same bbolt store as `docs/cursors.md` describes)
* **Blob store** (chunks, content-addressed)
* **Track file** (`track.jsonl`): the full local history of gated trail points. A gated point is a position fix recorded only after the node moves at least 10m from the last recorded point. The file is fsynced on each append. It is retained on disk for operator reading after restart

## Registry bind

Clients use 127.0.0.1 loopback on registry port 8444. The registry binds 0.0.0.0 token-gated on the same port,
so peers fetch over plain HTTP to the member's underlay address with no second listener. For the token itself,
see Embedded Registry in `docs/architecture.md`.


## Caps


| Limit | Value |
| --- | --- |
| Chunk size | 256 KiB (`blob.ChunkSize`) |
| Manifest JSON (sync, store readback, and registry) | 16 MiB |
| Largest raw blob held fully in memory in one read | 32 MiB |
| Streaming wire fetch and blob cap | 32 GiB per blob on the wire |
| Concurrent root fetches per tick | 4 |
| Roots per tick | 8 |
| Tick | 5s, stagger 100ms plus 0-200ms jitter |
