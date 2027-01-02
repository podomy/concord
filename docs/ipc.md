# IPC Reference

The daemon serves plain HTTP over a Unix domain socket. Anything that speaks HTTP can drive Concord directly: `curl --unix-socket`, Python, Rust, the Go SDK (which is exactly such a client, see `sdk/client.go`). The CLI is another such client.

There is no separate protocol to learn and no IDL: endpoints, JSON shapes, and status codes below are the contract.


## Connecting


**Socket:** `<config-root>/concord.sock`, owner-only (`0600`), local
machine only.


**Default:** `~/.config/concord/concord.sock`


**Resolution:** `--config-dir` / `CONCORD_CONFIG_DIR` / cwd `.env`
resolution as in docs/deployment.md.


**Default tier** means the XDG/default config root
(`${XDG_CONFIG_HOME:-~/.config}/concord`) with no `CONCORD_CONFIG_DIR`
env or cwd `.env` override. With a custom config dir (for example
`CONCORD_CONFIG_DIR=/etc/concord` in the environment or in a cwd
`.env`), the socket is `/etc/concord/concord.sock` instead (custom
config-dir variant shown in the examples below).




Host name in the URL is irrelevant (`http://localhost` is convention;
the SDK uses `http://unix`). Only the path matters.


**Shell:**


```sh
SOCK="${XDG_CONFIG_HOME:-$HOME/.config}/concord/concord.sock"  # default tier; see config-dir resolution above
# Custom config-dir variant: SOCK="/etc/concord/concord.sock"  # CONCORD_CONFIG_DIR=/etc/concord (env or cwd .env)


# List workloads
curl -s --unix-socket "$SOCK" http://localhost/v1/workloads | jq .


# Submit one
curl -s --unix-socket "$SOCK" http://localhost/v1/workloads \
  -H 'Content-Type: application/json' \
  -d '{"image":"nginx:alpine","restart":"always"}' | jq .
```


Any other HTTP client (for example Python) can drive the same socket the same way; see the Go SDK client in `sdk/client.go` for a complete client.



## Authorization


There is none inside the protocol, on any surface. CLI, SDK, and raw
HTTP are the same principal: whoever can read the socket file. No auth
headers, no tokens, no TLS, no per-endpoint permissions. If you can
read the socket, you can submit workloads, stop them, read trails, and
set the node’s position.


That is a deliberate placement, not a gap: authentication lives in
filesystem permissions, exactly one mechanism, enforced by the kernel.
On multi-user hosts, whoever shares the owner’s groups shares the
fleet. Plan access accordingly.


## Conventions

The journal is the shared event log where submitted specs and events are committed. Sync carries journal batches to peers, and converge means every node applies the same journal entries, so the fleet reaches the same state. The epoch is the per-workload spec generation counter, incremented by reassignment, eviction, image update, and tombstone rewrites; the highest epoch wins.

- JSON both ways; `Content-Type: application/json` on bodies.
- Request bodies are capped at `1MB`; larger is a `400`.
- Unknown JSON fields are rejected with a `400`: both ends ship from
  this repo, so an unknown field is a version mismatch worth failing
  loudly.
- Trailing data after the first JSON value is also a `400`.
- The journal line cap is `10MB` for operational reasons: sync carries batches and journal lines carry full
  events, which can legitimately exceed a single submit, so the caps differ by payload shape, not by strictness (one submit spec at `1MB` is a client bug).
- Errors on JSON endpoints are `{"error":"message"}` with a non-2xx
  status. Machine-readable only by status code; messages are human
  text and may change. Exception: `GET /metrics` `503` is plain text
  (`metrics unavailable`), not this JSON shape.
- SDK error mapping: `400` validation failures arrive as `sdk.ErrValidation` with the server message preserved; any `5xx` arrives as `sdk.ErrUnavailable`, including mutating calls such as Submit and UpdateImage reporting `503` and other `5xx` that way. For List (`GET /v1/workloads`) and Nodes (`GET /v1/nodes`), `404` maps to `sdk.ErrNotFound` and other statuses stay unstructured; match on status and sentinel, never on strings. A defensive-only `422` that no daemon endpoint emits would also map to `sdk.ErrValidation`.
- UUIDs are strings in URLs and bodies. `POST /v1/workloads` mints one
  when `id` is absent.
- `GET /metrics` is Prometheus text exposition, not JSON.
- `DELETE` returns `204 No Content` with an empty body.
- Everything is local-node scope: submissions converge fleet-wide
  through the journal, readings (stats, trail, metrics) answer for
  this node only.
- Missing sampler, by scope:

  | Scope | Status | Reason |
  | --- | --- | --- |
  | Per-workload `stats` (`GET /v1/workloads/{id}/stats`) | `404` | Having no sample for that workload is indistinguishable from never sampled or already stopped. |
  | Node-level `trail` and `metrics` | `503` | The sampler service itself is unavailable, so there is no per-workload absent reading to report; retry once the sampler is restored. |
  | Position (`PUT /v1/nodes/self/position`) | `503` | `503` without sampler or peer service; retry once restored. |


## Endpoints


### POST /v1/workloads


Submit a workload. Body is a workload spec; no field is required. The
image is an optional label only, unless it is a `sha256:` manifest
digest, which selects the sandbox pull path in `docs/files.md`
(surrounding whitespace is trimmed before validation, the stored
spec is never padded).

Returns `201` with the assigned id. An explicit `id` that already
exists answers `409 Conflict` instead (see SDK mapping in Conventions above).


**Request:**


```json
{"image":"nginx:alpine","restart":"always","host_port":8080,"container_port":80}
```


**Response (`201`):**


```json
{"id":"4b8d7a12-..."}
```


**Full spec fields:**

| Field | Type/Values |
| --- | --- |
| `id` | string UUID, e.g. `"4b8d7a12-..."` (minted when absent) |
| `image` | string label or `sha256:` manifest digest, e.g. `"nginx:alpine"` |
| `command` | `[]` string argv, e.g. `["/bin/sh", "-c", "..."]` |
| `env` | `{}` string map, e.g. `{"PORT": "8080"}` |
| `resources` | object with `cpu_shares` and `memory_mb`, e.g. `{"cpu_shares": 1024, "memory_mb": 512}` |
| `restart` | string `always`, `never`, `on_failure` |
| `host_port` | integer port, e.g. `8080` (set together with `container_port`) |
| `container_port` | integer port, e.g. `80` (set together with `host_port`) |
| `stop_timeout_seconds` | integer seconds, e.g. `60` |
| `health_action` | integer `0` restart, `1` signal |
| `health_path` | string HTTP path, e.g. `"/health"` |
| `health_probe` | string `http`, `tcp`, `exec` |
| `health_command` | `[]` string argv for `exec`, e.g. `["/bin/check", "--ready"]` |
| `depends_on` | `[]` workload ID strings, e.g. `["4b8d7a12-..."]` |
| `qos` | string `guaranteed`, `burstable`, `besteffort` |
| `files` | `[]` objects with `path`, `source`, `digest`, and `mode`, e.g. `{"path": "/usr/bin/app", "source": "/local/app", "digest": "sha256:...", "mode": 493}` (`0755` in YAML/flags) |

**Validation:** The daemon answers `400` for each failure below.


- For request caps and unknown-field rejection, see Conventions above.
- `restart` must be a known policy, or empty (accepted; empty means
  `always`).
- `memory_mb` must not be negative (`0` or absent means unlimited: no
  limit is enforced and the scheduler always fits it).
- `health_action` must be `0` or `1`.
- `health_probe` must be `http`, `tcp`, or `exec`, or empty (accepted;
  empty means `http`; `exec` requires a non-empty `health_command`).
- `host_port` and `container_port` must be set together.
- `qos` must be a known class, or empty (accepted; empty means
  `besteffort`).
- File pointers must validate.
- Self-dependencies and dependency cycles are rejected.


The spec commits to the journal and converges; placement follows the
scheduler, not this call.


**Orphans:** Pushing file blobs before submit and then failing submit
leaves the pushed blobs in the store with no referencing spec. Blob
garbage collection is operator-owned, same as track rotation and
journal archival; see docs/files.md.


**Errors:** A `409` duplicate ID on submit and a `404` on submit stay unstructured (no sentinel in the SDK; see SDK error mapping in Conventions above for other statuses).


### GET /v1/workloads


List active workloads. `200` `{"workloads":[...]}` with full specs.
Tombstoned (stopped) ones are excluded, not marked.


### GET /v1/workloads/{id}


Inspect one workload. `200` with the full spec. `400` on malformed
UUID, `404` when unknown or stopped.


### GET /v1/workloads/{id}/stats


Live utilization. In-memory sampler readings, never the journal.
`404` when never sampled (still starting), already stopped, or the
sampler is missing:


**Response:**


```json
{
  "cpu_percent": 25, "mem_percent": 50, "mem_usage_mb": 512,
  "mem_limit_mb": 1024, "avg_cpu_percent": 22, "avg_mem_percent": 48,
  "node": {"id": "9f2c1a44-...", "cpu_percent": 10, "mem_percent": 20, "disk_percent": 30}
}
```


`avg_*` fold the 5s trend window; the rest is the latest beat. `node`
is always the local node: stats exist only where the workload runs.


### GET /v1/workloads/{id}/logs


Captured process output. In-memory ring (1000 lines, 4KB truncate per
line), oldest-first. `?tail=N` caps to the last N lines (`0` or absent
means all). `404` when nothing was captured. Non-numeric or negative
tail values are a `400`. No files involved, on either side:


**Response:**


```json
{"logs": [{"at": "2026-10-09T10:00:00Z", "stream": "stdout", "line": "serving on :80"}]}
```


### PUT /v1/workloads/{id}/image

Move to a new image.

Same ID, same assignment, epoch plus one. Concrete failure this avoids: resubmitting the identical spec would not advance the generation, so peers would ignore it as unchanged and the new image would never take effect.

`404` for unknown or stopped workloads, `400` for empty images, unknown fields, bodies past `1MB`, trailing data, invalid merged specs, or invalid stored specs (rejected, never auto-healed):


**Request:**


```json
{"image": "nginx:1.28"}
```


Response `200`: the updated spec.


### DELETE /v1/workloads/{id}


Stop a workload. Commits a tombstone; the reconciler reaps the
process. `204` empty on success, `404` when unknown or already
stopped.


### GET /v1/nodes


List cluster nodes. Memberlist view with gossiped metadata. Empty
list (not `503`) when the peer service is missing:


**Response:**


```json
{"nodes": [{
  "id": "a1b2c3d4-...", "address": "192.168.1.10:7946", "state": "alive",
  "wireguard_public_key": "+abc123xyz...",
  "cpu_percent": 10, "mem_percent": 20, "disk_percent": 30,
  "lat": 47.6, "lon": 8.9, "anchor": true
}]}
```


`state` is `alive`, `suspect`, `dead`, `left`, or `unknown`. `cpu_percent`, `mem_percent`, and `disk_percent` are 0-100 utilization of CPU, memory, and disk; their maximum is the scheduler pressure (see `docs/metrics.md`). `lat`/`lon` are `0` when unknown.


### GET /v1/nodes/self/trail


This node’s trail. Ring contents since boot, oldest-first. `503` when
the sampler is missing:


**Response:**


```json
{"trail": [{"at": "2026-10-09T10:00:00Z", "lat": 47.6, "lon": 8.9}]}
```


Empty trail is `{"trail": []}`, not an error. Full mission history is
the local `track.jsonl`, not this endpoint; see docs/trail.md.


### PUT /v1/nodes/self/position


Apply a position fix. The only position writer. Persisted for reboot,
gossiped, recorded to trail and track log in one operation:


**Request:**


```json
{"lat": 47.6, "lon": 8.9}
```


`200` echoes the fix. `400` on bad JSON or out-of-planet coordinates
(previous fix kept, nothing applied); `503` (see Missing sampler in
Conventions above). Exact `0,0` is allowed and means unknown. See
docs/trail.md.


### GET /metrics


Prometheus exposition. Point readings from memory for scrapers: node
trio, position gauges, per-workload series. Content-Type is
`text/plain; version=0.0.4`. `503` when the sampler is missing (see
Conventions above). Details in docs/metrics.md.
