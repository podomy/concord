# IPC Reference

The daemon serves plain HTTP over a Unix domain socket. Anything that
speaks HTTP can drive Concord directly: curl --unix-socket, Python,
Rust, the Go SDK (which is exactly such a client, see sdk/client.go).
The CLI is another such client. There is no separate protocol to learn
and no IDL: endpoints, JSON shapes, and status codes below are the
contract.

Connecting

Socket: `<config-root>/concord.sock` (default
~/.config/concord/concord.sock; --config-dir /
CONCORD_CONFIG_DIR / cwd .env resolution as in
docs/deployment.md), owner-only (0600), local machine only.

Authorization

There is none inside the protocol, on any surface. CLI, SDK, and raw
HTTP are the same principal: whoever can read the socket file. No auth
headers, no tokens, no TLS, no per-endpoint permissions. If you can
read the socket, you can submit workloads, stop them, read trails, and
set the node's position.

That is a deliberate placement, not a gap: authentication lives in
filesystem permissions, exactly one mechanism, enforced by the kernel.
On multi-user hosts, whoever shares the owner's groups shares the
fleet. Plan access accordingly.

  SOCK="${XDG_CONFIG_HOME:-$HOME/.config}/concord/concord.sock"  # default tier; see config-dir resolution above

  # List workloads
  curl -s --unix-socket "$SOCK" http://localhost/v1/workloads | jq .

  # Submit one
  curl -s --unix-socket "$SOCK" http://localhost/v1/workloads \
    -H 'Content-Type: application/json' \
    -d '{"image":"nginx:alpine","restart":"always"}' | jq .

Python (standard library only):

  import json, os, socket

  SOCK = f"{os.environ.get('XDG_CONFIG_HOME') or os.path.expanduser('~/.config')}/concord/concord.sock"  # default tier

  def ipc(method, path, body=None):
      s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
      s.connect(SOCK)
      raw = json.dumps(body).encode() if body is not None else b""
      req = (
          f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
          f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n"
          "Connection: close\r\n\r\n"
      ).encode() + raw
      s.sendall(req)
      resp = b""
      while chunk := s.recv(65536):
          resp += chunk
      s.close()
      _, _, rest = resp.partition(b"\r\n\r\n")
      return json.loads(rest) if rest else None

  print(ipc("GET", "/v1/nodes"))

Host name in the URL is irrelevant (http://localhost is convention;
the SDK uses http://unix). Only the path matters.

Conventions

* JSON both ways; Content-Type: application/json on bodies. Request
  bodies are capped at 1MB (larger is a 400) and unknown JSON fields
  are rejected with a 400: both ends ship from this repo, so an
  unknown field is a version mismatch worth failing loudly. Trailing
  data after the first JSON value is also a 400. The journal line cap
  is 10MB: submit carries one spec (1MB is a client bug), sync carries
  batches and journal lines carry full events, so the caps differ by
  payload shape, not by strictness.
* Errors are {"error":"message"} with a non-2xx status. Machine-readable
  only by status code; messages are human text and may change.
* UUIDs are strings in URLs and bodies. POST /v1/workloads mints one
  when id is absent.
* GET /metrics is Prometheus text exposition, not JSON.
* DELETE returns 204 No Content with an empty body.
* Everything is local-node scope: submissions converge fleet-wide
  through the journal, readings (stats, trail, metrics) answer for this
  node only.

Endpoints

POST /v1/workloads: submit a workload

Body is a workload spec; no field is required. The image is an
optional label only (surrounding whitespace is trimmed before
validation, the stored spec is never padded). Returns 201 with the assigned id:

  // request
  {"image":"nginx:alpine","restart":"always","host_port":8080,"container_port":80}
  // response 201
  {"id":"4b8d7a12-..."}

Full spec fields: id, image, command[], env{}, resources
(cpu_shares, memory_mb), restart (always, never,
on_failure), host_port, container_port, stop_timeout_seconds,
health_action (0 restart, 1 signal), health_path, health_probe
(http, tcp, exec), health_command[], depends_on[], qos,
files[] (path, digest, mode).

Validation (400, mapped to sdk.ErrValidation): unknown JSON fields are
rejected, bodies are capped at 1MB (larger is a 400), restart must be a
known policy, memory_mb must not be negative (0 or absent means
unlimited: no limit is enforced and the scheduler always fits it),
health_action must be 0 or 1, health_probe must be http, tcp, or exec
(exec requires a non-empty health_command), host_port and
container_port must be set together, qos must be a known class, file
pointers must validate, self-dependencies and dependency cycles are
rejected. The spec commits to the journal and converges; placement
follows the scheduler, not this call.

Orphans: pushing file blobs before submit and then failing submit
leaves the pushed blobs in the store with no referencing spec. Blob
garbage collection is operator-owned, same as track rotation and
journal archival; see docs/files.md.

Errors are {"error":"message"} with a non-2xx status. SDK mapping:
400 and 422 validation failures arrive as sdk.ErrValidation with the
server message preserved, 404 as sdk.ErrNotFound, any 5xx as
sdk.ErrUnavailable. List and Nodes map 400 and 422 to ErrValidation
and any 5xx to ErrUnavailable; other statuses stay unstructured.
Mutating calls route through the same mapping, so Submit and
UpdateImage report 503 and other 5xx as ErrUnavailable too.
Messages are human text and may change; match on status and sentinel,
never on strings.

GET /v1/workloads: list active workloads

200 {"workloads":[...]} with full specs. Tombstoned (stopped) ones are
excluded, not marked.

GET /v1/workloads/{id}: inspect one workload

200 with the full spec. 400 on malformed UUID, 404 when unknown
or stopped.

GET /v1/workloads/{id}/stats: live utilization

In-memory sampler readings, never the journal. 404 when never sampled
(still starting), already stopped, or the sampler is missing:

  {
    "cpu_percent": 25, "mem_percent": 50, "mem_usage_mb": 512,
    "mem_limit_mb": 1024, "avg_cpu_percent": 22, "avg_mem_percent": 48,
    "node": {"id": "9f2c1a44-...", "cpu_percent": 10, "mem_percent": 20, "disk_percent": 30}
  }

avg_* fold the 5s trend window; the rest is the latest beat. node
is always the local node: stats exist only where the workload runs.

GET /v1/workloads/{id}/logs: captured process output

In-memory ring (1000 lines, 4KB truncate per line), oldest-first.
?tail=N caps to the last N lines (0 or absent means all). 404 when
nothing was captured. Non-numeric or negative tail values are a 400.
No files involved, on either side:

  {"logs": [{"at": "2026-10-09T10:00:00Z", "stream": "stdout", "line": "serving on :80"}]}

PUT /v1/workloads/{id}/image: move to a new image

Same ID, same assignment, epoch plus one (a plain resubmit could lose
to byte comparison, so this endpoint exists). 404 for unknown or
stopped workloads, 400 for empty images, unknown fields, bodies
past 1MB, trailing data, invalid merged specs, or invalid stored
specs (rejected, never auto-healed):

  // request
  {"image": "nginx:1.28"}
  // response 200: the updated spec

DELETE /v1/workloads/{id}: stop a workload

Commits a tombstone; the reconciler reaps the process. 204 empty on
success, 404 when unknown or already stopped.

GET /v1/nodes: list cluster nodes

Memberlist view with gossiped metadata. Empty list (not 503) when the
peer service is missing:

  {"nodes": [{
    "id": "a1b2c3d4-...", "address": "192.168.1.10:7946", "state": "alive",
    "wireguard_public_key": "+abc123xyz...",
    "cpu_percent": 10, "mem_percent": 20, "disk_percent": 30,
    "lat": 47.6, "lon": 8.9, "anchor": true
  }]}

state is alive, suspect, dead, left, or unknown. Pressure
fields are 0-100 utilization; lat/lon are 0 when unknown.

GET /v1/nodes/self/trail: this node's trail

Ring contents since boot, oldest-first. 503 when the sampler is
missing:

  {"trail": [{"at": "2026-10-09T10:00:00Z", "lat": 47.6, "lon": 8.9}]}

Empty trail is {"trail": []}, not an error. Full mission history is
the local track.jsonl, not this endpoint; see docs/trail.md.

PUT /v1/nodes/self/position: apply a position fix

The only position writer. Persisted for reboot, gossiped, recorded to
trail and track log in one operation:

  // request
  {"lat": 47.6, "lon": 8.9}

200 echoes the fix. 400 on bad JSON or out-of-planet coordinates
(previous fix kept, nothing applied); 503 without sampler or peer
service. Exact 0,0 is allowed and means unknown. See docs/trail.md.

GET /metrics: Prometheus exposition

Point readings from memory for scrapers: node trio, position gauges,
per-workload series. Content-Type: text/plain; version=0.0.4.
503 when the sampler is missing. Details in docs/metrics.md.
