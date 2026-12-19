# Files: Getting Data Into Workloads

A workload that needs a config file, a calibration table, or a model
has one path: the bytes become an artifact in the local blob store,
and the spec carries only the digest. The journal stays pointers-only
no matter how large the files grow. This document covers the
mechanism, the blocking rule, and how to use it from the CLI, the
SDK, or raw HTTP.

The rule

Every persisted file becomes an artifact. There is no inline content
in specs, no size threshold with two behaviors, no second path. One
mechanism for 200 bytes and 5 gigabytes alike:

  local bytes ──push──▶ blob store via concord-files repo (compat wire)
                              │ syncs peer to peer as chunks, indexed under concord-blobs
  spec ──carries──▶ {path, digest, mode} ──journal──▶ every node
                              │
  assigned node ──pulls──▶ verifies ──writes──▶ host stage directory

Two repos, one blob namespace. File artifacts use the concord-files
repo on the wire (monolithic OCI for compat: HEAD and GET blobs, POST
uploads with digest, PUT and GET manifests). Chunk sync state
uses the concord-blobs repo (one tag per replicated root as the peer
publish index). Serving is repo-independent: the registry answers a
content digest from its blob namespace no matter which repo pushed it,
so one canonical fetch prefix reaches every blob on the peer.

Content addressing does three jobs at once. Dedup: ten workloads
sharing one calibration file store it once; re-pushes upload nothing.
Verification: addressing *is* the checksum, so tampered bytes fail the
pull, never the process. Replication: chunk sync moves only missing
pieces peer to peer with no new control plane.

Pushing: the artifact client

One implementation, shared three ways (sdk/fileart): SDK users call
it directly, the CLI calls it before submit, the daemon calls it at
start. Storage underneath is a chunk store, and the client shape is
unchanged:

- Split. Push sends one monolithic OCI blob: the whole file in a
  single upload, no chunking on the wire. Chunking is a sync-layer
  concern: peer sync splits raw content into 256KB chunks locally
  and publishes an alias manifest binding the content digest to
  the chunk root, so later syncs move and resume per chunk.
- Hash. The digest an artifact carries is sha256 over the whole
  file bytes. Each chunk is likewise sha256-addressed, and the
  chunk root is sha256 over the joined chunk hex digests; a
  chunked fetch proves the assembled chunks hash back to the
  carried digest before anything publishes.
- Resume. Store and sync resume at chunk granularity; each
  received chunk verifies against its hash before use.
- Compat. The manifest tag still derives from the blob hex, so sync
  that follows tagged repos keeps working.

  artifacts := fileart.NewClient("127.0.0.1:8444")
  digest, err := artifacts.Push(ctx, content)  // sha256:...; skipped if stored

The store is always the loopback-local one. Bytes never cross the
network except through peer sync.

Blocking: the workload waits

A required blob that has not synced to the assigned node blocks the
workload by design. The mechanism is the fetch error plus retry: a
missing file fails PullTo inside materialize, the start aborts, and
the next tick retries. The
reconciler also nudges the blob syncer (Ensure) with the spec file
digests on a miss as a fast-path optimization over the background
tick; the blocking behavior is unchanged. A digest that never arrives
blocks that workload indefinitely on a partition: starting
half-provisioned is worse than waiting. The debug line per tick says
which digest is missing; concord workload inspect shows the pointers.
Pulls stream to disk with memory flat no matter the blob size: a 5 GB
model never sits in daemon RAM.

Paths and modes

Staged paths must be absolute, clean, with no ... Anything else
is a 400 at submit: a relative path could land anywhere, an escape
could climb out of the stage directory. The materializer re-checks
defensively, because journal lines can be hand-written.

Modes default to 0600 (owner read-write). Pass an explicit mode for
the case that needs it, entrypoint scripts needing the execute bit
being the classic one. Anything above 0777 fails at submit.

  # One flag per file: staged path, local path, optional mode
  concord workload run inference:latest --memory 2048 \
    --file /etc/model/config.yaml=./config.yaml \
    --file /entrypoint.sh=./entrypoint.sh:0755

From a Go program

Push first, then reference. The builder stays pure: it carries
pointers, never bytes.

  artifacts := fileart.NewClient("127.0.0.1:8444")
  digest, err := artifacts.Push(ctx, configBytes)
  if err != nil { /* push failed: submit nothing */ }

  w, err := sdk.NewWorkload().
    Image("inference:latest").
    MemoryMB(2048).
    QoS(sdk.QoSGuaranteed).
    File("/etc/model/config.yaml", digest, 0).
    Build()
  id, err := client.Submit(ctx, w)

From raw HTTP: push per the artifact calls above, then submit
the spec JSON with a files array (path, digest, mode). The
endpoint shapes live in docs/ipc.md.

Size, secrets, garbage: documented, not solved

- Size. Capped per layer, not unbounded: one blob upload caps at
  32 GiB on the wire and streams to disk in the daemon; daemon raw
  reads held fully in RAM cap at 32 MiB, so sync and stage move
  large files as chunks instead of holding them resident in the
  daemon. The pushing client is the exception: the CLI reads the
  whole --file into memory before Push, so pusher RAM grows with
  the file and stays the operator's sizing problem. Staged files
  cap at 32 GiB total per workload. The journal stays
  pointers-only either way. Store growth inside those caps is disk
  planning. The distribution
  doctrine still applies to large models: stage at the depot, pre-warm
  while charging, stagger rollouts (docs/deployment.md).
- Secrets. Blobs replicate in plaintext to every node over peer
  underlay addresses. The registry binds 0.0.0.0:8444 and requires
  a gossip-key-derived token from non-loopback callers (loopback
  stays exempt), so LAN reachability alone no longer suffices.
  Digest checks protect integrity; the token travels in plaintext,
  so on-path observers can sniff and replay it, and fleet
  credentials still ride only where the LAN itself is trusted. Anything with a narrower
  audience than the fleet (customer data, per-tenant keys) should
  be encrypted before the push and decrypted inside the workload
  at start: Concord stays a byte store that never sees the key,
  and the application owns its secrecy end to end.
- Garbage. Stopped workloads leave their chunks; dedup softens it,
  cleanup is operator-owned like track rotation and journal archival.
  Store-side collection is a later lever with numbers behind it.

Blob transport posture. File and image bytes move as plaintext HTTP
to peer underlay addresses on port 8444; the registry binds
0.0.0.0:8444 and requires a gossip-key-derived token from
non-loopback callers (loopback exempt). Integrity comes from digest
verification on receipt, not from the channel. The token is
plaintext on the wire and replayable by on-path observers, so treat
blob bytes as visible to anyone positioned on the path.

Image workloads

A workload whose Image is a manifest digest (sha256: plus 64 lowercase
hex) runs as a sandboxed OCI image instead of a staged host binary.
Every other Image value keeps the binary path byte-identical: files
stage, the binary runs bare on the host.

The depot converts each registry image to tarball parts once:
manifest, config, and layer tarballs pushed as content-addressed blobs
over the same compat wire as files. The spec carries only the manifest
digest. The assigned node pulls the manifest, validates it, pulls the
config and each layer, assembles the rootfs under the stage directory,
then runs the entrypoint inside the sandbox. Layer bytes already on
the node dedup by digest like any other blob.

OCI subset: layers carry tar or tar+gzip only. PAX extensions, sparse
files, and xattrs are not preserved; symlinks, hardlinks, devices, and
setuid bits are refused fail closed. Zstd layers fail closed at stage
even though the media family names them, because the extractor has no
zstd decoder and decoding is chosen by magic bytes, never by media type.

Opaque passthrough: the registry stores unknown JSON manifests as blobs
but the reconciler never routes them. Only a validated image manifest
reaches stageImageRootfs; anything else stays stored and unroutable.

Digest confusion hint: a file blob digest and an image manifest digest
share the same sha256: form. Pointing Image at a file digest fails
manifest validation on fetch, and pointing Files at a manifest digest
stages JSON bytes the binary path never finds. Check the digest source
when a stage fails on a known digest.

Entrypoint and env merge rules: the spec command wins whole when set,
else the image entrypoint plus command run (at least one is required).
Image env loads first, spec env overlays per key with the spec winning;
image entries with LD_ keys are refused like spec LD_ entries at
submit. The working directory is the image working dir when clean and
absolute, else the root.

Isolation: payloads run in the internal sandbox's Strong-equivalent
row (user, mount, PID, IPC, and UTS namespaces, pivoted read-only
root, capabilities dropped, seccomp). There is only this row, so
dynamic and static binaries alike need a host that can provide it;
a host that cannot fails the start loudly and the reconciler retries
next tick, with no silent fallback to a weaker isolation. The
network stays shared with the host: discovery workloads (multicast,
DDS) must keep working, and denying it would break the mesh the
fleet runs on. The row needs userns mounts on the kernel; a kernel
with them disabled cannot run image workloads by design.

Network posture: SandboxLauncher.Network true shares the host network
with the sandbox. True preserves current behavior: discovery
(multicast, DDS) keeps working and the loopback registry stays
reachable for pulls.
The tradeoff is posture, not function: a compromised image workload
sees host interfaces and traffic like any other host process, so treat
image payloads with the same trust as the binaries they replace.
False would isolate the network namespace instead, but loopback pulls
then fail, so the default stays shared.

Health probes run on the host against workload ports and commands;
there is no container to enter. Exec probes are refused for image
workloads at stage time: an image payload has no host command to run,
and running one would execute host binaries outside the sandbox.

Ports: HostPort and ContainerPort are ignored for image workloads.
The payload binds its own ports on the shared host network, so keep
both at 0/0. Port edits never restart an image workload; drift still
covers image, resources, command, env, health, stop timeout, and QoS.

Memory: spec Resources.MemoryMB maps to the sandbox memory cap, with
0 meaning unlimited passed through. The reconciler still reports the
request through CONCORD_MEM_LIMIT_MB.

The closed storage list

There are exactly four durable things: the journal (small state,
converges), the kv store (bbolt: views plus sync cursors so restarts
resume mid-history), the blob store (chunks, content-addressed), the
track file (local history). Everything else is ephemeral in the
host stage directory and dies with the workload.

Where it lives

Artifact client (sdk/fileart, shared by SDK, CLI, and daemon),
spec pointers (Files in internal/workload/workload.go, mirrored
in sdk/types.go), submit validation (internal/ipc/handlers.go),
materialization (startProcess with proc.StageFiles for binaries in
internal/reconciler/reconciler.go, startImageProcess plus stageImageRootfs
for image workloads in internal/reconciler/image.go with launchWithConfig
in internal/reconciler/reconciler.go, nudges syncer Ensure on miss, retries
next tick), flags (--file in
internal/cli/workload.go), store (internal/registry binds 0.0.0.0:registry.Port
for peer sync; clients use 127.0.0.1:registry.Port loopback), chunk sync (internal/peersync, started in
internal/runtime/runtime.go before the reconciler, wired via
SetBlobEnsurer). Store shape, wire verbs, caps, and sync details live in
docs/blob.md.
