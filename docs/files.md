# Files: Getting Data Into Workloads


A workload that needs a config file, a calibration table, or a model
has one path: the bytes become an artifact in the local blob store,
and the spec carries only the digest. The journal stays pointers-only
no matter how large the files grow. This document covers the
mechanism, the blocking rule, and how to use it from the CLI, the SDK,
or raw HTTP.


## The rule


Every persisted file becomes an artifact. There is no inline content in
specs, no size threshold with two behaviors, no second path. One
mechanism for 200 bytes and 5 gigabytes alike:


**Repositories and pointers:** `concord-files` is the file-artifact repo
on the compat wire, `concord-blobs` is the chunk sync state repo, and a
spec file entry is `{path, digest, mode}`.


1. local bytes → Push(bytes) → blob store via concord-files (upload by digest on the compat wire: monolithic OCI for compat, with HEAD and GET blobs, POST uploads with digest, and PUT and GET manifests)
2. **Step 2 (parallel with step 3):** blob store → peer chunk sync → peer blob stores (background; may finish after step 3; feeds step 4, where PullTo retries)
3. **Step 3 (parallel with step 2):** submit/record spec {path, digest, mode} → journal.jsonl → all nodes via sync
4. assigned node → PullTo(digest) → verify sha256 → StageFiles({path, mode}) staged payload → host stage directory

**Note on step 2:** Peer chunk sync moves 256 KiB chunks indexed under `concord-blobs`, one tag per replicated root as the peer publish index. Serving is repo-independent, so the registry answers a content digest no matter which repo pushed it and one canonical fetch prefix (the same fetch path for every digest, whichever repo pushed it) reaches every blob on the peer.


**Content addressing.** Content addressing does three jobs at once:


- **Dedup:** ten workloads sharing one calibration file store it once;
  re-pushes upload nothing.
- **Verification:** addressing *is* the checksum, so tampered bytes
  fail the pull, never the process.
- **Replication:** chunk sync moves only missing pieces peer to peer
  with no new control plane.


## Pushing: the artifact client


One implementation, shared three ways (`sdk/fileart`): SDK users call
it directly, the CLI calls it before submit, the daemon calls it at
start. Storage underneath is a chunk store, and the client shape is
unchanged:


- **Split and hash.** Push sends the whole file as one monolithic blob, with no chunking on the wire. It carries a sha256 digest over the whole file. Peer sync then splits the raw content into 256 KiB chunks locally. It publishes an alias manifest binding the content digest to the chunk root, so later syncs move and resume per chunk. A chunked fetch proves the assembled chunks hash back to the carried digest before anything publishes (chunk and root details in `docs/blob.md`).
- **Resume.** Store and sync resume at chunk granularity; each received chunk verifies against its hash before use.
- **Compat.** The manifest tag (the registry tag naming a manifest) still derives from the blob hex. A tagged repo is a repo a peer finds by listing manifest tags instead of asking by digest. `concord-blobs` is that tag-listing repo for sync state. Older peers that discover roots by listing those tags keep working through the tag form.


```go
// ctx is the caller's context; content is the file bytes to push.
artifacts := fileart.NewClient("127.0.0.1:8444")
digest, err := artifacts.Push(ctx, content) // sha256:...; skipped if stored
```


The store is always the loopback-local one. Bytes never cross the
network except through peer sync.


## Blocking: the workload waits


A required blob that has not synced to the assigned node blocks the
workload by design.


See `docs/blob.md` (Blocking rule).


**Visibility.** The debug line per tick says which digest is missing;
`concord workload inspect` shows the pointers.


**Pull memory.** Pulls stream to disk with memory flat in the daemon no matter the blob size: a 5 GB model
never sits in daemon RAM. (For the one RAM exception, on the pushing side, see Size below.)


## Paths and modes


**Rule.** Staged paths must be absolute, clean, with no .. components.
Anything else is a 400 at submit: a relative path could land anywhere, an
escape could climb out of the stage directory.


The materializer re-checks defensively, because journal lines can be
hand-written.


**Modes.** Modes default to 0600 (owner read-write). Pass an explicit
mode for the case that needs it, entrypoint scripts needing the execute
bit being the classic one. Anything above 0777 fails at submit.


```bash
# One flag per file: staged path, local path, optional mode
concord workload run inference:latest --memory 2048 \
  --file /etc/model/config.yaml=./config.yaml \
  --file /entrypoint.sh=./entrypoint.sh:0755
```


## From a Go program


Push first, then reference. The builder stays pure: it carries
pointers, never bytes.


```go
// ctx, configBytes, and client are provided by the caller.
artifacts := fileart.NewClient("127.0.0.1:8444")
digest, err := artifacts.Push(ctx, configBytes)
if err != nil { return err } // push failed: submit nothing

w, err := sdk.NewWorkload().
  Image("inference:latest").
  MemoryMB(2048).
  QoS(sdk.QoSGuaranteed).
  File("/etc/model/config.yaml", digest, 0600).
  Build()
if err != nil { return err } // build failed: submit nothing


id, err := client.Submit(ctx, w)
```


**Raw HTTP.** Push the bytes to the local registry, then submit the spec JSON with a files array (path,
digest, mode) over the IPC socket, as in `docs/ipc.md`:

```bash
SOCK="${XDG_CONFIG_HOME:-$HOME/.config}/concord/concord.sock"
DIGEST="sha256:$(sha256sum < ./config.yaml | cut -d' ' -f1)"

# Push one monolithic blob to the loopback registry (digest query on the compat wire).
curl -s --data-binary @./config.yaml \
  "http://127.0.0.1:8444/v2/concord-files/blobs/uploads?digest=$DIGEST"

# Submit the spec referencing that digest; mode omitted means the default 0600.
curl -s --unix-socket "$SOCK" http://localhost/v1/workloads \
  -H 'Content-Type: application/json' \
  -d "{\"image\":\"inference:latest\",\"files\":[{\"path\":\"/etc/model/config.yaml\",\"digest\":\"$DIGEST\"}]}"
```


## Size and secrets: known limits


### Size


- **Wire cap.** Capped per blob, not unbounded: one file-artifact blob
  upload caps at 32 GiB on the wire and streams to disk in the daemon.
- **Daemon RAM cap.** Daemon raw reads held fully in RAM cap at
  32 MiB, so sync and stage move large files as chunks instead of
  holding them resident in the daemon.
- **Pushing client.** The pushing client is the exception: the CLI
  reads the whole `--file` into memory before `Push`, so pusher RAM
  grows with the file and stays the operator’s sizing problem.
- **Staged total.** Staged files cap at 32 GiB total per workload.
- **Journal and disk.** The journal stays pointers-only either way.
  Store growth inside those caps is disk planning.
- **Large models.** The distribution doctrine still applies to large
  models: stage at the depot, pre-warm while charging, stagger
  rollouts (`docs/deployment.md`).


### Secrets


- **Plaintext token and bytes on 8444.** Blob bytes replicate in plaintext to every node. File and image bytes move as plaintext HTTP to peer underlay addresses on port 8444. The registry token, derived from the gossip key, also travels in plaintext on peer blob fetches to those underlay addresses. On-path observers can therefore sniff and replay it. Fleet credentials ride only on that plaintext registry traffic, where the LAN itself is trusted. Treat blob bytes as visible to anyone positioned on the path.
- **Registry access.** The registry binds `0.0.0.0:8444` and requires a gossip-key-derived token from
  non-loopback callers (loopback stays exempt), so LAN reachability alone no longer suffices. For gossip-key
  provisioning, see `docs/deployment.md`.
- **Integrity.** Digest verification on receipt protects integrity, not the channel.
- **Narrower audiences.** Anything with a narrower audience than the fleet (customer data, per-tenant keys)
  should be encrypted before the push and decrypted inside the workload at start: Concord stays a byte store
  that never sees the key, and the application owns its secrecy end to end. Because addressing is by digest of
  the pushed bytes, files encrypted differently before push will not dedup against each other or against their
  plaintext form.


### Garbage


- Stopped workloads leave their chunks behind. Deduplication (storing identical bytes once) softens that cost, and cleanup stays operator-owned, like journal archival.
- Store-side garbage collection (GC: automatically deleting chunks no spec references) is deferred and not implemented yet, so operators remove stale chunks by hand.


## Image workloads

A workload that ships a whole image, a packaged root filesystem with its entrypoint, runs sandboxed on the host instead of as a single staged binary.

A workload whose `Image` is a manifest digest (`sha256:` plus 64 lowercase hex) runs as a sandboxed OCI image
instead of a staged host binary. Every other `Image` value keeps the binary path byte-identical: files stage,
the binary runs bare on the host.


### Depot conversion


The depot (the stable, reachable anchor node with backhaul where images are prepared) converts each registry
image to tarball parts once, at the depot rather than on each assigned node: manifest, config, and layer
tarballs pushed as content-addressed blobs over the same compat wire as files (image layers cap per layer, one
blob upload each). The spec carries only the manifest digest.


The assigned node pulls the manifest, validates it, pulls the config
and each layer, assembles the rootfs under the stage directory, then
runs the entrypoint inside the sandbox. Layer bytes already on the
node dedup by digest like any other blob.


### OCI subset


**Layers.** Layers carry tar or tar+gzip only, because those are the formats the extractor (the code that unpacks layer tarballs into the root filesystem) handles. PAX extensions (extra tar metadata headers), sparse files, and xattrs (extended file attributes: extra metadata attached to a file) are not preserved, because the extractor does not carry them through.
Symlinks, hardlinks, devices, and setuid bits are refused fail closed, because they could point outside the
staged rootfs or grant host privileges (an escape or hijack risk).

**Zstd.** Zstd layers fail closed at stage even though the media
family names them, because the extractor has no zstd decoder and
decoding is chosen by magic bytes (the leading bytes of a file that identify its format), never by media type.


### Opaque passthrough


**Stored, never routed.** The registry stores unknown JSON manifests as blobs but the reconciler
never routes them. Only a validated image manifest reaches
`stageImageRootfs`; anything else stays stored and unroutable.


### Digest confusion hint


**Same form, different things.** A file blob digest and an image manifest digest share the same
`sha256:` form. Pointing `Image` at a file digest fails manifest
validation on fetch, and pointing `Files` at a manifest digest stages
JSON bytes the binary path never finds. Check the digest source when
a stage fails on a known digest.


### Entrypoint and env merge rules


- **Command.** The spec command wins whole when set, else the image entrypoint plus command run. At least one
  is required, because otherwise there is nothing to run.
- **Env.** Image env loads first, spec env overlays per key with the spec winning. `LD_` keys split by timing:
  spec `LD_` entries are refused at submit, while image `LD_` entries are refused at stage, because the image
  env is unknown until the image is pulled. `LD_` entries are refused at all because loader variables could
  hijack library loading at start (an escape or hijack risk).
- **Working directory.** The working directory is the image working dir when clean and absolute, else the root,
  because a relative or unclean path could land outside the intended directory.


### Isolation


Payloads run separated from the host, with their own process and memory view, a read-only root filesystem, and no extra privileges. The internal sandbox calls that separation the Strong row. It is its strongest and only isolation profile. In kernel terms, they get their own user, mount,
process (PID), IPC, and UTS views, a pivoted read-only root filesystem, dropped capabilities, and a seccomp
filter.


**No weaker fallback.** There is only this row, so dynamic and static binaries alike need a host that can
provide it; a host that cannot fails the start loudly and the reconciler retries next tick. There is no silent
fallback to weaker isolation, because that would run the payload with less separation than asked for, without
saying so.


**Network sharing.** The network stays shared with the host; see Network posture below.


**Kernel requirement.** The row needs userns mounts (user namespaces,
the kernel feature that lets unprivileged users create isolated
user, mount, and network views) on the kernel; a kernel with them
disabled cannot run image workloads by design.


### Network posture


**Shared by default.** `SandboxLauncher.Network=true` shares the host network with the sandbox (the `Network`
bool on the sandbox launcher, `proc.SandboxLauncher`). The network stays shared for one reason: discovery
(multicast, DDS) and loopback pulls both need the host network, so denying it would break the mesh the fleet
runs on.


The tradeoff is posture, not function: a compromised image workload
sees host interfaces and traffic like any other host process, so treat
image payloads with the same trust as the binaries they replace.


`Network=false` would isolate the network namespace instead, but
loopback pulls then fail, so the default stays shared.


### Health probes


Health probes run on the host against workload ports and commands;
there is no container to enter. Exec probes are refused for image
workloads at stage time: an image payload has no host command to run,
and running one would execute host binaries outside the sandbox.


### Ports


`HostPort` and `ContainerPort` are ignored for
image workloads. The payload binds its own ports on the shared host
network, so keep both at 0.


Port edits never restart an image workload; drift (the reconciler
comparing the running spec against the desired spec and restarting the
workload when covered fields differ) still covers image, resources,
command, env, health, stop timeout, and QoS.


### Memory


Spec `Resources.MemoryMB` maps to the sandbox memory cap, with 0
meaning unlimited passed through. The reconciler still reports the
request through `CONCORD_MEM_LIMIT_MB`, which the host workload process reads to size itself to its request, while the sandbox cap is the kernel-enforced limit.


## The closed storage list


There are exactly four durable things; see the list in `docs/blob.md` (Closed durables).


Everything else is ephemeral in the host stage directory and dies with
the workload.


## Maintainer appendix: Where it lives

For maintainers, the code locations behind everything above:


| Location | Role |
| --- | --- |
| `sdk/fileart` | Artifact client, shared by SDK, CLI, and daemon. |
| `internal/workload/workload.go` (`Files`), mirrored in `sdk/types.go` | Spec pointers. |
| `internal/ipc/handlers.go` | Submit validation. |
| `internal/reconciler/reconciler.go` (`startProcess` using `proc.StageFiles`) | Binary materialization: stages files, then starts the host process. |
| `internal/reconciler/reconciler.go` (`launchWithConfig`) | Binary launch configuration for the staged host process. |
| `internal/reconciler/image.go` (`startImageProcess`) | Image materialization: pulls and stages the image, then starts it sandboxed. |
| `internal/reconciler/image.go` (`stageImageRootfs`) | Image staging: assembles the rootfs under the stage directory. |
| `internal/reconciler/reconciler.go`, `internal/reconciler/image.go` | On a materialize miss, the reconciler nudges the syncer `Ensure` and retries next tick. |
| `internal/cli/workload.go` | `--file` flags. |
| `internal/registry` | Store; binds `0.0.0.0:registry.Port` for peer sync, while clients use `127.0.0.1:registry.Port` loopback. |
| `internal/peersync`, started in `internal/runtime/runtime.go` before the reconciler, wired via `SetBlobEnsurer` | Chunk sync. |
| `docs/blob.md` | Store shape, wire verbs, caps, and sync details. |
