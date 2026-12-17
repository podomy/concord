<h1 align="center">Concord</h1>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BUSL--1.1-blue" alt="License: BUSL-1.1"></a>
</p>

Kubernetes and Nomad, but much lighter, resilient, and without a separate control plane.

Concord is a distributed workload orchestrator. Every host runs the same native daemon: no dedicated control-plane servers, no API server or scheduler cluster, and no quorum store to provision and keep reachable. A transient leader inside each connected segment coordinates placement, but no host has a special server role. The workload is the only object kind, so there is no registry of specialized kinds to learn and operate.

Each node runs from its own append-only journal. If the network splits, each side keeps submitting, scheduling, and running work from local state, even with zero peers reachable. When segments reunite, journals sync and merge by deterministic rules instead of by a master, stopped workloads stay stopped, and orphaned workloads are reassigned. Concord trades strongest consistency for continued operation under partition: it stays available where a quorum-based control plane cannot place new work.

Use it where a control plane is overhead, unreachable, or the wrong failure to depend on: small Linux clusters and edge hosts, intermittently connected or air-gapped sites, remote industrial installations, and fleets of robots and vehicles. Those are examples, not the definition: any fleet that must keep working through kills, partitions, and reunions, on hardware too small for a control plane, is in scope.

Proven by a 33-scenario kill, partition, and reunion suite, green end to end.

## How it runs

Concord runs workloads as host processes from staged binaries, with no container runtime. Specs whose Image is a manifest digest run instead as sandboxed OCI images at MinTier Strong with host networking; see `docs/files.md`. Specs carry content digests only; file bytes and image layers sync peer to peer as chunks through the blob store, and pulls stream to disk with flat memory. See `docs/overview.md`, `docs/devices.md`, `docs/blob.md`, and `docs/files.md`.

To run your binaries, make sure each host has everything those binaries need. There is no image isolation: same UID as the daemon, host ports, no cgroup device rules.

**Concord runs as a native binary you build from source. Deploy it directly on the host; do not run it in a container.** No binaries or container images are published. See `docs/build.md`.

Concord is compile-tested on Linux for amd64, arm64, armv7, armv6, and riscv64. The idle daemon measures around 24 MB RSS, so boards as small as a Pi Zero are comfortable.

## Docs and SDK

Full docs live in [docs/](/docs).

The SDK lives in [podomy/concord-sdk](https://github.com/podomy/concord-sdk), licensed separately under Apache License 2.0; client reference and examples live there.

## Contributing

Concord takes no pull requests or GitHub Issues. Propose first, patch second, both by email to [contact@podomy.com](mailto:contact@podomy.com): an RFC describing the problem, then a `git format-patch` series.

## License

Commercial licenses are available. See [podomy.com/projects](https://podomy.com/projects/) for pricing, or contact [contact@podomy.com](mailto:contact@podomy.com).

Business Source License 1.1, with Change License GNU Affero General Public License v3.0 or later. See [LICENSE](/LICENSE). Prior releases remain AGPLv3-or-later, see [LICENSE.AGPL](/LICENSE.AGPL). Production use requires a commercial license. See [podomy.com/projects](https://podomy.com/projects/) or contact [contact@podomy.com](mailto:contact@podomy.com).
