<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/condor-dark-5bf81ff8.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/condor-light-9f697c05.png">
    <img src="assets/condor-light-9f697c05.png" alt="Concord" width="20%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/podomy/concord/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/podomy/concord/ci.yml?branch=main" alt="CI status"></a>
  <a href="docs/build.md"><img src="https://img.shields.io/badge/Go-1.26.3%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26.3+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BUSL--1.1-blue" alt="License: BUSL-1.1"></a>
</p>

<p align="center"><strong>Kubernetes and Nomad, but much lighter, resilient, and without a separate control plane.</strong></p>

<p align="center">(Free > non-production use, plus production up to 10 nodes)</p>

<p align="center"><a href="https://podomy.com/docs/concord-deployment/"><img src="assets/concord-deployment.webp" alt="Watch on podomy.com: deploying a workload with Concord" width="640"></a></p>

<p align="center"><em>Watch on <a href="https://podomy.com/docs/concord-deployment/">podomy.com</a>: deploying a workload with Concord (1 min).</em></p>

## How it differs

Concord is a **distributed workload orchestrator** built around one idea: **no control plane**.

- **No control plane to run.** Every host runs the same native daemon. There are no dedicated control-plane servers, no API server or scheduler cluster, and no quorum store to provision and keep reachable. A transient leader inside each connected segment coordinates placement, but no host has a special server role.
- **Keeps working when split.** Each node runs from its own append-only journal. If the network splits, each side keeps submitting, scheduling, and running work from local state, even with zero peers reachable.
- **Merges on reunion.** When segments reconnect, journals sync and merge by deterministic rules instead of by a master. Stopped workloads stay stopped, and orphaned workloads are reassigned.
- **One daemon, one workload object.** There is no registry of specialized object kinds to learn and operate, only the workload.

That is a deliberate trade: **availability under partition over strongest consistency**. A quorum-based control plane cannot place new work without its quorum. Concord stays available on each side of a split, and converges when the split heals.

## When to use it

Use Concord where a control plane is overhead, unreachable, or the wrong failure to depend on:

- **Small clusters and edge hosts** that cannot carry a control plane at all.
- **Disconnected and air-gapped sites**: remote industrial installations, sites with intermittent links, and anywhere the network cannot be assumed.
- **Robot and vehicle fleets** whose links come and go as they move.

Those are examples, not the definition. Any fleet that must keep working through kills, partitions, and reunions, on hardware too small for a control plane, is in scope.

## How it runs

**It runs as a native binary you build from source. Deploy it directly on the host; do not run it in a container.** No binaries or container images are published. See `docs/build.md`.

Workloads run as host processes from staged binaries, with no container runtime. Specs whose Image is a manifest digest run instead as sandboxed OCI images in the Strong sandbox row with host networking; see `docs/files.md`. Specs carry content digests only; file bytes and image layers sync peer to peer as chunks through the blob store, and pulls stream to disk with flat memory. See `docs/overview.md`, `docs/devices.md`, `docs/blob.md`, and `docs/files.md`.

To run your binaries, make sure each host has everything those binaries need. For those staged-binary workloads there is no image isolation: same UID as the daemon, host ports, no cgroup device rules.

Compile-tested on Linux for amd64, arm64, armv7, armv6, and riscv64. The idle daemon measures **around 24 MB RSS**, so boards as small as a **Pi Zero** are comfortable.

## Benchmarks

Measured head to head against k8s and Nomad on the same host and kernel, 40 cold units each. Green is Concord, blue is k8s, amber is Nomad in every chart.

<p align="center"><img src="assets/benchmarks/cold-start.svg" alt="Cold start chart: cumulative units executing after cold begin. Concord reaches 40 units in one continuous landing within about 6 seconds; k8s and Nomad lag behind." width="640"></p>
<p align="center"><em>Cold start: time for 40 submitted units to begin executing, per system on the same host (<a href="https://podomy.com/">see podomy.com</a>).</em></p>

<p align="center"><img src="assets/benchmarks/kill-recovery.svg" alt="Kill recovery chart: percentage of pre-kill units beating within the last 10 seconds after the kill. Concord holds survivor continuity; k8s stays degraded after losing its worker; Nomad stays at 100 percent on orphan and replacement continuity." width="640"></p>
<p align="center"><em>Kill recovery: share of pre-kill units beating within the last 10 s. The k8s run stays degraded, with 15 units resuming only at +312 s off chart.</em></p>

<p align="center"><img src="assets/benchmarks/headline-latencies.svg" alt="Bar chart: cold submit-to-exec p50 in milliseconds on the left, kill last-resume time on a log scale on the right. Concord leads on cold start; kill bars are comparable for Concord and Nomad while k8s hit the 180 second window cap." width="640"></p>
<p align="center"><em>Headline latencies. Single runs on the same host and kernel, 40 cold units each. See <a href="https://podomy.com/">podomy.com</a>.</em></p>

<p align="center"><img src="assets/benchmarks/control-plane-cost.svg" alt="Bar chart: control-plane RSS in megabytes on the left and CPU-seconds per cold unit on the right. Concord is smallest on RSS; Nomad is smallest on CPU per cold unit; k8s is largest by an order of magnitude on RSS." width="640"></p>
<p align="center"><em>Control-plane cost: footprint RSS (left) and CPU-seconds per cold unit (right). Methods differ per system. Single runs on the same host and kernel, 40 cold units each (<a href="https://podomy.com/">see podomy.com</a>).</em></p>

| Metric | Concord | k8s | Nomad |
| :---: | :---: | :---: | :---: |
| Cold exec p50 | 298 ms | 1,293 ms | 1,873 ms |
| Kill last resume | 2,721 ms | 180,000 ms (window cap) | 1,961 ms |
| Control-plane RSS | 124 MB | 2,071.8 MB | 404 MB |
| CPU per cold unit | 0.129 s | 0.542 s | 0.1 s |

Caveats, plainly: **single runs vary**, so medians over repetitions are the showable form. **Kill numbers mean different things per system:** Nomad's reschedule had already happened during the preceding blackout, so its headline measures **continuity**, and **k8s did not reconverge in this run**. **Memory and CPU are not measured the same way:** Concord has no separate control-plane processes to add, since each node's daemon is its control plane and workload deployer, so **daemon RSS is the whole stack per node**; Nomad is server plus agents, and k8s is the controller tree including pods. (124 MB is during the 40-unit cold run; the idle daemon alone measures around 24 MB.) See [podomy.com](https://podomy.com/).

## Docs and SDK

Full docs live in [docs/](/docs). DDS and MQTT conformance claims and their test evidence are defined in [docs/conformance.md](/docs/conformance.md).

The SDK lives in [podomy/concord-sdk](https://github.com/podomy/concord-sdk), licensed separately under Apache License 2.0; client reference and examples live there.

## Contributing

Concord welcomes pull requests and GitHub Issues. Open an issue to report a bug or propose work, and a pull request to propose a patch. For larger changes, discuss the approach in an issue first. See [CONTRIBUTING](/CONTRIBUTING) for build, verify, and review expectations.

## License

Commercial licenses are available. See [podomy.com/licensing](https://podomy.com/licensing/) for pricing, or contact [contact@podomy.com](mailto:contact@podomy.com).

Business Source License 1.1, with Change License GNU Affero General Public License v3.0 or later. See [LICENSE](/LICENSE). Prior releases remain AGPLv3-or-later, see [LICENSE.AGPL](/LICENSE.AGPL). Free: non-production use, plus production up to 10 nodes. Production beyond that requires a commercial license. See [podomy.com/licensing](https://podomy.com/licensing/) or contact [contact@podomy.com](mailto:contact@podomy.com). License definitions are in [podomy.com/terms](https://podomy.com/terms/).
