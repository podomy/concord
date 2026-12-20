<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/concord-robot-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/concord-robot-light.png">
    <img src="assets/concord-robot-light.png" alt="Concord" width="20%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/podomy/concord/actions/workflows/ci.yml"><img src="assets/ci-status.svg" alt="CI status"></a>
  <a href="docs/build.md"><img src="https://img.shields.io/badge/Go-1.26.3%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26.3+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BUSL--1.1-blue" alt="License: BUSL-1.1"></a>
</p>

<p align="center"><strong>Kubernetes and Nomad, but much lighter, resilient, and without a separate control plane.</strong></p>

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

Measured head to head against k0s and Nomad on the same host and kernel, 40 cold units each. Green is Concord, blue is k0s, amber is Nomad in every chart.

<p align="center"><img src="assets/benchmarks/cold-start.svg" alt="Cold start chart: cumulative units executing after cold begin. Concord reaches 40 units in one continuous landing within about 6 seconds; k0s and Nomad lag behind." width="640"></p>
<p align="center"><em>Cold start: time for 40 submitted units to begin executing, per system on the same host (<a href="https://podomy.com/methodology/">see methodology</a>).</em></p>

<p align="center"><img src="assets/benchmarks/kill-recovery.svg" alt="Kill recovery chart: percentage of pre-kill units beating within the last 10 seconds after the kill. Concord holds survivor continuity; k0s stays degraded after losing its worker; Nomad stays at 100 percent on orphan and replacement continuity." width="640"></p>
<p align="center"><em>Kill recovery: share of pre-kill units beating within the last 10 s. The k0s run stays degraded, with 15 units resuming only at +312 s off chart.</em></p>

<p align="center"><img src="assets/benchmarks/headline-latencies.svg" alt="Bar chart: cold submit-to-exec p50 in milliseconds on the left, kill last-resume time on a log scale on the right. Concord leads on cold start; kill bars are comparable for Concord and Nomad while k0s hit the 180 second window cap." width="640"></p>
<p align="center"><em>Headline latencies. Single runs on the same host and kernel, 40 cold units each. Methodology: <a href="https://podomy.com/methodology/">read the benchmark methodology</a>.</em></p>

<p align="center"><img src="assets/benchmarks/control-plane-cost.svg" alt="Bar chart: control-plane RSS in megabytes on the left and CPU-seconds per cold unit on the right. Concord is smallest on both measures; k0s is largest by an order of magnitude on RSS." width="640"></p>
<p align="center"><em>Control-plane cost: footprint RSS (left) and CPU-seconds per cold unit (right). Methods differ per system. Single runs on the same host and kernel, 40 cold units each (<a href="https://podomy.com/methodology/">see methodology</a>).</em></p>

<table width="100%">
  <colgroup><col width="40%"><col width="20%"><col width="20%"><col width="20%"></colgroup>
  <thead>
    <tr><th align="left">Metric</th><th align="right">Concord</th><th align="right">k0s</th><th align="right">Nomad</th></tr>
  </thead>
  <tbody>
    <tr><td>Cold exec p50</td><td align="right">298 ms</td><td align="right">1,293 ms</td><td align="right">1,873 ms</td></tr>
    <tr><td>Kill last resume</td><td align="right">2,721 ms</td><td align="right">180,000 ms (window cap)</td><td align="right">1,961 ms</td></tr>
    <tr><td>Control-plane RSS</td><td align="right">124 MB</td><td align="right">2,071.8 MB</td><td align="right">404 MB</td></tr>
    <tr><td>CPU per cold unit</td><td align="right">0.129 s</td><td align="right">0.542 s</td><td align="right">0.1 s</td></tr>
  </tbody>
</table>

Caveats, plainly: single runs vary, so medians over repetitions are the showable form. Kill numbers mean different things per system: Nomad's reschedule had already happened during the preceding blackout, so its headline measures continuity, and k0s did not reconverge in this run. Memory and CPU are not measured the same way: Concord has no separate control-plane processes to add, since each node's daemon is its control plane and workload deployer, so daemon RSS is the whole stack per node; Nomad is server plus agents, and k0s is the controller tree including pods. Full method: [podomy.com/methodology](https://podomy.com/methodology/).

## Docs and SDK

Full docs live in [docs/](/docs). DDS and MQTT conformance claims and their test evidence are defined in [docs/conformance.md](/docs/conformance.md).

The SDK lives in [podomy/concord-sdk](https://github.com/podomy/concord-sdk), licensed separately under Apache License 2.0; client reference and examples live there.

## Contributing

Concord takes no pull requests or GitHub Issues. Propose first, patch second, both by email to [contact@podomy.com](mailto:contact@podomy.com): an RFC describing the problem, then a `git format-patch` series.

## License

Commercial licenses are available. See [podomy.com/licensing](https://podomy.com/licensing/) for pricing, or contact [contact@podomy.com](mailto:contact@podomy.com).

Business Source License 1.1, with Change License GNU Affero General Public License v3.0 or later. See [LICENSE](/LICENSE). Prior releases remain AGPLv3-or-later, see [LICENSE.AGPL](/LICENSE.AGPL). Production use requires a commercial license. See [podomy.com/licensing](https://podomy.com/licensing/) or contact [contact@podomy.com](mailto:contact@podomy.com).
