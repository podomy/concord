<h1 align="center">Concord</h1>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BUSL--1.1-blue" alt="License: BUSL-1.1"></a>
</p>

Fleets that lose their network keep running.

Concord is the AP coordination runtime for robots that operate where links die. Each node runs from its own journal with zero peers reachable; when segments reunite, state merges by rule instead of by master.

Proven by a 33-scenario kill, partition, and reunion suite, green end to end.

## Why host processes, not containers

Concord runs workloads as host processes from staged binaries, with no container runtime. Specs carry content digests only; file bytes and image layers sync peer to peer as chunks through the blob store, and pulls stream to disk with flat memory. See `docs/overview`, `docs/devices`, `docs/blob`, and `docs/files`.

Why: on partition-prone edge links, shipping full images per rollout is freight, not signal. The documented pattern is a 5 GB model with a 32 GB wire cap, staged at the depot over wire before the mission, pre-warmed while charging, with staggered rollouts and a measured full-size push over the real link before changing protocol. See `docs/deployment` and `docs/blob`.

Tradeoff: the host provides the execution environment (kernel, loader, libc, interpreters, drivers). A static binary needs nothing else; a dynamic binary needs a matching loader and libc; scripts need their interpreter. There is no image isolation: same UID as the daemon, host ports, no cgroup device rules.

Full docs live in [docs/](/docs).

## Commercial Licensing

Commercial licenses are available. See [podomy.com/projects](https://podomy.com/projects/) for pricing, or contact [contact@podomy.com](mailto:contact@podomy.com).

## SDK

The SDK lives in [podomy/concord-sdk](https://github.com/podomy/concord-sdk), licensed separately under Apache License 2.0; client reference and examples live there.

## Contributing

Concord takes no pull requests or GitHub Issues. Propose first, patch second, both by email to [contact@podomy.com](mailto:contact@podomy.com): an RFC describing the problem, then a `git format-patch` series.

## License

Business Source License 1.1, with Change License GNU Affero General Public License v3.0 or later. See [LICENSE](/LICENSE). Prior releases remain AGPLv3-or-later, see [LICENSE.AGPL](/LICENSE.AGPL). Production use requires a commercial license. See [podomy.com/projects](https://podomy.com/projects/) or contact [contact@podomy.com](mailto:contact@podomy.com).
