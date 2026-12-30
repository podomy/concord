# Deployment Guide

Concord runs on Linux edge nodes, servers, and embedded controllers.

---

Prerequisites

- Operating System: Linux kernel 5.10+.
- Architecture: amd64, arm64, armv7, armv6, or riscv64.
- Runtime: root or CAP_NET_ADMIN required for the daemon (bridge creation fails fatally without it); CAP_SYS_ADMIN is not needed for the sandbox, which uses user namespaces.

---

Installation

Build from source; no binaries are shipped. See docs/build.md.

---

Running Concord as a Systemd Service

Create /etc/systemd/system/concord.service:

  [Unit]
  Description=Concord Node
  After=network.target

  [Service]
  Type=simple
  User=root
  ExecStart=/usr/local/bin/concord
  Restart=always
  RestartSec=3
  LimitNOFILE=65536

  [Install]
  WantedBy=multi-user.target

Enable and start the service:

  sudo systemctl daemon-reload
  sudo systemctl enable --now concord

Check status:

  systemctl status concord

Cluster Trust & Certificate Authority (CA) Provisioning

All nodes in a Concord cluster authenticate each other over Noise on :8443. Every single node in the cluster must be provisioned with the exact same Root Certificate Authority (ca.crt and ca.key). There is exactly one CA, self-signed, with no intermediate or secondary CAs. The CA keypair serves exactly one purpose: the private key in ca.key signs node parcels, and the public key in ca.crt checks those signatures. Nothing else in the system uses either half. The certificate format is storage only: the Noise handshake checks only the CA signature over the peer's key and never consults validity windows, so skew never breaks authentication. Startup is stricter: provisioning refuses an expired CA or a mismatched key before transport ever runs, so a dead anchor fails loudly at boot instead of joining sick. Each signature covers one node's ID, key generation, and static public key, and that signature is the node's membership credential.

Before starting any Concord node for the first time, upload your cluster's shared CA files to its config directory (defaults to ~/.config/concord/certs; under a config-dir override -- the resolved config root, written <config-root> below -- use <config-root>/certs instead):

  # Must be executed on EVERY node in the cluster:
  mkdir -p <config-root>/certs
  cp /path/to/shared/ca.crt <config-root>/certs/ca.crt
  cp /path/to/shared/ca.key <config-root>/certs/ca.key
  chmod 600 <config-root>/certs/ca.key

The CA certificate must have this shape, or startup refuses it: IsCA true with valid basic constraints (critical), keyCertSign key usage, an RSA key of at least 2048 bits, and a validity window covering now. The matching ca.key must be the private half of ca.crt.

Mint a compliant CA once, offline, then copy ca.crt and ca.key to every node:

  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=Concord CA" -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign"
  chmod 600 ca.key

Migration: pre-existing CAs minted without critical basic constraints, without keyCertSign, or with an RSA key under 2048 bits are rejected at startup. Reprovisioning is mandatory for those fleets: mint a fresh CA with the recipe above, place the new ca.crt and ca.key on every node, restart the fleet, and rotate each node key so the new CA signs the binding (see CA Expiry and Rotation below).

  Custom Config Directory: the config root (certs, gossip secret, socket, state) resolves by precedence: the daemon `--config-dir` flag (explicit empty forces the default), then the `CONCORD_CONFIG_DIR` environment variable (empty counts as unset), then a `CONCORD_CONFIG_DIR` entry in a `.env` file in the working directory (under root the .env must be root-owned and not group/world-writable), then the XDG default (`$XDG_CONFIG_HOME/concord`, e.g. `XDG_CONFIG_HOME=/etc` stores certificates in `/etc/concord/certs`). Client commands resolve the socket through the same env/.env/default chain.

  Workload stages unpack under <config-root>/stages; keep the config root on the system volume.

When Concord starts:
1. It verifies that the shared ca.crt and ca.key exist.
2. It generates a long-term X25519 static keypair (<config-root>/noise/secret.key, created once and reused) and signs the binding of node ID, key generation, and public key with the shared CA.
3. It gossips the public key and generation; the CA signature travels inside each Noise session.

Because every binding is signed by the same Root CA, all nodes can mutually verify each other's identity across the mesh. Verification in the handshake is by CA signature only and ignores dates; boot validateCA still enforces the CA validity window (warns 30 days before expiry, fails closed outside it), so node clocks must sit inside the CA window.

Key rotation means deleting secret.key, bumping noise/generation, and restarting so boot generates a fresh key and the new binding is signed and gossiped. concord node rotate-key performs the delete and the bump; restart the daemon to apply. The bump is the load-bearing step, a fresh key at the same generation trips the pin alarm instead of splitting the fleet. The highest generation seen for a node wins.

Peers pin the first valid key they see for each node ID. A different key at the same generation is rejected with a warning and the pin sticks, which is how partial state loss (new key, old counter) surfaces instead of silently splitting the fleet. Recover by bumping the generation, an intentional act.

CA Expiry and Rotation

CA lifetime is 10 years from minting, shared fleet-wide so expiry is correlated. Startup warns within 30 days of NotAfter (ca certificate expiring soon) and fails closed past expiry. Rotation is manual with no CRL or reissue: mint a fresh CA offline with WriteCA, place the same ca.crt and ca.key on every node (mode 0600), restart the fleet, then rotate each node key to bump NoiseGeneration so the new CA signs the binding. Highest generation seen wins and supersedes the old binding without a revocation list. WriteCA keeps the superseded pair at ca.crt.bak and ca.key.bak (mode 0600): if a provisioning run is interrupted between the two renames, restore both .bak files together as a pair (they must match each other), restore ca.key to mode 0600, and rerun provisioning.

Gossip Encryption Key Provisioning

Memberlist gossip is AES-GCM encrypted with a cluster-wide pre-shared key. Every node must hold the exact same key bytes. Generate once per cluster and distribute alongside the CA files:

  # Generate ONCE per cluster, then copy the same file to EVERY node:
  openssl rand 32 > gossip.key
  mkdir -p <config-root>/memberservice
  cp /path/to/shared/gossip.key <config-root>/memberservice/secret.key
  chmod 600 <config-root>/memberservice/secret.key

The file must hold 16, 24, or 32 raw bytes (AES-128/192/256); Concord refuses to start otherwise. A mismatched key is indistinguishable from a network partition at the gossip layer, so on split-brain symptoms compare the sha256 fingerprint each node logs at startup (gossip key loaded).

---

Multi-Node Cluster Discovery

Concord nodes discover each other four ways, and need exactly one of
them to make first contact. On a broadcast LAN, mDNS finds peers with
no configuration. Beyond broadcast reach, rendezvous anchors do: stable
reachable members the whole swarm knows in advance. Nodes that share a
DDS domain or an MQTT broker also learn each other over the dataplane:
each node announces its memberlist endpoint on /concord/discovery and
joins what it hears. Provision the broker with concord --mqtt-broker,
which persists mqtt_broker into config.json; empty (the default)
leaves the MQTT source off. DDS needs no broker: it scopes to
localhost, plus anchor unicast when anchors exist, and shares the
domain with hints, overridable per process with CONCORD_DOMAIN_ID
(0 through 101, unset keeps the compiled default). See
Discovery in docs/architecture.md for the doctrine.

When a node starts:
1. It initializes its Noise identity from <config-root>/noise/ and <config-root>/certs/.
2. It gathers join candidates every round from mDNS, from its
   configured anchors nearest-first, and from DDS plus MQTT
   announcements on /concord/discovery; each source fails
   independently and the merged set dedupes before Join.
3. Once any single member is reached, gossip hands it the whole mesh;
   nodes establish an encrypted WireGuard mesh and sync journal events over Noise.

No central master server, control plane, or external database is required.

Plan density

Keep mutually reachable clusters in the tens. Spread machines past
radio range wherever operations allow it: distance turns one big
mesh into natural partitions, and partitions are Concord's normal
operating mode (each keeps placing and executing, journals converge on
reunion). Do not park hundreds of nodes in one broadcast domain and
expect the protocol to absorb it; that capacity planning belongs to
the site, same as WiFi AP placement. One flat segment holds to about
200 nodes; the numbers and the reasoning live in docs/scaling.md.

Model and image distribution

Images and models move peer-to-peer through the embedded registry;
Concord implements no distribution protocol of its own. Operate it
like freight, not like signal:

- Stage large models at the depot anchor over wire before the mission.
  A node pulling 5 GB over field WLAN holds shared airtime the whole
  fleet contends for.
- Pre-warm nodes while charging. A version every node already holds
  costs nothing at rollout; updates (workload update) then move at
  process-start speed.
- Stagger version rollouts across groups when many nodes share one
  cell, same as any bulk transfer.
- Measure a full-size push over the real link before changing
  anything. Protocol work here starts with numbers showing the depot
  procedure insufficient, not before.

Rendezvous Anchors

Anchors live in <config-root>/config.json next to the node id:

  {
    "position": {"lat": 47.6, "lon": 8.9},
    "mqtt_broker": "",
    "anchors": [
      {"name": "depot", "address": "192.168.100.10:7946", "lat": 47.61, "lon": 8.91},
      {"name": "rim-mast", "address": "192.168.100.11:7946", "lat": 47.0, "lon": 8.0}
    ]
  }

position is this node's own coordinates, or absent when unknown;
without it the anchor list order decides instead of distance. Each
anchor names coordinates alongside a stable memberlist address;
out-of-planet coordinates never order anything but still dial fine.
An anchor must hold still with stable backhaul for as long as it
anchors; a parked truck counts, a roaming one does not.

Live fixes arrive over IPC, never through this file:

  concord node position set --lat 47.6 --lon 8.9

The daemon persists the fix here for the next boot, gossips it to the
fleet, and records it to trail and track log in one operation. Anchor
lists still reload from this file every discovery round. How moves
become trail points, and how the ring differs from the track file,
lives in docs/trail.md.

Provision addresses in the config file, where surveyed positions
belong; mark the node itself an anchor from the command line:

  concord --anchor

The flag persists anchor into config.json and the node gossips the
role from its next start. No memberlist addresses on the command
line: off-LAN anchor addresses live in the file only, keeping swarm
addressing out of process invocations. The MQTT broker URL is the one
exception: provision it with concord --mqtt-broker, which persists
mqtt_broker into the same file (passing --mqtt-broker="" explicitly
clears an existing value; omitting the flag is a no-op that leaves any
existing value in place).

Secure DDS is provisioned the same way, with one flag per path:
--dds-security-cert and --dds-security-key for the discovery plane,
--dds-security-hint-cert and --dds-security-hint-key for the hint
plane, plus the shared --dds-security-ca, --dds-security-governance,
--dds-security-permissions, and optional --dds-security-crl. The
paths persist into config.json under dds_security; the daemon never
reads the files at provisioning time. The two planes are separate
DDS backends and each needs its own cert: sharing one cert across
both collides the GUID prefix, so both pairs are required
explicitly (never defaulted). Provision every required path in one
invocation the first time: a partial set is rejected and nothing is
stored. Later single-field edits (such as rotating one cert) work
against the complete stored config. Passing a flag with an empty
value clears that field; clearing every path together disables
Secure DDS again. With security configured, a DDS backend that
fails to build (missing files, bad certs) fails daemon startup
instead of silently degrading to insecure hints or discovery.
While Secure DDS is active (`DDSSecurity` enabled), the MQTT hint
and discovery planes do not open even with a broker provisioned:
there is no plain MQTT fallback for either plane.
For exactly what Secure DDS conformance is claimed, what is not
claimed, and the test evidence behind each claim, see
docs/conformance.md.
