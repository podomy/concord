# Deployment Guide

Concord runs on Linux edge nodes, servers, and embedded controllers.

## Prerequisites

- **Operating System:** Linux kernel 5.10+.
- **Architecture:** amd64, arm64, armv7, armv6, or riscv64.
- **Runtime privilege:** the daemon requires root or CAP_NET_ADMIN
  (the capability to administer the network).
- **Bridge:** a bridge is the virtual network switch the daemon
  creates to join workload traffic to the host network.
  Bridge creation fails fatally without root or CAP_NET_ADMIN.
- **Sandbox:** CAP_SYS_ADMIN (the capability to administer the
  system) is not needed for the sandbox, which uses user namespaces.

## Config Directory

In this document `<config-root>` means whatever root resolves by
the precedence below. Shell examples below use `/etc/concord`, the
documented unit's root; adjust them to your resolved root if you
override it.

The documented unit uses `/etc/concord` - skip this section unless
you are overriding that root.

The config root (certs, gossip secret, socket, state) resolves by
this precedence:

1. The daemon `--config-dir` flag. An explicit empty value forces
   the default and bypasses `.env` loading entirely, so even a
   broken `.env` is ignored.
2. The `CONCORD_CONFIG_DIR` environment variable. Empty counts as
   unset; a non-empty value short-circuits `.env` loading (see
   step 1 for that bypass). The documented unit sets this to
   `/etc/concord`.
3. A `CONCORD_CONFIG_DIR` entry in a `.env` file in the working
   directory (under root the .env must be root-owned and not
   group/world-writable).
4. The XDG default (XDG Base Directory user config home): if
   `$XDG_CONFIG_HOME` is set and non-empty,
   `$XDG_CONFIG_HOME/concord`; otherwise `$HOME/.config/concord`.

### Edge cases

- **`.env`:** A missing `.env` is a no-op. A present but invalid or
  untrusted `.env` (unreadable, non-regular, oversized, malformed
  quoted value, or, under root, not root-owned or
  group/world-writable) is rejected: loading fails and the command
  exits with an error, never a silent fallback to a lower tier.
  (The bypass is steps 1-2 above.)
- **XDG:** `XDG_CONFIG_HOME=/etc` stores certificates in
  `/etc/concord/certs`. Under root with no override and no
  `XDG_CONFIG_HOME`, the fallback is `/root/.config/concord`.

Client commands take no `--config-dir` flag (that flag is
daemon-only); they resolve the socket through steps 2-4 only
(env/`.env`/default), so run the daemon and CLI with the same
env/`.env` resolution.

The unit's `CONCORD_CONFIG_DIR=/etc/concord` applies only inside
the service: export the same variable in your shell before running
CLI commands that must find that daemon (for example `concord node
list`, which talks to the daemon over IPC (talking to the daemon
over its unix socket)).

`concord node rotate-key` is the exception for config resolution:
see Key rotation below.

Workload stages unpack under `<config-root>/stages`; keep the config
root on the system volume. For where staged files land, see the
Mounts and root row in docs/devices.md; for staging mechanics, see
docs/files.md.

## Installation

Build from source; no binaries are shipped. See docs/build.md.

## Running Concord as a Systemd Service

**Create** `/etc/systemd/system/concord.service`:

```ini
[Unit]
Description=Concord Node
After=network.target


[Service]
Type=simple
User=root
Environment=CONCORD_CONFIG_DIR=/etc/concord
ExecStart=/usr/local/bin/concord
Restart=always
RestartSec=3
LimitNOFILE=65536


[Install]
WantedBy=multi-user.target
```

This unit runs as root and pins the config root explicitly with
`CONCORD_CONFIG_DIR=/etc/concord` (see Config Directory above).

**Enable the service (do not start it yet):**

Startup requires the CA files and the gossip key provisioned in the
sections below, so starting now would fail. Enable without starting,
then start only after provisioning is complete:

```sh
sudo systemctl daemon-reload
sudo systemctl enable concord
```

## Cluster Trust and CA Provisioning

**Purpose:** Nodes mutually authenticate over the encrypted Noise
transport on :8443, the Noise listening port. The cipher suite is
[Noise_IK_25519_ChaChaPoly_SHA256](noise.md), the
authenticated, encrypted node-to-node transport. Every node must be
provisioned with the exact same Root Certificate Authority (ca.crt
and ca.key): exactly one CA, self-signed, with no intermediate or
secondary CAs.

The CA keypair serves exactly one purpose: the private key in ca.key
signs each node's binding, and the public key in ca.crt checks those
signatures. A binding is the signed tuple of node ID, key
generation, and static public key. Nothing else in the system uses
either half.

**Generation naming:** The counter in `<config-root>/noise/generation`
is NoiseGeneration in prose, and the highest generation seen for a
node wins, superseding the old binding and revoking the old key with
no revocation list.

**Handshake checks and CA validity:** The certificate format is
storage only: the Noise handshake checks only the CA signature over
the peer's key and never consults validity windows, so, once boot
validation has passed, clock skew never breaks authentication at
handshake time. At startup `validateCA` requires now to lie inside
the CA validity window and fails closed outside it (expired or not
yet valid), so node clocks must sit inside the CA window.

> **Note:** `validateCA` warns within 30 days of `NotAfter`
> (`ca certificate expiring soon`) and refuses a mismatched
> ca.key/ca.crt pair before transport ever runs, so a mismatched or
> expired CA pair fails loudly at boot.

**CA requirements:** The CA certificate must have this shape, or
startup refuses it:

- Exactly one CA: a single self-signed root CA, shared fleet-wide,
  with no intermediate or secondary CAs.
- `IsCA` true with valid basic constraints (critical).
- `keyCertSign` key usage.
- An RSA key of at least 2048 bits.
- A validity window covering now (see the validity rule above).
- The matching ca.key must be the private half of ca.crt.

Mint a compliant CA once, offline, in a named staging directory
(`~/concord-ca-staging` on the operator workstation). 3650 days is
10 years.

```sh
# Staging directory:
mkdir -p ~/concord-ca-staging
# Mint: 2048-bit RSA key, certificate and key paths, subject, extensions:
openssl req -x509 \
  -newkey rsa:2048 -nodes \
  -keyout ~/concord-ca-staging/ca.key \
  -out ~/concord-ca-staging/ca.crt \
  -days 3650 \
  -subj "/CN=Concord CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
# Protect the private key and check the expected files:
chmod 600 ~/concord-ca-staging/ca.key
ls -l ~/concord-ca-staging/ca.crt ~/concord-ca-staging/ca.key
```

Expected files: both `ca.crt` and `ca.key` in
`~/concord-ca-staging`, with `ca.key` at mode 600.

Before copying the CA to any node, verify the minted certificate
against the requirements above:

```sh
openssl x509 -noout -text -in ~/concord-ca-staging/ca.crt
```

Check the output for the required shape: `IsCA` with critical basic
constraints, `keyCertSign` usage, and an RSA key of at least 2048
bits. If the shape is wrong, startup refuses the certificate.

Before starting any Concord node for the first time, install the
same ca.crt and ca.key pair on every node under
`/etc/concord/certs`, ca.key at mode 600:

- **Configuration management:** write ca.crt and ca.key directly to
  `/etc/concord/certs/ca.crt` and `/etc/concord/certs/ca.key`
  (ca.key mode 600).
- **Manual:** copy ca.crt and ca.key from
  `~/concord-ca-staging` on the operator workstation into a
  `~/concord-ca-staging` directory on this node (for example with
  scp or USB media), then run on every node:

```sh
mkdir -p /etc/concord/certs
cp ~/concord-ca-staging/ca.crt /etc/concord/certs/ca.crt
cp ~/concord-ca-staging/ca.key /etc/concord/certs/ca.key
chmod 600 /etc/concord/certs/ca.key
```

**Migration:** Pre-existing CAs minted without critical basic
constraints, without keyCertSign, or with an RSA key under 2048 bits
are rejected at startup, so those fleets must reprovision. Use the
single rotation procedure in [CA Expiry and
Rotation](#ca-expiry-and-rotation) below: replace the pair on every
node, then rotate each node key.

**When Concord starts:**

1. It verifies that the shared ca.crt and ca.key exist.
2. It generates a long-term X25519 static keypair
   (`<config-root>/noise/secret.key`, created once and reused) and
   signs the binding of node ID, NoiseGeneration, and public key with
   the shared CA.
   - Boot signs this binding again on every start, with whatever CA
     pair is then on disk.
3. It gossips the public key and NoiseGeneration; the CA signature
   travels inside each Noise session.

Because every binding is signed by the same Root CA, all nodes can
mutually verify each other's identity across the mesh.

**Pinning:** Peers pin the first valid key they see for each node
ID. A different key at the same NoiseGeneration is rejected with a
warning and the pin sticks. That is how partial state loss (new
key, old counter) surfaces instead of silently splitting the fleet.
Recover by bumping NoiseGeneration, an intentional act.

**Key rotation:** A fresh key at the same NoiseGeneration trips the
pin alarm instead of splitting the fleet, so rotation must bump
NoiseGeneration (see Generation naming above).
`concord node rotate-key` is the exception to daemon involvement:
it is local file ops only, with no daemon involved, and does not
need to find a running daemon. It deletes secret.key and bumps
NoiseGeneration. Run it with the daemon stopped, using the same
config resolution as the daemon so it edits the same files the
daemon will read on restart, then restart the daemon to apply.

### CA Expiry and Rotation

CA lifetime is 10 years from minting (the recipe above uses 3650
days), shared fleet-wide so expiry is correlated. For the clock and
validity rule, see [Cluster Trust and CA
Provisioning](#cluster-trust-and-ca-provisioning) above.

**Rotation:** Rotation is manual, with no CRL (certificate
revocation list) or reissue. Mint the fresh CA offline in
`~/concord-ca-staging` with the openssl recipe in [Cluster Trust
and CA Provisioning](#cluster-trust-and-ca-provisioning) above:
RSA 2048, `CA:true`, `keyCertSign`, 3650 days.

On that first restart the node picks up the new pair, so the bump
in the rotate step below is still needed for the new binding to win
(see Generation naming and When Concord starts, item 2, above).
There is one rotation sequence:

1. Stop the daemon on every node (under the documented unit:
   `sudo systemctl stop concord`).
2. On every node, back up the current pair together before replacing
   it: copy `/etc/concord/certs/ca.crt` to
   `/etc/concord/certs/ca.crt.bak` and `/etc/concord/certs/ca.key` to
   `/etc/concord/certs/ca.key.bak` (the key backup at mode 0600).
3. Install the same new ca.crt and ca.key pair on every node
   (ca.key mode 0600), from staging on the node:

```sh
cp ~/concord-ca-staging/ca.crt /etc/concord/certs/ca.crt
cp ~/concord-ca-staging/ca.key /etc/concord/certs/ca.key
chmod 600 /etc/concord/certs/ca.key
```

4. While the daemon is still stopped, run
   `concord node rotate-key` on each node, with the same config
   resolution as the daemon (e.g. `CONCORD_CONFIG_DIR=/etc/concord`
   exported; see Key rotation above).
5. Start the daemon on every node (`sudo systemctl start concord`).

**Recovery:** If installing the new pair is interrupted between
ca.crt and ca.key on a node, startup refuses the mismatched pair.
With the daemon still stopped, restore both .bak files together as
a pair (they must match each other), restore ca.key to mode 0600,
then rerun step 3 above and continue with steps 4-5:

```sh
cp /etc/concord/certs/ca.crt.bak /etc/concord/certs/ca.crt
cp /etc/concord/certs/ca.key.bak /etc/concord/certs/ca.key
chmod 600 /etc/concord/certs/ca.key
```

## Gossip Encryption Key Provisioning

Memberlist gossip (memberlist: the gossip-based membership protocol
that tracks cluster peers and carries node metadata) is AES-GCM
encrypted with a cluster-wide pre-shared key. Every node must hold
the exact same key bytes.

Generate once per cluster, on the operator workstation:

```sh
mkdir -p ~/concord-ca-staging
openssl rand 32 > ~/concord-ca-staging/gossip.key
chmod 600 ~/concord-ca-staging/gossip.key
```

Install the same key bytes on every node at
`/etc/concord/memberservice/secret.key`, mode 600:

- **Configuration management:** write the key bytes directly to
  `/etc/concord/memberservice/secret.key` (mode 600).
- **Manual:** copy `gossip.key` from `~/concord-ca-staging` on the
  operator workstation into a `~/concord-ca-staging` directory on
  every node (for example with scp or USB media, alongside the CA
  files), then run on every node:

```sh
mkdir -p /etc/concord/memberservice
cp ~/concord-ca-staging/gossip.key /etc/concord/memberservice/secret.key
chmod 600 /etc/concord/memberservice/secret.key
```

The file must hold 16, 24, or 32 raw bytes (AES-128/192/256);
Concord refuses to start otherwise. A mismatched key is
indistinguishable from a network partition at the gossip layer, so
on split-brain symptoms compare fingerprints: on each node run
`sha256sum /etc/concord/memberservice/secret.key` and check the
values match, and compare the sha256 fingerprint each node logs at
startup (`gossip key loaded`).

## Multi-Node Cluster Discovery

Nodes find each other in rounds. At least one source must first
reach a single member. Once any one member is reached, gossip
spreads membership to the whole mesh. No central master server,
control plane, or external database is required.

On a broadcast LAN, mDNS (multicast DNS: zero-configuration
discovery on the local broadcast LAN) finds peers with no
configuration.

Beyond broadcast reach, rendezvous anchors do: stable reachable
members the whole swarm knows in advance.

Nodes that share a DDS domain (Data Distribution Service, a
publish/subscribe middleware whose domain scopes who hears whom) or
an MQTT broker (Message Queuing Telemetry Transport, a brokered
publish/subscribe protocol) also learn each other over the dataplane
(the DDS/MQTT publish/subscribe plane carrying announcements and
hints, as distinct from Noise transport).

Each node announces its memberlist endpoint on /concord/discovery
and joins what it hears.

Hints ride the same DDS domain (and MQTT, when provisioned; see
Secure DDS below): a hint names a journal tip (the latest journal
index) for an already-connected peer, unlike an announcement, which
names a memberlist endpoint for a not-yet peer.

For the Secure DDS exception to MQTT discovery and hints, see
Secure DDS below.

| Method | Scope | Provisioning |
| --- | --- | --- |
| mDNS | Broadcast LAN | No configuration |
| Rendezvous anchors | Beyond broadcast reach | Stable reachable members the whole swarm knows in advance |
| DDS | Localhost, plus anchor unicast when anchors exist; shares the domain with hints | No broker; domain overridable per process with `CONCORD_DOMAIN_ID` (0 through 101, unset keeps the compiled default) |
| MQTT broker | Shared broker, via announcements on /concord/discovery; Secure DDS exception in [Secure DDS](#secure-dds) below | See [MQTT Broker](#mqtt-broker) below |

See Discovery in docs/architecture.md for the design.

Each round, a node gathers join candidates from mDNS, from
configured anchors nearest-first, and from DDS plus MQTT
announcements on /concord/discovery. Each source fails
independently, all available sources are queried every round, and
the merged set dedupes before Join; the Noise identity itself comes
from `<config-root>/noise/` and `<config-root>/certs/` (see When
Concord starts above).

Once a single member is reached, nodes establish an encrypted
WireGuard mesh (WireGuard: the encrypted tunnel protocol that forms
the node-to-node network) and sync journal events over Noise.

## Rendezvous Anchors

Anchors live in `<config-root>/config.json` next to the node id:

### Config Fields

```json
{
  "position": {"lat": 47.6, "lon": 8.9},
  "mqtt_broker": "",
  "anchors": [
    {"name": "depot", "address": "192.168.100.10:7946", "lat": 47.61, "lon": 8.91},
    {"name": "rim-mast", "address": "192.168.100.11:7946", "lat": 47.0, "lon": 8.0}
  ]
}
```

- `position`: This node's own coordinates, or absent when unknown
  (see the position cases below).
- `mqtt_broker`: See [MQTT Broker](#mqtt-broker) below.
- `anchors`: The anchor list for this node.
- `anchors[].name`: The anchor's name, such as depot in the example
  above.
- `anchors[].address`: A stable memberlist address, such as
  192.168.100.10:7946 for depot in the example above.
- `anchors[].lat` and `anchors[].lon`: The anchor's coordinates,
  named alongside its stable memberlist address.

Coordinates outside the valid ranges never order anything but still
dial fine: latitude is -90 to 90 and longitude is -180 to 180. An
anchor must stay stationary with stable backhaul for the whole
deployment duration; a parked truck counts, a roaming one does not.

**Position cases:**

- **No fix ever known:** `position` is absent when unknown, or a
  real fix was never known; the anchor list order decides instead
  of distance.
- **Fix, then exact 0,0:** Anchor ordering holds the last-known
  real fix instead of falling back to list order.

See the Edge cases in docs/trail.md.

## Provisioning flags

Step: with the daemon stopped and the same config resolution as the
daemon, run the provisioning flags below (`--anchor`,
`--mqtt-broker`, and the `--dds-security-*` flags).

### --anchor Flag

Provision addresses in the config file, where surveyed positions
belong; mark the node itself an anchor from the command line:

```sh
concord --anchor
```

The flag persists `anchor` into config.json and the node gossips the
role from its next start. No memberlist addresses on the command
line: off-LAN anchor addresses live in the file only, keeping swarm
addressing out of process invocations.

### MQTT Broker

The MQTT broker URL is the one exception to file-only provisioning:
provision it with `concord --mqtt-broker`, which persists
`mqtt_broker` into the same file. The URL takes the form
`mqtt://<host>:<port>` (for example below):

```sh
concord --mqtt-broker mqtt://broker.example:1883
```

Passing `--mqtt-broker=""` explicitly clears an existing value;
omitting the flag is a no-op that leaves any existing value in
place.

### Secure DDS

Secure DDS is provisioned the same way, with one flag per path.
Provision every required path in one complete invocation, replacing
each `/path/...` placeholder with the real file path on the node:

```sh
concord --dds-security-cert /path/discovery-cert --dds-security-key /path/discovery-key --dds-security-hint-cert /path/hint-cert --dds-security-hint-key /path/hint-key --dds-security-ca /path/ca --dds-security-governance /path/governance --dds-security-permissions /path/permissions
```

| # | Flag | Plane | Purpose |
| --- | --- | --- | --- |
| 1 | `--dds-security-cert` | Discovery | Certificate |
| 2 | `--dds-security-key` | Discovery | Key |
| 3 | `--dds-security-hint-cert` | Hint | Certificate |
| 4 | `--dds-security-hint-key` | Hint | Key |
| 5 | `--dds-security-ca` | Shared | CA |
| 6 | `--dds-security-governance` | Shared | Governance |
| 7 | `--dds-security-permissions` | Shared | Permissions |
| - | `--dds-security-crl` | Shared | CRL (optional) |

**Provisioning rules:**

- The paths persist into config.json under `dds_security`; the
  daemon never reads the files at provisioning time (deferred
  validation: stored now, file-checked at startup).
- The two planes are separate DDS backends and each needs its own
  cert: sharing one cert across both collides the GUID (globally
  unique identifier) prefix that identifies the DDS participant, so
  both pairs are required explicitly (never defaulted).
- Provision every required path in one invocation the first time: a
  partial set is rejected and nothing is stored.
- Later single-field edits (such as rotating one cert) work against
  the complete stored config.
- Passing `--dds-security-crl ""` clears the optional CRL alone;
  the seven required Secure DDS paths clear only when emptied
  together, which disables Secure DDS (clearing one required path
  alone fails validation and stores nothing).
- With security configured, a DDS backend that fails to build
  (missing files, bad certs) fails daemon startup instead of
  silently degrading to insecure hints or discovery.
- While Secure DDS is active (`DDSSecurity` enabled, the Secure DDS
  security setting), the MQTT hint and discovery planes do not open
  even with a broker provisioned: there is no plain MQTT fallback
  for either plane.

For exactly what Secure DDS conformance is claimed, what is not
claimed, and the test evidence behind each claim, see
docs/conformance.md.

## Model and Image Distribution

Images and models move peer-to-peer through the embedded registry;
Concord implements no distribution protocol of its own. For
how-to-stage mechanics, see docs/files.md.

- **Stage:** Put large models at the depot anchor (the stable
  reachable member named `depot` in the anchor list) over wire
  before the mission, not over the field WLAN during the mission:
  a node pulling 5 GB over field WLAN holds shared airtime the whole
  fleet contends for.
- **Pre-warm:** nodes while charging. A version every node already
  holds costs nothing at rollout; updates (workload update) then
  move at process-start speed.
- **Stagger:** version rollouts across groups when many nodes share
  one cell, same as any bulk transfer.
- **Measure:** a full-size push over the real link before changing
  anything. Protocol work here starts with numbers showing the
  depot procedure insufficient, not before.

## Plan Density

Recommended operating range: keep mutually reachable clusters in the tens. Hard
ceiling: one flat segment holds to about 200 nodes; do not park hundreds of
nodes in one broadcast domain and expect the protocol to absorb it.

Spread machines past radio range wherever operations allow it: distance turns
one big mesh into natural partitions, and partitions are Concord's normal
operating mode (each keeps placing and executing, journals converge on
reunion). That capacity planning belongs to the site, same as WiFi AP
placement; the numbers and the reasoning live in docs/scaling.md.

## Start the service

Only now, with the CA files and the gossip key provisioned on this
node, and with any MQTT and Secure DDS provisioning above complete
(done with the daemon stopped), start Concord:

```sh
sudo systemctl enable --now concord
systemctl status concord
```

Verify: `systemctl status concord` shows the service active. Then
confirm in the journal that the CA pair loaded without a startup
refusal, that the gossip key loaded (`gossip key loaded`), and that
the node joined its peers by gossip.

## Setting Position: post-start runtime operation

With the daemon running, live runtime fixes arrive over IPC (see
docs/ipc.md), never through the config file, which is not polled for
runtime updates - with one exception: at boot only, a persisted
position in this file seeds gossip and the trail once:

```sh
concord node position set --lat 47.6 --lon 8.9
```

The daemon persists the fix here for the next boot, gossips it to
the fleet, and records it to trail and track log in one operation.
Anchor lists still reload from this file every discovery round. How
moves become trail points, and how the ring differs from the track
file, lives in docs/trail.md.
