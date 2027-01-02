# Noise Transport


Node-to-node journal sync runs over Noise_IK_25519_ChaChaPoly_SHA256 on :8443. Every connection is mutually authenticated and encrypted, and is checked against fleet membership before a single sync byte flows.

The suite name is decoded part by part below.

Every node holds the fleet-wide `ca.key` (the private key of the fleet Certificate Authority, CA) by provisioning choice, so stealing it mints arbitrary members and CA compromise is fleet compromise under any transport.


## Vocabulary


* **Static key:** the node's long-term X25519 keypair. Holding the private
  half is what the handshake proves.
* **Generation:** the node's key rotation counter. First key is 0, each
  rotation adds one.
* **Parcel:** the session token (node ID, generation, CA signature),
  fixed-width head plus variable-length signature tail. The parcel is the
  membership proof; the static key is the authentication proof. A session
  needs both.
* **Pin:** the first valid key recorded for a node ID, persisted as a
  `peer.keypinned` journal event and projected into the `pinnedkeys` view.
* **Prologue:** the exact fixed string `concord-noise-transport-v1`
  (`noisePrologue` in `internal/transport/handshake.go`), mixed by
  both sides into the handshake hash. Any mismatch fails the session,
  which binds every connection to this exact protocol and blocks
  cross-protocol splicing.


## Why Noise instead of TLS (Transport Layer Security)


**Certificates need clocks:** Transport Layer Security (TLS) carries
identity in X.509 certificates, which carry validity windows, which
require wall-clock agreement across the fleet.


Concord nodes run partitioned for weeks with no clock discipline, so that meant custom verification
callbacks, disabled session resumption, and validity windows that were
issued but never enforced.


**Noise identity:** Noise carries identity as a raw static key plus
one Certificate Authority (CA) signature over a parcel binding that
key to a node. There is no certificate envelope and no date field for
the handshake to consult, so the handshake ignores dates (the boot
clock check is separate, below).

**Boot clock check remains, for the provisioning anchor:** Boot still validates the CA before transport ever runs - `validateCA` requires now to lie inside the CA validity window, warns 30 days before expiry, fails closed outside it, and refuses a mismatched `ca.key`/`ca.crt` pair, so node clocks must sit inside the CA window at boot (see Key inventory below and docs/deployment.md). The result splits by timing: a partitioned node that is already running keeps authenticating after boot however far its clock drifts, because once boot validation has passed clock skew never breaks authentication at handshake time; a node that reboots or restarts with a skewed clock outside the CA window fails loudly at boot and transport never starts. Rotation and pin supersession (a higher generation re-pins over the old pin) become journal rules instead of certificate machinery.

Revocation beyond pinning is not implemented (see Non-goals).


## The suite name, part by part


Noise_IK_25519_ChaChaPoly_SHA256 names the full protocol, in four parts:


* **IK** is the handshake pattern. The initiator knows the responder's static
  key before connecting, so the handshake finishes in one round trip with
  both sides authenticated. Every dial target arrives with a gossiped key, so
  no other pattern is needed. (XX would be both sides sending ephemeral keys
  first, neither knowing the other's static key ahead of time; we use IK
  instead.)
* **25519** is the Diffie-Hellman function, X25519 over Curve25519. Both sides
  combine their private key with the other's public key and arrive at the
  same shared secrets, which ratchet (step forward by repeatedly mixing
  the new shared secrets into the next keys) into the session keys.
* **ChaChaPoly** is the framing cipher, ChaCha20-Poly1305. Every transport
  message is encrypted and authenticated with it under the session keys.
  It is an AEAD cipher (authenticated encryption with associated data:
  confidentiality plus integrity in one primitive), so the sync frames
  in the steps below are AEAD frames (each framed message encrypted
  and authenticated under the session keys).
* **SHA256** is the handshake hash. It drives the key schedule and the running
  transcript hash (a running hash of the handshake messages so far)
  that both sides derive identically as the handshake
  proceeds (a mismatch fails the first encrypted payload).

The handshake SHA256 is separate from the parcel check: RSA signing hashes the parcel binding with SHA-256 as one step inside RSA signing, and membership is decided by the RSA signature, never by hash equality.


## Key inventory


The cluster has exactly one CA keypair, created once by the operator and
shared to every node. No CA material is ever generated at runtime.


| File | Holder | Use |
|---|---|---|
| `ca.crt` | Every node | CA public key. The handshake performs no X.509 chain verification and ignores dates (see Boot clock check above). |
| `ca.key` | Every node | CA private key. Produces one RSA signature per node over that node's parcel. That signature is the node's membership credential. |
| `noise/secret.key` | Owning node | The node's own X25519 static private key, generated on first boot and stored as 32 raw bytes. The private half never leaves disk. |
| `noise/generation` | Owning node | Big-endian rotation counter for that node's static key. |

*Footnote:* `memberservice/secret.key` is the AES key that encrypts SWIM (Scalable Weakly-consistent Infection-style process group Membership, the gossip membership protocol memberlist implements) gossip; unrelated to Noise.


## The parcel


One flow: signable message (domain `concord-noise-static-key:` + ID + generation + public key; 81 bytes) → SHA-256 + RSA with `ca.key` → CA signature → parcel (ID, generation, signature; 280 bytes with RSA-2048). Signing happens once per boot on the node itself; verification happens on every peer, every session.

(Byte layouts and offsets: Appendix at the end.) The signable message itself never travels - only its signature does, alongside the ID and generation in the clear.

In steps:


1. **Build.** Assemble the signable message from domain, node ID, generation number, and public key.
2. **Sign.** SHA-256 the bytes, RSA-sign the digest with `ca.key`. The signature is over the hash, not over the message directly, because RSA signs fixed-size digests.
3. **Travel.** Direction decides what each side already knows. The dialer already knows the responder's static key from gossip ahead of dialing, so it sends its parcel in IK msg1 and only the true responder can decrypt msg1. The responder had no gossiped initiator key ahead of time, so it takes the initiator static key presented and proved by msg1 itself, and sends its own parcel in IK msg2.
4. **Verify.** Rebuild the signable message from the claimed ID, claimed generation, and the direction's public key (the dialer also checks the parcel claims the dialed ID), hash it, and RSA-verify it against `ca.crt`; accept or reject.


## Boot sequence


1. **Ensure static key:** creating `noise/secret.key` on first boot.
2. **Ensure generation counter:** creating it at 0 on first boot.
3. **Sign parcel:** sign (node ID, generation, public key) with `ca.key`.
4. **Gossip key and generation:** publish them via memberlist metadata.
5. **Serve and dial:** serve :8443 and start dialing peers. The signature
   travels inside each Noise session, never in gossip.


## Gossip


**Contents:** Memberlist metadata carries the Noise public key
(32 bytes) and generation per node, 292 bytes total against
memberlist's hard 512-byte limit, leaving 220 bytes of headroom. The
256-byte CA signature is excluded for exactly this reason. Gossip
itself is AES-encrypted with the cluster gossip key.


## Session flow


TCP is the Transmission Control Protocol (the reliable byte stream on :8443 carrying the handshake and framed Noise messages); HTTP below is the HyperText Transfer Protocol (plain HTTP/1.1 inside the encrypted Noise channel after the handshake, not TLS HTTP). Neither side sends readable application bytes to an unverified peer: the responder verifies before answering in msg2, and the dialer verifies before any HTTP starts.


1. Dialer (initiator) → TCP connect to :8443 → Responder
2. Dialer (initiator) → IK msg1 + parcel → Responder
3. Responder verifies parcel → IK msg2 + parcel → Dialer (initiator)
4. Dialer verifies parcel → HTTP POST /v1/sync SyncRequest{cursor, limit} (plain HTTP/1.1 AEAD frames inside the encrypted channel, same sync cursors as [docs/cursors.md](cursors.md), same idempotent apply) → Responder
5. Responder → HTTP 200 + SyncResponse{events, nextCursor} (AEAD frames) → Dialer (initiator)
6. Steps 4-5 repeat per sync on the pooled session. Sessions are pooled and reused per peer for up to 60s (`transport/client.go` `maxSessionAge`), so one session may carry several syncs; after reuse the owning transport side closes the session and discards its session keys (local Noise session state).


## Verification rules


1. **CA signature.** Rebuild the binding, hash it, RSA-verify the signature. Failure means non-member, rejected. No clocks, no chains, no dates. An unsigned key is never pinned.
2. **Shape check (before the pin table).** Reject shapes that can never be admitted before any pin lookup runs: a nil node ID (`uuid.Nil`), a public key that is not exactly 32 bytes, or a generation over the cap (`1<<20`, see Where it lives below) - so none of them can be admitted by pinning nothing on first sight.
3. **Pin table.** Look up the node ID among pinned keys.
   * No pin: first sight. Record the pin in the journal, admit.
   * Higher generation than pinned: rotation. Re-pin, admit.
   * Same generation, different key: reject with both keys in the log. The pin sticks.
   * Lower generation: stale, reject.
   * Exact match: admit. One view read, nothing recorded.

Direction only changes which key feeds step 1; see the parcel steps above.


## Rotation procedure


1. **Bump generation first, then delete key:** run
   `concord node rotate-key` (`RotateKey` in
   `internal/transport/noise.go`). It persists `noise/generation` + 1
   first, and only then deletes `noise/secret.key`.
   * **Failure mode:** if the delete fails, the bump has landed with
     the old key still present, so a restart would load the old key
     under the new generation; rerun `rotate-key` to finish (it bumps
     once more and retries the delete).
2. **Restart:** boot generates a fresh key, re-signs, gossips the new
   generation, and peers re-pin on first contact.


**Recovery:** Recovery from a pin alarm (the log line on a
same-generation key mismatch, which logs both keys - see Verification
step 3) is always a bump: it is an intentional act, and the higher
generation supersedes every older pin fleet-wide with no coordination.


## Threat model


* **Passive observer:** sees TCP to :8443 and nothing else. Handshake
  messages hide static keys, payloads are encrypted, gossip is AES-sealed.
* **Active attacker without keys:** passes neither check and never sees
  sync bytes.
* **Stolen static key:** impersonates its node until rotation, and the
  pin alarm fires the moment the legitimate key is also heard.
* **Stolen `ca.key`:** mints arbitrary members; nothing contains this.
* **Partial state loss:** a new key at an old generation with a valid
  signature is rejected by the pin and healed by a bump, instead of
  silently splitting the fleet.
* **No Byzantine outsider:** the fleet is single-tenant and every node
  is operator-provisioned with the same CA and gossip key, so a
  stranger cannot join, gossip, or handshake.


Faults in scope are own-node corruption, loss, and partition, which the deterministic merge rules absorb (see [docs/architecture.md](architecture.md)) and the Resonance suite replays.


## Non-goals


* No XX handshake (see IK in The suite name, part by part, above).
* No certificate handling (see intro and Key inventory above).
* No revocation beyond pinning (see Verification above).


## Where it lives


| Component | File |
| --- | --- |
| Shape-check generation cap | `MaxPinGeneration` (`1<<20`) in `internal/journalview/pinnedkeys.go` |
| Handshake verification | `KeyPinner.Verify` in `internal/runtime/pinning.go` |
| Prologue | `noisePrologue` in `internal/transport/handshake.go` |
| Pooled sessions | `maxSessionAge` (60s) in `transport/client.go` |
| Parcel domain | `nodeKeyDomain` in `internal/certs/sign.go` |
| Key rotation | `RotateKey` in `internal/transport/noise.go` |
| Dialer's known responder key | `expectPub` (the gossiped `Peer.Pub`) |


## Appendix: byte layouts


Two byte layouts matter. Do not confuse them: the first is what gets signed at boot, the second is what travels in every session.

The signable message, built once per boot:

1. bytes 0 → 25 → domain prefix (25 bytes)
2. bytes 25 → 41 → node ID (16 bytes)
3. bytes 41 → 49 → generation number (8 bytes, big-end.)
4. bytes 49 → 81 → static public key (32 bytes)

The session parcel, traveling in each handshake:

1. bytes 0 → 16 → node ID (16 bytes)
2. bytes 16 → 24 → generation number (8 bytes, big-end.)
3. bytes 24 → 280 → CA signature (256 bytes)
