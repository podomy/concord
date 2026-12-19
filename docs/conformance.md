# Conformance claims: DDS and MQTT

This document defines exactly what conformance Concord claims for its
DDS and MQTT dataplane implementations, and maps each claim to the
tests that pin it. Every claim below is scoped to one of three
profiles:

- the plain RTPS profile (Section 1),
- the DDS Security profile, Concord-to-Concord (Section 2), and
- the MQTT client profile (Section 3).

"Full conformance" in this document means conformance within each
stated profile, with the deviations and limitations listed per
profile. It does not imply blanket certification against the full
OMG DDS, DDSI-RTPS, DDS Security, or MQTT specifications, and it
does not claim interoperability that is listed as not claimed.

Counts below are top-level `Test` functions (subtests not counted),
verified with `go test -list`. Section 4 gives the commands to
re-run every suite.

## 1. DDS plain RTPS profile (OMG DDSI-RTPS, non-secure)

### Claimed

- SPDP and SEDP wire formats, including sequence gating (stale and
  duplicate sequence handling), dispose handling, and Topics
  builtin handling.
- DATA, DATA_FRAG, GAP, ACKNACK, and HEARTBEAT wire behavior,
  including fragmentation, reassembly, and gap/ack repair.
- Well-known port derivation from the DDSI port table
  (7400 + 250 per domain, plus participant gain and traffic-kind
  offsets), standard versus ephemeral binds, and unicast slot
  probing.
- Plain CDR and XCDR sample shapes for the corpus types exercised
  by the datapath suite (builtin types, standard message types,
  fragmented samples, plain-CDR matrix types).
- Malformed-wire robustness: invalid, truncated, stale, and
  oversize input is dropped and counted, never panics.

### Evidence

| Suite | Package | Top-level tests |
| --- | --- | --- |
| SPDP | `internal/dataplane/dds/conformance/spdp` | 21 |
| SEDP | `internal/dataplane/dds/conformance/sedp` | 26 |
| Datapath (DATA, DATA_FRAG, GAP/ACK, plain CDR) | `internal/dataplane/dds/conformance/datapath` | 27 |
| Ports | `internal/dataplane/dds/conformance/ports` | 7 |
| Negative and limits | `internal/dataplane/dds/conformance/negative` | 12 |

The wider unit tests in `internal/dataplane/dds` and
`internal/dataplane/dds/rtps` pin the same wire behavior at the
package level. TLA+ models in `internal/dataplane/dds/proof`
(`discovery.tla`, `reliability.tla`, `qos_match.tla`,
`xtypes_consistency.tla`) model SPDP/SEDP sequence discipline,
reliable repair, QoS requested-versus-offered matching, and type
consistency against the Go implementation. See
`internal/dataplane/dds/proof/README.md` for how to run them
with TLC.

### Not claimed

- Live CycloneDDS or ROS 2 peer interoperability for this build.
  Golden wire values were inherited from weld's Cyclone-verified
  values and are pinned as byte literals in the suites above;
  live peer gates for this build are deferred, so no live peer
  pass is claimed here.
- RTPS-over-TCP transport in the backend. The `rtps` package
  includes a TCP transport with its own tests, but the backend
  sends and receives over UDP.
- The ROS rmw layer. That layer is not in this repository.

## 2. DDS Security profile (OMG DDS Security-aligned, Concord-to-Concord)

### Claimed

- Participant authentication handshake following the Manager
  protocol: the request token is unsigned in this implementation,
  while the reply and final messages are signed with P-256 ECDSA
  and ECDHE key agreement binds both challenges and both DH values
  in the signed contents. Peer identity is verified at the reply
  and final steps via the certificate chain, participant-data
  (pdata) binding, and the signatures at those steps (identity
  material in the request is checked on handling, but possession
  of the certificate key is proved only by the signed reply and
  final). There is no auth-request bootstrap in the backend
  driver: the Manager API for minting and noting an auth-request
  future challenge exists but has no backend callers, the driver
  boots from plain SPDP alive announcements, and
  `StartInitiator` falls back to a self-generated challenge when
  no future challenge was noted. Certificate expiry and CRL
  revocation are rechecked; a CRL rotation that revokes a peer
  drops its authentication on suite reload.
- Permissions and governance suite checks consulted at
  install, admission, egress, and ingress gates (listed under
  "Consulted checks" below).
- Data protection at the SIGN and ENCRYPT kinds, plus the
  with-origin variants, for framed DATA and for fragmented DATA,
  and sealing of repair and heartbeat submessages
  (DATA, DATA_FRAG, HEARTBEAT, and GAP each seal in their own
  SEC triple).
- SRTPS message protection applied at the single unicast send
  choke (`sendToPortsHosts`), including per-recipient wrapped
  SPDP route copies to authenticated peers.
- Volatile key exchange installing per-writer key records
  (participant and publisher records on both sides), and key
  eviction when a participant is evicted.
- Daemon opt-in through `PeerConfig.Security` and the
  `DDSSecurity` node config (`dds_security` in `config.json`),
  with separate certificates per plane (discovery plane and
  hint plane), because two backends sharing one identity
  certificate derive the same GUID prefix and collide. See the
  Secure DDS paragraph in `docs/deployment.md`.

### Consulted checks

The backend consults these suite checks in non-test code:

- Discovery token presence and contents
  (`ValidateDiscoveryTokens`, `ValidateDiscoveryTokenContents`)
  at SPDP admission (`authorizeRemoteParticipant`) and in the
  plain-SPDP bootstrap peek.
- `Suite.CheckRemoteParticipant` at SPDP admission and again at
  remote-participant install and refresh
  (`RemoteTable.spdpCheckSecurityLocked`).
- `Suite.CheckRemoteEndpoint` at SEDP remote endpoint install.
- `Suite.CheckCreateEndpointInDomainacc8Scoped` at SEDP local
  declare (`sedpCheckLocalSecurityLocked`).
- `Suite.CheckRemoteTopic` for SEDP Topics announce and removal.
- `Suite.AllowedAlgorithmsInDomain` to select the governance
  allow-list for secure announces; an enabled suite without
  verified governance yields no list, so negotiation fails
  closed.
- `GetTopicSecurityConfigInDomain` and
  `GetParticipantSecurityConfigInDomain` at the plain egress
  gate, the plain ingress mirror, the discovery egress gate,
  and wire-kind resolution. Topic data and metadata kinds and
  participant discovery and liveliness kinds deny plain egress
  and ingress; the RTPS kind is satisfied only by a verified
  SRTPS wrap (see deviations).
- Sender authentication (`IsAuthenticated` / `authenticateSender`)
  as the gate for plain ingress on protected traffic, for
  volatile generics, and for opening SEC triples and SRTPS wraps.
- Wire-kind checks (`wireKindSatisfies` plus the negotiated-kind
  pin in `checkWireKindAllowed`, `checkSecTripleWireKind`, and
  `checkSRTPSWireKind`): an opened wire kind must satisfy the
  governing protection kind and stay within the pinned
  negotiated kind's capability.

### Deviations and limitations (explicit)

- Plain SPDP bootstrap exception: first-contact SPDP alive
  datagrams and auth-class participant generics travel plain,
  before any handshake can exist. Token-valid plain SPDP alive
  passes the ingress gate pre-authentication but installs
  nothing (no routes, tables, or endpoints) until authentication
  completes and admission passes.
- Multicast SPDP alive and probe copies remain plain by design:
  multicast has no group key to wrap with. Unicast SPDP route
  copies to authenticated peers are SRTPS-wrapped per recipient.
- Protected discovery is not supported:
  `DiscoveryProtection != NONE` or `LivelinessProtection != NONE`
  fails closed for SPDP and SEDP discovery traffic irrespective
  of `RTPSProtection`. Plain discovery egress
  (`checkDiscoveryEgressAllowed`), the SPDP gate, and the plain
  ingress mirror deny the discovery and liveliness kinds
  regardless of the RTPS kind; only the RTPS kind is carved out,
  because SRTPS wraps datagrams when discovery and liveliness
  are `NONE`. There is no discovery-scoped SEC wrap for SEDP, so
  setting RTPS protection does not make protected discovery
  pass. RTPS-only governance (discovery and liveliness `NONE`,
  RTPS protection set) works via SRTPS.
- Plain-CDR samples deny under data protection. The plain
  interop wire format belongs to unprotected subscribers, so a
  plain CDR sample on a protected topic fails closed instead of
  being sealed. Service topics are plain CDR by contract and
  have no sealed service path, so protected service (and
  service-based action) topics deny the same way. Framed topics
  must be used for protected traffic; the failure is loud and
  never a silent plain send.
- Match-time governance checks are not consulted. Enforcement
  is install-time, admission-time, and egress/ingress-time
  only. Defined but not called from backend, SPDP, or SEDP
  non-test code: `Suite.CheckLocalDataWriterMatch` /
  `CheckLocalDataReaderMatch` (and their domain-scoped variants),
  `Suite.CheckCreateParticipant` /
  `CheckCreateParticipantInDomain` /
  `CheckCreateParticipantInDomainacc8Scoped`,
  `Suite.ValidateLocalPermissions`,
  `Suite.ValidateRemotePermissions`, `Suite.CheckCreateTopic`,
  `Suite.CheckLocalDataWriterRegisterInstance`, and
  `Suite.GetEndpointSecurityConfig` /
  `GetEndpointSecurityConfigInDomain`. The wrapper forms
  `Suite.CheckCreateEndpoint` / `CheckCreateEndpointInDomain`
  and `Suite.GetParticipantSecurityConfig` /
  `GetTopicSecurityConfig` are likewise not consulted directly;
  the scoped forms behind them are
  (`CheckCreateEndpointInDomainacc8Scoped` at SEDP local
  declare, and the `GetParticipantSecurityConfigInDomain` /
  `GetTopicSecurityConfigInDomain` getters at the gates listed
  under Consulted checks). The SEDP local declare path
  states this split explicitly: the creation-time gate runs at
  declare, and the local match gates stay out of the declare
  path. Local identity material is instead validated at
  install (certificate validity window, key match, and chain
  trust against the identity pool).
- The negotiated transform kind pin is a single global value
  per backend (one suite field), pinned once from the first
  completed handshake; later handshakes never move it. Inbound
  wire kinds are checked against that pin's capability (same
  key size, and encryption only if the pin itself encrypts).
- Volatile key exchange has no acknowledgement channel.
  Receiver-side install is only observed indirectly, when
  subsequently sealed data verifies. Volatile envelopes are
  distributed at handshake completion; a writer declared later
  is registered lazily on an egress lookup miss and its envelope
  distributed then. A failed distribution, at completion or
  at lazy registration, is recorded pending for that owner
  and flushed on a later egress lookup hit for that owner
  and on the handshake driver tick, which retries every
  pending owner until the peer's record lands.
- CycloneDDS secure interoperability is NOT verified. There is
  no live secure-peer test. The SEC triple and SRTPS framing
  mirror this repository's own construction and are
  roundtrip-verified internally only, between two Concord
  backends.
- RTPS-only governance (data protection `NONE`, RTPS protection
  set) is supported through SRTPS: plain inner DATA is allowed
  only inside a verified SRTPS unwrap, and wire-plain DATA
  under RTPS governance still drops, even from an authenticated
  sender. Data, metadata, discovery, and liveliness kinds
  still deny plain in both modes.

### Evidence

| Suite | Package | Coverage |
| --- | --- | --- |
| Secure end-to-end (6 governance variants: `sign`, `encrypt`, `sign_srtps`, `sign_with_origin`, `rtps_only_sign`, `rtps_only_encrypt`, plus MITM tamper and replay phases on the proxy variants only (`sign_with_origin` has no proxy phases), drop-then-repair and CRL revoke phases on the `sign` variant only, and RTPS-only plain-ingress dispatch) | `internal/dataplane/dds` (`secure_e2e_test.go`) | `TestSecureE2E`, `TestRTPSOnlyPlainIngressDispatch` |
| Secure handshake (two backends, plain ingress gates, pre-auth announcement first-ports-win, driver drop-remote, participant eviction and evict-rejoin, late writer, bad-reply reset, authenticate-peer-failure reset, simultaneous-open yield, tick flush of pending volatile) | `internal/dataplane/dds` (`secure_handshake_test.go`, `secure_handshake_fix_test.go`) | 10 tests across `secure_handshake_test.go` (6) and `secure_handshake_fix_test.go` (4) matching `TestSecureHandshake` |
| SRTPS dispatch and egress (roundtrip, double protection, wrap exemptions, key eviction, SPDP route copies) | `internal/dataplane/dds` (`backend_srtps_test.go`) | 6 top-level tests |
| SPDP secure findings (announce tokens, honest mask, tolerance byte-identical, unnegotiated fail-closed) | `internal/dataplane/dds/conformance/spdp` | 3 top-level tests, counted in the SPDP total in Section 1 |
| Auth Manager and handshake crypto | `internal/dataplane/dds/security/auth` | 39 top-level tests |
| Key exchange and transforms | `internal/dataplane/dds/security/crypto` | 27 top-level tests |

TLA+ models `internal/dataplane/dds/proof/sec_handshake.tla`
and `internal/dataplane/dds/proof/crypto_rekey.tla` model the
handshake and key-revision paths against the Go code in
`security/`.

## 3. MQTT client profile (MQTT 3.1.1 and v5)

### Claimed mandatory client behaviors

- Packet codecs byte-exact against hand-built golden vectors:
  CONNECT (v5 and 3.1.1, including will and auth fields),
  CONNACK, PUBLISH at QoS 0/1/2 under both versions, the PUBACK
  family, SUBACK, UNSUBACK, UNSUBSCRIBE, PINGREQ, DISCONNECT,
  and AUTH framing.
- CONNACK handling, including enforcement of the broker limits
  it carries: a present `ServerKeepAlive` replaces the client
  keepalive (a present zero disables the watchdog),
  `ReceiveMaximum` caps concurrent unacked publishes, and
  `MaximumPacketSize` refuses oversize outbound packets before
  any bytes reach the wire. Zero `ReceiveMaximum` or
  `MaximumPacketSize` values are protocol errors at decode.
- QoS 1 and QoS 2 sender and receiver flows, including the
  3.1.1 ack shapes, refused-ack failure, receiver duplicate
  suppression, and resume replay after reconnect.
- SUBSCRIBE and UNSUBSCRIBE, including SUBACK grant recording:
  a downgraded grant is accepted and recorded (and reused on
  resubscribe). On an initial subscribe, a refused grant (0x80)
  leaves the filter never stored, and a grant above the
  requested QoS is refused without storing it. On resume, a
  refused grant (0x80) aborts the resume and the filter is
  retained for the next redial; only a grant above the requested
  QoS and an oversize SUBSCRIBE drop the filter per-filter on
  resume.
- Keepalive watchdog on a silent link (the socket closes when
  no inbound packet has arrived for 1.5 times the keepalive
  interval; the PINGREQ cadence is half the interval), and the
  fatal DISCONNECT latch: a v5 DISCONNECT with reason at or
  above 0x80 ends the session, blocks reconnect, and fails
  later operations with the latched error.
- Foreign PUBLISH property tolerance: tolerated foreign
  PUBLISH properties (for example subscription identifier and
  payload format indicator) are parse-skipped on decode rather
  than carried intact, except User Properties, which Concord
  carries into `TypeHash` and `Extra`. ReasonString (0x1F) is
  not a tolerated PUBLISH property - `isPublishProp` excludes
  it (it is ack-family only), so a PUBLISH carrying it drops
  and counts. Malformed property sets (bad values, duplicate
  singletons, topic alias without an advertised maximum) drop
  and count instead.
- Will encode in CONNECT, basic username/password auth, and
  TLS and mutual-TLS dialing (bad CA or wrong host rejected,
  plaintext broker rejected for a `tls://` URL).
- Retained flag on publish and retained delivery to late
  subscribers.
- Malformed broker-stream robustness: bad fixed-header flags,
  QoS 3 publishes, zero packet ids, invalid UTF-8 topics,
  truncated streams, and garbage bytes drop, count, or recover
  on reconnect without panicking.
- The Concord mapping layered on MQTT, labelled CUSTOM in the
  backend suite: topic map (prefix/domain with rt, rq, and rr
  legs plus the sdp discovery leg), the 4-byte big-endian
  type-name envelope inside PUBLISH payloads, retained JSON
  discovery records, the rq/rr service-leg split, and the ROS
  action exchange names. Nothing in that suite is claimed as
  an MQTT spec clause.

### Intentional non-features (conformant choices, not bugs)

- CleanStart is always set on CONNECT. There is no broker
  session resumption; the client resubscribes its recorded
  filters and replays unacked publishes itself after a redial.
- No shared subscriptions: no `$share/...` filter is ever sent,
  and a `$share/` topic prefix is rejected at config time.
- No topic-alias sending: Concord never advertises a topic
  alias maximum, and a broker-sent alias PUBLISH is dropped as
  a protocol error (counted) because no alias was advertised.
- Exact-topic publish only: publish topics reject `+` and `#`
  wildcards. Wildcards appear only in subscription filters.
- No enhanced AUTH exchange: the AUTH packet codec exists
  (encode and decode, v5 only), but the client never drives an
  enhanced-auth exchange; an inbound AUTH mid-session is
  ignored like other wrong-direction packets.
- Retained discovery retract is an application tombstone: a
  retained JSON record with `Alive: false`, not a zero-byte
  retained delete.
- Local caps instead of negotiated inbound limits: a 40 MiB
  inbound packet cap (Concord advertises no inbound
  MaximumPacketSize in CONNECT), an inflight cap of
  min(1024, broker `ReceiveMaximum`), and a 256 MiB queued-byte
  cap (with a 1024-sample count cap) on the receive queue. The
  broker `MaximumPacketSize` still caps outbound packets.

### Evidence

| Suite | Package | Top-level tests |
| --- | --- | --- |
| Codec goldens | `internal/dataplane/mqtt/conformance/codec` | 35 |
| Session (CONNACK limits, disconnect latch, SUBACK recording) | `internal/dataplane/mqtt/conformance/session` | 21 |
| QoS flows | `internal/dataplane/mqtt/conformance/qos` | 4 |
| v5 properties (foreign PUBLISH tolerance) | `internal/dataplane/mqtt/conformance/v5props` | 12 |
| Subscribe / unsubscribe | `internal/dataplane/mqtt/conformance/subscribe` | 6 |
| Will and credentials | `internal/dataplane/mqtt/conformance/willauth` | 4 |
| Retained | `internal/dataplane/mqtt/conformance/retained` | 4 |
| Negative (malformed broker stream) | `internal/dataplane/mqtt/conformance/negative` | 6 |
| TLS / mTLS dial | `internal/dataplane/mqtt/conformance/tls` | 4 |
| Reconnect (resubscribe, replay, CleanStart) | `internal/dataplane/mqtt/conformance/reconnect` | 5 |
| Concord backend mapping (CUSTOM) | `internal/dataplane/mqtt/conformance/backend` | 5 |

The internal `internal/dataplane/mqtt` tests pin the same
behavior at the package level, including fuzz seeds for
`DecodePublish` and `DecodeConnAck` (never panic on arbitrary
bytes; see `packet_fuzz_test.go` in that package). TLA+ models
in `internal/dataplane/mqtt/proof` (`qos2.tla`, `reconnect.tla`,
`liveliness.tla`, `takelegs.tla`) model the QoS 2 handshake,
reconnect lifecycle, discovery generation ordering, and take
legs. See `internal/dataplane/mqtt/proof/README.md`.

Live gate: `testbed/live/mqtt` runs 12 tests against a real
mosquitto broker - data round trip, retained discovery,
service round trip, TLS, authentication, 3.1.1 round trip,
QoS 2 round trip, reconnect, will delivery, QoS 2 across a
broker restart, mutual TLS, and QoS downgrade on a capped
listener. Every test skips cleanly when the broker sidecar is
absent. CI runs the gate in the `mqtt-live` job, on the weekly
schedule or by manual dispatch only (never on push or pull
request).

### Not claimed

- No pass of an official MQTT conformance test suite is
  claimed. No such suite is run by this repository.
- QoS 2 exactly-once across an unpersisted broker restart is
  not claimed. The CleanStart design gives up broker session
  state on every reconnect; the live restart test bounds
  delivery across a mosquitto restart rather than proving
  exactly-once. In-session QoS 2 exactly-once is pinned in
  `conformance/qos` and modeled in `proof/qos2.tla`.
- Interoperability beyond mosquitto is not claimed. Mosquitto
  is the single broker implementation live-tested; the
  scripted-broker suites pin wire bytes independently, but no
  other broker implementation is live-verified.

## 4. How to run each suite

```sh
# DDS plain RTPS conformance (pure Go, no Docker)
go test ./internal/dataplane/dds/conformance/...

# DDS internal wire and datapath tests
go test ./internal/dataplane/dds/...

# DDS Security: end-to-end pair, handshake, SRTPS dispatch.
# TestSecureE2E skips under -short.
go test -run 'TestSecureE2E|TestSecureHandshake|TestDispatchSRTPS|TestWrapSRTPSForEgress|TestEvictParticipantRemovesCryptoKeys|TestSPDPRouteCopiesSRTPSWrapped' ./internal/dataplane/dds/

# DDS Security packages (auth, crypto, access, tokens, suite)
go test ./internal/dataplane/dds/security/...

# MQTT conformance (loopback scripted brokers, no Docker)
go test ./internal/dataplane/mqtt/conformance/...

# MQTT internal tests, including fuzz seed corpus runs
go test ./internal/dataplane/mqtt/...

# Full gate (tidy, format, lint, ratchet, full test suite)
go run ./check/
```

Live MQTT gate against a real mosquitto sidecar (see
`testbed/live/mqtt/doc.go` for the full sidecar command):

```sh
docker run -d --name concord-mosquitto -p 1883:1883 -p 8883:8883 \
  -p 1884:1884 -p 8884:8884 -p 1885:1885 \
  -v "$PWD/testbed/live/mqtt/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" \
  -v "$PWD/testbed/live/mqtt/certs:/mosquitto/certs:ro" \
  -v "$PWD/testbed/live/mqtt/passwd:/mosquitto/passwd/passwd:ro" \
  eclipse-mosquitto:2
go test -count=1 -timeout 10m ./testbed/live/mqtt/
```

Changes touching concurrency must also pass the race detector
for the touched packages (for example
`go test -race ./internal/dataplane/...`), the same rule the
repository applies in `AGENTS.md`.

## 5. Maintenance rule

When a golden value, a pinned behavior, or a deviation changes
intentionally, update this document and the pinned test values
in the same commit. A claim must not stay in this document
after the evidence behind it is removed, and new evidence must
not silently widen a claim: if a suite starts pinning new
behavior, add or amend the matching claim here in the same
change.
