# Conformance claims: DDS and MQTT


This document defines exactly what conformance Concord claims for its DDS
and MQTT dataplane implementations, and maps each claim to the tests that
pin it. Every claim below is scoped to one of three profiles:


- the plain RTPS profile (Section 1),
- the DDS Security profile, Concord-to-Concord (Section 2), and
- the MQTT client profile (Section 3).


“Full conformance” in this document means conformance within each
stated profile, with the deviations and limitations listed per
profile. It does not imply blanket certification against the full OMG
DDS, DDSI-RTPS, DDS Security, or MQTT specifications, and it does not
claim interoperability that is listed as not claimed.


## What is and is not claimed

| Profile | Claimed | Not claimed |
| --- | --- | --- |
| Plain RTPS ([Section 1](#1-dds-plain-rtps-profile-omg-ddsi-rtps-non-secure)) | DDSI-RTPS discovery and reliable-delivery wire behavior against golden values | No live peer verification: no live CycloneDDS or ROS 2 peer interoperability for this build |
| Secure DDS ([Section 2](#2-dds-security-profile-omg-dds-security-aligned-concord-to-concord)) | Concord-to-Concord participant authentication, data protection, and Secure RTPS (SRTPS) | CycloneDDS secure interoperability is not verified; framing is roundtrip-verified internally only, between two Concord backends |
| MQTT ([Section 3](#3-mqtt-client-profile-mqtt-311-and-v5)) | MQTT 3.1.1 and v5 client behaviors (QoS flows, reconnect replay, retained delivery) | No official MQTT suite pass, and interoperability beyond mosquitto is not claimed (mosquitto only, the single live-tested broker) |


## 1. DDS plain RTPS profile (OMG DDSI-RTPS, non-secure)

### Claimed


- **Nodes find each other and learn endpoints:** Simple Participant Discovery Protocol (SPDP)
  and Simple Endpoint Discovery Protocol (SEDP) wire formats, including
  sequence gating (stale and duplicate sequence handling), dispose
  handling, and Topics builtin handling.
- **Messages survive loss and arrive complete:** DATA, DATA_FRAG, GAP, ACKNACK, and
  HEARTBEAT wire behavior, including fragmentation, reassembly, and
  gap/ack repair.
- **Nodes bind predictable ports and find free slots:** Well-known port derivation from the DDSI port
  table (7400 + 250 per domain, plus participant gain and traffic-kind
  offsets), standard versus ephemeral binds, and unicast slot probing.
- **Participants exchange standard sample shapes:** Plain CDR (Common Data Representation, the wire encoding) and XCDR (extensible CDR) sample shapes for the corpus
  types exercised by the datapath suite (builtin types, standard message
  types, fragmented samples, plain-CDR matrix types).
- **Bad wire input is dropped, never crashes a node:** Invalid, truncated, stale, and oversize
  input is dropped and counted, never panics.


### Not claimed


- **Live peer interoperability:** No live CycloneDDS or ROS 2 peer
  interoperability for this build (golden wire values were inherited from
  Weld, not re-verified live with CycloneDDS in this build); live peer gates for this build are deferred, so no live peer pass is claimed here.
- **RTPS-over-TCP transport:** RTPS-over-TCP transport in the backend.
  The `rtps` package includes a TCP transport with its own tests, but the
  backend sends and receives over UDP.
- **ROS rmw layer:** The ROS rmw layer. That layer is not in this
  repository.


### Evidence

Evidence: run the Section 4 commands; suites are `internal/dataplane/dds/conformance/spdp`, `internal/dataplane/dds/conformance/sedp`, `internal/dataplane/dds/conformance/datapath`, `internal/dataplane/dds/conformance/ports`, and `internal/dataplane/dds/conformance/negative`, plus the wider unit tests in `internal/dataplane/dds` and `internal/dataplane/dds/rtps`;

TLA+ models in `internal/dataplane/dds/proof` (`discovery.tla`, `reliability.tla`, `qos_match.tla`, `xtypes_consistency.tla`) model SPDP/SEDP sequence discipline, reliable repair, QoS requested-versus-offered matching, and type consistency against the Go implementation (see `internal/dataplane/dds/proof/README.md` for how to run them with TLC).


## 2. DDS Security profile (OMG DDS Security-aligned, Concord-to-Concord)

### Claimed


- **Peers prove identity before protected traffic flows:** Participant authentication handshake following the Manager protocol (see Not claimed for the unsigned request token; identity is proved at the reply and final steps).
- **Revoked or expired peers lose trust:** Certificate expiry and CRL revocation are rechecked; a CRL rotation that revokes a peer drops its authentication on suite reload.
- **Only permitted peers and traffic pass the gates:** Suite checks are consulted in four gate categories:
  - **Admission:** discovery tokens and remote-participant checks before a participant is admitted.
  - **Install:** remote participant, remote endpoint, local endpoint creation, and remote topic checks at install, refresh, or declare.
  - **Egress/ingress:** topic and participant security kinds at plain egress, the plain ingress mirror, and the discovery egress gate, with the RTPS kind satisfied only by a verified SRTPS wrap (see RTPS-only governance under Not claimed).
  - **Key use:** sender authentication on plain ingress for protected traffic, volatile generics, and opening SEC triples and SRTPS wraps, plus wire-kind checks that an opened kind satisfies the governing protection kind and stays within the pinned negotiated kind, and a governance allow-list that yields no list and fails negotiation closed when an enabled suite has no verified governance.
- **Protected topics deliver only sealed data:** Data protection is claimed at the SIGN and ENCRYPT kinds, plus the
  with-origin variants, for framed DATA and for fragmented DATA, and
  sealing of repair and heartbeat submessages (DATA, DATA_FRAG,
  HEARTBEAT, and GAP each seal in their own security (SEC) triple).
- **Datagrams are protected in transit between authenticated peers:** SRTPS message protection is applied at the single
  unicast send choke (`sendToPortsHosts`), including per-recipient
  wrapped SPDP route copies to authenticated peers.
- **New writers' keys reach their peers:** Volatile key exchange installs per-writer key records
  (participant and publisher records on both sides), and key eviction
  happens when a participant is evicted.
- **Volatile envelopes are distributed and retried:** Volatile envelopes are distributed at
  handshake completion; a writer declared later is registered lazily
  on an egress lookup miss and its envelope distributed then. A failed distribution, at completion or at lazy registration, is
  recorded pending for that owner and flushed on a later egress lookup
  hit for that owner and on the handshake driver tick, which retries
  every pending owner until the send succeeds.
- **Volatile receiver-side install is observed indirectly:** Receiver-side install is only
  observed indirectly, when subsequently sealed data verifies.
- **Operators opt a node in explicitly:** The daemon opt-in is through `PeerConfig.Security` and the
  `DDSSecurity` node config (`dds_security` in `config.json`).


See Secure DDS provisioning in `docs/cli.md` and the Secure DDS paragraph in `docs/deployment.md`.


### Not claimed


- **Plain SPDP bootstrap exception:** First-contact SPDP alive datagrams
  and auth-class participant generics travel plain, before any handshake
  can exist. Token-valid plain SPDP alive passes the ingress gate
  pre-authentication but installs nothing (no routes, tables, or
  endpoints) until authentication completes and admission passes.
- **Unsigned request token:** The handshake request token is unsigned
  in this implementation, while the reply and final messages are signed
  with P-256 ECDSA and ECDHE key agreement binds both challenges and both DH values in the
  signed contents. Peer identity and key possession are
  therefore proved at the reply and final steps, not by the request
  token: identity material in the request is checked on handling, but possession of the certificate key is proved only by the signed reply and final.
- **No auth-request bootstrap:** There is no auth-request bootstrap in the backend driver: the Manager API for minting and noting an auth-request
  future challenge exists but has no backend callers, the driver boots
  from plain SPDP alive announcements, and `StartInitiator` falls back
  to a self-generated challenge when no future challenge was noted. An auth-request bootstrap driven by a noted future challenge is not claimed.
- **Multicast SPDP copies:** Multicast SPDP alive and probe copies remain
  plain by design: multicast has no group key to wrap with. Unicast SPDP
  route copies to authenticated peers are SRTPS-wrapped per recipient.
- **Protected discovery is not supported:** `DiscoveryProtection != NONE` or
  `LivelinessProtection != NONE` fails closed for SPDP and SEDP
  discovery traffic irrespective of `RTPSProtection`. Plain discovery egress
  (`checkDiscoveryEgressAllowed`), the SPDP gate, and the plain ingress
  mirror deny the discovery and liveliness kinds regardless of the RTPS
  kind; only the RTPS kind is carved out, because SRTPS wraps datagrams
  when discovery and liveliness are `NONE`. There is no discovery-scoped SEC
  wrap for SEDP, so setting RTPS protection does not make protected
  discovery pass. For the RTPS-only exception, see RTPS-only governance below.
- **Plain-CDR samples deny under data protection:** The plain interop wire format belongs to unprotected subscribers, so a
  plain CDR sample on a protected topic fails closed instead of being
  sealed. Service topics are plain CDR by contract and have no sealed
  service path, so protected service (and service-based action) topics
  deny the same way. Framed topics must be used for protected traffic;
  the failure is loud and never a silent plain send.
- **Match-time governance checks are not consulted:** Enforcement is
  install-time, admission-time, and egress/ingress-time only. Several suite checks are defined but not called from backend, SPDP, or SEDP non-test code (see the appendix). The wrapper forms are likewise not consulted directly, and the scoped forms behind them are consulted instead at SEDP local declare and at the gates listed under Claimed (see the appendix).
- **SEDP local declare path:** The creation-time gate runs at declare, and the local match gates stay out of the declare path; this split is explicit.
- **Local identity material:** Local identity material is instead validated at install
  (certificate validity window, key match, and chain trust against the
  identity pool).
- **Negotiated transform kind pin:** The negotiated transform kind pin
  is a single global value per backend (one suite field), pinned once
  from the first completed handshake; later handshakes never move it. Inbound wire kinds are checked against that pin's capability (same key
  size, and encryption only if the pin itself encrypts).
- **Volatile key exchange has no acknowledgment channel.**
- **CycloneDDS secure interoperability is NOT verified:** There is no live secure-peer test. The SEC triple and SRTPS framing mirror this repository's own
  construction and are roundtrip-verified internally only, between two
  Concord backends.
- **RTPS-only governance:** This mode (discovery and liveliness `NONE`, data protection `NONE`, RTPS protection set) is supported through SRTPS: plain inner DATA is allowed only inside a verified SRTPS unwrap, and wire-plain DATA under RTPS governance still drops, even from an authenticated sender. Data, metadata, discovery, and liveliness kinds still deny plain in both modes.


### Evidence

Evidence: run the Section 4 commands; suites are `internal/dataplane/dds` (`secure_e2e_test.go`, `secure_handshake_test.go`, `secure_handshake_fix_test.go`, `backend_srtps_test.go`) and `internal/dataplane/dds/conformance/spdp`, plus `internal/dataplane/dds/security/auth` and `internal/dataplane/dds/security/crypto`;

TLA+ models `internal/dataplane/dds/proof/sec_handshake.tla` and `internal/dataplane/dds/proof/crypto_rekey.tla` model the handshake and key-revision paths against the Go code in `security/`.


## 3. MQTT client profile (MQTT 3.1.1 and v5)

### Claimed


- **CUSTOM mapping caveat:** The Concord mapping layered on MQTT is labeled
  CUSTOM in the backend suite, and nothing in
  that suite is claimed as an MQTT spec clause.
  - `rt`: the data leg.
  - `rq`: the request leg.
  - `rr`: the reply leg.
  The mapping itself covers the topic map (prefix/domain with the
  rt, rq, and rr legs plus the sdp discovery leg), the 4-byte big-endian type-name
  envelope inside PUBLISH payloads, retained JSON discovery records, the
  rq/rr service-leg split, and the ROS action exchange names.
- **Publishers and receivers get QoS 1 and QoS 2 delivery:** QoS flows are claimed for QoS 1 and QoS 2 sender and receiver flows, including the
  3.1.1 ack shapes, refused-ack failure, receiver duplicate suppression,
  and resume replay after reconnect.
- **Late subscribers still receive retained messages:** Retained messages are claimed as the retained flag on publish and retained delivery
  to late subscribers.
- **Subscriptions resume after a reconnect:** Subscribe and unsubscribe are claimed, including SUBACK grant recording: a
  downgraded grant is accepted and recorded (and reused on resubscribe). A refused grant (0x80) on initial subscribe leaves the filter never
  stored, and a grant above the requested QoS is refused without
  storing it. On resume, a refused grant (0x80) aborts the resume and the filter
  is retained for the next redial; only a grant above the requested
  QoS and an oversize SUBSCRIBE drop the filter per-filter on resume.
- **Broker limits in CONNACK are enforced:** CONNACK (the MQTT connection acknowledgment packet) handling includes enforcement of the broker limits it
  carries: a present `ServerKeepAlive` replaces the client
  keepalive (a present zero disables the watchdog); `ReceiveMaximum`
  caps concurrent unacked publishes; `MaximumPacketSize` refuses oversize outbound packets before any
  bytes reach the wire; and zero `ReceiveMaximum` or `MaximumPacketSize` values
  are protocol errors at decode.
- **Silent links time out and fatal disconnects latch:** The keepalive watchdog is claimed on a silent link (the socket closes when no
  inbound packet has arrived for 1.5 times the keepalive interval; the
  PINGREQ cadence is half the interval), and the fatal DISCONNECT latch:
  a v5 DISCONNECT with reason at or above 0x80 ends the session, blocks
  reconnect, and fails later operations with the latched error.
- **Will and credentials work as configured:** Will encode in CONNECT, basic
  username/password auth, and TLS and mutual-TLS dialing (bad CA or wrong
  host rejected, plaintext broker rejected for a `tls://` URL) are claimed.
- **A malformed broker stream never panics the client:** Bad fixed-header flags, QoS 3
  publishes, zero packet ids, invalid UTF-8 topics, truncated streams,
  and garbage bytes drop, count, or recover on reconnect without
  panicking.
- **Wire packets match hand-built golden vectors:** Packet codecs are byte-exact against hand-built golden vectors:
  CONNECT (v5 and 3.1.1, including will and auth fields), CONNACK,
  PUBLISH at QoS 0/1/2 under both versions, the PUBACK family, SUBACK,
  UNSUBACK, UNSUBSCRIBE, PINGREQ, DISCONNECT, and AUTH framing
  (codec only; the client does not drive enhanced AUTH; see Not claimed below).
- **Foreign PUBLISH properties are tolerated, not carried intact:** Tolerated foreign PUBLISH
  properties (for example subscription identifier and payload format
  indicator) are parse-skipped on decode rather than carried intact,
  except User Properties, which Concord carries into `TypeHash` and
  `Extra`. ReasonString (0x1F) is not a tolerated
  PUBLISH property (`isPublishProp` excludes it, as it is ack-family
  only), so a PUBLISH carrying it drops and counts. Malformed property sets (bad values,
  duplicate singletons, topic alias without an advertised maximum)
  drop and count instead.


### Not claimed


- **CleanStart:** CleanStart is always set on CONNECT. There is no broker
  session resumption; the client resubscribes its recorded filters and
  replays unacked publishes itself after a redial.
- **No shared subscriptions:** No `$share/...`
  filter is ever sent, and a `$share/` topic prefix is rejected at config
  time.
- **No topic-alias sending:** Concord never
  advertises a topic alias maximum, and a broker-sent alias PUBLISH is
  dropped as a protocol error (counted) because no alias was advertised.
- **Exact-topic publish only:** Publish topics
  reject `+` and `#` wildcards. Wildcards appear only in subscription
  filters.
- **No enhanced AUTH exchange:** The AUTH packet codec
  exists (encode and decode, v5 only), but the client never drives an
  enhanced-auth exchange; an inbound AUTH mid-session is ignored like
  other wrong-direction packets.
- **Retained discovery retract is an application tombstone:** A retained JSON record with `Alive: false`, not
  a zero-byte retained delete.
- **Local caps:** Where Concord advertises no inbound limit, local caps apply: a 40 MiB inbound packet cap (Concord advertises no inbound MaximumPacketSize in CONNECT) and a 256 MiB queued-byte cap (with a 1024-sample count cap) on the receive queue.
- **Outbound inflight cap:** Outbound inflight (unacked QoS 1/2 publishes this client sends)
  instead combines the local and negotiated limits: the effective
  inflight cap is min(1024, broker `ReceiveMaximum`) when the broker
  advertises a `ReceiveMaximum`, and the local 1024 ceiling applies
  otherwise (only a positive `ReceiveMaximum` lowers it). The broker
  `MaximumPacketSize` still caps outbound packets.
- **No official suite pass:** No pass of an official MQTT conformance test
  suite is claimed. No such suite is run by this repository.
- **QoS 2 across an unpersisted broker restart is not claimed:** The CleanStart
  design gives up broker session state on every reconnect; the live
  restart test bounds delivery across a mosquitto restart rather than
  proving exactly-once. In-session QoS 2 exactly-once is pinned in
  `conformance/qos` and modeled in `proof/qos2.tla`.
- **Interoperability beyond mosquitto is not claimed:** Mosquitto is the single broker implementation
  live-tested; the scripted-broker suites pin wire bytes independently,
  but no other broker implementation is live-verified.


### Evidence

Evidence: run the Section 4 commands.

- **Conformance suites:** `internal/dataplane/mqtt/conformance/codec`, `internal/dataplane/mqtt/conformance/session`, `internal/dataplane/mqtt/conformance/qos`, `internal/dataplane/mqtt/conformance/v5props`, `internal/dataplane/mqtt/conformance/subscribe`, `internal/dataplane/mqtt/conformance/willauth`, `internal/dataplane/mqtt/conformance/retained`, `internal/dataplane/mqtt/conformance/negative`, `internal/dataplane/mqtt/conformance/tls`, `internal/dataplane/mqtt/conformance/reconnect`, and `internal/dataplane/mqtt/conformance/backend` (CUSTOM).
- **Internal package tests:** the `internal/dataplane/mqtt` tests pin the same behavior at the package level, including fuzz seeds for `DecodePublish` and `DecodeConnAck` (never panic on arbitrary bytes; see `packet_fuzz_test.go` in that package).
- **TLA+ models:** models in `internal/dataplane/mqtt/proof` (`qos2.tla`, `reconnect.tla`, `liveliness.tla`, `takelegs.tla`) model the QoS 2 handshake, reconnect lifecycle, discovery generation ordering, and take legs (see `internal/dataplane/mqtt/proof/README.md`).
- **Live gate:** the live gate in `testbed/live/mqtt` runs against a real mosquitto broker, and every test skips cleanly when the broker sidecar is absent.


## 4. How to run each suite

Counts below are top-level `Test` functions (subtests not counted), verified with `go test -list`.

```sh
# DDS plain RTPS conformance (pure Go, no Docker)
go test ./internal/dataplane/dds/conformance/...


# DDS internal wire and datapath tests
go test ./internal/dataplane/dds/...


# DDS Security: end-to-end pair, handshake, SRTPS dispatch.
# TestSecureE2E skips under -short.
go test -run 'TestSecureE2E|\
TestSecureHandshake|\
TestDispatchSRTPS|\
TestWrapSRTPSForEgress|\
TestEvictParticipantRemovesCryptoKeys|\
TestSPDPRouteCopiesSRTPSWrapped|\
TestRTPSOnlyPlainIngressDispatch|\
TestSecureEvictParticipantRejoin' ./internal/dataplane/dds/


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


## 5. Maintenance rule


When a golden value, a pinned behavior, or a deviation changes intentionally, update this document and the pinned test values in the same commit. A claim must not stay
in this document after the evidence behind it is removed, and new evidence must not silently widen a claim: if a suite starts pinning new behavior, add or amend the
matching claim here in the same change.

For example, adding a live Cyclone test requires amending Section 1 Not claimed (live peer interoperability) in the same change.


## Appendix: Secure DDS suite-check function names

These function names are demoted here from the profile narrative; the gates they implement are described in plain words under Section 2 Claimed and Not claimed.


- Consulted at SPDP admission and in the plain-SPDP bootstrap peek: `ValidateDiscoveryTokens`, `ValidateDiscoveryTokenContents` (`authorizeRemoteParticipant`).
- Consulted at SPDP admission and again at remote-participant install and refresh: `Suite.CheckRemoteParticipant` (`RemoteTable.spdpCheckSecurityLocked`).
- Consulted at SEDP remote endpoint install: `Suite.CheckRemoteEndpoint`.
- Consulted at SEDP local declare: `Suite.CheckCreateEndpointInDomainacc8Scoped` (`sedpCheckLocalSecurityLocked`).
- Consulted for SEDP Topics announce and removal: `Suite.CheckRemoteTopic`.
- Consulted to select the governance allow-list for secure announces: `Suite.AllowedAlgorithmsInDomain`.
- Consulted at the plain egress gate, the plain ingress mirror, the discovery egress gate, and wire-kind resolution: `GetTopicSecurityConfigInDomain`, `GetParticipantSecurityConfigInDomain`.
- Consulted as the gate for plain ingress on protected traffic, volatile generics, and opening SEC triples and SRTPS wraps: `IsAuthenticated` / `authenticateSender`.
- Consulted for wire-kind checks: `wireKindSatisfies`, `checkWireKindAllowed`, `checkSecTripleWireKind`, `checkSRTPSWireKind`.
- Defined but not called from backend, SPDP, or SEDP non-test code: `Suite.CheckLocalDataWriterMatch` / `CheckLocalDataReaderMatch` (and their domain-scoped variants), `Suite.CheckCreateParticipant` / `CheckCreateParticipantInDomain` / `CheckCreateParticipantInDomainacc8Scoped`, `Suite.ValidateLocalPermissions`, `Suite.ValidateRemotePermissions`, `Suite.CheckCreateTopic`, `Suite.CheckLocalDataWriterRegisterInstance`, `Suite.GetEndpointSecurityConfig` / `GetEndpointSecurityConfigInDomain`.
- Wrapper forms not consulted directly: `Suite.CheckCreateEndpoint` / `CheckCreateEndpointInDomain` and `Suite.GetParticipantSecurityConfig` / `GetTopicSecurityConfig` (the scoped forms `CheckCreateEndpointInDomainacc8Scoped`, `GetParticipantSecurityConfigInDomain`, and `GetTopicSecurityConfigInDomain` are consulted instead, as listed above).
