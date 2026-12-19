// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package negative holds black-box MQTT negative conformance tests:
// malformed packets from the broker, stream truncation, and garbage.
//
// Tests drive mqtt.Dial over loopback TCP against a scriptable fake
// broker with its own hand-rolled framing that deliberately sends
// protocol-violating bytes. Each test cites the MQTT 5 / 3.1.1 clause
// it pins and labels its assertions SPEC (protocol mandated), PIN
// (intentional concord behavior, including where current recovery
// behavior diverges from a strict protocol-error disconnect), or
// CUSTOM where concord adds its own semantics.
package negative
