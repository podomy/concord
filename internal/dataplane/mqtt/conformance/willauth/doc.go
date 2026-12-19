// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package willauth holds black-box MQTT CONNECT will and credential
// conformance tests.
//
// Tests drive mqtt.Dial over loopback TCP against a scriptable fake
// broker with its own hand-rolled framing, capturing the client's
// CONNECT wire bytes independently of the concord codec. Each test
// cites the MQTT 5 / 3.1.1 clause it pins and labels its assertions
// SPEC (protocol mandated), PIN (intentional concord behavior), or
// CUSTOM where concord adds its own semantics.
package willauth
