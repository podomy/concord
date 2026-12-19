// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package session holds black-box MQTT session conformance tests.
//
// Tests drive mqtt.Dial over loopback TCP against a scriptable fake
// broker with its own hand-rolled framing, so the wire bytes are
// pinned independently of the concord encoders where the spec byte
// shape is the point. Each test cites the MQTT 5 clause it pins.
package session
