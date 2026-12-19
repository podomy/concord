// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package retained holds black-box MQTT retained-message conformance
// tests.
//
// Tests drive mqtt.Dial (and mqtt Backend pairs over Dial) over
// loopback TCP against a scriptable fake broker with its own
// hand-rolled framing, including a forwarding broker with a retained
// store. Each test cites the MQTT 5 / 3.1.1 clause it pins and labels
// its assertions SPEC (protocol mandated), PIN (intentional concord
// behavior), or CUSTOM where concord adds its own semantics.
package retained
