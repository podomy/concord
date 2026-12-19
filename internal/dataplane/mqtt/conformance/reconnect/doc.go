// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package reconnect holds black-box MQTT reconnect conformance tests.
//
// Tests drive mqtt.Dial over loopback TCP against a scripted broker
// that accepts successive connections, drops sockets mid-exchange,
// and captures the CONNECT, SUBSCRIBE, and PUBLISH packets the
// client sends on the redial. Framing is hand-rolled in the test so
// wire bytes stay independent of the concord codec. Each test cites
// the MQTT 5 clause it pins, or marks the behavior [PIN] where the
// clause leaves the choice to the client (clean start) or where the
// gating is a Concord resume design (waitResume).
package reconnect
