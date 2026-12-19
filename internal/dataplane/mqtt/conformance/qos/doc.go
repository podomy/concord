// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package qos holds black-box MQTT quality-of-service conformance
// tests.
//
// Tests drive mqtt.Dial over loopback TCP against a scriptable fake
// broker with its own hand-rolled framing. The QoS 2 sender handshake
// is scripted per wire version (v5 and 3.1.1 ack shapes differ), and
// the receiver flows pin duplicate suppression at the Conn surface.
// Each test cites the MQTT clause it pins.
package qos
