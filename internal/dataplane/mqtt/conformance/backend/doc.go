// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package backend holds black-box tests for the Concord MQTT
// backend mapping.
//
// CUSTOM Concord mapping (non-spec): everything pinned here is a
// Concord invention layered on MQTT, not an MQTT 5 clause. That
// includes the topic map (prefix/domain/rt|rq|rr plus the sdp
// discovery leg), the 4-byte big-endian type-name envelope inside
// PUBLISH payloads, the retained JSON discovery records, the
// rq/rr service-leg split, and the ROS action exchange names.
// Tests drive the exported mqtt.Backend API (via mqtt.Dial plus
// mqtt.NewWithConn) against a scripted forwarding broker with a
// retained store, so the pins hold without a live mosquitto.
package backend
