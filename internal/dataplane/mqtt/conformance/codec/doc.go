// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package codec holds MQTT wire codec conformance tests.
//
// Tests run in package codec_test against the exported mqtt API only.
// Expected packets are hand-built byte literals from the MQTT 3.1.1
// and MQTT v5 packet formats, with length field arithmetic spelled
// out beside each vector, so a byte drift in the codec fails here
// even when a same-codec round trip would still pass.
package codec
