// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package tls holds black-box MQTTS conformance tests.
//
// Tests drive mqtt.Dial with tls:// URLs against a scripted TLS
// listener on loopback. Certificates are generated in-test with
// crypto/x509: a test CA signs the broker (and, for mutual TLS, the
// client) leaf, so no certificate material is committed. Each test
// cites the MQTT 5 security clause it pins or the Concord TLS policy
// it pins as current behavior [PIN].
package tls
