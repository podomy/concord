// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package negative holds negative and limits conformance tests.
//
// Scope is pure Go via public dds, rtps, and types APIs with no Docker.
// Each test asserts that invalid input is rejected with an explicit error,
// that truncated input never panics, and that drop counters advance.
package negative
