// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package types

// Synthetic keyed descriptors for keyed topic testing.
//
// These test helpers ship in the production package by design for
// cross-package test use: Go test files cannot be imported across packages,
// so the cross-package keyed_test in internal/dataplane/dds uses these
// helpers and they live here instead of a _test file. They are not ROS
// standard types, they never enter the global registry, and each
// constructor returns fresh pointers so tests never share mutable tables.
//
// Shapes:
//   - Keyed flat: concord_test/msg/Keyed with uint32 seq plus string label
//     plus int32 count, where seq and count are keys.
//   - Keyed nested: concord_test/msg/KeyedNested with uint8 tag plus an inner
//     struct plus uint16 tail, where tag, tail, and the inner code leaf
//     are keys. The inner member itself is not flagged: key scope for
//     nested types comes from the nested key leaves.
func KeyedTestMembers() *MessageMembers {
	members := []MessageMember{
		NewScalarMember("seq", RosTypeUint32, 0),
		NewStringMember("label", RosTypeString, 0, 4),
		NewScalarMember("count", RosTypeInt32, 8),
	}
	members[0].IsKey = true
	members[2].IsKey = true
	return NewMessageMembers("concord_test", "Keyed", 16, members, keyedTestInit, keyedTestFini)
}

// KeyedTestInnerMembers returns the nested leaf table for KeyedNested.
//
// The int16 code field is the only key. The table is attached directly to
// the outer nested member, so no registry lookup is needed.
func KeyedTestInnerMembers() *MessageMembers {
	members := []MessageMember{
		NewScalarMember("code", RosTypeInt16, 0),
		NewScalarMember("value", RosTypeInt32, 4),
	}
	members[0].IsKey = true
	return NewMessageMembers("concord_test", "KeyedInner", 8, members, keyedTestInit, keyedTestFini)
}

// KeyedTestNestedMembers returns the outer table for the nested key shape.
//
// Tag and tail are scalar keys. The inner member carries the nested table
// by pointer and stays unflagged, proving leaf scoped key collection.
func KeyedTestNestedMembers() *MessageMembers {
	inner := NewNestedMember("inner", 4, "Inner", "concord_test", "KeyedInner")
	inner.Members = KeyedTestInnerMembers()
	members := []MessageMember{
		NewScalarMember("tag", RosTypeUint8, 0),
		inner,
		NewScalarMember("tail", RosTypeUint16, 8),
	}
	members[0].IsKey = true
	members[2].IsKey = true
	return NewMessageMembers("concord_test", "KeyedNested", 12, members, keyedTestInit, keyedTestFini)
}

// keyedTestInit is the no-op init for synthetic keyed descriptors.
func keyedTestInit(_ any, _ MessageInit) error {
	return nil
}

// keyedTestFini is the no-op fini for synthetic keyed descriptors.
func keyedTestFini(_ any) error {
	return nil
}
