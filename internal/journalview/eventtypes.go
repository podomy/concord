// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/workload"
)

// Journal event types. Every type the fleet writes is named here; no
// producer or view may use a bare type string. Unknown types (a newer
// binary's events replayed on an older one) are always recordable and
// never interpretable: the journal keeps their bytes, typed views skip
// them. Validation is shape, not completeness: missing fields decode to
// zero values, so additive payload evolution never breaks old readers.
const (
	// EventTypeWorkloadSpec is a workload desired-state copy: initial
	// assignment at epoch zero, or an orphan reassignment with the epoch
	// incremented. Payload: workload.Spec.
	EventTypeWorkloadSpec = "workload.spec"
	// EventTypeWorkloadUnhealthy is a signal-action sickness edge.
	// Payload: workload.Unhealthy.
	EventTypeWorkloadUnhealthy = "workload.unhealthy"
	// EventTypeWorkloadInstancePrefix prefixes per-instance lifecycle
	// events (workload.instance.running, workload.instance.stopped).
	// Payload: workload.Instance.
	EventTypeWorkloadInstancePrefix = "workload.instance."
	// EventTypeNodeStarted marks a daemon boot. Payload: NodeStarted.
	EventTypeNodeStarted = "node.started"
	// EventTypePeerSeen, EventTypePeerUpdated, EventTypePeerLost track
	// membership edges observed from memberlist. Payload: PeerEvent.
	EventTypePeerSeen    = "peer.seen"
	EventTypePeerUpdated = "peer.updated"
	EventTypePeerLost    = "peer.lost"
	// EventTypePeerKeyPinned pins a node's first-seen Noise identity.
	// Payload: KeyPin.
	EventTypePeerKeyPinned = "peer.keypinned"
)

// NodeStarted is the payload of a node.started event.
type NodeStarted struct {
	MemberlistAddress string `json:"memberlist_address"`
}

// PeerEvent is the payload of peer membership edge events. Address and
// State stay strings so producers convert once at the edge; the catalog
// never imports peer packages back.
type PeerEvent struct {
	PeerID  uuid.UUID `json:"peer_id"`
	Address string    `json:"address"`
	State   string    `json:"state"`
}

// Known reports whether the type is a catalogued event type. The
// workload instance family matches by prefix; everything else by exact
// type.
func Known(eventType string) bool {
	switch eventType {
	case EventTypeWorkloadSpec,
		EventTypeWorkloadUnhealthy,
		EventTypeNodeStarted,
		EventTypePeerSeen,
		EventTypePeerUpdated,
		EventTypePeerLost,
		EventTypePeerKeyPinned:
		return true
	}
	return strings.HasPrefix(eventType, EventTypeWorkloadInstancePrefix)
}

// ValidateEventType rejects empty types and types carrying NUL or
// other control characters. EventsByType keys on type + NUL +
// ID, so a NUL inside a type forges prefix matches for shorter
// types (List("a") returning an "a\x00junk" event); control
// characters have no legitimate place in a type name either.
func ValidateEventType(eventType string) error {
	if eventType == "" {
		return fmt.Errorf("record event with empty type") //nolint:perfsprint // plain sentinel, no wrap target
	}
	for _, r := range eventType {
		if unicode.IsControl(r) {
			return fmt.Errorf("record event with control character in type %q", eventType)
		}
	}
	return nil
}

// ValidatePayload checks a payload against its type's shape by decoding
// into the payload struct. Unknown types always validate: recordability
// must never depend on the reader's version. Malformed JSON fails for
// every type, including unknown ones.
func ValidatePayload(eventType string, payload json.RawMessage) error {
	err := ValidateEventType(eventType)
	if err != nil {
		return err
	}
	if !json.Valid(payload) {
		return fmt.Errorf("malformed payload for %q", eventType)
	}
	target, known := payloadTarget(eventType)
	if !known {
		return nil
	}
	err = json.Unmarshal(payload, target)
	if err != nil {
		return fmt.Errorf("payload shape for %q: %w", eventType, err)
	}
	return validateDecoded(eventType, target)
}

// payloadTarget returns the decode target for a known event type.
// Unknown types report known=false so ValidatePayload passes them
// through untouched.
func payloadTarget(eventType string) (any, bool) {
	switch {
	case eventType == EventTypeWorkloadSpec:
		return &workload.Spec{}, true
	case eventType == EventTypeWorkloadUnhealthy:
		return &workload.Unhealthy{}, true
	case strings.HasPrefix(eventType, EventTypeWorkloadInstancePrefix):
		return &workload.Instance{}, true
	case eventType == EventTypeNodeStarted:
		return &NodeStarted{}, true
	case eventType == EventTypePeerSeen ||
		eventType == EventTypePeerUpdated ||
		eventType == EventTypePeerLost:
		return &PeerEvent{}, true
	case eventType == EventTypePeerKeyPinned:
		return &KeyPin{}, true
	default:
		return nil, false
	}
}

// validateDecoded enforces the semantic properties honest producers
// always satisfy, so a poison line fails loudly at write time instead
// of wedging a rebuild. Only invariants with no legitimate exception
// live here; version-skewed content still flows to the views, which
// skip what they cannot apply.
func validateDecoded(eventType string, target any) error {
	switch typed := target.(type) {
	case *KeyPin:
		if typed.NodeID == uuid.Nil {
			return fmt.Errorf("key pin names no node: %q", eventType)
		}
		if len(typed.PublicKey) != 32 {
			return fmt.Errorf("key pin must be 32 bytes, got %d: %q", len(typed.PublicKey), eventType)
		}
		if typed.Generation > MaxPinGeneration {
			return fmt.Errorf("key pin generation %d over maximum %d: %q", typed.Generation, uint64(MaxPinGeneration), eventType)
		}
	case *PeerEvent:
		if typed.PeerID == uuid.Nil {
			return fmt.Errorf("peer event names no peer: %q", eventType)
		}
	}
	return nil
}
