// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/kvstore"
)

// Invariants.
// 1. Only peer.keypinned events affect this view.
// 2. One pin per node ID: the highest generation wins, so rotation
//    supersedes every older pin regardless of arrival order.
// 3. Same generation keeps the existing pin: first-in-replay wins. A second
//    distinct key at one generation only arises under CA misuse; it heals on
//    the next generation bump, which supersedes both.
// 4. Rebuild replays the journal in order and converges with live Apply.
// 5. Live Apply rejects malformed peer.keypinned payloads. Replay instead
//    skips shape-invalid pins (no node, short key, over-max generation):
//    pre-validation journal lines must not wedge startup, while IO and
//    deserialize failures still fail the rebuild.

const bucketNamePinnedKeys = "pinnedkeys"

// KeyPin is one pinned Noise identity: the peer's node ID, static public key,
// and the rotation generation the key was seen at.
type KeyPin struct {
	NodeID     uuid.UUID `json:"node_id"`
	PublicKey  []byte    `json:"public_key"`
	Generation uint64    `json:"generation"`
}

// PinnedKeys maintains first-seen Noise identities keyed by node ID.
type PinnedKeys struct {
	kvStore *kvstore.KVStore
}

// NewPinnedKeys creates a new PinnedKeys view backed by the given KVStore.
func NewPinnedKeys(kv *kvstore.KVStore) *PinnedKeys {
	return &PinnedKeys{
		kvStore: kv,
	}
}

// MaxPinGeneration bounds accepted pin generations far past any
// real rotation count. A forged pin at an astronomical generation
// would otherwise stick forever (nothing can supersede it), so
// absurd generations are rejected like other invalid pins.
const MaxPinGeneration = 1 << 20

// errInvalidPin marks a shape-invalid pin: no node, a key that is not
// 32 bytes, or a generation over MaxPinGeneration. Live Apply surfaces
// it as an error; replayEvents skips it so a pre-validation journal line
// cannot wedge Rebuild (and with it startup). IO and deserialize
// failures never wrap this sentinel and still fail both paths.
var errInvalidPin = errors.New("invalid key pin")

// putPin stores pin unless a pin at an equal or higher generation is already
// stored for the node. An invalid pin fails instead of skipping silently:
// a silent skip would let a caller believe an unstored pin stuck, which
// re-admits every later handshake on the first-seen path.
func (v *PinnedKeys) putPin(b *bolt.Bucket, pin KeyPin) error {
	if pin.NodeID == uuid.Nil {
		return fmt.Errorf("key pin names no node: %w", errInvalidPin)
	}
	if len(pin.PublicKey) != 32 {
		return fmt.Errorf("key pin must be 32 bytes, got %d: %w", len(pin.PublicKey), errInvalidPin)
	}
	if pin.Generation > MaxPinGeneration {
		return fmt.Errorf("key pin generation %d over maximum %d: %w", pin.Generation, uint64(MaxPinGeneration), errInvalidPin)
	}

	key, err := pin.NodeID.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}

	stored := b.Get(key)
	if stored != nil {
		var existing KeyPin
		err := json.Unmarshal(stored, &existing)
		if err != nil {
			return fmt.Errorf("deserialization: %w", err)
		}
		if existing.Generation >= pin.Generation {
			return nil
		}
	}

	serialized, err := json.Marshal(pin)
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}

	err = b.Put(key, serialized)
	if err != nil {
		return fmt.Errorf("kv put: %w", err)
	}

	return nil
}

// Apply records the pin carried by a peer.keypinned event, ignoring every
// other event type.
func (v *PinnedKeys) Apply(ctx context.Context, event journal.Event) error {
	err := checkContext(ctx, "context cancelled")
	if err != nil {
		return err
	}

	if event.Type != EventTypePeerKeyPinned {
		return nil
	}

	var pin KeyPin
	err = json.Unmarshal(event.Payload, &pin)
	if err != nil {
		return fmt.Errorf("json unmarshal: %w", err)
	}

	err = v.kvStore.DB().Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketNamePinnedKeys))
		if err != nil {
			return fmt.Errorf("kv bucket creation: %w", err)
		}

		return v.putPin(b, pin)
	})
	if err != nil {
		return fmt.Errorf("kv update: %w", err)
	}

	return nil
}

// ApplyBatch records every pin in events in one write transaction.
func (v *PinnedKeys) ApplyBatch(ctx context.Context, events []journal.Event) error {
	err := checkContext(ctx, "context cancelled")
	if err != nil {
		return err
	}
	var pins []KeyPin
	for _, event := range events {
		if event.Type != EventTypePeerKeyPinned {
			continue
		}
		var pin KeyPin
		err = json.Unmarshal(event.Payload, &pin)
		if err != nil {
			return fmt.Errorf("json unmarshal: %w", err)
		}
		pins = append(pins, pin)
	}
	if len(pins) == 0 {
		return nil
	}
	err = v.kvStore.DB().Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketNamePinnedKeys))
		if err != nil {
			return fmt.Errorf("kv bucket creation: %w", err)
		}
		for _, pin := range pins {
			err := v.putPin(b, pin)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("kv update: %w", err)
	}
	return nil
}

// resetBucket deletes the existing pinnedkeys bucket if present and creates a
// fresh one.
func (v *PinnedKeys) resetBucket(tx *bolt.Tx) (*bolt.Bucket, error) {
	err := tx.DeleteBucket([]byte(bucketNamePinnedKeys))
	if err != nil && !errors.Is(err, berrors.ErrBucketNotFound) {
		return nil, fmt.Errorf("kv delete bucket: %w", err)
	}

	b, err := tx.CreateBucket([]byte(bucketNamePinnedKeys))
	if err != nil {
		return nil, fmt.Errorf("kv create bucket: %w", err)
	}

	return b, nil
}

// Rebuild reconstructs the PinnedKeys view by resetting the storage bucket
// and replaying all peer.keypinned journal events in order.
func (v *PinnedKeys) Rebuild(ctx context.Context, jr journalreader.Reader) error {
	err := checkContext(ctx, "context cancelled")
	if err != nil {
		return err
	}

	err = v.kvStore.DB().Update(func(tx *bolt.Tx) error {
		b, err := v.resetBucket(tx)
		if err != nil {
			return err
		}

		return v.replayEvents(ctx, jr, b)
	})
	if err != nil {
		return fmt.Errorf("kv update: %w", err)
	}

	return nil
}

// replayEvents reads pin events sequentially from the journal reader and
// folds them into the bucket under the view invariants. Shape-invalid pins
// (errInvalidPin) are skipped: they predate live payload validation and
// must not wedge Rebuild. IO and deserialize failures still abort replay.
func (v *PinnedKeys) replayEvents(ctx context.Context, jr journalreader.Reader, b *bolt.Bucket) error {
	for {
		event, err := readEvent(ctx, jr)
		if err != nil {
			return err
		}
		if event == nil {
			return nil
		}

		if event.Type != EventTypePeerKeyPinned {
			continue
		}

		var pin KeyPin
		err = json.Unmarshal(event.Payload, &pin)
		if err != nil {
			return fmt.Errorf("json unmarshal: %w", err)
		}

		err = v.putPin(b, pin)
		if err != nil {
			if errors.Is(err, errInvalidPin) {
				continue
			}
			return fmt.Errorf("put pin: %w", err)
		}
	}
}

// Get returns the pin stored for a node ID, or nil when nothing is pinned.
func (v *PinnedKeys) Get(ctx context.Context, id uuid.UUID) (*KeyPin, error) {
	err := checkContext(ctx, "context cancellation")
	if err != nil {
		return nil, err
	}

	key, err := id.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("serialization: %w", err)
	}

	var pin *KeyPin
	err = v.kvStore.DB().View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketNamePinnedKeys))
		if b == nil {
			return nil
		}

		stored := b.Get(key)
		if stored == nil {
			return nil
		}

		var decoded KeyPin
		err := json.Unmarshal(stored, &decoded)
		if err != nil {
			return fmt.Errorf("deserialization: %w", err)
		}

		pin = &decoded

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kv view: %w", err)
	}

	return pin, nil
}

// RecordKeyPin appends a peer.keypinned event and applies it to views.
func RecordKeyPin(ctx context.Context, j journal.Journal, views []View, selfID uuid.UUID, pin KeyPin) error {
	payload, err := json.Marshal(pin)
	if err != nil {
		return fmt.Errorf("marshal key pin: %w", err)
	}

	// Pins are local trust, not data to hint: RecordEventSilent keeps a
	// handshake pin from waking a full mesh pull for every peer.
	event := journal.NewEvent(selfID, EventTypePeerKeyPinned, payload)
	err = RecordEventSilent(ctx, j, views, event)
	if err != nil {
		return fmt.Errorf("record key pin: %w", err)
	}

	return nil
}
