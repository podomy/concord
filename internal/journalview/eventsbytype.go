// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"bytes"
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

const bucketNameEventsByType = "eventsbytype"

// EventsByType maintains a view of journal events indexed by event type and event ID in key-value storage.
type EventsByType struct {
	kv *kvstore.KVStore
}

// EventsByTypeKey represents the lookup key for an event associated with an event type.
type EventsByTypeKey struct {
	EventType string    `json:"event_type"`
	ID        uuid.UUID `json:"id"`
}

// NewEventsByType creates a new EventsByType view backed by the given KVStore.
func NewEventsByType(kv *kvstore.KVStore) *EventsByType {
	return &EventsByType{
		kv: kv,
	}
}

// putEvent marshals an event and stores it in the bucket keyed by event Type and ID.
// Types with NUL or control characters are rejected: the key is
// type + NUL + ID, so an embedded NUL would forge prefix matches
// for shorter types in List. This validating path serves
// Apply/ApplyBatch (the record path); replay uses putEventUnchecked
// and skips invalid-type rows instead, so one poison line already
// in the journal cannot brick every rebuild.
func (e *EventsByType) putEvent(b *bolt.Bucket, event journal.Event) error {
	err := ValidateEventType(event.Type)
	if err != nil {
		return err
	}
	return e.putEventUnchecked(b, event)
}

// putEventUnchecked stores event without type validation. The
// caller must have validated event.Type (record path) or must
// have deliberately skipped invalid types (replay path).
func (e *EventsByType) putEventUnchecked(b *bolt.Bucket, event journal.Event) error {
	serializedEventType := []byte(event.Type)

	serializedID, err := event.ID.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}

	key := make([]byte, 0, len(serializedEventType)+len(serializedID))
	key = append(key, serializedEventType...)
	// a separator, while UUID is a fixed 16 byte type,
	// the string can be arbitrarily large, we need something
	// to know when it ends.
	key = append(key, 0)
	key = append(key, serializedID...)

	serializedEvent, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("serialization: %w", err)
	}

	err = b.Put(key, serializedEvent)
	if err != nil {
		return fmt.Errorf("kv put: %w", err)
	}

	return nil
}

// Apply updates the view by storing the given journal event indexed by its Type and ID.
//
//nolint:dupl // Projection methods intentionally keep bucket-specific logic local.
func (e *EventsByType) Apply(ctx context.Context, event journal.Event) error {
	err := checkContext(ctx, "context cancelled")
	if err != nil {
		return err
	}

	kv := e.kv.DB()

	err = kv.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketNameEventsByType))
		if err != nil {
			return fmt.Errorf("kv bucket creation: %w", err)
		}

		return e.putEvent(b, event)
	})
	if err != nil {
		return fmt.Errorf("kv update: %w", err)
	}

	return nil
}

// ApplyBatch applies many events in one write transaction.
func (e *EventsByType) ApplyBatch(ctx context.Context, events []journal.Event) error {
	err := checkContext(ctx, "context cancellation")
	if err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}

	err = e.kv.DB().Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketNameEventsByType))
		if err != nil {
			return fmt.Errorf("kv bucket creation: %w", err)
		}
		for _, event := range events {
			err := e.putEvent(b, event)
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

// resetBucket deletes the existing eventsbytype bucket if present and creates a fresh one.
func (e *EventsByType) resetBucket(tx *bolt.Tx) (*bolt.Bucket, error) {
	err := tx.DeleteBucket([]byte(bucketNameEventsByType))
	if err != nil && !errors.Is(err, berrors.ErrBucketNotFound) {
		return nil, fmt.Errorf("kv delete bucket: %w", err)
	}

	b, err := tx.CreateBucket([]byte(bucketNameEventsByType))
	if err != nil {
		return nil, fmt.Errorf("kv create bucket: %w", err)
	}

	return b, nil
}

// replayEvents reads events sequentially from the journal reader and puts them into the bucket.
// Rows with an invalid (empty, NUL, or control) type are skipped,
// not fatal: a pre-validation poison line in an existing journal
// must not brick rebuild forever. The view holds no logger, so the
// skip is silent here; List's exact-type filter also keeps any
// such row out of results. The record path (Apply) still rejects
// invalid types loudly.
func (e *EventsByType) replayEvents(ctx context.Context, jr journalreader.Reader, b *bolt.Bucket) error {
	for {
		event, err := readEvent(ctx, jr)
		if err != nil {
			return err
		}
		if event == nil {
			return nil
		}
		err = ValidateEventType(event.Type)
		if err != nil {
			continue
		}

		err = e.putEventUnchecked(b, *event)
		if err != nil {
			return fmt.Errorf("put event: %w", err)
		}
	}
}

// Rebuild reconstructs the EventsByType view by resetting the storage bucket and replaying all journal events.
//
//nolint:dupl // Projection methods intentionally keep rebuild flow local to each view.
func (e *EventsByType) Rebuild(ctx context.Context, jr journalreader.Reader) error {
	err := checkContext(ctx, "context cancelled")
	if err != nil {
		return err
	}

	kv := e.kv.DB()

	err = kv.Update(func(tx *bolt.Tx) error {
		b, err := e.resetBucket(tx)
		if err != nil {
			return err
		}

		return e.replayEvents(ctx, jr, b)
	})
	if err != nil {
		return fmt.Errorf("kv update: %w", err)
	}

	return nil
}

// Get retrieves a single journal event matching the specified event type and ID.
func (e *EventsByType) Get(ctx context.Context, eventType string, id uuid.UUID) (*journal.Event, error) {
	err := checkContext(ctx, "context cancellation")
	if err != nil {
		return nil, err
	}

	serializedType := []byte(eventType)
	serializedID, err := id.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("serialization: %w", err)
	}

	key := make([]byte, 0, len(serializedType)+len(serializedID))
	key = append(key, serializedType...)
	// separator for the string type, because it can be
	// arbitrarily large.
	key = append(key, 0)
	key = append(key, serializedID...)

	kv := e.kv.DB()

	var event *journal.Event
	err = kv.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketNameEventsByType))
		if b == nil {
			return nil
		}

		serializedEvent := b.Get(key)
		if serializedEvent == nil {
			return nil
		}

		var decoded journal.Event
		err = json.Unmarshal(serializedEvent, &decoded)
		if err != nil {
			return fmt.Errorf("deserialization: %w", err)
		}

		event = &decoded

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kv view: %w", err)
	}

	return event, nil
}

// listedEvent decodes one stored row for List. It reports keep
// false for rows whose stored type merely shares the requested
// prefix (defense in depth against pre-validation poison rows
// with an embedded NUL): those are not this type and must not
// leak into the result.
func listedEvent(raw []byte, eventType string) (journal.Event, bool, error) {
	var event journal.Event
	err := json.Unmarshal(raw, &event)
	if err != nil {
		return journal.Event{}, false, fmt.Errorf("deserialization: %w", err)
	}
	return event, event.Type == eventType, nil
}

// List retrieves all stored journal events of a given event type.
func (e *EventsByType) List(ctx context.Context, eventType string) ([]journal.Event, error) {
	err := checkContext(ctx, "context cancellation")
	if err != nil {
		return nil, err
	}

	serializedType := []byte(eventType)

	prefix := make([]byte, 0, len(serializedType)+1)
	prefix = append(prefix, serializedType...)
	// separator for the string type, because it can be
	// arbitrarily large.
	prefix = append(prefix, 0)

	kv := e.kv.DB()

	events := []journal.Event{}
	err = kv.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketNameEventsByType))
		if b == nil {
			return nil
		}
		collected, cerr := e.collectListed(ctx, b, prefix, eventType)
		if cerr != nil {
			return cerr
		}
		events = append(events, collected...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("kv view: %w", err)
	}

	return events, nil
}

// collectListed walks bucket b under prefix, decoding rows of
// exactly eventType. It stops at the first decode failure or
// context cancellation.
func (e *EventsByType) collectListed(ctx context.Context, b *bolt.Bucket, prefix []byte, eventType string) ([]journal.Event, error) {
	events := []journal.Event{}
	c := b.Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		cerr := ctx.Err()
		if cerr != nil {
			return nil, fmt.Errorf("list cancelled: %w", cerr)
		}
		event, keep, err := listedEvent(v, eventType)
		if err != nil {
			return nil, err
		}
		if keep {
			events = append(events, event)
		}
	}
	return events, nil
}
