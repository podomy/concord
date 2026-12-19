// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalview

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalreader"
	"github.com/podomy/concord/internal/workload"
)

func TestWorkloadsApplyAndGet(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	spec := workload.Spec{
		ID:             uuid.New(),
		Image:          "nginx:latest",
		AssignedNodeID: uuid.New(),
		HostPort:       8080,
		ContainerPort:  80,
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}

	event := journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload)

	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply event: %v", err)
	}

	got, err := view.Get(ctx, spec.ID)
	if err != nil {
		t.Fatalf("get spec: %v", err)
	}
	if got == nil {
		t.Fatalf("expected spec, got nil")
	}
	if !reflect.DeepEqual(spec, *got) {
		t.Fatalf("spec mismatch: want %#v got %#v", spec, *got)
	}
}

func TestWorkloadsIgnoreNonWorkloadEvents(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	event := journal.NewEvent(uuid.New(), "node.started", json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err != nil {
		t.Fatalf("apply non-workload event: %v", err)
	}

	specs, err := view.List(ctx)
	if err != nil {
		t.Fatalf("list specs: %v", err)
	}
	if len(specs) != 0 {
		t.Fatalf("expected 0 specs, got %d", len(specs))
	}
}

// ApplyBatch must skip non-spec events exactly like Apply and
// Rebuild: a workload.instance.* payload unmarshals into a Spec
// keyed by the instance ID and would otherwise pass Validate as a
// phantom spec that Rebuild never creates.
func TestWorkloadsApplyBatchSkipsInstanceEvents(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	specID := uuid.New()
	instanceID := uuid.New()
	spec := workload.Spec{ID: specID, Image: "app:v1"}
	instance := workload.Instance{
		State:  workload.StateRunning,
		ID:     instanceID,
		SpecID: specID,
		NodeID: uuid.New(),
		PID:    4242,
	}
	events := []journal.Event{
		journal.NewEvent(uuid.New(), EventTypeWorkloadInstancePrefix+"running", marshalPayloadOrFail(t, instance)),
		journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, marshalPayloadOrFail(t, spec)),
	}

	view := NewWorkloads(testKVStore(t))
	if err := view.ApplyBatch(ctx, events); err != nil {
		t.Fatalf("apply batch: %v", err)
	}
	specs := listWorkloadsOrFail(t, view)
	if len(specs) != 1 || specs[0].ID != specID {
		t.Fatalf("batch list = %+v, want only the spec %s", specs, specID)
	}
	if got, err := view.Get(ctx, instanceID); err != nil || got != nil {
		t.Fatalf("phantom spec for instance %s: got %+v err %v, want nil", instanceID, got, err)
	}

	// Rebuild parity: replaying the same events from a journal
	// produces the same single-spec list.
	rebuilt := NewWorkloads(testKVStore(t))
	if err := rebuilt.Rebuild(ctx, openEventsReaderOrFail(t, events)); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	rebuiltSpecs := listWorkloadsOrFail(t, rebuilt)
	if !reflect.DeepEqual(specs, rebuiltSpecs) {
		t.Fatalf("rebuilt list %+v diverges from batch list %+v", rebuiltSpecs, specs)
	}
}

// marshalPayloadOrFail marshals v as a journal payload or fails the test.
func marshalPayloadOrFail(t *testing.T, v any) []byte {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return payload
}

// listWorkloadsOrFail lists workload specs or fails the test.
func listWorkloadsOrFail(t *testing.T, view *Workloads) []workload.Spec {
	t.Helper()
	specs, err := view.List(context.Background())
	if err != nil {
		t.Fatalf("list specs: %v", err)
	}
	return specs
}

// openEventsReaderOrFail builds a journal reader over events and
// registers its close with the test cleanup.
func openEventsReaderOrFail(t *testing.T, events []journal.Event) journalreader.Reader {
	t.Helper()
	jr, err := journalreader.OpenJSONLReaderPath(writeEventsJournal(t, events))
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	t.Cleanup(func() {
		if err := jr.Close(); err != nil {
			t.Errorf("close reader: %v", err)
		}
	})
	return jr
}

func TestWorkloadsUpdateAndTombstone(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	specID := uuid.New()
	spec1 := workload.Spec{
		ID:    specID,
		Image: "redis:6",
	}
	payload1, err := json.Marshal(spec1)
	if err != nil {
		t.Fatalf("marshal spec1: %v", err)
	}
	if err := view.Apply(ctx, journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload1)); err != nil {
		t.Fatalf("apply spec1: %v", err)
	}

	spec2 := workload.Spec{
		ID:      specID,
		Image:   "redis:6",
		Removed: true,
	}
	payload2, err := json.Marshal(spec2)
	if err != nil {
		t.Fatalf("marshal spec2: %v", err)
	}
	if err := view.Apply(ctx, journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload2)); err != nil {
		t.Fatalf("apply spec2: %v", err)
	}

	got, err := view.Get(ctx, specID)
	if err != nil {
		t.Fatalf("get spec: %v", err)
	}
	if got == nil || !got.Removed {
		t.Fatalf("expected tombstoned spec with Removed=true, got %+v", got)
	}
}

func TestWorkloadsHigherEpochWins(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	specID := uuid.New()
	largeNode, err := uuid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff")
	if err != nil {
		t.Fatalf("parse large node: %v", err)
	}
	smallNode, err := uuid.Parse("00000000-0000-0000-0000-000000000000")
	if err != nil {
		t.Fatalf("parse small node: %v", err)
	}

	// Low epoch with byte-larger assignment applied first.
	low := workload.Spec{ID: specID, Image: "redis:6", AssignedNodeID: largeNode}
	applyWorkloadSpec(t, ctx, view, low)

	// High epoch with byte-smaller assignment still supersedes.
	high := workload.Spec{ID: specID, Image: "redis:6", AssignedNodeID: smallNode, AssignmentEpoch: 1}
	applyWorkloadSpec(t, ctx, view, high)

	got, err := view.Get(ctx, specID)
	if err != nil {
		t.Fatalf("get spec: %v", err)
	}
	if got == nil || got.AssignedNodeID != smallNode || got.AssignmentEpoch != 1 {
		t.Fatalf("expected high-epoch spec, got %+v", got)
	}

	// Stale low epoch never replaces the stored high epoch.
	applyWorkloadSpec(t, ctx, view, low)
	got, err = view.Get(ctx, specID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.AssignmentEpoch != 1 {
		t.Fatalf("expected stored epoch 1, got %+v", got)
	}
}

// applyWorkloadSpec marshals one spec and applies it as a workload.spec event.
func applyWorkloadSpec(t *testing.T, ctx context.Context, view *Workloads, spec workload.Spec) {
	t.Helper()
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	if err := view.Apply(ctx, journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload)); err != nil {
		t.Fatalf("apply spec: %v", err)
	}
}

func TestWorkloadsList(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	spec1 := workload.Spec{ID: uuid.New(), Image: "app:v1"}
	spec2 := workload.Spec{ID: uuid.New(), Image: "app:v2"}

	for _, spec := range []workload.Spec{spec1, spec2} {
		payload, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal spec: %v", err)
		}
		if err := view.Apply(ctx, journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload)); err != nil {
			t.Fatalf("apply spec: %v", err)
		}
	}

	specs, err := view.List(ctx)
	if err != nil {
		t.Fatalf("list specs: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 specs, got %d", len(specs))
	}

	sortSpecsByID := func(specs []workload.Spec) {
		sort.Slice(specs, func(i, j int) bool {
			return specs[i].ID.String() < specs[j].ID.String()
		})
	}
	expected := []workload.Spec{spec1, spec2}
	sortSpecsByID(expected)
	sortSpecsByID(specs)
	if !reflect.DeepEqual(expected, specs) {
		t.Fatalf("list mismatch: want %#v got %#v", expected, specs)
	}
}

func TestWorkloadsApplyMalformedPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	event := journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, []byte("invalid json"))

	if err := view.Apply(ctx, event); err == nil {
		t.Fatalf("expected error for malformed payload")
	}
}

// Specs that parse but fail validation are skipped, never stored and
// never an error: a bad synced line cannot fail the apply loop or
// displace a tombstone.
func TestWorkloadsApplySkipsInvalidSpec(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	id := uuid.New()
	tombstone := workload.Spec{ID: id, Image: "app:v1", Removed: true}
	applyWorkloadSpec(t, ctx, view, tombstone)

	invalid := workload.Spec{ID: id, Image: "app:v2", Restart: "sometimes"}
	payload, err := json.Marshal(invalid)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	if err := view.Apply(ctx, journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, payload)); err != nil {
		t.Fatalf("apply invalid spec: %v", err)
	}

	got, err := view.Get(ctx, id)
	if err != nil {
		t.Fatalf("get spec: %v", err)
	}
	if got == nil || !got.Removed || got.Image != "app:v1" {
		t.Fatalf("tombstone displaced by invalid spec: %+v", got)
	}
}

func TestWorkloadsCancelledContext(t *testing.T) {
	t.Parallel()

	ctx := cancelledContext()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	event := journal.NewEvent(uuid.New(), EventTypeWorkloadSpec, json.RawMessage(`{}`))

	if err := view.Apply(ctx, event); err == nil {
		t.Fatalf("expected apply cancellation error")
	}
	if _, err := view.Get(ctx, uuid.New()); err == nil {
		t.Fatalf("expected get cancellation error")
	}
	if _, err := view.List(ctx); err == nil {
		t.Fatalf("expected list cancellation error")
	}
}

func TestWorkloadsMissingKeyAndBucket(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kv := testKVStore(t)
	view := NewWorkloads(kv)

	got, err := view.Get(ctx, uuid.New())
	if err != nil {
		t.Fatalf("get non-existent spec: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	specs, err := view.List(ctx)
	if err != nil {
		t.Fatalf("list empty bucket: %v", err)
	}
	if len(specs) != 0 {
		t.Fatalf("expected empty list, got %d items", len(specs))
	}
}
