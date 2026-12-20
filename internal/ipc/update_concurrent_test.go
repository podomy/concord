// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package ipc_test

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	sdk "github.com/podomy/concord-sdk"
)

// dialUpdateClients opens one SDK client per updater, each closed
// at test cleanup, so concurrent updates never share a client.
func dialUpdateClients(t *testing.T, socketPath string, count int) []sdk.Client {
	t.Helper()
	clients := make([]sdk.Client, count)
	for i := range count {
		client, err := sdk.Dial(socketPath)
		if err != nil {
			t.Fatalf("dial updater %d: %v", i, err)
		}
		clients[i] = client
		t.Cleanup(func() {
			if err := client.Close(); err != nil {
				t.Logf("cleanup client close error: %v", err)
			}
		})
	}
	return clients
}

// runConcurrentUpdates fires one UpdateImage per client at the same
// instant (start barrier) and returns the per-client errors in
// client order.
func runConcurrentUpdates(ctx context.Context, clients []sdk.Client, id uuid.UUID, images []string) []error {
	start := make(chan struct{})
	errs := make([]error, len(images))
	var wg sync.WaitGroup
	for i, image := range images {
		wg.Add(1)
		go func(slot int, img string) {
			defer wg.Done()
			<-start
			errs[slot] = clients[slot].UpdateImage(ctx, id, img)
		}(i, image)
	}
	close(start)
	wg.Wait()
	return errs
}

// storedImageAndEpoch reads the stored spec's image and epoch from
// the workloads view (the SDK shape carries no epoch).
func storedImageAndEpoch(t *testing.T, h *testHarness, ctx context.Context, id uuid.UUID) (string, uint64) {
	t.Helper()
	stored, err := h.workloads.Get(ctx, id)
	if err != nil || stored == nil {
		t.Fatalf("view get: spec=%v err=%v", stored, err)
	}
	return stored.Image, stored.AssignmentEpoch
}

// Concurrent image updates to one workload both succeed and both
// land, serialized under submitMu: each update reads the epoch the
// previous one wrote, so the final epoch is base+2 and the stored
// image is the second update's. Without the lock both updates read
// the base epoch and write base+1, losing one bump (and its image).
func TestIPCConcurrentUpdatesBothLand(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	id := mustSubmit(t, h.client, ctx, mustBuild(t, sdk.NewWorkload().Image("app:v1")))
	_, baseEpoch := storedImageAndEpoch(t, h, ctx, id)

	images := []string{"app:v2", "app:v3"}
	clients := dialUpdateClients(t, h.socketPath, len(images))
	errs := runConcurrentUpdates(ctx, clients, id, images)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent update %d (%s): %v, want both to succeed", i, images[i], err)
		}
	}

	image, epoch := storedImageAndEpoch(t, h, ctx, id)
	if epoch != baseEpoch+2 {
		t.Fatalf("final epoch = %d, want base %d + 2 (both updates serialized)", epoch, baseEpoch)
	}
	if image != "app:v2" && image != "app:v3" {
		t.Fatalf("final image = %q, want the second serialized update's image", image)
	}
	got, err := h.client.Get(ctx, id)
	if err != nil {
		t.Fatalf("get after updates: %v", err)
	}
	if got.Image != image {
		t.Fatalf("client image = %q, want stored %q", got.Image, image)
	}
}
