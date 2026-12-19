// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package ipc_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	sdk "github.com/podomy/concord-sdk"
	"github.com/podomy/concord/internal/geo"
	"github.com/podomy/concord/internal/ipc"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

type testHarness struct {
	server     *ipc.Server
	client     sdk.Client
	socketPath string
	kv         *kvstore.KVStore
	journal    *journal.JSONL
	workloads  *journalview.Workloads
	sampler    *node.Sampler
}

func setupTestServer(t *testing.T, peerService ...*peerdiscovery.MemberService) *testHarness {
	t.Helper()

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "concord.sock")
	dbPath := filepath.Join(tempDir, "test.db")
	journalPath := filepath.Join(tempDir, "journal.jsonl")

	kv, err := kvstore.OpenDBPath(dbPath)
	if err != nil {
		t.Fatalf("open kv store: %v", err)
	}

	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}

	workloads := journalview.NewWorkloads(kv)
	views := []journalview.View{workloads}

	nodeID := uuid.New()
	sampler := node.NewSampler()
	var peers *peerdiscovery.MemberService
	if len(peerService) > 0 {
		peers = peerService[0]
	}
	server := ipc.NewServer(nodeID, j, views, workloads, peers, logs.NewNop(), sampler)

	ctx, cancel := context.WithCancel(context.Background())

	err = server.Start(ctx, socketPath)
	if err != nil {
		t.Fatalf("start ipc server: %v", err)
	}

	client, err := sdk.Dial(socketPath)
	if err != nil {
		t.Fatalf("dial ipc server: %v", err)
	}

	t.Cleanup(func() {
		cancel()
		if err := client.Close(); err != nil {
			t.Logf("cleanup client close error: %v", err)
		}
		if err := server.Shutdown(context.Background()); err != nil {
			t.Logf("cleanup server shutdown error: %v", err)
		}
		if err := j.Close(); err != nil {
			t.Logf("cleanup journal close error: %v", err)
		}
		if err := kv.Close(); err != nil {
			t.Logf("cleanup kv close error: %v", err)
		}
	})

	return &testHarness{
		server:     server,
		client:     client,
		socketPath: socketPath,
		kv:         kv,
		journal:    j,
		workloads:  workloads,
		sampler:    sampler,
	}
}

func mustBuild(t *testing.T, b *sdk.Builder) sdk.Workload {
	t.Helper()
	w, err := b.Build()
	if err != nil {
		t.Fatalf("build workload: %v", err)
	}
	return w
}

func mustSubmit(t *testing.T, client sdk.Client, ctx context.Context, w sdk.Workload) uuid.UUID {
	t.Helper()
	id, err := client.Submit(ctx, w)
	if err != nil {
		t.Fatalf("submit workload: %v", err)
	}
	return id
}

func TestIPCSubmitAndGet(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().
		Image("docker.io/library/nginx:alpine").
		Port(8080, 80).
		Env("PORT", "80").
		Restart(sdk.RestartAlways).
		HealthCheck("/healthz", sdk.HealthActionRestart))

	id := mustSubmit(t, h.client, ctx, w)

	got, err := h.client.Get(ctx, id)
	if err != nil {
		t.Fatalf("get workload: %v", err)
	}

	if id != got.ID {
		t.Fatalf("workload ID mismatch: want %s got %s", id, got.ID)
	}
}

func TestIPCStats(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "concord"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", dir)

	h := setupTestServer(t)
	ctx := context.Background()

	id := uuid.New()
	t0 := time.Now()
	h.sampler.SampleWorkload(id, 250_000_000, 256*1024*1024, 1024*1024*1024, t0)
	h.sampler.CaptureTrend()
	h.sampler.SampleWorkload(id, 750_000_000, 256*1024*1024, 1024*1024*1024, t0.Add(2*time.Second))
	h.sampler.CaptureTrend()
	if _, err := h.sampler.SampleHost(); err != nil {
		t.Fatal(err)
	}

	got, err := h.client.Stats(ctx, id)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if got.MemPercent != 25 || got.MemUsageMB != 256 {
		t.Fatalf("stats = %+v", got)
	}
	if got.AvgCPUPercent != 12 || got.AvgMemPercent != 25 {
		t.Fatalf("trend = %d/%d", got.AvgCPUPercent, got.AvgMemPercent)
	}
	if got.MemLimitMB != 0 {
		t.Fatalf("limit without spec = %d, want 0", got.MemLimitMB)
	}
	if got.Node.MemPercent > 100 || got.Node.DiskPercent > 100 {
		t.Fatalf("node = %+v", got.Node)
	}
}

func TestIPCStatsMemLimit(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().Image("app:latest").MemoryMB(1024))
	specID := mustSubmit(t, h.client, ctx, w)
	h.sampler.SampleWorkload(specID, 0, 0, 0, time.Now())
	specStats, err := h.client.Stats(ctx, specID)
	if err != nil {
		t.Fatalf("stats with spec: %v", err)
	}
	if specStats.MemLimitMB != 1024 {
		t.Fatalf("limit = %d, want 1024", specStats.MemLimitMB)
	}

	if _, err := h.client.Stats(ctx, uuid.New()); !errors.Is(err, sdk.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestIPCMetrics(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	id := uuid.New()
	h.sampler.SampleWorkload(id, 0, 128*1024*1024, 0, time.Now())

	body, err := h.client.Metrics(ctx)
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	for _, want := range []string{
		"# HELP concord_node_cpu_percent",
		"# TYPE concord_node_cpu_percent gauge",
		"concord_node_disk_percent",
		"concord_node_latitude",
		`concord_workload_cpu_percent{id="` + id.String() + `"}`,
		"concord_workload_mem_usage_mb",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
}

func TestIPCTrail(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	h.sampler.RecordPosition(geo.Point{Lat: 47.6, Lon: 8.9})
	h.sampler.RecordPosition(geo.Point{Lat: 47.61, Lon: 8.91})

	trail, err := h.client.Trail(ctx)
	if err != nil {
		t.Fatalf("trail: %v", err)
	}
	if len(trail) != 2 {
		t.Fatalf("len = %d, want 2", len(trail))
	}
	if trail[0].Lat != 47.6 || trail[1].Lat != 47.61 {
		t.Fatalf("trail = %+v", trail)
	}
	if trail[0].At.IsZero() || trail[1].At.Before(trail[0].At) {
		t.Fatalf("trail not time-ordered: %+v", trail)
	}
}

// A live fix lands in gossip and the trail together through the single
// write path; out-of-planet fixes are a 400 and apply nothing.
func TestIPCSetPosition(t *testing.T) {
	h, peerService := setupPositionedServer(t)
	ctx := context.Background()

	if err := h.client.SetPosition(ctx, 47.6, 8.9); err != nil {
		t.Fatalf("set position: %v", err)
	}

	assertPositionedTrail(t, ctx, h.client, 1)
	assertPositionedGossip(t, peerService)
	assertPositionedPersisted(t)

	if err := h.client.SetPosition(ctx, 91, 0); err == nil {
		t.Fatal("expected error for out-of-planet fix")
	}
	assertPositionedTrail(t, ctx, h.client, 1)
}

// Captured workload output serves oldest-first with tail support; a
// workload with no ring reports not found like stats.
func TestIPCWorkloadLogs(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()
	id := uuid.New()

	if _, err := h.client.Logs(ctx, id, 0); err == nil {
		t.Fatal("expected not-found for unknown workload")
	}

	out := h.sampler.LogWriter(id, node.LogStdout)
	if _, err := out.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	errOut := h.sampler.LogWriter(id, node.LogStderr)
	if _, err := errOut.Write([]byte("boom\n")); err != nil {
		t.Fatal(err)
	}

	logs, err := h.client.Logs(ctx, id, 0)
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if len(logs) != 2 || logs[0].Line != "hello" || logs[1].Stream != "stderr" {
		t.Fatalf("logs = %+v", logs)
	}

	tailed, err := h.client.Logs(ctx, id, 1)
	if err != nil {
		t.Fatalf("tailed logs: %v", err)
	}
	if len(tailed) != 1 || tailed[0].Line != "boom" {
		t.Fatalf("tailed = %+v", tailed)
	}
}

// assertPositionedTrail checks the trail holds exactly n points at the fix.
func assertPositionedTrail(t *testing.T, ctx context.Context, client sdk.Client, n int) {
	t.Helper()

	trail, err := client.Trail(ctx)
	if err != nil {
		t.Fatalf("trail: %v", err)
	}
	if len(trail) != n {
		t.Fatalf("trail = %+v", trail)
	}
	for _, p := range trail {
		if p.Lat != 47.6 || p.Lon != 8.9 {
			t.Fatalf("trail = %+v", trail)
		}
	}
}

// assertPositionedPersisted checks the fix reached config.json, so the
// next boot republishes it. Without this the persist half of the write
// path would be unverified.
func assertPositionedPersisted(t *testing.T) {
	t.Helper()

	config, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Position == nil || config.Position.Lat != 47.6 || config.Position.Lon != 8.9 {
		t.Fatalf("persisted position = %+v", config.Position)
	}
}

// assertPositionedGossip checks the member service gossips the fix.
func assertPositionedGossip(t *testing.T, peerService *peerdiscovery.MemberService) {
	t.Helper()

	members, err := peerService.Members()
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || math.Abs(members[0].Metadata.Lat-47.6) > 1e-6 || math.Abs(members[0].Metadata.Lon-8.9) > 1e-6 {
		t.Fatalf("gossip = %+v", members)
	}
}

// Without a peer service the setter is unavailable, not silently dropped.
func TestIPCSetPositionUnavailable(t *testing.T) {
	h := setupTestServer(t)
	if err := h.client.SetPosition(context.Background(), 47.6, 8.9); err == nil {
		t.Fatal("expected unavailable error")
	}
}

// setupPositionedServer starts a real member service on loopback and
// wires it into the IPC server, so position tests cover gossip and
// persistence, not just the sampler half.
func setupPositionedServer(t *testing.T) (*testHarness, *peerdiscovery.MemberService) {
	t.Helper()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	keyDir := filepath.Join(dir, "concord", "memberservice")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), bytes.Repeat([]byte{0x07}, 32), 0o600); err != nil {
		t.Fatal(err)
	}

	peerService, err := peerdiscovery.Start(logs.NewNop(), peerdiscovery.Node{
		ID:      uuid.New(),
		Address: netip.MustParseAddrPort("127.0.0.1:0"),
	}, nil, netip.Addr{}, peerdiscovery.NoiseIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := peerService.Shutdown(); err != nil {
			t.Errorf("shutdown peer service: %v", err)
		}
	})

	return setupTestServer(t, peerService), peerService
}

func TestIPCList(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	w1 := mustBuild(t, sdk.NewWorkload().Image("app1:latest").Port(80, 80))
	w2 := mustBuild(t, sdk.NewWorkload().Image("app2:latest").Port(81, 81))

	mustSubmit(t, h.client, ctx, w1)
	mustSubmit(t, h.client, ctx, w2)

	list, err := h.client.List(ctx)
	if err != nil {
		t.Fatalf("list workloads: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 workloads, got %d", len(list))
	}
}

func TestIPCStop(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().Image("app:latest").Port(80, 80))
	id := mustSubmit(t, h.client, ctx, w)

	if err := h.client.Stop(ctx, id); err != nil {
		t.Fatalf("stop workload: %v", err)
	}

	_, err := h.client.Get(ctx, id)
	if !errors.Is(err, sdk.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after stop, got %v", err)
	}
}

func TestIPCNodesEmpty(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	nodes, err := h.client.Nodes(ctx)
	if err != nil {
		t.Fatalf("query nodes: %v", err)
	}
	if len(nodes) != 0 {
		t.Fatalf("expected empty nodes, got %d", len(nodes))
	}
}

func TestIPCValidationErrors(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	invalid := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	invalid.Restart = "sometimes"
	_, err := h.client.Submit(ctx, invalid)
	if err == nil {
		t.Fatalf("expected error submitting workload with bad restart")
	}

	_, err = h.client.Get(ctx, uuid.New())
	if !errors.Is(err, sdk.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing workload, got %v", err)
	}
}

func TestIPCExplicitWorkloadID(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	customID := uuid.New()
	w := mustBuild(t, sdk.NewWorkload().
		Image("docker.io/library/alpine:latest").
		Command("/bin/sh", "-c", "echo hello"))
	w.ID = customID

	submittedID := mustSubmit(t, h.client, ctx, w)
	if submittedID != customID {
		t.Fatalf("expected submitted ID %s, got %s", customID, submittedID)
	}

	got, err := h.client.Get(ctx, customID)
	if err != nil {
		t.Fatalf("get custom ID workload: %v", err)
	}
	if got.ID != customID {
		t.Fatalf("expected got ID %s, got %s", customID, got.ID)
	}
}

func TestIPCServerDoubleStart(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)

	err := h.server.Start(context.Background(), h.socketPath)
	if err == nil {
		t.Fatalf("expected error on double start")
	}
}

func TestIPCServerGracefulShutdown(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "shutdown.sock")
	dbPath := filepath.Join(tempDir, "test.db")
	journalPath := filepath.Join(tempDir, "journal.jsonl")

	kv, err := kvstore.OpenDBPath(dbPath)
	if err != nil {
		t.Fatalf("open kv store: %v", err)
	}
	defer func() {
		if err := kv.Close(); err != nil {
			t.Logf("close kv error: %v", err)
		}
	}()

	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	defer func() {
		if err := j.Close(); err != nil {
			t.Logf("close journal error: %v", err)
		}
	}()

	workloads := journalview.NewWorkloads(kv)
	views := []journalview.View{workloads}

	server := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	if err := server.Start(ctx, socketPath); err != nil {
		t.Fatalf("start server: %v", err)
	}

	cancel()
	time.Sleep(50 * time.Millisecond)

	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown already closed server: %v", err)
	}
}

// A server shuts down cleanly and starts again on the same socket: the
// shutdown releases the listener so a restart rebinds instead of
// failing on stale state.
func TestIPCServerRestartAfterShutdown(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "restart.sock")
	dbPath := filepath.Join(tempDir, "test.db")
	journalPath := filepath.Join(tempDir, "journal.jsonl")

	kv, err := kvstore.OpenDBPath(dbPath)
	if err != nil {
		t.Fatalf("open kv store: %v", err)
	}
	t.Cleanup(func() {
		_ = kv.Close() //nolint:errcheck // best-effort test cleanup
	})
	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	t.Cleanup(func() {
		_ = j.Close() //nolint:errcheck // best-effort test cleanup
	})
	workloads := journalview.NewWorkloads(kv)
	views := []journalview.View{workloads}

	server := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)

	ctx := t.Context()
	if err := server.Start(ctx, socketPath); err != nil {
		t.Fatalf("start server: %v", err)
	}
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := server.Start(ctx, socketPath); err != nil {
		t.Fatalf("restart after shutdown: %v", err)
	}
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("second shutdown: %v", err)
	}
}

// Cancelling the first run's context after a restart must not kill the
// second run: the watcher is generation-scoped.
func TestIPCServerStaleWatcherDoesNotKillRestart(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "gen.sock")
	dbPath := filepath.Join(tempDir, "test.db")
	journalPath := filepath.Join(tempDir, "journal.jsonl")

	kv, err := kvstore.OpenDBPath(dbPath)
	if err != nil {
		t.Fatalf("open kv store: %v", err)
	}
	t.Cleanup(func() {
		_ = kv.Close() //nolint:errcheck // best-effort test cleanup
	})
	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	t.Cleanup(func() {
		_ = j.Close() //nolint:errcheck // best-effort test cleanup
	})
	workloads := journalview.NewWorkloads(kv)
	views := []journalview.View{workloads}
	server := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)

	oldCtx, cancelOld := context.WithCancel(context.Background())
	if err := server.Start(oldCtx, socketPath); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := server.Start(context.Background(), socketPath); err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer func() {
		_ = server.Shutdown(context.Background()) //nolint:errcheck // best-effort test cleanup
	}()

	cancelOld()

	// Poll for liveness until the deadline: a stale watcher that fires
	// late kills the restarted server inside this window, and the next
	// poll fails instead of passing on one lucky early check.
	deadline := time.Now().Add(time.Second)
	for {
		client, err := sdk.Dial(socketPath)
		if err != nil {
			t.Fatalf("dial after stale cancel (server was killed): %v", err)
		}
		_, err = client.List(context.Background())
		closeErr := client.Close()
		if closeErr != nil {
			t.Fatalf("close probe client: %v", closeErr)
		}
		if err != nil {
			t.Fatalf("list after stale cancel: %v", err)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Start must not unlink a live server's socket: a second server on the
// same path fails, and the first keeps serving. A stale socket file with
// no listener is removed and rebound.
func TestIPCServerStartRefusesLiveSocketAndRebindsStale(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "live.sock")
	dbPath := filepath.Join(tempDir, "test.db")
	journalPath := filepath.Join(tempDir, "journal.jsonl")

	kv, err := kvstore.OpenDBPath(dbPath)
	if err != nil {
		t.Fatalf("open kv store: %v", err)
	}
	t.Cleanup(func() {
		_ = kv.Close() //nolint:errcheck // best-effort test cleanup
	})
	j, err := journal.OpenJSONLPath(journalPath)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	t.Cleanup(func() {
		_ = j.Close() //nolint:errcheck // best-effort test cleanup
	})
	workloads := journalview.NewWorkloads(kv)
	views := []journalview.View{workloads}

	first := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)
	if err := first.Start(context.Background(), socketPath); err != nil {
		t.Fatalf("first start: %v", err)
	}
	defer func() {
		_ = first.Shutdown(context.Background()) //nolint:errcheck // best-effort test cleanup
	}()

	second := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)
	err = second.Start(context.Background(), socketPath)
	if !errors.Is(err, ipc.ErrAlreadyRunning) {
		t.Fatalf("second start on live socket = %v, want ErrAlreadyRunning", err)
	}

	// The first server still owns the socket and serves.
	client, err := sdk.Dial(socketPath)
	if err != nil {
		t.Fatalf("dial first server after rejected steal: %v", err)
	}
	defer func() {
		_ = client.Close() //nolint:errcheck // best-effort test cleanup
	}()
	if _, err := client.List(context.Background()); err != nil {
		t.Fatalf("list from first server: %v", err)
	}

	// Shutdown unlinks; a fresh listener that dies leaves a stale file,
	// which the next Start removes and rebinds.
	if err := first.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown first: %v", err)
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatalf("plant stale listener: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close stale listener: %v", err)
	}
	third := ipc.NewServer(uuid.New(), j, views, workloads, nil, logs.NewNop(), nil)
	if err := third.Start(context.Background(), socketPath); err != nil {
		t.Fatalf("start over stale socket: %v", err)
	}
	defer func() {
		_ = third.Shutdown(context.Background()) //nolint:errcheck // best-effort test cleanup
	}()
}

// A Start on a cancelled context fails with the context error and
// leaves the live server's socket file and listener untouched: the
// probe proved nothing, so nothing may be unlinked.
func TestIPCServerStartCancelledCtxPreservesLiveSocket(t *testing.T) {
	h := setupTestServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	second := ipc.NewServer(uuid.New(), h.journal, nil, h.workloads, nil, logs.NewNop(), nil)
	err := second.Start(ctx, h.socketPath)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("start with cancelled ctx = %v, want context.Canceled", err)
	}

	_, err = os.Stat(h.socketPath)
	if err != nil {
		t.Fatalf("live socket file gone after cancelled start: %v", err)
	}
	if _, err := h.client.List(context.Background()); err != nil {
		t.Fatalf("first server no longer serving after cancelled start: %v", err)
	}
}

// A resubmission closing a dependency loop is rejected: cycles would
// stall every member of the loop forever.
func TestIPCSubmitRejectsDependencyCycle(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	a := uuid.New()
	b := uuid.New()
	wa := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	wa.ID = a
	mustSubmit(t, h.client, ctx, wa)
	wb := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	wb.ID = b
	wb.DependsOn = []uuid.UUID{a}
	mustSubmit(t, h.client, ctx, wb)

	loop := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	loop.ID = a
	loop.DependsOn = []uuid.UUID{b}
	if _, err := h.client.Submit(ctx, loop); err == nil {
		t.Fatal("expected cycle rejection")
	}
}

// Unknown QoS classes are rejected at submit, never scheduled by
// surprise.
func TestIPCSubmitRejectsUnknownQoS(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	w.QoS = "ultra"
	if _, err := h.client.Submit(ctx, w); err == nil {
		t.Fatal("expected QoS rejection")
	}
}

// Invalid specs are rejected with a typed validation error that
// preserves the server message: restart, memory, health, and ports are
// all checked server-side, never trusted from the client.
func TestIPCSubmitRejectsInvalidSpecs(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	build := func() sdk.Workload {
		return mustBuild(t, sdk.NewWorkload().Image("app:latest"))
	}
	cases := []struct {
		name   string
		mutate func(*sdk.Workload)
	}{
		{"restart", func(w *sdk.Workload) { w.Restart = "sometimes" }},
		{"negative memory", func(w *sdk.Workload) { w.Resources.MemoryMB = -5 }},
		{"health action", func(w *sdk.Workload) { w.HealthAction = 42 }},
		{"health probe", func(w *sdk.Workload) { w.HealthProbe = "smoke-signals" }},
		{"exec without command", func(w *sdk.Workload) { w.HealthProbe = sdk.HealthProbeExec }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := build()
			tc.mutate(&w)
			_, err := h.client.Submit(ctx, w)
			if err == nil {
				t.Fatal("expected validation rejection")
			}
			if !errors.Is(err, sdk.ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

// postRawJSON sends one hand-written request over the Unix socket and
// reports the status code with its body. Raw HTTP is the contract too:
// strict decoding applies to hand-written bodies exactly as to SDK ones.
func postRawJSON(t *testing.T, h *testHarness, method, target, body string) (int, string) {
	t.Helper()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", h.socketPath)
			if err != nil {
				t.Fatalf("dial unix socket: %v", err)
			}
			return conn, nil
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), method, "http://unix"+target, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort test cleanup
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, string(raw)
}

// Unknown JSON fields are rejected: both ends ship from this repo, so
// an unknown field is a version mismatch worth failing loudly.
func TestIPCSubmitRejectsUnknownFields(t *testing.T) {
	h := setupTestServer(t)

	status, body := postRawJSON(t, h, http.MethodPost, "/v1/workloads", `{"image":"app:latest","bogus_field":1}`)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body %s", status, body)
	}
	status, body = postRawJSON(t, h, http.MethodPut, "/v1/workloads/"+uuid.New().String()+"/image", `{"image":"app:v2","bogus_field":1}`)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body %s", status, body)
	}
}

// Blank images are accepted: the image is a label only, so the stored
// spec keeps an empty label and no fetch happens.
func TestIPCSubmitAcceptsBlankImage(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	status, body := postRawJSON(t, h, http.MethodPost, "/v1/workloads", `{"image":"   "}`)
	if status != http.StatusCreated {
		t.Fatalf("status = %d, want 201, body %s", status, body)
	}

	list, err := h.client.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 workload, got %d", len(list))
	}
	if list[0].Image != "" {
		t.Fatalf("stored image = %q, want empty", list[0].Image)
	}
}

// Non-numeric and negative tail values are a 400, never a silent
// return-everything.
func TestIPCLogsRejectsBadTail(t *testing.T) {
	h := setupTestServer(t)
	id := uuid.New()

	out := h.sampler.LogWriter(id, node.LogStdout)
	if _, err := out.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}

	target := "/v1/workloads/" + id.String() + "/logs"
	for _, query := range []string{"?tail=abc", "?tail=-1", "?tail=1.5"} {
		status, body := postRawJSON(t, h, http.MethodGet, target+query, "")
		if status != http.StatusBadRequest {
			t.Fatalf("tail %q: status = %d, want 400, body %s", query, status, body)
		}
	}
}

// Bumping the image keeps ID and assignment, moves the epoch, and
// leaves every other field alone. Stopped and unknown workloads 404;
// empty images 400.
func TestIPCUpdateImage(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().Image("app:v1"))
	id, err := h.client.Submit(ctx, w)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}

	updated := updateImageAndGet(t, h.client, ctx, id, "app:v2")
	if updated.Image != "app:v2" || updated.ID != id {
		t.Fatalf("updated = %+v", updated)
	}

	stored, err := h.client.Get(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.Image != "app:v2" {
		t.Fatalf("stored image = %q", stored.Image)
	}

	if err := h.client.UpdateImage(ctx, id, ""); err == nil {
		t.Fatal("expected error for empty image")
	}
	if err := h.client.UpdateImage(ctx, uuid.New(), "app:v2"); err == nil {
		t.Fatal("expected not-found for unknown workload")
	}

	stopped, err := h.client.Submit(ctx, mustBuild(t, sdk.NewWorkload().Image("app:v1")))
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if err := h.client.Stop(ctx, stopped); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := h.client.UpdateImage(ctx, stopped, "app:v2"); err == nil {
		t.Fatal("expected not-found for stopped workload")
	}
}

func updateImageAndGet(t *testing.T, client sdk.Client, ctx context.Context, id uuid.UUID, image string) *sdk.Workload {
	t.Helper()
	if err := client.UpdateImage(ctx, id, image); err != nil {
		t.Fatalf("update image: %v", err)
	}
	got, err := client.Get(ctx, id)
	if err != nil {
		t.Fatalf("get workload: %v", err)
	}
	return got
}

// File pointers validate at submit: escaping paths and malformed
// digests are 400s, never journal lines.
func TestIPCSubmitRejectsBadFiles(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	for _, files := range [][]sdk.FileRef{
		{{Path: "relative.yaml", Digest: "sha256:" + strings.Repeat("a", 64)}},
		{{Path: "/etc/../escape", Digest: "sha256:" + strings.Repeat("a", 64)}},
		{{Path: "/ok", Digest: "md5:abc"}},
		{{Path: "/ok", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o7777}},
	} {
		w := mustBuild(t, sdk.NewWorkload().Image("app:latest"))
		w.Files = files
		if _, err := h.client.Submit(ctx, w); err == nil {
			t.Fatalf("expected rejection for %+v", files)
		}
	}
}

// Submitting twice with one ID conflicts: the second submit answers 409
// instead of silently superseding the stored spec.
func TestIPCSubmitDuplicateIDConflicts(t *testing.T) {
	t.Parallel()

	h := setupTestServer(t)
	ctx := context.Background()

	customID := uuid.New()
	w := mustBuild(t, sdk.NewWorkload().Image("app:v1"))
	w.ID = customID
	if _, err := h.client.Submit(ctx, w); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	w2 := mustBuild(t, sdk.NewWorkload().Image("app:v2"))
	w2.ID = customID
	if _, err := h.client.Submit(ctx, w2); err == nil {
		t.Fatal("expected conflict for duplicate workload id")
	}
}

// Deleting bumps the tombstone epoch so the removal outranks a
// concurrent same-epoch update, and the ID stays reserved afterwards.
func TestIPCDeleteBumpsEpochAndReservesID(t *testing.T) {
	h := setupTestServer(t)
	ctx := context.Background()

	w := mustBuild(t, sdk.NewWorkload().Image("app:v1"))
	id, err := h.client.Submit(ctx, w)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if err := h.client.Stop(ctx, id); err != nil {
		t.Fatalf("stop: %v", err)
	}
	stored, err := h.workloads.Get(ctx, id)
	if err != nil {
		t.Fatalf("view get: %v", err)
	}
	if stored == nil || !stored.Removed {
		t.Fatalf("stored = %+v, want removed tombstone", stored)
	}
	if stored.AssignmentEpoch != 1 {
		t.Fatalf("tombstone epoch = %d, want 1", stored.AssignmentEpoch)
	}
	w2 := mustBuild(t, sdk.NewWorkload().Image("app:v2"))
	w2.ID = id
	if _, err := h.client.Submit(ctx, w2); err == nil {
		t.Fatal("expected conflict for tombstoned workload id")
	}
}
