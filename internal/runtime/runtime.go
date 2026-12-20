// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/certs"
	"github.com/podomy/concord/internal/cn"
	"github.com/podomy/concord/internal/dnsserver"
	"github.com/podomy/concord/internal/geo"
	"github.com/podomy/concord/internal/ipc"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/kvstore"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
	"github.com/podomy/concord/internal/peersync"
	"github.com/podomy/concord/internal/proc"
	"github.com/podomy/concord/internal/reconciler"
	"github.com/podomy/concord/internal/registry"
	"github.com/podomy/concord/internal/transport"
	"github.com/podomy/concord/internal/workload"
)

// Run performs application startup, blocks for the process
// lifetime, and handles graceful shutdown.
func Run(ctx context.Context, logger *logs.Logger) error {
	// Load persistent identity for this node, creating one
	// if none exists.
	nodeConfig, err := initNodeConfig()
	if err != nil {
		return err
	}

	st, err := openStores()
	if err != nil {
		// error was wrapped inside open stores.
		return err
	}
	// Teardown order is loops (ctx cancel) -> DNS stop -> stores ->
	// network. Registering network teardown before stores close makes it
	// run after: defers run LIFO. DNS Stop goes explicitly after ctx.Done
	// below; it is idempotent and safe when never started.
	defer teardownNetworking(logger) //nolint:contextcheck // shutdown runs after ctx is done; teardown stays detached on purpose
	defer closeStores(logger, st)

	// Child ctx plus waitgroup own every background loop below. Loops
	// read runCtx so Run can cancel them on every exit path, and the
	// waitgroup drains them before teardown closes their stores: the
	// ordered drain runs first (latest defer), teardown after (earlier
	// defers). The plain runCancel backstop runs last and stays
	// idempotent for paths that return before the drain registers.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	var bg sync.WaitGroup
	abort := func() {
		runCancel()
		waitBackground(logger, &bg)
	}

	eventsByID, _, workloads, pinned, views, err := setupViews(
		runCtx,
		st.kv,
	)
	if err != nil {
		return fmt.Errorf("setup views: %w", err)
	}

	// Ensure all node key material: WireGuard for the overlay mesh, Noise
	// static key plus CA-signed identity for the sync transport.
	wgKey, staticKey, noiseIdentity, err := ensureNodeKeys(*nodeConfig)
	if err != nil {
		return err
	}

	stopMDNS, err := startMDNSAdvertise(
		runCtx,
		logger,
		nodeConfig,
	)
	if err != nil {
		return err
	}
	defer stopMDNS()

	peerService, err := startPeerService(
		logger,
		nodeConfig,
		nil,
		wgKey.Public,
		noiseIdentity,
	)
	if err != nil {
		return err
	}
	defer shutdownPeerService(logger, peerService)

	// The sampler is shared between the reconciler fast beat (writes),
	// the IPC position setter (fixes), and the IPC server (reads).
	sampler := node.NewSampler()

	// The track log holds every trail point durably. A log that cannot
	// open degrades to memory-only trail; the node still runs.
	track := openTrackSink(logger)
	defer closeTrackLog(logger, track)
	sampler.SetTrackLog(track)

	// Publish our persisted position for geo-scoped discovery and the
	// fleet map. Absent when the operator provisioned none. Recording it
	// also seeds anchor ordering and the trail with the known fix.
	publishPosition(nodeConfig, peerService, sampler)
	peerService.SetAnchor(nodeConfig.Anchor)

	client, err := startDNSAndSyncTransport(runCtx, logger, peerService, nodeConfig, staticKey, noiseIdentity, st, views, pinned, &bg)
	if err != nil {
		abort()
		return err
	}
	localAddr, _ := peerService.LocalAddr() //nolint:errcheck // invalid address disables announcements until the first round refreshes it
	hintCh, cleanupHints, busSources, cleanupDiscovery, err := attachDaemonBuses(runCtx, logger, nodeConfig, localAddr, &bg)
	defer cleanupHints()
	defer cleanupDiscovery()
	if err != nil {
		abort()
		return err
	}
	// Peerdiscovery is split: ObserveMemberlistPeers is
	// passive, it only polls the already-joined memberlist
	// and records peer.seen/updated/lost. runDiscoveryLoop
	// is active, it re-queries mDNS and anchors for new
	// candidates and calls Join. Without the loop a node
	// that booted alone would never discover later peers.
	// Both start only after the observer is set: ObserveMemberlistPeers
	// records through RecordEvent, so starting it earlier would
	// race the observer write.
	goBackground(&bg, func() {
		peerdiscovery.ObserveMemberlistPeers(
			runCtx,
			logger,
			nodeConfig.ID,
			peerService,
			st.journal,
			views,
		)
	})
	goBackground(&bg, func() {
		runDiscoveryLoop(runCtx, logger, peerService, nodeConfig.Anchors, sampler, busSources)
	})
	goBackground(&bg, func() {
		peersync.RunPullLoop(
			runCtx,
			logger,
			nodeConfig.ID,
			peerService,
			client,
			st.journal,
			views,
			eventsByID,
			peersync.NewCursorStore(st.kv),
			hintCh,
		)
	})
	logger.Info("peer sync pull loop started")

	// Start the workload infrastructure and network.
	ocireg, err := startWorkloadAndNetwork(
		runCtx,
		nodeConfig.ID,
		peerService,
		logger,
		st,
		workloads,
		views,
		wgKey,
		sampler,
		&bg,
	)
	if err != nil {
		abort()
		return fmt.Errorf(
			"start workload and network: %w",
			err,
		)
	}
	defer ocireg.Stop() //nolint:contextcheck // Stop owns a 5s shutdown timeout; Run ctx may already be cancelled

	// Start local IPC server for CLI and SDK access.
	ipcServer := ipc.NewServer(
		nodeConfig.ID,
		st.journal,
		views,
		workloads,
		peerService,
		logger,
		sampler,
	)
	err = ipcServer.Start(runCtx, "")
	if err != nil {
		abort()
		return fmt.Errorf("start local ipc server: %w", err)
	}
	defer shutdownIPCServer(runCtx, logger, ipcServer)

	// Record boot only after keys, peer, transport, registry, reconciler,
	// network, and IPC are all up, so a failed boot leaves no phantom
	// node.started behind for the fleet to observe.
	err = journalview.RecordNodeStarted(
		runCtx,
		logger,
		st.journal,
		views,
		nodeConfig.ID,
		nodeConfig.MemberlistAddress,
	)
	if err != nil {
		abort()
		return fmt.Errorf("record node started: %w", err)
	}

	// Ordered drain registered last so it runs first on return: cancel
	// the child ctx, wait for owned loops, then earlier teardowns run.
	defer abort()

	// Block until the OS delivers a shutdown signal.
	<-ctx.Done()
	logger.Info(
		"shutting down",
		logs.String("node_id", nodeConfig.ID.String()),
	)

	// Shutdown order: loops already observe ctx cancel, then DNS stop,
	// then stores (deferred), then network (deferred last). Stop is
	// idempotent and safe when Start never ran.
	dnsserver.Stop() //nolint:contextcheck // Stop takes no context; ctx is already done here by design
	return nil
}

// initNodeConfig loads the node config, minting an identity when none
// exists, and defaults an unset memberlist bind to 0.0.0.0:7946.
func initNodeConfig() (*node.NodeConfig, error) {
	nodeConfig, err := node.LoadOrCreateNodeConfig()
	if err != nil {
		return nil, fmt.Errorf("load node config: %w", err)
	}
	// Fallback to the standard memberlist gossip port on
	// all interfaces if no bind address is configured.
	if !nodeConfig.MemberlistAddress.IsValid() {
		nodeConfig.MemberlistAddress = netip.MustParseAddrPort(
			"0.0.0.0:7946",
		)
	}
	return nodeConfig, nil
}

// openTrackSink opens the durable trail file, or nil for memory-only
// trail when it cannot open. The node runs either way; the caller passes
// the result straight to SetTrackLog and closeTrackLog, both nil-tolerant.
func openTrackSink(logger *logs.Logger) *node.TrackLog {
	track, err := node.OpenTrackLog()
	if err != nil {
		logger.Warn("open track log; continuing memory-only", logs.Error(err))
		return nil
	}
	return track
}

// publishPosition gossips the persisted position, if any, and records it
// so anchor ordering and the trail start from the known fix. Absent
// position means LAN-only identity: the node still discovers over mDNS,
// it just never orders anchors by distance.
func publishPosition(nodeConfig *node.NodeConfig, peerService *peerdiscovery.MemberService, sampler *node.Sampler) {
	if nodeConfig.Position == nil {
		return
	}
	peerService.SetPosition(nodeConfig.Position.Lat, nodeConfig.Position.Lon)
	sampler.RecordPosition(*nodeConfig.Position)
}

// closeTrackLog releases the durable trail file, tolerating nil for the
// memory-only degraded path. Failures log and nothing else: the ring
// already holds the recent points in memory.
func closeTrackLog(logger *logs.Logger, track *node.TrackLog) {
	if track == nil {
		return
	}
	err := track.Close()
	if err != nil {
		logger.Warn("close track log", logs.Error(err))
	}
}

// teardownNetworking removes WireGuard tunnels, the cn bridge, and the
// masquerade rule, logging each failure instead of stopping at the first.
func teardownNetworking(logger *logs.Logger) {
	// Clean up wireguard tunnels.
	err := cn.TeardownAllTunnels(logger)
	if err != nil {
		logger.Warn(
			"teardown wireguard tunnels failed",
			logs.Error(err),
		)
	}
	err = cn.DeleteBridge()
	if err != nil {
		logger.Warn(
			"delete cn bridge failed",
			logs.Error(err),
		)
	}
	// Clean up the masquerade.
	err = cn.TeardownMasquerade()
	if err != nil {
		logger.Warn(
			"teardown masquerade failed",
			logs.Error(err),
		)
	}
}

// setupNetwork creates the cn bridge for nodeIndex, which also installs
// the masquerade rule for the overlay subnet.
func setupNetwork(ctx context.Context, nodeIndex int) error {
	// Create the bridge, which also sets up the masquerade rule for the
	// 10.0.0.0/16 overlay subnet. The single SetupMasquerade call inside
	// CreateBridge provably covers this path, so no second probe here.
	err := cn.CreateBridge(ctx, nodeIndex)
	if err != nil {
		return fmt.Errorf("create bridge: %w", err)
	}

	return nil
}

// bgDrainTimeout bounds the post-cancel wait for owned background loops
// on Run exit. Loops all select on the child ctx, so the bound only
// bites a stuck loop; expiry warns and proceeds with teardown rather
// than hanging shutdown forever.
const bgDrainTimeout = 10 * time.Second

// goBackground tracks one owned background loop: Add before start so a
// concurrent drain cannot miss it. bg must be non-nil.
func goBackground(bg *sync.WaitGroup, fn func()) {
	bg.Go(fn)
}

// waitBackground drains owned loops after cancel, warning past the bound
// instead of hanging shutdown on a stuck loop.
func waitBackground(logger *logs.Logger, bg *sync.WaitGroup) {
	done := make(chan struct{})
	go func() {
		bg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(bgDrainTimeout):
		logger.Warn("background loops did not drain, proceeding with teardown")
	}
}

// syncerIface is the blob sync surface runtime manages: the run loop,
// miss nudges (via reconciler.BlobEnsurer), cursor persistence, and
// the live workloads view used to prune the wanted set per tick. A
// narrow interface, not *peersync.BlobSyncer, so tests stub the syncer
// without a mesh.
type syncerIface interface {
	reconciler.BlobEnsurer
	Run(context.Context)
	AttachCursorStore(*kvstore.KVStore)
	SetLiveView(func() []workload.Spec)
}

// applyLiveView wires the workloads view built by setupViews (the
// same instance the reconciler reads) into the blob syncer, so each
// tick prunes wanted digests whose spec is tombstoned or gone
// instead of growing the wanted set forever. Call before the
// syncer's Run starts, passing the daemon-lifetime context the
// snapshot Lists run under. A nil syncer is a no-op; a nil view
// disables pruning (nil live func). A List failure yields no specs for that
// snapshot; Ensure re-registers wanted digests on the next miss.
func applyLiveView(ctx context.Context, syncer syncerIface, workloads *journalview.Workloads) {
	if syncer == nil {
		return
	}
	if workloads == nil {
		syncer.SetLiveView(nil)
		return
	}
	syncer.SetLiveView(func() []workload.Spec {
		specs, err := workloads.List(ctx)
		if err != nil {
			return nil
		}
		return specs
	})
}

// newBlobSyncer builds the production blob syncer. A var so the startup
// leak test substitutes a fake and asserts it stops on failure.
var newBlobSyncer = func(store *blob.Store, members *peerdiscovery.MemberService, logger *logs.Logger) syncerIface {
	syncer := peersync.New(store, members, logger)
	syncer.SetAuthToken(members.RegistryToken())
	return syncer
}

// startWorkloadInfrastructure starts the local blob store before the
// reconciler. Fetches must never run before the store serves; blob sync
// starts here after the registry, before the reconciler.
func startWorkloadInfrastructure(
	ctx context.Context,
	nodeID uuid.UUID,
	peerService *peerdiscovery.MemberService,
	logger *logs.Logger,
	st *stores,
	workloads *journalview.Workloads,
	views []journalview.View,
	sampler *node.Sampler,
	bg *sync.WaitGroup,
) (*registry.Registry, error) {
	// Start the OCI registry.
	ocireg, err := startOCIRegistry(
		ctx,
		nodeID,
		peerService,
		logger,
		bg,
	)
	if err != nil {
		return nil, err
	}
	logger.Info(
		"oci registry started",
		logs.Int("port", registry.Port),
	)

	// Every error return past the registry start releases the registry and stops the syncer: a failed boot must not leak the listener or
	// the sync goroutine. The sync child ctx follows the caller ctx on the success path; explicit syncCancel covers errors.
	syncCtx, syncCancel := context.WithCancel(ctx)
	failed := true
	//nolint:contextcheck // failure-path cleanup runs detached: Stop owns a 5s shutdown timeout and the caller ctx may already be cancelled
	defer func() {
		if failed {
			reconciler.SetBlobEnsurer(nil)
			syncCancel()
			ocireg.Stop()
		}
	}()

	// Start blob sync after the registry store exists. A nil member
	// service (tests) skips sync; otherwise Run stops on ctx cancel.
	// The syncer is also wired into the reconciler miss path so a
	// missing blob nudges a fetch now instead of waiting for the
	// background tick; the start still fails and retries next tick.
	if peerService != nil {
		syncer := newBlobSyncer(ocireg.Store(), peerService, logger)
		if st != nil {
			syncer.AttachCursorStore(st.kv)
		}
		applyLiveView(ctx, syncer, workloads)
		reconciler.SetBlobEnsurer(syncer)
		goBackground(bg, func() { syncer.Run(syncCtx) })
		logger.Info("blob sync started")
	}

	// Start the workload reconciler loop. Host processes need no
	// runtime construction: the launcher spawns directly.
	goBackground(bg, func() {
		reconciler.RunLoop(
			ctx,
			logger,
			nodeID,
			proc.OsLauncher{},
			st.journal,
			workloads,
			views,
			peerService,
			sampler,
		)
	})
	logger.Info("workload reconciler started")

	failed = false
	return ocireg, nil
}

// startWorkloadAndNetwork resolves the node subnet index, sets up the
// overlay network, starts workload infrastructure, and launches the
// WireGuard tunnel manager loop.
func startWorkloadAndNetwork(
	ctx context.Context,
	nodeID uuid.UUID,
	peerService *peerdiscovery.MemberService,
	logger *logs.Logger,
	st *stores,
	workloads *journalview.Workloads,
	views []journalview.View,
	wgKey cn.Key,
	sampler *node.Sampler,
	bg *sync.WaitGroup,
) (*registry.Registry, error) {
	// Network before workloads: the overlay needs the bridge and
	// masquerade before the reconciler starts host processes on its first
	// tick. Resolving the deterministic subnet index first also fails the
	// boot loudly when this node is absent from the memberlist, instead of
	// silently falling back to index 0 and overlapping another node's /24.
	// Neither bridge, masquerade, nor the tunnel manager depends on the
	// registry or reconciler, so no inversion: this order only adds a
	// precondition.
	idx, err := nodeIndex(ctx, nodeID, peerService)
	if err != nil {
		return nil, err
	}
	cn.SetNodeSubnet(idx)

	err = setupNetwork(ctx, idx)
	if err != nil {
		return nil, fmt.Errorf("setup network: %w", err)
	}

	ocireg, err := startWorkloadInfrastructure(
		ctx,
		nodeID,
		peerService,
		logger,
		st,
		workloads,
		views,
		sampler,
		bg,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"start workload infrastructure: %w",
			err,
		)
	}

	// Start WireGuard tunnel manager loop.
	goBackground(bg, func() {
		cn.RunTunnelManager(
			ctx,
			logger,
			peerService,
			nodeID,
			wgKey,
			cn.DefaultWGPort,
		)
	})

	return ocireg, nil
}

// nodeIndex returns this node's deterministic subnet index from the
// sorted memberlist, failing when the node is absent instead of
// silently sharing another node's subnet.
func nodeIndex(
	ctx context.Context,
	nodeID uuid.UUID,
	peerService *peerdiscovery.MemberService,
) (int, error) {
	err := ctx.Err()
	if err != nil {
		return 0, fmt.Errorf("node index: %w", err)
	}

	members, err := peerService.Members()
	if err != nil {
		return 0, fmt.Errorf("peerservice members: %w", err)
	}

	// Sort the members in ascending order and find ourselves through the
	// shared helper. Absence is an error, never a silent 0: two nodes on
	// subnet 10.0.0.0/24 would hand out overlapping overlay IPs. The
	// helper keeps the boot pick and the reconciler's drift check on one
	// order.
	idx, err := cn.SubnetIndexFor(members, nodeID)
	if err != nil {
		return 0, fmt.Errorf("subnet index: %w", err)
	}
	return idx, nil
}

// startTransport starts the Noise sync transport server for this node's
// parcel and returns the client peersync dials through.
func startTransport(
	ctx context.Context,
	logger *logs.Logger,
	nodeConfig node.NodeConfig,
	static transport.StaticKey,
	identity peerdiscovery.NoiseIdentity,
	verify transport.Verifier,
	kv *kvstore.KVStore,
	bg *sync.WaitGroup,
) (*transport.Client, error) {
	parcel := transport.EncodeParcel(nodeConfig.ID, identity.Generation, identity.Signature)

	offsetIndex := transport.NewOffsetIndex(kv)

	err := transport.Start(
		ctx,
		logger,
		static,
		parcel,
		verify,
		offsetIndex,
		bg,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"noise server failed to start: %w",
			err,
		)
	}

	client := transport.NewClient(
		static,
		parcel,
		verify,
	)

	logger.Info(
		"noise transport started",
		logs.String("addr", ":"+transport.Port),
	)

	return client, nil
}

// startDNSAndSyncTransport starts the DNS server, then builds the
// pinning verifier and starts the Noise transport plus sync client.
func startDNSAndSyncTransport(
	runCtx context.Context,
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
	nodeConfig *node.NodeConfig,
	static transport.StaticKey,
	identity peerdiscovery.NoiseIdentity,
	st *stores,
	views []journalview.View,
	pinned *journalview.PinnedKeys,
	bg *sync.WaitGroup,
) (*transport.Client, error) {
	err := dnsserver.Start(runCtx, peerService, logger, "")
	if err != nil {
		return nil, fmt.Errorf(
			"dns server start failed: %w",
			err,
		)
	}
	logger.Info("DNS server started")

	client, err := setupSyncTransport(runCtx, logger, *nodeConfig, static, identity, st.journal, views, pinned, st.kv, bg)
	if err != nil {
		return nil, err
	}
	return client, nil
}

// setupSyncTransport builds the pinning verifier and starts the Noise
// transport plus sync client. The serving side seeks by cursor offset
// through an index on the shared kv store.
func setupSyncTransport(
	ctx context.Context,
	logger *logs.Logger,
	nodeConfig node.NodeConfig,
	static transport.StaticKey,
	identity peerdiscovery.NoiseIdentity,
	j journal.Journal,
	views []journalview.View,
	pinned *journalview.PinnedKeys,
	kv *kvstore.KVStore,
	bg *sync.WaitGroup,
) (*transport.Client, error) {
	// First-seen pinning wraps the CA check for both handshake directions.
	// Pins persist in the journal, so restarts re-pin from replay.
	verify, err := newKeyPinner(ctx, logger, nodeConfig.ID, j, views, pinned)
	if err != nil {
		return nil, err
	}

	return startTransport(ctx, logger, nodeConfig, static, identity, verify, kv, bg)
}

// ensureNodeKeys ensures every key this node needs: the WireGuard pair for
// the overlay mesh, and the Noise static key plus its CA-signed identity for
// the sync transport.
func ensureNodeKeys(nodeConfig node.NodeConfig) (cn.Key, transport.StaticKey, peerdiscovery.NoiseIdentity, error) {
	wgKey, err := cn.EnsureWGKeys()
	if err != nil {
		return cn.Key{}, transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, fmt.Errorf("ensure wireguard keys: %w", err)
	}

	static, identity, err := prepareNoiseIdentity(nodeConfig)
	if err != nil {
		return cn.Key{}, transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, err
	}

	return wgKey, static, identity, nil
}

// prepareNoiseIdentity ensures this node's Noise static key and rotation
// generation, then signs the identity parcel the node gossips to peers.
// certs.Ensure runs first so a missing CA fails with the provisioning error.
func prepareNoiseIdentity(nodeConfig node.NodeConfig) (transport.StaticKey, peerdiscovery.NoiseIdentity, error) {
	_, err := certs.Ensure()
	if err != nil {
		return transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, fmt.Errorf("ensure certs: %w", err)
	}

	static, err := transport.EnsureStaticKey()
	if err != nil {
		return transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, fmt.Errorf("ensure noise key: %w", err)
	}

	generation, err := transport.EnsureGenerationCounter()
	if err != nil {
		return transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, fmt.Errorf("ensure noise generation: %w", err)
	}

	sig, err := certs.SignNodeKey(nodeConfig.ID, generation, static.Public)
	if err != nil {
		return transport.StaticKey{}, peerdiscovery.NoiseIdentity{}, fmt.Errorf("sign noise key: %w", err)
	}

	identity := peerdiscovery.NoiseIdentity{
		Pub:        static.Public,
		Signature:  sig,
		Generation: generation,
	}

	return static, identity, nil
}

// closeStores closes the kv store and the journal store, logging each failure.
func closeStores(logger *logs.Logger, st *stores) {
	err := st.kv.Close()
	if err != nil {
		logger.Error("close kv store", logs.Error(err))
	}
	err = st.journal.Close()
	if err != nil {
		logger.Error("close journal", logs.Error(err))
	}
}

// shutdownPeerService shuts down the memberlist peer service, logging failure.
func shutdownPeerService(
	logger *logs.Logger,
	ps *peerdiscovery.MemberService,
) {
	err := ps.Shutdown()
	if err != nil {
		logger.Error(
			"shutdown peer service",
			logs.Error(err),
		)
	}
}

// shutdownIPCServer gracefully shuts down the IPC server under a bounded
// context detached from the cancelled run context, logging failure.
func shutdownIPCServer(
	ctx context.Context,
	logger *logs.Logger,
	s *ipc.Server,
) {
	shutdownCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		3*time.Second,
	)
	defer cancel()
	err := s.Shutdown(shutdownCtx)
	if err != nil {
		logger.Warn("shutdown ipc server", logs.Error(err))
	}
}

// setupViews builds the journal materialized views over the kv store
// and rebuilds them by replaying the journal.
func setupViews(
	ctx context.Context,
	kv *kvstore.KVStore,
) (*journalview.EventsByID, *journalview.EventsByType, *journalview.Workloads, *journalview.PinnedKeys, []journalview.View, error) {
	eventsByID := journalview.NewEventsByID(kv)
	eventsByNode := journalview.NewEventsByNode(kv)
	eventsByType := journalview.NewEventsByType(kv)
	workloads := journalview.NewWorkloads(kv)
	pinned := journalview.NewPinnedKeys(kv)
	views := []journalview.View{
		eventsByID,
		eventsByNode,
		eventsByType,
		workloads,
		pinned,
	}

	err := journalview.RebuildViews(ctx, views)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf(
			"rebuild views: %w",
			err,
		)
	}

	return eventsByID, eventsByType, workloads, pinned, views, nil
}

// runDiscoveryLoop is the active discovery path. It
// periodically queries mDNS and anchors for bootstrap
// candidates that are not yet in the memberlist and
// attempts to join them. It complements
// ObserveMemberlistPeers, which only watches already-joined
// members.
func runDiscoveryLoop(
	ctx context.Context,
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
	anchors []node.AnchorEntry,
	sampler *node.Sampler,
	discoverySources []peerdiscovery.Resolver,
) {
	discoverAndJoin(ctx, logger, peerService, anchors, sampler, discoverySources)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			discoverAndJoin(ctx, logger, peerService, anchors, sampler, discoverySources)
		}
	}
}

// refreshAnchors reloads the anchor list from node config for this
// discovery round, so reprovisioned anchors take effect without a
// restart. Load failures fall back to the boot list. Load-only: a missing
// or damaged file must never mint or repair identity from a poll loop.
// Position no longer reloads here: live fixes arrive over IPC
// (SetPosition), persist to config for the next boot, and the file is
// never polled for position.
func refreshAnchors(logger *logs.Logger, fallbackAnchors []node.AnchorEntry) []node.AnchorEntry {
	config, err := node.LoadNodeConfig()
	if err != nil {
		logger.Warn("reload node config for anchors", logs.Error(err))
		return fallbackAnchors
	}
	return config.Anchors
}

// collectDiscoveryCandidates merges mDNS, anchor, and bus sources and
// dedupes the result. Each source fails independently: mDNS fails
// off-LAN by design, and anchors must work exactly there, so neither
// failure stops the other. An anchor failure aborts the round with nil
// so a bad anchor config is loud instead of silently joining a partial
// view; mDNS and bus failures only skip their source.
func collectDiscoveryCandidates(ctx context.Context, logger *logs.Logger, pos *geo.Point, liveAnchors []node.AnchorEntry, localAddress netip.AddrPort, discoverySources []peerdiscovery.Resolver) []netip.AddrPort {
	var candidates []netip.AddrPort
	mdnsResolver := peerdiscovery.MDNSResolver{
		Timeout: 5 * time.Second,
	}
	mdnsAddrs, err := mdnsResolver.Resolve(ctx)
	if err != nil {
		// Debug, not warn: mDNS fails off-LAN by design on every round,
		// and a warning that fires forever warns about nothing.
		logger.Debug(
			"mdns resolve failed",
			logs.Error(err),
		)
	} else {
		candidates = append(candidates, mdnsAddrs...)
	}
	anchorAddrs, err := peerdiscovery.AnchorResolver{Self: pos, Anchors: liveAnchors}.Resolve(ctx)
	if err != nil {
		logger.Warn(
			"anchor resolve failed",
			logs.Error(err),
		)
		return nil
	}
	candidates = append(candidates, anchorAddrs...)
	candidates = append(candidates, collectBusCandidates(ctx, logger, localAddress, discoverySources)...)
	return dedupeAddrs(candidates)
}

// joinCollected filters already-known addresses, joins the rest, and
// logs the outcome. It reports whether the round joined anything new.
func joinCollected(logger *logs.Logger, peerService *peerdiscovery.MemberService, candidates []netip.AddrPort, localAddress netip.AddrPort, members []peerdiscovery.Node) {
	candidates = filterJoinCandidates(
		candidates,
		localAddress,
		members,
	)
	if len(candidates) == 0 {
		logger.Debug("peer discovery: no new candidates")
		logMemberlist(logger, peerService)
		return
	}

	candidateStrs := make([]string, 0, len(candidates))
	for _, a := range candidates {
		candidateStrs = append(candidateStrs, a.String())
	}
	// Candidates list at debug: unjoined addresses retry every round, so
	// info here would repeat forever. The success line below stays info.
	logger.Debug(
		"peer discovery candidates",
		logs.Strings("candidates", candidateStrs),
	)
	n, err := peerService.Join(candidates)
	if err != nil {
		logger.Warn(
			"peer join failed",
			logs.Error(err),
			logs.Strings("candidates", candidateStrs),
		)
		logMemberlist(logger, peerService)
		return
	}
	if n > 0 {
		logger.Info(
			"peer join succeeded",
			logs.Int("joined", n),
			logs.Strings("candidates", candidateStrs),
		)
	}
	logMemberlist(logger, peerService)
}

// discoverAndJoin performs one discovery round: mDNS LAN candidates plus
// configured anchors ordered nearest-first plus dataplane announcements,
// filtered, and Join. Anchors reload from config every round; position
// arrives over IPC instead, so the file is never polled for it.
func discoverAndJoin(
	ctx context.Context,
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
	anchors []node.AnchorEntry,
	sampler *node.Sampler,
	discoverySources []peerdiscovery.Resolver,
) {
	// Anchor edits take effect without a restart; a boot snapshot is
	// never used past the first round's fallback.
	liveAnchors := refreshAnchors(logger, anchors)
	pos := sampler.LastPosition()
	err := peerService.Publish()
	if err != nil {
		logger.Debug("publish metadata", logs.Error(err))
	}

	localAddress, err := peerService.LocalAddr()
	if err != nil {
		logger.Warn("peer service local addr failed",
			logs.Error(err))
		return
	}

	members, err := peerService.Members()
	if err != nil {
		logger.Warn(
			"peer service members failed",
			logs.Error(err),
		)
		return
	}

	candidates := collectDiscoveryCandidates(ctx, logger, pos, liveAnchors, localAddress, discoverySources)
	if len(candidates) == 0 {
		logger.Debug("peer discovery: no candidates")
		logMemberlist(logger, peerService)
		return
	}

	joinCollected(logger, peerService, candidates, localAddress, members)
}

// logMemberlist writes the current memberlist view: id, address, state.
func logMemberlist(
	logger *logs.Logger,
	peerService *peerdiscovery.MemberService,
) {
	nodes, err := peerService.Members()
	if err != nil {
		logger.Warn(
			"peer service members failed",
			logs.Error(err),
		)
		return
	}
	strs := make([]string, 0, len(nodes))
	for _, node := range nodes {
		strs = append(
			strs,
			node.ID.String()+" "+
				node.Address.String()+" "+
				string(node.State),
		)
	}
	logger.Info(
		"memberlist content",
		logs.Strings("members", strs),
	)
}

// dedupeAddrs drops duplicate candidates from merged sources: mDNS and
// anchors overlap on LAN, and redialing the same address every round
// wastes the Join. It allocates a new slice and never mutates the input.
func dedupeAddrs(addrs []netip.AddrPort) []netip.AddrPort {
	seen := make(map[netip.AddrPort]struct{}, len(addrs))
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, addr := range addrs {
		_, ok := seen[addr]
		if ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

// filterJoinCandidates drops addresses we must not Join:
// this node's advertise address, and addresses already in
// the memberlist as alive or suspect. Failed, dead, or left
// members stay joinable so reunion can happen.
func filterJoinCandidates(
	addrs []netip.AddrPort,
	localAddress netip.AddrPort,
	members []peerdiscovery.Node,
) []netip.AddrPort {
	skip := make(map[netip.AddrPort]bool, len(members)+1)
	skip[localAddress] = true

	// Skip only alive or suspect members; dead, failed, or left members
	// stay joinable so a dead node can rejoin and heal the mesh.
	for _, m := range members {
		if m.State == peerdiscovery.NodeStateAlive ||
			m.State == peerdiscovery.NodeStateSuspect {
			skip[m.Address] = true
		}
	}

	out := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		if skip[a] {
			continue
		}
		out = append(out, a)
	}
	return out
}

// startMDNSAdvertise starts mDNS advertisement for this node and returns
// the stop function that shuts it down.
func startMDNSAdvertise(
	ctx context.Context,
	logger *logs.Logger,
	nodeConfig *node.NodeConfig,
) (func(), error) {
	mdnsServer, err := peerdiscovery.MDNSAdvertise(
		ctx,
		nodeConfig,
	)
	if err != nil {
		return nil, fmt.Errorf("mdns advertise: %w", err)
	}
	logger.Info("mDNS advertise started")
	return func() {
		err := mdnsServer.Shutdown()
		if err != nil {
			logger.Error(
				"mdns advertise shutdown",
				logs.Error(err),
			)
		}
	}, nil
}

// startOCIRegistry creates the embedded OCI registry, installs the peer
// registry token when one is present, and starts serving it.
func startOCIRegistry(
	ctx context.Context,
	nodeID uuid.UUID,
	peerService *peerdiscovery.MemberService,
	logger *logs.Logger,
	bg *sync.WaitGroup,
) (*registry.Registry, error) {
	ocireg, err := registry.New(nodeID)
	if err != nil {
		return nil, fmt.Errorf("oci registry new: %w", err)
	}
	token := peerService.RegistryToken()
	if len(token) > 0 {
		ocireg.SetAuthToken(token)
	}
	err = ocireg.Start(ctx, peerService, logger, bg)
	if err != nil {
		return nil, fmt.Errorf(
			"oci registry start: %w",
			err,
		)
	}
	return ocireg, nil
}

// startPeerService starts the memberlist peer service for this node and
// verifies its local address before returning it.
func startPeerService(
	logger *logs.Logger,
	nodeConfig *node.NodeConfig,
	join []netip.AddrPort,
	wgPublicKey string,
	identity peerdiscovery.NoiseIdentity,
) (*peerdiscovery.MemberService, error) {
	localNode := peerdiscovery.Node{
		ID: nodeConfig.ID,
		Address: netip.MustParseAddrPort(
			nodeConfig.MemberlistAddress.String(),
		),
		Metadata: peerdiscovery.NodeMetadata{
			WireGuardPublicKey: wgPublicKey,
			NoisePublicKey:     identity.Pub,
			NoiseGeneration:    identity.Generation,
		},
	}
	peerService, err := peerdiscovery.Start(
		logger,
		localNode,
		join,
		nodeConfig.AdvertiseAddress,
		identity,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"start peer discovery: %w",
			err,
		)
	}
	localAddr, err := peerService.LocalAddr()
	if err != nil {
		_ = peerService.Shutdown() //nolint:errcheck // startup failure path; memberlist must not outlive the error
		return nil, fmt.Errorf("get local address: %w", err)
	}
	logger.Info(
		"peer discovery started",
		logs.String(
			"bind",
			nodeConfig.MemberlistAddress.String(),
		),
		logs.String("advertise", localAddr.String()),
	)

	return peerService, nil
}
