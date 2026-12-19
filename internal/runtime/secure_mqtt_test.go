// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/dataplane/bus"
	"github.com/podomy/concord/internal/logs"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

// TestAttachHintBusSecureSkipsMQTT pins M10 for the hint plane:
// with Secure DDS active the plain MQTT backend never opens even
// with a broker provisioned, while the tolerance control still
// attempts the MQTT opener.
func TestAttachHintBusSecureSkipsMQTT(t *testing.T) {
	// No t.Parallel: the opener seams are package-level stubs.
	origDDS := openHintBackendFn
	origMQTT := openHintMQTTBackendFn
	t.Cleanup(func() {
		openHintBackendFn = origDDS
		openHintMQTTBackendFn = origMQTT
	})

	ddsStub := &stubBackend{}
	var mqttCalls atomic.Int32
	openHintBackendFn = func(context.Context, string, []node.AnchorEntry, *node.DDSSecurityConfig) (bus.Backend, error) {
		return ddsStub, nil
	}
	openHintMQTTBackendFn = func(context.Context, string, string) (bus.Backend, error) {
		mqttCalls.Add(1)
		return nil, errors.New("stub mqtt must not open under secure DDS")
	}

	ctx, cancel := context.WithCancel(context.Background())
	var bg sync.WaitGroup
	hintCh, cleanup, dds, err := attachHintBus(
		ctx,
		logs.NewNop(),
		uuid.New(),
		nil,
		"mqtt://broker.invalid:1883",
		&node.DDSSecurityConfig{Enabled: true},
		&bg,
	)
	if err != nil {
		t.Fatalf("attach secure hint bus: %v", err)
	}
	if hintCh == nil {
		t.Fatal("secure hint channel = nil, want DDS-backed channel")
	}
	if dds != bus.Backend(ddsStub) {
		t.Fatalf("returned hint DDS backend = %T, want stub DDS", dds)
	}
	if got := mqttCalls.Load(); got != 0 {
		t.Fatalf("mqtt opener calls under secure DDS = %d, want 0", got)
	}
	cancel()
	cleanup()
	bg.Wait()

	// Tolerance control: no security config still attempts MQTT.
	ctx2, cancel2 := context.WithCancel(context.Background())
	var bg2 sync.WaitGroup
	hintCh2, cleanup2, _, err := attachHintBus(
		ctx2,
		logs.NewNop(),
		uuid.New(),
		nil,
		"mqtt://broker.invalid:1883",
		nil,
		&bg2,
	)
	if err != nil {
		t.Fatalf("attach tolerance hint bus: %v", err)
	}
	if hintCh2 == nil {
		t.Fatal("tolerance hint channel = nil, want DDS-backed channel")
	}
	if got := mqttCalls.Load(); got != 1 {
		t.Fatalf("mqtt opener calls in tolerance = %d, want 1", got)
	}
	cancel2()
	cleanup2()
	bg2.Wait()
}

// TestAttachBusDiscoverySecureSkipsMQTT pins M10 for the discovery
// plane: with Secure DDS active the plain MQTT discovery source
// never opens even with a broker provisioned.
func TestAttachBusDiscoverySecureSkipsMQTT(t *testing.T) {
	// No t.Parallel: the opener seams are package-level stubs.
	origDDS := openDDSBusDiscoveryFn
	origMQTT := openMQTTBusDiscoveryFn
	t.Cleanup(func() {
		openDDSBusDiscoveryFn = origDDS
		openMQTTBusDiscoveryFn = origMQTT
	})

	realDDS := origDDS
	var mqttCalls atomic.Int32
	openDDSBusDiscoveryFn = func(ctx context.Context, logger *logs.Logger, id uuid.UUID, addr netip.AddrPort, anchors []node.AnchorEntry, security bus.DDSSecurityConfig) (*peerdiscovery.BusDiscovery, error) {
		return realDDS(ctx, logger, id, addr, anchors, peerdiscovery.SecurityForPlane(nil, peerdiscovery.DDSPlaneDiscovery))
	}
	openMQTTBusDiscoveryFn = func(context.Context, *logs.Logger, uuid.UUID, netip.AddrPort, string) (*peerdiscovery.BusDiscovery, error) {
		mqttCalls.Add(1)
		return nil, errors.New("stub mqtt discovery must not open under secure DDS")
	}

	sources, cleanup, err := attachBusDiscovery(
		context.Background(),
		logs.NewNop(),
		uuid.New(),
		nil,
		"mqtt://broker.invalid:1883",
		&node.DDSSecurityConfig{Enabled: true},
		netip.MustParseAddrPort("127.0.0.1:7946"),
	)
	if err != nil {
		t.Fatalf("attach secure bus discovery: %v", err)
	}
	defer cleanup()
	if len(sources) != 1 {
		t.Fatalf("sources = %d, want 1 (DDS only)", len(sources))
	}
	if got := mqttCalls.Load(); got != 0 {
		t.Fatalf("mqtt discovery opener calls under secure DDS = %d, want 0", got)
	}
}
