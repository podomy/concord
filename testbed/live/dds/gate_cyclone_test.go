// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds"
	"github.com/podomy/concord/internal/dataplane/dds/rtps"
)

// Cyclone gate constants for the foreign-peer probe.
const (
	cycloneContainer = "concord-cyclone"
	cycloneLease     = 10 * time.Second
)

// cyclonePeerKind names how a foreign peer was made available.
type cyclonePeerKind string

// Cyclone peer availability kinds, in probe order.
const (
	// cyclonePeerEnv means CONCORD_CYCLONE_PEER named a unicast target.
	cyclonePeerEnv cyclonePeerKind = "env"
	// cyclonePeerContainer means the concord-cyclone container runs.
	cyclonePeerContainer cyclonePeerKind = "container"
	// cyclonePeerPython means python3 can import cyclonedds.
	cyclonePeerPython cyclonePeerKind = "python"
)

// probeCyclonePython reports whether python3 imports cyclonedds.
func probeCyclonePython(ctx context.Context) bool {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		return false
	}

	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, pythonPath, "-c", "import cyclonedds") //nolint:gosec // G204: test harness probes the fixed python3 binary resolved from PATH.
	_, err = cmd.CombinedOutput()

	return err == nil
}

// probeCycloneContainer reports whether concord-cyclone is running.
func probeCycloneContainer(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, "docker", "inspect", "-f", "{{.State.Running}}", cycloneContainer)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}

	return strings.TrimSpace(string(out)) == "true"
}

// cyclonePeerAvailable returns the available peer kind or skips.
func cyclonePeerAvailable(t *testing.T, ctx context.Context) cyclonePeerKind {
	t.Helper()

	if target := strings.TrimSpace(os.Getenv("CONCORD_CYCLONE_PEER")); target != "" {
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			t.Fatalf("CONCORD_CYCLONE_PEER %q: %v", target, err)
		}

		if host == "" || portText == "" {
			t.Fatalf("CONCORD_CYCLONE_PEER %q needs host:port", target)
		}

		return cyclonePeerEnv
	}

	if probeCycloneContainer(ctx) {
		return cyclonePeerContainer
	}

	if probeCyclonePython(ctx) {
		return cyclonePeerPython
	}

	t.Skip("no Cyclone peer available: set CONCORD_CYCLONE_PEER=host:port with a running peer, " +
		"start the concord-cyclone container (see docker-compose.yml), or install python3-cyclonedds")

	return ""
}

// startCyclonePythonPeer spawns cyclone_peer.py in one mode.
func startCyclonePythonPeer(t *testing.T, mode string, extra ...string) *procHandle {
	t.Helper()

	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3: %v", err)
	}

	args := []string{"cyclone_peer.py", "--mode", mode, "--domain", strconv.FormatUint(uint64(cycloneDomain), 10), "--duration", "120s"}
	args = append(args, extra...)

	return startProc(t, pythonPath, args...)
}

// sendAliveUnicast sends one alive packet to a unicast peer target.
func sendAliveUnicast(t *testing.T, ctx context.Context, target string, packet []byte) {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		t.Fatalf("dial cyclone peer %s: %v", target, err)
	}

	defer func() {
		cerr := conn.Close()
		if cerr != nil {
			t.Logf("cyclone peer dial close: %v", cerr)
		}
	}()

	for range 3 {
		_, err = conn.Write(packet)
		if err != nil {
			t.Fatalf("unicast alive to %s: %v", target, err)
		}
	}
}

// captureForeignSPDP receives multicast SPDP until a foreign alive lands.
func captureForeignSPDP(t *testing.T, mc *rtps.MulticastConn, observer dds.GUID, timeout time.Duration) dds.Announcement {
	t.Helper()

	deadline := time.Now().Add(timeout)
	skipped := 0

	for time.Now().Before(deadline) {
		recvCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		raw, err := mc.Receive(recvCtx)
		cancel()

		if err != nil {
			continue
		}

		ann, err := dds.ParseAnnouncement(raw)
		if err != nil {
			skipped++

			continue
		}

		if ann.GUID.Prefix == observer.Prefix {
			continue
		}

		return ann
	}

	t.Fatalf("no foreign SPDP announcement on domain %d within %v (%d non-SPDP datagrams skipped)", cycloneDomain, timeout, skipped)

	return dds.Announcement{}
}

// spdpProbe carries the observer sockets for one foreign SPDP capture.
type spdpProbe struct {
	// observer is the local SPDP identity announcing aliveness.
	observer *dds.LocalParticipant
	// mc is the multicast SPDP receive socket.
	mc *rtps.MulticastConn
	// sender is the multicast SPDP send socket.
	sender *rtps.MulticastSender
}

// openSPDPProbe binds unicast plus multicast sockets for the probe.
func openSPDPProbe(t *testing.T, ctx context.Context) spdpProbe {
	t.Helper()

	observer, err := dds.NewLocalParticipant(cycloneDomain, cycloneLease)
	if err != nil {
		t.Fatalf("observer participant: %v", err)
	}

	uni, err := rtps.DialUnicast(ctx, cycloneDomain)
	if err != nil {
		t.Fatalf("dial unicast: %v", err)
	}

	t.Cleanup(func() {
		cerr := uni.Close()
		if cerr != nil {
			t.Logf("unicast close: %v", cerr)
		}
	})

	mc, err := rtps.JoinMulticast(ctx, cycloneDomain)
	if err != nil {
		t.Fatalf("join multicast: %v", err)
	}

	t.Cleanup(func() {
		cerr := mc.Close()
		if cerr != nil {
			t.Logf("multicast close: %v", cerr)
		}
	})

	sender, err := rtps.DialMulticastSender(cycloneDomain)
	if err != nil {
		t.Fatalf("dial multicast sender: %v", err)
	}

	t.Cleanup(func() {
		cerr := sender.Close()
		if cerr != nil {
			t.Logf("multicast sender close: %v", cerr)
		}
	})

	return spdpProbe{observer: observer, mc: mc, sender: sender}
}

// assertForeignAnnouncement pins one foreign SPDP announcement.
func assertForeignAnnouncement(t *testing.T, kind cyclonePeerKind, ann dds.Announcement) {
	t.Helper()

	if !ann.Alive {
		t.Fatalf("foreign announcement parsed as dispose, want alive")
	}

	if ann.DomainID != cycloneDomain {
		t.Fatalf("foreign domain = %d, want %d", ann.DomainID, cycloneDomain)
	}

	if ann.Lease <= 0 {
		t.Fatalf("foreign lease = %v, want positive", ann.Lease)
	}

	if len(ann.Ports) == 0 {
		t.Fatalf("foreign ports empty, want unicast locators")
	}

	if ann.Sequence == 0 {
		t.Fatalf("foreign sequence is zero, want nonzero")
	}

	t.Logf("foreign SPDP via %s: domain %d lease %v ports %v seq %d prefix %x",
		kind, ann.DomainID, ann.Lease, ann.Ports, ann.Sequence, ann.GUID.Prefix)
}

// TestGateCycloneSPDPForeign proves a foreign announcement parses sane.
func TestGateCycloneSPDPForeign(t *testing.T) {
	skipUnlessDDSGate(t)

	// ResolveDomainID reads this env var: force empty so the explicit
	// gate domain 93 is the domain every participant joins.
	t.Setenv(dataplane.DomainEnvVar, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	kind := cyclonePeerAvailable(t, ctx)

	if kind == cyclonePeerPython {
		pythonPeer := startCyclonePythonPeer(t, "spdp")
		pythonPeer.waitLinePrefix(t, "READY", 30*time.Second)
	}

	probe := openSPDPProbe(t, ctx)

	packet, err := dds.MarshalAlivePacket(probe.observer.GUID(), cycloneDomain, 1, cycloneLease)
	if err != nil {
		t.Fatalf("marshal alive: %v", err)
	}

	if kind == cyclonePeerEnv {
		sendAliveUnicast(t, ctx, strings.TrimSpace(os.Getenv("CONCORD_CYCLONE_PEER")), packet)
	}

	for range 3 {
		err = probe.sender.Send(packet)
		if err != nil {
			t.Fatalf("multicast alive send: %v", err)
		}
	}

	ann := captureForeignSPDP(t, probe.mc, probe.observer.GUID(), 20*time.Second)
	assertForeignAnnouncement(t, kind, ann)
}

// TestGateCycloneDataRoundTrip proves SEDP visibility plus framed bytes.
//
// The python peer subscribes a byte-sequence topic; concord publishes
// its framed envelope and the peer must report the marker bytes inside
// the raw sample. A python type name that never matches concord's ROS
// type name surfaces here as an SEDP timeout, which is a genuine
// interop finding, not a harness skip: the test only runs when the
// python module is present.
func TestGateCycloneDataRoundTrip(t *testing.T) {
	skipUnlessDDSGate(t)
	t.Setenv(dataplane.DomainEnvVar, "")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if !probeCyclonePython(ctx) {
		t.Skip("python3 cyclonedds module absent, skipping data round trip " +
			"(SPDP gate may still run via CONCORD_CYCLONE_PEER or concord-cyclone container)")
	}

	const rosTopic = "/gate/cyclone_dds"
	const ddsTopic = "rt/gate/cyclone_dds"
	marker := []byte("concord-to-cyclone-marker")

	pythonPeer := startCyclonePythonPeer(t, "data", "--topic", ddsTopic)
	pythonPeer.waitLinePrefix(t, "READY", 30*time.Second)

	backend := openGateBackend(t, dds.PeerConfig{
		DomainID:    cycloneDomain,
		PeerAddress: dds.DefaultPeerAddress,
		Range:       dataplane.DiscoveryRangeLocalhost,
	}, "dds-gate-cyclone")

	subCtx, subCancel := context.WithTimeout(ctx, 30*time.Second)
	defer subCancel()

	err := backend.Subscribe(subCtx, rosTopic, gateTypeName, dds.StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// SEDP visibility is the first foreign-peer assertion: the python
	// reader must announce an endpoint concord can see before any
	// data assertion is meaningful.
	pollUntil(t, "cyclone reader SEDP endpoint visible", 45*time.Second, func() bool {
		return backend.HasRemoteEndpoint(rosTopic)
	})

	deadline := time.Now().Add(45 * time.Second)

	for time.Now().Before(deadline) {
		publishUntilAck(t, backend, rosTopic, marker, 5*time.Second)

		line, ok := pythonPeer.tryLine(2 * time.Second)
		if !ok {
			continue
		}

		t.Logf("cyclone peer line: %s", line)

		if strings.HasPrefix(line, "RECEIVED_RAW") {
			rawHex := strings.TrimSpace(strings.TrimPrefix(line, "RECEIVED_RAW hex="))

			raw, derr := hex.DecodeString(rawHex)
			if derr != nil {
				t.Fatalf("decode RECEIVED_RAW hex %q: %v", rawHex, derr)
			}

			if !bytes.Contains(raw, marker) {
				t.Fatalf("cyclone raw sample %q does not carry marker %q", raw, marker)
			}

			return
		}
	}

	t.Fatalf("cyclone peer never received framed marker on %s; stderr: %s", ddsTopic, strings.TrimSpace(pythonPeer.stderr.String()))
}
