// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Live gate constants for the mosquitto sidecar.
const (
	mqttGateContainer = "concord-mosquitto"
	mqttGateDomain    = uint32(100)
	mqttGateTimeout   = 90 * time.Second
	mqttGateClientPre = "concord-gate"
)

// gateEnv returns the first non-empty trimmed env var among names.
//
// CONCORD_* names are primary; the legacy WELD_* names stay as
// fallback so old operator scripts keep working.
func gateEnv(names ...string) string {
	for _, name := range names {
		if addr := strings.TrimSpace(os.Getenv(name)); addr != "" {
			return addr
		}
	}

	return ""
}

// brokerAddr returns the plain MQTT address, defaulting to localhost.
func brokerAddr() string {
	if addr := gateEnv("CONCORD_MQTT_BROKER", "WELD_MQTT_BROKER"); addr != "" {
		return addr
	}

	return "127.0.0.1:1883"
}

// brokerTLSAddr returns the TLS MQTT address, defaulting to localhost.
func brokerTLSAddr() string {
	if addr := gateEnv("CONCORD_MQTT_TLS_BROKER", "WELD_MQTT_TLS_BROKER"); addr != "" {
		return addr
	}

	return "127.0.0.1:8883"
}

// brokerAuthAddr returns the authenticated MQTT address.
func brokerAuthAddr() string {
	if addr := gateEnv("CONCORD_MQTT_AUTH_BROKER", "WELD_MQTT_AUTH_BROKER"); addr != "" {
		return addr
	}

	return "127.0.0.1:1884"
}

// brokerMTLSAddr returns the mutual TLS MQTT address.
func brokerMTLSAddr() string {
	if addr := gateEnv("CONCORD_MQTT_MTLS_BROKER", "WELD_MQTT_MTLS_BROKER"); addr != "" {
		return addr
	}

	return "127.0.0.1:8884"
}

// brokerCappedAddr returns the QoS 1 capped plain MQTT address.
func brokerCappedAddr() string {
	if addr := gateEnv("CONCORD_MQTT_CAPPED_BROKER", "WELD_MQTT_CAPPED_BROKER"); addr != "" {
		return addr
	}

	return "127.0.0.1:1885"
}

// certFile returns the path of one committed test certificate.
func certFile(name string) string {
	return "certs/" + name
}

// gateEnvBrokerAddr returns the first explicitly configured broker
// address among the CONCORD_MQTT_* env overrides (legacy WELD_*
// names as fallback), or empty when no broker env is set.
func gateEnvBrokerAddr() string {
	return gateEnv(
		"CONCORD_MQTT_BROKER", "WELD_MQTT_BROKER",
		"CONCORD_MQTT_TLS_BROKER", "WELD_MQTT_TLS_BROKER",
		"CONCORD_MQTT_AUTH_BROKER", "WELD_MQTT_AUTH_BROKER",
		"CONCORD_MQTT_MTLS_BROKER", "WELD_MQTT_MTLS_BROKER",
		"CONCORD_MQTT_CAPPED_BROKER", "WELD_MQTT_CAPPED_BROKER",
	)
}

// skipIfNoBroker skips when the mosquitto sidecar is absent.
//
// When any broker env override is set, a direct TCP dial to that
// address (500 ms bound) decides instead: reachable proceeds even
// without the docker container, unreachable skips. With no env
// override it probes the docker daemon plus the container running
// state with no shell. A missing sidecar skips with the start
// command instead of failing the tree.
func skipIfNoBroker(t *testing.T, ctx context.Context) {
	t.Helper()

	if addr := gateEnvBrokerAddr(); addr != "" {
		dialAddr := addr

		if idx := strings.Index(dialAddr, "://"); idx >= 0 {
			dialAddr = dialAddr[idx+3:]
		}

		dialer := net.Dialer{Timeout: 500 * time.Millisecond}

		conn, err := dialer.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			t.Skipf("broker env %s unreachable, skipping live gate: %v", addr, err)
		}

		if cerr := conn.Close(); cerr != nil {
			t.Logf("env probe close: %v", cerr)
		}

		return
	}

	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, "docker", "inspect", "-f", "{{.State.Running}}", mqttGateContainer)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("mosquitto sidecar absent, skipping live gate: %v output %s (start concord-mosquitto, see package doc)", err, strings.TrimSpace(string(out)))
	}

	if strings.TrimSpace(string(out)) != "true" {
		t.Skipf("mosquitto sidecar not running, skipping live gate (start concord-mosquitto, see package doc)")
	}
}

// openGateBackend dials the live broker and joins discovery.
func openGateBackend(t *testing.T, ctx context.Context, cfg mqtt.MqttConfig, participant string) *mqtt.Backend {
	t.Helper()

	raw, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial %s: %v", cfg.BrokerURL, err)
	}

	backend, err := mqtt.NewWithConn(cfg, raw)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: participant, DomainID: mqttGateDomain})
	if err != nil {
		cerr := backend.Close()
		if cerr != nil {
			t.Fatalf("join %s: %v (close: %v)", participant, err, cerr)
		}

		t.Fatalf("join %s: %v", participant, err)
	}

	t.Cleanup(func() {
		cerr := backend.Close()
		if cerr != nil {
			t.Logf("backend close: %v", cerr)
		}
	})

	return backend
}

// gateClientID returns a per test client id.
func gateClientID(t *testing.T, role string) string {
	name := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}

		return '-'
	}, t.Name())

	return fmt.Sprintf("%s-%s", mqttGateClientPre, strings.ToLower(role)+"-"+name)
}

// gateDialTCP checks one address accepts TCP before the test proceeds.
func gateDialTCP(t *testing.T, addr string) {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}

	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("broker tcp %s unreachable: %v", addr, err)
	}

	if err := conn.Close(); err != nil {
		t.Logf("probe close: %v", err)
	}
}

// waitForGate polls one condition until timeout or context end.
func waitForGate(t *testing.T, ctx context.Context, what string, timeout time.Duration, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gate timed out waiting for %s", what)
		}

		select {
		case <-ctx.Done():
			t.Fatalf("gate wait for %s: %v", what, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// gateUniqueTopic returns a per test topic prefix under one leaf.
//
// The suffix carries the sanitized test name, so parallel runs of
// other suites on the shared broker never collide on these topics.
func gateUniqueTopic(t *testing.T, leaf string) string {
	t.Helper()

	return "concord-gate-" + leaf + "/" + gateClientID(t, leaf)
}

// closeGateConn closes one raw gate connection, logging any failure.
func closeGateConn(t *testing.T, role string, conn interface{ Close() error }) {
	t.Helper()

	err := conn.Close()
	if err != nil {
		t.Logf("%s close: %v", role, err)
	}
}

// receiveGateTopic receives until one message lands on topic.
func receiveGateTopic(t *testing.T, ctx context.Context, topic string, receive func(context.Context) (mqtt.ConnMessage, error)) mqtt.ConnMessage {
	t.Helper()

	for {
		msg, err := receive(ctx)
		if err != nil {
			t.Fatalf("receive on %s: %v", topic, err)
		}

		if msg.Topic == topic {
			return msg
		}
	}
}

// drainGateTopic counts deliveries of one payload until the idle gap.
//
// Each receive gets a fresh two second window; the drain ends when a
// window expires with nothing queued. Every counted payload must
// match exactly: corruption fails here instead of inflating a count.
func drainGateTopic(t *testing.T, topic string, payload []byte, receive func(context.Context) (mqtt.ConnMessage, error)) int {
	t.Helper()

	count := 0

	for {
		recvCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		msg, err := receive(recvCtx)
		cancel()

		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				break
			}

			t.Fatalf("drain receive on %s: %v", topic, err)
		}

		if msg.Topic != topic {
			continue
		}

		if !bytes.Equal(msg.Payload, payload) {
			t.Fatalf("drain payload corrupted: got %d bytes, want %d", len(msg.Payload), len(payload))
		}

		count++
	}

	return count
}

// publishGateSync publishes one QoS 2 raw sample or fails the test.
func publishGateSync(t *testing.T, ctx context.Context, what, topic string, payload []byte, publish func(context.Context, string, byte, bool, []byte, mqtt.Properties) error) {
	t.Helper()

	err := publish(ctx, topic, 2, false, payload, mqtt.Properties{})
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// assertGateDelivery checks one received sample matches qos plus payload.
func assertGateDelivery(t *testing.T, what string, msg mqtt.ConnMessage, wantQoS byte, wantPayload []byte) {
	t.Helper()

	if msg.QoS != wantQoS {
		t.Fatalf("%s qos = %d, want %d", what, msg.QoS, wantQoS)
	}

	if !bytes.Equal(msg.Payload, wantPayload) {
		t.Fatalf("%s payload corrupted: got %d bytes, want %d", what, len(msg.Payload), len(wantPayload))
	}
}

// restartGateBroker restarts the mosquitto sidecar or fails the test.
func restartGateBroker(t *testing.T, ctx context.Context) {
	t.Helper()

	restartCtx, restartCancel := context.WithTimeout(ctx, 60*time.Second)

	restart := exec.CommandContext(restartCtx, "docker", "restart", mqttGateContainer)
	out, err := restart.CombinedOutput()
	restartCancel()

	if err != nil {
		t.Fatalf("docker restart: %v output %s", err, strings.TrimSpace(string(out)))
	}
}

// appendRawString appends one length prefixed MQTT string to body.
//
// Gate topics and ids stay far below the two byte length cap; the
// panic only guards a future caller handing in an oversized field.
func appendRawString(body []byte, value string) []byte {
	if len(value) > 65535 {
		panic("raw string above mqtt maximum")
	}

	body = append(body, byte(len(value)>>8), byte(len(value))) //nolint:gosec // G115: length checked against the two byte maximum above

	return append(body, value...)
}

// encodeRawVarint renders one MQTT remaining length varint.
func encodeRawVarint(value int) []byte {
	out := []byte{}

	for {
		digit := byte(value & 0x7F)
		value >>= 7

		if value > 0 {
			digit |= 0x80
		}

		out = append(out, digit)

		if value == 0 {
			return out
		}
	}
}

// rawConnectPacket renders one MQTT v5 CONNECT by hand, stdlib only.
//
// The bytes are written from the specification instead of via the
// concord encoder, so the will gate pins the wire independently: fixed
// header 0x10, protocol name MQTT, level 5, flags with clean start
// plus will flag plus will QoS in bits 4-3, keepalive 60, an empty v5
// property section, the client id, an empty will property section,
// then the will topic and payload as length prefixed fields.
func rawConnectPacket(clientID, willTopic string, willPayload []byte, willQoS byte) []byte {
	body := appendRawString(nil, "MQTT")
	body = append(body, 0x05)
	body = append(body, 0x02|0x04|(willQoS<<3), 0x00, 0x3C)
	body = append(body, 0x00)
	body = appendRawString(body, clientID)
	body = append(body, 0x00)
	body = appendRawString(body, willTopic)
	body = appendRawString(body, string(willPayload))

	packet := []byte{0x10}
	packet = append(packet, encodeRawVarint(len(body))...)

	return append(packet, body...)
}

// writeRawFull writes every byte or fails the test.
func writeRawFull(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()

	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			t.Fatalf("raw write: %v", err)
		}

		data = data[n:]
	}
}

// readRawPacket reads one MQTT packet and returns header plus body.
func readRawPacket(t *testing.T, conn net.Conn) (byte, []byte) {
	t.Helper()

	header := make([]byte, 1)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		t.Fatalf("raw read header: %v", err)
	}

	remaining := 0
	shift := uint(0)

	for {
		one := make([]byte, 1)

		_, err = io.ReadFull(conn, one)
		if err != nil {
			t.Fatalf("raw read length: %v", err)
		}

		remaining |= int(one[0]&0x7F) << shift
		shift += 7

		if one[0]&0x80 == 0 {
			break
		}

		if shift > 28 {
			t.Fatalf("raw remaining length overflow")
		}
	}

	body := make([]byte, remaining)

	_, err = io.ReadFull(conn, body)
	if err != nil {
		t.Fatalf("raw read body: %v", err)
	}

	return header[0], body
}

// dialRawWillClient opens one raw TCP session carrying a last will.
//
// It hand rolls the CONNECT above, waits for the CONNACK, and leaves
// deadline handling to the caller: killing the returned socket
// without a DISCONNECT is the ungraceful drop the will test needs,
// which no concord handle can do (Close always sends DISCONNECT).
func dialRawWillClient(t *testing.T, addr, clientID, willTopic string, willPayload []byte, willQoS byte) net.Conn {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}

	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("raw dial %s: %v", addr, err)
	}

	err = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err != nil {
		t.Fatalf("raw deadline: %v", err)
	}

	writeRawFull(t, conn, rawConnectPacket(clientID, willTopic, willPayload, willQoS))

	header, body := readRawPacket(t, conn)
	if header != 0x20 {
		t.Fatalf("raw connack header = %#02x, want 0x20", header)
	}

	if len(body) < 2 {
		t.Fatalf("raw connack body %d bytes, want at least 2", len(body))
	}

	if body[1] != 0x00 {
		t.Fatalf("raw connack reason = %#02x, want accepted", body[1])
	}

	err = conn.SetDeadline(time.Time{})
	if err != nil {
		t.Fatalf("raw clear deadline: %v", err)
	}

	return conn
}

// TestMQTTGateDataRoundTrip proves data with hash against mosquitto.
func TestMQTTGateDataRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	const topic = "/gate/chatter"
	const typeName = "std_msgs__msg__String"
	const typeHash = "RIHS01_gatehash00000000000000000000000000000000000000000000000000"

	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	talker := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "talker"),
		DomainID:  mqttGateDomain,
	}, "gate-talker")

	listener := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "listener"),
		DomainID:  mqttGateDomain,
	}, "gate-listener")

	err := talker.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: topic,
		TypeName:  typeName,
		Payload:   payload,
		TypeHash:  typeHash,
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	msg, err := listener.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	if msg.TopicName != topic {
		t.Fatalf("topic = %q, want %q", msg.TopicName, topic)
	}

	if msg.TypeName != typeName {
		t.Fatalf("type = %q, want %q", msg.TypeName, typeName)
	}

	if msg.TypeHash != typeHash {
		t.Fatalf("hash = %q, want %q", msg.TypeHash, typeHash)
	}

	if msg.Leg != dataplane.LegData {
		t.Fatalf("leg = %q, want data", string(msg.Leg))
	}

	if len(msg.Payload) != len(payload) || string(msg.Payload) != string(payload) {
		t.Fatalf("payload = %v, want %v", msg.Payload, payload)
	}
}

// TestMQTTGateRetainedDiscovery proves a late joiner sees announcements.
func TestMQTTGateRetainedDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	const topic = "/gate/discovery"
	const typeName = "std_msgs__msg__String"

	announcer := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "announcer"),
		DomainID:  mqttGateDomain,
	}, "gate-announcer")

	err := announcer.AnnounceEndpoint(ctx, "gate-announcer", mqtt.KindData, topic, typeName, "")
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	late := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "late"),
		DomainID:  mqttGateDomain,
	}, "gate-late")

	waitForGate(t, ctx, "late joiner announce", 30*time.Second, func() bool {
		return late.HasRemoteEndpoint(topic)
	})

	err = announcer.RetractEndpoint(ctx, "gate-announcer", mqtt.KindData, topic)
	if err != nil {
		t.Fatalf("retract: %v", err)
	}

	// The late joiner above already observed the endpoint (its wait
	// required HasRemoteEndpoint == true), so reaching false here
	// can only come from installing the retract tombstone. Polling
	// a fresh joiner instead would pass vacuously on its empty
	// cache before any tombstone arrived.
	waitForGate(t, ctx, "late joiner retract", 30*time.Second, func() bool {
		return !late.HasRemoteEndpoint(topic)
	})
}

// TestMQTTGateServiceRoundTrip proves rq plus rr legs on mosquitto.
func TestMQTTGateServiceRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	const service = "/gate/add_two_ints"
	const typeName = "std_srvs__srv__AddTwoInts"

	client := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "client"),
		DomainID:  mqttGateDomain,
	}, "gate-client")

	server := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "server"),
		DomainID:  mqttGateDomain,
	}, "gate-server")

	err := client.PublishService(ctx, service, typeName, mqtt.ServiceRoleClient, []byte{0x02, 0x03}, "")
	if err != nil {
		t.Fatalf("publish request: %v", err)
	}

	taken, err := server.TakeService(ctx, mqtt.ServiceRoleServer)
	if err != nil {
		t.Fatalf("take request: %v", err)
	}

	if taken.Service != service || !taken.IsRequest {
		t.Fatalf("request = %+v, want %s request", taken, service)
	}

	err = server.PublishService(ctx, service, typeName, mqtt.ServiceRoleServer, []byte{0x05}, "")
	if err != nil {
		t.Fatalf("publish reply: %v", err)
	}

	reply, err := client.TakeService(ctx, mqtt.ServiceRoleClient)
	if err != nil {
		t.Fatalf("take reply: %v", err)
	}

	if reply.Service != service || reply.IsRequest {
		t.Fatalf("reply = %+v, want %s reply", reply, service)
	}

	if len(reply.Payload) != 1 || reply.Payload[0] != 0x05 {
		t.Fatalf("reply payload = %v, want [5]", reply.Payload)
	}
}

// TestMQTTGateTLSRoundTrip proves TLS sessions on both versions.
func TestMQTTGateTLSRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)

	if _, err := os.Stat(certFile("ca.pem")); err != nil {
		t.Skipf("test CA absent, skipping TLS gate (run gen-certs.sh): %v", err)
	}

	gateDialTCP(t, brokerTLSAddr())

	for _, version := range []mqtt.Version{mqtt.Version5, mqtt.Version311} {
		roundTripTLS(t, ctx, version)
	}
}

// roundTripTLS runs one TLS data round trip for one version.
func roundTripTLS(t *testing.T, ctx context.Context, version mqtt.Version) {
	t.Helper()

	const topic = "/gate/tls"

	cfg := mqtt.MqttConfig{
		BrokerURL: "mqtts://" + brokerTLSAddr(),
		ClientID:  gateClientID(t, "tls-"+version.String()),
		DomainID:  mqttGateDomain,
		Version:   version,
	}
	cfg.TLS.CAFile = certFile("ca.pem")

	talker := openGateBackend(t, ctx, cfg, "gate-tls-talker-"+version.String())

	cfg.ClientID = gateClientID(t, "tls-listen-"+version.String())
	listener := openGateBackend(t, ctx, cfg, "gate-tls-listener-"+version.String())

	err := talker.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: topic,
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte{0x0A},
	})
	if err != nil {
		t.Fatalf("publish %s: %v", version, err)
	}

	msg, err := listener.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take %s: %v", version, err)
	}

	if msg.TopicName != topic || len(msg.Payload) != 1 || msg.Payload[0] != 0x0A {
		t.Fatalf("take %s = %+v, want %s with [10]", version, msg, topic)
	}
}

// TestMQTTGateAuth proves password authentication plus refusal.
func TestMQTTGateAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAuthAddr())

	badCfg := mqtt.MqttConfig{
		BrokerURL: "tcp://" + brokerAuthAddr(),
		ClientID:  gateClientID(t, "bad"),
		DomainID:  mqttGateDomain,
		Username:  "fleet",
		Password:  "wrong-pass",
	}

	_, err := mqtt.Dial(ctx, badCfg)
	if err == nil {
		t.Fatalf("wrong password dial succeeded, want refusal")
	}

	cfg := mqtt.MqttConfig{
		BrokerURL: "tcp://" + brokerAuthAddr(),
		ClientID:  gateClientID(t, "auth"),
		DomainID:  mqttGateDomain,
		Username:  "fleet",
		Password:  "weld-test-pass",
	}

	authed := openGateBackend(t, ctx, cfg, "gate-authed")

	err = authed.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/gate/auth",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte{0x0B},
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	msg, err := authed.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	if msg.TopicName != "/gate/auth" {
		t.Fatalf("topic = %q, want /gate/auth", msg.TopicName)
	}
}

// TestMQTTGateV311RoundTrip proves 3.1.1 interop on the same broker.
func TestMQTTGateV311RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	const topic = "/gate/v311"
	const typeName = "std_msgs__msg__String"

	cfg := mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "v311"),
		DomainID:  mqttGateDomain,
		Version:   mqtt.Version311,
	}

	talker := openGateBackend(t, ctx, cfg, "gate-v311-talker")

	cfg.ClientID = gateClientID(t, "v311-listen")
	listener := openGateBackend(t, ctx, cfg, "gate-v311-listener")

	msg := publishGateData(t, ctx, talker, listener, topic, typeName, []byte{0x0D}, "RIHS01_gatehash00000000000000000000000000000000000000000000000000")
	assertGateV311Take(t, msg, topic)

	gateServiceExchange(t, ctx, talker, listener, "/gate/v311svc")
}

// assertGateV311Take checks one v3 take has a leg and no hash.
func assertGateV311Take(t *testing.T, msg dataplane.IncomingMessage, topic string) {
	t.Helper()

	if msg.TopicName != topic || msg.Leg != dataplane.LegData {
		t.Fatalf("take = %+v, want %s data leg", msg, topic)
	}

	if msg.TypeHash != "" {
		t.Fatalf("hash = %q, want empty on 3.1.1", msg.TypeHash)
	}

	if len(msg.Payload) != 1 || msg.Payload[0] != 0x0D {
		t.Fatalf("payload = %v, want [13]", msg.Payload)
	}
}

// publishGateData publishes one sample and takes it on the peer.
func publishGateData(t *testing.T, ctx context.Context, talker, listener *mqtt.Backend, topic, typeName string, payload []byte, hash string) dataplane.IncomingMessage {
	t.Helper()

	err := talker.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: topic,
		TypeName:  typeName,
		Payload:   payload,
		TypeHash:  hash,
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	msg, err := listener.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	return msg
}

// TestMQTTGateQoS2RoundTrip proves exactly-once delivery on mosquitto.
func TestMQTTGateQoS2RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	const topic = "/gate/qos2"
	const typeName = "std_msgs__msg__String"
	const typeHash = "RIHS01_gatehash00000000000000000000000000000000000000000000000000"

	talker := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "qos2-talker"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	}, "gate-qos2-talker")

	listener := openGateBackend(t, ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "qos2-listen"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	}, "gate-qos2-listener")

	msg := publishGateData(t, ctx, talker, listener, topic, typeName, []byte{0x0E}, typeHash)

	if msg.TopicName != topic || msg.Leg != dataplane.LegData {
		t.Fatalf("take = %+v, want %s data leg", msg, topic)
	}

	if msg.TypeHash != typeHash {
		t.Fatalf("hash = %q, want %q", msg.TypeHash, typeHash)
	}

	if len(msg.Payload) != 1 || msg.Payload[0] != 0x0E {
		t.Fatalf("payload = %v, want [14]", msg.Payload)
	}
}

// gateServiceExchange runs one request plus reply exchange over a broker.
func gateServiceExchange(t *testing.T, ctx context.Context, talker, listener *mqtt.Backend, service string) {
	t.Helper()

	err := talker.PublishService(ctx, service, "my_pkg__srv__AddTwoInts", mqtt.ServiceRoleClient, []byte{0x02}, "RIHS01_svc")
	if err != nil {
		t.Fatalf("publish request: %v", err)
	}

	taken, err := listener.TakeService(ctx, mqtt.ServiceRoleServer)
	if err != nil {
		t.Fatalf("take request: %v", err)
	}

	if taken.Service != service || !taken.IsRequest {
		t.Fatalf("request = %+v, want %s request", taken, service)
	}

	if taken.TypeHash != "" {
		t.Fatalf("service hash = %q, want empty on 3.1.1", taken.TypeHash)
	}

	err = listener.PublishService(ctx, service, "my_pkg__srv__AddTwoInts", mqtt.ServiceRoleServer, []byte{0x05}, "")
	if err != nil {
		t.Fatalf("publish reply: %v", err)
	}

	reply, err := talker.TakeService(ctx, mqtt.ServiceRoleClient)
	if err != nil {
		t.Fatalf("take reply: %v", err)
	}

	if reply.Service != service || reply.IsRequest {
		t.Fatalf("reply = %+v, want %s reply", reply, service)
	}
}

// TestMQTTGateReconnect proves the session redials across a restart.
func TestMQTTGateReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	cfg := mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "resilient"),
		DomainID:  mqttGateDomain,
		QoS:       1,
	}

	backend := openGateBackend(t, ctx, cfg, "gate-resilient")

	restartCtx, restartCancel := context.WithTimeout(ctx, 60*time.Second)
	defer restartCancel()

	restart := exec.CommandContext(restartCtx, "docker", "restart", mqttGateContainer)
	out, err := restart.CombinedOutput()
	if err != nil {
		t.Fatalf("docker restart: %v output %s", err, strings.TrimSpace(string(out)))
	}

	waitForGate(t, ctx, "reconnect after broker restart", 90*time.Second, func() bool {
		return backend.Reconnects() >= 1
	})

	err = backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/gate/resilient",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte{0x0C},
	})
	if err != nil {
		t.Fatalf("publish after restart: %v", err)
	}

	msg, err := backend.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take after restart: %v", err)
	}

	if msg.TopicName != "/gate/resilient" {
		t.Fatalf("topic = %q, want /gate/resilient", msg.TopicName)
	}
}

// TestMQTTGateWillDelivery proves the broker fires a will only on a drop.
//
// The will client is a raw TCP session (dialRawWillClient) because a
// concord handle cannot drop ungracefully: its Close always sends
// DISCONNECT, which tells the broker to discard the will. The raw
// client instead kills its socket (linger zero, so a reset rather
// than a polite close) after the broker accepted its CONNECT with a
// QoS 1, non-retained will. A concord subscriber must then receive
// exactly that will payload. A second raw client that says goodbye
// with DISCONNECT must produce nothing within the quiet window.
func TestMQTTGateWillDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	prefix := gateUniqueTopic(t, "will")
	abruptTopic := prefix + "/abrupt"
	gracefulTopic := prefix + "/graceful"
	filter := prefix + "/#"
	willPayload := []byte("concord-gate-will-payload")

	listener, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "will-listen"),
		DomainID:  mqttGateDomain,
	})
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "will listener", listener)
	})

	err = listener.Subscribe(ctx, filter, 1)
	if err != nil {
		t.Fatalf("subscribe listener: %v", err)
	}

	raw := dialRawWillClient(t, brokerAddr(), gateClientID(t, "will-abrupt"), abruptTopic, willPayload, 1)

	tcpConn, ok := raw.(*net.TCPConn)
	if !ok {
		t.Fatalf("raw conn = %T, want *net.TCPConn", raw)
	}

	err = tcpConn.SetLinger(0)
	if err != nil {
		t.Fatalf("raw set linger: %v", err)
	}

	err = tcpConn.Close()
	if err != nil {
		t.Fatalf("raw abrupt close: %v", err)
	}

	recvCtx, recvCancel := context.WithTimeout(ctx, 15*time.Second)
	msg := receiveGateTopic(t, recvCtx, abruptTopic, listener.Receive)
	recvCancel()

	if msg.QoS != 1 {
		t.Fatalf("will qos = %d, want 1", msg.QoS)
	}

	if msg.Retained {
		t.Fatalf("will retained = true, want false")
	}

	if !bytes.Equal(msg.Payload, willPayload) {
		t.Fatalf("will payload = %q, want %q", msg.Payload, willPayload)
	}

	rawGoodbye := dialRawWillClient(t, brokerAddr(), gateClientID(t, "will-graceful"), gracefulTopic, willPayload, 1)
	writeRawFull(t, rawGoodbye, []byte{0xE0, 0x01, 0x00})

	err = rawGoodbye.Close()
	if err != nil {
		t.Fatalf("raw graceful close: %v", err)
	}

	quietCtx, quietCancel := context.WithTimeout(ctx, 2*time.Second)
	quietMsg, quietErr := listener.Receive(quietCtx)
	quietCancel()

	if quietErr == nil {
		t.Fatalf("will after DISCONNECT = %+v on %s, want silence", quietMsg, gracefulTopic)
	}

	if !errors.Is(quietErr, context.DeadlineExceeded) {
		t.Fatalf("quiet receive error = %v, want deadline exceeded", quietErr)
	}
}

// TestMQTTGateQoS2RestartMidFlow proves QoS 2 survives a broker restart.
//
// Exactly-once across this restart is not a spec guarantee and this
// test does not assert it: concord always connects with clean start,
// so no broker session resumes, and mosquitto.conf keeps persistence
// false, so the broker loses its half of every in-flight exchange
// when it dies. What must hold live: no hang, no corruption, the
// pre-restart publish lands exactly once inside its session, the
// mid-flow publish converges (the client retains QoS 2 in-flight
// state and replays it on the new session, so a copy the broker
// forwarded before dying plus the replayed copy can both arrive),
// and a fresh publish after the restart lands. Deliveries of the
// one payload therefore total between two and four.
func TestMQTTGateQoS2RestartMidFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())

	topic := gateUniqueTopic(t, "qos2restart")

	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	talker, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "qos2restart-talk"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	})
	if err != nil {
		t.Fatalf("dial talker: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "qos2 restart talker", talker)
	})

	listener, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "qos2restart-listen"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	})
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "qos2 restart listener", listener)
	})

	err = listener.Subscribe(ctx, topic, 2)
	if err != nil {
		t.Fatalf("subscribe listener: %v", err)
	}

	publishGateSync(t, ctx, "publish before restart", topic, payload, talker.Publish)

	recvCtx, recvCancel := context.WithTimeout(ctx, 15*time.Second)
	first := receiveGateTopic(t, recvCtx, topic, listener.Receive)
	recvCancel()

	assertGateDelivery(t, "pre-restart", first, 2, payload)

	total := 1

	pubErr := make(chan error, 1)

	go func() {
		pubErr <- talker.Publish(ctx, topic, 2, false, payload, mqtt.Properties{})
	}()

	restartGateBroker(t, ctx)

	select {
	case midErr := <-pubErr:
		// Logged, not fatal: the publish may have completed before
		// the broker died, failed when its ack waiter was dropped
		// (QoS 2 in-flight state still replays on resume), or
		// completed through the replay. The drain below sees
		// whichever copies actually arrived.
		t.Logf("mid-flow publish across restart returned: %v", midErr)
	case <-time.After(90 * time.Second):
		t.Fatalf("mid-flow publish hung across broker restart")
	}

	waitForGate(t, ctx, "redial after broker restart", 90*time.Second, func() bool {
		return talker.Reconnects() >= 1 && listener.Reconnects() >= 1
	})

	total += drainGateTopic(t, topic, payload, listener.Receive)

	publishGateSync(t, ctx, "publish after restart", topic, payload, talker.Publish)

	total += drainGateTopic(t, topic, payload, listener.Receive)

	if total < 2 || total > 4 {
		t.Fatalf("deliveries = %d, want between 2 and 4 (see test doc)", total)
	}

	t.Logf("qos2 restart deliveries of one payload = %d", total)
}

// TestMQTTGateMTLSRoundTrip proves client certificates gate the broker.
//
// The 8884 listener requires a certificate signed by the test CA. A
// dial with the CA only must be refused; a dial presenting the
// committed client certificate (see gen-certs.sh) must round trip.
func TestMQTTGateMTLSRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)

	for _, name := range []string{"ca.pem", "client.pem", "client-key.pem"} {
		if _, err := os.Stat(certFile(name)); err != nil {
			t.Skipf("test %s absent, skipping mTLS gate (run gen-certs.sh): %v", name, err)
		}
	}

	gateDialTCP(t, brokerMTLSAddr())

	topic := gateUniqueTopic(t, "mtls")

	badCfg := mqtt.MqttConfig{
		BrokerURL: "mqtts://" + brokerMTLSAddr(),
		ClientID:  gateClientID(t, "mtls-nocert"),
		DomainID:  mqttGateDomain,
	}
	badCfg.TLS.CAFile = certFile("ca.pem")

	badConn, err := mqtt.Dial(ctx, badCfg)
	if err == nil {
		cerr := badConn.Close()

		t.Fatalf("dial without client certificate succeeded, want refusal (close: %v)", cerr)
	}

	cfg := mqtt.MqttConfig{
		BrokerURL: "mqtts://" + brokerMTLSAddr(),
		ClientID:  gateClientID(t, "mtls-listen"),
		DomainID:  mqttGateDomain,
	}
	cfg.TLS.CAFile = certFile("ca.pem")
	cfg.TLS.CertFile = certFile("client.pem")
	cfg.TLS.KeyFile = certFile("client-key.pem")

	listener, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial listener with client cert: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "mtls listener", listener)
	})

	err = listener.Subscribe(ctx, topic, 1)
	if err != nil {
		t.Fatalf("subscribe listener: %v", err)
	}

	cfg.ClientID = gateClientID(t, "mtls-talk")

	talker, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial talker with client cert: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "mtls talker", talker)
	})

	payload := []byte{0x16}

	err = talker.Publish(ctx, topic, 1, false, payload, mqtt.Properties{})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	recvCtx, recvCancel := context.WithTimeout(ctx, 15*time.Second)
	msg := receiveGateTopic(t, recvCtx, topic, listener.Receive)
	recvCancel()

	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload = %v, want %v", msg.Payload, payload)
	}
}

// TestMQTTGateQoSDowngradeCappedListener proves broker QoS capping live.
//
// The 1885 listener sets max_qos 1, so a QoS 2 subscription there is
// granted QoS 1 and a QoS 2 publish arriving from the uncapped plain
// listener must be delivered downgraded to QoS 1 with the payload
// intact, per the min(publish, subscription) delivery rule.
func TestMQTTGateQoSDowngradeCappedListener(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mqttGateTimeout)
	defer cancel()

	skipIfNoBroker(t, ctx)
	gateDialTCP(t, brokerAddr())
	gateDialTCP(t, brokerCappedAddr())

	topic := gateUniqueTopic(t, "qosdown")
	payload := []byte("concord-gate-qos-downgrade-payload")

	subscriber, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: brokerCappedAddr(),
		ClientID:  gateClientID(t, "qosdown-sub"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	})
	if err != nil {
		t.Fatalf("dial subscriber: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "capped subscriber", subscriber)
	})

	err = subscriber.Subscribe(ctx, topic, 2)
	if err != nil {
		t.Fatalf("subscribe subscriber: %v", err)
	}

	publisher, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: brokerAddr(),
		ClientID:  gateClientID(t, "qosdown-pub"),
		DomainID:  mqttGateDomain,
		QoS:       2,
	})
	if err != nil {
		t.Fatalf("dial publisher: %v", err)
	}

	t.Cleanup(func() {
		closeGateConn(t, "downgrade publisher", publisher)
	})

	err = publisher.Publish(ctx, topic, 2, false, payload, mqtt.Properties{})
	if err != nil {
		t.Fatalf("publish qos2: %v", err)
	}

	recvCtx, recvCancel := context.WithTimeout(ctx, 15*time.Second)
	msg := receiveGateTopic(t, recvCtx, topic, subscriber.Receive)
	recvCancel()

	if msg.QoS != 1 {
		t.Fatalf("delivered qos = %d, want downgraded 1", msg.QoS)
	}

	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload = %q, want %q", msg.Payload, payload)
	}
}
