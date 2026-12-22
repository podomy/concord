// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package mqtt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
)

// fakeBroker is a scripted TCP broker for wire level tests.
//
// It performs the CONNECT plus CONNACK handshake, acks every
// SUBSCRIBE, records client PUBLISH packets, and lets the test push
// broker PUBLISH packets back. All assertions on raw wire bytes pass
// through EncodePublish plus DecodePublish, so the test pins the
// exact bytes a real broker such as mosquitto would see.
type fakeBroker struct {
	listener net.Listener
	conn     net.Conn
	version  Version
	received chan PublishPacket
	sendErr  chan error
}

// serveFakeBroker starts one scripted session and returns its handle.
func serveFakeBroker(t *testing.T, version Version) *fakeBroker {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	broker := &fakeBroker{
		listener: listener,
		version:  version,
		received: make(chan PublishPacket, 32),
		sendErr:  make(chan error, 1),
	}

	go broker.serve()

	return broker
}

// serve runs the handshake plus packet loop for one client.
func (b *fakeBroker) serve() {
	conn, err := b.listener.Accept()
	if err != nil {
		b.sendErr <- fmt.Errorf("accept: %w", err)

		return
	}

	b.conn = conn

	if !serveHandshake(conn, b.version, b.sendErr) {
		return
	}

	for {
		packet, ok := nextServePacket(conn)
		if !ok {
			return
		}

		if packet == nil {
			continue
		}

		if packet[0]>>4 == packetPublish {
			if !servePublish(b, conn, packet) {
				return
			}

			continue
		}

		if !serveCommon(conn, b.version, packet) {
			return
		}
	}
}

// servePublish decodes one PUBLISH and queues it; false ends the session.
func servePublish(b *fakeBroker, conn net.Conn, packet []byte) bool {
	decoded, _, err := DecodePublish(b.version, packet)
	if err != nil {
		return true
	}

	if decoded.QoS == 1 {
		if !servePubAck(conn, decoded.PacketID) {
			return false
		}
	}

	b.received <- decoded

	return true
}

// serveCommon handles handshake packets shared by every script.
//
// It returns false when the session ends. PUBLISH packets return true
// for the caller to handle with its own decoder.
func serveCommon(raw net.Conn, version Version, packet []byte) bool {
	switch packet[0] >> 4 {
	case packetSubscribe:
		return serveSubscribe(raw, version, packet)
	case packetPingReq:
		return servePing(raw)
	case packetDisconnect:
		return false
	default:
		return true
	}
}

// writeConnAck sends one session accepted CONNACK for one version.
func writeConnAck(raw net.Conn, version Version) bool {
	var packet []byte

	if version == Version311 {
		packet = []byte{packetConnAck << 4, 0x02, 0x00, connackAccepted}
	} else {
		packet = []byte{packetConnAck << 4, 0x03, 0x00, connackAccepted, 0x00}
	}

	return writePacket(raw, packet) == nil
}

// serveHandshake runs the CONNECT plus CONNACK exchange.
func serveHandshake(conn net.Conn, version Version, sendErr chan error) bool {
	hello, err := readPacket(conn)
	if err != nil {
		sendErr <- fmt.Errorf("read connect: %w", err)

		return false
	}

	if len(hello) == 0 || hello[0]>>4 != packetConnect {
		sendErr <- fmt.Errorf("first packet type %d is not connect", hello[0]>>4)

		return false
	}

	if !writeConnAck(conn, version) {
		sendErr <- errors.New("mqtt: test write connack failed")

		return false
	}

	return true
}

// nextServePacket reads one packet; false ends the session loop.
func nextServePacket(raw net.Conn) ([]byte, bool) {
	packet, err := readPacket(raw)
	if err != nil {
		return nil, false
	}

	if len(packet) == 0 {
		return nil, true
	}

	return packet, true
}

// serveSubscribe acks one SUBSCRIBE with granted QoS 0.
func serveSubscribe(raw net.Conn, version Version, packet []byte) bool {
	return serveSubAck(raw, version, packet, 0x00)
}

// serveSubAck acks one SUBSCRIBE with one granted code.
func serveSubAck(raw net.Conn, version Version, packet []byte, granted byte) bool {
	id, err := subscribeID(packet)
	if err != nil {
		return true
	}

	var ack []byte

	if version == Version311 {
		ack = []byte{packetSubAck << 4, 0x03, byte(id >> 8), byte(id), granted} //nolint:gosec // G115: packet id halves always fit in one byte
	} else {
		ack = []byte{packetSubAck << 4, 0x04, byte(id >> 8), byte(id), 0x00, granted} //nolint:gosec // G115: packet id halves always fit in one byte
	}

	return writePacket(raw, ack) == nil
}

// servePubAck sends one PUBACK; false ends the session loop.
func servePubAck(raw net.Conn, id uint16) bool {
	ack, err := EncodePubAck(id)
	if err != nil {
		return false
	}

	return writePacket(raw, ack) == nil
}

// servePing answers one PINGREQ; false ends the session loop.
func servePing(raw net.Conn) bool {
	return writePacket(raw, []byte{packetPingResp << 4, 0x00}) == nil
}

// subscribeID extracts the packet id from one SUBSCRIBE.
func subscribeID(packet []byte) (uint16, error) {
	if len(packet) < 2 {
		return 0, errors.New("mqtt: test subscribe shorter than header") //nolint:wrapcheck // test helper sentinel
	}

	length, used, err := decodeVarint(packet[1:])
	if err != nil {
		return 0, err
	}

	body := packet[1+used:]

	if len(body) != int(length) || len(body) < 2 {
		return 0, errors.New("mqtt: test subscribe body mismatch") //nolint:wrapcheck // test helper sentinel
	}

	return uint16(body[0])<<8 | uint16(body[1]), nil
}

// push sends one broker PUBLISH to the client.
func (b *fakeBroker) push(topic string, props Properties, payload []byte) error {
	packet, err := EncodePublish(b.version, topic, 0, 0, false, props, payload)
	if err != nil {
		return err
	}

	return writePacket(b.conn, packet)
}

// close releases the listener plus the session.
func (b *fakeBroker) close(t *testing.T) {
	t.Helper()

	if b.conn != nil {
		if err := b.conn.Close(); err != nil {
			t.Logf("broker conn close: %v", err)
		}
	}

	if err := b.listener.Close(); err != nil {
		t.Logf("broker listener close: %v", err)
	}
}

// dialJoinedBackend dials the scripted broker and joins discovery.
func dialJoinedBackend(t *testing.T, ctx context.Context, broker *fakeBroker, cfg MqttConfig, participant string) *Backend {
	t.Helper()

	cfg.BrokerURL = "tcp://" + broker.listener.Addr().String()

	conn, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := NewWithConn(MqttConfig{TopicPrefix: "concord", DomainID: cfg.DomainID, Version: cfg.Version}, conn)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	t.Cleanup(func() {
		if cerr := backend.Close(); cerr != nil {
			t.Logf("backend close: %v", cerr)
		}
	})

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: participant, DomainID: cfg.DomainID})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	return backend
}

// awaitBrokerPublish receives one broker sample or fails the test.
func awaitBrokerPublish(t *testing.T, ctx context.Context, broker *fakeBroker, what string) PublishPacket {
	t.Helper()

	select {
	case seen := <-broker.received:
		return seen
	case <-ctx.Done():
		t.Fatalf("broker saw no %s", what)

		return PublishPacket{}
	}
}

// TestLiveBrokerRoundTrip proves client bytes against a scripted broker.
func TestLiveBrokerRoundTrip(t *testing.T) {
	t.Parallel()

	broker := serveFakeBroker(t, Version5)
	defer broker.close(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	join := MqttConfig{BrokerURL: "tcp://" + broker.listener.Addr().String(), ClientID: "concord-wire"}
	backend := dialJoinedBackend(t, ctx, broker, join, "wire")

	err := backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte{0x05},
		TypeHash:  "RIHS01_wire",
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	seen := awaitBrokerPublish(t, ctx, broker, "publish")

	assertBrokerData(t, seen, "concord/0/rt/chatter", "RIHS01_wire")

	err = backend.AnnounceEndpoint(ctx, "wire", KindData, "/chatter", "std_msgs__msg__String", "RIHS01_wire")
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	seen = awaitBrokerPublish(t, ctx, broker, "announce")
	assertBrokerAnnounce(t, seen, "concord/0/sdp/wire/rt/chatter")

	takeServiceReply(t, ctx, backend, broker)
	takeBrokerData(t, ctx, backend, broker)
}

// assertBrokerData checks one data publish arrived intact.
func assertBrokerData(t *testing.T, seen PublishPacket, topic, hash string) {
	t.Helper()

	if seen.Topic != topic {
		t.Fatalf("broker topic = %q, want %s", seen.Topic, topic)
	}

	if seen.Props.TypeHash != hash {
		t.Fatalf("broker hash = %q, want %q", seen.Props.TypeHash, hash)
	}
}

// assertBrokerAnnounce checks one retained announce arrived intact.
func assertBrokerAnnounce(t *testing.T, seen PublishPacket, topic string) {
	t.Helper()

	if seen.Topic != topic {
		t.Fatalf("announce topic = %q, want %s", seen.Topic, topic)
	}

	if !seen.Retained {
		t.Fatalf("announce retained is false, want true")
	}
}

// takeServiceReply pushes one broker reply and takes it as a client.
func takeServiceReply(t *testing.T, ctx context.Context, backend *Backend, broker *fakeBroker) {
	t.Helper()

	reply, err := EncodePublish(Version5, "concord/0/rr/add_two_ints", 0, 0, false, Properties{TypeHash: "RIHS01_svc"}, encodeEnvelope("my_pkg__srv__AddTwoInts", []byte{0x09}))
	if err != nil {
		t.Fatalf("encode reply: %v", err)
	}

	if err := writePacket(broker.conn, reply); err != nil {
		t.Fatalf("broker push: %v", err)
	}

	taken, err := backend.TakeService(ctx, ServiceRoleClient)
	if err != nil {
		t.Fatalf("take service: %v", err)
	}

	if taken.Service != "/add_two_ints" || taken.IsRequest {
		t.Fatalf("service = %+v, want /add_two_ints reply", taken)
	}

	if taken.TypeHash != "RIHS01_svc" {
		t.Fatalf("service hash = %q, want RIHS01_svc", taken.TypeHash)
	}
}

// takeBrokerData pushes one broker sample and takes it as data.
func takeBrokerData(t *testing.T, ctx context.Context, backend *Backend, broker *fakeBroker) {
	t.Helper()

	data, err := EncodePublish(Version5, "concord/0/rt/chatter", 0, 0, false, Properties{TypeHash: "RIHS01_wire"}, encodeEnvelope("std_msgs__msg__String", []byte{0x05}))
	if err != nil {
		t.Fatalf("encode data: %v", err)
	}

	if err := writePacket(broker.conn, data); err != nil {
		t.Fatalf("broker push data: %v", err)
	}

	msg, err := backend.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	if msg.TopicName != "/chatter" || msg.TypeHash != "RIHS01_wire" {
		t.Fatalf("take = %+v, want /chatter with hash", msg)
	}
}

// TestV311BrokerRoundTrip proves a 3.1.1 session drops the hash loudly.
func TestV311BrokerRoundTrip(t *testing.T) {
	t.Parallel()

	broker := serveFakeBroker(t, Version311)
	defer broker.close(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	backend := dialJoinedBackend(t, ctx, broker, MqttConfig{ClientID: "concord-v311", Version: Version311}, "wire311")

	err := backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte{0x05},
		TypeHash:  "RIHS01_wire",
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	seen := awaitBrokerPublish(t, ctx, broker, "publish")
	assertBrokerData(t, seen, "concord/0/rt/chatter", "")

	pushBrokerData(t, broker, "concord/0/rt/chatter")

	msg, err := backend.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take: %v", err)
	}

	if msg.TopicName != "/chatter" || msg.TypeHash != "" {
		t.Fatalf("take = %+v, want /chatter with empty hash", msg)
	}

	if msg.Leg != dataplane.LegData {
		t.Fatalf("leg = %q, want data", string(msg.Leg))
	}
}

// pushBrokerData pushes one envelope to the client through the broker.
func pushBrokerData(t *testing.T, broker *fakeBroker, topic string) {
	t.Helper()

	err := broker.push(topic, Properties{}, encodeEnvelope("std_msgs__msg__String", []byte{0x05}))
	if err != nil {
		t.Fatalf("broker push: %v", err)
	}
}

// serveRefusingBroker serves one session that refuses the subscribe.
func serveRefusingBroker(t *testing.T, listener net.Listener) {
	t.Helper()

	raw, err := listener.Accept()
	if err != nil {
		return
	}

	defer func() {
		if cerr := raw.Close(); cerr != nil {
			t.Logf("refused broker close: %v", cerr)
		}
	}()

	hello, err := readPacket(raw)
	if err != nil || len(hello) == 0 || hello[0]>>4 != packetConnect {
		return
	}

	if !writeConnAck(raw, Version5) {
		return
	}

	sub, err := readPacket(raw)
	if err != nil || len(sub) == 0 || sub[0]>>4 != packetSubscribe {
		return
	}

	id, err := subscribeID(sub)
	if err != nil {
		return
	}

	// Refuse with granted code 0x80 instead of a QoS grant.
	if err := writePacket(raw, []byte{packetSubAck << 4, 0x04, byte(id >> 8), byte(id), 0x00, 0x80}); err != nil { //nolint:gosec // G115: packet id halves always fit in one byte
		return
	}

	// Hold the session briefly so the client reads the refusal
	// instead of a socket error.
	time.Sleep(2 * time.Second)
}

// TestJoinRefusedSubscribe checks a refused SUBACK fails the join.
func TestJoinRefusedSubscribe(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	defer func() {
		if cerr := listener.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
	}()

	go serveRefusingBroker(t, listener)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := MqttConfig{BrokerURL: "tcp://" + listener.Addr().String(), ClientID: "concord-refused"}

	conn, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := NewWithConn(cfg, conn)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	defer func() {
		if cerr := backend.Close(); cerr != nil {
			t.Logf("backend close: %v", cerr)
		}
	}()

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "refused", DomainID: 0})
	if err == nil {
		t.Fatalf("join with refused subscribe succeeded, want error")
	}
}

func TestDialRejectsScheme(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	_, err := Dial(ctx, MqttConfig{BrokerURL: "ws://broker:80", ClientID: "x"})
	if err == nil {
		t.Fatalf("ws dial succeeded, want error")
	}

	_, err = parseBrokerAddr("  ")
	if err == nil {
		t.Fatalf("empty broker succeeded, want error")
	}

	endpoint, err := parseBrokerAddr("broker.local")
	if err != nil {
		t.Fatalf("bare host: %v", err)
	}

	if endpoint.addr != "broker.local:1883" {
		t.Fatalf("addr = %q, want broker.local:1883", endpoint.addr)
	}

	if endpoint.useTLS {
		t.Fatalf("plain host selected TLS, want plain")
	}

	if _, uerr := parseBrokerAddr("mqtt://user:pass@broker.local"); uerr == nil {
		t.Fatalf("userinfo broker succeeded, want error")
	}

	endpoint, err = parseBrokerAddr("mqtts://broker.local")
	if err != nil {
		t.Fatalf("mqtts host: %v", err)
	}

	if endpoint.addr != "broker.local:8883" {
		t.Fatalf("tls addr = %q, want broker.local:8883", endpoint.addr)
	}

	if !endpoint.useTLS {
		t.Fatalf("mqtts scheme missed TLS, want TLS")
	}
}

// dropBroker is a scripted broker that drops the first session mid sample.
//
// It completes the handshake, acks subscribes, records one QoS 1
// publish without acking, then closes the socket to force a client
// reconnect. The second session is served until the test ends.
type dropBroker struct {
	listener net.Listener
	version  Version
	firstID  chan uint16
	secondID chan uint16
	redup    chan bool
	subs     chan int
}

// serveDropBroker starts the dropping broker for one version.
func serveDropBroker(t *testing.T, version Version) *dropBroker {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	broker := &dropBroker{
		listener: listener,
		version:  version,
		firstID:  make(chan uint16, 1),
		secondID: make(chan uint16, 1),
		redup:    make(chan bool, 1),
		subs:     make(chan int, 8),
	}

	go broker.serve()

	return broker
}

// closeDropSession closes one scripted socket, logging failures.
func closeDropSession(raw net.Conn, what string) {
	if err := raw.Close(); err != nil {
		log.Printf("mqtt test: close failed %s: %v", what, err)
	}
}

// serve runs the drop script for exactly two sessions.
func (b *dropBroker) serve() {
	raw, err := b.listener.Accept()
	if err != nil {
		return
	}

	if !dropHandshake(raw, b.version) {
		closeDropSession(raw, "handshake")

		return
	}

	for {
		packet, ok := nextServePacket(raw)
		if !ok {
			closeDropSession(raw, "drop session")

			return
		}

		if packet == nil {
			continue
		}

		if packet[0]>>4 == packetPublish {
			decoded, _, err := DecodePublish(b.version, packet)
			if err != nil {
				continue
			}

			b.firstID <- decoded.PacketID
			// Drop without PUBACK to force a client reconnect.
			closeDropSession(raw, "drop")

			b.serveSecond()

			return
		}

		if !serveCommon(raw, b.version, packet) {
			return
		}
	}
}

// serveSecond serves the reconnected session until the test closes it.
func (b *dropBroker) serveSecond() {
	raw, err := b.listener.Accept()
	if err != nil {
		return
	}

	defer func() {
		closeDropSession(raw, "second session")
	}()

	if !dropHandshake(raw, b.version) {
		return
	}

	subs := 0

	for {
		packet, ok := nextServePacket(raw)
		if !ok {
			return
		}

		if packet == nil {
			continue
		}

		if packet[0]>>4 == packetPublish {
			if !serveResend(raw, b, packet) {
				return
			}

			return
		}

		if !serveCommon(raw, b.version, packet) {
			return
		}

		subs++
		b.subs <- subs
	}
}

// serveResend records one republish and acks it.
func serveResend(raw net.Conn, b *dropBroker, packet []byte) bool {
	decoded, _, err := DecodePublish(b.version, packet)
	if err != nil {
		return true
	}

	b.secondID <- decoded.PacketID
	b.redup <- decoded.Dup

	ack, err := EncodePubAck(decoded.PacketID)
	if err != nil {
		return false
	}

	return writePacket(raw, ack) == nil
}

// dropHandshake runs the CONNECT plus CONNACK exchange.
func dropHandshake(raw net.Conn, version Version) bool {
	hello, err := readPacket(raw)
	if err != nil {
		return false
	}

	if len(hello) == 0 || hello[0]>>4 != packetConnect {
		return false
	}

	return writeConnAck(raw, version)
}

// TestReconnectRepublishesUnacked checks a v5 drop redials with DUP.
func TestReconnectRepublishesUnacked(t *testing.T) {
	t.Parallel()

	reconnectDropRoundTrip(t, Version5)
}

// TestReconnectV311RepublishesUnacked checks a 3.1.1 drop redials with DUP.
func TestReconnectV311RepublishesUnacked(t *testing.T) {
	t.Parallel()

	reconnectDropRoundTrip(t, Version311)
}

// awaitBrokerUint16 receives one broker id or fails the test.
func awaitBrokerUint16(t *testing.T, ctx context.Context, ch <-chan uint16, what string) uint16 {
	t.Helper()

	select {
	case id := <-ch:
		return id
	case <-ctx.Done():
		t.Fatalf("broker sent no %s", what)

		return 0
	}
}

// awaitBrokerBool receives one broker flag or fails the test.
func awaitBrokerBool(t *testing.T, ctx context.Context, ch <-chan bool, what string) bool {
	t.Helper()

	select {
	case flag := <-ch:
		return flag
	case <-ctx.Done():
		t.Fatalf("broker sent no %s", what)

		return false
	}
}

// awaitPublishAck waits for one publish result or fails the test.
func awaitPublishAck(t *testing.T, ctx context.Context, ch <-chan error) {
	t.Helper()

	select {
	case err := <-ch:
		if err != nil {
			t.Fatalf("publish: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("publish never acked after reconnect")
	}
}

// reconnectDropRoundTrip runs the drop script for one version.
func reconnectDropRoundTrip(t *testing.T, version Version) {
	t.Helper()

	broker := serveDropBroker(t, version)

	defer func() {
		if err := broker.listener.Close(); err != nil {
			t.Logf("drop listener close: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := Dial(ctx, MqttConfig{BrokerURL: "tcp://" + broker.listener.Addr().String(), ClientID: "concord-redial", QoS: 1, Version: version})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := NewWithConn(MqttConfig{TopicPrefix: "concord", QoS: 1, DomainID: 0, Version: version}, conn)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	defer func() {
		cerr := backend.Close()
		if cerr != nil {
			t.Errorf("close: %v", cerr)
		}
	}()

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "redial", DomainID: 0})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	publishErr := make(chan error, 1)

	go func() {
		publishErr <- backend.PublishBytes(ctx, dataplane.OutgoingMessage{
			TopicName: "/chatter",
			TypeName:  "std_msgs__msg__String",
			Payload:   []byte{0x05},
		})
	}()

	first := awaitBrokerUint16(t, ctx, broker.firstID, "first publish")
	second := awaitBrokerUint16(t, ctx, broker.secondID, "republish after drop")
	redup := awaitBrokerBool(t, ctx, broker.redup, "dup flag")
	awaitPublishAck(t, ctx, publishErr)

	if first != second {
		t.Fatalf("republish id = %d, want %d", second, first)
	}

	if !redup {
		t.Fatalf("republish dup is false, want true")
	}

	if got := conn.Reconnects(); got != 1 {
		t.Fatalf("reconnects = %d, want 1", got)
	}
}

// serveSilentConn serves one session that never answers publishes or pings.
func serveSilentConn(t *testing.T, raw net.Conn) {
	t.Helper()

	defer func() {
		if err := raw.Close(); err != nil {
			t.Logf("silent session close: %v", err)
		}
	}()

	if !serveSilentHandshake(raw) {
		return
	}

	for {
		if !serveSilentPacket(t, raw) {
			return
		}
	}
}

// serveSilentHandshake runs the CONNECT plus CONNACK exchange.
func serveSilentHandshake(raw net.Conn) bool {
	hello, err := readPacket(raw)
	if err != nil || len(hello) == 0 || hello[0]>>4 != packetConnect {
		return false
	}

	return writeConnAck(raw, Version5)
}

// serveSilentPacket acks one SUBSCRIBE and drops everything else.
func serveSilentPacket(t *testing.T, raw net.Conn) bool {
	t.Helper()

	packet, err := readPacket(raw)
	if err != nil {
		return false
	}

	if len(packet) == 0 || packet[0]>>4 != packetSubscribe {
		return true
	}

	id, err := subscribeID(packet)
	if err != nil {
		return true
	}

	ack := []byte{packetSubAck << 4, 0x04, byte(id >> 8), byte(id), 0x00, 0x00} //nolint:gosec // G115: packet id halves always fit in one byte

	return writePacket(raw, ack) == nil
}

// startSilentBroker serves silent sessions until the test ends.
func startSilentBroker(t *testing.T) (string, func()) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}

			go serveSilentConn(t, raw)
		}
	}()

	return "tcp://" + listener.Addr().String(), func() {
		if err := listener.Close(); err != nil {
			t.Logf("listener close: %v", err)
		}
	}
}

// waitForReconnect fails unless the backend redials before the timeout.
func waitForReconnect(t *testing.T, ctx context.Context, conn *netConn, what string) {
	t.Helper()

	deadline := time.Now().Add(20 * time.Second)

	for conn.Reconnects() < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect for %s", what)
		}

		select {
		case <-ctx.Done():
			t.Fatalf("reconnect wait: %v", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// TestWatchdogReconnectsSilentBroker checks half-open links redial.
func TestWatchdogReconnectsSilentBroker(t *testing.T) {
	t.Parallel()

	addr, stop := startSilentBroker(t)
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg := MqttConfig{BrokerURL: addr, ClientID: "concord-watchdog", QoS: 0, KeepAliveSecs: 1}
	conn, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := NewWithConn(MqttConfig{TopicPrefix: "concord", DomainID: 0, QoS: 0, KeepAliveSecs: 1}, conn)
	if err != nil {
		t.Fatalf("new backend: %v", err)
	}

	defer func() {
		if cerr := backend.Close(); cerr != nil {
			t.Logf("backend close: %v", cerr)
		}
	}()

	if err := backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "watchdog", DomainID: 0}); err != nil {
		t.Fatalf("join: %v", err)
	}

	waitForReconnect(t, ctx, conn, "silent broker")
}

// TestInflightCapRejectsOverflow checks the unacked bounded publish queue.
func TestInflightCapRejectsOverflow(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	var err error

	for i := range maxInflight {
		_, _, err = conn.registerInflight(uint16(i+1), "/chatter", 1, false, []byte{0x01}, Properties{})
		if err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
	}

	if _, _, err = conn.registerInflight(maxInflight+1, "/chatter", 1, false, []byte{0x01}, Properties{}); err == nil {
		t.Fatalf("overflowed inflight accepted, want error")
	}
}

// TestReceiveQueueEvictsOldest checks a fast broker cannot grow memory.
func TestReceiveQueueEvictsOldest(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}
	conn.wake = sync.NewCond(&conn.mu)

	for range maxNetQueue + 10 {
		conn.pushPublish(PublishPacket{Topic: "concord/0/rt/a", QoS: 0})
	}

	conn.mu.Lock()
	length := len(conn.queue)
	dropped := conn.dropped
	conn.mu.Unlock()

	if length != maxNetQueue {
		t.Fatalf("queue = %d, want %d", length, maxNetQueue)
	}

	if dropped != 10 {
		t.Fatalf("dropped = %d, want 10", dropped)
	}

	if got := conn.Dropped(); got != 10 {
		t.Fatalf("Dropped() = %d, want 10", got)
	}
}

// TestNextPacketIDSkipsLive checks IDs in use are never returned.
func TestNextPacketIDSkipsLive(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	first, err := conn.nextPacketID()
	if err != nil {
		t.Fatalf("nextPacketID: %v", err)
	}
	conn.waiters[first] = make(chan error, 1)
	conn.inflight[first+1] = pendingPublish{}

	second, err := conn.nextPacketID()
	if err != nil {
		t.Fatalf("nextPacketID: %v", err)
	}
	if second == first || second == first+1 {
		t.Fatalf("nextPacketID = %d reuses live %d or %d", second, first, first+1)
	}

	if _, _, err := conn.registerInflight(first, "/a", 1, false, []byte{0x01}, Properties{}); err == nil {
		t.Fatalf("register collided id succeeded, want error")
	}
}

// serveUnsubAckScript answers one UNSUBSCRIBE with a coded UNSUBACK.
func serveUnsubAckScript(raw net.Conn, wantFilter string, code byte) error {
	packet, err := readPacket(raw)
	if err != nil {
		return err
	}

	id, filter, err := DecodeUnsubscribe(Version5, packet)
	if err != nil {
		return err
	}

	if filter != wantFilter {
		return errors.New("mqtt: test unsubscribe filter mismatch") //nolint:wrapcheck // test helper sentinel
	}

	ack, err := EncodeUnsubAck(Version5, id, code)
	if err != nil {
		return err
	}

	return writePacket(raw, ack)
}

// serveUnsubBroker runs one scripted session answering UNSUBSCRIBE.
func serveUnsubBroker(t *testing.T, code byte) (string, <-chan error) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	t.Cleanup(func() {
		if cerr := listener.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
	})

	done := make(chan error, 1)

	go func() {
		raw, err := listener.Accept()
		if err != nil {
			done <- err

			return
		}
		defer func() {
			if cerr := raw.Close(); cerr != nil {
				t.Logf("script close: %v", cerr)
			}
		}()

		if !serveHandshake(raw, Version5, make(chan error, 1)) {
			done <- errQoS2Handshake

			return
		}

		done <- serveUnsubAckScript(raw, "concord/0/rt/#", code)
	}()

	return "tcp://" + listener.Addr().String(), done
}

// dialUnsubConn dials one live session against a scripted listener.
func dialUnsubConn(t *testing.T, ctx context.Context, addr, clientID string) *netConn {
	t.Helper()

	conn, err := Dial(ctx, MqttConfig{BrokerURL: addr, ClientID: clientID})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	t.Cleanup(func() {
		if cerr := conn.Close(); cerr != nil {
			t.Logf("conn close: %v", cerr)
		}
	})

	conn.mu.Lock()
	conn.filters["concord/0/rt/#"] = 0
	conn.mu.Unlock()

	return conn
}

// awaitUnsubScript fails unless one scripted session ends cleanly.
func awaitUnsubScript(t *testing.T, ctx context.Context, done <-chan error, what string) {
	t.Helper()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-ctx.Done():
		t.Fatalf("%s never finished", what)
	}
}

// checkFilterGone fails if the filter survived the unsubscribe.
func checkFilterGone(t *testing.T, conn *netConn, filter string) {
	t.Helper()

	conn.mu.Lock()
	_, kept := conn.filters[filter]
	conn.mu.Unlock()

	if kept {
		t.Fatalf("filter survived unsubscribe, want removed")
	}
}

// TestNetConnUnsubscribe proves UNSUBSCRIBE plus UNSUBACK over TCP.
func TestNetConnUnsubscribe(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	addr, done := serveUnsubBroker(t, 0x00)
	conn := dialUnsubConn(t, ctx, addr, "concord-unsub")

	if err := conn.Unsubscribe(ctx, "concord/0/rt/#"); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}

	awaitUnsubScript(t, ctx, done, "unsubscribe script")
	checkFilterGone(t, conn, "concord/0/rt/#")
}

// TestNetConnUnsubscribeRefused proves a refused UNSUBACK fails loudly.
func TestNetConnUnsubscribeRefused(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	addr, done := serveUnsubBroker(t, 0x80)
	conn := dialUnsubConn(t, ctx, addr, "concord-unsub-ref")

	if err := conn.Unsubscribe(ctx, "concord/0/rt/#"); err == nil {
		t.Fatalf("refused unsubscribe succeeded, want error")
	}

	awaitUnsubScript(t, ctx, done, "unsubscribe script")
}

// TestReadSubscribeAckBoundsBuffer proves mid-resume floods stay capped.
func TestReadSubscribeAckBoundsBuffer(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()

	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}

		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}
	})

	const total = maxNetQueue + 100

	go floodResumePipe(t, server, total)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	buf := &resumeBuffer{}

	got, _, err := readSubscribeAck(ctx, client, Version5, 9, buf)
	if err != nil {
		t.Fatalf("read subscribe ack: %v", err)
	}

	if got != 9 {
		t.Fatalf("suback id = %d, want 9", got)
	}

	if len(buf.held) != maxNetQueue {
		t.Fatalf("buffered = %d, want capped %d", len(buf.held), maxNetQueue)
	}

	if buf.dropped != 100 {
		t.Fatalf("dropped = %d, want 100 counted", buf.dropped)
	}
}

// TestResumeBufferByteCapCumulative proves the byte bound applies
// across the whole buffer, not per packet or per subscribe.
func TestResumeBufferByteCapCumulative(t *testing.T) {
	t.Parallel()

	buf := &resumeBuffer{}
	packet := make([]byte, 8<<20)

	for range 40 {
		buf.admitPacket(packet)
	}

	wantHeld := maxQueuedBytes / (8 << 20)

	if len(buf.held) != wantHeld {
		t.Fatalf("held = %d, want byte-capped %d", len(buf.held), wantHeld)
	}

	if buf.bytes != maxQueuedBytes {
		t.Fatalf("bytes = %d, want capped %d", buf.bytes, maxQueuedBytes)
	}

	if buf.dropped != 40-wantHeld {
		t.Fatalf("dropped = %d, want %d counted past byte cap", buf.dropped, 40-wantHeld)
	}
}

// floodResumeSubscribePeer answers subscribes on server, flooding
// perSub packets before each SUBACK.
func floodResumeSubscribePeer(t *testing.T, server net.Conn, subscribes, perSub int) {
	t.Helper()

	for range subscribes {
		subPacket, err := readPacket(server)
		if err != nil {
			t.Logf("peer read subscribe: %v", err)

			return
		}

		for range perSub {
			packet, err := EncodePublish(Version5, "concord/0/rt/a", 0, 0, false, Properties{}, []byte{0x01})
			if err != nil {
				t.Logf("peer encode: %v", err)

				return
			}

			if err := writePacket(server, packet); err != nil {
				return
			}
		}

		if !serveSubAck(server, Version5, subPacket, 0x00) {
			return
		}
	}
}

// TestResubscribeAllCumulativeBound proves mid-resume floods are
// bounded cumulatively across filters: two subscribes flooding 700
// packets each hold at most maxNetQueue total, not per filter.
func TestResubscribeAllCumulativeBound(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()

	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}

		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}
	})

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	go floodResumeSubscribePeer(t, server, 2, 700)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	buf := &resumeBuffer{}
	filters := map[string]byte{"concord/0/rt/#": 0, "concord/0/sdp/#": 0}

	err := conn.resubscribeAll(ctx, client, filters, buf)
	if err != nil {
		t.Fatalf("resubscribe all: %v", err)
	}

	if len(buf.held) != maxNetQueue {
		t.Fatalf("held = %d, want cumulative cap %d across filters", len(buf.held), maxNetQueue)
	}

	if want := 1400 - maxNetQueue; buf.dropped != want {
		t.Fatalf("dropped = %d, want %d counted past cumulative cap", buf.dropped, want)
	}

	if buf.bytes > maxQueuedBytes {
		t.Fatalf("bytes = %d, want <= cap %d", buf.bytes, maxQueuedBytes)
	}
}

// TestRegisterInflightDuringResumeRejected proves registration
// during a resume registers nothing (no stranded inflight), and
// the wait-retry helper registers once the resume ends.
func TestRegisterInflightDuringResumeRejected(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}
	conn.setResuming(true)

	_, _, err := conn.registerInflight(7, "concord/0/rt/a", 1, false, []byte{0x01}, Properties{})
	if !errors.Is(err, errResumeInProgress) {
		t.Fatalf("register during resume err = %v, want errResumeInProgress", err)
	}

	conn.mu.Lock()
	inflightLen := len(conn.inflight)
	waitersLen := len(conn.waiters)
	conn.mu.Unlock()

	if inflightLen != 0 || waitersLen != 0 {
		t.Fatalf("register during resume stranded inflight=%d waiters=%d, want 0/0", inflightLen, waitersLen)
	}

	type registerResult struct {
		cleanup func()
		err     error
	}

	done := make(chan registerResult, 1)

	go func() {
		_, cleanup, rerr := conn.registerInflightWithResumeWait(context.Background(), 7, "concord/0/rt/a", 1, false, []byte{0x01}, Properties{})
		done <- registerResult{cleanup: cleanup, err: rerr}
	}()

	// Let the helper fail its first registration and park in
	// waitResume, then end the resume: the retry must register.
	time.Sleep(50 * time.Millisecond)
	conn.setResuming(false)

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("wait-retry register: %v", res.err)
		}

		defer res.cleanup()
	case <-time.After(5 * time.Second):
		t.Fatalf("wait-retry register never returned after resume ended")
	}

	conn.mu.Lock()
	_, kept := conn.inflight[7]
	conn.mu.Unlock()

	if !kept {
		t.Fatalf("retry after resume did not register inflight")
	}
}

// TestSubscribeOnceDuringResumeRejected proves subscribe waiter
// registration during a resume registers no waiter.
func TestSubscribeOnceDuringResumeRejected(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		filters:  make(map[string]byte),
	}
	conn.setResuming(true)

	err := conn.subscribeOnce(context.Background(), "concord/0/rt/#", 0)
	if !errors.Is(err, errResumeInProgress) {
		t.Fatalf("subscribeOnce during resume err = %v, want errResumeInProgress", err)
	}

	conn.mu.Lock()
	waitersLen := len(conn.waiters)
	conn.mu.Unlock()

	if waitersLen != 0 {
		t.Fatalf("subscribeOnce during resume stranded %d waiters, want 0", waitersLen)
	}
}

// floodResumePipe writes count tiny publishes plus one SUBACK.
func floodResumePipe(t *testing.T, server net.Conn, count int) {
	t.Helper()

	for range count {
		packet, err := EncodePublish(Version5, "concord/0/rt/a", 0, 0, false, Properties{}, []byte{0x01})
		if err != nil {
			t.Logf("encode: %v", err)

			return
		}

		if err := writePacket(server, packet); err != nil {
			return
		}
	}

	suback := []byte{packetSubAck << 4, 0x04, 0x00, 0x09, 0x00, 0x00}

	if err := writePacket(server, suback); err != nil {
		t.Logf("suback write: %v", err)
	}
}

// serveSilentPublish reads one PUBLISH then holds the session open
// without ever acking it, so the client publish blocks.
func serveSilentPublish(t *testing.T, raw net.Conn, firstID chan<- uint16) error {
	t.Helper()

	decoded, err := readQoS2Publish(raw)
	if err != nil {
		return err
	}

	firstID <- decoded.PacketID
	time.Sleep(30 * time.Second)

	return nil
}

// serveSilentPublishConn runs one scripted session that reads a PUBLISH
// and then holds the connection open without ever acking it.
func serveSilentPublishConn(t *testing.T, listener net.Listener, firstID chan<- uint16, done chan<- error) {
	t.Helper()

	raw, err := listener.Accept()
	if err != nil {
		done <- err

		return
	}
	defer func() {
		if cerr := raw.Close(); cerr != nil {
			t.Logf("script close: %v", cerr)
		}
	}()

	if !serveHandshake(raw, Version5, make(chan error, 1)) {
		done <- errQoS2Handshake

		return
	}

	done <- serveSilentPublish(t, raw, firstID)
}

// awaitSilentPublishID fails unless the broker saw the client publish.
func awaitSilentPublishID(t *testing.T, ctx context.Context, firstID <-chan uint16) {
	t.Helper()

	select {
	case id := <-firstID:
		if id == 0 {
			t.Fatalf("broker saw zero packet id")
		}
	case <-ctx.Done():
		t.Fatalf("broker never saw the publish")
	}
}

// awaitBlockedPublishFails fails unless Close unblocks the publish.
func awaitBlockedPublishFails(t *testing.T, ctx context.Context, publishErr <-chan error) {
	t.Helper()

	select {
	case err := <-publishErr:
		if err == nil {
			t.Fatalf("blocked publish succeeded across close, want error")
		}

		if !errors.Is(err, dataplane.ErrBackendClosed) {
			t.Fatalf("blocked publish err = %v, want %v", err, dataplane.ErrBackendClosed)
		}
	case <-ctx.Done():
		t.Fatalf("blocked publish never returned after close")
	}
}

// TestCloseFailsBlockedPublish proves Close unblocks waiting publishes.
func TestCloseFailsBlockedPublish(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	defer func() {
		if cerr := listener.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
	}()

	firstID := make(chan uint16, 1)
	done := make(chan error, 1)

	go serveSilentPublishConn(t, listener, firstID, done)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := Dial(ctx, MqttConfig{BrokerURL: "tcp://" + listener.Addr().String(), ClientID: "concord-close-wait"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	publishErr := make(chan error, 1)

	go func() {
		publishErr <- conn.Publish(ctx, "concord/0/rt/a", 1, false, []byte{0x01}, Properties{})
	}()

	awaitSilentPublishID(t, ctx, firstID)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitBlockedPublishFails(t, ctx, publishErr)

	select {
	case err := <-done:
		if err != nil {
			t.Logf("script ended: %v", err)
		}
	case <-time.After(time.Second):
	}
}

// TestSubscribeRefusedDropsFilter proves a refused SUBSCRIBE leaves no
// resubscribe entry behind to retry forever.
func TestSubscribeRefusedDropsFilter(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	defer func() {
		if cerr := listener.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
	}()

	go serveRefusingBroker(t, listener)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := Dial(ctx, MqttConfig{BrokerURL: "tcp://" + listener.Addr().String(), ClientID: "concord-refused-sub"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	defer func() {
		if cerr := conn.Close(); cerr != nil {
			t.Logf("conn close: %v", cerr)
		}
	}()

	if err := conn.Subscribe(ctx, "concord/0/rt/#", 0); err == nil {
		t.Fatalf("refused subscribe succeeded, want error")
	}

	conn.mu.Lock()
	_, kept := conn.filters["concord/0/rt/#"]
	conn.mu.Unlock()

	if kept {
		t.Fatalf("refused filter kept, want dropped")
	}
}

// TestAckPublishIgnoresForeignID proves a PUBACK only completes a
// tracked QoS 1 waiter, never a subscribe or unknown waiter.
func TestAckPublishIgnoresForeignID(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	foreign := make(chan error, 1)
	conn.waiters[9] = foreign
	cleanup := func() {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		delete(conn.waiters, 9)
	}
	defer cleanup()

	conn.ackPublish(9, nil)

	select {
	case err := <-foreign:
		t.Fatalf("foreign waiter completed with %v, want silence", err)
	default:
	}

	ack, release, err := conn.registerInflight(7, "/a", 1, false, []byte{0x01}, Properties{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer release()

	conn.ackPublish(7, nil)

	select {
	case err := <-ack:
		if err != nil {
			t.Fatalf("own waiter failed: %v", err)
		}
	default:
		t.Fatalf("own waiter not completed")
	}
}

// TestLegBufferCapsOverflow proves cross-leg buffers evict oldest
// with counting instead of growing without bound.
func TestLegBufferCapsOverflow(t *testing.T) {
	t.Parallel()

	backend := &Backend{}

	for range maxLegPending + 10 {
		backend.stageLegSample(dataplane.IncomingMessage{TopicName: "/a"})
	}

	if len(backend.dataPending) != maxLegPending {
		t.Fatalf("data pending = %d, want capped %d", len(backend.dataPending), maxLegPending)
	}

	if backend.dropped != 10 {
		t.Fatalf("dropped = %d, want 10 counted", backend.dropped)
	}

	for range maxLegPending + 4 {
		backend.stageSvcSample(serviceSample{rosTopic: "/s"})
	}

	if len(backend.svcPending) != maxLegPending {
		t.Fatalf("svc pending = %d, want capped %d", len(backend.svcPending), maxLegPending)
	}

	if backend.dropped != 14 {
		t.Fatalf("dropped = %d, want 14 counted", backend.dropped)
	}
}

// TestAbsorbResumeLeftoversDispatches proves buffered publishes survive
// a failed resume instead of being dropped with the fresh socket.
func TestAbsorbResumeLeftoversDispatches(t *testing.T) {
	t.Parallel()

	conn := &netConn{version: Version5}
	conn.wake = sync.NewCond(&conn.mu)

	packet, err := EncodePublish(Version5, "concord/0/rt/a", 0, 0, false, Properties{}, []byte{0x01})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	ctx := context.Background()
	conn.absorbResumeLeftovers(ctx, [][]byte{packet, {0x01}}, 2)

	if got := conn.Dropped(); got != 2 {
		t.Fatalf("dropped = %d, want counted overrun 2", got)
	}

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive buffered: %v", err)
	}

	if msg.Topic != "concord/0/rt/a" {
		t.Fatalf("topic = %q, want buffered publish", msg.Topic)
	}
}

// TestAbandonInflightKeepsNewerEntry proves a stale cancel cannot drop
// a newer sample that reused the packet id.
func TestAbandonInflightKeepsNewerEntry(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	ackOld, cleanupOld, err := conn.registerInflight(7, "/a", 1, false, []byte{0x01}, Properties{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	defer cleanupOld()

	conn.ackPublish(7, nil)

	select {
	case err := <-ackOld:
		if err != nil {
			t.Fatalf("old waiter failed: %v", err)
		}
	default:
		t.Fatalf("old waiter not completed")
	}

	ackNew, cleanupNew, err := conn.registerInflight(7, "/b", 1, false, []byte{0x02}, Properties{})
	if err != nil {
		t.Fatalf("re-register: %v", err)
	}

	defer cleanupNew()
	_ = ackNew

	conn.abandonInflight(7, ackOld)

	conn.mu.Lock()
	sample, ok := conn.inflight[7]
	conn.mu.Unlock()

	if !ok {
		t.Fatalf("stale abandon deleted the newer inflight entry")
	}

	if sample.topic != "/b" {
		t.Fatalf("inflight topic = %q, want /b", sample.topic)
	}
}

// TestAckPubCompIgnoresWrongPhase proves a PUBCOMP only completes a
// QoS 2 sample that is actually awaiting it.
func TestAckPubCompIgnoresWrongPhase(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
	}

	ack, cleanup, err := conn.registerInflight(9, "/a", 1, false, []byte{0x01}, Properties{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	defer cleanup()

	conn.ackPubComp(9, nil)

	select {
	case err := <-ack:
		t.Fatalf("qos1 waiter completed by pubcomp: %v", err)
	default:
	}

	conn.ackPubComp(10, nil)
}

// TestQoS2WriteFailureKeepsInflight proves a failed QoS 2 write keeps
// the slot for resume replay instead of stranding the broker half-state.
func TestQoS2WriteFailureKeepsInflight(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()

	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}

		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}
	})

	// Close the server end so writes fail.
	if err := server.Close(); err != nil {
		t.Fatalf("close server: %v", err)
	}

	conn := &netConn{
		version:  Version5,
		conn:     client,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		qos2recv: make(map[uint16]struct{}),
		filters:  make(map[string]byte),
	}
	conn.wake = sync.NewCond(&conn.mu)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := conn.publishQoS2(ctx, "concord/0/rt/a", 2, false, []byte{0x01}, Properties{})
	if err == nil {
		t.Fatalf("publish over broken pipe succeeded, want error")
	}

	conn.mu.Lock()
	_, kept := conn.inflight[1]
	conn.mu.Unlock()

	if !kept {
		t.Fatalf("qos2 write failure abandoned the slot, want kept for resume")
	}
}

// Inbound QoS 2 tracking is bounded: a broker that publishes forever
// without PUBREL stops growing the set, while acks and enqueueing
// continue for every id.
func TestReceiveQoS2CapsTrackedIDs(t *testing.T) {
	t.Parallel()

	conn := &netConn{
		version:  Version5,
		qos2recv: make(map[uint16]struct{}),
	}
	conn.wake = sync.NewCond(&conn.mu)

	for id := 1; id <= maxQoS2Recv+10; id++ {
		conn.receiveQoS2(PublishPacket{Topic: "concord/0/rt/a", QoS: 2, PacketID: uint16(id)})
	}

	conn.mu.Lock()
	tracked := len(conn.qos2recv)
	conn.mu.Unlock()
	if tracked != maxQoS2Recv {
		t.Fatalf("tracked = %d, want cap %d", tracked, maxQoS2Recv)
	}
}

// Close wipes the password and will payload so session secrets do not
// linger in heap memory after teardown.
func TestCloseZeroesSecrets(t *testing.T) {
	t.Parallel()

	_, stop := context.WithCancel(context.Background())
	client, server := net.Pipe()
	defer server.Close() //nolint:errcheck // best-effort test cleanup
	go func() {
		_, _ = io.Copy(io.Discard, server) //nolint:errcheck // drain only, goodbye bytes unchecked
	}()
	conn := &netConn{
		conn: client,
		connect: ConnectOptions{
			Username:    "fleet",
			Password:    []byte("s3cret"),
			WillTopic:   "fleet/down",
			WillPayload: []byte("gone"),
		},
		stop:     stop,
		pingStop: make(chan struct{}),
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		qos2recv: make(map[uint16]struct{}),
	}
	conn.wake = sync.NewCond(&conn.mu)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	for i, b := range conn.connect.Password {
		if b != 0 {
			t.Fatalf("password byte %d not cleared: %x", i, b)
		}
	}
	for i, b := range conn.connect.WillPayload {
		if b != 0 {
			t.Fatalf("will payload byte %d not cleared: %x", i, b)
		}
	}
	if conn.connect.Username != "fleet" {
		t.Fatalf("username = %q, want fleet (only secrets are wiped)", conn.connect.Username)
	}
}

// errFakeHalfWrite marks the scripted partial-write failure.
var errFakeHalfWrite = errors.New("mqtt test: half write then error")

// halfWriteConn is a fake socket whose first write accepts a prefix
// then fails, recording only accepted bytes.
type halfWriteConn struct {
	mu        sync.Mutex
	calls     int
	accepted  []byte
	closed    bool
	zeroFirst bool
}

// Write records the accepted prefix; the first call fails halfway
// (or at zero bytes when zeroFirst is set).
func (c *halfWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.calls++

	if c.calls == 1 && c.zeroFirst {
		return 0, fmt.Errorf("mqtt test: half write: %w", errFakeHalfWrite)
	}

	if c.calls == 1 {
		n := min(3, len(p))

		c.accepted = append(c.accepted, p[:n]...)

		return n, fmt.Errorf("mqtt test: half write: %w", errFakeHalfWrite)
	}

	c.accepted = append(c.accepted, p...)

	return len(p), nil
}

// Read is unsupported for the fake socket.
func (c *halfWriteConn) Read([]byte) (int, error) { return 0, io.EOF }

// Close marks the fake socket closed.
func (c *halfWriteConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true

	return nil
}

// LocalAddr is unsupported for the fake socket.
func (c *halfWriteConn) LocalAddr() net.Addr { return nil }

// RemoteAddr is unsupported for the fake socket.
func (c *halfWriteConn) RemoteAddr() net.Addr { return nil }

// SetDeadline is a no-op for the fake socket.
func (c *halfWriteConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline is a no-op for the fake socket.
func (c *halfWriteConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline is a no-op for the fake socket.
func (c *halfWriteConn) SetWriteDeadline(time.Time) error { return nil }

// snapshot returns the fake call count, accepted bytes, and close bit.
func (c *halfWriteConn) snapshot() (int, []byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.calls, append([]byte(nil), c.accepted...), c.closed
}

// pingFakeConn is a recording socket whose writes always succeed.
//
// Unlike halfWriteConn (scripted to fail its first write) this fake
// suits ping-loop tests that observe PINGREQ bytes: every write
// lands in accepted verbatim.
type pingFakeConn struct {
	mu       sync.Mutex
	accepted []byte
}

// Write records p verbatim and reports it fully written.
func (c *pingFakeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.accepted = append(c.accepted, p...)

	return len(p), nil
}

// Read is unsupported for the fake socket.
func (c *pingFakeConn) Read([]byte) (int, error) { return 0, io.EOF }

// Close is a no-op for the fake socket.
func (c *pingFakeConn) Close() error { return nil }

// LocalAddr is unsupported for the fake socket.
func (c *pingFakeConn) LocalAddr() net.Addr { return nil }

// RemoteAddr is unsupported for the fake socket.
func (c *pingFakeConn) RemoteAddr() net.Addr { return nil }

// SetDeadline is a no-op for the fake socket.
func (c *pingFakeConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline is a no-op for the fake socket.
func (c *pingFakeConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline is a no-op for the fake socket.
func (c *pingFakeConn) SetWriteDeadline(time.Time) error { return nil }

// snapshot returns the accepted bytes.
func (c *pingFakeConn) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]byte(nil), c.accepted...)
}

// newPingFakeNetConn builds a hand-rolled session over fake with
// the client keepalive set to seconds.
func newPingFakeNetConn(fake *pingFakeConn, seconds uint16) *netConn { //nolint:unparam // every caller pins the 60 s keepalive
	conn := &netConn{
		version:      Version5,
		conn:         fake,
		waiters:      make(map[uint16]chan error),
		inflight:     make(map[uint16]pendingPublish),
		qos2recv:     make(map[uint16]struct{}),
		filters:      make(map[string]byte),
		pingStop:     make(chan struct{}),
		pingParkedCh: make(chan struct{}, 1),
		keepAlive:    seconds,
		connect:      ConnectOptions{Version: Version5, KeepAlive: seconds},
	}
	conn.wake = sync.NewCond(&conn.mu)
	conn.stop = func() {}

	return conn
}

// newHalfWriteNetConn builds a hand-rolled session over fake.
func newHalfWriteNetConn(fake *halfWriteConn) *netConn {
	conn := &netConn{
		version:  Version5,
		conn:     fake,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		qos2recv: make(map[uint16]struct{}),
		filters:  make(map[string]byte),
		pingStop: make(chan struct{}),
	}
	conn.wake = sync.NewCond(&conn.mu)

	stop := func() {}
	conn.stop = stop

	return conn
}

// TestPartialWriteNeverResendsWholePacket proves a half-written
// packet is never resent whole on the same socket: the socket is
// closed for reconnect replay instead, and no second copy lands.
func TestPartialWriteNeverResendsWholePacket(t *testing.T) {
	t.Parallel()

	fake := &halfWriteConn{}
	conn := newHalfWriteNetConn(fake)

	err := conn.Publish(context.Background(), "concord/0/rt/a", 0, false, []byte{0x01, 0x02, 0x03, 0x04, 0x05}, Properties{})
	if err == nil {
		t.Fatalf("publish over half-writing socket succeeded, want error")
	}

	calls, accepted, closed := fake.snapshot()

	if calls != 1 {
		t.Fatalf("write calls = %d, want 1: whole packet must never resend on same socket", calls)
	}

	if len(accepted) != 3 {
		t.Fatalf("accepted bytes = %d, want only the 3-byte partial prefix", len(accepted))
	}

	if !closed {
		t.Fatalf("socket left open after partial write, want fatal close for reconnect")
	}
}

// TestZeroWriteRetryRecovers proves a failure before any byte
// reached the wire may retry once on the same socket.
func TestZeroWriteRetryRecovers(t *testing.T) {
	t.Parallel()

	fake := &halfWriteConn{zeroFirst: true}
	conn := newHalfWriteNetConn(fake)

	err := conn.Publish(context.Background(), "concord/0/rt/a", 0, false, []byte{0x01}, Properties{})
	if err != nil {
		t.Fatalf("publish after zero-byte failure then retry: %v", err)
	}

	calls, _, closed := fake.snapshot()

	if calls != 2 {
		t.Fatalf("write calls = %d, want 2 (zero-byte fail plus retry)", calls)
	}

	if closed {
		t.Fatalf("socket closed after recovered zero-byte write, want open")
	}
}

// serveGatedResumePeer runs the fresh-socket side of a scripted
// resume: it holds the SUBACK until released, then reports the
// first publish packet it receives.
func serveGatedResumePeer(server net.Conn, subscribeSeen chan<- struct{}, releaseSubAck <-chan struct{}, publishSeen chan<- []byte) {
	packet, err := readPacket(server)
	if err != nil {
		return
	}

	id, err := subscribeID(packet)
	if err != nil {
		return
	}

	subscribeSeen <- struct{}{}
	<-releaseSubAck

	ack := []byte{packetSubAck << 4, 0x04, byte(id >> 8), byte(id), 0x00, 0x00} //nolint:gosec // G115: packet id halves always fit in one byte
	err = writePacket(server, ack)
	if err != nil {
		return
	}

	for {
		next, err := readPacket(server)
		if err != nil {
			return
		}

		if len(next) > 0 && next[0]>>4 == packetPublish {
			publishSeen <- next

			return
		}
	}
}

// TestPublishDuringResumeUsesFreshSocket proves a publish issued
// while a scripted resubscribe is in progress gates until the swap
// and then lands on the fresh socket, never the stale one.
func TestPublishDuringResumeUsesFreshSocket(t *testing.T) {
	t.Parallel()

	oldClient, oldServer := net.Pipe()
	newClient, newServer := net.Pipe()

	defer func() {
		if err := oldServer.Close(); err != nil {
			t.Logf("close old server: %v", err)
		}

		if err := newServer.Close(); err != nil {
			t.Logf("close new server: %v", err)
		}
	}()

	conn := &netConn{
		version:  Version5,
		conn:     oldClient,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		qos2recv: make(map[uint16]struct{}),
		filters:  map[string]byte{"concord/0/rt/#": 0},
		pingStop: make(chan struct{}),
	}
	conn.wake = sync.NewCond(&conn.mu)
	conn.stop = func() {}

	subscribeSeen := make(chan struct{}, 1)
	releaseSubAck := make(chan struct{})
	publishSeen := make(chan []byte, 1)

	go serveGatedResumePeer(newServer, subscribeSeen, releaseSubAck, publishSeen)

	resumeErr := make(chan error, 1)

	go func() {
		resumeErr <- conn.resume(context.Background(), newClient)
	}()

	select {
	case <-subscribeSeen:
	case <-time.After(5 * time.Second):
		t.Fatalf("resume never reached scripted resubscribe")
	}

	publishErr := make(chan error, 1)

	go func() {
		publishErr <- conn.Publish(context.Background(), "concord/0/rt/a", 0, false, []byte{0x09}, Properties{})
	}()

	select {
	case err := <-publishErr:
		t.Fatalf("publish completed during resume with err=%v, want gated until swap", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(releaseSubAck)

	awaitGatedPublishPacket(t, publishSeen)
	awaitErrResult(t, publishErr, "gated publish")
	awaitErrResult(t, resumeErr, "resume")
	assertSwappedToFresh(t, conn, newClient)
}

// awaitGatedPublishPacket waits for the gated publish on the fresh
// socket and pins its topic.
func awaitGatedPublishPacket(t *testing.T, publishSeen <-chan []byte) {
	t.Helper()

	select {
	case packet := <-publishSeen:
		decoded, _, err := DecodePublish(Version5, packet)
		if err != nil {
			t.Fatalf("decode gated publish: %v", err)
		}

		if decoded.Topic != "concord/0/rt/a" {
			t.Fatalf("gated publish topic = %q, want fresh-socket publish", decoded.Topic)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("gated publish never landed on fresh socket")
	}
}

// awaitErrResult waits for one error result or fails the test.
func awaitErrResult(t *testing.T, result <-chan error, what string) {
	t.Helper()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s never returned", what)
	}
}

// assertSwappedToFresh pins the live socket to the fresh conn.
func assertSwappedToFresh(t *testing.T, conn *netConn, fresh net.Conn) {
	t.Helper()

	conn.mu.Lock()
	swapped := conn.conn == fresh
	conn.mu.Unlock()

	if !swapped {
		t.Fatalf("socket never swapped to fresh conn")
	}
}

// serveGrantOnce reads one SUBSCRIBE on server and acks it with
// the given granted code.
func serveGrantOnce(t *testing.T, server net.Conn, granted byte) {
	t.Helper()

	packet, err := readPacket(server)
	if err != nil {
		t.Logf("grant peer read subscribe: %v", err)

		return
	}

	if !serveSubAck(server, Version5, packet, granted) {
		t.Logf("grant peer write suback")
	}
}

// newSubscribeOnConn builds a minimal conn for subscribeOn tests.
func newSubscribeOnConn(filters map[string]byte) *netConn {
	return &netConn{
		version:  Version5,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		filters:  filters,
	}
}

// TestSubscribeOnRecordsDowngradedGrant proves a resubscribe
// SUBACK granting below the requested QoS lands in filters, so
// the next reconnect resubscribes at the granted level.
func TestSubscribeOnRecordsDowngradedGrant(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	// peerDone joins the peer goroutine in the server-close defer
	// (runs last) so it cannot log via t after the test returns.
	peerDone := make(chan struct{})

	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}

		<-peerDone
	}()
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}
	}()

	conn := newSubscribeOnConn(map[string]byte{"concord/0/rt/#": 2})

	go func() {
		defer close(peerDone)
		serveGrantOnce(t, server, 0x01)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	granted, err := conn.subscribeOn(ctx, client, "concord/0/rt/#", 2, &resumeBuffer{})
	if err != nil {
		t.Fatalf("subscribeOn: %v", err)
	}

	if granted != 1 {
		t.Fatalf("granted = %d, want downgraded 1", granted)
	}

	conn.mu.Lock()
	stored := conn.filters["concord/0/rt/#"]
	conn.mu.Unlock()

	if stored != 1 {
		t.Fatalf("stored filter QoS = %d, want recorded grant 1", stored)
	}
}

// TestSubscribeOnGrantAboveRequestedDropsFilter proves a
// resubscribe SUBACK granting above the requested QoS drops the
// filter instead of storing the requested level.
func TestSubscribeOnGrantAboveRequestedDropsFilter(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	// peerDone joins the peer goroutine in the server-close defer
	// (runs last) so it cannot log via t after the test returns.
	peerDone := make(chan struct{})

	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}

		<-peerDone
	}()
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}
	}()

	conn := newSubscribeOnConn(map[string]byte{"concord/0/rt/#": 1})

	go func() {
		defer close(peerDone)
		serveGrantOnce(t, server, 0x02)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := conn.subscribeOn(ctx, client, "concord/0/rt/#", 1, &resumeBuffer{})
	if !errors.Is(err, errSubAckGrantAboveRequested) {
		t.Fatalf("subscribeOn err = %v, want grant-above-requested refusal", err)
	}

	conn.mu.Lock()
	_, kept := conn.filters["concord/0/rt/#"]
	conn.mu.Unlock()

	if kept {
		t.Fatalf("filter kept after grant above requested, want dropped")
	}
}

// TestResubscribeAllRecordsGrantInSnapshot proves resubscribeAll
// updates the resume-local snapshot to the granted level (so the
// late-registration diff does not resubscribe a second time) and
// continues past a grant-above-requested refusal with the
// filter dropped from both maps.
func TestResubscribeAllRecordsGrantInSnapshot(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	// peerDone joins the peer goroutine in the server-close defer
	// (runs last) so it cannot log via t after the test returns.
	peerDone := make(chan struct{})

	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}

		<-peerDone
	}()
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}
	}()

	conn := newSubscribeOnConn(map[string]byte{"concord/0/rt/#": 2})

	go func() {
		defer close(peerDone)
		serveGrantOnce(t, server, 0x01)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filters := map[string]byte{"concord/0/rt/#": 2}

	err := conn.resubscribeAll(ctx, client, filters, &resumeBuffer{})
	if err != nil {
		t.Fatalf("resubscribeAll: %v", err)
	}

	if filters["concord/0/rt/#"] != 1 {
		t.Fatalf("snapshot QoS = %d, want recorded grant 1", filters["concord/0/rt/#"])
	}
}

// TestResubscribeAllGrantAboveRequestedContinues proves a
// grant-above-requested resubscribe drops only that filter: the
// resume itself succeeds instead of aborting the whole session.
func TestResubscribeAllGrantAboveRequestedContinues(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	// peerDone joins the peer goroutine in the server-close defer
	// (runs last) so it cannot log via t after the test returns.
	peerDone := make(chan struct{})

	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("server close: %v", err)
		}

		<-peerDone
	}()
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("client close: %v", err)
		}
	}()

	conn := newSubscribeOnConn(map[string]byte{"concord/0/rt/#": 1})

	go func() {
		defer close(peerDone)
		serveGrantOnce(t, server, 0x02)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	filters := map[string]byte{"concord/0/rt/#": 1}

	err := conn.resubscribeAll(ctx, client, filters, &resumeBuffer{})
	if err != nil {
		t.Fatalf("resubscribeAll aborted on grant above requested: %v", err)
	}

	if _, kept := filters["concord/0/rt/#"]; kept {
		t.Fatalf("snapshot kept dropped filter, want removed")
	}

	conn.mu.Lock()
	_, kept := conn.filters["concord/0/rt/#"]
	conn.mu.Unlock()

	if kept {
		t.Fatalf("stored filters kept dropped filter, want removed")
	}
}

// newPipeResumeConn builds a conn parked on oldClient for resume
// pipe tests.
func newPipeResumeConn(oldClient net.Conn) *netConn {
	conn := &netConn{
		version:  Version5,
		conn:     oldClient,
		waiters:  make(map[uint16]chan error),
		inflight: make(map[uint16]pendingPublish),
		qos2recv: make(map[uint16]struct{}),
		filters:  map[string]byte{"concord/0/rt/#": 0},
		pingStop: make(chan struct{}),
	}
	conn.wake = sync.NewCond(&conn.mu)
	conn.stop = func() {}

	return conn
}

// serveResumeSubscribePeer reads one SUBSCRIBE on server, runs
// the given mid-wait writes, then acks the subscribe. Callers must
// join the goroutine before returning (close the conn, then wait):
// a blocked pipe op only unblocks at close, and logging via t
// after the test returns races tRunner cleanup.
func serveResumeSubscribePeer(t *testing.T, server net.Conn, midWrites [][]byte) {
	t.Helper()

	packet, err := readPacket(server)
	if err != nil {
		t.Logf("resume peer read subscribe: %v", err)

		return
	}

	for _, frame := range midWrites {
		if err := writePacket(server, frame); err != nil {
			t.Logf("resume peer write mid frame: %v", err)

			return
		}
	}

	if !serveSubAck(server, Version5, packet, 0x00) {
		t.Logf("resume peer write suback")
	}
}

// TestResumeFatalDisconnectMidSubscribe proves a fatal broker
// DISCONNECT arriving during the resume subscribe-ack wait aborts
// the resume: no socket swap, the fatal error latches, and later
// operations fail closed with the reason.
func TestResumeFatalDisconnectMidSubscribe(t *testing.T) {
	t.Parallel()

	oldClient, oldServer := net.Pipe()
	newClient, newServer := net.Pipe()

	// peerDone joins the peer goroutine in the defer below: its
	// SUBACK write stays blocked on the pipe (resume aborts on the
	// fatal DISCONNECT and never reads it), so it only unblocks when
	// the deferred closes run, and logging via t after the test
	// returns races tRunner cleanup.
	peerDone := make(chan struct{})

	defer func() {
		if err := oldServer.Close(); err != nil {
			t.Logf("old server close: %v", err)
		}

		if err := newServer.Close(); err != nil {
			t.Logf("new server close: %v", err)
		}

		<-peerDone
	}()

	conn := newPipeResumeConn(oldClient)

	fatal := []byte{packetDisconnect << 4, 0x02, 0x87, 0x00}

	go func() {
		defer close(peerDone)
		serveResumeSubscribePeer(t, newServer, [][]byte{fatal})
	}()

	err := conn.resume(context.Background(), newClient)
	if !errors.Is(err, errBrokerDisconnect) {
		t.Fatalf("resume err = %v, want fatal broker disconnect", err)
	}

	if !strings.Contains(err.Error(), "0x87") {
		t.Fatalf("resume err = %v, want reason 0x87 surfaced", err)
	}

	if conn.fatalError() == nil {
		t.Fatalf("fatal error not latched after mid-resume DISCONNECT 0x87")
	}

	conn.mu.Lock()
	swapped := conn.conn == newClient
	conn.mu.Unlock()

	if swapped {
		t.Fatalf("socket swapped after fatal mid-resume DISCONNECT, want no swap")
	}

	perr := conn.Publish(context.Background(), "concord/0/rt/a", 0, false, []byte{0x01}, Properties{})
	if !errors.Is(perr, errBrokerDisconnect) {
		t.Fatalf("publish after fatal mid-resume err = %v, want fail-closed broker disconnect", perr)
	}
}

// TestResumeNonFatalDisconnectMidSubscribeIgnored proves a
// non-fatal broker DISCONNECT during the resume subscribe-ack
// wait keeps the prior behavior: it is ignored, the SUBACK
// completes the resubscribe, and the fresh socket swaps in.
func TestResumeNonFatalDisconnectMidSubscribeIgnored(t *testing.T) {
	t.Parallel()

	oldClient, oldServer := net.Pipe()
	newClient, newServer := net.Pipe()

	// peerDone joins the peer goroutine in the defer below so it
	// cannot log via t after the test returns (see the fatal
	// variant for the blocked-write shape).
	peerDone := make(chan struct{})

	defer func() {
		if err := oldServer.Close(); err != nil {
			t.Logf("old server close: %v", err)
		}

		if err := newServer.Close(); err != nil {
			t.Logf("new server close: %v", err)
		}

		<-peerDone
	}()

	conn := newPipeResumeConn(oldClient)

	normal := []byte{packetDisconnect << 4, 0x02, 0x00, 0x00}

	go func() {
		defer close(peerDone)
		serveResumeSubscribePeer(t, newServer, [][]byte{normal})
	}()

	if err := conn.resume(context.Background(), newClient); err != nil {
		t.Fatalf("resume after non-fatal mid-wait DISCONNECT: %v", err)
	}

	if conn.fatalError() != nil {
		t.Fatalf("fatal latched on non-fatal DISCONNECT: %v", conn.fatalError())
	}

	assertSwappedToFresh(t, conn, newClient)
}

// serveSwapFatalPeer reads one SUBSCRIBE, writes the held
// publish plus its SUBACK, signals subAckSent, then waits for
// replayGate before reading the resume replay write.
func serveSwapFatalPeer(t *testing.T, server net.Conn, heldPublish []byte, subAckSent chan<- struct{}, replayGate <-chan struct{}) {
	t.Helper()

	subscribe, err := readPacket(server)
	if err != nil {
		t.Logf("swap-fatal peer read subscribe: %v", err)

		return
	}

	err = writePacket(server, heldPublish)
	if err != nil {
		t.Logf("swap-fatal peer write held publish: %v", err)

		return
	}

	if !serveSubAck(server, Version5, subscribe, 0x00) {
		t.Logf("swap-fatal peer write suback")
	}

	close(subAckSent)
	<-replayGate

	_, err = readPacket(server)
	if err != nil {
		t.Logf("swap-fatal peer read replay: %v", err)
	}
}

// awaitResultErr receives one error result or fails the test
// after the window.
func awaitResultErr(t *testing.T, ch <-chan error, what string) error {
	t.Helper()

	select {
	case err := <-ch:
		return err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s never returned", what)

		return nil
	}
}

// queuedResultErr receives one already-queued error result or
// fails the test immediately.
func queuedResultErr(t *testing.T, ch <-chan error, what string) error {
	t.Helper()

	select {
	case err := <-ch:
		return err
	default:
		t.Fatalf("%s never failed", what)

		return nil
	}
}

// TestResumeFatalAtSwapDiscardsBufferedPublish pins the
// fatal-at-swap absorb: a publish buffered mid-resume (inbound
// PUBLISH held while the resubscribe SUBACK is delayed) followed
// by a fatal latching before the socket swap discards the fresh
// socket, counts the buffered publish dropped instead of losing
// it silently, fails the gated outbound publish waiter promptly
// with the fatal error, and leaves Receive failing with the fatal
// error rather than the buffered sample.
//
// The pause before the swap is the replay write: net.Pipe blocks
// the resume replay until the peer reads it, which gives the test
// a deterministic window between the buffered publish landing in
// the resume buffer and the swap check.
func TestResumeFatalAtSwapDiscardsBufferedPublish(t *testing.T) {
	t.Parallel()

	oldClient, oldServer := net.Pipe()
	newClient, newServer := net.Pipe()

	// peerDone joins the peer goroutine in the defer below so it
	// cannot log via t after the test returns (its final replay
	// read only unblocks at conn close).
	peerDone := make(chan struct{})

	defer func() {
		if err := oldServer.Close(); err != nil {
			t.Logf("old server close: %v", err)
		}

		if err := newServer.Close(); err != nil {
			t.Logf("new server close: %v", err)
		}

		<-peerDone
	}()

	conn := newPipeResumeConn(oldClient)

	// One inflight QoS 1 entry replays after the resubscribe; its
	// waiter must fail with the fatal error at markFatal.
	ackInflight := make(chan error, 1)
	conn.mu.Lock()
	conn.waiters[7] = ackInflight
	conn.inflight[7] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("replay-me")}
	conn.mu.Unlock()

	heldPublish, err := EncodePublish(Version5, "concord/0/rt/a", 0, 0, false, Properties{}, []byte("held"))
	if err != nil {
		t.Fatalf("encode held publish: %v", err)
	}

	// subAckSent fires once the SUBACK write starts (the resume
	// read that admits the held publish has happened by then);
	// replayGate releases the peer to read the replay write.
	subAckSent := make(chan struct{})
	replayGate := make(chan struct{})

	go func() {
		defer close(peerDone)
		serveSwapFatalPeer(t, newServer, heldPublish, subAckSent, replayGate)
	}()

	resumeErr := make(chan error, 1)

	go func() {
		resumeErr <- conn.resume(context.Background(), newClient)
	}()

	<-subAckSent

	// Outbound publish gated on the resume must fail promptly
	// with the fatal error once fatal latches, not hang behind
	// the resume.
	publishErr := make(chan error, 1)

	go func() {
		publishErr <- conn.Publish(context.Background(), "concord/0/rt/a", 1, false, []byte("gated"), Properties{})
	}()

	conn.markFatal(fmt.Errorf("mqtt: broker disconnect reason 0x87: %w", errBrokerDisconnect))
	close(replayGate)

	err = <-resumeErr
	if !errors.Is(err, errBrokerDisconnect) {
		t.Fatalf("resume err = %v, want fatal broker disconnect at swap", err)
	}

	perr := awaitResultErr(t, publishErr, "gated publish after fatal at swap")
	if !errors.Is(perr, errBrokerDisconnect) {
		t.Fatalf("gated publish err = %v, want fatal broker disconnect", perr)
	}

	werr := queuedResultErr(t, ackInflight, "inflight waiter")
	if !errors.Is(werr, errBrokerDisconnect) {
		t.Fatalf("inflight waiter err = %v, want fatal broker disconnect", werr)
	}

	if dropped := conn.Dropped(); dropped != 1 {
		t.Fatalf("dropped = %d, want 1 buffered publish counted at terminal swap", dropped)
	}

	if conn.fatalError() == nil {
		t.Fatalf("fatal error not latched after swap-fatal resume")
	}

	_, rerr := conn.Receive(context.Background())
	if !errors.Is(rerr, errBrokerDisconnect) {
		t.Fatalf("receive err = %v, want buffered publish dropped and fatal surfaced", rerr)
	}
}

// serveHeldConnect accepts one socket, reads CONNECT, then holds
// the session without replying so the client handshake stays open.
func serveHeldConnect(listener net.Listener, accepted chan<- net.Conn, connectSeen chan<- struct{}) {
	raw, err := listener.Accept()
	if err != nil {
		return
	}

	accepted <- raw

	_, err = readPacket(raw)
	if err != nil {
		return
	}

	connectSeen <- struct{}{}
}

// waitSessionClosed polls until Close marks the session closed.
func waitSessionClosed(t *testing.T, conn *netConn, stopLife context.CancelFunc) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for !conn.snapshotClosed() {
		if time.Now().After(deadline) {
			stopLife()
			t.Fatalf("close never marked the session closed")
		}

		time.Sleep(time.Millisecond)
	}
}

// TestCloseDuringReconnectHandshake proves Close waits out an
// in-progress reconnect handshake before wiping secrets, so the
// redial replay never races the wipe.
func TestCloseDuringReconnectHandshake(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	defer func() {
		if cerr := listener.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
	}()

	accepted := make(chan net.Conn, 1)
	connectSeen := make(chan struct{}, 1)

	go serveHeldConnect(listener, accepted, connectSeen)

	conn, life, stopLife := newHeldHandshakeConn(t, listener.Addr().String())

	reconnected := make(chan bool, 1)

	go func() {
		reconnected <- conn.reconnect(life)
	}()

	select {
	case <-connectSeen:
	case <-time.After(5 * time.Second):
		stopLife()
		t.Fatalf("reconnect handshake never sent CONNECT")
	}

	closeErr := make(chan error, 1)

	go func() {
		closeErr <- conn.Close()
	}()

	waitSessionClosed(t, conn, stopLife)

	raw := <-accepted

	if err := raw.Close(); err != nil {
		t.Fatalf("close held connack socket: %v", err)
	}

	select {
	case err := <-closeErr:
		if err != nil {
			t.Fatalf("close during reconnect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("close never returned after handshake released")
	}

	select {
	case alive := <-reconnected:
		if alive {
			t.Fatalf("reconnect resumed after close, want stopped")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("reconnect never returned after close")
	}

	assertPasswordCleared(t, conn)
}

// newHeldHandshakeConn builds a hand-rolled session pointed at addr
// with a cancellable lifetime whose cancel is also the stop func.
func newHeldHandshakeConn(t *testing.T, addr string) (*netConn, context.Context, context.CancelFunc) {
	t.Helper()

	endpoint, err := parseBrokerAddr("tcp://" + addr)
	if err != nil {
		t.Fatalf("parse endpoint: %v", err)
	}

	life, stopLife := context.WithCancel(context.Background())

	conn := &netConn{
		version:   Version5,
		endpoint:  endpoint,
		waiters:   make(map[uint16]chan error),
		inflight:  make(map[uint16]pendingPublish),
		qos2recv:  make(map[uint16]struct{}),
		filters:   make(map[string]byte),
		pingStop:  make(chan struct{}),
		stop:      stopLife,
		keepAlive: DefaultKeepAliveSecs,
		connect: ConnectOptions{
			Version:   Version5,
			ClientID:  "close-race",
			KeepAlive: DefaultKeepAliveSecs,
			Username:  "fleet",
			Password:  []byte("s3cret"),
		},
	}
	conn.wake = sync.NewCond(&conn.mu)

	return conn, life, stopLife
}

// assertPasswordCleared pins every password byte zeroed.
func assertPasswordCleared(t *testing.T, conn *netConn) {
	t.Helper()

	for i, b := range conn.connect.Password {
		if b != 0 {
			t.Fatalf("password byte %d not cleared after close: %x", i, b)
		}
	}
}

// TestEffectiveKeepAliveServerZeroDisables pins the applied
// ServerKeepAlive threading: a present zero disables the watchdog
// (silent socket left open) and zeroes the ping interval, an absent
// property falls back to the client value, and the zero-to-default
// fallback applies only to that client value.
func TestEffectiveKeepAliveServerZeroDisables(t *testing.T) {
	t.Parallel()

	fake := &halfWriteConn{}
	conn := newHalfWriteNetConn(fake)
	conn.keepAlive = 1
	conn.connect.KeepAlive = 1
	// Ancient last-recv: an enabled 1s watchdog would fire at once.
	conn.lastRecv.Store(0)

	conn.applyConnAckProps(connackProps{serverKeepAlive: 0, serverKeepAliveSet: true})

	seconds, disabled := conn.effectiveKeepAlive()
	if !disabled || seconds != 0 {
		t.Fatalf("effective keepalive = %d disabled=%v, want 0 disabled=true for present zero", seconds, disabled)
	}

	if interval := conn.pingInterval(); interval != 0 {
		t.Fatalf("ping interval = %v, want 0 when server keepalive disables", interval)
	}

	if conn.watchdogFired() {
		t.Fatalf("watchdog fired under ServerKeepAlive=0, want disabled")
	}

	if _, _, closed := fake.snapshot(); closed {
		t.Fatalf("watchdog closed the socket under ServerKeepAlive=0")
	}

	// Absent on the next handshake restores the client value.
	conn.applyConnAckProps(connackProps{})

	seconds, disabled = conn.effectiveKeepAlive()
	if disabled || seconds != 1 {
		t.Fatalf("effective keepalive = %d disabled=%v, want client 1 enabled after absent", seconds, disabled)
	}

	if !conn.watchdogFired() {
		t.Fatalf("watchdog did not fire at client 1s with ancient last-recv, want fired")
	}

	// Zero client value (hand-built conn) still maps to the default.
	conn.keepAlive = 0
	conn.connect.KeepAlive = 0
	conn.applyConnAckProps(connackProps{})

	seconds, disabled = conn.effectiveKeepAlive()
	if disabled || seconds != DefaultKeepAliveSecs {
		t.Fatalf("effective keepalive = %d disabled=%v, want default %d enabled", seconds, disabled, DefaultKeepAliveSecs)
	}
}

// awaitPingParked waits until the ping loop signals it is about
// to park, failing if it exits or stalls instead. The loop must
// still be alive once parked: once the signal lands the park can
// only end on a keepalive rewrite, a fatal latch, or Close, none
// of which the caller has issued yet.
func awaitPingParked(t *testing.T, conn *netConn, done <-chan struct{}) {
	t.Helper()

	select {
	case <-conn.pingParkedCh:
	case <-done:
		t.Fatalf("ping loop exited while parked disabled")
	case <-time.After(2 * time.Second):
		t.Fatalf("ping loop never parked disabled")
	}

	select {
	case <-done:
		t.Fatalf("ping loop exited while parked disabled")
	default:
	}
}

// TestPingLoopDisabledParkWakesOnEnable pins the ping-park wake:
// with keepalive disabled by a present server zero, applying a
// redial CONNACK that re-enables keepalive wakes the parked loop
// and a PINGREQ reaches the socket on the new cadence.
func TestPingLoopDisabledParkWakesOnEnable(t *testing.T) {
	t.Parallel()

	fake := &pingFakeConn{}
	conn := newPingFakeNetConn(fake, 60)
	conn.applyConnAckProps(connackProps{serverKeepAlive: 0, serverKeepAliveSet: true})

	done := make(chan struct{})

	go func() {
		defer close(done)
		conn.pingLoop()
	}()

	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("ping conn close: %v", err)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Logf("ping loop never stopped on close")
		}
	}()

	// Parked on the disabled broadcast: no ping may appear.
	awaitPingParked(t, conn, done)

	if accepted := fake.snapshot(); len(accepted) != 0 {
		t.Fatalf("ping written while keepalive disabled: % x", accepted)
	}

	conn.noteRecv()
	conn.applyConnAckProps(connackProps{serverKeepAlive: 1, serverKeepAliveSet: true})

	deadline := time.Now().Add(3 * time.Second)

	for {
		accepted := fake.snapshot()
		if len(accepted) >= 2 && accepted[0] == packetPingReq<<4 && accepted[1] == 0x00 {
			break
		}

		if time.Now().After(deadline) {
			t.Fatalf("no PINGREQ after keepalive re-enabled, accepted = % x", accepted)
		}

		time.Sleep(5 * time.Millisecond)
	}
}

// TestPingLoopDisabledParkWakesOnFatal pins the fatal wake: a
// ping loop parked on the disabled-keepalive broadcast exits
// promptly when a fatal broker DISCONNECT latches, instead of
// parking until Close closes pingStop.
func TestPingLoopDisabledParkWakesOnFatal(t *testing.T) {
	t.Parallel()

	fake := &pingFakeConn{}
	conn := newPingFakeNetConn(fake, 60)
	conn.applyConnAckProps(connackProps{serverKeepAlive: 0, serverKeepAliveSet: true})

	done := make(chan struct{})

	go func() {
		defer close(done)
		conn.pingLoop()
	}()

	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("ping conn close: %v", err)
		}
	}()

	awaitPingParked(t, conn, done)

	conn.markFatal(fmt.Errorf("mqtt: broker disconnect reason 0x87: %w", errBrokerDisconnect))

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ping loop never woke on fatal broker disconnect")
	}
}

// TestWritePacketLockedCentralRefusals pins the two pre-write gates
// in writePacketLocked: the central MaximumPacketSize check refuses
// before any socket write, and a latched fatal error refuses before
// any socket write.
func TestWritePacketLockedCentralRefusals(t *testing.T) {
	t.Parallel()

	fake := &halfWriteConn{}
	conn := newHalfWriteNetConn(fake)
	conn.maximumPacketSize = 8

	err := conn.writePacketLocked(make([]byte, 32), "publish")
	if !errors.Is(err, errPacketTooLarge) {
		t.Fatalf("oversize write err = %v, want errPacketTooLarge", err)
	}

	calls, accepted, _ := fake.snapshot()
	if calls != 0 || len(accepted) != 0 {
		t.Fatalf("oversize write reached socket: calls=%d accepted=%d, want none", calls, len(accepted))
	}

	fakeFatal := &halfWriteConn{}
	connFatal := newHalfWriteNetConn(fakeFatal)
	connFatal.fatalErr = fmt.Errorf("mqtt: broker disconnect reason 0x87: %w", errBrokerDisconnect)

	err = connFatal.writePacketLocked([]byte{0xC0, 0x00}, "ping")
	if !errors.Is(err, errBrokerDisconnect) {
		t.Fatalf("write after fatal err = %v, want broker disconnect wrap", err)
	}

	calls, _, _ = fakeFatal.snapshot()
	if calls != 0 {
		t.Fatalf("fatal write reached socket: calls=%d, want 0", calls)
	}
}

// TestSubscribeOnceOversizeRegistersNothing pins the subscribe size
// gate: an oversize SUBSCRIBE fails before waiter registration and
// before any socket write, and no filter is stored.
func TestSubscribeOnceOversizeRegistersNothing(t *testing.T) {
	t.Parallel()

	fake := &halfWriteConn{}
	conn := newHalfWriteNetConn(fake)
	conn.maximumPacketSize = 16

	err := conn.subscribeOnce(context.Background(), "concord/0/rt/"+strings.Repeat("a", 64), 0)
	if !errors.Is(err, errPacketTooLarge) {
		t.Fatalf("oversize subscribe err = %v, want errPacketTooLarge", err)
	}

	if len(conn.waiters) != 0 {
		t.Fatalf("waiters = %d, want 0 after oversize subscribe refusal", len(conn.waiters))
	}

	if len(conn.filters) != 0 {
		t.Fatalf("filters = %v, want none stored after oversize subscribe refusal", conn.filters)
	}

	calls, _, _ := fake.snapshot()
	if calls != 0 {
		t.Fatalf("oversize subscribe reached socket: calls=%d, want 0", calls)
	}

	err = conn.unsubscribeOnce(context.Background(), "concord/0/rt/a")
	if !errors.Is(err, errPacketTooLarge) {
		t.Fatalf("oversize unsubscribe err = %v, want errPacketTooLarge", err)
	}

	if len(conn.waiters) != 0 {
		t.Fatalf("waiters = %d, want 0 after oversize unsubscribe refusal", len(conn.waiters))
	}
}

// awaitPipePacket receives one replay packet or fails the test.
func awaitPipePacket(t *testing.T, packets <-chan []byte, what string) []byte {
	t.Helper()

	select {
	case packet := <-packets:
		return packet
	case <-time.After(2 * time.Second):
		t.Fatalf("no %s arrived", what)

		return nil
	}
}

// decodeReplayPacket decodes one replayed PUBLISH and pins DUP.
func decodeReplayPacket(t *testing.T, packet []byte) PublishPacket {
	t.Helper()

	decoded, _, err := DecodePublish(Version5, packet)
	if err != nil {
		t.Fatalf("decode replay: %v", err)
	}

	if !decoded.Dup {
		t.Fatalf("replay %q without DUP, want retransmission", decoded.Payload)
	}

	return decoded
}

// replayInflightState reports whether the oversize entry survived
// and how many small entries remain deferred.
func replayInflightState(conn *netConn) (bool, int) {
	conn.mu.Lock()
	defer conn.mu.Unlock()

	_, bigPresent := conn.inflight[1]
	deferredCount := 0

	for _, id := range []uint16{2, 3} {
		if conn.inflight[id].deferredReplay {
			deferredCount++
		}
	}

	return bigPresent, deferredCount
}

// assertNoDeferredSmall fails if either small entry stays deferred.
func assertNoDeferredSmall(t *testing.T, conn *netConn) {
	t.Helper()

	conn.mu.Lock()
	defer conn.mu.Unlock()

	for _, id := range []uint16{2, 3} {
		if conn.inflight[id].deferredReplay {
			t.Fatalf("inflight %d still deferred after flush", id)
		}
	}
}

// replayPipe carries one pipe-backed replay test rig: the client
// conn under test, packets read from the broker end, and the
// oversize entry waiter.
type replayPipe struct {
	// conn is the hand-built session over the pipe client end.
	conn *netConn
	// packets collects framed packets read at the broker end.
	packets chan []byte
	// ackBig is the oversize entry waiter channel.
	ackBig chan error
	// clientEnd is the pipe end handed to republishPending.
	clientEnd net.Conn
}

// newReplayPipe builds the rig: three inflight QoS 1 entries (one
// oversize under a 48 byte broker maximum, two small), waiter
// channels for each, and ReceiveMaximum shrunk to one.
func newReplayPipe(t *testing.T) *replayPipe {
	t.Helper()

	clientEnd, serverEnd := net.Pipe()

	t.Cleanup(func() {
		if err := serverEnd.Close(); err != nil {
			t.Logf("server pipe close: %v", err)
		}

		if err := clientEnd.Close(); err != nil {
			t.Logf("client pipe close: %v", err)
		}
	})

	pipe := &replayPipe{
		packets:   make(chan []byte, 4),
		ackBig:    make(chan error, 1),
		clientEnd: clientEnd,
	}

	go func() {
		for {
			packet, err := readPacket(serverEnd)
			if err != nil {
				return
			}

			pipe.packets <- packet
		}
	}()

	pipe.conn = newHalfWriteNetConn(&halfWriteConn{})
	pipe.conn.conn = clientEnd
	pipe.conn.maximumPacketSize = 48
	pipe.conn.receiveMaximum = 1
	pipe.conn.waiters[1] = pipe.ackBig
	pipe.conn.waiters[2] = make(chan error, 1)
	pipe.conn.waiters[3] = make(chan error, 1)
	pipe.conn.inflight[1] = pendingPublish{topic: "t/a", qos: 1, payload: make([]byte, 100)}
	pipe.conn.inflight[2] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("ok-one")}
	pipe.conn.inflight[3] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("ok-two")}

	return pipe
}

// expectNoPipePacket fails if a packet arrives within the window.
func expectNoPipePacket(t *testing.T, packets <-chan []byte) {
	t.Helper()

	select {
	case extra := <-packets:
		t.Fatalf("extra replay packet arrived past budget 1: % x", extra)
	case <-time.After(300 * time.Millisecond):
	}
}

// expectOversizeWaiterFailed fails unless the oversize waiter
// already completed with errPacketTooLarge.
func expectOversizeWaiterFailed(t *testing.T, ackBig <-chan error) {
	t.Helper()

	select {
	case werr := <-ackBig:
		if !errors.Is(werr, errPacketTooLarge) {
			t.Fatalf("oversize waiter err = %v, want errPacketTooLarge", werr)
		}
	default:
		t.Fatalf("oversize waiter never failed")
	}
}

// TestRepublishPendingOversizeDropAndDefer pins resume replay under
// a shrunken broker limit set: the oversize entry drops (counted,
// waiter failed), exactly the ReceiveMaximum=1 budget of small
// entries replays, the other small entry stays inflight deferred,
// and an ack-triggered flush later sends it on the live socket.
func TestRepublishPendingOversizeDropAndDefer(t *testing.T) {
	t.Parallel()

	pipe := newReplayPipe(t)
	conn := pipe.conn
	packets := pipe.packets

	pending := make(map[uint16]pendingPublish, len(conn.inflight))
	maps.Copy(pending, conn.inflight)

	sent := 0

	err := conn.republishPending(pipe.clientEnd, pending, &sent)
	if err != nil {
		t.Fatalf("republishPending: %v", err)
	}

	if sent != 1 {
		t.Fatalf("replayed sent = %d, want ReceiveMaximum budget 1", sent)
	}

	// Exactly one small replay reaches the wire.
	first := awaitPipePacket(t, packets, "replay packet")
	expectNoPipePacket(t, packets)

	decoded := decodeReplayPacket(t, first)

	// Oversize entry dropped: gone from inflight, counted, waiter failed.
	bigPresent, deferredCount := replayInflightState(conn)

	if bigPresent {
		t.Fatalf("oversize inflight entry retained, want dropped")
	}

	if dropped := conn.Dropped(); dropped != 1 {
		t.Fatalf("dropped = %d, want 1 oversize replay drop", dropped)
	}

	expectOversizeWaiterFailed(t, pipe.ackBig)

	if deferredCount != 1 {
		t.Fatalf("deferred small entries = %d, want exactly 1 of 2 held back", deferredCount)
	}

	// Simulate the broker PUBACK for the sent replay (ackPublish
	// deletes the entry, signals, then flushes): the freed sent
	// slot releases the deferred entry.
	sentID := uint16(2)
	if string(decoded.Payload) == "ok-two" {
		sentID = 3
	}

	conn.mu.Lock()
	delete(conn.inflight, sentID)
	conn.signalInflightLocked()
	conn.mu.Unlock()
	conn.flushDeferredReplays()

	flushed := decodeReplayPacket(t, awaitPipePacket(t, packets, "deferred replay"))

	payloads := map[string]bool{
		string(decoded.Payload): true,
		string(flushed.Payload): true,
	}

	if !payloads["ok-one"] || !payloads["ok-two"] {
		t.Fatalf("replayed payloads = %v, want ok-one and ok-two", payloads)
	}

	assertNoDeferredSmall(t, conn)
}

// TestFlushDeferredReplaysOversizeHandsBudgetToGood pins the
// deferred-flush budget handoff: with budget one and deferred
// entries [oversize, good], the good entry is sent on the first
// flush pass. Flush order follows map iteration, so the
// oversize-first ordering (the pre-fix stall) only shows up across
// runs; run with -count=10 to exercise both orderings. In the
// oversize-first ordering the oversize entry drops mid-pass
// without consuming the slot. In the good-first ordering the
// budget is spent before the oversize entry is reached, so the
// budget-before-encode gate leaves it deferred untouched until a
// later pass with budget (simulated here by acking the good entry
// and flushing again), when it drops as undeliverable.
func TestFlushDeferredReplaysOversizeHandsBudgetToGood(t *testing.T) {
	t.Parallel()

	pipe := newReplayPipe(t)
	conn := pipe.conn

	// Trim the rig to one oversize (id 1) and one good (id 2)
	// entry, both deferred under the rig ReceiveMaximum of one.
	conn.mu.Lock()
	delete(conn.inflight, 3)
	delete(conn.waiters, 3)
	conn.inflight[1] = pendingPublish{topic: "t/a", qos: 1, payload: make([]byte, 100), deferredReplay: true}
	conn.inflight[2] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("ok-one"), deferredReplay: true}
	conn.mu.Unlock()

	conn.flushDeferredReplays()

	sent := decodeReplayPacket(t, awaitPipePacket(t, pipe.packets, "flushed good replay"))

	if string(sent.Payload) != "ok-one" {
		t.Fatalf("flushed payload = %q, want ok-one", sent.Payload)
	}

	expectNoPipePacket(t, pipe.packets)

	conn.mu.Lock()
	good, goodPresent := conn.inflight[2]
	conn.mu.Unlock()

	if !goodPresent || good.deferredReplay {
		t.Fatalf("good entry present=%v deferred=%v, want sent (not deferred) after flush", goodPresent, good.deferredReplay)
	}

	// Free the sent slot (the ack the good entry would get) and
	// flush again: any oversize entry the good-first ordering left
	// deferred now runs with budget and drops.
	conn.mu.Lock()
	delete(conn.inflight, 2)
	conn.signalInflightLocked()
	conn.mu.Unlock()
	conn.flushDeferredReplays()

	conn.mu.Lock()
	_, bigPresent := conn.inflight[1]
	conn.mu.Unlock()

	if bigPresent {
		t.Fatalf("oversize entry retained after budget-backed flush, want dropped")
	}

	if dropped := conn.Dropped(); dropped != 1 {
		t.Fatalf("dropped = %d, want 1 oversize drop", dropped)
	}

	expectOversizeWaiterFailed(t, pipe.ackBig)
}

// TestFlushDeferredReplayBudgetExhaustedSkipsEncode proves the
// budget-before-encode gate: with the ReceiveMaximum budget fully
// spent by a sent entry, a flush pass leaves the deferred entry
// untouched - still deferred, no socket write, and no drop counted
// even though the entry is oversize and would drop if encoded.
func TestFlushDeferredReplayBudgetExhaustedSkipsEncode(t *testing.T) {
	t.Parallel()

	pipe := newReplayPipe(t)
	conn := pipe.conn

	// One sent (non-deferred) entry spends the rig budget of one;
	// the deferred entry is oversize under the rig maximum, so
	// encoding it would drop it. The budget gate must skip the
	// encode entirely.
	conn.mu.Lock()
	delete(conn.inflight, 3)
	delete(conn.waiters, 3)
	conn.inflight[1] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("held")}
	conn.inflight[2] = pendingPublish{topic: "t/a", qos: 1, payload: make([]byte, 100), deferredReplay: true}
	conn.mu.Unlock()

	droppedBefore := conn.Dropped()

	conn.flushDeferredReplays()

	expectNoPipePacket(t, pipe.packets)

	conn.mu.Lock()
	deferred, present := conn.inflight[2]
	conn.mu.Unlock()

	if !present {
		t.Fatalf("deferred entry dropped at zero budget, want retained deferred without encode")
	}

	if !deferred.deferredReplay {
		t.Fatalf("deferred entry flag cleared at zero budget, want still deferred")
	}

	if dropped := conn.Dropped(); dropped != droppedBefore {
		t.Fatalf("dropped = %d, want unchanged %d at zero budget", dropped, droppedBefore)
	}
}

// TestWaitInflightSlotBoundedByAckTimeout pins the slot-wait bound:
// with ReceiveMaximum=1 occupied and a deadline-less caller, the
// second publish fails with the ack-timeout deadline instead of
// parking forever, and nothing registers inflight for it.
func TestWaitInflightSlotBoundedByAckTimeout(t *testing.T) {
	t.Parallel()

	conn := newHalfWriteNetConn(&halfWriteConn{})
	conn.ackTimeout = 200 * time.Millisecond
	conn.receiveMaximum = 1
	conn.inflight[7] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("held")}

	start := time.Now()

	err := conn.Publish(context.Background(), "t/a", 1, false, []byte("second"), Properties{})
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slot-blocked publish err = %v, want deadline exceeded", err)
	}

	if elapsed < 100*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("slot wait elapsed = %v, want around the 200ms ack timeout", elapsed)
	}

	conn.mu.Lock()
	inflightCount := len(conn.inflight)
	conn.mu.Unlock()

	if inflightCount != 1 {
		t.Fatalf("inflight = %d, want 1 (second publish must not register)", inflightCount)
	}
}

// TestApplyConnAckPropsWakesSlotWaiters pins the ReceiveMaximum
// wake: a slot waiter blocked at cap 1 returns promptly when a
// redial CONNACK applies a larger cap, instead of sleeping until
// the next ack removal.
func TestApplyConnAckPropsWakesSlotWaiters(t *testing.T) {
	t.Parallel()

	conn := newHalfWriteNetConn(&halfWriteConn{})
	conn.receiveMaximum = 1
	conn.inflight[7] = pendingPublish{topic: "t/a", qos: 1, payload: []byte("held")}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- conn.waitInflightSlot(ctx)
	}()

	select {
	case err := <-done:
		t.Fatalf("slot wait returned early with %v, want blocked at cap 1", err)
	case <-time.After(200 * time.Millisecond):
	}

	conn.applyConnAckProps(connackProps{receiveMaximum: 2})

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("slot wait after cap raise: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("slot waiter never woke after ReceiveMaximum raised")
	}
}

// TestCloseAfterFatalSkipsGoodbye pins the Close goodbye gate: with
// a fatal broker DISCONNECT latched, Close releases the socket
// without writing DISCONNECT, while a non-fatal Close still sends
// the goodbye packet.
func TestCloseAfterFatalSkipsGoodbye(t *testing.T) {
	t.Parallel()

	fakeFatal := &halfWriteConn{}
	connFatal := newHalfWriteNetConn(fakeFatal)
	connFatal.fatalErr = fmt.Errorf("mqtt: broker disconnect reason 0x87: %w", errBrokerDisconnect)

	if err := connFatal.Close(); err != nil {
		t.Fatalf("close after fatal: %v", err)
	}

	_, accepted, closed := fakeFatal.snapshot()
	if len(accepted) != 0 {
		t.Fatalf("close after fatal wrote % x, want no goodbye DISCONNECT", accepted)
	}

	if !closed {
		t.Fatalf("close after fatal left socket open")
	}

	fakeOK := &halfWriteConn{}
	connOK := newHalfWriteNetConn(fakeOK)

	if err := connOK.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	_, accepted, closed = fakeOK.snapshot()
	if string(accepted) != string(EncodeDisconnect(Version5)) {
		t.Fatalf("normal close wrote % x, want DISCONNECT % x", accepted, EncodeDisconnect(Version5))
	}

	if !closed {
		t.Fatalf("normal close left socket open")
	}
}

// assertClosersGated fails if any closer result arrives within a
// short window while teardown stays gated.
func assertClosersGated(t *testing.T, results <-chan error) {
	t.Helper()

	deadline := time.Now().Add(200 * time.Millisecond)

	for time.Now().Before(deadline) {
		select {
		case err := <-results:
			t.Fatalf("concurrent close returned %v while teardown gated on reconMu", err)
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

// TestConcurrentCloseWaitsForTeardown proves concurrent Close calls
// wait out the first closer's teardown instead of returning nil
// mid-teardown: with teardown gated on reconMu no closer returns,
// and after release every closer reports nil with the goodbye sent
// exactly once.
func TestConcurrentCloseWaitsForTeardown(t *testing.T) {
	t.Parallel()

	fake := &pingFakeConn{}
	conn := newPingFakeNetConn(fake, 60)

	conn.reconMu.Lock()

	unlocked := false

	defer func() {
		if !unlocked {
			conn.reconMu.Unlock()
		}
	}()

	results := make(chan error, 5)

	for range 5 {
		go func() {
			results <- conn.Close()
		}()
	}

	waitSessionClosed(t, conn, func() {})

	assertClosersGated(t, results)

	conn.reconMu.Unlock()
	unlocked = true

	for range 5 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("concurrent close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("concurrent close never returned after teardown released")
		}
	}

	if accepted := fake.snapshot(); string(accepted) != string(EncodeDisconnect(Version5)) {
		t.Fatalf("concurrent close wrote % x, want exactly one DISCONNECT % x", accepted, EncodeDisconnect(Version5))
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("late close: %v", err)
	}

	if accepted := fake.snapshot(); string(accepted) != string(EncodeDisconnect(Version5)) {
		t.Fatalf("late close rewrote goodbye: % x, want exactly one DISCONNECT", accepted)
	}
}

// TestPublishDuringCloseFailsClosed proves a publish racing gated
// teardown fails with ErrBackendClosed instead of writing to the
// dying socket and reporting success: both the QoS 0 Publish entry
// and the central writePacketLocked closed check refuse before any
// bytes move.
func TestPublishDuringCloseFailsClosed(t *testing.T) {
	t.Parallel()

	fake := &pingFakeConn{}
	conn := newPingFakeNetConn(fake, 60)

	conn.reconMu.Lock()

	unlocked := false

	defer func() {
		if !unlocked {
			conn.reconMu.Unlock()
		}
	}()

	closeErr := make(chan error, 1)

	go func() {
		closeErr <- conn.Close()
	}()

	waitSessionClosed(t, conn, func() {})

	err := conn.Publish(context.Background(), "t/a", 0, false, []byte{0x01}, Properties{})
	if !errors.Is(err, dataplane.ErrBackendClosed) {
		t.Fatalf("publish during close err = %v, want ErrBackendClosed", err)
	}

	err = conn.writePacketLocked([]byte{0x30, 0x00}, "publish")
	if !errors.Is(err, dataplane.ErrBackendClosed) {
		t.Fatalf("writePacketLocked during close err = %v, want ErrBackendClosed", err)
	}

	if accepted := fake.snapshot(); len(accepted) != 0 {
		t.Fatalf("publish during close wrote % x to dying socket, want no bytes", accepted)
	}

	conn.reconMu.Unlock()
	unlocked = true

	select {
	case err := <-closeErr:
		if err != nil {
			t.Fatalf("gated close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("gated close never returned after release")
	}
}
