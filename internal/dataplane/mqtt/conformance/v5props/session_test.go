// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package v5props_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Session level conformance through exported Dial: a scripted broker
// (local copy of the pattern in netconn_test.go, no internal helpers)
// pushes foreign-property publishes and property-carrying acks. The
// tolerated publish must reach Receive with user properties intact
// and no drop counted; malformed and aliased publishes must drop and
// count instead. SUBACK, PUBACK, and UNSUBACK properties follow
// MQTT v5 section 2.2.2: Reason String (0x1F) and User Property
// (0x26) are valid on the ack family.

const (
	packetTypePublish      = 0x3
	packetTypePubAck       = 0x4
	packetTypePubRec       = 0x5
	packetTypePubRel       = 0x6
	packetTypePubComp      = 0x7
	packetTypeSubscribe    = 0x8
	packetTypeSubAck       = 0x9
	packetTypeUnsubscribe  = 0xA
	packetTypeUnsubAck     = 0xB
	packetTypePingReq      = 0xC
	packetTypeDisconnect   = 0xE
	sessionTestTimeoutSecs = 5
)

// sessionConn is the exported surface Dial returns, restated locally
// because the concrete type is unexported.
type sessionConn interface {
	mqtt.Conn
	// Subscribe registers one topic filter with the broker.
	Subscribe(ctx context.Context, filter string, qos byte) error
	// Unsubscribe removes one topic filter from the broker.
	Unsubscribe(ctx context.Context, filter string) error
}

// scriptedBroker is a minimal one-client MQTT v5 broker for these
// tests: CONNACK on CONNECT, PUBACK on QoS 1 PUBLISH, SUBACK on
// SUBSCRIBE, UNSUBACK on UNSUBSCRIBE, PINGRESP on PINGREQ. With
// ackProps set, every ack carries Reason String plus User Property.
type scriptedBroker struct {
	// mu guards conn and serializes frame writes.
	mu sync.Mutex
	// listener accepts the one client session.
	listener net.Listener
	// conn is the accepted client socket, nil until accept.
	conn net.Conn
	// ackProps selects property-carrying ack replies.
	ackProps bool
	// clientPubs, when non-nil, receives each decoded client publish.
	clientPubs chan<- mqtt.PublishPacket
	// pubAcks, when non-nil, receives packet ids from client PUBACKs.
	pubAcks chan<- uint16
}

// startScriptedBroker listens on loopback and serves in background.
func startScriptedBroker(t *testing.T, ackProps bool) *scriptedBroker {
	t.Helper()

	return startScriptedBrokerWithCapture(t, ackProps, nil, nil)
}

// startScriptedBrokerWithCapture is startScriptedBroker with client
// publish and PUBACK capture for the Paho-mined session tests. Nil
// channels disable capture. The capture channels are set before the
// serve goroutine starts, so no lock is needed to read them.
func startScriptedBrokerWithCapture(t *testing.T, ackProps bool, pubs chan<- mqtt.PublishPacket, acks chan<- uint16) *scriptedBroker {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	broker := &scriptedBroker{listener: listener, ackProps: ackProps, clientPubs: pubs, pubAcks: acks}

	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Logf("broker listener close: %v", err)
		}

		broker.mu.Lock()
		conn := broker.conn
		broker.mu.Unlock()

		if conn != nil {
			if err := conn.Close(); err != nil {
				t.Logf("broker conn close: %v", err)
			}
		}
	})

	go broker.serve()

	return broker
}

// addr returns the listen address for Dial.
func (b *scriptedBroker) addr() string {
	return b.listener.Addr().String()
}

// serve accepts one client and answers until disconnect or error.
func (b *scriptedBroker) serve() {
	conn, err := b.listener.Accept()
	if err != nil {
		return
	}

	b.mu.Lock()
	b.conn = conn
	b.mu.Unlock()

	if _, err := readFrame(conn); err != nil {
		return
	}

	// CONNACK: session present 0, reason 0, empty properties.
	if err := b.writeFrame([]byte{0x20, 0x03, 0x00, 0x00, 0x00}); err != nil {
		return
	}

	for {
		frame, err := readFrame(conn)
		if err != nil {
			return
		}

		if !b.answer(frame) {
			return
		}
	}
}

// answer handles one client frame; false ends the session.
func (b *scriptedBroker) answer(frame []byte) bool {
	if len(frame) == 0 {
		return true
	}

	switch frame[0] >> 4 {
	case packetTypePublish:
		return b.answerPublish(frame)
	case packetTypePubAck:
		return b.answerPubAck(frame)
	case packetTypePubRec:
		return b.answerPubRec(frame)
	case packetTypePubRel:
		return b.answerPubRel(frame)
	case packetTypeSubscribe:
		return b.answerSubscribe(frame)
	case packetTypeUnsubscribe:
		return b.answerUnsubscribe(frame)
	case packetTypePingReq:
		return b.writeFrame([]byte{0xD0, 0x00}) == nil
	case packetTypeDisconnect:
		return false
	default:
		return true
	}
}

// answerPubAck captures one client PUBACK id when capture is on.
func (b *scriptedBroker) answerPubAck(frame []byte) bool {
	id, ok := framePacketID(frame)
	if ok && b.pubAcks != nil {
		select {
		case b.pubAcks <- id:
		default:
		}
	}

	return true
}

// answerPubRec answers a client PUBREC for a broker QoS 2 publish
// with PUBREL (reserved flags 0010).
func (b *scriptedBroker) answerPubRec(frame []byte) bool {
	id, ok := framePacketID(frame)
	if !ok {
		return true
	}

	pubrel := []byte{0x62, 0x02, byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte

	return b.writeFrame(pubrel) == nil
}

// answerPubRel answers a client PUBREL for a client QoS 2 publish
// with PUBCOMP so the client publish call completes.
func (b *scriptedBroker) answerPubRel(frame []byte) bool {
	id, ok := framePacketID(frame)
	if !ok {
		return true
	}

	body := []byte{byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte

	return b.writeFrame(framedPacket(packetTypePubComp, body)) == nil
}

// answerPublish captures client publishes when capture is on, acks
// QoS 1 publishes (with ack properties on request), and answers
// QoS 2 publishes with PUBREC.
func (b *scriptedBroker) answerPublish(frame []byte) bool {
	decoded, _, err := mqtt.DecodePublish(mqtt.Version5, frame)
	if err != nil {
		return true
	}

	if b.clientPubs != nil {
		select {
		case b.clientPubs <- decoded:
		default:
		}
	}

	switch decoded.QoS {
	case 1:
		return b.answerPublishQoS1(decoded.PacketID)
	case 2:
		body := []byte{byte(decoded.PacketID >> 8), byte(decoded.PacketID)} //nolint:gosec // G115: packet id halves always fit in one byte

		return b.writeFrame(framedPacket(packetTypePubRec, body)) == nil
	default:
		return true
	}
}

// answerPublishQoS1 PUBACKs one client QoS 1 publish by packet id.
func (b *scriptedBroker) answerPublishQoS1(packetID uint16) bool {
	if !b.ackProps {
		ack, err := mqtt.EncodePubAck(packetID)
		if err != nil {
			return true
		}

		return b.writeFrame(ack) == nil
	}

	body := []byte{byte(packetID >> 8), byte(packetID), 0x00} //nolint:gosec // G115: packet id halves always fit in one byte
	body = append(body, b.ackPropsField()...)

	return b.writeFrame(framedPacket(packetTypePubAck, body)) == nil
}

// answerSubscribe acks one SUBSCRIBE with granted QoS 0.
func (b *scriptedBroker) answerSubscribe(frame []byte) bool {
	id, ok := framePacketID(frame)
	if !ok {
		return true
	}

	body := []byte{byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte
	body = append(body, b.ackPropsField()...)
	body = append(body, 0x00)

	return b.writeFrame(framedPacket(packetTypeSubAck, body)) == nil
}

// answerUnsubscribe answers one UNSUBSCRIBE with reason 0.
func (b *scriptedBroker) answerUnsubscribe(frame []byte) bool {
	id, ok := framePacketID(frame)
	if !ok {
		return true
	}

	body := []byte{byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte
	body = append(body, b.ackPropsField()...)
	body = append(body, 0x00)

	return b.writeFrame(framedPacket(packetTypeUnsubAck, body)) == nil
}

// ackPropsField renders the ack property section: Reason String plus
// a user property when ackProps is set, else an empty section.
func (b *scriptedBroker) ackPropsField() []byte {
	if !b.ackProps {
		return []byte{0x00}
	}

	props := concatProps(
		concatProps([]byte{propIDReasonString}, lpString("broker ack")),
		userProperty("broker", "v5props"),
	)

	return append(varintBytes(uint32(len(props))), props...) //nolint:gosec // G115: test sections stay far below the varint ceiling
}

// framedPacket renders one fixed header plus body for ack types.
func framedPacket(packetType byte, body []byte) []byte {
	out := []byte{packetType << 4}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling

	return append(out, body...)
}

// writeFrame writes one whole frame under the broker lock.
func (b *scriptedBroker) writeFrame(frame []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.conn == nil {
		return errors.New("mqtt v5props: broker has no client conn") //nolint:wrapcheck // test helper sentinel, nothing to wrap
	}

	err := b.conn.SetWriteDeadline(time.Now().Add(sessionTestTimeoutSecs * time.Second))
	if err != nil {
		return fmt.Errorf("v5props: broker write deadline: %w", err)
	}

	for len(frame) > 0 {
		n, err := b.conn.Write(frame)
		if err != nil {
			return fmt.Errorf("v5props: broker write: %w", err)
		}

		if n == 0 {
			return errors.New("mqtt v5props: broker short write") //nolint:wrapcheck // test helper sentinel, nothing to wrap
		}

		frame = frame[n:]
	}

	return nil
}

// pushRaw sends one broker-to-client frame to the client.
func (b *scriptedBroker) pushRaw(frame []byte) error {
	err := b.writeFrame(frame)
	if err != nil {
		return fmt.Errorf("v5props: broker push: %w", err)
	}

	return nil
}

// readFrame reads one framed packet from a socket.
func readFrame(conn net.Conn) ([]byte, error) {
	header := make([]byte, 1)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		return nil, fmt.Errorf("v5props: read header: %w", err)
	}

	var remaining uint32

	var shift uint

	lengthBytes := make([]byte, 0, 4)

	for range 4 {
		one := make([]byte, 1)

		_, err := io.ReadFull(conn, one)
		if err != nil {
			return nil, fmt.Errorf("v5props: read length: %w", err)
		}

		lengthBytes = append(lengthBytes, one[0])
		remaining |= uint32(one[0]&0x7F) << shift

		if one[0]&0x80 == 0 {
			break
		}

		shift += 7
	}

	body := make([]byte, remaining)

	_, err = io.ReadFull(conn, body)
	if err != nil {
		return nil, fmt.Errorf("v5props: read body: %w", err)
	}

	out := make([]byte, 0, 1+len(lengthBytes)+len(body))
	out = append(out, header[0])
	out = append(out, lengthBytes...)
	out = append(out, body...)

	return out, nil
}

// framePacketID extracts the packet id (first two body bytes).
func framePacketID(frame []byte) (uint16, bool) {
	body := frameBody(frame)
	if len(body) < 2 {
		return 0, false
	}

	return uint16(body[0])<<8 | uint16(body[1]), true
}

// frameBody returns the bytes after the fixed header plus length.
func frameBody(frame []byte) []byte {
	if len(frame) < 2 {
		return nil
	}

	for i := 1; i < len(frame) && i < 5; i++ {
		if frame[i]&0x80 == 0 {
			return frame[i+1:]
		}
	}

	return nil
}

// dialSession opens one client session against the scripted broker.
func dialSession(t *testing.T, broker *scriptedBroker) sessionConn {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), sessionTestTimeoutSecs*time.Second)
	defer cancel()

	cfg := mqtt.MqttConfig{
		BrokerURL:     "tcp://" + broker.addr(),
		ClientID:      "v5props-conformance",
		Version:       mqtt.Version5,
		KeepAliveSecs: 30,
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Logf("client close: %v", err)
		}
	})

	var session sessionConn = conn

	return session
}

// waitForDropped polls until the drop counter reaches want.
func waitForDropped(t *testing.T, conn sessionConn, want uint64) {
	t.Helper()

	deadline := time.Now().Add(sessionTestTimeoutSecs * time.Second)

	for time.Now().Before(deadline) {
		if conn.Dropped() >= want {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("dropped = %d, want at least %d", conn.Dropped(), want)
}

// TestSessionForeignPublishDelivered pushes one QoS 0 publish carrying
// broker-added Subscription Identifier and Message Expiry (plus the
// rest of the tolerated set) and checks Receive delivers it with the
// user properties intact and no drop counted.
func TestSessionForeignPublishDelivered(t *testing.T) {
	t.Parallel()

	broker := startScriptedBroker(t, false)
	conn := dialSession(t, broker)

	props := concatProps(
		concatProps([]byte{propIDSubscriptionID}, varintBytes(9)),
		[]byte{propIDMessageExpiry, 0x00, 0x00, 0x00, 0x3C},
		[]byte{propIDPayloadFormat, 0x01},
		concatProps([]byte{propIDContentType}, lpString("application/json")),
		userProperty("type-hash", conformanceTypeHash),
		userProperty("frame", "map"),
	)

	packet := publishWithProps(0, 0, props, []byte("session-payload"))

	err := broker.pushRaw(packet)
	if err != nil {
		t.Fatalf("push: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), sessionTestTimeoutSecs*time.Second)
	defer cancel()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}

	if msg.Topic != testTopic {
		t.Fatalf("topic = %q, want %q", msg.Topic, testTopic)
	}

	if string(msg.Payload) != "session-payload" {
		t.Fatalf("payload = %q, want session-payload", msg.Payload)
	}

	if msg.Props.TypeHash != conformanceTypeHash {
		t.Fatalf("type hash = %q, want %q", msg.Props.TypeHash, conformanceTypeHash)
	}

	if msg.Props.Extra["frame"] != "map" {
		t.Fatalf("extra = %v, want frame map", msg.Props.Extra)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
}

// TestSessionTopicAliasPublishDropped pushes an aliased publish: it
// must drop and count, and the following plain publish must still
// deliver.
func TestSessionTopicAliasPublishDropped(t *testing.T) {
	t.Parallel()

	broker := startScriptedBroker(t, false)
	conn := dialSession(t, broker)

	aliased := publishWithProps(0, 0, []byte{propIDTopicAlias, 0x00, 0x07}, []byte("aliased"))

	err := broker.pushRaw(aliased)
	if err != nil {
		t.Fatalf("push aliased: %v", err)
	}

	waitForDropped(t, conn, 1)

	good := publishWithProps(0, 0, userProperty("frame", "map"), []byte("good"))

	err = broker.pushRaw(good)
	if err != nil {
		t.Fatalf("push good: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), sessionTestTimeoutSecs*time.Second)
	defer cancel()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}

	if string(msg.Payload) != "good" {
		t.Fatalf("payload = %q, want good", msg.Payload)
	}

	if dropped := conn.Dropped(); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
}

// TestSessionAckPropsTolerated checks SUBACK, PUBACK, and UNSUBACK
// replies carrying Reason String plus User Property complete their
// client waiters instead of failing the operation.
func TestSessionAckPropsTolerated(t *testing.T) {
	t.Parallel()

	broker := startScriptedBroker(t, true)
	conn := dialSession(t, broker)

	ctx, cancel := context.WithTimeout(context.Background(), sessionTestTimeoutSecs*time.Second)
	defer cancel()

	err := conn.Subscribe(ctx, "concord/0/rt/#", 0)
	if err != nil {
		t.Fatalf("subscribe with suback props: %v", err)
	}

	err = conn.Publish(ctx, testTopic, 1, false, []byte("ack-me"), mqtt.Properties{})
	if err != nil {
		t.Fatalf("publish with puback props: %v", err)
	}

	err = conn.Unsubscribe(ctx, "concord/0/rt/#")
	if err != nil {
		t.Fatalf("unsubscribe with unsuback props: %v", err)
	}
}
