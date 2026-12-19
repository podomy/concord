// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package backend_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Packet type nibbles, restated from the spec so the fake broker
// framing stays independent of the concord codec.
const (
	typeConnect     = 0x1
	typeConnAck     = 0x2
	typePublish     = 0x3
	typePubAck      = 0x4
	typePubRec      = 0x5
	typePubRel      = 0x6
	typePubComp     = 0x7
	typeSubscribe   = 0x8
	typeSubAck      = 0x9
	typeUnsubscribe = 0xA
	typeUnsubAck    = 0xB
	typePingReq     = 0xC
	typePingResp    = 0xD
	typeDisconnect  = 0xE
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("backend conformance broker script")

// retainedMsg is one stored retained publish.
type retainedMsg struct {
	// topic is the retained topic.
	topic string
	// payload holds the retained PUBLISH payload bytes.
	payload []byte
	// propsRaw holds the v5 property section bytes (no length prefix).
	propsRaw []byte
}

// publishInfo is one parsed client PUBLISH seen by the broker.
type publishInfo struct {
	qos      byte
	dup      bool
	retained bool
	topic    string
	packetID uint16
	propsRaw []byte
	payload  []byte
}

// subscribeInfo is one parsed client SUBSCRIBE.
type subscribeInfo struct {
	packetID uint16
	filter   string
	options  byte
}

// broker is a minimal forwarding broker with a retained store.
// It serves every accepted connection in its own goroutine:
// SUBSCRIBE registers the filter and replays matching retained
// messages, PUBLISH is recorded, optionally stored as retained,
// and forwarded (QoS 0, original properties) to every subscriber
// whose filter matches, including the publisher when subscribed.
type broker struct {
	ln   net.Listener
	pubs chan publishInfo

	mu       sync.Mutex
	retained map[string]retainedMsg
	live     []*brokerConn
}

// brokerConn is one accepted connection plus its subscriptions.
type brokerConn struct {
	conn net.Conn
	// writeMu serializes packet writes from forwarders and the
	// owning handler goroutine.
	writeMu sync.Mutex
	// mu guards filters. Lock order: broker.mu, then this mu is
	// never taken with it reversed; handlers register under
	// broker.mu and snapshot through broker helpers.
	mu      sync.Mutex
	filters []string
}

// newBroker starts the accept loop for one test.
func newBroker(t *testing.T) *broker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{
		ln:       ln,
		pubs:     make(chan publishInfo, 64),
		retained: make(map[string]retainedMsg),
	}

	go b.acceptLoop()

	t.Cleanup(b.closeAll)

	return b
}

// closeAll releases the listener plus every accepted connection.
func (b *broker) closeAll() {
	if err := b.ln.Close(); err != nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	for _, bc := range b.live {
		if err := bc.conn.Close(); err != nil {
			continue
		}
	}
}

// acceptLoop serves every accepted connection in its own goroutine.
func (b *broker) acceptLoop() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}

		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			continue
		}

		bc := &brokerConn{conn: conn}

		b.mu.Lock()
		b.live = append(b.live, bc)
		b.mu.Unlock()

		go b.handleConn(bc)
	}
}

// addr returns the tcp:// broker URL for mqtt.Dial.
func (b *broker) addr() string {
	return "tcp://" + b.ln.Addr().String()
}

// retainedCount reports how many retained topics the broker holds.
func (b *broker) retainedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return len(b.retained)
}

// handleConn runs one client session: handshake, then packets
// until DISCONNECT or a read error.
func (b *broker) handleConn(bc *brokerConn) {
	defer b.unregister(bc)

	if err := b.handshake(bc); err != nil {
		return
	}

	for {
		done, err := b.handleStep(bc)
		if err != nil || done {
			return
		}
	}
}

// unregister drops one connection from the live set.
func (b *broker) unregister(bc *brokerConn) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, live := range b.live {
		if live == bc {
			b.live = append(b.live[:i], b.live[i+1:]...)

			return
		}
	}
}

// handshake runs the CONNECT read plus CONNACK write.
func (b *broker) handshake(bc *brokerConn) error {
	packet, err := bc.readPacket()
	if err != nil {
		return err
	}

	if len(packet) == 0 || packet[0]>>4 != typeConnect {
		return fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	return bc.writePacket(connAck())
}

// handleStep handles one client packet; done reports session end.
func (b *broker) handleStep(bc *brokerConn) (bool, error) {
	packet, err := bc.readPacket()
	if err == nil {
		return b.handlePacket(bc, packet)
	}

	// A read failure ends the session cleanly.
	return true, nil
}

// handlePacket handles one already-read client packet; done
// reports session end.
func (b *broker) handlePacket(bc *brokerConn, packet []byte) (bool, error) {
	if len(packet) == 0 {
		return false, nil
	}

	switch packet[0] >> 4 {
	case typeSubscribe:
		return false, b.onSubscribe(bc, packet)
	case typeUnsubscribe:
		return false, b.onUnsubscribe(bc, packet)
	case typePublish:
		return false, b.onPublish(bc, packet)
	case typePubRel:
		return false, b.onPubRel(bc, packet)
	case typePingReq:
		return false, bc.writePacket(packetPingResp())
	case typeDisconnect:
		return true, nil
	default:
		return false, nil
	}
}

// onSubscribe registers the filter, SUBACKs at the requested QoS,
// then replays every retained message matching the filter.
func (b *broker) onSubscribe(bc *brokerConn, packet []byte) error {
	sub, err := parseSubscribe(packet)
	if err != nil {
		return err
	}

	bc.addFilter(sub.filter)

	if err := bc.writePacket(subAck(sub.packetID, sub.options&0x03)); err != nil {
		return err
	}

	for _, msg := range b.retainedMatching(sub.filter) {
		if err := bc.writePacket(forwardPacket(msg.topic, msg.propsRaw, msg.payload, true)); err != nil {
			return err
		}
	}

	return nil
}

// onUnsubscribe drops the filter, then UNSUBACKs with reason 0.
func (b *broker) onUnsubscribe(bc *brokerConn, packet []byte) error {
	id, filter, err := parseUnsubscribe(packet)
	if err != nil {
		return err
	}

	bc.removeFilter(filter)

	return bc.writePacket(unsubAck(id))
}

// onPublish records one publish, stores it when retained (an empty
// payload clears the retained entry), acks QoS 1/2 ingress, and
// forwards it to every matching subscriber.
func (b *broker) onPublish(bc *brokerConn, packet []byte) error {
	pub, err := parsePublish(packet)
	if err != nil {
		return err
	}

	select {
	case b.pubs <- pub:
	default:
	}

	if pub.retained {
		b.storeRetained(pub)
	}

	if err := b.forward(pub); err != nil {
		return err
	}

	return b.ackIngress(bc, pub)
}

// ackIngress answers QoS 1 with PUBACK and QoS 2 with PUBREC;
// QoS 0 needs no answer.
func (b *broker) ackIngress(bc *brokerConn, pub publishInfo) error {
	switch pub.qos {
	case 1:
		return bc.writePacket(ackPacket(typePubAck, pub.packetID))
	case 2:
		return bc.writePacket(ackPacket(typePubRec, pub.packetID))
	default:
		return nil
	}
}

// onPubRel answers QoS 2 ingress completion with PUBCOMP.
func (b *broker) onPubRel(bc *brokerConn, packet []byte) error {
	id, err := parseAckID(packet)
	if err != nil {
		return err
	}

	return bc.writePacket(ackPacket(typePubComp, id))
}

// storeRetained records or clears one retained topic.
func (b *broker) storeRetained(pub publishInfo) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(pub.payload) == 0 {
		delete(b.retained, pub.topic)

		return
	}

	b.retained[pub.topic] = retainedMsg{
		topic:    pub.topic,
		payload:  append([]byte(nil), pub.payload...),
		propsRaw: append([]byte(nil), pub.propsRaw...),
	}
}

// retainedMatching snapshots retained messages matching filter.
func (b *broker) retainedMatching(filter string) []retainedMsg {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out []retainedMsg

	for _, msg := range b.retained {
		if filterMatches(filter, msg.topic) {
			out = append(out, msg)
		}
	}

	return out
}

// forward writes pub (as QoS 0) to every live connection holding a
// matching subscription, including the publisher when subscribed.
func (b *broker) forward(pub publishInfo) error {
	targets := b.matchingConns(pub.topic)
	wire := forwardPacket(pub.topic, pub.propsRaw, pub.payload, false)

	for _, bc := range targets {
		if err := bc.writePacket(wire); err != nil {
			continue
		}
	}

	return nil
}

// matchingConns snapshots connections subscribed to topic.
func (b *broker) matchingConns(topic string) []*brokerConn {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out []*brokerConn

	for _, bc := range b.live {
		if bc.subscribedTo(topic) {
			out = append(out, bc)
		}
	}

	return out
}

// addFilter registers one subscription filter on the connection.
func (bc *brokerConn) addFilter(filter string) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	bc.filters = append(bc.filters, filter)
}

// removeFilter drops one subscription filter from the connection.
func (bc *brokerConn) removeFilter(filter string) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	for i, held := range bc.filters {
		if held == filter {
			bc.filters = append(bc.filters[:i], bc.filters[i+1:]...)

			return
		}
	}
}

// subscribedTo reports whether any held filter matches topic.
func (bc *brokerConn) subscribedTo(topic string) bool {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	for _, filter := range bc.filters {
		if filterMatches(filter, topic) {
			return true
		}
	}

	return false
}

// filterMatches reports whether an MQTT topic filter matches a
// topic, covering exact, single-level (+), and multi-level (#)
// filters. Concord filters only ever use trailing "/#".
func filterMatches(filter, topic string) bool {
	if filter == "#" {
		return true
	}

	if prefix, ok := strings.CutSuffix(filter, "/#"); ok {
		return topic == prefix || strings.HasPrefix(topic, prefix+"/")
	}

	filterParts := strings.Split(filter, "/")
	topicParts := strings.Split(topic, "/")

	if len(filterParts) != len(topicParts) {
		return false
	}

	for i, part := range filterParts {
		if part != "+" && part != topicParts[i] {
			return false
		}
	}

	return true
}

// readPacket reads one framed packet with independent varint framing.
func (bc *brokerConn) readPacket() ([]byte, error) {
	header := make([]byte, 1)

	_, err := io.ReadFull(bc.conn, header)
	if err != nil {
		return nil, fmt.Errorf("broker read header: %w", err)
	}

	var remaining uint32

	var shift uint

	var prefix []byte

	for range 4 {
		one := make([]byte, 1)

		_, err := io.ReadFull(bc.conn, one)
		if err != nil {
			return nil, fmt.Errorf("broker read varint: %w", err)
		}

		prefix = append(prefix, one[0])
		remaining |= uint32(one[0]&0x7F) << shift

		if one[0]&0x80 == 0 {
			break
		}

		shift += 7
	}

	body := make([]byte, remaining)

	_, err = io.ReadFull(bc.conn, body)
	if err != nil {
		return nil, fmt.Errorf("broker read body: %w", err)
	}

	out := make([]byte, 0, 1+len(prefix)+len(body))
	out = append(out, header[0])
	out = append(out, prefix...)
	out = append(out, body...)

	return out, nil
}

// writePacket writes one whole packet under the connection write lock.
func (bc *brokerConn) writePacket(packet []byte) error {
	bc.writeMu.Lock()
	defer bc.writeMu.Unlock()

	total := 0

	for total < len(packet) {
		n, err := bc.conn.Write(packet[total:])
		total += n

		if err != nil {
			return fmt.Errorf("broker write: %w", err)
		}

		if n == 0 {
			return fmt.Errorf("broker write: %w", io.ErrShortWrite)
		}
	}

	return nil
}

// parsePublish decodes topic, packet id, properties, and payload.
func parsePublish(packet []byte) (publishInfo, error) {
	var info publishInfo

	if len(packet) < 2 || packet[0]>>4 != typePublish {
		return info, fmt.Errorf("%w: packet is not publish", errBrokerScript)
	}

	flags := packet[0] & 0x0F
	info.dup = flags&0x08 != 0
	info.qos = (flags >> 1) & 0x03
	info.retained = flags&0x01 != 0

	body, err := packetBody(packet)
	if err != nil {
		return info, err
	}

	info.topic, body, err = takeUTF8(body)
	if err != nil {
		return info, err
	}

	if info.qos > 0 {
		if len(body) < 2 {
			return info, fmt.Errorf("%w: publish missing packet id", errBrokerScript)
		}

		info.packetID = binary.BigEndian.Uint16(body[:2])
		body = body[2:]
	}

	props, rest, perr := takeVarintSection(body)
	if perr != nil {
		return info, perr
	}

	info.propsRaw = append([]byte(nil), props...)
	info.payload = append([]byte(nil), rest...)

	return info, nil
}

// parseSubscribe decodes packet id, filter, and options byte.
func parseSubscribe(packet []byte) (subscribeInfo, error) {
	var info subscribeInfo

	if len(packet) < 2 || packet[0]>>4 != typeSubscribe {
		return info, fmt.Errorf("%w: packet is not subscribe", errBrokerScript)
	}

	body, err := packetBody(packet)
	if err != nil {
		return info, err
	}

	if len(body) < 2 {
		return info, fmt.Errorf("%w: subscribe missing packet id", errBrokerScript)
	}

	info.packetID = binary.BigEndian.Uint16(body[:2])
	body = body[2:]

	_, body, err = takeVarintSection(body)
	if err != nil {
		return info, err
	}

	info.filter, body, err = takeUTF8(body)
	if err != nil {
		return info, err
	}

	if len(body) < 1 {
		return info, fmt.Errorf("%w: subscribe missing options", errBrokerScript)
	}

	info.options = body[0]

	return info, nil
}

// parseUnsubscribe decodes packet id and filter of one UNSUBSCRIBE.
func parseUnsubscribe(packet []byte) (uint16, string, error) {
	if len(packet) < 2 || packet[0]>>4 != typeUnsubscribe {
		return 0, "", fmt.Errorf("%w: packet is not unsubscribe", errBrokerScript)
	}

	body, err := packetBody(packet)
	if err != nil {
		return 0, "", err
	}

	if len(body) < 2 {
		return 0, "", fmt.Errorf("%w: unsubscribe missing packet id", errBrokerScript)
	}

	id := binary.BigEndian.Uint16(body[:2])
	body = body[2:]

	_, body, err = takeVarintSection(body)
	if err != nil {
		return 0, "", err
	}

	filter, _, ferr := takeUTF8(body)

	return id, filter, ferr
}

// parseAckID decodes the packet identifier of one bare ack packet.
func parseAckID(packet []byte) (uint16, error) {
	body, err := packetBody(packet)
	if err != nil {
		return 0, err
	}

	if len(body) < 2 {
		return 0, fmt.Errorf("%w: ack missing packet id", errBrokerScript)
	}

	return binary.BigEndian.Uint16(body[:2]), nil
}

// packetBody strips the fixed header plus remaining length varint.
func packetBody(packet []byte) ([]byte, error) {
	if len(packet) < 2 {
		return nil, fmt.Errorf("%w: packet shorter than header", errBrokerScript)
	}

	_, rest, err := takeVarint(packet[1:])
	if err != nil {
		return nil, err
	}

	return rest, nil
}

// takeVarint decodes one variable byte integer at the head of buf.
func takeVarint(buf []byte) (uint32, []byte, error) {
	var value uint32

	var shift uint

	for i, b := range buf {
		if i >= 4 {
			return 0, nil, fmt.Errorf("%w: varint exceeds 4 bytes", errBrokerScript)
		}

		value |= uint32(b&0x7F) << shift

		if b&0x80 == 0 {
			return value, buf[i+1:], nil
		}

		shift += 7
	}

	return 0, nil, fmt.Errorf("%w: truncated varint", errBrokerScript)
}

// takeVarintSection decodes a length-prefixed section.
func takeVarintSection(buf []byte) ([]byte, []byte, error) {
	length, rest, err := takeVarint(buf)
	if err != nil {
		return nil, nil, err
	}

	if uint64(len(rest)) < uint64(length) {
		return nil, nil, fmt.Errorf("%w: section length %d exceeds %d", errBrokerScript, length, len(rest))
	}

	return rest[:length], rest[length:], nil
}

// takeUTF8 decodes one two-byte-length-prefixed string.
func takeUTF8(buf []byte) (string, []byte, error) {
	if len(buf) < 2 {
		return "", nil, fmt.Errorf("%w: string shorter than header", errBrokerScript)
	}

	length := int(binary.BigEndian.Uint16(buf[:2]))

	if len(buf)-2 < length {
		return "", nil, fmt.Errorf("%w: string length %d exceeds %d", errBrokerScript, length, len(buf)-2)
	}

	return string(buf[2 : 2+length]), buf[2+length:], nil
}

// varintBytes renders one variable byte integer.
func varintBytes(value uint32) []byte {
	var out []byte

	remaining := value

	for {
		enc := byte(remaining % 128)
		remaining /= 128

		if remaining > 0 {
			enc |= 0x80
		}

		out = append(out, enc)

		if remaining == 0 {
			return out
		}
	}
}

// utf8Bytes renders one length-prefixed UTF-8 string.
func utf8Bytes(value string) []byte {
	out := make([]byte, 2+len(value))
	binary.BigEndian.PutUint16(out[:2], uint16(len(value))) //nolint:gosec // G115: test topics stay far below the 65535 ceiling
	copy(out[2:], value)

	return out
}

// packet renders a fixed header plus body for one packet type.
func packet(ptype, flags byte, body []byte) []byte {
	out := []byte{ptype<<4 | (flags & 0x0F)}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling
	out = append(out, body...)

	return out
}

// connAck renders one accepted v5 CONNACK with empty properties.
func connAck() []byte {
	return packet(typeConnAck, 0, []byte{0x00, 0x00, 0x00})
}

// subAck renders one v5 SUBACK with one granted code.
func subAck(id uint16, granted byte) []byte {
	body := []byte{byte(id >> 8), byte(id), 0x00, granted} //nolint:gosec // G115: packet id halves always fit in one byte

	return packet(typeSubAck, 0, body)
}

// unsubAck renders one v5 UNSUBACK with reason 0.
func unsubAck(id uint16) []byte {
	body := []byte{byte(id >> 8), byte(id), 0x00, 0x00} //nolint:gosec // G115: packet id halves always fit in one byte

	return packet(typeUnsubAck, 0, body)
}

// ackPacket renders one bare ack packet (PUBACK, PUBREC, PUBCOMP).
func ackPacket(ptype byte, id uint16) []byte {
	return packet(ptype, 0, []byte{byte(id >> 8), byte(id)}) //nolint:gosec // G115: packet id halves always fit in one byte
}

// packetPingResp renders one PINGRESP packet.
func packetPingResp() []byte {
	return packet(typePingResp, 0, nil)
}

// forwardPacket renders one broker-to-client QoS 0 PUBLISH keeping
// the original property section bytes.
func forwardPacket(topic string, propsRaw, payload []byte, retained bool) []byte {
	body := utf8Bytes(topic)
	body = append(body, varintBytes(uint32(len(propsRaw)))...) //nolint:gosec // G115: test property sections stay far below the varint ceiling
	body = append(body, propsRaw...)
	body = append(body, payload...)

	var flags byte
	if retained {
		flags = 0x01
	}

	return packet(typePublish, flags, body)
}
