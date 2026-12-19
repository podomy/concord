// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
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
	typePingReq     = 0xC
	typePingResp    = 0xD
	typeDisconnect  = 0xE
	typeAuth        = 0xF
	typeUnsubscribe = 0xA
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("session conformance broker script")

// broker is a scriptable fake MQTT broker on a loopback listener.
//
// Every accepted connection is available to a test script goroutine
// through the conns channel. The accept loop keeps running so
// reconnect flows script second sessions the same way.
type broker struct {
	ln      net.Listener
	version mqtt.Version
	conns   chan *brokerConn

	mu   sync.Mutex
	live []*brokerConn
}

// brokerConn is one accepted script-side connection.
type brokerConn struct {
	conn  net.Conn
	index int
}

// connectInfo is the parsed head of one client CONNECT.
type connectInfo struct {
	proto      string
	level      byte
	flags      byte
	keepAlive  uint16
	clientID   string
	cleanStart bool
}

// publishInfo is one parsed client PUBLISH.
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

// newBroker starts the accept loop for one test.
func newBroker(t *testing.T, version mqtt.Version) *broker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{ln: ln, version: version, conns: make(chan *brokerConn, 16)}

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

// acceptLoop feeds every accepted connection to the conns channel.
func (b *broker) acceptLoop() {
	for index := 0; ; index++ {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}

		bc := &brokerConn{conn: conn, index: index}

		// A generous ceiling keeps script reads from hanging the
		// test binary; tests tighten deadlines per step.
		if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			continue
		}

		b.mu.Lock()
		b.live = append(b.live, bc)
		b.mu.Unlock()

		b.conns <- bc
	}
}

// addr returns the loopback broker URL for mqtt.Dial.
func (b *broker) addr() string {
	return "tcp://" + b.ln.Addr().String()
}

// acceptOne waits for the next accepted connection or ctx expiry.
func (b *broker) acceptOne(ctx context.Context) (*brokerConn, error) {
	select {
	case bc := <-b.conns:
		return bc, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("broker accept: %w", ctx.Err())
	}
}

// noReconnectWithin reports whether no new connection arrives in d.
func (b *broker) noReconnectWithin(d time.Duration) bool {
	select {
	case <-b.conns:
		return false
	case <-time.After(d):
		return true
	}
}

// serveScript runs one single-session broker script in the
// background and reports its error on the returned channel. The
// script owns the accepted connection from handshake onward.
func serveScript(rb *broker, script func(bc *brokerConn) error) chan error {
	done := make(chan error, 1)

	go func() {
		bc, err := rb.acceptOne(context.Background())
		if err != nil {
			done <- err

			return
		}

		done <- script(bc)
	}()

	return done
}

// readPacket reads one framed packet with the broker's own varint
// framing (no concord codec).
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

// writePacket writes one whole packet.
func (bc *brokerConn) writePacket(packet []byte) error {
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

// readConnect reads and parses one client CONNECT head.
func (bc *brokerConn) readConnect(version mqtt.Version) (connectInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return connectInfo{}, err
	}

	return parseConnect(version, packet)
}

// parseConnect decodes the CONNECT fields the conformance tests pin:
// protocol name, level, flags, keepalive, and client identifier.
// Will and credential tails are walked to stay framed, not asserted.
func parseConnect(version mqtt.Version, packet []byte) (connectInfo, error) {
	var info connectInfo

	if len(packet) < 2 || packet[0]>>4 != typeConnect {
		return info, fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	body, err := packetBody(packet)
	if err != nil {
		return info, err
	}

	info.proto, body, err = takeUTF8(body)
	if err != nil {
		return info, err
	}

	if len(body) < 4 {
		return info, fmt.Errorf("%w: connect head truncated", errBrokerScript)
	}

	info.level = body[0]
	info.flags = body[1]
	info.keepAlive = binary.BigEndian.Uint16(body[2:4])
	body = body[4:]

	if version == mqtt.Version5 {
		_, body, err = takeVarint(body)
		if err != nil {
			return info, err
		}
	}

	info.clientID, _, err = takeUTF8(body)
	if err != nil {
		return info, err
	}

	info.cleanStart = info.flags&0x02 != 0

	return info, nil
}

// readPublishAfterPings reads packets until a PUBLISH arrives,
// skipping keepalive PINGREQs a due ping loop may legitimately
// interleave ahead of the publish under test.
func (bc *brokerConn) readPublishAfterPings() (publishInfo, error) {
	for {
		packet, err := bc.readPacket()
		if err != nil {
			return publishInfo{}, err
		}

		if len(packet) > 0 && packet[0]>>4 == typePingReq {
			continue
		}

		return parsePublish(mqtt.Version5, packet)
	}
}

// readPublish reads and parses one v5 client PUBLISH.
func (bc *brokerConn) readPublish() (publishInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return publishInfo{}, err
	}

	return parsePublish(mqtt.Version5, packet)
}

// parsePublish decodes topic, packet id (QoS above zero), the v5
// property section raw bytes, and payload.
func parsePublish(version mqtt.Version, packet []byte) (publishInfo, error) {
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

	if version == mqtt.Version5 {
		raw, rest, rerr := takeVarintSection(body)
		if rerr != nil {
			return info, rerr
		}

		info.propsRaw = raw
		body = rest
	}

	info.payload = append([]byte(nil), body...)

	return info, nil
}

// readSubscribe reads one v5 client SUBSCRIBE for a single filter.
func (bc *brokerConn) readSubscribe() (subscribeInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return subscribeInfo{}, err
	}

	return parseSubscribe(packet)
}

// parseSubscribe decodes packet id, filter, and the options byte
// (requested QoS rides its low nibble) from one v5 SUBSCRIBE.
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

// discardUntilEnd reads packets until DISCONNECT or a read error.
// Scripts use it to hold a session open without acting on keepalive
// probes; both endings are clean session ends for a script.
func (bc *brokerConn) discardUntilEnd() {
	for {
		packet, err := bc.readPacket()
		if err != nil {
			return
		}

		if len(packet) > 0 && packet[0]>>4 == typeDisconnect {
			return
		}
	}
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

// takeVarintSection decodes a length-prefixed section and returns
// the section bytes plus the remainder.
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
	raw, rest, err := takeBinary(buf)
	if err != nil {
		return "", nil, err
	}

	return string(raw), rest, nil
}

// takeBinary decodes one two-byte-length-prefixed blob.
func takeBinary(buf []byte) ([]byte, []byte, error) {
	if len(buf) < 2 {
		return nil, nil, fmt.Errorf("%w: binary shorter than header", errBrokerScript)
	}

	length := int(binary.BigEndian.Uint16(buf[:2]))

	if len(buf)-2 < length {
		return nil, nil, fmt.Errorf("%w: binary length %d exceeds %d", errBrokerScript, length, len(buf)-2)
	}

	return buf[2 : 2+length], buf[2+length:], nil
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
	binary.BigEndian.PutUint16(out[:2], uint16(len(value))) //nolint:gosec // G115: test topics stay far below the 65535 string ceiling
	copy(out[2:], value)

	return out
}

// propTwo renders a two-byte property.
func propTwo(id byte, value uint16) []byte {
	return []byte{id, byte(value >> 8), byte(value)} //nolint:gosec // G115: two byte halves always fit in one byte
}

// propFour renders a four-byte property.
func propFour(id byte, value uint32) []byte {
	return []byte{id, byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)} //nolint:gosec // G115: four byte slices always fit in one byte each
}

// propString renders a UTF-8 string property.
func propString(id byte, value string) []byte {
	return append([]byte{id}, utf8Bytes(value)...)
}

// propByte renders a single-byte property.
func propByte(id, value byte) []byte {
	return []byte{id, value}
}

// packet renders a fixed header plus body for one packet type.
func packet(ptype, flags byte, body []byte) []byte {
	out := []byte{ptype<<4 | (flags & 0x0F)}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling
	out = append(out, body...)

	return out
}

// connAck renders one CONNACK for the broker version.
func connAck(version mqtt.Version, reason byte, props []byte) []byte {
	if version == mqtt.Version311 {
		return packet(typeConnAck, 0, []byte{0x00, reason})
	}

	body := []byte{0x00, reason}
	body = append(body, varintBytes(uint32(len(props)))...) //nolint:gosec // G115: test property sections stay far below the varint ceiling
	body = append(body, props...)

	return packet(typeConnAck, 0, body)
}

// subAck renders one v5 SUBACK with one granted code.
func subAck(id uint16, granted byte) []byte {
	body := []byte{byte(id >> 8), byte(id), 0x00, granted} //nolint:gosec // G115: packet id halves always fit in one byte

	return packet(typeSubAck, 0, body)
}

// pubAckPacket renders one bare PUBACK packet.
func pubAckPacket(id uint16) []byte {
	return packet(typePubAck, 0, []byte{byte(id >> 8), byte(id)}) //nolint:gosec // G115: packet id halves always fit in one byte
}

// publishPacket renders one broker-to-client PUBLISH by hand.
//
// Version5 appends an empty property section; 3.1.1 omits it.
func publishPacket(version mqtt.Version, topic string, id uint16, qos byte, dup bool, payload []byte) []byte {
	body := utf8Bytes(topic)

	if qos > 0 {
		body = append(body, byte(id>>8), byte(id)) //nolint:gosec // G115: packet id halves always fit in one byte
	}

	if version == mqtt.Version5 {
		body = append(body, 0x00)
	}

	body = append(body, payload...)

	var flags byte

	if dup {
		flags |= 0x08
	}

	flags |= qos << 1

	return packet(typePublish, flags, body)
}

// disconnectPacket renders one broker DISCONNECT.
//
// Version311 is the bare two-byte form; v5 carries the reason byte
// plus an empty property section.
func disconnectPacket(version mqtt.Version, reason byte) []byte {
	if version == mqtt.Version311 {
		return packet(typeDisconnect, 0, nil)
	}

	return packet(typeDisconnect, 0, []byte{reason, 0x00})
}

// authPacket renders one v5 AUTH with reason plus empty properties.
func authPacket(reason byte) []byte {
	return packet(typeAuth, 0, []byte{reason, 0x00})
}

// servePublishLoop reads client packets, reporting each publish
// and acking QoS 1 publishes, until DISCONNECT or a read error.
func servePublishLoop(bc *brokerConn, version mqtt.Version, pubs chan<- publishInfo) error {
	for {
		packet, err := bc.readPacket()
		if err == nil {
			if len(packet) == 0 {
				continue
			}

			done, serr := servePublishStep(bc, version, packet, pubs)
			if serr != nil {
				return serr
			}

			if done {
				return nil
			}

			continue
		}

		// A read failure is a clean session end for a script: the
		// client hung up or the test cleanup closed the socket.
		return nil
	}
}

// servePublishStep handles one client packet for servePublishLoop,
// reporting whether the session is over.
func servePublishStep(bc *brokerConn, version mqtt.Version, packet []byte, pubs chan<- publishInfo) (bool, error) {
	switch packet[0] >> 4 {
	case typePublish:
		info, err := parsePublish(version, packet)
		if err != nil {
			return false, err
		}

		if info.qos == 1 {
			if err := bc.writePacket(pubAckPacket(info.packetID)); err != nil {
				return false, err
			}
		}

		select {
		case pubs <- info:
		default:
		}

		return false, nil
	case typeDisconnect:
		return true, nil
	default:
		return false, nil
	}
}

// awaitConnect fails the test unless a CONNECT report arrives.
func awaitConnect(t *testing.T, ctx context.Context, ch <-chan connectInfo, what string) connectInfo {
	t.Helper()

	select {
	case info := <-ch:
		return info
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return connectInfo{}
	}
}

// awaitPublish fails the test unless a publish report arrives.
func awaitPublish(t *testing.T, ctx context.Context, ch <-chan publishInfo, what string) publishInfo {
	t.Helper()

	select {
	case info := <-ch:
		return info
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return publishInfo{}
	}
}

// awaitScript fails the test unless a broker script ends cleanly.
func awaitScript(t *testing.T, ctx context.Context, done <-chan error, what string) {
	t.Helper()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-ctx.Done():
		t.Fatalf("%s never finished: %v", what, ctx.Err())
	}
}

// waitReconnects fails the test unless the client reconnect
// counter reaches 1 before ctx ends.
//
// The counter moves at the end of a resume, after the fresh socket
// swap, which makes it the reliable barrier between "broker saw the
// new CONNECT" and "publishes land on the new socket": a publish
// issued in the flag window before resume starts still goes to the
// stale socket and QoS 0 loss there is by design.
func waitReconnects(t *testing.T, ctx context.Context, conn interface{ Reconnects() uint64 }) {
	t.Helper()

	for conn.Reconnects() < 1 {
		select {
		case <-ctx.Done():
			t.Fatalf("reconnect counter = %d, want 1: %v", conn.Reconnects(), ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// handshake runs the broker side CONNECT read plus CONNACK write for
// one session and reports the parsed CONNECT.
func handshake(bc *brokerConn, version mqtt.Version, props []byte) (connectInfo, error) {
	info, err := bc.readConnect(version)
	if err != nil {
		return info, err
	}

	err = bc.writePacket(connAck(version, 0x00, props))
	if err != nil {
		return info, err
	}

	return info, nil
}
