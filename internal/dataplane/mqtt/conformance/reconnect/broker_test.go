// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconnect_test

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
)

// Packet type nibbles, restated from the spec so the fake broker
// framing stays independent of the concord codec.
const (
	typeConnect    = 0x1
	typeConnAck    = 0x2
	typePublish    = 0x3
	typePubAck     = 0x4
	typePubRec     = 0x5
	typePubRel     = 0x6
	typePubComp    = 0x7
	typeSubscribe  = 0x8
	typeSubAck     = 0x9
	typeDisconnect = 0xE
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("reconnect conformance broker script")

// broker is a scriptable fake MQTT broker on a loopback listener.
// Every accepted connection is available to a test script goroutine
// through the conns channel, so redials script second sessions the
// same way as first ones.
type broker struct {
	ln    net.Listener
	conns chan *brokerConn

	mu   sync.Mutex
	live []*brokerConn
}

// brokerConn is one accepted script-side connection.
type brokerConn struct {
	conn net.Conn
	mu   sync.Mutex
}

// connectInfo is the parsed head of one client CONNECT.
type connectInfo struct {
	// level is the protocol level byte.
	level byte
	// flags is the raw CONNECT flags byte.
	flags byte
	// cleanStart reports the clean-start bit (0x02).
	cleanStart bool
	// clientID is the CONNECT client identifier.
	clientID string
}

// publishInfo is one parsed client PUBLISH.
type publishInfo struct {
	qos      byte
	dup      bool
	retained bool
	topic    string
	packetID uint16
	payload  []byte
}

// subscribeInfo is one parsed client SUBSCRIBE.
type subscribeInfo struct {
	packetID uint16
	filter   string
	options  byte
}

// ackInfo is one parsed bare ack packet (PUBREC, PUBREL, PUBCOMP).
type ackInfo struct {
	ptype byte
	id    uint16
	raw   []byte
}

// newBroker starts the accept loop for one test.
func newBroker(t *testing.T) *broker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{ln: ln, conns: make(chan *brokerConn, 16)}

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
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}

		bc := &brokerConn{conn: conn}

		if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			continue
		}

		b.mu.Lock()
		b.live = append(b.live, bc)
		b.mu.Unlock()

		b.conns <- bc
	}
}

// addr returns the tcp:// broker URL for mqtt.Dial.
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

// acceptScript waits for the next connection on a bounded script ctx.
func (b *broker) acceptScript() (*brokerConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	return b.acceptOne(ctx)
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
	bc.mu.Lock()
	defer bc.mu.Unlock()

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

// readConnect reads and parses one client CONNECT.
func (bc *brokerConn) readConnect() (connectInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return connectInfo{}, err
	}

	return parseConnect(packet)
}

// parseConnect decodes level, flags, and client identifier.
func parseConnect(packet []byte) (connectInfo, error) {
	var info connectInfo

	if len(packet) < 2 || packet[0]>>4 != typeConnect {
		return info, fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	body, err := packetBody(packet)
	if err != nil {
		return info, err
	}

	_, body, err = takeUTF8(body)
	if err != nil {
		return info, err
	}

	if len(body) < 4 {
		return info, fmt.Errorf("%w: connect head truncated", errBrokerScript)
	}

	info.level = body[0]
	info.flags = body[1]
	info.cleanStart = info.flags&0x02 != 0
	body = body[4:]

	_, body, err = takeVarint(body)
	if err != nil {
		return info, err
	}

	info.clientID, _, err = takeUTF8(body)

	return info, err
}

// readPublish reads and parses one client PUBLISH.
func (bc *brokerConn) readPublish() (publishInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return publishInfo{}, err
	}

	return parsePublish(packet)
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

	info.payload, err = skipVarintSection(body)
	if err != nil {
		return info, err
	}

	info.payload = append([]byte(nil), info.payload...)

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
// (requested QoS rides its low nibble).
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

	body, err = skipVarintSection(body)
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

// readAck reads one bare ack packet and parses its type plus id.
func (bc *brokerConn) readAck() (ackInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return ackInfo{}, err
	}

	return parseAck(packet)
}

// parseAck decodes one bare ack packet (type, flags shape, id).
func parseAck(packet []byte) (ackInfo, error) {
	var info ackInfo

	if len(packet) != 4 {
		return info, fmt.Errorf("%w: ack packet is %d bytes, want bare 4", errBrokerScript, len(packet))
	}

	info.ptype = packet[0] >> 4
	info.id = binary.BigEndian.Uint16(packet[2:4])
	info.raw = append([]byte(nil), packet...)

	return info, nil
}

// discardUntilEnd reads packets until DISCONNECT or a read error.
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

// drop closes the script-side socket so the client read loop sees
// the drop and redials.
func (bc *brokerConn) drop() error {
	if err := bc.conn.Close(); err != nil {
		return fmt.Errorf("broker drop: %w", err)
	}

	return nil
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

// skipVarintSection drops one length-prefixed section and
// returns the remainder past it.
func skipVarintSection(buf []byte) ([]byte, error) {
	length, rest, err := takeVarint(buf)
	if err != nil {
		return nil, err
	}

	if uint64(len(rest)) < uint64(length) {
		return nil, fmt.Errorf("%w: section length %d exceeds %d", errBrokerScript, length, len(rest))
	}

	return rest[length:], nil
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

// packet renders a fixed header plus body for one packet type.
func packet(ptype byte, body []byte) []byte {
	out := []byte{ptype << 4}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling
	out = append(out, body...)

	return out
}

// connAck renders one accepted v5 CONNACK with empty properties.
func connAck() []byte {
	return packet(typeConnAck, []byte{0x00, 0x00, 0x00})
}

// subAck renders one v5 SUBACK with one granted code.
func subAck(id uint16, granted byte) []byte {
	body := []byte{byte(id >> 8), byte(id), 0x00, granted} //nolint:gosec // G115: packet id halves always fit in one byte

	return packet(typeSubAck, body)
}

// ackPacket renders one bare ack packet (PUBACK, PUBREC, PUBCOMP).
func ackPacket(ptype byte, id uint16) []byte {
	return packet(ptype, []byte{byte(id >> 8), byte(id)}) //nolint:gosec // G115: packet id halves always fit in one byte
}

// handshake runs the broker side CONNECT read plus CONNACK write
// for one session and reports the parsed CONNECT.
func handshake(bc *brokerConn) (connectInfo, error) {
	info, err := bc.readConnect()
	if err != nil {
		return info, err
	}

	err = bc.writePacket(connAck())

	return info, err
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

// awaitValue fails the test unless one value arrives on ch.
func awaitValue[T any](t *testing.T, ctx context.Context, ch <-chan T, what string) T {
	t.Helper()

	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		var zero T

		return zero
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

// closeConn closes one dialed session in test cleanup, logging
// failures instead of masking the test result.
func closeConn(t *testing.T, conn interface{ Close() error }) {
	t.Helper()

	if err := conn.Close(); err != nil {
		t.Logf("conn close: %v", err)
	}
}
