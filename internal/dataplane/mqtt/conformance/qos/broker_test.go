// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package qos_test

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
	typeConnect    = 0x1
	typeConnAck    = 0x2
	typePublish    = 0x3
	typePubAck     = 0x4
	typePubRec     = 0x5
	typePubRel     = 0x6
	typePubComp    = 0x7
	typePingResp   = 0xD
	typeDisconnect = 0xE
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("qos conformance broker script")

// broker is a single-session scriptable fake broker on loopback.
type broker struct {
	ln    net.Listener
	conns chan *brokerConn

	mu   sync.Mutex
	live []*brokerConn
}

// brokerConn is one accepted script-side connection.
type brokerConn struct {
	conn net.Conn
}

// publishInfo is one parsed PUBLISH packet.
type publishInfo struct {
	qos      byte
	dup      bool
	topic    string
	packetID uint16
	propsRaw []byte
	payload  []byte
	raw      []byte
}

// ackInfo is one parsed ack packet (type nibble plus packet id).
type ackInfo struct {
	ptype byte
	id    uint16
}

// newBroker starts the accept loop for one test.
func newBroker(t *testing.T) *broker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{ln: ln, conns: make(chan *brokerConn, 4)}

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

// readConnectHead reads one CONNECT and returns its protocol level.
func (bc *brokerConn) readConnectHead() (byte, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return 0, err
	}

	if len(packet) < 2 || packet[0]>>4 != typeConnect {
		return 0, fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	body, err := packetBody(packet)
	if err != nil {
		return 0, err
	}

	_, body, err = takeUTF8(body)
	if err != nil {
		return 0, err
	}

	if len(body) < 1 {
		return 0, fmt.Errorf("%w: connect level missing", errBrokerScript)
	}

	return body[0], nil
}

// readPublish reads and parses one PUBLISH.
func (bc *brokerConn) readPublish(version mqtt.Version) (publishInfo, error) {
	packet, err := bc.readPacket()
	if err != nil {
		return publishInfo{}, err
	}

	return parsePublish(version, packet)
}

// parsePublish decodes topic, packet id (QoS above zero), the v5
// property section raw bytes, and payload.
func parsePublish(version mqtt.Version, packet []byte) (publishInfo, error) {
	var info publishInfo

	info.raw = packet

	if len(packet) < 2 || packet[0]>>4 != typePublish {
		return info, fmt.Errorf("%w: packet is not publish", errBrokerScript)
	}

	flags := packet[0] & 0x0F
	info.dup = flags&0x08 != 0
	info.qos = (flags >> 1) & 0x03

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

// parseAck decodes one bare ack packet id and type.
func parseAck(packet []byte) (ackInfo, error) {
	var info ackInfo

	if len(packet) < 4 {
		return info, fmt.Errorf("%w: ack shorter than packet id", errBrokerScript)
	}

	info.ptype = packet[0] >> 4

	body, err := packetBody(packet)
	if err != nil {
		return info, err
	}

	if len(body) < 2 {
		return info, fmt.Errorf("%w: ack body shorter than packet id", errBrokerScript)
	}

	info.id = binary.BigEndian.Uint16(body[:2])

	return info, nil
}

// discardUntilEnd reads packets until DISCONNECT or a read error;
// both endings are clean session ends for a script.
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
	binary.BigEndian.PutUint16(out[:2], uint16(len(value))) //nolint:gosec // G115: test topics stay far below the 65535 string ceiling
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

// connAck renders one accepted CONNACK for the wire version.
func connAck(version mqtt.Version) []byte {
	if version == mqtt.Version311 {
		return packet(typeConnAck, 0, []byte{0x00, 0x00})
	}

	return packet(typeConnAck, 0, []byte{0x00, 0x00, 0x00})
}

// ackPacket renders one bare ack packet (four bytes on the wire for
// the two-byte-id forms both versions share).
func ackPacket(ptype, flags byte, id uint16) []byte {
	return packet(ptype, flags, []byte{byte(id >> 8), byte(id)}) //nolint:gosec // G115: packet id halves always fit in one byte
}

// pubRelPacket renders one PUBREL with the mandatory 0010 flags.
func pubRelPacket(id uint16) []byte {
	return ackPacket(typePubRel, 0x02, id)
}

// publishPacket renders one broker-to-client PUBLISH by hand.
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

// handshake runs the broker side CONNECT read plus CONNACK write
// and returns the CONNECT protocol level byte.
func handshake(bc *brokerConn, version mqtt.Version) (byte, error) {
	level, err := bc.readConnectHead()
	if err != nil {
		return 0, err
	}

	err = bc.writePacket(connAck(version))
	if err != nil {
		return 0, err
	}

	return level, nil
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
