// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package subscribe_test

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
	typeUnsubscribe = 0xA
	typeUnsubAck    = 0xB
	typeDisconnect  = 0xE

	testTimeoutSecs = 10
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("subscribe conformance broker script")

// subCap is one parsed client SUBSCRIBE captured off the wire.
type subCap struct {
	header      byte
	packetID    uint16
	topicFilter string
	options     byte
	propsField  []byte
}

// pubCap is one parsed client PUBLISH captured off the wire.
type pubCap struct {
	header   byte
	qos      byte
	dup      bool
	retained bool
	topic    string
	packetID uint16
	payload  []byte
}

// unsubCap is one parsed client UNSUBSCRIBE captured off the wire.
type unsubCap struct {
	header      byte
	packetID    uint16
	topicFilter string
}

// sessionConn is the exported surface Dial returns, restated locally
// because the concrete type is unexported.
type sessionConn interface {
	mqtt.Conn
	// Subscribe registers one topic filter with the broker.
	Subscribe(ctx context.Context, filter string, qos byte) error
	// Unsubscribe removes one topic filter from the broker.
	Unsubscribe(ctx context.Context, filter string) error
	// Reconnects returns the count of successful redials.
	Reconnects() uint64
}

// broker is a scriptable fake MQTT broker on a loopback listener.
//
// Every accepted connection is available to a test script goroutine
// through the conns channel. The accept loop keeps running so
// reconnect flows script second sessions the same way.
type broker struct {
	ln      net.Listener
	version mqtt.Version
	conns   chan *bconn

	mu   sync.Mutex
	live []*bconn
}

// bconn is one accepted script-side connection.
type bconn struct {
	conn net.Conn
}

// newBroker starts the accept loop for one test.
func newBroker(t *testing.T, version mqtt.Version) *broker {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{ln: ln, version: version, conns: make(chan *bconn, 16)}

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

		bc := &bconn{conn: conn}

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
func (b *broker) acceptOne(ctx context.Context) (*bconn, error) {
	select {
	case bc := <-b.conns:
		return bc, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("broker accept: %w", ctx.Err())
	}
}

// readFrame reads one framed packet with the broker's own varint
// framing (no concord codec).
func (bc *bconn) readFrame() ([]byte, error) {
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

// writeFrame writes one whole packet.
func (bc *bconn) writeFrame(frame []byte) error {
	total := 0

	for total < len(frame) {
		n, err := bc.conn.Write(frame[total:])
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

// discardUntilEnd reads packets until DISCONNECT or a read error.
func (bc *bconn) discardUntilEnd() {
	for {
		frame, err := bc.readFrame()
		if err != nil {
			return
		}

		if len(frame) > 0 && frame[0]>>4 == typeDisconnect {
			return
		}
	}
}

// handshake reads one client CONNECT frame and writes a clean
// CONNACK for the broker version.
func handshake(bc *bconn, version mqtt.Version) error {
	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	if len(frame) < 1 || frame[0]>>4 != typeConnect {
		return fmt.Errorf("%w: first packet is not connect", errBrokerScript)
	}

	return bc.writeFrame(connAckBytes(version, 0x00))
}

// dialConn opens one client session against the scripted broker.
func dialConn(t *testing.T, b *broker, clientID string) sessionConn {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeoutSecs*time.Second)
	defer cancel()

	cfg := mqtt.MqttConfig{
		BrokerURL:     b.addr(),
		ClientID:      clientID,
		Version:       b.version,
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

// dialBackend opens one client session and wraps it in a Backend.
func dialBackend(t *testing.T, cfg mqtt.MqttConfig) *mqtt.Backend {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeoutSecs*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	backend, err := mqtt.NewWithConn(cfg, conn)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}

	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Logf("backend close: %v", err)
		}
	})

	return backend
}

// parseSubscribe decodes packet id, filter, and the options byte
// from one client SUBSCRIBE. Version5 reads the property section
// into propsField (content bytes, without the length varint).
func parseSubscribe(version mqtt.Version, frame []byte) (subCap, error) {
	var got subCap

	if len(frame) < 2 || frame[0]>>4 != typeSubscribe {
		return got, fmt.Errorf("%w: packet is not subscribe", errBrokerScript)
	}

	got.header = frame[0]

	body, err := frameBody(frame)
	if err != nil {
		return got, err
	}

	if len(body) < 2 {
		return got, fmt.Errorf("%w: subscribe missing packet id", errBrokerScript)
	}

	got.packetID = binary.BigEndian.Uint16(body[:2])
	body = body[2:]

	if version == mqtt.Version5 {
		section, rest, serr := takeSection(body)
		if serr != nil {
			return got, serr
		}

		got.propsField = section
		body = rest
	}

	filter, rest, serr := takeLPString(body)
	if serr != nil {
		return got, serr
	}

	got.topicFilter = filter

	if len(rest) < 1 {
		return got, fmt.Errorf("%w: subscribe missing options", errBrokerScript)
	}

	got.options = rest[0]

	return got, nil
}

// parseUnsubscribe decodes packet id plus filter from one client
// UNSUBSCRIBE.
func parseUnsubscribe(version mqtt.Version, frame []byte) (unsubCap, error) {
	var got unsubCap

	if len(frame) < 2 || frame[0]>>4 != typeUnsubscribe {
		return got, fmt.Errorf("%w: packet is not unsubscribe", errBrokerScript)
	}

	got.header = frame[0]

	body, err := frameBody(frame)
	if err != nil {
		return got, err
	}

	if len(body) < 2 {
		return got, fmt.Errorf("%w: unsubscribe missing packet id", errBrokerScript)
	}

	got.packetID = binary.BigEndian.Uint16(body[:2])
	body = body[2:]

	if version == mqtt.Version5 {
		_, rest, serr := takeSection(body)
		if serr != nil {
			return got, serr
		}

		body = rest
	}

	filter, _, serr := takeLPString(body)
	if serr != nil {
		return got, serr
	}

	got.topicFilter = filter

	return got, nil
}

// parsePublish decodes one client PUBLISH captured off the wire.
func parsePublish(version mqtt.Version, frame []byte) (pubCap, error) {
	var got pubCap

	if len(frame) < 2 || frame[0]>>4 != typePublish {
		return got, fmt.Errorf("%w: packet is not publish", errBrokerScript)
	}

	got.header = frame[0]

	flags := frame[0] & 0x0F
	got.dup = flags&0x08 != 0
	got.qos = (flags >> 1) & 0x03
	got.retained = flags&0x01 != 0

	body, err := frameBody(frame)
	if err != nil {
		return got, err
	}

	topic, rest, terr := takeLPString(body)
	if terr != nil {
		return got, terr
	}

	got.topic = topic
	body = rest

	if got.qos > 0 {
		if len(body) < 2 {
			return got, fmt.Errorf("%w: publish missing packet id", errBrokerScript)
		}

		got.packetID = binary.BigEndian.Uint16(body[:2])
		body = body[2:]
	}

	if version == mqtt.Version5 {
		_, rest2, serr := takeSection(body)
		if serr != nil {
			return got, serr
		}

		body = rest2
	}

	got.payload = append([]byte(nil), body...)

	return got, nil
}

// frameBody strips the fixed header plus remaining length varint.
func frameBody(frame []byte) ([]byte, error) {
	if len(frame) < 2 {
		return nil, fmt.Errorf("%w: packet shorter than header", errBrokerScript)
	}

	_, rest, err := takeVarint(frame[1:])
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

// takeSection decodes a varint-length-prefixed section and returns
// the section content bytes plus the remainder.
func takeSection(buf []byte) ([]byte, []byte, error) {
	length, rest, err := takeVarint(buf)
	if err != nil {
		return nil, nil, err
	}

	if uint64(len(rest)) < uint64(length) {
		return nil, nil, fmt.Errorf("%w: section length %d exceeds %d", errBrokerScript, length, len(rest))
	}

	return rest[:length], rest[length:], nil
}

// takeLPString decodes one two-byte-length-prefixed string.
func takeLPString(buf []byte) (string, []byte, error) {
	if len(buf) < 2 {
		return "", nil, fmt.Errorf("%w: string shorter than header", errBrokerScript)
	}

	length := int(binary.BigEndian.Uint16(buf[:2]))

	if len(buf)-2 < length {
		return "", nil, fmt.Errorf("%w: string length %d exceeds %d", errBrokerScript, length, len(buf)-2)
	}

	return string(buf[2 : 2+length]), buf[2+length:], nil
}

// lpString renders one length-prefixed UTF-8 string.
func lpString(value string) []byte {
	out := make([]byte, 2+len(value))
	binary.BigEndian.PutUint16(out[:2], uint16(len(value))) //nolint:gosec // G115: test strings stay far below the 65535 ceiling
	copy(out[2:], value)

	return out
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

// packetBytes renders a fixed header plus body for one packet type.
func packetBytes(ptype, flags byte, body []byte) []byte {
	out := []byte{ptype<<4 | (flags & 0x0F)}
	out = append(out, varintBytes(uint32(len(body)))...) //nolint:gosec // G115: test bodies stay far below the varint ceiling
	out = append(out, body...)

	return out
}

// connAckBytes renders one CONNACK for the broker version.
func connAckBytes(version mqtt.Version, reason byte) []byte {
	if version == mqtt.Version311 {
		return packetBytes(typeConnAck, 0, []byte{0x00, reason})
	}

	return packetBytes(typeConnAck, 0, []byte{0x00, reason, 0x00})
}

// subAckBytes renders one SUBACK with one granted code.
func subAckBytes(version mqtt.Version, id uint16, granted byte) []byte {
	body := []byte{byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte

	if version == mqtt.Version5 {
		body = append(body, 0x00)
	}

	body = append(body, granted)

	return packetBytes(typeSubAck, 0, body)
}

// unsubAckBytes renders one UNSUBACK. Version5 carries an empty
// property section plus one reason code; 3.1.1 carries the bare
// packet identifier only (MQTT 3.1.1 section 3.11.2).
func unsubAckBytes(version mqtt.Version, id uint16, code byte) []byte {
	body := []byte{byte(id >> 8), byte(id)} //nolint:gosec // G115: packet id halves always fit in one byte

	if version == mqtt.Version5 {
		body = append(body, 0x00, code)
	}

	return packetBytes(typeUnsubAck, 0, body)
}

// ackBytes renders one bare ack packet (PUBACK, PUBREC, PUBCOMP).
func ackBytes(ptype, flags byte, id uint16) []byte {
	return packetBytes(ptype, flags, []byte{byte(id >> 8), byte(id)}) //nolint:gosec // G115: packet id halves always fit in one byte
}

// publishBytes renders one broker-to-client PUBLISH by hand.
func publishBytes(version mqtt.Version, topic string, id uint16, qos byte, retained bool, payload []byte) []byte {
	body := lpString(topic)

	if qos > 0 {
		body = append(body, byte(id>>8), byte(id)) //nolint:gosec // G115: packet id halves always fit in one byte
	}

	if version == mqtt.Version5 {
		body = append(body, 0x00)
	}

	body = append(body, payload...)

	var flags byte

	if retained {
		flags |= 0x01
	}

	flags |= qos << 1

	return packetBytes(typePublish, flags, body)
}

// testCtx returns a bounded test context.
func testCtx(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeoutSecs*time.Second)

	t.Cleanup(cancel)

	return ctx
}

// awaitSub fails the test unless a subscribe capture arrives.
func awaitSub(t *testing.T, ctx context.Context, ch <-chan subCap, what string) subCap {
	t.Helper()

	select {
	case got := <-ch:
		return got
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return subCap{}
	}
}

// awaitPub fails the test unless a publish capture arrives.
func awaitPub(t *testing.T, ctx context.Context, ch <-chan pubCap, what string) pubCap {
	t.Helper()

	select {
	case got := <-ch:
		return got
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return pubCap{}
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
