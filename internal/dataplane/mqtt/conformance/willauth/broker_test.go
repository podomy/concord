// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package willauth_test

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
	typeSubscribe   = 0x8
	typeAuth        = 0xF
	typeDisconnect  = 0xE
	testTimeoutSecs = 10
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("willauth conformance broker script")

// connectCap is one parsed client CONNECT captured off the wire.
// propsField and willProps carry section content bytes (without the
// length varint); they stay nil on 3.1.1, which has no sections.
type connectCap struct {
	header     byte
	proto      string
	level      byte
	flags      byte
	keepAlive  uint16
	propsField []byte
	clientID   string
	willProps  []byte
	willTopic  string
	willSet    bool
	willQoS    byte
	willRetain bool
	willBody   []byte
	username   string
	hasUser    bool
	password   []byte
	hasPass    bool
	cleanStart bool
	trailing   []byte
}

// sessionConn is the exported surface Dial returns, restated locally
// because the concrete type is unexported.
type sessionConn interface {
	mqtt.Conn
	// Subscribe registers one topic filter with the broker.
	Subscribe(ctx context.Context, filter string, qos byte) error
	// Unsubscribe removes one topic filter from the broker.
	Unsubscribe(ctx context.Context, filter string) error
}

// broker is a scriptable fake MQTT broker on a loopback listener.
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

// captureConnect reads one client CONNECT, reports its parsed form,
// and writes a clean CONNACK for the broker version.
func captureConnect(bc *bconn, version mqtt.Version, connects chan<- connectCap) error {
	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	got, err := parseConnect(version, frame)
	if err != nil {
		return err
	}

	connects <- got

	return bc.writeFrame(connAckBytes(version, 0x00))
}

// parseConnect walks one CONNECT frame in wire order: protocol
// name, level, flags, keepalive, v5 connect properties, client id,
// will properties and will topic/body, username, password. The
// trailing remainder is reported so tests can assert exact framing.
func parseConnect(version mqtt.Version, frame []byte) (connectCap, error) {
	var got connectCap

	if len(frame) < 2 || frame[0]>>4 != typeConnect {
		return got, fmt.Errorf("%w: packet is not connect", errBrokerScript)
	}

	got.header = frame[0]

	body, err := frameBody(frame)
	if err != nil {
		return got, err
	}

	body, err = takeConnectHead(version, &got, body)
	if err != nil {
		return got, err
	}

	if got.willSet {
		body, err = takeWill(version, &got, body)
		if err != nil {
			return got, err
		}
	}

	body, err = takeCredentials(&got, body)
	if err != nil {
		return got, err
	}

	got.trailing = body

	return got, nil
}

// takeConnectHead walks protocol name, level, flags, keepalive,
// the v5 connect property section, and the client identifier.
func takeConnectHead(version mqtt.Version, got *connectCap, body []byte) ([]byte, error) {
	proto, rest, err := takeLPString(body)
	if err != nil {
		return nil, err
	}

	got.proto = proto
	body = rest

	if len(body) < 4 {
		return nil, fmt.Errorf("%w: connect head truncated", errBrokerScript)
	}

	got.level = body[0]
	got.flags = body[1]
	got.keepAlive = binary.BigEndian.Uint16(body[2:4])
	body = body[4:]

	got.cleanStart = got.flags&0x02 != 0
	got.willSet = got.flags&0x04 != 0
	got.willQoS = (got.flags >> 3) & 0x03
	got.willRetain = got.flags&0x20 != 0
	got.hasUser = got.flags&0x80 != 0
	got.hasPass = got.flags&0x40 != 0

	if version == mqtt.Version5 {
		section, r2, serr := takeSection(body)
		if serr != nil {
			return nil, serr
		}

		got.propsField = section
		body = r2
	}

	clientID, r3, terr := takeLPString(body)
	if terr != nil {
		return nil, terr
	}

	got.clientID = clientID

	return r3, nil
}

// takeCredentials walks the optional username and password tail.
func takeCredentials(got *connectCap, body []byte) ([]byte, error) {
	if got.hasUser {
		user, rest, err := takeLPString(body)
		if err != nil {
			return nil, err
		}

		got.username = user
		body = rest
	}

	if got.hasPass {
		pass, rest, err := takeLPBytes(body)
		if err != nil {
			return nil, err
		}

		got.password = pass
		body = rest
	}

	return body, nil
}

// takeWill walks the will section (v5 will properties first, then
// will topic, then will payload) and returns the remainder.
func takeWill(version mqtt.Version, got *connectCap, body []byte) ([]byte, error) {
	if version == mqtt.Version5 {
		section, rest, err := takeSection(body)
		if err != nil {
			return nil, err
		}

		got.willProps = section
		body = rest
	}

	topic, rest, err := takeLPString(body)
	if err != nil {
		return nil, err
	}

	got.willTopic = topic
	body = rest

	payload, rest2, err := takeLPBytes(body)
	if err != nil {
		return nil, err
	}

	got.willBody = payload

	return rest2, nil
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
	raw, rest, err := takeLPBytes(buf)
	if err != nil {
		return "", nil, err
	}

	return string(raw), rest, nil
}

// takeLPBytes decodes one two-byte-length-prefixed blob.
func takeLPBytes(buf []byte) ([]byte, []byte, error) {
	if len(buf) < 2 {
		return nil, nil, fmt.Errorf("%w: blob shorter than header", errBrokerScript)
	}

	length := int(binary.BigEndian.Uint16(buf[:2]))

	if len(buf)-2 < length {
		return nil, nil, fmt.Errorf("%w: blob length %d exceeds %d", errBrokerScript, length, len(buf)-2)
	}

	return buf[2 : 2+length], buf[2+length:], nil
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

// publishBytes renders one broker-to-client QoS 0 PUBLISH by hand.
func publishBytes(version mqtt.Version, topic string, payload []byte) []byte {
	body := lpString(topic)

	if version == mqtt.Version5 {
		body = append(body, 0x00)
	}

	body = append(body, payload...)

	return packetBytes(typePublish, 0, body)
}

// testCtx returns a bounded test context.
func testCtx(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeoutSecs*time.Second)

	t.Cleanup(cancel)

	return ctx
}

// awaitConnect fails the test unless a connect capture arrives.
func awaitConnect(t *testing.T, ctx context.Context, ch <-chan connectCap, what string) connectCap {
	t.Helper()

	select {
	case got := <-ch:
		return got
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return connectCap{}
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
