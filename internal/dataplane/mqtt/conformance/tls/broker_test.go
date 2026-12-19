// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package tls_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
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
	typeSubscribe  = 0x8
	typeSubAck     = 0x9
	typePingReq    = 0xC
	typePingResp   = 0xD
	typeDisconnect = 0xE
)

// errBrokerScript marks a failed broker script step (test helper
// sentinel wrapped into script errors).
var errBrokerScript = errors.New("tls conformance broker script")

// testCA is one generated in-test certificate authority.
type testCA struct {
	// cert is the parsed CA certificate.
	cert *x509.Certificate
	// key is the CA signing key.
	key *ecdsa.PrivateKey
	// pemBytes is the PEM encoding handed to the client as CAFile.
	pemBytes []byte
}

// leafCert is one generated end-entity certificate plus key.
type leafCert struct {
	// der is the certificate encoding for tls.Certificate.
	der []byte
	// certPEM is the PEM encoding written to a file for the client.
	certPEM []byte
	// keyPEM is the PEM encoding written to a file for the client.
	keyPEM []byte
}

// broker is a scriptable fake MQTT broker behind a TLS listener.
type broker struct {
	// ln is the TLS listener (or plain listener for the plaintext pin).
	ln net.Listener
	// generic selects the discard-after-CONNACK handler per accept.
	generic bool
	// conns feeds accepted connections to a test script.
	conns chan *brokerConn
	// peerCerts reports the client certificate of generic sessions.
	peerCerts chan *x509.Certificate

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
	propsRaw []byte
	payload  []byte
}

// subscribeInfo is one parsed client SUBSCRIBE.
type subscribeInfo struct {
	packetID uint16
	filter   string
	options  byte
}

// newBroker starts a scripted TLS broker: accepted connections go to
// the conns channel for a test-owned script goroutine.
func newBroker(t *testing.T, cfg *tls.Config) *broker {
	t.Helper()

	return startBroker(t, cfg, false)
}

// newGenericBroker starts a TLS broker that answers every session
// with CONNACK and then discards packets until DISCONNECT. It serves
// the successive-attempt tests (bad CA, wrong host, mutual TLS).
func newGenericBroker(t *testing.T, cfg *tls.Config) *broker {
	t.Helper()

	return startBroker(t, cfg, true)
}

// startBroker listens on loopback behind TLS and starts accepting.
func startBroker(t *testing.T, cfg *tls.Config, generic bool) *broker {
	t.Helper()

	raw, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &broker{
		ln:        tls.NewListener(raw, cfg),
		generic:   generic,
		conns:     make(chan *brokerConn, 16),
		peerCerts: make(chan *x509.Certificate, 16),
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

// acceptLoop feeds or handles every accepted connection.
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

		if b.generic {
			go b.handleGeneric(bc)
		} else {
			b.conns <- bc
		}
	}
}

// addr returns the tls:// broker URL for mqtt.Dial.
func (b *broker) addr() string {
	return "tls://" + b.ln.Addr().String()
}

// notePeerCert reports the client certificate of one TLS session
// to the broker when the peer presented one.
func (bc *brokerConn) notePeerCert(rb *broker) {
	tlsConn, ok := bc.conn.(*tls.Conn)
	if !ok {
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}

	rb.peerCerts <- state.PeerCertificates[0]
}

// handleGeneric runs one discard session on the broker.
func (b *broker) handleGeneric(bc *brokerConn) {
	packet, err := bc.readPacket()
	if err != nil {
		return
	}

	if len(packet) == 0 || packet[0]>>4 != typeConnect {
		return
	}

	bc.notePeerCert(b)

	if err := bc.writePacket(connAck()); err != nil {
		return
	}

	bc.discardUntilEnd()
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

// parseConnect decodes flags and client identifier from one CONNECT.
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

// parsePublish decodes topic, packet id, the v5 properties, and payload.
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

	raw, rest, rerr := takeVarintSection(body)
	if rerr != nil {
		return info, rerr
	}

	info.propsRaw = raw
	info.payload = append([]byte(nil), rest...)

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

// handshake runs the broker side CONNECT read plus CONNACK write.
func handshake(bc *brokerConn) (connectInfo, error) {
	info, err := bc.readConnect()
	if err != nil {
		return info, err
	}

	err = bc.writePacket(connAck())

	return info, err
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

// publishPacket renders one broker-to-client QoS 0 PUBLISH by hand.
func publishPacket(topic string, payload []byte) []byte {
	body := utf8Bytes(topic)
	body = append(body, 0x00)
	body = append(body, payload...)

	return packet(typePublish, body)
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

// randomSerial draws one positive certificate serial number.
func randomSerial(t *testing.T) *big.Int {
	t.Helper()

	limit := new(big.Int).Lsh(big.NewInt(1), 62)

	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatalf("serial: %v", err)
	}

	return serial
}

// newKey generates one ECDSA P-256 private key for a test certificate.
func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	return key
}

// makeCA generates one self-signed test CA.
func makeCA(t *testing.T) testCA {
	t.Helper()

	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: "conformance test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create ca: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return testCA{cert: cert, key: key, pemBytes: pemBytes}
}

// makeLeaf signs one end-entity certificate with ca.
func makeLeaf(t *testing.T, ca testCA, commonName string, dnsNames []string, ips []net.IP, usage x509.ExtKeyUsage) leafCert {
	t.Helper()

	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	return leafCert{
		der:     der,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// caPool builds a trust pool holding exactly ca.
func caPool(t *testing.T, ca testCA) *x509.CertPool {
	t.Helper()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.pemBytes) {
		t.Fatalf("ca pem carries no certificates")
	}

	return pool
}

// serverTLSConfig builds the broker-side TLS config for one leaf.
func serverTLSConfig(t *testing.T, leaf leafCert) *tls.Config {
	t.Helper()

	pair, err := tls.X509KeyPair(leaf.certPEM, leaf.keyPEM)
	if err != nil {
		t.Fatalf("server key pair: %v", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}
}

// writePEMFile writes one PEM blob into a fresh temp dir and
// returns its path. The client reads CA and pair files from disk,
// exactly as a configured deployment would.
func writePEMFile(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}

	return path
}
