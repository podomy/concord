// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package tls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// scriptRoundtrip runs one scripted TLS session: CONNACK, answer
// SUBSCRIBE with a grant plus one broker-originated publish, then
// PUBACK client publishes until DISCONNECT.
func scriptRoundtrip(rb *broker, subs chan<- subscribeInfo, pubs chan<- publishInfo) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	bc, err := rb.acceptOne(ctx)
	if err != nil {
		return err
	}

	if _, err := handshake(bc); err != nil {
		return err
	}

	for {
		done, serr := roundtripStep(bc, subs, pubs)
		if serr != nil || done {
			return serr
		}
	}
}

// roundtripStep handles one client packet for scriptRoundtrip and
// reports whether the session is over.
func roundtripStep(bc *brokerConn, subs chan<- subscribeInfo, pubs chan<- publishInfo) (bool, error) {
	packet, err := bc.readPacket()
	if err == nil {
		return roundtripPacket(bc, packet, subs, pubs)
	}

	// A read failure ends the scripted session cleanly.
	return true, nil
}

// roundtripPacket handles one already-read client packet for
// scriptRoundtrip and reports whether the session is over.
func roundtripPacket(bc *brokerConn, packet []byte, subs chan<- subscribeInfo, pubs chan<- publishInfo) (bool, error) {
	if len(packet) == 0 {
		return false, nil
	}

	switch packet[0] >> 4 {
	case typeSubscribe:
		return false, answerSubscribe(bc, packet, subs)
	case typePublish:
		return false, answerPublish(bc, packet, pubs)
	case typePingReq:
		return false, bc.writePacket(packetPingResp())
	case typeDisconnect:
		return true, nil
	default:
		return false, nil
	}
}

// packetPingResp renders one PINGRESP packet.
func packetPingResp() []byte {
	return packet(typePingResp, nil)
}

// answerSubscribe grants the requested QoS, reports the subscribe,
// and pushes one broker-originated sample back over the same TLS
// session so the test proves both directions.
func answerSubscribe(bc *brokerConn, packet []byte, subs chan<- subscribeInfo) error {
	sub, err := parseSubscribe(packet)
	if err != nil {
		return err
	}

	subs <- sub

	if err := bc.writePacket(subAck(sub.packetID, sub.options&0x03)); err != nil {
		return err
	}

	return bc.writePacket(publishPacket("conf/tls/rt/echo", []byte("hello-over-tls")))
}

// answerPublish reports one client publish and PUBACKs QoS 1 ones.
func answerPublish(bc *brokerConn, packet []byte, pubs chan<- publishInfo) error {
	pub, err := parsePublish(packet)
	if err != nil {
		return err
	}

	pubs <- pub

	if pub.qos == 1 {
		return bc.writePacket(ackPacket(typePubAck, pub.packetID))
	}

	return nil
}

// assertTLSReceive fails unless the broker-originated sample
// arrives over the TLS session.
func assertTLSReceive(t *testing.T, ctx context.Context, conn mqtt.Conn) {
	t.Helper()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("tls receive: %v", err)
	}

	if msg.Topic != "conf/tls/rt/echo" || string(msg.Payload) != "hello-over-tls" {
		t.Fatalf("tls receive = %+v, want broker sample over tls", msg)
	}
}

// assertBrokerTLSPublish fails unless the broker captured the
// client publish over TLS with the expected shape.
func assertBrokerTLSPublish(t *testing.T, ctx context.Context, pubs <-chan publishInfo) {
	t.Helper()

	select {
	case pub := <-pubs:
		if pub.topic != "conf/tls/rt/echo" || string(pub.payload) != "client-over-tls" || pub.qos != 1 || pub.dup {
			t.Fatalf("broker publish = %+v, want QoS 1 client sample over tls", pub)
		}
	case <-ctx.Done():
		t.Fatalf("broker saw no tls publish: %v", ctx.Err())
	}
}

// TestTLSWithCAHandshake pins a tls:// dial against a broker whose
// certificate chains to the CAFile trust bundle: CONNACK, a
// subscribe grant, a broker publish down the TLS session, and a
// client publish (with PUBACK) up it.
//
// Spec: MQTT-5 §5 (security: network protection via TLS) with the
// Concord pin that tlsConfigOf installs CAFile as RootCAs and the
// broker host (127.0.0.1) as the default ServerName.
func TestTLSWithCAHandshake(t *testing.T) {
	t.Parallel()

	ca := makeCA(t)
	leaf := makeLeaf(t, ca, "broker", nil, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)

	rb := newBroker(t, serverTLSConfig(t, leaf))
	subs := make(chan subscribeInfo, 4)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptRoundtrip(rb, subs, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	caPath := writePEMFile(t, "ca.pem", ca.pemBytes)

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: rb.addr(),
		ClientID:  "conf-tls",
		TLS:       mqtt.MqttTLS{CAFile: caPath},
	})
	if err != nil {
		t.Fatalf("tls dial with ca: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/tls/rt/#", 1); err != nil {
		t.Fatalf("tls subscribe: %v", err)
	}

	assertTLSReceive(t, ctx, conn)

	if err := conn.Publish(ctx, "conf/tls/rt/echo", 1, false, []byte("client-over-tls"), mqtt.Properties{}); err != nil {
		t.Fatalf("tls publish: %v", err)
	}

	assertBrokerTLSPublish(t, ctx, pubs)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "tls roundtrip script")
}

// TestMTLSClientCertPresented pins mutual TLS: with the configured
// client pair the broker (RequireAndVerifyClientCert) accepts the
// session and sees the client leaf; without any client certificate
// the handshake fails.
//
// Spec: MQTT-5 §5 (security: client authentication over TLS);
// Concord pin: tlsConfigOf loads CertFile plus KeyFile into
// tls.Config.Certificates and never sends a pair when unset.
func TestMTLSClientCertPresented(t *testing.T) {
	t.Parallel()

	ca := makeCA(t)
	serverLeaf := makeLeaf(t, ca, "broker", nil, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	clientLeaf := makeLeaf(t, ca, "tls-client", nil, nil, x509.ExtKeyUsageClientAuth)

	serverCfg := serverTLSConfig(t, serverLeaf)
	serverCfg.ClientAuth = tls.RequireAndVerifyClientCert
	serverCfg.ClientCAs = caPool(t, ca)
	// TLS 1.2 makes the server verify the client certificate before
	// its Finished flight, so the no-certificate leg fails inside
	// the dial handshake instead of at the first CONNACK read.
	serverCfg.MaxVersion = tls.VersionTLS12

	rb := newGenericBroker(t, serverCfg)
	caPath := writePEMFile(t, "ca.pem", ca.pemBytes)
	certPath := writePEMFile(t, "client.pem", clientLeaf.certPEM)
	keyPath := writePEMFile(t, "client.key", clientLeaf.keyPEM)

	t.Run("with client cert", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
			BrokerURL: rb.addr(),
			ClientID:  "conf-mtls",
			TLS:       mqtt.MqttTLS{CAFile: caPath, CertFile: certPath, KeyFile: keyPath},
		})
		if err != nil {
			t.Fatalf("mtls dial with client cert: %v", err)
		}
		defer closeConn(t, conn)

		select {
		case peer := <-rb.peerCerts:
			if peer.Subject.CommonName != "tls-client" {
				t.Fatalf("peer cert CN = %q, want tls-client", peer.Subject.CommonName)
			}
		case <-ctx.Done():
			t.Fatalf("broker saw no client cert: %v", ctx.Err())
		}

		if err := conn.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	})

	t.Run("without client cert", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		_, err := mqtt.Dial(ctx, mqtt.MqttConfig{
			BrokerURL: rb.addr(),
			ClientID:  "conf-mtls-nocert",
			TLS:       mqtt.MqttTLS{CAFile: caPath},
		})
		if err == nil {
			t.Fatalf("mtls dial without client cert succeeded, want handshake failure")
		}
	})
}

// TestBadCAOrWrongHostRejected pins server authentication failures:
// a wrong CA bundle and a ServerName mismatch both fail the dial,
// while the MqttTLS.ServerName override matching the certificate
// succeeds. The broker certificate names only otherhost.example, so
// the default ServerName (the 127.0.0.1 dial host) must fail.
//
// Spec: MQTT-5 §5 (security: the client MUST verify the broker
// certificate chains to a trusted authority and names the broker);
// Concord pin: tlsConfigOf sets ServerName from the override when
// present, else from the broker host.
func TestBadCAOrWrongHostRejected(t *testing.T) {
	t.Parallel()

	ca := makeCA(t)
	wrongCA := makeCA(t)
	leaf := makeLeaf(t, ca, "broker", []string{"otherhost.example"}, nil, x509.ExtKeyUsageServerAuth)

	rb := newGenericBroker(t, serverTLSConfig(t, leaf))
	caPath := writePEMFile(t, "ca.pem", ca.pemBytes)
	wrongPath := writePEMFile(t, "wrong-ca.pem", wrongCA.pemBytes)

	tryDial := func(t *testing.T, tlsCfg mqtt.MqttTLS, clientID string) error {
		t.Helper()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: clientID, TLS: tlsCfg})
		if err != nil {
			return fmt.Errorf("try dial %s: %w", clientID, err)
		}

		defer closeConn(t, conn)

		return nil
	}

	t.Run("wrong ca", func(t *testing.T) {
		if err := tryDial(t, mqtt.MqttTLS{CAFile: wrongPath}, "conf-badca"); err == nil {
			t.Fatalf("dial with wrong ca succeeded, want verification failure")
		}
	})

	t.Run("wrong host without override", func(t *testing.T) {
		if err := tryDial(t, mqtt.MqttTLS{CAFile: caPath}, "conf-badhost"); err == nil {
			t.Fatalf("dial with mismatched host succeeded, want verification failure")
		}
	})

	t.Run("server name override", func(t *testing.T) {
		override := mqtt.MqttTLS{CAFile: caPath, ServerName: "otherhost.example"}

		if err := tryDial(t, override, "conf-override"); err != nil {
			t.Fatalf("dial with matching server name override: %v", err)
		}
	})
}

// plainCapture is one scripted plaintext listener that records
// every byte a tls:// dial sends it, then hangs up.
type plainCapture struct {
	// ln is the plaintext listener.
	ln net.Listener
	// captured reports the recorded bytes once the read window ends.
	captured chan []byte
}

// startPlainCapture listens on loopback and starts the capture loop.
func startPlainCapture(t *testing.T) *plainCapture {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	capture := &plainCapture{ln: ln, captured: make(chan []byte, 1)}

	go capture.serve()

	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Logf("plain listener close: %v", err)
		}
	})

	return capture
}

// serve accepts one connection, records its bytes for a short
// window, reports them, then closes so the dial fails fast.
func (c *plainCapture) serve() {
	conn, err := c.ln.Accept()
	if err != nil {
		c.captured <- nil

		return
	}

	if err := conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond)); err != nil {
		c.captured <- nil

		if cerr := conn.Close(); cerr != nil {
			return
		}

		return
	}

	data, rerr := io.ReadAll(conn)
	if rerr != nil && len(data) == 0 {
		c.captured <- nil
	} else {
		// A deadline read error still returns the ClientHello
		// flight captured during the window.
		c.captured <- data
	}

	if err := conn.Close(); err != nil {
		return
	}
}

// addr returns the tls:// URL of the plaintext listener.
func (c *plainCapture) addr() string {
	return "tls://" + c.ln.Addr().String()
}

// TestPlaintextBrokerRejectedForTLSScheme pins that a tls:// dial to
// a plaintext listener fails the TLS handshake and leaks no MQTT
// CONNECT in the clear: the only bytes on the wire are the TLS
// ClientHello flight (first byte 0x16), never a CONNECT packet.
//
// Spec: MQTT-5 §5 (security: a TLS connection MUST NOT fall back to
// plaintext); Concord pin: tlsConfigOf selects TLS purely from the
// URL scheme, so a plaintext peer sees a ClientHello, not CONNECT.
func TestPlaintextBrokerRejectedForTLSScheme(t *testing.T) {
	t.Parallel()

	capture := startPlainCapture(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: capture.addr(), ClientID: "conf-tls-plain"})
	if err == nil {
		t.Fatalf("tls dial to plaintext broker succeeded, want handshake failure")
	}

	select {
	case data := <-capture.captured:
		if bytes.Contains(data, []byte("MQTT")) {
			t.Fatalf("plaintext listener saw an MQTT CONNECT leak: % x", data)
		}

		if len(data) > 0 && data[0] == 0x10 {
			t.Fatalf("plaintext listener saw a CONNECT packet first byte %#02x", data[0])
		}

		if len(data) > 0 && data[0] != 0x16 {
			t.Fatalf("plaintext first byte = %#02x, want TLS handshake 0x16 (or no bytes)", data[0])
		}
	case <-ctx.Done():
		t.Fatalf("plaintext capture never reported: %v", ctx.Err())
	}
}
