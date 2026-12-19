// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// scriptFatalDisconnect handshakes, acks one subscribe, sends the
// fatal DISCONNECT 0x87, then waits for the client to hang up.
func scriptFatalDisconnect(bc *brokerConn, clientClosed chan<- struct{}) error {
	if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
		return err
	}

	sub, err := bc.readSubscribe()
	if err != nil {
		return err
	}

	if err := bc.writePacket(subAck(sub.packetID, 0x00)); err != nil {
		return err
	}

	if err := bc.writePacket(disconnectPacket(mqtt.Version5, 0x87)); err != nil {
		return err
	}

	// The client must hang up: the next read ends the session.
	if _, err := bc.readPacket(); err == nil {
		return errBrokerScript
	}

	close(clientClosed)

	return nil
}

// TestBrokerDisconnectFatalNoReconnect pins a fatal broker
// DISCONNECT (v5 reason 0x87 Not authorized): the client closes the
// network connection, blocked and later operations fail with the
// reason surfaced, and no redial ever arrives.
//
// Spec: MQTT-5 §3.14 (DISCONNECT): a reason code at or above 0x80
// ends the session with no reconnect; §3.14.2.1 lists 0x87.
func TestBrokerDisconnectFatalNoReconnect(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	clientClosed := make(chan struct{})

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptFatalDisconnect(bc, clientClosed)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-fatal"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 0); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	_, rerr := conn.Receive(ctx)
	if rerr == nil || !strings.Contains(rerr.Error(), "0x87") {
		t.Fatalf("receive after fatal disconnect err = %v, want 0x87 surfaced", rerr)
	}

	select {
	case <-clientClosed:
	case <-ctx.Done():
		t.Fatalf("broker never saw the client hang up: %v", ctx.Err())
	}

	if !rb.noReconnectWithin(700 * time.Millisecond) {
		t.Fatalf("client redialed after fatal DISCONNECT 0x87, want no reconnect")
	}

	perr := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("x"), mqtt.Properties{})
	if perr == nil || !strings.Contains(perr.Error(), "0x87") {
		t.Fatalf("publish after fatal disconnect err = %v, want fail-closed 0x87", perr)
	}

	awaitScript(t, ctx, done, "fatal disconnect script")
}

// scriptNormalDisconnect runs the first session, sends a normal
// DISCONNECT, then serves the reconnected session until the test
// closes the client.
func scriptNormalDisconnect(rb *broker, version mqtt.Version, reason byte, connects chan<- connectInfo, pubs chan<- publishInfo) error {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	info, err := handshake(first, version, nil)
	if err != nil {
		return err
	}

	connects <- info

	if err := first.writePacket(disconnectPacket(version, reason)); err != nil {
		return err
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	info, err = handshake(second, version, nil)
	if err != nil {
		return err
	}

	connects <- info

	return servePublishLoop(second, version, pubs)
}

// runNormalDisconnect runs one normal-disconnect reconnect case:
// the client must redial and serve a publish on the new socket.
func runNormalDisconnect(t *testing.T, version mqtt.Version, reason byte) {
	t.Helper()

	rb := newBroker(t, version)
	connects := make(chan connectInfo, 4)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptNormalDisconnect(rb, version, reason, connects, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: rb.addr(),
		ClientID:  "conf-normal-disc",
		Version:   version,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	awaitConnect(t, ctx, connects, "first connect")
	second := awaitConnect(t, ctx, connects, "reconnect after normal disconnect")

	if second.clientID != "conf-normal-disc" {
		t.Fatalf("reconnect client id = %q, want conf-normal-disc", second.clientID)
	}

	// The reconnect counter moves only after the resume swap; a
	// publish round trip after it proves the live socket before
	// Close races the resuming session.
	waitReconnects(t, ctx, conn)

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("back"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish after reconnect: %v", err)
	}

	awaitPublish(t, ctx, pubs, "publish after reconnect")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "normal disconnect script")
}

// TestBrokerDisconnectNormalReconnects pins the retained reconnect
// behavior for a normal broker DISCONNECT: v5 reason 0x00 and the
// reason-less 3.1.1 form both redial like a socket drop.
//
// Spec: MQTT-5 §3.14 (DISCONNECT reasons below 0x80 are not fatal);
// MQTT 3.1.1 §3.14 (DISCONNECT carries no reason).
func TestBrokerDisconnectNormalReconnects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		reason  byte
	}{
		{name: "v5 reason zero", version: mqtt.Version5, reason: 0x00},
		{name: "v3 bare disconnect", version: mqtt.Version311, reason: 0x00},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runNormalDisconnect(t, tc.version, tc.reason)
		})
	}
}

// scriptFatalMidResume drops the first socket, then answers the
// resubscribe on the reconnected session with a fatal DISCONNECT
// 0x87 instead of a SUBACK, and waits for the client to hang up
// the fresh socket.
func scriptFatalMidResume(rb *broker, clientClosed chan<- struct{}) error {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(first, mqtt.Version5, nil); err != nil {
		return err
	}

	sub, err := first.readSubscribe()
	if err != nil {
		return err
	}

	if err := first.writePacket(subAck(sub.packetID, 0x00)); err != nil {
		return err
	}

	time.Sleep(200 * time.Millisecond)

	if err := first.conn.Close(); err != nil {
		return fmt.Errorf("broker close first session: %w", err)
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if _, err := handshake(second, mqtt.Version5, nil); err != nil {
		return err
	}

	if _, err := second.readSubscribe(); err != nil {
		return err
	}

	if err := second.writePacket(disconnectPacket(mqtt.Version5, 0x87)); err != nil {
		return err
	}

	// The client must abandon the fresh socket: the next read
	// ends the session.
	if _, err := second.readPacket(); err == nil {
		return errBrokerScript
	}

	close(clientClosed)

	return nil
}

// TestBrokerDisconnectFatalMidResume pins a fatal broker
// DISCONNECT arriving during the reconnect resume subscribe-ack
// wait: the resume aborts with no socket swap and no redial,
// and later operations fail closed with the reason latched.
//
// Spec: MQTT-5 §3.14 (DISCONNECT): a reason code at or above
// 0x80 ends the session with no reconnect, whenever it arrives.
func TestBrokerDisconnectFatalMidResume(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	clientClosed := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- scriptFatalMidResume(rb, clientClosed)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-fatal-resume"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 0); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	_, rerr := conn.Receive(ctx)
	if rerr == nil || !strings.Contains(rerr.Error(), "0x87") {
		t.Fatalf("receive after fatal mid-resume disconnect err = %v, want 0x87 surfaced", rerr)
	}

	select {
	case <-clientClosed:
	case <-ctx.Done():
		t.Fatalf("broker never saw the client abandon the fresh socket: %v", ctx.Err())
	}

	if !rb.noReconnectWithin(700 * time.Millisecond) {
		t.Fatalf("client redialed after fatal mid-resume DISCONNECT 0x87, want no reconnect")
	}

	perr := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("x"), mqtt.Properties{})
	if perr == nil || !strings.Contains(perr.Error(), "0x87") {
		t.Fatalf("publish after fatal mid-resume err = %v, want fail-closed 0x87", perr)
	}

	awaitScript(t, ctx, done, "fatal mid-resume script")
}

// scriptWrongDirection handshakes, acks one subscribe, sends the
// wrong-direction junk batch, then one real publish, and holds the
// session until the client closes it.
func scriptWrongDirection(bc *brokerConn) error {
	if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
		return err
	}

	sub, err := bc.readSubscribe()
	if err != nil {
		return err
	}

	if err := bc.writePacket(subAck(sub.packetID, 0x00)); err != nil {
		return err
	}

	junk := [][]byte{
		authPacket(0x00),
		packet(typeSubscribe, 0x02, nil),
		packet(typePingReq, 0x00, nil),
	}

	for _, bytes := range junk {
		if err := bc.writePacket(bytes); err != nil {
			return err
		}
	}

	if err := bc.writePacket(publishPacket(mqtt.Version5, "conf/rt/a", 0, 0, false, []byte("alive"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestInboundAuthIgnored pins wrong-direction packets mid-session:
// a broker-sent AUTH (concord runs no enhanced authentication), a
// junk SUBSCRIBE, and a PINGREQ are all ignored without disturbing
// the session or moving the dropped counter.
//
// Spec: MQTT-5 §3.15 (AUTH is only for enhanced authentication
// exchanges the client never starts here) [PIN ignore]. Client-
// role packets arriving at the client have no handler by design.
func TestInboundAuthIgnored(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)

	done := serveScript(rb, scriptWrongDirection)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-auth"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 0); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive after wrong-direction packets: %v", err)
	}

	if string(msg.Payload) != "alive" || msg.Topic != "conf/rt/a" {
		t.Fatalf("receive = %+v, want the post-junk publish untouched", msg)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 (wrong-direction packets ignored, not counted)", dropped)
	}

	if err := conn.Publish(ctx, "conf/rt/a", 0, false, []byte("back"), mqtt.Properties{}); err != nil {
		t.Fatalf("publish after wrong-direction packets: %v", err)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "wrong-direction script")
}
