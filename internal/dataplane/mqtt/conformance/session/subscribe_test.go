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

// scriptDowngrade grants QoS 1 against a QoS 2 request on the
// first session, drops the socket, then reports the resubscribe
// on the reconnected session.
func scriptDowngrade(rb *broker, subs chan<- subscribeInfo) error {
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

	subs <- sub

	// Grant QoS 1 against the QoS 2 request, then drop the socket
	// so the resubscribe exposes the recorded grant.
	if err := first.writePacket(subAck(sub.packetID, 0x01)); err != nil {
		return err
	}

	time.Sleep(150 * time.Millisecond)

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

	sub, err = second.readSubscribe()
	if err != nil {
		return err
	}

	subs <- sub

	if err := second.writePacket(subAck(sub.packetID, 0x01)); err != nil {
		return err
	}

	second.discardUntilEnd()

	return nil
}

// TestSubAckDowngradeAcceptedAndRecorded pins a SUBACK granting a
// lower QoS than requested: the subscribe succeeds, and the
// granted level is what a reconnect resubscribes at.
//
// Spec: MQTT-5 §3.9 (SUBACK): the granted QoS is the maximum the
// server will deliver at and may be lower than requested.
func TestSubAckDowngradeAcceptedAndRecorded(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subscribeInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptDowngrade(rb, subs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-downgrade", QoS: 2})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 2); err != nil {
		t.Fatalf("downgraded subscribe: %v", err)
	}

	first := awaitSubscribe(t, ctx, subs, "first subscribe")

	if first.options&0x03 != 2 {
		t.Fatalf("first subscribe options = %#02x, want requested QoS 2", first.options)
	}

	second := awaitSubscribe(t, ctx, subs, "resubscribe after drop")

	if second.filter != "conf/rt/#" {
		t.Fatalf("resubscribe filter = %q, want conf/rt/#", second.filter)
	}

	if second.options&0x03 != 1 {
		t.Fatalf("resubscribe QoS = %d, want recorded grant 1 (not requested 2)", second.options&0x03)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "downgrade script")
}

// scriptRefusedThenWatch answers one SUBSCRIBE with the granted
// code, drops the socket, then watches the reconnected session
// for any resubscribe. It reports true when the watch window
// passes subscribe-free.
func scriptRefusedThenWatch(rb *broker, granted byte) bool {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return false
	}

	if _, err := handshake(first, mqtt.Version5, nil); err != nil {
		return false
	}

	sub, err := first.readSubscribe()
	if err != nil {
		return false
	}

	if err := first.writePacket(subAck(sub.packetID, granted)); err != nil {
		return false
	}

	time.Sleep(200 * time.Millisecond)

	if err := first.conn.Close(); err != nil {
		return false
	}

	return watchSecondSessionNoSubscribe(rb)
}

// runRefusedScenario dials, subscribes at QoS 0, and fails unless
// the subscribe errors with wantSubstr and the filter never
// resubscribes after the broker drops the socket.
func runRefusedScenario(t *testing.T, granted byte, clientID, wantSubstr string) {
	t.Helper()

	rb := newBroker(t, mqtt.Version5)
	watchDone := make(chan bool, 1)

	go func() {
		watchDone <- scriptRefusedThenWatch(rb, granted)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      clientID,
		KeepAliveSecs: 30,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	err = conn.Subscribe(ctx, "conf/rt/#", 0)
	if err == nil || !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("subscribe err = %v, want refusal containing %q", err, wantSubstr)
	}

	select {
	case clean := <-watchDone:
		if !clean {
			t.Fatalf("failed filter resubscribed after reconnect, want it dropped")
		}
	case <-ctx.Done():
		t.Fatalf("second session watch never finished: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestSubAckRefusedDropsFilter pins a refused SUBACK (0x80): the
// subscribe fails loudly and the filter never resubscribes after a
// later reconnect.
//
// Spec: MQTT-5 §3.9.3 (SUBACK reason codes: 0x80 is a failure the
// client must surface; no subscription exists to restore).
func TestSubAckRefusedDropsFilter(t *testing.T) {
	t.Parallel()

	runRefusedScenario(t, 0x80, "conf-refused", "0x80")
}

// TestSubAckGrantAboveRequested pins a SUBACK granting more than
// requested: the subscribe fails loudly and stores no filter.
//
// Spec: MQTT-5 §3.9 (SUBACK): the granted QoS MUST NOT exceed the
// requested QoS; a higher grant is a protocol violation treated
// here as a refusal.
func TestSubAckGrantAboveRequested(t *testing.T) {
	t.Parallel()

	runRefusedScenario(t, 0x02, "conf-above", "above requested")
}

// scriptDoubleDowngrade downgrades the grant on the initial
// subscribe and again on the first resubscribe, dropping the
// socket after each grant so the next subscribe exposes the
// recorded grant.
func scriptDoubleDowngrade(rb *broker, subs chan<- subscribeInfo) error {
	grants := []byte{0x01, 0x00, 0x00}

	for i, granted := range grants {
		bc, err := rb.acceptOne(context.Background())
		if err != nil {
			return err
		}

		if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
			return err
		}

		sub, err := bc.readSubscribe()
		if err != nil {
			return err
		}

		subs <- sub

		if err := bc.writePacket(subAck(sub.packetID, granted)); err != nil {
			return err
		}

		if i == len(grants)-1 {
			bc.discardUntilEnd()

			return nil
		}

		time.Sleep(150 * time.Millisecond)

		if err := bc.conn.Close(); err != nil {
			return fmt.Errorf("broker close downgrade session: %w", err)
		}
	}

	return nil
}

// TestSubAckDowngradeOnResubscribeRecorded pins a SUBACK that
// downgrades again on resubscribe: the resubscribe grant replaces
// the stored level, so the following reconnect resubscribes at
// the newly granted QoS, not the previously recorded one.
//
// Spec: MQTT-5 §3.9 (SUBACK): every grant may be lower than
// requested and is the level the server will deliver at.
func TestSubAckDowngradeOnResubscribeRecorded(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subscribeInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptDoubleDowngrade(rb, subs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-ddown", QoS: 2})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 2); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	wantQoS := []byte{2, 1, 0}

	for i, want := range wantQoS {
		got := awaitSubscribe(t, ctx, subs, "downgrade subscribe")

		if got.options&0x03 != want {
			t.Fatalf("subscribe %d QoS = %d, want %d", i, got.options&0x03, want)
		}
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "double downgrade script")
}

// scriptGrantAboveOnResubscribeThenWatch grants QoS 0 on the
// initial subscribe, grants QoS 2 (above the QoS 0 resubscribe
// request) on the reconnected session, drops that socket, then
// watches the next session for any resubscribe.
func scriptGrantAboveOnResubscribeThenWatch(rb *broker) bool {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return false
	}

	if _, err := handshake(first, mqtt.Version5, nil); err != nil {
		return false
	}

	sub, err := first.readSubscribe()
	if err != nil {
		return false
	}

	if err := first.writePacket(subAck(sub.packetID, 0x00)); err != nil {
		return false
	}

	time.Sleep(200 * time.Millisecond)

	if err := first.conn.Close(); err != nil {
		return false
	}

	second, err := rb.acceptOne(context.Background())
	if err != nil {
		return false
	}

	if _, err := handshake(second, mqtt.Version5, nil); err != nil {
		return false
	}

	sub, err = second.readSubscribe()
	if err != nil {
		return false
	}

	// Grant above the requested QoS 0: a refusal for this filter.
	if err := second.writePacket(subAck(sub.packetID, 0x02)); err != nil {
		return false
	}

	time.Sleep(200 * time.Millisecond)

	if err := second.conn.Close(); err != nil {
		return false
	}

	return watchSecondSessionNoSubscribe(rb)
}

// TestSubAckGrantAboveRequestedOnResubscribe pins a resubscribe
// SUBACK granting more than requested: the filter is dropped
// (the requested level is not stored), the resume still
// completes, and the filter never resubscribes afterwards.
//
// Spec: MQTT-5 §3.9 (SUBACK): the granted QoS MUST NOT exceed
// the requested QoS; a higher grant is a protocol violation
// treated here as a refusal of that filter.
func TestSubAckGrantAboveRequestedOnResubscribe(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	watchDone := make(chan bool, 1)

	go func() {
		watchDone <- scriptGrantAboveOnResubscribeThenWatch(rb)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-above-resub",
		KeepAliveSecs: 30,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/#", 0); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// The resume completes despite the bad grant (counter moves
	// only after the socket swap).
	waitReconnects(t, ctx, conn)

	select {
	case clean := <-watchDone:
		if !clean {
			t.Fatalf("grant-above-requested filter resubscribed after reconnect, want it dropped")
		}
	case <-ctx.Done():
		t.Fatalf("third session watch never finished: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// awaitSubscribe fails the test unless a subscribe report arrives.
func awaitSubscribe(t *testing.T, ctx context.Context, ch <-chan subscribeInfo, what string) subscribeInfo {
	t.Helper()

	select {
	case info := <-ch:
		return info
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return subscribeInfo{}
	}
}

// watchSecondSessionNoSubscribe scripts the reconnected session
// after a dropped first socket: handshake, then a short window in
// which any SUBSCRIBE fails the watch. Other packets stall until
// the window deadline. It reports true when the window passes
// subscribe-free.
func watchSecondSessionNoSubscribe(rb *broker) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	second, err := rb.acceptOne(ctx)
	if err != nil {
		return false
	}

	if _, err := handshake(second, mqtt.Version5, nil); err != nil {
		return false
	}

	if err := second.conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond)); err != nil {
		return false
	}

	for {
		packet, err := second.readPacket()
		if err != nil {
			return true
		}

		if len(packet) > 0 && packet[0]>>4 == typeSubscribe {
			return false
		}
	}
}
