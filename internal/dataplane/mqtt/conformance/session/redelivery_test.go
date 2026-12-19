// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// scriptQoS1Duplicate handshakes, sends one QoS 1 publish twice
// (identical bytes), and reports the PUBACK identifiers.
func scriptQoS1Duplicate(bc *brokerConn, acks chan<- uint16) error {
	if _, err := handshake(bc, mqtt.Version5, nil); err != nil {
		return err
	}

	// Identical bytes twice: same topic, id, and payload.
	wire := publishPacket(mqtt.Version5, "conf/rt/a", 42, 1, false, []byte("dup-data"))

	for range 2 {
		if err := bc.writePacket(wire); err != nil {
			return err
		}
	}

	for range 2 {
		ack, err := collectPubAck(bc)
		if err != nil {
			return err
		}

		acks <- ack
	}

	bc.discardUntilEnd()

	return nil
}

// collectPubAck reads one packet and returns its identifier when
// it is a PUBACK.
func collectPubAck(bc *brokerConn) (uint16, error) {
	ack, err := bc.readPacket()
	if err != nil {
		return 0, err
	}

	if len(ack) < 4 || ack[0]>>4 != typePubAck {
		return 0, errBrokerScript
	}

	return uint16(ack[2])<<8 | uint16(ack[3]), nil
}

// TestQoS1DuplicateRedeliveryDeliveredTwice pins QoS 1 duplicate
// handling: the same packet identifier delivered twice reaches the
// receiver twice (each sighting still earns its PUBACK). QoS 1 is
// at-least-once, so duplicates are legal protocol traffic and the
// client performs no dedup.
//
// Spec: MQTT-5 §4.3 (QoS 1: at least once; duplicates may be
// delivered) [PIN no dedup].
func TestQoS1DuplicateRedeliveryDeliveredTwice(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	acks := make(chan uint16, 4)

	done := serveScript(rb, func(bc *brokerConn) error {
		return scriptQoS1Duplicate(bc, acks)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-qos1dup"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	for range 2 {
		assertDupReceive(t, ctx, conn)
	}

	for range 2 {
		awaitDupAck(t, ctx, acks)
	}

	if dropped := conn.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 (duplicates delivered, not dropped)", dropped)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "qos1 duplicate script")
}

// assertDupReceive fails unless one Receive returns the duplicated
// QoS 1 sample.
func assertDupReceive(t *testing.T, ctx context.Context, conn mqtt.Conn) {
	t.Helper()

	msg, err := conn.Receive(ctx)
	if err != nil {
		t.Fatalf("receive duplicate: %v", err)
	}

	if msg.Topic != "conf/rt/a" || msg.QoS != 1 || string(msg.Payload) != "dup-data" {
		t.Fatalf("receive = %+v, want the QoS 1 sample delivered again", msg)
	}
}

// awaitDupAck fails unless one PUBACK for identifier 42 arrives.
func awaitDupAck(t *testing.T, ctx context.Context, acks <-chan uint16) {
	t.Helper()

	select {
	case id := <-acks:
		if id != 42 {
			t.Fatalf("puback id = %d, want 42 for each sighting", id)
		}
	case <-ctx.Done():
		t.Fatalf("broker saw no puback pair: %v", ctx.Err())
	}
}
