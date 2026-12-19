// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package subscribe_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// TestSubscribeOptionsByte captures the SUBSCRIBE wire bytes from a
// raw Dial plus Subscribe and pins the Subscription Options byte.
//
// [PIN] concord always sends a plain subscription: QoS in bits 0-1
// and every upper bit zero (No Local 0, Retain As Published 0,
// Retain Handling 0, reserved bits 0) on both protocol versions.
// Spec: MQTT-5 section 3.8.1 (Subscription Options layout); MQTT
// 3.1.1 section 3.8.1 (options byte carries only the requested QoS
// in its low bits, QM flags) and section 3.8.1 fixed header flags
// 0010 (MQTT-3.8.1-1).
func TestSubscribeOptionsByte(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		qos     byte
	}{
		{name: "v5 qos2", version: mqtt.Version5, qos: 2},
		{name: "v5 qos0", version: mqtt.Version5, qos: 0},
		{name: "v3 qos1", version: mqtt.Version311, qos: 1},
		{name: "v3 qos2", version: mqtt.Version311, qos: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runOptionsCase(t, tc.version, tc.qos)
		})
	}
}

// runOptionsCase captures one SUBSCRIBE at one version and QoS and
// asserts the options byte is exactly the QoS with upper bits zero.
func runOptionsCase(t *testing.T, version mqtt.Version, qos byte) {
	t.Helper()

	rb := newBroker(t, version)
	subs := make(chan subCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureSubscribe(rb, version, qos, subs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-sub-options")

	err := conn.Subscribe(ctx, "conf/rt/chatter", qos)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	got := awaitSub(t, ctx, subs, "subscribe")

	if got.topicFilter != "conf/rt/chatter" {
		t.Fatalf("filter = %q, want conf/rt/chatter", got.topicFilter)
	}

	if got.header != 0x82 {
		t.Fatalf("fixed header = %#02x, want 0x82 (SUBSCRIBE flags 0010)", got.header)
	}

	if got.options != qos {
		t.Fatalf("options = %#02x, want exactly QoS %#02x with upper bits zero", got.options, qos)
	}

	if version == mqtt.Version5 && len(got.propsField) != 0 {
		t.Fatalf("v5 subscribe properties = %v, want empty section", got.propsField)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "options script")
}

// scriptCaptureSubscribe handshakes, captures one SUBSCRIBE, grants
// the requested QoS, and holds the session until DISCONNECT.
func scriptCaptureSubscribe(rb *broker, version mqtt.Version, grant byte, subs chan<- subCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, version); err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	got, err := parseSubscribe(version, frame)
	if err != nil {
		return err
	}

	subs <- got

	if err := bc.writeFrame(subAckBytes(version, got.packetID, grant)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestSubscribeGrantDowngradeAccepted pins graceful SUBACK QoS
// downgrade through the Backend JoinDiscovery path: the backend
// subscribes at QoS 2 internally, the broker grants QoS 1, and a
// publish/take round trip still delivers.
//
// SPEC: MQTT-5 section 3.9 (SUBACK): the granted QoS is the maximum
// the server will deliver at and may be lower than requested; the
// client must accept the downgrade rather than fail the subscribe.
func TestSubscribeGrantDowngradeAccepted(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subCap, 8)
	pubs := make(chan pubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptDowngradeBackend(rb, subs, pubs)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-downgrade-backend",
		Version:       mqtt.Version5,
		QoS:           2,
		KeepAliveSecs: 30,
	}

	backend := dialBackend(t, cfg)

	err := backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join with downgraded grant: %v", err)
	}

	for range 4 {
		got := awaitSub(t, ctx, subs, "backend subscribe")
		if got.options&0x03 != 2 {
			t.Fatalf("backend subscribe options = %#02x, want requested QoS 2", got.options)
		}
	}

	err = backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "std_msgs__msg__String",
		Payload:   []byte("hi"),
	})
	if err != nil {
		t.Fatalf("publish after downgrade: %v", err)
	}

	got := awaitPub(t, ctx, pubs, "backend publish")
	if got.qos != 2 {
		t.Fatalf("publish qos = %d, want 2 (downgrade applies to delivery, not publish)", got.qos)
	}

	msg, err := backend.TakeBytes(ctx)
	if err != nil {
		t.Fatalf("take forwarded delivery: %v", err)
	}

	if msg.TopicName != "/chatter" || string(msg.Payload) != "hi" {
		t.Fatalf("take = %q %q, want /chatter %q", msg.TopicName, string(msg.Payload), "hi")
	}

	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "downgrade backend script")
}

// scriptDowngradeBackend answers the four Backend join subscribes
// with grant QoS 1 against QoS 2 requests, completes one outbound
// QoS 2 publish handshake, then forwards that publish back at the
// granted QoS 1 so the backend take path delivers it.
func scriptDowngradeBackend(rb *broker, subs chan<- subCap, pubs chan<- pubCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	if err := grantJoinSubscribes(bc, subs); err != nil {
		return err
	}

	pub, err := completeQoS2Publish(bc, pubs)
	if err != nil {
		return err
	}

	// GOTCHA: forward the payload back at the granted QoS 1; the
	// forwarding broker here bounces onto the same session, so the
	// client PUBACKs it and the discard below absorbs it.
	if err := bc.writeFrame(publishBytes(mqtt.Version5, pub.topic, 77, 1, false, pub.payload)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// grantJoinSubscribes answers four Backend join subscribes with
// grant QoS 1 against QoS 2 requests.
func grantJoinSubscribes(bc *bconn, subs chan<- subCap) error {
	for range 4 {
		frame, err := bc.readFrame()
		if err != nil {
			return err
		}

		got, err := parseSubscribe(mqtt.Version5, frame)
		if err != nil {
			return err
		}

		subs <- got

		err = bc.writeFrame(subAckBytes(mqtt.Version5, got.packetID, 0x01))
		if err != nil {
			return err
		}
	}

	return nil
}

// completeQoS2Publish captures one outbound QoS 2 publish and
// drives its PUBREC, PUBREL, PUBCOMP handshake to completion.
func completeQoS2Publish(bc *bconn, pubs chan<- pubCap) (pubCap, error) {
	frame, err := bc.readFrame()
	if err != nil {
		return pubCap{}, err
	}

	pub, err := parsePublish(mqtt.Version5, frame)
	if err != nil {
		return pubCap{}, err
	}

	pubs <- pub

	if err := bc.writeFrame(ackBytes(typePubRec, 0, pub.packetID)); err != nil {
		return pubCap{}, err
	}

	rel, err := bc.readFrame()
	if err != nil {
		return pubCap{}, err
	}

	if len(rel) == 0 || rel[0] != 0x62 {
		return pubCap{}, fmt.Errorf("%w: want PUBREL 0x62, got %v", errBrokerScript, rel)
	}

	err = bc.writeFrame(ackBytes(typePubComp, 0, pub.packetID))
	if err != nil {
		return pubCap{}, err
	}

	return pub, nil
}

// TestSubscribeRefused128DropsFilter pins refused-subscribe
// behavior end to end: SUBACK 0x80 fails the Subscribe call, and a
// later reconnect never resubscribes the refused filter.
//
// SPEC: MQTT-5 section 3.9.3 (0x80 is a failure reason: no
// subscription exists). [PIN] concord stores a filter only after an
// accepted SUBACK, so reconnect resume has nothing to retry.
func TestSubscribeRefused128DropsFilter(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	watchDone := make(chan bool, 1)

	go func() {
		watchDone <- scriptRefusedThenWatch(rb)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-refused")

	err := conn.Subscribe(ctx, "conf/rt/#", 1)
	if err == nil || !strings.Contains(err.Error(), "0x80") {
		t.Fatalf("subscribe err = %v, want refusal containing 0x80", err)
	}

	select {
	case clean := <-watchDone:
		if !clean {
			t.Fatalf("refused filter resubscribed after reconnect, want it dropped")
		}
	case <-ctx.Done():
		t.Fatalf("second session watch never finished: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// scriptRefusedThenWatch refuses one SUBSCRIBE with 0x80, drops the
// socket, then watches the reconnected session for any resubscribe.
func scriptRefusedThenWatch(rb *broker) bool {
	first, err := rb.acceptOne(context.Background())
	if err != nil {
		return false
	}

	if err := handshake(first, mqtt.Version5); err != nil {
		return false
	}

	frame, err := first.readFrame()
	if err != nil {
		return false
	}

	got, err := parseSubscribe(mqtt.Version5, frame)
	if err != nil {
		return false
	}

	if err := first.writeFrame(subAckBytes(mqtt.Version5, got.packetID, 0x80)); err != nil {
		return false
	}

	time.Sleep(200 * time.Millisecond)

	if err := first.conn.Close(); err != nil {
		return false
	}

	return watchNoResubscribe(rb)
}

// watchNoResubscribe scripts the reconnected session: handshake,
// then a short window where any SUBSCRIBE fails the watch.
func watchNoResubscribe(rb *broker) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	second, err := rb.acceptOne(ctx)
	if err != nil {
		return false
	}

	if err := handshake(second, mqtt.Version5); err != nil {
		return false
	}

	if err := second.conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond)); err != nil {
		return false
	}

	for {
		frame, err := second.readFrame()
		if err != nil {
			return true
		}

		if len(frame) > 0 && frame[0]>>4 == typeSubscribe {
			return false
		}
	}
}

// TestUnsubscribeFlow pins UNSUBACK acceptance per version and
// reason code, driving Subscribe and Unsubscribe over Dial.
//
// SPEC v5: MQTT-5 section 3.11.2.1 UNSUBACK reason 0x00 (success)
// and 0x11 (No subscription existed) both complete the unsubscribe.
// SPEC 3.1.1: section 3.11.2 UNSUBACK carries the Packet Identifier
// only, so the bare two byte body must be accepted.
func TestUnsubscribeFlow(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version mqtt.Version
		code    byte
	}{
		{name: "v5 success", version: mqtt.Version5, code: 0x00},
		{name: "v5 no subscription existed", version: mqtt.Version5, code: 0x11},
		{name: "v3 bare packet id", version: mqtt.Version311, code: 0x00},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runUnsubscribeCase(t, tc.version, tc.code)
		})
	}
}

// runUnsubscribeCase subscribes, unsubscribes, and requires the
// unsubscribe to succeed against one scripted UNSUBACK shape.
func runUnsubscribeCase(t *testing.T, version mqtt.Version, code byte) {
	t.Helper()

	rb := newBroker(t, version)
	unsubs := make(chan unsubCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptUnsubscribe(rb, version, code, unsubs)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-unsubscribe")

	err := conn.Subscribe(ctx, "conf/rt/chatter", 0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	err = conn.Unsubscribe(ctx, "conf/rt/chatter")
	if err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}

	select {
	case got := <-unsubs:
		if got.topicFilter != "conf/rt/chatter" {
			t.Fatalf("unsubscribe filter = %q, want conf/rt/chatter", got.topicFilter)
		}

		if got.header != 0xA2 {
			t.Fatalf("unsubscribe fixed header = %#02x, want 0xa2 (flags 0010)", got.header)
		}
	case <-ctx.Done():
		t.Fatalf("broker saw no unsubscribe: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "unsubscribe script")
}

// scriptUnsubscribe grants one subscribe, captures one
// unsubscribe, answers it with the scripted UNSUBACK shape, and
// holds the session until DISCONNECT.
func scriptUnsubscribe(rb *broker, version mqtt.Version, code byte, unsubs chan<- unsubCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, version); err != nil {
		return err
	}

	frame, err := bc.readFrame()
	if err != nil {
		return err
	}

	sub, err := parseSubscribe(version, frame)
	if err != nil {
		return err
	}

	if err := bc.writeFrame(subAckBytes(version, sub.packetID, 0x00)); err != nil {
		return err
	}

	frame, err = bc.readFrame()
	if err != nil {
		return err
	}

	unsub, err := parseUnsubscribe(version, frame)
	if err != nil {
		return err
	}

	unsubs <- unsub

	if err := bc.writeFrame(unsubAckBytes(version, unsub.packetID, code)); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestEmptyFilterRejected pins client side empty filter rejection:
// Subscribe("") fails before anything reaches the wire.
//
// [PIN] concord rejects the empty filter in its client API (the
// codec refuses to encode a zero length topic filter) instead of
// putting a malformed SUBSCRIBE on the wire for the broker to
// refuse. Spec background: MQTT-5 section 4.8.2 / MQTT-4.7.3-1
// topic filters carry at least one character.
func TestEmptyFilterRejected(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	cleanDone := make(chan bool, 1)

	go func() {
		cleanDone <- scriptExpectNoPacket(rb)
	}()

	ctx := testCtx(t)
	conn := dialConn(t, rb, "conf-empty-filter")

	err := conn.Subscribe(ctx, "", 0)
	if err == nil {
		t.Fatalf("empty filter subscribe succeeded, want client side rejection")
	}

	select {
	case clean := <-cleanDone:
		if !clean {
			t.Fatalf("broker saw a packet for the empty filter subscribe, want none")
		}
	case <-ctx.Done():
		t.Fatalf("no packet watch never finished: %v", ctx.Err())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// scriptExpectNoPacket handshakes, then reports true when a short
// read window passes with no client packet. Any framed packet
// (including a bare header) reports false.
func scriptExpectNoPacket(rb *broker) bool {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return false
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return false
	}

	if err := bc.conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond)); err != nil {
		return false
	}

	_, err = bc.readFrame()

	return err != nil
}

// TestSharedAndSubIDAbsent pins two absences: no shared
// subscription spelling can be produced through the Backend topic
// map, and no v5 Subscription Identifier property rides a SUBSCRIBE.
//
// [PIN] Backend filters are built from the configured prefix plus
// domain and kind; the prefix validator rejects a `$` root, so a
// `$share/...` filter cannot be expressed. [PIN] concord never sets
// a Subscription Identifier (MQTT-5 section 3.8.2.1, property 0x0B):
// the v5 SUBSCRIBE property section is empty.
func TestSharedAndSubIDAbsent(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	subs := make(chan subCap, 8)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureJoinSubscribes(rb, subs)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "conf-no-shared",
		Version:       mqtt.Version5,
		QoS:           0,
		KeepAliveSecs: 30,
	}

	backend := dialBackend(t, cfg)

	err := backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: "p"})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	for range 4 {
		got := awaitSub(t, ctx, subs, "join subscribe")

		if strings.HasPrefix(got.topicFilter, "$share/") || strings.HasPrefix(got.topicFilter, "$") {
			t.Fatalf("join filter = %q, want no broker namespace prefix", got.topicFilter)
		}

		if !strings.HasPrefix(got.topicFilter, "concord/0/") {
			t.Fatalf("join filter = %q, want concord/0/ prefix", got.topicFilter)
		}

		if len(got.propsField) != 0 {
			t.Fatalf("subscribe properties = %v, want empty (no Subscription Identifier)", got.propsField)
		}
	}

	if err := backend.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "join subscribes script")

	sharedCfg := cfg
	sharedCfg.TopicPrefix = "$share/room"

	_, err = mqtt.New(sharedCfg)
	if err == nil || !strings.Contains(err.Error(), "$") {
		t.Fatalf("shared topic prefix validate err = %v, want $ namespace rejection", err)
	}
}

// scriptCaptureJoinSubscribes grants QoS 0 to the four Backend join
// subscribes and reports each captured SUBSCRIBE.
func scriptCaptureJoinSubscribes(rb *broker, subs chan<- subCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := handshake(bc, mqtt.Version5); err != nil {
		return err
	}

	for range 4 {
		frame, ferr := bc.readFrame()
		if ferr != nil {
			return ferr
		}

		got, perr := parseSubscribe(mqtt.Version5, frame)
		if perr != nil {
			return perr
		}

		subs <- got

		if err := bc.writeFrame(subAckBytes(mqtt.Version5, got.packetID, 0x00)); err != nil {
			return err
		}
	}

	bc.discardUntilEnd()

	return nil
}
