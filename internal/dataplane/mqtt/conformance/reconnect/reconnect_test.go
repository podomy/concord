// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package reconnect_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// grantedForFilter returns the SUBACK grant the resubscribe script
// answers for one filter on the second session.
func grantedForFilter(filter string) byte {
	if filter == "conf/rt/a/#" {
		return 0x01
	}

	return 0x00
}

// scriptResubscribe runs the two-session resubscribe script: grant
// QoS 1 against a QoS 2 request and QoS 0 against a QoS 1 request
// on the first session, drop the socket, then report every
// resubscribe on the second session (granted at the recorded level).
func scriptResubscribe(rb *broker, connects chan<- connectInfo, subs chan<- subscribeInfo) error {
	first, err := rb.acceptScript()
	if err != nil {
		return err
	}

	info, err := handshake(first)
	if err != nil {
		return err
	}

	connects <- info

	sub, err := first.readSubscribe()
	if err != nil {
		return err
	}

	subs <- sub

	if err := first.writePacket(subAck(sub.packetID, 0x01)); err != nil {
		return err
	}

	sub, err = first.readSubscribe()
	if err != nil {
		return err
	}

	subs <- sub

	if err := first.writePacket(subAck(sub.packetID, 0x00)); err != nil {
		return err
	}

	// Let the client record both grants before the drop.
	time.Sleep(150 * time.Millisecond)

	if err := first.drop(); err != nil {
		return err
	}

	return scriptResubscribeSecond(rb, connects, subs)
}

// scriptResubscribeSecond scripts the redialed session of the
// resubscribe scenario: handshake, then two resubscribes granted at
// the levels the first SUBACKs recorded.
func scriptResubscribeSecond(rb *broker, connects chan<- connectInfo, subs chan<- subscribeInfo) error {
	second, err := rb.acceptScript()
	if err != nil {
		return err
	}

	info, err := handshake(second)
	if err != nil {
		return err
	}

	connects <- info

	for range 2 {
		sub, rerr := second.readSubscribe()
		if rerr != nil {
			return rerr
		}

		subs <- sub

		if werr := second.writePacket(subAck(sub.packetID, grantedForFilter(sub.filter))); werr != nil {
			return werr
		}
	}

	second.discardUntilEnd()

	return nil
}

// TestResubscribeFiltersAfterRedial pins client-side resubscribe
// after a drop under clean start: both filters are re-sent on the
// new socket, at the QoS the first SUBACK granted (not the QoS
// originally requested).
//
// Spec: MQTT-5 §3.1.2.4 (clean start discards broker session state,
// so a client that wants its filters back must resubscribe them
// itself on the new connection) and §3.9 (SUBACK grant). [PIN
// granted-QoS recording: the SUBACK grant replaces the request
// for the resubscribe.]
func TestResubscribeFiltersAfterRedial(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	connects := make(chan connectInfo, 4)
	subs := make(chan subscribeInfo, 8)
	done := make(chan error, 1)

	go func() {
		done <- scriptResubscribe(rb, connects, subs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-resub"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/a/#", 2); err != nil {
		t.Fatalf("subscribe a: %v", err)
	}

	if err := conn.Subscribe(ctx, "conf/rt/b/#", 1); err != nil {
		t.Fatalf("subscribe b: %v", err)
	}

	// Drain the two first-session subscribes (request levels).
	for _, wantQoS := range []byte{2, 1} {
		sub := awaitValue(t, ctx, subs, "first subscribe")

		if sub.options&0x03 != wantQoS {
			t.Fatalf("first subscribe %q options = %#02x, want requested QoS %d", sub.filter, sub.options, wantQoS)
		}
	}

	// Collect the two resubscribes by filter: resume iterates the
	// stored filter map, so wire order is not pinned.
	got := make(map[string]byte, 2)

	for range 2 {
		sub := awaitValue(t, ctx, subs, "resubscribe after redial")
		got[sub.filter] = sub.options & 0x03
	}

	if got["conf/rt/a/#"] != 1 {
		t.Fatalf("resubscribe conf/rt/a/# QoS = %d, want recorded grant 1", got["conf/rt/a/#"])
	}

	if got["conf/rt/b/#"] != 0 {
		t.Fatalf("resubscribe conf/rt/b/# QoS = %d, want recorded grant 0", got["conf/rt/b/#"])
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "resubscribe script")
}

// scriptCleanStart runs two sessions: handshake, brief hold, drop,
// handshake again, then hold until the client hangs up.
func scriptCleanStart(rb *broker, connects chan<- connectInfo) error {
	first, err := rb.acceptScript()
	if err != nil {
		return err
	}

	info, err := handshake(first)
	if err != nil {
		return err
	}

	connects <- info

	time.Sleep(150 * time.Millisecond)

	if err := first.drop(); err != nil {
		return err
	}

	second, err := rb.acceptScript()
	if err != nil {
		return err
	}

	info, err = handshake(second)
	if err != nil {
		return err
	}

	connects <- info

	second.discardUntilEnd()

	return nil
}

// TestCleanStartAlwaysSet pins that every CONNECT the client sends
// (first dial and every redial) carries the clean-start bit: the
// choice not to resume broker session state is made fresh on each
// connection, and the resume is entirely client-side.
//
// Spec: MQTT-5 §3.1.2.4 (clean start is a client choice per
// CONNECT). [PIN concord always sets it.]
func TestCleanStartAlwaysSet(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	connects := make(chan connectInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptCleanStart(rb, connects)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-cleanstart"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	for _, what := range []string{"first connect", "redial connect"} {
		info := awaitConnect(t, ctx, connects, what)

		if !info.cleanStart {
			t.Fatalf("%s flags = %#02x, want clean-start bit set", what, info.flags)
		}

		if info.clientID != "conf-cleanstart" {
			t.Fatalf("%s client id = %q, want conf-cleanstart", what, info.clientID)
		}
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "clean start script")
}

// scriptMidResume runs the delayed-SUBACK resume script: first
// session subscribes and drops; second session reads the
// resubscribe, signals the test, delays the SUBACK, then expects
// the gated publish before PUBACKing it.
func scriptMidResume(rb *broker, subSeen chan<- subscribeInfo, pubs chan<- publishInfo) error {
	first, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(first); err != nil {
		return err
	}

	sub, err := first.readSubscribe()
	if err != nil {
		return err
	}

	if err := first.writePacket(subAck(sub.packetID, 0x01)); err != nil {
		return err
	}

	time.Sleep(150 * time.Millisecond)

	if err := first.drop(); err != nil {
		return err
	}

	return scriptMidResumeSecond(rb, subSeen, pubs)
}

// scriptMidResumeSecond scripts the redialed side of the mid-resume
// scenario: SUBSCRIBE, a delayed SUBACK, then the first publish.
func scriptMidResumeSecond(rb *broker, subSeen chan<- subscribeInfo, pubs chan<- publishInfo) error {
	second, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(second); err != nil {
		return err
	}

	sub, err := second.readSubscribe()
	if err != nil {
		return err
	}

	subSeen <- sub

	// Hold the SUBACK open: a publish issued now must gate on the
	// resume instead of landing on the stale socket.
	time.Sleep(700 * time.Millisecond)

	if err := second.writePacket(subAck(sub.packetID, 0x01)); err != nil {
		return err
	}

	pub, err := second.readPublish()
	if err != nil {
		return err
	}

	pubs <- pub

	if pub.qos == 1 {
		if werr := second.writePacket(ackPacket(typePubAck, pub.packetID)); werr != nil {
			return werr
		}
	}

	second.discardUntilEnd()

	return nil
}

// TestMidResumePublishBufferedScenario pins the Concord resume
// gate from the wire: a publish issued while the redial's SUBACK
// is still outstanding waits for the resume, then lands on the new
// socket after the SUBSCRIBE (wire order SUBSCRIBE before PUBLISH).
//
// Spec: no MQTT clause mandates this ordering; it is the Concord
// waitResume design. [PIN Concord waitResume. The session package
// covers the same gate via its internal fake broker; this
// black-box wire-capture version is the conformance pin and the
// overlap is intentional.]
func TestMidResumePublishBufferedScenario(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	subSeen := make(chan subscribeInfo, 2)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptMidResume(rb, subSeen, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-midresume"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	if err := conn.Subscribe(ctx, "conf/rt/a/#", 1); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// The broker signals as soon as the resubscribe lands on the
	// new socket, while its SUBACK is still delayed: resume is
	// provably in progress, so the publish must gate.
	seen := awaitValue(t, ctx, subSeen, "resubscribe on new socket")

	if seen.filter != "conf/rt/a/#" {
		t.Fatalf("resubscribe filter = %q, want conf/rt/a/#", seen.filter)
	}

	pubDone := make(chan error, 1)

	go func() {
		pubDone <- conn.Publish(ctx, "conf/rt/a", 1, false, []byte("during-resume"), mqtt.Properties{})
	}()

	select {
	case perr := <-pubDone:
		if perr != nil {
			t.Fatalf("mid-resume publish: %v", perr)
		}
	case <-ctx.Done():
		t.Fatalf("mid-resume publish never completed: %v", ctx.Err())
	}

	pub := awaitPublish(t, ctx, pubs, "gated publish on new socket")

	// The publish report arrives only after the broker read the
	// SUBSCRIBE and sent its SUBACK, so SUBSCRIBE-before-PUBLISH
	// on the new socket is proven by capture order.
	if pub.topic != "conf/rt/a" || string(pub.payload) != "during-resume" || pub.qos != 1 || pub.dup {
		t.Fatalf("gated publish = %+v, want fresh QoS 1 sample after resume", pub)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "mid-resume script")
}

// scriptQoS1Drop runs the QoS 1 drop script: read the first
// publish, never PUBACK it, drop; on the redial read the replay
// and PUBACK it.
func scriptQoS1Drop(rb *broker, pubs chan<- publishInfo) error {
	first, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(first); err != nil {
		return err
	}

	pub, err := first.readPublish()
	if err != nil {
		return err
	}

	pubs <- pub

	// No PUBACK: the sample stays unacked across the drop.
	time.Sleep(200 * time.Millisecond)

	if err := first.drop(); err != nil {
		return err
	}

	second, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(second); err != nil {
		return err
	}

	replay, err := second.readPublish()
	if err != nil {
		return err
	}

	pubs <- replay

	if err := second.writePacket(ackPacket(typePubAck, replay.packetID)); err != nil {
		return err
	}

	second.discardUntilEnd()

	return nil
}

// TestDropMidQoS1ReplaysWithDup pins QoS 1 replay after a socket
// drop: the unacked publish is re-sent on the new socket with
// DUP set and the same packet identifier, topic, and payload, and
// the original Publish call completes on the replay's PUBACK.
//
// Spec: MQTT-5 §4.5 (retransmission on reconnect) and §3.3.1.2
// (DUP set on retransmitted QoS 1 publishes).
func TestDropMidQoS1ReplaysWithDup(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	pubs := make(chan publishInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptQoS1Drop(rb, pubs)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-qos1drop"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	// Blocks until the replayed publish is PUBACKed on session two.
	if err := conn.Publish(ctx, "conf/rt/a", 1, false, []byte("carry-on"), mqtt.Properties{}); err != nil {
		t.Fatalf("qos1 publish across drop: %v", err)
	}

	first := awaitPublish(t, ctx, pubs, "first qos1 publish")
	second := awaitPublish(t, ctx, pubs, "replayed qos1 publish")

	if first.dup || first.qos != 1 || first.packetID == 0 {
		t.Fatalf("first publish = %+v, want fresh QoS 1", first)
	}

	if !second.dup {
		t.Fatalf("replayed publish DUP clear, want DUP set on retransmission")
	}

	if second.packetID != first.packetID {
		t.Fatalf("replayed id = %d, want same id %d", second.packetID, first.packetID)
	}

	if second.topic != first.topic || !bytes.Equal(second.payload, first.payload) {
		t.Fatalf("replayed publish = %q %q, want same topic and payload as first", second.topic, second.payload)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "qos1 drop script")
}

// scriptQoS2Drop runs one QoS 2 drop case. When readPubRel is false
// the broker drops right after PUBREC without reading the client's
// PUBREL; when true it reads the PUBREL and drops before PUBCOMP.
// Either way the redial must replay PUBREL (never PUBLISH).
func scriptQoS2Drop(rb *broker, pubs chan<- publishInfo, rels chan<- ackInfo, readPubRel bool) error {
	first, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(first); err != nil {
		return err
	}

	pub, err := first.readPublish()
	if err != nil {
		return err
	}

	pubs <- pub

	if err := first.writePacket(ackPacket(typePubRec, pub.packetID)); err != nil {
		return err
	}

	if readPubRel {
		rel, rerr := first.readAck()
		if rerr != nil {
			return rerr
		}

		rels <- rel
	}

	// Let the client advance its QoS 2 phase, then drop before any
	// PUBCOMP: PUBCOMP never arrives on session one.
	time.Sleep(200 * time.Millisecond)

	if err := first.drop(); err != nil {
		return err
	}

	return scriptQoS2Second(rb, rels)
}

// scriptQoS2Second scripts the redialed QoS 2 session: the first
// packet must be the PUBREL replay, answered here with PUBCOMP.
func scriptQoS2Second(rb *broker, rels chan<- ackInfo) error {
	second, err := rb.acceptScript()
	if err != nil {
		return err
	}

	if _, err := handshake(second); err != nil {
		return err
	}

	rel, err := second.readAck()
	if err != nil {
		return err
	}

	rels <- rel

	if err := second.writePacket(ackPacket(typePubComp, rel.id)); err != nil {
		return err
	}

	second.discardUntilEnd()

	return nil
}

// runQoS2DropCase drives one QoS 2 sender publish across a drop
// and pins the PUBREL replay on the redialed socket.
func runQoS2DropCase(t *testing.T, name string, readPubRel bool) {
	t.Helper()

	rb := newBroker(t)
	pubs := make(chan publishInfo, 4)
	rels := make(chan ackInfo, 4)
	done := make(chan error, 1)

	go func() {
		done <- scriptQoS2Drop(rb, pubs, rels, readPubRel)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mqtt.Dial(ctx, mqtt.MqttConfig{BrokerURL: rb.addr(), ClientID: "conf-qos2drop"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closeConn(t, conn)

	// Blocks until the replayed PUBREL is PUBCOMPed on session two.
	if err := conn.Publish(ctx, "conf/rt/a", 2, false, []byte("exactly-once"), mqtt.Properties{}); err != nil {
		t.Fatalf("qos2 publish across drop: %v", err)
	}

	first := awaitPublish(t, ctx, pubs, "first qos2 publish")

	if first.qos != 2 || first.dup || first.packetID == 0 {
		t.Fatalf("first publish = %+v, want fresh QoS 2", first)
	}

	if readPubRel {
		rel := awaitValue(t, ctx, rels, "first pubrel")

		assertPubRel(t, rel, first.packetID, name+" first")
	}

	replay := awaitValue(t, ctx, rels, "replayed pubrel")

	// A PUBLISH replay would parse as typePublish here and fail
	// the type check: the phase machine replays PUBREL only.
	assertPubRel(t, replay, first.packetID, name+" replay")

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, name+" script")
}

// assertPubRel pins one PUBREL wire shape: type 6, flags 0010,
// remaining length 2, the publish identifier.
func assertPubRel(t *testing.T, rel ackInfo, wantID uint16, what string) {
	t.Helper()

	want := []byte{typePubRel<<4 | 0x02, 0x02, byte(wantID >> 8), byte(wantID)} //nolint:gosec // G115: packet id halves always fit in one byte

	if rel.ptype != typePubRel || rel.id != wantID || !bytes.Equal(rel.raw, want) {
		t.Fatalf("%s pubrel = type %d id %d raw % x, want PUBREL id %d", what, rel.ptype, rel.id, rel.raw, wantID)
	}
}

// TestDropMidQoS2Phases pins QoS 2 phase replay across drops at
// both sender phases: dropping after PUBREC (before the broker
// reads any PUBREL) and dropping after PUBREL (before PUBCOMP)
// both replay a bare PUBREL with the same identifier on the
// redialed socket, never a fresh PUBLISH.
//
// Spec: MQTT-5 §4.4 (QoS 2: the sender retransmits per handshake
// phase; PUBREL carries no DUP) and §3.6.1 (PUBREL flags 0010).
// Internal qos2 tests cover the phase machine; these are the
// black-box wire-capture pins.
func TestDropMidQoS2Phases(t *testing.T) {
	t.Parallel()

	t.Run("drop after pubrec replays pubrel", func(t *testing.T) {
		runQoS2DropCase(t, "pubrec-drop", false)
	})

	t.Run("drop after pubrel replays pubrel", func(t *testing.T) {
		runQoS2DropCase(t, "pubrel-drop", true)
	})
}
