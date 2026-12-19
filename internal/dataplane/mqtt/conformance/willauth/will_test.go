// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package willauth_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// willCase is one CONNECT capture scenario.
type willCase struct {
	name       string
	version    mqtt.Version
	willQoS    byte
	retained   bool
	username   string
	password   string
	wantLevel  byte
	wantFlags  byte
	wantClient string
}

// TestWillConnectBytes captures the CONNECT wire bytes for v5 and
// 3.1.1 will variants and pins flag positions and section order.
//
// SPEC: MQTT-5 section 3.1.2.1 (CONNECT flags: User Name 0x80,
// Password 0x40, Will Retain 0x20, Will QoS bits 4-3, Will Flag
// 0x04, Clean Start 0x02, reserved bit 0) and section 3.1.2.11/12
// (Will Properties then Will Topic then Will Payload, before
// credentials); MQTT 3.1.1 section 3.1.2.5/6 (same flag bits, no
// property sections). [PIN] the v5 will properties section is
// empty and the v5 connect properties section is empty.
func TestWillConnectBytes(t *testing.T) {
	t.Parallel()

	cases := []willCase{
		{
			name: "v5 qos1 retained", version: mqtt.Version5, willQoS: 1, retained: true,
			username: "u", password: "pw", wantLevel: 0x05,
			wantFlags: 0x80 | 0x40 | 0x20 | 0x01<<3 | 0x04 | 0x02, wantClient: "will-v5-qos1",
		},
		{
			name: "v5 qos2 not retained anon", version: mqtt.Version5, willQoS: 2, retained: false,
			wantLevel: 0x05, wantFlags: 0x02<<3 | 0x04 | 0x02, wantClient: "will-v5-qos2",
		},
		{
			name: "v3 qos1 retained creds", version: mqtt.Version311, willQoS: 1, retained: true,
			username: "u", password: "pw", wantLevel: 0x04,
			wantFlags: 0x80 | 0x40 | 0x20 | 0x01<<3 | 0x04 | 0x02, wantClient: "will-v3-qos1",
		},
		{
			name: "v3 qos0 not retained", version: mqtt.Version311, willQoS: 0, retained: false,
			wantLevel: 0x04, wantFlags: 0x04 | 0x02, wantClient: "will-v3-qos0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runWillCase(t, tc)
		})
	}
}

// runWillCase dials with one will configuration, captures the
// CONNECT, and asserts every parsed field against the case.
func runWillCase(t *testing.T, tc willCase) {
	t.Helper()

	rb := newBroker(t, tc.version)
	connects := make(chan connectCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureConnect(rb, tc.version, connects)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      tc.wantClient,
		Version:       tc.version,
		Username:      tc.username,
		Password:      tc.password,
		KeepAliveSecs: 30,
		Will: mqtt.MqttWill{
			Topic:    "conf/0/status",
			Payload:  []byte("offline"),
			QoS:      tc.willQoS,
			Retained: tc.retained,
		},
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	got := awaitConnect(t, ctx, connects, "connect")

	assertWillCap(t, tc, got)

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "will connect script")
}

// assertWillCap checks one captured CONNECT against its case:
// flags byte exact, will topic/body placement after the client id
// (and after the empty v5 will property section), credentials
// after the will payload, and no trailing bytes.
func assertWillCap(t *testing.T, tc willCase, got connectCap) {
	t.Helper()

	assertWillHead(t, tc, got)
	assertWillSections(t, tc, got)
}

// assertWillHead checks the fixed header, protocol fields, flags,
// and keepalive of one captured CONNECT.
func assertWillHead(t *testing.T, tc willCase, got connectCap) {
	t.Helper()

	if got.header != 0x10 {
		t.Fatalf("fixed header = %#02x, want 0x10 (CONNECT flags 0000)", got.header)
	}

	if got.proto != "MQTT" {
		t.Fatalf("protocol name = %q, want MQTT", got.proto)
	}

	if got.level != tc.wantLevel {
		t.Fatalf("protocol level = %#02x, want %#02x", got.level, tc.wantLevel)
	}

	if got.flags != tc.wantFlags {
		t.Fatalf("connect flags = %#02x, want %#02x", got.flags, tc.wantFlags)
	}

	if got.flags&0x01 != 0 {
		t.Fatalf("connect flags = %#02x, reserved bit 0 must be zero", got.flags)
	}

	if !got.cleanStart {
		t.Fatalf("clean start bit clear, want set ([PIN] concord always clean-starts)")
	}

	if got.keepAlive != 30 {
		t.Fatalf("keepalive = %d, want 30", got.keepAlive)
	}

	if got.clientID != tc.wantClient {
		t.Fatalf("client id = %q, want %q", got.clientID, tc.wantClient)
	}
}

// assertWillSections checks will flags, will topic and payload
// placement, the empty v5 property sections, and credentials.
func assertWillSections(t *testing.T, tc willCase, got connectCap) {
	t.Helper()

	if !got.willSet || got.willQoS != tc.willQoS || got.willRetain != tc.retained {
		t.Fatalf("will flags set=%v qos=%d retained=%v, want true/%d/%v",
			got.willSet, got.willQoS, got.willRetain, tc.willQoS, tc.retained)
	}

	if got.willTopic != "conf/0/status" {
		t.Fatalf("will topic = %q, want conf/0/status", got.willTopic)
	}

	if string(got.willBody) != "offline" {
		t.Fatalf("will payload = %q, want offline", string(got.willBody))
	}

	if tc.version == mqtt.Version5 {
		if len(got.propsField) != 0 {
			t.Fatalf("v5 connect properties = %v, want empty", got.propsField)
		}

		if len(got.willProps) != 0 {
			t.Fatalf("v5 will properties = %v, want empty", got.willProps)
		}
	}

	assertWillCredentials(t, tc, got)
}

// assertWillCredentials checks the username and password tail and
// that no trailing CONNECT bytes remain.
func assertWillCredentials(t *testing.T, tc willCase, got connectCap) {
	t.Helper()

	wantUser := tc.username != ""
	if got.hasUser != wantUser || got.username != tc.username {
		t.Fatalf("username = %q has=%v, want %q has=%v", got.username, got.hasUser, tc.username, wantUser)
	}

	wantPass := tc.password != ""
	if got.hasPass != wantPass || string(got.password) != tc.password {
		t.Fatalf("password flag/payload mismatch, want has=%v payload %q", wantPass, tc.password)
	}

	if len(got.trailing) != 0 {
		t.Fatalf("connect trailing bytes = %v, want none (sections misaligned)", got.trailing)
	}
}

// scriptCaptureConnect captures one CONNECT then holds the session
// until DISCONNECT.
func scriptCaptureConnect(rb *broker, version mqtt.Version, connects chan<- connectCap) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	if err := captureConnect(bc, version, connects); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}

// TestWillDelayAbsent pins the v5 will property section shape: it
// is a bare zero length, so no Will Delay Interval (0x18) is sent.
//
// [PIN] concord never sets a will delay: the section between the
// client id and the will topic is exactly one zero byte. Spec:
// MQTT-5 section 3.1.3 Will Properties (Will Delay Interval is
// property 0x18 and is optional).
func TestWillDelayAbsent(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	connects := make(chan connectCap, 1)
	done := make(chan error, 1)

	go func() {
		done <- scriptCaptureConnect(rb, mqtt.Version5, connects)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "will-no-delay",
		Version:       mqtt.Version5,
		KeepAliveSecs: 30,
		Will: mqtt.MqttWill{
			Topic:    "conf/0/status",
			Payload:  []byte("bye"),
			QoS:      1,
			Retained: false,
		},
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	got := awaitConnect(t, ctx, connects, "connect")

	if len(got.willProps) != 0 {
		t.Fatalf("will properties = %v, want empty section (no 0x18 Will Delay)", got.willProps)
	}

	for _, b := range got.willProps {
		if b == 0x18 {
			t.Fatalf("will properties carry 0x18 Will Delay, want absent")
		}
	}

	if got.willTopic != "conf/0/status" || string(got.willBody) != "bye" {
		t.Fatalf("will = %q %q, want conf/0/status bye", got.willTopic, string(got.willBody))
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "will delay script")
}

// TestPasswordWithoutUsernameRejected pins pre-wire rejection of a
// password with no username: Dial fails and the broker never sees
// a CONNECT.
//
// SPEC: MQTT-3.1.2-22 (MQTT 5 section 3.1.2.2; 3.1.1 section
// 3.1.2.6): if the User Name Flag is 0, the Password Flag MUST be
// 0. Concord enforces it client side at config validation.
func TestPasswordWithoutUsernameRejected(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	cleanDone := make(chan bool, 1)

	go func() {
		cleanDone <- scriptExpectNoConnect(rb)
	}()

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "willauth-nopass",
		Version:       mqtt.Version5,
		Password:      "secret",
		KeepAliveSecs: 30,
	}

	ctx := testCtx(t)

	_, err := mqtt.Dial(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "password without username") {
		t.Fatalf("dial err = %v, want password without username rejection", err)
	}

	select {
	case clean := <-cleanDone:
		if !clean {
			t.Fatalf("broker saw a CONNECT for the rejected config, want none")
		}
	case <-ctx.Done():
		t.Fatalf("no connect watch never finished: %v", ctx.Err())
	}
}

// scriptExpectNoConnect reports true when no connection arrives
// within a short window.
func scriptExpectNoConnect(rb *broker) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()

	_, err := rb.acceptOne(ctx)

	return err != nil
}

// TestWrongDirectionPacketsIgnored pins client behavior when the
// broker sends client-to-server packet types mid-session: the
// session keeps working and nothing is counted as dropped.
//
// [PIN] concord dispatches only broker-to-client types and ignores
// AUTH (beyond the dedicated auth path), SUBSCRIBE, and CONNECT
// without disturbing the session or the drop counter. Spec
// background: MQTT-5 section 2.1 packet types are direction bound
// (CONNECT and SUBSCRIBE are Client to Server only, AUTH is handled
// per section 3.15).
func TestWrongDirectionPacketsIgnored(t *testing.T) {
	t.Parallel()

	rb := newBroker(t, mqtt.Version5)
	done := make(chan error, 1)

	go func() {
		done <- scriptWrongDirection(rb)
	}()

	ctx := testCtx(t)

	cfg := mqtt.MqttConfig{
		BrokerURL:     rb.addr(),
		ClientID:      "willauth-wrongdir",
		Version:       mqtt.Version5,
		KeepAliveSecs: 30,
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	var session sessionConn = conn

	msg, err := session.Receive(ctx)
	if err != nil {
		t.Fatalf("receive after wrong direction packets: %v", err)
	}

	if string(msg.Payload) != "alive" {
		t.Fatalf("payload = %q, want alive", string(msg.Payload))
	}

	if msg.Topic != "conf/rt/chatter" {
		t.Fatalf("topic = %q, want conf/rt/chatter", msg.Topic)
	}

	if dropped := session.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 for ignored wrong direction packets", dropped)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	awaitScript(t, ctx, done, "wrong direction script")
}

// scriptWrongDirection sends AUTH, SUBSCRIBE, and CONNECT packets
// from the broker side, then one valid PUBLISH, and otherwise
// discards client packets until DISCONNECT.
func scriptWrongDirection(rb *broker) error {
	bc, err := rb.acceptOne(context.Background())
	if err != nil {
		return err
	}

	connects := make(chan connectCap, 1)

	if err := captureConnect(bc, mqtt.Version5, connects); err != nil {
		return err
	}

	// AUTH: reason 0x00 plus empty properties.
	if err := bc.writeFrame(packetBytes(typeAuth, 0, []byte{0x00, 0x00})); err != nil {
		return err
	}

	// SUBSCRIBE from the broker: id 1, empty props, filter, options.
	subBody := []byte{0x00, 0x01, 0x00}
	subBody = append(subBody, lpString("evil/#")...)
	subBody = append(subBody, 0x00)

	if err := bc.writeFrame(packetBytes(typeSubscribe, 0x02, subBody)); err != nil {
		return err
	}

	// CONNECT from the broker: minimal v5 shape, never parsed.
	connBody := lpString("MQTT")
	connBody = append(connBody, 0x05, 0x02, 0x00, 0x1E, 0x00)
	connBody = append(connBody, lpString("evil-client")...)

	if err := bc.writeFrame(packetBytes(typeConnect, 0, connBody)); err != nil {
		return err
	}

	if err := bc.writeFrame(publishBytes(mqtt.Version5, "conf/rt/chatter", []byte("alive"))); err != nil {
		return err
	}

	bc.discardUntilEnd()

	return nil
}
