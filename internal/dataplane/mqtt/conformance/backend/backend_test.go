// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package backend_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// newJoinedBackend dials the scripted broker, wraps the session in
// a Backend, and joins discovery (which subscribes the live
// filters before any announce or publish).
func newJoinedBackend(t *testing.T, brokerAddr, clientID string) *mqtt.Backend {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := mqtt.MqttConfig{
		BrokerURL:   brokerAddr,
		ClientID:    clientID,
		TopicPrefix: "concord",
		DomainID:    0,
	}

	conn, err := mqtt.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("dial %s: %v", clientID, err)
	}

	backend, err := mqtt.NewWithConn(cfg, conn)
	if err != nil {
		if cerr := conn.Close(); cerr != nil {
			t.Logf("conn %s close after backend failure: %v", clientID, cerr)
		}

		t.Fatalf("new backend %s: %v", clientID, err)
	}

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: clientID, DomainID: 0})
	if err != nil {
		if cerr := backend.Close(); cerr != nil {
			t.Logf("backend %s close after join failure: %v", clientID, cerr)
		}

		t.Fatalf("join %s: %v", clientID, err)
	}

	t.Cleanup(func() {
		if cerr := backend.Close(); cerr != nil {
			t.Logf("backend %s close: %v", clientID, cerr)
		}
	})

	return backend
}

// awaitBrokerPublish fails the test unless one publish arrives.
func awaitBrokerPublish(t *testing.T, ctx context.Context, rb *broker, what string) publishInfo {
	t.Helper()

	select {
	case pub := <-rb.pubs:
		return pub
	case <-ctx.Done():
		t.Fatalf("broker saw no %s: %v", what, ctx.Err())

		return publishInfo{}
	}
}

// goldenTopicCase is one byte-exact topic-map expectation.
type goldenTopicCase struct {
	// rosTopic is the ROS name to encode.
	rosTopic string
	// domain is the DDS domain level.
	domain uint32
	// kind is the data kind level.
	kind mqtt.Kind
	// wire is the byte-exact MQTT topic.
	wire string
}

// TestTopicMapGolden pins the Concord topic map byte-exactly
// through the exported API: rt/rq/rr data topics, the sdp discovery
// topics, the default and hierarchical prefixes, the root ROS
// topic, decode roundtrips, and wildcard rejection.
//
// CUSTOM Concord mapping (non-spec) [PIN].
func TestTopicMapGolden(t *testing.T) {
	t.Parallel()

	cases := []goldenTopicCase{
		{rosTopic: "/chatter", domain: 0, kind: mqtt.KindData, wire: "concord/0/rt/chatter"},
		{rosTopic: "/a/b", domain: 42, kind: mqtt.KindRequest, wire: "concord/42/rq/a/b"},
		{rosTopic: "/", domain: 7, kind: mqtt.KindReply, wire: "concord/7/rr"},
		{rosTopic: "/cam/image", domain: 101, kind: mqtt.KindData, wire: "concord/101/rt/cam/image"},
	}

	for _, tc := range cases {
		assertTopicGolden(t, tc)
	}

	// Empty prefix means the concord default root.
	wire, err := mqtt.EncodeTopic("", 3, mqtt.KindData, "/chatter")
	if err != nil {
		t.Fatalf("encode default prefix: %v", err)
	}

	if wire != "concord/3/rt/chatter" {
		t.Fatalf("encode default prefix = %q, want concord/3/rt/chatter", wire)
	}

	// Hierarchical prefixes keep their inner slashes.
	wire, err = mqtt.EncodeTopic("fleet/robots", 9, mqtt.KindRequest, "/add_two_ints")
	if err != nil {
		t.Fatalf("encode hierarchical prefix: %v", err)
	}

	if wire != "fleet/robots/9/rq/add_two_ints" {
		t.Fatalf("encode hierarchical = %q, want fleet/robots/9/rq/add_two_ints", wire)
	}

	assertDiscoveryGolden(t)
	assertWildcardPublishRejected(t)
}

// assertTopicGolden checks one encode plus decode roundtrip.
func assertTopicGolden(t *testing.T, tc goldenTopicCase) {
	t.Helper()

	wire, err := mqtt.EncodeTopic("concord", tc.domain, tc.kind, tc.rosTopic)
	if err != nil {
		t.Fatalf("encode %s: %v", tc.rosTopic, err)
	}

	if wire != tc.wire {
		t.Fatalf("encode %s kind %s = %q, want %q", tc.rosTopic, string(tc.kind), wire, tc.wire)
	}

	domain, kind, rosTopic, err := mqtt.DecodeTopic("concord", wire)
	if err != nil {
		t.Fatalf("decode %q: %v", wire, err)
	}

	if domain != tc.domain || kind != tc.kind || rosTopic != tc.rosTopic {
		t.Fatalf("decode %q = %d %q %q, want %d %q %q", wire, domain, string(kind), rosTopic, tc.domain, string(tc.kind), tc.rosTopic)
	}
}

// assertDiscoveryGolden pins the sdp discovery topic shape and its
// decode roundtrip, including the root-topic form with no trailing
// stripped level.
func assertDiscoveryGolden(t *testing.T) {
	t.Helper()

	wire, err := mqtt.EncodeDiscoveryTopic("concord", 0, "alice", mqtt.KindData, "/chatter")
	if err != nil {
		t.Fatalf("encode discovery: %v", err)
	}

	if wire != "concord/0/sdp/alice/rt/chatter" {
		t.Fatalf("encode discovery = %q, want concord/0/sdp/alice/rt/chatter", wire)
	}

	domain, participant, kind, rosTopic, err := mqtt.DecodeDiscoveryTopic("concord", wire)
	if err != nil {
		t.Fatalf("decode discovery %q: %v", wire, err)
	}

	if domain != 0 || participant != "alice" || kind != mqtt.KindData || rosTopic != "/chatter" {
		t.Fatalf("decode discovery = %d %q %q %q, want 0 alice rt /chatter", domain, participant, string(kind), rosTopic)
	}

	assertDiscoveryRootGolden(t)
}

// assertDiscoveryRootGolden pins the root-topic discovery form
// (no trailing stripped level) and the discovery-only sdp leg.
func assertDiscoveryRootGolden(t *testing.T) {
	t.Helper()

	rootWire, err := mqtt.EncodeDiscoveryTopic("concord", 3, "bob-1", mqtt.KindReply, "/")
	if err != nil {
		t.Fatalf("encode discovery root: %v", err)
	}

	if rootWire != "concord/3/sdp/bob-1/rr" {
		t.Fatalf("encode discovery root = %q, want concord/3/sdp/bob-1/rr", rootWire)
	}

	_, _, _, rootROS, err := mqtt.DecodeDiscoveryTopic("concord", rootWire)
	if err != nil {
		t.Fatalf("decode discovery root %q: %v", rootWire, err)
	}

	if rootROS != "/" {
		t.Fatalf("decode discovery root ros = %q, want /", rootROS)
	}

	// The sdp leg is discovery-only: EncodeTopic refuses it,
	// because data kinds are rt/rq/rr by construction.
	if _, err := mqtt.EncodeTopic("concord", 0, mqtt.KindDiscovery, "/chatter"); err == nil {
		t.Fatalf("encode data topic with discovery kind succeeded, want rejection")
	}
}

// assertWildcardPublishRejected pins wildcard rejection on the
// publish-side encode (already unit-covered; pinned here black-box
// through the exported API per the conformance brief).
func assertWildcardPublishRejected(t *testing.T) {
	t.Helper()

	for _, rosTopic := range []string{"/a+b", "/a#b", "/a b"} {
		if _, err := mqtt.EncodeTopic("concord", 0, mqtt.KindData, rosTopic); err == nil {
			t.Fatalf("encode wildcard %q succeeded, want rejection", rosTopic)
		}
	}

	for _, wire := range []string{"concord/0/rt/a+b", "concord/0/rt/a#b"} {
		if _, _, _, err := mqtt.DecodeTopic("concord", wire); err == nil {
			t.Fatalf("decode wildcard %q succeeded, want rejection", wire)
		}
	}
}

// TestEnvelopeGolden pins the Concord envelope framing on the
// wire: a Backend publish captured at the broker carries exactly
// 4-byte big-endian type-name length, the type name, then the raw
// payload, with the type hash in user properties.
//
// CUSTOM Concord mapping (non-spec) [PIN].
func TestEnvelopeGolden(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	backend := newJoinedBackend(t, rb.addr(), "conf-envelope")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := backend.PublishBytes(ctx, dataplane.OutgoingMessage{
		TopicName: "/chatter",
		TypeName:  "a__msg__B",
		Payload:   []byte("hi"),
		TypeHash:  "RIHS01_golden",
	})
	if err != nil {
		t.Fatalf("publish envelope: %v", err)
	}

	pub := awaitBrokerPublish(t, ctx, rb, "envelope publish")

	want := []byte{
		0x00, 0x00, 0x00, 0x09, // 4-byte BE length of "a__msg__B"
		'a', '_', '_', 'm', 's', 'g', '_', '_', 'B',
		'h', 'i',
	}

	if !bytes.Equal(pub.payload, want) {
		t.Fatalf("envelope payload = % x, want % x", pub.payload, want)
	}

	if pub.topic != "concord/0/rt/chatter" {
		t.Fatalf("envelope topic = %q, want concord/0/rt/chatter", pub.topic)
	}

	if !bytes.Contains(pub.propsRaw, []byte("RIHS01_golden")) {
		t.Fatalf("envelope properties = % x, want the type hash carried", pub.propsRaw)
	}

	// Empty payload: the envelope is header plus type name only.
	err = backend.PublishBytes(ctx, dataplane.OutgoingMessage{TopicName: "/chatter", TypeName: "x"})
	if err != nil {
		t.Fatalf("publish empty envelope: %v", err)
	}

	pub = awaitBrokerPublish(t, ctx, rb, "empty envelope publish")

	wantEmpty := []byte{0x00, 0x00, 0x00, 0x01, 'x'}

	if !bytes.Equal(pub.payload, wantEmpty) {
		t.Fatalf("empty envelope payload = % x, want % x", pub.payload, wantEmpty)
	}
}

// pollHasEndpoint fails unless backend reports a live endpoint
// for rosTopic before ctx ends (the discovery pump is async).
func pollHasEndpoint(t *testing.T, ctx context.Context, backend *mqtt.Backend, rosTopic string) {
	t.Helper()

	for !backend.HasRemoteEndpoint(rosTopic) {
		select {
		case <-ctx.Done():
			t.Fatalf("backend never discovered %s: %v", rosTopic, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// pollRetainedCount fails unless the broker retained store holds
// want topics before ctx ends (announce returns after the socket
// write, before the broker handler stores the record).
func pollRetainedCount(t *testing.T, ctx context.Context, rb *broker, want int) {
	t.Helper()

	for rb.retainedCount() != want {
		select {
		case <-ctx.Done():
			t.Fatalf("broker retained topics = %d, want %d: %v", rb.retainedCount(), want, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestDiscoveryLateJoinerBlackBox pins retained discovery without
// a live broker: backend A announces once, backend B joins later,
// subscribes, and learns the endpoint from the broker retained
// store alone (no re-announce).
//
// CUSTOM Concord mapping (non-spec) [PIN]. The live gate covers
// the same flow against mosquitto; this pins it docker-free.
func TestDiscoveryLateJoinerBlackBox(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	first := newJoinedBackend(t, rb.addr(), "conf-disc-a")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := first.AnnounceEndpoint(ctx, "alice", mqtt.KindData, "/chatter", "std_msgs__msg__String", "RIHS01_disc")
	if err != nil {
		t.Fatalf("announce: %v", err)
	}

	pollRetainedCount(t, ctx, rb, 1)

	second := newJoinedBackend(t, rb.addr(), "conf-disc-b")

	pollHasEndpoint(t, ctx, second, "/chatter")

	if second.DiscoveryGeneration() == 0 {
		t.Fatalf("late joiner discovery generation = 0, want the retained record installed")
	}

	if got := rb.retainedCount(); got != 1 {
		t.Fatalf("broker retained topics after late join = %d, want still 1 (no re-announce)", got)
	}
}

// TestServiceLegsIsolated pins the rq/rr split through two
// Backends over the forwarding broker: the server's request-leg
// take returns only the request, and the client's reply-leg take
// returns only the reply even though the request reached its
// inbox first.
//
// CUSTOM Concord mapping (non-spec) [PIN].
func TestServiceLegsIsolated(t *testing.T) {
	t.Parallel()

	rb := newBroker(t)
	client := newJoinedBackend(t, rb.addr(), "conf-svc-client")
	server := newJoinedBackend(t, rb.addr(), "conf-svc-server")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := client.PublishService(ctx, "/add_two_ints", "example__srv__AddTwoInts", mqtt.ServiceRoleClient, []byte("request-bytes"), "")
	if err != nil {
		t.Fatalf("publish request: %v", err)
	}

	req, err := server.TakeService(ctx, mqtt.ServiceRoleServer)
	if err != nil {
		t.Fatalf("take request: %v", err)
	}

	if !req.IsRequest || req.Service != "/add_two_ints" || string(req.Payload) != "request-bytes" {
		t.Fatalf("server take = %+v, want the request leg sample", req)
	}

	err = server.PublishService(ctx, "/add_two_ints", "example__srv__AddTwoInts", mqtt.ServiceRoleServer, []byte("reply-bytes"), "")
	if err != nil {
		t.Fatalf("publish reply: %v", err)
	}

	reply, err := client.TakeService(ctx, mqtt.ServiceRoleClient)
	if err != nil {
		t.Fatalf("take reply: %v", err)
	}

	if reply.IsRequest || reply.Service != "/add_two_ints" || string(reply.Payload) != "reply-bytes" {
		t.Fatalf("client take = %+v, want the reply leg sample (request must not appear here)", reply)
	}
}

// actionCase is one golden action-name expectation.
type actionCase struct {
	// name labels the exchange in failure messages.
	name string
	// got is the constructed ROS name.
	got string
	// want is the byte-exact expected ROS name.
	want string
}

// assertActionTokens pins the exported action token constants.
func assertActionTokens(t *testing.T) {
	t.Helper()

	if mqtt.ActionToken != "_action" || mqtt.ActionSendGoal != "send_goal" || mqtt.ActionCancelGoal != "cancel_goal" ||
		mqtt.ActionGetResult != "get_result" || mqtt.ActionFeedback != "feedback" || mqtt.ActionStatus != "status" {
		t.Fatalf("action tokens = %q %q %q %q %q %q, want _action send_goal cancel_goal get_result feedback status",
			mqtt.ActionToken, mqtt.ActionSendGoal, mqtt.ActionCancelGoal, mqtt.ActionGetResult, mqtt.ActionFeedback, mqtt.ActionStatus)
	}
}

// buildActionCases constructs every golden action name and
// returns the cases plus the three names the leg pins reuse.
func buildActionCases(t *testing.T) ([]actionCase, string, string, string) {
	t.Helper()

	sendGoal, err := mqtt.SendGoalServiceName("/navigate")
	if err != nil {
		t.Fatalf("send goal name: %v", err)
	}

	cancelGoal, err := mqtt.CancelGoalServiceName("/navigate")
	if err != nil {
		t.Fatalf("cancel goal name: %v", err)
	}

	getResult, err := mqtt.GetResultServiceName("/robot/navigate")
	if err != nil {
		t.Fatalf("get result name: %v", err)
	}

	feedback, err := mqtt.FeedbackTopicName("/navigate")
	if err != nil {
		t.Fatalf("feedback name: %v", err)
	}

	status, err := mqtt.StatusTopicName("/navigate")
	if err != nil {
		t.Fatalf("status name: %v", err)
	}

	cases := []actionCase{
		{name: "send_goal", got: sendGoal, want: "/navigate/_action/send_goal"},
		{name: "cancel_goal", got: cancelGoal, want: "/navigate/_action/cancel_goal"},
		{name: "nested get_result", got: getResult, want: "/robot/navigate/_action/get_result"},
		{name: "feedback", got: feedback, want: "/navigate/_action/feedback"},
		{name: "status", got: status, want: "/navigate/_action/status"},
	}

	return cases, sendGoal, feedback, status
}

// TestActionNamesGolden pins the ROS action exchange names
// byte-exactly, the exported token constants, and the legs those
// names ride when encoded as topics.
//
// CUSTOM Concord mapping (non-spec) [PIN].
func TestActionNamesGolden(t *testing.T) {
	t.Parallel()

	assertActionTokens(t)

	cases, sendGoal, feedback, status := buildActionCases(t)

	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	// Service exchanges ride rq/rr; feedback and status ride rt.
	assertActionLegs(t, sendGoal, feedback, status)
}

// assertActionLegs pins the wire topics the action names encode to.
func assertActionLegs(t *testing.T, sendGoal, feedback, status string) {
	t.Helper()

	reqWire, err := mqtt.EncodeTopic("concord", 0, mqtt.KindRequest, sendGoal)
	if err != nil {
		t.Fatalf("encode send_goal topic: %v", err)
	}

	if reqWire != "concord/0/rq/navigate/_action/send_goal" {
		t.Fatalf("send_goal wire = %q, want concord/0/rq/navigate/_action/send_goal", reqWire)
	}

	feedbackWire, err := mqtt.EncodeTopic("concord", 0, mqtt.KindData, feedback)
	if err != nil {
		t.Fatalf("encode feedback topic: %v", err)
	}

	if feedbackWire != "concord/0/rt/navigate/_action/feedback" {
		t.Fatalf("feedback wire = %q, want concord/0/rt/navigate/_action/feedback", feedbackWire)
	}

	statusWire, err := mqtt.EncodeTopic("concord", 0, mqtt.KindData, status)
	if err != nil {
		t.Fatalf("encode status topic: %v", err)
	}

	if statusWire != "concord/0/rt/navigate/_action/status" {
		t.Fatalf("status wire = %q, want concord/0/rt/navigate/_action/status", statusWire)
	}

	// Malformed action bases fail loudly at name construction.
	if _, err := mqtt.SendGoalServiceName("navigate"); err == nil {
		t.Fatalf("send goal without leading slash succeeded, want rejection")
	}

	if _, err := mqtt.SendGoalServiceName("/"); err == nil {
		t.Fatalf("send goal root name succeeded, want rejection")
	}
}
