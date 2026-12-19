// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/dds/security/tokens"
)

// attackerDH returns one attacker ECDHE public key.
func attackerDH(t *testing.T) []byte {
	t.Helper()

	authE, err := NewAuthenticator(KAgreeP256)
	if err != nil {
		t.Fatalf("attacker authenticator: %v", err)
	}

	pub, err := authE.PublicKey()
	if err != nil {
		t.Fatalf("attacker public: %v", err)
	}

	return pub
}

// victimMaterial snapshots the victim manager identity triple.
func victimMaterial(t *testing.T, manager *Manager) ([]byte, []byte, []byte) {
	t.Helper()

	certDER, permDoc, pdata, have := manager.identitySnapshot()
	if !have {
		t.Fatalf("victim identity missing")
	}

	return certDER, permDoc, pdata
}

// TestHandleRequestSpoofNoPin pins fixation resistance: a request
// carrying the victim certificate bytes with attacker DH1 but a
// participant-data prefix that does not bind to that certificate
// fails identity verification and leaves no session residue, so the
// legitimate victim handshake still completes afterward.
func TestHandleRequestSpoofNoPin(t *testing.T) {
	t.Parallel()

	managerA, managerB := signedLoopbackManagers(t)
	now := time.Now()

	victimCert, victimPerm, _ := victimMaterial(t, managerA)

	_, attackerCertDER := testIdentity(t, "fixation-attacker")

	attackerCert, err := ParseCertificatePEM(attackerCertDER)
	if err != nil {
		t.Fatalf("parse attacker cert: %v", err)
	}

	attackerPrefix, err := AdjustedGUIDPrefix(attackerCert)
	if err != nil {
		t.Fatalf("attacker prefix: %v", err)
	}

	challenge, err := NewChallenge()
	if err != nil {
		t.Fatalf("spoof challenge: %v", err)
	}

	spoof := tokens.HandshakeRequestToken{
		Challenge1:      challenge,
		DH1:             attackerDH(t),
		KeyAgreeAlgo:    tokens.KAgreeECDH,
		SignAlgo:        tokens.DSignAlgoECDSA,
		IdentityCert:    append([]byte(nil), victimCert...),
		Permissions:     append([]byte(nil), victimPerm...),
		ParticipantData: tokens.EncodeParticipantData(attackerPrefix),
	}

	if _, _, err := managerB.HandleRequest("participant-A", spoof, 9001, now); err == nil {
		t.Fatalf("spoofed request must fail verification")
	}

	if managerB.Authenticated("participant-A") {
		t.Fatalf("spoofed request must not authenticate")
	}

	managerB.mu.Lock()
	_, pinned := managerB.sessions["participant-A"]
	managerB.mu.Unlock()

	if pinned {
		t.Fatalf("spoofed request pinned a session residue")
	}

	if _, err := managerB.PeerCertificate("participant-A"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("spoofed request left a peer certificate, got %v", err)
	}

	// The legitimate peer handshake still completes from scratch.
	reqID, replyID, final := signedLoopbackRequest(t, managerA, managerB, now)
	signedLoopbackFinal(t, managerA, managerB, reqID+replyID+1, final)

	if !managerA.Authenticated("participant-B") || !managerB.Authenticated("participant-A") {
		t.Fatalf("legitimate handshake after spoof must authenticate")
	}
}

// TestHandleRequestValidSpoofReplacedByLegit pins liveness after a
// valid-looking spoof: a request with the victim certificate and its
// public participant data but attacker DH1 pins RepSent (the request
// carries no signature to refuse it yet), and the legitimate fresh
// request under the same certificate replaces the pending handshake
// and completes.
func TestHandleRequestValidSpoofReplacedByLegit(t *testing.T) {
	t.Parallel()

	managerA, managerB := signedLoopbackManagers(t)
	now := time.Now()

	victimCert, victimPerm, victimPData := victimMaterial(t, managerA)

	challenge, err := NewChallenge()
	if err != nil {
		t.Fatalf("spoof challenge: %v", err)
	}

	spoof := tokens.HandshakeRequestToken{
		Challenge1:      challenge,
		DH1:             attackerDH(t),
		KeyAgreeAlgo:    tokens.KAgreeECDH,
		SignAlgo:        tokens.DSignAlgoECDSA,
		IdentityCert:    append([]byte(nil), victimCert...),
		Permissions:     append([]byte(nil), victimPerm...),
		ParticipantData: append([]byte(nil), victimPData...),
	}

	if _, _, err := managerB.HandleRequest("participant-A", spoof, 9101, now); err != nil {
		t.Fatalf("valid-cert spoof request must pin pending, got %v", err)
	}

	if managerB.Authenticated("participant-A") {
		t.Fatalf("pending spoof must not authenticate before final proof")
	}

	// Legitimate fresh request under the same certificate replaces the
	// pending spoof handshake and completes end to end.
	req, reqID, err := managerA.StartInitiator("participant-B", now)
	if err != nil {
		t.Fatalf("legit start: %v", err)
	}

	reply, replyID, err := managerB.HandleRequest("participant-A", roundTripRequest(t, req), reqID, now)
	if err != nil {
		t.Fatalf("legit request must replace pending spoof, got %v", err)
	}

	final, _, err := managerA.HandleReply("participant-B", roundTripReply(t, reply), replyID, now)
	if err != nil {
		t.Fatalf("legit reply: %v", err)
	}

	signedLoopbackFinal(t, managerA, managerB, 9901, final)

	if !managerA.Authenticated("participant-B") || !managerB.Authenticated("participant-A") {
		t.Fatalf("replaced handshake must authenticate both sides")
	}
}

// TestStartInitiatorInProgressGuard pins simultaneous-open protection:
// StartInitiator against a ReqSent or RepSent session refuses with
// ErrHandshakeInProgress and never clobbers the live session, so the
// in-flight reply DH2 still completes through the final.
func TestStartInitiatorInProgressGuard(t *testing.T) {
	t.Parallel()

	managerA, managerB := signedLoopbackManagers(t)
	now := time.Now()

	req, reqID, err := managerA.StartInitiator("participant-B", now)
	if err != nil {
		t.Fatalf("start A: %v", err)
	}

	if _, _, err := managerA.StartInitiator("participant-B", now); !errors.Is(err, ErrHandshakeInProgress) {
		t.Fatalf("second start in ReqSent must refuse in-progress, got %v", err)
	}

	reply, replyID, err := managerB.HandleRequest("participant-A", roundTripRequest(t, req), reqID, now)
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	if _, _, err := managerB.StartInitiator("participant-A", now); !errors.Is(err, ErrHandshakeInProgress) {
		t.Fatalf("start in RepSent must refuse in-progress, got %v", err)
	}

	final, _, err := managerA.HandleReply("participant-B", roundTripReply(t, reply), replyID, now)
	if err != nil {
		t.Fatalf("reply after refused clobber: %v", err)
	}

	signedLoopbackFinal(t, managerA, managerB, 9902, final)

	if !managerA.Authenticated("participant-B") || !managerB.Authenticated("participant-A") {
		t.Fatalf("guarded handshake must still authenticate both sides")
	}
}

// TestBadReplyRetryCompletes pins recovery after a forged reply: the
// tampered signature fails the initiator session, a fresh
// StartInitiator discards the failed state, the replier accepts the
// retry under the same pinned certificate, and the handshake
// completes.
func TestBadReplyRetryCompletes(t *testing.T) {
	t.Parallel()

	managerA, managerB := signedLoopbackManagers(t)
	now := time.Now()

	req, reqID, err := managerA.StartInitiator("participant-B", now)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	reply, replyID, err := managerB.HandleRequest("participant-A", roundTripRequest(t, req), reqID, now)
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	bad := reply
	bad.Signature = bytes.Repeat([]byte{0xde}, 64)

	if _, _, err := managerA.HandleReply("participant-B", bad, replyID, now); err == nil {
		t.Fatalf("tampered reply must fail")
	}

	if managerA.Authenticated("participant-B") {
		t.Fatalf("bad reply must not authenticate")
	}

	req2, reqID2, err := managerA.StartInitiator("participant-B", now)
	if err != nil {
		t.Fatalf("retry start after failed reply must reset and proceed, got %v", err)
	}

	reply2, replyID2, err := managerB.HandleRequest("participant-A", roundTripRequest(t, req2), reqID2, now)
	if err != nil {
		t.Fatalf("replier must accept retry under same certificate, got %v", err)
	}

	final, _, err := managerA.HandleReply("participant-B", roundTripReply(t, reply2), replyID2, now)
	if err != nil {
		t.Fatalf("retry reply: %v", err)
	}

	signedLoopbackFinal(t, managerA, managerB, 9903, final)

	if !managerA.Authenticated("participant-B") || !managerB.Authenticated("participant-A") {
		t.Fatalf("retried handshake must authenticate both sides")
	}
}

// TestResetSessionClears pins ResetSession dropping authentication
// and permitting an immediate fresh start.
func TestResetSessionClears(t *testing.T) {
	t.Parallel()

	managerA, managerB := signedLoopbackManagers(t)
	now := time.Now()

	_, _, _ = signedLoopbackRequest(t, managerA, managerB, now)

	if !managerA.Authenticated("participant-B") {
		t.Fatalf("precondition: initiator must be authenticated after reply")
	}

	managerA.ResetSession("participant-B")

	if managerA.Authenticated("participant-B") {
		t.Fatalf("reset must drop authentication")
	}

	if _, err := managerA.PeerCertificate("participant-B"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("reset must drop the peer certificate, got %v", err)
	}

	// Idempotent on unknown remotes.
	managerA.ResetSession("participant-B")
	managerA.ResetSession("never-seen")

	if _, _, err := managerA.StartInitiator("participant-B", now); err != nil {
		t.Fatalf("start after reset must proceed, got %v", err)
	}
}

// adjustedHex renders the adjusted GUID prefix hex for one DER cert.
func adjustedHex(t *testing.T, certDER []byte) string {
	t.Helper()

	cert, err := ParseCertificatePEM(certDER)
	if err != nil {
		t.Fatalf("parse cert for GUID hex: %v", err)
	}

	prefix, err := AdjustedGUIDPrefix(cert)
	if err != nil {
		t.Fatalf("adjusted prefix: %v", err)
	}

	return hex.EncodeToString(prefix[:])
}

// completeGUIDHandshake drives one legitimate GUID-keyed handshake
// between initiator and replier and asserts both sides authenticate.
func completeGUIDHandshake(t *testing.T, initiator, replier *Manager, initiatorHex, replierHex string, finalID uint64, now time.Time) {
	t.Helper()

	req, reqID, err := initiator.StartInitiator(replierHex, now)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	reply, replyID, err := replier.HandleRequest(initiatorHex, roundTripRequest(t, req), reqID, now)
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	final, _, err := initiator.HandleReply(replierHex, roundTripReply(t, reply), replyID, now)
	if err != nil {
		t.Fatalf("reply: %v", err)
	}

	err = replier.HandleFinal(initiatorHex, final, finalID)
	if err != nil {
		t.Fatalf("final: %v", err)
	}

	if !initiator.Authenticated(replierHex) || !replier.Authenticated(initiatorHex) {
		t.Fatalf("GUID handshake must authenticate both sides")
	}
}

// guidAttackerManager builds one CA-chained attacker manager for cn.
func guidAttackerManager(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, pool *x509.CertPool, cn string, serial int64) *Manager {
	t.Helper()

	authE, err := NewAuthenticator(KAgreeP256)
	if err != nil {
		t.Fatalf("auth E: %v", err)
	}

	managerE, err := NewManager("E", authE)
	if err != nil {
		t.Fatalf("manager E: %v", err)
	}

	managerE.SetTrustPool(pool)

	attackerCert, attackerKey := gapsLeaf(t, ca, caKey, cn, serial)

	keyDER, err := x509.MarshalECPrivateKey(attackerKey)
	if err != nil {
		t.Fatalf("marshal attacker key: %v", err)
	}

	err = managerE.SetIdentityMaterial(attackerCert, []byte("perms-attacker"), gapsPData(t, attackerCert), keyDER)
	if err != nil {
		t.Fatalf("attacker identity: %v", err)
	}

	return managerE
}

// TestGUIDFormRequestMismatchNoPin pins the different-cert first-pin
// wedge fix: a request from any CA-valid certificate whose adjusted
// GUID prefix differs from the GUID-form remote (the spoofed victim
// header prefix) is refused without pinning a session, and the
// legitimate request under that same GUID remote still completes.
func TestGUIDFormRequestMismatchNoPin(t *testing.T) {
	t.Parallel()

	ca, caKey, pool := gapsCA(t, "guidbind-ca")

	managerA, managerB := gapsManagers(t, ca, caKey)
	managerA.SetTrustPool(pool)
	managerB.SetTrustPool(pool)

	now := time.Now()

	victimCert, _, _ := victimMaterial(t, managerA)
	victimGUID := adjustedHex(t, victimCert)

	attackerCert, _ := gapsLeaf(t, ca, caKey, "guidbind-attacker", 7701)
	attackerGUID := adjustedHex(t, attackerCert)

	if attackerGUID == victimGUID {
		t.Fatalf("attacker GUID %s must differ from victim GUID %s", attackerGUID, victimGUID)
	}

	challenge, err := NewChallenge()
	if err != nil {
		t.Fatalf("spoof challenge: %v", err)
	}

	spoof := tokens.HandshakeRequestToken{
		Challenge1:      challenge,
		DH1:             attackerDH(t),
		KeyAgreeAlgo:    tokens.KAgreeECDH,
		SignAlgo:        tokens.DSignAlgoECDSA,
		IdentityCert:    append([]byte(nil), attackerCert...),
		Permissions:     []byte("perms-attacker"),
		ParticipantData: gapsPData(t, attackerCert),
	}

	if _, _, err := managerB.HandleRequest(victimGUID, spoof, 9201, now); err == nil {
		t.Fatalf("GUID-mismatched request must be refused")
	}

	if managerB.Authenticated(victimGUID) {
		t.Fatalf("GUID-mismatched request must not authenticate")
	}

	managerB.mu.Lock()
	_, pinned := managerB.sessions[victimGUID]
	managerB.mu.Unlock()

	if pinned {
		t.Fatalf("GUID-mismatched request pinned a session residue")
	}

	if _, err := managerB.PeerCertificate(victimGUID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("GUID-mismatched request left a peer certificate, got %v", err)
	}

	// The legitimate peer handshake still completes under the same
	// GUID-form remote.
	certB, _, _ := victimMaterial(t, managerB)
	hexB := adjustedHex(t, certB)

	completeGUIDHandshake(t, managerA, managerB, victimGUID, hexB, 9202, now)
}

// TestGUIDFormReplyMismatchRejected pins the reply-side binding: a
// genuinely signed reply from a different CA-valid certificate than
// the GUID-form remote names is refused, and the initiator session
// stays resettable so a legitimate retry completes.
func TestGUIDFormReplyMismatchRejected(t *testing.T) {
	t.Parallel()

	ca, caKey, pool := gapsCA(t, "guidreply-ca")

	managerA, managerB := gapsManagers(t, ca, caKey)
	managerA.SetTrustPool(pool)
	managerB.SetTrustPool(pool)

	managerE := guidAttackerManager(t, ca, caKey, pool, "guidreply-attacker", 7702)

	now := time.Now()

	certA, _, _ := victimMaterial(t, managerA)
	hexA := adjustedHex(t, certA)

	certB, _, _ := victimMaterial(t, managerB)
	hexB := adjustedHex(t, certB)

	req, reqID, err := managerA.StartInitiator(hexB, now)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	reply, replyID, err := managerE.HandleRequest(hexA, roundTripRequest(t, req), reqID, now)
	if err != nil {
		t.Fatalf("attacker reply request: %v", err)
	}

	// The attacker reply is genuinely signed by the attacker key, so
	// only the GUID-form remote binding can refuse it.
	if _, _, err := managerA.HandleReply(hexB, roundTripReply(t, reply), replyID, now); err == nil {
		t.Fatalf("GUID-mismatched reply must be refused")
	}

	if managerA.Authenticated(hexB) {
		t.Fatalf("GUID-mismatched reply must not authenticate")
	}

	// Session stays resettable: the helper fresh initiator start
	// discards the failed state and the legitimate retry completes.
	completeGUIDHandshake(t, managerA, managerB, hexA, hexB, 9301, now)
}
