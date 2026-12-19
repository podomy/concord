// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package dds_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds"
	"github.com/podomy/concord/internal/dataplane/dds/security/access"
	"github.com/podomy/concord/internal/dataplane/dds/security/auth"
)

// Live gate constants for the two-process self-interop tests.
const (
	plainDomain   = uint32(91)
	secureDomain  = uint32(92)
	cycloneDomain = uint32(93)
	gateTypeName  = "std_msgs__msg__String"
)

// skipUnlessDDSGate skips unless CONCORD_TESTBED_DDS=1.
func skipUnlessDDSGate(t *testing.T) {
	t.Helper()

	value := strings.TrimSpace(os.Getenv("CONCORD_TESTBED_DDS"))
	if value != "1" && value != "true" {
		t.Skip("DDS live gate opt-in off: set CONCORD_TESTBED_DDS=1 (see package doc)")
	}
}

// lockedBuffer collects subprocess stderr from its copy goroutine.
type lockedBuffer struct {
	// mu guards buf.
	mu sync.Mutex
	// buf holds the captured stderr text.
	buf bytes.Buffer
}

// Write appends subprocess stderr bytes.
func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.buf.Write(data)
	if err != nil {
		return n, fmt.Errorf("gate: capture stderr: %w", err)
	}

	return n, nil
}

// String returns the captured stderr text.
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// procHandle wraps one spawned subprocess with line and exit channels.
type procHandle struct {
	// cmd is the running subprocess.
	cmd *exec.Cmd
	// lines carries stdout lines until EOF closes it.
	lines chan string
	// done carries the single Wait result.
	done chan error
	// stderr collects subprocess stderr for failure reports.
	stderr *lockedBuffer
	// exited records whether done was consumed by the test.
	exited bool
}

// startProc spawns one subprocess and wires its output channels.
func startProc(t *testing.T, name string, args ...string) *procHandle {
	t.Helper()

	ctx := context.Background()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: live harness launches only the built peer helper or python3 peer with fixed gate arguments.
	// The peer must resolve the same explicit domain the test picked,
	// so an ambient CONCORD_DOMAIN_ID is scrubbed and set empty.
	env := []string{}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, dataplane.DomainEnvVar+"=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, dataplane.DomainEnvVar+"=")
	cmd.Env = env
	cmd.Dir = packageDir(t)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe for %s: %v", name, err)
	}

	proc := &procHandle{
		cmd:    cmd,
		lines:  make(chan string, 64),
		done:   make(chan error, 1),
		stderr: &lockedBuffer{},
	}
	cmd.Stderr = proc.stderr

	err = cmd.Start()
	if err != nil {
		t.Fatalf("start %s %v: %v", name, args, err)
	}

	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)

		for scanner.Scan() {
			proc.lines <- scanner.Text()
		}
		close(proc.lines)
	}()

	go func() {
		proc.done <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if proc.exited {
			return
		}

		if cmd.Process != nil {
			kerr := cmd.Process.Kill()
			if kerr != nil {
				t.Logf("kill %s: %v", name, kerr)
			}
		}

		<-proc.done
		proc.exited = true
	})

	return proc
}

// tryLine waits up to timeout for one stdout line.
func (p *procHandle) tryLine(timeout time.Duration) (string, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case line, ok := <-p.lines:
		if !ok {
			return "", false
		}

		return line, true
	case <-timer.C:
		return "", false
	}
}

// waitLinePrefix waits for one stdout line with the given prefix.
func (p *procHandle) waitLinePrefix(t *testing.T, prefix string, timeout time.Duration) string {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for {
		line, ok := p.tryLine(time.Until(deadline))
		if !ok {
			var errText string

			select {
			case werr := <-p.done:
				p.exited = true
				errText = fmt.Sprintf("process exited: %v", werr)
			default:
				errText = "process still running"
			}

			t.Fatalf("timed out waiting for line %q (%s); stderr: %s", prefix, errText, strings.TrimSpace(p.stderr.String()))
		}

		t.Logf("peer line: %s", line)

		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
}

// expectExit waits for the subprocess and requires a nil error.
func (p *procHandle) expectExit(t *testing.T, timeout time.Duration) {
	t.Helper()

	if p.exited {
		return
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-p.done:
		p.exited = true

		if err != nil {
			t.Fatalf("peer process failed: %v; stderr: %s", err, strings.TrimSpace(p.stderr.String()))
		}
	case <-timer.C:
		t.Fatalf("peer process did not exit within %v; stderr: %s", timeout, strings.TrimSpace(p.stderr.String()))
	}
}

// packageDir returns the package directory holding the gate tests.
func packageDir(t *testing.T) string {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}

	return wd
}

// repoRoot returns the module root two levels above the package dir.
func repoRoot(t *testing.T) string {
	t.Helper()

	root := filepath.Join(packageDir(t), "..", "..", "..")

	_, err := os.Stat(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("module root at %s: %v", root, err)
	}

	return root
}

// buildPeerHelper compiles ./cmd/peer into a temp directory.
func buildPeerHelper(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "dds-peer")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "go", "build", "-o", bin, "./testbed/live/dds/cmd/peer") //nolint:gosec // G204: live harness builds the fixed in-tree peer helper into a temp path.
	cmd.Dir = repoRoot(t)

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build peer helper: %v output %s", err, strings.TrimSpace(string(out)))
	}

	return bin
}

// openGateBackend builds and joins one in-process backend.
func openGateBackend(t *testing.T, cfg dds.PeerConfig, participant string) *dds.Backend {
	t.Helper()

	// An ambient CONCORD_DOMAIN_ID must not move the gate domain.
	t.Setenv(dataplane.DomainEnvVar, "")

	backend, err := dds.NewBackend(cfg)
	if err != nil {
		t.Fatalf("new backend %s: %v", participant, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: participant, DomainID: cfg.DomainID})
	if err != nil {
		cerr := backend.Close()
		if cerr != nil {
			t.Fatalf("join %s: %v (close: %v)", participant, err, cerr)
		}

		t.Fatalf("join %s: %v", participant, err)
	}

	t.Cleanup(func() {
		cerr := backend.Close()
		if cerr != nil {
			t.Logf("backend %s close: %v", participant, cerr)
		}
	})

	return backend
}

// pollUntil polls cond until timeout or fails the test.
func pollUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		if cond() {
			return
		}

		time.Sleep(200 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for %s", what)
}

// publishUntilAck publishes until PublishBytes accepts the sample.
func publishUntilAck(t *testing.T, backend *dds.Backend, topic string, payload []byte, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	var lastErr error

	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := backend.PublishBytes(ctx, dataplane.OutgoingMessage{
			TopicName: topic,
			TypeName:  gateTypeName,
			TypeHash:  dds.StringTypeHash,
			Payload:   payload,
		})
		cancel()

		if err == nil {
			return
		}

		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}

	t.Fatalf("publish on %s never accepted: %v", topic, lastErr)
}

// takeUntilPayload takes samples until one matches topic and payload.
func takeUntilPayload(t *testing.T, backend *dds.Backend, topic string, want []byte, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		msg, err := backend.TakeBytes(ctx)
		cancel()

		if err != nil {
			continue
		}

		if msg.TopicName == topic && string(msg.Payload) == string(want) {
			if msg.TypeName != gateTypeName {
				t.Fatalf("type = %q, want %q", msg.TypeName, gateTypeName)
			}

			return
		}
	}

	t.Fatalf("no sample %q on %s within %v", want, topic, timeout)
}

// assertPayloadHexLine checks one hex payload line carries want.
func assertPayloadHexLine(t *testing.T, line string, want []byte) {
	t.Helper()

	if !strings.Contains(line, "payload_hex="+hex.EncodeToString(want)) {
		t.Fatalf("line %q does not carry payload %q hex %s", line, want, hex.EncodeToString(want))
	}
}

// TestGatePlainTwoProcessRoundTrip proves plain delivery across processes.
func TestGatePlainTwoProcessRoundTrip(t *testing.T) {
	skipUnlessDDSGate(t)

	const topic = "/gate/dds_plain"
	ping := []byte("dds-live-ping-plain-91")
	pong := []byte("dds-live-pong-plain-91")

	peerBin := buildPeerHelper(t)
	peer := startProc(t, peerBin,
		"-domain", strconv.FormatUint(uint64(plainDomain), 10),
		"-mode", "plain",
		"-role", "echo",
		"-name", "dds-gate-plain-peer",
		"-topic", topic,
		"-expect", string(ping),
		"-reply", string(pong),
		"-timeout", "90s",
	)

	ready := peer.waitLinePrefix(t, "READY", 30*time.Second)
	if !strings.Contains(ready, "domain=91") {
		t.Fatalf("READY line %q missing domain=91", ready)
	}

	backend := openGateBackend(t, dds.PeerConfig{
		DomainID:    plainDomain,
		PeerAddress: dds.DefaultPeerAddress,
		Range:       dataplane.DiscoveryRangeLocalhost,
	}, "dds-gate-plain")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := backend.Subscribe(ctx, topic, gateTypeName, dds.StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	pollUntil(t, "plain peer SEDP reader visible", 30*time.Second, func() bool {
		return backend.HasRemoteEndpoint(topic)
	})

	publishUntilAck(t, backend, topic, ping, 30*time.Second)

	received := peer.waitLinePrefix(t, "RECEIVED", 30*time.Second)
	assertPayloadHexLine(t, received, ping)

	sent := peer.waitLinePrefix(t, "SENT", 30*time.Second)
	assertPayloadHexLine(t, sent, pong)

	takeUntilPayload(t, backend, topic, pong, 30*time.Second)

	peer.waitLinePrefix(t, "DONE", 15*time.Second)
	peer.expectExit(t, 15*time.Second)
}

// secureGateFiles carries the generated secure material paths.
type secureGateFiles struct {
	// alpha is the parent backend config.
	alpha dds.SecurityConfig
	// betaCertPath is the peer certificate file.
	betaCertPath string
	// betaKeyPath is the peer private key file.
	betaKeyPath string
	// caPath is the shared CA file.
	caPath string
	// govPath is the shared signed governance file.
	govPath string
	// permPath is the shared signed permissions file.
	permPath string
	// betaPrefix is the peer certificate-derived GUID prefix.
	betaPrefix [12]byte
	// alphaPrefix is the parent certificate-derived GUID prefix.
	alphaPrefix [12]byte
}

// gateCA generates one self-signed P-256 CA for the secure gate.
func gateCA(t *testing.T, cn string, serial int64) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return cert, key, pemBytes
}

// gateLeaf generates one P-256 leaf chained to ca.
func gateLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, serial int64) (*x509.Certificate, []byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return cert, certPEM, keyPEM
}

// gateWriteFile writes one fixture file and returns its path.
func gateWriteFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)

	err := os.WriteFile(path, content, 0o600)
	if err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}

	return path
}

// gateGovernance returns SIGN-data governance: discovery, liveliness,
// and RTPS protection NONE, data SIGN, wildcard topic rule.
func gateGovernance(domain uint32) []byte {
	rule := fmt.Sprintf(`<domain_rule><domains><id>%d</id></domains>`, domain) +
		`<allow_unauthenticated_participants>false</allow_unauthenticated_participants>` +
		`<enable_join_access_control>true</enable_join_access_control>` +
		`<discovery_protection_kind>NONE</discovery_protection_kind>` +
		`<liveliness_protection_kind>NONE</liveliness_protection_kind>` +
		`<rtps_protection_kind>NONE</rtps_protection_kind>` +
		`<allowed_crypto_algorithms><algorithm>ECDSA+P256+SHA256</algorithm><algorithm>ECDHE-CEUM+P256</algorithm><algorithm>AES256+GCM</algorithm></allowed_crypto_algorithms>` +
		`<topic_access_rules><topic_rule>` +
		`<topic_expression>*</topic_expression>` +
		`<enable_discovery_protection>false</enable_discovery_protection>` +
		`<enable_liveliness_protection>false</enable_liveliness_protection>` +
		`<enable_read_access_control>true</enable_read_access_control>` +
		`<enable_write_access_control>true</enable_write_access_control>` +
		`<metadata_protection_kind>NONE</metadata_protection_kind>` +
		`<data_protection_kind>SIGN</data_protection_kind>` +
		`</topic_rule></topic_access_rules></domain_rule>`

	return []byte(`<dds><domain_access_rules>` + rule + `</domain_access_rules></dds>`)
}

// gatePermissions returns wildcard grants for alpha and beta.
func gatePermissions(domain uint32) []byte {
	before := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	after := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	grant := func(name, subject string) string {
		return `<grant name="` + name + `"><subject_name>` + subject + `</subject_name>` +
			`<validity><not_before>` + before + `</not_before><not_after>` + after + `</not_after></validity>` +
			fmt.Sprintf(`<allow_rule><domains><id>%d</id></domains><topics><topic>*</topic></topics></allow_rule>`, domain) +
			`</grant>`
	}

	return []byte(`<permissions>` + grant("alpha", "CN=alpha") + grant("beta", "CN=beta") + `</permissions>`)
}

// secureGateMaterial builds CA, two leafs, and both security configs.
func secureGateMaterial(t *testing.T, domain uint32) secureGateFiles {
	t.Helper()

	caCert, caKey, caPEM := gateCA(t, "dds-gate-ca", 991)

	govSigned, err := access.SignEnvelope(gateGovernance(domain), caCert, caKey)
	if err != nil {
		t.Fatalf("sign governance: %v", err)
	}

	permSigned, err := access.SignEnvelope(gatePermissions(domain), caCert, caKey)
	if err != nil {
		t.Fatalf("sign permissions: %v", err)
	}

	alphaCert, alphaCertPEM, alphaKeyPEM := gateLeaf(t, caCert, caKey, "alpha", 6101)
	betaCert, betaCertPEM, betaKeyPEM := gateLeaf(t, caCert, caKey, "beta", 6102)

	alphaDir := t.TempDir()
	betaDir := t.TempDir()

	caPath := gateWriteFile(t, alphaDir, "ca.pem", caPEM)
	govPath := gateWriteFile(t, alphaDir, "governance.xml", govSigned)
	permPath := gateWriteFile(t, alphaDir, "permissions.xml", permSigned)

	alphaPrefix, err := auth.AdjustedGUIDPrefix(alphaCert)
	if err != nil {
		t.Fatalf("alpha prefix: %v", err)
	}

	betaPrefix, err := auth.AdjustedGUIDPrefix(betaCert)
	if err != nil {
		t.Fatalf("beta prefix: %v", err)
	}

	if alphaPrefix == betaPrefix {
		t.Fatalf("alpha and beta prefixes collide")
	}

	files := secureGateFiles{
		alpha: dds.SecurityConfig{
			Enabled:                 true,
			IdentityCertificatePath: gateWriteFile(t, alphaDir, "cert.pem", alphaCertPEM),
			IdentityPrivateKeyPath:  gateWriteFile(t, alphaDir, "key.pem", alphaKeyPEM),
			IdentityCAPath:          caPath,
			PermissionsCAPath:       caPath,
			GovernancePath:          govPath,
			PermissionsDocumentPath: permPath,
		},
		betaCertPath: gateWriteFile(t, betaDir, "cert.pem", betaCertPEM),
		betaKeyPath:  gateWriteFile(t, betaDir, "key.pem", betaKeyPEM),
		caPath:       caPath,
		govPath:      govPath,
		permPath:     permPath,
		betaPrefix:   betaPrefix,
		alphaPrefix:  alphaPrefix,
	}

	return files
}

// remoteHasPrefix reports whether a remote endpoint carries prefix.
func remoteHasPrefix(backend *dds.Backend, prefix [12]byte) bool {
	for _, ep := range backend.RemoteEndpoints() {
		var got [12]byte
		copy(got[:], ep.ID.Prefix[:])

		if got == prefix {
			return true
		}
	}

	return false
}

// TestGateSecureTwoProcessRoundTrip proves SIGN delivery across processes.
func TestGateSecureTwoProcessRoundTrip(t *testing.T) {
	skipUnlessDDSGate(t)

	const topic = "/gate/dds_secure"
	ping := []byte("dds-live-ping-secure-92")
	pong := []byte("dds-live-pong-secure-92")

	files := secureGateMaterial(t, secureDomain)

	peerBin := buildPeerHelper(t)
	peer := startProc(t, peerBin,
		"-domain", strconv.FormatUint(uint64(secureDomain), 10),
		"-mode", "secure",
		"-role", "echo",
		"-name", "dds-gate-secure-peer",
		"-topic", topic,
		"-expect", string(ping),
		"-reply", string(pong),
		"-timeout", "120s",
		"-cert", files.betaCertPath,
		"-key", files.betaKeyPath,
		"-ca", files.caPath,
		"-governance", files.govPath,
		"-permissions", files.permPath,
		"-peer-prefix-hex", hex.EncodeToString(files.alphaPrefix[:]),
	)

	ready := peer.waitLinePrefix(t, "READY", 30*time.Second)
	if !strings.Contains(ready, "prefix="+hex.EncodeToString(files.betaPrefix[:])) {
		t.Fatalf("READY line %q missing beta prefix %x", ready, files.betaPrefix)
	}

	backend := openGateBackend(t, dds.PeerConfig{
		DomainID:    secureDomain,
		PeerAddress: dds.DefaultPeerAddress,
		Range:       dataplane.DiscoveryRangeLocalhost,
		Security:    files.alpha,
	}, "dds-gate-secure")

	prefix, ok := backend.SecureGUIDPrefix()
	if !ok {
		t.Fatalf("secure backend reports no GUID prefix")
	}

	if prefix != files.alphaPrefix {
		t.Fatalf("backend prefix = %x, want certificate-derived %x", prefix, files.alphaPrefix)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := backend.Subscribe(ctx, topic, gateTypeName, dds.StringTypeHash)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// SEDP install behind an enabled suite requires the handshake:
	// seeing beta's endpoint here is the parent-side auth evidence.
	pollUntil(t, "authenticated beta SEDP endpoint visible", 60*time.Second, func() bool {
		return backend.HasRemoteEndpoint(topic) && remoteHasPrefix(backend, files.betaPrefix)
	})

	publishUntilAck(t, backend, topic, ping, 30*time.Second)

	received := peer.waitLinePrefix(t, "RECEIVED", 30*time.Second)
	assertPayloadHexLine(t, received, ping)

	peer.waitLinePrefix(t, "AUTHENTICATED", 30*time.Second)

	sent := peer.waitLinePrefix(t, "SENT", 30*time.Second)
	assertPayloadHexLine(t, sent, pong)

	takeUntilPayload(t, backend, topic, pong, 30*time.Second)

	peer.waitLinePrefix(t, "DONE", 15*time.Second)
	peer.expectExit(t, 15*time.Second)
}
