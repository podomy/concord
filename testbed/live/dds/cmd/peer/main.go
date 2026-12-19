// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Command peer is the second-process half of the DDS live gates.
//
// It joins one DDS domain as a real concord backend in its own
// process, prints READY, then runs the role script: echo receives
// one expected payload, prints RECEIVED, publishes the reply
// payload, and prints SENT; subscriber only receives; publisher
// only sends. Secure mode builds the backend from the certificate,
// key, CA, governance, and permissions files named by flags, and
// echo prints AUTHENTICATED once a remote SEDP endpoint from the
// expected peer prefix is installed (endpoint install behind an
// enabled suite requires completed authentication). Every wait is
// bounded by -timeout and failure exits nonzero after an ERROR line
// on stderr, so the parent test never hangs on a dead peer.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/podomy/concord/internal/dataplane"
	"github.com/podomy/concord/internal/dataplane/dds"
)

// peerOptions carries every flag of one peer run.
type peerOptions struct {
	// domain is the DDS domain to join.
	domain uint32
	// mode is plain or secure.
	mode string
	// role is echo, subscriber, or publisher.
	role string
	// name is the participant name announced at join.
	name string
	// topic is the ROS topic exchanged.
	topic string
	// typeName is the IDL type name exchanged.
	typeName string
	// typeHash is the RIHS01 type hash announced with endpoints.
	typeHash string
	// peerAddress is the configured bootstrap peer host.
	peerAddress string
	// expect is the payload echo and subscriber wait for.
	expect string
	// reply is the payload echo publishes back.
	reply string
	// payload is the payload publisher sends.
	payload string
	// timeout bounds the whole run.
	timeout time.Duration
	// certPath is the secure identity certificate file.
	certPath string
	// keyPath is the secure identity private key file.
	keyPath string
	// caPath is the secure identity and permissions CA file.
	caPath string
	// govPath is the signed governance file.
	govPath string
	// permPath is the signed permissions file.
	permPath string
	// crlPath is the optional CRL file.
	crlPath string
	// peerPrefixHex is the expected remote participant prefix hex.
	peerPrefixHex string
}

// main parses flags and runs one peer script.
func main() {
	opts := parseFlags()

	err := run(opts)
	if err != nil {
		_, werr := fmt.Fprintf(os.Stderr, "ERROR %v\n", err)
		if werr != nil {
			os.Exit(1)
		}

		os.Exit(1)
	}
}

// emitf writes one formatted stdout line for the parent test.
func emitf(format string, args ...any) error {
	_, err := fmt.Printf(format+"\n", args...)
	if err != nil {
		return fmt.Errorf("peer: emit: %w", err)
	}

	return nil
}

// emitLine writes the DONE stdout line.
func emitLine() error {
	_, err := fmt.Println("DONE")
	if err != nil {
		return fmt.Errorf("peer: emit done: %w", err)
	}

	return nil
}

// parseFlags reads the peer command line.
func parseFlags() peerOptions {
	var opts peerOptions

	var domainFlag uint

	flag.UintVar(&domainFlag, "domain", 0, "DDS domain to join")
	flag.StringVar(&opts.mode, "mode", "plain", "plain or secure")
	flag.StringVar(&opts.role, "role", "echo", "echo, subscriber, or publisher")
	flag.StringVar(&opts.name, "name", "dds-live-peer", "participant name")
	flag.StringVar(&opts.topic, "topic", "/chatter", "ROS topic to exchange")
	flag.StringVar(&opts.typeName, "typename", "std_msgs__msg__String", "IDL type name")
	flag.StringVar(&opts.typeHash, "typehash", dds.StringTypeHash, "RIHS01 type hash")
	flag.StringVar(&opts.peerAddress, "peer-address", "127.0.0.1", "bootstrap peer host")
	flag.StringVar(&opts.expect, "expect", "", "payload to receive (echo/subscriber)")
	flag.StringVar(&opts.reply, "reply", "", "payload to publish back (echo)")
	flag.StringVar(&opts.payload, "payload", "", "payload to publish (publisher)")
	flag.DurationVar(&opts.timeout, "timeout", 60*time.Second, "overall run timeout")
	flag.StringVar(&opts.certPath, "cert", "", "identity certificate file (secure)")
	flag.StringVar(&opts.keyPath, "key", "", "identity private key file (secure)")
	flag.StringVar(&opts.caPath, "ca", "", "identity/permissions CA file (secure)")
	flag.StringVar(&opts.govPath, "governance", "", "signed governance file (secure)")
	flag.StringVar(&opts.permPath, "permissions", "", "signed permissions file (secure)")
	flag.StringVar(&opts.crlPath, "crl", "", "CRL file (secure, optional)")
	flag.StringVar(&opts.peerPrefixHex, "peer-prefix-hex", "", "expected remote GUID prefix hex")

	flag.Parse()

	opts.domain = uint32(domainFlag)

	return opts
}

// securityConfig builds the security config for secure mode.
func securityConfig(opts peerOptions) dds.SecurityConfig {
	return dds.SecurityConfig{
		Enabled:                 true,
		IdentityCertificatePath: opts.certPath,
		IdentityPrivateKeyPath:  opts.keyPath,
		IdentityCAPath:          opts.caPath,
		PermissionsCAPath:       opts.caPath,
		GovernancePath:          opts.govPath,
		PermissionsDocumentPath: opts.permPath,
		CRLPath:                 opts.crlPath,
	}
}

// openBackend builds and joins the peer backend for one run.
func openBackend(ctx context.Context, opts peerOptions) (*dds.Backend, error) {
	cfg := dds.PeerConfig{
		DomainID:    opts.domain,
		PeerAddress: opts.peerAddress,
		Range:       dataplane.DiscoveryRangeLocalhost,
	}

	if opts.mode == "secure" {
		cfg.Security = securityConfig(opts)
	}

	backend, err := dds.NewBackend(cfg)
	if err != nil {
		return nil, fmt.Errorf("peer: new backend: %w", err)
	}

	err = backend.JoinDiscovery(ctx, dataplane.DiscoveryInfo{ParticipantName: opts.name, DomainID: opts.domain})
	if err != nil {
		cerr := backend.Close() //nolint:contextcheck // backend Close is cleanup without a caller context; its goodbye uses a bounded context internally.
		if cerr != nil {
			return nil, fmt.Errorf("peer: join: %w", errors.Join(err, cerr))
		}

		return nil, fmt.Errorf("peer: join: %w", err)
	}

	return backend, nil
}

// errMissingFlag reports a role script missing its required payload flag.
var errMissingFlag = errors.New("peer: missing required payload flag")

// run executes the peer role script end to end.
func run(opts peerOptions) error {
	err := validateOptions(opts)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()

	backend, err := openBackend(ctx, opts)
	if err != nil {
		return err
	}

	return runJoined(ctx, backend, opts)
}

// runJoined runs the role script on a joined backend.
func runJoined(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	defer func() { //nolint:contextcheck // backend Close is cleanup without a caller context; its goodbye uses a bounded context internally.
		cerr := backend.Close()
		if cerr != nil {
			_, werr := fmt.Fprintf(os.Stderr, "ERROR peer: close: %v\n", cerr)
			if werr != nil {
				os.Exit(1)
			}
		}
	}()

	err := subscribeUnlessPublisher(ctx, backend, opts)
	if err != nil {
		return err
	}

	err = emitReady(backend, opts)
	if err != nil {
		return err
	}

	err = dispatchRole(ctx, backend, opts)
	if err != nil {
		return err
	}

	err = emitLine()
	if err != nil {
		return err
	}

	return nil
}

// subscribeUnlessPublisher declares the reader for receiving roles.
func subscribeUnlessPublisher(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	if opts.role == "publisher" {
		return nil
	}

	err := backend.Subscribe(ctx, opts.topic, opts.typeName, opts.typeHash)
	if err != nil {
		return fmt.Errorf("peer: subscribe: %w", err)
	}

	return nil
}

// emitReady prints the READY line with the secure prefix when present.
func emitReady(backend *dds.Backend, opts peerOptions) error {
	own := ""

	prefix, isSecure := backend.SecureGUIDPrefix()
	if isSecure {
		own = hex.EncodeToString(prefix[:])
	}

	err := emitf("READY mode=%s role=%s domain=%d prefix=%s", opts.mode, opts.role, opts.domain, own)
	if err != nil {
		return err
	}

	return nil
}

// dispatchRole runs the script for the configured role.
func dispatchRole(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	switch opts.role {
	case "echo":
		return runEcho(ctx, backend, opts)
	case "subscriber":
		return runSubscriber(ctx, backend, opts)
	case "publisher":
		return runPublisher(ctx, backend, opts)
	default:
		return fmt.Errorf("peer: unknown role %q", opts.role)
	}
}

// validateOptions rejects mode and role combinations that cannot run.
func validateOptions(opts peerOptions) error {
	if opts.mode != "plain" && opts.mode != "secure" {
		return fmt.Errorf("peer: mode %q, want plain or secure", opts.mode)
	}

	switch opts.role {
	case "echo":
		if opts.expect == "" || opts.reply == "" {
			return fmt.Errorf("peer: echo needs -expect and -reply: %w", errMissingFlag)
		}
	case "subscriber":
		if opts.expect == "" {
			return fmt.Errorf("peer: subscriber needs -expect: %w", errMissingFlag)
		}
	case "publisher":
		if opts.payload == "" {
			return fmt.Errorf("peer: publisher needs -payload: %w", errMissingFlag)
		}
	default:
		return fmt.Errorf("peer: role %q, want echo, subscriber, or publisher", opts.role)
	}

	return nil
}

// runEcho receives the expected payload then publishes the reply.
func runEcho(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	err := receiveExpect(ctx, backend, opts)
	if err != nil {
		return err
	}

	err = publishRetry(ctx, backend, opts, []byte(opts.reply))
	if err != nil {
		return err
	}

	err = emitf("SENT payload_hex=%s", hex.EncodeToString([]byte(opts.reply)))
	if err != nil {
		return err
	}

	return nil
}

// runSubscriber receives the expected payload and stops.
func runSubscriber(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	return receiveExpect(ctx, backend, opts)
}

// runPublisher publishes the payload and stops.
func runPublisher(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	err := publishRetry(ctx, backend, opts, []byte(opts.payload))
	if err != nil {
		return err
	}

	err = emitf("SENT payload_hex=%s", hex.EncodeToString([]byte(opts.payload)))
	if err != nil {
		return err
	}

	return nil
}

// receiveExpect takes samples until the expected payload lands.
func receiveExpect(ctx context.Context, backend *dds.Backend, opts peerOptions) error {
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("peer: waiting for %q: %w", opts.expect, ctx.Err())
		}

		msg, found, err := takeMatching(ctx, backend, opts)
		if err != nil {
			return err
		}

		if !found {
			continue
		}

		err = emitf("RECEIVED topic=%s payload_hex=%s", msg.TopicName, hex.EncodeToString(msg.Payload))
		if err != nil {
			return err
		}

		err = reportAuthenticated(backend, opts)
		if err != nil {
			return err
		}

		return nil
	}
}

// takeMatching takes one sample and reports whether it matches.
func takeMatching(ctx context.Context, backend *dds.Backend, opts peerOptions) (dataplane.IncomingMessage, bool, error) {
	sliceCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	msg, err := backend.TakeBytes(sliceCtx)
	cancel()

	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return dataplane.IncomingMessage{}, false, nil
		}

		return dataplane.IncomingMessage{}, false, fmt.Errorf("peer: take: %w", err)
	}

	if msg.TopicName != opts.topic || string(msg.Payload) != opts.expect {
		return dataplane.IncomingMessage{}, false, nil
	}

	return msg, true, nil
}

// reportAuthenticated prints AUTHENTICATED when the expected remote
// endpoint is installed; an empty expectation is a no-op.
func reportAuthenticated(backend *dds.Backend, opts peerOptions) error {
	if opts.peerPrefixHex == "" {
		return nil
	}

	want, err := hex.DecodeString(opts.peerPrefixHex)
	if err != nil {
		return fmt.Errorf("peer: peer prefix hex: %w", err)
	}

	deadline := time.Now().Add(10 * time.Second)

	for time.Now().Before(deadline) {
		for _, ep := range backend.RemoteEndpoints() {
			var prefix [12]byte
			copy(prefix[:], ep.ID.Prefix[:])

			if bytes.Equal(prefix[:], want) {
				err = emitf("AUTHENTICATED peer_prefix_hex=%s", opts.peerPrefixHex)
				if err != nil {
					return err
				}

				return nil
			}
		}

		time.Sleep(100 * time.Millisecond)
	}

	return fmt.Errorf("peer: no authenticated remote endpoint for prefix %s", opts.peerPrefixHex)
}

// publishRetry publishes one payload, retrying until the run ends.
func publishRetry(ctx context.Context, backend *dds.Backend, opts peerOptions, payload []byte) error {
	var lastErr error

	for ctx.Err() == nil {
		sliceCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := backend.PublishBytes(sliceCtx, dataplane.OutgoingMessage{
			TopicName: opts.topic,
			TypeName:  opts.typeName,
			TypeHash:  opts.typeHash,
			Payload:   payload,
		})
		cancel()

		if err == nil {
			return nil
		}

		lastErr = err

		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}

	if lastErr != nil {
		return fmt.Errorf("peer: publish %q: %w", strings.TrimSpace(string(payload)), lastErr)
	}

	return fmt.Errorf("peer: publish: %w", ctx.Err())
}
