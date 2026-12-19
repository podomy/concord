// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package tls_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"github.com/podomy/concord/internal/dataplane/mqtt"
)

// Cases mined from the Eclipse Paho tls_testing material
// (interoperability/tls_testing/ssl): client-expired.crt,
// server-expired.csr, client-revoked.crt with crl.pem, and
// test-bad-root-ca.crt. Certificates are generated in-test with
// crypto/x509 (see broker_test.go); no Paho key material is copied.
// The bad-root-CA and MITM wrong-host shapes are already covered by
// TestBadCAOrWrongHostRejected in tls_test.go; the expired-server
// and revoked/expired-client shapes were missing.

// makeLeafValidity signs one end-entity certificate with ca using an
// explicit validity window, for the expired-certificate cases. It
// mirrors makeLeaf in broker_test.go with the window parameterized.
func makeLeafValidity(t *testing.T, ca testCA, commonName string, dnsNames []string, ips []net.IP, usage x509.ExtKeyUsage, notBefore, notAfter time.Time) leafCert {
	t.Helper()

	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create validity leaf: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal validity leaf key: %v", err)
	}

	return leafCert{
		der:     der,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// TestPahoExpiredServerCertRejected pins the expired broker
// certificate case from Paho tls_testing (ssl/server-expired.csr,
// ssl/client-expired.crt shape): the leaf chains to the trusted CA
// and names the dial host, but its NotAfter is in the past, so the
// TLS handshake must fail and Dial must refuse the session.
//
// Spec: MQTT-5 section 5 (security) via TLS certificate verification
// (expiry is part of chain validation); Paho source: tls_testing
// expired server certificate material.
func TestPahoExpiredServerCertRejected(t *testing.T) {
	t.Parallel()

	ca := makeCA(t)
	now := time.Now()
	leaf := makeLeafValidity(t, ca, "broker", nil, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth, now.Add(-2*time.Hour), now.Add(-time.Hour))

	rb := newGenericBroker(t, serverTLSConfig(t, leaf))
	caPath := writePEMFile(t, "ca.pem", ca.pemBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, err := mqtt.Dial(ctx, mqtt.MqttConfig{
		BrokerURL: rb.addr(),
		ClientID:  "conf-expired-server",
		TLS:       mqtt.MqttTLS{CAFile: caPath},
	})
	if err == nil {
		t.Fatalf("dial with expired server cert succeeded, want handshake failure")
	}
}

// TestPahoClientCertRejectedByBroker pins the two client-certificate
// rejection shapes from Paho tls_testing/ssl: client-revoked.crt
// with crl.pem, and client-expired.crt. Mosquitto CRL checking has
// no Go stdlib equivalent on the server side here, so the revoked
// shape is replicated as described in the mining brief: the broker
// requires client certificates chained to its CA, and a client
// certificate issued by a different CA (the revoked stand-in) fails
// the handshake. The expired shape uses a leaf whose NotAfter is in
// the past, chained to the broker CA. TLS 1.2 bounds the server
// verification to the dial handshake, so Dial itself must fail.
//
// Spec: MQTT-5 section 5 (security: client authentication).
// Paho source: tls_testing/ssl/client-revoked.crt + crl.pem and
// client-expired.crt.
func TestPahoClientCertRejectedByBroker(t *testing.T) {
	t.Parallel()

	ca := makeCA(t)
	otherCA := makeCA(t)
	now := time.Now()

	serverLeaf := makeLeaf(t, ca, "broker", nil, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	revokedStyleLeaf := makeLeaf(t, otherCA, "tls-client-revoked", nil, nil, x509.ExtKeyUsageClientAuth)
	expiredLeaf := makeLeafValidity(t, ca, "tls-client-expired", nil, nil, x509.ExtKeyUsageClientAuth, now.Add(-2*time.Hour), now.Add(-time.Hour))

	serverCfg := serverTLSConfig(t, serverLeaf)
	serverCfg.ClientAuth = tls.RequireAndVerifyClientCert
	serverCfg.ClientCAs = caPool(t, ca)
	serverCfg.MaxVersion = tls.VersionTLS12

	rb := newGenericBroker(t, serverCfg)
	caPath := writePEMFile(t, "ca.pem", ca.pemBytes)

	tryDial := func(t *testing.T, leaf leafCert, clientID string) {
		t.Helper()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		certPath := writePEMFile(t, clientID+"-client.pem", leaf.certPEM)
		keyPath := writePEMFile(t, clientID+"-client.key", leaf.keyPEM)

		_, err := mqtt.Dial(ctx, mqtt.MqttConfig{
			BrokerURL: rb.addr(),
			ClientID:  clientID,
			TLS:       mqtt.MqttTLS{CAFile: caPath, CertFile: certPath, KeyFile: keyPath},
		})
		if err == nil {
			t.Fatalf("dial %s with rejected client cert succeeded, want handshake failure", clientID)
		}
	}

	t.Run("wrong issuer revoked stand-in", func(t *testing.T) {
		tryDial(t, revokedStyleLeaf, "conf-revoked-client")
	})

	t.Run("expired client cert", func(t *testing.T) {
		tryDial(t, expiredLeaf, "conf-expired-client")
	})
}
