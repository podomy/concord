// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/podomy/concord/internal/clock"
)

// maxCAFileBytes caps CA cert and key reads at 64 KiB, far past any
// real PEM for the RSA sizes accepted here, so a swapped or grown file
// cannot load unbounded memory.
const maxCAFileBytes = 64 << 10

// WriteCA creates a new self-signed CA and writes ca.crt and ca.key to the
// default certs directory.
//
// Not used on normal node bootstrap. Concord runtime never creates a CA:
// the operator (factory image, flash drive, offline tool) must place ca.crt
// and ca.key before Ensure runs. WriteCA is only for those provisioning
// tools and tests.
//
// Overwriting is never silent: existing files are copied to <name>.bak with
// mode 0600 first, and a warning naming the backup goes to stderr. The
// generation still supersedes: there is no revocation list, the new CA
// simply replaces the old binding (see Ensure).
//
// Both new files are fully staged (temp file, fsync, close) before either
// rename runs, so a staging failure leaves the old pair untouched. A crash
// between the two renames can still leave new ca.crt beside old ca.key (or
// the reverse): restore both .bak files together as a pair (see
// docs/deployment.md) and rerun provisioning. A directory fsync failure
// after the renames is not reported: the install already succeeded and
// WriteCA has no logger to carry the durability warning.
func WriteCA() error {
	caDER, _, caKey, err := createCA()
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}

	paths, err := DefaultPaths()
	if err != nil {
		return fmt.Errorf("default paths: %w", err)
	}

	err = backupCAFile(paths.CA)
	if err != nil {
		return fmt.Errorf("backup CA cert: %w", err)
	}
	err = backupCAFile(paths.CAKey)
	if err != nil {
		return fmt.Errorf("backup CA key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey)})

	tmpCert, err := stageCAFile(filepath.Clean(paths.CA), certPEM)
	if err != nil {
		return fmt.Errorf("stage ca cert: %w", err)
	}
	tmpKey, err := stageCAFile(filepath.Clean(paths.CAKey), keyPEM)
	if err != nil {
		_ = os.Remove(tmpCert) //nolint:errcheck // best-effort cleanup of staged cert temp
		return fmt.Errorf("stage ca key: %w", err)
	}

	err = os.Rename(tmpCert, paths.CA)
	if err != nil {
		_ = os.Remove(tmpCert) //nolint:errcheck // best-effort cleanup of staged cert temp
		_ = os.Remove(tmpKey)  //nolint:errcheck // best-effort cleanup of staged key temp
		return fmt.Errorf("rename ca cert: %w", err)
	}
	err = os.Rename(tmpKey, paths.CAKey)
	if err != nil {
		_ = os.Remove(tmpKey) //nolint:errcheck // best-effort cleanup of staged key temp
		return fmt.Errorf("rename ca key: %w", err)
	}
	// Both renames landed: the pair is installed. Directory fsync only
	// affects crash durability of the renames, so its failure is ignored
	// here rather than reported as a failed install that actually stuck.
	_ = syncCertDir(filepath.Dir(paths.CA)) //nolint:errcheck // post-install dirsync is best-effort, WriteCA has no logger
	return nil
}

// backupCAFile copies an existing file at path to path plus ".bak" with
// mode 0600 and warns on stderr naming the backup. A missing file is not
// an error: first provisioning has nothing to keep. WriteCA has no logger,
// so stderr carries the warning; provisioning runs are rare and the
// message must survive any log configuration.
func backupCAFile(path string) error {
	// #nosec G304: paths come from DefaultPaths (local config dir).
	raw, err := readCAFileCapped(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read existing %s: %w", path, err)
	}
	// readCAFileCapped returns at most maxCAFileBytes+1 bytes, so the cap
	// itself proves the file was truncated by the read. Refuse before any
	// .bak is written: a truncated backup claimed complete is worse than
	// no backup, and WriteCA must not overwrite the originals on this path.
	if len(raw) > maxCAFileBytes {
		return fmt.Errorf("existing %s too large %d bytes, refusing truncated backup", path, len(raw))
	}
	bak := path + ".bak"
	// #nosec G703: bak appends a fixed suffix to a DefaultPaths entry (local config dir).
	err = writeCAFileAtomic(bak, raw)
	if err != nil {
		return fmt.Errorf("back up %s to %s: %w", path, bak, err)
	}
	fmt.Fprintf(os.Stderr, "warning: WriteCA replaced %s; previous copy kept at %s (mode 0600)\n", path, bak) //nolint:errcheck // best-effort stderr warning, WriteCA has no logger
	return nil
}

// readCAFileCapped reads path through an opened handle capped at
// maxCAFileBytes+1 bytes, so a file grown after any stat cannot load
// unbounded memory.
func readCAFileCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // paths come from DefaultPaths (local config dir)
	if err != nil {
		return nil, fmt.Errorf("open ca file: %w", err)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxCAFileBytes+1))
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into read error
		return nil, fmt.Errorf("read ca file: %w", err)
	}
	err = f.Close()
	if err != nil {
		return nil, fmt.Errorf("close ca file: %w", err)
	}
	return buf, nil
}

// stageCAFile writes data to a synced temp file beside path (mode 0600)
// and returns the temp name. The caller renames it over path; when two
// files must land as a pair (WriteCA), staging both first means a staging
// failure renames neither. On error the temp file is removed.
func stageCAFile(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create certs dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create temp ca file: %w", err)
	}
	tmpName := tmp.Name()
	err = tmp.Chmod(0o600)
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed chmod
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return "", fmt.Errorf("chmod temp ca file: %w", err)
	}
	_, err = tmp.Write(data)
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed write
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return "", fmt.Errorf("write ca file: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		_ = tmp.Close()        //nolint:errcheck // best-effort cleanup after failed sync
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return "", fmt.Errorf("sync ca file: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return "", fmt.Errorf("close ca file: %w", err)
	}
	return tmpName, nil
}

// writeCAFileAtomic writes data to path via a temp file in the same
// directory: chmod 0600, fsync the file, rename over path, then fsync
// the directory. A crash leaves either the old file or the new file,
// never a truncated half-write. A directory fsync failure after the
// rename is ignored: the install already succeeded, so reporting it
// would claim a failed write that actually stuck.
func writeCAFileAtomic(path string, data []byte) error {
	tmpName, err := stageCAFile(path, data)
	if err != nil {
		return err
	}
	err = os.Rename(tmpName, path)
	if err != nil {
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		return fmt.Errorf("rename ca file: %w", err)
	}
	_ = syncCertDir(filepath.Dir(path)) //nolint:errcheck // post-install dirsync is best-effort, no logger here
	return nil
}

// syncCertDir fsyncs dir so a rename inside it is durable.
func syncCertDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is a DefaultPaths directory
	if err != nil {
		return fmt.Errorf("open certs dir for sync: %w", err)
	}
	err = f.Sync()
	if err != nil {
		_ = f.Close() //nolint:errcheck // close error folded into sync error
		return fmt.Errorf("sync certs dir: %w", err)
	}
	err = f.Close()
	if err != nil {
		return fmt.Errorf("close certs dir: %w", err)
	}
	return nil
}

// loadCA reads operator-provided ca.crt and ca.key from paths.
func loadCA(paths Paths) (*x509.Certificate, *rsa.PrivateKey, error) {
	caCert, err := loadCACert(paths.CA)
	if err != nil {
		return nil, nil, err
	}

	caKey, err := loadCAKey(paths.CAKey)
	if err != nil {
		return nil, nil, err
	}

	return caCert, caKey, nil
}

// loadCACert reads and parses the CA certificate at path.
func loadCACert(path string) (*x509.Certificate, error) {
	// #nosec G304: paths come from DefaultPaths (local config dir).
	caPEM, err := readCAFileCapped(path)
	if err != nil {
		return nil, fmt.Errorf("read ca cert: %w", err)
	}
	if int64(len(caPEM)) > maxCAFileBytes {
		return nil, fmt.Errorf("ca cert too large %d bytes", len(caPEM))
	}
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("decode ca cert: no CERTIFICATE PEM in %s", path)
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca cert: %w", err)
	}
	return caCert, nil
}

// loadCAKey reads and parses the CA private key at path.
func loadCAKey(path string) (*rsa.PrivateKey, error) {
	// #nosec G304: paths come from DefaultPaths (local config dir).
	keyPEM, err := readCAFileCapped(path)
	if err != nil {
		return nil, fmt.Errorf("read ca key: %w", err)
	}
	if int64(len(keyPEM)) > maxCAFileBytes {
		return nil, fmt.Errorf("ca key too large %d bytes", len(keyPEM))
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("decode ca key: no PEM in %s", path)
	}
	caKey, err := parseCAKey(keyBlock, path)
	if err != nil {
		return nil, err
	}
	return caKey, nil
}

// parseCAKey parses a decoded CA key block in PKCS1 or PKCS8.
func parseCAKey(block *pem.Block, path string) (*rsa.PrivateKey, error) {
	switch block.Type {
	case "RSA PRIVATE KEY":
		return parsePKCS1RSAKey(block.Bytes)
	case "PRIVATE KEY":
		return parsePKCS8RSAKey(block.Bytes)
	default:
		return nil, fmt.Errorf("decode ca key: unsupported PEM type %q in %s", block.Type, path)
	}
}

// parsePKCS1RSAKey parses DER as PKCS1 RSA.
func parsePKCS1RSAKey(der []byte) (*rsa.PrivateKey, error) {
	caKey, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#1 ca key: %w", err)
	}
	return caKey, nil
}

// parsePKCS8RSAKey parses DER as PKCS8 and requires RSA.
func parsePKCS8RSAKey(der []byte) (*rsa.PrivateKey, error) {
	keyAny, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 ca key: %w", err)
	}
	caKey, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parse ca key: PKCS#8 key is not an RSA private key") //nolint:perfsprint // plain sentinel, no wrap target
	}
	return caKey, nil
}

// createCA generates an RSA key and a self-signed CA certificate with a
// random 128-bit serial. Fixed serials (such as 1) repeat across
// independently provisioned fleets; 128 random bits fit every X.509
// implementation cap (20 octets).
// Used only by WriteCA (provisioning), never by Ensure or node startup.
func createCA() (caDER []byte, caCert *x509.Certificate, caKey *rsa.PrivateKey, err error) {
	caKey, err = rsa.GenerateKey(rand.Reader, MinCAKeyBits)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rsa generate ca key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("random ca serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Concord CA"},
		NotBefore:             clock.Now().Add(-time.Minute),
		NotAfter:              clock.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	caDER, err = x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create ca certificate: %w", err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ca certificate: %w", err)
	}
	return caDER, caCert, caKey, nil
}
