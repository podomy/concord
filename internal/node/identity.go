// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/geo"
)

// NodeConfig is the persisted identity and discovery configuration for one node.
type NodeConfig struct {
	// MemberlistAddress is the local bind address for gossip.
	MemberlistAddress netip.AddrPort `json:"memberlist_address"`
	// AdvertiseAddress is an optional IP other peers should dial. The port
	// always comes from MemberlistAddress (bind). Empty means the runtime
	// picks one from the bind address or a non-loopback interface.
	AdvertiseAddress netip.Addr `json:"advertise_address"`
	ID               uuid.UUID  `json:"id"`
	// Anchor marks this node as a rendezvous anchor: stable, reachable,
	// and safe for newcomers to join. Provisioned with concord --anchor.
	Anchor bool `json:"anchor,omitempty"`
	// Position is this node's geographic position, or nil when unknown.
	// Anchors use it to order nearest-first; without it the anchor list
	// order decides. Operator-provisioned; anchors are stationary so
	// theirs never goes stale.
	Position *geo.Point `json:"position,omitempty"`
	// Anchors are rendezvous addresses tried in order (nearest first when
	// Position is known). Empty means LAN-only discovery via mDNS.
	Anchors []AnchorEntry `json:"anchors,omitempty"`
	// MQTTBroker is the MQTT broker URL for dataplane discovery. Empty
	// means in-memory mode, which discovers nothing off-process and
	// keeps the MQTT source off. Provisioned with concord
	// --mqtt-broker.
	MQTTBroker string `json:"mqtt_broker,omitempty"`
	// DDSSecurity is the optional Secure DDS material for the two DDS
	// planes (hint bus and discovery bus). Nil or disabled keeps
	// today's tolerance behavior byte-identical: no material is read
	// and no gate changes. Provisioned with the concord
	// --dds-security-* flags.
	DDSSecurity *DDSSecurityConfig `json:"dds_security,omitempty"`
}

// DDSSecurityConfig carries Secure DDS file paths for one node.
//
// The hint bus and the discovery bus are separate DDS backends, and a
// PeerConfig is per-backend: two backends built from configs that
// share one identity certificate derive the same cert-derived GUID
// prefix and collide on the wire. Each plane therefore carries its
// own cert/key pair (discovery: CertPath/KeyPath, hint:
// HintCertPath/HintKeyPath) while the CA, governance, permissions,
// and CRL paths stay shared. Both pairs are required explicitly when
// security is in effect: there is no defaulting of the hint pair to
// the discovery pair, because silently reusing one cert for both
// planes is exactly the collision footgun. Naming the same file for
// both planes twice is the operator's visible choice, never a
// fallback the config applies on its own.
//
// Provisioning is all-or-nothing for the required set: once any
// security field is set, CertPath, KeyPath, HintCertPath,
// HintKeyPath, IdentityCAPath, GovernancePath, and
// PermissionsDocumentPath must all be set (CRLPath stays optional).
// The first provisioning must therefore pass every required path in
// one invocation; later single-field updates (for example rotating
// one cert) work because they edit an already-complete stored
// config. Clearing security back to disabled likewise clears every
// path together. Enabled is derived at provisioning time as "both
// cert/key pairs are set" and stored so a hand-edited file states
// its intent plainly; a complete path set with Enabled false is
// rejected rather than treated as inert.
type DDSSecurityConfig struct {
	// Enabled turns Secure DDS on for both planes. Provisioning sets
	// it exactly when both cert/key pairs are set.
	Enabled bool `json:"enabled,omitempty"`
	// CertPath is the discovery-plane identity certificate PEM file.
	CertPath string `json:"cert_path,omitempty"`
	// KeyPath is the discovery-plane identity private key PEM file.
	KeyPath string `json:"key_path,omitempty"`
	// HintCertPath is the hint-plane identity certificate PEM file.
	// It must be its own identity, distinct from CertPath: sharing
	// one cert across planes collides the GUID prefix.
	HintCertPath string `json:"hint_cert_path,omitempty"`
	// HintKeyPath is the hint-plane identity private key PEM file.
	HintKeyPath string `json:"hint_key_path,omitempty"`
	// IdentityCAPath is the shared CA certificate file. It fills
	// both the identity-CA and permissions-CA slots of the DDS
	// security config (a single-CA daemon deployment); split-CA
	// deployments are not exposed at the daemon level.
	IdentityCAPath string `json:"identity_ca_path,omitempty"`
	// GovernancePath is the signed governance document file, shared
	// by both planes.
	GovernancePath string `json:"governance_path,omitempty"`
	// PermissionsDocumentPath is the signed permissions document
	// file, shared by both planes.
	PermissionsDocumentPath string `json:"permissions_document_path,omitempty"`
	// CRLPath is the optional revocation list file, shared by both
	// planes. Empty enforces no revocation.
	CRLPath string `json:"crl_path,omitempty"`
}

// Active reports whether Secure DDS is configured on: the config is
// present and Enabled. A nil or disabled config keeps tolerance mode.
func (c *DDSSecurityConfig) Active() bool {
	return c != nil && c.Enabled
}

// validate reports whether c is a complete security config or an
// untouched one. Nil and all-zero configs are valid (tolerance mode).
// Any set field - Enabled or any path - requires the full required
// set: both cert/key pairs (explicit, never defaulted across planes)
// plus the shared CA, governance, and permissions paths. CRLPath is
// optional and never required. A complete path set with Enabled
// false is rejected: stored paths are never inert leftovers.
func (c *DDSSecurityConfig) validate() error {
	if c == nil {
		return nil
	}
	// Required paths for a complete config, by JSON field name. The
	// CRL is tracked for any-set below but never required.
	required := []struct {
		name  string
		value string
	}{
		{"cert_path", c.CertPath},
		{"key_path", c.KeyPath},
		{"hint_cert_path", c.HintCertPath},
		{"hint_key_path", c.HintKeyPath},
		{"identity_ca_path", c.IdentityCAPath},
		{"governance_path", c.GovernancePath},
		{"permissions_document_path", c.PermissionsDocumentPath},
	}
	anySet := c.Enabled || c.CRLPath != ""
	var missing []string
	for _, field := range required {
		if field.value != "" {
			anySet = true
		} else {
			missing = append(missing, field.name)
		}
	}
	if !anySet {
		return nil
	}
	if len(missing) > 0 {
		return fmt.Errorf("dds security incomplete: missing %v: provision the discovery and hint cert/key pairs plus the CA, governance, and permissions paths together, or clear every dds security path", missing)
	}
	if !c.Enabled {
		return errors.New("dds security paths are set but enabled is false: provision the complete set with enabled set (the --dds-security-* flags derive it), or clear every dds security path") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return nil
}

// AnchorEntry is one rendezvous anchor: a stable reachable address plus
// the coordinates that order it against the others.
type AnchorEntry struct {
	// Name labels the anchor for operators (depot, rim-mast). Unused by code.
	Name string         `json:"name,omitempty"`
	Addr netip.AddrPort `json:"address"`
	Lat  float64        `json:"lat"`
	Lon  float64        `json:"lon"`
}

// AnchorPoint returns the entry's coordinates, or false when they are
// outside the planet and must not order anything.
func (a AnchorEntry) AnchorPoint() (geo.Point, bool) {
	p := geo.Point{Lat: a.Lat, Lon: a.Lon}
	if !p.Valid() {
		return geo.Point{}, false
	}
	return p, true
}

// nodeConfigMu serializes config load-modify-write cycles in this process
// so concurrent persists cannot interleave or mint competing identities.
// It is process-local only: cross-process writers follow the
// single-writer expectation documented on UpdateNodeConfig and
// PersistPosition (daemon stopped for provisioning writes).
var nodeConfigMu sync.Mutex

// getNodeConfigPath returns the auto-determined path for the local node config.
func getNodeConfigPath() (string, error) {
	root, err := configdir.Dir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}

	appDir := root
	err = os.MkdirAll(appDir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create node config directory: %w", err)
	}

	return filepath.Join(appDir, "config.json"), nil
}

// LoadOrCreateNodeConfig loads the config for this node, minting a fresh
// identity only when the file did not exist. A pre-existing empty or
// corrupt file is a loud error, never a silent new identity: a torn write
// must not re-home the node under a different ID. The path is
// auto-determined from the user config directory.
func LoadOrCreateNodeConfig() (*NodeConfig, error) {
	nodeConfigMu.Lock()
	defer nodeConfigMu.Unlock()
	return loadOrCreateNodeConfigLocked()
}

// LoadNodeConfig loads the existing config without ever creating one. It
// errors when the file is missing, empty, corrupt, or carries no identity.
// Read-only refresh paths (anchor reloads) use this so polling the file
// can never mint or overwrite identity.
func LoadNodeConfig() (*NodeConfig, error) {
	nodeConfigMu.Lock()
	defer nodeConfigMu.Unlock()
	configPath, err := getNodeConfigPath()
	if err != nil {
		return nil, err
	}
	config, err := readNodeConfigFile(configPath)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, fmt.Errorf("load node config: %w", fs.ErrNotExist)
	}
	return config, nil
}

// loadOrCreateNodeConfigLocked is LoadOrCreateNodeConfig for callers already
// holding nodeConfigMu.
func loadOrCreateNodeConfigLocked() (*NodeConfig, error) {
	configPath, err := getNodeConfigPath()
	if err != nil {
		return nil, err
	}
	config, err := readNodeConfigFile(configPath)
	if err != nil {
		return nil, err
	}
	if config != nil {
		return config, nil
	}
	return createNodeConfigFile(configPath)
}

// readNodeConfigFile reads and validates one config file. It returns
// (nil, nil) only when the file does not exist; empty, corrupt, and
// identity-less files are errors.
func readNodeConfigFile(configPath string) (*NodeConfig, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read node config: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("node config is empty: %s", configPath)
	}
	return decodeNodeConfig(bytes.NewReader(data))
}

// decodeNodeConfig unmarshals JSON from the provided reader into a
// NodeConfig and validates that it carries an identity. Empty input is an
// error: minting happens only for a confirmed-absent file, in
// createNodeConfigFile.
func decodeNodeConfig(reader io.Reader) (*NodeConfig, error) {
	var config NodeConfig

	err := json.NewDecoder(reader).Decode(&config)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("node config is empty") //nolint:wrapcheck // plain sentinel, no wrap target
		}
		return nil, fmt.Errorf("decode node config: %w", err)
	}
	if config.ID == uuid.Nil {
		return nil, errors.New("node config carries no identity") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	err = config.DDSSecurity.validate()
	if err != nil {
		return nil, fmt.Errorf("decode node config: %w", err)
	}

	return &config, nil
}

// validateNodeConfig checks that config can be persisted as an identity.
func validateNodeConfig(config *NodeConfig) error {
	if config == nil {
		return errors.New("node config is nil") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if config.ID == uuid.Nil {
		return errors.New("node config carries no identity") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	err := config.DDSSecurity.validate()
	if err != nil {
		return fmt.Errorf("validate node config: %w", err)
	}
	return nil
}

// loadAfterCreateRace loads a concurrent creator's config after ErrExist.
// A nil config with a nil error means the winner vanished and minting retries.
func loadAfterCreateRace(configPath string) (*NodeConfig, error) {
	return readNodeConfigFile(configPath)
}

// createNodeConfigFile mints a fresh identity and installs it without
// overwriting a file that appeared concurrently: the temp file is linked
// into place, and a lost race loads the winner's config instead.
func createNodeConfigFile(configPath string) (*NodeConfig, error) {
	for range 2 {
		config := &NodeConfig{ID: uuid.New()}
		err := installNodeConfigFile(configPath, config, true)
		if err == nil {
			return config, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		// A concurrent creator won (or vanished): load the winner if
		// present, else retry the mint once.
		existing, readErr := loadAfterCreateRace(configPath)
		if readErr != nil {
			return nil, readErr
		}
		if existing != nil {
			return existing, nil
		}
	}
	return nil, fmt.Errorf("create node config: %w", fs.ErrExist)
}

// PersistPosition stores a live position fix into the node config so the
// next boot publishes it. The file is storage, not an interface: live
// updates arrive over IPC and call this; nothing polls the file back.
// Load-modify-write preserves anchors, the anchor flag, and identity, and
// the whole cycle is serialized so concurrent persists cannot interleave.
//
// Single-writer expectation: nodeConfigMu serializes writers in this
// process only. Across processes the daemon is the writer (live fixes
// arrive over its IPC), so provisioning that rewrites the config
// (daemon startup flags such as --anchor and --mqtt-broker) must run
// with the daemon stopped; a concurrent provisioning write and a
// daemon persist can lose one update.
func PersistPosition(lat, lon float64) error {
	nodeConfigMu.Lock()
	defer nodeConfigMu.Unlock()

	config, err := loadOrCreateNodeConfigLocked()
	if err != nil {
		return err
	}
	config.Position = &geo.Point{Lat: lat, Lon: lon}
	return writeNodeConfigLocked(config)
}

// UpdateNodeConfig atomically persists config and returns it. The write
// goes to a temp file in the same directory, is fsynced, then renamed over
// the config path (dir fsynced after), so a crash never leaves a torn or
// empty config behind.
//
// Single-writer expectation: this load-modify-write cycle is serialized
// by nodeConfigMu in this process only, with no cross-process lock. The
// daemon is the config writer while it runs (PersistPosition over IPC);
// provisioning edits (daemon startup flags) must run with the daemon
// stopped, or a concurrent daemon persist can silently overwrite them.
func UpdateNodeConfig(config *NodeConfig) (*NodeConfig, error) {
	nodeConfigMu.Lock()
	defer nodeConfigMu.Unlock()

	err := writeNodeConfigLocked(config)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// writeNodeConfigLocked validates and atomically replaces the config file.
// Callers hold nodeConfigMu.
func writeNodeConfigLocked(config *NodeConfig) error {
	err := validateNodeConfig(config)
	if err != nil {
		return err
	}
	configPath, err := getNodeConfigPath()
	if err != nil {
		return err
	}
	return installNodeConfigFile(configPath, config, false)
}

// installNodeConfigFile writes config to a temp file in the config dir,
// fsyncs it, then installs it at configPath. With linkOnly the install is
// os.Link, which fails with ErrExist instead of overwriting; otherwise it
// is an atomic rename. The temp file is removed on every failure path.
func installNodeConfigFile(configPath string, config *NodeConfig, linkOnly bool) error {
	return installNodeConfigFileSyncing(configPath, config, linkOnly, syncNodeConfigDir)
}

// installNodeConfigFileSyncing is installNodeConfigFile with the
// directory sync injected for tests. Once the link or rename has
// installed the config, a directory-sync failure is not an install
// failure: the new config is already visible to every reader in this
// boot, and only its crash durability is weakened (a power loss could
// still lose the rename). Reporting failure there would make callers
// such as the PersistPosition IPC handler answer 500 and apply
// nothing for a write that actually landed, so sync failure after a
// successful install returns success.
func installNodeConfigFileSyncing(configPath string, config *NodeConfig, linkOnly bool, syncDir func(string) error) error {
	data, err := json.MarshalIndent(config, "", " ")
	if err != nil {
		return fmt.Errorf("encode node config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(filepath.Clean(configPath))
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create node config temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup; gone after install
	}()
	err = tmp.Chmod(0o600)
	if err != nil {
		_ = tmp.Close() //nolint:errcheck // close after failed chmod
		return fmt.Errorf("chmod node config temp: %w", err)
	}
	_, err = tmp.Write(data)
	if err != nil {
		_ = tmp.Close() //nolint:errcheck // close after failed write
		return fmt.Errorf("write node config temp: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		_ = tmp.Close() //nolint:errcheck // close after failed sync
		return fmt.Errorf("sync node config temp: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		return fmt.Errorf("close node config temp: %w", err)
	}

	if linkOnly {
		err = os.Link(tmpName, filepath.Clean(configPath))
	} else {
		err = os.Rename(tmpName, filepath.Clean(configPath))
	}
	if err != nil {
		return fmt.Errorf("install node config: %w", err)
	}
	// Post-install directory sync: failure weakens crash durability
	// only (see the doc comment), so it must not fail the install.
	_ = syncDir(dir) //nolint:errcheck // durability caveat documented above; install already landed
	return nil
}

// syncNodeConfigDir fsyncs dir so the config install survives a crash.
func syncNodeConfigDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is the fixed node config directory
	if err != nil {
		return fmt.Errorf("open node config dir: %w", err)
	}
	err = f.Sync()
	if err != nil {
		_ = f.Close() //nolint:errcheck // close after failed sync
		return fmt.Errorf("sync node config dir: %w", err)
	}
	err = f.Close()
	if err != nil {
		return fmt.Errorf("close node config dir: %w", err)
	}
	return nil
}
