// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package registry runs a blob-backed OCI distribution registry on loopback.
//
// Each Concord node serves file artifacts
// from localhost so workloads pull without external network access.
// Content is content addressed by sha256 digest in a blob store under
// the config root zot/blobs (historic name kept for data compat).
// Peer sync lives in peersync; this package only serves the local HTTP
// surface.
// Wire stays monolithic OCI for compat: HEAD and GET blobs, POST
// uploads with digest query, PUT and GET manifests, GET tags list.
// Clients use 127.0.0.1 loopback. Start binds 0.0.0.0 on Port so peers
// sync over the mesh on the same port; the bind is intentional.
// Status codes follow distribution conventions: 200 on hit, 201 on
// upload or manifest put, 400 on bad digest or tag, 404 on unknown blob
// or manifest, 405 on resumed upload or bad method, 413 over size caps,
// 500 on store failure.
// Trust: any mesh member that can reach the port can push blobs and
// move tags. Tags stay mutable so image updates and sync replication
// can republish a tag. Every overwrite that points a tag at a
// different digest logs at Warn with repo, tag, old digest, and new
// digest.
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/configdir"
	"github.com/podomy/concord/internal/logs"

	"github.com/podomy/concord/internal/blob"
	"github.com/podomy/concord/internal/peerdiscovery"
)

// Port is the TCP port the embedded registry listens on.
// It is a variable so tests and deployments can override it.
var Port = 8444

// maxManifestBytes caps manifest PUT and GET bodies.
const maxManifestBytes = 16 << 20

// maxBlobBytes caps one blob upload or raw blob fetch. It matches
// transport maxBlobFetchBytes and peersync maxBlobRawBytes so no
// single blob can exhaust disk. Chunked blobs stream via OpenBlob
// and never sit fully in RAM.
const maxBlobBytes = 32 << 30

// MaxBlobBytes is the exported blob size cap so CLI file pushes can
// reject oversize locals before reading them.
const MaxBlobBytes = maxBlobBytes

// maxConcurrentDownloads bounds simultaneous blob downloads. Excess
// downloads fail fast with 503 instead of consuming goroutines and
// file descriptors behind slow readers.
const maxConcurrentDownloads = 8

// registryAuthHeader is the credential header non-loopback peer
// sync presents. It is derived from the fleet gossip key (see
// peerdiscovery.RegistryToken), so only provisioned nodes hold it.
const registryAuthHeader = "X-Concord-Registry-Token"

// transferProgressWindow bounds how long a blob transfer may stall
// between chunks before its connection deadline fires. Each chunk
// read or write refreshes it, so slow-but-progressing transfers of
// any total size survive while trickling peers time out.
const transferProgressWindow = 30 * time.Second

// maxConcurrentUploads bounds simultaneous monolithic blob uploads.
// The semaphore keeps large temp files and rename churn flat under
// burst push load. Excess uploads fail fast with 503.
const maxConcurrentUploads = 4

// uploadSlots is the package-level semaphore for blob uploads.
var uploadSlots = make(chan struct{}, maxConcurrentUploads)

// maxConcurrentManifestPuts bounds simultaneous manifest PUTs. The
// body is capped at 10MB, so the bound only caps JSON parse and store
// churn, keeping small PUTs from sharing the bulk-upload slots.
const maxConcurrentManifestPuts = 8

// manifestSlots is the package-level semaphore for manifest PUTs.
var manifestSlots = make(chan struct{}, maxConcurrentManifestPuts)

// maxConcurrentManifestGets bounds simultaneous manifest GETs. Each GET
// loads up to maxManifestBytes, so the bound keeps concurrent loads flat
// like the upload and PUT slots. Excess GETs fail fast with 503.
const maxConcurrentManifestGets = 8

// manifestGetSlots is the package-level semaphore for manifest GETs.
var manifestGetSlots = make(chan struct{}, maxConcurrentManifestGets)

// ErrAlreadyRunning indicates the registry has already been started.
var ErrAlreadyRunning = errors.New("registry is already running")

// Registry serves the OCI distribution subset over plain HTTP.
type Registry struct {
	srv      *http.Server
	ln       net.Listener
	store    *blob.Store
	logger   *logs.Logger
	nodeID   uuid.UUID
	storeDir string
	// mu guards srv, ln, running, and generation across Start, Stop,
	// and the context shutdown watcher. Shutdown holds mu for its whole
	// duration, so a Start issued in the shutdown window waits on mu
	// instead of racing the old srv/ln assignment. generation
	// increments per Start so a stale watcher from an earlier run
	// cannot stop a later one.
	mu         sync.Mutex
	running    bool
	generation uint64
	// loggerMu guards logger separately from mu: handlers snapshot the
	// logger per log line while a restart swaps it under a run, and
	// shutdown must not block handler logging behind mu.
	loggerMu sync.RWMutex
	// authMu guards authToken: SetAuthToken may run after Start while
	// requests read it per request.
	authMu sync.RWMutex
	// authToken, when set, is required from non-loopback callers.
	// Loopback clients (local SDK and CLI) are the operator's own
	// machine and stay unauthenticated. The loopback bypass trusts
	// the local machine, but host-networked sandbox workloads share
	// that loopback: an untrusted payload can reach this port
	// unauthenticated, move tags, or fill disk with pushes. Tag
	// moves and disk fill from such payloads are the accepted cost;
	// digest-addressed starts stay unaffected because content is
	// verified by digest either way.
	authToken string
	// downloadSem bounds concurrent blob downloads.
	downloadSem chan struct{}
}

// rootDirPath returns the on-disk storage directory for the local registry.
func rootDirPath() (string, error) {
	root, err := configdir.Dir()
	if err != nil {
		return "", fmt.Errorf("get user config directory: %w", err)
	}
	return filepath.Join(root, "zot"), nil
}

// New creates a new Registry backed by a blob store under the shared
// data directory. It does not start serving.
func New(nodeID uuid.UUID) (*Registry, error) {
	root, err := rootDirPath()
	if err != nil {
		return nil, err
	}
	err = os.MkdirAll(root, 0o700)
	if err != nil {
		return nil, fmt.Errorf("create registry directory: %w", err)
	}
	storeDir := filepath.Join(root, "blobs")
	store, err := blob.Open(storeDir)
	if err != nil {
		return nil, fmt.Errorf("open blob store: %w", err)
	}
	return &Registry{
		store:       store,
		nodeID:      nodeID,
		storeDir:    storeDir,
		downloadSem: make(chan struct{}, maxConcurrentDownloads),
	}, nil
}

// SetAuthToken sets the credential required from non-loopback
// callers. Loopback requests stay unauthenticated: they are the
// operator's own machine. An empty token leaves the current credential
// unchanged; with no credential set, non-loopback callers fail closed.
// Safe to call before or after Start: requests read the token per
// request under lock.
func (r *Registry) SetAuthToken(token []byte) {
	if len(token) == 0 {
		return
	}
	r.authMu.Lock()
	defer r.authMu.Unlock()
	r.authToken = hex.EncodeToString(token)
}

// getAuthToken returns the current registry credential.
func (r *Registry) getAuthToken() string {
	r.authMu.RLock()
	defer r.authMu.RUnlock()
	return r.authToken
}

// setLogger installs logger as the registry logger for one run.
func (r *Registry) setLogger(logger *logs.Logger) {
	r.loggerMu.Lock()
	defer r.loggerMu.Unlock()
	r.logger = logger
}

// currentLogger snapshots the logger installed for the current run.
// Handlers log through the snapshot so a restart swapping the logger
// never races a handler read of the mutable field. The result may be
// nil before the first Start; every Logger method tolerates nil.
func (r *Registry) currentLogger() *logs.Logger {
	r.loggerMu.RLock()
	defer r.loggerMu.RUnlock()
	return r.logger
}

// wrapAuth rejects non-loopback requests that do not present the
// registry token. Digest verification protects integrity either
// way; this gate protects push authorization and blob confidentiality
// from anyone who can merely route to the port. Loopback requests
// bypass the token because they come from the operator's own machine
// (local SDK and CLI), but the bypass trusts the whole loopback:
// host-networked sandbox workloads share it, so an untrusted payload
// can move tags or fill disk unauthenticated. Digest-addressed
// starts are unaffected either way, since content is verified by
// digest before use.
func (r *Registry) wrapAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if isLoopbackRemote(req.RemoteAddr) {
			next.ServeHTTP(w, req)
			return
		}
		token := r.getAuthToken()
		if token == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "registry token required")
			return
		}
		got := req.Header.Get(registryAuthHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "registry token required")
			return
		}
		next.ServeHTTP(w, req)
	})
}

// isLoopbackRemote reports whether a request remote address is loopback.
func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// deadlineReader refreshes the connection read deadline on every
// chunk so trickling uploads time out while progressing ones do not.
type deadlineReader struct {
	r  io.Reader
	rc *http.ResponseController
}

// Read refreshes the read deadline, then reads one chunk.
func (d *deadlineReader) Read(p []byte) (int, error) {
	_ = d.rc.SetReadDeadline(time.Now().Add(transferProgressWindow)) //nolint:errcheck // best-effort deadline refresh on non-TCP conns
	n, err := d.r.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		return n, fmt.Errorf("registry read: %w", err)
	}
	return n, nil
}

// deadlineWriter refreshes the connection write deadline on every
// chunk so slow-reader downloads time out while progressing ones do not.
type deadlineWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

// Write refreshes the write deadline, then writes one chunk.
func (d *deadlineWriter) Write(p []byte) (int, error) {
	_ = d.rc.SetWriteDeadline(time.Now().Add(transferProgressWindow)) //nolint:errcheck // best-effort deadline refresh on non-TCP conns
	n, err := d.w.Write(p)
	if err != nil {
		return n, fmt.Errorf("registry write: %w", err)
	}
	return n, nil
}

// Store exposes the underlying content store for peer sync.
func (r *Registry) Store() *blob.Store {
	return r.store
}

// Start binds all interfaces and serves in the background. Loopback
// clients use 127.0.0.1 and peer sync dials this same port from other
// nodes, so the 0.0.0.0 bind is intentional. The auth wrapper is always
// installed so a token set after Start still applies and an empty token
// fails closed for non-loopback callers. When ctx is cancelled the
// server shuts down. Serve, peer monitoring, and the shutdown watcher
// join the caller's WaitGroup so shutdown drains them before dependents
// close. A nil WaitGroup, or a second Start while running, fails before
// anything listens.
func (r *Registry) Start(ctx context.Context, memberService *peerdiscovery.MemberService, logger *logs.Logger, bg *sync.WaitGroup) error {
	if bg == nil {
		return errors.New("start registry: nil WaitGroup") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	if logger == nil {
		logger = logs.NewNop()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return fmt.Errorf("%w", ErrAlreadyRunning)
	}
	r.setLogger(logger)
	mux := http.NewServeMux()
	mux.HandleFunc("/v2", r.serveV2)
	mux.HandleFunc("/v2/", r.serveV2)
	// ReadHeaderTimeout bounds header reads. ReadTimeout is zero so
	// large blob uploads are not cut mid body. The request context
	// bounds the transfer instead. WriteTimeout is unset so GB blob
	// downloads over slow links are not cut. IdleTimeout reaps idle
	// keep-alives.
	srv := &http.Server{
		Addr:              "0.0.0.0:" + strconv.Itoa(Port),
		Handler:           r.wrapAuth(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
	}
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen registry: %w", err)
	}
	// Track server and listener so shutdown closes them even if it runs
	// before Serve registers the listener: Server.Shutdown only closes
	// tracked listeners.
	r.srv = srv
	r.ln = ln
	r.running = true
	r.generation++
	generation := r.generation
	bg.Go(func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("registry serve", logs.Error(err))
		}
	})
	bg.Go(func() {
		r.monitorPeers(ctx, memberService, logger)
	})
	bg.Go(func() {
		<-ctx.Done()
		r.shutdownGeneration(ctx, generation)
	})
	return nil
}

// shutdownGeneration stops the run identified by generation, if it is
// still the current run, with a timeout derived from ctx. Caller ctx may
// already be cancelled, so WithoutCancel isolates the timeout. Blob
// transfers are unbounded by design, so shutdown abandons in-flight
// uploads and downloads past the bound: the content protocol is
// idempotent and the peer retries. Five seconds stays because no bound
// covers a gigabyte transfer; waiting longer would stall shutdown, not
// save work. A stale generation or a stopped registry consumes nothing,
// so a Stop before Start never disables a later run's shutdown. The
// lock is held across shutdownServer, mirroring the IPC server: a
// Start issued while shutdown runs waits on mu and only then rebinds,
// instead of racing the old srv/ln still being torn down. running
// flips only after the listener is closed, for the same reason.
func (r *Registry) shutdownGeneration(ctx context.Context, generation uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running || r.generation != generation {
		return
	}
	srv, ln := r.srv, r.ln
	r.shutdownServer(ctx, srv, ln)
	r.running = false
}

// shutdown stops the current run, if any. It is the generation-aware
// shutdownGeneration without a caller-supplied generation, for Stop.
func (r *Registry) shutdown(ctx context.Context) {
	r.mu.Lock()
	generation := r.generation
	r.mu.Unlock()
	r.shutdownGeneration(ctx, generation)
}

// shutdownServer shuts down one captured server and listener pair.
func (r *Registry) shutdownServer(ctx context.Context, srv *http.Server, ln net.Listener) {
	timeoutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := srv.Shutdown(timeoutCtx)
	if err != nil {
		_ = srv.Close() //nolint:errcheck // fallback close on shutdown error
	}
	if ln != nil {
		_ = ln.Close() //nolint:errcheck // covers pre-Serve shutdown race; Serve close is idempotent
	}
}

// Stop shuts down the registry server. Safe to call multiple times,
// including before Start (a no-op that consumes nothing).
// Stop has no caller ctx, so it uses Background with a timeout.
// Start passes its ctx to shutdownGeneration so cancellation values propagate.
// Background is intentional here because Stop is called from defer
// and from a goroutine where the request ctx is already done, and
// Shutdown requires a live ctx with timeout.
func (r *Registry) Stop() {
	r.shutdown(context.Background())
}

// reloadSyncConfig notes the current peer set. Blob sync itself lives
// in peersync; the registry only records membership for its logs.
func (r *Registry) reloadSyncConfig(nodes []peerdiscovery.Node) {
	peers := 0
	for _, n := range nodes {
		if n.ID == r.nodeID {
			continue
		}
		peers++
	}
	r.currentLogger().Debug("registry peers", logs.Int("peers", peers))
}

// monitorPeers polls the member service and notes membership changes.
func (r *Registry) monitorPeers(ctx context.Context, memberService *peerdiscovery.MemberService, logger *logs.Logger) {
	if memberService == nil {
		return
	}
	if logger == nil {
		logger = logs.NewNop()
	}
	var previous []peerdiscovery.Node
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		current, err := memberService.Members()
		if err != nil {
			logger.Error("member service", logs.Error(err))
			continue
		}
		if !nodesEqual(previous, current) {
			logger.Info("peer list changed", logs.Int("peers", len(current)))
			r.reloadSyncConfig(current)
			previous = current
		}
	}
}

// nodesEqual compares two node slices for equality (order-independent).
func nodesEqual(a, b []peerdiscovery.Node) bool {
	if len(a) != len(b) {
		return false
	}
	seen := nodeIDSet(a)
	for _, n := range b {
		_, ok := seen[n.ID]
		if !ok {
			return false
		}
	}
	return true
}

// nodeIDSet builds a set of node IDs for membership comparison.
func nodeIDSet(nodes []peerdiscovery.Node) map[uuid.UUID]struct{} {
	m := make(map[uuid.UUID]struct{}, len(nodes))
	for _, n := range nodes {
		m[n.ID] = struct{}{}
	}
	return m
}

// ociError is one entry in the distribution error envelope.
type ociError struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// writeError renders a distribution style error envelope.
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body, err := json.Marshal(map[string][]ociError{"errors": {{Code: code, Message: message}}}) //nolint:errchkjson // checked for symmetry with fallible encoders
	if err != nil {
		_, _ = w.Write([]byte(`{"errors":[{"code":"UNKNOWN"}]}`)) //nolint:errcheck // fallback error body
		return
	}
	_, _ = w.Write(body) //nolint:errcheck // best effort error body
}

// isLowerAlnum reports whether c is a-z or 0-9.
func isLowerAlnum(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	return c >= '0' && c <= '9'
}

// isRepoChar reports whether c is allowed inside a repo segment.
func isRepoChar(c byte) bool {
	if isLowerAlnum(c) {
		return true
	}
	return c == '.' || c == '_' || c == '-'
}

// isTagChar reports whether c is allowed in a tag.
func isTagChar(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	if c >= 'A' && c <= 'Z' {
		return true
	}
	if c >= '0' && c <= '9' {
		return true
	}
	return c == '_' || c == '.' || c == '-'
}

// isHexDigit reports whether c is hex in any case.
func isHexDigit(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	if c >= 'a' && c <= 'f' {
		return true
	}
	return c >= 'A' && c <= 'F'
}

// isLowerHexDigit reports whether c is lower case hex.
func isLowerHexDigit(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	return c >= 'a' && c <= 'f'
}

// isHexString reports whether s is all hex digits in any case.
func isHexString(s string) bool {
	for i := range len(s) {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

// isLowerHexString reports whether s is all lower case hex digits.
func isLowerHexString(s string) bool {
	for i := range len(s) {
		if !isLowerHexDigit(s[i]) {
			return false
		}
	}
	return true
}

// hasValidRepoChars reports whether s uses only repo chars.
func hasValidRepoChars(s string) bool {
	for i := range len(s) {
		if !isRepoChar(s[i]) {
			return false
		}
	}
	return true
}

// hasValidTagChars reports whether s uses only tag chars.
func hasValidTagChars(s string) bool {
	for i := range len(s) {
		if !isTagChar(s[i]) {
			return false
		}
	}
	return true
}

// parseDigest normalizes s to lowercase sha256 hex form. Uppercase hex
// is accepted then lowercased, then strictly validated so the store
// key is always canonical lowercase as blob.Store requires.
func parseDigest(s string) (string, bool) {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok {
		return "", false
	}
	if len(hexPart) != 64 {
		return "", false
	}
	if !isHexString(hexPart) {
		return "", false
	}
	return "sha256:" + strings.ToLower(hexPart), true
}

// validRepoSegment reports whether s is one path segment of a repo name.
func validRepoSegment(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > 128 {
		return false
	}
	if !isLowerAlnum(s[0]) {
		return false
	}
	return hasValidRepoChars(s)
}

// validRepo reports whether repo is a safe repository path.
func validRepo(repo string) bool {
	if repo == "" {
		return false
	}
	if len(repo) > 255 {
		return false
	}
	if repo != path.Clean(repo) {
		return false
	}
	if strings.Contains(repo, "..") {
		return false
	}
	for part := range strings.SplitSeq(repo, "/") {
		if !validRepoSegment(part) {
			return false
		}
	}
	return true
}

// validTag reports whether tag is a safe OCI tag.
func validTag(tag string) bool {
	if tag == "" {
		return false
	}
	if len(tag) > 128 {
		return false
	}
	return hasValidTagChars(tag)
}

// isHexTag reports whether s is 64 hex digits in any case.
func isHexTag(s string) bool {
	if len(s) != 64 {
		return false
	}
	return isHexString(s)
}

// splitRef sorts a manifest reference into digest or tag form. Hex tags
// normalize to lowercase so sync hex tags match peersync cleanDigests.
func splitRef(ref string) (string, string, bool, bool) {
	if strings.Contains(ref, ":") {
		digest, ok := parseDigest(ref)
		if !ok {
			return "", "", true, false
		}
		return digest, "", true, true
	}
	if !validTag(ref) {
		return "", "", false, false
	}
	if isHexTag(ref) {
		return "", strings.ToLower(ref), false, true
	}
	return "", ref, false, true
}

// manifestContentType picks the response media type for stored bytes.
func manifestContentType(raw []byte) string {
	var doc struct {
		MediaType string           `json:"mediaType"`
		Manifests []map[string]any `json:"manifests,omitempty"`
	}
	err := json.Unmarshal(raw, &doc)
	if err != nil {
		return "application/vnd.oci.image.manifest.v1+json"
	}
	if doc.MediaType != "" {
		return doc.MediaType
	}
	if len(doc.Manifests) > 0 {
		return "application/vnd.oci.image.index.v1+json"
	}
	return "application/vnd.oci.image.manifest.v1+json"
}

// cutUploadsRepo strips a trailing blobs uploads suffix.
func cutUploadsRepo(rest string) (string, bool) {
	repo, ok := strings.CutSuffix(rest, "/blobs/uploads")
	if ok {
		return repo, true
	}
	repo, ok = strings.CutSuffix(rest, "/blobs/uploads/")
	if ok {
		return repo, true
	}
	return "", false
}

// cutTagsRepo strips a trailing tags list suffix.
func cutTagsRepo(rest string) (string, bool) {
	repo, ok := strings.CutSuffix(rest, "/tags/list")
	if ok {
		return repo, true
	}
	return "", false
}

// isResumedUpload reports whether rest targets a resumed upload chunk.
func isResumedUpload(rest string) bool {
	idx := strings.LastIndex(rest, "/blobs/uploads/")
	if idx < 0 {
		return false
	}
	tail := rest[idx+len("/blobs/uploads/"):]
	return tail != ""
}

// serveV2 routes one registry request to its handler. The repo may
// contain slashes and even segments like blobs or manifests, so the
// route marker closest to the end wins. Uploads and tags match by
// suffix; blobs and manifests match by the rightmost marker with a
// slash free tail, falling back to the other marker when the
// rightmost tail is not slash free.
func (r *Registry) serveV2(w http.ResponseWriter, req *http.Request) {
	p := req.URL.Path
	if p == "/v2" || p == "/v2/" {
		r.servePing(w, req)
		return
	}
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown route")
		return
	}
	if rest == "" {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown route")
		return
	}
	if r.serveV2Special(w, req, rest) {
		return
	}
	r.serveV2BlobOrManifest(w, req, rest)
}

// serveV2Special handles uploads, resumed uploads, and tags list.
// It reports whether the request was handled.
func (r *Registry) serveV2Special(w http.ResponseWriter, req *http.Request, rest string) bool {
	repo, ok := cutUploadsRepo(rest)
	if ok {
		r.serveBlobUpload(w, req, repo)
		return true
	}
	if isResumedUpload(rest) {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "resumed uploads not supported, use monolithic POST with digest")
		return true
	}
	repo, ok = cutTagsRepo(rest)
	if ok {
		r.serveTagsList(w, req, repo)
		return true
	}
	return false
}

// serveV2BlobOrManifest routes blob and manifest paths by rightmost marker.
func (r *Registry) serveV2BlobOrManifest(w http.ResponseWriter, req *http.Request, rest string) {
	idxBlobs := strings.LastIndex(rest, "/blobs/")
	idxManifests := strings.LastIndex(rest, "/manifests/")
	if idxBlobs < 0 && idxManifests < 0 {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown route")
		return
	}
	if idxManifests > idxBlobs {
		r.serveV2ManifestFirst(w, req, rest, idxBlobs, idxManifests)
		return
	}
	r.serveV2BlobFirst(w, req, rest, idxBlobs, idxManifests)
}

// serveV2ManifestFirst handles routes where the manifest marker is rightmost.
func (r *Registry) serveV2ManifestFirst(w http.ResponseWriter, req *http.Request, rest string, idxBlobs, idxManifests int) {
	repoM := rest[:idxManifests]
	refM := rest[idxManifests+len("/manifests/"):]
	if isSlashFreeRef(refM) {
		r.serveManifest(w, req, repoM, refM)
		return
	}
	if idxBlobs < 0 {
		r.serveManifest(w, req, repoM, refM)
		return
	}
	repoB, remB := splitBlobRest(rest, idxBlobs)
	if isSlashFreeRef(remB) {
		r.serveBlob(w, req, repoB, remB)
		return
	}
	r.serveManifest(w, req, repoM, refM)
}

// serveV2BlobFirst handles routes where the blob marker is rightmost.
func (r *Registry) serveV2BlobFirst(w http.ResponseWriter, req *http.Request, rest string, idxBlobs, idxManifests int) {
	repoB, remB := splitBlobRest(rest, idxBlobs)
	if isSlashFreeRef(remB) {
		r.serveBlob(w, req, repoB, remB)
		return
	}
	if idxManifests < 0 {
		r.serveBlob(w, req, repoB, remB)
		return
	}
	repoM := rest[:idxManifests]
	refM := rest[idxManifests+len("/manifests/"):]
	if isSlashFreeRef(refM) {
		r.serveManifest(w, req, repoM, refM)
		return
	}
	r.serveBlob(w, req, repoB, remB)
}

// isSlashFreeRef reports whether ref is a non-empty single path segment.
func isSlashFreeRef(ref string) bool {
	if ref == "" {
		return false
	}
	return !strings.Contains(ref, "/")
}

// splitBlobRest splits rest at the blob marker index.
func splitBlobRest(rest string, idxBlobs int) (string, string) {
	repo := rest[:idxBlobs]
	rem := rest[idxBlobs+len("/blobs/"):]
	return repo, rem
}

// servePing answers the registry version check.
func (r *Registry) servePing(w http.ResponseWriter, req *http.Request) {
	defer req.Body.Close() //nolint:errcheck // close request body, no content needed
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(http.StatusOK)
	if req.Method == http.MethodGet {
		_, _ = w.Write([]byte("{}")) //nolint:errcheck // best effort version body
	}
}

// checkUploadRequest validates method, repo, digest, and size header.
func checkUploadRequest(w http.ResponseWriter, req *http.Request, repo string) (string, bool) {
	if req.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "resumed uploads not supported, use monolithic POST with digest")
		return "", false
	}
	if !validRepo(repo) {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown repository")
		return "", false
	}
	digest, ok := parseDigest(req.URL.Query().Get("digest"))
	if !ok {
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "missing or invalid digest")
		return "", false
	}
	if req.ContentLength > maxBlobBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "blob too large")
		return "", false
	}
	return digest, true
}

// tryAcquireUploadSlot takes one upload slot without blocking.
// Excess uploads fail fast with 503 so bursts shed load.
func tryAcquireUploadSlot(w http.ResponseWriter) bool {
	select {
	case uploadSlots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusServiceUnavailable, "BLOB_UPLOAD_INVALID", "too many uploads")
		return false
	}
}

// releaseUploadSlot frees one upload slot.
func releaseUploadSlot() {
	<-uploadSlots
}

// tryAcquireManifestSlot takes one manifest PUT slot without blocking.
// Manifest bodies are capped at 10MB, so the slot only bounds parse
// and store churn apart from bulk-upload slots. Excess PUTs fail fast
// with 503.
func tryAcquireManifestSlot(w http.ResponseWriter) bool {
	select {
	case manifestSlots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusServiceUnavailable, "MANIFEST_INVALID", "too many manifests")
		return false
	}
}

// releaseManifestSlot frees one manifest PUT slot.
func releaseManifestSlot() {
	<-manifestSlots
}

// checkUploadDisk fails 413 early when free space cannot hold the
// declared body. Unknown lengths require one manifest worth of free
// space; declared lengths compare directly against free bytes. Statfs
// failure fails open so a transient stat error never blocks uploads.
func checkUploadDisk(w http.ResponseWriter, dir string, contentLength int64) bool {
	var st syscall.Statfs_t
	err := syscall.Statfs(dir, &st)
	if err != nil {
		return true
	}
	if st.Bsize <= 0 {
		return true
	}
	free := st.Bavail * uint64(st.Bsize)
	var want uint64
	if contentLength < 0 {
		want = uint64(maxManifestBytes)
	} else {
		want = uint64(contentLength)
	}
	if want > free {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "insufficient disk space")
		return false
	}
	return true
}

// checkManifestPutDisk fails a manifest PUT early when the declared body
// exceeds the manifest cap or free space cannot hold it. Unknown lengths
// require one manifest worth of free space via checkUploadDisk, matching
// the blob upload guard. Status matches readManifestBody so early and
// late rejections agree on 413.
func checkManifestPutDisk(w http.ResponseWriter, r *Registry, req *http.Request) bool {
	if req.ContentLength > maxManifestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
		return false
	}
	dir := r.storeDirFor()
	if dir == "" {
		writeError(w, http.StatusInternalServerError, "MANIFEST_INVALID", "store dir")
		return false
	}
	return checkUploadDisk(w, dir, req.ContentLength)
}

// createUploadTemp creates a temp file for one upload in dir.
func createUploadTemp(w http.ResponseWriter, dir string) (*os.File, string, bool) {
	tmp, err := os.CreateTemp(dir, ".tmp-upload-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "temp file")
		return nil, "", false
	}
	return tmp, tmp.Name(), true
}

// uploadProgressInterval bounds streaming between disk space rechecks so
// an unknown-length upload notices a filling disk before the final byte.
// checkUploadDisk only guarantees one manifest worth of free space for
// unknown lengths, so a multi-gigabyte body can still exhaust the disk.
const uploadProgressInterval = 4 << 20

// uploadReserveBytes is the free-space floor kept while streaming an
// upload. Dropping below it fails the upload 413 so the final rename and
// fsync still have headroom.
const uploadReserveBytes = 1 << 20

// errUploadNoSpace marks disk exhaustion mid-upload. It maps to 413,
// unlike other stream errors which map to 400.
var errUploadNoSpace = errors.New("insufficient disk space")

// progressWriter counts bytes into dst and rechecks disk space every
// interval. It translates ENOSPC from the underlying write into
// errUploadNoSpace so the caller can fail 413 instead of 400.
type progressWriter struct {
	dst       *os.File
	written   int64
	nextCheck int64
	// check rechecks disk space; checkTempSpace in production, swapped
	// in tests to simulate a full disk without filling one.
	check func(string) error
}

// writeChunk writes p and rechecks disk space when due.
func (w *progressWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return n, fmt.Errorf("write upload temp: %w", errUploadNoSpace)
		}
		return n, fmt.Errorf("write upload temp: %w", err)
	}
	w.written += int64(n)
	if w.written < w.nextCheck {
		return n, nil
	}
	w.nextCheck = w.written + uploadProgressInterval
	derr := w.check(w.dst.Name())
	if derr != nil {
		return n, derr
	}
	return n, nil
}

// checkTempSpace reports errUploadNoSpace when the filesystem holding
// tmpName keeps less than uploadReserveBytes free. Statfs failure fails
// open so a transient stat error never aborts a healthy upload.
func checkTempSpace(tmpName string) error {
	var st syscall.Statfs_t
	statErr := syscall.Statfs(tmpName, &st)
	if statErr == nil && st.Bsize > 0 && st.Bavail*uint64(st.Bsize) < uploadReserveBytes {
		return fmt.Errorf("upload temp filesystem full: %w", errUploadNoSpace)
	}
	return nil
}

// copyUploadBody streams the request body to tmp and verifies the digest.
// It closes tmp on all paths and reports whether the body was accepted.
// The temp file is caller owned: serveBlobUpload removes it on every path,
// so this function only closes. The 32GB cap (maxBlobBytes) is enforced at
// the LimitReader below plus the post-copy size recheck; periodic statfs
// rechecks guard unknown lengths that passed the small initial disk check.
// ENOSPC maps to 413, other stream errors to 400.
func copyUploadBody(w http.ResponseWriter, req *http.Request, tmp *os.File, digest string) bool {
	sum := sha256.New()
	pw := &progressWriter{dst: tmp, nextCheck: uploadProgressInterval, check: checkTempSpace}
	body := &deadlineReader{r: req.Body, rc: http.NewResponseController(w)}
	_ = body.rc.SetReadDeadline(time.Now().Add(transferProgressWindow)) //nolint:errcheck // best-effort on non-TCP conns (tests)
	n, err := io.Copy(pw, io.TeeReader(io.LimitReader(body, maxBlobBytes+1), sum))
	if err != nil {
		_ = tmp.Close() //nolint:errcheck // close error folded into read error
		if errors.Is(err, errUploadNoSpace) {
			writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "insufficient disk space")
			return false
		}
		writeError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "read upload body")
		return false
	}
	if n > maxBlobBytes {
		_ = tmp.Close() //nolint:errcheck // close before cleanup
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "blob too large")
		return false
	}
	computed := "sha256:" + hex.EncodeToString(sum.Sum(nil))
	if computed != digest {
		_ = tmp.Close() //nolint:errcheck // close before cleanup
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
		return false
	}
	err = tmp.Sync()
	if err != nil {
		_ = tmp.Close() //nolint:errcheck // close before cleanup
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "sync temp file")
		return false
	}
	err = tmp.Close()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "close temp file")
		return false
	}
	err = req.Context().Err()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "context cancelled")
		return false
	}
	return true
}

// storeSmallUpload stores a small temp file via the capped store call.
func (r *Registry) storeSmallUpload(w http.ResponseWriter, ctx context.Context, digest, tmpName string) bool {
	data, err := os.ReadFile(tmpName) //nolint:gosec // tmp file created by this upload in store dir
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "read temp file")
		return false
	}
	err = r.store.PutRaw(ctx, digest, data)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "store blob")
		return false
	}
	return true
}

// storeLargeUpload installs a large temp file by rename. A digest
// mismatch fails 400 without installing; other install errors stay 500.
func (r *Registry) storeLargeUpload(w http.ResponseWriter, digest, tmpName string) bool {
	err := r.installRawVerified(tmpName, digest)
	if err != nil {
		if errors.Is(err, errRawHashMismatch) {
			writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
			return false
		}
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "store blob")
		return false
	}
	return true
}

// commitUpload stats tmpName and stores it, then answers 201.
func (r *Registry) commitUpload(w http.ResponseWriter, req *http.Request, repo, digest, tmpName string) {
	info, err := os.Stat(tmpName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "stat temp file")
		return
	}
	if info.Size() > maxBlobBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "blob too large")
		return
	}
	if info.Size() <= maxManifestBytes {
		if !r.storeSmallUpload(w, req.Context(), digest, tmpName) {
			return
		}
	} else {
		if !r.storeLargeUpload(w, digest, tmpName) {
			return
		}
	}
	w.Header().Set("Location", "/v2/"+repo+"/blobs/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

// serveBlobUpload stores one monolithic blob upload addressed by digest.
// The body streams to a temp file inside the store dir with flat memory.
// Small blobs use PutRaw. Large blobs install via rename to avoid RAM
// then re-hash the installed file, so verification is not bypassed.
// The store has no streaming ingest, so the large path writes the raw
// file layout directly. Resumed uploads are not supported.
func (r *Registry) serveBlobUpload(w http.ResponseWriter, req *http.Request, repo string) {
	defer req.Body.Close() //nolint:errcheck // close upload body after read
	digest, ok := checkUploadRequest(w, req, repo)
	if !ok {
		return
	}
	if !tryAcquireUploadSlot(w) {
		return
	}
	defer releaseUploadSlot()
	dir := r.storeDirFor()
	if dir == "" {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "store dir")
		return
	}
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "BLOB_UPLOAD_INVALID", "temp dir")
		return
	}
	if !checkUploadDisk(w, dir, req.ContentLength) {
		return
	}
	tmp, tmpName, ok := createUploadTemp(w, dir)
	if !ok {
		return
	}
	defer func() {
		_ = os.Remove(tmpName) //nolint:errcheck // best effort temp cleanup
	}()
	if !copyUploadBody(w, req, tmp, digest) {
		return
	}
	r.commitUpload(w, req, repo, digest, tmpName)
}

// checkBlobRequest validates method, repo, and digest for blob fetch.
func checkBlobRequest(w http.ResponseWriter, req *http.Request, repo, remainder string) (string, bool) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return "", false
	}
	if !validRepo(repo) {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown repository")
		return "", false
	}
	if strings.Contains(remainder, "/") {
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
		return "", false
	}
	digest, ok := parseDigest(remainder)
	if !ok {
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
		return "", false
	}
	return digest, true
}

// serveBlob answers blob HEAD and GET by digest. Chunked roots stream
// via OpenBlob with flat memory. Raw blobs stream from the raw file
// with flat memory. Only blobs over maxBlobBytes return 413.
func (r *Registry) serveBlob(w http.ResponseWriter, req *http.Request, repo, remainder string) {
	defer req.Body.Close() //nolint:errcheck // close request body, GET has none
	digest, ok := checkBlobRequest(w, req, repo, remainder)
	if !ok {
		return
	}
	if req.Method == http.MethodHead {
		r.serveBlobHead(w, digest)
		return
	}
	if r.downloadSem != nil {
		select {
		case r.downloadSem <- struct{}{}:
			defer func() { <-r.downloadSem }()
		case <-req.Context().Done():
			return
		default:
			writeError(w, http.StatusServiceUnavailable, "BLOB_BUSY", "too many concurrent downloads")
			return
		}
	}
	rc, size, err := r.store.OpenBlob(digest)
	if err == nil {
		r.writeChunkedBlob(w, rc, digest, size)
		return
	}
	r.serveRawGet(w, digest)
}

// writeChunkedBlob streams a chunked blob with headers. A mid-stream
// verification failure aborts the connection like serveRawLarge: headers
// already committed 200, so the status cannot change and the client must
// treat a body short of Content-Length as failure and retry. Its own
// digest check fails the same way when it fetched a full corrupt body.
func (r *Registry) writeChunkedBlob(w http.ResponseWriter, rc io.ReadCloser, digest string, size int64) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	dw := &deadlineWriter{w: w, rc: http.NewResponseController(w)}
	_, err := io.Copy(dw, rc)
	_ = rc.Close() //nolint:errcheck // close chunk reader
	if err != nil {
		r.currentLogger().Error("registry serve chunked", logs.String("digest", digest), logs.Error(err))
		abortRawStream(w)
		return
	}
}

// serveBlobHead answers blob HEAD with the same headers as GET.
func (r *Registry) serveBlobHead(w http.ResponseWriter, digest string) {
	if r.store.HasBlob(digest) {
		r.serveChunkHead(w, digest)
		return
	}
	r.serveRawHead(w, digest)
}

// serveChunkHead answers HEAD for a chunked blob.
func (r *Registry) serveChunkHead(w http.ResponseWriter, digest string) {
	size, ok := r.store.GetBlobSize(digest)
	if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	writeBlobHeaders(w, digest, size)
}

// serveRawHead answers HEAD for a raw blob file.
func (r *Registry) serveRawHead(w http.ResponseWriter, digest string) {
	if !r.store.HasRaw(digest) {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	dest, ok := rawBlobPath(r.storeDirFor(), digest)
	if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	size, ok := statBlobFile(dest)
	if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	if size > maxBlobBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UNKNOWN", "blob too large")
		return
	}
	writeBlobHeaders(w, digest, size)
}

// writeBlobHeaders writes HEAD headers for a blob of size.
func writeBlobHeaders(w http.ResponseWriter, digest string, size int64) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
}

// statBlobFile stats a blob file and reports size.
func statBlobFile(dest string) (int64, bool) {
	info, err := os.Stat(dest)
	if err != nil {
		return 0, false
	}
	return info.Size(), true
}

// checkRawReady validates raw blob presence and size.
func (r *Registry) checkRawReady(w http.ResponseWriter, digest string) (string, int64, bool) {
	if !r.store.HasRaw(digest) {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return "", 0, false
	}
	dest, ok := rawBlobPath(r.storeDirFor(), digest)
	if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return "", 0, false
	}
	size, ok := statBlobFile(dest)
	if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return "", 0, false
	}
	if size > maxBlobBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UNKNOWN", "blob too large")
		return "", 0, false
	}
	return dest, size, true
}

// serveRawGet streams a raw blob file with flat memory. Small files use
// the capped store read. Large files stream once while hashing, and a
// trailing mismatch aborts the connection. Only sizes over maxBlobBytes
// return 413.
func (r *Registry) serveRawGet(w http.ResponseWriter, digest string) {
	dest, size, ok := r.checkRawReady(w, digest)
	if !ok {
		return
	}
	if size <= maxManifestBytes {
		r.serveRawSmall(w, digest)
		return
	}
	r.serveRawLarge(w, digest, dest)
}

// serveRawSmall serves a small raw blob from the capped store.
func (r *Registry) serveRawSmall(w http.ResponseWriter, digest string) {
	data, err := r.store.GetRawCapped(digest, maxManifestBytes+1)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UNKNOWN", "blob too large")
			return
		}
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck // best effort blob body
}

// serveRawLarge streams a large raw blob file in one pass while hashing.
// The file is opened once and bytes flow through a tee hash to the
// client, so no verify-then-reopen window exists. Headers commit 200
// before the trailing hash completes, so a mismatch cannot change the
// status. On mismatch the handler logs at Error and aborts the
// connection, and the client sees a truncated body short of
// Content-Length or failing its own digest check. Already-sent bytes
// are not retracted. The handler never deletes the corrupt file:
// concurrent readers share it and an upload may be mid-rename, so
// quarantine happens only on the pull side after an end-to-end
// verified-read failure (see cr quarantine).
func (r *Registry) serveRawLarge(w http.ResponseWriter, digest, dest string) {
	f, err := os.Open(dest) //nolint:gosec // dest is a validated digest path under the store dir
	if err != nil {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	defer func() {
		_ = f.Close() //nolint:errcheck // close raw file after serve
	}()
	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "unknown blob")
		return
	}
	if info.Size() > maxBlobBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "BLOB_UNKNOWN", "blob too large")
		return
	}
	size := info.Size()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	sum := sha256.New()
	dw := &deadlineWriter{w: w, rc: http.NewResponseController(w)}
	_, err = io.Copy(dw, io.TeeReader(f, sum))
	if err != nil {
		r.currentLogger().Error("registry serve raw", logs.String("digest", digest), logs.Error(err))
		abortRawStream(w)
		return
	}
	computed := "sha256:" + hex.EncodeToString(sum.Sum(nil))
	if computed != digest {
		r.currentLogger().Error("registry raw hash mismatch", logs.String("digest", digest))
		abortRawStream(w)
		return
	}
}

// abortRawStream closes the connection after a mid-stream failure.
// Headers already committed 200, so the status cannot change. Closing
// truncates the body short of Content-Length so the client detects the
// failure on length or digest check and retries. When hijack is
// unavailable (tests, HTTP/2) there is nothing to close: net/http still
// ends the response short of Content-Length, which the client must treat
// as failure and retry. Already-sent bytes are not retracted.
func abortRawStream(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.Close() //nolint:errcheck // abort truncated response
}

// checkManifestRequest validates method, repo, and ref for manifests.
func checkManifestRequest(w http.ResponseWriter, req *http.Request, repo, ref string) (string, string, bool, bool) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return "", "", false, false
	}
	if !validRepo(repo) {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown repository")
		return "", "", false, false
	}
	if ref == "" || strings.Contains(ref, "/") {
		writeError(w, http.StatusBadRequest, "TAG_INVALID", "invalid reference")
		return "", "", false, false
	}
	digest, tag, isDigest, ok := splitRef(ref)
	if !ok {
		writeError(w, http.StatusBadRequest, "TAG_INVALID", "invalid reference")
		return "", "", false, false
	}
	return digest, tag, isDigest, true
}

// serveManifest answers manifest GET, HEAD, and PUT by tag or digest.
func (r *Registry) serveManifest(w http.ResponseWriter, req *http.Request, repo, ref string) {
	defer req.Body.Close() //nolint:errcheck // close request body for GET and HEAD
	digest, tag, isDigest, ok := checkManifestRequest(w, req, repo, ref)
	if !ok {
		return
	}
	if req.Method == http.MethodPut {
		r.serveManifestPut(w, req, repo, tag, digest, isDigest)
		return
	}
	r.serveManifestGet(w, req, repo, tag, digest, isDigest)
}

// readManifestBody reads and checks size and emptiness of a PUT body.
func readManifestBody(w http.ResponseWriter, req *http.Request) ([]byte, bool) {
	body := &deadlineReader{r: req.Body, rc: http.NewResponseController(w)}
	_ = body.rc.SetReadDeadline(time.Now().Add(transferProgressWindow)) //nolint:errcheck // best-effort on non-TCP conns (tests)
	raw, err := io.ReadAll(io.LimitReader(body, maxManifestBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "read manifest body")
		return nil, false
	}
	if int64(len(raw)) > maxManifestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
		return nil, false
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "empty manifest")
		return nil, false
	}
	return raw, true
}

// checkManifestJSON reports whether raw is valid JSON.
func checkManifestJSON(w http.ResponseWriter, raw []byte) bool {
	var probe map[string]any
	err := json.Unmarshal(raw, &probe)
	if err != nil {
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "invalid manifest json")
		return false
	}
	return true
}

// storeManifestBytes stores manifest bytes and tag, then answers 201.
// Tags stay mutable because mesh membership implies push trust, so any
// member may republish a tag for image updates or sync replication.
// An overwrite that points a tag at a different digest logs at Warn.
func (r *Registry) storeManifestBytes(w http.ResponseWriter, ctx context.Context, repo, tag, digest string, raw []byte) {
	sum := sha256.Sum256(raw)
	computed := "sha256:" + hex.EncodeToString(sum[:])
	if digest != "" && computed != digest {
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
		return
	}
	err := r.store.PutRaw(ctx, computed, raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "MANIFEST_INVALID", "store manifest")
		return
	}
	if tag != "" {
		old, ok := r.store.ResolveTag(repo, tag)
		err = r.store.PutTag(repo, tag, computed)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "MANIFEST_INVALID", "store tag")
			return
		}
		if ok && old != computed {
			r.logTagOverwrite(repo, tag, old, computed)
		}
	}
	writeManifestPutHeaders(w, repo, tag, digest, computed)
}

// logTagOverwrite logs a tag republish at Warn for audit visibility.
// Tags stay mutable under mesh push trust; the log records the move.
func (r *Registry) logTagOverwrite(repo, tag, oldDigest, newDigest string) {
	r.currentLogger().Warn("registry tag overwrite", logs.String("repo", repo), logs.String("tag", tag), logs.String("old_digest", oldDigest), logs.String("new_digest", newDigest))
}

// writeManifestPutHeaders writes PUT success headers.
func writeManifestPutHeaders(w http.ResponseWriter, repo, tag, digest, computed string) {
	w.Header().Set("Location", "/v2/"+repo+"/manifests/"+tag+digest)
	w.Header().Set("Docker-Content-Digest", computed)
	w.WriteHeader(http.StatusCreated)
}

// actualBlobSize returns the stored size for a digest in either form:
// the raw size for monolithic blobs, the manifest total for chunked
// ones. It reports false when the blob is absent in both forms. The
// chunked branch requires HasBlob, not just GetBlobSize, so a manifest
// with missing chunks is absent, not zero.
func (r *Registry) actualBlobSize(digest string) (int64, bool) {
	size, ok := r.store.GetRawSize(digest)
	if ok {
		return size, true
	}
	if !r.store.HasBlob(digest) {
		return 0, false
	}
	size, ok = r.store.GetBlobSize(digest)
	if !ok {
		return 0, false
	}
	return size, true
}

// verifyManifestSizes checks every descriptor's declared size against
// its stored size and recomputes the total from actuals against the
// image cap. Declared sizes are advisory, so a lie fails closed here
// instead of downstream; a zero declaration over a non-empty blob is a
// lie like any mismatch. The offending digest is logged so a lying
// push is attributable.
func (r *Registry) verifyManifestSizes(m blob.ImageManifest) error {
	total := int64(0)
	descriptors := make([]blob.Descriptor, 0, len(m.Layers)+1)
	descriptors = append(descriptors, m.Config)
	descriptors = append(descriptors, m.Layers...)
	for _, d := range descriptors {
		actual, ok := r.actualBlobSize(d.Digest)
		if !ok {
			return fmt.Errorf("unknown blob %s", d.Digest)
		}
		if actual != d.Size {
			r.currentLogger().Warn("registry manifest size mismatch", logs.String("digest", d.Digest), logs.Int("declared", int(d.Size)), logs.Int("actual", int(actual)))
			return fmt.Errorf("size mismatch for %s: declared %d, stored %d", d.Digest, d.Size, actual)
		}
		if total > blob.MaxImageBytes-actual {
			return fmt.Errorf("manifest total too large %d over cap %d", total+actual, blob.MaxImageBytes)
		}
		total += actual
	}
	return nil
}

// verifyManifestContent hash-verifies the small config blob and every
// layer without loading layers fully. Raw layers stream-verify in
// 256KB pieces; chunked blobs stream through the verified reader to
// discard so each chunk hash is checked. Failures log the digest and
// fail closed.
func (r *Registry) verifyManifestContent(m blob.ImageManifest) error {
	if r.store.HasRaw(m.Config.Digest) {
		_, err := r.store.GetRawCapped(m.Config.Digest, maxManifestBytes+1)
		if err != nil {
			r.currentLogger().Warn("registry corrupt image config", logs.String("digest", m.Config.Digest), logs.Error(err))
			return fmt.Errorf("corrupt image config %s: %w", m.Config.Digest, err)
		}
	} else {
		err := r.streamChunkedBlob(m.Config.Digest)
		if err != nil {
			r.currentLogger().Warn("registry unknown image config", logs.String("digest", m.Config.Digest), logs.Error(err))
			return fmt.Errorf("unknown image config %s: %w", m.Config.Digest, err)
		}
	}
	for _, l := range m.Layers {
		err := r.verifyLayerContent(l.Digest)
		if err != nil {
			return err
		}
	}
	return nil
}

// verifyLayerContent hash-verifies one layer digest in either form:
// raw files stream in 256KB pieces, chunked blobs stream to discard
// so every chunk hash is checked. Memory stays flat either way.
func (r *Registry) verifyLayerContent(digest string) error {
	if r.store.HasRaw(digest) {
		err := r.verifyRawLayerContent(digest)
		if err != nil {
			r.currentLogger().Warn("registry corrupt image layer", logs.String("digest", digest), logs.Error(err))
			return fmt.Errorf("corrupt image layer %s: %w", digest, err)
		}
		return nil
	}
	err := r.streamChunkedBlob(digest)
	if err != nil {
		r.currentLogger().Warn("registry unknown image layer", logs.String("digest", digest), logs.Error(err))
		return fmt.Errorf("unknown image layer %s: %w", digest, err)
	}
	return nil
}

// verifyRawLayerContent stream-verifies one raw layer file in 256KB
// pieces against its digest, keeping memory flat.
func (r *Registry) verifyRawLayerContent(digest string) error {
	dest, ok := rawBlobPath(r.storeDirFor(), digest)
	if !ok {
		return fmt.Errorf("unknown image layer %s", digest)
	}
	err := verifyRawFile(dest, digest)
	if err != nil {
		return fmt.Errorf("verify raw layer %s: %w", digest, err)
	}
	return nil
}

// streamChunkedBlob opens one chunked blob and copies it to discard,
// forcing the verified reader to hash every chunk. Memory stays flat;
// no bytes are retained.
func (r *Registry) streamChunkedBlob(digest string) error {
	rc, _, err := r.store.OpenBlob(digest)
	if err != nil {
		return fmt.Errorf("open chunked blob %s: %w", digest, err)
	}
	_, err = io.Copy(io.Discard, rc)
	if err != nil {
		_ = rc.Close() //nolint:errcheck // close after failed stream
		return fmt.Errorf("stream chunked blob %s: %w", digest, err)
	}
	err = rc.Close()
	if err != nil {
		return fmt.Errorf("close chunked blob %s: %w", digest, err)
	}
	return nil
}

// checkImageManifest validates an image manifest, its blob sizes, and
// the content behind its references. Over-cap totals fail 413, other
// problems fail 400 with MANIFEST_INVALID.
func (r *Registry) checkImageManifest(w http.ResponseWriter, raw []byte) bool {
	m, err := blob.ValidateImageManifest(raw, blob.MaxImageBytes)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "invalid image manifest")
		return false
	}
	err = r.verifyManifestSizes(m)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "unknown blob")
		return false
	}
	err = r.verifyManifestContent(m)
	if err != nil {
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "unknown blob")
		return false
	}
	return true
}

// serveManifestPut stores a manifest under a tag or verifies a digest PUT.
// It uses its own small manifest slot bound and disk precheck: excess
// PUTs fail fast 503 and a full disk fails 413 before any body is read.
// Blob uploads keep their own slots untouched.
func (r *Registry) serveManifestPut(w http.ResponseWriter, req *http.Request, repo, tag, digest string, isDigest bool) {
	if !tryAcquireManifestSlot(w) {
		return
	}
	defer releaseManifestSlot()
	if !checkManifestPutDisk(w, r, req) {
		return
	}
	raw, ok := readManifestBody(w, req)
	if !ok {
		return
	}
	if !checkManifestJSON(w, raw) {
		return
	}
	if blob.IsImageManifestJSON(raw) {
		if !r.checkImageManifest(w, raw) {
			return
		}
	}
	if isDigest {
		r.storeManifestBytes(w, req.Context(), repo, "", digest, raw)
		return
	}
	r.storeManifestBytes(w, req.Context(), repo, tag, "", raw)
}

// serveManifestGet answers manifest GET and HEAD by tag or digest.
// Reads use the capped store call so oversize files never load fully.
func (r *Registry) serveManifestGet(w http.ResponseWriter, req *http.Request, repo, tag, digest string, isDigest bool) {
	if !isDigest {
		resolved, ok := r.store.ResolveTag(repo, tag)
		if !ok {
			writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "unknown manifest")
			return
		}
		digest = resolved
	}
	r.writeManifestGet(w, req, digest)
}

// tryAcquireManifestGetSlot takes one manifest GET slot without blocking.
// Each GET loads up to the manifest cap, so excess GETs fail fast with
// 503 instead of multiplying that load without bound.
func tryAcquireManifestGetSlot(w http.ResponseWriter) bool {
	select {
	case manifestGetSlots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusServiceUnavailable, "MANIFEST_INVALID", "too many manifests")
		return false
	}
}

// releaseManifestGetSlot frees one manifest GET slot.
func releaseManifestGetSlot() {
	<-manifestGetSlots
}

// writeManifestGet fetches manifest bytes and writes the response under
// the manifest GET semaphore. The write carries a deadline one
// transfer-progress window out, matching the blob deadline writers:
// the server WriteTimeout is zero for gigabyte blob downloads, so
// without it this handler would hold its semaphore slot across an
// unbounded Write to a stalled reader.
func (r *Registry) writeManifestGet(w http.ResponseWriter, req *http.Request, digest string) {
	if !tryAcquireManifestGetSlot(w) {
		return
	}
	defer releaseManifestGetSlot()
	raw, err := r.store.GetRawCapped(digest, maxManifestBytes+1)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
			return
		}
		writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "unknown manifest")
		return
	}
	if int64(len(raw)) > maxManifestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
		return
	}
	w.Header().Set("Content-Type", manifestContentType(raw))
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if req.Method == http.MethodGet {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(transferProgressWindow)) //nolint:errcheck // best-effort deadline on non-TCP conns (tests)
	}
	w.WriteHeader(http.StatusOK)
	if req.Method == http.MethodGet {
		_, _ = w.Write(raw) //nolint:errcheck,gosec // best effort manifest body, JSON not HTML
	}
}

// serveTagsList answers a tag listing for one repository.
// Unknown repos return 404. The tag dir must exist on disk.
func (r *Registry) serveTagsList(w http.ResponseWriter, req *http.Request, repo string) {
	defer req.Body.Close() //nolint:errcheck // close request body, no content needed
	if req.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if !validRepo(repo) {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown repository")
		return
	}
	if !r.hasRepoDir(repo) {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown repository")
		return
	}
	r.writeTagsList(w, repo)
}

// maxTagsServe caps one tags list response. The store keeps every tag
// unbounded (sync replicates through tags), but one HTTP reply stays
// bounded so a tag-spammed repo cannot grow a response without limit.
// Peersync caps discovery below this cap, so sync is unaffected.
const maxTagsServe = 4096

// writeTagsList encodes the tag list for repo.
func (r *Registry) writeTagsList(w http.ResponseWriter, repo string) {
	tags := r.store.ListTags(repo)
	if len(tags) > maxTagsServe {
		r.currentLogger().Warn("registry tags truncated", logs.String("repo", repo), logs.Int("listed", len(tags)), logs.Int("kept", maxTagsServe))
		tags = tags[:maxTagsServe]
	}
	if tags == nil {
		tags = []string{}
	}
	body, err := json.Marshal(map[string]any{"name": repo, "tags": tags})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "UNKNOWN", "encode tags")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:errcheck // best effort tags body
}

// storeDirFor returns the blob store dir for temp files and direct
// raw access. It prefers the stored dir and falls back to the shared
// config path for registries built without New.
func (r *Registry) storeDirFor() string {
	if r.storeDir != "" {
		return r.storeDir
	}
	root, err := rootDirPath()
	if err != nil {
		return ""
	}
	return filepath.Join(root, "blobs")
}

// rawBlobPath maps a normalized digest to its raw chunk file.
func rawBlobPath(storeDir, digest string) (string, bool) {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		return "", false
	}
	if len(hexPart) != 64 {
		return "", false
	}
	if !isLowerHexString(hexPart) {
		return "", false
	}
	if storeDir == "" {
		return "", false
	}
	return filepath.Join(storeDir, "chunks", hexPart[:2], hexPart[2:]), true
}

// syncStoreDir fsyncs a dir so renames inside it are durable.
func syncStoreDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is a store dir under config, not user input
	if err != nil {
		return fmt.Errorf("open dir for sync: %w", err)
	}
	err = f.Sync()
	if err != nil {
		_ = f.Close() //nolint:errcheck // close after failed sync
		return fmt.Errorf("sync dir: %w", err)
	}
	err = f.Close()
	if err != nil {
		return fmt.Errorf("close dir: %w", err)
	}
	return nil
}

// errRawHashMismatch marks a temp file that does not hash to its digest.
// storeLargeUpload maps it to 400 DIGEST_INVALID; other install errors
// stay 500.
var errRawHashMismatch = errors.New("raw hash mismatch")

// installRaw moves a verified temp file to its raw location. The temp
// file must already hold the digest bytes and be synced and closed.
// Verification runs BEFORE the rename so a corrupt temp never becomes
// visible to concurrent readers: a mismatch fails with no install and
// the caller removes the temp file. Rename keeps memory flat and stays
// on one filesystem because the temp file lives inside the store dir.
// The dir chain up to the store root is fsynced, matching blob Store
// durability. No post-rename delete exists by design: only verified bytes
// are ever renamed, so there is no corrupt dest to clean and no window
// where a delete could remove another upload's just-installed bytes.
func (r *Registry) installRaw(tmpName, digest string) error {
	return r.installRawMode(tmpName, digest, true)
}

// installRawVerified installs a temp whose digest was already
// verified while streaming the upload in (copyUploadBody hashes in
// transit), skipping the second full read-and-hash pass. The temp
// never left the store dir between verification and rename.
func (r *Registry) installRawVerified(tmpName, digest string) error {
	return r.installRawMode(tmpName, digest, false)
}

// installRawMode moves a temp file to its raw location, optionally
// verifying its digest first.
func (r *Registry) installRawMode(tmpName, digest string, verify bool) error {
	storeDir := r.storeDirFor()
	dest, ok := rawBlobPath(storeDir, digest)
	if !ok {
		return fmt.Errorf("bad digest for raw install: %s", digest)
	}
	if verify {
		err := verifyRawFile(tmpName, digest)
		if err != nil {
			return err
		}
	}
	err := os.MkdirAll(filepath.Dir(dest), 0o700)
	if err != nil {
		return fmt.Errorf("create raw parent: %w", err)
	}
	err = os.Rename(tmpName, dest)
	if err != nil {
		return fmt.Errorf("rename raw file: %w", err)
	}
	return syncRawChain(filepath.Dir(dest), storeDir)
}

// syncRawChain fsyncs dir and each parent up to stop inclusive. It
// bounds the window where a new dir entry could be lost, matching blob
// Store durability for atomic writes.
func syncRawChain(dir, stop string) error {
	cleanDir := filepath.Clean(dir)
	cleanStop := filepath.Clean(stop)
	rel, err := filepath.Rel(cleanStop, cleanDir)
	if err != nil {
		return syncStoreDir(cleanDir)
	}
	if rel == "." {
		return syncStoreDir(cleanDir)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return syncStoreDir(cleanDir)
	}
	cur := cleanDir
	for {
		err := syncStoreDir(cur)
		if err != nil {
			return err
		}
		if cur == cleanStop {
			return nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

// verifyRawFile hashes a raw file in 256KB pieces and compares it to
// the expected digest. Memory stays flat regardless of file size.
func verifyRawFile(path, digest string) error {
	f, err := os.Open(path) //nolint:gosec // path is a validated digest file under the store dir
	if err != nil {
		return fmt.Errorf("open raw for verify: %w", err)
	}
	defer func() {
		_ = f.Close() //nolint:errcheck // close after verify
	}()
	sum := sha256.New()
	buf := make([]byte, 256<<10)
	_, err = io.CopyBuffer(sum, f, buf)
	if err != nil {
		return fmt.Errorf("hash raw file: %w", err)
	}
	computed := "sha256:" + hex.EncodeToString(sum.Sum(nil))
	if computed != digest {
		return fmt.Errorf("%w: %s", errRawHashMismatch, digest)
	}
	return nil
}

// hasRepoDir reports whether the tag dir for repo exists on disk.
func (r *Registry) hasRepoDir(repo string) bool {
	dir := r.storeDirFor()
	if dir == "" {
		return false
	}
	tagsDir := filepath.Join(dir, "tags", filepath.FromSlash(repo))
	info, err := os.Stat(tagsDir) //nolint:gosec // tagsDir built from validated repo under store dir
	if err != nil {
		return false
	}
	return info.IsDir()
}
