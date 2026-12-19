// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	sdk "github.com/podomy/concord-sdk"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/peerdiscovery"
)

var (
	// ErrAlreadyRunning indicates the IPC server has already been started.
	ErrAlreadyRunning = errors.New("ipc server is already running")

	// ErrShutdown indicates the server failed to cleanly shut down all resources.
	ErrShutdown = errors.New("ipc server shutdown encountered errors")
)

// Server coordinates the local Unix domain socket IPC HTTP API for the Concord daemon.
// It bridges SDK client requests (such as submitting or stopping workloads) with
// Concord's persistent journal, materialized views, and cluster membership.
type Server struct {
	nodeID      uuid.UUID
	journal     journal.Journal
	views       []journalview.View
	workloads   *journalview.Workloads
	peerService *peerdiscovery.MemberService
	sampler     *node.Sampler
	logger      *logs.Logger

	mu         sync.Mutex
	httpServer *http.Server
	listener   net.Listener
	socketPath string
	closed     bool
	// submitMu serializes explicit-ID submits so the duplicate-ID check
	// and append cannot interleave: without it two concurrent submits
	// with the same ID both observe Get==nil and both append.
	submitMu sync.Mutex
}

// NewServer constructs an unstarted IPC server instance.
func NewServer(
	nodeID uuid.UUID,
	j journal.Journal,
	views []journalview.View,
	workloads *journalview.Workloads,
	peerService *peerdiscovery.MemberService,
	logger *logs.Logger,
	sampler *node.Sampler,
) *Server {
	if logger == nil {
		logger = logs.NewNop()
	}

	return &Server{
		nodeID:      nodeID,
		journal:     j,
		views:       views,
		workloads:   workloads,
		peerService: peerService,
		sampler:     sampler,
		logger:      logger.Named("ipc"),
	}
}

// restrictSocket locks the bound socket to owner-only access, cleaning
// up the file when chmod fails so a world-readable socket never lingers.
func restrictSocket(logger *logs.Logger, l net.Listener, socketPath string) error {
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = l.Close() //nolint:errcheck // error during cleanup after failed chmod
		if rerr := os.Remove(socketPath); rerr != nil && !os.IsNotExist(rerr) {
			logger.Debug("cleaning up socket file after chmod failure", logs.Error(rerr))
		}
		return fmt.Errorf("chmod socket file: %w", err)
	}
	return nil
}

// resolveSocketPath fills the default path and enforces the unix
// sun_path length so overlong XDG homes fail here, not in listen.
func resolveSocketPath(socketPath string) (string, error) {
	if socketPath == "" {
		defaultPath, err := sdk.DefaultSocketPath()
		if err != nil {
			return "", fmt.Errorf("resolve default socket path: %w", err)
		}
		socketPath = defaultPath
	}
	if len(socketPath) >= 108 {
		return "", fmt.Errorf("socket path too long (%d bytes): unix limit is 107: %s", len(socketPath), socketPath)
	}
	return socketPath, nil
}

// Start opens the Unix domain socket at socketPath and begins serving incoming IPC requests:
// 1. Resolves default socket path (~/.config/concord/concord.sock) if none provided.
// 2. Creates parent directories with 0700 permissions.
// 3. Cleans up any stale socket files from prior process runs.
// 4. Binds listener and restricts socket permissions to owner-only (0600).
// 5. Mounts REST handlers and starts serving HTTP in the background.
// 6. Listens on context cancellation for automatic graceful shutdown.
func (s *Server) Start(ctx context.Context, socketPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.listener != nil {
		return fmt.Errorf("%w", ErrAlreadyRunning)
	}

	socketPath, err := resolveSocketPath(socketPath)
	if err != nil {
		return err
	}

	socketDir := filepath.Dir(socketPath)
	if err := os.MkdirAll(socketDir, 0o700); err != nil {
		return fmt.Errorf("create socket directory %s: %w", socketDir, err)
	}
	// Tighten a pre-existing lax socket directory: MkdirAll does
	// not chmod an existing dir, and the socket is the control
	// plane's only credential.
	if err := os.Chmod(socketDir, 0o700); err != nil { //nolint:gosec // directory needs owner rwx; 0700 grants no group/other access
		s.logger.Debug("chmod socket directory", logs.Error(err))
	}

	// Clean up any stale socket file left from previous process termination.
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		s.logger.Debug("cleaning up old socket file", logs.Error(err))
	}

	// Bind under a restrictive umask so the socket file is born
	// 0600 instead of relying on the post-listen chmod in
	// restrictSocket (which leaves a connectable window).
	oldUmask := syscall.Umask(0o077)
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", socketPath)
	syscall.Umask(oldUmask)
	if err != nil {
		return fmt.Errorf("listen on unix socket %s: %w", socketPath, err)
	}

	if err := restrictSocket(s.logger, l, socketPath); err != nil {
		return err
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.listener = l
	s.socketPath = socketPath
	s.closed = false

	s.logger.Info("local ipc server listening", logs.String("socket", socketPath))

	// Background serve loop. The server and listener bind here, not
	// through the struct: Shutdown may nil the fields for a later
	// restart while this goroutine is still starting.
	srv, ln := s.httpServer, l
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.logger.Error("ipc http serve failed", logs.Error(err))
		}
	}()

	// Monitor context cancellation for graceful shutdown.
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdownCtx) //nolint:errcheck // best-effort shutdown on context cancellation
	}()

	return nil
}

// Shutdown gracefully stops the HTTP server, closes the listener, and unlinks the Unix socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	var errs []error

	if s.httpServer != nil {
		if err := s.httpServer.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, fmt.Errorf("http server shutdown: %w", err))
		}
	}

	if s.listener != nil {
		if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("close socket listener: %w", err))
		}
	}

	if s.socketPath != "" {
		if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove socket file %s: %w", s.socketPath, err))
		}
	}

	// Release everything Shutdown consumed so a later Start rebinds
	// instead of failing on a stale listener; closed stays set until
	// Start clears it for the new run.
	s.httpServer = nil
	s.listener = nil
	s.socketPath = ""

	s.logger.Info("local ipc server stopped")

	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrShutdown, errors.Join(errs...))
	}

	return nil
}
