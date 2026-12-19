// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package registry

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/podomy/concord/internal/logs"
)

// TestWrapAuthGate checks the non-loopback token gate: loopback
// passes without a token, remote callers need the exact token.
func TestWrapAuthGate(t *testing.T) {
	reg := &Registry{}
	reg.SetAuthToken([]byte("secret-token-bytes"))
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := reg.wrapAuth(next)

	cases := []struct {
		name       string
		remote     string
		token      string
		wantStatus int
	}{
		{name: "loopback no token", remote: "127.0.0.1:40000", wantStatus: http.StatusOK},
		{name: "remote no token", remote: "203.0.113.9:40000", wantStatus: http.StatusUnauthorized},
		{name: "remote wrong token", remote: "203.0.113.9:40000", token: "wrong", wantStatus: http.StatusUnauthorized},
		{name: "remote right token", remote: "203.0.113.9:40000", token: reg.getAuthToken(), wantStatus: http.StatusOK},
		{name: "v6 loopback", remote: "[::1]:40000", wantStatus: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/", nil)
			req.RemoteAddr = tc.remote
			if tc.token != "" {
				req.Header.Set(registryAuthHeader, tc.token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
		})
	}
}

// useFreeRegistryPort points Port at a currently-free port for Start
// tests and restores it afterwards. Not parallel: Port is global.
func useFreeRegistryPort(t *testing.T) {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("reserved addr = %T, want *net.TCPAddr", ln.Addr())
	}
	port := addr.Port
	err = ln.Close()
	if err != nil {
		t.Fatalf("release reserved port: %v", err)
	}
	old := Port
	Port = port
	t.Cleanup(func() { Port = old })
}

// hammerAuthToken rewrites the registry token until stop is called, to
// race SetAuthToken against concurrent request reads.
func hammerAuthToken(reg *Registry, stop <-chan struct{}, wg *sync.WaitGroup) {
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				reg.SetAuthToken([]byte("secret-token-bytes"))
			}
		}
	})
}

// TestStartAuthComposition proves Start always installs the auth wrapper:
// with no token set, non-loopback fails closed while loopback passes,
// and a token set after Start takes effect per request. It also covers
// the lifecycle guards: Stop before Start consumes nothing, a nil
// WaitGroup and a double Start fail before listening.
func TestStartAuthComposition(t *testing.T) {
	useFreeRegistryPort(t)
	reg := newTestRegistry(t)

	// Stop before Start must not consume the one-shot shutdown.
	reg.Stop()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var bg sync.WaitGroup

	if err := reg.Start(ctx, nil, logs.NewNop(), nil); err == nil {
		t.Fatal("Start with nil WaitGroup succeeded, want error")
	}

	if err := reg.Start(ctx, nil, logs.NewNop(), &bg); err != nil {
		t.Fatalf("start with empty token: %v", err)
	}
	defer reg.Stop()
	if err := reg.Start(ctx, nil, logs.NewNop(), &bg); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("double start = %v, want ErrAlreadyRunning", err)
	}

	serveViaHandler := func(remote, token string) int {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v2/", nil)
		req.RemoteAddr = remote
		if token != "" {
			req.Header.Set(registryAuthHeader, token)
		}
		rec := httptest.NewRecorder()
		reg.srv.Handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Empty token at Start: loopback passes, remote fails closed.
	if code := serveViaHandler("127.0.0.1:40000", ""); code != http.StatusOK {
		t.Fatalf("loopback with empty token = %d, want 200", code)
	}
	if code := serveViaHandler("203.0.113.9:40000", ""); code != http.StatusUnauthorized {
		t.Fatalf("remote with empty token = %d, want 401", code)
	}

	// A token set after Start applies per request.
	reg.SetAuthToken([]byte("secret-token-bytes"))
	if code := serveViaHandler("203.0.113.9:40000", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("remote wrong token = %d, want 401", code)
	}
	if code := serveViaHandler("203.0.113.9:40000", reg.getAuthToken()); code != http.StatusOK {
		t.Fatalf("remote right token = %d, want 200", code)
	}

	// Hammer SetAuthToken concurrently with requests: the race detector
	// owns the verdict on the token guard.
	done := make(chan struct{})
	var hammer sync.WaitGroup
	hammerAuthToken(reg, done, &hammer)
	for range 50 {
		if code := serveViaHandler("203.0.113.9:40000", reg.getAuthToken()); code != http.StatusOK {
			t.Fatalf("remote during token hammer = %d, want 200", code)
		}
	}
	close(done)
	hammer.Wait()

	reg.Stop()
	reg.Stop()

	// The consumed-looking Stop above must not disable a later run.
	if err := reg.Start(ctx, nil, logs.NewNop(), &bg); err != nil {
		t.Fatalf("restart after stop: %v", err)
	}
	reg.Stop()
}

// TestIsLoopbackRemote covers address parsing edges.
func TestIsLoopbackRemote(t *testing.T) {
	cases := []struct {
		remote string
		want   bool
	}{
		{remote: "127.0.0.1:1234", want: true},
		{remote: "[::1]:1234", want: true},
		{remote: "192.168.1.5:1234", want: false},
		{remote: "10.0.0.5:8444", want: false},
		{remote: "garbage", want: false},
		{remote: "", want: false},
	}
	for _, tc := range cases {
		if got := isLoopbackRemote(tc.remote); got != tc.want {
			t.Errorf("isLoopbackRemote(%q) = %v, want %v", tc.remote, got, tc.want)
		}
	}
}
