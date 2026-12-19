// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package registry

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
		{name: "remote right token", remote: "203.0.113.9:40000", token: reg.authToken, wantStatus: http.StatusOK},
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
