// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package registry

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/podomy/concord/internal/logs"
)

// registryV2URL returns the loopback ping URL for the test port.
func registryV2URL() string {
	return "http://127.0.0.1:" + strconv.Itoa(Port) + "/v2/"
}

// getRegistryV2 polls the ping endpoint once and reports its status.
func getRegistryV2(ctx context.Context) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryV2URL(), nil)
	if err != nil {
		return 0, fmt.Errorf("build ping request: %w", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("ping registry: %w", err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if err != nil {
		return 0, fmt.Errorf("read ping body: %w", err)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close ping body: %w", closeErr)
	}
	return resp.StatusCode, nil
}

// Restarting immediately after Stop rebinds the same port and serves.
func TestRegistryRestartAfterStopImmediate(t *testing.T) {
	useFreeRegistryPort(t)
	reg := newTestRegistry(t)
	var bg sync.WaitGroup

	err := reg.Start(context.Background(), nil, logs.NewNop(), &bg)
	if err != nil {
		t.Fatalf("start registry: %v", err)
	}
	reg.Stop()

	err = reg.Start(context.Background(), nil, logs.NewNop(), &bg)
	if err != nil {
		t.Fatalf("restart immediately after stop: %v", err)
	}
	defer reg.Stop()

	code, err := getRegistryV2(context.Background())
	if err != nil {
		t.Fatalf("get after restart: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("ping after restart = %d, want 200", code)
	}
}

// Cancelling the first run's context after a restart must not kill the
// second run: the watcher is generation-scoped, and shutdown holds the
// lock so the restart cannot race the old listener teardown.
func TestRegistryStaleCancelDoesNotKillRestart(t *testing.T) {
	useFreeRegistryPort(t)
	reg := newTestRegistry(t)
	var bg sync.WaitGroup

	ctx1, cancel1 := context.WithCancel(t.Context())
	err := reg.Start(ctx1, nil, logs.NewNop(), &bg)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	reg.Stop()

	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	err = reg.Start(ctx2, nil, logs.NewNop(), &bg)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer reg.Stop()

	cancel1()

	// Poll for liveness until the deadline: a stale watcher firing
	// late kills the restarted server inside this window, and the
	// next poll fails instead of passing on one lucky early check.
	deadline := time.Now().Add(time.Second)
	for {
		code, err := getRegistryV2(context.Background())
		if err != nil {
			t.Fatalf("registry died after stale cancel: %v", err)
		}
		if code != http.StatusOK {
			t.Fatalf("ping after stale cancel = %d, want 200", code)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// deadlineRecorderWriter records the write deadline installed through
// http.ResponseController, which the production deadline writers use.
type deadlineRecorderWriter struct {
	header        http.Header
	body          bytes.Buffer
	code          int
	writeDeadline time.Time
	deadlineSet   bool
}

// Header returns the response headers.
func (w *deadlineRecorderWriter) Header() http.Header { return w.header }

// WriteHeader records the status code.
func (w *deadlineRecorderWriter) WriteHeader(code int) { w.code = code }

// Write records the response body.
func (w *deadlineRecorderWriter) Write(p []byte) (int, error) {
	n, err := w.body.Write(p)
	if err != nil {
		return n, fmt.Errorf("record body: %w", err)
	}
	return n, nil
}

// SetWriteDeadline records the deadline ResponseController installs.
func (w *deadlineRecorderWriter) SetWriteDeadline(t time.Time) error {
	w.writeDeadline = t
	w.deadlineSet = true
	return nil
}

// A manifest GET bounds its Write with a deadline one transfer window
// out, so a stalled reader cannot hold a manifest GET slot forever
// behind the server-wide zero WriteTimeout.
func TestWriteManifestGetSetsWriteDeadline(t *testing.T) {
	reg := newTestRegistry(t)
	repo := "testrepo/app"
	manifest := []byte(`{"hello":"layer"}`)
	rec := serve(t, reg, http.MethodPut, "/v2/"+repo+"/manifests/latest", manifest)
	requireCode(t, rec, http.StatusCreated)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/"+repo+"/manifests/latest", nil)
	w := &deadlineRecorderWriter{header: http.Header{}}
	before := time.Now()
	reg.writeManifestGet(w, req, digestOf(manifest))
	after := time.Now()

	if w.code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.code)
	}
	if !w.deadlineSet {
		t.Fatal("write deadline was not set before the manifest Write")
	}
	earliest := before.Add(transferProgressWindow)
	latest := after.Add(transferProgressWindow)
	if w.writeDeadline.Before(earliest) || w.writeDeadline.After(latest) {
		t.Fatalf("write deadline = %v, want within [%v, %v]", w.writeDeadline, earliest, latest)
	}
	if !bytes.Equal(w.body.Bytes(), manifest) {
		t.Fatalf("body = %q, want %q", w.body.Bytes(), manifest)
	}
}
