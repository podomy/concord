// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package ipc

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/podomy/concord/internal/logs"

	sdk "github.com/podomy/concord-sdk"
	"github.com/podomy/concord/internal/geo"
	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/journalview"
	"github.com/podomy/concord/internal/node"
	"github.com/podomy/concord/internal/workload"
)

// registerRoutes mounts the REST API endpoints onto the HTTP server mux.
func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/workloads", s.handleSubmitWorkload)
	mux.HandleFunc("GET /v1/workloads", s.handleListWorkloads)
	mux.HandleFunc("GET /v1/workloads/{id}", s.handleGetWorkload)
	mux.HandleFunc("GET /v1/workloads/{id}/stats", s.handleWorkloadStats)
	mux.HandleFunc("GET /v1/workloads/{id}/logs", s.handleWorkloadLogs)
	mux.HandleFunc("PUT /v1/workloads/{id}/image", s.handleUpdateImage)
	mux.HandleFunc("GET /v1/nodes/self/trail", s.handleNodeTrail)
	mux.HandleFunc("PUT /v1/nodes/self/position", s.handleSetPosition)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("DELETE /v1/workloads/{id}", s.handleDeleteWorkload)
	mux.HandleFunc("GET /v1/nodes", s.handleListNodes)
}

// Response Types & JSON Helpers
type submitResponse struct {
	ID uuid.UUID `json:"id"`
}

// maxRequestBodyBytes caps JSON request bodies. Submit and update carry
// one spec; anything past 1MB is a client bug, answered 400.
const maxRequestBodyBytes = 1 << 20

// maxServeWorkloads and maxServeNodes bound list responses. The fleet is
// hundreds of nodes and thousands of workloads at most; past 10k entries
// a response would OOM the daemon while serializing, so the handlers
// fail loudly instead of serving a truncated lie.
const (
	maxServeWorkloads = 10000
	maxServeNodes     = 10000
)

// decodeBody decodes one JSON request body with unknown fields rejected
// and the size capped. Both ends ship from this repo, so an unknown
// field is always a version mismatch worth failing loudly. Trailing
// garbage after the first JSON value is rejected: a second Decode must
// hit EOF, so concatenated values never slip through as one request.
func decodeBody(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(target)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	var extra json.RawMessage
	err = dec.Decode(&extra)
	if err != io.EOF {
		// The decoder detail (field names, offsets) stays server side:
		// it oracles request shape to unauthenticated callers.
		writeError(w, http.StatusBadRequest, "invalid request body: trailing data after JSON value")
		return false
	}
	return true
}

type listResponse struct {
	Workloads []sdk.Workload `json:"workloads"`
}

type nodesResponse struct {
	Nodes []sdk.Node `json:"nodes"`
}

type trailResponse struct {
	Trail []sdk.TrailPoint `json:"trail"`
}

type logsResponse struct {
	Logs []sdk.LogLine `json:"logs"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// writeJSON writes a JSON-encoded response body with the given HTTP status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"internal json encoding error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data) //nolint:errcheck // response header already committed
}

// writeError writes a standardized JSON error response.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}

// writeInternal logs the cause server-side and writes a generic 500
// body: socket callers are local but storage internals still must not
// oracle paths or backend state.
func writeInternal(w http.ResponseWriter, logger *logs.Logger, err error, public string, fields ...logs.Attr) {
	fields = append(fields, logs.Error(err))
	logger.Error(public, fields...)
	writeError(w, http.StatusInternalServerError, public)
}

// HTTP Handlers
// handleSubmitWorkload processes incoming workload submissions:
// 1. Decodes and validates the public SDK workload specification.
// 2. Assigns a unique workload ID if one was not provided.
// 3. Translates the specification into Concord's internal workload.Spec.
// 4. Appends a "workload.spec" event to the distributed journal and applies it to views.
// 5. Returns 201 Created with the assigned workload ID.
func (s *Server) handleSubmitWorkload(w http.ResponseWriter, r *http.Request) {
	var input sdk.Workload
	if !decodeBody(w, r, &input) {
		return
	}

	input.Image = strings.TrimSpace(input.Image)

	s.submitMu.Lock()
	defer s.submitMu.Unlock()
	if input.ID == uuid.Nil {
		input.ID = uuid.New()
	} else {
		existing, err := s.workloads.Get(r.Context(), input.ID)
		if err != nil {
			writeInternal(w, s.logger, err, "failed to check workload id")
			return
		} else if existing != nil {
			writeError(w, http.StatusConflict, "workload id already exists")
			return
		}
	}

	spec := sdkToInternalWorkload(input)

	err := spec.Validate()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload: "+err.Error())
		return
	}
	live, err := s.workloads.List(r.Context())
	if err != nil {
		writeInternal(w, s.logger, err, "failed to check dependencies")
		return
	}
	err = workload.CheckNoCycle(live, spec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "dependency cycle: "+err.Error())
		return
	}

	payload, err := json.Marshal(spec)
	if err != nil {
		s.logger.Error("failed to marshal workload spec", logs.Error(err))
		writeError(w, http.StatusInternalServerError, "failed to marshal workload spec")
		return
	}

	event := journal.NewEvent(s.nodeID, journalview.EventTypeWorkloadSpec, payload)
	err = journalview.RecordEvent(r.Context(), s.journal, s.views, event)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to commit workload")
		return
	}

	writeJSON(w, http.StatusCreated, submitResponse{ID: spec.ID})
}

// handleListWorkloads returns all currently active (non-tombstoned) workloads in the cluster.
func (s *Server) handleListWorkloads(w http.ResponseWriter, r *http.Request) {
	specs, err := s.workloads.List(r.Context())
	if err != nil {
		writeInternal(w, s.logger, err, "failed to list workloads from view")
		return
	}

	active := make([]sdk.Workload, 0, len(specs))
	for _, spec := range specs {
		if spec.Removed {
			continue
		}
		active = append(active, internalToSDKWorkload(spec))
	}
	if len(active) > maxServeWorkloads {
		s.logger.Error("workload list over cap, refusing to serialize",
			logs.Int("count", len(active)), logs.Int("cap", maxServeWorkloads))
		writeError(w, http.StatusInternalServerError, "too many workloads to list")
		return
	}

	writeJSON(w, http.StatusOK, listResponse{Workloads: active})
}

// handleGetWorkload retrieves the specification of a specific workload by its unique UUID.
// Returns 404 Not Found if the workload does not exist or has been removed.
func (s *Server) handleGetWorkload(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload id: "+idStr)
		return
	}

	spec, err := s.workloads.Get(r.Context(), id)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to get workload from view", logs.String("id", idStr))
		return
	}

	if spec == nil || spec.Removed {
		writeError(w, http.StatusNotFound, "workload not found")
		return
	}

	writeJSON(w, http.StatusOK, internalToSDKWorkload(*spec))
}

// handleWorkloadStats returns live utilization for one workload by its
// unique UUID. Readings come from the reconciler sampler, never the
// journal: absent samples (never sampled, already stopped, sampler
// missing) report 404 Not Found.
func (s *Server) handleWorkloadStats(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload id: "+idStr)
		return
	}

	if s.sampler == nil {
		writeError(w, http.StatusNotFound, "workload stats not found")
		return
	}

	sample, ok := s.sampler.Workloads()[id]
	if !ok {
		writeError(w, http.StatusNotFound, "workload stats not found")
		return
	}
	pressure := s.sampler.LastHost()
	avgCPU, avgMem, _ := s.sampler.Trend(id)

	// The memory limit comes from the spec when it is still around; a
	// missing spec only drops the limit, never the readings.
	var memLimitMB uint64
	if s.workloads != nil {
		spec, err := s.workloads.Get(r.Context(), id)
		if err != nil {
			s.logger.Error("get workload for stats", logs.Error(err), logs.String("id", idStr))
		} else if spec != nil && spec.Resources.MemoryMB > 0 {
			memLimitMB = uint64(spec.Resources.MemoryMB)
		}
	}

	writeJSON(w, http.StatusOK, sdk.WorkloadStats{
		CPUPercent:    sample.CPUPercent,
		MemPercent:    sample.MemPercent,
		MemUsageMB:    sample.MemUsageMB,
		MemLimitMB:    memLimitMB,
		AvgCPUPercent: avgCPU,
		AvgMemPercent: avgMem,
		Node: sdk.NodeStatus{
			ID:          s.nodeID,
			CPUPercent:  pressure.CPU,
			MemPercent:  pressure.Mem,
			DiskPercent: pressure.Disk,
		},
	})
}

// handleWorkloadLogs returns one workload's captured stdout/stderr lines
// oldest-first, optionally tailed to the last N. Rings hold the lines
// since host-process start (1000 lines). Absent rings report 404,
// mirroring stats: nothing sampled, nothing to show.
func (s *Server) handleWorkloadLogs(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload id: "+idStr)
		return
	}

	if s.sampler == nil {
		writeError(w, http.StatusNotFound, "workload logs not found")
		return
	}

	lines := s.sampler.LogLines(id)
	if len(lines) == 0 {
		writeError(w, http.StatusNotFound, "workload logs not found")
		return
	}

	tailStr := r.URL.Query().Get("tail")
	if tailStr != "" {
		tail, err := strconv.Atoi(tailStr)
		if err != nil || tail < 0 {
			writeError(w, http.StatusBadRequest, "invalid tail parameter: must be a non-negative integer")
			return
		}
		if tail > 0 && tail < len(lines) {
			lines = lines[len(lines)-tail:]
		}
	}

	out := make([]sdk.LogLine, 0, len(lines))
	for _, line := range lines {
		out = append(out, sdk.LogLine{At: line.At, Stream: line.Stream, Line: line.Text})
	}
	writeJSON(w, http.StatusOK, logsResponse{Logs: out})
}

// handleUpdateImage bumps a live workload's image label without changing
// its identity: same ID, same assignment, epoch plus one so the copy
// deterministically supersedes the stored one (a plain resubmit could
// lose to byte comparison). The image is a label only and no fetch
// happens anywhere; the node reconciles the drift by restarting the host
// process from staged files. Rollback is another bump.
func (s *Server) handleUpdateImage(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload id: "+idStr)
		return
	}

	var input sdk.ImageUpdate
	if !decodeBody(w, r, &input) {
		return
	}
	input.Image = strings.TrimSpace(input.Image)
	if input.Image == "" {
		writeError(w, http.StatusBadRequest, "workload image reference is required")
		return
	}

	// Serialize with submit and delete under submitMu: the whole
	// Get -> mutate -> RecordEvent sequence must be atomic locally,
	// or two concurrent updates both read epoch N and both write
	// epoch N+1, silently losing the first update's fields. The
	// lock covers only local IPC handlers; a concurrent scheduler
	// reassignment can still race this read-modify-write, and the
	// view's epoch tiebreak (higher epoch wins) resolves that race
	// deterministically instead of preventing the loser.
	s.submitMu.Lock()
	defer s.submitMu.Unlock()

	spec, err := s.workloads.Get(r.Context(), id)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to get workload for update", logs.String("id", idStr))
		return
	}
	if spec == nil || spec.Removed {
		writeError(w, http.StatusNotFound, "workload not found")
		return
	}

	err = spec.Validate()
	if err != nil {
		writeError(w, http.StatusBadRequest, "stored workload spec is invalid: "+err.Error())
		return
	}

	updated := *spec
	updated.Image = strings.TrimSpace(input.Image)
	if updated.AssignmentEpoch == math.MaxUint64 {
		writeError(w, http.StatusConflict, "workload epoch exhausted, resubmit as new")
		return
	}
	updated.AssignmentEpoch++
	err = updated.Validate()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload: "+err.Error())
		return
	}
	payload, err := json.Marshal(updated)
	if err != nil {
		s.logger.Error("failed to marshal updated spec", logs.Error(err))
		writeError(w, http.StatusInternalServerError, "failed to marshal updated spec")
		return
	}

	event := journal.NewEvent(s.nodeID, journalview.EventTypeWorkloadSpec, payload)
	err = journalview.RecordEventAndLog(r.Context(), s.logger, s.journal, s.views, event, "workload.spec updated",
		logs.String("workload_id", id.String()),
		logs.String("image", updated.Image),
	)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to commit update event to journal")
		return
	}

	writeJSON(w, http.StatusOK, internalToSDKWorkload(updated))
}

// handleDeleteWorkload marks a workload as removed by appending a tombstone event to the journal:
// 1. Verifies the workload exists and is not already removed.
// 2. Creates a tombstone spec with Removed = true.
// 3. Appends the tombstone event to the journal and updates materialized views.
// 4. Returns 204 No Content upon success.
func (s *Server) handleDeleteWorkload(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workload id: "+idStr)
		return
	}

	// Serialize with submit and update under submitMu (see
	// handleUpdateImage): the Get -> tombstone -> RecordEvent
	// sequence must be atomic locally so a concurrent update cannot
	// resurrect the spec this delete just read, or vice versa. A
	// concurrent scheduler reassignment can still race it; the
	// view's epoch tiebreak resolves that winner deterministically.
	s.submitMu.Lock()
	defer s.submitMu.Unlock()

	spec, err := s.workloads.Get(r.Context(), id)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to get workload for deletion", logs.String("id", idStr))
		return
	}

	if spec == nil || spec.Removed {
		writeError(w, http.StatusNotFound, "workload not found")
		return
	}

	tombstone := *spec
	tombstone.Removed = true
	if tombstone.AssignmentEpoch < math.MaxUint64 {
		tombstone.AssignmentEpoch++
	}

	payload, err := json.Marshal(tombstone)
	if err != nil {
		s.logger.Error("failed to marshal tombstone spec", logs.Error(err))
		writeError(w, http.StatusInternalServerError, "failed to marshal tombstone")
		return
	}

	event := journal.NewEvent(s.nodeID, journalview.EventTypeWorkloadSpec, payload)
	err = journalview.RecordEvent(r.Context(), s.journal, s.views, event)
	if err != nil {
		writeInternal(w, s.logger, err, "failed to commit tombstone event to journal")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleNodeTrail returns our recorded positions oldest-first, from the
// ring: the roam since boot, not the full track file (see docs/trail.md).
// Memory-only by design here; durability lives in track.jsonl, and
// nothing reaches the journal either way.
func (s *Server) handleNodeTrail(w http.ResponseWriter, _ *http.Request) {
	if s.sampler == nil {
		writeError(w, http.StatusServiceUnavailable, "trail unavailable")
		return
	}

	trail := make([]sdk.TrailPoint, 0)
	for _, p := range s.sampler.Trail() {
		trail = append(trail, sdk.TrailPoint{At: p.At, Lat: p.Pos.Lat, Lon: p.Pos.Lon})
	}

	writeJSON(w, http.StatusOK, trailResponse{Trail: trail})
}

// handleSetPosition applies one live position fix through the single write
// path: persist to config first so the fix survives restarts, then gossip,
// trail, and track log together. Persist failure applies nothing, keeping
// the operation all-or-nothing. Invalid coordinates are a 400; the exact
// zero point is allowed and means unknown, matching gossip convention.
func (s *Server) handleSetPosition(w http.ResponseWriter, r *http.Request) {
	if s.sampler == nil || s.peerService == nil {
		writeError(w, http.StatusServiceUnavailable, "position unavailable")
		return
	}

	var input sdk.Position
	if !decodeBody(w, r, &input) {
		return
	}
	pos := geo.Point{Lat: input.Lat, Lon: input.Lon}
	if !pos.Valid() {
		writeError(w, http.StatusBadRequest, "position outside the planet")
		return
	}

	err := node.PersistPosition(pos.Lat, pos.Lon)
	if err != nil {
		writeInternal(w, s.logger, err, "persist position")
		return
	}

	s.peerService.SetPosition(pos.Lat, pos.Lon)
	s.sampler.RecordPosition(pos)
	err = s.peerService.Publish()
	if err != nil {
		s.logger.Debug("publish position", logs.Error(err))
	}

	writeJSON(w, http.StatusOK, input)
}

// handleListNodes queries the peer discovery service for all known cluster nodes.
func (s *Server) handleListNodes(w http.ResponseWriter, _ *http.Request) {
	if s.peerService == nil {
		writeJSON(w, http.StatusOK, nodesResponse{Nodes: []sdk.Node{}})
		return
	}

	members, err := s.peerService.Members()
	if err != nil {
		writeInternal(w, s.logger, err, "failed to query peer members")
		return
	}

	nodes := make([]sdk.Node, 0, len(members))
	for _, m := range members {
		nodes = append(nodes, sdk.Node{
			ID:                 m.ID,
			Address:            m.Address.String(),
			State:              string(m.State),
			WireGuardPublicKey: m.Metadata.WireGuardPublicKey,
			CPUPercent:         m.Metadata.CPUPercent,
			MemPercent:         m.Metadata.MemPercent,
			DiskPercent:        m.Metadata.DiskPercent,
			Lat:                m.Metadata.Lat,
			Lon:                m.Metadata.Lon,
			Anchor:             m.Metadata.Anchor,
		})
	}
	if len(nodes) > maxServeNodes {
		s.logger.Error("node list over cap, refusing to serialize",
			logs.Int("count", len(nodes)), logs.Int("cap", maxServeNodes))
		writeError(w, http.StatusInternalServerError, "too many nodes to list")
		return
	}

	writeJSON(w, http.StatusOK, nodesResponse{Nodes: nodes})
}

// Model Translation (SDK <-> Internal Runtime)
// sdkToInternalWorkload translates a public sdk.Workload into Concord's internal workload.Spec.
//
//nolint:dupl // sdkToInternal and internalToSDK are directional mirrors by design.
func sdkToInternalWorkload(w sdk.Workload) workload.Spec {
	return workload.Spec{
		ID:                 w.ID,
		Image:              w.Image,
		Command:            w.Command,
		Env:                w.Env,
		Resources:          workload.Resources{CPUShares: w.Resources.CPUShares, MemoryMB: w.Resources.MemoryMB},
		Restart:            workload.RestartPolicy(w.Restart),
		HostPort:           w.HostPort,
		ContainerPort:      w.ContainerPort,
		StopTimeoutSeconds: w.StopTimeoutSeconds,
		HealthAction:       workload.HealthAction(w.HealthAction),
		HealthPath:         w.HealthPath,
		HealthProbe:        workload.HealthProbe(w.HealthProbe),
		HealthCommand:      w.HealthCommand,
		DependsOn:          w.DependsOn,
		QoS:                workload.QoS(w.QoS),
		Files:              sdkFilesToInternal(w.Files),
	}
}

// sdkFilesToInternal converts SDK file pointers to internal refs.
func sdkFilesToInternal(files []sdk.FileRef) []workload.FileRef {
	out := make([]workload.FileRef, 0, len(files))
	for _, file := range files {
		out = append(out, workload.FileRef{Path: file.Path, Digest: file.Digest, Mode: file.Mode})
	}
	return out
}

// internalToSDKWorkload translates an internal workload.Spec into a public sdk.Workload.
//
//nolint:dupl // sdkToInternal and internalToSDK are directional mirrors by design.
func internalToSDKWorkload(s workload.Spec) sdk.Workload {
	return sdk.Workload{
		ID:                 s.ID,
		Image:              s.Image,
		Command:            s.Command,
		Env:                s.Env,
		Resources:          sdk.Resources{CPUShares: s.Resources.CPUShares, MemoryMB: s.Resources.MemoryMB},
		Restart:            sdk.RestartPolicy(s.Restart),
		HostPort:           s.HostPort,
		ContainerPort:      s.ContainerPort,
		StopTimeoutSeconds: s.StopTimeoutSeconds,
		HealthAction:       sdk.HealthAction(s.HealthAction),
		HealthPath:         s.HealthPath,
		HealthProbe:        sdk.HealthProbe(s.HealthProbe),
		HealthCommand:      s.HealthCommand,
		DependsOn:          s.DependsOn,
		QoS:                sdk.QoS(s.QoS),
		Files:              internalFilesToSDK(s.Files),
	}
}

// internalFilesToSDK converts internal file refs to SDK pointers.
func internalFilesToSDK(files []workload.FileRef) []sdk.FileRef {
	out := make([]sdk.FileRef, 0, len(files))
	for _, file := range files {
		out = append(out, sdk.FileRef{Path: file.Path, Digest: file.Digest, Mode: file.Mode})
	}
	return out
}
