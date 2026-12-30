// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/google/uuid"

	"gopkg.in/yaml.v3"

	sdk "github.com/podomy/concord-sdk"
)

// maxWorkloadSpecBytes caps spec-file ingestion so a giant file
// cannot balloon CLI memory before parsing.
const maxWorkloadSpecBytes = 1 << 20

// isYAMLWorkloadArg reports whether a positional workload-run
// argument names a YAML workload spec file. The suffix is the
// trigger (mirroring kubectl-style file ingest): a .yaml/.yml
// first positional is read as a spec, never as an image label,
// unless it follows `--` (see firstPositionalAfterDashDash).
func isYAMLWorkloadArg(arg string) bool {
	lower := strings.ToLower(arg)
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
}

// firstPositionalAfterDashDash reports whether the first
// positional token in args comes after a bare `--` separator.
// Such a token is a verbatim image/command, never a spec file,
// which is the escape hatch for .yaml-suffixed image labels.
func firstPositionalAfterDashDash(args []string, takesValue map[string]bool) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return i+1 < len(args)
		}
		if isHelpRequest(a) {
			continue
		}
		if isLongFlagToken(a) {
			next, hasNext := peekNext(args, i)
			_, consumed := splitLongFlag(a, takesValue, next, hasNext)
			if consumed {
				i++
			}
			continue
		}
		if isShortFlagToken(a) {
			next, hasNext := peekNext(args, i)
			_, consumed := splitShortFlag(a, takesValue, next, hasNext)
			if consumed {
				i++
			}
			continue
		}
		return false
	}
	return false
}

// yamlWorkloadSpec is the YAML form of an sdk.Workload spec.
// Field names mirror the SDK struct's JSON tags. Zero values mean
// "unset": builder defaults apply unless a flag overrides.
type yamlWorkloadSpec struct {
	Image              string             `yaml:"image"`
	Command            []string           `yaml:"command"`
	Env                map[string]string  `yaml:"env"`
	Resources          yamlResources      `yaml:"resources"`
	Restart            string             `yaml:"restart"`
	HostPort           uint16             `yaml:"host_port"`
	ContainerPort      uint16             `yaml:"container_port"`
	StopTimeoutSeconds int                `yaml:"stop_timeout_seconds"`
	HealthAction       string             `yaml:"health_action"`
	HealthPath         string             `yaml:"health_path"`
	HealthProbe        string             `yaml:"health_probe"`
	HealthCommand      []string           `yaml:"health_command"`
	DependsOn          []string           `yaml:"depends_on"`
	QoS                string             `yaml:"qos"`
	Files              []yamlWorkloadFile `yaml:"files"`
}

type yamlResources struct {
	CPUShares uint64 `yaml:"cpu_shares"`
	MemoryMB  int64  `yaml:"memory_mb"`
}

// yamlWorkloadFile is one staged-file entry. Source is the local
// file to push (resolved relative to the spec file's directory
// when not absolute; default is Path itself, correct when the
// staged path already exists locally, e.g. inside a node
// container). Digest optionally pins an already-pushed blob;
// such entries submit without a push and must not set Source.
// Mode is octal in YAML (0755 parses as 493), up to 0777.
type yamlWorkloadFile struct {
	Path   string `yaml:"path"`
	Source string `yaml:"source,omitempty"`
	Digest string `yaml:"digest,omitempty"`
	Mode   uint32 `yaml:"mode,omitempty"`
}

// loadWorkloadYAML reads and strictly parses a workload spec
// file. Unknown keys and trailing documents are rejected so
// typos fail at ingest instead of being silently dropped.
func loadWorkloadYAML(path string) (yamlWorkloadSpec, error) {
	data, err := readWorkloadSpecFile(path)
	if err != nil {
		return yamlWorkloadSpec{}, err
	}
	return decodeWorkloadSpec(data, path)
}

// readWorkloadSpecFile reads a spec file with pushFileFlag-style
// hardening: stat before open (a FIFO with no writer never
// blocks the open), non-blocking open, handle re-stat, and a
// size cap enforced before and during the read.
func readWorkloadSpecFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat spec file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("spec file %q is not a regular file", path)
	}
	if info.Size() > maxWorkloadSpecBytes {
		return nil, fmt.Errorf("spec file %q is %d bytes, over the %d-byte cap", path, info.Size(), maxWorkloadSpecBytes)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // user-named spec file for workload run
	if err != nil {
		return nil, fmt.Errorf("open spec file %q: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read already decided the outcome
	info, err = f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat spec file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("spec file %q is not a regular file", path)
	}
	if info.Size() > maxWorkloadSpecBytes {
		return nil, fmt.Errorf("spec file %q is %d bytes, over the %d-byte cap", path, info.Size(), maxWorkloadSpecBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkloadSpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read spec file %q: %w", path, err)
	}
	if len(data) > maxWorkloadSpecBytes {
		return nil, fmt.Errorf("spec file %q is over the %d-byte cap", path, maxWorkloadSpecBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("spec file %q is empty", path)
	}
	return data, nil
}

// decodeWorkloadSpec strictly decodes spec bytes: KnownFields
// on, null-only documents reported empty, strict scalar checks
// over the node tree, and trailing documents consumed to EOF
// (empty ones are harmless separators; non-empty ones and parse
// errors anywhere in the stream are rejected, so an empty
// second document cannot shield a third).
func decodeWorkloadSpec(data []byte, path string) (yamlWorkloadSpec, error) {
	var spec yamlWorkloadSpec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	err := dec.Decode(&spec)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return yamlWorkloadSpec{}, fmt.Errorf("spec file %q is empty", path)
		}
		return yamlWorkloadSpec{}, fmt.Errorf("parse spec file %q: %w", path, err)
	}
	// A null-only document (bare ---) strict-decodes to a zero
	// spec; report it as empty instead of letting it fail the
	// later image/binary guard with a misleading message. A
	// second decoder over the in-memory bytes checks the node
	// tag (the strict decode above already validated fields).
	var node yaml.Node
	nodeDec := yaml.NewDecoder(bytes.NewReader(data))
	err = nodeDec.Decode(&node)
	if err != nil {
		// The strict struct decode above already accepted these
		// bytes, so a node-decode failure here is unexpected;
		// fail closed instead of skipping strict-scalar checks.
		return yamlWorkloadSpec{}, fmt.Errorf("parse spec file %q: %w", path, err)
	}
	if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
		return yamlWorkloadSpec{}, fmt.Errorf("spec file %q is empty", path)
	}
	err = validateYAMLStrictScalars(&node)
	if err != nil {
		return yamlWorkloadSpec{}, fmt.Errorf("parse spec file %q: %w", path, err)
	}
	for {
		var extra any
		err = dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return yamlWorkloadSpec{}, fmt.Errorf("parse spec file %q: trailing content: %w", path, err)
		}
		if extra != nil {
			return yamlWorkloadSpec{}, fmt.Errorf("parse spec file %q: multiple YAML documents, want exactly one", path)
		}
	}
	return spec, nil
}

// validateYAMLStrictScalars rejects values yaml.v3 would
// otherwise silently drop or coerce when decoding into the
// typed spec: nulls anywhere (sequence elements, map keys,
// field values), floats/bools for integer fields, and
// non-string scalars for string fields and list elements. The
// submitted spec must match the written spec exactly.
func validateYAMLStrictScalars(node *yaml.Node) error {
	err := rejectYAMLNulls(node)
	if err != nil {
		return err
	}
	root := resolveYAMLAlias(node)
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = resolveYAMLAlias(root.Content[0])
	}
	if root.Kind != yaml.MappingNode {
		return nil // type mismatch already reported by strict decode
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := resolveYAMLAlias(root.Content[i])
		err := rejectYAMLMergeKey(key)
		if err != nil {
			return err
		}
		if key.Tag != "!!str" {
			return fmt.Errorf("mapping key must be a plain string, got %s %q", key.Tag, key.Value)
		}
		val := resolveYAMLAlias(root.Content[i+1])
		err = validateYAMLTopField(key.Value, val)
		if err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLTopField(field string, val *yaml.Node) error {
	switch field {
	case "host_port", "container_port", "stop_timeout_seconds":
		return requireYAMLIntTag(field, val)
	case "image", "restart", "health_action", "health_path", "health_probe", "qos":
		return requireYAMLStringTag(field, val)
	case "command", "health_command", "depends_on":
		return validateYAMLStringList(field, val)
	case "env":
		return validateYAMLEnvNode(val)
	case "resources":
		return validateYAMLResourcesNode(val)
	case "files":
		return validateYAMLFilesNode(val)
	}
	return nil
}

func validateYAMLStringList(field string, val *yaml.Node) error {
	if val.Kind != yaml.SequenceNode {
		return nil
	}
	for _, el := range val.Content {
		err := requireYAMLStringTag(field+" element", el)
		if err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLEnvNode(val *yaml.Node) error {
	if val.Kind != yaml.MappingNode {
		return nil
	}
	seen := make(map[string]bool, len(val.Content)/2)
	for j := 0; j+1 < len(val.Content); j += 2 {
		envKey := resolveYAMLAlias(val.Content[j])
		err := rejectYAMLMergeKey(envKey)
		if err != nil {
			return err
		}
		// yaml.v3's duplicate-key check compares raw nodes, so
		// alias keys evade it; track resolved names ourselves.
		if seen[envKey.Value] {
			return fmt.Errorf("duplicate env key %q", envKey.Value)
		}
		seen[envKey.Value] = true
		err = requireYAMLStringTag("env key", val.Content[j])
		if err != nil {
			return err
		}
		err = requireYAMLStringTag("env value", val.Content[j+1])
		if err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLResourcesNode(val *yaml.Node) error {
	if val.Kind != yaml.MappingNode {
		return nil
	}
	for j := 0; j+1 < len(val.Content); j += 2 {
		rk := resolveYAMLAlias(val.Content[j])
		err := rejectYAMLMergeKey(rk)
		if err != nil {
			return err
		}
		if rk.Tag != "!!str" {
			return fmt.Errorf("mapping key must be a plain string, got %s %q", rk.Tag, rk.Value)
		}
		err = requireYAMLIntTag("resources."+rk.Value, val.Content[j+1])
		if err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLFilesNode(val *yaml.Node) error {
	if val.Kind != yaml.SequenceNode {
		return nil
	}
	for _, entryNode := range val.Content {
		entry := resolveYAMLAlias(entryNode)
		if entry.Kind != yaml.MappingNode {
			continue
		}
		err := validateYAMLFileEntryNode(entry)
		if err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLFileEntryNode(entry *yaml.Node) error {
	for j := 0; j+1 < len(entry.Content); j += 2 {
		fkNode := resolveYAMLAlias(entry.Content[j])
		err := rejectYAMLMergeKey(fkNode)
		if err != nil {
			return err
		}
		if fkNode.Tag != "!!str" {
			return fmt.Errorf("mapping key must be a plain string, got %s %q", fkNode.Tag, fkNode.Value)
		}
		fk, fv := fkNode.Value, entry.Content[j+1]
		switch fk {
		case "mode":
			err = requireYAMLIntTag("files.mode", fv)
			if err != nil {
				return err
			}
		case "path", "source", "digest":
			err = requireYAMLStringTag("files."+fk, fv)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveYAMLAlias follows alias nodes to their anchored target
// so checks see the decoded key/value, including anchors used
// as mapping keys. Cyclic aliases cannot occur: the parser
// rejects undefined anchors and yaml.v3 caps alias expansion.
func resolveYAMLAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	return node
}

// rejectYAMLMergeKey bans YAML merge keys (<<): merged fields
// would bypass the per-field tag checks below, so specs must
// spell fields out literally.
func rejectYAMLMergeKey(key *yaml.Node) error {
	if key.Tag == "!!merge" || key.Value == "<<" {
		return fmt.Errorf("merge keys (<<) are not allowed in a workload spec (found at line %d)", key.Line)
	}
	return nil
}

func rejectYAMLNulls(node *yaml.Node) error {
	if node.Tag == "!!null" {
		return fmt.Errorf("null values are not allowed in a workload spec (found at line %d)", node.Line)
	}
	for _, child := range node.Content {
		err17 := rejectYAMLNulls(child)
		if err17 != nil {
			return err17
		}
	}
	// Alias nodes point at their anchored target; the anchor was
	// already visited as a mapping/sequence child above, and
	// yaml.v3 alias-ratio limits apply at decode time.
	return nil
}

func requireYAMLIntTag(field string, node *yaml.Node) error {
	node = resolveYAMLAlias(node)
	if node.Tag != "!!int" {
		return fmt.Errorf("%s must be an integer, got %s %q", field, node.Tag, node.Value)
	}
	return nil
}

func requireYAMLStringTag(field string, node *yaml.Node) error {
	node = resolveYAMLAlias(node)
	// Core tags other than !!str coerce (int/bool/float/timestamp/
	// binary) and are rejected. Custom tags (!foo, !<...>) decode
	// to the literal scalar text with no coercion, so they pass
	// and downstream validators see the exact decoded string.
	if node.Tag != "!!str" && strings.HasPrefix(node.Tag, "!!") {
		return fmt.Errorf("%s must be a string, got %s %q", field, node.Tag, node.Value)
	}
	return nil
}

// validateYAMLEnv mirrors the server env rules (validateEnv) so
// bad entries fail at ingest instead of after file pushes:
// at most 64 entries, keys 1-128 chars matching the POSIX name
// shape with no loader override, values control-free and bounded.
func validateYAMLEnv(env map[string]string) error {
	if len(env) > 64 {
		return fmt.Errorf("env exceeds 64 entries: %d", len(env))
	}
	for k, v := range env {
		if len(k) == 0 || len(k) > 128 || !validEnvKey(k) {
			return fmt.Errorf("invalid environment variable key %q; key must match [A-Za-z_][A-Za-z0-9_]* and be 1-128 chars", k)
		}
		if strings.HasPrefix(k, "LD_") {
			return fmt.Errorf("env key overrides the loader, rejected: %q", k)
		}
		if yamlHasControl(k) {
			return fmt.Errorf("env key carries control bytes: %q", k)
		}
		if yamlHasControl(v) {
			return fmt.Errorf("env value for %q carries control bytes", k)
		}
		if len(v) > 4096 {
			return fmt.Errorf("env value for %q exceeds 4096 bytes: %d", k, len(v))
		}
	}
	return nil
}

func yamlHasControl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// validateYAMLHealthPath mirrors the server health-path rule:
// empty is the default, otherwise a short absolute path over a
// restricted rune set (no query, fragment, or controls).
func validateYAMLHealthPath(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 256 {
		return fmt.Errorf("health path exceeds 256 bytes: %d", len(path))
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("health path must start with /: %q", path)
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("health path carries control characters: %q", path)
		}
		if !isYAMLHealthPathRune(r) {
			return fmt.Errorf("health path carries bad character %q: %q", string(r), path)
		}
	}
	return nil
}

func isYAMLHealthPathRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("/-_.~", r)
}

// validateYAMLArgv mirrors the server command rule for both
// command and health_command argv lists.
func validateYAMLArgv(field string, argv []string) error {
	if len(argv) > 64 {
		return fmt.Errorf("%s exceeds 64 args: %d", field, len(argv))
	}
	for i, arg := range argv {
		if arg == "" {
			return fmt.Errorf("%s arg %d is empty", field, i)
		}
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%s arg %d carries a NUL byte", field, i)
		}
		if len(arg) > 8192 {
			return fmt.Errorf("%s arg exceeds 8192 bytes: %d", field, len(arg))
		}
	}
	return nil
}

// yamlMergedEnv merges YAML env with explicitly-set --env
// values (flag wins per key), then applies the server-mirrored
// env rules to the merged result.
func yamlMergedEnv(s yamlWorkloadSpec, rf *runFlags, set func(...string) bool) (map[string]string, error) {
	env := maps.Clone(s.Env)
	if env == nil {
		env = make(map[string]string)
	}
	if set("env", "e") {
		flagEnv, err := parseEnvVars(rf.envFlags)
		if err != nil {
			return nil, err
		}
		maps.Copy(env, flagEnv)
	}
	err := validateYAMLEnv(env)
	if err != nil {
		return nil, err
	}
	return env, nil
}

type yamlHealthValues struct {
	path   string
	action sdk.HealthAction
	probe  sdk.HealthProbe
	cmd    []string
}

// yamlEffectiveHealth resolves health fields with explicit-flag
// overrides. YAML health_command is an exact argv list preserved
// verbatim; the CLI --health-cmd string form splits on
// whitespace, as before.
func yamlEffectiveHealth(s yamlWorkloadSpec, rf *runFlags, set func(...string) bool) (yamlHealthValues, error) {
	path := s.HealthPath
	if path == "" {
		path = "/health"
	}
	if set("health-path") {
		path = rf.healthPath
	}
	healthActionStr := s.HealthAction
	if set("health-action") {
		healthActionStr = rf.healthAction
	}
	action, err := parseHealthActionValue(healthActionStr)
	if err != nil {
		return yamlHealthValues{}, err
	}
	healthProbeStr := s.HealthProbe
	if set("health-probe") {
		healthProbeStr = rf.healthProbe
	}
	cmdList := s.HealthCommand
	if set("health-cmd") {
		cmdList = strings.Fields(rf.healthCmd)
	}
	probe, err := parseHealthProbeValue(healthProbeStr, cmdList)
	if err != nil {
		return yamlHealthValues{}, err
	}
	err = validateYAMLHealthPath(path)
	if err != nil {
		return yamlHealthValues{}, err
	}
	err = validateYAMLArgv("command", s.Command)
	if err != nil {
		return yamlHealthValues{}, err
	}
	err = validateYAMLArgv("health_command", cmdList)
	if err != nil {
		return yamlHealthValues{}, err
	}
	return yamlHealthValues{path: path, action: action, probe: probe, cmd: cmdList}, nil
}

type yamlResourceValues struct {
	cpu           uint64
	cpuSet        bool
	memory        int64
	memorySet     bool
	hostPort      uint16
	containerPort uint16
}

// yamlEffectiveResources resolves ports and quotas with
// explicit-flag overrides (explicit zero counts as set) and
// range-checks the effective values against server quotas.
func yamlEffectiveResources(s yamlWorkloadSpec, rf *runFlags, set func(...string) bool) (yamlResourceValues, error) {
	hostPort, containerPort := s.HostPort, s.ContainerPort
	if set("port", "p") {
		var err error
		hostPort, containerPort, err = parsePortMapping(rf.port)
		if err != nil {
			return yamlResourceValues{}, err
		}
	}
	cpu := s.Resources.CPUShares
	cpuSet := cpu > 0
	if set("cpu") {
		cpu, cpuSet = rf.cpu, true
	}
	memory := s.Resources.MemoryMB
	memorySet := memory != 0
	if set("memory") {
		memory, memorySet = rf.memory, true
	}
	if cpu > 1<<20 {
		return yamlResourceValues{}, fmt.Errorf("cpu shares %d exceed maximum %d", cpu, 1<<20)
	}
	if memory < 0 || memory > 1<<20 {
		return yamlResourceValues{}, fmt.Errorf("memory limit %d out of range 0-%d MB", memory, 1<<20)
	}
	if s.StopTimeoutSeconds < 0 || s.StopTimeoutSeconds > 86400 {
		return yamlResourceValues{}, fmt.Errorf("stop_timeout_seconds %d out of range 0-86400", s.StopTimeoutSeconds)
	}
	return yamlResourceValues{
		cpu: cpu, cpuSet: cpuSet, memory: memory, memorySet: memorySet,
		hostPort: hostPort, containerPort: containerPort,
	}, nil
}

// workload builds the SDK spec from YAML values, applying
// explicitly-set CLI flags (explicit, keyed by flag name) as
// overrides. Short flag aliases p/e normalize to port/env.
// Scalar flags override; env merges per key (flag wins) and
// depends_on appends (handled by the caller).
func (s yamlWorkloadSpec) workload(rf *runFlags, explicit map[string]bool) (sdk.Workload, error) {
	set := func(names ...string) bool {
		for _, n := range names {
			if explicit[n] {
				return true
			}
		}
		return false
	}

	env, err := yamlMergedEnv(s, rf, set)
	if err != nil {
		return sdk.Workload{}, err
	}
	restart := s.Restart
	if set("restart") {
		restart = rf.restart
	}
	qos := s.QoS
	if set("qos") {
		qos = rf.qos
	}
	health, err := yamlEffectiveHealth(s, rf, set)
	if err != nil {
		return sdk.Workload{}, err
	}
	trimmedImage := strings.TrimSpace(s.Image)
	if len(trimmedImage) > 4096 {
		return sdk.Workload{}, fmt.Errorf("image label exceeds 4096 bytes: %d", len(trimmedImage))
	} else if yamlHasControl(trimmedImage) {
		return sdk.Workload{}, fmt.Errorf("image label carries control bytes: %q", trimmedImage)
	}
	qosClass, err := parseQoSFlag(qos)
	if err != nil {
		return sdk.Workload{}, err
	}
	res, err := yamlEffectiveResources(s, rf, set)
	if err != nil {
		return sdk.Workload{}, err
	}

	return yamlBuildWorkload(s, env, health, res, trimmedImage, restart, qosClass)
}

// yamlBuildWorkload assembles and validates the SDK spec from
// the effective YAML/flag values.
func yamlBuildWorkload(s yamlWorkloadSpec, env map[string]string, health yamlHealthValues, res yamlResourceValues, trimmedImage, restart string, qosClass sdk.QoS) (sdk.Workload, error) {
	builder := sdk.NewWorkload().
		Image(trimmedImage).
		Command(s.Command...).
		Restart(sdk.RestartPolicy(strings.ToLower(strings.TrimSpace(restart)))).
		HealthCheck(health.path, health.action).
		HealthProbe(health.probe, health.cmd...).
		QoS(qosClass)
	if res.cpuSet {
		builder = builder.CPUShares(res.cpu)
	}
	if res.memorySet {
		builder = builder.MemoryMB(res.memory)
	}
	if s.StopTimeoutSeconds > 0 {
		builder = builder.StopTimeoutSeconds(s.StopTimeoutSeconds)
	}
	if res.hostPort > 0 || res.containerPort > 0 {
		// One-sided mappings fail in Build validation instead
		// of being silently dropped to a portless workload.
		builder = builder.Port(res.hostPort, res.containerPort)
	}
	for k, v := range env {
		builder = builder.Env(k, v)
	}

	workload, err := builder.Build()
	if err != nil {
		return sdk.Workload{}, fmt.Errorf("build workload spec: %w", err)
	}
	return workload, nil
}

// yamlFileItems converts YAML file entries, in file order, into
// ordered push items: source entries push their local bytes,
// digest-pinned entries carry a preset ref and never push.
// Relative sources resolve against specDir (the spec file's
// directory). Staged paths must be absolute and clean and modes
// octal up to 0777, validated here pre-dial.
func yamlFileItems(s yamlWorkloadSpec, specDir string) ([]filePushItem, error) {
	// No raw count cap here: submitWorkloadSpec caps the deduped
	// item count at 64 pre-dial, so duplicate-heavy YAML that
	// collapses to <=64 staged paths stays valid.
	items := make([]filePushItem, 0, len(s.Files))
	for _, f := range s.Files {
		item, err := yamlFileItem(f, specDir)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func validateYAMLFilePath(f yamlWorkloadFile) error {
	if len(f.Path) > 4096 {
		return fmt.Errorf("file path exceeds 4096 bytes: %d", len(f.Path))
	}
	if yamlHasControl(f.Path) {
		return fmt.Errorf("file path carries control bytes: %q", f.Path)
	}
	if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path {
		return fmt.Errorf("files entry path %q must be absolute and clean", f.Path)
	}
	if f.Mode > 0o777 {
		return fmt.Errorf("files entry %q mode %o exceeds 0777; write the mode in octal (e.g. 0755)", f.Path, f.Mode)
	}
	return nil
}

func yamlFileItem(f yamlWorkloadFile, specDir string) (filePushItem, error) {
	err := validateYAMLFilePath(f)
	if err != nil {
		return filePushItem{}, err
	}
	if f.Digest != "" {
		if f.Source != "" {
			return filePushItem{}, fmt.Errorf("files entry %q sets both source and digest; remove source to pin the digest or remove digest to push the source", f.Path)
		}
		err := validateYAMLFileDigest(f.Digest)
		if err != nil {
			return filePushItem{}, fmt.Errorf("files entry %q: %w", f.Path, err)
		}
		ref := sdk.FileRef{Path: f.Path, Digest: f.Digest, Mode: f.Mode}
		return filePushItem{preset: &ref}, nil
	}
	local := f.Source
	if local == "" {
		local = f.Path
	}
	if !filepath.IsAbs(local) {
		local = filepath.Join(specDir, local)
	}
	if len(local) > 4096 {
		return filePushItem{}, fmt.Errorf("files entry %q source exceeds 4096 bytes: %d", f.Path, len(local))
	}
	if yamlHasControl(local) {
		return filePushItem{}, fmt.Errorf("files entry %q source carries control bytes: %q", f.Path, local)
	}
	return filePushItem{stagedPath: f.Path, localPath: local, mode: f.Mode}, nil
}

func validateYAMLFileDigest(digest string) error {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return fmt.Errorf("digest must be sha256:<64 lowercase hex>: %q", digest)
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("digest must be sha256:<64 lowercase hex>: %q", digest)
		}
	}
	return nil
}

// dedupeFileRefs drops earlier refs when a staged path repeats,
// keeping the last (flag entries appended after YAML entries
// win) while preserving last-occurrence order.
func dedupeFileRefs(refs []sdk.FileRef) []sdk.FileRef {
	last := make(map[string]int, len(refs))
	for i, ref := range refs {
		last[ref.Path] = i
	}
	out := make([]sdk.FileRef, 0, len(refs))
	for i, ref := range refs {
		if last[ref.Path] == i {
			out = append(out, ref)
		}
	}
	return out
}

// dedupeUUIDs drops duplicate resolved dependency ids, keeping
// first-occurrence order. YAML and --depends-on can name the
// same workload; the server rejects duplicate dependencies.
func dedupeUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]bool, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
