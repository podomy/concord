// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	sdk "github.com/podomy/concord-sdk"
)

func TestIsYAMLWorkloadArg(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"spec.yaml", "spec.yml", "SPEC.YAML", "/tmp/a/b.YML"} {
		if !isYAMLWorkloadArg(arg) {
			t.Errorf("isYAMLWorkloadArg(%q) = false, want true", arg)
		}
	}
	for _, arg := range []string{"nginx:alpine", "yaml", "spec.json", "spec.yaml.bak", ""} {
		if isYAMLWorkloadArg(arg) {
			t.Errorf("isYAMLWorkloadArg(%q) = true, want false", arg)
		}
	}
}

const benchWorkloadYAML = `
image: /benchbase-workload
resources:
  cpu_shares: 1024
  memory_mb: 0
restart: always
host_port: 8080
container_port: 8080
stop_timeout_seconds: 60
health_action: restart
health_path: /health
health_probe: http
qos: besteffort
files:
  - path: /benchbase-workload
    mode: 0755
`

func TestLoadWorkloadYAML(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, benchWorkloadYAML))
	mustNoErr(t, err)
	if spec.Image != "/benchbase-workload" || spec.Restart != "always" {
		t.Fatalf("image/restart = %q/%q", spec.Image, spec.Restart)
	}
	if len(spec.Files) != 1 || spec.Files[0].Path != "/benchbase-workload" {
		t.Fatalf("files = %+v", spec.Files)
	}
	// YAML octal mode: 0755 text parses as decimal 493.
	if spec.Files[0].Mode != 0o755 {
		t.Fatalf("mode = %d (%#o), want 493 (0755 octal)", spec.Files[0].Mode, spec.Files[0].Mode)
	}
}

func TestLoadWorkloadYAMLRejectsUnknownKeys(t *testing.T) {
	t.Parallel()
	path := writeTempSpec(t, "image: x\nbogus_key: 1\n")
	if _, err := loadWorkloadYAML(path); err == nil {
		t.Fatal("unknown key accepted, want strict-parse rejection")
	}
}

func TestLoadWorkloadYAMLRejectsMissingAndDirectory(t *testing.T) {
	t.Parallel()
	if _, err := loadWorkloadYAML(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing spec accepted, want error")
	}
	if _, err := loadWorkloadYAML(t.TempDir()); err == nil {
		t.Fatal("directory spec accepted, want not-regular-file error")
	}
}

func writeTempSpec(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	return path
}

func TestYAMLWorkloadDefaults(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: app:v1\n"))
	mustNoErr(t, err)
	workload, err := spec.workload(&runFlags{}, nil)
	mustNoErr(t, err)
	if workload.Resources.CPUShares != 1024 {
		t.Fatalf("cpu_shares = %d, want builder default 1024", workload.Resources.CPUShares)
	}
	if workload.Restart != sdk.RestartAlways {
		t.Fatalf("restart = %q, want always (builder default)", workload.Restart)
	}
	if workload.HealthPath != "/health" || workload.HealthProbe != sdk.HealthProbeHTTP {
		t.Fatalf("health = %q/%q, want /health http defaults", workload.HealthPath, workload.HealthProbe)
	}
	if workload.QoS != sdk.QoSBestEffort {
		t.Fatalf("qos = %q, want besteffort default", workload.QoS)
	}
	if workload.StopTimeoutSeconds != 60 {
		t.Fatalf("stop_timeout = %d, want builder default 60", workload.StopTimeoutSeconds)
	}
}

func TestYAMLWorkloadFlagOverrides(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, benchWorkloadYAML))
	mustNoErr(t, err)
	rf := &runFlags{
		restart: "on_failure",
		cpu:     2048,
		port:    "9090:9090",
		envFlags: []string{
			"EXTRA=flag",
		},
	}
	workload, err := spec.workload(rf, map[string]bool{
		"restart": true, "cpu": true, "port": true, "env": true,
	})
	mustNoErr(t, err)
	if workload.Restart != sdk.RestartOnFailure {
		t.Fatalf("restart = %q, want flag override on_failure", workload.Restart)
	}
	if workload.Resources.CPUShares != 2048 {
		t.Fatalf("cpu = %d, want flag override 2048", workload.Resources.CPUShares)
	}
	if workload.HostPort != 9090 || workload.ContainerPort != 9090 {
		t.Fatalf("ports = %d:%d, want flag override 9090:9090", workload.HostPort, workload.ContainerPort)
	}
	if workload.Env["EXTRA"] != "flag" {
		t.Fatalf("env = %v, want flag env merged", workload.Env)
	}
	// Non-overridden YAML values survive.
	if workload.HealthPath != "/health" || workload.Image != "/benchbase-workload" {
		t.Fatalf("yaml values lost: %+v", workload)
	}
}

func TestYAMLWorkloadBadHealthAction(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: x\nhealth_action: explode\n"))
	mustNoErr(t, err)
	if _, err := spec.workload(&runFlags{}, nil); err == nil {
		t.Fatal("bad health_action accepted, want error")
	}
}

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func TestYAMLFileItems(t *testing.T) {
	t.Parallel()
	spec := yamlWorkloadSpec{Files: []yamlWorkloadFile{
		{Path: "/bin/app", Mode: 0o755},
		{Path: "/etc/app.conf", Source: "app.conf", Mode: 0o644},
		{Path: "/bin/prebuilt", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o755},
		{Path: "/etc/abs.conf", Source: "/opt/abs.conf", Mode: 0o644},
	}}
	items, err := yamlFileItems(spec, "/spec/dir")
	mustNoErr(t, err)
	if len(items) != 4 {
		t.Fatalf("items = %+v, want 4 in file order", items)
	}
	want := []filePushItem{
		{stagedPath: "/bin/app", localPath: "/bin/app", mode: 0o755},                // default source is staged path
		{stagedPath: "/etc/app.conf", localPath: "/spec/dir/app.conf", mode: 0o644}, // relative source joins spec dir
	}
	for i, w := range want {
		if items[i] != w {
			t.Fatalf("items[%d] = %+v, want %+v", i, items[i], w)
		}
	}
	// Absolute source is preserved verbatim (not spec-dir joined).
	if items[3].localPath != "/opt/abs.conf" {
		t.Fatalf("items[3].localPath = %q, want absolute source preserved", items[3].localPath)
	}
	wantRef := sdk.FileRef{Path: "/bin/prebuilt", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o755}
	if items[2].preset == nil || *items[2].preset != wantRef {
		t.Fatalf("items[2] = %+v", items[2])
	}
}

func TestYAMLFileItemsRejects(t *testing.T) {
	t.Parallel()
	for name, bad := range map[string]yamlWorkloadSpec{
		"bad digest":        {Files: []yamlWorkloadFile{{Path: "/x", Digest: "sha256:nothex"}}},
		"uppercase digest":  {Files: []yamlWorkloadFile{{Path: "/x", Digest: "sha256:" + strings.Repeat("A", 64)}}},
		"short digest":      {Files: []yamlWorkloadFile{{Path: "/x", Digest: "sha256:" + strings.Repeat("a", 63)}}},
		"digest and source": {Files: []yamlWorkloadFile{{Path: "/x", Source: "/tmp/x", Digest: "sha256:" + strings.Repeat("a", 64)}}},
		"relative path":     {Files: []yamlWorkloadFile{{Path: "bin/app"}}},
		"unclean path":      {Files: []yamlWorkloadFile{{Path: "/a/../b"}}},
		"path too long":     {Files: []yamlWorkloadFile{{Path: "/" + strings.Repeat("a", 4096)}}},
		"path control":      {Files: []yamlWorkloadFile{{Path: "/a\x01b"}}},
		"digest no prefix":  {Files: []yamlWorkloadFile{{Path: "/x", Digest: strings.Repeat("a", 64)}}},
		"source control":    {Files: []yamlWorkloadFile{{Path: "/a", Source: "a\tb"}}},
		"source too long":   {Files: []yamlWorkloadFile{{Path: "/a", Source: "/" + strings.Repeat("s", 4096)}}},
		"mode too large":    {Files: []yamlWorkloadFile{{Path: "/x", Mode: 0o7777}}},
	} {
		if _, err := yamlFileItems(bad, "/spec/dir"); err == nil {
			t.Errorf("%s accepted, want validation error", name)
		}
	}
}

func TestLoadWorkloadYAMLRejectsLenientCoercions(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"null file entry":      "image: x\nfiles: [null]\n",
		"null command element": "image: x\ncommand: [null]\n",
		"null env key":         "image: x\nenv:\n  null: v\n",
		"float host_port":      "image: x\nhost_port: 8080.9\n",
		"bool image":           "image: true\n",
		"int command element":  "image: x\ncommand: [123]\n",
		"int env value":        "image: x\nenv:\n  PORT: 8080\n",
		"float file mode":      "image: x\nfiles:\n  - path: /a\n    mode: 493.0\n",
		"null depends_on":      "image: x\ndepends_on: [null]\n",
		"merge image int":      "<<: {image: 123}\n",
		"merge float port":     "image: x\n<<: {host_port: 8080.9, container_port: 80}\n",
		"merge files mode":     "image: x\nfiles:\n  - <<: {path: /a, mode: 493.0}\n",
		"alias key image int":  "env:\n  &k image: foo\n*k: 123\n",
		"alias key files mode": "image: x\nenv:\n  &k mode: foo\nfiles:\n  - path: /a\n    *k: 493.0\n",
		// !!binary-encoded keys decode to field names in yaml.v3
		// but must not bypass dispatch-time tag checks.
		"binary host_port key":  "image: x\n!!binary aG9zdF9wb3J0: 8080.9\ncontainer_port: 80\n",
		"binary env key":        "image: x\n!!binary ZW52: {PORT: 8080}\n",
		"binary image key bool": "!!binary aW1hZ2U=: true\n",
		"binary files mode key": "image: x\nfiles:\n  - path: /a\n    !!binary bW9kZQ==: 493.0\n",
		"binary env value":      "image: x\nenv:\n  A: !!binary aGk=\n",
		"binary resources key":  "image: x\nresources:\n  !!binary Y3B1X3NoYXJlcw==: 512\n",
		"custom resources key":  "image: x\nresources:\n  !foo cpu_shares: 512\n",
		"env alias duplicate":   "image: x\nenv:\n  &k A: first\n  *k: second\n",
	}
	for name, content := range cases {
		if _, err := loadWorkloadYAML(writeTempSpec(t, content)); err == nil {
			t.Errorf("%s accepted, want strict scalar rejection", name)
		}
	}
}

func TestRunWorkloadRunYAMLMissingFile(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{filepath.Join(t.TempDir(), "missing.yaml")})
	if err == nil {
		t.Fatal("missing spec file accepted, want load error before dial")
	}
	if !strings.Contains(err.Error(), "load workload spec") {
		t.Fatalf("error = %q, want load workload spec", err)
	}
}

func TestRunWorkloadRunYAMLRejectsTrailingArgs(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{"spec.yaml", "extra"})
	if err == nil {
		t.Fatal("trailing arg after spec accepted, want error")
	}
	if !strings.Contains(err.Error(), "takes no arguments") {
		t.Fatalf("error = %q, want takes-no-arguments", err)
	}
}

func TestRunWorkloadRunYAMLEmptySpecGuard(t *testing.T) {
	t.Parallel()
	path := writeTempSpec(t, "restart: never\n")
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
	if err == nil {
		t.Fatal("restart-only spec accepted, want image-or-binary guard")
	}
	// No files at all: the no-files branch wording, not the
	// exactly-one-binary wording.
	if !strings.Contains(err.Error(), "or a staged binary: set image in the spec") {
		t.Fatalf("error = %q, want no-files guard branch", err)
	}
}

func TestDedupeFileRefsLastWins(t *testing.T) {
	t.Parallel()
	refs := []sdk.FileRef{
		{Path: "/a", Digest: "sha256:old"},
		{Path: "/b", Digest: "sha256:bee"},
		{Path: "/a", Digest: "sha256:new"},
	}
	out := dedupeFileRefs(refs)
	if len(out) != 2 || out[0].Path != "/b" || out[1].Digest != "sha256:new" {
		t.Fatalf("deduped = %+v, want [/b, /a=new]", out)
	}
	if got := dedupeFileRefs(nil); len(got) != 0 {
		t.Fatalf("dedupe(nil) = %+v, want empty", got)
	}
}

func TestYAMLHalfPortRejected(t *testing.T) {
	t.Parallel()
	for _, content := range []string{
		"image: x\nhost_port: 8080\n",
		"image: x\ncontainer_port: 8080\n",
	} {
		spec, err := loadWorkloadYAML(writeTempSpec(t, content))
		mustNoErr(t, err)
		if _, err := spec.workload(&runFlags{}, nil); err == nil {
			t.Fatalf("half port spec %q accepted, want paired-port error", content)
		}
	}
}

func TestYAMLHealthCommandArgvPreserved(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, `
image: x
health_probe: exec
health_command: ["/bin/sh", "-c", "echo ready && true"]
`))
	mustNoErr(t, err)
	workload, err := spec.workload(&runFlags{}, nil)
	mustNoErr(t, err)
	want := []string{"/bin/sh", "-c", "echo ready && true"}
	if len(workload.HealthCommand) != len(want) {
		t.Fatalf("health_command = %v, want exact argv %v", workload.HealthCommand, want)
	}
	for i := range want {
		if workload.HealthCommand[i] != want[i] {
			t.Fatalf("health_command[%d] = %q, want %q (full %v)", i, workload.HealthCommand[i], want[i], workload.HealthCommand)
		}
	}
}

func TestYAMLExecWithoutCommandRejected(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: x\nhealth_probe: exec\n"))
	mustNoErr(t, err)
	if _, err := spec.workload(&runFlags{}, nil); err == nil {
		t.Fatal("exec probe without command accepted, want ErrHealthCommandRequired")
	}
	// Via flag override: --health-probe exec over a YAML http spec
	// with no command anywhere must fail the same way.
	httpSpec := yamlWorkloadSpec{Image: "x", HealthProbe: "http"}
	rf := &runFlags{healthProbe: "exec"}
	if _, err := httpSpec.workload(rf, map[string]bool{"health-probe": true}); err == nil {
		t.Fatal("exec override without command accepted, want ErrHealthCommandRequired")
	}
}

const nonDefaultYAML = `
image: app:v2
command: ["/bin/app", "--serve"]
env:
  MODE: prod
resources:
  cpu_shares: 512
  memory_mb: 256
restart: on_failure
host_port: 9090
container_port: 80
stop_timeout_seconds: 30
health_action: signal
health_path: /readyz
health_probe: tcp
qos: burstable
`

func loadNonDefaultWorkload(t *testing.T) sdk.Workload {
	t.Helper()
	spec, err := loadWorkloadYAML(writeTempSpec(t, nonDefaultYAML))
	mustNoErr(t, err)
	workload, err := spec.workload(&runFlags{}, nil)
	mustNoErr(t, err)
	return workload
}

func TestYAMLNonDefaultResourcesPreserved(t *testing.T) {
	t.Parallel()
	workload := loadNonDefaultWorkload(t)
	if workload.Resources.CPUShares != 512 || workload.Resources.MemoryMB != 256 {
		t.Fatalf("resources = %+v, want 512/256", workload.Resources)
	}
	if workload.Restart != sdk.RestartOnFailure || workload.QoS != sdk.QoSBurstable {
		t.Fatalf("restart/qos = %q/%q", workload.Restart, workload.QoS)
	}
	if workload.HostPort != 9090 || workload.ContainerPort != 80 {
		t.Fatalf("ports = %d:%d, want YAML 9090:80", workload.HostPort, workload.ContainerPort)
	}
	if workload.StopTimeoutSeconds != 30 {
		t.Fatalf("stop_timeout = %d, want YAML 30", workload.StopTimeoutSeconds)
	}
}

func TestYAMLNonDefaultHealthEnvPreserved(t *testing.T) {
	t.Parallel()
	workload := loadNonDefaultWorkload(t)
	if workload.HealthPath != "/readyz" || workload.HealthProbe != sdk.HealthProbeTCP || workload.HealthAction != sdk.HealthActionSignal {
		t.Fatalf("health = %q/%q/%v, want /readyz tcp signal", workload.HealthPath, workload.HealthProbe, workload.HealthAction)
	}
	if workload.Env["MODE"] != "prod" || len(workload.Command) != 2 || workload.Command[1] != "--serve" {
		t.Fatalf("env/command = %v/%v", workload.Env, workload.Command)
	}
}

func TestYAMLValidationErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		content string
		loadErr bool // true: loadWorkloadYAML must reject; false: workload() must reject
	}{
		{"bad env key", "image: x\nenv:\n  BAD-KEY: v\n", false},
		{"negative stop", "image: x\nstop_timeout_seconds: -5\n", false},
		{"oversize stop", "image: x\nstop_timeout_seconds: 90000\n", false},
		{"negative memory", "image: x\nresources:\n  memory_mb: -1\n", false},
		{"oversize memory", "image: x\nresources:\n  memory_mb: 2097152\n", false},
		{"oversize cpu", "image: x\nresources:\n  cpu_shares: 2097152\n", false},
		{"nested unknown key", "image: x\nresources:\n  bogus: 1\n", true},
	}
	for _, tc := range cases {
		spec, err := loadWorkloadYAML(writeTempSpec(t, tc.content))
		if tc.loadErr {
			if err == nil {
				t.Errorf("%s: load accepted, want load rejection", tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unexpected load rejection: %v", tc.name, err)
			continue
		}
		if _, err := spec.workload(&runFlags{}, nil); err == nil {
			t.Errorf("%s accepted, want validation error", tc.name)
		}
	}
}

func TestLoadWorkloadYAMLEmptyRejected(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"empty":        "",
		"whitespace":   "   \n\n",
		"comment-only": "# only a comment\n",
		"null-only":    "---\n",
	} {
		if _, err := loadWorkloadYAML(writeTempSpec(t, content)); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("%s spec err = %v, want empty error", name, err)
		}
	}
}

func TestLoadWorkloadYAMLMultiDocRejected(t *testing.T) {
	t.Parallel()
	if _, err := loadWorkloadYAML(writeTempSpec(t, "image: first\n---\nimage: second\n")); err == nil {
		t.Fatal("multi-document spec accepted, want exactly-one-document error")
	}
	if _, err := loadWorkloadYAML(writeTempSpec(t, "image: first\n---\nfoo: [unclosed\n")); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing garbage err = %v, want trailing-content parse error from the second decode", err)
	}
	// An empty second document must not shield a third one.
	if _, err := loadWorkloadYAML(writeTempSpec(t, "image: v1\n---\n---\nimage: v2\n")); err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("empty-second-doc shield err = %v, want multiple-documents rejection", err)
	}
	if _, err := loadWorkloadYAML(writeTempSpec(t, "image: v1\n---\n---\nfoo: [unclosed\n")); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("garbage third doc err = %v, want trailing-content rejection", err)
	}
	// A bare trailing separator (empty second document) is harmless.
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: first\n---\n"))
	mustNoErr(t, err)
	if spec.Image != "first" {
		t.Fatalf("image = %q, want first", spec.Image)
	}
}

func TestYAMLExplicitZeroCPUAndAliases(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, benchWorkloadYAML))
	mustNoErr(t, err)
	rf := &runFlags{cpu: 0, port: "8081:81", envFlags: []string{"EXTRA=1"}}
	workload, err := spec.workload(rf, map[string]bool{"cpu": true, "p": true, "e": true})
	mustNoErr(t, err)
	if workload.Resources.CPUShares != 0 {
		t.Fatalf("cpu = %d, want explicit --cpu 0 applied", workload.Resources.CPUShares)
	}
	if workload.HostPort != 8081 || workload.ContainerPort != 81 {
		t.Fatalf("ports = %d:%d, want short-flag override 8081:81", workload.HostPort, workload.ContainerPort)
	}
	if workload.Env["EXTRA"] != "1" {
		t.Fatalf("env = %v, want short -e override merged", workload.Env)
	}
}

func TestYAMLFlagEnvWinsPerKey(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: x\nenv:\n  MODE: yaml\n  KEEP: yes\n"))
	mustNoErr(t, err)
	rf := &runFlags{envFlags: []string{"MODE=flag"}}
	workload, err := spec.workload(rf, map[string]bool{"env": true})
	mustNoErr(t, err)
	if workload.Env["MODE"] != "flag" || workload.Env["KEEP"] != "yes" {
		t.Fatalf("env = %v, want MODE=flag (flag wins), KEEP=yes (yaml kept)", workload.Env)
	}
}

func TestFirstPositionalAfterDashDash(t *testing.T) {
	t.Parallel()
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"spec.yaml"}, false},
		{[]string{"--", "spec.yaml"}, true},
		{[]string{"-p", "8080:80", "--", "img.yaml"}, true},
		{[]string{"-p", "spec.yaml"}, false},
		{[]string{"--port", "spec.yaml", "spec.yaml"}, false},
		{[]string{"-p8080:80", "spec.yaml"}, false},
		{[]string{"image", "--", "/bin/sh"}, false},
		{[]string{"--port=1:2", "--", "x.yaml"}, true},
		{[]string{"-p=1:2", "--", "x.yaml"}, true},
		{[]string{"--", "--", "x.yaml"}, true},
		{[]string{"spec.yaml", "--cpu", "512"}, false},
		// --port consumes the next token as its value even when it
		// is "--" (splitArgs does the same), so no escape fires.
		{[]string{"--port", "--", "x.yaml"}, false},
	}
	for _, tc := range cases {
		if got := firstPositionalAfterDashDash(tc.args, workloadRunTakesValue); got != tc.want {
			t.Errorf("firstPositionalAfterDashDash(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestDedupeUUIDs(t *testing.T) {
	t.Parallel()
	u1 := uuidMust(t, "11111111-1111-1111-1111-111111111111")
	u2 := uuidMust(t, "22222222-2222-2222-2222-222222222222")
	// Non-palindromic order: a reverse-iteration mutant would
	// return [u1 u2] here and fail.
	out := dedupeUUIDs([]uuid.UUID{u2, u1, u2})
	if len(out) != 2 || out[0] != u2 || out[1] != u1 {
		t.Fatalf("deduped = %v, want [u2 u1] (first-occurrence order)", out)
	}
}

func uuidMust(t *testing.T, s string) uuid.UUID {
	t.Helper()
	parsed, err := uuid.Parse(s)
	mustNoErr(t, err)
	return parsed
}

func TestYAMLHealthOverrides(t *testing.T) {
	t.Parallel()
	spec, err := loadWorkloadYAML(writeTempSpec(t, `
image: x
health_path: /yaml-health
health_action: restart
health_probe: exec
health_command: ["/bin/true"]
resources:
  memory_mb: 128
qos: burstable
`))
	mustNoErr(t, err)
	rf := &runFlags{
		healthPath:   "/readyz",
		healthAction: "signal",
		healthProbe:  "tcp",
		healthCmd:    "curl -f http://127.0.0.1:8080/readyz",
		memory:       512,
		qos:          "guaranteed",
	}
	workload, err := spec.workload(rf, map[string]bool{
		"health-path": true, "health-action": true, "health-probe": true, "health-cmd": true,
		"memory": true, "qos": true,
	})
	mustNoErr(t, err)
	if workload.HealthPath != "/readyz" || workload.HealthAction != sdk.HealthActionSignal || workload.HealthProbe != sdk.HealthProbeTCP {
		t.Fatalf("health = %q/%v/%q, want flag overrides /readyz signal tcp", workload.HealthPath, workload.HealthAction, workload.HealthProbe)
	}
	// An explicit --health-cmd replaces the YAML argv (split on
	// whitespace, the flag form's contract).
	wantCmd := []string{"curl", "-f", "http://127.0.0.1:8080/readyz"}
	if len(workload.HealthCommand) != len(wantCmd) {
		t.Fatalf("health_command = %v, want flag argv %v", workload.HealthCommand, wantCmd)
	}
	for i := range wantCmd {
		if workload.HealthCommand[i] != wantCmd[i] {
			t.Fatalf("health_command[%d] = %q, want %q", i, workload.HealthCommand[i], wantCmd[i])
		}
	}
	if workload.Resources.MemoryMB != 512 || workload.QoS != sdk.QoSGuaranteed {
		t.Fatalf("memory/qos = %d/%q, want flag overrides 512/guaranteed", workload.Resources.MemoryMB, workload.QoS)
	}
}

func TestYAMLEnvServerRules(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]yamlWorkloadSpec{
		"loader override": {Image: "x", Env: map[string]string{"LD_PRELOAD": "/tmp/evil.so"}},
		"control value":   {Image: "x", Env: map[string]string{"OK": "a\tb"}},
		"long key":        {Image: "x", Env: map[string]string{strings.Repeat("K", 129): "v"}},
		"long value":      {Image: "x", Env: map[string]string{"OK": strings.Repeat("v", 4097)}},
	} {
		if _, err := spec.workload(&runFlags{}, nil); err == nil {
			t.Errorf("%s accepted, want env validation error", name)
		}
	}
	many := make(map[string]string, 65)
	for i := range 65 {
		many[string(rune('A'+i%26))+string(rune('0'+i/26))] = "v"
	}
	big := yamlWorkloadSpec{Image: "x", Env: many}
	if _, err := big.workload(&runFlags{}, nil); err == nil {
		t.Fatal("65 env entries accepted, want cap error")
	}
}

func TestYAMLCommandAndHealthPathValidation(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]yamlWorkloadSpec{
		"empty command arg":           {Image: "x", Command: []string{"/bin/app", ""}},
		"NUL command arg":             {Image: "x", Command: []string{"/bin/app\x00x"}},
		"empty health_command arg":    {Image: "x", HealthProbe: "exec", HealthCommand: []string{""}},
		"oversize health_command arg": {Image: "x", HealthProbe: "exec", HealthCommand: []string{strings.Repeat("a", 8193)}},
		"NUL health_command arg":      {Image: "x", HealthProbe: "exec", HealthCommand: []string{"/bin/true\x00"}},
		"relative health path":        {Image: "x", HealthPath: "healthz"},
		"health path query":           {Image: "x", HealthPath: "/health?ready=1"},
		"oversize image":              {Image: strings.Repeat("i", 4097)},
		"image control bytes":         {Image: "a\x00b"},
	} {
		if _, err := spec.workload(&runFlags{}, nil); err == nil {
			t.Errorf("%s accepted, want validation error", name)
		}
	}
}

func TestFilePushItemPushKinds(t *testing.T) {
	t.Parallel()
	// Preset items never touch the artifact client.
	preset := sdk.FileRef{Path: "/bin/app", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o755}
	ref, err := filePushItem{preset: &preset}.push(context.Background(), nil)
	if err != nil || ref.Path != "/bin/app" {
		t.Fatalf("preset push = %+v, %v", ref, err)
	}
	// An empty --file string takes the flag branch and fails in
	// parseFileFlag instead of statting "." via the staged branch.
	if _, err := (filePushItem{isFlag: true, flag: ""}).push(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "invalid --file") {
		t.Fatalf("empty flag err = %v, want invalid --file parse error", err)
	}
	// A YAML staged item stats its local path before any push.
	missing := filepath.Join(t.TempDir(), "missing.bin")
	if _, err := (filePushItem{stagedPath: "/bin/app", localPath: missing, mode: 0o755}).push(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "missing.bin") {
		t.Fatalf("staged missing err = %v, want stat error naming local path", err)
	}
}

func TestRunWorkloadRunYAMLNonBinaryGuard(t *testing.T) {
	t.Parallel()
	path := writeTempSpec(t, `
files:
  - path: /etc/app.conf
    source: app.conf
    mode: 0644
`)
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
	if err == nil {
		t.Fatal("config-only spec accepted, want staged-binary guard")
	}
	if !strings.Contains(err.Error(), "exactly one staged binary") {
		t.Fatalf("error = %q, want files-present guard branch", err)
	}
}

func TestRunWorkloadRunYAMLFileFlagPrevalidated(t *testing.T) {
	t.Parallel()
	// The spec's own file entry would fail stat at push time if
	// reached; getting the --file parse error instead proves the
	// flag was validated before any push (pre-dial/pre-push).
	path := writeTempSpec(t, "image: x\nfiles:\n  - path: /bin/app\n    source: missingrel\n    mode: 0755\n")
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{"--file", "bogus", path})
	if err == nil {
		t.Fatal("bogus --file accepted, want pre-dial parse error")
	}
	if !strings.Contains(err.Error(), "invalid --file") {
		t.Fatalf("error = %q, want invalid --file before dial", err)
	}
}

func TestRunWorkloadRunYAMLFlagOverridesViaVisit(t *testing.T) {
	t.Parallel()
	path := writeTempSpec(t, "image: x\nhost_port: 8080\ncontainer_port: 80\n")
	for _, args := range [][]string{
		{"-p", "8080", path},
		{path, "-p9090"},
	} {
		var stdout, stderr bytes.Buffer
		err := runWorkloadRun(context.Background(), &stdout, &stderr, args)
		if err == nil || !strings.Contains(err.Error(), "invalid port") {
			t.Fatalf("args %v err = %v, want invalid-port override error proving fs.Visit wiring", args, err)
		}
	}
}

func TestLoadWorkloadYAMLFIFOAndOversize(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifo := filepath.Join(dir, "spec.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := loadWorkloadYAML(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO spec accepted, want not-regular-file error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loadWorkloadYAML(FIFO) did not return within 5s")
	}

	big := filepath.Join(dir, "big.yaml")
	f, err := os.Create(big) //nolint:gosec // test creates a sparse fixture under TempDir
	mustNoErr(t, err)
	if err := f.Truncate(maxWorkloadSpecBytes + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatalf("close big spec: %v", cerr)
	}
	if _, err := loadWorkloadYAML(big); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("oversize spec err = %v, want cap error", err)
	}
	if _, err := loadWorkloadYAML(writeTempSpec(t, "   \n\n")); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("whitespace spec err = %v, want empty error", err)
	}
}

func TestDedupeEdges(t *testing.T) {
	t.Parallel()
	if got := dedupeUUIDs(nil); len(got) != 0 {
		t.Fatalf("dedupeUUIDs(nil) = %v", got)
	}
	if got := dedupeFileRefs(nil); len(got) != 0 {
		t.Fatalf("dedupeFileRefs(nil) = %v", got)
	}
	single := []sdk.FileRef{{Path: "/a"}}
	if got := dedupeFileRefs(single); len(got) != 1 {
		t.Fatalf("dedupeFileRefs(single) = %v", got)
	}
	alldup := []sdk.FileRef{{Path: "/a", Digest: "sha256:1"}, {Path: "/a", Digest: "sha256:2"}}
	if got := dedupeFileRefs(alldup); len(got) != 1 || got[0].Digest != "sha256:2" {
		t.Fatalf("dedupeFileRefs(alldup) = %v, want last only", got)
	}
	// Inputs are not mutated by dedupe (fresh backing arrays).
	refs := []sdk.FileRef{{Path: "/a", Digest: "sha256:1"}, {Path: "/a", Digest: "sha256:2"}}
	_ = dedupeFileRefs(refs)
	if refs[0].Digest != "sha256:1" {
		t.Fatalf("dedupe mutated caller slice: %+v", refs)
	}
	u1 := uuidMust(t, "11111111-1111-1111-1111-111111111111")
	u2 := uuidMust(t, "22222222-2222-2222-2222-222222222222")
	if got := dedupeUUIDs([]uuid.UUID{u1, u1}); len(got) != 1 {
		t.Fatalf("dedupeUUIDs(alldup) = %v, want single", got)
	}
	ids := []uuid.UUID{u1, u1, u2}
	_ = dedupeUUIDs(ids)
	if len(ids) != 3 || ids[1] != u1 {
		t.Fatalf("dedupeUUIDs mutated caller slice: %v", ids)
	}
}

func TestLikelyHasStagedBinaryMirroring(t *testing.T) {
	t.Parallel()
	exec1 := []string{"/a=/x:0755"}
	exec2 := []string{"/a=/x:0755", "/b=/y:0755"}
	if !likelyHasStagedBinary(exec1, nil) {
		t.Error("one exec file, no command: want true")
	}
	if likelyHasStagedBinary(exec2, nil) {
		t.Error("two exec files, no command: want false (ambiguous, BinaryPath rejects)")
	}
	if likelyHasStagedBinary(exec1, []string{"/missing"}) {
		t.Error("unstaged command + one exec: want false (no exec fallback)")
	}
	if !likelyHasStagedBinary(exec1, []string{"/a"}) {
		t.Error("command naming staged path: want true")
	}
	if likelyHasStagedBinary([]string{"/a=/x:0644"}, nil) {
		t.Error("non-exec only, no command: want false")
	}
	if !likelyHasStagedBinary([]string{"bogus"}, nil) {
		t.Error("unparseable flag: want true (push reports the real error)")
	}
	// Duplicate staged path: last flag wins (exec then non-exec).
	if likelyHasStagedBinary([]string{"/a=/x:0755", "/a=/y:0644"}, nil) {
		t.Error("dup exec-then-nonexec: want false (last wins)")
	}
	if !likelyHasStagedBinary([]string{"/a=/x:0644", "/a=/y:0755"}, nil) {
		t.Error("dup nonexec-then-exec: want true (last wins)")
	}
}

func TestYAMLHasStagedBinaryBranches(t *testing.T) {
	t.Parallel()
	presetExec := sdk.FileRef{Path: "/bin/app", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o755}
	cases := []struct {
		name     string
		workload sdk.Workload
		items    []filePushItem
		want     bool
	}{
		{"preset exec, no command", sdk.Workload{}, []filePushItem{{preset: &presetExec}}, true},
		{"preset named by command", sdk.Workload{Command: []string{"/bin/app"}}, []filePushItem{{preset: &presetExec}}, true},
		{"unstaged command + preset exec", sdk.Workload{Command: []string{"/bin/nope"}}, []filePushItem{{preset: &presetExec}}, false},
		{"two exec staged", sdk.Workload{}, []filePushItem{
			{stagedPath: "/a", localPath: "/a", mode: 0o755},
			{stagedPath: "/b", localPath: "/b", mode: 0o755},
		}, false},
		{"dup last non-exec wins", sdk.Workload{}, []filePushItem{
			{stagedPath: "/a", localPath: "/a", mode: 0o755},
			{stagedPath: "/a", localPath: "/a2", mode: 0o644},
		}, false},
		{"command names non-exec staged preset", sdk.Workload{Command: []string{"/etc/app.conf"}}, []filePushItem{{preset: &sdk.FileRef{Path: "/etc/app.conf", Digest: "sha256:" + strings.Repeat("b", 64), Mode: 0o644}}}, true},
		{"command names staged plus second exec", sdk.Workload{Command: []string{"/bin/app"}}, []filePushItem{
			{stagedPath: "/bin/app", localPath: "/bin/app", mode: 0o755},
			{stagedPath: "/bin/other", localPath: "/bin/other", mode: 0o755},
		}, true},
		{"flag exec", sdk.Workload{}, []filePushItem{{isFlag: true, flag: "/a=/x:0755"}}, true},
		{"unparseable flag", sdk.Workload{}, []filePushItem{{isFlag: true, flag: "bogus"}}, true},
	}
	for _, tc := range cases {
		if got := yamlHasStagedBinary(tc.workload, tc.items); got != tc.want {
			t.Errorf("%s: yamlHasStagedBinary = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDedupePushItems(t *testing.T) {
	t.Parallel()
	preset := sdk.FileRef{Path: "/bin/app", Digest: "sha256:" + strings.Repeat("a", 64), Mode: 0o755}
	items := []filePushItem{
		{stagedPath: "/bin/app", localPath: "/missing-old", mode: 0o755},
		{preset: &preset},
		{stagedPath: "/etc/cfg", localPath: "/cfg", mode: 0o644},
		{isFlag: true, flag: "/bin/app=/new:0755"},
		{isFlag: true, flag: "bogus"},
	}
	out := dedupePushItems(items)
	// /bin/app keeps only the last (flag) item; bogus stays for push to reject.
	if len(out) != 3 {
		t.Fatalf("deduped = %+v, want 3 items (cfg, flag /bin/app, bogus)", out)
	}
	if out[1].flag != "/bin/app=/new:0755" || out[2].flag != "bogus" {
		t.Fatalf("deduped order = %+v", out)
	}
	// Two unparseable flags cannot be keyed and both survive in
	// place (the first push rejects the run anyway).
	twoBogus := dedupePushItems([]filePushItem{{isFlag: true, flag: "bogus1"}, {isFlag: true, flag: "bogus2"}})
	if len(twoBogus) != 2 {
		t.Fatalf("two bogus flags deduped to %+v, want both kept", twoBogus)
	}
	// Repeated --file for one staged path: only the last survives.
	twoFlags := dedupePushItems([]filePushItem{
		{isFlag: true, flag: "/bin/app=/old:0755"},
		{isFlag: true, flag: "/bin/app=/new:0755"},
	})
	if len(twoFlags) != 1 || twoFlags[0].flag != "/bin/app=/new:0755" {
		t.Fatalf("dup flags deduped = %+v, want last only", twoFlags)
	}
}

func TestYAMLBoundsValidation(t *testing.T) {
	t.Parallel()
	manyArgs := make([]string, 65)
	for i := range manyArgs {
		manyArgs[i] = "/bin/app"
	}
	for name, spec := range map[string]yamlWorkloadSpec{
		"too many args":        {Image: "x", Command: manyArgs},
		"oversize arg":         {Image: "x", Command: []string{strings.Repeat("a", 8193)}},
		"health path too long": {Image: "x", HealthPath: "/" + strings.Repeat("a", 256)},
		"bad restart":          {Image: "x", Restart: "bogus"},
		"bad qos":              {Image: "x", QoS: "bogus"},
		"bad health probe":     {Image: "x", HealthProbe: "bogus"},
	} {
		if _, err := spec.workload(&runFlags{}, nil); err == nil {
			t.Errorf("%s accepted, want validation error", name)
		}
	}
	// Explicit --memory 0 clears a YAML memory value.
	spec := yamlWorkloadSpec{Image: "x", Resources: yamlResources{MemoryMB: 256}}
	wl, err := spec.workload(&runFlags{memory: 0}, map[string]bool{"memory": true})
	mustNoErr(t, err)
	if wl.Resources.MemoryMB != 0 {
		t.Fatalf("memory = %d, want explicit 0 applied", wl.Resources.MemoryMB)
	}
	// Flag-introduced env faults are caught post-merge.
	ldSpec := yamlWorkloadSpec{Image: "x", Env: map[string]string{"OK": "1"}}
	ldRF := &runFlags{envFlags: []string{"LD_PRELOAD=/tmp/evil.so"}}
	if _, err := ldSpec.workload(ldRF, map[string]bool{"env": true}); err == nil {
		t.Fatal("flag LD_PRELOAD accepted, want merged-env validation error")
	}
	badRF := &runFlags{envFlags: []string{"BAD-KEY=x"}}
	if _, err := ldSpec.workload(badRF, map[string]bool{"env": true}); err == nil {
		t.Fatal("flag bad env key accepted, want parse error")
	}
	// Merged count over the cap.
	merged := make(map[string]string, 40)
	for i := range 40 {
		merged[string(rune('A'+i%26))+string(rune('0'+i/26))+"Y"] = "v"
	}
	var flagEnv []string
	for i := range 30 {
		flagEnv = append(flagEnv, string(rune('A'+i%26))+string(rune('0'+i/26))+"F=v")
	}
	bigSpec := yamlWorkloadSpec{Image: "x", Env: merged}
	if _, err := bigSpec.workload(&runFlags{envFlags: flagEnv}, map[string]bool{"env": true}); err == nil {
		t.Fatal("merged 70 env entries accepted, want cap error")
	}
}

func TestRunWorkloadRunYAMLEscapeAndSuffixGate(t *testing.T) {
	t.Parallel()
	// `--` before the spec makes it an image label: the invalid
	// port override errors in flag-mode build, never a spec load.
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{"-p", "8080", "--", "missing.yaml"})
	if err == nil || !strings.Contains(err.Error(), "invalid port") {
		t.Fatalf("escape err = %v, want invalid-port (image path, not spec load)", err)
	}
	if strings.Contains(err.Error(), "load workload spec") {
		t.Fatalf("escape err = %v, must not load spec", err)
	}
	// .yml and uppercase .YAML suffixes gate to spec load too.
	for _, name := range []string{"missing.yml", "missing.YAML"} {
		stdout.Reset()
		stderr.Reset()
		err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{filepath.Join(t.TempDir(), name)})
		if err == nil || !strings.Contains(err.Error(), "load workload spec") {
			t.Fatalf("%s err = %v, want load workload spec", name, err)
		}
	}
}

func TestYAMLHealthOverrideAloneForms(t *testing.T) {
	t.Parallel()
	// --health-cmd alone replaces the argv but does not imply exec.
	spec := yamlWorkloadSpec{Image: "x", HealthProbe: "http", HealthCommand: []string{"/bin/true"}}
	rf := &runFlags{healthCmd: "curl -f http://127.0.0.1/"}
	wl, err := spec.workload(rf, map[string]bool{"health-cmd": true})
	mustNoErr(t, err)
	if wl.HealthProbe != sdk.HealthProbeHTTP {
		t.Fatalf("probe = %q, want http retained (cmd override alone does not imply exec)", wl.HealthProbe)
	}
	if len(wl.HealthCommand) != 3 || wl.HealthCommand[0] != "curl" || wl.HealthCommand[2] != "http://127.0.0.1/" {
		t.Fatalf("health_command = %v, want flag-split argv", wl.HealthCommand)
	}
	// --health-probe alone does not clear the YAML argv.
	execSpec := yamlWorkloadSpec{Image: "x", HealthProbe: "exec", HealthCommand: []string{"/bin/true"}}
	wl, err = execSpec.workload(&runFlags{healthProbe: "tcp"}, map[string]bool{"health-probe": true})
	mustNoErr(t, err)
	if wl.HealthProbe != sdk.HealthProbeTCP || len(wl.HealthCommand) != 1 || wl.HealthCommand[0] != "/bin/true" {
		t.Fatalf("probe/cmd = %q/%v, want tcp with YAML argv retained", wl.HealthProbe, wl.HealthCommand)
	}
	// An explicit empty --health-cmd clears the argv, so an exec
	// probe (from YAML) then fails instead of keeping the YAML argv.
	if _, err := execSpec.workload(&runFlags{healthCmd: ""}, map[string]bool{"health-cmd": true}); err == nil {
		t.Fatal("empty --health-cmd over exec YAML accepted, want ErrHealthCommandRequired")
	}
}

func TestYAMLBoundaryValuesAccepted(t *testing.T) {
	t.Parallel()
	argv := make([]string, 64)
	for i := range argv {
		argv[i] = strings.Repeat("a", 8192)
	}
	env := make(map[string]string, 64)
	for i := range 64 {
		env[string(rune('A'+i%26))+string(rune('0'+i/26))+"E"] = "v"
	}
	spec := yamlWorkloadSpec{
		Image:              strings.Repeat("i", 4096),
		Command:            argv,
		Env:                env,
		Resources:          yamlResources{CPUShares: 1 << 20, MemoryMB: 1 << 20},
		StopTimeoutSeconds: 86400,
		HealthPath:         "/" + strings.Repeat("a", 255),
		HealthProbe:        "exec",
		HealthCommand:      argv,
	}
	if _, err := spec.workload(&runFlags{}, nil); err != nil {
		t.Fatalf("boundary spec rejected: %v", err)
	}
	// Env key/value at exact bounds are accepted.
	envSpec := yamlWorkloadSpec{Image: "x", Env: map[string]string{
		strings.Repeat("K", 128): strings.Repeat("v", 4096),
	}}
	if _, err := envSpec.workload(&runFlags{}, nil); err != nil {
		t.Fatalf("env boundary rejected: %v", err)
	}
	// File path at exactly 4096 bytes is accepted.
	longPath := "/" + strings.Repeat("a", 4095)
	if _, err := yamlFileItems(yamlWorkloadSpec{Files: []yamlWorkloadFile{{Path: longPath, Mode: 0o777}}}, "/spec"); err != nil {
		t.Fatalf("4096-byte path rejected: %v", err)
	}
	// Mode exactly 0777 is valid; 65 duplicate entries collapse
	// under the post-dedupe cap instead of failing at ingest.
	items, err := yamlFileItems(yamlWorkloadSpec{Files: []yamlWorkloadFile{{Path: "/a", Mode: 0o777}}}, "/spec")
	if err != nil || len(items) != 1 {
		t.Fatalf("mode 0777 items = %+v, %v", items, err)
	}
	many := make([]yamlWorkloadFile, 65)
	for i := range many {
		many[i] = yamlWorkloadFile{Path: "/a", Mode: 0o755}
	}
	if _, err := yamlFileItems(yamlWorkloadSpec{Files: many}, "/spec"); err != nil {
		t.Fatalf("65 collapsing entries rejected at ingest: %v (cap is post-dedupe at submit)", err)
	}
	// Relative source with .. resolves against the spec dir.
	items, err = yamlFileItems(yamlWorkloadSpec{Files: []yamlWorkloadFile{{Path: "/a", Source: "../shared/app.bin"}}}, "/spec/dir")
	mustNoErr(t, err)
	if items[0].localPath != "/spec/shared/app.bin" {
		t.Fatalf("localPath = %q, want spec-dir joined with .. cleaned", items[0].localPath)
	}
}

func TestYAMLValidationMessages(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		spec    yamlWorkloadSpec
		wantSub string
	}{
		{"bad restart", yamlWorkloadSpec{Image: "x", Restart: "bogus"}, "invalid restart policy"},
		{"bad qos", yamlWorkloadSpec{Image: "x", QoS: "bogus"}, "invalid QoS"},
		{"bad health probe", yamlWorkloadSpec{Image: "x", HealthProbe: "bogus"}, "invalid health probe"},
		{"bad health action", yamlWorkloadSpec{Image: "x", HealthAction: "bogus"}, "invalid health action"},
	}
	for _, tc := range cases {
		_, err := tc.spec.workload(&runFlags{}, nil)
		if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("%s err = %v, want substring %q", tc.name, err, tc.wantSub)
		}
	}
	// The exec-without-command rejection carries the sentinel so
	// callers can distinguish it from generic parse failures.
	_, err := yamlWorkloadSpec{Image: "x", HealthProbe: "exec"}.workload(&runFlags{}, nil)
	if !errors.Is(err, ErrHealthCommandRequired) {
		t.Fatalf("exec-no-cmd err = %v, want ErrHealthCommandRequired", err)
	}
}

func TestRunWorkloadRunYAMLPositiveControls(t *testing.T) {
	// Not parallel: t.Setenv below pins the SDK socket path.
	// Isolate the SDK default socket path so dial deterministically
	// fails with daemon-unreachable regardless of host daemons:
	// passing the guard is observable as that dial error.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	// Image-present, binary-less spec passes the guard.
	path := writeTempSpec(t, "image: labeled-only\n")
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
	if err == nil || !strings.Contains(err.Error(), "daemon unreachable") {
		t.Fatalf("image spec err = %v, want dial error (guard passed)", err)
	}
	if strings.Contains(err.Error(), "requires an image") {
		t.Fatalf("image spec err = %v, must not trip the guard", err)
	}

	// Imageless spec whose binary arrives via --file passes guard:
	// the run gets as far as pushing the staged file (which then
	// fails against the absent registry), proving the guard passed.
	localBin := filepath.Join(t.TempDir(), "app")
	if werr := os.WriteFile(localBin, []byte("x"), 0o600); werr != nil {
		t.Fatalf("write local bin: %v", werr)
	}
	imPath := writeTempSpec(t, "restart: always\n")
	stdout.Reset()
	stderr.Reset()
	err = runWorkloadRun(context.Background(), &stdout, &stderr, []string{"--file", "/bin/app=" + localBin + ":0755", imPath})
	// Guard passed if the run got past it: either the registry
	// push failed (no registry) or, on a host with a registry
	// listening, the submit then failed daemon-unreachable.
	if err == nil || (!strings.Contains(err.Error(), "push artifact") && !strings.Contains(err.Error(), "daemon unreachable")) {
		t.Fatalf("flag-binary spec err = %v, want push/submit attempt (guard passed via --file)", err)
	}
	if strings.Contains(err.Error(), "requires an image") {
		t.Fatalf("flag-binary spec err = %v, must not trip the guard", err)
	}
}

func TestRunWorkloadRunYAMLPositiveControlsFiles(t *testing.T) {
	// Not parallel: t.Setenv below pins the SDK socket path.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var stdout, stderr bytes.Buffer

	// Imageless spec whose binary arrives via YAML files[] (source
	// relative to the spec dir) also passes the guard and reaches
	// the push attempt.
	dir := t.TempDir()
	if werr := os.WriteFile(filepath.Join(dir, "app"), []byte("x"), 0o600); werr != nil {
		t.Fatalf("write app: %v", werr)
	}
	yamlBinPath := filepath.Join(dir, "spec.yaml")
	if werr := os.WriteFile(yamlBinPath, []byte("files:\n  - path: /bin/app\n    source: app\n    mode: 0755\n"), 0o600); werr != nil {
		t.Fatalf("write spec: %v", werr)
	}
	stdout.Reset()
	stderr.Reset()
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{yamlBinPath})
	if err == nil || (!strings.Contains(err.Error(), "push artifact") && !strings.Contains(err.Error(), "daemon unreachable")) {
		t.Fatalf("yaml-files spec err = %v, want push/submit attempt (guard passed via YAML files)", err)
	}
	if strings.Contains(err.Error(), "requires an image") {
		t.Fatalf("yaml-files spec err = %v, must not trip the guard", err)
	}

	// yamlFileItems errors propagate pre-dial.
	badPath := writeTempSpec(t, "image: x\nfiles:\n  - path: /x\n    digest: sha256:nothex\n")
	stdout.Reset()
	stderr.Reset()
	err = runWorkloadRun(context.Background(), &stdout, &stderr, []string{badPath})
	if err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("bad digest err = %v, want digest validation error", err)
	}
}

func TestSubmitCapsPreDial(t *testing.T) {
	t.Parallel()
	// Files cap: 65 distinct staged items fail in
	// submitWorkloadSpec before dial/push (no daemon needed:
	// dedupe+cap run before dialIPCClient).
	items := make([]filePushItem, 65)
	for i := range items {
		items[i] = filePushItem{stagedPath: "/f" + string(rune('a'+i/26)) + string(rune('a'+i%26)), localPath: "/x", mode: 0o644}
	}
	var stdout bytes.Buffer
	err := submitWorkloadSpec(context.Background(), &stdout, sdk.Workload{Image: "x"}, items, nil)
	if err == nil || !strings.Contains(err.Error(), "files exceed 64") {
		t.Fatalf("65 files err = %v, want pre-dial files cap", err)
	}
	// Depends cap: 33 distinct full-UUID depends_on entries
	// resolve locally (no IPC for full UUIDs) and fail pre-push.
	depLines := []string{"image: x", "depends_on:"}
	for i := range 33 {
		depLines = append(depLines, "  - 00000000-0000-0000-0000-"+strings.Repeat("0", 10)+string(rune('0'+i/10))+string(rune('0'+i%10)))
	}
	depsStr := strings.Join(depLines, "\n") + "\n"
	path := writeTempSpec(t, depsStr)
	var stderr bytes.Buffer
	err = runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
	if err == nil || !strings.Contains(err.Error(), "depends_on exceeds 32") {
		t.Fatalf("33 deps err = %v, want depends cap", err)
	}
	// The cap fires before any file push: same oversize deps plus
	// a file whose local source is missing must still report the
	// cap, not the push stat failure a push-first order would hit.
	depsFiles := depsStr + "files:\n  - path: /bin/app\n    source: missingrel\n    mode: 0755\n"
	path2 := writeTempSpec(t, depsFiles)
	stdout.Reset()
	stderr.Reset()
	err = runWorkloadRun(context.Background(), &stdout, &stderr, []string{path2})
	if err == nil || !strings.Contains(err.Error(), "depends_on exceeds 32") {
		t.Fatalf("33 deps + missing file err = %v, want cap before push", err)
	}
}

func TestYAMLEmptyHealthPathOverride(t *testing.T) {
	t.Parallel()
	spec := yamlWorkloadSpec{Image: "x", HealthPath: "/health"}
	wl, err := spec.workload(&runFlags{healthPath: ""}, map[string]bool{"health-path": true})
	mustNoErr(t, err)
	if wl.HealthPath != "" {
		t.Fatalf("health_path = %q, want explicit empty override applied", wl.HealthPath)
	}
}

func TestYAMLHealthCommandTooManyArgs(t *testing.T) {
	t.Parallel()
	argv := make([]string, 65)
	for i := range argv {
		argv[i] = "/bin/true"
	}
	spec := yamlWorkloadSpec{Image: "x", HealthProbe: "exec", HealthCommand: argv}
	if _, err := spec.workload(&runFlags{}, nil); err == nil {
		t.Fatal("65-arg health_command accepted, want argv cap error")
	}
}

func TestYAMLTrimmedImageLength(t *testing.T) {
	t.Parallel()
	// Padding past 4096 raw bytes but 4096 trimmed is accepted
	// (the builder/server see the trimmed label).
	padded := yamlWorkloadSpec{Image: strings.Repeat("i", 4096) + "   "}
	if _, err := padded.workload(&runFlags{}, nil); err != nil {
		t.Fatalf("padded-to-4096-trimmed image rejected: %v", err)
	}
	// Trailing tab/newline are trimmed whitespace, not control
	// bytes in the submitted label.
	for _, img := range []string{"foo\t", "foo\n"} {
		wl, err := (yamlWorkloadSpec{Image: img}).workload(&runFlags{}, nil)
		mustNoErr(t, err)
		if wl.Image != "foo" {
			t.Fatalf("trailing-whitespace image submitted as %q, want trimmed foo", wl.Image)
		}
	}
	// Trimmed length over the cap reports the trimmed count.
	over := yamlWorkloadSpec{Image: strings.Repeat("i", 4097) + "   "}
	_, err := over.workload(&runFlags{}, nil)
	if err == nil || !strings.Contains(err.Error(), "4097") || strings.Contains(err.Error(), "4100") {
		t.Fatalf("oversize padded image err = %v, want trimmed count 4097", err)
	}
}

func TestSubmitDependsCapAfterDedupe(t *testing.T) {
	// Not parallel: t.Setenv pins the SDK socket path. 33 raw
	// depends entries collapsing to 32 distinct UUIDs pass the
	// cap (reaching the submit attempt), proving the check runs
	// post-dedupe rather than on the raw count.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var deps []string
	for i := range 32 {
		deps = append(deps, "00000000-0000-0000-0000-"+strings.Repeat("0", 10)+string(rune('0'+i/10))+string(rune('0'+i%10)))
	}
	deps = append(deps, deps[0]) // duplicate: 33 raw, 32 distinct
	var stdout bytes.Buffer
	err := submitWorkloadSpec(context.Background(), &stdout, sdk.Workload{Image: "x"}, nil, deps)
	if err == nil || !strings.Contains(err.Error(), "daemon unreachable") {
		t.Fatalf("32-distinct deps err = %v, want submit attempt (cap passed post-dedupe)", err)
	}
	if strings.Contains(err.Error(), "depends_on exceeds") {
		t.Fatalf("32-distinct deps err = %v, cap must run after dedupe", err)
	}
}

func TestLoadWorkloadYAMLAliasesResolveStrictly(t *testing.T) {
	t.Parallel()
	// Legit aliases decode exactly and pass strict checks:
	// scalar alias reuse for both ports, env value alias, and a
	// sequence alias reused as depends_on.
	spec, err := loadWorkloadYAML(writeTempSpec(t, `
image: x
host_port: &p 8080
container_port: *p
env:
  A: &v hello
  B: *v
command: &c [/bin/app]
depends_on: *c
`))
	mustNoErr(t, err)
	workload, err := spec.workload(&runFlags{}, nil)
	mustNoErr(t, err)
	if workload.HostPort != 8080 || workload.ContainerPort != 8080 {
		t.Fatalf("ports = %d:%d, want aliased 8080:8080", workload.HostPort, workload.ContainerPort)
	}
	if workload.Env["B"] != "hello" {
		t.Fatalf("env B = %q, want aliased hello", workload.Env["B"])
	}
}

func TestLoadWorkloadYAMLCustomTagString(t *testing.T) {
	t.Parallel()
	// Custom tags decode to the literal scalar with no coercion,
	// so string fields accept them (core tags like !!binary do not).
	spec, err := loadWorkloadYAML(writeTempSpec(t, "image: !foo myimage\n"))
	mustNoErr(t, err)
	if spec.Image != "myimage" {
		t.Fatalf("image = %q, want literal myimage", spec.Image)
	}
}

func TestGuardAmbiguousBinaryMessages(t *testing.T) {
	t.Parallel()
	// Flag mode: two staged binaries, no image/command.
	var stdout, stderr bytes.Buffer
	err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{
		"--file", "/a=/tmp/x:0755", "--file", "/b=/tmp/y:0755",
	})
	if err == nil || !strings.Contains(err.Error(), "exactly one staged binary") {
		t.Fatalf("flag ambiguous err = %v, want exactly-one-binary message", err)
	}
	// YAML mode: two executable staged files, no image.
	path := writeTempSpec(t, "files:\n  - path: /a\n    mode: 0755\n  - path: /b\n    mode: 0755\n")
	stdout.Reset()
	stderr.Reset()
	err = runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
	if err == nil || !strings.Contains(err.Error(), "exactly one staged binary") {
		t.Fatalf("yaml ambiguous err = %v, want exactly-one-binary message", err)
	}
	// Flag mode with no files at all takes the plain branch.
	stdout.Reset()
	stderr.Reset()
	err = runWorkloadRun(context.Background(), &stdout, &stderr, nil)
	if err == nil || !strings.Contains(err.Error(), "or a staged binary: pass [image] or stage a binary with --file") {
		t.Fatalf("flag no-files err = %v, want no-files guard branch", err)
	}
}

func TestRunWorkloadRunYAMLDependsEntryValidation(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"empty entry":   "image: x\ndepends_on: [\"\"]\n",
		"control entry": "image: x\ndepends_on: [\"a\\tb\"]\n",
	} {
		path := writeTempSpec(t, content)
		var stdout, stderr bytes.Buffer
		err := runWorkloadRun(context.Background(), &stdout, &stderr, []string{path})
		if err == nil || !strings.Contains(err.Error(), "depends_on entry") {
			t.Errorf("%s err = %v, want pre-dial depends_on entry validation", name, err)
		}
	}
}
