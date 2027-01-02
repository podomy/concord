// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	sdk "github.com/podomy/concord-sdk"
	"github.com/podomy/concord-sdk/fileart"
	"github.com/podomy/concord/internal/registry"
)

// dispatchWorkload routes concord workload subcommands.
func dispatchWorkload(ctx context.Context, stdout, stderr io.Writer, args []string) error {
	if len(args) == 0 {
		printWorkloadHelp(stderr)
		return fmt.Errorf("requires a subcommand: concord workload [run|list|inspect|stats|logs|update|stop]") //nolint:perfsprint // plain error, no wrap target
	}
	name := args[0]
	rest := args[1:]
	if isHelpRequest(name) || name == "help" {
		return printWorkloadSubHelp(rest, stdout, stderr)
	}
	return runWorkloadLeaf(ctx, stdout, stderr, name, rest)
}

// runWorkloadLeaf dispatches one workload leaf after help handling.
func runWorkloadLeaf(ctx context.Context, stdout, stderr io.Writer, name string, rest []string) error {
	switch name {
	case "run":
		return runWorkloadRun(ctx, stdout, stderr, rest)
	case "list", "ls":
		return runWorkloadList(ctx, stdout, stderr, rest)
	case "inspect":
		return runWorkloadInspect(ctx, stdout, stderr, rest)
	case "stats":
		return runWorkloadStats(ctx, stdout, stderr, rest)
	case "logs":
		return runWorkloadLogs(ctx, stdout, stderr, rest)
	case "update":
		return runWorkloadUpdate(ctx, stdout, stderr, rest)
	case "stop":
		return runWorkloadStop(ctx, stdout, stderr, rest)
	default:
		printWorkloadHelp(stderr)
		return fmt.Errorf("unknown command %q for \"concord workload\"", name)
	}
}

// printWorkloadHelp writes workload group usage to w.
func printWorkloadHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Manage workloads (run, list, inspect, stats, logs, update, stop)")              //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                              //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                                                        //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload [command]")                                                  //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                              //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Available Commands:")                                                           //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  inspect     Display detailed specification for a workload")                   //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  list        List all active workloads (alias ls)")                            //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  logs        Show captured host-process output for a workload")                //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  run         Deploy and run a new host workload from staged files")            //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  stats       Display live utilization for a workload")                         //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  stop        Stop and remove a workload from the cluster")                     //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  update      Move a live workload to a new image keeping its identity")        //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                              //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, `Use "concord workload [command] --help" for more information about a command.`) //nolint:errcheck // CLI output
}

// printWorkloadSubHelp prints help for one workload leaf command.
func printWorkloadSubHelp(path []string, stdout, stderr io.Writer) error {
	if len(path) == 0 {
		printWorkloadHelp(stdout)
		return nil
	}
	switch path[0] {
	case "run":
		printWorkloadRunHelp(stdout)
		return nil
	case "list", "ls":
		printWorkloadListHelp(stdout)
		return nil
	case "inspect":
		printWorkloadInspectHelp(stdout)
		return nil
	case "stats":
		printWorkloadStatsHelp(stdout)
		return nil
	case "logs":
		printWorkloadLogsHelp(stdout)
		return nil
	case "update":
		printWorkloadUpdateHelp(stdout)
		return nil
	case "stop":
		printWorkloadStopHelp(stdout)
		return nil
	default:
		printWorkloadHelp(stderr)
		return fmt.Errorf("unknown command %q for \"concord workload\"", path[0])
	}
}

type runFlags struct {
	port         string
	envFlags     []string
	restart      string
	cpu          uint64
	memory       int64
	healthPath   string
	healthAction string
	healthProbe  string
	healthCmd    string
	dependsOn    []string
	qos          string
	fileFlags    []string
}

// workloadRunTakesValue marks workload run flags that consume a value.
var workloadRunTakesValue = map[string]bool{
	"port": true, "p": true,
	"env": true, "e": true,
	"restart": true, "cpu": true, "memory": true,
	"health-path": true, "health-action": true, "health-probe": true, "health-cmd": true,
	"depends-on": true, "qos": true, "file": true,
}

// newWorkloadRunFlagSet binds run flags to rf and documents them for help.
func newWorkloadRunFlagSet(rf *runFlags, env, depends, files *stringArray) (*flag.FlagSet, []flagDoc) {
	fs := flag.NewFlagSet("concord workload run", flag.ContinueOnError)
	fs.StringVar(&rf.port, "port", "", "Port binding (host:container, e.g. 8080:80; host port is bound directly)")
	fs.StringVar(&rf.port, "p", "", "Port binding (host:container, e.g. 8080:80; host port is bound directly)")
	fs.Var(env, "env", "Environment variable in KEY=VALUE format (repeatable)")
	fs.Var(env, "e", "Environment variable in KEY=VALUE format (repeatable)")
	fs.StringVar(&rf.restart, "restart", "always", "Restart policy: 'always', 'never', or 'on_failure'")
	fs.Uint64Var(&rf.cpu, "cpu", 1024, "CFS CPU shares (1024 = 1 core)")
	fs.Int64Var(&rf.memory, "memory", 0, "Memory limit in MB (0 = unlimited)")
	fs.StringVar(&rf.healthPath, "health-path", "/health", "HTTP health check endpoint")
	fs.StringVar(&rf.healthAction, "health-action", "restart", "Action on health check failure: 'restart' or 'signal'")
	fs.StringVar(&rf.healthProbe, "health-probe", "http", "Health check type: 'http', 'tcp', or 'exec'")
	fs.StringVar(&rf.healthCmd, "health-cmd", "", "Exec probe command, split on whitespace")
	fs.Var(depends, "depends-on", "Wait for this workload ID or prefix on the same node (repeatable; duplicate dependencies dropped)")
	fs.StringVar(&rf.qos, "qos", "besteffort", "Compute class: 'besteffort', 'burstable', or 'guaranteed'")
	fs.Var(files, "file", "Stage a file: --file /dest/path=/local/path[:mode] (repeatable; local path must not contain ':'; duplicate staged paths: last wins)")
	docs := []flagDoc{
		{long: "port", short: "p", kind: "string", def: `""`, usage: "Port binding (host:container, e.g. 8080:80; host port is bound directly)"},
		{long: "env", short: "e", kind: "stringArray", def: "[]", usage: "Environment variable in KEY=VALUE format (repeatable)"},
		{long: "restart", kind: "string", def: `"always"`, usage: "Restart policy: 'always', 'never', or 'on_failure'"},
		{long: "cpu", kind: "uint", def: "1024", usage: "CFS CPU shares (1024 = 1 core)"},
		{long: "memory", kind: "int", def: "0", usage: "Memory limit in MB (0 = unlimited)"},
		{long: "health-path", kind: "string", def: `"/health"`, usage: "HTTP health check endpoint"},
		{long: "health-action", kind: "string", def: `"restart"`, usage: "Action on health check failure: 'restart' or 'signal'"},
		{long: "health-probe", kind: "string", def: `"http"`, usage: "Health check type: 'http', 'tcp', or 'exec'"},
		{long: "health-cmd", kind: "string", def: `""`, usage: "Exec probe command, split on whitespace"},
		{long: "depends-on", kind: "stringArray", def: "[]", usage: "Wait for this workload ID or prefix on the same node (repeatable; duplicate dependencies dropped)"},
		{long: "qos", kind: "string", def: `"besteffort"`, usage: "Compute class: 'besteffort', 'burstable', or 'guaranteed'"},
		{long: "file", kind: "stringArray", def: "[]", usage: "Stage a file: --file /dest/path=/local/path[:mode] (repeatable; local path must not contain ':'; duplicate staged paths: last wins)"},
	}
	return fs, docs
}

// printWorkloadRunHelp writes run usage and flags to w.
// Command after -- is passed verbatim and not parsed as flags.
func printWorkloadRunHelp(w io.Writer) {
	var rf runFlags
	var env, depends, files stringArray
	_, docs := newWorkloadRunFlagSet(&rf, &env, &depends, &files)
	_, _ = fmt.Fprintln(w, "Deploy and run a new host workload from staged files")                                                                                                                                                                                                                                                                                                             //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                                                                                                                                                                                                                                                                                                                 //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                                                                                                                                                                                                                                                                                                                                           //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload run [flags] [image] [command...]")                                                                                                                                                                                                                                                                                                              //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload run [flags] <spec.yaml>")                                                                                                                                                                                                                                                                                                                       //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                                                                                                                                                                                                                                                                                                                 //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "A first positional argument ending in .yaml or .yml is read as a workload spec file (prefix it with -- to treat it as an image label); scalar flags override YAML values, env merges per key, and --depends-on/--file append. YAML zero values mean unset (explicit flags can still set zero, e.g. --cpu 0), and flags may appear before or after the spec file.") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Command after -- is passed verbatim and not parsed as flags.")                                                                                                                                                                                                                                                                                                     //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                                                                                                                                                                                                                                                                                                                 //nolint:errcheck // CLI output
	printFlagDocs(w, docs)
}

// runWorkloadRun parses run flags and submits a new workload.
func runWorkloadRun(ctx context.Context, stdout, stderr io.Writer, args []string) error {
	var rf runFlags
	var env, depends, files stringArray
	fs, _ := newWorkloadRunFlagSet(&rf, &env, &depends, &files)
	flagArgs, positional, wantHelp := splitArgs(args, workloadRunTakesValue)
	if wantHelp {
		printWorkloadRunHelp(stdout)
		return nil
	}
	fs.SetOutput(stderr)
	err := fs.Parse(flagArgs)
	if err != nil {
		return fmt.Errorf("parse workload run flags: %w", err)
	}
	rf.envFlags = []string(env)
	rf.dependsOn = []string(depends)
	rf.fileFlags = []string(files)
	// A .yaml/.yml first positional is a spec file, not an image:
	// ingest it, with explicitly-set flags overriding YAML values.
	if len(positional) > 0 && isYAMLWorkloadArg(positional[0]) && !firstPositionalAfterDashDash(args, workloadRunTakesValue) {
		if len(positional) > 1 {
			return fmt.Errorf("workload run %s takes no arguments after the spec file; set image and command in the YAML", positional[0])
		}
		explicit := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
		return handleWorkloadRunYAML(ctx, stdout, &rf, explicit, positional[0])
	}
	image := ""
	var command []string
	if len(positional) > 0 {
		image = positional[0]
		command = positional[1:]
	}
	if strings.TrimSpace(image) == "" && !likelyHasStagedBinary(rf.fileFlags, command) {
		if len(rf.fileFlags) > 0 {
			return fmt.Errorf("workload run requires an image or exactly one staged binary: pass [image], name a staged path as the command, or stage exactly one binary") //nolint:perfsprint // plain error, no wrap target
		}
		return fmt.Errorf("workload run requires an image or a staged binary: pass [image] or stage a binary with --file") //nolint:perfsprint // plain error, no wrap target
	}
	return handleWorkloadRun(ctx, stdout, &rf, image, command)
}

// likelyHasStagedBinary reports whether --file flags plus command resolve
// to a binary the runtime can start. It mirrors proc.BinaryPath without
// needing digests: a command naming a staged path wins; a command
// naming nothing staged fails (BinaryPath has no exec fallback); with
// no command, exactly one executable staged file must remain after
// last-wins dedupe by staged path. Unparseable flags count as
// resolvable because only the later push knows the real parse error;
// the name says likely because a true answer needs the server side.
func likelyHasStagedBinary(fileFlags, command []string) bool {
	entries := make([]stagedBinaryEntry, 0, len(fileFlags))
	for _, flag := range fileFlags {
		stagedPath, _, mode, err := parseFileFlag(flag)
		if err != nil {
			return true
		}
		entries = append(entries, stagedBinaryEntry{path: stagedPath, exec: mode&0o111 != 0})
	}
	return stagedBinaryLikely(entries, command)
}

type stagedBinaryEntry struct {
	path string
	exec bool
}

// stagedBinaryLikely applies BinaryPath's resolution rule to
// deduped (last-wins per staged path) entries.
func stagedBinaryLikely(entries []stagedBinaryEntry, command []string) bool {
	byPath := make(map[string]stagedBinaryEntry, len(entries))
	for _, e := range entries {
		byPath[e.path] = e
	}
	if len(command) > 0 {
		_, ok := byPath[command[0]]
		return ok
	}
	execCount := 0
	for _, e := range byPath {
		if e.exec {
			execCount++
		}
	}
	return execCount == 1
}

// parseHealthFlags validates the health flag trio into a probe, an action,
// and the exec argv. Exec without a command fails here, at the edge,
// instead of restart-looping a misconfigured workload later.
func parseHealthFlags(rf *runFlags) (sdk.HealthProbe, sdk.HealthAction, []string, error) {
	action, err := parseHealthActionValue(rf.healthAction)
	if err != nil {
		return "", 0, nil, err
	}
	argv := strings.Fields(rf.healthCmd)
	probe, err := parseHealthProbeValue(rf.healthProbe, argv)
	if err != nil {
		return "", 0, nil, err
	}
	return probe, action, argv, nil
}

// parseHealthActionValue maps a health-action string to its SDK
// action. Empty defaults to restart, matching the flag default.
func parseHealthActionValue(s string) (sdk.HealthAction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "restart", "":
		return sdk.HealthActionRestart, nil
	case "signal":
		return sdk.HealthActionSignal, nil
	default:
		return 0, fmt.Errorf("invalid health action %q; must be 'restart' or 'signal'", s)
	}
}

// parseHealthProbeValue maps a health-probe string to its SDK
// probe. Empty defaults to HTTP. Exec requires a non-empty argv.
func parseHealthProbeValue(s string, argv []string) (sdk.HealthProbe, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "http", "":
		return sdk.HealthProbeHTTP, nil
	case "tcp":
		return sdk.HealthProbeTCP, nil
	case "exec":
		if len(argv) == 0 {
			return "", ErrHealthCommandRequired
		}
		return sdk.HealthProbeExec, nil
	default:
		return "", fmt.Errorf("invalid health probe %q; must be 'http', 'tcp', or 'exec'", s)
	}
}

// parseQoSFlag maps the --qos flag to its SDK class, defaulting empty
// to best effort.
func parseQoSFlag(flag string) (sdk.QoS, error) {
	switch strings.ToLower(strings.TrimSpace(flag)) {
	case "besteffort", "":
		return sdk.QoSBestEffort, nil
	case "burstable":
		return sdk.QoSBurstable, nil
	case "guaranteed":
		return sdk.QoSGuaranteed, nil
	default:
		return "", fmt.Errorf("invalid QoS class %q; must be 'besteffort', 'burstable', or 'guaranteed'", flag)
	}
}

// buildWorkloadSpec validates run flags and builds the SDK workload spec.
func buildWorkloadSpec(rf *runFlags, image string, command []string) (sdk.Workload, error) {
	hostPort, containerPort, err := parsePortMapping(rf.port)
	if err != nil {
		return sdk.Workload{}, err
	}

	envMap, err := parseEnvVars(rf.envFlags)
	if err != nil {
		return sdk.Workload{}, err
	}

	probe, action, healthCmd, err := parseHealthFlags(rf)
	if err != nil {
		return sdk.Workload{}, err
	}

	qos, err := parseQoSFlag(rf.qos)
	if err != nil {
		return sdk.Workload{}, err
	}

	builder := sdk.NewWorkload().
		Image(strings.TrimSpace(image)).
		Command(command...).
		Restart(sdk.RestartPolicy(strings.ToLower(strings.TrimSpace(rf.restart)))).
		CPUShares(rf.cpu).
		MemoryMB(rf.memory).
		HealthCheck(rf.healthPath, action).
		HealthProbe(probe, healthCmd...).
		QoS(qos)

	if hostPort > 0 && containerPort > 0 {
		builder = builder.Port(hostPort, containerPort)
	}

	for k, v := range envMap {
		builder = builder.Env(k, v)
	}

	workload, err := builder.Build()
	if err != nil {
		return sdk.Workload{}, fmt.Errorf("build workload spec: %w", err)
	}

	return workload, nil
}

// parseFileFlag splits one --file flag into staged path, local path,
// and mode without touching the network. Mode defaults to 0 (0600 at
// materialize); anything above 0777 fails here. The local path is split
// on the first colon, so local paths containing a colon are unsupported:
// a trailing colon segment must parse as an octal mode or the whole
// flag is rejected. Parsing stays as-is for compatibility.
func parseFileFlag(flag string) (staged, local string, mode uint32, err error) {
	staged, local, ok := strings.Cut(flag, "=")
	if !ok || staged == "" || local == "" {
		return "", "", 0, fmt.Errorf("invalid --file %q; want /staged/path=/local/path[:mode]", flag)
	}
	if !filepath.IsAbs(staged) || staged != filepath.Clean(staged) {
		return "", "", 0, fmt.Errorf("invalid --file %q; staged path must be absolute and clean", flag)
	}
	base, modeStr, hasMode := strings.Cut(local, ":")
	if hasMode {
		parsed, perr := strconv.ParseUint(modeStr, 8, 32)
		if perr != nil || parsed > 0o777 {
			return "", "", 0, fmt.Errorf("invalid --file mode %q; want octal up to 0777", modeStr)
		}
		local = base
		mode = uint32(parsed)
	}
	return staged, local, mode, nil
}

// pushFileFlag parses one --file flag, pushes the local bytes as an
// artifact, and returns the spec pointer. Only a regular file is
// pushed: the path is statted before opening (so a FIFO with no writer
// never blocks the open), the opened handle is statted again, and the
// read is capped at the registry blob cap plus one byte. Devices such
// as /dev/zero, FIFOs, sockets, and directories are rejected as not
// regular files instead of being read forever or into memory. An
// oversize regular file is rejected by stat before any byte is read,
// so it cannot be pulled fully into memory either.
func pushFileFlag(ctx context.Context, artifacts *fileart.Client, flag string) (sdk.FileRef, error) {
	staged, local, mode, err := parseFileFlag(flag)
	if err != nil {
		return sdk.FileRef{}, err
	}
	return pushStagedFile(ctx, artifacts, staged, local, mode)
}

// pushStagedFile pushes one local file's bytes as an artifact
// and returns the spec ref for it, with pushFileFlag's stat,
// cap, and regular-file safeguards.
func pushStagedFile(ctx context.Context, artifacts *fileart.Client, staged, local string, mode uint32) (sdk.FileRef, error) {
	cleanLocal := filepath.Clean(local)
	info, err := os.Stat(cleanLocal)
	if err != nil {
		return sdk.FileRef{}, fmt.Errorf("read file %q: %w", local, err)
	}
	if !info.Mode().IsRegular() {
		return sdk.FileRef{}, fmt.Errorf("file %q is not a regular file", local)
	}
	if info.Size() > registry.MaxBlobBytes {
		return sdk.FileRef{}, fmt.Errorf("file %q is %d bytes, over the %d-byte registry blob cap", local, info.Size(), int64(registry.MaxBlobBytes))
	}
	// O_NONBLOCK keeps a FIFO swapped in after the stat from blocking
	// the open; the handle stat below still rejects anything that is
	// not a regular file. It is a no-op for regular files.
	f, err := os.OpenFile(cleanLocal, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return sdk.FileRef{}, fmt.Errorf("read file %q: %w", local, err)
	}
	defer func() {
		_ = f.Close() //nolint:errcheck // read already decided the push outcome
	}()
	info, err = f.Stat()
	if err != nil {
		return sdk.FileRef{}, fmt.Errorf("read file %q: %w", local, err)
	}
	if !info.Mode().IsRegular() {
		return sdk.FileRef{}, fmt.Errorf("file %q is not a regular file", local)
	}
	if info.Size() > registry.MaxBlobBytes {
		return sdk.FileRef{}, fmt.Errorf("file %q is %d bytes, over the %d-byte registry blob cap", local, info.Size(), int64(registry.MaxBlobBytes))
	}
	content, err := io.ReadAll(io.LimitReader(f, registry.MaxBlobBytes+1))
	if err != nil {
		return sdk.FileRef{}, fmt.Errorf("read file %q: %w", local, err)
	}
	if int64(len(content)) > registry.MaxBlobBytes {
		return sdk.FileRef{}, fmt.Errorf("file %q is %d bytes, over the %d-byte registry blob cap", local, len(content), int64(registry.MaxBlobBytes))
	}
	digest, err := artifacts.Push(ctx, content)
	if err != nil {
		return sdk.FileRef{}, fmt.Errorf("push artifact: %w", err)
	}
	return sdk.FileRef{Path: staged, Digest: digest, Mode: mode}, nil
}

// handleWorkloadRun builds the spec, resolves dependencies, pushes any
// --file artifacts, submits the workload over IPC, and prints its ID.
func handleWorkloadRun(ctx context.Context, stdout io.Writer, rf *runFlags, image string, command []string) error {
	workload, err := buildWorkloadSpec(rf, image, command)
	if err != nil {
		return fmt.Errorf("build workload spec: %w", err)
	}
	items := make([]filePushItem, 0, len(rf.fileFlags))
	for _, flag := range rf.fileFlags {
		items = append(items, filePushItem{isFlag: true, flag: flag})
	}
	return submitWorkloadSpec(ctx, stdout, workload, items, rf.dependsOn)
}

// handleWorkloadRunYAML ingests a YAML spec file: scalar CLI
// flags override YAML values, env merges per key, YAML
// depends_on entries resolve like --depends-on (appended with
// flag entries, duplicates dropped after resolution), YAML file
// entries push like --file in file order (digest-pinned entries
// submit as-is), and --file flags append after YAML files (a
// later staged path wins on duplicates).
func handleWorkloadRunYAML(ctx context.Context, stdout io.Writer, rf *runFlags, explicit map[string]bool, specPath string) error {
	spec, err := loadWorkloadYAML(specPath)
	if err != nil {
		return fmt.Errorf("load workload spec: %w", err)
	}
	workload, err := spec.workload(rf, explicit)
	if err != nil {
		return err
	}
	items, err := yamlFileItems(spec, filepath.Dir(specPath))
	if err != nil {
		return err
	}
	// Validate --file shapes pre-dial (parseFileFlag is pure) so a
	// malformed flag fails here instead of after dependency
	// resolution and earlier pushes.
	for _, flag := range rf.fileFlags {
		_, _, _, err := parseFileFlag(flag)
		if err != nil {
			return err
		}
		items = append(items, filePushItem{isFlag: true, flag: flag})
	}
	if strings.TrimSpace(workload.Image) == "" && !yamlHasStagedBinary(workload, items) {
		if len(items) > 0 {
			return fmt.Errorf("workload run requires an image or exactly one staged binary: set image in the spec, name a staged path as command, or stage exactly one binary") //nolint:perfsprint // plain error, no wrap target
		}
		return fmt.Errorf("workload run requires an image or a staged binary: set image in the spec or stage a binary with files/--file") //nolint:perfsprint // plain error, no wrap target
	}
	dependsOn := make([]string, 0, len(spec.DependsOn)+len(rf.dependsOn))
	dependsOn = append(dependsOn, spec.DependsOn...)
	dependsOn = append(dependsOn, rf.dependsOn...)
	for _, dep := range dependsOn {
		if strings.TrimSpace(dep) == "" {
			return fmt.Errorf("depends_on entry is empty") //nolint:perfsprint // plain error, no wrap target
		}
		if yamlHasControl(dep) {
			return fmt.Errorf("depends_on entry carries control bytes: %q", dep)
		}
	}
	return submitWorkloadSpec(ctx, stdout, workload, items, dependsOn)
}

// yamlHasStagedBinary mirrors likelyHasStagedBinary for the YAML
// path: with no image, the deduped staged files must still
// resolve to a binary the runtime can start (command naming a
// staged path, or exactly one executable entry). An unparseable
// --file counts as resolvable here because pushFileFlag reports
// the real parse error later (YAML --file flags are pre-validated
// by the caller, so this is belt-and-braces).
func yamlHasStagedBinary(workload sdk.Workload, items []filePushItem) bool {
	entries := make([]stagedBinaryEntry, 0, len(items))
	for _, item := range items {
		switch {
		case item.preset != nil:
			entries = append(entries, stagedBinaryEntry{path: item.preset.Path, exec: item.preset.Mode&0o111 != 0})
		case item.isFlag:
			staged, _, mode, err := parseFileFlag(item.flag)
			if err != nil {
				return true
			}
			entries = append(entries, stagedBinaryEntry{path: staged, exec: mode&0o111 != 0})
		default:
			entries = append(entries, stagedBinaryEntry{path: item.stagedPath, exec: item.mode&0o111 != 0})
		}
	}
	return stagedBinaryLikely(entries, workload.Command)
}

// filePushItem is one ordered staged-file step: a --file flag
// string (parsed by pushFileFlag at push time), a YAML staged
// file (path/local/mode pushed directly), or a preset ref
// (digest-pinned, submitted without a push).
type filePushItem struct {
	// isFlag marks a --file flag item (flag holds the raw flag
	// string, parsed by pushFileFlag at push time). Without it,
	// stagedPath/localPath/mode describe a YAML file entry.
	// preset marks a digest-pinned ref submitted without a push.
	// The explicit kind avoids an empty --file "" falling through
	// to the staged-file branch by sentinel accident.
	isFlag     bool
	flag       string
	stagedPath string
	localPath  string
	mode       uint32
	preset     *sdk.FileRef
}

// push resolves one item to its spec ref: preset wins first,
// then --file parsing, then the direct staged-file push.
func (item filePushItem) push(ctx context.Context, artifacts *fileart.Client) (sdk.FileRef, error) {
	if item.preset != nil {
		return *item.preset, nil
	}
	if item.isFlag {
		return pushFileFlag(ctx, artifacts, item.flag)
	}
	return pushStagedFile(ctx, artifacts, item.stagedPath, item.localPath, item.mode)
}

// dedupePushItems drops superseded items before any push: when
// a staged path repeats, only the last item survives (flag items
// appended after YAML items win), so superseded blobs are never
// uploaded as orphans. Unparseable --file items cannot be keyed
// and are kept in place for pushFileFlag to reject.
func dedupePushItems(items []filePushItem) []filePushItem {
	type key struct {
		path  string
		index int // unique key for unparseable flag items
	}
	last := make(map[key]int, len(items))
	keys := make([]key, len(items))
	for i, item := range items {
		k := key{index: i}
		switch {
		case item.preset != nil:
			k = key{path: item.preset.Path}
		case item.isFlag:
			staged, _, _, perr := parseFileFlag(item.flag)
			if perr == nil {
				k = key{path: staged}
			}
		default:
			k = key{path: item.stagedPath}
		}
		keys[i] = k
		last[k] = i
	}
	out := make([]filePushItem, 0, len(items))
	for i, item := range items {
		if last[keys[i]] == i {
			out = append(out, item)
		}
	}
	return out
}

// submitWorkloadSpec resolves dependencies, pushes staged files
// in item order, submits the workload over IPC, and prints its
// ID. The last ref per staged path wins on duplicates.
func submitWorkloadSpec(ctx context.Context, stdout io.Writer, workload sdk.Workload, items []filePushItem, dependsOn []string) error {
	items = dedupePushItems(items)
	if len(items) > 64 {
		return fmt.Errorf("files exceed 64 entries: %d", len(items))
	}
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	resolved, err := resolveDependsIDs(ctx, client, dependsOn)
	if err != nil {
		return err
	}
	workload.DependsOn = append(workload.DependsOn, resolved...)

	refs, err := pushFileItems(ctx, items)
	if err != nil {
		return err
	}
	workload.Files = append(workload.Files, dedupeFileRefs(refs)...)

	id, err := client.Submit(ctx, workload)
	if err != nil {
		// A failed submit leaves pushed blobs as orphans; cleanup is operator-owned.
		return fmt.Errorf("submit workload: %w", err)
	}

	_, _ = fmt.Fprintf(stdout, "Submitted workload %s\n", id) //nolint:errcheck // CLI output
	return nil
}

// resolveDependsIDs resolves dependency strings (full UUIDs
// parse locally; prefixes List via the client), drops duplicate
// resolved ids, and enforces the 32-dependency cap mirroring
// the server, before any file push.
func resolveDependsIDs(ctx context.Context, client sdk.Client, dependsOn []string) ([]uuid.UUID, error) {
	if len(dependsOn) == 0 {
		return nil, nil
	}
	resolved := make([]uuid.UUID, 0, len(dependsOn))
	for _, dep := range dependsOn {
		depID, err := resolveWorkloadID(ctx, client, dep)
		if err != nil {
			return nil, fmt.Errorf("resolve dependency %q: %w", dep, err)
		}
		resolved = append(resolved, depID)
	}
	deduped := dedupeUUIDs(resolved)
	if len(deduped) > 32 {
		return nil, fmt.Errorf("depends_on exceeds 32 entries: %d", len(deduped))
	}
	return deduped, nil
}

// pushFileItems pushes each non-preset item's bytes to the local
// registry in order and returns the spec refs. Files push
// before submit: the spec carries digests only, and a failed
// push fails the run instead of submitting a workload that can
// never start. Blobs pushed before a submit that then fails
// stay in the store as orphans; blob cleanup is operator-owned,
// see docs/files.md.
func pushFileItems(ctx context.Context, items []filePushItem) ([]sdk.FileRef, error) {
	refs := make([]sdk.FileRef, 0, len(items))
	var artifacts *fileart.Client
	for _, item := range items {
		if item.preset != nil {
			refs = append(refs, *item.preset)
			continue
		}
		if artifacts == nil {
			artifacts = fileart.NewClient("127.0.0.1:" + strconv.Itoa(registry.Port))
		}
		ref, err := item.push(ctx, artifacts)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// printWorkloadListHelp writes list usage to w.
func printWorkloadListHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "List all active workloads") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                          //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                    //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload list")   //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                          //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Aliases:")                  //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  ls")                      //nolint:errcheck // CLI output
}

// runWorkloadList prints active workloads after handling list flags.
func runWorkloadList(ctx context.Context, stdout, _ io.Writer, args []string) error {
	flagArgs, positional, wantHelp := splitArgs(args, nil)
	if wantHelp {
		printWorkloadListHelp(stdout)
		return nil
	}
	if len(flagArgs) > 0 {
		return fmt.Errorf("unknown flag: %s", flagArgs[0])
	}
	if len(positional) > 0 {
		return fmt.Errorf("accepts 0 arg(s), received %d", len(positional))
	}
	return handleWorkloadList(ctx, stdout)
}

// handleWorkloadList prints every active workload as a table.
func handleWorkloadList(ctx context.Context, stdout io.Writer) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	workloads, err := client.List(ctx)
	if err != nil {
		return fmt.Errorf("list workloads: %w", err)
	}

	if len(workloads) == 0 {
		_, _ = fmt.Fprintln(stdout, "No active workloads found.") //nolint:errcheck // CLI output
		return nil
	}

	tw := newTableWriter(stdout)
	_, _ = fmt.Fprintln(tw, "ID\tIMAGE\tPORTS\tRESTART\tHEALTH") //nolint:errcheck // CLI output

	for _, w := range workloads {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", //nolint:errcheck // CLI output
			truncateID(w.ID),
			w.Image,
			formatPorts(w.HostPort, w.ContainerPort),
			w.Restart,
			dashIfEmpty(w.HealthPath),
		)
	}

	err = tw.Flush()
	if err != nil {
		return fmt.Errorf("flush output table: %w", err)
	}

	return nil
}

// printWorkloadInspectHelp writes inspect usage to w. IDs accept a full
// UUID or any-length prefix: resolveWorkloadID matches exact UUIDs and
// falls back to prefix search over active workloads.
func printWorkloadInspectHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Display detailed specification for a workload")                         //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                      //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                                                //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload inspect <id>")                                       //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                      //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Accepts a full UUID or any-length ID prefix; ambiguous prefixes fail.") //nolint:errcheck // CLI output
}

// runWorkloadInspect validates the id argument and prints the workload spec.
func runWorkloadInspect(ctx context.Context, stdout, _ io.Writer, args []string) error {
	flagArgs, positional, wantHelp := splitArgs(args, nil)
	if wantHelp {
		printWorkloadInspectHelp(stdout)
		return nil
	}
	if len(flagArgs) > 0 {
		return fmt.Errorf("unknown flag: %s", flagArgs[0])
	}
	if len(positional) != 1 {
		return fmt.Errorf("accepts 1 arg(s), received %d", len(positional))
	}
	return handleWorkloadInspect(ctx, stdout, positional[0])
}

// handleWorkloadInspect resolves the ID argument and prints the workload spec as indented JSON.
func handleWorkloadInspect(ctx context.Context, stdout io.Writer, idArg string) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	targetID, err := resolveWorkloadID(ctx, client, idArg)
	if err != nil {
		return err
	}

	workload, err := client.Get(ctx, targetID)
	if err != nil {
		return fmt.Errorf("get workload %s: %w", targetID, err)
	}

	data, err := json.MarshalIndent(workload, "", "  ")
	if err != nil {
		return fmt.Errorf("format workload json: %w", err)
	}

	_, _ = fmt.Fprintf(stdout, "%s\n", data) //nolint:errcheck // CLI output
	return nil
}

// printWorkloadStatsHelp writes stats usage to w.
func printWorkloadStatsHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Display live utilization for a workload") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                        //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                  //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload stats <id>")           //nolint:errcheck // CLI output
}

// runWorkloadStats validates the id argument and prints live utilization.
func runWorkloadStats(ctx context.Context, stdout, _ io.Writer, args []string) error {
	flagArgs, positional, wantHelp := splitArgs(args, nil)
	if wantHelp {
		printWorkloadStatsHelp(stdout)
		return nil
	}
	if len(flagArgs) > 0 {
		return fmt.Errorf("unknown flag: %s", flagArgs[0])
	}
	if len(positional) != 1 {
		return fmt.Errorf("accepts 1 arg(s), received %d", len(positional))
	}
	return handleWorkloadStats(ctx, stdout, positional[0])
}

// workloadLogsTakesValue marks workload logs flags that consume a value.
var workloadLogsTakesValue = map[string]bool{"tail": true}

// newWorkloadLogsFlagSet binds logs flags and documents them for help.
func newWorkloadLogsFlagSet(tail *int, follow *bool) (*flag.FlagSet, []flagDoc) {
	fs := flag.NewFlagSet("concord workload logs", flag.ContinueOnError)
	fs.IntVar(tail, "tail", 0, "show only the last N lines (0 means all)")
	fs.BoolVar(follow, "follow", false, "keep printing new lines until interrupted")
	fs.BoolVar(follow, "f", false, "keep printing new lines until interrupted")
	docs := []flagDoc{
		{long: "tail", kind: "int", def: "0", usage: "show only the last N lines (0 means all)"},
		{long: "follow", short: "f", kind: "bool", def: "false", usage: "keep printing new lines until interrupted"},
	}
	return fs, docs
}

// printWorkloadLogsHelp writes logs usage and flags to w.
func printWorkloadLogsHelp(w io.Writer) {
	var tail int
	var follow bool
	_, docs := newWorkloadLogsFlagSet(&tail, &follow)
	_, _ = fmt.Fprintln(w, "Show captured host-process output for a workload")                             //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                             //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                                                       //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload logs <id>")                                                 //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                             //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Follow tracks (timestamp, count): lines sharing a timestamp print once each.") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                                             //nolint:errcheck // CLI output
	printFlagDocs(w, docs)
}

// runWorkloadLogs parses logs flags and prints captured host-process output.
func runWorkloadLogs(ctx context.Context, stdout, stderr io.Writer, args []string) error {
	var tail int
	var follow bool
	fs, _ := newWorkloadLogsFlagSet(&tail, &follow)
	flagArgs, positional, wantHelp := splitArgs(args, workloadLogsTakesValue)
	if wantHelp {
		printWorkloadLogsHelp(stdout)
		return nil
	}
	fs.SetOutput(stderr)
	err := fs.Parse(flagArgs)
	if err != nil {
		return fmt.Errorf("parse workload logs flags: %w", err)
	}
	if tail < 0 {
		return fmt.Errorf("invalid --tail %d: must be >= 0", tail)
	}
	if len(positional) != 1 {
		return fmt.Errorf("accepts 1 arg(s), received %d", len(positional))
	}
	return handleWorkloadLogs(ctx, stdout, positional[0], tail, follow)
}

// workloadUpdateTakesValue marks workload update flags that consume a value.
var workloadUpdateTakesValue = map[string]bool{"image": true}

// newWorkloadUpdateFlagSet binds the update image flag for parsing and help.
func newWorkloadUpdateFlagSet(image *string) (*flag.FlagSet, []flagDoc) {
	fs := flag.NewFlagSet("concord workload update", flag.ContinueOnError)
	fs.StringVar(image, "image", "", "new image reference (required)")
	docs := []flagDoc{
		{long: "image", kind: "string", def: `""`, usage: "new image reference (required)"},
	}
	return fs, docs
}

// printWorkloadUpdateHelp writes update usage and flags to w.
func printWorkloadUpdateHelp(w io.Writer) {
	var image string
	_, docs := newWorkloadUpdateFlagSet(&image)
	_, _ = fmt.Fprintln(w, "Move a live workload to a new image keeping its identity") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                         //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                                   //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload update <id>")                           //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                                         //nolint:errcheck // CLI output
	printFlagDocs(w, docs)
}

// runWorkloadUpdate parses the image flag and moves a live workload.
func runWorkloadUpdate(ctx context.Context, stdout, stderr io.Writer, args []string) error {
	var image string
	fs, _ := newWorkloadUpdateFlagSet(&image)
	flagArgs, positional, wantHelp := splitArgs(args, workloadUpdateTakesValue)
	if wantHelp {
		printWorkloadUpdateHelp(stdout)
		return nil
	}
	fs.SetOutput(stderr)
	err := fs.Parse(flagArgs)
	if err != nil {
		return fmt.Errorf("parse workload update flags: %w", err)
	}
	visited := visitedFlags(fs)
	if !visited["image"] {
		return fmt.Errorf("required flag(s) \"image\" not set") //nolint:perfsprint // plain error, no wrap target
	}
	if strings.TrimSpace(image) == "" {
		return fmt.Errorf("workload image reference is required") //nolint:perfsprint // plain error, no wrap target
	}
	if len(positional) != 1 {
		return fmt.Errorf("accepts 1 arg(s), received %d", len(positional))
	}
	return handleWorkloadUpdate(ctx, stdout, positional[0], image)
}

// handleWorkloadUpdate bumps a live workload to a new image. Identity,
// assignment, and history continue; rollback is another bump.
func handleWorkloadUpdate(ctx context.Context, stdout io.Writer, idArg, image string) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	targetID, err := resolveWorkloadID(ctx, client, idArg)
	if err != nil {
		return err
	}

	err = client.UpdateImage(ctx, targetID, image)
	if err != nil {
		return fmt.Errorf("update workload image %s: %w", targetID, err)
	}

	_, _ = fmt.Fprintf(stdout, "Workload %s updating to %s.\n", truncateID(targetID), image) //nolint:errcheck // CLI output
	return nil
}

// handleWorkloadLogs prints captured output lines oldest-first. Follow
// polls the snapshot every second and prints lines newer than the last
// printed timestamp; lines sharing the last timestamp print once each,
// tracked by count, so same-timestamp batches never drop or repeat.
// Ring overwrites can only drop older lines, never reorder or duplicate.
func handleWorkloadLogs(ctx context.Context, stdout io.Writer, idArg string, tail int, follow bool) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	targetID, err := resolveWorkloadID(ctx, client, idArg)
	if err != nil {
		return err
	}

	printed, seen, err := printLogLines(ctx, client, stdout, targetID, tail, time.Time{}, 0)
	if err != nil {
		return err
	}
	if !follow {
		return nil
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			printed, seen, err = printLogLines(ctx, client, stdout, targetID, 0, printed, seen)
			if err != nil {
				return err
			}
		}
	}
}

// printLogLines prints lines newer than since and returns the newest
// printed timestamp plus how many printed lines share it. Tail applies
// only to the first (snapshot) call: follow-up polls fetch everything
// and filter by (timestamp, count), so lines stamped equal to the last
// printed one are skipped only up to the already-printed count.
func printLogLines(ctx context.Context, client sdk.Client, stdout io.Writer, targetID uuid.UUID, tail int, since time.Time, seenAtSince int) (time.Time, int, error) {
	lines, err := client.Logs(ctx, targetID, tail)
	if err != nil {
		return since, seenAtSince, fmt.Errorf("get workload logs %s: %w", targetID, err)
	}

	printed := selectNewLines(stdout, lines, since, seenAtSince)
	if len(printed) == 0 {
		return since, seenAtSince, nil
	}
	stamp, count := newestStamp(lines, since, seenAtSince, len(printed))
	return stamp, count, nil
}

// selectNewLines prints lines newer than since, skipping up to seenAtSince
// lines stamped exactly at since, and returns the printed lines.
func selectNewLines(stdout io.Writer, lines []sdk.LogLine, since time.Time, seenAtSince int) []sdk.LogLine {
	var printed []sdk.LogLine
	skipped := 0
	for _, line := range lines {
		if line.At.Before(since) {
			continue
		}
		if !line.At.After(since) && skipped < seenAtSince {
			skipped++
			continue
		}
		_, _ = fmt.Fprintln(stdout, line.Line) //nolint:errcheck // CLI output
		printed = append(printed, line)
	}
	return printed
}

// newestStamp returns the newest timestamp at or after since and how many
// printed lines share it. Callers pass the already-seen count and the
// printed count so the next poll can skip exactly the already-printed
// same-stamp lines.
func newestStamp(lines []sdk.LogLine, since time.Time, seen, printed int) (time.Time, int) {
	newSince := since
	for _, line := range slices.Backward(lines) {
		if !line.At.Before(since) {
			newSince = line.At
			break
		}
	}
	if !newSince.After(since) {
		return since, seen + printed
	}
	count := 0
	for _, line := range lines {
		if line.At.Equal(newSince) {
			count++
		}
	}
	return newSince, count
}

// handleWorkloadStats prints live utilization for one workload.
func handleWorkloadStats(ctx context.Context, stdout io.Writer, idArg string) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	targetID, err := resolveWorkloadID(ctx, client, idArg)
	if err != nil {
		return err
	}

	stats, err := client.Stats(ctx, targetID)
	if err != nil {
		return fmt.Errorf("get workload stats %s: %w", targetID, err)
	}

	_, _ = fmt.Fprintf(stdout, "Workload %s\n", truncateID(targetID))                                //nolint:errcheck // CLI output
	_, _ = fmt.Fprintf(stdout, "  CPU     %d%% (avg %d%%)\n", stats.CPUPercent, stats.AvgCPUPercent) //nolint:errcheck // CLI output
	if stats.MemLimitMB > 0 {
		_, _ = fmt.Fprintf(stdout, "  Memory  %d%% (%d of %d MB, avg %d%%)\n", stats.MemPercent, stats.MemUsageMB, stats.MemLimitMB, stats.AvgMemPercent) //nolint:errcheck // CLI output
	} else {
		_, _ = fmt.Fprintf(stdout, "  Memory  %d%% (%d MB, avg %d%%)\n", stats.MemPercent, stats.MemUsageMB, stats.AvgMemPercent) //nolint:errcheck // CLI output
	}
	_, _ = fmt.Fprintf(stdout, "Node %s\n", truncateID(stats.Node.ID))     //nolint:errcheck // CLI output
	_, _ = fmt.Fprintf(stdout, "  CPU     %d%%\n", stats.Node.CPUPercent)  //nolint:errcheck // CLI output
	_, _ = fmt.Fprintf(stdout, "  Memory  %d%%\n", stats.Node.MemPercent)  //nolint:errcheck // CLI output
	_, _ = fmt.Fprintf(stdout, "  Disk    %d%%\n", stats.Node.DiskPercent) //nolint:errcheck // CLI output
	return nil
}

// printWorkloadStopHelp writes stop usage to w.
func printWorkloadStopHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Stop and remove a workload from the cluster") //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "")                                            //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "Usage:")                                      //nolint:errcheck // CLI output
	_, _ = fmt.Fprintln(w, "  concord workload stop <id>")                //nolint:errcheck // CLI output
}

// runWorkloadStop validates the id argument and stops the workload.
func runWorkloadStop(ctx context.Context, stdout, _ io.Writer, args []string) error {
	flagArgs, positional, wantHelp := splitArgs(args, nil)
	if wantHelp {
		printWorkloadStopHelp(stdout)
		return nil
	}
	if len(flagArgs) > 0 {
		return fmt.Errorf("unknown flag: %s", flagArgs[0])
	}
	if len(positional) != 1 {
		return fmt.Errorf("accepts 1 arg(s), received %d", len(positional))
	}
	return handleWorkloadStop(ctx, stdout, positional[0])
}

// handleWorkloadStop stops and removes one workload.
func handleWorkloadStop(ctx context.Context, stdout io.Writer, idArg string) error {
	client, closeFn, err := dialIPCClient()
	if err != nil {
		return err
	}
	defer closeFn()

	targetID, err := resolveWorkloadID(ctx, client, idArg)
	if err != nil {
		return err
	}

	err = client.Stop(ctx, targetID)
	if err != nil {
		return fmt.Errorf("stop workload %s: %w", targetID, err)
	}

	_, _ = fmt.Fprintf(stdout, "Stopped workload %s\n", truncateID(targetID)) //nolint:errcheck // CLI output
	return nil
}
